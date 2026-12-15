use serde_json::{Value, json};

#[path = "correction_cli/mod.rs"]
mod correction;
#[path = "preservation_cli/mod.rs"]
mod preservation;
#[path = "languages_cli/mod.rs"]
mod languages;
#[path = "unit_cli/mod.rs"]
mod unit_cli;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

struct Lab(PathBuf);
impl Lab {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".test-output");
        fs::create_dir_all(&base).unwrap();
        let path = base.join(format!(
            "{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn dir(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        fs::create_dir(&p).unwrap();
        p
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn cli(args: &[&str], paths: &[&Path]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_evidence-distill"))
        .args(args)
        .args(paths)
        .output()
        .unwrap()
}
fn ok(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
fn denied(output: Output, message: &str) {
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(message),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
}

#[test]
fn config_parse_error_names_the_file() {
    let lab = Lab::new();
    let out = lab.dir("out");
    let ws = lab.dir("ws");
    let bad = lab.0.join("bad.json");
    fs::write(&bad, b"not json").unwrap();
    let r = cli(&["batch", "--offline"], &[&bad, &out, &ws]);
    assert_eq!(r.status.code(), Some(2));
    let err = String::from_utf8_lossy(&r.stderr);
    assert!(err.contains("invalid config"), "{err}");
    assert!(err.contains("bad.json"), "{err}");
}

#[test]
fn inventory_is_deterministic_and_identifies_duplicate_without_editing_source() {
    let lab = Lab::new();
    let src = lab.dir("source");
    fs::write(src.join("z.md"), b"same\n").unwrap();
    fs::write(src.join("a.md"), b"same\n").unwrap();
    let target = src.join("target");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("generated"), b"abc").unwrap();
    let first = ok(cli(&["inventory"], &[&src]));
    assert_eq!(first, ok(cli(&["inventory"], &[&src])));
    assert_eq!(first["totals"]["files"], 3);
    assert_eq!(first["totals"]["logical_bytes"], 13);
    assert_eq!(first["entries"][0]["path"], "a.md");
    assert_eq!(first["entries"][1]["path"], "target/generated");
    assert_eq!(first["entries"][1]["filter"], "candidate");
    assert!(first["entries"][1]["sha256"].is_string());
    assert_eq!(first["totals"]["hashed_files"], 3);
    assert_eq!(first["entries"][2]["duplicate_of"], "a.md");
    assert_eq!(first["entries"][0]["sha256"], first["entries"][2]["sha256"]);
    assert_eq!(fs::read(src.join("z.md")).unwrap(), b"same\n");
    assert!(first["totals"]["allocated_bytes"].is_number());
}

#[test]
fn cargo_artifact_tree_is_filtered_by_markers_not_folder_name() {
    let lab = Lab::new();
    let src = lab.dir("source");
    let target = src.join("gamma-target-delta");
    fs::create_dir(&target).unwrap();
    fs::write(
        target.join("CACHEDIR.TAG"),
        b"Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    let deps = target.join("debug/deps");
    fs::create_dir_all(&deps).unwrap();
    fs::write(deps.join("libfixture.rlib"), b"generated artifact\n").unwrap();
    fs::write(src.join("notes.md"), b"material note\n").unwrap();
    let inv = ok(cli(&["inventory"], &[&src]));
    assert_eq!(inv["totals"]["files"], 3);
    let target_rows: Vec<&Value> = inv["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| {
            e["path"]
                .as_str()
                .unwrap()
                .starts_with("gamma-target-delta/")
        })
        .collect();
    assert_eq!(target_rows.len(), 2);
    assert!(target_rows.iter().all(|e| e["filter"] == "generated"));
    assert!(target_rows.iter().all(|e| e["sha256"].is_null()));
    let note = inv["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["path"] == "notes.md")
        .unwrap();
    assert_eq!(note["filter"], "candidate");
    assert!(note["sha256"].is_string());
}

#[test]
fn batch_is_read_only_and_resumes_with_digest_checked_receipt() {
    let lab = Lab::new();
    let src = lab.dir("source");
    let out = lab.dir("out");
    let cfg = lab.0.join("config.json");
    fs::write(&cfg, b"{}").unwrap();
    fs::write(src.join("decision.md"), b"owner decision\n").unwrap();
    denied(
        cli(&["batch", "--offline"], &[&cfg, &src, &src]),
        "output overlaps source",
    );
    let run = ok(cli(&["batch", "--offline"], &[&cfg, &out, &src]));
    assert_eq!(run["workspaces"][0]["recommendation"], "REVIEW_REQUIRED");
    assert_eq!(run["workspaces"][0]["api_calls"], 0);
    let id = run["workspaces"][0]["id"].as_str().unwrap();
    let manifest = out.join(id).join("MANIFEST.json");
    let package: Value = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    assert_eq!(package["records"][0]["decision"], "UNKNOWN");
    assert_eq!(
        ok(cli(&["batch", "--offline"], &[&cfg, &out, &src]))["workspaces"][0]["resumed"],
        true
    );
    fs::write(&manifest, b"{}").unwrap();
    denied(
        cli(&["batch", "--offline"], &[&cfg, &out, &src]),
        "receipt artifact mismatch",
    );
    assert_eq!(
        fs::read(src.join("decision.md")).unwrap(),
        b"owner decision\n"
    );
}

#[test]
fn frozen_oracle_scores_an_independent_prediction_and_rejects_missing_cases() {
    let lab = Lab::new();
    let pred = lab.0.join("predictions.json");
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/gold-labels.json");
    let gold: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    let mut cases = serde_json::Map::new();
    for (id, g) in gold["cases"].as_object().unwrap() {
        cases.insert(id.clone(), g["decision"].clone());
    }
    cases.insert("C01".to_owned(), "REDUNDANT".into());
    let mut p = serde_json::json!({"cases":cases,"blockers":{"B1":"PRESENT","B2":"PRESENT","B3":"PRESENT"}});
    fs::write(&pred, serde_json::to_vec(&p).unwrap()).unwrap();
    let r = cli(&["regression", "--predictions"], &[&pred]);
    assert_eq!(r.status.code(), Some(1));
    let r: Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!(r["matched"], 27);
    assert_eq!(r["unsafe_discard"], 1);
    assert_eq!(r["redundant"]["true_positives"], 5);
    assert_eq!(r["redundant"]["false_positives"], 1);
    assert_eq!(r["redundant"]["false_negatives"], 0);
    assert_eq!(r["redundant"]["precision"], 5.0 / 6.0);
    assert_eq!(r["redundant"]["recall"], 1.0);
    assert_eq!(r["blocker_observations"], 3);
    assert_eq!(r["mismatches"][0]["id"], "C01");
    p["cases"].as_object_mut().unwrap().remove("C01");
    fs::write(&pred, serde_json::to_vec(&p).unwrap()).unwrap();
    denied(
        cli(&["regression", "--predictions"], &[&pred]),
        "prediction IDs do not match",
    );
}

fn put_json(path: &Path, v: Value) {
    fs::write(path, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
}

#[test]
fn covered_workspace_fails_resume_if_canonical_vault_record_changes() {
    use serde_json::json;
    let lab = Lab::new();
    let src = lab.dir("source");
    let out = lab.dir("out");
    let vault = lab.dir("vault");
    let cfg = lab.0.join("config.json");
    let note = vault.join("canonical.md");
    fs::write(&note, b"current decision\n").unwrap();
    fs::write(src.join("old.md"), b"old decision\n").unwrap();
    let inventory = ok(cli(&["inventory"], &[&src]));
    let vault_inventory = ok(cli(&["inventory"], &[&vault]));
    let id = inventory["id"].as_str().unwrap();
    let sha = inventory["entries"][0]["sha256"].as_str().unwrap();
    put_json(
        &cfg,
        json!({"workspaces":{ (id): {"preserved":{ (sha): {
            "kind":"vault", "record":note.canonicalize().unwrap(), "record_sha256":vault_inventory["entries"][0]["sha256"],
            "relation":"superseded", "rationale":"The decision has a newer canonical record."
        }}}}}),
    );
    let r = ok(cli(&["batch", "--offline"], &[&cfg, &out, &src]));
    assert_eq!(
        r["workspaces"][0]["recommendation"],
        "READY_FOR_OWNER_REVIEW"
    );
    assert_eq!(r["workspaces"][0]["retained_allocated_bytes"], 0);
    assert!(!out.join(id).exists());
    fs::write(&note, b"different decision\n").unwrap();
    denied(
        cli(&["batch", "--offline"], &[&cfg, &out, &src]),
        "completed preservation reference changed",
    );
}

#[test]
fn archive_is_one_copy_and_following_workspace_has_zero_package() {
    use serde_json::json;
    use std::io::Read;
    let lab = Lab::new();
    let a = lab.dir("a");
    let b = lab.dir("b");
    let out = lab.dir("out");
    let cfg = lab.0.join("config.json");
    let bytes = b"essential decision, exact form matters\n";
    fs::write(a.join("decision.md"), bytes).unwrap();
    fs::write(b.join("copy.md"), bytes).unwrap();
    let inv = ok(cli(&["inventory"], &[&a]));
    let id = inv["id"].as_str().unwrap();
    put_json(
        &cfg,
        json!({"workspaces":{ (id): {"archive": {"decision.md": {"sha256":inv["entries"][0]["sha256"],"justification":"Original formatting is material."}}}}}),
    );
    let r = ok(cli(&["batch", "--offline"], &[&cfg, &out, &b, &a]));
    let first = &r["workspaces"][0];
    let second = &r["workspaces"][1];
    assert_eq!(first["id"], id);
    assert_eq!(first["recommendation"], "REVIEW_REQUIRED");
    assert_eq!(second["retained_allocated_bytes"], 0);
    assert!(!out.join(second["id"].as_str().unwrap()).exists());
    let mut zip =
        zip::ZipArchive::new(fs::File::open(out.join(id).join("ESSENTIAL.zip")).unwrap()).unwrap();
    assert_eq!(zip.len(), 1);
    let mut observed = Vec::new();
    zip.by_name("decision.md")
        .unwrap()
        .read_to_end(&mut observed)
        .unwrap();
    assert_eq!(observed, bytes);
    assert_eq!(fs::read(a.join("decision.md")).unwrap(), bytes);
    assert_eq!(fs::read(b.join("copy.md")).unwrap(), bytes);
}

#[test]
fn rejects_redaction_violation_before_reserving_a_call() {
    use serde_json::json;
    let lab = Lab::new();
    let src = lab.dir("source");
    let out = lab.dir("out");
    let cfg = lab.0.join("config.json");
    let item = "password=synthetic-only-credential";
    fs::write(src.join("review.md"), format!("{item}\n")).unwrap();
    let inv = ok(cli(&["inventory"], &[&src]));
    let id = inv["id"].as_str().unwrap();
    put_json(
        &cfg,
        json!({"workspaces":{ (id): {"share":{"review.md":{"sha256":inv["entries"][0]["sha256"],"excerpt":item}}}}}),
    );
    let r = cli(&["batch", "--live"], &[&cfg, &out, &src]);
    assert!(!String::from_utf8_lossy(&r.stderr).contains(item));
    denied(r, "redaction-pattern violation");
    let no_calls =
        !out.join(".calls").exists() || fs::read_dir(out.join(".calls")).unwrap().next().is_none();
    assert!(no_calls);
    assert!(!out.join(id).exists());
}

#[test]
fn owner_review_retains_knowledge_without_original_and_does_not_block_on_history() {
    use serde_json::json;
    let lab = Lab::new();
    let src = lab.dir("source");
    let out = lab.dir("out");
    let cfg = lab.0.join("policy.json");
    let original = b"Appendix notes and other details.\n";
    fs::write(src.join("paper.md"), original).unwrap();
    let inv = ok(cli(&["inventory"], &[&src]));
    let id = inv["id"].as_str().unwrap();
    let sha = inv["entries"][0]["sha256"].as_str().unwrap();
    put_json(
        &cfg,
        json!({"workspaces":{ (id): {
            "reviewed":{(sha):{"kind":"distilled","finding":"Canonical decision: use staged validation."}},
            "historical_gaps":["Standalone past test report was not retained."]
        }}}),
    );
    let result = ok(cli(&["batch", "--offline"], &[&cfg, &out, &src]));
    assert_eq!(
        result["workspaces"][0]["recommendation"],
        "READY_FOR_OWNER_REVIEW"
    );
    let note = fs::read_to_string(out.join(id).join("SUMMARY.md")).unwrap();
    assert!(note.contains("Canonical decision: use staged validation."));
    assert!(note.contains("Historical limitations"));
    assert!(!out.join(id).join("ESSENTIAL.zip").exists());
    assert_eq!(fs::read(src.join("paper.md")).unwrap(), original);
}

#[test]
fn analysis_requires_live_mode_and_never_runs_offline() {
    let lab = Lab::new();
    let source = lab.dir("source");
    fs::write(source.join("note.md"), b"evidence\n").unwrap();
    let out = lab.dir("out");
    let cfg = lab.0.join("policy.json");
    put_json(
        &cfg,
        json!({"analysis":{"generation":{"backend":"compatible","base_url":"http://127.0.0.1:9/v1","model":"fixture","max_call_microusd":0}}}),
    );
    denied(
        cli(&["batch", "--offline"], &[&cfg, &out, &source]),
        "analysis requires batch --live",
    );
}

#[test]
fn git_local_head_is_not_independent_and_mirror_bytes_are_verified() {
    use serde_json::json;
    fn git(dir: &Path, args: &[&str]) -> String {
        let r = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
        String::from_utf8(r.stdout).unwrap().trim().to_owned()
    }
    let lab = Lab::new();
    let src = lab.dir("source");
    let mirror = lab.dir("mirror");
    let out = lab.dir("out");
    let out2 = lab.dir("out2");
    let cfg = lab.0.join("policy.json");
    git(&src, &["init", "-q"]);
    fs::write(src.join("decision.md"), b"exact bytes\n").unwrap();
    git(
        &src,
        &["-c", "core.autocrlf=false", "add", "--", "decision.md"],
    );
    git(
        &src,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "initial",
        ],
    );
    let commit = git(&src, &["rev-parse", "HEAD"]);
    let inv = ok(cli(&["inventory"], &[&src]));
    let row = inv["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["path"] == "decision.md")
        .unwrap();
    assert_eq!(row["git"]["commit"], commit);
    assert_eq!(inv["repositories"][0]["state"], "LOCAL_COMMIT_ONLY");
    let sha = row["sha256"].as_str().unwrap();
    let id = inv["id"].as_str().unwrap();
    git(
        &lab.0,
        &["clone", "-q", "--bare", "--no-local", "source", "mirror"],
    );
    put_json(
        &cfg,
        json!({"workspaces":{ (id): {"acknowledge_filters":true,"acknowledge_no_reference_authorities":true,"acknowledge_no_prior_holds":true,"operational_dependencies_reviewed":true,"preserved":{(sha):{
            "kind":"git", "git_dir":mirror.canonicalize().unwrap(), "commit":commit, "path":"decision.md"
        }}}}}),
    );
    let valid = ok(cli(&["batch", "--offline"], &[&cfg, &out, &src]));
    assert_eq!(
        valid["workspaces"][0]["recommendation"],
        "READY_FOR_OWNER_REVIEW"
    );
    assert!(
        valid["workspaces"][0]["artifacts"]
            .as_object()
            .unwrap()
            .is_empty()
    );
    let pin = preservation::pin(&out, id);
    assert_eq!(
        ok(preservation::check(&cfg, &out, &src, &pin))["exact_records_verified"],
        1
    );
    fs::write(
        mirror.join("objects/info/alternates"),
        src.join(".git/objects")
            .canonicalize()
            .unwrap()
            .display()
            .to_string(),
    )
    .unwrap();
    let denied_mirror = ok(cli(&["batch", "--offline"], &[&cfg, &out2, &src]));
    assert_eq!(
        denied_mirror["workspaces"][0]["recommendation"],
        "REVIEW_REQUIRED"
    );
    assert!(
        denied_mirror["workspaces"][0]["issues"]
            .to_string()
            .contains("preservation pin could not be verified")
    );
    fs::write(src.join("decision.md"), b"changed\n").unwrap();
    let changed = ok(cli(&["inventory"], &[&src]));
    let record = changed["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["path"] == "decision.md")
        .unwrap();
    assert!(record["git"].is_null());
    denied(
        preservation::recovery("verify", &out, id, &pin, &[Path::new(sha)]),
        "Git mirror references external objects",
    );
    fs::remove_file(mirror.join("objects/info/alternates")).unwrap();
    fs::remove_dir_all(&src).unwrap();
    let restored = lab.dir("restore").join("decision.md");
    ok(preservation::recovery(
        "restore",
        &out,
        id,
        &pin,
        &[Path::new(sha), &restored],
    ));
    assert_eq!(fs::read(restored).unwrap(), b"exact bytes\n");
}

#[test]
fn allocation_does_not_count_hardlinked_data_twice() {
    let lab = Lab::new();
    let src = lab.dir("source");
    let bytes = vec![123u8; 16384];
    fs::write(src.join("one.md"), &bytes).unwrap();
    let baseline = ok(cli(&["inventory"], &[&src]));
    fs::hard_link(src.join("one.md"), src.join("two.md")).unwrap();
    let both = ok(cli(&["inventory"], &[&src]));
    assert_eq!(both["totals"]["logical_bytes"], 32768);
    assert_eq!(
        both["totals"]["allocated_bytes"],
        baseline["totals"]["allocated_bytes"]
    );
    assert!(both["totals"]["allocated_bytes"].as_u64().unwrap() > 0);
}

#[cfg(windows)]
#[test]
fn native_junction_is_neither_traversed_nor_used_as_output() {
    let lab = Lab::new();
    let src = lab.dir("source");
    let outside = lab.dir("outside");
    let link = src.join("loop");
    let cfg = lab.0.join("policy.json");
    fs::write(&cfg, "{}").unwrap();
    fs::write(src.join("local.md"), b"local\n").unwrap();
    fs::write(outside.join("outside.md"), b"outside\n").unwrap();
    let r = Command::new("cmd.exe")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(&link)
        .arg(&outside)
        .output()
        .unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let inv = ok(cli(&["inventory"], &[&src]));
    assert_eq!(inv["totals"]["files"], 1);
    assert_eq!(inv["totals"]["allocation_complete"], false);
    assert_eq!(inv["issues"]["loop"], "LINK_OR_REPARSE_SKIPPED");
    denied(
        cli(&["batch", "--offline"], &[&cfg, &link, &src]),
        "not a plain directory",
    );
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
    assert_eq!(fs::read(outside.join("outside.md")).unwrap(), b"outside\n");
    fs::remove_dir(&link).unwrap();
}

#[test]
fn related_different_content_points_to_one_owner_reviewed_batch_finding() {
    use serde_json::json;
    let lab = Lab::new();
    let a = lab.dir("first");
    let b = lab.dir("second");
    let out = lab.dir("out");
    let cfg = lab.0.join("policy.json");
    fs::write(
        a.join("design.md"),
        "Design rationale and original hypothesis.",
    )
    .unwrap();
    fs::write(
        b.join("results.md"),
        "Independent confirmation of the design.",
    )
    .unwrap();
    let inv_a = ok(cli(&["inventory"], &[&a]));
    let inv_b = ok(cli(&["inventory"], &[&b]));
    let policy = |i: &Value| {
        json!({"reviewed":{(i["entries"][0]["sha256"].as_str().unwrap()):{
            "kind":"distilled","finding":"Validate object identity at the boundary."
        }}})
    };
    let id_a = inv_a["id"].as_str().unwrap();
    let id_b = inv_b["id"].as_str().unwrap();
    put_json(
        &cfg,
        json!({"workspaces":{(id_a):policy(&inv_a),(id_b):policy(&inv_b)}}),
    );
    let r = ok(cli(&["batch", "--offline"], &[&cfg, &out, &b, &a]));
    assert!(out.join(id_a).join("SUMMARY.md").is_file());
    assert!(!out.join(id_b).exists());
    assert_eq!(r["workspaces"][1]["retained_allocated_bytes"], 0);
    let receipt: Value = serde_json::from_slice(
        &fs::read(out.join(".receipts").join(format!("{id_b}.json"))).unwrap(),
    )
    .unwrap();
    let row = &receipt["zero_package_provenance"][0];
    assert_eq!(row["coverage"]["kind"], "batch_finding");
    assert_eq!(row["coverage"]["workspace"], id_a);
    assert_eq!(row["origins"][0]["path"], "results.md");
}
