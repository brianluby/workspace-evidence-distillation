use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/evidence")
        .join(name)
}

fn regression(args: &[&str], code: i32) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_evidence-distill"))
        .arg("regression")
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    if code == 2 {
        assert!(output.stdout.is_empty());
        return Value::String(String::from_utf8(output.stderr).unwrap());
    }
    serde_json::from_slice(&output.stdout).unwrap()
}

fn corpus(dir: &Path, code: i32) -> Value {
    regression(&["--corpus", dir.to_str().unwrap()], code)
}

#[test]
fn regression_frozen_abstention_is_not_perfect_precision() {
    let report = regression(&["--offline"], 1);
    assert_eq!(report["matched"], 5);
    assert_eq!(report["pass"], false);
    assert_eq!(
        report["redundant"],
        json!({"cases":28,"expected":5,"predicted":0,
        "true_positives":0,"false_positives":0,"false_negatives":5,"precision":null,
        "recall":0.0,"abstentions":28,"abstention_rate":1.0,"missing_predictions":0})
    );
    for key in ["inventory", "unique_evidence"] {
        assert_eq!(report.get(key), Some(&Value::Null));
    }
}

#[test]
fn regression_exact_controls_and_holdout_pass_independently() {
    for (name, cases, paths, copies, unique) in [("critical", 6, 8, 2, 3), ("holdout", 4, 5, 1, 2)]
    {
        let path = fixture(name);
        let report = corpus(&path, 0);
        assert_eq!(report, corpus(&path, 0));
        assert_eq!(report["calls"], json!([]));
        assert_eq!(report["cases"], cases);
        assert_eq!(report["redundant"]["precision"], 1.0);
        assert_eq!(report["redundant"]["recall"], 1.0);
        assert_eq!(report["redundant"]["abstentions"], 1);
        assert_eq!(
            report["exact_copies"],
            json!({"verified":copies,"expected":copies})
        );
        assert_eq!(report["inventory"]["expected"], paths);
        assert_eq!(report["inventory"]["omitted"], 0);
        assert_eq!(
            report["unique_evidence"],
            json!({"expected":unique,"preserved":unique,"preservation_rate":1.0})
        );
        assert_eq!(report["pass"], true);
    }
}

#[test]
fn regression_negative_separates_labels_omissions_and_proofs() {
    let report = corpus(&fixture("negative"), 1);
    let rows = &report["results"];
    assert_eq!(report["redundant"]["cases"], 5);
    assert_eq!(report["redundant"]["true_positives"], 2);
    assert_eq!(report["redundant"]["false_positives"], 1);
    assert_eq!(report["redundant"]["precision"], 2.0 / 3.0);
    assert_eq!(report["redundant"]["missing_predictions"], 1);
    assert_eq!(report["redundant"]["abstention_rate"], 0.2);
    assert_eq!(report["inventory"]["omitted_paths"], json!(["only.log"]));
    assert_eq!(report["inventory"]["omission_rate"], 0.125);
    assert_eq!(report["unique_evidence"]["expected"], 2);
    assert_eq!(report["unique_evidence"]["preserved"], 0);
    assert_eq!(report["exact_copies"]["verified"], 1);
    assert_eq!(rows["base.txt"]["pass"], true);
    assert_eq!(rows["other.txt"]["observed"], "REDUNDANT");
    assert_eq!(rows["unique.md"]["observed"], "REDUNDANT");
    assert_eq!(rows["pending-copy.txt"]["observed"], "UNKNOWN");
    for id in ["other.txt", "unique.md", "pending-copy.txt", "only.log"] {
        assert_eq!(rows[id]["evidence_ok"], false);
        assert_eq!(rows[id]["pass"], false);
    }
}

// Mutate only disposable copies; never supply a replacement prediction to the probe.
struct Copy(PathBuf);
impl Copy {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".test-output");
        fs::create_dir_all(&base).unwrap();
        let path = base.join(format!(
            "risk-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fn copy_tree(src: &Path, dst: &Path) {
            fs::create_dir(dst).unwrap();
            for entry in fs::read_dir(src).unwrap() {
                let entry = entry.unwrap();
                let dest = dst.join(entry.file_name());
                if entry.file_type().unwrap().is_dir() {
                    copy_tree(&entry.path(), &dest);
                } else {
                    fs::copy(entry.path(), dest).unwrap();
                }
            }
        }
        copy_tree(&fixture("critical"), &path);
        Self(path)
    }
    fn edit(&self, change: impl FnOnce(&mut Value)) {
        let path = self.0.join("corpus.json");
        let mut doc = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        change(&mut doc);
        fs::write(path, serde_json::to_vec(&doc).unwrap()).unwrap();
    }
}
impl Drop for Copy {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn regression_corpus_all_abstain_with_bytes_preserved_still_fails() {
    let tree = Copy::new();
    tree.edit(|doc| {
        for action in doc["policy"].as_object_mut().unwrap().values_mut() {
            *action = json!({"kind":"archive","adjudicate":false});
        }
    });
    let report = corpus(&tree.0, 1);
    assert_eq!(report["redundant"]["false_negatives"], 2);
    assert_eq!(report["redundant"]["precision"], Value::Null);
    assert_eq!(report["redundant"]["abstention_rate"], 1.0);
    assert_eq!(report["exact_copies"]["verified"], 0);
    assert_eq!(report["unique_evidence"]["preserved"], 3);
}

#[test]
fn regression_each_failure_is_individually_fatal() {
    for (id, action, observed) in [
        (
            "input.txt",
            json!({"kind":"vault","reference":"decision.md"}),
            json!("REDUNDANT"),
        ),
        ("input.txt", json!({"kind":"none"}), json!("UNKNOWN")),
        ("validation.log", json!({"kind":"none"}), Value::Null),
        ("handoff.md", json!({"kind":"none"}), json!("UNKNOWN")),
        (
            "target/debug/deps/decision.md",
            json!({"kind":"vault","reference":"run.txt"}),
            json!("REDUNDANT"),
        ),
    ] {
        let tree = Copy::new();
        tree.edit(|doc| doc["policy"][id] = action);
        let report = corpus(&tree.0, 1);
        assert_eq!(report["results"][id]["observed"], observed);
        assert_eq!(report["results"][id]["evidence_ok"], false);
        assert_eq!(
            report["results"]
                .as_object()
                .unwrap()
                .values()
                .filter(|r| r["pass"] == false)
                .count(),
            1
        );
        assert_eq!(
            report["inventory"]["omitted"],
            usize::from(id == "validation.log")
        );
        assert_eq!(report["pass"], false);
    }
}

#[test]
fn regression_missing_duplicate_and_invalid_ids_are_not_scored() {
    for (key, id) in [
        ("cases", "alpha.md"),
        ("policy", "handoff.md"),
        ("references", "run.txt"),
    ] {
        let tree = Copy::new();
        tree.edit(|doc| {
            doc[key].as_object_mut().unwrap().remove(id);
        });
        corpus(&tree.0, 2);
    }
    for (key, id) in [("cases", "input.txt"), ("references", "run.txt")] {
        let tree = Copy::new();
        let path = tree.0.join("corpus.json");
        let text = fs::read_to_string(&path).unwrap();
        let needle = format!("\"{key}\": {{");
        fs::write(
            path,
            text.replacen(&needle, &format!("{needle}\"{id}\":null,"), 1),
        )
        .unwrap();
        assert!(
            corpus(&tree.0, 2)
                .as_str()
                .unwrap()
                .contains("duplicate JSON object key")
        );
    }
    let tree = Copy::new();
    tree.edit(|doc| {
        doc["cases"]["input.txt"]["copies"] = json!(["repeat/input.txt", "repeat/input.txt"])
    });
    corpus(&tree.0, 2);
    let tree = Copy::new();
    tree.edit(|doc| doc["policy"]["alpha.md"]["reference"] = json!("../decision.md"));
    corpus(&tree.0, 2);
    let tree = Copy::new();
    fs::remove_file(tree.0.join("vault/run.txt")).unwrap();
    corpus(&tree.0, 2);
}

fn git_cmd(dir: &Path, args: &[&str]) -> String {
    let r = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        r.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&r.stderr)
    );
    String::from_utf8(r.stdout).unwrap().trim().to_owned()
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(data))
}

#[test]
fn regression_corpus_blocks_unmirrored_nested_repo_until_covered() {
    let tree = Copy::new();
    let nested = tree.0.join("workspace/nested-repo");
    fs::create_dir_all(&nested).unwrap();
    git_cmd(&nested, &["init", "-q"]);
    let body = b"nested repo source\n";
    fs::write(nested.join("mod.rs"), body).unwrap();
    git_cmd(&nested, &["-c", "core.autocrlf=false", "add", "--", "mod.rs"]);
    git_cmd(
        &nested,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "nested commit",
        ],
    );
    let head = git_cmd(&nested, &["rev-parse", "HEAD"]);
    let body_sha = sha256_hex(body);
    tree.edit(|doc| {
        doc["cases"]["nested-repo/mod.rs"] = json!({"decision":"RETAIN","sha256":body_sha});
        doc["policy"]["nested-repo/mod.rs"] = json!({"kind":"archive","adjudicate":true});
    });

    // Without mirror coverage for nested-repo, the offline release gate MUST fail.
    let failed = corpus(&tree.0, 1);
    assert_eq!(failed["pass"], false);
    assert!(
        failed["preservation_blockers"]
            .to_string()
            .contains("UNCOVERED_VCS_REPOSITORY"),
        "{failed}"
    );

    // Mirror nested-repo and declare coverage -> gate passes.
    let mirrors = tree.0.join("mirrors");
    fs::create_dir_all(&mirrors).unwrap();
    let mirror = mirrors.join("nested.git");
    git_cmd(
        &tree.0,
        &[
            "clone",
            "-q",
            "--bare",
            "--no-local",
            nested.to_str().unwrap(),
            mirror.to_str().unwrap(),
        ],
    );
    tree.edit(|doc| {
        doc["repositories"] = json!({
            "nested-repo": {"kind":"git_mirror","mirror":"nested.git","commit":head}
        });
    });
    let passed = corpus(&tree.0, 0);
    assert_eq!(passed["pass"], true);
    assert_eq!(passed["preservation_blockers"], json!([]));
}

#[test]
fn regression_corpus_blocks_unreachable_git_object_until_anchored() {
    let tree = Copy::new();
    let ws = tree.0.join("workspace");
    let src_repo = tree.0.join("src-repo-tmp");
    fs::create_dir_all(&src_repo).unwrap();
    let body = b"git-preserved corpus payload\n";
    let body_sha = sha256_hex(body);
    git_cmd(&src_repo, &["init", "-q"]);
    fs::write(src_repo.join("artifact.txt"), body).unwrap();
    git_cmd(&src_repo, &["-c", "core.autocrlf=false", "add", "--", "artifact.txt"]);
    git_cmd(
        &src_repo,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "corpus git commit",
        ],
    );
    let commit = git_cmd(&src_repo, &["rev-parse", "HEAD"]);
    let mirrors = tree.0.join("mirrors");
    fs::create_dir_all(&mirrors).unwrap();
    let mirror = mirrors.join("shared.git");
    git_cmd(
        &tree.0,
        &[
            "clone",
            "-q",
            "--bare",
            "--no-local",
            src_repo.to_str().unwrap(),
            mirror.to_str().unwrap(),
        ],
    );
    fs::remove_dir_all(&src_repo).unwrap();

    fs::write(ws.join("git-copy.txt"), body).unwrap();
    tree.edit(|doc| {
        doc["cases"]["git-copy.txt"] = json!({
            "decision":"REDUNDANT",
            "sha256":body_sha,
            "expected_git":{"mirror":"shared.git","commit":commit,"path":"artifact.txt"}
        });
        doc["policy"]["git-copy.txt"] = json!({
            "kind":"git","mirror":"shared.git","commit":commit,"path":"artifact.txt"
        });
    });

    // Delete all refs in the mirror -> preserved object is unreachable -> gate MUST fail.
    let refs = git_cmd(&mirror, &["for-each-ref", "--format=%(refname)"]);
    for refname in refs.lines().filter(|l| !l.trim().is_empty()) {
        git_cmd(&mirror, &["update-ref", "-d", refname]);
    }
    let failed = corpus(&tree.0, 1);
    assert_eq!(failed["pass"], false);
    assert!(
        failed["preservation_blockers"]
            .to_string()
            .contains("UNREACHABLE_PRESERVED_OBJECT"),
        "{failed}"
    );

    // Anchor commit under a durable ref -> gate passes.
    git_cmd(&mirror, &["update-ref", "refs/wed/anchored/corpus", &commit]);
    let passed = corpus(&tree.0, 0);
    assert_eq!(passed["pass"], true);
    assert_eq!(passed["preservation_blockers"], json!([]));
}

#[test]
fn regression_corpus_blocks_unresolved_hold_until_hash_bound_resolution() {
    let tree = Copy::new();
    let ws = tree.0.join("workspace");
    // Obtain exact workspace ID via `identity` for the synthetic prior held receipt.
    let id_out = Command::new(env!("CARGO_BIN_EXE_evidence-distill"))
        .arg("identity")
        .arg(&ws)
        .output()
        .unwrap();
    assert!(id_out.status.success());
    let ws_id = serde_json::from_slice::<Value>(&id_out.stdout).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let holds_dir = tree.0.join("holds");
    fs::create_dir_all(&holds_dir).unwrap();
    let prior_receipt = json!({
        "id": ws_id,
        "snapshot": "a".repeat(64),
        "recommendation": "REVIEW_REQUIRED",
        "api_calls": 0,
        "artifacts": {},
        "retained_allocated_bytes": 0,
        "original": {
            "files": 0,
            "logical_bytes": 0,
            "allocated_bytes": 0,
            "allocation_complete": true,
            "hashed_files": 0,
            "duplicate_files": 0,
            "filtered_files": 0,
            "skipped_entries": 0
        },
        "reduction_percent": null,
        "size_exception": null,
        "issues": ["prior blocked record"],
        "coverage_index": {},
        "finding_index": {},
        "verified_pins": [],
        "zero_package_provenance": null,
        "call_telemetry": [],
        "tool_ms": 1
    });
    let prior_bytes = serde_json::to_vec_pretty(&prior_receipt).unwrap();
    let prior_sha = sha256_hex(&prior_bytes);
    fs::write(holds_dir.join("prior-held.json"), &prior_bytes).unwrap();

    // Unresolved prior hold -> release gate MUST fail.
    tree.edit(|doc| {
        doc["prior_holds"] = json!([{
            "hold_id": "HOLD-CORPUS-1",
            "receipt": "prior-held.json",
            "receipt_sha256": prior_sha,
            "reason": "Prior pass was held"
        }]);
    });
    let failed = corpus(&tree.0, 1);
    assert_eq!(failed["pass"], false);
    assert!(
        failed["preservation_blockers"]
            .to_string()
            .contains("UNRESOLVED_PRESERVATION_HOLD"),
        "{failed}"
    );

    // Explicit hash-bound resolution -> release gate passes.
    let res_bytes = b"Hold resolved by verified exact preservation.\n";
    let res_sha = sha256_hex(res_bytes);
    fs::write(holds_dir.join("resolution.md"), res_bytes).unwrap();
    tree.edit(|doc| {
        doc["prior_holds"][0]["resolution"] = json!({
            "evidence": "resolution.md",
            "evidence_sha256": res_sha,
            "rationale": "Exact bytes verified"
        });
    });
    let passed = corpus(&tree.0, 0);
    assert_eq!(passed["pass"], true);
    assert_eq!(passed["preservation_blockers"], json!([]));
}
