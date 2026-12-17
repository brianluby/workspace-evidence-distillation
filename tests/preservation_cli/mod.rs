use super::*;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

fn sha(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

pub(super) fn pin(out: &Path, id: &str) -> String {
    sha(&fs::read(out.join(".receipts").join(format!("{id}.json"))).unwrap())
}

pub(super) fn check(cfg: &Path, out: &Path, source: &Path, pin: &str) -> Output {
    let id = ok(cli(&["identity"], &[source]));
    let review_path = source.parent().unwrap().join("dependency-review.json");
    put_json(&review_path, clear_review(id["id"].as_str().unwrap(), pin));
    check_with_review(
        cfg,
        out,
        source,
        pin,
        &review_path,
        &sha(&fs::read(&review_path).unwrap()),
    )
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn clear_review(id: &str, receipt: &str) -> Value {
    json!({"schema":"dependency-review/2","workspace_id":id,"receipt_sha256":receipt,
        "state":"CLEAR","reviewed_at_unix_seconds":now(),"static_references":[]})
}

fn check_with_review(
    cfg: &Path,
    out: &Path,
    source: &Path,
    receipt: &str,
    review: &Path,
    pin: &str,
) -> Output {
    cli(
        &["retirement-check"],
        &[cfg, out, source, Path::new(receipt), review, Path::new(pin)],
    )
}

pub(super) fn recovery(mode: &str, out: &Path, id: &str, pin: &str, extra: &[&Path]) -> Output {
    let mut paths = vec![out, Path::new(id), Path::new(pin)];
    paths.extend_from_slice(extra);
    cli(&["recover", mode], &paths)
}

#[test]
fn dependency_clear_without_static_reference_observation_cannot_pass() {
    let lab = Lab::new();
    let source = lab.dir("source");
    let bin = lab.dir("bin");
    let out = lab.dir("out");
    let cfg = lab.0.join("policy.json");
    fs::write(
        bin.join("tool.cmd"),
        format!(
            "@echo off\r\npython \"{}\" %*\r\n",
            source.join("tool.py").display()
        ),
    )
    .unwrap();
    put_json(&cfg, json!({}));
    let run = ok(cli(&["batch", "--offline"], &[&cfg, &out, &source]));
    let id = run["workspaces"][0]["id"].as_str().unwrap();
    let receipt_pin = pin(&out, id);
    let review = lab.0.join("controller-review.json");
    put_json(
        &review,
        json!({"schema":"dependency-review/1","workspace_id":id,
        "receipt_sha256":receipt_pin,"state":"CLEAR","reviewed_at_unix_seconds":now()}),
    );
    denied(
        check_with_review(
            &cfg,
            &out,
            &source,
            &receipt_pin,
            &review,
            &sha(&fs::read(&review).unwrap()),
        ),
        "invalid dependency review",
    );
}

#[test]
fn hash_only_supersession_does_not_pass_the_evidence_gate() {
    let lab = Lab::new();
    let source = lab.dir("source");
    let unknown = lab.dir("unknown");
    let out = lab.dir("output");
    let cfg = lab.0.join("policy.json");
    let note = lab.dir("vault").join("family.md");
    let bytes = b"Exact prompt and irreproducible reviewer input\r\n";
    let digest = sha(bytes);
    let note_bytes = format!("- `{digest}` | {} bytes | prompt.md\n", bytes.len());
    fs::write(source.join("prompt.md"), bytes).unwrap();
    fs::write(&note, &note_bytes).unwrap();
    let identity = ok(cli(&["identity"], &[&source]));
    let id = identity["id"].as_str().unwrap();
    put_json(&cfg, json!({}));
    let result = ok(cli(&["batch", "--offline"], &[&cfg, &unknown, &source]));
    assert_eq!(result["workspaces"][0]["recommendation"], "REVIEW_REQUIRED");
    denied(
        check(&cfg, &unknown, &source, &pin(&unknown, id)),
        "REVIEW_REQUIRED",
    );

    // Even a byte-pinned, explicitly superseding note is not the original bytes.
    put_json(
        &cfg,
        json!({"workspaces":{(id):{"operational_dependencies_reviewed":true,"acknowledge_no_reference_authorities":true,"acknowledge_no_prior_holds":true,"preserved":{(digest.as_str()):{
            "kind":"vault", "record":note, "record_sha256":sha(note_bytes.as_bytes()),
            "relation":"superseded", "rationale":"The family note contains the original digest."
        }}}}}),
    );
    ok(cli(&["batch", "--offline"], &[&cfg, &out, &source]));
    let receipt_pin = pin(&out, id);
    denied(
        check(&cfg, &out, &source, &receipt_pin),
        "documentary reference is not exact preservation",
    );
    denied(
        recovery("verify", &out, id, &receipt_pin, &[Path::new(&digest)]),
        "documentary reference is not exact preservation",
    );
    assert_eq!(fs::read(source.join("prompt.md")).unwrap(), bytes);
}

#[test]
fn omitted_active_dependency_cannot_be_cleared_by_batch_policy() {
    let lab = Lab::new();
    let source = lab.dir("source");
    let out = lab.dir("out");
    let cfg = lab.0.join("policy.json");
    let identity = ok(cli(&["identity"], &[&source]));
    let id = identity["id"].as_str().unwrap();
    // The caller's list omits the pending review. It must not be the authority.
    put_json(
        &cfg,
        json!({"workspaces":{(id):{"operational_dependencies_reviewed":true,"operational_blockers":[]}}}),
    );
    let row = &ok(cli(&["batch", "--offline"], &[&cfg, &out, &source]))["workspaces"][0];
    assert_eq!(row["recommendation"], "READY_FOR_OWNER_REVIEW");
    let receipt_pin = pin(&out, id);
    denied(
        cli(
            &["retirement-check"],
            &[&cfg, &out, &source, Path::new(&receipt_pin)],
        ),
        "dependency review evidence is required",
    );
    let review = lab.0.join("controller-review.json");
    let mut evidence = clear_review(id, &receipt_pin);
    evidence["state"] = "ACTIVE".into();
    put_json(&review, evidence);
    denied(
        check_with_review(
            &cfg,
            &out,
            &source,
            &receipt_pin,
            &review,
            &sha(&fs::read(&review).unwrap()),
        ),
        "active operational dependency",
    );
}

#[test]
fn controller_dependency_review_must_be_fresh_and_bound_to_exact_receipt() {
    let lab = Lab::new();
    let source = lab.dir("source");
    let out = lab.dir("out");
    let cfg = lab.0.join("policy.json");
    let review = lab.0.join("controller-review.json");
    let id = ok(cli(&["identity"], &[&source]))["id"]
        .as_str()
        .unwrap()
        .to_owned();
    put_json(
        &cfg,
        json!({"workspaces":{(id.clone()):{"acknowledge_no_reference_authorities":true,"acknowledge_no_prior_holds":true}}}),
    ); // No legacy attestation is required or trusted.
    let run = ok(cli(&["batch", "--offline"], &[&cfg, &out, &source]));
    assert_eq!(run["workspaces"][0]["id"], id);
    let receipt_pin = pin(&out, &id);
    let check = |pin: &str| check_with_review(&cfg, &out, &source, &receipt_pin, &review, pin);
    let clear = clear_review(&id, &receipt_pin);
    let pin_of_clear = sha(&serde_json::to_vec_pretty(&clear).unwrap());
    denied(
        check(&pin_of_clear),
        "cannot read dependency review evidence",
    );

    put_json(&review, clear.clone());
    let pass = ok(check(&pin_of_clear));
    assert_eq!(pass["status"], "PRESERVATION_GATE_PASS");
    assert_eq!(pass["dependency_review_sha256"], pin_of_clear);
    // The gate must carry the validated review timestamp so consumers can
    // enforce freshness on the verdict itself instead of re-deriving it.
    assert_eq!(pass["reviewed_at_unix_seconds"], clear["reviewed_at_unix_seconds"]);
    denied(check(&"A".repeat(64)), "invalid dependency review SHA-256");
    let mut edited = fs::read(&review).unwrap();
    edited.push(b'\n'); // Same parsed JSON, different pinned bytes.
    fs::write(&review, &edited).unwrap();
    denied(check(&pin_of_clear), "dependency review digest mismatch");

    for (key, value, reason) in [
        (
            "workspace_id",
            json!("1".repeat(64)),
            "dependency review workspace mismatch",
        ),
        (
            "receipt_sha256",
            json!("1".repeat(64)),
            "dependency review receipt mismatch",
        ),
        (
            "reviewed_at_unix_seconds",
            json!(now() - 3600),
            "stale or future dependency review",
        ),
        (
            "reviewed_at_unix_seconds",
            json!(now() + 3600),
            "stale or future dependency review",
        ),
        (
            "state",
            json!("UNRESOLVED"),
            "unresolved operational dependencies",
        ),
    ] {
        let mut evidence = clear.clone();
        evidence[key] = value;
        put_json(&review, evidence);
        denied(check(&sha(&fs::read(&review).unwrap())), reason);
    }
    let mut incomplete = clear;
    incomplete.as_object_mut().unwrap().remove("state");
    put_json(&review, incomplete);
    denied(
        check(&sha(&fs::read(&review).unwrap())),
        "invalid dependency review evidence",
    );
}

#[test]
fn review_inputs_recover_after_source_is_gone_and_active_review_blocks_retirement() {
    let lab = Lab::new();
    let source = lab.dir("source");
    let pending = lab.dir("pending");
    let out = lab.dir("output");
    let restore = lab.dir("restore");
    let cfg = lab.0.join("policy.json");
    let artifacts: [(&str, &[u8]); 5] = [
        ("prompt.md", b"review instructions\r\n"),
        ("packet.diff", b"patch required for review\n"),
        ("packet-alias.diff", b"patch required for review\n"),
        ("implementation-report.md", b"implementation report\r\n"),
        ("verification.log", b"raw test receipt: \x00\xff\r\n"),
    ];
    let mut archive = serde_json::Map::new();
    for (path, data) in artifacts {
        fs::write(source.join(path), data).unwrap();
        archive.insert(path.into(), json!({"sha256":sha(data), "justification":"Input to the independent review.", "adjudicate":true}));
    }
    let inv = ok(cli(&["inventory"], &[&source]));
    let id = inv["id"].as_str().unwrap();
    assert!(
        inv["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["path"] == "verification.log" && e["sha256"].is_null())
    );
    let policy = |blockers: &[&str]| {
        json!({"workspaces":{(id):{
            "archive":archive, "operational_blockers":blockers, "operational_dependencies_reviewed":true,
            "acknowledge_no_reference_authorities":true, "acknowledge_no_prior_holds":true
        }}})
    };
    put_json(&cfg, policy(&["Independent review is pending"]));
    let row = &ok(cli(&["batch", "--offline"], &[&cfg, &pending, &source]))["workspaces"][0];
    assert_eq!(row["recommendation"], "REVIEW_REQUIRED");
    assert!(
        row["issues"]
            .to_string()
            .contains("Independent review is pending")
    );
    assert_eq!(row["issues"].as_array().unwrap().len(), 1);
    denied(
        check(&cfg, &pending, &source, &pin(&pending, id)),
        "REVIEW_REQUIRED",
    );

    put_json(&cfg, policy(&[]));
    let row = &ok(cli(&["batch", "--offline"], &[&cfg, &out, &source]))["workspaces"][0];
    assert_eq!(row["recommendation"], "READY_FOR_OWNER_REVIEW");
    assert_eq!(row["api_calls"], 0);
    assert_eq!(
        ok(cli(&["batch", "--offline"], &[&cfg, &out, &source]))["workspaces"][0]["resumed"],
        true
    );
    let receipt_pin = pin(&out, id);
    let verdict = ok(check(&cfg, &out, &source, &receipt_pin));
    assert_eq!(verdict["status"], "PRESERVATION_GATE_PASS");
    assert_eq!(verdict["receipt_sha256"], receipt_pin);
    // Re-pin an incomplete packet intentionally: self-consistent outer hashes
    // must not hide a missing review input. Only mutate disposable fixtures.
    let manifest_path = out.join(id).join("MANIFEST.json");
    let receipt_path = out.join(".receipts").join(format!("{id}.json"));
    let original_manifest = fs::read(&manifest_path).unwrap();
    let original_receipt = fs::read(&receipt_path).unwrap();
    let mut altered: Value = serde_json::from_slice(&original_manifest).unwrap();
    altered["records"]
        .as_array_mut()
        .unwrap()
        .retain(|r| r["origins"][0]["path"] != "verification.log");
    put_json(&manifest_path, altered);
    let bytes = fs::read(&manifest_path).unwrap();
    let mut receipt: Value = serde_json::from_slice(&original_receipt).unwrap();
    receipt["artifacts"]["MANIFEST.json"]["logical_bytes"] = bytes.len().into();
    receipt["artifacts"]["MANIFEST.json"]["sha256"] = sha(&bytes).into();
    put_json(&receipt_path, receipt);
    denied(
        check(&cfg, &out, &source, &pin(&out, id)),
        "completion omits review inputs",
    );
    fs::write(receipt_path, original_receipt).unwrap();
    fs::write(manifest_path, original_manifest).unwrap();
    // Same-length drift in an explicitly selected, otherwise filtered log is
    // still snapshot drift. Preflight must observe the bytes, not just counts.
    let log = source.join("verification.log");
    let raw = artifacts[4].1;
    fs::write(&log, vec![b'x'; raw.len()]).unwrap();
    denied(check(&cfg, &out, &source, &receipt_pin), "snapshot changed");
    fs::write(&log, raw).unwrap();
    let zip_path = out.join(id).join("ESSENTIAL.zip");
    let original_zip = fs::read(&zip_path).unwrap();
    assert_eq!(
        zip::ZipArchive::new(std::io::Cursor::new(&original_zip))
            .unwrap()
            .len(),
        4
    );
    let mut damaged = original_zip.clone();
    damaged[0] ^= 1;
    fs::write(&zip_path, damaged).unwrap();
    denied(
        check(&cfg, &out, &source, &receipt_pin),
        "receipt artifact mismatch",
    );
    let dest = restore.join("prompt");
    let digest = sha(artifacts[0].1);
    denied(
        recovery(
            "restore",
            &out,
            id,
            &receipt_pin,
            &[Path::new(&digest), &dest],
        ),
        "receipt artifact mismatch",
    );
    assert!(!dest.exists());
    fs::write(zip_path, original_zip).unwrap();

    let digest = sha(artifacts[0].1);
    for invalid in [source.join("restore-in-source"), restore.join("name/")] {
        denied(
            recovery(
                "restore",
                &out,
                id,
                &receipt_pin,
                &[Path::new(&digest), &invalid],
            ),
            "invalid restore destination",
        );
        assert!(!invalid.exists());
    }

    fs::remove_dir_all(&source).unwrap(); // Disposable fixture only; the CLI never deletes.
    let listed = ok(recovery("list", &out, id, &receipt_pin, &[]));
    let listed = listed["records"].as_array().unwrap();
    assert_eq!(listed.len(), 4);
    for (path, bytes) in artifacts {
        let digest = sha(bytes);
        assert!(
            listed.iter().any(|r| r["sha256"] == digest
                && r["origins"].as_array().unwrap().iter().any(|o| o == path)),
            "missing review input: {path}"
        );
        let args = [Path::new(&digest)];
        assert_eq!(
            ok(recovery("verify", &out, id, &receipt_pin, &args))["sha256"],
            digest
        );
        let destination = restore.join(path);
        let args = [Path::new(&digest), &destination];
        assert_eq!(
            ok(recovery("restore", &out, id, &receipt_pin, &args))["sha256"],
            digest
        );
        denied(
            recovery("restore", &out, id, &receipt_pin, &args),
            "destination already exists",
        );
        let actual = fs::read(destination).unwrap();
        assert_eq!(actual, bytes);
        assert_eq!(sha(&actual), digest);
    }
    assert_eq!(fs::read_dir(restore).unwrap().count(), 5);
}

#[test]
fn deduplicated_zero_package_requires_the_canonical_zip_and_restores_without_sources() {
    let lab = Lab::new();
    let first = lab.dir("a");
    let second = lab.dir("b");
    let out = lab.dir("out");
    let cfg = lab.0.join("policy.json");
    let bytes = b"Canonical review artifact\r\n";
    let digest = sha(bytes);
    fs::write(first.join("first.md"), bytes).unwrap();
    fs::write(second.join("second.md"), bytes).unwrap();
    let a = ok(cli(&["identity"], &[&first]));
    let b = ok(cli(&["identity"], &[&second]));
    let a = a["id"].as_str().unwrap();
    let b = b["id"].as_str().unwrap();
    put_json(
        &cfg,
        json!({"workspaces":{(b):{"operational_dependencies_reviewed":true,"acknowledge_no_reference_authorities":true,"acknowledge_no_prior_holds":true},(a):{"acknowledge_no_reference_authorities":true,"acknowledge_no_prior_holds":true,"archive":{"first.md":{
            "sha256":digest,"justification":"Required review input","adjudicate":true
        }}}}}),
    );
    ok(cli(&["batch", "--offline"], &[&cfg, &out, &first, &second]));
    assert!(!out.join(b).exists());
    let receipt_pin = pin(&out, b);
    assert_eq!(
        ok(check(&cfg, &out, &second, &receipt_pin))["exact_records_verified"],
        1
    );
    let archive = out.join(a).join("ESSENTIAL.zip");
    let moved = lab.0.join("removed.zip");
    fs::rename(&archive, &moved).unwrap();
    denied(
        check(&cfg, &out, &second, &receipt_pin),
        "canonical archive",
    );
    fs::rename(moved, archive).unwrap();
    fs::remove_dir_all(&first).unwrap();
    fs::remove_dir_all(&second).unwrap();
    let restored = lab.dir("restore").join("second.md");
    ok(recovery(
        "restore",
        &out,
        b,
        &receipt_pin,
        &[Path::new(&digest), &restored],
    ));
    assert_eq!(fs::read(restored).unwrap(), bytes);
}

#[test]
fn static_authorities_block_live_paths_and_verify_relocated_runtime_bytes() {
    let lab = Lab::new();
    let source = lab.dir("retiring source");
    let bin = lab.dir("bin");
    let durable = lab.dir("persistent tool's home");
    let sibling = lab.dir("retiring source-other");
    let out = lab.dir("out");
    let cfg = lab.0.join("policy.json");
    let review = lab.0.join("controller-review.json");
    let launcher_config = lab.0.join("launcher.json");
    let wrapper = bin.join("tool.cmd");
    let original = source.join("tool.py");
    let relocated = durable.join("tool.py");
    let bytes = b"selected runtime bytes\r\n";
    fs::write(&original, bytes).unwrap();
    fs::write(&relocated, bytes).unwrap();
    let original_literal = if cfg!(windows) {
        source
            .parent()
            .unwrap()
            .join("unused/../RETIRING SOURCE/tool.py")
            .display()
            .to_string()
            .replace('\\', "/")
    } else {
        source
            .join("../retiring source/tool.py")
            .display()
            .to_string()
    };
    fs::write(&wrapper, format!("python \"{original_literal}\" %*\n")).unwrap();
    let text = serde_json::to_string(&json!({"entrypoint":original})).unwrap();
    let mut utf16 = vec![0xff, 0xfe];
    utf16.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    fs::write(&launcher_config, utf16).unwrap();
    fs::write(
        bin.join("other.cmd"),
        format!("python \"{}\"\n", sibling.join("other.py").display()),
    )
    .unwrap();
    fs::create_dir(bin.join("unscanned")).unwrap();
    fs::write(
        bin.join("unscanned/other.cmd"),
        format!("python \"{}\"\n", original.display()),
    )
    .unwrap();
    let id_doc = ok(cli(&["identity"], &[&source]));
    let id = id_doc["id"].as_str().unwrap();
    let digest = sha(bytes);
    put_json(
        &cfg,
        json!({"workspaces":{(id):{
            "acknowledge_no_prior_holds":true,
            "archive":{"tool.py":{"sha256":digest,"justification":"Required runtime bytes","adjudicate":true}},
            "reference_authorities":{"directories":[bin],"files":[launcher_config],"relocations":{
                "tool.py":{"path":relocated,"persistent_root":durable,"sha256":digest}}
            }
        }}}),
    );
    let batch = ok(cli(&["batch", "--offline"], &[&cfg, &out, &source]));
    assert_eq!(
        batch["workspaces"][0]["recommendation"],
        "READY_FOR_OWNER_REVIEW"
    );
    let receipt_pin = pin(&out, id);
    let check_refs = |refs| {
        let mut evidence = clear_review(id, &receipt_pin);
        evidence["static_references"] = refs;
        put_json(&review, evidence);
        check_with_review(
            &cfg,
            &out,
            &source,
            &receipt_pin,
            &review,
            &sha(&fs::read(&review).unwrap()),
        )
    };
    let references_to = |target: &Path| {
        json!([
            {"authority":wrapper,"target":target}, {"authority":launcher_config,"target":target}
        ])
    };
    denied(
        check_refs(json!([])),
        "static reference observations disagree",
    );
    denied(
        check_refs(references_to(&original)),
        "ACTIVE_OPERATIONAL_REFERENCE",
    );

    #[cfg(windows)]
    {
        let alias = lab.0.join("workspace-alias");
        let link = Command::new("cmd.exe")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(&alias)
            .arg(&source)
            .output()
            .unwrap();
        assert!(
            link.status.success(),
            "{}",
            String::from_utf8_lossy(&link.stderr)
        );
        fs::write(
            &wrapper,
            format!("python \"{}\" %*\n", alias.join("tool.py").display()),
        )
        .unwrap();
        let refused = check_refs(references_to(&original));
        fs::remove_dir(&alias).unwrap();
        denied(
            refused,
            "ACTIVE_OPERATIONAL_REFERENCE into the retiring workspace",
        );
    }

    // A copy is not a relocation until both live authorities point to it.
    fs::write(&wrapper, format!("python \"{}\" %*\n", relocated.display())).unwrap();
    put_json(&launcher_config, json!({"entrypoint":relocated}));
    denied(
        check_refs(references_to(&original)),
        "static reference observations disagree",
    );
    let pass = ok(check_refs(references_to(&relocated)));
    assert_eq!(pass["status"], "PRESERVATION_GATE_PASS");
    assert_eq!(pass["exact_records_verified"], 1);
    assert_eq!(pass["static_references_verified"], 2);
    // Neither a copy nor an unpinned replacement is enough if the authorities
    // stop pointing at the configured relocation.
    let unpinned = durable.join("unpinned.py");
    fs::write(&unpinned, bytes).unwrap();
    fs::write(&wrapper, format!("python \"{}\" %*\n", unpinned.display())).unwrap();
    put_json(&launcher_config, json!({"entrypoint":unpinned}));
    denied(
        check_refs(json!([])),
        "persistent relocation is not referenced",
    );
    fs::write(&wrapper, format!("python \"{}\" %*\n", relocated.display())).unwrap();
    put_json(&launcher_config, json!({"entrypoint":relocated}));
    fs::write(&relocated, vec![b'x'; bytes.len()]).unwrap();
    denied(
        check_refs(references_to(&relocated)),
        "persistent relocation bytes mismatch",
    );
    assert_eq!(fs::read(&original).unwrap(), bytes);
}

#[cfg(windows)]
#[test]
fn unc_device_reference_in_declared_authority_fails_loudly() {
    let lab = Lab::new();
    let source = lab.dir("source");
    let bin = lab.dir("bin");
    let out = lab.dir("out");
    let cfg = lab.0.join("policy.json");
    let wrapper = bin.join("tool.cmd");
    let bytes = b"selected runtime bytes\r\n";
    fs::write(source.join("tool.py"), bytes).unwrap();
    let plain = source
        .join("tool.py")
        .display()
        .to_string()
        .replace('/', "\\");
    let unc = format!(
        r"\\localhost\C$\{}",
        plain.split_once(':').unwrap().1.trim_start_matches('\\')
    );
    fs::write(&wrapper, format!("python \"{unc}\" %*\r\n")).unwrap();
    let identity = ok(cli(&["identity"], &[&source]));
    let id = identity["id"].as_str().unwrap();
    let digest = sha(bytes);
    put_json(
        &cfg,
        json!({"workspaces":{(id):{
            "acknowledge_no_prior_holds":true,
            "archive":{"tool.py":{"sha256":digest,"justification":"Required runtime bytes","adjudicate":true}},
            "reference_authorities":{"directories":[bin]}
        }}}),
    );
    let batch = ok(cli(&["batch", "--offline"], &[&cfg, &out, &source]));
    assert_eq!(
        batch["workspaces"][0]["recommendation"],
        "READY_FOR_OWNER_REVIEW"
    );
    let receipt_pin = pin(&out, id);
    denied(
        check(&cfg, &out, &source, &receipt_pin),
        "unsupported UNC/device static reference form",
    );
}

#[test]
fn dependency_review_beyond_old_four_kib_limit_is_evaluated() {
    let lab = Lab::new();
    let source = lab.dir("source");
    let out = lab.dir("out");
    let cfg = lab.0.join("policy.json");
    let bytes = b"Exact prompt and irreproducible reviewer input\r\n";
    fs::write(source.join("prompt.md"), bytes).unwrap();
    let identity = ok(cli(&["identity"], &[&source]));
    let id = identity["id"].as_str().unwrap();
    let digest = sha(bytes);
    put_json(
        &cfg,
        json!({"workspaces":{(id):{"acknowledge_no_reference_authorities":true,"acknowledge_no_prior_holds":true,
            "archive":{"prompt.md":{"sha256":digest,"justification":"Required prompt bytes","adjudicate":true}}
        }}}),
    );
    let batch = ok(cli(&["batch", "--offline"], &[&cfg, &out, &source]));
    assert_eq!(
        batch["workspaces"][0]["recommendation"],
        "READY_FOR_OWNER_REVIEW"
    );
    let receipt_pin = pin(&out, id);
    let mut review = clear_review(id, &receipt_pin);
    review["static_references"] = json!(
        (0..40)
            .map(|i| json!({
                "authority": lab.0.join(format!("authority-{i}.cmd")),
                "target": lab.0.join(format!("target-{i}.py"))
            }))
            .collect::<Vec<_>>()
    );
    let review_path = lab.0.join("large-review.json");
    put_json(&review_path, review);
    let review_bytes = fs::read(&review_path).unwrap();
    assert!(
        review_bytes.len() > 4096,
        "review must exceed the former 4 KiB cap"
    );
    let output = check_with_review(
        &cfg,
        &out,
        &source,
        &receipt_pin,
        &review_path,
        &sha(&review_bytes),
    );
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("static reference observations disagree"),
        "{stderr}"
    );
    assert!(!stderr.contains("input byte limit exceeded"), "{stderr}");
}

#[test]
fn empty_reference_authorities_require_explicit_acknowledgement() {
    let lab = Lab::new();
    let source = lab.dir("source");
    fs::write(source.join("prompt.md"), b"Exact owner input").unwrap();
    let digest = sha(b"Exact owner input");
    let id = ok(cli(&["identity"], &[&source]))["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let cfg = lab.0.join("policy.json");
    let out = lab.dir("out");
    put_json(
        &cfg,
        json!({"workspaces":{(id.clone()):{"acknowledge_no_prior_holds":true,"archive":{"prompt.md":{"sha256":digest,"justification":"Required owner input","adjudicate":true}}}}}),
    );
    ok(cli(&["batch", "--offline"], &[&cfg, &out, &source]));
    let receipt = pin(&out, &id);
    denied(
        check(&cfg, &out, &source, &receipt),
        "no reference_authorities declared",
    );

    let ack = lab.0.join("policy-ack.json");
    let ack_out = lab.dir("out-ack");
    put_json(
        &ack,
        json!({"workspaces":{(id.clone()):{
            "acknowledge_no_reference_authorities":true,
            "acknowledge_no_prior_holds":true,
            "archive":{"prompt.md":{"sha256":digest,"justification":"Required owner input","adjudicate":true}}
        }}}),
    );
    ok(cli(&["batch", "--offline"], &[&ack, &ack_out, &source]));
    let ack_receipt = pin(&ack_out, &id);
    let pass = ok(check(&ack, &ack_out, &source, &ack_receipt));
    assert_eq!(pass["status"], "PRESERVATION_GATE_PASS");
    assert_eq!(pass["static_references_verified"], 0);

    // A declared authority that resolves to zero files is the same scan-nothing
    // case and must not bypass the acknowledgement.
    let empty_dir = lab.dir("empty-authority");
    let nominal = lab.0.join("policy-nominal.json");
    let nominal_out = lab.dir("out-nominal");
    put_json(
        &nominal,
        json!({"workspaces":{(id.clone()):{
            "acknowledge_no_prior_holds":true,
            "reference_authorities":{"directories":[empty_dir]},
            "archive":{"prompt.md":{"sha256":digest,"justification":"Required owner input","adjudicate":true}}
        }}}),
    );
    ok(cli(&["batch", "--offline"], &[&nominal, &nominal_out, &source]));
    let nominal_receipt = pin(&nominal_out, &id);
    denied(
        check(&nominal, &nominal_out, &source, &nominal_receipt),
        "no reference authority files resolved",
    );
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

fn init_commit_repo(dir: &Path, file: &str, body: &[u8]) -> String {
    git_cmd(dir, &["init", "-q"]);
    let target = dir.join(file);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&target, body).unwrap();
    git_cmd(dir, &["-c", "core.autocrlf=false", "add", "--", file]);
    git_cmd(
        dir,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "fixture commit",
        ],
    );
    git_cmd(dir, &["rev-parse", "HEAD"])
}

fn zip_git_object_store(gitdir: &Path, commondir: Option<&Path>, dest_zip: &Path) -> String {
    use std::io::Write;
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts =
        zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let mut add_file = |rel: &str, path: &Path| {
        writer.start_file(rel, opts).unwrap();
        writer.write_all(&fs::read(path).unwrap()).unwrap();
    };
    add_file("HEAD", &gitdir.join("HEAD"));
    let store = commondir.unwrap_or(gitdir);
    if store.join("packed-refs").is_file() {
        add_file("packed-refs", &store.join("packed-refs"));
    }
    for sub in ["refs", "objects"] {
        let root_sub = store.join(sub);
        if !root_sub.is_dir() {
            continue;
        }
        let mut stack = vec![(sub.to_owned(), root_sub)];
        while let Some((prefix, cur)) = stack.pop() {
            let mut items: Vec<_> = fs::read_dir(&cur).unwrap().map(|e| e.unwrap().path()).collect();
            items.sort();
            for p in items {
                let name = p.file_name().unwrap().to_str().unwrap();
                let rel = format!("{prefix}/{name}");
                if p.is_dir() {
                    stack.push((rel, p));
                } else {
                    add_file(&rel, &p);
                }
            }
        }
    }
    let bytes = writer.finish().unwrap().into_inner();
    fs::write(dest_zip, &bytes).unwrap();
    sha(&bytes)
}

#[test]
fn nested_vcs_requires_verified_coverage_and_resolves_in_workspace_gitdir_pointer() {
    let lab = Lab::new();
    let source = lab.dir("source");
    let nested_repo = source.join("nested/repo");
    fs::create_dir_all(&nested_repo).unwrap();
    let repo_head = init_commit_repo(&nested_repo, "lib.rs", b"pub fn nested() -> u32 { 1 }\n");

    // Create a linked worktree inside the same workspace with a relative .git pointer file.
    let wt_dir = source.join("nested/worktree");
    git_cmd(
        &nested_repo,
        &[
            "-c",
            "core.autocrlf=false",
            "worktree",
            "add",
            "-q",
            "-b",
            "wt-branch",
            wt_dir.to_str().unwrap(),
        ],
    );
    fs::write(wt_dir.join("wt.txt"), b"worktree branch note\n").unwrap();
    git_cmd(&wt_dir, &["-c", "core.autocrlf=false", "add", "--", "wt.txt"]);
    git_cmd(
        &wt_dir,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "worktree commit",
        ],
    );
    let wt_head = git_cmd(&wt_dir, &["rev-parse", "HEAD"]);
    // Ensure the .git pointer uses a relative path inside the workspace.
    fs::write(wt_dir.join(".git"), b"gitdir: ../repo/.git/worktrees/worktree\n").unwrap();

    let inv = ok(cli(&["inventory"], &[&source]));
    let entries = inv["entries"].as_array().unwrap();
    assert!(
        entries
            .iter()
            .filter(|e| e["path"].as_str().unwrap().contains(".git"))
            .all(|e| e["filter"] == "vcs"),
        "all .git entries must be classified as vcs, never generated"
    );
    let repos = inv["repositories"].as_array().unwrap();
    assert_eq!(repos.len(), 2);
    let repo_row = repos.iter().find(|r| r["repo"] == "nested/repo").unwrap();
    let wt_row = repos.iter().find(|r| r["repo"] == "nested/worktree").unwrap();
    assert_eq!(repo_row["commit"], repo_head);
    assert_eq!(repo_row["state"], "LOCAL_COMMIT_ONLY");
    assert_eq!(wt_row["commit"], wt_head);
    assert_eq!(wt_row["state"], "LOCAL_COMMIT_ONLY");
    assert_eq!(wt_row["gitdir"], "nested/repo/.git/worktrees/worktree");

    let id = inv["id"].as_str().unwrap();
    let lib_sha = sha(b"pub fn nested() -> u32 { 1 }\n");
    let wt_sha = sha(b"worktree branch note\n");
    let archive_map = json!({
        "nested/repo/lib.rs": {"sha256": lib_sha, "justification": "Nested source file", "adjudicate": true},
        "nested/worktree/wt.txt": {"sha256": wt_sha, "justification": "Worktree note", "adjudicate": true}
    });

    // Without repository coverage, even acknowledge_filters=true fails closed.
    let cfg_uncovered = lab.0.join("uncovered.json");
    let out_uncovered = lab.dir("out-uncovered");
    put_json(
        &cfg_uncovered,
        json!({"workspaces": {(id): {
            "acknowledge_filters": true,
            "acknowledge_no_reference_authorities": true,
            "archive": archive_map
        }}}),
    );
    let run_uncovered = ok(cli(
        &["batch", "--offline"],
        &[&cfg_uncovered, &out_uncovered, &source],
    ));
    assert_eq!(
        run_uncovered["workspaces"][0]["recommendation"],
        "REVIEW_REQUIRED"
    );
    assert!(
        run_uncovered["workspaces"][0]["issues"]
            .to_string()
            .contains("UNCOVERED_VCS_REPOSITORY")
    );
    denied(
        check(&cfg_uncovered, &out_uncovered, &source, &pin(&out_uncovered, id)),
        "UNRESOLVED_PRESERVATION_HOLD",
    );

    // Cover nested/repo with a standalone bare mirror and nested/worktree with an exact object-store archive.
    let mirror = lab.dir("nested-mirror");
    git_cmd(
        &lab.0,
        &[
            "clone",
            "-q",
            "--bare",
            "--no-local",
            nested_repo.to_str().unwrap(),
            mirror.to_str().unwrap(),
        ],
    );
    let store_zip = lab.dir("repo-archives").join("wt-object-store.zip");
    let store_zip_sha = zip_git_object_store(
        &nested_repo.join(".git/worktrees/worktree"),
        Some(&nested_repo.join(".git")),
        &store_zip,
    );
    let cfg_covered = lab.0.join("covered.json");
    let out_covered = lab.dir("out-covered");
    put_json(
        &cfg_covered,
        json!({"workspaces": {(id): {
            "acknowledge_no_reference_authorities": true,
            "acknowledge_no_prior_holds": true,
            "archive": archive_map,
            "repositories": {
                "nested/repo": {
                    "kind": "git_mirror",
                    "git_dir": mirror.canonicalize().unwrap(),
                    "commit": repo_head
                },
                "nested/worktree": {
                    "kind": "object_store_archive",
                    "archive": store_zip.canonicalize().unwrap(),
                    "sha256": store_zip_sha
                }
            }
        }}}),
    );
    let run_covered = ok(cli(
        &["batch", "--offline"],
        &[&cfg_covered, &out_covered, &source],
    ));
    assert_eq!(
        run_covered["workspaces"][0]["recommendation"],
        "READY_FOR_OWNER_REVIEW",
        "issues: {}",
        run_covered["workspaces"][0]["issues"]
    );
    let verdict = ok(check(
        &cfg_covered,
        &out_covered,
        &source,
        &pin(&out_covered, id),
    ));
    assert_eq!(verdict["status"], "PRESERVATION_GATE_PASS");
    assert_eq!(verdict["repositories_verified"], 2);

    // Mutating the external object-store archive breaks verification fail-closed.
    let mut broken_zip = fs::read(&store_zip).unwrap();
    broken_zip[0] ^= 0xff;
    fs::write(&store_zip, broken_zip).unwrap();
    denied(
        check(&cfg_covered, &out_covered, &source, &pin(&out_covered, id)),
        "UNCOVERED_VCS_REPOSITORY",
    );

    // A .git pointer file escaping the workspace is never followed and fails closed.
    let outside = lab.dir("outside-repo");
    init_commit_repo(&outside, "secret.txt", b"outside repository\n");
    let ext_wt = source.join("external-wt");
    fs::create_dir_all(&ext_wt).unwrap();
    fs::write(ext_wt.join(".git"), b"gitdir: ../../outside-repo/.git\n").unwrap();
    let inv_ext = ok(cli(&["inventory"], &[&source]));
    let ext_row = inv_ext["repositories"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["repo"] == "external-wt")
        .unwrap();
    assert_eq!(ext_row["state"], "EXTERNAL_GITDIR");
    assert!(ext_row["commit"].is_null());
}

#[test]
fn unreachable_missing_or_nontraversable_mirror_objects_block_retirement_until_anchored() {
    let lab = Lab::new();
    let source = lab.dir("source");
    let mirror = lab.dir("mirror");
    let out = lab.dir("out");
    let out_unreach = lab.dir("out-unreach");
    let cfg = lab.0.join("policy.json");

    let c1 = init_commit_repo(&source, "spec.md", b"version one\n");
    fs::write(source.join("spec.md"), b"version two\n").unwrap();
    git_cmd(&source, &["-c", "core.autocrlf=false", "add", "--", "spec.md"]);
    git_cmd(
        &source,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "second commit",
        ],
    );
    let c2 = git_cmd(&source, &["rev-parse", "HEAD"]);
    let blob_oid = git_cmd(&source, &["rev-parse", "HEAD:spec.md"]);
    git_cmd(
        &lab.0,
        &[
            "clone",
            "-q",
            "--bare",
            "--no-local",
            source.to_str().unwrap(),
            mirror.to_str().unwrap(),
        ],
    );

    let inv = ok(cli(&["inventory"], &[&source]));
    let id = inv["id"].as_str().unwrap();
    let spec_sha = sha(b"version two\n");
    put_json(
        &cfg,
        json!({"workspaces": {(id): {
            "acknowledge_filters": true,
            "acknowledge_no_reference_authorities": true,
            "acknowledge_no_prior_holds": true,
            "preserved": {(spec_sha.as_str()): {
                "kind": "git",
                "git_dir": mirror.canonicalize().unwrap(),
                "commit": c2,
                "path": "spec.md"
            }}
        }}}),
    );
    let run = ok(cli(&["batch", "--offline"], &[&cfg, &out, &source]));
    assert_eq!(run["workspaces"][0]["recommendation"], "READY_FOR_OWNER_REVIEW");
    let receipt_pin = pin(&out, id);
    assert_eq!(
        ok(check(&cfg, &out, &source, &receipt_pin))["status"],
        "PRESERVATION_GATE_PASS"
    );

    // Delete all refs in the mirror so commit and blob remain in objects/ but are unreachable.
    let refs = git_cmd(&mirror, &["for-each-ref", "--format=%(refname)"]);
    for refname in refs.lines().filter(|l| !l.trim().is_empty()) {
        git_cmd(&mirror, &["update-ref", "-d", refname]);
    }
    denied(
        check(&cfg, &out, &source, &receipt_pin),
        "UNREACHABLE_PRESERVED_OBJECT",
    );
    let unreach_run = ok(cli(&["batch", "--offline"], &[&cfg, &out_unreach, &source]));
    assert_eq!(
        unreach_run["workspaces"][0]["recommendation"],
        "REVIEW_REQUIRED"
    );
    assert!(
        unreach_run["workspaces"][0]["issues"]
            .to_string()
            .contains("UNREACHABLE_PRESERVED_OBJECT")
    );
    // The CLI must not invent any refs while checking.
    assert!(
        git_cmd(&mirror, &["for-each-ref", "--format=%(refname)"])
            .trim()
            .is_empty()
    );

    // Explicitly anchor the commit under a durable ref -> gate passes again.
    git_cmd(&mirror, &["update-ref", "refs/wed/anchored/fixture", &c2]);
    assert_eq!(
        ok(check(&cfg, &out, &source, &receipt_pin))["status"],
        "PRESERVATION_GATE_PASS"
    );

    // Unpack packfiles into loose objects so individual commits/blobs can be removed cleanly.
    let pack_dir = mirror.join("objects/pack");
    if pack_dir.is_dir() {
        let unpack_tmp = lab.dir("packs-tmp");
        let mut packs = Vec::new();
        for entry in fs::read_dir(&pack_dir).unwrap() {
            let p = entry.unwrap().path();
            if p.extension().and_then(|s| s.to_str()) == Some("pack") {
                let dst = unpack_tmp.join(p.file_name().unwrap());
                fs::copy(&p, &dst).unwrap();
                packs.push(dst);
            }
            let mut perms = fs::metadata(&p).unwrap().permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            fs::set_permissions(&p, perms).unwrap();
            fs::remove_file(&p).unwrap();
        }
        for pack in packs {
            let pack_bytes = fs::read(&pack).unwrap();
            let mut child = Command::new("git")
                .current_dir(&mirror)
                .args(["unpack-objects", "-q"])
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            use std::io::Write;
            child
                .stdin
                .take()
                .unwrap()
                .write_all(&pack_bytes)
                .unwrap();
            assert!(child.wait().unwrap().success());
        }
    }

    // Corrupt parent ancestry in the mirror -> non-traversable mirror fails closed.
    let c1_obj = mirror
        .join("objects")
        .join(&c1[..2])
        .join(&c1[2..]);
    let c1_backup = fs::read(&c1_obj).unwrap();
    let mut perms = fs::metadata(&c1_obj).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    fs::set_permissions(&c1_obj, perms).unwrap();
    fs::remove_file(&c1_obj).unwrap();
    denied(
        check(&cfg, &out, &source, &receipt_pin),
        "MIRROR_NOT_TRAVERSABLE",
    );
    fs::write(&c1_obj, &c1_backup).unwrap();

    // Remove the preserved blob object while refs still exist -> missing object fails closed.
    let blob_obj = mirror
        .join("objects")
        .join(&blob_oid[..2])
        .join(&blob_oid[2..]);
    let blob_backup = fs::read(&blob_obj).unwrap();
    let mut perms = fs::metadata(&blob_obj).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    fs::set_permissions(&blob_obj, perms).unwrap();
    fs::remove_file(&blob_obj).unwrap();
    // Unpack/direct missing blob check: rev-list or verify catches it.
    let missing_out = check(&cfg, &out, &source, &receipt_pin);
    assert_eq!(missing_out.status.code(), Some(2));
    let missing_err = String::from_utf8_lossy(&missing_out.stderr);
    assert!(
        missing_err.contains("PRESERVED_OBJECT_MISSING")
            || missing_err.contains("MIRROR_NOT_TRAVERSABLE"),
        "{missing_err}"
    );
    fs::write(&blob_obj, &blob_backup).unwrap();

    // Also remove both ref and commit object to verify distinct PRESERVED_OBJECT_MISSING code.
    git_cmd(&mirror, &["update-ref", "-d", "refs/wed/anchored/fixture"]);
    let c2_obj = mirror
        .join("objects")
        .join(&c2[..2])
        .join(&c2[2..]);
    let mut perms = fs::metadata(&c2_obj).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    fs::set_permissions(&c2_obj, perms).unwrap();
    fs::remove_file(&c2_obj).unwrap();
    denied(
        check(&cfg, &out, &source, &receipt_pin),
        "PRESERVED_OBJECT_MISSING",
    );
}

#[test]
fn held_preservation_cannot_be_silently_superseded_by_later_ready_receipt() {
    let lab = Lab::new();
    let source = lab.dir("source");
    let out_held = lab.dir("out-held");
    let out_ready = lab.dir("out-ready");
    let out_unres = lab.dir("out-unres");
    let out_resolved = lab.dir("out-resolved");
    let cfg_held = lab.0.join("cfg-held.json");
    let cfg_ready = lab.0.join("cfg-ready.json");
    let cfg_unres = lab.0.join("cfg-unres.json");
    let cfg_resolved = lab.0.join("cfg-resolved.json");
    let review_path = lab.0.join("review.json");

    let body = b"material design notes\n";
    let body_sha = sha(body);
    fs::write(source.join("notes.md"), body).unwrap();
    let id = ok(cli(&["identity"], &[&source]))["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Pass 1: produces a held (REVIEW_REQUIRED) receipt.
    put_json(&cfg_held, json!({}));
    let held_run = ok(cli(&["batch", "--offline"], &[&cfg_held, &out_held, &source]));
    assert_eq!(held_run["workspaces"][0]["recommendation"], "REVIEW_REQUIRED");
    let held_receipt_path = out_held.join(".receipts").join(format!("{id}.json"));
    let held_receipt_pin = pin(&out_held, &id);
    denied(
        check(&cfg_held, &out_held, &source, &held_receipt_pin),
        "UNRESOLVED_PRESERVATION_HOLD",
    );

    // Pass 2: a separate READY receipt without recording or resolving the prior hold.
    put_json(
        &cfg_ready,
        json!({"workspaces": {(id.as_str()): {
            "acknowledge_no_reference_authorities": true,
            "archive": {"notes.md": {"sha256": body_sha, "justification": "Exact notes", "adjudicate": true}}
        }}}),
    );
    let ready_run = ok(cli(
        &["batch", "--offline"],
        &[&cfg_ready, &out_ready, &source],
    ));
    assert_eq!(
        ready_run["workspaces"][0]["recommendation"],
        "READY_FOR_OWNER_REVIEW"
    );
    let ready_pin = pin(&out_ready, &id);

    // Controller reports the prior hold as HELD -> retirement-check refuses the later READY receipt.
    let mut rev_held = clear_review(&id, &ready_pin);
    rev_held["prior_holds"] = json!([{
        "hold_id": "HOLD-001",
        "prior_receipt_sha256": held_receipt_pin,
        "state": "HELD"
    }]);
    put_json(&review_path, rev_held);
    denied(
        check_with_review(
            &cfg_ready,
            &out_ready,
            &source,
            &ready_pin,
            &review_path,
            &sha(&fs::read(&review_path).unwrap()),
        ),
        "UNRESOLVED_PRESERVATION_HOLD",
    );

    // Claiming RESOLVED in the dependency review without a hash-bound resolution in config+receipt is refused.
    let resolution_file = lab.dir("resolutions").join("hold-resolution.md");
    let resolution_bytes = b"Owner verified notes.md is archived with exact SHA-256.\n";
    fs::write(&resolution_file, resolution_bytes).unwrap();
    let resolution_sha = sha(resolution_bytes);
    let mut rev_unbacked = clear_review(&id, &ready_pin);
    rev_unbacked["prior_holds"] = json!([{
        "hold_id": "HOLD-001",
        "prior_receipt_sha256": held_receipt_pin,
        "state": "RESOLVED",
        "resolution_evidence_sha256": resolution_sha
    }]);
    put_json(&review_path, rev_unbacked);
    denied(
        check_with_review(
            &cfg_ready,
            &out_ready,
            &source,
            &ready_pin,
            &review_path,
            &sha(&fs::read(&review_path).unwrap()),
        ),
        "UNRESOLVED_PRESERVATION_HOLD",
    );

    // Pass 3: config declares prior_holds without hold_resolutions -> batch stays REVIEW_REQUIRED.
    put_json(
        &cfg_unres,
        json!({"workspaces": {(id.as_str()): {
            "acknowledge_no_reference_authorities": true,
            "archive": {"notes.md": {"sha256": body_sha, "justification": "Exact notes", "adjudicate": true}},
            "prior_holds": [{
                "hold_id": "HOLD-001",
                "receipt_path": held_receipt_path.canonicalize().unwrap(),
                "receipt_sha256": held_receipt_pin,
                "reason": "Prior pass lacked exact preservation"
            }]
        }}}),
    );
    let unres_run = ok(cli(
        &["batch", "--offline"],
        &[&cfg_unres, &out_unres, &source],
    ));
    assert_eq!(unres_run["workspaces"][0]["recommendation"], "REVIEW_REQUIRED");
    assert!(
        unres_run["workspaces"][0]["issues"]
            .to_string()
            .contains("UNRESOLVED_PRESERVATION_HOLD")
    );

    // Pass 4: explicit, recorded, hash-bound resolution in config + receipt + review passes.
    put_json(
        &cfg_resolved,
        json!({"workspaces": {(id.as_str()): {
            "acknowledge_no_reference_authorities": true,
            "archive": {"notes.md": {"sha256": body_sha, "justification": "Exact notes", "adjudicate": true}},
            "prior_holds": [{
                "hold_id": "HOLD-001",
                "receipt_path": held_receipt_path.canonicalize().unwrap(),
                "receipt_sha256": held_receipt_pin,
                "reason": "Prior pass lacked exact preservation"
            }],
            "hold_resolutions": [{
                "hold_id": "HOLD-001",
                "prior_receipt_sha256": held_receipt_pin,
                "evidence_path": resolution_file.canonicalize().unwrap(),
                "evidence_sha256": resolution_sha,
                "rationale": "Exact bytes archived and verified"
            }]
        }}}),
    );
    let res_run = ok(cli(
        &["batch", "--offline"],
        &[&cfg_resolved, &out_resolved, &source],
    ));
    assert_eq!(
        res_run["workspaces"][0]["recommendation"],
        "READY_FOR_OWNER_REVIEW"
    );
    let resolved_pin = pin(&out_resolved, &id);
    let mut rev_resolved = clear_review(&id, &resolved_pin);
    rev_resolved["prior_holds"] = json!([{
        "hold_id": "HOLD-001",
        "prior_receipt_sha256": held_receipt_pin,
        "state": "RESOLVED",
        "resolution_evidence_sha256": resolution_sha
    }]);
    put_json(&review_path, rev_resolved);
    let pass = ok(check_with_review(
        &cfg_resolved,
        &out_resolved,
        &source,
        &resolved_pin,
        &review_path,
        &sha(&fs::read(&review_path).unwrap()),
    ));
    assert_eq!(pass["status"], "PRESERVATION_GATE_PASS");
    assert_eq!(pass["holds_resolved"], 1);

    // Tampering with the resolution evidence file causes refusal.
    fs::write(&resolution_file, b"tampered resolution evidence\n").unwrap();
    denied(
        check_with_review(
            &cfg_resolved,
            &out_resolved,
            &source,
            &resolved_pin,
            &review_path,
            &sha(&fs::read(&review_path).unwrap()),
        ),
        "UNRESOLVED_PRESERVATION_HOLD",
    );

    // Failed/incomplete multi-workspace batch: missing sibling receipt blocks retirement.
    let ws_a = lab.dir("batch-a");
    let ws_b = lab.dir("batch-b");
    let out_inc = lab.dir("out-inc");
    let cfg_inc = lab.0.join("cfg-inc.json");
    fs::write(ws_a.join("a.md"), b"a bytes\n").unwrap();
    fs::write(ws_b.join("b.md"), b"b bytes\n").unwrap();
    let id_a = ok(cli(&["identity"], &[&ws_a]))["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let id_b = ok(cli(&["identity"], &[&ws_b]))["id"]
        .as_str()
        .unwrap()
        .to_owned();
    put_json(
        &cfg_inc,
        json!({"workspaces": {
            (id_a.as_str()): {
                "acknowledge_no_reference_authorities": true,
                "archive": {"a.md": {"sha256": sha(b"a bytes\n"), "justification": "a", "adjudicate": true}}
            },
            (id_b.as_str()): {
                "acknowledge_no_reference_authorities": true,
                "archive": {"b.md": {"sha256": sha(b"b bytes\n"), "justification": "b", "adjudicate": true}}
            }
        }}),
    );
    ok(cli(&["batch", "--offline"], &[&cfg_inc, &out_inc, &ws_a, &ws_b]));
    fs::remove_file(out_inc.join(".receipts").join(format!("{id_b}.json"))).unwrap();
    denied(
        check(&cfg_inc, &out_inc, &ws_a, &pin(&out_inc, &id_a)),
        "UNRESOLVED_PRESERVATION_HOLD",
    );
}

#[test]
fn incomplete_batch_and_manifest_blocking_findings_cannot_pass_retirement_gate() {
    let lab = Lab::new();
    let ws_a = lab.dir("batch-a");
    let ws_b = lab.dir("batch-b");
    let out = lab.dir("out");
    let cfg = lab.0.join("cfg.json");
    let a_bytes = b"workspace a payload\n";
    let b_bytes = b"workspace b payload\n";
    fs::write(ws_a.join("a.md"), a_bytes).unwrap();
    fs::write(ws_b.join("b.md"), b_bytes).unwrap();
    let id_a = ok(cli(&["identity"], &[&ws_a]))["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let id_b = ok(cli(&["identity"], &[&ws_b]))["id"]
        .as_str()
        .unwrap()
        .to_owned();
    put_json(
        &cfg,
        json!({"workspaces": {
            (id_a.as_str()): {
                "acknowledge_no_reference_authorities": true,
                "acknowledge_no_prior_holds": true,
                "archive": {"a.md": {"sha256": sha(a_bytes), "justification": "Exact a", "adjudicate": true}}
            },
            (id_b.as_str()): {
                "acknowledge_no_reference_authorities": true,
                "acknowledge_no_prior_holds": true,
                "archive": {"b.md": {"sha256": sha(b_bytes), "justification": "Exact b", "adjudicate": true}}
            }
        }}),
    );
    ok(cli(&["batch", "--offline"], &[&cfg, &out, &ws_a, &ws_b]));

    // 1. Missing sibling completion receipt (incomplete/failed batch) must block retirement.
    let sibling_receipt = out.join(".receipts").join(format!("{id_b}.json"));
    let sibling_backup = fs::read(&sibling_receipt).unwrap();
    fs::remove_file(&sibling_receipt).unwrap();
    denied(
        check(&cfg, &out, &ws_a, &pin(&out, &id_a)),
        "UNRESOLVED_PRESERVATION_HOLD",
    );
    fs::write(&sibling_receipt, sibling_backup).unwrap();

    // 2. Non-empty blocking_findings in MANIFEST.json (even re-pinned) must block retirement.
    let manifest_path = out.join(&id_a).join("MANIFEST.json");
    let receipt_path = out.join(".receipts").join(format!("{id_a}.json"));
    let mut manifest: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    manifest["blocking_findings"] = json!(["unresolved prior hold"]);
    put_json(&manifest_path, manifest);
    let m_bytes = fs::read(&manifest_path).unwrap();
    let mut r_doc: Value = serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    r_doc["artifacts"]["MANIFEST.json"]["logical_bytes"] = m_bytes.len().into();
    r_doc["artifacts"]["MANIFEST.json"]["sha256"] = sha(&m_bytes).into();
    put_json(&receipt_path, r_doc);
    denied(
        check(&cfg, &out, &ws_a, &pin(&out, &id_a)),
        "UNRESOLVED_PRESERVATION_HOLD",
    );
}

#[test]
fn missing_completion_receipt_errors_clearly_and_manifest_recovery_verifies_without_fabricating() {
    let lab = Lab::new();
    let source = lab.dir("source");
    let mirror = lab.dir("mirror");
    let out = lab.dir("out");
    let restore = lab.dir("restore");
    let cfg = lab.0.join("policy.json");

    let tracked_bytes = b"git preserved artifact\n";
    let archived_bytes = b"zip archived artifact\n";
    let commit = init_commit_repo(&source, "tracked.txt", tracked_bytes);
    fs::write(source.join("archived.txt"), archived_bytes).unwrap();
    git_cmd(
        &lab.0,
        &[
            "clone",
            "-q",
            "--bare",
            "--no-local",
            source.to_str().unwrap(),
            mirror.to_str().unwrap(),
        ],
    );

    let inv = ok(cli(&["inventory"], &[&source]));
    let id = inv["id"].as_str().unwrap().to_owned();
    let tracked_sha = sha(tracked_bytes);
    let archived_sha = sha(archived_bytes);
    put_json(
        &cfg,
        json!({"workspaces": {(id.as_str()): {
            "acknowledge_filters": true,
            "acknowledge_no_reference_authorities": true,
            "acknowledge_no_prior_holds": true,
            "preserved": {(tracked_sha.as_str()): {
                "kind": "git",
                "git_dir": mirror.canonicalize().unwrap(),
                "commit": commit,
                "path": "tracked.txt"
            }},
            "archive": {
                "archived.txt": {"sha256": archived_sha, "justification": "Exact bytes needed", "adjudicate": true}
            }
        }}}),
    );

    let run = ok(cli(&["batch", "--offline"], &[&cfg, &out, &source]));
    let ws_row = &run["workspaces"][0];
    assert_eq!(ws_row["recommendation"], "READY_FOR_OWNER_REVIEW");
    let receipt_pin = pin(&out, &id);
    assert_eq!(ws_row["receipt"]["sha256"], receipt_pin);
    assert_eq!(ws_row["receipt"]["path"], format!(".receipts/{id}.json"));

    let verdict = ok(check(&cfg, &out, &source, &receipt_pin));
    assert_eq!(verdict["status"], "PRESERVATION_GATE_PASS");
    assert_eq!(verdict["recovery_inputs"]["receipt_sha256"], receipt_pin);
    let manifest_path = out.join(&id).join("MANIFEST.json");
    let manifest_pin = sha(&fs::read(&manifest_path).unwrap());
    assert_eq!(verdict["recovery_inputs"]["manifest_sha256"], manifest_pin);

    // Delete source and delete the completion receipt to simulate missing receipt incident.
    fs::remove_dir_all(&source).unwrap();
    let receipt_file = out.join(".receipts").join(format!("{id}.json"));
    fs::remove_file(&receipt_file).unwrap();

    denied(
        recovery("list", &out, &id, &receipt_pin, &[]),
        "MISSING_COMPLETION_RECEIPT",
    );
    denied(
        recovery("verify", &out, &id, &receipt_pin, &[Path::new(&archived_sha)]),
        "MISSING_COMPLETION_RECEIPT",
    );

    // Manifest-based recovery lists, verifies, and restores without fabricating a receipt.
    let listed = ok(cli(
        &["recover", "manifest-list"],
        &[&manifest_path, Path::new(&manifest_pin)],
    ));
    assert_eq!(listed["receipt_present"], false);
    assert_eq!(listed["source"], "MANIFEST_ONLY");
    assert_eq!(listed["records"].as_array().unwrap().len(), 2);
    assert!(!receipt_file.exists());

    for (digest, expected_bytes, name) in [
        (&archived_sha, &archived_bytes[..], "archived.txt"),
        (&tracked_sha, &tracked_bytes[..], "tracked.txt"),
    ] {
        let verified = ok(cli(
            &["recover", "manifest-verify"],
            &[&manifest_path, Path::new(&manifest_pin), Path::new(digest)],
        ));
        assert_eq!(verified["status"], "VERIFIED");
        assert_eq!(verified["receipt_present"], false);

        let dst = restore.join(name);
        let restored = ok(cli(
            &["recover", "manifest-restore"],
            &[
                &manifest_path,
                Path::new(&manifest_pin),
                Path::new(digest),
                &dst,
            ],
        ));
        assert_eq!(restored["status"], "RESTORED");
        assert_eq!(restored["receipt_present"], false);
        assert_eq!(fs::read(&dst).unwrap(), expected_bytes);
        assert_eq!(sha(&fs::read(&dst).unwrap()), *digest);
    }
    assert!(!receipt_file.exists(), "manifest recovery must never fabricate a receipt");

    // Wrong manifest digest fails closed.
    let wrong_pin = "0".repeat(64);
    denied(
        cli(
            &["recover", "manifest-list"],
            &[&manifest_path, Path::new(&wrong_pin)],
        ),
        "manifest digest mismatch",
    );

    // Corrupted archive fails manifest-restore and leaves no destination file.
    let zip_path = out.join(&id).join("ESSENTIAL.zip");
    let mut damaged = fs::read(&zip_path).unwrap();
    let last = damaged.len() - 1;
    damaged[last] ^= 0xff;
    fs::write(&zip_path, damaged).unwrap();
    let bad_dst = restore.join("corrupted.txt");
    let r = cli(
        &["recover", "manifest-restore"],
        &[
            &manifest_path,
            Path::new(&manifest_pin),
            Path::new(&archived_sha),
            &bad_dst,
        ],
    );
    assert_eq!(r.status.code(), Some(2));
    assert!(!bad_dst.exists());
}

#[test]
fn empty_prior_holds_require_explicit_acknowledgement_and_ack_never_suppresses_holds() {
    let lab = Lab::new();
    let source = lab.dir("source");
    let out_no_ack = lab.dir("out-no-ack");
    let out_ack = lab.dir("out-ack");
    let out_held = lab.dir("out-held");
    let out_ack_with_hold = lab.dir("out-ack-with-hold");
    let cfg_no_ack = lab.0.join("no-ack.json");
    let cfg_ack = lab.0.join("ack.json");
    let cfg_held = lab.0.join("held.json");
    let cfg_ack_with_hold = lab.0.join("ack-with-hold.json");
    let review_path = lab.0.join("review.json");

    let body = b"explicit hold acknowledgement check\n";
    let body_sha = sha(body);
    fs::write(source.join("note.md"), body).unwrap();
    let id = ok(cli(&["identity"], &[&source]))["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Bullet 1: no prior holds declared and no acknowledgement -> fail closed with PRIOR_HOLDS_UNACKNOWLEDGED.
    put_json(
        &cfg_no_ack,
        json!({"workspaces": {(id.as_str()): {
            "acknowledge_no_reference_authorities": true,
            "archive": {"note.md": {"sha256": body_sha, "justification": "Exact note", "adjudicate": true}}
        }}}),
    );
    let run_no_ack = ok(cli(&["batch", "--offline"], &[&cfg_no_ack, &out_no_ack, &source]));
    assert_eq!(
        run_no_ack["workspaces"][0]["recommendation"],
        "READY_FOR_OWNER_REVIEW"
    );
    let pin_no_ack = pin(&out_no_ack, &id);
    denied(
        check(&cfg_no_ack, &out_no_ack, &source, &pin_no_ack),
        "PRIOR_HOLDS_UNACKNOWLEDGED",
    );

    // Bullet 2: acknowledge_no_prior_holds = true and no holds -> pass.
    put_json(
        &cfg_ack,
        json!({"workspaces": {(id.as_str()): {
            "acknowledge_no_reference_authorities": true,
            "acknowledge_no_prior_holds": true,
            "archive": {"note.md": {"sha256": body_sha, "justification": "Exact note", "adjudicate": true}}
        }}}),
    );
    let run_ack = ok(cli(&["batch", "--offline"], &[&cfg_ack, &out_ack, &source]));
    assert_eq!(
        run_ack["workspaces"][0]["recommendation"],
        "READY_FOR_OWNER_REVIEW"
    );
    let pin_ack = pin(&out_ack, &id);
    let pass = ok(check(&cfg_ack, &out_ack, &source, &pin_ack));
    assert_eq!(pass["status"], "PRESERVATION_GATE_PASS");
    assert_eq!(pass["holds_resolved"], 0);

    // Produce a prior held receipt to test Bullets 3 & 4.
    put_json(&cfg_held, json!({}));
    let run_held = ok(cli(&["batch", "--offline"], &[&cfg_held, &out_held, &source]));
    assert_eq!(run_held["workspaces"][0]["recommendation"], "REVIEW_REQUIRED");
    let held_receipt_path = out_held.join(".receipts").join(format!("{id}.json"));
    let held_receipt_pin = pin(&out_held, &id);

    // Bullet 4a: acknowledge_no_prior_holds = true MUST NOT suppress a HELD entry in dependency-review/2.
    let mut rev_held = clear_review(&id, &pin_ack);
    rev_held["prior_holds"] = json!([{
        "hold_id": "HOLD-F2-1",
        "prior_receipt_sha256": held_receipt_pin,
        "state": "HELD"
    }]);
    put_json(&review_path, rev_held);
    denied(
        check_with_review(
            &cfg_ack,
            &out_ack,
            &source,
            &pin_ack,
            &review_path,
            &sha(&fs::read(&review_path).unwrap()),
        ),
        "UNRESOLVED_PRESERVATION_HOLD",
    );

    // Bullet 4b: acknowledge_no_prior_holds = true MUST NOT suppress an unbacked RESOLVED claim in dependency-review/2.
    let mut rev_unbacked = clear_review(&id, &pin_ack);
    rev_unbacked["prior_holds"] = json!([{
        "hold_id": "HOLD-F2-1",
        "prior_receipt_sha256": held_receipt_pin,
        "state": "RESOLVED",
        "resolution_evidence_sha256": "a".repeat(64)
    }]);
    put_json(&review_path, rev_unbacked);
    denied(
        check_with_review(
            &cfg_ack,
            &out_ack,
            &source,
            &pin_ack,
            &review_path,
            &sha(&fs::read(&review_path).unwrap()),
        ),
        "UNRESOLVED_PRESERVATION_HOLD",
    );

    // Bullet 3 & 4c: acknowledge_no_prior_holds = true MUST NOT suppress a declared config prior_holds without hash-bound resolution.
    put_json(
        &cfg_ack_with_hold,
        json!({"workspaces": {(id.as_str()): {
            "acknowledge_no_reference_authorities": true,
            "acknowledge_no_prior_holds": true,
            "archive": {"note.md": {"sha256": body_sha, "justification": "Exact note", "adjudicate": true}},
            "prior_holds": [{
                "hold_id": "HOLD-F2-1",
                "receipt_path": held_receipt_path.canonicalize().unwrap(),
                "receipt_sha256": held_receipt_pin,
                "reason": "Prior pass held"
            }]
        }}}),
    );
    let run_ack_hold = ok(cli(
        &["batch", "--offline"],
        &[&cfg_ack_with_hold, &out_ack_with_hold, &source],
    ));
    assert_eq!(
        run_ack_hold["workspaces"][0]["recommendation"],
        "REVIEW_REQUIRED"
    );
    assert!(
        run_ack_hold["workspaces"][0]["issues"]
            .to_string()
            .contains("UNRESOLVED_PRESERVATION_HOLD")
    );
    denied(
        check(
            &cfg_ack_with_hold,
            &out_ack_with_hold,
            &source,
            &pin(&out_ack_with_hold, &id),
        ),
        "UNRESOLVED_PRESERVATION_HOLD",
    );
}

#[test]
fn multi_record_single_mirror_aggregation_separates_reachable_from_unreachable() {
    let lab = Lab::new();
    let source = lab.dir("source");
    let mirror = lab.dir("mirror");
    let out_ok = lab.dir("out-ok");
    let out_mixed = lab.dir("out-mixed");
    let cfg = lab.0.join("policy.json");

    // Create two distinct commits on two branches in the same mirror.
    let f1 = b"first preserved record\n";
    let f2 = b"second preserved record\n";
    let c1 = init_commit_repo(&source, "one.txt", f1);
    git_cmd(&source, &["checkout", "-q", "-b", "branch-two"]);
    fs::write(source.join("two.txt"), f2).unwrap();
    git_cmd(&source, &["-c", "core.autocrlf=false", "add", "--", "two.txt"]);
    git_cmd(
        &source,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "second branch commit",
        ],
    );
    let c2 = git_cmd(&source, &["rev-parse", "HEAD"]);
    git_cmd(
        &lab.0,
        &[
            "clone",
            "-q",
            "--bare",
            "--no-local",
            source.to_str().unwrap(),
            mirror.to_str().unwrap(),
        ],
    );

    let id = ok(cli(&["identity"], &[&source]))["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let sha1 = sha(f1);
    let sha2 = sha(f2);
    put_json(
        &cfg,
        json!({"workspaces": {(id.as_str()): {
            "acknowledge_no_reference_authorities": true,
            "acknowledge_no_prior_holds": true,
            "preserved": {
                (sha1.as_str()): {
                    "kind": "git",
                    "git_dir": mirror.canonicalize().unwrap(),
                    "commit": c1,
                    "path": "one.txt"
                },
                (sha2.as_str()): {
                    "kind": "git",
                    "git_dir": mirror.canonicalize().unwrap(),
                    "commit": c2,
                    "path": "two.txt"
                }
            }
        }}}),
    );

    // Both commits reachable in one mirror -> batch READY + retirement-check PASS.
    let run_ok = ok(cli(&["batch", "--offline"], &[&cfg, &out_ok, &source]));
    assert_eq!(run_ok["workspaces"][0]["recommendation"], "READY_FOR_OWNER_REVIEW");
    let verdict = ok(check(&cfg, &out_ok, &source, &pin(&out_ok, &id)));
    assert_eq!(verdict["status"], "PRESERVATION_GATE_PASS");
    assert_eq!(verdict["exact_records_verified"], 2);
    assert_eq!(verdict["repositories_verified"], 1);

    // Delete branch-two ref so c2 is unreachable while c1 stays reachable via the default branch.
    git_cmd(&mirror, &["update-ref", "-d", "refs/heads/branch-two"]);
    let run_mixed = ok(cli(&["batch", "--offline"], &[&cfg, &out_mixed, &source]));
    assert_eq!(run_mixed["workspaces"][0]["recommendation"], "REVIEW_REQUIRED");
    let issues_str = run_mixed["workspaces"][0]["issues"].to_string();
    assert!(issues_str.contains("UNREACHABLE_PRESERVED_OBJECT"), "{issues_str}");
    // Verify the reachable record (one.txt) was still resolved while the unreachable one (two.txt) stayed UNKNOWN.
    let manifest: Value = serde_json::from_slice(
        &fs::read(out_mixed.join(&id).join("MANIFEST.json")).unwrap(),
    )
    .unwrap();
    let recs = manifest["records"].as_array().unwrap();
    let rec_one = recs.iter().find(|r| r["sha256"] == sha1).unwrap();
    let rec_two = recs.iter().find(|r| r["sha256"] == sha2).unwrap();
    assert_eq!(rec_one["decision"], "REDUNDANT");
    assert_eq!(rec_two["decision"], "UNKNOWN");
}

#[test]
fn a_workspace_larger_than_the_old_fixed_caps_is_preserved_as_one_package() {
    let lab = Lab::new();
    let source = lab.dir("source");
    let out = lab.dir("out");
    let cfg = lab.0.join("policy.json");
    // Over the former 1,024-entry policy cap and the former 4,096-record cap.
    let count = 4_200usize;
    let mut reviewed = serde_json::Map::new();
    for i in 0..count {
        let bytes = format!("unique content {i}\n");
        fs::write(source.join(format!("f{i:05}.txt")), &bytes).unwrap();
        if i == 0 {
            continue;
        }
        reviewed.insert(
            sha(bytes.as_bytes()),
            json!({"kind":"immaterial","rationale":"generated probe content, no evidence value"}),
        );
    }
    let identity = ok(cli(&["identity"], &[&source]));
    let id = identity["id"].as_str().unwrap();
    put_json(
        &cfg,
        json!({"workspaces":{(id):{
            "archive":{"f00000.txt":{"sha256":sha(b"unique content 0\n"),"justification":"exact bytes required for the large-package probe","adjudicate":true}},
            "reviewed":reviewed,
            "acknowledge_filters":true,
            "acknowledge_no_prior_holds":true,
            "acknowledge_no_reference_authorities":true,
        }}}),
    );
    let run = ok(cli(&["batch", "--offline"], &[&cfg, &out, &source]));
    assert_eq!(
        run["workspaces"][0]["recommendation"],
        "READY_FOR_OWNER_REVIEW"
    );
    let manifest: Value =
        serde_json::from_slice(&fs::read(out.join(id).join("MANIFEST.json")).unwrap()).unwrap();
    assert_eq!(manifest["records"].as_array().unwrap().len(), count);
    // Re-running the same output resumes from the completion receipt instead of
    // refusing it: the receipt is a self-produced artifact, not peer input.
    let again = ok(cli(&["batch", "--offline"], &[&cfg, &out, &source]));
    assert_eq!(again["workspaces"][0]["resumed"], true);
    let receipt_pin = pin(&out, id);
    ok(check(&cfg, &out, &source, &receipt_pin));
}
