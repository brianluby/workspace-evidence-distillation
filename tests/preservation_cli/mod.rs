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
        json!({"workspaces":{(id):{"operational_dependencies_reviewed":true,"acknowledge_no_reference_authorities":true,"preserved":{(digest.as_str()):{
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
        json!({"workspaces":{(id.clone()):{"acknowledge_no_reference_authorities":true}}}),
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
            "acknowledge_no_reference_authorities":true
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
        json!({"workspaces":{(b):{"operational_dependencies_reviewed":true,"acknowledge_no_reference_authorities":true},(a):{"acknowledge_no_reference_authorities":true,"archive":{"first.md":{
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
        json!({"workspaces":{(id):{"acknowledge_no_reference_authorities":true,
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
        json!({"workspaces":{(id.clone()):{"archive":{"prompt.md":{"sha256":digest,"justification":"Required owner input","adjudicate":true}}}}}),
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
