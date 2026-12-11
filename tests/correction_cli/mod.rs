use super::*;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read, Write};

fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn load(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
fn receipt(out: &Path, id: &str) -> PathBuf {
    out.join(".receipts").join(format!("{id}.json"))
}

#[test]
fn completion_indexes_require_backing_preservation() {
    let lab = Lab::new();
    let a = lab.dir("a");
    let b = lab.dir("b");
    let clean = lab.dir("clean");
    let fake_archive = lab.dir("fake_archive");
    let fake_finding = lab.dir("fake_finding");
    let cfg = lab.0.join("policy.json");
    let archive_cfg = lab.0.join("archive-policy.json");
    fs::write(a.join("original.md"), b"Unrelated local knowledge.\n").unwrap();
    fs::write(b.join("result.md"), b"not yet complete\n").unwrap();
    let target = b"The current result.\n";
    let hash = digest(target);
    let id_a = ok(cli(&["identity"], &[&a]))["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let id_b = ok(cli(&["identity"], &[&b]))["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let finding = "A second distinct finding, not in A.";
    put_json(
        &cfg,
        json!({"workspaces":{(id_b.as_str()):{
            "share":{"result.md":{"sha256":hash}},
            "reviewed":{(hash.as_str()):{"kind":"distilled","finding":finding}}
        }}}),
    );
    put_json(
        &archive_cfg,
        json!({"workspaces":{(id_b.as_str()):{
            "share":{"result.md":{"sha256":hash}}
        }}}),
    );
    for (out, config, expected) in [
        (&clean, &cfg, "review pin does not match inventory"),
        (&fake_finding, &cfg, "review pin does not match inventory"),
        (
            &fake_archive,
            &archive_cfg,
            "share allowlist digest or filter mismatch",
        ),
    ] {
        denied(
            cli(&["batch", "--offline"], &[config, out, &a, &b]),
            expected,
        );
        assert!(!receipt(out, &id_b).exists());
    }
    fs::write(b.join("result.md"), target).unwrap();
    let preceding = clean.join(&id_a).join("MANIFEST.json");
    let before = fs::read(&preceding).unwrap();
    let control = ok(cli(&["batch", "--offline"], &[&cfg, &clean, &a, &b]));
    assert_eq!(control["workspaces"][0]["resumed"], true);
    assert_eq!(control["workspaces"][1]["resumed"], false);
    assert!(clean.join(&id_b).join("SUMMARY.md").is_file());
    assert_eq!(fs::read(preceding).unwrap(), before);
    let mut observations = Vec::new();
    for (out, config, field, data) in [
        (
            &fake_archive,
            &archive_cfg,
            "coverage_index",
            json!({(hash):{"kind":"batch_archive","workspace":id_a,"path":"absent.md"}}),
        ),
        (
            &fake_finding,
            &cfg,
            "finding_index",
            json!({(digest(finding.as_bytes())):"E00001"}),
        ),
    ] {
        let path = receipt(out, &id_a);
        let mut saved = load(&path);
        assert!(saved[field].as_object().unwrap().is_empty());
        saved[field] = data;
        put_json(&path, saved);
        assert!(!out.join(&id_a).join("ESSENTIAL.zip").exists());
        assert_eq!(
            fs::read(out.join(&id_a).join("MANIFEST.json")).unwrap(),
            before
        );
        let r = cli(&["batch", "--offline"], &[config, out, &a, &b]);
        observations.push((
            field,
            r.status.code(),
            receipt(out, &id_b).exists(),
            r.stdout.is_empty()
                && String::from_utf8_lossy(&r.stderr)
                    .contains("completion receipt indexes do not match verified preservation"),
        ));
    }
    assert_eq!(
        observations,
        [
            ("coverage_index", Some(2), false, true),
            ("finding_index", Some(2), false, true)
        ]
    );
}

#[test]
fn emptied_vault_pin_set_does_not_bypass_resume_verification() {
    let lab = Lab::new();
    let src = lab.dir("a");
    let out = lab.dir("out");
    let vault = lab.dir("vault");
    let cfg = lab.0.join("policy.json");
    let path = vault.join("canonical.md");
    let original = b"Durable current decision.\n";
    let source = b"Prior decision.\n";
    fs::write(&path, original).unwrap();
    fs::write(src.join("old.md"), source).unwrap();
    let id = ok(cli(&["identity"], &[&src]))["id"]
        .as_str()
        .unwrap()
        .to_owned();
    put_json(
        &cfg,
        json!({"workspaces":{(id.as_str()):{"preserved":{(digest(source)):{
            "kind":"vault","record":path.canonicalize().unwrap(),"record_sha256":digest(original),
            "relation":"superseded","rationale":"Owner confirmed the canonical note supersedes the old decision."
        }}}}}),
    );
    let r = ok(cli(&["batch", "--offline"], &[&cfg, &out, &src]));
    assert_eq!(
        r["workspaces"][0]["recommendation"],
        "READY_FOR_OWNER_REVIEW"
    );
    let r = ok(cli(&["batch", "--offline"], &[&cfg, &out, &src]));
    assert_eq!(r["workspaces"][0]["resumed"], true);
    let proof = receipt(&out, &id);
    let mut forged = load(&proof);
    assert_eq!(forged["verified_pins"], json!([digest(source)]));
    forged["verified_pins"] = json!([]);
    put_json(&proof, forged);
    fs::write(&path, b"The pinned note has changed.\n").unwrap();
    let output = cli(&["batch", "--offline"], &[&cfg, &out, &src]);
    assert_eq!(output.status.code(), Some(2));
    denied(output, "completed preservation reference changed");
}

#[test]
fn regression_rejects_unowned_output_before_touching_it() {
    let lab = Lab::new();
    let src = lab.dir("source");
    let cfg = lab.0.join("policy.json");
    fs::write(src.join("proof.md"), b"Must not be written to.\n").unwrap();
    fs::write(&cfg, b"{}").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_evidence-distill"))
        .args(["regression", "--live"])
        .arg(&cfg)
        .arg(&src)
        .env("OPENROUTER_API_KEY", "SYNTHETIC_KEY_A")
        .output()
        .unwrap();
    denied(output, "new output directory must be empty");
    let observed = fs::read_dir(&src)
        .unwrap()
        .map(|p| p.unwrap().file_name().to_string_lossy().into_owned())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        observed,
        std::collections::BTreeSet::from(["proof.md".into()])
    );
    assert_eq!(
        fs::read(src.join("proof.md")).unwrap(),
        b"Must not be written to.\n"
    );
}

#[test]
fn explicit_digest_pinned_evidence_zip_is_preserved_as_one_opaque_member() {
    let lab = Lab::new();
    let src = lab.dir("source");
    let out = lab.dir("out");
    let cfg = lab.0.join("policy.json");
    let mut nested = zip::ZipWriter::new(Cursor::new(Vec::new()));
    nested
        .start_file(
            "evidence.txt",
            zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored),
        )
        .unwrap();
    nested
        .write_all(b"Indispensable exact evidence.\n")
        .unwrap();
    let original = nested.finish().unwrap().into_inner();
    fs::write(src.join("selected.zip"), &original).unwrap();
    let id = ok(cli(&["identity"], &[&src]))["id"]
        .as_str()
        .unwrap()
        .to_owned();
    put_json(
        &cfg,
        json!({"workspaces":{(id.as_str()):{"archive":{"selected.zip":{
            "sha256":digest(&original),"justification":"Owner verified these exact bytes preserve a material historical counterexample."
        }}}}}),
    );
    let result = ok(cli(&["batch", "--offline"], &[&cfg, &out, &src]));
    let row = &result["workspaces"][0];
    assert_eq!(
        row["recommendation"], "REVIEW_REQUIRED",
        "archiving does not reset the UNKNOWN label"
    );
    let path = out.join(&id).join("ESSENTIAL.zip");
    assert!(path.is_file(), "archive decision: {}", row["issues"]);
    let mut zip = zip::ZipArchive::new(fs::File::open(&path).unwrap()).unwrap();
    assert_eq!(zip.len(), 1);
    let mut actual = Vec::new();
    zip.by_name("selected.zip")
        .unwrap()
        .read_to_end(&mut actual)
        .unwrap();
    assert_eq!(actual, original);
    assert_eq!(fs::read(src.join("selected.zip")).unwrap(), original);
    drop(zip);
    let resumed = ok(cli(&["batch", "--offline"], &[&cfg, &out, &src]));
    assert_eq!(resumed["workspaces"][0]["resumed"], true);

    // Artifact hash consistency alone is not source preservation. Change a
    // byte and update the outer receipt's artifact hash, but not the source pin.
    let mut changed = original.clone();
    changed[0] ^= 1;
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .start_file(
            "selected.zip",
            zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored),
        )
        .unwrap();
    writer.write_all(&changed).unwrap();
    let substitute = writer.finish().unwrap().into_inner();
    assert_eq!(
        substitute.len(),
        fs::metadata(&path).unwrap().len() as usize
    );
    fs::write(&path, &substitute).unwrap();
    let receipt_path = receipt(&out, &id);
    let mut saved = load(&receipt_path);
    saved["artifacts"]["ESSENTIAL.zip"]["sha256"] = digest(&substitute).into();
    put_json(&receipt_path, saved);
    denied(
        cli(&["batch", "--offline"], &[&cfg, &out, &src]),
        "completion ZIP member bytes mismatch",
    );
    assert_eq!(fs::read(src.join("selected.zip")).unwrap(), original);
}
