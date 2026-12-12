use super::*;
use serde_json::json;
use sha2::{Digest, Sha256};

fn sha(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn assert_status_separation(report: &Value) {
    assert_eq!(report["schema"], "wed-unit-report/1");
    assert_eq!(report["preservation"]["status"], "NOT_EVALUATED");
    assert_eq!(report["retirement"]["status"], "NOT_EVALUATED");
    assert_ne!(report["disposition"], "PRESERVED_COMPLETE");

    // Zero boolean verdict fields at top-level or in any status section.
    for key in ["completeness", "preservation", "retirement"] {
        let obj = report[key].as_object().unwrap();
        for (field, val) in obj {
            assert!(
                !val.is_boolean(),
                "boolean verdict key forbidden: {key}.{field}"
            );
        }
    }
    for (field, val) in report.as_object().unwrap() {
        assert!(
            !val.is_boolean(),
            "boolean top-level key forbidden: {field}"
        );
    }
}

#[test]
fn unit_check_covers_every_completeness_status_with_strict_separation() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");

    let req_bytes = b"{\"score\":0.95}\n";
    let opt_bytes = b"optional notes\n";
    fs::write(src.join("report.json"), req_bytes).unwrap();
    fs::write(src.join("notes.md"), opt_bytes).unwrap();

    // 1. UNVERIFIABLE (absent manifest)
    let absent = ok(cli(&["unit-check"], &[&src]));
    assert_status_separation(&absent);
    assert_eq!(absent["manifest_source"], "absent");
    assert_eq!(absent["completeness"]["status"], "UNVERIFIABLE");
    assert_eq!(
        absent["completeness"]["required_members_status"],
        "NOT_EVALUATED"
    );
    assert_eq!(absent["disposition"], "UNVERIFIABLE_RETAIN");

    // Explicit --manifest missing must fail closed (exit 2)
    denied(
        cli(&["unit-check", "--manifest"], &[&manifest_path, &src]),
        "",
    );

    // 2. COMPLETE -> COMPLETE_UNEVALUATED
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "unit-sep-test",
            "kind": "benchmark",
            "extras_policy": "forbid_candidates",
            "members": {
                "report.json": {
                    "role": "report",
                    "required": true,
                    "digest": sha(req_bytes),
                    "logical_bytes": req_bytes.len()
                },
                "notes.md": {
                    "role": "notes",
                    "required": false,
                    "digest": sha(opt_bytes),
                    "logical_bytes": opt_bytes.len()
                }
            }
        }),
    );
    let complete = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&complete);
    assert_eq!(complete["completeness"]["status"], "COMPLETE");
    assert_eq!(
        complete["completeness"]["required_members_status"],
        "ALL_REQUIRED_VERIFIED"
    );
    assert_eq!(complete["completeness"]["members_verified"], 2);
    assert_eq!(complete["disposition"], "COMPLETE_UNEVALUATED");

    // 3. COMPLETE_MISSING_OPTIONAL -> RETAINED_INCOMPLETE while required members stay verified
    fs::remove_file(src.join("notes.md")).unwrap();
    let missing_opt = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&missing_opt);
    assert_eq!(
        missing_opt["completeness"]["status"],
        "COMPLETE_MISSING_OPTIONAL"
    );
    assert_eq!(
        missing_opt["completeness"]["required_members_status"],
        "ALL_REQUIRED_VERIFIED"
    );
    assert_eq!(missing_opt["completeness"]["required_total"], 1);
    assert_eq!(missing_opt["completeness"]["required_verified"], 1);
    assert_eq!(missing_opt["completeness"]["required_failed"], 0);
    assert_eq!(missing_opt["completeness"]["optional_missing"], 1);
    assert_eq!(missing_opt["completeness"]["members_verified"], 1);
    assert_eq!(missing_opt["disposition"], "RETAINED_INCOMPLETE");

    // Restore notes.md, then add undeclared candidate -> INCOMPLETE_UNDECLARED_EXTRAS
    fs::write(src.join("notes.md"), opt_bytes).unwrap();
    fs::write(src.join("stray.md"), b"undeclared\n").unwrap();
    let extras = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&extras);
    assert_eq!(
        extras["completeness"]["status"],
        "INCOMPLETE_UNDECLARED_EXTRAS"
    );
    assert_eq!(extras["completeness"]["members_verified"], 2);
    assert_eq!(extras["completeness"]["unlisted_candidate_count"], 1);
    assert_eq!(extras["disposition"], "RETAINED_INCOMPLETE");
    fs::remove_file(src.join("stray.md")).unwrap();

    // 5. INCOMPLETE_MISSING_REQUIRED (add second required file so members_verified > 0)
    let answer_bytes = b"{\"answer\":42}\n";
    fs::write(src.join("answer.json"), answer_bytes).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "unit-sep-test",
            "kind": "benchmark",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(req_bytes) },
                "answer.json": { "role": "answer", "required": true, "digest": sha(answer_bytes) },
                "notes.md": { "role": "notes", "required": false, "digest": sha(opt_bytes) }
            }
        }),
    );
    fs::remove_file(src.join("answer.json")).unwrap();
    let missing_req = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&missing_req);
    assert_eq!(
        missing_req["completeness"]["status"],
        "INCOMPLETE_MISSING_REQUIRED"
    );
    assert_eq!(
        missing_req["completeness"]["required_members_status"],
        "REQUIRED_INCOMPLETE"
    );
    assert_eq!(missing_req["completeness"]["members_verified"], 2);
    assert_eq!(missing_req["disposition"], "RETAINED_INCOMPLETE");
    let missing_row = missing_req["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["path"] == "answer.json")
        .unwrap();
    assert_eq!(missing_row["role"], "answer");
    assert_eq!(missing_row["reason"], "MISSING_REQUIRED_MEMBER");

    // 6. BROKEN_REF (directory at declared member path)
    fs::create_dir(src.join("answer.json")).unwrap();
    let broken = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&broken);
    assert_eq!(broken["completeness"]["status"], "BROKEN_REF");
    assert_eq!(broken["completeness"]["members_verified"], 2);
    assert_eq!(broken["disposition"], "RETAINED_INCOMPLETE");
    let broken_row = broken["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["path"] == "answer.json")
        .unwrap();
    assert_eq!(broken_row["reason"], "UNRESOLVABLE_REF");
}

#[test]
fn hash_size_mismatch_optional_drift_and_filtered_log_hashing() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");
    let a = b"alpha-content\n";
    let log = b"run started\nrun done\n";
    let opt = b"optional-v1\n";
    fs::write(src.join("alpha.txt"), a).unwrap();
    fs::write(src.join("live.log"), log).unwrap();
    fs::write(src.join("opt.txt"), opt).unwrap();

    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "filtered-and-drift",
            "kind": "run",
            "members": {
                "alpha.txt": { "role": "artifact", "required": true, "digest": sha(a), "logical_bytes": a.len() },
                "live.log": { "role": "run_log", "required": true, "digest": sha(log), "logical_bytes": log.len() },
                "opt.txt": { "role": "notes", "required": false, "digest": sha(opt), "logical_bytes": opt.len() }
            }
        }),
    );

    // Filtered .log member must be hashed on demand and verify COMPLETE
    let clean = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&clean);
    assert_eq!(clean["completeness"]["status"], "COMPLETE");
    assert_eq!(clean["completeness"]["members_verified"], 3);
    let log_row = clean["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["path"] == "live.log")
        .unwrap();
    assert_eq!(log_row["filter"], "log");
    assert_eq!(log_row["reason"], "OK");
    assert_eq!(log_row["observed_sha256"], sha(log));

    // Same-length 1-byte mutation in filtered .log -> HASH_MISMATCH
    fs::write(src.join("live.log"), b"run started\nrun donX\n").unwrap();
    let hash_bad = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&hash_bad);
    assert_eq!(
        hash_bad["completeness"]["status"],
        "INCOMPLETE_MISSING_REQUIRED"
    );
    assert_eq!(hash_bad["completeness"]["members_verified"], 2);
    assert_eq!(hash_bad["completeness"]["drift_count"], 1);
    let log_row = hash_bad["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["path"] == "live.log")
        .unwrap();
    assert_eq!(log_row["reason"], "HASH_MISMATCH");

    // Different size in live.log -> SIZE_MISMATCH
    fs::write(src.join("live.log"), b"short").unwrap();
    let size_bad = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&size_bad);
    assert_eq!(
        size_bad["completeness"]["status"],
        "INCOMPLETE_MISSING_REQUIRED"
    );
    assert_eq!(size_bad["completeness"]["members_verified"], 2);
    let log_row = size_bad["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["path"] == "live.log")
        .unwrap();
    assert_eq!(log_row["reason"], "SIZE_MISMATCH");

    // Restore live.log; drift optional member -> COMPLETE_MISSING_OPTIONAL with required still verified
    fs::write(src.join("live.log"), log).unwrap();
    fs::write(src.join("opt.txt"), b"optional-v2\n").unwrap();
    let opt_drift = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&opt_drift);
    assert_eq!(
        opt_drift["completeness"]["status"],
        "COMPLETE_MISSING_OPTIONAL"
    );
    assert_eq!(
        opt_drift["completeness"]["required_members_status"],
        "ALL_REQUIRED_VERIFIED"
    );
    assert_eq!(opt_drift["completeness"]["required_verified"], 2);
    assert_eq!(opt_drift["completeness"]["drift_count"], 1);
    assert_eq!(opt_drift["completeness"]["members_verified"], 2);
    assert_eq!(opt_drift["disposition"], "RETAINED_INCOMPLETE");
}

#[test]
fn extras_policies_and_default_in_workspace_manifest() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let rep = b"report\n";
    fs::write(src.join("report.json"), rep).unwrap();
    fs::create_dir(src.join("__pycache__")).unwrap();
    fs::write(src.join("__pycache__/mod.pyc"), b"pyc").unwrap();
    fs::write(src.join("debug.log"), b"log").unwrap();

    // Place default wed-unit.json inside workspace with default forbid_candidates
    put_json(
        &src.join("wed-unit.json"),
        json!({
            "schema": "wed-unit/1",
            "id": "default-in-ws",
            "kind": "benchmark",
            "members": {
                "report.json": { "digest": sha(rep) }
            }
        }),
    );

    // wed-unit.json itself must NOT be flagged as an unlisted extra; generated + log are allowed under forbid_candidates
    let r = ok(cli(&["unit-check"], &[&src]));
    assert_status_separation(&r);
    assert_eq!(r["manifest_source"], "default_in_workspace");
    assert_eq!(r["completeness"]["status"], "COMPLETE");
    assert_eq!(r["completeness"]["members_verified"], 1);
    assert_eq!(r["completeness"]["unlisted_extras_count"], 2);
    assert_eq!(r["completeness"]["unlisted_candidate_count"], 0);
    assert_eq!(r["disposition"], "COMPLETE_UNEVALUATED");

    // forbid_all blocks on the generated/log extras
    let m_all = lab.0.join("forbid-all.json");
    put_json(
        &m_all,
        json!({
            "schema": "wed-unit/1",
            "id": "policy-all",
            "kind": "benchmark",
            "extras_policy": "forbid_all",
            "members": { "report.json": { "digest": sha(rep) } }
        }),
    );
    let r_all = ok(cli(&["unit-check", "--manifest"], &[&m_all, &src]));
    assert_status_separation(&r_all);
    assert_eq!(
        r_all["completeness"]["status"],
        "INCOMPLETE_UNDECLARED_EXTRAS"
    );
    assert_eq!(r_all["completeness"]["members_verified"], 1);

    // Add undeclared candidate: forbid_candidates blocks, allow permits and reports count
    fs::write(src.join("extra.md"), b"extra candidate\n").unwrap();
    let r_fc = ok(cli(&["unit-check"], &[&src]));
    assert_status_separation(&r_fc);
    assert_eq!(
        r_fc["completeness"]["status"],
        "INCOMPLETE_UNDECLARED_EXTRAS"
    );
    assert_eq!(r_fc["completeness"]["members_verified"], 1);
    assert_eq!(r_fc["completeness"]["unlisted_candidate_count"], 1);

    let m_allow = lab.0.join("allow.json");
    put_json(
        &m_allow,
        json!({
            "schema": "wed-unit/1",
            "id": "policy-allow",
            "kind": "benchmark",
            "extras_policy": "allow",
            "members": { "report.json": { "digest": sha(rep) } }
        }),
    );
    let r_allow = ok(cli(&["unit-check", "--manifest"], &[&m_allow, &src]));
    assert_status_separation(&r_allow);
    assert_eq!(r_allow["extras_policy"], "allow");
    assert_eq!(r_allow["completeness"]["status"], "COMPLETE");
    assert_eq!(r_allow["completeness"]["members_verified"], 1);
    assert!(
        r_allow["completeness"]["unlisted_candidate_count"]
            .as_u64()
            .unwrap()
            >= 1
    );
}

#[test]
fn inventory_ambiguous_target_extra_blocks_forbid_candidates() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    fs::write(src.join("report.json"), b"report").unwrap();
    put_json(
        &src.join("wed-unit.json"),
        json!({
            "schema": "wed-unit/1", "id": "extra-target", "kind": "benchmark",
            "extras_policy": "forbid_candidates",
            "members": {"report.json": {"digest": sha(b"report")}}
        }),
    );
    fs::create_dir(src.join("target")).unwrap();
    fs::write(src.join("target/decisions.md"), b"unique").unwrap();
    let report = ok(cli(&["unit-check"], &[&src]));
    assert_eq!(report["completeness"]["unlisted_candidate_count"], 1);
    assert_eq!(
        report["completeness"]["status"],
        "INCOMPLETE_UNDECLARED_EXTRAS"
    );
    assert_eq!(report["disposition"], "RETAINED_INCOMPLETE");
}

#[test]
fn unit_manifest_root_binding_replay_and_mutation_falsifiers() {
    let lab = Lab::new();
    let src = lab.dir("orig");
    let copy = lab.dir("copy");
    let spec_path = lab.0.join("spec.json");
    let bound_manifest = lab.0.join("bound.json");
    let unbound_manifest = lab.0.join("unbound.json");

    fs::create_dir(src.join("run-1")).unwrap();
    fs::write(src.join("report.json"), b"{\"ok\":1}\n").unwrap();
    fs::write(src.join("run-1/verified.json"), b"{\"v\":true}\n").unwrap();

    fs::create_dir(copy.join("run-1")).unwrap();
    fs::write(copy.join("report.json"), b"{\"ok\":1}\n").unwrap();
    fs::write(copy.join("run-1/verified.json"), b"{\"v\":true}\n").unwrap();

    put_json(
        &spec_path,
        json!({
            "schema": "wed-unit-spec/1",
            "id": "bench-demo",
            "kind": "benchmark_run",
            "extras_policy": "forbid_candidates",
            "members": {
                "report.json": { "role": "report", "required": true },
                "run-1/verified.json": { "role": "run_verified", "required": true },
                "optional-absent.txt": { "role": "notes", "required": false }
            },
            "external_refs": [
                {
                    "id": "upstream-script",
                    "locator": "../shared/reduce-stream.py",
                    "role": "script",
                    "required": false,
                    "hash_alg": "sha256",
                    "digest": sha(b"external")
                }
            ]
        }),
    );

    let orig_inv_before = ok(cli(&["inventory"], &[&src]));

    // Seal with --bind-root
    let sealed_bound = ok(cli(
        &[
            "unit-manifest",
            "--spec",
            spec_path.to_str().unwrap(),
            "--bind-root",
        ],
        &[&src],
    ));
    assert_eq!(sealed_bound["schema"], "wed-unit/1");
    assert!(sealed_bound["root_binding"]["root_id"].is_string());
    assert!(sealed_bound["members"]["optional-absent.txt"].is_null());
    put_json(&bound_manifest, sealed_bound);

    // Check against original -> BOUND_MATCH, COMPLETE / COMPLETE_UNEVALUATED
    let r_orig = ok(cli(&["unit-check", "--manifest"], &[&bound_manifest, &src]));
    assert_status_separation(&r_orig);
    assert_eq!(r_orig["root_binding_status"], "BOUND_MATCH");
    assert_eq!(r_orig["completeness"]["status"], "COMPLETE");
    assert_eq!(r_orig["completeness"]["members_verified"], 2);
    assert_eq!(r_orig["completeness"]["external_refs_unprobed"], 1);
    assert_eq!(r_orig["external_refs"][0]["reason"], "EXTERNAL_UNPROBED");
    assert_eq!(r_orig["disposition"], "COMPLETE_UNEVALUATED");

    // Replay bound manifest on byte-identical copy in another directory -> ROOT_BINDING_MISMATCH / BROKEN_REF
    let r_replay = ok(cli(
        &["unit-check", "--manifest"],
        &[&bound_manifest, &copy],
    ));
    assert_status_separation(&r_replay);
    assert_eq!(r_replay["root_binding_status"], "BOUND_MISMATCH");
    assert_eq!(r_replay["completeness"]["status"], "BROKEN_REF");
    assert_eq!(r_replay["completeness"]["members_verified"], 2);
    assert!(
        r_replay["completeness"]["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "ROOT_BINDING_MISMATCH")
    );
    assert_eq!(r_replay["disposition"], "RETAINED_INCOMPLETE");

    // Unbound manifest on copy: passes, then mutation flips to HASH_MISMATCH, deletion flips to MISSING_REQUIRED_MEMBER
    let sealed_unbound = ok(cli(
        &["unit-manifest", "--spec", spec_path.to_str().unwrap()],
        &[&src],
    ));
    put_json(&unbound_manifest, sealed_unbound);
    let r_copy_ok = ok(cli(
        &["unit-check", "--manifest"],
        &[&unbound_manifest, &copy],
    ));
    assert_eq!(r_copy_ok["completeness"]["status"], "COMPLETE");
    assert_eq!(r_copy_ok["completeness"]["members_verified"], 2);

    fs::write(copy.join("report.json"), b"{\"ok\":9}\n").unwrap();
    let r_mut = ok(cli(
        &["unit-check", "--manifest"],
        &[&unbound_manifest, &copy],
    ));
    assert_status_separation(&r_mut);
    assert_eq!(
        r_mut["completeness"]["status"],
        "INCOMPLETE_MISSING_REQUIRED"
    );
    assert_eq!(r_mut["completeness"]["members_verified"], 1);
    assert_eq!(r_mut["members"][0]["reason"], "HASH_MISMATCH");

    // Restore report.json so the deletion test verifies anti-vacuously with members_verified == 1
    fs::write(copy.join("report.json"), b"{\"ok\":1}\n").unwrap();
    fs::remove_file(copy.join("run-1/verified.json")).unwrap();
    let r_del = ok(cli(
        &["unit-check", "--manifest"],
        &[&unbound_manifest, &copy],
    ));
    assert_status_separation(&r_del);
    assert_eq!(
        r_del["completeness"]["status"],
        "INCOMPLETE_MISSING_REQUIRED"
    );
    assert_eq!(r_del["completeness"]["members_verified"], 1);
    let ver_row = r_del["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["path"] == "run-1/verified.json")
        .unwrap();
    assert_eq!(ver_row["reason"], "MISSING_REQUIRED_MEMBER");

    // Original workspace snapshot completely untouched
    let orig_inv_after = ok(cli(&["inventory"], &[&src]));
    assert_eq!(orig_inv_before["snapshot"], orig_inv_after["snapshot"]);
}

#[test]
fn sidecar_binding_and_sticky_opaque_taint_gate() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");

    let doc = b"plain markdown notes\n";
    let sidecar_raw: &[u8] = b"\x00\xffnot-json-never-parsed-by-wed\xfe";
    let pdf = b"%PDF-1.4 synthetic opaque bytes\n";
    let pdf_sidecar = b"extracted text sidecar\n";
    fs::write(src.join("notes.md"), doc).unwrap();
    fs::write(src.join("notes.sidecar.bin"), sidecar_raw).unwrap();
    fs::write(src.join("paper.pdf"), pdf).unwrap();
    fs::write(src.join("paper.ocr.txt"), pdf_sidecar).unwrap();

    // 1. Plain target + binary sidecar (zero content parsing) -> SOURCE_HASH_BOUND, association_only: true
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "sidecar-plain",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "notes.md": { "role": "source", "required": true, "digest": sha(doc) },
                "notes.sidecar.bin": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(sidecar_raw),
                    "sidecar_of": {
                        "path": "notes.md",
                        "digest": sha(doc),
                        "producer": "local_ocr",
                        "schema": "ocr-sidecar/1"
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "COMPLETE");
    assert_eq!(r["completeness"]["members_verified"], 2);
    let sc_row = r["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["path"] == "notes.sidecar.bin")
        .unwrap();
    assert_eq!(sc_row["sidecar"]["binding_status"], "SOURCE_HASH_BOUND");
    assert_eq!(sc_row["sidecar"]["association_only"], true);

    // 2. Opaque .pdf target WITHOUT opaque_opt_in -> fails closed with OPAQUE_TAINT_BLOCKED
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "sidecar-pdf-blocked",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "notes.md": { "role": "source", "required": true, "digest": sha(doc) },
                "paper.pdf": { "role": "source", "required": true, "digest": sha(pdf) },
                "paper.ocr.txt": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(pdf_sidecar),
                    "sidecar_of": {
                        "path": "paper.pdf",
                        "digest": sha(pdf),
                        "producer": "local_ocr",
                        "schema": "ocr-sidecar/1"
                    }
                }
            }
        }),
    );
    let blocked = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&blocked);
    assert_eq!(blocked["completeness"]["status"], "BROKEN_REF");
    assert_eq!(blocked["completeness"]["members_verified"], 2);
    let pdf_sc = blocked["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["path"] == "paper.ocr.txt")
        .unwrap();
    assert_eq!(pdf_sc["reason"], "OPAQUE_TAINT_BLOCKED");
    assert_eq!(pdf_sc["sidecar"]["binding_status"], "OPAQUE_TAINT_BLOCKED");
    assert_eq!(pdf_sc["sidecar"]["association_only"], true);

    // 3. Partial opt-in (local_only: false) still fails closed
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "sidecar-pdf-bad-optin",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "notes.md": { "role": "source", "required": true, "digest": sha(doc) },
                "paper.pdf": { "role": "source", "required": true, "digest": sha(pdf) },
                "paper.ocr.txt": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(pdf_sidecar),
                    "opaque_opt_in": {
                        "acknowledged_by": "owner",
                        "reason": "local test",
                        "allow_sidecar_hash_binding": true,
                        "local_only": false
                    },
                    "sidecar_of": {
                        "path": "paper.pdf",
                        "digest": sha(pdf),
                        "producer": "local_ocr",
                        "schema": "ocr-sidecar/1"
                    }
                }
            }
        }),
    );
    let bad_opt = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&bad_opt);
    assert_eq!(bad_opt["completeness"]["status"], "BROKEN_REF");
    assert_eq!(bad_opt["completeness"]["members_verified"], 2);

    // 4. Valid local-only opt-in succeeds with SOURCE_HASH_BOUND and association_only: true
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "sidecar-pdf-optin",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "notes.md": { "role": "source", "required": true, "digest": sha(doc) },
                "paper.pdf": { "role": "source", "required": true, "digest": sha(pdf) },
                "paper.ocr.txt": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(pdf_sidecar),
                    "opaque_opt_in": {
                        "acknowledged_by": "owner",
                        "reason": "local hash binding only",
                        "allow_sidecar_hash_binding": true,
                        "local_only": true
                    },
                    "sidecar_of": {
                        "path": "paper.pdf",
                        "digest": sha(pdf),
                        "producer": "local_ocr",
                        "schema": "ocr-sidecar/1"
                    }
                }
            }
        }),
    );
    let opted = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&opted);
    assert_eq!(opted["completeness"]["status"], "COMPLETE");
    assert_eq!(opted["completeness"]["members_verified"], 3);
    let pdf_sc = opted["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["path"] == "paper.ocr.txt")
        .unwrap();
    assert_eq!(pdf_sc["sidecar"]["binding_status"], "SOURCE_HASH_BOUND");
    assert_eq!(pdf_sc["sidecar"]["association_only"], true);
}

#[test]
fn required_external_ref_caps_completeness_and_unit_check_is_idempotent() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");
    let payload = b"immutable bytes\n";
    let file_path = src.join("result.json");
    fs::write(&file_path, payload).unwrap();
    let mtime_before = fs::metadata(&file_path).unwrap().modified().unwrap();

    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-req-test",
            "kind": "benchmark",
            "members": {
                "result.json": { "role": "report", "required": true, "digest": sha(payload) }
            },
            "external_refs": [
                {
                    "id": "required-dataset",
                    "locator": "../datasets/gold.json",
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(b"dataset")
                }
            ]
        }),
    );

    let first = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    let second = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_eq!(first, second);
    assert_status_separation(&first);
    assert_eq!(
        first["completeness"]["status"],
        "INCOMPLETE_MISSING_REQUIRED"
    );
    assert_eq!(first["completeness"]["members_verified"], 1);
    assert_eq!(first["completeness"]["external_refs_unprobed"], 1);
    assert_eq!(first["disposition"], "RETAINED_INCOMPLETE");

    // Idempotency: no byte change, no mtime change, no new files in workspace
    assert_eq!(fs::read(&file_path).unwrap(), payload);
    assert_eq!(
        fs::metadata(&file_path).unwrap().modified().unwrap(),
        mtime_before
    );
    assert_eq!(fs::read_dir(&src).unwrap().count(), 1);
}

#[test]
fn strict_manifest_loader_rejects_duplicate_keys_reserved_names_and_case_collisions() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    fs::write(src.join("ok.txt"), b"ok\n").unwrap();
    let d = sha(b"ok\n");

    // Duplicate JSON keys rejected
    let dup = lab.0.join("dup.json");
    fs::write(
        &dup,
        format!(
            r#"{{"schema":"wed-unit/1","id":"u1","id":"u2","kind":"k1","members":{{"ok.txt":{{"digest":"{d}"}}}}}}"#
        ),
    )
    .unwrap();
    denied(
        cli(&["unit-check", "--manifest"], &[&dup, &src]),
        "duplicate JSON object key",
    );

    // Case-fold collision rejected
    let cf = lab.0.join("case-fold.json");
    put_json(
        &cf,
        json!({
            "schema": "wed-unit/1",
            "id": "u1",
            "kind": "k1",
            "members": {
                "ok.txt": { "digest": d },
                "OK.TXT": { "digest": d }
            }
        }),
    );
    denied(
        cli(&["unit-check", "--manifest"], &[&cf, &src]),
        "CASE_FOLD_COLLISION",
    );

    // Reserved Windows device name rejected
    let res = lab.0.join("reserved.json");
    put_json(
        &res,
        json!({
            "schema": "wed-unit/1",
            "id": "u1",
            "kind": "k1",
            "members": { "sub/CON.txt": { "digest": d } }
        }),
    );
    denied(
        cli(&["unit-check", "--manifest"], &[&res, &src]),
        "reserved Windows device name",
    );

    // Trailing dot rejected
    let dot = lab.0.join("trailing-dot.json");
    put_json(
        &dot,
        json!({
            "schema": "wed-unit/1",
            "id": "u1",
            "kind": "k1",
            "members": { "trailing.": { "digest": d } }
        }),
    );
    denied(
        cli(&["unit-check", "--manifest"], &[&dot, &src]),
        "trailing dot or space",
    );
}

#[cfg(windows)]
#[test]
fn windows_case_mismatch_ads_unc_and_long_verbatim_path() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");
    let ok_bytes = b"clean\n";
    let rep_bytes = b"report\n";
    fs::write(src.join("clean.txt"), ok_bytes).unwrap();
    fs::write(src.join("report.json"), rep_bytes).unwrap();

    // 1. UNC root rejection
    denied(
        cli(&["unit-check"], &[Path::new(r"\\localhost\C$\nonexistent")]),
        "UNC_ROOT_UNSUPPORTED",
    );

    // 2. On-disk case mismatch (manifest says Report.json, disk has report.json)
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "case-mismatch",
            "kind": "test",
            "extras_policy": "allow",
            "members": {
                "clean.txt": { "digest": sha(ok_bytes) },
                "Report.json": { "digest": sha(rep_bytes) }
            }
        }),
    );
    let cm = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&cm);
    assert_eq!(cm["completeness"]["status"], "BROKEN_REF");
    assert_eq!(cm["completeness"]["members_verified"], 1);
    let rep_row = cm["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["path"] == "Report.json")
        .unwrap();
    assert_eq!(rep_row["reason"], "PATH_ALIAS_MISMATCH");

    // 3. Real NTFS Alternate Data Stream (ADS) on clean.txt? Put it on report.json -> UNEXPECTED_ADS
    let ads_path = format!("{}:hidden", src.join("report.json").display());
    fs::write(&ads_path, b"secret-stream").unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ads-test",
            "kind": "test",
            "members": {
                "clean.txt": { "digest": sha(ok_bytes) },
                "report.json": { "digest": sha(rep_bytes) }
            }
        }),
    );
    let ads = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&ads);
    assert_eq!(ads["completeness"]["status"], "BROKEN_REF");
    assert_eq!(ads["completeness"]["members_verified"], 1);
    let rep_row = ads["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["path"] == "report.json")
        .unwrap();
    assert_eq!(rep_row["reason"], "UNEXPECTED_ADS");
    fs::remove_file(&ads_path).unwrap();

    // 4. >260-char verbatim path member succeeds via unit-manifest + unit-check
    let long_ws = lab.dir("long-ws");
    let canonical_long_ws = long_ws.canonicalize().unwrap();
    let seg = "segment_of_thirty_five_chars_123456"; // 35 chars
    let rel_parts = [seg, seg, seg, seg, seg, seg, "deep_member.txt"];
    let mut cur = canonical_long_ws.clone();
    for dir_seg in &rel_parts[..rel_parts.len() - 1] {
        cur.push(dir_seg);
        fs::create_dir(&cur).unwrap();
    }
    let deep_file = cur.join("deep_member.txt");
    assert!(
        deep_file.to_string_lossy().len() > 260,
        "expected >260-char path, got {}",
        deep_file.to_string_lossy().len()
    );
    let deep_bytes = b"deep verbatim bytes\n";
    fs::write(&deep_file, deep_bytes).unwrap();
    let rel_deep = rel_parts.join("/");
    let long_spec = lab.0.join("long-spec.json");
    put_json(
        &long_spec,
        json!({
            "schema": "wed-unit-spec/1",
            "id": "long-path-unit",
            "kind": "test",
            "members": {
                (rel_deep.as_str()): { "role": "artifact", "required": true }
            }
        }),
    );
    let sealed_long = ok(cli(
        &["unit-manifest", "--spec", long_spec.to_str().unwrap()],
        &[&long_ws],
    ));
    let long_manifest = lab.0.join("long-manifest.json");
    put_json(&long_manifest, sealed_long);
    let long_report = ok(cli(
        &["unit-check", "--manifest"],
        &[&long_manifest, &long_ws],
    ));
    assert_status_separation(&long_report);
    assert_eq!(long_report["completeness"]["status"], "COMPLETE");
    assert_eq!(long_report["completeness"]["members_verified"], 1);
    assert_eq!(long_report["disposition"], "COMPLETE_UNEVALUATED");
}

#[test]
fn unit_manifest_enforces_missing_required_and_opaque_taint_at_authoring_time() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let spec_path = lab.0.join("spec.json");
    fs::write(src.join("notes.txt"), b"sensitive plain text\n").unwrap();
    fs::write(src.join("notes.sidecar.txt"), b"summary\n").unwrap();
    fs::write(src.join("paper.pdf"), b"%PDF-1.4\n").unwrap();
    fs::write(src.join("paper.ocr.txt"), b"ocr\n").unwrap();

    // Missing required deliverable -> exit 2
    put_json(
        &spec_path,
        json!({
            "schema": "wed-unit-spec/1",
            "id": "missing-req",
            "kind": "test",
            "members": {
                "notes.txt": { "role": "source", "required": true },
                "absent.json": { "role": "report", "required": true }
            }
        }),
    );
    denied(
        cli(
            &["unit-manifest", "--spec", spec_path.to_str().unwrap()],
            &[&src],
        ),
        "MISSING_REQUIRED_MEMBER",
    );

    // Sidecar of .pdf without opaque_opt_in -> exit 2 at authoring time
    put_json(
        &spec_path,
        json!({
            "schema": "wed-unit-spec/1",
            "id": "pdf-taint-authoring",
            "kind": "test",
            "members": {
                "paper.pdf": { "role": "source", "required": true },
                "paper.ocr.txt": {
                    "role": "sidecar",
                    "required": true,
                    "sidecar_of": {
                        "path": "paper.pdf",
                        "producer": "local_ocr",
                        "schema": "ocr/1"
                    }
                }
            }
        }),
    );
    denied(
        cli(
            &["unit-manifest", "--spec", spec_path.to_str().unwrap()],
            &[&src],
        ),
        "OPAQUE_TAINT_BLOCKED",
    );

    // Explicit opaque: true on plain .txt file also taints its sidecar in unit-check
    let m_opaque = lab.0.join("opaque-flag.json");
    put_json(
        &m_opaque,
        json!({
            "schema": "wed-unit/1",
            "id": "explicit-opaque-flag",
            "kind": "test",
            "extras_policy": "allow",
            "members": {
                "notes.txt": { "role": "source", "required": true, "opaque": true, "digest": sha(b"sensitive plain text\n") },
                "notes.sidecar.txt": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(b"summary\n"),
                    "sidecar_of": {
                        "path": "notes.txt",
                        "digest": sha(b"sensitive plain text\n"),
                        "producer": "local_tool",
                        "schema": "summary/1"
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&m_opaque, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    assert_eq!(r["completeness"]["members_verified"], 1);
    let sc = r["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["path"] == "notes.sidecar.txt")
        .unwrap();
    assert_eq!(sc["reason"], "OPAQUE_TAINT_BLOCKED");
}

#[cfg(windows)]
#[test]
fn windows_hardlink_collision_vs_opt_in() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");
    let bytes = b"shared-inode-bytes\n";
    let clean = b"independent-file\n";
    fs::write(src.join("clean.txt"), clean).unwrap();
    fs::write(src.join("a.txt"), bytes).unwrap();
    fs::hard_link(src.join("a.txt"), src.join("b.txt")).unwrap();

    // 1. Hard-link collision without opt-in -> HARDLINK_ALIAS_COLLISION / BROKEN_REF
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "hl-collision",
            "kind": "test",
            "members": {
                "clean.txt": { "digest": sha(clean) },
                "a.txt": { "digest": sha(bytes) },
                "b.txt": { "digest": sha(bytes) }
            }
        }),
    );
    let col = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&col);
    assert_eq!(col["completeness"]["status"], "BROKEN_REF");
    assert_eq!(col["completeness"]["members_verified"], 1);
    assert!(
        col["completeness"]["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "HARDLINK_ALIAS_COLLISION")
    );

    // 2. Hard-link with explicit allow_hardlink_alias_of -> COMPLETE
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "hl-optin",
            "kind": "test",
            "members": {
                "clean.txt": { "digest": sha(clean) },
                "a.txt": { "digest": sha(bytes) },
                "b.txt": { "digest": sha(bytes), "allow_hardlink_alias_of": "a.txt" }
            }
        }),
    );
    let ok_hl = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&ok_hl);
    assert_eq!(ok_hl["completeness"]["status"], "COMPLETE");
    assert_eq!(ok_hl["completeness"]["members_verified"], 3);
}

#[cfg(windows)]
#[test]
fn windows_junction_member_is_rejected_as_unresolvable_ref() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let outside = lab.dir("outside");
    let manifest_path = lab.0.join("unit.json");
    let clean = b"independent-file\n";
    let out_bytes = b"outside-data\n";
    fs::write(src.join("clean.txt"), clean).unwrap();
    fs::write(outside.join("secret.txt"), out_bytes).unwrap();

    let link = src.join("junc");
    let r = Command::new("cmd.exe")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(&link)
        .arg(&outside)
        .output()
        .unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));

    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "junc-test",
            "kind": "test",
            "extras_policy": "allow",
            "members": {
                "clean.txt": { "digest": sha(clean) },
                "junc/secret.txt": { "digest": sha(out_bytes) }
            }
        }),
    );
    let junc = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&junc);
    assert_eq!(junc["completeness"]["status"], "BROKEN_REF");
    assert_eq!(junc["completeness"]["members_verified"], 1);
    assert_eq!(junc["completeness"]["skipped_reparse_count"], 1);
    assert_eq!(junc["completeness"]["unreadable_paths_count"], 0);
    let junc_row = junc["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["path"] == "junc/secret.txt")
        .unwrap();
    assert_eq!(junc_row["reason"], "UNRESOLVABLE_REF");

    // Undeclared junction under forbid_all -> NOT_ESTABLISHED_SKIPPED_REPARSE (distinct from UNREADABLE)
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "junc-forbid-all",
            "kind": "test",
            "extras_policy": "forbid_all",
            "members": { "clean.txt": { "digest": sha(clean) } }
        }),
    );
    let junc_all = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&junc_all);
    assert_eq!(junc_all["completeness"]["status"], "UNVERIFIABLE");
    assert_eq!(
        junc_all["completeness"]["extras_verification"],
        "NOT_ESTABLISHED_SKIPPED_REPARSE"
    );
    assert_eq!(junc_all["completeness"]["members_verified"], 1);
    assert_eq!(junc_all["completeness"]["skipped_reparse_count"], 1);
    assert_eq!(junc_all["completeness"]["unreadable_paths_count"], 0);
    assert_eq!(
        junc_all["inventory_issues"][0]["category"],
        "SKIPPED_REPARSE"
    );
    assert_eq!(junc_all["disposition"], "UNVERIFIABLE_RETAIN");

    // Undeclared junction under forbid_candidates -> deliberately skipped reparse (not unreadable)
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "junc-forbid-candidates",
            "kind": "test",
            "extras_policy": "forbid_candidates",
            "members": { "clean.txt": { "digest": sha(clean) } }
        }),
    );
    let junc_fc = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    fs::remove_dir(&link).unwrap();
    assert_status_separation(&junc_fc);
    assert_eq!(junc_fc["completeness"]["status"], "COMPLETE");
    assert_eq!(
        junc_fc["completeness"]["extras_verification"],
        "ESTABLISHED"
    );
    assert_eq!(junc_fc["completeness"]["skipped_reparse_count"], 1);
    assert_eq!(junc_fc["completeness"]["unreadable_paths_count"], 0);
    assert_eq!(junc_fc["completeness"]["members_verified"], 1);
}

#[cfg(windows)]
#[test]
fn windows_unreadable_subtree_prevents_complete_under_forbid_all_and_forbid_candidates() {
    use std::os::windows::fs::OpenOptionsExt;

    let lab = Lab::new();
    let src = lab.dir("ws");
    let locked = src.join("locked");
    fs::create_dir(&locked).unwrap();
    let rep = b"{\"ok\":true}\n";
    fs::write(src.join("report.json"), rep).unwrap();
    fs::write(
        locked.join("hidden.txt"),
        b"undeclared file inside unreadable dir\n",
    )
    .unwrap();

    // Hold an exclusive directory handle (FILE_FLAG_BACKUP_SEMANTICS, share_mode=0) so
    // inventory::inspect records UNREADABLE_DIRECTORY without mutating ACLs.
    let _exclusive_dir_lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .custom_flags(0x0200_0000)
        .open(&locked)
        .unwrap();

    let manifest_path = lab.0.join("unit.json");
    for policy in ["forbid_all", "forbid_candidates"] {
        put_json(
            &manifest_path,
            json!({
                "schema": "wed-unit/1",
                "id": "unreadable-subtree",
                "kind": "test",
                "extras_policy": policy,
                "members": { "report.json": { "digest": sha(rep) } }
            }),
        );
        let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
        assert_status_separation(&r);
        assert_eq!(
            r["completeness"]["status"], "UNVERIFIABLE",
            "policy={policy}"
        );
        assert_eq!(
            r["completeness"]["extras_verification"], "NOT_ESTABLISHED_UNREADABLE",
            "policy={policy}"
        );
        assert_eq!(
            r["completeness"]["required_members_status"], "ALL_REQUIRED_VERIFIED",
            "policy={policy}"
        );
        assert_eq!(r["completeness"]["members_verified"], 1, "policy={policy}");
        assert_eq!(
            r["completeness"]["unreadable_paths_count"], 1,
            "policy={policy}"
        );
        assert_eq!(
            r["completeness"]["skipped_reparse_count"], 0,
            "policy={policy}"
        );
        assert!(
            r["completeness"]["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "INVENTORY_ENUMERATION_INCOMPLETE"),
            "policy={policy}"
        );
        assert_eq!(r["inventory_issues"][0]["path"], "locked");
        assert_eq!(r["inventory_issues"][0]["issue"], "UNREADABLE_DIRECTORY");
        assert_eq!(r["inventory_issues"][0]["category"], "UNREADABLE");
        assert_eq!(r["disposition"], "UNVERIFIABLE_RETAIN", "policy={policy}");
    }

    // Under extras_policy="allow", declared members still verify COMPLETE while surfacing the issue
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "unreadable-subtree-allow",
            "kind": "test",
            "extras_policy": "allow",
            "members": { "report.json": { "digest": sha(rep) } }
        }),
    );
    let r_allow = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r_allow);
    assert_eq!(r_allow["completeness"]["status"], "COMPLETE");
    assert_eq!(
        r_allow["completeness"]["extras_verification"],
        "ESTABLISHED"
    );
    assert_eq!(r_allow["completeness"]["unreadable_paths_count"], 1);
    assert_eq!(r_allow["completeness"]["members_verified"], 1);
    assert_eq!(r_allow["disposition"], "COMPLETE_UNEVALUATED");
}

#[test]
fn absent_optional_sidecar_of_opaque_source_stays_complete_missing_optional() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");
    let pdf = b"%PDF-1.4 verified required source\n";
    let sidecar_bytes = b"ocr sidecar bytes\n";
    fs::write(src.join("paper.pdf"), pdf).unwrap();

    // Optional sidecar of paper.pdf (no opaque_opt_in) is ABSENT on disk.
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "absent-opt-sidecar",
            "kind": "document",
            "members": {
                "paper.pdf": { "role": "source", "required": true, "digest": sha(pdf) },
                "paper.ocr.txt": {
                    "role": "sidecar",
                    "required": false,
                    "digest": sha(sidecar_bytes),
                    "sidecar_of": {
                        "path": "paper.pdf",
                        "digest": sha(pdf),
                        "producer": "local_ocr",
                        "schema": "ocr-sidecar/1"
                    }
                }
            }
        }),
    );

    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "COMPLETE_MISSING_OPTIONAL");
    assert_eq!(
        r["completeness"]["required_members_status"],
        "ALL_REQUIRED_VERIFIED"
    );
    assert_eq!(r["completeness"]["required_total"], 1);
    assert_eq!(r["completeness"]["required_verified"], 1);
    assert_eq!(r["completeness"]["required_failed"], 0);
    assert_eq!(r["completeness"]["optional_missing"], 1);
    assert_eq!(r["completeness"]["optional_failed"], 1);
    assert_eq!(r["completeness"]["members_verified"], 1);
    assert_eq!(r["disposition"], "RETAINED_INCOMPLETE");
    let sc_row = r["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["path"] == "paper.ocr.txt")
        .unwrap();
    assert_eq!(sc_row["status"], "MISSING_OPTIONAL");
    assert_eq!(sc_row["reason"], "MISSING_OPTIONAL_MEMBER");
    assert!(sc_row["sidecar"].is_null());

    // Absent REQUIRED sidecar of paper.pdf stays MISSING_REQUIRED_MEMBER (not BROKEN_REF).
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "absent-req-sidecar",
            "kind": "document",
            "members": {
                "paper.pdf": { "role": "source", "required": true, "digest": sha(pdf) },
                "paper.ocr.txt": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(sidecar_bytes),
                    "sidecar_of": {
                        "path": "paper.pdf",
                        "digest": sha(pdf),
                        "producer": "local_ocr",
                        "schema": "ocr-sidecar/1"
                    }
                }
            }
        }),
    );
    let r_req = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r_req);
    assert_eq!(
        r_req["completeness"]["status"],
        "INCOMPLETE_MISSING_REQUIRED"
    );
    assert_eq!(r_req["completeness"]["members_verified"], 1);
    let sc_req_row = r_req["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["path"] == "paper.ocr.txt")
        .unwrap();
    assert_eq!(sc_req_row["reason"], "MISSING_REQUIRED_MEMBER");

    // Once the sidecar file IS present on disk without opt-in, OPAQUE_TAINT_BLOCKED fires.
    fs::write(src.join("paper.ocr.txt"), sidecar_bytes).unwrap();
    let r_present = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r_present);
    assert_eq!(r_present["completeness"]["status"], "BROKEN_REF");
    assert_eq!(r_present["completeness"]["members_verified"], 1);
    let sc_present = r_present["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["path"] == "paper.ocr.txt")
        .unwrap();
    assert_eq!(sc_present["reason"], "OPAQUE_TAINT_BLOCKED");
}

#[test]
fn windows_reserved_superscript_names_and_unicode_case_collisions_rejected_in_both_loaders() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    fs::write(src.join("ok.txt"), b"ok\n").unwrap();
    let d = sha(b"ok\n");

    for bad in [
        "COM\u{00B9}.txt",
        "LPT\u{00B2}.txt",
        "sub/lpt\u{00B3}.log",
        "COM0.txt",
        "CON .txt",
        "NUL   .json",
        "CONIN$",
        "CONOUT$.txt",
    ] {
        let m = lab.0.join("bad-manifest.json");
        put_json(
            &m,
            json!({
                "schema": "wed-unit/1",
                "id": "u1",
                "kind": "k1",
                "members": { (bad): { "digest": d } }
            }),
        );
        denied(
            cli(&["unit-check", "--manifest"], &[&m, &src]),
            "reserved Windows device name",
        );

        let s = lab.0.join("bad-spec.json");
        put_json(
            &s,
            json!({
                "schema": "wed-unit-spec/1",
                "id": "u1",
                "kind": "k1",
                "members": { (bad): { "role": "artifact", "required": true } }
            }),
        );
        denied(
            cli(&["unit-manifest", "--spec"], &[&s, &src]),
            "reserved Windows device name",
        );
    }

    // Unicode Final_Sigma pair (AΣ-1.txt vs Aσ-1.txt): distinct Rust to_lowercase(),
    // yet Windows CompareStringOrdinal equates them (single file on NTFS).
    let m_u = lab.0.join("unicode-collision-manifest.json");
    put_json(
        &m_u,
        json!({
            "schema": "wed-unit/1",
            "id": "u1",
            "kind": "k1",
            "members": {
                "A\u{03A3}-1.txt": { "digest": d },
                "A\u{03C3}-1.txt": { "digest": d }
            }
        }),
    );
    denied(
        cli(&["unit-check", "--manifest"], &[&m_u, &src]),
        "CASE_FOLD_COLLISION",
    );

    let s_u = lab.0.join("unicode-collision-spec.json");
    put_json(
        &s_u,
        json!({
            "schema": "wed-unit-spec/1",
            "id": "u1",
            "kind": "k1",
            "members": {
                "A\u{03A3}-1.txt": { "role": "artifact", "required": true },
                "A\u{03C3}-1.txt": { "role": "artifact", "required": true }
            }
        }),
    );
    denied(
        cli(&["unit-manifest", "--spec"], &[&s_u, &src]),
        "CASE_FOLD_COLLISION",
    );
}

#[test]
fn unit_check_rejects_deferred_profile_flag_and_documents_deferral_in_help() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    fs::write(src.join("a.txt"), b"a\n").unwrap();

    denied(
        cli(&["unit-check", "--profile", "rust"], &[&src]),
        "unsupported in this increment",
    );
    denied(
        cli(&["unit-check", "--profile=rust"], &[&src]),
        "unsupported in this increment",
    );

    let help = cli(&["--help"], &[]);
    assert!(help.status.success());
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(
        stdout.contains("unit-check")
            && stdout.contains("--profile")
            && stdout.contains("deferred"),
        "help missing deferred --profile note: {stdout}"
    );
}

#[test]
fn recursive_idempotency_with_in_workspace_manifest_preserves_all_bytes_mtimes_and_snapshot() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    fs::create_dir_all(src.join("sub/nested")).unwrap();
    let a = b"alpha\n";
    let b = b"beta-nested\n";
    fs::write(src.join("alpha.txt"), a).unwrap();
    fs::write(src.join("sub/nested/beta.json"), b).unwrap();
    put_json(
        &src.join("wed-unit.json"),
        json!({
            "schema": "wed-unit/1",
            "id": "recursive-idem",
            "kind": "benchmark",
            "members": {
                "alpha.txt": { "role": "report", "required": true, "digest": sha(a) },
                "sub/nested/beta.json": { "role": "artifact", "required": true, "digest": sha(b) }
            }
        }),
    );

    let tracked = [
        src.join("alpha.txt"),
        src.join("sub/nested/beta.json"),
        src.join("wed-unit.json"),
    ];
    let before_bytes: Vec<Vec<u8>> = tracked.iter().map(|p| fs::read(p).unwrap()).collect();
    let before_mtimes: Vec<_> = tracked
        .iter()
        .map(|p| fs::metadata(p).unwrap().modified().unwrap())
        .collect();
    let inv_before = ok(cli(&["inventory"], &[&src]));

    let first = ok(cli(&["unit-check"], &[&src]));
    let second = ok(cli(&["unit-check"], &[&src]));
    assert_eq!(first, second);
    assert_status_separation(&first);
    assert_eq!(first["completeness"]["status"], "COMPLETE");
    assert_eq!(first["completeness"]["members_verified"], 2);
    assert_eq!(first["disposition"], "COMPLETE_UNEVALUATED");

    let inv_after = ok(cli(&["inventory"], &[&src]));
    assert_eq!(inv_before["snapshot"], inv_after["snapshot"]);
    for ((path, expected_bytes), expected_mtime) in
        tracked.iter().zip(before_bytes).zip(before_mtimes)
    {
        assert_eq!(fs::read(path).unwrap(), expected_bytes);
        assert_eq!(
            fs::metadata(path).unwrap().modified().unwrap(),
            expected_mtime
        );
    }
}

fn member_row<'a>(report: &'a Value, path: &str) -> &'a Value {
    report["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["path"] == path)
        .unwrap_or_else(|| panic!("missing member row for {path}"))
}

fn local_opaque_opt_in() -> Value {
    json!({
        "acknowledged_by": "owner",
        "reason": "local sidecar ingestion test",
        "allow_sidecar_hash_binding": true,
        "local_only": true
    })
}

#[test]
fn sidecar_ingestion_realistic_producers_docling_mineru_whisper_ffprobe_exiftool() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");

    // 1. Docling-style document parse (PDF + markdown content, FULL coverage)
    let paper_pdf = b"%PDF-1.7 synthetic research paper bytes\n";
    let paper_md = b"# Title\n\nExtracted markdown body with table summary.\n";
    let docling_json = serde_json::to_vec_pretty(&json!({
        "schema": "wed-sidecar/1",
        "source": {
            "path": "paper.pdf",
            "hash_alg": "sha256",
            "sha256": sha(paper_pdf),
            "bytes": paper_pdf.len()
        },
        "extractor": {
            "producer": "docling",
            "version": "2.15.0",
            "model": "docling-layout-heron-v1",
            "pipeline": "standard-pdf-markdown"
        },
        "content": {
            "kind": "document_parse",
            "path": "paper.docling.md",
            "hash_alg": "sha256",
            "sha256": sha(paper_md),
            "bytes": paper_md.len(),
            "media_type": "text/markdown"
        },
        "coverage": {
            "scope": "FULL",
            "pages_total": 4,
            "pages_processed": 4
        },
        "metadata": {
            "languages": ["en"],
            "mime_type": "application/pdf",
            "page_count": 4
        }
    }))
    .unwrap();

    // 2. MinerU-style OCR (scanned PDF + text, PARTIAL coverage with limitations)
    let scan_pdf = b"%PDF-1.4 synthetic scanned pages\n";
    let scan_txt = b"Page 1 OCR text...\nPage 8 OCR text...\n";
    let mineru_json = serde_json::to_vec_pretty(&json!({
        "schema": "wed-sidecar/1",
        "source": {
            "path": "scan.pdf",
            "sha256": sha(scan_pdf),
            "bytes": scan_pdf.len()
        },
        "extractor": {
            "producer": "mineru",
            "version": "1.3.2",
            "model": "paddleocr-v4",
            "pipeline": "ocr-layout-v2"
        },
        "content": {
            "kind": "ocr",
            "path": "scan.ocr.txt",
            "sha256": sha(scan_txt),
            "bytes": scan_txt.len(),
            "media_type": "text/plain"
        },
        "coverage": {
            "scope": "PARTIAL",
            "pages_total": 12,
            "pages_processed": 8,
            "low_confidence_regions": 3,
            "limitations": ["OMITTED_IMAGES", "PARTIAL_PAGES", "LOW_CONFIDENCE_REGIONS"]
        },
        "metadata": {
            "languages": ["en", "zh-Hans"],
            "mime_type": "application/pdf",
            "page_count": 12
        }
    }))
    .unwrap();

    // 3. Whisper-style transcription (WAV + transcript text, FULL coverage)
    let audio_wav = b"RIFF\x24\x00\x00\x00WAVEfmt synthetic audio\n";
    let transcript_txt = b"[00:00.000 --> 00:42.500] Synthetic interview transcript.\n";
    let whisper_json = serde_json::to_vec_pretty(&json!({
        "schema": "wed-sidecar/1",
        "source": {
            "path": "interview.wav",
            "sha256": sha(audio_wav),
            "bytes": audio_wav.len()
        },
        "extractor": {
            "producer": "whisper-cpp",
            "version": "1.7.4",
            "model": "whisper-large-v3-turbo",
            "pipeline": "audio-vad-en"
        },
        "content": {
            "kind": "transcription",
            "path": "interview.transcript.txt",
            "sha256": sha(transcript_txt),
            "bytes": transcript_txt.len(),
            "media_type": "text/plain"
        },
        "coverage": {
            "scope": "FULL",
            "segments_total": 18,
            "segments_processed": 18,
            "duration_ms_total": 42500,
            "duration_ms_processed": 42500
        },
        "metadata": {
            "languages": ["en-US"],
            "container": "wav",
            "audio_codec": "pcm_s16le",
            "mime_type": "audio/wav",
            "sample_rate_hz": 16000,
            "channels": 1,
            "duration_ms": 42500
        }
    }))
    .unwrap();

    // 4. FFprobe-style media metadata (MP4, METADATA_ONLY without separate content file or content sha256)
    let clip_mp4 = b"\x00\x00\x00\x18ftypmp42synthetic-video-bytes";
    let ffprobe_json = serde_json::to_vec_pretty(&json!({
        "schema": "wed-sidecar/1",
        "source": {
            "path": "clip.mp4",
            "sha256": sha(clip_mp4),
            "bytes": clip_mp4.len()
        },
        "extractor": {
            "producer": "ffprobe",
            "version": "7.1.0",
            "pipeline": "ffprobe-streams-v1"
        },
        "content": {
            "kind": "media_metadata"
        },
        "coverage": {
            "scope": "METADATA_ONLY",
            "streams_total": 2,
            "streams_inspected": 2,
            "limitations": ["METADATA_ONLY"]
        },
        "metadata": {
            "container": "mp4",
            "video_codec": "h264",
            "audio_codec": "aac",
            "mime_type": "video/mp4",
            "width": 1920,
            "height": 1080,
            "sample_rate_hz": 48000,
            "channels": 2,
            "duration_ms": 12000
        }
    }))
    .unwrap();

    // 5. Exiftool-style media metadata with declared content member
    let photo_jpg = b"\xff\xd8\xff\xe0synthetic-jpeg-bytes\xff\xd9";
    let exif_raw = b"[{\"SourceFile\":\"photo.jpg\",\"ImageWidth\":4032,\"ImageHeight\":3024}]\n";
    let exiftool_json = serde_json::to_vec_pretty(&json!({
        "schema": "wed-sidecar/1",
        "source": {
            "path": "photo.jpg",
            "sha256": sha(photo_jpg),
            "bytes": photo_jpg.len()
        },
        "extractor": {
            "producer": "exiftool",
            "version": "12.96"
        },
        "content": {
            "kind": "media_metadata",
            "path": "photo.exif.json",
            "sha256": sha(exif_raw),
            "bytes": exif_raw.len(),
            "media_type": "application/json"
        },
        "coverage": {
            "scope": "METADATA_ONLY",
            "limitations": ["METADATA_ONLY"]
        },
        "metadata": {
            "container": "jpeg",
            "mime_type": "image/jpeg",
            "width": 4032,
            "height": 3024
        }
    }))
    .unwrap();

    fs::write(src.join("paper.pdf"), paper_pdf).unwrap();
    fs::write(src.join("paper.docling.md"), paper_md).unwrap();
    fs::write(src.join("paper.docling.json"), &docling_json).unwrap();
    fs::write(src.join("scan.pdf"), scan_pdf).unwrap();
    fs::write(src.join("scan.ocr.txt"), scan_txt).unwrap();
    fs::write(src.join("scan.mineru.json"), &mineru_json).unwrap();
    fs::write(src.join("interview.wav"), audio_wav).unwrap();
    fs::write(src.join("interview.transcript.txt"), transcript_txt).unwrap();
    fs::write(src.join("interview.whisper.json"), &whisper_json).unwrap();
    fs::write(src.join("clip.mp4"), clip_mp4).unwrap();
    fs::write(src.join("clip.ffprobe.json"), &ffprobe_json).unwrap();
    fs::write(src.join("photo.jpg"), photo_jpg).unwrap();
    fs::write(src.join("photo.exif.json"), exif_raw).unwrap();
    fs::write(src.join("photo.exiftool.json"), &exiftool_json).unwrap();

    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "multi-producer-sidecars",
            "kind": "evidence_bundle",
            "extras_policy": "allow",
            "members": {
                "paper.pdf": { "role": "source", "required": true, "digest": sha(paper_pdf), "logical_bytes": paper_pdf.len() },
                "paper.docling.md": { "role": "extracted", "required": true, "digest": sha(paper_md), "logical_bytes": paper_md.len() },
                "paper.docling.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&docling_json),
                    "logical_bytes": docling_json.len(),
                    "opaque_opt_in": local_opaque_opt_in(),
                    "sidecar_of": {
                        "path": "paper.pdf",
                        "digest": sha(paper_pdf),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": { "expected_kind": "document_parse" }
                    }
                },
                "scan.pdf": { "role": "source", "required": true, "digest": sha(scan_pdf), "logical_bytes": scan_pdf.len() },
                "scan.ocr.txt": { "role": "extracted", "required": true, "digest": sha(scan_txt), "logical_bytes": scan_txt.len() },
                "scan.mineru.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&mineru_json),
                    "logical_bytes": mineru_json.len(),
                    "opaque_opt_in": local_opaque_opt_in(),
                    "sidecar_of": {
                        "path": "scan.pdf",
                        "digest": sha(scan_pdf),
                        "producer": "mineru",
                        "schema": "wed-sidecar/1",
                        "ingest": { "expected_kind": "ocr" }
                    }
                },
                "interview.wav": { "role": "source", "required": true, "digest": sha(audio_wav), "logical_bytes": audio_wav.len() },
                "interview.transcript.txt": { "role": "extracted", "required": true, "digest": sha(transcript_txt), "logical_bytes": transcript_txt.len() },
                "interview.whisper.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&whisper_json),
                    "logical_bytes": whisper_json.len(),
                    "sidecar_of": {
                        "path": "interview.wav",
                        "digest": sha(audio_wav),
                        "producer": "whisper-cpp",
                        "schema": "wed-sidecar/1",
                        "ingest": { "expected_kind": "transcription" }
                    }
                },
                "clip.mp4": { "role": "source", "required": true, "digest": sha(clip_mp4), "logical_bytes": clip_mp4.len() },
                "clip.ffprobe.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&ffprobe_json),
                    "logical_bytes": ffprobe_json.len(),
                    "sidecar_of": {
                        "path": "clip.mp4",
                        "digest": sha(clip_mp4),
                        "producer": "ffprobe",
                        "schema": "wed-sidecar/1",
                        "ingest": { "expected_kind": "media_metadata" }
                    }
                },
                "photo.jpg": { "role": "source", "required": true, "digest": sha(photo_jpg), "logical_bytes": photo_jpg.len() },
                "photo.exif.json": { "role": "extracted", "required": true, "digest": sha(exif_raw), "logical_bytes": exif_raw.len() },
                "photo.exiftool.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&exiftool_json),
                    "logical_bytes": exiftool_json.len(),
                    "sidecar_of": {
                        "path": "photo.jpg",
                        "digest": sha(photo_jpg),
                        "producer": "exiftool",
                        "schema": "wed-sidecar/1",
                        "ingest": { "expected_kind": "media_metadata" }
                    }
                }
            }
        }),
    );

    let report = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&report);
    assert_eq!(report["completeness"]["status"], "COMPLETE");
    assert_eq!(report["completeness"]["members_verified"], 14);
    assert_eq!(report["disposition"], "COMPLETE_UNEVALUATED");

    // Verify no extracted text content entered the report
    let report_str = serde_json::to_string(&report).unwrap();
    assert!(!report_str.contains("Extracted markdown body"));
    assert!(!report_str.contains("Page 1 OCR text"));
    assert!(!report_str.contains("Synthetic interview transcript"));

    // Docling assertions (opaque .pdf source path redacted in ingest fields; digests preserve identity)
    let docling = member_row(&report, "paper.docling.json");
    assert_eq!(docling["sidecar"]["binding_status"], "SOURCE_HASH_BOUND");
    assert_eq!(docling["sidecar"]["target_path"], "<redacted-member>");
    assert_eq!(docling["sidecar"]["expected_digest"], sha(paper_pdf));
    assert_eq!(docling["sidecar"]["observed_digest"], sha(paper_pdf));
    assert_eq!(docling["sidecar"]["association_only"], true);
    let ing = &docling["sidecar"]["ingestion"];
    assert_eq!(ing["status"], "INGESTED_FULL");
    assert_eq!(ing["authority"], "ASSOCIATION_ONLY_SOURCE_IS_TRUTH");
    assert_eq!(ing["source_of_truth_path"], "<redacted-member>");
    assert_eq!(ing["observed_source_sha256"], sha(paper_pdf));
    assert_eq!(ing["extractor"]["producer"], "docling");
    assert_eq!(ing["extractor"]["version"], "2.15.0");
    assert_eq!(ing["extractor"]["model"], "docling-layout-heron-v1");
    assert_eq!(ing["content"]["kind"], "document_parse");
    assert_eq!(ing["content"]["verification_status"], "VERIFIED_MEMBER");
    assert_eq!(ing["coverage"]["pages_processed"], 4);
    assert_eq!(ing["coverage"]["pages_total"], 4);

    // MinerU assertions (PARTIAL coverage + sorted closed limitation codes)
    let mineru = member_row(&report, "scan.mineru.json");
    assert_eq!(mineru["sidecar"]["target_path"], "<redacted-member>");
    let ing = &mineru["sidecar"]["ingestion"];
    assert_eq!(ing["status"], "INGESTED_PARTIAL");
    assert_eq!(ing["authority"], "ASSOCIATION_ONLY_SOURCE_IS_TRUTH");
    assert_eq!(ing["source_of_truth_path"], "<redacted-member>");
    assert_eq!(ing["observed_source_sha256"], sha(scan_pdf));
    assert_eq!(ing["content"]["verification_status"], "VERIFIED_MEMBER");
    assert_eq!(ing["coverage"]["scope"], "PARTIAL");
    assert_eq!(ing["coverage"]["pages_processed"], 8);
    assert_eq!(ing["coverage"]["pages_total"], 12);
    assert_eq!(ing["coverage"]["low_confidence_regions"], 3);
    assert_eq!(
        ing["coverage"]["limitations"],
        json!(["PARTIAL_PAGES", "LOW_CONFIDENCE_REGIONS", "OMITTED_IMAGES"])
    );

    // Whisper assertions
    let whisper = member_row(&report, "interview.whisper.json");
    let ing = &whisper["sidecar"]["ingestion"];
    assert_eq!(ing["status"], "INGESTED_FULL");
    assert_eq!(ing["content"]["kind"], "transcription");
    assert_eq!(ing["content"]["verification_status"], "VERIFIED_MEMBER");
    assert_eq!(ing["coverage"]["segments_processed"], 18);
    assert_eq!(ing["metadata"]["sample_rate_hz"], 16000);

    // FFprobe assertions (METADATA_ONLY + NO_CONTENT_FILE, no invented content sha256)
    let ffprobe = member_row(&report, "clip.ffprobe.json");
    let ing = &ffprobe["sidecar"]["ingestion"];
    assert_eq!(ing["status"], "INGESTED_METADATA_ONLY");
    assert_eq!(ing["content"]["kind"], "media_metadata");
    assert_eq!(ing["content"]["verification_status"], "NO_CONTENT_FILE");
    assert!(ing["content"]["path"].is_null());
    assert!(ing["content"]["expected_sha256"].is_null());
    assert!(ing["content"]["hash_alg"].is_null());
    assert_eq!(ing["coverage"]["limitations"], json!(["METADATA_ONLY"]));
    assert_eq!(ing["metadata"]["video_codec"], "h264");
    assert_eq!(ing["metadata"]["audio_codec"], "aac");

    // Exiftool assertions (METADATA_ONLY + VERIFIED_MEMBER)
    let exif = member_row(&report, "photo.exiftool.json");
    let ing = &exif["sidecar"]["ingestion"];
    assert_eq!(ing["status"], "INGESTED_METADATA_ONLY");
    assert_eq!(ing["content"]["verification_status"], "VERIFIED_MEMBER");
    assert_eq!(ing["metadata"]["width"], 4032);
    assert_eq!(ing["metadata"]["height"], 3024);
}

#[test]
fn sidecar_ingestion_negative_matrix_malformed_schema_dup_keys_oversized_missing() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");

    let anchor = b"verified anchor member\n";
    let doc_src = b"plain document source bytes\n";
    let content_bytes = b"extracted plain text\n";
    fs::write(src.join("anchor.txt"), anchor).unwrap();
    fs::write(src.join("doc.txt"), doc_src).unwrap();
    fs::write(src.join("doc.extracted.txt"), content_bytes).unwrap();

    let make_manifest = |sidecar_bytes: &[u8], required: bool, max_bytes: Option<u64>| {
        let mut ingest = serde_json::Map::new();
        if let Some(limit) = max_bytes {
            ingest.insert("max_bytes".to_owned(), json!(limit));
        }
        json!({
            "schema": "wed-unit/1",
            "id": "neg-matrix",
            "kind": "test",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "role": "artifact", "required": true, "digest": sha(anchor) },
                "doc.txt": { "role": "source", "required": true, "digest": sha(doc_src) },
                "doc.extracted.txt": { "role": "extracted", "required": true, "digest": sha(content_bytes) },
                "doc.sidecar.json": {
                    "role": "sidecar",
                    "required": required,
                    "digest": sha(sidecar_bytes),
                    "sidecar_of": {
                        "path": "doc.txt",
                        "digest": sha(doc_src),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": ingest
                    }
                }
            }
        })
    };

    // 1. Missing optional sidecar -> COMPLETE_MISSING_OPTIONAL
    put_json(&manifest_path, make_manifest(b"{}", false, None));
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "COMPLETE_MISSING_OPTIONAL");
    assert_eq!(r["completeness"]["members_verified"], 3);
    assert_eq!(r["disposition"], "RETAINED_INCOMPLETE");
    let sc = member_row(&r, "doc.sidecar.json");
    assert_eq!(sc["status"], "MISSING_OPTIONAL");
    assert_eq!(sc["reason"], "MISSING_OPTIONAL_MEMBER");
    assert!(sc["sidecar"].is_null());

    // 2. Missing required sidecar -> INCOMPLETE_MISSING_REQUIRED
    put_json(&manifest_path, make_manifest(b"{}", true, None));
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "INCOMPLETE_MISSING_REQUIRED");
    assert_eq!(r["completeness"]["members_verified"], 3);
    let sc = member_row(&r, "doc.sidecar.json");
    assert_eq!(sc["status"], "MISSING_REQUIRED");
    assert_eq!(sc["reason"], "MISSING_REQUIRED_MEMBER");
    assert!(sc["sidecar"].is_null());

    // 3. Malformed JSON syntax -> MALFORMED_DOCUMENT / SIDECAR_MALFORMED / BROKEN_REF
    let bad_syntax = b"{ not valid json";
    fs::write(src.join("doc.sidecar.json"), bad_syntax).unwrap();
    put_json(&manifest_path, make_manifest(bad_syntax, true, None));
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    assert_eq!(r["completeness"]["members_verified"], 3);
    let sc = member_row(&r, "doc.sidecar.json");
    assert_eq!(sc["status"], "BROKEN");
    assert_eq!(sc["reason"], "SIDECAR_MALFORMED");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "MALFORMED_DOCUMENT");

    // 4. Unknown field (deny_unknown_fields) attempting to smuggle extracted text -> MALFORMED_DOCUMENT
    let with_extra = serde_json::to_vec(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "doc.txt", "sha256": sha(doc_src) },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": { "kind": "document_parse", "path": "doc.extracted.txt", "sha256": sha(content_bytes) },
        "coverage": { "scope": "FULL" },
        "extracted_text": "smuggled-prose-never-emitted"
    }))
    .unwrap();
    fs::write(src.join("doc.sidecar.json"), &with_extra).unwrap();
    put_json(&manifest_path, make_manifest(&with_extra, true, None));
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    assert_eq!(
        member_row(&r, "doc.sidecar.json")["sidecar"]["ingestion"]["status"],
        "MALFORMED_DOCUMENT"
    );
    assert!(
        !serde_json::to_string(&r)
            .unwrap()
            .contains("smuggled-prose")
    );

    // 5. Inconsistent coverage (pages_processed > pages_total) -> MALFORMED_DOCUMENT
    let bad_cov = serde_json::to_vec(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "doc.txt", "sha256": sha(doc_src) },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": { "kind": "document_parse", "path": "doc.extracted.txt", "sha256": sha(content_bytes) },
        "coverage": { "scope": "FULL", "pages_total": 4, "pages_processed": 9 }
    }))
    .unwrap();
    fs::write(src.join("doc.sidecar.json"), &bad_cov).unwrap();
    put_json(&manifest_path, make_manifest(&bad_cov, true, None));
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    assert_eq!(
        member_row(&r, "doc.sidecar.json")["sidecar"]["ingestion"]["status"],
        "MALFORMED_DOCUMENT"
    );

    // 6. Unknown schema -> UNKNOWN_SCHEMA / SIDECAR_UNKNOWN_SCHEMA / BROKEN_REF
    let unknown_schema = serde_json::to_vec(&json!({
        "schema": "wed-sidecar/99",
        "source": { "path": "doc.txt", "sha256": sha(doc_src) },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": { "kind": "document_parse", "sha256": sha(content_bytes) },
        "coverage": { "scope": "FULL" }
    }))
    .unwrap();
    fs::write(src.join("doc.sidecar.json"), &unknown_schema).unwrap();
    put_json(&manifest_path, make_manifest(&unknown_schema, true, None));
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    let sc = member_row(&r, "doc.sidecar.json");
    assert_eq!(sc["reason"], "SIDECAR_UNKNOWN_SCHEMA");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "UNKNOWN_SCHEMA");
    assert_eq!(
        sc["sidecar"]["ingestion"]["document_schema"],
        "wed-sidecar/99"
    );

    // 7. Duplicate JSON keys -> DUPLICATE_KEYS / SIDECAR_DUPLICATE_KEYS / BROKEN_REF
    let dup_keys = format!(
        r#"{{"schema":"wed-sidecar/1","source":{{"path":"doc.txt","sha256":"{}"}},"extractor":{{"producer":"docling","producer":"mineru","version":"2.15.0"}},"content":{{"kind":"document_parse","sha256":"{}"}},"coverage":{{"scope":"FULL"}}}}"#,
        sha(doc_src),
        sha(content_bytes)
    );
    fs::write(src.join("doc.sidecar.json"), dup_keys.as_bytes()).unwrap();
    put_json(
        &manifest_path,
        make_manifest(dup_keys.as_bytes(), true, None),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    let sc = member_row(&r, "doc.sidecar.json");
    assert_eq!(sc["reason"], "SIDECAR_DUPLICATE_KEYS");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "DUPLICATE_KEYS");

    // 8a. Oversized via manifest ingest.max_bytes -> OVERSIZED_DOCUMENT / SIDECAR_OVERSIZED
    let valid_small = serde_json::to_vec(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "doc.txt", "sha256": sha(doc_src) },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": { "kind": "document_parse", "path": "doc.extracted.txt", "sha256": sha(content_bytes) },
        "coverage": { "scope": "FULL" }
    }))
    .unwrap();
    fs::write(src.join("doc.sidecar.json"), &valid_small).unwrap();
    put_json(&manifest_path, make_manifest(&valid_small, true, Some(64)));
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    let sc = member_row(&r, "doc.sidecar.json");
    assert_eq!(sc["reason"], "SIDECAR_OVERSIZED");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "OVERSIZED_DOCUMENT");

    // 8b. Oversized exceeding hard default ceiling (256 KiB) -> OVERSIZED_DOCUMENT
    let mut padded = valid_small;
    padded.resize(256 * 1024 + 64, b' ');
    fs::write(src.join("doc.sidecar.json"), &padded).unwrap();
    put_json(&manifest_path, make_manifest(&padded, true, None));
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    let sc = member_row(&r, "doc.sidecar.json");
    assert_eq!(sc["reason"], "SIDECAR_OVERSIZED");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "OVERSIZED_DOCUMENT");
}

#[test]
fn sidecar_ingestion_stale_source_mismatches_and_content_verification_failures() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");

    let anchor = b"anchor member\n";
    let src_v1 = b"source document v1\n";
    let src_v2 = b"source document v2 modified after extraction\n";
    let other_src = b"other document\n";
    let content_v1 = b"extracted text v1\n";
    let content_tampered = b"tampered extracted text\n";

    fs::write(src.join("anchor.txt"), anchor).unwrap();
    fs::write(src.join("doc.txt"), src_v1).unwrap();
    fs::write(src.join("other.txt"), other_src).unwrap();
    fs::write(src.join("doc.md"), content_v1).unwrap();

    let sidecar_v1 = serde_json::to_vec(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "doc.txt", "sha256": sha(src_v1), "bytes": src_v1.len() },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": { "kind": "document_parse", "path": "doc.md", "sha256": sha(content_v1), "bytes": content_v1.len() },
        "coverage": { "scope": "FULL", "pages_total": 2, "pages_processed": 2 }
    }))
    .unwrap();
    fs::write(src.join("doc.sidecar.json"), &sidecar_v1).unwrap();

    // 1a. Stale source: source changed on disk while manifest still pins v1
    fs::write(src.join("doc.txt"), src_v2).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "stale-v1",
            "kind": "test",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                "doc.txt": { "required": true, "digest": sha(src_v1) },
                "doc.md": { "required": true, "digest": sha(content_v1) },
                "doc.sidecar.json": {
                    "required": true,
                    "digest": sha(&sidecar_v1),
                    "sidecar_of": {
                        "path": "doc.txt",
                        "digest": sha(src_v1),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "INCOMPLETE_MISSING_REQUIRED");
    assert_eq!(r["completeness"]["members_verified"], 2);
    assert_eq!(r["completeness"]["drift_count"], 2);
    let sc = member_row(&r, "doc.sidecar.json");
    assert_eq!(sc["status"], "MISMATCH");
    assert_eq!(sc["reason"], "SIDECAR_SOURCE_STALE");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "STALE_SOURCE");
    assert_eq!(
        sc["sidecar"]["ingestion"]["declared_source_sha256"],
        sha(src_v1)
    );
    assert_eq!(
        sc["sidecar"]["ingestion"]["observed_source_sha256"],
        sha(src_v2)
    );

    // 1b. Stale source even when manifest was re-sealed to v2 without re-running extractor
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "stale-resealed",
            "kind": "test",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                "doc.txt": { "required": true, "digest": sha(src_v2) },
                "doc.md": { "required": true, "digest": sha(content_v1) },
                "doc.sidecar.json": {
                    "required": true,
                    "digest": sha(&sidecar_v1),
                    "sidecar_of": {
                        "path": "doc.txt",
                        "digest": sha(src_v2),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "INCOMPLETE_MISSING_REQUIRED");
    assert_eq!(r["completeness"]["members_verified"], 3);
    assert_eq!(r["completeness"]["drift_count"], 1);
    let sc = member_row(&r, "doc.sidecar.json");
    assert_eq!(sc["sidecar"]["binding_status"], "SOURCE_HASH_BOUND");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "STALE_SOURCE");
    assert_eq!(sc["reason"], "SIDECAR_SOURCE_STALE");

    // 2. Source unavailable (bound source deleted while sidecar exists)
    fs::remove_file(src.join("doc.txt")).unwrap();
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    let sc = member_row(&r, "doc.sidecar.json");
    assert_eq!(sc["sidecar"]["binding_status"], "SOURCE_MISSING");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "SOURCE_UNAVAILABLE");
    assert_eq!(sc["reason"], "UNRESOLVABLE_REF");
    fs::write(src.join("doc.txt"), src_v1).unwrap();

    // 3. Mismatched source path (sidecar claims source is other.txt while bound to doc.txt)
    let wrong_path_sc = serde_json::to_vec(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "other.txt", "sha256": sha(other_src) },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": { "kind": "document_parse", "path": "doc.md", "sha256": sha(content_v1) },
        "coverage": { "scope": "FULL" }
    }))
    .unwrap();
    fs::write(src.join("doc.sidecar.json"), &wrong_path_sc).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "wrong-source-path",
            "kind": "test",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                "doc.txt": { "required": true, "digest": sha(src_v1) },
                "doc.md": { "required": true, "digest": sha(content_v1) },
                "doc.sidecar.json": {
                    "required": true,
                    "digest": sha(&wrong_path_sc),
                    "sidecar_of": {
                        "path": "doc.txt",
                        "digest": sha(src_v1),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    let sc = member_row(&r, "doc.sidecar.json");
    assert_eq!(sc["reason"], "SIDECAR_SOURCE_PATH_MISMATCH");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "SOURCE_PATH_MISMATCH");
    assert!(sc["sidecar"]["ingestion"]["declared_source_path"].is_null());
    assert_eq!(
        sc["sidecar"]["ingestion"]["source_of_truth_path"],
        "doc.txt"
    );
    assert!(
        !serde_json::to_string(&sc["sidecar"])
            .unwrap()
            .contains("other.txt")
    );

    // 4. Extractor mismatches vs manifest expectation (producer, schema, expected_kind)
    fs::write(src.join("doc.sidecar.json"), &sidecar_v1).unwrap();
    for (label, expected_producer, expected_schema, expected_kind) in [
        (
            "producer",
            "mineru",
            "wed-sidecar/1",
            Some("document_parse"),
        ),
        ("schema", "docling", "legacy-ocr/1", Some("document_parse")),
        ("kind", "docling", "wed-sidecar/1", Some("ocr")),
    ] {
        put_json(
            &manifest_path,
            json!({
                "schema": "wed-unit/1",
                "id": format!("extractor-mismatch-{label}"),
                "kind": "test",
                "extras_policy": "allow",
                "members": {
                    "anchor.txt": { "required": true, "digest": sha(anchor) },
                    "doc.txt": { "required": true, "digest": sha(src_v1) },
                    "doc.md": { "required": true, "digest": sha(content_v1) },
                    "doc.sidecar.json": {
                        "required": true,
                        "digest": sha(&sidecar_v1),
                        "sidecar_of": {
                            "path": "doc.txt",
                            "digest": sha(src_v1),
                            "producer": expected_producer,
                            "schema": expected_schema,
                            "ingest": { "expected_kind": expected_kind }
                        }
                    }
                }
            }),
        );
        let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
        assert_status_separation(&r);
        assert_eq!(
            r["completeness"]["status"], "INCOMPLETE_MISSING_REQUIRED",
            "case={label}"
        );
        let sc = member_row(&r, "doc.sidecar.json");
        assert_eq!(sc["reason"], "SIDECAR_EXTRACTOR_MISMATCH", "case={label}");
        assert_eq!(
            sc["sidecar"]["ingestion"]["status"], "EXTRACTOR_MISMATCH",
            "case={label}"
        );
    }

    // 5. Content digest mismatch (content file tampered on disk)
    fs::write(src.join("doc.md"), content_tampered).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "content-digest-mismatch",
            "kind": "test",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                "doc.txt": { "required": true, "digest": sha(src_v1) },
                "doc.md": { "required": true, "digest": sha(content_tampered) },
                "doc.sidecar.json": {
                    "required": true,
                    "digest": sha(&sidecar_v1),
                    "sidecar_of": {
                        "path": "doc.txt",
                        "digest": sha(src_v1),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "INCOMPLETE_MISSING_REQUIRED");
    assert_eq!(r["completeness"]["drift_count"], 1);
    let sc = member_row(&r, "doc.sidecar.json");
    assert_eq!(sc["reason"], "SIDECAR_CONTENT_MISMATCH");
    assert_eq!(
        sc["sidecar"]["ingestion"]["status"],
        "CONTENT_DIGEST_MISMATCH"
    );
    assert_eq!(
        sc["sidecar"]["ingestion"]["content"]["verification_status"],
        "DIGEST_MISMATCH"
    );

    // 6. Content byte-size mismatch (sidecar declares right sha256 but wrong content.bytes)
    fs::write(src.join("doc.md"), content_v1).unwrap();
    let bad_size_sc = serde_json::to_vec(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "doc.txt", "sha256": sha(src_v1) },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": { "kind": "document_parse", "path": "doc.md", "sha256": sha(content_v1), "bytes": 9999 },
        "coverage": { "scope": "FULL" }
    }))
    .unwrap();
    fs::write(src.join("doc.sidecar.json"), &bad_size_sc).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "content-size-mismatch",
            "kind": "test",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                "doc.txt": { "required": true, "digest": sha(src_v1) },
                "doc.md": { "required": true, "digest": sha(content_v1) },
                "doc.sidecar.json": {
                    "required": true,
                    "digest": sha(&bad_size_sc),
                    "sidecar_of": {
                        "path": "doc.txt",
                        "digest": sha(src_v1),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    let sc = member_row(&r, "doc.sidecar.json");
    assert_eq!(
        sc["sidecar"]["ingestion"]["status"],
        "CONTENT_DIGEST_MISMATCH"
    );
    assert_eq!(
        sc["sidecar"]["ingestion"]["content"]["verification_status"],
        "SIZE_MISMATCH"
    );

    // 7. Content missing on disk -> CONTENT_MISSING / SIDECAR_CONTENT_MISSING / BROKEN_REF
    fs::write(src.join("doc.sidecar.json"), &sidecar_v1).unwrap();
    fs::remove_file(src.join("doc.md")).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "content-missing",
            "kind": "test",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                "doc.txt": { "required": true, "digest": sha(src_v1) },
                "doc.md": { "role": "extracted", "required": false, "digest": sha(content_v1) },
                "doc.sidecar.json": {
                    "required": true,
                    "digest": sha(&sidecar_v1),
                    "sidecar_of": {
                        "path": "doc.txt",
                        "digest": sha(src_v1),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    let sc = member_row(&r, "doc.sidecar.json");
    assert_eq!(sc["reason"], "SIDECAR_CONTENT_MISSING");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "CONTENT_MISSING");
    assert_eq!(
        sc["sidecar"]["ingestion"]["content"]["verification_status"],
        "MISSING"
    );

    // 8. Content unresolvable (directory at content.path) -> CONTENT_UNRESOLVABLE / BROKEN_REF
    fs::create_dir(src.join("doc.md")).unwrap();
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    let sc = member_row(&r, "doc.sidecar.json");
    assert_eq!(sc["reason"], "SIDECAR_CONTENT_UNRESOLVABLE");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "CONTENT_UNRESOLVABLE");
    assert_eq!(
        sc["sidecar"]["ingestion"]["content"]["verification_status"],
        "UNRESOLVABLE"
    );
}

#[test]
fn sidecar_ingestion_privacy_controls_opaque_taint_and_adversarial_completeness_claim() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");

    let anchor = b"verified anchor\n";
    let pdf = b"%PDF-1.4 opaque document\n";
    let plain = b"plain source\n";
    let extracted = b"extracted text\n";
    fs::write(src.join("anchor.txt"), anchor).unwrap();
    fs::write(src.join("paper.pdf"), pdf).unwrap();
    fs::write(src.join("plain.txt"), plain).unwrap();
    fs::write(src.join("extracted.txt"), extracted).unwrap();

    // 1. Opaque .pdf source WITHOUT opaque_opt_in -> OPAQUE_TAINT_BLOCKED (document not parsed)
    let pdf_sc = serde_json::to_vec(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "paper.pdf", "sha256": sha(pdf) },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": { "kind": "document_parse", "path": "extracted.txt", "sha256": sha(extracted) },
        "coverage": { "scope": "FULL", "pages_total": 3, "pages_processed": 3 }
    }))
    .unwrap();
    fs::write(src.join("paper.sidecar.json"), &pdf_sc).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "opaque-no-optin",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                "paper.pdf": { "required": true, "digest": sha(pdf) },
                "paper.sidecar.json": {
                    "required": true,
                    "digest": sha(&pdf_sc),
                    "sidecar_of": {
                        "path": "paper.pdf",
                        "digest": sha(pdf),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    assert_eq!(r["completeness"]["members_verified"], 2);
    let sc = member_row(&r, "paper.sidecar.json");
    assert_eq!(sc["reason"], "OPAQUE_TAINT_BLOCKED");
    assert_eq!(sc["sidecar"]["binding_status"], "OPAQUE_TAINT_BLOCKED");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "OPAQUE_TAINT_BLOCKED");
    assert!(sc["sidecar"]["ingestion"]["extractor"].is_null());

    // 2. Opaque sidecar member (opaque: true) on plain source without opt-in -> OPAQUE_TAINT_BLOCKED
    let plain_sc = serde_json::to_vec(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "plain.txt", "sha256": sha(plain) },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": { "kind": "document_parse", "path": "extracted.txt", "sha256": sha(extracted) },
        "coverage": { "scope": "FULL" }
    }))
    .unwrap();
    fs::write(src.join("plain.sidecar.json"), &plain_sc).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "opaque-sidecar-flag",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                "plain.txt": { "required": true, "digest": sha(plain) },
                "plain.sidecar.json": {
                    "required": true,
                    "opaque": true,
                    "digest": sha(&plain_sc),
                    "sidecar_of": {
                        "path": "plain.txt",
                        "digest": sha(plain),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    let sc = member_row(&r, "plain.sidecar.json");
    assert_eq!(sc["reason"], "OPAQUE_TAINT_BLOCKED");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "OPAQUE_TAINT_BLOCKED");

    // 3. Sensitive metadata token (API key pattern in extractor.model) -> PRIVACY_BLOCKED without echo
    let secret_token = ["sk-", "proj1234567890abcd"].concat();
    let sensitive_meta_sc = serde_json::to_vec(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "plain.txt", "sha256": sha(plain) },
        "extractor": {
            "producer": "docling",
            "version": "2.15.0",
            "model": secret_token
        },
        "content": { "kind": "document_parse", "path": "extracted.txt", "sha256": sha(extracted) },
        "coverage": { "scope": "FULL" }
    }))
    .unwrap();
    fs::write(src.join("plain.sidecar.json"), &sensitive_meta_sc).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "privacy-sensitive-meta",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                "plain.txt": { "required": true, "digest": sha(plain) },
                "plain.sidecar.json": {
                    "required": true,
                    "digest": sha(&sensitive_meta_sc),
                    "sidecar_of": {
                        "path": "plain.txt",
                        "digest": sha(plain),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let out = cli(&["unit-check", "--manifest"], &[&manifest_path, &src]);
    assert!(out.status.success());
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout_str.contains(&secret_token));
    assert!(!stderr_str.contains(&secret_token));
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    let sc = member_row(&r, "plain.sidecar.json");
    assert_eq!(sc["reason"], "SIDECAR_PRIVACY_BLOCKED");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "PRIVACY_BLOCKED");
    assert!(sc["sidecar"]["ingestion"]["extractor"].is_null());

    // 4. Sensitive content.path ("secrets/extracted.md") -> PRIVACY_BLOCKED without echo
    let sensitive_path_sc = serde_json::to_vec(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "plain.txt", "sha256": sha(plain) },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": { "kind": "document_parse", "path": "secrets/extracted.md", "sha256": sha(extracted) },
        "coverage": { "scope": "FULL" }
    }))
    .unwrap();
    fs::write(src.join("plain.sidecar.json"), &sensitive_path_sc).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "privacy-sensitive-path",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                "plain.txt": { "required": true, "digest": sha(plain) },
                "plain.sidecar.json": {
                    "required": true,
                    "digest": sha(&sensitive_path_sc),
                    "sidecar_of": {
                        "path": "plain.txt",
                        "digest": sha(plain),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    let sc = member_row(&r, "plain.sidecar.json");
    assert_eq!(sc["reason"], "SIDECAR_PRIVACY_BLOCKED");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "PRIVACY_BLOCKED");
    assert!(sc["sidecar"]["ingestion"]["content"].is_null());
    assert!(
        !serde_json::to_string(&r)
            .unwrap()
            .contains("secrets/extracted.md")
    );

    // 5. Adversarial sidecar trying to claim completeness for an incomplete unit:
    //    (a) Missing required source paper.pdf with FULL-coverage sidecar -> stays BROKEN_REF / RETAINED_INCOMPLETE
    fs::remove_file(src.join("paper.pdf")).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "adversarial-missing-source",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                "paper.pdf": { "required": true, "digest": sha(pdf) },
                "extracted.txt": { "required": true, "digest": sha(extracted) },
                "paper.sidecar.json": {
                    "required": true,
                    "digest": sha(&pdf_sc),
                    "opaque_opt_in": local_opaque_opt_in(),
                    "sidecar_of": {
                        "path": "paper.pdf",
                        "digest": sha(pdf),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_ne!(r["completeness"]["status"], "COMPLETE");
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    assert_eq!(r["disposition"], "RETAINED_INCOMPLETE");
    assert_eq!(
        member_row(&r, "paper.sidecar.json")["sidecar"]["ingestion"]["status"],
        "SOURCE_UNAVAILABLE"
    );

    //    (b) Sidecar attempting to inject "completeness": "COMPLETE" -> rejected as MALFORMED_DOCUMENT
    let spoof_sc = serde_json::to_vec(&json!({
        "schema": "wed-sidecar/1",
        "completeness": "COMPLETE",
        "source": { "path": "plain.txt", "sha256": sha(plain) },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": { "kind": "document_parse", "path": "extracted.txt", "sha256": sha(extracted) },
        "coverage": { "scope": "FULL" }
    }))
    .unwrap();
    fs::write(src.join("plain.sidecar.json"), &spoof_sc).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "adversarial-spoof",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                "plain.txt": { "required": true, "digest": sha(plain) },
                "plain.sidecar.json": {
                    "required": true,
                    "digest": sha(&spoof_sc),
                    "sidecar_of": {
                        "path": "plain.txt",
                        "digest": sha(plain),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    assert_eq!(r["disposition"], "RETAINED_INCOMPLETE");
    assert_eq!(
        member_row(&r, "plain.sidecar.json")["sidecar"]["ingestion"]["status"],
        "MALFORMED_DOCUMENT"
    );
}

#[test]
fn sidecar_ingestion_disposition_invariance_across_all_completeness_states() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_without = lab.0.join("without.json");
    let manifest_with = lab.0.join("with.json");

    let main_bytes = b"primary required source document\n";
    let opt_bytes = b"optional member bytes\n";
    let req2_bytes = b"second required member bytes\n";
    let extracted_bytes = b"# Primary Document\nExtracted content.\n";
    let sidecar_bytes = serde_json::to_vec(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "primary.txt", "sha256": sha(main_bytes), "bytes": main_bytes.len() },
        "extractor": { "producer": "docling", "version": "2.15.0", "model": "docling-layout-heron-v1" },
        "content": { "kind": "document_parse", "path": "primary.md", "sha256": sha(extracted_bytes), "bytes": extracted_bytes.len(), "media_type": "text/markdown" },
        "coverage": { "scope": "FULL", "pages_total": 1, "pages_processed": 1 }
    }))
    .unwrap();

    fs::write(src.join("primary.txt"), main_bytes).unwrap();

    let add_sidecar_members = |mut members: serde_json::Map<String, Value>| {
        members.insert(
            "primary.md".to_owned(),
            json!({ "role": "extracted", "required": true, "digest": sha(extracted_bytes), "logical_bytes": extracted_bytes.len() }),
        );
        members.insert(
            "primary.sidecar.json".to_owned(),
            json!({
                "role": "sidecar",
                "required": true,
                "digest": sha(&sidecar_bytes),
                "logical_bytes": sidecar_bytes.len(),
                "sidecar_of": {
                    "path": "primary.txt",
                    "digest": sha(main_bytes),
                    "producer": "docling",
                    "schema": "wed-sidecar/1",
                    "ingest": { "expected_kind": "document_parse" }
                }
            }),
        );
        members
    };

    let check_pair = |case: &str,
                      expected_completeness: &str,
                      expected_disposition: &str,
                      extras_policy: &str,
                      base_members: serde_json::Map<String, Value>| {
        // Without sidecar files on disk
        let _ = fs::remove_file(src.join("primary.md"));
        let _ = fs::remove_file(src.join("primary.sidecar.json"));
        put_json(
            &manifest_without,
            json!({
                "schema": "wed-unit/1",
                "id": format!("inv-without-{case}"),
                "kind": "invariance",
                "extras_policy": extras_policy,
                "members": base_members
            }),
        );
        let r_without = ok(cli(
            &["unit-check", "--manifest"],
            &[&manifest_without, &src],
        ));
        assert_status_separation(&r_without);
        assert_eq!(
            r_without["completeness"]["status"], expected_completeness,
            "without case={case}"
        );
        assert_eq!(
            r_without["disposition"], expected_disposition,
            "without case={case}"
        );

        // With valid verified ingested sidecar added
        fs::write(src.join("primary.md"), extracted_bytes).unwrap();
        fs::write(src.join("primary.sidecar.json"), &sidecar_bytes).unwrap();
        let with_members = add_sidecar_members(base_members);
        put_json(
            &manifest_with,
            json!({
                "schema": "wed-unit/1",
                "id": format!("inv-with-{case}"),
                "kind": "invariance",
                "extras_policy": extras_policy,
                "members": with_members
            }),
        );
        let r_with = ok(cli(&["unit-check", "--manifest"], &[&manifest_with, &src]));
        assert_status_separation(&r_with);
        assert_eq!(
            r_with["completeness"]["status"], r_without["completeness"]["status"],
            "completeness changed with sidecar in case={case}"
        );
        assert_eq!(
            r_with["disposition"], r_without["disposition"],
            "disposition changed with sidecar in case={case}"
        );
        let sc = member_row(&r_with, "primary.sidecar.json");
        assert_eq!(
            sc["sidecar"]["ingestion"]["status"], "INGESTED_FULL",
            "sidecar must be validly ingested (non-vacuous) in case={case}"
        );
        assert_eq!(
            sc["sidecar"]["ingestion"]["authority"], "ASSOCIATION_ONLY_SOURCE_IS_TRUTH",
            "case={case}"
        );
    };

    // 1. COMPLETE -> COMPLETE_UNEVALUATED
    let mut m = serde_json::Map::new();
    m.insert(
        "primary.txt".to_owned(),
        json!({ "role": "source", "required": true, "digest": sha(main_bytes) }),
    );
    check_pair(
        "complete",
        "COMPLETE",
        "COMPLETE_UNEVALUATED",
        "forbid_candidates",
        m.clone(),
    );

    // 2. COMPLETE_MISSING_OPTIONAL -> RETAINED_INCOMPLETE
    let mut m_opt = m.clone();
    m_opt.insert(
        "optional.txt".to_owned(),
        json!({ "role": "notes", "required": false, "digest": sha(opt_bytes) }),
    );
    check_pair(
        "missing-optional",
        "COMPLETE_MISSING_OPTIONAL",
        "RETAINED_INCOMPLETE",
        "forbid_candidates",
        m_opt,
    );

    // 3. INCOMPLETE_MISSING_REQUIRED -> RETAINED_INCOMPLETE
    let mut m_req = m.clone();
    m_req.insert(
        "missing_req.json".to_owned(),
        json!({ "role": "report", "required": true, "digest": sha(req2_bytes) }),
    );
    check_pair(
        "missing-required",
        "INCOMPLETE_MISSING_REQUIRED",
        "RETAINED_INCOMPLETE",
        "forbid_candidates",
        m_req,
    );

    // 4. INCOMPLETE_UNDECLARED_EXTRAS -> RETAINED_INCOMPLETE
    fs::write(src.join("stray.md"), b"undeclared\n").unwrap();
    check_pair(
        "undeclared-extras",
        "INCOMPLETE_UNDECLARED_EXTRAS",
        "RETAINED_INCOMPLETE",
        "forbid_candidates",
        m.clone(),
    );
    fs::remove_file(src.join("stray.md")).unwrap();

    // 5. BROKEN_REF -> RETAINED_INCOMPLETE
    fs::create_dir(src.join("broken_dir.json")).unwrap();
    let mut m_broken = m.clone();
    m_broken.insert(
        "broken_dir.json".to_owned(),
        json!({ "role": "report", "required": true, "digest": sha(req2_bytes) }),
    );
    check_pair(
        "broken-ref",
        "BROKEN_REF",
        "RETAINED_INCOMPLETE",
        "forbid_candidates",
        m_broken,
    );
    fs::remove_dir(src.join("broken_dir.json")).unwrap();

    // 6a. UNVERIFIABLE (absent manifest) -> UNVERIFIABLE_RETAIN
    let _ = fs::remove_file(src.join("primary.md"));
    let _ = fs::remove_file(src.join("primary.sidecar.json"));
    let unv_without = ok(cli(&["unit-check"], &[&src]));
    assert_status_separation(&unv_without);
    assert_eq!(unv_without["completeness"]["status"], "UNVERIFIABLE");
    assert_eq!(unv_without["disposition"], "UNVERIFIABLE_RETAIN");

    fs::write(src.join("primary.md"), extracted_bytes).unwrap();
    fs::write(src.join("primary.sidecar.json"), &sidecar_bytes).unwrap();
    let unv_with = ok(cli(&["unit-check"], &[&src]));
    assert_status_separation(&unv_with);
    assert_eq!(unv_with["completeness"]["status"], "UNVERIFIABLE");
    assert_eq!(unv_with["disposition"], unv_without["disposition"]);

    // 6b. UNVERIFIABLE (manifest present, unreadable subtree under forbid_all) -> UNVERIFIABLE_RETAIN
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let locked = src.join("locked_inv");
        fs::create_dir(&locked).unwrap();
        let _lock = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .custom_flags(0x0200_0000)
            .open(&locked)
            .unwrap();
        check_pair(
            "unverifiable-unreadable",
            "UNVERIFIABLE",
            "UNVERIFIABLE_RETAIN",
            "forbid_all",
            m,
        );
    }
}

#[test]
fn sidecar_ingestion_unit_manifest_roundtrip_a07_compat_and_read_only_idempotency() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let spec_path = lab.0.join("spec.json");
    let manifest_path = lab.0.join("manifest.json");

    let doc = b"plain source document\n";
    let md = b"# Parsed\nContent\n";
    let sidecar_doc = serde_json::to_vec_pretty(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "doc.txt", "sha256": sha(doc), "bytes": doc.len() },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": { "kind": "document_parse", "path": "doc.md", "sha256": sha(md), "bytes": md.len(), "media_type": "text/markdown" },
        "coverage": { "scope": "FULL", "pages_total": 1, "pages_processed": 1 }
    }))
    .unwrap();
    let legacy_bin: &[u8] = b"\x00\xfelegacy-a07-hash-only-sidecar\xff";

    fs::write(src.join("doc.txt"), doc).unwrap();
    fs::write(src.join("doc.md"), md).unwrap();
    fs::write(src.join("doc.sidecar.json"), &sidecar_doc).unwrap();
    fs::write(src.join("doc.legacy.bin"), legacy_bin).unwrap();

    // Seal via unit-manifest with both an ingested sidecar and a legacy a07 hash-only sidecar
    put_json(
        &spec_path,
        json!({
            "schema": "wed-unit-spec/1",
            "id": "roundtrip-compat",
            "kind": "document",
            "extras_policy": "forbid_candidates",
            "members": {
                "doc.txt": { "role": "source", "required": true },
                "doc.md": { "role": "extracted", "required": true },
                "doc.sidecar.json": {
                    "role": "sidecar",
                    "required": true,
                    "sidecar_of": {
                        "path": "doc.txt",
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": { "expected_kind": "document_parse" }
                    }
                },
                "doc.legacy.bin": {
                    "role": "sidecar",
                    "required": true,
                    "sidecar_of": {
                        "path": "doc.txt",
                        "producer": "local_ocr",
                        "schema": "ocr-sidecar/1"
                    }
                }
            }
        }),
    );

    let tracked = [
        src.join("doc.txt"),
        src.join("doc.md"),
        src.join("doc.sidecar.json"),
        src.join("doc.legacy.bin"),
    ];
    let before_bytes: Vec<Vec<u8>> = tracked.iter().map(|p| fs::read(p).unwrap()).collect();
    let before_mtimes: Vec<_> = tracked
        .iter()
        .map(|p| fs::metadata(p).unwrap().modified().unwrap())
        .collect();
    let inv_before = ok(cli(&["inventory"], &[&src]));

    let sealed = ok(cli(
        &["unit-manifest", "--spec", spec_path.to_str().unwrap()],
        &[&src],
    ));
    // Verify legacy sidecar omits "ingest" key while ingested sidecar preserves it
    assert!(
        sealed["members"]["doc.legacy.bin"]["sidecar_of"]
            .as_object()
            .unwrap()
            .get("ingest")
            .is_none()
    );
    assert_eq!(
        sealed["members"]["doc.sidecar.json"]["sidecar_of"]["ingest"]["expected_kind"],
        "document_parse"
    );
    put_json(&manifest_path, sealed);

    let first = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    let second = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_eq!(first, second);
    assert_status_separation(&first);
    assert_eq!(first["completeness"]["status"], "COMPLETE");
    assert_eq!(first["completeness"]["members_verified"], 4);

    // Legacy a07 hash-only sidecar report MUST NOT contain an "ingestion" field
    let legacy_row = member_row(&first, "doc.legacy.bin");
    assert_eq!(legacy_row["sidecar"]["binding_status"], "SOURCE_HASH_BOUND");
    assert!(
        legacy_row["sidecar"]
            .as_object()
            .unwrap()
            .get("ingestion")
            .is_none()
    );

    // Ingested sidecar report verifies INGESTED_FULL
    let ingested_row = member_row(&first, "doc.sidecar.json");
    assert_eq!(
        ingested_row["sidecar"]["ingestion"]["status"],
        "INGESTED_FULL"
    );

    // Read-only & idempotency check: zero byte or mtime changes
    let inv_after = ok(cli(&["inventory"], &[&src]));
    assert_eq!(inv_before["snapshot"], inv_after["snapshot"]);
    for ((path, expected_bytes), expected_mtime) in
        tracked.iter().zip(before_bytes).zip(before_mtimes)
    {
        assert_eq!(fs::read(path).unwrap(), expected_bytes);
        assert_eq!(
            fs::metadata(path).unwrap().modified().unwrap(),
            expected_mtime
        );
    }
}

#[test]
fn sidecar_ingestion_rejects_undeclared_source_member_while_preserving_a07_binding() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");
    let spec_path = lab.0.join("spec.json");

    let anchor = b"verified anchor member\n";
    let undeclared = b"existing but undeclared workspace file\n";
    let extracted = b"extracted text\n";
    let legacy_bin: &[u8] = b"\x00\xfflegacy-a07-sidecar\xfe";
    let sidecar_doc = serde_json::to_vec_pretty(&json!({
        "schema": "wed-sidecar/1",
        "source": {
            "path": "undeclared.txt",
            "sha256": sha(undeclared),
            "bytes": undeclared.len()
        },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": {
            "kind": "document_parse",
            "path": "undeclared.md",
            "sha256": sha(extracted),
            "bytes": extracted.len()
        },
        "coverage": { "scope": "FULL", "pages_total": 1, "pages_processed": 1 }
    }))
    .unwrap();

    fs::write(src.join("anchor.txt"), anchor).unwrap();
    fs::write(src.join("undeclared.txt"), undeclared).unwrap();
    fs::write(src.join("undeclared.md"), extracted).unwrap();
    fs::write(src.join("undeclared.sidecar.json"), &sidecar_doc).unwrap();
    fs::write(src.join("undeclared.legacy.bin"), legacy_bin).unwrap();

    // 1. Ingest-enabled sidecar bound to an existing undeclared file must fail closed at exit 2
    //    and never report INGESTED_*.
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ingest-undeclared-source",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "role": "artifact", "required": true, "digest": sha(anchor) },
                "undeclared.sidecar.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&sidecar_doc),
                    "sidecar_of": {
                        "path": "undeclared.txt",
                        "digest": sha(undeclared),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let out = cli(&["unit-check", "--manifest"], &[&manifest_path, &src]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("sidecar_of.path must name a declared member when ingest is enabled"),
        "{stderr}"
    );
    assert!(!stderr.contains("INGESTED_"), "{stderr}");

    // 2. unit-manifest --spec also rejects ingest-enabled binding to an undeclared member.
    put_json(
        &spec_path,
        json!({
            "schema": "wed-unit-spec/1",
            "id": "ingest-undeclared-spec",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "role": "artifact", "required": true },
                "undeclared.sidecar.json": {
                    "role": "sidecar",
                    "required": true,
                    "sidecar_of": {
                        "path": "undeclared.txt",
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    denied(
        cli(
            &["unit-manifest", "--spec", spec_path.to_str().unwrap()],
            &[&src],
        ),
        "sidecar_of.path must name a declared member when ingest is enabled",
    );

    // 3. Non-ingest a07 binding to an existing undeclared file under extras_policy: allow is unchanged.
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "a07-undeclared-source",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "role": "artifact", "required": true, "digest": sha(anchor) },
                "undeclared.legacy.bin": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(legacy_bin),
                    "sidecar_of": {
                        "path": "undeclared.txt",
                        "digest": sha(undeclared),
                        "producer": "local_ocr",
                        "schema": "ocr-sidecar/1"
                    }
                }
            }
        }),
    );
    let legacy = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&legacy);
    assert_eq!(legacy["completeness"]["status"], "COMPLETE");
    assert_eq!(legacy["completeness"]["members_verified"], 2);
    let legacy_row = member_row(&legacy, "undeclared.legacy.bin");
    assert_eq!(legacy_row["sidecar"]["binding_status"], "SOURCE_HASH_BOUND");
    assert!(
        legacy_row["sidecar"]
            .as_object()
            .unwrap()
            .get("ingestion")
            .is_none()
    );
}

#[test]
fn sidecar_path_taint_is_scoped_to_ingest_preserving_a07_config_json() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");
    let spec_path = lab.0.join("spec.json");

    let notes = b"plain non-opaque notes\n";
    let config_sidecar = serde_json::to_vec_pretty(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "notes.md", "sha256": sha(notes), "bytes": notes.len() },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": { "kind": "media_metadata" },
        "coverage": { "scope": "METADATA_ONLY", "limitations": ["METADATA_ONLY"] }
    }))
    .unwrap();
    fs::write(src.join("notes.md"), notes).unwrap();
    fs::write(src.join("config.json"), &config_sidecar).unwrap();

    // 1. Non-ingest (a07) sidecar named config.json preserves a07 behavior: SOURCE_HASH_BOUND,
    //    COMPLETE, zero ingestion field.
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "a07-config-sidecar",
            "kind": "document",
            "members": {
                "notes.md": { "role": "source", "required": true, "digest": sha(notes) },
                "config.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&config_sidecar),
                    "sidecar_of": {
                        "path": "notes.md",
                        "digest": sha(notes),
                        "producer": "docling",
                        "schema": "wed-sidecar/1"
                    }
                }
            }
        }),
    );
    let legacy = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&legacy);
    assert_eq!(legacy["completeness"]["status"], "COMPLETE");
    assert_eq!(legacy["completeness"]["members_verified"], 2);
    assert_eq!(legacy["disposition"], "COMPLETE_UNEVALUATED");
    let legacy_row = member_row(&legacy, "config.json");
    assert_eq!(legacy_row["status"], "VERIFIED");
    assert_eq!(legacy_row["reason"], "OK");
    assert_eq!(legacy_row["sidecar"]["binding_status"], "SOURCE_HASH_BOUND");
    assert_eq!(legacy_row["sidecar"]["association_only"], true);
    assert!(
        legacy_row["sidecar"]
            .as_object()
            .unwrap()
            .get("ingestion")
            .is_none()
    );

    // unit-manifest --spec for non-ingest config.json also succeeds as in a07.
    put_json(
        &spec_path,
        json!({
            "schema": "wed-unit-spec/1",
            "id": "a07-config-spec",
            "kind": "document",
            "members": {
                "notes.md": { "role": "source", "required": true },
                "config.json": {
                    "role": "sidecar",
                    "required": true,
                    "sidecar_of": {
                        "path": "notes.md",
                        "producer": "docling",
                        "schema": "wed-sidecar/1"
                    }
                }
            }
        }),
    );
    let sealed_legacy = ok(cli(
        &["unit-manifest", "--spec", spec_path.to_str().unwrap()],
        &[&src],
    ));
    assert_eq!(
        sealed_legacy["members"]["config.json"]["sidecar_of"]["path"],
        "notes.md"
    );

    // 2. Ingest-enabled sidecar named config.json without opaque_opt_in is tainted and blocked.
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ingest-config-sidecar-blocked",
            "kind": "document",
            "members": {
                "notes.md": { "role": "source", "required": true, "digest": sha(notes) },
                "config.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&config_sidecar),
                    "sidecar_of": {
                        "path": "notes.md",
                        "digest": sha(notes),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let blocked = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&blocked);
    assert_eq!(blocked["completeness"]["status"], "BROKEN_REF");
    assert_eq!(blocked["completeness"]["members_verified"], 1);
    assert_eq!(blocked["disposition"], "RETAINED_INCOMPLETE");
    let blocked_row = member_row(&blocked, "config.json");
    assert_eq!(blocked_row["status"], "BROKEN");
    assert_eq!(blocked_row["reason"], "OPAQUE_TAINT_BLOCKED");
    assert_eq!(
        blocked_row["sidecar"]["binding_status"],
        "OPAQUE_TAINT_BLOCKED"
    );
    assert_eq!(
        blocked_row["sidecar"]["ingestion"]["status"],
        "OPAQUE_TAINT_BLOCKED"
    );
    assert!(blocked_row["sidecar"]["ingestion"]["extractor"].is_null());

    // unit-manifest --spec for ingest-enabled config.json without opt-in fails closed.
    put_json(
        &spec_path,
        json!({
            "schema": "wed-unit-spec/1",
            "id": "ingest-config-spec-blocked",
            "kind": "document",
            "members": {
                "notes.md": { "role": "source", "required": true },
                "config.json": {
                    "role": "sidecar",
                    "required": true,
                    "sidecar_of": {
                        "path": "notes.md",
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    denied(
        cli(
            &["unit-manifest", "--spec", spec_path.to_str().unwrap()],
            &[&src],
        ),
        "OPAQUE_TAINT_BLOCKED",
    );
}

#[test]
fn sidecar_ingestion_content_sha256_optional_without_path_and_required_with_path() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");

    let anchor = b"anchor member\n";
    let clip = b"\x00\x00\x00\x18ftypmp42clip-bytes";
    let doc = b"source doc bytes\n";
    let doc_md = b"# Parsed doc\n";
    fs::write(src.join("anchor.txt"), anchor).unwrap();
    fs::write(src.join("clip.mp4"), clip).unwrap();
    fs::write(src.join("doc.txt"), doc).unwrap();
    fs::write(src.join("doc.md"), doc_md).unwrap();

    // 1. Metadata-only with no content.path and no content.sha256 -> INGESTED_METADATA_ONLY + NO_CONTENT_FILE
    let meta_no_sha = serde_json::to_vec_pretty(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "clip.mp4", "sha256": sha(clip), "bytes": clip.len() },
        "extractor": { "producer": "ffprobe", "version": "7.1.0" },
        "content": { "kind": "media_metadata" },
        "coverage": {
            "scope": "METADATA_ONLY",
            "streams_total": 1,
            "streams_inspected": 1,
            "limitations": ["METADATA_ONLY"]
        },
        "metadata": { "container": "mp4", "video_codec": "h264" }
    }))
    .unwrap();
    fs::write(src.join("clip.ffprobe.json"), &meta_no_sha).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "meta-no-path-no-sha",
            "kind": "media",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                "clip.mp4": { "required": true, "digest": sha(clip) },
                "clip.ffprobe.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&meta_no_sha),
                    "sidecar_of": {
                        "path": "clip.mp4",
                        "digest": sha(clip),
                        "producer": "ffprobe",
                        "schema": "wed-sidecar/1",
                        "ingest": { "expected_kind": "media_metadata" }
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "COMPLETE");
    assert_eq!(r["completeness"]["members_verified"], 3);
    assert_eq!(r["disposition"], "COMPLETE_UNEVALUATED");
    let sc = member_row(&r, "clip.ffprobe.json");
    assert_eq!(sc["status"], "VERIFIED");
    assert_eq!(sc["reason"], "OK");
    let ing = &sc["sidecar"]["ingestion"];
    assert_eq!(ing["status"], "INGESTED_METADATA_ONLY");
    assert_eq!(ing["content"]["verification_status"], "NO_CONTENT_FILE");
    assert!(ing["content"]["path"].is_null());
    assert!(ing["content"]["expected_sha256"].is_null());
    assert!(ing["content"]["hash_alg"].is_null());

    // 2. content.path present with no content.sha256 -> MALFORMED_DOCUMENT / SIDECAR_MALFORMED
    let path_no_sha = serde_json::to_vec_pretty(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "doc.txt", "sha256": sha(doc), "bytes": doc.len() },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": { "kind": "document_parse", "path": "doc.md" },
        "coverage": { "scope": "FULL", "pages_total": 1, "pages_processed": 1 }
    }))
    .unwrap();
    fs::write(src.join("doc.sidecar.json"), &path_no_sha).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "path-present-no-sha",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                "doc.txt": { "required": true, "digest": sha(doc) },
                "doc.md": { "required": true, "digest": sha(doc_md) },
                "doc.sidecar.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&path_no_sha),
                    "sidecar_of": {
                        "path": "doc.txt",
                        "digest": sha(doc),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    assert_eq!(r["completeness"]["members_verified"], 3);
    assert_eq!(r["disposition"], "RETAINED_INCOMPLETE");
    let sc = member_row(&r, "doc.sidecar.json");
    assert_eq!(sc["status"], "BROKEN");
    assert_eq!(sc["reason"], "SIDECAR_MALFORMED");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "MALFORMED_DOCUMENT");

    // 3. content.path absent with invalid content.sha256 -> MALFORMED_DOCUMENT / SIDECAR_MALFORMED
    let bad_opt_sha = serde_json::to_vec_pretty(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "clip.mp4", "sha256": sha(clip) },
        "extractor": { "producer": "ffprobe", "version": "7.1.0" },
        "content": { "kind": "media_metadata", "sha256": "not-a-valid-sha" },
        "coverage": { "scope": "METADATA_ONLY", "limitations": ["METADATA_ONLY"] }
    }))
    .unwrap();
    fs::write(src.join("clip.ffprobe.json"), &bad_opt_sha).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "no-path-invalid-sha",
            "kind": "media",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                "clip.mp4": { "required": true, "digest": sha(clip) },
                "clip.ffprobe.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&bad_opt_sha),
                    "sidecar_of": {
                        "path": "clip.mp4",
                        "digest": sha(clip),
                        "producer": "ffprobe",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    assert_eq!(r["completeness"]["members_verified"], 2);
    let sc = member_row(&r, "clip.ffprobe.json");
    assert_eq!(sc["status"], "BROKEN");
    assert_eq!(sc["reason"], "SIDECAR_MALFORMED");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "MALFORMED_DOCUMENT");
}

#[test]
fn sidecar_ingestion_never_echoes_untrusted_non_member_or_mismatched_document_paths() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");

    let anchor = b"anchor member\n";
    let doc = b"source doc bytes\n";
    let doc_md = b"# Parsed doc\n";
    let prose_bytes = b"innocuous undeclared content\n";
    let prose_path = "Patient has a fever.txt";
    fs::write(src.join("anchor.txt"), anchor).unwrap();
    fs::write(src.join("doc.txt"), doc).unwrap();
    fs::write(src.join("doc.md"), doc_md).unwrap();

    // 1a. Non-member content.path with innocuous prose (not on disk) -> MALFORMED_DOCUMENT,
    //     prose never echoed anywhere in the report.
    let non_member_sc = serde_json::to_vec_pretty(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "doc.txt", "sha256": sha(doc), "bytes": doc.len() },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": {
            "kind": "document_parse",
            "path": prose_path,
            "sha256": sha(prose_bytes),
            "bytes": prose_bytes.len()
        },
        "coverage": { "scope": "FULL", "pages_total": 1, "pages_processed": 1 }
    }))
    .unwrap();
    fs::write(src.join("doc.sidecar.json"), &non_member_sc).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "non-member-content-path",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                "doc.txt": { "required": true, "digest": sha(doc) },
                "doc.sidecar.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&non_member_sc),
                    "sidecar_of": {
                        "path": "doc.txt",
                        "digest": sha(doc),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    assert_eq!(r["completeness"]["members_verified"], 2);
    let sc = member_row(&r, "doc.sidecar.json");
    assert_eq!(sc["status"], "BROKEN");
    assert_eq!(sc["reason"], "SIDECAR_MALFORMED");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "MALFORMED_DOCUMENT");
    assert!(sc["sidecar"]["ingestion"]["content"].is_null());
    assert!(!serde_json::to_string(&r).unwrap().contains(prose_path));

    // 1b. Non-member content.path that DOES exist on disk under extras_policy: allow is still
    //     rejected (no VERIFIED_WORKSPACE_FILE) and never echoed in member.sidecar.
    fs::write(src.join(prose_path), prose_bytes).unwrap();
    let r_on_disk = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r_on_disk);
    assert_eq!(r_on_disk["completeness"]["status"], "BROKEN_REF");
    let sc_disk = member_row(&r_on_disk, "doc.sidecar.json");
    assert_eq!(sc_disk["reason"], "SIDECAR_MALFORMED");
    assert_eq!(
        sc_disk["sidecar"]["ingestion"]["status"],
        "MALFORMED_DOCUMENT"
    );
    assert!(
        !serde_json::to_string(&sc_disk["sidecar"])
            .unwrap()
            .contains(prose_path)
    );
    fs::remove_file(src.join(prose_path)).unwrap();

    // 2. Mismatched source.path with innocuous prose -> SOURCE_PATH_MISMATCH,
    //    declared_source_path omitted, prose never echoed anywhere in the report.
    let mismatch_sc = serde_json::to_vec_pretty(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": prose_path, "sha256": sha(doc), "bytes": doc.len() },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": {
            "kind": "document_parse",
            "path": "doc.md",
            "sha256": sha(doc_md),
            "bytes": doc_md.len()
        },
        "coverage": { "scope": "FULL", "pages_total": 1, "pages_processed": 1 }
    }))
    .unwrap();
    fs::write(src.join("doc.sidecar.json"), &mismatch_sc).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "mismatched-source-path-no-echo",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                "doc.txt": { "required": true, "digest": sha(doc) },
                "doc.md": { "required": true, "digest": sha(doc_md) },
                "doc.sidecar.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&mismatch_sc),
                    "sidecar_of": {
                        "path": "doc.txt",
                        "digest": sha(doc),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    let sc = member_row(&r, "doc.sidecar.json");
    assert_eq!(sc["status"], "BROKEN");
    assert_eq!(sc["reason"], "SIDECAR_SOURCE_PATH_MISMATCH");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "SOURCE_PATH_MISMATCH");
    assert_eq!(
        sc["sidecar"]["ingestion"]["source_of_truth_path"],
        "doc.txt"
    );
    assert!(sc["sidecar"]["ingestion"]["declared_source_path"].is_null());
    assert!(!serde_json::to_string(&r).unwrap().contains(prose_path));
}

#[test]
fn sidecar_ingestion_rejects_hardlink_content_aliasing_source_or_sidecar() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");

    let anchor = b"anchor member\n";
    let doc = b"original source bytes\n";
    fs::write(src.join("anchor.txt"), anchor).unwrap();
    fs::write(src.join("doc.txt"), doc).unwrap();
    fs::hard_link(src.join("doc.txt"), src.join("doc.alias.txt")).unwrap();

    // 1. content.path is a hard-link alias of the bound source (even with allow_hardlink_alias_of)
    let sc_src_alias = serde_json::to_vec_pretty(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "doc.txt", "sha256": sha(doc), "bytes": doc.len() },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": {
            "kind": "document_parse",
            "path": "doc.alias.txt",
            "sha256": sha(doc),
            "bytes": doc.len()
        },
        "coverage": { "scope": "FULL", "pages_total": 1, "pages_processed": 1 }
    }))
    .unwrap();
    fs::write(src.join("doc.sidecar.json"), &sc_src_alias).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "hardlink-content-source",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                "doc.txt": { "required": true, "digest": sha(doc) },
                "doc.alias.txt": {
                    "role": "extracted",
                    "required": true,
                    "digest": sha(doc),
                    "allow_hardlink_alias_of": "doc.txt"
                },
                "doc.sidecar.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&sc_src_alias),
                    "sidecar_of": {
                        "path": "doc.txt",
                        "digest": sha(doc),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    assert_eq!(r["completeness"]["members_verified"], 3);
    assert_eq!(r["disposition"], "RETAINED_INCOMPLETE");
    let sc = member_row(&r, "doc.sidecar.json");
    assert_eq!(sc["status"], "BROKEN");
    assert_eq!(sc["reason"], "HARDLINK_ALIAS_COLLISION");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "CONTENT_UNRESOLVABLE");
    assert_eq!(
        sc["sidecar"]["ingestion"]["content"]["verification_status"],
        "UNRESOLVABLE"
    );

    // 2. content.path is a hard-link alias of the sidecar itself (even with allow_hardlink_alias_of)
    let sc_self_alias = serde_json::to_vec_pretty(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "doc.txt", "sha256": sha(doc), "bytes": doc.len() },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": {
            "kind": "document_parse",
            "path": "self.alias.json",
            "sha256": sha(b"placeholder")
        },
        "coverage": { "scope": "FULL", "pages_total": 1, "pages_processed": 1 }
    }))
    .unwrap();
    fs::write(src.join("self.sidecar.json"), &sc_self_alias).unwrap();
    fs::hard_link(src.join("self.sidecar.json"), src.join("self.alias.json")).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "hardlink-content-sidecar",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                "doc.txt": { "required": true, "digest": sha(doc) },
                "self.alias.json": {
                    "role": "extracted",
                    "required": true,
                    "digest": sha(&sc_self_alias),
                    "allow_hardlink_alias_of": "self.sidecar.json"
                },
                "self.sidecar.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&sc_self_alias),
                    "sidecar_of": {
                        "path": "doc.txt",
                        "digest": sha(doc),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    assert_eq!(r["completeness"]["members_verified"], 3);
    assert_eq!(r["disposition"], "RETAINED_INCOMPLETE");
    let sc = member_row(&r, "self.sidecar.json");
    assert_eq!(sc["status"], "BROKEN");
    assert_eq!(sc["reason"], "HARDLINK_ALIAS_COLLISION");
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "CONTENT_UNRESOLVABLE");
    assert_eq!(
        sc["sidecar"]["ingestion"]["content"]["verification_status"],
        "UNRESOLVABLE"
    );
}

#[test]
fn sidecar_ingestion_rejects_chained_sidecars_and_propagates_order_independent_taint() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");
    let spec_path = lab.0.join("spec.json");

    let pdf = b"%PDF-1.4 opaque source\n";
    let z_doc = serde_json::to_vec_pretty(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "paper.pdf", "sha256": sha(pdf), "bytes": pdf.len() },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": { "kind": "media_metadata" },
        "coverage": { "scope": "METADATA_ONLY", "limitations": ["METADATA_ONLY"] }
    }))
    .unwrap();
    let a_doc = serde_json::to_vec_pretty(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "z.json", "sha256": sha(&z_doc), "bytes": z_doc.len() },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": { "kind": "media_metadata" },
        "coverage": { "scope": "METADATA_ONLY", "limitations": ["METADATA_ONLY"] }
    }))
    .unwrap();

    fs::write(src.join("paper.pdf"), pdf).unwrap();
    fs::write(src.join("z.json"), &z_doc).unwrap();
    fs::write(src.join("a.json"), &a_doc).unwrap();

    // 1. Ingest-enabled chain a.json -> z.json -> paper.pdf is rejected at manifest validation
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "chained-ingest-manifest",
            "kind": "document",
            "members": {
                "paper.pdf": { "role": "source", "required": true, "digest": sha(pdf) },
                "z.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&z_doc),
                    "sidecar_of": {
                        "path": "paper.pdf",
                        "digest": sha(pdf),
                        "producer": "docling",
                        "schema": "wed-sidecar/1"
                    }
                },
                "a.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&a_doc),
                    "sidecar_of": {
                        "path": "z.json",
                        "digest": sha(&z_doc),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let out = cli(&["unit-check", "--manifest"], &[&manifest_path, &src]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("sidecar_of.path cannot target another sidecar when ingest is enabled"),
        "{stderr}"
    );
    assert!(!stderr.contains("INGESTED_"), "{stderr}");

    // unit-manifest --spec also rejects chained ingest-enabled sidecars
    put_json(
        &spec_path,
        json!({
            "schema": "wed-unit-spec/1",
            "id": "chained-ingest-spec",
            "kind": "document",
            "members": {
                "paper.pdf": { "role": "source", "required": true },
                "z.json": {
                    "role": "sidecar",
                    "required": true,
                    "sidecar_of": {
                        "path": "paper.pdf",
                        "producer": "docling",
                        "schema": "wed-sidecar/1"
                    }
                },
                "a.json": {
                    "role": "sidecar",
                    "required": true,
                    "sidecar_of": {
                        "path": "z.json",
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    denied(
        cli(
            &["unit-manifest", "--spec", spec_path.to_str().unwrap()],
            &[&src],
        ),
        "sidecar_of.path cannot target another sidecar when ingest is enabled",
    );

    // 2. Non-ingest (a07) hash-only chain outer.json -> inner.json -> paper.pdf with valid
    //    local opt-in on paper.pdf only preserves exact a07 one-hop behavior: COMPLETE and
    //    SOURCE_HASH_BOUND for both bindings, and unit-manifest seals cleanly.
    fs::write(src.join("inner.json"), &z_doc).unwrap();
    fs::write(src.join("outer.json"), &a_doc).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "a07-hash-only-chain-pdf-optin",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "paper.pdf": {
                    "role": "source",
                    "required": true,
                    "digest": sha(pdf),
                    "opaque_opt_in": local_opaque_opt_in()
                },
                "inner.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&z_doc),
                    "sidecar_of": {
                        "path": "paper.pdf",
                        "digest": sha(pdf),
                        "producer": "docling",
                        "schema": "wed-sidecar/1"
                    }
                },
                "outer.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&a_doc),
                    "sidecar_of": {
                        "path": "inner.json",
                        "digest": sha(&z_doc),
                        "producer": "docling",
                        "schema": "wed-sidecar/1"
                    }
                }
            }
        }),
    );
    let r_a07 = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r_a07);
    assert_eq!(r_a07["completeness"]["status"], "COMPLETE");
    assert_eq!(r_a07["completeness"]["members_verified"], 3);
    assert_eq!(r_a07["disposition"], "COMPLETE_UNEVALUATED");
    for sidecar_name in ["inner.json", "outer.json"] {
        let row = member_row(&r_a07, sidecar_name);
        assert_eq!(row["status"], "VERIFIED", "member={sidecar_name}");
        assert_eq!(row["reason"], "OK", "member={sidecar_name}");
        assert_eq!(
            row["sidecar"]["binding_status"], "SOURCE_HASH_BOUND",
            "member={sidecar_name}"
        );
        assert!(
            row["sidecar"]
                .as_object()
                .unwrap()
                .get("ingestion")
                .is_none(),
            "member={sidecar_name}"
        );
    }

    // unit-manifest --spec also seals the hash-only chain cleanly as in a07
    put_json(
        &spec_path,
        json!({
            "schema": "wed-unit-spec/1",
            "id": "a07-hash-only-chain-spec",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "paper.pdf": {
                    "role": "source",
                    "required": true,
                    "opaque_opt_in": local_opaque_opt_in()
                },
                "inner.json": {
                    "role": "sidecar",
                    "required": true,
                    "sidecar_of": {
                        "path": "paper.pdf",
                        "producer": "docling",
                        "schema": "wed-sidecar/1"
                    }
                },
                "outer.json": {
                    "role": "sidecar",
                    "required": true,
                    "sidecar_of": {
                        "path": "inner.json",
                        "producer": "docling",
                        "schema": "wed-sidecar/1"
                    }
                }
            }
        }),
    );
    let sealed_a07 = ok(cli(
        &["unit-manifest", "--spec", spec_path.to_str().unwrap()],
        &[&src],
    ));
    assert_eq!(
        sealed_a07["members"]["inner.json"]["sidecar_of"]["path"],
        "paper.pdf"
    );
    assert_eq!(
        sealed_a07["members"]["outer.json"]["sidecar_of"]["path"],
        "inner.json"
    );
}

#[test]
fn sidecar_ingestion_requires_paired_coverage_counts_and_rejects_partial_full() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");

    let anchor = b"anchor member\n";
    let doc = b"source doc bytes\n";
    let doc_md = b"# Parsed doc\n";
    fs::write(src.join("anchor.txt"), anchor).unwrap();
    fs::write(src.join("doc.txt"), doc).unwrap();
    fs::write(src.join("doc.md"), doc_md).unwrap();

    for (label, coverage) in [
        (
            "one-sided-pages-total",
            json!({ "scope": "FULL", "pages_total": 4 }),
        ),
        (
            "one-sided-pages-processed",
            json!({ "scope": "PARTIAL", "pages_processed": 2, "limitations": ["PARTIAL_PAGES"] }),
        ),
        (
            "one-sided-segments-total",
            json!({ "scope": "FULL", "segments_total": 10 }),
        ),
        (
            "one-sided-duration-processed",
            json!({ "scope": "FULL", "duration_ms_processed": 1000 }),
        ),
        (
            "one-sided-streams-total",
            json!({ "scope": "METADATA_ONLY", "streams_total": 2, "limitations": ["METADATA_ONLY"] }),
        ),
        (
            "full-with-partial-pages",
            json!({ "scope": "FULL", "pages_total": 5, "pages_processed": 4 }),
        ),
        (
            "full-with-partial-duration",
            json!({ "scope": "FULL", "duration_ms_total": 10000, "duration_ms_processed": 8000 }),
        ),
    ] {
        let sc_bytes = serde_json::to_vec_pretty(&json!({
            "schema": "wed-sidecar/1",
            "source": { "path": "doc.txt", "sha256": sha(doc), "bytes": doc.len() },
            "extractor": { "producer": "docling", "version": "2.15.0" },
            "content": {
                "kind": "document_parse",
                "path": "doc.md",
                "sha256": sha(doc_md),
                "bytes": doc_md.len()
            },
            "coverage": coverage
        }))
        .unwrap();
        fs::write(src.join("doc.sidecar.json"), &sc_bytes).unwrap();
        put_json(
            &manifest_path,
            json!({
                "schema": "wed-unit/1",
                "id": format!("cov-{label}"),
                "kind": "document",
                "members": {
                    "anchor.txt": { "required": true, "digest": sha(anchor) },
                    "doc.txt": { "required": true, "digest": sha(doc) },
                    "doc.md": { "required": true, "digest": sha(doc_md) },
                    "doc.sidecar.json": {
                        "role": "sidecar",
                        "required": true,
                        "digest": sha(&sc_bytes),
                        "sidecar_of": {
                            "path": "doc.txt",
                            "digest": sha(doc),
                            "producer": "docling",
                            "schema": "wed-sidecar/1",
                            "ingest": {}
                        }
                    }
                }
            }),
        );
        let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
        assert_status_separation(&r);
        assert_eq!(r["completeness"]["status"], "BROKEN_REF", "case={label}");
        assert_eq!(r["completeness"]["members_verified"], 3, "case={label}");
        let sc = member_row(&r, "doc.sidecar.json");
        assert_eq!(sc["status"], "BROKEN", "case={label}");
        assert_eq!(sc["reason"], "SIDECAR_MALFORMED", "case={label}");
        assert_eq!(
            sc["sidecar"]["ingestion"]["status"], "MALFORMED_DOCUMENT",
            "case={label}"
        );
    }
}

#[test]
fn sidecar_ingestion_rejects_sidecar_member_as_content_path() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");

    let pdf = b"%PDF-1.4 opaque source\n";
    let plain = b"plain source document\n";
    let a_json = b"{\"extracted\":\"opaque-pdf-sidecar-bytes\"}\n";
    let z_json = serde_json::to_vec_pretty(&json!({
        "schema": "wed-sidecar/1",
        "source": { "path": "plain.txt", "sha256": sha(plain), "bytes": plain.len() },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": {
            "kind": "document_parse",
            "path": "a.json",
            "sha256": sha(a_json),
            "bytes": a_json.len(),
            "media_type": "application/json"
        },
        "coverage": { "scope": "FULL", "pages_total": 1, "pages_processed": 1 }
    }))
    .unwrap();

    fs::write(src.join("paper.pdf"), pdf).unwrap();
    fs::write(src.join("plain.txt"), plain).unwrap();
    fs::write(src.join("a.json"), a_json).unwrap();
    fs::write(src.join("z.json"), &z_json).unwrap();

    // a.json is a hash-only sidecar of opaque paper.pdf (no opt-in -> OPAQUE_TAINT_BLOCKED);
    // z.json ingests plain.txt and names a.json as its content -> must fail closed, never INGESTED_FULL.
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "sidecar-as-content-blocked",
            "kind": "document",
            "members": {
                "paper.pdf": { "role": "source", "required": true, "digest": sha(pdf) },
                "plain.txt": { "role": "source", "required": true, "digest": sha(plain) },
                "a.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(a_json),
                    "sidecar_of": {
                        "path": "paper.pdf",
                        "digest": sha(pdf),
                        "producer": "local_ocr",
                        "schema": "ocr-sidecar/1"
                    }
                },
                "z.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&z_json),
                    "sidecar_of": {
                        "path": "plain.txt",
                        "digest": sha(plain),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    assert_eq!(r["completeness"]["members_verified"], 2);
    assert_eq!(r["disposition"], "RETAINED_INCOMPLETE");

    let a_row = member_row(&r, "a.json");
    assert_eq!(a_row["status"], "BROKEN");
    assert_eq!(a_row["reason"], "OPAQUE_TAINT_BLOCKED");
    assert_eq!(a_row["sidecar"]["binding_status"], "OPAQUE_TAINT_BLOCKED");

    let z_row = member_row(&r, "z.json");
    assert_eq!(z_row["status"], "BROKEN");
    assert_eq!(z_row["reason"], "SIDECAR_MALFORMED");
    assert_eq!(
        z_row["sidecar"]["ingestion"]["status"],
        "MALFORMED_DOCUMENT"
    );
    assert!(z_row["sidecar"]["ingestion"]["content"].is_null());
}

#[test]
fn sidecar_ingestion_redacts_sensitive_bound_member_path_preserving_a07_control() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let manifest_path = lab.0.join("unit.json");

    let anchor = b"anchor member\n";
    let sensitive_name = "contact@example.test.txt";
    let sensitive_bytes = b"plain bytes under sensitive filename\n";
    let sidecar_doc = serde_json::to_vec_pretty(&json!({
        "schema": "wed-sidecar/1",
        "source": {
            "path": sensitive_name,
            "sha256": sha(sensitive_bytes),
            "bytes": sensitive_bytes.len()
        },
        "extractor": { "producer": "docling", "version": "2.15.0" },
        "content": { "kind": "media_metadata" },
        "coverage": { "scope": "METADATA_ONLY", "limitations": ["METADATA_ONLY"] }
    }))
    .unwrap();
    let legacy_bin: &[u8] = b"\x00\xfflegacy-a07-sidecar\xfe";

    fs::write(src.join("anchor.txt"), anchor).unwrap();
    fs::write(src.join(sensitive_name), sensitive_bytes).unwrap();
    fs::write(src.join("contact.sidecar.json"), &sidecar_doc).unwrap();
    fs::write(src.join("contact.legacy.bin"), legacy_bin).unwrap();

    // 1. Ingest-enabled sidecar bound to sensitive-named member without opt-in ->
    //    OPAQUE_TAINT_BLOCKED with "<redacted-member>" in target_path & source_of_truth_path,
    //    member digest preserved for identity, sensitive name absent from sidecar/ingestion JSON.
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ingest-sensitive-bound-redacted",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                (sensitive_name): { "role": "source", "required": true, "digest": sha(sensitive_bytes) },
                "contact.sidecar.json": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(&sidecar_doc),
                    "sidecar_of": {
                        "path": sensitive_name,
                        "digest": sha(sensitive_bytes),
                        "producer": "docling",
                        "schema": "wed-sidecar/1",
                        "ingest": {}
                    }
                }
            }
        }),
    );
    let r = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r);
    assert_eq!(r["completeness"]["status"], "BROKEN_REF");
    assert_eq!(r["completeness"]["members_verified"], 2);
    let sc = member_row(&r, "contact.sidecar.json");
    assert_eq!(sc["status"], "BROKEN");
    assert_eq!(sc["reason"], "OPAQUE_TAINT_BLOCKED");
    assert_eq!(sc["sidecar"]["binding_status"], "OPAQUE_TAINT_BLOCKED");
    assert_eq!(sc["sidecar"]["target_path"], "<redacted-member>");
    assert_eq!(sc["sidecar"]["expected_digest"], sha(sensitive_bytes));
    assert_eq!(sc["sidecar"]["ingestion"]["status"], "OPAQUE_TAINT_BLOCKED");
    assert_eq!(
        sc["sidecar"]["ingestion"]["source_of_truth_path"],
        "<redacted-member>"
    );
    assert!(
        !serde_json::to_string(&sc["sidecar"])
            .unwrap()
            .contains(sensitive_name)
    );

    // 2. Non-ingest a07 control: target_path still prints the manifest path verbatim as in a07.
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "a07-sensitive-bound-control",
            "kind": "document",
            "extras_policy": "allow",
            "members": {
                "anchor.txt": { "required": true, "digest": sha(anchor) },
                (sensitive_name): { "role": "source", "required": true, "digest": sha(sensitive_bytes) },
                "contact.legacy.bin": {
                    "role": "sidecar",
                    "required": true,
                    "digest": sha(legacy_bin),
                    "sidecar_of": {
                        "path": sensitive_name,
                        "digest": sha(sensitive_bytes),
                        "producer": "local_ocr",
                        "schema": "ocr-sidecar/1"
                    }
                }
            }
        }),
    );
    let r_a07 = ok(cli(&["unit-check", "--manifest"], &[&manifest_path, &src]));
    assert_status_separation(&r_a07);
    assert_eq!(r_a07["completeness"]["status"], "BROKEN_REF");
    assert_eq!(r_a07["completeness"]["members_verified"], 2);
    let sc_a07 = member_row(&r_a07, "contact.legacy.bin");
    assert_eq!(sc_a07["status"], "BROKEN");
    assert_eq!(sc_a07["reason"], "OPAQUE_TAINT_BLOCKED");
    assert_eq!(sc_a07["sidecar"]["binding_status"], "OPAQUE_TAINT_BLOCKED");
    assert_eq!(sc_a07["sidecar"]["target_path"], sensitive_name);
    assert!(
        sc_a07["sidecar"]
            .as_object()
            .unwrap()
            .get("ingestion")
            .is_none()
    );
}

fn ext_row<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["external_refs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id)
        .unwrap_or_else(|| panic!("missing external_ref row for {id}"))
}

fn assert_a09_report_invariants(report: &Value) {
    assert_eq!(report["schema"], "wed-unit-report/1");
    assert_eq!(report["retirement"]["status"], "NOT_EVALUATED");

    for key in ["completeness", "preservation", "retirement"] {
        let obj = report[key].as_object().unwrap();
        for (field, val) in obj {
            assert!(
                !val.is_boolean(),
                "boolean verdict key forbidden: {key}.{field}"
            );
        }
    }
    for (field, val) in report.as_object().unwrap() {
        assert!(
            !val.is_boolean(),
            "boolean top-level key forbidden: {field}"
        );
    }
    for ext in report["external_refs"].as_array().unwrap() {
        for (field, val) in ext.as_object().unwrap() {
            if field != "required" {
                assert!(
                    !val.is_boolean(),
                    "new boolean key forbidden on external_refs: {field}"
                );
            }
        }
    }
}

fn write_receipt_json(path: &Path, body: &Value) -> String {
    let bytes = serde_json::to_vec_pretty(body).unwrap();
    fs::write(path, &bytes).unwrap();
    sha(&bytes)
}

fn make_copy_json(
    id: &str,
    locator: &str,
    domain: &str,
    retained_until: &str,
    payload: &[u8],
) -> Value {
    json!({
        "id": id,
        "locator": locator,
        "provider": "archive_store",
        "administrative_domain": domain,
        "storage_class": "standard",
        "retained_until": retained_until,
        "read_back_sha256": sha(payload),
        "read_back_bytes": payload.len()
    })
}

fn make_receipt_json(
    ref_id: &str,
    locator: &str,
    payload: &[u8],
    observed_at: &str,
    copies: Vec<Value>,
) -> Value {
    json!({
        "schema": "wed-preservation/1",
        "ref": ref_id,
        "locator": locator,
        "digest": sha(payload),
        "bytes": payload.len(),
        "observed_at": observed_at,
        "copies": copies,
        "recovery": {
            "method": "full_restore_drill",
            "restored_sha256": sha(payload),
            "restored_bytes": payload.len()
        }
    })
}

fn receipt_arg(ref_id: &str, path: &Path) -> String {
    format!("{ref_id}={}", path.to_str().unwrap())
}

#[test]
fn external_preservation_remote_only_receipt_is_attested_never_verified_exact() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let ext_dir = lab.dir("ext");
    let manifest_path = lab.0.join("unit.json");
    let receipt_path = lab.0.join("ext1-receipt.json");

    let member = b"anchor member\n";
    let payload = b"external required dataset payload\n";
    fs::write(src.join("report.json"), member).unwrap();
    fs::write(ext_dir.join("primary.bin"), payload).unwrap();

    let primary_loc = "../ext/primary.bin";
    let receipt_pin = write_receipt_json(
        &receipt_path,
        &make_receipt_json(
            "ext1",
            primary_loc,
            payload,
            "2026-12-10T00:00:00Z",
            vec![
                make_copy_json(
                    "c1",
                    "s3://bucket-alpha/objects/primary.bin",
                    "domain-a",
                    "2027-06-01T00:00:00Z",
                    payload,
                ),
                make_copy_json(
                    "c2",
                    "https://archive.example.invalid/vault/primary.bin",
                    "domain-b",
                    "2027-12-01T00:00:00Z",
                    payload,
                ),
            ],
        ),
    );

    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-remote-only",
            "kind": "benchmark",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": primary_loc,
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len(),
                    "probe_receipt_sha256": receipt_pin
                }
            ]
        }),
    );

    // 1. With --probe-external and remote-only copies: ATTESTED, preservation NOT_EVALUATED (never VERIFIED_EXACT)
    let r_arg = receipt_arg("ext1", &receipt_path);
    let r = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
            "--as-of",
            "2026-12-10T12:00:00Z",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r);
    assert_eq!(r["completeness"]["status"], "COMPLETE");
    assert_eq!(r["completeness"]["external_refs_unprobed"], 0);
    assert_eq!(r["preservation"]["status"], "NOT_EVALUATED");
    assert_eq!(r["disposition"], "COMPLETE_UNEVALUATED");
    let er = ext_row(&r, "ext1");
    assert_eq!(er["primary_availability"], "PROBED_PRESENT");
    assert_eq!(er["reason"], "OK");
    assert_eq!(er["assurance"], "ATTESTED");
    assert_eq!(er["receipt_observed_at"], "2026-12-10T00:00:00Z");
    assert_eq!(er["evaluated_at"], "2026-12-10T12:00:00Z");
    assert_eq!(er["expiry_basis"], "AS_OF_ARGUMENT");
    assert_eq!(er["copies_total"], 2);
    assert_eq!(er["copies_active"], 2);
    assert_eq!(er["copies_active_domains"], 2);
    assert_eq!(er["copies_corroborated"], 0);
    assert_eq!(er["copies_corroborated_storage_identities"], 0);
    assert_eq!(er["earliest_retained_until"], "2027-06-01T00:00:00Z");

    // 2. Without --probe-external: receipt alone never clears ExternalUnprobed or upgrades completeness
    let r_no_probe = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--receipt",
            &r_arg,
            "--as-of",
            "2026-12-10T12:00:00Z",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_no_probe);
    assert_eq!(
        r_no_probe["completeness"]["status"],
        "INCOMPLETE_MISSING_REQUIRED"
    );
    assert_eq!(r_no_probe["completeness"]["external_refs_unprobed"], 1);
    assert_eq!(r_no_probe["preservation"]["status"], "NOT_EVALUATED");
    assert_eq!(r_no_probe["disposition"], "RETAINED_INCOMPLETE");
    let er_np = ext_row(&r_no_probe, "ext1");
    assert_eq!(er_np["primary_availability"], "NOT_PROBED");
    assert_eq!(er_np["reason"], "EXTERNAL_UNPROBED");
    assert_eq!(er_np["assurance"], "ATTESTED");
}

#[test]
fn external_preservation_optional_only_refs_stay_not_evaluated() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let ext_dir = lab.dir("ext");
    let copy_dir = lab.dir("copies");
    let manifest_path = lab.0.join("unit.json");
    let receipt_path = lab.0.join("opt-receipt.json");

    let member = b"anchor member\n";
    let payload = b"optional external artifact bytes\n";
    fs::write(src.join("report.json"), member).unwrap();
    fs::write(ext_dir.join("opt.bin"), payload).unwrap();
    let copy1 = copy_dir.join("copy1.bin");
    let copy2 = copy_dir.join("copy2.bin");
    fs::write(&copy1, payload).unwrap();
    fs::write(&copy2, payload).unwrap();

    let primary_loc = "../ext/opt.bin";
    let receipt_pin = write_receipt_json(
        &receipt_path,
        &make_receipt_json(
            "opt1",
            primary_loc,
            payload,
            "2026-12-10T00:00:00Z",
            vec![
                make_copy_json(
                    "c1",
                    copy1.to_str().unwrap(),
                    "domain-a",
                    "2027-06-01T00:00:00Z",
                    payload,
                ),
                make_copy_json(
                    "c2",
                    copy2.to_str().unwrap(),
                    "domain-b",
                    "2027-12-01T00:00:00Z",
                    payload,
                ),
            ],
        ),
    );

    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-optional-only",
            "kind": "benchmark",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "opt1",
                    "locator": primary_loc,
                    "role": "dataset",
                    "required": false,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len(),
                    "probe_receipt_sha256": receipt_pin
                }
            ]
        }),
    );

    let r_arg = receipt_arg("opt1", &receipt_path);
    // 1. Active corroborated optional ref -> ref reports CORROBORATED, preservation stays NOT_EVALUATED
    let r = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
            "--as-of",
            "2026-12-10T12:00:00Z",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r);
    assert_eq!(r["completeness"]["status"], "COMPLETE");
    assert_eq!(r["preservation"]["status"], "NOT_EVALUATED");
    assert_eq!(r["disposition"], "COMPLETE_UNEVALUATED");
    let er = ext_row(&r, "opt1");
    assert_eq!(er["primary_availability"], "PROBED_PRESENT");
    if cfg!(windows) {
        assert_eq!(er["assurance"], "CORROBORATED");
        assert_eq!(er["copies_corroborated"], 2);
    } else {
        assert_eq!(er["assurance"], "ATTESTED");
        assert_eq!(er["copies_corroborated"], 0);
    }

    // 2. Expired optional ref -> ref reports EXPIRED, preservation still stays NOT_EVALUATED
    let r_exp = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
            "--as-of",
            "2028-01-01T00:00:00Z",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_exp);
    assert_eq!(r_exp["preservation"]["status"], "NOT_EVALUATED");
    assert_eq!(ext_row(&r_exp, "opt1")["assurance"], "EXPIRED");

    // 3. Missing optional primary -> COMPLETE_MISSING_OPTIONAL, preservation stays NOT_EVALUATED
    fs::remove_file(ext_dir.join("opt.bin")).unwrap();
    let r_miss = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_miss);
    assert_eq!(
        r_miss["completeness"]["status"],
        "COMPLETE_MISSING_OPTIONAL"
    );
    assert_eq!(r_miss["preservation"]["status"], "NOT_EVALUATED");
    assert_eq!(
        ext_row(&r_miss, "opt1")["primary_availability"],
        "PROBED_MISSING"
    );
}

#[test]
fn external_preservation_hardlink_and_workspace_internal_copies_do_not_corroborate() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let ext_dir = lab.dir("ext");
    let copy_dir = lab.dir("copies");
    let manifest_path = lab.0.join("unit.json");
    let receipt_path = lab.0.join("hl-receipt.json");

    let member = b"anchor member\n";
    let payload = b"primary external bytes for hardlink and workspace checks\n";
    fs::write(src.join("report.json"), member).unwrap();
    let primary_path = ext_dir.join("primary.bin");
    fs::write(&primary_path, payload).unwrap();

    // 1. Copy hardlinked to primary (same volume_serial + file_id) -> not corroborated
    let hl_copy = copy_dir.join("hardlink-of-primary.bin");
    fs::hard_link(&primary_path, &hl_copy).unwrap();
    let primary_loc = "../ext/primary.bin";
    let pin_hl = write_receipt_json(
        &receipt_path,
        &make_receipt_json(
            "ext1",
            primary_loc,
            payload,
            "2026-12-10T00:00:00Z",
            vec![
                make_copy_json(
                    "c1",
                    hl_copy.to_str().unwrap(),
                    "domain-a",
                    "2027-06-01T00:00:00Z",
                    payload,
                ),
                make_copy_json(
                    "c2",
                    "s3://archive-bucket/primary.bin",
                    "domain-b",
                    "2027-12-01T00:00:00Z",
                    payload,
                ),
            ],
        ),
    );
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-hl-copy",
            "kind": "benchmark",
            "extras_policy": "allow",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": primary_loc,
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len(),
                    "probe_receipt_sha256": pin_hl
                }
            ]
        }),
    );
    let r_arg = receipt_arg("ext1", &receipt_path);
    let r_hl = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
            "--as-of",
            "2026-12-10T12:00:00Z",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_hl);
    let er_hl = ext_row(&r_hl, "ext1");
    assert_eq!(er_hl["primary_availability"], "PROBED_PRESENT");
    assert_eq!(er_hl["copies_corroborated"], 0);
    assert_eq!(er_hl["copies_corroborated_storage_identities"], 0);
    assert_eq!(er_hl["assurance"], "ATTESTED");
    assert_eq!(r_hl["preservation"]["status"], "NOT_EVALUATED");

    // 2. Copy inside workspace root (distinct inode, inside ws) -> not corroborated
    let inside_copy = src.join("inside-copy.bin");
    fs::write(&inside_copy, payload).unwrap();
    let pin_in = write_receipt_json(
        &receipt_path,
        &make_receipt_json(
            "ext1",
            primary_loc,
            payload,
            "2026-12-10T00:00:00Z",
            vec![
                make_copy_json(
                    "c1",
                    inside_copy.to_str().unwrap(),
                    "domain-a",
                    "2027-06-01T00:00:00Z",
                    payload,
                ),
                make_copy_json(
                    "c2",
                    "s3://archive-bucket/primary.bin",
                    "domain-b",
                    "2027-12-01T00:00:00Z",
                    payload,
                ),
            ],
        ),
    );
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-inside-ws-copy",
            "kind": "benchmark",
            "extras_policy": "allow",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": primary_loc,
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len(),
                    "probe_receipt_sha256": pin_in
                }
            ]
        }),
    );
    let r_in = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
            "--as-of",
            "2026-12-10T12:00:00Z",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_in);
    let er_in = ext_row(&r_in, "ext1");
    assert_eq!(er_in["primary_availability"], "PROBED_PRESENT");
    assert_eq!(er_in["copies_corroborated"], 0);
    assert_eq!(er_in["copies_corroborated_storage_identities"], 0);
    assert_eq!(er_in["assurance"], "ATTESTED");
    assert_eq!(r_in["completeness"]["status"], "COMPLETE");
    assert_eq!(r_in["preservation"]["status"], "NOT_EVALUATED");

    // 3. Two copies hardlinked to each other (distinct from primary) count as ONE corroborated copy
    let indep_copy = copy_dir.join("indep-a.bin");
    let alias_copy = copy_dir.join("indep-b.bin");
    fs::write(&indep_copy, payload).unwrap();
    fs::hard_link(&indep_copy, &alias_copy).unwrap();
    let pin_pair = write_receipt_json(
        &receipt_path,
        &make_receipt_json(
            "ext1",
            primary_loc,
            payload,
            "2026-12-10T00:00:00Z",
            vec![
                make_copy_json(
                    "c1",
                    indep_copy.to_str().unwrap(),
                    "domain-a",
                    "2027-06-01T00:00:00Z",
                    payload,
                ),
                make_copy_json(
                    "c2",
                    alias_copy.to_str().unwrap(),
                    "domain-b",
                    "2027-12-01T00:00:00Z",
                    payload,
                ),
            ],
        ),
    );
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-copy-pair-hl",
            "kind": "benchmark",
            "extras_policy": "allow",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": primary_loc,
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len(),
                    "probe_receipt_sha256": pin_pair
                }
            ]
        }),
    );
    let r_pair = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
            "--as-of",
            "2026-12-10T12:00:00Z",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_pair);
    let er_pair = ext_row(&r_pair, "ext1");
    if cfg!(windows) {
        assert_eq!(er_pair["copies_corroborated"], 1);
        assert_eq!(er_pair["copies_corroborated_storage_identities"], 1);
        assert_eq!(er_pair["assurance"], "CORROBORATED");
    } else {
        assert_eq!(er_pair["copies_corroborated"], 0);
        assert_eq!(er_pair["copies_corroborated_storage_identities"], 0);
        assert_eq!(er_pair["assurance"], "ATTESTED");
    }
}

#[test]
fn external_preservation_reparse_ancestor_and_unreadable_target_are_probed_unreachable() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let real_ext = lab.dir("real-ext");
    let manifest_path = lab.0.join("unit.json");
    let receipt_path = lab.0.join("reparse-receipt.json");

    let member = b"anchor member\n";
    let payload = b"external target behind reparse or lock\n";
    fs::write(src.join("report.json"), member).unwrap();
    let real_file = real_ext.join("primary.bin");
    fs::write(&real_file, payload).unwrap();

    // 1. Reparse/symlink ancestor on probed primary -> PROBED_UNREACHABLE / BROKEN_REF
    let link_dir = lab.0.join("link-ext");
    #[cfg(windows)]
    {
        let r = Command::new("cmd.exe")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(&link_dir)
            .arg(&real_ext)
            .output()
            .unwrap();
        assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&real_ext, &link_dir).unwrap();
    }

    let linked_primary = link_dir.join("primary.bin");
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-reparse-primary",
            "kind": "benchmark",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": linked_primary.to_str().unwrap(),
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len()
                }
            ]
        }),
    );
    let r_junc = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_junc);
    assert_eq!(r_junc["completeness"]["status"], "BROKEN_REF");
    assert_eq!(r_junc["disposition"], "RETAINED_INCOMPLETE");
    let er_junc = ext_row(&r_junc, "ext1");
    assert_eq!(er_junc["primary_availability"], "PROBED_UNREACHABLE");
    assert_eq!(er_junc["reason"], "UNRESOLVABLE_REF");

    // 1b. Clean primary + copy behind reparse/symlink ancestor -> copy NOT corroborated
    let linked_copy = link_dir.join("copy.bin");
    fs::write(real_ext.join("copy.bin"), payload).unwrap();
    let pin = write_receipt_json(
        &receipt_path,
        &make_receipt_json(
            "ext1",
            real_file.to_str().unwrap(),
            payload,
            "2026-12-10T00:00:00Z",
            vec![
                make_copy_json(
                    "c1",
                    linked_copy.to_str().unwrap(),
                    "domain-a",
                    "2027-06-01T00:00:00Z",
                    payload,
                ),
                make_copy_json(
                    "c2",
                    "s3://archive-bucket/copy.bin",
                    "domain-b",
                    "2027-12-01T00:00:00Z",
                    payload,
                ),
            ],
        ),
    );
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-reparse-copy",
            "kind": "benchmark",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": real_file.to_str().unwrap(),
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len(),
                    "probe_receipt_sha256": pin
                }
            ]
        }),
    );
    let r_arg = receipt_arg("ext1", &receipt_path);
    let r_junc_copy = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
            "--as-of",
            "2026-12-10T12:00:00Z",
        ],
        &[&src],
    ));
    #[cfg(windows)]
    fs::remove_dir(&link_dir).unwrap();
    #[cfg(unix)]
    fs::remove_file(&link_dir).unwrap();

    assert_a09_report_invariants(&r_junc_copy);
    let er_jc = ext_row(&r_junc_copy, "ext1");
    assert_eq!(er_jc["primary_availability"], "PROBED_PRESENT");
    assert_eq!(er_jc["copies_corroborated"], 0);
    assert_eq!(er_jc["assurance"], "ATTESTED");
    assert_eq!(r_junc_copy["preservation"]["status"], "NOT_EVALUATED");

    // 2. Permission-denied / unreadable target -> PROBED_UNREACHABLE / BROKEN_REF
    let locked_file = real_ext.join("locked.bin");
    fs::write(&locked_file, payload).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-unreadable-primary",
            "kind": "benchmark",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": locked_file.to_str().unwrap(),
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len()
                }
            ]
        }),
    );

    #[cfg(windows)]
    let r_unreadable = {
        use std::os::windows::fs::OpenOptionsExt;
        let _exclusive = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&locked_file)
            .unwrap();
        ok(cli(
            &[
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--probe-external",
            ],
            &[&src],
        ))
    };
    #[cfg(unix)]
    let r_unreadable = {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&locked_file, fs::Permissions::from_mode(0o000)).unwrap();
        let report = ok(cli(
            &[
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--probe-external",
            ],
            &[&src],
        ));
        fs::set_permissions(&locked_file, fs::Permissions::from_mode(0o644)).unwrap();
        report
    };

    assert_a09_report_invariants(&r_unreadable);
    assert_eq!(r_unreadable["completeness"]["status"], "BROKEN_REF");
    assert_eq!(r_unreadable["disposition"], "RETAINED_INCOMPLETE");
    let er_un = ext_row(&r_unreadable, "ext1");
    assert_eq!(er_un["primary_availability"], "PROBED_UNREACHABLE");
    assert_eq!(er_un["reason"], "UNRESOLVABLE_REF");
}

#[test]
fn external_preservation_expiry_mixed_all_expired_and_as_of_determinism() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let ext_dir = lab.dir("ext");
    let copy_dir = lab.dir("copies");
    let manifest_path = lab.0.join("unit.json");
    let receipt_path = lab.0.join("expiry-receipt.json");

    let member = b"anchor member\n";
    let payload = b"expiry and as-of determinism payload\n";
    fs::write(src.join("report.json"), member).unwrap();
    fs::write(ext_dir.join("primary.bin"), payload).unwrap();
    let copy1 = copy_dir.join("copy1.bin");
    let copy2 = copy_dir.join("copy2.bin");
    fs::write(&copy1, payload).unwrap();
    fs::write(&copy2, payload).unwrap();

    let primary_loc = "../ext/primary.bin";
    let pin = write_receipt_json(
        &receipt_path,
        &make_receipt_json(
            "ext1",
            primary_loc,
            payload,
            "2026-01-01T00:00:00Z",
            vec![
                make_copy_json(
                    "c1",
                    copy1.to_str().unwrap(),
                    "domain-a",
                    "2026-06-01T00:00:00Z",
                    payload,
                ),
                make_copy_json(
                    "c2",
                    copy2.to_str().unwrap(),
                    "domain-b",
                    "2027-06-01T00:00:00Z",
                    payload,
                ),
            ],
        ),
    );
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-expiry",
            "kind": "benchmark",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": primary_loc,
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len(),
                    "probe_receipt_sha256": pin
                },
                {
                    "id": "unpinned-opt",
                    "locator": "s3://bucket/unpinned",
                    "role": "notes",
                    "required": false
                }
            ]
        }),
    );

    let r_arg = receipt_arg("ext1", &receipt_path);

    // 1. Earlier --as-of: both copies active (2 domains, 2 corroborated copies on same volume -> CORROBORATED)
    let r_early = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
            "--as-of",
            "2026-03-01T00:00:00Z",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_early);
    let er_early = ext_row(&r_early, "ext1");
    assert_eq!(er_early["copies_total"], 2);
    assert_eq!(er_early["copies_active"], 2);
    assert_eq!(er_early["copies_active_domains"], 2);
    assert_eq!(er_early["expiry_basis"], "AS_OF_ARGUMENT");
    assert_eq!(er_early["evaluated_at"], "2026-03-01T00:00:00Z");
    assert_eq!(er_early["earliest_retained_until"], "2026-06-01T00:00:00Z");
    if cfg!(windows) {
        assert_eq!(er_early["copies_corroborated"], 2);
        assert_eq!(er_early["assurance"], "CORROBORATED");
        assert_eq!(r_early["preservation"]["status"], "PARTIALLY_PRESERVED");
    } else {
        assert_eq!(er_early["copies_corroborated"], 0);
        assert_eq!(er_early["assurance"], "ATTESTED");
        assert_eq!(r_early["preservation"]["status"], "NOT_EVALUATED");
    }

    // 2. Mixed expiry --as-of: copy1 expired, copy2 active -> copies_active_domains == 1 -> INSUFFICIENT
    let r_mixed = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
            "--as-of",
            "2026-12-10T00:00:00Z",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_mixed);
    let er_mixed = ext_row(&r_mixed, "ext1");
    assert_eq!(er_mixed["copies_total"], 2);
    assert_eq!(er_mixed["copies_active"], 1);
    assert_eq!(er_mixed["copies_active_domains"], 1);
    if cfg!(windows) {
        assert_eq!(er_mixed["copies_corroborated"], 1);
    } else {
        assert_eq!(er_mixed["copies_corroborated"], 0);
    }
    assert_eq!(er_mixed["earliest_retained_until"], "2027-06-01T00:00:00Z");
    assert_eq!(er_mixed["assurance"], "INSUFFICIENT");
    assert_eq!(r_mixed["preservation"]["status"], "NOT_EVALUATED");

    // 3. Exact boundary / all copies expired (retained_until > evaluated_at is strict) -> EXPIRED -> UNPRESERVED
    let r_exp = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
            "--as-of",
            "2027-06-01T00:00:00Z",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_exp);
    let er_exp = ext_row(&r_exp, "ext1");
    assert_eq!(er_exp["copies_active"], 0);
    assert_eq!(er_exp["copies_active_domains"], 0);
    assert_eq!(er_exp["copies_corroborated"], 0);
    assert!(er_exp["earliest_retained_until"].is_null());
    assert_eq!(er_exp["assurance"], "EXPIRED");
    assert_eq!(r_exp["completeness"]["status"], "COMPLETE");
    assert_eq!(r_exp["preservation"]["status"], "UNPRESERVED");
    assert_eq!(r_exp["disposition"], "COMPLETE_UNPRESERVED");

    // 4. Without --as-of: uses SYSTEM_CLOCK with validated RFC3339Z evaluated_at
    let r_sys = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_sys);
    let er_sys = ext_row(&r_sys, "ext1");
    assert_eq!(er_sys["expiry_basis"], "SYSTEM_CLOCK");
    let eval_at = er_sys["evaluated_at"].as_str().unwrap();
    assert_eq!(eval_at.len(), 20);
    assert!(eval_at.ends_with('Z'));

    // 5. CLI usage errors: --as-of without --receipt, invalid --as-of, duplicate/unknown/unpinned --receipt
    denied(
        cli(
            &[
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--as-of",
                "2026-12-10T00:00:00Z",
            ],
            &[&src],
        ),
        "AS_OF_REQUIRES_RECEIPT",
    );
    denied(
        cli(
            &[
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--receipt",
                &r_arg,
                "--as-of",
                "2025-02-29T00:00:00Z",
            ],
            &[&src],
        ),
        "INVALID_AS_OF",
    );
    denied(
        cli(
            &[
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--receipt",
                &r_arg,
                "--receipt",
                &r_arg,
            ],
            &[&src],
        ),
        "DUPLICATE_RECEIPT_REF",
    );
    let unknown_arg = receipt_arg("nonexistent-ref", &receipt_path);
    denied(
        cli(
            &[
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--receipt",
                &unknown_arg,
            ],
            &[&src],
        ),
        "RECEIPT_REF_UNKNOWN",
    );
    let unpinned_arg = receipt_arg("unpinned-opt", &receipt_path);
    denied(
        cli(
            &[
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--receipt",
                &unpinned_arg,
            ],
            &[&src],
        ),
        "RECEIPT_REF_UNPINNED",
    );
}

#[test]
fn external_preservation_modified_or_missing_copy_and_primary_mismatches() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let ext_dir = lab.dir("ext");
    let copy_dir = lab.dir("copies");
    let manifest_path = lab.0.join("unit.json");
    let receipt_path = lab.0.join("copy-probe-receipt.json");

    let member = b"anchor member\n";
    let payload = b"original external dataset bytes\n";
    let tampered_same_len = b"ORIGINAL external dataset bytes\n";
    let tampered_diff_len = b"short\n";
    fs::write(src.join("report.json"), member).unwrap();
    let primary_path = ext_dir.join("primary.bin");
    fs::write(&primary_path, payload).unwrap();

    let copy1 = copy_dir.join("copy1.bin");
    let copy2 = copy_dir.join("copy2.bin");
    fs::write(&copy1, tampered_same_len).unwrap();
    fs::write(&copy2, payload).unwrap();

    let primary_loc = "../ext/primary.bin";
    let pin = write_receipt_json(
        &receipt_path,
        &make_receipt_json(
            "ext1",
            primary_loc,
            payload,
            "2026-12-10T00:00:00Z",
            vec![
                make_copy_json(
                    "c1",
                    copy1.to_str().unwrap(),
                    "domain-a",
                    "2027-06-01T00:00:00Z",
                    payload,
                ),
                make_copy_json(
                    "c2",
                    copy2.to_str().unwrap(),
                    "domain-b",
                    "2027-12-01T00:00:00Z",
                    payload,
                ),
            ],
        ),
    );
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-copy-probe",
            "kind": "benchmark",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": primary_loc,
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len(),
                    "probe_receipt_sha256": pin
                }
            ]
        }),
    );

    let r_arg = receipt_arg("ext1", &receipt_path);

    // 1. Modified copy -> DIGEST_MISMATCH -> CONTRADICTED -> UNPRESERVED (primary still COMPLETE)
    let r_mod_copy = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
            "--as-of",
            "2026-12-10T12:00:00Z",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_mod_copy);
    assert_eq!(r_mod_copy["completeness"]["status"], "COMPLETE");
    assert_eq!(r_mod_copy["preservation"]["status"], "UNPRESERVED");
    assert_eq!(r_mod_copy["disposition"], "COMPLETE_UNPRESERVED");
    let er_mc = ext_row(&r_mod_copy, "ext1");
    assert_eq!(er_mc["primary_availability"], "PROBED_PRESENT");
    assert_eq!(er_mc["assurance"], "CONTRADICTED");

    // 2. Missing local copies -> not corroborated, ATTESTED only (NOT_EVALUATED)
    fs::remove_file(&copy1).unwrap();
    fs::remove_file(&copy2).unwrap();
    let r_miss_copies = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
            "--as-of",
            "2026-12-10T12:00:00Z",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_miss_copies);
    assert_eq!(r_miss_copies["completeness"]["status"], "COMPLETE");
    assert_eq!(r_miss_copies["preservation"]["status"], "NOT_EVALUATED");
    let er_miss_c = ext_row(&r_miss_copies, "ext1");
    assert_eq!(er_miss_c["primary_availability"], "PROBED_PRESENT");
    assert_eq!(er_miss_c["copies_corroborated"], 0);
    assert_eq!(er_miss_c["assurance"], "ATTESTED");

    // 3. Primary missing -> PROBED_MISSING -> IncompleteMissingRequired + UNPRESERVED
    fs::remove_file(&primary_path).unwrap();
    let r_miss_p = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_miss_p);
    assert_eq!(
        r_miss_p["completeness"]["status"],
        "INCOMPLETE_MISSING_REQUIRED"
    );
    assert_eq!(r_miss_p["preservation"]["status"], "UNPRESERVED");
    assert_eq!(r_miss_p["disposition"], "RETAINED_INCOMPLETE");
    let er_mp = ext_row(&r_miss_p, "ext1");
    assert_eq!(er_mp["primary_availability"], "PROBED_MISSING");
    assert_eq!(er_mp["reason"], "MISSING_REQUIRED_MEMBER");

    // 4. Primary modified -> PROBED_DIGEST_MISMATCH -> BrokenRef + CONTRADICTED + UNPRESERVED
    fs::write(&primary_path, tampered_same_len).unwrap();
    let r_bad_p = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_bad_p);
    assert_eq!(r_bad_p["completeness"]["status"], "BROKEN_REF");
    assert_eq!(r_bad_p["preservation"]["status"], "UNPRESERVED");
    assert_eq!(r_bad_p["disposition"], "RETAINED_INCOMPLETE");
    let er_bp = ext_row(&r_bad_p, "ext1");
    assert_eq!(er_bp["primary_availability"], "PROBED_DIGEST_MISMATCH");
    assert_eq!(er_bp["reason"], "HASH_MISMATCH");
    assert_eq!(er_bp["assurance"], "CONTRADICTED");

    // 5. Primary size mismatch (digest matches actual bytes, declared logical_bytes disagrees) -> PROBED_SIZE_MISMATCH
    fs::write(&primary_path, tampered_diff_len).unwrap();
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-primary-size-mismatch",
            "kind": "benchmark",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": primary_loc,
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(tampered_diff_len),
                    "logical_bytes": 9999
                }
            ]
        }),
    );
    let r_sz = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_sz);
    assert_eq!(r_sz["completeness"]["status"], "BROKEN_REF");
    assert_eq!(r_sz["preservation"]["status"], "UNPRESERVED");
    let er_sz = ext_row(&r_sz, "ext1");
    assert_eq!(er_sz["primary_availability"], "PROBED_SIZE_MISMATCH");
    assert_eq!(er_sz["reason"], "SIZE_MISMATCH");
    assert_eq!(er_sz["assurance"], "CONTRADICTED");
}

#[test]
fn external_preservation_receipt_pin_binding_recovery_and_malformed_contradictions() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let ext_dir = lab.dir("ext");
    let manifest_path = lab.0.join("unit.json");
    let receipt_path = lab.0.join("receipt.json");

    let member = b"anchor member\n";
    let payload = b"receipt binding and validation payload\n";
    fs::write(src.join("report.json"), member).unwrap();
    fs::write(ext_dir.join("primary.bin"), payload).unwrap();
    let primary_loc = "../ext/primary.bin";

    let valid_copies = || {
        vec![
            make_copy_json(
                "c1",
                "s3://bucket-a/obj.bin",
                "domain-a",
                "2027-06-01T00:00:00Z",
                payload,
            ),
            make_copy_json(
                "c2",
                "https://archive.example.invalid/obj.bin",
                "domain-b",
                "2027-12-01T00:00:00Z",
                payload,
            ),
        ]
    };

    let run_contradicted_case =
        |label: &str, receipt_bytes: Option<&[u8]>, pin_override: Option<String>| {
            let pin = match receipt_bytes {
                Some(bytes) => {
                    fs::write(&receipt_path, bytes).unwrap();
                    pin_override.unwrap_or_else(|| sha(bytes))
                }
                None => {
                    let _ = fs::remove_file(&receipt_path);
                    pin_override.unwrap_or_else(|| "a".repeat(64))
                }
            };
            put_json(
                &manifest_path,
                json!({
                    "schema": "wed-unit/1",
                    "id": format!("contra-{label}"),
                    "kind": "benchmark",
                    "members": {
                        "report.json": { "role": "report", "required": true, "digest": sha(member) }
                    },
                    "external_refs": [
                        {
                            "id": "ext1",
                            "locator": primary_loc,
                            "role": "dataset",
                            "required": true,
                            "hash_alg": "sha256",
                            "digest": sha(payload),
                            "logical_bytes": payload.len(),
                            "probe_receipt_sha256": pin
                        }
                    ]
                }),
            );
            let r_arg = receipt_arg("ext1", &receipt_path);
            let r = ok(cli(
                &[
                    "unit-check",
                    "--manifest",
                    manifest_path.to_str().unwrap(),
                    "--probe-external",
                    "--receipt",
                    &r_arg,
                    "--as-of",
                    "2026-12-10T12:00:00Z",
                ],
                &[&src],
            ));
            assert_a09_report_invariants(&r);
            assert_eq!(r["completeness"]["status"], "COMPLETE", "case={label}");
            assert_eq!(r["preservation"]["status"], "UNPRESERVED", "case={label}");
            assert_eq!(r["disposition"], "COMPLETE_UNPRESERVED", "case={label}");
            let er = ext_row(&r, "ext1");
            assert_eq!(er["primary_availability"], "PROBED_PRESENT", "case={label}");
            assert_eq!(er["assurance"], "CONTRADICTED", "case={label}");
            assert_eq!(er["copies_total"], 0, "case={label}");
            assert!(er["receipt_observed_at"].is_null(), "case={label}");
        };

    // #11: Receipt pin mismatch
    let valid_doc = make_receipt_json(
        "ext1",
        primary_loc,
        payload,
        "2026-12-10T00:00:00Z",
        valid_copies(),
    );
    let valid_bytes = serde_json::to_vec(&valid_doc).unwrap();
    run_contradicted_case("pin-mismatch", Some(&valid_bytes), Some("0".repeat(64)));

    // #12a: Receipt ref mismatch
    let mut bad_ref = valid_doc.clone();
    bad_ref["ref"] = json!("wrong-ref");
    run_contradicted_case(
        "ref-mismatch",
        Some(&serde_json::to_vec(&bad_ref).unwrap()),
        None,
    );

    // #12b: Receipt locator mismatch
    let mut bad_loc = valid_doc.clone();
    bad_loc["locator"] = json!("../ext/different.bin");
    run_contradicted_case(
        "locator-mismatch",
        Some(&serde_json::to_vec(&bad_loc).unwrap()),
        None,
    );

    // #12c: Receipt digest mismatch
    let mut bad_dig = valid_doc.clone();
    bad_dig["digest"] = json!("f".repeat(64));
    run_contradicted_case(
        "digest-mismatch",
        Some(&serde_json::to_vec(&bad_dig).unwrap()),
        None,
    );

    // #12d: Receipt bytes mismatch vs ref.logical_bytes
    let mut bad_bytes = valid_doc.clone();
    bad_bytes["bytes"] = json!(payload.len() + 1);
    run_contradicted_case(
        "bytes-mismatch",
        Some(&serde_json::to_vec(&bad_bytes).unwrap()),
        None,
    );

    // #12e: Copy read_back_sha256 mismatch
    let mut bad_copy_sha = valid_doc.clone();
    bad_copy_sha["copies"][0]["read_back_sha256"] = json!("e".repeat(64));
    run_contradicted_case(
        "copy-readback-sha",
        Some(&serde_json::to_vec(&bad_copy_sha).unwrap()),
        None,
    );

    // #13a: Recovery digest mismatch
    let mut bad_rec_sha = valid_doc.clone();
    bad_rec_sha["recovery"]["restored_sha256"] = json!("d".repeat(64));
    run_contradicted_case(
        "recovery-sha-mismatch",
        Some(&serde_json::to_vec(&bad_rec_sha).unwrap()),
        None,
    );

    // #13b: Recovery bytes mismatch
    let mut bad_rec_bytes = valid_doc.clone();
    bad_rec_bytes["recovery"]["restored_bytes"] = json!(payload.len() + 7);
    run_contradicted_case(
        "recovery-bytes-mismatch",
        Some(&serde_json::to_vec(&bad_rec_bytes).unwrap()),
        None,
    );

    // #13c: Disallowed recovery method ("none" and "untested")
    for bad_method in ["none", "untested"] {
        let mut bad_rec_method = valid_doc.clone();
        bad_rec_method["recovery"]["method"] = json!(bad_method);
        run_contradicted_case(
            bad_method,
            Some(&serde_json::to_vec(&bad_rec_method).unwrap()),
            None,
        );
    }

    // #14a: Duplicate copy id
    let mut dup_id = valid_doc.clone();
    dup_id["copies"][1]["id"] = json!("c1");
    run_contradicted_case(
        "dup-copy-id",
        Some(&serde_json::to_vec(&dup_id).unwrap()),
        None,
    );

    // #14b: Duplicate case-normalized copy locator
    let mut dup_loc = valid_doc.clone();
    dup_loc["copies"][1]["locator"] = json!("S3://BUCKET-A/OBJ.BIN");
    run_contradicted_case(
        "dup-copy-locator",
        Some(&serde_json::to_vec(&dup_loc).unwrap()),
        None,
    );

    // #14c: Relative copy locator (malformed receipt)
    let mut rel_copy = valid_doc.clone();
    rel_copy["copies"][0]["locator"] = json!("../copies/rel.bin");
    run_contradicted_case(
        "relative-copy-locator",
        Some(&serde_json::to_vec(&rel_copy).unwrap()),
        None,
    );

    // #20a: Duplicate JSON keys in receipt
    let dup_key_json = format!(
        r#"{{"schema":"wed-preservation/1","ref":"ext1","ref":"ext1","locator":"{primary_loc}","digest":"{}","bytes":{},"observed_at":"2026-12-10T00:00:00Z","copies":[{{"id":"c1","locator":"s3://b/1","provider":"p","administrative_domain":"d1","storage_class":"std","retained_until":"2027-06-01T00:00:00Z","read_back_sha256":"{}","read_back_bytes":{}}}],"recovery":{{"method":"restore","restored_sha256":"{}","restored_bytes":{}}}}}"#,
        sha(payload),
        payload.len(),
        sha(payload),
        payload.len(),
        sha(payload),
        payload.len()
    );
    run_contradicted_case("dup-json-keys", Some(dup_key_json.as_bytes()), None);

    // #20b: Unknown field in receipt
    let mut unknown_field = valid_doc;
    unknown_field
        .as_object_mut()
        .unwrap()
        .insert("free_prose".to_owned(), json!("unstructured comment"));
    run_contradicted_case(
        "unknown-field",
        Some(&serde_json::to_vec(&unknown_field).unwrap()),
        None,
    );

    // #20c: Non-object JSON receipt
    run_contradicted_case("non-object-json", Some(b"[]"), None);

    // #20d: Missing receipt file on disk (per-ref CONTRADICTED, no crash)
    run_contradicted_case("missing-receipt-file", None, None);

    // #20e: Oversized receipt (>256 KiB)
    let mut oversized = valid_bytes;
    oversized.resize(256 * 1024 + 32, b' ');
    run_contradicted_case("oversized-receipt", Some(&oversized), None);
}

#[test]
fn external_preservation_same_volume_corroborated_not_independent_and_a07_compat() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let ext_dir = lab.dir("ext");
    let copy_dir = lab.dir("copies");
    let manifest_path = lab.0.join("unit.json");
    let receipt_path = lab.0.join("same-vol-receipt.json");

    let member = b"anchor member\n";
    let payload = b"same-volume corroboration and a07 compatibility bytes\n";
    let member_path = src.join("report.json");
    let primary_path = ext_dir.join("primary.bin");
    let copy1 = copy_dir.join("copy1.bin");
    let copy2 = copy_dir.join("copy2.bin");
    fs::write(&member_path, member).unwrap();
    fs::write(&primary_path, payload).unwrap();
    fs::write(&copy1, payload).unwrap();
    fs::write(&copy2, payload).unwrap();

    let primary_loc = "../ext/primary.bin";
    let pin = write_receipt_json(
        &receipt_path,
        &make_receipt_json(
            "ext1",
            primary_loc,
            payload,
            "2026-12-10T00:00:00Z",
            vec![
                make_copy_json(
                    "c1",
                    copy1.to_str().unwrap(),
                    "domain-a",
                    "2027-06-01T00:00:00Z",
                    payload,
                ),
                make_copy_json(
                    "c2",
                    copy2.to_str().unwrap(),
                    "domain-b",
                    "2027-12-01T00:00:00Z",
                    payload,
                ),
            ],
        ),
    );
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-same-volume",
            "kind": "benchmark",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": primary_loc,
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len(),
                    "probe_receipt_sha256": pin
                }
            ]
        }),
    );

    let tracked = [&member_path, &primary_path, &copy1, &copy2, &receipt_path];
    let mtimes_before: Vec<_> = tracked
        .iter()
        .map(|p| fs::metadata(p).unwrap().modified().unwrap())
        .collect();

    // #15: Two corroborating copies on the same volume serial -> ONE storage identity -> CORROBORATED (not INDEPENDENT)
    let r_arg = receipt_arg("ext1", &receipt_path);
    let r = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
            "--as-of",
            "2026-12-10T12:00:00Z",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r);
    assert_eq!(r["completeness"]["status"], "COMPLETE");
    assert_eq!(r["completeness"]["external_refs_unprobed"], 0);
    assert_ne!(r["preservation"]["status"], "VERIFIED_EXACT");
    let er = ext_row(&r, "ext1");
    assert_eq!(er["primary_availability"], "PROBED_PRESENT");
    assert_eq!(er["copies_total"], 2);
    assert_eq!(er["copies_active"], 2);
    assert_eq!(er["copies_active_domains"], 2);
    assert_ne!(er["assurance"], "INDEPENDENT_CORROBORATED");
    if cfg!(windows) {
        assert_eq!(r["preservation"]["status"], "PARTIALLY_PRESERVED");
        assert_eq!(r["disposition"], "COMPLETE_UNPRESERVED");
        assert_eq!(er["copies_corroborated"], 2);
        assert_eq!(er["copies_corroborated_storage_identities"], 1);
        assert_eq!(er["assurance"], "CORROBORATED");
    } else {
        assert_eq!(r["preservation"]["status"], "NOT_EVALUATED");
        assert_eq!(r["disposition"], "COMPLETE_UNEVALUATED");
        assert_eq!(er["copies_corroborated"], 0);
        assert_eq!(er["copies_corroborated_storage_identities"], 0);
        assert_eq!(er["assurance"], "ATTESTED");
    }

    // #18: Without --probe-external or --receipt: exact a07/a08 key set and behavior preserved,
    // with the deliberate privacy exception that absolute locators are redacted to REDACTED.
    let abs_ref_path = ext_dir.join("sentinel-noflag-abs-4129.bin");
    let noflag_manifest = lab.0.join("noflag-compat.json");
    put_json(
        &noflag_manifest,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-noflag-compat",
            "kind": "benchmark",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": primary_loc,
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len(),
                    "probe_receipt_sha256": pin
                },
                {
                    "id": "ext-abs",
                    "locator": abs_ref_path.to_str().unwrap(),
                    "role": "dataset",
                    "required": false,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len(),
                    "probe_receipt_sha256": pin
                }
            ]
        }),
    );
    let out1 = cli(&["unit-check", "--manifest"], &[&noflag_manifest, &src]);
    let out2 = cli(&["unit-check", "--manifest"], &[&noflag_manifest, &src]);
    assert!(out1.status.success());
    assert_eq!(out1.stdout, out2.stdout);
    let out1_text = String::from_utf8_lossy(&out1.stdout);
    assert!(!out1_text.contains("sentinel-noflag-abs-4129.bin"));
    let r_default: Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_status_separation(&r_default);
    assert_eq!(
        r_default["preservation"]["note"],
        "unit-check is offline and local; preservation is never evaluated here."
    );
    assert_eq!(
        r_default["completeness"]["status"],
        "INCOMPLETE_MISSING_REQUIRED"
    );
    assert_eq!(r_default["completeness"]["external_refs_unprobed"], 2);
    assert_eq!(r_default["disposition"], "RETAINED_INCOMPLETE");
    let expected_legacy_keys = vec![
        "expected_bytes",
        "expected_digest",
        "hash_alg",
        "id",
        "locator",
        "probe_receipt_sha256",
        "reason",
        "required",
        "role",
    ];
    for id in ["ext1", "ext-abs"] {
        let row = ext_row(&r_default, id);
        let mut keys: Vec<&str> = row
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, expected_legacy_keys, "id={id}");
        assert_eq!(row["reason"], "EXTERNAL_UNPROBED", "id={id}");
    }
    assert_eq!(ext_row(&r_default, "ext1")["locator"], primary_loc);
    assert_eq!(ext_row(&r_default, "ext-abs")["locator"], "REDACTED");

    // Read-only: zero mtime mutations across workspace, primary, copies, and receipt
    for (p, before) in tracked.iter().zip(mtimes_before) {
        assert_eq!(fs::metadata(p).unwrap().modified().unwrap(), before);
    }
}

#[test]
fn external_preservation_privacy_no_copy_locator_or_receipt_path_in_report_or_stderr() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let ext_dir = lab.dir("ext");
    let copy_dir = lab.dir("sentinel-vault-dir-8841");
    let manifest_path = lab.0.join("unit.json");
    let receipt_sentinel = "sentinel-receipt-file-5519.json";
    let receipt_path = lab.0.join(receipt_sentinel);

    let member = b"anchor member\n";
    let payload = b"privacy verification payload\n";
    fs::write(src.join("report.json"), member).unwrap();
    fs::write(ext_dir.join("primary.bin"), payload).unwrap();

    let copy1_sentinel = "sentinel-copy-alpha-9182.bin";
    let copy2_sentinel = "sentinel-copy-beta-7364.bin";
    let prose_sentinel = "sentinel-prose-secret-4421";
    let copy1 = copy_dir.join(copy1_sentinel);
    let copy2 = copy_dir.join(copy2_sentinel);
    fs::write(&copy1, payload).unwrap();
    fs::write(&copy2, payload).unwrap();

    let primary_loc = "../ext/primary.bin";
    let pin = write_receipt_json(
        &receipt_path,
        &make_receipt_json(
            "ext1",
            primary_loc,
            payload,
            "2026-12-10T00:00:00Z",
            vec![
                make_copy_json(
                    "c1",
                    copy1.to_str().unwrap(),
                    "domain-a",
                    "2027-06-01T00:00:00Z",
                    payload,
                ),
                make_copy_json(
                    "c2",
                    copy2.to_str().unwrap(),
                    "domain-b",
                    "2027-12-01T00:00:00Z",
                    payload,
                ),
            ],
        ),
    );
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-privacy",
            "kind": "benchmark",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": primary_loc,
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len(),
                    "probe_receipt_sha256": pin
                }
            ]
        }),
    );

    let sentinels = [
        "sentinel-vault-dir-8841",
        copy1_sentinel,
        copy2_sentinel,
        receipt_sentinel,
        prose_sentinel,
    ];
    let assert_no_leaks = |out: &Output, label: &str| {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        for s in sentinels {
            assert!(!stdout.contains(s), "stdout leaked {s} in {label}");
            assert!(!stderr.contains(s), "stderr leaked {s} in {label}");
        }
    };

    // 1. Valid corroborated run
    let r_arg = receipt_arg("ext1", &receipt_path);
    let out_ok = cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
            "--as-of",
            "2026-12-10T12:00:00Z",
        ],
        &[&src],
    );
    assert!(out_ok.status.success());
    assert_no_leaks(&out_ok, "valid-run");
    let r_ok: Value = serde_json::from_slice(&out_ok.stdout).unwrap();
    assert_a09_report_invariants(&r_ok);
    if cfg!(windows) {
        assert_eq!(ext_row(&r_ok, "ext1")["assurance"], "CORROBORATED");
    } else {
        assert_eq!(ext_row(&r_ok, "ext1")["assurance"], "ATTESTED");
    }

    // 2. Malformed receipt attempting to smuggle prose -> per-ref CONTRADICTED, zero leaks
    let mut bad_rec = make_receipt_json(
        "ext1",
        primary_loc,
        payload,
        "2026-12-10T00:00:00Z",
        vec![make_copy_json(
            "c1",
            copy1.to_str().unwrap(),
            "domain-a",
            "2027-06-01T00:00:00Z",
            payload,
        )],
    );
    bad_rec
        .as_object_mut()
        .unwrap()
        .insert("secret_note".to_owned(), json!(prose_sentinel));
    let bad_pin = write_receipt_json(&receipt_path, &bad_rec);
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-privacy-malformed",
            "kind": "benchmark",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": primary_loc,
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len(),
                    "probe_receipt_sha256": bad_pin
                }
            ]
        }),
    );
    let out_bad = cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
            "--as-of",
            "2026-12-10T12:00:00Z",
        ],
        &[&src],
    );
    assert!(out_bad.status.success());
    assert_no_leaks(&out_bad, "malformed-receipt");
    let r_bad: Value = serde_json::from_slice(&out_bad.stdout).unwrap();
    assert_eq!(ext_row(&r_bad, "ext1")["assurance"], "CONTRADICTED");

    // 3. CLI usage error (unknown ref id) -> stderr must NOT leak receipt path
    let unknown_arg = receipt_arg("unknown-ref", &receipt_path);
    let out_err = cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--receipt",
            &unknown_arg,
        ],
        &[&src],
    );
    assert_eq!(out_err.status.code(), Some(2));
    assert_no_leaks(&out_err, "cli-usage-error");
}

#[cfg(windows)]
#[test]
#[ignore = "requires a second local fixed volume via WED_TEST_SECOND_VOLUME"]
fn external_preservation_distinct_volumes_cli_reaches_verified_exact() {
    struct DirGuard(PathBuf);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let second_vol_base = PathBuf::from(
        std::env::var_os("WED_TEST_SECOND_VOLUME")
            .expect("WED_TEST_SECOND_VOLUME must name a directory on a second volume"),
    );
    let second_dir = second_vol_base.join(format!("wed-a09-vol2-{}", std::process::id()));
    fs::create_dir(&second_dir).unwrap();
    let _guard = DirGuard(second_dir.clone());

    let lab = Lab::new();
    let src = lab.dir("ws");
    let ext_dir = lab.dir("ext");
    let copy1_dir = lab.dir("copies");
    let manifest_path = lab.0.join("unit.json");
    let receipt_path = lab.0.join("distinct-vol-receipt.json");

    let member = b"anchor member\n";
    let payload = b"distinct-volume verified exact payload\n";
    fs::write(src.join("report.json"), member).unwrap();
    fs::write(ext_dir.join("primary.bin"), payload).unwrap();
    let copy1 = copy1_dir.join("copy1.bin");
    let copy2 = second_dir.join("copy2.bin");
    fs::write(&copy1, payload).unwrap();
    fs::write(&copy2, payload).unwrap();

    let primary_loc = "../ext/primary.bin";
    let pin = write_receipt_json(
        &receipt_path,
        &make_receipt_json(
            "ext1",
            primary_loc,
            payload,
            "2026-12-10T00:00:00Z",
            vec![
                make_copy_json(
                    "c1",
                    copy1.to_str().unwrap(),
                    "domain-a",
                    "2027-06-01T00:00:00Z",
                    payload,
                ),
                make_copy_json(
                    "c2",
                    copy2.to_str().unwrap(),
                    "domain-b",
                    "2027-12-01T00:00:00Z",
                    payload,
                ),
            ],
        ),
    );
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-distinct-volumes",
            "kind": "benchmark",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": primary_loc,
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len(),
                    "probe_receipt_sha256": pin
                }
            ]
        }),
    );

    let r_arg = receipt_arg("ext1", &receipt_path);
    let r = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
            "--as-of",
            "2026-12-10T12:00:00Z",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r);
    assert_eq!(r["completeness"]["status"], "COMPLETE");
    assert_eq!(r["preservation"]["status"], "VERIFIED_EXACT");
    assert_eq!(r["disposition"], "PRESERVED_COMPLETE");
    assert_eq!(r["retirement"]["status"], "NOT_EVALUATED");
    let er = ext_row(&r, "ext1");
    assert_eq!(er["primary_availability"], "PROBED_PRESENT");
    assert_eq!(er["copies_corroborated"], 2);
    assert_eq!(er["copies_corroborated_storage_identities"], 2);
    assert_eq!(er["assurance"], "INDEPENDENT_CORROBORATED");
}

#[test]
fn external_preservation_unknown_primary_identity_caps_at_attested() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let copy_dir = lab.dir("copies");
    let manifest_path = lab.0.join("unit.json");
    let receipt_path = lab.0.join("unknown-primary-receipt.json");

    let member = b"anchor member\n";
    let payload = b"primary behind remote alias bytes\n";
    fs::write(src.join("report.json"), member).unwrap();
    let copy1 = copy_dir.join("copy1.bin");
    let copy2 = copy_dir.join("copy2.bin");
    fs::write(&copy1, payload).unwrap();
    fs::write(&copy2, payload).unwrap();

    // Non-local primary (UNC alias on Windows / remote URI): primary is NOT_PROBED, so its
    // (volume_serial, file_id) identity is unknown and must never prove copy distinctness.
    for (label, primary_loc) in [
        ("unc-alias", r"\\localhost\vault\primary.bin"),
        ("remote-uri", "s3://vault-bucket/primary.bin"),
    ] {
        let pin = write_receipt_json(
            &receipt_path,
            &make_receipt_json(
                "ext1",
                primary_loc,
                payload,
                "2026-12-10T00:00:00Z",
                vec![
                    make_copy_json(
                        "c1",
                        copy1.to_str().unwrap(),
                        "domain-a",
                        "2027-06-01T00:00:00Z",
                        payload,
                    ),
                    make_copy_json(
                        "c2",
                        copy2.to_str().unwrap(),
                        "domain-b",
                        "2027-12-01T00:00:00Z",
                        payload,
                    ),
                ],
            ),
        );
        put_json(
            &manifest_path,
            json!({
                "schema": "wed-unit/1",
                "id": format!("unknown-primary-{label}"),
                "kind": "benchmark",
                "members": {
                    "report.json": { "role": "report", "required": true, "digest": sha(member) }
                },
                "external_refs": [
                    {
                        "id": "ext1",
                        "locator": primary_loc,
                        "role": "dataset",
                        "required": true,
                        "hash_alg": "sha256",
                        "digest": sha(payload),
                        "logical_bytes": payload.len(),
                        "probe_receipt_sha256": pin
                    }
                ]
            }),
        );
        let r_arg = receipt_arg("ext1", &receipt_path);
        let r = ok(cli(
            &[
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--probe-external",
                "--receipt",
                &r_arg,
                "--as-of",
                "2026-12-10T12:00:00Z",
            ],
            &[&src],
        ));
        assert_a09_report_invariants(&r);
        assert_eq!(
            r["completeness"]["status"], "INCOMPLETE_MISSING_REQUIRED",
            "case={label}"
        );
        assert_eq!(r["preservation"]["status"], "NOT_EVALUATED", "case={label}");
        assert_ne!(
            r["preservation"]["status"], "VERIFIED_EXACT",
            "case={label}"
        );
        let er = ext_row(&r, "ext1");
        assert_eq!(er["primary_availability"], "NOT_PROBED", "case={label}");
        assert_eq!(er["copies_total"], 2, "case={label}");
        assert_eq!(er["copies_active"], 2, "case={label}");
        assert_eq!(er["copies_active_domains"], 2, "case={label}");
        assert_eq!(er["copies_corroborated"], 0, "case={label}");
        assert_eq!(
            er["copies_corroborated_storage_identities"], 0,
            "case={label}"
        );
        assert_eq!(er["assurance"], "ATTESTED", "case={label}");
        assert_ne!(er["assurance"], "INDEPENDENT_CORROBORATED", "case={label}");
    }
}

#[test]
fn external_preservation_receipt_size_disagreement_contradicts_assurance_not_completeness() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let ext_dir = lab.dir("ext");
    let manifest_path = lab.0.join("unit.json");
    let receipt_path = lab.0.join("wrong-size-receipt.json");

    let member = b"anchor member\n";
    let payload = b"exact primary payload bytes\n";
    fs::write(src.join("report.json"), member).unwrap();
    fs::write(ext_dir.join("primary.bin"), payload).unwrap();

    let primary_loc = "../ext/primary.bin";
    let wrong_bytes = payload.len() + 42;
    let bad_receipt = json!({
        "schema": "wed-preservation/1",
        "ref": "ext1",
        "locator": primary_loc,
        "digest": sha(payload),
        "bytes": wrong_bytes,
        "observed_at": "2026-12-10T00:00:00Z",
        "copies": [
            {
                "id": "c1",
                "locator": "s3://bucket-a/primary.bin",
                "provider": "archive_store",
                "administrative_domain": "domain-a",
                "storage_class": "standard",
                "retained_until": "2027-06-01T00:00:00Z",
                "read_back_sha256": sha(payload),
                "read_back_bytes": wrong_bytes
            },
            {
                "id": "c2",
                "locator": "https://archive.example.invalid/primary.bin",
                "provider": "archive_store",
                "administrative_domain": "domain-b",
                "storage_class": "standard",
                "retained_until": "2027-12-01T00:00:00Z",
                "read_back_sha256": sha(payload),
                "read_back_bytes": wrong_bytes
            }
        ],
        "recovery": {
            "method": "full_restore_drill",
            "restored_sha256": sha(payload),
            "restored_bytes": wrong_bytes
        }
    });
    let bad_pin = write_receipt_json(&receipt_path, &bad_receipt);

    // Manifest intentionally omits logical_bytes; only digest is declared.
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "receipt-size-vs-completeness",
            "kind": "benchmark",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": primary_loc,
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "probe_receipt_sha256": bad_pin
                }
            ]
        }),
    );

    let r_arg = receipt_arg("ext1", &receipt_path);
    let r_bad = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
            "--as-of",
            "2026-12-10T12:00:00Z",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_bad);
    assert_eq!(r_bad["completeness"]["status"], "COMPLETE");
    assert_eq!(r_bad["preservation"]["status"], "UNPRESERVED");
    assert_eq!(r_bad["disposition"], "COMPLETE_UNPRESERVED");
    let er_bad = ext_row(&r_bad, "ext1");
    assert_eq!(er_bad["primary_availability"], "PROBED_PRESENT");
    assert_eq!(er_bad["reason"], "OK");
    assert_eq!(er_bad["assurance"], "CONTRADICTED");

    // Correcting the receipt alone flips assurance/preservation without changing availability/completeness
    let good_pin = write_receipt_json(
        &receipt_path,
        &make_receipt_json(
            "ext1",
            primary_loc,
            payload,
            "2026-12-10T00:00:00Z",
            vec![
                make_copy_json(
                    "c1",
                    "s3://bucket-a/primary.bin",
                    "domain-a",
                    "2027-06-01T00:00:00Z",
                    payload,
                ),
                make_copy_json(
                    "c2",
                    "https://archive.example.invalid/primary.bin",
                    "domain-b",
                    "2027-12-01T00:00:00Z",
                    payload,
                ),
            ],
        ),
    );
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "receipt-size-vs-completeness-fixed",
            "kind": "benchmark",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": primary_loc,
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "probe_receipt_sha256": good_pin
                }
            ]
        }),
    );
    let r_good = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
            "--as-of",
            "2026-12-10T12:00:00Z",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_good);
    assert_eq!(r_good["completeness"]["status"], "COMPLETE");
    assert_eq!(r_good["preservation"]["status"], "NOT_EVALUATED");
    assert_eq!(r_good["disposition"], "COMPLETE_UNEVALUATED");
    let er_good = ext_row(&r_good, "ext1");
    assert_eq!(er_good["primary_availability"], "PROBED_PRESENT");
    assert_eq!(er_good["assurance"], "ATTESTED");
}

#[test]
fn external_preservation_privacy_redacts_abs_primary_in_workspace_inputs_and_stderr() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let ext_dir = lab.dir("ext-abs-sentinel-3107");
    let manifest_path = lab.0.join("unit.json");

    let member = b"anchor member\n";
    let payload = b"privacy redaction across all report sections\n";
    fs::write(src.join("report.json"), member).unwrap();

    let primary_sentinel = "sentinel-primary-abs-3107.bin";
    let primary_abs = ext_dir.join(primary_sentinel);
    fs::write(&primary_abs, payload).unwrap();

    // Place receipt, an unlisted copy, AND a declared-member copy INSIDE the workspace directory
    // to verify preservation input paths are redacted across members, unlisted_extras, issues,
    // and external_refs (both with --probe-external and via lexical redaction without it).
    let ws_receipt_sentinel = "sentinel-ws-receipt-6420.json";
    let ws_copy_sentinel = "sentinel-ws-copy-7531.bin";
    let ws_member_copy_sentinel = "sentinel-member-copy-8642.bin";
    let ws_receipt_path = src.join(ws_receipt_sentinel);
    let ws_copy_path = src.join(ws_copy_sentinel);
    let ws_member_copy_path = src.join(ws_member_copy_sentinel);
    fs::write(&ws_copy_path, payload).unwrap();
    fs::write(&ws_member_copy_path, payload).unwrap();

    let pin = write_receipt_json(
        &ws_receipt_path,
        &make_receipt_json(
            "ext1",
            primary_abs.to_str().unwrap(),
            payload,
            "2026-12-10T00:00:00Z",
            vec![
                make_copy_json(
                    "c1",
                    ws_copy_path.to_str().unwrap(),
                    "domain-a",
                    "2027-06-01T00:00:00Z",
                    payload,
                ),
                make_copy_json(
                    "c2",
                    ws_member_copy_path.to_str().unwrap(),
                    "domain-b",
                    "2027-12-01T00:00:00Z",
                    payload,
                ),
                make_copy_json(
                    "c3",
                    "s3://sentinel-remote-bucket-2211/copy.bin",
                    "domain-c",
                    "2027-12-01T00:00:00Z",
                    payload,
                ),
            ],
        ),
    );

    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-privacy-full-report",
            "kind": "benchmark",
            "extras_policy": "allow",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) },
                (ws_member_copy_sentinel): { "role": "artifact", "required": true, "digest": sha(payload) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": primary_abs.to_str().unwrap(),
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len(),
                    "probe_receipt_sha256": pin
                },
                {
                    "id": "ext_alias",
                    "locator": format!("./{ws_copy_sentinel}"),
                    "role": "dataset",
                    "required": false
                }
            ]
        }),
    );

    let r_arg = receipt_arg("ext1", &ws_receipt_path);
    for (label, args) in [
        (
            "with-probe",
            vec![
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--probe-external",
                "--receipt",
                &r_arg,
                "--as-of",
                "2026-12-10T12:00:00Z",
            ],
        ),
        (
            "receipt-only-lexical",
            vec![
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--receipt",
                &r_arg,
                "--as-of",
                "2026-12-10T12:00:00Z",
            ],
        ),
    ] {
        let out = cli(&args, &[&src]);
        assert!(out.status.success(), "case={label}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        for secret in [
            "ext-abs-sentinel-3107",
            primary_sentinel,
            ws_receipt_sentinel,
            ws_copy_sentinel,
            ws_member_copy_sentinel,
            "sentinel-remote-bucket-2211",
        ] {
            assert!(!stdout.contains(secret), "stdout leaked {secret} ({label})");
            assert!(!stderr.contains(secret), "stderr leaked {secret} ({label})");
        }
        let r: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_a09_report_invariants(&r);
        let er = ext_row(&r, "ext1");
        assert_eq!(er["locator"], "REDACTED", "case={label}");
        assert_eq!(er["copies_corroborated"], 0, "case={label}");
        assert_eq!(er["assurance"], "ATTESTED", "case={label}");
        assert_eq!(
            ext_row(&r, "ext_alias")["locator"],
            "REDACTED",
            "case={label}"
        );
        assert_eq!(r["completeness"]["members_verified"], 2, "case={label}");
        assert_eq!(
            r["completeness"]["unlisted_extras_count"], 2,
            "case={label}"
        );
        for extra in r["unlisted_extras"].as_array().unwrap() {
            assert_eq!(extra["path"], "REDACTED", "case={label}");
        }
        let redacted_member = r["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["path"] == "REDACTED")
            .unwrap_or_else(|| panic!("expected REDACTED member row ({label})"));
        assert_eq!(
            redacted_member["observed_sha256"],
            sha(payload),
            "case={label}"
        );
    }

    // Invalid workspace path must not echo path or OS error text to stderr
    let missing_ws = lab.0.join("sentinel-missing-ws-9012");
    let out_ws = cli(&["unit-check"], &[&missing_ws]);
    assert_eq!(out_ws.status.code(), Some(2));
    let ws_stderr = String::from_utf8_lossy(&out_ws.stderr);
    assert!(ws_stderr.contains("WORKSPACE_UNAVAILABLE"), "{ws_stderr}");
    assert!(
        !ws_stderr.contains("sentinel-missing-ws-9012"),
        "{ws_stderr}"
    );

    // --receipt=REF=PATH form must not echo path to stderr
    let eq_arg = format!("--receipt=ext1={}", ws_receipt_path.to_str().unwrap());
    let out_eq = cli(&["unit-check", &eq_arg], &[&src]);
    assert_eq!(out_eq.status.code(), Some(2));
    let eq_stderr = String::from_utf8_lossy(&out_eq.stderr);
    assert!(eq_stderr.contains("INVALID_RECEIPT_ARG"), "{eq_stderr}");
    assert!(!eq_stderr.contains(ws_receipt_sentinel), "{eq_stderr}");
}

#[test]
fn external_preservation_no_probe_control_reparse_receipt_oversize_and_windows_ads() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let ext_dir = lab.dir("ext");
    let copy_dir = lab.dir("copies");
    let real_rec_dir = lab.dir("real-receipts");
    let manifest_path = lab.0.join("unit.json");
    let receipt_path = real_rec_dir.join("receipt.json");

    let member = b"anchor member\n";
    let payload = b"no-probe control, reparse receipt, oversize, and ADS payload\n";
    fs::write(src.join("report.json"), member).unwrap();
    let primary_path = ext_dir.join("primary.bin");
    fs::write(&primary_path, payload).unwrap();
    let copy1 = copy_dir.join("copy1.bin");
    let copy2 = copy_dir.join("copy2.bin");
    fs::write(&copy1, payload).unwrap();
    fs::write(&copy2, payload).unwrap();

    let primary_loc = "../ext/primary.bin";
    let pin = write_receipt_json(
        &receipt_path,
        &make_receipt_json(
            "ext1",
            primary_loc,
            payload,
            "2026-12-10T00:00:00Z",
            vec![
                make_copy_json(
                    "c1",
                    copy1.to_str().unwrap(),
                    "domain-a",
                    "2027-06-01T00:00:00Z",
                    payload,
                ),
                make_copy_json(
                    "c2",
                    copy2.to_str().unwrap(),
                    "domain-b",
                    "2027-12-01T00:00:00Z",
                    payload,
                ),
            ],
        ),
    );
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-no-probe-local-copies",
            "kind": "benchmark",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": primary_loc,
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len(),
                    "probe_receipt_sha256": pin
                }
            ]
        }),
    );

    // 1. Non-vacuous no-probe control: modify copy1 bytes on disk while the receipt still claims
    //    sha(payload). Without --probe-external, copy1 must NOT be probed (stays ATTESTED);
    //    with --probe-external, copy1 IS probed and flips assurance to CONTRADICTED.
    let tampered_copy = b"NO-PROBE control, reparse receipt, oversize, and ADS payload\n";
    fs::write(&copy1, tampered_copy).unwrap();
    let r_arg = receipt_arg("ext1", &receipt_path);
    let r_no_probe = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--receipt",
            &r_arg,
            "--as-of",
            "2026-12-10T12:00:00Z",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_no_probe);
    assert_eq!(
        r_no_probe["completeness"]["status"],
        "INCOMPLETE_MISSING_REQUIRED"
    );
    assert_eq!(r_no_probe["preservation"]["status"], "NOT_EVALUATED");
    let er_np = ext_row(&r_no_probe, "ext1");
    assert_eq!(er_np["primary_availability"], "NOT_PROBED");
    assert_eq!(er_np["copies_total"], 2);
    assert_eq!(er_np["copies_active"], 2);
    assert_eq!(er_np["copies_active_domains"], 2);
    assert_eq!(er_np["copies_corroborated"], 0);
    assert_eq!(er_np["copies_corroborated_storage_identities"], 0);
    assert_eq!(er_np["assurance"], "ATTESTED");

    let r_with_probe_tampered = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &r_arg,
            "--as-of",
            "2026-12-10T12:00:00Z",
        ],
        &[&src],
    ));
    assert_a09_report_invariants(&r_with_probe_tampered);
    assert_eq!(r_with_probe_tampered["completeness"]["status"], "COMPLETE");
    assert_eq!(
        r_with_probe_tampered["preservation"]["status"],
        "UNPRESERVED"
    );
    let er_wt = ext_row(&r_with_probe_tampered, "ext1");
    assert_eq!(er_wt["primary_availability"], "PROBED_PRESENT");
    assert_eq!(er_wt["assurance"], "CONTRADICTED");
    fs::write(&copy1, payload).unwrap();

    // 2. Receipt file behind a reparse-point / symlink ancestor -> CONTRADICTED / UNPRESERVED
    let link_rec_dir = lab.0.join("link-receipts");
    #[cfg(windows)]
    {
        let r = Command::new("cmd.exe")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(&link_rec_dir)
            .arg(&real_rec_dir)
            .output()
            .unwrap();
        assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&real_rec_dir, &link_rec_dir).unwrap();
    }
    let linked_receipt = link_rec_dir.join("receipt.json");
    let linked_r_arg = receipt_arg("ext1", &linked_receipt);
    let r_reparse_rec = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
            "--receipt",
            &linked_r_arg,
            "--as-of",
            "2026-12-10T12:00:00Z",
        ],
        &[&src],
    ));
    #[cfg(windows)]
    fs::remove_dir(&link_rec_dir).unwrap();
    #[cfg(unix)]
    fs::remove_file(&link_rec_dir).unwrap();

    assert_a09_report_invariants(&r_reparse_rec);
    assert_eq!(r_reparse_rec["completeness"]["status"], "COMPLETE");
    assert_eq!(r_reparse_rec["preservation"]["status"], "UNPRESERVED");
    let er_rr = ext_row(&r_reparse_rec, "ext1");
    assert_eq!(er_rr["primary_availability"], "PROBED_PRESENT");
    assert_eq!(er_rr["assurance"], "CONTRADICTED");
    assert_eq!(er_rr["copies_total"], 0);
    assert!(er_rr["receipt_observed_at"].is_null());

    // 3. Oversized probe target (> MAX_PROBE_BYTES = 1 GiB) via cheap set_len -> PROBED_UNREACHABLE
    let oversize_path = ext_dir.join("oversized.bin");
    {
        let f = fs::File::create(&oversize_path).unwrap();
        f.set_len(1024 * 1024 * 1024 + 1).unwrap();
    }
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-oversized-probe",
            "kind": "benchmark",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": "../ext/oversized.bin",
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload)
                }
            ]
        }),
    );
    let r_over = ok(cli(
        &[
            "unit-check",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--probe-external",
        ],
        &[&src],
    ));
    fs::remove_file(&oversize_path).unwrap();
    assert_a09_report_invariants(&r_over);
    assert_eq!(r_over["completeness"]["status"], "BROKEN_REF");
    let er_over = ext_row(&r_over, "ext1");
    assert_eq!(er_over["primary_availability"], "PROBED_UNREACHABLE");
    assert_eq!(er_over["reason"], "UNRESOLVABLE_REF");

    // 4. Windows NTFS ADS on probed primary and probed copy -> PROBED_UNREACHABLE / not corroborated.
    // Note: DRIVE_REMOTE mapped network drives depend on host environment configuration and are
    // intentionally not fabricated here to avoid a vacuous or environment-coupled test.
    #[cfg(windows)]
    {
        let primary_ads = format!("{}:hidden", primary_path.display());
        fs::write(&primary_ads, b"hidden-stream").unwrap();
        put_json(
            &manifest_path,
            json!({
                "schema": "wed-unit/1",
                "id": "ext-primary-ads",
                "kind": "benchmark",
                "members": {
                    "report.json": { "role": "report", "required": true, "digest": sha(member) }
                },
                "external_refs": [
                    {
                        "id": "ext1",
                        "locator": primary_loc,
                        "role": "dataset",
                        "required": true,
                        "hash_alg": "sha256",
                        "digest": sha(payload),
                        "logical_bytes": payload.len()
                    }
                ]
            }),
        );
        let r_p_ads = ok(cli(
            &[
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--probe-external",
            ],
            &[&src],
        ));
        fs::remove_file(&primary_ads).unwrap();
        assert_a09_report_invariants(&r_p_ads);
        assert_eq!(r_p_ads["completeness"]["status"], "BROKEN_REF");
        let er_p_ads = ext_row(&r_p_ads, "ext1");
        assert_eq!(er_p_ads["primary_availability"], "PROBED_UNREACHABLE");
        assert_eq!(er_p_ads["reason"], "UNRESOLVABLE_REF");

        // ADS on local copy1 with remote copy2 -> copy1 rejected as unreachable, not corroborated
        let copy1_ads = format!("{}:hidden", copy1.display());
        fs::write(&copy1_ads, b"hidden-copy-stream").unwrap();
        let ads_rec_path = lab.0.join("ads-copy-receipt.json");
        let ads_pin = write_receipt_json(
            &ads_rec_path,
            &make_receipt_json(
                "ext1",
                primary_loc,
                payload,
                "2026-12-10T00:00:00Z",
                vec![
                    make_copy_json(
                        "c1",
                        copy1.to_str().unwrap(),
                        "domain-a",
                        "2027-06-01T00:00:00Z",
                        payload,
                    ),
                    make_copy_json(
                        "c2",
                        "s3://archive-bucket/copy2.bin",
                        "domain-b",
                        "2027-12-01T00:00:00Z",
                        payload,
                    ),
                ],
            ),
        );
        put_json(
            &manifest_path,
            json!({
                "schema": "wed-unit/1",
                "id": "ext-copy-ads",
                "kind": "benchmark",
                "members": {
                    "report.json": { "role": "report", "required": true, "digest": sha(member) }
                },
                "external_refs": [
                    {
                        "id": "ext1",
                        "locator": primary_loc,
                        "role": "dataset",
                        "required": true,
                        "hash_alg": "sha256",
                        "digest": sha(payload),
                        "logical_bytes": payload.len(),
                        "probe_receipt_sha256": ads_pin
                    }
                ]
            }),
        );
        let ads_r_arg = receipt_arg("ext1", &ads_rec_path);
        let r_c_ads = ok(cli(
            &[
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--probe-external",
                "--receipt",
                &ads_r_arg,
                "--as-of",
                "2026-12-10T12:00:00Z",
            ],
            &[&src],
        ));
        fs::remove_file(&copy1_ads).unwrap();
        assert_a09_report_invariants(&r_c_ads);
        assert_eq!(r_c_ads["completeness"]["status"], "COMPLETE");
        assert_eq!(r_c_ads["preservation"]["status"], "NOT_EVALUATED");
        let er_c_ads = ext_row(&r_c_ads, "ext1");
        assert_eq!(er_c_ads["primary_availability"], "PROBED_PRESENT");
        assert_eq!(er_c_ads["copies_corroborated"], 0);
        assert_eq!(er_c_ads["assurance"], "ATTESTED");
    }
}

#[test]
fn external_preservation_wrong_pin_redaction_abs_path_semantics_and_alias_refs() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let ext_dir = lab.dir("ext-wp-sentinel-8810");
    let manifest_path = lab.0.join("unit.json");

    let member = b"anchor member for wrong-pin privacy\n";
    let payload = b"wrong-pin redaction and relative alias payload\n";
    fs::write(src.join("report.json"), member).unwrap();

    let primary_sentinel = "sentinel-wp-primary-8810.bin";
    let primary_abs = ext_dir.join(primary_sentinel);
    fs::write(&primary_abs, payload).unwrap();

    let ws_receipt_sentinel = "sentinel-wp-receipt-3300.json";
    let ws_copy_sentinel = "sentinel-wp-copy-4411.bin";
    let ws_member_copy_sentinel = "sentinel-wp-member-5522.bin";
    let ws_receipt_path = src.join(ws_receipt_sentinel);
    let ws_copy_path = src.join(ws_copy_sentinel);
    let ws_member_copy_path = src.join(ws_member_copy_sentinel);
    fs::write(&ws_copy_path, payload).unwrap();
    fs::write(&ws_member_copy_path, payload).unwrap();

    let real_pin = write_receipt_json(
        &ws_receipt_path,
        &make_receipt_json(
            "ext1",
            primary_abs.to_str().unwrap(),
            payload,
            "2026-12-10T00:00:00Z",
            vec![
                make_copy_json(
                    "c1",
                    ws_copy_path.to_str().unwrap(),
                    "domain-a",
                    "2027-06-01T00:00:00Z",
                    payload,
                ),
                make_copy_json(
                    "c2",
                    ws_member_copy_path.to_str().unwrap(),
                    "domain-b",
                    "2027-12-01T00:00:00Z",
                    payload,
                ),
                make_copy_json(
                    "c3",
                    "s3://sentinel-wp-bucket-6633/copy.bin",
                    "domain-c",
                    "2027-12-01T00:00:00Z",
                    payload,
                ),
            ],
        ),
    );
    let wrong_pin = if real_pin == "0".repeat(64) {
        "1".repeat(64)
    } else {
        "0".repeat(64)
    };

    // 1 & 3. Wrong-pin receipt must still contradict assurance AND still redact its in-workspace
    //        copy paths across unlisted_extras, declared members, and relative-alias external_refs
    //        (both with --probe-external and in receipt-only lexical mode).
    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-privacy-wrong-pin-and-aliases",
            "kind": "benchmark",
            "extras_policy": "allow",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) },
                (ws_member_copy_sentinel): {
                    "role": "artifact",
                    "required": true,
                    "digest": sha(payload)
                }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": primary_abs.to_str().unwrap(),
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len(),
                    "probe_receipt_sha256": wrong_pin
                },
                {
                    "id": "ext_alias_dot",
                    "locator": format!("./{ws_copy_sentinel}"),
                    "role": "dataset",
                    "required": false
                },
                {
                    "id": "ext_alias_parent",
                    "locator": format!("sub/../{ws_member_copy_sentinel}"),
                    "role": "dataset",
                    "required": false
                }
            ]
        }),
    );

    let r_arg = receipt_arg("ext1", &ws_receipt_path);
    for (label, args) in [
        (
            "wrong-pin-with-probe",
            vec![
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--probe-external",
                "--receipt",
                &r_arg,
                "--as-of",
                "2026-12-10T12:00:00Z",
            ],
        ),
        (
            "wrong-pin-receipt-only",
            vec![
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--receipt",
                &r_arg,
                "--as-of",
                "2026-12-10T12:00:00Z",
            ],
        ),
    ] {
        let out = cli(&args, &[&src]);
        assert!(out.status.success(), "case={label}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        for secret in [
            "ext-wp-sentinel-8810",
            primary_sentinel,
            ws_receipt_sentinel,
            ws_copy_sentinel,
            ws_member_copy_sentinel,
            "sentinel-wp-bucket-6633",
        ] {
            assert!(!stdout.contains(secret), "stdout leaked {secret} ({label})");
            assert!(!stderr.contains(secret), "stderr leaked {secret} ({label})");
        }
        let r: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_a09_report_invariants(&r);
        assert_eq!(r["preservation"]["status"], "UNPRESERVED", "case={label}");
        let er = ext_row(&r, "ext1");
        assert_eq!(er["locator"], "REDACTED", "case={label}");
        assert_eq!(er["assurance"], "CONTRADICTED", "case={label}");
        assert_eq!(er["copies_total"], 0, "case={label}");
        assert!(er["receipt_observed_at"].is_null(), "case={label}");
        assert_eq!(
            ext_row(&r, "ext_alias_dot")["locator"],
            "REDACTED",
            "case={label}"
        );
        assert_eq!(
            ext_row(&r, "ext_alias_parent")["locator"],
            "REDACTED",
            "case={label}"
        );
        assert_eq!(
            r["completeness"]["unlisted_extras_count"], 2,
            "case={label}"
        );
        for extra in r["unlisted_extras"].as_array().unwrap() {
            assert_eq!(extra["path"], "REDACTED", "case={label}");
        }
        let redacted_member = r["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["path"] == "REDACTED")
            .unwrap_or_else(|| panic!("expected REDACTED member row ({label})"));
        assert_eq!(
            redacted_member["observed_sha256"],
            sha(payload),
            "case={label}"
        );
    }

    // 2. Path-semantic absolute-path redaction (independent of privacy regex):
    //    `C:/-vault/data.bin` starts with `-` after `C:/` (so privacy.rs's regex does not match
    //    it) yet MUST be redacted as an absolute Windows path, while a normal relative path stays
    //    preserved verbatim.
    let abs_manifest = lab.0.join("unit-abs-semantics.json");
    put_json(
        &abs_manifest,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-abs-path-semantics",
            "kind": "benchmark",
            "extras_policy": "allow",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext_abs_hyphen",
                    "locator": "C:/-vault/data.bin",
                    "role": "dataset",
                    "required": false
                },
                {
                    "id": "ext_rel_ok",
                    "locator": "../ext/normal-rel.bin",
                    "role": "dataset",
                    "required": false
                }
            ]
        }),
    );

    for (label, args) in [
        (
            "abs-no-flag",
            vec!["unit-check", "--manifest", abs_manifest.to_str().unwrap()],
        ),
        (
            "abs-with-probe",
            vec![
                "unit-check",
                "--manifest",
                abs_manifest.to_str().unwrap(),
                "--probe-external",
            ],
        ),
    ] {
        let out = cli(&args, &[&src]);
        assert!(out.status.success(), "case={label}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!stdout.contains("-vault"), "stdout leaked -vault ({label})");
        assert!(
            !stdout.contains("C:/-vault"),
            "stdout leaked C:/-vault ({label})"
        );
        let r: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_a09_report_invariants(&r);
        assert_eq!(
            ext_row(&r, "ext_abs_hyphen")["locator"],
            "REDACTED",
            "case={label}"
        );
        assert_eq!(
            ext_row(&r, "ext_rel_ok")["locator"],
            "../ext/normal-rel.bin",
            "case={label}"
        );
    }
}

#[test]
fn external_preservation_complete_redaction_entry33_dup_copies_and_incomplete_scan() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let ext_dir = lab.dir("ext");
    let manifest_path = lab.0.join("unit.json");
    let receipt_path = lab.0.join("complete-redaction-receipt.json");

    let member = b"anchor member for complete redaction\n";
    let payload = b"entry-33, duplicate-copies, and incomplete-scan payload\n";
    fs::write(src.join("report.json"), member).unwrap();
    fs::write(ext_dir.join("primary.bin"), payload).unwrap();

    let copy33_sentinel = "sentinel-entry33-copy-9133.bin";
    let dup_copy_sentinel = "sentinel-dup-earlier-copy-9244.bin";
    let copy33_path = src.join(copy33_sentinel);
    let dup_copy_path = src.join(dup_copy_sentinel);
    fs::write(&copy33_path, payload).unwrap();
    fs::write(&dup_copy_path, payload).unwrap();

    let primary_loc = "../ext/primary.bin";
    let write_manifest = |id: &str, pin: &str| {
        put_json(
            &manifest_path,
            json!({
                "schema": "wed-unit/1",
                "id": id,
                "kind": "benchmark",
                "extras_policy": "allow",
                "members": {
                    "report.json": { "role": "report", "required": true, "digest": sha(member) },
                    (dup_copy_sentinel): {
                        "role": "artifact",
                        "required": true,
                        "digest": sha(payload)
                    }
                },
                "external_refs": [
                    {
                        "id": "ext1",
                        "locator": primary_loc,
                        "role": "dataset",
                        "required": true,
                        "hash_alg": "sha256",
                        "digest": sha(payload),
                        "logical_bytes": payload.len(),
                        "probe_receipt_sha256": pin
                    }
                ]
            }),
        );
    };

    let r_arg = receipt_arg("ext1", &receipt_path);

    // (a) In-workspace copy at entry 33 (> MAX_COPIES and > 32): receipt MUST still be rejected,
    //     yet entry 33 must be extracted and redacted (without suppressing unrelated report.json).
    let mut copies_33 = Vec::with_capacity(33);
    for i in 1..=32 {
        copies_33.push(make_copy_json(
            &format!("c{i}"),
            &format!("s3://bucket-fill-9100/copy-{i}.bin"),
            &format!("domain-{i}"),
            "2027-06-01T00:00:00Z",
            payload,
        ));
    }
    copies_33.push(make_copy_json(
        "c33",
        copy33_path.to_str().unwrap(),
        "domain-33",
        "2027-06-01T00:00:00Z",
        payload,
    ));
    let pin_33 = write_receipt_json(
        &receipt_path,
        &make_receipt_json(
            "ext1",
            primary_loc,
            payload,
            "2026-12-10T00:00:00Z",
            copies_33,
        ),
    );
    write_manifest("ext-redaction-entry-33", &pin_33);

    for (label, args) in [
        (
            "entry33-with-probe",
            vec![
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--probe-external",
                "--receipt",
                &r_arg,
                "--as-of",
                "2026-12-10T12:00:00Z",
            ],
        ),
        (
            "entry33-receipt-only",
            vec![
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--receipt",
                &r_arg,
                "--as-of",
                "2026-12-10T12:00:00Z",
            ],
        ),
    ] {
        let out = cli(&args, &[&src]);
        assert!(out.status.success(), "case={label}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains(copy33_sentinel),
            "stdout leaked {copy33_sentinel} ({label})"
        );
        assert!(
            !stderr.contains(copy33_sentinel),
            "stderr leaked {copy33_sentinel} ({label})"
        );
        assert!(
            !stdout.contains("bucket-fill-9100"),
            "stdout leaked fill bucket ({label})"
        );
        let r: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_a09_report_invariants(&r);
        assert_eq!(r["preservation"]["status"], "UNPRESERVED", "case={label}");
        let er = ext_row(&r, "ext1");
        assert_eq!(er["assurance"], "CONTRADICTED", "case={label}");
        assert_eq!(er["copies_total"], 0, "case={label}");
        assert!(er["receipt_observed_at"].is_null(), "case={label}");
        let extras = r["unlisted_extras"].as_array().unwrap();
        assert_eq!(extras.len(), 1, "case={label}");
        assert_eq!(extras[0]["path"], "REDACTED", "case={label}");
        assert!(
            r["members"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["path"] == "report.json"),
            "selective redaction should preserve unrelated report.json ({label})"
        );
    }

    // (b) Duplicated `copies` key where the EARLIER array holds both in-workspace copy paths
    //     (unlisted + declared member) and the LATER array holds only a remote copy. Receipt MUST
    //     still be rejected for duplicate JSON keys, yet both earlier-array paths must be redacted.
    let earlier_copies_json = serde_json::to_string(&json!([
        make_copy_json(
            "c1",
            copy33_path.to_str().unwrap(),
            "domain-a",
            "2027-06-01T00:00:00Z",
            payload,
        ),
        make_copy_json(
            "c2",
            dup_copy_path.to_str().unwrap(),
            "domain-b",
            "2027-06-01T00:00:00Z",
            payload,
        ),
    ]))
    .unwrap();
    let later_copies_json = serde_json::to_string(&json!([make_copy_json(
        "c3",
        "s3://sentinel-dup-later-bucket-9355/copy.bin",
        "domain-c",
        "2027-12-01T00:00:00Z",
        payload,
    )]))
    .unwrap();
    let digest = sha(payload);
    let bytes = payload.len();
    let dup_receipt_raw = format!(
        concat!(
            r#"{{"schema":"wed-preservation/1","ref":"ext1","locator":"{primary_loc}","#,
            r#""digest":"{digest}","bytes":{bytes},"observed_at":"2026-12-10T00:00:00Z","#,
            r#""copies":{earlier_copies_json},"copies":{later_copies_json},"#,
            r#""recovery":{{"method":"full_restore_drill","#,
            r#""restored_sha256":"{digest}","restored_bytes":{bytes}}}}}"#,
        ),
        primary_loc = primary_loc,
        digest = digest,
        bytes = bytes,
        earlier_copies_json = earlier_copies_json,
        later_copies_json = later_copies_json,
    );
    fs::write(&receipt_path, dup_receipt_raw.as_bytes()).unwrap();
    let pin_dup = sha(dup_receipt_raw.as_bytes());
    write_manifest("ext-redaction-dup-copies", &pin_dup);

    for (label, args) in [
        (
            "dup-copies-with-probe",
            vec![
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--probe-external",
                "--receipt",
                &r_arg,
                "--as-of",
                "2026-12-10T12:00:00Z",
            ],
        ),
        (
            "dup-copies-receipt-only",
            vec![
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--receipt",
                &r_arg,
                "--as-of",
                "2026-12-10T12:00:00Z",
            ],
        ),
    ] {
        let out = cli(&args, &[&src]);
        assert!(out.status.success(), "case={label}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        for secret in [
            copy33_sentinel,
            dup_copy_sentinel,
            "sentinel-dup-later-bucket-9355",
        ] {
            assert!(!stdout.contains(secret), "stdout leaked {secret} ({label})");
            assert!(!stderr.contains(secret), "stderr leaked {secret} ({label})");
        }
        let r: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_a09_report_invariants(&r);
        assert_eq!(r["preservation"]["status"], "UNPRESERVED", "case={label}");
        let er = ext_row(&r, "ext1");
        assert_eq!(er["assurance"], "CONTRADICTED", "case={label}");
        assert_eq!(er["copies_total"], 0, "case={label}");
        assert!(er["receipt_observed_at"].is_null(), "case={label}");
        let extras = r["unlisted_extras"].as_array().unwrap();
        assert_eq!(extras.len(), 1, "case={label}");
        assert_eq!(extras[0]["path"], "REDACTED", "case={label}");
        let members = r["members"].as_array().unwrap();
        assert!(
            members.iter().any(|m| m["path"] == "report.json"),
            "selective redaction should preserve unrelated report.json ({label})"
        );
        let redacted_member = members
            .iter()
            .find(|m| m["path"] == "REDACTED")
            .unwrap_or_else(|| panic!("expected REDACTED declared-member copy ({label})"));
        assert_eq!(
            redacted_member["observed_sha256"],
            sha(payload),
            "case={label}"
        );
    }

    // (c) Malformed/truncated JSON receipt (extraction incomplete): fail closed by suppressing
    //     all path-bearing output across members, unlisted_extras, and external_refs.
    let truncated_bytes =
        br#"{"schema":"wed-preservation/1","copies":[{"locator":"s3://b/1"}],"broken":"#;
    fs::write(&receipt_path, truncated_bytes).unwrap();
    let pin_trunc = sha(truncated_bytes);
    write_manifest("ext-redaction-truncated-json", &pin_trunc);

    for (label, args) in [
        (
            "truncated-with-probe",
            vec![
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--probe-external",
                "--receipt",
                &r_arg,
                "--as-of",
                "2026-12-10T12:00:00Z",
            ],
        ),
        (
            "truncated-receipt-only",
            vec![
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--receipt",
                &r_arg,
                "--as-of",
                "2026-12-10T12:00:00Z",
            ],
        ),
    ] {
        let out = cli(&args, &[&src]);
        assert!(out.status.success(), "case={label}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        for suppressed in [copy33_sentinel, dup_copy_sentinel, "report.json"] {
            assert!(
                !stdout.contains(suppressed),
                "stdout leaked {suppressed} on incomplete scan ({label})"
            );
            assert!(
                !stderr.contains(suppressed),
                "stderr leaked {suppressed} on incomplete scan ({label})"
            );
        }
        let r: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_a09_report_invariants(&r);
        assert_eq!(r["preservation"]["status"], "UNPRESERVED", "case={label}");
        let er = ext_row(&r, "ext1");
        assert_eq!(er["assurance"], "CONTRADICTED", "case={label}");
        assert_eq!(er["locator"], "REDACTED", "case={label}");
        assert_eq!(er["copies_total"], 0, "case={label}");
        for m in r["members"].as_array().unwrap() {
            assert_eq!(m["path"], "REDACTED", "case={label}");
        }
        for e in r["unlisted_extras"].as_array().unwrap() {
            assert_eq!(e["path"], "REDACTED", "case={label}");
        }
    }
}

#[test]
fn external_preservation_large_repeated_receipt_redaction_stays_linear() {
    let lab = Lab::new();
    let src = lab.dir("ws");
    let ext_dir = lab.dir("ext");
    let manifest_path = lab.0.join("unit.json");
    let receipt_path = lab.0.join("repeated-scale-receipt.json");

    let member = b"anchor member for repeated-receipt scale test\n";
    let payload = b"repeated receipt scale payload\n";
    fs::write(src.join("report.json"), member).unwrap();
    fs::write(ext_dir.join("primary.bin"), payload).unwrap();

    let scale_copy_sentinel = "sentinel-scale-copy-9400.bin";
    let scale_copy_path = src.join(scale_copy_sentinel);
    fs::write(&scale_copy_path, payload).unwrap();

    let unrelated_count = 200usize;
    for i in 0..unrelated_count {
        fs::write(src.join(format!("extra-{i:03}.txt")), b"u\n").unwrap();
    }

    // Build a valid-JSON receipt near MAX_RECEIPT_BYTES (256 KiB) repeating the in-workspace copy
    // path many times. Receipt must be rejected without quadratic slowdown or leaking the path.
    let copy_json = serde_json::to_string(scale_copy_path.to_str().unwrap()).unwrap();
    let prefix = r#"{"copies":["#;
    let suffix = "]}";
    let target_bytes = 250 * 1024;
    let repeat_count = (target_bytes - prefix.len() - suffix.len()) / (copy_json.len() + 1);
    assert!(
        repeat_count >= 500,
        "expected many repeated entries, got {repeat_count}"
    );
    let mut receipt_body = String::with_capacity(target_bytes);
    receipt_body.push_str(prefix);
    for i in 0..repeat_count {
        if i > 0 {
            receipt_body.push(',');
        }
        receipt_body.push_str(&copy_json);
    }
    receipt_body.push_str(suffix);
    assert!(receipt_body.len() <= 256 * 1024);
    fs::write(&receipt_path, receipt_body.as_bytes()).unwrap();
    let pin = sha(receipt_body.as_bytes());

    put_json(
        &manifest_path,
        json!({
            "schema": "wed-unit/1",
            "id": "ext-redaction-repeated-scale",
            "kind": "benchmark",
            "extras_policy": "allow",
            "members": {
                "report.json": { "role": "report", "required": true, "digest": sha(member) }
            },
            "external_refs": [
                {
                    "id": "ext1",
                    "locator": "../ext/primary.bin",
                    "role": "dataset",
                    "required": true,
                    "hash_alg": "sha256",
                    "digest": sha(payload),
                    "logical_bytes": payload.len(),
                    "probe_receipt_sha256": pin
                }
            ]
        }),
    );

    let r_arg = receipt_arg("ext1", &receipt_path);
    for (label, args) in [
        (
            "scale-with-probe",
            vec![
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--probe-external",
                "--receipt",
                &r_arg,
                "--as-of",
                "2026-12-10T12:00:00Z",
            ],
        ),
        (
            "scale-receipt-only",
            vec![
                "unit-check",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--receipt",
                &r_arg,
                "--as-of",
                "2026-12-10T12:00:00Z",
            ],
        ),
    ] {
        let out = cli(&args, &[&src]);
        assert!(out.status.success(), "case={label}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains(scale_copy_sentinel),
            "stdout leaked {scale_copy_sentinel} ({label})"
        );
        assert!(
            !stderr.contains(scale_copy_sentinel),
            "stderr leaked {scale_copy_sentinel} ({label})"
        );
        let r: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_a09_report_invariants(&r);
        assert_eq!(r["preservation"]["status"], "UNPRESERVED", "case={label}");
        let er = ext_row(&r, "ext1");
        assert_eq!(er["assurance"], "CONTRADICTED", "case={label}");
        assert_eq!(er["copies_total"], 0, "case={label}");
        assert!(er["receipt_observed_at"].is_null(), "case={label}");
        let extras = r["unlisted_extras"].as_array().unwrap();
        assert_eq!(extras.len(), unrelated_count + 1, "case={label}");
        let redacted_count = extras.iter().filter(|e| e["path"] == "REDACTED").count();
        assert_eq!(redacted_count, 1, "case={label}");
        assert!(
            r["members"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["path"] == "report.json"),
            "unrelated report.json should stay unredacted ({label})"
        );
    }
}
