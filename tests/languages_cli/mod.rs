use super::*;
use serde_json::{Value, json};

fn put(root: &Path, rel: &str, data: &[u8]) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
}

fn entry<'a>(inv: &'a Value, path: &str) -> &'a Value {
    inv["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["path"] == path)
        .unwrap_or_else(|| panic!("missing inventory entry {path}"))
}

fn kind<'a>(inv: &'a Value, path: &str) -> &'a str {
    entry(inv, path)["filter"].as_str().unwrap()
}

const CACHE_TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";
const RUSTC_INFO: &[u8] = br#"{"rustc_fingerprint":42,"outputs":{},"successes":{}}"#;

fn candidate(inv: &Value, path: &str) {
    let row = entry(inv, path);
    assert_eq!(row["filter"], "candidate", "{path}");
    assert!(row["sha256"].is_string(), "{path}");
    assert!(row.get("generated_by").is_none(), "{path}");
}

#[test]
fn inventory_ambiguous_names_and_invalid_markers_retain_candidates() {
    let lab = Lab::new();
    let src = lab.dir("source");
    for path in [
        "target/lib.rs",
        "docs/target",
        "nested/TARGET/readme",
        "cargo-target/debug/deps/libx.rlib",
        "research/fingerprint",
        "research/decisions.md",
        "other/fingerprint/results.txt",
        "other/notes.md",
        "build/.fingerprint/owner.rs",
        "build/debug/libx.rlib",
        "not-file/CACHEDIR.TAG/notes",
        "not-file/debug/libx.rlib",
    ] {
        put(&src, path, path.as_bytes());
    }
    for (dir, data) in [
        ("empty", &b""[..]),
        ("wrong", &b"signature: 8a477f597d28d172789f06886806bc55"[..]),
        ("short", &CACHE_TAG[..CACHE_TAG.len() - 1]),
        (
            "offset",
            &b" Signature: 8a477f597d28d172789f06886806bc55"[..],
        ),
    ] {
        put(&src, &format!("{dir}/CACHEDIR.TAG"), data);
        put(&src, &format!("{dir}/debug/libx.rlib"), b"unproven");
    }
    let inv = ok(cli(&["inventory"], &[&src]));
    assert_eq!(inv["totals"]["files"], 20);
    for row in inv["entries"].as_array().unwrap() {
        candidate(&inv, row["path"].as_str().unwrap());
    }
    assert_eq!(inv, ok(cli(&["inventory", "--profile", "rust"], &[&src])));
}

#[test]
fn inventory_rust_marker_requires_opt_in_and_bounded_valid_json_go_adds_nothing() {
    let lab = Lab::new();
    let src = lab.dir("source");
    let mut oversized = RUSTC_INFO.to_vec();
    oversized.resize(65537, b' ');
    for (dir, data) in [
        ("cargo-target", RUSTC_INFO),
        ("bad", &b"{}"[..]),
        ("oversized", oversized.as_slice()),
        (
            "duplicate",
            &br#"{"rustc_fingerprint":0,"rustc_fingerprint":1,"outputs":{},"successes":{}}"#[..],
        ),
    ] {
        put(&src, &format!("pkg/{dir}/.rustc_info.json"), data);
        put(&src, &format!("pkg/{dir}/release/deps/libx.rmeta"), b"obj");
    }
    put(&src, "pkg/cargo-target/release/deps/notes.md", b"keep");
    let inv = ok(cli(&["inventory"], &[&src]));
    assert_eq!(inv["totals"]["filtered_files"], 0);
    assert_eq!(inv, ok(cli(&["inventory", "--profile", "go"], &[&src])));
    let rust = ok(cli(&["inventory", "--profile", "rust"], &[&src]));
    for path in [
        "pkg/cargo-target/.rustc_info.json",
        "pkg/cargo-target/release/deps/libx.rmeta",
    ] {
        let row = entry(&rust, path);
        assert_eq!(row["filter"], "generated");
        assert_eq!(row["generated_by"], "rustc_info");
        assert!(row["sha256"].is_null());
    }
    assert_eq!(rust["totals"]["filtered_files"], 2);
    candidate(&rust, "pkg/cargo-target/release/deps/notes.md");
    for dir in ["bad", "oversized", "duplicate"] {
        candidate(&rust, &format!("pkg/{dir}/.rustc_info.json"));
        candidate(&rust, &format!("pkg/{dir}/release/deps/libx.rmeta"));
    }
}

#[test]
fn inventory_cargo_tag_size_boundary_controls_both_tag_and_outputs() {
    use sha2::{Digest, Sha256};
    let lab = Lab::new();
    let src = lab.dir("source");
    let mut tag = CACHE_TAG.to_vec();
    tag.resize(4096, b' ');
    put(&src, "ok/CACHEDIR.TAG", &tag);
    tag.push(b'x');
    put(&src, "large/CACHEDIR.TAG", &tag);
    for dir in ["ok", "large"] {
        put(&src, &format!("{dir}/debug/libx.rlib"), b"object");
    }
    let inv = ok(cli(&["inventory"], &[&src]));
    for path in ["ok/CACHEDIR.TAG", "ok/debug/libx.rlib"] {
        assert_eq!(entry(&inv, path)["generated_by"], "cachedir_tag");
    }
    candidate(&inv, "large/CACHEDIR.TAG");
    candidate(&inv, "large/debug/libx.rlib");
    assert_eq!(
        entry(&inv, "large/CACHEDIR.TAG")["sha256"],
        format!("{:x}", Sha256::digest(&tag))
    );
}

#[test]
fn inventory_cargo_marker_scope_is_case_and_depth_sensitive() {
    let lab = Lab::new();
    let src = lab.dir("source");
    put(&src, "CACHEDIR.TAG", CACHE_TAG);
    put(&src, ".rustc_info.json", RUSTC_INFO);
    put(&src, "case/cachedir.tag", CACHE_TAG);
    put(&src, "a/CACHEDIR.TAG", CACHE_TAG);
    put(&src, "a/release/x.rlib", b"compiled");
    let keep = [
        "debug/x.rlib",
        "case/debug/x.rlib",
        "case/debug/incremental/crate/session/cache.bin",
        "a/foo/x.rlib",
        "a/debug/sub/x.rlib",
        "a/debug/deps/sub/x.rlib",
        "a/b/debug/x.rlib",
        "a/not-a-triple/debug/x.rlib",
        "a/b/x86_64-unknown-linux-gnu/debug/x.rlib",
        "a/x86_64-unknown-linux-gnu/Debug/x.rlib",
        "a/release/y.RLIB",
        "a/release/README",
        "a/release/examples/notes.md",
        "a/doc/notes.md",
        "a/build/output",
        "a/release/build/notes.md",
        "a/release/build/not-a-unit/out/x.rs",
        "a/release/.fingerprint/notes.md",
        "a/release/.fingerprint/not-a-unit/lib-x.json",
        "a/release/incremental/notes.md",
        "a/package/notes.md",
        "a/tmp/notes.md",
    ];
    for path in keep {
        put(&src, path, path.as_bytes());
    }
    let inv = ok(cli(&["inventory", "--profile", "rust"], &[&src]));
    for path in ["CACHEDIR.TAG", ".rustc_info.json", "case/cachedir.tag"] {
        candidate(&inv, path);
    }
    for path in keep {
        candidate(&inv, path);
    }
    assert_eq!(
        entry(&inv, "a/release/x.rlib")["generated_by"],
        "cachedir_tag"
    );
}

#[test]
fn inventory_cargo_rust_marker_rejects_individually_invalid_fields() {
    let lab = Lab::new();
    let src = lab.dir("source");
    let cases = [
        json!({"rustc_fingerprint":"42","outputs":{},"successes":{}}),
        json!({"rustc_fingerprint":-1,"outputs":{},"successes":{}}),
        json!({"rustc_fingerprint":1.5,"outputs":{},"successes":{}}),
        json!({"rustc_fingerprint":42,"outputs":[],"successes":{}}),
        json!({"rustc_fingerprint":42,"outputs":{}}),
        json!({"rustc_fingerprint":42,"outputs":{},"successes":[]}),
    ];
    for (i, value) in cases.iter().enumerate() {
        let marker = format!("{i}/.rustc_info.json");
        put(&src, &marker, value.to_string().as_bytes());
        put(&src, &format!("{i}/debug/x.rlib"), b"object");
    }
    let inv = ok(cli(&["inventory", "--profile", "rust"], &[&src]));
    for i in 0..cases.len() {
        candidate(&inv, &format!("{i}/.rustc_info.json"));
        candidate(&inv, &format!("{i}/debug/x.rlib"));
    }
}

#[test]
fn inventory_cargo_realistic_tree_only_hashes_the_handwritten_note() {
    use sha2::{Digest, Sha256};
    let lab = Lab::new();
    let src = lab.dir("source");
    let target = src.join("target");
    let note = b"why we chose this toolchain";
    put(&target, "notes.md", note);
    put(&target, "CACHEDIR.TAG", CACHE_TAG);
    put(&target, ".rustc_info.json", RUSTC_INFO);
    let mut generated = 2;
    for path in [
        "debug/.cargo-lock",
        "debug/.cargo-build-lock",
        "release/.cargo-artifact-lock",
        "doc/demo/index.html",
        "doc/static.files/main-abc.js",
        "wasm32-unknown-unknown/doc/demo/index.html",
        "package/demo-1.0.0.crate",
        "tmp/test.tmp",
        "release/demo.d",
        "release/demo.exe",
        "wasm32-unknown-unknown/release/demo.wasm",
    ] {
        put(&target, path, path.as_bytes());
        generated += 1;
    }
    for profile in [
        "debug",
        "release",
        "x86_64-unknown-linux-gnu/debug",
        "aarch64-apple-darwin/release",
    ] {
        for path in ["demo", "examples/sample", "deps/demo-123456789abcdef0"] {
            let binary = format!("{profile}/{path}");
            put(&target, &binary, b"\x7fELF\x02\x01\x01");
            generated += 1;
        }
        for i in 0..16 {
            for file in [
                format!("deps/libdemo-{i:016x}.rlib"),
                format!("deps/demo-{i:016x}.d"),
                format!("examples/sample-{i:016x}.d"),
                format!(".fingerprint/demo-{i:016x}/lib-demo.json"),
                format!(".fingerprint/demo-{i:016x}/dep-lib-demo"),
                format!("build/demo-{i:016x}/output"),
                format!("build/demo-{i:016x}/out/generated.rs"),
                format!("incremental/demo-{i}/s-xyz/dep-graph.bin"),
                format!("incremental/demo-{i}/s-xyz/unit.o"),
            ] {
                let path = format!("{profile}/{file}");
                put(&target, &path, path.as_bytes());
                generated += 1;
            }
        }
    }
    let inv = ok(cli(&["inventory", "--profile", "rust"], &[&src]));
    candidate(&inv, "target/notes.md");
    assert_eq!(
        entry(&inv, "target/notes.md")["sha256"],
        format!("{:x}", Sha256::digest(note))
    );
    assert_eq!(inv["totals"]["files"], generated + 1);
    assert_eq!(inv["totals"]["hashed_files"], 1);
    assert_eq!(inv["totals"]["filtered_files"], generated);
    assert_eq!(inv["totals"]["skipped_entries"], 0);
    for row in inv["entries"].as_array().unwrap() {
        let path = row["path"].as_str().unwrap();
        if path != "target/notes.md" {
            let rule = if path == "target/.rustc_info.json" {
                "rustc_info"
            } else {
                "cachedir_tag"
            };
            assert_eq!(row["filter"], "generated", "{path}");
            assert_eq!(row["generated_by"], rule, "{path}");
            assert!(row["sha256"].is_null(), "{path}");
        }
    }
}

#[test]
fn inventory_mixed_cache_keeps_notes_in_batch_and_tag_drift_blocks_resume() {
    let lab = Lab::new();
    let src = lab.dir("source");
    let tag = "nested/target/CACHEDIR.TAG";
    let artifact = "nested/target/debug/deps/libx.rlib";
    let notes = [
        "target/decisions.md",
        "nested/target/debug/deps/notes.md",
        "nested/target/debug/src.rs",
        "nested/target/unknown",
    ];
    put(&src, tag, CACHE_TAG);
    put(&src, artifact, b"compiled");
    for path in notes {
        put(&src, path, path.as_bytes());
    }
    let inv = ok(cli(&["inventory"], &[&src]));
    for path in [tag, artifact] {
        assert_eq!(kind(&inv, path), "generated");
        assert_eq!(entry(&inv, path)["generated_by"], "cachedir_tag");
    }
    let id = inv["id"].as_str().unwrap();
    let cfg = lab.0.join("config.json");
    let out = lab.dir("out");
    for ack in [false, true] {
        let dest = out.join(ack.to_string());
        fs::create_dir(&dest).unwrap();
        put_json(
            &cfg,
            json!({"workspaces":{(id):{"acknowledge_filters":ack}}}),
        );
        let run = ok(cli(&["batch", "--offline"], &[&cfg, &dest, &src]));
        let row = &run["workspaces"][0];
        assert_eq!(row["recommendation"], "REVIEW_REQUIRED");
        assert_eq!(
            row["issues"]
                .to_string()
                .contains("filtered caches/logs/fixtures"),
            !ack
        );
        let manifest: Value =
            serde_json::from_slice(&fs::read(dest.join(id).join("MANIFEST.json")).unwrap())
                .unwrap();
        let records = manifest["records"].as_array().unwrap();
        assert_eq!(records.len(), notes.len());
        for path in notes {
            candidate(&inv, path);
            assert!(records.iter().any(|r| r["origins"][0]["path"] == path
                && r["decision"] == "UNKNOWN"
                && r["sha256"] == entry(&inv, path)["sha256"]));
        }
    }
    put(&src, tag, &[b'x'; CACHE_TAG.len()]);
    let changed = ok(cli(&["inventory"], &[&src]));
    candidate(&changed, artifact);
    assert_ne!(inv["snapshot"], changed["snapshot"]);
    denied(
        cli(&["batch", "--offline"], &[&cfg, &out.join("true"), &src]),
        "completed workspace snapshot changed",
    );
}

#[cfg(windows)]
#[test]
fn inventory_locked_marker_cannot_filter_artifacts() {
    use std::os::windows::fs::OpenOptionsExt;
    let lab = Lab::new();
    let src = lab.dir("source");
    let tag = "target/CACHEDIR.TAG";
    put(&src, tag, CACHE_TAG);
    put(&src, "target/debug/libx.rlib", b"unproven");
    let _lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(src.join(tag))
        .unwrap();
    let inv = ok(cli(&["inventory"], &[&src]));
    assert_eq!(inv["issues"][tag], "ALLOCATION_OR_OPEN_FAILED");
    candidate(&inv, "target/debug/libx.rlib");
}

#[cfg(unix)]
#[test]
fn inventory_linked_marker_cannot_filter_artifacts() {
    let lab = Lab::new();
    let src = lab.dir("source");
    put(&src, "target/debug/libx.rlib", b"unproven");
    let outside = lab.0.join("tag");
    fs::write(&outside, CACHE_TAG).unwrap();
    let tag = "target/CACHEDIR.TAG";
    std::os::unix::fs::symlink(outside, src.join(tag)).unwrap();
    let inv = ok(cli(&["inventory"], &[&src]));
    assert_eq!(inv["issues"][tag], "LINK_OR_REPARSE_SKIPPED");
    candidate(&inv, "target/debug/libx.rlib");
}

#[test]
fn universal_core_handles_five_ecosystems_and_profiles_are_opt_in() {
    let lab = Lab::new();

    let rust = lab.dir("rust-ws");
    put(&rust, "Cargo.toml", b"[package]\nname=\"x\"\n");
    put(&rust, "src/lib.rs", b"pub fn x() {}\n");
    put(&rust, "target/CACHEDIR.TAG", CACHE_TAG);
    put(&rust, "target/debug/libx.rlib", b"artifact\n");

    let c = lab.dir("c-ws");
    put(&c, "main.c", b"int main(void){return 0;}\n");
    put(&c, "Makefile", b"all:\n");
    put(&c, "CMakeFiles/x.dir/main.o", b"object\n");

    let python = lab.dir("python-ws");
    put(&python, "pyproject.toml", b"[project]\nname=\"x\"\n");
    put(&python, "app.py", b"print('x')\n");
    put(&python, "__pycache__/app.cpython-311.pyc", b"cache\n");
    put(&python, ".venv/lib/python3.11/site-packages/x.py", b"dep\n");
    put(&python, ".pytest_cache/v/cache/nodeids", b"[]\n");
    put(&python, "pkg.egg-info/PKG-INFO", b"metadata\n");

    let js = lab.dir("js-ws");
    put(&js, "package.json", b"{\"name\":\"x\"}\n");
    put(&js, "src/index.ts", b"export const x = 1;\n");
    put(&js, "node_modules/pkg/index.js", b"dep\n");
    put(&js, ".next/cache/blob", b"cache\n");
    put(&js, "coverage/lcov.info", b"coverage\n");
    put(&js, "docs/coverage/report.md", b"owner-authored documentation\n");

    let go = lab.dir("go-ws");
    put(&go, "go.mod", b"module example.com/x\n");
    put(&go, "main.go", b"package main\nfunc main(){}\n");
    put(&go, "vendor/dep/dep.go", b"package dep\n");

    let inv = ok(cli(&["inventory"], &[&rust]));
    assert_eq!(kind(&inv, "src/lib.rs"), "candidate");
    assert_eq!(kind(&inv, "target/debug/libx.rlib"), "generated");

    let inv = ok(cli(&["inventory"], &[&c]));
    assert_eq!(kind(&inv, "main.c"), "candidate");
    assert_eq!(kind(&inv, "CMakeFiles/x.dir/main.o"), "candidate");
    let inv = ok(cli(&["inventory", "--profile", "cpp"], &[&c]));
    assert_eq!(kind(&inv, "CMakeFiles/x.dir/main.o"), "generated");

    let inv = ok(cli(&["inventory"], &[&python]));
    assert_eq!(kind(&inv, "app.py"), "candidate");
    assert_eq!(kind(&inv, "__pycache__/app.cpython-311.pyc"), "generated");
    assert_eq!(
        kind(&inv, ".venv/lib/python3.11/site-packages/x.py"),
        "generated"
    );
    assert_eq!(kind(&inv, ".pytest_cache/v/cache/nodeids"), "candidate");
    let inv = ok(cli(&["inventory", "--profile", "python"], &[&python]));
    assert_eq!(kind(&inv, ".pytest_cache/v/cache/nodeids"), "generated");
    assert_eq!(kind(&inv, "pkg.egg-info/PKG-INFO"), "generated");

    let inv = ok(cli(&["inventory"], &[&js]));
    assert_eq!(kind(&inv, "src/index.ts"), "candidate");
    assert_eq!(kind(&inv, "node_modules/pkg/index.js"), "generated");
    assert_eq!(kind(&inv, ".next/cache/blob"), "candidate");
    let inv = ok(cli(&["inventory", "--profile", "typescript"], &[&js]));
    assert_eq!(kind(&inv, ".next/cache/blob"), "generated");
    assert_eq!(kind(&inv, "coverage/lcov.info"), "generated");
    assert_eq!(kind(&inv, "docs/coverage/report.md"), "candidate");

    let inv = ok(cli(&["inventory"], &[&go]));
    assert_eq!(kind(&inv, "main.go"), "candidate");
    assert_eq!(kind(&inv, "vendor/dep/dep.go"), "candidate");
    let inv = ok(cli(&["inventory", "--profile", "go", "--profile", "rust"], &[&go]));
    assert_eq!(kind(&inv, "main.go"), "candidate");

    // A profile only classifies artifacts. Retirement still needs the owner
    // acknowledgement and never deletes anything from the source.
    let id = ok(cli(&["identity"], &[&python]))["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let cfg = lab.0.join("policy.json");
    let out = lab.dir("out");
    put_json(
        &cfg,
        json!({"workspaces":{(id.clone()):{"profiles":["python"],"acknowledge_filters":true}}}),
    );
    let run = ok(cli(&["batch", "--offline"], &[&cfg, &out, &python]));
    assert_eq!(run["workspaces"][0]["id"], id);
    assert!(
        !run["workspaces"][0]["issues"]
            .to_string()
            .contains("filtered caches/logs/fixtures")
    );
    assert!(python.join(".pytest_cache/v/cache/nodeids").exists());

    // A profile is recognition only: without the owner acknowledgement the
    // filtered-artifact issue still blocks the receipt.
    let no_ack = lab.0.join("policy-no-ack.json");
    let no_ack_out = lab.dir("out-no-ack");
    put_json(
        &no_ack,
        json!({"workspaces":{(id):{"profiles":["python"]}}}),
    );
    let run = ok(cli(&["batch", "--offline"], &[&no_ack, &no_ack_out, &python]));
    assert!(
        run["workspaces"][0]["issues"]
            .to_string()
            .contains("filtered caches/logs/fixtures")
    );
    assert_eq!(
        run["workspaces"][0]["recommendation"],
        "REVIEW_REQUIRED"
    );
}
