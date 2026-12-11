use super::*;
use serde_json::{Value, json};

fn put(root: &Path, rel: &str, data: &[u8]) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
}

fn kind(inv: &Value, path: &str) -> String {
    inv["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["path"] == path)
        .unwrap_or_else(|| panic!("missing inventory entry {path}"))["filter"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn universal_core_handles_five_ecosystems_and_profiles_are_opt_in() {
    let lab = Lab::new();

    let rust = lab.dir("rust-ws");
    put(&rust, "Cargo.toml", b"[package]\nname=\"x\"\n");
    put(&rust, "src/lib.rs", b"pub fn x() {}\n");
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
