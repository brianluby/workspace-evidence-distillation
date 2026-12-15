mod batch;
#[allow(dead_code)] // Pure analysis core; wiring lands with the XL config role.
mod analysis;
mod config;
mod files;
mod git;
mod inventory;
mod json;
mod privacy;
mod provider;
mod references;
mod regression;
mod unit;

use anyhow::{Context, Result, bail};
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

fn print_json(value: &impl serde::Serialize) -> Result<()> {
    io::stdout().lock().write_all(&files::encoded(value)?)?;
    Ok(())
}

fn run(args: &[String]) -> Result<u8> {
    match args {
        [cmd, rest @ ..] if cmd == "inventory" && !rest.is_empty() => {
            let mut root = None;
            let mut profiles = Vec::new();
            let mut args = rest.iter();
            while let Some(arg) = args.next() {
                if arg == "--profile" {
                    let name = args.next().context("missing ecosystem profile name")?;
                    profiles.push(
                        config::Ecosystem::parse(name).context("unknown ecosystem profile")?,
                    );
                } else if root.replace(arg).is_some() {
                    bail!("{USAGE}");
                }
            }
            let root = files::directory(Path::new(root.context("missing workspace")?))?;
            print_json(&inventory::inspect_with_policy(
                &root,
                &std::collections::BTreeMap::new(),
                &profiles,
            )?)?;
            Ok(0)
        }
        [cmd, root] if cmd == "identity" => {
            let root = files::directory(Path::new(root))?;
            print_json(&serde_json::json!({"id":inventory::root_id(&root)}))?;
            Ok(0)
        }
        [cmd, mode, config_file, output, roots @ ..]
            if cmd == "batch" && matches!(mode.as_str(), "--offline" | "--live") =>
        {
            let c = config::Config::load(Path::new(config_file))?;
            print_json(&batch::run(
                &c,
                Path::new(output),
                roots,
                mode == "--offline",
            )?)?;
            Ok(0)
        }
        [
            cmd,
            config_file,
            output,
            workspace,
            pin,
            dependency_review,
            dependency_pin,
        ] if cmd == "retirement-check" => {
            let c = config::Config::load(Path::new(config_file))?;
            print_json(&batch::retirement_check(
                &c,
                Path::new(output),
                Path::new(workspace),
                pin,
                Path::new(dependency_review),
                dependency_pin,
            )?)?;
            Ok(0)
        }
        [cmd, _, _, _, _, rest @ ..] if cmd == "retirement-check" && rest.len() < 2 => {
            bail!("REVIEW_REQUIRED: dependency review evidence is required (file and SHA-256)")
        }
        [cmd, mode, manifest, manifest_pin, rest @ ..]
            if cmd == "recover"
                && matches!(
                    mode.as_str(),
                    "manifest-list" | "manifest-verify" | "manifest-restore"
                ) =>
        {
            print_json(&batch::recover_from_manifest(
                Path::new(manifest),
                manifest_pin,
                mode,
                rest,
            )?)?;
            Ok(0)
        }
        [cmd, mode, output, id, pin, rest @ ..] if cmd == "recover" => {
            print_json(&batch::recover(Path::new(output), id, pin, mode, rest)?)?;
            Ok(0)
        }
        [cmd, mode] if cmd == "regression" && mode == "--offline" => {
            let (result, code) = regression::offline()?;
            print_json(&result)?;
            Ok(code)
        }
        [cmd, mode, dir] if cmd == "regression" && mode == "--corpus" => {
            let (result, code) = regression::corpus(Path::new(dir))?;
            print_json(&result)?;
            Ok(code)
        }
        [cmd, mode, input] if cmd == "regression" && mode == "--predictions" => {
            let (result, code) = regression::predictions(Path::new(input))?;
            print_json(&result)?;
            Ok(code)
        }
        [cmd, mode, config_file, output] if cmd == "regression" && mode == "--live" => {
            let c = config::Config::load(Path::new(config_file))?;
            let (result, code) = regression::live(&c, Path::new(output))?;
            print_json(&result)?;
            Ok(code)
        }
        [cmd, rest @ ..] if cmd == "unit-check" && !rest.is_empty() => {
            let mut manifest = None;
            let mut workspace = None;
            let mut options = unit::CheckOptions::default();
            let mut iter = rest.iter();
            while let Some(arg) = iter.next() {
                if arg == "--manifest" {
                    let path = iter
                        .next()
                        .context("missing manifest path after --manifest")?;
                    if manifest.replace(Path::new(path)).is_some() {
                        bail!("duplicate --manifest argument");
                    }
                } else if arg == "--probe-external" {
                    options.probe_external = true;
                } else if arg == "--receipt" {
                    let spec = iter
                        .next()
                        .context("INVALID_RECEIPT_ARG: missing REF_ID=FILE after --receipt")?;
                    let Some((ref_id, file_path)) = spec.split_once('=') else {
                        bail!("INVALID_RECEIPT_ARG: expected --receipt REF_ID=FILE");
                    };
                    if ref_id.is_empty() || file_path.is_empty() {
                        bail!("INVALID_RECEIPT_ARG: expected --receipt REF_ID=FILE");
                    }
                    if !unit::is_valid_slug(ref_id) {
                        bail!("INVALID_RECEIPT_REF: invalid external ref id slug");
                    }
                    if options
                        .receipts
                        .insert(ref_id.to_owned(), PathBuf::from(file_path))
                        .is_some()
                    {
                        bail!("DUPLICATE_RECEIPT_REF: duplicate --receipt ref id");
                    }
                } else if arg == "--as-of" {
                    let ts = iter
                        .next()
                        .context("INVALID_AS_OF: missing timestamp after --as-of")?;
                    if unit::parse_rfc3339_utc(ts).is_none() {
                        bail!("INVALID_AS_OF: expected RFC3339Z timestamp YYYY-MM-DDTHH:MM:SSZ");
                    }
                    if options.as_of.replace(ts.to_owned()).is_some() {
                        bail!("duplicate --as-of argument");
                    }
                } else if arg.starts_with("--receipt=") {
                    bail!("INVALID_RECEIPT_ARG: expected --receipt REF_ID=FILE");
                } else if arg.starts_with("--as-of=") {
                    bail!("INVALID_AS_OF: expected --as-of YYYY-MM-DDTHH:MM:SSZ");
                } else if arg == "--profile" || arg.starts_with("--profile=") {
                    bail!("--profile is unsupported in this increment (deferred)");
                } else if arg.starts_with('-') {
                    bail!("UNKNOWN_OPTION: unknown unit-check option");
                } else if workspace.replace(Path::new(arg)).is_some() {
                    bail!("{USAGE}");
                }
            }
            if options.as_of.is_some() && options.receipts.is_empty() {
                bail!("AS_OF_REQUIRES_RECEIPT: --as-of requires at least one --receipt");
            }
            let workspace = workspace.context("missing workspace path")?;
            print_json(&unit::check(workspace, manifest, &options)?)?;
            Ok(0)
        }
        [cmd, rest @ ..] if cmd == "unit-manifest" && !rest.is_empty() => {
            let mut spec = None;
            let mut bind_root = false;
            let mut workspace = None;
            let mut iter = rest.iter();
            while let Some(arg) = iter.next() {
                if arg == "--spec" {
                    let path = iter.next().context("missing spec path after --spec")?;
                    if spec.replace(Path::new(path)).is_some() {
                        bail!("duplicate --spec argument");
                    }
                } else if arg == "--bind-root" {
                    bind_root = true;
                } else if arg.starts_with('-') {
                    bail!("unknown unit-manifest option: {arg}");
                } else if workspace.replace(Path::new(arg)).is_some() {
                    bail!("{USAGE}");
                }
            }
            let spec = spec.context("missing required --spec SPEC.json")?;
            let workspace = workspace.context("missing workspace path")?;
            print_json(&unit::generate_manifest(spec, workspace, bind_root)?)?;
            Ok(0)
        }
        [arg] if arg == "--help" || arg == "-h" => {
            println!("{USAGE}");
            Ok(0)
        }
        [arg] if arg == "--version" => {
            println!("evidence-distill {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        _ => bail!("{USAGE}"),
    }
}

const USAGE: &str = "usage: evidence-distill (identity|inventory) WORKSPACE\n       evidence-distill inventory [--profile ECOSYSTEM]... WORKSPACE\n       evidence-distill batch (--offline|--live) CONFIG OUTPUT WORKSPACE...\n       evidence-distill retirement-check CONFIG OUTPUT WORKSPACE RECEIPT_SHA256 DEPENDENCY_REVIEW.json DEPENDENCY_REVIEW_SHA256\n       evidence-distill recover list OUTPUT WORKSPACE_ID RECEIPT_SHA256\n       evidence-distill recover verify OUTPUT WORKSPACE_ID RECEIPT_SHA256 SHA256\n       evidence-distill recover restore OUTPUT WORKSPACE_ID RECEIPT_SHA256 SHA256 DESTINATION_FILE\n       evidence-distill recover manifest-list MANIFEST.json MANIFEST_SHA256\n       evidence-distill recover manifest-verify MANIFEST.json MANIFEST_SHA256 SHA256\n       evidence-distill recover manifest-restore MANIFEST.json MANIFEST_SHA256 SHA256 DESTINATION_FILE\n       evidence-distill regression --offline\n       evidence-distill regression --corpus DIR\n       evidence-distill regression --predictions PREDICTIONS.json\n       evidence-distill regression --live CONFIG OUTPUT\n       evidence-distill unit-check [--manifest FILE] [--probe-external] [--receipt REF_ID=FILE]... [--as-of RFC3339Z] WORKSPACE   (--profile ECOSYSTEM deferred; unsupported in this increment)\n       evidence-distill unit-manifest --spec SPEC.json [--bind-root] WORKSPACE";

fn main() -> ExitCode {
    match run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("evidence-distill: {e:#}");
            ExitCode::from(2)
        }
    }
}
