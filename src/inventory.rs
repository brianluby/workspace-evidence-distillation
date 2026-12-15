use crate::{config::Ecosystem, files, git};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Seek, SeekFrom},
    path::{Path, PathBuf},
};

const MAX_ENTRIES: usize = 200_000;
const MAX_HASH_BYTES: u64 = 40 * 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;
pub const MAX_ARCHIVE: u64 = 20 * MIB;
const GIB: u64 = MIB * 1024;

#[derive(Default, Debug, Serialize, Deserialize)]
pub struct Totals {
    pub files: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub allocation_complete: bool,
    pub hashed_files: u64,
    pub duplicate_files: u64,
    pub filtered_files: u64,
    pub skipped_entries: u64,
}

#[derive(Debug, Serialize)]
pub struct Entry {
    pub path: String,
    pub logical_bytes: u64,
    pub allocated_bytes: Option<u64>,
    pub filter: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generated_by: Option<&'static str>,
    pub sha256: Option<String>,
    pub duplicate_of: Option<String>,
    pub git: Option<GitMatch>,
}

#[derive(Debug, Serialize)]
pub struct GitMatch {
    pub repo: String,
    pub commit: String,
    pub blob: String,
}

#[derive(Debug, Serialize)]
pub struct Inventory {
    pub id: String,
    pub snapshot: String,
    pub totals: Totals,
    pub entries: Vec<Entry>,
    pub repositories: Vec<git::Commit>,
    pub issues: BTreeMap<String, &'static str>,
}

pub fn root_id(root: &Path) -> String {
    let raw = root.to_string_lossy();
    #[cfg(windows)]
    let raw = raw.to_lowercase();
    files::hash(raw.as_bytes())
}

pub fn relative(root: &Path, p: &Path) -> Result<String> {
    let path = p
        .strip_prefix(root)?
        .iter()
        .map(|c| c.to_str().context("non-UTF8 path component"))
        .collect::<Result<Vec<_>>>()?
        .join("/");
    ensure!(files::safe_relative(&path), "unsafe relative path");
    Ok(path)
}

fn git_name(p: &Path) -> bool {
    p.file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case(".git"))
}

fn has_git_component(path: &str) -> bool {
    path.split('/').any(|s| s.eq_ignore_ascii_case(".git"))
}

#[derive(Debug)]
pub enum GitdirResolution {
    Inside {
        gitdir: PathBuf,
        commondir: Option<PathBuf>,
        is_pointer: bool,
    },
    External,
    Unverified,
}

enum DirInsideRoot {
    Inside(PathBuf),
    External,
    Unverified,
}

fn resolve_dir_inside_root(root: &Path, base: &Path, raw: &str) -> DirInsideRoot {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 || trimmed.chars().any(char::is_control) {
        return DirInsideRoot::Unverified;
    }
    let target = Path::new(trimmed);
    if target.is_absolute() {
        #[cfg(windows)]
        {
            use std::path::{Component, Prefix};
            let ok_prefix = matches!(
                target.components().next(),
                Some(Component::Prefix(p))
                    if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
            );
            if !ok_prefix {
                return DirInsideRoot::External;
            }
        }
        if target
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return DirInsideRoot::External;
        }
        let Ok(resolved) = files::directory(target) else {
            return DirInsideRoot::External;
        };
        if !files::same_or_inside(&resolved, root) {
            return DirInsideRoot::External;
        }
        return DirInsideRoot::Inside(resolved);
    }
    let mut cur = base.to_path_buf();
    for comp in target.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !cur.pop() || !files::same_or_inside(&cur, root) {
                    return DirInsideRoot::External;
                }
            }
            std::path::Component::Normal(seg) => {
                cur.push(seg);
                let Ok(meta) = fs::symlink_metadata(&cur) else {
                    return DirInsideRoot::Unverified;
                };
                if files::linked(&meta) {
                    return DirInsideRoot::External;
                }
                if !meta.is_dir() {
                    return DirInsideRoot::Unverified;
                }
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return DirInsideRoot::External;
            }
        }
    }
    let Ok(resolved) = files::directory(&cur) else {
        return DirInsideRoot::Unverified;
    };
    if !files::same_or_inside(&resolved, root) {
        return DirInsideRoot::External;
    }
    DirInsideRoot::Inside(resolved)
}

pub fn resolve_git_entry(root: &Path, dir: &Path, git_entry: &Path) -> GitdirResolution {
    let Ok(meta) = fs::symlink_metadata(git_entry) else {
        return GitdirResolution::Unverified;
    };
    if files::linked(&meta) {
        return GitdirResolution::External;
    }
    let (gitdir, is_pointer) = if meta.is_dir() {
        let Ok(d) = files::directory(git_entry) else {
            return GitdirResolution::Unverified;
        };
        if !files::same_or_inside(&d, root) {
            return GitdirResolution::External;
        }
        (d, false)
    } else if meta.is_file() {
        let Ok(file) = files::file(git_entry) else {
            return GitdirResolution::Unverified;
        };
        let Ok(raw) = files::read_bounded(file, 4096) else {
            return GitdirResolution::Unverified;
        };
        let Ok(text) = std::str::from_utf8(&raw) else {
            return GitdirResolution::Unverified;
        };
        let Some(rest) = text.trim().strip_prefix("gitdir:") else {
            return GitdirResolution::Unverified;
        };
        match resolve_dir_inside_root(root, dir, rest) {
            DirInsideRoot::Inside(d) => (d, true),
            DirInsideRoot::Unverified => return GitdirResolution::Unverified,
            DirInsideRoot::External => return GitdirResolution::External,
        }
    } else {
        return GitdirResolution::Unverified;
    };

    let commondir_path = gitdir.join("commondir");
    let commondir = match files::missing(&commondir_path) {
        Ok(true) => None,
        Ok(false) => {
            let Ok(file) = files::file(&commondir_path) else {
                return GitdirResolution::Unverified;
            };
            let Ok(raw) = files::read_bounded(file, 4096) else {
                return GitdirResolution::Unverified;
            };
            let Ok(text) = std::str::from_utf8(&raw) else {
                return GitdirResolution::Unverified;
            };
            match resolve_dir_inside_root(root, &gitdir, text) {
                DirInsideRoot::Inside(c) => Some(c),
                DirInsideRoot::Unverified => return GitdirResolution::Unverified,
                DirInsideRoot::External => return GitdirResolution::External,
            }
        }
        Err(_) => return GitdirResolution::Unverified,
    };

    GitdirResolution::Inside {
        gitdir,
        commondir,
        is_pointer,
    }
}

pub fn resolve_repo_gitdir(root: &Path, repo: &str) -> Result<GitdirResolution> {
    let dir = if repo == "." {
        root.to_path_buf()
    } else {
        ensure!(files::safe_relative(repo), "invalid repository path");
        files::directory(&root.join(repo))?
    };
    ensure!(files::same_or_inside(&dir, root), "repository escapes root");
    Ok(resolve_git_entry(root, &dir, &dir.join(".git")))
}

// A marker is evidence for specific outputs, not a blanket subtree exclusion.
// Use the already checked plain-file handle and restore it for candidate hashing.
fn marker_rule(name: &str, f: &mut fs::File, rust: bool) -> Result<Option<&'static str>> {
    const SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";
    let rule = match name {
        // The size cap is local policy; the standard prefix requires no newline.
        "CACHEDIR.TAG" => files::read_bounded(&mut *f, 4 * 1024)
            .is_ok_and(|bytes| bytes.starts_with(SIGNATURE))
            .then_some("cachedir_tag"),
        ".rustc_info.json" if rust => files::read_bounded(&mut *f, 64 * 1024)
            .and_then(|bytes| files::parse_json::<serde_json::Value>(&bytes))
            .is_ok_and(|info| {
                info["rustc_fingerprint"].is_u64()
                    && info["outputs"].is_object()
                    && info["successes"].is_object()
            })
            .then_some("rustc_info"),
        _ => return Ok(None),
    };
    f.rewind()?;
    Ok(rule)
}

// Match one target component, not an arbitrary intermediate directory. This is
// a conservative shape check, not a dependency on the host's installed rustc.
fn cargo_target(name: &str) -> bool {
    use std::sync::LazyLock;
    static TARGET: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(concat!(
            r"^(?:(?:x86_64h?|i[356]86|aarch64(?:_be|v8r)?|arm(?:64_32|64ec?|eb)?|",
            r"(?:arm|armeb|thumb)v[0-9][a-z0-9.]*|riscv(?:32|64)[a-z0-9]*|wasm(?:32|64)|",
            r"powerpc(?:64(?:le)?)?|s390x|loongarch(?:32|64)|mips(?:64)?(?:el)?|sparc(?:64|v9)?|",
            r"amdgcn|bpfel|bpfeb|csky|hexagon|m68k|mipsisa(?:32|64)r6(?:el)?|msp430|nvptx64|xtensa)",
            r"-(?:amd|apple|esp|esp32(?:s[23])?|fortanix|ibm|kmc|linux|lynx|mti|nintendo|none|",
            r"nuttx|nvidia|openwrt|pc|risc0|rtems|sony|sun|unikraft|unknown|uwp|vex|wali|win7|wrs)",
            r"(?:-[a-z0-9_]+){1,2}|wasm32-wasip[123]|wasm32v1-none|avr-none)$"
        ))
        .expect("valid target pattern")
    });
    TARGET.is_match(name)
}

fn cargo_unit(name: &str) -> bool {
    name.rsplit_once('-').is_some_and(|(prefix, hash)| {
        !prefix.is_empty() && hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

// No extension is not enough evidence: README and a Unix executable can sit
// side by side. Probe only at binary output depths, then rewind for hashing.
fn native_binary(f: &mut fs::File) -> Result<bool> {
    use std::io::Read;
    let mut magic = [0; 4];
    let matched = f.read_exact(&mut magic).is_ok()
        && matches!(
            u32::from_be_bytes(magic),
            0x7f454c46 | 0xfeedface | 0xcefaedfe | 0xfeedfacf | 0xcffaedfe // ELF or Mach-O
        );
    f.rewind()?;
    Ok(matched)
}

fn cargo_output_rule(
    path: &str,
    roots: &BTreeMap<String, &'static str>,
    f: &mut fs::File,
) -> Result<Option<&'static str>> {
    // Only the nearest validated root can supply provenance. Never restart
    // matching below an unrecognized component or scan unrelated roots.
    let Some((rule, output)) = path
        .match_indices('/')
        .rev()
        .find_map(|(i, _)| roots.get(&path[..i]).map(|&rule| (rule, &path[i + 1..])))
    else {
        return Ok(None);
    };
    let parts: Vec<_> = output.split('/').collect();
    let Some((&file, dirs)) = parts.split_last() else {
        return Ok(None);
    };
    let dirs = match dirs {
        [target, rest @ ..] if cargo_target(target) => rest,
        other => other,
    };
    let ext = file.rsplit_once('.').map_or("", |(_, ext)| ext);
    let compiled = [
        "rlib", "rmeta", "exe", "pdb", "dll", "dylib", "so", "d", "wasm", "o", "obj", "a", "lib",
        "exp",
    ]
    .contains(&ext);
    let generated = match dirs {
        ["doc", ..] => matches!(ext, "html" | "js" | "css" | "svg" | "woff2" | "png" | "ico"),
        ["package"] => ext == "crate",
        ["tmp", ..] => matches!(ext, "tmp" | "bin") || compiled,
        ["debug" | "release", sub @ ..] => match sub {
            [] | ["deps" | "examples"] => {
                let locks = [".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"];
                compiled
                    || (sub.is_empty() && locks.contains(&file))
                    || (!file.contains('.') && native_binary(f)?)
            }
            [".fingerprint", unit] if cargo_unit(unit) => {
                let kinds = [
                    "lib", "bin", "test", "bench", "example", "dep", "build", "run", "output",
                    "doc",
                ];
                let stem = file.strip_suffix(".json").unwrap_or(file);
                file == "invoked.timestamp"
                    || stem.split_once('-').is_some_and(|(kind, name)| {
                        kinds.contains(&kind) && !name.is_empty() && !name.contains('.')
                    })
            }
            ["build", unit] if cargo_unit(unit) => {
                compiled
                    || ["output", "root-output", "stderr", "invoked.timestamp"].contains(&file)
                    || (!file.contains('.') && native_binary(f)?)
            }
            ["build", unit, "out", ..] if cargo_unit(unit) => {
                compiled || matches!(ext, "rs" | "bin")
            }
            ["incremental", ..] => matches!(ext, "o" | "obj" | "bin" | "lock" | "bc"),
            _ => false,
        },
        _ => false,
    };
    Ok(generated.then_some(rule))
}

fn filter(path: &str, profiles: &[Ecosystem]) -> &'static str {
    if has_git_component(path) {
        return "vcs";
    }
    let universal = path.split('/').any(|s| {
        ["node_modules", "__pycache__", ".venv"]
            .iter()
            .any(|g| s.eq_ignore_ascii_case(g))
    });
    if universal || profile_generated(path, profiles) {
        "generated"
    } else if path.split('/').any(|s| {
        ["retained-fixtures", "fixture-repos"]
            .iter()
            .any(|g| s.eq_ignore_ascii_case(g))
    }) {
        "fixture"
    } else if path.rsplit('/').next().is_some_and(|f| {
        f.ends_with(".log") || f.ends_with("commands.jsonl") || f.ends_with(".log.git-trace.txt")
    }) {
        "log"
    } else {
        "candidate"
    }
}

/// Opt-in ecosystem profiles. Recognition only classifies an entry as
/// generated; it never authorizes retirement, which still requires the owner
/// filter acknowledgement and the normal evidence gate.
fn profile_generated(path: &str, profiles: &[Ecosystem]) -> bool {
    if profiles.is_empty() {
        return false;
    }
    let parts = path.split('/').collect::<Vec<_>>();
    let name = parts.last().copied().unwrap_or_default().to_ascii_lowercase();
    profiles.iter().any(|profile| match profile {
        Ecosystem::Rust => false, // Requires marker_rule; no path-only exclusions.
        Ecosystem::Go => false,   // No reliable workspace-local signature established.
        Ecosystem::C | Ecosystem::Cpp => {
            parts.iter().any(|s| {
                s.eq_ignore_ascii_case("CMakeFiles")
                    || s.to_ascii_lowercase().starts_with("cmake-build-")
            }) || [".o", ".obj", ".a", ".lib", ".pdb"]
                .iter()
                .any(|e| name.ends_with(e))
        }
        Ecosystem::Python => {
            parts.iter().any(|s| {
                let s = s.to_ascii_lowercase();
                [
                    ".pytest_cache",
                    ".mypy_cache",
                    ".ruff_cache",
                    ".tox",
                    ".nox",
                    ".hypothesis",
                ]
                .iter()
                .any(|g| s == *g) || s.ends_with(".egg-info")
            }) || name == ".coverage"
        }
        Ecosystem::Javascript | Ecosystem::Typescript => {
            parts.first().is_some_and(|s| s.eq_ignore_ascii_case("coverage"))
                || parts.iter().any(|s| {
                    [
                        ".next",
                        ".nuxt",
                        ".turbo",
                        ".parcel-cache",
                        ".svelte-kit",
                        ".vite",
                        ".nyc_output",
                    ]
                    .iter()
                    .any(|g| s.eq_ignore_ascii_case(g))
                })
        }
    })
}

fn sorted(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut entries = Vec::new();
    for e in fs::read_dir(dir)? {
        ensure!(
            entries.len() < MAX_ENTRIES,
            "inventory directory entry limit exceeded"
        );
        entries.push(e?.path());
    }
    entries.sort();
    Ok(entries)
}

pub fn open_source(root: &Path, relative: &str) -> Result<fs::File> {
    ensure!(files::safe_relative(relative), "invalid source path");
    let p = root.join(relative);
    let parent = files::directory(p.parent().context("missing source parent")?)?;
    ensure!(
        files::same_or_inside(&parent, root),
        "source parent escapes root"
    );
    files::file(&p)
}

pub fn inspect_with_policy(
    root: &Path,
    archive: &BTreeMap<String, crate::config::Archive>,
    profiles: &[Ecosystem],
) -> Result<Inventory> {
    let mut inventory = Inventory {
        id: root_id(root),
        snapshot: String::new(),
        totals: Totals {
            allocation_complete: true,
            ..Totals::default()
        },
        entries: vec![],
        repositories: vec![],
        issues: BTreeMap::new(),
    };
    let mut physical = BTreeSet::new();
    let mut seen = 0;
    let mut hashed_bytes = 0u64;
    let mut selected_log_bytes = 0u64;
    let mut dirs = vec![root.to_owned()];
    let mut trees = BTreeMap::new();
    // Every directory's files are processed before any of its subdirectories.
    // A marker therefore applies to outputs regardless of child listing order.
    let rust = profiles.contains(&Ecosystem::Rust);
    let mut cargo_roots = BTreeMap::new();
    while let Some(dir) = dirs.pop() {
        let children = match sorted(&dir) {
            Ok(list) => list,
            Err(err) => {
                if dir == root || err.downcast_ref::<std::io::Error>().is_none() {
                    return Err(err);
                }
                inventory
                    .issues
                    .insert(relative(root, &dir)?, "UNREADABLE_DIRECTORY");
                continue;
            }
        };
        for p in children {
            seen += 1;
            ensure!(seen <= MAX_ENTRIES, "inventory entry limit exceeded");
            let rel = relative(root, &p)?;
            let m = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => {
                    inventory.issues.insert(rel, "UNREADABLE_ENTRY");
                    continue;
                }
            };
            if files::linked(&m) {
                inventory.issues.insert(rel, "LINK_OR_REPARSE_SKIPPED");
                continue;
            }
            if git_name(&p) && !dir.ancestors().take_while(|a| *a != root).any(git_name) {
                let repo = if dir == root {
                    ".".into()
                } else {
                    relative(root, &dir)?
                };
                let mut row = git::Commit {
                    repo: repo.clone(),
                    commit: None,
                    state: "UNVERIFIED_LOCAL_GIT",
                    gitdir: None,
                };
                match resolve_git_entry(root, &dir, &p) {
                    GitdirResolution::Inside {
                        gitdir,
                        is_pointer,
                        ..
                    } => {
                        if is_pointer {
                            row.gitdir = relative(root, &gitdir).ok();
                        }
                        if let Ok(t) = git::tree(&gitdir, "HEAD") {
                            row.state = "LOCAL_COMMIT_ONLY";
                            row.commit = Some(t.commit.clone());
                            if repo == "." || filter(&repo, profiles) == "candidate" {
                                trees.insert(repo, t);
                            }
                        }
                    }
                    GitdirResolution::External => {
                        row.state = "EXTERNAL_GITDIR";
                    }
                    GitdirResolution::Unverified => {}
                }
                inventory.repositories.push(row);
            }
            if m.is_dir() {
                dirs.push(p);
                continue;
            }
            if !m.is_file() {
                inventory.issues.insert(rel, "NOT_A_REGULAR_FILE");
                continue;
            }
            let is_vcs = has_git_component(&rel);
            let mut generated_by = None;
            let measured = open_source(root, &rel).and_then(|mut f| {
                let allocation = files::extent(&f)?;
                if !is_vcs {
                    if let Some((parent, name)) = rel.rsplit_once('/')
                        && let Some(rule) = marker_rule(name, &mut f, rust)?
                    {
                        cargo_roots.insert(parent.to_owned(), rule);
                        generated_by = Some(rule);
                    } else {
                        generated_by = cargo_output_rule(&rel, &cargo_roots, &mut f)?;
                    }
                }
                Ok((allocation, f))
            });
            let kind = if is_vcs {
                "vcs"
            } else if generated_by.is_some() {
                "generated"
            } else {
                filter(&rel, profiles)
            };
            let mut e = Entry {
                path: rel,
                logical_bytes: m.len(),
                allocated_bytes: None,
                filter: kind,
                generated_by,
                sha256: None,
                duplicate_of: None,
                git: None,
            };
            let totals = &mut inventory.totals;
            totals.files += 1;
            totals.logical_bytes = totals
                .logical_bytes
                .checked_add(m.len())
                .context("logical size overflow")?;
            if kind != "candidate" {
                totals.filtered_files += 1;
            }
            if let Ok((allocation, mut f)) = measured {
                e.allocated_bytes = Some(allocation.allocated);
                if physical.insert(allocation.identity) {
                    totals.allocated_bytes = totals
                        .allocated_bytes
                        .checked_add(allocation.allocated)
                        .context("allocated size overflow")?;
                }
                // Explicit local-only evidence; inventory and share filters remain intact.
                let selected_log = kind == "log" && archive.contains_key(&e.path);
                if selected_log {
                    crate::privacy::check_path(&e.path)?;
                    let len = f.metadata()?.len();
                    ensure!(len == e.logical_bytes, "selected review log changed");
                    selected_log_bytes = selected_log_bytes
                        .checked_add(len)
                        .filter(|&total| total <= MAX_ARCHIVE)
                        .context("selected review logs exceed bounded archive policy")?;
                }
                if kind == "candidate" || selected_log {
                    hashed_bytes = hashed_bytes
                        .checked_add(e.logical_bytes)
                        .context("hash budget overflow")?;
                    ensure!(
                        hashed_bytes <= MAX_HASH_BYTES,
                        "inventory hash byte limit exceeded"
                    );
                    match files::fingerprint(&mut f) {
                        Ok(digest) => {
                            totals.hashed_files += 1;
                            e.sha256 = Some(digest);
                        }
                        Err(_) => {
                            inventory
                                .issues
                                .insert(e.path.clone(), "HASH_FAILED_OR_CHANGED");
                        }
                    }
                }
            } else {
                inventory
                    .issues
                    .insert(e.path.clone(), "ALLOCATION_OR_OPEN_FAILED");
            }
            inventory.entries.push(e);
        }
    }
    inventory.entries.sort_by(|a, b| a.path.cmp(&b.path));
    let mut hashes: BTreeMap<String, String> = BTreeMap::new();
    for e in &mut inventory.entries {
        let Some(digest) = &e.sha256 else { continue };
        match hashes.entry(digest.clone()) {
            std::collections::btree_map::Entry::Occupied(previous) => {
                e.duplicate_of = Some(previous.get().clone());
                inventory.totals.duplicate_files += 1;
            }
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(e.path.clone());
            }
        }
        let nested = e.path.match_indices('/').rev().find_map(|(i, _)| {
            trees
                .get_key_value(&e.path[..i])
                .map(|(name, t)| (name, t, &e.path[i + 1..]))
        });
        if let Some((name, t, rel)) = nested.or_else(|| {
            trees
                .get_key_value(".")
                .map(|(name, t)| (name, t, e.path.as_str()))
        }) && let Some(blob) = t.blobs.get(rel)
        {
            let matched = (|| -> Result<bool> {
                let mut f = open_source(root, &e.path)?;
                let result = git::matches_blob(&mut f, blob, e.logical_bytes)?;
                f.seek(SeekFrom::Start(0))?;
                Ok(result && files::fingerprint(&mut f)? == *digest)
            })()
            .unwrap_or(false);
            if matched {
                e.git = Some(GitMatch {
                    repo: name.clone(),
                    commit: t.commit.clone(),
                    blob: blob.clone(),
                });
            }
        }
    }
    inventory.totals.skipped_entries = inventory.issues.len() as u64;
    inventory.totals.allocation_complete = !inventory
        .issues
        .values()
        .any(|x| *x != "HASH_FAILED_OR_CHANGED");
    inventory.repositories.sort_by(|a, b| a.repo.cmp(&b.repo));
    inventory.snapshot = files::hash(&serde_json::to_vec(&inventory)?);
    Ok(inventory)
}

pub fn budget(allocated: u64, review: bool) -> u64 {
    if review || allocated < 200 * MIB {
        return 100 * 1024;
    }
    if allocated < GIB {
        return MIB;
    }
    if allocated < 3 * GIB {
        return 5 * MIB;
    }
    if allocated < 10 * GIB {
        return (allocated / 1024).clamp(3 * MIB, 10 * MIB);
    }
    (allocated / 1024).clamp(10 * MIB, 20 * MIB)
}
