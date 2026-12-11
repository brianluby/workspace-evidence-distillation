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

fn filter(path: &str, generated: &BTreeSet<String>, profiles: &[Ecosystem]) -> &'static str {
    let universal = generated.iter().any(|root| {
        path == root
            || path
                .strip_prefix(root)
                .is_some_and(|rest| rest.starts_with('/'))
    }) || path.split('/').any(|s| {
        [
            "target",
            "cargo-target",
            "node_modules",
            "__pycache__",
            ".git",
            ".venv",
        ]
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
        Ecosystem::Rust | Ecosystem::Go => false,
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
    let mut generated = BTreeSet::new();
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
        if dir != root {
            let rel_dir = relative(root, &dir)?;
            if children.iter().any(|p| {
                p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.eq_ignore_ascii_case("CACHEDIR.TAG")
                        || n.eq_ignore_ascii_case(".fingerprint")
                        || n.eq_ignore_ascii_case("fingerprint")
                })
            }) {
                generated.insert(rel_dir);
            }
        }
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
                };
                if let Ok(t) = git::tree(&p, "HEAD") {
                    row.state = "LOCAL_COMMIT_ONLY";
                    row.commit = Some(t.commit.clone());
                    if repo == "." || filter(&repo, &generated, profiles) == "candidate" {
                        trees.insert(repo, t);
                    }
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
            let kind = filter(&rel, &generated, profiles);
            let measured = open_source(root, &rel).and_then(|f| Ok((files::extent(&f)?, f)));
            let mut e = Entry {
                path: rel,
                logical_bytes: m.len(),
                allocated_bytes: None,
                filter: kind,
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
