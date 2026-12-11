//! Static local-path observations only; no process, shell or application discovery.
use crate::{config::ReferenceAuthorities, files, inventory::Inventory};
use anyhow::{Context, Result, ensure};
use regex::Regex;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Component, Path, PathBuf},
    sync::LazyLock,
};

const MAX_ENTRIES: usize = 128;
const MAX_FILE: u64 = 256 * 1024;
const MAX_TEXT: usize = 4 * 1024 * 1024;
const MAX_LITERALS: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    authority: PathBuf,
    target: PathBuf,
}

pub fn verify(
    policy: &ReferenceAuthorities,
    reported: &[Observation],
    source: &Path,
    out: &Path,
    inventory: &Inventory,
    allow_empty: bool,
) -> Result<usize> {
    let root = path_key(source)?;
    let mut relocations = BTreeMap::new();
    for (origin, pin) in &policy.relocations {
        let path = scoped_file(&pin.path)?;
        let persistent = plain_directory(&pin.persistent_root)?;
        ensure!(
            files::same_or_inside(&path, &persistent)
                && ![source, out]
                    .iter()
                    .any(|other| overlaps(&persistent, other)),
            "persistent relocation is not in a disjoint persistent root"
        );
        ensure!(
            relocations
                .insert(path_key(&path)?, (origin, pin, path))
                .is_none(),
            "duplicate persistent relocation target"
        );
    }

    let mut observed = BTreeSet::new();
    let mut text_bytes = 0;
    let mut literals = 0;
    let mut resolved = BTreeMap::new();
    let authorities = authority_files(policy, source, out)?;
    ensure!(
        allow_empty || !authorities.is_empty(),
        "REVIEW_REQUIRED: no reference authority files resolved; declare an authority containing files or set acknowledge_no_reference_authorities after manual review"
    );
    for (authority, path) in authorities {
        let limit = MAX_FILE.min((MAX_TEXT - text_bytes) as u64);
        let bytes = files::read_bounded(files::file(&path)?, limit)
            .context("could not read bounded static reference authority")?;
        text_bytes += bytes.len();
        let text = decode_text(&bytes)?;
        let mut inspect = |text: &str, json_string: bool| -> Result<()> {
            visit_literals(text, json_string, |literal| {
                literals += 1;
                ensure!(
                    literals <= MAX_LITERALS,
                    "static reference literal limit exceeded"
                );
                let native = normal_path(Path::new(literal))?;
                let lexical = path_key(&native)?;
                // Even a link to durable bytes fails if its *spelling* needs an entry in the retiring tree.
                let target = if under(&lexical, &root) {
                    &lexical
                } else {
                    match resolved.entry(lexical.clone()) {
                        std::collections::btree_map::Entry::Occupied(hit) => hit.into_mut(),
                        std::collections::btree_map::Entry::Vacant(slot) => {
                            slot.insert(resolve_existing_prefix(&native)?)
                        }
                    }
                };
                if under(target, &root) || relocations.contains_key(target) {
                    observed.insert((authority.clone(), target.to_owned()));
                }
                Ok(())
            })
        };
        if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            let doc: serde_json::Value = files::parse_json(text.as_bytes())
                .map_err(|_| anyhow::anyhow!("invalid JSON static reference authority"))?;
            visit_json_strings(&doc, &mut |s| inspect(s, true))?;
        } else {
            inspect(&text, false)?;
        }
    }

    let mut declared = BTreeSet::new();
    for item in reported {
        ensure!(
            declared.insert((path_key(&item.authority)?, path_key(&item.target)?)),
            "duplicate reported static reference"
        );
    }
    let active = observed.iter().any(|(_, target)| under(target, &root));
    ensure!(
        declared == observed,
        "REVIEW_REQUIRED: {}static reference observations disagree",
        if active {
            "ACTIVE_OPERATIONAL_REFERENCE: "
        } else {
            ""
        }
    );
    ensure!(
        !active,
        "REVIEW_REQUIRED: ACTIVE_OPERATIONAL_REFERENCE into the retiring workspace"
    );
    let referred: BTreeSet<_> = observed.iter().map(|(_, target)| target).collect();
    for (key, (origin, pin, path)) in relocations {
        ensure!(
            referred.contains(&key),
            "persistent relocation is not referenced by a declared authority"
        );
        let original = inventory
            .entries
            .binary_search_by(|entry| entry.path.as_str().cmp(origin))
            .ok()
            .map(|idx| &inventory.entries[idx])
            .context("relocation source not in inventory")?;
        ensure!(
            original.sha256.as_ref() == Some(&pin.sha256),
            "persistent relocation pin does not match source bytes"
        );
        let mut f = files::file(&path).context("persistent relocation unavailable")?;
        ensure!(
            f.metadata()?.len() == original.logical_bytes
                && files::fingerprint(&mut f)? == pin.sha256,
            "persistent relocation bytes mismatch"
        );
    }
    Ok(observed.len())
}

fn authority_files(
    policy: &ReferenceAuthorities,
    source: &Path,
    out: &Path,
) -> Result<BTreeMap<String, PathBuf>> {
    let mut paths = BTreeMap::new();
    let mut count = policy.files.len();
    let mut add = |path: PathBuf| -> Result<()> {
        ensure!(
            ![source, out]
                .iter()
                .any(|root| files::same_or_inside(&path, root)),
            "static reference authority overlaps source or output"
        );
        let prior = paths.insert(path_key(&path)?, path.clone());
        ensure!(
            prior.is_none_or(|prior| prior == path),
            "ambiguous static reference authority path"
        );
        Ok(())
    };
    for p in &policy.files {
        add(scoped_file(p)?)?;
    }
    for p in &policy.directories {
        let dir = plain_directory(p)?;
        ensure!(
            ![source, out].iter().any(|root| overlaps(&dir, root)),
            "static reference directory overlaps source or output"
        );
        for child in fs::read_dir(dir)? {
            count += 1;
            ensure!(
                count <= MAX_ENTRIES,
                "static reference directory entry limit exceeded"
            );
            let path = child?.path();
            let meta = fs::symlink_metadata(&path)?;
            ensure!(!files::linked(&meta), "linked static reference authority");
            if !meta.is_dir() {
                add(path)?;
            }
        }
    }
    Ok(paths)
}

fn overlaps(a: &Path, b: &Path) -> bool {
    files::same_or_inside(a, b) || files::same_or_inside(b, a)
}

fn plain_directory(path: &Path) -> Result<PathBuf> {
    normal_path(path)?;
    files::directory(path)
}

fn scoped_file(path: &Path) -> Result<PathBuf> {
    normal_path(path)?;
    let parent = plain_directory(
        path.parent()
            .context("missing static reference path parent")?,
    )?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| files::safe_relative(s))
        .context("invalid static reference filename")?;
    Ok(parent.join(name))
}

fn decode_text(bytes: &[u8]) -> Result<String> {
    let text = if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        let little_endian = bytes[0] == 0xff;
        ensure!(
            bytes.len().is_multiple_of(2),
            "malformed UTF-16 reference authority"
        );
        let words: Vec<_> = bytes[2..]
            .chunks_exact(2)
            .map(|p| {
                if little_endian {
                    u16::from_le_bytes([p[0], p[1]])
                } else {
                    u16::from_be_bytes([p[0], p[1]])
                }
            })
            .collect();
        String::from_utf16(&words).context("malformed UTF-16 reference authority")?
    } else {
        let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
        std::str::from_utf8(bytes)
            .context("reference authority is not supported text")?
            .to_owned()
    };
    ensure!(
        !text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')),
        "reference authority is not supported text"
    );
    Ok(text)
}

fn visit_json_strings(
    value: &serde_json::Value,
    visit: &mut impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    match value {
        serde_json::Value::String(s) => visit(s)?,
        serde_json::Value::Array(items) => {
            for v in items {
                visit_json_strings(v, visit)?;
            }
        }
        serde_json::Value::Object(fields) => {
            for (k, v) in fields {
                visit(k)?;
                visit_json_strings(v, visit)?;
            }
        }
        _ => (),
    }
    Ok(())
}

fn reject_unc_device_reference_forms(line: &str) -> Result<()> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] != b'\\' || bytes[i + 1] != b'\\' {
            i += 1;
            continue;
        }
        let rest = &bytes[i + 2..];
        let supported_extended_drive = rest.len() >= 4
            && rest[0] == b'?'
            && rest[1] == b'\\'
            && rest[2].is_ascii_alphabetic()
            && rest[3] == b':';
        ensure!(
            supported_extended_drive,
            "unsupported UNC/device static reference form"
        );
        i += 2;
    }
    Ok(())
}

fn visit_literals(
    text: &str,
    json_string: bool,
    mut visit: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    #[cfg(windows)]
    const PATTERN: &str = r"(?i)(?:\\\\\?\\)?[a-z]:[\\/]";
    #[cfg(not(windows))]
    const PATTERN: &str = r"/";
    static PREFIX: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(PATTERN).expect("valid path prefix"));
    for line in text.lines().map(str::trim) {
        reject_unc_device_reference_forms(line)?;
        let mut cursor = 0;
        while let Some(m) = PREFIX.find_at(line, cursor) {
            let before = line[..m.start()].chars().next_back();
            let quote = before.filter(|c| matches!(c, '"' | '\'' | '`'));
            if before.is_some_and(|c| !c.is_whitespace() && !"\"'`=:[(,;".contains(c)) {
                cursor = m.end();
                continue;
            }
            let tail = &line[m.end()..];
            let safe_end = if let Some(delimiter) = quote {
                tail.find(delimiter)
                    .context("unterminated quoted static reference")?
            } else if json_string && m.start() == 0 && !line.contains('"') {
                tail.len()
            } else {
                tail.find(|c: char| c.is_whitespace() || "\"'`;|&<>,)]}".contains(c))
                    .unwrap_or(tail.len())
            };
            cursor = m.end() + safe_end;
            visit(&line[m.start()..cursor])?;
        }
    }
    Ok(())
}

fn normal_path(path: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute() && path.as_os_str().len() <= 4096,
        "invalid absolute static reference path"
    );
    let mut parts = path.components();
    #[cfg(windows)]
    let mut normalized = {
        use std::path::Prefix;
        let drive = match parts.next() {
            Some(Component::Prefix(p)) => match p.kind() {
                Prefix::Disk(d) | Prefix::VerbatimDisk(d) => d,
                _ => anyhow::bail!("static reference path must use a local drive"),
            },
            _ => anyhow::bail!("static reference path must use a local drive"),
        };
        PathBuf::from(format!("{}:\\", char::from(drive)))
    };
    #[cfg(not(windows))]
    let mut normalized = PathBuf::from("/");
    for (i, part) in parts.enumerate() {
        ensure!(i < 64, "static reference path component limit exceeded");
        match part {
            Component::RootDir | Component::CurDir => (),
            Component::ParentDir => {
                ensure!(normalized.pop(), "static reference path escapes its drive");
            }
            Component::Normal(s) => {
                #[cfg(windows)]
                let s = s
                    .to_str()
                    .context("invalid static reference path encoding")?
                    .trim_end_matches(['.', ' ']);
                #[cfg(windows)]
                ensure!(
                    !s.is_empty() && !s.contains(':'),
                    "unsupported static reference path component"
                );
                normalized.push(s);
            }
            Component::Prefix(_) => unreachable!("only the first component can be a prefix"),
        }
    }
    Ok(normalized)
}

fn path_key(path: &Path) -> Result<String> {
    let normalized = normal_path(path)?;
    let text = normalized
        .to_str()
        .context("invalid static reference path encoding")?;
    #[cfg(windows)]
    let text = text.replace('\\', "/").to_lowercase();
    Ok(text.to_string())
}

fn under(path: &str, root: &str) -> bool {
    path.strip_prefix(root)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/') || root.ends_with('/'))
}

// Resolve native aliases (such as short names or directory links), including a
// missing final file. This probes named path metadata; it never walks a tree.
fn resolve_existing_prefix(path: &Path) -> Result<String> {
    let mut prefix = path;
    let mut tail = Vec::new();
    loop {
        match prefix.canonicalize() {
            Ok(mut actual) => {
                actual.extend(tail.into_iter().rev());
                return path_key(&actual);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                ensure!(
                    !fs::symlink_metadata(prefix).is_ok_and(|m| files::linked(&m)),
                    "unresolved linked static reference"
                );
                tail.push(
                    prefix
                        .file_name()
                        .context("could not resolve static reference")?,
                );
                prefix = prefix
                    .parent()
                    .context("could not resolve static reference")?;
            }
            Err(e) => return Err(e).context("could not resolve static reference"),
        }
    }
}
