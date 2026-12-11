//! Object reads only. A source-local commit alone is not independent recovery.
use crate::files;
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    path::Path,
    process::{Command, Stdio},
};

#[derive(Debug, Serialize)]
pub struct Commit {
    pub repo: String,
    pub commit: Option<String>,
    pub state: &'static str,
}

pub struct Tree {
    pub commit: String,
    pub blobs: BTreeMap<String, String>,
}

pub fn oid(s: &str) -> bool {
    matches!(s.len(), 40 | 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// Git for Windows rejects Rust's canonical verbatim spelling as --git-dir.
// Pass only a drive-absolute spelling proven to resolve to the same directory.
#[cfg(windows)]
fn git_directory_argument(directory: &Path) -> Result<&Path> {
    use std::path::{Component, Prefix};
    let Some(Component::Prefix(prefix)) = directory.components().next() else {
        anyhow::bail!("Git directory has no drive prefix");
    };
    ensure!(
        matches!(prefix.kind(), Prefix::VerbatimDisk(_)),
        "Git queries require a canonical local drive path"
    );
    let raw = directory
        .to_str()
        .and_then(|p| p.strip_prefix(r"\\?\"))
        .context("unsupported Git directory spelling")?;
    let normal = Path::new(raw);
    ensure!(
        files::directory(normal)? == directory,
        "Git directory spelling changed resolution"
    );
    Ok(normal)
}

#[cfg(not(windows))]
fn git_directory_argument(directory: &Path) -> Result<&Path> {
    Ok(directory)
}

fn capture<T>(
    directory: &Path,
    args: &[&str],
    read: impl FnOnce(&mut dyn Read) -> Result<T>,
) -> Result<T> {
    let mut cmd = Command::new("git");
    for (name, _) in std::env::vars_os() {
        if name
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
        {
            cmd.env_remove(name);
        }
    }
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut child = cmd
        .env("GIT_CONFIG_GLOBAL", null)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["--no-optional-locks", "--no-replace-objects", "--git-dir"])
        .arg(git_directory_argument(directory)?)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .context("local Git unavailable")?;
    let result = read(&mut child.stdout.take().context("Git stdout unavailable")?);
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let value = result?;
    ensure!(status.success(), "local Git object query failed");
    Ok(value)
}

pub fn tree(directory: &Path, rev: &str) -> Result<Tree> {
    let directory = files::directory(directory)?;
    let m = fs::symlink_metadata(directory.join("HEAD"))?;
    ensure!(m.is_file() && !files::linked(&m), "Git HEAD unavailable");
    ensure!(rev == "HEAD" || oid(rev), "commit must be a full object id");
    let target = format!("{rev}^{{commit}}");
    let raw = capture(&directory, &["rev-parse", "--verify", &target], |r| {
        files::read_bounded(r, 256)
    })?;
    let commit = std::str::from_utf8(&raw)?.trim().to_owned();
    ensure!(
        oid(&commit) && (rev == "HEAD" || rev == commit),
        "Git commit did not bind"
    );
    let raw = capture(
        &directory,
        &["ls-tree", "-r", "-z", "--full-tree", &commit],
        |r| files::read_bounded(r, 16 * 1024 * 1024),
    )?;
    let mut blobs = BTreeMap::new();
    for record in raw.split(|&b| b == 0).filter(|r| !r.is_empty()) {
        let tab = record
            .iter()
            .position(|&b| b == b'\t')
            .context("invalid Git tree record")?;
        let mut head = std::str::from_utf8(&record[..tab])?.split(' ');
        let (Some(mode), Some("blob"), Some(object)) = (head.next(), head.next(), head.next())
        else {
            continue;
        };
        if !matches!(mode, "100644" | "100755") || !oid(object) || object.len() != commit.len() {
            continue;
        }
        let Ok(path) = std::str::from_utf8(&record[tab + 1..]) else {
            continue;
        };
        if files::safe_relative(path) {
            blobs.insert(path.to_owned(), object.to_owned());
        }
    }
    Ok(Tree { commit, blobs })
}

pub fn matches_blob(f: &mut fs::File, expected: &str, len: u64) -> Result<bool> {
    let header = format!("blob {len}\0");
    let mut input = f.take(len + 1);
    let (n, hash) = if expected.len() == 40 {
        let mut h = Sha1::new();
        h.update(&header);
        (io::copy(&mut input, &mut h)?, format!("{:x}", h.finalize()))
    } else {
        let mut h = Sha256::new();
        h.update(&header);
        (io::copy(&mut input, &mut h)?, format!("{:x}", h.finalize()))
    };
    Ok(n == len && hash == expected)
}

pub fn standalone(directory: &Path) -> Result<()> {
    ensure!(
        files::missing(&directory.join("commondir"))?,
        "Git mirror depends on a common directory"
    );
    let mut pending = vec![files::directory(&directory.join("objects"))?];
    let mut count = 0;
    while let Some(dir) = pending.pop() {
        for e in fs::read_dir(dir)? {
            let e = e?;
            count += 1;
            ensure!(
                count <= 100_000,
                "Git mirror object inventory limit exceeded"
            );
            let meta = fs::symlink_metadata(e.path())?;
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            ensure!(
                !files::linked(&meta)
                    && !matches!(name.as_str(), "alternates" | "http-alternates")
                    && !name.ends_with(".promisor"),
                "Git mirror references external objects"
            );
            if meta.is_dir() {
                pending.push(e.path());
            } else {
                ensure!(meta.is_file(), "Git mirror object is not a plain file");
            }
        }
    }
    Ok(())
}

pub fn verify_blob(directory: &Path, blob: &str, len: u64, digest: &str) -> Result<()> {
    copy_verified_blob(directory, blob, len, digest, &mut io::sink())
}

pub fn copy_verified_blob(
    directory: &Path,
    blob: &str,
    len: u64,
    digest: &str,
    to: &mut dyn Write,
) -> Result<()> {
    ensure!(oid(blob), "invalid Git blob id");
    capture(directory, &["cat-file", "blob", blob], |r| {
        let mut h = Sha256::new();
        let mut input = r.take(len.checked_add(1).context("Git blob length overflow")?);
        let mut buf = [0; 64 * 1024];
        let mut n = 0;
        loop {
            let read = input.read(&mut buf)?;
            if read == 0 {
                break;
            }
            n += read as u64;
            h.update(&buf[..read]);
            to.write_all(&buf[..read])?;
        }
        ensure!(
            n == len && format!("{:x}", h.finalize()) == digest,
            "independent Git content mismatch"
        );
        Ok(())
    })
}
