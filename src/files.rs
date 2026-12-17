use anyhow::{Context, Result, bail, ensure};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
};

/// General bound for JSON supplied by a peer, an operator or a response body
/// (dependency review, prior-hold receipts, regression receipt, provider
/// attempts).
pub const MAX_JSON: u64 = 8 * 1024 * 1024;
/// Bound for JSON this tool writes itself and re-reads (workspace config,
/// completion receipt, completion manifest). These artifacts grow with the
/// number of candidate records in a workspace, so they are bounded separately
/// from peer-supplied input.
pub const MAX_ARTIFACT_JSON: u64 = 128 * 1024 * 1024;
/// Maximum records in one workspace package, and the per-workspace cap on
/// `preserved` and `reviewed` policy entries. Bounded so a malformed or
/// hostile input cannot make memory unbounded, large enough for a whole
/// multi-thousand-file workspace to be retired in one exact package.
pub const MAX_RECORDS: usize = 65_536;

pub fn linked(m: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    m.file_type().is_symlink()
}

pub fn directory(path: &Path) -> Result<PathBuf> {
    let cwd = std::env::current_dir()?;
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        cwd.join(path)
    };
    ensure!(
        !absolute
            .components()
            .any(|p| matches!(p, Component::ParentDir)),
        "parent path components refused"
    );
    let root = absolute
        .canonicalize()
        .with_context(|| format!("directory unavailable: {}", path.display()))?;
    // Check the original spelling too: canonicalization alone hides junctions.
    for ancestor in absolute.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        let m = fs::symlink_metadata(ancestor)?;
        ensure!(
            m.is_dir() && !linked(&m),
            "not a plain directory: {}",
            ancestor.display()
        );
    }
    ensure!(root.to_str().is_some(), "directory path is not UTF-8");
    Ok(root)
}

pub fn same_or_inside(path: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut components = path.components();
        root.components().all(|r| {
            components.next().is_some_and(|c| {
                c.as_os_str().to_string_lossy().to_lowercase()
                    == r.as_os_str().to_string_lossy().to_lowercase()
            })
        })
    }
    #[cfg(not(windows))]
    path.starts_with(root)
}

pub fn safe_relative(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 512
        && !path.contains(['\\', ':', '\0'])
        && path
            .split('/')
            .all(|c| !matches!(c, "" | "." | "..") && !c.chars().any(char::is_control))
}

pub fn file(path: &Path) -> Result<File> {
    let before = fs::symlink_metadata(path)?;
    ensure!(before.is_file() && !linked(&before), "not a plain file");
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000).share_mode(1); // OPEN_REPARSE_POINT, FILE_SHARE_READ
    }
    let f = opts.open(path)?;
    let after = f.metadata()?;
    ensure!(
        after.is_file()
            && !linked(&after)
            && before.len() == after.len()
            && before.modified()? == after.modified()?,
        "file changed while opening"
    );
    Ok(f)
}

#[derive(Clone, Copy, Debug)]
pub struct Extent {
    pub allocated: u64,
    pub identity: (u64, u64),
}

#[cfg(windows)]
pub fn extent(f: &File) -> Result<Extent> {
    use std::os::windows::{fs::MetadataExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::*;
    let handle = f.as_raw_handle();
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let mut standard = FILE_STANDARD_INFO::default();
    // SAFETY: live owned file handle; correctly typed, sized output buffers.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0
        || unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileStandardInfo,
                (&mut standard as *mut FILE_STANDARD_INFO).cast(),
                size_of::<FILE_STANDARD_INFO>() as u32,
            )
        } == 0
    {
        return Err(io::Error::last_os_error().into());
    }
    let mut allocated = u64::try_from(standard.AllocationSize)?;
    if f.metadata()?.file_attributes() & (0x200 | 0x800) != 0 {
        // sparse or compressed
        let mut compression = FILE_COMPRESSION_INFO::default();
        // SAFETY: same handle/buffer contract, for FileCompressionInfo.
        if unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileCompressionInfo,
                (&mut compression as *mut FILE_COMPRESSION_INFO).cast(),
                size_of::<FILE_COMPRESSION_INFO>() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        allocated = u64::try_from(compression.CompressedFileSize)?;
    }
    Ok(Extent {
        allocated,
        identity: (
            info.dwVolumeSerialNumber.into(),
            ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
        ),
    })
}

#[cfg(unix)]
pub fn extent(f: &File) -> Result<Extent> {
    use std::os::unix::fs::MetadataExt;
    let m = f.metadata()?;
    Ok(Extent {
        allocated: m.blocks().checked_mul(512).context("allocation overflow")?,
        identity: (m.dev(), m.ino()),
    })
}

pub fn read_bounded(reader: impl Read, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "input byte limit exceeded");
    Ok(bytes)
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    read_json_bounded(path, MAX_JSON)
}

pub fn read_json_bounded<T: DeserializeOwned>(path: &Path, limit: u64) -> Result<T> {
    parse_json(&read_bounded(file(path)?, limit)?)
}

pub fn parse_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let value: crate::json::Unique = serde_json::from_slice(bytes)?;
    Ok(serde_json::from_value(value.0)?)
}

pub fn encoded<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn fingerprint(f: &mut File) -> Result<String> {
    let before = f.metadata()?;
    let mut digest = Sha256::new();
    let n = io::copy(
        &mut f.take(before.len().checked_add(1).context("file size overflow")?),
        &mut digest,
    )?;
    let after = f.metadata()?;
    ensure!(
        n == before.len()
            && before.len() == after.len()
            && after.modified()? == before.modified()?,
        "file changed during hash"
    );
    Ok(format!("{:x}", digest.finalize()))
}

pub fn is_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn missing(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e.into()),
    }
}

pub fn create(parent: &Path, name: &str, data: &[u8]) -> Result<Extent> {
    ensure!(
        safe_relative(name) && !name.contains('/'),
        "invalid output name"
    );
    let root = directory(parent)?;
    let path = root.join(name);
    let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    extent(&f)
}

pub fn ensure_dir(parent: &Path, name: &str) -> Result<PathBuf> {
    if !safe_relative(name) || name.contains('/') {
        bail!("invalid output directory name");
    }
    let path = directory(parent)?.join(name);
    match fs::create_dir(&path) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    directory(&path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_json_bound_is_separate_from_peer_input_bound() {
        let dir = std::env::temp_dir().join(format!(
            "evidence-distill-files-test-{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("large.json");
        let payload = "a".repeat(MAX_JSON as usize + 1024);
        fs::write(&path, format!("\"{payload}\"")).unwrap();
        assert!(
            read_json::<String>(&path).is_err(),
            "peer-supplied bound must still reject a document over MAX_JSON"
        );
        assert_eq!(
            read_json_bounded::<String>(&path, MAX_ARTIFACT_JSON).unwrap(),
            payload
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
