use anyhow::{Context, Result, bail, ensure};
use fs2::FileExt;
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

/// One writer per data directory. Nothing is uploaded or synchronized.
pub struct Storage {
    pub root: PathBuf,
    _lock: File,
}

pub const MAX_DOCUMENT_BYTES: u64 = 256 * 1024 * 1024;

impl Storage {
    pub fn open(root: PathBuf) -> Result<Self> {
        fs::create_dir_all(&root)
            .with_context(|| format!("Create data directory {}", root.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join(".iocdesk.lock"))?;
        lock.try_lock_exclusive().context("This data directory is already open in another IOC Desk process. Close it or choose --data-dir.")?;
        fs::create_dir_all(root.join("cases"))?;
        fs::create_dir_all(root.join("profiles"))?;
        Ok(Self { root, _lock: lock })
    }

    pub fn case_path(&self, id: &str) -> Result<PathBuf> {
        validate_id(id)?;
        Ok(self.root.join("cases").join(format!("{id}.json")))
    }
    pub fn profile_path(&self, id: &str) -> Result<PathBuf> {
        validate_id(id)?;
        Ok(self.root.join("profiles").join(format!("{id}.json")))
    }
    pub fn paths(&self, directory: &str) -> Result<Vec<PathBuf>> {
        ensure!(
            matches!(directory, "cases" | "profiles"),
            "Unknown data directory"
        );
        let mut paths = Vec::new();
        for entry in fs::read_dir(self.root.join(directory))? {
            let entry = entry?;
            if entry.file_type()?.is_file() && entry.path().extension().is_some_and(|v| v == "json")
            {
                paths.push(entry.path());
            }
        }
        paths.sort();
        Ok(paths)
    }
}

pub fn validate_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty()
            && id.len() <= 100
            && id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')),
        "Invalid document ID"
    );
    Ok(())
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let mut file = File::open(path).with_context(|| format!("Open {}", path.display()))?;
    ensure!(
        file.metadata()?.len() <= MAX_DOCUMENT_BYTES,
        "Document exceeds the 256 MiB safety limit"
    );
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(MAX_DOCUMENT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_DOCUMENT_BYTES,
        "Document exceeds the 256 MiB safety limit"
    );
    serde_json::from_slice(&bytes)
        .with_context(|| format!("Read valid IOC Desk JSON from {}", path.display()))
}

pub fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    ensure!(
        bytes.len() as u64 <= MAX_DOCUMENT_BYTES,
        "Document exceeds the 256 MiB safety limit; start a new case or reduce the input size. The previous file has not been changed."
    );
    atomic_write(path, &bytes)
}

/// Publish a new artifact without replacing an existing release file.
pub fn atomic_create(path: &Path, bytes: &[u8]) -> Result<()> {
    ensure!(
        !path.exists(),
        "A file already exists at {}. Choose a new filename to preserve previous publications.",
        path.display()
    );
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)
        .map_err(|e| e.error)
        .with_context(|| format!("Create new publication {}", path.display()))?;
    Ok(())
}

pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    if path.file_name().is_none() {
        bail!("Choose a file, not a directory");
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).with_context(|| format!("Create {}", parent.display()))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)
        .map_err(|e| e.error)
        .with_context(|| format!("Save {}", path.display()))?;
    Ok(())
}
