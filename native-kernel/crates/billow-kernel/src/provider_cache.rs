use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde_yaml::Value;
use sha2::{Digest, Sha256};

pub(crate) fn header_pairs(value: Option<&Value>) -> Result<Vec<(&str, &str)>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let mapping = value.as_mapping().ok_or("header must be a mapping")?;
    let mut headers = Vec::new();
    for (name, value) in mapping {
        let name = name.as_str().ok_or("header names must be strings")?;
        match value {
            Value::String(value) => headers.push((name, value.as_str())),
            Value::Sequence(items) => {
                for item in items {
                    let value = item.as_str().ok_or_else(|| {
                        format!("header '{name}' values must be strings")
                    })?;
                    headers.push((name, value));
                }
            }
            _ => return Err(format!("header '{name}' must be a string or a list of strings")),
        }
    }
    Ok(headers)
}

pub(crate) fn default_http_cache<'a>(
    base_dir: &Path,
    url: &str,
    headers: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> PathBuf {
    let mut hash = Sha256::new();
    hash.update(url.as_bytes());
    for (key, value) in headers {
        hash.update((key.len() as u64).to_le_bytes());
        hash.update(key.as_bytes());
        hash.update((value.len() as u64).to_le_bytes());
        hash.update(value.as_bytes());
    }
    base_dir.join(".billow-provider-cache").join(format!("{:x}", hash.finalize()))
}

#[derive(Debug)]
struct TemporaryCache(PathBuf);

impl TemporaryCache {
    fn beside(path: &Path) -> Self {
        Self(path.with_extension(uuid::Uuid::new_v4().to_string()))
    }

    fn write(path: &Path, bytes: &[u8]) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let temporary = Self::beside(path);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = match options.open(&temporary.0) {
            Ok(file) => file,
            Err(error) => {
                // No file was created by us.
                temporary.keep();
                return Err(error);
            }
        };
        file.write_all(bytes)?;
        Ok(temporary)
    }

    fn backup(path: &Path) -> io::Result<Option<Self>> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let backup = Self::beside(path);
        let kind = metadata.file_type();
        if kind.is_symlink() {
            let link = fs::read_link(path)?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(link, &backup.0)?;
            #[cfg(windows)]
            {
                use std::os::windows::fs::FileTypeExt;
                if kind.is_symlink_dir() {
                    std::os::windows::fs::symlink_dir(link, &backup.0)?;
                } else {
                    std::os::windows::fs::symlink_file(link, &backup.0)?;
                }
            }
            #[cfg(not(any(unix, windows)))]
            {
                let _ = link;
                return Err(io::Error::other("cannot back up a symbolic link on this platform"));
            }
        } else if !kind.is_file() {
            return Err(io::Error::other("cache destination is not a regular file"));
        } else if fs::hard_link(path, &backup.0).is_err() {
            fs::copy(path, &backup.0)?;
        }
        Ok(Some(backup))
    }

    fn keep(mut self) {
        self.0.clear();
    }
}

impl Drop for TemporaryCache {
    fn drop(&mut self) {
        if self.0.as_os_str().is_empty() || fs::remove_file(&self.0).is_ok() {
            return;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileTypeExt;
            if fs::symlink_metadata(&self.0)
                .is_ok_and(|metadata| metadata.file_type().is_symlink_dir())
            {
                let _ = fs::remove_dir(&self.0);
            }
        }
    }
}

pub(crate) fn write_http_cache(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = TemporaryCache::write(path, bytes)?;
    fs::rename(&temporary.0, path)
}

/// Downloaded bytes staged beside their destination. Rejected candidates can
/// discard these files without changing any cache that a restart might read.
#[derive(Debug)]
pub(crate) struct StagedCache {
    path: PathBuf,
    replacement: Option<io::Result<TemporaryCache>>,
    digest: [u8; 32],
    required: bool,
}

impl StagedCache {
    pub(crate) fn new(path: PathBuf, bytes: &[u8], required: bool) -> io::Result<Self> {
        let replacement = match TemporaryCache::write(&path, bytes) {
            Err(error) if required => return Err(error),
            result => result,
        };
        Ok(Self {
            path,
            replacement: Some(replacement),
            digest: Sha256::digest(bytes).into(),
            required,
        })
    }

    pub(crate) fn reused(path: PathBuf, bytes: &[u8]) -> Self {
        Self { path, replacement: None, digest: Sha256::digest(bytes).into(), required: false }
    }

    pub(crate) fn uses_existing_file(&self) -> bool {
        self.replacement.is_none()
    }
}

fn may_have_previous_cache(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(metadata) => !metadata.file_type().is_dir(),
        Err(error) => !matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory),
    }
}

struct InstalledCache {
    path: PathBuf,
    previous: Option<TemporaryCache>,
}

/// Rolls back successful replacements in reverse order unless the owning
/// runtime has installed the matching configuration.
#[derive(Default)]
pub(crate) struct InstalledCaches {
    entries: Vec<InstalledCache>,
}

impl InstalledCaches {
    pub(crate) fn install(staged: Vec<StagedCache>) -> Result<Self, String> {
        let mut destinations = std::collections::BTreeMap::new();
        for cache in &staged {
            // Provider paths are already absolute and normalized. Windows
            // normally maps case variants to the same destination.
            #[cfg(windows)]
            let key = cache.path.to_string_lossy().to_lowercase();
            #[cfg(not(windows))]
            let key = cache.path.as_os_str();
            if destinations.insert(key, cache.digest).is_some_and(|digest| digest != cache.digest) {
                return Err(format!(
                    "providers use the same cache path with different payloads: {}",
                    cache.path.display()
                ));
            }
        }
        drop(destinations);
        let mut installed = Self::default();
        for StagedCache { path, replacement, required, .. } in staged {
            let Some(replacement) = replacement else { continue };
            let replace = || {
                let replacement = replacement?;
                let previous = TemporaryCache::backup(&path)?;
                fs::rename(&replacement.0, &path)?;
                Ok::<_, io::Error>(previous)
            };
            match replace() {
                Ok(previous) => installed.entries.push(InstalledCache { path, previous }),
                // Optional generated caches may be unavailable on first use.
                // Once one exists, its old bytes must not survive a successful
                // reload publishing different in-memory rules or nodes.
                Err(error) if required || may_have_previous_cache(&path) => {
                    return Err(format!("cannot write provider cache {}: {error}", path.display()));
                }
                Err(error) => tracing::debug!(%error, path = %path.display(), "could not save automatic provider cache"),
            }
        }
        Ok(installed)
    }

    pub(crate) fn commit(mut self) {
        self.entries.clear();
    }
}

impl Drop for InstalledCaches {
    fn drop(&mut self) {
        for InstalledCache { path, previous } in self.entries.drain(..).rev() {
            if let Some(backup) = previous {
                if let Err(error) = fs::rename(&backup.0, &path) {
                    tracing::error!(%error, path = %path.display(), backup = %backup.0.display(), "could not restore provider cache after rejected reload");
                    backup.keep();
                }
            } else if let Err(error) = fs::remove_file(&path) {
                if error.kind() != io::ErrorKind::NotFound {
                    tracing::error!(%error, path = %path.display(), "could not remove provider cache after rejected reload");
                }
            }
        }
    }
}
