//! Limit retained profiles without evicting a cache mapped by another process.
use std::fs::{self, File, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use super::history::{create_private_dir, lock_for_cache, open_private};

pub(super) const MAX_PROFILES: usize = 64;

pub(super) fn path(root: &Path, profile: &str) -> PathBuf {
    root.join(".billow-smart")
        .join(hex::encode(Sha256::digest(profile.as_bytes())))
}

pub(super) fn acquire(dir: &Path) -> io::Result<File> {
    let root = dir.parent().expect("profile path has a cache root");
    create_private_dir(root)?;
    let global = open_private(&root.join("profiles.lock"))?;
    lock_for_cache(&global)?;
    if !dir.try_exists()? {
        let mut entries = Vec::new();
        for e in fs::read_dir(root)? {
            let e = e?;
            if !e.file_type()?.is_dir() {
                continue;
            }
            let name = e.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.len() != 64 || !name.as_bytes().iter().all(u8::is_ascii_hexdigit) {
                continue;
            }
            let used = e
                .path()
                .join("lease")
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(UNIX_EPOCH);
            entries.push((used, e.path()));
        }
        if entries.len() >= MAX_PROFILES {
            entries.sort_unstable();
            let to_remove = entries.len() - MAX_PROFILES + 1;
            let mut removed = 0;
            for (_, p) in entries {
                if evict_idle(&p)? {
                    removed += 1;
                }
                if removed == to_remove {
                    break;
                }
            }
            if removed < to_remove {
                return Err(io::Error::other(
                    "all Smart history profile slots are in use",
                ));
            }
        }
        create_private_dir(dir)?;
    }
    let lease = open_private(&dir.join("lease"))?;
    lease.lock_shared()?;
    lease.set_modified(SystemTime::now())?;
    Ok(lease)
}

fn evict_idle(path: &Path) -> io::Result<bool> {
    let lease = open_private(&path.join("lease"))?;
    match lease.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Ok(false),
        Err(TryLockError::Error(e)) => return Err(e),
    }
    // The cache namespace is private. Leave any directory with an unfamiliar
    // file untouched; only remove files this storage implementation creates.
    for e in fs::read_dir(path)? {
        let e = e?;
        if !e.file_type()?.is_file()
            || !matches!(
                e.file_name().to_str(),
                Some("lock" | "lease" | "epoch" | "history.json" | "next" | "key" | "members")
            )
        {
            return Ok(false);
        }
    }
    // Windows needs every lease handle closed before removal. The exclusive
    // root lock still prevents another process from reopening this profile.
    drop(lease);
    fs::remove_dir_all(path)?;
    Ok(true)
}
