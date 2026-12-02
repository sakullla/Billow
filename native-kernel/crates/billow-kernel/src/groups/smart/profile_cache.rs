//! Limit retained profiles without evicting a cache mapped by another process.
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use super::history::{create_private_dir, lock_for_cache, open_private};

pub(super) const MAX_PROFILES: usize = 64;
// Older evictors leave directories with unfamiliar files alone. Install this
// lease under profiles.lock before permitting fast-path admission; new
// evictors also respect the original "lease" held by older running kernels.
const LEASE: &str = "lease-v2";

pub(super) fn path(root: &Path, profile: &str) -> PathBuf {
    root.join(".billow-smart")
        .join(hex::encode(Sha256::digest(profile.as_bytes())))
}

// An active lease has length zero, and a retired lease has length one.
// Eviction marks the old file under exclusive lock before unlinking.
// A delayed opener can therefore never use an old FD to authorize access to
// a newly created directory at the same path.
fn active_lease(lease: File) -> io::Result<Option<File>> {
    match lease.try_lock_shared() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Ok(None),
        Err(TryLockError::Error(e)) => return Err(e),
    }
    if lease.metadata()?.len() != 0 {
        return Ok(None);
    }
    // Recency is only an eviction hint. A read-only lease still pins the
    // directory while the per-profile store tests its own write access.
    let _ = lease.set_modified(SystemTime::now());
    Ok(Some(lease))
}

fn existing_lease(dir: &Path) -> io::Result<Option<File>> {
    match OpenOptions::new().read(true).open(dir.join(LEASE)) {
        Ok(file) => active_lease(file),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub(super) fn acquire(dir: &Path) -> io::Result<File> {
    // The global lock reserves directory slots, not access to live profiles.
    // Existing profiles still run their own locked membership transaction or
    // install the dirty-generation fence if that per-profile lock is busy.
    if let Ok(Some(lease)) = existing_lease(dir) {
        return Ok(lease);
    }
    match admit_under_root_lock(dir) {
        Ok(lease) => Ok(lease),
        Err(error) => {
            if let Ok(Some(lease)) = existing_lease(dir) {
                return Ok(lease);
            }
            Err(error)
        }
    }
}

fn admit_under_root_lock(dir: &Path) -> io::Result<File> {
    let root = dir.parent().expect("profile path has a cache root");
    create_private_dir(root)?;
    let global = open_private(&root.join("profiles.lock"))?;
    lock_for_cache(&global)?;
    if let Some(lease) = existing_lease(dir)? {
        return Ok(lease);
    }
    let lease_path = dir.join(LEASE);
    if lease_path.try_exists()? && fs::metadata(&lease_path)?.len() != 0 && !evict_idle(dir)? {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "Smart history profile is being evicted",
        ));
    }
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
                .join(LEASE)
                .metadata()
                .or_else(|_| e.path().join("lease").metadata())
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
    active_lease(open_private(&lease_path)?)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::WouldBlock,
            "Smart history profile lease is busy",
        )
    })
}

fn evict_idle(path: &Path) -> io::Result<bool> {
    let legacy = open_private(&path.join("lease"))?;
    match legacy.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Ok(false),
        Err(TryLockError::Error(e)) => return Err(e),
    }
    let lease = open_private(&path.join(LEASE))?;
    match lease.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Ok(false),
        Err(TryLockError::Error(e)) => return Err(e),
    }
    // The cache namespace is private. Leave any directory with an unfamiliar
    // file untouched; only remove files this storage implementation creates.
    let mut cache_files = Vec::new();
    for e in fs::read_dir(path)? {
        let e = e?;
        if !e.file_type()?.is_file()
            || !matches!(
                e.file_name().to_str(),
                Some(
                    "lock"
                        | "lease"
                        | LEASE
                        | "epoch"
                        | "history.json"
                        | "next"
                        | "key"
                        | "members"
                )
            )
        {
            return Ok(false);
        }
        if e.file_name() != LEASE {
            cache_files.push(e.path());
        }
    }
    // Finish the retiring mark before the global owner releases its lock or
    // closes this FD. On recovery the marker is removed only after every
    // history file; interruption cannot leave old records with a fresh lease.
    lease.set_len(1)?;
    lease.sync_all()?;
    drop(lease);
    drop(legacy);
    for f in cache_files {
        fs::remove_file(f)?
    }
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    fs::remove_file(path.join(LEASE))?;
    fs::remove_dir(path)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smart_history_retired_lease_is_never_reused_and_interrupted_eviction_finishes() {
        let root =
            std::env::temp_dir().join(format!("billow-smart-retired-{}", uuid::Uuid::new_v4()));
        let dir = path(&root, "profile");
        let lease = acquire(&dir).unwrap();
        drop(lease);
        let retired = open_private(&dir.join(LEASE)).unwrap();
        retired.lock().unwrap();
        retired.set_len(1).unwrap();
        retired.sync_all().unwrap();
        fs::write(dir.join("history.json"), b"former snapshot").unwrap();
        drop(retired);
        assert!(existing_lease(&dir).unwrap().is_none());
        #[cfg(unix)]
        let delayed = open_private(&dir.join(LEASE)).unwrap();
        let current = acquire(&dir).unwrap();
        assert!(!dir.join("history.json").exists());
        #[cfg(unix)]
        assert!(active_lease(delayed).unwrap().is_none());
        assert!(
            !evict_idle(&dir).unwrap(),
            "the fresh directory is actively leased"
        );
        drop(current);
        fs::remove_dir_all(root).unwrap();
    }
}
