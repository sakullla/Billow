use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub(super) const MAX_BYTES: usize = 1024 * 1024;
const MAX_KEY_BYTES: usize = 64;
const MAX_ENTRIES: usize = MAX_BYTES / MAX_KEY_BYTES;

type Entries = VecDeque<(String, String)>;

pub(super) struct Storage {
    path: Option<PathBuf>,
    entries: Mutex<Entries>,
}

impl Storage {
    pub(super) fn load(path: Option<PathBuf>) -> Self {
        let entries = path.as_deref().and_then(|path| match read_entries(path) {
            Ok(entries) => Some(entries),
            Err(error) => {
                if error.kind() != io::ErrorKind::NotFound {
                    tracing::warn!(%error, "could not read controller storage");
                }
                None
            }
        });
        Self { path, entries: Mutex::new(entries.unwrap_or_default()) }
    }

    pub(super) fn get(&self, key: &str) -> Vec<u8> {
        self.entries.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .find(|(name, _)| name == key)
            .map_or_else(|| b"null".to_vec(), |(_, json)| json.as_bytes().to_vec())
    }

    pub(super) fn update(&self, key: &str, json: Option<String>) -> io::Result<()> {
        if key.len() > MAX_KEY_BYTES {
            return Ok(());
        }
        let mut entries = self.entries.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut next = entries.clone();
        next.retain(|(name, _)| name != key);
        if let Some(json) = json {
            let mut bytes = next.iter().map(|(_, json)| json.len()).sum::<usize>() + json.len();
            while bytes > MAX_BYTES || next.len() >= MAX_ENTRIES {
                let (_, removed) = next.pop_front().expect("a stored entry to evict");
                bytes -= removed.len();
            }
            next.push_back((key.to_string(), json));
        } else if next.len() == entries.len() {
            return Ok(());
        }
        if let Some(path) = &self.path {
            write_entries(path, &next)?;
        }
        *entries = next;
        Ok(())
    }
}

fn read_entries(path: &Path) -> io::Result<Entries> {
    // JSON escaping and entry keys can expand the serialized cache.
    let mut contents = Vec::new();
    std::fs::File::open(path)?.take((8 * MAX_BYTES) as u64).read_to_end(&mut contents)?;
    let entries: Entries = serde_json::from_slice(&contents).map_err(io::Error::other)?;
    if entries.len() > MAX_ENTRIES
        || entries.iter().map(|(_, json)| json.len()).sum::<usize>() > MAX_BYTES
        || entries.iter().any(|(key, json)| {
            key.len() > MAX_KEY_BYTES
                || serde_json::from_str::<serde::de::IgnoredAny>(json).is_err()
        })
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid controller storage entries"));
    }
    Ok(entries)
}

fn write_entries(path: &Path, entries: &Entries) -> io::Result<()> {
    if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    let result = (|| {
        serde_json::to_writer(&mut file, entries).map_err(io::Error::other)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_updates_and_evicts_oldest_entry_to_fit_byte_limit() {
        let dir = std::env::temp_dir().join(format!("billow-storage-{}", uuid::Uuid::new_v4()));
        let path = dir.join("storage.json");
        let raw = format!("\"{}\"", "x".repeat(MAX_BYTES / 2));
        let storage = Storage::load(Some(path.clone()));
        storage.update("old", Some(raw.clone())).unwrap();
        storage.update("new", Some(raw.clone())).unwrap();
        assert_eq!(storage.get("old"), b"null");
        drop(storage);

        let storage = Storage::load(Some(path.clone()));
        assert_eq!(storage.get("new"), raw.as_bytes());
        storage.update("new", None).unwrap();
        assert_eq!(Storage::load(Some(path)).get("new"), b"null");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
