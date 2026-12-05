use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::files::FileIdentity;

const RECORD_LIMIT: u64 = 4096;
const TAG_LIMIT: usize = 512;

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct Record {
    scope: [u8; 32],
    target: [u8; 32],
    digest: [u8; 32],
    tag: String,
}

impl Record {
    pub(super) fn for_target(&self, url: &str) -> Option<&str> {
        let target: [u8; 32] = Sha256::digest(url.as_bytes()).into();
        (self.target == target).then_some(&self.tag)
    }
}

pub(super) struct Cache {
    path: PathBuf,
    scope: [u8; 32],
}

impl Cache {
    pub(super) fn new(
        base_dir: &Path,
        path: &Path,
        url: &str,
        headers: &[(String, String)],
        user_agent: &str,
        proxy: Option<&str>,
    ) -> Self {
        // Keep one small record per payload location, even if its source or
        // credentials change. Do not persist URLs or request headers.
        let path = base_dir
            .join(".billow-provider-cache")
            .join("validators")
            .join(cache_key(path));
        Self { path, scope: request_scope(url, headers, user_agent, proxy) }
    }

    pub(super) fn read(&self, digest: &[u8; 32]) -> Option<Record> {
        let record: Record = read_record(&self.path)?;
        (record.scope == self.scope && &record.digest == digest && valid_tag(&record.tag))
            .then_some(record)
    }

    pub(super) fn update(self, entity: Option<([u8; 32], String)>, digest: [u8; 32]) -> Update {
        let record = entity
            .filter(|(_, tag)| valid_tag(tag))
            .map(|(target, tag)| Record {
                scope: self.scope,
                target,
                digest,
                tag,
            });
        Update {
            path: self.path,
            record,
        }
    }
}

#[derive(Debug)]
pub(super) struct Update {
    path: PathBuf,
    record: Option<Record>,
}

impl Update {
    pub(super) fn commit(self) {
        let result = match self.record {
            Some(record) => serde_json::to_vec(&record)
                .map_err(io::Error::other)
                .and_then(|bytes| super::write_http_cache(&self.path, &bytes)),
            None => fs::remove_file(&self.path),
        };
        if let Err(error) = result {
            if error.kind() != io::ErrorKind::NotFound {
                tracing::debug!(%error, "could not update provider ETag cache");
            }
        }
    }
}

pub(super) fn cache_key(path: &Path) -> String {
    let key = Sha256::digest(path.as_os_str().as_encoded_bytes());
    format!("{key:x}")
}

pub(super) fn request_scope(
    url: &str, headers: &[(String, String)], user_agent: &str, proxy: Option<&str>,
) -> [u8; 32] {
    let mut scope = Sha256::new();
    for field in [url, user_agent, proxy.unwrap_or_default()].into_iter().chain(
        headers.iter().flat_map(|(key, value)| [key.as_str(), value.as_str()]),
    ) {
        scope.update((field.len() as u64).to_le_bytes());
        scope.update(field.as_bytes());
    }
    scope.finalize().into()
}

pub(super) fn read_record<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    let (file, _) = open_regular(path, RECORD_LIMIT, false)?;
    let mut bytes = Vec::new();
    file.take(RECORD_LIMIT + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > RECORD_LIMIT {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

fn valid_tag(tag: &str) -> bool {
    if tag.len() > TAG_LIMIT {
        return false;
    }
    let opaque = tag.strip_prefix("W/").unwrap_or(tag);
    opaque
        .strip_prefix('"')
        .and_then(|tag| tag.strip_suffix('"'))
        .is_some_and(|tag| {
            tag.bytes()
                .all(|byte| byte == b'!' || (b'#'..=b'~').contains(&byte))
        })
}

fn open_regular(path: &Path, limit: u64, touch: bool) -> Option<(File, FileIdentity)> {
    if !fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() <= limit) {
        return None;
    }
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    // Windows needs a writable handle to update the timestamp. A read-only
    // cache can still validate the body and keep the active snapshot.
    let file = if touch {
        options
            .write(true)
            .open(path)
            .or_else(|_| options.write(false).open(path))
    } else {
        options.open(path)
    }
    .ok()?;
    let metadata = file.metadata().ok()?;
    (metadata.is_file() && metadata.len() <= limit).then(|| (file, FileIdentity::of(&metadata)))
}

pub(super) fn verify_and_touch(
    path: &Path,
    digest: [u8; 32],
    max: Option<u64>,
    at: SystemTime,
) -> bool {
    let limit = max.unwrap_or(super::http_body::DEFAULT_BODY_BUDGET);
    let Some((mut file, identity)) = open_regular(path, limit, true) else {
        return false;
    };
    let mut hash = Sha256::new();
    if io::copy(&mut (&mut file).take(limit.saturating_add(1)), &mut hash)
        .is_ok_and(|size| size <= limit)
        && <[u8; 32]>::from(hash.finalize()) == digest
        && fs::symlink_metadata(path)
            .is_ok_and(|meta| meta.is_file() && FileIdentity::of(&meta) == identity)
    {
        let _ = file.set_modified(at);
        return true;
    }
    false
}
