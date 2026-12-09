//! WebDAV bidirectional automatic cloud sync engine with conflict pause (R6).
//!
//! Cloud layout inside `<webdav_url>/billow/`:
//! - `billow-sync-meta.json`: lightweight revision pointer (`rev`, `file`,
//!   `content_hash`, `encrypted`, `device`, `updated_ms`).
//! - `billow-sync[-enc]-r<rev:06>-<device>-YYYYMMDD-HHMMSS.json`: versioned
//!   `BackupFile` payloads (rotated to keep at most `max_remote` revisions).
//!
//! Local cursor state is persisted independently at `<app_data_dir>/sync-state.json`
//! and is never included in `BackupFile` or `ShellBackup`. Manual backups
//! (`billow-backup-*`) are never touched or listed by auto-sync.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::backup::{self, BackupFile, WebDavAccount};
use crate::i18n::{self, Key};
use crate::secret_store::{SecretBackend, SecretStoreStatus, WEBDAV_SYNC_PASSPHRASE_KEY};
use crate::shell::{ShellState, resolve_sync_interval_mins, resolve_sync_max_remote};

pub const SYNC_META_FILE: &str = "billow-sync-meta.json";
pub const SYNC_FILE_PREFIX: &str = "billow-sync-";
pub const SYNC_ENC_FILE_PREFIX: &str = "billow-sync-enc-";
pub const LOCAL_DEBOUNCE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SyncPhase {
    #[default]
    Idle,
    Syncing,
    Synced,
    Conflict,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolution {
    KeepLocal,
    UseRemote,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteSyncMeta {
    pub rev: u64,
    pub file: String,
    pub content_hash: String,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default)]
    pub device: String,
    #[serde(default)]
    pub updated_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteSyncRevision {
    pub rev: u64,
    pub file: String,
    pub encrypted: bool,
    pub device: String,
    pub stamp: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncConflictInfo {
    pub detected_ms: u64,
    pub local_hash: String,
    pub remote_rev: u64,
    pub remote_file: String,
    pub remote_device: String,
    pub remote_updated_ms: u64,
    pub remote_encrypted: bool,
    pub remote_hash: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SyncCursor {
    pub last_synced_rev: u64,
    pub last_synced_file: Option<String>,
    pub last_synced_local_hash: Option<String>,
    pub last_synced_remote_hash: Option<String>,
    pub last_synced_ms: Option<u64>,
    pub conflict: Option<SyncConflictInfo>,
    pub last_error: Option<String>,
    pub consecutive_failures: u32,
    pub next_retry_after_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncStatus {
    pub enabled: bool,
    pub interval_mins: u32,
    pub max_remote: u32,
    pub encrypted: bool,
    pub passphrase_stored: bool,
    pub secret_store_available: bool,
    pub secret_store_backend: String,
    #[serde(default)]
    pub secret_store_reason: Option<String>,
    pub phase: SyncPhase,
    #[serde(default)]
    pub last_synced_ms: Option<u64>,
    pub last_synced_rev: u64,
    #[serde(default)]
    pub conflict: Option<SyncConflictInfo>,
    #[serde(default)]
    pub last_error: Option<String>,
    pub local_dirty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncOutcome {
    UpToDate,
    Uploaded { rev: u64, file: String, rotated: usize },
    Pulled { rev: u64, file: String },
    ConflictDetected(SyncConflictInfo),
    ConflictPaused,
    BackoffSkipped,
}

/// Builds the revision file name:
/// `billow-sync-r000001-<device>-YYYYMMDD-HHMMSS.json` or
/// `billow-sync-enc-r000001-<device>-YYYYMMDD-HHMMSS.json`.
pub fn sync_file_name(rev: u64, device: &str, now_ms: u64, encrypted: bool) -> String {
    let prefix = if encrypted {
        SYNC_ENC_FILE_PREFIX
    } else {
        SYNC_FILE_PREFIX
    };
    format!(
        "{prefix}r{rev:06}-{}-{}.json",
        backup::sanitize_device(device),
        backup::utc_stamp(now_ms)
    )
}

/// Parses a `billow-sync[-enc]-r<rev>-<device>-YYYYMMDD-HHMMSS.json` file name.
/// Returns `None` for `billow-sync-meta.json` and non-sync files.
pub fn parse_sync_file_name(name: &str) -> Option<RemoteSyncRevision> {
    if name == SYNC_META_FILE || !name.ends_with(".json") {
        return None;
    }
    let (encrypted, rest) = if let Some(r) = name.strip_prefix(SYNC_ENC_FILE_PREFIX) {
        (true, r)
    } else if let Some(r) = name.strip_prefix(SYNC_FILE_PREFIX) {
        (false, r)
    } else {
        return None;
    };
    let rest = rest.strip_suffix(".json")?;
    let rest = rest.strip_prefix('r')?;
    let dash = rest.find('-')?;
    let rev: u64 = rest[..dash].parse().ok()?;
    let after_rev = &rest[dash + 1..];
    // Tail is `-YYYYMMDD-HHMMSS` (15 ASCII chars).
    if after_rev.len() < 17 {
        return None;
    }
    let cut = after_rev.len() - 15;
    if !after_rev.is_char_boundary(cut) {
        return None;
    }
    let stamp = &after_rev[cut..];
    if !stamp.as_bytes().get(8).is_some_and(|b| *b == b'-') {
        return None;
    }
    let device = after_rev[..cut].trim_end_matches('-').to_string();
    Some(RemoteSyncRevision {
        rev,
        file: name.to_string(),
        encrypted,
        device,
        stamp: stamp.to_string(),
    })
}

pub fn backoff_delay_ms(consecutive_failures: u32) -> u64 {
    if consecutive_failures == 0 {
        return 0;
    }
    let shift = (consecutive_failures - 1).min(8);
    (30_000u64.saturating_mul(1u64 << shift)).min(3_600_000)
}

pub fn read_cursor(path: &Path) -> SyncCursor {
    let Ok(text) = fs::read_to_string(path) else {
        return SyncCursor::default();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

pub fn write_cursor(path: &Path, cursor: &SyncCursor) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let bytes = serde_json::to_vec_pretty(cursor).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(())
}

/// Transport seam for WebDAV auto-sync operations; production uses
/// [`WebDavSyncTransport`] backed by `backup.rs`.
pub trait SyncTransport {
    fn get_meta(&self) -> Result<Option<RemoteSyncMeta>, String>;
    fn put_meta(&self, meta: &RemoteSyncMeta) -> Result<(), String>;
    fn list_revisions(&self) -> Result<Vec<RemoteSyncRevision>, String>;
    fn put_revision(&self, name: &str, body: &str) -> Result<(), String>;
    fn get_revision(&self, name: &str) -> Result<Option<String>, String>;
    fn delete_revision(&self, name: &str) -> Result<(), String>;
}

pub struct WebDavSyncTransport<'a> {
    account: &'a WebDavAccount,
}

impl<'a> WebDavSyncTransport<'a> {
    pub fn new(account: &'a WebDavAccount) -> Self {
        Self { account }
    }
}

impl SyncTransport for WebDavSyncTransport<'_> {
    fn get_meta(&self) -> Result<Option<RemoteSyncMeta>, String> {
        let Some(text) = backup::webdav_get_sync_file(self.account, SYNC_META_FILE)? else {
            return Ok(None);
        };
        match serde_json::from_str::<RemoteSyncMeta>(&text) {
            Ok(meta) if meta.rev > 0 && !meta.file.is_empty() => Ok(Some(meta)),
            // Corrupt/partial meta file falls back to PROPFIND revision recovery.
            _ => Ok(None),
        }
    }

    fn put_meta(&self, meta: &RemoteSyncMeta) -> Result<(), String> {
        let text = serde_json::to_string_pretty(meta).map_err(|e| e.to_string())?;
        backup::webdav_put_sync_file(self.account, SYNC_META_FILE, &text)
    }

    fn list_revisions(&self) -> Result<Vec<RemoteSyncRevision>, String> {
        let entries = backup::webdav_list_sync_files(self.account)?;
        let mut revisions: Vec<RemoteSyncRevision> = entries
            .into_iter()
            .filter_map(|entry| parse_sync_file_name(&entry.name))
            .collect();
        sort_revisions_newest_first(&mut revisions);
        Ok(revisions)
    }

    fn put_revision(&self, name: &str, body: &str) -> Result<(), String> {
        backup::webdav_put_sync_file(self.account, name, body)
    }

    fn get_revision(&self, name: &str) -> Result<Option<String>, String> {
        backup::webdav_get_sync_file(self.account, name)
    }

    fn delete_revision(&self, name: &str) -> Result<(), String> {
        backup::webdav_delete_sync_file(self.account, name)
    }
}

fn sort_revisions_newest_first(revisions: &mut [RemoteSyncRevision]) {
    revisions.sort_by(|a, b| {
        b.rev
            .cmp(&a.rev)
            .then_with(|| b.stamp.cmp(&a.stamp))
            .then_with(|| b.file.cmp(&a.file))
    });
}

fn discover_remote_meta(
    transport: &dyn SyncTransport,
    passphrase: Option<&str>,
) -> Result<Option<RemoteSyncMeta>, String> {
    if let Some(meta) = transport.get_meta()? {
        return Ok(Some(meta));
    }
    let mut revisions = transport.list_revisions()?;
    sort_revisions_newest_first(&mut revisions);
    let Some(latest) = revisions.into_iter().next() else {
        return Ok(None);
    };
    let content_hash = match transport.get_revision(&latest.file)? {
        Some(text) => match backup::parse_with_passphrase(&text, passphrase) {
            Ok(file) => backup::canonical_content_hash(&file),
            Err(_) => format!("file:{}", latest.file),
        },
        None => return Ok(None),
    };
    Ok(Some(RemoteSyncMeta {
        rev: latest.rev,
        file: latest.file,
        content_hash,
        encrypted: latest.encrypted,
        device: latest.device,
        updated_ms: 0,
    }))
}

fn rotate_old_revisions(
    transport: &dyn SyncTransport,
    keep_file: &str,
    max_remote: u32,
) -> usize {
    let cap = resolve_sync_max_remote(max_remote) as usize;
    let Ok(mut revisions) = transport.list_revisions() else {
        return 0;
    };
    sort_revisions_newest_first(&mut revisions);
    let mut deleted = 0usize;
    let mut kept = 0usize;
    for rev in revisions {
        if rev.file == keep_file {
            kept += 1;
            continue;
        }
        if kept < cap {
            kept += 1;
            continue;
        }
        if transport.delete_revision(&rev.file).is_ok() {
            deleted += 1;
        }
    }
    deleted
}

pub struct SyncContext<'a> {
    pub local_file: BackupFile,
    pub local_is_empty: bool,
    pub encrypted: bool,
    pub passphrase: Option<String>,
    pub max_remote: u32,
    pub now_ms: u64,
    pub manual: bool,
    pub cursor_path: &'a Path,
}

fn resolve_upload_passphrase(encrypted: bool, passphrase: Option<&str>) -> Result<Option<&str>, String> {
    if !encrypted {
        return Ok(None);
    }
    match passphrase.filter(|s| !s.is_empty()) {
        Some(secret) => Ok(Some(secret)),
        None => Err(i18n::tr(Key::SyncPassphraseMissing).to_string()),
    }
}

fn upload_revision(
    transport: &dyn SyncTransport,
    cursor: &mut SyncCursor,
    ctx: &SyncContext<'_>,
    local_hash: &str,
    next_rev: u64,
) -> Result<SyncOutcome, String> {
    let secret = resolve_upload_passphrase(ctx.encrypted, ctx.passphrase.as_deref())?;
    let body = backup::to_text_with_passphrase(&ctx.local_file, secret)?;
    let file_name = sync_file_name(next_rev, &ctx.local_file.device, ctx.now_ms, ctx.encrypted);
    transport.put_revision(&file_name, &body)?;
    let meta = RemoteSyncMeta {
        rev: next_rev,
        file: file_name.clone(),
        content_hash: local_hash.to_string(),
        encrypted: ctx.encrypted,
        device: ctx.local_file.device.clone(),
        updated_ms: ctx.now_ms,
    };
    transport.put_meta(&meta)?;
    let rotated = rotate_old_revisions(transport, &file_name, ctx.max_remote);

    cursor.last_synced_rev = next_rev;
    cursor.last_synced_file = Some(file_name.clone());
    cursor.last_synced_local_hash = Some(local_hash.to_string());
    cursor.last_synced_remote_hash = Some(local_hash.to_string());
    cursor.last_synced_ms = Some(ctx.now_ms);
    cursor.conflict = None;
    cursor.last_error = None;
    cursor.consecutive_failures = 0;
    cursor.next_retry_after_ms = None;
    let _ = write_cursor(ctx.cursor_path, cursor);

    Ok(SyncOutcome::Uploaded {
        rev: next_rev,
        file: file_name,
        rotated,
    })
}

fn pull_revision(
    transport: &dyn SyncTransport,
    cursor: &mut SyncCursor,
    ctx: &SyncContext<'_>,
    remote: &RemoteSyncMeta,
    apply_remote: &mut dyn FnMut(BackupFile) -> Result<String, String>,
) -> Result<SyncOutcome, String> {
    let raw = transport
        .get_revision(&remote.file)?
        .ok_or_else(|| i18n::tr(Key::WebdavUnknownBackup).to_string())?;
    let parsed = backup::parse_with_passphrase(&raw, ctx.passphrase.as_deref())?;
    let remote_content_hash = backup::canonical_content_hash(&parsed);
    let post_apply_local_hash = apply_remote(parsed)?;

    cursor.last_synced_rev = remote.rev;
    cursor.last_synced_file = Some(remote.file.clone());
    cursor.last_synced_local_hash = Some(post_apply_local_hash);
    cursor.last_synced_remote_hash = Some(if remote.content_hash.starts_with("file:") {
        remote_content_hash
    } else {
        remote.content_hash.clone()
    });
    cursor.last_synced_ms = Some(ctx.now_ms);
    cursor.conflict = None;
    cursor.last_error = None;
    cursor.consecutive_failures = 0;
    cursor.next_retry_after_ms = None;
    let _ = write_cursor(ctx.cursor_path, cursor);

    Ok(SyncOutcome::Pulled {
        rev: remote.rev,
        file: remote.file.clone(),
    })
}

fn record_failure(cursor: &mut SyncCursor, path: &Path, now_ms: u64, error: &str) {
    cursor.last_error = Some(error.to_string());
    cursor.consecutive_failures = cursor.consecutive_failures.saturating_add(1);
    let delay = backoff_delay_ms(cursor.consecutive_failures);
    cursor.next_retry_after_ms = Some(now_ms.saturating_add(delay));
    let _ = write_cursor(path, cursor);
}

/// Runs one bidirectional sync cycle.
///
/// `apply_remote` is invoked ONLY after the remote payload has been downloaded,
/// decrypted, and fully validated as a `BackupFile`. The caller MUST capture an
/// R3 `AutoSyncPull` snapshot before applying and return the post-apply local
/// `canonical_content_hash`.
pub fn run_sync_cycle(
    transport: &dyn SyncTransport,
    cursor: &mut SyncCursor,
    ctx: &SyncContext<'_>,
    apply_remote: &mut dyn FnMut(BackupFile) -> Result<String, String>,
) -> Result<SyncOutcome, String> {
    if cursor.conflict.is_some() {
        return Ok(SyncOutcome::ConflictPaused);
    }
    if !ctx.manual {
        if let Some(retry_after) = cursor.next_retry_after_ms {
            if ctx.now_ms < retry_after {
                return Ok(SyncOutcome::BackoffSkipped);
            }
        }
    }

    let local_hash = backup::canonical_content_hash(&ctx.local_file);
    let remote = match discover_remote_meta(transport, ctx.passphrase.as_deref()) {
        Ok(meta) => meta,
        Err(err) => {
            record_failure(cursor, ctx.cursor_path, ctx.now_ms, &err);
            return Err(err);
        }
    };

    let outcome = match remote {
        None => {
            let next_rev = cursor.last_synced_rev.saturating_add(1).max(1);
            upload_revision(transport, cursor, ctx, &local_hash, next_rev)
        }
        Some(meta) => {
            if local_hash == meta.content_hash {
                cursor.last_synced_rev = meta.rev;
                cursor.last_synced_file = Some(meta.file);
                cursor.last_synced_local_hash = Some(local_hash);
                cursor.last_synced_remote_hash = Some(meta.content_hash);
                cursor.last_synced_ms = Some(ctx.now_ms);
                cursor.last_error = None;
                cursor.consecutive_failures = 0;
                cursor.next_retry_after_ms = None;
                let _ = write_cursor(ctx.cursor_path, cursor);
                Ok(SyncOutcome::UpToDate)
            } else if cursor.last_synced_rev == 0 {
                if ctx.local_is_empty {
                    pull_revision(transport, cursor, ctx, &meta, apply_remote)
                } else {
                    let info = SyncConflictInfo {
                        detected_ms: ctx.now_ms,
                        local_hash,
                        remote_rev: meta.rev,
                        remote_file: meta.file,
                        remote_device: meta.device,
                        remote_updated_ms: meta.updated_ms,
                        remote_encrypted: meta.encrypted,
                        remote_hash: meta.content_hash,
                    };
                    cursor.conflict = Some(info.clone());
                    cursor.last_error = Some(i18n::tr(Key::SyncConflictPaused).to_string());
                    let _ = write_cursor(ctx.cursor_path, cursor);
                    Ok(SyncOutcome::ConflictDetected(info))
                }
            } else {
                let local_dirty =
                    cursor.last_synced_local_hash.as_deref() != Some(local_hash.as_str());
                let remote_dirty = meta.rev != cursor.last_synced_rev
                    || cursor.last_synced_remote_hash.as_deref()
                        != Some(meta.content_hash.as_str());

                match (local_dirty, remote_dirty) {
                    (false, false) => {
                        cursor.last_synced_ms = Some(ctx.now_ms);
                        cursor.last_error = None;
                        cursor.consecutive_failures = 0;
                        cursor.next_retry_after_ms = None;
                        let _ = write_cursor(ctx.cursor_path, cursor);
                        Ok(SyncOutcome::UpToDate)
                    }
                    (true, false) => {
                        let next_rev = meta.rev.max(cursor.last_synced_rev).saturating_add(1);
                        upload_revision(transport, cursor, ctx, &local_hash, next_rev)
                    }
                    (false, true) => pull_revision(transport, cursor, ctx, &meta, apply_remote),
                    (true, true) => {
                        let info = SyncConflictInfo {
                            detected_ms: ctx.now_ms,
                            local_hash,
                            remote_rev: meta.rev,
                            remote_file: meta.file,
                            remote_device: meta.device,
                            remote_updated_ms: meta.updated_ms,
                            remote_encrypted: meta.encrypted,
                            remote_hash: meta.content_hash,
                        };
                        cursor.conflict = Some(info.clone());
                        cursor.last_error = Some(i18n::tr(Key::SyncConflictPaused).to_string());
                        let _ = write_cursor(ctx.cursor_path, cursor);
                        Ok(SyncOutcome::ConflictDetected(info))
                    }
                }
            }
        }
    };

    if let Err(ref err) = outcome {
        record_failure(cursor, ctx.cursor_path, ctx.now_ms, err);
    }
    outcome
}

/// Explicitly resolves a paused sync conflict by either uploading local as the
/// next revision (`KeepLocal`) or snapshotting + pulling remote (`UseRemote`).
pub fn resolve_conflict(
    resolution: ConflictResolution,
    transport: &dyn SyncTransport,
    cursor: &mut SyncCursor,
    ctx: &SyncContext<'_>,
    apply_remote: &mut dyn FnMut(BackupFile) -> Result<String, String>,
) -> Result<SyncOutcome, String> {
    let local_hash = backup::canonical_content_hash(&ctx.local_file);
    let latest_remote = discover_remote_meta(transport, ctx.passphrase.as_deref())?;
    match resolution {
        ConflictResolution::KeepLocal => {
            let base_rev = latest_remote
                .as_ref()
                .map(|m| m.rev)
                .unwrap_or(0)
                .max(cursor.last_synced_rev)
                .max(cursor.conflict.as_ref().map(|c| c.remote_rev).unwrap_or(0));
            upload_revision(transport, cursor, ctx, &local_hash, base_rev.saturating_add(1))
        }
        ConflictResolution::UseRemote => {
            let target = latest_remote.or_else(|| {
                cursor.conflict.as_ref().map(|c| RemoteSyncMeta {
                    rev: c.remote_rev,
                    file: c.remote_file.clone(),
                    content_hash: c.remote_hash.clone(),
                    encrypted: c.remote_encrypted,
                    device: c.remote_device.clone(),
                    updated_ms: c.remote_updated_ms,
                })
            });
            let Some(meta) = target else {
                cursor.conflict = None;
                cursor.last_error = None;
                let _ = write_cursor(ctx.cursor_path, cursor);
                return Ok(SyncOutcome::UpToDate);
            };
            pull_revision(transport, cursor, ctx, &meta, apply_remote)
        }
    }
}

/// Builds the UI-facing [`SyncStatus`] from shell settings, cursor, live phase,
/// local content hash, and OS credential store status.
pub fn build_status(
    shell: &ShellState,
    cursor: &SyncCursor,
    syncing: bool,
    local_hash: Option<&str>,
    secrets: &dyn SecretBackend,
) -> SyncStatus {
    let store_status: SecretStoreStatus = secrets.status();
    let passphrase_stored = if store_status.available {
        secrets
            .get(WEBDAV_SYNC_PASSPHRASE_KEY)
            .ok()
            .flatten()
            .is_some_and(|v| !v.is_empty())
    } else {
        false
    };
    let local_dirty = match (local_hash, cursor.last_synced_local_hash.as_deref()) {
        (Some(now), Some(synced)) => now != synced,
        (Some(_), None) => shell.webdav_auto_sync,
        _ => false,
    };
    let phase = if syncing {
        SyncPhase::Syncing
    } else if cursor.conflict.is_some() {
        SyncPhase::Conflict
    } else if cursor.last_error.is_some() {
        SyncPhase::Error
    } else if cursor.last_synced_ms.is_some() {
        SyncPhase::Synced
    } else {
        SyncPhase::Idle
    };
    SyncStatus {
        enabled: shell.webdav_auto_sync,
        interval_mins: resolve_sync_interval_mins(shell.webdav_sync_interval_mins),
        max_remote: resolve_sync_max_remote(shell.webdav_sync_max_remote),
        encrypted: shell.webdav_sync_encrypted,
        passphrase_stored,
        secret_store_available: store_status.available,
        secret_store_backend: store_status.backend,
        secret_store_reason: store_status.reason,
        phase,
        last_synced_ms: cursor.last_synced_ms,
        last_synced_rev: cursor.last_synced_rev,
        conflict: cursor.conflict.clone(),
        last_error: cursor.last_error.clone(),
        local_dirty,
    }
}

/// Tracks local mutation debouncing (5s) and suppresses feedback loops while
/// applying a pulled remote revision.
pub struct SyncDebouncer {
    debounce: Duration,
    dirty_since: Option<Instant>,
    suppressed: bool,
}

impl SyncDebouncer {
    pub fn new(debounce: Duration) -> Self {
        Self {
            debounce,
            dirty_since: None,
            suppressed: false,
        }
    }

    pub fn set_suppressed(&mut self, suppressed: bool) {
        self.suppressed = suppressed;
        if suppressed {
            self.dirty_since = None;
        }
    }

    pub fn mark_dirty(&mut self, now: Instant) -> bool {
        if self.suppressed {
            return false;
        }
        self.dirty_since = Some(now);
        true
    }

    pub fn take_if_ready(&mut self, now: Instant) -> bool {
        let Some(since) = self.dirty_since else {
            return false;
        };
        if now.saturating_duration_since(since) >= self.debounce {
            self.dirty_since = None;
            true
        } else {
            false
        }
    }

    pub fn remaining(&self, now: Instant) -> Option<Duration> {
        let since = self.dirty_since?;
        Some(self.debounce.saturating_sub(now.saturating_duration_since(since)))
    }
}

pub fn cursor_path(data_dir: &Path) -> PathBuf {
    data_dir.join("sync-state.json")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use crate::profile::ProfileBackup;

    struct MockTransport {
        files: Mutex<BTreeMap<String, String>>,
        fail_next: Mutex<Option<String>>,
    }

    impl MockTransport {
        fn new() -> Self {
            Self {
                files: Mutex::new(BTreeMap::new()),
                fail_next: Mutex::new(None),
            }
        }

        fn check_fail(&self) -> Result<(), String> {
            if let Some(err) = self.fail_next.lock().unwrap().take() {
                return Err(err);
            }
            Ok(())
        }
    }

    impl SyncTransport for MockTransport {
        fn get_meta(&self) -> Result<Option<RemoteSyncMeta>, String> {
            self.check_fail()?;
            let guard = self.files.lock().unwrap();
            let Some(text) = guard.get(SYNC_META_FILE) else {
                return Ok(None);
            };
            Ok(serde_json::from_str(text).ok())
        }

        fn put_meta(&self, meta: &RemoteSyncMeta) -> Result<(), String> {
            self.check_fail()?;
            let text = serde_json::to_string_pretty(meta).unwrap();
            self.files
                .lock()
                .unwrap()
                .insert(SYNC_META_FILE.to_string(), text);
            Ok(())
        }

        fn list_revisions(&self) -> Result<Vec<RemoteSyncRevision>, String> {
            self.check_fail()?;
            let guard = self.files.lock().unwrap();
            let mut revs: Vec<RemoteSyncRevision> = guard
                .keys()
                .filter_map(|k| parse_sync_file_name(k))
                .collect();
            sort_revisions_newest_first(&mut revs);
            Ok(revs)
        }

        fn put_revision(&self, name: &str, body: &str) -> Result<(), String> {
            self.check_fail()?;
            self.files
                .lock()
                .unwrap()
                .insert(name.to_string(), body.to_string());
            Ok(())
        }

        fn get_revision(&self, name: &str) -> Result<Option<String>, String> {
            self.check_fail()?;
            Ok(self.files.lock().unwrap().get(name).cloned())
        }

        fn delete_revision(&self, name: &str) -> Result<(), String> {
            self.check_fail()?;
            self.files.lock().unwrap().remove(name);
            Ok(())
        }
    }

    fn make_backup(device: &str, theme: &str, with_profile: bool) -> BackupFile {
        let profile_json = if with_profile {
            r#"{
              "next_id": 2,
              "active_id": "p1",
              "profiles": [{
                "id": "p1", "name": "Sub A", "kind": "subscription",
                "source": "https://example.com/sub", "user_agent": "clash.meta",
                "content": "mixed-port: 7890\nproxies: []\n",
                "override_text": "", "applied_override": "",
                "selected": {}, "interval_hours": 12, "age_key": ""
              }],
              "settings": {"mixed_port": 7890, "test_url": "https://example.com"},
              "tun_wanted": false, "excluded_packages": [], "included_packages": [],
              "app_mode": "exclude", "chosen_mode": "rule"
            }"#
        } else {
            r#"{
              "next_id": 1, "active_id": null, "profiles": [],
              "settings": {"mixed_port": 7890, "test_url": "https://example.com"},
              "tun_wanted": false, "excluded_packages": [], "included_packages": [],
              "app_mode": "exclude", "chosen_mode": "rule"
            }"#
        };
        let profiles: ProfileBackup = serde_json::from_str(profile_json).unwrap();
        let mut shell = ShellState::default();
        shell.theme = theme.to_string();
        backup::compose(profiles, &shell, "0.1.72", "desktop", device, 1_700_000_000_000)
    }

    #[test]
    fn sync_file_names_round_trip_and_ignore_meta_and_manual_backups() {
        let plain = sync_file_name(7, "MacBook Pro", 1_700_000_000_000, false);
        assert!(plain.starts_with("billow-sync-r000007-macbook-pro-"));
        let parsed = parse_sync_file_name(&plain).unwrap();
        assert_eq!(parsed.rev, 7);
        assert!(!parsed.encrypted);
        assert_eq!(parsed.device, "macbook-pro");

        let enc = sync_file_name(42, "Win-PC", 1_700_000_100_000, true);
        assert!(enc.starts_with("billow-sync-enc-r000042-win-pc-"));
        let parsed_enc = parse_sync_file_name(&enc).unwrap();
        assert_eq!(parsed_enc.rev, 42);
        assert!(parsed_enc.encrypted);
        assert_eq!(parsed_enc.device, "win-pc");

        assert!(parse_sync_file_name(SYNC_META_FILE).is_none());
        assert!(parse_sync_file_name("billow-backup-pc-20261209-100000.json").is_none());
    }

    #[test]
    fn single_side_upload_rotates_revisions_and_device_b_auto_pulls_with_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let cursor_a_path = dir.path().join("cursor-a.json");
        let cursor_b_path = dir.path().join("cursor-b.json");
        let transport = MockTransport::new();

        // Device A uploads 5 successive changes with max_remote = 3 -> oldest 2 rotated out.
        let mut cursor_a = SyncCursor::default();
        for i in 1..=5u64 {
            let file_a = make_backup("dev-a", if i % 2 == 0 { "dark" } else { "light" }, true);
            let ctx = SyncContext {
                local_file: file_a,
                local_is_empty: false,
                encrypted: true,
                passphrase: Some("sync-secret-pass".into()),
                max_remote: 3,
                now_ms: 1_700_000_000_000 + i * 10_000,
                manual: false,
                cursor_path: &cursor_a_path,
            };
            let outcome = run_sync_cycle(&transport, &mut cursor_a, &ctx, &mut |_| unreachable!()).unwrap();
            assert!(matches!(outcome, SyncOutcome::Uploaded { rev, .. } if rev == i));
        }
        assert_eq!(transport.list_revisions().unwrap().len(), 3);
        assert_eq!(transport.list_revisions().unwrap()[0].rev, 5);

        // Fresh Device B (empty local) pulls rev 5 automatically and invokes snapshot+apply callback.
        let mut cursor_b = SyncCursor::default();
        let mut applied_theme = None;
        let ctx_b = SyncContext {
            local_file: make_backup("dev-b", "system", false),
            local_is_empty: true,
            encrypted: true,
            passphrase: Some("sync-secret-pass".into()),
            max_remote: 3,
            now_ms: 1_700_000_900_000,
            manual: false,
            cursor_path: &cursor_b_path,
        };
        let pulled = run_sync_cycle(&transport, &mut cursor_b, &ctx_b, &mut |file| {
            applied_theme = Some(file.shell.theme.clone());
            Ok(backup::canonical_content_hash(&file))
        })
        .unwrap();
        assert!(matches!(pulled, SyncOutcome::Pulled { rev: 5, .. }));
        assert_eq!(applied_theme.as_deref(), Some("light"));
        assert_eq!(cursor_b.last_synced_rev, 5);
    }

    #[test]
    fn concurrent_edits_pause_with_conflict_and_both_resolutions_work() {
        let dir = tempfile::tempdir().unwrap();
        let cursor_a_path = dir.path().join("cursor-a.json");
        let cursor_b_path = dir.path().join("cursor-b.json");
        let transport = MockTransport::new();

        // Both devices start synced at rev 1.
        let mut cursor_a = SyncCursor::default();
        let v1 = make_backup("dev-a", "light", true);
        let ctx_a1 = SyncContext {
            local_file: v1.clone(),
            local_is_empty: false,
            encrypted: false,
            passphrase: None,
            max_remote: 10,
            now_ms: 1_700_000_001_000,
            manual: false,
            cursor_path: &cursor_a_path,
        };
        run_sync_cycle(&transport, &mut cursor_a, &ctx_a1, &mut |_| unreachable!()).unwrap();

        let mut cursor_b = SyncCursor::default();
        let ctx_b1 = SyncContext {
            local_file: make_backup("dev-b", "light", true),
            local_is_empty: false,
            encrypted: false,
            passphrase: None,
            max_remote: 10,
            now_ms: 1_700_000_002_000,
            manual: false,
            cursor_path: &cursor_b_path,
        };
        assert_eq!(
            run_sync_cycle(&transport, &mut cursor_b, &ctx_b1, &mut |_| unreachable!()).unwrap(),
            SyncOutcome::UpToDate
        );

        // Device A edits and uploads rev 2 while Device B edits locally offline.
        let ctx_a2 = SyncContext {
            local_file: make_backup("dev-a", "dark", true),
            local_is_empty: false,
            encrypted: false,
            passphrase: None,
            max_remote: 10,
            now_ms: 1_700_000_010_000,
            manual: false,
            cursor_path: &cursor_a_path,
        };
        assert!(matches!(
            run_sync_cycle(&transport, &mut cursor_a, &ctx_a2, &mut |_| unreachable!()).unwrap(),
            SyncOutcome::Uploaded { rev: 2, .. }
        ));

        // Device B now syncs with local change ("system") while remote is rev 2 ("dark").
        let ctx_b_conflict = SyncContext {
            local_file: make_backup("dev-b", "system", true),
            local_is_empty: false,
            encrypted: false,
            passphrase: None,
            max_remote: 10,
            now_ms: 1_700_000_020_000,
            manual: false,
            cursor_path: &cursor_b_path,
        };
        let detected = run_sync_cycle(&transport, &mut cursor_b, &ctx_b_conflict, &mut |_| unreachable!()).unwrap();
        assert!(matches!(detected, SyncOutcome::ConflictDetected(ref info) if info.remote_rev == 2));
        assert!(cursor_b.conflict.is_some());

        // Subsequent automatic tick stays paused and never overwrites either side.
        assert_eq!(
            run_sync_cycle(&transport, &mut cursor_b, &ctx_b_conflict, &mut |_| unreachable!()).unwrap(),
            SyncOutcome::ConflictPaused
        );

        // Resolve via UseRemote: pulls rev 2 and clears conflict.
        let mut pulled_theme = String::new();
        let resolved = resolve_conflict(
            ConflictResolution::UseRemote,
            &transport,
            &mut cursor_b,
            &ctx_b_conflict,
            &mut |file| {
                pulled_theme = file.shell.theme.clone();
                Ok(backup::canonical_content_hash(&file))
            },
        )
        .unwrap();
        assert!(matches!(resolved, SyncOutcome::Pulled { rev: 2, .. }));
        assert_eq!(pulled_theme, "dark");
        assert!(cursor_b.conflict.is_none());

        // Now create another conflict and resolve via KeepLocal -> uploads rev 3.
        cursor_b.conflict = Some(SyncConflictInfo {
            detected_ms: 1_700_000_030_000,
            local_hash: "local".into(),
            remote_rev: 2,
            remote_file: "dummy".into(),
            remote_device: "dev-a".into(),
            remote_updated_ms: 1_700_000_010_000,
            remote_encrypted: false,
            remote_hash: "remote".into(),
        });
        let keep_local = resolve_conflict(
            ConflictResolution::KeepLocal,
            &transport,
            &mut cursor_b,
            &ctx_b_conflict,
            &mut |_| unreachable!(),
        )
        .unwrap();
        assert!(matches!(keep_local, SyncOutcome::Uploaded { rev: 3, .. }));
        assert!(cursor_b.conflict.is_none());
        assert_eq!(cursor_b.last_synced_rev, 3);
    }

    #[test]
    fn encrypted_sync_wrong_passphrase_or_corrupt_remote_leaves_local_intact_and_backs_off() {
        let dir = tempfile::tempdir().unwrap();
        let cursor_a_path = dir.path().join("cursor-a.json");
        let cursor_b_path = dir.path().join("cursor-b.json");
        let transport = MockTransport::new();

        let mut cursor_a = SyncCursor::default();
        let ctx_a = SyncContext {
            local_file: make_backup("dev-a", "dark", true),
            local_is_empty: false,
            encrypted: true,
            passphrase: Some("correct-pass".into()),
            max_remote: 10,
            now_ms: 1_700_000_001_000,
            manual: false,
            cursor_path: &cursor_a_path,
        };
        run_sync_cycle(&transport, &mut cursor_a, &ctx_a, &mut |_| unreachable!()).unwrap();

        // Missing passphrase when uploading encrypted refuses plaintext upload.
        let mut cursor_no_pw = SyncCursor::default();
        let ctx_no_pw = SyncContext {
            local_file: make_backup("dev-c", "dark", true),
            local_is_empty: false,
            encrypted: true,
            passphrase: None,
            max_remote: 10,
            now_ms: 1_700_000_002_000,
            manual: true,
            cursor_path: &dir.path().join("cursor-c.json"),
        };
        let empty_transport = MockTransport::new();
        assert!(run_sync_cycle(&empty_transport, &mut cursor_no_pw, &ctx_no_pw, &mut |_| unreachable!()).is_err());
        assert!(empty_transport.list_revisions().unwrap().is_empty());

        // Wrong passphrase on pull fails cleanly, never calls apply_remote, and sets backoff.
        let mut cursor_b = SyncCursor::default();
        let mut applied = false;
        let ctx_b_wrong = SyncContext {
            local_file: make_backup("dev-b", "light", false),
            local_is_empty: true,
            encrypted: true,
            passphrase: Some("wrong-pass".into()),
            max_remote: 10,
            now_ms: 1_700_000_005_000,
            manual: false,
            cursor_path: &cursor_b_path,
        };
        assert!(
            run_sync_cycle(&transport, &mut cursor_b, &ctx_b_wrong, &mut |_| {
                applied = true;
                Ok(String::new())
            })
            .is_err()
        );
        assert!(!applied);
        assert_eq!(cursor_b.consecutive_failures, 1);
        assert!(cursor_b.next_retry_after_ms.unwrap() > 1_700_000_005_000);

        // Immediate automatic retry is skipped by exponential backoff.
        let skipped = run_sync_cycle(&transport, &mut cursor_b, &ctx_b_wrong, &mut |_| unreachable!()).unwrap();
        assert_eq!(skipped, SyncOutcome::BackoffSkipped);
    }

    #[test]
    fn missing_meta_file_recovers_from_revision_listing_and_debouncer_suppresses_pull_echo() {
        let dir = tempfile::tempdir().unwrap();
        let transport = MockTransport::new();
        let mut cursor_a = SyncCursor::default();
        let ctx_a = SyncContext {
            local_file: make_backup("dev-a", "dark", true),
            local_is_empty: false,
            encrypted: false,
            passphrase: None,
            max_remote: 10,
            now_ms: 1_700_000_001_000,
            manual: false,
            cursor_path: &dir.path().join("cursor-a.json"),
        };
        run_sync_cycle(&transport, &mut cursor_a, &ctx_a, &mut |_| unreachable!()).unwrap();
        // Delete meta file to simulate a server without meta.
        transport.files.lock().unwrap().remove(SYNC_META_FILE);

        let discovered = discover_remote_meta(&transport, None).unwrap().unwrap();
        assert_eq!(discovered.rev, 1);

        let t0 = Instant::now();
        let mut debouncer = SyncDebouncer::new(LOCAL_DEBOUNCE);
        assert!(debouncer.mark_dirty(t0));
        assert!(!debouncer.take_if_ready(t0 + Duration::from_secs(4)));
        assert!(debouncer.take_if_ready(t0 + Duration::from_secs(5)));

        // Suppress prevents ping-pong uploads while applying a remote pull.
        debouncer.set_suppressed(true);
        assert!(!debouncer.mark_dirty(t0 + Duration::from_secs(6)));
        debouncer.set_suppressed(false);
        assert!(!debouncer.take_if_ready(t0 + Duration::from_secs(20)));
    }
}
