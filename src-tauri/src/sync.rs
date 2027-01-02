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

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::backup::{
    self, BackupCategory, BackupDiffSummary, BackupFile, CategorySource,
    ProfileNameConflictPolicy, WebDavAccount,
};
use crate::i18n::{self, Key};
use crate::secret_store::{SecretBackend, SecretStoreStatus, WEBDAV_SYNC_PASSPHRASE_KEY};
use crate::shell::{ShellState, resolve_sync_interval_mins, resolve_sync_max_remote};

pub const SYNC_META_FILE: &str = "billow-sync-meta.json";
pub const SYNC_FILE_PREFIX: &str = "billow-sync-";
pub const SYNC_ENC_FILE_PREFIX: &str = "billow-sync-enc-";
/// Schema version for `content_hash` stored in `billow-sync-meta.json` and
/// local `sync-state.json`.
/// - `0`/`1` (legacy): `backup::canonical_content_hash` over full `BackupFile`
/// - `2`: `backup::sync_content_hash` over shared-content projection (Issue #16)
pub const SYNC_META_SCHEMA: u32 = 2;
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolution {
    KeepLocal,
    UseRemote,
    MergeByCategory {
        #[serde(default)]
        categories: BTreeMap<BackupCategory, CategorySource>,
        #[serde(default)]
        profile_conflict: ProfileNameConflictPolicy,
    },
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
    #[serde(default)]
    pub schema: u32,
    /// In-memory legacy full-backup hash captured when upgrading a schema < 2
    /// remote snapshot so upgraded clients do not misclassify an unchanged
    /// remote revision as dirty.
    #[serde(skip)]
    pub legacy_content_hash: Option<String>,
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
    /// Structured, sanitized local-vs-remote diff summary computed when the
    /// remote revision was readable at conflict detection time (R7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<BackupDiffSummary>,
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
    pub schema: u32,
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
    if let Some(mut meta) = transport.get_meta()? {
        if meta.schema < SYNC_META_SCHEMA {
            if let Some(text) = transport.get_revision(&meta.file)? {
                if let Ok(file) = backup::parse_with_passphrase(&text, passphrase) {
                    meta.legacy_content_hash = Some(backup::canonical_content_hash(&file));
                    meta.content_hash = backup::sync_content_hash(&file);
                    meta.schema = SYNC_META_SCHEMA;
                }
            }
        }
        return Ok(Some(meta));
    }
    let mut revisions = transport.list_revisions()?;
    sort_revisions_newest_first(&mut revisions);
    let Some(latest) = revisions.into_iter().next() else {
        return Ok(None);
    };
    let (content_hash, schema, legacy_content_hash) = match transport.get_revision(&latest.file)? {
        Some(text) => match backup::parse_with_passphrase(&text, passphrase) {
            Ok(file) => (
                backup::sync_content_hash(&file),
                SYNC_META_SCHEMA,
                Some(backup::canonical_content_hash(&file)),
            ),
            Err(_) => (format!("file:{}", latest.file), 0, None),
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
        schema,
        legacy_content_hash,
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
    let shared = backup::sync_shared_projection(&ctx.local_file);
    let body = backup::to_text_with_passphrase(&shared, secret)?;
    let file_name = sync_file_name(next_rev, &ctx.local_file.device, ctx.now_ms, ctx.encrypted);
    transport.put_revision(&file_name, &body)?;
    let meta = RemoteSyncMeta {
        rev: next_rev,
        file: file_name.clone(),
        content_hash: local_hash.to_string(),
        encrypted: ctx.encrypted,
        device: ctx.local_file.device.clone(),
        updated_ms: ctx.now_ms,
        schema: SYNC_META_SCHEMA,
        legacy_content_hash: None,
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
    cursor.schema = SYNC_META_SCHEMA;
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
    let remote_content_hash = backup::sync_content_hash(&parsed);
    let post_apply_local_hash = apply_remote(parsed)?;

    cursor.last_synced_rev = remote.rev;
    cursor.last_synced_file = Some(remote.file.clone());
    cursor.last_synced_local_hash = Some(post_apply_local_hash);
    cursor.last_synced_remote_hash = Some(
        if remote.content_hash.starts_with("file:") || remote.schema < SYNC_META_SCHEMA {
            remote_content_hash
        } else {
            remote.content_hash.clone()
        },
    );
    cursor.last_synced_ms = Some(ctx.now_ms);
    cursor.conflict = None;
    cursor.last_error = None;
    cursor.consecutive_failures = 0;
    cursor.next_retry_after_ms = None;
    cursor.schema = SYNC_META_SCHEMA;
    let _ = write_cursor(ctx.cursor_path, cursor);

    Ok(SyncOutcome::Pulled {
        rev: remote.rev,
        file: remote.file.clone(),
    })
}

pub(crate) fn record_failure(cursor: &mut SyncCursor, path: &Path, now_ms: u64, error: &str) {
    cursor.last_error = Some(error.to_string());
    cursor.consecutive_failures = cursor.consecutive_failures.saturating_add(1);
    let delay = backoff_delay_ms(cursor.consecutive_failures);
    cursor.next_retry_after_ms = Some(now_ms.saturating_add(delay));
    if let Err(save_error) = write_cursor(path, cursor) {
        cursor.last_error = Some(format!("{error}: {save_error}"));
    }
}

/// Downloads and parses a remote sync revision to compute a sanitized local-vs-remote
/// diff summary for conflict resolution UI (R7).
pub fn compute_conflict_diff(
    transport: &dyn SyncTransport,
    local_file: &BackupFile,
    remote_file_name: &str,
    passphrase: Option<&str>,
) -> Result<BackupDiffSummary, String> {
    let raw = transport
        .get_revision(remote_file_name)?
        .ok_or_else(|| i18n::tr(Key::WebdavUnknownBackup).to_string())?;
    let parsed = backup::parse_with_passphrase(&raw, passphrase)?;
    Ok(backup::diff_sync_backups(local_file, &parsed))
}

fn try_compute_conflict_diff(
    transport: &dyn SyncTransport,
    local_file: &BackupFile,
    remote_file_name: &str,
    passphrase: Option<&str>,
) -> Option<BackupDiffSummary> {
    compute_conflict_diff(transport, local_file, remote_file_name, passphrase).ok()
}

fn accept_matching_revision(
    cursor: &mut SyncCursor,
    path: &Path,
    now_ms: u64,
    local_hash: String,
    meta: RemoteSyncMeta,
) -> Result<(), String> {
    let next = SyncCursor {
        last_synced_rev: meta.rev,
        last_synced_file: Some(meta.file),
        last_synced_local_hash: Some(local_hash),
        last_synced_remote_hash: Some(meta.content_hash),
        last_synced_ms: Some(now_ms),
        schema: SYNC_META_SCHEMA,
        ..SyncCursor::default()
    };
    write_cursor(path, &next)?;
    *cursor = next;
    Ok(())
}

fn detect_conflict(
    transport: &dyn SyncTransport,
    cursor: &mut SyncCursor,
    ctx: &SyncContext<'_>,
    local_hash: String,
    meta: RemoteSyncMeta,
) -> Result<SyncOutcome, String> {
    let diff = try_compute_conflict_diff(
        transport,
        &ctx.local_file,
        &meta.file,
        ctx.passphrase.as_deref(),
    );
    let info = SyncConflictInfo {
        detected_ms: ctx.now_ms,
        local_hash,
        remote_rev: meta.rev,
        remote_file: meta.file,
        remote_device: meta.device,
        remote_updated_ms: meta.updated_ms,
        remote_encrypted: meta.encrypted,
        remote_hash: meta.content_hash,
        diff,
    };
    cursor.conflict = Some(info.clone());
    cursor.last_error = Some(i18n::tr(Key::SyncConflictPaused).to_string());
    cursor.consecutive_failures = 0;
    cursor.next_retry_after_ms = None;
    write_cursor(ctx.cursor_path, cursor)?;
    Ok(SyncOutcome::ConflictDetected(info))
}

/// A manual WebDAV restore is not permission to push or pull. Only a full
/// restore can use the original hash before device-specific settings were merged.
pub fn reconcile_restore(
    transport: &dyn SyncTransport,
    cursor: &mut SyncCursor,
    ctx: &SyncContext<'_>,
    full_source_hash: Option<&str>,
) -> Result<(), String> {
    let local_hash = backup::sync_content_hash(&ctx.local_file);
    if let Some(conflict) = &mut cursor.conflict {
        // Even if the server disappears now, don't offer a pre-restore merge preview.
        conflict.local_hash = local_hash.clone();
        conflict.diff = None;
    }
    let Some(meta) = discover_remote_meta(transport, ctx.passphrase.as_deref())? else {
        if cursor.conflict.is_some() {
            return Err(i18n::tr(Key::WebdavUnknownBackup).to_string());
        }
        return Ok(());
    };
    if local_hash == meta.content_hash || full_source_hash == Some(meta.content_hash.as_str()) {
        accept_matching_revision(cursor, ctx.cursor_path, ctx.now_ms, local_hash, meta)?;
    } else if cursor.conflict.is_some()
        || meta.rev != cursor.last_synced_rev
        || cursor.last_synced_remote_hash.as_deref() != Some(meta.content_hash.as_str())
    {
        detect_conflict(transport, cursor, ctx, local_hash, meta)?;
    }
    Ok(())
}

/// Runs one bidirectional sync cycle.
///
/// `apply_remote` is invoked ONLY after the remote payload has been downloaded,
/// decrypted, and fully validated as a `BackupFile`. The caller MUST capture an
/// R3 `AutoSyncPull` snapshot before applying and return the post-apply local
/// `sync_content_hash`.
pub fn run_sync_cycle(
    transport: &dyn SyncTransport,
    cursor: &mut SyncCursor,
    ctx: &SyncContext<'_>,
    apply_remote: &mut dyn FnMut(BackupFile) -> Result<String, String>,
) -> Result<SyncOutcome, String> {
    if cursor.conflict.is_some() && !ctx.manual {
        return Ok(SyncOutcome::ConflictPaused);
    }
    if !ctx.manual {
        if let Some(retry_after) = cursor.next_retry_after_ms {
            if ctx.now_ms < retry_after {
                return Ok(SyncOutcome::BackoffSkipped);
            }
        }
    }

    let local_hash = backup::sync_content_hash(&ctx.local_file);
    let remote = match discover_remote_meta(transport, ctx.passphrase.as_deref()) {
        Ok(meta) => meta,
        Err(err) => {
            record_failure(cursor, ctx.cursor_path, ctx.now_ms, &err);
            return Err(err);
        }
    };

    let outcome = match remote {
        None if cursor.conflict.is_some() => Ok(SyncOutcome::ConflictPaused),
        None => {
            let next_rev = cursor.last_synced_rev.saturating_add(1).max(1);
            upload_revision(transport, cursor, ctx, &local_hash, next_rev)
        }
        Some(meta) => {
            if local_hash == meta.content_hash {
                accept_matching_revision(cursor, ctx.cursor_path, ctx.now_ms, local_hash, meta)
                    .map(|()| SyncOutcome::UpToDate)
            } else if cursor.conflict.is_some() {
                // A manual check may recognize an already restored copy, never overwrite it.
                detect_conflict(transport, cursor, ctx, local_hash, meta)
            } else if cursor.last_synced_rev == 0 {
                if ctx.local_is_empty {
                    pull_revision(transport, cursor, ctx, &meta, apply_remote)
                } else {
                    detect_conflict(transport, cursor, ctx, local_hash, meta)
                }
            } else {
                let local_dirty = if cursor.schema < SYNC_META_SCHEMA {
                    let legacy_local_hash = backup::canonical_content_hash(&ctx.local_file);
                    cursor.last_synced_local_hash.as_deref() != Some(local_hash.as_str())
                        && cursor.last_synced_local_hash.as_deref()
                            != Some(legacy_local_hash.as_str())
                } else {
                    cursor.last_synced_local_hash.as_deref() != Some(local_hash.as_str())
                };
                let remote_matches_cursor = cursor.last_synced_remote_hash.as_deref()
                    == Some(meta.content_hash.as_str())
                    || meta.legacy_content_hash.as_deref().is_some_and(|legacy| {
                        cursor.last_synced_remote_hash.as_deref() == Some(legacy)
                    });
                let remote_dirty = meta.rev != cursor.last_synced_rev || !remote_matches_cursor;

                match (local_dirty, remote_dirty) {
                    (false, false) => {
                        cursor.last_synced_ms = Some(ctx.now_ms);
                        cursor.last_synced_local_hash = Some(local_hash);
                        cursor.last_synced_remote_hash = Some(meta.content_hash);
                        cursor.schema = SYNC_META_SCHEMA;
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
                    (true, true) => detect_conflict(transport, cursor, ctx, local_hash, meta),
                }
            }
        }
    };

    if let Err(ref err) = outcome {
        record_failure(cursor, ctx.cursor_path, ctx.now_ms, err);
    }
    outcome
}

/// Explicitly resolves a paused sync conflict by uploading local (`KeepLocal`),
/// snapshotting + pulling remote (`UseRemote`), or merging selected categories
/// from both sides (`MergeByCategory`), snapshotting + applying locally, and
/// uploading the merged result as the next revision (R7).
pub fn resolve_conflict(
    resolution: ConflictResolution,
    transport: &dyn SyncTransport,
    cursor: &mut SyncCursor,
    ctx: &SyncContext<'_>,
    apply_remote: &mut dyn FnMut(BackupFile) -> Result<String, String>,
) -> Result<SyncOutcome, String> {
    let local_hash = backup::sync_content_hash(&ctx.local_file);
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
                    schema: SYNC_META_SCHEMA,
                    legacy_content_hash: None,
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
        ConflictResolution::MergeByCategory {
            categories,
            profile_conflict,
        } => {
            let secret = resolve_upload_passphrase(ctx.encrypted, ctx.passphrase.as_deref())?;
            let target = latest_remote.or_else(|| {
                cursor.conflict.as_ref().map(|c| RemoteSyncMeta {
                    rev: c.remote_rev,
                    file: c.remote_file.clone(),
                    content_hash: c.remote_hash.clone(),
                    encrypted: c.remote_encrypted,
                    device: c.remote_device.clone(),
                    updated_ms: c.remote_updated_ms,
                    schema: SYNC_META_SCHEMA,
                    legacy_content_hash: None,
                })
            });
            let Some(meta) = target else {
                cursor.conflict = None;
                cursor.last_error = None;
                let _ = write_cursor(ctx.cursor_path, cursor);
                return Ok(SyncOutcome::UpToDate);
            };
            let raw = transport
                .get_revision(&meta.file)?
                .ok_or_else(|| i18n::tr(Key::WebdavUnknownBackup).to_string())?;
            let remote_file = backup::parse_with_passphrase(&raw, ctx.passphrase.as_deref())?;
            let local_shared = backup::sync_shared_projection(&ctx.local_file);
            let remote_shared = backup::sync_shared_projection(&remote_file);
            let mut merged = backup::merge_conflict_backups(
                &local_shared,
                &remote_shared,
                &categories,
                profile_conflict,
            );
            merged.created_ms = ctx.now_ms;

            let post_apply_local_hash = apply_remote(merged.clone())?;
            let upload_shared = backup::sync_shared_projection(&merged);
            let merged_hash = backup::canonical_content_hash(&upload_shared);
            let next_rev = meta
                .rev
                .max(cursor.last_synced_rev)
                .max(cursor.conflict.as_ref().map(|c| c.remote_rev).unwrap_or(0))
                .saturating_add(1);
            let body = backup::to_text_with_passphrase(&upload_shared, secret)?;
            let file_name = sync_file_name(next_rev, &merged.device, ctx.now_ms, ctx.encrypted);
            transport.put_revision(&file_name, &body)?;
            let new_meta = RemoteSyncMeta {
                rev: next_rev,
                file: file_name.clone(),
                content_hash: merged_hash.clone(),
                encrypted: ctx.encrypted,
                device: merged.device.clone(),
                updated_ms: ctx.now_ms,
                schema: SYNC_META_SCHEMA,
                legacy_content_hash: None,
            };
            transport.put_meta(&new_meta)?;
            let rotated = rotate_old_revisions(transport, &file_name, ctx.max_remote);

            cursor.last_synced_rev = next_rev;
            cursor.last_synced_file = Some(file_name.clone());
            cursor.last_synced_local_hash = Some(post_apply_local_hash);
            cursor.last_synced_remote_hash = Some(merged_hash);
            cursor.last_synced_ms = Some(ctx.now_ms);
            cursor.conflict = None;
            cursor.last_error = None;
            cursor.consecutive_failures = 0;
            cursor.next_retry_after_ms = None;
            cursor.schema = SYNC_META_SCHEMA;
            let _ = write_cursor(ctx.cursor_path, cursor);

            Ok(SyncOutcome::Uploaded {
                rev: next_rev,
                file: file_name,
                rotated,
            })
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
    } else if cursor.last_synced_ms.is_some() && !local_dirty {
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
        // The conflict banner already describes the pause. A subsequent
        // transport failure, however, must remain visible alongside it.
        last_error: if cursor.conflict.is_some() && cursor.consecutive_failures == 0 {
            None
        } else {
            cursor.last_error.clone()
        },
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
            Ok(backup::sync_content_hash(&file))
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
                Ok(backup::sync_content_hash(&file))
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
            diff: None,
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
    fn matching_restore_rebases_a_paused_cursor_and_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let transport = MockTransport::new();
        let mut ctx = SyncContext {
            local_file: make_backup("remote", "dark", true),
            local_is_empty: false,
            encrypted: false,
            passphrase: None,
            max_remote: 10,
            now_ms: 1_700_000_001_000,
            manual: false,
            cursor_path: &dir.path().join("remote.json"),
        };
        let mut sender = SyncCursor::default();
        run_sync_cycle(&transport, &mut sender, &ctx, &mut |_| unreachable!()).unwrap();
        let files = transport.files.lock().unwrap().clone();
        let path = cursor_path(dir.path());
        ctx.cursor_path = &path;
        ctx.local_file = make_backup("local", "light", true);
        let mut cursor = SyncCursor::default();
        run_sync_cycle(&transport, &mut cursor, &ctx, &mut |_| unreachable!()).unwrap();
        assert!(cursor.conflict.is_some());

        ctx.local_file = make_backup("local", "dark", true);
        ctx.local_file.created_ms += 5000;
        let source_hash = backup::sync_content_hash(&ctx.local_file);
        let mut old_install = read_cursor(&path);
        ctx.manual = true;
        assert_eq!(
            run_sync_cycle(&transport, &mut old_install, &ctx, &mut |_| unreachable!()).unwrap(),
            SyncOutcome::UpToDate
        );
        assert!(old_install.conflict.is_none());

        // Full cross-platform restore keeps the local tray preference without
        // altering the shared auto-sync hash; even if post-restore shared state
        // differs slightly, passing source_hash still rebases the cursor cleanly.
        ctx.local_file.shell.close_to_tray = !ctx.local_file.shell.close_to_tray;
        assert_eq!(backup::sync_content_hash(&ctx.local_file), source_hash);
        ctx.local_file.shell.palette = "ocean".into();
        let post_hash = backup::sync_content_hash(&ctx.local_file);
        assert_ne!(post_hash, source_hash);
        record_failure(&mut cursor, &path, ctx.now_ms, "offline");
        for manual in [true, false] {
            ctx.manual = manual;
            ctx.now_ms += 1000;
            reconcile_restore(&transport, &mut cursor, &ctx, Some(&source_hash)).unwrap();
            cursor = read_cursor(&path);
            assert_eq!(cursor.last_synced_rev, 1);
            assert_eq!(cursor.last_synced_file, sender.last_synced_file);
            assert_eq!(cursor.last_synced_local_hash.as_ref(), Some(&post_hash));
            assert_eq!(cursor.last_synced_remote_hash.as_ref(), Some(&source_hash));
            assert_eq!(cursor.last_synced_ms, Some(ctx.now_ms));
            assert!(cursor.conflict.is_none() && cursor.last_error.is_none());
            assert!(cursor.next_retry_after_ms.is_none());
            assert_eq!(cursor.consecutive_failures, 0);
            assert_eq!(
                run_sync_cycle(&transport, &mut cursor, &ctx, &mut |_| unreachable!()).unwrap(),
                SyncOutcome::UpToDate
            );
        }
        assert_eq!(*transport.files.lock().unwrap(), files);
    }

    #[test]
    fn partial_or_stale_restore_cannot_acknowledge_a_different_sync_head() {
        let dir = tempfile::tempdir().unwrap();
        let transport = MockTransport::new();
        let mut sender = SyncCursor::default();
        let mut remote = SyncContext {
            local_file: make_backup("remote", "light", true),
            local_is_empty: false,
            encrypted: false,
            passphrase: None,
            max_remote: 10,
            now_ms: 1_700_000_001_000,
            manual: false,
            cursor_path: &dir.path().join("remote.json"),
        };
        run_sync_cycle(&transport, &mut sender, &remote, &mut |_| unreachable!()).unwrap();
        let mut ctx = SyncContext {
            local_file: make_backup("local", "system", true),
            cursor_path: &dir.path().join("local.json"),
            passphrase: None,
            ..remote
        };
        let mut cursor = SyncCursor::default();
        reconcile_restore(&transport, &mut cursor, &ctx, None).unwrap();
        assert_eq!(cursor.conflict.as_ref().unwrap().remote_rev, 1);
        let old = remote.local_file.clone();
        remote.local_file = make_backup("remote", "dark", true);
        run_sync_cycle(&transport, &mut sender, &remote, &mut |_| unreachable!()).unwrap();
        let files = transport.files.lock().unwrap().clone();
        ctx.local_file = old;
        let stale = backup::sync_content_hash(&ctx.local_file);
        reconcile_restore(&transport, &mut cursor, &ctx, Some(&stale)).unwrap();
        let conflict = cursor.conflict.as_ref().unwrap();
        assert_eq!(conflict.remote_rev, 2);
        assert_eq!(conflict.local_hash, stale);
        assert!(conflict.diff.is_some());
        assert_eq!(cursor.last_synced_rev, 0);
        for manual in [false, true] {
            ctx.manual = manual;
            run_sync_cycle(&transport, &mut cursor, &ctx, &mut |_| unreachable!()).unwrap();
            assert!(cursor.conflict.is_some());
        }
        ctx.local_file = remote.local_file;
        *transport.fail_next.lock().unwrap() = Some("offline".into());
        assert!(reconcile_restore(&transport, &mut cursor, &ctx, None).is_err());
        assert!(cursor.conflict.as_ref().unwrap().diff.is_none());
        assert_eq!(cursor.last_synced_rev, 0);
        reconcile_restore(&transport, &mut cursor, &ctx, None).unwrap();
        assert!(cursor.conflict.is_none());
        assert_eq!(cursor.last_synced_rev, 2);
        assert_eq!(*transport.files.lock().unwrap(), files);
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

        // Manual and sync encryption are independent: compare decrypted
        // content, not the two envelopes, and never re-upload the backup.
        let manual = backup::to_encrypted_text(&ctx_a.local_file, "manual-pass").unwrap();
        let mut restored = SyncCursor::default();
        let restored_ctx = SyncContext {
            local_file: backup::parse_with_passphrase(&manual, Some("manual-pass")).unwrap(),
            passphrase: None,
            cursor_path: &dir.path().join("restored.json"),
            ..ctx_a
        };
        reconcile_restore(&transport, &mut restored, &restored_ctx, None).unwrap();
        assert_eq!(restored.last_synced_rev, 1);
        assert_eq!(restored.last_synced_remote_hash, cursor_a.last_synced_remote_hash);
        assert_eq!(transport.list_revisions().unwrap().len(), 1);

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

    #[test]
    fn conflict_carries_diff_and_merge_by_category_preserves_both_sides() {
        let dir = tempfile::tempdir().unwrap();
        let cursor_a_path = dir.path().join("cursor-a.json");
        let cursor_b_path = dir.path().join("cursor-b.json");
        let transport = MockTransport::new();

        // Both start synced at rev 1.
        let base = make_backup("dev-a", "light", true);
        let mut cursor_a = SyncCursor::default();
        let ctx_a1 = SyncContext {
            local_file: base.clone(),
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

        // Device A edits OverrideLibrary + modifies "Sub A" and uploads rev 2.
        let mut remote_v2 = make_backup("dev-a", "light", true);
        remote_v2.profiles.profiles[0].content = "mixed-port: 7892\nproxies: []\n".into();
        remote_v2
            .profiles
            .override_library
            .items
            .push(crate::override_library::OverrideItem {
                id: "ov1".into(),
                name: "Remote DNS".into(),
                content: "dns:\n  enable: true\n".into(),
                ..Default::default()
            });
        let ctx_a2 = SyncContext {
            local_file: remote_v2,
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

        // Device B edits "Sub A" differently + adds a local visual rule + changes theme.
        let mut local_v2 = make_backup("dev-b", "dark", true);
        local_v2.profiles.profiles[0].content = "mixed-port: 7895\nproxies: []\n".into();
        local_v2
            .profiles
            .visual_rules
            .rules
            .push(crate::visual_rules::VisualRule {
                id: "vr1".into(),
                rule_type: crate::visual_rules::VisualRuleType::DomainSuffix,
                value: "local.example".into(),
                policy: "DIRECT".into(),
                ..Default::default()
            });
        let ctx_b2 = SyncContext {
            local_file: local_v2,
            local_is_empty: false,
            encrypted: false,
            passphrase: None,
            max_remote: 10,
            now_ms: 1_700_000_020_000,
            manual: false,
            cursor_path: &cursor_b_path,
        };
        let detected = run_sync_cycle(&transport, &mut cursor_b, &ctx_b2, &mut |_| unreachable!()).unwrap();
        let SyncOutcome::ConflictDetected(info) = detected else {
            panic!("expected conflict");
        };
        let diff = info.diff.expect("conflict must include structured diff summary");
        assert!(diff.has_changes);
        let prof_diff = diff
            .categories
            .iter()
            .find(|c| c.category == BackupCategory::Profiles)
            .unwrap();
        assert_eq!(prof_diff.name_conflicts, vec!["Sub A"]);
        let ov_diff = diff
            .categories
            .iter()
            .find(|c| c.category == BackupCategory::OverrideLibrary)
            .unwrap();
        assert_eq!(ov_diff.added, vec!["Remote DNS"]);

        // Resolve via MergeByCategory: take remote OverrideLibrary, merge remote Profiles with KeepCopy,
        // keep local VisualRules & AppSettings.
        let mut choices = BTreeMap::new();
        choices.insert(BackupCategory::Profiles, CategorySource::Remote);
        choices.insert(BackupCategory::OverrideLibrary, CategorySource::Remote);
        choices.insert(BackupCategory::VisualRules, CategorySource::Local);
        choices.insert(BackupCategory::AppSettings, CategorySource::Local);
        let mut applied_file: Option<BackupFile> = None;
        let outcome = resolve_conflict(
            ConflictResolution::MergeByCategory {
                categories: choices,
                profile_conflict: ProfileNameConflictPolicy::KeepCopy,
            },
            &transport,
            &mut cursor_b,
            &ctx_b2,
            &mut |merged| {
                applied_file = Some(merged.clone());
                Ok(backup::sync_content_hash(&merged))
            },
        )
        .unwrap();
        assert!(matches!(outcome, SyncOutcome::Uploaded { rev: 3, .. }));
        assert!(cursor_b.conflict.is_none());
        assert_eq!(cursor_b.last_synced_rev, 3);

        let merged = applied_file.expect("apply_remote must be called with merged backup");
        assert_eq!(merged.profiles.profiles.len(), 2);
        assert_eq!(merged.profiles.profiles[0].name, "Sub A");
        assert_eq!(merged.profiles.profiles[1].name, "Sub A (copy)");
        assert_eq!(merged.profiles.override_library.items[0].name, "Remote DNS");
        assert_eq!(merged.profiles.visual_rules.rules[0].value, "local.example");
        assert_eq!(merged.shell.theme, "dark");

        // Backward-compatible serde representations for ConflictResolution and legacy SyncConflictInfo.
        assert_eq!(
            serde_json::from_str::<ConflictResolution>("\"keep_local\"").unwrap(),
            ConflictResolution::KeepLocal
        );
        assert_eq!(
            serde_json::from_str::<ConflictResolution>("\"use_remote\"").unwrap(),
            ConflictResolution::UseRemote
        );
        let legacy_conflict_json = r#"{
            "detected_ms": 1,
            "local_hash": "a",
            "remote_rev": 2,
            "remote_file": "f.json",
            "remote_device": "pc",
            "remote_updated_ms": 3,
            "remote_encrypted": false,
            "remote_hash": "b"
        }"#;
        let legacy: SyncConflictInfo = serde_json::from_str(legacy_conflict_json).unwrap();
        assert!(legacy.diff.is_none());

        // Negative case: encrypted MergeByCategory with wrong passphrase fails cleanly
        // without touching local state or clearing the conflict.
        let enc_transport = MockTransport::new();
        let mut cursor_enc_a = SyncCursor::default();
        let enc_ctx_a = SyncContext {
            local_file: make_backup("dev-a", "dark", true),
            local_is_empty: false,
            encrypted: true,
            passphrase: Some("good-secret".into()),
            max_remote: 10,
            now_ms: 1_700_000_001_000,
            manual: true,
            cursor_path: &dir.path().join("cursor-enc-a.json"),
        };
        run_sync_cycle(&enc_transport, &mut cursor_enc_a, &enc_ctx_a, &mut |_| unreachable!()).unwrap();

        let mut cursor_enc_b = SyncCursor::default();
        let enc_ctx_b_wrong = SyncContext {
            local_file: make_backup("dev-b", "light", true),
            local_is_empty: false,
            encrypted: true,
            passphrase: Some("bad-secret".into()),
            max_remote: 10,
            now_ms: 1_700_000_002_000,
            manual: true,
            cursor_path: &dir.path().join("cursor-enc-b.json"),
        };
        let enc_conflict = run_sync_cycle(&enc_transport, &mut cursor_enc_b, &enc_ctx_b_wrong, &mut |_| unreachable!()).unwrap();
        assert!(matches!(enc_conflict, SyncOutcome::ConflictDetected(ref c) if c.diff.is_none()));
        let mut touched_local = false;
        let err = resolve_conflict(
            ConflictResolution::MergeByCategory {
                categories: BTreeMap::from([(BackupCategory::AppSettings, CategorySource::Remote)]),
                profile_conflict: ProfileNameConflictPolicy::Overwrite,
            },
            &enc_transport,
            &mut cursor_enc_b,
            &enc_ctx_b_wrong,
            &mut |_| {
                touched_local = true;
                Ok(String::new())
            },
        );
        assert!(err.is_err());
        assert!(!touched_local, "wrong passphrase must not mutate local state");
        assert!(cursor_enc_b.conflict.is_some(), "conflict must stay active after failed merge");
    }

    #[test]
    fn issue_16_device_local_changes_never_overwrite_other_devices_or_cause_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let cursor_a_path = dir.path().join("a.json");
        let cursor_b_path = dir.path().join("b.json");
        let transport = MockTransport::new();

        // Start with two subscriptions and one override on both devices.
        let mut base = make_backup("dev-a", "light", true);
        let mut sub_b = base.profiles.profiles[0].clone();
        sub_b.id = "p2".into();
        sub_b.name = "Sub B".into();
        sub_b.source = "https://example.com/sub-b".into();
        base.profiles.profiles.push(sub_b);
        base.profiles.override_library.items.push(
            crate::override_library::OverrideItem {
                id: "ov1".into(),
                name: "Shared DNS".into(),
                content: "dns:\n  enable: true\n".into(),
                enabled: false,
                global: false,
                ..Default::default()
            },
        );

        let mut cursor_a = SyncCursor::default();
        let ctx_a1 = SyncContext {
            local_file: base.clone(),
            local_is_empty: false,
            encrypted: false,
            passphrase: None,
            max_remote: 10,
            now_ms: 1_700_000_001_000,
            manual: false,
            cursor_path: &cursor_a_path,
        };
        assert!(matches!(
            run_sync_cycle(&transport, &mut cursor_a, &ctx_a1, &mut |_| unreachable!()).unwrap(),
            SyncOutcome::Uploaded { rev: 1, .. }
        ));

        let mut local_b = base.clone();
        local_b.device = "dev-b".into();
        local_b.profiles.active_id = Some("p2".into());
        local_b.profiles.profiles[1]
            .selected
            .insert("Proxy".into(), "JP-01".into());
        let mut cursor_b = SyncCursor::default();
        let ctx_b1 = SyncContext {
            local_file: local_b.clone(),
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

        // Scenario 1 & 2: Device A switches active subscription, turns on global
        // override, changes node selection & TUN -> must NOT upload a new revision.
        let mut local_a = base.clone();
        local_a.profiles.active_id = Some("p2".into());
        local_a.profiles.tun_wanted = true;
        local_a.profiles.profiles[1]
            .selected
            .insert("Proxy".into(), "US-01".into());
        local_a.profiles.override_library.items[0].enabled = true;
        local_a.profiles.override_library.items[0].global = true;
        let ctx_a2 = SyncContext {
            local_file: local_a.clone(),
            local_is_empty: false,
            encrypted: false,
            passphrase: None,
            max_remote: 10,
            now_ms: 1_700_000_003_000,
            manual: false,
            cursor_path: &cursor_a_path,
        };
        assert_eq!(
            run_sync_cycle(&transport, &mut cursor_a, &ctx_a2, &mut |_| unreachable!()).unwrap(),
            SyncOutcome::UpToDate
        );
        assert_eq!(cursor_a.last_synced_rev, 1);

        // Scenario 3: Device A edits shared override content (uploads rev 2) while
        // Device B switches its local node selection -> ZERO conflict, Device B
        // pulls rev 2 cleanly and keeps its active subscription, node & override off.
        local_a.profiles.override_library.items[0].content =
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n".into();
        let ctx_a3 = SyncContext {
            local_file: local_a,
            local_is_empty: false,
            encrypted: false,
            passphrase: None,
            max_remote: 10,
            now_ms: 1_700_000_010_000,
            manual: false,
            cursor_path: &cursor_a_path,
        };
        assert!(matches!(
            run_sync_cycle(&transport, &mut cursor_a, &ctx_a3, &mut |_| unreachable!()).unwrap(),
            SyncOutcome::Uploaded { rev: 2, .. }
        ));

        local_b.profiles.profiles[1]
            .selected
            .insert("Proxy".into(), "SG-02".into());
        let ctx_b2 = SyncContext {
            local_file: local_b.clone(),
            local_is_empty: false,
            encrypted: false,
            passphrase: None,
            max_remote: 10,
            now_ms: 1_700_000_020_000,
            manual: false,
            cursor_path: &cursor_b_path,
        };
        let mut merged_b: Option<BackupFile> = None;
        let pull = run_sync_cycle(&transport, &mut cursor_b, &ctx_b2, &mut |remote| {
            let res = backup::merge_remote_sync(
                &remote,
                &local_b.profiles,
                &ShellState::default(),
                "windows",
            );
            let hash = backup::sync_content_hash(&res.merged);
            merged_b = Some(res.merged);
            Ok(hash)
        })
        .unwrap();
        assert!(matches!(pull, SyncOutcome::Pulled { rev: 2, .. }));
        assert!(cursor_b.conflict.is_none());
        let merged_b = merged_b.unwrap();
        assert_eq!(merged_b.profiles.active_id.as_deref(), Some("p2"));
        assert_eq!(
            merged_b.profiles.profiles[1].selected.get("Proxy").map(String::as_str),
            Some("SG-02")
        );
        assert!(!merged_b.profiles.override_library.items[0].enabled);
        assert!(!merged_b.profiles.override_library.items[0].global);
        assert!(merged_b.profiles.override_library.items[0]
            .content
            .contains("fake-ip"));
    }

    #[test]
    fn legacy_schema_remote_meta_upgrades_cleanly_without_false_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let transport = MockTransport::new();

        // Simulate a legacy (pre-Issue #16) remote revision with schema = 0
        // and canonical_content_hash over the full BackupFile.
        let mut legacy_remote = make_backup("old-dev", "light", true);
        legacy_remote.profiles.active_id = Some("p1".into());
        legacy_remote.profiles.settings.mixed_port = Some(17890);
        let legacy_hash = backup::canonical_content_hash(&legacy_remote);
        let file_name = sync_file_name(3, "old-dev", 1_700_000_000_000, false);
        transport
            .put_revision(&file_name, &backup::to_text(&legacy_remote).unwrap())
            .unwrap();
        transport
            .put_meta(&RemoteSyncMeta {
                rev: 3,
                file: file_name.clone(),
                content_hash: legacy_hash.clone(),
                encrypted: false,
                device: "old-dev".into(),
                updated_ms: 1_700_000_000_000,
                schema: 0,
                legacy_content_hash: None,
            })
            .unwrap();

        // Upgraded client has same shared content, different local mixed_port,
        // and a legacy cursor pointing at rev 3.
        let mut local = make_backup("new-dev", "light", true);
        local.profiles.settings.mixed_port = Some(7890);
        let mut cursor = SyncCursor {
            last_synced_rev: 3,
            last_synced_file: Some(file_name.clone()),
            last_synced_local_hash: Some(legacy_hash.clone()),
            last_synced_remote_hash: Some(legacy_hash),
            last_synced_ms: Some(1_700_000_000_000),
            schema: 0,
            ..SyncCursor::default()
        };
        let cursor_file = dir.path().join("upgraded.json");
        let ctx_same = SyncContext {
            local_file: local.clone(),
            local_is_empty: false,
            encrypted: false,
            passphrase: None,
            max_remote: 10,
            now_ms: 1_700_000_010_000,
            manual: false,
            cursor_path: &cursor_file,
        };
        assert_eq!(
            run_sync_cycle(&transport, &mut cursor, &ctx_same, &mut |_| unreachable!()).unwrap(),
            SyncOutcome::UpToDate
        );
        assert_eq!(cursor.schema, SYNC_META_SCHEMA);

        // Now test upgraded client making a local shared edit against legacy remote rev 3.
        let mut cursor2 = SyncCursor {
            last_synced_rev: 3,
            last_synced_file: Some(file_name),
            last_synced_local_hash: Some(backup::canonical_content_hash(&legacy_remote)),
            last_synced_remote_hash: Some(backup::canonical_content_hash(&legacy_remote)),
            last_synced_ms: Some(1_700_000_000_000),
            schema: 0,
            ..SyncCursor::default()
        };
        local.shell.theme = "dark".into();
        let ctx_edit = SyncContext {
            local_file: local,
            local_is_empty: false,
            encrypted: false,
            passphrase: None,
            max_remote: 10,
            now_ms: 1_700_000_020_000,
            manual: false,
            cursor_path: &dir.path().join("upgraded2.json"),
        };
        let uploaded = run_sync_cycle(&transport, &mut cursor2, &ctx_edit, &mut |_| unreachable!()).unwrap();
        assert!(matches!(uploaded, SyncOutcome::Uploaded { rev: 4, .. }));
        assert_eq!(transport.get_meta().unwrap().unwrap().schema, SYNC_META_SCHEMA);
    }
}
