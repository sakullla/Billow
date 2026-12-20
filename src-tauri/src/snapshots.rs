//! Bounded local configuration snapshots and reversible rollback (R3).
//!
//! Stored independently under `<app_data_dir>/snapshots/` (`index.json` plus
//! one `<id>.json` per snapshot) and strictly excluded from `profiles.json`,
//! `BackupFile`, and WebDAV sync.

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::i18n::{self, Key};
use crate::override_library::{OverrideLibraryState, sha256_hex};
use crate::profile::ProfileBackup;
use crate::visual_rules::{VisualRule, VisualRulesState};

pub const MAX_PROFILE_SNAPSHOTS: usize = 15;
pub const MAX_WORKSPACE_SNAPSHOTS: usize = 10;
pub const MAX_TOTAL_BYTES: u64 = 32 * 1024 * 1024;

const INDEX_FILE: &str = "index.json";
static ID_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotTrigger {
    SubscriptionUpdate,
    YamlEdit,
    OverrideSave,
    VisualRulesSave,
    AutoSyncPull,
    ManualRollback,
    ManualCheckpoint,
}

impl SnapshotTrigger {
    pub fn is_manual_checkpoint(self) -> bool {
        matches!(self, Self::ManualCheckpoint)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SnapshotScope {
    Profile {
        profile_id: String,
        profile_name: String,
    },
    Workspace,
}

impl SnapshotScope {
    pub fn key(&self) -> String {
        match self {
            Self::Profile { profile_id, .. } => format!("profile:{profile_id}"),
            Self::Workspace => "workspace".to_string(),
        }
    }

    pub fn matches_filter(&self, filter: Option<&str>) -> bool {
        let Some(filter) = filter.map(str::trim).filter(|s| !s.is_empty()) else {
            return true;
        };
        match self {
            Self::Profile { profile_id, .. } => {
                filter == profile_id || filter == format!("profile:{profile_id}")
            }
            Self::Workspace => filter == "workspace",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub id: String,
    pub created_ms: u64,
    pub trigger: SnapshotTrigger,
    pub scope: SnapshotScope,
    pub content_sha256: String,
    pub byte_size: u64,
    #[serde(default)]
    pub proxy_count: usize,
    #[serde(default)]
    pub rule_count: usize,
    #[serde(default)]
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SnapshotPayload {
    Profile {
        profile_id: String,
        profile_name: String,
        content: String,
        #[serde(default)]
        override_text: String,
        #[serde(default)]
        applied_override: String,
        #[serde(default)]
        override_ids: Vec<String>,
        #[serde(default)]
        profile_visual_rules: Vec<VisualRule>,
    },
    RulesAndOverrides {
        #[serde(default)]
        override_library: OverrideLibraryState,
        #[serde(default)]
        visual_rules: VisualRulesState,
        #[serde(default)]
        profile_override_ids: BTreeMap<String, Vec<String>>,
    },
    WorkspaceBackup {
        backup: ProfileBackup,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotDiffView {
    pub meta: SnapshotMeta,
    pub snapshot_text: String,
    pub current_text: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SnapshotIndex {
    #[serde(default)]
    entries: Vec<SnapshotMeta>,
}

#[derive(Debug, Clone)]
pub struct SnapshotStore {
    dir: PathBuf,
    max_per_profile: usize,
    max_workspace: usize,
    max_total_bytes: u64,
}

impl SnapshotStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self::with_limits(
            dir,
            MAX_PROFILE_SNAPSHOTS,
            MAX_WORKSPACE_SNAPSHOTS,
            MAX_TOTAL_BYTES,
        )
    }

    pub fn with_limits(
        dir: impl Into<PathBuf>,
        max_per_profile: usize,
        max_workspace: usize,
        max_total_bytes: u64,
    ) -> Self {
        Self {
            dir: dir.into(),
            max_per_profile: max_per_profile.max(1),
            max_workspace: max_workspace.max(1),
            max_total_bytes: max_total_bytes.max(1024),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn list(&self, filter: Option<&str>) -> Vec<SnapshotMeta> {
        let mut entries = self.read_index().entries;
        entries.retain(|meta| meta.scope.matches_filter(filter));
        entries.sort_by(|a, b| b.created_ms.cmp(&a.created_ms).then_with(|| b.id.cmp(&a.id)));
        entries
    }

    pub fn get_meta(&self, id: &str) -> Option<SnapshotMeta> {
        let id = id.trim();
        self.read_index()
            .entries
            .into_iter()
            .find(|entry| entry.id == id)
    }

    /// Captures a new snapshot unless the latest snapshot in the same scope has
    /// the exact same SHA-256 content digest. Enforces per-profile, workspace,
    /// and total byte limits by evicting the oldest snapshots.
    pub fn capture(
        &self,
        trigger: SnapshotTrigger,
        scope: SnapshotScope,
        payload: &SnapshotPayload,
        proxy_count: usize,
        rule_count: usize,
        summary: String,
    ) -> Result<Option<SnapshotMeta>, String> {
        let bytes = serde_json::to_vec(payload).map_err(|err| err.to_string())?;
        let byte_size = bytes.len() as u64;
        if byte_size > self.max_total_bytes {
            return Err(format!(
                "单条快照体积（{} B）超过总上限（{} B）",
                byte_size, self.max_total_bytes
            ));
        }
        let digest = sha256_hex(&bytes);
        let scope_key = scope.key();

        let mut index = self.read_index();
        index.entries.sort_by(|a, b| {
            b.created_ms
                .cmp(&a.created_ms)
                .then_with(|| b.id.cmp(&a.id))
        });

        // Deduplicate against the newest snapshot in the same scope, except for
        // explicit manual checkpoints which users can create with custom notes
        // even when the underlying content has not changed yet.
        if !trigger.is_manual_checkpoint() {
            if let Some(latest) = index
                .entries
                .iter()
                .find(|entry| entry.scope.key() == scope_key)
            {
                if latest.content_sha256 == digest {
                    return Ok(None);
                }
            }
        }

        fs::create_dir_all(&self.dir).map_err(|err| err.to_string())?;
        let created_ms = now_ms();
        let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
        let id = format!("snap-{created_ms}-{seq:04}");
        let payload_path = self.payload_path(&id);
        atomic_write(&payload_path, &bytes)?;

        let meta = SnapshotMeta {
            id,
            created_ms,
            trigger,
            scope,
            content_sha256: digest,
            byte_size,
            proxy_count,
            rule_count,
            summary,
        };
        let new_id = meta.id.clone();
        index.entries.insert(0, meta.clone());

        let evicted = self.enforce_limits(&mut index.entries, Some(&new_id));
        if let Err(err) = self.write_index(&index) {
            let _ = fs::remove_file(&payload_path);
            return Err(err);
        }
        for evicted_id in evicted {
            let _ = fs::remove_file(self.payload_path(&evicted_id));
        }

        Ok(Some(meta))
    }

    /// Loads and integrity-checks a snapshot payload against its recorded SHA-256.
    pub fn load_payload(&self, id: &str) -> Result<(SnapshotMeta, SnapshotPayload), String> {
        let id = id.trim();
        let meta = self
            .get_meta(id)
            .ok_or_else(|| i18n::tr(Key::SnapshotMissing).to_string())?;
        let bytes = fs::read(self.payload_path(&meta.id))
            .map_err(|_| i18n::tr(Key::SnapshotCorrupt).to_string())?;
        if sha256_hex(&bytes) != meta.content_sha256 {
            return Err(i18n::tr(Key::SnapshotCorrupt).to_string());
        }
        let payload: SnapshotPayload = serde_json::from_slice(&bytes)
            .map_err(|_| i18n::tr(Key::SnapshotCorrupt).to_string())?;
        Ok((meta, payload))
    }

    pub fn delete(&self, id: &str) -> Result<bool, String> {
        let id = id.trim();
        let mut index = self.read_index();
        let before = index.entries.len();
        index.entries.retain(|entry| entry.id != id);
        if index.entries.len() == before {
            return Ok(false);
        }
        self.write_index(&index)?;
        let _ = fs::remove_file(self.payload_path(id));
        Ok(true)
    }

    pub fn clear(&self, filter: Option<&str>) -> Result<usize, String> {
        let mut index = self.read_index();
        let mut removed_ids = Vec::new();
        index.entries.retain(|entry| {
            if entry.scope.matches_filter(filter) {
                removed_ids.push(entry.id.clone());
                false
            } else {
                true
            }
        });
        if removed_ids.is_empty() {
            return Ok(0);
        }
        self.write_index(&index)?;
        for id in &removed_ids {
            let _ = fs::remove_file(self.payload_path(id));
        }
        Ok(removed_ids.len())
    }

    fn enforce_limits(&self, entries: &mut Vec<SnapshotMeta>, protected_id: Option<&str>) -> Vec<String> {
        // Keep newest first.
        entries.sort_by(|a, b| b.created_ms.cmp(&a.created_ms).then_with(|| b.id.cmp(&a.id)));
        let mut evicted = Vec::new();
        let is_protected = |entry: &SnapshotMeta| protected_id == Some(entry.id.as_str());

        // 1. Per-scope count limits: 15 per profile, 10 for workspace.
        // Prefer evicting the oldest non-manual snapshot in each over-limit scope
        // before touching manual checkpoints.
        let mut scopes: HashMap<String, usize> = HashMap::new();
        for entry in entries.iter() {
            let limit = match entry.scope {
                SnapshotScope::Profile { .. } => self.max_per_profile,
                SnapshotScope::Workspace => self.max_workspace,
            };
            scopes.entry(entry.scope.key()).or_insert(limit);
        }
        for (scope_key, limit) in scopes {
            loop {
                let count = entries
                    .iter()
                    .filter(|entry| entry.scope.key() == scope_key)
                    .count();
                if count <= limit {
                    break;
                }
                let victim = entries
                    .iter()
                    .rposition(|entry| {
                        entry.scope.key() == scope_key
                            && !is_protected(entry)
                            && !entry.trigger.is_manual_checkpoint()
                    })
                    .or_else(|| {
                        entries
                            .iter()
                            .rposition(|entry| entry.scope.key() == scope_key && !is_protected(entry))
                    })
                    .or_else(|| entries.iter().rposition(|entry| entry.scope.key() == scope_key));
                let Some(idx) = victim else {
                    break;
                };
                let removed = entries.remove(idx);
                evicted.push(removed.id);
            }
        }

        // 2. Global byte cap (32 MiB): evict globally oldest automatic entries first,
        // falling back to oldest manual checkpoints only when needed to honor the cap.
        let mut total_bytes: u64 = entries.iter().map(|entry| entry.byte_size).sum();
        while total_bytes > self.max_total_bytes && entries.len() > 1 {
            let victim = entries
                .iter()
                .rposition(|entry| !is_protected(entry) && !entry.trigger.is_manual_checkpoint())
                .or_else(|| entries.iter().rposition(|entry| !is_protected(entry)))
                .unwrap_or(entries.len() - 1);
            let removed = entries.remove(victim);
            total_bytes = total_bytes.saturating_sub(removed.byte_size);
            evicted.push(removed.id);
        }

        evicted
    }

    fn index_path(&self) -> PathBuf {
        self.dir.join(INDEX_FILE)
    }

    fn payload_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn read_index(&self) -> SnapshotIndex {
        let Ok(text) = fs::read_to_string(self.index_path()) else {
            return SnapshotIndex::default();
        };
        serde_json::from_str::<SnapshotIndex>(&text).unwrap_or_default()
    }

    fn write_index(&self, index: &SnapshotIndex) -> Result<(), String> {
        fs::create_dir_all(&self.dir).map_err(|err| err.to_string())?;
        let bytes = serde_json::to_vec_pretty(index).map_err(|err| err.to_string())?;
        atomic_write(&self.index_path(), &bytes)
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let temp = path.with_extension("json.tmp");
    if let Err(err) = fs::write(&temp, bytes).and_then(|()| fs::rename(&temp, path)) {
        let _ = fs::remove_file(&temp);
        return Err(err.to_string());
    }
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Renders a deterministic, human-readable diff view for a profile snapshot.
pub fn render_profile_diff_text(
    content: &str,
    override_text: &str,
    override_ids: &[String],
    profile_visual_rules: &[VisualRule],
) -> String {
    let mut out = String::new();
    out.push_str(content.trim_end());
    out.push('\n');
    if !override_ids.is_empty() {
        out.push_str("\n# --- override-library-ids ---\n");
        for id in override_ids {
            out.push_str("- ");
            out.push_str(id);
            out.push('\n');
        }
    }
    if !override_text.trim().is_empty() {
        out.push_str("\n# --- profile-override ---\n");
        out.push_str(override_text.trim_end());
        out.push('\n');
    }
    if !profile_visual_rules.is_empty() {
        out.push_str("\n# --- profile-visual-rules ---\n");
        for rule in profile_visual_rules {
            let state = if rule.enabled { "on" } else { "off" };
            out.push_str(&format!("[{state}] {}\n", rule.format_rule_line()));
        }
    }
    out
}

/// Renders a deterministic diff view for workspace override-library & visual-rules snapshots.
pub fn render_rules_and_overrides_diff_text(
    library: &OverrideLibraryState,
    visual_rules: &VisualRulesState,
    profile_override_ids: &BTreeMap<String, Vec<String>>,
) -> String {
    let mut out = String::new();
    out.push_str("# --- override-library ---\n");
    for item in &library.items {
        let scope = if item.global { "global" } else { "profile" };
        let state = if item.enabled { "on" } else { "off" };
        out.push_str(&format!(
            "## {} ({}) [{} / {}]\n",
            item.name, item.id, scope, state
        ));
        if !item.url.is_empty() {
            out.push_str(&format!("# url: {}\n", item.url));
        }
        out.push_str(item.content.trim_end());
        out.push_str("\n\n");
    }
    if !profile_override_ids.is_empty() {
        out.push_str("# --- profile-override-links ---\n");
        for (pid, ids) in profile_override_ids {
            out.push_str(&format!("{pid}: [{}]\n", ids.join(", ")));
        }
        out.push('\n');
    }
    out.push_str("# --- visual-rules ---\n");
    for rule in &visual_rules.rules {
        let state = if rule.enabled { "on" } else { "off" };
        let scope = match &rule.scope {
            crate::visual_rules::VisualRuleScope::Global => "global".to_string(),
            crate::visual_rules::VisualRuleScope::Profile { profile_id } => {
                format!("profile:{profile_id}")
            }
        };
        out.push_str(&format!(
            "[{state}][{scope}] {}\n",
            rule.format_rule_line()
        ));
    }
    out
}

/// Renders a deterministic summary text for full workspace backup snapshots.
pub fn render_workspace_backup_diff_text(backup: &ProfileBackup) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# active_id: {}\n# profiles: {}\n\n",
        backup.active_id.as_deref().unwrap_or("(none)"),
        backup.profiles.len()
    ));
    for profile in &backup.profiles {
        out.push_str(&format!(
            "## profile {} ({}) [{} bytes]\n",
            profile.name,
            profile.id,
            profile.content.len()
        ));
        out.push_str(&format!(
            "source: {}\noverride_ids: [{}]\n",
            profile.source,
            profile.override_ids.join(", ")
        ));
        if !profile.override_text.trim().is_empty() {
            out.push_str("override:\n");
            out.push_str(profile.override_text.trim_end());
            out.push('\n');
        }
        out.push('\n');
    }
    out.push_str(&render_rules_and_overrides_diff_text(
        &backup.override_library,
        &backup.visual_rules,
        &BTreeMap::new(),
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_snapshots_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("billow-snap-{name}-{}-{nanos}", std::process::id()))
    }

    fn profile_payload(id: &str, body: &str) -> SnapshotPayload {
        SnapshotPayload::Profile {
            profile_id: id.into(),
            profile_name: format!("Profile {id}"),
            content: body.into(),
            override_text: String::new(),
            applied_override: String::new(),
            override_ids: Vec::new(),
            profile_visual_rules: Vec::new(),
        }
    }

    #[test]
    fn deduplicates_identical_consecutive_snapshots_and_round_trips() {
        let dir = temp_snapshots_dir("dedup");
        let store = SnapshotStore::new(&dir);
        let scope = SnapshotScope::Profile {
            profile_id: "p1".into(),
            profile_name: "Demo".into(),
        };
        let p1 = profile_payload("p1", "mixed-port: 7890\n");

        let first = store
            .capture(
                SnapshotTrigger::YamlEdit,
                scope.clone(),
                &p1,
                3,
                10,
                "first".into(),
            )
            .unwrap()
            .expect("first snapshot saved");
        let dup = store
            .capture(
                SnapshotTrigger::YamlEdit,
                scope.clone(),
                &p1,
                3,
                10,
                "duplicate".into(),
            )
            .unwrap();
        assert!(dup.is_none(), "identical payload must be skipped");

        let p2 = profile_payload("p1", "mixed-port: 7891\n");
        let second = store
            .capture(
                SnapshotTrigger::SubscriptionUpdate,
                scope.clone(),
                &p2,
                4,
                12,
                "second".into(),
            )
            .unwrap()
            .expect("changed payload saved");

        let listed = store.list(Some("p1"));
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].id, second.id);
        assert_eq!(listed[1].id, first.id);

        let (meta, loaded) = store.load_payload(&first.id).unwrap();
        assert_eq!(meta.id, first.id);
        assert_eq!(loaded, p1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforces_profile_15_workspace_10_and_total_byte_limits() {
        assert_eq!(MAX_PROFILE_SNAPSHOTS, 15);
        assert_eq!(MAX_WORKSPACE_SNAPSHOTS, 10);
        assert_eq!(MAX_TOTAL_BYTES, 32 * 1024 * 1024);

        let dir = temp_snapshots_dir("limits");
        let store = SnapshotStore::new(&dir);
        let scope = SnapshotScope::Profile {
            profile_id: "p1".into(),
            profile_name: "Demo".into(),
        };
        for i in 0..20 {
            let payload = profile_payload("p1", &format!("mixed-port: {}\n", 7000 + i));
            store
                .capture(
                    SnapshotTrigger::SubscriptionUpdate,
                    scope.clone(),
                    &payload,
                    1,
                    1,
                    format!("v{i}"),
                )
                .unwrap();
        }
        assert_eq!(store.list(Some("p1")).len(), 15);

        for i in 0..14 {
            let mut lib = OverrideLibraryState::default();
            lib.items.push(crate::override_library::OverrideItem {
                id: format!("ov{i}"),
                name: format!("Item {i}"),
                content: format!("mixed-port: {}\n", 8000 + i),
                ..Default::default()
            });
            let payload = SnapshotPayload::RulesAndOverrides {
                override_library: lib,
                visual_rules: VisualRulesState::default(),
                profile_override_ids: BTreeMap::new(),
            };
            store
                .capture(
                    SnapshotTrigger::OverrideSave,
                    SnapshotScope::Workspace,
                    &payload,
                    0,
                    0,
                    format!("ws{i}"),
                )
                .unwrap();
        }
        assert_eq!(store.list(Some("workspace")).len(), 10);

        // Small total byte budget evicts oldest entries across scopes.
        let dir2 = temp_snapshots_dir("bytes");
        let tight = SnapshotStore::with_limits(&dir2, 15, 10, 4096);
        for i in 0..8 {
            let payload = profile_payload("p1", &format!("# {i}\n{}", "a".repeat(1200)));
            tight
                .capture(
                    SnapshotTrigger::YamlEdit,
                    scope.clone(),
                    &payload,
                    1,
                    1,
                    format!("big{i}"),
                )
                .unwrap();
        }
        let remaining = tight.list(None);
        let total: u64 = remaining.iter().map(|m| m.byte_size).sum();
        assert!(total <= 4096, "total bytes {total} must stay within 4096");
        assert!(remaining.len() < 8);

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn corrupt_snapshot_file_is_rejected_and_delete_clear_work() {
        let dir = temp_snapshots_dir("corrupt");
        let store = SnapshotStore::new(&dir);
        let scope = SnapshotScope::Profile {
            profile_id: "p1".into(),
            profile_name: "Demo".into(),
        };
        let meta = store
            .capture(
                SnapshotTrigger::YamlEdit,
                scope,
                &profile_payload("p1", "mixed-port: 7890\n"),
                1,
                1,
                "ok".into(),
            )
            .unwrap()
            .unwrap();

        // Tamper with payload file -> SHA-256 mismatch must be detected.
        fs::write(dir.join(format!("{}.json", meta.id)), b"{corrupt").unwrap();
        assert!(store.load_payload(&meta.id).is_err());

        assert!(store.delete(&meta.id).unwrap());
        assert!(!store.delete(&meta.id).unwrap());
        assert!(store.list(None).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn manual_checkpoint_allows_same_content_and_survives_automatic_eviction() {
        let dir = temp_snapshots_dir("manual-checkpoint");
        let store = SnapshotStore::with_limits(&dir, 4, 3, MAX_TOTAL_BYTES);
        let scope = SnapshotScope::Profile {
            profile_id: "p1".into(),
            profile_name: "Demo".into(),
        };
        let payload = profile_payload("p1", "mixed-port: 7890\n");

        // Automatic snapshot first, then manual checkpoint with identical content & note.
        let auto0 = store
            .capture(
                SnapshotTrigger::YamlEdit,
                scope.clone(),
                &payload,
                1,
                1,
                "auto0".into(),
            )
            .unwrap()
            .expect("initial auto saved");
        let cp1 = store
            .capture(
                SnapshotTrigger::ManualCheckpoint,
                scope.clone(),
                &payload,
                1,
                1,
                "before editing rules".into(),
            )
            .unwrap()
            .expect("manual checkpoint allowed for identical content");
        assert_eq!(cp1.trigger, SnapshotTrigger::ManualCheckpoint);
        assert_eq!(cp1.summary, "before editing rules");

        // Second manual checkpoint with identical content is also allowed.
        let cp2 = store
            .capture(
                SnapshotTrigger::ManualCheckpoint,
                scope.clone(),
                &payload,
                1,
                1,
                "second checkpoint".into(),
            )
            .unwrap()
            .expect("second manual checkpoint allowed");
        assert_ne!(cp1.id, cp2.id);

        // Push 4 more automatic snapshots -> cap of 4 must evict older auto snapshots first
        // while keeping both manual checkpoints.
        for i in 1..=4 {
            let changed = profile_payload("p1", &format!("mixed-port: {}\n", 7890 + i));
            store
                .capture(
                    SnapshotTrigger::SubscriptionUpdate,
                    scope.clone(),
                    &changed,
                    1,
                    1,
                    format!("auto{i}"),
                )
                .unwrap();
        }

        let listed = store.list(Some("p1"));
        assert_eq!(listed.len(), 4);
        assert!(listed.iter().any(|m| m.id == cp1.id), "cp1 must survive automatic eviction");
        assert!(listed.iter().any(|m| m.id == cp2.id), "cp2 must survive automatic eviction");
        assert!(!listed.iter().any(|m| m.id == auto0.id), "oldest auto must be evicted");

        // Adding manual checkpoints past the cap still enforces the cap (evicts oldest manual).
        for i in 0..4 {
            let changed = profile_payload("p1", &format!("mixed-port: {}\n", 8100 + i));
            store
                .capture(
                    SnapshotTrigger::ManualCheckpoint,
                    scope.clone(),
                    &changed,
                    1,
                    1,
                    format!("cp-extra-{i}"),
                )
                .unwrap();
        }
        assert_eq!(store.list(Some("p1")).len(), 4);

        // Byte-budget eviction also evicts automatic snapshots before manual checkpoints.
        let dir2 = temp_snapshots_dir("manual-bytes");
        let tight = SnapshotStore::with_limits(&dir2, 15, 10, 3200);
        let big_cp = tight
            .capture(
                SnapshotTrigger::ManualCheckpoint,
                scope.clone(),
                &profile_payload("p1", &format!("# cp\n{}", "m".repeat(1000))),
                1,
                1,
                "keep me".into(),
            )
            .unwrap()
            .unwrap();
        for i in 0..4 {
            tight
                .capture(
                    SnapshotTrigger::YamlEdit,
                    scope.clone(),
                    &profile_payload("p1", &format!("# auto-{i}\n{}", "a".repeat(1000))),
                    1,
                    1,
                    format!("auto-{i}"),
                )
                .unwrap();
        }
        let remaining = tight.list(None);
        let total: u64 = remaining.iter().map(|m| m.byte_size).sum();
        assert!(total <= 3200, "byte cap must hold: {total}");
        assert!(
            remaining.iter().any(|m| m.id == big_cp.id),
            "manual checkpoint must be preserved over automatic snapshots under byte pressure"
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }
}
