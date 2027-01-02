//! Reusable override library and chained execution (R1).
//!
//! Stores local and remote override entries inside `ProfileBook` / `ProfileBackup`
//! so they stay atomic with `BookRestorePoint`, local snapshots (R3), and WebDAV
//! sync (R6). Remote JavaScript overrides require explicit SHA-256 confirmation
//! before execution and are safely skipped with a trace entry until confirmed.

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_yaml::Value;
use sha2::{Digest, Sha256};

use crate::i18n::{self, Key};
use crate::override_engine::{self, OverrideKind};

pub const INLINE_OVERRIDE_SOURCE_ID: &str = "inline";
pub const MAX_OVERRIDE_BYTES: usize = 2 * 1024 * 1024;
const MAX_URL_CHARS: usize = 2000;
const MAX_NAME_CHARS: usize = 80;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OverrideSourceKind {
    #[default]
    Local,
    Remote,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OverrideItem {
    pub id: String,
    pub name: String,
    pub source_kind: OverrideSourceKind,
    pub global: bool,
    pub enabled: bool,
    pub content: String,
    pub url: String,
    pub user_agent: String,
    pub interval_hours: u32,
    pub updated_ms: Option<u64>,
    pub last_success_ms: Option<u64>,
    pub failure: Option<String>,
    pub confirmed_script_sha256: Option<String>,
}

impl Default for OverrideItem {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            source_kind: OverrideSourceKind::Local,
            global: false,
            enabled: true,
            content: String::new(),
            url: String::new(),
            user_agent: String::new(),
            interval_hours: 0,
            updated_ms: None,
            last_success_ms: None,
            failure: None,
            confirmed_script_sha256: None,
        }
    }
}

impl OverrideItem {
    pub fn content_kind(&self) -> OverrideKind {
        override_engine::kind_of(&self.content)
    }

    pub fn content_sha256(&self) -> String {
        sha256_hex(self.content.as_bytes())
    }

    /// Remote JS scripts must match an explicitly previewed & confirmed SHA-256
    /// digest before they are ever executed automatically.
    pub fn needs_script_confirmation(&self) -> bool {
        if self.source_kind != OverrideSourceKind::Remote {
            return false;
        }
        if self.content.trim().is_empty() || self.content_kind() != OverrideKind::Script {
            return false;
        }
        self.confirmed_script_sha256.as_deref() != Some(self.content_sha256().as_str())
    }

    pub fn to_view(&self) -> OverrideItemView {
        let kind = self.content_kind();
        let content_sha256 = self.content_sha256();
        let needs_script_confirmation = self.source_kind == OverrideSourceKind::Remote
            && !self.content.trim().is_empty()
            && kind == OverrideKind::Script
            && self.confirmed_script_sha256.as_deref() != Some(content_sha256.as_str());
        OverrideItemView {
            id: self.id.clone(),
            name: self.name.clone(),
            source_kind: self.source_kind,
            global: self.global,
            enabled: self.enabled,
            content: self.content.clone(),
            url: self.url.clone(),
            user_agent: self.user_agent.clone(),
            interval_hours: self.interval_hours,
            updated_ms: self.updated_ms,
            last_success_ms: self.last_success_ms,
            failure: self.failure.clone(),
            kind,
            content_sha256,
            confirmed_script_sha256: self.confirmed_script_sha256.clone(),
            needs_script_confirmation,
        }
    }

    /// Portable copy for backups/sync: drops machine-local failure banners and
    /// last-success timestamps while preserving content and confirmed digest.
    pub fn backup_copy(&self) -> Self {
        Self {
            failure: None,
            last_success_ms: None,
            ..self.clone()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideItemView {
    pub id: String,
    pub name: String,
    pub source_kind: OverrideSourceKind,
    pub global: bool,
    pub enabled: bool,
    pub content: String,
    pub url: String,
    pub user_agent: String,
    pub interval_hours: u32,
    pub updated_ms: Option<u64>,
    pub last_success_ms: Option<u64>,
    pub failure: Option<String>,
    pub kind: OverrideKind,
    pub content_sha256: String,
    pub confirmed_script_sha256: Option<String>,
    pub needs_script_confirmation: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OverrideLibraryState {
    pub next_id: u64,
    pub items: Vec<OverrideItem>,
}

impl Default for OverrideLibraryState {
    fn default() -> Self {
        Self {
            next_id: 1,
            items: Vec::new(),
        }
    }
}

impl OverrideLibraryState {
    pub fn alloc_id(&mut self) -> String {
        let id = self.next_id.max(1);
        self.next_id = id + 1;
        format!("ov{id}")
    }

    pub fn normalize(&mut self) {
        let mut seen = HashSet::new();
        let mut cleaned = Vec::with_capacity(self.items.len());
        let mut max_num = 0u64;
        for mut item in std::mem::take(&mut self.items) {
            let id = item.id.trim().to_string();
            if id.is_empty() || !seen.insert(id.clone()) {
                continue;
            }
            if let Some(num) = id.strip_prefix("ov").and_then(|s| s.parse::<u64>().ok()) {
                max_num = max_num.max(num);
            }
            item.id = id;
            item.name = clean_override_name(&item.name);
            item.url = item.url.trim().chars().filter(|ch| !ch.is_control()).take(MAX_URL_CHARS).collect();
            item.user_agent = item.user_agent.trim().chars().filter(|ch| !ch.is_control()).take(200).collect();
            item.interval_hours = normalize_interval_hours(item.interval_hours);
            cleaned.push(item);
        }
        self.items = cleaned;
        self.next_id = self.next_id.max(max_num + 1).max(1);
    }

    pub fn backup_copy(&self) -> Self {
        Self {
            next_id: self.next_id,
            items: self.items.iter().map(OverrideItem::backup_copy).collect(),
        }
    }

    pub fn views(&self) -> Vec<OverrideItemView> {
        self.items.iter().map(OverrideItem::to_view).collect()
    }

    pub fn find(&self, id: &str) -> Option<&OverrideItem> {
        self.items.iter().find(|item| item.id == id)
    }

    pub fn find_mut(&mut self, id: &str) -> Option<&mut OverrideItem> {
        self.items.iter_mut().find(|item| item.id == id)
    }

    pub fn reorder(&mut self, ids: &[String]) -> Result<(), String> {
        let mut seen = HashSet::new();
        let mut by_id: HashMap<String, OverrideItem> = HashMap::with_capacity(self.items.len());
        let existing_order: Vec<String> = self.items.iter().map(|item| item.id.clone()).collect();
        for id in ids {
            let id = id.trim();
            if !seen.insert(id.to_string()) {
                return Err("覆写排序列表包含重复条目".to_string());
            }
            if !self.items.iter().any(|item| item.id == id) {
                return Err(format!("覆写排序列表包含未知条目：{id}"));
            }
        }
        for item in std::mem::take(&mut self.items) {
            by_id.insert(item.id.clone(), item);
        }
        let mut reordered = Vec::with_capacity(by_id.len());
        for id in ids {
            if let Some(item) = by_id.remove(id.trim()) {
                reordered.push(item);
            }
        }
        for id in existing_order {
            if let Some(item) = by_id.remove(&id) {
                reordered.push(item);
            }
        }
        self.items = reordered;
        Ok(())
    }

    pub fn due_remote_ids(&self, now_ms: u64) -> Vec<String> {
        self.items
            .iter()
            .filter(|item| {
                item.source_kind == OverrideSourceKind::Remote
                    && item.interval_hours > 0
                    && !item.url.trim().is_empty()
                    && match item.updated_ms {
                        None => true,
                        Some(last) => {
                            let interval_ms = u64::from(item.interval_hours) * 3_600_000;
                            now_ms.saturating_sub(last) >= interval_ms
                        }
                    }
            })
            .map(|item| item.id.clone())
            .collect()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SaveOverrideItemInput {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub source_kind: OverrideSourceKind,
    #[serde(default)]
    pub global: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub user_agent: String,
    #[serde(default)]
    pub interval_hours: u32,
    #[serde(default)]
    pub confirm_script_sha256: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverrideRefreshRequest {
    pub id: String,
    pub url: String,
    pub user_agent: String,
    /// A local edit, sync pull or another fetch can win while HTTP is in flight.
    pub previous_content: String,
}

/// Pure-text HTTP fetcher for remote overrides (reuses `HttpSubscriptionClient`
/// transport/timeout/2 MiB limit/DNS fallback without subscription parsing).
pub trait RemoteTextSource {
    fn fetch_text(&self, url: &str, user_agent: &str) -> Result<String, String>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideStepTrace {
    pub source_id: String,
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub logs: Vec<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub skipped_reason: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ChainApplyResult {
    pub logs: Vec<String>,
    pub steps: Vec<OverrideStepTrace>,
}

#[derive(Debug, Clone)]
pub struct ChainApplyError {
    pub source_id: String,
    pub source_name: String,
    pub reason: String,
    pub steps: Vec<OverrideStepTrace>,
}

impl ChainApplyError {
    /// Inline override keeps its bare reason (matching legacy error expectations);
    /// library items carry explicit attribution to the failing entry name.
    pub fn display_reason(&self) -> String {
        if self.source_id == INLINE_OVERRIDE_SOURCE_ID {
            self.reason.clone()
        } else {
            format!("「{}」{}", self.source_name, self.reason)
        }
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub fn clean_override_name(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_NAME_CHARS)
        .collect();
    if cleaned.is_empty() {
        "未命名覆写".to_string()
    } else {
        cleaned
    }
}

pub fn normalize_interval_hours(hours: u32) -> u32 {
    match hours {
        0 => 0,
        1..=720 => hours,
        _ => 720,
    }
}

pub fn validate_remote_override_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("远程覆写 URL 不能为空".to_string());
    }
    if trimmed.len() > MAX_URL_CHARS
        || trimmed.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err("远程覆写 URL 格式无效".to_string());
    }
    if crate::http_url::parse(trimmed).is_none() {
        return Err("远程覆写 URL 需要以 http:// 或 https:// 开头".to_string());
    }
    Ok(trimmed.to_string())
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ChainApplyOptions<'a> {
    /// When set, forces this specific library item to participate in the dry-run
    /// chain even if `item.enabled` is currently `false` (for pre-enable preview).
    pub preview_item_id: Option<&'a str>,
    /// When set, allows dry-run sandbox execution of one specific unconfirmed remote JS item.
    pub allow_unconfirmed_id: Option<&'a str>,
}

/// Apply the ordered override chain onto `base`:
/// 1. Enabled global library items (in library list order)
/// 2. Enabled profile-associated library items (in `profile_override_ids` order, deduplicated)
/// 3. Inline single-profile override (`inline_override`)
///
/// Unconfirmed remote JS scripts are safely skipped and recorded in `steps` unless
/// explicitly dry-run previewed via `options.allow_unconfirmed_id`.
pub fn apply_override_chain(
    base: &mut Value,
    library: &OverrideLibraryState,
    profile_override_ids: &[String],
    inline_override: &str,
    profile_name: &str,
    parse: impl Fn(&str) -> Result<Value, serde_yaml::Error>,
    options: ChainApplyOptions<'_>,
) -> Result<ChainApplyResult, ChainApplyError> {
    let mut result = ChainApplyResult::default();
    let mut seen_ids: HashSet<&str> = HashSet::new();

    // Step 2 in ADR-1: Global enabled override library items in list order.
    let mut ordered_items: Vec<&OverrideItem> = Vec::new();
    for item in &library.items {
        let active = item.enabled || options.preview_item_id == Some(item.id.as_str());
        if item.global && active && seen_ids.insert(item.id.as_str()) {
            ordered_items.push(item);
        }
    }

    // Step 3 in ADR-1: Profile-bound enabled override library items in profile order (deduped).
    for id in profile_override_ids {
        if let Some(item) = library.find(id) {
            let active = item.enabled || options.preview_item_id == Some(item.id.as_str());
            if active && seen_ids.insert(item.id.as_str()) {
                ordered_items.push(item);
            }
        }
    }

    for item in ordered_items {
        let kind = item.content_kind();
        if item.content.trim().is_empty() {
            if item.source_kind == OverrideSourceKind::Remote {
                result.steps.push(OverrideStepTrace {
                    source_id: item.id.clone(),
                    name: item.name.clone(),
                    kind: kind.as_str().to_string(),
                    logs: Vec::new(),
                    error: None,
                    skipped_reason: Some(i18n::tr(Key::OverrideRemoteEmpty).to_string()),
                });
            }
            continue;
        }
        if item.needs_script_confirmation()
            && options.allow_unconfirmed_id != Some(item.id.as_str())
        {
            result.steps.push(OverrideStepTrace {
                source_id: item.id.clone(),
                name: item.name.clone(),
                kind: kind.as_str().to_string(),
                logs: Vec::new(),
                error: None,
                skipped_reason: Some(i18n::tr(Key::OverrideScriptUnconfirmed).to_string()),
            });
            continue;
        }
        match apply_single_step(base, &item.content, profile_name, &parse) {
            Ok(logs) => {
                result.logs.extend(logs.iter().cloned());
                result.steps.push(OverrideStepTrace {
                    source_id: item.id.clone(),
                    name: item.name.clone(),
                    kind: kind.as_str().to_string(),
                    logs,
                    error: None,
                    skipped_reason: None,
                });
            }
            Err(reason) => {
                result.steps.push(OverrideStepTrace {
                    source_id: item.id.clone(),
                    name: item.name.clone(),
                    kind: kind.as_str().to_string(),
                    logs: Vec::new(),
                    error: Some(reason.clone()),
                    skipped_reason: None,
                });
                return Err(ChainApplyError {
                    source_id: item.id.clone(),
                    source_name: item.name.clone(),
                    reason,
                    steps: result.steps,
                });
            }
        }
    }

    // Step 4 in ADR-1: Legacy inline per-profile override.
    if !inline_override.trim().is_empty() {
        let kind = override_engine::kind_of(inline_override);
        let inline_name = i18n::tr(Key::OverrideInlineName).to_string();
        match apply_single_step(base, inline_override, profile_name, &parse) {
            Ok(logs) => {
                result.logs.extend(logs.iter().cloned());
                result.steps.push(OverrideStepTrace {
                    source_id: INLINE_OVERRIDE_SOURCE_ID.to_string(),
                    name: inline_name,
                    kind: kind.as_str().to_string(),
                    logs,
                    error: None,
                    skipped_reason: None,
                });
            }
            Err(reason) => {
                result.steps.push(OverrideStepTrace {
                    source_id: INLINE_OVERRIDE_SOURCE_ID.to_string(),
                    name: inline_name.clone(),
                    kind: kind.as_str().to_string(),
                    logs: Vec::new(),
                    error: Some(reason.clone()),
                    skipped_reason: None,
                });
                return Err(ChainApplyError {
                    source_id: INLINE_OVERRIDE_SOURCE_ID.to_string(),
                    source_name: inline_name,
                    reason,
                    steps: result.steps,
                });
            }
        }
    }

    Ok(result)
}

fn apply_single_step(
    base: &mut Value,
    text: &str,
    profile_name: &str,
    parse: &impl Fn(&str) -> Result<Value, serde_yaml::Error>,
) -> Result<Vec<String>, String> {
    let applied = override_engine::apply(base, text, profile_name, parse)?;
    if !base.as_mapping().is_some_and(|map| !map.is_empty()) {
        return Err("覆写后配置为空".to_string());
    }
    Ok(applied.logs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Value, serde_yaml::Error> {
        serde_yaml::from_str(text)
    }

    const BASE_YAML: &str = "mixed-port: 7890\nmode: rule\nrules:\n  - MATCH,DIRECT\n";

    #[test]
    fn chain_applies_global_then_profile_then_inline_in_order_and_deduplicates() {
        let mut lib = OverrideLibraryState::default();
        lib.items.push(OverrideItem {
            id: "ov1".into(),
            name: "Global Base".into(),
            global: true,
            enabled: true,
            content: "mixed-port: 7891\n+rules:\n  - DOMAIN,global.example,DIRECT\n".into(),
            ..OverrideItem::default()
        });
        lib.items.push(OverrideItem {
            id: "ov2".into(),
            name: "Profile Script".into(),
            global: false,
            enabled: true,
            content: "function main(config, name) {\n  console.log('profile=' + name)\n  config['mixed-port'] = 7892\n  config.rules.unshift('DOMAIN,profile.example,DIRECT')\n  return config\n}\n".into(),
            ..OverrideItem::default()
        });
        lib.items.push(OverrideItem {
            id: "ov3".into(),
            name: "Disabled Global".into(),
            global: true,
            enabled: false,
            content: "mixed-port: 9999\n".into(),
            ..OverrideItem::default()
        });

        let mut base: Value = serde_yaml::from_str(BASE_YAML).unwrap();
        // Listing ov1 in profile_override_ids as well must not run it twice.
        let outcome = apply_override_chain(
            &mut base,
            &lib,
            &["ov1".into(), "ov2".into()],
            "+rules:\n  - DOMAIN,inline.example,DIRECT\n",
            "Airport-A",
            parse,
            ChainApplyOptions::default(),
        )
        .unwrap();

        assert_eq!(base["mixed-port"], 7892);
        let rules: Vec<&str> = base["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            rules,
            [
                "DOMAIN,inline.example,DIRECT",
                "DOMAIN,profile.example,DIRECT",
                "DOMAIN,global.example,DIRECT",
                "MATCH,DIRECT"
            ]
        );
        assert_eq!(outcome.logs, ["profile=Airport-A"]);
        assert_eq!(outcome.steps.len(), 3);
        assert_eq!(outcome.steps[0].source_id, "ov1");
        assert_eq!(outcome.steps[1].source_id, "ov2");
        assert_eq!(outcome.steps[1].logs, ["profile=Airport-A"]);
        assert_eq!(outcome.steps[2].source_id, INLINE_OVERRIDE_SOURCE_ID);
    }

    #[test]
    fn remote_js_requires_matching_sha256_confirmation_before_executing() {
        let script = "function main(config) { config['mixed-port'] = 8888; return config }\n";
        let mut item = OverrideItem {
            id: "ov1".into(),
            name: "Remote JS".into(),
            source_kind: OverrideSourceKind::Remote,
            global: true,
            enabled: true,
            url: "https://example.com/override.js".into(),
            content: script.into(),
            ..OverrideItem::default()
        };
        assert!(item.needs_script_confirmation());

        let mut lib = OverrideLibraryState {
            next_id: 2,
            items: vec![item.clone()],
        };
        let mut base: Value = serde_yaml::from_str(BASE_YAML).unwrap();
        let skipped = apply_override_chain(
            &mut base,
            &lib,
            &[],
            "",
            "Demo",
            parse,
            ChainApplyOptions::default(),
        )
        .unwrap();
        assert_eq!(base["mixed-port"], 7890, "unconfirmed remote JS must not execute");
        assert_eq!(skipped.steps.len(), 1);
        assert!(skipped.steps[0].skipped_reason.is_some());

        // Confirm matching SHA-256 -> executes.
        item.confirmed_script_sha256 = Some(item.content_sha256());
        assert!(!item.needs_script_confirmation());
        lib.items[0] = item.clone();

        let mut base2: Value = serde_yaml::from_str(BASE_YAML).unwrap();
        let applied = apply_override_chain(
            &mut base2,
            &lib,
            &[],
            "",
            "Demo",
            parse,
            ChainApplyOptions::default(),
        )
        .unwrap();
        assert_eq!(base2["mixed-port"], 8888);
        assert!(applied.steps[0].skipped_reason.is_none());

        // Remote script changes -> confirmation becomes invalid and execution is skipped again.
        lib.items[0].content = "function main(config) { config['mixed-port'] = 9999; return config }\n".into();
        assert!(lib.items[0].needs_script_confirmation());
        let mut base3: Value = serde_yaml::from_str(BASE_YAML).unwrap();
        let skipped_again = apply_override_chain(
            &mut base3,
            &lib,
            &[],
            "",
            "Demo",
            parse,
            ChainApplyOptions::default(),
        )
        .unwrap();
        assert_eq!(base3["mixed-port"], 7890);
        assert!(skipped_again.steps[0].skipped_reason.is_some());
    }

    #[test]
    fn failing_step_reports_exact_override_attribution() {
        let mut lib = OverrideLibraryState::default();
        lib.items.push(OverrideItem {
            id: "ov1".into(),
            name: "Good Step".into(),
            global: true,
            enabled: true,
            content: "mixed-port: 7891\n".into(),
            ..OverrideItem::default()
        });
        lib.items.push(OverrideItem {
            id: "ov2".into(),
            name: "Broken Script".into(),
            global: true,
            enabled: true,
            content: "function main(config) {\n  return config.nope.deep\n}\n".into(),
            ..OverrideItem::default()
        });

        let mut base: Value = serde_yaml::from_str(BASE_YAML).unwrap();
        let err = apply_override_chain(
            &mut base,
            &lib,
            &[],
            "",
            "Demo",
            parse,
            ChainApplyOptions::default(),
        )
        .unwrap_err();
        assert_eq!(err.source_id, "ov2");
        assert_eq!(err.source_name, "Broken Script");
        assert!(err.display_reason().contains("Broken Script"));
        assert!(err.display_reason().contains("第 2 行"));
        assert_eq!(err.steps.len(), 2);
        assert!(err.steps[0].error.is_none());
        assert!(err.steps[1].error.is_some());
    }

    #[test]
    fn remote_yaml_executes_without_script_confirmation_and_empty_remote_skips_safely() {
        let mut lib = OverrideLibraryState::default();
        lib.items.push(OverrideItem {
            id: "ov1".into(),
            name: "Empty Remote".into(),
            source_kind: OverrideSourceKind::Remote,
            global: true,
            enabled: true,
            url: "https://example.com/empty.yaml".into(),
            content: String::new(),
            ..OverrideItem::default()
        });
        lib.items.push(OverrideItem {
            id: "ov2".into(),
            name: "Remote YAML".into(),
            source_kind: OverrideSourceKind::Remote,
            global: true,
            enabled: true,
            url: "https://example.com/ok.yaml".into(),
            content: "mixed-port: 7895\n".into(),
            ..OverrideItem::default()
        });

        let mut base: Value = serde_yaml::from_str(BASE_YAML).unwrap();
        let outcome = apply_override_chain(
            &mut base,
            &lib,
            &[],
            "",
            "Demo",
            parse,
            ChainApplyOptions::default(),
        )
        .unwrap();
        assert_eq!(base["mixed-port"], 7895);
        assert_eq!(outcome.steps.len(), 2);
        assert!(outcome.steps[0].skipped_reason.is_some());
        assert!(outcome.steps[1].skipped_reason.is_none());
    }

    #[test]
    fn reorder_and_due_remote_ids_work() {
        let mut lib = OverrideLibraryState {
            next_id: 3,
            items: vec![
                OverrideItem {
                    id: "ov1".into(),
                    name: "One".into(),
                    source_kind: OverrideSourceKind::Remote,
                    url: "https://example.com/1.yaml".into(),
                    interval_hours: 1,
                    updated_ms: Some(1_000),
                    ..OverrideItem::default()
                },
                OverrideItem {
                    id: "ov2".into(),
                    name: "Two".into(),
                    source_kind: OverrideSourceKind::Remote,
                    url: "https://example.com/2.yaml".into(),
                    interval_hours: 12,
                    updated_ms: Some(3_600_000),
                    ..OverrideItem::default()
                },
            ],
        };
        assert_eq!(lib.due_remote_ids(3_602_000), vec!["ov1"]);
        lib.reorder(&["ov2".into(), "ov1".into()]).unwrap();
        assert_eq!(lib.items[0].id, "ov2");
        assert_eq!(lib.items[1].id, "ov1");
        assert!(lib.reorder(&["ov1".into(), "ov1".into()]).is_err());
        assert!(lib.reorder(&["missing".into()]).is_err());
    }

    #[test]
    fn preview_options_execute_disabled_remote_js_when_explicitly_targeted() {
        let mut lib = OverrideLibraryState::default();
        lib.items.push(OverrideItem {
            id: "ov1".into(),
            name: "Disabled Remote JS".into(),
            source_kind: OverrideSourceKind::Remote,
            global: false,
            enabled: false,
            url: "https://example.com/disabled.js".into(),
            content: "function main(config) { config['mixed-port'] = 8123; return config }\n".into(),
            ..OverrideItem::default()
        });

        let mut base: Value = serde_yaml::from_str(BASE_YAML).unwrap();
        let previewed = apply_override_chain(
            &mut base,
            &lib,
            &["ov1".into()],
            "",
            "Demo",
            parse,
            ChainApplyOptions {
                preview_item_id: Some("ov1"),
                allow_unconfirmed_id: Some("ov1"),
            },
        )
        .unwrap();
        assert_eq!(base["mixed-port"], 8123);
        assert_eq!(previewed.steps.len(), 1);
        assert_eq!(previewed.steps[0].source_id, "ov1");
        assert!(previewed.steps[0].skipped_reason.is_none());
    }
}
