//! Per-application fine-grained routing, shared-runtime filtering, split-lane
//! exceptions, legacy `desktop_app_split` migration, and dual-engine compilation (R3, R2, R8).
//!
//! - For Billow Rust (`Engine::Rust`), compiles the full `x-billow-app-rules` YAML
//!   section consumed natively by `native-kernel/crates/billow-kernel/src/config/app_rules.rs`.
//! - For Mihomo (`Engine::Mihomo`), compiles the compatible Clash `rules` subset and
//!   emits structured [`AppRuleDegradation`] entries for every Rust-only capability
//!   (MSIX packages, shared-runtime cmdline/CWD filters, child-process inheritance,
//!   derived child-process split-lanes, per-rule QUIC drop, and system-exempt default policies).

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_yaml::Value;

use crate::engine::Engine;
use crate::takeover::desktop_process;

/// Hard cap on per-application rules.
pub const MAX_APP_RULES: usize = 200;
/// Hard cap on split-lane exceptions per application rule (R3).
pub const MAX_SPLIT_LANES_PER_RULE: usize = 16;
/// Hard cap on global private LAN / NAS direct bypass entries (R3).
pub const MAX_LAN_BYPASS_ENTRIES: usize = 32;
/// Hard cap on cross-subscription static proxy snapshots attached to app rules.
pub const MAX_STATIC_APP_PROXIES: usize = 64;
/// Ports 53 (DNS) and 853 (DoT/DoQ) are NEVER allowed to bypass to DIRECT (R2 / R3).
pub const FORBIDDEN_BYPASS_PORTS: [u16; 2] = [53, 853];

fn default_true() -> bool {
    true
}

/// Default policy for processes not matching any explicit application rule (R2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultAppPolicy {
    #[default]
    Direct,
    Proxy,
    Block,
}

impl DefaultAppPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Proxy => "proxy",
            Self::Block => "block",
        }
    }
}

/// Primary action of a per-application rule (R3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppRuleAction {
    #[default]
    Proxy,
    Direct,
    Block,
}

impl AppRuleAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Direct => "direct",
            Self::Block => "block",
        }
    }
}

/// Outbound target kind when `action == AppRuleAction::Proxy` (R3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppRuleTargetType {
    /// Follow default Clash / subscription rules.
    #[default]
    Default,
    /// Route through a named proxy group.
    Group,
    /// Route through a specific proxy node in the active profile.
    Node,
    /// Route through a cross-subscription static node snapshot stored in `static_proxies`.
    StaticNode,
    /// Route through a user-created custom node (`CustomNodesState`).
    CustomNode,
}

/// Boolean combinator for shared-runtime `cmdline_patterns` + `cwd_prefixes` (R3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeFilterLogic {
    #[default]
    And,
    Or,
}

impl RuntimeFilterLogic {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::And => "and",
            Self::Or => "or",
        }
    }
}

/// Built-in high-bandwidth split-lane presets (R3), aligned 1:1 with `billow-kernel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitLanePreset {
    DevPackageManagers,
    GithubReleases,
    AiModelRepos,
    IdeExtensions,
}

impl SplitLanePreset {
    pub const ALL: [Self; 4] = [
        Self::DevPackageManagers,
        Self::GithubReleases,
        Self::AiModelRepos,
        Self::IdeExtensions,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::DevPackageManagers => "dev_package_managers",
            Self::GithubReleases => "github_releases",
            Self::AiModelRepos => "ai_model_repos",
            Self::IdeExtensions => "ide_extensions",
        }
    }

    pub fn parse_lossy(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dev_package_managers" | "dev-package-managers" | "package_managers" | "package-managers" => {
                Some(Self::DevPackageManagers)
            }
            "github_releases" | "github-releases" | "github_large_files" | "github-large-files" => {
                Some(Self::GithubReleases)
            }
            "ai_model_repos" | "ai-model-repos" | "ai_models" | "ai-models" | "model_repos" => {
                Some(Self::AiModelRepos)
            }
            "ide_extensions" | "ide-extensions" | "ide_marketplace" | "ide-marketplace" => {
                Some(Self::IdeExtensions)
            }
            _ => None,
        }
    }

    /// Previewable domain patterns matching `billow-kernel/src/config/app_rules.rs`.
    pub fn domains(self) -> &'static [&'static str] {
        match self {
            Self::DevPackageManagers => &[
                "registry.npmjs.org",
                "+.npmjs.org",
                "registry.yarnpkg.com",
                "pypi.org",
                "files.pythonhosted.org",
                "crates.io",
                "static.crates.io",
                "index.crates.io",
                "proxy.golang.org",
                "sum.golang.org",
                "rubygems.org",
                "repo1.maven.org",
                "repo.maven.apache.org",
                "services.gradle.org",
                "api.nuget.org",
                "globalcdn.nuget.org",
                "packagist.org",
                "repo.packagist.org",
                "pub.dev",
                "storage.googleapis.com",
                "formulae.brew.sh",
                "conda.anaconda.org",
            ],
            Self::GithubReleases => &[
                "objects.githubusercontent.com",
                "release-assets.githubusercontent.com",
                "github-releases.githubusercontent.com",
                "codeload.github.com",
                "uploads.github.com",
                "raw.githubusercontent.com",
                "media.githubusercontent.com",
                "lfs.github.com",
                "pkg.github.com",
                "ghcr.io",
            ],
            Self::AiModelRepos => &[
                "huggingface.co",
                "+.huggingface.co",
                "hf.co",
                "+.hf.co",
                "cdn-lfs.huggingface.co",
                "cdn-lfs-us-1.huggingface.co",
                "ollama.com",
                "registry.ollama.ai",
                "civitai.com",
                "+.civitai.com",
                "modelscope.cn",
                "+.modelscope.cn",
            ],
            Self::IdeExtensions => &[
                "marketplace.visualstudio.com",
                "+.vsassets.io",
                "update.code.visualstudio.com",
                "vscode.download.prss.microsoft.com",
                "az764295.vo.msecnd.net",
                "open-vsx.org",
                "+.open-vsx.org",
                "plugins.jetbrains.com",
                "download.jetbrains.com",
                "download-cdn.jetbrains.com",
                "downloads.cursor.sh",
                "+.cursor.sh",
            ],
        }
    }

    pub fn info(self) -> SplitLanePresetInfo {
        let (name_zh, name_en, desc_zh, desc_en) = match self {
            Self::DevPackageManagers => (
                "开发包管理器",
                "Dev Package Managers",
                "npm / PyPI / Cargo / Go / Maven / NuGet / Homebrew 等包仓库下载",
                "npm, PyPI, Cargo, Go, Maven, NuGet, and Homebrew package registries",
            ),
            Self::GithubReleases => (
                "GitHub 发布与大文件",
                "GitHub Releases & LFS",
                "GitHub Release 附件、源码归档、LFS 与 GHCR 容器镜像",
                "GitHub release assets, archives, LFS, and GHCR images",
            ),
            Self::AiModelRepos => (
                "AI 模型仓库",
                "AI Model Repositories",
                "Hugging Face / Ollama / Civitai / ModelScope 大模型权重下载",
                "Hugging Face, Ollama, Civitai, and ModelScope model weights",
            ),
            Self::IdeExtensions => (
                "IDE 插件市场与更新",
                "IDE Extensions & Updates",
                "VS Code / Cursor / OpenVSX / JetBrains 插件市场与客户端更新",
                "VS Code, Cursor, OpenVSX, and JetBrains marketplaces and updates",
            ),
        };
        SplitLanePresetInfo {
            id: self.as_str().to_string(),
            name_zh: name_zh.to_string(),
            name_en: name_en.to_string(),
            description_zh: desc_zh.to_string(),
            description_en: desc_en.to_string(),
            domains: self.domains().iter().map(|d| (*d).to_string()).collect(),
        }
    }
}

/// Preview metadata for one built-in split-lane preset shown in the UI (R3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitLanePresetInfo {
    pub id: String,
    pub name_zh: String,
    pub name_en: String,
    pub description_zh: String,
    pub description_en: String,
    pub domains: Vec<String>,
}

/// Returns all 4 built-in split-lane presets with previewable domain lists.
pub fn builtin_split_lane_presets() -> Vec<SplitLanePresetInfo> {
    SplitLanePreset::ALL.into_iter().map(SplitLanePreset::info).collect()
}

/// Outbound action for a split-lane exception (R3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitLaneAction {
    #[default]
    Direct,
    DefaultRules,
    Target,
    Block,
}

impl SplitLaneAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::DefaultRules => "default_rules",
            Self::Target => "target",
            Self::Block => "block",
        }
    }
}

/// One priority-ordered high-bandwidth split-lane exception inside a proxied app rule (R3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SplitLaneRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub priority: i32,
    #[serde(default)]
    pub child_processes: Vec<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub presets: Vec<SplitLanePreset>,
    pub action: SplitLaneAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_quic: Option<bool>,
}

impl Default for SplitLaneRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            priority: 0,
            child_processes: Vec::new(),
            domains: Vec::new(),
            presets: Vec::new(),
            action: SplitLaneAction::Direct,
            target: None,
            allow_quic: None,
        }
    }
}

/// One entry in the global private LAN / NAS direct bypass whitelist (max 32, R3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct LanBypassWhitelistEntry {
    pub cidr: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// Cross-subscription static proxy node snapshot referenced by an app rule (R3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct StaticAppProxy {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_profile: String,
    /// Single proxy YAML mapping (same format as Clash `proxies:` entry).
    pub raw_yaml: String,
}

/// One per-application routing rule (R3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub action: AppRuleAction,
    pub target_type: AppRuleTargetType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default)]
    pub fail_closed: bool,
    /// Per-app persistent WFP Kill Switch (Windows only, default OFF; forbidden with cmdline/CWD filters or DIRECT).
    #[serde(default)]
    pub kill_switch: bool,
    #[serde(default)]
    pub process_names: Vec<String>,
    #[serde(default)]
    pub process_paths: Vec<String>,
    #[serde(default)]
    pub dir_prefixes: Vec<String>,
    #[serde(default)]
    pub msix_package_families: Vec<String>,
    #[serde(default)]
    pub cmdline_patterns: Vec<String>,
    #[serde(default)]
    pub cwd_prefixes: Vec<String>,
    pub filter_logic: RuntimeFilterLogic,
    #[serde(default = "default_true")]
    pub inherit_children: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_quic: Option<bool>,
    #[serde(default)]
    pub bypass_tailscale: bool,
    #[serde(default)]
    pub bypass_lan_whitelist: bool,
    #[serde(default)]
    pub split_lanes: Vec<SplitLaneRule>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

impl Default for AppRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            action: AppRuleAction::Proxy,
            target_type: AppRuleTargetType::Default,
            target: None,
            fail_closed: false,
            kill_switch: false,
            process_names: Vec::new(),
            process_paths: Vec::new(),
            dir_prefixes: Vec::new(),
            msix_package_families: Vec::new(),
            cmdline_patterns: Vec::new(),
            cwd_prefixes: Vec::new(),
            filter_logic: RuntimeFilterLogic::And,
            inherit_children: true,
            allow_quic: None,
            bypass_tailscale: false,
            bypass_lan_whitelist: false,
            split_lanes: Vec::new(),
            note: String::new(),
        }
    }
}

impl AppRule {
    /// Returns `true` when this rule carries shared-runtime `cmdline` or `cwd` filters.
    /// Such rules MUST NEVER receive image-level persistent WFP locks (R3 / R8).
    pub fn has_runtime_filters(&self) -> bool {
        !self.cmdline_patterns.is_empty() || !self.cwd_prefixes.is_empty()
    }

    /// Returns `true` when this rule resolves to `DIRECT`.
    pub fn targets_direct(&self) -> bool {
        self.action == AppRuleAction::Direct
            || self
                .target
                .as_deref()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("DIRECT"))
    }

    /// Returns `true` when this rule is eligible for a persistent Windows WFP lock.
    pub fn can_install_persistent_wfp_lock(&self) -> bool {
        self.enabled
            && !self.has_runtime_filters()
            && !self.targets_direct()
            && (!self.process_paths.is_empty() || !self.msix_package_families.is_empty())
    }
}

/// Complete desktop per-application routing configuration (R3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppRoutingConfig {
    pub enabled: bool,
    pub default_policy: DefaultAppPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_target: Option<String>,
    #[serde(default = "default_true")]
    pub drop_quic_by_default: bool,
    #[serde(default)]
    pub lan_bypass_whitelist: Vec<LanBypassWhitelistEntry>,
    #[serde(default)]
    pub rules: Vec<AppRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_proxies: Vec<StaticAppProxy>,
    /// Set once legacy `desktop_app_split` has been migrated so subsequent user
    /// edits or deletions are never overwritten by the old field.
    #[serde(default)]
    pub migrated_from_legacy: bool,
}

impl Default for AppRoutingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            default_policy: DefaultAppPolicy::Direct,
            default_target: None,
            drop_quic_by_default: true,
            lan_bypass_whitelist: Vec::new(),
            rules: Vec::new(),
            static_proxies: Vec::new(),
            migrated_from_legacy: false,
        }
    }
}

impl AppRoutingConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn normalized(mut self) -> Self {
        self.default_target = clean_optional_text(self.default_target, 128);
        if self.default_policy != DefaultAppPolicy::Proxy {
            self.default_target = None;
        }

        // Normalize global LAN bypass whitelist (max 32, strip control chars & dedupe).
        let mut clean_lan = Vec::new();
        let mut seen_lan = BTreeSet::new();
        for mut entry in self.lan_bypass_whitelist {
            entry.cidr = clean_single_line(&entry.cidr, 64);
            entry.note = clean_single_line(&entry.note, 128);
            if entry.cidr.is_empty() {
                continue;
            }
            entry.ports.retain(|p| *p > 0);
            entry.ports.sort_unstable();
            entry.ports.dedup();
            let key = format!("{}::{:?}", entry.cidr.to_ascii_lowercase(), entry.ports);
            if seen_lan.insert(key) {
                clean_lan.push(entry);
                if clean_lan.len() >= MAX_LAN_BYPASS_ENTRIES {
                    break;
                }
            }
        }
        self.lan_bypass_whitelist = clean_lan;

        // Normalize static proxies.
        let mut seen_static_ids = BTreeSet::new();
        let mut clean_static = Vec::new();
        for (idx, mut sp) in self
            .static_proxies
            .into_iter()
            .take(MAX_STATIC_APP_PROXIES)
            .enumerate()
        {
            sp.name = clean_single_line(&sp.name, 128);
            sp.source_profile = clean_single_line(&sp.source_profile, 128);
            sp.raw_yaml = sp.raw_yaml.trim().to_string();
            if sp.name.is_empty() || sp.raw_yaml.is_empty() {
                continue;
            }
            let mut id = clean_single_line(&sp.id, 64);
            if id.is_empty() || !seen_static_ids.insert(id.clone()) {
                let mut seq = idx + 1;
                loop {
                    let cand = format!("static-proxy-{seq}");
                    if seen_static_ids.insert(cand.clone()) {
                        id = cand;
                        break;
                    }
                    seq += 1;
                }
            }
            sp.id = id;
            clean_static.push(sp);
        }
        self.static_proxies = clean_static;

        // Normalize rules.
        let mut seen_rule_ids = BTreeSet::new();
        let mut clean_rules = Vec::new();
        for (idx, mut rule) in self.rules.into_iter().take(MAX_APP_RULES).enumerate() {
            let mut id = clean_single_line(&rule.id, 64);
            if id.is_empty() || !seen_rule_ids.insert(id.clone()) {
                let mut seq = idx + 1;
                loop {
                    let cand = format!("app-rule-{seq}");
                    if seen_rule_ids.insert(cand.clone()) {
                        id = cand;
                        break;
                    }
                    seq += 1;
                }
            }
            rule.id = id;
            rule.name = clean_single_line(&rule.name, 128);
            rule.note = clean_single_line(&rule.note, 256);
            rule.target = clean_optional_text(rule.target, 128);
            if rule.action != AppRuleAction::Proxy
                || rule.target_type == AppRuleTargetType::Default
            {
                rule.target = None;
            }
            if rule.action != AppRuleAction::Proxy || rule.target.is_none() {
                rule.target_type = AppRuleTargetType::Default;
            }
            rule.process_names = clean_string_list(rule.process_names, 64, 260);
            rule.process_paths = clean_string_list(rule.process_paths, 64, 512);
            rule.dir_prefixes = clean_string_list(rule.dir_prefixes, 64, 512);
            rule.msix_package_families = clean_string_list(rule.msix_package_families, 64, 256);
            rule.cmdline_patterns = clean_string_list(rule.cmdline_patterns, 32, 512);
            rule.cwd_prefixes = clean_string_list(rule.cwd_prefixes, 32, 512);

            // Normalize split lanes (max 16, stable priority sort).
            let mut seen_lane_ids = BTreeSet::new();
            let mut clean_lanes = Vec::new();
            for (lidx, mut lane) in rule
                .split_lanes
                .into_iter()
                .take(MAX_SPLIT_LANES_PER_RULE)
                .enumerate()
            {
                let mut lid = clean_single_line(&lane.id, 64);
                if lid.is_empty() || !seen_lane_ids.insert(lid.clone()) {
                    let mut seq = lidx + 1;
                    loop {
                        let cand = format!("lane-{seq}");
                        if seen_lane_ids.insert(cand.clone()) {
                            lid = cand;
                            break;
                        }
                        seq += 1;
                    }
                }
                lane.id = lid;
                lane.name = clean_single_line(&lane.name, 128);
                lane.child_processes = clean_string_list(lane.child_processes, 64, 260);
                lane.domains = clean_string_list(lane.domains, 128, 255);
                let mut preset_set = BTreeSet::new();
                lane.presets.retain(|p| preset_set.insert(*p));
                lane.target = clean_optional_text(lane.target, 128);
                if lane.action != SplitLaneAction::Target {
                    lane.target = None;
                }
                clean_lanes.push(lane);
            }
            clean_lanes.sort_by_key(|lane| lane.priority);
            rule.split_lanes = clean_lanes;

            if rule.name.is_empty() {
                rule.name = rule
                    .process_names
                    .first()
                    .or_else(|| rule.msix_package_families.first())
                    .or_else(|| rule.process_paths.first())
                    .or_else(|| rule.dir_prefixes.first())
                    .cloned()
                    .unwrap_or_else(|| rule.id.clone());
            }

            clean_rules.push(rule);
        }
        self.rules = clean_rules;
        self
    }

    /// Validates hard collection size limits BEFORE any `.take(...)` truncation in
    /// [`Self::normalized`] so over-limit API/UI inputs fail explicitly instead of
    /// silently dropping user entries (R3).
    pub fn validate_limits(&self) -> Result<(), String> {
        if self.rules.len() > MAX_APP_RULES {
            return Err(format!("应用规则数量不能超过 {MAX_APP_RULES} 条"));
        }
        if self.lan_bypass_whitelist.len() > MAX_LAN_BYPASS_ENTRIES {
            return Err(format!(
                "全局内网/NAS 直连白名单最多支持 {MAX_LAN_BYPASS_ENTRIES} 条"
            ));
        }
        if self.static_proxies.len() > MAX_STATIC_APP_PROXIES {
            return Err(format!(
                "跨订阅静态节点数量不能超过 {MAX_STATIC_APP_PROXIES} 个"
            ));
        }
        for rule in &self.rules {
            if rule.split_lanes.len() > MAX_SPLIT_LANES_PER_RULE {
                let label = if rule.name.trim().is_empty() {
                    rule.id.as_str()
                } else {
                    rule.name.as_str()
                };
                return Err(format!(
                    "应用规则「{label}」的副通道数量不能超过 {MAX_SPLIT_LANES_PER_RULE} 条"
                ));
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        self.validate_limits()?;

        // Validate global LAN bypass whitelist: private IPs/CIDRs only, ports 53/853 strictly forbidden.
        for entry in &self.lan_bypass_whitelist {
            let cidr = entry.cidr.trim();
            if cidr.is_empty() {
                continue;
            }
            if !is_private_ip_or_cidr(cidr) {
                return Err(format!(
                    "内网直连白名单「{cidr}」必须是有效的私有 IP 或内网 CIDR（如 192.168.1.0/24、10.0.0.0/8、fd00::/8）"
                ));
            }
            for &port in &entry.ports {
                if FORBIDDEN_BYPASS_PORTS.contains(&port) {
                    return Err(format!(
                        "安全红线：内网直连白名单禁止放行 DNS 端口 {port}（53/853 永不允许直连绕过）"
                    ));
                }
            }
        }

        // Validate static proxies YAML.
        for sp in &self.static_proxies {
            if sp.name.trim().is_empty() {
                return Err("跨订阅静态节点名称不能为空".to_string());
            }
            let val: Value = serde_yaml::from_str(&sp.raw_yaml).map_err(|err| {
                format!("跨订阅静态节点「{}」YAML 无效: {err}", sp.name)
            })?;
            if !val.is_mapping() {
                return Err(format!("跨订阅静态节点「{}」必须是 YAML 映射对象", sp.name));
            }
        }

        let mut seen_ids = BTreeSet::new();
        for rule in &self.rules {
            let id = rule.id.trim();
            if !id.is_empty() && !seen_ids.insert(id.to_string()) {
                return Err(format!("应用规则 ID「{id}」重复"));
            }

            if rule.process_names.is_empty()
                && rule.process_paths.is_empty()
                && rule.dir_prefixes.is_empty()
                && rule.msix_package_families.is_empty()
            {
                return Err(format!(
                    "应用规则「{}」至少需要配置进程名称、程序路径、目录前缀或 MSIX 包名之一",
                    rule.name
                ));
            }

            // Anti-loop protection: Billow and managed kernels can never be targeted by Block or Proxy rules.
            if rule.action != AppRuleAction::Direct {
                for proc_name in &rule.process_names {
                    if desktop_process::is_protected_process(proc_name, None, &[]) {
                        return Err(format!(
                            "受保护进程「{proc_name}」属于 Billow 或内核组件，禁止配置为代理或阻止规则以防环路"
                        ));
                    }
                }
                for proc_path in &rule.process_paths {
                    if desktop_process::is_protected_process(proc_path, Some(proc_path), &[]) {
                        return Err(format!(
                            "受保护路径「{proc_path}」属于 Billow 或内核组件，禁止配置为代理或阻止规则以防环路"
                        ));
                    }
                }
            }

            // Path safety checks (reject `..` traversal; CWD prefixes must be absolute).
            for path in &rule.process_paths {
                validate_path_no_traversal(path, false, "程序路径")?;
            }
            for dir in &rule.dir_prefixes {
                validate_path_no_traversal(dir, false, "目录前缀")?;
            }
            for cwd in &rule.cwd_prefixes {
                validate_path_no_traversal(cwd, true, "工作目录 (CWD) 前缀")?;
            }

            // Redline (R3 / R8): Kill Switch validation.
            if rule.kill_switch {
                if rule.targets_direct() {
                    return Err(format!(
                        "安全红线：应用规则「{}」开启 Kill Switch 时禁止绑定 DIRECT",
                        rule.name
                    ));
                }
                if rule.has_runtime_filters() {
                    return Err(format!(
                        "安全红线：应用规则「{}」包含共享运行时命令行或 CWD 过滤，禁止开启映像级持久化 WFP Kill Switch",
                        rule.name
                    ));
                }
            }

            // Validate split-lanes (max 16).
            if rule.split_lanes.len() > MAX_SPLIT_LANES_PER_RULE {
                return Err(format!(
                    "应用规则「{}」的副通道数量不能超过 {MAX_SPLIT_LANES_PER_RULE} 条",
                    rule.name
                ));
            }
            for lane in &rule.split_lanes {
                if lane.child_processes.is_empty()
                    && lane.domains.is_empty()
                    && lane.presets.is_empty()
                {
                    return Err(format!(
                        "应用规则「{}」的副通道「{}」至少需要配置子进程名、域名或内置预设之一",
                        rule.name, lane.name
                    ));
                }
                if lane.action == SplitLaneAction::Target
                    && lane.target.as_deref().map(str::trim).unwrap_or("").is_empty()
                {
                    return Err(format!(
                        "应用规则「{}」的副通道「{}」必须指定目标策略组或节点",
                        rule.name, lane.name
                    ));
                }
                for domain in &lane.domains {
                    validate_domain_pattern(domain)?;
                }
            }
        }
        Ok(())
    }
}

/// Finds a single proxy mapping by exact `node_name` in Clash YAML (`proxies:` or `proxy-providers`).
pub fn find_proxy_mapping_in_yaml_str(
    yaml: &str,
    node_name: &str,
    provider_home: Option<&std::path::Path>,
) -> Option<serde_yaml::Mapping> {
    let target = node_name.trim();
    if target.is_empty() {
        return None;
    }
    let mut doc = serde_yaml::from_str::<Value>(yaml).ok()?;
    let _ = doc.apply_merge();
    if let Some(found) = crate::nodes::find_proxy_in_yaml(&doc, target) {
        return Some(found.clone());
    }
    crate::nodes::find_proxy_in_provider_cache(&doc, provider_home, target, None)
        .map(|(_, map)| map)
}

fn static_proxy_slug(name: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 28 {
            break;
        }
    }
    out.trim_matches('-').to_string()
}

/// Appends one cross-subscription static proxy snapshot derived from a resolved YAML mapping,
/// enforcing the 64-item cap, name uniqueness, and full YAML validation.
pub fn append_static_app_proxy_snapshot(
    cfg: &mut AppRoutingConfig,
    proxy_mapping: &serde_yaml::Mapping,
    alias: Option<&str>,
    source_profile: &str,
) -> Result<StaticAppProxy, String> {
    if cfg.static_proxies.len() >= MAX_STATIC_APP_PROXIES {
        return Err(format!(
            "跨订阅静态节点数量不能超过 {MAX_STATIC_APP_PROXIES} 个"
        ));
    }

    let original_name = proxy_mapping
        .get(Value::String("name".to_string()))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let final_name = alias
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(original_name)
        .ok_or_else(|| "跨订阅静态节点名称不能为空".to_string())?;

    if cfg
        .static_proxies
        .iter()
        .any(|sp| sp.name.trim().eq_ignore_ascii_case(final_name))
    {
        return Err(format!(
            "跨订阅静态节点名称「{final_name}」已存在，请更换别名"
        ));
    }

    let mut cloned = proxy_mapping.clone();
    cloned.insert(
        Value::String("name".to_string()),
        Value::String(final_name.to_string()),
    );
    let raw_yaml = serde_yaml::to_string(&Value::Mapping(cloned))
        .map_err(|err| format!("序列化静态节点失败: {err}"))?
        .trim()
        .to_string();

    let slug = static_proxy_slug(final_name);
    let base_id = if slug.is_empty() {
        "static-proxy".to_string()
    } else {
        format!("static-proxy-{slug}")
    };
    let mut id = base_id.clone();
    let mut suffix = 2usize;
    while cfg.static_proxies.iter().any(|sp| sp.id == id) {
        id = format!("{base_id}-{suffix}");
        suffix += 1;
    }

    let entry = StaticAppProxy {
        id,
        name: final_name.to_string(),
        source_profile: source_profile.trim().to_string(),
        raw_yaml,
    };
    cfg.static_proxies.push(entry.clone());
    if let Err(err) = cfg.validate() {
        cfg.static_proxies.pop();
        return Err(err);
    }
    Ok(entry)
}

/// Losslessly migrates legacy [`super::DesktopAppSplit`] into [`AppRoutingConfig`] (R3).
///
/// - Legacy `Exclude` mode: listed processes become explicit `Direct` rules;
///   unlisted processes follow default Clash rules (`DefaultAppPolicy::Proxy`, `default_target: None`).
/// - Legacy `Include` mode: listed processes become explicit `Proxy` rules (default rules);
///   unlisted processes go `Direct` (`DefaultAppPolicy::Direct`).
pub fn migrate_from_desktop_app_split(split: &super::DesktopAppSplit) -> AppRoutingConfig {
    let normalized = split.clone().normalized();
    if !normalized.enabled || normalized.processes.is_empty() {
        return AppRoutingConfig {
            migrated_from_legacy: true,
            ..AppRoutingConfig::default()
        };
    }

    let (default_policy, rule_action, id_prefix) = match normalized.mode {
        super::DesktopAppSplitMode::Exclude => (
            DefaultAppPolicy::Proxy,
            AppRuleAction::Direct,
            "migrated-exclude",
        ),
        super::DesktopAppSplitMode::Include => (
            DefaultAppPolicy::Direct,
            AppRuleAction::Proxy,
            "migrated-include",
        ),
    };

    let rules = normalized
        .processes
        .into_iter()
        .enumerate()
        .map(|(idx, entry)| {
            let is_path = entry.contains(['/', '\\']);
            let display_name = if is_path {
                entry
                    .rsplit(['/', '\\'])
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&entry)
                    .to_string()
            } else {
                entry.clone()
            };
            AppRule {
                id: format!("{id_prefix}-{}", idx + 1),
                name: display_name,
                enabled: true,
                action: rule_action,
                target_type: AppRuleTargetType::Default,
                target: None,
                process_names: if is_path { Vec::new() } else { vec![entry.clone()] },
                process_paths: if is_path { vec![entry] } else { Vec::new() },
                inherit_children: true,
                note: "从旧版桌面分应用列表自动迁移".to_string(),
                ..AppRule::default()
            }
        })
        .collect();

    AppRoutingConfig {
        enabled: true,
        default_policy,
        default_target: None,
        drop_quic_by_default: true,
        lan_bypass_whitelist: Vec::new(),
        rules,
        static_proxies: Vec::new(),
        migrated_from_legacy: true,
    }
    .normalized()
}

/// Structured degradation notice emitted when compiling [`AppRoutingConfig`] for
/// an engine (such as Mihomo) that lacks native hooks for specific features (R1 / R3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRuleDegradation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub feature: String,
    pub message: String,
}

/// Runtime options supplied when compiling [`AppRoutingConfig`] into kernel YAML.
#[derive(Debug, Clone, Default)]
pub struct AppRoutingCompileOptions {
    /// When `true`, IPv6 leak blocking takes strict priority over IPv6 direct whitelists (R2).
    pub ipv6_blocked: bool,
    /// Host default gateways excluded from LAN direct bypasses (R3).
    pub default_gateways: Vec<String>,
    /// Extra protected executable names (Billow + managed kernels) exempt from loops.
    pub extra_protected_processes: Vec<String>,
    /// Known proxy/group names in the active profile (for Fail-Closed missing-target checks).
    /// - `Some(set)`: strict membership check; an empty set means no named targets exist
    ///   (triggers Fail-Closed).
    /// - `None`: target catalog is unavailable/unknown (skip missing-target checks).
    pub available_targets: Option<BTreeSet<String>>,
}

/// Dual-engine compilation output for [`AppRoutingConfig`].
#[derive(Debug, Clone, Default)]
pub struct CompiledAppRouting {
    /// Full `x-billow-app-rules` YAML block for Billow Rust (`Engine::Rust`).
    pub rust_block: Option<Value>,
    /// Compatible Clash rules prepended to `rules:` for Mihomo (`Engine::Mihomo`).
    pub mihomo_prepend_rules: Vec<String>,
    /// Cross-subscription static proxy YAML entries to inject into `proxies:` on Mihomo.
    pub mihomo_extra_proxies: Vec<Value>,
    /// Explicit degradation warnings (empty on Rust unless platform-limited).
    pub degradations: Vec<AppRuleDegradation>,
    /// Whether `find-process-mode: always` must be enabled in the kernel config.
    pub requires_find_process: bool,
}

/// Compiles [`AppRoutingConfig`] for `engine`.
///
/// - `Engine::Rust`: emits the complete `x-billow-app-rules` block understood natively
///   by `billow-kernel` (including MSIX, cmdline/CWD filters, split-lanes, QUIC control,
///   Tailscale/LAN bypasses, static proxies, and system-exempt default policies).
/// - `Engine::Mihomo`: emits the compatible Clash `PROCESS-NAME` / `PROCESS-PATH` /
///   `AND` rule subset and records explicit [`AppRuleDegradation`] entries for every
///   Rust-only feature without failing or pretending unsupported hooks are active.
pub fn compile_app_routing_for_engine(
    config: &AppRoutingConfig,
    engine: Engine,
    options: &AppRoutingCompileOptions,
) -> Result<CompiledAppRouting, String> {
    config.validate_limits()?;
    let normalized = config.clone().normalized();
    normalized.validate()?;
    if !normalized.enabled {
        return Ok(CompiledAppRouting::default());
    }

    match engine {
        Engine::Rust => Ok(compile_for_rust(&normalized, options)),
        Engine::Mihomo => Ok(compile_for_mihomo(&normalized, options)),
    }
}

fn compile_for_rust(
    cfg: &AppRoutingConfig,
    options: &AppRoutingCompileOptions,
) -> CompiledAppRouting {
    let key = |s: &str| Value::String(s.to_string());
    let str_seq = |items: &[String]| {
        Value::Sequence(items.iter().map(|s| Value::String(s.clone())).collect())
    };

    let mut root = serde_yaml::Mapping::new();
    root.insert(key("enabled"), Value::Bool(true));
    root.insert(
        key("default-policy"),
        Value::String(cfg.default_policy.as_str().to_string()),
    );
    if let Some(ref target) = cfg.default_target {
        root.insert(key("default-target"), Value::String(target.clone()));
    }
    root.insert(
        key("drop-quic-by-default"),
        Value::Bool(cfg.drop_quic_by_default),
    );

    if !cfg.lan_bypass_whitelist.is_empty() {
        let mut lan_seq = Vec::with_capacity(cfg.lan_bypass_whitelist.len());
        for entry in &cfg.lan_bypass_whitelist {
            let mut m = serde_yaml::Mapping::new();
            m.insert(key("cidr"), Value::String(entry.cidr.clone()));
            if !entry.ports.is_empty() {
                m.insert(
                    key("ports"),
                    Value::Sequence(
                        entry
                            .ports
                            .iter()
                            .map(|p| Value::Number(u64::from(*p).into()))
                            .collect(),
                    ),
                );
            }
            lan_seq.push(Value::Mapping(m));
        }
        root.insert(key("lan-bypass-whitelist"), Value::Sequence(lan_seq));
    }

    if !options.default_gateways.is_empty() {
        root.insert(
            key("default-gateways"),
            str_seq(&options.default_gateways),
        );
    }

    // Always include Billow + managed kernel binaries in extra system exemptions.
    let mut protected = desktop_process::protected_process_names(&[]);
    for extra in &options.extra_protected_processes {
        let trimmed = extra.trim();
        if !trimmed.is_empty()
            && !protected
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(trimmed))
        {
            protected.push(trimmed.to_string());
        }
    }
    if !protected.is_empty() {
        root.insert(key("extra-system-exempt-processes"), str_seq(&protected));
    }

    // Cross-subscription static proxy nodes.
    let mut static_proxy_values = Vec::new();
    for sp in &cfg.static_proxies {
        if let Ok(mut val) = serde_yaml::from_str::<Value>(&sp.raw_yaml) {
            if let Some(m) = val.as_mapping_mut() {
                m.insert(key("name"), Value::String(sp.name.clone()));
                static_proxy_values.push(val);
            }
        }
    }
    if !static_proxy_values.is_empty() {
        root.insert(key("static-proxies"), Value::Sequence(static_proxy_values));
    }

    #[cfg(not(target_os = "windows"))]
    let mut degradations = Vec::new();
    #[cfg(target_os = "windows")]
    let degradations = Vec::new();
    let mut rules_seq = Vec::with_capacity(cfg.rules.len());
    for rule in &cfg.rules {
        #[cfg(not(target_os = "windows"))]
        if rule.enabled && !rule.msix_package_families.is_empty() {
            degradations.push(AppRuleDegradation {
                rule_id: Some(rule.id.clone()),
                feature: "msix_package_family".to_string(),
                message: format!(
                    "规则「{}」包含 Windows MSIX 包匹配，当前非 Windows 平台已跳过",
                    rule.name
                ),
            });
        }

        let mut rm = serde_yaml::Mapping::new();
        rm.insert(key("id"), Value::String(rule.id.clone()));
        rm.insert(key("name"), Value::String(rule.name.clone()));
        rm.insert(key("enabled"), Value::Bool(rule.enabled));
        rm.insert(
            key("action"),
            Value::String(rule.action.as_str().to_string()),
        );
        if rule.action == AppRuleAction::Proxy {
            if let Some(ref target) = rule.target {
                rm.insert(key("target"), Value::String(target.clone()));
            }
        }
        rm.insert(key("fail-closed"), Value::Bool(rule.fail_closed));
        rm.insert(key("kill-switch"), Value::Bool(rule.kill_switch));
        if !rule.process_names.is_empty() {
            rm.insert(key("process-names"), str_seq(&rule.process_names));
        }
        if !rule.process_paths.is_empty() {
            rm.insert(key("process-paths"), str_seq(&rule.process_paths));
        }
        if !rule.dir_prefixes.is_empty() {
            rm.insert(key("dir-prefixes"), str_seq(&rule.dir_prefixes));
        }
        if !rule.msix_package_families.is_empty() {
            rm.insert(
                key("msix-package-families"),
                str_seq(&rule.msix_package_families),
            );
        }
        if !rule.cmdline_patterns.is_empty() {
            rm.insert(key("cmdline-patterns"), str_seq(&rule.cmdline_patterns));
        }
        if !rule.cwd_prefixes.is_empty() {
            rm.insert(key("cwd-prefixes"), str_seq(&rule.cwd_prefixes));
        }
        rm.insert(
            key("filter-logic"),
            Value::String(rule.filter_logic.as_str().to_string()),
        );
        rm.insert(key("inherit-children"), Value::Bool(rule.inherit_children));
        if let Some(allow_quic) = rule.allow_quic {
            rm.insert(key("allow-quic"), Value::Bool(allow_quic));
        }
        rm.insert(key("bypass-tailscale"), Value::Bool(rule.bypass_tailscale));
        rm.insert(
            key("bypass-lan-whitelist"),
            Value::Bool(rule.bypass_lan_whitelist),
        );

        if !rule.split_lanes.is_empty() {
            let mut lanes_seq = Vec::with_capacity(rule.split_lanes.len());
            for lane in &rule.split_lanes {
                let mut lm = serde_yaml::Mapping::new();
                lm.insert(key("id"), Value::String(lane.id.clone()));
                lm.insert(key("name"), Value::String(lane.name.clone()));
                lm.insert(key("enabled"), Value::Bool(lane.enabled));
                lm.insert(key("priority"), Value::Number(i64::from(lane.priority).into()));
                if !lane.child_processes.is_empty() {
                    lm.insert(key("child-processes"), str_seq(&lane.child_processes));
                }
                if !lane.domains.is_empty() {
                    lm.insert(key("domains"), str_seq(&lane.domains));
                }
                if !lane.presets.is_empty() {
                    let presets: Vec<Value> = lane
                        .presets
                        .iter()
                        .map(|p| Value::String(p.as_str().to_string()))
                        .collect();
                    lm.insert(key("presets"), Value::Sequence(presets));
                }
                lm.insert(
                    key("action"),
                    Value::String(lane.action.as_str().to_string()),
                );
                if let Some(ref target) = lane.target {
                    lm.insert(key("target"), Value::String(target.clone()));
                }
                if let Some(allow_quic) = lane.allow_quic {
                    lm.insert(key("allow-quic"), Value::Bool(allow_quic));
                }
                lanes_seq.push(Value::Mapping(lm));
            }
            rm.insert(key("split-lanes"), Value::Sequence(lanes_seq));
        }

        rules_seq.push(Value::Mapping(rm));
    }
    root.insert(key("rules"), Value::Sequence(rules_seq));

    CompiledAppRouting {
        rust_block: Some(Value::Mapping(root)),
        mihomo_prepend_rules: Vec::new(),
        mihomo_extra_proxies: Vec::new(),
        degradations,
        requires_find_process: true,
    }
}

fn compile_for_mihomo(
    cfg: &AppRoutingConfig,
    options: &AppRoutingCompileOptions,
) -> CompiledAppRouting {
    let mut prepend_rules = Vec::new();
    let mut degradations = Vec::new();
    let mut extra_proxies = Vec::new();

    // Always protect Billow and managed kernels from proxy loops.
    let mut protected = desktop_process::protected_process_names(&[]);
    for extra in &options.extra_protected_processes {
        let trimmed = extra.trim();
        if !trimmed.is_empty()
            && !protected
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(trimmed))
        {
            protected.push(trimmed.to_string());
        }
    }
    for name in &protected {
        if !name.contains([',', '(', ')']) {
            prepend_rules.push(format!("PROCESS-NAME,{name},DIRECT"));
        }
    }

    // Collect cross-subscription static proxies so Mihomo can reference them.
    let key = |s: &str| Value::String(s.to_string());
    for sp in &cfg.static_proxies {
        if let Ok(mut val) = serde_yaml::from_str::<Value>(&sp.raw_yaml) {
            if let Some(m) = val.as_mapping_mut() {
                m.insert(key("name"), Value::String(sp.name.clone()));
                extra_proxies.push(val);
            }
        }
    }

    if cfg.drop_quic_by_default {
        degradations.push(AppRuleDegradation {
            rule_id: None,
            feature: "quic_drop_control".to_string(),
            message: "按应用规则控制 QUIC (UDP/443) 丢弃/放行仅 Billow Rust 版支持，Mihomo 版已降级".to_string(),
        });
    }

    let mut has_child_inheritance = false;
    let mut default_proxy_matchers: Vec<String> = Vec::new();
    for rule in &cfg.rules {
        if !rule.enabled {
            continue;
        }
        if rule.inherit_children {
            has_child_inheritance = true;
        }
        if !rule.msix_package_families.is_empty() {
            degradations.push(AppRuleDegradation {
                rule_id: Some(rule.id.clone()),
                feature: "msix_package_family".to_string(),
                message: format!(
                    "规则「{}」的 MSIX 包匹配仅 Billow Rust 版支持，Mihomo 版已跳过 MSIX 条件",
                    rule.name
                ),
            });
        }
        if rule.has_runtime_filters() {
            degradations.push(AppRuleDegradation {
                rule_id: Some(rule.id.clone()),
                feature: "shared_runtime_filters".to_string(),
                message: format!(
                    "规则「{}」的共享运行时命令行/CWD 过滤仅 Billow Rust 版支持，Mihomo 版已跳过该规则以避免误匹配同宿主进程",
                    rule.name
                ),
            });
            // Safety: NEVER widen a cmdline/CWD-scoped shared-runtime rule to match every `node.exe`/`python.exe`!
            continue;
        }
        if !rule.dir_prefixes.is_empty() {
            degradations.push(AppRuleDegradation {
                rule_id: Some(rule.id.clone()),
                feature: "dir_prefix_matching".to_string(),
                message: format!(
                    "规则「{}」的目录前缀匹配在 Mihomo 版仅支持进程名/精确路径",
                    rule.name
                ),
            });
        }
        if rule.allow_quic.is_some() {
            degradations.push(AppRuleDegradation {
                rule_id: Some(rule.id.clone()),
                feature: "per_rule_quic".to_string(),
                message: format!(
                    "规则「{}」的按规则 QUIC 开关仅 Billow Rust 版支持",
                    rule.name
                ),
            });
        }

        // Build Clash process matcher expressions for this rule.
        let mut proc_matchers = Vec::new();
        for p in &rule.process_names {
            if !p.contains([',', '(', ')']) {
                proc_matchers.push(format!("PROCESS-NAME,{p}"));
            }
        }
        for p in &rule.process_paths {
            if !p.contains([',', '(', ')']) {
                proc_matchers.push(format!("PROCESS-PATH,{p}"));
            }
        }
        if proc_matchers.is_empty() {
            continue;
        }

        // For Proxy rules: emit per-rule Tailscale bypass, LAN whitelist bypass (excluding 53/853!), and domain split-lanes BEFORE the main rule.
        if rule.action == AppRuleAction::Proxy {
            if rule.bypass_tailscale {
                let mut ts_cidrs = vec!["100.64.0.0/10"];
                if !options.ipv6_blocked {
                    ts_cidrs.push("fd7a:115c:a1e0::/48");
                }
                for pm in &proc_matchers {
                    for cidr in &ts_cidrs {
                        let kind = if cidr.contains(':') { "IP-CIDR6" } else { "IP-CIDR" };
                        prepend_rules.push(format!(
                            "AND,(({pm}),({kind},{cidr},no-resolve),(NOT,((DST-PORT,53))),(NOT,((DST-PORT,853)))),DIRECT"
                        ));
                    }
                }
            }

            if rule.bypass_lan_whitelist && !cfg.lan_bypass_whitelist.is_empty() {
                let (gw_v4_exclusions, gw_v6_exclusions) =
                    gateway_exclusion_clauses(&options.default_gateways);
                for entry in &cfg.lan_bypass_whitelist {
                    let cidr = entry.cidr.trim();
                    if cidr.is_empty() {
                        continue;
                    }
                    let is_v6 = cidr.contains(':');
                    if is_v6 && options.ipv6_blocked {
                        continue;
                    }
                    let normalized_cidr = canonical_cidr(cidr).unwrap_or_else(|| cidr.to_string());
                    let kind = if is_v6 { "IP-CIDR6" } else { "IP-CIDR" };
                    let gw_clauses = if is_v6 {
                        &gw_v6_exclusions
                    } else {
                        &gw_v4_exclusions
                    };
                    for pm in &proc_matchers {
                        if entry.ports.is_empty() {
                            let mut parts = vec![
                                format!("({pm})"),
                                format!("({kind},{normalized_cidr},no-resolve)"),
                            ];
                            parts.extend(gw_clauses.iter().cloned());
                            parts.push("(NOT,((DST-PORT,53)))".to_string());
                            parts.push("(NOT,((DST-PORT,853)))".to_string());
                            prepend_rules.push(format!("AND,({}),DIRECT", parts.join(",")));
                        } else {
                            for &port in &entry.ports {
                                if FORBIDDEN_BYPASS_PORTS.contains(&port) {
                                    continue;
                                }
                                let mut parts = vec![
                                    format!("({pm})"),
                                    format!("({kind},{normalized_cidr},no-resolve)"),
                                    format!("(DST-PORT,{port})"),
                                ];
                                parts.extend(gw_clauses.iter().cloned());
                                prepend_rules.push(format!("AND,({}),DIRECT", parts.join(",")));
                            }
                        }
                    }
                }
            }

            // Compile compatible domain/preset split-lanes; note degradation for child-process lanes.
            for lane in &rule.split_lanes {
                if !lane.enabled {
                    continue;
                }
                if !lane.child_processes.is_empty() {
                    degradations.push(AppRuleDegradation {
                        rule_id: Some(rule.id.clone()),
                        feature: "split_lane_child_processes".to_string(),
                        message: format!(
                            "规则「{}」的副通道「{}」包含按衍生子进程分流，仅 Billow Rust 版支持",
                            rule.name, lane.name
                        ),
                    });
                }
                let mut lane_domains = lane.domains.clone();
                for preset in &lane.presets {
                    lane_domains.extend(preset.domains().iter().map(|d| (*d).to_string()));
                }
                if lane.action == SplitLaneAction::DefaultRules {
                    if rule.target.is_some() {
                        degradations.push(AppRuleDegradation {
                            rule_id: Some(rule.id.clone()),
                            feature: "split_lane_default_rules".to_string(),
                            message: format!(
                                "规则「{}」的副通道「{}」动作「跟随默认分流」在主规则绑定固定目标时仅 Billow Rust 版支持，Mihomo 版已跳过",
                                rule.name, lane.name
                            ),
                        });
                    }
                    continue;
                }
                if lane_domains.is_empty() {
                    continue;
                }
                let lane_target = match lane.action {
                    SplitLaneAction::Direct => Some("DIRECT".to_string()),
                    SplitLaneAction::Block => Some("REJECT".to_string()),
                    SplitLaneAction::Target => lane.target.as_deref().map(|t| {
                        let missing = is_named_target_missing(
                            t,
                            options.available_targets.as_ref(),
                            &cfg.static_proxies,
                        );
                        if missing && (rule.fail_closed || rule.kill_switch) {
                            "REJECT".to_string()
                        } else {
                            t.to_string()
                        }
                    }),
                    SplitLaneAction::DefaultRules => None,
                };
                if let Some(target) = lane_target {
                    for pm in &proc_matchers {
                        for dom in &lane_domains {
                            if let Some(dom_expr) = domain_pattern_to_clash_expr(dom) {
                                if target.eq_ignore_ascii_case("DIRECT") {
                                    prepend_rules.push(format!(
                                        "AND,(({pm}),({dom_expr}),(NOT,((DST-PORT,53))),(NOT,((DST-PORT,853)))),DIRECT"
                                    ));
                                } else {
                                    prepend_rules.push(format!("AND,(({pm}),({dom_expr})),{target}"));
                                }
                            }
                        }
                    }
                }
            }
        }

        // Main per-app rule line for Mihomo.
        match rule.action {
            AppRuleAction::Direct => {
                for pm in &proc_matchers {
                    prepend_rules.push(format!("{pm},DIRECT"));
                }
            }
            AppRuleAction::Block => {
                for pm in &proc_matchers {
                    prepend_rules.push(format!("{pm},REJECT"));
                }
            }
            AppRuleAction::Proxy => {
                if let Some(ref target) = rule.target {
                    let missing = is_named_target_missing(
                        target,
                        options.available_targets.as_ref(),
                        &cfg.static_proxies,
                    );
                    let effective_target = if missing && (rule.fail_closed || rule.kill_switch) {
                        "REJECT"
                    } else {
                        target.as_str()
                    };
                    for pm in &proc_matchers {
                        prepend_rules.push(format!("{pm},{effective_target}"));
                    }
                } else {
                    default_proxy_matchers.extend(proc_matchers);
                }
            }
        }
    }

    if cfg.default_policy == DefaultAppPolicy::Direct {
        if default_proxy_matchers.is_empty() {
            // Explicit Direct / Block / fixed-target Proxy rules have already been
            // emitted above. Route all remaining unmatched application traffic directly
            // while upholding the R2/R3 redline (DNS 53/853 never bypass directly).
            prepend_rules.push(
                "AND,((OR,((NETWORK,TCP),(NETWORK,UDP))),(NOT,((DST-PORT,53))),(NOT,((DST-PORT,853)))),DIRECT"
                    .to_string(),
            );
        } else if default_proxy_matchers.len() == 1 {
            prepend_rules.push(format!(
                "AND,((NOT,(({}))),(NOT,((DST-PORT,53))),(NOT,((DST-PORT,853)))),DIRECT",
                default_proxy_matchers[0]
            ));
        } else {
            let inner = default_proxy_matchers
                .iter()
                .map(|m| format!("({m})"))
                .collect::<Vec<_>>()
                .join(",");
            prepend_rules.push(format!(
                "AND,((NOT,((OR,({inner})))),(NOT,((DST-PORT,53))),(NOT,((DST-PORT,853)))),DIRECT"
            ));
        }
    }

    if cfg.default_policy == DefaultAppPolicy::Proxy {
        if let Some(ref target) = cfg.default_target {
            degradations.push(AppRuleDegradation {
                rule_id: None,
                feature: "default_policy_target".to_string(),
                message: format!(
                    "默认应用策略指定固定目标「{target}」（含系统组件自动豁免）仅 Billow Rust 版支持，Mihomo 版已按配置默认规则分流"
                ),
            });
        }
    }

    if has_child_inheritance {
        degradations.push(AppRuleDegradation {
            rule_id: None,
            feature: "child_process_inheritance".to_string(),
            message: "全链路子进程与墓碑血缘继承仅 Billow Rust 版支持，Mihomo 版仅匹配发起连接的直接进程".to_string(),
        });
    }

    if cfg.default_policy == DefaultAppPolicy::Block {
        degradations.push(AppRuleDegradation {
            rule_id: None,
            feature: "default_policy_block".to_string(),
            message: "默认应用策略「阻止」（含系统组件自动豁免）仅 Billow Rust 版支持，Mihomo 版已降级".to_string(),
        });
    }

    CompiledAppRouting {
        rust_block: None,
        mihomo_prepend_rules: prepend_rules,
        mihomo_extra_proxies: extra_proxies,
        degradations,
        requires_find_process: true,
    }
}

/// Platform-independent specification bridged to `win_service::PersistentAppLockRule` (R8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistentWfpAppRuleSpec {
    pub id: String,
    pub image_path: Option<PathBuf>,
    pub msix_package_family: Option<String>,
    /// `true` for explicit `Block` rules, `false` for `KillSwitch` rules.
    pub is_block: bool,
    pub has_cmdline_or_cwd_filter: bool,
    pub targets_direct: bool,
    pub target_available: bool,
    pub allow_lan_whitelist: bool,
}

/// Extracts Windows persistent WFP app lock specifications from [`AppRoutingConfig`] (R8).
///
/// Mirrors every R3/R8 safety boundary:
/// - Shared-runtime rules with `cmdline_patterns` or `cwd_prefixes` are marked
///   `has_cmdline_or_cwd_filter = true` (and skipped by WFP planner);
/// - Rules targeting `DIRECT` are marked `targets_direct = true`;
/// - When `available_targets` is `Some(set)`, rules whose bound target is absent from
///   `set` (including when `set` is empty!) and not in `static_proxies` get
///   `target_available = false` so the WFP dynamic permit is withheld and persistent
///   Fail-Closed blocking activates. Only pass `None` when the target catalog is unknown.
pub fn to_persistent_wfp_app_rules(
    config: &AppRoutingConfig,
    available_targets: Option<&BTreeSet<String>>,
) -> Vec<PersistentWfpAppRuleSpec> {
    if !config.enabled {
        return Vec::new();
    }
    let static_names: BTreeSet<&str> = config
        .static_proxies
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    let mut specs = Vec::new();
    for rule in &config.rules {
        if !rule.enabled {
            continue;
        }
        let is_block = rule.action == AppRuleAction::Block;
        if !is_block && !rule.kill_switch {
            continue;
        }
        let has_filter = rule.has_runtime_filters();
        let targets_direct = rule.targets_direct();
        let target_available = if is_block || targets_direct {
            false
        } else if let Some(ref target) = rule.target {
            match available_targets {
                Some(set) => set.contains(target) || static_names.contains(target.as_str()),
                None => true,
            }
        } else {
            true
        };

        if rule.process_paths.is_empty() && rule.msix_package_families.is_empty() {
            // Emit one spec with None target so the WFP planner explicitly reports it as skipped.
            specs.push(PersistentWfpAppRuleSpec {
                id: rule.id.clone(),
                image_path: None,
                msix_package_family: None,
                is_block,
                has_cmdline_or_cwd_filter: has_filter,
                targets_direct,
                target_available,
                allow_lan_whitelist: rule.bypass_lan_whitelist,
            });
            continue;
        }

        for (i, path) in rule.process_paths.iter().enumerate() {
            specs.push(PersistentWfpAppRuleSpec {
                id: if i == 0 && rule.msix_package_families.is_empty() {
                    rule.id.clone()
                } else {
                    format!("{}:path:{i}", rule.id)
                },
                image_path: Some(PathBuf::from(path)),
                msix_package_family: None,
                is_block,
                has_cmdline_or_cwd_filter: has_filter,
                targets_direct,
                target_available,
                allow_lan_whitelist: rule.bypass_lan_whitelist,
            });
        }
        for (i, family) in rule.msix_package_families.iter().enumerate() {
            specs.push(PersistentWfpAppRuleSpec {
                id: if i == 0 && rule.process_paths.is_empty() {
                    rule.id.clone()
                } else {
                    format!("{}:msix:{i}", rule.id)
                },
                image_path: None,
                msix_package_family: Some(family.clone()),
                is_block,
                has_cmdline_or_cwd_filter: has_filter,
                targets_direct,
                target_available,
                allow_lan_whitelist: rule.bypass_lan_whitelist,
            });
        }
    }
    specs
}

// ---------------------------------------------------------------------------
// Helpers & validation utilities
// ---------------------------------------------------------------------------

fn is_named_target_missing(
    target: &str,
    available_targets: Option<&BTreeSet<String>>,
    static_proxies: &[StaticAppProxy],
) -> bool {
    let Some(set) = available_targets else {
        return false;
    };
    !set.contains(target) && !static_proxies.iter().any(|sp| sp.name == target)
}

fn gateway_exclusion_clauses(default_gateways: &[String]) -> (Vec<String>, Vec<String>) {
    let mut v4_seen = BTreeSet::new();
    let mut v6_seen = BTreeSet::new();
    let mut v4_clauses = Vec::new();
    let mut v6_clauses = Vec::new();
    for raw in default_gateways {
        let trimmed = raw.trim();
        let ip_part = trimmed.split('/').next().unwrap_or("").trim();
        if let Ok(ip) = ip_part.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    let s = v4.to_string();
                    if v4_seen.insert(s.clone()) {
                        v4_clauses.push(format!("(NOT,((IP-CIDR,{s}/32,no-resolve)))"));
                    }
                }
                IpAddr::V6(v6) => {
                    let s = v6.to_string();
                    if v6_seen.insert(s.clone()) {
                        v6_clauses.push(format!("(NOT,((IP-CIDR6,{s}/128,no-resolve)))"));
                    }
                }
            }
        }
    }
    (v4_clauses, v6_clauses)
}

fn clean_single_line(raw: &str, max_chars: usize) -> String {
    raw.trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(max_chars)
        .collect()
}

fn clean_optional_text(raw: Option<String>, max_chars: usize) -> Option<String> {
    raw.map(|s| clean_single_line(&s, max_chars))
        .filter(|s| !s.is_empty())
}

fn clean_string_list(items: Vec<String>, max_items: usize, max_chars: usize) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in items {
        let cleaned = clean_single_line(&item, max_chars);
        if cleaned.is_empty() {
            continue;
        }
        let key = cleaned.to_ascii_lowercase();
        if seen.insert(key) {
            out.push(cleaned);
            if out.len() >= max_items {
                break;
            }
        }
    }
    out
}

fn validate_path_no_traversal(path: &str, require_absolute: bool, label: &str) -> Result<(), String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(format!("{label}不能为空"));
    }
    for segment in trimmed.split(['/', '\\']) {
        if segment == ".." {
            return Err(format!("{label}「{trimmed}」不允许包含 `..` 路径穿越段"));
        }
    }
    if require_absolute && !is_absolute_path_str(trimmed) {
        return Err(format!(
            "{label}「{trimmed}」必须是绝对路径（例如 C:\\Workspace 或 /Users/dev/project）"
        ));
    }
    Ok(())
}

fn is_absolute_path_str(path: &str) -> bool {
    if path.starts_with('/') || path.starts_with(r"\\") {
        return true;
    }
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn validate_domain_pattern(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) || trimmed.contains([',', '(', ')']) {
        return Err(format!("副通道域名模式「{trimmed}」格式无效"));
    }
    let body = trimmed
        .strip_prefix("+.")
        .or_else(|| trimmed.strip_prefix("*."))
        .unwrap_or(trimmed);
    if body.is_empty() || body.starts_with('.') || body.ends_with('.') || body.contains("..") {
        return Err(format!("副通道域名模式「{trimmed}」格式无效"));
    }
    Ok(())
}

fn domain_pattern_to_clash_expr(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains([',', '(', ')']) {
        return None;
    }
    if let Some(suffix) = trimmed.strip_prefix("+.") {
        Some(format!("DOMAIN-SUFFIX,{suffix}"))
    } else if let Some(suffix) = trimmed.strip_prefix("*.") {
        Some(format!("DOMAIN-SUFFIX,{suffix}"))
    } else {
        Some(format!("DOMAIN,{trimmed}"))
    }
}

fn canonical_cidr(raw: &str) -> Option<String> {
    let text = raw.trim();
    if let Some((ip_part, prefix_part)) = text.split_once('/') {
        let ip: IpAddr = ip_part.trim().parse().ok()?;
        let prefix: u8 = prefix_part.trim().parse().ok()?;
        match ip {
            IpAddr::V4(v4) if prefix <= 32 => {
                let mask = if prefix == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - u32::from(prefix))
                };
                Some(format!("{}/{}", Ipv4Addr::from(u32::from(v4) & mask), prefix))
            }
            IpAddr::V6(v6) if prefix <= 128 => {
                let mask = if prefix == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - u32::from(prefix))
                };
                Some(format!("{}/{}", Ipv6Addr::from(u128::from(v6) & mask), prefix))
            }
            _ => None,
        }
    } else {
        let ip: IpAddr = text.parse().ok()?;
        match ip {
            IpAddr::V4(v4) => Some(format!("{v4}/32")),
            IpAddr::V6(v6) => Some(format!("{v6}/128")),
        }
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || (a == 100 && (64..=127).contains(&b))
}

fn is_private_v6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 ULA
        || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
}

/// Validates that `raw` is a private IP or CIDR (rejecting public internet ranges
/// and overly broad `/0` prefixes).
pub fn is_private_ip_or_cidr(raw: &str) -> bool {
    let text = raw.trim();
    let (ip_str, prefix_opt) = match text.split_once('/') {
        Some((ip, p)) => (ip.trim(), Some(p.trim())),
        None => (text, None),
    };
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => {
            let prefix = match prefix_opt {
                Some(p) => match p.parse::<u8>() {
                    Ok(v) if v <= 32 => v,
                    _ => return false,
                },
                None => 32,
            };
            if prefix == 0 {
                return false;
            }
            let mask = u32::MAX << (32 - u32::from(prefix));
            let start = Ipv4Addr::from(u32::from(v4) & mask);
            let end = Ipv4Addr::from(u32::from(start) | !mask);
            is_private_v4(start) && is_private_v4(end)
        }
        IpAddr::V6(v6) => {
            let prefix = match prefix_opt {
                Some(p) => match p.parse::<u8>() {
                    Ok(v) if v <= 128 => v,
                    _ => return false,
                },
                None => 128,
            };
            if prefix < 7 {
                return false;
            }
            let mask = u128::MAX << (128 - u32::from(prefix));
            let start = Ipv6Addr::from(u128::from(v6) & mask);
            let end = Ipv6Addr::from(u128::from(start) | !mask);
            is_private_v6(start) && is_private_v6(end)
        }
    }
}

/// Maps `StaticAppProxy` names for quick lookup.
pub fn static_proxy_map(cfg: &AppRoutingConfig) -> BTreeMap<String, &StaticAppProxy> {
    cfg.static_proxies
        .iter()
        .map(|sp| (sp.name.clone(), sp))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{DesktopAppSplit, DesktopAppSplitMode};

    #[test]
    fn migrates_legacy_desktop_app_split_exclude_and_include_losslessly() {
        let exclude = DesktopAppSplit {
            enabled: true,
            mode: DesktopAppSplitMode::Exclude,
            processes: vec![
                "Steam.exe".into(),
                r"C:\Tools\git.exe".into(),
                "billow-kernel.exe".into(), // protected -> stripped
            ],
        };
        let migrated = migrate_from_desktop_app_split(&exclude);
        assert!(migrated.enabled);
        assert!(migrated.migrated_from_legacy);
        assert_eq!(migrated.default_policy, DefaultAppPolicy::Proxy);
        assert_eq!(migrated.rules.len(), 2);
        assert_eq!(migrated.rules[0].action, AppRuleAction::Direct);
        assert_eq!(migrated.rules[0].process_names, vec!["Steam.exe"]);
        assert_eq!(migrated.rules[1].process_paths, vec![r"C:\Tools\git.exe"]);

        let include = DesktopAppSplit {
            enabled: true,
            mode: DesktopAppSplitMode::Include,
            processes: vec!["Cursor.exe".into()],
        };
        let migrated_inc = migrate_from_desktop_app_split(&include);
        assert!(migrated_inc.enabled);
        assert_eq!(migrated_inc.default_policy, DefaultAppPolicy::Direct);
        assert_eq!(migrated_inc.rules.len(), 1);
        assert_eq!(migrated_inc.rules[0].action, AppRuleAction::Proxy);
        assert_eq!(migrated_inc.rules[0].target_type, AppRuleTargetType::Default);
    }

    #[test]
    fn validates_security_redlines_paths_ports_and_kill_switch() {
        // 1) Reject .. path traversal & relative CWD.
        let bad_cwd = AppRoutingConfig {
            enabled: true,
            rules: vec![AppRule {
                id: "r1".into(),
                name: "Node".into(),
                process_names: vec!["node.exe".into()],
                cwd_prefixes: vec!["relative/path".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(bad_cwd.validate().is_err());

        let traversal = AppRoutingConfig {
            enabled: true,
            rules: vec![AppRule {
                id: "r1".into(),
                name: "Node".into(),
                process_names: vec!["node.exe".into()],
                cwd_prefixes: vec![r"C:\work\..\secret".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(traversal.validate().is_err());

        // 2) Reject Kill Switch on shared-runtime cmdline/CWD rules or DIRECT rules.
        let ks_runtime = AppRoutingConfig {
            enabled: true,
            rules: vec![AppRule {
                id: "r2".into(),
                name: "Node KS".into(),
                action: AppRuleAction::Proxy,
                target_type: AppRuleTargetType::Group,
                target: Some("AI".into()),
                process_paths: vec![r"C:\Program Files\nodejs\node.exe".into()],
                cwd_prefixes: vec![r"C:\Projects\ai".into()],
                kill_switch: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(ks_runtime.validate().is_err());

        let ks_direct = AppRoutingConfig {
            enabled: true,
            rules: vec![AppRule {
                id: "r3".into(),
                name: "Direct KS".into(),
                action: AppRuleAction::Direct,
                process_paths: vec![r"C:\Tools\app.exe".into()],
                kill_switch: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(ks_direct.validate().is_err());

        // 3) Reject DNS ports 53/853 and public IPs in LAN bypass whitelist.
        let bad_dns_port = AppRoutingConfig {
            enabled: true,
            lan_bypass_whitelist: vec![LanBypassWhitelistEntry {
                cidr: "192.168.1.0/24".into(),
                ports: vec![53],
                note: String::new(),
            }],
            ..Default::default()
        };
        assert!(bad_dns_port.validate().is_err());

        let public_ip = AppRoutingConfig {
            enabled: true,
            lan_bypass_whitelist: vec![LanBypassWhitelistEntry {
                cidr: "8.8.8.8/32".into(),
                ports: vec![],
                note: String::new(),
            }],
            ..Default::default()
        };
        assert!(public_ip.validate().is_err());

        // 4) Protect Billow / kernel binaries from Block/Proxy rules.
        let loop_rule = AppRoutingConfig {
            enabled: true,
            rules: vec![AppRule {
                id: "r4".into(),
                name: "Loop".into(),
                action: AppRuleAction::Block,
                process_names: vec!["billow-kernel.exe".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(loop_rule.validate().is_err());
    }

    #[test]
    fn compiles_full_rust_block_and_degraded_mihomo_subset_with_annotations() {
        let cfg = AppRoutingConfig {
            enabled: true,
            default_policy: DefaultAppPolicy::Direct,
            drop_quic_by_default: true,
            lan_bypass_whitelist: vec![LanBypassWhitelistEntry {
                cidr: "192.168.50.0/24".into(),
                ports: vec![443, 8443],
                note: "NAS".into(),
            }],
            rules: vec![
                AppRule {
                    id: "cursor".into(),
                    name: "Cursor".into(),
                    action: AppRuleAction::Proxy,
                    target_type: AppRuleTargetType::Group,
                    target: Some("AI".into()),
                    process_names: vec!["Cursor.exe".into()],
                    msix_package_families: vec!["Cursor.App_12345".into()],
                    bypass_tailscale: true,
                    bypass_lan_whitelist: true,
                    split_lanes: vec![SplitLaneRule {
                        id: "pkg".into(),
                        name: "Packages".into(),
                        enabled: true,
                        priority: 1,
                        child_processes: vec!["npm.exe".into()],
                        domains: vec!["+.custom-cdn.example".into()],
                        presets: vec![SplitLanePreset::DevPackageManagers],
                        action: SplitLaneAction::Direct,
                        target: None,
                        allow_quic: None,
                    }],
                    ..Default::default()
                },
                AppRule {
                    id: "node-proj".into(),
                    name: "Node AI Workspace".into(),
                    action: AppRuleAction::Proxy,
                    target_type: AppRuleTargetType::Group,
                    target: Some("AI".into()),
                    process_names: vec!["node.exe".into()],
                    cwd_prefixes: vec![r"C:\Work\ai-agent".into()],
                    cmdline_patterns: vec!["*codex*".into()],
                    filter_logic: RuntimeFilterLogic::And,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let mut available = BTreeSet::new();
        available.insert("AI".to_string());
        let opts = AppRoutingCompileOptions {
            ipv6_blocked: true,
            default_gateways: vec!["192.168.50.1".into()],
            extra_protected_processes: Vec::new(),
            available_targets: Some(available.clone()),
        };

        // Rust compiles full x-billow-app-rules block.
        let rust_compiled = compile_app_routing_for_engine(&cfg, Engine::Rust, &opts).unwrap();
        let block = rust_compiled.rust_block.expect("rust block present");
        assert_eq!(block.get("enabled").and_then(Value::as_bool), Some(true));
        assert_eq!(
            block.get("default-policy").and_then(Value::as_str),
            Some("direct")
        );
        let rules = block.get("rules").and_then(Value::as_sequence).unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(
            rules[0].get("msix-package-families").and_then(Value::as_sequence).unwrap().len(),
            1
        );
        assert_eq!(
            rules[1].get("cwd-prefixes").and_then(Value::as_sequence).unwrap()[0].as_str(),
            Some(r"C:\Work\ai-agent")
        );

        // Mihomo compiles compatible subset, skips runtime-filtered rule safely, excludes 53/853 & IPv6, and reports degradations.
        let mihomo_compiled = compile_app_routing_for_engine(&cfg, Engine::Mihomo, &opts).unwrap();
        assert!(mihomo_compiled.rust_block.is_none());
        assert!(mihomo_compiled.mihomo_prepend_rules.iter().any(|r| r == "PROCESS-NAME,Cursor.exe,AI"));
        assert!(
            !mihomo_compiled
                .mihomo_prepend_rules
                .iter()
                .any(|r| r.contains("node.exe")),
            "Mihomo must not widen cmdline/CWD-filtered node.exe rule to all node.exe processes"
        );
        assert!(
            !mihomo_compiled
                .mihomo_prepend_rules
                .iter()
                .any(|r| r.contains("fd7a:115c:a1e0::/48")),
            "IPv6 Tailscale bypass must be suppressed when ipv6_blocked is true"
        );
        assert!(mihomo_compiled
            .mihomo_prepend_rules
            .iter()
            .any(|r| r.contains("100.64.0.0/10") && r.contains("NOT,((DST-PORT,53))")));
        let features: BTreeSet<&str> = mihomo_compiled
            .degradations
            .iter()
            .map(|d| d.feature.as_str())
            .collect();
        assert!(features.contains("msix_package_family"));
        assert!(features.contains("shared_runtime_filters"));
        assert!(features.contains("split_lane_child_processes"));
        assert!(features.contains("child_process_inheritance"));

        // Presets preview returns all 4 presets with non-empty domain lists.
        let presets = builtin_split_lane_presets();
        assert_eq!(presets.len(), 4);
        assert!(presets.iter().all(|p| !p.domains.is_empty()));

        // Persistent WFP specs reflect kill_switch & target availability.
        let mut cfg_ks = cfg.clone();
        cfg_ks.rules[0].process_paths = vec![r"C:\Apps\Cursor\Cursor.exe".into()];
        cfg_ks.rules[0].kill_switch = true;
        let specs = to_persistent_wfp_app_rules(&cfg_ks, Some(&available));
        assert_eq!(specs.len(), 2); // 1 path + 1 msix
        assert!(specs.iter().all(|s| !s.has_cmdline_or_cwd_filter && s.target_available));
    }

    #[test]
    fn empty_available_targets_triggers_fail_closed_for_mihomo_and_wfp() {
        let cfg = AppRoutingConfig {
            enabled: true,
            default_policy: DefaultAppPolicy::Direct,
            rules: vec![AppRule {
                id: "cursor".into(),
                name: "Cursor".into(),
                action: AppRuleAction::Proxy,
                target_type: AppRuleTargetType::Group,
                target: Some("AI".into()),
                fail_closed: true,
                kill_switch: true,
                process_names: vec!["Cursor.exe".into()],
                process_paths: vec![r"C:\Apps\Cursor\Cursor.exe".into()],
                ..Default::default()
            }],
            ..Default::default()
        };

        let empty = BTreeSet::new();

        // Persistent WFP: Some(&empty) must mark target_available = false (Fail-Closed).
        let specs = to_persistent_wfp_app_rules(&cfg, Some(&empty));
        assert_eq!(specs.len(), 1);
        assert!(
            !specs[0].target_available,
            "empty available_targets set must Fail-Closed instead of Fail-Open"
        );
        // None means catalog unknown -> allowed.
        let unknown_specs = to_persistent_wfp_app_rules(&cfg, None);
        assert!(unknown_specs[0].target_available);

        // Mihomo compile: Some(empty) must degrade fail_closed rule to REJECT.
        let opts = AppRoutingCompileOptions {
            available_targets: Some(empty),
            ..Default::default()
        };
        let compiled = compile_app_routing_for_engine(&cfg, Engine::Mihomo, &opts).unwrap();
        assert!(
            compiled
                .mihomo_prepend_rules
                .iter()
                .any(|r| r == "PROCESS-NAME,Cursor.exe,REJECT"),
            "empty available_targets must degrade fail_closed rule to REJECT: {:?}",
            compiled.mihomo_prepend_rules
        );
    }

    #[test]
    fn normalized_clears_stale_target_when_switched_back_to_default() {
        let cfg = AppRoutingConfig {
            enabled: true,
            rules: vec![AppRule {
                id: "cursor".into(),
                name: "Cursor".into(),
                action: AppRuleAction::Proxy,
                target_type: AppRuleTargetType::Default,
                target: Some("DIRECT".into()), // stale target left over from previous edit
                kill_switch: true,
                process_names: vec!["Cursor.exe".into()],
                process_paths: vec![r"C:\Apps\Cursor\Cursor.exe".into()],
                ..Default::default()
            }],
            ..Default::default()
        }
        .normalized();

        assert_eq!(cfg.rules[0].target, None);
        assert_eq!(cfg.rules[0].target_type, AppRuleTargetType::Default);
        assert!(cfg.validate().is_ok());

        let rust_compiled =
            compile_app_routing_for_engine(&cfg, Engine::Rust, &AppRoutingCompileOptions::default())
                .unwrap();
        let rules = rust_compiled
            .rust_block
            .unwrap()
            .get("rules")
            .and_then(Value::as_sequence)
            .unwrap()
            .clone();
        assert!(rules[0].get("target").is_none());

        let mihomo_compiled = compile_app_routing_for_engine(
            &cfg,
            Engine::Mihomo,
            &AppRoutingCompileOptions::default(),
        )
        .unwrap();
        assert!(
            !mihomo_compiled
                .mihomo_prepend_rules
                .iter()
                .any(|r| r == "PROCESS-NAME,Cursor.exe,DIRECT")
        );
    }

    #[test]
    fn mihomo_emits_direct_fallback_excludes_default_gateways_and_reports_degradations() {
        let cfg = AppRoutingConfig {
            enabled: true,
            default_policy: DefaultAppPolicy::Direct,
            lan_bypass_whitelist: vec![LanBypassWhitelistEntry {
                cidr: "192.168.50.0/24".into(),
                ports: vec![],
                note: "LAN".into(),
            }],
            rules: vec![
                AppRule {
                    id: "app-a".into(),
                    name: "AppA".into(),
                    action: AppRuleAction::Proxy,
                    target_type: AppRuleTargetType::Group,
                    target: Some("GroupX".into()),
                    process_names: vec!["appa.exe".into()],
                    bypass_lan_whitelist: true,
                    split_lanes: vec![SplitLaneRule {
                        id: "lane-default".into(),
                        name: "BackToDefault".into(),
                        enabled: true,
                        priority: 1,
                        child_processes: Vec::new(),
                        domains: vec!["+.example.com".into()],
                        presets: Vec::new(),
                        action: SplitLaneAction::DefaultRules,
                        target: None,
                        allow_quic: None,
                    }],
                    ..Default::default()
                },
                AppRule {
                    id: "app-b".into(),
                    name: "AppB".into(),
                    action: AppRuleAction::Direct,
                    process_names: vec!["appb.exe".into()],
                    ..Default::default()
                },
                AppRule {
                    id: "app-c".into(),
                    name: "AppC".into(),
                    action: AppRuleAction::Block,
                    process_names: vec!["appc.exe".into()],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let mut avail = BTreeSet::new();
        avail.insert("GroupX".to_string());
        let opts = AppRoutingCompileOptions {
            ipv6_blocked: false,
            default_gateways: vec!["192.168.50.1".into()],
            extra_protected_processes: Vec::new(),
            available_targets: Some(avail.clone()),
        };

        let compiled = compile_app_routing_for_engine(&cfg, Engine::Mihomo, &opts).unwrap();

        // 1) Fallback DIRECT rule emitted after explicit app rules even when default_proxy_matchers is empty.
        let last_rule = compiled.mihomo_prepend_rules.last().unwrap();
        assert!(
            last_rule.contains("NETWORK,TCP")
                && last_rule.contains("NETWORK,UDP")
                && last_rule.ends_with(",DIRECT"),
            "expected fallback DIRECT rule at end of prepended rules, got: {:?}",
            compiled.mihomo_prepend_rules
        );

        // 2) LAN bypass whitelist rule excludes default gateway 192.168.50.1/32.
        assert!(
            compiled.mihomo_prepend_rules.iter().any(|r| {
                r.contains("192.168.50.0/24")
                    && r.contains("(NOT,((IP-CIDR,192.168.50.1/32,no-resolve)))")
                    && r.contains("(NOT,((DST-PORT,53)))")
            }),
            "LAN whitelist rule must exclude default gateway: {:?}",
            compiled.mihomo_prepend_rules
        );

        // 3) SplitLaneAction::DefaultRules under fixed-target parent emits degradation.
        assert!(
            compiled
                .degradations
                .iter()
                .any(|d| d.feature == "split_lane_default_rules"),
            "expected split_lane_default_rules degradation: {:?}",
            compiled.degradations
        );

        // 4) default_policy == Proxy with default_target emits degradation on Mihomo.
        let cfg_proxy_target = AppRoutingConfig {
            enabled: true,
            default_policy: DefaultAppPolicy::Proxy,
            default_target: Some("GroupX".into()),
            rules: Vec::new(),
            ..Default::default()
        };
        let compiled_proxy =
            compile_app_routing_for_engine(&cfg_proxy_target, Engine::Mihomo, &opts).unwrap();
        assert!(
            compiled_proxy
                .degradations
                .iter()
                .any(|d| d.feature == "default_policy_target"),
            "expected default_policy_target degradation: {:?}",
            compiled_proxy.degradations
        );
    }

    #[test]
    fn validate_limits_rejects_over_cap_before_truncation() {
        let too_many_rules = AppRoutingConfig {
            enabled: true,
            rules: (0..=MAX_APP_RULES)
                .map(|i| AppRule {
                    id: format!("r{i}"),
                    name: format!("App {i}"),
                    process_names: vec![format!("app{i}.exe")],
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        assert!(too_many_rules.validate_limits().is_err());
        assert!(compile_app_routing_for_engine(
            &too_many_rules,
            Engine::Rust,
            &AppRoutingCompileOptions::default()
        )
        .is_err());

        let too_many_lan = AppRoutingConfig {
            enabled: true,
            lan_bypass_whitelist: (0..=MAX_LAN_BYPASS_ENTRIES)
                .map(|i| LanBypassWhitelistEntry {
                    cidr: format!("192.168.{i}.0/24"),
                    ports: Vec::new(),
                    note: String::new(),
                })
                .collect(),
            ..Default::default()
        };
        assert!(too_many_lan.validate_limits().is_err());

        let too_many_lanes = AppRoutingConfig {
            enabled: true,
            rules: vec![AppRule {
                id: "r1".into(),
                name: "IDE".into(),
                process_names: vec!["code.exe".into()],
                split_lanes: (0..=MAX_SPLIT_LANES_PER_RULE)
                    .map(|i| SplitLaneRule {
                        id: format!("l{i}"),
                        name: format!("Lane {i}"),
                        enabled: true,
                        priority: i as i32,
                        child_processes: Vec::new(),
                        domains: vec![format!("+.d{i}.example")],
                        presets: Vec::new(),
                        action: SplitLaneAction::Direct,
                        target: None,
                        allow_quic: None,
                    })
                    .collect(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(too_many_lanes.validate_limits().is_err());
    }

    #[test]
    fn snapshot_static_app_proxy_extracts_from_yaml_and_enforces_limits_and_uniqueness() {
        let yaml = r#"
proxies:
  - name: JP-Tokyo-01
    type: vless
    server: jp.example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
proxy-providers:
  backup:
    payload:
      - name: SG-Provider-02
        type: trojan
        server: sg.example.com
        port: 443
        password: secret-password
"#;
        let map = find_proxy_mapping_in_yaml_str(yaml, "JP-Tokyo-01", None)
            .expect("node from proxies");
        let mut cfg = AppRoutingConfig::default();
        let entry = append_static_app_proxy_snapshot(
            &mut cfg,
            &map,
            Some("AI-Fixed-JP"),
            "Main Sub",
        )
        .expect("snapshot with alias");
        assert_eq!(entry.name, "AI-Fixed-JP");
        assert_eq!(entry.source_profile, "Main Sub");
        assert!(entry.raw_yaml.contains("name: AI-Fixed-JP"));
        assert!(entry.raw_yaml.contains("server: jp.example.com"));
        assert_eq!(cfg.static_proxies.len(), 1);

        // Duplicate name (case-insensitive) must be rejected without mutating cfg.
        let dup = append_static_app_proxy_snapshot(
            &mut cfg,
            &map,
            Some("ai-fixed-jp"),
            "Main Sub",
        );
        assert!(dup.is_err());
        assert_eq!(cfg.static_proxies.len(), 1);

        // Provider payload lookup works too.
        let provider_map = find_proxy_mapping_in_yaml_str(yaml, "SG-Provider-02", None)
            .expect("node from provider payload");
        let entry2 = append_static_app_proxy_snapshot(
            &mut cfg,
            &provider_map,
            None,
            "Provider Sub",
        )
        .expect("snapshot without alias");
        assert_eq!(entry2.name, "SG-Provider-02");
        assert_eq!(cfg.static_proxies.len(), 2);

        // Enforce 64-proxy hard limit.
        for i in 2..MAX_STATIC_APP_PROXIES {
            let mut m = serde_yaml::Mapping::new();
            m.insert(Value::String("name".into()), Value::String(format!("N-{i}")));
            m.insert(Value::String("type".into()), Value::String("socks5".into()));
            m.insert(Value::String("server".into()), Value::String("127.0.0.1".into()));
            m.insert(Value::String("port".into()), Value::Number((1080 + i as u64).into()));
            append_static_app_proxy_snapshot(&mut cfg, &m, None, "").unwrap();
        }
        assert_eq!(cfg.static_proxies.len(), MAX_STATIC_APP_PROXIES);
        assert!(append_static_app_proxy_snapshot(&mut cfg, &map, Some("Overflow-65"), "").is_err());
    }
}
