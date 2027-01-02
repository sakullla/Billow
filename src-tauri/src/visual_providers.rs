//! Visual `rule-providers` / `proxy-providers` editor & curated rule packs (R9).
//!
//! Persists user-managed remote rule sets and proxy providers independently of
//! subscription YAML so subscription refreshes never overwrite them, supports
//! bounded snapshot rollback, and injects Mihomo + Billow Rust compatible YAML
//! safely without letting malformed URLs or missing target groups break kernel
//! startup.

#![allow(dead_code)]

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_yaml::Value;

use crate::visual_rules;

pub const DEFAULT_RULE_INTERVAL: u32 = 86_400;
pub const DEFAULT_PROXY_INTERVAL: u32 = 3_600;
pub const DEFAULT_HEALTH_CHECK_URL: &str = "https://www.gstatic.com/generate_204";
pub const DEFAULT_HEALTH_CHECK_INTERVAL: u32 = 300;
const MIN_INTERVAL: u32 = 60;
const MAX_INTERVAL: u32 = 604_800;
const MIN_HEALTH_CHECK_INTERVAL: u32 = 30;
const MAX_HEALTH_CHECK_INTERVAL: u32 = 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum VisualRuleProviderBehavior {
    #[default]
    Domain,
    #[serde(rename = "ipcidr")]
    IpCidr,
    Classical,
}

impl VisualRuleProviderBehavior {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::IpCidr => "ipcidr",
            Self::Classical => "classical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum VisualRuleProviderFormat {
    #[default]
    Yaml,
    Mrs,
    Text,
}

impl VisualRuleProviderFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Yaml => "yaml",
            Self::Mrs => "mrs",
            Self::Text => "text",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VisualRuleProvider {
    pub id: String,
    pub enabled: bool,
    pub name: String,
    pub url: String,
    pub behavior: VisualRuleProviderBehavior,
    pub format: VisualRuleProviderFormat,
    pub interval: u32,
    /// Optional routing policy (`DIRECT`, `REJECT`, or proxy group name).
    /// When non-empty, a matching `RULE-SET,<name>,<policy>[,no-resolve]` rule
    /// is injected ahead of profile rules.
    pub policy: String,
    pub no_resolve: bool,
    /// Set when installed from a built-in curated rule pack.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,
    pub note: String,
}

impl Default for VisualRuleProvider {
    fn default() -> Self {
        Self {
            id: String::new(),
            enabled: true,
            name: String::new(),
            url: String::new(),
            behavior: VisualRuleProviderBehavior::Domain,
            format: VisualRuleProviderFormat::Yaml,
            interval: DEFAULT_RULE_INTERVAL,
            policy: String::new(),
            no_resolve: false,
            pack_id: None,
            note: String::new(),
        }
    }
}

impl VisualRuleProvider {
    pub fn format_rule_line(&self) -> Option<String> {
        let policy = self.policy.trim();
        let name = self.name.trim();
        if policy.is_empty() || name.is_empty() {
            return None;
        }
        if self.no_resolve {
            Some(format!("RULE-SET,{name},{policy},no-resolve"))
        } else {
            Some(format!("RULE-SET,{name},{policy}"))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VisualProxyProvider {
    pub id: String,
    pub enabled: bool,
    pub name: String,
    pub url: String,
    pub interval: u32,
    pub health_check_enable: bool,
    pub health_check_url: String,
    pub health_check_interval: u32,
    pub filter: String,
    pub exclude_filter: String,
    pub override_prefix: String,
    /// Optional proxy group names whose `use:` list will include this provider.
    pub target_groups: Vec<String>,
    pub note: String,
}

impl Default for VisualProxyProvider {
    fn default() -> Self {
        Self {
            id: String::new(),
            enabled: true,
            name: String::new(),
            url: String::new(),
            interval: DEFAULT_PROXY_INTERVAL,
            health_check_enable: true,
            health_check_url: DEFAULT_HEALTH_CHECK_URL.to_string(),
            health_check_interval: DEFAULT_HEALTH_CHECK_INTERVAL,
            filter: String::new(),
            exclude_filter: String::new(),
            override_prefix: String::new(),
            target_groups: Vec::new(),
            note: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VisualProvidersState {
    pub next_rule_id: u64,
    pub next_proxy_id: u64,
    pub rule_providers: Vec<VisualRuleProvider>,
    pub proxy_providers: Vec<VisualProxyProvider>,
}

impl Default for VisualProvidersState {
    fn default() -> Self {
        Self {
            next_rule_id: 1,
            next_proxy_id: 1,
            rule_providers: Vec::new(),
            proxy_providers: Vec::new(),
        }
    }
}

impl VisualProvidersState {
    pub fn is_empty(&self) -> bool {
        self.rule_providers.is_empty() && self.proxy_providers.is_empty()
    }

    pub fn total_count(&self) -> usize {
        self.rule_providers.len() + self.proxy_providers.len()
    }

    pub fn alloc_rule_id(&mut self) -> String {
        let id = self.next_rule_id.max(1);
        self.next_rule_id = id + 1;
        format!("vrp{id}")
    }

    pub fn alloc_proxy_id(&mut self) -> String {
        let id = self.next_proxy_id.max(1);
        self.next_proxy_id = id + 1;
        format!("vpp{id}")
    }

    pub fn normalize(&mut self) {
        let mut seen_rule_ids = HashSet::new();
        let mut max_rule = 0u64;
        let mut cleaned_rules = Vec::with_capacity(self.rule_providers.len());
        for mut item in std::mem::take(&mut self.rule_providers) {
            let id = item.id.trim().to_string();
            if id.is_empty() || !seen_rule_ids.insert(id.clone()) {
                continue;
            }
            if let Some(num) = id.strip_prefix("vrp").and_then(|s| s.parse::<u64>().ok()) {
                max_rule = max_rule.max(num);
            }
            item.id = id;
            cleaned_rules.push(item);
        }
        self.rule_providers = cleaned_rules;
        self.next_rule_id = self.next_rule_id.max(max_rule + 1).max(1);

        let mut seen_proxy_ids = HashSet::new();
        let mut max_proxy = 0u64;
        let mut cleaned_proxies = Vec::with_capacity(self.proxy_providers.len());
        for mut item in std::mem::take(&mut self.proxy_providers) {
            let id = item.id.trim().to_string();
            if id.is_empty() || !seen_proxy_ids.insert(id.clone()) {
                continue;
            }
            if let Some(num) = id.strip_prefix("vpp").and_then(|s| s.parse::<u64>().ok()) {
                max_proxy = max_proxy.max(num);
            }
            item.id = id;
            cleaned_proxies.push(item);
        }
        self.proxy_providers = cleaned_proxies;
        self.next_proxy_id = self.next_proxy_id.max(max_proxy + 1).max(1);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisualProviderWarning {
    pub provider_id: String,
    pub provider_name: String,
    /// `"rule"` or `"proxy"`.
    pub kind: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VisualProviderInjectionResult {
    pub rule_providers_added: usize,
    pub proxy_providers_added: usize,
    pub rule_lines: Vec<String>,
    pub warnings: Vec<VisualProviderWarning>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CuratedRulePackProviderSpec {
    pub name: String,
    pub url: String,
    pub behavior: VisualRuleProviderBehavior,
    pub format: VisualRuleProviderFormat,
    pub interval: u32,
    pub no_resolve: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CuratedRulePack {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: String,
    pub default_policy: String,
    pub upstream_repo: String,
    pub update_strategy: String,
    pub providers: Vec<CuratedRulePackProviderSpec>,
}

/// Built-in curated rule packs covering high-frequency routing scenarios (R9).
/// All entries use transparent upstream MetaCubeX `meta-rules-dat` MRS mirrors
/// compatible with both Mihomo and Billow Rust kernels.
pub fn curated_rule_packs() -> Vec<CuratedRulePack> {
    const REPO: &str = "https://github.com/MetaCubeX/meta-rules-dat";
    const BASE: &str = "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo";
    const STRATEGY: &str = "每 24 小时自动更新（MRS 二进制规则集）";

    vec![
        CuratedRulePack {
            id: "adblock".to_string(),
            name: "广告拦截".to_string(),
            description: "拦截常见广告、追踪器与恶意弹窗域名".to_string(),
            category: "adblock".to_string(),
            default_policy: "REJECT".to_string(),
            upstream_repo: REPO.to_string(),
            update_strategy: STRATEGY.to_string(),
            providers: vec![CuratedRulePackProviderSpec {
                name: "billow-pack-ads".to_string(),
                url: format!("{BASE}/geosite/category-ads-all.mrs"),
                behavior: VisualRuleProviderBehavior::Domain,
                format: VisualRuleProviderFormat::Mrs,
                interval: DEFAULT_RULE_INTERVAL,
                no_resolve: false,
            }],
        },
        CuratedRulePack {
            id: "ai".to_string(),
            name: "AI 服务".to_string(),
            description: "OpenAI、Claude、Gemini、Perplexity 等海外 AI 服务域名".to_string(),
            category: "ai".to_string(),
            default_policy: "PROXY".to_string(),
            upstream_repo: REPO.to_string(),
            update_strategy: STRATEGY.to_string(),
            providers: vec![CuratedRulePackProviderSpec {
                name: "billow-pack-ai".to_string(),
                url: format!("{BASE}/geosite/category-ai-!cn.mrs"),
                behavior: VisualRuleProviderBehavior::Domain,
                format: VisualRuleProviderFormat::Mrs,
                interval: DEFAULT_RULE_INTERVAL,
                no_resolve: false,
            }],
        },
        CuratedRulePack {
            id: "streaming".to_string(),
            name: "常见流媒体".to_string(),
            description: "Netflix、YouTube、Disney+ 等主流海外流媒体平台".to_string(),
            category: "streaming".to_string(),
            default_policy: "PROXY".to_string(),
            upstream_repo: REPO.to_string(),
            update_strategy: STRATEGY.to_string(),
            providers: vec![
                CuratedRulePackProviderSpec {
                    name: "billow-pack-netflix".to_string(),
                    url: format!("{BASE}/geosite/netflix.mrs"),
                    behavior: VisualRuleProviderBehavior::Domain,
                    format: VisualRuleProviderFormat::Mrs,
                    interval: DEFAULT_RULE_INTERVAL,
                    no_resolve: false,
                },
                CuratedRulePackProviderSpec {
                    name: "billow-pack-youtube".to_string(),
                    url: format!("{BASE}/geosite/youtube.mrs"),
                    behavior: VisualRuleProviderBehavior::Domain,
                    format: VisualRuleProviderFormat::Mrs,
                    interval: DEFAULT_RULE_INTERVAL,
                    no_resolve: false,
                },
                CuratedRulePackProviderSpec {
                    name: "billow-pack-disney".to_string(),
                    url: format!("{BASE}/geosite/disney.mrs"),
                    behavior: VisualRuleProviderBehavior::Domain,
                    format: VisualRuleProviderFormat::Mrs,
                    interval: DEFAULT_RULE_INTERVAL,
                    no_resolve: false,
                },
            ],
        },
        CuratedRulePack {
            id: "apple_microsoft".to_string(),
            name: "Apple / Microsoft".to_string(),
            description: "Apple iCloud/App Store 与 Microsoft 常见服务域名".to_string(),
            category: "apple".to_string(),
            default_policy: "DIRECT".to_string(),
            upstream_repo: REPO.to_string(),
            update_strategy: STRATEGY.to_string(),
            providers: vec![
                CuratedRulePackProviderSpec {
                    name: "billow-pack-apple".to_string(),
                    url: format!("{BASE}/geosite/apple.mrs"),
                    behavior: VisualRuleProviderBehavior::Domain,
                    format: VisualRuleProviderFormat::Mrs,
                    interval: DEFAULT_RULE_INTERVAL,
                    no_resolve: false,
                },
                CuratedRulePackProviderSpec {
                    name: "billow-pack-microsoft".to_string(),
                    url: format!("{BASE}/geosite/microsoft.mrs"),
                    behavior: VisualRuleProviderBehavior::Domain,
                    format: VisualRuleProviderFormat::Mrs,
                    interval: DEFAULT_RULE_INTERVAL,
                    no_resolve: false,
                },
            ],
        },
        CuratedRulePack {
            id: "cn_direct".to_string(),
            name: "国内直连".to_string(),
            description: "中国大陆常用域名与 IP 段直连分流".to_string(),
            category: "direct".to_string(),
            default_policy: "DIRECT".to_string(),
            upstream_repo: REPO.to_string(),
            update_strategy: STRATEGY.to_string(),
            providers: vec![
                CuratedRulePackProviderSpec {
                    name: "billow-pack-cn-domain".to_string(),
                    url: format!("{BASE}/geosite/cn.mrs"),
                    behavior: VisualRuleProviderBehavior::Domain,
                    format: VisualRuleProviderFormat::Mrs,
                    interval: DEFAULT_RULE_INTERVAL,
                    no_resolve: false,
                },
                CuratedRulePackProviderSpec {
                    name: "billow-pack-cn-ip".to_string(),
                    url: format!("{BASE}/geoip/cn.mrs"),
                    behavior: VisualRuleProviderBehavior::IpCidr,
                    format: VisualRuleProviderFormat::Mrs,
                    interval: DEFAULT_RULE_INTERVAL,
                    no_resolve: true,
                },
            ],
        },
    ]
}

fn clean_note(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(120)
        .collect()
}

fn validate_provider_name(raw: &str, label: &str, forbid_default: bool) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{label}名称不能为空"));
    }
    if trimmed.chars().count() > 80 {
        return Err(format!("{label}名称不能超过 80 个字符"));
    }
    if trimmed.chars().any(|ch| ch.is_control() || ch == ',') {
        return Err(format!("{label}名称「{trimmed}」不能包含逗号或控制字符"));
    }
    if forbid_default && trimmed.eq_ignore_ascii_case("default") {
        return Err("代理集名称不能使用保留名 default".to_string());
    }
    Ok(trimmed.to_string())
}

fn validate_http_url(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{label}不能为空"));
    }
    if trimmed.len() > 2048 || trimmed.chars().any(char::is_control) {
        return Err(format!("{label}「{trimmed}」格式无效"));
    }
    if crate::http_url::parse(trimmed).is_none() {
        return Err(format!("{label}「{trimmed}」无效，请填写合法的 http(s) 链接"));
    }
    Ok(trimmed.to_string())
}

fn validate_optional_policy(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.chars().any(|ch| ch.is_control() || ch == ',') {
        return Err(format!("策略目标「{trimmed}」不能包含逗号或控制字符"));
    }
    let upper = trimmed.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "PASS-RULE" | "COMPATIBLE" | "GLOBAL"
    ) {
        Ok(upper)
    } else {
        Ok(trimmed.to_string())
    }
}

fn validate_backtick_regex(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!("{label}包含非法控制字符"));
    }
    for piece in trimmed.split('`') {
        if piece.is_empty() {
            continue;
        }
        if let Err(err) = regex::Regex::new(piece) {
            return Err(format!("{label}正则表达式无效：{err}"));
        }
    }
    Ok(trimmed.to_string())
}

fn normalize_interval(interval: u32) -> u32 {
    if interval == 0 {
        0
    } else {
        interval.clamp(MIN_INTERVAL, MAX_INTERVAL)
    }
}

fn normalize_health_check_interval(interval: u32) -> u32 {
    if interval == 0 {
        DEFAULT_HEALTH_CHECK_INTERVAL
    } else {
        interval.clamp(MIN_HEALTH_CHECK_INTERVAL, MAX_HEALTH_CHECK_INTERVAL)
    }
}

/// Validates and normalizes the full `VisualProvidersState` before persistence.
pub fn validate_and_normalize_state(
    incoming: VisualProvidersState,
    allocator: &mut VisualProvidersState,
) -> Result<VisualProvidersState, String> {
    let mut seen_rule_names: HashSet<String> = HashSet::new();
    let mut seen_rule_ids: HashSet<String> = HashSet::new();
    let mut rule_providers = Vec::with_capacity(incoming.rule_providers.len());

    for (idx, mut item) in incoming.rule_providers.into_iter().enumerate() {
        let row = idx + 1;
        item.name = validate_provider_name(&item.name, &format!("第 {row} 个规则集"), false)?;
        let name_key = item.name.to_ascii_lowercase();
        if !seen_rule_names.insert(name_key) {
            return Err(format!("规则集名称「{}」重复，请使用唯一名称", item.name));
        }
        item.url = validate_http_url(&item.url, &format!("规则集「{}」的 URL", item.name))?;
        if item.behavior == VisualRuleProviderBehavior::Classical
            && item.format == VisualRuleProviderFormat::Mrs
        {
            return Err(format!(
                "规则集「{}」配置无效：MRS 格式仅支持 domain 或 ipcidr 行为，不支持 classical",
                item.name
            ));
        }
        item.interval = normalize_interval(item.interval);
        item.policy = validate_optional_policy(&item.policy)
            .map_err(|msg| format!("规则集「{}」：{msg}", item.name))?;
        item.pack_id = item
            .pack_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        item.note = clean_note(&item.note);

        let id = item.id.trim().to_string();
        if id.is_empty() || !seen_rule_ids.insert(id.clone()) {
            item.id = allocator.alloc_rule_id();
            seen_rule_ids.insert(item.id.clone());
        } else {
            item.id = id;
        }
        rule_providers.push(item);
    }

    let mut seen_proxy_names: HashSet<String> = HashSet::new();
    let mut seen_proxy_ids: HashSet<String> = HashSet::new();
    let mut proxy_providers = Vec::with_capacity(incoming.proxy_providers.len());

    for (idx, mut item) in incoming.proxy_providers.into_iter().enumerate() {
        let row = idx + 1;
        item.name = validate_provider_name(&item.name, &format!("第 {row} 个代理集"), true)?;
        let name_key = item.name.to_ascii_lowercase();
        if !seen_proxy_names.insert(name_key) {
            return Err(format!("代理集名称「{}」重复，请使用唯一名称", item.name));
        }
        item.url = validate_http_url(&item.url, &format!("代理集「{}」的 URL", item.name))?;
        item.interval = normalize_interval(item.interval);
        item.health_check_interval = normalize_health_check_interval(item.health_check_interval);
        let hc_url = item.health_check_url.trim();
        if item.health_check_enable {
            if hc_url.is_empty() {
                item.health_check_url = DEFAULT_HEALTH_CHECK_URL.to_string();
            } else {
                item.health_check_url = validate_http_url(
                    hc_url,
                    &format!("代理集「{}」的健康检查 URL", item.name),
                )?;
            }
        } else if !hc_url.is_empty() {
            item.health_check_url = validate_http_url(
                hc_url,
                &format!("代理集「{}」的健康检查 URL", item.name),
            )?;
        } else {
            item.health_check_url.clear();
        }
        item.filter = validate_backtick_regex(
            &item.filter,
            &format!("代理集「{}」的过滤词", item.name),
        )?;
        item.exclude_filter = validate_backtick_regex(
            &item.exclude_filter,
            &format!("代理集「{}」的排除过滤词", item.name),
        )?;
        item.override_prefix = if item.override_prefix.trim().is_empty() {
            String::new()
        } else {
            item.override_prefix
                .trim_start()
                .chars()
                .filter(|ch| !ch.is_control())
                .take(40)
                .collect()
        };
        let mut clean_groups: Vec<String> = Vec::new();
        for g in item.target_groups {
            let trimmed: String = g
                .trim()
                .chars()
                .filter(|ch| !ch.is_control())
                .take(128)
                .collect();
            if !trimmed.is_empty() && !clean_groups.iter().any(|existing| existing == &trimmed) {
                clean_groups.push(trimmed);
            }
        }
        item.target_groups = clean_groups;
        item.note = clean_note(&item.note);

        let id = item.id.trim().to_string();
        if id.is_empty() || !seen_proxy_ids.insert(id.clone()) {
            item.id = allocator.alloc_proxy_id();
            seen_proxy_ids.insert(item.id.clone());
        } else {
            item.id = id;
        }
        proxy_providers.push(item);
    }

    let mut out = VisualProvidersState {
        next_rule_id: allocator.next_rule_id.max(incoming.next_rule_id).max(1),
        next_proxy_id: allocator.next_proxy_id.max(incoming.next_proxy_id).max(1),
        rule_providers,
        proxy_providers,
    };
    out.normalize();
    allocator.next_rule_id = out.next_rule_id;
    allocator.next_proxy_id = out.next_proxy_id;
    Ok(out)
}

/// Applies or removes a built-in curated rule pack in `state`.
pub fn apply_curated_rule_pack_to_state(
    current: &VisualProvidersState,
    pack_id: &str,
    policy: &str,
    enabled: bool,
) -> Result<VisualProvidersState, String> {
    let pack_id = pack_id.trim();
    let Some(pack) = curated_rule_packs().into_iter().find(|p| p.id == pack_id) else {
        return Err(format!("未找到精选规则包「{pack_id}」"));
    };

    let mut next = current.clone();
    if !enabled {
        let pack_names: HashSet<String> = pack
            .providers
            .iter()
            .map(|p| p.name.to_ascii_lowercase())
            .collect();
        next.rule_providers.retain(|item| {
            item.pack_id.as_deref() != Some(pack_id)
                && !pack_names.contains(&item.name.to_ascii_lowercase())
        });
        return Ok(next);
    }

    let chosen_policy = if policy.trim().is_empty() {
        pack.default_policy.clone()
    } else {
        validate_optional_policy(policy)?
    };
    if chosen_policy.is_empty() {
        return Err("请选择规则包的路由策略".to_string());
    }

    for spec in pack.providers {
        if let Some(existing) = next
            .rule_providers
            .iter_mut()
            .find(|item| item.name.eq_ignore_ascii_case(&spec.name))
        {
            existing.enabled = true;
            existing.url = spec.url;
            existing.behavior = spec.behavior;
            existing.format = spec.format;
            existing.interval = spec.interval;
            existing.policy = chosen_policy.clone();
            existing.no_resolve = spec.no_resolve;
            existing.pack_id = Some(pack.id.clone());
            existing.note = pack.name.clone();
        } else {
            let id = next.alloc_rule_id();
            next.rule_providers.push(VisualRuleProvider {
                id,
                enabled: true,
                name: spec.name,
                url: spec.url,
                behavior: spec.behavior,
                format: spec.format,
                interval: spec.interval,
                policy: chosen_policy.clone(),
                no_resolve: spec.no_resolve,
                pack_id: Some(pack.id.clone()),
                note: pack.name.clone(),
            });
        }
    }

    let mut allocator = next.clone();
    validate_and_normalize_state(next, &mut allocator)
}

/// Evaluates warnings for `state` against a parsed profile document without mutating it.
pub fn evaluate_provider_warnings(
    doc: &Value,
    state: &VisualProvidersState,
    extra_targets: &[String],
) -> Vec<VisualProviderWarning> {
    let mut clone = doc.clone();
    inject_visual_providers(&mut clone, state, extra_targets).warnings
}

/// Safely injects enabled visual `rule-providers`, `proxy-providers`, and
/// auto-generated `RULE-SET` rules into `doc` right before `visual_rules`
/// injection. Skip invalid providers, but keep rules with missing targets
/// by routing them to DIRECT and reporting the original policy.
pub fn inject_visual_providers(
    doc: &mut Value,
    state: &VisualProvidersState,
    extra_targets: &[String],
) -> VisualProviderInjectionResult {
    let mut result = VisualProviderInjectionResult::default();
    if state.is_empty() {
        return result;
    }

    let valid_targets = visual_rules::extract_valid_targets(doc, extra_targets);
    let Some(root) = doc.as_mapping_mut() else {
        return result;
    };
    let key = |name: &str| Value::String(name.to_string());

    // 1. Inject enabled rule-providers and collect their RULE-SET rules.
    let mut pending_rules: Vec<String> = Vec::new();
    let mut seen_rule_lines: HashSet<String> = HashSet::new();

    for provider in &state.rule_providers {
        if !provider.enabled {
            continue;
        }
        let name = provider.name.trim();
        let url = provider.url.trim();
        if name.is_empty() || name.chars().any(|ch| ch.is_control() || ch == ',') {
            result.warnings.push(VisualProviderWarning {
                provider_id: provider.id.clone(),
                provider_name: provider.name.clone(),
                kind: "rule".to_string(),
                reason: "规则集名称无效，已跳过注入".to_string(),
            });
            continue;
        }
        if crate::http_url::parse(url).is_none() {
            result.warnings.push(VisualProviderWarning {
                provider_id: provider.id.clone(),
                provider_name: name.to_string(),
                kind: "rule".to_string(),
                reason: format!("规则集 URL「{url}」无效，已跳过以避免影响内核启动"),
            });
            continue;
        }
        if provider.behavior == VisualRuleProviderBehavior::Classical
            && provider.format == VisualRuleProviderFormat::Mrs
        {
            result.warnings.push(VisualProviderWarning {
                provider_id: provider.id.clone(),
                provider_name: name.to_string(),
                kind: "rule".to_string(),
                reason: "规则集格式非法：MRS 仅支持 domain 或 ipcidr 行为，不支持 classical，已跳过以避免影响内核启动".to_string(),
            });
            continue;
        }

        let entry = root
            .entry(key("rule-providers"))
            .or_insert_with(|| Value::Mapping(serde_yaml::Mapping::new()));
        if !entry.is_mapping() {
            *entry = Value::Mapping(serde_yaml::Mapping::new());
        }
        if let Some(rp_map) = entry.as_mapping_mut() {
            let mut spec = serde_yaml::Mapping::new();
            spec.insert(key("type"), key("http"));
            spec.insert(key("behavior"), key(provider.behavior.as_str()));
            spec.insert(key("format"), key(provider.format.as_str()));
            spec.insert(key("url"), Value::String(url.to_string()));
            let interval = normalize_interval(provider.interval);
            if interval > 0 {
                spec.insert(key("interval"), Value::Number(u64::from(interval).into()));
            }
            rp_map.insert(Value::String(name.to_string()), Value::Mapping(spec));
            result.rule_providers_added += 1;
        }

        let policy = provider.policy.trim();
        if !policy.is_empty() {
            let resolved_policy = if valid_targets.contains(policy) && !policy.contains(',') {
                policy
            } else {
                result.warnings.push(VisualProviderWarning {
                    provider_id: provider.id.clone(),
                    provider_name: name.to_string(),
                    kind: "rule".to_string(),
                    reason: crate::i18n::tr_args(
                        crate::i18n::Key::RuleTargetFallback,
                        &[("rule", &format!("RULE-SET,{name}")), ("policy", policy)],
                    ),
                });
                "DIRECT"
            };
            let line = if provider.no_resolve {
                format!("RULE-SET,{name},{resolved_policy},no-resolve")
            } else {
                format!("RULE-SET,{name},{resolved_policy}")
            };
            if seen_rule_lines.insert(line.clone()) {
                pending_rules.push(line);
            }
        }
    }

    if !pending_rules.is_empty() {
        let entry = root
            .entry(key("rules"))
            .or_insert_with(|| Value::Sequence(Vec::new()));
        if !entry.is_sequence() {
            *entry = Value::Sequence(Vec::new());
        }
        if let Some(seq) = entry.as_sequence_mut() {
            let prepended: Vec<Value> = pending_rules.iter().cloned().map(Value::String).collect();
            seq.splice(0..0, prepended);
        }
        result.rule_lines = pending_rules;
    }

    // 2. Inject enabled proxy-providers and attach to target proxy groups.
    for provider in &state.proxy_providers {
        if !provider.enabled {
            continue;
        }
        let name = provider.name.trim();
        let url = provider.url.trim();
        if name.is_empty()
            || name.eq_ignore_ascii_case("default")
            || name.chars().any(|ch| ch.is_control() || ch == ',')
        {
            result.warnings.push(VisualProviderWarning {
                provider_id: provider.id.clone(),
                provider_name: provider.name.clone(),
                kind: "proxy".to_string(),
                reason: "代理集名称无效，已跳过注入".to_string(),
            });
            continue;
        }
        if crate::http_url::parse(url).is_none() {
            result.warnings.push(VisualProviderWarning {
                provider_id: provider.id.clone(),
                provider_name: name.to_string(),
                kind: "proxy".to_string(),
                reason: format!("代理集 URL「{url}」无效，已跳过以避免影响内核启动"),
            });
            continue;
        }
        if validate_backtick_regex(&provider.filter, "过滤词").is_err()
            || validate_backtick_regex(&provider.exclude_filter, "排除过滤词").is_err()
        {
            result.warnings.push(VisualProviderWarning {
                provider_id: provider.id.clone(),
                provider_name: name.to_string(),
                kind: "proxy".to_string(),
                reason: format!("代理集「{name}」包含无效正则过滤词，已跳过"),
            });
            continue;
        }
        let hc_url = if provider.health_check_enable {
            let trimmed = provider.health_check_url.trim();
            if trimmed.is_empty() {
                Some(DEFAULT_HEALTH_CHECK_URL.to_string())
            } else if crate::http_url::parse(trimmed).is_some() {
                Some(trimmed.to_string())
            } else {
                result.warnings.push(VisualProviderWarning {
                    provider_id: provider.id.clone(),
                    provider_name: name.to_string(),
                    kind: "proxy".to_string(),
                    reason: format!(
                        "代理集「{name}」的健康检查 URL「{trimmed}」无效，已回退默认测速地址"
                    ),
                });
                Some(DEFAULT_HEALTH_CHECK_URL.to_string())
            }
        } else {
            None
        };

        let entry = root
            .entry(key("proxy-providers"))
            .or_insert_with(|| Value::Mapping(serde_yaml::Mapping::new()));
        if !entry.is_mapping() {
            *entry = Value::Mapping(serde_yaml::Mapping::new());
        }
        if let Some(pp_map) = entry.as_mapping_mut() {
            let mut spec = serde_yaml::Mapping::new();
            spec.insert(key("type"), key("http"));
            spec.insert(key("url"), Value::String(url.to_string()));
            let interval = normalize_interval(provider.interval);
            if interval > 0 {
                spec.insert(key("interval"), Value::Number(u64::from(interval).into()));
            }
            if let Some(hc_url) = hc_url {
                let mut hc = serde_yaml::Mapping::new();
                hc.insert(key("enable"), Value::Bool(true));
                hc.insert(key("url"), Value::String(hc_url));
                hc.insert(
                    key("interval"),
                    Value::Number(u64::from(normalize_health_check_interval(
                        provider.health_check_interval,
                    ))
                    .into()),
                );
                hc.insert(key("lazy"), Value::Bool(true));
                spec.insert(key("health-check"), Value::Mapping(hc));
            }
            if !provider.filter.trim().is_empty() {
                spec.insert(key("filter"), Value::String(provider.filter.trim().to_string()));
            }
            if !provider.exclude_filter.trim().is_empty() {
                spec.insert(
                    key("exclude-filter"),
                    Value::String(provider.exclude_filter.trim().to_string()),
                );
            }
            if !provider.override_prefix.trim().is_empty() {
                let mut ov = serde_yaml::Mapping::new();
                let prefix: String = provider
                    .override_prefix
                    .trim_start()
                    .chars()
                    .filter(|ch| !ch.is_control())
                    .take(40)
                    .collect();
                ov.insert(key("additional-prefix"), Value::String(prefix));
                spec.insert(key("override"), Value::Mapping(ov));
            }
            pp_map.insert(Value::String(name.to_string()), Value::Mapping(spec));
            result.proxy_providers_added += 1;
        }

        if !provider.target_groups.is_empty() {
            let mut found_groups: HashSet<String> = HashSet::new();
            if let Some(groups) = root
                .get_mut(key("proxy-groups"))
                .and_then(Value::as_sequence_mut)
            {
                for group in groups.iter_mut() {
                    let Some(g_map) = group.as_mapping_mut() else {
                        continue;
                    };
                    let Some(g_name) = g_map
                        .get(key("name"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                    else {
                        continue;
                    };
                    if provider.target_groups.iter().any(|target| target == &g_name) {
                        found_groups.insert(g_name);
                        let use_entry = g_map
                            .entry(key("use"))
                            .or_insert_with(|| Value::Sequence(Vec::new()));
                        if !use_entry.is_sequence() {
                            *use_entry = Value::Sequence(Vec::new());
                        }
                        if let Some(use_seq) = use_entry.as_sequence_mut() {
                            let already = use_seq.iter().any(|item| item.as_str() == Some(name));
                            if !already {
                                use_seq.push(Value::String(name.to_string()));
                            }
                        }
                    }
                }
            }
            for target in &provider.target_groups {
                if !found_groups.contains(target) {
                    result.warnings.push(VisualProviderWarning {
                        provider_id: provider.id.clone(),
                        provider_name: name.to_string(),
                        kind: "proxy".to_string(),
                        reason: format!(
                            "代理集「{name}」绑定的策略组「{target}」在当前配置中不存在"
                        ),
                    });
                }
            }
        }
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_doc() -> Value {
        serde_yaml::from_str(
            r#"
mixed-port: 7890
proxies:
  - { name: HK-01, type: ss, server: 1.2.3.4, port: 443, cipher: aes-128-gcm, password: secret }
proxy-groups:
  - { name: PROXY, type: select, proxies: [HK-01, DIRECT] }
rules:
  - MATCH,PROXY
"#,
        )
        .unwrap()
    }

    #[test]
    fn curated_packs_cover_all_five_core_scenarios_with_valid_urls() {
        let packs = curated_rule_packs();
        let ids: Vec<&str> = packs.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, vec!["adblock", "ai", "streaming", "apple_microsoft", "cn_direct"]);
        for pack in &packs {
            assert!(!pack.name.is_empty());
            assert!(!pack.upstream_repo.is_empty());
            assert!(!pack.providers.is_empty());
            for p in &pack.providers {
                assert!(
                    crate::http_url::parse(&p.url).is_some(),
                    "invalid curated pack url: {}",
                    p.url
                );
            }
        }
    }

    #[test]
    fn validates_and_rejects_invalid_urls_duplicates_and_reserved_names() {
        let mut alloc = VisualProvidersState::default();
        let bad_url = VisualProvidersState {
            rule_providers: vec![VisualRuleProvider {
                name: "bad".into(),
                url: "ftp://example.com/rules.yaml".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(validate_and_normalize_state(bad_url, &mut alloc).is_err());

        let reserved = VisualProvidersState {
            proxy_providers: vec![VisualProxyProvider {
                name: "default".into(),
                url: "https://example.com/sub.yaml".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(validate_and_normalize_state(reserved, &mut alloc).is_err());

        let bad_regex = VisualProvidersState {
            proxy_providers: vec![VisualProxyProvider {
                name: "Airport".into(),
                url: "https://example.com/sub.yaml".into(),
                filter: "[unclosed".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(validate_and_normalize_state(bad_regex, &mut alloc).is_err());

        let dup = VisualProvidersState {
            rule_providers: vec![
                VisualRuleProvider {
                    name: "MyRules".into(),
                    url: "https://example.com/a.yaml".into(),
                    ..Default::default()
                },
                VisualRuleProvider {
                    name: "myrules".into(),
                    url: "https://example.com/b.yaml".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        assert!(validate_and_normalize_state(dup, &mut alloc).is_err());
    }

    #[test]
    fn injects_rule_and_proxy_providers_and_curated_packs_cleanly() {
        let state = apply_curated_rule_pack_to_state(
            &VisualProvidersState::default(),
            "ai",
            "PROXY",
            true,
        )
        .unwrap();
        let mut state = apply_curated_rule_pack_to_state(&state, "cn_direct", "DIRECT", true).unwrap();
        state.proxy_providers.push(VisualProxyProvider {
            id: "vpp1".into(),
            enabled: true,
            name: "ExtraAirport".into(),
            url: "https://example.com/proxies.yaml".into(),
            interval: 3600,
            health_check_enable: true,
            health_check_url: DEFAULT_HEALTH_CHECK_URL.into(),
            health_check_interval: 300,
            filter: "HK|JP".into(),
            exclude_filter: "Expire".into(),
            override_prefix: "[Ext] ".into(),
            target_groups: vec!["PROXY".into()],
            note: "backup".into(),
        });

        let mut doc = sample_doc();
        let res = inject_visual_providers(&mut doc, &state, &[]);
        assert!(res.warnings.is_empty(), "{:?}", res.warnings);
        assert_eq!(res.rule_providers_added, 3);
        assert_eq!(res.proxy_providers_added, 1);
        assert_eq!(
            res.rule_lines,
            vec![
                "RULE-SET,billow-pack-ai,PROXY",
                "RULE-SET,billow-pack-cn-domain,DIRECT",
                "RULE-SET,billow-pack-cn-ip,DIRECT,no-resolve",
            ]
        );

        let rp = doc["rule-providers"]["billow-pack-ai"].as_mapping().unwrap();
        assert_eq!(rp["type"].as_str(), Some("http"));
        assert_eq!(rp["behavior"].as_str(), Some("domain"));
        assert_eq!(rp["format"].as_str(), Some("mrs"));

        let pp = doc["proxy-providers"]["ExtraAirport"].as_mapping().unwrap();
        assert_eq!(pp["url"].as_str(), Some("https://example.com/proxies.yaml"));
        assert_eq!(pp["filter"].as_str(), Some("HK|JP"));
        assert_eq!(pp["override"]["additional-prefix"].as_str(), Some("[Ext] "));

        let use_list = doc["proxy-groups"][0]["use"].as_sequence().unwrap();
        assert!(use_list.iter().any(|v| v.as_str() == Some("ExtraAirport")));

        // Removing curated pack cleans up only its providers.
        let after_remove = apply_curated_rule_pack_to_state(&state, "ai", "PROXY", false).unwrap();
        assert_eq!(after_remove.rule_providers.len(), 2);
        assert_eq!(after_remove.proxy_providers.len(), 1);
    }

    #[test]
    fn invalid_persisted_url_or_missing_policy_warns_without_breaking_startup() {
        let state = VisualProvidersState {
            rule_providers: vec![
                VisualRuleProvider {
                    id: "vrp1".into(),
                    enabled: true,
                    name: "Broken".into(),
                    url: "not-a-url".into(),
                    policy: "DIRECT".into(),
                    ..Default::default()
                },
                VisualRuleProvider {
                    id: "vrp2".into(),
                    enabled: true,
                    name: "MissingGroup".into(),
                    url: "https://example.com/ok.yaml".into(),
                    policy: "NonExistentGroup".into(),
                    no_resolve: true,
                    ..Default::default()
                },
                VisualRuleProvider {
                    id: "vrp3".into(),
                    name: "NoAutomaticRule".into(),
                    url: "https://example.com/empty.yaml".into(),
                    ..Default::default()
                },
            ],
            proxy_providers: vec![VisualProxyProvider {
                id: "vpp1".into(),
                enabled: true,
                name: "BadProxy".into(),
                url: "javascript:alert(1)".into(),
                ..Default::default()
            }],
            ..Default::default()
        };

        let mut doc = sample_doc();
        let res = inject_visual_providers(&mut doc, &state, &[]);
        assert_eq!(res.rule_providers_added, 2);
        assert_eq!(res.proxy_providers_added, 0);
        assert_eq!(res.rule_lines, ["RULE-SET,MissingGroup,DIRECT,no-resolve"]);
        assert_eq!(res.warnings.len(), 3);
        assert!(res.warnings[1].reason.contains("NonExistentGroup"));
        assert!(res.warnings[1].reason.contains("DIRECT"));
        assert_eq!(state.rule_providers[1].policy, "NonExistentGroup");
        // Existing rules remain untouched and valid.
        let rules = doc["rules"].as_sequence().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].as_str(), Some("RULE-SET,MissingGroup,DIRECT,no-resolve"));
        assert_eq!(rules[1].as_str(), Some("MATCH,PROXY"));
    }

    #[test]
    fn classical_with_mrs_format_is_rejected_and_skipped_safely_on_inject() {
        let mut allocator = VisualProvidersState::default();
        let bad_state = VisualProvidersState {
            rule_providers: vec![VisualRuleProvider {
                id: "vrp1".into(),
                enabled: true,
                name: "BadClassicalMrs".into(),
                url: "https://example.com/rules.mrs".into(),
                behavior: VisualRuleProviderBehavior::Classical,
                format: VisualRuleProviderFormat::Mrs,
                policy: "DIRECT".into(),
                ..Default::default()
            }],
            ..Default::default()
        };

        let err = validate_and_normalize_state(bad_state.clone(), &mut allocator).unwrap_err();
        assert!(err.contains("MRS") && err.contains("classical"), "unexpected error: {err}");

        // Even if persisted from an older/tampered state, injection skips it with a warning.
        let mut doc = sample_doc();
        let res = inject_visual_providers(&mut doc, &bad_state, &[]);
        assert_eq!(res.rule_providers_added, 0);
        assert!(res.rule_lines.is_empty());
        assert_eq!(res.warnings.len(), 1);
        assert!(res.warnings[0].reason.contains("classical"));
        assert!(doc.get("rule-providers").is_none());
    }
}
