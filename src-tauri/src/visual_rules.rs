//! Visual routing rules editor engine (R2 / R4).
//!
//! Validates and normalizes 16 standard Mihomo/Billow rule types, injects
//! enabled rules either ahead of the profile's `rules:` list (`Prepend`) or
//! right before the last `MATCH`/`FINAL` fallback rule (`BeforeMatch`), and
//! skips any rule whose target policy does not exist in the current config
//! (recording a `VisualRuleWarning`) so switching subscriptions never breaks
//! connection startup.

#![allow(dead_code)]

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use serde_yaml::Value;

use crate::custom_nodes;
use crate::diagnostics;
use crate::i18n::{self, Key};

const BUILTIN_POLICIES: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "COMPATIBLE",
    "GLOBAL",
];

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VisualRuleScope {
    #[default]
    Global,
    Profile {
        profile_id: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum VisualRulePosition {
    #[default]
    Prepend,
    BeforeMatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VisualRuleType {
    #[serde(rename = "DOMAIN")]
    Domain,
    #[serde(rename = "DOMAIN-SUFFIX")]
    DomainSuffix,
    #[serde(rename = "DOMAIN-KEYWORD")]
    DomainKeyword,
    #[serde(rename = "DOMAIN-REGEX")]
    DomainRegex,
    #[serde(rename = "DOMAIN-WILDCARD")]
    DomainWildcard,
    #[serde(rename = "IP-CIDR")]
    IpCidr,
    #[serde(rename = "IP-CIDR6")]
    IpCidr6,
    #[serde(rename = "SRC-IP-CIDR")]
    SrcIpCidr,
    #[serde(rename = "GEOIP")]
    Geoip,
    #[serde(rename = "GEOSITE")]
    Geosite,
    #[serde(rename = "IP-ASN")]
    IpAsn,
    #[serde(rename = "RULE-SET")]
    RuleSet,
    #[serde(rename = "PROCESS-NAME")]
    ProcessName,
    #[serde(rename = "PROCESS-PATH")]
    ProcessPath,
    #[serde(rename = "DST-PORT")]
    DstPort,
    #[serde(rename = "NETWORK")]
    Network,
}

impl VisualRuleType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "DOMAIN",
            Self::DomainSuffix => "DOMAIN-SUFFIX",
            Self::DomainKeyword => "DOMAIN-KEYWORD",
            Self::DomainRegex => "DOMAIN-REGEX",
            Self::DomainWildcard => "DOMAIN-WILDCARD",
            Self::IpCidr => "IP-CIDR",
            Self::IpCidr6 => "IP-CIDR6",
            Self::SrcIpCidr => "SRC-IP-CIDR",
            Self::Geoip => "GEOIP",
            Self::Geosite => "GEOSITE",
            Self::IpAsn => "IP-ASN",
            Self::RuleSet => "RULE-SET",
            Self::ProcessName => "PROCESS-NAME",
            Self::ProcessPath => "PROCESS-PATH",
            Self::DstPort => "DST-PORT",
            Self::Network => "NETWORK",
        }
    }

    pub fn supports_no_resolve(self) -> bool {
        matches!(
            self,
            Self::IpCidr | Self::IpCidr6 | Self::Geoip | Self::RuleSet | Self::IpAsn
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VisualRule {
    pub id: String,
    pub enabled: bool,
    pub scope: VisualRuleScope,
    pub rule_type: VisualRuleType,
    pub value: String,
    pub policy: String,
    pub no_resolve: bool,
    pub note: String,
    #[serde(default)]
    pub position: VisualRulePosition,
}

impl Default for VisualRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            enabled: true,
            scope: VisualRuleScope::Global,
            rule_type: VisualRuleType::DomainSuffix,
            value: String::new(),
            policy: "DIRECT".to_string(),
            no_resolve: false,
            note: String::new(),
            position: VisualRulePosition::Prepend,
        }
    }
}

impl VisualRule {
    pub fn format_rule_line(&self) -> String {
        if self.no_resolve && self.rule_type.supports_no_resolve() {
            format!(
                "{},{},{},no-resolve",
                self.rule_type.as_str(),
                self.value,
                self.policy
            )
        } else {
            format!("{},{},{}", self.rule_type.as_str(), self.value, self.policy)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VisualRulesState {
    pub next_id: u64,
    pub rules: Vec<VisualRule>,
}

impl Default for VisualRulesState {
    fn default() -> Self {
        Self {
            next_id: 1,
            rules: Vec::new(),
        }
    }
}

impl VisualRulesState {
    pub fn alloc_id(&mut self) -> String {
        let id = self.next_id.max(1);
        self.next_id = id + 1;
        format!("vr{id}")
    }

    pub fn normalize(&mut self) {
        let mut seen = HashSet::new();
        let mut max_num = 0u64;
        let mut cleaned = Vec::with_capacity(self.rules.len());
        for mut rule in std::mem::take(&mut self.rules) {
            let id = rule.id.trim().to_string();
            if id.is_empty() || !seen.insert(id.clone()) {
                continue;
            }
            if let Some(num) = id.strip_prefix("vr").and_then(|s| s.parse::<u64>().ok()) {
                max_num = max_num.max(num);
            }
            rule.id = id;
            cleaned.push(rule);
        }
        self.rules = cleaned;
        self.next_id = self.next_id.max(max_num + 1).max(1);
    }

    pub fn remove_profile_rules(&mut self, profile_id: &str) {
        self.rules.retain(|rule| match &rule.scope {
            VisualRuleScope::Global => true,
            VisualRuleScope::Profile { profile_id: pid } => pid != profile_id,
        });
    }

    pub fn profile_rules(&self, profile_id: &str) -> Vec<VisualRule> {
        self.rules
            .iter()
            .filter(|rule| match &rule.scope {
                VisualRuleScope::Profile { profile_id: pid } => pid == profile_id,
                VisualRuleScope::Global => false,
            })
            .cloned()
            .collect()
    }

    pub fn replace_profile_rules(&mut self, profile_id: &str, rules: Vec<VisualRule>) {
        self.remove_profile_rules(profile_id);
        for mut rule in rules {
            rule.scope = VisualRuleScope::Profile {
                profile_id: profile_id.to_string(),
            };
            if rule.id.trim().is_empty() {
                rule.id = self.alloc_id();
            }
            self.rules.push(rule);
        }
        self.normalize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisualRuleWarning {
    pub rule_id: String,
    pub policy: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VisualRuleInjectionResult {
    pub injected_lines: Vec<String>,
    pub prepended_lines: Vec<String>,
    pub before_match_lines: Vec<String>,
    pub warnings: Vec<VisualRuleWarning>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisualRulesPreview {
    pub lines: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub before_match_lines: Vec<String>,
    pub warnings: Vec<VisualRuleWarning>,
}

/// Validates and normalizes a full list of visual rules before persistence.
/// Rejects empty fields, malformed values, invalid `no-resolve`, and duplicate
/// enabled rules within the same scope.
pub fn validate_and_normalize_rules(
    rules: Vec<VisualRule>,
    state_for_id_alloc: &mut VisualRulesState,
) -> Result<Vec<VisualRule>, String> {
    let mut normalized = Vec::with_capacity(rules.len());
    let mut seen_enabled: HashSet<(VisualRuleScope, VisualRuleType, String)> = HashSet::new();

    for (idx, mut rule) in rules.into_iter().enumerate() {
        let row = idx + 1;
        rule.scope = match rule.scope {
            VisualRuleScope::Global => VisualRuleScope::Global,
            VisualRuleScope::Profile { profile_id } => {
                let pid = profile_id.trim().to_string();
                if pid.is_empty() {
                    return Err(format!("第 {row} 条规则缺少所属配置 ID"));
                }
                VisualRuleScope::Profile { profile_id: pid }
            }
        };

        rule.policy = normalize_policy(&rule.policy)
            .map_err(|msg| format!("第 {row} 条规则：{msg}"))?;

        if rule.no_resolve && !rule.rule_type.supports_no_resolve() {
            return Err(format!(
                "第 {row} 条规则：{} 不支持 no-resolve 选项（仅 IP-CIDR / IP-CIDR6 / GEOIP / IP-ASN / RULE-SET 支持）",
                rule.rule_type.as_str()
            ));
        }

        rule.value = validate_and_normalize_value(rule.rule_type, &rule.value)
            .map_err(|msg| format!("第 {row} 条规则：{msg}"))?;

        rule.note = rule
            .note
            .trim()
            .chars()
            .filter(|ch| !ch.is_control())
            .take(120)
            .collect();

        if rule.id.trim().is_empty() {
            rule.id = state_for_id_alloc.alloc_id();
        } else {
            rule.id = rule.id.trim().to_string();
        }

        if rule.enabled {
            let key = (
                rule.scope.clone(),
                rule.rule_type,
                dedup_value_key(rule.rule_type, &rule.value),
            );
            if !seen_enabled.insert(key) {
                return Err(format!(
                    "第 {row} 条规则与同作用域中已启用的「{},{}」冲突，请合并或停用重复规则",
                    rule.rule_type.as_str(),
                    rule.value
                ));
            }
        }

        normalized.push(rule);
    }

    Ok(normalized)
}

pub fn normalize_policy(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("目标策略不能为空".to_string());
    }
    if trimmed.contains(',') || trimmed.chars().any(char::is_control) {
        return Err(format!("目标策略格式无效：「{trimmed}」"));
    }
    if trimmed.chars().count() > 128 {
        return Err("目标策略名称过长".to_string());
    }
    let upper = trimmed.to_ascii_uppercase();
    if let Some(&builtin) = BUILTIN_POLICIES.iter().find(|&&item| item == upper) {
        return Ok(builtin.to_string());
    }
    Ok(trimmed.to_string())
}

pub fn validate_and_normalize_value(kind: VisualRuleType, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("匹配值不能为空".to_string());
    }
    if trimmed.contains(',') || trimmed.chars().any(char::is_control) {
        return Err(format!("匹配值不能包含逗号或控制字符：「{trimmed}」"));
    }

    match kind {
        VisualRuleType::Domain => {
            if trimmed.starts_with('=') || trimmed.starts_with("*.") {
                return Err(format!("DOMAIN 需要精确域名，不支持通配前缀：「{trimmed}」"));
            }
            if trimmed.chars().any(char::is_whitespace) {
                return Err(format!("域名不能包含空格：「{trimmed}」"));
            }
            let (_, cleaned) = custom_nodes::normalize_domain_pattern(trimmed)?;
            Ok(cleaned)
        }
        VisualRuleType::DomainSuffix => {
            if trimmed.starts_with('=') {
                return Err(format!("DOMAIN-SUFFIX 不支持 '=' 前缀：「{trimmed}」"));
            }
            if trimmed.chars().any(char::is_whitespace) {
                return Err(format!("DOMAIN-SUFFIX 不能包含空格：「{trimmed}」"));
            }
            normalize_domain_suffix(trimmed)
        }
        VisualRuleType::DomainKeyword => {
            if trimmed.chars().any(char::is_whitespace) || trimmed.len() > 253 {
                return Err(format!("DOMAIN-KEYWORD 格式无效：「{trimmed}」"));
            }
            Ok(trimmed.to_ascii_lowercase())
        }
        VisualRuleType::DomainRegex => {
            if trimmed.chars().count() > 512 {
                return Err(format!("正则表达式过长：「{trimmed}」"));
            }
            regex::Regex::new(trimmed)
                .map_err(|_| format!("DOMAIN-REGEX 正则表达式无效：「{trimmed}」"))?;
            Ok(trimmed.to_string())
        }
        VisualRuleType::DomainWildcard => normalize_domain_wildcard(trimmed),
        VisualRuleType::IpCidr => normalize_ipv4_cidr(trimmed),
        VisualRuleType::IpCidr6 => normalize_ipv6_cidr(trimmed),
        VisualRuleType::SrcIpCidr => normalize_any_ip_cidr(trimmed),
        VisualRuleType::Geoip => {
            if trimmed.len() > 64
                || !trimmed
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
            {
                return Err(format!("GEOIP 代码无效：「{trimmed}」，例如 CN、PRIVATE、US"));
            }
            Ok(trimmed.to_ascii_uppercase())
        }
        VisualRuleType::Geosite => {
            if trimmed.len() > 128
                || !trimmed
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '!' | '@' | '.'))
            {
                return Err(format!("GEOSITE 名称无效：「{trimmed}」，例如 cn、geolocation-!cn"));
            }
            Ok(trimmed.to_ascii_lowercase())
        }
        VisualRuleType::IpAsn => normalize_ip_asn(trimmed),
        VisualRuleType::RuleSet => {
            if trimmed.chars().any(char::is_whitespace) || trimmed.len() > 128 {
                return Err(format!("RULE-SET 名称无效：「{trimmed}」"));
            }
            Ok(trimmed.to_string())
        }
        VisualRuleType::ProcessName => {
            if trimmed.chars().count() > 256 {
                return Err(format!("进程名过长：「{trimmed}」"));
            }
            Ok(trimmed.to_string())
        }
        VisualRuleType::ProcessPath => {
            if trimmed.chars().count() > 512 {
                return Err(format!("进程路径过长：「{trimmed}」"));
            }
            Ok(trimmed.to_string())
        }
        VisualRuleType::DstPort => normalize_port_expr(trimmed),
        VisualRuleType::Network => match trimmed.to_ascii_lowercase().as_str() {
            "tcp" => Ok("tcp".to_string()),
            "udp" => Ok("udp".to_string()),
            _ => Err(format!("NETWORK 仅支持 tcp 或 udp：「{trimmed}」")),
        },
    }
}

fn normalize_domain_wildcard(raw: &str) -> Result<String, String> {
    if raw.chars().any(char::is_whitespace) {
        return Err(format!("DOMAIN-WILDCARD 不能包含空格：「{raw}」"));
    }
    let cleaned = raw.trim_end_matches('.').to_ascii_lowercase();
    if cleaned.is_empty() || cleaned.len() > 253 {
        return Err(format!("DOMAIN-WILDCARD 格式无效：「{raw}」"));
    }
    if !cleaned
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '*' | '+' | '?'))
    {
        return Err(format!("DOMAIN-WILDCARD 包含非法字符：「{raw}」"));
    }
    let body = cleaned
        .strip_prefix("+.")
        .or_else(|| cleaned.strip_prefix('.'))
        .unwrap_or(&cleaned);
    if body.is_empty() || body.split('.').any(|label| label.is_empty()) {
        return Err(format!("DOMAIN-WILDCARD 格式无效：「{raw}」，例如 *.openai.com 或 +.google.com"));
    }
    Ok(cleaned)
}

fn normalize_any_ip_cidr(raw: &str) -> Result<String, String> {
    if raw.contains(':') {
        normalize_ipv6_cidr(raw).map_err(|_| format!("SRC-IP-CIDR 需要有效的 IPv4/IPv6 地址或网段：「{raw}」"))
    } else {
        normalize_ipv4_cidr(raw).map_err(|_| format!("SRC-IP-CIDR 需要有效的 IPv4/IPv6 地址或网段：「{raw}」"))
    }
}

fn normalize_ip_asn(raw: &str) -> Result<String, String> {
    let digits = raw
        .strip_prefix("AS")
        .or_else(|| raw.strip_prefix("as"))
        .or_else(|| raw.strip_prefix("As"))
        .or_else(|| raw.strip_prefix("aS"))
        .unwrap_or(raw)
        .trim();
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!("IP-ASN 需要有效的正整数自治系统号（例如 13335）：「{raw}」"));
    }
    let asn = digits
        .parse::<u32>()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("IP-ASN 需要有效的正整数自治系统号（例如 13335）：「{raw}」"))?;
    Ok(asn.to_string())
}

fn normalize_domain_suffix(raw: &str) -> Result<String, String> {
    let lower = raw.to_ascii_lowercase();
    let rest = if lower.starts_with("https://") {
        &raw[8..]
    } else if lower.starts_with("http://") {
        &raw[7..]
    } else {
        raw
    };
    let rest = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    let rest = match rest.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => host,
        _ => rest,
    };
    let cleaned = rest
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .to_ascii_lowercase();
    if cleaned.is_empty() || cleaned.len() > 253 {
        return Err(format!("DOMAIN-SUFFIX 格式无效：「{raw}」，例如 openai.com、local 或 cn"));
    }
    for label in cleaned.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(format!(
                "DOMAIN-SUFFIX 格式无效：「{raw}」，仅支持字母、数字、连字符和点号"
            ));
        }
    }
    Ok(cleaned)
}

fn normalize_ipv4_cidr(raw: &str) -> Result<String, String> {
    let (addr_str, prefix) = match raw.split_once('/') {
        Some((addr, prefix_str)) => {
            let prefix = prefix_str
                .parse::<u8>()
                .ok()
                .filter(|&p| p <= 32)
                .ok_or_else(|| format!("IP-CIDR 前缀无效：「{raw}」，范围应为 0-32"))?;
            (addr, prefix)
        }
        None => (raw, 32),
    };
    let ip: Ipv4Addr = match addr_str.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4,
        _ => return Err(format!("IP-CIDR 需要有效的 IPv4 地址或网段：「{raw}」")),
    };
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    let network = Ipv4Addr::from(u32::from(ip) & mask);
    Ok(format!("{network}/{prefix}"))
}

fn normalize_ipv6_cidr(raw: &str) -> Result<String, String> {
    let (addr_str, prefix) = match raw.split_once('/') {
        Some((addr, prefix_str)) => {
            let prefix = prefix_str
                .parse::<u8>()
                .ok()
                .filter(|&p| p <= 128)
                .ok_or_else(|| format!("IP-CIDR6 前缀无效：「{raw}」，范围应为 0-128"))?;
            (addr, prefix)
        }
        None => (raw, 128),
    };
    let ip: Ipv6Addr = match addr_str.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => v6,
        _ => return Err(format!("IP-CIDR6 需要有效的 IPv6 地址或网段：「{raw}」")),
    };
    let mask = if prefix == 0 {
        0u128
    } else {
        !0u128 << (128 - prefix)
    };
    let network = Ipv6Addr::from(u128::from(ip) & mask);
    Ok(format!("{network}/{prefix}"))
}

fn normalize_port_expr(raw: &str) -> Result<String, String> {
    let mut parts = Vec::new();
    let mut sample_port: Option<u16> = None;
    for segment in raw.split('/') {
        let token = segment.trim();
        if token.is_empty() {
            return Err(format!("DST-PORT 格式无效：「{raw}」，例如 443 或 80/443/8000-8080"));
        }
        if let Some((start, end)) = token.split_once('-') {
            let lo = parse_valid_port(start.trim())
                .ok_or_else(|| format!("DST-PORT 端口无效：「{raw}」"))?;
            let hi = parse_valid_port(end.trim())
                .ok_or_else(|| format!("DST-PORT 端口无效：「{raw}」"))?;
            if lo > hi {
                return Err(format!("DST-PORT 端口范围起始不能大于结束：「{raw}」"));
            }
            sample_port.get_or_insert(lo);
            parts.push(format!("{lo}-{hi}"));
        } else {
            let port = parse_valid_port(token)
                .ok_or_else(|| format!("DST-PORT 端口无效：「{raw}」，范围应为 1-65535"))?;
            sample_port.get_or_insert(port);
            parts.push(port.to_string());
        }
    }
    let normalized = parts.join("/");
    if let Some(port) = sample_port {
        if !diagnostics::match_port_expr(port, &normalized) {
            return Err(format!("DST-PORT 表达式无效：「{raw}」"));
        }
    }
    Ok(normalized)
}

fn parse_valid_port(raw: &str) -> Option<u16> {
    if !raw.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u16>().ok().filter(|&p| p > 0)
}

fn dedup_value_key(kind: VisualRuleType, value: &str) -> String {
    match kind {
        VisualRuleType::Domain
        | VisualRuleType::DomainSuffix
        | VisualRuleType::DomainKeyword
        | VisualRuleType::DomainWildcard
        | VisualRuleType::Geoip
        | VisualRuleType::Geosite
        | VisualRuleType::RuleSet
        | VisualRuleType::ProcessName
        | VisualRuleType::Network => value.to_ascii_lowercase(),
        VisualRuleType::ProcessPath => value.replace('\\', "/").to_ascii_lowercase(),
        VisualRuleType::DomainRegex
        | VisualRuleType::IpCidr
        | VisualRuleType::IpCidr6
        | VisualRuleType::SrcIpCidr
        | VisualRuleType::IpAsn
        | VisualRuleType::DstPort => value.to_string(),
    }
}

/// Extracts all valid policy targets from a parsed Clash/Mihomo YAML document
/// plus optional extra targets (e.g. `自建落地` when custom-node overlay is active).
pub fn extract_valid_targets(doc: &Value, extra_targets: &[String]) -> HashSet<String> {
    let mut targets: HashSet<String> = BUILTIN_POLICIES.iter().map(|&s| s.to_string()).collect();
    if let Some(map) = doc.as_mapping() {
        if let Some(proxies) = map.get(Value::String("proxies".into())).and_then(Value::as_sequence)
        {
            for proxy in proxies {
                if let Some(name) = proxy
                    .as_mapping()
                    .and_then(|m| m.get(Value::String("name".into())))
                    .and_then(Value::as_str)
                {
                    targets.insert(name.to_string());
                }
            }
        }
        if let Some(groups) = map
            .get(Value::String("proxy-groups".into()))
            .and_then(Value::as_sequence)
        {
            for group in groups {
                if let Some(name) = group
                    .as_mapping()
                    .and_then(|m| m.get(Value::String("name".into())))
                    .and_then(Value::as_str)
                {
                    targets.insert(name.to_string());
                }
            }
        }
    }
    for extra in extra_targets {
        if !extra.trim().is_empty() {
            targets.insert(extra.clone());
        }
    }
    targets
}

fn policy_exists(policy: &str, valid_targets: &HashSet<String>) -> bool {
    if valid_targets.contains(policy) {
        return true;
    }
    let upper = policy.to_ascii_uppercase();
    BUILTIN_POLICIES.contains(&upper.as_str())
}

/// Evaluates applicable enabled rules for `profile_id` (`None` = global only,
/// such as pure custom-node mode) against `valid_targets` without mutating `doc`.
///
/// Layering specificity: profile-specific rules precede global rules so a
/// profile can specialize a global rule while preserving user order within each
/// scope. Both scopes are prepended ahead of the config's existing `rules:`.
pub fn evaluate_applicable_rules(
    rules: &[VisualRule],
    profile_id: Option<&str>,
    valid_targets: &HashSet<String>,
) -> VisualRuleInjectionResult {
    let mut result = VisualRuleInjectionResult::default();
    let mut profile_scoped: Vec<&VisualRule> = Vec::new();
    let mut global_scoped: Vec<&VisualRule> = Vec::new();

    for rule in rules {
        if !rule.enabled {
            continue;
        }
        match &rule.scope {
            VisualRuleScope::Global => global_scoped.push(rule),
            VisualRuleScope::Profile { profile_id: pid } => {
                if profile_id == Some(pid.as_str()) {
                    profile_scoped.push(rule);
                }
            }
        }
    }

    let mut emitted_lines = HashSet::new();
    for rule in profile_scoped.into_iter().chain(global_scoped.into_iter()) {
        if !policy_exists(&rule.policy, valid_targets) {
            result.warnings.push(VisualRuleWarning {
                rule_id: rule.id.clone(),
                policy: rule.policy.clone(),
                reason: i18n::tr_args(
                    Key::VisualRuleMissingTarget,
                    &[("policy", rule.policy.as_str())],
                ),
            });
            continue;
        }
        let line = rule.format_rule_line();
        if emitted_lines.insert(line.clone()) {
            match rule.position {
                VisualRulePosition::Prepend => result.prepended_lines.push(line.clone()),
                VisualRulePosition::BeforeMatch => result.before_match_lines.push(line.clone()),
            }
            result.injected_lines.push(line);
        }
    }

    result
}

fn is_match_or_final_rule(line: &str) -> bool {
    let Some((kind, _, _)) = diagnostics::config_rule_parts(line) else {
        return false;
    };
    matches!(diagnostics::normalize_rule_kind(&kind).as_str(), "match" | "final")
}

/// Pipeline step 5: injects valid enabled visual rules into `doc["rules"]`.
/// `Prepend` rules are inserted at the front; `BeforeMatch` rules are inserted
/// right before the last `MATCH`/`FINAL` fallback rule (or appended at the end
/// if no fallback rule exists).
pub fn inject_visual_rules(
    doc: &mut Value,
    state: &VisualRulesState,
    profile_id: Option<&str>,
    extra_targets: &[String],
) -> VisualRuleInjectionResult {
    let valid_targets = extract_valid_targets(doc, extra_targets);
    let outcome = evaluate_applicable_rules(&state.rules, profile_id, &valid_targets);
    if outcome.injected_lines.is_empty() {
        return outcome;
    }

    if let Some(root) = doc.as_mapping_mut() {
        let rules_key = Value::String("rules".to_string());
        let entry = root
            .entry(rules_key)
            .or_insert_with(|| Value::Sequence(Vec::new()));
        if !entry.is_sequence() {
            *entry = Value::Sequence(Vec::new());
        }
        if let Some(seq) = entry.as_sequence_mut() {
            if !outcome.prepended_lines.is_empty() {
                let prepended: Vec<Value> = outcome
                    .prepended_lines
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect();
                seq.splice(0..0, prepended);
            }
            if !outcome.before_match_lines.is_empty() {
                let before_match: Vec<Value> = outcome
                    .before_match_lines
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect();
                if let Some(match_idx) = seq
                    .iter()
                    .rposition(|item| item.as_str().is_some_and(is_match_or_final_rule))
                {
                    seq.splice(match_idx..match_idx, before_match);
                } else {
                    seq.extend(before_match);
                }
            }
        }
    }

    outcome
}

pub fn preview_visual_rules(
    doc: &Value,
    rules: &[VisualRule],
    profile_id: Option<&str>,
    extra_targets: &[String],
) -> Result<VisualRulesPreview, String> {
    let mut tmp = VisualRulesState::default();
    let normalized = validate_and_normalize_rules(rules.to_vec(), &mut tmp)?;
    let valid_targets = extract_valid_targets(doc, extra_targets);
    let outcome = evaluate_applicable_rules(&normalized, profile_id, &valid_targets);
    Ok(VisualRulesPreview {
        lines: outcome.injected_lines,
        before_match_lines: outcome.before_match_lines,
        warnings: outcome.warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(
        rule_type: VisualRuleType,
        value: &str,
        policy: &str,
        no_resolve: bool,
        scope: VisualRuleScope,
    ) -> VisualRule {
        VisualRule {
            id: String::new(),
            enabled: true,
            scope,
            rule_type,
            value: value.into(),
            policy: policy.into(),
            no_resolve,
            note: String::new(),
            position: VisualRulePosition::Prepend,
        }
    }

    #[test]
    fn validates_and_normalizes_all_ten_rule_types() {
        let mut state = VisualRulesState::default();
        let input = vec![
            rule(VisualRuleType::Domain, "HTTPS://Example.COM/path", "direct", false, VisualRuleScope::Global),
            rule(VisualRuleType::DomainSuffix, "*.OpenAI.com", "PROXY", false, VisualRuleScope::Global),
            rule(VisualRuleType::DomainKeyword, "Google", "PROXY", false, VisualRuleScope::Global),
            rule(VisualRuleType::IpCidr, "192.168.1.42/24", "DIRECT", true, VisualRuleScope::Global),
            rule(VisualRuleType::IpCidr6, "2604:0F20::1/32", "DIRECT", true, VisualRuleScope::Global),
            rule(VisualRuleType::Geoip, "cn", "DIRECT", true, VisualRuleScope::Global),
            rule(VisualRuleType::Geosite, "Geolocation-!CN", "PROXY", false, VisualRuleScope::Global),
            rule(VisualRuleType::RuleSet, "ads_list", "REJECT", false, VisualRuleScope::Global),
            rule(VisualRuleType::ProcessName, "curl", "DIRECT", false, VisualRuleScope::Global),
            rule(VisualRuleType::DstPort, "80 / 443 / 8000-8080", "DIRECT", false, VisualRuleScope::Global),
        ];

        let normalized = validate_and_normalize_rules(input, &mut state).unwrap();
        assert_eq!(normalized.len(), 10);
        assert_eq!(normalized[0].format_rule_line(), "DOMAIN,example.com,DIRECT");
        assert_eq!(normalized[1].format_rule_line(), "DOMAIN-SUFFIX,openai.com,PROXY");
        assert_eq!(normalized[2].format_rule_line(), "DOMAIN-KEYWORD,google,PROXY");
        assert_eq!(normalized[3].format_rule_line(), "IP-CIDR,192.168.1.0/24,DIRECT,no-resolve");
        assert_eq!(normalized[4].format_rule_line(), "IP-CIDR6,2604:f20::/32,DIRECT,no-resolve");
        assert_eq!(normalized[5].format_rule_line(), "GEOIP,CN,DIRECT,no-resolve");
        assert_eq!(normalized[6].format_rule_line(), "GEOSITE,geolocation-!cn,PROXY");
        assert_eq!(normalized[7].format_rule_line(), "RULE-SET,ads_list,REJECT");
        assert_eq!(normalized[8].format_rule_line(), "PROCESS-NAME,curl,DIRECT");
        assert_eq!(normalized[9].format_rule_line(), "DST-PORT,80/443/8000-8080,DIRECT");

        // Single-label LAN / TLD suffixes like `local`, `lan`, `cn` are valid DOMAIN-SUFFIX rules.
        let single_labels = validate_and_normalize_rules(
            vec![
                rule(VisualRuleType::DomainSuffix, "local", "DIRECT", false, VisualRuleScope::Global),
                rule(VisualRuleType::DomainSuffix, ".LAN", "DIRECT", false, VisualRuleScope::Global),
                rule(VisualRuleType::DomainSuffix, "*.cn", "DIRECT", false, VisualRuleScope::Global),
            ],
            &mut state,
        )
        .unwrap();
        assert_eq!(single_labels[0].format_rule_line(), "DOMAIN-SUFFIX,local,DIRECT");
        assert_eq!(single_labels[1].format_rule_line(), "DOMAIN-SUFFIX,lan,DIRECT");
        assert_eq!(single_labels[2].format_rule_line(), "DOMAIN-SUFFIX,cn,DIRECT");
    }

    #[test]
    fn value_errors_name_rule_types_in_config_syntax() {
        for (kind, value, name) in [
            (VisualRuleType::DomainSuffix, "a b.com", "DOMAIN-SUFFIX"),
            (VisualRuleType::DomainSuffix, "bad_suffix!.com", "DOMAIN-SUFFIX"),
            (VisualRuleType::DomainKeyword, "two words", "DOMAIN-KEYWORD"),
            (VisualRuleType::DomainWildcard, "*. example.com", "DOMAIN-WILDCARD"),
        ] {
            let error = validate_and_normalize_value(kind, value).unwrap_err();
            assert!(error.starts_with(name), "{error}");
            assert!(!error.contains("域名后缀") && !error.contains("域名关键字"), "{error}");
        }
    }

    #[test]
    fn rejects_invalid_values_no_resolve_and_same_scope_conflicts() {
        let mut state = VisualRulesState::default();
        // Empty value
        assert!(validate_and_normalize_rules(
            vec![rule(VisualRuleType::Domain, "   ", "DIRECT", false, VisualRuleScope::Global)],
            &mut state
        )
        .is_err());
        // Invalid CIDR prefix
        assert!(validate_and_normalize_rules(
            vec![rule(VisualRuleType::IpCidr, "10.0.0.1/33", "DIRECT", false, VisualRuleScope::Global)],
            &mut state
        )
        .is_err());
        // IPv6 given to IP-CIDR
        assert!(validate_and_normalize_rules(
            vec![rule(VisualRuleType::IpCidr, "::1/128", "DIRECT", false, VisualRuleScope::Global)],
            &mut state
        )
        .is_err());
        // Invalid port range
        assert!(validate_and_normalize_rules(
            vec![rule(VisualRuleType::DstPort, "9000-8000", "DIRECT", false, VisualRuleScope::Global)],
            &mut state
        )
        .is_err());
        // no-resolve on non-IP rule
        assert!(validate_and_normalize_rules(
            vec![rule(VisualRuleType::DomainSuffix, "example.com", "DIRECT", true, VisualRuleScope::Global)],
            &mut state
        )
        .is_err());
        // Duplicate enabled rule in same scope
        assert!(validate_and_normalize_rules(
            vec![
                rule(VisualRuleType::DomainSuffix, "example.com", "DIRECT", false, VisualRuleScope::Global),
                rule(VisualRuleType::DomainSuffix, "EXAMPLE.COM", "REJECT", false, VisualRuleScope::Global),
            ],
            &mut state
        )
        .is_err());

        // Same domain in Global + Profile scope is allowed (profile specializes global),
        // and disabled duplicate in same scope is also allowed.
        let mut disabled_dup =
            rule(VisualRuleType::DomainSuffix, "example.com", "REJECT", false, VisualRuleScope::Global);
        disabled_dup.enabled = false;
        let ok = validate_and_normalize_rules(
            vec![
                rule(VisualRuleType::DomainSuffix, "example.com", "DIRECT", false, VisualRuleScope::Global),
                disabled_dup,
                rule(
                    VisualRuleType::DomainSuffix,
                    "example.com",
                    "PROXY",
                    false,
                    VisualRuleScope::Profile {
                        profile_id: "p1".into(),
                    },
                ),
            ],
            &mut state,
        );
        assert!(ok.is_ok());
    }

    #[test]
    fn injects_prepended_rules_and_skips_missing_target_with_warning() {
        let mut doc: Value = serde_yaml::from_str(
            "proxies:\n  - { name: HK-01, type: ss, server: 1.1.1.1, port: 443 }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: [HK-01] }\nrules:\n  - MATCH,Proxy\n",
        )
        .unwrap();

        let mut state = VisualRulesState::default();
        let rules = validate_and_normalize_rules(
            vec![
                rule(VisualRuleType::DomainSuffix, "corp.com", "DIRECT", false, VisualRuleScope::Global),
                rule(VisualRuleType::IpCidr, "10.0.0.0/8", "DeletedGroup", true, VisualRuleScope::Global),
                rule(
                    VisualRuleType::Domain,
                    "special.corp.com",
                    "自建落地",
                    false,
                    VisualRuleScope::Profile {
                        profile_id: "p1".into(),
                    },
                ),
            ],
            &mut state,
        )
        .unwrap();
        state.rules = rules;

        let outcome = inject_visual_rules(
            &mut doc,
            &state,
            Some("p1"),
            &[custom_nodes::LANDING_GROUP_NAME.to_string()],
        );
        assert_eq!(outcome.warnings.len(), 1);
        assert_eq!(outcome.warnings[0].policy, "DeletedGroup");
        let rules_after: Vec<&str> = doc["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            rules_after,
            [
                "DOMAIN,special.corp.com,自建落地",
                "DOMAIN-SUFFIX,corp.com,DIRECT",
                "MATCH,Proxy",
            ]
        );
    }

    #[test]
    fn supports_rule_set_no_resolve_new_rule_types_and_before_match_position() {
        let mut state = VisualRulesState::default();
        let mut r_before = rule(
            VisualRuleType::DomainRegex,
            r"^api\d+\.example\.com$",
            "DIRECT",
            false,
            VisualRuleScope::Global,
        );
        r_before.position = VisualRulePosition::BeforeMatch;
        let mut r_asn_before = rule(
            VisualRuleType::IpAsn,
            "AS13335",
            "PROXY",
            true,
            VisualRuleScope::Profile {
                profile_id: "p1".into(),
            },
        );
        r_asn_before.position = VisualRulePosition::BeforeMatch;

        let input = vec![
            rule(VisualRuleType::RuleSet, "private_ip", "DIRECT", true, VisualRuleScope::Global),
            rule(VisualRuleType::DomainWildcard, "*.OpenAI.com", "PROXY", false, VisualRuleScope::Global),
            rule(VisualRuleType::ProcessPath, "/usr/bin/curl", "DIRECT", false, VisualRuleScope::Global),
            rule(VisualRuleType::SrcIpCidr, "192.168.1.99/24", "DIRECT", false, VisualRuleScope::Global),
            rule(VisualRuleType::Network, "UDP", "REJECT", false, VisualRuleScope::Global),
            r_before,
            r_asn_before,
        ];
        let normalized = validate_and_normalize_rules(input, &mut state).unwrap();
        assert_eq!(normalized[0].format_rule_line(), "RULE-SET,private_ip,DIRECT,no-resolve");
        assert_eq!(normalized[1].format_rule_line(), "DOMAIN-WILDCARD,*.openai.com,PROXY");
        assert_eq!(normalized[2].format_rule_line(), "PROCESS-PATH,/usr/bin/curl,DIRECT");
        assert_eq!(normalized[3].format_rule_line(), "SRC-IP-CIDR,192.168.1.0/24,DIRECT");
        assert_eq!(normalized[4].format_rule_line(), "NETWORK,udp,REJECT");
        assert_eq!(normalized[5].format_rule_line(), r"DOMAIN-REGEX,^api\d+\.example\.com$,DIRECT");
        assert_eq!(normalized[6].format_rule_line(), "IP-ASN,13335,PROXY,no-resolve");

        // Reject invalid new types
        assert!(validate_and_normalize_rules(
            vec![rule(VisualRuleType::DomainRegex, "[unclosed", "DIRECT", false, VisualRuleScope::Global)],
            &mut state
        ).is_err());
        assert!(validate_and_normalize_rules(
            vec![rule(VisualRuleType::Network, "icmp", "DIRECT", false, VisualRuleScope::Global)],
            &mut state
        ).is_err());
        assert!(validate_and_normalize_rules(
            vec![rule(VisualRuleType::IpAsn, "0", "DIRECT", false, VisualRuleScope::Global)],
            &mut state
        ).is_err());
        assert!(validate_and_normalize_rules(
            vec![rule(VisualRuleType::SrcIpCidr, "not-an-ip", "DIRECT", false, VisualRuleScope::Global)],
            &mut state
        ).is_err());
        assert!(validate_and_normalize_rules(
            vec![rule(VisualRuleType::DomainWildcard, "a..b.com", "DIRECT", false, VisualRuleScope::Global)],
            &mut state
        ).is_err());
        assert!(validate_and_normalize_rules(
            vec![rule(VisualRuleType::Network, "tcp", "DIRECT", true, VisualRuleScope::Global)],
            &mut state
        ).is_err());

        // Inject into doc with MATCH/FINAL
        let mut doc: Value = serde_yaml::from_str(
            "proxy-groups:\n  - { name: PROXY, type: select, proxies: [DIRECT] }\nrules:\n  - DOMAIN,sub.example,PROXY\n  - FINAL,PROXY\n",
        )
        .unwrap();
        state.rules = normalized;
        let outcome = inject_visual_rules(&mut doc, &state, Some("p1"), &[]);
        assert!(outcome.warnings.is_empty());
        let rules_after: Vec<&str> = doc["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            rules_after,
            [
                "RULE-SET,private_ip,DIRECT,no-resolve",
                "DOMAIN-WILDCARD,*.openai.com,PROXY",
                "PROCESS-PATH,/usr/bin/curl,DIRECT",
                "SRC-IP-CIDR,192.168.1.0/24,DIRECT",
                "NETWORK,udp,REJECT",
                "DOMAIN,sub.example,PROXY",
                "IP-ASN,13335,PROXY,no-resolve",
                r"DOMAIN-REGEX,^api\d+\.example\.com$,DIRECT",
                "FINAL,PROXY",
            ]
        );

        // Old serialized JSON without `position` defaults cleanly to Prepend
        let legacy: VisualRule = serde_json::from_str(
            r#"{"id":"vr1","enabled":true,"scope":{"kind":"global"},"rule_type":"DOMAIN","value":"a.com","policy":"DIRECT","no_resolve":false,"note":""}"#,
        )
        .unwrap();
        assert_eq!(legacy.position, VisualRulePosition::Prepend);
    }
}
