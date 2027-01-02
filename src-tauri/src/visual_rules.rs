//! Visual routing rules editor engine (R2 / R4).
//!
//! Validates and normalizes 16 standard Mihomo/Billow rule types, injects
//! enabled rules either ahead of the profile's `rules:` list (`Prepend`) or
//! right before the last `MATCH`/`FINAL` fallback rule (`BeforeMatch`), and
//! uses DIRECT with a `VisualRuleWarning` for missing targets without
//! modifying the saved policy.

#![allow(dead_code)]

use std::collections::{BTreeSet, HashMap, HashSet};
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
    "PASS-RULE",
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
        self.format_with_policy(&self.policy)
    }

    fn format_with_policy(&self, policy: &str) -> String {
        if self.no_resolve && self.rule_type.supports_no_resolve() {
            format!(
                "{},{},{},no-resolve",
                self.rule_type.as_str(),
                self.value,
                policy
            )
        } else {
            format!("{},{},{}", self.rule_type.as_str(), self.value, policy)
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
    /// Rule id and position behind each entry of `injected_lines`.
    pub sources: Vec<(String, VisualRulePosition)>,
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

/// Locate just the outbound field. Commas inside logical expressions or regexes
/// belong to the payload. SUB-RULE jumps to a list, not an outbound.
fn outbound_field(line: &str) -> Option<std::ops::Range<usize>> {
    let (kind, body) = line.split_once(',')?;
    let kind = kind.trim().to_ascii_uppercase();
    let field = match kind.as_str() {
        "" | "SUB-RULE" | "SUB-RULES" => return None,
        "MATCH" | "FINAL" => body,
        "AND" | "OR" | "NOT" => {
            let (payload, field) = body.rsplit_once(',')?;
            if !payload.trim().starts_with('(') || !payload.trim().ends_with(')') {
                return None;
            }
            field
        }
        "DOMAIN-REGEX" | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX" => body.rsplit_once(',')?.1,
        _ => {
            let (payload, field) = body.split_once(',')?;
            if payload.trim().is_empty() {
                return None;
            }
            field
        }
    };
    let start = line.len() - field.len();
    let end = start + field.find(',').unwrap_or(field.len());
    (start < end).then_some(start..end)
}

/// Run after all overlays, including collision-safe custom node names. Keep the
/// subscription and override sources intact so the same rule can work elsewhere.
pub fn fallback_missing_targets(doc: &mut Value, targets: &HashSet<String>) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut repair = |path: &str, rules: &mut Vec<Value>| {
        for (index, item) in rules.iter_mut().enumerate() {
            let Value::String(line) = item else { continue };
            let Some(range) = outbound_field(line) else { continue };
            // Mihomo trims delimiter padding but treats quotes inside a rule
            // string as part of the actual policy name.
            let policy = line[range.clone()].trim();
            if policy.is_empty() || targets.contains(policy) {
                continue;
            }
            warnings.push(i18n::tr_args(
                Key::RuleTargetFallback,
                &[("rule", &format!("{path}[{index}]")), ("policy", policy)],
            ));
            line.replace_range(range, "DIRECT");
        }
    };
    if let Some(rules) = doc.get_mut("rules").and_then(Value::as_sequence_mut) {
        repair("rules", rules);
    }
    if let Some(lists) = doc.get_mut("sub-rules").and_then(Value::as_mapping_mut) {
        for (name, list) in lists {
            if let (Some(name), Some(rules)) = (name.as_str(), list.as_sequence_mut()) {
                repair(&format!("sub-rules[{name}]"), rules);
            }
        }
    }
    warnings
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
        let line = if valid_targets.contains(&rule.policy) {
            rule.format_rule_line()
        } else {
            result.warnings.push(VisualRuleWarning {
                rule_id: rule.id.clone(),
                policy: rule.policy.clone(),
                reason: i18n::tr_args(
                    Key::RuleTargetFallback,
                    &[("rule", &rule.id), ("policy", &rule.policy)],
                ),
            });
            rule.format_with_policy("DIRECT")
        };
        if emitted_lines.insert(line.clone()) {
            match rule.position {
                VisualRulePosition::Prepend => result.prepended_lines.push(line.clone()),
                VisualRulePosition::BeforeMatch => result.before_match_lines.push(line.clone()),
            }
            result.injected_lines.push(line);
            result.sources.push((rule.id.clone(), rule.position));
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

/// The rule a connection reports: kernel spelling of the type, its value, and
/// the policy the rule sent the connection to (the last hop of its chain).
#[derive(Debug, Clone, Default)]
pub struct RuleHit {
    pub kind: String,
    pub payload: String,
    pub policy: String,
}

/// The running rule list and everything needed to tell which of its lines came
/// from custom rules.
#[derive(Debug, Clone, Default)]
pub struct RunningRules {
    /// Running config as YAML.
    pub config: String,
    /// `config` no longer contains the temporarily disabled rules.
    pub filtered: bool,
    pub disabled: BTreeSet<String>,
    pub rules: Vec<VisualRule>,
    pub profile_id: Option<String>,
    pub extra_targets: Vec<String>,
}

/// Type and value of a rule in the form shared by config text and kernels.
fn rule_identity(kind: &str, payload: &str, src: bool) -> String {
    let kind = match (diagnostics::normalize_rule_kind(kind).as_str(), src) {
        // Letter case is significant inside a regular expression.
        ("domainregex", _) => return format!("domainregex|{}", payload.trim()),
        ("ipcidr" | "ipcidr6", true) => "SRC-IP-CIDR",
        ("ipsuffix", true) => "SRC-IP-SUFFIX",
        ("geoip", true) => "SRC-GEOIP",
        ("ipasn", true) => "SRC-IP-ASN",
        _ => kind,
    };
    diagnostics::rule_match_base(kind, payload, "")
}

/// One rule in evaluation order that has the same type and value as the hit.
struct SameRule {
    policy: String,
    modifiers: diagnostics::RuleModifiers,
    /// Inside a sub-rule list, which only some connections enter.
    nested: bool,
    /// Set for custom rules.
    id: Option<String>,
}

fn collect_nested(
    doc: &Value,
    name: &str,
    wanted: &str,
    visited: &mut HashSet<String>,
    out: &mut Vec<SameRule>,
) {
    if !visited.insert(name.to_string()) {
        return;
    }
    let lines = doc.get("sub-rules").and_then(|lists| lists.get(name)).and_then(Value::as_sequence);
    for line in lines.into_iter().flatten().filter_map(Value::as_str) {
        let Some((kind, payload, policy, modifiers)) =
            diagnostics::config_rule_parts_with_modifiers(line)
        else {
            continue;
        };
        if diagnostics::is_sub_rule_kind(&kind) {
            collect_nested(doc, &policy, wanted, visited, out);
        } else if rule_identity(&kind, &payload, modifiers.src) == wanted {
            out.push(SameRule { policy, modifiers, nested: true, id: None });
        }
    }
}

/// Id of the custom rule behind a connection's rule hit, or `None` when the hit
/// belongs to the subscription, to a rule Billow generated, or cannot be told
/// apart from one (R10).
///
/// The kernel evaluates rules top down, so the first rule with the reported
/// type and value decides. `generated` returns the lines Billow itself puts
/// ahead of all other rules for the running config.
pub fn custom_rule_for_hit(
    running: &RunningRules,
    hit: &RuleHit,
    generated: impl FnOnce(&Value) -> Vec<String>,
) -> Option<String> {
    let payload = hit.payload.trim();
    // A longer value was cut off when the connection was read.
    if payload.is_empty() || payload.chars().count() >= diagnostics::RULE_PAYLOAD_LIMIT {
        return None;
    }
    let doc: Value = serde_yaml::from_str(&running.config).ok()?;
    let wanted = rule_identity(&hit.kind, payload, false);
    let same = same_rules_in_order(&doc, running, &wanted, generated);

    let mut found: Option<&SameRule> = None;
    for rule in &same {
        // Without a resolved address the kernel passes over `no-resolve` rules.
        let conditional = rule.modifiers.no_resolve || rule.modifiers.src;
        if !hit.policy.is_empty() && rule.policy != hit.policy {
            if conditional || rule.nested {
                continue;
            }
            // This rule always matches first now, so the connection was routed
            // by an earlier version of the rules.
            return found.and_then(|rule| rule.id.clone());
        }
        match found {
            None if rule.id.is_none() => return None,
            None if !conditional => return rule.id.clone(),
            None => found = Some(rule),
            // Never reached when the first rule did not match.
            Some(first) if first.modifiers == rule.modifiers => {}
            Some(_) => return None,
        }
    }
    found.and_then(|rule| rule.id.clone())
}

fn same_rules_in_order(
    doc: &Value,
    running: &RunningRules,
    wanted: &str,
    generated: impl FnOnce(&Value) -> Vec<String>,
) -> Vec<SameRule> {
    let mut same = Vec::new();
    let mut visited = HashSet::new();
    for name in diagnostics::listener_sub_rules(doc) {
        collect_nested(doc, name, wanted, &mut visited, &mut same);
    }

    let empty = Vec::new();
    let lines = doc.get("rules").and_then(Value::as_sequence).unwrap_or(&empty);
    let positions = custom_rule_positions(doc, running, lines, generated);
    let mut occurrences: HashMap<String, usize> = HashMap::new();
    for (index, line) in lines.iter().enumerate() {
        let Some((kind, payload, policy, modifiers)) =
            line.as_str().and_then(diagnostics::config_rule_parts_with_modifiers)
        else {
            continue;
        };
        if diagnostics::is_sub_rule_kind(&kind) {
            collect_nested(doc, &policy, wanted, &mut visited, &mut same);
            continue;
        }
        if rule_identity(&kind, &payload, modifiers.src) != wanted {
            continue;
        }
        let first = diagnostics::rule_key(&kind, &payload, &policy, 0);
        let occurrence = occurrences.entry(first).or_insert(0);
        let key = diagnostics::rule_key(&kind, &payload, &policy, *occurrence);
        *occurrence += 1;
        if !running.filtered && running.disabled.contains(&key) {
            continue;
        }
        same.push(SameRule {
            policy,
            modifiers,
            nested: false,
            id: positions.get(&index).cloned(),
        });
    }
    same
}

/// Index in the running `rules:` list of every injected custom rule. Identical
/// lines from other sources are told apart by where Billow injects: `Prepend`
/// rules are the first copy, `BeforeMatch` rules the last.
fn custom_rule_positions(
    doc: &Value,
    running: &RunningRules,
    lines: &[Value],
    generated: impl FnOnce(&Value) -> Vec<String>,
) -> HashMap<usize, String> {
    let targets = extract_valid_targets(doc, &running.extra_targets);
    let injected =
        evaluate_applicable_rules(&running.rules, running.profile_id.as_deref(), &targets);
    if injected.injected_lines.is_empty() {
        return HashMap::new();
    }
    let mut copies: HashMap<&str, Vec<usize>> = HashMap::new();
    for (index, line) in lines.iter().enumerate() {
        if let Some(line) = line.as_str() {
            copies.entry(line).or_default().push(index);
        }
    }
    let generated = generated(doc);
    let mut positions = HashMap::new();
    for (line, (id, position)) in injected.injected_lines.iter().zip(injected.sources) {
        let Some(found) = copies.get(line.as_str()) else { continue };
        // With disabled rules already removed, which copy went is unknown.
        if running.filtered
            && diagnostics::config_rule_parts(line).is_some_and(|(kind, payload, policy)| {
                let key = diagnostics::rule_key(&kind, &payload, &policy, 0);
                let base = &key[..key.len() - 1];
                running.disabled.iter().any(|disabled| disabled.starts_with(base))
            })
        {
            continue;
        }
        let index = match position {
            VisualRulePosition::Prepend if found.len() > 1 && generated.contains(line) => continue,
            VisualRulePosition::Prepend => found[0],
            VisualRulePosition::BeforeMatch => found[found.len() - 1],
        };
        positions.insert(index, id);
    }
    positions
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

    #[test]
    fn fallback_repairs_only_unknown_outbounds_in_rules_and_sub_rules() {
        let mut doc: Value = serde_yaml::from_str(r#"
proxies: [{name: Edge 1}]
proxy-groups: [{name: Pool}]
rules:
  - DOMAIN,a.test,Edge 1
  - MATCH,Pool
  - RULE-SET,ads,pool,no-resolve
  - IP-CIDR,192.0.2.0/24,Edge1,src,no-resolve
  - AND,((NETWORK,tcp),(OR,((DST-PORT,80),(DST-PORT,443)))),🌐 Pool
  - OR,((DOMAIN,a.test),(DOMAIN,b.test)),Pool
  - NOT,((DOMAIN,ignore.test)),Old
  - DOMAIN-REGEX,^x{1,4}$,Missing
  - SUB-RULE,(NETWORK,tcp),branch
  - AND,((IP-CIDR,192.0.2.0/24,no-resolve),(NETWORK,tcp)),Missing
  - MATCH,"Pool"
  - MATCH,Missing
sub-rules:
  branch: ['MATCH,Old']
"#).unwrap();
        let targets = extract_valid_targets(&doc, &[]);
        let warnings = fallback_missing_targets(&mut doc, &targets);
        let lines: Vec<_> = doc["rules"].as_sequence().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        assert_eq!(lines, [
            "DOMAIN,a.test,Edge 1",
            "MATCH,Pool",
            "RULE-SET,ads,DIRECT,no-resolve",
            "IP-CIDR,192.0.2.0/24,DIRECT,src,no-resolve",
            "AND,((NETWORK,tcp),(OR,((DST-PORT,80),(DST-PORT,443)))),DIRECT",
            "OR,((DOMAIN,a.test),(DOMAIN,b.test)),Pool",
            "NOT,((DOMAIN,ignore.test)),DIRECT",
            "DOMAIN-REGEX,^x{1,4}$,DIRECT",
            "SUB-RULE,(NETWORK,tcp),branch",
            "AND,((IP-CIDR,192.0.2.0/24,no-resolve),(NETWORK,tcp)),DIRECT",
            "MATCH,DIRECT",
            "MATCH,DIRECT",
        ]);
        assert_eq!(doc["sub-rules"]["branch"][0], "MATCH,DIRECT");
        assert_eq!(warnings.len(), 9);
        assert!(warnings[0].contains("rules[2]") && warnings[0].contains("pool") && warnings[0].contains("DIRECT"));
        assert!(warnings[8].contains("sub-rules[branch][0]"));
        assert!(fallback_missing_targets(&mut doc, &targets).is_empty());
    }

    #[test]
    fn fallback_preserves_builtins_and_leaves_unparseable_input_to_the_kernel() {
        for yaml in [
            "{}",
            "rules: []",
            "rules: [null, 1, '', 'MATCH', 'DOMAIN,a.test', 'AND,((NETWORK,tcp))', 'MATCH,']",
            "rules: ['MATCH,DIRECT','MATCH,REJECT','MATCH,REJECT-DROP','MATCH,COMPATIBLE','MATCH,GLOBAL','MATCH,PASS','MATCH,PASS-RULE']",
        ] {
            let original: Value = serde_yaml::from_str(yaml).unwrap();
            let targets = extract_valid_targets(&original, &[]);
            let mut doc = original.clone();
            assert!(fallback_missing_targets(&mut doc, &targets).is_empty());
            assert_eq!(doc, original);
        }
    }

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
    fn injects_prepended_rules_and_falls_back_to_direct_with_warning() {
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
        assert!(outcome.warnings[0].reason.contains("DIRECT"));
        assert_eq!(state.rules[1].policy, "DeletedGroup");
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
                "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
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

    const HIT_CONFIG: &str = "
proxies: [{ name: HK, type: ss }]
proxy-groups: [{ name: Proxy, type: select, proxies: [HK] }]
";

    /// Injects `rules` into a subscription with `subscription` rules, exactly as
    /// a launch does, and traces `hit` back.
    fn trace(rules: &[VisualRule], subscription: &[&str], extra: &str, hit: (&str, &str, &str)) -> Option<String> {
        let mut doc: Value = serde_yaml::from_str(&format!("{HIT_CONFIG}{extra}")).unwrap();
        doc["rules"] = subscription.iter().map(|line| Value::String(line.to_string())).collect();
        let state = VisualRulesState { next_id: 100, rules: rules.to_vec() };
        inject_visual_rules(&mut doc, &state, Some("p1"), &[]);
        let running = RunningRules {
            config: serde_yaml::to_string(&doc).unwrap(),
            rules: rules.to_vec(),
            profile_id: Some("p1".into()),
            ..Default::default()
        };
        trace_in(&running, hit)
    }

    fn trace_in(running: &RunningRules, (kind, payload, policy): (&str, &str, &str)) -> Option<String> {
        let hit = RuleHit { kind: kind.into(), payload: payload.into(), policy: policy.into() };
        custom_rule_for_hit(running, &hit, |_| Vec::new())
    }

    fn custom(id: &str, rule_type: VisualRuleType, value: &str, policy: &str) -> VisualRule {
        VisualRule { id: id.into(), ..rule(rule_type, value, policy, false, VisualRuleScope::Global) }
    }

    fn late(rule: VisualRule) -> VisualRule {
        VisualRule { position: VisualRulePosition::BeforeMatch, ..rule }
    }

    #[test]
    fn a_hit_is_traced_to_the_custom_rule_that_matches_first() {
        use VisualRuleType::*;
        let hit = ("DomainSuffix", "a.example", "Proxy");
        let front = [custom("vr1", DomainSuffix, "a.example", "Proxy")];
        let same = "DOMAIN-SUFFIX,a.example,Proxy";
        assert_eq!(trace(&front, &[same, "MATCH,DIRECT"], "", hit).as_deref(), Some("vr1"));

        // An equal subscription rule ahead of a late custom rule wins, whether
        // or not it names the same policy.
        let back = [late(front[0].clone())];
        assert_eq!(trace(&back, &["MATCH,DIRECT"], "", hit).as_deref(), Some("vr1"));
        assert_eq!(trace(&back, &[same, "MATCH,DIRECT"], "", hit), None);
        let other = "DOMAIN-SUFFIX,a.example,DIRECT";
        assert_eq!(trace(&back, &[other, "MATCH,DIRECT"], "", hit), None);
        assert_eq!(trace(&back, &[other, "MATCH,DIRECT"], "", ("DomainSuffix", "a.example", "DIRECT")), None);

        // A fallback hit is still attributed to the original custom rule.
        let missing = [custom("vr1", DomainSuffix, "a.example", "Gone")];
        assert_eq!(trace(&missing, &[same], "", hit), None);
        assert_eq!(trace(&missing, &[same], "", ("DomainSuffix", "a.example", "DIRECT")).as_deref(), Some("vr1"));
        let off = [VisualRule { enabled: false, ..front[0].clone() }];
        assert_eq!(trace(&off, &[same], "", hit), None);

        // The connection predates the rule or a change of its policy.
        assert_eq!(trace(&front, &[other], "", ("DomainSuffix", "a.example", "DIRECT")), None);

        // Profile rules run before global ones.
        let layered = [
            front[0].clone(),
            VisualRule { scope: VisualRuleScope::Profile { profile_id: "p1".into() }, ..custom("vr2", DomainSuffix, "a.example", "Proxy") },
        ];
        assert_eq!(trace(&layered, &[], "", hit).as_deref(), Some("vr2"));
    }

    #[test]
    fn hits_compare_values_the_way_kernels_report_them() {
        use VisualRuleType::*;
        for (rule, hit) in [
            (custom("vr1", IpCidr6, "2604:f20::/32", "Proxy"), ("IPCIDR", "2604:0F20::/32", "Proxy")),
            (custom("vr1", IpCidr, "10.0.0.0/8", "Proxy"), ("IPCIDR", "10.0.0.0/8", "Proxy")),
            (custom("vr1", SrcIpCidr, "10.0.0.0/8", "Proxy"), ("SrcIPCIDR", "10.0.0.0/8", "Proxy")),
            (custom("vr1", Geoip, "CN", "Proxy"), ("GeoIP", "cn", "Proxy")),
            (custom("vr1", Geosite, "geolocation-!cn", "Proxy"), ("GeoSite", "geolocation-!cn", "Proxy")),
            (custom("vr1", IpAsn, "13335", "Proxy"), ("IPASN", "13335", "Proxy")),
            (custom("vr1", ProcessName, "Chrome.exe", "Proxy"), ("ProcessName", "Chrome.exe", "Proxy")),
            (custom("vr1", DomainRegex, "^A.*$", "Proxy"), ("DomainRegex", "^A.*$", "")),
        ] {
            assert_eq!(trace(&[rule.clone()], &["MATCH,DIRECT"], "", hit).as_deref(), Some("vr1"), "{hit:?}");
        }
        // `src` turns an IP rule into a source rule, a different match.
        let source = [late(custom("vr1", SrcIpCidr, "10.0.0.0/8", "Proxy"))];
        assert_eq!(trace(&source, &["IP-CIDR,10.0.0.0/8,Proxy,src"], "", ("SrcIPCIDR", "10.0.0.0/8", "Proxy")), None);
        let regex = [custom("vr1", DomainRegex, "^A.*$", "Proxy")];
        assert_eq!(trace(&regex, &["DOMAIN-REGEX,^a.*$,Proxy"], "", ("DomainRegex", "^a.*$", "Proxy")), None);

        let long = format!("^{}$", "a".repeat(300));
        let cut: String = long.chars().take(200).collect();
        let rules = [custom("vr1", DomainRegex, &long, "Proxy")];
        assert_eq!(trace(&rules, &[], "", ("DomainRegex", &cut, "Proxy")), None, "cut-off value");

        let logic = "AND,((DOMAIN,a.example),(NETWORK,tcp)),Proxy";
        let rules = [custom("vr1", Domain, "a.example", "Proxy")];
        assert_eq!(trace(&rules, &[logic], "", ("AND", "((Domain,a.example) && (Network,tcp))", "Proxy")), None);
        assert_eq!(trace(&rules, &["MATCH,Proxy"], "", ("Match", "", "Proxy")), None);
    }

    #[test]
    fn no_resolve_differences_never_name_the_wrong_rule() {
        use VisualRuleType::*;
        let hit = ("IPCIDR", "10.0.0.0/8", "Proxy");
        let plain = custom("vr1", IpCidr, "10.0.0.0/8", "Proxy");
        let lazy = VisualRule { no_resolve: true, ..plain.clone() };
        // Without a resolved address `lazy` is passed over and the subscription wins.
        assert_eq!(trace(&[lazy.clone()], &["IP-CIDR,10.0.0.0/8,Proxy"], "", hit), None);
        assert_eq!(trace(&[lazy.clone()], &["IP-CIDR,10.0.0.0/8,Proxy,no-resolve"], "", hit).as_deref(), Some("vr1"));
        assert_eq!(trace(&[lazy.clone()], &["IP-CIDR,10.0.0.0/8,DIRECT"], "", hit).as_deref(), Some("vr1"));
        assert_eq!(trace(&[lazy.clone()], &["IP-CIDR,10.0.0.0/8,DIRECT"], "", ("IPCIDR", "10.0.0.0/8", "DIRECT")), None);
        assert_eq!(trace(&[plain.clone()], &["IP-CIDR,10.0.0.0/8,Proxy"], "", hit).as_deref(), Some("vr1"));
        // A passed-over subscription rule leaves the late custom rule as the match.
        let late_plain = [late(plain)];
        assert_eq!(trace(&late_plain, &["IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"], "", hit).as_deref(), Some("vr1"));
        assert_eq!(trace(&late_plain, &["IP-CIDR,10.0.0.0/8,Proxy,no-resolve"], "", hit), None);
    }

    #[test]
    fn generated_nested_and_disabled_rules_are_not_custom_rules() {
        use VisualRuleType::*;
        // A rule set's own rule is ahead of late custom rules, behind the rest.
        let hit = ("RuleSet", "ads", "Proxy");
        let set = custom("vr1", RuleSet, "ads", "Proxy");
        assert_eq!(trace(&[], &["RULE-SET,ads,Proxy"], "", hit), None);
        assert_eq!(trace(&[late(set.clone())], &["RULE-SET,ads,Proxy", "MATCH,DIRECT"], "", hit), None);
        assert_eq!(trace(&[set], &["RULE-SET,ads,Proxy"], "", hit).as_deref(), Some("vr1"));

        let hit = ("Domain", "a.example", "Proxy");
        let rules = [late(custom("vr1", Domain, "a.example", "Proxy"))];
        let nested = "sub-rules: { inner: ['DOMAIN,a.example,Proxy'] }\n";
        assert_eq!(trace(&rules, &["SUB-RULE,(NETWORK,tcp),inner", "MATCH,DIRECT"], nested, hit), None);
        let listener = format!("{nested}listeners: [{{ name: in, type: mixed, port: 1, rule: inner }}]\n");
        assert_eq!(trace(&rules, &["MATCH,DIRECT"], &listener, hit), None);
        assert_eq!(trace(&rules, &["MATCH,DIRECT"], nested, hit).as_deref(), Some("vr1"), "list never entered");

        // Temporarily disabling the custom rule leaves the equal subscription rule.
        let line = "DOMAIN,a.example,Proxy";
        let mut running = RunningRules {
            config: format!("{HIT_CONFIG}rules: ['{line}', '{line}', 'MATCH,DIRECT']"),
            rules: vec![custom("vr1", Domain, "a.example", "Proxy")],
            profile_id: Some("p1".into()),
            ..Default::default()
        };
        assert_eq!(trace_in(&running, hit).as_deref(), Some("vr1"));
        running.disabled = [diagnostics::rule_key("DOMAIN", "a.example", "Proxy", 0)].into();
        assert_eq!(trace_in(&running, hit), None);
        running.config = format!("{HIT_CONFIG}rules: ['{line}', 'MATCH,DIRECT']");
        running.filtered = true;
        assert_eq!(trace_in(&running, hit), None);
        running.disabled.clear();
        assert_eq!(trace_in(&running, hit).as_deref(), Some("vr1"));

        // Billow's per-app rules sit ahead of an equal custom rule.
        running.config = format!("{HIT_CONFIG}rules: ['{line}', '{line}']");
        let hit = RuleHit { kind: "Domain".into(), payload: "a.example".into(), policy: "Proxy".into() };
        assert_eq!(custom_rule_for_hit(&running, &hit, |_| vec![line.into()]), None);
    }
}
