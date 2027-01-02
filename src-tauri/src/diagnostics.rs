use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::io::{BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::nodes::ControllerEndpoint;

#[path = "geo_match.rs"]
pub mod geo_match;

pub const LOG_LIMIT: usize = 1000;
pub const MAX_ACTIVE_CONNECTIONS: usize = 10_000;
/// Connection rows keep this many characters of the matched rule's value.
pub(crate) const RULE_PAYLOAD_LIMIT: usize = 200;
const MAX_CONNECTIONS_BODY_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SmartDecisionView {
    pub reason: String,
    pub phase: String,
    pub group: String,
    pub member: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SmartEventView {
    pub group: String,
    pub member: String,
    pub reason: String,
    pub phase: String,
    pub time_ms: u64,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProcessLineageNodeView {
    pub pid: u32,
    #[serde(default)]
    pub creation_time: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppid: Option<u32>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redacted_cmdline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msix_package_family: Option<String>,
    #[serde(default)]
    pub tombstone: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct ConnectionView {
    pub host: String,
    pub outbound: String,
    pub id: String,
    pub network: String,
    pub conn_type: String,
    pub destination: String,
    pub source: String,
    pub process: String,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    #[serde(rename = "smartDecision", skip_serializing_if = "Option::is_none")]
    pub smart_decision: Option<SmartDecisionView>,
    #[serde(rename = "inboundName", skip_serializing_if = "Option::is_none")]
    pub inbound_name: Option<String>,
    #[serde(rename = "processPath", skip_serializing_if = "Option::is_none")]
    pub process_path: Option<String>,
    #[serde(rename = "processPid", skip_serializing_if = "Option::is_none")]
    pub process_pid: Option<u32>,
    #[serde(rename = "matchOrigin", skip_serializing_if = "Option::is_none")]
    pub match_origin: Option<String>,
    #[serde(rename = "appRuleId", skip_serializing_if = "Option::is_none")]
    pub app_rule_id: Option<String>,
    #[serde(rename = "splitLaneId", skip_serializing_if = "Option::is_none")]
    pub split_lane_id: Option<String>,
    #[serde(rename = "sessionId", skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lineage: Vec<ProcessLineageNodeView>,
    pub upload: u64,
    pub download: u64,
    pub start: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct LogView {
    pub level: String,
    pub message: String,
    pub time_ms: u64,
    /// Structured kernel hint (`port` / `tun`) so views never parse Chinese text (T8).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    /// Which listener failed for a port hint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint_kind: Option<String>,
}

/// Classify a raw kernel log line by its English markers, never its Chinese text.
pub fn log_hint(message: &str) -> (Option<String>, Option<String>) {
    let lower = message.to_lowercase();
    let in_use = lower.contains("only one usage of each socket address")
        || lower.contains("address already in use")
        || lower.contains("10048");
    if in_use {
        let kind = [
            ("Start Mixed", "mixed"),
            ("Start HTTP", "http"),
            ("Start SOCKS", "socks"),
            ("Start Redir", "redir"),
            ("Start TProxy", "tproxy"),
            ("RESTful API", "mixed"),
        ]
        .into_iter()
        .find(|(marker, _)| message.contains(marker))
        .map(|(_, kind)| kind.to_string());
        if kind.is_some() {
            return (Some("port".to_string()), kind);
        }
    }
    if message.contains("Start TUN") || lower.contains("configure tun") {
        return (Some("tun".to_string()), None);
    }
    (None, None)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct RuleView {
    pub kind: String,
    pub payload: String,
    pub proxy: String,
    /// `/rules` `extra.hitCount`; old kernels omit it.
    pub hit_count: Option<u64>,
    /// `/rules` `extra.lastHit`; old kernels omit it.
    pub last_hit: Option<String>,
}

/// One rule from the profile's full `rules:` list. The key is computed over the
/// full list, so it stays stable while disabled rules are filtered out of the
/// config actually sent to the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigRule {
    pub key: String,
    pub kind: String,
    pub payload: String,
    pub proxy: String,
}

/// A rule row for the UI. Kernel rows keep their hit data; rules the kernel
/// omits because they are disabled are added back with `disabled: true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct RuleRowView {
    pub kind: String,
    pub payload: String,
    pub proxy: String,
    pub hit_count: Option<u64>,
    pub last_hit: Option<String>,
    /// Toggle key; `None` for kernel-injected rules that are not in the config.
    pub key: Option<String>,
    pub disabled: bool,
}

/// Stable key for a runtime-disabled rule: type, payload, proxy and the occurrence
/// of that triple in the rule list. Kinds are normalized so `/rules` (`DomainSuffix`)
/// and config text (`DOMAIN-SUFFIX`) produce the same key.
pub fn normalize_rule_kind(kind: &str) -> String {
    kind.chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .map(|ch| ch.to_ascii_lowercase())
        .collect()
}

/// Config spelling of a rule type for messages; kernels report `DomainRegex`,
/// `SubRules`… Unknown types stay verbatim.
fn config_rule_kind(kind: &str) -> &str {
    const NAMES: &[&str] = &[
        "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "DOMAIN-REGEX",
        "GEOSITE", "GEOIP", "SRC-GEOIP", "IP-ASN", "SRC-IP-ASN", "IP-CIDR", "IP-CIDR6",
        "SRC-IP-CIDR", "IP-SUFFIX", "SRC-IP-SUFFIX", "SRC-PORT", "DST-PORT", "IN-PORT",
        "IN-TYPE", "IN-USER", "IN-NAME", "REMATCH-NAME", "PROCESS-NAME", "PROCESS-PATH",
        "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX", "PROCESS-NAME-WILDCARD",
        "PROCESS-PATH-WILDCARD", "UID", "NETWORK", "DSCP", "RULE-SET", "SUB-RULE", "AND", "OR",
        "NOT", "MATCH",
    ];
    match normalize_rule_kind(kind).as_str() {
        "subrules" => "SUB-RULE",
        "final" => "MATCH",
        normalized => NAMES
            .iter()
            .copied()
            .find(|name| normalize_rule_kind(name) == normalized)
            .unwrap_or(kind),
    }
}

pub fn rule_key(kind: &str, payload: &str, proxy: &str, occurrence: usize) -> String {
    format!(
        "{}|{}|{}|{}",
        normalize_rule_kind(kind),
        payload.trim(),
        proxy.trim(),
        occurrence
    )
}

fn rule_base(kind: &str, payload: &str, proxy: &str) -> String {
    format!(
        "{}|{}|{}",
        normalize_rule_kind(kind),
        payload.trim(),
        proxy.trim()
    )
}

/// Identity that pairs a config rule with the kernel's `/rules` row. Kernels
/// report `IP-CIDR6` as `IPCIDR` and `FINAL` as `Match`, lowercase GeoIP and
/// GeoSite codes, and print CIDRs in their own form. Those spellings must not
/// turn a rule from the config into an apparently kernel-injected one.
pub(crate) fn rule_match_base(kind: &str, payload: &str, proxy: &str) -> String {
    let kind = match normalize_rule_kind(kind).as_str() {
        "ipcidr6" => "ipcidr".to_string(),
        "srcipcidr6" => "srcipcidr".to_string(),
        "final" => "match".to_string(),
        other => other.to_string(),
    };
    let payload = payload.trim();
    let payload = match kind.as_str() {
        "ipcidr" | "srcipcidr" => canonical_cidr(payload).unwrap_or_else(|| payload.to_lowercase()),
        _ => payload.to_lowercase(),
    };
    format!("{kind}|{payload}|{}", proxy.trim())
}

/// `2604:0F20::1/32` and `2604:f20::/32` name the same network.
fn canonical_cidr(text: &str) -> Option<String> {
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix.parse::<u8>().ok()?)),
        None => (text, None),
    };
    match address.parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(ip) => {
            let prefix = prefix.unwrap_or(32);
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix.min(32))).unwrap_or(0);
            Some(format!("{}/{}", std::net::Ipv4Addr::from(u32::from(ip) & mask), prefix.min(32)))
        }
        std::net::IpAddr::V6(ip) => {
            let prefix = prefix.unwrap_or(128);
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix.min(128))).unwrap_or(0);
            Some(format!("{}/{}", std::net::Ipv6Addr::from(u128::from(ip) & mask), prefix.min(128)))
        }
    }
}

/// Keys for a `/rules` response, in the order the kernel reports them.
#[cfg_attr(not(test), allow(dead_code))]
pub fn rule_keys(rules: &[RuleView]) -> Vec<String> {
    let mut seen: HashMap<String, usize> = HashMap::new();
    rules
        .iter()
        .map(|rule| {
            let base = rule_base(&rule.kind, &rule.payload, &rule.proxy);
            let occurrence = seen.entry(base.clone()).or_insert(0);
            let key = format!("{base}|{occurrence}");
            *occurrence += 1;
            key
        })
        .collect()
}

/// Full config rule list with keys based on the original order, including
/// duplicates as separate occurrences.
pub fn config_rules(value: &serde_yaml::Value) -> Vec<ConfigRule> {
    let Some(sequence) = value
        .as_mapping()
        .and_then(|map| map.get(serde_yaml::Value::String("rules".to_string())))
        .and_then(serde_yaml::Value::as_sequence)
    else {
        return Vec::new();
    };
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut rules = Vec::new();
    for item in sequence {
        let Some(text) = item.as_str() else {
            continue;
        };
        let Some((kind, payload, proxy)) = config_rule_parts(text) else {
            continue;
        };
        let base = rule_base(&kind, &payload, &proxy);
        let occurrence = seen.entry(base.clone()).or_insert(0);
        let key = rule_key(&kind, &payload, &proxy, *occurrence);
        *occurrence += 1;
        rules.push(ConfigRule {
            key,
            kind,
            payload,
            proxy,
        });
    }
    rules
}

/// Builds UI rows from the full config list and the kernel's (possibly filtered)
/// rows. Index each kernel identity once, keeping occurrence order for duplicates.
/// This avoids rescanning and normalizing whole lists for every rule.
pub fn rule_rows(
    config: &[ConfigRule],
    kernel: &[RuleView],
    disabled: &BTreeSet<String>,
) -> Vec<RuleRowView> {
    let mut available: HashMap<String, VecDeque<usize>> = HashMap::new();
    for (kernel_index, row) in kernel.iter().enumerate() {
        available.entry(rule_match_base(&row.kind, &row.payload, &row.proxy))
            .or_default()
            .push_back(kernel_index);
    }
    let mut matched = vec![false; kernel.len()];
    let mut config_matches = vec![None; config.len()];
    // Prefer enabled duplicates; disabled occurrences only consume leftover rows
    // from a stale, unfiltered kernel response.
    for disabled_pass in [false, true] {
        for (config_index, rule) in config.iter().enumerate() {
            if disabled.contains(&rule.key) != disabled_pass {
                continue;
            }
            let base = rule_match_base(&rule.kind, &rule.payload, &rule.proxy);
            if let Some(kernel_index) = available.get_mut(&base).and_then(VecDeque::pop_front) {
                config_matches[config_index] = Some(kernel_index);
                matched[kernel_index] = true;
            }
        }
    }
    drop(available);
    let mut rows = Vec::with_capacity(config.len().max(kernel.len()));
    for (config_index, rule) in config.iter().enumerate() {
        let kernel_row = config_matches[config_index].map(|kernel_index| &kernel[kernel_index]);
        let disabled = disabled.contains(&rule.key);
        if kernel_row.is_none() && !disabled {
            // Keep the kernel's real rows; only add back rules it omitted because
            // they are disabled.
            continue;
        }
        let (kind, payload, proxy, hit_count, last_hit) = match kernel_row {
            Some(row) => (
                row.kind.clone(),
                row.payload.clone(),
                row.proxy.clone(),
                row.hit_count,
                row.last_hit.clone(),
            ),
            None => (
                rule.kind.clone(),
                rule.payload.clone(),
                rule.proxy.clone(),
                None,
                None,
            ),
        };
        rows.push(RuleRowView {
            kind,
            payload,
            proxy,
            hit_count,
            last_hit,
            key: Some(rule.key.clone()),
            disabled,
        });
    }
    for (kernel_index, row) in kernel.iter().enumerate() {
        if matched[kernel_index] {
            continue;
        }
        rows.push(RuleRowView {
            kind: row.kind.clone(),
            payload: row.payload.clone(),
            proxy: row.proxy.clone(),
            hit_count: row.hit_count,
            last_hit: row.last_hit.clone(),
            key: None,
            disabled: false,
        });
    }
    rows
}

/// Trailing rule modifiers parsed from config text (`no-resolve`, `src`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RuleModifiers {
    pub no_resolve: bool,
    pub src: bool,
}

/// Splits one config rule line into kind, payload, proxy and trailing modifiers.
/// `MATCH`/`FINAL` have no payload.
pub fn config_rule_parts_with_modifiers(
    text: &str,
) -> Option<(String, String, String, RuleModifiers)> {
    let segments: Vec<&str> = text.split(',').map(str::trim).collect();
    if segments.len() < 2 {
        return None;
    }
    let kind = segments[0].to_string();
    let mut end = segments.len();
    let mut modifiers = RuleModifiers::default();
    while end > 1 {
        match segments[end - 1].to_ascii_lowercase().as_str() {
            "no-resolve" => {
                modifiers.no_resolve = true;
                end -= 1;
            }
            "src" => {
                modifiers.src = true;
                end -= 1;
            }
            _ => break,
        }
    }
    if end < 2 {
        return None;
    }
    let proxy = segments[end - 1].to_string();
    let normalized = normalize_rule_kind(&kind);
    let payload = if normalized == "match" || normalized == "final" {
        String::new()
    } else {
        segments[1..end - 1].join(",")
    };
    Some((kind, payload, proxy, modifiers))
}

/// Splits one config rule line into kind, payload and proxy. Trailing modifiers
/// such as `no-resolve` are ignored, and `MATCH`/`FINAL` have no payload.
pub fn config_rule_parts(text: &str) -> Option<(String, String, String)> {
    config_rule_parts_with_modifiers(text).map(|(kind, payload, proxy, _)| (kind, payload, proxy))
}

/// Maps each config rule's stable `rule_key` to its trailing modifiers (`no-resolve`, `src`).
pub fn config_rule_modifiers(value: &serde_yaml::Value) -> HashMap<String, RuleModifiers> {
    let Some(sequence) = value
        .as_mapping()
        .and_then(|map| map.get(serde_yaml::Value::String("rules".to_string())))
        .and_then(serde_yaml::Value::as_sequence)
    else {
        return HashMap::new();
    };
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut result = HashMap::new();
    for item in sequence {
        let Some(text) = item.as_str() else {
            continue;
        };
        let Some((kind, payload, proxy, modifiers)) = config_rule_parts_with_modifiers(text) else {
            continue;
        };
        let base = rule_base(&kind, &payload, &proxy);
        let occurrence = seen.entry(base).or_insert(0);
        let key = rule_key(&kind, &payload, &proxy, *occurrence);
        *occurrence += 1;
        if modifiers.no_resolve || modifiers.src {
            result.insert(key, modifiers);
        }
    }
    result
}

/// Whether traffic can currently leave through a proxy group (R9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupUsage {
    Used,
    Unused,
    /// Not enough is known to tell; callers must stay silent.
    Unknown,
}

fn config_field<'a>(value: &'a serde_yaml::Value, key: &str) -> Option<&'a serde_yaml::Value> {
    value.as_mapping()?.get(serde_yaml::Value::String(key.to_string()))
}

fn config_text<'a>(value: &'a serde_yaml::Value, key: &str) -> Option<&'a str> {
    config_field(value, key)?.as_str().map(str::trim).filter(|text| !text.is_empty())
}

fn config_items<'a>(value: &'a serde_yaml::Value, key: &str) -> impl Iterator<Item = &'a serde_yaml::Value> {
    config_field(value, key).and_then(serde_yaml::Value::as_sequence).into_iter().flatten()
}

fn config_entries<'a>(value: &'a serde_yaml::Value, key: &str) -> impl Iterator<Item = (&'a str, &'a serde_yaml::Value)> {
    config_field(value, key)
        .and_then(serde_yaml::Value::as_mapping)
        .into_iter()
        .flatten()
        .filter_map(|(name, entry)| Some((name.as_str()?, entry)))
}

pub(crate) fn is_sub_rule_kind(kind: &str) -> bool {
    matches!(normalize_rule_kind(kind).as_str(), "subrule" | "subrules")
}

/// Sub-rule lists that listeners route through instead of the main `rules:`.
pub(crate) fn listener_sub_rules(config: &serde_yaml::Value) -> impl Iterator<Item = &str> {
    config_items(config, "listeners")
        .filter(|item| !config_text(item, "name").is_some_and(crate::nodes::is_probe_listener))
        // A listener with its own proxy never evaluates rules.
        .filter(|item| config_text(item, "proxy").is_none())
        .filter_map(|item| config_text(item, "rule"))
}

/// Proxies named after `#` in DNS servers, such as `https://1.1.1.1/dns-query#Proxy`.
fn dns_proxies(value: &serde_yaml::Value, out: &mut Vec<String>) {
    match value {
        serde_yaml::Value::String(server) => {
            let Some((_, options)) = server.split_once('#') else { return };
            for option in options.split('&').filter(|option| !option.is_empty() && !option.contains('=')) {
                out.push(option.to_string());
                if option.contains('%') {
                    let query = format!("name={}", option.replace('+', "%2B"));
                    out.extend(url::form_urlencoded::parse(query.as_bytes()).map(|(_, name)| name.into_owned()));
                }
            }
        }
        serde_yaml::Value::Sequence(items) => items.iter().for_each(|item| dns_proxies(item, out)),
        serde_yaml::Value::Mapping(map) => map.iter().for_each(|(_, item)| dns_proxies(item, out)),
        _ => {}
    }
}

/// Entry points into the proxy graph of a running config.
#[derive(Default)]
struct RouteRoots {
    /// Policies that carry traffic right now.
    traffic: Vec<String>,
    /// DNS and download proxies: they carry Billow's or the kernel's own
    /// requests, so neither "used" nor "unused" would be right.
    auxiliary: Vec<String>,
    /// Some rule could not be read.
    unclear: bool,
}

fn collect_rule_policies(
    config: &serde_yaml::Value,
    rules: &serde_yaml::Value,
    visited: &mut BTreeSet<String>,
    roots: &mut RouteRoots,
) {
    let Some(rules) = rules.as_sequence() else {
        roots.unclear |= !rules.is_null();
        return;
    };
    for rule in rules {
        match rule.as_str().and_then(config_rule_parts) {
            Some((kind, _, name)) if is_sub_rule_kind(&kind) => {
                collect_sub_rule_policies(config, &name, visited, roots);
            }
            Some((_, _, policy)) => roots.traffic.push(policy),
            None => roots.unclear = true,
        }
    }
}

fn collect_sub_rule_policies(
    config: &serde_yaml::Value,
    name: &str,
    visited: &mut BTreeSet<String>,
    roots: &mut RouteRoots,
) {
    if !visited.insert(name.to_string()) {
        return;
    }
    match config_field(config, "sub-rules").and_then(|lists| config_field(lists, name)) {
        Some(rules) => collect_rule_policies(config, rules, visited, roots),
        None => roots.unclear = true,
    }
}

fn route_roots(config: &serde_yaml::Value) -> RouteRoots {
    let mut roots = RouteRoots::default();
    let mut visited = BTreeSet::new();
    if let Some(rules) = config_field(config, "rules") {
        collect_rule_policies(config, rules, &mut visited, &mut roots);
    }
    for name in listener_sub_rules(config) {
        collect_sub_rule_policies(config, name, &mut visited, &mut roots);
    }
    for listener in config_items(config, "listeners") {
        // Billow's own probe listeners reach every group and prove nothing.
        if !config_text(listener, "name").is_some_and(crate::nodes::is_probe_listener) {
            roots.traffic.extend(config_text(listener, "proxy").map(str::to_string));
        }
    }
    for tunnel in config_items(config, "tunnels") {
        let proxy = match tunnel.as_str() {
            Some(spec) => spec.split(',').nth(3).map(str::trim).filter(|name| !name.is_empty()),
            None => config_text(tunnel, "proxy"),
        };
        roots.traffic.extend(proxy.map(str::to_string));
    }
    if let Some(dns) = config_field(config, "dns") {
        dns_proxies(dns, &mut roots.auxiliary);
    }
    for key in ["proxy-providers", "rule-providers"] {
        for (_, provider) in config_entries(config, key) {
            roots.auxiliary.extend(config_text(provider, "proxy").map(str::to_string));
        }
    }
    if let Some(ntp) = config_field(config, "ntp") {
        roots.auxiliary.extend(config_text(ntp, "dialer-proxy").map(str::to_string));
    }
    roots
}

/// Follows policies through groups and `dialer-proxy` hops.
struct RouteGraph<'a> {
    catalog: &'a crate::nodes::RuntimeCatalog,
    groups: HashMap<&'a str, &'a serde_yaml::Value>,
    dialers: HashMap<&'a str, &'a str>,
    provider_dialers: HashMap<&'a str, &'a str>,
}

impl<'a> RouteGraph<'a> {
    fn new(config: &'a serde_yaml::Value, catalog: &'a crate::nodes::RuntimeCatalog) -> Self {
        let named = |item: &'a serde_yaml::Value| Some((config_text(item, "name")?, item));
        Self {
            catalog,
            groups: config_items(config, "proxy-groups").filter_map(named).collect(),
            dialers: config_items(config, "proxies")
                .filter_map(named)
                .filter_map(|(name, proxy)| Some((name, config_text(proxy, "dialer-proxy")?)))
                .collect(),
            provider_dialers: config_entries(config, "proxy-providers")
                .filter_map(|(name, provider)| {
                    let dialer = config_field(provider, "override")
                        .and_then(|item| config_text(item, "dialer-proxy"))
                        .or_else(|| config_text(provider, "dialer-proxy"))?;
                    Some((name, dialer))
                })
                .collect(),
        }
    }

    fn is_group(&self, name: &str) -> bool {
        self.groups.contains_key(name) || self.catalog.members.contains_key(name)
    }

    /// Where traffic goes after `name`. `None` when a select group's current
    /// choice is not known.
    fn next(&self, name: &str) -> Option<Vec<&str>> {
        let runtime = self.catalog.proxy(name);
        if !self.is_group(name) {
            let provider = runtime.provider_name.and_then(|name| self.provider_dialers.get(name).copied());
            return Some(self.dialers.get(name).copied().or(runtime.dialer).or(provider).into_iter().collect());
        }
        let config = self.groups.get(name).copied();
        let kind = runtime.kind.or_else(|| config.and_then(|group| config_text(group, "type")));
        if kind.is_some_and(|kind| matches!(kind.to_ascii_lowercase().as_str(), "select" | "selector")) {
            return self.catalog.now.get(name).map(|now| vec![now.as_str()]);
        }
        // Automatic groups can move to any member on their own.
        Some(self.members(name))
    }

    fn members(&self, name: &str) -> Vec<&str> {
        match self.catalog.members.get(name) {
            Some(members) => members.iter().map(String::as_str).collect(),
            None => self
                .groups
                .get(name)
                .into_iter()
                .flat_map(|group| config_items(group, "proxies"))
                .filter_map(serde_yaml::Value::as_str)
                .collect(),
        }
    }

    /// Whether `group` is reachable from `roots`. With `assume` set, select
    /// groups with an unknown choice count as leading to every member.
    fn reaches(&self, roots: &[String], group: &str, assume: bool) -> bool {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut pending: Vec<&str> = roots.iter().map(String::as_str).collect();
        while let Some(name) = pending.pop() {
            if name == group {
                return true;
            }
            if !seen.insert(name) {
                continue;
            }
            match self.next(name) {
                Some(next) => pending.extend(next),
                None if assume => pending.extend(self.members(name)),
                None => {}
            }
        }
        false
    }
}

/// Decides whether switching `group` changes where current traffic leaves in
/// rule mode. `config` is the running config without disabled rules, `catalog`
/// the controller's live groups and selections.
pub fn group_usage(
    config: &serde_yaml::Value,
    catalog: &crate::nodes::RuntimeCatalog,
    group: &str,
) -> GroupUsage {
    let graph = RouteGraph::new(config, catalog);
    if catalog.members.is_empty() || !graph.is_group(group) {
        return GroupUsage::Unknown;
    }
    let roots = route_roots(config);
    if graph.reaches(&roots.traffic, group, false) {
        GroupUsage::Used
    } else if roots.unclear
        || graph.reaches(&roots.traffic, group, true)
        || graph.reaches(&roots.auxiliary, group, true)
    {
        GroupUsage::Unknown
    } else {
        GroupUsage::Unused
    }
}

/// Input for read-only rule match evaluation (`match_rule` IPC).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, Default)]
pub struct RuleMatchInput {
    pub target: String,
    #[serde(default)]
    pub dst_port: Option<u16>,
    #[serde(default)]
    pub process: Option<String>,
    #[serde(default)]
    pub src_ip: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub resolve_dns: bool,
}

/// Confirmed rule hit aligned with `RulesView` row indexing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleMatchHit {
    pub row_index: usize,
    pub rule_key: Option<String>,
    pub kind: String,
    pub payload: String,
    pub proxy: String,
    pub sub_rule: Option<String>,
}

/// A rule that would have matched but was skipped because it is temporarily disabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleMatchCandidate {
    pub row_index: usize,
    pub rule_key: Option<String>,
    pub kind: String,
    pub payload: String,
    pub proxy: String,
    pub sub_rule: Option<String>,
}

/// A rule ahead of `matched` that cannot be statically ruled out (zero false positives).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleMatchUncertain {
    pub row_index: usize,
    pub rule_key: Option<String>,
    pub kind: String,
    pub payload: String,
    pub proxy: String,
    pub reason: String,
    pub provider_name: Option<String>,
    pub needs_dns: bool,
}

/// Full result of read-only static rule match evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleMatchResult {
    pub normalized_host: Option<String>,
    pub normalized_ip: Option<String>,
    pub effective_port: Option<u16>,
    pub effective_process: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_src_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_network: Option<String>,
    pub matched: Option<RuleMatchHit>,
    pub skipped_disabled: Vec<RuleMatchCandidate>,
    pub preceding_uncertain: Vec<RuleMatchUncertain>,
    pub dns_used: bool,
    pub resolved_ips: Vec<String>,
    pub fake_ip_detected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedRuleTarget {
    pub host: Option<String>,
    pub ip: Option<std::net::IpAddr>,
    pub port: Option<u16>,
    pub process: Option<String>,
    pub src_ip: Option<std::net::IpAddr>,
    pub src_port: Option<u16>,
    pub network: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct DnsResolveOutcome {
    pub ips: Vec<IpAddr>,
    pub fake_ip_detected: bool,
    pub error: Option<String>,
}

#[derive(Debug, Default)]
struct DnsResolveCache {
    attempted: bool,
    outcome: DnsResolveOutcome,
}

pub(crate) enum DestIps {
    Ips(Vec<IpAddr>),
    SkipNoResolve,
    Uncertain { reason: String, needs_dns: bool },
}

pub(crate) struct RuleEvalContext<'a> {
    pub config: &'a serde_yaml::Value,
    pub provider_home: Option<&'a Path>,
    pub geo_dir: Option<&'a Path>,
    pub engine: crate::engine::Engine,
    pub geodata_mode: bool,
    pub dns_resolver: Option<&'a dyn Fn(&str) -> DnsResolveOutcome>,
    dns_cache: std::cell::RefCell<DnsResolveCache>,
}

impl<'a> RuleEvalContext<'a> {
    pub(crate) fn new(
        config: &'a serde_yaml::Value,
        provider_home: Option<&'a Path>,
        geo_dir: Option<&'a Path>,
        engine: crate::engine::Engine,
        dns_resolver: Option<&'a dyn Fn(&str) -> DnsResolveOutcome>,
    ) -> Self {
        let geodata_mode = config
            .as_mapping()
            .and_then(|m| m.get(serde_yaml::Value::String("geodata-mode".to_string())))
            .and_then(serde_yaml::Value::as_bool)
            .unwrap_or(false);
        Self {
            config,
            provider_home,
            geo_dir,
            engine,
            geodata_mode,
            dns_resolver,
            dns_cache: std::cell::RefCell::new(DnsResolveCache::default()),
        }
    }

    pub(crate) fn resolve_dest_ips(
        &self,
        target: &ParsedRuleTarget,
        no_resolve: bool,
        uncertain_reason: &str,
    ) -> DestIps {
        if let Some(ip) = target.ip {
            return DestIps::Ips(vec![ip]);
        }
        if no_resolve {
            return DestIps::SkipNoResolve;
        }
        let (Some(host), Some(resolver)) = (target.host.as_deref(), self.dns_resolver) else {
            return DestIps::Uncertain {
                reason: uncertain_reason.to_string(),
                needs_dns: true,
            };
        };
        let mut cache = self.dns_cache.borrow_mut();
        if !cache.attempted {
            cache.attempted = true;
            cache.outcome = resolver(host);
        }
        if !cache.outcome.ips.is_empty() {
            DestIps::Ips(cache.outcome.ips.clone())
        } else if cache.outcome.fake_ip_detected {
            DestIps::Uncertain {
                reason: "DNS 解析仅返回 FakeIP，已跳过 IP 判定以避免误命中".to_string(),
                needs_dns: false,
            }
        } else {
            let detail = cache
                .outcome
                .error
                .as_deref()
                .unwrap_or("DNS 未返回有效 IP 记录");
            DestIps::Uncertain {
                reason: format!("DNS 辅助解析未获得真实 IP（{detail}）"),
                needs_dns: false,
            }
        }
    }

    fn dns_summary(&self) -> (bool, Vec<String>, bool) {
        let cache = self.dns_cache.borrow();
        (
            cache.attempted,
            cache.outcome.ips.iter().map(ToString::to_string).collect(),
            cache.outcome.fake_ip_detected,
        )
    }
}

pub(crate) enum RuleEval {
    Matched(Option<String>),
    NotMatched,
    Uncertain {
        reason: String,
        provider_name: Option<String>,
        needs_dns: bool,
    },
}

fn parse_port_str(text: &str) -> Result<u16, String> {
    let port = text
        .trim()
        .parse::<u16>()
        .map_err(|_| "目标端口无效（应为 1-65535）".to_string())?;
    if port == 0 {
        return Err("目标端口无效（应为 1-65535）".to_string());
    }
    Ok(port)
}

fn validate_domain_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.is_empty() {
        return None;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .chars()
            .all(|ch| ch.is_alphanumeric() || ch == '-' || ch == '_')
        {
            return None;
        }
    }
    // Reject all-numeric TLDs / malformed IPv4 like `999.999.999.999` or `12345`.
    if labels.last().is_some_and(|tld| tld.chars().all(|ch| ch.is_ascii_digit())) {
        return None;
    }
    Some(lower)
}

pub(crate) fn parse_rule_target(input: &RuleMatchInput) -> Result<ParsedRuleTarget, String> {
    if input.dst_port == Some(0) {
        return Err("目标端口无效（应为 1-65535）".to_string());
    }
    let raw = input.target.trim();
    if raw.is_empty() {
        return Err("请输入要测试的域名或 IP".to_string());
    }
    if raw.chars().any(char::is_whitespace) {
        return Err("目标地址格式无效".to_string());
    }

    // Strip URL scheme (`https://...`), path/query/fragment, and optional `user@` prefix.
    let without_scheme = match raw.find("://") {
        Some(idx) => &raw[idx + 3..],
        None => raw,
    };
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    let authority = match authority.rsplit_once('@') {
        Some((_, host_port)) => host_port,
        None => authority,
    };
    if authority.is_empty() {
        return Err("目标地址格式无效".to_string());
    }

    let mut extracted_port: Option<u16> = None;
    let mut host: Option<String> = None;
    let mut ip: Option<std::net::IpAddr> = None;

    if let Some(rest) = authority.strip_prefix('[') {
        let Some((ip_part, after)) = rest.split_once(']') else {
            return Err("目标地址格式无效".to_string());
        };
        let v6 = ip_part
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| "目标地址格式无效".to_string())?;
        if let Some(port_str) = after.strip_prefix(':') {
            extracted_port = Some(parse_port_str(port_str)?);
        } else if !after.is_empty() {
            return Err("目标地址格式无效".to_string());
        }
        ip = Some(std::net::IpAddr::V6(v6));
    } else if let Ok(parsed_ip) = authority.parse::<std::net::IpAddr>() {
        ip = Some(parsed_ip);
    } else {
        let colon_count = authority.bytes().filter(|&b| b == b':').count();
        if colon_count > 1 {
            return Err("目标地址格式无效".to_string());
        }
        let host_part = if let Some((h, p)) = authority.split_once(':') {
            extracted_port = Some(parse_port_str(p)?);
            h
        } else {
            authority
        };
        if let Ok(v4) = host_part.parse::<std::net::Ipv4Addr>() {
            ip = Some(std::net::IpAddr::V4(v4));
        } else if let Some(domain) = validate_domain_name(host_part) {
            host = Some(domain);
        } else {
            return Err("目标地址格式无效".to_string());
        }
    }

    let port = input.dst_port.or(extracted_port);
    let process = input
        .process
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);

    let (src_ip, src_port) = parse_optional_src_endpoint(input.src_ip.as_deref())?;
    let network = parse_optional_network(input.network.as_deref())?;

    Ok(ParsedRuleTarget {
        host,
        ip,
        port,
        process,
        src_ip,
        src_port,
        network,
    })
}

fn parse_optional_src_endpoint(
    raw: Option<&str>,
) -> Result<(Option<IpAddr>, Option<u16>), String> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((None, None));
    };
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ip_part, after)) = rest.split_once(']') else {
            return Err("来源 IP 格式无效".to_string());
        };
        let v6 = ip_part
            .parse::<Ipv6Addr>()
            .map_err(|_| "来源 IP 格式无效".to_string())?;
        let port = if let Some(p) = after.strip_prefix(':') {
            Some(parse_port_str(p).map_err(|_| "来源端口无效（应为 1-65535）".to_string())?)
        } else if after.is_empty() {
            None
        } else {
            return Err("来源 IP 格式无效".to_string());
        };
        return Ok((Some(IpAddr::V6(v6)), port));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok((Some(ip), None));
    }
    if let Some((h, p)) = trimmed.split_once(':') {
        let v4 = h
            .parse::<Ipv4Addr>()
            .map_err(|_| "来源 IP 格式无效".to_string())?;
        let port = parse_port_str(p).map_err(|_| "来源端口无效（应为 1-65535）".to_string())?;
        return Ok((Some(IpAddr::V4(v4)), Some(port)));
    }
    Err("来源 IP 格式无效".to_string())
}

fn parse_optional_network(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match trimmed.to_ascii_lowercase().as_str() {
        "tcp" => Ok(Some("tcp".to_string())),
        "udp" => Ok(Some("udp".to_string())),
        _ => Err("网络协议无效（应为 tcp 或 udp）".to_string()),
    }
}

/// Matches a lowercased host against a Mihomo domain pattern (`+.foo`, `.foo`, `*.foo`,
/// `foo.*.bar`, `foo.+.bar`, or exact `foo.com`).
pub(crate) fn match_domain_pattern(host: &str, pattern: &str) -> bool {
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if pat.is_empty() || host.is_empty() {
        return false;
    }
    if let Some(suffix) = pat.strip_prefix("+.") {
        if suffix.is_empty() {
            return false;
        }
        return host == suffix
            || (host.len() > suffix.len()
                && host.ends_with(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.');
    }
    if pat.starts_with('.') {
        return host.len() > pat.len() && host.ends_with(&pat);
    }
    if !pat.contains(['*', '+', '?']) {
        return host == pat;
    }
    let p = pat.as_bytes();
    let s = host.as_bytes();
    let mut prev = vec![false; s.len() + 1];
    let mut curr = vec![false; s.len() + 1];
    prev[0] = true;
    for &pc in p {
        curr.fill(false);
        match pc {
            b'*' => {
                curr[0] = prev[0];
                for j in 1..=s.len() {
                    curr[j] = prev[j] || (s[j - 1] != b'.' && curr[j - 1]);
                }
            }
            b'+' => {
                curr[0] = prev[0];
                for j in 1..=s.len() {
                    curr[j] = prev[j] || curr[j - 1];
                }
            }
            b'?' => {
                for j in 1..=s.len() {
                    curr[j] = s[j - 1] != b'.' && prev[j - 1];
                }
            }
            lit => {
                for j in 1..=s.len() {
                    curr[j] = s[j - 1] == lit && prev[j - 1];
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[s.len()]
}

pub(crate) fn ip_in_cidr(ip: std::net::IpAddr, cidr: &str) -> bool {
    let cidr = cidr.trim();
    if cidr.is_empty() {
        return false;
    }
    let (addr_str, prefix_opt) = match cidr.split_once('/') {
        Some((a, p)) => (a.trim(), Some(p.trim())),
        None => (cidr, None),
    };
    let Ok(net) = addr_str.parse::<std::net::IpAddr>() else {
        return false;
    };
    match (ip, net) {
        (std::net::IpAddr::V4(ip4), std::net::IpAddr::V4(net4)) => {
            let prefix = match prefix_opt {
                Some(p) => match p.parse::<u32>() {
                    Ok(v) if v <= 32 => v,
                    _ => return false,
                },
                None => 32,
            };
            let mask = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix) };
            (u32::from(ip4) & mask) == (u32::from(net4) & mask)
        }
        (std::net::IpAddr::V6(ip6), std::net::IpAddr::V6(net6)) => {
            let prefix = match prefix_opt {
                Some(p) => match p.parse::<u32>() {
                    Ok(v) if v <= 128 => v,
                    _ => return false,
                },
                None => 128,
            };
            let mask = if prefix == 0 { 0u128 } else { !0u128 << (128 - prefix) };
            (u128::from(ip6) & mask) == (u128::from(net6) & mask)
        }
        _ => false,
    }
}

pub(crate) fn match_port_expr(port: u16, expr: &str) -> bool {
    for part in expr.split(['/', ',']) {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        if let Some((start, end)) = token.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (start.trim().parse::<u16>(), end.trim().parse::<u16>()) {
                if lo <= hi && (lo..=hi).contains(&port) {
                    return true;
                }
            }
        } else if let Ok(single) = token.parse::<u16>() {
            if single == port {
                return true;
            }
        }
    }
    false
}

/// Parses one classical rule-provider line (which omits the proxy column),
/// inheriting outer `RULE-SET` modifiers (`no-resolve`, `src`).
pub(crate) fn parse_classical_sub_rule(
    line: &str,
    outer_modifiers: RuleModifiers,
) -> Option<(String, String, RuleModifiers)> {
    let segments: Vec<&str> = line.split(',').map(str::trim).collect();
    if segments.is_empty() || segments[0].is_empty() {
        return None;
    }
    let kind = segments[0].to_string();
    let normalized = normalize_rule_kind(&kind);
    if normalized == "match" || normalized == "final" {
        return Some((kind, String::new(), outer_modifiers));
    }
    let mut end = segments.len();
    let mut modifiers = outer_modifiers;
    while end > 1 {
        match segments[end - 1].to_ascii_lowercase().as_str() {
            "no-resolve" => {
                modifiers.no_resolve = true;
                end -= 1;
            }
            "src" => {
                modifiers.src = true;
                end -= 1;
            }
            _ => break,
        }
    }
    if end < 2 {
        return None;
    }
    let payload = segments[1..end].join(",");
    Some((kind, payload, modifiers))
}

pub(crate) fn ip_matches_suffix(ip: IpAddr, suffix: &str) -> bool {
    let suffix = suffix.trim();
    if suffix.is_empty() {
        return false;
    }
    let (addr_str, prefix_opt) = match suffix.split_once('/') {
        Some((a, p)) => (a.trim(), Some(p.trim())),
        None => (suffix, None),
    };
    let Ok(net) = addr_str.parse::<IpAddr>() else {
        return false;
    };
    match (ip, net) {
        (IpAddr::V4(ip4), IpAddr::V4(net4)) => {
            let bits = match prefix_opt {
                Some(p) => match p.parse::<u32>() {
                    Ok(v) if v <= 32 => v,
                    _ => return false,
                },
                None => 32,
            };
            let mask = if bits == 0 {
                0u32
            } else if bits == 32 {
                u32::MAX
            } else {
                (1u32 << bits) - 1
            };
            (u32::from(ip4) & mask) == (u32::from(net4) & mask)
        }
        (IpAddr::V6(ip6), IpAddr::V6(net6)) => {
            let bits = match prefix_opt {
                Some(p) => match p.parse::<u32>() {
                    Ok(v) if v <= 128 => v,
                    _ => return false,
                },
                None => 128,
            };
            let mask = if bits == 0 {
                0u128
            } else if bits == 128 {
                u128::MAX
            } else {
                (1u128 << bits) - 1
            };
            (u128::from(ip6) & mask) == (u128::from(net6) & mask)
        }
        _ => false,
    }
}

fn process_basename(value: &str) -> &str {
    value.rsplit(['/', '\\']).next().unwrap_or(value)
}

/// Splits a logical rule payload `((R1),(R2),...)` into inner operand strings
/// without their enclosing parentheses.
fn parse_logic_operands(payload: &str) -> Result<Vec<&str>, String> {
    let trimmed = payload.trim();
    let inner = trimmed
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or_else(|| "逻辑规则缺少外层括号".to_string())?
        .trim();
    if inner.is_empty() {
        return Err("逻辑规则操作数为空".to_string());
    }
    let bytes = inner.as_bytes();
    let mut operands = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] != b'(' {
            return Err("逻辑规则子项缺少括号".to_string());
        }
        let start = i + 1;
        let mut depth = 0usize;
        let mut end = None;
        while i < bytes.len() {
            match bytes[i] {
                b'(' => depth += 1,
                b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        end = Some(i);
                        i += 1;
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        let Some(close) = end else {
            return Err("逻辑规则括号未闭合".to_string());
        };
        let item = inner[start..close].trim();
        if item.is_empty() {
            return Err("逻辑规则包含空子项".to_string());
        }
        operands.push(item);
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() {
            if bytes[i] == b',' {
                i += 1;
            } else {
                return Err("逻辑规则子项之间缺少逗号".to_string());
            }
        }
    }
    if operands.is_empty() {
        return Err("逻辑规则操作数为空".to_string());
    }
    Ok(operands)
}

fn eval_single_rule_expr(
    expr: &str,
    outer_modifiers: RuleModifiers,
    target: &ParsedRuleTarget,
    ctx: Option<&RuleEvalContext<'_>>,
    depth: usize,
) -> RuleEval {
    let trimmed = expr.trim();
    let Some((kind, payload, mods)) = parse_classical_sub_rule(trimmed, outer_modifiers) else {
        return RuleEval::Uncertain {
            reason: format!("无法解析子规则：{trimmed}"),
            provider_name: None,
            needs_dns: false,
        };
    };
    if normalize_rule_kind(&kind) == "ruleset" {
        if let Some(ctx) = ctx {
            return match crate::resources::match_rule_provider_in_config_with_ctx(
                ctx.config,
                &payload,
                ctx.provider_home,
                target,
                mods,
                ctx.engine,
                Some(ctx),
            ) {
                crate::resources::RuleProviderMatch::Matched(sub) => RuleEval::Matched(Some(sub)),
                crate::resources::RuleProviderMatch::NotMatched => RuleEval::NotMatched,
                crate::resources::RuleProviderMatch::Uncertain { reason, needs_dns } => {
                    RuleEval::Uncertain {
                        reason,
                        provider_name: Some(payload),
                        needs_dns,
                    }
                }
            };
        }
        return RuleEval::Uncertain {
            reason: format!("RULE-SET,{payload} 缺少配置上下文"),
            provider_name: Some(payload),
            needs_dns: false,
        };
    }
    evaluate_explicit_rule_with_ctx(&kind, &payload, mods, target, ctx, depth)
}

fn eval_geo_ips(
    ips: &[IpAddr],
    eval_one: impl Fn(IpAddr) -> geo_match::GeoLookup,
) -> RuleEval {
    let mut first_unavailable: Option<String> = None;
    for &ip in ips {
        match eval_one(ip) {
            geo_match::GeoLookup::Matched(true) => return RuleEval::Matched(None),
            geo_match::GeoLookup::Matched(false) => {}
            geo_match::GeoLookup::Unavailable(reason) => {
                if first_unavailable.is_none() {
                    first_unavailable = Some(reason);
                }
            }
        }
    }
    if let Some(reason) = first_unavailable {
        RuleEval::Uncertain {
            reason,
            provider_name: None,
            needs_dns: false,
        }
    } else {
        RuleEval::NotMatched
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn evaluate_explicit_rule(
    kind: &str,
    payload: &str,
    modifiers: RuleModifiers,
    target: &ParsedRuleTarget,
) -> RuleEval {
    evaluate_explicit_rule_with_ctx(kind, payload, modifiers, target, None, 0)
}

pub(crate) fn evaluate_explicit_rule_with_ctx(
    kind: &str,
    payload: &str,
    modifiers: RuleModifiers,
    target: &ParsedRuleTarget,
    ctx: Option<&RuleEvalContext<'_>>,
    depth: usize,
) -> RuleEval {
    const MAX_LOGIC_DEPTH: usize = 16;
    if depth > MAX_LOGIC_DEPTH {
        return RuleEval::Uncertain {
            reason: "复合规则嵌套层数过深".to_string(),
            provider_name: None,
            needs_dns: false,
        };
    }

    let normalized = normalize_rule_kind(kind);
    let trimmed = payload.trim();

    if normalized == "match" || normalized == "final" {
        return RuleEval::Matched(None);
    }

    let resolve_ips = |uncertain_reason: &str| -> DestIps {
        if let Some(ctx) = ctx {
            ctx.resolve_dest_ips(target, modifiers.no_resolve, uncertain_reason)
        } else if let Some(ip) = target.ip {
            DestIps::Ips(vec![ip])
        } else if modifiers.no_resolve {
            DestIps::SkipNoResolve
        } else {
            DestIps::Uncertain {
                reason: uncertain_reason.to_string(),
                needs_dns: true,
            }
        }
    };

    match normalized.as_str() {
        "domain" => {
            let Some(host) = target.host.as_deref() else {
                return RuleEval::NotMatched;
            };
            let pat = trimmed.trim_end_matches('.').to_ascii_lowercase();
            if !pat.is_empty() && host == pat {
                RuleEval::Matched(None)
            } else {
                RuleEval::NotMatched
            }
        }
        "domainsuffix" => {
            let Some(host) = target.host.as_deref() else {
                return RuleEval::NotMatched;
            };
            let pat = trimmed
                .trim_start_matches("+.")
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if !pat.is_empty()
                && (host == pat
                    || (host.len() > pat.len()
                        && host.ends_with(&pat)
                        && host.as_bytes()[host.len() - pat.len() - 1] == b'.'))
            {
                RuleEval::Matched(None)
            } else {
                RuleEval::NotMatched
            }
        }
        "domainkeyword" => {
            let Some(host) = target.host.as_deref() else {
                return RuleEval::NotMatched;
            };
            let pat = trimmed.to_ascii_lowercase();
            if !pat.is_empty() && host.contains(&pat) {
                RuleEval::Matched(None)
            } else {
                RuleEval::NotMatched
            }
        }
        "domainwildcard" => {
            let Some(host) = target.host.as_deref() else {
                return RuleEval::NotMatched;
            };
            if match_domain_pattern(host, trimmed) {
                RuleEval::Matched(None)
            } else {
                RuleEval::NotMatched
            }
        }
        "domainregex" => {
            let Some(host) = target.host.as_deref() else {
                return RuleEval::NotMatched;
            };
            match regex::Regex::new(trimmed) {
                Ok(re) => {
                    if re.is_match(host) {
                        RuleEval::Matched(None)
                    } else {
                        RuleEval::NotMatched
                    }
                }
                Err(_) => RuleEval::Uncertain {
                    reason: format!("正则表达式无效（{},{trimmed}）", config_rule_kind(kind)),
                    provider_name: None,
                    needs_dns: false,
                },
            }
        }
        "srcipcidr" | "srcipcidr6" => match target.src_ip {
            Some(ip) => {
                if ip_in_cidr(ip, trimmed) {
                    RuleEval::Matched(None)
                } else {
                    RuleEval::NotMatched
                }
            }
            None => RuleEval::Uncertain {
                reason: format!("未提供来源 IP，无法判定 {} 规则", config_rule_kind(kind)),
                provider_name: None,
                needs_dns: false,
            },
        },
        "srcipsuffix" => match target.src_ip {
            Some(ip) => {
                if ip_matches_suffix(ip, trimmed) {
                    RuleEval::Matched(None)
                } else {
                    RuleEval::NotMatched
                }
            }
            None => RuleEval::Uncertain {
                reason: format!("未提供来源 IP，无法判定 {} 规则", config_rule_kind(kind)),
                provider_name: None,
                needs_dns: false,
            },
        },
        "srcgeoip" => match target.src_ip {
            Some(ip) => {
                let geo_dir = ctx.and_then(|c| c.geo_dir);
                let prefer_dat = ctx.is_some_and(|c| c.geodata_mode);
                eval_geo_ips(&[ip], |addr| {
                    geo_match::match_geoip(geo_dir, addr, trimmed, prefer_dat)
                })
            }
            None => RuleEval::Uncertain {
                reason: format!("未提供来源 IP，无法判定 {} 规则", config_rule_kind(kind)),
                provider_name: None,
                needs_dns: false,
            },
        },
        "srcipasn" => match target.src_ip {
            Some(ip) => {
                let geo_dir = ctx.and_then(|c| c.geo_dir);
                eval_geo_ips(&[ip], |addr| geo_match::match_ip_asn(geo_dir, addr, trimmed))
            }
            None => RuleEval::Uncertain {
                reason: format!("未提供来源 IP，无法判定 {} 规则", config_rule_kind(kind)),
                provider_name: None,
                needs_dns: false,
            },
        },
        "srcport" => match target.src_port {
            Some(port) => {
                if match_port_expr(port, trimmed) {
                    RuleEval::Matched(None)
                } else {
                    RuleEval::NotMatched
                }
            }
            None => RuleEval::Uncertain {
                reason: "未提供来源端口，无法判定 SRC-PORT 规则".to_string(),
                provider_name: None,
                needs_dns: false,
            },
        },
        "ipcidr" | "ipcidr6" => {
            if modifiers.src {
                return match target.src_ip {
                    Some(ip) => {
                        if ip_in_cidr(ip, trimmed) {
                            RuleEval::Matched(None)
                        } else {
                            RuleEval::NotMatched
                        }
                    }
                    None => RuleEval::Uncertain {
                        reason: "源地址 IP 规则需提供来源 IP 才能判断".to_string(),
                        provider_name: None,
                        needs_dns: false,
                    },
                };
            }
            match resolve_ips("IP 规则未设置 no-resolve，域名需先解析 DNS 才能判定") {
                DestIps::Ips(ips) => {
                    if ips.iter().any(|&ip| ip_in_cidr(ip, trimmed)) {
                        RuleEval::Matched(None)
                    } else {
                        RuleEval::NotMatched
                    }
                }
                DestIps::SkipNoResolve => RuleEval::NotMatched,
                DestIps::Uncertain { reason, needs_dns } => RuleEval::Uncertain {
                    reason,
                    provider_name: None,
                    needs_dns,
                },
            }
        }
        "ipsuffix" => {
            if modifiers.src {
                return match target.src_ip {
                    Some(ip) => {
                        if ip_matches_suffix(ip, trimmed) {
                            RuleEval::Matched(None)
                        } else {
                            RuleEval::NotMatched
                        }
                    }
                    None => RuleEval::Uncertain {
                        reason: "源地址 IP-SUFFIX 规则需提供来源 IP 才能判断".to_string(),
                        provider_name: None,
                        needs_dns: false,
                    },
                };
            }
            match resolve_ips("IP-SUFFIX 规则未设置 no-resolve，域名需先解析 DNS 才能判定") {
                DestIps::Ips(ips) => {
                    if ips.iter().any(|&ip| ip_matches_suffix(ip, trimmed)) {
                        RuleEval::Matched(None)
                    } else {
                        RuleEval::NotMatched
                    }
                }
                DestIps::SkipNoResolve => RuleEval::NotMatched,
                DestIps::Uncertain { reason, needs_dns } => RuleEval::Uncertain {
                    reason,
                    provider_name: None,
                    needs_dns,
                },
            }
        }
        "dstport" => match target.port {
            Some(port) => {
                if match_port_expr(port, trimmed) {
                    RuleEval::Matched(None)
                } else {
                    RuleEval::NotMatched
                }
            }
            None => RuleEval::Uncertain {
                reason: "未提供目标端口，无法排除前置端口规则".to_string(),
                provider_name: None,
                needs_dns: false,
            },
        },
        "network" => match target.network.as_deref() {
            Some(net) => {
                if net.eq_ignore_ascii_case(trimmed) {
                    RuleEval::Matched(None)
                } else {
                    RuleEval::NotMatched
                }
            }
            None => RuleEval::Uncertain {
                reason: "未提供网络协议（TCP/UDP），无法判定 NETWORK 规则".to_string(),
                provider_name: None,
                needs_dns: false,
            },
        },
        "processname" => match target.process.as_deref() {
            Some(proc_val) => {
                let base = process_basename(proc_val);
                if base.eq_ignore_ascii_case(trimmed) || proc_val.eq_ignore_ascii_case(trimmed) {
                    RuleEval::Matched(None)
                } else {
                    RuleEval::NotMatched
                }
            }
            None => RuleEval::Uncertain {
                reason: "未提供进程信息，无法排除前置进程规则".to_string(),
                provider_name: None,
                needs_dns: false,
            },
        },
        "processpath" => match target.process.as_deref() {
            Some(proc_val) => {
                let norm_input = proc_val.replace('\\', "/");
                let norm_rule = trimmed.replace('\\', "/");
                if norm_input.eq_ignore_ascii_case(&norm_rule) {
                    RuleEval::Matched(None)
                } else if !norm_input.contains('/')
                    && process_basename(&norm_rule).eq_ignore_ascii_case(&norm_input)
                {
                    RuleEval::Uncertain {
                        reason: "仅提供了进程名，无法完全验证进程路径规则".to_string(),
                        provider_name: None,
                        needs_dns: false,
                    }
                } else {
                    RuleEval::NotMatched
                }
            }
            None => RuleEval::Uncertain {
                reason: "未提供进程信息，无法排除前置进程规则".to_string(),
                provider_name: None,
                needs_dns: false,
            },
        },
        "processnameregex" => match target.process.as_deref() {
            Some(proc_val) => match regex::Regex::new(trimmed) {
                Ok(re) => {
                    let base = process_basename(proc_val);
                    if re.is_match(base) || re.is_match(proc_val) {
                        RuleEval::Matched(None)
                    } else {
                        RuleEval::NotMatched
                    }
                }
                Err(_) => RuleEval::Uncertain {
                    reason: format!("正则表达式无效（{},{trimmed}）", config_rule_kind(kind)),
                    provider_name: None,
                    needs_dns: false,
                },
            },
            None => RuleEval::Uncertain {
                reason: "未提供进程信息，无法排除前置进程规则".to_string(),
                provider_name: None,
                needs_dns: false,
            },
        },
        "processpathregex" => match target.process.as_deref() {
            Some(proc_val) => match regex::Regex::new(trimmed) {
                Ok(re) => {
                    let norm_input = proc_val.replace('\\', "/");
                    if re.is_match(proc_val) || re.is_match(&norm_input) {
                        RuleEval::Matched(None)
                    } else if !norm_input.contains('/') {
                        RuleEval::Uncertain {
                            reason: "仅提供了进程名，无法完全验证进程路径正则规则".to_string(),
                            provider_name: None,
                            needs_dns: false,
                        }
                    } else {
                        RuleEval::NotMatched
                    }
                }
                Err(_) => RuleEval::Uncertain {
                    reason: format!("正则表达式无效（{},{trimmed}）", config_rule_kind(kind)),
                    provider_name: None,
                    needs_dns: false,
                },
            },
            None => RuleEval::Uncertain {
                reason: "未提供进程信息，无法排除前置进程规则".to_string(),
                provider_name: None,
                needs_dns: false,
            },
        },
        "geosite" => {
            let Some(host) = target.host.as_deref() else {
                return RuleEval::NotMatched;
            };
            let geo_dir = ctx.and_then(|c| c.geo_dir);
            match geo_match::match_geosite(geo_dir, host, trimmed) {
                geo_match::GeoLookup::Matched(true) => RuleEval::Matched(None),
                geo_match::GeoLookup::Matched(false) => RuleEval::NotMatched,
                geo_match::GeoLookup::Unavailable(reason) => RuleEval::Uncertain {
                    reason,
                    provider_name: None,
                    needs_dns: false,
                },
            }
        }
        "geoip" => {
            let geo_dir = ctx.and_then(|c| c.geo_dir);
            let prefer_dat = ctx.is_some_and(|c| c.geodata_mode);
            if modifiers.src {
                return match target.src_ip {
                    Some(ip) => eval_geo_ips(&[ip], |addr| {
                        geo_match::match_geoip(geo_dir, addr, trimmed, prefer_dat)
                    }),
                    None => RuleEval::Uncertain {
                        reason: "源地址 GEOIP 规则需提供来源 IP 才能判断".to_string(),
                        provider_name: None,
                        needs_dns: false,
                    },
                };
            }
            let uncertain_msg = format!(
                "GEOIP,{trimmed} 未设置 no-resolve，域名需先解析 DNS 并查询 GeoIP 数据库"
            );
            match resolve_ips(&uncertain_msg) {
                DestIps::Ips(ips) => eval_geo_ips(&ips, |addr| {
                    geo_match::match_geoip(geo_dir, addr, trimmed, prefer_dat)
                }),
                DestIps::SkipNoResolve => RuleEval::NotMatched,
                DestIps::Uncertain { reason, needs_dns } => RuleEval::Uncertain {
                    reason,
                    provider_name: None,
                    needs_dns,
                },
            }
        }
        "ipasn" => {
            let geo_dir = ctx.and_then(|c| c.geo_dir);
            if modifiers.src {
                return match target.src_ip {
                    Some(ip) => eval_geo_ips(&[ip], |addr| {
                        geo_match::match_ip_asn(geo_dir, addr, trimmed)
                    }),
                    None => RuleEval::Uncertain {
                        reason: "源地址 IP-ASN 规则需提供来源 IP 才能判断".to_string(),
                        provider_name: None,
                        needs_dns: false,
                    },
                };
            }
            let uncertain_msg = format!(
                "IP-ASN,{trimmed} 未设置 no-resolve，域名需先解析 DNS 并查询 ASN 数据库"
            );
            match resolve_ips(&uncertain_msg) {
                DestIps::Ips(ips) => {
                    eval_geo_ips(&ips, |addr| geo_match::match_ip_asn(geo_dir, addr, trimmed))
                }
                DestIps::SkipNoResolve => RuleEval::NotMatched,
                DestIps::Uncertain { reason, needs_dns } => RuleEval::Uncertain {
                    reason,
                    provider_name: None,
                    needs_dns,
                },
            }
        }
        "and" => match parse_logic_operands(trimmed) {
            Ok(operands) => {
                let mut first_uncertain: Option<(String, Option<String>, bool)> = None;
                for op in operands {
                    match eval_single_rule_expr(op, modifiers, target, ctx, depth + 1) {
                        RuleEval::NotMatched => return RuleEval::NotMatched,
                        RuleEval::Matched(_) => {}
                        RuleEval::Uncertain {
                            reason,
                            provider_name,
                            needs_dns,
                        } => {
                            if first_uncertain.is_none() {
                                first_uncertain = Some((reason, provider_name, needs_dns));
                            }
                        }
                    }
                }
                match first_uncertain {
                    Some((reason, provider_name, needs_dns)) => RuleEval::Uncertain {
                        reason,
                        provider_name,
                        needs_dns,
                    },
                    None => RuleEval::Matched(None),
                }
            }
            Err(reason) => RuleEval::Uncertain {
                reason,
                provider_name: None,
                needs_dns: false,
            },
        },
        "or" => match parse_logic_operands(trimmed) {
            Ok(operands) => {
                let mut first_uncertain: Option<(String, Option<String>, bool)> = None;
                for op in operands {
                    match eval_single_rule_expr(op, modifiers, target, ctx, depth + 1) {
                        RuleEval::Matched(sub) => return RuleEval::Matched(sub),
                        RuleEval::NotMatched => {}
                        RuleEval::Uncertain {
                            reason,
                            provider_name,
                            needs_dns,
                        } => {
                            if first_uncertain.is_none() {
                                first_uncertain = Some((reason, provider_name, needs_dns));
                            }
                        }
                    }
                }
                match first_uncertain {
                    Some((reason, provider_name, needs_dns)) => RuleEval::Uncertain {
                        reason,
                        provider_name,
                        needs_dns,
                    },
                    None => RuleEval::NotMatched,
                }
            }
            Err(reason) => RuleEval::Uncertain {
                reason,
                provider_name: None,
                needs_dns: false,
            },
        },
        "not" => match parse_logic_operands(trimmed) {
            Ok(operands) if operands.len() == 1 => {
                match eval_single_rule_expr(operands[0], modifiers, target, ctx, depth + 1) {
                    RuleEval::Matched(_) => RuleEval::NotMatched,
                    RuleEval::NotMatched => RuleEval::Matched(None),
                    other => other,
                }
            }
            Ok(_) => RuleEval::Uncertain {
                reason: "NOT 规则仅支持单个子条件".to_string(),
                provider_name: None,
                needs_dns: false,
            },
            Err(reason) => RuleEval::Uncertain {
                reason,
                provider_name: None,
                needs_dns: false,
            },
        },
        _ if normalized.starts_with("src") => RuleEval::Uncertain {
            reason: format!("源属性规则（{}）需结合实际连接来源判断", config_rule_kind(kind)),
            provider_name: None,
            needs_dns: false,
        },
        _ => RuleEval::Uncertain {
            reason: format!("规则 {} 依赖运行时连接上下文，无法静态排除", config_rule_kind(kind)),
            provider_name: None,
            needs_dns: false,
        },
    }
}

enum SubRuleOutcome {
    Matched { proxy: String, sub_rule: String },
    NotMatched,
    Uncertain {
        reason: String,
        provider_name: Option<String>,
        needs_dns: bool,
    },
}

fn evaluate_sub_rule_row(
    row_index: usize,
    rule_key: Option<&str>,
    payload: &str,
    sub_rule_name: &str,
    modifiers: RuleModifiers,
    target: &ParsedRuleTarget,
    ctx: &RuleEvalContext<'_>,
    uncertain_out: &mut Vec<RuleMatchUncertain>,
    depth: usize,
) -> SubRuleOutcome {
    if depth > 8 {
        return SubRuleOutcome::Uncertain {
            reason: "SUB-RULE 嵌套层数过深".to_string(),
            provider_name: None,
            needs_dns: false,
        };
    }
    let cond_expr = payload
        .trim()
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(payload.trim());
    match eval_single_rule_expr(cond_expr, modifiers, target, Some(ctx), depth + 1) {
        RuleEval::NotMatched => return SubRuleOutcome::NotMatched,
        RuleEval::Uncertain {
            reason,
            provider_name,
            needs_dns,
        } => {
            return SubRuleOutcome::Uncertain {
                reason,
                provider_name,
                needs_dns,
            };
        }
        RuleEval::Matched(_) => {}
    }

    let Some(sub_seq) = ctx
        .config
        .as_mapping()
        .and_then(|m| m.get(serde_yaml::Value::String("sub-rules".to_string())))
        .and_then(serde_yaml::Value::as_mapping)
        .and_then(|m| m.get(serde_yaml::Value::String(sub_rule_name.to_string())))
        .and_then(serde_yaml::Value::as_sequence)
    else {
        return SubRuleOutcome::Uncertain {
            reason: format!("配置中未找到子规则集 {sub_rule_name}"),
            provider_name: None,
            needs_dns: false,
        };
    };

    for item in sub_seq {
        let Some(line) = item.as_str() else {
            continue;
        };
        let Some((sub_kind, sub_payload, sub_proxy, sub_mods)) =
            config_rule_parts_with_modifiers(line)
        else {
            continue;
        };
        let norm_sub = normalize_rule_kind(&sub_kind);
        if norm_sub == "subrule" {
            match evaluate_sub_rule_row(
                row_index,
                rule_key,
                &sub_payload,
                &sub_proxy,
                sub_mods,
                target,
                ctx,
                uncertain_out,
                depth + 1,
            ) {
                SubRuleOutcome::Matched { proxy, sub_rule } => {
                    return SubRuleOutcome::Matched { proxy, sub_rule };
                }
                SubRuleOutcome::NotMatched => {}
                SubRuleOutcome::Uncertain {
                    reason,
                    provider_name,
                    needs_dns,
                } => {
                    uncertain_out.push(RuleMatchUncertain {
                        row_index,
                        rule_key: rule_key.map(str::to_string),
                        kind: sub_kind,
                        payload: sub_payload,
                        proxy: sub_proxy,
                        reason,
                        provider_name,
                        needs_dns,
                    });
                }
            }
            continue;
        }
        let eval = if norm_sub == "ruleset" {
            match crate::resources::match_rule_provider_in_config_with_ctx(
                ctx.config,
                &sub_payload,
                ctx.provider_home,
                target,
                sub_mods,
                ctx.engine,
                Some(ctx),
            ) {
                crate::resources::RuleProviderMatch::Matched(inner) => {
                    RuleEval::Matched(Some(inner))
                }
                crate::resources::RuleProviderMatch::NotMatched => RuleEval::NotMatched,
                crate::resources::RuleProviderMatch::Uncertain { reason, needs_dns } => {
                    RuleEval::Uncertain {
                        reason,
                        provider_name: Some(sub_payload.clone()),
                        needs_dns,
                    }
                }
            }
        } else {
            evaluate_explicit_rule_with_ctx(
                &sub_kind,
                &sub_payload,
                sub_mods,
                target,
                Some(ctx),
                depth + 1,
            )
        };
        match eval {
            RuleEval::Matched(_) => {
                return SubRuleOutcome::Matched {
                    proxy: sub_proxy,
                    sub_rule: line.trim().to_string(),
                };
            }
            RuleEval::NotMatched => {}
            RuleEval::Uncertain {
                reason,
                provider_name,
                needs_dns,
            } => {
                uncertain_out.push(RuleMatchUncertain {
                    row_index,
                    rule_key: rule_key.map(str::to_string),
                    kind: sub_kind,
                    payload: sub_payload,
                    proxy: sub_proxy,
                    reason,
                    provider_name,
                    needs_dns,
                });
            }
        }
    }

    SubRuleOutcome::NotMatched
}

/// Evaluates `input` top-down against `rows` (aligned with `RulesView`), penetrating
/// locally cached `RULE-SET` providers from `config_yaml` + `home`.
/// Preserves the legacy signature for existing callers.
pub fn match_rules(
    rows: &[RuleRowView],
    config_yaml: &str,
    home: Option<&Path>,
    input: &RuleMatchInput,
    engine: crate::engine::Engine,
) -> Result<RuleMatchResult, String> {
    match_rules_with_options(rows, config_yaml, home, home, None, input, engine)
}

/// Full-featured rule matcher supporting separate `provider_home` / `geo_dir`
/// and optional direct DNS resolution (with FakeIP protection) when
/// `input.resolve_dns` is enabled.
#[cfg_attr(not(test), allow(dead_code))]
pub fn match_rules_with_options(
    rows: &[RuleRowView],
    config_yaml: &str,
    provider_home: Option<&Path>,
    geo_dir: Option<&Path>,
    endpoint: Option<&ControllerEndpoint>,
    input: &RuleMatchInput,
    engine: crate::engine::Engine,
) -> Result<RuleMatchResult, String> {
    let default_resolver = |host: &str| resolve_host_for_rule_match(host, endpoint);
    let resolver_ref: Option<&dyn Fn(&str) -> DnsResolveOutcome> = if input.resolve_dns {
        Some(&default_resolver)
    } else {
        None
    };
    match_rules_with_resolver(
        rows,
        config_yaml,
        provider_home,
        geo_dir,
        input,
        engine,
        resolver_ref,
    )
}

pub(crate) fn match_rules_with_resolver(
    rows: &[RuleRowView],
    config_yaml: &str,
    provider_home: Option<&Path>,
    geo_dir: Option<&Path>,
    input: &RuleMatchInput,
    engine: crate::engine::Engine,
    dns_resolver: Option<&dyn Fn(&str) -> DnsResolveOutcome>,
) -> Result<RuleMatchResult, String> {
    let target = parse_rule_target(input)?;
    let mut config: serde_yaml::Value =
        serde_yaml::from_str(config_yaml).unwrap_or(serde_yaml::Value::Null);
    let _ = config.apply_merge();
    let modifiers_by_key = config_rule_modifiers(&config);
    let ctx = RuleEvalContext::new(&config, provider_home, geo_dir, engine, dns_resolver);

    let mut matched: Option<RuleMatchHit> = None;
    let mut skipped_disabled: Vec<RuleMatchCandidate> = Vec::new();
    let mut preceding_uncertain: Vec<RuleMatchUncertain> = Vec::new();

    for (row_index, row) in rows.iter().enumerate() {
        let modifiers = row
            .key
            .as_deref()
            .and_then(|key| modifiers_by_key.get(key))
            .copied()
            .unwrap_or_default();

        let norm_kind = normalize_rule_kind(&row.kind);
        let mut effective_proxy = row.proxy.clone();
        let mut sub_uncertain: Vec<RuleMatchUncertain> = Vec::new();

        let eval = if norm_kind == "ruleset" {
            match crate::resources::match_rule_provider_in_config_with_ctx(
                &config,
                &row.payload,
                provider_home,
                &target,
                modifiers,
                engine,
                Some(&ctx),
            ) {
                crate::resources::RuleProviderMatch::Matched(sub_rule) => {
                    RuleEval::Matched(Some(sub_rule))
                }
                crate::resources::RuleProviderMatch::NotMatched => RuleEval::NotMatched,
                crate::resources::RuleProviderMatch::Uncertain { reason, needs_dns } => {
                    RuleEval::Uncertain {
                        reason,
                        provider_name: Some(row.payload.clone()),
                        needs_dns,
                    }
                }
            }
        } else if norm_kind == "subrule" {
            match evaluate_sub_rule_row(
                row_index,
                row.key.as_deref(),
                &row.payload,
                &row.proxy,
                modifiers,
                &target,
                &ctx,
                &mut sub_uncertain,
                0,
            ) {
                SubRuleOutcome::Matched { proxy, sub_rule } => {
                    effective_proxy = proxy;
                    RuleEval::Matched(Some(sub_rule))
                }
                SubRuleOutcome::NotMatched => RuleEval::NotMatched,
                SubRuleOutcome::Uncertain {
                    reason,
                    provider_name,
                    needs_dns,
                } => RuleEval::Uncertain {
                    reason,
                    provider_name,
                    needs_dns,
                },
            }
        } else {
            evaluate_explicit_rule_with_ctx(
                &row.kind,
                &row.payload,
                modifiers,
                &target,
                Some(&ctx),
                0,
            )
        };

        if row.disabled {
            if let RuleEval::Matched(sub_rule) = eval {
                skipped_disabled.push(RuleMatchCandidate {
                    row_index,
                    rule_key: row.key.clone(),
                    kind: row.kind.clone(),
                    payload: row.payload.clone(),
                    proxy: effective_proxy,
                    sub_rule,
                });
            }
            continue;
        }

        preceding_uncertain.extend(sub_uncertain);

        match eval {
            RuleEval::Matched(sub_rule) => {
                matched = Some(RuleMatchHit {
                    row_index,
                    rule_key: row.key.clone(),
                    kind: row.kind.clone(),
                    payload: row.payload.clone(),
                    proxy: effective_proxy,
                    sub_rule,
                });
                break;
            }
            RuleEval::Uncertain {
                reason,
                provider_name,
                needs_dns,
            } => {
                preceding_uncertain.push(RuleMatchUncertain {
                    row_index,
                    rule_key: row.key.clone(),
                    kind: row.kind.clone(),
                    payload: row.payload.clone(),
                    proxy: row.proxy.clone(),
                    reason,
                    provider_name,
                    needs_dns,
                });
            }
            RuleEval::NotMatched => {}
        }
    }

    let (dns_used, resolved_ips, fake_ip_detected) = ctx.dns_summary();

    Ok(RuleMatchResult {
        normalized_host: target.host,
        normalized_ip: target.ip.map(|ip| ip.to_string()),
        effective_port: target.port,
        effective_process: target.process,
        effective_src_ip: target.src_ip.map(|ip| ip.to_string()),
        effective_network: target.network,
        matched,
        skipped_disabled,
        preceding_uncertain,
        dns_used,
        resolved_ips,
        fake_ip_detected,
    })
}

fn resolve_host_for_rule_match(
    host: &str,
    endpoint: Option<&ControllerEndpoint>,
) -> DnsResolveOutcome {
    let mut ips = Vec::new();
    let mut fake_ip_detected = false;
    let mut last_error: Option<String> = None;

    let collect = |res: &DnsQueryResult, ips: &mut Vec<IpAddr>, fake: &mut bool| {
        for ans in &res.answers {
            if let Ok(ip) = ans.value.trim().parse::<IpAddr>() {
                if is_fake_ip(ip) {
                    *fake = true;
                } else if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
    };

    // 1. Prefer direct real DNS (bypasses proxy / FakeIP) for A and AAAA.
    let direct_timeout = Duration::from_secs(3);
    for qtype in ["A", "AAAA"] {
        let res = dns_query_direct(host, qtype, None, direct_timeout);
        collect(&res, &mut ips, &mut fake_ip_detected);
        if res.error.is_some() && last_error.is_none() {
            last_error = res.error;
        }
    }

    // 2. If direct DNS yielded no real IPs, try kernel DNS as a fallback
    // while still filtering out FakeIP addresses so they never cause false hits.
    if ips.is_empty() && endpoint.is_some() {
        let kernel_timeout = Duration::from_secs(3);
        for qtype in ["A", "AAAA"] {
            let res = dns_query(endpoint, host, qtype, kernel_timeout);
            collect(&res, &mut ips, &mut fake_ip_detected);
            if res.error.is_some() && last_error.is_none() {
                last_error = res.error;
            }
        }
    }

    DnsResolveOutcome {
        ips,
        fake_ip_detected,
        error: last_error,
    }
}

/// Drops disabled rules from the `rules:` list while keeping the occurrence
/// counter over the full input, so keys stay stable as rows are toggled.
pub fn filter_disabled_rules(yaml: &str, disabled: &BTreeSet<String>) -> Result<String, String> {
    if disabled.is_empty() {
        return Ok(yaml.to_string());
    }
    let error = || "配置无法应用".to_string();
    let mut value: serde_yaml::Value = serde_yaml::from_str(yaml).map_err(|_| error())?;
    let Some(map) = value.as_mapping_mut() else {
        return Err(error());
    };
    let rules_field = serde_yaml::Value::String("rules".to_string());
    let Some(sequence) = map
        .get_mut(&rules_field)
        .and_then(|item| item.as_sequence_mut())
    else {
        return Ok(yaml.to_string());
    };
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut kept = Vec::with_capacity(sequence.len());
    for item in sequence.iter() {
        let Some(text) = item.as_str() else {
            kept.push(item.clone());
            continue;
        };
        let Some((kind, payload, proxy)) = config_rule_parts(text) else {
            kept.push(item.clone());
            continue;
        };
        let base = format!(
            "{}|{}|{}",
            normalize_rule_kind(&kind),
            payload.trim(),
            proxy.trim()
        );
        let occurrence = seen.entry(base.clone()).or_insert(0);
        let key = rule_key(&kind, &payload, &proxy, *occurrence);
        *occurrence += 1;
        if !disabled.contains(&key) {
            kept.push(item.clone());
        }
    }
    *sequence = kept;
    serde_yaml::to_string(&value).map_err(|_| error())
}

/// Writes exported logs into `directory` and returns the path. The destination
/// directory is created when missing; failures leave the caller's buffer alone.
pub fn export_logs(directory: &Path, content: &str, now_ms: u64) -> Result<PathBuf, String> {
    fs::create_dir_all(directory).map_err(|_| "日志没有导出".to_string())?;
    let path = directory.join(log_file_name(now_ms));
    fs::write(&path, content).map_err(|_| "日志没有导出".to_string())?;
    Ok(path)
}

/// Timestamped export name in UTC, for example `billow-logs-20231114-221320.log`.
pub fn log_file_name(now_ms: u64) -> String {
    let seconds = now_ms / 1000;
    let days = (seconds / 86_400) as i64;
    let rest = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "billow-logs-{year:04}{month:02}{day:02}-{:02}{:02}{:02}.log",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

pub(crate) fn civil_from_days(days: i64) -> (i64, u64, u64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = (z - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
pub struct TrafficTotals {
    pub upload: u64,
    pub download: u64,
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_millis() as u64)
        .unwrap_or(0)
}

pub fn failure_log(message: &str) -> LogView {
    let (hint, hint_kind) = log_hint(message);
    LogView {
        level: "error".to_string(),
        message: message.trim().to_string(),
        time_ms: now_ms(),
        hint,
        hint_kind,
    }
}

/// The collection threshold is independent of the exact-level history filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum KernelLogLevel {
    Debug,
    Info,
    Warning,
    Error,
    Silent,
}

impl KernelLogLevel {
    pub(crate) fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "debug" => Self::Debug,
            "warning" | "warn" => Self::Warning,
            "error" => Self::Error,
            "silent" => Self::Silent,
            _ => Self::Info,
        }
    }

    pub(crate) fn accepts(self, line: &LogView) -> bool {
        // The parsers canonicalize severity before records reach the buffer.
        match line.level.as_str() {
            "debug" => self == Self::Debug,
            "info" => self <= Self::Info,
            "warning" => self <= Self::Warning,
            "error" => self <= Self::Error,
            _ => false,
        }
    }
}

pub fn normalize_log_filter(filter: &str) -> &'static str {
    match filter.trim().to_ascii_lowercase().as_str() {
        "error" | "错误" => "error",
        "warning" | "warn" | "警告" => "warning",
        "info" | "信息" => "info",
        "debug" | "调试" => "debug",
        _ => "all",
    }
}

pub fn filter_connections(rows: &[ConnectionView], query: &str) -> Vec<ConnectionView> {
    let needle = query.trim().to_lowercase();
    if needle.is_empty() {
        return rows.to_vec();
    }
    rows.iter()
        .filter(|row| row.host.to_lowercase().contains(&needle))
        .cloned()
        .collect()
}

pub fn filter_logs(rows: &[LogView], filter: &str) -> Vec<LogView> {
    let filter = normalize_log_filter(filter);
    if filter == "all" {
        return rows.to_vec();
    }
    rows.iter()
        .filter(|row| row.level == filter)
        .cloned()
        .collect()
}

pub fn accept_connections(rows: Vec<ConnectionView>) -> Vec<ConnectionView> {
    rows.into_iter()
        .filter_map(|row| {
            let mut clean = sanitize_connection(row.host.clone(), row.outbound.clone())?;
            clean.id = clean_token(&row.id, 80);
            clean.network = clean_token(&row.network, 20);
            clean.conn_type = clean_token(&row.conn_type, 40);
            clean.destination = clean_token(&row.destination, 120);
            clean.source = clean_token(&row.source, 120);
            clean.process = clean_token(&row.process, 200);
            clean.rule = clean_token(&row.rule, 60);
            clean.rule_payload = clean_token(&row.rule_payload, 200);
            clean.chains = row.chains.iter().map(|item| clean_token(item, 200)).collect();
            clean.smart_decision = row.smart_decision;
            clean.upload = row.upload;
            clean.download = row.download;
            clean.start = clean_token(&row.start, 60);
            Some(clean)
        })
        .take(MAX_ACTIVE_CONNECTIONS)
        .collect()
}

pub fn push_logs(logs: &mut Vec<LogView>, incoming: impl IntoIterator<Item = LogView>) {
    for line in incoming {
        if !matches!(line.level.as_str(), "error" | "warning" | "info" | "debug") {
            continue;
        }
        let message = line.message.trim();
        if message.is_empty() {
            continue;
        }
        let (hint, hint_kind) = log_hint(message);
        logs.push(LogView {
            level: line.level,
            message: message.to_string(),
            time_ms: if line.time_ms == 0 { now_ms() } else { line.time_ms },
            hint,
            hint_kind,
        });
    }
    let overflow = logs.len().saturating_sub(LOG_LIMIT);
    if overflow > 0 {
        logs.drain(0..overflow);
    }
}

/// One `/connections` read: the accepted rows, byte totals, the pre-truncation count and any failure.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConnectionsReading {
    pub smart_events: Vec<SmartEventView>,
    pub rows: Vec<ConnectionView>,
    pub totals: Option<TrafficTotals>,
    /// Open connections the kernel reported before the view keeps at most `MAX_ACTIVE_CONNECTIONS` rows.
    pub total: usize,
    /// Set only when the controller could not be read.
    pub error: Option<String>,
}

/// Reads the controller `/connections` body into rows plus the running byte totals.
#[cfg_attr(not(test), allow(dead_code))]
pub fn connections_from_body(text: &str) -> Vec<ConnectionView> {
    read_connections(text).rows
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn connections_and_totals(text: &str) -> (Vec<ConnectionView>, Option<TrafficTotals>) {
    let reading = read_connections(text);
    (reading.rows, reading.totals)
}

pub fn read_connections(text: &str) -> ConnectionsReading {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return ConnectionsReading::default();
    };
    let totals = match (
        json_u64(value.get("uploadTotal")),
        json_u64(value.get("downloadTotal")),
    ) {
        (Some(upload), Some(download)) => Some(TrafficTotals { upload, download }),
        _ => None,
    };
    let smart_events = value.get("smartEvents").and_then(|items| items.as_array()).into_iter().flatten()
        .take(48).filter_map(|item| {
            let reason = clean_token(item.get("reason")?.as_str()?, 40);
            let phase = clean_token(item.get("phase")?.as_str()?, 40);
            if reason.is_empty() || phase.is_empty() { return None }
            Some(SmartEventView {
                group: clean_token(text_field(Some(item), "group").unwrap_or(""), 128),
                member: clean_token(text_field(Some(item), "member").unwrap_or(""), 128),
                reason, phase, time_ms: json_u64(item.get("timeMs"))?,
                count: json_u64(item.get("count")).unwrap_or(1).clamp(1, u32::MAX.into()),
            })
        }).collect();
    let Some(list) = value.get("connections").and_then(serde_json::Value::as_array) else {
        return ConnectionsReading {
            smart_events,
            totals,
            ..Default::default()
        };
    };
    let total = list.len();
    let mut rows = Vec::with_capacity(total.min(MAX_ACTIVE_CONNECTIONS));
    for item in list {
        let metadata = item.get("metadata");
        let host = text_field(metadata, "host")
            .filter(|host| !host.is_empty())
            .or_else(|| text_field(metadata, "destinationIP"))
            .unwrap_or("");
        let chains: Vec<String> = item
            .get("chains")
            .and_then(serde_json::Value::as_array)
            .map(|chains| {
                chains
                    .iter()
                    .filter_map(|chain| chain.as_str().filter(|value| !value.is_empty()))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let outbound = chains.first().cloned().unwrap_or_default();
        let Some(mut row) = sanitize_connection(host.to_string(), outbound) else {
            continue;
        };
        let port = text_field(metadata, "destinationPort").unwrap_or("");
        let dest_ip = text_field(metadata, "destinationIP").unwrap_or("");
        let src_ip = text_field(metadata, "sourceIP").unwrap_or("");
        let src_port = text_field(metadata, "sourcePort").unwrap_or("");
        row.id = clean_token(item.get("id").and_then(serde_json::Value::as_str).unwrap_or(""), 80);
        row.network = clean_token(text_field(metadata, "network").unwrap_or(""), 20);
        row.conn_type = clean_token(text_field(metadata, "type").unwrap_or(""), 40);
        row.destination = clean_token(
            &display_endpoint(if dest_ip.is_empty() { host } else { dest_ip }, port),
            120,
        );
        row.source = clean_token(
            &display_endpoint(src_ip, src_port),
            120,
        );
        let process = text_field(metadata, "process")
            .or_else(|| {
                text_field(metadata, "processPath")
                    .map(|path| path.rsplit(['/', '\\']).next().unwrap_or(path))
            })
            .unwrap_or("");
        row.process = clean_token(process, 200);
        row.inbound_name = text_field(metadata, "inboundName")
            .map(|v| clean_token(v, 120))
            .filter(|v| !v.is_empty());
        row.process_path = text_field(metadata, "processPath")
            .map(|v| clean_token(v, 400))
            .filter(|v| !v.is_empty());
        row.process_pid = json_u64(metadata.and_then(|meta| meta.get("processPid")))
            .and_then(|v| u32::try_from(v).ok())
            .filter(|v| *v > 0);
        row.match_origin = text_field(metadata, "matchOrigin")
            .map(|v| clean_token(v, 32))
            .filter(|v| !v.is_empty());
        row.app_rule_id = text_field(metadata, "appRuleId")
            .map(|v| clean_token(v, 128))
            .filter(|v| !v.is_empty());
        row.split_lane_id = text_field(metadata, "splitLaneId")
            .map(|v| clean_token(v, 128))
            .filter(|v| !v.is_empty());
        row.session_id = text_field(metadata, "sessionId")
            .map(|v| clean_token(v, 128))
            .filter(|v| !v.is_empty());
        if let Some(lineage_val) = metadata.and_then(|meta| meta.get("lineage")) {
            if let Ok(nodes) = serde_json::from_value::<Vec<ProcessLineageNodeView>>(lineage_val.clone()) {
                row.lineage = nodes
                    .into_iter()
                    .take(32)
                    .map(sanitize_lineage_node)
                    .collect();
            }
        }
        row.rule = clean_token(item.get("rule").and_then(serde_json::Value::as_str).unwrap_or(""), 60);
        row.rule_payload = clean_token(
            item.get("rulePayload").and_then(serde_json::Value::as_str).unwrap_or(""),
            RULE_PAYLOAD_LIMIT,
        );
        row.chains = chains.iter().map(|item| clean_token(item, 200)).collect();
        let decision = item.get("smartDecision").or_else(|| metadata.and_then(|meta| meta.get("smartDecision")));
        if let Some(group) = text_field(decision, "group") {
            let group = clean_token(group, 200);
            if !group.is_empty() {
                row.smart_decision = Some(SmartDecisionView {
                    group,
                    member: clean_token(text_field(decision, "member").unwrap_or(""), 200),
                    reason: clean_token(text_field(decision, "reason").unwrap_or("unknown"), 64),
                    phase: clean_token(text_field(decision, "phase").unwrap_or("unknown"), 64),
                });
            }
        }
        row.upload = json_u64(item.get("upload")).unwrap_or(0);
        row.download = json_u64(item.get("download")).unwrap_or(0);
        row.start = clean_token(item.get("start").and_then(serde_json::Value::as_str).unwrap_or(""), 60);
        rows.push(row);
        if rows.len() == MAX_ACTIVE_CONNECTIONS {
            break;
        }
    }
    ConnectionsReading {
        smart_events,
        rows,
        totals,
        total,
        error: None,
    }
}

/// One connection's counters for the traffic history (R43). Unlike the
/// `/connections` view this keeps every row and does not drop entries by host.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ConnectionTraffic {
    #[serde(default, deserialize_with = "traffic_id")]
    pub id: String,
    #[serde(default, deserialize_with = "traffic_chains")]
    pub chains: Vec<String>,
    #[serde(default, deserialize_with = "traffic_profile")]
    pub profile: Option<ConnectionTrafficProfile>,
    #[serde(default, deserialize_with = "traffic_counter")]
    pub upload: u64,
    #[serde(default, deserialize_with = "traffic_counter")]
    pub download: u64,
    /// Host and process for traffic insights (R7). Decoded only while insights
    /// are recorded; otherwise the `metadata` object is skipped like before.
    #[serde(default, rename = "metadata", deserialize_with = "traffic_meta")]
    pub meta: Option<ConnectionTrafficMeta>,
}

/// Who made a connection and where it went (R7).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConnectionTrafficMeta {
    /// `host`, else `sniffHost`, else `destinationIP`.
    pub host: Option<String>,
    /// `process`, else the file name of `processPath`.
    pub process: Option<String>,
}

/// Set by the traffic recorder while traffic insights are on (R7).
pub static TRAFFIC_META: AtomicBool = AtomicBool::new(false);

thread_local! {
    static DECODE_TRAFFIC_META: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn traffic_meta<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Option<ConnectionTrafficMeta>, D::Error> {
    if !DECODE_TRAFFIC_META.with(std::cell::Cell::get) {
        serde::de::IgnoredAny::deserialize(decoder)?;
        return Ok(None);
    }
    let value = serde_json::Value::deserialize(decoder)?;
    let field = |key: &str| text_field(Some(&value), key).map(|text| clean_token(text, 253)).filter(|text| !text.is_empty());
    let host = field("host").or_else(|| field("sniffHost")).or_else(|| field("destinationIP"));
    let process = field("process").or_else(|| {
        field("processPath").and_then(|path| {
            path.rsplit(['/', '\\']).next().map(str::to_owned).filter(|name| !name.is_empty())
        })
    });
    Ok((host.is_some() || process.is_some()).then_some(ConnectionTrafficMeta { host, process }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionTrafficProfile {
    pub id: String,
    pub name: Option<String>,
}

fn traffic_profile<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Option<ConnectionTrafficProfile>, D::Error> {
    let value = serde_json::Value::deserialize(decoder)?;
    let Some(id) = value.get("id").and_then(serde_json::Value::as_str).filter(|id| {
        !id.is_empty() && id.len() <= 128
            && id.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
    }) else {
        return Ok(None);
    };
    let name = text_field(Some(&value), "name").filter(|name| name.len() <= 320).map(str::to_owned);
    Ok(Some(ConnectionTrafficProfile { id: id.to_owned(), name }))
}

fn traffic_id<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<String, D::Error> {
    let value = serde_json::Value::deserialize(decoder)?;
    Ok(clean_token(value.as_str().unwrap_or(""), 80))
}

fn traffic_chains<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Vec<String>, D::Error> {
    let value = serde_json::Value::deserialize(decoder)?;
    Ok(value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect())
}

fn traffic_counter<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<u64, D::Error> {
    let value = serde_json::Value::deserialize(decoder)?;
    Ok(json_u64(Some(&value)).unwrap_or(0))
}

fn traffic_rows<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Vec<ConnectionTraffic>, D::Error> {
    Ok(Option::<Vec<ConnectionTraffic>>::deserialize(decoder)?.unwrap_or_default())
}

pub struct TrafficHistorySample {
    pub connections: Vec<ConnectionTraffic>,
    pub totals: Option<TrafficTotals>,
    pub by_chain: bool,
    pub unattributed: Option<TrafficTotals>,
}

/// A malformed controller response must leave the recorder's baselines intact.
#[cfg_attr(not(test), allow(dead_code))]
fn traffic_history_sample(text: &str) -> Option<TrafficHistorySample> {
    traffic_history_sample_with(text, false)
}

/// [`traffic_history_sample`] that also decodes host and process when `meta` is set (R7).
fn traffic_history_sample_with(text: &str, meta: bool) -> Option<TrafficHistorySample> {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            DECODE_TRAFFIC_META.with(|flag| flag.set(self.0));
        }
    }
    let _reset = Reset(DECODE_TRAFFIC_META.with(|flag| flag.replace(meta)));
    if !text.trim_start().starts_with('{') {
        return None;
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Sample {
        #[serde(deserialize_with = "traffic_rows")]
        connections: Vec<ConnectionTraffic>,
        upload_total: Option<serde_json::Value>,
        download_total: Option<serde_json::Value>,
        #[serde(default)]
        by_chain: bool,
        unattributed: Option<TrafficTotals>,
    }

    // Serde skips metadata and other fields which the recorder never uses.
    let mut sample = serde_json::from_str::<Sample>(text).ok()?;
    sample.connections.retain(|row| !row.id.is_empty());
    let totals = json_u64(sample.upload_total.as_ref())
        .zip(json_u64(sample.download_total.as_ref()))
        .map(|(upload, download)| TrafficTotals { upload, download });
    Some(TrafficHistorySample {
        connections: sample.connections,
        totals,
        by_chain: sample.by_chain,
        unattributed: sample.unattributed.filter(|_| sample.by_chain),
    })
}

/// Read cumulative transfer counters grouped by route, or live rows from legacy kernels.
pub fn fetch_connection_traffic(
    endpoint: &ControllerEndpoint,
    idle_baseline: Option<TrafficTotals>,
) -> Result<Option<TrafficHistorySample>, String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return Err(CONNECTIONS_ERROR.to_string());
    }
    // Mihomo and older Billow kernels ignore the query and return the same fields in their full response.
    let url = format!("http://{}:{}/connections?traffic=true&byChain=true&independent=true", endpoint.host, endpoint.port);
    let timeout = Duration::from_millis(900);
    let agent = controller_agent(timeout);
    let mut request = authorize(agent.get(&url).timeout(timeout), endpoint);
    if let Some(totals) = idle_baseline {
        request = request.set("X-Billow-Traffic-After", &format!("{},{}", totals.upload, totals.download));
    }
    let response = request
        .call()
        .map_err(|_| CONNECTIONS_ERROR.to_string())?;
    if response.status() == 204 && idle_baseline.is_some() {
        return Ok(None);
    }
    let mut body = String::new();
    // The history needs every row, so the cap only protects against a runaway body.
    const MAX_SAMPLE_BYTES: usize = 8_000_000;
    response
        .into_reader()
        .take((MAX_SAMPLE_BYTES + 1) as u64)
        .read_to_string(&mut body)
        .map_err(|_| CONNECTIONS_ERROR.to_string())?;
    if body.len() > MAX_SAMPLE_BYTES {
        return Err(CONNECTIONS_ERROR.to_string());
    }
    traffic_history_sample_with(&body, TRAFFIC_META.load(Ordering::Relaxed))
        .map(Some)
        .ok_or_else(|| CONNECTIONS_ERROR.to_string())
}

fn controller_agent(read: Duration) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_millis(400))
        .timeout_read(read)
        .timeout_write(Duration::from_millis(400))
        .redirects(0)
        .try_proxy_from_env(false)
        .build()
}

fn authorize(request: ureq::Request, endpoint: &ControllerEndpoint) -> ureq::Request {
    let request = request.set("User-Agent", "Billow");
    if endpoint.secret.is_empty() {
        request
    } else {
        request.set("Authorization", &format!("Bearer {}", endpoint.secret))
    }
}

#[derive(Deserialize)]
struct SwitchConnection {
    id: String,
    #[serde(default)]
    chains: Vec<String>,
}
#[derive(Deserialize)]
struct SwitchConnections {
    connections: Option<Vec<SwitchConnection>>,
}

fn switched_connection_ids(reader: impl Read, group: &str, selected: &str) -> Result<Vec<String>, String> {
    // Unlike the connection screen's 500-row preview, this must see every old
    // connection. Deserialize only IDs/chains and bound the response bytes.
    let snapshot: SwitchConnections = serde_json::from_reader(BufReader::new(reader.take(16 * 1024 * 1024)))
        .map_err(|_| "旧连接列表无法读取".to_string())?;
    Ok(snapshot.connections.unwrap_or_default().into_iter().filter(|connection| {
        let Some(position) = connection.chains.iter().position(|name| name == group) else { return false };
        // Mihomo chains run from the concrete outbound back to the matching
        // group. Compare its adjacent selected hop: the same node appearing
        // elsewhere in a nested/dialer chain does not mean this group used it.
        let uses_selected = position.checked_sub(1)
            .and_then(|index| connection.chains.get(index)).is_some_and(|name| name == selected);
        !connection.id.trim().is_empty() && !uses_selected
    }).map(|connection| connection.id).collect::<BTreeSet<_>>().into_iter().collect())
}

/// Called only after a successful selector PUT. Keep unrelated groups and newly
/// routed connections alive; never fall back to DELETE /connections (all).
pub fn close_previous_group_connections(endpoint: &ControllerEndpoint, group: &str, selected: &str) -> Result<Vec<String>, String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 || group.is_empty() || selected.is_empty() {
        return Err("旧连接没有关闭".to_string());
    }
    let agent = controller_agent(Duration::from_millis(800));
    let base = format!("http://{}:{}/connections", endpoint.host, endpoint.port);
    let response = authorize(agent.get(&base), endpoint).timeout(Duration::from_millis(800))
        .call().map_err(|_| "旧连接列表无法读取".to_string())?;
    let ids = switched_connection_ids(response.into_reader(), group, selected)?;
    if ids.is_empty() { return Ok(ids); }
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let closed = Mutex::new(Vec::new());
    let deadline = Instant::now() + Duration::from_secs(2);
    std::thread::scope(|scope| {
        for _ in 0..ids.len().min(4) {
            let (ids, next, failed, closed, agent, base) = (&ids, &next, &failed, &closed, &agent, &base);
            scope.spawn(move || loop {
                if failed.load(Ordering::Relaxed) || Instant::now() >= deadline { break; }
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(id) = ids.get(index) else { break };
                let timeout = deadline.saturating_duration_since(Instant::now()).min(Duration::from_millis(800));
                if timeout.is_zero() { break; }
                let result = authorize(agent.delete(&format!("{base}/{}", encode_path(id))), endpoint)
                    .timeout(timeout).call();
                if result.is_ok() || matches!(result, Err(ureq::Error::Status(404, _))) {
                    closed.lock().unwrap_or_else(|p| p.into_inner()).push(id.clone());
                } else {
                    failed.store(true, Ordering::Relaxed);
                }
            });
        }
    });
    let mut closed = closed.into_inner().unwrap_or_else(|p| p.into_inner());
    if closed.len() != ids.len() {
        return Err(format!("部分旧连接未能关闭（{}/{}），可在连接页重试", closed.len(), ids.len()));
    }
    closed.sort();
    Ok(closed)
}

/// Closes one connection, or all of them when `id` is `None`.
pub fn close_connections(endpoint: &ControllerEndpoint, id: Option<&str>) -> Result<(), String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return Err("内核没有运行".to_string());
    }
    let url = match id {
        Some(id) if !id.trim().is_empty() => format!(
            "http://{}:{}/connections/{}",
            endpoint.host,
            endpoint.port,
            id.trim()
                .chars()
                .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-')
                .collect::<String>()
        ),
        Some(_) => return Err("没有这条连接".to_string()),
        None => format!("http://{}:{}/connections", endpoint.host, endpoint.port),
    };
    let agent = controller_agent(Duration::from_millis(800));
    authorize(agent.delete(&url), endpoint)
        .call()
        .map(|_| ())
        .map_err(|_| "连接没有关闭".to_string())
}

/// Closes the listed connections one by one and returns how many failed. A
/// 404 means the connection already ended, which counts as closed.
pub fn close_connection_list(endpoint: &ControllerEndpoint, ids: &[String]) -> Result<usize, String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return Err("内核没有运行".to_string());
    }
    let ids: Vec<&str> = ids.iter().map(|id| id.trim()).filter(|id| !id.is_empty())
        .collect::<BTreeSet<_>>().into_iter().collect();
    if ids.is_empty() {
        return Ok(0);
    }
    let agent = controller_agent(Duration::from_millis(800));
    let base = format!("http://{}:{}/connections", endpoint.host, endpoint.port);
    let next = AtomicUsize::new(0);
    let failed = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..ids.len().min(4) {
            let (ids, next, failed, agent, base) = (&ids, &next, &failed, &agent, &base);
            scope.spawn(move || loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(id) = ids.get(index) else { break };
                let result = authorize(agent.delete(&format!("{base}/{}", encode_path(id))), endpoint).call();
                if !(result.is_ok() || matches!(result, Err(ureq::Error::Status(404, _)))) {
                    failed.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    Ok(failed.into_inner())
}

/// DNS record types the query tool offers (R31).
pub const DNS_QUERY_TYPES: [&str; 8] = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "HTTPS"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct DnsAnswer {
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
    pub ttl: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct DnsQueryResult {
    pub name: String,
    pub qtype: String,
    /// DNS RCODE reported by the kernel; `None` when no answer arrived.
    pub status: Option<u64>,
    pub answers: Vec<DnsAnswer>,
    pub elapsed_ms: u64,
    pub error: Option<String>,
}

pub const DNS_INVALID_NAME: &str = "域名格式无效";

/// Lowercased name without a trailing dot, or `None` when it is not a valid
/// hostname: 1–253 chars, 1–63 char labels of letters, digits, `-` or `_`.
pub fn normalize_dns_name(name: &str) -> Option<String> {
    let name = name.trim();
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let valid = name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    });
    valid.then(|| name.to_ascii_lowercase())
}

pub fn normalize_dns_type(qtype: &str) -> Option<&'static str> {
    let qtype = qtype.trim();
    let qtype = if qtype.is_empty() { "A" } else { qtype };
    DNS_QUERY_TYPES.iter().copied().find(|known| known.eq_ignore_ascii_case(qtype))
}

fn dns_type_name(code: u64) -> String {
    match code {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        64 => "SVCB".into(),
        65 => "HTTPS".into(),
        other => format!("TYPE{other}"),
    }
}

fn dns_rcode_name(code: u64) -> String {
    match code {
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        other => format!("RCODE {other}"),
    }
}

/// Reads mihomo's `/dns/query` body: `Status` plus `Answer[{type, TTL, data}]`.
pub fn dns_result_from_body(body: &str) -> Result<(u64, Vec<DnsAnswer>), String> {
    let value: serde_json::Value = serde_json::from_str(body).map_err(|_| "内核没有响应".to_string())?;
    let status = json_u64(value.get("Status")).unwrap_or(0);
    let answers = value
        .get("Answer")
        .and_then(serde_json::Value::as_array)
        .map(|list| {
            list.iter()
                .map(|item| DnsAnswer {
                    kind: match item.get("type") {
                        Some(serde_json::Value::String(text)) => clean_token(text, 20),
                        other => dns_type_name(json_u64(other).unwrap_or(0)),
                    },
                    value: clean_token(item.get("data").and_then(serde_json::Value::as_str).unwrap_or("").trim(), 1000),
                    ttl: json_u64(item.get("TTL")).unwrap_or(0),
                })
                .collect()
        })
        .unwrap_or_default();
    Ok((status, answers))
}

fn dns_query_error(err: ureq::Error) -> String {
    match err {
        ureq::Error::Status(code, response) => {
            let mut body = String::new();
            let _ = response.into_reader().take(2048).read_to_string(&mut body);
            let message = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|json| json.get("message")?.as_str().map(str::trim).map(str::to_string))
                .unwrap_or_else(|| body.trim().to_string());
            if message.to_ascii_lowercase().contains("dns section is disabled") {
                "当前配置未启用 DNS".to_string()
            } else if message.is_empty() {
                format!("DNS 查询失败（HTTP {code}）")
            } else {
                format!("DNS 查询失败：{}", message.chars().take(120).collect::<String>())
            }
        }
        ureq::Error::Transport(transport) => {
            if transport_timed_out(&transport) {
                "DNS 查询超时".to_string()
            } else {
                "内核没有响应".to_string()
            }
        }
    }
}

/// A read timeout surfaces as `WouldBlock` on Unix but `TimedOut` (WSAETIMEDOUT, whose
/// message never says "timed out") on Windows, so check the io error kind, not the text.
fn transport_timed_out(transport: &ureq::Transport) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(transport);
    while let Some(err) = source {
        if let Some(io) = err.downcast_ref::<std::io::Error>() {
            if matches!(io.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) {
                return true;
            }
        }
        source = err.source();
    }
    let text = transport.to_string().to_ascii_lowercase();
    text.contains("timed out") || text.contains("timeout") || text.contains("os error 10060")
}

/// One exit-IP service, tried in order through the local mixed port (R40).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitIpSource {
    pub name: &'static str,
    pub url: &'static str,
}

/// ip.sb reports the ISP and country name; ipinfo.io is the fallback and
/// reports the ASN organisation. Streaming unlock checks are out of scope (R47).
pub const EXIT_IP_SOURCES: [ExitIpSource; 2] = [
    ExitIpSource { name: "ip.sb", url: "https://api.ip.sb/geoip" },
    ExitIpSource { name: "ipinfo.io", url: "https://ipinfo.io/json" },
];

/// What the home screen shows after a lookup: the exit IP, its region and ISP,
/// which service answered, and when the answer arrived.
///
/// The optional detail fields are only filled when the exit-IP details
/// preference is on (R3); while they stay `None` they are omitted, so the
/// serialized payload is identical to the basic lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct ExitIp {
    pub ip: String,
    pub region: String,
    pub isp: String,
    pub service: String,
    pub time_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn_org: Option<String>,
    /// `datacenter` | `residential` | `mobile` | `vpn`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_type: Option<String>,
    /// `low` | `medium` | `high`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk: Option<String>,
    /// ISO 3166-1 alpha-2, upper case.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
}

/// proxycheck.io lookup used first for the optional exit-IP details (R3). It is
/// queried for the exact exit address so an IPv6 exit never gets the details of
/// the IPv4 egress (or the reverse).
pub const PROXYCHECK_URL: &str = "https://proxycheck.io/v2/";
/// ipapi.is fallback, also queried for the exact exit address.
pub const IPAPI_IS_URL: &str = "https://api.ipapi.is/";

/// Optional exit-IP details parsed from ipapi.is. Every field may be missing;
/// a failed lookup yields the default (all `None`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExitIpDetails {
    pub ip: Option<String>,
    pub asn_org: Option<String>,
    pub ip_type: Option<String>,
    pub risk: Option<String>,
    pub country_code: Option<String>,
}

fn json_bool(value: &serde_json::Value, key: &str) -> bool {
    value.get(key).and_then(serde_json::Value::as_bool).unwrap_or(false)
}

/// Map an ipapi.is abuser score such as `"0.0039 (Low)"` to low/medium/high.
/// The textual label wins; otherwise the 0–1 fraction is scaled to 0–100.
fn ipapi_risk_level(score: &str) -> Option<&'static str> {
    let lower = score.to_ascii_lowercase();
    if let (Some(open), Some(close)) = (lower.find('('), lower.rfind(')')) {
        if open < close {
            match lower[open + 1..close].trim() {
                "very low" | "low" => return Some("low"),
                "elevated" | "medium" | "moderate" => return Some("medium"),
                "high" | "very high" => return Some("high"),
                _ => {}
            }
        }
    }
    let number = lower.split_whitespace().next()?.parse::<f64>().ok()?;
    if !number.is_finite() || number < 0.0 {
        return None;
    }
    // ipapi.is reports a fraction; values above 1 are already percentages.
    let percent = if number <= 1.0 { number * 100.0 } else { number.min(100.0) };
    Some(if percent < 1.0 {
        "low"
    } else if percent < 5.0 {
        "medium"
    } else {
        "high"
    })
}

/// Parse an ipapi.is response. Malformed bodies return the empty default so
/// the caller simply leaves the detail fields blank.
pub fn exit_ip_details_from_body(body: &str) -> ExitIpDetails {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return ExitIpDetails::default();
    };
    if !value.is_object() {
        return ExitIpDetails::default();
    }
    let company = value.get("company").cloned().unwrap_or_default();
    let asn = value.get("asn").cloned().unwrap_or_default();
    let location = value.get("location").cloned().unwrap_or_default();

    // The anonymous tier answers with flat strings: `"asn": "AS38136 Akari …"`,
    // `"company": "Akari Networks"`.
    let flat_org = asn
        .as_str()
        .or_else(|| company.as_str())
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string);
    let asn_org = json_text(&asn, "org")
        .or_else(|| json_text(&company, "name"))
        .or(flat_org)
        .map(|org| match asn.get("asn").and_then(serde_json::Value::as_u64) {
            Some(number) if !org.to_ascii_uppercase().starts_with("AS") => format!("AS{number} {org}"),
            _ => org,
        });

    let network_type = json_text(&company, "type").or_else(|| json_text(&asn, "type"));
    let ip_type = if json_bool(&value, "is_mobile") {
        Some("mobile")
    } else if json_bool(&value, "is_vpn") || json_bool(&value, "is_proxy") || json_bool(&value, "is_tor") {
        Some("vpn")
    } else if json_bool(&value, "is_datacenter") {
        Some("datacenter")
    } else {
        match network_type.as_deref().map(str::to_ascii_lowercase).as_deref() {
            Some("hosting") => Some("datacenter"),
            Some("isp") => Some("residential"),
            _ => None,
        }
    };

    let risk = if json_bool(&value, "is_tor") || json_bool(&value, "is_abuser") {
        Some("high")
    } else {
        json_text(&company, "abuser_score")
            .or_else(|| json_text(&asn, "abuser_score"))
            .and_then(|score| ipapi_risk_level(&score))
    };

    let country_code = json_text(&location, "country_code")
        .map(|code| code.to_ascii_uppercase())
        .filter(|code| code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_uppercase()));

    ExitIpDetails {
        ip: json_text(&value, "ip"),
        asn_org,
        ip_type: ip_type.map(str::to_string),
        risk: risk.map(str::to_string),
        country_code,
    }
}

/// Copy parsed details onto an exit-IP result. Details for a different IP
/// (for example a load-balanced egress) are discarded so the card never mixes
/// two addresses.
pub fn apply_exit_ip_details(exit: &mut ExitIp, details: ExitIpDetails) {
    if details.ip.as_deref().is_some_and(|ip| !same_ip(ip, &exit.ip)) {
        return;
    }
    exit.asn_org = details.asn_org;
    exit.ip_type = details.ip_type;
    exit.risk = details.risk;
    exit.country_code = details.country_code;
}

/// Compares two textual addresses as IPs, so `2001:DB8::1` equals `2001:db8:0::1`.
fn same_ip(a: &str, b: &str) -> bool {
    match (a.trim().parse::<std::net::IpAddr>(), b.trim().parse::<std::net::IpAddr>()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a.trim().eq_ignore_ascii_case(b.trim()),
    }
}

/// Parse a proxycheck.io v2 answer for `ip`: `type` (Hosting / Residential /
/// Wireless / Business / VPN), `proxy`, `risk` (0–100), `isocode`, `asn`, `provider`.
pub fn exit_ip_details_from_proxycheck(body: &str, ip: &str) -> ExitIpDetails {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return ExitIpDetails::default();
    };
    if value.get("status").and_then(serde_json::Value::as_str).is_some_and(|status| status != "ok" && status != "warning") {
        return ExitIpDetails::default();
    }
    let Some((key, entry)) = value
        .as_object()
        .into_iter()
        .flatten()
        .find(|(key, entry)| entry.is_object() && same_ip(key, ip))
    else {
        return ExitIpDetails::default();
    };
    let kind = json_text(entry, "type").map(|kind| kind.to_ascii_lowercase());
    let proxy = json_text(entry, "proxy").is_some_and(|flag| flag.eq_ignore_ascii_case("yes"));
    let ip_type = if proxy || kind.as_deref() == Some("vpn") {
        Some("vpn")
    } else {
        match kind.as_deref() {
            Some("hosting") => Some("datacenter"),
            Some("residential") | Some("business") => Some("residential"),
            Some("wireless") | Some("mobile") => Some("mobile"),
            _ => None,
        }
    };
    let risk = entry
        .get("risk")
        .and_then(|risk| risk.as_f64().or_else(|| risk.as_str()?.trim().parse().ok()))
        .filter(|risk| risk.is_finite() && *risk >= 0.0)
        .map(|risk| if risk < 34.0 { "low" } else if risk < 67.0 { "medium" } else { "high" });
    let organisation = json_text(entry, "provider").or_else(|| json_text(entry, "organisation"));
    let asn_org = match (json_text(entry, "asn"), organisation) {
        (Some(asn), Some(org)) => Some(format!("{asn} {org}")),
        (asn, org) => org.or(asn),
    };
    let country_code = json_text(entry, "isocode")
        .map(|code| code.to_ascii_uppercase())
        .filter(|code| code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_uppercase()));
    ExitIpDetails {
        ip: Some(key.clone()),
        asn_org,
        ip_type: ip_type.map(str::to_string),
        risk: risk.map(str::to_string),
        country_code,
    }
}

fn has_details(details: &ExitIpDetails) -> bool {
    details.asn_org.is_some() || details.ip_type.is_some() || details.risk.is_some() || details.country_code.is_some()
}

/// Look up details for the exact exit address through the same proxy:
/// proxycheck.io first, ipapi.is as the fallback. Any failure (timeout, rate
/// limit, bad body) returns empty details and never turns the lookup into an error.
pub fn query_exit_ip_details(proxy: &str, timeout: Duration, ip: &str) -> ExitIpDetails {
    query_exit_ip_details_from(proxy, timeout, ip, PROXYCHECK_URL, IPAPI_IS_URL, None)
}

pub fn query_exit_ip_details_from(
    proxy: &str,
    timeout: Duration,
    ip: &str,
    proxycheck: &str,
    ipapi: &str,
    cancel: Option<&AtomicBool>,
) -> ExitIpDetails {
    let Ok(address) = ip.trim().parse::<std::net::IpAddr>() else {
        return ExitIpDetails::default();
    };
    let Ok(agent) = exit_ip_agent(proxy, timeout, cancel.is_some()) else {
        return ExitIpDetails::default();
    };
    let fetch = |url: String| -> Option<String> {
        if cancel.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return None;
        }
        let response = agent.get(&url).set("User-Agent", "Billow").call().ok()?;
        let mut body = String::new();
        response.into_reader().take(64 * 1024).read_to_string(&mut body).ok()?;
        Some(body)
    };
    let primary = fetch(format!("{proxycheck}{address}?vpn=1&asn=1&risk=1"))
        .map(|body| exit_ip_details_from_proxycheck(&body, &address.to_string()))
        .unwrap_or_default();
    if has_details(&primary) {
        return primary;
    }
    fetch(format!("{ipapi}?q={address}"))
        .map(|body| exit_ip_details_from_body(&body))
        .unwrap_or_default()
}

fn json_text(value: &serde_json::Value, key: &str) -> Option<String> {
    value
        .get(key)?
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

fn json_first(value: &serde_json::Value, keys: &[&str]) -> String {
    keys.iter().find_map(|key| json_text(value, key)).unwrap_or_default()
}

/// Map one service's JSON body onto the fields the UI shows. Field names differ
/// between the services, so the mapping is chosen by the service label.
pub fn exit_ip_from_body(service: &str, body: &str, time_ms: u64) -> Result<ExitIp, String> {
    let value: serde_json::Value = serde_json::from_str(body)
        .map_err(|_| crate::i18n::tr(crate::i18n::Key::ExitIpBadResponse).to_string())?;
    let Some(ip) = json_text(&value, "ip") else {
        return Err(crate::i18n::tr(crate::i18n::Key::ExitIpBadResponse).to_string());
    };
    let (region, isp) = if service == "ipinfo.io" {
        (
            json_first(&value, &["country_name", "country"]),
            json_first(&value, &["org", "asn_organization", "isp"]),
        )
    } else {
        // ip.sb / geoip: `country` is the display name and `isp` the operator.
        (
            json_first(&value, &["country", "country_name", "country_code"]),
            json_first(&value, &["isp", "organization", "asn_organization"]),
        )
    };
    Ok(ExitIp { ip, region, isp, service: service.to_string(), time_ms, ..Default::default() })
}

fn exit_ip_agent(proxy: &str, timeout: Duration, cancellable: bool) -> Result<ureq::Agent, String> {
    let proxy = ureq::Proxy::new(proxy).map_err(|err| {
        crate::i18n::tr_args(
            crate::i18n::Key::ExitIpRequestFailed,
            &[("reason", &err.to_string())],
        )
    })?;
    Ok(ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_millis(1500).min(timeout))
        .timeout(timeout)
        // Automatic redirects would bypass the cancellation check before a new request.
        .redirects(if cancellable { 0 } else { 2 })
        .try_proxy_from_env(false)
        .proxy(proxy)
        .build())
}

fn exit_ip_transport_error(transport: &ureq::Transport) -> String {
    if transport_timed_out(transport) {
        crate::i18n::tr(crate::i18n::Key::ExitIpTimeout).to_string()
    } else {
        crate::i18n::tr_args(
            crate::i18n::Key::ExitIpRequestFailed,
            &[("reason", &transport.to_string())],
        )
    }
}

/// Query the exit IP through the local mixed port, trying each service until one
/// answers. Every failure is reported as UI text; the caller keeps the previous
/// result (R40).
pub fn query_exit_ip(proxy: &str, timeout: Duration) -> Result<ExitIp, String> {
    query_exit_ip_via(proxy, timeout, &EXIT_IP_SOURCES, None)
}

pub fn query_exit_ip_via(
    proxy: &str,
    timeout: Duration,
    sources: &[ExitIpSource],
    cancel: Option<&AtomicBool>,
) -> Result<ExitIp, String> {
    let agent = exit_ip_agent(proxy, timeout, cancel.is_some())?;
    let mut last = crate::i18n::tr(crate::i18n::Key::ExitIpBadResponse).to_string();
    for source in sources {
        if cancel.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            break;
        }
        match agent.get(source.url).set("User-Agent", "Billow").call() {
            Ok(response) => {
                let mut body = String::new();
                if response.into_reader().take(64 * 1024).read_to_string(&mut body).is_err() {
                    last = crate::i18n::tr(crate::i18n::Key::ExitIpBadResponse).to_string();
                    continue;
                }
                match exit_ip_from_body(source.name, &body, now_ms()) {
                    Ok(result) => return Ok(result),
                    Err(message) => last = message,
                }
            }
            Err(ureq::Error::Status(code, _)) => {
                last = crate::i18n::tr_args(
                    crate::i18n::Key::ExitIpRequestFailed,
                    &[("reason", &format!("HTTP {code}"))],
                );
            }
            Err(ureq::Error::Transport(transport)) => last = exit_ip_transport_error(&transport),
        }
    }
    Err(last)
}

/// Blocking reads may finish after cancellation. Neither a fallback nor an optional
/// detail lookup may start afterwards, and a late response is never published.
pub fn cancellable_exit_ip(
    proxy: &str,
    details: bool,
    cancel: &AtomicBool,
) -> Result<Option<ExitIp>, String> {
    cancellable_exit_ip_via(proxy, details, cancel, &EXIT_IP_SOURCES)
}

fn cancellable_exit_ip_via(
    proxy: &str,
    details: bool,
    cancel: &AtomicBool,
    sources: &[ExitIpSource],
) -> Result<Option<ExitIp>, String> {
    let result = query_exit_ip_via(proxy, Duration::from_secs(8), sources, Some(cancel));
    if cancel.load(Ordering::SeqCst) {
        return Ok(None);
    }
    let mut exit = result?;
    if details {
        let extra = query_exit_ip_details_from(
            proxy, Duration::from_millis(2500), &exit.ip, PROXYCHECK_URL, IPAPI_IS_URL, Some(cancel),
        );
        apply_exit_ip_details(&mut exit, extra);
    }
    Ok((!cancel.load(Ordering::SeqCst)).then_some(exit))
}

/// Resolves `name` through the kernel's live DNS config with `GET /dns/query`.
/// Every failure lands in `error` so the dialog can show it beside the query.
pub fn dns_query(endpoint: Option<&ControllerEndpoint>, name: &str, qtype: &str, timeout: Duration) -> DnsQueryResult {
    let mut result = DnsQueryResult { name: name.trim().to_string(), qtype: qtype.trim().to_string(), ..Default::default() };
    let Some(clean_name) = normalize_dns_name(name) else {
        result.error = Some(DNS_INVALID_NAME.to_string());
        return result;
    };
    result.name = clean_name.clone();
    let Some(clean_type) = normalize_dns_type(qtype) else {
        result.error = Some("不支持的记录类型".to_string());
        return result;
    };
    result.qtype = clean_type.to_string();
    let Some(endpoint) = endpoint.filter(|endpoint| loopback(&endpoint.host) && endpoint.port != 0) else {
        result.error = Some("内核没有运行".to_string());
        return result;
    };
    let url = format!("http://{}:{}/dns/query?name={}&type={clean_type}", endpoint.host, endpoint.port, encode_path(&clean_name));
    let agent = controller_agent(timeout);
    let started = Instant::now();
    let response = authorize(agent.get(&url), endpoint).timeout(timeout).call();
    let body = response.map_err(dns_query_error).and_then(|response| {
        let mut body = String::new();
        response.into_reader().take(4_000_000).read_to_string(&mut body)
            .map(|_| body).map_err(|_| "内核没有响应".to_string())
    });
    result.elapsed_ms = started.elapsed().as_millis() as u64;
    match body.and_then(|body| dns_result_from_body(&body)) {
        Ok((status, answers)) => {
            result.status = Some(status);
            if status != 0 {
                result.error = Some(format!("没有找到记录（{}）", dns_rcode_name(status)));
            } else if answers.is_empty() {
                result.error = Some(format!("没有找到 {clean_type} 记录"));
            }
            result.answers = answers;
        }
        Err(message) => result.error = Some(message),
    }
    result
}

static DNS_TX_ID: AtomicU16 = AtomicU16::new(1);

/// Returns `true` for standard Clash/Mihomo FakeIP ranges (`198.18.0.0/15`,
/// `fc00::/18`, and `fdfe:dcba:9876::/64`).
pub fn is_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 198 && (b == 18 || b == 19)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            // fc00::/18 (0xfc00..=0xfc00, second segment top 2 bits == 0)
            (segs[0] == 0xfc00 && (segs[1] & 0xc000) == 0)
                // Clash/Mihomo default IPv6 fake-ip-range6: fdfe:dcba:9876::/64
                || (segs[0] == 0xfdfe && segs[1] == 0xdcba && segs[2] == 0x9876 && segs[3] == 0)
        }
    }
}

fn dns_type_code(qtype: &str) -> Option<u16> {
    match qtype.trim().to_ascii_uppercase().as_str() {
        "A" => Some(1),
        "NS" => Some(2),
        "CNAME" => Some(5),
        "SOA" => Some(6),
        "PTR" => Some(12),
        "MX" => Some(15),
        "TXT" => Some(16),
        "AAAA" => Some(28),
        "SRV" => Some(33),
        "SVCB" => Some(64),
        "HTTPS" => Some(65),
        _ => None,
    }
}

pub(crate) fn encode_dns_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    for label in name.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(DNS_INVALID_NAME.to_string());
        }
        buf.push(bytes.len() as u8);
        buf.extend_from_slice(bytes);
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(buf)
}

fn read_dns_name(packet: &[u8], start: usize) -> Result<(String, usize), String> {
    let mut labels = Vec::new();
    let mut offset = start;
    let mut jumped = false;
    let mut next_offset = start;
    let mut hops = 0usize;

    loop {
        if offset >= packet.len() {
            return Err("DNS 响应报文截断".to_string());
        }
        let len = packet[offset];
        if len == 0 {
            if !jumped {
                next_offset = offset + 1;
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if offset + 1 >= packet.len() {
                return Err("DNS 响应指针截断".to_string());
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (packet[offset + 1] as usize);
            if !jumped {
                next_offset = offset + 2;
                jumped = true;
            }
            hops += 1;
            if hops > 32 || ptr >= packet.len() {
                return Err("DNS 响应指针无效".to_string());
            }
            offset = ptr;
            continue;
        }
        if (len & 0xc0) != 0 {
            return Err("DNS 响应标签无效".to_string());
        }
        let end = offset + 1 + (len as usize);
        if end > packet.len() {
            return Err("DNS 响应标签截断".to_string());
        }
        labels.push(String::from_utf8_lossy(&packet[offset + 1..end]).into_owned());
        offset = end;
        if !jumped {
            next_offset = offset;
        }
    }

    Ok((labels.join("."), next_offset))
}

pub(crate) fn decode_dns_response(
    packet: &[u8],
    expected_id: Option<u16>,
) -> Result<(u64, Vec<DnsAnswer>), String> {
    if packet.len() < 12 {
        return Err("DNS 响应过短".to_string());
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    if let Some(expected) = expected_id {
        if id != expected {
            return Err("DNS 响应事务 ID 不匹配".to_string());
        }
    }
    if (packet[2] & 0x80) == 0 {
        return Err("DNS 报文不是响应".to_string());
    }
    let rcode = u64::from(packet[3] & 0x0f);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, next) = read_dns_name(packet, pos)?;
        if next + 4 > packet.len() {
            return Err("DNS 问题段截断".to_string());
        }
        pos = next + 4;
    }

    let mut answers = Vec::with_capacity(usize::from(ancount).min(64));
    for _ in 0..ancount {
        let (_, next) = read_dns_name(packet, pos)?;
        if next + 10 > packet.len() {
            return Err("DNS 应答段截断".to_string());
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let ttl = u32::from_be_bytes([
            packet[next + 4],
            packet[next + 5],
            packet[next + 6],
            packet[next + 7],
        ]);
        let rdlen = usize::from(u16::from_be_bytes([packet[next + 8], packet[next + 9]]));
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > packet.len() {
            return Err("DNS 记录数据截断".to_string());
        }
        let rdata = &packet[rdata_start..rdata_end];
        let value = match rtype {
            1 if rdlen == 4 => Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string(),
            28 if rdlen == 16 => {
                let raw: [u8; 16] = rdata.try_into().unwrap();
                Ipv6Addr::from(raw).to_string()
            }
            2 | 5 | 12 => read_dns_name(packet, rdata_start)
                .map(|(name, _)| name)
                .unwrap_or_default(),
            15 if rdlen >= 3 => {
                let pref = u16::from_be_bytes([rdata[0], rdata[1]]);
                let exchange = read_dns_name(packet, rdata_start + 2)
                    .map(|(name, _)| name)
                    .unwrap_or_default();
                format!("{pref} {exchange}")
            }
            16 => {
                let mut parts = Vec::new();
                let mut i = 0;
                while i < rdata.len() {
                    let slen = usize::from(rdata[i]);
                    i += 1;
                    let end = (i + slen).min(rdata.len());
                    parts.push(String::from_utf8_lossy(&rdata[i..end]).into_owned());
                    i = end;
                }
                parts.join("")
            }
            33 if rdlen >= 7 => {
                let prio = u16::from_be_bytes([rdata[0], rdata[1]]);
                let weight = u16::from_be_bytes([rdata[2], rdata[3]]);
                let port = u16::from_be_bytes([rdata[4], rdata[5]]);
                let target = read_dns_name(packet, rdata_start + 6)
                    .map(|(name, _)| name)
                    .unwrap_or_default();
                format!("{prio} {weight} {port} {target}")
            }
            _ => rdata
                .iter()
                .take(64)
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
        };
        if !value.is_empty() {
            answers.push(DnsAnswer {
                kind: dns_type_name(u64::from(rtype)),
                value: clean_token(&value, 1000),
                ttl: u64::from(ttl),
            });
        }
        pos = rdata_end;
    }

    Ok((rcode, answers))
}

fn dns_query_udp_raw(
    server: SocketAddr,
    clean_name: &str,
    clean_type: &str,
    timeout: Duration,
) -> DnsQueryResult {
    let mut result = DnsQueryResult {
        name: clean_name.to_string(),
        qtype: clean_type.to_string(),
        ..Default::default()
    };
    let Some(qtype_code) = dns_type_code(clean_type) else {
        result.error = Some("不支持的记录类型".to_string());
        return result;
    };
    let id = DNS_TX_ID.fetch_add(1, Ordering::Relaxed);
    let packet = match encode_dns_query(id, clean_name, qtype_code) {
        Ok(p) => p,
        Err(err) => {
            result.error = Some(err);
            return result;
        }
    };
    let bind_addr = if server.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let started = Instant::now();
    let socket = match UdpSocket::bind(bind_addr) {
        Ok(s) => s,
        Err(_) => {
            result.error = Some("直连 DNS 套接字创建失败".to_string());
            return result;
        }
    };
    let _ = socket.set_read_timeout(Some(timeout));
    let _ = socket.set_write_timeout(Some(timeout));
    if socket.send_to(&packet, server).is_err() {
        result.elapsed_ms = started.elapsed().as_millis() as u64;
        result.error = Some("直连 DNS 发送失败".to_string());
        return result;
    }
    let mut buf = [0u8; 4096];
    let recv_len = match socket.recv_from(&mut buf) {
        Ok((len, _)) => len,
        Err(err) => {
            result.elapsed_ms = started.elapsed().as_millis() as u64;
            result.error = Some(
                if matches!(err.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) {
                    "直连 DNS 查询超时".to_string()
                } else {
                    "直连 DNS 无响应".to_string()
                },
            );
            return result;
        }
    };
    result.elapsed_ms = started.elapsed().as_millis() as u64;
    match decode_dns_response(&buf[..recv_len], Some(id)) {
        Ok((status, answers)) => {
            result.status = Some(status);
            if status != 0 {
                result.error = Some(format!("没有找到记录（{}）", dns_rcode_name(status)));
            } else if answers.is_empty() {
                result.error = Some(format!("没有找到 {clean_type} 记录"));
            }
            result.answers = answers;
        }
        Err(err) => result.error = Some(err),
    }
    result
}

fn dns_query_doh_raw(
    doh_url: &str,
    clean_name: &str,
    clean_type: &str,
    timeout: Duration,
) -> DnsQueryResult {
    let mut result = DnsQueryResult {
        name: clean_name.to_string(),
        qtype: clean_type.to_string(),
        ..Default::default()
    };
    let Some(qtype_code) = dns_type_code(clean_type) else {
        result.error = Some("不支持的记录类型".to_string());
        return result;
    };
    let packet = match encode_dns_query(0, clean_name, qtype_code) {
        Ok(p) => p,
        Err(err) => {
            result.error = Some(err);
            return result;
        }
    };
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_millis(1500).min(timeout))
        .timeout(timeout)
        .redirects(0)
        .try_proxy_from_env(false)
        .build();
    let started = Instant::now();
    let response = agent
        .post(doh_url)
        .set("Content-Type", "application/dns-message")
        .set("Accept", "application/dns-message")
        .send_bytes(&packet);
    let body = match response {
        Ok(resp) => {
            let mut bytes = Vec::new();
            match resp.into_reader().take(65_536).read_to_end(&mut bytes) {
                Ok(_) => Ok(bytes),
                Err(_) => Err("直连 DoH 响应读取失败".to_string()),
            }
        }
        Err(err) => Err(dns_query_error(err)),
    };
    result.elapsed_ms = started.elapsed().as_millis() as u64;
    match body.and_then(|bytes| decode_dns_response(&bytes, None)) {
        Ok((status, answers)) => {
            result.status = Some(status);
            if status != 0 {
                result.error = Some(format!("没有找到记录（{}）", dns_rcode_name(status)));
            } else if answers.is_empty() {
                result.error = Some(format!("没有找到 {clean_type} 记录"));
            }
            result.answers = answers;
        }
        Err(err) => result.error = Some(err),
    }
    result
}

fn parse_direct_udp_server(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Some(sa);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    None
}

fn system_direct_dns_servers() -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    #[cfg(unix)]
    if let Ok(text) = fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if let Some(rest) = line.strip_prefix("nameserver") {
                if let Some(ip) = rest.split_whitespace().next().and_then(|s| s.parse::<IpAddr>().ok()) {
                    if !ip.is_loopback() && !ip.is_unspecified() && !is_fake_ip(ip) {
                        let sa = SocketAddr::new(ip, 53);
                        if !servers.contains(&sa) {
                            servers.push(sa);
                        }
                    }
                }
            }
        }
    }
    for fallback in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
    ] {
        if !servers.contains(&fallback) {
            servers.push(fallback);
        }
    }
    servers
}

/// Resolves `name` directly via UDP or DoH (explicitly bypassing any system/app proxy).
/// Accepts an optional `server` (`ip`, `ip:port`, or an HTTP(S) DNS endpoint).
pub fn dns_query_direct(
    name: &str,
    qtype: &str,
    server: Option<&str>,
    timeout: Duration,
) -> DnsQueryResult {
    dns_query_direct_with_label(name, qtype, server, timeout).0
}

fn dns_query_direct_with_label(
    name: &str,
    qtype: &str,
    server: Option<&str>,
    timeout: Duration,
) -> (DnsQueryResult, String) {
    let mut result = DnsQueryResult {
        name: name.trim().to_string(),
        qtype: qtype.trim().to_string(),
        ..Default::default()
    };
    let Some(clean_name) = normalize_dns_name(name) else {
        result.error = Some(DNS_INVALID_NAME.to_string());
        return (result, String::new());
    };
    result.name = clean_name.clone();
    let Some(clean_type) = normalize_dns_type(qtype) else {
        result.error = Some("不支持的记录类型".to_string());
        return (result, String::new());
    };
    result.qtype = clean_type.to_string();

    if let Some(custom) = server.map(str::trim).filter(|s| !s.is_empty()) {
        if crate::http_url::parse(custom).is_some() {
            return (
                dns_query_doh_raw(custom, &clean_name, clean_type, timeout),
                custom.to_string(),
            );
        }
        if let Some(sa) = parse_direct_udp_server(custom) {
            return (
                dns_query_udp_raw(sa, &clean_name, clean_type, timeout),
                sa.to_string(),
            );
        }
        result.error = Some("直连 DNS 服务器地址无效".to_string());
        return (result, custom.to_string());
    }

    let servers = system_direct_dns_servers();
    let per_try = (timeout / 2).max(Duration::from_millis(800)).min(timeout);
    let mut last_result = result;
    let mut last_label = String::new();
    for sa in servers.into_iter().take(3) {
        let label = sa.to_string();
        let attempt = dns_query_udp_raw(sa, &clean_name, clean_type, per_try);
        if attempt.status.is_some() {
            return (attempt, label);
        }
        last_result = attempt;
        last_label = label;
    }
    (last_result, last_label)
}

#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct DnsCompareResult {
    pub name: String,
    pub qtype: String,
    pub direct: DnsQueryResult,
    pub proxy: DnsQueryResult,
    pub direct_server: String,
    pub differs: bool,
    pub fake_ip_detected: bool,
}

/// Runs direct (proxy-bypassing) and proxy/kernel DNS queries in parallel and
/// computes comparison flags (`differs`, `fake_ip_detected`).
#[cfg_attr(not(test), allow(dead_code))]
pub fn dns_compare_query(
    endpoint: Option<&ControllerEndpoint>,
    name: &str,
    qtype: &str,
    direct_server: Option<&str>,
    timeout: Duration,
) -> DnsCompareResult {
    let ((direct, direct_server_label), proxy) = std::thread::scope(|scope| {
        let direct_handle =
            scope.spawn(|| dns_query_direct_with_label(name, qtype, direct_server, timeout));
        let proxy_res = dns_query(endpoint, name, qtype, timeout);
        let direct_res = direct_handle.join().unwrap_or_else(|_| {
            (
                DnsQueryResult {
                    name: name.trim().to_string(),
                    qtype: qtype.trim().to_string(),
                    error: Some("直连 DNS 查询失败".to_string()),
                    ..Default::default()
                },
                String::new(),
            )
        });
        (direct_res, proxy_res)
    });
    dns_compare_query_with(direct, proxy, direct_server_label)
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn dns_compare_query_with(
    direct: DnsQueryResult,
    proxy: DnsQueryResult,
    direct_server: String,
) -> DnsCompareResult {
    let fake_ip_detected = proxy
        .answers
        .iter()
        .filter_map(|ans| ans.value.trim().parse::<IpAddr>().ok())
        .any(is_fake_ip);

    let direct_set: BTreeSet<String> = direct
        .answers
        .iter()
        .map(|a| format!("{}|{}", a.kind.to_ascii_uppercase(), a.value.trim().to_ascii_lowercase()))
        .collect();
    let proxy_set: BTreeSet<String> = proxy
        .answers
        .iter()
        .map(|a| format!("{}|{}", a.kind.to_ascii_uppercase(), a.value.trim().to_ascii_lowercase()))
        .collect();
    let differs = fake_ip_detected
        || direct.error.is_some() != proxy.error.is_some()
        || direct_set != proxy_set;

    let name = if !proxy.name.is_empty() {
        proxy.name.clone()
    } else {
        direct.name.clone()
    };
    let qtype = if !proxy.qtype.is_empty() {
        proxy.qtype.clone()
    } else {
        direct.qtype.clone()
    };

    DnsCompareResult {
        name,
        qtype,
        direct,
        proxy,
        direct_server,
        differs,
        fake_ip_detected,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct ProviderView {
    pub name: String,
    /// `proxy` or `rule`.
    pub kind: String,
    /// HTTP, File or Inline.
    pub vehicle: String,
    /// Rule providers: domain, ipcidr or classical.
    pub behavior: String,
    pub format: String,
    pub count: u64,
    pub updated_at: String,
    pub used: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<u64>,
}

pub(crate) fn controller_get(endpoint: &ControllerEndpoint, path: &str) -> Result<serde_json::Value, String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return Err("内核没有运行".to_string());
    }
    let url = format!("http://{}:{}{path}", endpoint.host, endpoint.port);
    let agent = controller_agent(Duration::from_millis(3000));
    let response = authorize(agent.get(&url), endpoint)
        .call()
        .map_err(|_| "内核没有响应".to_string())?;
    let mut body = String::new();
    response
        .into_reader()
        .take(16_000_000)
        .read_to_string(&mut body)
        .map_err(|_| "内核没有响应".to_string())?;
    serde_json::from_str(&body).map_err(|_| "内核没有响应".to_string())
}

pub fn providers_from_values(proxies: &serde_json::Value, rules: &serde_json::Value) -> Vec<ProviderView> {
    let mut out = Vec::new();
    if let Some(map) = proxies.get("providers").and_then(serde_json::Value::as_object) {
        for (name, item) in map {
            let vehicle = item.get("vehicleType").and_then(serde_json::Value::as_str).unwrap_or("");
            // `default` and group-backed providers are the profile's own inline proxies.
            if vehicle.eq_ignore_ascii_case("compatible") || name == "default" {
                continue;
            }
            let info = item.get("subscriptionInfo");
            let field = |key: &str| info.and_then(|info| json_u64(info.get(key)));
            let used = match (field("Upload"), field("Download")) {
                (Some(up), Some(down)) => Some(up.saturating_add(down)),
                _ => None,
            };
            out.push(ProviderView {
                name: clean_token(name, 200),
                kind: "proxy".to_string(),
                vehicle: clean_token(vehicle, 20),
                behavior: String::new(),
                format: String::new(),
                count: item
                    .get("proxies")
                    .and_then(serde_json::Value::as_array)
                    .map(|list| list.len() as u64)
                    .unwrap_or(0),
                updated_at: clean_token(item.get("updatedAt").and_then(serde_json::Value::as_str).unwrap_or(""), 60),
                used,
                total: field("Total").filter(|total| *total > 0),
                expire: field("Expire").filter(|expire| *expire > 0),
            });
        }
    }
    if let Some(map) = rules.get("providers").and_then(serde_json::Value::as_object) {
        for (name, item) in map {
            let text = |key: &str| clean_token(item.get(key).and_then(serde_json::Value::as_str).unwrap_or(""), 60);
            out.push(ProviderView {
                name: clean_token(name, 200),
                kind: "rule".to_string(),
                vehicle: text("vehicleType"),
                behavior: text("behavior"),
                format: text("format"),
                count: json_u64(item.get("ruleCount")).unwrap_or(0),
                updated_at: text("updatedAt"),
                used: None,
                total: None,
                expire: None,
            });
        }
    }
    out.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.name.cmp(&b.name)));
    out
}

pub fn fetch_providers(endpoint: &ControllerEndpoint) -> Result<Vec<ProviderView>, String> {
    let proxies = controller_get(endpoint, "/providers/proxies")?;
    let rules = controller_get(endpoint, "/providers/rules").unwrap_or(serde_json::Value::Null);
    Ok(providers_from_values(&proxies, &rules))
}

/// `action`: `update` re-downloads the provider; `healthcheck` re-tests a proxy provider.
pub fn provider_action(
    endpoint: &ControllerEndpoint,
    kind: &str,
    name: &str,
    action: &str,
) -> Result<(), String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return Err("内核没有运行".to_string());
    }
    let segment = encode_path(name);
    let base = if kind == "rule" { "rules" } else { "proxies" };
    let url = format!("http://{}:{}/providers/{base}/{segment}", endpoint.host, endpoint.port);
    let agent = controller_agent(Duration::from_secs(25));
    let result = match action {
        "healthcheck" if kind != "rule" => authorize(agent.get(&format!("{url}/healthcheck")), endpoint).call(),
        _ => authorize(agent.put(&url), endpoint).send_string(""),
    };
    result.map(|_| ()).map_err(|err| {
        let fallback = if action == "healthcheck" { "健康检查失败" } else { "资源没有更新" };
        match err {
            ureq::Error::Status(code, response) => {
                let mut body = String::new();
                let _ = response.into_reader().take(2048).read_to_string(&mut body);
                let detail = serde_json::from_str::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|json| json.get("message")?.as_str().map(str::trim).map(str::to_string))
                    .filter(|msg| !msg.is_empty());
                match detail {
                    Some(msg) => format!("{fallback}：{msg}"),
                    None => format!("{fallback}（HTTP {code}）"),
                }
            }
            ureq::Error::Transport(transport)
                if transport.to_string().to_ascii_lowercase().contains("timed out") =>
            {
                format!("{fallback}（请求超时）")
            }
            _ => fallback.to_string(),
        }
    })
}

/// Re-downloads GeoIP / GeoSite / MMDB / ASN databases named in the profile.
/// Calls `/configs/geo` first and only falls back to `/upgrade/geo` when the
/// kernel does not expose `/configs/geo` (404/405), avoiding duplicate 120s
/// downloads when the upstream source fails.
#[cfg_attr(not(test), allow(dead_code))]
pub fn upgrade_geo(endpoint: &ControllerEndpoint) -> Result<(), String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return Err("内核没有运行".to_string());
    }
    let agent = controller_agent(Duration::from_secs(120));
    let mut last_detail: Option<String> = None;
    let mut timed_out = false;
    for path in ["/configs/geo", "/upgrade/geo"] {
        let url = format!("http://{}:{}{path}", endpoint.host, endpoint.port);
        match authorize(agent.post(&url), endpoint)
            .set("Content-Type", "application/json")
            .send_string("{}")
        {
            Ok(_) => return Ok(()),
            Err(ureq::Error::Status(code, response)) => {
                let body = response.into_string().unwrap_or_default();
                let message = serde_json::from_str::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|json| json.get("message").and_then(|v| v.as_str()).map(str::to_string))
                    .unwrap_or_else(|| body.trim().to_string());
                if !message.is_empty() {
                    last_detail = Some(message);
                }
                if code != 404 && code != 405 {
                    break;
                }
            }
            Err(ureq::Error::Transport(transport)) => {
                timed_out = true;
                last_detail = Some(transport.to_string());
                break;
            }
        }
    }
    Err(format_geo_upgrade_error(last_detail.as_deref(), timed_out))
}

fn format_geo_upgrade_error(detail: Option<&str>, timed_out: bool) -> String {
    let text = detail.map(str::trim).filter(|s| !s.is_empty());
    let lower = text.unwrap_or_default().to_ascii_lowercase();
    let network_blocked = timed_out
        || [
            "timeout",
            "timed out",
            "deadline",
            "eof",
            "reset",
            "refused",
            "connect",
            "tls",
            "handshake",
            "github",
            "raw.githubusercontent",
        ]
        .iter()
        .any(|needle| lower.contains(needle));
    if network_blocked {
        return "GEO 数据库下载超时或连接受阻，可切换下载源为「jsDelivr 加速」后重试".to_string();
    }
    if let Some(msg) = text {
        let concise: String = msg.chars().take(96).collect();
        return format!("GEO 数据库更新失败：{concise}");
    }
    "GEO 数据库没有更新，请检查网络或切换下载源后重试".to_string()
}

pub(crate) fn encode_path(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Cross-platform network/sleep recovery event dispatched to the active kernel
/// controller (R4, desktop Sidecar & mobile).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkRecoveryEvent {
    Dns,
    Changed,
    Offline,
    Resume,
    Sleep,
}

impl NetworkRecoveryEvent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Changed => "changed",
            Self::Offline => "offline",
            Self::Resume => "resume",
            Self::Sleep => "sleep",
        }
    }
}

#[cfg(any(target_os = "android", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AndroidRecovery { Check, Dns, Route, Offline, Resume, Sleep }

pub fn controller_responds(endpoint: &ControllerEndpoint) -> bool {
    if !loopback(&endpoint.host) || endpoint.port == 0 { return false; }
    let url = format!("http://{}:{}/version", endpoint.host, endpoint.port);
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_millis(1000))
        .timeout_read(Duration::from_millis(2500))
        .timeout_write(Duration::from_millis(1000))
        .redirects(0)
        .try_proxy_from_env(false)
        .build();
    authorize(agent.get(&url), endpoint).call().is_ok()
}

/// Dispatches a network/sleep recovery signal to the running kernel controller.
///
/// For Billow Rust kernels, posts to `/network/{dns|changed|offline|resume|sleep}`
/// and falls back when the controller replies `404`/`405`. For Mihomo (or older
/// kernels without `/network/*`), `Changed` and `Resume` close active connections
/// and flush DNS cache to shorten post-wake/post-roam stalls (R4).
pub fn dispatch_network_recovery(
    endpoint: &ControllerEndpoint,
    event: NetworkRecoveryEvent,
    rust: bool,
    id: Option<u64>,
    instance: Option<&str>,
) -> bool {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return false;
    }
    if rust {
        let url = format!("http://{}:{}/network/{}", endpoint.host, endpoint.port, event.as_str());
        let mut request = authorize(controller_agent(Duration::from_millis(1500)).post(&url), endpoint);
        if let Some(id) = id {
            request = request.set("X-Billow-Network-Event", &id.to_string());
        }
        if let Some(instance) = instance {
            request = request.set("X-Billow-Instance", instance);
        }
        match request.call() {
            Ok(response) => return response.status() == 204,
            Err(ureq::Error::Status(404 | 405, _)) => {}
            Err(_) => return false,
        }
    }
    match event {
        NetworkRecoveryEvent::Sleep => true,
        NetworkRecoveryEvent::Offline => controller_responds(endpoint),
        NetworkRecoveryEvent::Dns => {
            flush_cache(endpoint, "dns").is_ok() || controller_responds(endpoint)
        }
        NetworkRecoveryEvent::Changed | NetworkRecoveryEvent::Resume => {
            let closed = close_connections(endpoint, None).is_ok();
            let flushed = flush_cache(endpoint, "dns").is_ok();
            closed || flushed || controller_responds(endpoint)
        }
    }
}

#[cfg(test)]
pub fn android_controller_ready(endpoint: &ControllerEndpoint, change: AndroidRecovery, rust: bool) -> bool {
    android_event_acknowledged(endpoint, change, rust, None, None)
}

#[cfg(any(target_os = "android", test))]
pub fn android_event_acknowledged(
    endpoint: &ControllerEndpoint, change: AndroidRecovery, rust: bool,
    id: Option<u64>, instance: Option<&str>,
) -> bool {
    if rust && !matches!(change, AndroidRecovery::Check) {
        if !loopback(&endpoint.host) || endpoint.port == 0 { return false; }
        let event = match change {
            AndroidRecovery::Offline => NetworkRecoveryEvent::Offline,
            AndroidRecovery::Dns => NetworkRecoveryEvent::Dns,
            AndroidRecovery::Route => NetworkRecoveryEvent::Changed,
            AndroidRecovery::Resume => NetworkRecoveryEvent::Resume,
            AndroidRecovery::Sleep => NetworkRecoveryEvent::Sleep,
            AndroidRecovery::Check => unreachable!(),
        };
        let url = format!("http://{}:{}/network/{}", endpoint.host, endpoint.port, event.as_str());
        let mut request = authorize(controller_agent(Duration::from_millis(1500)).post(&url), endpoint);
        if let Some(id) = id { request = request.set("X-Billow-Network-Event", &id.to_string()); }
        if let Some(instance) = instance { request = request.set("X-Billow-Instance", instance); }
        match request.call() {
            Ok(response) => return response.status() == 204,
            Err(ureq::Error::Status(404 | 405, _)) => {}
            // A live /version, connection close or DNS flush cannot acknowledge this event.
            Err(_) => return false,
        }
    }
    // Older kernels keep the original controller recovery contract.
    if matches!(change, AndroidRecovery::Sleep) { return true; }
    if matches!(change, AndroidRecovery::Offline | AndroidRecovery::Resume) {
        return controller_responds(endpoint);
    }
    if matches!(change, AndroidRecovery::Check) {
        return controller_responds(endpoint);
    }
    let closed = matches!(change, AndroidRecovery::Route) && close_connections(endpoint, None).is_ok();
    flush_cache(endpoint, "dns").is_ok() || closed || controller_responds(endpoint)
}

/// Ask the exact managed child to finish its local cache transaction before
/// Windows terminates it or a mobile supervisor replaces its descriptor.
pub(crate) fn checkpoint_smart_cache(
    endpoint: &ControllerEndpoint, profile: &str, instance: &str,
) -> Result<(), String> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    if !loopback(&endpoint.host) || endpoint.port == 0 || endpoint.secret.is_empty() {
        return Err("Smart 历史未保存：本地控制器缺少认证连接".into());
    }
    let budget = Duration::from_millis(1200);
    let url = format!("http://{}:{}/cache/smart/checkpoint", endpoint.host, endpoint.port);
    let request = authorize(controller_agent(budget).post(&url), endpoint)
        .timeout(budget)
        .set("X-Billow-Smart-Profile", &URL_SAFE_NO_PAD.encode(profile))
        .set("X-Billow-Instance", instance);
    match request.call() {
        Ok(response) if response.status() == 204 => Ok(()),
        Err(ureq::Error::Status(404 | 405, _)) => Ok(()),
        Err(ureq::Error::Status(401 | 403, _)) => Err("Smart 历史未保存：控制器认证失败".into()),
        Err(ureq::Error::Status(409, _)) => Err("Smart 历史未保存：运行实例或配置已切换".into()),
        Err(ureq::Error::Status(500, _)) => Err("Smart 历史未能写入磁盘".into()),
        _ => Err("Smart 历史保存未收到内核确认".into()),
    }
}

pub fn clear_smart_cache(endpoint: &ControllerEndpoint, expected_profile: Option<&str>) -> Result<(), String> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return Err("内核没有运行".to_string());
    }
    let url = format!("http://{}:{}/cache/smart", endpoint.host, endpoint.port);
    let mut request = authorize(controller_agent(Duration::from_millis(1500)).delete(&url), endpoint);
    if let Some(profile) = expected_profile {
        request = request.set("X-Billow-Smart-Profile", &URL_SAFE_NO_PAD.encode(profile));
    }
    request.call().map(|_| ()).map_err(|error| match error {
        ureq::Error::Status(404 | 405, _) => "当前内核不支持清除 Smart 历史".to_string(),
        ureq::Error::Status(409, _) => "当前配置已变更，请重新打开代理组".to_string(),
        _ => "Smart 历史清除失败".to_string(),
    })
}

pub fn flush_cache(endpoint: &ControllerEndpoint, which: &str) -> Result<(), String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return Err("内核没有运行".to_string());
    }
    if which == "smart" {
        return clear_smart_cache(endpoint, None);
    }
    let which = if which == "fakeip" { "fakeip" } else { "dns" };
    let url = format!("http://{}:{}/cache/{which}/flush", endpoint.host, endpoint.port);
    let agent = controller_agent(Duration::from_millis(1500));
    authorize(agent.post(&url), endpoint)
        .send_string("")
        .map(|_| ())
        .map_err(|_| "缓存没有清除".to_string())
}

/// Asks the kernel to reclaim memory. The full profile must enable debug
/// logging to expose `PUT /debug/gc`.
pub fn kernel_gc(endpoint: Option<&ControllerEndpoint>) -> Result<(), String> {
    let Some(endpoint) = endpoint.filter(|endpoint| loopback(&endpoint.host) && endpoint.port != 0) else {
        return Err("内核没有运行".to_string());
    };
    let url = format!("http://{}:{}/debug/gc", endpoint.host, endpoint.port);
    let agent = controller_agent(Duration::from_secs(5));
    match authorize(agent.put(&url), endpoint).send_string("") {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(404, _)) => Err("内存没有回收：日志级别为 debug 时才可用，请稍后重试".to_string()),
        Err(_) => Err("内存没有回收".to_string()),
    }
}

const MAX_RULES_BODY_BYTES: usize = 8_000_000;

fn read_rules_body(endpoint: &ControllerEndpoint) -> Result<String, String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return Err("内核没有运行".to_string());
    }
    let url = format!("http://{}:{}/rules", endpoint.host, endpoint.port);
    let agent = controller_agent(Duration::from_millis(1500));
    let response = authorize(agent.get(&url), endpoint)
        .call()
        .map_err(|_| "规则没有读取".to_string())?;
    let mut bytes = Vec::new();
    response
        .into_reader()
        .take((MAX_RULES_BODY_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "规则没有读取".to_string())?;
    if bytes.len() > MAX_RULES_BODY_BYTES {
        return Err("规则没有读取".to_string());
    }
    String::from_utf8(bytes).map_err(|_| "规则没有读取".to_string())
}

pub fn fetch_rules(endpoint: &ControllerEndpoint) -> Result<Vec<RuleView>, String> {
    let body = read_rules_body(endpoint)?;
    Ok(rules_from_body(&body))
}

/// Like `fetch_rules`, but distinguishes a valid empty rule list from a
/// truncated or malformed response so callers can treat it as evidence.
pub(crate) fn fetch_rules_strict(endpoint: &ControllerEndpoint) -> Result<Vec<RuleView>, String> {
    let body = read_rules_body(endpoint)?;
    parse_rules_body_strict(&body).ok_or_else(|| "规则没有读取".to_string())
}

pub fn rules_from_body(text: &str) -> Vec<RuleView> {
    parse_rules_body(text).unwrap_or_default()
}

fn parse_rules_body(text: &str) -> Option<Vec<RuleView>> {
    let value = serde_json::from_str::<serde_json::Value>(text).ok()?;
    let list = value.get("rules")?.as_array()?;
    Some(
        list.iter()
            .map(|item| {
                let (hit_count, last_hit) = rule_hits(item);
                RuleView {
                    kind: clean_token(item.get("type").and_then(serde_json::Value::as_str).unwrap_or(""), 60),
                    payload: clean_token(
                        item.get("payload").and_then(serde_json::Value::as_str).unwrap_or(""),
                        400,
                    ),
                    proxy: clean_token(item.get("proxy").and_then(serde_json::Value::as_str).unwrap_or(""), 200),
                    hit_count,
                    last_hit,
                }
            })
            .filter(|rule| !rule.kind.is_empty())
            .collect(),
    )
}

/// Strict counterpart used as reload evidence: every entry must be a valid
/// rule object with a non-empty type. Otherwise an empty/partial snapshot must
/// not be mistaken for the target's intentional `rules: []` configuration.
fn parse_rules_body_strict(text: &str) -> Option<Vec<RuleView>> {
    let value = serde_json::from_str::<serde_json::Value>(text).ok()?;
    let list = value.get("rules")?.as_array()?;
    let mut rules = Vec::with_capacity(list.len());
    for item in list {
        let object = item.as_object()?;
        let kind = clean_token(object.get("type")?.as_str()?, 60);
        if kind.is_empty() {
            return None;
        }
        let text_field = |key: &str, limit: usize| match object.get(key) {
            None => Some(String::new()),
            Some(value) => value.as_str().map(|text| clean_token(text, limit)),
        };
        let payload = text_field("payload", 400)?;
        let proxy = text_field("proxy", 200)?;
        let (hit_count, last_hit) = rule_hits(item);
        rules.push(RuleView { kind, payload, proxy, hit_count, last_hit });
    }
    Some(rules)
}

/// Hit statistics live under `extra` and are absent on kernels that do not track them.
fn rule_hits(item: &serde_json::Value) -> (Option<u64>, Option<String>) {
    let Some(extra) = item.get("extra") else {
        return (None, None);
    };
    let hit_count = json_u64(extra.get("hitCount"));
    let last_hit = extra
        .get("lastHit")
        .and_then(serde_json::Value::as_str)
        .map(|value| clean_token(value, 60))
        .filter(|value| !value.is_empty());
    (hit_count, last_hit)
}

pub fn parse_log_line(line: &str) -> Option<LogView> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    if line.starts_with('{')
        && let Some(view) = parse_log_json(line)
    {
        return Some(view);
    }
    if let Some(view) = parse_native_log_line(line) {
        return Some(view);
    }
    let level = field_value(line, "level")
        .as_deref()
        .and_then(normalize_level_token)
        .or_else(|| leading_level(line).and_then(normalize_level_token))?;
    let message = field_value(line, "msg").unwrap_or_else(|| line.to_string());
    let message = message.trim();
    if message.is_empty() {
        return None;
    }
    let (hint, hint_kind) = log_hint(message);
    Some(LogView {
        level: level.to_string(),
        message: message.to_string(),
        time_ms: now_ms(),
        hint,
        hint_kind,
    })
}

/// `[HH:MM:SS.mmm LEVEL target] message`, as printed by the native Rust kernel.
fn parse_native_log_line(line: &str) -> Option<LogView> {
    let rest = line.strip_prefix('[')?;
    let end = rest.find(']')?;
    let head = &rest[..end];
    let mut parts = head.split_whitespace();
    let stamp = parts.next()?;
    let clock = stamp.split(':').collect::<Vec<_>>();
    if clock.len() != 3
        || !clock[0].chars().all(|ch| ch.is_ascii_digit())
        || !clock[1].chars().all(|ch| ch.is_ascii_digit())
        || !clock[2].chars().next().is_some_and(|ch| ch.is_ascii_digit())
    {
        return None;
    }
    let level = normalize_level_token(parts.next()?)?;
    let message = rest[end + 1..].trim();
    if message.is_empty() {
        return None;
    }
    let (hint, hint_kind) = log_hint(message);
    Some(LogView {
        level: level.to_string(),
        message: message.to_string(),
        time_ms: now_ms(),
        hint,
        hint_kind,
    })
}

const CONNECTIONS_ERROR: &str = "连接没有读取";

pub fn fetch_connections_with_totals(endpoint: &ControllerEndpoint) -> ConnectionsReading {
    fetch_connections(endpoint, false)
}

pub fn fetch_connection_summary(endpoint: &ControllerEndpoint) -> ConnectionsReading {
    fetch_connections(endpoint, true)
}

fn read_connection_summary(reader: impl Read) -> Option<ConnectionsReading> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Summary {
        connection_count: Option<usize>,
        upload_total: Option<u64>,
        download_total: Option<u64>,
        connections: Option<Vec<serde::de::IgnoredAny>>,
    }

    let summary: Summary = serde_json::from_reader(reader).ok()?;
    let totals = summary.upload_total.zip(summary.download_total)
        .map(|(upload, download)| TrafficTotals { upload, download });
    Some(ConnectionsReading {
        totals,
        total: summary.connection_count.or_else(|| summary.connections.map(|rows| rows.len())).unwrap_or(0),
        ..Default::default()
    })
}

fn fetch_connections(endpoint: &ControllerEndpoint, summary: bool) -> ConnectionsReading {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return ConnectionsReading {
            error: Some(CONNECTIONS_ERROR.to_string()),
            ..Default::default()
        };
    }
    let query = if summary { "?summary=true" } else { "" };
    let url = format!("http://{}:{}/connections{query}", endpoint.host, endpoint.port);
    let agent = controller_agent(Duration::from_millis(800));
    let failure = || ConnectionsReading {
        error: Some(CONNECTIONS_ERROR.to_string()),
        ..Default::default()
    };
    let Ok(response) = authorize(agent.get(&url), endpoint).call() else {
        return failure();
    };
    let mut reader = response.into_reader().take(MAX_CONNECTIONS_BODY_BYTES);
    if summary {
        read_connection_summary(BufReader::new(reader)).unwrap_or_else(failure)
    } else {
        let mut body = String::new();
        if reader.read_to_string(&mut body).is_err() {
            return failure();
        }
        read_connections(&body)
    }
}

/// `/memory` is an NDJSON stream, with an initial zero sample. Keep the
/// subscription off the session lock; snapshots only read its latest value.
pub async fn watch_memory(
    endpoint: ControllerEndpoint,
    latest: Arc<Mutex<Option<u64>>>,
) {
    watch_metric(
        endpoint,
        "/memory",
        latest,
        Duration::from_millis(1500),
        |_, _| {},
        |text| memory_inuse(&serde_json::from_str(text).ok()?),
    )
    .await;
}

fn memory_inuse(value: &serde_json::Value) -> Option<u64> {
    ["inuse", "heapInuse", "used"]
        .iter()
        .find_map(|key| json_u64(value.get(*key)))
        .filter(|bytes| *bytes > 0)
}

/// All traffic streams include rates. Billow's summary stream adds totals and a count.
fn traffic_from_text(text: &str, observed: Instant) -> Option<TrafficRate> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Rates {
        up: u64,
        down: u64,
        up_total: Option<u64>,
        down_total: Option<u64>,
        connection_count: Option<usize>,
        elapsed_micros: Option<u64>,
        #[cfg(any(target_os = "android", test))]
        sampled_micros: Option<u64>,
    }
    if !text.trim_start().starts_with('{') {
        return None;
    }
    let rates: Rates = serde_json::from_str(text).ok()?;
    let totals = rates.up_total.zip(rates.down_total)
        .map(|(upload, download)| TrafficTotals { upload, download });
    Some(TrafficRate {
        observed,
        bytes_per_second: (rates.up, rates.down),
        totals,
        connection_count: rates.connection_count,
        #[cfg(any(target_os = "android", test))]
        android_bytes_per_second: (rates.up, rates.down),
        elapsed: rates.elapsed_micros.map(Duration::from_micros),
        #[cfg(any(target_os = "android", test))]
        sampled_at: rates.sampled_micros.map(Duration::from_micros),
    })
}

const TRAFFIC_FRESHNESS: Duration = Duration::from_secs(3);

#[derive(Clone, Copy)]
pub struct TrafficRate {
    observed: Instant,
    bytes_per_second: (u64, u64),
    totals: Option<TrafficTotals>,
    connection_count: Option<usize>,
    #[cfg(any(target_os = "android", test))]
    android_bytes_per_second: (u64, u64),
    elapsed: Option<Duration>,
    #[cfg(any(target_os = "android", test))]
    sampled_at: Option<Duration>,
}

impl TrafficRate {
    pub(crate) fn is_fresh(self, now: Instant) -> bool {
        now.duration_since(self.observed) < TRAFFIC_FRESHNESS
    }

    pub fn recent(self, now: Instant) -> Option<(u64, u64)> {
        // The initial Rust frame carries totals but has no measured rate yet.
        (self.is_fresh(now) && self.elapsed != Some(Duration::ZERO)).then_some(self.bytes_per_second)
    }

    pub fn summary(self, now: Instant) -> Option<(TrafficTotals, usize)> {
        self.is_fresh(now).then(|| self.totals.zip(self.connection_count)).flatten()
    }

    #[cfg(any(target_os = "android", test))]
    pub fn android_rate(self, now: Instant) -> Option<(u64, u64)> {
        self.recent(now)?;
        Some(self.android_bytes_per_second)
    }

    #[cfg(target_os = "android")]
    pub(crate) fn has_kernel_interval(self) -> bool {
        self.elapsed.is_some()
    }

    #[cfg(any(target_os = "android", test))]
    fn resumes_stream(self, previous: Option<Self>) -> bool {
        previous.is_none_or(|sample| !sample.is_fresh(self.observed))
    }
}

/// The widget gets a status refresh every two seconds. Keep both intervals from
/// the existing stream so an idle frame cannot hide the preceding burst.
#[cfg(any(target_os = "android", test))]
#[derive(Default)]
struct AndroidTrafficWindow {
    previous: [Option<WindowSample>; 2],
    prior_stream: Option<TrafficRate>,
}

#[cfg(any(target_os = "android", test))]
#[derive(Clone, Copy)]
struct WindowSample {
    at: Instant,
    totals: TrafficTotals,
    elapsed: Option<Duration>,
}

#[cfg(any(target_os = "android", test))]
impl AndroidTrafficWindow {
    fn observe(&mut self, mut sample: TrafficRate) -> TrafficRate {
        const MIN_WIDGET_WINDOW: Duration = Duration::from_millis(1500);
        let Some(totals) = sample.totals else {
            self.previous = [None; 2];
            self.prior_stream = None;
            return sample;
        };
        let measured = self.previous[1].and_then(|last| last.elapsed)
            .zip(sample.elapsed).map(|(last, elapsed)| last.saturating_add(elapsed));
        if sample.elapsed == Some(Duration::ZERO) || self.previous[1].is_some_and(|last| {
            let gap = sample.observed.duration_since(last.at);
            // Older controllers only provide counters and rates. Buffered
            // frames from them have no usable receive-time interval.
            (sample.elapsed.is_none() && gap < Duration::from_millis(250)) || gap >= TRAFFIC_FRESHNESS
                || totals.upload < last.totals.upload || totals.download < last.totals.download
        }) {
            self.previous = [None; 2];
        }
        if sample.elapsed.is_none_or(|elapsed| elapsed < MIN_WIDGET_WINDOW)
            && let Some(first) = self.previous[0]
        {
            let elapsed = measured.unwrap_or_else(|| sample.observed.duration_since(first.at));
            if (MIN_WIDGET_WINDOW..=TRAFFIC_FRESHNESS).contains(&elapsed) {
                let rate = |bytes: u64| (bytes as f64 / elapsed.as_secs_f64()).round() as u64;
                sample.android_bytes_per_second = (
                    rate(totals.upload - first.totals.upload),
                    rate(totals.download - first.totals.download),
                );
            }
        }
        self.previous = [self.previous[1], Some(WindowSample { at: sample.observed, totals, elapsed: sample.elapsed })];
        self.bridge_stream(&mut sample, totals);
        sample
    }

    fn bridge_stream(&mut self, sample: &mut TrafficRate, totals: TrafficTotals) {
        let Some(prior) = self.prior_stream.take() else { return };
        let Some((old_at, new_at)) = prior.sampled_at.zip(sample.sampled_at) else { return };
        let Some(elapsed) = new_at.checked_sub(old_at) else { return };
        let Some(old) = prior.totals else { return };
        let Some((upload, download)) = totals.upload.checked_sub(old.upload)
            .zip(totals.download.checked_sub(old.download)) else { return };
        if (upload == 0 && download == 0)
            || elapsed >= TRAFFIC_FRESHNESS
            || sample.observed.duration_since(prior.observed) >= TRAFFIC_FRESHNESS
        {
            return;
        }
        // A stream seed reports no rate. If the gap is too short to display
        // on its own, include those bytes in the next native interval.
        if elapsed < Duration::from_millis(250) {
            if sample.elapsed == Some(Duration::ZERO) {
                self.prior_stream = Some(prior);
            }
            return;
        }
        let per_second = |bytes| (bytes as f64 / elapsed.as_secs_f64()).round() as u64;
        let rate = (per_second(upload), per_second(download));
        sample.bytes_per_second = rate;
        sample.android_bytes_per_second = rate;
        sample.elapsed = Some(elapsed);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrafficCadence {
    Live,
    #[cfg(any(target_os = "android", test))]
    Widget,
}

/// Older controllers can ignore the requested widget interval.
pub(crate) async fn watch_traffic(
    endpoint: ControllerEndpoint,
    cadence: TrafficCadence,
    _prior_stream: Option<TrafficRate>,
    latest: Arc<Mutex<Option<TrafficRate>>>,
) {
    #[cfg(any(target_os = "android", test))]
    let mut window = AndroidTrafficWindow { prior_stream: _prior_stream, ..Default::default() };
    #[cfg(target_os = "android")]
    let mut handoff = _prior_stream;
    let (path, timeout) = match cadence {
        TrafficCadence::Live => ("/traffic?summary=true", Duration::from_millis(1500)),
        #[cfg(any(target_os = "android", test))]
        TrafficCadence::Widget => ("/traffic?summary=true&interval=2000", Duration::from_millis(2800)),
    };
    watch_metric(
        endpoint,
        path,
        latest,
        timeout,
        move |_sample: TrafficRate, _previous: Option<TrafficRate>| {
            #[cfg(target_os = "android")]
            {
                let previous = _previous.or(handoff.take());
                if _sample.resumes_stream(previous) {
                    crate::android_traffic_available();
                }
                if cadence == TrafficCadence::Widget && _sample.has_kernel_interval() {
                    crate::wake_android_status();
                }
            }
            #[cfg(target_os = "macos")]
            {
                if let Some((up, down)) = _sample.recent(Instant::now()) {
                    crate::macos_tray_speed_sample(up, down);
                }
            }
        },
        move |text| {
            let sample = traffic_from_text(text, Instant::now())?;
            #[cfg(any(target_os = "android", test))]
            let sample = window.observe(sample);
            Some(sample)
        },
    )
    .await;
}

async fn watch_metric<T: Copy>(
    endpoint: ControllerEndpoint,
    path: &str,
    latest: Arc<Mutex<Option<T>>>,
    timeout: Duration,
    mut on_sample: impl FnMut(T, Option<T>),
    mut parse: impl FnMut(&str) -> Option<T>,
) {
    watch_controller_stream(endpoint, path, timeout, |line| {
        if let Some(value) = parse(line) {
            let previous = latest.lock().unwrap_or_else(|e| e.into_inner()).replace(value);
            on_sample(value, previous);
            true
        } else { false }
    })
    .await;
}

#[cfg(any(target_os = "ios", target_os = "macos", test))]
pub async fn watch_controller_logs(
    endpoint: ControllerEndpoint,
    lines: Arc<Mutex<Option<Vec<LogView>>>>,
    level: KernelLogLevel,
) {
    let path = match level {
        KernelLogLevel::Debug => "/logs?level=debug",
        KernelLogLevel::Info => "/logs?level=info",
        KernelLogLevel::Warning => "/logs?level=warning",
        KernelLogLevel::Error => "/logs?level=error",
        KernelLogLevel::Silent => return,
    };
    watch_controller_stream(endpoint, path, Duration::from_secs(10), |line| {
        if let Some(log) = parse_log_json(line) {
            if !level.accepts(&log) { return true; }
            let mut pending = lines.lock().unwrap_or_else(|e| e.into_inner());
            push_logs(pending.get_or_insert_with(Vec::new), [log]);
            true
        } else { false }
    })
    .await;
}

async fn watch_controller_stream(
    endpoint: ControllerEndpoint,
    path: &str,
    timeout: Duration,
    mut consume: impl FnMut(&str) -> bool,
) {
    use http_body_util::{BodyExt, Empty};
    use hyper::body::Bytes;
    use hyper::header::{AUTHORIZATION, HeaderValue, USER_AGENT};
    use hyper_util::client::legacy::{Client, connect::HttpConnector};
    use hyper_util::rt::TokioExecutor;

    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return;
    }
    static CLIENT: OnceLock<Client<HttpConnector, Empty<Bytes>>> = OnceLock::new();
    let client = CLIENT.get_or_init(|| {
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(Duration::from_millis(400)));
        Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(0)
            .build(connector)
    });
    let Ok(uri) = format!("http://{}:{}{path}", endpoint.host, endpoint.port).parse::<hyper::Uri>() else {
        return;
    };
    let mut template = hyper::Request::new(Empty::new());
    *template.uri_mut() = uri;
    template.headers_mut().insert(USER_AGENT, HeaderValue::from_static("Billow"));
    if !endpoint.secret.is_empty() {
        let Ok(mut authorization) = HeaderValue::from_str(&format!("Bearer {}", endpoint.secret)) else {
            return;
        };
        authorization.set_sensitive(true);
        template.headers_mut().insert(AUTHORIZATION, authorization);
    }
    let first_retry = Duration::from_millis(200);
    let mut retry = first_retry;
    let mut buf = Vec::new();
    loop {
        let mut received_data = false;
        if let Ok(Ok(mut response)) = tokio::time::timeout(timeout, client.request(template.clone())).await
            && response.status().is_success()
        {
            buf.clear();
            let body = response.body_mut();
            'body: while let Ok(Some(Ok(frame))) = tokio::time::timeout(timeout, body.frame()).await
            {
                let Ok(chunk) = frame.into_data() else {
                    continue;
                };
                received_data = true;
                for bytes in chunk.chunks(512) {
                    buf.extend_from_slice(bytes);
                    consume_stream_lines(&mut buf, &mut consume);
                    // Bound the buffer when a malformed stream lacks delimiters.
                    if buf.len() > 16_384 {
                        break 'body;
                    }
                }
            }
        }
        // Finite and unavailable streams are both retried with a delay.
        if received_data {
            retry = first_retry;
        }
        tokio::time::sleep(retry).await;
        if !received_data {
            retry = (retry * 2).min(Duration::from_secs(5));
        }
    }
}

fn consume_stream_lines(buf: &mut Vec<u8>, consume: &mut impl FnMut(&str) -> bool) {
    while let Some(end) = buf.iter().position(|byte| *byte == b'\n') {
        if let Ok(line) = std::str::from_utf8(&buf[..end]) { consume(line); }
        buf.drain(..=end);
    }
    if std::str::from_utf8(buf).is_ok_and(consume) { buf.clear(); }
}

fn json_u64(value: Option<&serde_json::Value>) -> Option<u64> {
    let value = value?;
    value
        .as_u64()
        .or_else(|| value.as_i64().and_then(|number| u64::try_from(number).ok()))
}

fn display_endpoint(host: &str, port: &str) -> String {
    if host.is_empty() || port.is_empty() { return host.to_owned(); }
    if host.parse::<std::net::Ipv6Addr>().is_ok() { format!("[{host}]:{port}") }
    else { format!("{host}:{port}") }
}

fn sanitize_connection(host: String, outbound: String) -> Option<ConnectionView> {
    let host = clean_token(&host, 200);
    let outbound = clean_token(&outbound, 200);
    if host.is_empty() || outbound.is_empty() {
        return None;
    }
    Some(ConnectionView {
        host,
        outbound,
        ..Default::default()
    })
}

fn clean_token(value: &str, limit: usize) -> String {
    value
        .chars()
        .filter(|ch| !ch.is_control())
        .take(limit)
        .collect::<String>()
        .trim()
        .to_string()
}

fn text_field<'a>(value: Option<&'a serde_json::Value>, key: &str) -> Option<&'a str> {
    value
        .and_then(|item| item.get(key))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
}

fn parse_log_json(line: &str) -> Option<LogView> {
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    let level = value
        .get("level")
        .and_then(serde_json::Value::as_str)
        .or_else(|| value.get("type").and_then(serde_json::Value::as_str))
        .and_then(normalize_level_token)?;
    let message = value
        .get("msg")
        .and_then(serde_json::Value::as_str)
        .or_else(|| value.get("message").and_then(serde_json::Value::as_str))
        .or_else(|| value.get("payload").and_then(serde_json::Value::as_str))?
        .trim();
    if message.is_empty() {
        return None;
    }
    let (hint, hint_kind) = log_hint(message);
    Some(LogView {
        level: level.to_string(),
        message: message.to_string(),
        time_ms: now_ms(),
        hint,
        hint_kind,
    })
}

fn normalize_level_token(raw: &str) -> Option<&'static str> {
    match raw.trim().trim_matches('"').to_ascii_lowercase().as_str() {
        "error" | "fatal" | "panic" | "err" => Some("error"),
        "warning" | "warn" => Some("warning"),
        "info" => Some("info"),
        "debug" | "trace" => Some("debug"),
        _ => None,
    }
}

fn field_value(line: &str, key: &str) -> Option<String> {
    let token = format!("{key}=");
    let start = line.find(&token)? + token.len();
    let rest = &line[start..];
    if let Some(quoted) = rest.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = quoted.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
                continue;
            }
            if ch == '"' {
                return Some(out);
            }
            out.push(ch);
        }
        return None;
    }
    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    Some(rest[..end].to_string())
}

fn leading_level(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        return Some(&rest[..end]);
    }
    let head = trimmed.split(['[', ' ', ':']).next()?;
    if head.len() <= 8 && head.chars().all(|ch| ch.is_ascii_alphabetic()) {
        return Some(head);
    }
    None
}

fn loopback(host: &str) -> bool {
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost")
}

// ---------------------------------------------------------------------------
// Connection Diagnostics Attribution, Fix Actions & Process Tree Bridge (R10)
// ---------------------------------------------------------------------------

fn sanitize_lineage_node(mut node: ProcessLineageNodeView) -> ProcessLineageNodeView {
    node.name = clean_token(&node.name, 200);
    node.image_path = node
        .image_path
        .map(|v| clean_token(&v, 400))
        .filter(|v| !v.is_empty());
    node.redacted_cmdline = node
        .redacted_cmdline
        .map(|v| clean_token(&v, 512))
        .filter(|v| !v.is_empty());
    node.cwd = node
        .cwd
        .map(|v| clean_token(&v, 400))
        .filter(|v| !v.is_empty());
    node.msix_package_family = node
        .msix_package_family
        .map(|v| clean_token(&v, 200))
        .filter(|v| !v.is_empty());
    node
}

/// Contextual one-click repair action attached to a diagnostic event or live
/// connection detail view (R10). Historical snapshots (`read_only == true`)
/// never emit mutable repair actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticFixAction {
    /// Machine action identifier:
    /// `allow_rule_quic` | `disable_ipv6_block` | `disable_dns_fail_closed`
    /// | `start_kernel` | `rebind_target` | `adopt_exit_guard_baseline`
    /// | `pause_exit_guard_30m` | `create_app_rule` | `add_to_split_lane`
    /// | `edit_app_rule` | `open_dns_settings` | `open_kill_switch_settings`
    pub action: String,
    pub label_key: String,
    pub primary: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
}

/// Contextual metadata used to compute structured diagnostic attribution and
/// contextual one-click repair actions.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiagnosticFixContext {
    pub host: Option<String>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub rule_id: Option<String>,
    pub split_lane_id: Option<String>,
    pub inbound_name: Option<String>,
    pub target: Option<String>,
    pub group: Option<String>,
    pub has_parent_rule: bool,
}

/// Structured diagnostic attribution returned to the Connections view (R10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionDiagnosticAttribution {
    pub code: String,
    /// `info` | `warning` | `error`
    pub severity: String,
    pub title_key: String,
    pub description_key: String,
    /// True for historical snapshots; suppresses mutable one-click repair actions.
    #[serde(default)]
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fix_actions: Vec<DiagnosticFixAction>,
}

fn fix_action(
    action: &str,
    label_key: &str,
    primary: bool,
    pairs: &[(&str, Option<&str>)],
) -> DiagnosticFixAction {
    let mut params = BTreeMap::new();
    for (k, v) in pairs {
        if let Some(val) = v.map(str::trim).filter(|s| !s.is_empty()) {
            params.insert((*k).to_string(), val.to_string());
        }
    }
    DiagnosticFixAction {
        action: action.to_string(),
        label_key: label_key.to_string(),
        primary,
        params,
    }
}

/// Produces a structured diagnostic attribution and contextual one-click repair
/// actions for a kernel `diagnostic_code` (R10). When `read_only` is `true`
/// (e.g. historical connection snapshots), `fix_actions` is always empty so
/// historical data can never accidentally mutate live configuration.
pub fn attribute_connection_diagnostic(
    raw_code: &str,
    ctx: &DiagnosticFixContext,
    read_only: bool,
) -> ConnectionDiagnosticAttribution {
    let normalized = raw_code.trim().to_ascii_lowercase();
    let (code, severity, title_key, description_key) = match normalized.as_str() {
        "quic_fallback" => (
            "quic_fallback",
            "info",
            "connections.diag.quic_fallback.title",
            "connections.diag.quic_fallback.desc",
        ),
        "udp_unsupported" => (
            "udp_unsupported",
            "warning",
            "connections.diag.udp_unsupported.title",
            "connections.diag.udp_unsupported.desc",
        ),
        "ipv6_blocked" => (
            "ipv6_blocked",
            "warning",
            "connections.diag.ipv6_blocked.title",
            "connections.diag.ipv6_blocked.desc",
        ),
        "dns_fail_closed" => (
            "dns_fail_closed",
            "error",
            "connections.diag.dns_fail_closed.title",
            "connections.diag.dns_fail_closed.desc",
        ),
        "kill_switch_blocked" => (
            "kill_switch_blocked",
            "error",
            "connections.diag.kill_switch_blocked.title",
            "connections.diag.kill_switch_blocked.desc",
        ),
        "kernel_offline" => (
            "kernel_offline",
            "error",
            "connections.diag.kernel_offline.title",
            "connections.diag.kernel_offline.desc",
        ),
        "exit_guard_blocked" => (
            "exit_guard_blocked",
            "error",
            "connections.diag.exit_guard_blocked.title",
            "connections.diag.exit_guard_blocked.desc",
        ),
        "target_missing" => (
            "target_missing",
            "error",
            "connections.diag.target_missing.title",
            "connections.diag.target_missing.desc",
        ),
        "unmatched_direct" => (
            "unmatched_direct",
            "info",
            "connections.diag.unmatched_direct.title",
            "connections.diag.unmatched_direct.desc",
        ),
        "rule_blocked" => (
            "rule_blocked",
            "warning",
            "connections.diag.rule_blocked.title",
            "connections.diag.rule_blocked.desc",
        ),
        _ => (
            "unknown",
            "info",
            "connections.diag.unknown.title",
            "connections.diag.unknown.desc",
        ),
    };

    let mut fix_actions = Vec::new();
    if !read_only {
        let host = ctx.host.as_deref();
        let proc_name = ctx.process_name.as_deref();
        let proc_path = ctx.process_path.as_deref();
        let rule_id = ctx.rule_id.as_deref();
        let inbound = ctx.inbound_name.as_deref();
        let target = ctx.target.as_deref();
        let group = ctx.group.as_deref();

        match code {
            "quic_fallback" => {
                if rule_id.is_some() {
                    fix_actions.push(fix_action(
                        "allow_rule_quic",
                        "connections.fix.allow_rule_quic",
                        true,
                        &[("ruleId", rule_id), ("processName", proc_name)],
                    ));
                } else if proc_name.is_some() || proc_path.is_some() {
                    fix_actions.push(fix_action(
                        "create_app_rule",
                        "connections.fix.create_app_rule",
                        true,
                        &[
                            ("processName", proc_name),
                            ("processPath", proc_path),
                            ("allowQuic", Some("true")),
                        ],
                    ));
                }
            }
            "udp_unsupported" => {
                fix_actions.push(fix_action(
                    "rebind_target",
                    "connections.fix.rebind_target",
                    true,
                    &[
                        ("ruleId", rule_id),
                        ("group", group),
                        ("inboundName", inbound),
                        ("target", target),
                    ],
                ));
                if rule_id.is_some() && (host.is_some() || proc_name.is_some()) {
                    fix_actions.push(fix_action(
                        "add_to_split_lane",
                        "connections.fix.add_to_split_lane",
                        false,
                        &[
                            ("ruleId", rule_id),
                            ("host", host),
                            ("processName", proc_name),
                        ],
                    ));
                }
            }
            "ipv6_blocked" => {
                fix_actions.push(fix_action(
                    "disable_ipv6_block",
                    "connections.fix.disable_ipv6_block",
                    true,
                    &[],
                ));
            }
            "dns_fail_closed" => {
                fix_actions.push(fix_action(
                    "disable_dns_fail_closed",
                    "connections.fix.disable_dns_fail_closed",
                    true,
                    &[],
                ));
                fix_actions.push(fix_action(
                    "open_dns_settings",
                    "connections.fix.open_dns_settings",
                    false,
                    &[],
                ));
            }
            "kill_switch_blocked" => {
                fix_actions.push(fix_action(
                    "start_kernel",
                    "connections.fix.start_kernel",
                    true,
                    &[],
                ));
                fix_actions.push(fix_action(
                    "open_kill_switch_settings",
                    "connections.fix.open_kill_switch_settings",
                    false,
                    &[("ruleId", rule_id)],
                ));
            }
            "kernel_offline" => {
                fix_actions.push(fix_action(
                    "start_kernel",
                    "connections.fix.start_kernel",
                    true,
                    &[],
                ));
            }
            "exit_guard_blocked" => {
                fix_actions.push(fix_action(
                    "adopt_exit_guard_baseline",
                    "connections.fix.adopt_exit_guard_baseline",
                    true,
                    &[
                        ("ruleId", rule_id),
                        ("group", group),
                        ("inboundName", inbound),
                    ],
                ));
                fix_actions.push(fix_action(
                    "pause_exit_guard_30m",
                    "connections.fix.pause_exit_guard_30m",
                    false,
                    &[
                        ("ruleId", rule_id),
                        ("group", group),
                        ("inboundName", inbound),
                    ],
                ));
                fix_actions.push(fix_action(
                    "rebind_target",
                    "connections.fix.rebind_target",
                    false,
                    &[
                        ("ruleId", rule_id),
                        ("group", group),
                        ("inboundName", inbound),
                        ("target", target),
                    ],
                ));
            }
            "target_missing" => {
                fix_actions.push(fix_action(
                    "rebind_target",
                    "connections.fix.rebind_target",
                    true,
                    &[
                        ("ruleId", rule_id),
                        ("group", group),
                        ("inboundName", inbound),
                        ("target", target),
                    ],
                ));
            }
            "unmatched_direct" => {
                if proc_name.is_some() || proc_path.is_some() {
                    fix_actions.push(fix_action(
                        "create_app_rule",
                        "connections.fix.create_app_rule",
                        true,
                        &[
                            ("processName", proc_name),
                            ("processPath", proc_path),
                            ("host", host),
                        ],
                    ));
                }
                if (ctx.has_parent_rule || rule_id.is_some()) && (host.is_some() || proc_name.is_some()) {
                    fix_actions.push(fix_action(
                        "add_to_split_lane",
                        "connections.fix.add_to_split_lane",
                        false,
                        &[
                            ("ruleId", rule_id),
                            ("processName", proc_name),
                            ("host", host),
                        ],
                    ));
                }
            }
            "rule_blocked" => {
                if rule_id.is_some() {
                    fix_actions.push(fix_action(
                        "edit_app_rule",
                        "connections.fix.edit_app_rule",
                        true,
                        &[("ruleId", rule_id), ("processName", proc_name)],
                    ));
                }
                if rule_id.is_some() && (host.is_some() || proc_name.is_some()) {
                    fix_actions.push(fix_action(
                        "add_to_split_lane",
                        "connections.fix.add_to_split_lane",
                        false,
                        &[
                            ("ruleId", rule_id),
                            ("host", host),
                            ("processName", proc_name),
                        ],
                    ));
                }
            }
            _ => {}
        }
    }

    ConnectionDiagnosticAttribution {
        code: code.to_string(),
        severity: severity.to_string(),
        title_key: title_key.to_string(),
        description_key: description_key.to_string(),
        read_only,
        fix_actions,
    }
}

/// Best-effort diagnostic attribution inferred directly from a `ConnectionView`
/// (works on both Billow Rust and Mihomo kernels when no kernel diagnostic
/// buffer event is matched).
#[allow(dead_code)]
pub fn infer_connection_attribution(
    conn: &ConnectionView,
    read_only: bool,
) -> Option<ConnectionDiagnosticAttribution> {
    let outbound_upper = conn.outbound.trim().to_ascii_uppercase();
    let rule_upper = conn.rule.trim().to_ascii_uppercase();
    let ctx = DiagnosticFixContext {
        host: (!conn.host.is_empty()).then(|| conn.host.clone()),
        process_name: (!conn.process.is_empty()).then(|| conn.process.clone()),
        process_path: conn.process_path.clone(),
        rule_id: conn.app_rule_id.clone(),
        split_lane_id: conn.split_lane_id.clone(),
        inbound_name: conn.inbound_name.clone(),
        target: (!conn.outbound.is_empty()).then(|| conn.outbound.clone()),
        group: conn.chains.last().cloned(),
        has_parent_rule: conn.lineage.len() > 1,
    };
    if outbound_upper == "REJECT" || outbound_upper == "REJECT-DROP" {
        if rule_upper.contains("EXITGUARD") || rule_upper.contains("CIRCUIT") {
            return Some(attribute_connection_diagnostic("exit_guard_blocked", &ctx, read_only));
        }
        return Some(attribute_connection_diagnostic("rule_blocked", &ctx, read_only));
    }
    if outbound_upper == "DIRECT"
        && (rule_upper == "MATCH" || rule_upper == "FINAL" || conn.match_origin.as_deref() == Some("default"))
        && (!conn.process.is_empty() || conn.process_path.is_some())
    {
        return Some(attribute_connection_diagnostic("unmatched_direct", &ctx, read_only));
    }
    None
}

/// One structured diagnostic event returned by `GET /billow/diagnostics/connections`
/// enriched with structured attribution and contextual repair actions (R10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelDiagnosticEventView {
    pub id: u64,
    pub timestamp_ms: u64,
    pub diagnostic_code: String,
    pub network: String,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sniff_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_ip: Option<String>,
    pub destination_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    pub source_port: u16,
    pub inbound_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_lane_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub rule: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lineage_chain: Vec<ProcessLineageNodeView>,
    pub detail: String,
    pub attribution: ConnectionDiagnosticAttribution,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[allow(dead_code)]
pub struct ConnectionDiagnosticsQuery {
    pub limit: Option<usize>,
    pub code: Option<String>,
    pub process: Option<String>,
    pub inbound: Option<String>,
    /// True when viewing historical data; suppresses mutable fix actions.
    pub read_only: bool,
}

/// Aggregated kernel connection diagnostics snapshot (R10).
/// On Mihomo kernels, `supported` is `false` with `unsupported_reason = Some("kernel_unsupported")`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionDiagnosticsSnapshotView {
    pub supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported_reason: Option<String>,
    #[serde(default)]
    pub events: Vec<KernelDiagnosticEventView>,
    #[serde(default)]
    pub total: usize,
    #[serde(default)]
    pub capacity: usize,
    #[serde(default)]
    pub circuit_breakers: Vec<crate::nodes::KernelCircuitBreaker>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawKernelDiagnosticEvent {
    id: u64,
    #[serde(default)]
    timestamp_ms: u64,
    diagnostic_code: String,
    #[serde(default)]
    network: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    sniff_host: Option<String>,
    #[serde(default)]
    destination_ip: Option<String>,
    #[serde(default)]
    destination_port: u16,
    #[serde(default)]
    source_ip: Option<String>,
    #[serde(default)]
    source_port: u16,
    #[serde(default)]
    inbound_name: String,
    #[serde(default)]
    process_name: Option<String>,
    #[serde(default)]
    process_path: Option<String>,
    #[serde(default)]
    pid: Option<u32>,
    #[serde(default)]
    rule_id: Option<String>,
    #[serde(default)]
    split_lane_id: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    rule: String,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    match_origin: Option<String>,
    #[serde(default)]
    lineage_chain: Vec<ProcessLineageNodeView>,
    #[serde(default)]
    detail: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawKernelDiagnosticsPayload {
    #[serde(default)]
    events: Vec<RawKernelDiagnosticEvent>,
    #[serde(default)]
    total: usize,
    #[serde(default)]
    capacity: usize,
    #[serde(default)]
    circuit_breakers: Vec<crate::nodes::KernelCircuitBreaker>,
}

/// Parses raw JSON from `GET /billow/diagnostics/connections` and enriches every
/// event with structured attribution and contextual one-click repair actions (R10).
pub fn parse_connection_diagnostics_snapshot(
    body: &str,
    read_only: bool,
) -> Result<ConnectionDiagnosticsSnapshotView, String> {
    let raw: RawKernelDiagnosticsPayload =
        serde_json::from_str(body).map_err(|_| "连接诊断数据无法解析".to_string())?;
    let events = raw
        .events
        .into_iter()
        .map(|ev| {
            let host = clean_token(&ev.host, 253);
            let sniff_host = ev
                .sniff_host
                .map(|v| clean_token(&v, 253))
                .filter(|v| !v.is_empty());
            let process_name = ev
                .process_name
                .map(|v| clean_token(&v, 200))
                .filter(|v| !v.is_empty());
            let process_path = ev
                .process_path
                .map(|v| clean_token(&v, 400))
                .filter(|v| !v.is_empty());
            let rule_id = ev
                .rule_id
                .map(|v| clean_token(&v, 128))
                .filter(|v| !v.is_empty());
            let split_lane_id = ev
                .split_lane_id
                .map(|v| clean_token(&v, 128))
                .filter(|v| !v.is_empty());
            let session_id = ev
                .session_id
                .map(|v| clean_token(&v, 128))
                .filter(|v| !v.is_empty());
            let inbound_name = clean_token(&ev.inbound_name, 120);
            let target = ev
                .target
                .map(|v| clean_token(&v, 200))
                .filter(|v| !v.is_empty());
            let match_origin = ev
                .match_origin
                .map(|v| clean_token(&v, 32))
                .filter(|v| !v.is_empty());
            let lineage_chain: Vec<ProcessLineageNodeView> = ev
                .lineage_chain
                .into_iter()
                .take(32)
                .map(sanitize_lineage_node)
                .collect();
            let ctx = DiagnosticFixContext {
                host: (!host.is_empty()).then(|| host.clone()).or_else(|| sniff_host.clone()),
                process_name: process_name.clone(),
                process_path: process_path.clone(),
                rule_id: rule_id.clone(),
                split_lane_id: split_lane_id.clone(),
                inbound_name: (!inbound_name.is_empty()).then(|| inbound_name.clone()),
                target: target.clone(),
                group: target.clone(),
                has_parent_rule: lineage_chain.len() > 1,
            };
            let attribution =
                attribute_connection_diagnostic(&ev.diagnostic_code, &ctx, read_only);
            KernelDiagnosticEventView {
                id: ev.id,
                timestamp_ms: ev.timestamp_ms,
                diagnostic_code: clean_token(&ev.diagnostic_code, 64),
                network: clean_token(&ev.network, 20),
                host,
                sniff_host,
                destination_ip: ev
                    .destination_ip
                    .map(|v| clean_token(&v, 64))
                    .filter(|v| !v.is_empty()),
                destination_port: ev.destination_port,
                source_ip: ev
                    .source_ip
                    .map(|v| clean_token(&v, 64))
                    .filter(|v| !v.is_empty()),
                source_port: ev.source_port,
                inbound_name,
                process_name,
                process_path,
                pid: ev.pid,
                rule_id,
                split_lane_id,
                session_id,
                rule: clean_token(&ev.rule, 120),
                target,
                match_origin,
                lineage_chain,
                detail: clean_token(&ev.detail, 512),
                attribution,
            }
        })
        .collect();
    Ok(ConnectionDiagnosticsSnapshotView {
        supported: true,
        unsupported_reason: None,
        events,
        total: raw.total,
        capacity: raw.capacity,
        circuit_breakers: raw.circuit_breakers,
    })
}

/// Fetches aggregated connection diagnostics from Billow Rust kernel
/// (`GET /billow/diagnostics/connections`). Gracefully returns `supported: false`
/// on Mihomo kernels (404/405/501) without crashing (R1, R10).
#[allow(dead_code)]
pub fn fetch_connection_diagnostics(
    endpoint: &ControllerEndpoint,
    query: &ConnectionDiagnosticsQuery,
) -> Result<ConnectionDiagnosticsSnapshotView, String> {
    let mut params = Vec::new();
    if let Some(limit) = query.limit.filter(|n| *n > 0) {
        params.push(("limit".to_string(), limit.min(512).to_string()));
    }
    if let Some(code) = query.code.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        params.push(("code".to_string(), code.to_string()));
    }
    if let Some(process) = query.process.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        params.push(("process".to_string(), process.to_string()));
    }
    if let Some(inbound) = query.inbound.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        params.push(("inbound".to_string(), inbound.to_string()));
    }
    match crate::nodes::fetch_billow_diagnostics_json(endpoint, &params)? {
        crate::nodes::BillowEndpointResponse::Unsupported(reason) => {
            Ok(ConnectionDiagnosticsSnapshotView {
                supported: false,
                unsupported_reason: Some(reason),
                ..Default::default()
            })
        }
        crate::nodes::BillowEndpointResponse::Ok(body) => {
            parse_connection_diagnostics_snapshot(&body, query.read_only)
        }
    }
}

/// Clears buffered connection diagnostics on Billow Rust kernel
/// (`DELETE /billow/diagnostics/connections`). Returns `Ok(false)` on Mihomo or
/// older kernels that do not implement the DELETE endpoint.
#[allow(dead_code)]
pub fn clear_connection_diagnostics(endpoint: &ControllerEndpoint) -> Result<bool, String> {
    match crate::nodes::clear_billow_diagnostics(endpoint)? {
        crate::nodes::BillowEndpointResponse::Unsupported(_) => Ok(false),
        crate::nodes::BillowEndpointResponse::Ok(_) => Ok(true),
    }
}

/// One node in the bounded process-tree snapshot returned by
/// `GET /billow/process-tree` (R10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProcessTreeNodeView {
    pub pid: u32,
    #[serde(default)]
    pub creation_time: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppid: Option<u32>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redacted_cmdline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msix_package_family: Option<String>,
    #[serde(default)]
    pub tombstone: bool,
    #[serde(default)]
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default)]
    pub active_connections: u32,
    #[serde(default)]
    pub top_domains: Vec<(String, u64)>,
    #[serde(default)]
    pub children: Vec<ProcessTreeNodeView>,
}

fn sanitize_process_tree_node(mut node: ProcessTreeNodeView, depth: usize) -> ProcessTreeNodeView {
    node.name = clean_token(&node.name, 200);
    node.image_path = node
        .image_path
        .map(|v| clean_token(&v, 400))
        .filter(|v| !v.is_empty());
    node.redacted_cmdline = node
        .redacted_cmdline
        .map(|v| clean_token(&v, 512))
        .filter(|v| !v.is_empty());
    node.cwd = node
        .cwd
        .map(|v| clean_token(&v, 400))
        .filter(|v| !v.is_empty());
    node.msix_package_family = node
        .msix_package_family
        .map(|v| clean_token(&v, 200))
        .filter(|v| !v.is_empty());
    node.origin = clean_token(&node.origin, 32);
    node.rule_id = node
        .rule_id
        .map(|v| clean_token(&v, 128))
        .filter(|v| !v.is_empty());
    node.target = node
        .target
        .map(|v| clean_token(&v, 200))
        .filter(|v| !v.is_empty());
    node.session_id = node
        .session_id
        .map(|v| clean_token(&v, 128))
        .filter(|v| !v.is_empty());
    node.top_domains = node
        .top_domains
        .into_iter()
        .take(5)
        .map(|(d, c)| (clean_token(&d, 253), c))
        .filter(|(d, _)| !d.is_empty())
        .collect();
    if depth >= 32 {
        node.children.clear();
    } else {
        node.children = node
            .children
            .into_iter()
            .map(|child| sanitize_process_tree_node(child, depth + 1))
            .collect();
    }
    node
}

/// Bounded process-tree snapshot for「活动 › 连接 › 进程树」(R10).
/// Gracefully degrades with `supported: false` on Mihomo kernels (R1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProcessTreeSnapshotView {
    pub supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported_reason: Option<String>,
    #[serde(default)]
    pub trees: Vec<ProcessTreeNodeView>,
    #[serde(default)]
    pub total_trees: usize,
    #[serde(default)]
    pub total_nodes: usize,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Deserialize)]
struct RawProcessTreePayload {
    #[serde(default)]
    trees: Vec<ProcessTreeNodeView>,
    #[serde(default)]
    total_trees: usize,
    #[serde(default)]
    total_nodes: usize,
    #[serde(default)]
    truncated: bool,
}

/// Parses raw JSON from `GET /billow/process-tree`.
pub fn parse_process_tree_snapshot(body: &str) -> Result<ProcessTreeSnapshotView, String> {
    let raw: RawProcessTreePayload =
        serde_json::from_str(body).map_err(|_| "进程树快照无法解析".to_string())?;
    let trees: Vec<ProcessTreeNodeView> = raw
        .trees
        .into_iter()
        .map(|tree| sanitize_process_tree_node(tree, 0))
        .collect();
    Ok(ProcessTreeSnapshotView {
        supported: true,
        unsupported_reason: None,
        trees,
        total_trees: raw.total_trees,
        total_nodes: raw.total_nodes,
        truncated: raw.truncated,
    })
}

/// Fetches the live process-tree snapshot from Billow Rust kernel
/// (`GET /billow/process-tree`). Gracefully returns `supported: false`
/// on Mihomo kernels (404/405/501) without crashing (R1, R10).
#[allow(dead_code)]
pub fn fetch_process_tree(
    endpoint: &ControllerEndpoint,
    filter: Option<&str>,
    only_with_connections: bool,
) -> Result<ProcessTreeSnapshotView, String> {
    match crate::nodes::fetch_billow_process_tree_json(endpoint, filter, only_with_connections)? {
        crate::nodes::BillowEndpointResponse::Unsupported(reason) => Ok(ProcessTreeSnapshotView {
            supported: false,
            unsupported_reason: Some(reason),
            ..Default::default()
        }),
        crate::nodes::BillowEndpointResponse::Ok(body) => parse_process_tree_snapshot(&body),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn match_rules(
        rows: &[RuleRowView],
        config_yaml: &str,
        home: Option<&Path>,
        input: &RuleMatchInput,
    ) -> Result<RuleMatchResult, String> {
        super::match_rules(rows, config_yaml, home, input, crate::engine::Engine::Mihomo)
    }

    #[test]
    fn native_kernel_log_lines_keep_their_level() {
        let line = "[12:00:00.123 INFO  billow_kernel::engine] listening instance=abc";
        let view = parse_log_line(line).unwrap();
        assert_eq!(view.level, "info");
        assert_eq!(view.message, "listening instance=abc");
        let error = parse_log_line("[12:00:01.000 ERROR billow_kernel::config] [unsupported] dns").unwrap();
        assert_eq!(error.level, "error");
        assert!(error.message.contains("[unsupported] dns"));
        // A bracketed non-timestamp still falls back to the previous parser.
        assert!(parse_log_line("[not a stamp] plain").is_none());
    }

    #[test]
    fn traffic_history_attributes_route_bytes_before_the_published_total_catches_up() {
        let temporary = tempfile::tempdir().unwrap();
        let mut history = crate::traffic_history::TrafficHistory::new(temporary.path().join("history.json"));
        history.set_enabled(true);
        let date = "2026-12-06";
        let session = Some(crate::profile::KernelSession::PacketTunnel(42));
        let mut record = |id: &str, name: &str, json: &str| {
            let revision = history.begin_sample(id.into(), session).unwrap();
            history.record_reserved_sample(revision, date, name, &traffic_history_sample(json).unwrap());
        };
        record("p1", "配置甲", r#"{
            "byChain":true,"uploadTotal":1000,"downloadTotal":2000,
            "unattributed":{"upload":1000,"download":2000},"connections":[]
        }"#);
        // A relay publishes its route bytes before flushing the batched totals.
        record("p1", "配置甲", r#"{
            "byChain":true,"uploadTotal":1000,"downloadTotal":2000,
            "unattributed":{"upload":1000,"download":2000},
            "connections":[{"id":"chain-0","chains":["节点甲","日常"],
                "profile":{"id":"p1","name":"配置甲"},"upload":64,"download":128}]
        }"#);
        record("p2", "配置乙", r#"{
            "byChain":true,"uploadTotal":1128,"downloadTotal":2256,
            "unattributed":{"upload":1024,"download":2048},
            "connections":[{"id":"chain-0","chains":["节点甲","日常"],
                "profile":{"id":"p1","name":"配置甲"},"upload":64,"download":128},
                {"id":"chain-1","chains":["节点乙","日常"],
                "profile":{"id":"p2","name":"配置乙"},"upload":40,"download":80}]
        }"#);
        let entries = history.entries(date, date);
        assert_eq!(history.daily(date, date), vec![(date.into(), 128, 256)]);
        for (node, profile, upload, download) in [
            ("节点甲", "p1", 64, 128), ("节点乙", "p2", 40, 80), ("", "p2", 24, 48),
        ] {
            let entry = entries.iter().find(|row| row.entry.node == node)
                .unwrap_or_else(|| panic!("missing history for {node}"));
            assert_eq!(entry.entry.profile_id.as_deref(), Some(profile));
            assert_eq!((entry.entry.upload, entry.entry.download), (upload, download));
        }
    }

    #[test]
    fn traffic_history_samples_keep_every_connection_including_empty_hosts() {
        let connection_traffic_from_body = |body: &str| traffic_history_sample(body).map(|sample| sample.connections);
        let mut connections = Vec::new();
        for index in 0..600 {
            connections.push(serde_json::json!({
                "id": format!("id-{index}"),
                "upload": index,
                "download": index * 10,
                "chains": ["香港 01", "节点选择"],
                "metadata": { "host": "" }
            }));
        }
        let body = serde_json::json!({ "connections": connections }).to_string();
        let rows = connection_traffic_from_body(&body).expect("a controller body");
        // No 500-row view cap: a sample must see every connection.
        assert_eq!(rows.len(), 600);
        assert_eq!(rows[599].id, "id-599");
        assert_eq!(rows[0].upload, 0);
        assert_eq!(rows[599].download, 5_990);
        assert_eq!(rows[0].chains, vec!["香港 01".to_string(), "节点选择".to_string()]);

        // Rows without an id cannot be told apart; an empty body is a valid sample.
        let odd = serde_json::json!({
            "connections": [
                { "id": "", "upload": 1, "download": 2 },
                { "id": "keep", "upload": 3, "download": 4, "chains": ["DIRECT"] }
            ]
        })
        .to_string();
        let rows = connection_traffic_from_body(&odd).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, "keep");
        let mixed = r#"{"connections":[{"id":" id ","upload":-1,"download":"unknown",
            "chains":[" exit ",null," "," group "],"metadata":{"ignored":[1,2,3]},
            "profile":{"id":"p1","name":" 订阅甲 "}},
            {"id":"other","profile":{"id":"invalid id","name":false}}]}"#;
        let rows = connection_traffic_from_body(mixed).unwrap();
        assert_eq!(rows[0].id, "id");
        assert_eq!(rows[0].chains, ["exit", "group"]);
        assert_eq!((rows[0].upload, rows[0].download), (0, 0));
        assert_eq!(rows[0].profile.as_ref().unwrap().id, "p1");
        assert_eq!(rows[0].profile.as_ref().unwrap().name.as_deref(), Some("订阅甲"));
        assert_eq!(rows[1].profile, None);
        assert_eq!(connection_traffic_from_body(r#"{"connections":[]}"#), Some(Vec::new()));
        assert_eq!(connection_traffic_from_body(r#"{"connections":null}"#), Some(Vec::new()));
        let closed_only = traffic_history_sample(r#"{"connections":null,"uploadTotal":12,"downloadTotal":34}"#).unwrap();
        assert_eq!(closed_only.totals, Some(TrafficTotals { upload: 12, download: 34 }));
        // A failed or truncated read must not look like "no traffic".
        assert_eq!(connection_traffic_from_body("{not json"), None);
        assert_eq!(connection_traffic_from_body(r#"{"uploadTotal":1}"#), None);
        assert_eq!(connection_traffic_from_body("[[]]"), None);

        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = ControllerEndpoint {
            host: "127.0.0.1".into(), port: listener.local_addr().unwrap().port(), secret: String::new(),
        };
        let server = std::thread::spawn(move || {
            let legacy = r#"{"connections":[],"uploadTotal":12,"downloadTotal":34}"#;
            for response in [
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{legacy}", legacy.len()),
                "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".into(),
            ] {
                let (mut conn, _) = listener.accept().unwrap();
                conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut headers = BufReader::new(&conn).lines().take_while(|line| {
                    line.as_ref().is_ok_and(|line| !line.is_empty())
                });
                assert!(headers.any(|line| line.is_ok_and(|line| line.eq_ignore_ascii_case("X-Billow-Traffic-After: 12,34"))));
                conn.write_all(response.as_bytes()).unwrap();
            }
        });
        let baseline = Some(TrafficTotals { upload: 12, download: 34 });
        assert_eq!(fetch_connection_traffic(&endpoint, baseline).unwrap().unwrap().totals, baseline);
        assert!(fetch_connection_traffic(&endpoint, baseline).unwrap().is_none());
        server.join().unwrap();
    }

    /// Reads one proxied HTTP request head and returns its request line.
    fn read_proxy_request(stream: &mut std::net::TcpStream) -> String {
        use std::io::Read;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&buf).lines().next().unwrap_or("").to_string()
    }

    fn reply(stream: &mut std::net::TcpStream, status: &str, body: &str) {
        use std::io::Write;
        use std::net::Shutdown;
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
        let _ = stream.shutdown(Shutdown::Write);
    }

    #[test]
    fn exit_ip_maps_both_services_onto_the_same_fields() {
        let ip_sb = exit_ip_from_body(
            "ip.sb",
            r#"{"ip":"198.51.100.7","country":"Singapore","country_code":"SG","isp":"DigitalOcean","organization":"DigitalOcean, LLC","asn":14061}"#,
            1_700_000_000_000,
        )
        .unwrap();
        assert_eq!(ip_sb.ip, "198.51.100.7");
        assert_eq!(ip_sb.region, "Singapore");
        assert_eq!(ip_sb.isp, "DigitalOcean");
        assert_eq!(ip_sb.service, "ip.sb");
        assert_eq!(ip_sb.time_ms, 1_700_000_000_000);

        let ipinfo = exit_ip_from_body(
            "ipinfo.io",
            r#"{"ip":"203.0.113.42","city":"Tokyo","region":"Tokyo","country":"JP","org":"AS2914 NTT Communications"}"#,
            1_700_000_001_000,
        )
        .unwrap();
        assert_eq!(ipinfo.ip, "203.0.113.42");
        assert_eq!(ipinfo.region, "JP");
        assert_eq!(ipinfo.isp, "AS2914 NTT Communications");
        assert_eq!(ipinfo.service, "ipinfo.io");
        assert_eq!(ipinfo.time_ms, 1_700_000_001_000);

        // Missing ISP and a country code alone still produce a usable row.
        let sparse = exit_ip_from_body("ip.sb", r#"{"ip":"192.0.2.9","country_code":"DE"}"#, 0).unwrap();
        assert_eq!(sparse.region, "DE");
        assert_eq!(sparse.isp, "");

        let bad = crate::i18n::tr_at(crate::i18n::Locale::ZhCn, crate::i18n::Key::ExitIpBadResponse);
        assert_eq!(exit_ip_from_body("ip.sb", "not json", 0).unwrap_err(), bad);
        assert_eq!(exit_ip_from_body("ipinfo.io", r#"{"country":"JP"}"#, 0).unwrap_err(), bad);
    }

    #[test]
    fn exit_ip_serialization_is_unchanged_without_details() {
        let basic = exit_ip_from_body(
            "ip.sb",
            r#"{"ip":"198.51.100.7","country":"Singapore","country_code":"SG","isp":"DigitalOcean"}"#,
            1_700_000_000_000,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(&basic).unwrap(),
            serde_json::json!({
                "ip": "198.51.100.7",
                "region": "Singapore",
                "isp": "DigitalOcean",
                "service": "ip.sb",
                "time_ms": 1_700_000_000_000u64,
            })
        );
        assert_eq!(
            serde_json::to_string(&basic).unwrap(),
            r#"{"ip":"198.51.100.7","region":"Singapore","isp":"DigitalOcean","service":"ip.sb","time_ms":1700000000000}"#
        );

        // A failed details lookup leaves the payload exactly as before.
        let mut failed = basic.clone();
        apply_exit_ip_details(&mut failed, exit_ip_details_from_body("rate limited"));
        assert_eq!(serde_json::to_string(&failed).unwrap(), serde_json::to_string(&basic).unwrap());
    }

    #[test]
    fn ipapi_is_details_fill_optional_exit_ip_fields() {
        let body = r#"{
            "ip": "198.51.100.7",
            "is_datacenter": true, "is_vpn": false, "is_proxy": false, "is_tor": false,
            "is_mobile": false, "is_abuser": false,
            "company": {"name": "DigitalOcean, LLC", "abuser_score": "0.0039 (Low)", "type": "hosting"},
            "asn": {"asn": 14061, "org": "DigitalOcean, LLC", "type": "hosting", "abuser_score": "0.0042 (Low)"},
            "location": {"country": "Singapore", "country_code": "sg"}
        }"#;
        let details = exit_ip_details_from_body(body);
        assert_eq!(details.asn_org.as_deref(), Some("AS14061 DigitalOcean, LLC"));
        assert_eq!(details.ip_type.as_deref(), Some("datacenter"));
        assert_eq!(details.risk.as_deref(), Some("low"));
        assert_eq!(details.country_code.as_deref(), Some("SG"));

        let mut exit = ExitIp { ip: "198.51.100.7".into(), region: "Singapore".into(), ..Default::default() };
        apply_exit_ip_details(&mut exit, details.clone());
        let value = serde_json::to_value(&exit).unwrap();
        assert_eq!(value["asn_org"], "AS14061 DigitalOcean, LLC");
        assert_eq!(value["ip_type"], "datacenter");
        assert_eq!(value["risk"], "low");
        assert_eq!(value["country_code"], "SG");

        // Details for another egress address are discarded.
        let mut other = ExitIp { ip: "203.0.113.1".into(), ..Default::default() };
        apply_exit_ip_details(&mut other, details);
        assert_eq!(other.asn_org, None);
        assert_eq!(other.country_code, None);

        // Flags take precedence over the network type; labels map risk.
        let mobile = exit_ip_details_from_body(r#"{"ip":"1.1.1.1","is_mobile":true,"company":{"type":"isp","abuser_score":"0.31 (High)"}}"#);
        assert_eq!(mobile.ip_type.as_deref(), Some("mobile"));
        assert_eq!(mobile.risk.as_deref(), Some("high"));
        let vpn = exit_ip_details_from_body(r#"{"is_vpn":true,"asn":{"org":"AS9 Example","abuser_score":"0.02"}}"#);
        assert_eq!(vpn.ip_type.as_deref(), Some("vpn"));
        assert_eq!(vpn.risk.as_deref(), Some("medium"));
        assert_eq!(vpn.asn_org.as_deref(), Some("AS9 Example"));
        let home = exit_ip_details_from_body(r#"{"company":{"type":"isp","abuser_score":"0.0001 (Very Low)"}}"#);
        assert_eq!(home.ip_type.as_deref(), Some("residential"));
        assert_eq!(home.risk.as_deref(), Some("low"));
        let tor = exit_ip_details_from_body(r#"{"is_tor":true,"location":{"country_code":"Germany"}}"#);
        assert_eq!(tor.risk.as_deref(), Some("high"));
        assert_eq!(tor.country_code, None);

        assert_eq!(exit_ip_details_from_body("not json"), ExitIpDetails::default());
        assert_eq!(exit_ip_details_from_body("[]"), ExitIpDetails::default());
    }

    #[test]
    fn ipapi_is_lookup_goes_through_the_proxy_and_fails_quietly() {
        use std::net::TcpListener;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let mut lines = Vec::new();
            // First lookup: proxycheck denies, ipapi.is answers.
            let (mut stream, _) = listener.accept().unwrap();
            lines.push(read_proxy_request(&mut stream));
            reply(&mut stream, "200 OK", r#"{"status":"denied","message":"limit"}"#);
            let (mut stream, _) = listener.accept().unwrap();
            lines.push(read_proxy_request(&mut stream));
            reply(&mut stream, "200 OK", r#"{"ip":"203.0.113.42","is_datacenter":true,"location":{"country_code":"JP"}}"#);
            // Second lookup: both are rate limited.
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = read_proxy_request(&mut stream);
                reply(&mut stream, "429 Too Many Requests", "");
            }
            lines
        });
        let proxy = format!("http://127.0.0.1:{port}");
        // Both lookups go through the proxy stub. The proxycheck request gets a
        // denied answer, so the details come from the ipapi.is fallback.
        let details = query_exit_ip_details_from(
            &proxy,
            Duration::from_secs(2),
            "203.0.113.42",
            "http://proxycheck.invalid/v2/",
            "http://api.ipapi.is.invalid/",
            None,
        );
        assert_eq!(details.ip_type.as_deref(), Some("datacenter"));
        assert_eq!(details.country_code.as_deref(), Some("JP"));
        let limited = query_exit_ip_details_from(
            &proxy,
            Duration::from_secs(2),
            "203.0.113.42",
            "http://proxycheck.invalid/v2/",
            "http://api.ipapi.is.invalid/",
            None,
        );
        assert_eq!(limited, ExitIpDetails::default());
        let lines = handle.join().unwrap();
        assert!(lines[0].starts_with("GET http://proxycheck.invalid/v2/203.0.113.42?vpn=1&asn=1&risk=1 "), "{lines:?}");
        assert!(lines[1].starts_with("GET http://api.ipapi.is.invalid/?q=203.0.113.42 "), "{lines:?}");
    }

    #[test]
    fn proxycheck_details_are_read_for_the_exact_exit_address() {
        // Real answer shape for an IPv6 exit whose IPv4 egress differs.
        let body = r#"{"status":"ok","2407:cdc0:b027::270":{"asn":"AS38136","provider":"Akari Networks Limited",
            "organisation":"Akari HK Hkg8","isocode":"HK","type":"Hosting","proxy":"no","risk":33}}"#;
        let details = exit_ip_details_from_proxycheck(body, "2407:CDC0:B027:0::270");
        assert_eq!(details.asn_org.as_deref(), Some("AS38136 Akari Networks Limited"));
        assert_eq!(details.ip_type.as_deref(), Some("datacenter"));
        assert_eq!(details.risk.as_deref(), Some("low"));
        assert_eq!(details.country_code.as_deref(), Some("HK"));

        // The exit IP shown by ip.sb is written differently but is the same address.
        let mut exit = ExitIp { ip: "2407:cdc0:b027::270".into(), ..Default::default() };
        apply_exit_ip_details(&mut exit, details);
        assert_eq!(exit.country_code.as_deref(), Some("HK"));

        let vpn = exit_ip_details_from_proxycheck(
            r#"{"status":"ok","198.51.100.7":{"type":"Residential","proxy":"yes","risk":"80"}}"#,
            "198.51.100.7",
        );
        assert_eq!(vpn.ip_type.as_deref(), Some("vpn"));
        assert_eq!(vpn.risk.as_deref(), Some("high"));
        let wireless = exit_ip_details_from_proxycheck(
            r#"{"status":"ok","198.51.100.7":{"type":"Wireless","risk":50}}"#,
            "198.51.100.7",
        );
        assert_eq!(wireless.ip_type.as_deref(), Some("mobile"));
        assert_eq!(wireless.risk.as_deref(), Some("medium"));

        // Another address, a denied answer or garbage leave the fields empty.
        assert_eq!(exit_ip_details_from_proxycheck(body, "203.0.113.1"), ExitIpDetails::default());
        assert_eq!(
            exit_ip_details_from_proxycheck(r#"{"status":"denied","message":"limit"}"#, "198.51.100.7"),
            ExitIpDetails::default()
        );
        assert_eq!(exit_ip_details_from_proxycheck("nope", "198.51.100.7"), ExitIpDetails::default());

        // The anonymous ipapi.is tier answers with flat strings.
        let flat = exit_ip_details_from_body(
            r#"{"ip":"2407:cdc0:b027::270","company":"Akari Networks (Hong Kong)","asn":"AS38136 Akari Networks Limited","country":"Hong Kong"}"#,
        );
        assert_eq!(flat.asn_org.as_deref(), Some("AS38136 Akari Networks Limited"));
    }

    #[test]
    fn ordinary_exit_ip_lookup_still_follows_redirects_through_the_proxy() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        let sources = [ExitIpSource { name: "first", url: "http://first.invalid/" }];
        std::thread::scope(|scope| {
            let lookup = scope.spawn(|| query_exit_ip_via(&proxy, Duration::from_secs(2), &sources, None));
            let (mut stream, _) = listener.accept().unwrap();
            assert!(read_proxy_request(&mut stream).contains("first.invalid"));
            stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://second.invalid/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            drop(stream);
            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut redirected = loop {
                if let Ok((stream, _)) = listener.accept() {
                    break stream;
                }
                assert!(!lookup.is_finished() && Instant::now() < deadline, "redirect was not followed");
                std::thread::sleep(Duration::from_millis(5));
            };
            redirected.set_nonblocking(false).unwrap();
            assert!(read_proxy_request(&mut redirected).contains("second.invalid"));
            reply(&mut redirected, "200 OK", r#"{"ip":"192.0.2.1"}"#);
            assert_eq!(lookup.join().unwrap().unwrap().ip, "192.0.2.1");
        });
    }

    #[test]
    fn cancelled_exit_ip_stops_before_the_next_source_or_details_request() {
        let sources = [
            ExitIpSource { name: "first", url: "http://first.invalid/" },
            ExitIpSource { name: "fallback", url: "http://fallback.invalid/" },
        ];
        for (status, body) in [("503 Unavailable", ""), ("200 OK", r#"{"ip":"192.0.2.1"}"#)] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let proxy = format!("http://{}", listener.local_addr().unwrap());
            let cancel = AtomicBool::new(false);
            std::thread::scope(|scope| {
                let lookup = scope.spawn(|| cancellable_exit_ip_via(&proxy, true, &cancel, &sources));
                let (mut stream, _) = listener.accept().unwrap();
                assert!(read_proxy_request(&mut stream).contains("first.invalid"));
                cancel.store(true, Ordering::SeqCst);
                reply(&mut stream, status, body);
                assert_eq!(lookup.join().unwrap().unwrap(), None);
                listener.set_nonblocking(true).unwrap();
                assert_eq!(listener.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
            });
        }
    }

    #[test]
    fn cancelled_exit_ip_details_skip_the_secondary_provider() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        let cancel = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let lookup = scope.spawn(|| query_exit_ip_details_from(
                &proxy, Duration::from_secs(2), "192.0.2.1",
                "http://first.invalid/", "http://fallback.invalid/", Some(&cancel),
            ));
            let (mut stream, _) = listener.accept().unwrap();
            assert!(read_proxy_request(&mut stream).contains("first.invalid"));
            cancel.store(true, Ordering::SeqCst);
            reply(&mut stream, "429 Too Many Requests", "");
            assert_eq!(lookup.join().unwrap(), ExitIpDetails::default());
            listener.set_nonblocking(true).unwrap();
            assert_eq!(listener.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        });
    }

    #[test]
    fn exit_ip_falls_back_to_the_second_service_and_reports_timeouts() {
        use std::net::{Shutdown, TcpListener};
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let mut lines = Vec::new();
            // ip.sb fails with a server error, so ipinfo.io answers.
            let (mut first, _) = listener.accept().unwrap();
            lines.push(read_proxy_request(&mut first));
            reply(&mut first, "503 Service Unavailable", "");
            let (mut second, _) = listener.accept().unwrap();
            lines.push(read_proxy_request(&mut second));
            reply(
                &mut second,
                "200 OK",
                r#"{"ip":"203.0.113.42","country":"US","org":"AS15169 Google LLC"}"#,
            );
            lines
        });
        let sources = [
            ExitIpSource { name: "ip.sb", url: "http://ip.sb.invalid/geoip" },
            ExitIpSource { name: "ipinfo.io", url: "http://ipinfo.io.invalid/json" },
        ];
        let result = query_exit_ip_via(
            &format!("http://127.0.0.1:{port}"),
            Duration::from_secs(2),
            &sources,
            None,
        )
        .unwrap();
        let seen = handle.join().unwrap();
        assert_eq!(result.service, "ipinfo.io");
        assert_eq!(result.ip, "203.0.113.42");
        assert_eq!(result.region, "US");
        assert_eq!(result.isp, "AS15169 Google LLC");
        // Both lookups go through the supplied proxy, in order.
        assert!(seen[0].starts_with("GET http://ip.sb.invalid/geoip "), "{}", seen[0]);
        assert!(seen[1].starts_with("GET http://ipinfo.io.invalid/json "), "{}", seen[1]);

        // A proxy that accepts but never answers times out on both services.
        let slow = TcpListener::bind("127.0.0.1:0").unwrap();
        let slow_port = slow.local_addr().unwrap().port();
        let slow_handle = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = slow.accept().unwrap();
                let _ = read_proxy_request(&mut stream);
                std::thread::sleep(Duration::from_millis(400));
                let _ = stream.shutdown(Shutdown::Both);
            }
        });
        let error = query_exit_ip_via(
            &format!("http://127.0.0.1:{slow_port}"),
            Duration::from_millis(120),
            &sources,
            None,
        )
        .unwrap_err();
        slow_handle.join().unwrap();
        let timeouts = [
            crate::i18n::tr_at(crate::i18n::Locale::ZhCn, crate::i18n::Key::ExitIpTimeout),
            crate::i18n::tr_at(crate::i18n::Locale::En, crate::i18n::Key::ExitIpTimeout),
        ];
        assert!(timeouts.contains(&error.as_str()), "{error}");
    }

    #[test]
    fn switch_cleanup_filters_full_chains_without_the_display_row_limit() {
        let mut connections = vec![serde_json::json!({"id":"other", "chains":["unrelated"]}); 600];
        connections.extend([
            serde_json::json!({"id":"old", "chains":["old-node", "目标组"]}),
            serde_json::json!({"id":"new", "chains":["new-node", "目标组"]}),
            serde_json::json!({"id":"old-nested", "chains":["new-node", "old-node", "目标组"]}),
            serde_json::json!({"id":"similar", "chains":["old-node", "目标组-另一个"]}),
        ]);
        let body = serde_json::to_vec(&serde_json::json!({"connections": connections})).unwrap();
        assert_eq!(switched_connection_ids(body.as_slice(), "目标组", "new-node").unwrap(), ["old", "old-nested"]);
        assert!(switched_connection_ids(b"invalid".as_slice(), "G", "new").is_err());
        assert!(switched_connection_ids(br#"{"connections":null}"#.as_slice(), "G", "new").unwrap().is_empty());
    }

    #[test]
    fn switch_cleanup_deletes_only_matching_old_connections() {
        use std::io::{BufRead, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for index in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                requests.push(first);
                loop {
                    let mut line = String::new(); reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() { break; }
                }
                if index == 0 {
                    let body = r#"{"connections":[{"id":"old/id","chains":["old","G"]},{"id":"new","chains":["new","G"]},{"id":"other","chains":["old","H"]}]}"#;
                    write!(stream,"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
                } else { write!(stream,"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap(); }
            }
            requests
        });
        let endpoint = ControllerEndpoint { host: "127.0.0.1".into(), port, secret: "test".into() };
        assert_eq!(close_previous_group_connections(&endpoint, "G", "new").unwrap(), ["old/id"]);
        let requests = server.join().unwrap();
        assert!(requests[0].starts_with("GET /connections "));
        assert!(requests[1].starts_with("DELETE /connections/old%2Fid "));
    }

    #[test]
    fn connection_rows_carry_details_and_filter_on_the_host() {
        let body = r#"{
            "downloadTotal": 9,
            "connections": [
                {
                    "id": "c1",
                    "metadata": {
                        "host": "Example.COM",
                        "dnsMode": "fake-ip",
                        "destinationIP": "1.2.3.4",
                        "sourceIP": "127.0.0.1",
                        "processPath": "/tmp/browser"
                    },
                    "upload": 1,
                    "download": 2,
                    "chains": ["香港节点", "代理"],
                    "rule": "Domain",
                    "rulePayload": "example.com"
                },
                {
                    "metadata": {"host": "", "destinationIP": "9.9.9.9", "dnsMode": "normal"},
                    "chains": ["直连"]
                },
                {
                    "metadata": {"host": "dropped.example", "dnsMode": "redir-host"},
                    "chains": []
                }
            ]
        }"#;
        let rows = connections_from_body(body);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].host, "Example.COM");
        assert_eq!(rows[0].outbound, "香港节点");
        assert_eq!(rows[0].chains, ["香港节点", "代理"]);
        assert_eq!(rows[0].rule, "Domain");
        assert_eq!(rows[0].rule_payload, "example.com");
        assert_eq!(rows[0].process, "browser");
        assert_eq!((rows[0].upload, rows[0].download), (1, 2));
        assert_eq!(rows[1].host, "9.9.9.9");
        assert_eq!(rows[1].outbound, "直连");
        let (_, totals) = connections_and_totals(body);
        assert!(totals.is_none(), "uploadTotal is missing so no totals are reported");

        let filtered = filter_connections(&rows, " example ");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].host, "Example.COM");
        assert_eq!(filtered[0].outbound, "香港节点");
        assert!(filter_connections(&rows, "直连").is_empty());
        assert_eq!(filter_connections(&rows, "  ").len(), 2);
    }

    #[test]
    fn logs_keep_error_warning_and_info_and_a_start_failure_is_an_error() {
        let parsed = [
            parse_log_line(r#"time="t" level=info msg="普通记录""#),
            parse_log_line(r#"time="t" level=warning msg="注意一下""#),
            parse_log_line(r#"time="t" level=error msg="内核没有启动""#),
            parse_log_line(r#"{"type":"debug","payload":"dns lookup example.com"}"#),
            parse_log_line(r#"{"type":"error","payload":"启动失败"}"#),
        ];
        let rows = parsed.into_iter().flatten().collect::<Vec<_>>();
        assert_eq!(rows.len(), 5);
        assert_eq!(rows.iter().filter(|row| row.level == "debug").count(), 1);
        assert!(rows.iter().any(|row| row.message == "启动失败"));
        let mut logs = vec![failure_log("内核没有启动")];
        push_logs(&mut logs, rows);
        assert_eq!(filter_logs(&logs, "错误").len(), filter_logs(&logs, "error").len());
        assert!(filter_logs(&logs, "info").iter().all(|row| row.level == "info"));
        assert!(filter_logs(&logs, "警告").iter().all(|row| row.level == "warning"));
        assert!(filter_logs(&logs, "全部").len() > filter_logs(&logs, "error").len());
        assert_eq!(normalize_log_filter("nope"), "all");
    }

    #[test]
    fn rules_body_is_read_into_type_payload_and_proxy() {
        let rules = rules_from_body(
            r#"{"rules":[{"type":"DomainSuffix","payload":"google.com","proxy":"代理","extra":{"hitCount":7,"lastHit":"2026-11-15T10:00:00Z"}},{"type":"Match","payload":"","proxy":"DIRECT"},{"payload":"x"}]}"#,
        );
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].kind, "DomainSuffix");
        assert_eq!(rules[0].proxy, "代理");
        assert_eq!(rules[0].hit_count, Some(7));
        assert_eq!(rules[0].last_hit.as_deref(), Some("2026-11-15T10:00:00Z"));
        assert_eq!(rules[1].kind, "Match");
        assert_eq!(rules[1].hit_count, None, "a kernel without extra reports no hits");
        assert_eq!(rules[1].last_hit, None);
    }

    #[test]
    fn rule_match_reasons_use_config_spelling() {
        assert_eq!(config_rule_kind("DomainSuffix"), "DOMAIN-SUFFIX");
        assert_eq!(config_rule_kind("SubRules"), "SUB-RULE");
        assert_eq!(config_rule_kind("VendorThing"), "VendorThing");

        let target = parse_rule_target(&RuleMatchInput {
            target: "example.com".to_string(),
            ..Default::default()
        })
        .unwrap();
        for (kind, payload, expected) in [
            ("SrcIPCIDR", "10.0.0.0/8", "未提供来源 IP，无法判定 SRC-IP-CIDR 规则"),
            ("DomainRegex", "(", "正则表达式无效（DOMAIN-REGEX,(）"),
            ("InType", "HTTP", "规则 IN-TYPE 依赖运行时连接上下文，无法静态排除"),
        ] {
            match evaluate_explicit_rule(kind, payload, RuleModifiers::default(), &target) {
                RuleEval::Uncertain { reason, .. } => assert_eq!(reason, expected),
                _ => panic!("{kind} should be uncertain"),
            }
        }
    }

    #[test]
    fn rule_hits_keep_a_zero_count_and_skip_blank_times() {
        let rules = rules_from_body(
            r#"{"rules":[{"type":"Match","proxy":"DIRECT","extra":{"hitCount":0,"lastHit":""}},{"type":"GeoIP","proxy":"DIRECT","extra":{}},{"type":"Domain","proxy":"DIRECT","extra":{"hitCount":"3","lastHit":7}}]}"#,
        );
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].hit_count, Some(0));
        assert_eq!(rules[0].last_hit, None);
        assert_eq!(rules[1].hit_count, None);
        assert_eq!(rules[2].hit_count, None, "a string count is not a hit number");
        assert_eq!(rules[2].last_hit, None);
    }

    #[test]
    fn connection_details_use_the_original_domain_when_the_proxy_resolves_it_remotely() {
        let json = r#"{"connections":[{"id":"test","chains":["DIRECT"],"metadata":{"host":"example.com","destinationIP":"","destinationPort":"443","sourceIP":"::1","sourcePort":"50001","process":"","processPath":"/Applications/Demo.app/Contents/MacOS/Demo"}}]}"#;
        let rows = connections_from_body(json);
        assert_eq!(rows[0].destination, "example.com:443");
        assert_eq!(rows[0].source, "[::1]:50001");
        assert_eq!(rows[0].process, "Demo");
    }

    #[test]
    fn connections_keep_the_count_before_the_view_truncates() {
        let body = r#"{"connections":[
            {"metadata":{"host":"a.com","destinationIP":"1.1.1.1"},"chains":["A"]},
            {"metadata":{"host":"b.com","destinationIP":"1.1.1.2"},"chains":["A"]},
            {"metadata":{"host":"c.com","destinationIP":"1.1.1.3"},"chains":["A"]}
        ]}"#;
        let reading = read_connections(body);
        assert_eq!(reading.rows.len(), 3);
        assert_eq!(reading.total, 3);
        assert!(reading.error.is_none());
        let legacy_summary = read_connection_summary(body.as_bytes()).unwrap();
        assert_eq!(legacy_summary.total, 3);
        assert!(legacy_summary.rows.is_empty());
        let summary = read_connection_summary(br#"{"connectionCount":51,"uploadTotal":12,"downloadTotal":34}"#.as_slice()).unwrap();
        assert_eq!(summary.total, 51);
        assert_eq!(summary.totals, Some(TrafficTotals { upload: 12, download: 34 }));
        let empty = read_connections("{}");
        assert_eq!(empty.total, 0);
        assert!(empty.rows.is_empty() && empty.error.is_none());
        let hostile = read_connections("not-json");
        assert_eq!(hostile, ConnectionsReading::default());
    }

    #[test]
    fn connection_limit_keeps_first_valid_rows_and_full_totals() {
        // Above the old 500 cap: all 2000 valid rows are retained intact.
        let mut connections = vec![serde_json::json!({"metadata": {}}); 10];
        connections.extend((0..2000).map(|i| serde_json::json!({
            "id": format!("connection-{i}"),
            "metadata": {"host": format!("{i}.example.com")},
            "chains": ["PROXY"]
        })));
        let body = serde_json::json!({
            "connections": connections,
            "uploadTotal": 1234,
            "downloadTotal": 5678
        }).to_string();
        let reading = read_connections(&body);
        assert_eq!(reading.total, 2010);
        assert_eq!(reading.rows.len(), 2000);
        assert_eq!(reading.rows[0].id, "connection-0");
        assert_eq!(reading.rows[1999].id, "connection-1999");
        assert_eq!(reading.totals, Some(TrafficTotals { upload: 1234, download: 5678 }));

        // Above MAX_ACTIVE_CONNECTIONS (10_000): bounded to 10_000 while total keeps real count.
        let overflow: Vec<ConnectionView> = (0..(MAX_ACTIVE_CONNECTIONS + 50))
            .map(|i| ConnectionView {
                id: format!("c-{i}"),
                host: format!("{i}.example.com"),
                outbound: "PROXY".into(),
                ..Default::default()
            })
            .collect();
        let accepted = accept_connections(overflow);
        assert_eq!(accepted.len(), MAX_ACTIVE_CONNECTIONS);
        assert_eq!(accepted.last().unwrap().id, format!("c-{}", MAX_ACTIVE_CONNECTIONS - 1));
    }

    #[test]
    fn a_missing_controller_is_a_read_error_not_an_empty_list() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let reading = fetch_connections_with_totals(&ControllerEndpoint {
            host: "127.0.0.1".to_string(),
            port,
            secret: String::new(),
        });
        assert!(reading.rows.is_empty());
        assert_eq!(reading.total, 0);
        assert_eq!(reading.error.as_deref(), Some(CONNECTIONS_ERROR));
        let remote = ControllerEndpoint {
            host: "198.51.100.1".to_string(),
            port: 80,
            secret: String::new(),
        };
        assert_eq!(
            fetch_connections_with_totals(&remote).error.as_deref(),
            Some(CONNECTIONS_ERROR)
        );
    }

    #[test]
    fn memory_reads_the_first_reported_byte_count() {
        let value = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap();
        assert_eq!(memory_inuse(&value(r#"{"inuse":1024,"oslimit":0}"#)), Some(1024));
        assert_eq!(memory_inuse(&value(r#"{"heapInuse":2048}"#)), Some(2048));
        assert_eq!(memory_inuse(&value(r#"{"used":4096}"#)), Some(4096));
        assert_eq!(memory_inuse(&value(r#"{"inuse":0}"#)), None);
        assert_eq!(memory_inuse(&value("{}")), None);
    }

    #[test]
    fn metric_samples_accept_fragmented_lines_and_skip_the_initial_memory_zero() {
        let latest = Mutex::new(None);
        let mut consume = |text: &str| {
            let value = serde_json::from_str(text).ok().and_then(|value| memory_inuse(&value));
            if let Some(sample) = value { *latest.lock().unwrap() = Some(sample); }
            value.is_some()
        };
        let mut buf = b"{\"inuse\":0}\n{\"inuse\":".to_vec();
        consume_stream_lines(&mut buf, &mut consume);
        assert_eq!(*latest.lock().unwrap(), None);
        buf.extend_from_slice(b"4096}\n{\"inuse\":8192}\n");
        consume_stream_lines(&mut buf, &mut consume);
        assert_eq!(*latest.lock().unwrap(), Some(8192));
        assert!(buf.is_empty());
    }

    #[test]
    fn memory_is_available_while_the_controller_stream_is_still_open() {
        use std::io::Write;
        use std::net::TcpListener;
        use std::sync::mpsc;
        use std::time::Instant;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (release, hold) = mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut request = [0; 2048];
            let count = stream.read(&mut request).unwrap();
            assert!(std::str::from_utf8(&request[..count]).unwrap().starts_with("GET /memory "));
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"inuse\":0}\n{\"inuse\":12345}\n").unwrap();
            let _ = hold.recv_timeout(Duration::from_secs(3));
        });
        let endpoint = ControllerEndpoint { host: "127.0.0.1".to_string(), port, secret: String::new() };
        let latest = Arc::new(Mutex::new(None));
        let reader = tauri::async_runtime::spawn(watch_memory(endpoint, Arc::clone(&latest)));
        let deadline = Instant::now() + Duration::from_secs(2);
        while latest.lock().unwrap().is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let sample_before_eof = *latest.lock().unwrap();
        reader.abort();
        let _ = release.send(());
        assert_eq!(sample_before_eof, Some(12345));
        server.join().unwrap();
        assert!(tauri::async_runtime::block_on(reader).is_err());
    }

    #[test]
    fn providers_skip_inline_ones_and_read_counts_and_usage() {
        let mut proxies: serde_json::Value = serde_json::from_str(
            r#"{"providers":{
                "default":{"vehicleType":"Compatible","proxies":[{}]},
                "机场A":{"vehicleType":"HTTP","proxies":[{},{}],"updatedAt":"2026-11-15T00:00:00Z",
                        "subscriptionInfo":{"Upload":1,"Download":2,"Total":10,"Expire":1893456000}}}}"#,
        )
        .unwrap();
        let rules: serde_json::Value = serde_json::from_str(
            r#"{"providers":{"cn":{"behavior":"Domain","format":"MrsRule","ruleCount":120,"vehicleType":"HTTP"}}}"#,
        )
        .unwrap();
        let list = providers_from_values(&proxies, &rules);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].kind, "proxy");
        assert_eq!(list[0].count, 2);
        assert_eq!((list[0].used, list[0].total, list[0].expire), (Some(3), Some(10), Some(1893456000)));
        proxies["providers"]["机场A"]["subscriptionInfo"]["Upload"] = serde_json::json!(u64::MAX);
        assert_eq!(providers_from_values(&proxies, &rules)[0].used, Some(u64::MAX));
        assert_eq!(list[1].kind, "rule");
        assert_eq!(list[1].count, 120);
        assert_eq!(encode_path("机场 A"), "%E6%9C%BA%E5%9C%BA%20A");
    }

    #[test]
    fn traffic_text_reads_legacy_rates_and_fresh_summaries() {
        let now = Instant::now();
        let parse = |text| traffic_from_text(text, now);
        let rates = |text| parse(text).and_then(|reading| reading.recent(now));
        assert_eq!(rates("{\"up\":4,\"down\":5}\n"), Some((4, 5)));
        assert_eq!(rates("  {\"up\":0,\"down\":0}  "), Some((0, 0)));
        assert!(parse("{\"upload\":1,\"download\":2}").is_none());
        assert!(parse("[4,5]").is_none());
        assert!(parse("not-json").is_none());
        let legacy = parse(r#"{"up":4,"down":5,"upTotal":80,"downTotal":100}"#).unwrap();
        assert_eq!(legacy.summary(now), None);
        let rate = parse(r#"{"up":4,"down":5,"upTotal":80,"downTotal":100,"connectionCount":0}"#).unwrap();
        assert!(rate.resumes_stream(None));
        assert_eq!(rate.recent(now + Duration::from_secs(2)), Some((4, 5)));
        assert_eq!(rate.recent(now + Duration::from_secs(3)), None);
        assert_eq!(rate.summary(now), Some((TrafficTotals { upload: 80, download: 100 }, 0)));
        assert_eq!(rate.summary(now + Duration::from_secs(3)), None);
        let seed = parse(r#"{"up":0,"down":0,"upTotal":80,"downTotal":100,"connectionCount":0,"elapsedMicros":0}"#).unwrap();
        assert_eq!(seed.recent(now), None);
        assert_eq!(seed.summary(now), rate.summary(now));
        assert!(!rate.resumes_stream(Some(seed)));
        assert_eq!(rates(r#"{"up":0,"down":0,"elapsedMicros":1000000}"#), Some((0, 0)));

        // A two-second status poll can see only the first and third frames.
        // Both Billow and the legacy Mihomo stream carry cumulative bytes.
        let mut window = AndroidTrafficWindow::default();
        let mut observe = |ms, text| {
            let at = now + Duration::from_millis(ms);
            window.observe(traffic_from_text(text, at).unwrap())
        };
        observe(0, r#"{"up":0,"down":0,"upTotal":0,"downTotal":0}"#);
        observe(1000, r#"{"up":65536,"down":131072,"upTotal":65536,"downTotal":131072}"#);
        let end = observe(2000, r#"{"up":0,"down":0,"upTotal":65536,"downTotal":131072}"#);
        let end_at = now + Duration::from_secs(2);
        assert_eq!(end.recent(end_at), Some((0, 0)));
        assert!(!end.resumes_stream(Some(rate)));
        assert_eq!(end.android_rate(end_at), Some((32768, 65536)));
        assert_eq!(end.android_rate(end_at + TRAFFIC_FRESHNESS), None);

        let restarted = observe(3000, r#"{"up":4,"down":8,"upTotal":4,"downTotal":8}"#);
        assert_eq!(restarted.android_rate(now + Duration::from_secs(3)), Some((4, 8)));
        let resumed = observe(8000, r#"{"up":0,"down":0,"upTotal":104,"downTotal":208}"#);
        assert!(resumed.resumes_stream(Some(restarted)));
        assert_eq!(resumed.android_rate(now + Duration::from_secs(8)), Some((0, 0)));
        let without_totals = observe(9000, r#"{"up":6,"down":7}"#);
        assert_eq!(without_totals.android_rate(now + Duration::from_secs(9)), Some((6, 7)));

        // Native frames can arrive back-to-back after Android schedules the
        // reader again. The kernel's measurement window still spans two ticks.
        let seed = observe(9100, r#"{"up":0,"down":0,"upTotal":100,"downTotal":200,"elapsedMicros":0}"#);
        assert_eq!(seed.android_rate(now + Duration::from_millis(9100)), None);
        observe(11100, r#"{"up":65536,"down":131072,"upTotal":65636,"downTotal":131272,"elapsedMicros":1000000}"#);
        let buffered = observe(11104, r#"{"up":0,"down":0,"upTotal":65636,"downTotal":131272,"elapsedMicros":1000000}"#);
        assert_eq!(buffered.android_rate(now + Duration::from_millis(11104)), Some((32768, 65536)));
        let two_second = observe(13104, r#"{"up":32,"down":64,"upTotal":65700,"downTotal":131400,"elapsedMicros":2000000}"#);
        // A dedicated two-second frame already contains the widget interval.
        assert_eq!(two_second.android_rate(now + Duration::from_millis(13104)), Some((32, 64)));

        let prior = parse(r#"{"up":0,"down":0,"upTotal":100,"downTotal":200,"elapsedMicros":2000000,"sampledMicros":10000000}"#).unwrap();
        let mut switched = AndroidTrafficWindow { prior_stream: Some(prior), ..Default::default() };
        let seed_at = now + Duration::from_millis(150);
        let seed = traffic_from_text(r#"{"up":0,"down":0,"upTotal":130,"downTotal":260,"elapsedMicros":0,"sampledMicros":10100000}"#, seed_at).unwrap();
        assert_eq!(switched.observe(seed).android_rate(seed_at), None);
        // The reader can receive both frames together after a scheduling delay.
        let buffered_at = seed_at + Duration::from_millis(5);
        let next = traffic_from_text(r#"{"up":0,"down":0,"upTotal":130,"downTotal":260,"elapsedMicros":1000000,"sampledMicros":11100000}"#, buffered_at).unwrap();
        let bridged = switched.observe(next);
        assert_eq!(bridged.recent(buffered_at), Some((27, 55)));
        assert_eq!(bridged.android_rate(buffered_at), Some((27, 55)));
        let later_at = buffered_at + Duration::from_secs(1);
        let later = traffic_from_text(r#"{"up":0,"down":0,"upTotal":130,"downTotal":260,"elapsedMicros":1000000,"sampledMicros":12100000}"#, later_at).unwrap();
        assert_eq!(switched.observe(later).android_rate(later_at), Some((0, 0)));

        let restarted = traffic_from_text(r#"{"up":0,"down":0,"upTotal":500,"downTotal":800,"elapsedMicros":0,"sampledMicros":500000}"#, seed_at).unwrap();
        let mut switched = AndroidTrafficWindow { prior_stream: Some(prior), ..Default::default() };
        assert_eq!(switched.observe(restarted).android_rate(seed_at), None);
    }

    #[test]
    fn disabled_rule_keys_normalize_kind_and_keep_duplicate_occurrences() {
        let rules = vec![
            RuleView {
                kind: "DomainSuffix".to_string(),
                payload: "google.com".to_string(),
                proxy: "PROXY".to_string(),
                hit_count: None,
                last_hit: None,
            },
            RuleView {
                kind: "DomainSuffix".to_string(),
                payload: "google.com".to_string(),
                proxy: "PROXY".to_string(),
                hit_count: None,
                last_hit: None,
            },
            RuleView {
                kind: "Match".to_string(),
                payload: String::new(),
                proxy: "DIRECT".to_string(),
                hit_count: None,
                last_hit: None,
            },
        ];
        let keys = rule_keys(&rules);
        assert_eq!(keys[0], "domainsuffix|google.com|PROXY|0");
        assert_eq!(keys[1], "domainsuffix|google.com|PROXY|1");
        assert_eq!(keys[2], "match||DIRECT|0");
    }

    #[test]
    fn runtime_config_drops_only_the_disabled_occurrence_and_keeps_modifiers() {
        let yaml = "\
rules:
  - DOMAIN-SUFFIX,google.com,PROXY
  - DOMAIN-SUFFIX,google.com,PROXY
  - IP-CIDR,1.2.3.0/24,DIRECT,no-resolve
  - MATCH,DIRECT
proxies: []
";
        let mut disabled = BTreeSet::new();
        disabled.insert("domainsuffix|google.com|PROXY|1".to_string());
        let filtered = filter_disabled_rules(yaml, &disabled).unwrap();
        assert!(filtered.contains("google.com,PROXY"), "the first occurrence stays");
        assert_eq!(
            filtered.matches("google.com,PROXY").count(),
            1,
            "only the disabled occurrence is dropped"
        );
        assert!(filtered.contains("1.2.3.0/24,DIRECT,no-resolve"));
        assert!(filtered.contains("MATCH,DIRECT"));

        disabled.insert("match||DIRECT|0".to_string());
        let filtered = filter_disabled_rules(yaml, &disabled).unwrap();
        assert!(!filtered.contains("MATCH,DIRECT"));
        assert!(filtered.contains("1.2.3.0/24,DIRECT,no-resolve"));
    }

    #[test]
    fn rule_parts_ignore_trailing_modifiers_and_match_has_no_payload() {
        assert_eq!(
            config_rule_parts("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve").unwrap(),
            ("IP-CIDR".to_string(), "10.0.0.0/8".to_string(), "DIRECT".to_string())
        );
        assert_eq!(
            config_rule_parts("MATCH,漏网之鱼").unwrap(),
            ("MATCH".to_string(), String::new(), "漏网之鱼".to_string())
        );
        assert!(config_rule_parts("MATCH").is_none());
    }

    #[test]
    fn rule_rows_keep_duplicate_occurrence_and_expose_disabled_rows() {
        let yaml = "\
rules:
  - DOMAIN-SUFFIX,google.com,PROXY
  - DOMAIN-SUFFIX,google.com,PROXY
  - MATCH,DIRECT
";
        let value: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        let config = config_rules(&value);
        assert_eq!(config[0].key, "domainsuffix|google.com|PROXY|0");
        assert_eq!(config[1].key, "domainsuffix|google.com|PROXY|1");
        assert_eq!(config[2].key, "match||DIRECT|0");

        // The kernel only returns the kept duplicate after the first one is disabled.
        let kernel = vec![
            RuleView {
                kind: "DomainSuffix".to_string(),
                payload: "google.com".to_string(),
                proxy: "PROXY".to_string(),
                hit_count: Some(4),
                last_hit: Some("2026-11-15T10:00:00Z".to_string()),
            },
            RuleView {
                kind: "Match".to_string(),
                payload: String::new(),
                proxy: "DIRECT".to_string(),
                hit_count: Some(9),
                last_hit: None,
            },
        ];
        let disabled = BTreeSet::from([config[0].key.clone()]);
        let rows = rule_rows(&config, &kernel, &disabled);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].key.as_deref(), Some(config[0].key.as_str()));
        assert!(rows[0].disabled, "the omitted first duplicate stays visible");
        assert_eq!(rows[0].kind, "DOMAIN-SUFFIX");
        assert_eq!(rows[0].hit_count, None);
        assert_eq!(rows[1].key.as_deref(), Some(config[1].key.as_str()));
        assert!(!rows[1].disabled);
        assert_eq!(rows[1].hit_count, Some(4), "hit data follows the kept occurrence");
        assert_eq!(rows[2].key.as_deref(), Some(config[2].key.as_str()));
        assert!(!rows[2].disabled);
        assert_eq!(rows[2].hit_count, Some(9));

        // A non-disabled rule the kernel does not return is not invented.
        let omitted = rule_rows(&config, &kernel[1..], &BTreeSet::new());
        assert_eq!(omitted.len(), 1);
        assert_eq!(omitted[0].kind, "Match");

        // A kernel-only rule has no config key, so the UI cannot toggle it.
        let mut extra = kernel.clone();
        extra.push(RuleView {
            kind: "Process".to_string(),
            payload: "chrome".to_string(),
            proxy: "DIRECT".to_string(),
            hit_count: None,
            last_hit: None,
        });
        let rows = rule_rows(&config, &extra, &BTreeSet::new());
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[2].key, None);
        assert!(!rows[2].disabled);
    }

    #[test]
    fn rule_rows_pair_config_rules_with_the_kernels_own_spelling() {
        let yaml = "rules:
  - IP-CIDR6,2604:F20::/32,ChatGPT,no-resolve
  - IP-CIDR6,2620:120:e000:0::1/40,YouTube
  - IP-CIDR,10.1.2.3/8,DIRECT
  - GEOIP,LAN,DIRECT
  - GEOIP,CN,DIRECT
  - FINAL,Available
";
        let value: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        let config = config_rules(&value);
        let view = |kind: &str, payload: &str, proxy: &str| RuleView {
            kind: kind.to_string(),
            payload: payload.to_string(),
            proxy: proxy.to_string(),
            hit_count: None,
            last_hit: None,
        };
        // Mihomo and the Rust kernel both report IP-CIDR6 as IPCIDR, lowercase
        // GeoIP codes, print canonical networks and call FINAL Match.
        let kernel = vec![
            view("IPCIDR", "2604:f20::/32", "ChatGPT"),
            view("IPCIDR", "2620:120:e000::/40", "YouTube"),
            view("IPCIDR", "10.0.0.0/8", "DIRECT"),
            view("GeoIP", "lan", "DIRECT"),
            view("GeoIP", "cn", "DIRECT"),
            view("Match", "", "Available"),
            view("ProcessName", "kernel-added", "DIRECT"),
        ];
        let rows = rule_rows(&config, &kernel, &BTreeSet::new());
        assert_eq!(rows.len(), 7);
        for (row, rule) in rows.iter().zip(&config) {
            assert_eq!(row.key.as_deref(), Some(rule.key.as_str()), "{} {}", row.kind, row.payload);
        }
        assert_eq!(rows[0].payload, "2604:f20::/32", "rows show the kernel's own text");
        assert_eq!(rows[6].key, None, "a rule only the kernel added stays read-only");
    }

    #[test]
    fn rule_rows_match_enabled_duplicates_before_stale_disabled_rows() {
        let value = serde_yaml::from_str("rules:\n  - DOMAIN,x.com,A\n  - DOMAIN,x.com,A\n  - DOMAIN,x.com,A\n  - MATCH,DIRECT\n").unwrap();
        let config = config_rules(&value);
        let disabled = BTreeSet::from([config[0].key.clone(), config[2].key.clone()]);
        let mut kernel: Vec<_> = (1..=4).map(|hit| RuleView {
            kind: "Domain".to_string(),
            payload: "x.com".to_string(),
            proxy: "A".to_string(),
            hit_count: Some(hit),
            ..Default::default()
        }).collect();
        kernel.insert(1, RuleView {
            kind: "Match".to_string(),
            proxy: "DIRECT".to_string(),
            hit_count: Some(10),
            ..Default::default()
        });
        let rows = rule_rows(&config, &kernel, &disabled);
        assert_eq!(rows.len(), 5);
        assert_eq!(rows.iter().map(|row| row.hit_count).collect::<Vec<_>>(),
            vec![Some(2), Some(1), Some(3), Some(10), Some(4)]);
        assert!(rows[0].disabled && rows[2].disabled);
        assert!(!rows[1].disabled);
        for (row, rule) in rows.iter().zip(&config) {
            assert_eq!(row.key.as_ref(), Some(&rule.key));
        }
        assert_eq!(rows[4].key, None);
    }

    #[test]
    #[ignore = "manual rule matching benchmark; run with --ignored --nocapture"]
    fn rule_rows_large_catalog_benchmark() {
        let config: Vec<_> = (0..3000)
            .map(|i| ConfigRule {
                key: rule_key("DOMAIN-SUFFIX", &format!("{i}.example.com"), "PROXY", 0),
                kind: "DOMAIN-SUFFIX".to_string(),
                payload: format!("{i}.example.com"),
                proxy: "PROXY".to_string(),
            })
            .collect();
        let kernel: Vec<_> = config.iter().rev().map(|rule| RuleView {
            kind: "DomainSuffix".to_string(),
            payload: rule.payload.clone(),
            proxy: rule.proxy.clone(),
            ..Default::default()
        }).collect();
        let started = std::time::Instant::now();
        let rows = rule_rows(&config, &kernel, &BTreeSet::new());
        eprintln!("rule_rows: 3000 reversed rules in {:?}", started.elapsed());
        assert_eq!(rows.len(), config.len());
        for (row, rule) in rows.iter().zip(&config) {
            assert_eq!(row.key.as_ref(), Some(&rule.key));
            assert_eq!(row.payload, rule.payload);
        }
    }

    #[test]
    fn exported_log_name_is_timestamped_and_writes_the_content() {
        assert_eq!(log_file_name(0), "billow-logs-19700101-000000.log");
        assert_eq!(
            log_file_name(1_700_000_000_000),
            "billow-logs-20231114-221320.log"
        );
        let dir = std::env::temp_dir().join(format!(
            "billow-export-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let path = export_logs(&dir, "line one\nline two\n", 0).unwrap();
        assert_eq!(
            path.file_name().unwrap().to_string_lossy(),
            "billow-logs-19700101-000000.log"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "line one\nline two\n");
        let _ = std::fs::remove_dir_all(&dir);

        let blocker = std::env::temp_dir().join(format!(
            "billow-export-block-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = std::fs::remove_dir_all(&blocker);
        std::fs::write(&blocker, "file").unwrap();
        assert!(export_logs(&blocker, "x", 0).is_err());
        let _ = std::fs::remove_file(&blocker);
    }

    #[test]
    fn upgrade_geo_prefers_configs_geo_and_surfaces_actionable_errors() {
        use std::io::{Read, Write};
        use std::net::{Shutdown, TcpListener, TcpStream};
        use std::time::Duration;

        fn drain_http_request(stream: &mut TcpStream) -> String {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                match stream.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..pos]);
                            let content_len = head
                                .lines()
                                .find_map(|line| {
                                    let (k, v) = line.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            if buf.len() >= pos + 4 + content_len {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            String::from_utf8_lossy(&buf)
                .lines()
                .next()
                .unwrap_or("")
                .to_string()
        }

        // 1. 404 on /configs/geo falls back to /upgrade/geo -> Ok(())
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let mut paths = Vec::new();
            for reply in [
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let line = drain_http_request(&mut stream);
                paths.push(line);
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(Shutdown::Write);
            }
            paths
        });
        let ep = ControllerEndpoint {
            host: "127.0.0.1".to_string(),
            port,
            secret: String::new(),
        };
        assert!(upgrade_geo(&ep).is_ok());
        let seen = handle.join().unwrap();
        assert!(seen[0].starts_with("POST /configs/geo "));
        assert!(seen[1].starts_with("POST /upgrade/geo "));

        // 2. 500 timeout from /configs/geo stops immediately and advises jsDelivr
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let handle2 = std::thread::spawn(move || {
            let (mut stream, _) = listener2.accept().unwrap();
            let _ = drain_http_request(&mut stream);
            let body = r#"{"message":"Get https://github.com/MetaCubeX/meta-rules-dat: context deadline exceeded"}"#;
            let resp = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Write);
        });
        let ep2 = ControllerEndpoint {
            host: "127.0.0.1".to_string(),
            port: port2,
            secret: String::new(),
        };
        let err = upgrade_geo(&ep2).unwrap_err();
        assert!(err.contains("jsDelivr"), "{err}");
        handle2.join().unwrap();
    }

    /// Serves `count` requests, answering each from `respond(request headers)`, and
    /// returns the request lines it saw (sorted, since callers may run in parallel).
    fn scripted_controller(
        count: usize,
        mut respond: impl FnMut(&str) -> Option<(u16, String)> + Send + 'static,
    ) -> (ControllerEndpoint, std::thread::JoinHandle<Vec<String>>) {
        use std::io::{BufRead, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for _ in 0..count {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                let mut head = first.clone();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() { break; }
                    head.push_str(&line);
                }
                let line = first.trim().to_string();
                match respond(&head) {
                    Some((code, body)) => {
                        let _ = write!(stream, "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    }
                    // Hold the socket open without answering, to exercise timeouts.
                    None => std::thread::sleep(Duration::from_millis(600)),
                }
                requests.push(line);
            }
            requests.sort();
            requests
        });
        (ControllerEndpoint { host: "127.0.0.1".into(), port, secret: "s".into() }, server)
    }

    #[test]
    fn closing_listed_connections_deletes_each_and_counts_failures() {
        let (endpoint, server) = scripted_controller(3, |line| {
            Some(if line.contains("/connections/ok ") { (204, String::new()) }
            else if line.contains("/connections/gone%2Fid ") { (404, String::new()) }
            else { (500, r#"{"message":"boom"}"#.to_string()) })
        });
        let ids = ["ok", "gone/id", "bad", " ", "ok"].map(String::from);
        assert_eq!(close_connection_list(&endpoint, &ids).unwrap(), 1);
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 3);
        assert!(requests.iter().all(|line| line.starts_with("DELETE /connections/")));
        assert!(requests.iter().any(|line| line.starts_with("DELETE /connections/bad ")));
        assert_eq!(close_connection_list(&endpoint, &[]).unwrap(), 0);
        let down = ControllerEndpoint { host: "127.0.0.1".into(), port: 0, secret: String::new() };
        assert_eq!(close_connection_list(&down, &ids).unwrap_err(), "内核没有运行");
    }

    #[test]
    fn smart_history_clear_uses_delete_and_surfaces_an_old_controller() {
        let (endpoint, server) = scripted_controller(1, |_| Some((204, String::new())));
        flush_cache(&endpoint, "smart").unwrap();
        assert_eq!(server.join().unwrap(), ["DELETE /cache/smart HTTP/1.1"]);

        let (endpoint, server) = scripted_controller(1, |_| Some((404, String::new())));
        assert_eq!(flush_cache(&endpoint, "smart").unwrap_err(), "当前内核不支持清除 Smart 历史");
        server.join().unwrap();
    }

    #[test]
    fn smart_events_publish_without_an_active_connection() {
        let payload = serde_json::json!({"connections":null,"smartEvents":[
            {"group":"Phone","member":"","reason":"exhausted","phase":"selection","timeMs":47,"count":3},
            {"group":"invalid","reason":33},
        ]});
        let reading = read_connections(&payload.to_string());
        assert_eq!(reading.total, 0);
        assert!(reading.rows.is_empty());
        assert_eq!(reading.smart_events.len(), 1);
        assert_eq!(reading.smart_events[0].count, 3);
        assert_eq!(reading.smart_events[0].group, "Phone");
        assert!(read_connections("{\"connections\":null}").smart_events.is_empty());
    }

    #[test]
    fn smart_connection_metadata_survives_normal_publication_and_is_optional() {
        let payload = serde_json::json!({"connections": [
            {"metadata":{"host":"one.example"}, "chains":["B","Smart"], "smartDecision":{
                "group":"Smart", "reason":"backup", "phase":"first_downstream", "member":" B\n"
            }},
            {"metadata":{"host":"two.example"}, "chains":["A"], "smartDecision":{"group":4}},
            {"metadata":{"host":"three.example"}, "chains":["C"]}
        ]});
        let rows = accept_connections(connections_from_body(&payload.to_string()));
        assert_eq!(rows.len(), 3);
        let row = serde_json::to_value(&rows[0]).unwrap();
        assert_eq!(row["smartDecision"], serde_json::json!({
            "group":"Smart", "reason":"backup", "phase":"first_downstream", "member":"B"
        }));
        assert_eq!(row["chains"], serde_json::json!(["B","Smart"]));
        assert!(rows[1..].iter().all(|entry| entry.smart_decision.is_none()));
    }

    #[test]
    fn closing_without_ids_deletes_the_whole_collection() {
        let (endpoint, server) = scripted_controller(1, |_| Some((204, String::new())));
        close_connections(&endpoint, None).unwrap();
        assert!(server.join().unwrap()[0].starts_with("DELETE /connections HTTP"));
    }

    #[test]
    fn android_failed_delivery_is_distinct_from_liveness_and_an_unsupported_legacy_kernel() {
        for event in [AndroidRecovery::Offline, AndroidRecovery::Route] {
            let (endpoint, server) = scripted_controller(2, |line| Some((
                if line.starts_with("GET /version") { 200 } else { 500 }, String::new())));
            assert!(!android_event_acknowledged(&endpoint, event, true, Some(41), None));
            assert!(controller_responds(&endpoint));
            let lines = server.join().unwrap();
            assert!(lines[0].starts_with("GET /version") && lines[1].starts_with("POST /network/"));
        }
        for code in [404, 405] {
            let fallback = |line: &str, code| Some((if line.contains("/network/") { code } else { 204 }, String::new()));
            let (endpoint, server) = scripted_controller(3, move |line| fallback(line, code));
            assert!(android_event_acknowledged(&endpoint, AndroidRecovery::Route, true, Some(42), None));
            let lines = server.join().unwrap();
            assert!(lines.iter().any(|line| line.starts_with("DELETE /connections")));
            assert!(lines.iter().any(|line| line.starts_with("POST /cache/dns/flush")));
        }
    }

    #[test]
    #[ignore = "requires BILLOW_TEST_RUST_KERNEL; isolated local kernel, controller and Smart echo"]
    fn android_lost_route_update_reaches_real_smart_and_ambiguous_ack_never_closes_the_recovered_call() {
        use crate::android_network::{Queue, Work};
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::process::{Child, Command, Stdio};
        use std::time::Instant;
        struct Running(Child);
        impl Drop for Running { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }

        let temp = tempfile::tempdir().unwrap();
        let mixed = TcpListener::bind("127.0.0.1:0").unwrap();
        let control = TcpListener::bind("127.0.0.1:0").unwrap();
        let mixed_addr = mixed.local_addr().unwrap();
        let endpoint = ControllerEndpoint { host: "127.0.0.1".into(), port: control.local_addr().unwrap().port(), secret: "test".into() };
        let config = temp.path().join("net.yaml");
        std::fs::write(&config, format!("mixed-port: {}\nexternal-controller: 127.0.0.1:{}\nsecret: test\nproxy-groups: [{{name: S, type: smart, proxies: [DIRECT], interval: 0, url: 'http://127.0.0.1:1/check'}}]\nrules: ['MATCH,S']\n", mixed_addr.port(), endpoint.port)).unwrap();
        drop((mixed, control));
        let _kernel = Running(Command::new(std::env::var_os("BILLOW_TEST_RUST_KERNEL").unwrap())
            .arg(&config).current_dir(temp.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(10);
        while !controller_responds(&endpoint) {
            assert!(Instant::now() < deadline, "kernel did not start");
            std::thread::sleep(Duration::from_millis(20));
        }
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = origin.local_addr().unwrap();
        let echo = std::thread::spawn(move || {
            let (mut peer, _) = origin.accept().unwrap();
            let mut bytes = [0; 1];
            while peer.read(&mut bytes).unwrap_or(0) == 1 { peer.write_all(&bytes).unwrap(); }
        });
        let connect = || {
            let mut stream = TcpStream::connect(mixed_addr).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            write!(stream, "CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n").unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let ok = line.starts_with("HTTP/1.1 200");
            while ok && line != "\r\n" {
                line.clear();
                assert!(reader.read_line(&mut line).unwrap() > 0);
            }
            (ok, reader.into_inner())
        };
        assert!(android_event_acknowledged(&endpoint, AndroidRecovery::Offline, true, Some(901), None));
        assert!(!connect().0);
        let relay_target = endpoint.clone();
        let mut posts = 0;
        let (relay, relay_thread) = scripted_controller(4, move |line| {
            if line.starts_with("GET /version") { return Some((200, String::new())); }
            let id = line.lines().filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("X-Billow-Network-Event"))
                .and_then(|(_, value)| value.trim().parse::<u64>().ok()).unwrap();
            assert_eq!(id, 902);
            posts += 1;
            if posts == 1 { return Some((500, String::new())); }
            assert!(android_event_acknowledged(&relay_target, AndroidRecovery::Route, true, Some(id), None));
            // Drop the second response after the current kernel accepted the transition.
            if posts == 2 { None } else { Some((204, String::new())) }
        });
        let start = Instant::now();
        let mut queue = Queue::default();
        queue.submit(AndroidRecovery::Route, 902, start);
        let Work::Send(event) = queue.next(start) else { panic!() };
        let ack = android_event_acknowledged(&relay, event.change, true, Some(event.id), None);
        assert!(!ack && controller_responds(&relay));
        queue.finish(event, ack, start);
        assert!(!connect().0);
        let Work::Wait(delay) = queue.next(start) else { panic!() };
        let Work::Send(retry) = queue.next(start + delay) else { panic!() };
        assert_eq!(retry.id, event.id);
        let ack = android_event_acknowledged(&relay, retry.change, true, Some(retry.id), None);
        assert!(!ack);
        let at = start + delay;
        queue.finish(retry, ack, at);
        let (ok, mut stream) = connect();
        assert!(ok, "the first Smart request after restoring the OS route must connect");
        let Work::Wait(delay) = queue.next(at) else { panic!() };
        let Work::Send(retry) = queue.next(at + delay) else { panic!() };
        assert!(android_event_acknowledged(&relay, retry.change, true, Some(retry.id), None));
        queue.finish(retry, true, at + delay);
        assert!(matches!(queue.next(at + delay), Work::Idle));
        relay_thread.join().unwrap();
        for (event, id) in [(AndroidRecovery::Route, 902), (AndroidRecovery::Offline, 901)] {
            assert!(android_event_acknowledged(&endpoint, event, true, Some(id), None));
            stream.write_all(b"x").unwrap();
            let mut got = [0];
            stream.read_exact(&mut got).unwrap();
            assert_eq!(got, *b"x");
        }
        drop(stream);
        echo.join().unwrap();
    }

    #[test]
    fn rust_android_events_keep_offline_route_dns_and_wake_separate() {
        for (event, route) in [
            (AndroidRecovery::Offline, "offline"), (AndroidRecovery::Route, "changed"),
            (AndroidRecovery::Dns, "dns"), (AndroidRecovery::Resume, "resume"), (AndroidRecovery::Sleep, "sleep"),
        ] {
            let (endpoint, server) = scripted_controller(1, |_| Some((204, String::new())));
            assert!(android_controller_ready(&endpoint, event, true));
            assert!(server.join().unwrap()[0].starts_with(&format!("POST /network/{route} HTTP")));
        }
    }

    #[test]
    fn android_recovery_preserves_connections_on_wake_and_dns_changes() {
        for (change, expected) in [
            (AndroidRecovery::Check, vec!["GET /version"]),
            (AndroidRecovery::Dns, vec!["POST /cache/dns/flush"]),
            (AndroidRecovery::Route, vec!["DELETE /connections", "POST /cache/dns/flush"]),
        ] {
            let (endpoint, server) = scripted_controller(expected.len(), |_| Some((200, String::new())));
            assert!(android_controller_ready(&endpoint, change, false));
            let requests = server.join().unwrap();
            for (request, path) in requests.iter().zip(expected) {
                assert!(request.starts_with(&format!("{path} HTTP")), "{request}");
            }
        }

        let (endpoint, server) = scripted_controller(2, |line| {
            Some((if line.starts_with("GET /version ") { 200 } else { 500 }, String::new()))
        });
        assert!(android_controller_ready(&endpoint, AndroidRecovery::Dns, false));
        server.join().unwrap();
    }

    #[test]
    fn dispatch_network_recovery_handles_rust_endpoints_and_mihomo_fallback() {
        // Rust kernel receives direct /network/{resume|changed} POSTs.
        for (event, route) in [
            (NetworkRecoveryEvent::Resume, "resume"),
            (NetworkRecoveryEvent::Changed, "changed"),
            (NetworkRecoveryEvent::Dns, "dns"),
        ] {
            let (endpoint, server) = scripted_controller(1, |_| Some((204, String::new())));
            assert!(dispatch_network_recovery(&endpoint, event, true, Some(7), Some("inst-1")));
            let requests = server.join().unwrap();
            assert!(requests[0].starts_with(&format!("POST /network/{route} HTTP")), "{requests:?}");
        }

        // Rust kernel returning 404 falls back to DELETE /connections + POST /cache/dns/flush.
        let (endpoint, server) = scripted_controller(3, |line| {
            if line.contains("/network/") {
                Some((404, String::new()))
            } else {
                Some((204, String::new()))
            }
        });
        assert!(dispatch_network_recovery(&endpoint, NetworkRecoveryEvent::Resume, true, None, None));
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 3);
        assert!(requests.iter().any(|r| r.starts_with("POST /network/resume HTTP")), "{requests:?}");
        assert!(requests.iter().any(|r| r.starts_with("DELETE /connections HTTP")), "{requests:?}");
        assert!(requests.iter().any(|r| r.starts_with("POST /cache/dns/flush HTTP")), "{requests:?}");

        // Mihomo kernel directly closes connections and flushes DNS on Resume / Changed.
        for event in [NetworkRecoveryEvent::Resume, NetworkRecoveryEvent::Changed] {
            let (endpoint, server) = scripted_controller(2, |_| Some((204, String::new())));
            assert!(dispatch_network_recovery(&endpoint, event, false, None, None));
            let requests = server.join().unwrap();
            assert!(requests[0].starts_with("DELETE /connections HTTP"));
            assert!(requests[1].starts_with("POST /cache/dns/flush HTTP"));
        }
    }

    #[test]
    fn kernel_gc_puts_debug_gc_and_reports_failures() {
        let (endpoint, server) = scripted_controller(1, |_| Some((200, String::new())));
        kernel_gc(Some(&endpoint)).unwrap();
        assert!(server.join().unwrap()[0].starts_with("PUT /debug/gc HTTP"));

        let (endpoint, server) = scripted_controller(1, |_| Some((404, String::new())));
        assert!(kernel_gc(Some(&endpoint)).unwrap_err().contains("debug"));
        server.join().unwrap();

        let (endpoint, server) = scripted_controller(1, |_| Some((500, String::new())));
        assert_eq!(kernel_gc(Some(&endpoint)).unwrap_err(), "内存没有回收");
        server.join().unwrap();

        assert_eq!(kernel_gc(None).unwrap_err(), "内核没有运行");
        let remote = ControllerEndpoint { host: "10.0.0.1".into(), port: 9090, secret: String::new() };
        assert_eq!(kernel_gc(Some(&remote)).unwrap_err(), "内核没有运行");
    }

    #[test]
    fn dns_names_and_types_are_validated_before_any_request() {
        assert_eq!(normalize_dns_name(" Example.COM. ").as_deref(), Some("example.com"));
        assert_eq!(normalize_dns_name("_sip._tcp.example.com").as_deref(), Some("_sip._tcp.example.com"));
        for bad in ["", "not a domain", "a..b", "-a.com", "a-.com", "例子.com", &"a".repeat(64), "a/b"] {
            assert!(normalize_dns_name(bad).is_none(), "{bad}");
        }
        assert_eq!(normalize_dns_type("aaaa"), Some("AAAA"));
        assert_eq!(normalize_dns_type(""), Some("A"));
        assert_eq!(normalize_dns_type("PTR"), None);
        // No endpoint is touched: an unreachable one would otherwise report 内核没有运行.
        let unreachable = ControllerEndpoint { host: "127.0.0.1".into(), port: 1, secret: String::new() };
        let invalid = dns_query(Some(&unreachable), "not a domain", "A", Duration::from_millis(200));
        assert_eq!(invalid.error.as_deref(), Some(DNS_INVALID_NAME));
        let kind = dns_query(Some(&unreachable), "example.com", "PTR", Duration::from_millis(200));
        assert_eq!(kind.error.as_deref(), Some("不支持的记录类型"));
        let down = dns_query(None, "example.com", "A", Duration::from_millis(200));
        assert_eq!(down.error.as_deref(), Some("内核没有运行"));
        assert!(down.answers.is_empty() && down.status.is_none());
    }

    #[test]
    fn dns_query_reads_answers_and_maps_numeric_types() {
        let (endpoint, server) = scripted_controller(1, |_| Some((200, r#"{"Status":0,"Question":[{"name":"example.com.","Qtype":28,"Qclass":1}],
            "Answer":[{"name":"example.com.","type":5,"TTL":60,"data":"edge.example.net."},
                      {"name":"edge.example.net.","type":28,"TTL":300,"data":"2606:2800::1"}]}"#.to_string())));
        let result = dns_query(Some(&endpoint), "Example.com", "aaaa", Duration::from_secs(2));
        let requests = server.join().unwrap();
        assert!(requests[0].starts_with("GET /dns/query?name=example.com&type=AAAA "), "{}", requests[0]);
        assert_eq!(result.error, None);
        assert_eq!(result.status, Some(0));
        assert_eq!((result.name.as_str(), result.qtype.as_str()), ("example.com", "AAAA"));
        assert_eq!(result.answers, vec![
            DnsAnswer { kind: "CNAME".into(), value: "edge.example.net.".into(), ttl: 60 },
            DnsAnswer { kind: "AAAA".into(), value: "2606:2800::1".into(), ttl: 300 },
        ]);
    }

    #[test]
    fn dns_query_explains_missing_records_disabled_dns_and_timeouts() {
        let (endpoint, server) = scripted_controller(1, |_| Some((200, r#"{"Status":3,"Answer":null}"#.to_string())));
        let nx = dns_query(Some(&endpoint), "missing.example", "A", Duration::from_secs(2));
        server.join().unwrap();
        assert_eq!(nx.status, Some(3));
        assert_eq!(nx.error.as_deref(), Some("没有找到记录（NXDOMAIN）"));

        let (endpoint, server) = scripted_controller(1, |_| Some((200, r#"{"Status":0}"#.to_string())));
        let empty = dns_query(Some(&endpoint), "example.com", "MX", Duration::from_secs(2));
        server.join().unwrap();
        assert_eq!(empty.error.as_deref(), Some("没有找到 MX 记录"));

        let (endpoint, server) = scripted_controller(1, |_| Some((500, r#"{"message":"DNS section is disabled"}"#.to_string())));
        let disabled = dns_query(Some(&endpoint), "example.com", "A", Duration::from_secs(2));
        server.join().unwrap();
        assert_eq!(disabled.error.as_deref(), Some("当前配置未启用 DNS"));
        assert!(disabled.status.is_none());

        let (endpoint, server) = scripted_controller(1, |_| Some((400, r#"{"message":"invalid query type"}"#.to_string())));
        let rejected = dns_query(Some(&endpoint), "example.com", "A", Duration::from_secs(2));
        server.join().unwrap();
        assert_eq!(rejected.error.as_deref(), Some("DNS 查询失败：invalid query type"));

        let (endpoint, server) = scripted_controller(1, |_| None);
        let slow = dns_query(Some(&endpoint), "example.com", "A", Duration::from_millis(150));
        server.join().unwrap();
        assert_eq!(slow.error.as_deref(), Some("DNS 查询超时"));
    }

    #[test]
    fn dns_query_reads_a_windows_socket_timeout_as_a_timeout() {
        // WSAETIMEDOUT's message never contains "timed out".
        let windows = std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "A connection attempt failed because the connected party did not properly respond after a period of time",
        );
        assert_eq!(dns_query_error(windows.into()), "DNS 查询超时");
        let refused = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused");
        assert_eq!(dns_query_error(refused.into()), "内核没有响应");
    }

    #[test]
    fn kernel_log_hints_use_english_markers_instead_of_translated_text() {
        // Windows/Unix port-conflict wording, each with the listener that failed.
        assert_eq!(
            log_hint("Start Mixed(http+socks) server error: listen tcp 127.0.0.1:7890: bind: address already in use"),
            (Some("port".to_string()), Some("mixed".to_string()))
        );
        assert_eq!(
            log_hint("Start TProxy server error: listen tcp 127.0.0.1:7893: bind: Only one usage of each socket address"),
            (Some("port".to_string()), Some("tproxy".to_string()))
        );
        assert_eq!(
            log_hint("Start TUN listening error: configure tun interface: Access is denied."),
            (Some("tun".to_string()), None)
        );
        assert_eq!(log_hint("level=info msg=connected"), (None, None));
    }

    fn test_match_rows(config_yaml: &str, disabled: &[&str]) -> Vec<RuleRowView> {
        let value: serde_yaml::Value = serde_yaml::from_str(config_yaml).unwrap();
        let cfg = config_rules(&value);
        let disabled_set: BTreeSet<String> = disabled.iter().map(|s| (*s).to_string()).collect();
        let kernel: Vec<RuleView> = cfg
            .iter()
            .filter(|rule| !disabled_set.contains(&rule.key))
            .map(|rule| RuleView {
                kind: rule.kind.clone(),
                payload: rule.payload.clone(),
                proxy: rule.proxy.clone(),
                hit_count: None,
                last_hit: None,
            })
            .collect();
        rule_rows(&cfg, &kernel, &disabled_set)
    }

    #[test]
    fn match_rules_parses_targets_and_rejects_invalid_inputs() {
        let yaml = "rules:\n  - MATCH,Proxy\n";
        let rows = test_match_rows(yaml, &[]);

        let url_res = match_rules(
            &rows,
            yaml,
            None,
            &RuleMatchInput {
                target: "https://Example.COM:8443/a/b?x=1#top".to_string(),
                dst_port: None,
                process: Some("  curl  ".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(url_res.normalized_host.as_deref(), Some("example.com"));
        assert_eq!(url_res.normalized_ip, None);
        assert_eq!(url_res.effective_port, Some(8443));
        assert_eq!(url_res.effective_process.as_deref(), Some("curl"));

        // Explicit dst_port overrides port in target.
        let override_port = match_rules(
            &rows,
            yaml,
            None,
            &RuleMatchInput {
                target: "1.1.1.1:53".to_string(),
                dst_port: Some(443),
                process: None,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(override_port.normalized_host, None);
        assert_eq!(override_port.normalized_ip.as_deref(), Some("1.1.1.1"));
        assert_eq!(override_port.effective_port, Some(443));

        // IPv6 bare and bracketed with port.
        let v6_bare = match_rules(
            &rows,
            yaml,
            None,
            &RuleMatchInput {
                target: "2001:db8::1".to_string(),
                dst_port: None,
                process: None,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(v6_bare.normalized_ip.as_deref(), Some("2001:db8::1"));
        assert_eq!(v6_bare.effective_port, None);

        let v6_port = match_rules(
            &rows,
            yaml,
            None,
            &RuleMatchInput {
                target: "[2001:db8::1]:8080".to_string(),
                dst_port: None,
                process: None,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(v6_port.normalized_ip.as_deref(), Some("2001:db8::1"));
        assert_eq!(v6_port.effective_port, Some(8080));

        // Invalid inputs must return Err.
        for bad in [
            RuleMatchInput { target: "".into(), ..Default::default() },
            RuleMatchInput { target: "   ".into(), ..Default::default() },
            RuleMatchInput { target: "bad host".into(), ..Default::default() },
            RuleMatchInput { target: "999.999.999.999".into(), ..Default::default() },
            RuleMatchInput { target: "example.com:0".into(), ..Default::default() },
            RuleMatchInput { target: "example.com:99999".into(), ..Default::default() },
            RuleMatchInput { target: "[2001:db8::1".into(), ..Default::default() },
            RuleMatchInput { target: "example.com".into(), dst_port: Some(0), ..Default::default() },
            RuleMatchInput { target: "example.com".into(), src_ip: Some("not-an-ip".into()), ..Default::default() },
            RuleMatchInput { target: "example.com".into(), network: Some("icmp".into()), ..Default::default() },
        ] {
            assert!(match_rules(&rows, yaml, None, &bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn match_rules_evaluates_explicit_domain_ip_port_and_process_rules() {
        let yaml = r#"
rules:
  - DOMAIN,exact.example.com,Direct
  - DOMAIN-SUFFIX,suffix.org,ProxyA
  - DOMAIN-KEYWORD,kwtest,ProxyB
  - DOMAIN-WILDCARD,*.wild.io,ProxyW
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR6,2001:db8::/32,DIRECT,no-resolve
  - DST-PORT,80/443/8000-8080,PortProxy
  - PROCESS-NAME,curl,ProcProxy
  - MATCH,Fallback
"#;
        let rows = test_match_rows(yaml, &[]);

        // Domain exact
        let r = match_rules(&rows, yaml, None, &RuleMatchInput { target: "EXACT.example.com.".into(), ..Default::default() }).unwrap();
        assert_eq!(r.matched.as_ref().map(|m| (m.row_index, m.proxy.as_str())), Some((0, "Direct")));
        assert!(r.preceding_uncertain.is_empty());

        // Domain suffix
        let r = match_rules(&rows, yaml, None, &RuleMatchInput { target: "a.b.suffix.org".into(), ..Default::default() }).unwrap();
        assert_eq!(r.matched.as_ref().map(|m| (m.row_index, m.proxy.as_str())), Some((1, "ProxyA")));

        // Domain keyword
        let r = match_rules(&rows, yaml, None, &RuleMatchInput { target: "my-kwtest-host.net".into(), ..Default::default() }).unwrap();
        assert_eq!(r.matched.as_ref().map(|m| (m.row_index, m.proxy.as_str())), Some((2, "ProxyB")));

        // Domain wildcard single label vs multi label
        let r = match_rules(&rows, yaml, None, &RuleMatchInput { target: "sub.wild.io".into(), ..Default::default() }).unwrap();
        assert_eq!(r.matched.as_ref().map(|m| (m.row_index, m.proxy.as_str())), Some((3, "ProxyW")));
        let r_multi = match_rules(&rows, yaml, None, &RuleMatchInput { target: "a.b.wild.io".into(), dst_port: Some(22), process: Some("ssh".into()), ..Default::default() }).unwrap();
        assert_eq!(r_multi.matched.as_ref().map(|m| (m.row_index, m.proxy.as_str())), Some((8, "Fallback")));
        assert!(r_multi.preceding_uncertain.is_empty());

        // IP-CIDR v4 & v6
        let r = match_rules(&rows, yaml, None, &RuleMatchInput { target: "10.1.2.3".into(), ..Default::default() }).unwrap();
        assert_eq!(r.matched.as_ref().map(|m| (m.row_index, m.proxy.as_str())), Some((4, "DIRECT")));
        let r = match_rules(&rows, yaml, None, &RuleMatchInput { target: "2001:db8::cafe".into(), ..Default::default() }).unwrap();
        assert_eq!(r.matched.as_ref().map(|m| (m.row_index, m.proxy.as_str())), Some((5, "DIRECT")));

        // DST-PORT range
        let r = match_rules(&rows, yaml, None, &RuleMatchInput { target: "unmatched.test:8050".into(), ..Default::default() }).unwrap();
        assert_eq!(r.matched.as_ref().map(|m| (m.row_index, m.proxy.as_str())), Some((6, "PortProxy")));
        assert!(r.preceding_uncertain.is_empty());

        // PROCESS-NAME with full path input
        let r = match_rules(&rows, yaml, None, &RuleMatchInput { target: "unmatched.test:22".into(), dst_port: None, process: Some("/usr/bin/curl".into()), ..Default::default() }).unwrap();
        assert_eq!(r.matched.as_ref().map(|m| (m.row_index, m.proxy.as_str())), Some((7, "ProcProxy")));
        assert!(r.preceding_uncertain.is_empty());
    }

    #[test]
    fn match_rules_skips_disabled_rules_and_reports_honest_preceding_uncertain() {
        let yaml = r#"
rules:
  - DOMAIN-SUFFIX,example.com,DisabledProxy
  - IP-CIDR,192.168.0.0/16,LAN
  - IP-CIDR,10.0.0.0/8,LAN-NoResolve,no-resolve
  - GEOIP,CN,DIRECT
  - GEOSITE,cn,DIRECT
  - DST-PORT,443,HttpsProxy
  - PROCESS-NAME,firefox,BrowserProxy
  - DOMAIN,app.example.com,ActiveProxy
  - GEOIP,US,AfterMatchShouldNotAppear
  - MATCH,Fallback
"#;
        let disabled_key = rule_key("DOMAIN-SUFFIX", "example.com", "DisabledProxy", 0);
        let rows = test_match_rows(yaml, &[&disabled_key]);

        let res = match_rules(
            &rows,
            yaml,
            None,
            &RuleMatchInput {
                target: "app.example.com".to_string(),
                dst_port: None,
                process: None,
                ..Default::default()
            },
        )
        .unwrap();

        // Row 0 was disabled so it was skipped and recorded.
        assert_eq!(res.skipped_disabled.len(), 1);
        assert_eq!(res.skipped_disabled[0].row_index, 0);
        assert_eq!(res.skipped_disabled[0].proxy, "DisabledProxy");

        // Confirmed match is row 7 (ActiveProxy).
        let hit = res.matched.as_ref().expect("should match row 7");
        assert_eq!(hit.row_index, 7);
        assert_eq!(hit.proxy, "ActiveProxy");

        // Preceding uncertain should include rows 1 (IP-CIDR no no-resolve), 3 (GEOIP no no-resolve),
        // 4 (GEOSITE), 5 (DST-PORT missing port), 6 (PROCESS-NAME missing process).
        // Row 2 (IP-CIDR with no-resolve) MUST NOT be uncertain; row 8 (after match) MUST NOT be included.
        let uncertain_indices: Vec<usize> = res.preceding_uncertain.iter().map(|u| u.row_index).collect();
        assert_eq!(uncertain_indices, vec![1, 3, 4, 5, 6]);
        assert!(res.preceding_uncertain[0].needs_dns); // IP-CIDR without no-resolve
        assert!(res.preceding_uncertain[1].needs_dns); // GEOIP without no-resolve
        assert!(!res.preceding_uncertain[2].needs_dns); // GEOSITE
        assert!(!res.preceding_uncertain[3].needs_dns); // DST-PORT
        assert!(!res.preceding_uncertain[4].needs_dns); // PROCESS-NAME
    }

    #[test]
    fn match_rules_penetrates_inline_yaml_text_and_mrs_providers_and_handles_missing_or_oversized() {
        let dir = std::env::temp_dir().join(format!("billow-match-rules-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("rules")).unwrap();

        fs::write(dir.join("domain.mrs"), include_bytes!("../testdata/domain.mrs")).unwrap();
        fs::write(dir.join("ipcidr.mrs"), include_bytes!("../testdata/ipcidr.mrs")).unwrap();
        fs::write(
            dir.join("yaml_classical.yaml"),
            "payload:\n  - DOMAIN-SUFFIX,yaml-hit.org\n  - IP-CIDR,172.16.0.0/12,no-resolve\n",
        )
        .unwrap();
        // Create an oversized file (> 8 MiB).
        fs::write(dir.join("huge.txt"), vec![b'a'; (crate::resources::MAX_PREVIEW_BYTES as usize) + 16]).unwrap();

        let yaml = r#"
rule-providers:
  inline_set:
    type: inline
    behavior: classical
    payload:
      - DOMAIN,inline.test
  yaml_set:
    type: file
    path: ./yaml_classical.yaml
    behavior: classical
    format: yaml
  mrs_domain:
    type: file
    path: ./domain.mrs
    behavior: domain
    format: mrs
  mrs_ip:
    type: file
    path: ./ipcidr.mrs
    behavior: ipcidr
    format: mrs
  missing_set:
    type: http
    url: https://example.invalid/missing.yaml
    behavior: domain
  huge_set:
    type: file
    path: ./huge.txt
    behavior: domain
    format: text
rules:
  - RULE-SET,missing_set,MissingOut
  - RULE-SET,huge_set,HugeOut
  - RULE-SET,inline_set,InlineOut
  - RULE-SET,yaml_set,YamlOut
  - RULE-SET,mrs_domain,MrsDomainOut
  - RULE-SET,mrs_ip,MrsIpOut
  - MATCH,Fallback
"#;
        let rows = test_match_rows(yaml, &[]);

        // 1. MRS domain penetration (`+.google.com` in testdata/domain.mrs) with preceding missing & huge sets.
        let r_mrs_domain = match_rules(
            &rows,
            yaml,
            Some(&dir),
            &RuleMatchInput { target: "mail.google.com".into(), ..Default::default() },
        )
        .unwrap();
        let hit = r_mrs_domain.matched.as_ref().expect("should hit mrs_domain");
        assert_eq!(hit.row_index, 4);
        assert_eq!(hit.proxy, "MrsDomainOut");
        assert_eq!(hit.sub_rule.as_deref(), Some("+.google.com"));
        // missing_set (row 0) and huge_set (row 1) should be reported as preceding_uncertain with provider_name.
        assert_eq!(r_mrs_domain.preceding_uncertain.len(), 2);
        assert_eq!(r_mrs_domain.preceding_uncertain[0].provider_name.as_deref(), Some("missing_set"));
        assert_eq!(r_mrs_domain.preceding_uncertain[1].provider_name.as_deref(), Some("huge_set"));

        // 2. MRS IP-CIDR penetration (`2001:db8::/32` in testdata/ipcidr.mrs).
        // Notice: missing_set and huge_set have behavior: domain, so for an IP input they are fast-pathed to NotMatched!
        let r_mrs_ip = match_rules(
            &rows,
            yaml,
            Some(&dir),
            &RuleMatchInput { target: "2001:db8::42".into(), ..Default::default() },
        )
        .unwrap();
        let hit = r_mrs_ip.matched.as_ref().expect("should hit mrs_ip");
        assert_eq!(hit.row_index, 5);
        assert_eq!(hit.proxy, "MrsIpOut");
        assert_eq!(hit.sub_rule.as_deref(), Some("2001:db8::/32"));
        assert!(r_mrs_ip.preceding_uncertain.is_empty());

        // 3. Inline penetration.
        let r_inline = match_rules(
            &rows,
            yaml,
            Some(&dir),
            &RuleMatchInput { target: "inline.test".into(), ..Default::default() },
        )
        .unwrap();
        assert_eq!(r_inline.matched.as_ref().map(|m| (m.row_index, m.sub_rule.as_deref())), Some((2, Some("DOMAIN,inline.test"))));

        // 4. YAML classical penetration.
        let r_yaml = match_rules(
            &rows,
            yaml,
            Some(&dir),
            &RuleMatchInput { target: "api.yaml-hit.org".into(), ..Default::default() },
        )
        .unwrap();
        assert_eq!(r_yaml.matched.as_ref().map(|m| (m.row_index, m.sub_rule.as_deref())), Some((3, Some("DOMAIN-SUFFIX,yaml-hit.org"))));

        // 5. Pure domain reaching mrs_ip (without no-resolve) -> mrs_ip recorded in preceding_uncertain with needs_dns: true, then hits MATCH.
        let r_fallback = match_rules(
            &rows,
            yaml,
            Some(&dir),
            &RuleMatchInput { target: "unknown-domain.example".into(), ..Default::default() },
        )
        .unwrap();
        assert_eq!(r_fallback.matched.as_ref().map(|m| m.row_index), Some(6));
        let ip_uncertain = r_fallback
            .preceding_uncertain
            .iter()
            .find(|u| u.provider_name.as_deref() == Some("mrs_ip"))
            .expect("mrs_ip should be marked uncertain for domain without no-resolve");
        assert!(ip_uncertain.needs_dns);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn traffic_samples_decode_host_and_process_only_for_insights() {
        let body = r#"{"connections":[
            {"id":"a","upload":1,"download":2,"chains":["HK"],"metadata":{"host":"www.example.com","process":"curl"}},
            {"id":"b","upload":1,"download":2,"chains":["HK"],"metadata":{"host":"","sniffHost":"api.example.org","processPath":"C:\\Apps\\Chrome\\chrome.exe"}},
            {"id":"c","upload":1,"download":2,"chains":["DIRECT"],"metadata":{"destinationIP":"1.2.3.4","processPath":"/usr/bin/ssh"}},
            {"id":"d","upload":1,"download":2,"chains":["DIRECT"],"metadata":{"host":""}},
            {"id":"e","upload":1,"download":2,"chains":["DIRECT"]}
        ]}"#;
        // Off: the metadata object is skipped exactly like before (R9).
        let plain = traffic_history_sample(body).unwrap();
        assert!(plain.connections.iter().all(|row| row.meta.is_none()));
        assert!(traffic_history_sample_with(body, false).unwrap().connections.iter().all(|row| row.meta.is_none()));

        let rows = traffic_history_sample_with(body, true).unwrap().connections;
        let meta = |index: usize| rows[index].meta.clone();
        assert_eq!(meta(0), Some(ConnectionTrafficMeta { host: Some("www.example.com".into()), process: Some("curl".into()) }));
        assert_eq!(meta(1), Some(ConnectionTrafficMeta { host: Some("api.example.org".into()), process: Some("chrome.exe".into()) }));
        assert_eq!(meta(2), Some(ConnectionTrafficMeta { host: Some("1.2.3.4".into()), process: Some("ssh".into()) }));
        assert_eq!(meta(3), None);
        assert_eq!(meta(4), None);
        // The flag is scoped to one decode and never leaks into the next.
        assert!(traffic_history_sample(body).unwrap().connections.iter().all(|row| row.meta.is_none()));
    }

    #[test]
    fn billow_route_rows_decode_host_and_process_for_insights() {
        // Billow Rust splits route rows by host and process (R7).
        let body = r#"{"byChain":true,"uploadTotal":30,"downloadTotal":60,
            "unattributed":{"upload":0,"download":0},"connections":[
            {"id":"chain-0","chains":["HK","Proxy"],"profile":{"id":"p1"},
                "metadata":{"host":"api.github.com","sniffHost":"","process":"curl","processPath":"/usr/bin/curl"},
                "upload":10,"download":20},
            {"id":"chain-1","chains":["HK","Proxy"],"profile":{"id":"p1"},
                "metadata":{"host":"","sniffHost":"cdn.example.com","process":"","processPath":"/Applications/Safari.app/Contents/MacOS/Safari"},
                "upload":15,"download":30},
            {"id":"chain-2","chains":["HK","Proxy"],"profile":{"id":"p1"},"upload":5,"download":10}
        ]}"#;
        let sample = traffic_history_sample_with(body, true).unwrap();
        assert!(sample.by_chain);
        let rows = sample.connections;
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].meta, Some(ConnectionTrafficMeta { host: Some("api.github.com".into()), process: Some("curl".into()) }));
        assert_eq!(rows[1].meta, Some(ConnectionTrafficMeta { host: Some("cdn.example.com".into()), process: Some("Safari".into()) }));
        assert_eq!(rows[2].meta, None);
        assert_eq!(rows.iter().map(|row| (row.upload, row.download)).fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1)), (30, 60));
        assert!(traffic_history_sample(body).unwrap().connections.iter().all(|row| row.meta.is_none()));
    }

    #[test]
    fn explicit_rule_precedes_a_direct_geosite_classification() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("GeoSite.dat"),
            geo_match::test_fixtures::build_geosite_dat(&[("CN", &[(2, "files.example.test", &[])])])
        ).unwrap();
        for (prepend, expected) in [("", "DIRECT"), ("  - DOMAIN-SUFFIX,files.example.test,Route\n", "Route")] {
            let yaml = format!("rules:\n{prepend}  - GEOSITE,cn,DIRECT\n  - MATCH,REJECT\n");
            let rows = test_match_rows(&yaml, &[]);
            let result = match_rules_with_options(&rows, &yaml, None, Some(dir.path()), None,
                &RuleMatchInput { target: "api.files.example.test".into(), ..Default::default() },
                crate::engine::Engine::Mihomo).unwrap();
            assert_eq!(result.matched.unwrap().proxy, expected);
            assert!(!result.dns_used);
        }
    }

    #[test]
    fn match_rules_evaluates_geo_regex_src_network_logic_subrule_and_optional_dns() {
        use geo_match::test_fixtures::*;
        let dir = std::env::temp_dir().join(format!("billow-match-geo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        fs::write(
            dir.join("GeoSite.dat"),
            build_geosite_dat(&[("cn", &[(2, "baidu.com", &[])])]),
        )
        .unwrap();
        fs::write(
            dir.join("Country.mmdb"),
            build_simple_mmdb(
                "GeoLite2-Country",
                &build_country_mmdb_entry("US"),
                &build_country_mmdb_entry("CN"),
            ),
        )
        .unwrap();
        fs::write(
            dir.join("ASN.mmdb"),
            build_simple_mmdb(
                "GeoLite2-ASN",
                &build_asn_mmdb_entry(13335, "Cloudflare"),
                &build_asn_mmdb_entry(4134, "ChinaNet"),
            ),
        )
        .unwrap();

        let yaml = r#"
sub-rules:
  media:
    - AND,((DOMAIN-REGEX,^stream\d+\.tv$),(NETWORK,udp)),UdpMedia
    - DOMAIN-SUFFIX,tv,TcpMedia
rules:
  - SUB-RULE,(DOMAIN-SUFFIX,tv),media
  - NOT,((OR,((PROCESS-NAME,curl),(PROCESS-NAME,wget)))),OtherProcDirect
  - PROCESS-NAME-REGEX,^ch(rome|romium)$,BrowserRegex
  - PROCESS-PATH-REGEX,/opt/apps/.*,OptAppRegex
  - SRC-IP-CIDR,192.168.10.0/24,LanSrc
  - NETWORK,udp,UdpOnly
  - IP-SUFFIX,0.0.0.7/8,TailSeven,no-resolve
  - GEOSITE,cn,CnSite
  - GEOIP,CN,CnIp
  - IP-ASN,13335,CloudflareAsn
  - MATCH,Fallback
"#;
        let rows = test_match_rows(yaml, &[]);

        // 1. SUB-RULE + AND + DOMAIN-REGEX + NETWORK
        let r_sub = match_rules_with_options(
            &rows,
            yaml,
            Some(&dir),
            Some(&dir),
            None,
            &RuleMatchInput {
                target: "stream7.tv".into(),
                network: Some("udp".into()),
                process: Some("curl".into()),
                ..Default::default()
            },
            crate::engine::Engine::Mihomo,
        )
        .unwrap();
        let hit = r_sub.matched.as_ref().expect("sub-rule match");
        assert_eq!(hit.row_index, 0);
        assert_eq!(hit.proxy, "UdpMedia");
        assert!(hit.sub_rule.as_deref().unwrap().contains("DOMAIN-REGEX"));

        // 2. NOT(OR(PROCESS-NAME)) matches when process is neither curl nor wget
        let r_not = match_rules_with_options(
            &rows,
            yaml,
            Some(&dir),
            Some(&dir),
            None,
            &RuleMatchInput {
                target: "example.org".into(),
                process: Some("safari".into()),
                ..Default::default()
            },
            crate::engine::Engine::Mihomo,
        )
        .unwrap();
        assert_eq!(r_not.matched.as_ref().map(|m| m.proxy.as_str()), Some("OtherProcDirect"));

        // 3. SRC-IP-CIDR, NETWORK, IP-SUFFIX, GEOSITE, GEOIP, IP-ASN
        let r_src = match_rules_with_options(
            &rows,
            yaml,
            Some(&dir),
            Some(&dir),
            None,
            &RuleMatchInput {
                target: "example.org".into(),
                process: Some("curl".into()),
                src_ip: Some("192.168.10.42".into()),
                network: Some("tcp".into()),
                ..Default::default()
            },
            crate::engine::Engine::Mihomo,
        )
        .unwrap();
        assert_eq!(r_src.matched.as_ref().map(|m| m.proxy.as_str()), Some("LanSrc"));

        let r_suffix = match_rules_with_options(
            &rows,
            yaml,
            Some(&dir),
            Some(&dir),
            None,
            &RuleMatchInput {
                target: "10.20.30.7".into(),
                process: Some("curl".into()),
                src_ip: Some("10.0.0.1".into()),
                network: Some("tcp".into()),
                ..Default::default()
            },
            crate::engine::Engine::Mihomo,
        )
        .unwrap();
        assert_eq!(r_suffix.matched.as_ref().map(|m| m.proxy.as_str()), Some("TailSeven"));

        let r_geosite = match_rules_with_options(
            &rows,
            yaml,
            Some(&dir),
            Some(&dir),
            None,
            &RuleMatchInput {
                target: "www.baidu.com".into(),
                process: Some("curl".into()),
                src_ip: Some("10.0.0.1".into()),
                network: Some("tcp".into()),
                ..Default::default()
            },
            crate::engine::Engine::Mihomo,
        )
        .unwrap();
        assert_eq!(r_geosite.matched.as_ref().map(|m| m.proxy.as_str()), Some("CnSite"));
        assert!(!r_geosite.dns_used);

        // 4. Optional DNS resolution hits GEOIP/IP-ASN and reports resolved_ips
        let resolver_cn = |_host: &str| DnsResolveOutcome {
            ips: vec!["200.1.2.3".parse().unwrap()],
            fake_ip_detected: false,
            error: None,
        };
        let r_dns_cn = match_rules_with_resolver(
            &rows,
            yaml,
            Some(&dir),
            Some(&dir),
            &RuleMatchInput {
                target: "cn-domain.test".into(),
                process: Some("curl".into()),
                src_ip: Some("10.0.0.1".into()),
                network: Some("tcp".into()),
                resolve_dns: true,
                ..Default::default()
            },
            crate::engine::Engine::Mihomo,
            Some(&resolver_cn),
        )
        .unwrap();
        assert_eq!(r_dns_cn.matched.as_ref().map(|m| m.proxy.as_str()), Some("CnIp"));
        assert!(r_dns_cn.dns_used);
        assert_eq!(r_dns_cn.resolved_ips, vec!["200.1.2.3"]);
        assert!(!r_dns_cn.fake_ip_detected);

        let resolver_cf = |_host: &str| DnsResolveOutcome {
            ips: vec!["1.1.1.1".parse().unwrap()],
            fake_ip_detected: false,
            error: None,
        };
        let r_dns_asn = match_rules_with_resolver(
            &rows,
            yaml,
            Some(&dir),
            Some(&dir),
            &RuleMatchInput {
                target: "cf.test".into(),
                process: Some("curl".into()),
                src_ip: Some("10.0.0.1".into()),
                network: Some("tcp".into()),
                resolve_dns: true,
                ..Default::default()
            },
            crate::engine::Engine::Mihomo,
            Some(&resolver_cf),
        )
        .unwrap();
        assert_eq!(r_dns_asn.matched.as_ref().map(|m| m.proxy.as_str()), Some("CloudflareAsn"));

        // 5. FakeIP protection: when resolver only sees FakeIP, GEOIP/IP-ASN stay Uncertain (no false match)
        let resolver_fake = |_host: &str| DnsResolveOutcome {
            ips: Vec::new(),
            fake_ip_detected: true,
            error: None,
        };
        let r_fake = match_rules_with_resolver(
            &rows,
            yaml,
            Some(&dir),
            Some(&dir),
            &RuleMatchInput {
                target: "fake.test".into(),
                process: Some("curl".into()),
                src_ip: Some("10.0.0.1".into()),
                network: Some("tcp".into()),
                resolve_dns: true,
                ..Default::default()
            },
            crate::engine::Engine::Mihomo,
            Some(&resolver_fake),
        )
        .unwrap();
        assert!(r_fake.dns_used);
        assert!(r_fake.fake_ip_detected);
        assert!(r_fake.resolved_ips.is_empty());
        assert_eq!(r_fake.matched.as_ref().map(|m| m.proxy.as_str()), Some("Fallback"));
        assert!(r_fake.preceding_uncertain.iter().any(|u| u.reason.contains("FakeIP")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn direct_dns_udp_doh_and_compare_query_work_offline() {
        use std::io::Write;
        use std::net::TcpListener;

        assert!(is_fake_ip("198.18.0.1".parse().unwrap()));
        assert!(is_fake_ip("198.19.255.254".parse().unwrap()));
        assert!(is_fake_ip("fdfe:dcba:9876::1".parse().unwrap()));
        assert!(!is_fake_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_fake_ip("fd00::1".parse().unwrap()));

        // Helper to craft a minimal DNS A-record response echoing the request's ID and question.
        let build_a_response = |req: &[u8], ip: [u8; 4]| -> Vec<u8> {
            let mut resp = Vec::new();
            resp.extend_from_slice(&req[0..2]); // ID
            resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, NOERROR
            resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
            resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&req[12..]); // Question
            // Answer: pointer to offset 12 (0xc00c), A (1), IN (1), TTL 300, RDLEN 4, IP
            resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4]);
            resp.extend_from_slice(&ip);
            resp
        };

        // 1. Loopback UDP mock DNS server
        let udp_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let _ = udp_sock.set_read_timeout(Some(Duration::from_secs(2)));
        let udp_addr = udp_sock.local_addr().unwrap();
        let udp_server = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            if let Ok((len, peer)) = udp_sock.recv_from(&mut buf) {
                assert!(len >= 12, "DNS UDP query too short: {len}");
                let resp = build_a_response(&buf[..len], [93, 184, 216, 34]);
                let _ = udp_sock.send_to(&resp, peer);
            }
        });
        let udp_res = dns_query_direct(
            "example.com",
            "A",
            Some(&udp_addr.to_string()),
            Duration::from_secs(2),
        );
        udp_server.join().unwrap();
        assert_eq!(udp_res.status, Some(0));
        assert!(udp_res.error.is_none());
        assert_eq!(udp_res.answers.len(), 1);
        assert_eq!(udp_res.answers[0].value, "93.184.216.34");
        assert_eq!(udp_res.answers[0].ttl, 300);

        // 2. Loopback DoH (RFC 8484 POST) mock server
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let doh_addr = listener.local_addr().unwrap();
        let doh_server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                let mut data = Vec::new();
                let mut buf = [0u8; 1024];
                let mut header_end: Option<usize> = None;
                let mut content_length: Option<usize> = None;
                loop {
                    if let (Some(end), Some(len)) = (header_end, content_length) {
                        if data.len() >= end + len {
                            break;
                        }
                    }
                    if data.len() >= 65_536 {
                        break;
                    }
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            data.extend_from_slice(&buf[..n]);
                            if header_end.is_none() {
                                if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                                    let end = pos + 4;
                                    let headers =
                                        std::str::from_utf8(&data[..pos]).unwrap_or_default();
                                    let parsed_len = headers
                                        .lines()
                                        .find_map(|line| {
                                            let (k, v) = line.split_once(':')?;
                                            if k.trim().eq_ignore_ascii_case("content-length") {
                                                v.trim().parse::<usize>().ok()
                                            } else {
                                                None
                                            }
                                        })
                                        .unwrap_or(0);
                                    header_end = Some(end);
                                    content_length = Some(parsed_len);
                                }
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                if let (Some(end), Some(len)) = (header_end, content_length) {
                    if len >= 12 && data.len() >= end + len {
                        let body = &data[end..end + len];
                        let dns_resp = build_a_response(body, [1, 1, 1, 1]);
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            dns_resp.len()
                        );
                        let _ = stream.write_all(header.as_bytes());
                        let _ = stream.write_all(&dns_resp);
                        let _ = stream.flush();
                    }
                }
            }
        });
        let doh_res = dns_query_direct(
            "cloudflare.com",
            "A",
            Some(&format!("HTTP://{doh_addr}/dns-query")),
            Duration::from_secs(2),
        );
        doh_server.join().unwrap();
        assert_eq!(doh_res.status, Some(0));
        assert_eq!(doh_res.answers[0].value, "1.1.1.1");

        // 3. Compare detects FakeIP & divergence
        let proxy_fake = DnsQueryResult {
            name: "example.com".into(),
            qtype: "A".into(),
            status: Some(0),
            answers: vec![DnsAnswer {
                kind: "A".into(),
                value: "198.18.0.42".into(),
                ttl: 1,
            }],
            elapsed_ms: 2,
            error: None,
        };
        let cmp = dns_compare_query_with(udp_res.clone(), proxy_fake, udp_addr.to_string());
        assert!(cmp.fake_ip_detected);
        assert!(cmp.differs);

        let cmp_same = dns_compare_query_with(udp_res.clone(), udp_res, udp_addr.to_string());
        assert!(!cmp_same.fake_ip_detected);
        assert!(!cmp_same.differs);
    }

    #[test]
    fn sub_rule_preserves_preceding_uncertain_entries_before_fallback_match() {
        let yaml = r#"
sub-rules:
  media:
    - DST-PORT,8443,HighPort
    - GEOIP,JP,Japan
    - MATCH,DefaultMedia
  fallthrough:
    - DST-PORT,9000,SpecialPort
rules:
  - SUB-RULE,(DOMAIN-SUFFIX,media.example.com),media
  - SUB-RULE,(DOMAIN-SUFFIX,edge.example.com),fallthrough
  - MATCH,Fallback
"#;
        let rows = test_match_rows(yaml, &[]);

        // 1. Without dst_port and without DNS/GEO DB, DST-PORT & GEOIP sub-rules are
        // uncertain ahead of MATCH,DefaultMedia and MUST be surfaced in preceding_uncertain.
        let res = match_rules_with_options(
            &rows,
            yaml,
            None,
            None,
            None,
            &RuleMatchInput {
                target: "cdn.media.example.com".into(),
                ..Default::default()
            },
            crate::engine::Engine::Mihomo,
        )
        .unwrap();
        let hit = res.matched.as_ref().expect("fallback sub-rule matches");
        assert_eq!(hit.row_index, 0);
        assert_eq!(hit.proxy, "DefaultMedia");
        assert_eq!(hit.sub_rule.as_deref(), Some("MATCH,DefaultMedia"));
        assert_eq!(res.preceding_uncertain.len(), 2);
        assert_eq!(res.preceding_uncertain[0].row_index, 0);
        assert_eq!(res.preceding_uncertain[0].kind, "DST-PORT");
        assert_eq!(res.preceding_uncertain[0].proxy, "HighPort");
        assert_eq!(res.preceding_uncertain[1].row_index, 0);
        assert_eq!(res.preceding_uncertain[1].kind, "GEOIP");
        assert_eq!(res.preceding_uncertain[1].proxy, "Japan");
        assert!(res.preceding_uncertain[1].needs_dns);

        // 2. When a SUB-RULE falls through without matching any sub-rule, its uncertain
        // sub-rules remain recorded ahead of the top-level MATCH,Fallback.
        let res_ft = match_rules_with_options(
            &rows,
            yaml,
            None,
            None,
            None,
            &RuleMatchInput {
                target: "api.edge.example.com".into(),
                ..Default::default()
            },
            crate::engine::Engine::Mihomo,
        )
        .unwrap();
        let hit_ft = res_ft.matched.as_ref().expect("top-level fallback matches");
        assert_eq!(hit_ft.row_index, 2);
        assert_eq!(hit_ft.proxy, "Fallback");
        assert_eq!(res_ft.preceding_uncertain.len(), 1);
        assert_eq!(res_ft.preceding_uncertain[0].row_index, 1);
        assert_eq!(res_ft.preceding_uncertain[0].kind, "DST-PORT");
        assert_eq!(res_ft.preceding_uncertain[0].proxy, "SpecialPort");

        // 3. Disabled SUB-RULE must not leak uncertain sub-rules into preceding_uncertain.
        let mut disabled_rows = test_match_rows(yaml, &[]);
        disabled_rows[0].disabled = true;
        let res_disabled = match_rules_with_options(
            &disabled_rows,
            yaml,
            None,
            None,
            None,
            &RuleMatchInput {
                target: "cdn.media.example.com".into(),
                ..Default::default()
            },
            crate::engine::Engine::Mihomo,
        )
        .unwrap();
        assert_eq!(
            res_disabled.matched.as_ref().map(|m| m.proxy.as_str()),
            Some("Fallback")
        );
        assert!(res_disabled.preceding_uncertain.is_empty());
    }

    /// Selections and members as a running controller reports them.
    fn live_groups() -> crate::nodes::RuntimeCatalog {
        let member = |kind: &str| serde_json::json!({ "type": kind });
        crate::nodes::runtime_catalog(&serde_json::json!({ "proxies": {
            "Main": { "type": "Selector", "all": ["Auto", "Spare", "HK"], "now": "Auto" },
            "Auto": { "type": "URLTest", "all": ["HK", "Nested", "Relay"], "now": "HK" },
            "Nested": { "type": "Selector", "all": ["JP", "Deep"], "now": "JP" },
            "Deep": { "type": "Selector", "all": ["JP"], "now": "JP" },
            "Spare": { "type": "Selector", "all": ["HK", "JP"], "now": "HK" },
            "Transit": { "type": "Fallback", "all": ["JP"], "now": "JP" },
            "Loop": { "type": "Selector", "all": ["Loop2"], "now": "Loop2" },
            "Loop2": { "type": "Selector", "all": ["Loop"], "now": "Loop" },
            "Pending": { "type": "Selector", "all": ["Spare", "HK"] },
            "GLOBAL": { "type": "Selector", "all": ["Main", "Spare"], "now": "Main" },
            "HK": member("Shadowsocks"),
            "JP": member("Shadowsocks"),
            "Relay": { "type": "Shadowsocks", "dialer-proxy": "Transit" }
        }}))
        .unwrap()
    }

    fn usage(config: &str, group: &str) -> GroupUsage {
        group_usage(&serde_yaml::from_str(config).unwrap(), &live_groups(), group)
    }

    #[test]
    fn group_usage_follows_rules_through_current_choices() {
        use GroupUsage::*;
        let config = "rules: ['DOMAIN,a.example,Main', 'MATCH,DIRECT']";
        for (group, expected) in [
            ("Main", Used),     // named by a rule
            ("Auto", Used),     // the current choice of Main
            ("Nested", Used),   // any member of an automatic group
            ("Spare", Unused),  // listed in Main, not chosen
            ("Deep", Unused),   // listed in Nested, not chosen
            ("Loop", Unused),
            ("GLOBAL", Unused),
            ("Transit", Used),  // carries the Relay node inside Auto
            ("Missing", Unknown),
        ] {
            assert_eq!(usage(config, group), expected, "{group}");
        }
        // Cycles end; logic rules, rule sets and modifiers all name a policy.
        assert_eq!(usage("rules: ['MATCH,Loop']", "Spare"), Unused);
        assert_eq!(usage("rules: ['MATCH,Loop']", "Loop2"), Used);
        for rule in [
            "AND,((NETWORK,UDP),(DST-PORT,443)),Spare",
            "NOT,((DOMAIN,Main)),Spare",
            "RULE-SET,Main,Spare,no-resolve",
            "IP-CIDR,1.1.1.0/24,Spare,no-resolve",
        ] {
            let config = format!("rules: ['{rule}']");
            assert_eq!(usage(&config, "Spare"), Used, "{rule}");
            assert_eq!(usage(&config, "Main"), Unused, "{rule}");
        }
    }

    #[test]
    fn group_usage_covers_sub_rules_inbounds_and_dialers() {
        use GroupUsage::*;
        let sub = "
rules: ['SUB-RULE,(NETWORK,tcp),first', 'MATCH,DIRECT']
sub-rules:
  first: ['SUB-RULE,(DOMAIN,b.example),second', 'SUB-RULE,(DOMAIN,c.example),first']
  second: ['MATCH,Spare']
  orphan: ['MATCH,Main']
";
        assert_eq!(usage(sub, "Spare"), Used);
        assert_eq!(usage(sub, "Main"), Unused, "nothing enters the orphan list");
        assert_eq!(usage(&sub.replace("  second: ['MATCH,Spare']\n", ""), "Spare"), Unknown);

        let with = |extra: &str| format!("rules: ['MATCH,DIRECT']\nsub-rules: {{ inner: ['MATCH,Main'] }}\n{extra}");
        for extra in [
            "listeners: [{ name: in, type: mixed, port: 1, proxy: Spare }]",
            "tunnels: ['tcp,127.0.0.1:1,a.example:80,Spare']",
            "tunnels: [{ network: [tcp], address: '127.0.0.1:1', target: 'a.example:80', proxy: Spare }]",
        ] {
            assert_eq!(usage(&with(extra), "Spare"), Used, "{extra}");
        }
        assert_eq!(usage(&with("listeners: [{ name: in, type: mixed, port: 1, rule: inner }]"), "Main"), Used);
        assert_eq!(
            usage(&with("listeners: [{ name: in, type: mixed, port: 1, rule: inner, proxy: DIRECT }]"), "Main"),
            Unused,
            "a listener with a proxy skips its rules"
        );
        assert_eq!(
            usage(&with("listeners: [{ name: billow-probe, type: mixed, port: 1, proxy: Spare }]"), "Spare"),
            Unused,
            "Billow's own probe does not count"
        );

        let dialer = "
rules: ['MATCH,HK']
proxies: [{ name: HK, type: ss, dialer-proxy: Spare }, { name: JP, type: ss, dialer-proxy: Main }]
";
        assert_eq!(usage(dialer, "Spare"), Used);
        assert_eq!(usage(dialer, "Main"), Unused, "JP itself carries nothing");
    }

    #[test]
    fn group_usage_stays_unknown_without_enough_evidence() {
        use GroupUsage::*;
        assert_eq!(usage("rules: ['MATCH,Pending']", "Spare"), Unknown, "current choice not reported");
        assert_eq!(usage("rules: ['MATCH,Pending']", "Main"), Unused);
        assert_eq!(usage("rules: [broken]", "Spare"), Unknown);
        for extra in [
            "dns: { nameserver: ['https://1.1.1.1/dns-query#h3=true&Spare'] }",
            "dns: { nameserver-policy: { '+.example': ['tls://1.1.1.1#Sp%61re'] } }",
            "rule-providers: { ads: { type: http, proxy: Spare } }",
        ] {
            let config = format!("rules: ['MATCH,DIRECT']\n{extra}");
            assert_eq!(usage(&config, "Spare"), Unknown, "{extra}");
            assert_eq!(usage(&config, "Main"), Unused, "{extra}");
        }
        let config = serde_yaml::from_str("rules: ['MATCH,DIRECT']\nproxy-groups: [{ name: Spare, type: select }]").unwrap();
        let offline = crate::nodes::RuntimeCatalog::default();
        assert_eq!(group_usage(&config, &offline, "Spare"), Unknown, "groups not loaded yet");
    }

    #[test]
    fn read_connections_parses_billow_rust_lineage_and_inbound_metadata() {
        let body = r#"{
            "uploadTotal": 100,
            "downloadTotal": 200,
            "connections": [{
                "id": "conn-1",
                "metadata": {
                    "network": "tcp",
                    "type": "Mixed",
                    "sourceIP": "127.0.0.1",
                    "sourcePort": "50000",
                    "destinationIP": "1.1.1.1",
                    "destinationPort": "443",
                    "host": "api.openai.com",
                    "inboundName": "WSL 代理",
                    "process": "curl.exe",
                    "processPath": "C:\\Windows\\System32\\curl.exe",
                    "processPid": 4242,
                    "matchOrigin": "cli",
                    "appRuleId": "ide-rule",
                    "splitLaneId": "lane-ai",
                    "sessionId": "cli-sess-1",
                    "lineage": [
                        {
                            "pid": 4242,
                            "creation_time": 10,
                            "ppid": 1000,
                            "name": "curl.exe",
                            "image_path": "C:\\Windows\\System32\\curl.exe",
                            "redacted_cmdline": "curl --header [REDACTED]",
                            "cwd": "C:\\work",
                            "msix_package_family": null,
                            "tombstone": false
                        },
                        {
                            "pid": 1000,
                            "creation_time": 5,
                            "ppid": null,
                            "name": "cursor.exe",
                            "image_path": "C:\\Apps\\cursor.exe",
                            "redacted_cmdline": "cursor",
                            "cwd": "C:\\work",
                            "msix_package_family": null,
                            "tombstone": true
                        }
                    ]
                },
                "upload": 10,
                "download": 20,
                "start": "2027-01-01T00:00:00Z",
                "chains": ["JP-01", "AI"],
                "rule": "AppRule",
                "rulePayload": "ide-rule"
            }]
        }"#;
        let reading = read_connections(body);
        assert_eq!(reading.rows.len(), 1);
        let row = &reading.rows[0];
        assert_eq!(row.inbound_name.as_deref(), Some("WSL 代理"));
        assert_eq!(row.process_path.as_deref(), Some("C:\\Windows\\System32\\curl.exe"));
        assert_eq!(row.process_pid, Some(4242));
        assert_eq!(row.match_origin.as_deref(), Some("cli"));
        assert_eq!(row.app_rule_id.as_deref(), Some("ide-rule"));
        assert_eq!(row.split_lane_id.as_deref(), Some("lane-ai"));
        assert_eq!(row.session_id.as_deref(), Some("cli-sess-1"));
        assert_eq!(row.lineage.len(), 2);
        assert_eq!(row.lineage[0].pid, 4242);
        assert!(row.lineage[1].tombstone);
    }

    #[test]
    fn diagnostic_attribution_covers_all_codes_and_respects_read_only_snapshots() {
        let full_ctx = DiagnosticFixContext {
            host: Some("api.anthropic.com".into()),
            process_name: Some("cursor.exe".into()),
            process_path: Some("C:\\Apps\\cursor.exe".into()),
            rule_id: Some("rule-cursor".into()),
            split_lane_id: None,
            inbound_name: Some("WSL 代理".into()),
            target: Some("AI".into()),
            group: Some("AI".into()),
            has_parent_rule: true,
        };

        let cases = [
            ("quic_fallback", "allow_rule_quic"),
            ("udp_unsupported", "rebind_target"),
            ("ipv6_blocked", "disable_ipv6_block"),
            ("dns_fail_closed", "disable_dns_fail_closed"),
            ("kill_switch_blocked", "start_kernel"),
            ("kernel_offline", "start_kernel"),
            ("exit_guard_blocked", "adopt_exit_guard_baseline"),
            ("target_missing", "rebind_target"),
            ("unmatched_direct", "create_app_rule"),
            ("rule_blocked", "edit_app_rule"),
        ];

        for (code, expected_primary_action) in cases {
            let live = attribute_connection_diagnostic(code, &full_ctx, false);
            assert_eq!(live.code, code);
            assert!(!live.read_only);
            assert!(
                live.fix_actions
                    .iter()
                    .any(|a| a.action == expected_primary_action && a.primary),
                "code={code} missing primary action {expected_primary_action}: {:?}",
                live.fix_actions
            );

            // Historical snapshot (read_only=true) must never expose mutable repair actions.
            let historical = attribute_connection_diagnostic(code, &full_ctx, true);
            assert!(historical.read_only);
            assert!(
                historical.fix_actions.is_empty(),
                "historical attribution for {code} must be read-only"
            );
        }

        // Exit Guard blocked also exposes pause 30m and rebind_target actions.
        let eg = attribute_connection_diagnostic("exit_guard_blocked", &full_ctx, false);
        assert!(eg.fix_actions.iter().any(|a| a.action == "pause_exit_guard_30m"));
        assert!(eg.fix_actions.iter().any(|a| a.action == "rebind_target"));
    }

    #[test]
    fn fetch_connection_diagnostics_and_process_tree_aggregate_rust_and_degrade_on_mihomo() {
        use std::io::{BufRead, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for idx in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
                loop {
                    let mut h = String::new();
                    let _ = reader.read_line(&mut h);
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                }
                let (status, body) = match idx {
                    0 => (
                        "200 OK",
                        r#"{
                            "events": [{
                                "id": 1,
                                "timestampMs": 1700000000000,
                                "diagnosticCode": "exit_guard_blocked",
                                "network": "tcp",
                                "host": "chatgpt.com",
                                "destinationPort": 443,
                                "sourcePort": 51234,
                                "inboundName": "DEFAULT-TUN",
                                "processName": "cursor.exe",
                                "ruleId": "rule-ai",
                                "rule": "ExitGuard",
                                "target": "AI",
                                "detail": "circuit breaker tripped: country drift"
                            }],
                            "total": 1,
                            "capacity": 512,
                            "circuitBreakers": [{
                                "id": "group:AI",
                                "group": "AI",
                                "reason": "country drift",
                                "createdAtMs": 1700000000000
                            }]
                        }"#,
                    ),
                    1 => (
                        "200 OK",
                        r#"{
                            "trees": [{
                                "pid": 1000,
                                "creation_time": 10,
                                "ppid": null,
                                "name": "cursor.exe",
                                "image_path": "C:\\Apps\\cursor.exe",
                                "redacted_cmdline": "cursor",
                                "cwd": "C:\\work",
                                "msix_package_family": null,
                                "tombstone": false,
                                "origin": "direct",
                                "rule_id": "rule-ai",
                                "target": "AI",
                                "session_id": null,
                                "active_connections": 3,
                                "top_domains": [["api.openai.com", 3]],
                                "children": []
                            }],
                            "total_trees": 1,
                            "total_nodes": 1,
                            "truncated": false
                        }"#,
                    ),
                    // Mihomo 404 responses for both endpoints
                    2 => ("404 Not Found", r#"{"message":"not found"}"#),
                    _ => ("404 Not Found", r#"{"message":"not found"}"#),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let endpoint = ControllerEndpoint {
            host: "127.0.0.1".into(),
            port,
            secret: "sec".into(),
        };

        let diag = fetch_connection_diagnostics(
            &endpoint,
            &ConnectionDiagnosticsQuery {
                code: Some("exit_guard_blocked".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(diag.supported);
        assert_eq!(diag.events.len(), 1);
        assert_eq!(diag.events[0].attribution.code, "exit_guard_blocked");
        assert!(diag.events[0]
            .attribution
            .fix_actions
            .iter()
            .any(|a| a.action == "adopt_exit_guard_baseline"));
        assert_eq!(diag.circuit_breakers.len(), 1);

        let tree = fetch_process_tree(&endpoint, Some("controlled"), true).unwrap();
        assert!(tree.supported);
        assert_eq!(tree.total_trees, 1);
        assert_eq!(tree.trees[0].name, "cursor.exe");
        assert_eq!(tree.trees[0].top_domains, vec![("api.openai.com".into(), 3)]);

        // Mihomo graceful degradation
        let mihomo_diag =
            fetch_connection_diagnostics(&endpoint, &ConnectionDiagnosticsQuery::default())
                .unwrap();
        assert!(!mihomo_diag.supported);
        assert_eq!(
            mihomo_diag.unsupported_reason.as_deref(),
            Some(crate::nodes::KERNEL_UNSUPPORTED_REASON)
        );
        assert!(mihomo_diag.events.is_empty());

        let mihomo_tree = fetch_process_tree(&endpoint, None, false).unwrap();
        assert!(!mihomo_tree.supported);
        assert_eq!(
            mihomo_tree.unsupported_reason.as_deref(),
            Some(crate::nodes::KERNEL_UNSUPPORTED_REASON)
        );
        assert!(mihomo_tree.trees.is_empty());

        server.join().unwrap();
    }

    #[test]
    fn infer_connection_attribution_handles_reject_and_unmatched_direct_and_read_only() {
        let eg_conn = ConnectionView {
            host: "chatgpt.com".into(),
            outbound: "REJECT".into(),
            rule: "ExitGuard".into(),
            process: "cursor.exe".into(),
            app_rule_id: Some("rule-ai".into()),
            chains: vec!["REJECT".into(), "AI".into()],
            ..Default::default()
        };
        let eg_attr = infer_connection_attribution(&eg_conn, false).unwrap();
        assert_eq!(eg_attr.code, "exit_guard_blocked");
        assert!(eg_attr
            .fix_actions
            .iter()
            .any(|a| a.action == "adopt_exit_guard_baseline"));

        let direct_conn = ConnectionView {
            host: "example.com".into(),
            outbound: "DIRECT".into(),
            rule: "MATCH".into(),
            process: "node.exe".into(),
            match_origin: Some("default".into()),
            ..Default::default()
        };
        let direct_attr = infer_connection_attribution(&direct_conn, false).unwrap();
        assert_eq!(direct_attr.code, "unmatched_direct");
        assert!(direct_attr
            .fix_actions
            .iter()
            .any(|a| a.action == "create_app_rule"));

        let historical = infer_connection_attribution(&direct_conn, true).unwrap();
        assert!(historical.read_only);
        assert!(historical.fix_actions.is_empty());
    }
}
