use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use md5::{Digest as _, Md5};

#[path = "../../native-kernel/crates/billow-kernel/src/provider_cache.rs"]
#[allow(dead_code)]
mod provider_cache;

#[path = "../../native-kernel/crates/billow-kernel/src/share_links.rs"]
#[allow(dead_code)]
mod share_links;

/// Machine tag for a `dialer-proxy` hop. The UI translates it; config values stay English-free (T8).
const CHAINED_TAG: &str = "chained";

use serde::{Deserialize, Serialize};
use serde_yaml::Value;

pub const GLOBAL_GROUP: &str = "GLOBAL";
/// Hidden select group Billow injects for per-node service checks (R1). It is
/// never shown in node views, the tray or the GLOBAL list.
pub const PROBE_GROUP: &str = "BILLOW-PROBE";
/// Loopback mixed listener routed through [`PROBE_GROUP`] (R1).
pub const PROBE_LISTENER: &str = "billow-probe";
/// Maximum concurrent probe channels injected when `node_probe` is enabled (R8, ADR-3).
#[allow(dead_code)]
pub const PROBE_SLOTS: usize = 3;

/// Name of the hidden select group for probe slot `slot` (0-indexed).
/// Slot 0 is `BILLOW-PROBE`, slot 1 is `BILLOW-PROBE-2`, slot 2 is `BILLOW-PROBE-3`.
#[allow(dead_code)]
pub fn probe_group_name(slot: usize) -> String {
    if slot == 0 {
        PROBE_GROUP.to_string()
    } else {
        format!("{PROBE_GROUP}-{}", slot + 1)
    }
}

/// Name of the loopback listener for probe slot `slot` (0-indexed).
/// Slot 0 is `billow-probe`, slot 1 is `billow-probe-2`, slot 2 is `billow-probe-3`.
#[allow(dead_code)]
pub fn probe_listener_name(slot: usize) -> String {
    if slot == 0 {
        PROBE_LISTENER.to_string()
    } else {
        format!("{PROBE_LISTENER}-{}", slot + 1)
    }
}

/// Whether `name` is any Billow internal probe group (`BILLOW-PROBE*`).
pub fn is_probe_group(name: &str) -> bool {
    name.starts_with(PROBE_GROUP)
}

/// Whether `name` is any Billow internal probe listener (`billow-probe*`).
#[allow(dead_code)]
pub fn is_probe_listener(name: &str) -> bool {
    name.starts_with(PROBE_LISTENER)
}
pub const NEED_PROFILE: &str = "需要先添加或更新配置";
pub const NO_NODES: &str = "还没有可显示的节点。";
pub const NO_MATCH: &str = "没有匹配的节点";
pub const NOT_MANUAL: &str = "不能改选";
pub const KERNEL_DOWN: &str = "内核没有运行";
pub const SELECT_FAILED: &str = "节点没有切换";
pub const UNFIX_FAILED: &str = "没有恢复自动选择";

const CONTROLLER_PORT: u16 = 17690;
const CONTROLLER_SECRET: &str = "billow-local";
const DELAY_URL: &str = "http://www.gstatic.com/generate_204";
pub const DEFAULT_TEST_CONCURRENCY: usize = 16;
pub const MAX_TEST_CONCURRENCY: usize = 32;

/// How a reported latency sample was measured (R10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DelayKind {
    #[default]
    Http,
    Tcping,
}

/// Configured delay probe strategy (R10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NodeTestMode {
    #[default]
    Http,
    Tcping,
    HttpFallbackTcping,
}

impl NodeTestMode {
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tcping" => Self::Tcping,
            "http_fallback_tcping" => Self::HttpFallbackTcping,
            _ => Self::Http,
        }
    }

    #[allow(dead_code)]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Tcping => "tcping",
            Self::HttpFallbackTcping => "http_fallback_tcping",
        }
    }
}

/// Per-run options for delay probing (R10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelayProbeOptions {
    pub mode: NodeTestMode,
    pub concurrency: usize,
    pub timeout_ms: u64,
    /// Optional URL override for the whole run (e.g. single-group custom URL).
    pub url_override: Option<String>,
    /// Optional per-node URL override when probing across multiple groups.
    pub node_urls: BTreeMap<String, String>,
    /// Resolved `(server, port)` targets for TCPing / HTTP-fallback-TCPing.
    pub tcp_targets: BTreeMap<String, (String, u16)>,
}

impl Default for DelayProbeOptions {
    fn default() -> Self {
        Self {
            mode: NodeTestMode::Http,
            concurrency: probe_concurrency(),
            timeout_ms: probe_timeout(),
            url_override: None,
            node_urls: BTreeMap::new(),
            tcp_targets: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeDelay {
    pub name: String,
    pub delay_ms: Option<u64>,
    pub delay_kind: Option<DelayKind>,
}

impl NodeDelay {
    #[allow(dead_code)]
    pub fn http(name: impl Into<String>, delay_ms: Option<u64>) -> Self {
        Self {
            name: name.into(),
            delay_ms,
            delay_kind: delay_ms.map(|_| DelayKind::Http),
        }
    }

    #[allow(dead_code)]
    pub fn tcping(name: impl Into<String>, delay_ms: Option<u64>) -> Self {
        Self {
            name: name.into(),
            delay_ms,
            delay_kind: delay_ms.map(|_| DelayKind::Tcping),
        }
    }
}

/// Progress payload for the `node-test` event emitted by a full test run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NodeTestEvent {
    pub node: String,
    pub delay: Option<u64>,
    pub failed: bool,
    pub tested: usize,
    pub total: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delay_kind: Option<DelayKind>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedGroup {
    pub name: String,
    pub manual: bool,
    pub proxies: Vec<String>,
    pub group_type: String,
    /// Config-declared `icon`, kept only for remote http(s) or inline image data.
    pub icon: Option<String>,
    /// `url-test` / `fallback`: the kernel accepts a fixed node (`SelectAble`).
    pub pinnable: bool,
    /// Config-declared `hidden: true`; list entry points skip it.
    pub hidden: bool,
}

/// The controller has already expanded providers and applied group filters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeCatalog {
    pub members: BTreeMap<String, Vec<String>>,
    pub now: BTreeMap<String, String>,
    types: BTreeMap<String, String>,
    tags: BTreeMap<String, Vec<&'static str>>,
    dialers: BTreeMap<String, String>,
    provider_names: BTreeMap<String, String>,
    providers: ProviderCatalog,
    /// Node pinned on a `url-test` / `fallback` group; absent or empty means automatic.
    pub fixed: BTreeMap<String, String>,
    /// Controller-reported `hidden` per group.
    pub hidden: BTreeMap<String, bool>,
}

impl RuntimeCatalog {
    pub fn with_selection(now: BTreeMap<String, String>) -> Self {
        Self { now, ..Self::default() }
    }

    pub fn set_provider_catalog(&mut self, providers: &ProviderCatalog) {
        self.providers = providers.clone();
    }

    pub fn proxy(&self, name: &str) -> RuntimeProxyView<'_> {
        let kind = self.types.get(name).map(String::as_str);
        let remote = self.providers.lookup(name, kind.is_some()).map(|proxy| &proxy.metadata);
        RuntimeProxyView {
            kind: kind.or_else(|| remote.and_then(|item| item.kind.as_deref())),
            tags: remote.filter(|item| !item.tags.is_empty()).map(|item| &item.tags)
                .or_else(|| self.tags.get(name)).map_or(&[], Vec::as_slice),
            dialer: remote.and_then(|item| item.dialer.as_deref())
                .or_else(|| self.dialers.get(name).map(String::as_str)),
            provider_name: self.provider_names.get(name).map(String::as_str)
                .or_else(|| remote.and_then(|item| item.provider_name.as_deref())),
        }
    }

    fn provider_for(&self, name: &str) -> Option<&str> {
        self.providers.lookup(name, self.types.contains_key(name)).map(|item| item.provider.as_ref())
    }

    pub fn forget_smart_selection(&mut self) {
        self.now.retain(|name, _| {
            let kind = self.types.get(name).map(String::as_str)
                .or_else(|| self.providers.lookup(name, false).and_then(|item| item.metadata.kind.as_deref()));
            !kind.is_some_and(|kind| kind.eq_ignore_ascii_case("smart"))
        });
    }
}

#[derive(Debug, Eq, PartialEq)]
struct RuntimeProxy {
    kind: Option<String>,
    tags: Vec<&'static str>,
    dialer: Option<String>,
    provider_name: Option<String>,
}

pub struct RuntimeProxyView<'a> {
    pub kind: Option<&'a str>,
    pub tags: &'a [&'static str],
    pub dialer: Option<&'a str>,
    pub provider_name: Option<&'a str>,
}

#[derive(Debug, Eq, PartialEq)]
struct ProviderProxy {
    provider: Arc<str>,
    metadata: RuntimeProxy,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProviderCatalog(Option<Arc<BTreeMap<String, ProviderProxy>>>);

impl ProviderCatalog {
    fn lookup(&self, name: &str, typed_inline: bool) -> Option<&ProviderProxy> {
        // Typed entries from /proxies take precedence over provider entries.
        if typed_inline {
            return None;
        }
        self.0.as_ref()?.get(name)
    }
}

#[derive(Deserialize)]
struct ControllerCatalog {
    proxies: BTreeMap<String, ControllerProxy>,
}

/// Skip histories, health-check URLs and other fields while decoding: the UI
/// needs only membership, selection and protocol, even for large providers.
#[derive(Deserialize)]
struct ControllerProxy {
    name: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    all: Option<Vec<String>>,
    now: Option<String>,
    udp: Option<bool>,
    xudp: Option<bool>,
    smux: Option<bool>,
    tfo: Option<bool>,
    mptcp: Option<bool>,
    #[serde(rename = "dialer-proxy")]
    dialer_proxy: Option<String>,
    #[serde(rename = "provider-name")]
    provider_name: Option<String>,
    fixed: Option<String>,
    hidden: Option<bool>,
}

#[derive(Deserialize)]
struct ProviderCatalogResponse { providers: BTreeMap<String, ProviderNodes> }

#[derive(Deserialize)]
struct ProviderNodes { proxies: Option<Vec<ControllerProxy>> }

#[derive(Deserialize)]
struct ProviderCountsResponse { providers: BTreeMap<String, ProviderCountNodes> }

#[derive(Deserialize)]
struct ProviderCountNodes {
    // Mihomo marshals a nil slice as `null` until a provider finishes loading.
    #[serde(default)]
    proxies: Option<Vec<serde::de::IgnoredAny>>,
    #[serde(default, rename = "vehicleType")]
    vehicle_type: Option<String>,
    #[serde(default, rename = "updatedAt")]
    updated_at: Option<String>,
}

/// Readiness of one proxy provider as reported by the controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderStatus {
    pub count: usize,
    pub initialized: bool,
}

impl ProviderStatus {
    pub fn ready(&self) -> bool {
        self.count > 0 && self.initialized
    }
}

/// Mihomo's structure.Decoder checks the exact tag before EqualFold. Go map
/// iteration cannot break ties reliably, so reject conflicting fallback keys.
pub(crate) fn mihomo_field<'a>(
    map: &'a serde_yaml::Mapping,
    field: &str,
) -> Result<Option<&'a Value>, String> {
    if let Some(value) = map.get(field) {
        return Ok(Some(value));
    }
    let mut matches = map.iter().filter_map(|(key, value)| {
        key.as_str()
            .is_some_and(|key| key.eq_ignore_ascii_case(field))
            .then_some(value)
    });
    let first = matches.next();
    if matches.any(|value| Some(value) != first) {
        return Err(format!("配置字段 {field} 的大小写变体存在冲突"));
    }
    Ok(first)
}

/// Names of proxy providers that the configured proxy groups actually consume.
/// Parsed from the probe YAML before launch so readiness can ignore providers
/// that no target group references. Billow's own hidden `BILLOW-PROBE*` groups
/// are excluded because latency-test targets never include them; otherwise
/// their `include-all: true` would wait for every declared provider.
pub fn proxy_provider_names(config_yaml: &str) -> Vec<String> {
    let Ok(value) = serde_yaml::from_str::<Value>(config_yaml) else {
        return Vec::new();
    };
    // Probe creation rejects ambiguity before launch. For callers inspecting
    // unvalidated YAML, never mistake a conflicting reference for no providers.
    match probe_provider_names(&value) {
        Ok(names) => names,
        Err(reason) => {
            eprintln!("[billow] {reason}");
            declared_provider_names(&value)
        }
    }
}

fn declared_provider_names(value: &Value) -> Vec<String> {
    let Some(declared) = value.get("proxy-providers").and_then(Value::as_mapping) else {
        return Vec::new();
    };
    declared
        .keys()
        .filter_map(|key| match key {
            Value::String(name) => Some(name.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        })
        .collect()
}

// Mihomo decodes use as []string. A null element keeps the slice's zero
// value; floats use strconv.FormatFloat(f, 'E', -1, 64), not YAML notation.
fn mihomo_provider_reference(value: &Value) -> Result<String, String> {
    match value {
        Value::String(name) => Ok(name.clone()),
        Value::Null => Ok(String::new()),
        Value::Number(n) if n.is_f64() => {
            let f = n.as_f64().unwrap();
            if !f.is_finite() {
                return Ok(match f {
                    f64::INFINITY => "+Inf",
                    f64::NEG_INFINITY => "-Inf",
                    _ => "NaN",
                }
                .into());
            }
            let scientific = format!("{f:E}");
            let (mantissa, exponent) = scientific.split_once('E').unwrap();
            Ok(format!(
                "{mantissa}E{:+03}",
                exponent.parse::<i32>().unwrap()
            ))
        }
        Value::Number(n) => Ok(n.to_string()),
        _ => Err("代理组 use 列表项无法转换为 provider 名称".into()),
    }
}

pub(crate) fn probe_provider_names(value: &Value) -> Result<Vec<String>, String> {
    let mut referenced = BTreeSet::new();
    let mut include_all = false;
    for group in value
        .get("proxy-groups")
        .and_then(serde_yaml::Value::as_sequence)
        .into_iter()
        .flatten()
    {
        let Some(group) = group.as_mapping() else {
            continue;
        };
        if mihomo_field(group, "name")?
            .and_then(Value::as_str)
            .is_some_and(is_probe_group)
        {
            continue;
        }
        for field in ["include-all-providers", "include-all"] {
            include_all |= match mihomo_field(group, field)? {
                None | Some(Value::Null) => false,
                Some(Value::Bool(flag)) => *flag,
                Some(Value::Number(n)) if !n.is_f64() => n.as_u64() != Some(0),
                _ => return Err(format!("代理组 {field} 必须是布尔值或整数")),
            };
        }
        match mihomo_field(group, "use")? {
            None | Some(Value::Null) => {}
            Some(Value::Sequence(names)) => {
                for name in names {
                    referenced.insert(mihomo_provider_reference(name)?);
                }
            }
            _ => return Err("代理组 use 必须是列表".into()),
        }
    }
    Ok(declared_provider_names(value)
        .into_iter()
        .filter(|name| include_all || referenced.contains(name))
        .collect())
}

fn providers_from_reader(reader: impl Read) -> Result<ProviderCatalog, String> {
    let response: ProviderCatalogResponse = serde_json::from_reader(reader)
        .map_err(|_| "订阅节点资料没有读取".to_string())?;
    let mut proxies = BTreeMap::new();
    for (provider, nodes) in response.providers {
        let provider: Arc<str> = provider.into();
        for mut item in nodes.proxies.unwrap_or_default() {
            let Some(name) = item.name.take() else { continue; };
            let metadata = item.take_metadata();
            proxies.entry(name).and_modify(|existing: &mut ProviderProxy| {
                // A duplicate name from different sources has no unambiguous label.
                // Keep the original health-check route and protocol selection.
                if existing.metadata.provider_name != metadata.provider_name {
                    existing.metadata.provider_name = None;
                }
            }).or_insert_with(|| ProviderProxy { provider: provider.clone(), metadata });
        }
    }
    Ok(ProviderCatalog((!proxies.is_empty()).then(|| Arc::new(proxies))))
}

impl ControllerProxy {
    fn take_metadata(&mut self) -> RuntimeProxy {
        let mut tags: Vec<_> = [(self.udp, "UDP"), (self.xudp, "XUDP"), (self.smux, "Mux"),
            (self.tfo, "TFO"), (self.mptcp, "MPTCP")].into_iter()
            .filter_map(|(enabled, tag)| (enabled == Some(true)).then_some(tag))
            .collect();
        let dialer = self.dialer_proxy.as_deref().map(str::trim)
            .filter(|name| !name.is_empty()).map(str::to_owned);
        if dialer.is_some() {
            tags.push(CHAINED_TAG);
        }
        // The controller also emits synthetic providers for inline groups.
        // Only an adapter's own provider-name identifies its source.
        let provider_name = self.provider_name.take().filter(|value| !value.trim().is_empty());
        RuntimeProxy { kind: self.kind.take(), tags, dialer, provider_name }
    }
}

fn catalog_from_reader(reader: impl Read) -> Result<RuntimeCatalog, String> {
    let response: ControllerCatalog = serde_json::from_reader(reader)
        .map_err(|_| "节点列表没有读取".to_string())?;
    let mut catalog = RuntimeCatalog::default();
    for (name, mut item) in response.proxies {
        // Probe groups (`BILLOW-PROBE*`) are Billow's own plumbing: they never
        // reach a node view, the tray or the GLOBAL member list (R1, R8).
        if is_probe_group(&name) {
            continue;
        }
        if let Some(all) = item.all.as_mut() {
            all.retain(|member| !is_probe_group(member));
        }
        let RuntimeProxy { kind, tags, dialer, provider_name } = item.take_metadata();
        if let Some(kind) = kind {
            catalog.types.insert(name.clone(), kind);
        }
        if !tags.is_empty() {
            catalog.tags.insert(name.clone(), tags);
        }
        if let Some(dialer) = dialer {
            catalog.dialers.insert(name.clone(), dialer);
        }
        if let Some(provider_name) = provider_name {
            catalog.provider_names.insert(name.clone(), provider_name);
        }
        if let Some(all) = item.all {
            catalog.members.insert(name.clone(), all);
        }
        if let Some(fixed) = item.fixed.filter(|s| !s.is_empty()) {
            catalog.fixed.insert(name.clone(), fixed);
        }
        if let Some(hidden) = item.hidden {
            catalog.hidden.insert(name.clone(), hidden);
        }
        if let Some(now) = item.now.filter(|s| !s.is_empty()) {
            catalog.now.insert(name, now);
        }
    }
    Ok(catalog)
}

#[cfg(test)]
pub fn runtime_catalog(value: &serde_json::Value) -> Result<RuntimeCatalog, String> {
    catalog_from_reader(serde_json::to_vec(value).unwrap().as_slice())
}

pub fn resolved_groups(value: &Value, runtime: &RuntimeCatalog) -> Vec<ParsedGroup> {
    merge_runtime_groups(parse_proxy_groups(value), runtime)
}

pub fn synthesize_global_group(value: &Value, groups: &[ParsedGroup]) -> Option<ParsedGroup> {
    if groups.iter().any(|group| group.name == GLOBAL_GROUP) {
        return None;
    }
    let mut proxies = Vec::new();
    for group in groups {
        if !is_probe_group(&group.name) && !proxies.iter().any(|item| item == &group.name) {
            proxies.push(group.name.clone());
        }
    }
    for name in proxy_names(value) {
        if !is_probe_group(&name) && !proxies.iter().any(|item| item == &name) {
            proxies.push(name);
        }
    }
    if proxies.is_empty() {
        return None;
    }
    for builtin in ["DIRECT", "REJECT"] {
        if !proxies.iter().any(|item| item == builtin) {
            proxies.push(builtin.to_string());
        }
    }
    Some(ParsedGroup {
        name: GLOBAL_GROUP.to_string(),
        manual: true,
        proxies,
        group_type: "select".to_string(),
        icon: None,
        pinnable: false,
        hidden: false,
    })
}

pub fn global_group(value: &Value, groups: &[ParsedGroup], runtime: &RuntimeCatalog) -> Option<ParsedGroup> {
    if groups.iter().any(|group| group.name == GLOBAL_GROUP) {
        return None;
    }
    if let Some(members) = runtime.members.get(GLOBAL_GROUP) {
        if !members.is_empty() {
            return Some(ParsedGroup {
                name: GLOBAL_GROUP.to_string(),
                manual: true,
                proxies: members.clone(),
                group_type: "select".to_string(),
                icon: None,
                pinnable: false,
                hidden: false,
            });
        }
    }
    synthesize_global_group(value, groups)
}

pub fn resolved_groups_with_global(value: &Value, runtime: &RuntimeCatalog) -> Vec<ParsedGroup> {
    let mut groups = resolved_groups(value, runtime);
    if let Some(global) = global_group(value, &groups, runtime) {
        groups.insert(0, global);
    }
    groups
}

pub fn merge_runtime_groups(mut groups: Vec<ParsedGroup>, runtime: &RuntimeCatalog) -> Vec<ParsedGroup> {
    for group in &mut groups {
        if let Some(members) = runtime.members.get(&group.name) {
            group.proxies = members.clone();
        }
    }
    groups
}

#[derive(Debug, Clone, PartialEq, Hash, Serialize, Default)]
pub struct NodeItemView {
    pub name: String,
    pub delay_ms: Option<u64>,
    /// How `delay_ms` was measured (`http` or `tcping`, R10); omitted when untested/failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_kind: Option<DelayKind>,
    pub failed: bool,
    pub selected: bool,
    pub node_type: String,
    /// Controller metadata, independent of any tag in the node name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_name: Option<String>,
    /// Capability tags in display order (UDP, Reality/TLS, transport, …); see `proxy_tags`.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Upstream transit proxy or group when `dialer-proxy` is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialer_proxy: Option<String>,
    /// Static insecurity reasons (R4); filled only while insecure node marks
    /// are on, so the payload is unchanged while the preference is off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insecure: Option<Vec<String>>,
    /// Hidden from the node view by the timeout streak rule (R6); omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_hidden: bool,
}

#[derive(Debug, Clone, PartialEq, Hash, Serialize, Default)]
pub struct NodeGroupView {
    pub name: String,
    pub kind: String,
    pub now: String,
    pub sort: String,
    pub nodes: Vec<NodeItemView>,
    pub group_type: String,
    pub icon: Option<String>,
    /// `url-test` / `fallback`: a node can be fixed and released again.
    pub pinnable: bool,
    /// Node fixed on a pinnable group. The controller's value wins while it runs.
    pub fixed: Option<String>,
    /// `hidden: true`; list entry points skip it, chains still resolve through it.
    pub hidden: bool,
}

/// Nodes the timeout-streak rule hides from the node view (R6): a streak of at
/// least `threshold`, but never a group's selected or fixed node, and every
/// group keeps at least one visible member (the one with the lowest streak).
pub fn auto_hidden_nodes(
    streaks: &BTreeMap<String, u8>,
    threshold: u8,
    groups: &[NodeGroupView],
) -> std::collections::BTreeSet<String> {
    let threshold = threshold.max(1);
    let mut hidden: std::collections::BTreeSet<String> = streaks
        .iter()
        .filter(|(_, streak)| **streak >= threshold)
        .map(|(name, _)| name.clone())
        .collect();
    if hidden.is_empty() {
        return hidden;
    }
    for group in groups {
        hidden.remove(&group.now);
        if let Some(fixed) = &group.fixed {
            hidden.remove(fixed);
        }
        for node in group.nodes.iter().filter(|node| node.selected) {
            hidden.remove(&node.name);
        }
    }
    for group in groups {
        if group.nodes.is_empty() || !group.nodes.iter().all(|node| hidden.contains(&node.name)) {
            continue;
        }
        let keep = group
            .nodes
            .iter()
            .min_by_key(|node| streaks.get(&node.name).copied().unwrap_or(0))
            .map(|node| node.name.clone());
        if let Some(keep) = keep {
            hidden.remove(&keep);
        }
    }
    hidden
}

/// Sets `auto_hidden` on every node item of the catalog (R6).
pub fn mark_auto_hidden(groups: &mut [NodeGroupView], streaks: &BTreeMap<String, u8>, threshold: u8) {
    let hidden = auto_hidden_nodes(streaks, threshold, groups);
    if hidden.is_empty() {
        return;
    }
    for group in groups {
        for node in &mut group.nodes {
            node.auto_hidden = hidden.contains(&node.name);
        }
    }
}

static TEST_URL: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
static TEST_TIMEOUT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(5000);
static TEST_CONCURRENCY: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(DEFAULT_TEST_CONCURRENCY);

/// The delay probe URL and timeout chosen in settings. Empty keeps the default.
pub fn set_probe(url: &str, timeout_ms: u64) {
    let mut guard = TEST_URL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    *guard = url.trim().to_string();
    TEST_TIMEOUT_MS.store(timeout_ms.clamp(1000, 30000), std::sync::atomic::Ordering::Relaxed);
}

/// Updates the global probe URL, timeout and concurrency defaults (R10).
pub fn set_probe_config(url: &str, timeout_ms: u64, concurrency: usize) {
    set_probe(url, timeout_ms);
    let clamped = if concurrency == 0 {
        DEFAULT_TEST_CONCURRENCY
    } else {
        concurrency.clamp(1, MAX_TEST_CONCURRENCY)
    };
    TEST_CONCURRENCY.store(clamped, std::sync::atomic::Ordering::Relaxed);
}

fn probe_url() -> String {
    let guard = TEST_URL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.is_empty() {
        DELAY_URL.to_string()
    } else {
        guard.clone()
    }
}

fn probe_timeout() -> u64 {
    TEST_TIMEOUT_MS.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn probe_concurrency() -> usize {
    TEST_CONCURRENCY
        .load(std::sync::atomic::Ordering::Relaxed)
        .clamp(1, MAX_TEST_CONCURRENCY)
}


/// Proxy name → protocol type (`ss`, `vmess`, …) from the config's `proxies` list, and group types.
pub fn proxy_types(value: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(list) = mapping_get(value, "proxies").and_then(Value::as_sequence) {
        for item in list {
            if let (Some(name), Some(kind)) = (read_string(item, "name"), read_string(item, "type")) {
                out.insert(name, kind);
            }
        }
    }
    if let Some(list) = mapping_get(value, "proxy-groups").and_then(Value::as_sequence) {
        for item in list {
            if let (Some(name), Some(kind)) = (read_raw_string(item, "name"), read_string(item, "type")) {
                if !is_probe_group(&name) {
                    out.entry(name).or_insert(kind);
                }
            }
        }
    }
    out.entry("DIRECT".to_string()).or_insert_with(|| "direct".to_string());
    out.entry("REJECT".to_string()).or_insert_with(|| "reject".to_string());
    out
}

/// Protocol and capability tags of one proxy, read from the config.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProxyInfo {
    pub kind: String,
    pub tags: Vec<String>,
    pub dialer_proxy: Option<String>,
    /// [`insecure_reasons`] of the YAML entry; empty for groups and secure nodes.
    pub insecure: Vec<String>,
}

/// Why a node is statically insecure (R4), as machine ids the UI translates.
pub const INSECURE_CERT: &str = "cert_unverified";
pub const INSECURE_PLAINTEXT: &str = "plaintext";
pub const INSECURE_WEAK_CIPHER: &str = "weak_cipher";

fn local_server(server: &str) -> bool {
    let host = server.trim().trim_start_matches('[').trim_end_matches(']');
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        Ok(std::net::IpAddr::V6(ip)) => {
            ip.is_loopback()
                || (ip.segments()[0] & 0xfe00) == 0xfc00
                || (ip.segments()[0] & 0xffc0) == 0xfe80
        }
        Err(_) => false,
    }
}

fn weak_ss_cipher(cipher: &str) -> bool {
    let cipher = cipher.trim().to_ascii_lowercase();
    matches!(
        cipher.as_str(),
        "none" | "plain" | "table" | "dummy" | "salsa20" | "chacha20" | "chacha20-ietf" | "xchacha20"
    ) || cipher.starts_with("rc4")
        || ["-cfb", "-cfb1", "-cfb8", "-ctr", "-ofb"].iter().any(|suffix| cipher.ends_with(suffix))
}

/// Static insecurity of one `proxies` entry (R4), judged only from the YAML.
/// Anything that cannot be judged gets no mark.
pub fn insecure_reasons(proxy: &Value) -> Vec<String> {
    let kind = read_string(proxy, "type").unwrap_or_default().to_ascii_lowercase();
    let mut reasons = Vec::new();
    let insecure_flag = ["skip-cert-verify", "allowInsecure", "allow-insecure"]
        .iter()
        .any(|key| read_bool(proxy, key) == Some(true));
    if insecure_flag {
        reasons.push(INSECURE_CERT.to_string());
    }
    let tls = read_bool(proxy, "tls") == Some(true);
    let reality = mapping_get(proxy, "reality-opts").is_some_and(Value::is_mapping);
    let local = read_string(proxy, "server").is_some_and(|server| local_server(&server));
    let plaintext = match kind.as_str() {
        "vmess" | "vless" => !tls && !reality && !local,
        "http" | "socks5" | "socks" => !tls && !local,
        _ => false,
    };
    if plaintext {
        reasons.push(INSECURE_PLAINTEXT.to_string());
    }
    let weak = match kind.as_str() {
        "ss" | "shadowsocks" => read_string(proxy, "cipher").is_some_and(|cipher| weak_ss_cipher(&cipher)),
        "vmess" => read_string(proxy, "cipher")
            .is_some_and(|cipher| matches!(cipher.to_ascii_lowercase().as_str(), "none" | "zero")),
        _ => false,
    };
    if weak {
        reasons.push(INSECURE_WEAK_CIPHER.to_string());
    }
    reasons
}

fn read_bool(value: &Value, key: &str) -> Option<bool> {
    mapping_get(value, key).and_then(|item| match item {
        Value::Bool(flag) => Some(*flag),
        Value::String(text) => match text.to_ascii_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        _ => None,
    })
}

/// Tags users act on, most decisive first: UDP support (games, calls, QUIC),
/// the security layer, the transport, then tuning flags. Protocols that always
/// carry UDP or TLS (hysteria2, tuic, wireguard) do not repeat what the type says.
pub fn proxy_tags(item: &Value) -> Vec<String> {
    let kind = read_string(item, "type").unwrap_or_default().to_ascii_lowercase();
    let mut tags = Vec::new();
    let udp_native = matches!(kind.as_str(), "hysteria" | "hysteria2" | "tuic" | "wireguard");
    let udp_enabled = if kind == "naive" {
        read_bool(item, "udp") == Some(true) && read_bool(item, "udp-over-tcp") == Some(true)
    } else {
        udp_native || read_bool(item, "udp") == Some(true)
    };
    if udp_enabled {
        tags.push("UDP".to_string());
    }
    if kind == "naive" {
        if let Some(proto) = mapping_get(item, "protocol").and_then(Value::as_str) {
            if proto.eq_ignore_ascii_case("quic") {
                tags.push("QUIC".to_string());
            }
        }
    }
    if read_bool(item, "xudp") == Some(true) || mapping_get(item, "packet-encoding").and_then(Value::as_str) == Some("xudp") {
        tags.push("XUDP".to_string());
    }
    if mapping_get(item, "reality-opts").is_some_and(|value| value.is_mapping()) {
        tags.push("Reality".to_string());
    } else if read_bool(item, "tls") == Some(true) && !matches!(kind.as_str(), "trojan" | "hysteria" | "hysteria2" | "tuic" | "anytls") {
        tags.push("TLS".to_string());
    }
    if let Some(network) = mapping_get(item, "network").and_then(Value::as_str) {
        let label = match network.to_ascii_lowercase().as_str() {
            "ws" => Some("WS"),
            "grpc" => Some("gRPC"),
            "h2" => Some("H2"),
            "http" => Some("HTTP"),
            "xhttp" => Some("XHTTP"),
            _ => None,
        };
        if let Some(label) = label {
            tags.push(label.to_string());
        }
    }
    if mapping_get(item, "flow").and_then(Value::as_str).is_some_and(|flow| flow.contains("vision")) {
        tags.push("Vision".to_string());
    }
    if mapping_get(item, "smux").and_then(|smux| read_bool(smux, "enabled")) == Some(true) {
        tags.push("Mux".to_string());
    }
    if read_bool(item, "tfo") == Some(true) {
        tags.push("TFO".to_string());
    }
    if read_bool(item, "mptcp") == Some(true) {
        tags.push("MPTCP".to_string());
    }
    if mapping_get(item, "dialer-proxy").and_then(Value::as_str).is_some_and(|value| !value.is_empty()) {
        tags.push(CHAINED_TAG.to_string());
    }
    tags
}

/// Proxy name → protocol and tags; groups only carry their type.
pub fn proxy_infos(value: &Value) -> BTreeMap<String, ProxyInfo> {
    let mut out: BTreeMap<String, ProxyInfo> = proxy_types(value)
        .into_iter()
        .map(|(name, kind)| (name, ProxyInfo { kind, tags: Vec::new(), dialer_proxy: None, insecure: Vec::new() }))
        .collect();
    if let Some(list) = mapping_get(value, "proxies").and_then(Value::as_sequence) {
        for item in list {
            if let Some(name) = read_string(item, "name") {
                if let Some(info) = out.get_mut(&name) {
                    info.tags = proxy_tags(item);
                    info.insecure = insecure_reasons(item);
                    info.dialer_proxy = mapping_get(item, "dialer-proxy")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .map(str::to_string);
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControllerEndpoint {
    pub host: String,
    pub port: u16,
    pub secret: String,
}

pub fn parse_proxy_groups(value: &Value) -> Vec<ParsedGroup> {
    let Some(groups) = mapping_get(value, "proxy-groups").and_then(Value::as_sequence) else {
        return Vec::new();
    };
    let mut parsed = Vec::new();
    for group in groups {
        let Some(name) = read_raw_string(group, "name") else {
            continue;
        };
        if name.is_empty()
            || is_probe_group(&name)
            || parsed.iter().any(|item: &ParsedGroup| item.name == name)
        {
            continue;
        }
        let mut proxies: Vec<String> = read_string_list(group, "proxies")
            .into_iter()
            .filter(|member| !is_probe_group(member))
            .collect();
        if mapping_get(group, "include-all").and_then(Value::as_bool) == Some(true) {
            for proxy in proxy_names(value) {
                if !proxies.iter().any(|item| item == &proxy) {
                    proxies.push(proxy);
                }
            }
        }
        parsed.push(ParsedGroup {
            name,
            manual: is_manual(group),
            proxies,
            group_type: read_string(group, "type")
                .unwrap_or_default()
                .to_ascii_lowercase(),
            icon: read_string(group, "icon").and_then(|icon| usable_icon(&icon)),
            pinnable: is_pinnable(group),
            hidden: mapping_get(group, "hidden").and_then(Value::as_bool) == Some(true),
        });
    }
    parsed
}

/// The group header shows an image only for `http:`, `https:` and `data:image/`.
pub fn usable_icon(raw: &str) -> Option<String> {
    let text = raw.trim();
    if text.is_empty() || text.chars().any(char::is_whitespace) {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    let allowed = lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("data:image/");
    if !allowed {
        return None;
    }
    Some(text.chars().take(2048).collect())
}

pub fn normalize_sort(sort: &str) -> &'static str {
    match sort {
        "delay" => "delay",
        "name" => "name",
        _ => "default",
    }
}

/// Puts an explicitly saved manual choice first so the next launch uses it.
pub fn prioritize_selections(yaml: &str, selected: &BTreeMap<String, String>) -> String {
    let Ok(mut value) = serde_yaml::from_str::<Value>(yaml) else {
        return yaml.to_string();
    };
    let Some(groups) = mapping_get_mut(&mut value, "proxy-groups").and_then(Value::as_sequence_mut)
    else {
        return yaml.to_string();
    };
    for group in groups.iter_mut() {
        if !is_manual(group) {
            continue;
        }
        let Some(name) = read_raw_string(group, "name") else {
            continue;
        };
        let Some(choice) = selected.get(&name) else {
            continue;
        };
        let Some(list) = mapping_get_mut(group, "proxies").and_then(Value::as_sequence_mut) else {
            continue;
        };
        if let Some(index) = list
            .iter()
            .position(|item| item.as_str() == Some(choice.as_str()))
        {
            let node = list.remove(index);
            list.insert(0, node);
        }
    }
    serde_yaml::to_string(&value).unwrap_or_else(|_| yaml.to_string())
}

/// `DELETE /proxies/{group}` clears the fixed node of a `url-test` / `fallback` group.
pub fn delete_selection(endpoint: &ControllerEndpoint, group: &str) -> Result<(), String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return Err(KERNEL_DOWN.to_string());
    }
    if group.is_empty() {
        return Err(UNFIX_FAILED.to_string());
    }
    let url = format!(
        "http://{}:{}/proxies/{}",
        endpoint.host,
        endpoint.port,
        encode_segment(group)
    );
    let agent = agent(Duration::from_millis(800));
    let request = agent.delete(&url).set("User-Agent", "Billow");
    let request = if endpoint.secret.is_empty() {
        request
    } else {
        request.set("Authorization", &format!("Bearer {}", endpoint.secret))
    };
    match request.call() {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(_, response)) => Err(with_reason(UNFIX_FAILED, response)),
        Err(ureq::Error::Transport(_)) => Err(KERNEL_DOWN.to_string()),
    }
}

/// Appends the controller's `message` so a rejected pin explains itself.
fn with_reason(base: &str, response: ureq::Response) -> String {
    let reason = read_body(response).ok()
        .and_then(|body| serde_json::from_str::<serde_json::Value>(&body).ok())
        .and_then(|value| value.get("message").and_then(|m| m.as_str()).map(|m| m.trim().to_string()))
        .filter(|message| !message.is_empty());
    match reason {
        Some(reason) => format!("{base}：{}", reason.chars().take(200).collect::<String>()),
        None => base.to_string(),
    }
}

/// Loopback controller so a running kernel can apply a node without touching system proxy.
pub fn ensure_controller(yaml: &str) -> String {
    let Ok(mut value) = serde_yaml::from_str::<Value>(yaml) else {
        return yaml.to_string();
    };
    let Some(map) = value.as_mapping_mut() else {
        return yaml.to_string();
    };
    let has_controller = map
        .keys()
        .any(|key| key.as_str() == Some("external-controller"));
    if !has_controller {
        map.insert(
            Value::String("external-controller".to_string()),
            Value::String(format!("127.0.0.1:{CONTROLLER_PORT}")),
        );
        let has_secret = map.keys().any(|key| key.as_str() == Some("secret"));
        if !has_secret {
            map.insert(
                Value::String("secret".to_string()),
                Value::String(CONTROLLER_SECRET.to_string()),
            );
        }
    }
    serde_yaml::to_string(&value).unwrap_or_else(|_| yaml.to_string())
}

pub fn controller_from_yaml(yaml: &str) -> Option<ControllerEndpoint> {
    let value: Value = serde_yaml::from_str(yaml).ok()?;
    let raw = read_string(&value, "external-controller")?;
    let (host, port) = split_host_port(&raw)?;
    let host = match host.as_str() {
        "0.0.0.0" | "::" | "::0" => "127.0.0.1".to_string(),
        "::1" => "127.0.0.1".to_string(),
        _ => host,
    };
    if !loopback(&host) || port == 0 {
        return None;
    }
    Some(ControllerEndpoint {
        host,
        port,
        secret: read_string(&value, "secret").unwrap_or_default(),
    })
}

const MODE_FAILED: &str = "模式没有切换";
const LOG_LEVEL_FAILED: &str = "日志级别没有切换";
const MODE_READ_TIMEOUT: Duration = Duration::from_millis(5000);

pub fn patch_log_level(endpoint: &ControllerEndpoint, level: &str) -> Result<(), String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return Err(LOG_LEVEL_FAILED.to_string());
    }
    let normalized = level.trim().to_ascii_lowercase();
    let level = match normalized.as_str() {
        "debug" | "info" | "warning" | "error" | "silent" => normalized.as_str(),
        _ => return Err(LOG_LEVEL_FAILED.to_string()),
    };
    let url = format!("http://{}:{}/configs", endpoint.host, endpoint.port);
    let body = format!("{{\"log-level\":\"{level}\"}}");
    let agent = agent(MODE_READ_TIMEOUT);
    let request = agent
        .patch(&url)
        .set("Content-Type", "application/json")
        .set("User-Agent", "Billow");
    let request = if endpoint.secret.is_empty() {
        request
    } else {
        request.set("Authorization", &format!("Bearer {}", endpoint.secret))
    };
    match request.send_string(&body) {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(code, response)) => {
            let reason = with_reason(LOG_LEVEL_FAILED, response);
            if reason == LOG_LEVEL_FAILED {
                Err(format!("{LOG_LEVEL_FAILED}（HTTP {code}）"))
            } else {
                Err(reason)
            }
        }
        Err(ureq::Error::Transport(error)) => {
            let detail = error
                .message()
                .map(str::trim)
                .filter(|msg| !msg.is_empty())
                .map(|msg| msg.chars().take(160).collect::<String>());
            match detail {
                Some(detail) => Err(format!("{LOG_LEVEL_FAILED}：{detail}")),
                None => Err(format!("{LOG_LEVEL_FAILED}：{:?}", error.kind())),
            }
        }
    }
}

pub fn patch_mode(endpoint: &ControllerEndpoint, mode: &str) -> Result<(), String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return Err(MODE_FAILED.to_string());
    }
    let mode = match mode {
        "rule" | "global" | "direct" => mode,
        _ => return Err(MODE_FAILED.to_string()),
    };
    let url = format!("http://{}:{}/configs", endpoint.host, endpoint.port);
    let body = format!("{{\"mode\":\"{mode}\"}}");
    let agent = agent(MODE_READ_TIMEOUT);
    let request = agent
        .patch(&url)
        .set("Content-Type", "application/json")
        .set("User-Agent", "Billow");
    let request = if endpoint.secret.is_empty() {
        request
    } else {
        request.set("Authorization", &format!("Bearer {}", endpoint.secret))
    };
    match request.send_string(&body) {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(code, response)) => {
            let reason = with_reason(MODE_FAILED, response);
            if reason == MODE_FAILED {
                Err(format!("{MODE_FAILED}（HTTP {code}）"))
            } else {
                Err(reason)
            }
        }
        Err(ureq::Error::Transport(error)) => {
            let detail = error
                .message()
                .map(str::trim)
                .filter(|msg| !msg.is_empty())
                .map(|msg| msg.chars().take(160).collect::<String>());
            match detail {
                Some(detail) => Err(format!("{MODE_FAILED}：{detail}")),
                None => Err(format!("{MODE_FAILED}：{:?}", error.kind())),
            }
        }
    }
}

/// mihomo's `Fallback.Set` records the pin first, then URL-tests a node that is not alive for
/// up to 5 s before answering, so a shorter wait reports a failure for a pin that took effect.
const SELECT_READ_TIMEOUT: Duration = Duration::from_millis(6500);

pub fn put_selection(endpoint: &ControllerEndpoint, group: &str, node: &str) -> Result<(), String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 || group.is_empty() || node.is_empty() {
        return Err(SELECT_FAILED.to_string());
    }
    let url = format!(
        "http://{}:{}/proxies/{}",
        endpoint.host,
        endpoint.port,
        encode_segment(group)
    );
    let body = serde_json::json!({ "name": node }).to_string();
    let agent = agent(SELECT_READ_TIMEOUT);
    let request = agent
        .put(&url)
        .set("Content-Type", "application/json")
        .set("User-Agent", "Billow");
    let request = if endpoint.secret.is_empty() {
        request
    } else {
        request.set("Authorization", &format!("Bearer {}", endpoint.secret))
    };
    match request.send_string(&body) {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(_, response)) => Err(with_reason(SELECT_FAILED, response)),
        Err(_) => Err(SELECT_FAILED.to_string()),
    }
}

/// Keep the running controller address and secret across hot reloads so the active
/// API listener does not jump ports mid-session.
pub fn rewrite_controller_endpoint(yaml: &str, endpoint: &ControllerEndpoint) -> String {
    let Ok(mut value) = serde_yaml::from_str::<Value>(yaml) else {
        return yaml.to_string();
    };
    let Some(map) = value.as_mapping_mut() else {
        return yaml.to_string();
    };
    map.insert(
        Value::String("external-controller".to_string()),
        Value::String(format!("{}:{}", endpoint.host, endpoint.port)),
    );
    if !endpoint.secret.is_empty() {
        map.insert(
            Value::String("secret".to_string()),
            Value::String(endpoint.secret.clone()),
        );
    }
    serde_yaml::to_string(&value).unwrap_or_else(|_| yaml.to_string())
}

/// Hot-reloads the controller with a full runtime config (`PUT /configs?force=true`).
/// Mihomo expects raw YAML text in `payload` (not base64) and `force=true` so
/// listener, DNS, TUN, and GEO settings take effect without killing the process.
///
/// A reload can outlive the normal controller read timeout: Mihomo initialises
/// rule/proxy providers synchronously, so allow a longer read timeout and let
/// the HTTP response be the primary completion evidence.
///
/// If that response is lost, configs without proxy/rule providers may be
/// confirmed once `/rules` and the configured plain proxy groups show the NEW
/// config and demonstrably differ from the snapshot taken before the reload.
/// Provider initialisation happens after rules/groups become visible, so
/// configs containing providers stay unconfirmed on timeout instead of risking
/// an early success while the kernel is still loading.
pub fn put_config(endpoint: &ControllerEndpoint, config_yaml: &str) -> Result<(), ConfigRequestError> {
    put_config_with_timeouts(
        endpoint,
        config_yaml,
        Duration::from_secs(45),
        Duration::from_secs(90),
    )
}

const PRE_RELOAD_BASELINE_MAX_YAML_BYTES: usize = 16 * 1024;
const PRE_RELOAD_BASELINE_MAX_RULES: usize = 128;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct YamlReloadHints {
    has_providers: bool,
    large_ruleset: bool,
}

/// Lightweight O(n) pre-scan of raw config YAML to decide whether capturing a
/// pre-reload `/rules` + `/proxies` baseline is worthwhile. Avoids allocating a
/// full `serde_yaml::Value` AST or fetching multi-megabyte `/rules` + `/proxies`
/// snapshots before `PUT /configs?force=true` on provider or large-ruleset
/// configs.
fn scan_yaml_reload_hints(config_yaml: &str) -> YamlReloadHints {
    let mut hints = YamlReloadHints {
        has_providers: false,
        large_ruleset: config_yaml.len() > PRE_RELOAD_BASELINE_MAX_YAML_BYTES,
    };
    let mut in_providers = false;
    let mut in_rules = false;
    let mut rule_count = 0usize;

    for raw_line in config_yaml.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let is_top_level = !raw_line.starts_with([' ', '\t']);
        if is_top_level {
            in_providers = false;
            in_rules = false;
            let key_value = if let Some(rest) = raw_line
                .strip_prefix("proxy-providers:")
                .or_else(|| raw_line.strip_prefix("rule-providers:"))
            {
                Some((true, rest))
            } else if let Some(rest) = raw_line.strip_prefix("rules:") {
                Some((false, rest))
            } else {
                None
            };
            if let Some((is_provider_key, rest)) = key_value {
                let value = rest.split('#').next().unwrap_or("").trim();
                if is_provider_key {
                    if value.is_empty() {
                        in_providers = true;
                    } else if !matches!(value, "{}" | "[]" | "null" | "~" | "Null" | "NULL") {
                        hints.has_providers = true;
                        break;
                    }
                } else if value.is_empty() {
                    in_rules = true;
                } else if value.starts_with('[') && !matches!(value, "[]") {
                    let inline_count = value.bytes().filter(|&b| b == b',').count() + 1;
                    rule_count = rule_count.saturating_add(inline_count);
                    if rule_count > PRE_RELOAD_BASELINE_MAX_RULES {
                        hints.large_ruleset = true;
                    }
                }
            }
        } else if in_providers {
            hints.has_providers = true;
            break;
        } else if in_rules && trimmed.starts_with('-') {
            rule_count += 1;
            if rule_count > PRE_RELOAD_BASELINE_MAX_RULES {
                hints.large_ruleset = true;
                in_rules = false;
            }
        }
    }
    hints
}

fn put_config_with_timeouts(
    endpoint: &ControllerEndpoint,
    config_yaml: &str,
    request_timeout: Duration,
    apply_wait: Duration,
) -> Result<(), ConfigRequestError> {
    let body = serde_json::json!({ "path": "", "payload": config_yaml });
    let hints = scan_yaml_reload_hints(config_yaml);
    let baseline = if !hints.has_providers
        && !hints.large_ruleset
        && loopback(&endpoint.host)
        && endpoint.port != 0
    {
        ReloadSnapshot::capture(endpoint)
    } else {
        ReloadSnapshot::default()
    };
    match request_config(endpoint, "PUT", "/configs?force=true", &body, request_timeout, None) {
        Ok(()) => Ok(()),
        Err(ConfigRequestError::TimedOut(_)) => {
            if hints.has_providers || (baseline.rules.is_none() && baseline.groups.is_none()) {
                return Err(ConfigRequestError::TimedOut("配置没有热重载".to_string()));
            }
            let target = ReloadTarget::from_yaml(config_yaml);
            wait_for_config_applied(endpoint, &target, &baseline, apply_wait)
        }
        Err(error) => Err(error),
    }
}

/// Runtime state readable from the controller that can distinguish a new
/// config from the previous one: the ordered rule list and the membership of
/// config groups without providers/filters. `/proxies` entries themselves do
/// not expose server addresses or parameters, so those changes cannot be
/// confirmed from here and must stay unconfirmed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ReloadSnapshot {
    rules: Option<Vec<String>>,
    groups: Option<BTreeMap<String, Vec<String>>>,
}

impl ReloadSnapshot {
    fn capture(endpoint: &ControllerEndpoint) -> Self {
        let rules = crate::diagnostics::fetch_rules_strict(endpoint).ok().map(|rules| {
            rules
                .iter()
                .map(|rule| crate::diagnostics::rule_match_base(&rule.kind, &rule.payload, &rule.proxy))
                .collect()
        });
        let groups = fetch_proxy_groups(endpoint).ok();
        Self { rules, groups }
    }
}

#[derive(Debug, Clone, Default)]
struct ReloadTarget {
    rules: Option<Vec<String>>,
    groups: BTreeMap<String, Vec<String>>,
    has_providers: bool,
}

impl ReloadTarget {
    fn from_yaml(config_yaml: &str) -> Self {
        let Ok(value) = serde_yaml::from_str::<Value>(config_yaml) else {
            return Self::default();
        };
        let has_providers = ["proxy-providers", "rule-providers"].iter().any(|key| {
            value.get(*key).is_some_and(|node| match node {
                Value::Null => false,
                Value::Mapping(map) => !map.is_empty(),
                Value::Sequence(items) => !items.is_empty(),
                _ => true,
            })
        });
        let rules = value
            .get("rules")
            .and_then(Value::as_sequence)
            .map(|_| {
                crate::diagnostics::config_rules(&value)
                    .iter()
                    .map(|rule| crate::diagnostics::rule_match_base(&rule.kind, &rule.payload, &rule.proxy))
                    .collect::<Vec<_>>()
            });
        let mut groups = BTreeMap::new();
        for group in value.get("proxy-groups").and_then(Value::as_sequence).into_iter().flatten() {
            if let Some((name, members)) = plain_group_members(group) {
                groups.insert(name, members);
            }
        }
        Self { rules, groups, has_providers }
    }

    fn matches_live(&self, live: &ReloadSnapshot) -> bool {
        if let Some(expected) = &self.rules {
            if live.rules.as_ref() != Some(expected) {
                return false;
            }
        }
        for (name, expected) in &self.groups {
            if live.groups.as_ref().and_then(|groups| groups.get(name)) != Some(expected) {
                return false;
            }
        }
        true
    }

    /// Requires positive evidence that the new observable state took effect,
    /// rather than merely matching names that were already live before PUT.
    fn changed_from(&self, baseline: &ReloadSnapshot, live: &ReloadSnapshot) -> bool {
        let rules_changed = matches!(
            (&self.rules, &baseline.rules, &live.rules),
            (Some(expected), Some(before), Some(after)) if before != expected && after == expected
        );
        if rules_changed {
            return true;
        }
        self.groups.iter().any(|(name, expected)| {
            let before = baseline.groups.as_ref().and_then(|groups| groups.get(name));
            let after = live.groups.as_ref().and_then(|groups| groups.get(name));
            after == Some(expected) && before.is_some_and(|before| before != expected)
        })
    }
}

fn plain_group_members(group: &Value) -> Option<(String, Vec<String>)> {
    let map = group.as_mapping()?;
    let name = map
        .get(Value::String("name".to_string()))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())?
        .to_string();
    let has_use = map
        .get(Value::String("use".to_string()))
        .and_then(Value::as_sequence)
        .is_some_and(|items| !items.is_empty());
    let has_filter = ["filter", "exclude-filter", "exclude-type"].iter().any(|key| {
        map.get(Value::String((*key).to_string()))
            .and_then(Value::as_str)
            .is_some_and(|value| !value.trim().is_empty())
    });
    let includes_all = ["include-all", "include-all-proxies", "include-all-providers"].iter().any(|key| {
        map.get(Value::String((*key).to_string()))
            .and_then(Value::as_bool)
            == Some(true)
    });
    if has_use || has_filter || includes_all {
        return None;
    }
    let mut members: Vec<String> = map
        .get(Value::String("proxies".to_string()))?
        .as_sequence()?
        .iter()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|member| !member.is_empty())
        .map(str::to_string)
        .collect();
    members.sort();
    Some((name, members))
}

fn fetch_proxy_groups(endpoint: &ControllerEndpoint) -> Result<BTreeMap<String, Vec<String>>, String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return Err(KERNEL_DOWN.to_string());
    }
    let url = format!("http://{}:{}/proxies", endpoint.host, endpoint.port);
    let mut request = agent(Duration::from_secs(1)).get(&url).set("User-Agent", "Billow");
    if !endpoint.secret.is_empty() {
        request = request.set("Authorization", &format!("Bearer {}", endpoint.secret));
    }
    let response = request.call().map_err(|_| KERNEL_DOWN.to_string())?;
    let value: serde_json::Value = serde_json::from_reader(response.into_reader().take(4_000_000))
        .map_err(|_| KERNEL_DOWN.to_string())?;
    let proxies = value
        .get("proxies")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| KERNEL_DOWN.to_string())?;
    let mut groups = BTreeMap::new();
    for (name, entry) in proxies {
        let Some(all) = entry.get("all").and_then(serde_json::Value::as_array) else {
            continue;
        };
        let mut members: Vec<String> = all
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(str::to_string)
            .collect();
        members.sort();
        groups.insert(name.clone(), members);
    }
    Ok(groups)
}

fn wait_for_config_applied(
    endpoint: &ControllerEndpoint,
    target: &ReloadTarget,
    baseline: &ReloadSnapshot,
    wait: Duration,
) -> Result<(), ConfigRequestError> {
    // Mihomo updates rules/plain groups before it initialises providers and
    // enters the running state. Those observations cannot prove a provider
    // config finished loading, so never convert a lost response into success.
    if target.has_providers {
        return Err(ConfigRequestError::TimedOut("配置没有热重载".to_string()));
    }
    let deadline = Instant::now() + wait;
    loop {
        let live = ReloadSnapshot::capture(endpoint);
        if target.matches_live(&live) && target.changed_from(baseline, &live) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(ConfigRequestError::TimedOut("配置没有热重载".to_string()));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigRequestError {
    Rejected(String),
    /// The response was lost or the controller returned a server error; the
    /// reload may or may not have taken effect.
    Unconfirmed(String),
    /// The request exceeded its read timeout while the controller was still
    /// applying the config (for example initialising providers).
    TimedOut(String),
}

impl ConfigRequestError {
    pub fn into_message(self) -> String {
        match self {
            Self::Rejected(message) | Self::Unconfirmed(message) | Self::TimedOut(message) => message,
        }
    }
}

pub fn patch_inbound_config(
    endpoint: &ControllerEndpoint,
    fields: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), ConfigRequestError> {
    request_config(endpoint, "PATCH", "/configs", fields, Duration::from_secs(12), None)
}

// The embedded handler acknowledges only after ApplyConfig returns. Matching
// rules/groups cannot prove that changed node credentials have been applied.
#[cfg(any(target_os = "android", test))]
pub fn put_embedded_config(endpoint: &ControllerEndpoint, yaml: &str, token: &str) -> Result<(), ConfigRequestError> {
    let body = serde_json::json!({ "payload": yaml });
    request_config(endpoint, "PUT", "/configs?force=true", &body, Duration::from_secs(45), Some(token))
}

fn request_config(
    endpoint: &ControllerEndpoint,
    method: &str,
    path: &str,
    body: &impl Serialize,
    timeout: Duration,
    reload_token: Option<&str>,
) -> Result<(), ConfigRequestError> {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return Err(ConfigRequestError::Rejected(KERNEL_DOWN.to_string()));
    }
    let url = format!("http://{}:{}{path}", endpoint.host, endpoint.port);
    let agent = agent(timeout);
    let request = agent
        .request(method, &url)
        .set("Content-Type", "application/json")
        .set("User-Agent", "Billow");
    let request = if endpoint.secret.is_empty() {
        request
    } else {
        request.set("Authorization", &format!("Bearer {}", endpoint.secret))
    };
    // Give large payloads the full request budget, not the 400 ms probe write timeout.
    let request = match reload_token {
        Some(token) => request.set("X-Billow-Reload", token).timeout(timeout),
        None => request,
    };
    let body = serde_json::to_string(body)
        .map_err(|error| ConfigRequestError::Rejected(error.to_string()))?;
    match request.send_string(&body) {
        Ok(response) if reload_token.is_some() && response.status() != 204 => {
            Err(ConfigRequestError::Unconfirmed("配置没有热重载".to_string()))
        }
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(status, response)) => {
            let detail = response
                .into_string()
                .ok()
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
                .and_then(|json| json.get("message").and_then(serde_json::Value::as_str).map(str::to_string))
                .filter(|msg| !msg.trim().is_empty());
            let message = detail.unwrap_or_else(|| "配置没有热重载".to_string());
            Err(if status >= 500 {
                ConfigRequestError::Unconfirmed(message)
            } else {
                ConfigRequestError::Rejected(message)
            })
        }
        Err(ureq::Error::Transport(transport)) if transport_timed_out(&transport) => {
            Err(ConfigRequestError::TimedOut("配置没有热重载".to_string()))
        }
        Err(_) => Err(ConfigRequestError::Unconfirmed("配置没有热重载".to_string())),
    }
}

/// A read timeout surfaces as `WouldBlock` on Unix but `TimedOut` on Windows,
/// so inspect the io error chain instead of the formatted text.
fn transport_timed_out(transport: &ureq::Transport) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(transport);
    while let Some(error) = source {
        if let Some(io) = error.downcast_ref::<std::io::Error>() {
            if matches!(io.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) {
                return true;
            }
        }
        source = error.source();
    }
    let text = transport.to_string().to_ascii_lowercase();
    text.contains("timed out") || text.contains("timeout") || text.contains("os error 10060")
}

/// Rust prepares new sockets before releasing the old generation. Moving a
/// standard listener between loopback and wildcard on the same port requires
/// releasing the overlapping socket first, including inside a Packet Tunnel
/// where the host has no child process to respawn.
pub fn put_rust_config(endpoint: &ControllerEndpoint, yaml: &str) -> Result<(), ConfigRequestError> {
    // The Rust controller reports the outcome synchronously. Keep its bind
    // conflict recovery independent of Mihomo's rules and groups snapshots.
    let body = serde_json::json!({ "path": "", "payload": yaml });
    let reload = || request_config(endpoint, "PUT", "/configs?force=true", &body, Duration::from_secs(12), None);
    let error = match reload() {
        Ok(()) => return Ok(()),
        Err(error) => error,
    };
    let ConfigRequestError::Rejected(reason) = &error else { return Err(error); };
    let failed: std::net::SocketAddr = match reason.strip_prefix("bind ")
        .and_then(|message| message.split_once(" failed: "))
        .and_then(|(addr, _)| addr.parse().ok()) {
        Some(addr) => addr,
        None => return Err(error),
    };
    let url = format!("http://{}:{}/configs", endpoint.host, endpoint.port);
    let http = agent(Duration::from_secs(2));
    let authorization = format!("Bearer {}", endpoint.secret);
    let live = http.get(&url).set("Authorization", &authorization).call().ok()
        .and_then(|response| read_body(response).ok())
        .and_then(|body| serde_json::from_str::<serde_json::Value>(&body).ok());
    let Some(live) = live else { return Err(error); };
    let old_ip = live["bind-address"].as_str().and_then(|ip| ip.parse::<std::net::IpAddr>().ok());
    if old_ip.is_none_or(|ip| ip == failed.ip() || !(ip.is_unspecified() || failed.ip().is_unspecified())) {
        return Err(error);
    }
    let next: Value = serde_yaml::from_str(yaml).map_err(|_| error.clone())?;
    let next_ip = match next["bind-address"].as_str() {
        None | Some("*") if next["allow-lan"].as_bool() == Some(true) => Some(std::net::Ipv4Addr::UNSPECIFIED.into()),
        None | Some("*") => Some(std::net::Ipv4Addr::LOCALHOST.into()),
        Some(addr) => addr.parse::<std::net::IpAddr>().ok(),
    };
    if next_ip != Some(failed.ip()) { return Err(error); }
    let keys = ["mixed-port", "port", "socks-port"];
    let next_ports = keys.map(|key| next[key].as_u64());
    let mut pause = serde_json::Map::new();
    let mut restore = serde_json::Map::new();
    for key in keys {
        if let Some(port) = live[key].as_u64().filter(|p| *p > 0 && next_ports.contains(&Some(*p))) {
            pause.insert(key.into(), 0.into());
            restore.insert(key.into(), port.into());
        }
    }
    if !restore.values().any(|port| port.as_u64() == Some(u64::from(failed.port()))) {
        return Err(error);
    }
    let patch = |ports: serde_json::Map<String, serde_json::Value>| {
        http.patch(&url).set("Authorization", &authorization).set("Content-Type", "application/json")
            .send_string(&serde_json::Value::Object(ports).to_string())
            .map(|_| ()).map_err(|e| ConfigRequestError::Unconfirmed(e.to_string()))
    };
    patch(pause)?;
    // PATCH publishes a listener update. TCP and UDP workers release the
    // previous sockets on their next turn, so a very fast PUT can still race
    // them. Retry only the original binding failure within this hand-off.
    let deadline = std::time::Instant::now() + Duration::from_millis(500);
    loop {
        match reload() {
            Ok(()) => return Ok(()),
            Err(reload) if reload == error && std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(reload) => {
                if let Err(rollback) = patch(restore) {
                    return Err(ConfigRequestError::Unconfirmed(format!(
                        "{}；恢复代理监听失败：{}", reload.into_message(), rollback.into_message()
                    )));
                }
                return Err(reload);
            }
        }
    }
}

/// Best-effort request for the running kernel to close its TUN adapter and routes
/// cleanly before the process is stopped. Waits briefly for `tun.enable: false`
/// to take effect so Wintun ring buffers finish detaching before `TerminateProcess`.
pub fn patch_tun_disable(endpoint: &ControllerEndpoint) {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return;
    }
    let url = format!("http://{}:{}/configs", endpoint.host, endpoint.port);
    let body = r#"{"tun":{"enable":false}}"#;
    // Closing Wintun NDIS + restoring Windows routes/DNS under shutdown I/O load
    // commonly takes 400–1200 ms; 500 ms could time out mid-WintunCloseAdapter.
    let agent = agent(Duration::from_millis(1500));
    let request = agent
        .patch(&url)
        .set("Content-Type", "application/json")
        .set("User-Agent", "Billow");
    let request = if endpoint.secret.is_empty() {
        request
    } else {
        request.set("Authorization", &format!("Bearer {}", endpoint.secret))
    };
    if request.send_string(body).is_ok() {
        let deadline = std::time::Instant::now() + Duration::from_millis(250);
        while std::time::Instant::now() < deadline {
            if listeners_ready(endpoint, None, false) {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

pub fn fetch_delays(
    endpoint: &ControllerEndpoint,
    nodes: &[String],
) -> Result<Vec<NodeDelay>, String> {
    fetch_delays_with_progress(endpoint, nodes, &mut |_, _, _| {})
}

/// Same probes as [`fetch_delays`], reporting each finished node as soon as its
/// parallel request returns. Used for the per-node `node-test` progress events.
pub fn fetch_delays_with_progress(
    endpoint: &ControllerEndpoint,
    nodes: &[String],
    on_result: &mut dyn FnMut(&str, Option<u64>, bool),
) -> Result<Vec<NodeDelay>, String> {
    fetch_provider_delays(endpoint, nodes, &RuntimeCatalog::default(), on_result)
}

pub fn fetch_provider_delays(
    endpoint: &ControllerEndpoint,
    nodes: &[String],
    catalog: &RuntimeCatalog,
    on_result: &mut dyn FnMut(&str, Option<u64>, bool),
) -> Result<Vec<NodeDelay>, String> {
    fetch_provider_delays_cancellable(endpoint, nodes, catalog, None, on_result)
}

pub fn fetch_provider_delays_cancellable(
    endpoint: &ControllerEndpoint,
    nodes: &[String],
    catalog: &RuntimeCatalog,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    on_result: &mut dyn FnMut(&str, Option<u64>, bool),
) -> Result<Vec<NodeDelay>, String> {
    let options = DelayProbeOptions::default();
    fetch_provider_delays_with_options(
        Some(endpoint),
        nodes,
        catalog,
        &options,
        cancel,
        &mut |name, delay, failed, _| on_result(name, delay, failed),
    )
}

/// Policies that never answer a delay test, so a second try cannot help and
/// their failure says nothing about the network.
fn never_answers(name: &str) -> bool {
    matches!(name, "REJECT" | "REJECT-DROP" | "PASS")
}

/// Runs `probe` for every job on a fixed pool and hands each outcome to
/// `on_done` on the calling thread. A worker takes the next job as soon as it
/// finishes one, so a slow node never holds up idle workers. After `cancel` is
/// set no further job starts and no further outcome is delivered.
fn run_probe_round<T: Send>(
    jobs: &[usize],
    concurrency: usize,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    probe: impl Fn(usize) -> T + Sync,
    mut on_done: impl FnMut(usize, T),
) {
    let cancelled = || cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire));
    let next = std::sync::atomic::AtomicUsize::new(0);
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        for _ in 0..jobs.len().min(concurrency) {
            let sender = sender.clone();
            let (next, probe) = (&next, &probe);
            scope.spawn(move || loop {
                if cancelled() {
                    break;
                }
                let slot = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(&index) = jobs.get(slot) else { break };
                let outcome = probe(index);
                if cancelled() || sender.send((index, outcome)).is_err() {
                    break;
                }
            });
        }
        drop(sender);
        for (index, outcome) in receiver {
            if !cancelled() {
                on_done(index, outcome);
            }
        }
    });
}

/// Probing engine supporting HTTP delay, TCPing handshake RTT, and HTTP with
/// automatic TCPing fallback, honoring per-run concurrency and per-group URL
/// overrides (R10). Works for both live controllers and offline TCPing.
///
/// A node that fails is held back and tested once more after the first round;
/// `on_result` hears about every node exactly once, with its final outcome.
/// When a batch of two or more nodes fails completely the network or the kernel
/// is the likely cause, so nothing is retested. Missing nodes and an
/// unreachable controller are not retested either.
pub fn fetch_provider_delays_with_options(
    endpoint: Option<&ControllerEndpoint>,
    nodes: &[String],
    catalog: &RuntimeCatalog,
    options: &DelayProbeOptions,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    on_result: &mut dyn FnMut(&str, Option<u64>, bool, Option<DelayKind>),
) -> Result<Vec<NodeDelay>, String> {
    let valid_endpoint = endpoint.filter(|ep| loopback(&ep.host) && ep.port != 0);
    if options.mode == NodeTestMode::Http && valid_endpoint.is_none() {
        return Err(KERNEL_DOWN.to_string());
    }
    let is_cancelled =
        || cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire));
    if nodes.is_empty() || is_cancelled() {
        return Ok(Vec::new());
    }
    let concurrency = if options.concurrency == 0 {
        DEFAULT_TEST_CONCURRENCY
    } else {
        options.concurrency.clamp(1, MAX_TEST_CONCURRENCY)
    };
    let timeout_ms = if options.timeout_ms == 0 {
        probe_timeout()
    } else {
        options.timeout_ms.clamp(100, 30000)
    };
    let default_url = options
        .url_override
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_string)
        .unwrap_or_else(probe_url);

    // `None` means the run measures TCP handshakes from the start.
    let http_endpoint = valid_endpoint.filter(|_| options.mode != NodeTestMode::Tcping);
    let tcp_fallback = http_endpoint.is_some() && options.mode == NodeTestMode::HttpFallbackTcping;
    let probe_tcp = |name: &str| {
        if !options.tcp_targets.contains_key(name) {
            return Err(ProbeFail::Missing);
        }
        tcping_target(options, name, timeout_ms, cancel)
            .map(|ms| (ms, DelayKind::Tcping))
            .ok_or(ProbeFail::Node)
    };
    let probe = |name: &str| {
        let Some(endpoint) = http_endpoint else { return probe_tcp(name) };
        let target_url = options
            .node_urls
            .get(name)
            .map(String::as_str)
            .filter(|u| !u.trim().is_empty())
            .unwrap_or(default_url.as_str());
        delay_one_with_params(endpoint, name, catalog.provider_for(name), target_url, timeout_ms)
            .map(|ms| (ms, DelayKind::Http))
    };

    let mut results: Vec<Option<Result<(u64, DelayKind), ProbeFail>>> = vec![None; nodes.len()];
    let mut settle = |index: usize, outcome: Result<(u64, DelayKind), ProbeFail>| {
        let (delay, kind) = match outcome {
            Ok((ms, kind)) => (Some(ms), Some(kind)),
            Err(_) => (None, None),
        };
        on_result(&nodes[index], delay, delay.is_none(), kind);
        results[index] = Some(outcome);
    };

    let mut failed: Vec<Option<ProbeFail>> = vec![None; nodes.len()];
    let mut answered = false;
    let all: Vec<usize> = (0..nodes.len()).collect();
    run_probe_round(&all, concurrency, cancel, |index| probe(&nodes[index]), |index, outcome| {
        match outcome {
            Ok(_) => {
                answered = true;
                settle(index, outcome);
            }
            Err(fail) => failed[index] = Some(fail),
        }
    });

    if !is_cancelled() {
        if http_endpoint.is_some()
            && !answered
            && failed.iter().all(|fail| matches!(fail, Some(ProbeFail::Unavailable)))
        {
            return Err(KERNEL_DOWN.to_string());
        }
        let retest =
            answered || nodes.iter().filter(|name| !never_answers(name)).count() < 2;
        let retries = |index: usize| {
            retest && failed[index] == Some(ProbeFail::Node) && !never_answers(&nodes[index])
        };
        let falls_back =
            |index: usize| tcp_fallback && failed[index] != Some(ProbeFail::Unavailable);
        let mut second = Vec::new();
        for (index, fail) in failed.iter().enumerate() {
            let Some(fail) = fail else { continue };
            if retries(index) || falls_back(index) {
                second.push(index);
            } else {
                settle(index, Err(*fail));
            }
        }
        run_probe_round(
            &second,
            concurrency,
            cancel,
            |index| {
                let name = &nodes[index];
                let outcome = if retries(index) { probe(name) } else { Err(ProbeFail::Node) };
                match outcome {
                    Err(ProbeFail::Node | ProbeFail::Missing)
                        if falls_back(index) && !is_cancelled() => probe_tcp(name),
                    outcome => outcome,
                }
            },
            &mut settle,
        );
    }

    let cancelled = is_cancelled();
    Ok(nodes
        .iter()
        .zip(results)
        .filter(|(_, item)| !cancelled || item.is_some())
        .map(|(name, item)| {
            let (delay_ms, delay_kind) = match item {
                Some(Ok((ms, kind))) => (Some(ms), Some(kind)),
                _ => (None, None),
            };
            NodeDelay {
                name: name.clone(),
                delay_ms,
                delay_kind,
            }
        })
        .collect())
}

fn tcping_target(
    options: &DelayProbeOptions,
    name: &str,
    timeout_ms: u64,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Option<u64> {
    let (server, port) = options.tcp_targets.get(name)?;
    tcping_host_port(server, *port, Duration::from_millis(timeout_ms), cancel)
}

/// Measures TCP handshake RTT to `(server, port)` within `timeout` (R10).
/// Tries up to 4 resolved addresses within the remaining timeout budget.
pub fn tcping_host_port(
    server: &str,
    port: u16,
    timeout: Duration,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Option<u64> {
    use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
    let host = server.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() || port == 0 {
        return None;
    }
    if cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire)) {
        return None;
    }
    let deadline = Instant::now() + timeout;
    let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        (host, port).to_socket_addrs().ok()?.take(4).collect()
    };
    for addr in addrs {
        if cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire)) {
            return None;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let start = Instant::now();
        if let Ok(stream) = TcpStream::connect_timeout(&addr, remaining) {
            let elapsed = start.elapsed().as_millis().max(1) as u64;
            drop(stream);
            return Some(elapsed);
        }
    }
    None
}

/// Resolves `(server, port)` endpoints for a set of node names from the effective
/// YAML's `proxies:` list, `proxy-providers` (inline payloads & local cache files),
/// and nested proxy group `now` selections (R10).
pub fn extract_tcp_targets(
    node_names: &[String],
    effective_yaml: Option<&str>,
    provider_home: Option<&Path>,
    runtime: Option<&RuntimeCatalog>,
) -> BTreeMap<String, (String, u16)> {
    let mut out = BTreeMap::new();
    let Some(yaml) = effective_yaml else {
        return out;
    };
    let Ok(mut doc) = serde_yaml::from_str::<Value>(yaml) else {
        return out;
    };
    let _ = doc.apply_merge();

    let mut proxy_endpoints: BTreeMap<String, (String, u16)> = BTreeMap::new();
    if let Some(list) = mapping_get(&doc, "proxies").and_then(Value::as_sequence) {
        for item in list {
            if let (Some(name), Some(server), Some(port)) = (
                read_string(item, "name"),
                read_string(item, "server"),
                read_port(item),
            ) {
                proxy_endpoints.insert(name, (server, port));
            }
        }
    }

    // Parse each provider payload / cache file at most once per run.
    let mut loaded_providers = false;
    let resolve_leaf = |name: &str| -> String {
        let mut current = name.to_string();
        if let Some(catalog) = runtime {
            let mut visited = BTreeSet::new();
            for _ in 0..8 {
                if !visited.insert(current.clone()) {
                    break;
                }
                if let Some(next) = catalog.now.get(&current) {
                    if !next.is_empty() && next != &current {
                        current = next.clone();
                        continue;
                    }
                }
                break;
            }
        }
        current
    };

    let mut unresolved: Vec<(String, String)> = Vec::new();
    for raw_name in node_names {
        let leaf = resolve_leaf(raw_name);
        if let Some(ep) = proxy_endpoints.get(&leaf) {
            out.insert(raw_name.clone(), ep.clone());
        } else if !matches!(
            leaf.to_ascii_uppercase().as_str(),
            "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE"
        ) {
            unresolved.push((raw_name.clone(), leaf));
        }
    }

    if !unresolved.is_empty() && !loaded_providers {
        loaded_providers = true;
        if let Some(providers) = mapping_get(&doc, "proxy-providers").and_then(Value::as_mapping) {
            for (_, entry) in providers {
                let override_map = mapping_get(entry, "override");
                let prefix = override_map
                    .and_then(|ov| mapping_get(ov, "additional-prefix"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let suffix = override_map
                    .and_then(|ov| mapping_get(ov, "additional-suffix"))
                    .and_then(Value::as_str)
                    .unwrap_or("");

                let mut collect_mapping = |map: &serde_yaml::Mapping| {
                    let val = Value::Mapping(map.clone());
                    let Some(raw_name) = read_string(&val, "name") else { return };
                    let Some(server) = read_string(&val, "server") else { return };
                    let Some(port) = read_port(&val) else { return };
                    proxy_endpoints.entry(raw_name.clone()).or_insert((server.clone(), port));
                    if !prefix.is_empty() || !suffix.is_empty() {
                        proxy_endpoints
                            .entry(format!("{prefix}{raw_name}{suffix}"))
                            .or_insert((server, port));
                    }
                };

                if let Some(payload) = mapping_get(entry, "payload").and_then(Value::as_sequence) {
                    for item in payload {
                        if let Some(map) = item.as_mapping() {
                            collect_mapping(map);
                        }
                    }
                }
                if let Some(home) = provider_home {
                    for candidate in provider_cache_candidates(entry, home) {
                        if let Some(text) = read_bounded_text(&candidate) {
                            collect_endpoints_from_provider_text(&text, &mut collect_mapping);
                        }
                    }
                }
            }
        }
        let _ = loaded_providers;
        for (raw_name, leaf) in unresolved {
            if let Some(ep) = proxy_endpoints.get(&leaf) {
                out.insert(raw_name, ep.clone());
            }
        }
    }
    out
}

fn collect_endpoints_from_provider_text(
    text: &str,
    collect: &mut dyn FnMut(&serde_yaml::Mapping),
) {
    if let Ok(mut value) = serde_yaml::from_str::<Value>(text) {
        let _ = value.apply_merge();
        let list = mapping_get(&value, "proxies")
            .and_then(Value::as_sequence)
            .or_else(|| value.as_sequence());
        if let Some(items) = list {
            for item in items {
                if let Some(map) = item.as_mapping() {
                    collect(map);
                }
            }
            return;
        }
    }
    let decoded = share_links::try_decode_base64_text(text);
    let source = decoded.as_deref().unwrap_or(text);
    for line in source.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || !line.contains("://") {
            continue;
        }
        if let Ok(map) = share_links::parse_uri(line) {
            collect(&map);
        }
    }
}

pub fn fetch_catalog(endpoint: &ControllerEndpoint) -> Result<RuntimeCatalog, String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return Err(KERNEL_DOWN.to_string());
    }
    let url = format!("http://{}:{}/proxies", endpoint.host, endpoint.port);
    let agent = agent(Duration::from_millis(800));
    let request = agent.get(&url).set("User-Agent", "Billow");
    let request = if endpoint.secret.is_empty() {
        request
    } else {
        request.set("Authorization", &format!("Bearer {}", endpoint.secret))
    };
    let response = request.call().map_err(|_| KERNEL_DOWN.to_string())?;
    catalog_from_reader(BufReader::new(response.into_reader().take(8_000_000)))
}

pub fn fetch_provider_catalog(endpoint: &ControllerEndpoint) -> Result<ProviderCatalog, String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 { return Err(KERNEL_DOWN.to_string()); }
    let url = format!("http://{}:{}/providers/proxies", endpoint.host, endpoint.port);
    let response = agent(Duration::from_millis(800)).get(&url)
        .set("Authorization", &format!("Bearer {}", endpoint.secret))
        .call().map_err(|_| "订阅节点资料没有读取".to_string())?;
    providers_from_reader(BufReader::new(response.into_reader().take(8_000_000)))
}

/// Readiness of every proxy provider: loaded node count plus whether Mihomo's
/// initializer finished. HTTP/file providers with a fallback `payload` publish
/// fallback nodes before the initial remote/file load completes, so node count
/// alone is not enough. Non-compatible vehicles report a zero `updatedAt`
/// until `Fetcher::Initial` (or a successful update) commits real contents.
fn provider_initialized(vehicle_type: Option<&str>, updated_at: Option<&str>) -> bool {
    if vehicle_type == Some("Compatible") {
        return true;
    }
    updated_at.is_some_and(|value| {
        let value = value.trim();
        !value.is_empty() && !value.starts_with("0001-01-01")
    })
}

pub fn fetch_provider_status(
    endpoint: &ControllerEndpoint,
    timeout: Duration,
) -> Result<BTreeMap<String, ProviderStatus>, String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 { return Err(KERNEL_DOWN.to_string()); }
    let budget = timeout.clamp(Duration::from_millis(1), Duration::from_millis(800));
    let url = format!("http://{}:{}/providers/proxies", endpoint.host, endpoint.port);
    let response = ureq::AgentBuilder::new()
        .timeout(budget)
        .timeout_connect(budget.min(Duration::from_millis(400)))
        .timeout_read(budget)
        .timeout_write(budget.min(Duration::from_millis(400)))
        .redirects(0)
        .try_proxy_from_env(false)
        .build()
        .get(&url)
        .set("Authorization", &format!("Bearer {}", endpoint.secret))
        .call().map_err(|_| "订阅节点资料没有读取".to_string())?;
    let decoded: ProviderCountsResponse = serde_json::from_reader(BufReader::new(response.into_reader().take(8_000_000)))
        .map_err(|_| "订阅节点资料没有读取".to_string())?;
    Ok(decoded.providers.into_iter()
        .map(|(name, nodes)| {
            let status = ProviderStatus {
                count: nodes.proxies.map_or(0, |proxies| proxies.len()),
                initialized: provider_initialized(nodes.vehicle_type.as_deref(), nodes.updated_at.as_deref()),
            };
            (name, status)
        })
        .collect())
}

/// Read actual listener state; Mihomo can stay alive after failing to bind a port or TUN.
pub fn listeners_ready(endpoint: &ControllerEndpoint, port: Option<u16>, tun: bool) -> bool {
    let Ok(value) = fetch_configs(endpoint, Duration::from_millis(150)) else { return false; };
    let port_ready = port.is_none_or(|port| {
        let ip = if value.get("allow-lan").and_then(|v| v.as_bool()) == Some(true) {
            value.get("bind-address").and_then(|v| v.as_str())
                .and_then(|ip| ip.trim_start_matches('[').trim_end_matches(']').parse().ok())
        } else { None };
        let addr = proxy_probe_addr(std::net::SocketAddr::new(ip.unwrap_or(std::net::Ipv4Addr::LOCALHOST.into()), port));
        value.get("mixed-port").and_then(|p| p.as_u64()) == Some(u64::from(port))
            && std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok()
    });
    let tun_ready = value.get("tun").and_then(|t| t.get("enable")).and_then(|v| v.as_bool()) == Some(tun);
    port_ready && tun_ready
}

pub fn fetch_configs(endpoint: &ControllerEndpoint, timeout: Duration) -> Result<serde_json::Value, String> {
    let unavailable = || KERNEL_DOWN.to_string();
    if !loopback(&endpoint.host) || endpoint.port == 0 { return Err(unavailable()); }
    let url = format!("http://{}:{}/configs", endpoint.host, endpoint.port);
    let response = agent(timeout).get(&url).set("Authorization", &format!("Bearer {}", endpoint.secret))
        .call().map_err(|_| unavailable())?;
    let body = read_body(response).map_err(|_| unavailable())?;
    serde_json::from_str(&body).map_err(|_| unavailable())
}

/// A wildcard is a bind address. Windows requires a concrete destination for connect().
pub fn proxy_probe_addr(mut addr: std::net::SocketAddr) -> std::net::SocketAddr {
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() { std::net::Ipv4Addr::LOCALHOST.into() } else { std::net::Ipv6Addr::LOCALHOST.into() });
    }
    addr
}

#[cfg(test)]
pub fn fetch_now(endpoint: &ControllerEndpoint) -> Result<BTreeMap<String, String>, String> {
    fetch_catalog(endpoint).map(|catalog| catalog.now)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeFail {
    /// The controller did not answer at all.
    Unavailable,
    /// The kernel does not have this node, or it has no address to dial.
    Missing,
    /// The node timed out or could not be reached.
    Node,
}

fn delay_one_with_params(
    endpoint: &ControllerEndpoint,
    name: &str,
    provider: Option<&str>,
    target_url: &str,
    timeout_ms: u64,
) -> Result<u64, ProbeFail> {
    let path = match provider {
        Some(provider) => format!(
            "providers/proxies/{}/{}/healthcheck",
            encode_segment(provider),
            encode_segment(name)
        ),
        None => format!("proxies/{}/delay", encode_segment(name)),
    };
    let url = format!(
        "http://{}:{}/{}?timeout={}&url={}",
        endpoint.host,
        endpoint.port,
        path,
        timeout_ms,
        encode_segment(target_url)
    );
    let agent = agent(Duration::from_millis(timeout_ms + 2000));
    let request = agent.get(&url).set("User-Agent", "Billow");
    let request = if endpoint.secret.is_empty() {
        request
    } else {
        request.set("Authorization", &format!("Bearer {}", endpoint.secret))
    };
    let response = match request.call() {
        Ok(response) => response,
        Err(ureq::Error::Status(404, _)) => return Err(ProbeFail::Missing),
        Err(ureq::Error::Status(_, _)) => return Err(ProbeFail::Node),
        Err(ureq::Error::Transport(_)) => return Err(ProbeFail::Unavailable),
    };
    let text = read_body(response).map_err(|_| ProbeFail::Node)?;
    let value: serde_json::Value = serde_json::from_str(&text).map_err(|_| ProbeFail::Node)?;
    value
        .get("delay")
        .and_then(serde_json::Value::as_u64)
        .ok_or(ProbeFail::Node)
}

fn read_body(response: ureq::Response) -> Result<String, ()> {
    let mut body = String::new();
    response
        .into_reader()
        .take(1_000_000)
        .read_to_string(&mut body)
        .map_err(|_| ())?;
    Ok(body)
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum TailscaleLogin {
    Authorized,
    Pending {
        origin: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        auth_url: Option<String>,
    },
}

/// Only the dedicated login action can obtain a registration URL. Do not
/// propagate the controller's body or ureq errors into notices or snapshots.
pub fn tailscale_login(endpoint: Option<&ControllerEndpoint>, node: &str, check: bool) -> Result<TailscaleLogin, String> {
    let endpoint = endpoint.filter(|e| loopback(&e.host) && e.port != 0)
        .ok_or("kernel_unavailable")?;
    let url = format!("http://{}:{}/proxies/{}/tailscale/login?check={}",
        endpoint.host, endpoint.port, encode_segment(node), u8::from(check));
    let mut request = agent(Duration::from_secs(12)).post(&url)
        .set("X-Billow-Action", "tailscale-login");
    if !endpoint.secret.is_empty() {
        request = request.set("Authorization", &format!("Bearer {}", endpoint.secret));
    }
    let response = match request.send_bytes(&[]) {
        Ok(response) if response.status() == 200 => response,
        Err(ureq::Error::Status(404 | 409, _)) => return Err("node_unavailable".into()),
        Err(ureq::Error::Status(504, _)) => return Err("login_timeout".into()),
        _ => return Err("login_failed".into()),
    };
    #[derive(Deserialize)]
    struct Reply {
        status: String,
        auth_url: Option<String>,
    }
    let reply: Reply = serde_json::from_reader(response.into_reader().take(16384))
        .map_err(|_| "login_failed")?;
    match (reply.status.as_str(), reply.auth_url) {
        ("authorized", None) => Ok(TailscaleLogin::Authorized),
        ("pending", Some(link)) => {
            // Keep the URL and the displayed origin in the same canonical form.
            let url = crate::http_url::registration_url(&link).ok_or("login_failed")?;
            let origin = url.origin().ascii_serialization();
            Ok(TailscaleLogin::Pending { origin, auth_url: Some(url.into()) })
        }
        _ => Err("login_failed".into()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TailscaleStatus {
    pub phase: String,
    pub self_node: TailscaleSelfNode,
    pub exit_node: TailscaleExitNode,
    #[serde(default)]
    pub peers: Vec<TailscalePeerStatus>,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TailscaleSelfNode {
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub dns_name: Option<String>,
    #[serde(default)]
    pub tailnet: Option<String>,
    #[serde(default)]
    pub ips: Vec<String>,
    #[serde(default)]
    pub home_derp_id: Option<u64>,
    #[serde(default)]
    pub home_derp_code: Option<String>,
    #[serde(default)]
    pub home_derp_name: Option<String>,
    #[serde(default)]
    pub key_expiry: Option<String>,
    #[serde(default)]
    pub via_dialer_proxy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TailscaleExitNode {
    #[serde(default)]
    pub configured: Option<String>,
    #[serde(default)]
    pub active_peer_name: Option<String>,
    #[serde(default)]
    pub active_peer_ip: Option<String>,
    #[serde(default)]
    pub allow_lan_access: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TailscalePeerStatus {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub dns_name: String,
    #[serde(default)]
    pub ips: Vec<String>,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub active_endpoint: Option<String>,
    #[serde(default)]
    pub rtt_ms: Option<u64>,
    #[serde(default)]
    pub derp_region: Option<u64>,
    #[serde(default)]
    pub advertised_routes: Vec<String>,
    #[serde(default)]
    pub is_exit_node: bool,
    #[serde(default)]
    pub is_active_exit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TailscalePingResult {
    pub ok: bool,
    pub target: String,
    #[serde(default)]
    pub resolved_ip: Option<String>,
    pub path: String,
    #[serde(default)]
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TailscaleLogoutResult {
    pub status: String,
}

/// Queries live Tailscale device status and peer topology from the local Rust
/// controller (R4, ADR-4). Never propagates raw transport or controller errors.
pub fn tailscale_status(
    endpoint: Option<&ControllerEndpoint>,
    node: &str,
) -> Result<TailscaleStatus, String> {
    let endpoint = endpoint
        .filter(|e| loopback(&e.host) && e.port != 0)
        .ok_or("kernel_unavailable")?;
    let node = node.trim();
    if node.is_empty() {
        return Err("node_unavailable".into());
    }
    let url = format!(
        "http://{}:{}/proxies/{}/tailscale/status",
        endpoint.host,
        endpoint.port,
        encode_segment(node)
    );
    let mut request = agent(Duration::from_secs(5))
        .get(&url)
        .set("X-Billow-Action", "tailscale-status");
    if !endpoint.secret.is_empty() {
        request = request.set("Authorization", &format!("Bearer {}", endpoint.secret));
    }
    let response = match request.call() {
        Ok(response) if response.status() == 200 => response,
        Err(ureq::Error::Status(404 | 409, _)) => return Err("node_unavailable".into()),
        _ => return Err("status_failed".into()),
    };
    let mut status: TailscaleStatus =
        serde_json::from_reader(response.into_reader().take(512 * 1024))
            .map_err(|_| "status_failed")?;
    if let Some(err) = status.last_error.as_mut() {
        *err = crate::custom_nodes::redact_auth_key_text(err);
    }
    Ok(status)
}

/// Runs an in-place connectivity probe against a Tailscale peer IP, peer name,
/// or MagicDNS domain via the local Rust controller (R4, ADR-4).
pub fn tailscale_ping(
    endpoint: Option<&ControllerEndpoint>,
    node: &str,
    target: &str,
) -> Result<TailscalePingResult, String> {
    let endpoint = endpoint
        .filter(|e| loopback(&e.host) && e.port != 0)
        .ok_or("kernel_unavailable")?;
    let node = node.trim();
    if node.is_empty() {
        return Err("node_unavailable".into());
    }
    let target = target.trim();
    if target.is_empty() || target.len() > 255 || target.chars().any(char::is_control) {
        return Err("invalid_target".into());
    }
    let url = format!(
        "http://{}:{}/proxies/{}/tailscale/ping",
        endpoint.host,
        endpoint.port,
        encode_segment(node)
    );
    let payload = serde_json::to_vec(&serde_json::json!({ "target": target }))
        .map_err(|_| "invalid_target")?;
    let mut request = agent(Duration::from_secs(12))
        .post(&url)
        .set("X-Billow-Action", "tailscale-ping")
        .set("Content-Type", "application/json");
    if !endpoint.secret.is_empty() {
        request = request.set("Authorization", &format!("Bearer {}", endpoint.secret));
    }
    let response = match request.send_bytes(&payload) {
        Ok(response) if response.status() == 200 => response,
        Err(ureq::Error::Status(400, _)) => return Err("invalid_target".into()),
        Err(ureq::Error::Status(404 | 409, _)) => return Err("node_unavailable".into()),
        Err(ureq::Error::Status(504, _)) => return Err("ping_timeout".into()),
        _ => return Err("ping_failed".into()),
    };
    let mut result: TailscalePingResult =
        serde_json::from_reader(response.into_reader().take(64 * 1024))
            .map_err(|_| "ping_failed")?;
    if let Some(err) = result.error.as_mut() {
        *err = crate::custom_nodes::redact_auth_key_text(err);
    }
    Ok(result)
}

/// Logs out a single Tailscale node, dropping its in-memory session and
/// deleting its persisted identity key file (R4, ADR-4).
pub fn tailscale_logout(
    endpoint: Option<&ControllerEndpoint>,
    node: &str,
) -> Result<TailscaleLogoutResult, String> {
    let endpoint = endpoint
        .filter(|e| loopback(&e.host) && e.port != 0)
        .ok_or("kernel_unavailable")?;
    let node = node.trim();
    if node.is_empty() {
        return Err("node_unavailable".into());
    }
    let url = format!(
        "http://{}:{}/proxies/{}/tailscale/logout",
        endpoint.host,
        endpoint.port,
        encode_segment(node)
    );
    let mut request = agent(Duration::from_secs(10))
        .post(&url)
        .set("X-Billow-Action", "tailscale-logout");
    if !endpoint.secret.is_empty() {
        request = request.set("Authorization", &format!("Bearer {}", endpoint.secret));
    }
    let response = match request.send_bytes(&[]) {
        Ok(response) if response.status() == 200 => response,
        Err(ureq::Error::Status(404 | 409, _)) => return Err("node_unavailable".into()),
        _ => return Err("logout_failed".into()),
    };
    let result: TailscaleLogoutResult =
        serde_json::from_reader(response.into_reader().take(16 * 1024))
            .map_err(|_| "logout_failed")?;
    if result.status != "logged_out" {
        return Err("logout_failed".into());
    }
    Ok(result)
}

fn agent(read: Duration) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_millis(400))
        .timeout_read(read)
        .timeout_write(Duration::from_millis(400))
        .redirects(0)
        .try_proxy_from_env(false)
        .build()
}

fn loopback(host: &str) -> bool {
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost")
}

fn split_host_port(raw: &str) -> Option<(String, u16)> {
    let raw = raw.trim();
    if let Some(rest) = raw.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        let port = port.parse().ok()?;
        return Some((host.to_string(), port));
    }
    let (host, port) = raw.rsplit_once(':')?;
    let port = port.parse().ok()?;
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

fn encode_segment(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn is_manual(group: &Value) -> bool {
    match read_string(group, "type") {
        Some(kind) => {
            let kind = kind.trim().to_ascii_lowercase();
            kind == "select" || kind == "selector"
        }
        None => false,
    }
}

/// Mirrors the kernel's `SelectAble` minus `Selector`: load-balance and smart stay automatic.
fn is_pinnable(group: &Value) -> bool {
    read_string(group, "type").is_some_and(|kind| {
        matches!(kind.trim().to_ascii_lowercase().as_str(), "url-test" | "fallback")
    })
}

fn proxy_names(value: &Value) -> Vec<String> {
    let Some(list) = mapping_get(value, "proxies").and_then(Value::as_sequence) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for item in list {
        if let Some(name) = read_string(item, "name") {
            if !name.is_empty() && !names.iter().any(|existing| existing == &name) {
                names.push(name);
            }
        }
    }
    names
}

fn read_string_list(value: &Value, key: &str) -> Vec<String> {
    let Some(list) = mapping_get(value, key).and_then(Value::as_sequence) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in list {
        if let Some(name) = item.as_str() {
            if !name.is_empty() && !out.iter().any(|existing| existing == name) {
                out.push(name.to_string());
            }
        }
    }
    out
}

fn read_string(value: &Value, key: &str) -> Option<String> {
    mapping_get(value, key)
        .and_then(Value::as_str)
        .map(str::trim)
        .map(ToString::to_string)
        .filter(|text| !text.is_empty())
}

/// Read an identifier exactly as Mihomo sees it: surrounding whitespace is
/// part of a proxy group's name and must not be folded when matching groups.
fn read_raw_string(value: &Value, key: &str) -> Option<String> {
    mapping_get(value, key)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(ToString::to_string)
}

fn mapping_get<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value
        .as_mapping()?
        .iter()
        .find(|(candidate, _)| candidate.as_str() == Some(key))
        .map(|(_, item)| item)
}

fn mapping_get_mut<'a>(value: &'a mut Value, key: &str) -> Option<&'a mut Value> {
    value
        .as_mapping_mut()?
        .iter_mut()
        .find(|(candidate, _)| candidate.as_str() == Some(key))
        .map(|(_, item)| item)
}

// ---------------------------------------------------------------------------
// Read-only node details & share URI extraction (R2)
// ---------------------------------------------------------------------------

/// Maximum provider cache file size read when looking up a node detail (8 MiB).
const MAX_PROVIDER_CACHE_BYTES: u64 = 8 * 1024 * 1024;

/// Clash / Mihomo extension keys that have no standard URI representation and
/// are safely stripped from a temporary copy before calling
/// `share_links::serialize_node_to_uri`.
const CLASH_NON_URI_KEYS: &[&str] = &[
    "tfo",
    "mptcp",
    "smux",
    "interface-name",
    "routing-mark",
    "ip-version",
    "dialer-proxy",
    "dialer-proxy-group",
    "benchmark-url",
    "benchmark-timeout",
    "ecn",
    "underlying-proxy",
];

/// One key-value parameter shown in the read-only node detail sheet (R2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDetailField {
    pub key: String,
    pub value: String,
    /// True for credentials/secrets so the UI masks them until explicitly revealed.
    pub sensitive: bool,
}

/// Where the node's detail was resolved from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeDetailSource {
    /// Active effective YAML `proxies:` list (subscription or custom node overlay).
    Profile,
    /// Downloaded `proxy-providers` local cache or inline payload.
    ProviderCache,
    /// Only runtime controller metadata was available.
    RuntimeOnly,
}

/// Read-only details and shareable URI for any subscription, provider, or custom node (R2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDetailView {
    pub name: String,
    pub protocol: String,
    pub source: NodeDetailSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialer_proxy: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub insecure: Vec<String>,
    #[serde(default)]
    pub fields: Vec<NodeDetailField>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_unsupported_reason: Option<String>,
    pub has_sensitive_fields: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stripped_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_yaml: Option<String>,
}

/// Whether a flattened node parameter key holds credentials or secret material.
pub fn is_sensitive_node_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    let leaf = lower.rsplit('.').next().unwrap_or(&lower);
    matches!(
        leaf,
        "password"
            | "uuid"
            | "token"
            | "auth"
            | "auth-key"
            | "auth_key"
            | "auth-str"
            | "auth_str"
            | "obfs-password"
            | "obfs_password"
            | "private-key"
            | "private_key"
            | "preshared-key"
            | "preshared_key"
            | "pre-shared-key"
            | "pre_shared_key"
            | "psk"
            | "secret"
            | "secret-key"
            | "secret_key"
            | "authorization"
            | "short-id"
            | "short_id"
            | "public-key"
            | "public_key"
    )
}

fn format_scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(num) => Some(num.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

fn flatten_mapping_fields(
    map: &serde_yaml::Mapping,
    prefix: &str,
    depth: usize,
    out: &mut Vec<NodeDetailField>,
) {
    if depth > 6 {
        return;
    }
    for (k, v) in map {
        if v.is_null() {
            continue;
        }
        let Some(raw_key) = k.as_str() else {
            continue;
        };
        let full_key = if prefix.is_empty() {
            raw_key.to_string()
        } else {
            format!("{prefix}.{raw_key}")
        };
        match v {
            Value::Mapping(inner) => flatten_mapping_fields(inner, &full_key, depth + 1, out),
            Value::Sequence(items) => {
                let scalars: Vec<String> = items.iter().filter_map(format_scalar).collect();
                if scalars.len() == items.len() && !scalars.is_empty() {
                    out.push(NodeDetailField {
                        sensitive: is_sensitive_node_key(&full_key),
                        key: full_key,
                        value: scalars.join(", "),
                    });
                } else if let Ok(serialized) = serde_json::to_string(v) {
                    out.push(NodeDetailField {
                        sensitive: is_sensitive_node_key(&full_key),
                        key: full_key,
                        value: serialized,
                    });
                }
            }
            _ => {
                if let Some(formatted) = format_scalar(v) {
                    out.push(NodeDetailField {
                        sensitive: is_sensitive_node_key(&full_key),
                        key: full_key,
                        value: formatted,
                    });
                }
            }
        }
    }
}

fn read_port(value: &Value) -> Option<u16> {
    let raw = mapping_get(value, "port")?;
    if let Some(num) = raw.as_u64() {
        u16::try_from(num).ok().filter(|&p| p > 0)
    } else if let Some(text) = raw.as_str() {
        text.trim().parse::<u16>().ok().filter(|&p| p > 0)
    } else {
        None
    }
}

/// Strip non-URI Clash extension keys from a temporary copy of `proxy` and build
/// a standard share URI via `share_links::serialize_node_to_uri`.
/// Returns `(uri, unsupported_reason, stripped_keys)`.
#[allow(dead_code)]
pub fn build_node_share_uri(
    proxy: &serde_yaml::Mapping,
) -> (Option<String>, Option<String>, Vec<String>) {
    let mut clean = proxy.clone();
    let mut stripped = Vec::new();
    for &key in CLASH_NON_URI_KEYS {
        if clean.remove(Value::String(key.to_string())).is_some() {
            stripped.push(key.to_string());
        }
    }
    let protocol = clean
        .get(Value::String("type".to_string()))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if protocol == "shadowsocks" {
        clean.insert(
            Value::String("type".to_string()),
            Value::String("ss".to_string()),
        );
    }
    if matches!(protocol.as_str(), "hysteria" | "hysteria2" | "hy2" | "tuic") {
        if clean.get(Value::String("udp".to_string())).and_then(Value::as_bool) == Some(true) {
            clean.remove(Value::String("udp".to_string()));
            stripped.push("udp".to_string());
        }
        if clean.get(Value::String("tls".to_string())).and_then(Value::as_bool) == Some(true) {
            clean.remove(Value::String("tls".to_string()));
            stripped.push("tls".to_string());
        }
    }
    if protocol == "vless" {
        if let Some(xudp) = clean.remove(Value::String("xudp".to_string())) {
            if xudp.as_bool() == Some(true)
                && !clean.contains_key(Value::String("packet-encoding".to_string()))
            {
                clean.insert(
                    Value::String("packet-encoding".to_string()),
                    Value::String("xudp".to_string()),
                );
            } else {
                stripped.push("xudp".to_string());
            }
        }
    }
    stripped.sort();
    stripped.dedup();
    match share_links::serialize_node_to_uri(&clean) {
        Ok(uri) => (Some(uri), None, stripped),
        Err(reason) => (None, Some(reason), stripped),
    }
}

/// Build a [`NodeDetailView`] from a Clash proxy YAML mapping.
#[allow(dead_code)]
pub fn node_detail_from_mapping(
    proxy: &serde_yaml::Mapping,
    source: NodeDetailSource,
    provider: Option<String>,
) -> NodeDetailView {
    let val = Value::Mapping(proxy.clone());
    let name = read_string(&val, "name").unwrap_or_default();
    let protocol = read_string(&val, "type").unwrap_or_default();
    let proto_lower = protocol.to_ascii_lowercase();
    let server = read_string(&val, "server");
    let port = read_port(&val);
    let transport = read_string(&val, "network");
    let reality = mapping_get(&val, "reality-opts").is_some_and(Value::is_mapping);
    let tls_native = matches!(
        proto_lower.as_str(),
        "trojan" | "hysteria" | "hysteria2" | "hy2" | "tuic" | "anytls"
    ) || (proto_lower == "naive"
        && !read_string(&val, "protocol")
            .is_some_and(|p| p.eq_ignore_ascii_case("http")));
    let tls = read_bool(&val, "tls").or_else(|| (reality || tls_native).then_some(true));
    let sni = read_string(&val, "servername")
        .or_else(|| read_string(&val, "sni"))
        .or_else(|| read_string(&val, "peer"));
    let udp_native = matches!(
        proto_lower.as_str(),
        "hysteria" | "hysteria2" | "hy2" | "tuic" | "wireguard"
    );
    let udp = if proto_lower == "naive" {
        Some(read_bool(&val, "udp") == Some(true) && read_bool(&val, "udp-over-tcp") == Some(true))
    } else {
        read_bool(&val, "udp").or_else(|| udp_native.then_some(true))
    };
    let dialer_proxy = read_string(&val, "dialer-proxy");
    let tags = proxy_tags(&val);
    let insecure = insecure_reasons(&val);

    let mut fields = Vec::new();
    flatten_mapping_fields(proxy, "", 0, &mut fields);
    for field in &mut fields {
        let leaf = field
            .key
            .rsplit('.')
            .next()
            .unwrap_or(&field.key)
            .to_ascii_lowercase();
        if matches!(leaf.as_str(), "auth-key" | "auth_key") {
            field.sensitive = true;
            if !field.value.trim().is_empty() {
                field.value = "••••".to_string();
            }
        } else if field.value.to_ascii_lowercase().contains("tskey-") {
            field.sensitive = true;
            field.value = crate::custom_nodes::redact_auth_key_text(&field.value);
        }
    }
    let has_sensitive_fields = fields.iter().any(|field| field.sensitive);
    let (share_uri, share_unsupported_reason, stripped_keys) = build_node_share_uri(proxy);
    let mut detail_val = val;
    crate::custom_nodes::redact_auth_key_in_value(&mut detail_val);
    let raw_yaml = serde_yaml::to_string(&detail_val).ok();

    NodeDetailView {
        name,
        protocol,
        source,
        provider,
        server,
        port,
        transport,
        tls,
        sni,
        udp,
        dialer_proxy,
        tags,
        insecure,
        fields,
        share_uri,
        share_unsupported_reason,
        has_sensitive_fields,
        stripped_keys,
        raw_yaml,
    }
}

/// Find a proxy mapping by exact `name` in a parsed Clash YAML document's `proxies:` list.
#[allow(dead_code)]
pub fn find_proxy_in_yaml<'a>(doc: &'a Value, name: &str) -> Option<&'a serde_yaml::Mapping> {
    let list = mapping_get(doc, "proxies")?.as_sequence()?;
    list.iter()
        .filter_map(Value::as_mapping)
        .find(|map| {
            map.get(Value::String("name".to_string()))
                .and_then(Value::as_str)
                .map(str::trim)
                == Some(name)
        })
}

fn md5_hex(text: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(text.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn match_provider_mapping(
    map: &serde_yaml::Mapping,
    target_name: &str,
    prefix: &str,
    suffix: &str,
) -> Option<serde_yaml::Mapping> {
    let raw_name = map
        .get(Value::String("name".to_string()))
        .and_then(Value::as_str)
        .map(str::trim)?;
    if raw_name == target_name {
        return Some(map.clone());
    }
    if (!prefix.is_empty() || !suffix.is_empty())
        && format!("{prefix}{raw_name}{suffix}") == target_name
    {
        let mut adjusted = map.clone();
        adjusted.insert(
            Value::String("name".to_string()),
            Value::String(target_name.to_string()),
        );
        return Some(adjusted);
    }
    None
}

fn find_proxy_in_provider_text(
    text: &str,
    target_name: &str,
    prefix: &str,
    suffix: &str,
) -> Option<serde_yaml::Mapping> {
    if let Ok(mut value) = serde_yaml::from_str::<Value>(text) {
        let _ = value.apply_merge();
        let list = mapping_get(&value, "proxies")
            .and_then(Value::as_sequence)
            .or_else(|| value.as_sequence());
        if let Some(items) = list {
            for item in items {
                if let Some(map) = item.as_mapping() {
                    if let Some(found) = match_provider_mapping(map, target_name, prefix, suffix) {
                        return Some(found);
                    }
                }
            }
        }
    }
    let decoded = share_links::try_decode_base64_text(text);
    let source = decoded.as_deref().unwrap_or(text);
    for line in source.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || !line.contains("://") {
            continue;
        }
        if let Ok(map) = share_links::parse_uri(line) {
            if let Some(found) = match_provider_mapping(&map, target_name, prefix, suffix) {
                return Some(found);
            }
        }
    }
    None
}

fn provider_cache_candidates(entry: &Value, home: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(path_str) = read_string(entry, "path") {
        let path = PathBuf::from(path_str);
        paths.push(if path.is_absolute() { path } else { home.join(path) });
    }
    if let Some(url) = read_string(entry, "url") {
        // Mihomo default cache location for proxy-providers without explicit path.
        paths.push(home.join("proxies").join(md5_hex(&url)));
        // Billow Rust kernel default cache location.
        if let Ok(headers) = provider_cache::header_pairs(mapping_get(entry, "header")) {
            paths.push(provider_cache::default_http_cache(home, &url, headers));
        }
    }
    paths
}

fn read_bounded_text(path: &Path) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    let mut text = String::new();
    file.take(MAX_PROVIDER_CACHE_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

/// Search `proxy-providers` (inline `payload:` and optional local cache files under
/// `provider_home`) for a node matching `name`.
#[allow(dead_code)]
pub fn find_proxy_in_provider_cache(
    doc: &Value,
    provider_home: Option<&Path>,
    name: &str,
    provider_hint: Option<&str>,
) -> Option<(String, serde_yaml::Mapping)> {
    let providers = mapping_get(doc, "proxy-providers")?.as_mapping()?;
    let mut ordered: Vec<(&str, &Value)> = Vec::with_capacity(providers.len());
    if let Some(hint) = provider_hint {
        if let Some(entry) = providers.get(Value::String(hint.to_string())) {
            ordered.push((hint, entry));
        }
    }
    for (k, v) in providers {
        let Some(provider_name) = k.as_str() else { continue };
        if Some(provider_name) == provider_hint {
            continue;
        }
        ordered.push((provider_name, v));
    }

    for (provider_name, entry) in ordered {
        let override_map = mapping_get(entry, "override");
        let prefix = override_map
            .and_then(|ov| mapping_get(ov, "additional-prefix"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let suffix = override_map
            .and_then(|ov| mapping_get(ov, "additional-suffix"))
            .and_then(Value::as_str)
            .unwrap_or("");

        if let Some(payload) = mapping_get(entry, "payload").and_then(Value::as_sequence) {
            for item in payload {
                if let Some(map) = item.as_mapping() {
                    if let Some(found) = match_provider_mapping(map, name, prefix, suffix) {
                        return Some((provider_name.to_string(), found));
                    }
                }
            }
        }
        if let Some(home) = provider_home {
            for candidate in provider_cache_candidates(entry, home) {
                if let Some(text) = read_bounded_text(&candidate) {
                    if let Some(found) = find_proxy_in_provider_text(&text, name, prefix, suffix) {
                        return Some((provider_name.to_string(), found));
                    }
                }
            }
        }
    }
    None
}

/// Resolve read-only details and shareable URI for any node (subscription, provider,
/// or custom) in order:
/// 1. Active effective YAML `proxies:` list
/// 2. `proxy-providers` inline payload or local cache files under `provider_home`
/// 3. Runtime controller metadata fallback (`RuntimeOnly`)
#[allow(dead_code)]
pub fn resolve_node_detail(
    name: &str,
    effective_yaml: Option<&str>,
    provider_home: Option<&Path>,
    runtime: Option<&RuntimeCatalog>,
) -> Result<NodeDetailView, String> {
    let name = name.trim();
    if name.is_empty() || is_probe_group(name) {
        return Err("节点不存在".to_string());
    }
    let runtime_provider = runtime.and_then(|catalog| catalog.provider_for(name));

    if let Some(yaml) = effective_yaml {
        if let Ok(mut doc) = serde_yaml::from_str::<Value>(yaml) {
            let _ = doc.apply_merge();
            if let Some(proxy) = find_proxy_in_yaml(&doc, name) {
                return Ok(node_detail_from_mapping(proxy, NodeDetailSource::Profile, None));
            }
            if let Some((provider_name, proxy)) =
                find_proxy_in_provider_cache(&doc, provider_home, name, runtime_provider)
            {
                return Ok(node_detail_from_mapping(
                    &proxy,
                    NodeDetailSource::ProviderCache,
                    Some(provider_name),
                ));
            }
        }
    }

    if let Some(catalog) = runtime {
        let proxy = catalog.proxy(name);
        if proxy.kind.is_some()
            || !proxy.tags.is_empty()
            || proxy.dialer.is_some()
            || runtime_provider.is_some()
        {
            let protocol = proxy.kind.unwrap_or_default().to_string();
            let mut fields = Vec::new();
            fields.push(NodeDetailField {
                key: "name".to_string(),
                value: name.to_string(),
                sensitive: false,
            });
            if !protocol.is_empty() {
                fields.push(NodeDetailField {
                    key: "type".to_string(),
                    value: protocol.clone(),
                    sensitive: false,
                });
            }
            if let Some(provider) = runtime_provider {
                fields.push(NodeDetailField {
                    key: "provider".to_string(),
                    value: provider.to_string(),
                    sensitive: false,
                });
            }
            if let Some(dialer) = proxy.dialer {
                fields.push(NodeDetailField {
                    key: "dialer-proxy".to_string(),
                    value: dialer.to_string(),
                    sensitive: false,
                });
            }
            let udp = proxy.tags.contains(&"UDP").then_some(true);
            return Ok(NodeDetailView {
                name: name.to_string(),
                protocol,
                source: NodeDetailSource::RuntimeOnly,
                provider: runtime_provider.map(str::to_string),
                server: None,
                port: None,
                transport: None,
                tls: None,
                sni: None,
                udp,
                dialer_proxy: proxy.dialer.map(str::to_string),
                tags: proxy.tags.iter().map(|s| (*s).to_string()).collect(),
                insecure: Vec::new(),
                fields,
                share_uri: None,
                share_unsupported_reason: Some(
                    "仅获取到运行时元数据（节点配置未在本地 YAML 或缓存中），无法生成分享 URI"
                        .to_string(),
                ),
                has_sensitive_fields: false,
                stripped_keys: Vec::new(),
                raw_yaml: None,
            });
        }
    }

    Err(format!("未找到节点：{name}"))
}

// ---------------------------------------------------------------------------
// Billow Rust Kernel /billow/* Controller Endpoints (R1, R9, R10)
// ---------------------------------------------------------------------------

const BILLOW_ENDPOINT_TIMEOUT: Duration = Duration::from_millis(2500);
pub const KERNEL_UNSUPPORTED_REASON: &str = "kernel_unsupported";

fn default_true_flag() -> bool {
    true
}

/// Active kernel-level Exit Guard circuit breaker entry returned by
/// `GET/POST/DELETE /billow/circuit-break` (R9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelCircuitBreaker {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, alias = "rule_id", skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, alias = "inbound_name", skip_serializing_if = "Option::is_none")]
    pub inbound_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub created_at_ms: u64,
}

/// Request body for `POST /billow/circuit-break` (R9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CircuitBreakRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, alias = "rule_id", skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, alias = "inbound_name", skip_serializing_if = "Option::is_none")]
    pub inbound_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default = "default_true_flag")]
    pub close_existing: bool,
}

impl Default for CircuitBreakRequest {
    fn default() -> Self {
        Self {
            id: None,
            group: None,
            rule_id: None,
            inbound_name: None,
            reason: None,
            close_existing: true,
        }
    }
}

/// Response from `GET/POST/DELETE /billow/circuit-break`. On Mihomo kernels
/// that do not implement `/billow/*`, `supported` is `false` with
/// `unsupported_reason = Some("kernel_unsupported")` instead of failing hard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CircuitBreakStatus {
    pub supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circuit_breaker: Option<KernelCircuitBreaker>,
    #[serde(default)]
    pub closed_connections: usize,
    #[serde(default)]
    pub removed: usize,
    #[serde(default)]
    pub circuit_breakers: Vec<KernelCircuitBreaker>,
}

impl CircuitBreakStatus {
    pub fn unsupported() -> Self {
        Self {
            supported: false,
            unsupported_reason: Some(KERNEL_UNSUPPORTED_REASON.to_string()),
            circuit_breaker: None,
            closed_connections: 0,
            removed: 0,
            circuit_breakers: Vec::new(),
        }
    }
}

/// Raw JSON outcome of calling a Billow Rust kernel-only `/billow/*` endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub enum BillowEndpointResponse {
    Ok(String),
    Unsupported(String),
}

fn is_unsupported_http_status(code: u16) -> bool {
    matches!(code, 404 | 405 | 501)
}

fn build_query_string(params: &[(String, String)]) -> String {
    let mut pairs = Vec::new();
    for (k, v) in params {
        if !k.trim().is_empty() && !v.trim().is_empty() {
            pairs.push(format!("{}={}", encode_segment(k.trim()), encode_segment(v.trim())));
        }
    }
    if pairs.is_empty() {
        String::new()
    } else {
        format!("?{}", pairs.join("&"))
    }
}

fn billow_authorize(request: ureq::Request, endpoint: &ControllerEndpoint) -> ureq::Request {
    let request = request.set("User-Agent", "Billow");
    if endpoint.secret.is_empty() {
        request
    } else {
        request.set("Authorization", &format!("Bearer {}", endpoint.secret))
    }
}

fn call_billow_get(
    endpoint: &ControllerEndpoint,
    path: &str,
    query: &[(String, String)],
) -> Result<BillowEndpointResponse, String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return Err(KERNEL_DOWN.to_string());
    }
    let url = format!(
        "http://{}:{}{}{}",
        endpoint.host,
        endpoint.port,
        path,
        build_query_string(query)
    );
    let request = billow_authorize(agent(BILLOW_ENDPOINT_TIMEOUT).get(&url), endpoint);
    match request.call() {
        Ok(response) => read_body(response)
            .map(BillowEndpointResponse::Ok)
            .map_err(|_| "控制器返回无法读取".to_string()),
        Err(ureq::Error::Status(code, _)) if is_unsupported_http_status(code) => {
            Ok(BillowEndpointResponse::Unsupported(KERNEL_UNSUPPORTED_REASON.to_string()))
        }
        Err(ureq::Error::Status(code, response)) => {
            Err(with_reason(&format!("控制器请求失败（HTTP {code}）"), response))
        }
        Err(ureq::Error::Transport(_)) => Err(KERNEL_DOWN.to_string()),
    }
}

/// Fetches raw JSON from `GET /billow/diagnostics/connections` (R10).
/// Returns `BillowEndpointResponse::Unsupported` on Mihomo kernels (404/405/501).
#[allow(dead_code)]
pub fn fetch_billow_diagnostics_json(
    endpoint: &ControllerEndpoint,
    query: &[(String, String)],
) -> Result<BillowEndpointResponse, String> {
    call_billow_get(endpoint, "/billow/diagnostics/connections", query)
}

/// Clears buffered connection diagnostics on Billow Rust kernel
/// (`DELETE /billow/diagnostics/connections`).
/// Returns `BillowEndpointResponse::Unsupported` on Mihomo or older kernels (404/405/501).
#[allow(dead_code)]
pub fn clear_billow_diagnostics(
    endpoint: &ControllerEndpoint,
) -> Result<BillowEndpointResponse, String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return Err(KERNEL_DOWN.to_string());
    }
    let url = format!(
        "http://{}:{}/billow/diagnostics/connections",
        endpoint.host, endpoint.port
    );
    let request = billow_authorize(agent(BILLOW_ENDPOINT_TIMEOUT).delete(&url), endpoint);
    match request.call() {
        Ok(response) => read_body(response)
            .map(BillowEndpointResponse::Ok)
            .map_err(|_| "控制器返回无法读取".to_string()),
        Err(ureq::Error::Status(code, _)) if is_unsupported_http_status(code) => {
            Ok(BillowEndpointResponse::Unsupported(
                KERNEL_UNSUPPORTED_REASON.to_string(),
            ))
        }
        Err(ureq::Error::Status(code, response)) => {
            Err(with_reason(&format!("控制器请求失败（HTTP {code}）"), response))
        }
        Err(ureq::Error::Transport(_)) => Err(KERNEL_DOWN.to_string()),
    }
}

/// Fetches raw JSON from `GET /billow/process-tree` (R10).
/// Returns `BillowEndpointResponse::Unsupported` on Mihomo kernels (404/405/501).
#[allow(dead_code)]
pub fn fetch_billow_process_tree_json(
    endpoint: &ControllerEndpoint,
    filter: Option<&str>,
    only_with_connections: bool,
) -> Result<BillowEndpointResponse, String> {
    let mut query = Vec::new();
    if let Some(f) = filter.map(str::trim).filter(|s| !s.is_empty()) {
        query.push(("filter".to_string(), f.to_string()));
    }
    if only_with_connections {
        query.push(("onlyWithConnections".to_string(), "true".to_string()));
    }
    call_billow_get(endpoint, "/billow/process-tree", &query)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CircuitBreakGetJson {
    #[serde(default)]
    circuit_breakers: Vec<KernelCircuitBreaker>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CircuitBreakPostJson {
    #[serde(default)]
    circuit_breaker: Option<KernelCircuitBreaker>,
    #[serde(default)]
    closed_connections: usize,
    #[serde(default)]
    circuit_breakers: Vec<KernelCircuitBreaker>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CircuitBreakDeleteJson {
    #[serde(default)]
    removed: usize,
    #[serde(default)]
    circuit_breakers: Vec<KernelCircuitBreaker>,
}

/// Lists active kernel Exit Guard circuit breakers (`GET /billow/circuit-break`, R9).
#[allow(dead_code)]
pub fn fetch_circuit_breakers(endpoint: &ControllerEndpoint) -> Result<CircuitBreakStatus, String> {
    match call_billow_get(endpoint, "/billow/circuit-break", &[])? {
        BillowEndpointResponse::Unsupported(_) => Ok(CircuitBreakStatus::unsupported()),
        BillowEndpointResponse::Ok(body) => {
            let parsed: CircuitBreakGetJson = serde_json::from_str(&body)
                .map_err(|_| "熔断器状态无法解析".to_string())?;
            Ok(CircuitBreakStatus {
                supported: true,
                unsupported_reason: None,
                circuit_breaker: None,
                closed_connections: 0,
                removed: 0,
                circuit_breakers: parsed.circuit_breakers,
            })
        }
    }
}

/// Trips a kernel-level Exit Guard circuit breaker (`POST /billow/circuit-break`, R9).
/// Gracefully returns `CircuitBreakStatus::unsupported()` on Mihomo kernels.
#[allow(dead_code)]
pub fn trip_circuit_breaker(
    endpoint: &ControllerEndpoint,
    req: &CircuitBreakRequest,
) -> Result<CircuitBreakStatus, String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return Err(KERNEL_DOWN.to_string());
    }
    if req.group.as_deref().map(str::trim).unwrap_or("").is_empty()
        && req.rule_id.as_deref().map(str::trim).unwrap_or("").is_empty()
        && req.inbound_name.as_deref().map(str::trim).unwrap_or("").is_empty()
    {
        return Err("熔断请求缺少 group / rule_id / inbound_name 目标".to_string());
    }
    let url = format!("http://{}:{}/billow/circuit-break", endpoint.host, endpoint.port);
    let body = serde_json::to_string(req).map_err(|e| e.to_string())?;
    let request = billow_authorize(
        agent(BILLOW_ENDPOINT_TIMEOUT)
            .post(&url)
            .set("Content-Type", "application/json"),
        endpoint,
    );
    match request.send_string(&body) {
        Ok(response) => {
            let text = read_body(response).map_err(|_| "熔断响应无法读取".to_string())?;
            let parsed: CircuitBreakPostJson =
                serde_json::from_str(&text).map_err(|_| "熔断响应无法解析".to_string())?;
            Ok(CircuitBreakStatus {
                supported: true,
                unsupported_reason: None,
                circuit_breaker: parsed.circuit_breaker,
                closed_connections: parsed.closed_connections,
                removed: 0,
                circuit_breakers: parsed.circuit_breakers,
            })
        }
        Err(ureq::Error::Status(code, _)) if is_unsupported_http_status(code) => {
            Ok(CircuitBreakStatus::unsupported())
        }
        Err(ureq::Error::Status(code, response)) => {
            Err(with_reason(&format!("熔断请求失败（HTTP {code}）"), response))
        }
        Err(ureq::Error::Transport(_)) => Err(KERNEL_DOWN.to_string()),
    }
}

/// Clears one or matching kernel Exit Guard circuit breakers (`DELETE /billow/circuit-break[/{id}]`, R9).
/// Gracefully returns `CircuitBreakStatus::unsupported()` on Mihomo kernels.
#[allow(dead_code)]
pub fn clear_circuit_breaker(
    endpoint: &ControllerEndpoint,
    id: Option<&str>,
    group: Option<&str>,
    rule_id: Option<&str>,
    inbound_name: Option<&str>,
) -> Result<CircuitBreakStatus, String> {
    if !loopback(&endpoint.host) || endpoint.port == 0 {
        return Err(KERNEL_DOWN.to_string());
    }
    let clean_id = id.map(str::trim).filter(|s| !s.is_empty());
    let clean_group = group.map(str::trim).filter(|s| !s.is_empty());
    let clean_rule = rule_id.map(str::trim).filter(|s| !s.is_empty());
    let clean_inbound = inbound_name.map(str::trim).filter(|s| !s.is_empty());

    let mut query = Vec::new();
    let path = if let Some(exact_id) = clean_id {
        if clean_group.is_none() && clean_rule.is_none() && clean_inbound.is_none() {
            format!("/billow/circuit-break/{}", encode_segment(exact_id))
        } else {
            query.push(("id".to_string(), exact_id.to_string()));
            "/billow/circuit-break".to_string()
        }
    } else {
        "/billow/circuit-break".to_string()
    };
    if let Some(g) = clean_group {
        query.push(("group".to_string(), g.to_string()));
    }
    if let Some(r) = clean_rule {
        query.push(("rule_id".to_string(), r.to_string()));
    }
    if let Some(i) = clean_inbound {
        query.push(("inbound_name".to_string(), i.to_string()));
    }
    let url = format!(
        "http://{}:{}{}{}",
        endpoint.host,
        endpoint.port,
        path,
        build_query_string(&query)
    );
    let request = billow_authorize(agent(BILLOW_ENDPOINT_TIMEOUT).delete(&url), endpoint);
    match request.call() {
        Ok(response) => {
            let text = read_body(response).map_err(|_| "解除熔断响应无法读取".to_string())?;
            let parsed: CircuitBreakDeleteJson =
                serde_json::from_str(&text).map_err(|_| "解除熔断响应无法解析".to_string())?;
            Ok(CircuitBreakStatus {
                supported: true,
                unsupported_reason: None,
                circuit_breaker: None,
                closed_connections: 0,
                removed: parsed.removed,
                circuit_breakers: parsed.circuit_breakers,
            })
        }
        Err(ureq::Error::Status(code, _)) if is_unsupported_http_status(code) => {
            Ok(CircuitBreakStatus::unsupported())
        }
        Err(ureq::Error::Status(code, response)) => {
            Err(with_reason(&format!("解除熔断失败（HTTP {code}）"), response))
        }
        Err(ureq::Error::Transport(_)) => Err(KERNEL_DOWN.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn tailscale_login_accepts_explicit_http_origins_and_rejects_unsafe_links() {
        for origin in [
            "http://127.0.0.1", "http://[::1]", "http://[2001:db8::1]:8000",
            "http://192.168.1.2:8080", "http://headscale.example", "https://headscale.example",
        ] {
            let url = crate::http_url::registration_url(&format!("{origin}/register/device")).unwrap();
            assert_eq!(url.origin().ascii_serialization(), origin);
        }
        for link in [
            "http://192.168.1.2@10.0.0.1/register/device",
            "http://192.168.1.2:0/register/device",
            "ftp://control.test/register/device",
            "javascript:alert(1)",
            "http://10.1.1.1/a/device#secret",
        ] {
            assert_eq!(crate::http_url::registration_url(link), None);
        }
    }

    #[test]
    fn tailscale_login_keeps_credentials_out_of_paths_and_errors() {
        let (port, server) = serve(vec![
            http_response("200 OK", r#"{"status":"pending","auth_url":"https://login.tailscale.com/a/demo"}"#),
            http_response("200 OK", r#"{"status":"pending","auth_url":"http://Headscale.local:80/register/demo"}"#),
            http_response("200 OK", r#"{"status":"pending","auth_url":"file:///tmp/private"}"#),
            http_response("502 Bad Gateway", "private"),
            http_response("200 OK", r#"{"status":"authorized"}"#),
        ]);
        let endpoint = ControllerEndpoint { host: "127.0.0.1".into(), port, secret: "secret".into() };
        let login = |check| tailscale_login(Some(&endpoint), "A/B", check);
        assert!(matches!(login(false), Ok(TailscaleLogin::Pending { origin, .. }) if origin == "https://login.tailscale.com"));
        assert!(matches!(login(true), Ok(TailscaleLogin::Pending { origin, auth_url: Some(url) })
            if origin == "http://headscale.local" && url == "http://headscale.local/register/demo"));
        for _ in 0..2 {
            assert_eq!(login(true).err().as_deref(), Some("login_failed"));
        }
        assert!(matches!(login(true), Ok(TailscaleLogin::Authorized)));
        let requests = server.join().unwrap();
        assert!(requests[0].starts_with("POST /proxies/A%2FB/tailscale/login?check=0 "));
        assert!(requests[1].starts_with("POST /proxies/A%2FB/tailscale/login?check=1 "));
        assert!(requests.iter().all(|r| r.contains("Authorization: Bearer secret") && !r.contains("demo")));
    }

    #[test]
    fn tailscale_status_ping_logout_enforce_headers_encoding_and_redacted_errors() {
        let status_body = r#"{
            "phase":"online",
            "self_node":{
                "hostname":"macbook",
                "dns_name":"macbook.tail1234.ts.net",
                "tailnet":"tail1234.ts.net",
                "ips":["100.64.0.1"],
                "home_derp_id":1,
                "home_derp_code":"nyc",
                "home_derp_name":"New York",
                "via_dialer_proxy":true
            },
            "exit_node":{
                "configured":"100.64.0.2",
                "active_peer_name":"exit-box",
                "active_peer_ip":"100.64.0.2",
                "allow_lan_access":true
            },
            "peers":[{
                "name":"exit-box",
                "dns_name":"exit-box.tail1234.ts.net",
                "ips":["100.64.0.2"],
                "online":true,
                "path":"p2p",
                "active_endpoint":"203.0.113.5:41641",
                "rtt_ms":18,
                "derp_region":1,
                "advertised_routes":["10.0.0.0/24"],
                "is_exit_node":true,
                "is_active_exit":true
            }],
            "last_error":"failed with tskey-auth-leaked-123"
        }"#;
        let ping_body = r#"{"ok":true,"target":"100.64.0.2","resolved_ip":"100.64.0.2","path":"p2p","latency_ms":14,"error":null}"#;
        let logout_body = r#"{"status":"logged_out"}"#;
        let (port, server) = serve(vec![
            http_response("200 OK", status_body),
            http_response("404 Not Found", "secret internal body"),
            http_response("200 OK", ping_body),
            http_response("502 Bad Gateway", "raw controller error"),
            http_response("200 OK", logout_body),
            http_response("500 Internal Server Error", "disk path /private/key"),
        ]);
        let endpoint = ControllerEndpoint {
            host: "127.0.0.1".into(),
            port,
            secret: "secret".into(),
        };

        // Non-loopback endpoints are rejected without issuing any network call.
        let remote = ControllerEndpoint {
            host: "192.168.1.1".into(),
            port,
            secret: "secret".into(),
        };
        assert_eq!(tailscale_status(Some(&remote), "A/B").err().as_deref(), Some("kernel_unavailable"));
        assert_eq!(tailscale_ping(Some(&remote), "A/B", "100.64.0.2").err().as_deref(), Some("kernel_unavailable"));
        assert_eq!(tailscale_logout(Some(&remote), "A/B").err().as_deref(), Some("kernel_unavailable"));
        // Invalid ping target rejected locally before HTTP.
        assert_eq!(tailscale_ping(Some(&endpoint), "A/B", "  ").err().as_deref(), Some("invalid_target"));
        assert_eq!(tailscale_ping(Some(&endpoint), "A/B", "bad\ntarget").err().as_deref(), Some("invalid_target"));

        let status = tailscale_status(Some(&endpoint), "A/B").unwrap();
        assert_eq!(status.phase, "online");
        assert_eq!(status.self_node.hostname, "macbook");
        assert!(status.self_node.via_dialer_proxy);
        assert_eq!(status.peers.len(), 1);
        assert_eq!(status.peers[0].path, "p2p");
        assert_eq!(status.peers[0].advertised_routes, vec!["10.0.0.0/24"]);
        assert!(status.last_error.as_deref().is_some_and(|e| !e.contains("tskey-auth-leaked-123") && e.contains("••••")));

        assert_eq!(tailscale_status(Some(&endpoint), "Missing").err().as_deref(), Some("node_unavailable"));

        let ping = tailscale_ping(Some(&endpoint), "A/B", "100.64.0.2").unwrap();
        assert!(ping.ok);
        assert_eq!(ping.path, "p2p");
        assert_eq!(ping.latency_ms, Some(14));
        assert_eq!(tailscale_ping(Some(&endpoint), "A/B", "100.64.0.2").err().as_deref(), Some("ping_failed"));

        let logout = tailscale_logout(Some(&endpoint), "A/B").unwrap();
        assert_eq!(logout.status, "logged_out");
        assert_eq!(tailscale_logout(Some(&endpoint), "A/B").err().as_deref(), Some("logout_failed"));

        let requests = server.join().unwrap();
        assert!(requests[0].starts_with("GET /proxies/A%2FB/tailscale/status "));
        assert!(requests[0].contains("X-Billow-Action: tailscale-status"));
        assert!(requests[2].starts_with("POST /proxies/A%2FB/tailscale/ping "));
        assert!(requests[2].contains("X-Billow-Action: tailscale-ping"));
        assert!(requests[2].contains(r#"{"target":"100.64.0.2"}"#));
        assert!(requests[4].starts_with("POST /proxies/A%2FB/tailscale/logout "));
        assert!(requests[4].contains("X-Billow-Action: tailscale-logout"));
        assert!(requests.iter().all(|r| r.contains("Authorization: Bearer secret")));
    }

    #[test]
    fn node_detail_redacts_tailscale_auth_key_from_raw_yaml_and_fields() {
        let yaml = r#"
proxies:
  - name: Office TS
    type: tailscale
    hostname: my-mac
    control-url: https://hs.example.org
    auth-key: tskey-auth-super-secret-xyz
    accept-routes: true
"#;
        let detail = resolve_node_detail("Office TS", Some(yaml), None, None).unwrap();
        assert_eq!(detail.protocol, "tailscale");
        assert!(detail.has_sensitive_fields);
        let key_field = detail.fields.iter().find(|f| f.key == "auth-key").unwrap();
        assert!(key_field.sensitive);
        assert_eq!(key_field.value, "••••");
        let raw = detail.raw_yaml.as_deref().unwrap();
        assert!(!raw.contains("tskey-auth-super-secret-xyz"), "{raw}");
        assert!(raw.contains("••••"), "{raw}");
        assert!(raw.contains("https://hs.example.org"), "{raw}");
    }

    #[test]
    fn node_sources_come_from_controller_metadata_independently_of_name_and_group() {
        let mut catalog = runtime_catalog(&serde_json::json!({"proxies": {
            "【AAA】Local": {"type": "Socks5", "provider-name": ""},
            "Explicit": {"type": "Socks5", "provider-name": "File"},
            "Old": {"type": "Socks5"},
            "Blank": {"type": "Socks5", "provider-name": "   "}
        }})).unwrap();
        let response = serde_json::json!({"providers": {
            "default": {"proxies": [{"name": "【AAA】Local", "provider-name": ""}]},
            "Loading": {"proxies": null},
            "SAMPLE": {"proxies": [
                {"name": "【AAA】Local", "provider-name": "SAMPLE"},
                {"name": "【AAA】Remote", "provider-name": "SAMPLE"},
                {"name": "Shared", "provider-name": "SAMPLE"}
            ]},
            "AAA": {"proxies": [
                {"name": "🇸🇬 新加坡实验性 IEPL 专线 1", "provider-name": "AAA"},
                {"name": "Shared", "provider-name": "AAA"}
            ]}
        }});
        let providers = providers_from_reader(serde_json::to_vec(&response).unwrap().as_slice()).unwrap();
        catalog.set_provider_catalog(&providers);
        assert_eq!(catalog.proxy("Explicit").provider_name, Some("File"));
        assert_eq!(catalog.proxy("【AAA】Remote").provider_name, Some("SAMPLE"));
        assert_eq!(catalog.proxy("🇸🇬 新加坡实验性 IEPL 专线 1").provider_name, Some("AAA"));
        for name in ["【AAA】Local", "Old", "Blank", "Shared"] {
            assert_eq!(catalog.proxy(name).provider_name, None);
        }
    }

    #[test]
    fn provider_nodes_keep_protocol_and_use_the_provider_healthcheck_endpoint() {
        let providers = providers_from_reader(br#"{"providers":{
            "local source":{"proxies":[{"name":"HK/1","type":"Shadowsocks","udp":true,"dialer-proxy":" Transit ","history":[{"delay":999}]}]},
            "z-other":{"proxies":[{"name":"HK/1","type":"VLESS"}]}
        }}"#.as_slice()).unwrap();
        let mut catalog = RuntimeCatalog::default();
        catalog.set_provider_catalog(&providers);
        assert!(Arc::ptr_eq(catalog.providers.0.as_ref().unwrap(), providers.0.as_ref().unwrap()));
        let proxy = catalog.proxy("HK/1");
        assert_eq!(proxy.kind, Some("Shadowsocks"));
        assert_eq!(proxy.tags, ["UDP", CHAINED_TAG]);
        assert_eq!(proxy.dialer, Some("Transit"));
        let (port, server) = serve(vec![http_response("200 OK", r#"{"delay":169}"#)]);
        let endpoint = ControllerEndpoint { host: "127.0.0.1".to_string(), port, secret: String::new() };
        let result = fetch_provider_delays(&endpoint, &["HK/1".to_string()], &catalog, &mut |_, _, _| {}).unwrap();
        assert_eq!(result[0].delay_ms, Some(169));
        let requests = server.join().unwrap();
        assert!(requests[0].starts_with("GET /providers/proxies/local%20source/HK%2F1/healthcheck?"));
        let mut inline = catalog_from_reader(br#"{"proxies":{"HK/1":{"type":"VLESS","xudp":true}}}"#.as_slice()).unwrap();
        inline.set_provider_catalog(&providers);
        assert_eq!(inline.provider_for("HK/1"), None);
        let proxy = inline.proxy("HK/1");
        assert_eq!(proxy.kind, Some("VLESS"));
        assert_eq!(proxy.tags, ["XUDP"]);
        assert_eq!(proxy.dialer, None);

        let mut untyped = catalog_from_reader(br#"{"proxies":{"HK/1":{"xudp":true}}}"#.as_slice()).unwrap();
        untyped.set_provider_catalog(&providers);
        assert_eq!(untyped.provider_for("HK/1"), Some("local source"));
        assert_eq!(untyped.proxy("HK/1").tags, ["UDP", CHAINED_TAG]);
    }

    #[test]
    fn allow_lan_rebind_releases_overlapping_rust_ports_and_restores_them_on_failure() {
        let conflict = r#"{"message":"bind 0.0.0.0:7890 failed: Address already in use"}"#;
        let current = r#"{"bind-address":"127.0.0.1","allow-lan":false,"mixed-port":7890,"socks-port":1080,"port":9091}"#;
        let yaml = "allow-lan: true\nbind-address: '*'\nmixed-port: 7890\nsocks-port: 1080\n";
        for fail in [false, true] {
            let mut responses = vec![
                http_response("400 Bad Request", conflict),
                http_response("200 OK", current),
                http_response("204 No Content", ""),
                if fail { http_response("400 Bad Request", r#"{"message":"another port is busy"}"#) }
                else { http_response("204 No Content", "") },
            ];
            if fail { responses.push(http_response("204 No Content", "")); }
            let (port, server) = serve(responses);
            let endpoint = ControllerEndpoint { host: "127.0.0.1".into(), port, secret: "test".into() };
            let result = put_rust_config(&endpoint, yaml);
            assert_eq!(result.err(), fail.then(|| ConfigRequestError::Rejected("another port is busy".into())));
            let requests = server.join().unwrap();
            let patch = |i: usize| {
                assert!(requests[i].starts_with("PATCH /configs "));
                serde_json::from_str::<serde_json::Value>(requests[i].split_once("\r\n\r\n").unwrap().1).unwrap()
            };
            assert!(requests[0].starts_with("PUT /configs?force=true "));
            assert_eq!(patch(2), serde_json::json!({"mixed-port": 0, "socks-port": 0}));
            assert!(requests[3].starts_with("PUT /configs?force=true "));
            if fail { assert_eq!(patch(4), serde_json::json!({"mixed-port": 7890, "socks-port": 1080})); }
        }
    }

    #[test]
    fn listener_readiness_requires_the_requested_port_and_tun_state() {
        let mixed = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mixed_port = mixed.local_addr().unwrap().port();
        let responses = [
            r#"{"mixed-port":0,"tun":{"enable":false}}"#,
            r#"{"mixed-port":7890,"tun":{"enable":false}}"#,
            r#"{"mixed-port":7890,"tun":{"enable":true}}"#,
            r#"{"mixed-port":7890,"tun":{"enable":true}}"#,
            r#"{"mixed-port":7890,"tun":{"enable":false}}"#,
            r#"{"mixed-port":7890,"tun":{"enable":false}}"#,
        ].into_iter().map(|body| http_response("200 OK", &body.replace("7890", &mixed_port.to_string()))).collect();
        let (port, server) = serve(responses);
        let endpoint = ControllerEndpoint { host: "127.0.0.1".to_string(), port, secret: "test".to_string() };
        assert!(!listeners_ready(&endpoint, Some(mixed_port), false));
        assert!(!listeners_ready(&endpoint, Some(mixed_port), true));
        assert!(listeners_ready(&endpoint, Some(mixed_port), true));
        assert!(!listeners_ready(&endpoint, Some(mixed_port), false), "TUN must actually be disabled");
        assert!(listeners_ready(&endpoint, Some(mixed_port), false));
        drop(mixed);
        assert!(!listeners_ready(&endpoint, Some(mixed_port), false), "reported port without a listener is not ready");
        let requests = server.join().unwrap();
        assert!(requests.iter().all(|request| request.starts_with("GET /configs ")));
    }

    #[test]
    fn catalog_skips_unneeded_history_and_rejects_incomplete_payloads() {
        let history = "{\"time\":\"2026-01-01T00:00:00Z\",\"delay\":42},".repeat(20_000);
        let body = format!(r#"{{"proxies":{{"a":{{"type":"VLESS","history":[{}{{"delay":0}}]}},"group":{{"all":["a"],"now":"a","type":"Selector"}}}}}}"#, history);
        let parsed = catalog_from_reader(body.as_bytes()).unwrap();
        assert_eq!(parsed.members["group"], ["a"]);
        assert_eq!(parsed.proxy("a").kind, Some("VLESS"));
        assert_eq!(parsed.now["group"], "a");
        assert!(catalog_from_reader(&body.as_bytes()[..body.len() - 1]).is_err());
        assert!(catalog_from_reader(br#"{"message":"unauthorized"}"#.as_slice()).is_err());
    }

    #[test]
    fn runtime_members_replace_static_lists_and_keep_provider_filters_and_selection() {
        let document: Value = serde_yaml::from_str("proxy-groups:\n  - {name: Available, type: select, use: [remote]}\n  - {name: HK, type: url-test, use: [remote], filter: HK}\n").unwrap();
        let runtime = runtime_catalog(&serde_json::json!({"proxies": {
            "Available": {"type":"Selector", "all":["HK 1", "JP 1"], "now":"JP 1"},
            "HK": {"type":"URLTest", "all":["HK 1"], "now":"HK 1"},
            "HK 1": {"type":"Shadowsocks"}, "JP 1": {"type":"VLESS"}
        }})).unwrap();
        let groups = resolved_groups(&document, &runtime);
        assert_eq!(groups[0].proxies, ["HK 1", "JP 1"]);
        assert_eq!(groups[1].proxies, ["HK 1"]);
        assert_eq!(runtime.now["Available"], "JP 1");
        assert_eq!(runtime.proxy("JP 1").kind, Some("VLESS"));
        assert!(runtime_catalog(&serde_json::json!({"message":"unauthorized"})).is_err());
    }
    #[test]
    fn auto_groups_report_pinnable_fixed_and_hidden_from_yaml_and_controller() {
        let document: Value = serde_yaml::from_str("proxy-groups:\n  - {name: Pick, type: select, proxies: [a]}\n  - {name: Fast, type: URL-Test, proxies: [a, b]}\n  - {name: Backup, type: fallback, proxies: [a, b], hidden: true}\n  - {name: Spread, type: load-balance, proxies: [a, b]}\n  - {name: Smart, type: smart, proxies: [a, b]}\n").unwrap();
        let groups = parse_proxy_groups(&document);
        let pinnable: Vec<bool> = groups.iter().map(|group| group.pinnable).collect();
        assert_eq!(pinnable, [false, true, true, false, false]);
        let hidden: Vec<bool> = groups.iter().map(|group| group.hidden).collect();
        assert_eq!(hidden, [false, false, true, false, false]);
        let runtime = runtime_catalog(&serde_json::json!({"proxies": {
            "Fast": {"type":"URLTest", "all":["a", "b"], "now":"b", "fixed":"b", "hidden": true},
            "Backup": {"type":"Fallback", "all":["a", "b"], "now":"a", "fixed":"", "hidden": false},
            "a": {"type":"Shadowsocks"}
        }})).unwrap();
        assert_eq!(runtime.fixed.get("Fast").map(String::as_str), Some("b"));
        assert!(!runtime.fixed.contains_key("Backup"), "an empty fixed means automatic");
        assert_eq!(runtime.hidden.get("Fast"), Some(&true));
        assert_eq!(runtime.hidden.get("Backup"), Some(&false));
        assert!(!runtime.hidden.contains_key("a"));
    }

    #[test]
    fn unfix_sends_delete_to_the_injected_endpoint_and_reports_the_kernel_reason() {
        let (port, handle) = serve(vec![
            http_response("204 No Content", ""),
            http_response("400 Bad Request", "{\"message\":\"Selector update error: not found\"}"),
            http_response("400 Bad Request", "{\"message\":\"proxy not exist\"}"),
        ]);
        let endpoint = ControllerEndpoint { host: "127.0.0.1".to_string(), port, secret: CONTROLLER_SECRET.to_string() };
        delete_selection(&endpoint, "自动").unwrap();
        let rejected = delete_selection(&endpoint, "Fast").unwrap_err();
        assert!(rejected.starts_with(UNFIX_FAILED) && rejected.contains("not found"), "{rejected}");
        let refused = put_selection(&endpoint, "Fast", "gone").unwrap_err();
        assert!(refused.starts_with(SELECT_FAILED) && refused.contains("proxy not exist"), "{refused}");
        let seen = handle.join().unwrap();
        assert!(seen[0].starts_with("DELETE /proxies/%E8%87%AA%E5%8A%A8 "), "{}", seen[0]);
        assert!(seen[0].contains("Bearer billow-local"));
        assert!(seen[1].starts_with("DELETE /proxies/Fast "));
        assert!(seen[2].starts_with("PUT /proxies/Fast "));

        let remote = ControllerEndpoint { host: "198.51.100.1".to_string(), port: 80, secret: String::new() };
        assert_eq!(delete_selection(&remote, "Fast").unwrap_err(), KERNEL_DOWN);
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let down = ControllerEndpoint { host: "127.0.0.1".to_string(), port: closed_port, secret: String::new() };
        assert_eq!(delete_selection(&down, "Fast").unwrap_err(), KERNEL_DOWN);
    }

    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn pinning_waits_for_the_kernel_to_probe_a_dead_fallback_member() {
        // Fallback.Set answers only after URL-testing a dead member (up to 5 s).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 2048];
            while let Ok(n) = stream.read(&mut tmp) {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if request_complete(&buf) {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(1500));
            let _ = stream.write_all(http_response("204 No Content", "").as_bytes());
            String::from_utf8_lossy(&buf).into_owned()
        });
        let endpoint = ControllerEndpoint { host: "127.0.0.1".to_string(), port, secret: String::new() };
        put_selection(&endpoint, "故障转移", "dead").unwrap();
        assert!(handle.join().unwrap().starts_with("PUT /proxies/"));
    }
    use std::thread;
    use std::time::Duration;

    fn sample() -> Value {
        serde_yaml::from_str(
            r#"
proxies:
  - name: one
    type: ss
    server: 127.0.0.1
    port: 1
  - name: two
    type: ss
    server: 127.0.0.1
    port: 2
proxy-groups:
  - name: manual
    type: Select
    icon: https://icons.example.com/manual.png
    proxies:
      - one
      - two
      - DIRECT
      - one
  - name: auto
    type: url-test
    icon: file:///tmp/local.png
    proxies:
      - one
      - two
  - name: all
    type: selector
    icon: "data:image/svg+xml;base64,PHN2Zz48L3N2Zz4="
    include-all: true
    proxies:
      - DIRECT
"#,
        )
        .unwrap()
    }

    #[test]
    fn parses_manual_and_auto_groups_from_saved_config() {
        let groups = parse_proxy_groups(&sample());
        assert_eq!(groups.len(), 3);
        assert!(groups[0].manual);
        assert_eq!(groups[0].proxies, ["one", "two", "DIRECT"]);
        assert!(!groups[1].manual);
        assert_eq!(groups[1].proxies, ["one", "two"]);
        assert!(groups[2].manual);
        assert_eq!(groups[2].proxies, ["DIRECT", "one", "two"]);
        assert_eq!(
            groups[0].icon.as_deref(),
            Some("https://icons.example.com/manual.png")
        );
        assert!(groups[1].icon.is_none(), "a local file is not a usable icon");
        assert!(groups[2].icon.as_deref().is_some_and(|icon| icon.starts_with("data:image/")));
    }

    #[test]
    fn proxy_group_names_keep_surrounding_whitespace_across_parse_merge_and_prioritize() {
        let yaml = r#"
mixed-port: 7890
proxies:
  - {name: HK, type: ss, server: 1.1.1.1, port: 443}
proxy-groups:
  - name: ' Main '
    type: select
    proxies: [HK, ' Child ']
  - name: ' Child '
    type: url-test
    proxies: [HK]
  - name: Plain
    type: select
    proxies: [' Main ']
"#;
        let value: Value = serde_yaml::from_str(yaml).unwrap();
        let groups = parse_proxy_groups(&value);
        assert_eq!(
            groups.iter().map(|group| group.name.as_str()).collect::<Vec<_>>(),
            [" Main ", " Child ", "Plain"]
        );
        assert_eq!(groups[0].proxies, ["HK", " Child "]);
        assert_eq!(groups[2].proxies, [" Main "]);

        let types = proxy_types(&value);
        assert_eq!(types.get(" Main ").map(String::as_str), Some("select"));
        assert_eq!(types.get(" Child ").map(String::as_str), Some("url-test"));
        assert!(!types.contains_key("Main"));

        let runtime = runtime_catalog(&serde_json::json!({"proxies": {
            " Main ": {"type": "Selector", "all": ["HK"], "now": "HK"},
            " Child ": {"type": "URLTest", "all": ["HK"], "now": "HK"}
        }}))
        .unwrap();
        let merged = merge_runtime_groups(groups, &runtime);
        assert_eq!(merged[0].name, " Main ");
        assert_eq!(merged[0].proxies, ["HK"], "runtime members must match the exact spaced name");
        assert_eq!(merged[1].name, " Child ");
        assert_eq!(merged[1].proxies, ["HK"]);

        let mut selected = BTreeMap::new();
        selected.insert(" Main ".to_string(), " Child ".to_string());
        let prioritized = prioritize_selections(yaml, &selected);
        let updated: Value = serde_yaml::from_str(&prioritized).unwrap();
        let reordered = parse_proxy_groups(&updated);
        assert_eq!(reordered[0].name, " Main ");
        assert_eq!(reordered[0].proxies, [" Child ", "HK"]);
    }

    #[test]
    fn group_icons_keep_remote_and_inline_images_only() {
        assert_eq!(
            usable_icon(" https://icons.example.com/a.png ").as_deref(),
            Some("https://icons.example.com/a.png")
        );
        assert_eq!(
            usable_icon("HTTP://icons.example.com/a.png").as_deref(),
            Some("HTTP://icons.example.com/a.png")
        );
        assert!(usable_icon("data:image/png;base64,AAAA").is_some());
        for rejected in [
            "",
            "   ",
            "file:///tmp/a.png",
            "javascript:alert(1)",
            "ftp://icons.example.com/a.png",
            "https://icons.example.com/a b.png",
            "data:text/html;base64,AAAA",
        ] {
            assert!(usable_icon(rejected).is_none(), "{rejected}");
        }
        let yaml = r#"
proxy-groups:
  - name: plain
    type: select
    proxies: [DIRECT]
"#;
        let groups = parse_proxy_groups(&serde_yaml::from_str(yaml).unwrap());
        assert!(groups[0].icon.is_none(), "missing icon stays empty");
    }

    #[test]
    fn saved_choice_moves_only_manual_group_to_front() {
        let yaml = serde_yaml::to_string(&sample()).unwrap();
        let mut selected = BTreeMap::new();
        selected.insert("manual".to_string(), "two".to_string());
        selected.insert("auto".to_string(), "two".to_string());
        let updated = prioritize_selections(&yaml, &selected);
        let value: Value = serde_yaml::from_str(&updated).unwrap();
        let groups = parse_proxy_groups(&value);
        assert_eq!(groups[0].proxies[0], "two");
        assert_eq!(groups[1].proxies, ["one", "two"]);
    }

    #[test]
    fn controller_stays_on_loopback_and_keeps_an_existing_one() {
        let yaml = "mixed-port: 7890\nmode: rule\n";
        let ensured = ensure_controller(yaml);
        let endpoint = controller_from_yaml(&ensured).unwrap();
        assert_eq!(endpoint.host, "127.0.0.1");
        assert_eq!(endpoint.port, CONTROLLER_PORT);
        assert_eq!(endpoint.secret, CONTROLLER_SECRET);
        let custom = "external-controller: 127.0.0.1:9090\nsecret: kept\nmixed-port: 1\n";
        let kept = ensure_controller(custom);
        let endpoint = controller_from_yaml(&kept).unwrap();
        assert_eq!(endpoint.port, 9090);
        assert_eq!(endpoint.secret, "kept");
        assert!(controller_from_yaml("external-controller: 203.0.113.10:9090\n").is_none());
    }

    #[test]
    fn selection_and_delay_use_the_injected_endpoint_only() {
        let (port, handle) = serve(vec![
            http_response("204 No Content", ""),
            http_response("200 OK", "{\"delay\":12}"),
            http_response("503 Service Unavailable", ""),
            // The node that failed gets one more try.
            http_response("503 Service Unavailable", ""),
            http_response(
                "200 OK",
                "{\"proxies\":{\"auto\":{\"now\":\"beta\",\"type\":\"URLTest\"}}}",
            ),
        ]);
        let endpoint = ControllerEndpoint {
            host: "127.0.0.1".to_string(),
            port,
            secret: CONTROLLER_SECRET.to_string(),
        };
        put_selection(&endpoint, "手动", "日本").unwrap();
        let delays = fetch_delays(&endpoint, &["甲".to_string(), "乙".to_string()]).unwrap();
        // Probes run in parallel, so which node gets which canned reply is not fixed.
        let mut got: Vec<Option<u64>> = delays.iter().map(|item| item.delay_ms).collect();
        got.sort();
        assert_eq!(got, [None, Some(12)]);
        let now = fetch_now(&endpoint).unwrap();
        assert_eq!(now.get("auto").map(String::as_str), Some("beta"));
        let seen = handle.join().unwrap();
        assert!(seen[0].contains("PUT /proxies/%E6%89%8B"));
        assert!(seen[0].contains("billow-local"));
        assert!(seen[0].contains("日本") || seen[0].contains("\\u65e5\\u672c"));
        assert!(seen[1].contains("/delay?"));
        assert!(!seen.iter().any(|item| item.contains("203.0.113.")));

        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let missing = ControllerEndpoint {
            host: "127.0.0.1".to_string(),
            port: closed_port,
            secret: String::new(),
        };
        assert!(fetch_delays(&missing, &["甲".to_string()]).is_err());
        let remote = ControllerEndpoint {
            host: "198.51.100.1".to_string(),
            port: 80,
            secret: String::new(),
        };
        assert!(put_selection(&remote, "manual", "one").is_err());
        assert!(fetch_delays(&remote, &["one".to_string()]).is_err());
        assert!(fetch_now(&remote).is_err());
    }

    fn http_response(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn serve(responses: Vec<String>) -> (u16, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let mut seen = Vec::new();
            for response in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    match stream.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if request_complete(&buf) {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                seen.push(String::from_utf8_lossy(&buf).into_owned());
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
            seen
        });
        (port, handle)
    }

    fn request_complete(buf: &[u8]) -> bool {
        let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") else {
            return false;
        };
        let head = String::from_utf8_lossy(&buf[..pos]);
        let length = head.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            if key.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        });
        match length {
            Some(length) => buf.len() >= pos + 4 + length,
            None => true,
        }
    }

    #[test]
    fn probe_pool_starts_the_next_node_while_an_earlier_one_is_slow() {
        use std::io::BufRead;
        use std::sync::{Arc, Condvar, Mutex};
        use std::sync::atomic::{AtomicBool, Ordering};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let signal = Arc::new((Mutex::new(false), Condvar::new()));
        let pipelined = Arc::new(AtomicBool::new(false));
        let server_signal = Arc::clone(&signal);
        let server_pipelined = Arc::clone(&pipelined);
        let server = thread::spawn(move || {
            thread::scope(|scope| {
                for _ in 0..17 {
                    let (mut stream, _) = listener.accept().unwrap();
                    let signal = Arc::clone(&server_signal);
                    let pipelined = Arc::clone(&server_pipelined);
                    scope.spawn(move || {
                        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut first = String::new(); reader.read_line(&mut first).unwrap();
                        loop {
                            let mut line = String::new(); reader.read_line(&mut line).unwrap();
                            if line == "\r\n" || line.is_empty() { break; }
                        }
                        if first.contains("/proxies/n16/") {
                            *signal.0.lock().unwrap() = true;
                            signal.1.notify_all();
                        }
                        if first.contains("/proxies/n0/") {
                            let (seen, _) = signal.1.wait_timeout_while(signal.0.lock().unwrap(), Duration::from_secs(5), |seen| !*seen).unwrap();
                            pipelined.store(*seen, Ordering::Relaxed);
                        }
                        let response = http_response("200 OK", r#"{"delay":5}"#);
                        stream.write_all(response.as_bytes()).unwrap();
                    });
                }
            });
        });
        let endpoint = ControllerEndpoint { host: "127.0.0.1".into(), port, secret: String::new() };
        let names: Vec<String> = (0..17).map(|i| format!("n{i}")).collect();
        let mut progress = Vec::new();
        let results = fetch_delays_with_progress(&endpoint, &names, &mut |name, _, _| progress.push(name.to_string())).unwrap();
        server.join().unwrap();
        assert!(pipelined.load(Ordering::Relaxed), "the 17th probe must start before the first slow batch drains");
        assert_eq!(progress.len(), 17);
        assert_eq!(results.iter().map(|result| result.name.clone()).collect::<Vec<_>>(), names);
    }

    /// A controller whose reply depends on the node and on how often that node
    /// was asked before. Records every probe in arrival order.
    struct ScriptedController {
        endpoint: ControllerEndpoint,
        probes: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        server: Option<thread::JoinHandle<()>>,
    }

    impl ScriptedController {
        fn new(reply: impl Fn(&str, usize) -> (&'static str, u64) + Send + Sync + 'static) -> Self {
            use std::sync::atomic::{AtomicBool, Ordering};
            use std::sync::{Arc, Mutex};
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let probes = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let (log, stopped) = (Arc::clone(&probes), Arc::clone(&stop));
            let server = thread::spawn(move || {
                thread::scope(|scope| {
                    for stream in listener.incoming() {
                        if stopped.load(Ordering::Acquire) {
                            break;
                        }
                        let Ok(mut stream) = stream else { break };
                        let (log, reply) = (&log, &reply);
                        scope.spawn(move || {
                            stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
                            let mut buf = Vec::new();
                            let mut chunk = [0u8; 1024];
                            while !request_complete(&buf) {
                                match stream.read(&mut chunk) {
                                    Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                                    _ => return,
                                }
                            }
                            let head = String::from_utf8_lossy(&buf).into_owned();
                            let node = head.split('/').nth(2).unwrap_or_default().to_string();
                            let attempt = {
                                let mut log = log.lock().unwrap();
                                log.push(node.clone());
                                log.iter().filter(|name| **name == node).count()
                            };
                            let (status, delay) = reply(&node, attempt);
                            let body = format!("{{\"delay\":{delay}}}");
                            let _ = stream.write_all(http_response(status, &body).as_bytes());
                        });
                    }
                });
            });
            Self {
                endpoint: ControllerEndpoint { host: "127.0.0.1".into(), port, secret: String::new() },
                probes,
                stop,
                server: Some(server),
            }
        }

        fn count(&self, node: &str) -> usize {
            self.probes.lock().unwrap().iter().filter(|name| *name == node).count()
        }

        fn total(&self) -> usize {
            self.probes.lock().unwrap().len()
        }

        fn run(
            &self,
            nodes: &[&str],
            options: &DelayProbeOptions,
            cancel: Option<&std::sync::atomic::AtomicBool>,
            on_result: &mut dyn FnMut(&str, Option<u64>),
        ) -> Result<Vec<(String, Option<u64>, Option<DelayKind>)>, String> {
            let names: Vec<String> = nodes.iter().map(|name| name.to_string()).collect();
            fetch_provider_delays_with_options(
                Some(&self.endpoint),
                &names,
                &RuntimeCatalog::default(),
                options,
                cancel,
                &mut |name, delay, failed, _| {
                    assert_eq!(failed, delay.is_none());
                    on_result(name, delay);
                },
            )
            .map(|items| items.into_iter().map(|item| (item.name, item.delay_ms, item.delay_kind)).collect())
        }
    }

    impl Drop for ScriptedController {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Release);
            let _ = std::net::TcpStream::connect(("127.0.0.1", self.endpoint.port));
            if let Some(server) = self.server.take() {
                let _ = server.join();
            }
        }
    }

    const TIMEOUT: (&str, u64) = ("504 Gateway Timeout", 0);
    const ANSWER: (&str, u64) = ("200 OK", 40);

    #[test]
    fn failed_nodes_are_retested_once_and_reported_once() {
        let controller = ScriptedController::new(|node, attempt| match (node, attempt) {
            ("flaky", 1) | ("dead", _) => TIMEOUT,
            ("gone", _) => ("404 Not Found", 0),
            _ => ANSWER,
        });
        let mut events = Vec::new();
        let results = controller
            .run(&["ok", "flaky", "dead", "gone", "REJECT"], &DelayProbeOptions::default(), None, &mut |name, delay| {
                if name == "flaky" || name == "dead" {
                    assert_eq!(controller.count(name), 2, "{name} reported before its retest");
                }
                events.push((name.to_string(), delay));
            })
            .unwrap();
        let delay = |name: &str| results.iter().find(|item| item.0 == name).unwrap().1;
        assert_eq!(delay("ok"), Some(40));
        assert_eq!(delay("flaky"), Some(40), "the second answer is the result");
        assert_eq!(delay("dead"), None);
        assert_eq!(delay("gone"), None);
        assert_eq!(controller.count("ok"), 1);
        assert_eq!(controller.count("dead"), 2, "at most one retest");
        assert_eq!(controller.count("gone"), 1, "a missing node is not retested");
        assert_eq!(events.len(), 5);
        let mut names: Vec<_> = events.iter().map(|item| item.0.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 5, "each node is reported once: {events:?}");
        assert!(events.contains(&("flaky".into(), Some(40))));
    }

    #[test]
    fn a_batch_without_any_answer_is_not_retested_but_a_single_node_is() {
        let controller = ScriptedController::new(|_, _| TIMEOUT);
        let mut events = 0;
        let results = controller
            .run(&["a", "b", "c"], &DelayProbeOptions::default(), None, &mut |_, _| events += 1)
            .unwrap();
        assert!(results.iter().all(|item| item.1.is_none()));
        assert_eq!((controller.total(), events), (3, 3));

        let single = ScriptedController::new(|_, attempt| if attempt == 1 { TIMEOUT } else { ANSWER });
        let results = single.run(&["a"], &DelayProbeOptions::default(), None, &mut |_, _| {}).unwrap();
        assert_eq!((results[0].1, single.total()), (Some(40), 2));
    }

    #[test]
    fn an_unreachable_controller_is_neither_retested_nor_reported_as_timeouts() {
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let endpoint = ControllerEndpoint { host: "127.0.0.1".into(), port, secret: String::new() };
        for names in [vec!["a".to_string()], vec!["a".to_string(), "b".to_string()]] {
            let mut events = 0;
            let result = fetch_delays_with_progress(&endpoint, &names, &mut |_, _, _| events += 1);
            assert_eq!(result.unwrap_err(), KERNEL_DOWN);
            assert_eq!(events, 0);
        }
    }

    #[test]
    fn tcping_fallback_waits_for_the_http_retest() {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_port = tcp.local_addr().unwrap().port();
        let options = DelayProbeOptions {
            mode: NodeTestMode::HttpFallbackTcping,
            timeout_ms: 1500,
            tcp_targets: ["ok", "flaky", "dead"]
                .map(|name| (name.to_string(), ("127.0.0.1".to_string(), tcp_port)))
                .into(),
            ..Default::default()
        };
        let controller = ScriptedController::new(|node, attempt| match (node, attempt) {
            ("flaky", 1) | ("dead", _) => TIMEOUT,
            _ => ANSWER,
        });
        let results = controller.run(&["ok", "flaky", "dead"], &options, None, &mut |_, _| {}).unwrap();
        assert_eq!(results[1].1, Some(40));
        assert_eq!(results[1].2, Some(DelayKind::Http), "the retest answers before TCPing is needed");
        assert_eq!(results[2].2, Some(DelayKind::Tcping));
        assert_eq!(controller.count("dead"), 2);

        // The whole batch failed: straight to TCPing, no second HTTP round.
        let controller = ScriptedController::new(|_, _| TIMEOUT);
        let results = controller.run(&["ok", "dead"], &options, None, &mut |_, _| {}).unwrap();
        assert!(results.iter().all(|item| item.2 == Some(DelayKind::Tcping)));
        assert_eq!(controller.total(), 2);
    }

    #[test]
    fn cancelling_before_or_during_the_retest_stops_dispatching() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        let names: Vec<String> = (0..12).map(|index| format!("dead{index}")).collect();
        let mut nodes: Vec<&str> = names.iter().map(String::as_str).collect();
        nodes.push("ok");
        let options = DelayProbeOptions { concurrency: 2, ..Default::default() };

        // Between the rounds: the last node of the first round cancels.
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancel);
        let controller = ScriptedController::new(move |node, _| {
            if node == "ok" {
                flag.store(true, Ordering::Release);
                return ANSWER;
            }
            TIMEOUT
        });
        let mut events = 0;
        let results = controller.run(&nodes, &options, Some(&cancel), &mut |_, _| events += 1).unwrap();
        assert_eq!((controller.total(), events), (13, 0));
        assert!(results.is_empty());

        // During the retest: only the probes already in flight finish.
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancel);
        let controller = ScriptedController::new(move |node, attempt| {
            if attempt == 2 {
                flag.store(true, Ordering::Release);
            }
            if node == "ok" { ANSWER } else { TIMEOUT }
        });
        let mut events = Vec::new();
        controller.run(&nodes, &options, Some(&cancel), &mut |name, _| events.push(name.to_string())).unwrap();
        assert!(controller.total() <= 13 + 2, "{} probes", controller.total());
        assert_eq!(events, ["ok"]);
    }

    #[test]
    fn node_test_event_payload_carries_progress_and_failure() {
        let event = NodeTestEvent {
            node: "香港 01".to_string(),
            delay: Some(120),
            failed: false,
            tested: 2,
            total: 3,
            run_id: None,
            delay_kind: None,
        };
        assert_eq!(
            serde_json::to_string(&event).unwrap(),
            r#"{"node":"香港 01","delay":120,"failed":false,"tested":2,"total":3}"#
        );
        let failed = NodeTestEvent {
            node: "日本 02".to_string(),
            delay: None,
            failed: true,
            tested: 3,
            total: 3,
            run_id: Some(7),
            delay_kind: None,
        };
        let value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&failed).unwrap()).unwrap();
        assert_eq!(value["delay"], serde_json::Value::Null);
        assert_eq!(value["failed"], true);
        assert_eq!(value["tested"], 3);
        assert_eq!(value["run_id"], 7);
        assert!(value.get("delay_kind").is_none());

        let tcping = NodeTestEvent {
            node: "新加坡 01".to_string(),
            delay: Some(42),
            failed: false,
            tested: 1,
            total: 1,
            run_id: Some(9),
            delay_kind: Some(DelayKind::Tcping),
        };
        let tcping_val: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&tcping).unwrap()).unwrap();
        assert_eq!(tcping_val["delay_kind"], "tcping");
    }

    #[test]
    fn fetch_provider_delays_cancellable_stops_dispatching_and_progress_events() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Condvar, Mutex};

        // Pre-cancelled run sends no requests and does not report KERNEL_DOWN.
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let endpoint = ControllerEndpoint {
            host: "127.0.0.1".to_string(),
            port: closed_port,
            secret: String::new(),
        };
        let cancel = AtomicBool::new(true);
        let mut emitted = 0usize;
        let pre = fetch_provider_delays_cancellable(
            &endpoint,
            &["n0".to_string(), "n1".to_string()],
            &RuntimeCatalog::default(),
            Some(&cancel),
            &mut |_, _, _| emitted += 1,
        )
        .unwrap();
        assert!(pre.is_empty());
        assert_eq!(emitted, 0);

        // Mid-run cancellation: hold the initial 16-worker batch on a gate, flip cancel,
        // release the gate, and confirm the queued tail (nodes 16..40) is never probed.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop_server = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_server);
        let requests = Arc::new(AtomicUsize::new(0));
        let requests_clone = Arc::clone(&requests);
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let gate_clone = Arc::clone(&gate);
        let server = thread::spawn(move || {
            thread::scope(|scope| {
                while !stop_clone.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let requests = Arc::clone(&requests_clone);
                            let gate = Arc::clone(&gate_clone);
                            scope.spawn(move || {
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                                let mut buf = [0u8; 1024];
                                let _ = stream.read(&mut buf);
                                requests.fetch_add(1, Ordering::SeqCst);
                                let (lock, cvar) = &*gate;
                                let mut open = lock.lock().unwrap();
                                while !*open {
                                    let (next, _) =
                                        cvar.wait_timeout(open, Duration::from_secs(2)).unwrap();
                                    open = next;
                                    if !*open {
                                        break;
                                    }
                                }
                                let _ = stream
                                    .write_all(http_response("200 OK", r#"{"delay":15}"#).as_bytes());
                            });
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
        });

        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_trigger = Arc::clone(&cancel);
        let requests_watch = Arc::clone(&requests);
        let gate_trigger = Arc::clone(&gate);
        let canceller = thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while requests_watch.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
            cancel_trigger.store(true, Ordering::Release);
            let (lock, cvar) = &*gate_trigger;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        });

        let endpoint = ControllerEndpoint {
            host: "127.0.0.1".to_string(),
            port,
            secret: String::new(),
        };
        let names: Vec<String> = (0..40).map(|i| format!("n{i}")).collect();
        let mut progress_count = 0usize;
        let result = fetch_provider_delays_cancellable(
            &endpoint,
            &names,
            &RuntimeCatalog::default(),
            Some(cancel.as_ref()),
            &mut |_, _, _| progress_count += 1,
        )
        .unwrap();
        canceller.join().unwrap();
        stop_server.store(true, Ordering::Release);
        server.join().unwrap();

        let total_requests = requests.load(Ordering::SeqCst);
        assert!(
            total_requests <= 16,
            "queued nodes past the initial worker batch must not be dispatched after cancel (got {total_requests})"
        );
        assert_eq!(progress_count, 0, "cancelled run must stop emitting progress events");
        assert!(result.is_empty());
    }

    #[test]
    fn proxy_tags_follow_config_capabilities_without_repeating_the_protocol() {
        let config: Value = serde_yaml::from_str(
            r#"
proxies:
  - { name: a, type: vless, udp: true, tls: true, network: grpc, flow: xtls-rprx-vision, reality-opts: { public-key: k } }
  - { name: b, type: hysteria2, server: x, port: 1 }
  - { name: c, type: trojan, tls: true, udp: "true", network: ws, smux: { enabled: true }, tfo: true, mptcp: true }
  - { name: d, type: vmess, tls: true, dialer-proxy: a }
  - { name: e, type: ss }
proxy-groups:
  - { name: G, type: select, proxies: [a] }
"#,
        )
        .unwrap();
        let infos = proxy_infos(&config);
        assert_eq!(infos["a"].tags, ["UDP", "Reality", "gRPC", "Vision"]);
        assert_eq!(infos["b"].tags, ["UDP"]);
        assert_eq!(infos["c"].tags, ["UDP", "WS", "Mux", "TFO", "MPTCP"]);
        assert_eq!(infos["d"].tags, ["TLS", CHAINED_TAG]);
        assert_eq!(infos["e"].tags.is_empty(), true);
        assert_eq!(infos["G"].kind, "select");
        assert!(infos["G"].tags.is_empty());
    }

    #[test]
    fn embedded_reload_requires_host_authorization_and_explicit_completion() {
        let (port, handle) = serve(vec![
            http_response("405 Method Not Allowed", ""),
            http_response("202 Accepted", ""),
            http_response("204 No Content", ""),
        ]);
        let endpoint = ControllerEndpoint { host: "127.0.0.1".into(), port, secret: "controller".into() };
        let yaml = "mode: rule\ntun: {enable: true, file-descriptor: 42}\n";
        for expected in [false, false, true] {
            assert_eq!(put_embedded_config(&endpoint, yaml, "host").is_ok(), expected);
        }
        for request in handle.join().unwrap() {
            let (headers, body) = request.split_once("\r\n\r\n").unwrap();
            assert!(headers.starts_with("PUT /configs?force=true "));
            assert!(headers.contains("X-Billow-Reload: host"));
            assert!(headers.contains("Authorization: Bearer controller"));
            assert_eq!(serde_json::from_str::<serde_json::Value>(body).unwrap(), serde_json::json!({"payload": yaml}));
        }
    }

    #[test]
    fn put_config_sends_raw_yaml_with_force_reload_and_preserves_controller() {
        let (port, handle) = serve(vec![
            http_response("200 OK", r#"{"rules":[]}"#),
            http_response("200 OK", r#"{"proxies":{}}"#),
            http_response("204 No Content", ""),
        ]);
        let endpoint = ControllerEndpoint {
            host: "127.0.0.1".to_string(),
            port,
            secret: CONTROLLER_SECRET.to_string(),
        };
        let rewritten = rewrite_controller_endpoint("mixed-port: 7890\nmode: rule\n", &endpoint);
        assert_eq!(controller_from_yaml(&rewritten).as_ref(), Some(&endpoint));
        put_config(&endpoint, &rewritten).unwrap();
        let seen = handle.join().unwrap();
        assert!(seen[0].starts_with("GET /rules "));
        assert!(seen[1].starts_with("GET /proxies "));
        assert!(seen[2].contains("PUT /configs?force=true HTTP/1.1"));
        assert!(seen[2].contains("mixed-port: 7890"));
    }

    /// A controller whose baseline snapshot is served before PUT and switches to
    /// the post-reload snapshot once the (deliberately slow) PUT arrives.
    fn serve_reload_scenario(
        rules_before: &'static str,
        groups_before: &'static str,
        rules_after: String,
        groups_after: String,
    ) -> (u16, Arc<AtomicBool>, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let handle = thread::spawn(move || {
            let mut seen = Vec::new();
            let mut after_put = false;
            let deadline = Instant::now() + Duration::from_secs(6);
            while !stop_thread.load(Ordering::SeqCst) && Instant::now() < deadline {
                let (mut stream, _) = match listener.accept() {
                    Ok(accepted) => accepted,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                stream.set_nonblocking(false).ok();
                stream.set_read_timeout(Some(Duration::from_millis(300))).ok();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    match stream.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if request_complete(&buf) {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let request = String::from_utf8_lossy(&buf).into_owned();
                let first = request.lines().next().unwrap_or("").to_string();
                seen.push(request);
                if first.starts_with("PUT /configs") {
                    after_put = true;
                    // Hold the PUT past the caller's read timeout; the reload is
                    // still finishing on the controller while Billow polls.
                    thread::spawn(move || {
                        thread::sleep(Duration::from_millis(500));
                        let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    });
                } else if first.starts_with("GET /rules ") {
                    let body = if after_put { rules_after.as_str() } else { rules_before };
                    let _ = stream.write_all(http_response("200 OK", body).as_bytes());
                } else if first.starts_with("GET /proxies ") {
                    let body = if after_put { groups_after.as_str() } else { groups_before };
                    let _ = stream.write_all(http_response("200 OK", body).as_bytes());
                } else {
                    let _ = stream.write_all(http_response("404 Not Found", "{}").as_bytes());
                }
            }
            seen
        });
        (port, stop, handle)
    }

    fn finish_reload_server(stop: Arc<AtomicBool>, handle: thread::JoinHandle<Vec<String>>) -> Vec<String> {
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap()
    }

    #[test]
    fn config_reload_timeout_does_not_confirm_provider_configs_from_rules_or_groups() {
        for (key, provider) in [
            (
                "proxy-providers",
                "  airport:\n    type: http\n    url: https://example.com/sub.yaml\n",
            ),
            (
                "rule-providers",
                "  ruleset:\n    type: http\n    behavior: domain\n    url: https://example.com/rules.yaml\n",
            ),
        ] {
            let (port, stop, handle) = serve_reload_scenario(
                r#"{"rules":[{"type":"Domain","payload":"old.example","proxy":"DIRECT"}]}"#,
                r#"{"proxies":{"Old Node":{"type":"Direct"},"Group":{"all":["Old Node"]}}}"#,
                r#"{"rules":[{"type":"Domain","payload":"new.example","proxy":"Group"}]}"#.into(),
                r#"{"proxies":{"New Node":{"type":"Direct"},"Group":{"all":["New Node"]}}}"#.into(),
            );
            let endpoint = ControllerEndpoint { host: "127.0.0.1".into(), port, secret: String::new() };
            let yaml = format!(
                "{key}:\n{provider}proxies:\n  - name: New Node\n    type: direct\nproxy-groups:\n  - name: Group\n    proxies: [New Node]\nrules:\n  - DOMAIN,new.example,Group\n"
            );
            // Even though `/rules` and the plain group would change to the new
            // values below, providers load after they become visible; a lost
            // response must therefore stay unconfirmed instead of polling.
            let err = put_config_with_timeouts(&endpoint, &yaml, Duration::from_millis(120), Duration::from_millis(450))
                .unwrap_err();
            assert_eq!(err, ConfigRequestError::TimedOut("配置没有热重载".into()), "{key}");
            let seen = finish_reload_server(stop, handle);
            assert!(seen.iter().any(|request| request.starts_with("PUT /configs")));
            assert!(
                !seen.iter().any(|request| request.starts_with("GET /")),
                "{key} must not be confirmed from rule/group snapshots"
            );
        }
    }

    #[test]
    fn config_reload_provider_config_succeeds_on_http_response() {
        let rules = r#"{"rules":[{"type":"Match","payload":"","proxy":"DIRECT"}]}"#;
        let groups = r#"{"proxies":{"Group":{"all":["DIRECT"]}}}"#;
        let (port, stop, handle) = serve_reload_scenario(rules, groups, rules.into(), groups.into());
        let endpoint = ControllerEndpoint { host: "127.0.0.1".into(), port, secret: String::new() };
        let yaml = "proxy-providers:\n  airport:\n    type: http\n    url: https://example.com/sub.yaml\nrules:\n  - MATCH,DIRECT\n";
        put_config_with_timeouts(&endpoint, yaml, Duration::from_secs(2), Duration::from_millis(100)).unwrap();
        let seen = finish_reload_server(stop, handle);
        assert_eq!(seen.len(), 1);
        assert!(seen[0].starts_with("PUT /configs?force=true "));
    }

    #[test]
    fn config_reload_timeout_does_not_confirm_unparseable_rules_snapshot() {
        let (port, stop, handle) = serve_reload_scenario(
            r#"{"rules":[{"type":"Domain","payload":"old.example","proxy":"DIRECT"}]}"#,
            r#"{"proxies":{"Old Node":{"type":"Direct"},"Group":{"all":["Old Node"]}}}"#,
            r#"{"rules":[{"type":"Domain","payload":"new.example","proxy":"Group""#.into(),
            r#"{"proxies":{"New Node":{"type":"Direct"},"Group":{"all":["New Node"]}}}"#.into(),
        );
        let endpoint = ControllerEndpoint { host: "127.0.0.1".into(), port, secret: String::new() };
        let yaml = "proxies:\n  - name: New Node\n    type: direct\nproxy-groups:\n  - name: Group\n    proxies: [New Node]\nrules:\n  - DOMAIN,new.example,Group\n";
        let err = put_config_with_timeouts(&endpoint, yaml, Duration::from_millis(120), Duration::from_millis(450))
            .unwrap_err();
        assert_eq!(err, ConfigRequestError::TimedOut("配置没有热重载".into()));
        let seen = finish_reload_server(stop, handle);
        assert!(
            seen.iter().filter(|request| request.starts_with("GET /rules ")).count() >= 3,
            "the poller should keep checking until the wait deadline"
        );
    }

    fn empty_rules_target_yaml() -> &'static str {
        "mode: rule\nrules: []\n"
    }

    fn run_empty_rules_timeout_scenario(rules_after: String) -> Vec<String> {
        let groups = r#"{"proxies":{}}"#;
        let (port, stop, handle) = serve_reload_scenario(
            r#"{"rules":[{"type":"Domain","payload":"old.example","proxy":"DIRECT"}]}"#,
            groups,
            rules_after,
            groups.into(),
        );
        let endpoint = ControllerEndpoint { host: "127.0.0.1".into(), port, secret: String::new() };
        let err = put_config_with_timeouts(
            &endpoint,
            empty_rules_target_yaml(),
            Duration::from_millis(120),
            Duration::from_millis(650),
        )
        .unwrap_err();
        assert_eq!(err, ConfigRequestError::TimedOut("配置没有热重载".into()));
        finish_reload_server(stop, handle)
    }

    #[test]
    fn config_reload_timeout_confirms_empty_rules_only_from_a_valid_empty_array() {
        let groups = r#"{"proxies":{}}"#;
        let (port, stop, handle) = serve_reload_scenario(
            r#"{"rules":[{"type":"Domain","payload":"old.example","proxy":"DIRECT"}]}"#,
            groups,
            r#"{"rules":[]}"#.into(),
            groups.into(),
        );
        let endpoint = ControllerEndpoint { host: "127.0.0.1".into(), port, secret: String::new() };
        put_config_with_timeouts(
            &endpoint,
            empty_rules_target_yaml(),
            Duration::from_millis(120),
            Duration::from_secs(2),
        )
        .expect("a valid empty rule array is positive evidence for a rules: [] target");
        let seen = finish_reload_server(stop, handle);
        assert!(seen.iter().filter(|request| request.starts_with("GET /rules ")).count() >= 2);
    }

    #[test]
    fn config_reload_timeout_does_not_confirm_truncated_empty_rules_target() {
        let seen = run_empty_rules_timeout_scenario(
            r#"{"rules":[{"type":"Domain","payload":"new.example""#.into(),
        );
        assert!(seen.iter().filter(|request| request.starts_with("GET /rules ")).count() >= 3);
    }

    #[test]
    fn config_reload_timeout_does_not_confirm_oversized_empty_rules_target() {
        let oversized = format!("{{\"rules\":[]}}{}", " ".repeat(8_000_000));
        let seen = run_empty_rules_timeout_scenario(oversized);
        assert!(seen.iter().filter(|request| request.starts_with("GET /rules ")).count() >= 2);
    }

    #[test]
    fn config_reload_timeout_does_not_confirm_invalid_empty_rules_target() {
        let seen = run_empty_rules_timeout_scenario(r#"{"rules":[{}]}"#.into());
        assert!(seen.iter().filter(|request| request.starts_with("GET /rules ")).count() >= 3);
    }

    #[test]
    fn config_reload_timeout_waits_for_new_rules_and_groups_instead_of_rolling_back() {
        let (port, stop, handle) = serve_reload_scenario(
            r#"{"rules":[{"type":"Domain","payload":"old.example","proxy":"DIRECT"}]}"#,
            r#"{"proxies":{"Old Node":{"type":"Direct"},"Group":{"all":["Old Node"]}}}"#,
            r#"{"rules":[{"type":"Domain","payload":"new.example","proxy":"Group"}]}"#.into(),
            r#"{"proxies":{"New Node":{"type":"Direct"},"Group":{"all":["New Node"]}}}"#.into(),
        );
        let endpoint = ControllerEndpoint { host: "127.0.0.1".into(), port, secret: String::new() };
        let yaml = "proxies:\n  - name: New Node\n    type: direct\nproxy-groups:\n  - name: Group\n    proxies: [New Node]\nrules:\n  - DOMAIN,new.example,Group\n";
        put_config_with_timeouts(&endpoint, yaml, Duration::from_millis(120), Duration::from_secs(2)).unwrap();
        let seen = finish_reload_server(stop, handle);
        assert!(seen.iter().filter(|request| request.starts_with("GET /rules ")).count() >= 2);
        assert!(seen.iter().filter(|request| request.starts_with("GET /proxies ")).count() >= 2);
    }

    #[test]
    fn config_reload_timeout_does_not_confirm_when_only_server_addresses_change() {
        // Names, group membership and rules are identical before and after, so
        // the timeout could not have been confirmed as a successful reload. The
        // old name-subset check would have reported success here.
        let rules = r#"{"rules":[{"type":"Domain","payload":"same.example","proxy":"Group"}]}"#;
        let groups = r#"{"proxies":{"Same Name":{"type":"Shadowsocks"},"Group":{"all":["Same Name"]}}}"#;
        let (port, stop, handle) =
            serve_reload_scenario(rules, groups, rules.to_string(), groups.to_string());
        let endpoint = ControllerEndpoint { host: "127.0.0.1".into(), port, secret: String::new() };
        let yaml = "proxies:\n  - name: Same Name\n    type: direct\nproxy-groups:\n  - name: Group\n    proxies: [Same Name]\nrules:\n  - DOMAIN,same.example,Group\n";
        let err = put_config_with_timeouts(&endpoint, yaml, Duration::from_millis(120), Duration::from_millis(450))
            .unwrap_err();
        assert_eq!(err, ConfigRequestError::TimedOut("配置没有热重载".into()));
        finish_reload_server(stop, handle);
    }

    #[test]
    fn config_reload_timeout_confirms_changed_rules_even_when_groups_are_unchanged() {
        let groups = r#"{"proxies":{"New Node":{"type":"Direct"},"Group":{"all":["New Node"]}}}"#;
        let (port, stop, handle) = serve_reload_scenario(
            r#"{"rules":[{"type":"Match","payload":"","proxy":"DIRECT"}]}"#,
            groups,
            r#"{"rules":[{"type":"Domain","payload":"new.example","proxy":"Group"}]}"#.into(),
            groups.to_string(),
        );
        let endpoint = ControllerEndpoint { host: "127.0.0.1".into(), port, secret: String::new() };
        let yaml = "proxies:\n  - name: New Node\n    type: direct\nproxy-groups:\n  - name: Group\n    proxies: [New Node]\nrules:\n  - DOMAIN,new.example,Group\n";
        put_config_with_timeouts(&endpoint, yaml, Duration::from_millis(120), Duration::from_secs(2)).unwrap();
        finish_reload_server(stop, handle);
    }

    #[test]
    fn config_reload_timeout_requires_exact_group_membership_when_nodes_are_removed() {
        let rules = r#"{"rules":[{"type":"Domain","payload":"same.example","proxy":"Group"}]}"#;
        let yaml = "proxies:\n  - name: New Node\n    type: direct\nproxy-groups:\n  - name: Group\n    proxies: [New Node]\nrules:\n  - DOMAIN,same.example,Group\n";
        // The live group still lists the removed node: merely having the
        // remaining expected name must not count as applied.
        let (port, stop, handle) = serve_reload_scenario(
            rules,
            r#"{"proxies":{"New Node":{},"Removed":{},"Group":{"all":["New Node","Removed"]}}}"#,
            rules.into(),
            r#"{"proxies":{"New Node":{},"Removed":{},"Group":{"all":["New Node","Removed"]}}}"#.into(),
        );
        let endpoint = ControllerEndpoint { host: "127.0.0.1".into(), port, secret: String::new() };
        let err = put_config_with_timeouts(&endpoint, yaml, Duration::from_millis(120), Duration::from_millis(450))
            .unwrap_err();
        assert_eq!(err, ConfigRequestError::TimedOut("配置没有热重载".into()));
        finish_reload_server(stop, handle);

        // Once the group loses the removed node, that membership change is
        // positive evidence that the new configuration is live.
        let (port, stop, handle) = serve_reload_scenario(
            rules,
            r#"{"proxies":{"New Node":{},"Removed":{},"Group":{"all":["New Node","Removed"]}}}"#,
            rules.into(),
            r#"{"proxies":{"New Node":{},"Group":{"all":["New Node"]}}}"#.into(),
        );
        let endpoint = ControllerEndpoint { host: "127.0.0.1".into(), port, secret: String::new() };
        put_config_with_timeouts(&endpoint, yaml, Duration::from_millis(120), Duration::from_secs(2)).unwrap();
        finish_reload_server(stop, handle);
    }

    #[test]
    fn config_reload_timeout_never_confirms_an_empty_target_config() {
        let (port, stop, handle) = serve_reload_scenario(
            r#"{"rules":[{"type":"Match","payload":"","proxy":"DIRECT"}]}"#,
            r#"{"proxies":{"Old Node":{},"Group":{"all":["Old Node"]}}}"#,
            r#"{"rules":[{"type":"Match","payload":"","proxy":"DIRECT"}]}"#.into(),
            r#"{"proxies":{"Old Node":{},"Group":{"all":["Old Node"]}}}"#.into(),
        );
        let endpoint = ControllerEndpoint { host: "127.0.0.1".into(), port, secret: String::new() };
        let err = put_config_with_timeouts(&endpoint, "mode: rule\n", Duration::from_millis(120), Duration::from_millis(450))
            .unwrap_err();
        assert_eq!(err, ConfigRequestError::TimedOut("配置没有热重载".into()));
        finish_reload_server(stop, handle);
    }

    #[test]
    fn config_reload_timeout_reports_failure_when_new_proxies_never_appear() {
        let old = r#"{"proxies":{"Old Node":{}}}"#;
        let (port, stop, handle) = serve_reload_scenario(
            r#"{"rules":[]}"#,
            old,
            r#"{"rules":[]}"#.into(),
            old.to_string(),
        );
        let endpoint = ControllerEndpoint { host: "127.0.0.1".into(), port, secret: String::new() };
        let yaml = "proxies:\n  - name: New Node\n    type: direct\n";
        let err = put_config_with_timeouts(&endpoint, yaml, Duration::from_millis(120), Duration::from_millis(450))
            .unwrap_err();
        assert_eq!(err, ConfigRequestError::TimedOut("配置没有热重载".into()));
        finish_reload_server(stop, handle);
    }

    #[test]
    fn config_reload_large_ruleset_skips_pre_put_rules_and_proxies_capture() {
        let (port, handle) = serve(vec![http_response("204 No Content", "")]);
        let endpoint = ControllerEndpoint {
            host: "127.0.0.1".to_string(),
            port,
            secret: CONTROLLER_SECRET.to_string(),
        };
        let mut yaml = String::from("mixed-port: 7890\nmode: rule\nrules:\n");
        for i in 0..=PRE_RELOAD_BASELINE_MAX_RULES {
            yaml.push_str(&format!("  - DOMAIN,host-{i}.example,DIRECT\n"));
        }
        yaml.push_str("  - MATCH,DIRECT\n");
        put_config_with_timeouts(&endpoint, &yaml, Duration::from_secs(2), Duration::from_millis(100))
            .unwrap();
        let seen = handle.join().unwrap();
        assert_eq!(seen.len(), 1, "large ruleset must send PUT directly without pre-fetching /rules or /proxies");
        assert!(seen[0].starts_with("PUT /configs?force=true "));
    }

    #[test]
    fn scan_yaml_reload_hints_distinguishes_empty_providers_from_active_ones() {
        let empty = "proxy-providers: {}\nrule-providers: []\nrules:\n  - MATCH,DIRECT\n";
        assert_eq!(
            scan_yaml_reload_hints(empty),
            YamlReloadHints { has_providers: false, large_ruleset: false }
        );
        let null_block = "proxy-providers:\nrules:\n  - MATCH,DIRECT\n";
        assert_eq!(
            scan_yaml_reload_hints(null_block),
            YamlReloadHints { has_providers: false, large_ruleset: false }
        );
        let active = "rule-providers:\n  cn:\n    type: http\nrules:\n  - MATCH,DIRECT\n";
        assert!(scan_yaml_reload_hints(active).has_providers);
    }

    #[test]
    fn patch_mode_sends_json_and_surfaces_controller_error_reason() {
        let (port, handle) = serve(vec![
            http_response("204 No Content", ""),
            http_response("400 Bad Request", r#"{"message":"invalid mode"}"#),
            http_response("500 Internal Server Error", ""),
        ]);
        let endpoint = ControllerEndpoint {
            host: "127.0.0.1".to_string(),
            port,
            secret: CONTROLLER_SECRET.to_string(),
        };
        patch_mode(&endpoint, "global").unwrap();
        let err_json = patch_mode(&endpoint, "direct").unwrap_err();
        assert_eq!(err_json, "模式没有切换：invalid mode");
        let err_status = patch_mode(&endpoint, "rule").unwrap_err();
        assert_eq!(err_status, "模式没有切换（HTTP 500）");
        let seen = handle.join().unwrap();
        assert!(seen[0].starts_with("PATCH /configs HTTP/1.1"));
        assert!(seen[0].contains(r#"{"mode":"global"}"#));
    }

    #[test]
    fn patch_log_level_sends_json_validates_level_and_surfaces_errors() {
        let (port, handle) = serve(vec![
            http_response("204 No Content", ""),
            http_response("400 Bad Request", r#"{"message":"unsupported log-level"}"#),
            http_response("500 Internal Server Error", ""),
        ]);
        let endpoint = ControllerEndpoint {
            host: "127.0.0.1".to_string(),
            port,
            secret: CONTROLLER_SECRET.to_string(),
        };
        assert!(patch_log_level(&endpoint, "verbose").is_err());
        patch_log_level(&endpoint, "DEBUG").unwrap();
        let err_json = patch_log_level(&endpoint, "warning").unwrap_err();
        assert_eq!(err_json, "日志级别没有切换：unsupported log-level");
        let err_status = patch_log_level(&endpoint, "silent").unwrap_err();
        assert_eq!(err_status, "日志级别没有切换（HTTP 500）");
        let seen = handle.join().unwrap();
        assert_eq!(seen.len(), 3);
        assert!(seen[0].starts_with("PATCH /configs HTTP/1.1"));
        assert!(seen[0].contains(r#"{"log-level":"debug"}"#));
    }

    #[test]
    fn patch_tun_disable_polls_until_controller_reports_tun_disabled() {
        let (port, handle) = serve(vec![
            http_response("204 No Content", ""),
            http_response("200 OK", r#"{"tun":{"enable":true}}"#),
            http_response("200 OK", r#"{"tun":{"enable":false}}"#),
        ]);
        let endpoint = ControllerEndpoint {
            host: "127.0.0.1".to_string(),
            port,
            secret: CONTROLLER_SECRET.to_string(),
        };
        patch_tun_disable(&endpoint);
        let seen = handle.join().unwrap();
        assert_eq!(seen.len(), 3);
        assert!(seen[0].starts_with("PATCH /configs HTTP/1.1"));
        assert!(seen[0].contains(r#"{"tun":{"enable":false}}"#));
        assert!(seen[1].starts_with("GET /configs HTTP/1.1"));
        assert!(seen[2].starts_with("GET /configs HTTP/1.1"));
    }

    #[test]
    fn global_group_synthesizes_offline_and_uses_runtime_members() {
        let yaml = r#"
proxies:
  - { name: HK, type: ss, server: 1.1.1.1, port: 443 }
  - { name: JP, type: ss, server: 1.1.1.2, port: 443 }
proxy-groups:
  - name: Proxy
    type: select
    proxies: [HK, JP]
"#;
        let doc: Value = serde_yaml::from_str(yaml).unwrap();
        let offline = resolved_groups_with_global(&doc, &RuntimeCatalog::default());
        assert_eq!(offline[0].name, GLOBAL_GROUP);
        assert!(offline[0].manual);
        assert_eq!(offline[0].proxies, vec!["Proxy", "HK", "JP", "DIRECT", "REJECT"]);

        let runtime = runtime_catalog(&serde_json::json!({
            "proxies": {
                "GLOBAL": { "type": "Selector", "all": ["DIRECT", "Proxy", "HK", "JP"], "now": "DIRECT" },
                "Proxy": { "type": "Selector", "all": ["HK", "JP"], "now": "HK" }
            }
        }))
        .unwrap();
        let online = resolved_groups_with_global(&doc, &runtime);
        assert_eq!(online[0].name, GLOBAL_GROUP);
        assert_eq!(online[0].proxies, vec!["DIRECT", "Proxy", "HK", "JP"]);

        let explicit_yaml = r#"
proxies:
  - { name: HK, type: ss, server: 1.1.1.1, port: 443 }
proxy-groups:
  - name: GLOBAL
    type: select
    proxies: [HK, DIRECT]
"#;
        let explicit_doc: Value = serde_yaml::from_str(explicit_yaml).unwrap();
        let explicit = resolved_groups_with_global(&explicit_doc, &RuntimeCatalog::default());
        assert_eq!(explicit.iter().filter(|group| group.name == GLOBAL_GROUP).count(), 1);
    }

    #[test]
    fn insecure_reasons_cover_cert_plaintext_and_weak_ciphers() {
        let reasons = |yaml: &str| insecure_reasons(&serde_yaml::from_str::<Value>(yaml).unwrap());
        assert_eq!(reasons("{name: a, type: trojan, server: x.com, port: 443, skip-cert-verify: true}"), [INSECURE_CERT]);
        assert_eq!(reasons("{name: a, type: vless, server: x.com, port: 443, tls: true, allowInsecure: true}"), [INSECURE_CERT]);
        assert_eq!(reasons("{name: a, type: vmess, server: x.com, port: 443, uuid: u, cipher: auto}"), [INSECURE_PLAINTEXT]);
        assert_eq!(reasons("{name: a, type: vless, server: x.com, port: 443, uuid: u}"), [INSECURE_PLAINTEXT]);
        assert!(reasons("{name: a, type: vless, server: x.com, port: 443, uuid: u, reality-opts: {public-key: k}}").is_empty());
        assert!(reasons("{name: a, type: vmess, server: x.com, port: 443, uuid: u, tls: true, cipher: auto}").is_empty());
        assert_eq!(reasons("{name: a, type: vmess, server: x.com, port: 443, uuid: u, tls: true, cipher: none}"), [INSECURE_WEAK_CIPHER]);
        assert_eq!(reasons("{name: a, type: http, server: x.com, port: 8080}"), [INSECURE_PLAINTEXT]);
        assert_eq!(reasons("{name: a, type: socks5, server: 8.8.8.8, port: 1080}"), [INSECURE_PLAINTEXT]);
        // Local and LAN relays are not remote plaintext.
        assert!(reasons("{name: a, type: socks5, server: 127.0.0.1, port: 1080}").is_empty());
        assert!(reasons("{name: a, type: http, server: 192.168.1.2, port: 8080}").is_empty());
        assert!(reasons("{name: a, type: http, server: x.com, port: 443, tls: true}").is_empty());
        for weak in ["none", "plain", "table", "rc4-md5", "aes-256-cfb", "chacha20-ietf", "aes-128-ctr"] {
            let yaml = format!("{{name: a, type: ss, server: x.com, port: 1, cipher: {weak}, password: p}}");
            assert_eq!(reasons(&yaml), [INSECURE_WEAK_CIPHER], "{weak}");
        }
        for strong in ["aes-128-gcm", "chacha20-ietf-poly1305", "2022-blake3-aes-256-gcm"] {
            let yaml = format!("{{name: a, type: ss, server: x.com, port: 1, cipher: {strong}, password: p}}");
            assert!(reasons(&yaml).is_empty(), "{strong}");
        }
        // Several reasons stack; unknown protocols get nothing.
        assert_eq!(
            reasons("{name: a, type: vmess, server: x.com, port: 1, uuid: u, cipher: zero, skip-cert-verify: true}"),
            [INSECURE_CERT, INSECURE_PLAINTEXT, INSECURE_WEAK_CIPHER]
        );
        assert!(reasons("{name: a, type: hysteria2, server: x.com, port: 1}").is_empty());

        let doc: Value = serde_yaml::from_str(
            "proxies:\n  - {name: weak, type: ss, server: x.com, port: 1, cipher: rc4-md5, password: p}\n  - {name: good, type: trojan, server: x.com, port: 443}\nproxy-groups:\n  - {name: Pick, type: select, proxies: [weak, good]}\n",
        )
        .unwrap();
        let infos = proxy_infos(&doc);
        assert_eq!(infos["weak"].insecure, [INSECURE_WEAK_CIPHER]);
        assert!(infos["good"].insecure.is_empty());
        assert!(infos["Pick"].insecure.is_empty());
    }

    #[test]
    fn node_item_payload_omits_new_fields_by_default() {
        let item = NodeItemView { name: "a".into(), ..NodeItemView::default() };
        let text = serde_json::to_string(&item).unwrap();
        assert!(!text.contains("insecure"), "{text}");
        assert!(!text.contains("auto_hidden"), "{text}");
        let marked = NodeItemView {
            insecure: Some(vec![INSECURE_CERT.into()]),
            auto_hidden: true,
            ..item
        };
        let text = serde_json::to_string(&marked).unwrap();
        assert!(text.contains(r#""insecure":["cert_unverified"]"#), "{text}");
        assert!(text.contains(r#""auto_hidden":true"#), "{text}");
    }

    #[test]
    fn probe_group_never_reaches_views_or_global() {
        let doc: Value = serde_yaml::from_str(&format!(
            "proxies:\n  - {{name: HK, type: ss, server: 1.1.1.1, port: 443, cipher: aes-128-gcm, password: p}}\nproxy-groups:\n  - {{name: Proxy, type: select, proxies: [HK]}}\n  - {{name: {PROBE_GROUP}, type: select, hidden: true, include-all: true, proxies: [Proxy]}}\n"
        ))
        .unwrap();
        let groups = parse_proxy_groups(&doc);
        assert_eq!(groups.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(), ["Proxy"]);
        let global = synthesize_global_group(&doc, &groups).unwrap();
        assert!(!global.proxies.iter().any(|name| name == PROBE_GROUP));

        let runtime = runtime_catalog(&serde_json::json!({
            "proxies": {
                "GLOBAL": {"type": "Selector", "all": ["Proxy", PROBE_GROUP, "HK", "DIRECT"], "now": "Proxy"},
                "Proxy": {"type": "Selector", "all": ["HK"], "now": "HK"},
                PROBE_GROUP: {"type": "Selector", "all": ["HK", "Proxy"], "now": "HK", "hidden": true},
                "HK": {"type": "Shadowsocks"}
            }
        }))
        .unwrap();
        assert!(!runtime.members.contains_key(PROBE_GROUP));
        assert!(!runtime.now.contains_key(PROBE_GROUP));
        assert_eq!(runtime.members["GLOBAL"], ["Proxy", "HK", "DIRECT"]);
        let online = resolved_groups_with_global(&doc, &runtime);
        assert!(online.iter().all(|group| group.name != PROBE_GROUP));
    }

    #[test]
    fn all_billow_probe_prefix_groups_are_hidden_everywhere() {
        assert_eq!(probe_group_name(0), "BILLOW-PROBE");
        assert_eq!(probe_group_name(1), "BILLOW-PROBE-2");
        assert_eq!(probe_group_name(2), "BILLOW-PROBE-3");
        assert_eq!(probe_listener_name(0), "billow-probe");
        assert_eq!(probe_listener_name(1), "billow-probe-2");
        assert_eq!(probe_listener_name(2), "billow-probe-3");
        assert!(is_probe_group("BILLOW-PROBE"));
        assert!(is_probe_group("BILLOW-PROBE-2"));
        assert!(is_probe_group("BILLOW-PROBE-3"));
        assert!(is_probe_group("BILLOW-PROBE-extra"));
        assert!(!is_probe_group("Proxy"));
        assert!(is_probe_listener("billow-probe"));
        assert!(is_probe_listener("billow-probe-3"));
        assert!(!is_probe_listener("mixed-in"));

        let doc: Value = serde_yaml::from_str(
            r#"
proxies:
  - {name: HK, type: ss, server: 1.1.1.1, port: 443, cipher: aes-128-gcm, password: p}
proxy-groups:
  - {name: Proxy, type: select, proxies: [HK, BILLOW-PROBE-2]}
  - {name: BILLOW-PROBE, type: select, hidden: true, proxies: [HK]}
  - {name: BILLOW-PROBE-2, type: select, hidden: true, proxies: [HK]}
  - {name: BILLOW-PROBE-3, type: select, hidden: true, proxies: [HK]}
"#,
        )
        .unwrap();
        let groups = parse_proxy_groups(&doc);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].name, "Proxy");
        assert_eq!(groups[0].proxies, ["HK"]);
        let types = proxy_types(&doc);
        assert!(!types.contains_key("BILLOW-PROBE"));
        assert!(!types.contains_key("BILLOW-PROBE-2"));
        assert!(!types.contains_key("BILLOW-PROBE-3"));
        let global = synthesize_global_group(&doc, &groups).unwrap();
        assert!(global.proxies.iter().all(|name| !is_probe_group(name)));

        let runtime = runtime_catalog(&serde_json::json!({
            "proxies": {
                "GLOBAL": {"type": "Selector", "all": ["Proxy", "BILLOW-PROBE", "BILLOW-PROBE-2", "BILLOW-PROBE-3", "HK"], "now": "Proxy"},
                "Proxy": {"type": "Selector", "all": ["HK", "BILLOW-PROBE-2"], "now": "HK"},
                "BILLOW-PROBE": {"type": "Selector", "all": ["HK"], "now": "HK"},
                "BILLOW-PROBE-2": {"type": "Selector", "all": ["HK"], "now": "HK"},
                "BILLOW-PROBE-3": {"type": "Selector", "all": ["HK"], "now": "HK"},
                "HK": {"type": "Shadowsocks"}
            }
        }))
        .unwrap();
        assert!(runtime.members.keys().all(|k| !is_probe_group(k)));
        assert!(runtime.now.keys().all(|k| !is_probe_group(k)));
        assert_eq!(runtime.members["GLOBAL"], ["Proxy", "HK"]);
        assert_eq!(runtime.members["Proxy"], ["HK"]);
    }

    #[test]
    fn probe_provider_references_prefer_exact_tags_and_reject_ambiguous_fallbacks() {
        let names = |fields: &str| {
            let yaml = format!(
                "proxy-providers:\n  airport: {{type: http}}\n  extra: {{type: file}}\n\
                 proxy-groups:\n  - {{type: select, {fields}}}\n"
            );
            probe_provider_names(&serde_yaml::from_str(&yaml).unwrap())
        };
        assert_eq!(names("name: Main, Use: [airport]").unwrap(), ["airport"]);
        assert_eq!(
            names("Name: Main, USE: [airport], Use: [airport]").unwrap(),
            ["airport"]
        );
        assert_eq!(
            names("name: Main, Use: [extra], use: [airport]").unwrap(),
            ["airport"]
        );
        assert_eq!(
            names("Name: BILLOW-PROBE, name: Main, Use: [extra]").unwrap(),
            ["extra"]
        );
        assert!(
            names("Name: BILLOW-PROBE-2, Include-All: true")
                .unwrap()
                .is_empty()
        );
        assert!(
            names("name: Main, Use: [extra], USE: [airport]")
                .unwrap_err()
                .contains("use")
        );
        for field in ["Include-All-Providers", "Include-All"] {
            let exact = field.to_ascii_lowercase();
            let upper = field.to_ascii_uppercase();
            assert_eq!(
                names(&format!("name: Main, {field}: true")).unwrap(),
                ["airport", "extra"]
            );
            assert_eq!(
                names(&format!("name: Main, {field}: 1")).unwrap(),
                ["airport", "extra"]
            );
            assert_eq!(
                names(&format!(
                    "name: Main, {field}: true, {exact}: false, Use: [extra]"
                ))
                .unwrap(),
                ["extra"]
            );
            assert!(names(&format!("name: Main, {field}: false, {upper}: true")).is_err());
        }
    }

    #[test]
    fn probe_provider_references_follow_mihomo_weak_types_and_literal_names() {
        let names = |fields: &str| {
            let yaml = format!(
                "proxy-providers:\n  ' airport ': {{}}\n  Airport: {{}}\n  '': {{}}\n  123: {{}}\n  '-4': {{}}\n  '18446744073709551615': {{}}\n  '1.25E+01': {{}}\n  '5E-03': {{}}\n\
                 proxy-groups:\n  - {{name: Main, type: select, {fields}}}\n"
            );
            probe_provider_names(&serde_yaml::from_str(&yaml).unwrap())
        };
        assert_eq!(
            names("Use: [' airport ', null, 123, -4, 18446744073709551615, 12.5, 0.005]").unwrap(),
            [
                " airport ",
                "",
                "123",
                "-4",
                "18446744073709551615",
                "1.25E+01",
                "5E-03"
            ]
        );
        assert!(names("use: [airport, ' Airport ']").unwrap().is_empty());
        assert!(names("use: null, include-all: 0").unwrap().is_empty());
        assert_eq!(names("include-all-providers: -1").unwrap().len(), 8);
        assert_eq!(names("include-all: 18446744073709551615").unwrap().len(), 8);
        for invalid in [
            "use: 123",
            "use: [Airport, true]",
            "use: [{}], include-all: true",
            "use: [[123]]",
            "include-all: 'true'",
            "include-all-providers: 1.0",
        ] {
            assert!(names(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn probe_group_include_all_does_not_pull_unused_providers_into_readiness_wait() {
        let yaml = format!(
            "proxy-providers:\n  airport: {{type: http, url: 'https://example.com/a.yaml'}}\n  unused: {{type: http, url: 'https://example.com/u.yaml'}}\nproxy-groups:\n  - {{name: Main, type: select, use: [airport]}}\n  - {{name: {PROBE_GROUP}, type: select, hidden: true, include-all: true}}\n"
        );
        assert_eq!(proxy_provider_names(&yaml), ["airport"]);

        let real_include_all = "proxy-providers:\n  airport: {type: http, url: 'https://example.com/a.yaml'}\n  extra: {type: http, url: 'https://example.com/e.yaml'}\nproxy-groups:\n  - {name: All, type: select, include-all: true}\n";
        assert_eq!(proxy_provider_names(real_include_all), ["airport", "extra"]);
    }

    #[test]
    fn node_detail_strips_clash_extensions_marks_secrets_and_builds_share_uri() {
        let yaml = r#"
proxies:
  - name: "Tokyo Reality"
    type: vless
    server: jp.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: www.microsoft.com
    client-fingerprint: chrome
    skip-cert-verify: true
    network: tcp
    tfo: true
    mptcp: true
    smux:
      enabled: true
    interface-name: eth0
    routing-mark: 123
    ip-version: dual
    dialer-proxy: Transit
    reality-opts:
      public-key: pubkey-secret-value
      short-id: 0123abcd
"#;
        let detail = resolve_node_detail("Tokyo Reality", Some(yaml), None, None).unwrap();
        assert_eq!(detail.source, NodeDetailSource::Profile);
        assert_eq!(detail.protocol, "vless");
        assert_eq!(detail.server.as_deref(), Some("jp.example.com"));
        assert_eq!(detail.port, Some(443));
        assert_eq!(detail.transport.as_deref(), Some("tcp"));
        assert_eq!(detail.tls, Some(true));
        assert_eq!(detail.sni.as_deref(), Some("www.microsoft.com"));
        assert_eq!(detail.udp, Some(true));
        assert_eq!(detail.dialer_proxy.as_deref(), Some("Transit"));
        assert_eq!(detail.insecure, [INSECURE_CERT]);
        assert!(detail.has_sensitive_fields);
        assert!(detail.fields.iter().any(|f| f.key == "uuid" && f.sensitive));
        assert!(detail.fields.iter().any(|f| f.key == "reality-opts.public-key" && f.sensitive));
        assert!(detail.fields.iter().any(|f| f.key == "reality-opts.short-id" && f.sensitive));
        assert!(detail.fields.iter().any(|f| f.key == "server" && !f.sensitive));
        assert!(detail.share_unsupported_reason.is_none());
        let uri = detail.share_uri.as_deref().expect("share URI must be generated");
        assert!(uri.starts_with("vless://11111111-2222-3333-4444-555555555555@jp.example.com:443?"), "{uri}");
        assert!(uri.contains("security=reality"), "{uri}");
        assert!(uri.contains("pbk=pubkey-secret-value"), "{uri}");
        assert!(detail.stripped_keys.contains(&"tfo".to_string()));
        assert!(detail.stripped_keys.contains(&"dialer-proxy".to_string()));
        assert!(detail.stripped_keys.contains(&"smux".to_string()));
        assert!(detail.raw_yaml.as_deref().is_some_and(|raw| raw.contains("jp.example.com")));
    }

    #[test]
    fn node_detail_reports_explicit_reason_for_unsupported_protocol_and_keeps_fields() {
        let yaml = r#"
proxies:
  - name: WG Office
    type: wireguard
    server: 198.51.100.20
    port: 51820
    ip: 10.0.0.2/32
    private-key: super-secret-private-key
    public-key: peer-public-key
    preshared-key: peer-psk
"#;
        let detail = resolve_node_detail("WG Office", Some(yaml), None, None).unwrap();
        assert_eq!(detail.source, NodeDetailSource::Profile);
        assert_eq!(detail.protocol, "wireguard");
        assert_eq!(detail.server.as_deref(), Some("198.51.100.20"));
        assert_eq!(detail.port, Some(51820));
        assert_eq!(detail.udp, Some(true));
        assert!(detail.has_sensitive_fields);
        assert!(detail.fields.iter().any(|f| f.key == "private-key" && f.sensitive));
        assert!(detail.fields.iter().any(|f| f.key == "preshared-key" && f.sensitive));
        assert!(detail.share_uri.is_none());
        let reason = detail.share_unsupported_reason.as_deref().unwrap();
        assert!(reason.contains("wireguard"), "{reason}");
        assert!(detail.raw_yaml.is_some());
        assert!(is_sensitive_node_key("pre-shared-key"));
        assert!(is_sensitive_node_key("pre_shared_key"));

        let wg_hyphen_yaml = r#"
proxies:
  - name: WG-PSK
    type: wireguard
    server: 198.51.100.2
    port: 51820
    pre-shared-key: WG_HYPHEN_PSK_SECRET
"#;
        let wg_hyphen = resolve_node_detail("WG-PSK", Some(wg_hyphen_yaml), None, None).unwrap();
        assert!(wg_hyphen.has_sensitive_fields);
        assert!(wg_hyphen
            .fields
            .iter()
            .any(|f| f.key == "pre-shared-key" && f.sensitive));
    }

    #[test]
    fn node_detail_reads_provider_cache_and_falls_back_to_runtime_metadata() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "billow-node-detail-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(dir.join("providers")).unwrap();
        std::fs::write(
            dir.join("providers/sub.yaml"),
            r#"
proxies:
  - name: "HK 01"
    type: trojan
    server: hk.example.com
    port: 443
    password: secret-pass
    sni: hk.example.com
    tfo: true
"#,
        )
        .unwrap();
        let uri_sub = "ss://YWVzLTEyOC1nY206cGFzczEyMw==@sg.example.com:8388#SG%2001\n";
        let mihomo_url = "https://example.com/provider-uri";
        std::fs::create_dir_all(dir.join("proxies")).unwrap();
        std::fs::write(dir.join("proxies").join(md5_hex(mihomo_url)), uri_sub).unwrap();

        let effective = format!(
            r#"
proxies: []
proxy-providers:
  AirportA:
    type: http
    path: providers/sub.yaml
    override:
      additional-prefix: "[A] "
  AirportB:
    type: http
    url: "{mihomo_url}"
  InlineSet:
    type: inline
    payload:
      - name: InlineHY2
        type: hysteria2
        server: hy2.example.com
        port: 8443
        password: hy2-password
        udp: true
        tls: true
"#
        );

        let from_yaml_cache =
            resolve_node_detail("[A] HK 01", Some(&effective), Some(&dir), None).unwrap();
        assert_eq!(from_yaml_cache.source, NodeDetailSource::ProviderCache);
        assert_eq!(from_yaml_cache.provider.as_deref(), Some("AirportA"));
        assert_eq!(from_yaml_cache.name, "[A] HK 01");
        assert!(from_yaml_cache.share_uri.as_deref().is_some_and(|u| u.starts_with("trojan://secret-pass@hk.example.com:443")));

        let from_md5_cache =
            resolve_node_detail("SG 01", Some(&effective), Some(&dir), None).unwrap();
        assert_eq!(from_md5_cache.source, NodeDetailSource::ProviderCache);
        assert_eq!(from_md5_cache.provider.as_deref(), Some("AirportB"));
        assert!(from_md5_cache.share_uri.as_deref().is_some_and(|u| u.starts_with("ss://")));

        let from_inline =
            resolve_node_detail("InlineHY2", Some(&effective), Some(&dir), None).unwrap();
        assert_eq!(from_inline.source, NodeDetailSource::ProviderCache);
        assert_eq!(from_inline.provider.as_deref(), Some("InlineSet"));
        assert!(from_inline.share_uri.as_deref().is_some_and(|u| u.starts_with("hysteria2://")));

        // Runtime-only fallback when cache is missing.
        let providers = providers_from_reader(
            br#"{"providers":{"RemoteOnly":{"proxies":[{"name":"Uncached 01","type":"VLESS","udp":true,"dialer-proxy":"Transit"}]}}}"#
                .as_slice(),
        )
        .unwrap();
        let mut runtime = RuntimeCatalog::default();
        runtime.set_provider_catalog(&providers);
        let fallback =
            resolve_node_detail("Uncached 01", Some(&effective), Some(&dir), Some(&runtime))
                .unwrap();
        assert_eq!(fallback.source, NodeDetailSource::RuntimeOnly);
        assert_eq!(fallback.protocol, "VLESS");
        assert_eq!(fallback.provider.as_deref(), Some("RemoteOnly"));
        assert_eq!(fallback.dialer_proxy.as_deref(), Some("Transit"));
        assert_eq!(fallback.udp, Some(true));
        assert!(fallback.share_uri.is_none());
        assert!(fallback.share_unsupported_reason.is_some());

        // Missing or probe group names are rejected.
        assert!(resolve_node_detail("NoSuchNode", Some(&effective), Some(&dir), Some(&runtime)).is_err());
        assert!(resolve_node_detail("BILLOW-PROBE-2", Some(&effective), Some(&dir), Some(&runtime)).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tcping_http_fallback_per_group_url_and_concurrency_work_online_and_offline() {
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        // Start a real loopback TCP listener to measure TCPing RTT against.
        let tcp_server = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_port = tcp_server.local_addr().unwrap().port();
        let tcp_handle = std::thread::spawn(move || {
            for _ in 0..4 {
                if let Ok((stream, _)) = tcp_server.accept() {
                    drop(stream);
                }
            }
        });

        let yaml = format!(
            "proxies:\n  - name: NodeA\n    type: ss\n    server: 127.0.0.1\n    port: {tcp_port}\n  - name: NodeB\n    type: ss\n    server: 127.0.0.1\n    port: {tcp_port}\n  - name: ClosedNode\n    type: ss\n    server: 127.0.0.1\n    port: 1\nproxy-providers:\n  InlineSet:\n    type: inline\n    payload:\n      - name: InlineNode\n        type: vless\n        server: 127.0.0.1\n        port: {tcp_port}\n"
        );
        let mut catalog = RuntimeCatalog::default();
        catalog.now.insert("AutoGroup".into(), "NodeA".into());
        let extracted = extract_tcp_targets(
            &[
                "NodeA".into(),
                "InlineNode".into(),
                "AutoGroup".into(),
                "DIRECT".into(),
            ],
            Some(&yaml),
            None,
            Some(&catalog),
        );
        assert_eq!(extracted.get("NodeA"), Some(&("127.0.0.1".into(), tcp_port)));
        assert_eq!(extracted.get("InlineNode"), Some(&("127.0.0.1".into(), tcp_port)));
        assert_eq!(extracted.get("AutoGroup"), Some(&("127.0.0.1".into(), tcp_port)));
        assert!(!extracted.contains_key("DIRECT"));

        // 1) Pure offline TCPing mode (no controller endpoint needed).
        let mut tcping_events = Vec::new();
        let tcping_opts = DelayProbeOptions {
            mode: NodeTestMode::Tcping,
            concurrency: 2,
            timeout_ms: 1500,
            url_override: None,
            node_urls: BTreeMap::new(),
            tcp_targets: extracted.clone(),
        };
        let offline_res = fetch_provider_delays_with_options(
            None,
            &["NodeA".into(), "InlineNode".into()],
            &catalog,
            &tcping_opts,
            None,
            &mut |name, delay, failed, kind| {
                tcping_events.push((name.to_string(), delay, failed, kind));
            },
        )
        .unwrap();
        assert_eq!(offline_res.len(), 2);
        assert!(offline_res.iter().all(|r| r.delay_ms.is_some() && r.delay_kind == Some(DelayKind::Tcping)));
        assert!(tcping_events.iter().all(|(_, d, f, k)| d.is_some() && !f && *k == Some(DelayKind::Tcping)));

        // 2) HTTP-with-TCPing-fallback + per-group URL + concurrency limit.
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let seen_urls = Arc::new(Mutex::new(Vec::<String>::new()));
        let active_c = Arc::clone(&active);
        let max_active_c = Arc::clone(&max_active);
        let seen_urls_c = Arc::clone(&seen_urls);

        let http_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let http_thread = std::thread::spawn(move || {
            use std::io::{Read as _, Write as _};
            let mut handles = Vec::new();
            // NodeA once; NodeB twice, because TCPing waits for the retest.
            for _ in 0..3 {
                let (mut stream, _) = http_listener.accept().unwrap();
                let active_c = Arc::clone(&active_c);
                let max_active_c = Arc::clone(&max_active_c);
                let seen_urls_c = Arc::clone(&seen_urls_c);
                handles.push(std::thread::spawn(move || {
                    let cur = active_c.fetch_add(1, Ordering::SeqCst) + 1;
                    max_active_c.fetch_max(cur, Ordering::SeqCst);
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let first_line = req.lines().next().unwrap_or_default().to_string();
                    seen_urls_c.lock().unwrap().push(first_line.clone());
                    std::thread::sleep(Duration::from_millis(30));
                    let resp = if first_line.contains("/NodeA/") {
                        http_response("200 OK", r#"{"delay":55}"#)
                    } else {
                        http_response("504 Gateway Timeout", r#"{"message":"timeout"}"#)
                    };
                    let _ = stream.write_all(resp.as_bytes());
                    active_c.fetch_sub(1, Ordering::SeqCst);
                }));
            }
            for h in handles {
                let _ = h.join();
            }
        });

        let endpoint = ControllerEndpoint {
            host: "127.0.0.1".into(),
            port: http_port,
            secret: String::new(),
        };
        let mut node_urls = BTreeMap::new();
        node_urls.insert("NodeB".into(), "https://ai.example/check".into());
        let mut fallback_targets = BTreeMap::new();
        fallback_targets.insert("NodeA".into(), ("127.0.0.1".into(), tcp_port));
        fallback_targets.insert("NodeB".into(), ("127.0.0.1".into(), tcp_port));
        let fallback_opts = DelayProbeOptions {
            mode: NodeTestMode::HttpFallbackTcping,
            concurrency: 1,
            timeout_ms: 1500,
            url_override: Some("https://group.example/204".into()),
            node_urls,
            tcp_targets: fallback_targets,
        };
        let fallback_res = fetch_provider_delays_with_options(
            Some(&endpoint),
            &["NodeA".into(), "NodeB".into()],
            &catalog,
            &fallback_opts,
            None,
            &mut |_, _, _, _| {},
        )
        .unwrap();
        http_thread.join().unwrap();
        // Close any leftover accepts cleanly.
        let _ = std::net::TcpStream::connect(("127.0.0.1", tcp_port));
        let _ = tcp_handle.join();

        assert_eq!(max_active.load(Ordering::SeqCst), 1, "concurrency=1 must serialize probes");
        let res_a = fallback_res.iter().find(|r| r.name == "NodeA").unwrap();
        let res_b = fallback_res.iter().find(|r| r.name == "NodeB").unwrap();
        assert_eq!(res_a.delay_ms, Some(55));
        assert_eq!(res_a.delay_kind, Some(DelayKind::Http));
        assert!(res_b.delay_ms.is_some());
        assert_eq!(res_b.delay_kind, Some(DelayKind::Tcping));

        let seen = seen_urls.lock().unwrap();
        assert!(seen.iter().any(|line| line.contains("group.example")));
        assert!(seen.iter().any(|line| line.contains("ai.example")));
    }

    #[test]
    fn billow_controller_circuit_break_and_diagnostics_support_rust_and_degrade_on_mihomo() {
        use std::io::{BufRead, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let recorded = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
        let rec_clone = recorded.clone();

        let server = std::thread::spawn(move || {
            for idx in 0..7 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let mut auth = String::new();
                let mut content_len: usize = 0;
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                    let lower = h.to_ascii_lowercase();
                    if lower.starts_with("authorization:") {
                        auth = h.trim().to_string();
                    } else if let Some(len) = lower.strip_prefix("content-length:") {
                        content_len = len.trim().parse().unwrap_or(0);
                    }
                }
                if content_len > 0 {
                    let mut buf = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut buf);
                }
                rec_clone
                    .lock()
                    .unwrap()
                    .push((req_line.trim().to_string(), auth));

                let (status, body) = match idx {
                    0 => (
                        "200 OK",
                        r#"{"circuitBreaker":{"id":"group:AI","group":"AI","reason":"drift","createdAtMs":100},"closedConnections":2,"circuitBreakers":[{"id":"group:AI","group":"AI","reason":"drift","createdAtMs":100}]}"#,
                    ),
                    1 => (
                        "200 OK",
                        r#"{"circuitBreakers":[{"id":"group:AI","group":"AI","reason":"drift","createdAtMs":100}]}"#,
                    ),
                    2 => (
                        "200 OK",
                        r#"{"removed":1,"circuitBreakers":[]}"#,
                    ),
                    3 => (
                        "200 OK",
                        r#"{"events":[],"total":0,"capacity":512,"circuitBreakers":[]}"#,
                    ),
                    4 => (
                        "200 OK",
                        r#"{"trees":[],"total_trees":0,"total_nodes":0,"truncated":false}"#,
                    ),
                    // Simulate Mihomo 404 for circuit-break & diagnostics
                    5 => ("404 Not Found", r#"{"message":"not found"}"#),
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
            secret: "top-secret".into(),
        };

        // 0: POST /billow/circuit-break
        let tripped = trip_circuit_breaker(
            &endpoint,
            &CircuitBreakRequest {
                id: Some("group:AI".into()),
                group: Some("AI".into()),
                reason: Some("drift".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(tripped.supported);
        assert_eq!(tripped.closed_connections, 2);
        assert_eq!(tripped.circuit_breakers.len(), 1);
        assert_eq!(tripped.circuit_breaker.unwrap().id, "group:AI");

        // 1: GET /billow/circuit-break
        let listed = fetch_circuit_breakers(&endpoint).unwrap();
        assert!(listed.supported);
        assert_eq!(listed.circuit_breakers.len(), 1);

        // 2: DELETE /billow/circuit-break/group%3AAI
        let cleared = clear_circuit_breaker(&endpoint, Some("group:AI"), None, None, None).unwrap();
        assert!(cleared.supported);
        assert_eq!(cleared.removed, 1);
        assert!(cleared.circuit_breakers.is_empty());

        // 3: GET /billow/diagnostics/connections
        let diag = fetch_billow_diagnostics_json(
            &endpoint,
            &[("code".into(), "exit_guard_blocked".into())],
        )
        .unwrap();
        assert!(matches!(diag, BillowEndpointResponse::Ok(_)));

        // 4: GET /billow/process-tree
        let tree = fetch_billow_process_tree_json(&endpoint, Some("cli"), true).unwrap();
        assert!(matches!(tree, BillowEndpointResponse::Ok(_)));

        // 5: Mihomo 404 on POST /billow/circuit-break -> graceful unsupported
        let mihomo_cb = trip_circuit_breaker(
            &endpoint,
            &CircuitBreakRequest {
                group: Some("AI".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!mihomo_cb.supported);
        assert_eq!(mihomo_cb.unsupported_reason.as_deref(), Some(KERNEL_UNSUPPORTED_REASON));

        // 6: Mihomo 404 on GET /billow/process-tree -> graceful unsupported
        let mihomo_tree = fetch_billow_process_tree_json(&endpoint, None, false).unwrap();
        assert_eq!(
            mihomo_tree,
            BillowEndpointResponse::Unsupported(KERNEL_UNSUPPORTED_REASON.to_string())
        );

        server.join().unwrap();
        let reqs = recorded.lock().unwrap();
        assert_eq!(reqs.len(), 7);
        assert!(reqs.iter().all(|(_, auth)| auth == "Authorization: Bearer top-secret"));
        assert!(reqs[2].0.starts_with("DELETE /billow/circuit-break/group%3AAI "));
        assert!(reqs[3].0.contains("/billow/diagnostics/connections?code=exit_guard_blocked"));
        assert!(reqs[4].0.contains("/billow/process-tree?filter=cli&onlyWithConnections=true"));
    }
}
