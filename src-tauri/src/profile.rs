use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::Future;
use std::hash::{BuildHasher, RandomState};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_yaml::Value;

use crate::age_key;
use crate::custom_nodes::{
    self, CUSTOM_PROFILE_ID, CUSTOM_PROFILE_NAME, CustomNode, CustomNodeWarning, CustomNodesState,
    DialerTarget, LANDING_PRESETS, LandingPresetInfo, LandingRule, LandingRuleKind,
    ParseItemError, ParseNodesResult, SimpleProxyForm,
};
use crate::diagnostics::{self, ConnectionView, LogView, TrafficCadence, TrafficRate, TrafficTotals};
use crate::engine::{Engine, EngineIdentity};
use crate::nodes::{
    self, ControllerEndpoint, KERNEL_DOWN, NEED_PROFILE, NO_MATCH, NO_NODES, NOT_MANUAL, NodeDelay,
    NodeGroupView, ParsedGroup, SELECT_FAILED,
};
use crate::override_library::{
    self, ChainApplyOptions, OverrideItem, OverrideItemView, OverrideLibraryState,
    OverrideRefreshRequest, OverrideSourceKind, OverrideStepTrace, RemoteTextSource,
    SaveOverrideItemInput,
};
use crate::snapshots::{
    self, SnapshotDiffView, SnapshotMeta, SnapshotPayload, SnapshotScope, SnapshotStore,
    SnapshotTrigger,
};
use crate::takeover::{
    self, ClientPlatform, PlatformRelease, ProxyEndpoint, SystemProxy, TunGrant, VpnGrant,
};
use crate::visual_rules::{
    self, VisualRule, VisualRuleWarning, VisualRulesPreview, VisualRulesState,
};

const BODY_LIMIT: u64 = 2_000_000;

fn content_error() -> String {
    crate::i18n::tr(crate::i18n::Key::ContentError).to_string()
}

fn override_error() -> String {
    crate::i18n::tr(crate::i18n::Key::OverrideError).to_string()
}

fn fetch_error() -> String {
    crate::i18n::tr(crate::i18n::Key::FetchError).to_string()
}

fn kernel_error() -> String {
    crate::i18n::tr(crate::i18n::Key::KernelError).to_string()
}

fn missing_kernel() -> String {
    crate::i18n::tr(crate::i18n::Key::MissingKernel).to_string()
}

fn link_error() -> String {
    crate::i18n::tr(crate::i18n::Key::LinkError).to_string()
}

fn one_link_error() -> String {
    crate::i18n::tr(crate::i18n::Key::OneLinkError).to_string()
}

fn url_error() -> String {
    crate::i18n::tr(crate::i18n::Key::UrlError).to_string()
}

fn duplicate_error() -> String {
    crate::i18n::tr(crate::i18n::Key::DuplicateError).to_string()
}

fn missing_profile() -> String {
    crate::i18n::tr(crate::i18n::Key::MissingProfile).to_string()
}

#[cfg_attr(not(test), allow(dead_code))]
fn persist_error() -> String {
    crate::i18n::tr(crate::i18n::Key::PersistError).to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileKind {
    Subscription,
    Local,
}

impl ProfileKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Subscription => "subscription",
            Self::Local => "local",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Usage {
    used: Option<u64>,
    total: Option<u64>,
    expire: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Profile {
    id: String,
    name: String,
    kind: ProfileKind,
    source: String,
    user_agent: String,
    content: String,
    override_text: String,
    /// Override included in the last successful apply. Editor text can be newer.
    applied_override: String,
    /// Ordered non-global override library item IDs bound to this profile (R1).
    override_ids: Vec<String>,
    override_error: Option<String>,
    failure: Option<String>,
    last_success_ms: Option<u64>,
    usage: Option<Usage>,
    selected: BTreeMap<String, String>,
    /// Nodes fixed on `url-test` / `fallback` groups, replayed after each reload.
    /// Kept apart from `selected` so auto-group member order is never rewritten.
    fixed: BTreeMap<String, String>,
    interval_hours: u32,
    /// age X25519 identities, one per line, for subscriptions published encrypted.
    age_key: String,
    updated_ms: Option<u64>,
    proxy_count: usize,
    refresh_revision: u64,
    node_metadata: OnceLock<Option<NodeMetadata>>,
    /// Test every node in the background after a successful update (R6).
    auto_test: bool,
    /// Hide nodes whose automatic tests timed out `hide_threshold` times in a row (R6).
    auto_hide_timeouts: bool,
    hide_threshold: u8,
    /// Consecutive automatic-test timeouts per node; only automatic tests write it.
    timeout_streaks: BTreeMap<String, u8>,
}

/// Default and bounds of the consecutive-timeout hide threshold (R6).
pub const DEFAULT_HIDE_THRESHOLD: u8 = 3;
const MIN_HIDE_THRESHOLD: u8 = 1;
const MAX_HIDE_THRESHOLD: u8 = 10;
/// Upper bound on stored streak entries per profile, so a churning provider
/// cannot grow `profiles.json` without limit.
const MAX_TIMEOUT_STREAKS: usize = 5000;

fn default_hide_threshold() -> u8 {
    DEFAULT_HIDE_THRESHOLD
}

fn clamp_hide_threshold(value: u8) -> u8 {
    value.clamp(MIN_HIDE_THRESHOLD, MAX_HIDE_THRESHOLD)
}

fn clean_timeout_streaks(raw: BTreeMap<String, u8>) -> BTreeMap<String, u8> {
    raw.into_iter()
        .filter(|(name, streak)| !name.is_empty() && *streak > 0)
        .take(MAX_TIMEOUT_STREAKS)
        .collect()
}

/// Cache only display metadata, not the full YAML tree or subscription credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NodeMetadata {
    groups: Vec<ParsedGroup>,
    global_group: Option<ParsedGroup>,
    types: BTreeMap<String, nodes::ProxyInfo>,
    config: ConfigValues,
    // Count exact key collisions with current global Hosts without retaining
    // subscription host names or exposing individual hashes over IPC.
    host_keys: BTreeSet<[u8; 32]>,
}

impl NodeMetadata {
    fn host_key(name: &str) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest(name.as_bytes()).into()
    }

    fn config_with_hosts(&self, dns: &DnsSettings) -> ConfigValues {
        let mut config = self.config.clone();
        if dns.use_hosts && !self.host_keys.is_empty() {
            config.dns_impact.overlapping_hosts = dns.hosts.keys()
                .filter(|name| self.host_keys.contains(&Self::host_key(name)))
                .count();
        }
        config
    }

    fn from_value(value: &Value) -> Self {
        let flag = |name: &str| mapping_get(value, name).and_then(Value::as_bool);
        let groups = nodes::parse_proxy_groups(value);
        let global_group = nodes::synthesize_global_group(value, &groups);
        Self {
            groups,
            global_group,
            types: nodes::proxy_infos(value),
            host_keys: mapping_get(value, "hosts").and_then(Value::as_mapping)
                .into_iter().flat_map(|map| map.keys()).filter_map(Value::as_str)
                .map(Self::host_key).collect(),
            config: ConfigValues {
                dns_impact: DnsImpact::from_document(value),
                mixed_port: read_i64(value, "mixed-port").or_else(|| read_i64(value, "port")),
                allow_lan: flag("allow-lan"), ipv6: flag("ipv6"),
                log_level: read_string(value, "log-level"),
                unified_delay: flag("unified-delay"), tcp_concurrent: flag("tcp-concurrent"),
                find_process_mode: read_string(value, "find-process-mode"),
                keep_alive_interval: read_i64(value, "keep-alive-interval"),
                disable_keep_alive: flag("disable-keep-alive"),
                socks_port: read_i64(value, "socks-port"),
                http_port: read_i64(value, "port"),
                redir_port: read_i64(value, "redir-port"),
                tproxy_port: read_i64(value, "tproxy-port"),
                interface_name: read_string(value, "interface-name"),
                routing_mark: read_i64(value, "routing-mark"),
                sniffer: mapping_get(value, "sniffer").and_then(|s| mapping_get(s, "enable")).and_then(Value::as_bool),
                sniff_http_ports: sniff_config_ports(value, "HTTP"),
                sniff_tls_ports: sniff_config_ports(value, "TLS"),
                sniff_quic_ports: sniff_config_ports(value, "QUIC"),
                sniff_force_domain: mapping_get(value, "sniffer").and_then(|s| yaml_strings(mapping_get(s, "force-domain"))),
                sniff_skip_domain: mapping_get(value, "sniffer").and_then(|s| yaml_strings(mapping_get(s, "skip-domain"))),
                sniff_override_destination: mapping_get(value, "sniffer")
                    .and_then(|s| mapping_get(s, "override-destination"))
                    .and_then(Value::as_bool),
                tun_route_address: tun_config_prefixes(value, "route-address"),
                tun_route_exclude_address: tun_config_prefixes(value, "route-exclude-address"),
            },
        }
    }
}

impl Profile {
    fn node_metadata_with(&self, library: &OverrideLibraryState) -> Option<&NodeMetadata> {
        self.node_metadata.get_or_init(|| {
            let value = document_value_with(self, library)?;
            Some(NodeMetadata::from_value(&value))
        }).as_ref()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GeoUrls {
    pub geoip: String,
    pub mmdb: String,
    pub geosite: String,
    pub asn: String,
}

fn clean_http_url(raw: &str) -> String {
    let trimmed: String = raw
        .trim()
        .chars()
        .filter(|ch| !ch.is_control() && !ch.is_whitespace())
        .take(1000)
        .collect();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed
    } else {
        String::new()
    }
}

impl GeoUrls {
    pub fn normalized(mut self) -> Self {
        self.geoip = clean_http_url(&self.geoip);
        self.mmdb = clean_http_url(&self.mmdb);
        self.geosite = clean_http_url(&self.geosite);
        self.asn = clean_http_url(&self.asn);
        self
    }

    pub fn get(&self, key: &str) -> &str {
        match key {
            "geoip" => &self.geoip,
            "mmdb" => &self.mmdb,
            "geosite" => &self.geosite,
            "asn" => &self.asn,
            _ => "",
        }
    }

    pub fn has_any(&self) -> bool {
        !self.geoip.is_empty()
            || !self.mmdb.is_empty()
            || !self.geosite.is_empty()
            || !self.asn.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct KernelSettings {
    /// Start the kernel and connect automatically when Billow opens, guarded against crash loops.
    #[serde(default)]
    pub auto_connect: bool,
    /// None preserves the default: switch existing sessions to the new route.
    #[serde(default)]
    pub close_connections_on_switch: Option<bool>,
    #[serde(default)]
    pub subscription_user_agent: String,
    #[serde(default)]
    pub mixed_port: Option<u16>,
    #[serde(default)]
    pub allow_lan: Option<bool>,
    #[serde(default)]
    pub ipv6: Option<bool>,
    #[serde(default)]
    pub log_level: Option<String>,
    #[serde(default)]
    pub unified_delay: Option<bool>,
    #[serde(default)]
    pub tcp_concurrent: Option<bool>,
    #[serde(default)]
    pub find_process_mode: Option<String>,
    #[serde(default)]
    pub test_url: String,
    #[serde(default)]
    pub test_timeout_ms: u64,
    /// Domain sniffing; `None` follows the profile.
    #[serde(default)]
    pub sniffer: Option<bool>,
    /// TCP keep-alive interval in seconds; `Some(0)` turns keep-alive off, `None` follows the profile.
    #[serde(default)]
    pub keep_alive_interval: Option<u32>,
    /// Inbound `user:pass` pairs for LAN clients. Loopback is always exempt so local apps keep working.
    #[serde(default)]
    pub lan_auth: Vec<String>,
    /// Source ranges allowed to use the inbound ports; empty keeps the profile's list.
    #[serde(default)]
    pub lan_allowed_ips: Vec<String>,
    /// System proxy host, mode (`manual` / `pac`), PAC script and bypass list.
    #[serde(default)]
    pub system_proxy: takeover::SystemProxySettings,
    /// When on, the app's `dns` block replaces the profile's.
    #[serde(default)]
    pub dns_override: bool,
    /// One-time precondition from the preview. Never persist it with the settings.
    #[serde(default, skip_serializing)]
    pub dns_impact_guard: Option<String>,
    #[serde(default)]
    pub dns: DnsSettings,
    #[serde(default)]
    pub tun: TunSettings,
    /// GEO databases: `None` follows the profile (`false` = MMDB `db`, `true` = GeoIP `dat`).
    #[serde(default)]
    pub geodata_mode: Option<bool>,
    #[serde(default)]
    pub geodata_loader: Option<String>,
    #[serde(default)]
    pub geo_auto_update: Option<bool>,
    #[serde(default)]
    pub geo_update_interval: Option<u32>,
    /// Download source for GEO databases: `""` follows the profile's `geox-url`.
    #[serde(default)]
    pub geo_source: String,
    /// Per-database URL overrides (`geoip`, `mmdb`, `geosite`, `asn`).
    #[serde(default)]
    pub geo_urls: GeoUrls,
    /// Per-protocol sniff ports layered on the final sniffer block; `None` keeps what it has.
    #[serde(default)]
    pub sniff_ports: SniffPorts,
    #[serde(default)]
    pub sniff_force_domain: Option<Vec<String>>,
    #[serde(default)]
    pub sniff_skip_domain: Option<Vec<String>>,
    #[serde(default)]
    pub sniff_override_destination: Option<bool>,
    /// Extra inbound ports; `Some(0)` turns the listener off, `None` follows the profile.
    #[serde(default)]
    pub socks_port: Option<u16>,
    /// mihomo's `port` (HTTP-only listener).
    #[serde(default)]
    pub http_port: Option<u16>,
    #[serde(default)]
    pub redir_port: Option<u16>,
    #[serde(default)]
    pub tproxy_port: Option<u16>,
    /// Outbound interface; `Some("")` removes the profile's, `None` follows it.
    #[serde(default)]
    pub interface_name: Option<String>,
    /// Linux `routing-mark`; `Some(0)` removes the profile's.
    #[serde(default)]
    pub routing_mark: Option<u32>,
    /// Device-local: inject the hidden `BILLOW-PROBE` group and the loopback
    /// `billow-probe` listener so single nodes can be checked without touching
    /// the user's selections (R1). Never in backups or sync.
    #[serde(default, skip_serializing_if = "is_false")]
    pub node_probe: bool,
    /// Device-local: keep traffic blocked while a TUN/VPN takeover loses its
    /// kernel (R5). Never in backups or sync.
    #[serde(default, skip_serializing_if = "is_false")]
    pub kill_switch: bool,
    /// Device-local: private ranges stay reachable while the Kill Switch blocks.
    #[serde(default, skip_serializing_if = "is_false")]
    pub kill_switch_allow_lan: bool,
}

fn is_false(flag: &bool) -> bool {
    !*flag
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SniffPorts {
    pub http: Option<Vec<String>>,
    pub tls: Option<Vec<String>>,
    pub quic: Option<Vec<String>>,
}

/// `geox-url` for a named GEO source; `None` leaves the profile's own value.
pub fn geo_source_urls(source: &str) -> Option<[(&'static str, String); 4]> {
    let base = match source {
        "github" => "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest",
        "jsdelivr" => "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release",
        "testingcf" => "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release",
        _ => return None,
    };
    Some([
        ("geoip", format!("{base}/geoip.dat")),
        ("geosite", format!("{base}/geosite.dat")),
        ("mmdb", format!("{base}/geoip.metadb")),
        ("asn", format!("{base}/GeoLite2-ASN.mmdb")),
    ])
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsSettings {
    pub listen: String,
    pub enhanced_mode: String,
    pub fake_ip_range: String,
    pub fake_ip_filter_mode: String,
    pub fake_ip_filter: Vec<String>,
    pub ipv6: bool,
    pub prefer_h3: bool,
    pub cache_algorithm: String,
    pub use_hosts: bool,
    pub use_system_hosts: bool,
    pub respect_rules: bool,
    pub direct_nameserver_follow_policy: bool,
    pub default_nameserver: Vec<String>,
    pub nameserver: Vec<String>,
    pub fallback: Vec<String>,
    pub proxy_server_nameserver: Vec<String>,
    pub direct_nameserver: Vec<String>,
    pub nameserver_policy: BTreeMap<String, Vec<String>>,
    pub hosts: BTreeMap<String, Vec<String>>,
}

impl Default for DnsSettings {
    fn default() -> Self {
        let list = |items: &[&str]| items.iter().map(|item| item.to_string()).collect();
        Self {
            listen: String::new(),
            enhanced_mode: "fake-ip".to_string(),
            fake_ip_range: "198.18.0.1/16".to_string(),
            fake_ip_filter_mode: "blacklist".to_string(),
            fake_ip_filter: list(&[
                "*.lan",
                "*.local",
                "*.localdomain",
                "localhost.ptlogin2.qq.com",
                "+.msftconnecttest.com",
                "+.msftncsi.com",
                "+.stun.*.*",
                "+.stun.*.*.*",
                "time.*.com",
                "ntp.*.com",
                "+.market.xiaomi.com",
            ]),
            ipv6: false,
            prefer_h3: false,
            cache_algorithm: "lru".to_string(),
            use_hosts: true,
            use_system_hosts: true,
            respect_rules: false,
            direct_nameserver_follow_policy: false,
            default_nameserver: list(&["223.5.5.5", "119.29.29.29"]),
            nameserver: list(&["https://doh.pub/dns-query", "https://dns.alidns.com/dns-query"]),
            fallback: Vec::new(),
            proxy_server_nameserver: list(&["https://doh.pub/dns-query"]),
            direct_nameserver: Vec::new(),
            nameserver_policy: BTreeMap::new(),
            hosts: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TunSettings {
    pub stack: String,
    pub auto_route: bool,
    pub auto_detect_interface: bool,
    pub strict_route: bool,
    pub dns_hijack: Vec<String>,
    pub mtu: u32,
    pub device: String,
    /// `tun.route-address`; `None` follows the profile. Desktop only.
    pub route_address: Option<Vec<String>>,
    /// `tun.route-exclude-address`; `None` follows the profile. Desktop only.
    pub route_exclude_address: Option<Vec<String>>,
}

impl Default for TunSettings {
    fn default() -> Self {
        Self {
            // Empty leaves `stack` to the profile, then the kernel (mips since v1.19.32,
            // gvisor before), so an older kernel never receives a stack it cannot start.
            stack: String::new(),
            auto_route: true,
            auto_detect_interface: true,
            strict_route: false,
            dns_hijack: vec!["any:53".to_string(), "tcp://any:53".to_string()],
            mtu: 1500,
            device: String::new(),
            route_address: None,
            route_exclude_address: None,
        }
    }
}

fn clean_list(items: Vec<String>, limit: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let item: String = item.trim().chars().filter(|ch| !ch.is_control()).take(300).collect();
        if !item.is_empty() && !out.contains(&item) {
            out.push(item);
        }
        if out.len() >= limit {
            break;
        }
    }
    out
}

impl DnsSettings {
    fn normalized(mut self) -> Self {
        let fallback = Self::default();
        self.listen = self
            .listen
            .trim()
            .chars()
            .filter(|ch| !ch.is_control() && !ch.is_whitespace())
            .take(128)
            .collect();
        if !self.listen.is_empty() && !self.listen.contains(':') {
            self.listen.clear();
        }
        self.enhanced_mode = match self.enhanced_mode.trim().to_ascii_lowercase().as_str() {
            "redir-host" => "redir-host".to_string(),
            "normal" => "normal".to_string(),
            _ => "fake-ip".to_string(),
        };
        self.fake_ip_range = self.fake_ip_range.trim().to_string();
        if self.fake_ip_range.is_empty() || !self.fake_ip_range.contains('/') {
            self.fake_ip_range = fallback.fake_ip_range;
        }
        self.fake_ip_filter_mode = match self.fake_ip_filter_mode.trim().to_ascii_lowercase().as_str() {
            "whitelist" => "whitelist".to_string(),
            "rule" => "rule".to_string(),
            _ => "blacklist".to_string(),
        };
        self.fake_ip_filter = clean_list(self.fake_ip_filter, 500);
        self.cache_algorithm = match self.cache_algorithm.trim().to_ascii_lowercase().as_str() {
            "arc" => "arc".to_string(),
            _ => "lru".to_string(),
        };
        self.default_nameserver = clean_list(self.default_nameserver, 20);
        self.nameserver = clean_list(self.nameserver, 20);
        self.fallback = clean_list(self.fallback, 20);
        self.proxy_server_nameserver = clean_list(self.proxy_server_nameserver, 20);
        self.direct_nameserver = clean_list(self.direct_nameserver, 20);
        if self.nameserver.is_empty() {
            self.nameserver = fallback.nameserver;
        }
        if self.default_nameserver.is_empty() {
            self.default_nameserver = fallback.default_nameserver;
        }
        if self.respect_rules && self.proxy_server_nameserver.is_empty() {
            self.proxy_server_nameserver = fallback.proxy_server_nameserver;
        }
        let mut policy = BTreeMap::new();
        for (pattern, servers) in self.nameserver_policy {
            let pattern: String = pattern
                .trim()
                .chars()
                .filter(|ch| !ch.is_control())
                .take(300)
                .collect();
            let servers = clean_list(servers, 20);
            if !pattern.is_empty() && !servers.is_empty() && policy.len() < 300 {
                policy.insert(pattern, servers);
            }
        }
        self.nameserver_policy = policy;

        let mut hosts = BTreeMap::new();
        for (domain, targets) in self.hosts {
            let domain: String = domain
                .trim()
                .chars()
                .filter(|ch| !ch.is_control() && !ch.is_whitespace())
                .take(255)
                .collect();
            let targets = clean_list(targets, 16);
            if !domain.is_empty() && !targets.is_empty() && hosts.len() < 500 {
                hosts.insert(domain, targets);
            }
        }
        self.hosts = hosts;
        self
    }

    fn to_value(&self) -> Value {
        let key = |name: &str| Value::String(name.to_string());
        let strings =
            |items: &[String]| Value::Sequence(items.iter().map(|item| Value::String(item.clone())).collect());
        let mut map = serde_yaml::Mapping::new();
        map.insert(key("enable"), Value::Bool(true));
        if !self.listen.is_empty() {
            map.insert(key("listen"), Value::String(self.listen.clone()));
        }
        map.insert(key("ipv6"), Value::Bool(self.ipv6));
        map.insert(key("prefer-h3"), Value::Bool(self.prefer_h3));
        map.insert(key("cache-algorithm"), Value::String(self.cache_algorithm.clone()));
        map.insert(key("use-hosts"), Value::Bool(self.use_hosts));
        map.insert(key("use-system-hosts"), Value::Bool(self.use_system_hosts));
        map.insert(key("respect-rules"), Value::Bool(self.respect_rules));
        map.insert(
            key("direct-nameserver-follow-policy"),
            Value::Bool(self.direct_nameserver_follow_policy),
        );
        map.insert(key("enhanced-mode"), Value::String(self.enhanced_mode.clone()));
        if self.enhanced_mode == "fake-ip" {
            map.insert(key("fake-ip-range"), Value::String(self.fake_ip_range.clone()));
            map.insert(
                key("fake-ip-filter-mode"),
                Value::String(self.fake_ip_filter_mode.clone()),
            );
            map.insert(key("fake-ip-filter"), strings(&self.fake_ip_filter));
        }
        map.insert(key("default-nameserver"), strings(&self.default_nameserver));
        map.insert(key("nameserver"), strings(&self.nameserver));
        if !self.fallback.is_empty() {
            map.insert(key("fallback"), strings(&self.fallback));
        }
        if !self.proxy_server_nameserver.is_empty() {
            map.insert(key("proxy-server-nameserver"), strings(&self.proxy_server_nameserver));
        }
        if !self.direct_nameserver.is_empty() {
            map.insert(key("direct-nameserver"), strings(&self.direct_nameserver));
        }
        if !self.nameserver_policy.is_empty() {
            let mut policy = serde_yaml::Mapping::new();
            for (pattern, servers) in &self.nameserver_policy {
                let value = if servers.len() == 1 {
                    Value::String(servers[0].clone())
                } else {
                    strings(servers)
                };
                policy.insert(Value::String(pattern.clone()), value);
            }
            map.insert(key("nameserver-policy"), Value::Mapping(policy));
        }
        Value::Mapping(map)
    }
}

impl TunSettings {
    fn normalized(mut self) -> Self {
        self.stack = match self.stack.trim().to_ascii_lowercase().as_str() {
            "system" => "system".to_string(),
            "gvisor" => "gvisor".to_string(),
            "mixed" => "mixed".to_string(),
            "mips" => "mips".to_string(),
            _ => String::new(),
        };
        self.dns_hijack = clean_list(self.dns_hijack, 20);
        self.mtu = if self.mtu == 0 { 0 } else { self.mtu.clamp(576, 9000) };
        self.device = self
            .device
            .trim()
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
            .take(32)
            .collect();
        self.route_address = self.route_address.map(|items| normalize_cidrs(&items)).filter(|items| !items.is_empty());
        self.route_exclude_address =
            self.route_exclude_address.map(|items| normalize_cidrs(&items)).filter(|items| !items.is_empty());
        self
    }

    fn validate(&self) -> Result<(), String> {
        for (label, items) in [("只让这些地址走 TUN", &self.route_address), ("不走 TUN 的地址", &self.route_exclude_address)] {
            if let Some(bad) = items.as_deref().and_then(invalid_cidr) {
                return Err(format!("{label}中的「{bad}」不是有效的 IP 或网段，例如 192.168.0.0/16"));
            }
        }
        Ok(())
    }
}

/// Only aggregate counts and a change token cross the IPC boundary. Computed
/// once on the cached document after profile overrides, before global settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DnsImpact {
    pub dns_fields: usize,
    pub nameserver_count: usize,
    pub policy_entries: usize,
    pub host_entries: usize,
    pub overlapping_hosts: usize,
    pub category_hashes: BTreeMap<&'static str, String>,
    pub fingerprint: String,
    pub invalid: bool,
}

impl DnsImpact {
    // Packet tunnels and hosts without an installed CLI cannot run --check.
    // Keep these Rust-specific checks out of generic subscription decoding.
    fn valid_rust_sections(value: &Value) -> bool {
        if let Some(hosts) = mapping_get(value, "hosts").filter(|v| !v.is_null()) {
            let Some(entries) = hosts.as_mapping() else { return false };
            for (domain, targets) in entries {
                if !domain.is_string() {
                    return false;
                }
                let targets = targets.as_sequence().map_or(std::slice::from_ref(targets), Vec::as_slice);
                match targets {
                    [] => return false,
                    [single] if single.as_str().is_some_and(|s| !s.trim().is_empty()) => {}
                    list if list.iter().all(|v| v.as_str().is_some_and(|ip| ip.parse::<std::net::IpAddr>().is_ok())) => {}
                    _ => return false,
                }
            }
        }
        let Some(dns) = mapping_get(value, "dns").filter(|v| !v.is_null()) else { return true };
        let Some(fields) = dns.as_mapping() else { return false };
        let enabled = dns.get("enable").and_then(Value::as_bool) == Some(true);
        let empty = |v: &Value| v.is_null() || v.as_sequence().is_some_and(Vec::is_empty);
        if enabled && (dns.get("respect-rules").and_then(Value::as_bool) == Some(true)
            || dns.get("proxy-server-nameserver-policy").and_then(Value::as_mapping).is_some_and(|m| !m.is_empty()))
            && dns.get("proxy-server-nameserver").is_none_or(empty)
        {
            return false;
        }
        fields.iter().all(|(key, field)| match key.as_str() {
            None => false,
            Some("enable" | "ipv6" | "prefer-h3" | "use-hosts" | "use-system-hosts" |
                "respect-rules" | "fallback-lazy-query" | "direct-nameserver-follow-policy") => field.is_bool(),
            Some("ipv6-timeout" | "cache-max-size") => field.as_u64().is_some(),
            Some("fake-ip-ttl") => field.as_u64().is_some_and(|n| u32::try_from(n).is_ok()),
            Some("listen-routing-mark") => field.as_i64().is_some_and(|n| (i32::MIN as i64..=u32::MAX as i64).contains(&n)),
            Some("listen") => field.as_str().is_some_and(|s| s.parse::<std::net::SocketAddr>().is_ok()),
            Some("cache-algorithm") => !field.is_mapping() && !field.is_sequence(),
            Some("enhanced-mode") => field.as_str().is_some_and(|s|
                matches!(s.to_ascii_lowercase().as_str(), "normal" | "redir-host" | "fake-ip")),
            Some("fake-ip-filter-mode") => field.as_str().is_some_and(|s|
                matches!(s.to_ascii_lowercase().as_str(), "blacklist" | "whitelist" | "rule")),
            Some("fake-ip-range") => field.as_str().is_some_and(|s| Self::valid_prefix(s, Some(true))),
            Some("fake-ip-range6") => field.as_str().is_some_and(|s| Self::valid_prefix(s, Some(false))),
            Some("default-nameserver") if enabled => !empty(field) && Self::valid_list(field, Self::bootstrap_ip),
            Some("nameserver" | "default-nameserver") => (!enabled || !empty(field)) && Self::valid_servers(field),
            Some("fallback" | "direct-nameserver" | "proxy-server-nameserver") => Self::valid_servers(field),
            Some("nameserver-policy" | "proxy-server-nameserver-policy") => field.is_null()
                || field.as_mapping().is_some_and(|m| m.iter().all(|(key, v)| key.is_string() && Self::valid_servers(v))),
            Some("fake-ip-filter") => Self::valid_list(field, |_| true),
            Some("fallback-filter") => field.is_null() || field.as_mapping().is_some_and(|m| {
                m.iter().all(|(key, v)| match key.as_str() {
                    None => false,
                    Some("geoip") => v.is_bool(),
                    Some("geoip-code") => v.is_string(),
                    Some("ipcidr") => Self::valid_list(v, |s| Self::valid_prefix(s, None)),
                    Some("domain" | "geosite") => Self::valid_list(v, |_| true),
                    _ => true,
                })
            }),
            _ => true,
        })
    }

    fn valid_list(value: &Value, check: fn(&str) -> bool) -> bool {
        match value {
            Value::Null => true,
            Value::String(text) => check(text),
            // The Rust kernel's yaml_string converts numeric list entries.
            Value::Sequence(items) => items.iter().all(|item| match item {
                Value::Number(number) => check(&number.to_string()),
                Value::String(text) => check(text),
                _ => false,
            }),
            _ => false,
        }
    }

    fn valid_servers(value: &Value) -> bool {
        Self::valid_list(value, |s| !s.trim().is_empty())
    }

    fn bootstrap_ip(server: &str) -> bool {
        use std::net::{IpAddr, Ipv6Addr, SocketAddr};
        let raw = server.trim();
        if raw.eq_ignore_ascii_case("system") || raw.eq_ignore_ascii_case("system://")
            || raw == "dhcp://system" || raw.parse::<IpAddr>().is_ok()
        {
            return true;
        }
        let address = match raw.split_once("://") {
            Some(("udp" | "tcp" | "tls" | "http" | "https" | "quic", address)) => address,
            Some(_) => return false,
            None => raw,
        };
        let authority = address.split(['/', '#']).next().unwrap_or_default();
        authority.parse::<SocketAddr>().is_ok()
            || authority.parse::<std::net::Ipv4Addr>().is_ok()
            || authority.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
                .is_some_and(|s| s.parse::<Ipv6Addr>().is_ok())
    }

    fn valid_prefix(text: &str, ipv4: Option<bool>) -> bool {
        let Some((address, width)) = text.split_once('/') else { return false };
        let Ok(ip) = address.parse::<std::net::IpAddr>() else { return false };
        ipv4.is_none_or(|v4| v4 == ip.is_ipv4())
            && width.parse::<u8>().is_ok_and(|n| n <= if ip.is_ipv4() { 32 } else { 128 })
    }

    fn from_document(value: &Value) -> Self {
        use sha2::{Digest, Sha256};
        let mut impact = Self::default();
        let mut sections = BTreeMap::new();
        for name in ["dns", "hosts"] {
            let Some(section) = mapping_get(value, name).filter(|v| !v.is_null()) else {
                continue;
            };
            let Some(entries) = section.as_mapping() else {
                return Self { invalid: true, ..Self::default() };
            };
            if entries.is_empty() {
                continue;
            }
            if name == "dns" {
                impact.dns_fields = entries.len();
                impact.nameserver_count = match mapping_get(section, "nameserver") {
                    Some(Value::Sequence(items)) => items.len(),
                    Some(Value::String(_)) => 1,
                    _ => 0,
                };
                impact.policy_entries = mapping_get(section, "nameserver-policy")
                    .and_then(Value::as_mapping)
                    .map_or(0, |map| map.len());
            } else {
                impact.host_entries = entries.len();
            }
            sections.insert(name, section);
        }
        if !sections.is_empty() {
            // Canonical object order prevents comments and key reordering from
            // making a refresh look like a new override conflict.
            let Ok(mut json) = serde_json::to_value(sections) else {
                return Self { invalid: true, ..Self::default() };
            };
            json.sort_all_objects();
            impact.fingerprint = format!("{:x}", Sha256::digest(json.to_string()));
            // Only fixed category names leave the process. This also detects
            // address and target edits that leave every count unchanged.
            let mut record = |name, section: &serde_json::Value| {
                impact.category_hashes.insert(name, format!("{:x}", Sha256::digest(section.to_string())));
            };
            if let Some(hosts) = json.get("hosts") {
                record("hosts", hosts);
            }
            if let Some(dns) = json.get_mut("dns").and_then(serde_json::Value::as_object_mut) {
                for key in ["nameserver", "nameserver-policy", "fallback", "default-nameserver",
                    "proxy-server-nameserver", "direct-nameserver"] {
                    if let Some(field) = dns.remove(key) {
                        record(key, &field);
                    }
                }
                if !dns.is_empty() {
                    record("other", &json["dns"]);
                }
            }
        }
        impact
    }
}

/// What the active profile itself says, so the settings page can show "follow profile" values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct ConfigValues {
    pub dns_impact: DnsImpact,
    pub mixed_port: Option<i64>,
    pub allow_lan: Option<bool>,
    pub ipv6: Option<bool>,
    pub log_level: Option<String>,
    pub unified_delay: Option<bool>,
    pub tcp_concurrent: Option<bool>,
    pub find_process_mode: Option<String>,
    pub keep_alive_interval: Option<i64>,
    pub disable_keep_alive: Option<bool>,
    pub socks_port: Option<i64>,
    /// The profile's own `port`, unlike `mixed_port` which falls back to it.
    pub http_port: Option<i64>,
    pub redir_port: Option<i64>,
    pub tproxy_port: Option<i64>,
    pub interface_name: Option<String>,
    pub routing_mark: Option<i64>,
    /// `sniffer.enable`, so the switch can show the profile's value while following it.
    pub sniffer: Option<bool>,
    pub sniff_http_ports: Option<Vec<String>>,
    pub sniff_tls_ports: Option<Vec<String>>,
    pub sniff_quic_ports: Option<Vec<String>>,
    pub sniff_force_domain: Option<Vec<String>>,
    pub sniff_skip_domain: Option<Vec<String>>,
    pub sniff_override_destination: Option<bool>,
    pub tun_route_address: Option<Vec<String>>,
    pub tun_route_exclude_address: Option<Vec<String>>,
}

/// Read-only view of the running config for the overview screen. Long lists
/// (proxies, rules, providers) are reduced to counts and secrets are masked, so
/// the payload stays small and never carries credentials.
#[derive(Debug, Clone, PartialEq, Serialize, Default)]
pub struct ConfigOverview {
    /// Top-level options of the config the kernel runs (or would run next).
    pub effective: serde_json::Value,
    /// The profile with its 覆写 merged, before Billow's own settings.
    pub prepared: serde_json::Value,
    /// The profile file alone.
    pub profile: serde_json::Value,
    /// Sizes of the list sections in the effective config.
    pub counts: BTreeMap<String, usize>,
    /// Proxy group count per `type`.
    pub group_types: BTreeMap<String, usize>,
    pub running: bool,
}

/// Sections summarized as counts instead of being shipped whole.
const OVERVIEW_LISTS: &[&str] = &[
    "proxies",
    "proxy-groups",
    "proxy-providers",
    "rules",
    "rule-providers",
    "sub-rules",
    "listeners",
    "tunnels",
];

/// Keys whose values are credentials at any depth.
const OVERVIEW_SECRETS: &[&str] = &["secret", "password", "private-key", "passphrase", "token"];

fn overview_json(value: &Value, depth: usize) -> serde_json::Value {
    use serde_json::Value as Json;
    match value {
        Value::Null => Json::Null,
        Value::Bool(flag) => Json::Bool(*flag),
        Value::Number(number) => number
            .as_i64()
            .map(Json::from)
            .or_else(|| number.as_u64().map(Json::from))
            .or_else(|| number.as_f64().and_then(serde_json::Number::from_f64).map(Json::Number))
            .unwrap_or(Json::Null),
        Value::String(text) => Json::String(text.clone()),
        Value::Sequence(items) => Json::Array(items.iter().take(200).map(|item| overview_json(item, depth + 1)).collect()),
        Value::Mapping(map) => {
            let mut out = serde_json::Map::new();
            for (key, item) in map.iter().take(500) {
                let name = match key {
                    Value::String(text) => text.clone(),
                    other => serde_yaml::to_string(other).unwrap_or_default().trim().to_string(),
                };
                let masked = OVERVIEW_SECRETS.contains(&name.to_ascii_lowercase().as_str());
                let json = if masked {
                    Json::String("••••".to_string())
                } else if depth >= 6 {
                    Json::String("…".to_string())
                } else {
                    overview_json(item, depth + 1)
                };
                out.insert(name, json);
            }
            Json::Object(out)
        }
        Value::Tagged(tagged) => overview_json(&tagged.value, depth),
    }
}

/// Top-level options with list sections removed and credentials masked.
fn overview_options(value: &Value) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    let Some(map) = value.as_mapping() else { return serde_json::Value::Object(out) };
    for (key, item) in map {
        let Some(name) = key.as_str() else { continue };
        if OVERVIEW_LISTS.contains(&name) || name == "secret" {
            continue;
        }
        let json = if name == "authentication" {
            // Show who can sign in, never the password.
            let users = item
                .as_sequence()
                .map(|seq| {
                    seq.iter()
                        .filter_map(Value::as_str)
                        .map(|entry| format!("{}:••••", entry.split_once(':').map_or(entry, |(user, _)| user)))
                        .map(serde_json::Value::String)
                        .collect()
                })
                .unwrap_or_default();
            serde_json::Value::Array(users)
        } else {
            overview_json(item, 0)
        };
        out.insert(name.to_string(), json);
    }
    serde_json::Value::Object(out)
}

fn overview_counts(value: &Value) -> (BTreeMap<String, usize>, BTreeMap<String, usize>) {
    let mut counts = BTreeMap::new();
    for name in OVERVIEW_LISTS {
        if let Some(item) = mapping_get(value, name) {
            let size = item
                .as_sequence()
                .map(Vec::len)
                .or_else(|| item.as_mapping().map(serde_yaml::Mapping::len))
                .unwrap_or(0);
            counts.insert((*name).to_string(), size);
        }
    }
    let mut types = BTreeMap::new();
    if let Some(groups) = mapping_get(value, "proxy-groups").and_then(Value::as_sequence) {
        for group in groups {
            let kind = read_string(group, "type").unwrap_or_default().to_ascii_lowercase();
            if !kind.is_empty() {
                *types.entry(kind).or_insert(0) += 1;
            }
        }
    }
    (counts, types)
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProvidersSnapshot {
    pub providers: Vec<diagnostics::ProviderView>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RulesSnapshot {
    pub rules: Vec<diagnostics::RuleRowView>,
    pub error: Option<String>,
    /// Rule keys disabled for this run; cleared when the app restarts or the config changes.
    pub disabled: Vec<String>,
}

/// One runtime rule toggle from the rules page.
#[derive(Debug, Clone, Deserialize)]
pub struct RuleToggle {
    pub key: String,
    pub disabled: bool,
}

/// Snapshot of state needed to evaluate `match_rule` off the session lock.
#[derive(Debug, Clone)]
pub struct RuleMatchContext {
    pub endpoint: ControllerEndpoint,
    pub config_rules: Vec<diagnostics::ConfigRule>,
    pub disabled_rules: BTreeSet<String>,
    pub config_yaml: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Takeover {
    system_proxy: bool,
    tun: bool,
    vpn: bool,
}

impl Default for Takeover {
    fn default() -> Self {
        Self {
            system_proxy: false,
            tun: false,
            vpn: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Default)]
pub struct ProfileView {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub source: String,
    pub user_agent: String,
    pub current: bool,
    pub failure: Option<String>,
    pub override_text: String,
    pub override_ids: Vec<String>,
    pub override_error: Option<String>,
    pub used: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<u64>,
    pub last_success_ms: Option<u64>,
    pub interval_hours: u32,
    pub updated_ms: Option<u64>,
    pub proxy_count: usize,
    /// Public keys of the configured age identities; the secret is never sent to the UI.
    pub age_recipients: Vec<String>,
    /// Automatic test after updates and timeout hiding (R6).
    pub auto_test: bool,
    pub auto_hide_timeouts: bool,
    pub hide_threshold: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FailureHint {
    /// A listener port is already in use; the kernel settings page can change it.
    Port,
    /// TUN could not be authorised or created; the TUN settings page applies.
    Tun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PacketSessionState { Unknown, Connected, Disconnected }

#[derive(Debug, Clone, PartialEq, Serialize, Default)]
pub struct ProfileSnapshot {
    pub profiles: Vec<ProfileView>,
    pub active_id: Option<String>,
    pub mixed_port: Option<i64>,
    pub mode: Option<String>,
    pub system_proxy: bool,
    pub tun: bool,
    pub vpn: bool,
    pub pending_url: Option<String>,
    pub pending_name: Option<String>,
    pub failure: Option<String>,
    /// Structured shortcut for the failure banner; set from the launch error, never parsed from text (T8).
    pub failure_hint: Option<FailureHint>,
    pub input_error: Option<String>,
    pub connected: bool,
    pub platform: String,
    pub packet_tunnel: bool,
    pub ios_engines: Option<Vec<crate::ios_vpn::IosEngineState>>,
    pub packet_session_state: Option<PacketSessionState>,
    pub packet_controller_ready: Option<bool>,
    pub tun_wanted: bool,
    pub excluded: Vec<String>,
    /// Apps that use the VPN when `app_mode` is `include`.
    pub included: Vec<String>,
    /// `exclude` (listed apps bypass the VPN) or `include` (only listed apps use it).
    pub app_mode: String,
    pub installed: Vec<crate::takeover::InstalledApp>,
    pub node_catalog: Vec<NodeGroupView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_catalog_revision: Option<String>,
    pub node_query: String,
    pub nodes_notice: Option<String>,
    pub nodes_error: Option<String>,
    pub nodes_profile_id: Option<String>,
    pub kernel_running: bool,
    /// Engine selected for the next connection (`mihomo` / `rust`).
    pub engine: String,
    /// Engine of the process actually running, or `None` when none runs.
    pub running_engine: Option<String>,
    /// Version reported by the running engine, when it reports one.
    pub engine_version: Option<String>,
    /// Identity line of the running instance (native kernel), for restart evidence.
    pub engine_identity: Option<String>,
    /// Kernel memory in bytes; `None` when the kernel does not report it.
    pub kernel_memory: Option<u64>,
    /// Seconds since the kernel process started; `None` while it is not running.
    pub kernel_uptime_secs: Option<u64>,
    pub connections: Vec<ConnectionView>,
    pub smart_events: Vec<diagnostics::SmartEventView>,
    /// Open connections the kernel reported, even when the list keeps only 500 rows.
    pub connection_total: usize,
    /// Set when `/connections` could not be read; empty results are not failures.
    pub connections_error: Option<String>,
    pub connection_query: String,
    pub logs: Vec<LogView>,
    pub log_filter: String,
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub upload_total: Option<u64>,
    pub download_total: Option<u64>,
    pub settings: KernelSettings,
    pub config_values: ConfigValues,
    pub notice: Option<String>,
    pub custom_nodes: CustomNodesState,
    pub custom_nodes_warnings: Vec<CustomNodeWarning>,
    pub custom_profile_active: bool,
    pub landing_presets: Vec<LandingPresetInfo>,
    pub override_library: Vec<OverrideItemView>,
    pub visual_rules: VisualRulesState,
    pub visual_rule_warnings: Vec<VisualRuleWarning>,
    /// The Kill Switch holds the network closed after the kernel died (R5);
    /// omitted while false so the payload is unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub kill_switch_blocking: bool,
}

impl ProfileSnapshot {
    pub fn with_node_catalog_revision(mut self, known: Option<&str>) -> Self {
        // Revisions are app-process-local and cover the displayed catalog, including
        // active choices, delay results and flags that can change without a reload.
        static HASHER: OnceLock<RandomState> = OnceLock::new();
        let revision = format!("{:016x}", HASHER.get_or_init(RandomState::new).hash_one(&self.node_catalog));
        if known == Some(revision.as_str()) {
            self.node_catalog = Vec::new();
        }
        self.node_catalog_revision = Some(revision);
        self
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CustomNodesImportResult {
    pub snapshot: ProfileSnapshot,
    pub imported: Vec<CustomNode>,
    pub errors: Vec<ParseItemError>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CustomNodeDelayResult {
    pub id: String,
    pub name: String,
    pub runtime_name: Option<String>,
    pub delay_ms: Option<u64>,
    pub failed: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RuntimeLogLevelResult {
    pub level: String,
    pub applied_live: bool,
    pub snapshot: ProfileSnapshot,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SaveCustomNodeInput {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub dialer: DialerTarget,
    #[serde(default)]
    pub simple: Option<SimpleProxyForm>,
    #[serde(default)]
    pub raw_yaml: Option<String>,
}

#[cfg(any(target_os = "android", test))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinkStatus {
    pub connected: bool,
    pub profile: Option<String>,
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub failure: Option<String>,
    /// Structured kind of `failure`, for clients that offer a shortcut to fix it.
    pub failure_hint: Option<FailureHint>,
    /// Exit node the home hero card shows, its cached delay and the mode (R8).
    pub node: Option<String>,
    pub delay_ms: Option<u64>,
    pub mode: Option<String>,
}

/// The exit node the home hero card shows (R8): GLOBAL in global mode,
/// otherwise the first visible group with a selection, followed through nested
/// groups to the real server. The delay is the cached test result only.
#[cfg(any(target_os = "android", test))]
fn hero_exit_node(catalog: &[NodeGroupView], mode: Option<&str>) -> (Option<String>, Option<u64>) {
    if mode == Some("direct") {
        return (None, None);
    }
    let visible: Vec<&NodeGroupView> = catalog.iter().filter(|group| !group.hidden && !group.nodes.is_empty()).collect();
    let primary = if mode == Some("global") {
        visible.iter().find(|group| group.name == "GLOBAL").or_else(|| visible.first())
    } else {
        visible.iter().find(|group| !group.now.is_empty()).or_else(|| visible.first())
    };
    let Some(primary) = primary else { return (None, None) };
    if primary.now.is_empty() {
        return (None, None);
    }
    let mut name = primary.now.clone();
    for _ in 0..16 {
        match catalog.iter().find(|group| group.name == name && !group.now.is_empty()) {
            Some(group) => name = group.now.clone(),
            None => break,
        }
    }
    let delay = catalog
        .iter()
        .flat_map(|group| group.nodes.iter())
        .find(|node| node.name == name && !node.failed && node.delay_ms.is_some())
        .and_then(|node| node.delay_ms);
    (Some(name), delay)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedSubscription {
    pub content: String,
    pub userinfo: Option<String>,
}

pub struct RefreshRequest {
    id: String,
    source: String,
    user_agent: String,
    age_key: String,
    revision: u64,
}

pub struct DownloadedProfile {
    content: String,
    proxy_count: usize,
    usage: Option<Usage>,
}

impl FetchedSubscription {
    fn into_profile(self, age_key: &str) -> Result<DownloadedProfile, String> {
        let plain = if age_key::is_encrypted_text(&self.content) {
            age_key::decrypt_if_needed(&self.content, age_key)?
        } else {
            self.content
        };
        let (content, proxy_count) = parse_subscription_content(plain)?;
        Ok(DownloadedProfile { content, proxy_count, usage: parse_userinfo(self.userinfo.as_deref()) })
    }
}

impl RefreshRequest {
    pub fn fetch(&self, source: &dyn SubscriptionSource) -> Result<DownloadedProfile, String> {
        source.fetch_with_user_agent(&self.source, &self.user_agent)?
            .into_profile(&self.age_key)
    }
}

pub const DEFAULT_SUBSCRIPTION_USER_AGENT: &str = "clash.meta";

fn default_subscription_user_agent(version: Option<&str>) -> String {
    match version.map(str::trim).filter(|version| !version.is_empty()) {
        Some(version) => format!("{DEFAULT_SUBSCRIPTION_USER_AGENT}/{version}"),
        None => DEFAULT_SUBSCRIPTION_USER_AGENT.to_string(),
    }
}

fn normalize_subscription_user_agent(raw: &str) -> Result<String, String> {
    if raw.len() > 256 || raw.bytes().any(|byte| byte < 32 || byte > 126) {
        return Err("User-Agent 只能包含可打印的 ASCII 字符，长度不能超过 256，不能含换行".to_string());
    }
    let value = raw.trim();
    Ok(value.to_string())
}

pub trait SubscriptionSource {
    fn fetch(&self, url: &str) -> Result<FetchedSubscription, String>;
    fn fetch_with_user_agent(&self, url: &str, _user_agent: &str) -> Result<FetchedSubscription, String> {
        self.fetch(url)
    }
}

pub trait KernelLaunch {
    fn start_or_reload(&mut self, config_yaml: &str) -> Result<(), String>;

    /// `force` stops the running process and spawns a new one even when the YAML
    /// is unchanged (内核重启); otherwise identical to [`Self::start_or_reload`].
    fn start_or_reload_with(&mut self, config_yaml: &str, force: bool) -> Result<(), String> {
        let _ = force;
        self.start_or_reload(config_yaml)
    }

    /// When the running kernel process was spawned; a new value after a
    /// reload means the process (and any TUN adapter it owns) was replaced.
    fn process_started(&self) -> Option<Instant> {
        None
    }

    /// Which engine the next launch uses. Older fakes keep Mihomo semantics.
    fn engine(&self) -> Engine {
        Engine::Mihomo
    }

    /// Selects the engine for the next launch. The caller stops the previous
    /// process first; the engine never changes underneath a running instance.
    fn set_engine(&mut self, _engine: Engine) {}

    /// The Android VpnService fd the next Rust launch inherits. The fd is
    /// passed as `--tun-fd`, never written into the YAML; `None` clears it.
    fn set_tun_fd(&mut self, _fd: Option<i32>) {}

    fn tun_fd(&self) -> Option<i32> {
        None
    }

    /// Binary the currently selected engine launches. The macOS TUN grant
    /// must authorize that binary (it can be Mihomo or the native kernel).
    fn executable_path(&self) -> Option<PathBuf> {
        None
    }

    /// Identity of the process actually started, or `None` while none runs.
    fn identity(&self) -> Option<EngineIdentity> {
        None
    }

    /// Stops the running process without touching OS takeover (the caller
    /// releases that separately so the failure path stays ordered).
    fn stop_kernel(&mut self) {}
    fn select_packet_profile(&mut self, _yaml: &str) -> Result<(), String> {
        Err("Packet Tunnel unavailable".into())
    }

    fn publish_packet_inbound_config(&mut self, yaml: &str) -> Result<(), String> {
        self.select_packet_profile(yaml)
    }

    fn packet_session_start(&self) -> Option<u64> {
        None
    }

    fn refresh_packet_status(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn disconnect_packet_tunnel(&mut self) -> Result<(), String> {
        Err("Packet Tunnel unavailable".into())
    }

    fn set_packet_recovery(&mut self, _enabled: bool) -> Result<(), String> {
        Ok(())
    }

    /// Validates the YAML with the selected engine before any live session is
    /// torn down. `Ok(())` means the target engine accepted it.
    fn validate_config(&mut self, _config_yaml: &str) -> Result<(), String> {
        Ok(())
    }

    /// Applies a filtered runtime config without restarting the process, so the
    /// rule list can be toggled while TUN/VPN stays up.
    fn reload_config(&mut self, config_yaml: &str) -> Result<(), String> {
        self.start_or_reload(config_yaml)
    }

    fn patch_inbound_config(
        &mut self, _fields: &serde_json::Map<String, serde_json::Value>, _config_yaml: Option<&str>,
    ) -> Result<(), nodes::ConfigRequestError> {
        Err(nodes::ConfigRequestError::Rejected(KERNEL_DOWN.to_string()))
    }

    fn live_packet_config(&mut self) -> Result<serde_json::Value, String> {
        Err(KERNEL_DOWN.to_string())
    }

    fn running(&mut self) -> bool {
        false
    }

    /// A structured failure hint the last launch produced, so the book does not
    /// have to match translated message text (T8).
    fn take_failure_hint(&mut self) -> Option<FailureHint> {
        None
    }

    fn select_proxy(&mut self, _group: &str, _node: &str) -> Result<(), String> {
        Err(KERNEL_DOWN.to_string())
    }

    /// Clears the fixed node of a `url-test` / `fallback` group (`DELETE /proxies/{group}`).
    fn unfix_proxy(&mut self, _group: &str) -> Result<(), String> {
        Err(KERNEL_DOWN.to_string())
    }

    fn close_previous_group_connections(&mut self, _group: &str, _selected: &str) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }

    fn probe_delays(&mut self, _group: &str, _nodes: &[String]) -> Result<Vec<NodeDelay>, String> {
        Err(KERNEL_DOWN.to_string())
    }

    /// Reports each finished node as it returns, then the ordered results.
    fn probe_delays_with_progress(
        &mut self,
        group: &str,
        nodes: &[String],
        on_result: &mut dyn FnMut(&str, Option<u64>, bool),
    ) -> Result<Vec<NodeDelay>, String> {
        let results = self.probe_delays(group, nodes)?;
        for item in &results {
            on_result(&item.name, item.delay_ms, item.delay_ms.is_none());
        }
        Ok(results)
    }

    fn auto_now(&mut self) -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    fn node_catalog(&mut self) -> Arc<nodes::RuntimeCatalog> {
        Arc::new(nodes::RuntimeCatalog::with_selection(self.auto_now()))
    }

    fn connections(&mut self) -> Vec<ConnectionView> {
        Vec::new()
    }

    fn connection_summary(&mut self) -> Option<diagnostics::ConnectionsReading> {
        None
    }

    fn smart_events(&self) -> Vec<diagnostics::SmartEventView> { Vec::new() }

    /// Open connections counted by the last `/connections` read, before the view keeps 500 rows.
    fn connection_total(&mut self) -> Option<usize> {
        None
    }

    /// Why the last `/connections` read failed, if it did.
    fn connections_error(&mut self) -> Option<String> {
        None
    }

    /// Kernel memory in bytes, from `/memory`. `None` when the kernel does not report it.
    fn kernel_memory(&mut self) -> Option<u64> {
        None
    }

    /// Seconds since this kernel process started, tracked by the app.
    fn kernel_uptime_secs(&mut self) -> Option<u64> {
        None
    }

    fn pull_logs(&mut self) -> Vec<LogView> {
        Vec::new()
    }

    fn set_mode(&mut self, _mode: &str) -> Result<(), String> {
        Ok(())
    }

    fn traffic(&mut self) -> Option<(u64, u64)> {
        None
    }

    /// Byte totals from the last `/connections` read.
    fn connection_totals(&mut self) -> Option<TrafficTotals> {
        None
    }

    /// Loopback controller of the running kernel, for one-off reads such as rules.
    fn controller(&mut self) -> Option<ControllerEndpoint> {
        None
    }

    /// Consumes the exit status recorded when a running kernel process died unexpectedly.
    fn take_exit_detail(&mut self) -> Option<String> {
        None
    }
}

pub struct HttpSubscriptionClient {
    agent: ureq::Agent,
    dns_fallback: Option<ureq::Agent>,
    default_user_agent: String,
}

impl HttpSubscriptionClient {
    pub fn new() -> Self { Self::with_kernel_version(None) }

    pub fn with_kernel_version(version: Option<&str>) -> Self {
        static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
        let agent = AGENT.get_or_init(|| ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            .timeout_read(Duration::from_secs(30))
            .build()).clone();
        Self { agent, dns_fallback: None, default_user_agent: default_subscription_user_agent(version) }
    }

    pub fn with_dns_fallback(mut self, endpoint: Option<ControllerEndpoint>) -> Self {
        if let Some(endpoint) = endpoint {
            self.dns_fallback = Some(ureq::AgentBuilder::new()
                .timeout_connect(Duration::from_secs(15))
                .timeout_read(Duration::from_secs(30))
                .resolver(move |address: &str| {
                    if let Ok(address) = address.parse::<std::net::SocketAddr>() {
                        return Ok(vec![address]);
                    }
                    let (host, port) = address.rsplit_once(':').ok_or(std::io::ErrorKind::InvalidInput)?;
                    let port = port.parse::<u16>().map_err(|_| std::io::ErrorKind::InvalidInput)?;
                    for kind in ["A", "AAAA"] {
                        let answer = diagnostics::dns_query(Some(&endpoint), host, kind, Duration::from_secs(6));
                        let addresses: Vec<_> = answer.answers.into_iter().filter_map(|row| {
                            let ip = row.value.parse::<std::net::IpAddr>().ok()?;
                            (answer.status == Some(0) && row.kind == kind)
                                .then_some(std::net::SocketAddr::new(ip, port))
                        }).collect();
                        if !addresses.is_empty() { return Ok(addresses); }
                    }
                    Err(std::io::Error::new(std::io::ErrorKind::NotFound, "kernel DNS returned no subscription address"))
                }).build());
        }
        self
    }
}

impl Default for HttpSubscriptionClient {
    fn default() -> Self {
        Self::new()
    }
}

fn subscription_request_error(error: ureq::Error) -> String {
    let reason = match error {
        ureq::Error::Status(code, _) => format!("HTTP {code}"),
        ureq::Error::Transport(error) => match error.kind() {
            ureq::ErrorKind::Dns => "DNS 解析失败".to_string(),
            ureq::ErrorKind::ConnectionFailed => "无法连接订阅服务器".to_string(),
            ureq::ErrorKind::TooManyRedirects => "订阅重定向次数过多".to_string(),
            _ => "网络请求失败".to_string(),
        },
    };
    format!("{}（{reason}）", fetch_error())
}

impl SubscriptionSource for HttpSubscriptionClient {
    fn fetch(&self, url: &str) -> Result<FetchedSubscription, String> {
        self.fetch_with_user_agent(url, "")
    }

    fn fetch_with_user_agent(&self, url: &str, user_agent: &str) -> Result<FetchedSubscription, String> {
        let custom = normalize_subscription_user_agent(user_agent)?;
        let user_agent = if custom.is_empty() { &self.default_user_agent } else { &custom };
        if validate_subscription_url(url).is_err() {
            return Err(fetch_error());
        }
        let request = |agent: &ureq::Agent| agent.get(url).set("User-Agent", user_agent).call();
        let response = match request(&self.agent) {
            Err(ureq::Error::Transport(error)) if error.kind() == ureq::ErrorKind::Dns => {
                match &self.dns_fallback {
                    Some(agent) => request(agent),
                    None => Err(ureq::Error::Transport(error)),
                }
            }
            result => result,
        }.map_err(subscription_request_error)?;
        let userinfo = response.header("subscription-userinfo").map(str::to_string);
        let mut body = Vec::new();
        response
            .into_reader()
            .take(BODY_LIMIT + 1)
            .read_to_end(&mut body)
            .map_err(|_| fetch_error())?;
        if body.len() as u64 > BODY_LIMIT {
            return Err(fetch_error());
        }
        // Binary age files are armored so the rest of the pipeline stays textual.
        let text = if age_key::is_encrypted_bytes(&body) {
            age_key::armor_binary(&body)
        } else {
            String::from_utf8(body).map_err(|_| fetch_error())?
        };
        Ok(FetchedSubscription {
            content: text,
            userinfo,
        })
    }
}

impl HttpSubscriptionClient {
    /// Pure-text HTTP fetch for remote override scripts/YAML (R1).
    /// Reuses connect/read timeouts, 2 MiB limit, UA validation, and kernel DNS
    /// fallback without running subscription YAML/URI or age parsing.
    pub fn fetch_plain_text(&self, url: &str, user_agent: &str) -> Result<String, String> {
        let custom = normalize_subscription_user_agent(user_agent)?;
        let user_agent = if custom.is_empty() { &self.default_user_agent } else { &custom };
        let url = override_library::validate_remote_override_url(url)?;
        let request = |agent: &ureq::Agent| agent.get(&url).set("User-Agent", user_agent).call();
        let response = match request(&self.agent) {
            Err(ureq::Error::Transport(error)) if error.kind() == ureq::ErrorKind::Dns => {
                match &self.dns_fallback {
                    Some(agent) => request(agent),
                    None => Err(ureq::Error::Transport(error)),
                }
            }
            result => result,
        }
        .map_err(|err| {
            let reason = match err {
                ureq::Error::Status(code, _) => format!("HTTP {code}"),
                ureq::Error::Transport(error) => match error.kind() {
                    ureq::ErrorKind::Dns => "DNS 解析失败".to_string(),
                    ureq::ErrorKind::ConnectionFailed => "无法连接服务器".to_string(),
                    ureq::ErrorKind::TooManyRedirects => "重定向次数过多".to_string(),
                    _ => "网络请求失败".to_string(),
                },
            };
            format!("{}（{reason}）", crate::i18n::tr(crate::i18n::Key::OverrideFetchFailed))
        })?;
        let mut body = Vec::new();
        response
            .into_reader()
            .take(BODY_LIMIT + 1)
            .read_to_end(&mut body)
            .map_err(|_| crate::i18n::tr(crate::i18n::Key::OverrideFetchFailed).to_string())?;
        if body.len() as u64 > BODY_LIMIT {
            return Err("远程覆写内容超过 2 MiB 上限".to_string());
        }
        String::from_utf8(body)
            .map_err(|_| "远程覆写内容不是有效的 UTF-8 文本".to_string())
    }
}

impl RemoteTextSource for HttpSubscriptionClient {
    fn fetch_text(&self, url: &str, user_agent: &str) -> Result<String, String> {
        self.fetch_plain_text(url, user_agent)
    }
}

/// Kernel listener failures arrive as raw Go errors; say what is wrong and what to do.
fn friendly_listen_error(message: &str) -> String {
    friendly_listen_error_parts(message).0
}

/// The message plus the structured settings shortcut it implies (T8).
fn friendly_listen_error_parts(message: &str) -> (String, Option<FailureHint>) {
    use crate::i18n::{self, Key};
    let lower = message.to_lowercase();
    let in_use = lower.contains("only one usage of each socket address")
        || lower.contains("address already in use")
        || lower.contains("10048");
    if in_use {
        if let Some((address, _)) = message.split_once("bind ").and_then(|(_, rest)| rest.split_once(" failed:")) {
            if address.parse::<std::net::SocketAddr>().is_ok() {
                return (i18n::tr_args(Key::ListenerBusy, &[("address", address)]), Some(FailureHint::Port));
            }
        }
    }
    let kind = [
        ("Start Mixed", Key::PortMixed),
        ("Start HTTP", Key::PortHttp),
        ("Start SOCKS", Key::PortSocks),
        ("Start Redir", Key::PortRedir),
        ("Start TProxy", Key::PortTproxy),
        ("RESTful API", Key::PortMixed),
    ]
    .into_iter()
    .find(|(marker, _)| message.contains(marker))
    .map(|(_, kind)| kind);
    if let Some(kind) = kind.filter(|_| in_use) {
        let address = message
            .split("listen tcp ")
            .nth(1)
            .and_then(|rest| rest.split(": bind").next())
            .map(str::trim)
            .filter(|address| !address.is_empty())
            .unwrap_or_else(|| i18n::tr(Key::PortMixed));
        let text = i18n::tr_args(
            Key::PortBusy,
            &[("address", address), ("kind", i18n::tr(kind))],
        );
        return (text, Some(FailureHint::Port));
    }
    if message.contains("Start TUN")
        || lower.contains("configure tun")
        || lower.starts_with("invalid kernel limits: desktop-tun:")
    {
        if lower.contains("access is denied")
            || lower.contains("operation not permitted")
            || lower.contains("permission denied")
        {
            #[cfg(target_os = "macos")]
            return (i18n::tr(Key::TunDeniedMac).to_string(), Some(FailureHint::Tun));
            #[cfg(target_os = "linux")]
            return (i18n::tr(Key::TunDeniedLinux).to_string(), Some(FailureHint::Tun));
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            return (i18n::tr(Key::TunDeniedOther).to_string(), Some(FailureHint::Tun));
        }
        if lower.contains("already exists") || in_use {
            return (i18n::tr(Key::TunConflict).to_string(), Some(FailureHint::Tun));
        }
        return (
            i18n::tr_args(Key::TunFailed, &[("reason", message)]),
            Some(FailureHint::Tun),
        );
    }
    (message.to_string(), None)
}

/// The kernels directory: `…/kernels/files/<hash>/core.exe` → `…/kernels`.
/// Only app-managed kernels qualify; a kernel elsewhere never triggers a sweep.
#[cfg(target_os = "windows")]
fn kernel_root(kernel: &std::path::Path) -> Option<PathBuf> {
    kernel
        .ancestors()
        .find(|dir| dir.file_name().is_some_and(|name| name.eq_ignore_ascii_case("kernels")))
        .map(std::path::Path::to_path_buf)
}

/// Orphaned kernels leave their `runtime-*.yaml` behind; only the new one stays.
#[cfg(not(target_os = "android"))]
fn remove_stale_runtime_configs(work_dir: &std::path::Path, keep: &std::path::Path) {
    let Ok(entries) = fs::read_dir(work_dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path != keep && name.starts_with("runtime-") && name.ends_with(".yaml") {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(all(unix, not(target_os = "android")))]
fn remove_kernel_pid(work_dir: &std::path::Path, pid: u32) {
    let marker = work_dir.join("kernel.pid");
    if fs::read_to_string(&marker).ok().and_then(|s| s.lines().next()?.parse().ok()) == Some(pid) {
        let _ = fs::remove_file(marker);
    }
}

/// Reap a stray kernel left behind on macOS/Linux by an earlier crashed or force-quit session.
#[cfg(all(unix, not(target_os = "android")))]
fn reap_stale_unix_kernel(work_dir: &std::path::Path) {
    let pid_file = work_dir.join("kernel.pid");
    let Ok(raw) = fs::read_to_string(&pid_file) else { return };
    let _ = fs::remove_file(&pid_file);
    let Some(pid) = raw.lines().next().and_then(|line| line.trim().parse::<u32>().ok()) else {
        return;
    };
    if pid <= 1 || pid == std::process::id() {
        return;
    }
    let check = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "args="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    let Ok(out) = check else { return };
    if !out.status.success() {
        return;
    }
    let cmdline = String::from_utf8_lossy(&out.stdout);
    // An update may change the executable path. Verify the recorded executable
    // and the exact per-launch config argument before signalling a reused PID.
    let Some(executable) = raw.lines().nth(1).filter(|p| std::path::Path::new(p).is_absolute()) else { return };
    let Some(args) = cmdline.strip_prefix(executable).and_then(|s| s.strip_prefix(' ')) else { return };
    let config_prefix = work_dir.join("runtime-");
    let config = args.strip_prefix(config_prefix.to_string_lossy().as_ref())
        .or_else(|| args.split_once(" -f ").and_then(|(_, path)| path.strip_prefix(config_prefix.to_string_lossy().as_ref())));
    let verified = config.and_then(|s| s.split_once(".yaml")).is_some_and(|(nonce, rest)|
        !nonce.is_empty() && nonce.bytes().all(|c| c.is_ascii_digit()) &&
        (rest.trim().is_empty() || rest.starts_with(" --geosite-dir ")));
    if !verified {
        return;
    }
    let _ = Command::new("kill")
        .args(["-KILL", "--", &format!("-{pid}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    for _ in 0..10 {
        let alive = Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !alive {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// If the configured loopback controller port is already held by another client, pick an open one.
fn ensure_free_controller_port(yaml: &str) -> String {
    let Some(endpoint) = nodes::controller_from_yaml(yaml) else {
        return yaml.to_string();
    };
    if std::net::TcpListener::bind((endpoint.host.as_str(), endpoint.port)).is_ok() {
        return yaml.to_string();
    }
    let Ok(mut value) = serde_yaml::from_str::<Value>(yaml) else {
        return yaml.to_string();
    };
    let mixed = read_i64(&value, "mixed-port")
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p > 0);
    let tun = value
        .get("tun")
        .and_then(|t| t.get("enable"))
        .and_then(Value::as_bool)
        == Some(true);
    if !endpoint.secret.is_empty() && nodes::listeners_ready(&endpoint, mixed, tun) {
        return yaml.to_string();
    }
    let Ok(free) = std::net::TcpListener::bind(("127.0.0.1", 0)) else {
        return yaml.to_string();
    };
    let Ok(addr) = free.local_addr() else {
        return yaml.to_string();
    };
    let port = addr.port();
    drop(free);
    if let Some(map) = value.as_mapping_mut() {
        map.insert(
            Value::String("external-controller".to_string()),
            Value::String(format!("127.0.0.1:{port}")),
        );
        if let Ok(rewritten) = serde_yaml::to_string(&value) {
            return rewritten;
        }
    }
    yaml.to_string()
}

fn kernel_file_privileged(path: &std::path::Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        takeover::macos_kernel_has_setuid_root(path)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

/// Whether `fd` is still a live descriptor in this process. Android hands the
/// VpnService TUN to the Rust child as an inherited number, and the number is
/// only meaningful while the host VpnService owns it: after `onRevoke` closed
/// it, a later launch must not pass the stale number (it may have been reused
/// by an unrelated descriptor). `/proc/self/fd` (Linux/Android) and `/dev/fd`
/// (Darwin) expose one entry per open descriptor without touching its contents.
#[cfg(unix)]
fn descriptor_is_open(fd: i32) -> bool {
    if fd < 0 {
        return false;
    }
    #[cfg(any(target_os = "android", target_os = "linux"))]
    let path = format!("/proc/self/fd/{fd}");
    #[cfg(not(any(target_os = "android", target_os = "linux")))]
    let path = format!("/dev/fd/{fd}");
    std::fs::symlink_metadata(path).is_ok()
}

#[cfg(not(unix))]
fn descriptor_is_open(_fd: i32) -> bool {
    false
}

/// The `--tun-fd` value for this launch. A number the host no longer owns is
/// dropped so the child never polls a reused descriptor, and the drop is
/// recorded on stderr (`logcat` on Android): otherwise the kernel would start
/// without a TUN and the only symptom would be missing traffic.
fn live_tun_fd_argument(fd: i32, is_open: impl Fn(i32) -> bool) -> Option<String> {
    if is_open(fd) {
        return Some(fd.to_string());
    }
    eprintln!(
        "billow: dropping stale Android TUN fd {fd} before launching the Rust kernel \
         (descriptor closed or revoked by the VpnService)"
    );
    None
}

#[cfg(any(target_os = "ios", target_os = "macos", test))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum PacketTrafficSource {
    Forwarded,
    Device,
}

#[cfg(any(target_os = "ios", target_os = "macos", test))]
#[derive(Default)]
struct PacketTraffic {
    baseline: Option<(Instant, Option<u64>, PacketTrafficSource, TrafficTotals)>,
    totals: Option<TrafficTotals>,
    rate: Option<(u64, u64)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum KernelSession {
    Process(Instant),
    #[cfg(any(target_os = "ios", target_os = "macos", test))]
    PacketTunnel(u64),
}

pub(crate) enum NodeTestScope<'a> {
    All,
    Group(&'a str),
    Single(&'a str),
    Failed(Option<&'a str>),
}

pub(crate) struct NodeTestPlan {
    pub(crate) endpoint: ControllerEndpoint,
    pub(crate) catalog: Arc<nodes::RuntimeCatalog>,
    pub(crate) profile_id: String,
    pub(crate) session: Option<KernelSession>,
    pub(crate) nodes: Vec<String>,
    pub(crate) emit_progress: bool,
}

pub(crate) enum NodeTestPrep {
    Immediate(ProfileSnapshot),
    Plan(NodeTestPlan),
}

#[cfg(any(target_os = "ios", target_os = "macos", test))]
impl PacketTraffic {
    fn sample(&mut self, now: Instant, start: Option<u64>, source: PacketTrafficSource, totals: TrafficTotals) {
        self.totals = Some(totals);
        if let Some((at, previous_start, previous_source, old)) = self.baseline {
            if start == previous_start && source == previous_source
                && totals.upload >= old.upload && totals.download >= old.download
            {
                let elapsed = now.duration_since(at);
                if elapsed < Duration::from_millis(250) { return; }
                let per_second = |bytes: u64| (bytes as f64 / elapsed.as_secs_f64()).round() as u64;
                self.rate = Some((per_second(totals.upload - old.upload), per_second(totals.download - old.download)));
            } else {
                self.rate = None;
            }
        }
        self.baseline = Some((now, start, source, totals));
    }
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum PacketIntent {
    SelectProfile,
    Connect,
    Restart,
}

/// Spawns the already installed kernel. Tests inject [`KernelLaunch`] instead.
pub struct ProcessRuntime {
    #[cfg(target_os = "macos")]
    pub(crate) mac_packet_recovery: bool,
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    pub(crate) packet_staging: Option<Result<crate::PacketStaging, crate::ios_vpn::IosVpnError>>,
    #[cfg(any(target_os = "ios", target_os = "macos", test))]
    packet_tunnel_attached: bool,
    #[cfg(any(target_os = "ios", target_os = "macos", test))]
    pub(crate) ios_resource_dir: Option<PathBuf>,
    #[cfg(any(target_os = "ios", target_os = "macos", test))]
    packet_traffic: PacketTraffic,
    #[cfg(any(target_os = "ios", target_os = "macos", test))]
    packet_session: Option<(PathBuf, Option<u64>)>,
    #[cfg(any(target_os = "ios", target_os = "macos", test))]
    packet_memory: Option<u64>,
    #[cfg(any(target_os = "ios", target_os = "macos", test))]
    controller_logs: Option<MetricWatch<Vec<LogView>>>,
    /// Engine the next launch uses; kept in sync with the profile book selection.
    engine: Engine,
    /// Mihomo binary installed by [`crate::kernel::KernelManager`].
    kernel_path: Option<PathBuf>,
    /// Packaged native Rust kernel (`billow-kernel` / `libbillow_kernel.so`).
    rust_path: Option<PathBuf>,
    work_dir: PathBuf,
    home_dir: PathBuf,
    bundled_resources: Option<PathBuf>,
    child: Option<Child>,
    #[cfg(target_os = "windows")]
    elevated: Option<crate::elevation::ElevatedKernel>,
    #[cfg(target_os = "windows")]
    service: Option<crate::win_service::WinServiceSession>,
    config_path: Option<PathBuf>,
    last_requested_yaml: Option<String>,
    controller: Option<ControllerEndpoint>,
    // The profile book shares this snapshot across status polls.
    cached_catalog: Arc<nodes::RuntimeCatalog>,
    catalog_updated: Option<Instant>,
    provider_catalog: Option<(Instant, nodes::ProviderCatalog)>,
    launched_kernel: Option<PathBuf>,
    launched_engine: Option<Engine>,
    /// Instance identity line reported by the native Rust kernel.
    launched_identity: Option<String>,
    launched_version: Option<String>,
    launched_privileged: bool,
    tun_active: bool,
    /// Android TUN fd the next Rust launch inherits (`--tun-fd`). The Android
    /// VpnService hand-off never writes it into the YAML.
    tun_fd: Option<i32>,
    log_buffer: Option<CapturedLogs>,
    pending_logs: Vec<LogView>,
    exit_detail: Option<String>,
    /// Structured hint for the failure this runtime just reported (T8).
    pending_failure_hint: Option<FailureHint>,
    traffic_watch: Option<(TrafficCadence, MetricWatch<TrafficRate>)>,
    memory_watch: Option<MetricWatch<u64>>,
    totals: Option<TrafficTotals>,
    connection_total: Option<usize>,
    smart_events: Vec<diagnostics::SmartEventView>,
    connections_error: Option<String>,
    started: Option<Instant>,
}

struct MetricWatch<T> {
    latest: Arc<Mutex<Option<T>>>,
    task: tauri::async_runtime::JoinHandle<()>,
}

impl<T: Send + 'static> MetricWatch<T> {
    fn spawn<F: Future<Output = ()> + Send + 'static>(
        endpoint: ControllerEndpoint,
        watch: impl FnOnce(ControllerEndpoint, Arc<Mutex<Option<T>>>) -> F,
    ) -> Self {
        let latest = Arc::new(Mutex::new(None));
        let task = tauri::async_runtime::spawn(watch(endpoint, Arc::clone(&latest)));
        Self { latest, task }
    }

    fn latest(&self) -> Option<T> where T: Copy {
        *self
            .latest
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn halt(&self) {
        self.task.abort();
    }
}

impl<T> Drop for MetricWatch<T> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn watch_traffic(
    endpoint: ControllerEndpoint,
    cadence: TrafficCadence,
    prior_stream: Option<TrafficRate>,
) -> (TrafficCadence, MetricWatch<TrafficRate>) {
    let watch = MetricWatch::spawn(endpoint, move |endpoint, latest| {
        diagnostics::watch_traffic(endpoint, cadence, prior_stream, latest)
    });
    (cadence, watch)
}

impl ProcessRuntime {
    pub fn new(work_dir: impl Into<PathBuf>) -> Self {
        let work_dir = work_dir.into();
        #[cfg(target_os = "android")]
        let home_dir = work_dir.clone();
        #[cfg(not(target_os = "android"))]
        let home_dir = crate::resources::kernel_home().unwrap_or_else(|| work_dir.clone());
        Self {
            #[cfg(target_os = "macos")]
            mac_packet_recovery: false,
            #[cfg(any(target_os = "ios", target_os = "macos"))]
            packet_staging: None,
            #[cfg(any(target_os = "ios", target_os = "macos", test))]
            packet_tunnel_attached: false,
            #[cfg(any(target_os = "ios", target_os = "macos", test))]
            ios_resource_dir: None,
            #[cfg(any(target_os = "ios", target_os = "macos", test))]
            packet_traffic: PacketTraffic::default(),
            #[cfg(any(target_os = "ios", target_os = "macos", test))]
            packet_session: None,
            #[cfg(any(target_os = "ios", target_os = "macos", test))]
            packet_memory: None,
            #[cfg(any(target_os = "ios", target_os = "macos", test))]
            controller_logs: None,
            engine: Engine::Mihomo,
            kernel_path: None,
            rust_path: None,
            work_dir,
            home_dir,
            bundled_resources: None,
            child: None,
            #[cfg(target_os = "windows")]
            elevated: None,
            #[cfg(target_os = "windows")]
            service: None,
            config_path: None,
            last_requested_yaml: None,
            controller: None,
            cached_catalog: Arc::default(),
            catalog_updated: None,
            provider_catalog: None,
            launched_kernel: None,
            launched_engine: None,
            launched_identity: None,
            launched_version: None,
            launched_privileged: false,
            tun_active: false,
            tun_fd: None,
            log_buffer: None,
            pending_logs: Vec::new(),
            exit_detail: None,
            pending_failure_hint: None,
            traffic_watch: None,
            memory_watch: None,
            totals: None,
            connection_total: None,
            smart_events: Vec::new(),
            connections_error: None,
            started: None,
        }
    }

    #[cfg(any(target_os = "ios", target_os = "macos", test))]
    fn attach_packet_tunnel(&mut self, live: Option<&crate::ios_vpn::IosEngineState>) {
        let engine = live.and_then(|row| Engine::parse(&row.engine).ok());
        let session = live.and_then(|row| Some((row.resource_dir.clone()?, row.started_at_ms)));
        let engine_changed = self.launched_engine != engine;
        let changed = engine_changed || self.packet_session != session;
        let reported_port = live.and_then(|row| row.controller_port).filter(|p| *p != 0);
        let endpoint = if live.is_some_and(|row| !row.details_available) {
            // System ownership is authoritative even before a provider reply.
            // A previous session may already have released its loopback port.
            None
        } else if !changed && self.controller.as_ref().is_some_and(|e| reported_port.is_none_or(|p| p == e.port)) {
            self.controller.clone()
        } else {
            // NetworkExtension can still be running a previously prepared version.
            // Authenticate against the configuration in that extension's own directory.
            engine.and_then(|engine| {
                let staged = session.as_ref().and_then(|(dir, _)| {
                    let file = if engine == Engine::Rust { "config.rust.yaml" } else { "config.yaml" };
                    fs::read_to_string(dir.join(file)).or_else(|_| fs::read_to_string(dir.join("config.yaml"))).ok()
                });
                let yaml = staged?;
                if engine == Engine::Rust && reported_port.is_none() { return None; }
                if let Some(port) = reported_port {
                    let config: Value = serde_yaml::from_str(&yaml).ok()?;
                    return Some(ControllerEndpoint {
                        host: "127.0.0.1".into(), port, secret: read_string(&config, "secret").unwrap_or_default(),
                    });
                }
                nodes::controller_from_yaml(&yaml)
            })
        };
        // Provider details can disappear while the same system tunnel stays connected.
        // The sampler detects restarts from the provider's start time or counters.
        let traffic = live.and_then(|row| {
            let (source, (upload, download)) = match row.upload_total.zip(row.download_total) {
                Some(totals) => (PacketTrafficSource::Forwarded, totals),
                None => (PacketTrafficSource::Device, row.in_bytes.zip(row.out_bytes)?),
            };
            Some((row.started_at_ms, source, TrafficTotals { upload, download }))
        });
        if engine_changed {
            self.packet_traffic = PacketTraffic::default();
        }
        if changed || self.controller != endpoint {
            self.halt_metrics();
            self.totals = None;
            self.cached_catalog = Arc::default();
            self.invalidate_node_catalog();
            self.last_requested_yaml = None;
            self.started = None;
            if let Some(endpoint) = &endpoint {
                // macOS keeps the controller stream even with provider counters:
                // it is the only per-second source for the menu bar speed while
                // provider counters are read only on snapshot polls.
                if traffic.is_none() || cfg!(target_os = "macos") {
                    self.traffic_watch = Some(watch_traffic(endpoint.clone(), TrafficCadence::Live, None));
                }
                self.controller_logs = Some(MetricWatch::spawn(endpoint.clone(), diagnostics::watch_controller_logs));
            }
        }
        self.packet_session = session;
        self.packet_memory = live.and_then(|row| {
            row.footprint_bytes.filter(|bytes| *bytes > 0).or(row.resident_bytes)
        }).filter(|bytes| *bytes > 0);
        self.started = live.and_then(|row| row.started_at_ms).and_then(|start| {
            Instant::now().checked_sub(Duration::from_millis(now_ms().saturating_sub(start)))
        });
        self.controller = endpoint;
        if self.packet_memory.is_some() {
            self.memory_watch = None;
        } else if self.memory_watch.is_none()
            && let Some(endpoint) = &self.controller
        {
            self.memory_watch = Some(MetricWatch::spawn(endpoint.clone(), diagnostics::watch_memory));
        }
        self.launched_engine = engine;
        self.launched_version = live.filter(|row| row.details_available).and_then(|row| row.engine_version.clone());
        if let Some((started_at, source, totals)) = traffic {
            #[cfg(not(target_os = "macos"))]
            {
                self.traffic_watch = None;
            }
            self.packet_traffic.sample(Instant::now(), started_at, source, totals);
        }
        self.packet_tunnel_attached = engine.is_some();
    }

    pub(crate) fn rule_provider_home(&self) -> (Engine, PathBuf) {
        let engine = self.launched_engine.unwrap_or(self.engine);
        #[cfg(any(target_os = "ios", target_os = "macos", test))]
        if let Some(home) = &self.ios_resource_dir { return (engine, home.clone()); }
        let home = match engine {
            Engine::Mihomo => &self.home_dir,
            Engine::Rust => &self.work_dir,
        };
        (engine, home.clone())
    }

    #[cfg(any(target_os = "ios", target_os = "macos"))]
    pub(crate) fn packet_geodata_dir(&self) -> Option<PathBuf> {
        let resources = self.ios_resource_dir.as_ref()?;
        if self.launched_engine.unwrap_or(self.engine) == Engine::Rust {
            // Matches the writable directory selected by the native Rust extension.
            let cache = resources.join(".billow-geodata");
            if cache.is_dir() { return Some(cache); }
        }
        Some(resources.clone())
    }

    pub(crate) fn invalidate_node_catalog(&mut self) {
        self.catalog_updated = None;
        self.provider_catalog = None;
    }

    fn clear_smart_history(&mut self, endpoint: &ControllerEndpoint, profile: &str) -> Result<(), String> {
        diagnostics::clear_smart_cache(endpoint, Some(profile))?;
        // Reset the local summary even if the next /proxies read fails.
        Arc::make_mut(&mut self.cached_catalog).forget_smart_selection();
        self.catalog_updated = None;
        Ok(())
    }

    // The home dashboard polls once per second. A full /proxies response serializes
    // every node, group and delay history in the kernel, even when only traffic changed.
    fn refresh_node_catalog(&mut self, endpoint: &ControllerEndpoint) {
        if self.catalog_updated.is_some_and(|at| at.elapsed() < Duration::from_secs(5)) {
            return;
        }
        if let Ok(mut catalog) = nodes::fetch_catalog(endpoint) {
            if self.provider_catalog.as_ref().is_none_or(|(at, _)| at.elapsed() >= Duration::from_secs(30)) {
                if let Ok(providers) = nodes::fetch_provider_catalog(endpoint) {
                    self.provider_catalog = Some((Instant::now(), providers));
                }
            }
            if let Some((_, providers)) = &self.provider_catalog {
                catalog.set_provider_catalog(providers);
            }
            self.cached_catalog = Arc::new(catalog);
            self.catalog_updated = Some(Instant::now());
        }
    }

    pub fn set_kernel_path(&mut self, path: Option<PathBuf>) {
        self.kernel_path = path;
    }

    pub fn set_rust_kernel_path(&mut self, path: Option<PathBuf>) {
        self.rust_path = path;
    }

    /// The binary the selected engine launches.
    fn engine_path(&self) -> Option<PathBuf> {
        match self.engine {
            Engine::Mihomo => self.kernel_path.clone(),
            Engine::Rust => self.rust_path.clone(),
        }
    }

    pub fn set_bundled_resources(&mut self, resources: PathBuf) {
        self.bundled_resources = Some(resources);
    }

    pub fn shutdown(&mut self) {
        self.stop();
    }

    pub fn running_kernel_path(&mut self) -> Option<PathBuf> {
        if self.running() { self.launched_kernel.clone() } else { None }
    }

    fn stop(&mut self) {
        self.halt_metrics();
        if self.tun_active {
            if let Some(endpoint) = self.controller.as_ref() {
                nodes::patch_tun_disable(endpoint);
            }
        }
        if self.launched_engine == Some(Engine::Rust) {
            if let (Some(endpoint), Some(instance), Some(yaml)) =
                (&self.controller, &self.launched_identity, &self.last_requested_yaml)
            {
                let profile = serde_yaml::from_str::<Value>(yaml).ok().and_then(|config|
                    read_string(config.get("profile")?, "x-billow-profile-id"));
                if let Some(profile) = profile {
                    if let Err(message) = diagnostics::checkpoint_smart_cache(endpoint, &profile, instance) {
                        diagnostics::push_logs(&mut self.pending_logs, vec![LogView {
                            level: "warning".into(), message, time_ms: now_ms(), hint: None, hint_kind: None,
                        }]);
                    }
                }
            }
        }
        if let Some(mut child) = self.child.take() {
            #[cfg(unix)]
            {
                let pid = child.id();
                // procps 3.3.x can interpret a bare negative PID as options and
                // signal process group 0 (the app/runner) instead of this child.
                let _ = Command::new("kill")
                    .args(["-TERM", "--", &format!("-{pid}")])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let _ = Command::new("kill")
                    .args(["-TERM", &pid.to_string()])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                for _ in 0..15 {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                if matches!(child.try_wait(), Ok(None)) {
                    let _ = Command::new("kill")
                        .args(["-KILL", "--", &format!("-{pid}")])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
            }
            if matches!(child.try_wait(), Ok(None)) {
                let _ = child.kill();
            }
            let _ = child.wait();
            #[cfg(all(unix, not(target_os = "android")))]
            remove_kernel_pid(&self.work_dir, child.id());
        }
        #[cfg(target_os = "windows")]
        drop(self.elevated.take());
        #[cfg(target_os = "windows")]
        drop(self.service.take());
        if let Some(path) = self.config_path.take() {
            let _ = fs::remove_file(path);
        }
        self.last_requested_yaml = None;
        self.controller = None;
        self.launched_kernel = None;
        self.launched_engine = None;
        self.launched_identity = None;
        self.launched_version = None;
        self.launched_privileged = false;
        self.tun_active = false;
        // `launch` calls `stop` before spawning and must still see the fd the
        // caller handed over for this launch; only `set_tun_fd(None)` clears it.
        self.cached_catalog = Arc::default();
        self.invalidate_node_catalog();
        self.log_buffer = None;
        self.exit_detail = None;
        self.totals = None;
        self.connection_total = None;
        self.smart_events.clear();
        self.connections_error = None;
        self.started = None;
        self.pending_failure_hint = None;
    }

    fn fail_start(&mut self, reason: Option<String>) -> String {
        let logs = self.log_buffer.take();
        let exit_detail = self.exit_detail.clone();
        self.stop();
        let lines = logs.map(|buffer| buffer.drain_after_exit()).unwrap_or_default();
        let error_line = lines.iter().rev().find(|line| line.level == "error");
        self.pending_failure_hint = error_line.and_then(|line| friendly_listen_error_parts(&line.message).1);
        let message = reason.unwrap_or_else(|| {
            let detail = error_line.map(|line| friendly_listen_error(&line.message));
            let status = exit_detail.map(|status| format!("（{status}）")).unwrap_or_default();
            match detail {
                Some(detail) => crate::i18n::tr_args(
                    crate::i18n::Key::LaunchFailed,
                    &[("status", &status), ("detail", &detail)],
                ),
                None => crate::i18n::tr_args(crate::i18n::Key::LaunchExitedEarly, &[("status", &status)]),
            }
        });
        diagnostics::push_logs(&mut self.pending_logs, lines);
        message
    }

    fn halt_metrics(&mut self) {
        #[cfg(any(target_os = "ios", target_os = "macos", test))]
        if let Some(watch) = self.controller_logs.take() {
            watch.halt();
            if let Some(lines) = watch.latest.lock().unwrap_or_else(|e| e.into_inner()).take() {
                diagnostics::push_logs(&mut self.pending_logs, lines);
            }
        }
        self.set_controller_metrics(None, false);
    }

    pub(crate) fn set_controller_metrics(&mut self, traffic: Option<TrafficCadence>, memory: bool) {
        let mut prior_stream = None;
        if self.traffic_watch.as_ref().is_some_and(|(cadence, _)| Some(*cadence) != traffic)
            && let Some((_, watch)) = self.traffic_watch.take()
        {
            watch.halt();
            if traffic.is_some() {
                prior_stream = watch.latest();
            }
        }
        if !memory {
            self.memory_watch = None;
        }
        if let Some(endpoint) = &self.controller {
            if let Some(cadence) = traffic
                && self.traffic_watch.is_none()
            {
                self.traffic_watch = Some(watch_traffic(endpoint.clone(), cadence, prior_stream));
            }
            if memory && self.memory_watch.is_none() {
                self.memory_watch = Some(MetricWatch::spawn(endpoint.clone(), diagnostics::watch_memory));
            }
        }
    }

    pub(crate) fn kernel_session(&self) -> Option<KernelSession> {
        #[cfg(any(target_os = "ios", target_os = "macos", test))]
        if self.packet_tunnel_attached {
            return self.packet_session.as_ref().and_then(|(_, started)| {
                started.map(KernelSession::PacketTunnel)
            });
        }
        self.started.map(KernelSession::Process)
    }

    #[cfg(test)]
    pub(crate) fn attach_test_controller(
        &mut self,
        endpoint: ControllerEndpoint,
        catalog: nodes::RuntimeCatalog,
        session_id: u64,
    ) {
        self.packet_tunnel_attached = true;
        self.packet_session = Some((PathBuf::new(), Some(session_id)));
        self.launched_engine = Some(Engine::Rust);
        self.controller = Some(endpoint);
        self.cached_catalog = Arc::new(catalog);
        self.catalog_updated = Some(Instant::now());
    }

    fn live_traffic_sample(&self) -> Option<TrafficRate> {
        self.traffic_watch.as_ref()?.1.latest()
    }

    pub(crate) fn streamed_idle_traffic(&self) -> Option<TrafficTotals> {
        let sample = self.live_traffic_sample()?;
        let (totals, count) = sample.summary(Instant::now())?;
        (count == 0).then_some(totals)
    }

    #[cfg(target_os = "android")]
    pub(crate) fn android_traffic_sample(&mut self) -> Option<TrafficRate> {
        if !self.running() {
            return None;
        }
        self.live_traffic_sample().filter(|sample| sample.is_fresh(Instant::now()))
    }
}

type LogReader = (Box<dyn Read + Send>, bool);

struct CapturedLogs {
    lines: Arc<Mutex<Vec<LogView>>>,
    finished: Arc<AtomicUsize>,
    readers: usize,
}

impl CapturedLogs {
    fn drain_after_exit(&self) -> Vec<LogView> {
        // try_wait can observe exit before the reader threads consume the final
        // fatal line. Bound the wait in case a descendant still holds a pipe.
        let deadline = Instant::now() + Duration::from_millis(200);
        while self.finished.load(Ordering::Acquire) < self.readers && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::mem::take(&mut *self.lines.lock().unwrap_or_else(|p| p.into_inner()))
    }
}

fn spawn_log_buffer(streams: Vec<LogReader>) -> CapturedLogs {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let finished = Arc::new(AtomicUsize::new(0));
    let readers = streams.len();
    for (stream, stderr) in streams {
        let shared = Arc::clone(&lines);
        let done = Arc::clone(&finished);
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stream);
            let mut chunk = Vec::new();
            let mut truncated = false;
            loop {
                chunk.clear();
                // Bound a single unstructured panic/dyld line as well as the log count.
                match (&mut reader).take(8192).read_until(b'\n', &mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let complete = chunk.last() == Some(&b'\n');
                if !truncated {
                    let text = String::from_utf8_lossy(&chunk);
                    let text = text.trim();
                    if !text.is_empty() {
                        let item = diagnostics::parse_log_line(text).unwrap_or_else(|| {
                            let (hint, hint_kind) = diagnostics::log_hint(text);
                            let startup = text.starts_with("features: mixed-inbound(")
                                || (text.starts_with("instance=") && parse_kernel_identity(text).is_some());
                            LogView {
                                level: if stderr && !startup { "error" } else { "info" }.to_string(),
                                message: text.to_string(),
                                time_ms: now_ms(),
                                hint,
                                hint_kind,
                            }
                        });
                        let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                        diagnostics::push_logs(&mut guard, vec![item]);
                    }
                }
                truncated = !complete;
            }
            done.fetch_add(1, Ordering::Release);
        });
    }
    CapturedLogs { lines, finished, readers }
}

/// Parses the native kernel's identity line:
/// `instance=<uuid> pid=<n> version=<v> listen=<addr> …`.
fn parse_kernel_identity(message: &str) -> Option<(String, Option<String>, std::net::SocketAddr)> {
    let field = |name: &str| {
        let token = format!("{name}=");
        message.split_whitespace().find_map(|item| item.strip_prefix(token.as_str()))
    };
    let instance = field("instance")?.to_string();
    if instance.is_empty() || instance == "-" {
        return None;
    }
    let version = field("version").filter(|value| !value.is_empty() && *value != "-").map(str::to_string);
    let listen = field("listen")?.parse().ok()?;
    Some((instance, version, listen))
}

fn listener_accepts(addr: std::net::SocketAddr) -> bool {
    std::net::TcpStream::connect_timeout(&nodes::proxy_probe_addr(addr), Duration::from_millis(150)).is_ok()
}

impl Drop for ProcessRuntime {
    fn drop(&mut self) {
        self.stop();
    }
}

impl ProcessRuntime {
    fn seed_geodata(&self) -> Result<(), String> {
        #[cfg(target_os = "android")]
        {
            let apk = crate::kernel::android_app_dir("sourceDir")
                .ok_or_else(|| "无法读取安装包中的 GEO 数据".to_string())?;
            crate::bundled_geo::seed(&apk, &self.home_dir)?;
        }
        #[cfg(not(target_os = "android"))]
        if let Some(resources) = &self.bundled_resources {
            crate::bundled_geo::seed_directory(&resources.join("geo"), &self.home_dir)?;
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn apply_mac_tunnel(&mut self, yaml: &str, intent: PacketIntent) -> Result<(), String> {
        use crate::ios_vpn::{apply_rust_tunnel, PlatformTransport};
        let staging = self.packet_staging.as_ref().ok_or("Packet Tunnel 资源目录不可用")?
            .as_ref().map_err(ToString::to_string)?;
        let live = crate::ios_vpn::engine_states().map_err(|e| e.to_string())?
            .into_iter().find(|row| row.engine == "rust" && row.connected);
        let active_version = live.as_ref().map(|row| row.version.as_deref().unwrap_or(""));
        let prepare_only = intent == PacketIntent::SelectProfile && active_version.is_none();
        let applied = staging.with_staged_rust_resources(yaml, |version, directory| {
            if prepare_only {
                // System Settings may start this extension independently on its next launch.
                crate::ios_vpn::prepare_rust_resources(&PlatformTransport, version, directory)
            } else {
                apply_rust_tunnel(&PlatformTransport, version, directory, active_version, intent == PacketIntent::Restart)
            }
        });
        if !prepare_only && self.mac_packet_recovery {
            // A failed switch may have restored the previous version. Keep a
            // working VPN even if saving the recovery rule fails.
            if let Err(error) = crate::ios_vpn::set_mac_recovery(true) {
                self.pending_logs.push(diagnostics::failure_log(&format!("VPN 自动恢复设置失败：{error}")));
            }
        }
        if intent == PacketIntent::SelectProfile && applied.is_ok() {
            // prepare has committed current.json. The caller records the same
            // selection even if its subsequent preference read is unavailable.
            self.last_requested_yaml = Some(yaml.to_string());
            return Ok(());
        }
        let refreshed = self.refresh_mac_tunnel();
        applied.map_err(|e| e.to_string())?;
        refreshed?;
        if !self.packet_tunnel_attached { return Err("Packet Tunnel 已断开".into()); }
        self.last_requested_yaml = Some(yaml.to_string());
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn refresh_mac_tunnel(&mut self) -> Result<(), String> {
        let rows = crate::ios_vpn::engine_states().map_err(|error| error.to_string())?;
        let installed = rows.iter().find(|row| row.engine == "rust" && row.installed);
        self.ios_resource_dir = installed.and_then(|row| row.resource_dir.clone());
        self.attach_packet_tunnel(installed.filter(|row| row.connected));
        Ok(())
    }

    fn launch(&mut self, config_yaml: &str, force: bool) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        if crate::ios_vpn::mac_packet_tunnel() {
            return self.apply_mac_tunnel(config_yaml, if force { PacketIntent::Restart } else { PacketIntent::Connect });
        }
        if cfg!(target_os = "ios") {
            return self.reload_config(config_yaml);
        }
        let Some(path) = self.engine_path() else {
            return Err(missing_kernel());
        };
        if !path.is_file() {
            return Err(missing_kernel());
        }
        self.seed_geodata()?;
        let priv_now = kernel_file_privileged(&path);
        let tun_requested = yaml_tun_enabled(config_yaml);
        // Android stages its `tun` block away before this point, so a Rust
        // launch with `tun.enable: true` here means the desktop creator path.
        let desktop_tun = self.engine == Engine::Rust && tun_requested;
        #[cfg(target_os = "windows")]
        let needs_elevation = tun_requested && !crate::elevation::is_admin();
        #[cfg(target_os = "windows")]
        let can_reload = !needs_elevation || self.elevated.is_some() || self.service.is_some();
        #[cfg(not(target_os = "windows"))]
        let can_reload = true;
        // A forced restart skips both the no-op and the hot-reload path.
        if !force && can_reload && self.running()
            && self.launched_kernel.as_ref() == Some(&path)
            && self.launched_engine == Some(self.engine)
            && self.launched_privileged == priv_now
        {
            if self.last_requested_yaml.as_deref() == Some(config_yaml) {
                let config: Value = serde_yaml::from_str(config_yaml).unwrap_or(Value::Null);
                let mixed = read_i64(&config, "mixed-port")
                    .and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0);
                let tun = config.get("tun").and_then(|t| t.get("enable")).and_then(Value::as_bool) == Some(true);
                if self.controller.as_ref().is_none_or(|endpoint| nodes::listeners_ready(endpoint, mixed, tun)) {
                    return Ok(());
                }
            }
            #[cfg(not(target_os = "android"))]
            if let Some(endpoint) = self.controller.clone() {
                let _ = fs::create_dir_all(&self.work_dir);
                let effective_yaml = nodes::rewrite_controller_endpoint(config_yaml, &endpoint);
                let config: Value = serde_yaml::from_str(&effective_yaml).unwrap_or(Value::Null);
                let mixed = read_i64(&config, "mixed-port")
                    .and_then(|p| u16::try_from(p).ok())
                    .filter(|p| *p > 0);
                let tun = config
                    .get("tun")
                    .and_then(|t| t.get("enable")
                    .and_then(Value::as_bool))
                    == Some(true);
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                let next_path = self.work_dir.join(format!("runtime-{nanos}.yaml"));
                let _ = fs::write(&next_path, &effective_yaml);
                let put = if self.engine == Engine::Rust { nodes::put_rust_config } else { nodes::put_config };
                match put(&endpoint, &effective_yaml) {
                    Ok(()) => {
                        let deadline = Instant::now() + Duration::from_secs(5);
                        let mut ready = false;
                        while Instant::now() < deadline {
                            if !self.running() {
                                break;
                            }
                            if nodes::listeners_ready(&endpoint, mixed, tun) {
                                ready = true;
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        if ready {
                            remove_stale_runtime_configs(&self.work_dir, &next_path);
                            self.config_path = Some(next_path);
                            self.last_requested_yaml = Some(config_yaml.to_string());
                            self.tun_active = tun;
                            self.cached_catalog = Arc::default();
                            self.invalidate_node_catalog();
                            return Ok(());
                        }
                        let _ = fs::remove_file(&next_path);
                    }
                    Err(err) => {
                        let _ = fs::remove_file(&next_path);
                        let (message, hint) = friendly_listen_error_parts(&err);
                        let keep_running = match hint {
                            Some(FailureHint::Tun) => !err.contains("TUN restore failed:"),
                            Some(FailureHint::Port) => true,
                            _ => err.contains("listen tcp "),
                        };
                        if keep_running && self.running() {
                            self.pending_failure_hint = hint;
                            return Err(message);
                        }
                    }
                }
            }
        }
        fs::create_dir_all(&self.work_dir).map_err(|_| "配置没有写入".to_string())?;
        // Prefer the optional Windows background service when available (R4),
        // transparently falling back to the per-launch UAC helper (`elevation.rs`)
        // when the service is not installed, stopped, or unreachable.
        #[cfg(target_os = "windows")]
        let mut service_session = if needs_elevation {
            match crate::win_service::WinServiceSession::try_connect() {
                Ok(session) => Some(session),
                Err(reason) => {
                    eprintln!(
                        "[billow] {}",
                        crate::i18n::tr_args(
                            crate::i18n::Key::WinServiceFallback,
                            &[("reason", &reason)],
                        )
                    );
                    None
                }
            }
        } else {
            None
        };
        // A live elevated helper starts the next kernel itself, so a restart with TUN needs no
        // second UAC prompt. It keeps the old kernel until the new launch request arrives, and
        // its stdout reader keeps feeding the existing log buffer.
        #[cfg(target_os = "windows")]
        let mut reused = if needs_elevation && service_session.is_none() {
            self.elevated.take().filter(|helper| helper.running())
        } else { None };
        #[cfg(target_os = "windows")]
        let reused_logs = if reused.is_some() { self.log_buffer.take() } else { None };
        #[cfg(not(target_os = "windows"))]
        let reused_logs: Option<CapturedLogs> = None;
        // Consent/handshake precedes shutdown, so cancelling UAC leaves the old session intact.
        #[cfg(target_os = "windows")]
        let mut elevated = if needs_elevation && service_session.is_none() && reused.is_none() {
            Some(crate::elevation::ElevatedKernel::prepare()?)
        } else { None };
        self.stop();
        #[cfg(all(unix, not(target_os = "android")))]
        reap_stale_unix_kernel(&self.work_dir);
        let effective_yaml = ensure_free_controller_port(config_yaml);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let config_path = self.work_dir.join(format!("runtime-{nanos}.yaml"));
        fs::write(&config_path, &effective_yaml).map_err(|_| "配置没有写入".to_string())?;
        let controller = nodes::controller_from_yaml(&effective_yaml);
        let mut command = Command::new(&path);
        let config: Value = serde_yaml::from_str(&effective_yaml).unwrap_or(Value::Null);
        let tun = config.get("tun").and_then(|t| t.get("enable")).and_then(Value::as_bool) == Some(true);
        match self.engine {
            Engine::Mihomo => {
                command.arg("-d").arg(&self.home_dir);
                command.arg("-f").arg(&config_path);
            }
            Engine::Rust => {
                command.env("BILLOW_MANAGED_PROFILE", "1");
                command.arg(&config_path).arg("--geosite-dir").arg(&self.home_dir);
            }
        }
        #[cfg(target_os = "android")]
        if self.engine == Engine::Rust {
            let state = crate::android_kernel_network_state();
            command.env("BILLOW_NETWORK_OFFLINE", if state.offline { "1" } else { "0" });
            command.env("BILLOW_NETWORK_SLEEPING", if state.sleeping { "1" } else { "0" });
        }
        // Android hands the established VpnService TUN to the Rust process as
        // an inherited fd (close-on-exec is cleared only in the child),
        // never as a `tun.file-descriptor` YAML key. Desktop has no such fd.
        if self.engine == Engine::Rust {
            if let Some(fd) = self.tun_fd {
                // A child that exited on its own leaves the number behind; the
                // VpnService may also have released it on revoke. Only a live
                // descriptor can be inherited, otherwise the next process would
                // poll a reused number (or fail on a closed one).
                match live_tun_fd_argument(fd, descriptor_is_open) {
                    Some(value) => {
                        #[cfg(target_os = "android")]
                        {
                            takeover::inherit_vpn_tunnel(&mut command, Some(i64::from(fd)))?;
                            if let Some(socket) = takeover::process_lookup_socket() {
                                command.env("BILLOW_ANDROID_PROCESS_SOCKET", socket);
                            }
                        }
                        command.arg("--tun-fd").arg(value);
                    }
                    None => self.tun_fd = None,
                }
            }
            // Desktop: `tun.enable: true` in this launch's YAML means the
            // native kernel creates the device itself.
            if desktop_tun {
                command.arg("--tun");
            }
        }
        #[cfg(target_os = "android")]
        if self.engine == Engine::Mihomo {
            if tun {
                takeover::inherit_vpn_tunnel(&mut command, read_i64(&config["tun"], "file-descriptor"))?;
            }
            // Balance memory pressure (avoid Android LMK kills) vs GC CPU wakeups on mobile.
            if std::env::var_os("GOGC").is_none() {
                command.env("GOGC", "50");
            }
            if std::env::var_os("GOMEMLIMIT").is_none() {
                command.env("GOMEMLIMIT", "160MiB");
            }
        }
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // Own process group so stopping the kernel does not signal this app.
            command.process_group(0);
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000); // CREATE_NO_WINDOW
        }
        // A kernel orphaned by an earlier app process still holds the mixed and
        // controller ports; every new start would fail with "address in use".
        // A reused helper or live Windows service stops and awaits the previous
        // privileged kernel itself before spawning the replacement.
        #[cfg(target_os = "windows")]
        if reused.is_none() && service_session.is_none() {
            let stuck = kernel_root(&path)
                .map(|root| crate::win_process::end_stray_kernels(&root, None))
                .unwrap_or_default();
            if !stuck.is_empty() {
                let _ = fs::remove_file(&config_path);
                let pids = stuck.iter().map(|stray| stray.pid.to_string()).collect::<Vec<_>>().join("、");
                return Err(format!(
                    "上次运行留下的内核（PID {pids}）仍占用端口，结束它需要管理员权限。请在任务管理器中结束该进程，或以管理员身份重新打开 Billow 后重试"
                ));
            }
        }
        #[cfg(not(target_os = "android"))]
        remove_stale_runtime_configs(&self.work_dir, &config_path);
        let started = Instant::now();
        let mut spawn_normal = || -> Result<Vec<LogReader>, String> {
            let mut child = command.spawn().map_err(|error| {
                let _ = fs::remove_file(&config_path);
                format!("{}：{error}", kernel_error())
            })?;
            #[cfg(target_os = "windows")]
            crate::win_process::bind_to_app_lifetime(&child);
            #[cfg(all(unix, not(target_os = "android")))]
            let _ = fs::write(self.work_dir.join("kernel.pid"), format!("{}\n{}", child.id(), path.display()));
            let mut streams: Vec<LogReader> = Vec::new();
            if let Some(stdout) = child.stdout.take() { streams.push((Box::new(stdout), false)); }
            if let Some(stderr) = child.stderr.take() { streams.push((Box::new(stderr), true)); }
            self.child = Some(child);
            Ok(streams)
        };
        #[cfg(target_os = "windows")]
        let streams = if let Some(mut svc) = service_session.take() {
            match svc.start(&path, &self.home_dir, &config_path, self.engine.as_str(), desktop_tun) {
                Ok(()) => {
                    let streams: Vec<LogReader> = svc
                        .take_stdout()
                        .into_iter()
                        .map(|stdout| (Box::new(stdout) as Box<dyn Read + Send>, true))
                        .collect();
                    self.service = Some(svc);
                    streams
                }
                Err(svc_err) => {
                    drop(svc);
                    let reason = svc_err.to_string();
                    eprintln!(
                        "[billow] {}",
                        crate::i18n::tr_args(
                            crate::i18n::Key::WinServiceFallback,
                            &[("reason", &reason)],
                        )
                    );
                    let mut fallback = crate::elevation::ElevatedKernel::prepare().map_err(|err| {
                        let _ = fs::remove_file(&config_path);
                        err
                    })?;
                    fallback
                        .start(&path, &self.home_dir, &config_path, self.engine.as_str(), desktop_tun)
                        .map_err(|error| {
                            let _ = fs::remove_file(&config_path);
                            format!("{}：{error}", kernel_error())
                        })?;
                    let streams: Vec<LogReader> = fallback
                        .take_stdout()
                        .into_iter()
                        .map(|stdout| (Box::new(stdout) as Box<dyn Read + Send>, true))
                        .collect();
                    self.elevated = Some(fallback);
                    streams
                }
            }
        } else if let Some(mut helper) = reused.take() {
            // The helper stops the previous kernel before starting this one.
            helper.start(&path, &self.home_dir, &config_path, self.engine.as_str(), desktop_tun).map_err(|error| {
                let _ = fs::remove_file(&config_path);
                format!("{}：{error}", kernel_error())
            })?;
            self.elevated = Some(helper);
            Vec::new()
        } else if let Some(mut helper) = elevated.take() {
            helper.start(&path, &self.home_dir, &config_path, self.engine.as_str(), desktop_tun).map_err(|error| {
                let _ = fs::remove_file(&config_path);
                format!("{}：{error}", kernel_error())
            })?;
            let streams: Vec<LogReader> = helper.take_stdout().into_iter()
                .map(|stdout| (Box::new(stdout) as Box<dyn Read + Send>, true)).collect();
            self.elevated = Some(helper);
            streams
        } else { spawn_normal()? };
        #[cfg(not(target_os = "windows"))]
        let streams = spawn_normal()?;
        let mixed = read_i64(&config, "mixed-port").and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0);
        self.started = Some(started);
        self.exit_detail = None;
        self.launched_kernel = Some(path);
        self.launched_engine = Some(self.engine);
        self.launched_identity = None;
        self.launched_version = None;
        self.launched_privileged = priv_now;
        self.tun_active = tun;
        self.config_path = Some(config_path);
        self.last_requested_yaml = Some(config_yaml.to_string());
        self.controller = controller;
        self.cached_catalog = Arc::default();
        self.log_buffer = Some(match reused_logs {
            // Same pipe, new kernel: start from an empty log like a fresh spawn would.
            Some(logs) => {
                logs.lines.lock().unwrap_or_else(|p| p.into_inner()).clear();
                logs
            }
            None => spawn_log_buffer(streams),
        });
        let wait = if self.engine == Engine::Rust || self.controller.is_some() {
            Duration::from_secs(25)
        } else {
            Duration::from_millis(300)
        };
        let deadline = Instant::now() + wait;
        loop {
            if self.engine == Engine::Rust {
                let state = self.log_buffer.as_ref().map(|logs| {
                    let lines = logs.lines.lock().unwrap_or_else(|p| p.into_inner());
                    let identity = lines
                        .iter()
                        .find_map(|line| parse_kernel_identity(&line.message));
                    let failure = identity.is_none().then(|| {
                        lines.iter().find(|line| line.level == "error").map(|line| line.message.clone())
                    }).flatten();
                    (identity, failure)
                });
                if let Some((Some((instance, version, listen)), _)) = &state {
                    self.launched_identity = Some(instance.clone());
                    self.launched_version = version.clone();
                    if listener_accepts(*listen) {
                        break;
                    }
                }
                if let Some((_, Some(message))) = state {
                    return Err(self.fail_start(Some(friendly_listen_error(&message))));
                }
                if !self.running() {
                    return Err(self.fail_start(None));
                }
                if Instant::now() >= deadline {
                    let reason = self.log_buffer.as_ref().and_then(|logs| logs.lines.lock().ok()?.last().map(|line| line.message.clone()));
                    let message = format!("内核初始化超时：{}", reason.as_deref().unwrap_or("请检查配置、端口占用和权限"));
                    return Err(self.fail_start(Some(message)));
                }
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            let failure = self.log_buffer.as_ref().and_then(|logs| {
                let lines = logs.lines.lock().unwrap_or_else(|p| p.into_inner());
                lines.iter().find(|line| line.level == "error" &&
                    (line.message.contains("Start Mixed")
                        || line.message.contains("Start HTTP")
                        || line.message.contains("Start SOCKS")
                        || line.message.contains("RESTful API")
                        || line.message.contains("Start TUN")))
                    .map(|line| line.message.clone())
            });
            if let Some(message) = failure {
                return Err(self.fail_start(Some(friendly_listen_error(&message))));
            }
            if !self.running() {
                return Err(self.fail_start(None));
            }
            if let Some(endpoint) = self.controller.as_ref() {
                if nodes::listeners_ready(endpoint, mixed, tun) { break; }
                if Instant::now() >= deadline {
                    let reason = self.log_buffer.as_ref().and_then(|logs| logs.lines.lock().ok()?.last().map(|line| line.message.clone()));
                    let message = format!("内核初始化超时：{}", reason.as_deref().unwrap_or("请检查网络、端口占用和 TUN 权限"));
                    return Err(self.fail_start(Some(message)));
                }
            } else if Instant::now() >= deadline { break; }
            std::thread::sleep(Duration::from_millis(20));
        }
        let (traffic, memory) = crate::controller_metrics_requested();
        self.set_controller_metrics(traffic, memory);
        Ok(())
    }
}

impl KernelLaunch for ProcessRuntime {
    fn start_or_reload(&mut self, config_yaml: &str) -> Result<(), String> {
        self.launch(config_yaml, false)
    }

    fn start_or_reload_with(&mut self, config_yaml: &str, force: bool) -> Result<(), String> {
        self.launch(config_yaml, force)
    }

    fn process_started(&self) -> Option<Instant> {
        self.started
    }

    fn engine(&self) -> Engine {
        self.engine
    }

    fn set_engine(&mut self, engine: Engine) {
        self.engine = engine;
    }

    fn set_tun_fd(&mut self, fd: Option<i32>) {
        self.tun_fd = fd;
    }

    fn tun_fd(&self) -> Option<i32> {
        self.tun_fd
    }

    fn executable_path(&self) -> Option<PathBuf> {
        self.engine_path()
    }

    fn identity(&self) -> Option<EngineIdentity> {
        let engine = self.launched_engine?;
        Some(EngineIdentity {
            engine,
            version: self.launched_version.clone(),
            instance: self.launched_identity.clone(),
        })
    }

    #[cfg(target_os = "macos")]
    fn select_packet_profile(&mut self, yaml: &str) -> Result<(), String> {
        self.apply_mac_tunnel(yaml, PacketIntent::SelectProfile)
    }

    #[cfg(target_os = "macos")]
    fn publish_packet_inbound_config(&mut self, yaml: &str) -> Result<(), String> {
        use crate::ios_vpn::{prepare_rust_inbound_resources, prepare_rust_resources, PlatformTransport};
        let staging = self.packet_staging.as_ref().ok_or("Packet Tunnel 资源目录不可用")?
            .as_ref().map_err(ToString::to_string)?;
        staging.with_staged_rust_resources(yaml, |version, directory| {
            if !self.packet_tunnel_attached {
                return prepare_rust_resources(&PlatformTransport, version, directory);
            }
            let (resource_dir, started_at_ms) = self.packet_session.as_ref()
                .ok_or_else(|| crate::ios_vpn::IosVpnError::host("VPN 未确认当前资源版本"))?;
            let running = resource_dir.file_name().and_then(|name| name.to_str())
                .ok_or_else(|| crate::ios_vpn::IosVpnError::host("VPN 资源版本无效"))?;
            prepare_rust_inbound_resources(&PlatformTransport, version, directory, running, *started_at_ms)
        }).map_err(|error| error.to_string())
    }

    #[cfg(target_os = "macos")]
    fn packet_session_start(&self) -> Option<u64> {
        self.packet_session.as_ref().and_then(|(_, started)| *started)
    }

    #[cfg(target_os = "ios")]
    fn select_packet_profile(&mut self, yaml: &str) -> Result<(), String> {
        let staging = self.packet_staging.as_ref().ok_or("Packet Tunnel 资源目录不可用")?
            .as_ref().map_err(ToString::to_string)?;
        staging.prepare_ios(yaml, None, Some(self.engine.as_str()), self.engine == Engine::Rust)
            .map(|_| ()).map_err(|error| error.to_string())
    }

    #[cfg(target_os = "macos")]
    fn refresh_packet_status(&mut self) -> Result<(), String> {
        self.refresh_mac_tunnel()
    }

    #[cfg(target_os = "ios")]
    fn refresh_packet_status(&mut self) -> Result<(), String> {
        let rows = crate::ios_vpn::engine_states().map_err(|error| error.to_string())?;
        self.attach_packet_tunnel(rows.iter().find(|row| row.connected));
        Ok(())
    }

    fn disconnect_packet_tunnel(&mut self) -> Result<(), String> {
        let result = crate::ios_vpn::disconnect_tunnel(&crate::ios_vpn::PlatformTransport);
        #[cfg(target_os = "macos")]
        let refreshed = self.refresh_mac_tunnel();
        result.map_err(|error| error.to_string())?;
        #[cfg(target_os = "macos")]
        refreshed?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn set_packet_recovery(&mut self, enabled: bool) -> Result<(), String> {
        crate::ios_vpn::set_mac_recovery(enabled).map_err(|error| error.to_string())?;
        self.mac_packet_recovery = enabled;
        Ok(())
    }

    fn stop_kernel(&mut self) {
        self.stop();
        #[cfg(all(unix, not(target_os = "android")))]
        reap_stale_unix_kernel(&self.work_dir);
    }

    /// Runs the target binary in its own validation mode before the caller
    /// releases a live session. Mihomo uses `-t`; the native kernel `--check`.
    fn validate_config(&mut self, config_yaml: &str) -> Result<(), String> {
        if crate::ios_vpn::mac_packet_tunnel() {
            return Err("此版本仅支持 Rust Packet Tunnel".into());
        }
        let Some(path) = self.engine_path() else {
            return Err(missing_kernel());
        };
        if !path.is_file() {
            return Err(missing_kernel());
        }
        if self.engine == Engine::Rust {
            self.seed_geodata()?;
        }
        fs::create_dir_all(&self.work_dir).map_err(|_| "配置没有写入".to_string())?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let config_path = self.work_dir.join(format!("validate-{nanos}.yaml"));
        fs::write(&config_path, config_yaml).map_err(|_| "配置没有写入".to_string())?;
        let mut command = Command::new(&path);
        match self.engine {
            Engine::Mihomo => {
                command.arg("-t").arg("-d").arg(&self.home_dir).arg("-f").arg(&config_path);
            }
            Engine::Rust => {
                // Older standalone kernels bind their primary listener during
                // --check. Keep port 0 for those installed binaries.
                command.env("BILLOW_MANAGED_PROFILE", "1");
                command.arg(&config_path).arg("--geosite-dir").arg(&self.home_dir);
                command.arg("--check").arg("--port").arg("0");
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000); // CREATE_NO_WINDOW
        }
        let output = command.stdin(Stdio::null()).output();
        let _ = fs::remove_file(&config_path);
        let output = output.map_err(|error| format!("{}：{error}", kernel_error()))?;
        if output.status.success() {
            return Ok(());
        }
        let mut text = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if text.is_empty() {
            text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        }
        let detail = text
            .lines()
            .rev()
            .find(|line| !line.trim().is_empty())
            .unwrap_or("配置未通过内核校验")
            .chars()
            .take(400)
            .collect::<String>();
        Err(detail)
    }

    fn take_failure_hint(&mut self) -> Option<FailureHint> {
        self.pending_failure_hint.take()
    }

    fn running(&mut self) -> bool {
        #[cfg(any(target_os = "ios", target_os = "macos", test))]
        if self.packet_tunnel_attached { return true; }
        let alive = match self.child.as_mut() {
            Some(child) => match child.try_wait() {
                Ok(None) => true,
                Ok(Some(status)) => {
                    self.exit_detail = Some(status.code().map(|code| format!("退出码 {code}"))
                        .unwrap_or_else(|| status.to_string()));
                    false
                }
                Err(error) => {
                    self.exit_detail = Some(format!("读取进程状态失败：{error}"));
                    false
                }
            },
            None => false,
        };
        #[cfg(target_os = "windows")]
        let alive = alive
            || self.elevated.as_ref().is_some_and(|helper| helper.running())
            || self.service.as_ref().is_some_and(|svc| svc.running());
        if !alive {
            #[cfg(target_os = "windows")]
            {
                self.elevated = None;
                self.service = None;
            }
            #[cfg(all(unix, not(target_os = "android")))]
            if let Some(child) = &self.child {
                remove_kernel_pid(&self.work_dir, child.id());
            }
            self.child = None;
            self.controller = None;
            self.launched_kernel = None;
            self.launched_engine = None;
            self.launched_identity = None;
            self.launched_version = None;
            self.cached_catalog = Arc::default();
            self.invalidate_node_catalog();
            self.halt_metrics();
        }
        alive
    }

    fn select_proxy(&mut self, group: &str, node: &str) -> Result<(), String> {
        if !self.running() {
            return Err(KERNEL_DOWN.to_string());
        }
        let Some(endpoint) = self.controller.clone() else {
            return Err(KERNEL_DOWN.to_string());
        };
        nodes::put_selection(&endpoint, group, node)?;
        self.catalog_updated = None;
        Ok(())
    }

    fn unfix_proxy(&mut self, group: &str) -> Result<(), String> {
        if !self.running() {
            return Err(KERNEL_DOWN.to_string());
        }
        let Some(endpoint) = self.controller.clone() else {
            return Err(KERNEL_DOWN.to_string());
        };
        nodes::delete_selection(&endpoint, group)?;
        self.catalog_updated = None;
        Ok(())
    }

    fn close_previous_group_connections(&mut self, group: &str, selected: &str) -> Result<Vec<String>, String> {
        let endpoint = self.controller().ok_or_else(|| KERNEL_DOWN.to_string())?;
        diagnostics::close_previous_group_connections(&endpoint, group, selected)
    }

    fn probe_delays(&mut self, _group: &str, names: &[String]) -> Result<Vec<NodeDelay>, String> {
        if !self.running() {
            return Err(KERNEL_DOWN.to_string());
        }
        let Some(endpoint) = self.controller.clone() else {
            return Err(KERNEL_DOWN.to_string());
        };
        self.catalog_updated = None;
        nodes::fetch_provider_delays(&endpoint, names, &self.cached_catalog, &mut |_, _, _| {})
    }

    fn probe_delays_with_progress(
        &mut self,
        _group: &str,
        names: &[String],
        on_result: &mut dyn FnMut(&str, Option<u64>, bool),
    ) -> Result<Vec<NodeDelay>, String> {
        if !self.running() {
            return Err(KERNEL_DOWN.to_string());
        }
        let Some(endpoint) = self.controller.clone() else {
            return Err(KERNEL_DOWN.to_string());
        };
        self.catalog_updated = None;
        nodes::fetch_provider_delays(&endpoint, names, &self.cached_catalog, on_result)
    }

    fn reload_config(&mut self, config_yaml: &str) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        if crate::ios_vpn::mac_packet_tunnel() {
            if !self.packet_tunnel_attached { return Err(KERNEL_DOWN.to_string()); }
            return self.apply_mac_tunnel(config_yaml, PacketIntent::Connect);
        }
        if !self.running() {
            return Err(KERNEL_DOWN.to_string());
        }
        if self.last_requested_yaml.as_deref() == Some(config_yaml) {
            return Ok(());
        }
        let Some(endpoint) = self.controller.clone() else {
            return Err(KERNEL_DOWN.to_string());
        };
        let effective_yaml = nodes::rewrite_controller_endpoint(config_yaml, &endpoint);
        let put = if self.engine == Engine::Rust { nodes::put_rust_config } else { nodes::put_config };
        put(&endpoint, &effective_yaml)?;
        self.last_requested_yaml = Some(config_yaml.to_string());
        self.cached_catalog = Arc::default();
        self.invalidate_node_catalog();
        Ok(())
    }

    fn patch_inbound_config(
        &mut self, fields: &serde_json::Map<String, serde_json::Value>, config_yaml: Option<&str>,
    ) -> Result<(), nodes::ConfigRequestError> {
        if !self.running() || self.launched_engine != Some(Engine::Rust) {
            return Err(nodes::ConfigRequestError::Rejected(KERNEL_DOWN.to_string()));
        }
        let endpoint = self.controller.as_ref()
            .ok_or_else(|| nodes::ConfigRequestError::Rejected(KERNEL_DOWN.to_string()))?;
        nodes::patch_inbound_config(endpoint, fields)?;
        self.last_requested_yaml = config_yaml.map(str::to_string);
        Ok(())
    }

    fn live_packet_config(&mut self) -> Result<serde_json::Value, String> {
        if self.launched_engine != Some(Engine::Rust) { return Err(KERNEL_DOWN.to_string()); }
        let endpoint = self.controller.as_ref().ok_or_else(|| KERNEL_DOWN.to_string())?;
        nodes::fetch_configs(endpoint, Duration::from_secs(2))
    }

    fn node_catalog(&mut self) -> Arc<nodes::RuntimeCatalog> {
        if !self.running() {
            return Arc::default();
        }
        if let Some(endpoint) = self.controller.clone() {
            self.refresh_node_catalog(&endpoint);
        }
        self.cached_catalog.clone()
    }

    fn connections(&mut self) -> Vec<ConnectionView> {
        self.smart_events.clear();
        if !self.running() {
            return Vec::new();
        }
        let Some(endpoint) = self.controller.clone() else {
            return Vec::new();
        };
        let reading = diagnostics::fetch_connections_with_totals(&endpoint);
        self.smart_events = reading.smart_events;
        self.totals = reading.totals.or(self.totals);
        self.connection_total = Some(reading.total);
        self.connections_error = reading.error;
        reading.rows
    }

    fn connection_summary(&mut self) -> Option<diagnostics::ConnectionsReading> {
        let endpoint = self.controller.as_ref()?;
        let streamed = self.live_traffic_sample()
            .and_then(|sample| sample.summary(Instant::now()));
        let summary = if let Some((mut totals, total)) = streamed {
            // The last detail page or fallback request may have read newer
            // counters. Keep the cumulative display monotonic in this session.
            if let Some(previous) = self.totals {
                totals.upload = totals.upload.max(previous.upload);
                totals.download = totals.download.max(previous.download);
            }
            diagnostics::ConnectionsReading { totals: Some(totals), total, ..Default::default() }
        } else {
            diagnostics::fetch_connection_summary(endpoint)
        };
        self.totals = summary.totals.or(self.totals);
        #[cfg(any(target_os = "ios", target_os = "macos", test))]
        let summary = diagnostics::ConnectionsReading {
            totals: self.packet_traffic.totals.or(summary.totals),
            ..summary
        };
        Some(summary)
    }

    fn smart_events(&self) -> Vec<diagnostics::SmartEventView> { self.smart_events.clone() }

    fn connection_total(&mut self) -> Option<usize> {
        self.connection_total
    }

    fn connections_error(&mut self) -> Option<String> {
        self.connections_error.clone()
    }

    fn kernel_memory(&mut self) -> Option<u64> {
        if !self.running() {
            return None;
        }
        #[cfg(any(target_os = "ios", target_os = "macos", test))]
        if self.packet_tunnel_attached && self.packet_memory.is_some() { return self.packet_memory; }
        self.memory_watch.as_ref().and_then(MetricWatch::latest)
    }

    fn kernel_uptime_secs(&mut self) -> Option<u64> {
        if !self.running() {
            return None;
        }
        self.started.map(|start| start.elapsed().as_secs())
    }

    fn connection_totals(&mut self) -> Option<TrafficTotals> {
        #[cfg(any(target_os = "ios", target_os = "macos", test))]
        if let Some(totals) = self.packet_traffic.totals { return Some(totals); }
        self.totals
    }

    fn controller(&mut self) -> Option<ControllerEndpoint> {
        if !self.running() {
            return None;
        }
        self.controller.clone()
    }

    fn take_exit_detail(&mut self) -> Option<String> {
        let detail = self.exit_detail.take()?;
        if let Some(buffer) = self.log_buffer.take() {
            diagnostics::push_logs(&mut self.pending_logs, buffer.drain_after_exit());
        }
        Some(detail)
    }

    fn pull_logs(&mut self) -> Vec<LogView> {
        let mut lines = std::mem::take(&mut self.pending_logs);
        #[cfg(any(target_os = "ios", target_os = "macos", test))]
        if let Some(watch) = &self.controller_logs {
            if let Some(pending) = watch.latest.lock().unwrap_or_else(|e| e.into_inner()).take() {
                diagnostics::push_logs(&mut lines, pending);
            }
        }
        if let Some(buffer) = &self.log_buffer {
            let mut guard = buffer.lines.lock().unwrap_or_else(|p| p.into_inner());
            diagnostics::push_logs(&mut lines, std::mem::take(&mut *guard));
        }
        lines
    }

    fn set_mode(&mut self, mode: &str) -> Result<(), String> {
        if !self.running() {
            return Ok(());
        }
        let Some(endpoint) = self.controller.clone() else {
            return Ok(());
        };
        nodes::patch_mode(&endpoint, mode)
    }

    fn traffic(&mut self) -> Option<(u64, u64)> {
        if !self.running() {
            return None;
        }
        #[cfg(any(target_os = "ios", target_os = "macos", test))]
        if self.packet_traffic.totals.is_some() { return self.packet_traffic.rate; }
        self.live_traffic_sample()?.recent(Instant::now())
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct DiskState<'a> {
    #[serde(default)]
    next_id: u64,
    #[serde(default)]
    active_id: Option<String>,
    #[serde(default)]
    home_failure: Option<String>,
    #[serde(default)]
    home_failure_hint: Option<FailureHint>,
    #[serde(default)]
    tun_wanted: bool,
    #[serde(default)]
    excluded_packages: Vec<String>,
    /// Allowlist for the include app mode.
    #[serde(default)]
    included_packages: Vec<String>,
    #[serde(default)]
    app_mode: String,
    #[serde(default)]
    proxy_host: Option<String>,
    #[serde(default)]
    proxy_port: Option<u16>,
    #[serde(default)]
    profiles: Vec<DiskProfile<'a>>,
    #[serde(default)]
    chosen_mode: Option<String>,
    #[serde(default)]
    settings: KernelSettings,
    /// Absent in older installations; those keep Mihomo.
    #[serde(default)]
    engine: Engine,
    #[serde(default)]
    custom_nodes: CustomNodesState,
    #[serde(default)]
    custom_selected: BTreeMap<String, String>,
    #[serde(default)]
    custom_fixed: BTreeMap<String, String>,
    #[serde(default)]
    override_library: OverrideLibraryState,
    #[serde(default)]
    visual_rules: VisualRulesState,
}

#[derive(Debug, Serialize, Deserialize)]
struct DiskProfile<'a> {
    id: String,
    name: String,
    kind: ProfileKind,
    source: String,
    #[serde(default)]
    user_agent: String,
    #[serde(default)]
    content: Cow<'a, str>,
    #[serde(default)]
    proxy_count: Option<usize>,
    #[serde(default)]
    override_text: Cow<'a, str>,
    #[serde(default)]
    applied_override: Cow<'a, str>,
    #[serde(default)]
    override_ids: Vec<String>,
    #[serde(default)]
    override_error: Option<String>,
    #[serde(default)]
    failure: Option<String>,
    #[serde(default)]
    last_success_ms: Option<u64>,
    #[serde(default)]
    used: Option<u64>,
    #[serde(default)]
    total: Option<u64>,
    #[serde(default)]
    expire: Option<u64>,
    #[serde(default)]
    selected: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    fixed: BTreeMap<String, String>,
    #[serde(default)]
    interval_hours: u32,
    #[serde(default)]
    age_key: String,
    #[serde(default)]
    updated_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    auto_test: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    auto_hide_timeouts: bool,
    #[serde(default = "default_hide_threshold")]
    hide_threshold: u8,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    timeout_streaks: BTreeMap<String, u8>,
}

/// The profile state a backup file carries (R38). Runtime and session fields
/// stay out: a backup describes what the user configured, not what the kernel
/// is doing right now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileBackup {
    pub next_id: u64,
    pub active_id: Option<String>,
    pub profiles: Vec<ProfileBackupEntry>,
    pub settings: KernelSettings,
    pub tun_wanted: bool,
    pub excluded_packages: Vec<String>,
    pub included_packages: Vec<String>,
    pub app_mode: String,
    pub chosen_mode: Option<String>,
    #[serde(default)]
    pub custom_nodes: CustomNodesState,
    #[serde(default)]
    pub custom_selected: BTreeMap<String, String>,
    #[serde(default)]
    pub custom_fixed: BTreeMap<String, String>,
    #[serde(default)]
    pub override_library: OverrideLibraryState,
    #[serde(default)]
    pub visual_rules: VisualRulesState,
}

/// One configuration entry in a backup: subscription URL, YAML, 覆写 and the age
/// identities, but no failure banner or provider usage from another machine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileBackupEntry {
    pub id: String,
    pub name: String,
    pub kind: ProfileKind,
    pub source: String,
    #[serde(default)]
    pub user_agent: String,
    pub content: String,
    #[serde(default)]
    pub override_text: String,
    #[serde(default)]
    pub applied_override: String,
    #[serde(default)]
    pub override_ids: Vec<String>,
    #[serde(default)]
    pub selected: BTreeMap<String, String>,
    #[serde(default)]
    pub fixed: BTreeMap<String, String>,
    #[serde(default)]
    pub interval_hours: u32,
    #[serde(default)]
    pub age_key: String,
    #[serde(default)]
    pub updated_ms: Option<u64>,
    /// Automatic test / hide preferences of this configuration (R6).
    #[serde(default)]
    pub auto_test: bool,
    #[serde(default)]
    pub auto_hide_timeouts: bool,
    #[serde(default = "default_hide_threshold")]
    pub hide_threshold: u8,
    #[serde(default)]
    pub timeout_streaks: BTreeMap<String, u8>,
}

pub struct ProfileBook {
    path: PathBuf,
    next_id: u64,
    active_id: Option<String>,
    profiles: Vec<Profile>,
    takeover: Takeover,
    pending_url: Option<String>,
    pending_name: Option<String>,
    packet_status_error: Option<String>,
    packet_session_state: PacketSessionState,
    packet_controller_ready: bool,
    home_failure: Option<String>,
    /// Structured kind of the current home failure; cleared with it (T8).
    home_failure_hint: Option<FailureHint>,
    /// Hint recorded by the launch path, adopted by the next snapshot when a failure is shown.
    pending_failure_hint: Option<FailureHint>,
    /// The lingering-proxy cleanup failed; distinguishes it without comparing message text (T8).
    lingering_proxy_failure: bool,
    input_error: Option<String>,
    mixed_port: Option<i64>,
    mode: Option<String>,
    platform: ClientPlatform,
    /// User-selected engine; persisted and defaults to Mihomo for old installs.
    engine: Engine,
    /// Identity of the process actually running, refreshed from the runtime.
    engine_runtime: Option<EngineIdentity>,
    tun_wanted: bool,
    excluded: Vec<String>,
    included: Vec<String>,
    app_mode: String,
    installed: Vec<crate::takeover::InstalledApp>,
    installed_checked_at: Option<Instant>,
    connected: bool,
    our_endpoint: Option<ProxyEndpoint>,
    pending_release: Option<PlatformRelease>,
    node_query: String,
    node_sort: BTreeMap<String, String>,
    delays: BTreeMap<String, BTreeMap<String, BTreeMap<String, DelayMark>>>,
    auto_now: BTreeMap<String, String>,
    runtime_catalog: Arc<nodes::RuntimeCatalog>,
    nodes_error: Option<String>,
    kernel_running: bool,
    kernel_memory: Option<u64>,
    kernel_uptime_secs: Option<u64>,
    connections: Vec<ConnectionView>,
    connection_total: usize,
    smart_events: Vec<diagnostics::SmartEventView>,
    connections_error: Option<String>,
    connection_query: String,
    logs: Vec<LogView>,
    log_filter: String,
    /// Runtime-only disabled rule keys; never persisted, so a restart re-enables rules.
    disabled_rules: BTreeSet<String>,
    /// Last unfiltered runtime config, kept so later toggles filter the full rule
    /// list (stable occurrence keys) while preserving TUN fd and settings.
    runtime_base: Option<String>,
    chosen_mode: Option<String>,
    upload: Option<u64>,
    download: Option<u64>,
    totals: Option<TrafficTotals>,
    settings: KernelSettings,
    notice: Option<String>,
    /// The current notice came from a partial node switch; cleared on the next switch (T8).
    node_switch_notice: bool,
    startup_guard_active: bool,
    shutting_down: bool,
    crash_recoveries: u8,
    last_crash_ms: Option<u64>,
    /// Set only while [`ProfileBook::restart_kernel`] runs: the next launch stops
    /// and respawns the process even for an unchanged YAML.
    force_launch: bool,
    custom_nodes: CustomNodesState,
    custom_selected: BTreeMap<String, String>,
    custom_fixed: BTreeMap<String, String>,
    override_library: OverrideLibraryState,
    visual_rules: VisualRulesState,
    snapshots: SnapshotStore,
    /// Mirrors the `insecure_node_marks` app preference (R4); node items carry
    /// their insecure reasons only while it is on.
    insecure_marks: bool,
    /// Fail-closed state after a crash with the Kill Switch on (R5).
    kill_switch_block: Option<KillSwitchBlock>,
    /// The kernel failed to start with the probe listener: launch without it
    /// until per-node checks are toggled again (R1).
    node_probe_suppressed: bool,
    /// Profiles whose successful update asked for a background test run (R6).
    auto_test_pending: BTreeSet<String>,
    /// Apple Packet Tunnel was last seen up and no user disconnect followed:
    /// an extension failure now means `includeAllNetworks` blocks (R5).
    packet_expect_up: bool,
    /// Errors the Apple extension already reported while this session was up
    /// (non-fatal warnings). A stop that carries only one of these is not a
    /// runtime failure (R5).
    packet_session_errors: Vec<String>,
    /// A TUN reload respawned the desktop kernel with the Kill Switch on: the
    /// Windows block must be re-armed for the adapter it recreated (R5).
    kill_switch_rearm_due: bool,
    /// Android status hero node and delay keyed by a fingerprint of their
    /// inputs, so the widget tick does not rebuild the node catalog (R8).
    #[cfg(any(target_os = "android", test))]
    hero_cache: Mutex<Option<(u64, (Option<String>, Option<u64>))>>,
    /// Test-only count of hero recomputations.
    #[cfg(test)]
    hero_builds: AtomicUsize,
    /// Test-only write-failure injection for the restore rollback path (R38).
    #[cfg(test)]
    persist_failures: AtomicUsize,
}

pub const RESTART_NEEDS_CONNECTION: &str = "请先连接，再重启内核";

const STARTUP_GUARD_FILE: &str = "auto-connect.guard";
const STARTUP_STABLE_SECS: u64 = 8;
const CRASH_WINDOW_MS: u64 = 60_000;

struct DelayMark {
    delay_ms: Option<u64>,
    failed: bool,
}

/// Exact in-memory state a failed restore puts back (R38).
#[derive(Clone)]
struct BookRestorePoint {
    profiles: Vec<Profile>,
    settings: KernelSettings,
    active_id: Option<String>,
    tun_wanted: bool,
    excluded: Vec<String>,
    included: Vec<String>,
    app_mode: String,
    chosen_mode: Option<String>,
    next_id: u64,
    home_failure: Option<String>,
    input_error: Option<String>,
    pending_url: Option<String>,
    pending_name: Option<String>,
    mixed_port: Option<i64>,
    mode: Option<String>,
    connected: bool,
    custom_nodes: CustomNodesState,
    custom_selected: BTreeMap<String, String>,
    custom_fixed: BTreeMap<String, String>,
    override_library: OverrideLibraryState,
    visual_rules: VisualRulesState,
}

impl ProfileBook {
    pub fn open(directory: impl Into<PathBuf>) -> Self {
        let directory = directory.into();
        let snapshots_dir = if directory.file_name().and_then(|s| s.to_str()) == Some("profiles") {
            directory.parent().unwrap_or(&directory).join("snapshots")
        } else {
            directory.join("snapshots")
        };
        let path = directory.join("profiles.json");
        let mut book = Self {
            path,
            next_id: 1,
            active_id: None,
            profiles: Vec::new(),
            takeover: Takeover::default(),
            pending_url: None,
            pending_name: None,
            packet_status_error: None,
            packet_session_state: PacketSessionState::Unknown,
            packet_controller_ready: false,
            home_failure: None,
            home_failure_hint: None,
            pending_failure_hint: None,
            lingering_proxy_failure: false,
            input_error: None,
            mixed_port: None,
            mode: None,
            platform: ClientPlatform::current(),
            engine: Engine::Mihomo,
            engine_runtime: None,
            tun_wanted: false,
            excluded: Vec::new(),
            included: Vec::new(),
            app_mode: takeover::APP_MODE_EXCLUDE.to_string(),
            installed: Vec::new(),
            installed_checked_at: None,
            connected: false,
            our_endpoint: None,
            pending_release: None,
            node_query: String::new(),
            node_sort: BTreeMap::new(),
            delays: BTreeMap::new(),
            auto_now: BTreeMap::new(),
            runtime_catalog: Arc::default(),
            nodes_error: None,
            kernel_running: false,
            kernel_memory: None,
            kernel_uptime_secs: None,
            connections: Vec::new(),
            connection_total: 0,
            smart_events: Vec::new(),
            connections_error: None,
            connection_query: String::new(),
            logs: Vec::new(),
            log_filter: "all".to_string(),
            disabled_rules: BTreeSet::new(),
            runtime_base: None,
            chosen_mode: None,
            upload: None,
            download: None,
            totals: None,
            settings: KernelSettings::default(),
            notice: None,
            node_switch_notice: false,
            startup_guard_active: false,
            shutting_down: false,
            crash_recoveries: 0,
            last_crash_ms: None,
            force_launch: false,
            custom_nodes: CustomNodesState::default(),
            custom_selected: BTreeMap::new(),
            custom_fixed: BTreeMap::new(),
            override_library: OverrideLibraryState::default(),
            visual_rules: VisualRulesState::default(),
            snapshots: SnapshotStore::new(snapshots_dir),
            insecure_marks: false,
            kill_switch_block: None,
            node_probe_suppressed: false,
            auto_test_pending: BTreeSet::new(),
            packet_expect_up: false,
            packet_session_errors: Vec::new(),
            kill_switch_rearm_due: false,
            #[cfg(any(target_os = "android", test))]
            hero_cache: Mutex::new(None),
            #[cfg(test)]
            hero_builds: AtomicUsize::new(0),
            #[cfg(test)]
            persist_failures: AtomicUsize::new(0),
        };
        book.load();
        if book.platform == ClientPlatform::MacPacketTunnel {
            book.engine = Engine::Rust;
            book.our_endpoint = None;
            book.tun_wanted = false;
        } else if let Some(engine) = Engine::packaged() {
            book.engine = engine;
        }
        book
    }

    pub fn set_snapshots_dir(&mut self, dir: PathBuf) {
        self.snapshots = SnapshotStore::new(dir);
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_platform(&mut self, platform: ClientPlatform) {
        self.platform = platform;
    }

    pub fn snapshot(&self) -> ProfileSnapshot {
        let profiles = self
            .profiles
            .iter()
            .map(|profile| ProfileView {
                id: profile.id.clone(),
                name: profile.name.clone(),
                kind: profile.kind.as_str().to_string(),
                source: profile.source.clone(),
                user_agent: profile.user_agent.clone(),
                current: self.active_id.as_deref() == Some(profile.id.as_str()),
                failure: profile.failure.clone(),
                override_text: profile.override_text.clone(),
                override_ids: profile.override_ids.clone(),
                override_error: profile.override_error.clone(),
                used: profile.usage.as_ref().and_then(|usage| usage.used),
                total: profile.usage.as_ref().and_then(|usage| usage.total),
                expire: profile.usage.as_ref().and_then(|usage| usage.expire),
                last_success_ms: profile.last_success_ms,
                interval_hours: profile.interval_hours,
                updated_ms: profile.updated_ms,
                proxy_count: profile.proxy_count,
                age_recipients: age_key::recipients(&profile.age_key),
                auto_test: profile.auto_test,
                auto_hide_timeouts: profile.auto_hide_timeouts,
                hide_threshold: profile.hide_threshold,
            })
            .collect();
        let (node_catalog, nodes_notice, nodes_profile_id) = self.node_views();
        ProfileSnapshot {
            profiles,
            active_id: self.active_id.clone(),
            mixed_port: self.mixed_port,
            mode: self.mode.clone(),
            system_proxy: self.takeover.system_proxy,
            tun: self.takeover.tun,
            vpn: self.takeover.vpn,
            pending_url: self.pending_url.clone(),
            pending_name: self.pending_name.clone(),
            failure: self.packet_status_error.clone().or_else(|| self.home_failure.clone()),
            failure_hint: self.home_failure_hint,
            input_error: self.input_error.clone(),
            connected: self.connected,
            platform: self.platform.as_str().to_string(),
            packet_tunnel: self.platform == ClientPlatform::MacPacketTunnel,
            ios_engines: None,
            packet_session_state: matches!(self.platform, ClientPlatform::Ios | ClientPlatform::MacPacketTunnel)
                .then_some(self.packet_session_state),
            packet_controller_ready: matches!(self.platform, ClientPlatform::Ios | ClientPlatform::MacPacketTunnel)
                .then_some(self.packet_controller_ready),
            tun_wanted: self.tun_wanted,
            excluded: self.excluded.clone(),
            included: self.included.clone(),
            app_mode: self.app_mode.clone(),
            installed: self.installed.clone(),
            node_catalog,
            node_catalog_revision: None,
            node_query: self.node_query.clone(),
            nodes_notice,
            nodes_error: self.nodes_error.clone(),
            nodes_profile_id,
            kernel_running: self.kernel_running,
            engine: self.engine.as_str().to_string(),
            running_engine: self
                .engine_runtime
                .as_ref()
                .map(|identity| identity.engine.as_str().to_string()),
            engine_version: self
                .engine_runtime
                .as_ref()
                .and_then(|identity| identity.version.clone()),
            engine_identity: self
                .engine_runtime
                .as_ref()
                .and_then(|identity| identity.instance.clone()),
            kernel_memory: self.kernel_memory,
            kernel_uptime_secs: self.kernel_uptime_secs,
            connections: if self.connected {
                diagnostics::filter_connections(&self.connections, &self.connection_query)
            } else {
                Vec::new()
            },
            smart_events: if self.connected { self.smart_events.clone() } else { Vec::new() },
            connection_total: if self.connected { self.connection_total } else { 0 },
            connections_error: if self.connected {
                self.connections_error.clone()
            } else {
                None
            },
            connection_query: self.connection_query.clone(),
            logs: diagnostics::filter_logs(&self.logs, &self.log_filter),
            log_filter: self.log_filter.clone(),
            upload: self.upload,
            download: self.download,
            upload_total: self.totals.map(|item| item.upload),
            download_total: self.totals.map(|item| item.download),
            settings: self.settings.clone(),
            config_values: self.config_values(),
            notice: self.notice.clone(),
            custom_nodes: self.custom_nodes.clone(),
            custom_nodes_warnings: self.custom_nodes_warnings(),
            custom_profile_active: self.active_id.as_deref() == Some(CUSTOM_PROFILE_ID),
            landing_presets: LANDING_PRESETS.to_vec(),
            override_library: self.override_library.views(),
            visual_rules: self.visual_rules.clone(),
            visual_rule_warnings: self.visual_rule_warnings(),
            kill_switch_blocking: self.kill_switch_block.is_some(),
        }
    }

    pub fn set_installed(&mut self, apps: Vec<crate::takeover::InstalledApp>) {
        self.installed = apps;
    }

    /// Android home reads installed apps into the snapshot. Desktop has no per-app exclusion.
    pub fn refresh_installed(&mut self, source: &mut dyn takeover::InstalledApps) {
        if self.platform != ClientPlatform::Android {
            self.installed.clear();
            self.installed_checked_at = None;
            return;
        }
        // PackageManager crosses JNI and enumerates every installed app. It must
        // not run on each one-second traffic poll, including after a failed read.
        if self.installed_checked_at.is_some_and(|at| at.elapsed() < Duration::from_secs(60)) {
            return;
        }
        self.installed_checked_at = Some(Instant::now());
        if let Ok(apps) = source.list() {
            self.installed = takeover::normalize_installed(apps);
        }
    }

    pub fn matching_installed(&self, query: &str) -> Vec<&crate::takeover::InstalledApp> {
        takeover::filter_installed(&self.installed, query)
    }

    /// On exit and the next launch, clear a system proxy that still points at our last port.
    pub fn release_lingering_proxy(&mut self, proxy: &mut dyn SystemProxy) {
        if matches!(self.platform, ClientPlatform::MacPacketTunnel | ClientPlatform::Ios) { return; }
        let Some(endpoint) = self.our_endpoint.clone() else {
            return;
        };
        match proxy.clear_if_pointing_at(&endpoint) {
            Ok(()) => {
                self.takeover.system_proxy = false;
                self.connected = false;
                self.our_endpoint = None;
                if self.lingering_proxy_failure {
                    self.home_failure = None;
                    self.home_failure_hint = None;
                    self.lingering_proxy_failure = false;
                }
                self.persist();
            }
            Err(message) => {
                self.takeover.system_proxy = true;
                self.connected = false;
                self.lingering_proxy_failure = message.is_empty();
                self.home_failure = Some(if message.is_empty() {
                    crate::i18n::tr(crate::i18n::Key::SystemProxyNotClosed).to_string()
                } else {
                    message
                });
                self.persist();
            }
        }
    }

    pub fn add_subscription(&mut self, url: &str) -> ProfileSnapshot {
        self.add_subscription_named(url, None)
    }

    pub fn add_subscription_named(&mut self, url: &str, name: Option<&str>) -> ProfileSnapshot {
        match validate_subscription_url(url.trim()) {
            Ok(url) => {
                // Trimmed comparison against existing sources: deep links and other
                // entry points cannot silently add a duplicate card (R27).
                if self
                    .profiles
                    .iter()
                    .any(|profile| profile.kind == ProfileKind::Subscription && profile.source.trim() == url)
                {
                    self.input_error = Some(duplicate_error());
                } else {
                    let fallback = subscription_name(&url);
                    let display_name = name
                        .map(|raw| clean_name(raw, &fallback))
                        .unwrap_or(fallback);
                    self.push_profile(
                        ProfileKind::Subscription,
                        display_name,
                        url,
                        String::new(),
                    );
                    self.input_error = None;
                    self.persist();
                }
            }
            Err(message) => self.input_error = Some(message),
        }
        self.snapshot()
    }

    pub fn add_local(&mut self, name: &str, content: &str) -> ProfileSnapshot {
        if content.trim().is_empty() {
            self.input_error = Some(content_error());
            return self.snapshot();
        }
        let stored = match parse_config(content) {
            Ok(value) if !is_uri_list_mapping(&value) => content.to_string(),
            _ => match parse_subscription_content(content.to_string()) {
                Ok((wrapped, _)) => wrapped,
                Err(_) => content.to_string(),
            },
        };
        let name = clean_name(name, "本地配置");
        self.push_profile(ProfileKind::Local, name, String::new(), stored);
        self.input_error = None;
        self.persist();
        self.snapshot()
    }

    pub fn stage_install_link(&mut self, raw: &str) -> ProfileSnapshot {
        match parse_install_link(raw) {
            Ok((url, name)) => {
                self.pending_url = Some(url);
                self.pending_name = name;
                self.input_error = None;
            }
            Err(message) => self.input_error = Some(message),
        }
        self.snapshot()
    }

    pub fn confirm_pending(&mut self) -> ProfileSnapshot {
        let Some(url) = self.pending_url.clone() else {
            return self.snapshot();
        };
        let pending_name = self.pending_name.clone();
        let before = self.profiles.len();
        let snapshot = self.add_subscription_named(&url, pending_name.as_deref());
        if self.profiles.len() == before + 1 {
            self.pending_url = None;
            self.pending_name = None;
            self.input_error = None;
            self.persist();
        }
        if self.pending_url.is_none() {
            return self.snapshot();
        }
        snapshot
    }

    pub fn cancel_pending(&mut self) -> ProfileSnapshot {
        self.pending_url = None;
        self.pending_name = None;
        self.input_error = None;
        self.snapshot()
    }

    pub fn save_override(&mut self, id: &str, text: &str) -> ProfileSnapshot {
        if let Some(index) = self.index_of(id) {
            if self.profiles[index].override_text != text {
                self.capture_profile_snapshot(index, SnapshotTrigger::OverrideSave);
            }
            self.profiles[index].override_text = text.to_string();
            // Judge the draft right away so the editor can show why it would not apply.
            let has_any_override = !text.trim().is_empty()
                || self.has_active_library_overrides(&self.profiles[index].override_ids);
            self.profiles[index].override_error = if !has_any_override
                || self.profiles[index].content.trim().is_empty()
            {
                None
            } else {
                let profile = &self.profiles[index];
                match self.prepare_profile_pipeline(
                    &profile.content,
                    &profile.id,
                    &profile.name,
                    &profile.override_ids,
                    text,
                    ChainApplyOptions::default(),
                ) {
                    Err(PrepareError::Override(reason)) => Some(format!(
                        "{}: {reason}",
                        crate::i18n::tr(crate::i18n::Key::OverrideError)
                    )),
                    _ => None,
                }
            };
            self.input_error = None;
            self.persist();
        } else {
            self.input_error = Some(missing_profile());
        }
        self.snapshot()
    }

    pub fn enable(
        &mut self,
        id: &str,
        source: &dyn SubscriptionSource,
        kernel: &mut dyn KernelLaunch,
    ) -> ProfileSnapshot {
        // Switching runs the last downloaded copy: it must work offline and stay instant.
        // Only a subscription that was never downloaded has to be fetched first.
        self.activate(id, source, kernel, false)
    }

    pub fn update(
        &mut self,
        id: &str,
        source: &dyn SubscriptionSource,
        kernel: &mut dyn KernelLaunch,
    ) -> ProfileSnapshot {
        self.activate(id, source, kernel, true)
    }

    pub fn connect(
        &mut self,
        kernel: &mut dyn KernelLaunch,
        proxy: &mut dyn SystemProxy,
        tun: &mut dyn TunGrant,
        vpn: &mut dyn VpnGrant,
    ) -> ProfileSnapshot {
        if self.platform == ClientPlatform::Ios { return self.snapshot(); }
        // The Apple block is the system's (includeAllNetworks), only mirrored
        // here: starting the tunnel is the recovery, so the mirror goes and the
        // normal start below runs (R5, R9).
        if self.platform == ClientPlatform::MacPacketTunnel && self.kill_switch_block.is_some() {
            self.note_packet_user_disconnect();
        }
        // Connecting while the Kill Switch blocks is an immediate restart
        // attempt (R5): the platform block stays through connection setup and
        // is only dropped once the new kernel runs; a failed start keeps it.
        if self.kill_switch_block.is_some() {
            self.crash_recoveries = 0;
            self.last_crash_ms = None;
            return self.kill_switch_restart_now(kernel, tun, vpn);
        }
        // A new connection attempt retires the previous home failure and crash counter. Switches do not.
        self.home_failure = None;
        self.crash_recoveries = 0;
        self.last_crash_ms = None;
        if self.platform == ClientPlatform::MacPacketTunnel {
            if !kernel.running() {
                if let Err(StartError::Idle(reason) | StartError::Failed(reason)) = self.reload(kernel, false, None) {
                    self.report_failure(reason);
                }
            }
            return self.publish(kernel);
        }
        if self.platform == ClientPlatform::Android {
            return self.connect_android(kernel, vpn);
        }
        self.connect_desktop(kernel, proxy, tun, vpn)
    }

    pub fn disconnect(
        &mut self,
        kernel: &mut dyn KernelLaunch,
        proxy: &mut dyn SystemProxy,
        tun: &mut dyn TunGrant,
        vpn: &mut dyn VpnGrant,
    ) -> ProfileSnapshot {
        self.clear_startup_guard();
        self.crash_recoveries = 0;
        self.last_crash_ms = None;
        // A disconnect always lifts a Kill Switch block first (R5).
        self.packet_expect_up = false;
        if self.kill_switch_block.take().is_some() {
            tun.release_kill_switch();
        }
        if self.platform == ClientPlatform::MacPacketTunnel {
            match kernel.disconnect_packet_tunnel() {
                Ok(()) => { self.home_failure = None; self.persist(); }
                Err(reason) => { self.report_failure(reason); }
            }
            return self.publish(kernel);
        }
        self.stop_android_rust_kernel(kernel);
        let mut model = self.link_model();
        if !self.connected || self.home_failure_hint == Some(FailureHint::Port) { model.failure = None; }
        takeover::disconnect(&mut model, proxy, tun, vpn);
        if model.connected {
            // Keep serving an OS proxy we could not clear. Remove TUN if it
            // shared the same process, as its device is owned by the kernel.
            if self.takeover.tun {
                let _ = self.reload(kernel, false, None);
            }
        } else if self.platform == ClientPlatform::Desktop || kernel.running() {
            kernel.stop_kernel();
        }
        self.apply_model(model);
        self.connections.clear();
        self.smart_events.clear();
        self.publish(kernel)
    }

    fn startup_guard_path(&self) -> PathBuf {
        self.path.with_file_name(STARTUP_GUARD_FILE)
    }

    fn clear_startup_guard(&mut self) {
        self.startup_guard_active = false;
        let _ = fs::remove_file(self.startup_guard_path());
    }

    pub fn is_connected(&self) -> bool {
        self.connected
    }

    pub fn connected_mixed_port(&self) -> Option<u16> {
        if !self.connected {
            return None;
        }
        self.mixed_port
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port > 0)
    }

    /// Connection state and profile name for the Android status surfaces (R41).
    /// The status publisher supplies the widget's rates from the traffic stream.
    #[cfg(any(target_os = "android", test))]
    pub fn link_status(&self) -> LinkStatus {
        let mode = self.mode.as_deref().and_then(normalize_outbound).map(str::to_string);
        let (node, delay_ms) = if self.connected { self.cached_hero(mode.as_deref()) } else { (None, None) };
        LinkStatus {
            connected: self.connected,
            profile: self.active_profile().map(|(_, name)| name),
            upload: self.upload,
            download: self.download,
            failure: self.home_failure.clone(),
            failure_hint: self.home_failure_hint,
            node,
            delay_ms,
            mode,
        }
    }

    /// Hero node and delay for the Android status (R8). The full catalog is
    /// only rebuilt when the selection, catalog, delays or mode changed.
    #[cfg(any(target_os = "android", test))]
    fn cached_hero(&self, mode: Option<&str>) -> (Option<String>, Option<u64>) {
        let key = self.hero_fingerprint(mode);
        let mut cache = self.hero_cache.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((cached, hero)) = cache.as_ref() {
            if *cached == key {
                return hero.clone();
            }
        }
        #[cfg(test)]
        self.hero_builds.fetch_add(1, Ordering::Relaxed);
        let (catalog, _, _) = self.node_views();
        let hero = hero_exit_node(&catalog, mode);
        *cache = Some((key, hero.clone()));
        hero
    }

    /// Everything the hero node depends on, hashed without building views:
    /// mode, target, its content identity, selections, pins, delays and the
    /// live controller catalog.
    #[cfg(any(target_os = "android", test))]
    fn hero_fingerprint(&self, mode: Option<&str>) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        mode.hash(&mut hasher);
        self.kernel_running.hash(&mut hasher);
        self.active_id.hash(&mut hasher);
        self.custom_nodes.overlay_enabled.hash(&mut hasher);
        let Some(target) = self.nodes_target() else {
            return hasher.finish();
        };
        let id = self.target_id(target);
        id.hash(&mut hasher);
        match target {
            NodesTarget::Profile(index) => {
                let profile = &self.profiles[index];
                profile.updated_ms.hash(&mut hasher);
                profile.content.len().hash(&mut hasher);
                profile.applied_override.hash(&mut hasher);
                profile.override_ids.hash(&mut hasher);
                profile.auto_hide_timeouts.hash(&mut hasher);
                profile.hide_threshold.hash(&mut hasher);
                profile.timeout_streaks.hash(&mut hasher);
            }
            NodesTarget::Custom => {}
        }
        if target == NodesTarget::Custom || self.custom_nodes.overlay_enabled {
            serde_json::to_vec(&self.custom_nodes).unwrap_or_default().hash(&mut hasher);
        }
        self.target_selected(target).hash(&mut hasher);
        self.target_fixed(target).hash(&mut hasher);
        self.auto_now.hash(&mut hasher);
        if let Some(groups) = self.delays.get(&id) {
            for (group, marks) in groups {
                group.hash(&mut hasher);
                for (name, mark) in marks {
                    (name, mark.delay_ms, mark.failed).hash(&mut hasher);
                }
            }
        }
        let catalog = &*self.runtime_catalog;
        catalog.members.hash(&mut hasher);
        catalog.now.hash(&mut hasher);
        catalog.fixed.hash(&mut hasher);
        catalog.hidden.hash(&mut hasher);
        hasher.finish()
    }

    /// The running profile's id and name, captured when a traffic sample lands
    /// (R43): the history stores the name, so a later rename keeps old rows.
    pub fn active_profile(&self) -> Option<(String, String)> {
        let id = self.active_id.as_deref()?;
        Some((id.to_owned(), self.profile_name(id)?.to_owned()))
    }

    fn profile_name(&self, id: &str) -> Option<&str> {
        if id == CUSTOM_PROFILE_ID {
            return Some(CUSTOM_PROFILE_NAME);
        }
        self.profiles
            .iter()
            .find(|profile| profile.id == id)
            .map(|profile| profile.name.as_str())
    }

    pub fn startup_guard_pending(&self) -> bool {
        self.startup_guard_active
    }

    pub fn prepare_exit(&mut self) {
        self.shutting_down = true;
        if self.startup_guard_active {
            self.clear_startup_guard();
        }
    }

    pub fn check_startup_uptime(&mut self, uptime: Option<u64>) {
        if self.startup_guard_active && uptime.is_some_and(|secs| secs >= STARTUP_STABLE_SECS) {
            self.clear_startup_guard();
        }
    }

    fn should_auto_connect(&self) -> bool {
        !self.shutting_down
            && !crate::shutdown::suppress_background_work()
            && self.settings.auto_connect
            && !self.connected
            && self.active_id.is_some()
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn auto_connect_enabled(&self) -> bool {
        self.settings.auto_connect
    }

    fn begin_startup_guard(&mut self) -> Result<(), String> {
        let guard = self.startup_guard_path();
        let create_guard = || -> std::io::Result<()> {
            if let Some(parent) = guard.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            fs::File::create_new(&guard)?;
            Ok(())
        };
        if let Err(error) = create_guard() {
            let message = if error.kind() == std::io::ErrorKind::AlreadyExists {
                self.clear_startup_guard();
                "上次自动启动内核时异常退出，本次已暂停自动连接；请检查配置后手动连接".to_string()
            } else {
                format!("无法创建自动启动保护文件，已暂停自动连接：{error}")
            };
            return Err(message);
        }
        self.startup_guard_active = true;
        Ok(())
    }

    #[cfg(any(target_os = "ios", test))]
    pub(crate) fn ios_launch_auto_connect(&mut self, connect: impl FnOnce(&Self) -> Result<(), String>) -> bool {
        if self.packet_session_state == PacketSessionState::Connected {
            self.clear_startup_guard();
            return false;
        }
        if self.packet_session_state != PacketSessionState::Disconnected || !self.should_auto_connect() {
            return false;
        }
        if let Err(message) = self.begin_startup_guard() {
            self.report_failure(message);
            self.persist();
            return false;
        }
        let result = connect(self);
        // The native bridge confirms the connection or cleans up the attempted
        // session. A crash before it returns leaves the launch guard in place.
        self.clear_startup_guard();
        if let Err(message) = result {
            self.report_failure(message);
            self.persist();
        }
        true
    }

    /// Runs at most once on app launch when `settings.auto_connect` is enabled.
    /// A leftover guard file from an earlier aborted startup pauses auto-connect
    /// instead of re-entering a crash loop.
    pub fn auto_connect_on_launch(
        &mut self,
        kernel: &mut dyn KernelLaunch,
        proxy: &mut dyn SystemProxy,
        tun: &mut dyn TunGrant,
        vpn: &mut dyn VpnGrant,
    ) -> Option<ProfileSnapshot> {
        if self.platform == ClientPlatform::Ios || !self.should_auto_connect() {
            return None;
        }
        if let Err(message) = self.begin_startup_guard() {
            self.release_lingering_proxy(proxy);
            self.report_failure(message);
            self.persist();
            return Some(self.snapshot());
        }
        let snapshot = self.connect(kernel, proxy, tun, vpn);
        if !self.connected {
            // A configuration, listener or permission error was handled cleanly; do not
            // mistake the next launch for a native crash.
            self.clear_startup_guard();
        }
        Some(snapshot)
    }

    /// Handles an unexpected kernel process exit observed at runtime: attempts at most
    /// one silent restart for a desktop proxy or Android VPN session, otherwise releases
    /// OS traffic takeover so user networking is never blackholed and logs the failure.
    pub fn recover_crashed_kernel(
        &mut self,
        kernel: &mut dyn KernelLaunch,
        proxy: &mut dyn SystemProxy,
        tun: &mut dyn TunGrant,
        vpn: &mut dyn VpnGrant,
    ) -> Option<ProfileSnapshot> {
        if self.platform == ClientPlatform::Ios || self.shutting_down || crate::shutdown::suppress_background_work() {
            return None;
        }
        let exit_status = kernel.take_exit_detail()?;
        self.append_logs(kernel.pull_logs());
        if !self.connected && !self.takeover.system_proxy && !self.takeover.tun && !self.takeover.vpn {
            return None;
        }
        let now = now_ms();
        if self
            .last_crash_ms
            .is_none_or(|last| now.saturating_sub(last) > CRASH_WINDOW_MS)
        {
            self.crash_recoveries = 0;
        }
        self.last_crash_ms = Some(now);
        let can_silent_restart_desktop = self.crash_recoveries == 0
            && !self.startup_guard_active
            && self.platform == ClientPlatform::Desktop
            && !self.takeover.tun;
        let can_silent_restart_android = self.crash_recoveries == 0
            && !self.startup_guard_active
            && self.platform == ClientPlatform::Android
            && self.takeover.vpn;
        if can_silent_restart_desktop {
            self.crash_recoveries = 1;
            if self.reload(kernel, false, None).is_ok() && kernel.running() {
                self.kernel_running = true;
                self.reconcile_system_proxy(proxy);
                self.connected = self.takeover.system_proxy || self.takeover.tun;
                let text = crate::i18n::tr_args(crate::i18n::Key::KernelRecovered, &[("status", &exit_status)]);
                self.append_logs(vec![diagnostics::failure_log(&text)]);
                return Some(self.publish(kernel));
            }
        } else if can_silent_restart_android {
            self.crash_recoveries = 1;
            let model = self.link_model();
            if let Ok(fd) = vpn.establish(&model.app_filter(), model.capture_ipv6) {
                if self.reload(kernel, true, Some(fd)).is_ok() && kernel.running() {
                    self.kernel_running = true;
                    self.takeover.vpn = true;
                    self.connected = true;
                    let text = crate::i18n::tr_args(crate::i18n::Key::KernelRecovered, &[("status", &exit_status)]);
                    self.append_logs(vec![diagnostics::failure_log(&text)]);
                    return Some(self.publish(kernel));
                }
            }
        }
        let repeated = self.crash_recoveries >= 1;
        self.clear_startup_guard();
        let detail = self
            .logs
            .iter()
            .rev()
            .find(|line| line.level == "error")
            .map(|line| friendly_listen_error(&line.message));
        let base = if self.platform == ClientPlatform::Android {
            if repeated {
                crate::i18n::tr_args(crate::i18n::Key::AndroidKernelCrashedRepeated, &[("status", &exit_status)])
            } else {
                crate::i18n::tr_args(crate::i18n::Key::AndroidKernelCrashed, &[("status", &exit_status)])
            }
        } else if repeated {
            crate::i18n::tr_args(crate::i18n::Key::KernelCrashedRepeated, &[("status", &exit_status)])
        } else {
            crate::i18n::tr_args(crate::i18n::Key::KernelCrashed, &[("status", &exit_status)])
        };
        let message = match detail {
            Some(reason) if !reason.is_empty() && !base.contains(&reason) => {
                crate::i18n::tr_args(crate::i18n::Key::KernelCrashDetail, &[("base", &base), ("reason", &reason)])
            }
            _ => crate::i18n::tr_args(crate::i18n::Key::KernelCrashedSuffix, &[("base", &base)]),
        };
        // Kill Switch (R5): fail closed. The platform keeps blocking (held VPN
        // fd, WFP block, Linux policy rules) while restarts back off; only an
        // explicit 恢复网络 / disconnect / switch-off releases it.
        if self.kill_switch_engaged() {
            let held = if self.takeover.vpn { vpn.hold_kill_switch() } else { tun.hold_kill_switch() };
            if held {
                return Some(self.enter_kill_switch_block(&message, kernel));
            }
        }
        self.append_logs(vec![diagnostics::failure_log(&message)]);
        let mut model = self.link_model();
        takeover::fail_kernel(&mut model, proxy, tun, vpn, message);
        self.apply_model(model);
        self.remember_current_failure();
        Some(self.publish(kernel))
    }

    /// The Kill Switch applies: it is on and a TUN / VPN takeover carries the
    /// traffic on a platform where Billow itself keeps the block (R5).
    fn kill_switch_engaged(&self) -> bool {
        self.settings.kill_switch
            && match self.platform {
                ClientPlatform::Desktop => self.takeover.tun,
                ClientPlatform::Android => self.takeover.vpn,
                _ => false,
            }
    }

    /// Settings the next launch uses: without the probe listener once it cost
    /// a start (R1).
    fn launch_settings(&self) -> Cow<'_, KernelSettings> {
        if self.node_probe_suppressed && self.settings.node_probe {
            Cow::Owned(KernelSettings { node_probe: false, ..self.settings.clone() })
        } else {
            Cow::Borrowed(&self.settings)
        }
    }

    pub fn kill_switch_blocking(&self) -> bool {
        self.kill_switch_block.is_some()
    }

    /// `(enabled, allow_lan)` of the device Kill Switch (R5).
    pub fn kill_switch_settings(&self) -> (bool, bool) {
        (self.settings.kill_switch, self.settings.kill_switch_allow_lan)
    }

    /// Adapter the TUN kernel creates, which the Windows Kill Switch permits:
    /// the configured name, else the one in the running config, else the
    /// engine default (`Billow` for Billow Rust, `Meta` for Mihomo).
    pub fn tun_device(&self) -> Option<String> {
        let configured = Some(self.settings.tun.device.trim().to_string()).filter(|name| !name.is_empty());
        let running = || {
            let config: Value = serde_yaml::from_str(self.runtime_base.as_deref()?).ok()?;
            let tun = mapping_get(&config, "tun")?;
            read_string(tun, "device").map(|name| name.trim().to_string()).filter(|name| !name.is_empty())
        };
        configured.or_else(running).or_else(|| Some(default_tun_device(self.engine).to_string()))
    }

    /// How traffic reaches the kernel for the leak test (R2, R7.5): Android
    /// excludes Billow from its own VPN, TUN and the Packet Tunnel capture the
    /// app's own sockets, and the desktop system proxy only covers
    /// proxy-aware apps.
    pub fn leak_platform(&self) -> crate::probe::LeakPlatform {
        match self.platform {
            ClientPlatform::Android => crate::probe::LeakPlatform::AppExcluded {
                routes_ipv6: self.link_model().capture_ipv6,
            },
            ClientPlatform::Ios | ClientPlatform::MacPacketTunnel => crate::probe::LeakPlatform::Tunnel,
            ClientPlatform::Desktop if self.takeover.tun => crate::probe::LeakPlatform::Tunnel,
            ClientPlatform::Desktop => crate::probe::LeakPlatform::SystemProxy,
        }
    }

    /// DNS never leaves the kernel: TUN with DNS hijack, or FakeIP answers (R2).
    pub fn dns_hijacked(&self) -> bool {
        let config = self.runtime_base.as_deref().and_then(|yaml| serde_yaml::from_str::<Value>(yaml).ok());
        let fake_ip = config
            .as_ref()
            .and_then(|value| mapping_get(value, "dns"))
            .and_then(|dns| read_string(dns, "enhanced-mode"))
            .is_some_and(|mode| mode.eq_ignore_ascii_case("fake-ip"));
        let tun_hijack = self.takeover.tun
            && config
                .as_ref()
                .and_then(|value| mapping_get(value, "tun"))
                .and_then(|tun| mapping_get(tun, "dns-hijack"))
                .and_then(Value::as_sequence)
                .is_some_and(|items| !items.is_empty());
        fake_ip || tun_hijack
    }

    fn enter_kill_switch_block(&mut self, message: &str, kernel: &mut dyn KernelLaunch) -> ProfileSnapshot {
        self.kill_switch_block = Some(KillSwitchBlock { attempts: 0, next_retry_ms: now_ms() + kill_switch_backoff(0) });
        self.kernel_running = false;
        self.connected = false;
        self.home_failure = Some(crate::i18n::tr_args(crate::i18n::Key::KillSwitchBlocking, &[("base", message)]));
        self.remember_current_failure();
        self.publish(kernel)
    }

    /// One backed-off restart attempt while the Kill Switch blocks (R5). The
    /// block stays in place on failure; success resumes the held tunnel.
    pub fn retry_kill_switch_restart(
        &mut self,
        kernel: &mut dyn KernelLaunch,
        tun: &mut dyn TunGrant,
        vpn: &mut dyn VpnGrant,
    ) -> Option<ProfileSnapshot> {
        if !matches!(self.platform, ClientPlatform::Desktop | ClientPlatform::Android) {
            // Apple blocks are the system's; Billow never restarts the extension.
            return None;
        }
        let block = self.kill_switch_block.clone()?;
        if self.shutting_down || now_ms() < block.next_retry_ms || crate::shutdown::suppress_background_work() {
            return None;
        }
        Some(self.kill_switch_restart_now(kernel, tun, vpn))
    }

    /// One restart attempt from the blocked state, due or not. Without a block
    /// this only publishes.
    fn kill_switch_restart_now(
        &mut self,
        kernel: &mut dyn KernelLaunch,
        tun: &mut dyn TunGrant,
        vpn: &mut dyn VpnGrant,
    ) -> ProfileSnapshot {
        let Some(block) = self.kill_switch_block.clone() else {
            return self.publish(kernel);
        };
        let now = now_ms();
        let restarted = match self.platform {
            ClientPlatform::Desktop => self.reload(kernel, true, None).is_ok() && kernel.running(),
            ClientPlatform::Android => {
                let model = self.link_model();
                match vpn.establish(&model.app_filter(), model.capture_ipv6) {
                    Ok(fd) => self.reload(kernel, true, Some(fd)).is_ok() && kernel.running(),
                    Err(_) => false,
                }
            }
            // No restart Billow owns: leave the block and its schedule alone.
            _ => return self.publish(kernel),
        };
        self.append_logs(kernel.pull_logs());
        if restarted {
            self.kill_switch_block = None;
            self.kernel_running = true;
            self.connected = true;
            self.home_failure = None;
            self.home_failure_hint = None;
            if self.platform == ClientPlatform::Android {
                self.takeover.vpn = true;
                vpn.resume_kill_switch();
            } else {
                // The restarted kernel may have recreated the Wintun adapter:
                // the new block permits its current LUID before the old one
                // is dropped (R5).
                self.kill_switch_rearm_due = false;
                tun.set_kill_switch_device(self.tun_device());
                tun.rearm_kill_switch();
            }
            self.record_info_log(crate::i18n::tr(crate::i18n::Key::KillSwitchRestored));
        } else {
            let attempts = block.attempts.saturating_add(1);
            self.kill_switch_block = Some(KillSwitchBlock { attempts, next_retry_ms: now + kill_switch_backoff(attempts) });
        }
        self.publish(kernel)
    }

    /// Re-arm the platform block after a reload respawned the TUN kernel
    /// (R5). Arming installs the new permit before dropping the old session,
    /// so the adapter the new process created is never left blocked.
    pub fn rearm_kill_switch_if_due(&mut self, tun: &mut dyn TunGrant) {
        if !std::mem::take(&mut self.kill_switch_rearm_due) {
            return;
        }
        if self.platform != ClientPlatform::Desktop || !self.settings.kill_switch || !self.takeover.tun || self.kill_switch_block.is_some() {
            return;
        }
        tun.set_kill_switch_device(self.tun_device());
        tun.rearm_kill_switch();
    }

    /// Why the Kill Switch blocks, for the `kill-switch-blocking` event.
    pub fn kill_switch_block_reason(&self) -> Option<String> {
        self.kill_switch_block.as_ref().and(self.home_failure.clone())
    }

    /// 恢复网络 (R5): lift the block and disconnect.
    pub fn restore_network(
        &mut self,
        kernel: &mut dyn KernelLaunch,
        proxy: &mut dyn SystemProxy,
        tun: &mut dyn TunGrant,
        vpn: &mut dyn VpnGrant,
    ) -> ProfileSnapshot {
        let was_blocking = self.kill_switch_block.is_some();
        if self.platform == ClientPlatform::Ios {
            // The host app stops the tunnel itself; iOS has no local takeover.
            self.note_packet_user_disconnect();
            if was_blocking {
                self.record_info_log(crate::i18n::tr(crate::i18n::Key::KillSwitchRestored));
            }
            return self.snapshot();
        }
        let snapshot = self.disconnect(kernel, proxy, tun, vpn);
        if was_blocking {
            self.home_failure = None;
            self.home_failure_hint = None;
            self.record_info_log(crate::i18n::tr(crate::i18n::Key::KillSwitchRestored));
            return self.snapshot();
        }
        snapshot
    }

    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    pub fn record_failure_log(&mut self, message: &str) {
        self.append_logs(vec![diagnostics::failure_log(message)]);
    }

    pub fn record_info_log(&mut self, message: &str) {
        self.append_logs(vec![LogView {
            level: "info".to_string(),
            message: message.to_string(),
            time_ms: now_ms(),
            hint: None,
            hint_kind: None,
        }]);
    }

    /// Returns `(host, port)` of the active local mixed proxy when connected.
    pub fn active_proxy_endpoint(&self) -> Option<(String, u16)> {
        if !self.connected {
            return None;
        }
        let host = self.settings.system_proxy.effective_host();
        let port = self
            .mixed_port
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port > 0)
            .or_else(|| self.our_endpoint.as_ref().map(|ep| ep.port))
            .unwrap_or(FALLBACK_MIXED_PORT as u16);
        Some((host, port))
    }

    /// Whether the currently running (or selected) engine is the native Rust kernel.
    pub fn is_rust_engine_active(&self) -> bool {
        self.engine_runtime
            .as_ref()
            .map(|identity| identity.engine == Engine::Rust)
            .unwrap_or(self.engine == Engine::Rust)
    }

    /// Checks whether the OS system proxy still points at Billow when the optional
    /// system proxy guard is enabled (R4). Returns `true` when external tampering
    /// was detected and Billow restored its proxy settings.
    pub fn check_system_proxy_guard(&mut self, proxy: &mut dyn SystemProxy) -> bool {
        if self.platform != ClientPlatform::Desktop
            || !self.connected
            || !self.kernel_running
            || !self.takeover.system_proxy
            || !self.settings.system_proxy.guard
            || self.shutting_down
        {
            return false;
        }
        let Some(endpoint) = self.our_endpoint.clone() else {
            return false;
        };
        let settings = self.settings.system_proxy.clone().normalized();
        match proxy.matches(&endpoint, &settings) {
            Ok(false) => {
                proxy.configure(&settings);
                if proxy.set_http_https(&endpoint).is_ok() {
                    self.record_info_log(crate::i18n::tr(crate::i18n::Key::ProxyGuardRestored));
                    return true;
                }
                false
            }
            _ => false,
        }
    }

    /// 重启内核 (R35): stops the process and respawns it with the current effective
    /// YAML instead of mihomo's `/restart`. System proxy, TUN / VPN and the outbound
    /// mode come back as they were; a failed respawn releases takeover through
    /// [`takeover::fail_kernel`] like any other failed launch.
    pub fn restart_kernel(
        &mut self,
        kernel: &mut dyn KernelLaunch,
        proxy: &mut dyn SystemProxy,
        tun: &mut dyn TunGrant,
        vpn: &mut dyn VpnGrant,
    ) -> Result<ProfileSnapshot, String> {
        if !self.connected || !kernel.running() {
            return Err(RESTART_NEEDS_CONNECTION.to_string());
        }
        self.home_failure = None;
        self.crash_recoveries = 0;
        self.last_crash_ms = None;
        self.force_launch = true;
        let snapshot = if self.platform == ClientPlatform::MacPacketTunnel {
            if let Err(StartError::Idle(reason) | StartError::Failed(reason)) = self.reload(kernel, false, None) {
                self.report_failure(reason);
            }
            self.publish(kernel)
        } else if self.platform == ClientPlatform::Android {
            self.restart_android(kernel, vpn)
        } else {
            self.restart_desktop(kernel, proxy, tun, vpn)
        };
        self.force_launch = false;
        Ok(snapshot)
    }

    fn restart_android(&mut self, kernel: &mut dyn KernelLaunch, vpn: &mut dyn VpnGrant) -> ProfileSnapshot {
        // The respawned kernel needs a live TUN fd, so the VPN is established again.
        // Stop the Rust child first: `establish` replaces the host descriptor, and
        // the old process must not keep polling the one it inherits via `--tun-fd`.
        self.stop_android_rust_kernel(kernel);
        let model = self.link_model();
        match vpn.establish(&model.app_filter(), model.capture_ipv6) {
            Ok(fd) => self.finish_android_fd(kernel, vpn, model, fd),
            Err(_) => {
                // Dropping TUN is a plain hot reload; the forced respawn was meant for the new fd.
                self.force_launch = false;
                self.stop_android_rust_kernel(kernel);
                let _ = self.reload(kernel, false, None);
                let _ = vpn.close();
                let mut model = self.link_model();
                model.vpn = false;
                model.connected = false;
                model.failure = Some("VPN 没有建立".to_string());
                self.apply_model(model);
                self.remember_current_failure();
                self.publish(kernel)
            }
        }
    }

    fn restart_desktop(
        &mut self,
        kernel: &mut dyn KernelLaunch,
        proxy: &mut dyn SystemProxy,
        tun: &mut dyn TunGrant,
        vpn: &mut dyn VpnGrant,
    ) -> ProfileSnapshot {
        let tun_on = self.takeover.tun;
        match self.reload(kernel, tun_on, None) {
            Ok(port) => {
                if self.takeover.system_proxy {
                    let mut model = self.link_model();
                    takeover::set_system_proxy_with_settings(
                        &mut model,
                        true,
                        Some(port),
                        &self.settings.system_proxy,
                        proxy,
                    );
                    self.apply_model(model);
                }
            }
            Err(StartError::Idle(message)) => {
                self.home_failure = Some(message);
                self.connected = false;
                self.remember_current_failure();
            }
            // The config was rejected before the old process was stopped: nothing changed.
            Err(StartError::Failed(message)) if kernel.running() => {
                self.home_failure = Some(message);
                self.remember_current_failure();
            }
            Err(StartError::Failed(message)) => {
                let mut model = self.link_model();
                takeover::fail_kernel(&mut model, proxy, tun, vpn, message);
                self.apply_model(model);
                self.remember_current_failure();
            }
        }
        self.publish(kernel)
    }

    /// Switches the engine that carries traffic.
    ///
    /// The whole operation runs under the caller's profile-session lock, so the
    /// settings UI, tray, connect and restart can never start an engine at the
    /// same time. Order: prepare and validate the target config, release the old
    /// instance's exclusive takeover, start the target, then confirm by the
    /// process identity/listener before committing the selection. A failed
    /// target launch is cleaned up and the previous engine is restored; if that
    /// restore also fails, takeover is released and the reason is surfaced.
    pub fn switch_engine(
        &mut self,
        target: Engine,
        kernel: &mut dyn KernelLaunch,
        proxy: &mut dyn SystemProxy,
        tun: &mut dyn TunGrant,
        vpn: &mut dyn VpnGrant,
    ) -> Result<ProfileSnapshot, String> {
        if self.platform == ClientPlatform::MacPacketTunnel && target != Engine::Rust {
            return Err("此版本仅支持 Rust Packet Tunnel".into());
        }
        let previous = self.engine;
        if target == previous {
            if kernel.engine() != target {
                kernel.set_engine(target);
            }
            return Ok(self.publish(kernel));
        }
        let running = kernel.running();
        if !self.connected || self.active_id.is_none() {
            // Nothing to migrate: record the choice for the next connection.
            if running {
                kernel.stop_kernel();
            }
            self.engine = target;
            kernel.set_engine(target);
            self.home_failure = None;
            self.persist();
            return Ok(self.publish(kernel));
        }
        // 1. Prepare the target configuration and have the target binary accept
        //    it before any live session is touched.
        let android = self.platform == ClientPlatform::Android;
        let tun_active = self.takeover.tun || self.takeover.vpn;
        let (yaml, _port) = self
            .kernel_yaml_for(target, tun_active, None)
            .map_err(|error| match error {
                StartError::Idle(message) | StartError::Failed(message) => message,
            })?;
        kernel.set_engine(target);
        if let Err(message) = kernel.validate_config(&yaml) {
            kernel.set_engine(previous);
            return Err(format!(
                "{}内核未接受当前配置，仍使用{}：{message}",
                target.label(),
                previous.label()
            ));
        }
        // 2. Release the old instance's exclusive resources (system proxy, TUN,
        //    VPN fd). A new instance must never inherit another's takeover. An
        //    Android Rust child holds the fd through `--tun-fd`, so stop it
        //    before the host closes the descriptor it inherits.
        self.stop_android_rust_kernel(kernel);
        let mut model = self.link_model();
        takeover::disconnect(&mut model, proxy, tun, vpn);
        self.apply_model(model);
        // 3. Start the target.
        self.engine = target;
        self.home_failure = None;
        self.crash_recoveries = 0;
        if android {
            self.connect_android(kernel, vpn);
        } else {
            self.connect_desktop(kernel, proxy, tun, vpn);
        }
        if self.connected {
            self.persist();
            return Ok(self.publish(kernel));
        }
        // 4. The target failed: stop it, restore the previous engine session.
        let reason = self
            .home_failure
            .clone()
            .unwrap_or_else(|| format!("{}内核没有建立连接", target.label()));
        kernel.set_engine(previous);
        self.engine = previous;
        self.home_failure = None;
        if android {
            self.connect_android(kernel, vpn);
        } else {
            self.connect_desktop(kernel, proxy, tun, vpn);
        }
        let message = if self.connected {
            format!(
                "切换到{}内核失败（{reason}），已恢复{}内核连接",
                target.label(),
                previous.label()
            )
        } else {
            format!(
                "切换到{}内核失败（{reason}），且未能恢复{}内核连接，已断开系统接管",
                target.label(),
                previous.label()
            )
        };
        if self.connected {
            self.home_failure = Some(message.clone());
        } else {
            let mut model = self.link_model();
            takeover::fail_kernel(&mut model, proxy, tun, vpn, message.clone());
            self.apply_model(model);
        }
        self.remember_current_failure();
        Err(message)
    }

    pub fn engine(&self) -> Engine {
        self.engine
    }

    pub fn set_system_proxy(
        &mut self,
        enabled: bool,
        kernel: &mut dyn KernelLaunch,
        proxy: &mut dyn SystemProxy,
        tun: &mut dyn TunGrant,
        vpn: &mut dyn VpnGrant,
    ) -> ProfileSnapshot {
        if self.platform != ClientPlatform::Desktop {
            return self.snapshot();
        }
        if !enabled {
            let mut model = self.link_model();
            takeover::set_system_proxy_with_settings(
                &mut model,
                false,
                None,
                &self.settings.system_proxy,
                proxy,
            );
            self.apply_model(model);
            return self.publish(kernel);
        }
        let previous = self.takeover.system_proxy;
        let tun_enable = if self.tun_wanted {
            tun.set_kernel_path(kernel.executable_path());
            match tun.authorize() {
                Ok(true) => true,
                _ => {
                    let _ = self.reload(kernel, false, None);
                    let mut model = self.link_model();
                    model.tun = false;
                    model.system_proxy = previous;
                    model.connected = false;
                    self.pending_failure_hint = Some(FailureHint::Tun);
                    model.failure = Some(crate::i18n::tr(crate::i18n::Key::TunDenied).to_string());
                    self.apply_model(model);
                    self.remember_current_failure();
                    return self.publish(kernel);
                }
            }
        } else {
            false
        };
        match self.reload(kernel, tun_enable, None) {
            Ok(port) => {
                let mut model = self.link_model();
                takeover::set_system_proxy_with_settings(
                    &mut model,
                    true,
                    Some(port),
                    &self.settings.system_proxy,
                    proxy,
                );
                if tun_enable {
                    model.tun = true;
                }
                model.connected = model.system_proxy || model.tun;
                self.apply_model(model);
            }
            Err(StartError::Idle(message)) => {
                self.home_failure = Some(message);
                self.connected = false;
                self.remember_current_failure();
            }
            Err(StartError::Failed(_message)) if _message.starts_with(takeover::TUN_AUTHORIZATION_FAILED) => {
                self.pending_failure_hint = Some(FailureHint::Tun);
                self.home_failure = Some(crate::i18n::tr(crate::i18n::Key::TunAuthorizationFailed).to_string());
                self.remember_current_failure();
            }
            Err(StartError::Failed(message)) => {
                let mut model = self.link_model();
                takeover::fail_kernel(&mut model, proxy, tun, vpn, message);
                self.apply_model(model);
                self.remember_current_failure();
            }
        }
        self.publish(kernel)
    }

    pub fn set_tun(
        &mut self,
        enabled: bool,
        kernel: &mut dyn KernelLaunch,
        proxy: &mut dyn SystemProxy,
        tun: &mut dyn TunGrant,
        vpn: &mut dyn VpnGrant,
    ) -> ProfileSnapshot {
        if self.platform != ClientPlatform::Desktop {
            return self.snapshot();
        }
        if !enabled {
            // Leaving TUN ends what the Kill Switch was guarding (R5).
            if self.kill_switch_block.take().is_some() {
                tun.release_kill_switch();
            }
            let _ = self.reload(kernel, false, None);
            let mut model = self.link_model();
            takeover::set_tun(&mut model, false, tun);
            self.apply_model(model);
            return self.publish(kernel);
        }
        tun.set_kernel_path(kernel.executable_path());
        let grant = tun.authorize();
        if !matches!(grant, Ok(true)) {
            self.pending_failure_hint = Some(FailureHint::Tun);
            self.home_failure = Some(grant.err().unwrap_or_else(|| crate::i18n::tr(crate::i18n::Key::TunDenied).to_string()));
            self.remember_current_failure();
            return self.publish(kernel);
        }
        match self.reload(kernel, true, None) {
            Ok(_) => {
                self.kill_switch_rearm_due = false;
                tun.set_kill_switch_device(self.tun_device());
                let _ = tun.set_enabled(true);
                let mut model = self.link_model();
                model.tun = true;
                model.tun_wanted = true;
                model.connected = true;
                self.apply_model(model);
            }
            Err(StartError::Idle(message)) => {
                self.home_failure = Some(message);
                self.connected = false;
                self.remember_current_failure();
            }
            Err(StartError::Failed(_message)) if _message.starts_with(takeover::TUN_AUTHORIZATION_FAILED) => {
                self.pending_failure_hint = Some(FailureHint::Tun);
                self.home_failure = Some(crate::i18n::tr(crate::i18n::Key::TunAuthorizationFailed).to_string());
                self.remember_current_failure();
            }
            Err(StartError::Failed(message)) => {
                let mut model = self.link_model();
                takeover::fail_kernel(&mut model, proxy, tun, vpn, message);
                self.apply_model(model);
                self.remember_current_failure();
            }
        }
        self.publish(kernel)
    }

    fn connect_desktop(
        &mut self,
        kernel: &mut dyn KernelLaunch,
        proxy: &mut dyn SystemProxy,
        tun: &mut dyn TunGrant,
        vpn: &mut dyn VpnGrant,
    ) -> ProfileSnapshot {
        let previous = self.takeover.system_proxy;
        let tun_enable = if self.tun_wanted {
            tun.set_kernel_path(kernel.executable_path());
            match tun.authorize() {
                Ok(true) => true,
                _ => {
                    let _ = self.reload(kernel, false, None);
                    let _ = tun.set_enabled(false);
                    let mut model = self.link_model();
                    model.tun = false;
                    model.system_proxy = previous;
                    model.connected = false;
                    self.pending_failure_hint = Some(FailureHint::Tun);
                    model.failure = Some(crate::i18n::tr(crate::i18n::Key::TunDenied).to_string());
                    self.apply_model(model);
                    self.remember_current_failure();
                    return self.publish(kernel);
                }
            }
        } else {
            false
        };
        match self.reload(kernel, tun_enable, None) {
            Ok(port) => {
                if tun_enable {
                    // set_enabled(true) arms for the current adapter.
                    self.kill_switch_rearm_due = false;
                    tun.set_kill_switch_device(self.tun_device());
                }
                let _ = tun.set_enabled(tun_enable);
                let mut model = self.link_model();
                takeover::set_system_proxy_with_settings(
                    &mut model,
                    true,
                    Some(port),
                    &self.settings.system_proxy,
                    proxy,
                );
                model.tun = tun_enable;
                model.connected = model.system_proxy || model.tun;
                let _ = vpn.close();
                model.vpn = false;
                self.apply_model(model);
            }
            Err(StartError::Idle(message)) => {
                self.home_failure = Some(message);
                self.connected = false;
                self.remember_current_failure();
            }
            Err(StartError::Failed(_message)) if _message.starts_with(takeover::TUN_AUTHORIZATION_FAILED) => {
                self.pending_failure_hint = Some(FailureHint::Tun);
                self.home_failure = Some(crate::i18n::tr(crate::i18n::Key::TunAuthorizationFailed).to_string());
                self.remember_current_failure();
            }
            Err(StartError::Failed(message)) => {
                let mut model = self.link_model();
                takeover::fail_kernel(&mut model, proxy, tun, vpn, message);
                self.apply_model(model);
                self.remember_current_failure();
            }
        }
        self.publish(kernel)
    }

    fn connect_android(
        &mut self,
        kernel: &mut dyn KernelLaunch,
        vpn: &mut dyn VpnGrant,
    ) -> ProfileSnapshot {
        if self.active_id.is_none() {
            self.home_failure = Some(crate::i18n::tr(crate::i18n::Key::NoProfile).to_string());
            self.connected = false;
            self.remember_current_failure();
            return self.publish(kernel);
        }
        if !matches!(vpn.authorize(), Ok(true)) {
            // Same order as every other branch: no Rust child may outlive the
            // descriptor the host is about to close.
            self.stop_android_rust_kernel(kernel);
            let _ = vpn.close();
            let mut model = self.link_model();
            model.vpn = false;
            model.connected = false;
            model.system_proxy = false;
            model.tun = false;
            model.failure = Some(crate::i18n::tr(crate::i18n::Key::VpnDenied).to_string());
            self.apply_model(model);
            self.remember_current_failure();
            return self.publish(kernel);
        }
        // `establish` replaces the host descriptor (Kotlin closes the previous
        // ParcelFileDescriptor), so stop an Android Rust child before its
        // inherited copy loses the peer.
        self.stop_android_rust_kernel(kernel);
        let model = self.link_model();
        let fd = match vpn.establish(&model.app_filter(), model.capture_ipv6) {
            Ok(fd) => fd,
            Err(_) => {
                // A re-connect replaces the host descriptor first; keep no Rust
                // child polling the inherited copy of the old one.
                self.stop_android_rust_kernel(kernel);
                let _ = vpn.close();
                let mut model = self.link_model();
                model.vpn = false;
                model.connected = false;
                model.failure = Some("VPN 没有建立".to_string());
                self.apply_model(model);
                self.remember_current_failure();
                return self.publish(kernel);
            }
        };
        self.finish_android_fd(kernel, vpn, model, fd)
    }

    pub fn exclude_package(
        &mut self,
        package_name: &str,
        kernel: &mut dyn KernelLaunch,
        vpn: &mut dyn VpnGrant,
    ) -> ProfileSnapshot {
        self.change_exclusion(package_name, true, kernel, vpn)
    }

    pub fn include_package(
        &mut self,
        package_name: &str,
        kernel: &mut dyn KernelLaunch,
        vpn: &mut dyn VpnGrant,
    ) -> ProfileSnapshot {
        self.change_exclusion(package_name, false, kernel, vpn)
    }

    /// Replace one mode's app list and make it current (Android access control).
    pub fn set_app_rules(
        &mut self,
        mode: &str,
        packages: &[String],
        kernel: &mut dyn KernelLaunch,
        vpn: &mut dyn VpnGrant,
    ) -> ProfileSnapshot {
        let mut model = self.link_model();
        // Stopping the Rust child must happen only when the fd is actually
        // replaced; see `takeover::set_app_rules`. Stopping earlier kills the
        // kernel even when the effective filter is unchanged and nothing is
        // re-established, leaving the host PFD open with nobody reading it.
        let fd = {
            let mut before_replace = || self.stop_android_rust_kernel(kernel);
            takeover::set_app_rules(&mut model, mode, packages, vpn, &mut before_replace)
        };
        if let Some(fd) = fd {
            return self.finish_android_fd(kernel, vpn, model, fd);
        }
        self.apply_model(model);
        self.persist();
        self.snapshot()
    }

    fn change_exclusion(
        &mut self,
        package_name: &str,
        exclude: bool,
        kernel: &mut dyn KernelLaunch,
        vpn: &mut dyn VpnGrant,
    ) -> ProfileSnapshot {
        let mut model = self.link_model();
        // `refresh_vpn` replaces the descriptor; the stop is deferred to that
        // decision point so a no-op change cannot kill the running child.
        let fd = {
            let mut before_replace = || self.stop_android_rust_kernel(kernel);
            if exclude {
                takeover::exclude_package(&mut model, package_name, vpn, &mut before_replace)
            } else {
                takeover::include_package(&mut model, package_name, vpn, &mut before_replace)
            }
        };
        if let Some(fd) = fd {
            return self.finish_android_fd(kernel, vpn, model, fd);
        }
        self.apply_model(model);
        self.snapshot()
    }

    fn finish_android_fd(
        &mut self,
        kernel: &mut dyn KernelLaunch,
        vpn: &mut dyn VpnGrant,
        mut model: takeover::LinkModel,
        fd: i32,
    ) -> ProfileSnapshot {
        match self.reload(kernel, true, Some(fd)) {
            Ok(_) => {
                model.vpn = true;
                model.connected = true;
                model.system_proxy = false;
                model.tun = false;
                // connect() already retires the home failure. Package changes do not.
                self.apply_model(model);
            }
            Err(StartError::Failed(message)) | Err(StartError::Idle(message)) => {
                // The launch may have failed before `stop()` ran (config or
                // staging error); no Rust child may outlive the fd.
                self.stop_android_rust_kernel(kernel);
                let _ = vpn.close();
                model.vpn = false;
                model.connected = false;
                model.system_proxy = false;
                model.tun = false;
                model.failure = Some(message);
                self.apply_model(model);
                self.remember_current_failure();
            }
        }
        self.publish(kernel)
    }

    fn apply_selected_profile(&mut self, kernel: &mut dyn KernelLaunch, yaml: &str) -> Result<(), String> {
        match self.platform {
            ClientPlatform::MacPacketTunnel => {
                kernel.select_packet_profile(yaml)?;
                self.packet_status_error = kernel.refresh_packet_status().err();
                Ok(())
            }
            ClientPlatform::Ios if !kernel.running() => Ok(()),
            _ => kernel.start_or_reload(yaml),
        }
    }

    fn activate(
        &mut self,
        id: &str,
        source: &dyn SubscriptionSource,
        kernel: &mut dyn KernelLaunch,
        refresh: bool,
    ) -> ProfileSnapshot {
        if id == CUSTOM_PROFILE_ID {
            return self.activate_custom(kernel);
        }
        let Some(index) = self.profiles.iter().position(|profile| profile.id == id) else {
            self.home_failure = Some(missing_profile());
            return self.snapshot();
        };
        let needs_fetch = self.profiles[index].kind == ProfileKind::Subscription
            && (refresh || self.profiles[index].content.trim().is_empty());
        let fetched = if needs_fetch {
            self.profiles[index].refresh_revision += 1;
            match source.fetch_with_user_agent(&self.profiles[index].source, self.subscription_user_agent(index))
                .and_then(|fetched| fetched.into_profile(&self.profiles[index].age_key))
            {
                Ok(profile) => Some(profile),
                Err(message) => {
                    self.fail_activation(index, message);
                    return self.publish(kernel);
                }
            }
        } else {
            None
        };
        let content = fetched
            .as_ref()
            .map(|item| item.content.as_str())
            .unwrap_or(self.profiles[index].content.as_str());
        let override_text = self.profiles[index].override_text.clone();
        let override_ids = self.profiles[index].override_ids.clone();
        let profile_name = self.profiles[index].name.clone();
        let prepared = match self.prepare_profile_pipeline(
            content,
            id,
            &profile_name,
            &override_ids,
            &override_text,
            ChainApplyOptions::default(),
        ) {
            Ok(prepared) => prepared,
            Err(PrepareError::Content) => {
                self.fail_activation(index, content_error());
                return self.publish(kernel);
            }
            Err(PrepareError::Override(reason)) => {
                // Judged before the running config changes, so takeover and the active id stay.
                self.profiles[index].override_error = Some(format!("{}: {reason}", crate::i18n::tr(crate::i18n::Key::OverrideError)));
                self.persist();
                return self.snapshot();
            }
        };
        if self.settings.dns_override && !self.can_restore_dns(&prepared.value, kernel) {
            // Only the candidate was rejected. The active listener and its
            // takeover are still live, so do not schedule a platform release.
            self.profiles[index].failure = Some(content_error());
            self.persist();
            return self.snapshot();
        }
        let overlaid = match custom_nodes::inject_overlay(&prepared.yaml, &self.custom_nodes) {
            Ok(result) => result,
            Err(message) => {
                self.fail_activation(index, message);
                return self.publish(kernel);
            }
        };
        let selected = self.profiles[index].selected.clone();
        let desktop = self.platform == ClientPlatform::Desktop;
        let (settled, settled_port) = match apply_settings(&overlaid.yaml, &self.launch_settings(), desktop)
            .and_then(|(yaml, port)| {
                // Subscription TUN settings must not replace the authorized session.
                // In particular, an omitted enable flag disables Mihomo's TUN on reload.
                // Desktop (Mihomo or the native kernel) follows the launcher's TUN
                // switch; Android passes the VpnService fd as argv and iOS uses its
                // Packet Tunnel, so their YAML is left untouched here.
                if self.engine == Engine::Rust || desktop {
                    self.stage_tun(self.engine, &yaml, self.takeover.tun, None, id)
                        .map(|yaml| (yaml, port))
                } else {
                    Ok((yaml, port))
                }
            })
            .and_then(|(yaml, port)| ensure_tun_dns(&yaml, &self.settings).map(|yaml| (yaml, port)))
        {
            Ok(result) => result,
            Err(message) => {
                self.fail_activation(index, message);
                return self.publish(kernel);
            }
        };
        let mut yaml = self.finish_yaml(&settled, &selected);
        self.runtime_catalog = Arc::default();
        self.auto_now.clear();
        kernel.set_engine(self.engine);
        let mut launch = self.apply_selected_profile(kernel, &yaml);
        // The probe listener must never cost the activation (R1): retry once
        // without it; per-node checks then report "unavailable".
        if launch.is_err() && self.settings.node_probe && !self.node_probe_suppressed && yaml.contains(nodes::PROBE_LISTENER) {
            self.node_probe_suppressed = true;
            let retry = apply_settings(&overlaid.yaml, &self.launch_settings(), desktop)
                .and_then(|(retry, _)| {
                    if self.engine == Engine::Rust || desktop {
                        self.stage_tun(self.engine, &retry, self.takeover.tun, None, id)
                    } else {
                        Ok(retry)
                    }
                })
                .and_then(|retry| ensure_tun_dns(&retry, &self.settings));
            if let Ok(retry) = retry {
                let retry = self.finish_yaml(&retry, &selected);
                launch = self.apply_selected_profile(kernel, &retry);
                yaml = retry;
            }
        }
        if let Err(message) = launch {
            let message = if message.is_empty() {
                kernel_error()
            } else {
                message
            };
            // A cancelled authorization keeps the running session; the sentinel is
            // ASCII protocol, not user-visible text (T8).
            if message.starts_with(takeover::TUN_AUTHORIZATION_FAILED) {
                self.pending_failure_hint = Some(FailureHint::Tun);
                let reason = crate::i18n::tr(crate::i18n::Key::TunAuthorizationFailed).to_string();
                self.profiles[index].failure = Some(reason.clone());
                self.home_failure = Some(reason);
                self.remember_current_failure();
            } else {
                self.pending_failure_hint = kernel.take_failure_hint();
                self.fail_activation(index, message);
            }
            return self.publish(kernel);
        }
        self.runtime_base = Some(yaml);
        self.disabled_rules.clear();
        let now = now_ms();
        if let Some(fetched_item) = fetched.as_ref() {
            if !self.profiles[index].content.trim().is_empty()
                && self.profiles[index].content != fetched_item.content
            {
                self.capture_profile_snapshot(index, SnapshotTrigger::SubscriptionUpdate);
            }
        }
        {
            let profile = &mut self.profiles[index];
            if let Some(fetched) = fetched {
                profile.node_metadata.take();
                profile.content = fetched.content;
                profile.usage = fetched.usage;
                profile.updated_ms = Some(now);
                profile.proxy_count = fetched.proxy_count;
            }
            if profile.applied_override != profile.override_text {
                profile.node_metadata.take();
                profile.applied_override.clone_from(&profile.override_text);
            }
            profile.override_error = None;
            profile.failure = None;
            profile.last_success_ms = Some(now);
            self.active_id = Some(profile.id.clone());
        }
        self.mixed_port = settled_port.or(prepared.mixed_port);
        self.mode = prepared.mode.clone();
        self.chosen_mode = prepared.mode;
        self.home_failure = None;
        self.input_error = None;
        self.apply_live_selections(kernel);
        self.persist();
        self.publish(kernel)
    }

    fn fail_activation_standalone(&mut self, message: String) {
        self.home_failure = Some(message);
        if self.platform == ClientPlatform::MacPacketTunnel {
            self.persist();
            self.remember_current_failure();
            return;
        }
        let endpoint = self.our_endpoint.clone();
        self.pending_release = Some(PlatformRelease {
            endpoint: endpoint.clone(),
            close_tun: self.takeover.tun,
            close_vpn: self.takeover.vpn,
        });
        self.takeover.tun = false;
        self.takeover.vpn = false;
        self.connected = false;
        if endpoint.is_none() {
            self.takeover.system_proxy = false;
        }
        self.persist();
        self.remember_current_failure();
    }

    fn activate_custom(&mut self, kernel: &mut dyn KernelLaunch) -> ProfileSnapshot {
        let (standalone_yaml, _) = match self.prepare_standalone_with_visual_rules() {
            Ok(result) => result,
            Err(message) => {
                self.fail_activation_standalone(message);
                return self.publish(kernel);
            }
        };
        let desktop = self.platform == ClientPlatform::Desktop;
        let (tun_enable, fd) =
            self.live_reload_tun_params(kernel, self.takeover, self.runtime_base.as_deref());
        let (settled, settled_port) =
            match apply_settings(&standalone_yaml, &self.launch_settings(), desktop)
                .and_then(|(yaml, port)| {
                    self.stage_tun(self.engine, &yaml, tun_enable, fd, CUSTOM_PROFILE_ID).map(|yaml| (yaml, port))
                })
                .and_then(|(yaml, port)| {
                    ensure_tun_dns(&yaml, &self.settings).map(|yaml| (yaml, port))
                })
            {
                Ok(result) => result,
                Err(message) => {
                    self.fail_activation_standalone(message);
                    return self.publish(kernel);
                }
            };
        let settled = match self.mode.as_deref().and_then(normalize_outbound) {
            Some(mode) => match force_mode(&settled, mode) {
                Ok(yaml) => yaml,
                Err(message) => {
                    self.fail_activation_standalone(message);
                    return self.publish(kernel);
                }
            },
            None => settled,
        };
        let yaml = self.finish_yaml(&settled, &self.custom_selected);
        self.runtime_catalog = Arc::default();
        self.auto_now.clear();
        kernel.set_engine(self.engine);
        let launch = self.apply_selected_profile(kernel, &yaml);
        if let Err(message) = launch {
            let message = if message.is_empty() {
                kernel_error()
            } else {
                message
            };
            if message.starts_with(takeover::TUN_AUTHORIZATION_FAILED) {
                self.pending_failure_hint = Some(FailureHint::Tun);
                let reason =
                    crate::i18n::tr(crate::i18n::Key::TunAuthorizationFailed).to_string();
                self.home_failure = Some(reason);
                self.remember_current_failure();
            } else {
                self.pending_failure_hint = kernel.take_failure_hint();
                self.fail_activation_standalone(message);
            }
            return self.publish(kernel);
        }
        self.runtime_base = Some(yaml);
        self.disabled_rules.clear();
        self.active_id = Some(CUSTOM_PROFILE_ID.to_string());
        self.mixed_port = settled_port.or(Some(7890));
        let mode = self
            .chosen_mode
            .clone()
            .or_else(|| Some("rule".to_string()));
        self.mode = mode.clone();
        self.chosen_mode = mode;
        self.home_failure = None;
        self.input_error = None;
        self.apply_live_selections(kernel);
        self.persist();
        self.publish(kernel)
    }

    fn fail_activation(&mut self, index: usize, message: String) {
        self.profiles[index].failure = Some(message.clone());
        self.fail_activation_standalone(message);
    }

    fn publish(&mut self, kernel: &mut dyn KernelLaunch) -> ProfileSnapshot {
        self.adopt_failure_hint();
        self.sync_runtime(kernel);
        self.snapshot()
    }

    /// Move the launch hint onto the banner, or clear both when the failure is gone (T8).
    fn adopt_failure_hint(&mut self) {
        if self.home_failure.is_some() {
            if let Some(hint) = self.pending_failure_hint.take() {
                self.home_failure_hint = Some(hint);
            }
        } else {
            self.home_failure_hint = None;
            self.pending_failure_hint = None;
        }
    }

    pub fn report_failure(&mut self, message: String) -> ProfileSnapshot {
        self.home_failure = Some(message);
        self.adopt_failure_hint();
        self.remember_current_failure();
        self.snapshot()
    }

    fn remember_current_failure(&mut self) {
        let Some(message) = self.home_failure.clone() else {
            return;
        };
        if !self.connected { self.connections.clear(); self.smart_events.clear(); }
        self.append_logs(vec![diagnostics::failure_log(&message)]);
    }

    fn append_logs(&mut self, lines: Vec<LogView>) {
        diagnostics::push_logs(&mut self.logs, lines);
    }

    /// Runs a deferred proxy clear. The flag and port are dropped only when the clear succeeds.
    pub fn apply_release(
        &mut self,
        proxy: &mut dyn SystemProxy,
        tun: &mut dyn TunGrant,
        vpn: &mut dyn VpnGrant,
    ) {
        let Some(release) = self.pending_release.take() else {
            return;
        };
        let cleared = takeover::release_platform(proxy, tun, vpn, &release);
        if cleared {
            self.takeover.system_proxy = false;
            self.our_endpoint = None;
        } else if release.endpoint.is_some() {
            self.our_endpoint = release.endpoint;
            self.takeover.system_proxy = true;
        }
        self.persist();
    }

    /// A profile reload can change the listener port while system proxy stays on.
    /// Follow the successfully loaded config, never an unapplied settings preview.
    pub fn reconcile_system_proxy(&mut self, proxy: &mut dyn SystemProxy) {
        if self.platform != ClientPlatform::Desktop || !self.kernel_running || !self.takeover.system_proxy {
            return;
        }
        let port = self.runtime_base.as_deref()
            .and_then(|yaml| serde_yaml::from_str::<Value>(yaml).ok())
            .and_then(|value| read_i64(&value, "mixed-port"))
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port > 0);
        let Some(port) = port else { return; };
        let endpoint = ProxyEndpoint { host: self.settings.system_proxy.effective_host(), port };
        if self.our_endpoint.as_ref() == Some(&endpoint) { return; }
        let mut model = self.link_model();
        takeover::set_system_proxy_with_settings(&mut model, true, Some(port), &self.settings.system_proxy, proxy);
        self.apply_model(model);
    }

    /// Stops an Android Rust kernel that inherited the VpnService TUN fd via
    /// `--tun-fd` before the host closes its own `ParcelFileDescriptor`.
    ///
    /// The Rust config never carries the fd (its `tun` block is stripped for
    /// every platform), so unloading TUN is not a YAML change: reloading the
    /// same bytes is a no-op and the child would keep polling a descriptor the
    /// host released. Mihomo keeps `tun.file-descriptor` semantics and desktop
    /// has no fd argument, so both stay on their existing reload path.
    fn stop_android_rust_kernel(&self, kernel: &mut dyn KernelLaunch) {
        if self.platform == ClientPlatform::Android && self.engine == Engine::Rust {
            // Never hand this fd to the next launch either. Clearing it must not
            // depend on `running()`: a child that already exited still leaves a
            // stale fd number behind for the next spawn to inherit.
            kernel.set_tun_fd(None);
            if kernel.running() {
                kernel.stop_kernel();
            }
        }
    }

    fn reload(
        &mut self,
        kernel: &mut dyn KernelLaunch,
        tun_enable: bool,
        fd: Option<i32>,
    ) -> Result<u16, StartError> {
        let mut force = std::mem::take(&mut self.force_launch);
        let (base, port) = self.kernel_yaml(tun_enable, fd)?;
        let filtered;
        let yaml = if self.disabled_rules.is_empty() {
            &base
        } else {
            filtered = diagnostics::filter_disabled_rules(&base, &self.disabled_rules)
                .map_err(StartError::Failed)?;
            &filtered
        };
        self.runtime_catalog = Arc::default();
        self.auto_now.clear();
        kernel.set_engine(self.engine);
        // Only the Android Rust launch takes the VpnService fd as an argument.
        // Every other path clears it so a restarted process never inherits a
        // descriptor the host is about to close.
        let android_fd = match (self.platform, self.engine, fd) {
            (ClientPlatform::Android, Engine::Rust, Some(fd)) => Some(fd),
            _ => None,
        };
        kernel.set_tun_fd(android_fd);
        let spawned_before = kernel.process_started();
        // A fresh VpnService descriptor means the previous TUN session ended.
        // Even if the host reuses the fd number and the YAML text is
        // identical, the Rust process must be respawned to inherit the new fd.
        if android_fd.is_some() {
            force = true;
        }
        if let Err(message) = kernel.start_or_reload_with(yaml, force) {
            // The probe listener must never cost the connection (R1): retry once
            // without it and leave per-node checks unavailable.
            if self.settings.node_probe
                && !self.node_probe_suppressed
                && probe_listener_port(&serde_yaml::from_str::<Value>(&base).unwrap_or(Value::Null)).is_some()
            {
                self.node_probe_suppressed = true;
                self.force_launch = force;
                return self.reload(kernel, tun_enable, fd);
            }
            // The launch path knows whether the port or TUN caused the failure;
            // keep it structured instead of matching the translated message (T8).
            self.pending_failure_hint = kernel.take_failure_hint();
            return Err(StartError::Failed(if message.is_empty() {
                kernel_error()
            } else {
                message
            }));
        }
        if self.home_failure_hint == Some(FailureHint::Tun) {
            self.home_failure = None;
            self.home_failure_hint = None;
        }
        self.runtime_base = Some(base);
        self.mixed_port = Some(i64::from(port));
        // A respawned TUN kernel can recreate its adapter under a new LUID;
        // the Windows Kill Switch permit must follow it (R5).
        if self.platform == ClientPlatform::Desktop
            && tun_enable
            && self.settings.kill_switch
            && spawned_before.is_some()
            && kernel.process_started() != spawned_before
        {
            self.kill_switch_rearm_due = true;
        }
        self.apply_live_selections(kernel);
        Ok(port)
    }

    /// The YAML the kernel runs (or would run) for the active profile: content,
    /// applied override, kernel settings, TUN, mode and controller, in launch order.
    /// While a kernel config is loaded this is exactly that YAML (with rules
    /// disabled at runtime removed); otherwise it previews the next launch.
    pub fn effective_config(&self) -> Result<String, String> {
        let base = match &self.runtime_base {
            Some(yaml) => Cow::Borrowed(yaml.as_str()),
            None => Cow::Owned(self.kernel_yaml(self.takeover.tun, None)
                .map_err(|error| match error { StartError::Idle(message) | StartError::Failed(message) => message })?.0),
        };
        if self.disabled_rules.is_empty() { Ok(base.into_owned()) }
        else { self.filtered_runtime_yaml(&base).map(Cow::into_owned) }
    }

    fn filtered_runtime_yaml<'a>(&self, base: &'a str) -> Result<Cow<'a, str>, String> {
        if self.disabled_rules.is_empty() { Ok(Cow::Borrowed(base)) }
        else { diagnostics::filter_disabled_rules(base, &self.disabled_rules).map(Cow::Owned) }
    }

    /// Structured summary of [`Self::effective_config`], with the profile and its 覆写
    /// alongside so the UI can tell where each value comes from.
    pub fn config_overview(&self) -> Result<ConfigOverview, String> {
        let effective_yaml = self.effective_config()?;
        let effective: Value = serde_yaml::from_str(&effective_yaml).map_err(|_| content_error())?;
        let (raw, prepared) = if self.active_id.as_deref() == Some(CUSTOM_PROFILE_ID) {
            let standalone = custom_nodes::generate_standalone_yaml(&self.custom_nodes)?;
            let raw_parsed = serde_yaml::from_str::<Value>(&standalone.yaml).unwrap_or(Value::Null);
            let prepared_parsed = self
                .prepare_standalone_with_visual_rules()
                .ok()
                .and_then(|(yaml, _)| serde_yaml::from_str::<Value>(&yaml).ok())
                .unwrap_or_else(|| raw_parsed.clone());
            (raw_parsed, prepared_parsed)
        } else {
            let profile = self
                .active_id
                .as_ref()
                .and_then(|id| self.profiles.iter().find(|profile| &profile.id == id))
                .ok_or_else(|| crate::i18n::tr(crate::i18n::Key::NoProfile).to_string())?;
            let raw = parse_config(&profile.content).unwrap_or(Value::Null);
            let prepared = self
                .prepare_profile_pipeline(
                    &profile.content,
                    &profile.id,
                    &profile.name,
                    &profile.override_ids,
                    &profile.applied_override,
                    ChainApplyOptions::default(),
                )
                .ok()
                .and_then(|prepared| {
                    custom_nodes::inject_overlay(&prepared.yaml, &self.custom_nodes)
                        .ok()
                        .and_then(|overlaid| serde_yaml::from_str::<Value>(&overlaid.yaml).ok())
                        .or(Some(prepared.value))
                })
                .unwrap_or_else(|| raw.clone());
            (raw, prepared)
        };
        let (counts, group_types) = overview_counts(&effective);
        Ok(ConfigOverview {
            effective: overview_options(&effective),
            prepared: overview_options(&prepared),
            profile: overview_options(&raw),
            counts,
            group_types,
            running: self.runtime_base.is_some(),
        })
    }

    fn kernel_yaml(&self, tun_enable: bool, fd: Option<i32>) -> Result<(String, u16), StartError> {
        self.kernel_yaml_for(self.engine, tun_enable, fd)
    }

    /// Same as [`Self::kernel_yaml`] but for a prospective engine, so a switch can
    /// validate the target configuration before releasing the live session.
    fn kernel_yaml_for(&self, engine: Engine, tun_enable: bool, fd: Option<i32>) -> Result<(String, u16), StartError> {
        let Some(active) = self.active_id.clone() else {
            return Err(StartError::Idle(crate::i18n::tr(crate::i18n::Key::NoProfile).to_string()));
        };
        if active == CUSTOM_PROFILE_ID {
            let (standalone_yaml, _) = self
                .prepare_standalone_with_visual_rules()
                .map_err(StartError::Failed)?;
            let (settled, settled_port) = apply_settings(
                &standalone_yaml,
                &self.launch_settings(),
                self.platform == ClientPlatform::Desktop,
            )
            .map_err(StartError::Failed)?;
            let standalone_port = serde_yaml::from_str::<Value>(&standalone_yaml)
                .ok()
                .and_then(|value| read_i64(&value, "mixed-port"));
            let Some(port) = settled_port
                .or(standalone_port)
                .and_then(|value| u16::try_from(value).ok())
                .filter(|value| *value > 0)
            else {
                return Err(StartError::Failed("没有本地端口".to_string()));
            };
            let yaml = self.stage_tun(engine, &settled, tun_enable, fd, &active).map_err(StartError::Failed)?;
            let yaml = ensure_tun_dns(&yaml, &self.settings).map_err(StartError::Failed)?;
            let yaml = match self.mode.as_deref().and_then(normalize_outbound) {
                Some(mode) => force_mode(&yaml, mode).map_err(StartError::Failed)?,
                None => yaml,
            };
            let yaml = self.finish_yaml(&yaml, &self.custom_selected);
            return Ok((yaml, port));
        }
        let Some(profile) = self.profiles.iter().find(|profile| profile.id == active) else {
            return Err(StartError::Idle(crate::i18n::tr(crate::i18n::Key::NoProfile).to_string()));
        };
        let prepared = match self.prepare_profile_pipeline(
            &profile.content,
            &profile.id,
            &profile.name,
            &profile.override_ids,
            &profile.applied_override,
            ChainApplyOptions::default(),
        ) {
            Ok(prepared) => prepared,
            Err(PrepareError::Override(reason)) => return Err(StartError::Failed(format!("{}: {reason}", crate::i18n::tr(crate::i18n::Key::OverrideError)))),
            Err(PrepareError::Content) => return Err(StartError::Failed(content_error())),
        };
        let overlaid = custom_nodes::inject_overlay(&prepared.yaml, &self.custom_nodes)
            .map_err(StartError::Failed)?;
        let (settled, settled_port) =
            apply_settings(&overlaid.yaml, &self.launch_settings(), self.platform == ClientPlatform::Desktop)
                .map_err(StartError::Failed)?;
        let prepared = Prepared {
            mixed_port: settled_port.or(prepared.mixed_port),
            mode: prepared.mode,
            yaml: settled,
        };
        let Some(port) = prepared
            .mixed_port
            .and_then(|value| u16::try_from(value).ok())
            .filter(|value| *value > 0)
        else {
            return Err(StartError::Failed("没有本地端口".to_string()));
        };
        let selected = profile.selected.clone();
        // Desktop TUN is a launch parameter for both engines. The native Rust
        // kernel now creates the device itself (feature `desktop-tun`) and the
        // host only flips `tun.enable`/adds `--tun`; Android keeps handing its
        // VpnService fd as `--tun-fd` and has the block stripped. iOS uses the
        // Packet Tunnel and its own staging.
        let yaml = self.stage_tun(engine, &prepared.yaml, tun_enable, fd, &active).map_err(StartError::Failed)?;
        let yaml = ensure_tun_dns(&yaml, &self.settings).map_err(StartError::Failed)?;
        let yaml = match self.mode.as_deref().and_then(normalize_outbound) {
            Some(mode) => force_mode(&yaml, mode).map_err(StartError::Failed)?,
            None => yaml,
        };
        let yaml = self.finish_yaml(&yaml, &selected);
        Ok((yaml, port))
    }

    fn stage_tun(&self, engine: Engine, yaml: &str, enabled: bool, fd: Option<i32>, profile_id: &str) -> Result<String, String> {
        let staged = if engine == Engine::Rust && self.platform != ClientPlatform::Desktop {
            strip_tun(yaml)?
        } else {
            force_tun(yaml, enabled, fd)?
        };
        let supports_process_lookup = match self.platform {
            ClientPlatform::Desktop => cfg!(any(windows, target_os = "macos")),
            // The sandboxed macOS Packet Tunnel extension cannot list other
            // processes, so defaulting to `always` would only add a futile scan.
            ClientPlatform::Android => true,
            _ => false,
        };
        if engine != Engine::Rust {
            return Ok(staged);
        }
        let staged = if KILL_SWITCH_IN_KERNEL_CONFIG && self.platform == ClientPlatform::Desktop && enabled {
            apply_kernel_kill_switch(&staged, self.settings.kill_switch, self.settings.kill_switch_allow_lan)?
        } else {
            staged
        };
        let mut config: Value = serde_yaml::from_str(&staged).map_err(|_| content_error())?;
        let map = config.as_mapping_mut().ok_or_else(content_error)?;
        // Stamp after subscription/override processing, including a prospective profile
        // during hot activation. Never trust identity fields from the subscription.
        let profile = map.entry(Value::String("profile".into())).or_insert(Value::Null);
        if profile.is_null() { *profile = Value::Mapping(Default::default()); }
        let profile = profile.as_mapping_mut().ok_or_else(content_error)?;
        profile.insert(
            Value::String("x-billow-profile-id".into()), Value::String(profile_id.to_owned()),
        );
        let name_key = Value::String("x-billow-profile-name".into());
        if let Some(name) = self.profile_name(profile_id) {
            let name = name.trim().chars().take(80).collect();
            profile.insert(name_key, Value::String(name));
        } else {
            profile.remove(&name_key);
        }
        if !supports_process_lookup {
            return serde_yaml::to_string(&config).map_err(|_| content_error());
        }
        let process_key = Value::String("find-process-mode".to_string());
        map.entry(process_key).or_insert_with(|| Value::String("always".into()));
        if self.platform == ClientPlatform::Android
            && map.get("dns").is_some_and(|dns| {
                dns.get("enable").and_then(Value::as_bool) == Some(true)
                    && dns.get("enhanced-mode").and_then(Value::as_str) == Some("fake-ip")
            })
        {
            let profile = map.entry(Value::String("profile".into()))
                .or_insert_with(|| Value::Mapping(serde_yaml::Mapping::new()));
            if let Some(profile) = profile.as_mapping_mut() {
                // Keep addresses already cached by Android apps across an
                // orderly VpnService/kernel restart. Honor explicit opt-out.
                profile.entry(Value::String("store-fake-ip".into())).or_insert(Value::Bool(true));
            }
        }
        serde_yaml::to_string(&config).map_err(|_| content_error())
    }

    /// Supplies the local controller both engines use to publish provider
    /// groups and accept node selections.
    fn finish_yaml(&self, yaml: &str, selected: &BTreeMap<String, String>) -> String {
        nodes::ensure_controller(&nodes::prioritize_selections(yaml, selected))
    }

    fn link_model(&self) -> takeover::LinkModel {
        takeover::LinkModel {
            platform: self.platform,
            // A Rust Android tunnel keeps its routes across hot reloads. The
            // kernel checks the current IPv6 setting at the packet boundary.
            capture_ipv6: self.platform == ClientPlatform::Android && self.engine == Engine::Rust,
            tun_wanted: self.tun_wanted,
            excluded: self.excluded.clone(),
            included: self.included.clone(),
            app_mode: self.app_mode.clone(),
            system_proxy: self.takeover.system_proxy,
            tun: self.takeover.tun,
            vpn: self.takeover.vpn,
            connected: self.connected,
            failure: self.home_failure.clone(),
            endpoint: self.our_endpoint.clone(),
        }
    }

    fn apply_model(&mut self, model: takeover::LinkModel) {
        self.platform = model.platform;
        self.tun_wanted = model.tun_wanted;
        self.excluded = model.excluded;
        self.included = model.included;
        self.app_mode = model.app_mode;
        self.takeover.system_proxy = model.system_proxy;
        self.takeover.tun = model.tun;
        self.takeover.vpn = model.vpn;
        self.connected = model.connected;
        self.home_failure = model.failure;
        self.our_endpoint = model.endpoint;
        self.pending_release = None;
        self.persist();
    }

    fn push_profile(&mut self, kind: ProfileKind, name: String, source: String, content: String) {
        let id = format!("p{}", self.next_id);
        self.next_id += 1;
        self.profiles.push(Profile {
            id,
            name,
            kind,
            source,
            user_agent: String::new(),
            content,
            override_text: String::new(),
            applied_override: String::new(),
            override_ids: Vec::new(),
            override_error: None,
            failure: None,
            last_success_ms: None,
            usage: None,
            selected: BTreeMap::new(),
            fixed: BTreeMap::new(),
            interval_hours: 0,
            age_key: String::new(),
            updated_ms: None,
            proxy_count: 0,
            refresh_revision: 0,
            node_metadata: OnceLock::new(),
            auto_test: false,
            auto_hide_timeouts: false,
            hide_threshold: DEFAULT_HIDE_THRESHOLD,
            timeout_streaks: BTreeMap::new(),
        });
        if let Some(profile) = self.profiles.last_mut() {
            profile.proxy_count = count_proxies(&profile.content);
            if profile.kind == ProfileKind::Local {
                profile.updated_ms = Some(now_ms());
            }
        }
    }

    fn load(&mut self) {
        let Ok(text) = fs::read_to_string(&self.path) else {
            return;
        };
        let Ok(disk) = serde_json::from_str::<DiskState>(&text) else {
            return;
        };
        self.next_id = disk.next_id.max(1);
        self.home_failure = disk.home_failure;
        self.home_failure_hint = disk.home_failure_hint;
        self.profiles = disk
            .profiles
            .into_iter()
            .filter(|profile| !profile.id.is_empty())
            .map(|profile| {
                let usage = usage_from_parts(profile.used, profile.total, profile.expire);
                let proxy_count = profile.proxy_count.unwrap_or_else(|| count_proxies(&profile.content));
                Profile {
                    id: profile.id,
                    name: profile.name,
                    kind: profile.kind,
                    source: profile.source,
                    user_agent: normalize_subscription_user_agent(&profile.user_agent).unwrap_or_default(),
                    content: profile.content.into_owned(),
                    override_text: profile.override_text.into_owned(),
                    applied_override: profile.applied_override.into_owned(),
                    override_ids: profile.override_ids,
                    override_error: profile.override_error,
                    failure: profile.failure,
                    last_success_ms: profile.last_success_ms,
                    usage,
                    proxy_count,
                    refresh_revision: 0,
                    node_metadata: OnceLock::new(),
                    selected: profile.selected,
                    fixed: profile.fixed,
                    interval_hours: profile.interval_hours,
                    age_key: profile.age_key,
                    updated_ms: profile.updated_ms,
                    auto_test: profile.auto_test,
                    auto_hide_timeouts: profile.auto_hide_timeouts,
                    hide_threshold: clamp_hide_threshold(profile.hide_threshold),
                    timeout_streaks: clean_timeout_streaks(profile.timeout_streaks),
                }
            })
            .collect();
        self.settings = disk.settings;
        self.engine = disk.engine;
        nodes::set_probe(&self.settings.test_url, self.settings.test_timeout_ms_or_default());
        self.custom_nodes = disk.custom_nodes;
        normalize_custom_nodes_state(&mut self.custom_nodes);
        self.custom_selected = disk.custom_selected;
        self.custom_fixed = disk.custom_fixed;
        self.override_library = disk.override_library;
        self.override_library.normalize();
        self.visual_rules = disk.visual_rules;
        self.visual_rules.normalize();
        let known = disk.active_id.as_deref() == Some(CUSTOM_PROFILE_ID)
            || self
                .profiles
                .iter()
                .any(|profile| disk.active_id.as_deref() == Some(profile.id.as_str()));
        self.active_id = if known { disk.active_id } else { None };
        self.tun_wanted = disk.tun_wanted;
        self.excluded = disk
            .excluded_packages
            .into_iter()
            .map(|package| package.trim().to_string())
            .filter(|package| !package.is_empty())
            .collect();
        self.included = takeover::clean_packages(&disk.included_packages);
        self.app_mode = takeover::normalize_app_mode(&disk.app_mode).to_string();
        self.our_endpoint = match (disk.proxy_host, disk.proxy_port) {
            (Some(host), Some(port)) if !host.is_empty() && port > 0 => {
                Some(ProxyEndpoint { host, port })
            }
            _ => None,
        };
        self.next_id = self.next_id.max(
            self.profiles
                .iter()
                .filter_map(|profile| profile.id.strip_prefix('p')?.parse::<u64>().ok())
                .max()
                .unwrap_or(0)
                + 1,
        );
        self.chosen_mode = disk
            .chosen_mode
            .and_then(|mode| normalize_outbound(&mode).map(|mode| mode.to_string()));
        self.recompute_effective();
        if let Some(mode) = self.chosen_mode.clone() {
            self.mode = Some(mode);
        }
        if let Some(message) = self.home_failure.clone() {
            self.append_logs(vec![diagnostics::failure_log(&message)]);
            // Bind failures describe a previous launch. Only a fresh bind can
            // establish whether the listener is still occupied in this session.
            if self.home_failure_hint == Some(FailureHint::Port) || friendly_listen_error_parts(&message).1 == Some(FailureHint::Port) {
                self.home_failure = None;
                self.home_failure_hint = None;
            }
        }
    }

    fn recompute_effective(&mut self) {
        self.mixed_port = None;
        self.mode = None;
        let Some(active) = self.active_id.as_deref() else {
            return;
        };
        if active == CUSTOM_PROFILE_ID {
            if let Ok(standalone) = custom_nodes::generate_standalone_yaml(&self.custom_nodes) {
                let configured = apply_settings(
                    &standalone.yaml,
                    &self.launch_settings(),
                    self.platform == ClientPlatform::Desktop,
                )
                .ok()
                .and_then(|(_, port)| port)
                .or(Some(7890));
                let running = self
                    .runtime_base
                    .as_deref()
                    .filter(|_| self.kernel_running)
                    .and_then(|yaml| serde_yaml::from_str::<Value>(yaml).ok())
                    .and_then(|value| read_i64(&value, "mixed-port"));
                self.mixed_port = running.or(configured);
                self.mode = self.chosen_mode.clone().or_else(|| Some("rule".to_string()));
            }
            return;
        }
        let Some(profile) = self.profiles.iter().find(|profile| profile.id == active) else {
            return;
        };
        if let Ok(prepared) = self.prepare_profile_pipeline(
            &profile.content,
            &profile.id,
            &profile.name,
            &profile.override_ids,
            &profile.applied_override,
            ChainApplyOptions::default(),
        ) {
            let configured = apply_settings(&prepared.yaml, &self.launch_settings(), self.platform == ClientPlatform::Desktop)
                .ok().and_then(|(_, port)| port);
            // Proxy-only edits must not replace the live port with the subscription's
            // original value. A successful reload publishes its new port separately.
            let running = self.runtime_base.as_deref().filter(|_| self.kernel_running)
                .and_then(|yaml| serde_yaml::from_str::<Value>(yaml).ok())
                .and_then(|value| read_i64(&value, "mixed-port"));
            self.mixed_port = running.or(configured);
            self.mode = self.chosen_mode.clone().or(prepared.mode);
        }
    }

    fn persist(&self) {
        let _ = self.persist_checked();
    }

    /// Reports write failures so transactional callers can roll back.
    fn persist_checked(&self) -> Result<(), String> {
        #[cfg(test)]
        if self.persist_failures.load(Ordering::SeqCst) > 0 {
            self.persist_failures.fetch_sub(1, Ordering::SeqCst);
            return Err(persist_error());
        }
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        let disk = self.disk_state();
        let temporary = self.path.with_extension("json.tmp");
        let write = || -> std::io::Result<()> {
            let mut writer = BufWriter::new(fs::File::create(&temporary)?);
            serde_json::to_writer_pretty(&mut writer, &disk)?;
            writer.flush()
        };
        if let Err(err) = write().and_then(|()| fs::rename(&temporary, &self.path)) {
            let _ = fs::remove_file(&temporary);
            return Err(err.to_string());
        }
        Ok(())
    }

    fn disk_state(&self) -> DiskState<'_> {
        DiskState {
            next_id: self.next_id,
            active_id: self.active_id.clone(),
            home_failure: self.home_failure.clone(),
            home_failure_hint: self.pending_failure_hint.or(self.home_failure_hint),
            tun_wanted: self.tun_wanted,
            excluded_packages: self.excluded.clone(),
            included_packages: self.included.clone(),
            app_mode: self.app_mode.clone(),
            proxy_host: self
                .our_endpoint
                .as_ref()
                .map(|endpoint| endpoint.host.clone()),
            proxy_port: self.our_endpoint.as_ref().map(|endpoint| endpoint.port),
            chosen_mode: self.chosen_mode.clone(),
            settings: self.settings.clone(),
            engine: self.engine,
            custom_nodes: self.custom_nodes.clone(),
            custom_selected: self.custom_selected.clone(),
            custom_fixed: self.custom_fixed.clone(),
            override_library: self.override_library.clone(),
            visual_rules: self.visual_rules.clone(),
            profiles: self
                .profiles
                .iter()
                .map(|profile| DiskProfile {
                    id: profile.id.clone(),
                    name: profile.name.clone(),
                    kind: profile.kind,
                    source: profile.source.clone(),
                    user_agent: profile.user_agent.clone(),
                    content: Cow::Borrowed(&profile.content),
                    proxy_count: Some(profile.proxy_count),
                    override_text: Cow::Borrowed(&profile.override_text),
                    applied_override: Cow::Borrowed(&profile.applied_override),
                    override_ids: profile.override_ids.clone(),
                    override_error: profile.override_error.clone(),
                    failure: profile.failure.clone(),
                    last_success_ms: profile.last_success_ms,
                    used: profile.usage.as_ref().and_then(|usage| usage.used),
                    total: profile.usage.as_ref().and_then(|usage| usage.total),
                    expire: profile.usage.as_ref().and_then(|usage| usage.expire),
                    selected: profile.selected.clone(),
                    fixed: profile.fixed.clone(),
                    interval_hours: profile.interval_hours,
                    age_key: profile.age_key.clone(),
                    updated_ms: profile.updated_ms,
                    auto_test: profile.auto_test,
                    auto_hide_timeouts: profile.auto_hide_timeouts,
                    hide_threshold: profile.hide_threshold,
                    timeout_streaks: profile.timeout_streaks.clone(),
                })
                .collect(),
        }
    }

    /// The profile state worth keeping in a backup (R38): configurations with
    /// their subscription URL, YAML, 覆写 and age identities, plus the kernel
    /// and app settings. Provider usage and failure banners are left out.
    pub fn backup_state(&self) -> ProfileBackup {
        ProfileBackup {
            next_id: self.next_id,
            active_id: self.active_id.clone(),
            profiles: self
                .profiles
                .iter()
                .map(|profile| ProfileBackupEntry {
                    id: profile.id.clone(),
                    name: profile.name.clone(),
                    kind: profile.kind,
                    source: profile.source.clone(),
                    user_agent: profile.user_agent.clone(),
                    content: profile.content.clone(),
                    override_text: profile.override_text.clone(),
                    applied_override: profile.applied_override.clone(),
                    override_ids: profile.override_ids.clone(),
                    selected: profile.selected.clone(),
                    fixed: profile.fixed.clone(),
                    interval_hours: profile.interval_hours,
                    age_key: profile.age_key.clone(),
                    updated_ms: profile.updated_ms,
                    auto_test: profile.auto_test,
                    auto_hide_timeouts: profile.auto_hide_timeouts,
                    hide_threshold: profile.hide_threshold,
                    timeout_streaks: profile.timeout_streaks.clone(),
                })
                .collect(),
            // Probe listener and kill switch are device-local (R1, R5).
            settings: KernelSettings {
                node_probe: false,
                kill_switch: false,
                kill_switch_allow_lan: false,
                ..self.settings.clone()
            },
            tun_wanted: self.tun_wanted,
            excluded_packages: self.excluded.clone(),
            included_packages: self.included.clone(),
            app_mode: self.app_mode.clone(),
            chosen_mode: self.chosen_mode.clone(),
            custom_nodes: self.custom_nodes.clone(),
            custom_selected: self.custom_selected.clone(),
            custom_fixed: self.custom_fixed.clone(),
            override_library: self.override_library.backup_copy(),
            visual_rules: self.visual_rules.clone(),
        }
    }

    /// Replace the whole state with a backup (R38). The restore point captured
    /// first is written back and, when this session was connected, the previous
    /// profile is reloaded, so a failure partway leaves nothing changed.
    pub fn restore_backup(
        &mut self,
        next: ProfileBackup,
        source: &dyn SubscriptionSource,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<ProfileSnapshot, String> {
        let point = self.restore_point();
        let was_connected = point.connected;
        let previous_active = self.active_id.clone();
        let takeover_before = self.takeover;
        let endpoint_before = self.our_endpoint.clone();
        let release_before = self.pending_release.clone();
        self.apply_backup_state(next);
        if let Err(error) = self.persist_checked() {
            self.rollback_backup(point, was_connected, &previous_active, source, kernel);
            self.restore_session(takeover_before, endpoint_before, release_before, was_connected);
            return Err(error);
        }
        if was_connected
            && let Some(id) = self.active_id.clone()
        {
            let snapshot = self.activate(&id, source, kernel, false);
            if let Some(reason) = activation_failure(&snapshot, &id) {
                self.rollback_backup(point, was_connected, &previous_active, source, kernel);
                self.restore_session(takeover_before, endpoint_before, release_before, was_connected);
                return Err(reason);
            }
        }
        Ok(self.publish(kernel))
    }

    /// Put back the connection flags a failed reload cleared.
    fn restore_session(
        &mut self,
        takeover: Takeover,
        endpoint: Option<ProxyEndpoint>,
        release: Option<PlatformRelease>,
        was_connected: bool,
    ) {
        self.takeover = takeover;
        self.our_endpoint = endpoint;
        self.pending_release = release;
        self.connected = was_connected;
    }

    /// Everything [`Self::apply_backup_state`] overwrites, captured exactly. A
    /// [`ProfileBackup`] is portable state for another machine, so it cannot
    /// serve as a rollback snapshot of this one.
    fn restore_point(&self) -> BookRestorePoint {
        BookRestorePoint {
            profiles: self.profiles.clone(),
            settings: self.settings.clone(),
            active_id: self.active_id.clone(),
            tun_wanted: self.tun_wanted,
            excluded: self.excluded.clone(),
            included: self.included.clone(),
            app_mode: self.app_mode.clone(),
            chosen_mode: self.chosen_mode.clone(),
            next_id: self.next_id,
            home_failure: self.home_failure.clone(),
            input_error: self.input_error.clone(),
            pending_url: self.pending_url.clone(),
            pending_name: self.pending_name.clone(),
            mixed_port: self.mixed_port,
            mode: self.mode.clone(),
            connected: self.connected,
            custom_nodes: self.custom_nodes.clone(),
            custom_selected: self.custom_selected.clone(),
            custom_fixed: self.custom_fixed.clone(),
            override_library: self.override_library.clone(),
            visual_rules: self.visual_rules.clone(),
        }
    }

    fn apply_restore_point(&mut self, point: BookRestorePoint) {
        self.profiles = point.profiles;
        self.settings = point.settings;
        self.active_id = point.active_id;
        self.tun_wanted = point.tun_wanted;
        self.excluded = point.excluded;
        self.included = point.included;
        self.app_mode = point.app_mode;
        self.chosen_mode = point.chosen_mode;
        self.next_id = point.next_id;
        self.home_failure = point.home_failure;
        self.input_error = point.input_error;
        self.pending_url = point.pending_url;
        self.pending_name = point.pending_name;
        self.mixed_port = point.mixed_port;
        self.mode = point.mode;
        self.connected = point.connected;
        self.custom_nodes = point.custom_nodes;
        self.custom_selected = point.custom_selected;
        self.custom_fixed = point.custom_fixed;
        self.override_library = point.override_library;
        self.visual_rules = point.visual_rules;
        self.invalidate_all_node_metadata();
        nodes::set_probe(&self.settings.test_url, self.settings.test_timeout_ms_or_default());
    }

    fn rollback_backup(
        &mut self,
        point: BookRestorePoint,
        was_connected: bool,
        previous_active: &Option<String>,
        source: &dyn SubscriptionSource,
        kernel: &mut dyn KernelLaunch,
    ) {
        self.apply_restore_point(point.clone());
        // Nothing better to do if the rollback write fails, but the in-memory
        // state and the running kernel are restored either way.
        let _ = self.persist_checked();
        if was_connected {
            if let Some(id) = previous_active.clone() {
                // Reloading reports through the snapshot; the persisted restore
                // point is the truth, so put it back after the reload.
                self.activate(&id, source, kernel, false);
                self.apply_restore_point(point);
                let _ = self.persist_checked();
            }
        }
    }

    /// Replace the in-memory state from a validated backup. Session fields
    /// (takeover flags, the live endpoint, logs) describe the running kernel and
    /// stay untouched.
    fn apply_backup_state(&mut self, state: ProfileBackup) {
        self.profiles = state
            .profiles
            .into_iter()
            .filter(|entry| !entry.id.trim().is_empty())
            .map(|entry| {
                let proxy_count = count_proxies(&entry.content);
                Profile {
                    id: entry.id,
                    name: clean_name(&entry.name, "配置"),
                    kind: entry.kind,
                    source: entry.source,
                    user_agent: normalize_subscription_user_agent(&entry.user_agent)
                        .unwrap_or_default(),
                    content: entry.content,
                    override_text: entry.override_text,
                    applied_override: entry.applied_override,
                    override_ids: entry.override_ids,
                    override_error: None,
                    failure: None,
                    last_success_ms: None,
                    usage: None,
                    selected: entry.selected,
                    fixed: entry.fixed,
                    interval_hours: entry.interval_hours,
                    age_key: entry.age_key,
                    updated_ms: entry.updated_ms,
                    proxy_count,
                    refresh_revision: 0,
                    node_metadata: OnceLock::new(),
                    auto_test: entry.auto_test,
                    auto_hide_timeouts: entry.auto_hide_timeouts,
                    hide_threshold: clamp_hide_threshold(entry.hide_threshold),
                    timeout_streaks: clean_timeout_streaks(entry.timeout_streaks),
                }
            })
            .collect();
        // A backup never switches this device's probe listener or kill switch.
        let (node_probe, kill_switch, kill_switch_allow_lan) =
            (self.settings.node_probe, self.settings.kill_switch, self.settings.kill_switch_allow_lan);
        self.settings = KernelSettings { node_probe, kill_switch, kill_switch_allow_lan, ..state.settings.normalized() };
        nodes::set_probe(&self.settings.test_url, self.settings.test_timeout_ms_or_default());
        self.custom_nodes = state.custom_nodes;
        normalize_custom_nodes_state(&mut self.custom_nodes);
        self.custom_selected = state.custom_selected;
        self.custom_fixed = state.custom_fixed;
        self.override_library = state.override_library;
        self.override_library.normalize();
        self.visual_rules = state.visual_rules;
        self.visual_rules.normalize();
        let known = state.active_id.as_deref() == Some(CUSTOM_PROFILE_ID)
            || state
                .active_id
                .as_deref()
                .is_some_and(|id| self.profiles.iter().any(|profile| profile.id == id));
        self.active_id = if known { state.active_id } else { None };
        self.tun_wanted = self.platform != ClientPlatform::MacPacketTunnel && state.tun_wanted;
        self.excluded = state
            .excluded_packages
            .into_iter()
            .map(|package| package.trim().to_string())
            .filter(|package| !package.is_empty())
            .collect();
        self.included = takeover::clean_packages(&state.included_packages);
        self.app_mode = takeover::normalize_app_mode(&state.app_mode).to_string();
        self.chosen_mode = state
            .chosen_mode
            .and_then(|mode| normalize_outbound(&mode).map(|mode| mode.to_string()));
        self.next_id = state.next_id.max(
            self.profiles
                .iter()
                .filter_map(|profile| profile.id.strip_prefix('p')?.parse::<u64>().ok())
                .max()
                .unwrap_or(0)
                + 1,
        );
        self.home_failure = None;
        self.input_error = None;
        self.pending_url = None;
        self.pending_name = None;
        self.recompute_effective();
        if let Some(mode) = self.chosen_mode.clone() {
            self.mode = Some(mode);
        }
    }

    #[cfg(test)]
    pub fn fail_next_save(&self, times: usize) {
        self.persist_failures.store(times, Ordering::SeqCst);
    }

    pub fn sync_runtime(&mut self, kernel: &mut dyn KernelLaunch) {
        self.sync_runtime_view(kernel, true);
    }

    pub(crate) fn sync_runtime_view(&mut self, kernel: &mut dyn KernelLaunch, connection_details: bool) {
        let running = kernel.running();
        self.kernel_running = running;
        if self.platform == ClientPlatform::MacPacketTunnel {
            self.connected = running;
            self.takeover.vpn = running;
        }
        self.append_logs(kernel.pull_logs());
        self.engine_runtime = if running { kernel.identity() } else { None };
        if running {
            self.runtime_catalog = kernel.node_catalog();
            self.auto_now = self.runtime_catalog.now.clone();
            self.kernel_memory = kernel.kernel_memory();
            self.kernel_uptime_secs = kernel.kernel_uptime_secs();
            self.check_startup_uptime(self.kernel_uptime_secs);
            if self.kernel_uptime_secs.is_some_and(|secs| secs >= 60) {
                self.crash_recoveries = 0;
            }
            let summary = (self.connected && !connection_details)
                .then(|| kernel.connection_summary()).flatten();
            if let Some(summary) = summary {
                self.connections.clear();
                self.smart_events.clear();
                self.totals = summary.totals.or_else(|| kernel.connection_totals()).or(self.totals);
                self.connection_total = summary.total;
                self.connections_error = summary.error;
            } else if self.connected {
                self.connections = diagnostics::accept_connections(kernel.connections());
                self.smart_events = kernel.smart_events();
                if let Some(totals) = kernel.connection_totals() {
                    self.totals = Some(totals);
                }
                self.connection_total = kernel
                    .connection_total()
                    .unwrap_or(self.connections.len());
                self.connections_error = kernel.connections_error();
            } else {
                self.connections.clear();
                self.smart_events.clear();
                self.connection_total = 0;
                self.connections_error = None;
            }
        } else {
            self.auto_now.clear();
            self.runtime_catalog = Arc::default();
            self.connections.clear();
            self.smart_events.clear();
            self.kernel_memory = None;
            self.kernel_uptime_secs = None;
            self.connection_total = 0;
            self.connections_error = None;
            self.runtime_base = None;
            // A stopped kernel is not connected. The system-proxy switch may stay on.
            self.connected = false;
        }
        let traffic = self.connected.then(|| kernel.traffic()).flatten();
        self.upload = traffic.map(|(upload, _)| upload);
        self.download = traffic.map(|(_, download)| download);
        if !self.connected {
            self.totals = None;
        }
    }

    /// Apple Kill Switch state from the observed tunnel (R5). The system, not
    /// Billow, blocks through `includeAllNetworks` once the extension fails;
    /// this mirrors it so the 恢复网络 banner appears. A tunnel seen up again
    /// ends the block; a disconnect without an extension error is the user's.
    #[cfg(any(target_os = "ios", target_os = "macos", test))]
    pub(crate) fn observe_packet_kill_switch(&mut self, extension_error: Option<&str>) {
        if !matches!(self.platform, ClientPlatform::Ios | ClientPlatform::MacPacketTunnel) {
            return;
        }
        let error = extension_error.map(str::trim).filter(|reason| !reason.is_empty());
        if self.connected {
            if !self.packet_expect_up {
                // A successful start rewrites the extension status file, so
                // only what this session reports counts from here on.
                self.packet_session_errors.clear();
            }
            self.packet_expect_up = true;
            // A live session's error is a non-fatal engine warning; seeing the
            // same text after a stop does not make that stop a failure.
            if let Some(core) = error.map(packet_error_core) {
                if !self.packet_session_errors.iter().any(|known| known == core) && self.packet_session_errors.len() < 8 {
                    self.packet_session_errors.push(core.to_string());
                }
            }
            if self.kill_switch_block.take().is_some() {
                self.home_failure = None;
                self.home_failure_hint = None;
                self.record_info_log(crate::i18n::tr(crate::i18n::Key::KillSwitchRestored));
            }
            return;
        }
        if self.packet_session_state != PacketSessionState::Disconnected {
            return;
        }
        // Only an error this session had not reported yet marks the stop as
        // the extension's failure (handleRuntimeFailure); a user stop from
        // Settings / Shortcuts carries at most a warning already seen.
        let failure = error.filter(|reason| {
            let core = packet_error_core(reason);
            !self.packet_session_errors.iter().any(|known| known == core)
        });
        if self.packet_expect_up && self.settings.kill_switch && self.kill_switch_block.is_none() {
            if let Some(reason) = failure {
                // Billow never restarts the extension itself: no retry is due.
                self.kill_switch_block = Some(KillSwitchBlock { attempts: 0, next_retry_ms: u64::MAX });
                self.home_failure = Some(crate::i18n::tr_args(crate::i18n::Key::KillSwitchBlocking, &[("base", reason)]));
                self.append_logs(vec![diagnostics::failure_log(reason)]);
            }
        }
        self.packet_expect_up = false;
    }

    /// The user stopped the Apple tunnel (R5): no block follows from it.
    #[cfg_attr(not(any(target_os = "ios", target_os = "macos")), allow(dead_code))]
    pub(crate) fn note_packet_user_disconnect(&mut self) {
        self.packet_expect_up = false;
        if self.kill_switch_block.take().is_some() {
            self.home_failure = None;
            self.home_failure_hint = None;
        }
    }

    #[cfg(any(target_os = "ios", target_os = "macos", test))]
    pub(crate) fn packet_status_unavailable(&mut self, error: String) {
        self.packet_status_error = Some(error);
        self.packet_session_state = PacketSessionState::Unknown;
    }

    #[cfg(test)]
    pub(crate) fn sync_packet_tunnel(&mut self, runtime: &mut ProcessRuntime, live: Option<&crate::ios_vpn::IosEngineState>) {
        self.sync_packet_tunnel_view(runtime, live, true);
    }

    #[cfg(any(target_os = "ios", target_os = "macos", test))]
    pub(crate) fn sync_packet_tunnel_view(
        &mut self, runtime: &mut ProcessRuntime, live: Option<&crate::ios_vpn::IosEngineState>, connection_details: bool,
    ) {
        self.packet_status_error = None;
        runtime.attach_packet_tunnel(live);
        self.connected = runtime.packet_tunnel_attached;
        self.packet_session_state = if self.connected { PacketSessionState::Connected } else { PacketSessionState::Disconnected };
        self.packet_controller_ready = runtime.controller.is_some();
        if self.platform == ClientPlatform::Ios && self.connected {
            let mut cleared = false;
            if self.home_failure.as_deref() == Some(KERNEL_DOWN) {
                self.home_failure = None;
                self.home_failure_hint = None;
                cleared = true;
            }
            if let Some(profile) = self.profiles.iter_mut().find(|row| Some(&row.id) == self.active_id.as_ref()) {
                if profile.failure.as_deref() == Some(KERNEL_DOWN) {
                    profile.failure = None;
                    cleared = true;
                }
            }
            if cleared { self.persist(); }
        }
        self.takeover.vpn = self.connected;
        self.sync_runtime_view(runtime, connection_details);
    }

    pub fn set_outbound_mode(
        &mut self,
        mode: &str,
        kernel: &mut dyn KernelLaunch,
    ) -> ProfileSnapshot {
        let Some(next) = normalize_outbound(mode) else {
            self.home_failure = Some("模式没有切换".to_string());
            self.remember_current_failure();
            return self.snapshot();
        };
        if self.active_id.is_none() {
            self.home_failure = Some("没有生效配置".to_string());
            self.remember_current_failure();
            return self.snapshot();
        }
        let runtime_base = match self.runtime_base.as_deref().map(|base| force_mode(base, next)).transpose() {
            Ok(base) => base,
            Err(message) => return self.report_failure(message),
        };
        if kernel.running() {
            if let Err(message) = kernel.set_mode(next) {
                self.home_failure = Some(if message.is_empty() {
                    "模式没有切换".to_string()
                } else {
                    message
                });
                self.remember_current_failure();
                return self.publish(kernel);
            }
        }
        self.runtime_base = runtime_base;
        self.mode = Some(next.to_string());
        self.chosen_mode = Some(next.to_string());
        self.persist();
        self.publish(kernel)
    }

    pub fn set_connection_query(
        &mut self,
        query: &str,
        kernel: &mut dyn KernelLaunch,
    ) -> ProfileSnapshot {
        self.connection_query = query.chars().take(200).collect();
        self.publish(kernel)
    }

    pub fn set_log_filter(
        &mut self,
        filter: &str,
        kernel: &mut dyn KernelLaunch,
    ) -> ProfileSnapshot {
        self.log_filter = diagnostics::normalize_log_filter(filter).to_string();
        self.publish(kernel)
    }

    pub fn set_node_query(&mut self, query: &str) -> ProfileSnapshot {
        self.node_query = query.chars().take(200).collect();
        self.snapshot()
    }

    pub fn set_node_sort(&mut self, group: &str, sort: &str) -> ProfileSnapshot {
        let group = group.trim();
        if !group.is_empty() {
            self.node_sort
                .insert(group.to_string(), nodes::normalize_sort(sort).to_string());
        }
        self.snapshot()
    }

    /// Interactive node actions only need liveness and the catalog. Reading the
    /// full connections/statistics snapshot before a selector PUT or a probe
    /// adds avoidable controller round trips and delays the requested action.
    fn sync_nodes(&mut self, kernel: &mut dyn KernelLaunch) {
        if !kernel.running() {
            self.sync_runtime(kernel);
            return;
        }
        self.kernel_running = true;
        self.append_logs(kernel.pull_logs());
        self.runtime_catalog = kernel.node_catalog();
        self.auto_now = self.runtime_catalog.now.clone();
    }

    pub fn select_node(
        &mut self,
        group: &str,
        node: &str,
        kernel: &mut dyn KernelLaunch,
    ) -> ProfileSnapshot {
        self.sync_nodes(kernel);
        let group_name = group.trim();
        let node_name = node.trim();
        let Some(target) = self.nodes_target() else {
            self.nodes_error = Some(NEED_PROFILE.to_string());
            return self.snapshot();
        };
        if let NodesTarget::Profile(index) = target {
            if self.profiles[index].content.trim().is_empty() {
                self.nodes_error = Some(NEED_PROFILE.to_string());
                return self.snapshot();
            }
        }
        let Some(document) = self.nodes_document(target) else {
            self.nodes_error = Some(NO_NODES.to_string());
            return self.snapshot();
        };
        let parsed = nodes::resolved_groups_with_global(&document, &self.runtime_catalog);
        let Some(found) = parsed.iter().find(|item| item.name == group_name) else {
            self.nodes_error = Some("没有这个代理组".to_string());
            return self.snapshot();
        };
        if found.pinnable {
            let found = found.clone();
            return self.fix_node(target, &found, node_name, kernel);
        }
        if !found.manual {
            self.nodes_error = Some(NOT_MANUAL.to_string());
            return self.snapshot();
        }
        if !found.proxies.iter().any(|item| item.as_str() == node_name) {
            self.nodes_error = Some("没有这个节点".to_string());
            return self.snapshot();
        }
        let previous = self
            .auto_now
            .get(group_name)
            .or_else(|| self.target_selected(target).get(group_name))
            .or_else(|| found.proxies.first());
        let changed = previous.map(String::as_str) != Some(node_name);
        if self.kernel_running && changed {
            if let Err(message) = kernel.select_proxy(group_name, node_name) {
                self.nodes_error = Some(if message.is_empty() {
                    SELECT_FAILED.to_string()
                } else {
                    message
                });
                return self.snapshot();
            }
        }
        self.target_selected_mut(target)
            .insert(group_name.to_string(), node_name.to_string());
        if self.kernel_running {
            self.auto_now.insert(group_name.to_string(), node_name.to_string());
        }
        self.nodes_error = None;
        if self.node_switch_notice {
            self.notice = None;
            self.node_switch_notice = false;
        }
        if self.kernel_running && changed {
            self.close_switched_group(group_name, node_name, kernel);
        }
        self.persist();
        self.snapshot()
    }

    fn close_switched_group(&mut self, group: &str, node: &str, kernel: &mut dyn KernelLaunch) {
        if !self.settings.close_connections_on_switch.unwrap_or(true) {
            return;
        }
        match kernel.close_previous_group_connections(group, node) {
            Ok(ids) => {
                let closed: BTreeSet<_> = ids.into_iter().collect();
                self.connections.retain(|connection| !closed.contains(&connection.id));
                self.connection_total = self.connection_total.saturating_sub(closed.len());
            }
            Err(message) => {
                self.notice = Some(crate::i18n::tr_args(crate::i18n::Key::NodeSwitchPartial, &[("reason", &message)]));
                self.node_switch_notice = true;
            }
        }
    }

    /// Pins a node on a `url-test` / `fallback` group. Needs a running kernel: the
    /// pin lives in the controller, and Billow only replays it after reloads.
    fn fix_node(
        &mut self,
        target: NodesTarget,
        group: &ParsedGroup,
        node: &str,
        kernel: &mut dyn KernelLaunch,
    ) -> ProfileSnapshot {
        if !self.kernel_running {
            self.nodes_error = Some(KERNEL_DOWN.to_string());
            return self.snapshot();
        }
        let current = self.auto_now.get(&group.name).cloned();
        if !group.proxies.iter().any(|item| item == node) && current.as_deref() != Some(node) {
            self.nodes_error = Some("没有这个节点".to_string());
            return self.snapshot();
        }
        if let Err(message) = kernel.select_proxy(&group.name, node) {
            self.nodes_error = Some(if message.is_empty() { SELECT_FAILED.to_string() } else { message });
            return self.snapshot();
        }
        self.target_fixed_mut(target)
            .insert(group.name.clone(), node.to_string());
        let catalog = Arc::make_mut(&mut self.runtime_catalog);
        catalog.fixed.insert(group.name.clone(), node.to_string());
        catalog.now.insert(group.name.clone(), node.to_string());
        self.auto_now.insert(group.name.clone(), node.to_string());
        self.nodes_error = None;
        // A partial-switch notice is a flag, never matched by its translated text (T8).
        if self.node_switch_notice {
            self.notice = None;
            self.node_switch_notice = false;
        }
        if current.as_deref() != Some(node) {
            self.close_switched_group(&group.name, node, kernel);
        }
        self.persist();
        self.snapshot()
    }

    /// Releases a fixed `url-test` / `fallback` group back to its own strategy.
    pub fn unfix_group(&mut self, group: &str, kernel: &mut dyn KernelLaunch) -> ProfileSnapshot {
        self.sync_nodes(kernel);
        let group_name = group.trim();
        let Some(target) = self.nodes_target() else {
            self.nodes_error = Some(NEED_PROFILE.to_string());
            return self.snapshot();
        };
        let Some(document) = self.nodes_document(target) else {
            self.nodes_error = Some(NO_NODES.to_string());
            return self.snapshot();
        };
        let parsed = nodes::resolved_groups_with_global(&document, &self.runtime_catalog);
        let Some(found) = parsed.iter().find(|item| item.name == group_name) else {
            self.nodes_error = Some("没有这个代理组".to_string());
            return self.snapshot();
        };
        if !found.pinnable {
            self.nodes_error = Some(NOT_MANUAL.to_string());
            return self.snapshot();
        }
        if !self.kernel_running {
            self.nodes_error = Some(KERNEL_DOWN.to_string());
            return self.snapshot();
        }
        if let Err(message) = kernel.unfix_proxy(group_name) {
            self.nodes_error = Some(if message.is_empty() { nodes::UNFIX_FAILED.to_string() } else { message });
            return self.snapshot();
        }
        self.target_fixed_mut(target).remove(group_name);
        self.nodes_error = None;
        // The group picks again by its own strategy; read what it chose.
        self.runtime_catalog = kernel.node_catalog();
        if self.runtime_catalog.fixed.contains_key(group_name) {
            Arc::make_mut(&mut self.runtime_catalog).fixed.remove(group_name);
        }
        self.auto_now = self.runtime_catalog.now.clone();
        self.persist();
        self.snapshot()
    }

    #[allow(dead_code)]
    pub fn test_group(&mut self, group: &str, kernel: &mut dyn KernelLaunch) -> ProfileSnapshot {
        self.test_group_with_progress(group, kernel, &mut |_, _, _, _, _| {})
    }

    #[allow(dead_code)]
    pub fn test_group_with_progress(
        &mut self,
        group: &str,
        kernel: &mut dyn KernelLaunch,
        on_progress: &mut dyn FnMut(&str, Option<u64>, bool, usize, usize),
    ) -> ProfileSnapshot {
        self.sync_nodes(kernel);
        if !self.kernel_running {
            self.nodes_error = Some(KERNEL_DOWN.to_string());
            return self.snapshot();
        }
        let Some(target) = self.nodes_target() else {
            self.nodes_error = Some(NEED_PROFILE.to_string());
            return self.snapshot();
        };
        let Some(document) = self.nodes_document(target) else {
            self.nodes_error = Some(NO_NODES.to_string());
            return self.snapshot();
        };
        let parsed = nodes::resolved_groups_with_global(&document, &self.runtime_catalog);
        let Some(found) = parsed.iter().find(|item| item.name == group.trim()) else {
            self.nodes_error = Some("没有这个代理组".to_string());
            return self.snapshot();
        };
        let manual = found.manual;
        let group_key = found.name.clone();
        let mut members = found.proxies.clone();
        if !manual {
            if let Some(now) = self.auto_now.get(&group_key).cloned() {
                if !members.iter().any(|item| item == &now) {
                    members.push(now);
                }
            }
        }
        let mut seen = BTreeSet::new();
        members.retain(|name| seen.insert(name.clone()));
        let profile_id = self.target_id(target);
        let mut tested = 0;
        let total = members.len();
        match kernel.probe_delays_with_progress(&group_key, &members, &mut |name, delay, failed| {
            tested += 1;
            on_progress(name, delay, failed, tested, total);
        }) {
            Ok(results) => {
                // A named proxy has one result for the chosen test URL, even
                // when several groups list it. Keep the final snapshot aligned
                // with the streamed per-node overlay.
                let groups = self.delay_target_groups(target).unwrap_or_default();
                self.record_delays(&profile_id, &groups, results);
                self.nodes_error = None;
            }
            Err(message) => {
                self.nodes_error = Some(if message.is_empty() {
                    KERNEL_DOWN.to_string()
                } else {
                    message
                });
            }
        }
        self.snapshot()
    }

    fn nodes_target(&self) -> Option<NodesTarget> {
        if self.active_id.as_deref() == Some(CUSTOM_PROFILE_ID) {
            return Some(NodesTarget::Custom);
        }
        if let Some(index) = self.nodes_profile_index() {
            return Some(NodesTarget::Profile(index));
        }
        if self.custom_nodes.has_enabled_nodes() {
            return Some(NodesTarget::Custom);
        }
        None
    }

    fn target_id(&self, target: NodesTarget) -> String {
        match target {
            NodesTarget::Profile(index) => self.profiles[index].id.clone(),
            NodesTarget::Custom => CUSTOM_PROFILE_ID.to_string(),
        }
    }

    fn target_selected(&self, target: NodesTarget) -> &BTreeMap<String, String> {
        match target {
            NodesTarget::Profile(index) => &self.profiles[index].selected,
            NodesTarget::Custom => &self.custom_selected,
        }
    }

    fn target_selected_mut(&mut self, target: NodesTarget) -> &mut BTreeMap<String, String> {
        match target {
            NodesTarget::Profile(index) => &mut self.profiles[index].selected,
            NodesTarget::Custom => &mut self.custom_selected,
        }
    }

    fn target_fixed(&self, target: NodesTarget) -> &BTreeMap<String, String> {
        match target {
            NodesTarget::Profile(index) => &self.profiles[index].fixed,
            NodesTarget::Custom => &self.custom_fixed,
        }
    }

    fn target_fixed_mut(&mut self, target: NodesTarget) -> &mut BTreeMap<String, String> {
        match target {
            NodesTarget::Profile(index) => &mut self.profiles[index].fixed,
            NodesTarget::Custom => &mut self.custom_fixed,
        }
    }

    fn nodes_document(&self, target: NodesTarget) -> Option<Value> {
        match target {
            NodesTarget::Custom => self
                .prepare_standalone_with_visual_rules()
                .ok()
                .and_then(|(yaml, _)| serde_yaml::from_str::<Value>(&yaml).ok()),
            NodesTarget::Profile(index) => {
                let profile = &self.profiles[index];
                if let Ok(prepared) = self.prepare_profile_pipeline(
                    &profile.content,
                    &profile.id,
                    &profile.name,
                    &profile.override_ids,
                    &profile.applied_override,
                    ChainApplyOptions::default(),
                ) {
                    if self.custom_nodes.overlay_enabled && self.custom_nodes.has_enabled_nodes() {
                        if let Ok(overlaid) =
                            custom_nodes::inject_overlay(&prepared.yaml, &self.custom_nodes)
                        {
                            if let Ok(value) = serde_yaml::from_str::<Value>(&overlaid.yaml) {
                                return Some(value);
                            }
                        }
                    }
                    return Some(prepared.value);
                }
                document_value_with(profile, &self.override_library)
            }
        }
    }

    fn nodes_profile_index(&self) -> Option<usize> {
        if let Some(id) = self.active_id.as_deref() {
            if let Some(index) = self.profiles.iter().position(|profile| profile.id == id) {
                return Some(index);
            }
        }
        self.profiles
            .iter()
            .rposition(|profile| !profile.content.trim().is_empty())
    }

    fn node_views(&self) -> (Vec<NodeGroupView>, Option<String>, Option<String>) {
        let Some(target) = self.nodes_target() else {
            return (Vec::new(), Some(NEED_PROFILE.to_string()), None);
        };
        let profile_id = self.target_id(target);
        if let NodesTarget::Profile(index) = target {
            if self.profiles[index].content.trim().is_empty() {
                return (Vec::new(), Some(NEED_PROFILE.to_string()), Some(profile_id));
            }
        }
        let owned_meta;
        let metadata: &NodeMetadata = match target {
            NodesTarget::Profile(index)
                if !(self.custom_nodes.overlay_enabled && self.custom_nodes.has_enabled_nodes()) =>
            {
                let Some(meta) = self.profiles[index].node_metadata_with(&self.override_library) else {
                    return (Vec::new(), Some(NO_NODES.to_string()), Some(profile_id));
                };
                meta
            }
            _ => {
                let Some(value) = self.nodes_document(target) else {
                    return (Vec::new(), Some(NO_NODES.to_string()), Some(profile_id));
                };
                owned_meta = NodeMetadata::from_value(&value);
                &owned_meta
            }
        };
        let is_global = self.mode.as_deref() == Some("global");
        let has_config_global = metadata.groups.iter().any(|group| group.name == nodes::GLOBAL_GROUP);
        let synthetic_global = if is_global && !has_config_global {
            if let Some(members) = self.runtime_catalog.members.get(nodes::GLOBAL_GROUP).filter(|list| !list.is_empty()) {
                Some((
                    ParsedGroup {
                        name: nodes::GLOBAL_GROUP.to_string(),
                        manual: true,
                        proxies: Vec::new(),
                        group_type: "select".to_string(),
                        icon: None,
                        pinnable: false,
                        hidden: false,
                    },
                    members.as_slice(),
                ))
            } else {
                metadata
                    .global_group
                    .as_ref()
                    .map(|group| (group.clone(), group.proxies.as_slice()))
            }
        } else {
            None
        };
        if metadata.groups.is_empty() && synthetic_global.is_none() {
            return (Vec::new(), Some(NO_NODES.to_string()), Some(profile_id));
        }
        let mut catalog: Vec<NodeGroupView> = Vec::with_capacity(metadata.groups.len() + usize::from(synthetic_global.is_some()));
        if let Some((global_group, members)) = synthetic_global {
            catalog.push(self.present_group(target, &global_group, members, &metadata.types));
        }
        for group in &metadata.groups {
            let members = self.runtime_catalog.members.get(&group.name)
                .map(Vec::as_slice).unwrap_or(&group.proxies);
            let view = self.present_group(target, group, members, &metadata.types);
            if is_global && view.name == nodes::GLOBAL_GROUP {
                catalog.insert(0, view);
            } else {
                catalog.push(view);
            }
        }
        if let NodesTarget::Profile(index) = target {
            mark_auto_hidden(&self.profiles[index], &mut catalog);
        }
        let query = self.node_query.trim().to_lowercase();
        let unmatched = !query.is_empty() && !catalog.iter().any(|group| {
            group.nodes.iter().any(|node| node.name.to_lowercase().contains(&query))
        });
        (catalog, unmatched.then(|| NO_MATCH.to_string()), Some(profile_id))
    }

    fn present_group(
        &self,
        target: NodesTarget,
        group: &ParsedGroup,
        members: &[String],
        types: &BTreeMap<String, nodes::ProxyInfo>,
    ) -> NodeGroupView {
        let sort = self.sort_of(&group.name);
        let hidden = self.runtime_catalog.hidden.get(&group.name).copied().unwrap_or(group.hidden);
        let profile_id = match target {
            NodesTarget::Profile(index) => self.profiles[index].id.as_str(),
            NodesTarget::Custom => CUSTOM_PROFILE_ID,
        };
        let delays = self.delays.get(profile_id).and_then(|groups| groups.get(&group.name));
        let present_node = |name: &String, selected| {
            self.node_item(name, selected, types, delays.and_then(|marks| marks.get(name)))
        };
        if !group.manual {
            // A running controller reports the live pin (it can drop a dead node by
            // itself); a stopped kernel shows the pin Billow will replay on start.
            let fixed = if !group.pinnable {
                None
            } else if self.kernel_running {
                self.runtime_catalog.fixed.get(&group.name).cloned()
            } else {
                self.target_fixed(target).get(&group.name).cloned()
            };
            let now = self.auto_now.get(&group.name).cloned()
                .or_else(|| fixed.clone())
                .unwrap_or_default();
            let extra = (!now.is_empty() && !members.contains(&now)).then_some(&now);
            let nodes = members
                .iter().chain(extra)
                .map(|name| present_node(name, !now.is_empty() && *name == now))
                .collect();
            return NodeGroupView {
                name: group.name.clone(),
                kind: "auto".to_string(),
                now,
                sort,
                nodes,
                group_type: group.group_type.clone(),
                icon: group.icon.clone(),
                pinnable: group.pinnable,
                fixed,
                hidden,
            };
        }
        let chosen = self.auto_now.get(&group.name)
            .or_else(|| self.target_selected(target).get(&group.name))
            .filter(|name| members.iter().any(|item| item == *name))
            .cloned();
        let now = chosen
            .clone()
            .or_else(|| members.first().cloned())
            .unwrap_or_default();
        let nodes = members.iter()
            .map(|name| {
                let selected = match &chosen {
                    Some(choice) => choice == name,
                    None => members.first() == Some(name),
                };
                present_node(name, selected)
            })
            .collect();
        NodeGroupView {
            name: group.name.clone(),
            kind: "manual".to_string(),
            now,
            sort,
            nodes,
            group_type: group.group_type.clone(),
            icon: group.icon.clone(),
            pinnable: false,
            fixed: None,
            hidden,
        }
    }

    fn node_item(
        &self,
        name: &str,
        selected: bool,
        types: &BTreeMap<String, nodes::ProxyInfo>,
        mark: Option<&DelayMark>,
    ) -> nodes::NodeItemView {
        let configured = types.get(name);
        let runtime = self.runtime_catalog.proxy(name);
        let mut tags = configured.map(|info| info.tags.clone()).unwrap_or_default();
        for &tag in runtime.tags {
            if !tags.iter().any(|existing| existing == tag) {
                tags.push(tag.to_owned());
            }
        }
        let dialer_proxy = runtime.dialer.or_else(|| configured.and_then(|info| info.dialer_proxy.as_deref()));
        nodes::NodeItemView {
            name: name.to_string(),
            delay_ms: mark.and_then(|item| item.delay_ms),
            failed: mark.is_some_and(|item| item.failed),
            selected,
            node_type: runtime.kind.or_else(|| configured.map(|info| info.kind.as_str()))
                .unwrap_or_default().to_owned(),
            tags,
            dialer_proxy: dialer_proxy.map(str::to_owned),
            insecure: configured
                .filter(|info| self.insecure_marks && !info.insecure.is_empty())
                .map(|info| info.insecure.clone()),
            auto_hidden: false,
        }
    }

    fn sort_of(&self, group: &str) -> String {
        nodes::normalize_sort(
            self.node_sort
                .get(group)
                .map(String::as_str)
                .unwrap_or("default"),
        )
        .to_string()
    }

    fn apply_live_selections(&mut self, kernel: &mut dyn KernelLaunch) {
        if !kernel.running() {
            return;
        }
        let Some(id) = self.active_id.as_deref() else {
            return;
        };
        let target = if id == CUSTOM_PROFILE_ID {
            NodesTarget::Custom
        } else if let Some(index) = self.profiles.iter().position(|profile| profile.id == id) {
            NodesTarget::Profile(index)
        } else {
            return;
        };
        if self.target_selected(target).is_empty() && self.target_fixed(target).is_empty() {
            return;
        }
        self.runtime_catalog = kernel.node_catalog();
        self.auto_now = self.runtime_catalog.now.clone();
        let Some(document) = self.nodes_document(target) else {
            return;
        };
        let mut pinned = Vec::new();
        let mut selected_applied = Vec::new();
        for group in nodes::resolved_groups_with_global(&document, &self.runtime_catalog) {
            let saved = if group.manual {
                self.target_selected(target)
            } else if group.pinnable {
                self.target_fixed(target)
            } else {
                continue;
            };
            let Some(node) = saved.get(&group.name) else {
                continue;
            };
            if group.proxies.iter().any(|item| item == node)
                && kernel.select_proxy(&group.name, node).is_ok()
            {
                if group.pinnable {
                    pinned.push((group.name.clone(), node.clone()));
                } else {
                    selected_applied.push((group.name.clone(), node.clone()));
                }
            }
        }
        // Keep the saved pin even when the kernel refuses it now; the next reload tries again.
        if !pinned.is_empty() || !selected_applied.is_empty() {
            let catalog = Arc::make_mut(&mut self.runtime_catalog);
            for (group, node) in pinned {
                catalog.fixed.insert(group.clone(), node.clone());
                catalog.now.insert(group.clone(), node.clone());
                self.auto_now.insert(group, node);
            }
            for (group, node) in selected_applied {
                catalog.now.insert(group.clone(), node.clone());
                self.auto_now.insert(group, node);
            }
        }
    }

    #[cfg(test)]
    fn set_takeover(&mut self, system_proxy: bool, tun: bool, vpn: bool) {
        self.takeover = Takeover {
            system_proxy,
            tun,
            vpn,
        };
    }
}

fn update_timeout_streaks(streaks: &mut BTreeMap<String, u8>, results: &[nodes::NodeDelay]) {
    for result in results {
        if result.delay_ms.is_some() {
            streaks.remove(&result.name);
        } else if streaks.len() < MAX_TIMEOUT_STREAKS || streaks.contains_key(&result.name) {
            let streak = streaks.entry(result.name.clone()).or_insert(0);
            *streak = streak.saturating_add(1);
        }
    }
}

/// Flags the node items the timeout-streak rule hides (R6); a no-op while the
/// profile's auto-hide option is off.
fn mark_auto_hidden(profile: &Profile, catalog: &mut [NodeGroupView]) {
    if profile.auto_hide_timeouts && !profile.timeout_streaks.is_empty() {
        nodes::mark_auto_hidden(catalog, &profile.timeout_streaks, profile.hide_threshold);
    }
}

impl KernelSettings {
    pub fn test_timeout_ms_or_default(&self) -> u64 {
        if self.test_timeout_ms == 0 {
            5000
        } else {
            self.test_timeout_ms
        }
    }

    fn normalized(mut self) -> Self {
        self.mixed_port = self.mixed_port.filter(|port| *port > 0);
        self.log_level = self
            .log_level
            .map(|level| level.trim().to_ascii_lowercase())
            .filter(|level| matches!(level.as_str(), "debug" | "info" | "warning" | "error" | "silent"));
        self.find_process_mode = self
            .find_process_mode
            .map(|mode| mode.trim().to_ascii_lowercase())
            .filter(|mode| matches!(mode.as_str(), "always" | "strict" | "off"));
        self.test_url = self.test_url.trim().chars().take(500).collect();
        if !self.test_url.is_empty()
            && !(self.test_url.starts_with("http://") || self.test_url.starts_with("https://"))
        {
            self.test_url.clear();
        }
        if self.test_timeout_ms != 0 {
            self.test_timeout_ms = self.test_timeout_ms.clamp(1000, 30000);
        }
        self.system_proxy = self.system_proxy.normalized();
        self.dns = self.dns.normalized();
        self.tun = self.tun.normalized();
        self.geodata_loader = self
            .geodata_loader
            .map(|loader| loader.trim().to_ascii_lowercase())
            .filter(|loader| matches!(loader.as_str(), "standard" | "memconservative"));
        self.geo_source = match self.geo_source.trim().to_ascii_lowercase().as_str() {
            "github" => "github".to_string(),
            "jsdelivr" => "jsdelivr".to_string(),
            "testingcf" => "testingcf".to_string(),
            _ => String::new(),
        };
        self.geo_urls = self.geo_urls.normalized();
        self.keep_alive_interval = self.keep_alive_interval.map(|secs| if secs == 0 { 0 } else { secs.clamp(5, 3600) });
        self.lan_auth = normalize_lan_auth(&self.lan_auth);
        self.lan_allowed_ips = normalize_cidrs(&self.lan_allowed_ips);
        let ports = |items: Option<Vec<String>>| {
            items
                .map(|items| {
                    let mut out: Vec<String> = Vec::new();
                    for entry in items.iter().filter_map(|item| sniff_port_entry(item)) {
                        if !out.contains(&entry) && out.len() < 64 {
                            out.push(entry);
                        }
                    }
                    out
                })
                .filter(|items| !items.is_empty())
        };
        self.sniff_ports = SniffPorts {
            http: ports(self.sniff_ports.http),
            tls: ports(self.sniff_ports.tls),
            quic: ports(self.sniff_ports.quic),
        };
        let domains = |items: Option<Vec<String>>| {
            items
                .map(|items| clean_list(items, 500))
                .filter(|items| !items.is_empty())
        };
        self.sniff_force_domain = domains(self.sniff_force_domain);
        self.sniff_skip_domain = domains(self.sniff_skip_domain);
        self.interface_name = self
            .interface_name
            .map(|name| name.trim().chars().filter(|ch| !ch.is_control()).take(64).collect());
        self
    }

    /// Entries Billow cannot write faithfully are refused with the offending item named.
    /// `mixed` is the mixed port the kernel would actually bind.
    fn validate(&self, mixed: Option<i64>) -> Result<(), String> {
        self.tun.validate()?;
        for (label, items) in [
            ("HTTP 嗅探端口", &self.sniff_ports.http),
            ("TLS 嗅探端口", &self.sniff_ports.tls),
            ("QUIC 嗅探端口", &self.sniff_ports.quic),
        ] {
            if let Some(bad) = items.iter().flatten().find(|item| sniff_port_entry(item).is_none()) {
                return Err(format!("{label}中的「{}」无效，请填 1–65535 的端口或“起-止”范围", bad.trim()));
            }
        }
        if let Some(name) = &self.interface_name {
            if name.trim().contains(char::is_whitespace) {
                return Err("出口网卡名称不能包含空格".to_string());
            }
        }
        let mut taken: Vec<(&str, i64)> = Vec::new();
        if let Some(port) = mixed.filter(|port| *port > 0) {
            taken.push(("混合端口", port));
        }
        for (label, port) in [
            ("SOCKS 端口", self.socks_port),
            ("HTTP 端口", self.http_port),
            ("redir 端口", self.redir_port),
            ("tproxy 端口", self.tproxy_port),
        ] {
            let Some(port) = port.map(i64::from).filter(|port| *port > 0) else { continue };
            if let Some((other, _)) = taken.iter().find(|(_, used)| *used == port) {
                return Err(format!("{label} {port} 与{other}重复，请换一个端口"));
            }
            taken.push((label, port));
        }
        Ok(())
    }

    fn listener_ports(&self) -> [Option<u16>; 5] {
        [self.mixed_port, self.socks_port, self.http_port, self.redir_port, self.tproxy_port]
    }

    fn changed_inbound_fields(&self, next: &Self) -> impl Iterator<Item = &'static str> + use<> {
        [
            (self.allow_lan != next.allow_lan, ["allow-lan", "bind-address"].as_slice()),
            (self.mixed_port != next.mixed_port, ["mixed-port"].as_slice()),
            (self.lan_auth != next.lan_auth, ["authentication", "skip-auth-prefixes"].as_slice()),
            (self.lan_allowed_ips != next.lan_allowed_ips, ["lan-allowed-ips"].as_slice()),
        ].into_iter().filter(|(changed, _)| *changed).flat_map(|(_, fields)| fields.iter().copied())
    }

    fn sniff_details_set(&self) -> bool {
        self.sniff_ports != SniffPorts::default()
            || self.sniff_force_domain.is_some()
            || self.sniff_skip_domain.is_some()
            || self.sniff_override_destination.is_some()
    }

    /// Everything except UI/startup preferences, the delay probe and OS system-proxy settings, which never need a kernel restart.
    fn kernel_part(&self) -> Self {
        let mut copy = self.clone();
        copy.auto_connect = false;
        copy.close_connections_on_switch = None;
        copy.subscription_user_agent.clear();
        copy.test_url.clear();
        copy.test_timeout_ms = 0;
        copy.system_proxy = Default::default();
        // Elsewhere the kill switch is armed by the takeover layer, not the
        // kernel YAML; Linux Rust enforces it with `tun.kill-switch` (R5).
        if !KILL_SWITCH_IN_KERNEL_CONFIG {
            copy.kill_switch = false;
            copy.kill_switch_allow_lan = false;
        }
        copy
    }

    pub fn resolve_geo_download_urls(&self, effective_yaml: Option<&str>) -> Vec<(String, Vec<String>)> {
        let parsed: Option<Value> = effective_yaml.and_then(|raw| serde_yaml::from_str(raw).ok());
        let yaml_geox = parsed.as_ref().and_then(|v| mapping_get(v, "geox-url"));
        let source_preset = geo_source_urls(&self.geo_source);
        let mut out = Vec::new();
        for (key_name, _, _, _) in crate::resources::GEO_SPECS {
            let custom = self.geo_urls.get(key_name);
            if !custom.is_empty() {
                out.push((key_name.to_string(), vec![custom.to_string()]));
                continue;
            }
            let mut candidates: Vec<String> = Vec::new();
            let mut push_unique = |url: String| {
                let cleaned = clean_http_url(&url);
                if !cleaned.is_empty() && !candidates.contains(&cleaned) {
                    candidates.push(cleaned);
                }
            };
            if let Some(preset) = &source_preset {
                if let Some((_, url)) = preset.iter().find(|(k, _)| *k == key_name) {
                    push_unique(url.clone());
                }
            } else if let Some(geox) = yaml_geox {
                if let Some(url) = read_string(geox, key_name) {
                    push_unique(url);
                }
            }
            for mirror in ["jsdelivr", "testingcf", "github"] {
                if let Some(preset) = geo_source_urls(mirror) {
                    if let Some((_, url)) = preset.iter().find(|(k, _)| *k == key_name) {
                        push_unique(url.clone());
                    }
                }
            }
            out.push((key_name.to_string(), candidates));
        }
        out
    }
}

/// Default port written when neither the profile nor settings name one.
const FALLBACK_MIXED_PORT: i64 = 7890;

fn validate_lan_binding(config: &Value) -> Result<(), String> {
    let allow_lan = config.get("allow-lan").map_or(Ok(false), |value| {
        value.as_bool().ok_or_else(|| "allow-lan must be a boolean".to_string())
    })?;
    let bind = config.get("bind-address").map_or(Ok("*"), |value| {
        value.as_str().ok_or_else(|| "bind-address must be an IP address or *".to_string())
    })?;
    if bind != "*" {
        let ip = bind.parse::<std::net::IpAddr>()
            .map_err(|_| format!("bind-address '{bind}' is not an IP address"))?;
        if !allow_lan && !ip.is_loopback() {
            return Err(format!("bind-address '{bind}' is not loopback; set allow-lan: true to expose the listener"));
        }
    }
    Ok(())
}

fn inbound_patch_value(config: &Value, field: &str) -> Result<serde_json::Value, String> {
    use serde_json::json;

    match (field, config.get(field)) {
        ("allow-lan", None) => Ok(json!(false)),
        ("bind-address", None) => Ok(json!("*")),
        ("lan-allowed-ips", None) => Ok(json!(["0.0.0.0/0", "::/0"])),
        ("lan-allowed-ips" | "skip-auth-prefixes", Some(Value::Null)) => Ok(json!([])),
        ("mixed-port", _) => read_i64(config, field).map(|port| json!(port)).ok_or_else(content_error),
        (_, Some(value)) => serde_json::to_value(value).map_err(|_| content_error()),
        (_, None) => Ok(json!([])),
    }
}

fn apply_settings(
    yaml: &str,
    settings: &KernelSettings,
    desktop: bool,
) -> Result<(String, Option<i64>), String> {
    let mut value: Value = serde_yaml::from_str(yaml).map_err(|_| content_error())?;
    let Some(map) = value.as_mapping_mut() else {
        return Err(content_error());
    };
    let key = |name: &str| Value::String(name.to_string());
    if let Some(port) = settings.mixed_port {
        map.insert(key("mixed-port"), Value::Number(i64::from(port).into()));
        if desktop {
            // Explicit mixed-port override replaces legacy separate HTTP/SOCKS listeners
            // so a profile's occupied `port: 7890` / `socks-port: 7891` never keeps failing.
            map.remove(key("port"));
            map.remove(key("socks-port"));
        }
    } else if !map.contains_key(key("mixed-port")) && !map.contains_key(key("port")) {
        map.insert(key("mixed-port"), Value::Number(FALLBACK_MIXED_PORT.into()));
    } else if !map.contains_key(key("mixed-port")) {
        // Only an HTTP `port`: reuse it as the mixed listener so system proxy has a target,
        // and remove `port` so mihomo does not bind the same port twice and fail against itself.
        if let Some(port) = map.get(key("port")).and_then(Value::as_i64) {
            map.insert(key("mixed-port"), Value::Number(port.into()));
            if desktop {
                map.remove(key("port"));
            }
        }
    }
    if desktop {
        if let Some(mixed) = map.get(key("mixed-port")).and_then(Value::as_i64).filter(|p| *p > 0) {
            for name in ["port", "socks-port", "redir-port", "tproxy-port"] {
                if map.get(key(name)).and_then(Value::as_i64) == Some(mixed) {
                    map.remove(key(name));
                }
            }
        }
        // Explicit ports win over the cleanup above; a profile port they would collide with goes.
        let explicit = [
            ("socks-port", settings.socks_port),
            ("port", settings.http_port),
            ("redir-port", settings.redir_port),
            ("tproxy-port", settings.tproxy_port),
        ];
        let taken: Vec<i64> = explicit.iter().filter_map(|(_, port)| port.map(i64::from)).filter(|port| *port > 0).collect();
        for (name, port) in explicit {
            match port {
                Some(port) => {
                    map.insert(key(name), Value::Number(i64::from(port).into()));
                }
                None => {
                    if map.get(key(name)).and_then(Value::as_i64).is_some_and(|port| taken.contains(&port)) {
                        map.remove(key(name));
                    }
                }
            }
        }
        match settings.interface_name.as_deref() {
            Some("") => {
                map.remove(key("interface-name"));
            }
            Some(name) => {
                map.insert(key("interface-name"), Value::String(name.to_string()));
            }
            None => {}
        }
        match settings.routing_mark {
            Some(0) => {
                map.remove(key("routing-mark"));
            }
            Some(mark) => {
                map.insert(key("routing-mark"), Value::Number(u64::from(mark).into()));
            }
            None => {}
        }
    }
    if !desktop {
        // Keep the user-facing mixed port (normally 7890) for apps such as Telegram.
        // Only the private controller needs an independent port.
        static CONTROLLER: std::sync::OnceLock<u16> = std::sync::OnceLock::new();
        let controller_port = if let Some(port) = CONTROLLER.get() { *port } else {
            let controller = std::net::TcpListener::bind(("127.0.0.1", 0)).map_err(|error| error.to_string())?;
            *CONTROLLER.get_or_init(|| controller.local_addr().unwrap().port())
        };
        for name in ["port", "socks-port", "redir-port", "tproxy-port"] { map.insert(key(name), Value::Number(0.into())); }
        map.insert(key("external-controller"), Value::String(format!("127.0.0.1:{controller_port}")));
        let mut tun = map.get(key("tun")).and_then(Value::as_mapping).cloned().unwrap_or_default();
        tun.insert(key("enable"), Value::Bool(false));
        tun.insert(key("auto-route"), Value::Bool(false));
        tun.insert(key("auto-detect-interface"), Value::Bool(false));
        tun.insert(key("dns-hijack"), Value::Sequence(vec![Value::String("any:53".to_string())]));
        map.insert(key("tun"), Value::Mapping(tun));
    }
    if let Some(flag) = settings.allow_lan {
        map.insert(key("allow-lan"), Value::Bool(flag));
        let bind = map.get("bind-address").and_then(Value::as_str);
        if !flag {
            map.insert(key("bind-address"), Value::String("127.0.0.1".into()));
        } else if bind.is_none_or(|host| {
            let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
            host.eq_ignore_ascii_case("localhost")
                || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.to_canonical().is_loopback())
        }) {
            map.insert(key("bind-address"), Value::String("*".into()));
        }
    }
    if let Some(flag) = settings.ipv6 {
        map.insert(key("ipv6"), Value::Bool(flag));
    }
    if let Some(level) = &settings.log_level {
        map.insert(key("log-level"), Value::String(level.clone()));
    }
    if let Some(flag) = settings.unified_delay {
        map.insert(key("unified-delay"), Value::Bool(flag));
    }
    if let Some(flag) = settings.tcp_concurrent {
        map.insert(key("tcp-concurrent"), Value::Bool(flag));
    }
    if let Some(mode) = &settings.find_process_mode {
        map.insert(key("find-process-mode"), Value::String(mode.clone()));
    }
    if settings.dns_override {
        map.insert(key("dns"), settings.dns.to_value());
        if settings.dns.use_hosts && !settings.dns.hosts.is_empty() {
            let mut hosts = map
                .get(key("hosts"))
                .and_then(Value::as_mapping)
                .cloned()
                .unwrap_or_default();
            for (domain, targets) in &settings.dns.hosts {
                let entry = if targets.len() == 1 {
                    Value::String(targets[0].clone())
                } else {
                    Value::Sequence(targets.iter().map(|t| Value::String(t.clone())).collect())
                };
                hosts.insert(Value::String(domain.clone()), entry);
            }
            map.insert(key("hosts"), Value::Mapping(hosts));
        }
    }
    if let Some(flag) = settings.geodata_mode {
        map.insert(key("geodata-mode"), Value::Bool(flag));
    }
    if let Some(loader) = &settings.geodata_loader {
        map.insert(key("geodata-loader"), Value::String(loader.clone()));
    }
    if let Some(flag) = settings.geo_auto_update {
        map.insert(key("geo-auto-update"), Value::Bool(flag));
    }
    if let Some(hours) = settings.geo_update_interval.filter(|hours| *hours > 0) {
        map.insert(key("geo-update-interval"), Value::Number(i64::from(hours).into()));
    }
    let source_urls = geo_source_urls(&settings.geo_source);
    if source_urls.is_some() || settings.geo_urls.has_any() {
        let mut geox = map
            .get(key("geox-url"))
            .and_then(Value::as_mapping)
            .cloned()
            .unwrap_or_default();
        if let Some(urls) = source_urls {
            for (name, url) in urls {
                geox.insert(key(name), Value::String(url));
            }
        }
        for (name, _, _, _) in crate::resources::GEO_SPECS {
            let custom = settings.geo_urls.get(name);
            if !custom.is_empty() {
                geox.insert(key(name), Value::String(custom.to_string()));
            }
        }
        map.insert(key("geox-url"), Value::Mapping(geox));
    }
    match settings.keep_alive_interval {
        Some(0) => {
            map.insert(key("disable-keep-alive"), Value::Bool(true));
        }
        Some(secs) => {
            map.insert(key("disable-keep-alive"), Value::Bool(false));
            map.insert(key("keep-alive-interval"), Value::Number(u64::from(secs).into()));
        }
        None => {
            #[cfg(target_os = "android")]
            {
                let disabled = map
                    .get(key("disable-keep-alive"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if !disabled && !map.contains_key(key("keep-alive-interval")) {
                    // 60s idle / 30s interval lets 4G/5G radios sleep between bursts while beating NAT timeouts.
                    map.insert(key("keep-alive-interval"), Value::Number(30u64.into()));
                    if !map.contains_key(key("keep-alive-idle")) {
                        map.insert(key("keep-alive-idle"), Value::Number(60u64.into()));
                    }
                }
            }
        }
    }
    if !settings.lan_auth.is_empty() {
        map.insert(
            key("authentication"),
            Value::Sequence(settings.lan_auth.iter().cloned().map(Value::String).collect()),
        );
        let skip = with_loopback(map.get(key("skip-auth-prefixes")), &[]);
        map.insert(key("skip-auth-prefixes"), skip);
    }
    if !settings.lan_allowed_ips.is_empty() {
        // Replace the profile's list, but never lock out the machine itself.
        let allowed = with_loopback(None, &settings.lan_allowed_ips);
        map.insert(key("lan-allowed-ips"), allowed);
    }
    if let Some(flag) = settings.sniffer {
        if flag {
            map.insert(key("sniffer"), default_sniffer());
        } else {
            let mut off = serde_yaml::Mapping::new();
            off.insert(key("enable"), Value::Bool(false));
            map.insert(key("sniffer"), Value::Mapping(off));
        }
    }
    if settings.sniff_details_set() {
        // Details ride on whatever sniffer block ends up enabled; while sniffing is off they wait.
        if let Some(sniffer) = map.get_mut(key("sniffer")).and_then(Value::as_mapping_mut) {
            if sniffer.get(key("enable")).and_then(Value::as_bool) == Some(true) {
                overlay_sniffer(sniffer, settings);
            }
        }
    }
    if desktop {
        // Android hands the kernel a VPN fd; routing options there belong to the system.
        let mut tun = map
            .get(key("tun"))
            .and_then(Value::as_mapping)
            .cloned()
            .unwrap_or_default();
        let tun_settings = &settings.tun;
        if !tun_settings.stack.is_empty() {
            tun.insert(key("stack"), Value::String(tun_settings.stack.clone()));
        }
        tun.insert(key("auto-route"), Value::Bool(tun_settings.auto_route));
        tun.insert(key("auto-detect-interface"), Value::Bool(tun_settings.auto_detect_interface));
        tun.insert(key("strict-route"), Value::Bool(tun_settings.strict_route));
        tun.insert(
            key("dns-hijack"),
            Value::Sequence(tun_settings.dns_hijack.iter().map(|item| Value::String(item.clone())).collect()),
        );
        if tun_settings.mtu > 0 {
            tun.insert(key("mtu"), Value::Number(u64::from(tun_settings.mtu).into()));
        }
        if !tun_settings.device.is_empty() {
            tun.insert(key("device"), Value::String(tun_settings.device.clone()));
        }
        let strings = |items: &[String]| Value::Sequence(items.iter().map(|item| Value::String(item.clone())).collect());
        for (field, overrides) in [("route-address", &tun_settings.route_address),
                                   ("route-exclude-address", &tun_settings.route_exclude_address)] {
            if let Some(items) = overrides {
                tun.remove(key(&format!("inet4-{field}")));
                tun.remove(key(&format!("inet6-{field}")));
                tun.insert(key(field), strings(items));
            }
        }
        map.insert(key("tun"), Value::Mapping(tun));
    }
    // A probe port that cannot be reserved never blocks connecting: the listener
    // is skipped and per-node checks report "unavailable" (R1, R9).
    if settings.node_probe {
        if let Ok(port) = probe_port() {
            inject_node_probe(map, port);
        }
    }
    let port = map.get(key("mixed-port")).and_then(Value::as_i64);
    let text = serde_yaml::to_string(&value).map_err(|_| content_error())?;
    Ok((text, port))
}

/// Linux Rust builds enforce the Kill Switch inside the kernel (`tun.kill-switch`).
const KILL_SWITCH_IN_KERNEL_CONFIG: bool = cfg!(all(target_os = "linux", not(target_os = "android")));

/// TUN adapter name an engine creates when the config names none: Billow
/// Rust's desktop TUN uses `Billow`, Mihomo (sing-tun) `Meta`.
fn default_tun_device(engine: Engine) -> &'static str {
    if engine == Engine::Rust { "Billow" } else { "Meta" }
}

/// Backoff between restart attempts while the Kill Switch blocks (R5).
const KILL_SWITCH_BACKOFF_MS: [u64; 5] = [2_000, 5_000, 10_000, 30_000, 60_000];

/// The extension's error text without the host's ` (code N)` suffix: the
/// live status reply and the stopped status file then compare equal (R5).
#[cfg_attr(not(any(target_os = "ios", target_os = "macos", test)), allow(dead_code))]
fn packet_error_core(error: &str) -> &str {
    let error = error.trim();
    if let Some(start) = error.rfind(" (code ") {
        let tail = &error[start + " (code ".len()..];
        if tail.strip_suffix(')').is_some_and(|code| !code.is_empty() && code.trim_start_matches('-').bytes().all(|b| b.is_ascii_digit())) {
            return error[..start].trim_end();
        }
    }
    error
}

fn kill_switch_backoff(attempts: u32) -> u64 {
    KILL_SWITCH_BACKOFF_MS[(attempts as usize).min(KILL_SWITCH_BACKOFF_MS.len() - 1)]
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KillSwitchBlock {
    attempts: u32,
    next_retry_ms: u64,
}

/// `tun.kill-switch` / `tun.kill-switch-allow-lan` for the Billow Rust desktop
/// kernel (R5); with the switch off the YAML stays exactly as before.
fn apply_kernel_kill_switch(yaml: &str, kill_switch: bool, allow_lan: bool) -> Result<String, String> {
    if !kill_switch {
        return Ok(yaml.to_string());
    }
    let mut value: Value = serde_yaml::from_str(yaml).map_err(|_| content_error())?;
    let map = value.as_mapping_mut().ok_or_else(content_error)?;
    let key = |name: &str| Value::String(name.to_string());
    let mut tun = map.get(key("tun")).and_then(Value::as_mapping).cloned().unwrap_or_default();
    if tun.get(key("enable")).and_then(Value::as_bool) != Some(true) {
        return Ok(yaml.to_string());
    }
    tun.insert(key("kill-switch"), Value::Bool(true));
    tun.insert(key("kill-switch-allow-lan"), Value::Bool(allow_lan));
    map.insert(key("tun"), Value::Mapping(tun));
    serde_yaml::to_string(&value).map_err(|_| content_error())
}

/// Loopback port for the probe listener, chosen once per process so every
/// generated config (and a live reload) keeps the same one (R1).
fn probe_port() -> Result<u16, String> {
    static PROBE: OnceLock<u16> = OnceLock::new();
    if let Some(port) = PROBE.get() {
        return Ok(*port);
    }
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).map_err(|error| error.to_string())?;
    let port = listener.local_addr().map_err(|error| error.to_string())?.port();
    Ok(*PROBE.get_or_init(|| port))
}

/// Append the hidden `BILLOW-PROBE` select group (every proxy, provider node
/// and group) and the loopback `billow-probe` mixed listener routed through it
/// (R1). User groups and their selections are left exactly as they were.
fn inject_node_probe(map: &mut serde_yaml::Mapping, port: u16) {
    let key = |name: &str| Value::String(name.to_string());
    let mut groups = map
        .get(key("proxy-groups"))
        .and_then(Value::as_sequence)
        .cloned()
        .unwrap_or_default();
    groups.retain(|group| read_string(group, "name").as_deref() != Some(nodes::PROBE_GROUP));
    let mut members: Vec<Value> = groups
        .iter()
        .filter_map(|group| read_string(group, "name"))
        .filter(|name| !name.is_empty())
        .map(Value::String)
        .collect();
    members.push(key("DIRECT"));
    let mut probe = serde_yaml::Mapping::new();
    probe.insert(key("name"), key(nodes::PROBE_GROUP));
    probe.insert(key("type"), key("select"));
    probe.insert(key("hidden"), Value::Bool(true));
    probe.insert(key("include-all"), Value::Bool(true));
    probe.insert(key("proxies"), Value::Sequence(members));
    groups.push(Value::Mapping(probe));
    map.insert(key("proxy-groups"), Value::Sequence(groups));

    let mut listeners = map
        .get(key("listeners"))
        .and_then(Value::as_sequence)
        .cloned()
        .unwrap_or_default();
    listeners.retain(|listener| read_string(listener, "name").as_deref() != Some(nodes::PROBE_LISTENER));
    let mut listener = serde_yaml::Mapping::new();
    listener.insert(key("name"), key(nodes::PROBE_LISTENER));
    listener.insert(key("type"), key("mixed"));
    listener.insert(key("listen"), key("127.0.0.1"));
    listener.insert(key("port"), Value::Number(u64::from(port).into()));
    listener.insert(key("proxy"), key(nodes::PROBE_GROUP));
    listeners.push(Value::Mapping(listener));
    map.insert(key("listeners"), Value::Sequence(listeners));
}

/// Port of the `billow-probe` listener in a generated config (R1).
fn probe_listener_port(config: &Value) -> Option<u16> {
    mapping_get(config, "listeners")?
        .as_sequence()?
        .iter()
        .find(|listener| read_string(listener, "name").as_deref() == Some(nodes::PROBE_LISTENER))
        .and_then(|listener| read_i64(listener, "port"))
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port > 0)
}

fn overlay_sniffer(sniffer: &mut serde_yaml::Mapping, settings: &KernelSettings) {
    let key = |name: &str| Value::String(name.to_string());
    let ports = [
        ("HTTP", &settings.sniff_ports.http),
        ("TLS", &settings.sniff_ports.tls),
        ("QUIC", &settings.sniff_ports.quic),
    ];
    if ports.iter().any(|(_, items)| items.is_some()) {
        let mut sniff = sniffer.get(key("sniff")).and_then(Value::as_mapping).cloned().unwrap_or_default();
        for (protocol, items) in ports {
            let Some(items) = items else { continue };
            let mut entry = sniff.get(key(protocol)).and_then(Value::as_mapping).cloned().unwrap_or_default();
            entry.insert(key("ports"), sniff_ports_value(items));
            sniff.insert(key(protocol), Value::Mapping(entry));
        }
        sniffer.insert(key("sniff"), Value::Mapping(sniff));
    }
    let strings = |items: &[String]| Value::Sequence(items.iter().map(|item| Value::String(item.clone())).collect());
    if let Some(items) = &settings.sniff_force_domain {
        sniffer.insert(key("force-domain"), strings(items));
    }
    if let Some(items) = &settings.sniff_skip_domain {
        sniffer.insert(key("skip-domain"), strings(items));
    }
    if let Some(flag) = settings.sniff_override_destination {
        sniffer.insert(key("override-destination"), Value::Bool(flag));
        // A per-protocol value would win over the global one, so keep them in step.
        if let Some(sniff) = sniffer.get_mut(key("sniff")).and_then(Value::as_mapping_mut) {
            for (_, entry) in sniff.iter_mut() {
                if let Some(entry) = entry.as_mapping_mut() {
                    if entry.contains_key(key("override-destination")) {
                        entry.insert(key("override-destination"), Value::Bool(flag));
                    }
                }
            }
        }
    }
}

/// Loopback ranges stay exempt from LAN authentication and allow-lists, so the
/// system proxy and local apps never need credentials.
const LOOPBACK_RANGES: [&str; 2] = ["127.0.0.1/8", "::1/128"];

/// `user:pass` lines with a non-empty user and no whitespace; duplicates and junk dropped.
fn normalize_lan_auth(items: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let entry = item.trim();
        let Some((user, pass)) = entry.split_once(':') else { continue };
        if user.is_empty() || pass.is_empty() || entry.len() > 128 || entry.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
            continue;
        }
        if !out.iter().any(|existing| existing.split_once(':').map(|(u, _)| u) == Some(user)) {
            out.push(entry.to_string());
        }
        if out.len() >= 16 {
            break;
        }
    }
    out
}

/// The first entry `normalize_cidrs` would drop, so the user hears which one is wrong.
fn invalid_cidr(items: &[String]) -> Option<String> {
    items
        .iter()
        .map(|item| item.trim())
        .filter(|item| !item.is_empty())
        .find(|item| normalize_cidrs(&[item.to_string()]).is_empty())
        .map(str::to_string)
}

/// A sniff port entry as `443` or `8080-8880`, each end within 1–65535.
fn sniff_port_entry(raw: &str) -> Option<String> {
    let text: String = raw.chars().filter(|ch| !ch.is_whitespace()).collect();
    let port = |part: &str| part.parse::<u16>().ok().filter(|port| *port > 0 && part.chars().all(|ch| ch.is_ascii_digit()));
    match text.split_once('-') {
        Some((start, end)) => {
            let (start, end) = (port(start)?, port(end)?);
            (start <= end).then(|| format!("{start}-{end}"))
        }
        None => port(&text).map(|port| port.to_string()),
    }
}

/// Sniff ports as YAML: single ports stay numbers, ranges are strings.
fn sniff_ports_value(items: &[String]) -> Value {
    Value::Sequence(
        items
            .iter()
            .map(|item| match item.parse::<u16>() {
                Ok(port) => Value::Number(u64::from(port).into()),
                Err(_) => Value::String(item.clone()),
            })
            .collect(),
    )
}

/// IP or CIDR entries in canonical `ip/prefix` form; a bare address becomes a host range.
fn normalize_cidrs(items: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let entry = item.trim();
        let (addr, prefix) = match entry.split_once('/') {
            Some((addr, prefix)) => (addr, prefix.parse::<u8>().ok()),
            None => (entry, None),
        };
        let Ok(ip) = addr.parse::<std::net::IpAddr>() else { continue };
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = match (entry.contains('/'), prefix) {
            (false, _) => max,
            (true, Some(bits)) if bits <= max => bits,
            _ => continue,
        };
        let text = format!("{ip}/{prefix}");
        if !out.contains(&text) {
            out.push(text);
        }
        if out.len() >= 64 {
            break;
        }
    }
    out
}

/// Append loopback ranges to a YAML list without duplicating what the profile already has.
fn with_loopback(existing: Option<&Value>, extra: &[String]) -> Value {
    let mut items: Vec<String> = existing
        .and_then(Value::as_sequence)
        .map(|seq| seq.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default();
    for item in extra.iter().map(String::as_str).chain(LOOPBACK_RANGES) {
        if !items.iter().any(|existing| existing == item) {
            items.push(item.to_string());
        }
    }
    Value::Sequence(items.into_iter().map(Value::String).collect())
}

fn default_sniffer() -> Value {
    serde_yaml::from_str(
        "enable: true\nforce-dns-mapping: true\nparse-pure-ip: true\nsniff:\n  HTTP:\n    ports: [80, 8080-8880]\n    override-destination: true\n  TLS:\n    ports: [443, 8443]\n  QUIC:\n    ports: [443, 8443]\nskip-domain:\n  - Mijia Cloud\n  - +.push.apple.com\n",
    )
    .unwrap_or(Value::Null)
}

/// Whether the profile carries a `tun` block (used by tests that pin the
/// staging boundary).
#[cfg(test)]
fn config_has_tun(yaml: &str) -> bool {
    serde_yaml::from_str::<Value>(yaml)
        .ok()
        .and_then(|value| mapping_get(&value, "tun").cloned())
        .is_some()
}

/// Removes a `tun` block unconditionally. The native kernel takes its device
/// route from the launcher (iOS Packet Tunnel / Android VpnService fd), so a
/// user-written or launcher-injected block must never reach its config loader.
fn strip_tun(yaml: &str) -> Result<String, String> {
    strip_launcher_tun(yaml, false)
}

fn strip_launcher_tun(yaml: &str, user_had_tun: bool) -> Result<String, String> {
    if user_had_tun {
        return Ok(yaml.to_string());
    }
    let mut value: Value = serde_yaml::from_str(yaml).map_err(|_| content_error())?;
    if let Some(map) = value.as_mapping_mut() {
        map.remove(Value::String("tun".to_string()));
    }
    serde_yaml::to_string(&value).map_err(|_| content_error())
}

fn ensure_tun_dns(yaml: &str, settings: &KernelSettings) -> Result<String, String> {
    let mut value: Value = serde_yaml::from_str(yaml).map_err(|_| content_error())?;
    let Some(map) = value.as_mapping_mut() else {
        return Err(content_error());
    };
    let key = |name: &str| Value::String(name.to_string());
    let tun_on = map
        .get(key("tun"))
        .and_then(|tun| tun.get("enable"))
        .and_then(Value::as_bool)
        == Some(true);
    if !tun_on {
        return Ok(yaml.to_string());
    }
    let dns_on = map
        .get(key("dns"))
        .and_then(|dns| dns.get("enable"))
        .and_then(Value::as_bool)
        == Some(true);
    if dns_on {
        return Ok(yaml.to_string());
    }
    map.insert(key("dns"), settings.dns.clone().normalized().to_value());
    serde_yaml::to_string(&value).map_err(|_| content_error())
}

fn is_uri_list_mapping(value: &Value) -> bool {
    let Some(map) = value.as_mapping() else {
        return false;
    };
    if map.is_empty() {
        return false;
    }
    const CLASH_KEYS: &[&str] = &[
        "proxies",
        "proxy-providers",
        "proxy-groups",
        "rules",
        "rule-providers",
        "mixed-port",
        "port",
        "socks-port",
        "mode",
        "dns",
        "tun",
        "listeners",
        "allow-lan",
        "external-controller",
        "hosts",
        "sniffer",
    ];
    if map
        .keys()
        .filter_map(Value::as_str)
        .any(|key| CLASH_KEYS.contains(&key))
    {
        return false;
    }
    map.keys()
        .filter_map(Value::as_str)
        .any(|key| key.contains("://"))
}

fn subscription_proxy_count(text: &str) -> Option<usize> {
    let value = parse_config(text).ok()?;
    if is_uri_list_mapping(&value) {
        return None;
    }
    Some(mapping_get(&value, "proxies").and_then(Value::as_sequence).map_or(0, Vec::len))
}

fn count_proxies(content: &str) -> usize {
    subscription_proxy_count(content).unwrap_or(0)
}

const REFRESH_SLACK_MS: u64 = 60_000;

impl ProfileBook {
    /// Check the configuration that would be exposed by switching off the
    /// override. The subscription decoder does not know the selected engine.
    fn can_restore_dns(&self, document: &Value, kernel: &mut dyn KernelLaunch) -> bool {
        let mut sections = BTreeMap::new();
        for key in ["dns", "hosts"] {
            if let Some(value) = mapping_get(document, key).filter(|v| !v.is_null()) {
                let Some(map) = value.as_mapping() else { return false };
                if !map.is_empty() {
                    sections.insert(key, value);
                }
            }
        }
        if sections.is_empty() {
            return true;
        }
        if self.engine == Engine::Mihomo {
            // Mihomo accepts listen forms such as ":1053". Do not impose Rust
            // socket or bootstrap parsing, or start Mihomo's resource loader.
            return document.get("dns").and_then(|dns| dns.get("enable")).is_none_or(|v| {
                v.is_bool() || v.is_null() || v.as_str().is_some_and(|s|
                    matches!(s.to_ascii_lowercase().as_str(), "yes" | "no" | "on" | "off" | "y" | "n"))
            });
        }
        if self.platform == ClientPlatform::Desktop && kernel.engine() == Engine::Rust
            && kernel.executable_path().is_some_and(|path| path.is_file())
        {
            let Ok(yaml) = serde_yaml::to_string(&sections) else { return false };
            // Rust --check performs no downloads. Named rule sets depend on
            // providers deliberately omitted from this DNS-only document.
            if !yaml.to_ascii_lowercase().contains("rule-set") {
                // The validator's diagnostics may include resolver URLs.
                return kernel.validate_config(&yaml).is_ok();
            }
        }
        DnsImpact::valid_rust_sections(document)
    }

    fn can_restore_profile_dns(&self, profile: &Profile, content: &str, kernel: &mut dyn KernelLaunch) -> bool {
        let Ok(candidate) = self.prepare_profile_pipeline(
            content, &profile.id, &profile.name, &profile.override_ids, &profile.applied_override,
            ChainApplyOptions::default(),
        ) else { return false };
        if content != profile.content && let Some(previous) = profile.node_metadata_with(&self.override_library) {
            let impact = DnsImpact::from_document(&candidate.value);
            if !impact.invalid && previous.config.dns_impact.fingerprint == impact.fingerprint {
                return true;
            }
        }
        self.can_restore_dns(&candidate.value, kernel)
    }

    fn config_values(&self) -> ConfigValues {
        let Some(active) = self.active_id.as_deref() else {
            return ConfigValues::default();
        };
        if active == CUSTOM_PROFILE_ID {
            return self
                .nodes_document(NodesTarget::Custom)
                .map(|value| NodeMetadata::from_value(&value).config_with_hosts(&self.settings.dns))
                .unwrap_or_default();
        }
        let Some(profile) = self.profiles.iter().find(|profile| profile.id == active) else {
            return ConfigValues::default();
        };
        profile
            .node_metadata_with(&self.override_library)
            .map(|metadata| metadata.config_with_hosts(&self.settings.dns))
            .unwrap_or_else(|| ConfigValues {
                dns_impact: DnsImpact { invalid: true, ..Default::default() },
                ..Default::default()
            })
    }

    fn index_of(&self, id: &str) -> Option<usize> {
        self.profiles.iter().position(|profile| profile.id == id)
    }

    pub fn clear_notice(&mut self) -> ProfileSnapshot {
        self.notice = None;
        self.snapshot()
    }

    /// Removes a profile. The active one can go only while nothing is connected.
    pub fn delete_profile(&mut self, id: &str) -> ProfileSnapshot {
        let Some(index) = self.index_of(id) else {
            self.input_error = Some(missing_profile());
            return self.snapshot();
        };
        let active = self.active_id.as_deref() == Some(id);
        if active && (self.connected || self.kernel_running) {
            self.notice = Some("请先断开连接再删除当前配置".to_string());
            return self.snapshot();
        }
        self.profiles.remove(index);
        self.delays.remove(id);
        self.visual_rules.remove_profile_rules(id);
        if active {
            self.active_id = None;
            self.disabled_rules.clear();
            self.runtime_base = None;
            self.recompute_effective();
        }
        self.notice = None;
        self.persist();
        self.snapshot()
    }

    pub fn rename_profile(&mut self, id: &str, name: &str) -> ProfileSnapshot {
        let Some(index) = self.index_of(id) else {
            self.input_error = Some(missing_profile());
            return self.snapshot();
        };
        let name = clean_name(name, &self.profiles[index].name.clone());
        self.profiles[index].name = name;
        self.profiles[index].node_metadata.take();
        self.persist();
        self.snapshot()
    }

    pub fn set_profile_source(&mut self, id: &str, url: &str) -> ProfileSnapshot {
        let Some(index) = self.index_of(id) else {
            self.input_error = Some(missing_profile());
            return self.snapshot();
        };
        if self.profiles[index].kind != ProfileKind::Subscription {
            return self.snapshot();
        }
        match validate_subscription_url(url.trim()) {
            Ok(url) => {
                self.profiles[index].source = url;
                self.input_error = None;
                self.persist();
            }
            Err(message) => self.input_error = Some(message),
        }
        self.snapshot()
    }

    fn subscription_user_agent(&self, index: usize) -> &str {
        let custom = self.profiles[index].user_agent.trim();
        if custom.is_empty() { self.settings.subscription_user_agent.trim() } else { custom }
    }

    pub fn set_profile_user_agent(&mut self, id: &str, user_agent: &str) -> ProfileSnapshot {
        let Some(index) = self.index_of(id) else {
            self.input_error = Some(missing_profile());
            return self.snapshot();
        };
        if self.profiles[index].kind != ProfileKind::Subscription { return self.snapshot(); }
        match normalize_subscription_user_agent(user_agent) {
            Ok(value) => {
                self.profiles[index].user_agent = value;
                self.input_error = None;
                self.persist();
            }
            Err(message) => self.input_error = Some(message),
        }
        self.snapshot()
    }

    /// Store (or clear, with empty text) the age identities used to decrypt this subscription.
    pub fn set_profile_age_key(&mut self, id: &str, keys: &str) -> ProfileSnapshot {
        let Some(index) = self.index_of(id) else {
            self.input_error = Some(missing_profile());
            return self.snapshot();
        };
        if self.profiles[index].kind != ProfileKind::Subscription {
            return self.snapshot();
        }
        match age_key::normalize_keys(keys) {
            Ok(normalized) => {
                self.profiles[index].age_key = normalized;
                self.input_error = None;
                self.persist();
            }
            Err(message) => self.input_error = Some(message),
        }
        self.snapshot()
    }

    pub fn set_profile_interval(&mut self, id: &str, hours: u32) -> ProfileSnapshot {
        if let Some(index) = self.index_of(id) {
            self.profiles[index].interval_hours = hours.min(24 * 30);
            self.persist();
        }
        self.snapshot()
    }

    /// Apply an unsaved 覆写 to a profile, returning the merged YAML and script logs.
    pub fn preview_override(&self, id: &str, text: &str) -> Result<OverridePreview, String> {
        let profile = self
            .profiles
            .iter()
            .find(|profile| profile.id == id)
            .ok_or_else(missing_profile)?;
        let prepared = self
            .prepare_profile_pipeline(
                &profile.content,
                &profile.id,
                &profile.name,
                &profile.override_ids,
                text,
                ChainApplyOptions::default(),
            )
            .map_err(|err| match err {
                PrepareError::Content => content_error(),
                PrepareError::Override(reason) => reason,
            })?;
        Ok(OverridePreview {
            yaml: prepared.yaml,
            logs: prepared.logs,
            steps: prepared.steps,
        })
    }

    pub fn profile_content(&self, id: &str) -> Option<String> {
        self.profiles
            .iter()
            .find(|profile| profile.id == id)
            .map(|profile| profile.content.clone())
    }

    /// Replaces a profile's saved YAML after checking it is a usable config.
    pub fn save_profile_content(
        &mut self,
        id: &str,
        content: &str,
        kernel: &mut dyn KernelLaunch,
    ) -> ProfileSnapshot {
        let Some(index) = self.index_of(id) else {
            self.input_error = Some(missing_profile());
            return self.snapshot();
        };
        let Some(proxy_count) = subscription_proxy_count(content).filter(|_| {
            !self.settings.dns_override || self.can_restore_profile_dns(&self.profiles[index], content, kernel)
        }) else {
            self.profiles[index].failure = Some(content_error());
            self.input_error = Some(content_error());
            return self.snapshot();
        };
        if !self.profiles[index].content.trim().is_empty() && self.profiles[index].content != content
        {
            self.capture_profile_snapshot(index, SnapshotTrigger::YamlEdit);
        }
        let profile = &mut self.profiles[index];
        profile.node_metadata.take();
        profile.refresh_revision += 1;
        profile.content = content.to_string();
        profile.proxy_count = proxy_count;
        profile.updated_ms = Some(now_ms());
        profile.failure = None;
        self.input_error = None;
        let active = self.active_id.as_deref() == Some(id);
        self.persist();
        if active {
            self.disabled_rules.clear();
            self.recompute_effective();
            if kernel.running() && matches!(self.platform, ClientPlatform::Desktop | ClientPlatform::MacPacketTunnel) {
                let tun = self.takeover.tun;
                if let Err(StartError::Failed(message)) | Err(StartError::Idle(message)) =
                    self.reload(kernel, tun, None)
                {
                    self.notice = Some(message);
                }
            }
        }
        self.publish(kernel)
    }

    pub fn prepare_refresh(&mut self, id: &str) -> Option<RefreshRequest> {
        let Some(index) = self.index_of(id) else {
            self.input_error = Some(missing_profile());
            return None;
        };
        let user_agent = self.subscription_user_agent(index).to_string();
        let profile = &mut self.profiles[index];
        if profile.kind != ProfileKind::Subscription {
            return None;
        }
        profile.refresh_revision += 1;
        Some(RefreshRequest {
            id: profile.id.clone(),
            source: profile.source.clone(),
            user_agent,
            age_key: profile.age_key.clone(),
            revision: profile.refresh_revision,
        })
    }

    /// Commit only the latest request made with the current download settings.
    /// Returns true when a live config was reloaded and its proxy port needs checking.
    pub fn finish_refresh(
        &mut self,
        request: &RefreshRequest,
        fetched: Result<DownloadedProfile, String>,
        kernel: &mut dyn KernelLaunch,
    ) -> bool {
        let Some(index) = self.index_of(&request.id) else { return false };
        if self.subscription_user_agent(index) != request.user_agent {
            return false;
        }
        let profile = &mut self.profiles[index];
        if profile.refresh_revision != request.revision || profile.source != request.source
            || profile.age_key != request.age_key
        {
            return false;
        }
        let now = now_ms();
        profile.updated_ms = Some(now);
        let fetched = match fetched {
            Ok(fetched) => fetched,
            Err(message) => {
                profile.failure = Some(message);
                self.persist();
                return false;
            }
        };
        if self.settings.dns_override && self.profiles[index].content != fetched.content
            && !self.can_restore_profile_dns(&self.profiles[index], &fetched.content, kernel)
        {
            self.profiles[index].failure = Some(content_error());
            self.persist();
            return false;
        }
        if !self.profiles[index].content.trim().is_empty()
            && self.profiles[index].content != fetched.content
        {
            self.capture_profile_snapshot(index, SnapshotTrigger::SubscriptionUpdate);
        }
        let profile = &mut self.profiles[index];
        let previous_content = if profile.content == fetched.content {
            None
        } else {
            profile.node_metadata.take();
            Some(std::mem::replace(&mut profile.content, fetched.content))
        };
        let active = self.active_id.as_deref() == Some(&request.id);
        let live = active && kernel.running();
        if active {
            let disabled = std::mem::take(&mut self.disabled_rules);
            self.recompute_effective();
            if live {
                let result = if self.platform == ClientPlatform::Android {
                    self.reload_android_config(kernel)
                } else {
                    self.reload(kernel, self.takeover.tun, None)
                };
                if let Err(StartError::Failed(message) | StartError::Idle(message)) = result {
                    if let Some(previous) = previous_content {
                        self.profiles[index].content = previous;
                        self.profiles[index].node_metadata.take();
                    }
                    self.disabled_rules = disabled;
                    self.notice = Some(message.clone());
                    self.recompute_effective();
                    if kernel.running() {
                        self.profiles[index].failure = Some(message);
                        self.persist();
                    } else {
                        self.fail_activation(index, message);
                    }
                    self.sync_runtime(kernel);
                    return false;
                }
                self.sync_runtime(kernel);
            }
        }
        let profile = &mut self.profiles[index];
        profile.usage = fetched.usage;
        profile.proxy_count = fetched.proxy_count;
        profile.last_success_ms = Some(now);
        profile.failure = None;
        if live && profile.auto_test {
            self.auto_test_pending.insert(request.id.clone());
        }
        self.prune_timeout_streaks(index, live);
        self.persist();
        live
    }

    /// Drop streaks of nodes the refreshed profile no longer has, so the map
    /// stays bounded by the current node list (R6). Provider nodes are only
    /// known from a running controller; without one their streaks restart.
    fn prune_timeout_streaks(&mut self, index: usize, live: bool) {
        // Provider nodes are only known from a live catalog: without one the
        // streaks stay as they are instead of being dropped as unknown.
        if !live || self.profiles[index].timeout_streaks.is_empty() {
            return;
        }
        let mut known: BTreeSet<String> = BTreeSet::new();
        if let Some(meta) = self.profiles[index].node_metadata_with(&self.override_library) {
            known.extend(meta.types.keys().cloned());
            for group in &meta.groups {
                known.extend(group.proxies.iter().cloned());
            }
        }
        if live {
            for members in self.runtime_catalog.members.values() {
                known.extend(members.iter().cloned());
            }
        }
        self.profiles[index].timeout_streaks.retain(|name, _| known.contains(name));
    }

    /// True once per successful update of an auto-test profile that is active
    /// with a running kernel (R6). The caller then runs the normal node test in
    /// the background and reports it through [`Self::record_auto_test`].
    pub fn take_auto_test(&mut self, id: &str) -> bool {
        self.auto_test_pending.remove(id)
    }

    /// Fold an automatic test run into the profile's timeout streaks (R6): a
    /// timeout adds one, any measured delay clears the node. Manual tests never
    /// call this, so they never hide or restore nodes.
    pub fn record_auto_test(&mut self, id: &str, results: &[nodes::NodeDelay]) {
        let Some(index) = self.index_of(id) else { return };
        let streaks = &mut self.profiles[index].timeout_streaks;
        update_timeout_streaks(streaks, results);
        self.persist();
    }

    /// Save a profile's automatic test / hide options (R6).
    pub fn set_profile_auto_options(
        &mut self,
        id: &str,
        auto_test: bool,
        auto_hide_timeouts: bool,
        hide_threshold: u8,
    ) -> ProfileSnapshot {
        let Some(index) = self.index_of(id) else {
            self.input_error = Some(missing_profile());
            return self.snapshot();
        };
        let profile = &mut self.profiles[index];
        profile.auto_test = auto_test;
        profile.auto_hide_timeouts = auto_hide_timeouts;
        profile.hide_threshold = clamp_hide_threshold(hide_threshold);
        self.persist();
        self.snapshot()
    }

    /// "Restore auto-hidden nodes": clear every streak of the profile (R6).
    pub fn restore_auto_hidden(&mut self, id: &str) -> ProfileSnapshot {
        let Some(index) = self.index_of(id) else {
            self.input_error = Some(missing_profile());
            return self.snapshot();
        };
        self.profiles[index].timeout_streaks.clear();
        self.persist();
        self.snapshot()
    }

    /// Mirror the `insecure_node_marks` app preference into node views (R4).
    pub fn set_insecure_marks(&mut self, enabled: bool) {
        self.insecure_marks = enabled;
    }

    /// Port of the loopback `billow-probe` listener in the running config, or
    /// `None` while per-node checks are off or the kernel is down (R1).
    pub fn node_probe_port(&self) -> Option<u16> {
        if !self.settings.node_probe || !self.kernel_running {
            return None;
        }
        let value: Value = serde_yaml::from_str(self.runtime_base.as_deref()?).ok()?;
        probe_listener_port(&value)
    }

    fn reload_android_config(&mut self, kernel: &mut dyn KernelLaunch) -> Result<u16, StartError> {
        let (tun, fd) = self.live_reload_tun_params(kernel, self.takeover, self.runtime_base.as_deref());
        let (yaml, port) = self.kernel_yaml(tun, fd)?;
        // Keep the live VpnService descriptor. Rust already owns it in the
        // child; Mihomo receives the same descriptor number in the new YAML.
        let filtered = self.filtered_runtime_yaml(&yaml).map_err(StartError::Failed)?;
        kernel.reload_config(&filtered).map_err(StartError::Failed)?;
        self.runtime_base = Some(yaml);
        self.mixed_port = Some(i64::from(port));
        self.apply_live_selections(kernel);
        Ok(port)
    }

    #[cfg(test)]
    fn refresh_profile(
        &mut self,
        id: &str,
        source: &dyn SubscriptionSource,
        kernel: &mut dyn KernelLaunch,
    ) -> ProfileSnapshot {
        if let Some(request) = self.prepare_refresh(id) {
            let result = request.fetch(source);
            self.finish_refresh(&request, result, kernel);
        }
        self.snapshot()
    }

    /// Subscriptions whose update interval has passed.
    pub fn due_profiles(&self, now: u64) -> Vec<String> {
        self.profiles
            .iter()
            .filter(|profile| profile.kind == ProfileKind::Subscription && profile.interval_hours > 0)
            .filter(|profile| {
                let every = u64::from(profile.interval_hours) * 3_600_000;
                match profile.updated_ms.or(profile.last_success_ms) {
                    Some(last) => now.saturating_add(REFRESH_SLACK_MS) >= last.saturating_add(every),
                    None => true,
                }
            })
            .map(|profile| profile.id.clone())
            .collect()
    }

    pub fn subscription_ids(&self) -> Vec<String> {
        self.profiles
            .iter()
            .filter(|profile| profile.kind == ProfileKind::Subscription)
            .map(|profile| profile.id.clone())
            .collect()
    }

    pub fn geo_download_context(
        &mut self,
        kernel: &mut dyn KernelLaunch,
    ) -> (
        Vec<(String, Vec<String>)>,
        Option<String>,
        Option<ControllerEndpoint>,
        Option<String>,
    ) {
        let effective = self.effective_config().ok();
        let urls = self.settings.resolve_geo_download_urls(effective.as_deref());
        let running = kernel.running();
        let controller = if running { kernel.controller() } else { None };
        let local_proxy = if running && self.connected {
            self.mixed_port
                .and_then(|port| u16::try_from(port).ok())
                .filter(|port| *port > 0)
                .map(|port| format!("http://127.0.0.1:{port}"))
        } else {
            None
        };
        (urls, local_proxy, controller, effective)
    }

    /// A system-initiated iOS connection starts from the App Group even when a
    /// live controller already accepted the change. Publish that version last
    /// so a rejected save can restore the previous settings and live listener.
    fn save_mobile_settings_with_reload(&mut self, settings: KernelSettings, kernel: &mut dyn KernelLaunch) -> ProfileSnapshot {
        let android = self.platform == ClientPlatform::Android;
        if !android && let Err(error) = kernel.refresh_packet_status() {
            self.input_error = Some(error);
            return self.snapshot();
        }
        let previous = std::mem::replace(&mut self.settings, settings);
        let mut saved = false;
        let mut reloaded = false;
        let reason = |error| match error { StartError::Idle(e) | StartError::Failed(e) => e };
        let result = (|| -> Result<(), String> {
            self.persist_checked()?;
            saved = true;
            if android {
                // A DNS toggle does not need to replace the active VPN or its fd.
                self.reload_android_config(kernel).map_err(reason)?;
                return Ok(());
            }
            if kernel.running() {
                self.reload(kernel, self.takeover.tun, None).map_err(reason)?;
                reloaded = true;
            } else {
                self.runtime_base = None;
            }
            // A live macOS reload already published the App Group configuration.
            if !reloaded || self.platform == ClientPlatform::Ios {
                kernel.set_engine(self.engine);
                kernel.select_packet_profile(&self.effective_config()?)?;
            }
            Ok(())
        })();
        if let Err(mut error) = result {
            self.settings = previous;
            if saved {
                if let Err(restore) = self.persist_checked() {
                    error.push_str(&format!("；恢复设置失败：{restore}"));
                }
            }
            if reloaded {
                if let Err(StartError::Idle(restore) | StartError::Failed(restore)) = self.reload(kernel, self.takeover.tun, None) {
                    error.push_str(&format!("；恢复运行配置失败：{restore}"));
                }
            }
            self.input_error = Some(error);
        }
        nodes::set_probe(&self.settings.test_url, self.settings.test_timeout_ms_or_default());
        self.recompute_effective();
        self.publish(kernel)
    }

    fn save_live_desktop_settings(
        &mut self,
        settings: KernelSettings,
        kernel: &mut dyn KernelLaunch,
        proxy: &mut dyn SystemProxy,
        tun: &mut dyn TunGrant,
        vpn: &mut dyn VpnGrant,
    ) -> ProfileSnapshot {
        let previous = std::mem::replace(&mut self.settings, settings);
        let tun_on = self.takeover.tun;
        let reason = |error| match error {
            StartError::Idle(message) | StartError::Failed(message) => message,
        };
        let mut applied = false;
        let result = (|| -> Result<u16, String> {
            let port = self.reload(kernel, tun_on, None).map_err(reason)?;
            applied = true;
            self.persist_checked()?;
            Ok(port)
        })();
        match result {
            Ok(port) => {
                if self.takeover.system_proxy {
                    let mut model = self.link_model();
                    takeover::set_system_proxy_with_settings(
                        &mut model, true, Some(port), &self.settings.system_proxy, proxy,
                    );
                    self.apply_model(model);
                }
            }
            Err(mut error) => {
                self.settings = previous;
                if (applied || !kernel.running())
                    && let Err(restore) = self.reload(kernel, tun_on, None).map_err(reason)
                {
                    error.push_str(&format!("；恢复运行配置失败：{restore}"));
                    kernel.stop_kernel();
                    self.runtime_base = None;
                    let mut model = self.link_model();
                    takeover::fail_kernel(&mut model, proxy, tun, vpn, error.clone());
                    self.apply_model(model);
                } else {
                    self.pending_failure_hint = None;
                }
                self.append_logs(vec![diagnostics::failure_log(&error)]);
                self.input_error = Some(error);
            }
        }
        nodes::set_probe(&self.settings.test_url, self.settings.test_timeout_ms_or_default());
        self.recompute_effective();
        self.publish(kernel)
    }

    fn save_inbound_settings(
        &mut self,
        settings: KernelSettings,
        kernel: &mut dyn KernelLaunch,
        proxy: &mut dyn SystemProxy,
        tun: &mut dyn TunGrant,
        vpn: &mut dyn VpnGrant,
    ) -> ProfileSnapshot {
        let mac = self.platform == ClientPlatform::MacPacketTunnel;
        let packet = mac || self.platform == ClientPlatform::Ios;
        let running = if packet {
            match self.refresh_packet_settings_session(kernel) {
                Ok(running) => running,
                Err(error) => {
                    self.input_error = Some(error);
                    return self.snapshot();
                }
            }
        } else {
            kernel.running()
        };
        let original_session = mac.then(|| kernel.packet_session_start()).flatten();
        let previous = std::mem::replace(&mut self.settings, settings);
        let mut restore = None;
        let mut saved = false;
        let mut live_port = None;
        let mut recovery_changed = false;
        let result = (|| -> Result<(Option<String>, Option<i64>), String> {
            let (candidate, port) = self.kernel_yaml(true, None).map_err(|error| match error {
                StartError::Idle(message) | StartError::Failed(message) => message,
            })?;
            let parsed: Value = serde_yaml::from_str(&candidate).map_err(|_| content_error())?;
            let port_changed = previous.mixed_port != self.settings.mixed_port;
            if previous.allow_lan != self.settings.allow_lan {
                validate_lan_binding(&parsed)?;
            }

            // The OS can start an older App Group version before the app
            // has a runtime_base. Read the actual Packet Tunnel policy
            // for rollback instead of assuming it matches the saved profile.
            let live = (packet && running).then(|| kernel.live_packet_config()).transpose()?;
            live_port = live.as_ref().and_then(|config| config["mixed-port"].as_i64());
            let mut base = self.runtime_base.as_deref().filter(|_| running)
                .map(serde_yaml::from_str::<Value>).transpose().map_err(|_| content_error())?;
            let mut patch = serde_json::Map::new();
            let mut undo = serde_json::Map::new();
            for field in previous.changed_inbound_fields(&self.settings) {
                let after = inbound_patch_value(&parsed, field)?;
                if running {
                    let before = if let Some(live) = &live {
                        let value = live.get(field).ok_or_else(content_error)?;
                        if value.is_null() { serde_json::json!([]) } else { value.clone() }
                    } else {
                        inbound_patch_value(base.as_ref().ok_or(KERNEL_DOWN)?, field)?
                    };
                    undo.insert(field.into(), before);
                    patch.insert(field.into(), after);
                }
                if let Some(base) = &mut base {
                    let map = base.as_mapping_mut().ok_or_else(content_error)?;
                    let key = Value::String(field.into());
                    if let Some(value) = parsed.get(field) {
                        map.insert(key, value.clone());
                    } else {
                        map.remove(&key);
                    }
                }
            }
            let updated = base.map(|value| serde_yaml::to_string(&value)).transpose().map_err(|_| content_error())?;
            if mac && previous.auto_connect != self.settings.auto_connect {
                kernel.set_packet_recovery(self.settings.auto_connect)?;
                recovery_changed = true;
            }
            if !patch.is_empty() {
                let current = (!packet).then(|| self.effective_config()).transpose()?;
                let requested = updated.as_deref().filter(|_| !packet)
                    .map(|base| self.filtered_runtime_yaml(base)).transpose()?;
                let applied = kernel.patch_inbound_config(&patch, requested.as_deref());
                if !matches!(applied, Err(nodes::ConfigRequestError::Rejected(_))) {
                    restore = Some((undo, current));
                }
                applied.map_err(nodes::ConfigRequestError::into_message)?;
            }
            self.persist_checked()?;
            saved = true;
            if packet {
                kernel.set_engine(self.engine);
                kernel.publish_packet_inbound_config(&self.filtered_runtime_yaml(&candidate)?)?;
            }
            Ok((updated, port_changed.then_some(i64::from(port))))
        })();
        match result {
            Ok((base, port)) => {
                self.runtime_base = base;
                self.mixed_port = port.or(live_port).or(self.mixed_port);
            }
            Err(mut error) => {
                self.settings = previous;
                let mut rollback_failed = false;
                if let Some((fields, yaml)) = restore {
                    let session_changed = original_session.is_some()
                        && self.refresh_packet_settings_session(kernel).is_ok()
                        && kernel.packet_session_start() != original_session;
                    if session_changed {
                        self.runtime_base = None;
                        live_port = None;
                    } else if let Err(rollback) = kernel.patch_inbound_config(&fields, yaml.as_deref()) {
                        error.push_str(&format!("；恢复运行配置失败：{}", rollback.into_message()));
                        rollback_failed = true;
                    }
                }
                if recovery_changed && let Err(recovery) = kernel.set_packet_recovery(self.settings.auto_connect) {
                    error.push_str(&format!("；恢复 VPN 自动恢复设置失败：{recovery}"));
                }
                if saved && let Err(restore) = self.persist_checked() {
                    error.push_str(&format!("；恢复设置失败：{restore}"));
                }
                if packet {
                    self.mixed_port = live_port.or(self.mixed_port);
                    if rollback_failed {
                        if let Err(disconnect) = kernel.disconnect_packet_tunnel() {
                            error.push_str(&format!("；断开 VPN 失败：{disconnect}"));
                        }
                        if let Err(status) = self.refresh_packet_settings_session(kernel) {
                            self.packet_status_error = Some(status);
                            self.packet_session_state = PacketSessionState::Unknown;
                        }
                    }
                } else if rollback_failed || !kernel.running() {
                    self.stop_android_rust_kernel(kernel);
                    self.runtime_base = None;
                    let mut model = self.link_model();
                    takeover::fail_kernel(&mut model, proxy, tun, vpn, error.clone());
                    self.apply_model(model);
                }
                self.append_logs(vec![diagnostics::failure_log(&error)]);
                self.input_error = Some(error);
            }
        }
        nodes::set_probe(&self.settings.test_url, self.settings.test_timeout_ms_or_default());
        self.publish(kernel)
    }

    fn refresh_packet_settings_session(&mut self, kernel: &mut dyn KernelLaunch) -> Result<bool, String> {
        kernel.refresh_packet_status()?;
        let running = kernel.running();
        self.connected = running;
        self.takeover.vpn = running;
        self.packet_session_state = if running { PacketSessionState::Connected } else { PacketSessionState::Disconnected };
        self.packet_controller_ready = kernel.controller().is_some();
        self.packet_status_error = None;
        Ok(running)
    }

    pub fn save_settings(
        &mut self,
        mut settings: KernelSettings,
        kernel: &mut dyn KernelLaunch,
        proxy: &mut dyn SystemProxy,
        tun: &mut dyn TunGrant,
        vpn: &mut dyn VpnGrant,
    ) -> ProfileSnapshot {
        // A preview-confirmed request edits only the DNS switch. The UI sends
        // the whole snapshot and materializes some defaults (e.g. None → true).
        // Preserve every other native value, including concurrent edits.
        if settings.dns_impact_guard.is_some() {
            settings = KernelSettings {
                dns_override: settings.dns_override,
                dns_impact_guard: settings.dns_impact_guard,
                ..self.settings.clone()
            };
        }
        // The Kill Switch has its own guarded setter (R5).
        settings.kill_switch = self.settings.kill_switch;
        settings.kill_switch_allow_lan = self.settings.kill_switch_allow_lan;
        if settings.node_probe != self.settings.node_probe {
            self.node_probe_suppressed = false;
        }
        self.save_device_settings(settings, kernel, proxy, tun, vpn)
    }

    /// Device Kill Switch (R5). Turning it off while blocking lifts the block
    /// and releases the takeover first; the settings save then reloads the
    /// kernel where the switch lives in its config (Linux Rust).
    pub fn set_kill_switch(
        &mut self,
        enabled: bool,
        allow_lan: bool,
        kernel: &mut dyn KernelLaunch,
        proxy: &mut dyn SystemProxy,
        tun: &mut dyn TunGrant,
        vpn: &mut dyn VpnGrant,
    ) -> ProfileSnapshot {
        if !enabled && self.kill_switch_block.is_some() {
            self.restore_network(kernel, proxy, tun, vpn);
        }
        let mut settings = self.settings.clone();
        settings.kill_switch = enabled;
        settings.kill_switch_allow_lan = enabled && allow_lan;
        self.save_device_settings(settings, kernel, proxy, tun, vpn)
    }

    fn save_device_settings(
        &mut self,
        settings: KernelSettings,
        kernel: &mut dyn KernelLaunch,
        proxy: &mut dyn SystemProxy,
        tun: &mut dyn TunGrant,
        vpn: &mut dyn VpnGrant,
    ) -> ProfileSnapshot {
        let user_agent = match normalize_subscription_user_agent(&settings.subscription_user_agent) {
            Ok(value) => value,
            Err(message) => { self.input_error = Some(message); return self.snapshot(); }
        };
        // The mixed-port clash is only checked when a listener port changes, so a port that
        // collides after a profile switch never blocks unrelated saves (the kernel still reports the bind).
        let ports_changed = settings.listener_ports() != self.settings.listener_ports();
        let mixed = if ports_changed {
            let config = self.config_values();
            Some(
                settings
                    .mixed_port
                    .filter(|port| *port > 0)
                    .map(i64::from)
                    .or(config.mixed_port)
                    .unwrap_or(FALLBACK_MIXED_PORT),
            )
        } else {
            None
        };
        if let Err(message) = settings.validate(mixed) {
            self.input_error = Some(message);
            return self.snapshot();
        }
        let mut settings = settings.normalized();
        settings.subscription_user_agent = user_agent;
        self.input_error = None;
        let reviewed = settings.dns_impact_guard.take();
        let guarded_toggle = reviewed.is_some();
        let dns_changed = settings.dns_override != self.settings.dns_override;
        if dns_changed {
            // A refresh can finish after the preview and before this command
            // takes the session lock. Never apply a decision to different DNS.
            let impact = self.config_values().dns_impact;
            if impact.invalid || reviewed.is_some_and(|value| value != impact.fingerprint) {
                self.input_error = Some(content_error());
                return self.snapshot();
            }
            if settings.dns_override && !impact.fingerprint.is_empty()
                && let Some(index) = self.active_id.as_deref().and_then(|id| self.index_of(id))
                && !self.can_restore_profile_dns(&self.profiles[index], &self.profiles[index].content, kernel)
            {
                self.input_error = Some(content_error());
                return self.snapshot();
            }
        }
        let requested_kernel = settings.kernel_part();
        let mut previous_kernel = self.settings.kernel_part();
        let restart = requested_kernel != previous_kernel;
        if restart && self.platform == ClientPlatform::Desktop && kernel.running() {
            return self.save_live_desktop_settings(settings, kernel, proxy, tun, vpn);
        }
        let packet_inbound = matches!(self.platform, ClientPlatform::Ios | ClientPlatform::MacPacketTunnel)
            && self.active_id.is_some()
            && self.settings.changed_inbound_fields(&settings).next().is_some();
        let android_inbound = self.platform == ClientPlatform::Android && self.connected
            && self.takeover.vpn && self.runtime_base.is_some();
        if dns_changed && self.active_id.is_some()
            && (matches!(self.platform, ClientPlatform::Ios | ClientPlatform::MacPacketTunnel)
                || (android_inbound && kernel.running()))
        {
            let mut toggle = self.settings.clone();
            toggle.dns_override = settings.dns_override;
            if guarded_toggle || settings == toggle {
                return self.save_mobile_settings_with_reload(settings, kernel);
            }
        }
        if restart && (packet_inbound || android_inbound) {
            previous_kernel.allow_lan = settings.allow_lan;
            previous_kernel.mixed_port = settings.mixed_port;
            previous_kernel.lan_auth.clone_from(&requested_kernel.lan_auth);
            previous_kernel.lan_allowed_ips.clone_from(&requested_kernel.lan_allowed_ips);
            if self.engine == Engine::Rust && requested_kernel == previous_kernel
                && (packet_inbound || kernel.running())
            {
                return self.save_inbound_settings(settings, kernel, proxy, tun, vpn);
            }
            if self.platform == ClientPlatform::Ios {
                return self.save_mobile_settings_with_reload(settings, kernel);
            }
        }
        if self.platform == ClientPlatform::MacPacketTunnel && self.settings.auto_connect != settings.auto_connect {
            if let Err(error) = kernel.set_packet_recovery(settings.auto_connect) {
                self.input_error = Some(error);
                return self.publish(kernel);
            }
        }
        let proxy_changed = settings.system_proxy != self.settings.system_proxy;
        let previous = std::mem::replace(&mut self.settings, settings);
        if self.persist_checked().is_err() {
            self.settings = previous;
            self.input_error = Some(persist_error());
            return self.snapshot();
        }
        nodes::set_probe(&self.settings.test_url, self.settings.test_timeout_ms_or_default());
        self.recompute_effective();
        if !kernel.running() {
            return self.publish(kernel);
        }
        if self.platform == ClientPlatform::Android {
            if !restart || !self.connected || !self.takeover.vpn {
                return self.publish(kernel);
            }
            self.force_launch = true;
            let snapshot = self.restart_android(kernel, vpn);
            self.force_launch = false;
            return snapshot;
        }
        if !restart {
            if proxy_changed && self.takeover.system_proxy {
                let port = self
                    .mixed_port
                    .and_then(|p| u16::try_from(p).ok())
                    .filter(|p| *p > 0);
                if let Some(port) = port {
                    let mut model = self.link_model();
                    takeover::set_system_proxy_with_settings(
                        &mut model,
                        true,
                        Some(port),
                        &self.settings.system_proxy,
                        proxy,
                    );
                    self.apply_model(model);
                }
            }
            return self.publish(kernel);
        }
        let tun_on = self.takeover.tun;
        match self.reload(kernel, tun_on, None) {
            Ok(port) => {
                if self.takeover.system_proxy {
                    let mut model = self.link_model();
                    takeover::set_system_proxy_with_settings(
                        &mut model,
                        true,
                        Some(port),
                        &self.settings.system_proxy,
                        proxy,
                    );
                    self.apply_model(model);
                }
            }
            Err(StartError::Idle(message)) => {
                self.home_failure = Some(message);
                self.connected = false;
                self.remember_current_failure();
            }
            Err(StartError::Failed(message)) => {
                if kernel.running() {
                    self.home_failure = Some(message);
                    self.remember_current_failure();
                } else {
                    let mut model = self.link_model();
                    takeover::fail_kernel(&mut model, proxy, tun, vpn, message);
                    self.apply_model(model);
                    self.remember_current_failure();
                }
            }
        }
        self.publish(kernel)
    }

    fn record_delays(&mut self, profile_id: &str, groups: &[(String, Vec<String>)], results: Vec<NodeDelay>) {
        let marks: BTreeMap<String, Option<u64>> = results
            .into_iter()
            .map(|item| (item.name, item.delay_ms))
            .collect();
        let profile_slot = self.delays.entry(profile_id.to_string()).or_default();
        for (group, members) in groups {
            let slot = profile_slot.entry(group.clone()).or_default();
            for name in members {
                let Some(delay) = marks.get(name) else {
                    continue;
                };
                slot.insert(
                    name.clone(),
                    DelayMark {
                        delay_ms: *delay,
                        failed: delay.is_none(),
                    },
                );
            }
        }
    }

    fn delay_target_groups(&self, target: NodesTarget) -> Option<Vec<(String, Vec<String>)>> {
        let document = self.nodes_document(target)?;
        Some(
            nodes::resolved_groups_with_global(&document, &self.runtime_catalog)
                .into_iter()
                .map(|group| {
                    let mut members = group.proxies;
                    if let Some(now) = self.auto_now.get(&group.name) {
                        if !members.iter().any(|item| item == now) {
                            members.push(now.clone());
                        }
                    }
                    (group.name, members)
                })
                .collect(),
        )
    }

    fn tested_groups(&self, target: NodesTarget) -> Option<Vec<(String, Vec<String>)>> {
        let document = self.nodes_document(target)?;
        let mut parsed = nodes::resolved_groups(&document, &self.runtime_catalog);
        if parsed.is_empty() && self.mode.as_deref() == Some("global") {
            if let Some(global) = nodes::global_group(&document, &parsed, &self.runtime_catalog) {
                parsed.push(global);
            }
        }
        Some(
            parsed
                .into_iter()
                .map(|group| {
                    let mut members = group.proxies;
                    if let Some(now) = self.auto_now.get(&group.name) {
                        if !members.iter().any(|item| item == now) {
                            members.push(now.clone());
                        }
                    }
                    (group.name, members)
                })
                .collect(),
        )
    }

    /// Tests every distinct node once and writes the result into every group that lists it.
    /// Each finished node is reported with its `tested`/`total` counters for the
    /// `node-test` progress event.
    #[allow(dead_code)]
    pub fn test_all_with_progress(
        &mut self,
        kernel: &mut dyn KernelLaunch,
        on_progress: &mut dyn FnMut(&str, Option<u64>, bool, usize, usize),
    ) -> ProfileSnapshot {
        self.sync_nodes(kernel);
        if !self.kernel_running {
            self.nodes_error = Some(KERNEL_DOWN.to_string());
            return self.snapshot();
        }
        let Some(target) = self.nodes_target() else {
            self.nodes_error = Some(NEED_PROFILE.to_string());
            return self.snapshot();
        };
        let Some(groups) = self.tested_groups(target) else {
            self.nodes_error = Some(NO_NODES.to_string());
            return self.snapshot();
        };
        let mut unique: Vec<String> = Vec::new();
        let mut seen = BTreeSet::new();
        for (_, members) in &groups {
            for name in members {
                if seen.insert(name.as_str()) {
                    unique.push(name.clone());
                }
            }
        }
        let total = unique.len();
        let profile_id = self.target_id(target);
        let mut tested = 0usize;
        match kernel.probe_delays_with_progress("", &unique, &mut |name, delay, failed| {
            tested += 1;
            on_progress(name, delay, failed, tested, total);
        }) {
            Ok(results) => {
                let target_groups = self.delay_target_groups(target).unwrap_or(groups);
                self.record_delays(&profile_id, &target_groups, results);
                self.nodes_error = None;
            }
            Err(message) => {
                self.nodes_error = Some(if message.is_empty() { KERNEL_DOWN.to_string() } else { message });
            }
        }
        self.snapshot()
    }

    #[allow(dead_code)]
    pub fn test_node(&mut self, node: &str, kernel: &mut dyn KernelLaunch) -> ProfileSnapshot {
        self.sync_nodes(kernel);
        if !self.kernel_running {
            self.nodes_error = Some(KERNEL_DOWN.to_string());
            return self.snapshot();
        }
        let Some(target) = self.nodes_target() else {
            self.nodes_error = Some(NEED_PROFILE.to_string());
            return self.snapshot();
        };
        let Some(groups) = self.delay_target_groups(target) else {
            self.nodes_error = Some(NO_NODES.to_string());
            return self.snapshot();
        };
        let node = node.trim().to_string();
        let profile_id = self.target_id(target);
        match kernel.probe_delays("", std::slice::from_ref(&node)) {
            Ok(results) => {
                self.record_delays(&profile_id, &groups, results);
                self.nodes_error = None;
            }
            Err(message) => {
                self.nodes_error = Some(if message.is_empty() { KERNEL_DOWN.to_string() } else { message });
            }
        }
        self.snapshot()
    }

    fn failed_nodes_for(&self, target: NodesTarget, group: Option<&str>) -> Result<Vec<String>, String> {
        let profile_id = self.target_id(target);
        let profile_delays = self.delays.get(&profile_id);
        match group.map(str::trim).filter(|name| !name.is_empty()) {
            Some(group_name) => {
                let Some(document) = self.nodes_document(target) else {
                    return Err(NO_NODES.to_string());
                };
                let parsed = nodes::resolved_groups_with_global(&document, &self.runtime_catalog);
                let Some(found) = parsed.iter().find(|item| item.name == group_name) else {
                    return Err("没有这个代理组".to_string());
                };
                let mut members = found.proxies.clone();
                if !found.manual {
                    if let Some(now) = self.auto_now.get(&found.name).cloned() {
                        if !members.iter().any(|item| item == &now) {
                            members.push(now);
                        }
                    }
                }
                let group_delays = profile_delays.and_then(|groups| groups.get(&found.name));
                let mut unique = Vec::new();
                let mut seen = BTreeSet::new();
                for name in members {
                    let failed = group_delays
                        .and_then(|marks| marks.get(&name))
                        .is_some_and(|mark| mark.failed);
                    if failed && seen.insert(name.clone()) {
                        unique.push(name);
                    }
                }
                Ok(unique)
            }
            None => {
                let Some(groups) = self.tested_groups(target) else {
                    return Err(NO_NODES.to_string());
                };
                let mut unique = Vec::new();
                let mut seen = BTreeSet::new();
                for (group_name, members) in &groups {
                    let group_delays = profile_delays.and_then(|map| map.get(group_name));
                    for name in members {
                        let failed = group_delays
                            .and_then(|marks| marks.get(name))
                            .is_some_and(|mark| mark.failed);
                        if failed && seen.insert(name.as_str()) {
                            unique.push(name.clone());
                        }
                    }
                }
                Ok(unique)
            }
        }
    }

    /// Phase 1 for the automatic test after a refresh (R6): every reason not
    /// to test (kernel down, no nodes, ...) is a silent skip that leaves the
    /// user-visible node error as it was.
    pub(crate) fn prepare_background_node_test(
        &mut self,
        scope: NodeTestScope<'_>,
        kernel: &mut dyn KernelLaunch,
        session: Option<KernelSession>,
    ) -> Option<NodeTestPlan> {
        let previous = self.nodes_error.clone();
        match self.prepare_node_test(scope, kernel, session) {
            NodeTestPrep::Plan(plan) => Some(plan),
            NodeTestPrep::Immediate(_) => {
                self.nodes_error = previous;
                None
            }
        }
    }

    /// Phase 1 of a lock-free node latency test: validates runtime state under a
    /// short lock and returns the controller/catalog/targets needed to probe
    /// without holding the profile session mutex.
    pub(crate) fn prepare_node_test(
        &mut self,
        scope: NodeTestScope<'_>,
        kernel: &mut dyn KernelLaunch,
        session: Option<KernelSession>,
    ) -> NodeTestPrep {
        self.sync_nodes(kernel);
        if !self.kernel_running {
            self.nodes_error = Some(KERNEL_DOWN.to_string());
            return NodeTestPrep::Immediate(self.snapshot());
        }
        let Some(endpoint) = kernel.controller() else {
            self.nodes_error = Some(KERNEL_DOWN.to_string());
            return NodeTestPrep::Immediate(self.snapshot());
        };
        let Some(target) = self.nodes_target() else {
            self.nodes_error = Some(NEED_PROFILE.to_string());
            return NodeTestPrep::Immediate(self.snapshot());
        };
        let profile_id = self.target_id(target);
        let (nodes, emit_progress) = match scope {
            NodeTestScope::All => {
                let Some(groups) = self.tested_groups(target) else {
                    self.nodes_error = Some(NO_NODES.to_string());
                    return NodeTestPrep::Immediate(self.snapshot());
                };
                let mut unique = Vec::new();
                let mut seen = BTreeSet::new();
                for (_, members) in &groups {
                    for name in members {
                        if seen.insert(name.as_str()) {
                            unique.push(name.clone());
                        }
                    }
                }
                (unique, true)
            }
            NodeTestScope::Group(group) => {
                let Some(document) = self.nodes_document(target) else {
                    self.nodes_error = Some(NO_NODES.to_string());
                    return NodeTestPrep::Immediate(self.snapshot());
                };
                let parsed = nodes::resolved_groups_with_global(&document, &self.runtime_catalog);
                let Some(found) = parsed.iter().find(|item| item.name == group.trim()) else {
                    self.nodes_error = Some("没有这个代理组".to_string());
                    return NodeTestPrep::Immediate(self.snapshot());
                };
                let mut members = found.proxies.clone();
                if !found.manual {
                    if let Some(now) = self.auto_now.get(&found.name).cloned() {
                        if !members.iter().any(|item| item == &now) {
                            members.push(now);
                        }
                    }
                }
                let mut seen = BTreeSet::new();
                members.retain(|name| seen.insert(name.clone()));
                (members, true)
            }
            NodeTestScope::Single(node) => {
                if self.delay_target_groups(target).is_none() {
                    self.nodes_error = Some(NO_NODES.to_string());
                    return NodeTestPrep::Immediate(self.snapshot());
                }
                let trimmed = node.trim();
                if trimmed.is_empty() {
                    self.nodes_error = None;
                    return NodeTestPrep::Immediate(self.snapshot());
                }
                (vec![trimmed.to_string()], false)
            }
            NodeTestScope::Failed(group) => match self.failed_nodes_for(target, group) {
                Ok(nodes) => (nodes, true),
                Err(message) => {
                    self.nodes_error = Some(message);
                    return NodeTestPrep::Immediate(self.snapshot());
                }
            },
        };
        if nodes.is_empty() {
            self.nodes_error = None;
            return NodeTestPrep::Immediate(self.snapshot());
        }
        NodeTestPrep::Plan(NodeTestPlan {
            endpoint,
            catalog: Arc::clone(&self.runtime_catalog),
            profile_id,
            session,
            nodes,
            emit_progress,
        })
    }

    /// Phase 3 of a lock-free node latency test: commits probe results only if
    /// the active profile, running kernel session, and controller still match
    /// Phase 1 so cancelled or stale runs never overwrite fresh state.
    pub(crate) fn finish_node_test(
        &mut self,
        plan: &NodeTestPlan,
        outcome: Result<Vec<NodeDelay>, String>,
        kernel: &mut dyn KernelLaunch,
        current_session: Option<KernelSession>,
    ) -> bool {
        let current_target = self.nodes_target().map(|target| self.target_id(target));
        let still_valid = self.kernel_running
            && kernel.running()
            && current_target.as_deref() == Some(plan.profile_id.as_str())
            && current_session == plan.session
            && kernel.controller().as_ref() == Some(&plan.endpoint);
        if !still_valid {
            return false;
        }
        match outcome {
            Ok(results) => {
                if let Some(target) = self.nodes_target() {
                    let groups = self.delay_target_groups(target).unwrap_or_default();
                    self.record_delays(&plan.profile_id, &groups, results);
                }
                self.nodes_error = None;
            }
            Err(message) => {
                self.nodes_error = Some(if message.is_empty() {
                    KERNEL_DOWN.to_string()
                } else {
                    message
                });
            }
        }
        true
    }

    pub fn close_connections(&mut self, id: Option<&str>, kernel: &mut dyn KernelLaunch) -> ProfileSnapshot {
        if let Some(endpoint) = kernel.controller() {
            if let Err(message) = diagnostics::close_connections(&endpoint, id) {
                self.notice = Some(message);
            }
        }
        self.publish(kernel)
    }

    /// Closes every connection (`None`) or exactly the listed ones (R30). Failed
    /// ids are counted in the notice; closed ones leave the next snapshot.
    pub fn close_connection_set(&mut self, ids: Option<&[String]>, kernel: &mut dyn KernelLaunch) -> ProfileSnapshot {
        let Some(endpoint) = kernel.controller() else {
            self.notice = Some(KERNEL_DOWN.to_string());
            return self.snapshot();
        };
        let outcome = match ids {
            None => diagnostics::close_connections(&endpoint, None),
            Some(ids) => diagnostics::close_connection_list(&endpoint, ids).and_then(|failed| match failed {
                0 => Ok(()),
                failed => Err(format!("{failed} 条连接没有关闭")),
            }),
        };
        // Each call reports its own outcome, so a later success clears an earlier failure count.
        self.notice = outcome.err();
        self.publish(kernel)
    }

    /// Full rule list from the active profile, keys computed over the original order.
    fn active_config_rules(&self) -> Vec<diagnostics::ConfigRule> {
        let Some(active) = self.active_id.as_deref() else {
            return Vec::new();
        };
        let target = if active == CUSTOM_PROFILE_ID {
            NodesTarget::Custom
        } else if let Some(index) = self.profiles.iter().position(|profile| profile.id == active) {
            NodesTarget::Profile(index)
        } else {
            return Vec::new();
        };
        let Some(value) = self.nodes_document(target) else {
            return Vec::new();
        };
        diagnostics::config_rules(&value)
    }

    pub fn rules(&mut self, kernel: &mut dyn KernelLaunch) -> RulesSnapshot {
        let disabled = self.disabled_rules.iter().cloned().collect();
        let config = self.active_config_rules();
        match kernel.controller() {
            Some(endpoint) => match diagnostics::fetch_rules(&endpoint) {
                Ok(kernel_rules) => RulesSnapshot {
                    rules: diagnostics::rule_rows(&config, &kernel_rules, &self.disabled_rules),
                    error: None,
                    disabled,
                },
                Err(message) => RulesSnapshot {
                    rules: diagnostics::rule_rows(&config, &[], &self.disabled_rules),
                    error: Some(message),
                    disabled,
                },
            },
            None => RulesSnapshot {
                rules: Vec::new(),
                error: Some(KERNEL_DOWN.to_string()),
                disabled,
            },
        }
    }

    /// Captures the controller endpoint, full config rules, disabled rule keys, and
    /// unfiltered runtime YAML under a short lock so `match_rule` can run in `spawn_blocking`.
    pub fn rule_match_context(
        &mut self,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<RuleMatchContext, String> {
        let Some(endpoint) = kernel.controller() else {
            return Err(KERNEL_DOWN.to_string());
        };
        let config_rules = self.active_config_rules();
        let disabled_rules = self.disabled_rules.clone();
        let config_yaml = match &self.runtime_base {
            Some(base) => base.clone(),
            None => self.effective_config().unwrap_or_default(),
        };
        Ok(RuleMatchContext {
            endpoint,
            config_rules,
            disabled_rules,
            config_yaml,
        })
    }

    /// Temporarily disables or re-enables one rule. The filtered runtime config is
    /// hot-reloaded; unknown keys and failed reloads leave the previous key set.
    pub fn set_rule_disabled(
        &mut self,
        command: RuleToggle,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<RulesSnapshot, String> {
        self.sync_runtime(kernel);
        if !self.kernel_running {
            return Err(KERNEL_DOWN.to_string());
        }
        let key = command.key.trim().to_string();
        if !self.active_config_rules().iter().any(|rule| rule.key == key) {
            return Err("没有这条规则".to_string());
        }
        let previous = self.disabled_rules.clone();
        let changed = if command.disabled {
            self.disabled_rules.insert(key)
        } else {
            self.disabled_rules.remove(&key)
        };
        if !changed {
            return Ok(self.rules(kernel));
        }
        let tun = self.takeover.tun;
        let outcome = match self.runtime_base.clone() {
            Some(base) => diagnostics::filter_disabled_rules(&base, &self.disabled_rules)
                .and_then(|yaml| kernel.reload_config(&yaml)),
            None => match self.kernel_yaml(tun, None) {
                Ok((base, _)) => diagnostics::filter_disabled_rules(&base, &self.disabled_rules)
                    .and_then(|yaml| kernel.reload_config(&yaml)),
                Err(StartError::Idle(message)) | Err(StartError::Failed(message)) => Err(message),
            },
        };
        if let Err(message) = outcome {
            self.disabled_rules = previous;
            return Err(message);
        }
        Ok(self.rules(kernel))
    }

    pub fn providers(&mut self, kernel: &mut dyn KernelLaunch) -> ProvidersSnapshot {
        let Some(endpoint) = kernel.controller() else {
            return ProvidersSnapshot { providers: Vec::new(), error: Some(KERNEL_DOWN.to_string()) };
        };
        match diagnostics::fetch_providers(&endpoint) {
            Ok(providers) => ProvidersSnapshot { providers, error: None },
            Err(message) => ProvidersSnapshot { providers: Vec::new(), error: Some(message) },
        }
    }

    /// The controller endpoint for slow calls made without holding the session lock.
    pub fn controller_of(kernel: &mut dyn KernelLaunch) -> Option<ControllerEndpoint> {
        kernel.controller()
    }

    /// Clears a cache on the active controller. Smart history is scoped to the profile shown to the user.
    pub fn flush_cache(&mut self, which: &str, profile_id: Option<&str>, kernel: &mut ProcessRuntime) -> ProfileSnapshot {
        let Some(endpoint) = kernel.controller() else {
            self.notice = Some(KERNEL_DOWN.to_string());
            return self.snapshot();
        };
        let result = match which {
            "smart" if profile_id.is_none() || profile_id != self.active_id.as_deref() => {
                Err("当前配置已变更，请重新打开代理组".to_string())
            }
            "smart" if !kernel.identity().is_some_and(|identity| identity.engine == Engine::Rust) => {
                Err("当前内核不支持清除 Smart 历史".to_string())
            }
            "smart" => kernel.clear_smart_history(&endpoint, profile_id.expect("active profile verified above")),
            "fakeip" => diagnostics::flush_cache(&endpoint, "fakeip"),
            _ => diagnostics::flush_cache(&endpoint, "dns"),
        };
        self.notice = result.err();
        self.publish(kernel)
    }

    pub fn clear_logs(&mut self) -> ProfileSnapshot {
        self.logs.clear();
        self.snapshot()
    }

    /// Updates `settings.log_level` persistently and applies it live via
    /// `PATCH /configs {"log-level": ...}` when the kernel is running (R8).
    pub fn set_runtime_log_level(
        &mut self,
        level: &str,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<RuntimeLogLevelResult, String> {
        let normalized = level.trim().to_ascii_lowercase();
        if !matches!(
            normalized.as_str(),
            "debug" | "info" | "warning" | "error" | "silent"
        ) {
            return Err("不支持的日志级别".to_string());
        }
        self.settings.log_level = Some(normalized.clone());
        self.recompute_effective();
        self.persist();

        let applied_live = if kernel.running() {
            if let Some(endpoint) = kernel.controller() {
                let ok = nodes::patch_log_level(&endpoint, &normalized).is_ok();
                if ok {
                    if let Some(base) = self.runtime_base.as_deref() {
                        if let Ok(mut value) = serde_yaml::from_str::<Value>(base) {
                            if let Some(map) = value.as_mapping_mut() {
                                map.insert(
                                    Value::String("log-level".to_string()),
                                    Value::String(normalized.clone()),
                                );
                                if let Ok(updated) = serde_yaml::to_string(&value) {
                                    self.runtime_base = Some(updated);
                                }
                            }
                        }
                    }
                }
                ok
            } else {
                false
            }
        } else {
            false
        };

        Ok(RuntimeLogLevelResult {
            level: normalized,
            applied_live,
            snapshot: self.snapshot(),
        })
    }

    /// Resolves deterministic `CustomNode.id -> runtime_name` mapping for the
    /// currently active profile (standalone or subscription overlay) (R7).
    pub fn custom_node_runtime_names(&self) -> std::collections::HashMap<String, String> {
        if self.active_id.as_deref() == Some(CUSTOM_PROFILE_ID) {
            return custom_nodes::resolve_standalone_runtime_names(&self.custom_nodes)
                .unwrap_or_default();
        }
        if !self.custom_nodes.overlay_enabled || !self.custom_nodes.has_enabled_nodes() {
            return std::collections::HashMap::new();
        }
        if let Some(profile) = self
            .active_id
            .as_deref()
            .and_then(|id| self.profiles.iter().find(|p| p.id == id))
        {
            if let Ok(prepared) = self.prepare_profile_pipeline(
                &profile.content,
                &profile.id,
                &profile.name,
                &profile.override_ids,
                &profile.applied_override,
                ChainApplyOptions::default(),
            ) {
                return custom_nodes::resolve_overlay_runtime_names(
                    &prepared.yaml,
                    &self.custom_nodes,
                )
                .unwrap_or_default();
            }
        }
        std::collections::HashMap::new()
    }

    /// Directly probes one custom node by its stable `CustomNode.id` (R7).
    pub fn test_custom_node(
        &mut self,
        id: &str,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<CustomNodeDelayResult, String> {
        self.sync_nodes(kernel);
        let Some(node) = self.custom_nodes.nodes.iter().find(|n| n.id == id).cloned() else {
            return Err("未找到该自建节点".to_string());
        };
        if !self.kernel_running || !self.connected {
            return Err("请先连接代理后再测速".to_string());
        }
        if !node.enabled {
            return Ok(CustomNodeDelayResult {
                id: node.id,
                name: node.name,
                runtime_name: None,
                delay_ms: None,
                failed: true,
                error: Some("节点已停用，启用后才能测速".to_string()),
            });
        }
        let runtime_names = self.custom_node_runtime_names();
        let Some(runtime_name) = runtime_names.get(&node.id).cloned() else {
            return Ok(CustomNodeDelayResult {
                id: node.id,
                name: node.name,
                runtime_name: None,
                delay_ms: None,
                failed: true,
                error: Some("节点未注入当前运行配置，请检查叠加开关或前置节点配置".to_string()),
            });
        };
        let results = kernel.probe_delays("", std::slice::from_ref(&runtime_name))?;
        let delay_ms = results.first().and_then(|item| item.delay_ms);
        if let Some(target) = self.nodes_target() {
            if let Some(groups) = self.delay_target_groups(target) {
                let profile_id = self.target_id(target);
                self.record_delays(&profile_id, &groups, results);
            }
        }
        Ok(CustomNodeDelayResult {
            id: node.id,
            name: node.name,
            runtime_name: Some(runtime_name),
            delay_ms,
            failed: delay_ms.is_none(),
            error: None,
        })
    }

    /// Directly probes all enabled custom nodes using the concurrent delay pool (R7).
    pub fn test_all_custom_nodes(
        &mut self,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<Vec<CustomNodeDelayResult>, String> {
        self.sync_nodes(kernel);
        if !self.kernel_running || !self.connected {
            return Err("请先连接代理后再测速".to_string());
        }
        let enabled_nodes: Vec<CustomNode> = self
            .custom_nodes
            .nodes
            .iter()
            .filter(|node| node.enabled)
            .cloned()
            .collect();
        if enabled_nodes.is_empty() {
            return Ok(Vec::new());
        }
        let runtime_names = self.custom_node_runtime_names();
        let mut to_probe: Vec<String> = Vec::new();
        for node in &enabled_nodes {
            if let Some(runtime_name) = runtime_names.get(&node.id) {
                if !to_probe.contains(runtime_name) {
                    to_probe.push(runtime_name.clone());
                }
            }
        }
        let mut delay_by_name: std::collections::HashMap<String, Option<u64>> =
            std::collections::HashMap::new();
        if !to_probe.is_empty() {
            let results = kernel.probe_delays("", &to_probe)?;
            for item in &results {
                delay_by_name.insert(item.name.clone(), item.delay_ms);
            }
            if let Some(target) = self.nodes_target() {
                if let Some(groups) = self.delay_target_groups(target) {
                    let profile_id = self.target_id(target);
                    self.record_delays(&profile_id, &groups, results);
                }
            }
        }
        Ok(enabled_nodes
            .into_iter()
            .map(|node| match runtime_names.get(&node.id).cloned() {
                Some(runtime_name) => {
                    let delay_ms = delay_by_name.get(&runtime_name).copied().flatten();
                    CustomNodeDelayResult {
                        id: node.id,
                        name: node.name,
                        runtime_name: Some(runtime_name),
                        delay_ms,
                        failed: delay_ms.is_none(),
                        error: None,
                    }
                }
                None => CustomNodeDelayResult {
                    id: node.id,
                    name: node.name,
                    runtime_name: None,
                    delay_ms: None,
                    failed: true,
                    error: Some("节点未注入当前运行配置，请检查叠加开关或前置节点配置".to_string()),
                },
            })
            .collect())
    }

    /// Exports one custom node as a standard share URI or graceful YAML fallback (R7).
    pub fn export_custom_node_share(&self, id: &str) -> Result<custom_nodes::CustomNodeShare, String> {
        let Some(node) = self.custom_nodes.nodes.iter().find(|node| node.id == id) else {
            return Err("未找到该自建节点".to_string());
        };
        Ok(custom_nodes::export_node_share(node))
    }

    fn custom_nodes_warnings(&self) -> Vec<CustomNodeWarning> {
        if self.active_id.as_deref() == Some(CUSTOM_PROFILE_ID) {
            if self.custom_nodes.nodes.is_empty() {
                return Vec::new();
            }
            return match custom_nodes::generate_standalone_yaml(&self.custom_nodes) {
                Ok(result) => result.warnings,
                Err(message) => vec![CustomNodeWarning {
                    code: "standalone_error".to_string(),
                    node_id: None,
                    rule_id: None,
                    message,
                }],
            };
        }
        if !self.custom_nodes.overlay_enabled || !self.custom_nodes.has_enabled_nodes() {
            return Vec::new();
        }
        if let Some(profile) = self
            .active_id
            .as_deref()
            .and_then(|id| self.profiles.iter().find(|p| p.id == id))
        {
            if let Ok(prepared) = self.prepare_profile_pipeline(
                &profile.content,
                &profile.id,
                &profile.name,
                &profile.override_ids,
                &profile.applied_override,
                ChainApplyOptions::default(),
            ) {
                return match custom_nodes::inject_overlay(&prepared.yaml, &self.custom_nodes) {
                    Ok(result) => result.warnings,
                    Err(message) => vec![CustomNodeWarning {
                        code: "overlay_error".to_string(),
                        node_id: None,
                        rule_id: None,
                        message,
                    }],
                };
            }
        }
        match custom_nodes::validate_dialer_cycles(&self.custom_nodes.nodes) {
            Ok(()) => Vec::new(),
            Err(message) => vec![CustomNodeWarning {
                code: "dialer_cycle".to_string(),
                node_id: None,
                rule_id: None,
                message,
            }],
        }
    }

    fn maybe_auto_activate_custom_profile(&mut self) {
        if self.profiles.is_empty()
            && self.active_id.is_none()
            && self.custom_nodes.has_enabled_nodes()
        {
            self.active_id = Some(CUSTOM_PROFILE_ID.to_string());
        }
    }

    fn live_reload_tun_params(
        &self,
        kernel: &dyn KernelLaunch,
        takeover: Takeover,
        runtime_base: Option<&str>,
    ) -> (bool, Option<i32>) {
        if self.platform == ClientPlatform::Android && takeover.vpn {
            if self.engine == Engine::Rust {
                return (true, kernel.tun_fd());
            }
            let fd = runtime_base
                .and_then(|yaml| serde_yaml::from_str::<Value>(yaml).ok())
                .and_then(|doc| read_i64(&doc["tun"], "file-descriptor"))
                .and_then(|val| i32::try_from(val).ok());
            (true, fd)
        } else {
            (takeover.tun, None)
        }
    }

    fn rollback_custom_mutation(
        &mut self,
        point: BookRestorePoint,
        was_connected: bool,
        was_live: bool,
        takeover_before: Takeover,
        endpoint_before: Option<ProxyEndpoint>,
        release_before: Option<PlatformRelease>,
        runtime_base_before: Option<String>,
        disabled_rules_before: BTreeSet<String>,
        need_reload: bool,
        kernel: &mut dyn KernelLaunch,
    ) {
        self.apply_restore_point(point.clone());
        self.restore_session(
            takeover_before,
            endpoint_before.clone(),
            release_before.clone(),
            was_connected,
        );
        self.runtime_base = runtime_base_before.clone();
        self.disabled_rules = disabled_rules_before.clone();
        let _ = self.persist_checked();
        if was_live && (need_reload || !kernel.running()) {
            let (tun_enable, fd) =
                self.live_reload_tun_params(kernel, takeover_before, runtime_base_before.as_deref());
            let _ = self.reload(kernel, tun_enable, fd);
            self.apply_restore_point(point);
            self.restore_session(takeover_before, endpoint_before, release_before, was_connected);
            self.runtime_base = runtime_base_before;
            self.disabled_rules = disabled_rules_before;
            let _ = self.persist_checked();
        }
    }

    fn mutate_custom_nodes<F>(
        &mut self,
        kernel: &mut dyn KernelLaunch,
        mutate: F,
    ) -> Result<ProfileSnapshot, String>
    where
        F: FnOnce(&mut ProfileBook) -> Result<(), String>,
    {
        let point = self.restore_point();
        let was_connected = point.connected;
        let was_live = self.connected || self.kernel_running;
        let takeover_before = self.takeover;
        let endpoint_before = self.our_endpoint.clone();
        let release_before = self.pending_release.clone();
        let runtime_base_before = self.runtime_base.clone();
        let disabled_rules_before = self.disabled_rules.clone();

        if let Err(reason) = mutate(self) {
            self.rollback_custom_mutation(
                point,
                was_connected,
                was_live,
                takeover_before,
                endpoint_before,
                release_before,
                runtime_base_before,
                disabled_rules_before,
                false,
                kernel,
            );
            return Err(reason);
        }

        if let Err(reason) = custom_nodes::validate_dialer_cycles(&self.custom_nodes.nodes) {
            self.rollback_custom_mutation(
                point,
                was_connected,
                was_live,
                takeover_before,
                endpoint_before,
                release_before,
                runtime_base_before,
                disabled_rules_before,
                false,
                kernel,
            );
            return Err(reason);
        }

        if was_live {
            let (tun_enable, fd) =
                self.live_reload_tun_params(kernel, self.takeover, self.runtime_base.as_deref());
            if let Err(err) = self.reload(kernel, tun_enable, fd) {
                let reason = match err {
                    StartError::Idle(message) | StartError::Failed(message) => message,
                };
                self.rollback_custom_mutation(
                    point,
                    was_connected,
                    was_live,
                    takeover_before,
                    endpoint_before,
                    release_before,
                    runtime_base_before,
                    disabled_rules_before,
                    false,
                    kernel,
                );
                return Err(reason);
            }
        } else {
            self.runtime_base = None;
            if self.active_id.as_deref() == Some(CUSTOM_PROFILE_ID) {
                if !self.custom_nodes.has_enabled_nodes() {
                    if self.custom_nodes.nodes.is_empty() {
                        self.active_id = None;
                    }
                } else if let Err(reason) = custom_nodes::generate_standalone_yaml(&self.custom_nodes) {
                    self.rollback_custom_mutation(
                        point,
                        was_connected,
                        was_live,
                        takeover_before,
                        endpoint_before,
                        release_before,
                        runtime_base_before,
                        disabled_rules_before,
                        false,
                        kernel,
                    );
                    return Err(reason);
                }
            }
        }

        let saved = self.persist_checked().and_then(|()| {
            if !was_live && self.platform == ClientPlatform::MacPacketTunnel && self.active_id.is_some()
                && (self.active_id.as_deref() != Some(CUSTOM_PROFILE_ID) || self.custom_nodes.has_enabled_nodes()) {
                self.apply_selected_profile(kernel, &self.effective_config()?)?;
            }
            Ok(())
        });
        if let Err(reason) = saved {
            self.rollback_custom_mutation(
                point,
                was_connected,
                was_live,
                takeover_before,
                endpoint_before,
                release_before,
                runtime_base_before,
                disabled_rules_before,
                was_live,
                kernel,
            );
            return Err(reason);
        }

        self.recompute_effective();
        Ok(self.publish(kernel))
    }

    pub fn preview_custom_nodes_import(&self, raw: &str) -> ParseNodesResult {
        let existing: Vec<String> = self
            .custom_nodes
            .nodes
            .iter()
            .map(|node| node.name.clone())
            .collect();
        custom_nodes::parse_nodes_input(raw, &existing)
    }

    pub fn import_custom_nodes(
        &mut self,
        raw: &str,
        dialer: Option<DialerTarget>,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<CustomNodesImportResult, String> {
        let preview = self.preview_custom_nodes_import(raw);
        if preview.parsed.is_empty() {
            let reason = preview
                .errors
                .first()
                .map(|err| err.reason.clone())
                .unwrap_or_else(|| "没有识别到可导入的节点".to_string());
            return Err(reason);
        }
        let target_dialer = dialer.unwrap_or(DialerTarget::Direct);
        let parsed = preview.parsed;
        let errors = preview.errors;
        let mut imported = Vec::with_capacity(parsed.len());
        let snapshot = self.mutate_custom_nodes(kernel, |book| {
            for item in parsed {
                let id = book.custom_nodes.alloc_node_id();
                let node = CustomNode {
                    id,
                    name: item.name,
                    enabled: true,
                    note: item.note,
                    protocol: item.protocol,
                    raw_yaml: item.raw_yaml,
                    dialer: target_dialer.clone(),
                };
                imported.push(node.clone());
                book.custom_nodes.nodes.push(node);
            }
            book.maybe_auto_activate_custom_profile();
            Ok(())
        })?;
        Ok(CustomNodesImportResult {
            snapshot,
            imported,
            errors,
        })
    }

    pub fn save_custom_node(
        &mut self,
        input: SaveCustomNodeInput,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<ProfileSnapshot, String> {
        let editing_id = input
            .id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(str::to_string);
        let name_override = input
            .name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_string);

        let parsed = if let Some(mut form) = input.simple {
            if form.name.trim().is_empty() {
                if let Some(name) = &name_override {
                    form.name = name.clone();
                }
            }
            custom_nodes::build_simple_proxy_yaml(&form)?
        } else if let Some(raw_yaml) = input.raw_yaml.as_deref() {
            custom_nodes::validate_raw_node_yaml(raw_yaml, name_override.as_deref())?
        } else if let Some(existing_id) = editing_id.as_deref() {
            let existing = self
                .custom_nodes
                .nodes
                .iter()
                .find(|node| node.id == existing_id)
                .ok_or_else(|| "找不到对应的自建节点".to_string())?;
            custom_nodes::validate_raw_node_yaml(&existing.raw_yaml, name_override.as_deref())?
        } else {
            return Err("请提供节点配置或表单信息".to_string());
        };

        let enabled = input.enabled;
        let note = input.note.trim().to_string();
        let dialer = input.dialer;

        self.mutate_custom_nodes(kernel, |book| {
            let duplicate = book.custom_nodes.nodes.iter().any(|node| {
                node.name == parsed.name
                    && editing_id.as_deref() != Some(node.id.as_str())
            });
            if duplicate {
                return Err(format!("已存在同名自建节点：{}", parsed.name));
            }
            if let Some(id) = editing_id {
                let Some(existing) = book
                    .custom_nodes
                    .nodes
                    .iter_mut()
                    .find(|node| node.id == id)
                else {
                    return Err("找不到对应的自建节点".to_string());
                };
                existing.name = parsed.name;
                existing.enabled = enabled;
                existing.note = note;
                existing.protocol = parsed.protocol;
                existing.raw_yaml = parsed.raw_yaml;
                existing.dialer = dialer;
            } else {
                let id = book.custom_nodes.alloc_node_id();
                book.custom_nodes.nodes.push(CustomNode {
                    id,
                    name: parsed.name,
                    enabled,
                    note,
                    protocol: parsed.protocol,
                    raw_yaml: parsed.raw_yaml,
                    dialer,
                });
            }
            book.maybe_auto_activate_custom_profile();
            Ok(())
        })
    }

    pub fn delete_custom_node(
        &mut self,
        id: &str,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<ProfileSnapshot, String> {
        let id = id.trim().to_string();
        self.mutate_custom_nodes(kernel, |book| {
            let Some(pos) = book
                .custom_nodes
                .nodes
                .iter()
                .position(|node| node.id == id)
            else {
                return Err("找不到对应的自建节点".to_string());
            };
            book.custom_nodes.nodes.remove(pos);
            Ok(())
        })
    }

    pub fn set_custom_node_enabled(
        &mut self,
        id: &str,
        enabled: bool,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<ProfileSnapshot, String> {
        let id = id.trim().to_string();
        self.mutate_custom_nodes(kernel, |book| {
            let Some(node) = book
                .custom_nodes
                .nodes
                .iter_mut()
                .find(|node| node.id == id)
            else {
                return Err("找不到对应的自建节点".to_string());
            };
            node.enabled = enabled;
            if enabled {
                book.maybe_auto_activate_custom_profile();
            }
            Ok(())
        })
    }

    pub fn set_custom_nodes_overlay(
        &mut self,
        enabled: bool,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<ProfileSnapshot, String> {
        self.mutate_custom_nodes(kernel, |book| {
            book.custom_nodes.overlay_enabled = enabled;
            Ok(())
        })
    }

    pub fn save_landing_rules(
        &mut self,
        rules_enabled: bool,
        rules: Vec<LandingRule>,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<ProfileSnapshot, String> {
        for rule in &rules {
            match &rule.rule {
                LandingRuleKind::Preset { id } => {
                    if custom_nodes::find_preset(id).is_none() {
                        return Err(format!("不支持的预设规则：{id}"));
                    }
                }
                LandingRuleKind::Domain { pattern } => {
                    custom_nodes::normalize_domain_pattern(pattern)?;
                }
            }
        }
        self.mutate_custom_nodes(kernel, |book| {
            let mut normalized = Vec::with_capacity(rules.len());
            for mut rule in rules {
                if rule.id.trim().is_empty() {
                    rule.id = book.custom_nodes.alloc_rule_id();
                }
                normalized.push(rule);
            }
            book.custom_nodes.rules_enabled = rules_enabled;
            book.custom_nodes.rules = normalized;
            Ok(())
        })
    }

    pub fn use_custom_profile(
        &mut self,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<ProfileSnapshot, String> {
        if !self.custom_nodes.has_enabled_nodes() {
            return Err("还没有启用的自建节点，请先导入或启用至少一个节点".to_string());
        }
        self.mutate_custom_nodes(kernel, |book| {
            if book.active_id.as_deref() != Some(CUSTOM_PROFILE_ID) {
                book.disabled_rules.clear();
            }
            book.active_id = Some(CUSTOM_PROFILE_ID.to_string());
            Ok(())
        })
    }

    // ── Unified configuration preparation pipeline (R1, R2) ──

    fn invalidate_all_node_metadata(&mut self) {
        for profile in &mut self.profiles {
            profile.node_metadata.take();
        }
    }

    fn has_active_library_overrides(&self, profile_override_ids: &[String]) -> bool {
        self.override_library.items.iter().any(|item| {
            item.enabled
                && !item.content.trim().is_empty()
                && (item.global || profile_override_ids.iter().any(|id| id == &item.id))
        })
    }

    fn custom_extra_targets(&self) -> Vec<String> {
        if !self.custom_nodes.overlay_enabled || !self.custom_nodes.has_enabled_nodes() {
            return Vec::new();
        }
        let mut targets = vec![custom_nodes::LANDING_GROUP_NAME.to_string()];
        for node in &self.custom_nodes.nodes {
            if node.enabled && !node.name.trim().is_empty() {
                targets.push(node.name.clone());
            }
        }
        targets
    }

    /// Unified pipeline steps 1–5 (ADR-1):
    /// 1. Parse raw YAML (resolving `<<` merges)
    /// 2. Apply enabled global override library items in list order
    /// 3. Apply enabled profile-bound override library items in `profile.override_ids` order (deduped)
    /// 4. Apply legacy inline per-profile override (`override_text` / `applied_override`) with real `profile_name`
    /// 5. Prepend enabled R2 visual routing rules (skipping missing targets with warnings)
    fn prepare_profile_pipeline(
        &self,
        content: &str,
        profile_id: &str,
        profile_name: &str,
        profile_override_ids: &[String],
        inline_override: &str,
        options: ChainApplyOptions<'_>,
    ) -> Result<PipelinePrepared, PrepareError> {
        let mut base = parse_config(content).map_err(|_| PrepareError::Content)?;
        let chain = override_library::apply_override_chain(
            &mut base,
            &self.override_library,
            profile_override_ids,
            inline_override,
            profile_name,
            parse_yaml,
            options,
        )
        .map_err(|err| PrepareError::Override(err.display_reason()))?;

        let extra_targets = self.custom_extra_targets();
        let vr = visual_rules::inject_visual_rules(
            &mut base,
            &self.visual_rules,
            Some(profile_id),
            &extra_targets,
        );

        let mut steps = chain.steps;
        if !vr.injected_lines.is_empty() || !vr.warnings.is_empty() {
            let skipped_reason = if vr.warnings.is_empty() {
                None
            } else {
                Some(format!("{} 条规则因策略组不存在已跳过", vr.warnings.len()))
            };
            steps.push(OverrideStepTrace {
                source_id: "visual_rules".to_string(),
                name: "可视化分流规则".to_string(),
                kind: "visual_rules".to_string(),
                logs: Vec::new(),
                error: None,
                skipped_reason,
            });
        }

        let yaml = serde_yaml::to_string(&base).map_err(|_| PrepareError::Content)?;
        Ok(PipelinePrepared {
            mixed_port: read_i64(&base, "mixed-port"),
            mode: read_string(&base, "mode"),
            yaml,
            value: base,
            logs: chain.logs,
            steps,
            visual_rule_warnings: vr.warnings,
        })
    }

    /// Pure custom-node mode skips subscription-oriented override library items,
    /// while still prepending global R2 visual routing rules (ADR-1).
    fn prepare_standalone_with_visual_rules(&self) -> Result<(String, Vec<VisualRuleWarning>), String> {
        let standalone = custom_nodes::generate_standalone_yaml(&self.custom_nodes)?;
        let mut doc = parse_yaml(&standalone.yaml).map_err(|_| content_error())?;
        let vr = visual_rules::inject_visual_rules(&mut doc, &self.visual_rules, None, &[]);
        let yaml = serde_yaml::to_string(&doc).map_err(|_| content_error())?;
        Ok((yaml, vr.warnings))
    }

    fn mutate_pipeline_state<F>(
        &mut self,
        kernel: &mut dyn KernelLaunch,
        mutate: F,
    ) -> Result<ProfileSnapshot, String>
    where
        F: FnOnce(&mut ProfileBook) -> Result<(), String>,
    {
        let point = self.restore_point();
        let was_connected = point.connected;
        let was_live = self.connected || self.kernel_running;
        let takeover_before = self.takeover;
        let endpoint_before = self.our_endpoint.clone();
        let release_before = self.pending_release.clone();
        let runtime_base_before = self.runtime_base.clone();
        let disabled_rules_before = self.disabled_rules.clone();

        if let Err(reason) = mutate(self) {
            self.rollback_custom_mutation(
                point,
                was_connected,
                was_live,
                takeover_before,
                endpoint_before,
                release_before,
                runtime_base_before,
                disabled_rules_before,
                false,
                kernel,
            );
            return Err(reason);
        }

        self.invalidate_all_node_metadata();

        if was_live && self.active_id.is_some() {
            let (tun_enable, fd) =
                self.live_reload_tun_params(kernel, self.takeover, self.runtime_base.as_deref());
            if let Err(err) = self.reload(kernel, tun_enable, fd) {
                let reason = match err {
                    StartError::Idle(message) | StartError::Failed(message) => message,
                };
                self.rollback_custom_mutation(
                    point,
                    was_connected,
                    was_live,
                    takeover_before,
                    endpoint_before,
                    release_before,
                    runtime_base_before,
                    disabled_rules_before,
                    false,
                    kernel,
                );
                return Err(reason);
            }
        } else {
            self.runtime_base = None;
        }

        if let Err(reason) = self.persist_checked() {
            self.rollback_custom_mutation(
                point,
                was_connected,
                was_live,
                takeover_before,
                endpoint_before,
                release_before,
                runtime_base_before,
                disabled_rules_before,
                was_live,
                kernel,
            );
            return Err(reason);
        }

        self.recompute_effective();
        Ok(self.publish(kernel))
    }

    // ── Profile & custom-node reordering (R7) ──

    #[allow(dead_code)]
    pub fn reorder_profiles(&mut self, ids: &[String]) -> Result<ProfileSnapshot, String> {
        let mut seen = BTreeSet::new();
        for raw in ids {
            let id = raw.trim();
            if !seen.insert(id.to_string()) {
                return Err("配置排序列表包含重复项".to_string());
            }
            if !self.profiles.iter().any(|profile| profile.id == id) {
                return Err(format!("配置排序列表包含未知配置：{id}"));
            }
        }
        let existing_order: Vec<String> = self.profiles.iter().map(|p| p.id.clone()).collect();
        let mut by_id: std::collections::HashMap<String, Profile> =
            std::mem::take(&mut self.profiles)
                .into_iter()
                .map(|profile| (profile.id.clone(), profile))
                .collect();
        let mut reordered = Vec::with_capacity(by_id.len());
        for raw in ids {
            if let Some(profile) = by_id.remove(raw.trim()) {
                reordered.push(profile);
            }
        }
        for id in existing_order.iter() {
            if let Some(profile) = by_id.remove(id) {
                reordered.push(profile);
            }
        }
        self.profiles = reordered;
        if let Err(err) = self.persist_checked() {
            // Roll back in-memory order so it never diverges from profiles.json.
            let mut revert_by_id: std::collections::HashMap<String, Profile> =
                std::mem::take(&mut self.profiles)
                    .into_iter()
                    .map(|profile| (profile.id.clone(), profile))
                    .collect();
            self.profiles = existing_order
                .into_iter()
                .filter_map(|id| revert_by_id.remove(&id))
                .collect();
            return Err(err);
        }
        Ok(self.snapshot())
    }

    #[allow(dead_code)]
    pub fn reorder_custom_nodes(
        &mut self,
        ids: &[String],
        kernel: &mut dyn KernelLaunch,
    ) -> Result<ProfileSnapshot, String> {
        let ids = ids.to_vec();
        self.mutate_custom_nodes(kernel, |book| book.custom_nodes.reorder_nodes(&ids))
    }

    // ── Reusable override library (R1) ──

    #[allow(dead_code)]
    pub fn save_override_item(
        &mut self,
        input: SaveOverrideItemInput,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<ProfileSnapshot, String> {
        let name = override_library::clean_override_name(&input.name);
        let url = match input.source_kind {
            OverrideSourceKind::Remote => override_library::validate_remote_override_url(&input.url)?,
            OverrideSourceKind::Local => String::new(),
        };
        let user_agent = normalize_subscription_user_agent(&input.user_agent)?;
        let interval_hours = if input.source_kind == OverrideSourceKind::Remote {
            override_library::normalize_interval_hours(input.interval_hours)
        } else {
            0
        };
        if input.content.len() > override_library::MAX_OVERRIDE_BYTES {
            return Err("覆写内容超过 2 MiB 上限".to_string());
        }
        let editing_id = input
            .id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(str::to_string);

        let mut next_library = self.override_library.clone();
        let now = now_ms();
        if let Some(id) = editing_id {
            let Some(existing) = next_library.find_mut(&id) else {
                return Err("找不到对应的覆写条目".to_string());
            };
            let next_content = if input.source_kind == OverrideSourceKind::Local
                || !input.content.is_empty()
            {
                input.content
            } else {
                existing.content.clone()
            };
            let content_changed = existing.content != next_content;
            existing.name = name;
            existing.source_kind = input.source_kind;
            existing.global = input.global;
            existing.enabled = input.enabled;
            existing.content = next_content;
            existing.url = url;
            existing.user_agent = user_agent;
            existing.interval_hours = interval_hours;
            if content_changed {
                existing.updated_ms = Some(now);
                existing.failure = None;
            }
            if let Some(sha) = input.confirm_script_sha256.as_deref().map(str::trim) {
                if !sha.is_empty() && sha == existing.content_sha256() {
                    existing.confirmed_script_sha256 = Some(sha.to_string());
                }
            } else if content_changed
                && existing.source_kind == OverrideSourceKind::Remote
                && existing.confirmed_script_sha256.as_deref()
                    != Some(existing.content_sha256().as_str())
            {
                existing.confirmed_script_sha256 = None;
            }
        } else {
            let id = next_library.alloc_id();
            let updated_ms = if input.source_kind == OverrideSourceKind::Remote
                && input.content.trim().is_empty()
            {
                None
            } else {
                Some(now)
            };
            let mut item = OverrideItem {
                id,
                name,
                source_kind: input.source_kind,
                global: input.global,
                enabled: input.enabled,
                content: input.content,
                url,
                user_agent,
                interval_hours,
                updated_ms,
                last_success_ms: None,
                failure: None,
                confirmed_script_sha256: None,
            };
            if let Some(sha) = input.confirm_script_sha256.as_deref().map(str::trim) {
                if !sha.is_empty() && sha == item.content_sha256() {
                    item.confirmed_script_sha256 = Some(sha.to_string());
                }
            }
            next_library.items.push(item);
        }

        if next_library == self.override_library {
            return Ok(self.snapshot());
        }
        self.capture_rules_and_overrides_snapshot(SnapshotTrigger::OverrideSave);
        self.mutate_pipeline_state(kernel, |book| {
            book.override_library = next_library;
            Ok(())
        })
    }

    #[allow(dead_code)]
    pub fn delete_override_item(
        &mut self,
        id: &str,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<ProfileSnapshot, String> {
        let id = id.trim().to_string();
        if self.override_library.find(&id).is_none() {
            return Err("找不到对应的覆写条目".to_string());
        }
        self.capture_rules_and_overrides_snapshot(SnapshotTrigger::OverrideSave);
        self.mutate_pipeline_state(kernel, |book| {
            book.override_library.items.retain(|item| item.id != id);
            for profile in &mut book.profiles {
                profile.override_ids.retain(|oid| oid != &id);
            }
            Ok(())
        })
    }

    #[allow(dead_code)]
    pub fn set_override_item_enabled(
        &mut self,
        id: &str,
        enabled: bool,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<ProfileSnapshot, String> {
        let id = id.trim().to_string();
        let Some(current) = self.override_library.find(&id) else {
            return Err("找不到对应的覆写条目".to_string());
        };
        if current.enabled == enabled {
            return Ok(self.snapshot());
        }
        self.capture_rules_and_overrides_snapshot(SnapshotTrigger::OverrideSave);
        self.mutate_pipeline_state(kernel, |book| {
            let Some(item) = book.override_library.find_mut(&id) else {
                return Err("找不到对应的覆写条目".to_string());
            };
            item.enabled = enabled;
            Ok(())
        })
    }

    #[allow(dead_code)]
    pub fn reorder_override_items(
        &mut self,
        ids: &[String],
        kernel: &mut dyn KernelLaunch,
    ) -> Result<ProfileSnapshot, String> {
        let mut next_library = self.override_library.clone();
        next_library.reorder(ids)?;
        if next_library.items == self.override_library.items {
            return Ok(self.snapshot());
        }
        self.capture_rules_and_overrides_snapshot(SnapshotTrigger::OverrideSave);
        self.mutate_pipeline_state(kernel, |book| {
            book.override_library = next_library;
            Ok(())
        })
    }

    #[allow(dead_code)]
    pub fn set_profile_overrides(
        &mut self,
        profile_id: &str,
        override_ids: Vec<String>,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<ProfileSnapshot, String> {
        let Some(index) = self.index_of(profile_id) else {
            return Err(missing_profile());
        };
        let mut deduped = Vec::with_capacity(override_ids.len());
        let mut seen = BTreeSet::new();
        for raw in override_ids {
            let oid = raw.trim().to_string();
            if oid.is_empty() || !seen.insert(oid.clone()) {
                continue;
            }
            if self.override_library.find(&oid).is_none() {
                return Err(format!("找不到覆写条目：{oid}"));
            }
            deduped.push(oid);
        }
        if self.profiles[index].override_ids != deduped {
            self.capture_profile_snapshot(index, SnapshotTrigger::OverrideSave);
        }
        self.mutate_pipeline_state(kernel, |book| {
            if let Some(profile) = book.profiles.get_mut(index) {
                profile.override_ids = deduped;
            }
            Ok(())
        })
    }

    #[allow(dead_code)]
    pub fn confirm_override_script(
        &mut self,
        id: &str,
        sha256: &str,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<ProfileSnapshot, String> {
        let id = id.trim().to_string();
        let sha = sha256.trim().to_ascii_lowercase();
        let Some(item) = self.override_library.find(&id) else {
            return Err("找不到对应的覆写条目".to_string());
        };
        if item.content_sha256() != sha {
            return Err("远程脚本内容已变化，请重新预览后再确认".to_string());
        }
        self.mutate_pipeline_state(kernel, |book| {
            let Some(item) = book.override_library.find_mut(&id) else {
                return Err("找不到对应的覆写条目".to_string());
            };
            item.confirmed_script_sha256 = Some(sha);
            Ok(())
        })
    }

    /// Previews applying the full override chain for `profile_id`, optionally
    /// allowing dry-run sandbox execution of one specific unconfirmed remote JS item.
    #[allow(dead_code)]
    pub fn preview_override_item(
        &self,
        profile_id: &str,
        item_id: &str,
        allow_unconfirmed: bool,
    ) -> Result<OverridePreview, String> {
        let profile = self
            .profiles
            .iter()
            .find(|profile| profile.id == profile_id)
            .ok_or_else(missing_profile)?;
        let Some(item) = self.override_library.find(item_id) else {
            return Err("找不到对应的覆写条目".to_string());
        };
        let mut override_ids = profile.override_ids.clone();
        if !item.global && !override_ids.iter().any(|id| id == item_id) {
            override_ids.push(item_id.to_string());
        }
        let prepared = self
            .prepare_profile_pipeline(
                &profile.content,
                &profile.id,
                &profile.name,
                &override_ids,
                &profile.override_text,
                ChainApplyOptions {
                    preview_item_id: Some(item_id),
                    allow_unconfirmed_id: allow_unconfirmed.then_some(item_id),
                },
            )
            .map_err(|err| match err {
                PrepareError::Content => content_error(),
                PrepareError::Override(reason) => reason,
            })?;
        Ok(OverridePreview {
            yaml: prepared.yaml,
            logs: prepared.logs,
            steps: prepared.steps,
        })
    }

    #[allow(dead_code)]
    pub fn due_remote_override_ids(&self, now_ms: u64) -> Vec<String> {
        self.override_library.due_remote_ids(now_ms)
    }

    #[allow(dead_code)]
    pub fn prepare_override_refresh(&self, id: &str) -> Option<OverrideRefreshRequest> {
        let item = self.override_library.find(id.trim())?;
        if item.source_kind != OverrideSourceKind::Remote || item.url.trim().is_empty() {
            return None;
        }
        Some(OverrideRefreshRequest {
            id: item.id.clone(),
            url: item.url.clone(),
            user_agent: item.user_agent.clone(),
        })
    }

    /// Commits a remote override fetch. On fetch failure, preserves the cached
    /// `content` and records `failure`. On content change, captures a workspace
    /// snapshot, invalidates outdated JS SHA-256 confirmation, and reloads live
    /// sessions safely (rolling back if reload fails).
    #[allow(dead_code)]
    pub fn finish_override_refresh(
        &mut self,
        request: &OverrideRefreshRequest,
        fetched: Result<String, String>,
        kernel: &mut dyn KernelLaunch,
    ) -> bool {
        let Some(pos) = self
            .override_library
            .items
            .iter()
            .position(|item| item.id == request.id && item.url == request.url)
        else {
            return false;
        };
        let now = now_ms();
        let new_content = match fetched {
            Ok(text) => text,
            Err(message) => {
                self.override_library.items[pos].failure = Some(message);
                self.persist();
                return false;
            }
        };
        if new_content.len() > override_library::MAX_OVERRIDE_BYTES {
            self.override_library.items[pos].failure = Some("远程覆写内容超过 2 MiB 上限".to_string());
            self.persist();
            return false;
        }
        if new_content.trim().is_empty() {
            self.override_library.items[pos].failure = Some("远程覆写返回了空内容".to_string());
            self.persist();
            return false;
        }
        if crate::override_engine::kind_of(&new_content) == crate::override_engine::OverrideKind::Yaml
        {
            if let Err(reason) =
                crate::override_engine::validate_yaml_override(&new_content, parse_yaml)
            {
                self.override_library.items[pos].failure = Some(reason);
                self.persist();
                return false;
            }
        }

        let changed = self.override_library.items[pos].content != new_content;
        if changed && !self.override_library.items[pos].content.trim().is_empty() {
            self.capture_rules_and_overrides_snapshot(SnapshotTrigger::OverrideSave);
        }

        let item_id = request.id.clone();
        let affects_active = self.override_item_affects_active(&item_id);
        let prev_content = self.override_library.items[pos].content.clone();
        let prev_confirmed = self.override_library.items[pos].confirmed_script_sha256.clone();
        let prev_updated_ms = self.override_library.items[pos].updated_ms;
        let prev_last_success_ms = self.override_library.items[pos].last_success_ms;

        {
            let item = &mut self.override_library.items[pos];
            item.content = new_content;
            item.updated_ms = Some(now);
            item.last_success_ms = Some(now);
            item.failure = None;
            if item.confirmed_script_sha256.as_deref() != Some(item.content_sha256().as_str()) {
                item.confirmed_script_sha256 = None;
            }
        }
        self.invalidate_all_node_metadata();

        let live = affects_active && (self.connected || self.kernel_running) && kernel.running();
        if live && changed {
            let (tun_enable, fd) =
                self.live_reload_tun_params(kernel, self.takeover, self.runtime_base.as_deref());
            if let Err(StartError::Failed(message) | StartError::Idle(message)) =
                self.reload(kernel, tun_enable, fd)
            {
                let item = &mut self.override_library.items[pos];
                item.content = prev_content;
                item.confirmed_script_sha256 = prev_confirmed;
                item.updated_ms = prev_updated_ms;
                item.last_success_ms = prev_last_success_ms;
                item.failure = Some(message);
                self.invalidate_all_node_metadata();
                self.persist();
                return false;
            }
            self.sync_runtime(kernel);
        } else {
            self.recompute_effective();
        }
        self.persist();
        live && changed
    }

    #[allow(dead_code)]
    pub fn refresh_override_item(
        &mut self,
        id: &str,
        source: &dyn RemoteTextSource,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<ProfileSnapshot, String> {
        let Some(req) = self.prepare_override_refresh(id) else {
            return Err("找不到对应的远程覆写条目".to_string());
        };
        let fetched = source.fetch_text(&req.url, &req.user_agent);
        let had_err = fetched.as_ref().err().cloned();
        self.finish_override_refresh(&req, fetched, kernel);
        if let Some(err) = had_err
            .or_else(|| self.override_library.find(&req.id).and_then(|item| item.failure.clone()))
        {
            return Err(err);
        }
        Ok(self.publish(kernel))
    }

    fn override_item_affects_active(&self, item_id: &str) -> bool {
        let Some(item) = self.override_library.find(item_id) else {
            return false;
        };
        if !item.enabled {
            return false;
        }
        let Some(active) = self.active_id.as_deref() else {
            return false;
        };
        if active == CUSTOM_PROFILE_ID {
            return false;
        }
        if item.global {
            return true;
        }
        self.profiles
            .iter()
            .find(|p| p.id == active)
            .is_some_and(|p| p.override_ids.iter().any(|oid| oid == item_id))
    }

    // ── Visual routing rules (R2) ──

    #[allow(dead_code)]
    pub fn save_visual_rules(
        &mut self,
        rules: Vec<VisualRule>,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<ProfileSnapshot, String> {
        let mut allocator = self.visual_rules.clone();
        let normalized = visual_rules::validate_and_normalize_rules(rules, &mut allocator)?;
        if self.visual_rules.rules != normalized {
            self.capture_rules_and_overrides_snapshot(SnapshotTrigger::VisualRulesSave);
        }
        let next_id = allocator.next_id;
        self.mutate_pipeline_state(kernel, |book| {
            book.visual_rules.next_id = next_id;
            book.visual_rules.rules = normalized;
            book.visual_rules.normalize();
            Ok(())
        })
    }

    #[allow(dead_code)]
    pub fn add_visual_rule(
        &mut self,
        rule: VisualRule,
        prepend: bool,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<ProfileSnapshot, String> {
        let mut next = self.visual_rules.rules.clone();
        if prepend {
            next.insert(0, rule);
        } else {
            next.push(rule);
        }
        self.save_visual_rules(next, kernel)
    }

    #[allow(dead_code)]
    pub fn preview_visual_rules(
        &self,
        profile_id: Option<&str>,
        rules: &[VisualRule],
    ) -> Result<VisualRulesPreview, String> {
        let target_id = profile_id.or(self.active_id.as_deref());
        let (doc, extra_targets, effective_pid) = match target_id {
            Some(CUSTOM_PROFILE_ID) => {
                let standalone = custom_nodes::generate_standalone_yaml(&self.custom_nodes)?;
                let doc = parse_yaml(&standalone.yaml).map_err(|_| content_error())?;
                (doc, Vec::new(), None)
            }
            Some(pid) => {
                if let Some(profile) = self.profiles.iter().find(|p| p.id == pid) {
                    let doc = document_value_with(profile, &self.override_library)
                        .unwrap_or(Value::Null);
                    (doc, self.custom_extra_targets(), Some(pid))
                } else {
                    (Value::Null, Vec::new(), Some(pid))
                }
            }
            None => (Value::Null, Vec::new(), None),
        };
        visual_rules::preview_visual_rules(&doc, rules, effective_pid, &extra_targets)
    }

    pub fn visual_rule_warnings(&self) -> Vec<VisualRuleWarning> {
        self.visual_rule_warnings_for(self.active_id.as_deref())
    }

    pub fn visual_rule_warnings_for(&self, profile_id: Option<&str>) -> Vec<VisualRuleWarning> {
        if self.visual_rules.rules.is_empty() {
            return Vec::new();
        }
        match profile_id {
            Some(CUSTOM_PROFILE_ID) => self
                .prepare_standalone_with_visual_rules()
                .map(|(_, warnings)| warnings)
                .unwrap_or_default(),
            Some(pid) => {
                let Some(profile) = self.profiles.iter().find(|p| p.id == pid) else {
                    return Vec::new();
                };
                if profile.content.trim().is_empty() {
                    return Vec::new();
                }
                let doc =
                    document_value_with(profile, &self.override_library).unwrap_or(Value::Null);
                let extra = self.custom_extra_targets();
                let valid_targets = visual_rules::extract_valid_targets(&doc, &extra);
                visual_rules::evaluate_applicable_rules(
                    &self.visual_rules.rules,
                    Some(pid),
                    &valid_targets,
                )
                .warnings
            }
            None => Vec::new(),
        }
    }

    // ── Bounded local snapshots & reversible rollback (R3) ──

    fn capture_profile_snapshot(&self, index: usize, trigger: SnapshotTrigger) -> Option<SnapshotMeta> {
        let profile = self.profiles.get(index)?;
        let profile_visual_rules = self.visual_rules.profile_rules(&profile.id);
        let rule_count = count_rules(&profile.content) + profile_visual_rules.len();
        let payload = SnapshotPayload::Profile {
            profile_id: profile.id.clone(),
            profile_name: profile.name.clone(),
            content: profile.content.clone(),
            override_text: profile.override_text.clone(),
            applied_override: profile.applied_override.clone(),
            override_ids: profile.override_ids.clone(),
            profile_visual_rules,
        };
        let scope = SnapshotScope::Profile {
            profile_id: profile.id.clone(),
            profile_name: profile.name.clone(),
        };
        let summary = format!("{} · {} 节点", profile.name, profile.proxy_count);
        match self.snapshots.capture(
            trigger,
            scope,
            &payload,
            profile.proxy_count,
            rule_count,
            summary,
        ) {
            Ok(meta) => meta,
            Err(err) => {
                eprintln!("[billow] snapshot capture warning: {err}");
                None
            }
        }
    }

    fn capture_rules_and_overrides_snapshot(&self, trigger: SnapshotTrigger) -> Option<SnapshotMeta> {
        let profile_override_ids: BTreeMap<String, Vec<String>> = self
            .profiles
            .iter()
            .filter(|p| !p.override_ids.is_empty())
            .map(|p| (p.id.clone(), p.override_ids.clone()))
            .collect();
        let payload = SnapshotPayload::RulesAndOverrides {
            override_library: self.override_library.clone(),
            visual_rules: self.visual_rules.clone(),
            profile_override_ids,
        };
        let summary = format!(
            "{} 条覆写 · {} 条规则",
            self.override_library.items.len(),
            self.visual_rules.rules.len()
        );
        match self.snapshots.capture(
            trigger,
            SnapshotScope::Workspace,
            &payload,
            self.profiles.len(),
            self.visual_rules.rules.len(),
            summary,
        ) {
            Ok(meta) => meta,
            Err(err) => {
                eprintln!("[billow] workspace snapshot capture warning: {err}");
                None
            }
        }
    }

    /// Captures a full workspace snapshot before applying an `AutoSyncPull` backup (R3 / R6).
    #[allow(dead_code)]
    pub fn capture_auto_sync_snapshot(&self) -> Option<SnapshotMeta> {
        let backup = self.backup_state();
        let proxy_count: usize = self.profiles.iter().map(|p| p.proxy_count).sum();
        let summary = format!(
            "{} 份配置 · {} 条覆写 · {} 条规则",
            backup.profiles.len(),
            backup.override_library.items.len(),
            backup.visual_rules.rules.len()
        );
        let payload = SnapshotPayload::WorkspaceBackup { backup };
        match self.snapshots.capture(
            SnapshotTrigger::AutoSyncPull,
            SnapshotScope::Workspace,
            &payload,
            proxy_count,
            self.visual_rules.rules.len(),
            summary,
        ) {
            Ok(meta) => meta,
            Err(err) => {
                eprintln!("[billow] auto-sync snapshot capture warning: {err}");
                None
            }
        }
    }

    #[allow(dead_code)]
    pub fn list_snapshots(&self, profile_id: Option<&str>) -> Vec<SnapshotMeta> {
        self.snapshots.list(profile_id)
    }

    #[allow(dead_code)]
    pub fn snapshot_diff(&self, id: &str) -> Result<SnapshotDiffView, String> {
        let (meta, payload) = self.snapshots.load_payload(id)?;
        let (snapshot_text, current_text) = match payload {
            SnapshotPayload::Profile {
                profile_id,
                content,
                override_text,
                override_ids,
                profile_visual_rules,
                ..
            } => {
                let snap = snapshots::render_profile_diff_text(
                    &content,
                    &override_text,
                    &override_ids,
                    &profile_visual_rules,
                );
                let curr = if let Some(profile) = self.profiles.iter().find(|p| p.id == profile_id)
                {
                    let rules = self.visual_rules.profile_rules(&profile_id);
                    snapshots::render_profile_diff_text(
                        &profile.content,
                        &profile.override_text,
                        &profile.override_ids,
                        &rules,
                    )
                } else {
                    String::new()
                };
                (snap, curr)
            }
            SnapshotPayload::RulesAndOverrides {
                override_library,
                visual_rules,
                profile_override_ids,
            } => {
                let snap = snapshots::render_rules_and_overrides_diff_text(
                    &override_library,
                    &visual_rules,
                    &profile_override_ids,
                );
                let curr_links: BTreeMap<String, Vec<String>> = self
                    .profiles
                    .iter()
                    .filter(|p| !p.override_ids.is_empty())
                    .map(|p| (p.id.clone(), p.override_ids.clone()))
                    .collect();
                let curr = snapshots::render_rules_and_overrides_diff_text(
                    &self.override_library,
                    &self.visual_rules,
                    &curr_links,
                );
                (snap, curr)
            }
            SnapshotPayload::WorkspaceBackup { backup } => {
                let snap = snapshots::render_workspace_backup_diff_text(&backup);
                let curr = snapshots::render_workspace_backup_diff_text(&self.backup_state());
                (snap, curr)
            }
        };
        Ok(SnapshotDiffView {
            meta,
            snapshot_text,
            current_text,
        })
    }

    /// Reversibly rolls back to a verified snapshot: first captures a
    /// `ManualRollback` snapshot of the current state, then applies and reloads
    /// atomically (rolling back via `BookRestorePoint` if reload/persist fails).
    #[allow(dead_code)]
    pub fn rollback_snapshot(
        &mut self,
        id: &str,
        source: &dyn SubscriptionSource,
        kernel: &mut dyn KernelLaunch,
    ) -> Result<ProfileSnapshot, String> {
        let (_meta, payload) = self.snapshots.load_payload(id)?;
        match payload {
            SnapshotPayload::Profile {
                profile_id,
                content,
                override_text,
                applied_override,
                override_ids,
                profile_visual_rules,
                ..
            } => {
                let Some(index) = self.index_of(&profile_id) else {
                    return Err(missing_profile());
                };
                // Save current state before rollback so rollback itself is reversible.
                self.capture_profile_snapshot(index, SnapshotTrigger::ManualRollback);
                self.mutate_pipeline_state(kernel, |book| {
                    let proxy_count = count_proxies(&content);
                    let valid_override_ids: Vec<String> = override_ids
                        .into_iter()
                        .filter(|oid| book.override_library.find(oid).is_some())
                        .collect();
                    let profile = &mut book.profiles[index];
                    profile.refresh_revision += 1;
                    profile.content = content;
                    profile.override_text = override_text;
                    profile.applied_override = applied_override;
                    profile.override_ids = valid_override_ids;
                    profile.proxy_count = proxy_count;
                    profile.override_error = None;
                    profile.failure = None;
                    profile.updated_ms = Some(now_ms());
                    profile.node_metadata.take();
                    book.visual_rules
                        .replace_profile_rules(&profile_id, profile_visual_rules);
                    Ok(())
                })
            }
            SnapshotPayload::RulesAndOverrides {
                override_library,
                visual_rules,
                profile_override_ids,
            } => {
                self.capture_rules_and_overrides_snapshot(SnapshotTrigger::ManualRollback);
                self.mutate_pipeline_state(kernel, |book| {
                    book.override_library = override_library;
                    book.override_library.normalize();
                    book.visual_rules = visual_rules;
                    book.visual_rules.normalize();
                    for profile in &mut book.profiles {
                        if let Some(ids) = profile_override_ids.get(&profile.id) {
                            profile.override_ids = ids
                                .iter()
                                .filter(|oid| book.override_library.find(oid).is_some())
                                .cloned()
                                .collect();
                        } else {
                            profile
                                .override_ids
                                .retain(|oid| book.override_library.find(oid).is_some());
                        }
                    }
                    Ok(())
                })
            }
            SnapshotPayload::WorkspaceBackup { backup } => {
                // Save current full workspace before rollback.
                let current_backup = self.backup_state();
                let proxy_count: usize = self.profiles.iter().map(|p| p.proxy_count).sum();
                let _ = self.snapshots.capture(
                    SnapshotTrigger::ManualRollback,
                    SnapshotScope::Workspace,
                    &SnapshotPayload::WorkspaceBackup {
                        backup: current_backup,
                    },
                    proxy_count,
                    self.visual_rules.rules.len(),
                    "回滚前工作区状态".to_string(),
                );
                self.restore_backup(backup, source, kernel)
            }
        }
    }

    #[allow(dead_code)]
    pub fn delete_snapshot(&self, id: &str) -> Result<bool, String> {
        self.snapshots.delete(id)
    }

    #[allow(dead_code)]
    pub fn clear_snapshots(&self, scope: Option<&str>) -> Result<usize, String> {
        self.snapshots.clear(scope)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodesTarget {
    Profile(usize),
    Custom,
}

fn normalize_custom_nodes_state(state: &mut CustomNodesState) {
    let max_node = state
        .nodes
        .iter()
        .filter_map(|node| node.id.strip_prefix("cn")?.parse::<u64>().ok())
        .max()
        .unwrap_or(0);
    state.next_node_id = state.next_node_id.max(max_node + 1).max(1);

    let max_rule = state
        .rules
        .iter()
        .filter_map(|rule| rule.id.strip_prefix("lr")?.parse::<u64>().ok())
        .max()
        .unwrap_or(0);
    state.next_rule_id = state.next_rule_id.max(max_rule + 1).max(1);
}

struct PipelinePrepared {
    yaml: String,
    value: Value,
    mixed_port: Option<i64>,
    mode: Option<String>,
    logs: Vec<String>,
    steps: Vec<OverrideStepTrace>,
    #[allow(dead_code)]
    visual_rule_warnings: Vec<VisualRuleWarning>,
}

#[allow(dead_code)]
struct Prepared {
    yaml: String,
    mixed_port: Option<i64>,
    mode: Option<String>,
}

/// Why a restore could not bring the restored profile back up, if it could not.
fn activation_failure(snapshot: &ProfileSnapshot, id: &str) -> Option<String> {
    let reason = snapshot
        .failure
        .clone()
        .or_else(|| snapshot.input_error.clone())
        .or_else(|| {
            snapshot
                .profiles
                .iter()
                .find(|profile| profile.id == id)
                .and_then(|profile| {
                    profile
                        .failure
                        .clone()
                        .or_else(|| profile.override_error.clone())
                })
        });
    if snapshot.active_id.as_deref() != Some(id) || !snapshot.connected {
        return Some(reason.unwrap_or_else(|| {
            crate::i18n::tr(crate::i18n::Key::BackupReactivationFailed).to_string()
        }));
    }
    reason
}

enum StartError {
    Idle(String),
    Failed(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct OverridePreview {
    pub yaml: String,
    pub logs: Vec<String>,
    #[serde(default)]
    pub steps: Vec<OverrideStepTrace>,
}

enum PrepareError {
    Content,
    Override(String),
}

fn normalize_outbound(mode: &str) -> Option<&'static str> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "rule" | "规则" => Some("rule"),
        "global" | "全局" => Some("global"),
        "direct" | "直连" => Some("direct"),
        _ => None,
    }
}

fn force_mode(yaml: &str, mode: &str) -> Result<String, String> {
    let mut value: Value = serde_yaml::from_str(yaml).map_err(|_| content_error())?;
    let Some(map) = value.as_mapping_mut() else {
        return Err(content_error());
    };
    map.insert(
        Value::String("mode".to_string()),
        Value::String(mode.to_string()),
    );
    serde_yaml::to_string(&value).map_err(|_| content_error())
}

/// Whether a launch YAML asks for a TUN device (`tun.enable: true`).
fn yaml_tun_enabled(yaml: &str) -> bool {
    serde_yaml::from_str::<Value>(yaml)
        .ok()
        .and_then(|value| value.get("tun")?.get("enable")?.as_bool())
        == Some(true)
}

fn force_tun(yaml: &str, enable: bool, fd: Option<i32>) -> Result<String, String> {
    let mut value: Value = serde_yaml::from_str(yaml).map_err(|_| content_error())?;
    let Some(map) = value.as_mapping_mut() else {
        return Err(content_error());
    };
    let tun_key = Value::String("tun".to_string());
    let mut tun = map
        .get(&tun_key)
        .and_then(|item| item.as_mapping())
        .cloned()
        .unwrap_or_default();
    tun.insert(Value::String("enable".to_string()), Value::Bool(enable));
    let fd_key = Value::String("file-descriptor".to_string());
    if let Some(fd) = fd {
        tun.insert(fd_key, Value::Number(i64::from(fd).into()));
    } else {
        tun.remove(&fd_key);
    }
    map.insert(tun_key, Value::Mapping(tun));
    serde_yaml::to_string(&value).map_err(|_| content_error())
}

fn document_value_with(profile: &Profile, library: &OverrideLibraryState) -> Option<Value> {
    if profile.content.trim().is_empty() {
        return None;
    }
    let mut base = parse_config(&profile.content).ok()?;
    if override_library::apply_override_chain(
        &mut base,
        library,
        &profile.override_ids,
        &profile.applied_override,
        &profile.name,
        parse_yaml,
        ChainApplyOptions::default(),
    )
    .is_ok()
    {
        return Some(base);
    }
    parse_config(&profile.content).ok()
}

#[cfg(test)]
fn prepare(content: &str, override_text: &str) -> Result<Prepared, PrepareError> {
    prepare_named(content, override_text, "")
}

/// Profile content with its 覆写 applied (YAML merge or `main(config, name)` script).
#[allow(dead_code)]
fn prepare_named(content: &str, override_text: &str, name: &str) -> Result<Prepared, PrepareError> {
    let mut base = parse_config(content).map_err(|_| PrepareError::Content)?;
    if !override_text.trim().is_empty() {
        crate::override_engine::apply(&mut base, override_text, name, parse_yaml)
            .map_err(PrepareError::Override)?;
        if !is_config(&base) {
            return Err(PrepareError::Override("覆写后配置为空".to_string()));
        }
    }
    let yaml = serde_yaml::to_string(&base).map_err(|_| PrepareError::Content)?;
    Ok(Prepared {
        mixed_port: read_i64(&base, "mixed-port"),
        mode: read_string(&base, "mode"),
        yaml,
    })
}

fn count_rules(content: &str) -> usize {
    parse_yaml(content)
        .ok()
        .and_then(|v| mapping_get(&v, "rules").and_then(Value::as_sequence).map(Vec::len))
        .unwrap_or(0)
}

/// Apply `override_text` to `content` without saving, for the editor's preview.
#[allow(dead_code)]
pub fn preview_override(content: &str, override_text: &str, name: &str) -> Result<(String, Vec<String>), String> {
    let mut base = parse_config(content).map_err(|_| content_error())?;
    let applied = crate::override_engine::apply(&mut base, override_text, name, parse_yaml)?;
    if !is_config(&base) {
        return Err("覆写后配置为空".to_string());
    }
    let yaml = serde_yaml::to_string(&base).map_err(|_| content_error())?;
    Ok((yaml, applied.logs))
}

/// Parse YAML the way the kernel reads it: `<<` merge keys (usually `<<: *anchor`)
/// are resolved, so fields such as a provider's `type` or a group's `type` are
/// visible to the app and stay intact once the config is re-serialized.
fn parse_yaml(text: &str) -> Result<Value, serde_yaml::Error> {
    let mut value = serde_yaml::from_str::<Value>(text)?;
    // A malformed merge is left for the kernel to report; the app keeps the raw value.
    if value.apply_merge().is_err() {
        return serde_yaml::from_str(text);
    }
    Ok(value)
}

fn parse_config(text: &str) -> Result<Value, ()> {
    let value = parse_yaml(text).map_err(|_| ())?;
    if is_config(&value) {
        Ok(value)
    } else {
        Err(())
    }
}

fn is_config(value: &Value) -> bool {
    match value.as_mapping() {
        Some(map) => !map.is_empty(),
        None => false,
    }
}

fn read_i64(value: &Value, key: &str) -> Option<i64> {
    mapping_get(value, key).and_then(Value::as_i64)
}

fn read_string(value: &Value, key: &str) -> Option<String> {
    mapping_get(value, key)
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn mapping_get<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value
        .as_mapping()?
        .iter()
        .find(|(candidate, _)| candidate.as_str() == Some(key))
        .map(|(_, item)| item)
}

/// A YAML list (or a lone scalar) of strings and numbers as text, for "配置中为 …" hints.
fn yaml_strings(value: Option<&Value>) -> Option<Vec<String>> {
    let scalar = |item: &Value| match item {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    };
    match value? {
        Value::Sequence(items) => Some(items.iter().filter_map(scalar).collect()),
        other => scalar(other).map(|text| vec![text]),
    }
}

fn tun_config_prefixes(value: &Value, key: &str) -> Option<Vec<String>> {
    let tun = mapping_get(value, "tun")?;
    let v4 = format!("inet4-{key}");
    let v6 = format!("inet6-{key}");
    let mut lists = [key, &v4, &v6].into_iter().filter_map(|name| yaml_strings(mapping_get(tun, name)));
    let mut prefixes = lists.next()?;
    prefixes.extend(lists.flatten());
    Some(prefixes)
}

fn sniff_config_ports(value: &Value, protocol: &str) -> Option<Vec<String>> {
    let sniff = mapping_get(mapping_get(value, "sniffer")?, "sniff")?;
    yaml_strings(mapping_get(mapping_get(sniff, protocol)?, "ports"))
}

fn parse_userinfo(header: Option<&str>) -> Option<Usage> {
    let header = header?.trim();
    if header.is_empty() {
        return None;
    }
    let mut upload = None;
    let mut download = None;
    let mut total = None;
    let mut expire = None;
    for part in header.split(';') {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let Ok(number) = value.trim().parse::<u64>() else {
            continue;
        };
        match key {
            "upload" => upload = Some(number),
            "download" => download = Some(number),
            "total" => total = Some(number),
            "expire" => expire = Some(number),
            _ => {}
        }
    }
    usage_from_parts(
        total
            .filter(|value| *value > 0)
            .map(|_| upload.unwrap_or(0).saturating_add(download.unwrap_or(0))),
        total.filter(|value| *value > 0),
        expire.filter(|value| *value > 0),
    )
}

fn usage_from_parts(used: Option<u64>, total: Option<u64>, expire: Option<u64>) -> Option<Usage> {
    let total = total.filter(|value| *value > 0);
    let used = if total.is_some() {
        used.or(Some(0))
    } else {
        None
    };
    let expire = expire.filter(|value| *value > 0);
    if used.is_none() && total.is_none() && expire.is_none() {
        None
    } else {
        Some(Usage {
            used,
            total,
            expire,
        })
    }
}

fn parse_install_link(raw: &str) -> Result<(String, Option<String>), String> {
    let raw = raw.trim();
    let rest = strip_prefix_ignore_ascii_case(raw, "billow://")
        .or_else(|| strip_prefix_ignore_ascii_case(raw, "clash://"))
        .ok_or_else(link_error)?;
    let Some((host, query_and_frag)) = rest.split_once('?') else {
        return Err(link_error());
    };
    if !host
        .trim_end_matches('/')
        .eq_ignore_ascii_case("install-config")
    {
        return Err(link_error());
    }
    let query = query_and_frag.split('#').next().unwrap_or(query_and_frag);
    let mut urls = Vec::new();
    let mut name: Option<String> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key.eq_ignore_ascii_case("url") {
            urls.push(percent_decode(value));
        } else if key.eq_ignore_ascii_case("name") && name.is_none() {
            let decoded = percent_decode(&value.replace('+', " "));
            let cleaned = clean_name(&decoded, "");
            if !cleaned.is_empty() {
                name = Some(cleaned);
            }
        }
    }
    if urls.len() != 1 {
        return Err(one_link_error());
    }
    Ok((validate_subscription_url(&urls[0])?, name))
}

fn validate_subscription_url(url: &str) -> Result<String, String> {
    let url = url.trim();
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return Err(url_error());
    }
    if url.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err(url_error());
    }
    let host = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or("")
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or(host);
    let host = host.split(':').next().unwrap_or(host);
    if host.is_empty() || !host.contains('.') && host != "localhost" {
        return Err(url_error());
    }
    Ok(url.to_string())
}

fn strip_prefix_ignore_ascii_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    if value.len() < prefix.len() {
        return None;
    }
    let (head, tail) = value.split_at(prefix.len());
    if head.eq_ignore_ascii_case(prefix) {
        Some(tail)
    } else {
        None
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[index + 1..index + 3]) {
                if let Ok(value) = u8::from_str_radix(hex, 16) {
                    out.push(value);
                    index += 3;
                    continue;
                }
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn subscription_name(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or(host);
    let host = host.split(':').next().unwrap_or(host);
    if host.is_empty() {
        "订阅".to_string()
    } else {
        host.to_string()
    }
}

fn clean_name(name: &str, fallback: &str) -> String {
    let name: String = name
        .trim()
        .chars()
        .filter(|ch| *ch != '/' && *ch != '\\' && *ch != '\n' && *ch != '\r')
        .take(80)
        .collect();
    if name.is_empty() {
        fallback.to_string()
    } else {
        name
    }
}

fn looks_like_html_document(raw: &str) -> bool {
    let lower = raw.trim_start().to_ascii_lowercase();
    lower.starts_with("<!doctype html")
        || lower.starts_with("<html")
        || lower.starts_with("<?xml")
        || lower.contains("</html>")
        || lower.contains("</body>")
}

/// Validates that an `http://` or `https://` line inside a pure-node subscription
/// has strict proxy-URI shape (no non-root path, no HTML/prose wrapper, and either
/// explicit credentials `user:pass@` or an explicit non-zero `:port`), preventing
/// web URLs in HTTP 200 error/notice pages from being misparsed as HTTP proxies.
fn is_strict_http_proxy_uri(line: &str) -> bool {
    let Some((scheme, rest)) = line.split_once("://") else {
        return false;
    };
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")) {
        return false;
    }
    let before_frag = rest.split_once('#').map_or(rest, |(left, _)| left);
    if before_frag.is_empty()
        || before_frag
            .chars()
            .any(|ch| ch.is_whitespace() || matches!(ch, '<' | '>' | '"' | '\''))
    {
        return false;
    }
    let authority_and_path = before_frag.split_once('?').map_or(before_frag, |(left, _)| left);
    let authority = match authority_and_path.split_once('/') {
        Some((auth, path)) => {
            if !path.is_empty() {
                return false;
            }
            auth
        }
        None => authority_and_path,
    };
    if authority.is_empty() {
        return false;
    }
    let (has_userinfo, hostport) = match authority.rsplit_once('@') {
        Some((user, hp)) => (!user.is_empty(), hp),
        None => (false, authority),
    };
    if hostport.is_empty() {
        return false;
    }
    let (host, explicit_port) = if let Some(stripped) = hostport.strip_prefix('[') {
        let Some((h, after)) = stripped.split_once(']') else {
            return false;
        };
        let port = match after.strip_prefix(':') {
            Some(raw_port) => match raw_port.parse::<u16>() {
                Ok(p) if p > 0 => Some(p),
                _ => return false,
            },
            None if after.is_empty() => None,
            None => return false,
        };
        (h, port)
    } else if let Some((h, raw_port)) = hostport.rsplit_once(':') {
        if h.contains(':') {
            return false;
        }
        match raw_port.parse::<u16>() {
            Ok(p) if p > 0 => (h, Some(p)),
            _ => return false,
        }
    } else {
        (hostport, None)
    };
    if host.is_empty() {
        return false;
    }
    has_userinfo || explicit_port.is_some()
}

fn is_subscription_node_uri_line(line: &str) -> bool {
    let Some((scheme, rest)) = line.split_once("://") else {
        return false;
    };
    if rest.trim().is_empty() {
        return false;
    }
    match scheme.to_ascii_lowercase().as_str() {
        "vless" | "vmess" | "trojan" | "ss" | "hysteria" | "hysteria2" | "hy2" | "tuic"
        | "anytls" | "socks5" | "socks5h" | "socks" => true,
        "http" | "https" => is_strict_http_proxy_uri(line),
        _ => false,
    }
}

fn wrap_nodes_as_subscription_yaml(raw: &str) -> Option<(String, usize)> {
    if looks_like_html_document(raw) {
        return None;
    }
    let candidates: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter(|line| is_subscription_node_uri_line(line))
        .collect();
    if candidates.is_empty() {
        return None;
    }
    let filtered = candidates.join("\n");
    let parsed = custom_nodes::parse_nodes_input(&filtered, &[]);
    if parsed.parsed.is_empty() {
        return None;
    }
    let mut state = CustomNodesState {
        overlay_enabled: false,
        rules_enabled: false,
        ..CustomNodesState::default()
    };
    for item in parsed.parsed {
        let id = state.alloc_node_id();
        state.nodes.push(CustomNode {
            id,
            name: item.name,
            enabled: true,
            note: item.note,
            protocol: item.protocol,
            raw_yaml: item.raw_yaml,
            dialer: custom_nodes::DialerTarget::Direct,
        });
    }
    let standalone = custom_nodes::generate_standalone_yaml(&state).ok()?;
    Some((standalone.yaml, standalone.node_count))
}

fn parse_subscription_content(mut content: String) -> Result<(String, usize), String> {
    fn trim_body(text: &mut String) {
        text.truncate(text.trim_end().len());
        let start = text.len() - text.trim_start().trim_start_matches('\u{feff}').len();
        text.drain(..start);
    }
    trim_body(&mut content);
    if let Some(count) = subscription_proxy_count(&content) {
        return Ok((content, count));
    }
    let raw_trimmed = content.clone();
    content.retain(|ch| !ch.is_whitespace());
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    for engine in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(&content) {
            if let Ok(mut decoded) = String::from_utf8(bytes) {
                trim_body(&mut decoded);
                if let Some(count) = subscription_proxy_count(&decoded) {
                    return Ok((decoded, count));
                }
                if let Some(wrapped) = wrap_nodes_as_subscription_yaml(&decoded) {
                    return Ok(wrapped);
                }
            }
            break;
        }
    }
    if let Some(wrapped) = wrap_nodes_as_subscription_yaml(&raw_trimmed) {
        return Ok(wrapped);
    }
    Err(content_error())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    use crate::nodes::{KERNEL_DOWN, NEED_PROFILE, NO_MATCH, NO_NODES, NOT_MANUAL, NodeDelay};
    use crate::takeover::{MemoryProxy, MemoryTun, MemoryVpn};

    #[cfg(not(target_os = "android"))]
    #[test]
    #[ignore = "requires BILLOW_TEST_RESOURCES pointing to the built desktop runtime bundle"]
    fn desktop_packaged_runtime_starts_offline() {
        let resources = PathBuf::from(std::env::var_os("BILLOW_TEST_RESOURCES").expect("BILLOW_TEST_RESOURCES"));
        let dir = temp_dir("offline-package");
        let home = dir.0.join("home");
        let mut manager = crate::kernel::KernelManager::open(dir.0.join("kernels"), crate::kernel::PlatformTarget::current());
        assert!(!manager.status().ready);
        manager.seed_desktop(&resources).unwrap();
        crate::bundled_geo::seed_directory(&resources.join("geo"), &home).unwrap();
        let port_socket = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = port_socket.local_addr().unwrap().port();
        let api_socket = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let api_port = api_socket.local_addr().unwrap().port();
        drop((port_socket, api_socket));
        // Refuse any GEO download: these rules must load from the installer snapshot.
        let yaml = format!("mixed-port: {port}\nexternal-controller: 127.0.0.1:{api_port}\nsecret: billow-offline-test\nmode: rule\ngeodata-mode: true\ngeox-url:\n  geoip: http://127.0.0.1:9/unavailable\n  geosite: http://127.0.0.1:9/unavailable\n  mmdb: http://127.0.0.1:9/unavailable\n  asn: http://127.0.0.1:9/unavailable\nrules:\n  - GEOIP,CN,DIRECT\n  - GEOSITE,cn,DIRECT\n  - IP-ASN,13335,DIRECT\n  - MATCH,DIRECT\n");
        let mut runtime = ProcessRuntime::new(dir.0.join("profiles"));
        runtime.home_dir = home;
        runtime.set_bundled_resources(resources);
        runtime.set_kernel_path(manager.connect().kernel_path);
        runtime.start_or_reload(&yaml).unwrap();
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());
        runtime.start_or_reload(&yaml.replace("geodata-mode: true", "geodata-mode: false")).unwrap();
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());
        runtime.stop();
        assert!(!runtime.running());
    }

    /// Local TCP target that answers each marker line with `pong:<marker>`.
    fn spawn_marker_target(expected: usize) -> (u16, std::thread::JoinHandle<Vec<String>>) {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..expected {
                let Ok((mut stream, _)) = listener.accept() else { break };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut marker = String::new();
                if reader.read_line(&mut marker).is_err() {
                    break;
                }
                let marker = marker.trim().to_string();
                let _ = write!(stream, "pong:{marker}\n");
                let _ = stream.flush();
                seen.push(marker);
            }
            seen
        });
        (port, handle)
    }

    /// Sends one HTTP CONNECT through the proxy and returns the target's reply.
    fn marker_through_proxy(proxy_port: u16, target_port: u16, marker: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut stream = loop {
            match std::net::TcpStream::connect(("127.0.0.1", proxy_port)) {
                Ok(stream) => break stream,
                Err(error) if Instant::now() < deadline => {
                    let _ = error;
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(error) => panic!("proxy listener never came up: {error}"),
            }
        };
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        write!(
            stream,
            "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
        )
        .unwrap();
        stream.flush().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut status = String::new();
        reader.read_line(&mut status).unwrap();
        assert!(status.contains(" 200"), "CONNECT failed: {status}");
        loop {
            let mut header = String::new();
            reader.read_line(&mut header).unwrap();
            if header == "\r\n" || header.is_empty() {
                break;
            }
        }
        write!(stream, "{marker}\n").unwrap();
        stream.flush().unwrap();
        let mut reply = String::new();
        reader.read_line(&mut reply).unwrap();
        reply.trim().to_string()
    }

    /// Opt-in host proof: both packaged engines carry a marked request, and a
    /// switch in each direction keeps the session usable. Never touches the OS
    /// proxy or TUN; all listeners are loopback.
    #[cfg(not(target_os = "android"))]
    #[test]
    #[ignore = "requires BILLOW_TEST_RESOURCES with packaged Mihomo and billow-kernel; loopback listeners only, no system proxy/TUN"]
    fn packaged_engines_switch_both_ways_with_a_marked_request() {
        let resources = PathBuf::from(std::env::var_os("BILLOW_TEST_RESOURCES").expect("BILLOW_TEST_RESOURCES"));
        let rust = resources.join(if cfg!(target_os = "windows") { "billow-kernel.exe" } else { "billow-kernel" });
        assert!(rust.is_file(), "run tool/prepare_desktop_runtime.mjs to package billow-kernel");
        let dir = temp_dir("engine-package");
        let home = dir.0.join("home");
        let mut manager = crate::kernel::KernelManager::open(dir.0.join("kernels"), crate::kernel::PlatformTarget::current());
        manager.seed_desktop(&resources).unwrap();
        crate::bundled_geo::seed_directory(&resources.join("geo"), &home).unwrap();
        let port_socket = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = port_socket.local_addr().unwrap().port();
        drop(port_socket);
        let yaml = format!("mixed-port: {port}\nmode: rule\nrules:\n  - GEOSITE,cn,DIRECT\n  - MATCH,DIRECT\n");
        let mut runtime = ProcessRuntime::new(dir.0.join("profiles"));
        runtime.home_dir = home;
        runtime.set_bundled_resources(resources.clone());
        runtime.set_kernel_path(manager.installed_path());
        runtime.set_rust_kernel_path(Some(rust));
        let mut book = ProfileBook::open(dir.0.join("book"));
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("direct.yaml", &yaml);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let (target, server) = spawn_marker_target(4);

        book.enable("p1", &RejectSource, &mut runtime);
        let connected = book.connect(&mut runtime, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.system_proxy, "mihomo session failed: {:?}", connected.failure);
        assert_eq!(connected.running_engine.as_deref(), Some("mihomo"));
        assert_eq!(marker_through_proxy(port, target, "mihomo-1"), "pong:mihomo-1");

        let switched = book
            .switch_engine(Engine::Rust, &mut runtime, &mut proxy, &mut tun, &mut vpn)
            .unwrap_or_else(|error| panic!("mihomo -> rust failed: {error}"));
        assert_eq!(switched.engine, "rust");
        assert_eq!(switched.running_engine.as_deref(), Some("rust"));
        assert!(switched.engine_identity.is_some(), "native instance identity is required");
        assert!(switched.system_proxy);
        assert_eq!(marker_through_proxy(port, target, "rust-1"), "pong:rust-1");

        let back = book
            .switch_engine(Engine::Mihomo, &mut runtime, &mut proxy, &mut tun, &mut vpn)
            .unwrap_or_else(|error| panic!("rust -> mihomo failed: {error}"));
        assert_eq!(back.engine, "mihomo");
        assert_eq!(back.running_engine.as_deref(), Some("mihomo"));
        assert!(back.system_proxy);
        assert_eq!(marker_through_proxy(port, target, "mihomo-2"), "pong:mihomo-2");

        // This supported Mihomo domain selector is still rejected by the
        // Rust sniffer. The live session must survive target validation.
        let grouped = format!(
            "mixed-port: {port}\nmode: rule\nsniffer:\n  enable: true\n  force-domain: ['geosite:cn']\nrules:\n  - MATCH,DIRECT\n"
        );
        book.save_profile_content("p1", &grouped, &mut runtime);
        let refused = book
            .switch_engine(Engine::Rust, &mut runtime, &mut proxy, &mut tun, &mut vpn)
            .unwrap_err();
        assert!(refused.contains("未接受当前配置"), "{refused}");
        let snapshot = book.snapshot();
        assert_eq!(snapshot.engine, "mihomo");
        assert_eq!(snapshot.running_engine.as_deref(), Some("mihomo"));
        assert!(snapshot.connected);
        assert_eq!(marker_through_proxy(port, target, "mihomo-3"), "pong:mihomo-3");

        book.disconnect(&mut runtime, &mut proxy, &mut tun, &mut vpn);
        runtime.shutdown();
        let markers = server.join().unwrap();
        assert_eq!(markers, ["mihomo-1", "rust-1", "mihomo-2", "mihomo-3"]);
    }

    /// Use a private local fixture to compare the downloaded YAML with the exact
    /// configuration transformation used by activate(). Never embeds subscription data.
    #[cfg(not(target_os = "android"))]
    #[test]
    #[ignore = "requires BILLOW_TEST_PROFILE_DIR and BILLOW_TEST_KERNEL; isolated loopback listeners, no system proxy/TUN"]
    fn external_profile_survives_runtime_preparation() {
        let directory = PathBuf::from(std::env::var_os("BILLOW_TEST_PROFILE_DIR").expect("fixture directory"));
        let kernel = PathBuf::from(std::env::var_os("BILLOW_TEST_KERNEL").expect("test kernel"));
        let content = fs::read_to_string(directory.join("input.yaml")).unwrap();
        let prepared = prepare(&content, "").unwrap_or_else(|_| panic!("fixture could not be prepared"));
        let settings = KernelSettings::default();
        let (yaml, _) = apply_settings(&prepared.yaml, &settings, true).unwrap();
        let yaml = ensure_tun_dns(&yaml, &settings).unwrap();
        let yaml = nodes::ensure_controller(&nodes::prioritize_selections(&yaml, &BTreeMap::new()));
        let path = directory.join("prepared.yaml");
        fs::write(&path, &yaml).unwrap();
        let output = Command::new(&kernel).arg("-t").arg("-d").arg(directory.join("home"))
            .arg("-f").arg(path).output().unwrap();
        let mut logs = output.stdout;
        logs.extend(output.stderr);
        fs::write(directory.join("prepared-validation.log"), logs).unwrap();
        assert!(output.status.success(), "kernel validation failed; inspect the private fixture's prepared-validation.log");
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let controller = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let controller_port = controller.local_addr().unwrap().port();
        let mut config: Value = serde_yaml::from_str(&yaml).unwrap();
        let map = config.as_mapping_mut().unwrap();
        map.insert(Value::String("mixed-port".into()), Value::Number(port.into()));
        map.insert(Value::String("allow-lan".into()), Value::Bool(false));
        map.insert(Value::String("bind-address".into()), Value::String("127.0.0.1".into()));
        map.insert(Value::String("external-controller".into()), Value::String(format!("127.0.0.1:{controller_port}")));
        for name in ["port", "socks-port", "redir-port", "tproxy-port"] {
            map.insert(Value::String(name.into()), Value::Number(0.into()));
        }
        if let Some(dns) = map.get_mut(Value::String("dns".into())).and_then(Value::as_mapping_mut) {
            dns.insert(Value::String("listen".into()), Value::String("127.0.0.1:0".into()));
        }
        let yaml = force_tun(&serde_yaml::to_string(&config).unwrap(), false, None).unwrap();
        drop((listener, controller));
        let mut runtime = ProcessRuntime::new(directory.join("runtime"));
        runtime.home_dir = directory.join("home");
        runtime.set_kernel_path(Some(kernel));
        let result = runtime.start_or_reload(&yaml);
        if let Err(message) = &result { fs::write(directory.join("startup-error.log"), message).unwrap(); }
        assert!(result.is_ok(), "kernel startup failed; inspect the private fixture's startup-error.log");
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());
        runtime.stop();
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    #[ignore = "requires BILLOW_TEST_PROFILE_DIR, BILLOW_TEST_RUST_KERNEL and BILLOW_TEST_RESOURCES"]
    fn rust_subscription_runs_through_profile_session() {
        let fixture = PathBuf::from(std::env::var_os("BILLOW_TEST_PROFILE_DIR").unwrap());
        let resources = PathBuf::from(std::env::var_os("BILLOW_TEST_RESOURCES").unwrap());
        let rust = PathBuf::from(std::env::var_os("BILLOW_TEST_RUST_KERNEL").unwrap());
        let content = fs::read_to_string(fixture.join("input.yaml")).unwrap();
        let dir = temp_dir("rust-subscription-session");
        let mut book = ProfileBook::open(dir.0.join("book"));
        book.set_platform(ClientPlatform::Desktop);
        let port = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
        book.settings.mixed_port = Some(port);

        let mut runtime = ProcessRuntime::new(dir.0.join("runtime"));
        runtime.home_dir = dir.0.join("home");
        runtime.set_bundled_resources(resources);
        runtime.set_rust_kernel_path(Some(rust));
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        book.switch_engine(Engine::Rust, &mut runtime, &mut proxy, &mut tun, &mut vpn).unwrap();

        let added = book.add_local("subscription.yaml", &content);
        let id = added.profiles[0].id.clone();
        let enabled = book.enable(&id, &RejectSource, &mut runtime);
        if let Some(failure) = &enabled.failure {
            fs::write(fixture.join("profile-session-error.log"), failure).unwrap();
        }
        assert!(enabled.kernel_running, "subscription failed to start through ProfileBook");
        assert!(nodes::controller_from_yaml(book.runtime_base.as_deref().unwrap()).is_some());
        let connected = book.connect(&mut runtime, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.connected);
        assert_eq!(connected.running_engine.as_deref(), Some("rust"));
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());
        assert!(!connected.node_catalog.is_empty(), "the controller must expose subscription groups");
        book.disconnect(&mut runtime, &mut proxy, &mut tun, &mut vpn);
        runtime.shutdown();
    }

    /// Opt-in host smoke test: uses an installed Mihomo, never writes system proxy settings.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires BILLOW_TEST_KERNEL; BILLOW_TEST_TUN=1 requests macOS administrator consent"]
    fn macos_real_kernel_listens_and_reloads() {
        use crate::takeover::TunGrant;
        let path = PathBuf::from(std::env::var_os("BILLOW_TEST_KERNEL").expect("BILLOW_TEST_KERNEL"));
        let dir = temp_dir("macos-real-kernel");
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let api = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let api_port = api.local_addr().unwrap().port();
        drop(api);
        let yaml = format!("mixed-port: {port}\nexternal-controller: 127.0.0.1:{api_port}\nsecret: billow-local-smoke\nmode: direct\ntun:\n  enable: false\n  auto-route: false\n");
        let mut runtime = ProcessRuntime::new(&dir.0);
        runtime.set_kernel_path(Some(path.clone()));
        runtime.start_or_reload(&yaml).unwrap();
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());
        let pid = runtime.child.as_ref().unwrap().id();
        runtime.start_or_reload(&yaml.replace("mode: direct", "mode: rule")).unwrap();
        assert_eq!(runtime.child.as_ref().unwrap().id(), pid);
        nodes::put_config(runtime.controller.as_ref().unwrap(), &yaml.replace(&format!("mixed-port: {port}"), "mixed-port: 0")).unwrap();
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
        runtime.start_or_reload(&yaml.replace("mode: direct", "mode: rule")).unwrap();
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok(), "reconnect must restore a lost listener even when YAML is unchanged");
        if std::env::var("BILLOW_TEST_TUN").as_deref() == Ok("1") {
            let mut grant = takeover::HostTun::host();
            grant.set_kernel_path(Some(path));
            assert!(grant.authorize().unwrap(), "macOS authorization was cancelled");
            runtime.start_or_reload(&yaml.replace("enable: false", "enable: true")).unwrap();
            assert!(nodes::listeners_ready(runtime.controller.as_ref().unwrap(), Some(port), true));
            assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());
            runtime.start_or_reload(&yaml).unwrap();
        }
        runtime.stop();
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
        // Rust YAML parsing accepts this, but the real core exits on an unsupported
        // protocol. The UI must receive that reason, not just "内核没有启动".
        let invalid = format!("{yaml}proxies:\n  - {{name: invalid-test, type: billow-invalid-test}}\n");
        let error = runtime.start_or_reload(&invalid).unwrap_err();
        assert!(error.contains("billow-invalid-test"), "kernel reason was lost: {error}");
        assert!(runtime.pull_logs().iter().any(|line| line.message.contains("billow-invalid-test")));
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "requires BILLOW_TEST_KERNEL; uses isolated loopback streams without OS proxy/TUN changes"]
    fn real_selector_switch_reconnects_old_streams_and_keeps_other_groups() {
        use std::io::Write;
        use std::net::{TcpListener, TcpStream};
        fn tunnel(port: u16, destination: u16) -> TcpStream {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            write!(stream, "CONNECT 127.0.0.1:{destination} HTTP/1.1\r\nHost: 127.0.0.1:{destination}\r\n\r\n").unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new(); reader.read_line(&mut line).unwrap();
            assert!(line.contains("200"), "CONNECT was rejected");
            loop { line.clear(); reader.read_line(&mut line).unwrap(); if line == "\r\n" || line.is_empty() { break; } }
            stream
        }
        fn echo(stream: &mut TcpStream) {
            stream.write_all(b"ping").unwrap();
            let mut data = [0; 4]; stream.read_exact(&mut data).unwrap();
            assert_eq!(&data, b"ping");
        }
        let first = TcpListener::bind("127.0.0.1:0").unwrap();
        let second = TcpListener::bind("127.0.0.1:0").unwrap();
        let first_port = first.local_addr().unwrap().port();
        let second_port = second.local_addr().unwrap().port();
        first.set_nonblocking(true).unwrap(); second.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            std::thread::scope(|scope| {
                while !server_stop.load(Ordering::Relaxed) {
                    for listener in [&first, &second] {
                        if let Ok((mut stream, _)) = listener.accept() {
                            let stop = Arc::clone(&server_stop);
                            scope.spawn(move || {
                                stream.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
                                let mut bytes = [0; 64];
                                while !stop.load(Ordering::Relaxed) {
                                    match stream.read(&mut bytes) {
                                        Ok(0) => break,
                                        Ok(n) => { if stream.write_all(&bytes[..n]).is_err() { break; } }
                                        Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                                        Err(_) => break,
                                    }
                                }
                            });
                        }
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            });
        });
        struct StopOnDrop(Arc<AtomicBool>);
        impl Drop for StopOnDrop { fn drop(&mut self) { self.0.store(true, Ordering::Relaxed); } }
        let guard = StopOnDrop(Arc::clone(&stop));
        let mixed = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = mixed.local_addr().unwrap().port();
        let dir = temp_dir("real-node-switch");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        let config = format!("mixed-port: {port}\nmode: rule\nproxies:\n  - {{name: old, type: direct}}\n  - {{name: new, type: direct}}\n  - {{name: other, type: direct}}\nproxy-groups:\n  - {{name: Switching, type: select, proxies: [old, new]}}\n  - {{name: Unrelated, type: select, proxies: [other]}}\nrules:\n  - DST-PORT,{first_port},Switching\n  - MATCH,Unrelated\n");
        book.add_local("test", &config);
        let mut runtime = ProcessRuntime::new(&dir.0);
        runtime.home_dir = dir.0.join("home");
        runtime.set_kernel_path(Some(PathBuf::from(std::env::var_os("BILLOW_TEST_KERNEL").expect("test kernel"))));
        drop(mixed);
        let initial = book.enable("p1", &RejectSource, &mut runtime);
        assert!(initial.failure.is_none(), "isolated core did not start");
        let mut old = tunnel(port, first_port);
        let mut other = tunnel(port, second_port);
        echo(&mut old); echo(&mut other);
        let selected = book.select_node("Switching", "new", &mut runtime);
        assert!(selected.nodes_error.is_none() && selected.notice.is_none());
        let mut byte = [0];
        match old.read(&mut byte) {
            Ok(0) => {}
            Err(error) if matches!(error.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted) => {}
            other => panic!("old stream was not closed: {other:?}"),
        }
        echo(&mut other);
        let mut new = tunnel(port, first_port); echo(&mut new);
        let connections = runtime.connections();
        assert!(connections.iter().any(|connection| connection.chains.iter().any(|name| name == "new")));
        drop((old, other, new));
        runtime.stop();
        drop(guard);
        server.join().unwrap();
    }

    #[test]
    fn repeated_anchor_names_do_not_rebind_urls_to_an_unrelated_mapping() {
        let content = "base: &BaseProvider {type: http}\nproxy-providers:\n  first: {<<: *BaseProvider, url: &Subscription 'https://example.com/first'}\n  second: {<<: *BaseProvider, url: &Subscription 'https://example.com/second'}\n  chained: {<<: *BaseProvider, url: *Subscription}\nother: &Other {type: select}\n";
        let config = parse_yaml(content).unwrap();
        assert_eq!(config["proxy-providers"]["chained"]["url"].as_str(), Some("https://example.com/second"));
        assert_eq!(config["proxy-providers"]["first"]["url"].as_str(), Some("https://example.com/first"));
        for (first, second) in [("one", "two"), ("[one]", "[two]"), ("{key: one}", "{key: two}")] {
            let text = format!("first: &same {first}\nbefore: *same\nsecond: &same {second}\nafter: *same\nother: &other {{kind: unrelated}}\n");
            let parsed = parse_yaml(&text).unwrap();
            assert_eq!(parsed["before"], parsed["first"], "earlier aliases retain their original definition");
            assert_eq!(parsed["after"], parsed["second"], "later aliases follow the nearest preceding definition");
        }
        let prepared = prepare(content, "").unwrap_or_else(|_| panic!("valid repeated anchors"));
        let (yaml, _) = apply_settings(&prepared.yaml, &KernelSettings::default(), true).unwrap();
        let final_config: Value = serde_yaml::from_str(&nodes::ensure_controller(&yaml)).unwrap();
        assert_eq!(final_config["proxy-providers"]["chained"]["url"].as_str(), Some("https://example.com/second"));
    }

    #[test]
    fn provider_urls_keep_scalar_types_through_aliases_overrides_and_runtime_settings() {
        let content = "provider-url: &provider-url 'https://example.com/sub?token=test'\nhttp-provider: &http-provider\n  type: http\n  url: *provider-url\nproxy-providers:\n  inherited:\n    <<: *http-provider\n  explicit:\n    <<: *http-provider\n    url: 'https://example.org/other'\nproxy-groups:\n  - {name: Select, type: select, use: [inherited, explicit]}\n";
        for overlay in ["", "proxy-providers:\n  inherited:\n    url: 'https://example.net/override'\n"] {
            let prepared = prepare(content, overlay).unwrap_or_else(|_| panic!("valid provider YAML"));
            let (yaml, _) = apply_settings(&prepared.yaml, &KernelSettings::default(), true).unwrap();
            let yaml = ensure_tun_dns(&yaml, &KernelSettings::default()).unwrap();
            let yaml = nodes::ensure_controller(&nodes::prioritize_selections(&yaml, &BTreeMap::new()));
            let final_config: Value = serde_yaml::from_str(&yaml).unwrap();
            let expected = if overlay.is_empty() { "https://example.com/sub?token=test" } else { "https://example.net/override" };
            assert_eq!(final_config["proxy-providers"]["inherited"]["url"].as_str(), Some(expected));
            assert_eq!(final_config["proxy-providers"]["explicit"]["url"].as_str(), Some("https://example.org/other"));
        }
        // A URL mapping has no unambiguous string value; rewriting it would invent
        // an address. Preserve the input for the kernel's explicit type diagnostic.
        let invalid = "proxy-providers:\n  broken:\n    type: http\n    url: {subscription: null}\n";
        let prepared = prepare(invalid, "").unwrap_or_else(|_| panic!("syntactically valid YAML"));
        let output: Value = serde_yaml::from_str(&prepared.yaml).unwrap();
        assert!(output["proxy-providers"]["broken"]["url"].is_mapping());
    }

    #[test]
    fn prepared_configs_resolve_merge_keys_like_the_kernel() {
        let content = "p: &p {type: http, interval: 86400, behavior: classical}
proxies: []
rule-providers:
  a: {<<: *p, url: 'https://x/a.yaml'}
proxy-groups:
  - {<<: {type: select}, name: G, proxies: [DIRECT]}
";
        let Ok(prepared) = prepare(content, "") else { panic!("config should prepare") };
        let value: Value = serde_yaml::from_str(&prepared.yaml).unwrap();
        assert_eq!(value["rule-providers"]["a"]["type"].as_str(), Some("http"));
        assert_eq!(value["rule-providers"]["a"]["url"].as_str(), Some("https://x/a.yaml"));
        assert_eq!(value["proxy-groups"][0]["type"].as_str(), Some("select"));
        assert!(!prepared.yaml.contains("<<"), "{}", prepared.yaml);
    }

    #[test]
    fn listener_failures_explain_the_port_or_tun_conflict() {
        let mixed = friendly_listen_error(
            "Start Mixed(http+socks) server error: listen tcp 127.0.0.1:7890: bind: Only one usage of each socket address (protocol/network address/port) is normally permitted.",
        );
        assert!(mixed.starts_with("端口 127.0.0.1:7890 已被其他程序占用"), "{mixed}");
        let unix = friendly_listen_error("Start Mixed(http+socks) server error: listen tcp 127.0.0.1:7891: bind: address already in use");
        assert!(unix.contains("127.0.0.1:7891"));
        let denied = friendly_listen_error("Start TUN listening error: configure tun interface: Access is denied.");
        assert!(denied.contains("管理员权限"));
        let clash = friendly_listen_error("Start TUN listening error: Cannot create a file when that file already exists.");
        assert!(clash.contains("另一个代理客户端"));
        assert_eq!(friendly_listen_error("something else"), "something else");

        // The same classifier exposes the settings shortcut as a structured hint
        // so views never match this translated text (T8).
        let (_, port_hint) = friendly_listen_error_parts(
            "Start Mixed(http+socks) server error: listen tcp 127.0.0.1:7890: bind: address already in use",
        );
        assert_eq!(port_hint, Some(FailureHint::Port));
        let (rust, hint) = friendly_listen_error_parts("error: [bind] bind 127.0.0.1:7890 failed: Address already in use (os error 48)");
        assert_eq!(hint, Some(FailureHint::Port));
        assert!(rust.contains("127.0.0.1:7890"));
        let (_, tun_hint) = friendly_listen_error_parts("Start TUN listening error: configure tun interface: Access is denied.");
        assert_eq!(tun_hint, Some(FailureHint::Tun));
        let (_, none) = friendly_listen_error_parts("something else");
        assert_eq!(none, None);
    }

    #[test]
    fn old_bind_failure_is_history_after_reopening() {
        let dir = temp_dir("old-bind-failure");
        let mut book = ProfileBook::open(&dir.0);
        let error = "error: [bind] bind 127.0.0.1:7890 failed: Address already in use (os error 48)";
        book.report_failure(error.into());
        book.persist();
        let restored = ProfileBook::open(&dir.0);
        assert!(restored.snapshot().failure.is_none());
        assert!(restored.logs.iter().any(|line| line.message.contains("7890")));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn fresh_runtime_preserves_then_reaps_its_recorded_kernel() {
        use std::os::unix::process::CommandExt;
        let dir = temp_dir("orphan record with spaces");
        let config = dir.0.join("runtime-1234.yaml");
        fs::write(&config, "read input\n").unwrap();
        let mut child = Command::new("/bin/sh").arg(&config)
            .stdin(Stdio::piped()).process_group(0).spawn().unwrap();
        let record = dir.0.join("kernel.pid");
        let mut runtime = ProcessRuntime::new(&dir.0);
        fs::write(&record, format!("{}\n/bin/other", child.id())).unwrap();
        runtime.stop_kernel();
        assert!(child.try_wait().unwrap().is_none());
        fs::write(&record, format!("{}\n/bin/sh", child.id())).unwrap();
        runtime.stop(); // First step of launch on the replacement host.
        assert!(record.is_file());
        reap_stale_unix_kernel(&dir.0);
        let ended = child.try_wait().unwrap().is_some();
        drop(child.stdin.take());
        child.wait().unwrap();
        assert!(ended);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn only_app_managed_kernels_are_swept() {
        let kernel = PathBuf::from(r"C:\Users\a\AppData\Roaming\app.billow.client\kernels\files\abc\core.exe");
        assert_eq!(kernel_root(&kernel), Some(PathBuf::from(r"C:\Users\a\AppData\Roaming\app.billow.client\kernels")));
        assert_eq!(kernel_root(&PathBuf::from(r"C:\tools\mihomo.exe")), None);
    }

    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn leak_test_measures_on_every_platform() {
        use crate::probe::LeakPlatform;
        let dir = temp_dir("leak-platform");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        assert_eq!(book.leak_platform(), LeakPlatform::SystemProxy);
        book.takeover.tun = true;
        assert_eq!(book.leak_platform(), LeakPlatform::Tunnel);
        for platform in [ClientPlatform::Ios, ClientPlatform::MacPacketTunnel] {
            book.set_platform(platform);
            assert_eq!(book.leak_platform(), LeakPlatform::Tunnel);
        }
        book.set_platform(ClientPlatform::Android);
        book.engine = Engine::Rust;
        assert_eq!(book.leak_platform(), LeakPlatform::AppExcluded { routes_ipv6: true });
        book.engine = Engine::Mihomo;
        assert_eq!(book.leak_platform(), LeakPlatform::AppExcluded { routes_ipv6: false });
    }

    fn temp_dir(name: &str) -> TempDir {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "billow-profile-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    #[test]
    fn process_shutdown_checks_the_owned_smart_profile_before_terminating() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        for (status, warning) in [
            (204, None), (404, None), (405, None),
            (401, Some("认证失败")), (409, Some("已切换")),
            (500, Some("写入磁盘")), (0, Some("未收到")),
        ] {
            let dir = temp_dir("stop-checkpoint");
            let server = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = server.local_addr().unwrap().port();
            let peer = std::thread::spawn(move || {
                let (mut socket, _) = server.accept().unwrap();
                let mut reader = BufReader::new(&socket);
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") && reader.read_line(&mut head).unwrap() > 0 {}
                let head = head.to_ascii_lowercase();
                assert!(head.starts_with("post /cache/smart/checkpoint http/"));
                assert!(head.contains("authorization: bearer local-secret"));
                assert!(head.contains("x-billow-instance: owned-child"));
                assert!(head.contains("x-billow-smart-profile: yq"));
                if status == 0 {
                    std::thread::sleep(Duration::from_millis(1800));
                } else {
                    write!(socket, "HTTP/1.1 {status} Result\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                }
            });
            let mut runtime = ProcessRuntime::new(&dir.0);
            runtime.launched_engine = Some(Engine::Rust);
            runtime.last_requested_yaml = Some("profile: {x-billow-profile-id: a}\n".into());
            runtime.launched_identity = Some("owned-child".into());
            runtime.controller = Some(ControllerEndpoint { host: "127.0.0.1".into(), port, secret: "local-secret".into() });
            let start = Instant::now();
            runtime.shutdown();
            assert!(start.elapsed() < Duration::from_millis(1700), "stop exceeded the checkpoint budget");
            assert!(runtime.controller.is_none());
            if let Some(text) = warning {
                assert!(runtime.pending_logs.iter().any(|line| line.message.contains(text)), "{status}");
            } else {
                assert!(runtime.pending_logs.is_empty());
            }
            peer.join().unwrap();
        }
    }

    struct MapSource {
        items: HashMap<String, Result<FetchedSubscription, String>>,
    }

    impl SubscriptionSource for MapSource {
        fn fetch(&self, url: &str) -> Result<FetchedSubscription, String> {
            self.items
                .get(url)
                .cloned()
                .unwrap_or(Err(fetch_error()))
        }
    }

    struct RejectSource;

    impl SubscriptionSource for RejectSource {
        fn fetch(&self, _url: &str) -> Result<FetchedSubscription, String> {
            Err(fetch_error())
        }
    }

    struct FakeKernel {
        running: Option<String>,
        fail: bool,
        calls: u32,
    }

    impl KernelLaunch for FakeKernel {
        fn start_or_reload(&mut self, config_yaml: &str) -> Result<(), String> {
            self.calls += 1;
            if self.fail {
                return Err(kernel_error());
            }
            self.running = Some(config_yaml.to_string());
            Ok(())
        }
    }

    fn config(port: i64) -> String {
        format!("mixed-port: {port}\nmode: rule\nproxies: []\n")
    }

    #[test]
    fn ios_selects_a_profile_for_the_packet_tunnel_without_starting_a_process() {
        let dir = temp_dir("ios-profile");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Ios);
        let id = book.add_local("ios.yaml", &config(7890)).profiles[0].id.clone();
        let mut kernel = FakeKernel { running: None, fail: true, calls: 0 };

        let selected = book.enable(&id, &RejectSource, &mut kernel);

        assert_eq!(selected.active_id.as_deref(), Some(id.as_str()));
        assert!(selected.failure.is_none());
        assert_eq!(kernel.calls, 0);
        assert!(book.effective_config().is_ok());
    }

    #[test]
    fn packet_inbound_settings_update_the_next_launch_and_restore_a_failed_publish() {
        #[derive(Default)]
        struct PacketKernel {
            connected: bool,
            reject_prepare: bool,
            live: Option<Value>,
            prepared: Vec<Value>,
            patches: usize,
            reloads: usize,
            recovery: Vec<bool>,
            started_at: Option<u64>,
            replacement: Option<Value>,
        }
        impl KernelLaunch for PacketKernel {
            fn running(&mut self) -> bool { self.connected }
            fn start_or_reload(&mut self, yaml: &str) -> Result<(), String> {
                assert!(self.connected);
                self.reloads += 1;
                self.live = Some(serde_yaml::from_str(yaml).unwrap());
                Ok(())
            }
            fn live_packet_config(&mut self) -> Result<serde_json::Value, String> {
                Ok(serde_json::to_value(self.live.as_ref().unwrap()).unwrap())
            }
            fn packet_session_start(&self) -> Option<u64> { self.started_at }
            fn set_packet_recovery(&mut self, enabled: bool) -> Result<(), String> {
                self.recovery.push(enabled);
                Ok(())
            }
            fn patch_inbound_config(
                &mut self, fields: &serde_json::Map<String, serde_json::Value>, yaml: Option<&str>,
            ) -> Result<(), nodes::ConfigRequestError> {
                assert!(self.connected && yaml.is_none());
                self.patches += 1;
                let live = self.live.as_mut().unwrap();
                for (key, value) in fields {
                    live[key.as_str()] = serde_yaml::to_value(value).unwrap();
                }
                Ok(())
            }
            fn select_packet_profile(&mut self, yaml: &str) -> Result<(), String> {
                if self.reject_prepare {
                    if let Some(replacement) = self.replacement.take() {
                        self.live = Some(replacement);
                        self.started_at = Some(2);
                    }
                    return Err("App Group unavailable".into());
                }
                self.prepared.push(serde_yaml::from_str(yaml).unwrap());
                Ok(())
            }
        }
        let dir = temp_dir("ios-allow-lan-save");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Ios);
        book.engine = Engine::Mihomo;
        let mut kernel = PacketKernel::default();
        let save = |book: &mut ProfileBook, kernel: &mut PacketKernel, flag| {
            let settings = KernelSettings { allow_lan: flag, ..book.settings.clone() };
            book.save_settings(settings, kernel, &mut MemoryProxy::default(), &mut MemoryTun::default(), &mut MemoryVpn::default())
        };
        save(&mut book, &mut kernel, Some(false));
        assert!(kernel.prepared.is_empty());
        let id = book.add_local("lan.yaml", "mixed-port: 7890\nallow-lan: false\nbind-address: 127.0.0.1\nrules: ['DOMAIN,x.example,DIRECT', 'MATCH,DIRECT']\n").profiles[0].id.clone();
        book.enable(&id, &RejectSource, &mut kernel);
        book.disabled_rules.insert(book.active_config_rules()[0].key.clone());
        assert!(save(&mut book, &mut kernel, Some(true)).input_error.is_none());
        assert_eq!(kernel.prepared[0]["bind-address"].as_str(), Some("*"));
        assert_eq!(kernel.prepared[0]["rules"].as_sequence().unwrap().len(), 1);
        assert_eq!(serde_yaml::from_str::<Value>(&book.effective_config().unwrap()).unwrap(), kernel.prepared[0]);
        save(&mut book, &mut kernel, Some(true));
        assert_eq!(kernel.prepared.len(), 1);

        kernel.connected = true;
        kernel.live = kernel.prepared.last().cloned();
        kernel.reject_prepare = true;
        let failed = save(&mut book, &mut kernel, Some(false));
        assert_eq!(failed.input_error.as_deref(), Some("App Group unavailable"));
        assert_eq!(failed.settings.allow_lan, Some(true));
        assert_eq!(ProfileBook::open(&dir.0).settings.allow_lan, Some(true));
        assert_eq!(kernel.live.as_ref().unwrap()["bind-address"].as_str(), Some("*"));
        assert_eq!(kernel.prepared.len(), 1);
        kernel.reject_prepare = false;
        assert!(save(&mut book, &mut kernel, Some(false)).input_error.is_none());
        assert_eq!(kernel.live, kernel.prepared.last().cloned());
        assert_eq!(serde_yaml::from_str::<Value>(book.runtime_base.as_ref().unwrap()).unwrap()["rules"].as_sequence().unwrap().len(), 2);
        assert_eq!(kernel.prepared[1]["bind-address"].as_str(), Some("127.0.0.1"));
        assert_eq!(ProfileBook::open(&dir.0).settings.allow_lan, Some(false));

        for platform in [ClientPlatform::Ios, ClientPlatform::MacPacketTunnel] {
            let mac = platform == ClientPlatform::MacPacketTunnel;
            let dir = temp_dir("rust-inbound-save");
            let mut book = ProfileBook::open(&dir.0);
            book.set_platform(platform);
            book.engine = Engine::Rust;
            book.settings.auto_connect = false;
            book.add_local("lan.yaml", "mixed-port: 7890\nallow-lan: true\nrules: ['DOMAIN,x.example,DIRECT', 'MATCH,DIRECT']\n");
            let mut kernel = PacketKernel::default();
            book.enable("p1", &RejectSource, &mut kernel);
            book.disabled_rules.insert(book.active_config_rules()[0].key.clone());
            let save = |book: &mut ProfileBook, kernel: &mut PacketKernel, settings| {
                book.save_settings(settings, kernel, &mut MemoryProxy::default(), &mut MemoryTun::default(), &mut MemoryVpn::default())
            };
            let offline = KernelSettings { mixed_port: Some(7891), ..book.settings.clone() };
            assert!(save(&mut book, &mut kernel, offline).input_error.is_none());
            assert_eq!(kernel.prepared.last().unwrap()["mixed-port"].as_i64(), Some(7891));
            let offline_prepares = kernel.prepared.len();
            assert_eq!(kernel.patches, 0);
            assert!(book.runtime_base.is_none());

            // System Settings started a previously prepared version on a
            // different port before the host attached this session.
            let old_live: Value = serde_yaml::from_str(
                "mixed-port: 7889\nauthentication: ['peer:before']\nlan-allowed-ips: ['192.0.2.0/24']\nskip-auth-prefixes: []\nlog-level: warning\n",
            ).unwrap();
            kernel.connected = true;
            kernel.started_at = Some(1);
            kernel.live = Some(old_live.clone());
            let access = KernelSettings {
                mixed_port: Some(7892), lan_auth: vec!["peer:after".into()],
                lan_allowed_ips: vec!["198.51.100.0/24".into()], auto_connect: mac, ..book.settings.clone()
            };
            book.fail_next_save(1);
            let failed = save(&mut book, &mut kernel, access.clone());
            assert!(failed.input_error.is_some() && failed.vpn);
            assert_eq!(kernel.live.as_ref(), Some(&old_live));
            assert_eq!(kernel.prepared.len(), offline_prepares);

            kernel.reject_prepare = true;
            let failed = save(&mut book, &mut kernel, access.clone());
            assert_eq!(failed.input_error.as_deref(), Some("App Group unavailable"));
            assert_eq!(failed.mixed_port, Some(7889));
            assert_eq!(kernel.live.as_ref(), Some(&old_live));
            assert_eq!(ProfileBook::open(&dir.0).settings.mixed_port, Some(7891));
            assert_eq!(kernel.prepared.len(), offline_prepares);

            kernel.reject_prepare = false;
            let saved = save(&mut book, &mut kernel, access);
            assert!(saved.vpn && saved.input_error.is_none());
            assert_eq!(saved.mixed_port, Some(7892));
            let live = kernel.live.as_ref().unwrap();
            let prepared = kernel.prepared.last().unwrap();
            for field in ["mixed-port", "authentication", "lan-allowed-ips", "skip-auth-prefixes"] {
                assert_eq!(live[field], prepared[field]);
            }
            assert_eq!(live["log-level"].as_str(), Some("warning"));
            assert_eq!(prepared["rules"].as_sequence().unwrap().len(), 1);
            assert_eq!(kernel.patches, 5);
            assert_eq!(kernel.reloads, 0);

            if mac {
                assert_eq!(kernel.recovery, [true, false, true, false, true]);
                let replacement: Value = serde_yaml::from_str("mixed-port: 7899\nlog-level: error\n").unwrap();
                kernel.reject_prepare = true;
                kernel.replacement = Some(replacement.clone());
                let access = KernelSettings { mixed_port: Some(7893), ..book.settings.clone() };
                let rejected = save(&mut book, &mut kernel, access);
                assert!(rejected.vpn && rejected.input_error.is_some());
                assert_eq!(kernel.patches, 6);
                assert_eq!(kernel.live, Some(replacement));
                assert_eq!(ProfileBook::open(&dir.0).settings.mixed_port, Some(7892));
            }
        }
    }

    #[test]
    fn mac_packet_tunnel_selects_offline_and_never_requests_desktop_takeover_on_denial() {
        let dir = temp_dir("mac-packet-tunnel");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::MacPacketTunnel);
        book.engine = Engine::Rust;
        book.tun_wanted = true;
        let id = book.add_local("one.yaml", &config(7890)).profiles[0].id.clone();
        #[derive(Default)]
        struct TestTunnel { prepared: Vec<String>, starts: u32, reject_prepare: bool, recovery: Vec<bool>, reject_recovery: bool }
        impl KernelLaunch for TestTunnel {
            fn select_packet_profile(&mut self, yaml: &str) -> Result<(), String> {
                if self.reject_prepare { return Err("prepare failed".into()); }
                self.prepared.push(yaml.into());
                Ok(())
            }
            fn start_or_reload(&mut self, _: &str) -> Result<(), String> {
                self.starts += 1;
                Err("denied".into())
            }
            fn set_packet_recovery(&mut self, enabled: bool) -> Result<(), String> {
                if self.reject_recovery { return Err("preferences denied".into()); }
                self.recovery.push(enabled);
                Ok(())
            }
        }
        let mut kernel = TestTunnel::default();
        let mut proxy = takeover::MemoryProxy::default();
        let mut tun = takeover::MemoryTun::default();
        let mut vpn = takeover::MemoryVpn::default();
        let selected = book.enable(&id, &RejectSource, &mut kernel);
        assert!(selected.packet_tunnel && !selected.connected && selected.failure.is_none());
        assert_eq!(selected.platform, "desktop");
        assert_eq!(kernel.starts, 0);
        assert!(kernel.prepared[0].contains("7890"));
        let second = book.add_local("two.yaml", &config(8790)).profiles.last().unwrap().id.clone();
        assert_eq!(book.enable(&second, &RejectSource, &mut kernel).active_id.as_ref(), Some(&second));
        assert_eq!(serde_yaml::from_str::<serde_yaml::Value>(&kernel.prepared[1]).unwrap()["mixed-port"].as_u64(), Some(8790));
        kernel.reject_prepare = true;
        assert_eq!(book.enable(&id, &RejectSource, &mut kernel).active_id.as_ref(), Some(&second));
        assert_eq!(kernel.prepared.len(), 2);
        kernel.reject_prepare = false;
        book.import_custom_nodes("anytls://pass@node.example:443/#Custom", None, &mut kernel).unwrap();
        let custom = book.use_custom_profile(&mut kernel).unwrap();
        assert!(custom.custom_profile_active && !custom.connected);
        assert!(kernel.prepared.last().unwrap().contains("node.example"));
        assert_eq!(kernel.starts, 0);
        let mut settings = book.settings.clone();
        settings.auto_connect = true;
        let enabled = book.save_settings(settings, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(enabled.settings.auto_connect && !enabled.connected);
        assert_eq!(kernel.recovery, [true]);
        assert_eq!(kernel.starts, 0);
        kernel.reject_recovery = true;
        let mut settings = book.settings.clone();
        settings.auto_connect = false;
        let rejected = book.save_settings(settings.clone(), &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(rejected.settings.auto_connect);
        assert_eq!(rejected.input_error.as_deref(), Some("preferences denied"));
        kernel.reject_recovery = false;
        let disabled = book.save_settings(settings, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!disabled.settings.auto_connect && !disabled.connected);
        assert_eq!(kernel.recovery, [true, false]);
        book.settings.auto_connect = true;
        let denied = book.auto_connect_on_launch(&mut kernel, &mut proxy, &mut tun, &mut vpn).unwrap();
        assert!(denied.failure.is_some() && !denied.connected && !denied.vpn);
        assert_eq!(kernel.starts, 1);
        book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        book.set_system_proxy(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!((tun.authorize_calls, proxy.sets, vpn.establish_calls), (0, 0, 0));
    }

    #[test]
    fn offline_packet_profile_commit_survives_a_failed_followup_preference_read() {
        #[derive(Default)]
        struct OfflineTunnel {
            active_yaml: String,
            fail_read: bool,
        }

        impl KernelLaunch for OfflineTunnel {
            fn select_packet_profile(&mut self, yaml: &str) -> Result<(), String> {
                self.active_yaml = yaml.to_owned();
                Ok(())
            }
            fn refresh_packet_status(&mut self) -> Result<(), String> {
                if self.fail_read { return Err("preferences unavailable".into()); }
                Ok(())
            }
            fn start_or_reload(&mut self, _: &str) -> Result<(), String> {
                panic!("offline profile selection started a tunnel");
            }
        }

        let dir = temp_dir("mac-packet-committed-profile");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::MacPacketTunnel);
        book.engine = Engine::Rust;
        let first = book.add_local("a.yaml", &config(7890)).profiles[0].id.clone();
        let second = book.add_local("b.yaml", &config(8790)).profiles[1].id.clone();
        let mut tunnel = OfflineTunnel::default();
        book.enable(&first, &RejectSource, &mut tunnel);
        tunnel.fail_read = true;

        let snapshot = book.enable(&second, &RejectSource, &mut tunnel);
        assert_eq!(snapshot.active_id.as_ref(), Some(&second));
        assert_eq!(ProfileBook::open(&dir.0).snapshot().active_id.as_ref(), Some(&second));
        assert_eq!(serde_yaml::from_str::<Value>(&tunnel.active_yaml).unwrap()["mixed-port"].as_u64(), Some(8790));
        assert!(!snapshot.connected && !snapshot.vpn);
        assert_eq!(snapshot.failure.as_deref(), Some("preferences unavailable"));
    }

    #[test]
    fn ios_cold_reopen_reattaches_without_connecting_and_retires_only_obsolete_kernel_down() {
        use crate::ios_vpn::{IosEngineState, IosVpnError};
        let root = temp_dir("ios-cold-reattach");
        let create_host = || {
            let mut book = ProfileBook::open(&root.0);
            book.set_platform(ClientPlatform::Ios);
            (book, ProcessRuntime::new(&root.0))
        };
        {
            let (mut book, _) = create_host();
            let active = book.add_local("active.yaml", &config(7890)).profiles[0].id.clone();
            book.add_local("other.yaml", &config(7891));
            book.active_id = Some(active);
            book.settings.auto_connect = true;
            book.home_failure = Some(KERNEL_DOWN.into());
            book.profiles[0].failure = Some(KERNEL_DOWN.into());
            book.profiles[1].failure = Some("other profile error".into());
            book.persist();
        }

        // The extension remains connected after all host memory is discarded.
        let os_only: IosEngineState = serde_json::from_value(serde_json::json!({
            "engine":"rust","installed":true,"connected":true,"detailsAvailable":false
        })).unwrap();
        for _ in 0..2 {
            let (mut book, mut runtime) = create_host();
            let snap = crate::ios_startup_snapshot(&mut book, &mut runtime,
                || Ok(vec![os_only.clone()]), |_| panic!("reattach must not start a tunnel"));
            assert_eq!(snap.packet_session_state, Some(PacketSessionState::Connected));
            assert_eq!(snap.ios_engines.as_deref(), Some(std::slice::from_ref(&os_only)));
            assert!(snap.connected && snap.vpn && snap.kernel_running);
            assert_eq!(snap.running_engine.as_deref(), Some("rust"));
            assert!(snap.engine_version.is_none() && runtime.controller().is_none());
            assert_eq!(snap.packet_controller_ready, Some(false));
            assert!(snap.failure.is_none() && snap.profiles[0].failure.is_none());
            assert_eq!(snap.profiles[1].failure.as_deref(), Some("other profile error"));
        }

        let (mut book, mut runtime) = create_host();
        assert!(book.home_failure.is_none());
        assert!(book.profiles[0].failure.is_none());
        book.home_failure = Some("keep this failure".into());
        let mut details = os_only.clone();
        details.details_available = true;
        details.version = Some("active-version".into());
        details.engine_version = Some("1.2.3".into());
        details.resource_dir = Some(root.0.join("active-version"));
        details.started_at_ms = Some(now_ms());
        let free_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        details.controller_port = Some(free_port);
        let resources = details.resource_dir.as_ref().unwrap();
        fs::create_dir(resources).unwrap();
        fs::write(resources.join("config.rust.yaml"), "external-controller: 127.0.0.1:0\nsecret: from-provider\n").unwrap();
        let recovered = crate::ios_startup_snapshot(&mut book, &mut runtime,
            || Ok(vec![details.clone()]), |_| panic!("attached provider must not restart"));
        assert_eq!(recovered.packet_controller_ready, Some(true));
        assert_eq!(recovered.engine_version.as_deref(), Some("1.2.3"));
        let endpoint = runtime.controller().unwrap();
        assert_eq!((endpoint.port, endpoint.secret.as_str()), (free_port, "from-provider"));
        assert_eq!(recovered.failure.as_deref(), Some("keep this failure"));
        assert!(runtime.memory_watch.is_some());

        details.footprint_bytes = Some(24_000_000);
        details.resident_bytes = Some(0);
        book.sync_packet_tunnel(&mut runtime, Some(&details));
        assert_eq!(book.snapshot().kernel_memory, Some(24_000_000));
        assert!(runtime.memory_watch.is_none());

        details.footprint_bytes = Some(0);
        book.sync_packet_tunnel(&mut runtime, Some(&details));
        assert!(runtime.memory_watch.is_some());

        let unknown = crate::ios_startup_snapshot(&mut book, &mut runtime,
            || Err(IosVpnError::host("preferences unavailable")), |_| panic!("system state is unknown"));
        assert_eq!(unknown.packet_session_state, Some(PacketSessionState::Unknown));
        assert!(unknown.ios_engines.is_none() && unknown.connected);
        assert_eq!(runtime.controller().unwrap().port, free_port);

        book.settings.auto_connect = false;
        let down = IosEngineState { connected: false, ..os_only };
        let stopped = crate::ios_startup_snapshot(&mut book, &mut runtime,
            || Ok(vec![down.clone()]), |_| panic!("auto-connect disabled"));
        assert_eq!(stopped.packet_session_state, Some(PacketSessionState::Disconnected));
        assert_eq!(stopped.packet_controller_ready, Some(false));
        assert!(!stopped.connected && !stopped.vpn && stopped.running_engine.is_none());
        assert!(runtime.controller().is_none());
        assert_eq!(stopped.failure.as_deref(), Some("keep this failure"));
    }

    #[test]
    fn ios_cold_launch_only_starts_native_vpn_for_a_confirmed_disconnect_and_respects_guard() {
        use std::cell::Cell;
        use crate::ios_vpn::{IosEngineState, IosVpnError};
        let root = temp_dir("ios-native-auto");
        let mut book = ProfileBook::open(&root.0);
        book.set_platform(ClientPlatform::Ios);
        book.active_id = Some(book.add_local("a", &config(7890)).profiles[0].id.clone());
        book.settings.auto_connect = true;
        let mut runtime = ProcessRuntime::new(&root.0);
        let calls = Cell::new(0);
        let row: IosEngineState = serde_json::from_value(serde_json::json!({
            "engine":"rust","installed":true,"connected":false,"detailsAvailable":false
        })).unwrap();
        let unknown = crate::ios_startup_snapshot(&mut book, &mut runtime, || Err(IosVpnError::host("read failed")),
            |_| panic!("unknown first preference read must not connect"));
        assert_eq!(unknown.packet_session_state, Some(PacketSessionState::Unknown));
        fs::File::create(book.startup_guard_path()).unwrap();
        let guarded = crate::ios_startup_snapshot(&mut book, &mut runtime, || Ok(vec![row.clone()]),
            |_| panic!("aborted launch guard must suppress this attempt"));
        assert!(guarded.failure.unwrap().contains("暂停自动连接"));
        let started = crate::ios_startup_snapshot(&mut book, &mut runtime,
            || Ok(vec![IosEngineState { connected: calls.get() == 1, ..row.clone() }]),
            |_| { calls.set(calls.get() + 1); Ok(()) });
        assert_eq!(calls.get(), 1);
        assert!(started.connected && !book.startup_guard_path().exists());
    }

    #[test]
    fn packet_tunnel_rates_track_actual_bytes_and_reset_on_reconnect() {
        use PacketTrafficSource::{Device, Forwarded};

        let at = Instant::now();
        let mut sample = PacketTraffic::default();
        sample.sample(at, Some(1), Device, TrafficTotals { upload: 100, download: 300 });
        assert_eq!(sample.rate, None);
        sample.sample(at + Duration::from_millis(10), Some(1), Device, TrafficTotals { upload: 101, download: 303 });
        sample.sample(at + Duration::from_secs(2), Some(1), Device, TrafficTotals { upload: 300, download: 900 });
        assert_eq!(sample.rate, Some((100, 300)));
        sample.sample(at + Duration::from_secs(3), Some(1), Forwarded, TrafficTotals { upload: 320, download: 930 });
        assert_eq!(sample.rate, None);
        sample.sample(at + Duration::from_secs(4), Some(2), Forwarded, TrafficTotals { upload: 0, download: 0 });
        assert_eq!(sample.rate, None);
    }

    #[test]
    fn ios_traffic_rates_survive_missing_provider_details() {
        use crate::ios_vpn::IosEngineState;

        let root = temp_dir("ios-packet-traffic");
        let mut book = ProfileBook::open(&root.0);
        book.set_platform(ClientPlatform::Ios);
        let mut runtime = ProcessRuntime::new(&root.0);
        let system_only: IosEngineState = serde_json::from_value(serde_json::json!({
            "engine": "rust", "installed": true, "connected": true, "detailsAvailable": false
        }))
        .unwrap();
        let mut live = IosEngineState {
            details_available: true,
            resource_dir: Some(root.0.join("active-config")),
            started_at_ms: Some(now_ms()),
            in_bytes: Some(100),
            out_bytes: Some(200),
            ..system_only.clone()
        };

        book.sync_packet_tunnel(&mut runtime, Some(&live));
        assert_eq!(book.snapshot().download_total, Some(200));
        assert_eq!(book.snapshot().download, None);
        runtime.packet_traffic.baseline.as_mut().unwrap().0 -= Duration::from_secs(1);

        book.sync_packet_tunnel(&mut runtime, Some(&system_only));
        assert!(book.snapshot().connected);
        live.in_bytes = Some(1100);
        live.out_bytes = Some(2200);
        live.upload_total = Some(100);
        live.download_total = Some(200);
        book.sync_packet_tunnel(&mut runtime, Some(&live));
        assert_eq!(book.snapshot().download_total, Some(200));
        assert_eq!(book.snapshot().download, None);
        runtime.packet_traffic.baseline.as_mut().unwrap().0 -= Duration::from_secs(1);
        live.upload_total = Some(900);
        live.download_total = Some(1600);
        book.sync_packet_tunnel(&mut runtime, Some(&live));
        let snapshot = book.snapshot();
        assert_eq!(snapshot.upload_total, Some(900));
        assert_eq!(snapshot.download_total, Some(1600));
        assert!(snapshot.upload.is_some_and(|rate| rate > 0));
        assert!(snapshot.download.is_some_and(|rate| rate > 0));

        runtime.packet_traffic.baseline.as_mut().unwrap().0 -= Duration::from_secs(1);
        book.sync_packet_tunnel(&mut runtime, Some(&system_only));
        book.sync_packet_tunnel(&mut runtime, Some(&live));
        assert_eq!((book.snapshot().upload, book.snapshot().download), (Some(0), Some(0)));

        book.sync_packet_tunnel(&mut runtime, None);
        assert!(!book.snapshot().connected);
        assert_eq!(book.snapshot().download_total, None);
        book.sync_packet_tunnel(&mut runtime, Some(&live));
        assert_eq!(book.snapshot().download, None);
    }

    /// The macOS menu bar speed only updates from the controller stream, so
    /// provider counters must not stop it (iOS still drops it to save power).
    #[test]
    fn packet_counters_keep_the_controller_traffic_stream_only_on_macos() {
        use crate::ios_vpn::IosEngineState;

        let root = temp_dir("packet-traffic-stream");
        let dir = root.0.join("active-config");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("config.rust.yaml"), "secret: s\n").unwrap();
        let mut book = ProfileBook::open(&root.0);
        let mut runtime = ProcessRuntime::new(&root.0);
        let live: IosEngineState = serde_json::from_value(serde_json::json!({
            "engine": "rust", "installed": true, "connected": true, "detailsAvailable": true,
            "resourceDir": dir, "startedAtMs": now_ms(), "controllerPort": 9,
            "uploadTotal": 100, "downloadTotal": 200
        }))
        .unwrap();

        tauri::async_runtime::block_on(async {
            book.sync_packet_tunnel(&mut runtime, Some(&live));
            book.sync_packet_tunnel(&mut runtime, Some(&live));
        });
        assert!(runtime.packet_traffic.totals.is_some());
        assert_eq!(runtime.traffic_watch.is_some(), cfg!(target_os = "macos"));
    }

    #[test]
    fn ios_nodes_use_provider_members_from_the_tunnel_controller() {
        let dir = temp_dir("ios-provider-nodes");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Ios);
        let config = "external-controller: ''\nmixed-port: 7890\nproxy-providers:\n  Remote: {type: http, url: 'https://example.com/nodes'}\nproxy-groups:\n  - {name: Select, type: select, use: [Remote]}\nrules: ['MATCH,Select']\n";
        let id = book.add_local("ios.yaml", config).profiles[0].id.clone();
        let mut kernel = FakeKernel { running: None, fail: true, calls: 0 };
        book.enable(&id, &RejectSource, &mut kernel);
        assert!(book.snapshot().node_catalog[0].nodes.is_empty());

        let catalog = nodes::runtime_catalog(&serde_json::json!({"proxies": {
            "Select": {"type": "Selector", "all": ["Provider node"], "now": "Provider node"},
            "Provider node": {"type": "Shadowsocks"}
        }})).unwrap();
        let mut runtime = ProcessRuntime::new(&dir.0);
        let live = crate::ios_vpn::IosEngineState { engine: "rust".into(), installed: true,
            connected: true, details_available: true, version: None, engine_version: Some("0.1.3".into()), resource_dir: None, started_at_ms: Some(now_ms()-5000), resident_bytes: Some(50000000), footprint_bytes: Some(24000000), controller_port: None, in_bytes: None, out_bytes: None,
            upload_total: None, download_total: None, last_error: None };
        // Seed the controller response without starting a child or talking to a real socket.
        runtime.controller = book.effective_config().ok().and_then(|yaml| nodes::controller_from_yaml(&yaml));
        runtime.launched_engine = Some(Engine::Rust);
        runtime.cached_catalog = Arc::new(catalog);
        runtime.catalog_updated = Some(Instant::now());
        book.sync_packet_tunnel(&mut runtime, Some(&live));
        let state = book.snapshot();
        assert!(state.connected && state.kernel_running && state.vpn);
        assert_eq!(state.running_engine.as_deref(), Some("rust"));
        assert_eq!(state.kernel_memory, Some(24000000));
        assert!(state.kernel_uptime_secs.unwrap() >= 5);
        assert_eq!(book.snapshot().node_catalog[0].nodes[0].name, "Provider node");
        book.packet_status_unavailable("preference read failed".into());
        let unavailable = book.snapshot();
        assert!(unavailable.connected && unavailable.vpn && unavailable.kernel_running);
        assert_eq!(unavailable.failure.as_deref(), Some("preference read failed"));
        assert_eq!(unavailable.node_catalog[0].nodes[0].name, "Provider node");
        book.sync_packet_tunnel(&mut runtime, None);
        assert!(book.snapshot().failure.is_none());
        assert!(!book.snapshot().connected && !book.snapshot().kernel_running);
        assert!(book.snapshot().node_catalog[0].nodes.is_empty());
    }

    #[test]
    fn subscription_http_error_reports_status_without_response_contents() {
        let response = ureq::Response::new(403, "Forbidden", "private response").unwrap();
        let reason = subscription_request_error(ureq::Error::Status(403, response));
        assert!(reason.contains("HTTP 403"));
        assert!(!reason.contains("private response"));
    }

    #[test]
    fn a_backup_carries_profiles_overrides_settings_and_age_keys() {
        let dir = temp_dir("backup-round-trip");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("home.yaml", &config(7890));
        book.add_subscription("https://example.com/sub");
        book.profiles[1].age_key = "AGE-SECRET-KEY-1EXAMPLE".to_string();
        book.profiles[1].interval_hours = 6;
        book.settings = KernelSettings {
            mixed_port: Some(7891),
            test_url: "https://test.example".to_string(),
            ..KernelSettings::default()
        };
        book.excluded = vec!["com.example.app".to_string()];
        book.tun_wanted = true;
        book.chosen_mode = Some("global".to_string());
        let backup = book.backup_state();
        assert_eq!(backup.profiles.len(), 2);
        assert_eq!(backup.profiles[1].age_key, "AGE-SECRET-KEY-1EXAMPLE");
        assert_eq!(backup.profiles[1].interval_hours, 6);
        assert_eq!(backup.settings.mixed_port, Some(7891));
        assert_eq!(backup.active_id, None);

        // Another machine, or this one after clearing: the state is replaced whole.
        let other = temp_dir("backup-target");
        let mut target = ProfileBook::open(&other.0);
        target.set_platform(ClientPlatform::Desktop);
        target.add_local("unrelated.yaml", &config(7890));
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };
        target.enable("p1", &RejectSource, &mut kernel);
        assert_eq!(target.active_id.as_deref(), Some("p1"));

        let snapshot = target.restore_backup(backup.clone(), &RejectSource, &mut kernel).unwrap();
        assert_eq!(snapshot.profiles.len(), 2);
        assert_eq!(snapshot.profiles[0].name, "home.yaml");
        assert_eq!(snapshot.active_id, None, "the backup had nothing active");
        assert_eq!(snapshot.settings.mixed_port, Some(7891));
        assert!(snapshot.tun_wanted);
        assert_eq!(snapshot.excluded, ["com.example.app"]);
        assert_eq!(target.chosen_mode.as_deref(), Some("global"));
        assert!(target.next_id > 2, "ids keep counting after the restored ones");
        // Written through: a restart reads exactly the restored state.
        assert_eq!(ProfileBook::open(&other.0).backup_state(), backup);
    }

    #[test]
    fn a_restore_that_cannot_write_leaves_every_profile_and_setting_unchanged() {
        let dir = temp_dir("backup-write-failure");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("keep.yaml", &config(7890));
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };
        book.enable("p1", &RejectSource, &mut kernel);
        book.settings = KernelSettings {
            mixed_port: Some(7895),
            ..KernelSettings::default()
        };
        book.persist();
        let before = book.backup_state();
        let on_disk = fs::read_to_string(dir.0.join("profiles.json")).unwrap();

        let mut incoming = before.clone();
        incoming.profiles[0].name = "另一个配置".to_string();
        incoming.profiles[0].content = config(7999);
        incoming.active_id = None;
        incoming.settings.mixed_port = Some(7999);

        book.fail_next_save(1);
        let error = book.restore_backup(incoming, &RejectSource, &mut kernel).unwrap_err();
        assert!(error.contains("没有写入"), "{error}");
        assert_eq!(book.backup_state(), before);
        assert_eq!(book.active_id.as_deref(), Some("p1"));
        assert_eq!(book.snapshot().profiles[0].name, "keep.yaml");
        assert_eq!(fs::read_to_string(dir.0.join("profiles.json")).unwrap(), on_disk);
        assert_eq!(ProfileBook::open(&dir.0).backup_state(), before);
    }

    #[test]
    fn a_restore_that_cannot_reactivate_rolls_back_the_profile_and_the_session() {
        let dir = temp_dir("backup-activate-failure");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("keep.yaml", &config(7890));
        let mut kernel = ModeKernel { alive: false, fail_mode: false, last: String::new(), up: 0, down: 0 };
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        book.enable("p1", &RejectSource, &mut kernel);
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.connected, "the test starts from a connected session");
        let before = book.backup_state();
        let endpoint = book.our_endpoint.clone();
        let on_disk = fs::read_to_string(dir.0.join("profiles.json")).unwrap();

        // The restored profile cannot be loaded, so the whole restore is undone.
        let mut incoming = before.clone();
        incoming.profiles[0].content = "not: [yaml".to_string();
        let error = book.restore_backup(incoming, &RejectSource, &mut kernel).unwrap_err();
        assert!(!error.is_empty());
        assert_eq!(book.backup_state(), before);
        assert_eq!(book.snapshot().profiles[0].name, "keep.yaml");
        assert!(book.connected, "the session that was up stays up");
        assert!(book.takeover.system_proxy, "takeover is not released by a failed restore");
        assert_eq!(book.our_endpoint, endpoint);
        assert!(book.pending_release.is_none());
        assert!(book.home_failure.is_none(), "{:?}", book.home_failure);
        assert_eq!(fs::read_to_string(dir.0.join("profiles.json")).unwrap(), on_disk);
    }

    #[test]
    fn a_restore_reconnects_only_when_the_session_was_connected() {
        let source_dir = temp_dir("backup-reconnect-source");
        let mut source = ProfileBook::open(&source_dir.0);
        source.set_platform(ClientPlatform::Desktop);
        source.add_local("a.yaml", &config(7890));
        source.add_local("b.yaml", &config(7891));
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };
        source.enable("p2", &RejectSource, &mut kernel);
        let backup = source.backup_state();

        // Not connected: the restored active profile only becomes current.
        let idle_dir = temp_dir("backup-reconnect-idle");
        let mut idle = ProfileBook::open(&idle_dir.0);
        idle.set_platform(ClientPlatform::Desktop);
        idle.add_local("old.yaml", &config(7890));
        let mut idle_kernel = FakeKernel { running: None, fail: false, calls: 0 };
        idle.enable("p1", &RejectSource, &mut idle_kernel);
        let result = idle.restore_backup(backup.clone(), &RejectSource, &mut idle_kernel).unwrap();
        assert_eq!(result.active_id.as_deref(), Some("p2"));
        assert!(!result.connected, "a disconnected session stays disconnected");
        assert_eq!(idle_kernel.calls, 1, "no reconnect happened");

        // Connected: the restored current profile is loaded into the kernel.
        let live_dir = temp_dir("backup-reconnect-live");
        let mut live = ProfileBook::open(&live_dir.0);
        live.set_platform(ClientPlatform::Desktop);
        live.add_local("old.yaml", &config(7890));
        let mut live_kernel = ModeKernel { alive: false, fail_mode: false, last: String::new(), up: 0, down: 0 };
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        live.enable("p1", &RejectSource, &mut live_kernel);
        assert!(live.connect(&mut live_kernel, &mut proxy, &mut tun, &mut vpn).connected);
        let result = live.restore_backup(backup, &RejectSource, &mut live_kernel).unwrap();
        assert_eq!(result.active_id.as_deref(), Some("p2"));
        assert!(result.connected);
        assert!(live_kernel.last.contains("mixed-port: 7891"), "{}", live_kernel.last);
    }

    #[test]
    fn activating_profiles_preserves_the_desktop_tun_session() {
        for action in ["enable", "update", "refresh"] {
            for enabled in [false, true] {
                for incoming in ["", "tun:\n  enable: false\n", "tun:\n  enable: true\n  file-descriptor: 42\n"] {
                    let dir = temp_dir("activate-tun");
                    let mut book = ProfileBook::open(&dir.0);
                    book.set_platform(ClientPlatform::Desktop);
                    book.add_local("initial.yaml", &config(7890));
                    book.add_subscription("https://example.com/sub");
                    let source = MapSource { items: HashMap::from([(
                        "https://example.com/sub".to_string(),
                        Ok(FetchedSubscription { content: format!("{}{incoming}", config(7890)), userinfo: None }),
                    )]) };
                    let mut kernel = ModeKernel { alive: false, fail_mode: false, last: String::new(), up: 0, down: 0 };
                    let mut proxy = MemoryProxy::default();
                    let mut tun = MemoryTun::default();
                    let mut vpn = MemoryVpn::default();
                    book.enable("p1", &RejectSource, &mut kernel);
                    if action == "refresh" {
                        book.enable("p2", &source, &mut kernel);
                    }
                    if enabled {
                        book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
                    } else {
                        // A remembered preference must not reconnect a disconnected session.
                        book.tun_wanted = true;
                    }
                    let next = match action {
                        "enable" => book.enable("p2", &source, &mut kernel),
                        "update" => book.update("p2", &source, &mut kernel),
                        _ => book.refresh_profile("p2", &source, &mut kernel),
                    };
                    let value: Value = serde_yaml::from_str(&kernel.last).unwrap();
                    assert_eq!(value["tun"]["enable"].as_bool(), Some(enabled), "{action}, incoming: {incoming:?}");
                    assert!(value["tun"].get("file-descriptor").is_none());
                    assert_eq!(next.tun, enabled);
                    assert_eq!(next.connected, enabled);
                    assert!(!next.system_proxy);
                    assert!(next.failure.is_none());
                    assert_eq!(book.effective_config().unwrap(), kernel.last);
                    if enabled {
                        assert_eq!(value["dns"]["enable"].as_bool(), Some(true));
                    }
                }
            }
        }
    }

    #[test]
    fn profile_changes_keep_the_system_proxy_on_the_live_listener() {
        for action in ["enable", "update", "refresh", "edit"] {
            let dir = temp_dir("reload-proxy-port");
            let mut book = ProfileBook::open(&dir.0);
            book.set_platform(ClientPlatform::Desktop);
            book.add_subscription("https://example.com/sub");
            let mut source = MapSource { items: HashMap::from([(
                "https://example.com/sub".to_string(),
                Ok(FetchedSubscription { content: config(7890), userinfo: None }),
            )]) };
            let mut kernel = ModeKernel { alive: false, fail_mode: false, last: String::new(), up: 0, down: 0 };
            let mut proxy = MemoryProxy::default();
            let mut tun = MemoryTun::default();
            let mut vpn = MemoryVpn::default();
            book.enable("p1", &source, &mut kernel);
            book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
            source.items.insert("https://example.com/sub".to_string(), Ok(FetchedSubscription { content: config(7891), userinfo: None }));
            match action {
                "enable" => {
                    book.add_local("next.yaml", &config(7891));
                    book.enable("p2", &source, &mut kernel);
                }
                "update" => { book.update("p1", &source, &mut kernel); }
                "refresh" => { book.refresh_profile("p1", &source, &mut kernel); }
                _ => { book.save_profile_content("p1", &config(7891), &mut kernel); }
            }
            book.reconcile_system_proxy(&mut proxy);
            assert_eq!(proxy.http.as_ref().unwrap().port, 7891, "{action}");
            assert_eq!(proxy.https.as_ref().unwrap().port, 7891);
            let sets = proxy.sets;
            book.reconcile_system_proxy(&mut proxy);
            assert_eq!(proxy.sets, sets, "unchanged endpoints need no OS writes");
            book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
            book.reconcile_system_proxy(&mut proxy);
            assert!(proxy.http.is_none() && proxy.https.is_none());
        }
    }

    #[test]
    fn refresh_settings_and_rule_reload_preserve_the_selected_mode() {
        let dir = temp_dir("reload-mode");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_subscription("https://example.com/sub");
        let source = MapSource { items: HashMap::from([(
            "https://example.com/sub".to_string(),
            Ok(FetchedSubscription { content: format!("{}rules:\n  - MATCH,DIRECT\n", config(7890)), userinfo: None }),
        )]) };
        let mut kernel = ModeKernel { alive: false, fail_mode: false, last: String::new(), up: 0, down: 0 };
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        book.enable("p1", &source, &mut kernel);
        book.set_outbound_mode("global", &mut kernel);
        assert_eq!(yaml_mode(&book.effective_config().unwrap()).as_deref(), Some("global"));
        book.set_rule_disabled(RuleToggle { key: diagnostics::rule_key("Match", "", "DIRECT", 0), disabled: true }, &mut kernel).unwrap();
        assert_eq!(yaml_mode(&kernel.last).as_deref(), Some("global"));
        book.refresh_profile("p1", &source, &mut kernel);
        assert_eq!(yaml_mode(&kernel.last).as_deref(), Some("global"));
        let mut settings = book.settings.clone();
        settings.log_level = Some("debug".to_string());
        let next = book.save_settings(settings, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(next.mode.as_deref(), Some("global"));
        assert_eq!(yaml_mode(&kernel.last).as_deref(), Some("global"));
        kernel.fail_mode = true;
        book.set_outbound_mode("direct", &mut kernel);
        assert_eq!(yaml_mode(&book.effective_config().unwrap()).as_deref(), Some("global"));
    }

    #[test]
    fn desktop_mixed_port_never_collides_with_legacy_listeners() {
        // Subscription with `port: 7890` + `socks-port: 7891` and no `mixed-port`:
        // promoting `port` to `mixed-port` must drop `port` so mihomo does not bind 7890 twice.
        let source = "port: 7890\nsocks-port: 7891\nmode: rule\n";
        let (yaml, mixed) = apply_settings(source, &KernelSettings::default(), true).unwrap();
        let value: Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(mixed, Some(7890));
        assert_eq!(value["mixed-port"].as_i64(), Some(7890));
        assert!(mapping_get(&value, "port").is_none());
        assert_eq!(value["socks-port"].as_i64(), Some(7891));

        // Explicit `settings.mixed_port` override replaces both `port` and `socks-port`.
        let override_settings = KernelSettings {
            mixed_port: Some(7891),
            ..Default::default()
        };
        let (overridden, over_mixed) = apply_settings(source, &override_settings, true).unwrap();
        let over_val: Value = serde_yaml::from_str(&overridden).unwrap();
        assert_eq!(over_mixed, Some(7891));
        assert_eq!(over_val["mixed-port"].as_i64(), Some(7891));
        assert!(mapping_get(&over_val, "port").is_none());
        assert!(mapping_get(&over_val, "socks-port").is_none());
    }

    #[test]
    fn mobile_runtime_owns_its_listeners_and_leaves_routing_to_vpn_service() {
        let source = "mixed-port: 7890\nport: 7891\nexternal-controller: 127.0.0.1:9090\ntun: {enable: true, auto-route: true, auto-detect-interface: true}\n";
        let (yaml, mixed) = apply_settings(source, &KernelSettings::default(), false).unwrap();
        let value: Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(mixed, Some(7890));
        assert_eq!(value["port"].as_i64(), Some(0));
        assert_eq!(value["tun"]["enable"].as_bool(), Some(false));
        assert_eq!(value["tun"]["auto-route"].as_bool(), Some(false));
        assert_eq!(value["tun"]["auto-detect-interface"].as_bool(), Some(false));
        assert!(value["external-controller"].as_str().unwrap().starts_with("127.0.0.1:"));
        let again = apply_settings(source, &KernelSettings::default(), false).unwrap();
        assert_eq!(again, (yaml, mixed));
    }

    #[test]
    fn cached_metadata_tracks_saved_content_and_only_applied_overrides() {
        let dir = temp_dir("metadata");
        let mut book = ProfileBook::open(&dir.0);
        let yaml = |port, node: &str| format!(
            "mixed-port: {port}\nproxies: [{{name: {node}, type: ss}}]\nproxy-groups: [{{name: manual, type: select, proxies: [{node}]}}]\n"
        );
        book.add_local("a.yaml", &yaml(7890, "first"));
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };
        book.enable("p1", &RejectSource, &mut kernel);
        let before = book.snapshot();
        assert_eq!(before.config_values.mixed_port, Some(7890));
        assert_eq!(before.node_catalog[0].nodes[0].name, "first");
        assert!(book.profiles[0].node_metadata.get().is_some());

        let edited = book.save_profile_content("p1", &yaml(7999, "second"), &mut kernel);
        assert_eq!(edited.config_values.mixed_port, Some(7999));
        assert_eq!(edited.node_catalog[0].nodes[0].name, "second");
        let draft = book.save_override("p1", "mixed-port: 8001\n");
        assert_eq!(draft.config_values.mixed_port, Some(7999), "draft is not applied yet");
        let applied = book.enable("p1", &RejectSource, &mut kernel);
        assert_eq!(applied.config_values.mixed_port, Some(8001));
        book.save_override("p1", "[\n");
        let rejected = book.enable("p1", &RejectSource, &mut kernel);
        assert_eq!(rejected.config_values.mixed_port, Some(8001));

        let payload = serde_json::to_value(book.snapshot()).unwrap();
        assert!(payload.get("node_groups").is_none(), "IPC sends one catalog, not two copies");
        assert_eq!(payload["node_catalog"][0]["nodes"][0]["name"], "second");
    }

    #[test]
    fn android_package_list_is_cached_between_traffic_polls_and_retries_after_expiry() {
        struct Apps { reads: usize, fail: bool }
        impl takeover::InstalledApps for Apps {
            fn list(&mut self) -> Result<Vec<takeover::InstalledApp>, String> {
                self.reads += 1;
                if self.fail { return Err("unavailable".to_string()); }
                Ok(vec![takeover::InstalledApp { name: "Browser".to_string(), package_name: "app.browser".to_string(), system: false }])
            }
        }
        let dir = temp_dir("package-cache");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        let mut apps = Apps { reads: 0, fail: false };
        for _ in 0..60 { book.refresh_installed(&mut apps); }
        assert_eq!(apps.reads, 1);
        assert_eq!(book.snapshot().installed.len(), 1);
        book.installed_checked_at = Some(Instant::now() - Duration::from_secs(61));
        apps.fail = true;
        for _ in 0..60 { book.refresh_installed(&mut apps); }
        assert_eq!(apps.reads, 2);
        assert_eq!(book.snapshot().installed.len(), 1, "a failed refresh preserves the last list");
        book.installed_checked_at = Some(Instant::now() - Duration::from_secs(61));
        apps.fail = false;
        book.refresh_installed(&mut apps);
        assert_eq!(apps.reads, 3);
    }

    #[test]
    #[ignore = "manual subscription refresh and reopen benchmark"]
    fn benchmark_subscription_refresh_and_reopen() {
        let dir = temp_dir("refresh-bench");
        let mut book = ProfileBook::open(&dir.0);
        let mut content = String::from("mixed-port: 7890\nproxies:\n");
        for i in 0..3000 {
            content.push_str(&format!("  - {{name: node-{i}, type: ss, server: node-{i}.example, port: 443}}\n"));
        }
        let mut source = MapSource { items: HashMap::new() };
        for i in 0..8 {
            let url = format!("https://s{i}.example/sub");
            book.add_subscription(&url);
            source.items.insert(url, Ok(FetchedSubscription { content: content.clone(), userinfo: None }));
        }
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };
        let start = Instant::now();
        for i in 1..=8 {
            let result = book.refresh_profile(&format!("p{i}"), &source, &mut kernel);
            assert_eq!(result.profiles[i - 1].proxy_count, 3000);
        }
        let refresh_ms = start.elapsed().as_millis();
        drop(book);
        let start = Instant::now();
        let opened = ProfileBook::open(&dir.0);
        assert_eq!(opened.profiles.iter().map(|p| p.proxy_count).sum::<usize>(), 24000);
        eprintln!("refresh_ms={refresh_ms} open_ms={}", start.elapsed().as_millis());
    }

    #[test]
    #[ignore = "manual snapshot benchmark; no timing assertion on shared runners"]
    fn benchmark_cached_snapshot() {
        let dir = temp_dir("snapshot-bench");
        let mut book = ProfileBook::open(&dir.0);
        let names: Vec<String> = (0..500).map(|i| format!("node-{i}")).collect();
        let mut yaml = String::from("mixed-port: 7890\nproxies:\n");
        for name in &names { yaml.push_str(&format!("  - {{name: {name}, type: ss}}\n")); }
        yaml.push_str("proxy-groups:\n");
        for i in 0..16 {
            yaml.push_str(&format!("  - {{name: group-{i}, type: select, proxies: [{}]}}\n", names.join(", ")));
        }
        book.add_local("benchmark.yaml", &yaml);
        let start = Instant::now();
        let mut bytes = 0;
        for _ in 0..100 {
            bytes = serde_json::to_vec(&book.snapshot()).unwrap().len();
        }
        eprintln!("8000-node snapshot+JSON: {:.2} ms/op, {bytes} bytes", start.elapsed().as_secs_f64() * 10.0);
        let first = book.snapshot().with_node_catalog_revision(None);
        let known = first.node_catalog_revision.as_deref();
        let start = Instant::now();
        let mut compact_bytes = 0;
        for _ in 0..100 {
            let snapshot = book.snapshot().with_node_catalog_revision(known);
            compact_bytes = serde_json::to_vec(&snapshot).unwrap().len();
        }
        eprintln!("8000-node unchanged poll: {:.2} ms/op, {compact_bytes} bytes", start.elapsed().as_secs_f64() * 10.0);
        let start = Instant::now();
        for _ in 0..100 {
            book.profiles[0].node_metadata.take();
            std::hint::black_box(serde_json::to_vec(&book.snapshot()).unwrap());
        }
        eprintln!("8000-node snapshot+JSON with YAML reparse: {:.2} ms/op", start.elapsed().as_secs_f64() * 10.0);
    }

    #[test]
    fn delete_rename_and_edit_manage_saved_profiles() {
        let dir = temp_dir("manage");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("a.yaml", &config(7890));
        book.add_local("b.yaml", &config(7891));
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };
        book.enable("p1", &RejectSource, &mut kernel);

        let renamed = book.rename_profile("p2", "  办公  ");
        assert_eq!(renamed.profiles[1].name, "办公");

        let bad = book.save_profile_content("p2", "- not a map", &mut kernel);
        assert!(bad.input_error.is_some());
        assert_eq!(book.profile_content("p2").unwrap(), config(7891));
        book.save_profile_content("p2", "mixed-port: 7000\nproxies:\n  - {name: a, type: ss}\n", &mut kernel);
        let listed = book.snapshot();
        assert_eq!(listed.profiles[1].proxy_count, 1);

        let removed = book.delete_profile("p2");
        assert_eq!(removed.profiles.len(), 1);
        let reopened = ProfileBook::open(&dir.0).snapshot();
        assert_eq!(reopened.profiles.len(), 1);
        assert_eq!(reopened.profiles[0].id, "p1");
    }

    #[test]
    fn kernel_settings_overwrite_the_profile_and_a_missing_port_gets_a_default() {
        let dir = temp_dir("settings");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("a.yaml", "mode: rule\nproxies: []\n");
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };
        let enabled = book.enable("p1", &RejectSource, &mut kernel);
        assert_eq!(enabled.mixed_port, Some(7890));

        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let settings = KernelSettings {
            mixed_port: Some(7999),
            allow_lan: Some(true),
            log_level: Some("WARNING".to_string()),
            test_url: "ftp://nope".to_string(),
            ..Default::default()
        };
        let saved = book.save_settings(settings, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(saved.settings.log_level.as_deref(), Some("warning"));
        assert!(saved.settings.test_url.is_empty());
        let again = book.enable("p1", &RejectSource, &mut kernel);
        assert_eq!(again.mixed_port, Some(7999));
        let running: Value = serde_yaml::from_str(kernel.running.as_deref().unwrap()).unwrap();
        assert_eq!(read_i64(&running, "mixed-port"), Some(7999));
        assert_eq!(mapping_get(&running, "allow-lan").and_then(Value::as_bool), Some(true));
        assert_eq!(ProfileBook::open(&dir.0).snapshot().settings.mixed_port, Some(7999));
    }

    #[test]
    fn allow_lan_overrides_loopback_but_respects_an_explicit_interface_and_inheritance() {
        for desktop in [false, true] {
            for (binding, enabled) in [
                (None, "*"),
                (Some("127.0.0.1"), "*"),
                (Some("127.1.2.3"), "*"),
                (Some("::1"), "*"),
                (Some("[::1]"), "*"),
                (Some("::ffff:127.0.0.1"), "*"),
                (Some("localhost"), "*"),
                (Some("*"), "*"),
                (Some("0.0.0.0"), "0.0.0.0"),
                (Some("192.168.1.8"), "192.168.1.8"),
            ] {
                let mut source = String::from("allow-lan: false\nexternal-controller: 127.0.0.1:9090\n");
                if let Some(binding) = binding {
                    source.push_str(&format!("bind-address: '{binding}'\n"));
                }
                for (setting, expected) in [(Some(true), Some(enabled)), (Some(false), Some("127.0.0.1")), (None, binding)] {
                    let settings = KernelSettings { allow_lan: setting, ..Default::default() };
                    let (yaml, _) = apply_settings(&source, &settings, desktop).unwrap();
                    let effective: Value = serde_yaml::from_str(&yaml).unwrap();
                    assert_eq!(effective["allow-lan"].as_bool(), Some(setting.unwrap_or(false)));
                    assert_eq!(effective["bind-address"].as_str(), expected);
                    assert!(effective["external-controller"].as_str().unwrap().starts_with("127.0.0.1:"));
                }
            }
        }
    }

    #[test]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[ignore = "requires BILLOW_TEST_KERNEL, BILLOW_TEST_RUST_KERNEL and BILLOW_TEST_LAN_IP; opens a temporary mixed proxy"]
    fn allow_lan_live_switch_serves_a_lan_client_on_both_kernels() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
        let lan_ip: IpAddr = std::env::var("BILLOW_TEST_LAN_IP").unwrap().parse().unwrap();
        assert!(!lan_ip.is_loopback() && !lan_ip.is_unspecified());
        let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for (engine, binary) in [(Engine::Mihomo, "BILLOW_TEST_KERNEL"), (Engine::Rust, "BILLOW_TEST_RUST_KERNEL")] {
            let dir = temp_dir("allow-lan-live");
            let origin = TcpListener::bind((local, 0)).unwrap();
            origin.set_nonblocking(true).unwrap();
            let mixed = TcpListener::bind((local, 0)).unwrap();
            let mixed_port = mixed.local_addr().unwrap().port();
            let api = TcpListener::bind((local, 0)).unwrap();
            let api_port = api.local_addr().unwrap().port();
            let source = format!("mixed-port: {mixed_port}\nallow-lan: false\nbind-address: 127.0.0.1\nexternal-controller: 127.0.0.1:{api_port}\nrules: ['MATCH,DIRECT']\n");
            drop((mixed, api));
            let path = PathBuf::from(std::env::var_os(binary).unwrap());
            let mut runtime = ProcessRuntime::new(&dir.0);
            runtime.home_dir = dir.0.clone();
            runtime.set_engine(engine);
            runtime.set_kernel_path(Some(path.clone()));
            runtime.set_rust_kernel_path(Some(path));
            let state_path = dir.0.join("profiles");
            let mut book = ProfileBook::open(&state_path);
            book.set_platform(ClientPlatform::Desktop);
            book.engine = engine;
            let id = book.add_local("lan.yaml", &source).profiles[0].id.clone();
            let initial = book.enable(&id, &RejectSource, &mut runtime);
            assert!(initial.kernel_running && initial.failure.is_none(), "{:?}", initial.failure);
            let rust_pid = (engine == Engine::Rust).then(|| runtime.child.as_ref().unwrap().id());
            let save = |book: &mut ProfileBook, runtime: &mut ProcessRuntime, allow_lan| {
                let settings = KernelSettings { allow_lan, ..book.settings.clone() };
                book.save_settings(settings, runtime, &mut MemoryProxy::default(), &mut MemoryTun::default(), &mut MemoryVpn::default())
            };
            if engine == Engine::Rust
                && let Ok(blocker) = UdpSocket::bind((Ipv6Addr::LOCALHOST, mixed_port))
            {
                let rejected = save(&mut book, &mut runtime, Some(true));
                assert!(rejected.kernel_running && rejected.input_error.is_some());
                assert_eq!(runtime.child.as_ref().map(Child::id), rust_pid);
                assert_eq!(rejected.settings.allow_lan, None);
                assert_eq!(ProfileBook::open(&state_path).settings.allow_lan, None);
                assert!(TcpStream::connect_timeout(&SocketAddr::new(lan_ip, mixed_port), Duration::from_secs(1)).is_err());
                drop(blocker);
            }
            for setting in [None, Some(true), Some(false), Some(true), None] {
                let saved = save(&mut book, &mut runtime, setting);
                assert!(saved.kernel_running && saved.failure.is_none() && saved.input_error.is_none(),
                    "{:?} {:?}", saved.failure, saved.input_error);
                assert_eq!(saved.settings.allow_lan, setting);
                if let Some(pid) = rust_pid {
                    assert_eq!(runtime.child.as_ref().map(Child::id), Some(pid));
                }
                let remote = TcpStream::connect_timeout(&SocketAddr::new(lan_ip, mixed_port), Duration::from_secs(1));
                let mut client = if setting == Some(true) {
                    remote.expect("LAN client should reach the enabled proxy")
                } else {
                    assert!(remote.is_err(), "LAN client reached disabled sharing");
                    TcpStream::connect((local, mixed_port)).unwrap()
                };
                client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                client.write_all(&[5, 1, 0]).unwrap();
                let mut greeting = [0; 2];
                client.read_exact(&mut greeting).unwrap();
                assert_eq!(greeting, [5, 0]);
                let mut connect = vec![5, 1, 0, 1, 127, 0, 0, 1];
                connect.extend_from_slice(&origin.local_addr().unwrap().port().to_be_bytes());
                client.write_all(&connect).unwrap();
                let mut reply = [0; 4];
                client.read_exact(&mut reply).unwrap();
                assert_eq!(&reply[..3], &[5, 0, 0]);
                let size = match reply[3] { 1 => 6, 4 => 18, other => panic!("unexpected SOCKS address type {other}") };
                client.read_exact(&mut vec![0; size]).unwrap();
                client.write_all(b"ping").unwrap();
                let deadline = Instant::now() + Duration::from_secs(3);
                let mut upstream = loop {
                    match origin.accept() {
                        Ok((upstream, _)) => break upstream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
                        Err(error) => panic!("{engine:?} with allow_lan={setting:?} did not reach the origin: {error}; {:?}", runtime.pull_logs()),
                    }
                };
                upstream.set_nonblocking(false).unwrap();
                upstream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut request = [0; 4];
                upstream.read_exact(&mut request).unwrap();
                assert_eq!(&request, b"ping");
                upstream.write_all(b"Billow").unwrap();
                let mut data = [0; 6];
                client.read_exact(&mut data).unwrap();
                assert_eq!(&data, b"Billow");
            }
            runtime.shutdown();
        }
    }

    #[test]
    fn geo_settings_override_auto_update_interval_and_source() {
        let base = "mixed-port: 7890\ngeox-url:\n  geoip: https://mine/geoip.dat\n";
        let (kept, _) = apply_settings(base, &KernelSettings::default(), true).unwrap();
        let kept: Value = serde_yaml::from_str(&kept).unwrap();
        assert_eq!(read_string(mapping_get(&kept, "geox-url").unwrap(), "geoip").as_deref(), Some("https://mine/geoip.dat"));
        assert!(mapping_get(&kept, "geo-auto-update").is_none());

        let settings = KernelSettings {
            geo_auto_update: Some(true),
            geo_update_interval: Some(72),
            geo_source: "jsdelivr".to_string(),
            ..Default::default()
        };
        let (yaml, _) = apply_settings(base, &settings, true).unwrap();
        let value: Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(mapping_get(&value, "geo-auto-update").and_then(Value::as_bool), Some(true));
        assert_eq!(read_i64(&value, "geo-update-interval"), Some(72));
        let geox = mapping_get(&value, "geox-url").unwrap();
        assert_eq!(
            read_string(geox, "geosite").as_deref(),
            Some("https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat")
        );
        assert!(read_string(geox, "asn").unwrap().ends_with("GeoLite2-ASN.mmdb"));
    }

    #[test]
    fn lan_access_fingerprint_and_keep_alive_reach_the_running_config() {
        let dir = temp_dir("lan-access");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("a.yaml", "mixed-port: 7890\nmode: rule\nproxies: []\nskip-auth-prefixes: [10.0.0.0/8]\n");
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };
        book.enable("p1", &RejectSource, &mut kernel);
        let mut proxy = MemoryProxy::default();
        let mut tun_grant = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let settings = KernelSettings {
            keep_alive_interval: Some(2),
            lan_auth: vec!["alice:pw".into(), "broken".into(), "alice:again".into(), "bob:has space".into()],
            lan_allowed_ips: vec!["192.168.1.0/24".into(), "10.0.0.5".into(), "nope".into(), "1.2.3.4/40".into()],
            ..Default::default()
        };
        let saved = book.save_settings(settings, &mut kernel, &mut proxy, &mut tun_grant, &mut vpn);
        assert_eq!(saved.settings.keep_alive_interval, Some(5), "intervals below 5 s are clamped");
        assert_eq!(saved.settings.lan_auth, ["alice:pw"]);
        assert_eq!(saved.settings.lan_allowed_ips, ["192.168.1.0/24", "10.0.0.5/32"]);

        let (yaml, _) = book.kernel_yaml(false, None).ok().unwrap();
        let running: Value = serde_yaml::from_str(&yaml).unwrap();
        let strings = |name: &str| -> Vec<String> {
            mapping_get(&running, name)
                .and_then(Value::as_sequence)
                .map(|seq| seq.iter().filter_map(Value::as_str).map(str::to_string).collect())
                .unwrap_or_default()
        };
        assert!(mapping_get(&running, "global-client-fingerprint").is_none(), "removed from mihomo; never written");
        assert_eq!(read_i64(&running, "keep-alive-interval"), Some(5));
        assert_eq!(mapping_get(&running, "disable-keep-alive").and_then(Value::as_bool), Some(false));
        assert_eq!(strings("authentication"), ["alice:pw"]);
        // The profile's own exemptions survive; loopback is added so local apps never need a password.
        assert_eq!(strings("skip-auth-prefixes"), ["10.0.0.0/8", "127.0.0.1/8", "::1/128"]);
        assert_eq!(strings("lan-allowed-ips"), ["192.168.1.0/24", "10.0.0.5/32", "127.0.0.1/8", "::1/128"]);

        let off = KernelSettings { keep_alive_interval: Some(0), lan_auth: Vec::new(), ..saved.settings.clone() };
        book.save_settings(off, &mut kernel, &mut proxy, &mut tun_grant, &mut vpn);
        let (yaml, _) = book.kernel_yaml(false, None).ok().unwrap();
        let running: Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(mapping_get(&running, "disable-keep-alive").and_then(Value::as_bool), Some(true));
        assert!(mapping_get(&running, "keep-alive-interval").is_none());
        assert!(mapping_get(&running, "authentication").is_none(), "clearing the users drops the block");
    }

    #[test]
    fn tun_stack_accepts_mips_and_empty_follows_the_kernel() {
        let normalized = |stack: &str| TunSettings { stack: stack.to_string(), ..TunSettings::default() }.normalized().stack;
        assert_eq!(TunSettings::default().stack, "");
        assert_eq!(normalized("MIPS"), "mips");
        assert_eq!(normalized("mixed"), "mixed");
        assert_eq!(normalized("bogus"), "", "unknown stacks fall back to the kernel default");
    }

    fn save_with(book: &mut ProfileBook, kernel: &mut FakeKernel, settings: KernelSettings) -> ProfileSnapshot {
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        book.save_settings(settings, kernel, &mut proxy, &mut tun, &mut vpn)
    }

    fn yaml_list(value: Option<&Value>) -> Vec<String> {
        yaml_strings(value).unwrap_or_default()
    }

    #[test]
    fn tun_route_addresses_reach_desktop_and_bad_entries_are_named() {
        let dir = temp_dir("tun-route");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("a.yaml", "mixed-port: 7890\nproxies: []\ntun:\n  route-exclude-address: [10.0.0.0/8]\n");
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };
        let enabled = book.enable("p1", &RejectSource, &mut kernel);
        assert_eq!(enabled.config_values.tun_route_exclude_address, Some(vec!["10.0.0.0/8".to_string()]));

        let tun = TunSettings { route_exclude_address: Some(vec!["192.168.0.0/16".into(), "1.1.1.1".into()]), ..TunSettings::default() };
        let saved = save_with(&mut book, &mut kernel, KernelSettings { tun, ..Default::default() });
        assert_eq!(saved.input_error, None);
        assert_eq!(saved.settings.tun.route_exclude_address, Some(vec!["192.168.0.0/16".to_string(), "1.1.1.1/32".to_string()]));
        assert_eq!(saved.settings.tun.route_address, None);
        let (yaml, _) = book.kernel_yaml(false, None).ok().unwrap();
        let running: Value = serde_yaml::from_str(&yaml).unwrap();
        let tun_block = mapping_get(&running, "tun").unwrap();
        assert_eq!(yaml_list(mapping_get(tun_block, "route-exclude-address")), ["192.168.0.0/16", "1.1.1.1/32"]);
        assert!(mapping_get(tun_block, "route-address").is_none(), "None follows the profile");

        let bad = TunSettings { route_exclude_address: Some(vec!["300.1.1.0/24".into()]), ..TunSettings::default() };
        let refused = save_with(&mut book, &mut kernel, KernelSettings { tun: bad, ..Default::default() });
        assert!(refused.input_error.as_deref().unwrap().contains("300.1.1.0/24"), "{:?}", refused.input_error);
        assert_eq!(refused.settings.tun.route_exclude_address.as_ref().unwrap()[0], "192.168.0.0/16", "nothing saved");

        // Android hands routing to the VPN service; the lists are never written there.
        let settings = KernelSettings {
            tun: TunSettings { route_address: Some(vec!["1.0.0.0/8".into()]), ..TunSettings::default() },
            ..Default::default()
        };
        let (android, _) = apply_settings("mixed-port: 7890\n", &settings, false).unwrap();
        assert!(!android.contains("route-address"), "{android}");
        let (desktop, _) = apply_settings("mixed-port: 7890\n", &settings, true).unwrap();
        assert!(desktop.contains("route-address"), "{desktop}");
    }

    #[test]
    fn desktop_route_override_replaces_legacy_prefixes_and_follow_restores_them() {
        let profile = "tun: {inet4-route-address: [10.0.0.0/8], inet6-route-address: ['2001:db8::/48'], inet4-route-exclude-address: [10.2.0.0/16]}";
        let read = |yaml: &str| serde_yaml::from_str::<Value>(yaml).unwrap();
        let merged = |items| {
            let tun = TunSettings { route_address: items, ..TunSettings::default() };
            let (yaml, _) = apply_settings(profile, &KernelSettings { tun, ..Default::default() }, true).unwrap();
            read(&yaml)
        };
        let followed = merged(None);
        assert_eq!(tun_config_prefixes(&followed, "route-address").unwrap(), ["10.0.0.0/8", "2001:db8::/48"]);
        for items in [vec!["192.0.2.0/24".into()], vec![]] {
            let overridden = merged(Some(items.clone()));
            assert_eq!(tun_config_prefixes(&overridden, "route-address"), Some(items));
            assert_eq!(tun_config_prefixes(&overridden, "route-exclude-address").unwrap(), ["10.2.0.0/16"]);
        }
    }

    #[test]
    fn sniff_details_layer_on_the_final_sniffer_block_only_while_it_is_on() {
        let profile = "mixed-port: 7890\nsniffer:\n  enable: true\n  sniff:\n    HTTP:\n      ports: [80]\n      override-destination: true\n    TLS:\n      ports: [443]\n  skip-domain: [a.example]\n";
        let settings = KernelSettings {
            sniff_ports: SniffPorts { tls: Some(vec!["443".into(), " 8443 ".into()]), quic: Some(vec!["443".into(), "8000-9000".into()]), http: None },
            sniff_force_domain: Some(vec!["+.force.example".into(), "".into()]),
            sniff_override_destination: Some(false),
            ..Default::default()
        }
        .normalized();
        assert_eq!(settings.sniff_ports.tls, Some(vec!["443".to_string(), "8443".to_string()]));
        assert_eq!(settings.sniff_force_domain, Some(vec!["+.force.example".to_string()]));

        // Following the profile's enabled block: details are added, the rest is kept.
        let (yaml, _) = apply_settings(profile, &settings, true).unwrap();
        let value: Value = serde_yaml::from_str(&yaml).unwrap();
        let sniffer = mapping_get(&value, "sniffer").unwrap();
        let sniff = mapping_get(sniffer, "sniff").unwrap();
        let tls = mapping_get(mapping_get(sniff, "TLS").unwrap(), "ports").and_then(Value::as_sequence).unwrap();
        assert_eq!(tls.iter().filter_map(Value::as_i64).collect::<Vec<_>>(), [443, 8443]);
        assert_eq!(yaml_list(mapping_get(mapping_get(sniff, "QUIC").unwrap(), "ports")), ["443", "8000-9000"]);
        assert_eq!(yaml_list(mapping_get(mapping_get(sniff, "HTTP").unwrap(), "ports")), ["80"], "unset protocols keep the profile's");
        assert_eq!(yaml_list(mapping_get(sniffer, "force-domain")), ["+.force.example"]);
        assert_eq!(yaml_list(mapping_get(sniffer, "skip-domain")), ["a.example"]);
        assert_eq!(mapping_get(sniffer, "override-destination").and_then(Value::as_bool), Some(false));
        assert_eq!(
            mapping_get(mapping_get(sniff, "HTTP").unwrap(), "override-destination").and_then(Value::as_bool),
            Some(false),
            "per-protocol value follows the override"
        );

        // Billow's own default block takes the details too.
        let on = KernelSettings { sniffer: Some(true), ..settings.clone() };
        let (yaml, _) = apply_settings("mixed-port: 7890\n", &on, true).unwrap();
        let value: Value = serde_yaml::from_str(&yaml).unwrap();
        let sniffer = mapping_get(&value, "sniffer").unwrap();
        assert_eq!(yaml_list(mapping_get(mapping_get(mapping_get(sniffer, "sniff").unwrap(), "TLS").unwrap(), "ports")), ["443", "8443"]);

        // Switched off, or a profile without sniffing: details stay saved but are not written.
        let off = KernelSettings { sniffer: Some(false), ..settings.clone() };
        let (yaml, _) = apply_settings(profile, &off, true).unwrap();
        assert!(!yaml.contains("force-domain") && !yaml.contains("8443"), "{yaml}");
        let (yaml, _) = apply_settings("mixed-port: 7890\n", &settings, true).unwrap();
        assert!(!yaml.contains("sniffer"), "{yaml}");

        let bad = KernelSettings { sniff_ports: SniffPorts { tls: Some(vec!["70000".into()]), ..Default::default() }, ..Default::default() };
        assert!(bad.validate(Some(7890)).unwrap_err().contains("70000"));
        for entry in ["0", "9000-8000", "abc", "1-"] {
            assert_eq!(sniff_port_entry(entry), None, "{entry}");
        }
        assert_eq!(sniff_port_entry("8080 - 8880").as_deref(), Some("8080-8880"));
    }

    #[test]
    fn extra_inbound_ports_interface_and_routing_mark() {
        let dir = temp_dir("inbound");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("a.yaml", "mixed-port: 7890\nsocks-port: 7891\ninterface-name: en0\nrouting-mark: 6666\nsniffer: {enable: true}\nproxies: []\n");
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };
        let enabled = book.enable("p1", &RejectSource, &mut kernel);
        assert_eq!(enabled.config_values.socks_port, Some(7891));
        assert_eq!(enabled.config_values.interface_name.as_deref(), Some("en0"));
        assert_eq!(enabled.config_values.routing_mark, Some(6666));
        assert_eq!(enabled.config_values.sniffer, Some(true));

        // HTTP on the old SOCKS port: explicit wins, the profile's colliding listener goes.
        let settings = KernelSettings {
            http_port: Some(7891),
            redir_port: Some(0),
            interface_name: Some("".into()),
            routing_mark: Some(0),
            ..Default::default()
        };
        let saved = save_with(&mut book, &mut kernel, settings);
        assert_eq!(saved.input_error, None);
        let (yaml, _) = book.kernel_yaml(false, None).ok().unwrap();
        let running: Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(read_i64(&running, "port"), Some(7891));
        assert_eq!(read_i64(&running, "socks-port"), None);
        assert_eq!(read_i64(&running, "redir-port"), Some(0));
        assert!(mapping_get(&running, "interface-name").is_none());
        assert!(mapping_get(&running, "routing-mark").is_none());

        // An explicit mixed port no longer strips an explicit SOCKS port.
        let settings = KernelSettings {
            mixed_port: Some(7990),
            socks_port: Some(7891),
            interface_name: Some("eth0".into()),
            routing_mark: Some(255),
            ..Default::default()
        };
        let saved = save_with(&mut book, &mut kernel, settings);
        assert_eq!(saved.input_error, None);
        let (yaml, _) = book.kernel_yaml(false, None).ok().unwrap();
        let running: Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(read_i64(&running, "socks-port"), Some(7891));
        assert_eq!(read_string(&running, "interface-name").as_deref(), Some("eth0"));
        assert_eq!(read_i64(&running, "routing-mark"), Some(255));

        // Conflicts are refused and name both sides; nothing is saved.
        let clash = save_with(&mut book, &mut kernel, KernelSettings { http_port: Some(7890), ..Default::default() });
        let message = clash.input_error.clone().unwrap();
        assert!(message.contains("HTTP 端口 7890") && message.contains("混合端口"), "{message}");
        assert_eq!(clash.settings.socks_port, Some(7891), "previous settings kept");

        // A saved port that later clashes (e.g. after a profile switch) does not block unrelated saves.
        let saved_ports = KernelSettings { socks_port: Some(7890), ..Default::default() };
        book.settings = saved_ports.clone();
        let unrelated = save_with(&mut book, &mut kernel, KernelSettings { log_level: Some("debug".into()), ..saved_ports });
        assert_eq!(unrelated.input_error, None, "unchanged ports are not re-checked against the mixed port");
        let touched = save_with(&mut book, &mut kernel, KernelSettings { socks_port: Some(7890), http_port: Some(8080), ..Default::default() });
        assert!(touched.input_error.unwrap().contains("混合端口"), "changing a port re-checks the clash");
        let pair = KernelSettings { socks_port: Some(1080), tproxy_port: Some(1080), ..Default::default() };
        let message = pair.validate(Some(7890)).unwrap_err();
        assert!(message.contains("tproxy 端口 1080") && message.contains("SOCKS 端口"), "{message}");
        let zeros = KernelSettings { socks_port: Some(0), http_port: Some(0), ..Default::default() };
        assert!(zeros.validate(Some(7890)).is_ok(), "0 turns a listener off and never conflicts");
        let spaced = KernelSettings { interface_name: Some("Wi Fi".into()), ..Default::default() };
        assert!(spaced.validate(Some(7890)).unwrap_err().contains("空格"));

        // Android keeps every extra listener off whatever is saved.
        let android = KernelSettings { socks_port: Some(1080), http_port: Some(8080), interface_name: Some("wlan0".into()), ..Default::default() };
        let (yaml, _) = apply_settings("mixed-port: 7890\n", &android, false).unwrap();
        let value: Value = serde_yaml::from_str(&yaml).unwrap();
        for name in ["port", "socks-port", "redir-port", "tproxy-port"] {
            assert_eq!(read_i64(&value, name), Some(0), "{name}");
        }
        assert!(mapping_get(&value, "interface-name").is_none());
    }

    #[test]
    fn listener_failures_name_the_port_kind() {
        let socks = friendly_listen_error("Start SOCKS server error: listen tcp 127.0.0.1:7891: bind: address already in use");
        assert!(socks.contains("127.0.0.1:7891") && socks.contains("更换SOCKS 端口"), "{socks}");
        let tproxy = friendly_listen_error("Start TProxy server error: listen tcp 0.0.0.0:7895: bind: address already in use");
        assert!(tproxy.contains("tproxy 端口"), "{tproxy}");
    }

    #[test]
    fn config_overview_reports_each_layer_and_masks_credentials() {
        let dir = temp_dir("overview");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local(
            "a.yaml",
            "mixed-port: 7890\nmode: rule\nlog-level: info\nallow-lan: false\nsecret: hunter2\n\
proxies:\n  - { name: a, type: ss, server: 1.1.1.1, port: 1, cipher: aes-128-gcm, password: sspass }\n  - { name: b, type: trojan, server: 1.1.1.1, port: 2, password: trpass }\n\
proxy-groups:\n  - { name: pick, type: select, proxies: [auto, a] }\n  - { name: auto, type: url-test, proxies: [a, b] }\n\
rules:\n  - MATCH,pick\n",
        );
        book.save_override("p1", "log-level: debug\n");
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };
        book.enable("p1", &RejectSource, &mut kernel);
        let mut proxy = MemoryProxy::default();
        let mut tun_grant = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let settings = KernelSettings { allow_lan: Some(true), lan_auth: vec!["alice:pw-secret".into()], ..Default::default() };
        book.save_settings(settings, &mut kernel, &mut proxy, &mut tun_grant, &mut vpn);

        let overview = book.config_overview().unwrap();
        assert_eq!(overview.profile["log-level"], "info");
        assert_eq!(overview.prepared["log-level"], "debug", "覆写 shows up before Billow's settings");
        assert_eq!(overview.effective["log-level"], "debug");
        assert_eq!(overview.prepared["allow-lan"], false);
        assert_eq!(overview.effective["allow-lan"], true, "Billow's setting wins in the running config");
        assert_eq!(overview.effective["authentication"], serde_json::json!(["alice:••••"]));
        assert!(overview.effective.get("proxies").is_none() && overview.effective.get("secret").is_none());
        assert_eq!(overview.counts.get("proxies"), Some(&2));
        assert_eq!(overview.counts.get("proxy-groups"), Some(&2));
        assert_eq!(overview.counts.get("rules"), Some(&1));
        assert_eq!(overview.group_types.get("select"), Some(&1));
        assert_eq!(overview.group_types.get("url-test"), Some(&1));
        let wire = serde_json::to_string(&overview).unwrap();
        for secret in ["hunter2", "sspass", "trpass", "pw-secret"] {
            assert!(!wire.contains(secret), "{secret} must not leave the backend");
        }
    }

    #[test]
    fn tun_gets_routing_and_dns_and_dns_override_replaces_the_profile_block() {
        let dir = temp_dir("tun-dns");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("a.yaml", "mixed-port: 7890\nmode: rule\nproxies: []\ndns:\n  enable: false\n  nameserver: [1.1.1.1]\n");
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };
        book.enable("p1", &RejectSource, &mut kernel);
        let (yaml, _) = book.kernel_yaml(true, None).ok().unwrap();
        let running: Value = serde_yaml::from_str(&yaml).unwrap();
        let tun = mapping_get(&running, "tun").unwrap();
        assert_eq!(mapping_get(tun, "enable").and_then(Value::as_bool), Some(true));
        assert_eq!(mapping_get(tun, "auto-route").and_then(Value::as_bool), Some(true));
        assert_eq!(read_string(tun, "stack"), None, "the default leaves the stack to the kernel (mips)");
        let dns = mapping_get(&running, "dns").unwrap();
        assert_eq!(mapping_get(dns, "enable").and_then(Value::as_bool), Some(true), "TUN turns DNS on");

        let (plain, _) = book.kernel_yaml(false, None).ok().unwrap();
        let plain: Value = serde_yaml::from_str(&plain).unwrap();
        assert_eq!(
            mapping_get(mapping_get(&plain, "dns").unwrap(), "enable").and_then(Value::as_bool),
            Some(false),
            "without TUN the profile's DNS stays as written"
        );

        let mut proxy = MemoryProxy::default();
        let mut tun_grant = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let mut settings = KernelSettings { dns_override: true, sniffer: Some(true), ..Default::default() };
        settings.dns.enhanced_mode = "redir-host".to_string();
        settings.dns.nameserver = vec![" https://1.1.1.1/dns-query ".to_string(), String::new()];
        settings.tun.stack = "GVISOR".to_string();
        let saved = book.save_settings(settings, &mut kernel, &mut proxy, &mut tun_grant, &mut vpn);
        assert_eq!(saved.settings.tun.stack, "gvisor");
        assert_eq!(saved.settings.dns.nameserver, ["https://1.1.1.1/dns-query"]);
        let (yaml, _) = book.kernel_yaml(false, None).ok().unwrap();
        let running: Value = serde_yaml::from_str(&yaml).unwrap();
        let dns = mapping_get(&running, "dns").unwrap();
        assert_eq!(read_string(dns, "enhanced-mode").as_deref(), Some("redir-host"));
        assert!(mapping_get(dns, "fake-ip-range").is_none());
        assert_eq!(mapping_get(mapping_get(&running, "sniffer").unwrap(), "enable").and_then(Value::as_bool), Some(true));
        assert_eq!(read_string(mapping_get(&running, "tun").unwrap(), "stack").as_deref(), Some("gvisor"));
    }

    #[test]
    fn subscriptions_with_an_interval_become_due_after_it_passes() {
        let dir = temp_dir("due");
        let mut book = ProfileBook::open(&dir.0);
        book.add_subscription("https://example.com/sub");
        book.add_local("a.yaml", &config(7890));
        assert!(book.due_profiles(now_ms()).is_empty());
        book.set_profile_interval("p1", 6);
        assert_eq!(book.due_profiles(now_ms()), ["p1"]);
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };
        let failed = book.refresh_profile("p1", &RejectSource, &mut kernel);
        assert_eq!(failed.profiles[0].failure.as_deref(), Some(fetch_error().as_str()));
        assert!(book.due_profiles(now_ms()).is_empty());
        assert_eq!(book.due_profiles(now_ms() + 6 * 3_600_000), ["p1"]);
        assert_eq!(book.subscription_ids(), ["p1"]);
    }

    #[test]
    fn age_encrypted_subscriptions_need_a_matching_key_that_persists() {
        use age::secrecy::ExposeSecret;
        let dir = temp_dir("age");
        let url = "https://example.com/encrypted";
        let identity = age::x25519::Identity::generate();
        let armored = age::encrypt_and_armor(&identity.to_public(), config(7891).as_bytes()).unwrap();
        let source = MapSource {
            items: HashMap::from([(
                url.to_string(),
                Ok(FetchedSubscription { content: armored, userinfo: None }),
            )]),
        };
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };
        let mut book = ProfileBook::open(&dir.0);
        book.add_subscription(url);

        let missing = book.refresh_profile("p1", &source, &mut kernel);
        assert_eq!(missing.profiles[0].failure.as_deref(), Some(age_key::KEY_MISSING_ERROR));

        let bad = book.set_profile_age_key("p1", "AGE-SECRET-KEY-1NOPE");
        assert_eq!(bad.input_error.as_deref(), Some(age_key::KEY_FORMAT_ERROR));
        assert!(bad.profiles[0].age_recipients.is_empty());

        let secret = identity.to_string().expose_secret().to_string();
        let saved = book.set_profile_age_key("p1", &format!("# public key: {}\n{secret}\n", identity.to_public()));
        assert!(saved.input_error.is_none());
        assert_eq!(saved.profiles[0].age_recipients, [identity.to_public().to_string()]);

        let ok = book.refresh_profile("p1", &source, &mut kernel);
        assert!(ok.profiles[0].failure.is_none());
        assert_eq!(book.profile_content("p1").as_deref(), Some(config(7891).trim()));

        // The key survives a restart; the UI only ever sees the public key.
        let reopened = ProfileBook::open(&dir.0).snapshot();
        assert_eq!(reopened.profiles[0].age_recipients, [identity.to_public().to_string()]);
        let json = serde_json::to_string(&reopened).unwrap();
        assert!(!json.contains(&secret));

        // Clearing the key brings the explanation back on the next update.
        book.set_profile_age_key("p1", "");
        let cleared = book.refresh_profile("p1", &source, &mut kernel);
        assert_eq!(cleared.profiles[0].failure.as_deref(), Some(age_key::KEY_MISSING_ERROR));
    }

    fn current_ids(snapshot: &ProfileSnapshot) -> Vec<&str> {
        snapshot
            .profiles
            .iter()
            .filter(|profile| profile.current)
            .map(|profile| profile.id.as_str())
            .collect()
    }

    fn port_of(yaml: &str) -> i64 {
        let value: Value = serde_yaml::from_str(yaml).unwrap();
        read_i64(&value, "mixed-port").unwrap()
    }

    #[test]
    fn enabling_two_profiles_keeps_one_current_mark() {
        let dir = temp_dir("two");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("a.yaml", &config(7890));
        book.add_local("b.yaml", &config(7891));
        let mut kernel = FakeKernel {
            running: None,
            fail: false,
            calls: 0,
        };
        let first = book.enable("p1", &RejectSource, &mut kernel);
        assert_eq!(current_ids(&first), ["p1"]);
        assert_eq!(first.active_id.as_deref(), Some("p1"));
        assert_eq!(first.mixed_port, Some(7890));
        assert!(
            first
                .profiles
                .iter()
                .all(|profile| profile.failure.is_none())
        );

        let second = book.enable("p2", &RejectSource, &mut kernel);
        assert_eq!(current_ids(&second), ["p2"]);
        assert_eq!(second.active_id.as_deref(), Some("p2"));
        assert_eq!(second.mixed_port, Some(7891));
        assert_eq!(port_of(kernel.running.as_deref().unwrap()), 7891);
        assert_eq!(kernel.calls, 2);

        let reopened = ProfileBook::open(&dir.0);
        let snapshot = reopened.snapshot();
        assert_eq!(current_ids(&snapshot), ["p2"]);
        assert_eq!(snapshot.mixed_port, Some(7891));
    }

    #[test]
    fn userinfo_records_usage_only_when_total_is_positive_and_skips_zero_expiry() {
        assert!(parse_userinfo(None).is_none());
        assert!(parse_userinfo(Some("")).is_none());
        assert!(parse_userinfo(Some("not a header")).is_none());
        assert!(parse_userinfo(Some("upload=1; download=2; total=0; expire=0")).is_none());

        let usage = parse_userinfo(Some(
            " upload = 10 ; download = 20 ; total = 100 ; expire = 0 ",
        ))
        .unwrap();
        assert_eq!(usage.used, Some(30));
        assert_eq!(usage.total, Some(100));
        assert_eq!(usage.expire, None);

        let expire_only = parse_userinfo(Some("total=0; expire=1700000000")).unwrap();
        assert_eq!(expire_only.used, None);
        assert_eq!(expire_only.total, None);
        assert_eq!(expire_only.expire, Some(1700000000));

        let dir = temp_dir("userinfo");
        let mut book = ProfileBook::open(&dir.0);
        book.add_subscription("https://example.com/sub");
        let mut source = MapSource {
            items: HashMap::new(),
        };
        source.items.insert(
            "https://example.com/sub".to_string(),
            Ok(FetchedSubscription {
                content: config(7890),
                userinfo: Some("upload=10; download=20; total=100; expire=0".to_string()),
            }),
        );
        let mut kernel = FakeKernel {
            running: None,
            fail: false,
            calls: 0,
        };
        let snapshot = book.enable("p1", &source, &mut kernel);
        let profile = &snapshot.profiles[0];
        assert_eq!(profile.used, Some(30));
        assert_eq!(profile.total, Some(100));
        assert_eq!(profile.expire, None);
        assert!(profile.current);

        source.items.insert(
            "https://example.com/plain".to_string(),
            Ok(FetchedSubscription {
                content: config(7892),
                userinfo: None,
            }),
        );
        book.add_subscription("https://example.com/plain");
        let snapshot = book.enable("p2", &source, &mut kernel);
        let plain = snapshot
            .profiles
            .iter()
            .find(|profile| profile.id == "p2")
            .unwrap();
        assert!(plain.used.is_none() && plain.total.is_none() && plain.expire.is_none());
        let encoded = base64::engine::general_purpose::STANDARD.encode(config(7001));
        source.items.insert(
            "https://example.com/b64".to_string(),
            Ok(FetchedSubscription {
                content: encoded,
                userinfo: Some("total=5; expire=9".to_string()),
            }),
        );
        book.add_subscription("https://example.com/b64");
        let snapshot = book.update("p3", &source, &mut kernel);
        assert_eq!(snapshot.mixed_port, Some(7001));
        let encoded_profile = snapshot
            .profiles
            .iter()
            .find(|profile| profile.id == "p3")
            .unwrap();
        assert_eq!(encoded_profile.used, Some(0));
        assert_eq!(encoded_profile.total, Some(5));
        assert_eq!(encoded_profile.expire, Some(9));
    }

    #[test]
    fn install_link_adds_only_after_confirm_and_does_not_enable() {
        let dir = temp_dir("link");
        let mut book = ProfileBook::open(&dir.0);
        let link = "billow://install-config?url=https%3A%2F%2Fexample.com%2Fsub";
        let staged = book.stage_install_link(link);
        assert_eq!(
            staged.pending_url.as_deref(),
            Some("https://example.com/sub")
        );
        assert!(staged.profiles.is_empty());
        assert!(staged.active_id.is_none());

        let cancelled = book.cancel_pending();
        assert!(cancelled.pending_url.is_none());
        assert!(cancelled.profiles.is_empty());

        book.stage_install_link(link);
        let confirmed = book.confirm_pending();
        assert!(confirmed.pending_url.is_none());
        assert_eq!(confirmed.profiles.len(), 1);
        assert_eq!(confirmed.profiles[0].kind, "subscription");
        assert_eq!(confirmed.profiles[0].source, "https://example.com/sub");
        assert!(!confirmed.profiles[0].current);
        assert!(confirmed.active_id.is_none());
        assert!(book.confirm_pending().profiles.len() == 1);

        let clash_staged = book.stage_install_link(
            "clash://install-config?url=https%3A%2F%2Fexample.com%2Fother&name=My%20Airport",
        );
        assert_eq!(clash_staged.input_error, None);
        assert_eq!(clash_staged.pending_url.as_deref(), Some("https://example.com/other"));
        assert_eq!(clash_staged.pending_name.as_deref(), Some("My Airport"));
        assert_eq!(clash_staged.profiles.len(), 1);
        let clash_cancelled = book.cancel_pending();
        assert!(clash_cancelled.pending_url.is_none());
        assert!(clash_cancelled.pending_name.is_none());
        assert_eq!(clash_cancelled.profiles.len(), 1);

        let before = book.snapshot();
        let rejected =
            book.stage_install_link("shadowrocket://install-config?url=https://example.com/other");
        assert_eq!(rejected.input_error.as_deref(), Some(link_error().as_str()));
        assert_eq!(rejected.profiles.len(), before.profiles.len());
        assert!(rejected.pending_url.is_none());
        assert!(rejected.pending_name.is_none());

        let bad_clash = book.stage_install_link("clash://install-config?url=ftp://example.com/a");
        assert!(bad_clash.input_error.is_some());
        assert!(bad_clash.pending_url.is_none());

        let doubled = book.stage_install_link(
            "billow://install-config?url=https://a.example/x&url=https://b.example/y",
        );
        assert_eq!(doubled.input_error.as_deref(), Some(one_link_error().as_str()));
        assert_eq!(doubled.profiles.len(), 1);
        assert!(
            book.stage_install_link("billow://install-config?url=ftp://example.com/a")
                .input_error
                .is_some()
        );
        assert_eq!(book.snapshot().profiles.len(), 1);

        let manual = book.add_subscription("https://manual.example/a");
        assert_eq!(manual.profiles.len(), 2);
        assert!(manual.profiles.iter().all(|profile| !profile.current));
        let local = book.add_local("home.yaml", &config(1));
        assert_eq!(local.profiles.len(), 3);
        assert_eq!(local.profiles[2].kind, "local");
    }

    #[test]
    fn duplicate_subscription_urls_are_rejected_without_adding() {
        let dir = temp_dir("duplicate");
        let mut book = ProfileBook::open(&dir.0);
        let first = book.add_subscription(" https://example.com/sub ");
        assert_eq!(first.profiles.len(), 1);
        assert_eq!(first.profiles[0].source, "https://example.com/sub");
        assert_eq!(first.input_error, None);

        let doubled = book.add_subscription("https://example.com/sub");
        assert_eq!(doubled.profiles.len(), 1);
        assert_eq!(doubled.input_error.as_deref(), Some(duplicate_error().as_str()));

        let spaced = book.add_subscription("  https://example.com/sub  ");
        assert_eq!(spaced.profiles.len(), 1);
        assert_eq!(spaced.input_error.as_deref(), Some(duplicate_error().as_str()));

        let other = book.add_subscription("https://example.com/other");
        assert_eq!(other.profiles.len(), 2);
        assert_eq!(other.input_error, None);

        // A deep link reaches the same guard and keeps the pending link for a retry.
        book.stage_install_link(
            "billow://install-config?url=https%3A%2F%2Fexample.com%2Fsub",
        );
        let confirmed = book.confirm_pending();
        assert_eq!(confirmed.profiles.len(), 2);
        assert_eq!(confirmed.input_error.as_deref(), Some(duplicate_error().as_str()));
        assert_eq!(
            confirmed.pending_url.as_deref(),
            Some("https://example.com/sub")
        );
    }

    #[test]
    fn enabling_a_downloaded_subscription_works_offline_and_only_update_fetches() {
        let dir = temp_dir("offline-enable");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("local.yaml", &config(7890));
        book.add_subscription("https://sub.example/a");
        let mut online = MapSource { items: HashMap::new() };
        online.items.insert(
            "https://sub.example/a".to_string(),
            Ok(FetchedSubscription { content: config(7891), userinfo: None }),
        );
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };
        // Never downloaded: the first enable still has to fetch.
        let first = book.enable("p2", &online, &mut kernel);
        assert_eq!(first.active_id.as_deref(), Some("p2"));
        let updated_ms = first.profiles.iter().find(|p| p.id == "p2").unwrap().updated_ms;
        book.enable("p1", &RejectSource, &mut kernel);

        // Offline switch back: the cached copy runs, nothing is fetched or marked failed.
        let back = book.enable("p2", &RejectSource, &mut kernel);
        assert_eq!(back.active_id.as_deref(), Some("p2"));
        assert_eq!(back.mixed_port, Some(7891));
        let p2 = back.profiles.iter().find(|p| p.id == "p2").unwrap();
        assert!(p2.failure.is_none());
        assert_eq!(p2.updated_ms, updated_ms, "a switch must not pretend the subscription was refreshed");

        // An explicit update still goes to the network and reports its failure.
        let update = book.update("p2", &RejectSource, &mut kernel);
        assert_eq!(
            update.profiles.iter().find(|p| p.id == "p2").unwrap().failure.as_deref(),
            Some(fetch_error().as_str())
        );
    }

    #[test]
    fn unreachable_subscription_enable_closes_takeover_and_keeps_the_reason() {
        let dir = temp_dir("unreachable");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("ok.yaml", &config(7890));
        let mut kernel = FakeKernel {
            running: None,
            fail: false,
            calls: 0,
        };
        book.enable("p1", &RejectSource, &mut kernel);
        book.set_takeover(true, true, true);
        book.add_subscription("https://down.example/sub");
        let mut missing = MapSource {
            items: HashMap::new(),
        };
        missing.items.insert(
            "https://down.example/sub".to_string(),
            Err(fetch_error()),
        );
        let snapshot = book.enable("p2", &missing, &mut kernel);
        assert_eq!(snapshot.active_id.as_deref(), Some("p1"));
        assert_eq!(current_ids(&snapshot), ["p1"]);
        assert!(!snapshot.system_proxy && !snapshot.tun && !snapshot.vpn);
        let failed = snapshot
            .profiles
            .iter()
            .find(|profile| profile.id == "p2")
            .unwrap();
        assert_eq!(failed.failure.as_deref(), Some(fetch_error().as_str()));
        assert!(!failed.current);
        assert_eq!(kernel.calls, 1);
        assert_eq!(snapshot.mixed_port, Some(7890));
        assert_eq!(snapshot.failure.as_deref(), Some(fetch_error().as_str()));

        let again = book.enable("p2", &missing, &mut kernel);
        assert_eq!(
            again
                .profiles
                .iter()
                .find(|profile| profile.id == "p2")
                .unwrap()
                .failure
                .as_deref(),
            Some(fetch_error().as_str())
        );
        assert!(!again.system_proxy && !again.tun && !again.vpn);

        missing.items.insert(
            "https://down.example/sub".to_string(),
            Ok(FetchedSubscription {
                content: config(7900),
                userinfo: None,
            }),
        );
        let recovered = book.enable("p2", &missing, &mut kernel);
        assert_eq!(current_ids(&recovered), ["p2"]);
        assert!(recovered.failure.is_none());
        assert!(
            recovered
                .profiles
                .iter()
                .all(|profile| profile.id != "p2" || profile.failure.is_none())
        );
    }

    #[test]
    fn prefixed_override_rules_reach_the_kernel_and_bad_drafts_report_why() {
        let dir = temp_dir("override-plus");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("a.yaml", "mixed-port: 7890\nmode: rule\nrules:\n  - MATCH,DIRECT\n");
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };
        book.enable("p1", &RejectSource, &mut kernel);
        let saved = book.save_override("p1", "+rules:\n  - DOMAIN-SUFFIX,corp.example,DIRECT\n");
        assert!(saved.profiles[0].override_error.is_none());
        book.enable("p1", &RejectSource, &mut kernel);
        let running: Value = serde_yaml::from_str(kernel.running.as_deref().unwrap()).unwrap();
        let rules: Vec<&str> = running["rules"].as_sequence().unwrap().iter().filter_map(Value::as_str).collect();
        assert_eq!(rules, ["DOMAIN-SUFFIX,corp.example,DIRECT", "MATCH,DIRECT"]);
        assert!(running.get("+rules").is_none());

        let script = book.save_override("p1", "function main(config) {\n  config.mode = 'global'\n  return config\n}\n");
        assert!(script.profiles[0].override_error.is_none());
        let preview = book.preview_override("p1", "function main(config) { console.log(config.mode); return config }").unwrap();
        assert_eq!(preview.logs, ["rule"]);
        let broken = book.save_override("p1", "function main(config) {\n  return config.a.b\n}\n");
        let error = broken.profiles[0].override_error.clone().unwrap();
        assert!(error.starts_with(override_error().as_str()) && error.contains("第 2 行"), "{error}");
    }

    #[test]
    fn unusable_override_does_not_replace_the_active_config() {
        let dir = temp_dir("override");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local(
            "a.yaml",
            "mixed-port: 7890\nmode: rule\ndns:\n  enable: true\n  listen: 127.0.0.1:53\n",
        );
        book.add_local("b.yaml", &config(7891));
        let mut kernel = FakeKernel {
            running: None,
            fail: false,
            calls: 0,
        };
        book.enable("p1", &RejectSource, &mut kernel);
        book.set_takeover(true, false, true);
        book.save_override("p1", ":\n  -");
        let calls_before = kernel.calls;
        let rejected = book.enable("p1", &RejectSource, &mut kernel);
        assert_eq!(rejected.active_id.as_deref(), Some("p1"));
        assert_eq!(current_ids(&rejected), ["p1"]);
        assert_eq!(rejected.mixed_port, Some(7890));
        assert_eq!(rejected.mode.as_deref(), Some("rule"));
        assert!(rejected.system_proxy && !rejected.tun && rejected.vpn);
        assert!(rejected.profiles[0].override_error.as_deref().is_some_and(|error| error.starts_with(override_error().as_str())));
        assert!(rejected.profiles[0].failure.is_none());
        assert_eq!(kernel.calls, calls_before);
        assert_eq!(port_of(kernel.running.as_deref().unwrap()), 7890);

        book.save_override("p2", "[\n");
        let switched = book.enable("p2", &RejectSource, &mut kernel);
        assert_eq!(switched.active_id.as_deref(), Some("p1"));
        assert_eq!(switched.mixed_port, Some(7890));
        assert!(switched.system_proxy && switched.vpn && !switched.tun);
        assert_eq!(kernel.calls, calls_before);
        assert!(switched
            .profiles
            .iter()
            .find(|profile| profile.id == "p2")
            .unwrap()
            .override_error
            .as_deref()
            .is_some_and(|error| error.starts_with(override_error().as_str())));

        book.save_override("p1", "mixed-port: 8000\ndns:\n  enable: false\n");
        let applied = book.enable("p1", &RejectSource, &mut kernel);
        assert_eq!(applied.mixed_port, Some(8000));
        assert!(applied.profiles[0].override_error.is_none());
        assert!(applied.profiles[0].failure.is_none());
        assert!(applied.system_proxy && applied.vpn);
        let running: Value = serde_yaml::from_str(kernel.running.as_deref().unwrap()).unwrap();
        assert_eq!(read_i64(&running, "mixed-port"), Some(8000));
        // The effective-config view shows exactly what the kernel was given.
        let effective: Value = serde_yaml::from_str(&book.effective_config().unwrap()).unwrap();
        assert_eq!(read_i64(&effective, "mixed-port"), Some(8000));
        assert_eq!(
            mapping_get(mapping_get(&effective, "dns").unwrap(), "enable").and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(read_string(&effective, "external-controller").as_deref(), Some("127.0.0.1:17690"));
        let dns = mapping_get(&running, "dns").unwrap();
        assert_eq!(read_string(dns, "listen").as_deref(), Some("127.0.0.1:53"));
        assert_eq!(
            mapping_get(dns, "enable").and_then(Value::as_bool),
            Some(false)
        );

        book.save_override("p2", "mixed-port: 8001\nmode: global\n");
        let other = book.enable("p2", &RejectSource, &mut kernel);
        assert_eq!(current_ids(&other), ["p2"]);
        assert_eq!(other.mixed_port, Some(8001));
        assert_eq!(other.mode.as_deref(), Some("global"));
        let back = book.enable("p1", &RejectSource, &mut kernel);
        assert_eq!(current_ids(&back), ["p1"]);
        assert_eq!(back.mixed_port, Some(8000));
        assert_eq!(back.mode.as_deref(), Some("rule"));

        book.save_override("p1", "");
        assert_eq!(book.snapshot().mixed_port, Some(8000));
        // A saved but not yet applied override is not what runs.
        let effective: Value = serde_yaml::from_str(&book.effective_config().unwrap()).unwrap();
        assert_eq!(read_i64(&effective, "mixed-port"), Some(8000));
        assert_eq!(kernel.calls, 4);
        let cleared = book.enable("p1", &RejectSource, &mut kernel);
        assert_eq!(cleared.mixed_port, Some(7890));
    }

    #[test]
    fn kernel_start_failure_does_not_take_effect_and_closes_takeover() {
        let dir = temp_dir("kernel-fail");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("a.yaml", &config(7890));
        book.add_local("b.yaml", &config(7891));
        let mut kernel = FakeKernel {
            running: None,
            fail: false,
            calls: 0,
        };
        book.enable("p1", &RejectSource, &mut kernel);
        book.set_takeover(true, true, false);
        kernel.fail = true;
        let failed = book.enable("p2", &RejectSource, &mut kernel);
        assert_eq!(failed.active_id.as_deref(), Some("p1"));
        assert_eq!(failed.mixed_port, Some(7890));
        assert!(!failed.system_proxy && !failed.tun && !failed.vpn);
        assert_eq!(
            failed
                .profiles
                .iter()
                .find(|profile| profile.id == "p2")
                .unwrap()
                .failure
                .as_deref(),
            Some(kernel_error().as_str())
        );
        assert_eq!(port_of(kernel.running.as_deref().unwrap()), 7890);

        book.add_local("bad.yaml", "[]\n");
        kernel.fail = false;
        let calls = kernel.calls;
        book.set_takeover(true, false, false);
        let invalid = book.enable("p3", &RejectSource, &mut kernel);
        assert_eq!(invalid.active_id.as_deref(), Some("p1"));
        assert!(!invalid.system_proxy && !invalid.tun && !invalid.vpn);
        assert_eq!(
            invalid
                .profiles
                .iter()
                .find(|profile| profile.id == "p3")
                .unwrap()
                .failure
                .as_deref(),
            Some(content_error().as_str())
        );
        assert_eq!(kernel.calls, calls);
    }

    #[test]
    fn subscription_user_agents_inherit_persist_and_reach_enable_and_refresh() {
        use std::cell::RefCell;
        struct Source { seen: RefCell<Vec<String>> }
        impl SubscriptionSource for Source {
            fn fetch(&self, _url: &str) -> Result<FetchedSubscription, String> { panic!("UA must be resolved") }
            fn fetch_with_user_agent(&self, _url: &str, ua: &str) -> Result<FetchedSubscription, String> {
                self.seen.borrow_mut().push(ua.to_string());
                Ok(FetchedSubscription { content: config(7890), userinfo: None })
            }
        }
        assert_eq!(default_subscription_user_agent(Some("v1.19.34")), "clash.meta/v1.19.34");
        assert_eq!(default_subscription_user_agent(Some("alpha-test")), "clash.meta/alpha-test");
        assert_eq!(default_subscription_user_agent(None), "clash.meta");
        assert_eq!(default_subscription_user_agent(Some("  ")), "clash.meta");
        let dir = temp_dir("subscription-ua");
        let mut book = ProfileBook::open(&dir.0);
        book.add_subscription("https://example.com/sub");
        assert_eq!(book.snapshot().profiles[0].user_agent, "");
        let source = Source { seen: RefCell::new(Vec::new()) };
        let mut kernel = node_kernel();
        book.enable("p1", &source, &mut kernel);
        book.settings.subscription_user_agent = "global-client/1".into();
        book.refresh_profile("p1", &source, &mut kernel);
        book.set_profile_user_agent("p1", " custom-client/2 ");
        book.update("p1", &source, &mut kernel);
        assert_eq!(*source.seen.borrow(), ["", "global-client/1", "custom-client/2"]);
        let mut reopened = ProfileBook::open(&dir.0);
        assert_eq!(reopened.snapshot().profiles[0].user_agent, "custom-client/2");
        for invalid in ["client\r\nX-Injected: yes".to_string(), "x".repeat(257), "客户端".into()] {
            let denied = reopened.set_profile_user_agent("p1", &invalid);
            assert!(denied.input_error.is_some());
            assert_eq!(denied.profiles[0].user_agent, "custom-client/2");
        }
        reopened.set_profile_user_agent("p1", " ");
        assert_eq!(reopened.subscription_user_agent(0), "global-client/1");
        let calls = kernel.calls;
        let mut settings = reopened.settings.clone();
        settings.subscription_user_agent = "another-client".into();
        let saved = reopened.save_settings(settings, &mut kernel, &mut MemoryProxy::default(), &mut MemoryTun::default(), &mut MemoryVpn::default());
        assert!(saved.input_error.is_none());
        assert_eq!(saved.settings.subscription_user_agent, "another-client");
        assert_eq!(kernel.calls, calls, "saving the global UA must not reload the running kernel");
        let path = dir.0.join("profiles.json");
        let mut legacy: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        legacy["profiles"][0].as_object_mut().unwrap().remove("user_agent");
        fs::write(&path, serde_json::to_vec(&legacy).unwrap()).unwrap();
        assert_eq!(ProfileBook::open(&dir.0).snapshot().profiles[0].user_agent, "");
    }

    #[test]
    fn subscription_http_requests_use_the_actual_kernel_version_or_custom_header() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut agents = Vec::new();
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() { break; }
                    if line.to_ascii_lowercase().starts_with("user-agent:") {
                        agents.push(line.split_once(':').unwrap().1.trim().to_string());
                    }
                }
                let body = "mixed-port: 7890\n";
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
            agents
        });
        let client = HttpSubscriptionClient {
            agent: ureq::AgentBuilder::new().try_proxy_from_env(false).build(),
            dns_fallback: None,
            default_user_agent: default_subscription_user_agent(Some("v1.19.34")),
        };
        let url = format!("http://{address}/subscription");
        client.fetch(&url).unwrap();
        client.fetch_with_user_agent(&url, "other-client/2").unwrap();
        client.fetch_with_user_agent(&url, " ").unwrap();
        assert_eq!(server.join().unwrap(), ["clash.meta/v1.19.34", "other-client/2", "clash.meta/v1.19.34"]);
    }

    #[test]
    fn subscription_recovers_from_system_dns_failure_using_the_local_kernel() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for (expected, body) in [
                ("GET /dns/query?name=subscription.test&type=A ", r#"{"Status":0,"Answer":[{"type":1,"data":"127.0.0.1"}]}"#),
                ("GET /subscription ", "mixed-port: 7890\n"),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert!(line.starts_with(expected), "{line}");
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        let mut client = HttpSubscriptionClient::new().with_dns_fallback(Some(ControllerEndpoint {
            host: address.ip().to_string(), port: address.port(), secret: String::new(),
        }));
        client.agent = ureq::AgentBuilder::new().try_proxy_from_env(false)
            .resolver(|_: &str| Err(std::io::Error::from(std::io::ErrorKind::NotFound))).build();
        let result = client.fetch(&format!("http://subscription.test:{}/subscription", address.port())).unwrap();
        assert_eq!(result.content, "mixed-port: 7890\n");
        server.join().unwrap();
    }

    #[test]
    fn saved_override_is_not_applied_until_enable() {
        let dir = temp_dir("draft");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("a.yaml", &config(7890));
        let mut kernel = FakeKernel {
            running: None,
            fail: false,
            calls: 0,
        };
        book.enable("p1", &RejectSource, &mut kernel);
        let saved = book.save_override("p1", "mixed-port: 8010\n");
        assert_eq!(saved.mixed_port, Some(7890));
        assert_eq!(saved.profiles[0].override_text, "mixed-port: 8010\n");
        assert_eq!(kernel.calls, 1);
        assert_eq!(port_of(kernel.running.as_deref().unwrap()), 7890);
    }

    #[cfg(unix)]
    #[test]
    fn startup_exit_keeps_fatal_stdout_stderr_and_exit_status_for_the_ui() {
        use std::os::unix::fs::PermissionsExt;
        for (name, script, expected) in [
            ("fatal", "#!/bin/sh\nprintf '%s\\n' 'level=fatal msg=\"unsupported proxy type: test-invalid\"'\nexit 7\n", "unsupported proxy type: test-invalid"),
            ("stderr", "#!/bin/sh\nprintf '%s\\n' 'dyld: Library not loaded: test-missing-library' >&2\nexit 8\n", "test-missing-library"),
            ("signal", "#!/bin/sh\nkill -KILL $$\n", "signal: 9"),
        ] {
            let dir = temp_dir(name);
            let path = dir.0.join("core.sh");
            fs::write(&path, script).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            let mut runtime = ProcessRuntime::new(&dir.0);
            runtime.home_dir = dir.0.join("home");
            runtime.set_kernel_path(Some(path));
            // Use the production controller-readiness path. The no-controller
            // stand-in grace period is not a reliable process-exit deadline on busy CI.
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            let error = runtime.start_or_reload(&format!("mixed-port: 0\nexternal-controller: 127.0.0.1:{port}\n")).unwrap_err();
            assert!(error.contains(expected), "{name}: lost startup reason: {error}");
            assert!(!runtime.running());
            if name != "signal" {
                let logs = runtime.pull_logs();
                assert!(logs.iter().any(|line| line.level == "error" && line.message.contains(expected)), "{name}: startup logs were discarded");
                assert!(runtime.pull_logs().is_empty(), "startup logs must be drained once");
            }
            assert!(!dir.0.join("kernel.pid").exists());
        }
    }

    #[test]
    fn missing_kernel_binary_fails_enable_without_opening_takeover() {
        let dir = temp_dir("runtime");
        let mut runtime = ProcessRuntime::new(&dir.0);
        let error = runtime.start_or_reload("mixed-port: 1\n").unwrap_err();
        assert_eq!(error, missing_kernel());
        runtime.set_kernel_path(Some(dir.0.join("missing-core")));
        assert_eq!(
            runtime.start_or_reload("mixed-port: 1\n").unwrap_err(),
            missing_kernel()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let stand_in = dir.0.join("stand-in.sh");
            fs::write(&stand_in, "#!/bin/sh\nsleep 30\n").unwrap();
            fs::set_permissions(&stand_in, fs::Permissions::from_mode(0o755)).unwrap();
            runtime.set_kernel_path(Some(stand_in));
            runtime.start_or_reload(&config(7890)).unwrap();
            runtime.set_kernel_path(Some(PathBuf::from("/usr/bin/false")));
            assert!(runtime.start_or_reload(&config(1)).unwrap_err().contains("退出码 1"));
            runtime.stop();
        }
    }

    #[cfg(unix)]
    #[test]
    fn rust_tun_reload_conflict_keeps_the_running_child_and_config() {
        use std::os::unix::{fs::PermissionsExt, process::CommandExt};

        let dir = temp_dir("rust-tun-hot-reload-conflict");
        let path = dir.0.join("core.sh");
        fs::write(&path, "#!/bin/sh\necho 'unexpected kernel restart' >&2\nexit 7\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let original = format!("mixed-port: 7890\nexternal-controller: 127.0.0.1:{port}\ntun: {{enable: true, mtu: 1400}}\n");
        let next = original.replace("mtu: 1400", "mtu: 1400, iproute2-rule-index: 9200");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut reader = BufReader::new(&stream);
            let mut headers = String::new();
            while !headers.ends_with("\r\n\r\n") && reader.read_line(&mut headers).unwrap() > 0 {}
            assert!(headers.starts_with("PUT /configs?force=true "));
            let length: usize = headers.to_ascii_lowercase().lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .unwrap().parse().unwrap();
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            assert!(String::from_utf8(body).unwrap().contains("iproute2-rule-index: 9200"));
            let body = r#"{"message":"invalid kernel limits: desktop-tun: Linux strict-route IPv6 policy priority 9200 is already in use; refusing to overwrite it"}"#;
            write!(stream, "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        });

        let mut runtime = ProcessRuntime::new(&dir.0);
        runtime.set_rust_kernel_path(Some(path.clone()));
        runtime.set_engine(Engine::Rust);
        runtime.launched_kernel = Some(path);
        runtime.launched_engine = Some(Engine::Rust);
        runtime.controller = Some(ControllerEndpoint {
            host: "127.0.0.1".into(),
            port,
            secret: "fixture".into(),
        });
        fs::create_dir_all(&runtime.work_dir).unwrap();
        let config_path = runtime.work_dir.join("runtime-0.yaml");
        fs::write(&config_path, &original).unwrap();
        runtime.config_path = Some(config_path.clone());
        runtime.last_requested_yaml = Some(original.clone());
        runtime.tun_active = true;
        let child = Command::new("/bin/sleep").arg("30").process_group(0).spawn().unwrap();
        let pid = child.id();
        runtime.child = Some(child);

        let error = runtime.start_or_reload(&next).unwrap_err();
        server.join().unwrap();
        assert_eq!(runtime.child.as_ref().map(std::process::Child::id), Some(pid), "{error}");
        assert!(runtime.running() && runtime.tun_active);
        assert_eq!(runtime.take_failure_hint(), Some(FailureHint::Tun));
        assert!(error.contains("9200"), "{error}");
        assert_eq!(runtime.last_requested_yaml.as_deref(), Some(original.as_str()));
        assert_eq!(fs::read_to_string(config_path).unwrap(), original);
    }

    #[cfg(unix)]
    #[test]
    fn forced_launch_respawns_even_for_an_unchanged_config() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("forced-launch");
        let stand_in = dir.0.join("stand-in.sh");
        fs::write(&stand_in, "#!/bin/sh\nsleep 30\n").unwrap();
        fs::set_permissions(&stand_in, fs::Permissions::from_mode(0o755)).unwrap();
        let mut runtime = ProcessRuntime::new(&dir.0);
        runtime.home_dir = dir.0.join("home");
        runtime.set_kernel_path(Some(stand_in));
        runtime.start_or_reload(&config(7890)).unwrap();
        let first = runtime.child.as_ref().unwrap().id();
        runtime.start_or_reload(&config(7890)).unwrap();
        assert_eq!(runtime.child.as_ref().unwrap().id(), first, "an unchanged config must not respawn");
        runtime.start_or_reload_with(&config(7890), true).unwrap();
        let second = runtime.child.as_ref().unwrap().id();
        assert_ne!(second, first, "a forced launch must stop and respawn");
        assert!(runtime.running());
        runtime.stop();
    }

    #[test]
    fn deep_link_schemes_register_billow_and_clash() {
        let config: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(
            config["plugins"]["deep-link"]["desktop"]["schemes"],
            serde_json::json!(["billow", "clash"])
        );
        assert_eq!(
            config["plugins"]["deep-link"]["mobile"][0]["scheme"],
            serde_json::json!(["billow", "clash"])
        );
        let capability: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/default.json")).unwrap();
        let permissions = capability["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item.as_str())
            .collect::<Vec<_>>();
        for permission in [
            "allow-profile-state",
            "allow-add-subscription-profile",
            "allow-add-local-profile",
            "allow-stage-install-link",
            "allow-confirm-install-link",
            "allow-cancel-install-link",
            "allow-enable-profile",
            "allow-update-profile",
            "allow-save-profile-override",
            "allow-preview-profile-override",
            "allow-set-profile-age-key",
            "allow-export-logs",
            "allow-test-custom-node",
            "allow-test-all-custom-nodes",
            "allow-export-node-share",
            "allow-set-runtime-log-level",
            "allow-linux-tun-status",
            "allow-authorize-linux-tun",
            "allow-inspect-backup-text",
        ] {
            assert!(permissions.contains(&permission), "{permission}");
        }
    }

    struct NodeKernel {
        report_running: bool,
        yaml: Option<String>,
        calls: u32,
        applied: Vec<(String, String)>,
        delay_calls: u32,
        scripts: HashMap<String, Vec<NodeDelay>>,
        auto: BTreeMap<String, String>,
        reject_select: bool,
        closed_groups: Vec<(String, String)>,
        fail_close: bool,
        stats_reads: usize,
        catalog: nodes::RuntimeCatalog,
        /// Groups the fake kernel treats as `SelectAble` auto groups: a PUT pins them.
        pin_groups: Vec<String>,
        unfixed: Vec<String>,
        reject_unfix: bool,
    }

    impl KernelLaunch for NodeKernel {
        fn start_or_reload(&mut self, config_yaml: &str) -> Result<(), String> {
            self.calls += 1;
            self.yaml = Some(config_yaml.to_string());
            self.report_running = true;
            // A fresh process forgets pins; Billow must replay them.
            self.catalog.fixed.clear();
            Ok(())
        }

        fn unfix_proxy(&mut self, group: &str) -> Result<(), String> {
            if !self.report_running {
                return Err(KERNEL_DOWN.to_string());
            }
            if self.reject_unfix {
                return Err("没有恢复自动选择：busy".to_string());
            }
            self.unfixed.push(group.to_string());
            self.catalog.fixed.remove(group);
            Ok(())
        }

        fn running(&mut self) -> bool {
            self.report_running
        }

        fn stop_kernel(&mut self) {
            self.report_running = false;
        }

        fn select_proxy(&mut self, group: &str, node: &str) -> Result<(), String> {
            if !self.report_running || self.reject_select {
                return Err("节点没有切换".to_string());
            }
            self.applied.push((group.to_string(), node.to_string()));
            if self.pin_groups.iter().any(|name| name == group) {
                self.catalog.fixed.insert(group.to_string(), node.to_string());
                self.auto.insert(group.to_string(), node.to_string());
            }
            Ok(())
        }

        fn close_previous_group_connections(&mut self, group: &str, selected: &str) -> Result<Vec<String>, String> {
            self.closed_groups.push((group.into(), selected.into()));
            if self.fail_close { Err("旧连接未能关闭".into()) } else { Ok(Vec::new()) }
        }

        fn connections(&mut self) -> Vec<ConnectionView> {
            self.stats_reads += 1;
            Vec::new()
        }

        fn probe_delays(
            &mut self,
            group: &str,
            nodes: &[String],
        ) -> Result<Vec<NodeDelay>, String> {
            self.delay_calls += 1;
            if !self.report_running {
                return Err(KERNEL_DOWN.to_string());
            }
            Ok(self
                .scripts
                .get(group)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|item| nodes.iter().any(|name| name == &item.name))
                .collect())
        }

        fn node_catalog(&mut self) -> Arc<nodes::RuntimeCatalog> {
            let mut catalog = self.catalog.clone();
            catalog.now.extend(self.auto_now());
            Arc::new(catalog)
        }

        fn auto_now(&mut self) -> BTreeMap<String, String> {
            if self.report_running {
                self.auto.clone()
            } else {
                BTreeMap::new()
            }
        }
    }

    fn node_kernel() -> NodeKernel {
        NodeKernel {
            report_running: false,
            yaml: None,
            calls: 0,
            applied: Vec::new(),
            delay_calls: 0,
            scripts: HashMap::new(),
            auto: BTreeMap::new(),
            reject_select: false,
            closed_groups: Vec::new(),
            fail_close: false,
            stats_reads: 0,
            catalog: nodes::RuntimeCatalog::default(),
            pin_groups: Vec::new(),
            unfixed: Vec::new(),
            reject_unfix: false,
        }
    }

    fn pinnable_config() -> String {
        grouped_config()
            + "  - name: backup\n    type: fallback\n    hidden: true\n    proxies: [z-node, m-node]\n"
            + "  - name: spread\n    type: load-balance\n    proxies: [z-node, m-node]\n"
    }

    #[test]
    fn auto_groups_can_be_fixed_replayed_after_reload_and_released() {
        let dir = temp_dir("pin-auto");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("nodes", &pinnable_config());
        let mut kernel = node_kernel();
        kernel.pin_groups = vec!["auto".into(), "backup".into()];

        let listed = book.snapshot();
        let auto = group(&listed.node_catalog, "auto");
        assert!(auto.pinnable && auto.fixed.is_none() && !auto.hidden);
        assert!(group(&listed.node_catalog, "backup").pinnable);
        assert!(group(&listed.node_catalog, "backup").hidden, "YAML hidden applies while the kernel is down");
        assert!(!group(&listed.node_catalog, "spread").pinnable);
        assert!(!group(&listed.node_catalog, "manual").pinnable);

        let offline = book.select_node("auto", "m-node", &mut kernel);
        assert_eq!(offline.nodes_error.as_deref(), Some(KERNEL_DOWN));
        assert!(kernel.applied.is_empty());
        let offline = book.unfix_group("auto", &mut kernel);
        assert_eq!(offline.nodes_error.as_deref(), Some(KERNEL_DOWN));
        assert!(kernel.unfixed.is_empty());

        book.enable("p1", &RejectSource, &mut kernel);
        kernel.auto.insert("auto".into(), "z-node".into());
        let pinned = book.select_node("auto", "m-node", &mut kernel);
        assert!(pinned.nodes_error.is_none(), "{:?}", pinned.nodes_error);
        assert_eq!(kernel.applied.last(), Some(&("auto".to_string(), "m-node".to_string())));
        let auto = group(&pinned.node_catalog, "auto");
        assert_eq!(auto.now, "m-node");
        assert_eq!(auto.fixed.as_deref(), Some("m-node"));
        assert!(auto.nodes.iter().any(|node| node.name == "m-node" && node.selected));
        let yaml = kernel.yaml.clone().unwrap();
        assert_eq!(proxies_of(&yaml, "auto"), ["z-node", "m-node", "a-node"], "auto member order stays untouched");
        let stored = fs::read_to_string(dir.0.join("profiles.json")).unwrap();
        assert!(stored.contains("\"fixed\"") && stored.contains("m-node"));

        // A rejected pin leaves the shown node as it was.
        kernel.reject_select = true;
        let refused = book.select_node("auto", "a-node", &mut kernel);
        assert_eq!(refused.nodes_error.as_deref(), Some("节点没有切换"));
        assert_eq!(group(&refused.node_catalog, "auto").now, "m-node");
        kernel.reject_select = false;

        let spread = book.select_node("spread", "m-node", &mut kernel);
        assert_eq!(spread.nodes_error.as_deref(), Some(NOT_MANUAL));
        assert_eq!(book.unfix_group("spread", &mut kernel).nodes_error.as_deref(), Some(NOT_MANUAL));

        // A reload starts a process without the pin; Billow puts it back.
        kernel.applied.clear();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        let reconnected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(reconnected.connected);
        book.enable("p1", &RejectSource, &mut kernel);
        assert!(kernel.applied.contains(&("auto".to_string(), "m-node".to_string())));
        book.sync_runtime(&mut kernel);
        let replayed = book.snapshot();
        assert_eq!(group(&replayed.node_catalog, "auto").fixed.as_deref(), Some("m-node"));
        assert_eq!(group(&replayed.node_catalog, "auto").now, "m-node");

        // The kernel drops a pin on its own (dead node): show it as automatic, keep the saved value.
        kernel.catalog.fixed.clear();
        kernel.auto.insert("auto".into(), "z-node".into());
        book.sync_runtime(&mut kernel);
        let dropped = book.snapshot();
        assert!(group(&dropped.node_catalog, "auto").fixed.is_none());
        assert!(book.profiles[0].fixed.contains_key("auto"));
        kernel.catalog.fixed.insert("auto".into(), "m-node".into());
        kernel.auto.insert("auto".into(), "m-node".into());

        // Controller hidden wins over YAML while running.
        kernel.catalog.hidden.insert("backup".into(), false);
        kernel.catalog.hidden.insert("auto".into(), true);
        book.sync_runtime(&mut kernel);
        let live = book.snapshot();
        assert!(!group(&live.node_catalog, "backup").hidden);
        assert!(group(&live.node_catalog, "auto").hidden);
        kernel.catalog.hidden.clear();

        kernel.reject_unfix = true;
        let busy = book.unfix_group("auto", &mut kernel);
        assert!(busy.nodes_error.as_deref().is_some_and(|message| message.contains("busy")));
        assert_eq!(group(&busy.node_catalog, "auto").fixed.as_deref(), Some("m-node"));
        kernel.reject_unfix = false;

        kernel.auto.insert("auto".into(), "z-node".into());
        let released = book.unfix_group("auto", &mut kernel);
        assert!(released.nodes_error.is_none());
        assert_eq!(kernel.unfixed, ["auto"]);
        let auto = group(&released.node_catalog, "auto");
        assert!(auto.fixed.is_none());
        assert_eq!(auto.now, "z-node");
        assert!(book.profiles[0].fixed.is_empty());
        kernel.applied.clear();
        book.enable("p1", &RejectSource, &mut kernel);
        assert!(!kernel.applied.iter().any(|(group, _)| group == "auto"), "a released group is not pinned again");
    }

    #[test]
    fn switching_closes_old_group_connections_only_after_success_and_respects_the_setting() {
        let dir = temp_dir("switch-connections");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("nodes", &grouped_config());
        let mut kernel = node_kernel();
        book.enable("p1", &RejectSource, &mut kernel);
        book.connected = true;
        let chosen = book.select_node("manual", "a-node", &mut kernel);
        assert!(chosen.nodes_error.is_none());
        assert_eq!(kernel.closed_groups, [("manual".into(), "a-node".into())]);
        assert_eq!(kernel.stats_reads, 0, "selection must not fetch a full stats snapshot first");
        book.select_node("manual", "a-node", &mut kernel);
        assert_eq!(kernel.closed_groups.len(), 1, "reselecting the current node must not drop connections");
        kernel.reject_select = true;
        let failed = book.select_node("manual", "m-node", &mut kernel);
        assert!(failed.nodes_error.is_some());
        assert_eq!(kernel.closed_groups.len(), 1, "a failed switch must keep the existing route alive");
        kernel.reject_select = false;
        let calls = kernel.calls;
        let mut settings = book.settings.clone();
        settings.close_connections_on_switch = Some(false);
        book.save_settings(settings, &mut kernel, &mut MemoryProxy::default(), &mut MemoryTun::default(), &mut MemoryVpn::default());
        assert_eq!(kernel.calls, calls, "this preference must not reload the core");
        book.select_node("manual", "m-node", &mut kernel);
        assert_eq!(kernel.closed_groups.len(), 1);
        book.settings.close_connections_on_switch = Some(true);
        kernel.fail_close = true;
        let partial = book.select_node("manual", "z-node", &mut kernel);
        assert!(partial.nodes_error.is_none());
        assert_eq!(group(&partial.node_catalog, "manual").now, "z-node");
        assert!(partial.notice.unwrap().contains("节点已切换，但"));
        // The notice is a structured flag, not text later matched by the UI (T8).
        assert!(book.node_switch_notice);
        kernel.report_running = false;
        book.select_node("manual", "a-node", &mut kernel);
        assert!(!book.node_switch_notice);
        assert_eq!(kernel.closed_groups.len(), 2, "offline preferences cannot close connections");
    }

    #[test]
    fn group_tests_emit_each_node_and_keep_final_results_in_shared_groups() {
        let dir = temp_dir("group-progress");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("nodes", &grouped_config());
        let mut kernel = node_kernel();
        kernel.report_running = true;
        kernel.scripts.insert("manual".into(), vec![
            NodeDelay { name: "a-node".into(), delay_ms: Some(12) },
            NodeDelay { name: "m-node".into(), delay_ms: None },
        ]);
        let mut progress = Vec::new();
        let next = book.test_group_with_progress("manual", &mut kernel, &mut |name, delay, failed, done, total| {
            progress.push((name.to_string(), delay, failed, done, total));
        });
        assert_eq!(progress.len(), 2);
        assert_eq!(progress[0].0, "a-node");
        assert_eq!(progress[0].1, Some(12));
        assert_eq!(progress[0].3, 1);
        assert!(progress[1].2);
        assert_eq!(progress[1].3, 2);
        assert!(next.nodes_error.is_none());
        for group in &next.node_catalog {
            if let Some(node) = group.nodes.iter().find(|node| node.name == "a-node") {
                assert_eq!(node.delay_ms, Some(12));
            }
        }
    }

    #[test]
    fn provider_members_can_be_selected_tested_and_are_cleared_on_stop() {
        let dir = temp_dir("provider-members");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("provider", "mixed-port: 7890\nproxy-groups:\n  - {name: Available, type: select, use: [remote]}\n");
        let mut kernel = node_kernel();
        kernel.catalog = nodes::runtime_catalog(&serde_json::json!({"proxies": {
            "Available": {"all":["HK", "JP"], "now":"JP", "type":"Selector"},
            "HK":{"type":"Shadowsocks"}, "JP":{"type":"VLESS"}
        }})).unwrap();
        let ready = book.enable("p1", &RejectSource, &mut kernel);
        assert_eq!(ready.node_catalog[0].nodes.len(), 2);
        assert_eq!(ready.node_catalog[0].now, "JP");
        assert!(ready.node_catalog[0].nodes[1].selected);
        assert_eq!(ready.node_catalog[0].nodes[1].node_type, "VLESS");
        let selected = book.select_node("Available", "HK", &mut kernel);
        assert!(selected.nodes_error.is_none());
        assert_eq!(selected.node_catalog[0].now, "HK");
        assert_eq!(kernel.applied.last(), Some(&("Available".to_string(), "HK".to_string())));
        kernel.scripts.insert("Available".to_string(), vec![NodeDelay { name:"HK".to_string(), delay_ms:Some(20) }]);
        let tested = book.test_group("Available", &mut kernel);
        assert_eq!(tested.node_catalog[0].nodes[0].delay_ms, Some(20));
        kernel.report_running = false;
        book.sync_runtime(&mut kernel);
        assert!(book.snapshot().node_catalog[0].nodes.is_empty());
    }

    #[test]
    fn disconnect_stops_mihomo_without_restarting_and_can_reconnect() {
        let dir = temp_dir("warm-disconnect");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("local", "mixed-port: 7890\nmode: rule\n");
        let mut kernel = node_kernel();
        book.enable("p1", &RejectSource, &mut kernel);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        let starts = kernel.calls;
        let next = book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!next.connected && !next.system_proxy);
        assert!(!next.kernel_running);
        assert!(proxy.http.is_none());
        assert_eq!(kernel.calls, starts);
        let next = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(next.kernel_running && next.system_proxy && next.connected);
    }

    fn grouped_config() -> String {
        r#"mixed-port: 7890
mode: rule
proxies:
  - name: z-node
    type: ss
    server: 127.0.0.1
    port: 1
  - name: m-node
    type: ss
    server: 127.0.0.1
    port: 2
  - name: a-node
    type: ss
    server: 127.0.0.1
    port: 3
proxy-groups:
  - name: manual
    type: select
    icon: https://icons.example.com/manual.png
    proxies:
      - z-node
      - m-node
      - a-node
  - name: auto
    type: url-test
    icon: file:///tmp/local.png
    proxies:
      - z-node
      - m-node
      - a-node
"#
        .to_string()
    }

    fn group<'a>(
        groups: &'a [crate::nodes::NodeGroupView],
        name: &str,
    ) -> &'a crate::nodes::NodeGroupView {
        groups.iter().find(|group| group.name == name).unwrap()
    }

    fn node_names(group: &crate::nodes::NodeGroupView) -> Vec<&str> {
        group.nodes.iter().map(|node| node.name.as_str()).collect()
    }

    fn proxies_of(yaml: &str, name: &str) -> Vec<String> {
        let value: Value = serde_yaml::from_str(yaml).unwrap();
        crate::nodes::parse_proxy_groups(&value)
            .into_iter()
            .find(|group| group.name == name)
            .unwrap()
            .proxies
    }

    #[test]
    fn saved_config_lists_groups_while_kernel_is_stopped_and_keeps_manual_choice() {
        let dir = temp_dir("nodes-saved");
        let mut book = ProfileBook::open(&dir.0);
        assert_eq!(book.snapshot().nodes_notice.as_deref(), Some(NEED_PROFILE));
        book.add_subscription("https://example.com/sub");
        let mut kernel = node_kernel();
        let missing = book.select_node("manual", "a-node", &mut kernel);
        assert_eq!(missing.nodes_error.as_deref(), Some(NEED_PROFILE));
        assert!(missing.node_catalog.is_empty());
        assert!(kernel.applied.is_empty());

        book.add_local("nodes.yaml", &grouped_config());
        book.sync_runtime(&mut kernel);
        let listed = book.snapshot();
        assert!(listed.nodes_notice.is_none());
        assert!(!listed.kernel_running);
        assert_eq!(listed.nodes_profile_id.as_deref(), Some("p2"));
        assert_eq!(
            node_names(group(&listed.node_catalog, "manual")),
            ["z-node", "m-node", "a-node"]
        );
        assert!(group(&listed.node_catalog, "manual").nodes[0].selected);
        // Auto groups list their members for viewing; none is marked while the kernel is down.
        assert!(group(&listed.node_catalog, "auto").nodes.iter().all(|node| !node.selected));
        assert_eq!(group(&listed.node_catalog, "auto").kind, "auto");
        assert_eq!(
            group(&listed.node_catalog, "manual").icon.as_deref(),
            Some("https://icons.example.com/manual.png")
        );
        assert!(
            group(&listed.node_catalog, "auto").icon.is_none(),
            "a local file icon is not passed through"
        );
        assert_eq!(kernel.delay_calls, 0);
        assert!(listed.node_catalog.iter().all(|item| {
            item.nodes
                .iter()
                .all(|node| node.delay_ms.is_none() && !node.failed)
        }));

        let chosen = book.select_node("manual", "a-node", &mut kernel);
        assert!(chosen.nodes_error.is_none());
        assert!(kernel.applied.is_empty());
        assert_eq!(kernel.calls, 0);
        let manual = group(&chosen.node_catalog, "manual");
        assert!(
            manual
                .nodes
                .iter()
                .any(|node| node.name == "a-node" && node.selected)
        );
        assert!(
            !manual
                .nodes
                .iter()
                .any(|node| node.name == "z-node" && node.selected)
        );
        assert_eq!(manual.now, "a-node");

        let rejected = book.select_node("auto", "m-node", &mut kernel);
        assert_eq!(rejected.nodes_error.as_deref(), Some(KERNEL_DOWN), "fixing an auto group needs a running kernel");
        assert!(kernel.applied.is_empty());
        let reopened = ProfileBook::open(&dir.0);
        let stored = fs::read_to_string(dir.0.join("profiles.json")).unwrap();
        assert!(stored.contains("\"manual\""));
        assert!(stored.contains("a-node"));
        assert!(!stored.contains("\"auto\""));
        let reopened_view = reopened.snapshot();
        let manual = group(&reopened_view.node_catalog, "manual");
        assert!(
            manual
                .nodes
                .iter()
                .any(|node| node.name == "a-node" && node.selected)
        );
        assert!(
            reopened_view
                .node_catalog
                .iter()
                .all(|item| { item.nodes.iter().all(|node| node.delay_ms.is_none()) })
        );
    }

    #[test]
    fn next_successful_connect_applies_the_saved_manual_choice() {
        let dir = temp_dir("nodes-connect");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("nodes.yaml", &grouped_config());
        let mut kernel = node_kernel();
        book.select_node("manual", "a-node", &mut kernel);
        assert!(kernel.applied.is_empty());
        book.enable("p1", &RejectSource, &mut kernel);
        assert_eq!(
            kernel.applied,
            [("manual".to_string(), "a-node".to_string())]
        );
        assert_eq!(
            proxies_of(kernel.yaml.as_deref().unwrap(), "manual")[0],
            "a-node"
        );
        assert_eq!(
            proxies_of(kernel.yaml.as_deref().unwrap(), "auto"),
            ["z-node", "m-node", "a-node"]
        );
        assert!(kernel.yaml.as_deref().unwrap().contains("127.0.0.1:"));

        kernel.report_running = false;
        kernel.applied.clear();
        let marked = book.select_node("manual", "m-node", &mut kernel);
        assert!(kernel.applied.is_empty());
        assert_eq!(group(&marked.node_catalog, "manual").now, "m-node");
        kernel.reject_select = false;
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.connected);
        assert_eq!(
            kernel.applied,
            [("manual".to_string(), "m-node".to_string())]
        );
        assert_eq!(
            proxies_of(kernel.yaml.as_deref().unwrap(), "manual")[0],
            "m-node"
        );
        assert_eq!(
            proxy.http.as_ref().map(|endpoint| endpoint.host.as_str()),
            Some("127.0.0.1")
        );
        assert!(!tun.enabled && !vpn.open);

        kernel.report_running = true;
        kernel.reject_select = true;
        let kept = book.select_node("manual", "z-node", &mut kernel);
        assert_eq!(kept.nodes_error.as_deref(), Some("节点没有切换"));
        assert_eq!(group(&kept.node_catalog, "manual").now, "m-node");
        kernel.auto.insert("auto".to_string(), "z-node".to_string());
        book.sync_runtime(&mut kernel);
        let current = book.snapshot();
        let auto = group(&current.node_catalog, "auto");
        assert_eq!(auto.now, "z-node");
        assert!(auto.nodes.iter().any(|node| node.name == "z-node" && node.selected));
    }

    #[test]
    fn delay_results_arrive_only_after_an_explicit_test_and_a_failure_stays_local() {
        let dir = temp_dir("nodes-delay");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("nodes.yaml", &grouped_config());
        let mut kernel = node_kernel();
        book.sync_runtime(&mut kernel);
        assert_eq!(book.snapshot().nodes_notice, None);
        assert_eq!(kernel.delay_calls, 0);

        let idle = book.test_group("manual", &mut kernel);
        assert_eq!(idle.nodes_error.as_deref(), Some(KERNEL_DOWN));
        assert_eq!(kernel.delay_calls, 0);
        assert!(
            group(&idle.node_catalog, "manual")
                .nodes
                .iter()
                .all(|node| node.delay_ms.is_none() && !node.failed)
        );

        kernel.report_running = true;
        kernel.scripts.insert(
            "manual".to_string(),
            vec![
                NodeDelay {
                    name: "z-node".to_string(),
                    delay_ms: Some(20),
                },
                NodeDelay {
                    name: "m-node".to_string(),
                    delay_ms: None,
                },
                NodeDelay {
                    name: "a-node".to_string(),
                    delay_ms: Some(5),
                },
            ],
        );
        let tested = book.test_group("manual", &mut kernel);
        assert!(tested.nodes_error.is_none());
        assert_eq!(kernel.delay_calls, 1);
        let manual = group(&tested.node_catalog, "manual");
        assert_eq!(
            manual
                .nodes
                .iter()
                .find(|node| node.name == "z-node")
                .unwrap()
                .delay_ms,
            Some(20)
        );
        assert!(
            manual
                .nodes
                .iter()
                .find(|node| node.name == "m-node")
                .unwrap()
                .failed
        );
        assert_eq!(
            manual
                .nodes
                .iter()
                .find(|node| node.name == "a-node")
                .unwrap()
                .delay_ms,
            Some(5)
        );

        kernel.scripts.insert(
            "manual".to_string(),
            vec![NodeDelay {
                name: "z-node".to_string(),
                delay_ms: None,
            }],
        );
        let partial = book.test_group("manual", &mut kernel);
        let manual = group(&partial.node_catalog, "manual");
        assert!(
            manual
                .nodes
                .iter()
                .find(|node| node.name == "z-node")
                .unwrap()
                .failed
        );
        assert_eq!(
            manual
                .nodes
                .iter()
                .find(|node| node.name == "z-node")
                .unwrap()
                .delay_ms,
            None
        );
        assert!(
            manual
                .nodes
                .iter()
                .find(|node| node.name == "m-node")
                .unwrap()
                .failed
        );
        assert_eq!(
            manual
                .nodes
                .iter()
                .find(|node| node.name == "a-node")
                .unwrap()
                .delay_ms,
            Some(5)
        );
        assert!(
            !manual
                .nodes
                .iter()
                .find(|node| node.name == "a-node")
                .unwrap()
                .failed
        );

        let by_delay = book.set_node_sort("manual", "delay");
        assert_eq!(group(&by_delay.node_catalog, "manual").sort, "delay");
        assert_eq!(node_names(group(&by_delay.node_catalog, "manual")), ["z-node", "m-node", "a-node"]);
        let by_name = book.set_node_sort("manual", "name");
        assert_eq!(group(&by_name.node_catalog, "manual").sort, "name");
        let original = book.set_node_sort("manual", "default");
        assert_eq!(
            node_names(group(&original.node_catalog, "manual")),
            ["z-node", "m-node", "a-node"]
        );
        assert!(
            group(&original.node_catalog, "manual")
                .nodes
                .iter()
                .find(|node| node.name == "a-node")
                .unwrap()
                .delay_ms
                == Some(5)
        );
    }

    #[test]
    fn name_filter_hides_rows_without_clearing_the_saved_profile() {
        let dir = temp_dir("nodes-filter");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("plain.yaml", "mixed-port: 7890\nmode: rule\n");
        assert_eq!(book.snapshot().nodes_notice.as_deref(), Some(NO_NODES));
        book.add_local("nodes.yaml", &grouped_config());
        let mut kernel = node_kernel();
        book.select_node("manual", "a-node", &mut kernel);
        let path = dir.0.join("profiles.json");
        let before = fs::read(&path).unwrap();
        let missed = book.set_node_query("missing-node");
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(missed.nodes_notice.as_deref(), Some(NO_MATCH));
        assert_eq!(missed.node_catalog.len(), 2);
        assert_eq!(
            node_names(group(&missed.node_catalog, "manual")),
            ["z-node", "m-node", "a-node"]
        );
        let matched = book.set_node_query("a-n");
        assert!(matched.nodes_notice.is_none());
        assert_eq!(matched.node_query, "a-n");
        assert!(group(&matched.node_catalog, "manual").nodes.len() == 3);
        let restored = book.set_node_query("  ");
        assert!(restored.nodes_notice.is_none());
        assert_eq!(node_names(group(&restored.node_catalog, "manual")).len(), 3);
        assert_eq!(fs::read(&path).unwrap(), before);
        let capability: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/default.json")).unwrap();
        let permissions = capability["permissions"].as_array().unwrap();
        for permission in [
            "allow-select-profile-node",
            "allow-unfix-profile-group",
            "allow-test-profile-group",
            "allow-test-failed-nodes",
            "allow-cancel-node-test",
            "allow-set-node-query",
            "allow-set-node-sort",
        ] {
            assert!(
                permissions
                    .iter()
                    .any(|item| item.as_str() == Some(permission)),
                "{permission}"
            );
        }
    }

    struct TrafficKernel {
        running: bool,
        fail: bool,
        connections: Vec<ConnectionView>,
        logs: Vec<LogView>,
    }

    impl KernelLaunch for TrafficKernel {
        fn start_or_reload(&mut self, _config_yaml: &str) -> Result<(), String> {
            if self.fail {
                self.running = false;
                return Err(kernel_error());
            }
            self.running = true;
            Ok(())
        }

        fn running(&mut self) -> bool {
            self.running
        }

        fn connections(&mut self) -> Vec<ConnectionView> {
            if self.running {
                self.connections.clone()
            } else {
                Vec::new()
            }
        }

        fn pull_logs(&mut self) -> Vec<LogView> {
            if self.running {
                std::mem::take(&mut self.logs)
            } else {
                Vec::new()
            }
        }
    }

    #[test]
    fn tun_only_session_publishes_connections_without_a_system_proxy() {
        let dir = temp_dir("tun-only-connections");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("local", &config(7890));
        let mut kernel = TrafficKernel { running: false, fail: false,
            connections: vec![ConnectionView { host: "example.com".into(), outbound: "DIRECT".into(), ..Default::default() }], logs: Vec::new() };
        book.enable("p1", &RejectSource, &mut kernel);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let next = book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(next.connected && next.tun && !next.system_proxy);
        assert_eq!(next.connections.len(), 1);
        let next = book.set_system_proxy(false, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(next.connected);
        assert_eq!(next.connections.len(), 1);
        kernel.running = false;
        book.sync_runtime(&mut kernel);
        assert!(!book.snapshot().connected);
    }

    #[test]
    fn injected_connections_filter_by_host_and_disappear_when_the_kernel_stops() {
        let dir = temp_dir("traffic");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("a.yaml", &config(7890));
        let mut kernel = TrafficKernel {
            running: false,
            fail: false,
            connections: vec![
                ConnectionView {
                    host: "Example.COM".to_string(),
                    outbound: "香港节点".to_string(),
    ..Default::default()
},
                ConnectionView {
                    host: "other.test".to_string(),
                    outbound: "直连".to_string(),
    ..Default::default()
},
            ],
            logs: vec![
                LogView {
                    level: "info".to_string(),
                    message: "普通记录".to_string(),
    ..Default::default()
},
                LogView {
                    level: "warning".to_string(),
                    message: "注意一下".to_string(),
    ..Default::default()
},
            ],
        };
        book.enable("p1", &RejectSource, &mut kernel);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let live = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(live.connected);
        assert!(!live.tun);
        assert_eq!(live.connections.len(), 2);
        assert_eq!(
            proxy.http.as_ref().map(|endpoint| endpoint.host.as_str()),
            Some("127.0.0.1")
        );
        let filtered = book.set_connection_query("example", &mut kernel);
        assert_eq!(filtered.connections.len(), 1);
        assert_eq!(filtered.connections[0].host, "Example.COM");
        assert_eq!(filtered.connections[0].outbound, "香港节点");
        let encoded = serde_json::to_value(&filtered.connections[0]).unwrap();
        assert_eq!(encoded["host"], "Example.COM");
        assert!(
            book.set_connection_query("直连", &mut kernel)
                .connections
                .is_empty()
        );
        let warned = book.set_log_filter("warning", &mut kernel);
        assert_eq!(warned.logs.len(), 1);
        assert_eq!(warned.logs[0].message, "注意一下");

        kernel.running = false;
        book.sync_runtime(&mut kernel);
        let stopped = book.snapshot();
        assert!(stopped.connections.is_empty());
        assert!(!stopped.connected);
        assert!(!stopped.kernel_running);

        kernel.running = true;
        kernel.connections.push(ConnectionView {
            host: "example.com".to_string(),
            outbound: "香港节点".to_string(),
    ..Default::default()
});
        let disconnected = book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!disconnected.connected);
        assert!(disconnected.connections.is_empty());
        assert!(
            disconnected
                .logs
                .iter()
                .any(|line| line.message == "注意一下")
        );
    }

    struct StatusKernel {
        running: bool,
        memory: Option<u64>,
        uptime: Option<u64>,
        total: usize,
        error: Option<String>,
        connections: Vec<ConnectionView>,
    }

    impl KernelLaunch for StatusKernel {
        fn start_or_reload(&mut self, _config_yaml: &str) -> Result<(), String> {
            self.running = true;
            Ok(())
        }

        fn running(&mut self) -> bool {
            self.running
        }

        fn connections(&mut self) -> Vec<ConnectionView> {
            self.connections.clone()
        }

        fn connection_total(&mut self) -> Option<usize> {
            Some(self.total)
        }

        fn connections_error(&mut self) -> Option<String> {
            self.error.clone()
        }

        fn kernel_memory(&mut self) -> Option<u64> {
            self.memory
        }

        fn kernel_uptime_secs(&mut self) -> Option<u64> {
            self.uptime
        }
    }

    #[test]
    fn smart_history_clear_refreshes_warm_catalog_before_publishing() {
        use std::io::{BufRead, BufReader, Write};
        let dir = temp_dir("smart-clear-catalog");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = ControllerEndpoint {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            secret: "fixture".into(),
        };
        let server = std::thread::spawn(move || {
            for (request, status, body) in [
                ("GET /proxies", 200, r#"{"proxies":{"Route":{"type":"Smart","now":"DIRECT"}}}"#),
                ("GET /providers/proxies", 200, r#"{"providers":{}}"#),
                ("DELETE /cache/smart", 500, ""),
                ("DELETE /cache/smart", 204, ""),
                ("GET /proxies", 200, r#"{"proxies":{"Route":{"type":"Smart","now":"","all":["DIRECT","REJECT"]}}}"#),
            ] {
                let (mut client, _) = listener.accept().unwrap();
                let mut headers = BufReader::new(&client).lines().map(Result::unwrap);
                assert_eq!(headers.next().unwrap(), format!("{request} HTTP/1.1"));
                assert!(headers.take_while(|line| !line.is_empty())
                    .any(|line| line.eq_ignore_ascii_case("authorization: Bearer fixture")));
                write!(client, "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        let profile = book.add_local("route.yaml", "proxy-groups:\n  - {name: Route, type: smart, proxies: [DIRECT]}\n");
        let id = profile.profiles[0].id.clone();
        book.active_id = Some(id.clone());
        let mut runtime = ProcessRuntime::new(&dir.0);
        runtime.packet_tunnel_attached = true;
        runtime.launched_engine = Some(Engine::Rust);
        runtime.controller = Some(endpoint);
        let now = |snap: ProfileSnapshot| snap.node_catalog.into_iter().find(|group| group.name == "Route").unwrap().now;
        assert_eq!(now(book.publish(&mut runtime)), "DIRECT");
        let failed = book.flush_cache("smart", Some(&id), &mut runtime);
        assert_eq!(failed.notice.as_deref(), Some("Smart 历史清除失败"));
        assert_eq!(now(failed), "DIRECT");
        let cleared = book.flush_cache("smart", Some(&id), &mut runtime);
        assert_eq!(cleared.notice, None);
        assert_eq!(now(cleared), "");
        assert_eq!(runtime.cached_catalog.members["Route"], ["DIRECT", "REJECT"]);
        server.join().unwrap();
    }

    #[test]
    fn dashboard_reuses_node_catalog_until_expiry_or_invalidation() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        let dir = temp_dir("catalog-poll");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = ControllerEndpoint {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            secret: String::new(),
        };
        let server = std::thread::spawn(move || {
            for (path, body) in [
                ("/proxies", r#"{"proxies":{"group":{"now":"one"}}}"#),
                ("/providers/proxies", r#"{"providers":{}}"#),
                ("/proxies", r#"{"proxies":{"group":{"now":"two"}}}"#),
                ("/proxies", r#"{"proxies":{"group":{"now":"three"}}}"#),
                ("/providers/proxies", r#"{"providers":{}}"#),
            ] {
                let (mut client, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&client);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(line.split_whitespace().nth(1), Some(path));
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap() == 0 || line.trim().is_empty() { break; }
                }
                write!(client, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        let mut runtime = ProcessRuntime::new(&dir.0);
        // An attached Packet Tunnel lets the normal catalog entry point use
        // the fixture controller without spawning a child process.
        runtime.packet_tunnel_attached = true;
        runtime.controller = Some(endpoint.clone());
        let first = runtime.node_catalog();
        for _ in 0..3 {
            assert!(Arc::ptr_eq(&first, &runtime.node_catalog()));
        }
        assert_eq!(first.now["group"], "one");
        runtime.catalog_updated = Some(Instant::now() - Duration::from_secs(6));
        assert_eq!(runtime.node_catalog().now["group"], "two");
        assert_eq!(first.now["group"], "one");
        runtime.invalidate_node_catalog();
        assert_eq!(runtime.node_catalog().now["group"], "three");
        server.join().unwrap();
    }

    #[test]
    fn snapshot_reports_kernel_memory_uptime_connection_count_and_read_errors() {
        let dir = temp_dir("status");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("a.yaml", &config(7890));
        let mut kernel = StatusKernel {
            running: false,
            memory: None,
            uptime: None,
            total: 0,
            error: None,
            connections: Vec::new(),
        };
        book.enable("p1", &RejectSource, &mut kernel);
        let idle = book.snapshot();
        assert!(idle.kernel_running);
        assert!(idle.kernel_memory.is_none());
        assert!(idle.kernel_uptime_secs.is_none());
        assert_eq!(idle.connection_total, 0);
        assert!(idle.connections_error.is_none());

        kernel.memory = Some(128 * 1024 * 1024);
        kernel.uptime = Some(90);
        kernel.total = 620;
        kernel.connections = vec![ConnectionView {
            host: "example.com".to_string(),
            outbound: "香港节点".to_string(),
            ..Default::default()
        }];
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let live = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(live.kernel_memory, Some(128 * 1024 * 1024));
        assert_eq!(live.kernel_uptime_secs, Some(90));
        assert_eq!(live.connection_total, 620, "the count keeps the rows the view drops");
        assert_eq!(live.connections.len(), 1);
        assert!(live.connections_error.is_none());

        kernel.error = Some("连接没有读取".to_string());
        kernel.total = 0;
        kernel.connections.clear();
        kernel.memory = None;
        book.sync_runtime(&mut kernel);
        let failed = book.snapshot();
        assert!(failed.connections.is_empty());
        assert_eq!(failed.connection_total, 0);
        assert_eq!(failed.connections_error.as_deref(), Some("连接没有读取"));
        assert!(failed.kernel_memory.is_none());
        assert_eq!(failed.kernel_uptime_secs, Some(90));

        kernel.running = false;
        book.sync_runtime(&mut kernel);
        let stopped = book.snapshot();
        assert!(stopped.kernel_memory.is_none());
        assert!(stopped.kernel_uptime_secs.is_none());
        assert_eq!(stopped.connection_total, 0);
        assert!(stopped.connections_error.is_none());
    }

    #[test]
    fn a_start_failure_is_kept_in_the_log_and_level_filters_do_not_drop_it() {
        let dir = temp_dir("start-log");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("a.yaml", &config(7890));
        let mut kernel = TrafficKernel {
            running: false,
            fail: true,
            connections: vec![ConnectionView {
                host: "stale.example".to_string(),
                outbound: "旧出站".to_string(),
    ..Default::default()
}],
            logs: Vec::new(),
        };
        let failed = book.enable("p1", &RejectSource, &mut kernel);
        assert!(failed.active_id.is_none());
        assert!(!failed.connected);
        assert!(!failed.system_proxy && !failed.tun && !failed.vpn);
        assert!(failed.connections.is_empty());
        assert!(
            failed
                .logs
                .iter()
                .any(|line| { line.level == "error" && line.message.contains(kernel_error().as_str()) })
        );
        kernel.fail = false;
        kernel.running = true;
        kernel.logs.push(LogView {
            level: "info".to_string(),
            message: "普通记录".to_string(),
    ..Default::default()
});
        book.sync_runtime(&mut kernel);
        let info = book.set_log_filter("info", &mut kernel);
        assert!(info.logs.iter().all(|line| line.level == "info"));
        assert!(info.logs.iter().any(|line| line.message == "普通记录"));
        let errors = book.set_log_filter("error", &mut kernel);
        assert!(
            errors
                .logs
                .iter()
                .any(|line| line.message.contains(kernel_error().as_str()))
        );
        assert!(errors.logs.iter().all(|line| line.level == "error"));
        assert!(!book.snapshot().connected);
        let capability: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/default.json")).unwrap();
        let permissions = capability["permissions"].as_array().unwrap();
        for permission in ["allow-set-connection-query", "allow-set-log-filter"] {
            assert!(
                permissions
                    .iter()
                    .any(|item| item.as_str() == Some(permission)),
                "{permission}"
            );
        }
    }

    struct ReplacingKernel {
        running: bool,
        stay_up: bool,
        rows: Vec<ConnectionView>,
        pending_logs: Vec<LogView>,
    }

    impl KernelLaunch for ReplacingKernel {
        fn start_or_reload(&mut self, _config_yaml: &str) -> Result<(), String> {
            self.rows.clear();
            self.pending_logs.clear();
            self.running = self.stay_up;
            if self.stay_up {
                Ok(())
            } else {
                Err(kernel_error())
            }
        }

        fn running(&mut self) -> bool {
            self.running
        }

        fn connections(&mut self) -> Vec<ConnectionView> {
            if self.running {
                self.rows.clone()
            } else {
                Vec::new()
            }
        }

        fn pull_logs(&mut self) -> Vec<LogView> {
            std::mem::take(&mut self.pending_logs)
        }
    }

    #[test]
    fn cancelled_kernel_elevation_preserves_the_running_session_and_can_retry() {
        struct ConsentKernel { running: bool, cancelled: bool, calls: usize }
        impl KernelLaunch for ConsentKernel {
            fn start_or_reload(&mut self, _yaml: &str) -> Result<(), String> {
                self.calls += 1;
                if self.cancelled {
                    return Err(format!("{}：cancelled", takeover::TUN_AUTHORIZATION_FAILED));
                }
                self.running = true;
                Ok(())
            }
            fn running(&mut self) -> bool { self.running }
        }
        for action in ["tun", "connect", "proxy", "activate"] {
            let dir = temp_dir("cancel-elevation");
            let mut book = ProfileBook::open(&dir.0);
            book.set_platform(ClientPlatform::Desktop);
            book.add_local("local", &config(7890));
            let mut kernel = ConsentKernel { running: false, cancelled: false, calls: 0 };
            book.enable("p1", &RejectSource, &mut kernel);
            let mut proxy = MemoryProxy::default();
            let mut tun = MemoryTun::default();
            let mut vpn = MemoryVpn::default();
            let before = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
            assert!(before.connected && before.system_proxy);
            let proxy_before = proxy.http.clone();
            kernel.cancelled = true;
            let cancelled = match action {
                "tun" => book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn),
                "connect" => {
                    book.tun_wanted = true;
                    book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn)
                }
                "proxy" => {
                    book.tun_wanted = true;
                    book.set_system_proxy(true, &mut kernel, &mut proxy, &mut tun, &mut vpn)
                }
                _ => {
                    book.add_local("other", &config(7891));
                    book.enable("p2", &RejectSource, &mut kernel)
                }
            };
            assert_eq!(cancelled.active_id, before.active_id);
            assert!(cancelled.connected && cancelled.system_proxy && cancelled.kernel_running);
            assert!(!cancelled.tun);
            assert_eq!(proxy.http, proxy_before);
            assert_eq!(cancelled.failure.as_deref(), Some(crate::i18n::tr(crate::i18n::Key::TunAuthorizationFailed)));
            kernel.cancelled = false;
            let calls = kernel.calls;
            let ready = book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
            assert!(ready.tun && ready.connected);
            assert!(ready.failure.is_none());
            assert_eq!(kernel.calls, calls + 1, "TUN starts in a single pass");
        }
    }

    #[test]
    fn a_denied_tun_authorization_becomes_the_shortcut_notification() {
        let dir = temp_dir("shortcut-tun-denied");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("home.yaml", &config(7890));
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };
        book.enable("p1", &RejectSource, &mut kernel);
        let mut proxy = MemoryProxy::default();
        // The authorization prompt the user denies on the desktop harness.
        let mut tun = MemoryTun { grant: false, ..MemoryTun::default() };
        let mut vpn = MemoryVpn::default();
        let before = book.snapshot().failure;
        assert!(before.is_none());

        let denied = book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(denied.failure.as_deref(), Some(takeover::TUN_DENIED));
        // The settings shortcut travels as a structured hint, not as text (T8).
        assert_eq!(denied.failure_hint, Some(FailureHint::Tun));
        assert!(!denied.tun);
        // A shortcut announces the reason its own action raised (R39), even
        // though the action itself returned Ok.
        assert_eq!(
            crate::shortcut_failure(true, before.as_deref(), &denied),
            Some(takeover::TUN_DENIED.to_string())
        );
        // Pressing it again while the same banner is still there stays silent.
        assert_eq!(crate::shortcut_failure(true, denied.failure.as_deref(), &denied), None);
        // The tray path never notifies.
        assert_eq!(crate::shortcut_failure(false, before.as_deref(), &denied), None);
    }

    #[test]
    fn closing_tun_drops_the_replaced_kernels_connections_and_a_later_sample_sees_new_traffic() {
        let dir = temp_dir("tun-replace");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("a.yaml", &config(7890));
        let mut kernel = ReplacingKernel {
            running: false,
            stay_up: true,
            rows: Vec::new(),
            pending_logs: Vec::new(),
        };
        book.enable("p1", &RejectSource, &mut kernel);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.connected && connected.system_proxy && !connected.tun);
        let enabled = book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(enabled.tun && enabled.connected);

        kernel.rows.push(ConnectionView {
            host: "example.com".to_string(),
            outbound: "香港节点".to_string(),
    ..Default::default()
});
        let opened = book.set_log_filter("all", &mut kernel);
        assert_eq!(opened.connections.len(), 1);
        assert_eq!(opened.connections[0].host, "example.com");

        kernel.stay_up = false;
        let closed = book.set_tun(false, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!closed.tun);
        assert!(!closed.connected);
        assert!(closed.connections.is_empty());

        kernel.stay_up = true;
        let again = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(again.connected);
        kernel.rows.push(ConnectionView {
            host: "fresh.example".to_string(),
            outbound: "日本节点".to_string(),
    ..Default::default()
});
        kernel.pending_logs.push(LogView {
            level: "info".to_string(),
            message: "新的流量".to_string(),
    ..Default::default()
});
        let sampled = book.set_log_filter("info", &mut kernel);
        assert!(
            sampled
                .connections
                .iter()
                .any(|row| row.host == "fresh.example")
        );
        assert!(sampled.logs.iter().any(|line| line.message == "新的流量"));

        kernel.running = false;
        let exited = book.set_log_filter("all", &mut kernel);
        assert!(!exited.connected);
        assert!(exited.connections.is_empty());
        assert!(!exited.kernel_running);
    }

    #[test]
    fn closing_tun_after_a_sampled_exit_stays_disconnected_while_the_proxy_switch_stays_on() {
        let dir = temp_dir("tun-after-sample");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("a.yaml", &config(7890));
        let mut kernel = ReplacingKernel {
            running: false,
            stay_up: true,
            rows: Vec::new(),
            pending_logs: Vec::new(),
        };
        book.enable("p1", &RejectSource, &mut kernel);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.connected && connected.system_proxy);
        let enabled = book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(enabled.tun && enabled.connected && enabled.kernel_running);
        kernel.rows.push(ConnectionView {
            host: "stale.example".to_string(),
            outbound: "香港节点".to_string(),
    ..Default::default()
});
        let live = book.set_log_filter("all", &mut kernel);
        assert_eq!(live.connections.len(), 1);

        kernel.running = false;
        book.sync_runtime(&mut kernel);
        let sampled = book.snapshot();
        assert!(!sampled.kernel_running);
        assert!(sampled.system_proxy);
        assert!(!sampled.connected);
        assert!(sampled.connections.is_empty());

        kernel.stay_up = false;
        let closed = book.set_tun(false, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!kernel.running);
        assert!(!closed.connected);
        assert!(!closed.kernel_running);
        assert!(closed.connections.is_empty());
        assert!(closed.system_proxy);
        assert!(!closed.tun);
        assert_eq!(
            proxy.http.as_ref().map(|endpoint| endpoint.port),
            Some(7890)
        );
    }

    struct ModeKernel {
        fail_mode: bool,
        alive: bool,
        last: String,
        up: u64,
        down: u64,
    }

    impl KernelLaunch for ModeKernel {
        fn start_or_reload(&mut self, config_yaml: &str) -> Result<(), String> {
            self.last = config_yaml.to_string();
            self.alive = true;
            Ok(())
        }

        fn running(&mut self) -> bool {
            self.alive
        }

        fn set_mode(&mut self, _mode: &str) -> Result<(), String> {
            if self.fail_mode {
                Err("模式没有切换".to_string())
            } else {
                Ok(())
            }
        }

        fn traffic(&mut self) -> Option<(u64, u64)> {
            Some((self.up, self.down))
        }
    }

    fn yaml_mode(yaml: &str) -> Option<String> {
        let value: Value = serde_yaml::from_str(yaml).ok()?;
        value
            .get("mode")
            .and_then(|item| item.as_str())
            .map(str::to_string)
    }

    #[test]
    fn direct_mode_keeps_the_system_proxy_and_a_failed_switch_keeps_the_mode() {
        let dir = temp_dir("mode");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("a.yaml", "mixed-port: 7890\nmode: rule\n");
        let mut kernel = ModeKernel {
            fail_mode: false,
            alive: false,
            last: String::new(),
            up: 11,
            down: 22,
        };
        book.enable("p1", &RejectSource, &mut kernel);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.system_proxy);
        assert!(!connected.tun);
        assert!(!connected.vpn);
        assert_eq!(connected.mode.as_deref(), Some("rule"));
        assert_eq!(connected.upload, Some(11));
        assert_eq!(connected.download, Some(22));
        assert_eq!(
            proxy.http.as_ref().map(|endpoint| endpoint.port),
            Some(7890)
        );
        let sets = proxy.sets;

        let switched = book.set_outbound_mode("direct", &mut kernel);
        assert_eq!(switched.mode.as_deref(), Some("direct"));
        assert!(switched.failure.is_none());
        assert!(switched.system_proxy);
        assert!(!switched.tun);
        assert_eq!(proxy.sets, sets);
        assert_eq!(
            proxy.http.as_ref().map(|endpoint| endpoint.port),
            Some(7890)
        );

        let again = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(yaml_mode(&kernel.last).as_deref(), Some("direct"));
        assert!(again.system_proxy);
        assert!(!again.tun);
        let sets_after = proxy.sets;

        kernel.fail_mode = true;
        let failed = book.set_outbound_mode("global", &mut kernel);
        assert_eq!(failed.mode.as_deref(), Some("direct"));
        assert_eq!(failed.failure.as_deref(), Some("模式没有切换"));
        assert!(failed.system_proxy);
        assert_eq!(proxy.sets, sets_after);

        let disconnected = book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!disconnected.system_proxy && !disconnected.tun && !disconnected.vpn);
        assert!(disconnected.upload.is_none() && disconnected.download.is_none());
    }

    /// Records every launch with its `force` flag; `fail_forced` makes a forced respawn die.
    #[derive(Default)]
    struct RestartKernel {
        alive: bool,
        fail_forced: bool,
        launches: Vec<(String, bool)>,
        fd: Option<i32>,
        patches: Vec<(serde_json::Value, String)>,
        patch_error: Option<nodes::ConfigRequestError>,
    }

    impl KernelLaunch for RestartKernel {
        fn start_or_reload(&mut self, config_yaml: &str) -> Result<(), String> {
            self.start_or_reload_with(config_yaml, false)
        }

        fn start_or_reload_with(&mut self, config_yaml: &str, force: bool) -> Result<(), String> {
            self.launches.push((config_yaml.to_string(), force));
            if force && self.fail_forced {
                self.alive = false;
                return Err("内核启动失败：test-restart".to_string());
            }
            self.alive = true;
            Ok(())
        }

        fn running(&mut self) -> bool {
            self.alive
        }

        fn stop_kernel(&mut self) {
            self.alive = false;
        }

        fn set_tun_fd(&mut self, fd: Option<i32>) {
            self.fd = fd;
        }

        fn tun_fd(&self) -> Option<i32> {
            self.fd
        }

        fn patch_inbound_config(
            &mut self, fields: &serde_json::Map<String, serde_json::Value>, yaml: Option<&str>,
        ) -> Result<(), nodes::ConfigRequestError> {
            self.patches.push((serde_json::Value::Object(fields.clone()), yaml.unwrap().into()));
            self.patch_error.take().map_or(Ok(()), Err)
        }

        fn set_mode(&mut self, _mode: &str) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn restart_kernel_respawns_and_keeps_takeover_and_mode() {
        let dir = temp_dir("restart-kernel");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("a.yaml", "mixed-port: 7890\nmode: rule\n");
        let mut kernel = RestartKernel::default();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun { grant: true, ..MemoryTun::default() };
        let mut vpn = MemoryVpn::default();
        book.enable("p1", &RejectSource, &mut kernel);
        // Not connected: the request is refused without touching the kernel.
        let launches = kernel.launches.len();
        assert_eq!(
            book.restart_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn).unwrap_err(),
            RESTART_NEEDS_CONNECTION
        );
        assert_eq!(kernel.launches.len(), launches);

        book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        book.set_outbound_mode("global", &mut kernel);
        assert!(kernel.launches.iter().all(|(_, force)| !force));
        let before = kernel.launches.last().unwrap().0.clone();

        let restarted = book.restart_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn).unwrap();
        let (yaml, force) = kernel.launches.last().unwrap().clone();
        assert!(force, "restart must force a respawn");
        let config: Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(config["tun"]["enable"].as_bool(), Some(true));
        assert_eq!(config["mode"].as_str(), Some("global"));
        // The respawn reuses the running YAML; only the mode switched live is carried over.
        assert_eq!(yaml, before.replace("mode: rule", "mode: global"));
        assert!(restarted.connected && restarted.tun && restarted.system_proxy);
        assert_eq!(restarted.mode.as_deref(), Some("global"));
        assert!(restarted.failure.is_none());
        assert!(tun.enabled);
        assert_eq!(proxy.http.as_ref().map(|endpoint| endpoint.port), Some(7890));

        let launches = kernel.launches.len();
        let disconnected = book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(kernel.launches.len(), launches);
        assert!(!disconnected.connected && !disconnected.kernel_running);
    }

    #[test]
    fn failed_restart_releases_takeover_like_a_failed_launch() {
        let dir = temp_dir("restart-kernel-fail");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("a.yaml", "mixed-port: 7890\nmode: rule\n");
        let mut kernel = RestartKernel::default();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun { grant: true, ..MemoryTun::default() };
        let mut vpn = MemoryVpn::default();
        book.enable("p1", &RejectSource, &mut kernel);
        book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        kernel.fail_forced = true;
        let failed = book.restart_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn).unwrap();
        assert!(!failed.connected && !failed.tun && !failed.system_proxy);
        assert_eq!(failed.failure.as_deref(), Some("内核启动失败：test-restart"));
        assert!(proxy.http.is_none());
        assert!(!tun.enabled);
    }

    #[test]
    fn android_restart_reestablishes_the_vpn_and_forces_a_respawn() {
        let dir = temp_dir("restart-kernel-android");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.add_local("a.yaml", "mixed-port: 7890\nmode: rule\n");
        let mut kernel = RestartKernel::default();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn { grant: true, ..MemoryVpn::default() };
        book.enable("p1", &RejectSource, &mut kernel);
        assert!(book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn).vpn);
        let establishes = vpn.establish_calls;
        let restarted = book.restart_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn).unwrap();
        assert_eq!(vpn.establish_calls, establishes + 1);
        assert!(kernel.launches.last().unwrap().1);
        assert!(restarted.connected && restarted.vpn && vpn.open);
    }

    /// Grants the first VPN, then refuses to establish again.
    #[derive(Default)]
    struct OnceVpn {
        inner: MemoryVpn,
    }

    impl VpnGrant for OnceVpn {
        fn authorize(&mut self) -> Result<bool, String> {
            Ok(true)
        }

        fn establish(&mut self, filter: &crate::takeover::AppFilter, capture_ipv6: bool) -> Result<i32, String> {
            if self.inner.establish_calls > 0 {
                return Err("refused".to_string());
            }
            self.inner.establish(filter, capture_ipv6)
        }

        fn close(&mut self) -> Result<(), String> {
            self.inner.close()
        }
    }

    #[test]
    fn android_restart_without_a_vpn_drops_tun_by_hot_reload() {
        let dir = temp_dir("restart-kernel-android-novpn");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.add_local("a.yaml", "mixed-port: 7890\nmode: rule\n");
        let mut kernel = RestartKernel::default();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = OnceVpn::default();
        book.enable("p1", &RejectSource, &mut kernel);
        assert!(book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn).vpn);
        let launches = kernel.launches.len();
        let failed = book.restart_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn).unwrap();
        // The fallback that removes TUN is a hot reload, not a forced respawn.
        assert_eq!(kernel.launches.len(), launches + 1);
        assert!(!kernel.launches.last().unwrap().1);
        assert!(!failed.connected && !failed.vpn && !vpn.inner.open);
        assert_eq!(failed.failure.as_deref(), Some("VPN 没有建立"));
    }

    struct SampleKernel {
        alive: bool,
        sample: Option<(u64, u64)>,
    }

    impl KernelLaunch for SampleKernel {
        fn start_or_reload(&mut self, _config_yaml: &str) -> Result<(), String> {
            self.alive = true;
            Ok(())
        }

        fn running(&mut self) -> bool {
            self.alive
        }

        fn traffic(&mut self) -> Option<(u64, u64)> {
            self.sample
        }
    }

    #[test]
    fn connected_rates_follow_samples_and_a_missing_sample_is_not_stuck_at_zero() {
        let dir = temp_dir("rates");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("a.yaml", "mixed-port: 7890\nmode: rule\n");
        let mut kernel = SampleKernel {
            alive: false,
            sample: None,
        };
        book.enable("p1", &RejectSource, &mut kernel);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.connected);
        assert!(connected.upload.is_none() && connected.download.is_none());

        kernel.sample = Some((7, 8));
        book.sync_runtime(&mut kernel);
        let sampled = book.snapshot();
        assert_eq!(sampled.upload, Some(7));
        assert_eq!(sampled.download, Some(8));

        kernel.sample = None;
        for platform in [ClientPlatform::Desktop, ClientPlatform::Android] {
            book.set_platform(platform);
            book.sync_runtime(&mut kernel);
            let stale = book.snapshot();
            assert_eq!((stale.upload, stale.download), (None, None));
        }
        book.set_platform(ClientPlatform::Desktop);

        kernel.sample = Some((1, 2));
        book.sync_runtime(&mut kernel);
        let replaced = book.snapshot();
        assert_eq!(replaced.upload, Some(1));
        assert_eq!(replaced.download, Some(2));

        let disconnected = book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!disconnected.connected);
        assert!(disconnected.upload.is_none() && disconnected.download.is_none());
    }

    #[test]
    fn outbound_mode_keeps_the_previous_failure_until_the_next_connect() {
        let dir = temp_dir("mode-keeps-failure");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("a.yaml", "mixed-port: 7890\nmode: rule\n");
        let mut kernel = ModeKernel {
            fail_mode: false,
            alive: false,
            last: String::new(),
            up: 11,
            down: 22,
        };
        book.enable("p1", &RejectSource, &mut kernel);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.connected && connected.failure.is_none());
        assert!(connected.system_proxy);
        let sets = proxy.sets;

        kernel.fail_mode = true;
        let denied = book.set_outbound_mode("global", &mut kernel);
        assert_eq!(denied.mode.as_deref(), Some("rule"));
        assert_eq!(denied.failure.as_deref(), Some("模式没有切换"));
        assert_eq!(proxy.sets, sets);
        assert!(denied.system_proxy);

        kernel.fail_mode = false;
        let switched = book.set_outbound_mode("direct", &mut kernel);
        assert_eq!(switched.mode.as_deref(), Some("direct"));
        assert_eq!(switched.failure.as_deref(), Some("模式没有切换"));
        assert!(switched.system_proxy && !switched.tun);
        assert_eq!(proxy.sets, sets);

        kernel.alive = false;
        let recorded = book.set_outbound_mode("global", &mut kernel);
        assert_eq!(recorded.mode.as_deref(), Some("global"));
        assert_eq!(recorded.failure.as_deref(), Some("模式没有切换"));
        assert_eq!(recorded.system_proxy, switched.system_proxy);
        assert_eq!(proxy.sets, sets);

        kernel.alive = true;
        let again = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(again.connected);
        assert!(again.failure.is_none());
        assert!(again.system_proxy);
        assert_eq!(yaml_mode(&kernel.last).as_deref(), Some("global"));
        assert_eq!(
            proxy.http.as_ref().map(|endpoint| endpoint.port),
            Some(7890)
        );
    }

    #[test]
    fn home_failure_survives_disconnect_proxy_close_and_tun_until_connect() {
        let dir = temp_dir("keep-home-failure");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("a.yaml", "mixed-port: 7890\nmode: rule\n");
        let mut kernel = ModeKernel {
            fail_mode: false,
            alive: false,
            last: String::new(),
            up: 1,
            down: 2,
        };
        book.enable("p1", &RejectSource, &mut kernel);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.connected && connected.failure.is_none());

        kernel.fail_mode = true;
        let denied = book.set_outbound_mode("global", &mut kernel);
        assert_eq!(denied.mode.as_deref(), Some("rule"));
        assert_eq!(denied.failure.as_deref(), Some("模式没有切换"));
        assert!(denied.system_proxy && denied.connected);
        kernel.fail_mode = false;

        let closed_proxy =
            book.set_system_proxy(false, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!closed_proxy.system_proxy);
        assert_eq!(closed_proxy.failure.as_deref(), Some("模式没有切换"));

        let opened_tun = book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(opened_tun.tun);
        assert_eq!(opened_tun.failure.as_deref(), Some("模式没有切换"));

        let disconnected = book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!disconnected.connected);
        assert!(!disconnected.system_proxy && !disconnected.tun && !disconnected.vpn);
        assert_eq!(disconnected.failure.as_deref(), Some("模式没有切换"));

        let again = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(again.connected);
        assert!(again.failure.is_none());
        assert!(again.system_proxy);
    }

    #[cfg(unix)]
    #[test]
    fn process_runtime_reads_injected_controller_traffic_without_touching_system_proxy() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::mpsc;
        use std::thread;

        let dir = temp_dir("runtime-traffic");
        let mixed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mixed_port = mixed_listener.local_addr().unwrap().port();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (gate_tx, gate_rx) = mpsc::channel::<()>();
        let (idle_tx, idle_rx) = mpsc::channel::<()>();
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = stop.clone();
        // Routes by request path and serves every connection until stopped, so a
        // request the client abandoned (its readiness probe times out after 150ms on
        // a slow runner) is skipped instead of being mistaken for the traffic stream.
        let server = thread::spawn(move || {
            fn read_headers(stream: &mut std::net::TcpStream) -> String {
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    match stream.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(count) => {
                            buf.extend_from_slice(&tmp[..count]);
                            if buf.windows(4).any(|window| window == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                String::from_utf8_lossy(&buf).into_owned()
            }
            fn write_json(stream: &mut std::net::TcpStream, body: &str) {
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
            listener.set_nonblocking(true).unwrap();
            let mut seen = Vec::new();
            let mut traffic_served = 0;
            let mut history_reads = 0;
            let mut gated = None;
            let mut gate_rx = Some(gate_rx);
            let mut idle_response = None;
            let mut idle_rx = Some(idle_rx);
            while !server_stop.load(Ordering::SeqCst) {
                let mut stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(error) => panic!("{error}"),
                };
                stream.set_nonblocking(false).unwrap();
                let headers = read_headers(&mut stream);
                if headers.starts_with("GET /configs") {
                    write_json(&mut stream, &format!(r#"{{"mixed-port":{mixed_port},"tun":{{"enable":false}}}}"#));
                } else if headers.starts_with("GET /memory") {
                    write_json(&mut stream, "{\"inuse\":12345}\n");
                } else if headers.starts_with("GET /traffic") {
                    traffic_served += 1;
                    seen.push(headers);
                    match traffic_served {
                        1 => write_json(&mut stream, "{\"up\":4,\"down\":5}"),
                        2 => {
                            let gate_rx = gate_rx.take().unwrap();
                            gated = Some(thread::spawn(move || {
                                let _ = gate_rx.recv_timeout(Duration::from_secs(10));
                                write_json(&mut stream, r#"{"up":8,"down":9,"upTotal":80,"downTotal":90,"connectionCount":3,"elapsedMicros":1000000,"sampledMicros":1000000}"#);
                            }));
                        }
                        3 => {
                            let idle_rx = idle_rx.take().unwrap();
                            idle_response = Some(thread::spawn(move || {
                                let _ = idle_rx.recv_timeout(Duration::from_secs(10));
                                write_json(&mut stream, r#"{"up":0,"down":0,"upTotal":100,"downTotal":120,"connectionCount":0,"elapsedMicros":0,"sampledMicros":1500000}"#);
                            }));
                        }
                        _ => write_json(&mut stream, r#"{"up":0,"down":0,"upTotal":100,"downTotal":120,"connectionCount":0}"#),
                    }
                } else if headers.starts_with("GET /connections?summary=true") {
                    seen.push(headers);
                    write_json(&mut stream, r#"{"uploadTotal":100,"downloadTotal":120,"connectionCount":2}"#);
                } else if headers.starts_with("GET /connections?traffic=true") {
                    seen.push(headers);
                    history_reads += 1;
                    let body = if history_reads == 1 {
                        r#"{"uploadTotal":100,"downloadTotal":120,"connections":[]}"#
                    } else {
                        r#"{"uploadTotal":101,"downloadTotal":122,"connections":[]}"#
                    };
                    write_json(&mut stream, body);
                }
            }
            if let Some(gated) = gated { gated.join().unwrap(); }
            if let Some(idle_response) = idle_response { idle_response.join().unwrap(); }
            seen.join("\n")
        });
        // An abandoned request with no headers, as a timed-out readiness probe leaves behind.
        drop(std::net::TcpStream::connect(("127.0.0.1", port)).unwrap());
        let script = dir.0.join("stand-in.sh");
        fs::write(&script, "#!/bin/sh\nsleep 30\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let mut runtime = ProcessRuntime::new(&dir.0);
        runtime.set_kernel_path(Some(script));
        runtime
            .start_or_reload(&format!(
                "mixed-port: {mixed_port}\nexternal-controller: 127.0.0.1:{port}\nsecret: billow-local\n"
            ))
            .unwrap();
        let first = wait_traffic(&mut runtime, Some((4, 5)));
        assert_eq!(first, Some((4, 5)));
        let fallback = runtime.connection_summary().unwrap();
        assert_eq!(fallback.total, 2);
        assert_eq!(fallback.totals, Some(TrafficTotals { upload: 100, download: 120 }));
        let endpoint = runtime.controller().unwrap();
        let mut history = crate::traffic_history::TrafficHistory::new(dir.0.join("history.json"));
        history.set_enabled(true);
        let history = crate::TrafficStore::new(history, crate::TrafficConnection::Poll);
        let runtime_session = runtime.kernel_session();
        let reserve = || history.lock().history.begin_sample("p1".into(), runtime_session).unwrap();
        let record = |idle| crate::sample_traffic_history(&history, &endpoint, "test", idle, reserve());
        record(runtime.streamed_idle_traffic());
        assert!(runtime.connections().is_empty());
        assert!(runtime.connections_error().is_some());
        gate_tx.send(()).unwrap();
        let second = wait_traffic(&mut runtime, Some((8, 9)));
        assert_eq!(second, Some((8, 9)));
        let streamed = runtime.connection_summary().unwrap();
        assert_eq!(streamed.total, 3);
        assert_eq!(streamed.totals, fallback.totals);
        assert!(runtime.streamed_idle_traffic().is_none());
        let update_display = |runtime: &mut ProcessRuntime, screen, activity, widget| {
            let demand = crate::android_metric_demand(screen, activity, widget);
            runtime.set_controller_metrics(demand.traffic, demand.memory);
            demand
        };
        let widget = update_display(&mut runtime, true, false, true);
        assert_eq!(widget.widget_refresh_interval(true, true), Some(Duration::from_secs(3)));
        assert_eq!(widget.widget_refresh_interval(true, false), Some(Duration::from_secs(2)));
        assert_eq!(widget.widget_refresh_interval(false, true), None);
        assert!(runtime.memory_watch.is_none());
        assert!(runtime.kernel_memory().is_none());
        idle_tx.send(()).unwrap();
        // A short transfer ended while the watcher moved to widget cadence.
        // The new stream starts with a counter seed and no interval rate.
        assert_eq!(wait_traffic(&mut runtime, Some((40, 60))), Some((40, 60)));
        let sample = runtime.live_traffic_sample().unwrap();
        assert_eq!(sample.android_rate(Instant::now()), Some((40, 60)));
        let idle = runtime.streamed_idle_traffic();
        assert_eq!(idle, fallback.totals);
        for _ in 0..3 {
            record(idle);
        }
        let activity = update_display(&mut runtime, true, true, false);
        assert_eq!(activity.widget_refresh_interval(true, false), None);
        assert!(!activity.widget_rates);
        let resumed = Arc::clone(&runtime.traffic_watch.as_ref().unwrap().1.latest);
        assert!(runtime.memory_watch.is_some());
        assert_eq!(wait_traffic(&mut runtime, Some((0, 0))), Some((0, 0)));
        let activity_with_widget = update_display(&mut runtime, true, true, true);
        assert_eq!(activity_with_widget.widget_refresh_interval(true, false), Some(Duration::from_secs(2)));
        assert!(Arc::ptr_eq(&resumed, &runtime.traffic_watch.as_ref().unwrap().1.latest));
        update_display(&mut runtime, true, false, false);
        assert!(runtime.traffic().is_none());
        assert!(runtime.kernel_memory().is_none());
        let earlier = reserve();
        // The transition takes a fresh sample even with a previously idle stream.
        record(None);
        let date = crate::traffic_history::today();
        {
            let mut state = history.lock();
            let history = &mut state.history;
            history.record_reserved_sample(earlier, &date, "test", &diagnostics::TrafficHistorySample {
                connections: Vec::new(),
                totals: fallback.totals,
                by_chain: false,
                unattributed: None,
            });
            history.save_if_dirty();
            let saved = crate::traffic_history::TrafficHistory::open(history.path().to_owned());
            assert_eq!(saved.daily(&date, &date), vec![(date.clone(), 1, 2)]);
        }
        update_display(&mut runtime, true, false, true);
        assert_eq!(wait_traffic(&mut runtime, Some((0, 0))), Some((0, 0)));
        assert!(runtime.memory_watch.is_none());
        let screen_off = update_display(&mut runtime, false, true, true);
        assert_eq!(screen_off.widget_refresh_interval(true, false), None);
        assert!(runtime.traffic_watch.is_none() && runtime.memory_watch.is_none());
        runtime.stop();
        assert!(runtime.traffic().is_none());
        stop.store(true, Ordering::SeqCst);
        let seen = server.join().unwrap();
        assert!(seen.contains("GET /traffic?summary=true"), "{seen}");
        assert!(seen.contains("GET /traffic?summary=true&interval=2000"), "{seen}");
        assert_eq!(seen.matches("GET /connections?summary=true").count(), 1, "{seen}");
        assert_eq!(seen.matches("GET /connections?traffic=true&byChain=true").count(), 2, "{seen}");
        assert!(seen.contains("Bearer billow-local"), "{seen}");
        assert!(!seen.contains("networksetup"), "{seen}");
    }

    #[cfg(unix)]
    fn wait_traffic(runtime: &mut ProcessRuntime, want: Option<(u64, u64)>) -> Option<(u64, u64)> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut last = None;
        while Instant::now() < deadline {
            last = runtime.traffic();
            if last == want {
                return last;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        last
    }

    #[test]
    fn stopping_traffic_watch_closes_a_stalled_controller_stream() {
        use std::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let endpoint = ControllerEndpoint {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            secret: "test".into(),
        };
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.starts_with("GET /traffic?summary=true "));
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            let frame = "{\"up\":41,\"down\":59}\n";
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{frame}\r\n",
                frame.len(),
            )
            .unwrap();
            stream.flush().unwrap();
            // Leave the stream open without another frame.
            stream.set_read_timeout(Some(Duration::from_millis(700))).unwrap();
            stream.read(&mut [0]).unwrap()
        });
        let (_, watch) = watch_traffic(endpoint, TrafficCadence::Live, None);
        let deadline = Instant::now() + Duration::from_secs(2);
        while watch.latest().is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            watch.latest().and_then(|sample| sample.recent(Instant::now())),
            Some((41, 59)),
        );
        std::thread::sleep(Duration::from_millis(50));
        drop(watch);
        assert_eq!(peer.join().unwrap(), 0);
    }

    #[test]
    fn rule_toggle_filters_the_runtime_config_and_rolls_back_a_failed_reload() {
        struct RuleKernel {
            running: bool,
            reloaded: Vec<String>,
            fail: bool,
        }

        impl KernelLaunch for RuleKernel {
            fn start_or_reload(&mut self, _config_yaml: &str) -> Result<(), String> {
                self.running = true;
                Ok(())
            }

            fn running(&mut self) -> bool {
                self.running
            }

            fn reload_config(&mut self, config_yaml: &str) -> Result<(), String> {
                if self.fail {
                    return Err("规则没有切换".to_string());
                }
                self.reloaded.push(config_yaml.to_string());
                Ok(())
            }
        }

        let dir = temp_dir("rule-toggle");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local(
            "rules.yaml",
            "mixed-port: 7890\nmode: rule\nproxies: []\nrules:\n  - DOMAIN-SUFFIX,google.com,PROXY\n  - DOMAIN-SUFFIX,google.com,PROXY\n  - MATCH,DIRECT\n",
        );
        let mut kernel = RuleKernel {
            running: false,
            reloaded: Vec::new(),
            fail: false,
        };
        book.enable("p1", &RejectSource, &mut kernel);

        let disabled_key = diagnostics::rule_key("DomainSuffix", "google.com", "PROXY", 0);
        let second_key = diagnostics::rule_key("DomainSuffix", "google.com", "PROXY", 1);
        let other = diagnostics::rule_key("Match", "", "DIRECT", 0);

        // An unknown identity is rejected without changing the set.
        let unknown = book
            .set_rule_disabled(
                RuleToggle {
                    key: "domainsuffix|missing.example|PROXY|0".to_string(),
                    disabled: true,
                },
                &mut kernel,
            )
            .unwrap_err();
        assert_eq!(unknown, "没有这条规则");
        assert!(book.rules(&mut kernel).disabled.is_empty());
        assert!(kernel.reloaded.is_empty());

        let snapshot = book
            .set_rule_disabled(
                RuleToggle {
                    key: disabled_key.clone(),
                    disabled: true,
                },
                &mut kernel,
            )
            .unwrap();
        assert_eq!(snapshot.disabled, vec![disabled_key.clone()]);
        assert_eq!(kernel.reloaded.len(), 1);
        assert_eq!(
            kernel.reloaded[0].matches("google.com,PROXY").count(),
            1,
            "one of two identical rules is hidden"
        );
        assert!(kernel.reloaded[0].contains("MATCH,DIRECT"));

        // The second identical rule keeps its own identity even though the kernel
        // now only returns the remaining occurrence.
        let both = book
            .set_rule_disabled(
                RuleToggle {
                    key: second_key.clone(),
                    disabled: true,
                },
                &mut kernel,
            )
            .unwrap();
        assert_eq!(both.disabled, vec![disabled_key.clone(), second_key.clone()]);
        assert_eq!(kernel.reloaded.len(), 2);
        assert_eq!(
            kernel.reloaded[1].matches("google.com,PROXY").count(),
            0,
            "the second occurrence is removed from the full config, not the filtered one"
        );

        let first_back = book
            .set_rule_disabled(
                RuleToggle {
                    key: disabled_key.clone(),
                    disabled: false,
                },
                &mut kernel,
            )
            .unwrap();
        assert_eq!(first_back.disabled, vec![second_key.clone()]);
        assert_eq!(
            kernel.reloaded[2].matches("google.com,PROXY").count(),
            1,
            "re-enabling the first occurrence restores exactly one"
        );

        kernel.fail = true;
        let error = book
            .set_rule_disabled(
                RuleToggle {
                    key: other.clone(),
                    disabled: true,
                },
                &mut kernel,
            )
            .unwrap_err();
        assert_eq!(error, "规则没有切换");
        let after_failure = book.rules(&mut kernel);
        assert_eq!(after_failure.disabled, vec![second_key.clone()]);
        assert!(!after_failure.disabled.contains(&other));
        assert_eq!(kernel.reloaded.len(), 3, "a failed reload does not push a config");

        kernel.fail = false;
        let enabled = book
            .set_rule_disabled(
                RuleToggle {
                    key: second_key.clone(),
                    disabled: false,
                },
                &mut kernel,
            )
            .unwrap();
        assert!(enabled.disabled.is_empty());
        assert_eq!(
            kernel.reloaded.last().unwrap().matches("google.com,PROXY").count(),
            2,
            "re-enabling restores every occurrence"
        );

        // Activating a config starts from a clean runtime rule set.
        book.set_rule_disabled(
            RuleToggle {
                key: disabled_key.clone(),
                disabled: true,
            },
            &mut kernel,
        )
        .unwrap();
        book.enable("p1", &RejectSource, &mut kernel);
        assert!(book.rules(&mut kernel).disabled.is_empty());

        // The set lives only in memory, so reopening the app starts with no disabled rules.
        book.set_rule_disabled(
            RuleToggle {
                key: disabled_key.clone(),
                disabled: true,
            },
            &mut kernel,
        )
        .unwrap();
        let mut reopened = ProfileBook::open(&dir.0);
        let mut idle = RuleKernel {
            running: true,
            reloaded: Vec::new(),
            fail: false,
        };
        assert!(reopened.rules(&mut idle).disabled.is_empty());
    }

    #[test]
    fn test_all_reports_each_node_with_tested_and_total() {
        let dir = temp_dir("test-all-progress");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("nodes.yaml", &grouped_config());
        let mut kernel = node_kernel();
        kernel.report_running = true;
        kernel.scripts.insert(
            String::new(),
            vec![
                NodeDelay {
                    name: "z-node".to_string(),
                    delay_ms: Some(20),
                },
                NodeDelay {
                    name: "m-node".to_string(),
                    delay_ms: None,
                },
                NodeDelay {
                    name: "a-node".to_string(),
                    delay_ms: Some(5),
                },
            ],
        );
        let mut events: Vec<(String, Option<u64>, bool, usize, usize)> = Vec::new();
        let snapshot = book.test_all_with_progress(&mut kernel, &mut |node, delay, failed, tested, total| {
            events.push((node.to_string(), delay, failed, tested, total));
        });
        assert!(snapshot.nodes_error.is_none());
        assert_eq!(events.len(), 3);
        assert_eq!(
            events.iter().map(|event| event.3).collect::<Vec<_>>(),
            [1, 2, 3]
        );
        assert!(events.iter().all(|event| event.4 == 3));
        assert!(events.iter().any(|event| event.0 == "m-node" && event.2 && event.1.is_none()));
        assert!(events.iter().any(|event| event.0 == "a-node" && !event.2 && event.1 == Some(5)));
    }

    #[test]
    fn dns_impact_guards_refreshes_and_restores_the_unmodified_subscription() {
        let dir = temp_dir("dns-guard");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        let url = "https://example.com/dns";
        book.add_subscription(url);
        let source = |server: &str| MapSource { items: HashMap::from([(
            url.into(),
            Ok(FetchedSubscription {
                content: format!("{}dns: {{enable: true, nameserver: [{server}]}}\n", config(7890)),
                userinfo: None,
            }),
        )]) };
        let mut kernel = node_kernel();
        let first = book.enable("p1", &source("resolver-one.test"), &mut kernel);
        let mut next = first.settings;
        next.dns_override = true;
        next.dns_impact_guard = Some(first.config_values.dns_impact.fingerprint);
        let second = book.refresh_profile("p1", &source("resolver-two.test"), &mut kernel);
        let raw = book.profile_content("p1").unwrap();
        assert!(raw.contains("resolver-two.test"));
        let mut save = |book: &mut ProfileBook, next| {
            book.save_settings(
                next, &mut kernel, &mut MemoryProxy::default(), &mut MemoryTun::default(),
                &mut MemoryVpn::default(),
            )
        };
        let rejected = save(&mut book, next.clone());
        assert!(rejected.input_error.is_some());
        assert!(!rejected.settings.dns_override);
        assert!(book.effective_config().unwrap().contains("resolver-two.test"));

        let impact = second.config_values.dns_impact;
        next.dns_impact_guard = Some(impact.fingerprint.clone());
        book.fail_next_save(1);
        let failed = save(&mut book, next.clone());
        assert!(failed.input_error.is_some());
        assert!(!failed.settings.dns_override);
        assert!(book.effective_config().unwrap().contains("resolver-two.test"));
        assert!(!ProfileBook::open(&dir.0).settings.dns_override);

        let saved = save(&mut book, next);
        assert!(saved.settings.dns_override);
        assert!(saved.settings.dns_impact_guard.is_none());
        assert_eq!(saved.config_values.dns_impact, impact);
        assert!(!book.effective_config().unwrap().contains("resolver-two.test"));
        let reopened = ProfileBook::open(&dir.0).snapshot();
        assert!(reopened.settings.dns_override);
        assert_eq!(reopened.config_values.dns_impact, impact);
        assert_eq!(book.profile_content("p1").unwrap(), raw);
        let mut restore = saved.settings;
        restore.dns_override = false;
        restore.dns_impact_guard = Some(impact.fingerprint);
        assert!(!save(&mut book, restore).settings.dns_override);
        assert!(book.effective_config().unwrap().contains("resolver-two.test"));
        assert_eq!(ProfileBook::open(&dir.0).profile_content("p1").unwrap(), raw);
    }

    #[test]
    fn dns_override_rejected_vpn_reload_or_packet_publish_restores_settings() {
        #[derive(Default)]
        struct DnsKernel {
            running: bool,
            reject: bool,
            current: String,
        }

        impl KernelLaunch for DnsKernel {
            fn running(&mut self) -> bool { self.running }
            fn start_or_reload(&mut self, yaml: &str) -> Result<(), String> {
                self.select_packet_profile(yaml)?;
                self.running = true;
                Ok(())
            }
            fn select_packet_profile(&mut self, yaml: &str) -> Result<(), String> {
                if self.reject {
                    return Err(kernel_error());
                }
                self.current = yaml.to_string();
                Ok(())
            }
        }

        for platform in [ClientPlatform::Android, ClientPlatform::Ios, ClientPlatform::MacPacketTunnel] {
            let dir = temp_dir("dns-vpn-save");
            let mut book = ProfileBook::open(&dir.0);
            book.set_platform(platform);
            book.add_local("vpn.yaml", "mixed-port: 7890\ndns: {enable: true, nameserver: [local.test]}\n");
            let mut kernel = DnsKernel::default();
            let mut proxy = MemoryProxy::default();
            let mut tun = MemoryTun::default();
            let mut vpn = MemoryVpn { grant: true, ..MemoryVpn::default() };
            let enabled = book.enable("p1", &RejectSource, &mut kernel);
            if platform == ClientPlatform::Android {
                assert!(book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn).vpn);
            }
            let live = kernel.current.clone();
            let establishes = vpn.establish_calls;
            // Reproduce the native snapshot → normalizeSettings → IPC path.
            let mut wire = serde_json::to_value(&enabled.settings).unwrap();
            assert!(wire["close_connections_on_switch"].is_null());
            wire["close_connections_on_switch"] = true.into();
            wire["dns_override"] = true.into();
            wire["dns_impact_guard"] = enabled.config_values.dns_impact.fingerprint.into();
            let next: KernelSettings = serde_json::from_value(wire).unwrap();
            kernel.reject = true;
            let failed = book.save_settings(next.clone(), &mut kernel, &mut proxy, &mut tun, &mut vpn);
            assert!(failed.input_error.is_some());
            assert!(!failed.settings.dns_override);
            assert!(!ProfileBook::open(&dir.0).settings.dns_override);
            assert_eq!(kernel.current, live);
            kernel.reject = false;
            let saved = book.save_settings(next, &mut kernel, &mut proxy, &mut tun, &mut vpn);
            assert!(saved.settings.dns_override);
            assert_eq!(saved.settings.close_connections_on_switch, None);
            assert!(!kernel.current.is_empty() && !kernel.current.contains("local.test"));
            assert_eq!(vpn.establish_calls, establishes);
        }
    }

    #[test]
    fn dns_override_rejected_switch_keeps_the_active_session_and_takeover() {
        for (platform, use_tun) in [
            (ClientPlatform::Desktop, false),
            (ClientPlatform::Desktop, true),
            (ClientPlatform::Android, false),
        ] {
            let dir = temp_dir("dns-switch-rejected");
            let mut book = ProfileBook::open(&dir.0);
            book.set_platform(platform);
            book.engine = Engine::Rust;
            book.settings.dns_override = true;
            book.settings.auto_connect = true;
            book.add_local("a.yaml", &config(7890));
            book.add_local("b.yaml", "mixed-port: 7891\ndns: {enable: true, listen: ':1053'}\n");
            let mut kernel = RestartKernel::default();
            let mut proxy = MemoryProxy::default();
            let mut tun = MemoryTun::default();
            let mut vpn = MemoryVpn { grant: true, ..MemoryVpn::default() };
            book.enable("p1", &RejectSource, &mut kernel);
            let before = if use_tun {
                book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn)
            } else {
                book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn)
            };
            assert!(before.connected && (before.system_proxy || before.tun || before.vpn));
            let launches = kernel.launches.len();
            let endpoint = proxy.http.clone();
            let runtime = book.effective_config().unwrap();

            book.enable("p2", &RejectSource, &mut kernel);
            assert!(book.pending_release.is_none());
            // Follow activate_profile through the deferred cleanup steps.
            book.apply_release(&mut proxy, &mut tun, &mut vpn);
            book.rearm_kill_switch_if_due(&mut tun);
            book.reconcile_system_proxy(&mut proxy);
            let after = book.snapshot();
            assert_eq!(after.active_id.as_deref(), Some("p1"));
            assert_eq!(current_ids(&after), ["p1"]);
            assert!(after.connected && after.kernel_running && kernel.alive);
            assert_eq!(after.failure, before.failure);
            assert!(after.profiles[0].failure.is_none());
            assert_eq!(after.profiles[1].failure, Some(content_error()));
            assert_eq!(after.settings, before.settings);
            assert_eq!(after.tun_wanted, before.tun_wanted);
            assert_eq!((after.system_proxy, after.tun, after.vpn), (before.system_proxy, before.tun, before.vpn));
            assert_eq!((proxy.http, tun.enabled, vpn.open), (endpoint, before.tun, before.vpn));
            assert_eq!(kernel.launches.len(), launches);
            assert_eq!(book.effective_config().unwrap(), runtime);
        }
    }

    #[test]
    fn dns_override_does_not_mask_invalid_subscription_refreshes() {
        let dir = temp_dir("dns-invalid-refresh");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.engine = Engine::Rust;
        let url = "https://example.com/sub";
        let source = |sections: &str| MapSource { items: HashMap::from([(
            url.into(),
            Ok(FetchedSubscription { content: format!("{}{sections}\n", config(7890)), userinfo: None }),
        )]) };
        book.add_subscription(url);
        let mut kernel = node_kernel();
        let enabled = book.enable("p1", &source("dns: {nameserver: [local.test]}"), &mut kernel);
        let original = book.profile_content("p1").unwrap();
        let last_success = enabled.profiles[0].last_success_ms;
        let toggle = |book: &mut ProfileBook, kernel: &mut NodeKernel, on| {
            let settings = KernelSettings {
                dns_override: on,
                dns_impact_guard: Some(enabled.config_values.dns_impact.fingerprint.clone()),
                ..book.settings.clone()
            };
            book.save_settings(
                settings, kernel, &mut MemoryProxy::default(), &mut MemoryTun::default(),
                &mut MemoryVpn::default(),
            )
        };
        assert!(toggle(&mut book, &mut kernel, true).settings.dns_override);
        let calls = kernel.calls;
        assert!(!book.takeover.tun);
        for invalid in [
            "dns: {enable: invalid, nameserver: [1.1.1.1]}",
            "dns: {enable: true, listen: ':1053'}",
            "dns: {enable: true, default-nameserver: [resolver.test]}",
            "dns: {enable: true, default-nameserver: ['https://resolver.test/dns-query']}",
            "dns: invalid",
            "hosts: [invalid]",
            "dns: {ipv6: [true]}",
            "dns: {enable: true, nameserver: []}",
            "dns: {enable: true, default-nameserver: null}",
            "dns: {enable: true, respect-rules: true}",
            "dns: {nameserver: {server: 1.1.1.1}}",
            "dns: {fallback: [true]}",
            "dns: {fallback-filter: {geoip: invalid}}",
            "dns: {fallback-filter: {ipcidr: [invalid]}}",
            "dns: {nameserver-policy: {private.test: {upstream: private}}}",
            "dns: {proxy-server-nameserver-policy: [invalid]}",
            "dns: {fake-ip-range: 198.18.0.1/99}",
            "dns: {fake-ip-ttl: -1}",
            "dns: {enhanced-mode: unknown}",
            "hosts: {private.test: {address: 127.0.0.1}}",
            "hosts: {private.test: []}",
            "hosts: {private.test: [127.0.0.1, alias.test]}",
        ] {
            let refreshed = book.refresh_profile("p1", &source(invalid), &mut kernel);
            assert_eq!(refreshed.profiles[0].failure, Some(content_error()), "{invalid}");
            assert!(!DnsImpact::valid_rust_sections(&parse_yaml(invalid).unwrap()), "{invalid}");
            assert_eq!(refreshed.profiles[0].last_success_ms, last_success);
            assert_eq!(refreshed.config_values.dns_impact, enabled.config_values.dns_impact);
            assert!(refreshed.settings.dns_override);
            assert_eq!(kernel.calls, calls);
            assert_eq!(ProfileBook::open(&dir.0).profile_content("p1").unwrap(), original);
        }
        assert!(!toggle(&mut book, &mut kernel, false).settings.dns_override);
        assert!(book.effective_config().unwrap().contains("local.test"));
    }

    #[test]
    fn dns_override_checks_only_changed_masked_sections_against_the_installed_rust_engine() {
        #[derive(Default)]
        struct Checker(Vec<Value>);
        impl KernelLaunch for Checker {
            fn engine(&self) -> Engine { Engine::Rust }
            fn executable_path(&self) -> Option<PathBuf> { std::env::current_exe().ok() }
            fn start_or_reload(&mut self, _: &str) -> Result<(), String> { Ok(()) }
            fn validate_config(&mut self, yaml: &str) -> Result<(), String> {
                let value = parse_yaml(yaml).unwrap();
                assert!(value.as_mapping().unwrap().keys().all(|k| matches!(k.as_str(), Some("dns" | "hosts"))));
                self.0.push(value);
                if yaml.contains("bad-scheme://") { Err("secret resolver credentials".into()) } else { Ok(()) }
            }
        }
        let dir = temp_dir("dns-native-check");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.engine = Engine::Rust;
        let mut kernel = Checker::default();
        let url = "https://example.com/check";
        let source = |extra: &str| MapSource { items: HashMap::from([(
            url.into(), Ok(FetchedSubscription { content: format!("{}{extra}\n", config(7890)), userinfo: None }),
        )]) };
        book.add_subscription(url);
        book.enable("p1", &source("dns: {enable: true}"), &mut kernel);
        book.refresh_profile("p1", &source("dns: {enable: false}"), &mut kernel);
        book.settings.dns_override = true;
        book.refresh_profile("p1", &source("ipv6: true"), &mut kernel);
        assert!(kernel.0.is_empty());
        let accepted = "dns: {enhanced-mode: normal, fake-ip-filter: [123]}\nhosts: {a.test: 1.1.1.1}";
        book.refresh_profile("p1", &source(accepted), &mut kernel);
        book.refresh_profile("p1", &source(&format!("{accepted}\nipv6: false")), &mut kernel);
        assert_eq!(kernel.0.len(), 1);
        assert_eq!(kernel.0[0], parse_yaml(accepted).unwrap());
        let before = book.profile_content("p1");
        let result = book.refresh_profile("p1", &source("dns: {nameserver: ['bad-scheme://host']}"), &mut kernel);
        assert_eq!(kernel.0.len(), 2);
        assert_eq!(result.profiles[0].failure, Some(content_error()));
        assert_eq!(book.profile_content("p1"), before);
        assert!(!serde_json::to_string(&result).unwrap().contains("secret resolver credentials"));
    }

    #[test]
    fn dns_override_respects_engine_specific_listeners_bootstrap_and_numeric_filters() {
        let dir = temp_dir("dns-engine-boundary");
        let mut book = ProfileBook::open(&dir.0);
        let mut kernel = node_kernel();
        let shorthand = parse_yaml("dns: {enable: true, listen: ':1053'}").unwrap();
        book.engine = Engine::Mihomo;
        assert!(book.can_restore_dns(&shorthand, &mut kernel));
        book.engine = Engine::Rust;
        assert!(!book.can_restore_dns(&shorthand, &mut kernel));
        for raw in [
            "dns: {enhanced-mode: normal, fake-ip-filter: [123]}",
            "dns: {listen: '[::1]:1053', fake-ip-filter: '+.test'}",
            "dns: {enable: true, listen: '0.0.0.0:1053', default-nameserver: [system, 'system://', 'dhcp://system']}",
            "dns: {enable: true, default-nameserver: ['1.1.1.1:53', 'tls://[::1]:853', 'https://1.1.1.1/dns-query#group']}",
            "dns: {enable: false, default-nameserver: [resolver.test]}",
        ] {
            assert!(book.can_restore_dns(&parse_yaml(raw).unwrap(), &mut kernel), "{raw}");
        }
    }

    #[test]
    fn dns_override_accepts_scalar_list_policy_and_hosts_formats_without_rewriting_them() {
        for raw in [
            "dns: null\nhosts: null",
            "dns: {enable: true}",
            "dns: {enable: false, nameserver: [], fallback: null}",
            "dns: {enable: true, nameserver: system, default-nameserver: [1.1.1.1, '::1']}",
            "dns: {enable: true, nameserver: ['tls://dns.test', 'https://dns.test/query#group'], respect-rules: true, proxy-server-nameserver: 'dhcp://en0'}",
            "dns: {nameserver-policy: {'+.private.test': system, 'geosite:cn': ['rcode://refused', 'tcp://1.1.1.1']}}",
            "dns: {fallback-filter: {geoip: false, geoip-code: CN, domain: '+.test', ipcidr: ['::1/128', '198.18.0.0/16']}}",
            "dns: {enhanced-mode: fake-ip, fake-ip-range: 198.18.0.1/16, fake-ip-range6: 'fc00::/18', fake-ip-filter: ['+.test'], fake-ip-filter-mode: rule}",
            "dns: {listen: '127.0.0.1:1053', listen-routing-mark: -1, cache-algorithm: false, custom-field: {unknown: [1, 2]}}",
            "hosts: {alias.test: canonical.test, local.test: lan, '+.multi.test': [127.0.0.1, '::1']}",
        ] {
            let (content, _) = parse_subscription_content(raw.to_string()).unwrap();
            assert_eq!(content, raw);
            let impact = DnsImpact::from_document(&parse_yaml(raw).unwrap());
            assert!(!impact.invalid, "{raw}");
            if raw.contains("nameserver: system") {
                assert_eq!(impact.nameserver_count, 1);
            }
        }
    }

    #[test]
    fn dns_impact_identifies_same_size_edits_and_exact_hosts_collisions() {
        let metadata = |server, target| NodeMetadata::from_value(&serde_yaml::from_str(&format!(
            "dns: {{enable: true, nameserver: [{server}]}}\nhosts: {{secret.test: {target}, keep.test: 127.0.0.1}}"
        )).unwrap());
        let original = metadata("private.test", "10.0.0.1");
        let mut dns = DnsSettings { use_hosts: true, ..Default::default() };
        dns.hosts.insert("secret.test".into(), vec!["10.0.0.2".into()]);
        dns.hosts.insert("new.test".into(), vec!["10.0.0.3".into()]);
        let impact = original.config_with_hosts(&dns).dns_impact;
        assert_eq!(impact.overlapping_hosts, 1);
        assert!(!serde_json::to_string(&impact).unwrap().contains(".test"));
        let changed = |next: NodeMetadata| impact.category_hashes.iter()
            .filter(|(name, hash)| next.config.dns_impact.category_hashes.get(*name) != Some(*hash))
            .map(|(name, _)| *name).collect::<Vec<_>>();
        assert_eq!(changed(metadata("another.test", "10.0.0.1")), ["nameserver"]);
        assert_eq!(changed(metadata("private.test", "10.0.0.7")), ["hosts"]);
        dns.use_hosts = false;
        assert_eq!(original.config_with_hosts(&dns).dns_impact.overlapping_hosts, 0);
    }

    #[test]
    fn dns_impact_failed_save_retains_the_previous_override_and_addresses() {
        let dir = temp_dir("dns-save-rejected");
        let mut book = ProfileBook::open(&dir.0);
        let mut kernel = FakeKernel { running: None, calls: 0, fail: false };
        let previous = book.snapshot().settings;
        let mut next = previous.clone();
        next.dns_override = !previous.dns_override;
        next.geo_urls.geoip = "https://example.org/geoip".into();
        book.fail_next_save(1);
        let result = book.save_settings(
            next, &mut kernel, &mut MemoryProxy::default(), &mut MemoryTun::default(),
            &mut MemoryVpn::default(),
        );
        assert!(result.input_error.is_some());
        assert_eq!(result.settings, previous);
        assert_eq!(kernel.calls, 0);
    }

    #[test]
    fn dns_impact_is_stable_and_does_not_expose_hosts_or_resolvers() {
        let summary = |yaml: &str| {
            NodeMetadata::from_value(&serde_yaml::from_str(yaml).unwrap()).config.dns_impact
        };
        let first = summary("dns: {enable: true, nameserver: [secret.test]}\nhosts: {local.test: 127.0.0.1}");
        assert_eq!((first.dns_fields, first.host_entries), (2, 1));
        assert_eq!(first.nameserver_count, 1);
        assert_eq!(summary("dns: {nameserver-policy: {secret.test: private}}").policy_entries, 1);
        assert_eq!(first.fingerprint.len(), 64);
        assert!(!serde_json::to_string(&first).unwrap().contains("test"));
        assert_eq!(first, summary("mode: rule\nhosts: {local.test: 127.0.0.1}\ndns: {nameserver: [secret.test], enable: true}"));
        assert_ne!(first, summary("dns: {enable: true, nameserver: [new.test]}\nhosts: {local.test: 127.0.0.1}"));
        assert_eq!(summary("dns: {}\nhosts: {}"), DnsImpact::default());
        assert!(summary("dns: invalid").invalid);
        assert!(summary("hosts: [invalid]").invalid);
    }

    #[test]
    fn dns_override_emits_mapping_policy_hosts_and_geo_overrides() {
        let base = "mixed-port: 7890\ngeox-url:\n  geoip: https://profile.example/geoip.dat\nhosts:\n  existing.local: 10.0.0.1\n";
        let mut settings = KernelSettings {
            dns_override: true,
            geodata_mode: Some(true),
            geodata_loader: Some("MEMCONSERVATIVE".to_string()),
            geo_source: "jsdelivr".to_string(),
            ..Default::default()
        };
        settings.geo_urls.geosite = "https://custom.example/geosite.dat".to_string();
        settings.dns.listen = " 127.0.0.1:1053 ".to_string();
        settings.dns.enhanced_mode = "FAKE-IP".to_string();
        settings.dns.fake_ip_filter_mode = "WHITELIST".to_string();
        settings.dns.prefer_h3 = true;
        settings.dns.cache_algorithm = "ARC".to_string();
        settings.dns.use_hosts = true;
        settings.dns.use_system_hosts = false;
        settings.dns.respect_rules = true;
        settings.dns.direct_nameserver_follow_policy = true;
        settings.dns.nameserver_policy.insert(
            "geosite:cn,private".to_string(),
            vec!["https://223.5.5.5/dns-query".to_string(), "119.29.29.29".to_string()],
        );
        settings.dns.nameserver_policy.insert(
            "+.corp.internal".to_string(),
            vec!["10.0.0.53".to_string()],
        );
        settings.dns.hosts.insert(
            "router.local".to_string(),
            vec!["192.168.1.1".to_string()],
        );
        settings.dns.hosts.insert(
            "dual.local".to_string(),
            vec!["192.168.1.2".to_string(), "fe80::1".to_string()],
        );
        let normalized = settings.normalized();
        let (yaml, _) = apply_settings(base, &normalized, true).unwrap();
        let value: Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(mapping_get(&value, "geodata-mode").and_then(Value::as_bool), Some(true));
        assert_eq!(read_string(&value, "geodata-loader").as_deref(), Some("memconservative"));
        let geox = mapping_get(&value, "geox-url").unwrap();
        assert_eq!(
            read_string(geox, "geosite").as_deref(),
            Some("https://custom.example/geosite.dat")
        );
        assert_eq!(
            read_string(geox, "mmdb").as_deref(),
            Some("https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.metadb")
        );

        let dns = mapping_get(&value, "dns").unwrap();
        assert_eq!(read_string(dns, "listen").as_deref(), Some("127.0.0.1:1053"));
        assert_eq!(read_string(dns, "enhanced-mode").as_deref(), Some("fake-ip"));
        assert_eq!(read_string(dns, "fake-ip-filter-mode").as_deref(), Some("whitelist"));
        assert_eq!(mapping_get(dns, "prefer-h3").and_then(Value::as_bool), Some(true));
        assert_eq!(read_string(dns, "cache-algorithm").as_deref(), Some("arc"));
        assert_eq!(mapping_get(dns, "use-hosts").and_then(Value::as_bool), Some(true));
        assert_eq!(mapping_get(dns, "use-system-hosts").and_then(Value::as_bool), Some(false));
        assert_eq!(
            mapping_get(dns, "direct-nameserver-follow-policy").and_then(Value::as_bool),
            Some(true)
        );
        let policy = mapping_get(dns, "nameserver-policy").unwrap();
        assert_eq!(read_string(policy, "+.corp.internal").as_deref(), Some("10.0.0.53"));
        assert_eq!(
            mapping_get(policy, "geosite:cn,private")
                .and_then(Value::as_sequence)
                .map(|s| s.len()),
            Some(2)
        );

        let hosts = mapping_get(&value, "hosts").unwrap();
        assert_eq!(read_string(hosts, "existing.local").as_deref(), Some("10.0.0.1"));
        assert_eq!(read_string(hosts, "router.local").as_deref(), Some("192.168.1.1"));
        assert_eq!(
            mapping_get(hosts, "dual.local")
                .and_then(Value::as_sequence)
                .map(|s| s.len()),
            Some(2)
        );

        let resolved = normalized.resolve_geo_download_urls(Some(&yaml));
        let geosite_urls = resolved.iter().find(|(k, _)| k == "geosite").unwrap();
        assert_eq!(geosite_urls.1, vec!["https://custom.example/geosite.dat".to_string()]);
        let mmdb_urls = resolved.iter().find(|(k, _)| k == "mmdb").unwrap();
        assert!(mmdb_urls.1[0].contains("cdn.jsdelivr.net"));
        assert!(mmdb_urls.1.len() >= 2);
    }

    #[test]
    fn saving_system_proxy_or_geo_settings_keeps_session_smooth_without_spurious_tun_prompts() {
        struct LiveKernel {
            running: Option<String>,
            calls: u32,
            reject: bool,
        }
        impl KernelLaunch for LiveKernel {
            fn start_or_reload(&mut self, config_yaml: &str) -> Result<(), String> {
                self.calls += 1;
                if self.reject {
                    return Err("listener bind rejected".into());
                }
                self.running = Some(config_yaml.to_string());
                Ok(())
            }
            fn running(&mut self) -> bool {
                self.running.is_some()
            }
        }

        let dir = temp_dir("proxy-settings-live");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("a.yaml", "mixed-port: 7890\nmode: rule\nproxies: []\n");
        let mut kernel = LiveKernel { running: None, calls: 0, reject: false };
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun { grant: true, ..Default::default() };
        let mut vpn = MemoryVpn::default();
        book.enable("p1", &RejectSource, &mut kernel);
        let mut overridden = book.snapshot().settings;
        overridden.mixed_port = Some(7891);
        book.save_settings(overridden, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        let initial_calls = kernel.calls;

        // Updating only system proxy host/bypass applies immediately without restarting kernel.
        let mut next = book.snapshot().settings;
        next.system_proxy.host = "127.0.0.2".to_string();
        next.system_proxy.bypass = vec!["localhost".to_string(), "*.lan".to_string()];
        let snap = book.save_settings(next, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(snap.connected);
        assert_eq!(snap.mixed_port, Some(7891));
        assert_eq!(kernel.calls, initial_calls, "system_proxy-only edits must not reload kernel");
        assert_eq!(
            proxy.http,
            Some(takeover::ProxyEndpoint {
                host: "127.0.0.2".to_string(),
                port: 7891,
            })
        );
        assert_eq!(
            proxy.settings.as_ref().unwrap().bypass,
            vec!["localhost".to_string(), "*.lan".to_string()]
        );

        // Even if tun_wanted was remembered while TUN is currently off, saving GEO source
        // reloads the config cleanly without prompting tun.authorize().
        book.tun_wanted = true;
        tun.grant = false;
        let auth_before = tun.authorize_calls;
        let mut geo_next = book.snapshot().settings;
        geo_next.geo_source = "testingcf".to_string();
        let snap2 = book.save_settings(geo_next, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(snap2.connected);
        assert!(snap2.failure.is_none());
        assert_eq!(tun.authorize_calls, auth_before);
        assert_eq!(kernel.calls, initial_calls + 1);
        assert_eq!(snap2.mixed_port, Some(7891));

        // Restoring the default must move both the real listener config and all UI/proxy endpoints.
        let mut defaults = snap2.settings;
        defaults.mixed_port = None;
        let restored = book.save_settings(defaults, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(restored.mixed_port, Some(7890));
        assert_eq!(proxy.http.as_ref().unwrap().port, 7890);
        let running: Value = serde_yaml::from_str(kernel.running.as_deref().unwrap()).unwrap();
        assert_eq!(read_i64(&running, "mixed-port"), Some(7890));
        assert_eq!(ProfileBook::open(&dir.0).snapshot().mixed_port, Some(7890));

        let previous = restored.settings.clone();
        let previous_yaml = kernel.running.clone();
        let requested = KernelSettings { allow_lan: Some(true), mixed_port: Some(8791), ..previous.clone() };
        let verify_rollback = |snapshot: ProfileSnapshot, runtime: &LiveKernel| {
            assert!(snapshot.connected && snapshot.input_error.is_some());
            assert_eq!(snapshot.settings, previous);
            assert_eq!(snapshot.mixed_port, Some(7890));
            assert_eq!(runtime.running, previous_yaml);
            assert_eq!(ProfileBook::open(&dir.0).snapshot().settings, previous);
        };

        kernel.reject = true;
        let rejected = book.save_settings(requested.clone(), &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(rejected.input_error.as_deref(), Some("listener bind rejected"));
        verify_rollback(rejected, &kernel);

        kernel.reject = false;
        book.fail_next_save(1);
        let unsaved = book.save_settings(requested.clone(), &mut kernel, &mut proxy, &mut tun, &mut vpn);
        verify_rollback(unsaved, &kernel);
        assert_eq!(proxy.http.as_ref().unwrap().port, 7890);

        let saved = book.save_settings(requested, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(saved.connected && saved.input_error.is_none());
        assert_eq!(saved.settings.allow_lan, Some(true));
        assert_eq!(proxy.http.as_ref().unwrap().port, 8791);
    }

    #[cfg(unix)]
    #[test]
    fn process_runtime_hot_reloads_in_place_without_killing_child_process() {
        use std::io::{Read, Write};
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("hot-reload-runtime");
        let mixed_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mixed_port = mixed_listener.local_addr().unwrap().port();
        let api_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let api_port = api_listener.local_addr().unwrap().port();
        let stop_server = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop_server);
        let put_payloads: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let put_shared = Arc::clone(&put_payloads);

        api_listener.set_nonblocking(true).unwrap();
        mixed_listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                while mixed_listener.accept().is_ok() {}
                if let Ok((mut stream, _)) = api_listener.accept() {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                    let mut buf = vec![0u8; 16384];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("PUT /configs?force=true") {
                        let body = req.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
                        put_shared.lock().unwrap().push(body);
                        let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    } else if first_line.starts_with("GET /configs") {
                        let body = format!("{{\"mixed-port\":{mixed_port},\"tun\":{{\"enable\":false}}}}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    } else {
                        let body = "{}";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            drop(mixed_listener);
        });

        let script = dir.0.join("stand-in.sh");
        fs::write(&script, "#!/bin/sh\nsleep 30\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let mut runtime = ProcessRuntime::new(&dir.0);
        runtime.set_kernel_path(Some(script));
        let yaml1 = format!(
            "mixed-port: {mixed_port}\nmode: rule\nexternal-controller: 127.0.0.1:{api_port}\nsecret: s1\n"
        );
        let endpoint = nodes::controller_from_yaml(&yaml1).unwrap();
        let ready_deadline = Instant::now() + Duration::from_secs(3);
        while !nodes::listeners_ready(&endpoint, Some(mixed_port), false) {
            assert!(Instant::now() < ready_deadline, "test controller must be ready before runtime port selection");
            std::thread::sleep(Duration::from_millis(10));
        }
        runtime.start_or_reload(&yaml1).unwrap();
        let pid_before = runtime.child.as_ref().unwrap().id();

        let yaml2 = format!(
            "mixed-port: {mixed_port}\nmode: global\ngeodata-mode: true\nexternal-controller: 127.0.0.1:9090\nsecret: other\n"
        );
        runtime.start_or_reload(&yaml2).unwrap();
        let pid_after = runtime.child.as_ref().unwrap().id();
        assert_eq!(pid_before, pid_after, "hot reload must keep existing child PID alive");

        let payloads = put_payloads.lock().unwrap().clone();
        assert_eq!(payloads.len(), 1);
        let sent: serde_json::Value = serde_json::from_str(&payloads[0]).unwrap();
        let sent_yaml = sent["payload"].as_str().unwrap();
        assert!(sent_yaml.contains("mode: global"));
        assert!(sent_yaml.contains(&format!("127.0.0.1:{api_port}")));

        runtime.stop();
        stop_server.store(true, Ordering::Relaxed);
        let _ = server.join();
    }

    #[test]
    fn auto_connect_starts_once_clears_guard_when_stable_and_pauses_after_crashed_launch() {
        struct GuardKernel {
            alive: bool,
            fail: bool,
            uptime: u64,
            starts: usize,
        }
        impl KernelLaunch for GuardKernel {
            fn start_or_reload(&mut self, _yaml: &str) -> Result<(), String> {
                self.starts += 1;
                if self.fail {
                    self.alive = false;
                    return Err("端口占用".to_string());
                }
                self.alive = true;
                Ok(())
            }
            fn running(&mut self) -> bool {
                self.alive
            }
            fn kernel_uptime_secs(&mut self) -> Option<u64> {
                self.alive.then_some(self.uptime)
            }
        }

        let dir = temp_dir("auto-connect-guard");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local(
            "chain.yaml",
            "mixed-port: 7890\nmode: rule\nproxies:\n  - {name: front, type: ss}\n  - {name: landing, type: vless, dialer-proxy: front}\nproxy-groups:\n  - {name: manual, type: select, proxies: [landing, front]}\n",
        );
        let mut kernel = GuardKernel { alive: false, fail: false, uptime: 1, starts: 0 };
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        book.enable("p1", &RejectSource, &mut kernel);
        let snap0 = book.snapshot();
        assert_eq!(snap0.node_catalog[0].nodes[0].dialer_proxy.as_deref(), Some("front"));
        // The machine tag is language-neutral; the UI translates it (T8).
        assert!(snap0.node_catalog[0].nodes[0].tags.iter().any(|tag| tag == "chained"));

        // Off by default: launch hook is a no-op.
        assert!(book.auto_connect_on_launch(&mut kernel, &mut proxy, &mut tun, &mut vpn).is_none());

        let mut settings = book.settings.clone();
        settings.auto_connect = true;
        let prev_starts = kernel.starts;
        book.save_settings(settings, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(kernel.starts, prev_starts, "toggling auto_connect must not restart a running kernel");
        book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        kernel.alive = false;

        // Simulated launch 1: auto-connect succeeds, guard stays until uptime >= 8s.
        let launched = book
            .auto_connect_on_launch(&mut kernel, &mut proxy, &mut tun, &mut vpn)
            .expect("auto_connect should run");
        assert!(launched.connected && launched.system_proxy);
        assert!(book.startup_guard_path().exists());

        // Simulated crash BEFORE 8s stabilization: next launch finds the guard, skips
        // auto-connect, removes the guard and clears any lingering system proxy.
        let mut after_crash = ProfileBook::open(&dir.0);
        after_crash.set_platform(ClientPlatform::Desktop);
        let mut fresh_kernel = GuardKernel { alive: false, fail: false, uptime: 0, starts: 0 };
        let paused = after_crash
            .auto_connect_on_launch(&mut fresh_kernel, &mut proxy, &mut tun, &mut vpn)
            .expect("guard should report paused state");
        assert!(!paused.connected);
        assert_eq!(fresh_kernel.starts, 0, "must not spawn kernel after aborted startup");
        assert!(!after_crash.startup_guard_path().exists(), "guard is consumed once");
        assert!(paused.failure.as_deref().unwrap_or_default().contains("暂停自动连接"));
        assert!(proxy.http.is_none());

        // Subsequent normal launch succeeds and clears the guard once uptime >= 8s.
        let recovered = after_crash
            .auto_connect_on_launch(&mut fresh_kernel, &mut proxy, &mut tun, &mut vpn)
            .expect("next launch resumes normally");
        assert!(recovered.connected);
        assert!(after_crash.startup_guard_path().exists());
        fresh_kernel.uptime = STARTUP_STABLE_SECS;
        after_crash.sync_runtime(&mut fresh_kernel);
        assert!(!after_crash.startup_guard_path().exists(), "stable uptime clears guard");

        after_crash.disconnect(&mut fresh_kernel, &mut proxy, &mut tun, &mut vpn);
        fresh_kernel.uptime = 0;
        after_crash.auto_connect_on_launch(&mut fresh_kernel, &mut proxy, &mut tun, &mut vpn).unwrap();
        assert!(after_crash.startup_guard_path().exists());
        after_crash.prepare_exit();
        assert!(!after_crash.startup_guard_path().exists());
        after_crash.release_lingering_proxy(&mut proxy);
        assert!(!after_crash.should_auto_connect(), "a queued launch cannot start during exit");
        let mut after_crash = ProfileBook::open(&dir.0);

        // Cleanly handled start failure clears the guard immediately without looping.
        after_crash.disconnect(&mut fresh_kernel, &mut proxy, &mut tun, &mut vpn);
        fresh_kernel.alive = false;
        fresh_kernel.fail = true;
        let failed = after_crash
            .auto_connect_on_launch(&mut fresh_kernel, &mut proxy, &mut tun, &mut vpn)
            .expect("handled error still returns snapshot");
        assert!(!failed.connected);
        assert!(!after_crash.startup_guard_path().exists());
    }

    #[test]
    fn runtime_crash_recovers_once_then_trips_circuit_breaker_and_releases_proxy() {
        struct CrashKernel {
            alive: bool,
            fail_restart: bool,
            exit: Option<String>,
            starts: usize,
        }
        impl KernelLaunch for CrashKernel {
            fn start_or_reload(&mut self, _yaml: &str) -> Result<(), String> {
                self.starts += 1;
                if self.fail_restart {
                    self.alive = false;
                    return Err("配置语法错误".to_string());
                }
                self.alive = true;
                Ok(())
            }
            fn running(&mut self) -> bool {
                self.alive
            }
            fn take_exit_detail(&mut self) -> Option<String> {
                self.exit.take()
            }
        }

        let dir = temp_dir("crash-breaker");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("a.yaml", &config(7890));
        let mut kernel = CrashKernel { alive: false, fail_restart: false, exit: None, starts: 0 };
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        book.enable("p1", &RejectSource, &mut kernel);
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.connected && proxy.http.is_some());

        // First unexpected crash: silent 1-shot restart keeps connection & proxy alive.
        kernel.alive = false;
        kernel.exit = Some("退出码 2".to_string());
        let healed = book
            .recover_crashed_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn)
            .expect("first crash should self-heal");
        assert!(healed.connected && healed.kernel_running);
        assert!(proxy.http.is_some());

        // Second crash within 60s window: circuit breaker trips, stops restarting, and
        // releases OS system proxy so user traffic is not blackholed.
        let starts_before = kernel.starts;
        kernel.alive = false;
        kernel.exit = Some("退出码 2".to_string());
        let tripped = book
            .recover_crashed_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn)
            .expect("second crash trips circuit breaker");
        assert_eq!(kernel.starts, starts_before, "circuit breaker must not restart again");
        assert!(!tripped.connected);
        assert!(!tripped.system_proxy);
        assert!(proxy.http.is_none(), "system proxy must be cleared on repeated crash");
        assert!(tripped.failure.as_deref().unwrap_or_default().contains("连续异常退出"));
        assert!(
            tripped.logs.iter().any(|line| line.level == "error" && line.message.contains("连续异常退出")),
            "circuit breaker failure must also be written to the logs view"
        );
    }

    #[test]
    fn android_runtime_crash_recovers_once_then_trips_circuit_breaker_and_logs_error() {
        struct AndroidCrashKernel {
            alive: bool,
            exit: Option<String>,
            starts: usize,
            last_yaml: String,
        }
        impl KernelLaunch for AndroidCrashKernel {
            fn start_or_reload(&mut self, yaml: &str) -> Result<(), String> {
                self.starts += 1;
                self.last_yaml = yaml.to_string();
                self.alive = true;
                Ok(())
            }
            fn running(&mut self) -> bool {
                self.alive
            }
            fn take_exit_detail(&mut self) -> Option<String> {
                self.exit.take()
            }
        }

        let dir = temp_dir("android-crash-breaker");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.add_local("a.yaml", &config(7890));
        let mut kernel = AndroidCrashKernel { alive: false, exit: None, starts: 0, last_yaml: String::new() };
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn { grant: true, ..MemoryVpn::default() };
        book.enable("p1", &RejectSource, &mut kernel);
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.connected && connected.vpn && vpn.open);

        // First unexpected exit on Android: silently re-establishes VPN and respawns once.
        let establishes_before = vpn.establish_calls;
        kernel.alive = false;
        kernel.exit = Some("signal: 9".to_string());
        let healed = book
            .recover_crashed_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn)
            .expect("first Android crash should self-heal");
        assert!(healed.connected && healed.vpn && healed.kernel_running);
        assert_eq!(vpn.establish_calls, establishes_before + 1);
        assert!(healed.logs.iter().any(|line| line.message.contains("已自动恢复运行")));

        // Second crash within 60s window: stops restarting, closes VPN, and logs error.
        let starts_before = kernel.starts;
        kernel.alive = false;
        kernel.exit = Some("signal: 9".to_string());
        let tripped = book
            .recover_crashed_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn)
            .expect("second Android crash trips circuit breaker");
        assert_eq!(kernel.starts, starts_before);
        assert!(!tripped.connected && !tripped.vpn && !vpn.open);
        assert!(tripped.failure.as_deref().unwrap_or_default().contains("断开 VPN"));
        assert!(
            tripped.logs.iter().any(|line| line.level == "error" && line.message.contains("断开 VPN")),
            "Android crash teardown must be recorded in logs"
        );
    }

    #[test]
    fn android_save_settings_restarts_vpn_kernel_when_allow_lan_changes_while_connected() {
        let dir = temp_dir("android-save-allow-lan");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.add_local("a.yaml", "mixed-port: 7890\nallow-lan: false\nbind-address: 127.0.0.1\nmode: rule\n");
        let mut kernel = RestartKernel::default();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn { grant: true, ..MemoryVpn::default() };
        book.enable("p1", &RejectSource, &mut kernel);
        assert!(book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn).vpn);

        let launches_before = kernel.launches.len();
        let establishes_before = vpn.establish_calls;
        let mut next = book.snapshot().settings;
        next.allow_lan = Some(true);
        let saved = book.save_settings(next, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(saved.connected && saved.vpn && vpn.open);
        assert_eq!(vpn.establish_calls, establishes_before + 1);
        assert_eq!(kernel.launches.len(), launches_before + 1);
        let (yaml, forced) = kernel.launches.last().unwrap();
        assert!(*forced);
        let parsed: Value = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(parsed.get("allow-lan").and_then(Value::as_bool), Some(true));
        assert_eq!(parsed["bind-address"].as_str(), Some("*"));
        assert_eq!(parsed["tun"].get("enable").and_then(Value::as_bool), Some(true));
    }

    #[test]
    fn android_rust_inbound_settings_keep_the_vpn_and_restore_rejected_saves() {
        let dir = temp_dir("android-live-allow-lan");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.engine = Engine::Rust;
        book.add_local("a.yaml", "mixed-port: 7890\nrules: ['DOMAIN,example.org,REJECT', 'MATCH,DIRECT']\n");
        let mut kernel = RestartKernel::default();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn { grant: true, ..MemoryVpn::default() };
        book.enable("p1", &RejectSource, &mut kernel);
        assert!(book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn).vpn);
        book.disabled_rules.insert(book.active_config_rules()[0].key.clone());
        let original = book.effective_config().unwrap();
        // An edit awaiting activation must not change the running rules.
        book.profiles[0].content = book.profiles[0].content.replace("MATCH,DIRECT", "MATCH,REJECT");

        let launches = kernel.launches.len();
        let establishes = vpn.establish_calls;
        let fd = kernel.tun_fd();
        assert!(fd.is_some());
        let on = KernelSettings {
            allow_lan: Some(true),
            mixed_port: Some(7891),
            lan_auth: vec!["user:pass".into()],
            lan_allowed_ips: vec!["192.168.1.0/24".into()],
            ..book.settings.clone()
        };
        let off = book.settings.clone();

        kernel.patch_error = Some(nodes::ConfigRequestError::Rejected("address in use".into()));
        let rejected = book.save_settings(on.clone(), &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(rejected.input_error.as_deref(), Some("address in use"));
        assert_eq!(rejected.settings.allow_lan, None);
        assert_eq!(book.effective_config().unwrap(), original);
        assert_eq!(kernel.patches.len(), 1);
        assert_eq!(ProfileBook::open(&dir.0).settings.allow_lan, None);

        book.fail_next_save(1);
        let failed = book.save_settings(on.clone(), &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(failed.input_error.is_some());
        assert_eq!(kernel.patches.len(), 3);
        assert_eq!(kernel.patches[2], (serde_json::json!({
            "allow-lan": false, "bind-address": "*", "mixed-port": 7890,
            "authentication": [], "skip-auth-prefixes": [], "lan-allowed-ips": ["0.0.0.0/0", "::/0"],
        }), original.clone()));
        assert_eq!(book.effective_config().unwrap(), original);
        assert_eq!(ProfileBook::open(&dir.0).settings.allow_lan, None);

        kernel.patch_error = Some(nodes::ConfigRequestError::Unconfirmed("response lost".into()));
        let uncertain = book.save_settings(on.clone(), &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(uncertain.input_error.as_deref(), Some("response lost"));
        assert_eq!(kernel.patches.len(), 5);
        assert_eq!(kernel.patches[4], kernel.patches[2]);

        let saved = book.save_settings(on, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(saved.connected && saved.vpn && vpn.open);
        assert!(saved.input_error.is_none());
        let patch = kernel.patches.last().unwrap();
        assert_eq!(patch.0, serde_json::json!({
            "allow-lan": true, "bind-address": "*", "mixed-port": 7891,
            "authentication": ["user:pass"], "skip-auth-prefixes": LOOPBACK_RANGES,
            "lan-allowed-ips": ["192.168.1.0/24", "127.0.0.1/8", "::1/128"],
        }));
        assert_eq!(saved.mixed_port, Some(7891));
        assert_eq!(book.effective_config().unwrap(), patch.1);
        let yaml: Value = serde_yaml::from_str(&patch.1).unwrap();
        assert!(yaml.get("tun").is_none());
        assert_eq!(yaml["rules"].as_sequence().unwrap(), &[Value::String("MATCH,DIRECT".into())]);
        assert_eq!(ProfileBook::open(&dir.0).settings.allow_lan, Some(true));

        let saved = book.save_settings(off, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(saved.connected && saved.vpn && vpn.open);
        assert_eq!(saved.mixed_port, Some(7890));
        assert_eq!(book.effective_config().unwrap(), original);
        assert_eq!(kernel.patches.last(), Some(&kernel.patches[2]));
        assert_eq!(kernel.tun_fd(), fd);
        assert_eq!(kernel.launches.len(), launches);
        assert_eq!(vpn.establish_calls, establishes);
    }

    #[test]
    fn stored_proxy_counts_survive_refresh_and_load_from_legacy_files() {
        let dir = temp_dir("proxy-count");
        let mut book = ProfileBook::open(&dir.0);
        book.add_subscription("https://example.com/test");
        let request = book.prepare_refresh("p1").unwrap();
        let content = "mixed-port: 7890\nproxies: [{name: n1}, {name: n2}]";
        let data = FetchedSubscription { content: content.into(), userinfo: None }.into_profile("").unwrap();
        book.finish_refresh(&request, Ok(data), &mut FakeKernel { running: None, fail: false, calls: 0 });
        let path = dir.0.join("profiles.json");
        let mut disk: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(disk["profiles"][0]["proxy_count"], 2);
        assert_eq!(ProfileBook::open(&dir.0).profiles[0].proxy_count, 2);
        disk["profiles"][0].as_object_mut().unwrap().remove("proxy_count");
        fs::write(path, serde_json::to_vec(&disk).unwrap()).unwrap();
        assert_eq!(ProfileBook::open(&dir.0).profiles[0].proxy_count, 2);
    }

    #[test]
    fn rejected_live_refresh_preserves_the_last_working_subscription_on_disk() {
        let dir = temp_dir("refresh-rejected");
        let mut book = ProfileBook::open(&dir.0);
        let url = "https://example.com/sub";
        book.add_subscription(url);
        let mut source = MapSource { items: HashMap::new() };
        source.items.insert(url.into(), Ok(FetchedSubscription { content: config(7890), userinfo: None }));
        let mut kernel = node_kernel();
        book.enable("p1", &source, &mut kernel);
        let original = book.profile_content("p1").unwrap();
        let last_success = book.profiles[0].last_success_ms;
        source.items.insert(url.into(), Ok(FetchedSubscription { content: config(7891), userinfo: None }));
        struct RejectReload { alive: bool, stop_on_reload: bool }
        impl KernelLaunch for RejectReload {
            fn running(&mut self) -> bool { self.alive }
            fn start_or_reload(&mut self, _: &str) -> Result<(), String> {
                self.alive = !self.stop_on_reload;
                Err("kernel rejected reload".into())
            }
        }
        let mut reject = RejectReload { alive: true, stop_on_reload: false };
        let failed = book.refresh_profile("p1", &source, &mut reject);
        assert!(failed.profiles[0].failure.is_some());
        assert_eq!(failed.profiles[0].last_success_ms, last_success);
        assert_eq!(ProfileBook::open(&dir.0).profile_content("p1"), Some(original));
        assert!(book.pending_release.is_none());

        reject.stop_on_reload = true;
        book.refresh_profile("p1", &source, &mut reject);
        assert!(book.pending_release.is_some(), "a dead listener must release its traffic takeover");
    }

    #[test]
    fn android_active_subscription_refresh_reloads_rule_urls_with_the_live_vpn() {
        #[derive(Default)]
        struct RefreshKernel {
            running: bool,
            fd: Option<i32>,
            launches: usize,
            reloaded: Vec<String>,
            reject_reload: bool,
        }

        impl KernelLaunch for RefreshKernel {
            fn start_or_reload(&mut self, _: &str) -> Result<(), String> {
                self.running = true;
                self.launches += 1;
                Ok(())
            }

            fn running(&mut self) -> bool { self.running }
            fn set_tun_fd(&mut self, fd: Option<i32>) { self.fd = fd; }
            fn tun_fd(&self) -> Option<i32> { self.fd }

            fn reload_config(&mut self, yaml: &str) -> Result<(), String> {
                if self.reject_reload {
                    return Err("kernel rejected reload".into());
                }
                self.reloaded.push(yaml.to_string());
                Ok(())
            }
        }

        let source_url = "https://example.com/sub";
        let old_url = "https://example.com/old.yaml";
        let new_url = "https://example.com/new.mrs";
        let subscription = |url, format| Ok(FetchedSubscription {
            content: format!("mixed-port: 7890\nrule-providers:\n  media:\n    type: http\n    behavior: domain\n    format: {format}\n    url: {url}\nrules: [\"RULE-SET,media,DIRECT\"]\n"),
            userinfo: None,
        });

        for engine in [Engine::Mihomo, Engine::Rust] {
            let dir = temp_dir(engine.as_str());
            let mut book = ProfileBook::open(&dir.0);
            book.set_platform(ClientPlatform::Android);
            book.engine = engine;
            book.add_subscription(source_url);
            let mut source = MapSource { items: HashMap::from([(source_url.into(), subscription(old_url, "yaml"))]) };
            let mut kernel = RefreshKernel::default();
            let mut proxy = MemoryProxy::default();
            let mut tun = MemoryTun::default();
            let mut vpn = MemoryVpn { grant: true, ..MemoryVpn::default() };
            book.enable("p1", &source, &mut kernel);
            assert!(book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn).vpn);
            let launches = kernel.launches;
            let establishes = vpn.establish_calls;

            source.items.insert(source_url.into(), subscription(new_url, "mrs"));
            let refreshed = book.refresh_profile("p1", &source, &mut kernel);
            assert!(refreshed.connected && refreshed.vpn && vpn.open);
            assert!(refreshed.profiles[0].failure.is_none());
            assert_eq!(kernel.launches, launches);
            assert_eq!(vpn.establish_calls, establishes);
            assert_eq!(kernel.reloaded.len(), 1);
            let yaml: Value = serde_yaml::from_str(&kernel.reloaded[0]).unwrap();
            assert_eq!(yaml["rule-providers"]["media"]["url"].as_str(), Some(new_url));
            assert_eq!(yaml["rule-providers"]["media"]["format"].as_str(), Some("mrs"));
            if engine == Engine::Rust {
                assert_eq!(kernel.fd, Some(1));
                assert!(yaml.get("tun").is_none());
            } else {
                assert_eq!(yaml["tun"]["enable"].as_bool(), Some(true));
                assert_eq!(yaml["tun"]["file-descriptor"].as_i64(), Some(1));
            }

            source.items.insert(source_url.into(), subscription(old_url, "yaml"));
            kernel.reject_reload = true;
            let failed = book.refresh_profile("p1", &source, &mut kernel);
            assert!(failed.connected && failed.vpn);
            assert!(failed.profiles[0].failure.is_some());
            assert_eq!(book.effective_config().unwrap(), kernel.reloaded[0]);
            assert!(ProfileBook::open(&dir.0).profile_content("p1").unwrap().contains(new_url));
        }
    }

    #[test]
    fn concurrent_refreshes_discard_results_after_edits_or_newer_requests() {
        let dir = temp_dir("split-refresh");
        let mut book = ProfileBook::open(&dir.0);
        book.add_subscription("https://a.example/sub");
        book.add_subscription("https://b.example/sub");
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };

        let first = book.prepare_refresh("p1").unwrap();
        let old_url = book.prepare_refresh("p2").unwrap();
        assert_eq!(first.source, "https://a.example/sub");
        assert!(first.user_agent.is_empty());

        book.set_profile_source("p2", "https://new-b.example/sub");
        book.finish_refresh(&old_url, Err("obsolete".into()), &mut kernel);
        assert!(book.profiles[1].updated_ms.is_none());

        let current = book.prepare_refresh("p1").unwrap();
        let data = FetchedSubscription {
            content: "mixed-port: 7890\nproxies:\n  - {name: hk, type: ss}\n".into(),
            userinfo: None,
        }.into_profile("").unwrap();
        book.finish_refresh(&current, Ok(data), &mut kernel);
        book.finish_refresh(&first, Err("late response".into()), &mut kernel);
        assert_eq!(book.profiles[0].proxy_count, 1);
        assert!(book.profiles[0].failure.is_none());

        let changed = book.prepare_refresh("p1").unwrap();
        book.settings.subscription_user_agent = "new-client".into();
        book.finish_refresh(&changed, Err("obsolete UA".into()), &mut kernel);
        assert!(book.profiles[0].failure.is_none());

        let edited = book.prepare_refresh("p1").unwrap();
        book.save_profile_content("p1", &config(7899), &mut kernel);
        book.finish_refresh(&edited, Err("obsolete content".into()), &mut kernel);
        assert!(book.profiles[0].failure.is_none());

        let current_b = book.prepare_refresh("p2").unwrap();
        book.finish_refresh(&current_b, Err("timeout".into()), &mut kernel);
        assert_eq!(book.profiles[1].failure.as_deref(), Some("timeout"));
    }

    #[test]
    fn closing_a_connection_set_reports_failures_and_offline_kernels() {
        use std::io::{BufRead, BufReader as Lines, Write};
        struct ControllerKernel(Option<ControllerEndpoint>);
        impl KernelLaunch for ControllerKernel {
            fn start_or_reload(&mut self, _config_yaml: &str) -> Result<(), String> { Ok(()) }
            fn running(&mut self) -> bool { self.0.is_some() }
            fn controller(&mut self) -> Option<ControllerEndpoint> { self.0.clone() }
        }
        let dir = temp_dir("close-connection-set");
        let mut book = ProfileBook::open(&dir.0);

        let offline = book.close_connection_set(Some(&["a".to_string()]), &mut ControllerKernel(None));
        assert_eq!(offline.notice.as_deref(), Some(KERNEL_DOWN));

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut lines = Vec::new();
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = Lines::new(stream.try_clone().unwrap());
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() { break; }
                }
                let code = if first.contains("/connections/kept ") { 500 } else { 204 };
                write!(stream, "HTTP/1.1 {code} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                lines.push(first);
            }
            lines
        });
        let mut kernel = ControllerKernel(Some(ControllerEndpoint { host: "127.0.0.1".into(), port, secret: String::new() }));
        let partial = book.close_connection_set(Some(&["closed".to_string(), "kept".to_string()]), &mut kernel);
        assert_eq!(partial.notice.as_deref(), Some("1 条连接没有关闭"));
        // A later successful close clears the earlier failure count.
        let cleared = book.close_connection_set(Some(&["closed".to_string()]), &mut kernel);
        assert_eq!(cleared.notice, None);
        let lines = server.join().unwrap();
        assert_eq!(lines.len(), 3);
        assert!(lines.iter().all(|line| line.starts_with("DELETE /connections/")));

        let capability: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/default.json")).unwrap();
        let permissions = capability["permissions"].as_array().unwrap();
        for permission in ["allow-close-connections", "allow-dns-query"] {
            assert!(permissions.iter().any(|item| item.as_str() == Some(permission)), "{permission}");
        }
    }

    /// Test kernel that records the selected engine and can refuse a config.
    struct EngineKernel {
        engine: Engine,
        alive: bool,
        launched: Option<Engine>,
        last: String,
        starts: u32,
        stops: u32,
        refuse: Option<String>,
        fail_engine: Option<Engine>,
        tun_fd: Option<i32>,
        last_force: bool,
    }

    impl EngineKernel {
        fn new() -> Self {
            Self {
                engine: Engine::Mihomo,
                alive: false,
                launched: None,
                last: String::new(),
                starts: 0,
                stops: 0,
                refuse: None,
                fail_engine: None,
                tun_fd: None,
                last_force: false,
            }
        }
    }

    impl KernelLaunch for EngineKernel {
        fn start_or_reload(&mut self, config_yaml: &str) -> Result<(), String> {
            self.starts += 1;
            if self.fail_engine == Some(self.engine) {
                self.alive = false;
                return Err("目标内核启动失败".to_string());
            }
            self.last = config_yaml.to_string();
            self.alive = true;
            self.launched = Some(self.engine);
            Ok(())
        }

        fn start_or_reload_with(&mut self, config_yaml: &str, force: bool) -> Result<(), String> {
            self.last_force = force;
            self.start_or_reload(config_yaml)
        }

        fn running(&mut self) -> bool {
            self.alive
        }

        fn engine(&self) -> Engine {
            self.engine
        }

        fn set_engine(&mut self, engine: Engine) {
            self.engine = engine;
        }

        fn set_tun_fd(&mut self, fd: Option<i32>) {
            self.tun_fd = fd;
        }

        fn tun_fd(&self) -> Option<i32> {
            self.tun_fd
        }

        fn identity(&self) -> Option<EngineIdentity> {
            self.launched.map(|engine| EngineIdentity {
                engine,
                version: Some("test".to_string()),
                instance: Some(format!("instance-{}", engine.as_str())),
            })
        }

        fn stop_kernel(&mut self) {
            self.stops += 1;
            self.alive = false;
            self.launched = None;
        }

        fn validate_config(&mut self, _config_yaml: &str) -> Result<(), String> {
            match &self.refuse {
                Some(message) => Err(message.clone()),
                None => Ok(()),
            }
        }
    }

    #[test]
    fn legacy_profile_book_without_an_engine_stays_on_mihomo() {
        let dir = temp_dir("engine-legacy");
        fs::write(dir.0.join("profiles.json"), br#"{"next_id":1,"profiles":[]}"#).unwrap();
        let book = ProfileBook::open(&dir.0);
        assert_eq!(book.engine(), Engine::Mihomo);
    }

    #[test]
    fn engine_selection_is_persisted_and_used_by_the_next_connection() {
        let dir = temp_dir("engine-select");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("direct.yaml", "mixed-port: 7890\nmode: rule\nrules:\n  - MATCH,DIRECT\n");
        let mut kernel = EngineKernel::new();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let snapshot = book
            .switch_engine(Engine::Rust, &mut kernel, &mut proxy, &mut tun, &mut vpn)
            .unwrap();
        assert_eq!(snapshot.engine, "rust");
        assert_eq!(kernel.engine(), Engine::Rust);
        // Nothing ran, so no connection was fabricated.
        assert!(!snapshot.connected);
        assert!(!kernel.alive);
        assert_eq!(ProfileBook::open(&dir.0).engine(), Engine::Rust);

        book.enable("p1", &RejectSource, &mut kernel);
        book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(kernel.alive);
        assert_eq!(book.snapshot().running_engine.as_deref(), Some("rust"));
        assert!(nodes::controller_from_yaml(&kernel.last).is_some());
    }

    #[test]
    fn a_target_that_rejects_the_config_leaves_the_live_session_untouched() {
        let dir = temp_dir("engine-refuse");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("direct.yaml", "mixed-port: 7890\nmode: rule\nrules:\n  - MATCH,DIRECT\n");
        let mut kernel = EngineKernel::new();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        book.enable("p1", &RejectSource, &mut kernel);
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.system_proxy);
        let starts = kernel.starts;

        kernel.refuse = Some("[unsupported] proxy-groups".to_string());
        let error = book
            .switch_engine(Engine::Rust, &mut kernel, &mut proxy, &mut tun, &mut vpn)
            .unwrap_err();
        assert!(error.contains("未接受当前配置"), "{error}");
        assert_eq!(kernel.starts, starts, "the running instance must not be restarted");
        assert_eq!(book.engine(), Engine::Mihomo);
        assert_eq!(kernel.engine(), Engine::Mihomo);
        assert!(kernel.alive);
        let snapshot = book.snapshot();
        assert!(snapshot.connected);
        assert_eq!(snapshot.running_engine.as_deref(), Some("mihomo"));
        assert!(proxy.http.is_some(), "system proxy must still be ours");
    }

    #[test]
    fn a_failed_target_launch_restores_the_previous_engine_session() {
        let dir = temp_dir("engine-restore");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("direct.yaml", "mixed-port: 7890\nmode: rule\nrules:\n  - MATCH,DIRECT\n");
        let mut kernel = EngineKernel::new();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        book.enable("p1", &RejectSource, &mut kernel);
        book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        kernel.fail_engine = Some(Engine::Rust);

        let error = book
            .switch_engine(Engine::Rust, &mut kernel, &mut proxy, &mut tun, &mut vpn)
            .unwrap_err();
        assert!(error.contains("已恢复Mihomo"), "{error}");
        assert_eq!(book.engine(), Engine::Mihomo);
        assert_eq!(kernel.engine(), Engine::Mihomo);
        assert_eq!(kernel.launched, Some(Engine::Mihomo));
        let snapshot = book.snapshot();
        assert!(snapshot.connected);
        assert_eq!(snapshot.running_engine.as_deref(), Some("mihomo"));
        assert!(proxy.http.is_some());
        assert!(snapshot.failure.as_deref().is_some_and(|message| message.contains("已恢复")));
    }


    #[test]
    fn the_native_kernel_never_receives_the_launcher_tun_block() {
        let yaml = "mixed-port: 7890\ntun:\n  auto-route: true\n  mtu: 1500\n";
        // The Rust engine always strips tun, including a user-written block:
        // its device route is the launcher's (iOS Packet Tunnel / Android
        // VpnService fd), so an enabled block must not reach the config loader.
        let stripped = strip_tun(yaml).unwrap();
        assert!(!stripped.contains("tun:"), "{stripped}");
        assert!(stripped.contains("mixed-port"));
        // The conditional helper remains for callers that want to preserve a
        // user block explicitly.
        assert!(strip_launcher_tun(yaml, true).unwrap().contains("tun:"));
        assert!(config_has_tun(yaml));
        assert!(!config_has_tun("mixed-port: 7890\n"));
    }

    #[test]
    fn desktop_rust_keeps_the_tun_block_and_follows_the_launcher_switch() {
        let dir = temp_dir("engine-desktop-tun");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local(
            "tun.yaml",
            "mixed-port: 7890\ntun:\n  enable: false\n  stack: gvisor\n  device: utun9\nmode: rule\nrules:\n  - MATCH,DIRECT\n",
        );
        let mut kernel = EngineKernel::new();
        book.enable("p1", &RejectSource, &mut kernel);
        let (on, _) = match book.kernel_yaml_for(Engine::Rust, true, None) {
            Ok(value) => value,
            Err(StartError::Idle(message) | StartError::Failed(message)) => panic!("{message}"),
        };
        let value: Value = serde_yaml::from_str(&on).unwrap();
        assert_eq!(value["tun"]["enable"].as_bool(), Some(true), "{on}");
        assert_eq!(value["tun"]["stack"].as_str(), Some("gvisor"), "{on}");
        assert_eq!(value["tun"]["device"].as_str(), Some("utun9"), "{on}");
        assert!(yaml_tun_enabled(&on));
        // Not stripped when the launcher asks for TUN off either; the switch is
        // written as `enable: false` so the running process cannot keep it on.
        let (off, _) = match book.kernel_yaml_for(Engine::Rust, false, None) {
            Ok(value) => value,
            Err(StartError::Idle(message) | StartError::Failed(message)) => panic!("{message}"),
        };
        assert!(off.contains("tun:"), "{off}");
        assert!(!yaml_tun_enabled(&off));
    }

    #[test]
    fn android_rust_still_strips_the_tun_block_for_the_vpn_fd() {
        let dir = temp_dir("engine-android-tun-strip");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.add_local(
            "tun.yaml",
            "mixed-port: 7890\ntun:\n  enable: true\nmode: rule\nrules:\n  - MATCH,DIRECT\n",
        );
        let mut kernel = EngineKernel::new();
        book.enable("p1", &RejectSource, &mut kernel);
        let (yaml, _) = match book.kernel_yaml_for(Engine::Rust, true, None) {
            Ok(value) => value,
            Err(StartError::Idle(message) | StartError::Failed(message)) => panic!("{message}"),
        };
        assert!(!yaml.contains("tun:"), "{yaml}");
        let value: Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(value["find-process-mode"].as_str(), Some("always"));
    }

    #[test]
    fn android_rust_keeps_fake_ip_mappings_by_default_and_honors_explicit_opt_out() {
        let dir = temp_dir("android-fake-ip-persistence");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        let yaml = "mixed-port: 7890\ndns: {enable: true, enhanced-mode: fake-ip}\n";
        for (profile, expected) in [("", true), ("profile: {store-fake-ip: false}\n", false)] {
            let staged = book.stage_tun(Engine::Rust, &format!("{yaml}{profile}"), true, None, "profile-test").unwrap();
            let value: Value = serde_yaml::from_str(&staged).unwrap();
            assert_eq!(value["profile"]["store-fake-ip"].as_bool(), Some(expected));
        }
    }

    #[test]
    fn runtime_profile_identity_overrides_imported_markers_and_tracks_the_prospective_profile() {
        let dir = temp_dir("smart-stable-profile");
        let mut book = ProfileBook::open(&dir.0);
        let yaml = "mixed-port: 7890\nprofile: {x-billow-profile-id: foreign, x-billow-profile-name: foreign, store-selected: false}\n";
        let first = book.add_local("订阅甲", &config(7890)).profiles[0].id.clone();
        let second = book.add_local("订阅乙", &config(7891)).profiles[1].id.clone();
        book.active_id = Some(first.clone());
        for platform in [ClientPlatform::Desktop, ClientPlatform::Android, ClientPlatform::Ios, ClientPlatform::MacPacketTunnel] {
            book.set_platform(platform);
            for (id, name) in [
                (first.as_str(), Some("订阅甲")),
                (second.as_str(), Some("订阅乙")),
                (CUSTOM_PROFILE_ID, Some(CUSTOM_PROFILE_NAME)),
                ("missing", None),
            ] {
                let staged = book.stage_tun(Engine::Rust, yaml, false, None, id).unwrap();
                let profile = &serde_yaml::from_str::<Value>(&staged).unwrap()["profile"];
                assert_eq!(profile["x-billow-profile-id"].as_str(), Some(id));
                assert_eq!(profile["x-billow-profile-name"].as_str(), name);
                assert_eq!(profile["store-selected"].as_bool(), Some(false));
            }
        }
    }

    #[test]
    fn rust_process_lookup_default_preserves_explicit_modes() {
        let dir = temp_dir("engine-process-mode");
        let mut book = ProfileBook::open(&dir.0);
        for platform in [ClientPlatform::Desktop, ClientPlatform::Android, ClientPlatform::MacPacketTunnel] {
            book.set_platform(platform);
            for engine in [Engine::Rust, Engine::Mihomo] {
                for mode in [None, Some("strict"), Some("off")] {
                    let mut yaml = "mixed-port: 7890\n".to_string();
                    if let Some(mode) = mode {
                        yaml.push_str(&format!("find-process-mode: {mode}\n"));
                    }
                    let yaml = book.stage_tun(engine, &yaml, false, None, "profile-test").unwrap();
                    let value: Value = serde_yaml::from_str(&yaml).unwrap();
                    let default = engine == Engine::Rust
                        && match platform {
                            ClientPlatform::Android => true,
                            ClientPlatform::Desktop => cfg!(any(windows, target_os = "macos")),
                            _ => false,
                        };
                    assert_eq!(
                        value["find-process-mode"].as_str(),
                        mode.or(default.then_some("always"))
                    );
                }
            }
        }
    }

    #[test]
    fn android_rust_connect_passes_the_vpn_fd_to_the_launcher_not_yaml() {
        let dir = temp_dir("engine-android-fd");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.add_local(
            "direct.yaml",
            "mixed-port: 7890\ntun:\n  enable: true\nmode: rule\nrules:\n  - MATCH,DIRECT\n",
        );
        let mut kernel = EngineKernel::new();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn { grant: true, ..MemoryVpn::default() };
        book.enable("p1", &RejectSource, &mut kernel);
        book.switch_engine(Engine::Rust, &mut kernel, &mut proxy, &mut tun, &mut vpn)
            .unwrap();
        let snapshot = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(snapshot.connected && snapshot.vpn, "{snapshot:?}");
        assert!(vpn.last_capture_ipv6);
        assert_eq!(
            kernel.tun_fd,
            Some(1),
            "the VpnService fd is a launch argument for the Rust engine"
        );
        assert!(
            kernel.last_force,
            "a fresh VpnService fd always respawns the Rust process"
        );
        let yaml: Value = serde_yaml::from_str(&kernel.last).unwrap();
        assert!(yaml.get("tun").is_none(), "{}", kernel.last);
        assert!(yaml.get("file-descriptor").is_none(), "{}", kernel.last);
    }

    #[test]
    fn android_rust_noop_app_rule_saves_keep_the_child_and_tunnel() {
        let dir = temp_dir("android-noop-app-rules");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.add_local("a.yaml", "mixed-port: 7890\nmode: rule\nrules:\n  - MATCH,DIRECT\n");
        let mut kernel = EngineKernel::new();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn { grant: true, ..MemoryVpn::default() };
        book.enable("p1", &RejectSource, &mut kernel);
        book.switch_engine(Engine::Rust, &mut kernel, &mut proxy, &mut tun, &mut vpn)
            .unwrap();
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.vpn && connected.connected, "{connected:?}");
        assert!(kernel.alive);
        let (stops, starts, establishes) = (kernel.stops, kernel.starts, vpn.establish_calls);

        // An empty allowlist degrades to "bypass nothing", which is the same
        // filter as an empty exclusion list. Switching between the two modes
        // changes nothing, so the running Rust child and the live tunnel stay.
        let include = book.set_app_rules("include", &[], &mut kernel, &mut vpn);
        assert!(include.vpn && include.connected, "{include:?}");
        assert_eq!(include.app_mode, "include");
        assert!(kernel.alive, "a no-op save must not kill the child");
        assert!(vpn.open);
        assert_eq!(kernel.tun_fd, Some(1), "the child still reads the same fd");
        assert_eq!(
            (kernel.stops, kernel.starts, vpn.establish_calls),
            (stops, starts, establishes)
        );

        let exclude = book.set_app_rules("exclude", &[], &mut kernel, &mut vpn);
        assert!(exclude.vpn && exclude.connected, "{exclude:?}");
        assert_eq!(exclude.app_mode, "exclude");
        assert!(kernel.alive && vpn.open);
        assert_eq!(kernel.tun_fd, Some(1));
        assert_eq!(
            (kernel.stops, kernel.starts, vpn.establish_calls),
            (stops, starts, establishes)
        );

        // Saving an unchanged non-empty allowlist is likewise a no-op.
        book.set_app_rules("include", &["com.a".to_string()], &mut kernel, &mut vpn);
        let (stops, starts, establishes) = (kernel.stops, kernel.starts, vpn.establish_calls);
        let again = book.set_app_rules("include", &["com.a".to_string()], &mut kernel, &mut vpn);
        assert!(again.vpn && again.connected);
        assert!(kernel.alive && vpn.open);
        assert_eq!(
            (kernel.stops, kernel.starts, vpn.establish_calls),
            (stops, starts, establishes)
        );
        // A blank package is not a change either.
        let blank = book.include_package("  ", &mut kernel, &mut vpn);
        assert!(blank.vpn && blank.connected);
        assert!(kernel.alive);
        assert_eq!(
            (kernel.stops, kernel.starts, vpn.establish_calls),
            (stops, starts, establishes)
        );
    }

    #[test]
    fn android_rust_repeated_package_changes_keep_the_child_and_tunnel() {
        let dir = temp_dir("android-idempotent-package");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.add_local("a.yaml", "mixed-port: 7890\nmode: rule\nrules:\n  - MATCH,DIRECT\n");
        let mut kernel = EngineKernel::new();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn { grant: true, ..MemoryVpn::default() };
        book.enable("p1", &RejectSource, &mut kernel);
        book.switch_engine(Engine::Rust, &mut kernel, &mut proxy, &mut tun, &mut vpn)
            .unwrap();
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.vpn && connected.connected, "{connected:?}");
        // Make the exclusion list current (this one is a real change).
        book.set_app_rules("exclude", &["com.bank".to_string()], &mut kernel, &mut vpn);
        assert!(kernel.alive);
        let (stops, starts, establishes) = (kernel.stops, kernel.starts, vpn.establish_calls);

        // The same package again, and a package that is not excluded, change
        // nothing: the live tunnel and the Android Rust child must survive.
        let repeated = book.exclude_package("com.bank", &mut kernel, &mut vpn);
        assert!(repeated.vpn && repeated.connected, "{repeated:?}");
        assert!(kernel.alive && vpn.open);
        assert_eq!(kernel.tun_fd, Some(1), "the child still reads the same fd");
        assert_eq!(
            (kernel.stops, kernel.starts, vpn.establish_calls),
            (stops, starts, establishes),
            "a no-op exclude must not stop the child or rebuild the fd"
        );

        let absent = book.include_package("com.absent", &mut kernel, &mut vpn);
        assert!(absent.vpn && absent.connected, "{absent:?}");
        assert!(kernel.alive && vpn.open);
        assert_eq!(kernel.tun_fd, Some(1));
        assert_eq!(
            (kernel.stops, kernel.starts, vpn.establish_calls),
            (stops, starts, establishes),
            "including a package that was not excluded is a no-op"
        );
    }

    #[cfg(unix)]
    #[test]
    fn only_live_descriptors_pass_the_android_tun_fd_check() {
        use std::os::unix::io::AsRawFd;
        assert!(!descriptor_is_open(-1));
        // A number above the open-file limit is never a live descriptor.
        assert!(!descriptor_is_open(i32::MAX));
        let dir = temp_dir("android-tun-fd-check");
        let path = dir.0.join("probe");
        fs::write(&path, b"ok").unwrap();
        let file = fs::File::open(&path).unwrap();
        assert!(
            descriptor_is_open(file.as_raw_fd()),
            "an open file descriptor must be passed to the child"
        );
    }

    #[test]
    fn stale_tun_fd_is_dropped_from_the_launch_arguments() {
        // A live descriptor keeps its number on the command line.
        assert_eq!(
            live_tun_fd_argument(7, |_| true).as_deref(),
            Some("7"),
            "the launch must pass the live fd as --tun-fd 7"
        );
        // A closed/revoked descriptor is not passed at all; the runtime clears
        // its own copy in `launch`, and this is the value that would have been
        // handed to the child.
        assert_eq!(live_tun_fd_argument(7, |_| false), None);
        // The real probe also rejects negative numbers.
        assert_eq!(live_tun_fd_argument(-1, descriptor_is_open), None);
    }

    #[test]
    fn android_rust_changed_app_rules_stop_the_child_before_the_new_fd_is_established() {
        use std::sync::{Arc, Mutex};

        struct LogKernel {
            log: Arc<Mutex<Vec<&'static str>>>,
            alive: bool,
            fd: Option<i32>,
        }
        impl KernelLaunch for LogKernel {
            fn start_or_reload(&mut self, _config_yaml: &str) -> Result<(), String> {
                self.log.lock().unwrap().push("start");
                self.alive = true;
                Ok(())
            }
            fn running(&mut self) -> bool {
                self.alive
            }
            fn set_tun_fd(&mut self, fd: Option<i32>) {
                self.log.lock().unwrap().push("fd");
                self.fd = fd;
            }
            fn stop_kernel(&mut self) {
                self.log.lock().unwrap().push("stop");
                self.alive = false;
            }
        }
        struct LogVpn {
            log: Arc<Mutex<Vec<&'static str>>>,
            open: bool,
        }
        impl VpnGrant for LogVpn {
            fn authorize(&mut self) -> Result<bool, String> {
                Ok(true)
            }
            fn establish(&mut self, _filter: &crate::takeover::AppFilter, _capture_ipv6: bool) -> Result<i32, String> {
                self.log.lock().unwrap().push("establish");
                self.open = true;
                Ok(9)
            }
            fn close(&mut self) -> Result<(), String> {
                self.open = false;
                Ok(())
            }
        }

        let dir = temp_dir("android-app-rules-order");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.add_local("a.yaml", "mixed-port: 7890\nmode: rule\nrules:\n  - MATCH,DIRECT\n");
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut kernel = LogKernel { log: log.clone(), alive: false, fd: None };
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = LogVpn { log: log.clone(), open: false };
        book.enable("p1", &RejectSource, &mut kernel);
        book.switch_engine(Engine::Rust, &mut kernel, &mut proxy, &mut tun, &mut vpn)
            .unwrap();
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.vpn && connected.connected, "{connected:?}");
        assert_eq!(kernel.fd, Some(9));
        log.lock().unwrap().clear();

        // A real filter change replaces the fd: the child must be stopped after
        // the decision to replace and before the new descriptor is established.
        let saved = book.set_app_rules("include", &["com.a".to_string()], &mut kernel, &mut vpn);
        assert!(saved.vpn && saved.connected, "{saved:?}");
        assert_eq!(saved.included, ["com.a"]);
        assert!(kernel.alive, "the reloaded child is running");
        assert_eq!(kernel.fd, Some(9));
        let events = log.lock().unwrap();
        let position = |name: &str| events.iter().position(|item| *item == name).unwrap_or_else(|| panic!("missing {name} in {events:?}"));
        assert!(position("stop") < position("establish"), "{events:?}");
        assert!(position("establish") < position("start"), "{events:?}");
    }

    #[test]
    fn android_rust_stop_clears_a_stale_fd_even_after_the_child_exited() {
        let dir = temp_dir("android-stale-fd");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.add_local("a.yaml", "mixed-port: 7890\nmode: rule\nrules:\n  - MATCH,DIRECT\n");
        let mut kernel = EngineKernel::new();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn { grant: true, ..MemoryVpn::default() };
        book.enable("p1", &RejectSource, &mut kernel);
        book.switch_engine(Engine::Rust, &mut kernel, &mut proxy, &mut tun, &mut vpn)
            .unwrap();
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.vpn && connected.connected, "{connected:?}");
        assert_eq!(kernel.tun_fd, Some(1));

        // The child exited on its own while the host still tracked the fd. The
        // next launch must not inherit that stale number.
        kernel.alive = false;
        let stops = kernel.stops;
        let off = book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!off.vpn && !off.connected);
        assert_eq!(kernel.tun_fd, None);
        assert_eq!(kernel.stops, stops, "an exited child is not stopped again");
    }

    #[test]
    fn android_rust_denied_reconnect_stops_the_child_before_closing_vpn() {
        let dir = temp_dir("android-denied-reconnect");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.add_local("a.yaml", "mixed-port: 7890\nmode: rule\nrules:\n  - MATCH,DIRECT\n");
        let mut kernel = EngineKernel::new();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn { grant: true, ..MemoryVpn::default() };
        book.enable("p1", &RejectSource, &mut kernel);
        book.switch_engine(Engine::Rust, &mut kernel, &mut proxy, &mut tun, &mut vpn)
            .unwrap();
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.vpn && connected.connected, "{connected:?}");
        assert!(kernel.alive);
        let stops = kernel.stops;

        vpn.grant = false;
        let denied = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(denied.failure.as_deref(), Some(takeover::VPN_DENIED));
        assert!(!denied.vpn && !denied.connected);
        assert!(!vpn.open, "the host descriptor is closed after the child");
        assert!(!kernel.alive, "no Rust child outlives the closed descriptor");
        assert_eq!(kernel.tun_fd, None);
        assert_eq!(kernel.stops, stops + 1);
    }

    #[test]
    fn stopping_preserves_the_pending_tun_fd_for_the_next_launch() {
        // `launch` calls `stop()` before spawning; clearing the fd there would
        // drop the `--tun-fd` argument the caller just handed over.
        let dir = temp_dir("pending-tun-fd");
        let mut runtime = ProcessRuntime::new(dir.0.join("runtime"));
        runtime.set_tun_fd(Some(7));
        runtime.stop();
        assert_eq!(runtime.tun_fd, Some(7));
        runtime.set_tun_fd(None);
        assert_eq!(runtime.tun_fd, None);
    }

    #[test]
    fn android_mihomo_connect_keeps_the_vpn_fd_in_yaml() {
        let dir = temp_dir("engine-android-mihomo-fd");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.add_local("direct.yaml", "mixed-port: 7890\nmode: rule\nrules:\n  - MATCH,DIRECT\n");
        let mut kernel = EngineKernel::new();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn { grant: true, ..MemoryVpn::default() };
        book.enable("p1", &RejectSource, &mut kernel);
        let snapshot = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(snapshot.connected && snapshot.vpn, "{snapshot:?}");
        assert!(!vpn.last_capture_ipv6);
        assert_eq!(kernel.tun_fd, None, "Mihomo takes the fd through the YAML");
        let yaml: Value = serde_yaml::from_str(&kernel.last).unwrap();
        assert_eq!(yaml["tun"]["enable"].as_bool(), Some(true));
        assert_eq!(yaml["tun"]["file-descriptor"].as_i64(), Some(1));
    }

    /// Records the order in which the Android VPN descriptor is released and re-acquired.
    struct OrderVpn {
        open: bool,
        log: Vec<&'static str>,
    }

    impl VpnGrant for OrderVpn {
        fn authorize(&mut self) -> Result<bool, String> {
            self.log.push("authorize");
            Ok(true)
        }

        fn establish(&mut self, _filter: &takeover::AppFilter, _capture_ipv6: bool) -> Result<i32, String> {
            self.log.push("establish");
            self.open = true;
            Ok(7)
        }

        fn close(&mut self) -> Result<(), String> {
            self.log.push("close");
            self.open = false;
            Ok(())
        }
    }

    #[test]
    fn android_engine_switch_releases_the_vpn_descriptor_before_starting_the_target() {
        let dir = temp_dir("engine-android");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.add_local("direct.yaml", "mixed-port: 7890\nmode: rule\nrules:\n  - MATCH,DIRECT\n");
        let mut kernel = EngineKernel::new();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = OrderVpn { open: false, log: Vec::new() };
        book.enable("p1", &RejectSource, &mut kernel);
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.vpn, "{:?}", connected.failure);
        assert_eq!(vpn.log, ["authorize", "establish"]);

        let switched = book
            .switch_engine(Engine::Rust, &mut kernel, &mut proxy, &mut tun, &mut vpn)
            .unwrap();
        assert_eq!(switched.engine, "rust");
        assert_eq!(switched.running_engine.as_deref(), Some("rust"));
        assert!(switched.vpn);
        // Exactly one descriptor is live, and the old one was closed first.
        assert_eq!(vpn.log, ["authorize", "establish", "close", "authorize", "establish"]);
        assert!(vpn.open);
    }

    /// A KERNEL/VPN pair that proves the child stopped while the fd was still live.
    struct FlagVpn(std::sync::Arc<AtomicBool>);

    impl VpnGrant for FlagVpn {
        fn authorize(&mut self) -> Result<bool, String> {
            Ok(true)
        }

        fn establish(&mut self, _filter: &takeover::AppFilter, _capture_ipv6: bool) -> Result<i32, String> {
            self.0.store(true, Ordering::SeqCst);
            Ok(9)
        }

        fn close(&mut self) -> Result<(), String> {
            self.0.store(false, Ordering::SeqCst);
            Ok(())
        }
    }

    /// Grants one fd, then refuses the replacement a restart asks for.
    struct OnceFlagVpn {
        open: std::sync::Arc<AtomicBool>,
        calls: u32,
    }

    impl VpnGrant for OnceFlagVpn {
        fn authorize(&mut self) -> Result<bool, String> {
            Ok(true)
        }

        fn establish(&mut self, _filter: &takeover::AppFilter, _capture_ipv6: bool) -> Result<i32, String> {
            self.calls += 1;
            if self.calls > 1 {
                return Err("VPN 没有建立".to_string());
            }
            self.open.store(true, Ordering::SeqCst);
            Ok(9)
        }

        fn close(&mut self) -> Result<(), String> {
            self.open.store(false, Ordering::SeqCst);
            Ok(())
        }
    }

    struct StopOrderKernel {
        alive: bool,
        engine: Engine,
        vpn_open: std::sync::Arc<AtomicBool>,
        stopped_while_open: bool,
        tun_fd: Option<i32>,
    }

    impl StopOrderKernel {
        fn new(engine: Engine, vpn_open: std::sync::Arc<AtomicBool>) -> Self {
            Self {
                alive: false,
                engine,
                vpn_open,
                stopped_while_open: false,
                tun_fd: None,
            }
        }
    }

    impl KernelLaunch for StopOrderKernel {
        fn start_or_reload(&mut self, _config_yaml: &str) -> Result<(), String> {
            self.alive = true;
            Ok(())
        }

        fn running(&mut self) -> bool {
            self.alive
        }

        fn engine(&self) -> Engine {
            self.engine
        }

        fn set_engine(&mut self, engine: Engine) {
            self.engine = engine;
        }

        fn set_tun_fd(&mut self, fd: Option<i32>) {
            self.tun_fd = fd;
        }

        fn identity(&self) -> Option<EngineIdentity> {
            self.alive.then(|| EngineIdentity {
                engine: self.engine,
                version: Some("test".to_string()),
                instance: Some("test".to_string()),
            })
        }

        fn stop_kernel(&mut self) {
            self.stopped_while_open = self.vpn_open.load(Ordering::SeqCst);
            self.alive = false;
            self.tun_fd = None;
        }
    }

    #[test]
    fn android_rust_disconnect_stops_the_kernel_before_closing_the_vpn_fd() {
        let dir = temp_dir("engine-android-disconnect");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.add_local(
            "direct.yaml",
            "mixed-port: 7890\nmode: rule\nrules:\n  - MATCH,DIRECT\n",
        );
        let open = std::sync::Arc::new(AtomicBool::new(false));
        let mut kernel = StopOrderKernel::new(Engine::Rust, std::sync::Arc::clone(&open));
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = FlagVpn(std::sync::Arc::clone(&open));
        book.enable("p1", &RejectSource, &mut kernel);
        book.switch_engine(Engine::Rust, &mut kernel, &mut proxy, &mut tun, &mut vpn)
            .unwrap();
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.connected && connected.vpn, "{connected:?}");
        assert_eq!(kernel.tun_fd, Some(9), "the fd is a launch argument");

        let disconnected = book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!disconnected.connected && !disconnected.vpn, "{disconnected:?}");
        assert!(
            !kernel.alive,
            "the Android Rust child must exit on disconnect, not survive polling a revoked fd"
        );
        assert_eq!(kernel.tun_fd, None, "the released fd is not reused by a later launch");
        assert!(
            kernel.stopped_while_open && !open.load(Ordering::SeqCst),
            "the child must stop before the host closes its ParcelFileDescriptor"
        );
    }

    #[test]
    fn android_restart_failure_stops_the_rust_child_before_closing_the_vpn_fd() {
        let dir = temp_dir("engine-android-restart-fail");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.add_local(
            "direct.yaml",
            "mixed-port: 7890\nmode: rule\nrules:\n  - MATCH,DIRECT\n",
        );
        let open = std::sync::Arc::new(AtomicBool::new(false));
        let mut kernel = StopOrderKernel::new(Engine::Rust, std::sync::Arc::clone(&open));
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = OnceFlagVpn {
            open: std::sync::Arc::clone(&open),
            calls: 0,
        };
        book.enable("p1", &RejectSource, &mut kernel);
        book.switch_engine(Engine::Rust, &mut kernel, &mut proxy, &mut tun, &mut vpn)
            .unwrap();
        assert!(book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn).vpn);
        assert!(open.load(Ordering::SeqCst));

        let failed = book.restart_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn).unwrap();
        assert!(!failed.connected && !failed.vpn, "{failed:?}");
        assert_eq!(failed.failure.as_deref(), Some("VPN 没有建立"));
        assert!(
            kernel.stopped_while_open,
            "the restart fallback must stop the child while its old fd is still live"
        );
        assert_eq!(kernel.tun_fd, None, "the failed restart must not reuse the old fd");
        assert!(!open.load(Ordering::SeqCst));
    }

    #[test]
    fn android_switch_away_from_rust_stops_the_child_before_the_vpn_fd_closes() {
        let dir = temp_dir("engine-android-switch-rust");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.add_local(
            "direct.yaml",
            "mixed-port: 7890\nmode: rule\nrules:\n  - MATCH,DIRECT\n",
        );
        let open = std::sync::Arc::new(AtomicBool::new(false));
        let mut kernel = StopOrderKernel::new(Engine::Rust, std::sync::Arc::clone(&open));
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = FlagVpn(std::sync::Arc::clone(&open));
        book.enable("p1", &RejectSource, &mut kernel);
        book.switch_engine(Engine::Rust, &mut kernel, &mut proxy, &mut tun, &mut vpn)
            .unwrap();
        assert!(book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn).vpn);
        assert!(kernel.alive);

        let switched = book
            .switch_engine(Engine::Mihomo, &mut kernel, &mut proxy, &mut tun, &mut vpn)
            .unwrap();
        assert_eq!(switched.engine, "mihomo");
        assert_eq!(switched.running_engine.as_deref(), Some("mihomo"));
        assert!(switched.connected && switched.vpn, "{switched:?}");
        assert!(
            kernel.stopped_while_open,
            "the running Rust child must stop before its inherited fd is replaced"
        );
        assert_eq!(kernel.tun_fd, None, "Mihomo takes the fd through the YAML");
        assert!(
            open.load(Ordering::SeqCst),
            "the switch must leave exactly one live descriptor"
        );
    }

    #[test]
    fn native_kernel_identity_lines_are_parsed_for_readiness() {
        let line = "instance=6f1c pid=42 version=0.1.0 listen=127.0.0.1:7890 overridden_port=- config=sha256:abc rules=3 geosite_dir=- state_dir=-";
        let (instance, version, listen) = parse_kernel_identity(line).unwrap();
        assert_eq!(instance, "6f1c");
        assert_eq!(version.as_deref(), Some("0.1.0"));
        assert_eq!(listen.port(), 7890);
        assert!(parse_kernel_identity("features: mixed").is_none());
        assert!(parse_kernel_identity("instance=- pid=1 listen=127.0.0.1:1").is_none());
    }

    #[test]
    fn merged_kernel_output_preserves_the_native_startup_and_error_levels() {
        let lines = concat!(
            "features: mixed-inbound(tcp,http-connect,http-forward,socks5)\n",
            "instance=6f1c pid=42 version=0.1.1 listen=127.0.0.1:7890\n",
            "listen failed\n",
        );
        let captured = spawn_log_buffer(vec![(Box::new(std::io::Cursor::new(lines)), true)]);
        let levels = captured.drain_after_exit().into_iter()
            .map(|entry| entry.level).collect::<Vec<_>>();
        assert_eq!(levels, ["info", "info", "error"]);
    }

    #[test]
    fn switching_to_global_mode_exposes_and_selects_global_group() {
        #[derive(Default)]
        struct GlobalKernel {
            running: bool,
            mode: String,
            global_now: String,
            selected_calls: Vec<(String, String)>,
        }
        impl KernelLaunch for GlobalKernel {
            fn start_or_reload(&mut self, _config_yaml: &str) -> Result<(), String> {
                self.running = true;
                if self.global_now.is_empty() {
                    self.global_now = "DIRECT".to_string();
                }
                Ok(())
            }
            fn running(&mut self) -> bool {
                self.running
            }
            fn set_mode(&mut self, mode: &str) -> Result<(), String> {
                self.mode = mode.to_string();
                Ok(())
            }
            fn select_proxy(&mut self, group: &str, node: &str) -> Result<(), String> {
                self.selected_calls.push((group.to_string(), node.to_string()));
                if group == "GLOBAL" {
                    self.global_now = node.to_string();
                }
                Ok(())
            }
            fn node_catalog(&mut self) -> Arc<nodes::RuntimeCatalog> {
                if !self.running {
                    return Arc::default();
                }
                let mut catalog = nodes::RuntimeCatalog::default();
                catalog.members.insert(
                    "GLOBAL".to_string(),
                    vec!["DIRECT".into(), "Proxy".into(), "HK".into(), "JP".into()],
                );
                catalog.now.insert("GLOBAL".to_string(), self.global_now.clone());
                catalog.members.insert("Proxy".to_string(), vec!["HK".into(), "JP".into()]);
                catalog.now.insert("Proxy".to_string(), "HK".to_string());
                Arc::new(catalog)
            }
            fn probe_delays(&mut self, _group: &str, nodes: &[String]) -> Result<Vec<nodes::NodeDelay>, String> {
                Ok(nodes
                    .iter()
                    .map(|name| nodes::NodeDelay {
                        name: name.clone(),
                        delay_ms: Some(if name == "JP" { 42 } else { 88 }),
                    })
                    .collect())
            }
        }

        let dir = temp_dir("global-mode-selection");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        let mut kernel = GlobalKernel::default();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let yaml = r#"
mode: rule
mixed-port: 7890
proxies:
  - { name: HK, type: ss, server: 1.1.1.1, port: 443 }
  - { name: JP, type: ss, server: 1.1.1.2, port: 443 }
proxy-groups:
  - name: Proxy
    type: select
    proxies: [HK, JP]
"#;
        let added = book.add_local("Test", yaml);
        let id = added.profiles[0].id.clone();

        // Offline: rule mode hides synthetic GLOBAL; switching to global exposes it and allows pre-selection.
        let enabled = book.enable(&id, &RejectSource, &mut kernel);
        assert!(enabled.node_catalog.iter().all(|group| group.name != "GLOBAL"));

        let global_offline = book.set_outbound_mode("global", &mut kernel);
        assert_eq!(global_offline.mode.as_deref(), Some("global"));
        assert_eq!(global_offline.node_catalog[0].name, "GLOBAL");

        let preselected = book.select_node("GLOBAL", "JP", &mut kernel);
        assert!(preselected.nodes_error.is_none());
        assert_eq!(preselected.node_catalog[0].now, "JP");

        // Connecting replays the saved GLOBAL choice onto the live kernel and reflects it immediately.
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.kernel_running);
        assert_eq!(connected.node_catalog[0].name, "GLOBAL");
        assert_eq!(connected.node_catalog[0].now, "JP");
        assert!(kernel.selected_calls.iter().any(|(g, n)| g == "GLOBAL" && n == "JP"));

        // Testing delays propagates results to GLOBAL as well.
        let tested = book.test_all_with_progress(&mut kernel, &mut |_, _, _, _, _| {});
        assert_eq!(
            tested.node_catalog[0]
                .nodes
                .iter()
                .find(|node| node.name == "JP")
                .and_then(|node| node.delay_ms),
            Some(42)
        );

        // Live selection in global mode updates the kernel; switching back to rule hides GLOBAL and remembers it.
        let switched_node = book.select_node("GLOBAL", "HK", &mut kernel);
        assert!(switched_node.nodes_error.is_none());
        assert_eq!(switched_node.node_catalog[0].now, "HK");
        assert_eq!(kernel.global_now, "HK");

        let back_to_rule = book.set_outbound_mode("rule", &mut kernel);
        assert!(back_to_rule.node_catalog.iter().all(|group| group.name != "GLOBAL"));

        let back_to_global = book.set_outbound_mode("global", &mut kernel);
        assert_eq!(back_to_global.node_catalog[0].name, "GLOBAL");
        assert_eq!(back_to_global.node_catalog[0].now, "HK");
    }

    #[derive(Default)]
    struct CustomTestKernel {
        running: bool,
        fail_next: Option<String>,
        loaded: Vec<String>,
    }

    impl KernelLaunch for CustomTestKernel {
        fn start_or_reload(&mut self, yaml: &str) -> Result<(), String> {
            if let Some(err) = self.fail_next.take() {
                return Err(err);
            }
            self.running = true;
            self.loaded.push(yaml.to_string());
            Ok(())
        }

        fn running(&mut self) -> bool {
            self.running
        }
    }

    #[test]
    fn custom_nodes_persist_across_profile_lifecycle_and_roundtrip_v1_compatible_backups() {
        let dir = temp_dir("custom_nodes_persist_and_backup");
        let mut book = ProfileBook::open(&dir.0);
        let mut kernel = CustomTestKernel::default();
        let sub_yaml = r#"
mode: rule
mixed-port: 7890
proxies:
  - { name: HK-01, type: ss, server: 1.1.1.1, port: 443 }
proxy-groups:
  - name: 节点选择
    type: select
    proxies: [HK-01]
rules:
  - MATCH,节点选择
"#;
        let added = book.add_local("机场 A", sub_yaml);
        let p1 = added.profiles[0].id.clone();
        book.enable(&p1, &RejectSource, &mut kernel);

        let imported = book
            .import_custom_nodes(
                "anytls://secret@any.example.com:443/?sni=any.example.com#AnyTLS-US\nbad://line",
                Some(DialerTarget::ProfileGroup { group: None }),
                &mut kernel,
            )
            .expect("valid anytls node should import despite invalid second line");
        assert_eq!(imported.imported.len(), 1);
        assert_eq!(imported.errors.len(), 1);
        assert_eq!(imported.imported[0].protocol, "anytls");

        book.save_custom_node(
            SaveCustomNodeInput {
                id: None,
                name: None,
                enabled: true,
                note: "家宽".to_string(),
                dialer: DialerTarget::ProfileGroup { group: None },
                simple: Some(SimpleProxyForm {
                    name: "US-Home".to_string(),
                    protocol: "socks5".to_string(),
                    server: "home.example.com".to_string(),
                    port: 1080,
                    username: "alice".to_string(),
                    password: "pw".to_string(),
                    tls: false,
                    skip_cert_verify: false,
                    udp: true,
                }),
                raw_yaml: None,
            },
            &mut kernel,
        )
        .expect("socks5 quick form should save");

        let rules_snap = book
            .save_landing_rules(
                true,
                vec![
                    LandingRule {
                        id: String::new(),
                        enabled: true,
                        rule: LandingRuleKind::Preset {
                            id: "ai".to_string(),
                        },
                        target: custom_nodes::LandingRuleTarget::CustomGroup,
                    },
                    LandingRule {
                        id: String::new(),
                        enabled: true,
                        rule: LandingRuleKind::Domain {
                            pattern: ".example.org".to_string(),
                        },
                        target: custom_nodes::LandingRuleTarget::CustomGroup,
                    },
                ],
                &mut kernel,
            )
            .expect("landing rules should save");
        assert_eq!(rules_snap.custom_nodes.nodes.len(), 2);
        assert_eq!(rules_snap.custom_nodes.rules.len(), 2);

        // Deleting the subscription profile while disconnected must preserve custom nodes.
        kernel.running = false;
        book.sync_runtime(&mut kernel);
        book.delete_profile(&p1);
        let reloaded = ProfileBook::open(&dir.0);
        assert_eq!(reloaded.snapshot().custom_nodes.nodes.len(), 2);
        assert_eq!(reloaded.snapshot().custom_nodes.rules.len(), 2);

        // Round-trip through ProfileBackup JSON.
        let backup_json = serde_json::to_string(&reloaded.backup_state()).unwrap();
        let parsed_backup: ProfileBackup = serde_json::from_str(&backup_json).unwrap();
        let dir2 = temp_dir("custom_nodes_backup_restore");
        let mut restored_book = ProfileBook::open(&dir2.0);
        let restored = restored_book
            .restore_backup(parsed_backup, &RejectSource, &mut kernel)
            .expect("backup with custom nodes should restore");
        assert_eq!(restored.custom_nodes.nodes.len(), 2);
        assert_eq!(restored.custom_nodes.rules.len(), 2);

        // Legacy v1 backup JSON without `custom_nodes` field must still deserialize & restore cleanly.
        let legacy_v1 = r#"{
            "next_id": 2,
            "active_id": null,
            "profiles": [],
            "settings": {},
            "tun_wanted": false,
            "excluded_packages": [],
            "included_packages": [],
            "app_mode": "exclude",
            "chosen_mode": null
        }"#;
        let legacy: ProfileBackup = serde_json::from_str(legacy_v1).expect("v1 backup must parse");
        assert!(legacy.custom_nodes.overlay_enabled);
        assert!(legacy.custom_nodes.nodes.is_empty());
        let after_legacy = restored_book
            .restore_backup(legacy, &RejectSource, &mut kernel)
            .expect("legacy v1 backup must restore");
        assert!(after_legacy.custom_nodes.nodes.is_empty());
    }

    #[test]
    fn standalone_zero_yaml_custom_profile_auto_activates_and_compiles_cleanly() {
        let dir = temp_dir("custom_nodes_standalone");
        let mut book = ProfileBook::open(&dir.0);
        let mut kernel = CustomTestKernel::default();

        // Refuses pure custom mode when no enabled custom nodes exist.
        let err = book
            .use_custom_profile(&mut kernel)
            .expect_err("empty custom nodes must be refused");
        assert!(err.contains("还没有启用的自建节点"), "unexpected error: {err}");

        // Importing enabled custom nodes with zero subscriptions auto-activates `__custom__`.
        let result = book
            .import_custom_nodes(
                "anytls://pass123@us.example.com:443/?sni=us.example.com#US-AnyTLS",
                None,
                &mut kernel,
            )
            .expect("import should succeed");
        assert_eq!(result.snapshot.active_id.as_deref(), Some(CUSTOM_PROFILE_ID));
        assert!(result.snapshot.custom_profile_active);
        assert_eq!(
            book.active_profile(),
            Some((CUSTOM_PROFILE_ID.to_string(), CUSTOM_PROFILE_NAME.to_string()))
        );

        let effective = book
            .effective_config()
            .expect("effective_config should compile standalone YAML");
        assert!(effective.contains("US-AnyTLS"));
        assert!(effective.contains("节点选择"));
        assert!(effective.contains("自动选择"));
        assert!(effective.contains("GEOSITE,cn,DIRECT"));
        assert!(effective.contains("GEOIP,cn,DIRECT,no-resolve"));
        assert!(effective.contains("MATCH,节点选择"));

        let (kyaml, port) = book
            .kernel_yaml(false, None)
            .ok()
            .expect("kernel_yaml should succeed in standalone mode");
        assert!(port > 0);
        assert!(kyaml.contains("US-AnyTLS"));
        assert!(result
            .snapshot
            .node_catalog
            .iter()
            .any(|g| g.name == "节点选择"));
    }

    #[test]
    fn overlay_toggle_switches_effective_config_and_node_catalog_cleanly() {
        let dir = temp_dir("custom_nodes_overlay_toggle");
        let mut book = ProfileBook::open(&dir.0);
        let mut kernel = CustomTestKernel::default();
        let sub_yaml = r#"
mode: rule
mixed-port: 7890
proxies:
  - { name: HK-01, type: ss, server: 1.1.1.1, port: 443 }
proxy-groups:
  - name: Proxy
    type: select
    proxies: [HK-01]
rules:
  - MATCH,Proxy
"#;
        let added = book.add_local("Sub", sub_yaml);
        let id = added.profiles[0].id.clone();
        book.enable(&id, &RejectSource, &mut kernel);
        kernel.running = false;
        book.sync_runtime(&mut kernel);

        book.import_custom_nodes(
            "socks5://user:pass@1.2.3.4:1080#US-Landing",
            Some(DialerTarget::ProfileGroup { group: None }),
            &mut kernel,
        )
        .expect("import should succeed");

        let on_yaml = book.effective_config().expect("overlay on yaml");
        assert!(on_yaml.contains("自建落地"));
        assert!(on_yaml.contains("US-Landing"));
        assert!(on_yaml.contains("dialer-proxy: 链式前置"));
        assert!(book
            .snapshot()
            .node_catalog
            .iter()
            .any(|group| group.name == "自建落地"));

        let off_snap = book
            .set_custom_nodes_overlay(false, &mut kernel)
            .expect("overlay off should succeed");
        assert!(!off_snap.custom_nodes.overlay_enabled);
        let off_yaml = book.effective_config().expect("overlay off yaml");
        assert!(!off_yaml.contains("自建落地"));
        assert!(!off_yaml.contains("US-Landing"));
        assert!(off_snap
            .node_catalog
            .iter()
            .all(|group| group.name != "自建落地"));
    }

    #[test]
    fn live_custom_node_mutations_roll_back_atomically_on_cycle_reload_or_persist_failure() {
        let dir = temp_dir("custom_nodes_rollback");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        let mut kernel = CustomTestKernel::default();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();

        let imported = book
            .import_custom_nodes(
                "socks5://a:b@1.1.1.1:1080#Node-A\nsocks5://c:d@2.2.2.2:1080#Node-B",
                None,
                &mut kernel,
            )
            .expect("import two nodes");
        let node_a = imported.imported[0].id.clone();
        let node_b = imported.imported[1].id.clone();

        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.connected);
        assert!(book.is_connected());

        // 1. Cycle rejection rolls back without dropping the active connection.
        let cycle_err = book
            .save_custom_node(
                SaveCustomNodeInput {
                    id: Some(node_a.clone()),
                    name: None,
                    enabled: true,
                    note: String::new(),
                    dialer: DialerTarget::CustomNode { id: node_a.clone() },
                    simple: None,
                    raw_yaml: None,
                },
                &mut kernel,
            )
            .expect_err("self-cycle must be rejected");
        assert!(cycle_err.contains("循环"), "unexpected cycle error: {cycle_err}");
        assert!(book.is_connected());
        assert_eq!(
            book.snapshot().custom_nodes.nodes[0].dialer,
            DialerTarget::Direct
        );

        // 2. Kernel reload failure rolls back cleanly without dropping the connection.
        kernel.fail_next = Some("内核重载失败：模拟错误".to_string());
        let reload_err = book
            .set_custom_node_enabled(&node_b, false, &mut kernel)
            .expect_err("failed reload must return error");
        assert!(reload_err.contains("模拟错误"));
        assert!(book.is_connected());
        assert!(
            book.snapshot().custom_nodes.nodes[1].enabled,
            "node_b must remain enabled after rollback"
        );

        // 3. Persist failure rolls back cleanly without dropping the connection.
        book.fail_next_save(1);
        let persist_err = book
            .save_landing_rules(
                true,
                vec![LandingRule {
                    id: String::new(),
                    enabled: true,
                    rule: LandingRuleKind::Preset {
                        id: "ai".to_string(),
                    },
                    target: custom_nodes::LandingRuleTarget::CustomGroup,
                }],
                &mut kernel,
            )
            .expect_err("persist failure must roll back");
        assert!(!persist_err.is_empty());
        assert!(book.is_connected());
        assert!(book.snapshot().custom_nodes.rules.is_empty());

        // 4. Disabling the last enabled node while connected in pure custom mode fails & rolls back.
        book.set_custom_node_enabled(&node_b, false, &mut kernel)
            .expect("disabling second of two nodes succeeds");
        let empty_err = book
            .set_custom_node_enabled(&node_a, false, &mut kernel)
            .expect_err("disabling last enabled node while connected must fail");
        assert!(empty_err.contains("还没有启用的自建节点"));
        assert!(book.is_connected());
        assert!(
            book.snapshot().custom_nodes.nodes[0].enabled,
            "last enabled node must remain enabled after rollback"
        );
    }

    #[test]
    fn android_live_custom_node_mutation_and_rollback_preserve_vpn_tun_fd() {
        let dir = temp_dir("android_custom_nodes_tun_fd");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        let mut kernel = CustomTestKernel::default();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn {
            grant: true,
            ..MemoryVpn::default()
        };

        let sub_yaml = r#"
mode: rule
mixed-port: 7890
proxies:
  - { name: HK-01, type: ss, server: 1.1.1.1, port: 443 }
proxy-groups:
  - name: Proxy
    type: select
    proxies: [HK-01]
rules:
  - MATCH,Proxy
"#;
        let added = book.add_local("AndroidSub", sub_yaml);
        let id = added.profiles[0].id.clone();
        book.enable(&id, &RejectSource, &mut kernel);
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.connected);
        assert!(connected.vpn);
        assert!(!connected.tun);

        let initial_doc: Value =
            serde_yaml::from_str(kernel.loaded.last().expect("initial android yaml")).unwrap();
        assert_eq!(initial_doc["tun"]["enable"].as_bool(), Some(true));
        assert_eq!(read_i64(&initial_doc["tun"], "file-descriptor"), Some(1));

        // Live import while connected on Android must preserve tun.enable=true and tun.file-descriptor=1.
        book.import_custom_nodes(
            "socks5://user:pass@1.2.3.4:1080#US-Android",
            Some(DialerTarget::ProfileGroup { group: None }),
            &mut kernel,
        )
        .expect("android live custom node import should succeed");
        let after_import: Value =
            serde_yaml::from_str(kernel.loaded.last().expect("reloaded android yaml")).unwrap();
        assert_eq!(after_import["tun"]["enable"].as_bool(), Some(true));
        assert_eq!(read_i64(&after_import["tun"], "file-descriptor"), Some(1));
        assert!(kernel.loaded.last().unwrap().contains("US-Android"));

        // Persist failure rollback on Android must also preserve tun.enable=true and tun.file-descriptor=1.
        book.fail_next_save(1);
        let err = book
            .set_custom_nodes_overlay(false, &mut kernel)
            .expect_err("persist failure should roll back");
        assert!(!err.is_empty());
        assert!(book.snapshot().custom_nodes.overlay_enabled);
        let after_rollback: Value =
            serde_yaml::from_str(kernel.loaded.last().expect("rollback android yaml")).unwrap();
        assert_eq!(after_rollback["tun"]["enable"].as_bool(), Some(true));
        assert_eq!(read_i64(&after_rollback["tun"], "file-descriptor"), Some(1));
        assert!(kernel.loaded.last().unwrap().contains("自建落地"));
    }

    #[test]
    fn android_rust_custom_nodes_keep_the_live_vpn_fd_outside_the_yaml() {
        let dir = temp_dir("android_rust_custom_nodes");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        let mut kernel = EngineKernel::new();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn {
            grant: true,
            ..MemoryVpn::default()
        };
        book.switch_engine(Engine::Rust, &mut kernel, &mut proxy, &mut tun, &mut vpn)
            .unwrap();
        book.import_custom_nodes("socks5://127.0.0.1:1080#Node", None, &mut kernel)
            .unwrap();
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.connected && connected.vpn);
        assert!(connected.custom_profile_active);
        assert_eq!(kernel.tun_fd, Some(1));
        assert!(!config_has_tun(&kernel.last));

        book.import_custom_nodes("socks5://127.0.0.1:1081#New-Node", None, &mut kernel)
            .unwrap();
        assert_eq!(kernel.tun_fd, Some(1));
        assert!(!config_has_tun(&kernel.last));
        assert!(kernel.last.contains("New-Node"));
        assert!(book.is_connected());

        book.fail_next_save(1);
        assert!(book.import_custom_nodes("socks5://127.0.0.1:1082#Rolled-Back", None, &mut kernel).is_err());
        assert_eq!(kernel.tun_fd, Some(1));
        assert!(!config_has_tun(&kernel.last));
        assert!(!kernel.last.contains("Rolled-Back"));
        assert!(book.is_connected());
    }

    #[test]
    fn disconnected_running_kernel_rolls_back_on_persist_failure_and_use_custom_profile_clears_disabled_rules() {
        let dir = temp_dir("custom_nodes_disconnected_live_and_disabled_rules");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        let mut kernel = CustomTestKernel::default();
        let sub_yaml = r#"
mode: rule
mixed-port: 7890
proxies:
  - { name: HK-01, type: ss, server: 1.1.1.1, port: 443 }
proxy-groups:
  - name: Proxy
    type: select
    proxies: [HK-01]
rules:
  - MATCH,Proxy
"#;
        let added = book.add_local("Sub", sub_yaml);
        let id = added.profiles[0].id.clone();
        book.enable(&id, &RejectSource, &mut kernel);
        // Kernel is running while disconnected (connected == false, kernel_running == true).
        assert!(!book.is_connected());
        assert!(book.snapshot().kernel_running);

        book.import_custom_nodes(
            "socks5://user:pass@1.2.3.4:1080#US-Landing",
            None,
            &mut kernel,
        )
        .expect("import succeeds");
        assert!(kernel.loaded.last().unwrap().contains("自建落地"));

        // Persist failure while disconnected-but-running must reload previous config onto the kernel.
        book.fail_next_save(1);
        let err = book
            .set_custom_nodes_overlay(false, &mut kernel)
            .expect_err("persist failure must roll back");
        assert!(!err.is_empty());
        assert!(book.snapshot().custom_nodes.overlay_enabled);
        assert!(
            kernel.loaded.last().unwrap().contains("自建落地"),
            "running kernel must be reloaded with rolled-back overlay config"
        );

        // Switching to pure custom profile must clear previously disabled subscription rule keys.
        book.disabled_rules.insert("MATCH,Proxy#0".to_string());
        let switched = book
            .use_custom_profile(&mut kernel)
            .expect("switch to pure custom profile should succeed");
        assert!(switched.custom_profile_active);
        assert!(book.disabled_rules.is_empty());
    }

    #[test]
    fn clash_install_link_confirm_uses_pending_name_and_wraps_pure_node_subscriptions() {
        use base64::Engine;
        let dir = temp_dir("clash-and-nodes");
        let mut book = ProfileBook::open(&dir.0);
        let mut kernel = CustomTestKernel::default();

        // Confirming clash:// with optional `name` applies it as the profile display name.
        let staged = book.stage_install_link(
            "clash://install-config?url=https%3A%2F%2Fsub.example.com%2Fnodes&name=%E6%98%9F%E6%B2%B3+Sub",
        );
        assert_eq!(staged.pending_url.as_deref(), Some("https://sub.example.com/nodes"));
        assert_eq!(staged.pending_name.as_deref(), Some("星河 Sub"));
        let confirmed = book.confirm_pending();
        assert!(confirmed.pending_url.is_none());
        assert!(confirmed.pending_name.is_none());
        assert_eq!(confirmed.profiles.len(), 1);
        assert_eq!(confirmed.profiles[0].name, "星河 Sub");
        assert_eq!(confirmed.profiles[0].source, "https://sub.example.com/nodes");

        // Plaintext URI list with one invalid line wraps valid nodes and preserves source URL.
        let raw_nodes = "vless://11111111-1111-1111-1111-111111111111@hk.example.com:443?security=tls#HK\n\
                         not-a-valid-line\n\
                         trojan://secret@jp.example.com:443#JP\n";
        let (wrapped_plain, count_plain) = parse_subscription_content(raw_nodes.to_string()).unwrap();
        assert_eq!(count_plain, 2);
        assert!(wrapped_plain.contains("proxy-groups:"));
        assert!(wrapped_plain.contains("节点选择"));
        assert!(wrapped_plain.contains("自动选择"));

        // Base64-encoded node URI list wraps cleanly as well.
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw_nodes);
        let (wrapped_b64, count_b64) = parse_subscription_content(encoded.clone()).unwrap();
        assert_eq!(count_b64, 2);
        assert!(wrapped_b64.contains("hk.example.com"));
        assert!(wrapped_b64.contains("jp.example.com"));

        // Purely invalid text is rejected.
        assert!(parse_subscription_content("<html>not a subscription</html>".to_string()).is_err());

        // Remote subscription enable + failed refresh keeps previous working config.
        struct ToggleSource {
            body: std::cell::RefCell<Result<String, String>>,
        }
        impl SubscriptionSource for ToggleSource {
            fn fetch(&self, _url: &str) -> Result<FetchedSubscription, String> {
                self.body.borrow().clone().map(|content| FetchedSubscription {
                    content,
                    userinfo: None,
                })
            }
        }
        let source = ToggleSource {
            body: std::cell::RefCell::new(Ok(encoded)),
        };
        let id = confirmed.profiles[0].id.clone();
        let enabled = book.enable(&id, &source, &mut kernel);
        assert_eq!(enabled.active_id.as_deref(), Some(id.as_str()));
        assert_eq!(enabled.profiles[0].proxy_count, 2);
        let before_yaml = book.effective_config().unwrap();

        *source.body.borrow_mut() = Ok("not valid at all".to_string());
        let refreshed = book.refresh_profile(&id, &source, &mut kernel);
        assert!(refreshed.profiles[0].failure.is_some());
        assert_eq!(book.effective_config().unwrap(), before_yaml);

        // Local import of plaintext node URIs automatically wraps into usable Mihomo YAML.
        let local = book.add_local("local-nodes", raw_nodes);
        let local_id = local.profiles.last().unwrap().id.clone();
        let local_enabled = book.enable(&local_id, &RejectSource, &mut kernel);
        assert_eq!(local_enabled.active_id.as_deref(), Some(local_id.as_str()));
        assert!(local_enabled.failure.is_none());

        // Regression (a): URI remarks containing `: ` (which serde_yaml would otherwise
        // parse as a YAML mapping with 0 proxies) must wrap cleanly in plaintext, Base64,
        // and `add_local`.
        let colon_remark_nodes = "\
            vless://11111111-1111-1111-1111-111111111111@hk.example.com:443?security=tls#HK: 01\n\
            trojan://secret@jp.example.com:443#剩余流量: 120 GB\n";
        let (wrapped_colon_plain, count_colon_plain) =
            parse_subscription_content(colon_remark_nodes.to_string()).unwrap();
        assert_eq!(count_colon_plain, 2);
        assert!(wrapped_colon_plain.contains("proxies:"));
        assert!(wrapped_colon_plain.contains("HK: 01"));
        assert!(wrapped_colon_plain.contains("剩余流量: 120 GB"));

        let colon_b64 = base64::engine::general_purpose::STANDARD.encode(colon_remark_nodes);
        let (wrapped_colon_b64, count_colon_b64) = parse_subscription_content(colon_b64).unwrap();
        assert_eq!(count_colon_b64, 2);
        assert!(wrapped_colon_b64.contains("hk.example.com"));

        let local_colon = book.add_local("colon-nodes", colon_remark_nodes);
        let local_colon_id = local_colon.profiles.last().unwrap().id.clone();
        let local_colon_enabled = book.enable(&local_colon_id, &RejectSource, &mut kernel);
        assert_eq!(local_colon_enabled.active_id.as_deref(), Some(local_colon_id.as_str()));
        assert!(local_colon_enabled.failure.is_none());
        let local_colon_yaml = book.effective_config().unwrap();
        assert!(local_colon_yaml.contains("proxies:"));
        assert!(local_colon_yaml.contains("HK: 01"));

        // Regression (b): HTTP 200 expired-subscription notice / HTML error pages containing
        // plain web URLs must NOT be misparsed as `type: http` proxy nodes, and refresh must
        // preserve the previous working subscription.
        let html_error_page = "\
            <!DOCTYPE html><html><body>\n\
            <p>Your subscription has expired. Renew at:</p>\n\
            https://airport.example.com/panel\n\
            </body></html>\n";
        assert!(parse_subscription_content(html_error_page.to_string()).is_err());

        let text_notice = "您的订阅已过期，请续费：\nhttps://airport.example.com/panel\n";
        assert!(parse_subscription_content(text_notice.to_string()).is_err());
        assert!(parse_subscription_content("https://airport.example.com".to_string()).is_err());

        // Strict HTTP/HTTPS proxy URIs (credentials or explicit port, no non-root path) still work.
        let strict_http_proxies = "\
            http://user:pass@proxy.example.com:8080#US-HTTP\n\
            https://proxy.example.com:8443#US-HTTPS\n";
        let (_, http_proxy_count) =
            parse_subscription_content(strict_http_proxies.to_string()).unwrap();
        assert_eq!(http_proxy_count, 2);

        // Re-enable the working remote subscription and verify HTTP 200 notice page does not overwrite it.
        book.enable(&id, &source, &mut kernel);
        *source.body.borrow_mut() = Ok(text_notice.to_string());
        let refreshed_notice = book.refresh_profile(&id, &source, &mut kernel);
        assert!(refreshed_notice.profiles[0].failure.is_some());
        assert_eq!(book.effective_config().unwrap(), before_yaml);
    }

    #[test]
    fn custom_node_direct_test_share_runtime_log_level_and_proxy_guard() {
        #[derive(Default)]
        struct DelayCustomKernel {
            running: bool,
            delays: HashMap<String, Option<u64>>,
        }
        impl KernelLaunch for DelayCustomKernel {
            fn start_or_reload(&mut self, _yaml: &str) -> Result<(), String> {
                self.running = true;
                Ok(())
            }
            fn running(&mut self) -> bool {
                self.running
            }
            fn probe_delays(&mut self, _group: &str, nodes: &[String]) -> Result<Vec<NodeDelay>, String> {
                Ok(nodes
                    .iter()
                    .map(|name| NodeDelay {
                        name: name.clone(),
                        delay_ms: self.delays.get(name).copied().flatten(),
                    })
                    .collect())
            }
        }

        let dir = temp_dir("custom-test-and-guard");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        let mut kernel = DelayCustomKernel::default();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();

        let sub_yaml = "mode: rule\nmixed-port: 7890\nproxies:\n  - { name: HK, type: ss, server: 1.1.1.1, port: 443 }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: [HK] }\nrules:\n  - MATCH,Proxy\n";
        let added = book.add_local("Sub", sub_yaml);
        let profile_id = added.profiles[0].id.clone();
        book.enable(&profile_id, &RejectSource, &mut kernel);

        let imported = book
            .import_custom_nodes(
                "vless://11111111-1111-1111-1111-111111111111@hk-exit.example.com:443?security=tls#HK\n\
                 socks5://user:pass@us-exit.example.com:1080#US",
                None,
                &mut kernel,
            )
            .unwrap();
        let id1 = imported.imported[0].id.clone();
        let id2 = imported.imported[1].id.clone();

        // Not connected yet -> direct speed test returns a clear error.
        assert!(book.test_custom_node(&id1, &mut kernel).is_err());
        assert!(book.test_all_custom_nodes(&mut kernel).is_err());

        // Share export works even when disconnected.
        let share = book.export_custom_node_share(&id1).unwrap();
        assert!(share.uri.as_deref().unwrap().starts_with("vless://"));
        assert!(share.reason.is_none());

        // Connect and enable system proxy with guard.
        book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        kernel.delays.insert("HK · 自建".to_string(), Some(42));
        kernel.delays.insert("US".to_string(), None);

        let one = book.test_custom_node(&id1, &mut kernel).unwrap();
        assert_eq!(one.runtime_name.as_deref(), Some("HK · 自建"));
        assert_eq!(one.delay_ms, Some(42));
        assert!(!one.failed);

        let all = book.test_all_custom_nodes(&mut kernel).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id, id1);
        assert_eq!(all[0].delay_ms, Some(42));
        assert_eq!(all[1].id, id2);
        assert!(all[1].failed);

        // Runtime log-level persists even when MemoryKernel has no HTTP controller.
        let lvl = book.set_runtime_log_level("debug", &mut kernel).unwrap();
        assert_eq!(lvl.level, "debug");
        assert!(!lvl.applied_live);
        assert_eq!(book.snapshot().settings.log_level.as_deref(), Some("debug"));
        assert!(book.set_runtime_log_level("invalid", &mut kernel).is_err());

        // System proxy guard restores external tampering while guard is enabled,
        // and stops once the user disables system proxy.
        let mut settings = book.snapshot().settings;
        settings.system_proxy.guard = true;
        book.save_settings(settings, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        book.set_system_proxy(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!book.check_system_proxy_guard(&mut proxy));

        // Simulate external app clearing the system proxy behind Billow's back.
        proxy.http = None;
        proxy.https = None;
        let sets_before = proxy.sets;
        assert!(book.check_system_proxy_guard(&mut proxy));
        assert_eq!(proxy.sets, sets_before + 1);
        assert!(proxy.http.is_some());

        // User actively disables system proxy -> guard must not re-enable it.
        book.set_system_proxy(false, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!book.check_system_proxy_guard(&mut proxy));
        assert!(proxy.http.is_none());
    }

    #[test]
    fn node_test_plan_filters_failed_nodes_and_rejects_stale_session_commits() {
        let dir = temp_dir("node-test-plan-and-stale-commit");
        let mut book = ProfileBook::open(&dir.0);
        let yaml_a = r#"
mode: rule
mixed-port: 7890
proxies:
  - { name: HK-1, type: ss, server: 1.1.1.1, port: 443 }
  - { name: JP-1, type: ss, server: 1.1.1.2, port: 443 }
  - { name: US-1, type: ss, server: 1.1.1.3, port: 443 }
proxy-groups:
  - name: Main
    type: select
    proxies: [HK-1, JP-1]
  - name: Backup
    type: select
    proxies: [JP-1, US-1]
rules:
  - MATCH,Main
"#;
        let yaml_b = r#"
mode: rule
mixed-port: 7890
proxies:
  - { name: SG-1, type: ss, server: 1.1.1.4, port: 443 }
proxy-groups:
  - name: Main
    type: select
    proxies: [SG-1]
rules:
  - MATCH,Main
"#;
        let snap_a = book.add_local("A", yaml_a);
        let id_a = snap_a.profiles[0].id.clone();
        let snap_b = book.add_local("B", yaml_b);
        let id_b = snap_b.profiles[1].id.clone();

        let mut runtime = ProcessRuntime::new(&dir.0);
        let endpoint = ControllerEndpoint {
            host: "127.0.0.1".into(),
            port: 17690,
            secret: String::new(),
        };
        let mut catalog = nodes::RuntimeCatalog::default();
        catalog.members.insert("Main".into(), vec!["HK-1".into(), "JP-1".into()]);
        catalog.members.insert("Backup".into(), vec!["JP-1".into(), "US-1".into()]);
        runtime.attach_test_controller(endpoint.clone(), catalog.clone(), 1);
        book.active_id = Some(id_a.clone());
        book.kernel_running = true;

        // Plan all nodes and commit a mix of healthy + timed-out results.
        let sess1 = runtime.kernel_session();
        let plan_all = match book.prepare_node_test(NodeTestScope::All, &mut runtime, sess1) {
            NodeTestPrep::Plan(plan) => plan,
            NodeTestPrep::Immediate(_) => panic!("expected plan for all nodes"),
        };
        assert_eq!(plan_all.nodes, ["HK-1", "JP-1", "US-1"]);
        assert!(plan_all.emit_progress);
        assert!(book.finish_node_test(
            &plan_all,
            Ok(vec![
                NodeDelay { name: "HK-1".into(), delay_ms: Some(45) },
                NodeDelay { name: "JP-1".into(), delay_ms: None },
                NodeDelay { name: "US-1".into(), delay_ms: None },
            ]),
            &mut runtime,
            sess1,
        ));

        // Retesting failed nodes globally selects only JP-1 and US-1 (deduped).
        let plan_failed_all = match book.prepare_node_test(NodeTestScope::Failed(None), &mut runtime, sess1) {
            NodeTestPrep::Plan(plan) => plan,
            NodeTestPrep::Immediate(_) => panic!("expected plan for failed nodes"),
        };
        assert_eq!(plan_failed_all.nodes, ["JP-1", "US-1"]);

        // Retesting failed nodes for Main selects only JP-1.
        let plan_failed_main = match book.prepare_node_test(NodeTestScope::Failed(Some("Main")), &mut runtime, sess1) {
            NodeTestPrep::Plan(plan) => plan,
            NodeTestPrep::Immediate(_) => panic!("expected plan for failed nodes in Main"),
        };
        assert_eq!(plan_failed_main.nodes, ["JP-1"]);

        // Stale kernel session (restarted kernel) must not commit delays.
        runtime.attach_test_controller(endpoint.clone(), catalog.clone(), 2);
        let sess2 = runtime.kernel_session();
        assert!(!book.finish_node_test(
            &plan_failed_main,
            Ok(vec![NodeDelay { name: "JP-1".into(), delay_ms: Some(88) }]),
            &mut runtime,
            sess2,
        ));
        let main_group = book.snapshot().node_catalog.into_iter().find(|g| g.name == "Main").unwrap();
        let jp = main_group.nodes.into_iter().find(|n| n.name == "JP-1").unwrap();
        assert!(jp.failed && jp.delay_ms.is_none(), "stale session must not overwrite JP-1");

        // Stale active profile (switched to B) must not commit delays.
        runtime.attach_test_controller(endpoint.clone(), catalog.clone(), 1);
        book.active_id = Some(id_b);
        assert!(!book.finish_node_test(
            &plan_failed_main,
            Ok(vec![NodeDelay { name: "JP-1".into(), delay_ms: Some(88) }]),
            &mut runtime,
            sess1,
        ));

        // Back on A with matching session, committing clears failures and a follow-up failed retest is Immediate.
        book.active_id = Some(id_a);
        assert!(book.finish_node_test(
            &plan_failed_all,
            Ok(vec![
                NodeDelay { name: "JP-1".into(), delay_ms: Some(72) },
                NodeDelay { name: "US-1".into(), delay_ms: Some(150) },
            ]),
            &mut runtime,
            sess1,
        ));
        assert!(matches!(
            book.prepare_node_test(NodeTestScope::Failed(None), &mut runtime, sess1),
            NodeTestPrep::Immediate(snapshot) if snapshot.nodes_error.is_none()
        ));
    }

    struct FakeRemoteText {
        response: Result<String, String>,
    }

    impl RemoteTextSource for FakeRemoteText {
        fn fetch_text(&self, _url: &str, _user_agent: &str) -> Result<String, String> {
            self.response.clone()
        }
    }

    #[test]
    fn unified_pipeline_applies_fixed_order_and_passes_real_profile_name_everywhere() {
        let dir = temp_dir("pipeline-order");
        let mut book = ProfileBook::open(&dir.0);
        let base_yaml = "mixed-port: 7890\nmode: rule\nproxies:\n  - { name: HK-01, type: ss, server: 1.1.1.1, port: 443, cipher: aes-128-gcm, password: p }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: [HK-01] }\nrules:\n  - MATCH,Proxy\n";
        book.add_local("AlphaSub", base_yaml);
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };

        // Global override (step 2)
        book.save_override_item(
            SaveOverrideItemInput {
                id: None,
                name: "GlobalYAML".into(),
                source_kind: OverrideSourceKind::Local,
                global: true,
                enabled: true,
                content: "mixed-port: 7891\n+rules:\n  - DOMAIN,global-ov.example,DIRECT\n".into(),
                url: String::new(),
                user_agent: String::new(),
                interval_hours: 0,
                confirm_script_sha256: None,
            },
            &mut kernel,
        )
        .unwrap();

        // Profile-bound JS override that inspects `profileName` (step 3)
        let after_p_ov = book
            .save_override_item(
                SaveOverrideItemInput {
                    id: None,
                    name: "NameCheckJS".into(),
                    source_kind: OverrideSourceKind::Local,
                    global: false,
                    enabled: true,
                    content: "function main(config, name) {\n  console.log('seen=' + name)\n  if (name === 'AlphaSub') {\n    config['mixed-port'] = 7895\n    config.rules.unshift('DOMAIN,named-' + name.toLowerCase() + '.example,Proxy')\n  }\n  return config\n}\n".into(),
                    url: String::new(),
                    user_agent: String::new(),
                    interval_hours: 0,
                    confirm_script_sha256: None,
                },
                &mut kernel,
            )
            .unwrap();
        let profile_ov_id = after_p_ov.override_library[1].id.clone();
        book.set_profile_overrides("p1", vec![profile_ov_id], &mut kernel)
            .unwrap();

        // Inline per-profile override (step 4)
        book.save_override("p1", "+rules:\n  - DOMAIN,inline-ov.example,DIRECT\n");

        // Visual rules (step 5): 1 valid global, 1 missing target warning
        book.save_visual_rules(
            vec![
                VisualRule {
                    id: String::new(),
                    enabled: true,
                    scope: visual_rules::VisualRuleScope::Global,
                    rule_type: visual_rules::VisualRuleType::DomainSuffix,
                    value: "visual.example".into(),
                    policy: "DIRECT".into(),
                    no_resolve: false,
                    note: "global visual".into(),
                },
                VisualRule {
                    id: String::new(),
                    enabled: true,
                    scope: visual_rules::VisualRuleScope::Profile {
                        profile_id: "p1".into(),
                    },
                    rule_type: visual_rules::VisualRuleType::IpCidr,
                    value: "10.0.0.1/8".into(),
                    policy: "NonExistentGroup".into(),
                    no_resolve: true,
                    note: "missing group".into(),
                },
            ],
            &mut kernel,
        )
        .unwrap();

        // Preview reflects exact order, steps, logs with real profile_name
        let preview = book
            .preview_override("p1", "+rules:\n  - DOMAIN,inline-ov.example,DIRECT\n")
            .unwrap();
        assert_eq!(preview.logs, ["seen=AlphaSub"]);
        assert_eq!(preview.steps.len(), 4); // GlobalYAML, NameCheckJS, inline, visual_rules
        assert!(preview.steps[3].skipped_reason.is_some());

        // Activate and check live YAML, overview, recompute_effective, and visual rule warnings
        let snap = book.enable("p1", &RejectSource, &mut kernel);
        assert_eq!(snap.mixed_port, Some(7895));
        assert_eq!(snap.visual_rule_warnings.len(), 1);
        assert_eq!(snap.visual_rule_warnings[0].policy, "NonExistentGroup");

        let running: Value = serde_yaml::from_str(kernel.running.as_deref().unwrap()).unwrap();
        let rules: Vec<&str> = running["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            rules,
            [
                "DOMAIN-SUFFIX,visual.example,DIRECT",
                "DOMAIN,inline-ov.example,DIRECT",
                "DOMAIN,named-alphasub.example,Proxy",
                "DOMAIN,global-ov.example,DIRECT",
                "MATCH,Proxy",
            ]
        );

        // config_overview and recompute_effective also see profile_name == "AlphaSub"
        let overview = book.config_overview().unwrap();
        assert_eq!(overview.prepared["mixed-port"], 7895);
        book.recompute_effective();
        assert_eq!(book.mixed_port, Some(7895));
    }

    #[test]
    fn remote_override_http_fetch_js_confirmation_and_failure_cache_preservation() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let script = "function main(config) { config['mixed-port'] = 7912; return config }\n";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let script_body = script.to_string();
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/javascript\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    script_body.len(),
                    script_body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let client = HttpSubscriptionClient::new();
        let url = format!("http://{addr}/override.js");
        let fetched = client.fetch_plain_text(&url, "BillowTest/1.0").unwrap();
        server.join().unwrap();
        assert_eq!(fetched, script);

        let dir = temp_dir("remote-ov");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("sub.yaml", "mixed-port: 7890\nmode: rule\nrules:\n  - MATCH,DIRECT\n");
        let mut kernel = CustomTestKernel::default();
        book.enable("p1", &RejectSource, &mut kernel);
        book.connected = true;
        book.kernel_running = true;

        let snap = book
            .save_override_item(
                SaveOverrideItemInput {
                    id: None,
                    name: "RemoteJS".into(),
                    source_kind: OverrideSourceKind::Remote,
                    global: true,
                    enabled: true,
                    content: String::new(),
                    url: url.clone(),
                    user_agent: String::new(),
                    interval_hours: 6,
                    confirm_script_sha256: None,
                },
                &mut kernel,
            )
            .unwrap();
        let ov_id = snap.override_library[0].id.clone();

        // Refresh fetches remote JS -> must NOT execute before SHA-256 confirmation!
        let snap = book
            .refresh_override_item(
                &ov_id,
                &FakeRemoteText {
                    response: Ok(script.to_string()),
                },
                &mut kernel,
            )
            .unwrap();
        assert!(snap.override_library[0].needs_script_confirmation);
        assert_eq!(port_of(kernel.loaded.last().unwrap()), 7890);

        // Explicit dry-run preview lets user inspect result before confirming
        let dry = book.preview_override_item("p1", &ov_id, true).unwrap();
        assert_eq!(port_of(&dry.yaml), 7912);

        // Confirm matching SHA-256 -> live reloads to 7912
        let sha = snap.override_library[0].content_sha256.clone();
        assert!(book.confirm_override_script(&ov_id, "0000", &mut kernel).is_err());
        let confirmed = book.confirm_override_script(&ov_id, &sha, &mut kernel).unwrap();
        assert!(!confirmed.override_library[0].needs_script_confirmation);
        assert_eq!(port_of(kernel.loaded.last().unwrap()), 7912);

        // Fetch failure keeps cached content and records failure without breaking running config
        let err = book.refresh_override_item(
            &ov_id,
            &FakeRemoteText {
                response: Err("network down".into()),
            },
            &mut kernel,
        );
        assert!(err.is_err());
        let after_fail = book.snapshot();
        assert_eq!(after_fail.override_library[0].content, script);
        assert_eq!(
            after_fail.override_library[0].failure.as_deref(),
            Some("network down")
        );
        assert_eq!(port_of(kernel.loaded.last().unwrap()), 7912);
    }

    #[test]
    fn pure_custom_mode_skips_override_library_but_applies_global_visual_rules() {
        let dir = temp_dir("custom-vr");
        let mut book = ProfileBook::open(&dir.0);
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };
        book.save_custom_node(
            SaveCustomNodeInput {
                id: None,
                name: Some("MySocks".into()),
                enabled: true,
                note: String::new(),
                dialer: DialerTarget::Direct,
                simple: Some(SimpleProxyForm {
                    protocol: "socks5".into(),
                    name: "MySocks".into(),
                    server: "1.2.3.4".into(),
                    port: 1080,
                    username: String::new(),
                    password: String::new(),
                    tls: false,
                    udp: true,
                    skip_cert_verify: false,
                }),
                raw_yaml: None,
            },
            &mut kernel,
        )
        .unwrap();
        book.save_override_item(
            SaveOverrideItemInput {
                id: None,
                name: "GlobalSubOnly".into(),
                source_kind: OverrideSourceKind::Local,
                global: true,
                enabled: true,
                content: "mixed-port: 9123\n".into(),
                url: String::new(),
                user_agent: String::new(),
                interval_hours: 0,
                confirm_script_sha256: None,
            },
            &mut kernel,
        )
        .unwrap();
        book.save_visual_rules(
            vec![VisualRule {
                id: String::new(),
                enabled: true,
                scope: visual_rules::VisualRuleScope::Global,
                rule_type: visual_rules::VisualRuleType::DomainSuffix,
                value: "custom-direct.example".into(),
                policy: "DIRECT".into(),
                no_resolve: false,
                note: String::new(),
            }],
            &mut kernel,
        )
        .unwrap();

        book.enable(CUSTOM_PROFILE_ID, &RejectSource, &mut kernel);
        let running: Value = serde_yaml::from_str(kernel.running.as_deref().unwrap()).unwrap();
        assert_ne!(running["mixed-port"], 9123, "custom mode skips override library");
        let first_rule = running["rules"].as_sequence().unwrap()[0].as_str().unwrap();
        assert_eq!(first_rule, "DOMAIN-SUFFIX,custom-direct.example,DIRECT");
    }

    #[test]
    fn automatic_snapshots_capture_diff_and_reversibly_rollback_while_excluded_from_backups() {
        let dir = temp_dir("snap-e2e");
        let mut book = ProfileBook::open(&dir.0);
        let yaml_v1 = "mixed-port: 7890\nmode: rule\nproxies:\n  - { name: HK-1, type: ss, server: 1.1.1.1, port: 443, cipher: aes-128-gcm, password: p }\nrules:\n  - MATCH,DIRECT\n";
        let yaml_v2 = "mixed-port: 7899\nmode: rule\nproxies:\n  - { name: HK-2, type: ss, server: 2.2.2.2, port: 443, cipher: aes-128-gcm, password: p }\nrules:\n  - MATCH,DIRECT\n";
        book.add_local("a.yaml", yaml_v1);
        let mut kernel = CustomTestKernel::default();
        book.enable("p1", &RejectSource, &mut kernel);
        book.connected = true;
        book.kernel_running = true;

        // YAML edit automatically captures a YamlEdit snapshot of v1.
        book.save_profile_content("p1", yaml_v2, &mut kernel);
        assert_eq!(port_of(kernel.loaded.last().unwrap()), 7899);
        let snaps = book.list_snapshots(Some("p1"));
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].trigger, SnapshotTrigger::YamlEdit);

        // Diff shows v1 vs v2.
        let diff = book.snapshot_diff(&snaps[0].id).unwrap();
        assert!(diff.snapshot_text.contains("7890"));
        assert!(diff.current_text.contains("7899"));

        // Snapshots are excluded from profiles.json and ProfileBackup.
        let backup_json = serde_json::to_string(&book.backup_state()).unwrap();
        assert!(!backup_json.contains(&snaps[0].id));
        let disk_json = fs::read_to_string(dir.0.join("profiles.json")).unwrap();
        assert!(!disk_json.contains(&snaps[0].id));

        // Rollback restores v1, reloads live kernel, AND saves a ManualRollback snapshot of v2!
        book.rollback_snapshot(&snaps[0].id, &RejectSource, &mut kernel)
            .unwrap();
        assert_eq!(port_of(kernel.loaded.last().unwrap()), 7890);
        let after_rb = book.list_snapshots(Some("p1"));
        assert_eq!(after_rb.len(), 2);
        assert_eq!(after_rb[0].trigger, SnapshotTrigger::ManualRollback);

        // Rolling back to the ManualRollback snapshot brings v2 back (reversible!).
        book.rollback_snapshot(&after_rb[0].id, &RejectSource, &mut kernel)
            .unwrap();
        assert_eq!(port_of(kernel.loaded.last().unwrap()), 7899);

        // AutoSyncPull workspace snapshot capture & corrupt file refusal.
        let sync_snap = book.capture_auto_sync_snapshot().expect("auto-sync snapshot");
        assert_eq!(sync_snap.trigger, SnapshotTrigger::AutoSyncPull);
        fs::write(
            book.snapshots.dir().join(format!("{}.json", sync_snap.id)),
            b"corrupted",
        )
        .unwrap();
        assert!(book
            .rollback_snapshot(&sync_snap.id, &RejectSource, &mut kernel)
            .is_err());
        assert_eq!(port_of(kernel.loaded.last().unwrap()), 7899);
    }

    #[test]
    fn reorder_profiles_and_custom_nodes_persist_and_backup_round_trips() {
        let dir = temp_dir("reorder-e2e");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("one.yaml", &config(7890));
        book.add_local("two.yaml", &config(7891));
        book.add_local("three.yaml", &config(7892));
        let mut kernel = FakeKernel { running: None, fail: false, calls: 0 };

        let snap = book
            .reorder_profiles(&["p3".into(), "p1".into(), "p2".into()])
            .unwrap();
        let ids: Vec<&str> = snap.profiles.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["p3", "p1", "p2"]);

        for name in ["NodeA", "NodeB"] {
            book.save_custom_node(
                SaveCustomNodeInput {
                    id: None,
                    name: Some(name.into()),
                    enabled: true,
                    note: String::new(),
                    dialer: DialerTarget::Direct,
                    simple: Some(SimpleProxyForm {
                        protocol: "socks5".into(),
                        name: name.into(),
                        server: "1.2.3.4".into(),
                        port: 1080,
                        username: String::new(),
                        password: String::new(),
                        tls: false,
                        udp: true,
                        skip_cert_verify: false,
                    }),
                    raw_yaml: None,
                },
                &mut kernel,
            )
            .unwrap();
        }
        let reordered_nodes = book
            .reorder_custom_nodes(&["cn2".into(), "cn1".into()], &mut kernel)
            .unwrap();
        let node_names: Vec<&str> = reordered_nodes
            .custom_nodes
            .nodes
            .iter()
            .map(|n| n.name.as_str())
            .collect();
        assert_eq!(node_names, ["NodeB", "NodeA"]);

        // Reopen from disk -> order persists.
        let reopened = ProfileBook::open(&dir.0);
        let reopened_ids: Vec<&str> = reopened.profiles.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(reopened_ids, ["p3", "p1", "p2"]);
        let reopened_nodes: Vec<&str> = reopened
            .custom_nodes
            .nodes
            .iter()
            .map(|n| n.name.as_str())
            .collect();
        assert_eq!(reopened_nodes, ["NodeB", "NodeA"]);

        // Backup & restore into fresh ProfileBook preserves override_library, visual_rules, override_ids, and order.
        let backup = reopened.backup_state();
        let dir2 = temp_dir("reorder-restore");
        let mut fresh = ProfileBook::open(&dir2.0);
        fresh.restore_backup(backup, &RejectSource, &mut kernel).unwrap();
        let restored_ids: Vec<&str> = fresh.profiles.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(restored_ids, ["p3", "p1", "p2"]);

        // Finding 7: persist failure rolls back in-memory order so it never diverges from disk.
        fresh.persist_failures.store(1, Ordering::SeqCst);
        assert!(fresh
            .reorder_profiles(&["p2".into(), "p3".into(), "p1".into()])
            .is_err());
        let after_fail_ids: Vec<&str> = fresh.profiles.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(after_fail_ids, ["p3", "p1", "p2"]);
    }

    #[test]
    fn active_config_rules_and_rule_matcher_include_visual_rules_without_overlay_and_in_custom_mode() {
        let dir = temp_dir("vr-rules-match");
        let mut book = ProfileBook::open(&dir.0);
        let base_yaml = "mixed-port: 7890\nmode: rule\nproxies:\n  - { name: HK-1, type: ss, server: 1.1.1.1, port: 443, cipher: aes-128-gcm, password: p }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: [HK-1] }\nrules:\n  - MATCH,Proxy\n";
        book.add_local("MainSub", base_yaml);
        let mut kernel = CustomTestKernel::default();
        // Explicitly turn custom-node overlay OFF so standard profile path has no overlay.
        book.set_custom_nodes_overlay(false, &mut kernel).unwrap();
        book.save_visual_rules(
            vec![
                VisualRule {
                    id: String::new(),
                    enabled: true,
                    scope: visual_rules::VisualRuleScope::Global,
                    rule_type: visual_rules::VisualRuleType::DomainSuffix,
                    value: "corp.example".into(),
                    policy: "DIRECT".into(),
                    no_resolve: false,
                    note: String::new(),
                },
                VisualRule {
                    id: String::new(),
                    enabled: true,
                    scope: visual_rules::VisualRuleScope::Global,
                    rule_type: visual_rules::VisualRuleType::IpCidr,
                    value: "10.20.0.0/16".into(),
                    policy: "REJECT".into(),
                    no_resolve: true,
                    note: String::new(),
                },
            ],
            &mut kernel,
        )
        .unwrap();
        book.enable("p1", &RejectSource, &mut kernel);

        let config_rules = book.active_config_rules();
        assert_eq!(config_rules.len(), 3);
        assert_eq!(config_rules[0].kind, "DOMAIN-SUFFIX");
        assert_eq!(config_rules[0].payload, "corp.example");
        assert_eq!(config_rules[1].kind, "IP-CIDR");
        assert_eq!(config_rules[1].payload, "10.20.0.0/16");
        assert_eq!(config_rules[2].kind, "MATCH");

        let kernel_rules = vec![
            diagnostics::RuleView {
                kind: "DomainSuffix".into(),
                payload: "corp.example".into(),
                proxy: "DIRECT".into(),
                hit_count: None,
                last_hit: None,
            },
            diagnostics::RuleView {
                kind: "IPCIDR".into(),
                payload: "10.20.0.0/16".into(),
                proxy: "REJECT".into(),
                hit_count: None,
                last_hit: None,
            },
            diagnostics::RuleView {
                kind: "Match".into(),
                payload: String::new(),
                proxy: "Proxy".into(),
                hit_count: None,
                last_hit: None,
            },
        ];
        let rows = diagnostics::rule_rows(&config_rules, &kernel_rules, &BTreeSet::new());
        assert_eq!(rows.len(), 3);
        assert!(rows[0].key.is_some(), "prepended DOMAIN-SUFFIX must have a toggleable key");
        assert!(rows[1].key.is_some(), "prepended IP-CIDR must have a toggleable key");
        assert_eq!(rows[0].proxy, "DIRECT");
        assert_eq!(rows[1].proxy, "REJECT");

        let effective = book.effective_config().unwrap();
        let domain_hit = diagnostics::match_rules(
            &rows,
            &effective,
            None,
            &diagnostics::RuleMatchInput {
                target: "api.corp.example".into(),
                dst_port: None,
                process: None,
            },
            Engine::Mihomo,
        )
        .unwrap();
        let matched_domain = domain_hit.matched.expect("visual domain rule must match ahead of MATCH");
        assert_eq!(matched_domain.row_index, 0);
        assert_eq!(matched_domain.proxy, "DIRECT");

        let cidr_hit = diagnostics::match_rules(
            &rows,
            &effective,
            None,
            &diagnostics::RuleMatchInput {
                target: "10.20.3.4".into(),
                dst_port: None,
                process: None,
            },
            Engine::Mihomo,
        )
        .unwrap();
        let matched_cidr = cidr_hit.matched.expect("visual IP-CIDR(no-resolve) must match ahead of MATCH");
        assert_eq!(matched_cidr.row_index, 1);
        assert_eq!(matched_cidr.proxy, "REJECT");

        // Pure custom-node mode also includes global visual rules at the top of active_config_rules.
        book.save_custom_node(
            SaveCustomNodeInput {
                id: None,
                name: Some("SoloNode".into()),
                enabled: true,
                note: String::new(),
                dialer: DialerTarget::Direct,
                simple: Some(SimpleProxyForm {
                    protocol: "socks5".into(),
                    name: "SoloNode".into(),
                    server: "1.2.3.4".into(),
                    port: 1080,
                    username: String::new(),
                    password: String::new(),
                    tls: false,
                    udp: true,
                    skip_cert_verify: false,
                }),
                raw_yaml: None,
            },
            &mut kernel,
        )
        .unwrap();
        book.enable(CUSTOM_PROFILE_ID, &RejectSource, &mut kernel);
        let custom_rules = book.active_config_rules();
        assert_eq!(custom_rules[0].kind, "DOMAIN-SUFFIX");
        assert_eq!(custom_rules[0].payload, "corp.example");
        assert_eq!(custom_rules[1].kind, "IP-CIDR");
        assert_eq!(custom_rules[1].payload, "10.20.0.0/16");
    }

    #[test]
    fn remote_override_refresh_validates_yaml_restores_timestamps_and_preview_runs_disabled_items() {
        let dir = temp_dir("ov-refresh-validation");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("sub.yaml", "mixed-port: 7890\nmode: rule\nrules:\n  - MATCH,DIRECT\n");
        let mut kernel = CustomTestKernel::default();

        // Finding 4: brand-new unfetched remote item leaves updated_ms = None and is immediately due.
        let snap = book
            .save_override_item(
                SaveOverrideItemInput {
                    id: None,
                    name: "RemoteYaml".into(),
                    source_kind: OverrideSourceKind::Remote,
                    global: true,
                    enabled: true,
                    content: String::new(),
                    url: "https://example.com/ov.yaml".into(),
                    user_agent: String::new(),
                    interval_hours: 12,
                    confirm_script_sha256: None,
                },
                &mut kernel,
            )
            .unwrap();
        let ov_id = snap.override_library[0].id.clone();
        assert!(snap.override_library[0].updated_ms.is_none());
        assert_eq!(book.due_remote_override_ids(1_000), vec![ov_id.clone()]);

        // First valid YAML fetch succeeds while disconnected.
        let ok_yaml = "mixed-port: 7894\n";
        let after_ok = book
            .refresh_override_item(
                &ov_id,
                &FakeRemoteText {
                    response: Ok(ok_yaml.into()),
                },
                &mut kernel,
            )
            .unwrap();
        let good_success_ms = after_ok.override_library[0].last_success_ms;
        assert!(good_success_ms.is_some());
        assert_eq!(after_ok.override_library[0].content, ok_yaml);

        // Finding 2: HTML error page or broken YAML while disconnected must preserve cached content & timestamps.
        for bad_body in ["<html><body>502 Bad Gateway</body></html>", "dns:\n  enable: [\n", "- bare-list\n", "   "] {
            let err = book.refresh_override_item(
                &ov_id,
                &FakeRemoteText {
                    response: Ok(bad_body.into()),
                },
                &mut kernel,
            );
            assert!(err.is_err(), "expected malformed body to be rejected: {bad_body:?}");
            let cur = book.snapshot();
            assert_eq!(cur.override_library[0].content, ok_yaml);
            assert_eq!(cur.override_library[0].last_success_ms, good_success_ms);
            assert!(cur.override_library[0].failure.is_some());
        }

        // Finding 4: metadata-only edit with empty input.content preserves cached content, updated_ms & failure.
        let before_meta = book.snapshot().override_library[0].clone();
        book.save_override_item(
            SaveOverrideItemInput {
                id: Some(ov_id.clone()),
                name: "RemoteYaml Renamed".into(),
                source_kind: OverrideSourceKind::Remote,
                global: true,
                enabled: true,
                content: String::new(),
                url: "https://example.com/ov.yaml".into(),
                user_agent: String::new(),
                interval_hours: 6,
                confirm_script_sha256: None,
            },
            &mut kernel,
        )
        .unwrap();
        let after_meta = book.snapshot().override_library[0].clone();
        assert_eq!(after_meta.content, ok_yaml);
        assert_eq!(after_meta.updated_ms, before_meta.updated_ms);
        assert_eq!(after_meta.failure, before_meta.failure);

        // Finding 2 (live reload rollback): restores prev_last_success_ms and prev_updated_ms and returns Err.
        book.enable("p1", &RejectSource, &mut kernel);
        book.connected = true;
        book.kernel_running = true;
        let before_live_fail = book.snapshot().override_library[0].clone();
        kernel.fail_next = Some("kernel rejected reload".into());
        let live_err = book.refresh_override_item(
            &ov_id,
            &FakeRemoteText {
                response: Ok("mixed-port: 7898\n".into()),
            },
            &mut kernel,
        );
        assert!(live_err.is_err());
        let after_live_fail = book.snapshot().override_library[0].clone();
        assert_eq!(after_live_fail.content, ok_yaml);
        assert_eq!(after_live_fail.last_success_ms, before_live_fail.last_success_ms);
        assert_eq!(after_live_fail.updated_ms, before_live_fail.updated_ms);

        // Finding 3: preview_override_item executes a disabled remote JS item when targeted.
        let js_snap = book
            .save_override_item(
                SaveOverrideItemInput {
                    id: None,
                    name: "DisabledRemoteJS".into(),
                    source_kind: OverrideSourceKind::Remote,
                    global: false,
                    enabled: false,
                    content: "function main(config) { config['mixed-port'] = 8111; return config }\n".into(),
                    url: "https://example.com/disabled.js".into(),
                    user_agent: String::new(),
                    interval_hours: 0,
                    confirm_script_sha256: None,
                },
                &mut kernel,
            )
            .unwrap();
        let disabled_js_id = js_snap.override_library[1].id.clone();
        let preview = book
            .preview_override_item("p1", &disabled_js_id, true)
            .unwrap();
        assert_eq!(port_of(&preview.yaml), 8111);
        assert!(preview.steps.iter().any(|s| s.source_id == disabled_js_id && s.skipped_reason.is_none()));
    }

    #[test]
    fn noop_or_invalid_override_mutations_skip_snapshots_and_rollback_bumps_refresh_revision() {
        let dir = temp_dir("ov-noop-snap");
        let mut book = ProfileBook::open(&dir.0);
        book.add_subscription("https://example.com/sub.yaml");
        let mut kernel = CustomTestKernel::default();
        let req_init = book.prepare_refresh("p1").unwrap();
        book.finish_refresh(
            &req_init,
            Ok(DownloadedProfile {
                content: config(7890),
                usage: None,
                proxy_count: 1,
            }),
            &mut kernel,
        );

        let snap = book
            .save_override_item(
                SaveOverrideItemInput {
                    id: None,
                    name: "ItemA".into(),
                    source_kind: OverrideSourceKind::Local,
                    global: false,
                    enabled: true,
                    content: "mixed-port: 7891\n".into(),
                    url: String::new(),
                    user_agent: String::new(),
                    interval_hours: 0,
                    confirm_script_sha256: None,
                },
                &mut kernel,
            )
            .unwrap();
        let id_a = snap.override_library[0].id.clone();

        // Capture a WorkspaceBackup so SHA-256 dedup against RulesAndOverrides wouldn't mask spurious writes.
        book.capture_auto_sync_snapshot().unwrap();
        let ws_count_before = book.list_snapshots(Some("workspace")).len();

        // Finding 5: invalid editing_id, no-op enable, invalid/no-op reorder produce ZERO new snapshots.
        assert!(book
            .save_override_item(
                SaveOverrideItemInput {
                    id: Some("ov999".into()),
                    name: "Ghost".into(),
                    source_kind: OverrideSourceKind::Local,
                    global: false,
                    enabled: true,
                    content: "mixed-port: 7892\n".into(),
                    url: String::new(),
                    user_agent: String::new(),
                    interval_hours: 0,
                    confirm_script_sha256: None,
                },
                &mut kernel,
            )
            .is_err());
        book.set_override_item_enabled(&id_a, true, &mut kernel).unwrap();
        book.reorder_override_items(&[id_a.clone()], &mut kernel).unwrap();
        assert!(book.reorder_override_items(&["missing".into()], &mut kernel).is_err());
        assert_eq!(book.list_snapshots(Some("workspace")).len(), ws_count_before);

        // Finding 6: rollback_snapshot increments refresh_revision so a stale in-flight refresh is ignored.
        book.save_profile_content("p1", &config(7895), &mut kernel);
        let snap_v1 = book.list_snapshots(Some("p1"))[0].id.clone();
        let stale_req = book.prepare_refresh("p1").unwrap();
        book.rollback_snapshot(&snap_v1, &RejectSource, &mut kernel).unwrap();
        assert_eq!(port_of(&book.profiles[0].content), 7890);
        assert!(!book.finish_refresh(
            &stale_req,
            Ok(DownloadedProfile {
                content: config(7999),
                usage: None,
                proxy_count: 1,
            }),
            &mut kernel,
        ));
        assert_eq!(port_of(&book.profiles[0].content), 7890);
    }

    fn r6_yaml(extra: &str) -> String {
        format!(
            "mixed-port: 7890\nmode: rule\nproxies:\n  - {{name: a, type: ss, server: x.com, port: 1, cipher: aes-128-gcm, password: p}}\n  - {{name: b, type: ss, server: x.com, port: 2, cipher: aes-128-gcm, password: p}}\n  - {{name: c, type: ss, server: x.com, port: 3, cipher: aes-128-gcm, password: p}}\n{extra}proxy-groups:\n  - {{name: Pick, type: select, proxies: [a, b, c]}}\n  - {{name: Solo, type: select, proxies: [c]}}\n"
        )
    }

    fn timeouts(names: &[&str]) -> Vec<NodeDelay> {
        names.iter().map(|name| NodeDelay { name: name.to_string(), delay_ms: None }).collect()
    }

    fn hidden_names(snapshot: &ProfileSnapshot, group_name: &str) -> Vec<String> {
        group(&snapshot.node_catalog, group_name)
            .nodes
            .iter()
            .filter(|node| node.auto_hidden)
            .map(|node| node.name.clone())
            .collect()
    }

    #[test]
    fn subscription_updates_ask_for_auto_tests_only_when_active_and_running() {
        let dir = temp_dir("auto-test-flag");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_subscription("https://example.com/sub");
        let source = MapSource { items: HashMap::from([(
            "https://example.com/sub".to_string(),
            Ok(FetchedSubscription { content: r6_yaml(""), userinfo: None }),
        )]) };
        let mut kernel = node_kernel();
        let view = book.set_profile_auto_options("p1", true, false, 0);
        assert!(view.profiles[0].auto_test);
        assert_eq!(view.profiles[0].hide_threshold, 1, "threshold is clamped to 1..=10");
        assert_eq!(book.set_profile_auto_options("p1", true, false, 50).profiles[0].hide_threshold, 10);

        // Not the active profile and no kernel: never start one for a test.
        book.refresh_profile("p1", &source, &mut kernel);
        assert!(!book.take_auto_test("p1"));
        book.enable("p1", &source, &mut kernel);
        assert!(kernel.report_running);
        book.refresh_profile("p1", &source, &mut kernel);
        assert!(book.take_auto_test("p1"));
        assert!(!book.take_auto_test("p1"), "one request per update");

        // Auto test off: a successful live update asks for nothing.
        book.set_profile_auto_options("p1", false, false, 3);
        book.refresh_profile("p1", &source, &mut kernel);
        assert!(!book.take_auto_test("p1"));
        // A failed update asks for nothing either.
        book.set_profile_auto_options("p1", true, false, 3);
        book.refresh_profile("p1", &RejectSource, &mut kernel);
        assert!(!book.take_auto_test("p1"));
        kernel.report_running = false;
        book.refresh_profile("p1", &source, &mut kernel);
        assert!(!book.take_auto_test("p1"), "kernel down: skipped");
    }

    #[test]
    fn timeout_streaks_hide_nodes_but_keep_selected_and_one_per_group() {
        let dir = temp_dir("auto-hide");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("r6", &r6_yaml(""));
        // Hiding is off by default: streaks alone change nothing in the payload.
        book.record_auto_test("p1", &timeouts(&["a", "b", "c"]));
        book.record_auto_test("p1", &timeouts(&["a", "b", "c"]));
        assert!(hidden_names(&book.snapshot(), "Pick").is_empty());
        let plain = serde_json::to_string(&book.snapshot().node_catalog).unwrap();
        assert!(!plain.contains("auto_hidden"), "{plain}");

        book.set_profile_auto_options("p1", false, true, 2);
        let snapshot = book.snapshot();
        // `a` is Pick's selection and `c` is Solo's only member, so only `b` goes.
        assert_eq!(hidden_names(&snapshot, "Pick"), ["b"]);
        assert!(hidden_names(&snapshot, "Solo").is_empty());
        assert!(group(&snapshot.node_catalog, "Pick").nodes.iter().any(|node| !node.auto_hidden));

        // A success clears that node; a higher threshold shows it again.
        book.record_auto_test("p1", &[NodeDelay { name: "b".into(), delay_ms: Some(80) }]);
        assert!(hidden_names(&book.snapshot(), "Pick").is_empty());
        book.record_auto_test("p1", &timeouts(&["b"]));
        book.record_auto_test("p1", &timeouts(&["b"]));
        assert_eq!(hidden_names(&book.snapshot(), "Pick"), ["b"]);
        book.set_profile_auto_options("p1", false, true, 5);
        assert!(hidden_names(&book.snapshot(), "Pick").is_empty());

        // Streaks persist with the profile and the restore action clears them.
        book.set_profile_auto_options("p1", false, true, 2);
        let reopened = ProfileBook::open(&dir.0);
        assert_eq!(hidden_names(&reopened.snapshot(), "Pick"), ["b"]);
        book.restore_auto_hidden("p1");
        assert!(book.profiles[0].timeout_streaks.is_empty());
        assert!(hidden_names(&book.snapshot(), "Pick").is_empty());
    }

    #[test]
    fn a_refresh_drops_streaks_of_nodes_that_left_the_subscription() {
        let dir = temp_dir("streak-prune");
        let mut book = ProfileBook::open(&dir.0);
        book.add_subscription("https://example.com/sub");
        let mut source = MapSource { items: HashMap::from([(
            "https://example.com/sub".to_string(),
            Ok(FetchedSubscription { content: r6_yaml(""), userinfo: None }),
        )]) };
        let mut kernel = node_kernel();
        book.refresh_profile("p1", &source, &mut kernel);
        book.record_auto_test("p1", &timeouts(&["a", "b", "gone"]));
        assert_eq!(book.profiles[0].timeout_streaks.len(), 3);
        source.items.insert(
            "https://example.com/sub".to_string(),
            Ok(FetchedSubscription { content: r6_yaml("").replace("  - {name: b,", "  - {name: b2,").replace("[a, b, c]", "[a, b2, c]"), userinfo: None }),
        );
        // Pruning needs the live catalog (provider nodes): refresh the running profile.
        book.enable("p1", &source, &mut kernel);
        book.refresh_profile("p1", &source, &mut kernel);
        let names: Vec<&str> = book.profiles[0].timeout_streaks.keys().map(String::as_str).collect();
        assert_eq!(names, ["a"]);
    }

    #[test]
    fn auto_hidden_set_rules() {
        let view = |name: &str, now: &str, members: &[&str]| crate::nodes::NodeGroupView {
            name: name.into(),
            now: now.into(),
            nodes: members
                .iter()
                .map(|member| crate::nodes::NodeItemView {
                    name: member.to_string(),
                    selected: *member == now,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let streaks: BTreeMap<String, u8> =
            [("a".to_string(), 5), ("b".to_string(), 3), ("c".to_string(), 9)].into_iter().collect();
        // Every member of G2 times out: the lowest streak (b) stays visible.
        let groups = [view("G1", "x", &["x", "a", "b", "c"]), view("G2", "", &["a", "b", "c"])];
        let hidden = nodes::auto_hidden_nodes(&streaks, 3, &groups);
        assert_eq!(hidden.into_iter().collect::<Vec<_>>(), ["a", "c"]);
        // Below the threshold nothing hides; a fixed pin is never hidden.
        assert!(nodes::auto_hidden_nodes(&streaks, 10, &groups).is_empty());
        let mut pinned = view("G3", "", &["x", "c"]);
        pinned.fixed = Some("c".into());
        let hidden = nodes::auto_hidden_nodes(&streaks, 3, &[pinned]);
        assert!(!hidden.contains("c"));
        // The streak map is bounded.
        let mut many = BTreeMap::new();
        let flood: Vec<NodeDelay> = (0..MAX_TIMEOUT_STREAKS + 10)
            .map(|index| NodeDelay { name: format!("n{index}"), delay_ms: None })
            .collect();
        update_timeout_streaks(&mut many, &flood);
        assert_eq!(many.len(), MAX_TIMEOUT_STREAKS);
    }

    #[test]
    fn insecure_reasons_reach_node_items_only_while_marks_are_on() {
        let dir = temp_dir("insecure-marks");
        let mut book = ProfileBook::open(&dir.0);
        let yaml = "mixed-port: 7890\nproxies:\n  - {name: weak, type: ss, server: x.com, port: 1, cipher: rc4-md5, password: p}\n  - {name: good, type: trojan, server: x.com, port: 443, password: p}\nproxy-groups:\n  - {name: Pick, type: select, proxies: [weak, good]}\n";
        book.add_local("marks", yaml);
        let off = book.snapshot();
        assert!(group(&off.node_catalog, "Pick").nodes.iter().all(|node| node.insecure.is_none()));
        let payload = serde_json::to_string(&off.node_catalog).unwrap();
        assert!(!payload.contains("insecure"), "{payload}");

        book.set_insecure_marks(true);
        let on = book.snapshot();
        let pick = group(&on.node_catalog, "Pick");
        assert_eq!(pick.nodes[0].insecure.as_deref(), Some(&[nodes::INSECURE_WEAK_CIPHER.to_string()][..]));
        assert!(pick.nodes[1].insecure.is_none(), "secure nodes carry nothing");
        book.set_insecure_marks(false);
        assert_eq!(serde_json::to_string(&book.snapshot().node_catalog).unwrap(), payload);
    }

    #[test]
    fn node_probe_injects_hidden_group_and_loopback_listener_only_when_on() {
        let source = grouped_config() + "listeners:\n  - {name: own, type: socks, listen: 127.0.0.1, port: 1080}\n";
        let (base, base_port) = apply_settings(&source, &KernelSettings::default(), true).unwrap();
        // Off (with or without the kill switch) the YAML is byte-for-byte the same.
        let (off, off_port) =
            apply_settings(&source, &KernelSettings { kill_switch: true, ..Default::default() }, true).unwrap();
        assert_eq!(off, base);
        assert_eq!(off_port, base_port);
        assert!(!base.contains(nodes::PROBE_GROUP) && !base.contains(nodes::PROBE_LISTENER));

        let probe = KernelSettings { node_probe: true, ..Default::default() };
        let (on, on_port) = apply_settings(&source, &probe, true).unwrap();
        assert_eq!(on_port, base_port);
        let on_value: Value = serde_yaml::from_str(&on).unwrap();
        let base_value: Value = serde_yaml::from_str(&base).unwrap();
        let groups = on_value["proxy-groups"].as_sequence().unwrap();
        let base_groups = base_value["proxy-groups"].as_sequence().unwrap();
        assert_eq!(&groups[..base_groups.len()], &base_groups[..], "user groups untouched");
        let added = groups.last().unwrap();
        assert_eq!(added["name"].as_str(), Some(nodes::PROBE_GROUP));
        assert_eq!(added["type"].as_str(), Some("select"));
        assert_eq!(added["hidden"].as_bool(), Some(true));
        assert_eq!(added["include-all"].as_bool(), Some(true));
        let members: Vec<&str> = added["proxies"].as_sequence().unwrap().iter().filter_map(Value::as_str).collect();
        assert_eq!(members, ["manual", "auto", "DIRECT"]);
        let listeners = on_value["listeners"].as_sequence().unwrap();
        assert_eq!(listeners[0]["name"].as_str(), Some("own"), "profile listeners stay");
        let listener = &listeners[1];
        assert_eq!(listener["name"].as_str(), Some(nodes::PROBE_LISTENER));
        assert_eq!(listener["type"].as_str(), Some("mixed"));
        assert_eq!(listener["listen"].as_str(), Some("127.0.0.1"));
        assert_eq!(listener["proxy"].as_str(), Some(nodes::PROBE_GROUP));
        let port = probe_listener_port(&on_value).unwrap();
        assert!(port > 0);

        // Regenerating (a reload, mobile) keeps a single probe group / listener on the same port.
        let (again, _) = apply_settings(&on, &probe, false).unwrap();
        let again: Value = serde_yaml::from_str(&again).unwrap();
        assert_eq!(probe_listener_port(&again), Some(port));
        let count = |value: &Value, key: &str, name: &str| value[key].as_sequence().unwrap().iter()
            .filter(|item| item["name"].as_str() == Some(name)).count();
        assert_eq!(count(&again, "proxy-groups", nodes::PROBE_GROUP), 1);
        assert_eq!(count(&again, "listeners", nodes::PROBE_LISTENER), 1);
        assert!(probe_listener_port(&base_value).is_none());

        // The kill switch never forces a kernel reload by itself.
        if !KILL_SWITCH_IN_KERNEL_CONFIG {
            assert_eq!(
                KernelSettings { kill_switch: true, ..Default::default() }.kernel_part(),
                KernelSettings::default().kernel_part()
            );
        }
    }

    #[test]
    fn the_probe_group_stays_out_of_node_views() {
        let dir = temp_dir("probe-view");
        let mut book = ProfileBook::open(&dir.0);
        let (yaml, _) = apply_settings(&grouped_config(), &KernelSettings { node_probe: true, ..Default::default() }, true).unwrap();
        book.add_local("probe", &yaml);
        let snapshot = book.snapshot();
        assert!(snapshot.node_catalog.iter().all(|group| group.name != nodes::PROBE_GROUP));
        assert!(snapshot.node_catalog.iter().all(|group| group.nodes.iter().all(|node| node.name != nodes::PROBE_GROUP)));
        assert!(book.node_probe_port().is_none(), "off / kernel down: no probe port");
    }

    #[test]
    fn device_local_switches_stay_out_of_backups_and_new_fields_default_for_old_files() {
        let dir = temp_dir("r6-backup");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("r6", &r6_yaml(""));
        book.set_profile_auto_options("p1", true, true, 4);
        book.record_auto_test("p1", &timeouts(&["b"]));
        book.settings.node_probe = true;
        book.settings.kill_switch = true;
        book.persist();

        let backup = book.backup_state();
        assert!(!backup.settings.node_probe && !backup.settings.kill_switch);
        let text = serde_json::to_string(&backup).unwrap();
        assert!(!text.contains("node_probe") && !text.contains("kill_switch"), "{text}");
        let entry = &backup.profiles[0];
        assert!(entry.auto_test && entry.auto_hide_timeouts);
        assert_eq!(entry.hide_threshold, 4);
        assert_eq!(entry.timeout_streaks.get("b"), Some(&1));

        // Restoring never flips this device's switches, either way.
        let other = temp_dir("r6-backup-target");
        let mut target = ProfileBook::open(&other.0);
        target.apply_backup_state(backup.clone());
        assert!(!target.settings.node_probe && !target.settings.kill_switch);
        assert!(target.profiles[0].auto_test);
        assert_eq!(target.profiles[0].hide_threshold, 4);
        book.apply_backup_state(backup);
        assert!(book.settings.node_probe && book.settings.kill_switch);

        // Device-local switches survive a restart through profiles.json.
        let reopened = ProfileBook::open(&dir.0);
        assert!(reopened.settings.node_probe && reopened.settings.kill_switch);
        assert_eq!(reopened.profiles[0].timeout_streaks.get("b"), Some(&1));

        // Files written before these fields existed load with the defaults.
        let legacy_dir = temp_dir("r6-legacy");
        fs::write(
            legacy_dir.0.join("profiles.json"),
            r#"{"next_id":2,"active_id":null,"profiles":[{"id":"p1","name":"old","kind":"local","source":"","content":"mixed-port: 7890\n"}],"settings":{"mixed_port":7890}}"#,
        )
        .unwrap();
        let legacy = ProfileBook::open(&legacy_dir.0);
        assert_eq!(legacy.profiles.len(), 1);
        let profile = &legacy.profiles[0];
        assert!(!profile.auto_test && !profile.auto_hide_timeouts && profile.timeout_streaks.is_empty());
        assert_eq!(profile.hide_threshold, DEFAULT_HIDE_THRESHOLD);
        assert!(!legacy.settings.node_probe && !legacy.settings.kill_switch);
        assert_eq!(legacy.settings.mixed_port, Some(7890));
        let entry: ProfileBackupEntry = serde_json::from_str(
            r#"{"id":"p1","name":"old","kind":"local","source":"","content":""}"#,
        )
        .unwrap();
        assert_eq!(entry.hide_threshold, DEFAULT_HIDE_THRESHOLD);
        assert!(!entry.auto_test && entry.timeout_streaks.is_empty());
    }


    // ----- T5: Kill Switch, probe fallback, Android status (R1, R5, R6, R8) -----

    struct KsKernel {
        alive: bool,
        fail: bool,
        exit: Option<String>,
        starts: usize,
        last_yaml: String,
        /// Every start spawns a new process (a forced restart or a crash
        /// recovery); otherwise a running kernel hot-reloads in place.
        spawned: Option<Instant>,
        base: Instant,
    }

    impl KernelLaunch for KsKernel {
        fn start_or_reload(&mut self, yaml: &str) -> Result<(), String> {
            self.start_or_reload_with(yaml, false)
        }
        fn start_or_reload_with(&mut self, yaml: &str, force: bool) -> Result<(), String> {
            self.starts += 1;
            self.last_yaml = yaml.to_string();
            if self.fail {
                self.alive = false;
                self.spawned = None;
                return Err("启动失败".to_string());
            }
            if force || !self.alive {
                self.spawned = Some(self.base + Duration::from_millis(self.starts as u64));
            }
            self.alive = true;
            Ok(())
        }
        fn process_started(&self) -> Option<Instant> {
            self.spawned
        }
        fn select_packet_profile(&mut self, _yaml: &str) -> Result<(), String> {
            Ok(())
        }
        fn running(&mut self) -> bool {
            self.alive
        }
        fn take_exit_detail(&mut self) -> Option<String> {
            self.exit.take()
        }
    }

    impl KsKernel {
        fn new() -> Self {
            Self { alive: false, fail: false, exit: None, starts: 0, last_yaml: String::new(), spawned: None, base: Instant::now() }
        }
        fn crash(&mut self) {
            self.alive = false;
            self.spawned = None;
            self.exit = Some("退出码 9".to_string());
        }
    }

    #[derive(Default)]
    struct HoldTun {
        hold: bool,
        enabled: bool,
        releases: usize,
        rearms: usize,
        device: Option<String>,
    }

    impl TunGrant for HoldTun {
        fn authorize(&mut self) -> Result<bool, String> {
            Ok(true)
        }
        fn set_enabled(&mut self, enabled: bool) -> Result<(), String> {
            self.enabled = enabled;
            Ok(())
        }
        fn hold_kill_switch(&mut self) -> bool {
            self.hold && self.enabled
        }
        fn release_kill_switch(&mut self) {
            self.releases += 1;
        }
        fn set_kill_switch_device(&mut self, device: Option<String>) {
            self.device = device;
        }
        fn rearm_kill_switch(&mut self) {
            self.rearms += 1;
        }
    }

    #[derive(Default)]
    struct HoldVpn {
        hold: bool,
        open: bool,
        fail_establish: bool,
        holds: usize,
        resumes: usize,
        closes: usize,
    }

    impl VpnGrant for HoldVpn {
        fn authorize(&mut self) -> Result<bool, String> {
            Ok(true)
        }
        fn establish(&mut self, _filter: &takeover::AppFilter, _capture_ipv6: bool) -> Result<i32, String> {
            if self.fail_establish {
                return Err("VPN 没有建立".to_string());
            }
            self.open = true;
            Ok(7)
        }
        fn close(&mut self) -> Result<(), String> {
            self.open = false;
            self.closes += 1;
            Ok(())
        }
        fn hold_kill_switch(&mut self) -> bool {
            self.holds += 1;
            self.hold && self.open
        }
        fn resume_kill_switch(&mut self) {
            self.resumes += 1;
        }
    }

    fn desktop_tun_book(name: &str, kill_switch: bool) -> (TempDir, ProfileBook, KsKernel, MemoryProxy, HoldTun, MemoryVpn) {
        let dir = temp_dir(name);
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("a.yaml", &config(7890));
        let mut kernel = KsKernel::new();
        let mut proxy = MemoryProxy::default();
        let mut tun = HoldTun { hold: true, ..HoldTun::default() };
        let mut vpn = MemoryVpn::default();
        book.enable("p1", &RejectSource, &mut kernel);
        book.set_kill_switch(kill_switch, false, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        let on = book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(on.tun && on.connected && tun.enabled);
        (dir, book, kernel, proxy, tun, vpn)
    }

    #[test]
    fn kill_switch_keeps_a_crashed_desktop_tun_blocked_until_restore_network() {
        let (_dir, mut book, mut kernel, mut proxy, mut tun, mut vpn) = desktop_tun_book("ks-desktop", true);
        kernel.fail = true;
        kernel.crash();
        let blocked = book
            .recover_crashed_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn)
            .expect("a crash is handled");
        assert!(blocked.kill_switch_blocking, "fail-closed");
        assert!(blocked.tun, "the TUN takeover is kept");
        assert!(tun.enabled, "the block is not released");
        assert_eq!(tun.releases, 0);
        assert!(!blocked.connected);
        assert!(blocked.failure.as_deref().unwrap_or_default().contains("Kill Switch"));
        let json = serde_json::to_string(&blocked).unwrap();
        assert!(json.contains("\"kill_switch_blocking\":true"));

        // Restarts back off and the block stays while they fail.
        assert!(book.retry_kill_switch_restart(&mut kernel, &mut tun, &mut vpn).is_none(), "not due yet");
        book.kill_switch_block.as_mut().unwrap().next_retry_ms = 0;
        let starts = kernel.starts;
        let still = book.retry_kill_switch_restart(&mut kernel, &mut tun, &mut vpn).expect("a due retry runs");
        assert_eq!(kernel.starts, starts + 1);
        assert!(still.kill_switch_blocking);
        let block = book.kill_switch_block.clone().unwrap();
        assert_eq!(block.attempts, 1);
        assert!(block.next_retry_ms >= now_ms() + KILL_SWITCH_BACKOFF_MS[1] - 1_000);

        // 恢复网络 lifts the block first, then disconnects.
        let restored = book.restore_network(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!restored.kill_switch_blocking && !restored.connected && !restored.tun);
        assert_eq!(tun.releases, 1);
        assert!(!tun.enabled);
        assert!(restored.failure.is_none());
        assert!(!serde_json::to_string(&restored).unwrap().contains("kill_switch_blocking"));
    }

    #[test]
    fn a_successful_kill_switch_retry_reconnects_and_switching_off_releases() {
        let (_dir, mut book, mut kernel, mut proxy, mut tun, mut vpn) = desktop_tun_book("ks-retry", true);
        kernel.fail = true;
        kernel.crash();
        book.recover_crashed_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn).unwrap();
        assert!(book.kill_switch_blocking());
        kernel.fail = false;
        book.kill_switch_block.as_mut().unwrap().next_retry_ms = 0;
        let healed = book.retry_kill_switch_restart(&mut kernel, &mut tun, &mut vpn).unwrap();
        assert!(healed.connected && healed.kernel_running && healed.tun && !healed.kill_switch_blocking);
        assert!(book.retry_kill_switch_restart(&mut kernel, &mut tun, &mut vpn).is_none(), "nothing to retry");

        // Blocking again, then the switch goes off: the block is lifted.
        kernel.fail = true;
        kernel.crash();
        book.crash_recoveries = 0;
        book.recover_crashed_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn).unwrap();
        assert!(book.kill_switch_blocking());
        let off = book.set_kill_switch(false, false, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!off.kill_switch_blocking && !off.connected);
        assert!(tun.releases >= 1);
        assert!(!book.settings.kill_switch);
    }

    #[test]
    fn without_the_kill_switch_a_tun_crash_still_fails_open() {
        let (_dir, mut book, mut kernel, mut proxy, mut tun, mut vpn) = desktop_tun_book("ks-off", false);
        kernel.fail = true;
        kernel.crash();
        let released = book.recover_crashed_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn).unwrap();
        assert!(!released.kill_switch_blocking);
        assert!(!released.tun && !tun.enabled, "TUN released as before");
        assert!(released.failure.as_deref().unwrap_or_default().contains("异常退出"));

        // A platform that cannot hold the block also fails open.
        let (_dir, mut book, mut kernel, mut proxy, mut tun, mut vpn) = desktop_tun_book("ks-nohold", true);
        tun.hold = false;
        kernel.fail = true;
        kernel.crash();
        let released = book.recover_crashed_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn).unwrap();
        assert!(!released.kill_switch_blocking && !released.tun);
    }

    #[test]
    fn android_kill_switch_holds_the_vpn_fd_and_resumes_after_restart() {
        let dir = temp_dir("ks-android");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.add_local("a.yaml", &config(7890));
        let mut kernel = KsKernel::new();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = HoldVpn { hold: true, ..HoldVpn::default() };
        book.enable("p1", &RejectSource, &mut kernel);
        book.set_kill_switch(true, true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(book.kill_switch_settings(), (true, true));
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.connected && connected.vpn && vpn.open);

        vpn.fail_establish = true;
        kernel.crash();
        let blocked = book.recover_crashed_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn).unwrap();
        assert!(blocked.kill_switch_blocking && blocked.vpn);
        assert_eq!(vpn.holds, 1);
        assert_eq!(vpn.closes, 0, "the tunnel fd stays open");
        assert!(vpn.open);

        vpn.fail_establish = false;
        book.kill_switch_block.as_mut().unwrap().next_retry_ms = 0;
        let healed = book.retry_kill_switch_restart(&mut kernel, &mut tun, &mut vpn).unwrap();
        assert!(healed.connected && healed.vpn && !healed.kill_switch_blocking);
        assert_eq!(vpn.resumes, 1);

        // A user disconnect while blocking closes the held tunnel.
        vpn.fail_establish = true;
        kernel.crash();
        book.crash_recoveries = 1;
        book.recover_crashed_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn).unwrap();
        assert!(book.kill_switch_blocking());
        let off = book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!off.kill_switch_blocking && !off.vpn && !vpn.open);
    }

    #[test]
    fn the_kill_switch_is_device_local_and_guarded_from_settings_saves() {
        let dir = temp_dir("ks-device");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("a.yaml", &config(7890));
        let mut kernel = KsKernel::new();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        // A generic settings save cannot switch it on.
        let mut settings = book.settings.clone();
        settings.kill_switch = true;
        settings.kill_switch_allow_lan = true;
        book.save_settings(settings, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(book.kill_switch_settings(), (false, false));
        book.set_kill_switch(true, true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(book.kill_switch_settings(), (true, true));
        // …nor off.
        let mut settings = book.settings.clone();
        settings.kill_switch = false;
        book.save_settings(settings, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(book.kill_switch_settings(), (true, true));
        let backup = serde_json::to_string(&book.backup_state()).unwrap();
        assert!(!backup.contains("kill_switch"), "{backup}");
        assert_eq!(ProfileBook::open(&dir.0).kill_switch_settings(), (true, true));
    }

    #[test]
    fn linux_kernel_config_carries_the_kill_switch_only_with_tun_on() {
        let tun_on = "mixed-port: 7890\ntun:\n  enable: true\n  auto-route: true\n";
        assert_eq!(apply_kernel_kill_switch(tun_on, false, true).unwrap(), tun_on, "off: unchanged");
        let on: Value = serde_yaml::from_str(&apply_kernel_kill_switch(tun_on, true, true).unwrap()).unwrap();
        assert_eq!(on["tun"]["kill-switch"].as_bool(), Some(true));
        assert_eq!(on["tun"]["kill-switch-allow-lan"].as_bool(), Some(true));
        assert_eq!(on["tun"]["auto-route"].as_bool(), Some(true));
        let tun_off = "mixed-port: 7890\ntun:\n  enable: false\n";
        assert_eq!(apply_kernel_kill_switch(tun_off, true, false).unwrap(), tun_off);
        let kernel_changes = KernelSettings { kill_switch: true, ..Default::default() }.kernel_part()
            != KernelSettings::default().kernel_part();
        assert_eq!(kernel_changes, KILL_SWITCH_IN_KERNEL_CONFIG, "only Linux reloads for the switch");
    }

    #[test]
    fn kill_switch_backoff_grows_and_caps() {
        assert_eq!(kill_switch_backoff(0), 2_000);
        assert_eq!(kill_switch_backoff(1), 5_000);
        assert_eq!(kill_switch_backoff(4), 60_000);
        assert_eq!(kill_switch_backoff(400), 60_000);
    }

    #[test]
    fn a_probe_listener_that_breaks_the_launch_is_dropped_and_connecting_still_works() {
        struct ProbeHostileKernel {
            alive: bool,
            starts: usize,
            last_yaml: String,
        }
        impl KernelLaunch for ProbeHostileKernel {
            fn start_or_reload(&mut self, yaml: &str) -> Result<(), String> {
                self.starts += 1;
                self.last_yaml = yaml.to_string();
                if yaml.contains(nodes::PROBE_LISTENER) {
                    self.alive = false;
                    return Err("listen 127.0.0.1: address in use".to_string());
                }
                self.alive = true;
                Ok(())
            }
            fn running(&mut self) -> bool {
                self.alive
            }
        }
        let dir = temp_dir("probe-fallback");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local("a.yaml", &grouped_config());
        book.settings.node_probe = true;
        let mut kernel = ProbeHostileKernel { alive: false, starts: 0, last_yaml: String::new() };
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        book.enable("p1", &RejectSource, &mut kernel);
        let snapshot = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(snapshot.connected, "{:?}", snapshot.failure);
        assert!(!kernel.last_yaml.contains(nodes::PROBE_LISTENER));
        assert!(book.node_probe_port().is_none(), "per-node checks report unavailable");
        // Toggling the switch gives the listener another chance.
        let mut settings = book.settings.clone();
        settings.node_probe = false;
        book.save_settings(settings, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!book.node_probe_suppressed);
    }

    #[test]
    fn a_refresh_without_a_live_catalog_keeps_provider_streaks() {
        let dir = temp_dir("streak-keep");
        let mut book = ProfileBook::open(&dir.0);
        book.add_subscription("https://example.com/sub");
        let source = MapSource { items: HashMap::from([(
            "https://example.com/sub".to_string(),
            Ok(FetchedSubscription { content: r6_yaml(""), userinfo: None }),
        )]) };
        let mut kernel = node_kernel();
        book.refresh_profile("p1", &source, &mut kernel);
        book.record_auto_test("p1", &timeouts(&["a", "provider-node"]));
        book.refresh_profile("p1", &source, &mut kernel);
        assert!(book.profiles[0].timeout_streaks.contains_key("provider-node"), "not live: nothing pruned");
    }

    #[test]
    fn idle_with_every_new_switch_off_adds_no_work() {
        let dir = temp_dir("idle-off");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("a.yaml", &grouped_config());
        let settings = KernelSettings::default();
        assert!(!settings.node_probe && !settings.kill_switch && !settings.kill_switch_allow_lan);
        let (yaml, _) = apply_settings(&grouped_config(), &settings, true).unwrap();
        assert!(!yaml.contains(nodes::PROBE_GROUP) && !yaml.contains("kill-switch"));
        let mut kernel = KsKernel::new();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        assert!(!book.kill_switch_blocking());
        assert!(book.retry_kill_switch_restart(&mut kernel, &mut tun, &mut vpn).is_none());
        assert_eq!(kernel.starts, 0, "no restart attempt without a block");
        assert!(!book.take_auto_test("p1"));
        assert!(book.node_probe_port().is_none());
        assert!(!serde_json::to_string(&book.snapshot()).unwrap().contains("kill_switch_blocking"));
    }

    #[test]
    fn android_status_carries_the_hero_exit_node_its_cached_delay_and_the_mode() {
        let item = |name: &str, delay: Option<u64>| nodes::NodeItemView {
            name: name.into(),
            delay_ms: delay,
            ..Default::default()
        };
        let group = |name: &str, now: &str, members: Vec<nodes::NodeItemView>| NodeGroupView {
            name: name.into(),
            now: now.into(),
            nodes: members,
            ..Default::default()
        };
        let catalog = vec![
            group("Proxy", "Auto", vec![item("Auto", None), item("HK", Some(80))]),
            group("Auto", "HK", vec![item("HK", Some(80)), item("JP", None)]),
            group("GLOBAL", "JP", vec![item("Proxy", None), item("JP", None)]),
        ];
        assert_eq!(hero_exit_node(&catalog, Some("rule")), (Some("HK".into()), Some(80)));
        assert_eq!(hero_exit_node(&catalog, Some("global")), (Some("JP".into()), None));
        assert_eq!(hero_exit_node(&catalog, Some("direct")), (None, None));
        assert_eq!(hero_exit_node(&[], Some("rule")), (None, None));

        let dir = temp_dir("android-link");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("a.yaml", &grouped_config());
        let idle = book.link_status();
        assert!(idle.node.is_none() && idle.delay_ms.is_none());
    }

    // ----- T5-A2 review fixes -----

    #[test]
    fn connecting_from_a_kill_switch_block_keeps_blocking_until_the_kernel_runs() {
        let (_dir, mut book, mut kernel, mut proxy, mut tun, mut vpn) = desktop_tun_book("ks-reconnect", true);
        kernel.fail = true;
        kernel.crash();
        book.recover_crashed_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn).unwrap();
        assert!(book.kill_switch_blocking());

        // A failing start from the blocked state never opens the network.
        let starts = kernel.starts;
        let failed = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(kernel.starts, starts + 1, "connect is an immediate restart attempt");
        assert!(failed.kill_switch_blocking && !failed.connected);
        assert_eq!(tun.releases, 0, "the platform block is never released");
        assert!(tun.enabled && failed.tun, "the TUN takeover stays");

        // Once the kernel runs the block record goes, still without a release.
        kernel.fail = false;
        let healed = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(healed.connected && healed.kernel_running && healed.tun && !healed.kill_switch_blocking);
        assert_eq!(tun.releases, 0);
        assert!(tun.enabled);
        assert!(healed.failure.is_none());
    }

    #[test]
    fn android_connect_from_a_block_keeps_the_held_tunnel_on_failure() {
        let dir = temp_dir("ks-android-reconnect");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.add_local("a.yaml", &config(7890));
        let mut kernel = KsKernel::new();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = HoldVpn { hold: true, ..HoldVpn::default() };
        book.enable("p1", &RejectSource, &mut kernel);
        book.set_kill_switch(true, false, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        vpn.fail_establish = true;
        kernel.crash();
        book.recover_crashed_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn).unwrap();
        let failed = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(failed.kill_switch_blocking);
        assert_eq!(vpn.closes, 0, "the held fd stays open");
        assert_eq!(vpn.resumes, 0);
        vpn.fail_establish = false;
        let healed = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(healed.connected && !healed.kill_switch_blocking);
        assert_eq!(vpn.resumes, 1);
    }

    #[test]
    fn the_block_reason_follows_the_block() {
        let (_dir, mut book, mut kernel, mut proxy, mut tun, mut vpn) = desktop_tun_book("ks-reason", true);
        assert!(book.kill_switch_block_reason().is_none());
        kernel.fail = true;
        kernel.crash();
        book.recover_crashed_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn).unwrap();
        assert!(book.kill_switch_block_reason().is_some_and(|reason| reason.contains("Kill Switch")));
        book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(book.kill_switch_block_reason().is_none() && !book.kill_switch_blocking());
    }

    #[test]
    fn the_android_hero_is_rebuilt_only_when_its_inputs_change() {
        let dir = temp_dir("hero-cache");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("a.yaml", &grouped_config());
        let mut kernel = KsKernel::new();
        book.enable("p1", &RejectSource, &mut kernel);
        book.connected = true;
        let first = book.link_status();
        assert!(first.node.is_some(), "{first:?}");
        for _ in 0..5 {
            assert_eq!(book.link_status().node, first.node);
        }
        assert_eq!(book.hero_builds.load(Ordering::Relaxed), 1, "ticks reuse the cached hero");
        book.profiles[0].selected.insert("manual".into(), "a-node".into());
        let switched = book.link_status();
        assert_eq!(book.hero_builds.load(Ordering::Relaxed), 2);
        assert_eq!(switched.node.as_deref(), Some("a-node"));
        book.mode = Some("global".into());
        book.link_status();
        assert_eq!(book.hero_builds.load(Ordering::Relaxed), 3, "a mode change recomputes");
        book.delays
            .entry("p1".into()).or_default()
            .entry("manual".into()).or_default()
            .insert("a-node".into(), DelayMark { delay_ms: Some(42), failed: false });
        book.link_status();
        assert_eq!(book.hero_builds.load(Ordering::Relaxed), 4, "a new delay recomputes");
        book.connected = false;
        assert!(book.link_status().node.is_none());
        assert_eq!(book.hero_builds.load(Ordering::Relaxed), 4, "disconnected builds nothing");
    }

    #[test]
    fn apple_extension_failure_with_the_kill_switch_reports_a_block() {
        let dir = temp_dir("ks-apple");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::MacPacketTunnel);
        book.settings.kill_switch = true;
        // Tunnel seen up, then stopped by an extension error.
        book.connected = true;
        book.packet_session_state = PacketSessionState::Connected;
        book.observe_packet_kill_switch(None);
        book.connected = false;
        book.packet_session_state = PacketSessionState::Disconnected;
        book.observe_packet_kill_switch(Some("extension crashed"));
        assert!(book.kill_switch_blocking());
        assert!(book.snapshot().kill_switch_blocking);
        assert!(book.kill_switch_block_reason().is_some_and(|reason| reason.contains("extension crashed")));
        let mut kernel = KsKernel::new();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        assert!(book.retry_kill_switch_restart(&mut kernel, &mut tun, &mut vpn).is_none(), "Billow never restarts it");
        // The system brought the tunnel back: the block ends.
        book.connected = true;
        book.packet_session_state = PacketSessionState::Connected;
        book.observe_packet_kill_switch(None);
        assert!(!book.kill_switch_blocking() && book.home_failure.is_none());

        // A user stop (no extension error, or an explicit disconnect) never blocks.
        book.connected = false;
        book.packet_session_state = PacketSessionState::Disconnected;
        book.observe_packet_kill_switch(None);
        assert!(!book.kill_switch_blocking());
        book.connected = true;
        book.packet_session_state = PacketSessionState::Connected;
        book.observe_packet_kill_switch(None);
        book.note_packet_user_disconnect();
        book.connected = false;
        book.packet_session_state = PacketSessionState::Disconnected;
        book.observe_packet_kill_switch(Some("stopped"));
        assert!(!book.kill_switch_blocking());

        // Without the switch an extension failure is just a failure.
        book.settings.kill_switch = false;
        book.connected = true;
        book.packet_session_state = PacketSessionState::Connected;
        book.observe_packet_kill_switch(None);
        book.connected = false;
        book.packet_session_state = PacketSessionState::Disconnected;
        book.observe_packet_kill_switch(Some("extension crashed"));
        assert!(!book.kill_switch_blocking());
    }

    // ----- T5-A3 review fixes -----

    fn mac_blocked_book(name: &str) -> (TempDir, ProfileBook, KsKernel) {
        let dir = temp_dir(name);
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::MacPacketTunnel);
        book.add_local("a.yaml", &config(7890));
        let mut kernel = KsKernel::new();
        book.enable("p1", &RejectSource, &mut kernel);
        book.settings.kill_switch = true;
        book.connected = true;
        book.packet_session_state = PacketSessionState::Connected;
        book.observe_packet_kill_switch(None);
        book.connected = false;
        book.packet_session_state = PacketSessionState::Disconnected;
        book.observe_packet_kill_switch(Some("extension crashed (code 6)"));
        assert!(book.kill_switch_blocking());
        (dir, book, kernel)
    }

    #[test]
    fn mac_packet_tunnel_connect_from_a_mirrored_block_starts_the_tunnel() {
        let (_dir, mut book, mut kernel) = mac_blocked_book("ks-mac-connect");
        let mut proxy = MemoryProxy::default();
        let mut tun = HoldTun::default();
        let mut vpn = MemoryVpn::default();
        let starts = kernel.starts;
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(kernel.starts, starts + 1, "connect starts the tunnel");
        assert!(!connected.kill_switch_blocking && !book.kill_switch_blocking());
        assert!(connected.failure.is_none());
        assert_eq!(tun.releases + tun.rearms, 0, "no desktop block is touched");
        // The guardian never retries an Apple block, even a stale one.
        book.kill_switch_block = Some(KillSwitchBlock { attempts: 0, next_retry_ms: 0 });
        let starts = kernel.starts;
        assert!(book.retry_kill_switch_restart(&mut kernel, &mut tun, &mut vpn).is_none());
        assert_eq!(kernel.starts, starts);
        let block = book.kill_switch_block.clone().unwrap();
        assert_eq!((block.attempts, block.next_retry_ms), (0, 0), "the schedule is left alone");
    }

    #[test]
    fn mac_packet_tunnel_connect_from_a_block_reports_a_failed_start_without_blocking() {
        let (_dir, mut book, mut kernel) = mac_blocked_book("ks-mac-connect-fail");
        kernel.fail = true;
        let mut proxy = MemoryProxy::default();
        let mut tun = HoldTun::default();
        let mut vpn = MemoryVpn::default();
        let starts = kernel.starts;
        let failed = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(kernel.starts, starts + 1, "a start was attempted");
        assert!(!failed.kill_switch_blocking && !failed.connected);
        assert!(failed.failure.is_some(), "the start failure is reported as usual");
    }

    #[test]
    fn a_fail_closed_restart_rearms_the_block_for_the_current_adapter() {
        let (_dir, mut book, mut kernel, mut proxy, mut tun, mut vpn) = desktop_tun_book("ks-rearm-restart", true);
        assert_eq!(tun.rearms, 0, "connecting arms through set_enabled, not a re-arm");
        kernel.fail = true;
        kernel.crash();
        book.recover_crashed_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn).unwrap();
        book.kill_switch_block.as_mut().unwrap().next_retry_ms = 0;
        book.retry_kill_switch_restart(&mut kernel, &mut tun, &mut vpn).unwrap();
        assert_eq!(tun.rearms, 0, "a failed restart keeps the old block as is");
        kernel.fail = false;
        book.kill_switch_block.as_mut().unwrap().next_retry_ms = 0;
        let healed = book.retry_kill_switch_restart(&mut kernel, &mut tun, &mut vpn).unwrap();
        assert!(healed.connected && !healed.kill_switch_blocking);
        assert_eq!(tun.rearms, 1, "re-armed for the restarted kernel's adapter");
        assert_eq!(tun.device, book.tun_device());
        assert_eq!(tun.releases, 0, "never opened in between");
        book.rearm_kill_switch_if_due(&mut tun);
        assert_eq!(tun.rearms, 1, "nothing else is due");
    }

    #[test]
    fn a_tun_reload_that_respawns_the_kernel_rearms_the_block() {
        let (_dir, mut book, mut kernel, mut proxy, mut tun, mut vpn) = desktop_tun_book("ks-rearm-reload", true);
        book.rearm_kill_switch_if_due(&mut tun);
        assert_eq!(tun.rearms, 0, "set_tun already armed");
        // A forced restart respawns the TUN kernel.
        book.restart_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn).unwrap();
        book.rearm_kill_switch_if_due(&mut tun);
        assert_eq!(tun.rearms, 1);
        assert_eq!(tun.device.as_deref(), book.tun_device().as_deref());
        book.rearm_kill_switch_if_due(&mut tun);
        assert_eq!(tun.rearms, 1, "once per respawn");
        // A hot reload keeps the process and its adapter.
        let starts = kernel.starts;
        let _ = book.reload(&mut kernel, true, None);
        assert_eq!(kernel.starts, starts + 1);
        book.rearm_kill_switch_if_due(&mut tun);
        assert_eq!(tun.rearms, 1, "same process: nothing to re-arm");

        // Without the Kill Switch a respawn arms nothing.
        let (_dir, mut book, mut kernel, mut proxy, mut tun, mut vpn) = desktop_tun_book("ks-rearm-off", false);
        book.restart_kernel(&mut kernel, &mut proxy, &mut tun, &mut vpn).unwrap();
        book.rearm_kill_switch_if_due(&mut tun);
        assert_eq!(tun.rearms, 0);
    }

    #[test]
    fn apple_stop_with_a_warning_seen_while_up_is_not_an_extension_failure() {
        let dir = temp_dir("ks-apple-warning");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::MacPacketTunnel);
        book.settings.kill_switch = true;
        let up = |book: &mut ProfileBook, error: Option<&str>| {
            book.connected = true;
            book.packet_session_state = PacketSessionState::Connected;
            book.observe_packet_kill_switch(error);
        };
        let down = |book: &mut ProfileBook, error: Option<&str>| {
            book.connected = false;
            book.packet_session_state = PacketSessionState::Disconnected;
            book.observe_packet_kill_switch(error);
        };
        // A stale failure from an earlier session, then a healthy start with a
        // non-fatal engine warning, then a stop from Settings that writes the
        // same warning into the status file: no block.
        down(&mut book, Some("old crash (code 6)"));
        up(&mut book, Some("loopback listen 127.0.0.1:0 failed"));
        down(&mut book, Some("loopback listen 127.0.0.1:0 failed (code 7)"));
        assert!(!book.kill_switch_blocking(), "a user stop with a known warning");
        // The next session forgets that warning: a failure with new text blocks.
        up(&mut book, None);
        down(&mut book, Some("rust packet pump stopped (code 6)"));
        assert!(book.kill_switch_blocking());
        assert!(book.kill_switch_block_reason().is_some_and(|reason| reason.contains("rust packet pump stopped")));
        up(&mut book, None);
        assert!(!book.kill_switch_blocking());
        // The previous session's warning no longer excuses a stop.
        down(&mut book, Some("loopback listen 127.0.0.1:0 failed (code 7)"));
        assert!(book.kill_switch_blocking());
    }

    #[test]
    fn packet_error_core_drops_only_the_host_code_suffix() {
        assert_eq!(packet_error_core("boom (code 6)"), "boom");
        assert_eq!(packet_error_core(" boom (code -1) "), "boom");
        assert_eq!(packet_error_core("boom"), "boom");
        assert_eq!(packet_error_core("boom (code x)"), "boom (code x)");
        assert_eq!(packet_error_core("boom (code )"), "boom (code )");
    }

    #[test]
    fn ios_restore_network_lifts_the_mirrored_block_without_a_local_takeover() {
        let dir = temp_dir("ks-ios-restore");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Ios);
        book.settings.kill_switch = true;
        book.connected = true;
        book.packet_session_state = PacketSessionState::Connected;
        book.observe_packet_kill_switch(None);
        book.connected = false;
        book.packet_session_state = PacketSessionState::Disconnected;
        book.observe_packet_kill_switch(Some("provider failed"));
        assert!(book.kill_switch_blocking());
        let mut kernel = KsKernel::new();
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let restored = book.restore_network(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!restored.kill_switch_blocking && restored.failure.is_none());
    }

    #[test]
    fn a_background_test_with_the_kernel_down_is_a_silent_skip() {
        let dir = temp_dir("auto-test-down");
        let mut book = ProfileBook::open(&dir.0);
        book.add_local("a.yaml", &grouped_config());
        let mut kernel = KsKernel::new();
        book.enable("p1", &RejectSource, &mut kernel);
        assert!(book.nodes_error.is_none());
        assert!(book.prepare_background_node_test(NodeTestScope::All, &mut kernel, None).is_none());
        assert!(book.nodes_error.is_none(), "no KERNEL_DOWN for a test nobody asked for");
        // A manual test still reports it.
        assert!(matches!(book.prepare_node_test(NodeTestScope::All, &mut kernel, None), NodeTestPrep::Immediate(_)));
        assert_eq!(book.nodes_error.as_deref(), Some(KERNEL_DOWN));
    }

    #[test]
    fn the_kill_switch_permits_the_adapter_the_kernel_actually_creates() {
        let dir = temp_dir("tun-device");
        let mut book = ProfileBook::open(&dir.0);
        assert_eq!(book.tun_device().as_deref(), Some("Meta"), "Mihomo default");
        book.engine = Engine::Rust;
        assert_eq!(book.tun_device().as_deref(), Some("Billow"), "Billow Rust default");
        book.runtime_base = Some("tun:\n  enable: true\n  device: wintun-sub\n".into());
        assert_eq!(book.tun_device().as_deref(), Some("wintun-sub"), "the running config");
        book.settings.tun.device = " Custom ".into();
        assert_eq!(book.tun_device().as_deref(), Some("Custom"), "the configured name wins");
    }
}
