//! Clash-style YAML loading for the first slice of the kernel.
//!
//! Parsing is strict: every top-level key, every rule and every rule field is
//! checked against an explicit capability list. Anything this slice cannot
//! honour is reported as [`ConfigError::Unsupported`] (or
//! [`ConfigError::Invalid`] for malformed input) so a caller never gets a
//! silently reduced configuration.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;


use sha2::{Digest, Sha256};

pub use crate::process::FindProcessMode;

/// Top-level keys understood by the first slice. Everything else fails.
pub const SUPPORTED_TOP_LEVEL_KEYS: &[&str] = &[
    "mixed-port",
    "socks-port",
    "port",
    "redir-port",
    "tproxy-port",
    "allow-lan",
    "inbound-tfo",
    "inbound-mptcp",
    "keep-alive-idle",
    "keep-alive-interval",
    "disable-keep-alive",
    "lan-allowed-ips",
    "lan-disallowed-ips",
    "skip-auth-prefixes",
    "bind-address",
    "global-client-fingerprint",
    "mode",
    "unified-delay",
    "find-process-mode",
    "log-level",
    "interface-name",
    "routing-mark",
    "global-ua",
    "etag-support",
    "rules",
    "rule-providers",
    "proxy-providers",
    "proxy-groups",
    "profile",
    "experimental",
    "sub-rules",
    "geodata-mode",
    "geodata-loader",
    "geosite-matcher",
    "geox-url",
    "geo-auto-update",
    "geo-update-interval",
    "hosts",
    "dns",
    "sniffer",
    "ipv6",
    "external-controller",
    "external-controller-routing-mark",
    "external-controller-unix",
    "external-controller-pipe",
    "external-ui",
    "external-ui-name",
    "external-ui-url",
    "listeners",
    "tunnels",
    "external-controller-tls",
    "external-controller-cors",
    "external-doh-server",
    "secret",
    "tun",
    "x-billow-app-rules",
];
/// Top-level keys the pinned `RawConfig` declares but this kernel does not
/// implement. They fail with `[unsupported]`; a key outside both lists is not a
/// Mihomo key at all and is ignored exactly as Mihomo's decoder ignores it (R2:
/// a valid configuration must load).
pub const KNOWN_UNSUPPORTED_TOP_LEVEL_KEYS: &[&str] = &[
    "ss-config", "vmess-config",
    "ntp", "tuic-server",
    "iptables"
];

/// Rule types understood by the kernel. `IP-ASN` needs `ASN.mmdb`; the other
/// types only need the destination metadata the inbound already knows.
pub const SUPPORTED_RULE_TYPES: &[&str] = &[
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-REGEX",
    "DOMAIN-WILDCARD",
    "GEOSITE",
    "GEOIP",
    "SRC-GEOIP",
    "IP-ASN",
    "SRC-IP-ASN",
    "IP-CIDR",
    "IP-CIDR6",
    "SRC-IP-CIDR",
    "IP-SUFFIX",
    "SRC-IP-SUFFIX",
    "SRC-PORT",
    "DST-PORT",
    "IN-PORT",
    "DSCP",
    "UID",
    "PROCESS-NAME",
    "PROCESS-PATH",
    "PROCESS-NAME-REGEX",
    "PROCESS-PATH-REGEX",
    "PROCESS-NAME-WILDCARD",
    "PROCESS-PATH-WILDCARD",
    "NETWORK",
    "IN-TYPE",
    "IN-NAME",
    "IN-USER",
    "REMATCH-NAME",
    "SUB-RULE",
    "AND",
    "OR",
    "NOT",
    "RULE-SET",
    "MATCH",
];
/// Outbound names understood by the first slice.
pub const SUPPORTED_OUTBOUNDS: &[&str] = &["DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE", "PASS", "PASS-RULE"];

/// Mihomo leaves each unspecified standard listener disabled.
pub const DEFAULT_PORT: u16 = 0;

/// Error returned by [`load_config`]. Each variant maps to a stable string tag
/// in [`ConfigError::tag`] so hosts can map failures to UI states.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("invalid YAML: {0}")]
    Invalid(String),
    #[error("invalid configuration: {0}")]
    InvalidValue(String),
    #[error("unsupported configuration: {0}")]
    Unsupported(String),
    /// A referenced item (a `dialer-proxy` target) does not exist in the
    /// configuration: Mihomo also rejects such a file.
    #[error("configuration error: {0}")]
    ConfigFailed(String),
}

impl ConfigError {
    /// Stable machine-readable tag: `invalid_yaml`, `invalid_value` or `unsupported`.
    pub fn tag(&self) -> &'static str {
        match self {
            ConfigError::Invalid(_) => "invalid_yaml",
            ConfigError::InvalidValue(_) => "invalid_value",
            ConfigError::Unsupported(_) => "unsupported",
            ConfigError::ConfigFailed(_) => "invalid_value",
        }
    }
}

/// One parsed rule. `Matcher` is evaluated against the destination host (lowercased),
/// the destination IP (if known before connecting) and the geosite database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub matcher: Matcher,
    pub action: Action,
    /// Kept for callers that inspect `no-resolve`; the boolean is also part of
    /// the IP/GEOIP/IP-ASN/RULE-SET matcher.
    pub no_resolve: bool,
}

/// Connection network as reported by the inbound (`NETWORK` rules).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkKind {
    Tcp,
    Udp,
}

impl NetworkKind {
    pub fn as_str(self) -> &'static str {
        match self {
            NetworkKind::Tcp => "tcp",
            NetworkKind::Udp => "udp",
        }
    }
}

/// Inbound listener type used by `IN-TYPE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InType {
    /// Plain HTTP proxy requests; the pinned mixed listener reports CONNECT as
    /// `HTTPS`, so this variant only matches a non-CONNECT request.
    Http,
    /// HTTP CONNECT (`listener/http` reports `C.HTTPS` for it).
    Https,
    /// Rule alias matching both SOCKS protocols.
    Socks,
    Socks4,
    Socks5,
    Naive,
    Hysteria2,
    Tsubasa,
    Inner,
    Tunnel,
    Redir,
    Tproxy,
    /// A device TUN / Packet Tunnel (the pinned `C.TUN`, matched by the
    /// `device-vpn` iOS Packet Tunnel and Android VpnService data planes;
    /// desktop TUN is T6).
    Tun,
}

impl InType {
    pub fn as_str(self) -> &'static str {
        match self {
            InType::Naive => "NAIVE",
            InType::Hysteria2 => "HYSTERIA2",
            InType::Tsubasa => "TSUBASA",
            InType::Http => "HTTP",
            InType::Https => "HTTPS",
            InType::Socks => "SOCKS",
            InType::Socks4 => "SOCKS4",
            InType::Socks5 => "SOCKS5",
            InType::Tunnel => "TUNNEL",
            InType::Redir => "REDIR",
            InType::Tproxy => "TPROXY",
            InType::Inner => "INNER",
            InType::Tun => "TUN",
        }
    }
}

/// Which port a port rule inspects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortKind {
    Dst,
    Src,
    In,
}

/// One inclusive range of a port rule payload (`200`, `200-400`, `200/302`).
pub type PortRange = (u16, u16);

/// Process metadata matched by PROCESS-NAME/PROCESS-PATH and their regex forms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessKind {
    Name,
    Path,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Matcher {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainRegex(String),
    DomainWildcard(String),
    GeoSite(String),
    GeoIp {
        country: String,
        source: bool,
        no_resolve: bool,
    },
    IpAsn {
        asn: String,
        source: bool,
        no_resolve: bool,
    },
    IpCidr {
        net: ipnet_like::IpNet,
        source: bool,
        no_resolve: bool,
    },
    IpSuffix {
        net: ipnet_like::IpNet,
        source: bool,
        no_resolve: bool,
    },
    Port {
        kind: PortKind,
        ranges: Vec<PortRange>,
    },
    Dscp { payload: String, ranges: Vec<(u8, u8)> },
    Uid { payload: String, ranges: Vec<(u32, u32)> },
    Network(NetworkKind),
    InType(Vec<InType>),
    InName(String),
    InUser(String),
    RematchName(String),
    Process {
        kind: ProcessKind,
        pattern: String,
        regex: bool,
    },
    /// `PROCESS-NAME-WILDCARD`/`PROCESS-PATH-WILDCARD`: the pinned
    /// `component/wildcard` semantics (`*` any run, `?` one byte), compared
    /// case-insensitively like `PROCESS-NAME`.
    ProcessWildcard {
        kind: ProcessKind,
        pattern: String,
    },
    RuleSet {
        name: String,
        source: bool,
        no_resolve: bool,
    },
    /// `SUB-RULE,(<gate>),<name>`: the gate decides whether the named sub-rule
    /// list is consulted, and that list selects the outbound.
    SubRule {
        gate: Box<Rule>,
        name: String,
    },
    And(Vec<Rule>),
    Or(Vec<Rule>),
    Not(Box<Rule>),
    /// Unconditional final rule (`MATCH`).
    Match,
}

impl fmt::Display for Matcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Matcher::Domain(v) => write!(f, "DOMAIN,{v}"),
            Matcher::DomainSuffix(v) => write!(f, "DOMAIN-SUFFIX,{v}"),
            Matcher::DomainKeyword(v) => write!(f, "DOMAIN-KEYWORD,{v}"),
            Matcher::DomainRegex(v) => write!(f, "DOMAIN-REGEX,{v}"),
            Matcher::DomainWildcard(v) => write!(f, "DOMAIN-WILDCARD,{v}"),
            Matcher::GeoSite(v) => write!(f, "GEOSITE,{v}"),
            Matcher::GeoIp {
                country,
                source,
                no_resolve,
            } => write!(
                f,
                "{}{country}{}",
                if *source { "SRC-GEOIP," } else { "GEOIP," },
                if *no_resolve { ",no-resolve" } else { "" }
            ),
            Matcher::IpAsn {
                asn,
                source,
                no_resolve,
            } => write!(
                f,
                "{}{asn}{}",
                if *source { "SRC-IP-ASN," } else { "IP-ASN," },
                if *no_resolve { ",no-resolve" } else { "" }
            ),
            Matcher::IpCidr {
                net,
                source,
                no_resolve,
            } => write!(
                f,
                "{}{net}{}",
                if *source { "SRC-IP-CIDR," } else { "IP-CIDR," },
                if *no_resolve { ",no-resolve" } else { "" }
            ),
            Matcher::IpSuffix {
                net,
                source,
                no_resolve,
            } => write!(
                f,
                "{}{net}{}",
                if *source { "SRC-IP-SUFFIX," } else { "IP-SUFFIX," },
                if *no_resolve { ",no-resolve" } else { "" }
            ),
            Matcher::Port { kind, ranges } => {
                let list = rule_api::ports(ranges);
                let name = match kind {
                    PortKind::Dst => "DST-PORT",
                    PortKind::Src => "SRC-PORT",
                    PortKind::In => "IN-PORT",
                };
                write!(f, "{name},{list}")
            }
            Matcher::InName(payload) => write!(f, "IN-NAME,{payload}"),
            Matcher::InUser(payload) => write!(f, "IN-USER,{payload}"),
            Matcher::RematchName(payload) => write!(f, "REMATCH-NAME,{payload}"),
            Matcher::Dscp { payload, .. } => write!(f, "DSCP,{payload}"),
            Matcher::Uid { payload, .. } => write!(f, "UID,{payload}"),
            Matcher::Network(kind) => write!(f, "NETWORK,{}", kind.as_str().to_ascii_uppercase()),
            Matcher::InType(types) => write!(
                f,
                "IN-TYPE,{}",
                types
                    .iter()
                    .map(|kind| kind.as_str())
                    .collect::<Vec<_>>()
                    .join("/")
            ),
            Matcher::Process {
                kind,
                pattern,
                regex,
            } => write!(
                f,
                "{}{pattern}",
                match (kind, regex) {
                    (ProcessKind::Name, false) => "PROCESS-NAME,",
                    (ProcessKind::Path, false) => "PROCESS-PATH,",
                    (ProcessKind::Name, true) => "PROCESS-NAME-REGEX,",
                    (ProcessKind::Path, true) => "PROCESS-PATH-REGEX,",
                }
            ),
            Matcher::ProcessWildcard { kind, pattern } => write!(
                f,
                "{}{pattern}",
                match kind {
                    ProcessKind::Name => "PROCESS-NAME-WILDCARD,",
                    ProcessKind::Path => "PROCESS-PATH-WILDCARD,",
                }
            ),
            Matcher::RuleSet {
                name,
                source,
                no_resolve,
            } => write!(
                f,
                "RULE-SET,{name}{}{}",
                if *source { ",src" } else { "" },
                if *no_resolve { ",no-resolve" } else { "" }
            ),
            Matcher::SubRule { gate, name } => write!(f, "SUB-RULE,({}),{name}", gate.matcher),
            Matcher::And(rules) => write!(
                f,
                "AND,({})",
                rules
                    .iter()
                    .map(|rule| rule.matcher.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            Matcher::Or(rules) => write!(
                f,
                "OR,({})",
                rules
                    .iter()
                    .map(|rule| rule.matcher.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            Matcher::Not(rule) => write!(f, "NOT,({})", rule.matcher),
            Matcher::Match => write!(f, "MATCH"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Direct,
    Compatible,
    Reject,
    /// `REJECT-DROP`: close without sending an inbound failure reply.
    RejectDrop,
    /// `PASS`: continue matching the enclosing route list.
    Pass,
    /// `PASS-RULE`: continue matching an explicit sub-rule list.
    PassRule,
    /// Index into [`Config::proxies`].
    Proxy(usize),
    /// Index into [`Config::proxy_groups`] (T23). The group decides the actual
    /// leaf outbound at dial time.
    Group(usize),
}

impl Action {
    fn from_builtin(name: &str) -> Option<Self> {
        Some(match name {
            "DIRECT" => Self::Direct,
            "COMPATIBLE" => Self::Compatible,
            "REJECT" => Self::Reject,
            "REJECT-DROP" => Self::RejectDrop,
            "PASS" => Self::Pass,
            "PASS-RULE" => Self::PassRule,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Action::Direct => "DIRECT",
            Action::Compatible => "COMPATIBLE",
            Action::Reject => "REJECT",
            Action::RejectDrop => "REJECT-DROP",
            Action::Pass => "PASS",
            Action::PassRule => "PASS-RULE",
            // The name is not known here; callers with a Config use `Proxy::name`.
            Action::Proxy(_) => "PROXY",
            Action::Group(_) => "GROUP",
        }
    }
}

/// Behaviour of a rule provider, as `rule-providers.<name>.behavior`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleBehavior {
    Domain,
    IpCidr,
    Classical,
}

impl RuleBehavior {
    pub fn as_str(self) -> &'static str {
        match self {
            RuleBehavior::Domain => "domain",
            RuleBehavior::IpCidr => "ipcidr",
            RuleBehavior::Classical => "classical",
        }
    }
}

/// Encoding of a rule provider payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleFormat {
    Yaml,
    Text,
    Mrs,
}

impl RuleFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            RuleFormat::Yaml => "yaml",
            RuleFormat::Text => "text",
            RuleFormat::Mrs => "mrs",
        }
    }
}

/// Where a provider's bytes come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderVehicle {
    File { path: std::path::PathBuf },
    Http {
        url: String,
        path: Option<std::path::PathBuf>,
    },
    Inline,
}

impl ProviderVehicle {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProviderVehicle::File { .. } => "file",
            ProviderVehicle::Http { .. } => "http",
            ProviderVehicle::Inline => "inline",
        }
    }
}

/// `health-check` of a proxy provider. Parsed and exposed; scheduling the
/// probes is part of T23 (group selection/latency), which owns the health data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthCheckConfig {
    pub enable: bool,
    pub url: Option<String>,
    pub interval: u64,
    pub timeout: u64,
    pub lazy: bool,
    pub expected_status: String,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        HealthCheckConfig {
            enable: false,
            url: None,
            interval: 300,
            timeout: 0,
            lazy: true,
            expected_status: String::new(),
        }
    }
}

/// `url-test`, `fallback`, `load-balance` or `select` (T23). `relay` was
/// removed from the pinned engine (v1.19.34 rejects it with "using
/// dialer-proxy instead"), so it is a named rejection rather than a type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
    Smart,
}

impl GroupKind {
    pub fn as_str(self) -> &'static str {
        match self {
            GroupKind::Select => "select",
            GroupKind::UrlTest => "url-test",
            GroupKind::Fallback => "fallback",
            GroupKind::LoadBalance => "load-balance",
            GroupKind::Smart => "smart",
        }
    }
}

/// `load-balance.strategy` (default `consistent-hashing`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadBalanceStrategy {
    ConsistentHashing,
    RoundRobin,
    StickySessions,
}

impl LoadBalanceStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            LoadBalanceStrategy::ConsistentHashing => "consistent-hashing",
            LoadBalanceStrategy::RoundRobin => "round-robin",
            LoadBalanceStrategy::StickySessions => "sticky-sessions",
        }
    }
}

/// `load-balance.hash-key` (default empty = the strategy's own key).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashKey {
    Default,
    InUser,
}

/// `expected-status`: a `/` or `,` separated list of HTTP status codes and
/// inclusive ranges, e.g. `200/204/301-308`. Empty or `*` accepts every status.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExpectedStatus {
    segments: Vec<(u16, u16)>,
}

impl ExpectedStatus {
    /// Parse the pinned `utils.NewUnsignedRanges` syntax.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if text.is_empty() || text == "*" {
            return Ok(ExpectedStatus::default());
        }
        let normalized = text.replace(',', "/");
        let list: Vec<&str> = normalized.split('/').collect();
        if list.len() > 28 {
            return Err("too many ranges to use, maximum support 28 ranges".to_string());
        }
        let mut segments = Vec::new();
        for item in list {
            if item.is_empty() {
                continue;
            }
            let item = item.trim();
            let parts: Vec<&str> = item.split('-').collect();
            match parts.len() {
                1 => {
                    let value = parse_status(parts[0])?;
                    segments.push((value, value));
                }
                2 => {
                    let start = parse_status(parts[0])?;
                    let end = parse_status(parts[1])?;
                    segments.push((start, end));
                }
                _ => return Err(format!("invalid range: {item}")),
            }
        }
        Ok(ExpectedStatus { segments })
    }

    /// A status is accepted when the list is empty (any) or one segment contains it.
    pub fn check(&self, status: u16) -> bool {
        self.segments.is_empty()
            || self
                .segments
                .iter()
                .any(|(start, end)| (*start..=*end).contains(&status))
    }

    /// The pinned display form: `*` or `200/204/301-308`.
    pub fn as_spec(&self) -> String {
        if self.segments.is_empty() {
            return "*".to_string();
        }
        self.segments
            .iter()
            .map(|(start, end)| {
                if start == end {
                    start.to_string()
                } else {
                    format!("{start}-{end}")
                }
            })
            .collect::<Vec<_>>()
            .join("/")
    }
}

fn parse_status(text: &str) -> Result<u16, String> {
    let trimmed = text.trim().trim_matches(|c| c == '[' || c == ']').trim();
    let value: u64 = trimmed
        .parse()
        .map_err(|_| format!("invalid range: {text}"))?;
    Ok(value as u16)
}

/// `empty-fallback`: the proxy a group selects when its resolved member list is
/// empty. `COMPATIBLE` is the pinned default and behaves like DIRECT for a
/// routing decision; a configured proxy name is resolved at load.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmptyFallback {
    /// An empty Smart group with no explicit fallback fails at resolution.
    Fail,
    /// The pinned default: the `COMPATIBLE` builtin (routes like DIRECT but
    /// keeps its own member name).
    Compatible,
    /// An explicit `empty-fallback: DIRECT`.
    Direct,
    Reject,
    RejectDrop,
    Pass,
    PassRule,
    Proxy(usize),
}

/// Pinned group parsing inserts the fallback into the member list when an
/// include-all expansion is empty. Preserve its origin across nested groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FallbackOrigin {
    Configured,
    Default,
    ExpandedDefault,
}

/// One `proxy-groups` entry (T23).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyGroup {
    pub name: String,
    /// The automatically created GLOBAL selector uses the default provider.
    pub(crate) synthetic: bool,
    pub kind: GroupKind,
    /// `proxies` in declaration order (includes the include-all expansion).
    pub proxies: Vec<String>,
    /// `use` proxy providers, in declaration order.
    pub use_providers: Vec<String>,
    pub url: String,
    /// Whether `url` was written in the configuration (pinned registers that
    /// URL as an extra health check on every `use` provider).
    pub url_explicit: bool,
    /// Auto health-check interval in seconds; 0 means no scheduled check
    /// (`select` and `relay` keep their declared value, others default to 300).
    pub interval: u64,
    /// The `interval` exactly as written (0 when omitted). Pinned
    /// `addTestUrlToProviders` runs before the 300 s default is applied to a
    /// group with inline members, so provider registration keeps this value.
    pub registration_interval: u64,
    /// `timeout` in milliseconds (0 becomes 5000).
    pub timeout: u64,
    pub lazy: bool,
    /// `max-failed-times` (0 becomes 5).
    pub max_failed_times: usize,
    pub expected_status: ExpectedStatus,
    /// `filter` split on backticks, compiled by the group runtime.
    pub filter: Vec<String>,
    pub exclude_filter: Vec<String>,
    /// `exclude-type` split on `|`, lowercased.
    pub exclude_type: Vec<String>,
    pub tolerance: u16,
    pub strategy: LoadBalanceStrategy,
    pub hash_key: HashKey,
    pub default_selected: Option<String>,
    pub disable_udp: bool,
    pub hidden: bool,
    pub icon: String,
    pub empty_fallback: EmptyFallback,
    pub(crate) fallback_origin: FallbackOrigin,
}

pub(crate) const DEFAULT_PROXY_PROVIDER_BUILTINS: [&str; 2] = ["DIRECT", "REJECT"];

/// The reserved default provider preserves the original configuration order.
pub(crate) fn default_proxy_provider_names<'a>(
    proxies: &'a [crate::proxies::Proxy],
    groups: &'a [ProxyGroup],
) -> impl Iterator<Item = &'a str> {
    DEFAULT_PROXY_PROVIDER_BUILTINS.into_iter()
        .chain(proxies.iter().map(|proxy| proxy.name.as_str()))
        .chain(groups.iter().filter(|group| !group.synthetic).map(|group| group.name.as_str()))
}

/// `profile` (the selection cache switch; `store-fake-ip` belongs to DNS/T22).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileConfig {
    /// Stable local Billow profile ID stamped after subscription overrides.
    pub smart_profile_id: Option<String>,
    /// Display name carried by traffic from retired configuration snapshots.
    pub traffic_profile_name: Option<String>,
    pub store_selected: bool,
    pub store_fake_ip: bool,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        // Pinned `DefaultRawConfig` sets StoreSelected: true, StoreFakeIP: false.
        ProfileConfig {
            smart_profile_id: None,
            traffic_profile_name: None,
            store_selected: true,
            store_fake_ip: false,
        }
    }
}

/// `external-controller-cors` (pinned `RawCors`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorsConfig {
    pub allow_origins: Vec<String>,
    pub allow_private_network: bool,
}

impl Default for CorsConfig {
    fn default() -> Self {
        // Pinned `DefaultRawConfig` defaults.
        CorsConfig {
            allow_origins: vec!["*".to_string()],
            allow_private_network: true,
        }
    }
}

/// `external-controller`, `external-controller-unix`,
/// `external-controller-tls`, `external-controller-routing-mark`,
/// `external-controller-cors` and `secret`.
///
/// Addresses stay as written so a host name resolves at bind time exactly like
/// the pinned `net.Listen` call. A controller listener is optional; when none
/// is configured no server is started. `certificate`/`private_key` are the PEM
/// bytes of the pinned top-level `tls.certificate`/`tls.private-key` and are
/// only used by `external-controller-tls`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ControllerConfig {
    pub external_controller: Option<String>,
    pub external_controller_unix: Option<std::path::PathBuf>,
    pub external_controller_pipe: Option<String>,
    pub external_controller_tls: Option<String>,
    pub routing_mark: isize,
    pub external_doh_server: Option<String>,
    pub external_ui: Option<std::path::PathBuf>,
    pub external_ui_name: Option<String>,
    pub external_ui_url: Option<String>,
    pub secret: String,
    pub cors: CorsConfig,
    pub certificate: Option<Vec<u8>>,
    pub private_key: Option<Vec<u8>>,
    pub client_auth: ClientAuthMode,
    pub client_auth_cert: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ClientAuthMode {
    #[default]
    None,
    Request,
    RequireAny,
    VerifyIfGiven,
    RequireAndVerify,
}

impl ClientAuthMode {
    fn from_config(value: &str) -> Self {
        match value {
            "request" => Self::Request,
            "require-any" => Self::RequireAny,
            "verify-if-given" => Self::VerifyIfGiven,
            "require-and-verify" => Self::RequireAndVerify,
            _ => Self::None,
        }
    }
}

impl ControllerConfig {
    /// `true` when any controller listener is configured.
    pub fn enabled(&self) -> bool {
        self.external_controller.is_some()
            || self.external_controller_unix.is_some()
            || self.external_controller_pipe.is_some()
            || self.external_controller_tls.is_some()
    }

    pub(crate) fn same_local_listeners(&self, other: &Self) -> bool {
        self.external_controller_unix == other.external_controller_unix
            && self.external_controller_pipe == other.external_controller_pipe
    }

    pub(crate) fn dashboard_url(&self) -> Option<&str> {
        match self.external_ui_url.as_deref() {
            Some("") => None,
            Some(url) => Some(url),
            None => Some("https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip"),
        }
    }
}

/// One `rule-providers` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleProviderConfig {
    pub name: String,
    pub behavior: RuleBehavior,
    pub format: RuleFormat,
    pub vehicle: ProviderVehicle,
    pub path_in_bundle: Option<String>,
    pub interval: Option<Duration>,
    pub payload: Vec<String>,
    pub header: Vec<(String, String)>,
    pub proxy: Option<String>,
    pub size_limit: Option<u64>,
}

/// One `proxy-providers` entry.
#[derive(Debug, Clone, PartialEq)]
pub struct ProxyProviderConfig {
    pub name: String,
    pub vehicle: ProviderVehicle,
    pub interval: Option<Duration>,
    pub filter: Option<String>,
    pub exclude_filter: Option<String>,
    pub exclude_type: Vec<String>,
    pub proxy: Option<String>,
    pub dialer_proxy: Option<String>,
    pub overrides: ProxyOverride,
    pub size_limit: Option<u64>,
    pub header: Vec<(String, String)>,
    pub health_check: HealthCheckConfig,
    pub payload: Vec<serde_yaml::Value>,
    pub(crate) age_identities: Option<crate::age_config::AgeIdentities>,
}

/// A `proxy-name` rewrite from a proxy provider's `override` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyNameRewrite {
    pub pattern: String,
    pub target: String,
}

/// The `override` block of a `proxy-providers` entry. The fields the kernel
/// can apply are kept; the remaining pinned fields are rejected by name in
/// [`parse_proxy_providers`], never silently ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyOverride {
    pub tfo: Option<bool>,
    pub mptcp: Option<bool>,
    pub udp: Option<bool>,
    pub udp_over_tcp: Option<bool>,
    pub up: Option<String>,
    pub down: Option<String>,
    pub skip_cert_verify: Option<bool>,
    pub name_cert_verify: Option<String>,
    pub interface_name: Option<String>,
    pub routing_mark: Option<i64>,
    pub ip_version: Option<String>,
    pub dialer_proxy: Option<String>,
    pub additional_prefix: Option<String>,
    pub additional_suffix: Option<String>,
    pub proxy_name: Vec<ProxyNameRewrite>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(default)]
pub struct GeoUrls {
    pub geoip: String,
    pub geosite: String,
    pub mmdb: String,
    pub asn: String,
}

impl Default for GeoUrls {
    fn default() -> Self {
        let base = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest";
        Self {
            geoip: format!("{base}/geoip.dat"),
            geosite: format!("{base}/geosite.dat"),
            mmdb: format!("{base}/geoip.metadb"),
            asn: format!("{base}/GeoLite2-ASN.mmdb"),
        }
    }
}

/// Geodata files that the configured rules need. Computed from inline rules,
/// sub-rules and inline rule-provider payloads; file/http provider entries add
/// their own references before the geodata directory is read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeodataRequirements {
    pub geosite_keys: BTreeSet<String>,
    pub geoip: bool,
    pub geoip_keys: BTreeSet<String>,
    pub asn: bool,
}

impl GeodataRequirements {
    pub(crate) fn add_geoip(&mut self, selector: &str) {
        let selector = selector.trim();
        let code = selector.strip_prefix('!').unwrap_or(selector);
        if !code.eq_ignore_ascii_case("lan") {
            self.add_geoip_list(code);
        }
    }

    pub(crate) fn add_geoip_list(&mut self, code: &str) {
        self.geoip = true;
        self.geoip_keys.insert(code.to_ascii_lowercase());
    }

    fn visit_matcher(&mut self, matcher: &Matcher) {
        match matcher {
            Matcher::GeoSite(value) => {
                self.geosite_keys.insert(value.clone());
            }
            Matcher::GeoIp { country, .. } => self.add_geoip(country),
            Matcher::IpAsn { .. } => self.asn = true,
            Matcher::And(rules) | Matcher::Or(rules) => {
                for rule in rules {
                    self.visit_matcher(&rule.matcher);
                }
            }
            Matcher::Not(rule) | Matcher::SubRule { gate: rule, .. } => {
                self.visit_matcher(&rule.matcher);
            }
            _ => {}
        }
    }

    pub fn merge(&mut self, other: GeodataRequirements) {
        self.geosite_keys.extend(other.geosite_keys);
        self.geoip_keys.extend(other.geoip_keys);
        self.geoip |= other.geoip;
        self.asn |= other.asn;
    }

    /// Visit one rule, used by provider payloads after they are read.
    pub fn collect_rule(&mut self, rule: &Rule) {
        self.visit_matcher(&rule.matcher);
    }
}

/// `tun:` block. The desktop runner (feature `desktop-tun`) creates the device
/// and routes from it; the config loader only records and validates the shape.
///
/// All accepted stack names use the in-tree userspace IP stack in
/// [`crate::tunnel`]. YAML profiles retain the historical `system` to `mixed`
/// alias, while controller PATCH can report `System` for API compatibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunConfig {
    pub enable: bool,
    /// Interface/adapter name; empty means the platform picks one.
    pub device: String,
    /// Compatibility label for `stack`.
    pub stack: String,
    /// Requested MTU; 0 keeps the platform default (9000 for this stack).
    pub mtu: u32,
    pub auto_route: bool,
    pub auto_detect_interface: bool,
    pub strict_route: bool,
    /// Parsed `dns-hijack` address ports. The userspace stack answers a target
    /// only when it equals an entry, or when an entry is unspecified and the
    /// target port is 53 (pinned `ShouldHijackDns`).
    pub dns_hijack: Vec<SocketAddr>,
    /// True when `tun.dns-hijack` includes port 853 (`any:853`, `tcp://any:853`,
    /// etc.), instructing the TUN stack to block DoT/DoQ bypass attempts.
    pub block_dot_doq_853: bool,
    /// Preserve the configured selectors (including transport prefixes) for controller readback.
    pub dns_hijack_entries: Vec<String>,
    /// `dns-mode`; an empty value uses the platform default.
    pub dns_mode: TunDnsMode,
    /// `inet6-address` prefixes; pinned default `fdfe:dcba:9876::1/126`.
    pub inet6_address: Vec<String>,
    /// Linux policy-routing table for the TUN routes (pinned default 2022).
    pub iproute2_table_index: u32,
    /// Linux policy-routing rule priority (pinned default 9000).
    pub iproute2_rule_index: u32,
    pub route_address: Vec<String>,
    pub route_exclude_address: Vec<String>,
    pub inet4_route_address: Vec<String>,
    pub inet6_route_address: Vec<String>,
    pub inet4_route_exclude_address: Vec<String>,
    pub inet6_route_exclude_address: Vec<String>,
    /// Billow extension `kill-switch`: block traffic that would leave outside
    /// the TUN, also after a hard crash. Linux desktop TUN only; other
    /// platforms ignore it (see [`TunConfig::kill_switch_supported`]).
    pub kill_switch: bool,
    /// Billow extension `kill-switch-allow-lan`: keep private, link-local and
    /// multicast destinations reachable while the kill switch blocks.
    pub kill_switch_allow_lan: bool,
    /// Billow extension `auto-exclude-vpn`: override [`DesktopTunOptions::auto_exclude_vpns`]
    /// when explicitly configured in profile YAML.
    pub auto_exclude_vpn: Option<bool>,
}

/// Pinned `tun.dns-mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunDnsMode {
    /// An omitted or empty `dns-mode`.
    Auto,
    /// Keep the system resolver settings.
    Disabled,
    /// `native`: point the system resolver at the TUN DNS address.
    Native,
    /// `hijack`: as native; the stack also owns the DNS redirect path.
    Hijack,
}

impl TunDnsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            TunDnsMode::Auto => "",
            TunDnsMode::Disabled => "disabled",
            TunDnsMode::Native => "native",
            TunDnsMode::Hijack => "hijack",
        }
    }

    pub fn touches_system_resolver(self) -> bool {
        matches!(self, TunDnsMode::Native | TunDnsMode::Hijack)
    }
}

impl Default for TunConfig {
    fn default() -> Self {
        // Pinned `RawTun` defaults that matter for the accepted shape.
        TunConfig {
            enable: false,
            device: String::new(),
            stack: "mips".to_string(),
            mtu: 0,
            auto_route: true,
            auto_detect_interface: true,
            strict_route: false,
            dns_hijack: vec![SocketAddr::from(([0, 0, 0, 0], 53))],
            block_dot_doq_853: false,
            dns_hijack_entries: vec!["0.0.0.0:53".into()],
            dns_mode: TunDnsMode::Auto,
            inet6_address: vec!["fdfe:dcba:9876::1/126".to_string()],
            iproute2_table_index: 2022,
            iproute2_rule_index: 9000,
            route_address: Vec::new(),
            route_exclude_address: Vec::new(),
            inet4_route_address: Vec::new(),
            inet6_route_address: Vec::new(),
            inet4_route_exclude_address: Vec::new(),
            inet6_route_exclude_address: Vec::new(),
            kill_switch: false,
            kill_switch_allow_lan: false,
            auto_exclude_vpn: None,
        }
    }
}

impl TunConfig {
    /// Whether this build enforces `tun.kill-switch` (Linux desktop TUN).
    pub fn kill_switch_supported() -> bool {
        cfg!(all(target_os = "linux", feature = "desktop-tun"))
    }

    /// Capability report for `tun.kill-switch`: `None` when it is off,
    /// otherwise `linux-policy-routing`, `requires-auto-route` or `unsupported`.
    pub fn kill_switch_status(&self) -> Option<&'static str> {
        if !self.kill_switch {
            return None;
        }
        Some(if !Self::kill_switch_supported() {
            "unsupported"
        } else if !self.auto_route {
            "requires-auto-route"
        } else {
            "linux-policy-routing"
        })
    }

    /// True when the desktop TUN installs the kill-switch rules.
    pub fn kill_switch_active(&self) -> bool {
        self.enable && self.kill_switch_status() == Some("linux-policy-routing")
    }

    /// The MTU the userspace stack advertises. Pinned sing-tun uses 9000 when
    /// `tun.mtu` is absent (the iOS/Android entries keep their own defaults).
    pub fn effective_mtu(&self) -> usize {
        const PINNED_DEFAULT_MTU: usize = 9000;
        if self.mtu == 0 {
            PINNED_DEFAULT_MTU
        } else {
            self.mtu as usize
        }
    }

    /// Pinned `ShouldHijackDns`: exact target match, or an unspecified entry
    /// matching any target on port 53.
    pub fn should_hijack_dns(&self, target: SocketAddr) -> bool {
        self.dns_hijack
            .iter()
            .any(|entry| *entry == target || (entry.ip().is_unspecified() && target.port() == 53))
    }

    pub fn hijack_dns(&self) -> bool {
        !self.dns_hijack.is_empty()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum RoutingMode {
    Rule,
    Global,
    Direct,
}

impl RoutingMode {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "rule" => Some(Self::Rule),
            "global" => Some(Self::Global),
            "direct" => Some(Self::Direct),
            _ => None,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
            Self::Direct => "direct",
        }
    }
}

/// Configured socket keep-alive settings. Zero uses Billow's default duration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct TcpKeepalive {
    pub idle: Duration,
    pub interval: Duration,
    pub disabled: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ResourceHttp {
    pub user_agent: String,
    pub etag: bool,
}

impl Default for ResourceHttp {
    fn default() -> Self {
        Self { user_agent: "clash.meta/v1.19.36".into(), etag: true }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ExperimentalConfig {
    pub(crate) quic_socket: crate::outbound::quic::SocketOptions,
    pub(crate) dialer_ip4p_convert: bool,
}

/// Parsed, validated configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    /// Configured mixed address. Port zero disables it in a profile.
    pub listen: SocketAddr,
    ephemeral_mixed: bool,
    pub(crate) http_port: u16,
    pub(crate) socks_port: u16,
    pub(crate) redir_port: u16,
    pub(crate) tproxy_port: u16,
    pub(crate) allow_lan: bool,
    pub(crate) bind_ip: Option<IpAddr>,
    pub(crate) extra_inbounds: Vec<extra_inbound::ExtraInbound>,
    pub(crate) inbound_admission: InboundAdmission,
    pub(crate) inbound_tcp: crate::inbound_tcp::Options,
    pub(crate) experimental: ExperimentalConfig,
    /// Retained for API compatibility. Each standard port now binds independently.
    pub port_rebound_from: Option<u16>,
    pub mode: Option<String>,
    pub unified_delay: bool,
    pub tcp_concurrent: bool,
    pub(crate) interface_name: String,
    pub(crate) routing_mark: i32,
    pub(crate) resource_http: ResourceHttp,
    pub find_process_mode: FindProcessMode,
    pub(crate) sniffer: crate::sniff::Sniffer,
    pub log_level: Option<String>,
    pub(crate) tcp_keepalive: Option<TcpKeepalive>,
    pub rules: Vec<Rule>,
    /// Only spellings lost during parsing, such as an original SUB-RULE gate.
    rule_payloads: rule_api::RulePayloads,
    /// Rule-less configuration goes straight to DIRECT like Mihomo does.
    pub empty_rules: bool,
    pub rules_source: RulesSource,
    /// Protocol outbounds usable as a rule target (DIRECT/REJECT stay built in).
    pub proxies: Vec<crate::proxies::Proxy>,
    /// `rule-providers` entries in declaration order.
    pub rule_providers: Vec<RuleProviderConfig>,
    /// `proxy-providers` entries in declaration order.
    pub proxy_providers: Vec<ProxyProviderConfig>,
    /// `proxy-groups` entries in declaration order (T23).
    pub proxy_groups: Vec<ProxyGroup>,
    /// `profile` selection-cache switches.
    pub profile: ProfileConfig,
    /// `sub-rules` used by `SUB-RULE`.
    pub sub_rules: BTreeMap<String, Vec<Rule>>,
    /// `geodata-mode: true` reads GeoIP.dat; false reads Country.mmdb.
    pub geodata_mode: bool,
    pub geodata_loader: String,
    pub geosite_matcher: String,
    pub geo_auto_update: bool,
    pub geo_update_interval: u64,
    pub geox_url: GeoUrls,
    /// Global `authentication: ["user:pass", ...]` accepted by the inbound.
    pub inbound_users: Vec<(String, String)>,
    /// Extra root certificates (`tls.custom-cert` or the `custom-cert` directory
    /// of `tls.certificate`) used to verify outbound TLS instead of / besides
    /// the platform store.
    pub tls_roots: Vec<rustls_pki_types::CertificateDer<'static>>,
    /// `dns:` block (pinned `RawDNS`/`config.DNS`); `enable: false` keeps the
    /// system resolver for rule-time lookups, like the pinned engine.
    pub dns: crate::dns::DnsConfig,
    /// Top-level `hosts:` (always active, pinned `updateHosts`).
    pub hosts: crate::dns::HostsConfig,
    /// Top-level `ipv6` (pinned default `true`); combined with `dns.ipv6`.
    pub ipv6: bool,
    /// `tun:` block (desktop TUN data plane, feature `desktop-tun`).
    pub tun: TunConfig,
    /// `x-billow-app-rules:` block (native per-app routing, split-lanes & LAN whitelist).
    pub app_rules: app_rules::AppRulesConfig,
    /// Control-API listeners and auth (T25).
    pub controller: ControllerConfig,
    /// Kept so the identity survives a reload that is rejected.
    pub digest: String,
}

pub mod app_rules;
pub(crate) mod extra_inbound;
pub(crate) mod hysteria2;
pub(crate) mod tsubasa;
pub(crate) mod packet;
mod rule_api;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InboundAdmission {
    pub allowed: Option<Vec<ipnet_like::IpNet>>,
    pub denied: Option<Vec<ipnet_like::IpNet>>,
    pub skip_auth: Option<Vec<ipnet_like::IpNet>>,
}

impl Default for InboundAdmission {
    fn default() -> Self {
        Self {
            allowed: Some(vec![
                ipnet_like::IpNet::new(Ipv4Addr::UNSPECIFIED.into(), 0).unwrap(),
                ipnet_like::IpNet::new(Ipv6Addr::UNSPECIFIED.into(), 0).unwrap(),
            ]),
            denied: None,
            skip_auth: None,
        }
    }
}

impl InboundAdmission {
    pub(crate) fn allows(&self, address: IpAddr) -> bool {
        Self::matches(self.allowed.as_deref(), address)
            && !Self::matches(self.denied.as_deref(), address)
    }

    pub(crate) fn skips_auth(&self, address: IpAddr) -> bool {
        Self::matches(self.skip_auth.as_deref(), address)
    }

    fn matches(prefixes: Option<&[ipnet_like::IpNet]>, address: IpAddr) -> bool {
        prefixes.is_some_and(|prefixes| prefixes.iter().any(|prefix| prefix.contains(address)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulesSource {
    Inline,
    /// No `rules` key at all; traffic goes DIRECT.
    None,
}

impl Config {
    /// Geodata files referenced by rules, DNS and sniffer filters. Rule
    /// provider payloads add their references when the providers are read.
    pub fn geodata_requirements(&self) -> GeodataRequirements {
        let mut requirements = GeodataRequirements::default();
        for code in self.sniffer.geoip_selectors() {
            requirements.add_geoip_list(code.strip_prefix('!').unwrap_or(code));
        }
        requirements.geosite_keys.extend(self.sniffer.geosite_keys().map(str::to_owned));
        for rule in &self.rules {
            requirements.visit_matcher(&rule.matcher);
        }
        for rules in self.sub_rules.values() {
            for rule in rules {
                requirements.visit_matcher(&rule.matcher);
            }
        }
        for provider in &self.rule_providers {
            if provider.behavior == RuleBehavior::Classical {
                for line in &provider.payload {
                    // Invalid fallback entries are reported by the provider
                    // loader; collect only the references they mention.
                    if let Ok(rule) = parse_rule(line) {
                        requirements.visit_matcher(&rule.matcher);
                    }
                }
            }
        }
        // DNS fallback filters and nameserver policies can reference geosite
        // lists and the GEOIP database too (pinned `parseDNS` loads them).
        if self.dns.enable {
            for rule in &self.dns.fake_ip_rules {
                requirements.visit_matcher(&rule.matcher);
            }
            if self.dns.enhanced_mode == crate::dns::EnhancedMode::FakeIp
                && self.dns.fake_ip_filter_mode != crate::dns::FakeIpFilterMode::Rule
            {
                requirements.geosite_keys.extend(self.dns.fake_ip_filter.iter()
                    .filter_map(|entry| crate::domain_filter::reference_names(entry, "geosite"))
                    .flatten()
                    .map(crate::domain_filter::normalize_geosite_key));
            }
            let filter = &self.dns.fallback_filter;
            if !self.dns.fallback.is_empty() {
                if filter.geoip {
                    requirements.add_geoip(&filter.geoip_code);
                }
                for key in &filter.geosite {
                    requirements.geosite_keys.insert(key.clone());
                }
            }
            for policy in self
                .dns
                .nameserver_policy
                .iter()
                .chain(self.dns.proxy_server_nameserver_policy.iter())
            {
                if let Some(list) = policy.key.to_ascii_lowercase().strip_prefix("geosite:") {
                    requirements.geosite_keys.insert(list.to_string());
                }
            }
        }
        requirements
    }

    /// The CLI accepts zero here to ask the OS for an ephemeral mixed port.
    pub fn override_mixed_port(&mut self, port: u16) {
        self.listen.set_port(port);
        self.ephemeral_mixed = port == 0;
    }

    pub(crate) fn set_mixed_port(&mut self, port: u16) {
        self.listen.set_port(port);
        self.ephemeral_mixed = false;
    }

    pub(crate) fn standard_inbounds(&self) -> impl Iterator<Item = extra_inbound::ExtraInbound> + '_ {
        use extra_inbound::{ExtraInbound, InboundKind};
        [
            ("DEFAULT-MIXED", self.listen.port(), InboundKind::Mixed),
            ("DEFAULT-HTTP", self.http_port, InboundKind::Http),
            ("DEFAULT-SOCKS", self.socks_port, InboundKind::Socks),
            ("DEFAULT-REDIR", self.redir_port, InboundKind::Redir),
            ("DEFAULT-TPROXY", self.tproxy_port, InboundKind::Tproxy),
        ].into_iter().filter_map(|(name, port, kind)| {
            if port == 0 && !(kind == InboundKind::Mixed && self.ephemeral_mixed) {
                return None;
            }
            let ip = if kind.is_transparent() && self.allow_lan && self.bind_ip.is_none() {
                Ipv6Addr::UNSPECIFIED.into()
            } else {
                self.listen.ip()
            };
            Some(ExtraInbound {
                addr: SocketAddr::new(ip, port),
                listen_host: None,
                name: name.to_owned(),
                // The standard mixed socket uses the protocol-specific default name.
                route_name: (kind != InboundKind::Mixed).then(|| name.into()),
                rule: None,
                routing_mark: 0,
                udp: kind != InboundKind::Http,
                kind,
                auth: None,
                tls: None,
                proxy: None,
                fail_closed: false,
                missing_target: None,
                tcp: true,
            })
        })
    }

    /// Honest label of what this configuration enables; used by identity output.
    pub fn feature_summary(&self) -> String {
        let protocols = if self.proxies.is_empty() {
            "none".to_string()
        } else {
            self.proxies
                .iter()
                .map(|p| format!("{}={}", p.name, p.type_name()))
                .collect::<Vec<_>>()
                .join(",")
        };
        let dns = if self.dns.enable {
            let listen = self
                .dns
                .listen
                .map(|addr| format!(",listen={addr}"))
                .unwrap_or_default();
            format!(
                "dns={}(nameserver={},default={},fallback={},policy={}{})",
                self.dns.enhanced_mode.as_str(),
                self.dns.nameserver.len(),
                self.dns.default_nameserver.len(),
                self.dns.fallback.len(),
                self.dns.nameserver_policy.len(),
                listen
            )
        } else {
            "dns=off".to_string()
        };
        let mut listeners = Vec::new();
        if self.listen.port() != 0 || self.ephemeral_mixed {
            listeners.push("mixed-inbound(tcp,http-connect,http-forward,socks5)");
        }
        if self.http_port != 0 { listeners.push("http-inbound"); }
        if self.socks_port != 0 { listeners.push("socks-inbound"); }
        if self.redir_port != 0 { listeners.push("redir-inbound"); }
        if self.tproxy_port != 0 { listeners.push("tproxy-inbound"); }
        if !self.extra_inbounds.is_empty() { listeners.push("configured-inbounds"); }
        if listeners.is_empty() { listeners.push("proxy-listeners=off"); }
        let listeners = listeners.join(",");
        // Only an enabled kill switch is reported, so the default summary is unchanged.
        let kill_switch = match (self.tun.enable, self.tun.kill_switch_status()) {
            (true, Some(status)) => format!("; kill-switch={status}"),
            _ => String::new(),
        };
        format!(
            "{listeners}; rules=inline({} entries); rule-providers={}; proxy-providers={}; proxy-groups={}; sub-rules={}; outbounds=DIRECT,REJECT; protocols={protocols}; hosts={}; {dns}{kill_switch}",
            self.rules.len(),
            self.rule_providers.len(),
            self.proxy_providers.len(),
            self.proxy_groups.len(),
            self.sub_rules.len(),
            self.hosts.entries.len()
        )
    }

    /// Display name of a rule action (proxy names come from the list).
    pub fn action_name(&self, action: Action) -> String {
        self.action_name_ref(action).to_owned()
    }

    pub(crate) fn action_name_ref(&self, action: Action) -> &str {
        match action {
            Action::Direct | Action::Compatible | Action::Reject | Action::RejectDrop | Action::Pass | Action::PassRule => {
                action.as_str()
            }
            Action::Proxy(index) => self
                .proxies
                .get(index)
                .map_or("<missing proxy>", |p| p.name.as_str()),
            Action::Group(index) => self
                .proxy_groups
                .get(index)
                .map_or("<missing group>", |g| g.name.as_str()),
        }
    }

    /// Resolve a built-in, configured proxy or group by name.
    pub fn outbound_name(&self, name: &str) -> Option<Action> {
        if let Some(action) = Action::from_builtin(name) {
            return Some(action);
        }
        if let Some(index) = self.proxies.iter().position(|proxy| proxy.name == name) {
            return Some(Action::Proxy(index));
        }
        self.proxy_groups
            .iter()
            .position(|group| group.name == name)
            .map(Action::Group)
    }
}

/// Result of `load_config`: the configuration plus warnings for values that
/// are accepted only in their non-default form.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: Config,
    pub warnings: Vec<String>,
}

/// `tun`/`sniffer` enabled flag. A missing `enable` is false in both pinned
/// schemas; a non-mapping value is an invalid configuration.
fn parse_tun(
    value: &serde_yaml::Value,
    path: &str,
    warnings: &mut Vec<String>,
) -> Result<TunConfig, ConfigError> {
    let mut tun = TunConfig::default();
    let mapping = match value {
        serde_yaml::Value::Null => {
            warnings.push("'tun' is empty; the block is inert".to_string());
            return Ok(tun);
        }
        serde_yaml::Value::Bool(flag) => {
            tun.enable = *flag;
            if !*flag {
                warnings.push("'tun' is disabled; no device is created".to_string());
            }
            return Ok(tun);
        }
        serde_yaml::Value::Mapping(mapping) => mapping,
        other => {
            return Err(ConfigError::InvalidValue(format!(
                "{path}: tun must be a mapping or boolean, found {}",
                kind_of(other)
            )))
        }
    };
    apply_tun_fields(&mut tun, mapping, path, warnings)?;
    if tun.stack == "system" {
        tun.stack = "mixed".into();
    }
    if !tun.enable {
        warnings.push("'tun' is present but disabled; no device is created".to_string());
    }
    if tun.strict_route && cfg!(any(target_os = "macos", target_os = "windows")) {
        warnings.push(
            "tun.strict-route is implemented as requiring a detected physical interface and binding kernel-originated sockets to it; pinned fwmark/rule/table details are not applied"
                .to_string(),
        );
    }
    push_kill_switch_warning(&tun, warnings);
    Ok(tun)
}

/// `tun.kill-switch` is honoured only by the Linux desktop TUN with
/// auto-route; elsewhere it is accepted, ignored and reported.
fn push_kill_switch_warning(tun: &TunConfig, warnings: &mut Vec<String>) {
    match tun.kill_switch_status() {
        Some("unsupported") => warnings.push(
            "tun.kill-switch is only implemented for the Linux desktop TUN; it is ignored on this platform".to_string(),
        ),
        Some("requires-auto-route") => warnings.push(
            "tun.kill-switch requires tun.auto-route; it is ignored".to_string(),
        ),
        _ => {}
    }
}

/// Controller JSON uses nullable pointer fields, except enable, which is a
/// plain Go bool in v1.19.34. An object without enable therefore disables TUN.
pub(crate) fn patch_tun(
    current: &TunConfig,
    fields: serde_json::Map<String, serde_json::Value>,
    warnings: &mut Vec<String>,
) -> Result<TunConfig, ConfigError> {
    let mut mapping = serde_yaml::Mapping::new();
    for (key, value) in fields {
        if value.is_null() {
            continue;
        }
        if matches!(key.as_str(), "mtu" | "iproute2-table-index" | "iproute2-rule-index") && !value.is_u64() {
            return Err(ConfigError::InvalidValue(format!("tun.{key} must be an unsigned JSON integer")));
        }
        let value = serde_yaml::to_value(value).map_err(|error| ConfigError::InvalidValue(error.to_string()))?;
        mapping.insert(serde_yaml::Value::String(key), value);
    }
    let mut tun = current.clone();
    tun.enable = false;
    apply_tun_fields(&mut tun, &mapping, "PATCH /configs", warnings)?;
    Ok(tun)
}

fn apply_tun_fields(
    tun: &mut TunConfig,
    mapping: &serde_yaml::Mapping,
    path: &str,
    warnings: &mut Vec<String>,
) -> Result<(), ConfigError> {
    for (key, item) in mapping {
        let key = key
            .as_str()
            .ok_or_else(|| ConfigError::InvalidValue(format!("{path}: tun keys must be strings")))?;
        let label = format!("tun.{key}");
        match key {
            "enable" => tun.enable = parse_bool(item, path, &label)?,
            "device" => {
                // Platform name limits differ (Unix IFNAMSIZ vs Windows
                // adapter alias); the device backend validates its own shape.
                tun.device = parse_string(item, path, &label)?;
            }
            "stack" => {
                let stack = parse_string(item, path, &label)?.to_ascii_lowercase();
                match stack.as_str() {
                    "system" | "mips" | "mixed" | "gvisor" => {
                        if stack != "mixed" {
                            warnings.push(format!(
                                "tun.stack '{stack}' is served by this kernel's in-tree userspace IP stack, not the pinned {stack} implementation"
                            ));
                        }
                        tun.stack = stack;
                    }
                    other => {
                        return Err(ConfigError::Unsupported(format!(
                            "{path}: tun.stack '{other}' is not a pinned value (accepted: system, mips, mixed, gvisor)"
                        )))
                    }
                }
            }
            "mtu" => {
                let mtu = match item {
                    serde_yaml::Value::Number(number) => number.as_u64(),
                    serde_yaml::Value::String(text) => text.parse::<u64>().ok(),
                    _ => None,
                }
                .ok_or_else(|| {
                    ConfigError::InvalidValue(format!(
                        "{path}: tun.mtu must be a non-negative integer, found {item:?}"
                    ))
                })?;
                if mtu > 65_535 {
                    return Err(ConfigError::InvalidValue(format!(
                        "{path}: tun.mtu {mtu} exceeds 65535"
                    )));
                }
                tun.mtu = mtu as u32;
                if mtu == 0 {
                    warnings.push("tun.mtu 0 keeps the userspace stack default (9000)".to_string());
                }
            }
            "auto-route" => tun.auto_route = parse_bool(item, path, &label)?,
            "auto-detect-interface" => tun.auto_detect_interface = parse_bool(item, path, &label)?,
            "strict-route" => tun.strict_route = parse_bool(item, path, &label)?,
            "kill-switch" => tun.kill_switch = parse_bool(item, path, &label)?,
            "kill-switch-allow-lan" => tun.kill_switch_allow_lan = parse_bool(item, path, &label)?,
            "auto-exclude-vpn" => tun.auto_exclude_vpn = Some(parse_bool(item, path, &label)?),
            "dns-mode" => {
                let mode = parse_string(item, path, &label)?.to_ascii_lowercase();
                tun.dns_mode = match mode.as_str() {
                    "" => TunDnsMode::Auto,
                    "disabled" => TunDnsMode::Disabled,
                    "native" => TunDnsMode::Native,
                    "hijack" => TunDnsMode::Hijack,
                    other => {
                        return Err(ConfigError::Unsupported(format!(
                            "{path}: tun.dns-mode '{other}' is not a pinned value (accepted: '', disabled, native, hijack)"
                        )))
                    }
                };
            }
            "dns-hijack" => {
                let mut entries = parse_tun_string_list(item, path, &label)?;
                let (hijack_53, block_853) = parse_dns_hijack_entries(&entries, path)?;
                tun.dns_hijack = hijack_53;
                tun.block_dot_doq_853 = block_853;
                entries.sort();
                tun.dns_hijack_entries = entries;
            }
            "inet6-address" => {
                let prefixes = parse_tun_prefix_list(item, path, &label)?;
                if let Some(bad) = prefixes.iter().find(|prefix| !prefix.contains(':')) {
                    return Err(ConfigError::InvalidValue(format!(
                        "{path}: tun.inet6-address '{bad}' is not an IPv6 prefix"
                    )));
                }
                tun.inet6_address = prefixes;
                if tun.inet6_address.is_empty() {
                    warnings.push("tun.inet6-address is empty; no IPv6 device address is assigned".to_string());
                }
            }
            "iproute2-table-index" => {
                let value = parse_tun_u32(item, &label, path)?;
                if value == 0 || (253..=255).contains(&value) {
                    return Err(ConfigError::InvalidValue(format!(
                        "{path}: tun.iproute2-table-index {value} is reserved (local/main/default tables); use a dedicated table such as 2022"
                    )));
                }
                tun.iproute2_table_index = value;
            }
            "iproute2-rule-index" => {
                let value = parse_tun_u32(item, &label, path)?;
                if value == 0 {
                    return Err(ConfigError::InvalidValue(format!(
                        "{path}: tun.iproute2-rule-index must be non-zero"
                    )));
                }
                tun.iproute2_rule_index = value;
            }
            "route-address" => {
                tun.route_address = parse_tun_prefix_list(item, path, &label)?;
            }
            "route-exclude-address" => {
                tun.route_exclude_address = parse_tun_prefix_list(item, path, &label)?;
            }
            "inet4-route-address" => tun.inet4_route_address = parse_tun_prefix_list(item, path, &label)?,
            "inet6-route-address" => tun.inet6_route_address = parse_tun_prefix_list(item, path, &label)?,
            "inet4-route-exclude-address" => tun.inet4_route_exclude_address = parse_tun_prefix_list(item, path, &label)?,
            "inet6-route-exclude-address" => tun.inet6_route_exclude_address = parse_tun_prefix_list(item, path, &label)?,
            "file-descriptor" => {
                return Err(ConfigError::Unsupported(format!(
                    "{path}: tun.file-descriptor is a Mihomo launch parameter; the Android host hands the VpnService fd as --tun-fd and desktop TUN is created by the kernel itself"
                )))
            }
            other => {
                return Err(ConfigError::Unsupported(format!(
                    "{path}: tun.{other} is not implemented (accepted keys: enable, device, stack, mtu, auto-route, auto-detect-interface, strict-route, kill-switch, kill-switch-allow-lan, auto-exclude-vpn, dns-hijack, dns-mode, inet6-address, iproute2-table-index, iproute2-rule-index, route-address, route-exclude-address, inet4-route-address, inet6-route-address, inet4-route-exclude-address, inet6-route-exclude-address)"
                )))
            }
        }
    }
    Ok(())
}

fn parse_tun_u32(
    value: &serde_yaml::Value,
    key: &str,
    path: &str,
) -> Result<u32, ConfigError> {
    let number = match value {
        serde_yaml::Value::Number(number) => number.as_u64(),
        serde_yaml::Value::String(text) => text.parse::<u64>().ok(),
        _ => None,
    }
    .ok_or_else(|| {
        ConfigError::InvalidValue(format!(
            "{path}: {key} must be a non-negative integer, found {value:?}"
        ))
    })?;
    u32::try_from(number).map_err(|_| {
        ConfigError::InvalidValue(format!("{path}: {key} {number} exceeds u32"))
    })
}

fn parse_dns_hijack_entries(
    entries: &[String],
    path: &str,
) -> Result<(Vec<SocketAddr>, bool), ConfigError> {
    let mut parsed = Vec::with_capacity(entries.len());
    let mut block_853 = false;
    for raw in entries {
        let text = raw.split_once("://").map(|(_, rest)| rest).unwrap_or(raw);
        // Pinned `parseTun` replaces the first "any" with 0.0.0.0.
        let text = text.replacen("any", "0.0.0.0", 1);
        let target: SocketAddr = text.parse().map_err(|error| {
            ConfigError::InvalidValue(format!(
                "{path}: tun.dns-hijack '{raw}' is not an ip:port address: {error}"
            ))
        })?;
        match target.port() {
            53 => {
                if !parsed.contains(&target) {
                    parsed.push(target);
                }
            }
            853 => {
                block_853 = true;
            }
            port => {
                return Err(ConfigError::Unsupported(format!(
                    "{path}: tun.dns-hijack '{raw}' targets port {port}, but the userspace stack only supports ports 53 and 853"
                )));
            }
        }
    }
    Ok((parsed, block_853))
}

fn parse_tun_string_list(
    value: &serde_yaml::Value,
    path: &str,
    key: &str,
) -> Result<Vec<String>, ConfigError> {
    let sequence = match value {
        serde_yaml::Value::Sequence(sequence) => sequence,
        serde_yaml::Value::Null => return Ok(Vec::new()),
        other => {
            return Err(ConfigError::InvalidValue(format!(
                "{path}: {key} must be a list, found {}",
                kind_of(other)
            )))
        }
    };
    let mut out = Vec::with_capacity(sequence.len());
    for item in sequence {
        let text = match item {
            serde_yaml::Value::String(text) => text.clone(),
            serde_yaml::Value::Number(number) => number.to_string(),
            other => {
                return Err(ConfigError::InvalidValue(format!(
                    "{path}: {key} entries must be strings, found {}",
                    kind_of(other)
                )))
            }
        };
        if text.trim().is_empty() {
            return Err(ConfigError::InvalidValue(format!(
                "{path}: {key} entries must not be empty"
            )));
        }
        out.push(text);
    }
    Ok(out)
}

fn parse_tun_prefix_list(
    value: &serde_yaml::Value,
    path: &str,
    key: &str,
) -> Result<Vec<String>, ConfigError> {
    Ok(parse_prefix_list(value, path, key)?
        .into_iter()
        .map(|network| network.to_string())
        .collect())
}

fn parse_prefix_list(
    value: &serde_yaml::Value,
    path: &str,
    key: &str,
) -> Result<Vec<ipnet_like::IpNet>, ConfigError> {
    let entries = parse_tun_string_list(value, path, key)?;
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let network: ipnet_like::IpNet = entry.parse().map_err(|error| {
            ConfigError::InvalidValue(format!("{path}: {key} '{entry}' is not a CIDR: {error}"))
        })?;
        out.push(network);
    }
    Ok(out)
}

/// Parse and validate `yaml` using the parent of `path` for relative files.
pub fn load_config(yaml: &str, path: &str) -> Result<LoadedConfig, ConfigError> {
    load_config_impl(yaml, path, false, config_dir(path))
}

/// User profiles retain the names of incompatible nodes so references stay
/// intact. Such a node fails explicitly if it is selected.
pub fn load_profile_config(yaml: &str, path: &str) -> Result<LoadedConfig, ConfigError> {
    load_profile_config_in(yaml, path, config_dir(path))
}

pub(crate) fn load_profile_config_in(yaml: &str, path: &str, base: &Path) -> Result<LoadedConfig, ConfigError> {
    load_config_impl(yaml, path, true, base)
}

fn config_dir(path: &str) -> &Path {
    Path::new(path).parent().unwrap_or_else(|| Path::new("."))
}

// The Apple host writes this YAML comment before compact JSON resources.
// Keep it in sync with `serialize_packet_config` in the Tauri host.
pub(crate) const PACKET_CONFIG_JSON: &str = "# Billow packet configuration JSON v1\n";

pub(crate) fn parse_config_document(bytes: &[u8]) -> Result<serde_yaml::Value, String> {
    if let Some(json) = bytes.strip_prefix(PACKET_CONFIG_JSON.as_bytes()) {
        return serde_json::from_slice(json).map_err(|error| error.to_string());
    }
    // Controller clients can send a complete JSON profile, including UTF-16
    // escape pairs for emoji in node and group names. Parse into the same
    // mapping type (including duplicate-key checks) without a YAML event
    // buffer. Flow YAML can also start with '{', so keep the YAML fallback.
    let object = bytes.trim_ascii();
    if object.starts_with(b"{") && object.ends_with(b"}") {
        if let Ok(value) = serde_json::from_slice(object) {
            return Ok(value);
        }
    }
    serde_yaml::from_slice(bytes).map_err(|error| error.to_string())
}

fn load_config_impl(yaml: &str, path: &str, importing: bool, base: &Path) -> Result<LoadedConfig, ConfigError> {
    let bytes = crate::age_config::decrypt_armored(yaml.as_bytes(), None)
        .map_err(|error| ConfigError::Invalid(format!("{path}: {error}")))?;
    let digest = format!("sha256:{}", hex_digest(yaml.as_bytes()));
    let invalid = |error| ConfigError::Invalid(format!("{path}: {error}"));
    if let Some(packet) = packet::PacketDocument::parse(&bytes).map_err(|error| invalid(error.to_string()))? {
        // A root merge can supply proxies as well as other fields. The normal
        // merge pass owns the entire document for that case.
        if !packet.fields.contains_key("<<") {
            return compile_config(serde_yaml::Value::Mapping(packet.fields), packet.proxies.as_deref(), digest, path, importing, base);
        }
    }
    let raw = parse_config_document(&bytes).map_err(invalid)?;
    drop(bytes);
    compile_config(raw, None, digest, path, importing, base)
}

fn compile_config(
    mut raw: serde_yaml::Value,
    packet_proxies: Option<&serde_json::value::RawValue>,
    digest: String,
    path: &str,
    importing: bool,
    base: &Path,
) -> Result<LoadedConfig, ConfigError> {
    raw.apply_merge().map_err(|e| ConfigError::Invalid(format!("{path}: {e}")))?;
    let mapping = match raw {
        serde_yaml::Value::Mapping(m) => m,
        other => {
            return Err(ConfigError::Invalid(format!(
                "{path}: top level must be a mapping, found {}",
                kind_of(&other)
            )))
        }
    };
    let mut warnings = Vec::new();

    let mut rules_value = None;
    let mut proxies_value = None;
    let mut rule_providers_value = None;
    let mut proxy_providers_value = None;
    let mut proxy_groups_value = None;
    let mut profile = ProfileConfig::default();
    let mut sub_rules_value = None;
    let mut authentication = Vec::new();
    let mut tls_roots: Vec<rustls_pki_types::CertificateDer<'static>> = Vec::new();
    let mut mixed_port = DEFAULT_PORT;
    let mut http_port = DEFAULT_PORT;
    let mut socks_port = DEFAULT_PORT;
    let mut redir_port = DEFAULT_PORT;
    let mut tproxy_port = DEFAULT_PORT;
    let mut allow_lan: Option<bool> = None;
    let mut inbound_admission = InboundAdmission::default();
    let mut inbound_tcp = crate::inbound_tcp::Options::default();
    let mut experimental = ExperimentalConfig::default();
    let mut bind: Option<String> = None;
    let mut mode = None;
    let mut unified_delay = false;
    let mut tcp_concurrent = false;
    let mut interface_name = String::new();
    let mut routing_mark = 0;
    let mut resource_http = ResourceHttp::default();
    let mut find_process_mode = FindProcessMode::default();
    let mut sniffer = crate::sniff::Sniffer::default();
    let mut log_level = None;
    let mut tcp_keepalive: Option<TcpKeepalive> = None;
    let mut geodata_mode = false;
    let mut geodata_loader = "memconservative".to_string();
    let mut geosite_matcher = "succinct".to_string();
    let mut geo_auto_update = false;
    let mut geo_update_interval = 24;
    let mut geox_url = GeoUrls::default();
    let mut dns = crate::dns::DnsConfig::default();
    let mut hosts = crate::dns::HostsConfig::default();
    let mut general_ipv6 = true;
    let mut tun = TunConfig::default();
    let mut controller = ControllerConfig::default();
    let mut listener_configs = None;
    let mut tunnel_configs = None;
    let mut app_rules_value = None;

    for (key, value) in mapping.iter() {
        let key = key.as_str().ok_or_else(|| {
            ConfigError::Invalid(format!(
                "{path}: top-level key must be a string, found {key:?}"
            ))
        })?;
        match key {
            "listeners" => listener_configs = Some(value),
            "tunnels" => tunnel_configs = Some(value),
            "x-billow-app-rules" => app_rules_value = Some(value),
            "mixed-port" => mixed_port = parse_port(value, path, key)?,
            "port" => http_port = parse_port(value, path, key)?,
            "socks-port" => socks_port = parse_port(value, path, key)?,
            "redir-port" => {
                redir_port = transparent_port(key, parse_port(value, path, key)?, &mut warnings).unwrap_or(0);
            }
            "tproxy-port" => {
                tproxy_port = transparent_port(key, parse_port(value, path, key)?, &mut warnings).unwrap_or(0);
            }
            "inbound-tfo" => inbound_tcp.fast_open = parse_bool(value, path, key)?,
            "inbound-mptcp" => inbound_tcp.multipath = parse_bool(value, path, key)?,
            "keep-alive-idle" | "keep-alive-interval" => {
                let secs = value
                    .as_u64()
                    .filter(|secs| *secs <= u64::from(u32::MAX / 1000))
                    .ok_or_else(|| {
                        ConfigError::InvalidValue(format!(
                            "{path}: {key} must be a non-negative integer number of seconds within the TCP socket range"
                        ))
                    })?;
                let keepalive = tcp_keepalive.get_or_insert_with(TcpKeepalive::default);
                let field = if key == "keep-alive-idle" {
                    &mut keepalive.idle
                } else {
                    &mut keepalive.interval
                };
                *field = Duration::from_secs(secs);
            }
            "disable-keep-alive" => {
                tcp_keepalive.get_or_insert_with(TcpKeepalive::default).disabled =
                    parse_bool(value, path, key)?;
            }
            "unified-delay" => unified_delay = parse_bool(value, path, key)?,
            "tcp-concurrent" => tcp_concurrent = parse_bool(value, path, key)?,
            "find-process-mode" => {
                let mode = parse_string(value, path, key)?;
                find_process_mode = FindProcessMode::parse(&mode).ok_or_else(|| ConfigError::InvalidValue(format!(
                    "{path}: find-process-mode '{mode}' must be strict, always or off"
                )))?;
                if !cfg!(any(windows, target_os = "linux", target_os = "macos", target_os = "android")) && find_process_mode != FindProcessMode::Off {
                    warnings.push(format!("find-process-mode '{mode}': system process lookup is currently available on Windows, Linux, macOS and the Android VPN host"));
                }
            }
            "allow-lan" => allow_lan = Some(parse_bool(value, path, key)?),
            "lan-allowed-ips" | "lan-disallowed-ips" | "skip-auth-prefixes" => {
                let prefixes = (!value.is_null()).then(|| parse_prefix_list(value, path, key)).transpose()?;
                match key {
                    "lan-allowed-ips" => inbound_admission.allowed = prefixes,
                    "lan-disallowed-ips" => inbound_admission.denied = prefixes,
                    _ => inbound_admission.skip_auth = prefixes,
                }
            }
            "bind-address" => {
                let s = parse_string(value, path, key)?;
                bind = Some(s);
            }
            "mode" => {
                let s = parse_string(value, path, key)?;
                let parsed = RoutingMode::parse(&s).ok_or_else(|| {
                    ConfigError::InvalidValue(format!("invalid mode '{s}' (expected rule, direct or global)"))
                })?;
                mode = Some(parsed.as_str().to_string());
            }
            "log-level" => {
                let s = parse_string(value, path, key)?;
                // Older Billow profiles use the tracing spelling "warn".
                let text = if s.eq_ignore_ascii_case("warn") { "warning" } else { &s };
                let level = crate::logging::LogLevel::parse(text).ok_or_else(|| {
                    ConfigError::Unsupported(format!("log-level '{s}' (supported: silent, error, warning, info, debug)"))
                })?;
                log_level = Some(level.as_str().into());
            }
            "rules" => rules_value = Some(value),
            "interface-name" => {
                if !value.is_null() {
                    interface_name = parse_string(value, path, key)?;
                }
            }
            "routing-mark" => routing_mark = parse_socket_mark(value, path, key)? as i32,
            "global-ua" if !value.is_null() => {
                let ua = parse_string(value, path, key)?;
                if http::HeaderValue::from_str(&ua).is_err() {
                    return Err(ConfigError::InvalidValue(format!("{path}: {key} is not a valid HTTP header value")));
                }
                resource_http.user_agent = ua;
            }
            "etag-support" if !value.is_null() => resource_http.etag = parse_bool(value, path, key)?,
            "global-ua" | "etag-support" => {},
            "proxies" => proxies_value = Some(value),
            "rule-providers" => rule_providers_value = Some(value),
            "proxy-providers" => proxy_providers_value = Some(value),
            "proxy-groups" => proxy_groups_value = Some(value),
            "profile" => profile = parse_profile(value, path, &mut warnings)?,
            "experimental" => experimental = parse_experimental(value, path)?,
            "sub-rules" => sub_rules_value = Some(value),
            "geodata-mode" => geodata_mode = parse_bool(value, path, key)?,
            "geodata-loader" => {
                let loader = parse_string(value, path, key)?.to_ascii_lowercase();
                match loader.as_str() {
                    "standard" | "memconservative" => geodata_loader = loader,
                    "memc" => geodata_loader = "memconservative".to_string(),
                    other => {
                        return Err(ConfigError::Unsupported(format!(
                            "geodata-loader '{other}' (standard and memconservative are implemented)"
                        )))
                    }
                }
            }
            "geosite-matcher" => {
                let matcher = parse_string(value, path, key)?.to_ascii_lowercase();
                match matcher.as_str() {
                    "succinct" | "mph" | "hybrid" => geosite_matcher = matcher,
                    // The pinned engine silently falls back to succinct for an
                    // unknown name; keep that behaviour but say so.
                    other => warnings.push(format!(
                        "geosite-matcher '{other}' is not a pinned value; using succinct"
                    )),
                }
            }
            "geo-auto-update" => {
                geo_auto_update = parse_bool(value, path, key)?;
            }
            "geo-update-interval" => {
                geo_update_interval = value
                    .as_u64()
                    .ok_or_else(|| {
                        ConfigError::InvalidValue(format!(
                            "{path}: geo-update-interval must be a non-negative integer"
                        ))
                    })?;
            }
            "authentication" => authentication = parse_authentication(value, path)?,
            "tls" => {
                let parsed = parse_tls(value, path, &mut warnings)?;
                tls_roots = parsed.roots;
                controller.certificate = parsed.server_certificate;
                controller.private_key = parsed.server_private_key;
                controller.client_auth = parsed.client_auth;
                controller.client_auth_cert = parsed.client_auth_cert;
            }
            "external-controller" => {
                controller.external_controller = Some(parse_controller_addr(value, path, key)?)
            }
            "external-controller-unix" => {
                let raw = parse_string(value, path, key)?;
                if raw.trim().is_empty() {
                    return Err(ConfigError::InvalidValue(format!(
                        "{path}: {key} must not be empty"
                    )));
                }
                controller.external_controller_unix = Some(std::path::PathBuf::from(raw));
            }
            "external-controller-tls" => {
                controller.external_controller_tls = Some(parse_controller_addr(value, path, key)?)
            }
            "external-controller-routing-mark" => {
                controller.routing_mark = parse_socket_mark(value, path, key)?;
            }
            "external-controller-pipe" => {
                let name = parse_string(value, path, key)?;
                if !name.is_empty() {
                    let prefix = r"\\.\pipe\";
                    if !name.strip_prefix(prefix).is_some_and(|suffix| !suffix.is_empty())
                        || name.contains('\0')
                    {
                        return Err(ConfigError::InvalidValue(format!(
                            "{path}: {key} must have a name starting with {prefix}"
                        )));
                    }
                    controller.external_controller_pipe = Some(name);
                }
            }
            "external-controller-cors" => {
                controller.cors = parse_cors(value, path, &mut warnings)?
            }
            "external-ui" => {
                let dir = parse_string(value, path, key)?;
                if !dir.is_empty() {
                    controller.external_ui = Some(std::path::PathBuf::from(dir));
                }
            }
            "external-ui-name" => {
                let name = parse_string(value, path, key)?;
                if !name.is_empty() {
                    if name == "." || name == ".." || name.contains(['/', '\\', ':', '\0']) {
                        return Err(ConfigError::InvalidValue(format!(
                            "{path}: {key} must be a directory name"
                        )));
                    }
                    controller.external_ui_name = Some(name);
                }
            }
            "external-ui-url" if value.is_null() => {}
            "external-ui-url" => {
                let raw = parse_string(value, path, key)?;
                if !raw.is_empty() {
                    crate::provider::validate_http_url(&raw)
                        .map_err(|error| ConfigError::InvalidValue(format!("{path}: {key}: {error}")))?;
                }
                controller.external_ui_url = Some(raw);
            }
            "external-doh-server" => {
                let mount = parse_string(value, path, key)?;
                if mount.starts_with('/') {
                    controller.external_doh_server = Some(mount);
                }
            }
            "secret" => controller.secret = parse_string(value, path, key)?,
            "hosts" => hosts = crate::dns::HostsConfig::parse(value, path)?,
            "dns" => dns = crate::dns::DnsConfig::parse(value, path, &mut warnings)?,
            "ipv6" => general_ipv6 = parse_bool(value, path, key)?,
            "tun" => tun = parse_tun(value, path, &mut warnings)?,
            "global-client-fingerprint" => {
                if !value.is_null() && !parse_string(value, path, key)?.is_empty() {
                    warnings.push("global-client-fingerprint was removed; set client-fingerprint on individual proxies".to_string());
                }
            }
            "sniffer" => sniffer = crate::sniff::Sniffer::parse(value)?,
            "geox-url" => {
                geox_url = serde_yaml::from_value(value.clone()).map_err(|e| {
                    ConfigError::InvalidValue(format!("{path}: geox-url must be a mapping of database URLs: {e}"))
                })?;
            }
            _ => {
                if KNOWN_UNSUPPORTED_TOP_LEVEL_KEYS.contains(&key) {
                    let boundary = match key {
                        "dns" | "hosts" => " (DNS/hosts are T22)",
                        _ => "",
                    };
                    return Err(ConfigError::Unsupported(format!(
                        "top-level key '{key}' is not implemented by the Rust kernel slice{boundary}"
                    )));
                }
                // Mihomo profiles often put YAML anchor templates at the root.
                // Merges have already expanded and extra keys have no runtime effect.
            }
        }
    }

    let host = match bind.as_deref() {
        None | Some("*") if allow_lan == Some(true) => IpAddr::from([0, 0, 0, 0]),
        None | Some("") | Some("*") => IpAddr::from([127, 0, 0, 1]),
        Some(s) => IpAddr::from_str(s).map_err(|_| {
            ConfigError::InvalidValue(format!("bind-address '{s}' is not an IP address"))
        })?,
    };
    if !host.is_loopback() {
        match allow_lan {
            Some(true) => {}
            _ => {
                return Err(ConfigError::InvalidValue(format!("bind-address '{host}' is not loopback; set allow-lan: true to expose the listener")));
            }
        }
    }
    if let Some(bind) = &bind {
        if bind.is_empty() {
            return Err(ConfigError::InvalidValue(
                "bind-address must not be empty".to_string(),
            ));
        }
    }

    let mut proxies = match (packet_proxies, proxies_value) {
        (Some(raw), _) => crate::proxies::parse_packet_proxy_entries(raw, importing, path, &mut warnings)?,
        (None, None) => Vec::new(),
        (None, Some(value)) => crate::proxies::parse_proxy_entries(value, importing, &mut warnings)?,
    };
    if let Some(static_proxies_value) = app_rules::extract_static_proxies(app_rules_value) {
        let extra = crate::proxies::parse_proxy_entries(
            static_proxies_value,
            importing,
            &mut warnings,
        )?;
        for proxy in extra {
            if !proxies.iter().any(|existing| existing.name == proxy.name) {
                proxies.push(proxy);
            }
        }
    }
    for proxy in &mut proxies {
        if let crate::proxies::Protocol::Tailscale(option) = &mut proxy.protocol {
            option.device.set_base(base);
        }
    }
    let proxy_providers = match proxy_providers_value {
        None => Vec::new(),
        Some(value) => parse_proxy_providers(value, path)?,
    };
    let rule_providers = match rule_providers_value {
        None => Vec::new(),
        Some(value) => parse_rule_providers(value, path)?,
    };
    sniffer.validate_filters(&rule_providers, &mut warnings)?;
    let provider_names = rule_providers
        .iter()
        .map(|provider| provider.name.clone())
        .collect::<BTreeSet<_>>();
    let mut proxy_groups = match proxy_groups_value {
        None => Vec::new(),
        Some(value) => parse_proxy_groups(
            value,
            path,
            &proxies,
            &proxy_providers,
            &mut warnings,
        )?,
    };

    if let Some(group) = proxy_groups.iter().find(|g| g.kind == GroupKind::Smart) {
        if optional_bool(&mapping, "lgbm-auto-update").map_err(|e| config_error_with_prefix(e, path))?.unwrap_or(false) {
            return Err(ConfigError::Unsupported(format!("{path}: Smart group '{}': 'lgbm-auto-update' requests unsupported model downloads", group.name)));
        }
    }

    // Mihomo exposes a built-in GLOBAL selector in configuration/rule mode
    // too, so an API mode change can use the same groups without reloading.
    if !proxy_groups.iter().any(|group| group.name == "GLOBAL") {
        let members = default_proxy_provider_names(&proxies, &proxy_groups).map(str::to_owned).collect();
        proxy_groups.push(ProxyGroup {
            name: "GLOBAL".into(),
            synthetic: true,
            kind: GroupKind::Select,
            proxies: members,
            use_providers: Vec::new(),
            url: DEFAULT_TEST_URL.to_string(),
            url_explicit: false,
            interval: 0,
            registration_interval: 0,
            timeout: 5000,
            lazy: true,
            max_failed_times: 5,
            expected_status: ExpectedStatus::default(),
            filter: Vec::new(),
            exclude_filter: Vec::new(),
            exclude_type: Vec::new(),
            tolerance: 0,
            strategy: LoadBalanceStrategy::ConsistentHashing,
            hash_key: HashKey::Default,
            default_selected: None,
            disable_udp: false,
            hidden: false,
            icon: String::new(),
            empty_fallback: EmptyFallback::Compatible,
            fallback_origin: FallbackOrigin::Default,
        });
    }

    crate::proxies::validate_dialer_proxies(&proxies, &proxy_groups)?;

    let sub_rule_names = match sub_rules_value {
        None => BTreeSet::new(),
        Some(value) => {
            let mapping = value.as_mapping().ok_or_else(|| {
                ConfigError::InvalidValue(format!("{path}: sub-rules must be a mapping"))
            })?;
            let mut names = BTreeSet::new();
            for key in mapping.keys() {
                let name = key.as_str().ok_or_else(|| {
                    ConfigError::InvalidValue(format!("{path}: sub-rules keys must be strings"))
                })?;
                if name.is_empty() {
                    return Err(ConfigError::InvalidValue(format!(
                        "{path}: sub-rules name must not be empty"
                    )));
                }
                names.insert(name.to_string());
            }
            names
        }
    };

    // Only profiles referencing named outbounds need the index. Borrow
    // names during parsing and keep just the original positions in rules.
    let names = std::cell::OnceCell::new();
    let context = RuleContext {
        named: &|name| names.get_or_init(|| {
            let mut names = HashMap::with_capacity(proxies.len() + proxy_groups.len());
            for (index, proxy) in proxies.iter().enumerate() {
                names.entry(proxy.name.as_str()).or_insert(Action::Proxy(index));
            }
            for (index, group) in proxy_groups.iter().enumerate() {
                names.entry(group.name.as_str()).or_insert(Action::Group(index));
            }
            names
        }).get(name).copied(),
        providers: &provider_names,
        sub_rules: &sub_rule_names,
    };
    if dns.fake_ip_filter_mode == crate::dns::FakeIpFilterMode::Rule {
        for text in &dns.fake_ip_filter {
            let mut fields: Vec<_> = text.split(',').map(trim_rule_field).collect();
            let policy = fields.len().checked_sub(1).ok_or_else(|| ConfigError::InvalidValue("empty Fake-IP rule".into()))?;
            fields[policy] = match fields[policy].trim().to_ascii_lowercase().as_str() {
                "real-ip" => "DIRECT",
                "fake-ip" => "REJECT",
                _ => return Err(ConfigError::InvalidValue(format!("dns.fake-ip-filter '{text}' requires fake-ip or real-ip"))),
            };
            let rule = parse_rule_line(&fields.join(","), true, &context)?;
            match &rule.matcher {
                Matcher::Match | Matcher::Domain(_) | Matcher::DomainSuffix(_) | Matcher::DomainKeyword(_) |
                Matcher::DomainRegex(_) | Matcher::DomainWildcard(_) | Matcher::GeoSite(_) => {}
                Matcher::RuleSet { name, .. } if rule_providers.iter().any(|provider| provider.name == *name && provider.behavior != RuleBehavior::IpCidr) => {}
                _ => return Err(ConfigError::InvalidValue(format!("dns.fake-ip-filter '{text}' requires a domain matcher"))),
            }
            dns.fake_ip_rules.push(rule);
        }
    }

    let mut rule_payloads = rule_api::RulePayloads::default();
    let sub_rules = match sub_rules_value {
        None => BTreeMap::new(),
        Some(value) => parse_sub_rules(value, path, &context, &mut rule_payloads)?,
    };
    verify_sub_rule_cycles(&sub_rules)?;

    let (rules, rules_source) = match rules_value {
        None => (Vec::new(), RulesSource::None),
        Some(value) => (parse_rules(value, path, &context, "", &mut rule_payloads)?, RulesSource::Inline),
    };

    let app_rules = app_rules::parse(app_rules_value, path, &context, &mut warnings)?;

    if mapping.contains_key("geo-update-interval") && !geo_auto_update {
        warnings.push("geo-update-interval has no effect while geo-auto-update is false".into());
    }
    let config = Config {
        listen: SocketAddr::new(host, mixed_port),
        ephemeral_mixed: false,
        http_port,
        socks_port,
        redir_port,
        tproxy_port,
        allow_lan: allow_lan.unwrap_or_default(),
        bind_ip: bind.as_deref().and_then(|ip| ip.parse().ok()),
        extra_inbounds: extra_inbound::parse(listener_configs, tunnel_configs, &context, base)?,
        inbound_admission,
        inbound_tcp,
        experimental,
        port_rebound_from: None,
        mode,
        unified_delay,
        tcp_concurrent,
        interface_name,
        routing_mark,
        resource_http,
        find_process_mode,
        sniffer,
        log_level,
        tcp_keepalive,
        empty_rules: rules.is_empty() && rules_source == RulesSource::None,
        rules,
        rule_payloads,
        rules_source,
        proxies,
        rule_providers,
        proxy_providers,
        proxy_groups,
        profile,
        sub_rules,
        geodata_mode,
        geodata_loader,
        geosite_matcher,
        geo_auto_update,
        geo_update_interval,
        geox_url,
        inbound_users: authentication,
        tls_roots,
        dns,
        hosts,
        ipv6: general_ipv6,
        tun,
        app_rules,
        controller,
        digest,
    };
    Ok(LoadedConfig { config, warnings })
}


/// Names visible to a rule line while it is parsed.
struct RuleContext<'a> {
    named: &'a dyn Fn(&str) -> Option<Action>,
    providers: &'a BTreeSet<String>,
    sub_rules: &'a BTreeSet<String>,
}

impl RuleContext<'_> {
    fn empty() -> RuleContext<'static> {
        static EMPTY: BTreeSet<String> = BTreeSet::new();
        RuleContext {
            named: &|_| None,
            providers: &EMPTY,
            sub_rules: &EMPTY,
        }
    }
}

fn parse_rules(
    value: &serde_yaml::Value,
    path: &str,
    context: &RuleContext<'_>,
    list: &str,
    payloads: &mut rule_api::RulePayloads,
) -> Result<Vec<Rule>, ConfigError> {
    let label = if list.is_empty() { "rules".to_owned() } else { format!("sub-rules[{list}]") };
    let seq = value
        .as_sequence()
        .ok_or_else(|| ConfigError::Invalid(format!("{path}: {label} must be a list")))?;
    let mut rules = Vec::with_capacity(seq.len());
    for (index, item) in seq.iter().enumerate() {
        let line = item.as_str().ok_or_else(|| {
            ConfigError::Invalid(format!(
                "{path}: {label}[{index}] must be a string, found {}",
                kind_of(item)
            ))
        })?;
        let (rule, original) = parse_rule_detail(line, true, context, true).map_err(|e| {
            let prefix = format!("{label}[{index}] ('{line}')");
            config_error_with_prefix(e, &prefix)
        })?;
        if let Some(payload) = original {
            payloads.remember(list, index, payload);
        }
        rules.push(rule);
    }
    Ok(rules)
}

fn parse_sub_rules(
    value: &serde_yaml::Value,
    path: &str,
    context: &RuleContext<'_>,
    payloads: &mut rule_api::RulePayloads,
) -> Result<BTreeMap<String, Vec<Rule>>, ConfigError> {
    let mapping = value
        .as_mapping()
        .ok_or_else(|| ConfigError::InvalidValue(format!("{path}: sub-rules must be a mapping")))?;
    let mut out = BTreeMap::new();
    for (key, rules) in mapping {
        let name = key.as_str().ok_or_else(|| {
            ConfigError::InvalidValue(format!("{path}: sub-rules keys must be strings"))
        })?;
        out.insert(
            name.to_string(),
            parse_rules(rules, path, context, name, payloads)?,
        );
    }
    Ok(out)
}

fn verify_sub_rule_cycles(sub_rules: &BTreeMap<String, Vec<Rule>>) -> Result<(), ConfigError> {
    let names: Vec<_> = sub_rules.keys().map(String::as_str).collect();
    // The parser verifies each reference and rejects SUB-RULE inside a
    // logical expression or another gate. Only list entries create edges.
    let edges: Vec<Vec<usize>> = sub_rules.values().map(|rules| {
        rules.iter().filter_map(|rule| match &rule.matcher {
            Matcher::SubRule { name, .. } => names.binary_search(&name.as_str()).ok(),
            _ => None,
        }).collect()
    }).collect();
    if let Some((_, path)) = find_reference_cycle(&edges) {
        let chain = path.iter().map(|&i| names[i]).collect::<Vec<_>>();
        return Err(ConfigError::InvalidValue(format!(
            "sub-rules contain a circular reference: {}", chain.join(" -> ")
        )));
    }
    Ok(())
}

fn config_error_with_prefix(error: ConfigError, prefix: &str) -> ConfigError {
    match error {
        ConfigError::Unsupported(message) => {
            ConfigError::Unsupported(format!("{prefix}: {message}"))
        }
        ConfigError::InvalidValue(message) => {
            ConfigError::InvalidValue(format!("{prefix}: {message}"))
        }
        ConfigError::Invalid(message) => ConfigError::Invalid(format!("{prefix}: {message}")),
        ConfigError::ConfigFailed(message) => {
            ConfigError::ConfigFailed(format!("{prefix}: {message}"))
        }
    }
}

/// Parse one clash rule line such as `DOMAIN-SUFFIX,example.com,REJECT` or
/// `IP-CIDR,10.0.0.0/8,DIRECT,no-resolve`.
pub fn parse_rule(line: &str) -> Result<Rule, ConfigError> {
    parse_rule_line(line, true, &RuleContext::empty())
}

/// Like [`parse_rule`] but resolves a rule outbound against the configured proxy names.
pub fn parse_rule_with_proxies(
    line: &str,
    proxies: &[crate::proxies::Proxy],
) -> Result<Rule, ConfigError> {
    let context = RuleContext {
        named: &|name| proxies.iter().position(|proxy| proxy.name == name).map(Action::Proxy),
        ..RuleContext::empty()
    };
    parse_rule_line(line, true, &context)
}

/// Parse a provider entry (no target field). `PROCESS-*-REGEX`, `DOMAIN-REGEX`
/// and the logic types keep commas in their payload.
/// Provider entries may themselves reference another provider with RULE-SET;
/// pass the registry names so those entries are not skipped as malformed.
pub(crate) fn parse_rule_without_target_in(
    line: &str,
    providers: &BTreeSet<String>,
) -> Result<Rule, ConfigError> {
    let context = RuleContext {
        providers,
        ..RuleContext::empty()
    };
    parse_rule_line(line, false, &context)
}

pub(crate) fn trim_rule_field(field: &str) -> &str {
    field.trim().trim_matches(['"', '\''])
}

fn parse_rule_line(
    line: &str,
    need_target: bool,
    context: &RuleContext<'_>,
) -> Result<Rule, ConfigError> {
    parse_rule_detail(line, need_target, context, false).map(|(rule, _)| rule)
}

/// Only profile rules have a controller row. When parsing one, carry any
/// noncanonical spellings up through its logical children in the same pass.
fn parse_rule_detail(
    line: &str,
    need_target: bool,
    context: &RuleContext<'_>,
    preserve_payload: bool,
) -> Result<(Rule, Option<String>), ConfigError> {
    let mut fields = line.split(',').map(trim_rule_field);
    let kind = fields.next().unwrap_or_default();
    let rule_type = SUPPORTED_RULE_TYPES.iter().copied()
        .find(|supported| supported.eq_ignore_ascii_case(kind))
        .ok_or_else(|| ConfigError::Unsupported(format!("rule type '{}'", kind.to_ascii_uppercase())))?;

    // Keep ordinary fields borrowed from the line. Only logical expressions
    // and regexes can have a payload split over multiple comma-separated fields.
    let combined;
    let (payload, target) = match rule_type {
        "MATCH" => match (fields.next(), fields.next()) {
            (Some(action), None) => ("", need_target.then_some(action)),
            _ => return Err(ConfigError::InvalidValue(format!(
                "MATCH takes <action>, got '{line}'"
            ))),
        },
        "AND" | "OR" | "NOT" | "SUB-RULE" | "DOMAIN-REGEX"
        | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX" => {
            let mut parts: Vec<_> = fields.by_ref().collect();
            if parts.is_empty() {
                return Err(ConfigError::InvalidValue(format!(
                    "{rule_type} takes <payload>{}, got '{line}'",
                    if need_target { ",<action>" } else { "" }
                )));
            }
            let target = if need_target { parts.pop() } else { None };
            combined = parts.join(",");
            (combined.as_str(), target)
        }
        _ => {
            let payload = fields.next();
            let target = if need_target { fields.next() } else { None };
            let Some(payload) = payload.filter(|_| !need_target || target.is_some()) else {
                return Err(ConfigError::InvalidValue(format!(
                    "{rule_type} takes <value>{}, got '{line}'",
                    if need_target { ",<action>" } else { "" }
                )));
            };
            (payload, target)
        }
    };

    let action_params = matches!(rule_type,
        "GEOIP" | "IP-ASN" | "IP-CIDR" | "IP-CIDR6" | "IP-SUFFIX" | "RULE-SET"
    );
    let (is_src, no_resolve) = parse_rule_params(rule_type, fields, action_params)?;
    let action = match target {
        None => Action::Direct,
        // SUB-RULE's target is the sub-rule list name; the list selects the
        // outbound, so the outer action field is unused.
        Some(_) if rule_type == "SUB-RULE" => Action::Direct,
        Some(target) => parse_action_with(target, context)?,
    };

    let mut original = None;
    let matcher = match rule_type {
        "MATCH" => Matcher::Match,
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-WILDCARD" => {
            if payload.is_empty() {
                return Err(ConfigError::InvalidValue(format!(
                    "{rule_type} needs a non-empty domain"
                )));
            }
            let value = payload.to_ascii_lowercase();
            match rule_type {
                "DOMAIN" => Matcher::Domain(value),
                "DOMAIN-SUFFIX" => Matcher::DomainSuffix(value),
                "DOMAIN-KEYWORD" => Matcher::DomainKeyword(value),
                _ => Matcher::DomainWildcard(value),
            }
        }
        "DOMAIN-REGEX" => {
            RuleRegex::compile(payload)?;
            Matcher::DomainRegex(payload.to_owned())
        }
        "GEOSITE" => {
            if payload.is_empty() {
                return Err(ConfigError::InvalidValue(
                    "GEOSITE needs a list name".to_string(),
                ));
            }
            Matcher::GeoSite(payload.to_owned())
        }
        "GEOIP" | "SRC-GEOIP" => {
            if payload.is_empty() {
                return Err(ConfigError::InvalidValue(
                    "GEOIP needs a country code".to_string(),
                ));
            }
            Matcher::GeoIp {
                country: payload.to_ascii_lowercase(),
                source: rule_type == "SRC-GEOIP" || is_src,
                no_resolve: no_resolve || rule_type == "SRC-GEOIP",
            }
        }
        "IP-ASN" | "SRC-IP-ASN" => {
            if !payload.chars().all(|c| c.is_ascii_digit()) || payload.is_empty() {
                return Err(ConfigError::InvalidValue(format!(
                    "{rule_type} needs a numeric ASN, got '{payload}'"
                )));
            }
            Matcher::IpAsn {
                asn: payload.to_owned(),
                source: rule_type == "SRC-IP-ASN" || is_src,
                no_resolve: no_resolve || rule_type == "SRC-IP-ASN",
            }
        }
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" => {
            let net = ipnet_like::IpNet::from_str(payload).map_err(|e| {
                ConfigError::InvalidValue(format!("{rule_type} '{payload}': {e}"))
            })?;
            if rule_type == "IP-CIDR6" && net.is_v4() {
                return Err(ConfigError::InvalidValue(format!(
                    "IP-CIDR6 '{payload}' must be an IPv6 CIDR"
                )));
            }
            Matcher::IpCidr {
                net,
                source: rule_type == "SRC-IP-CIDR" || is_src,
                no_resolve: no_resolve || rule_type == "SRC-IP-CIDR",
            }
        }
        "IP-SUFFIX" | "SRC-IP-SUFFIX" => {
            let net = ipnet_like::IpNet::from_str(payload).map_err(|e| {
                ConfigError::InvalidValue(format!("{rule_type} '{payload}': {e}"))
            })?;
            Matcher::IpSuffix {
                net,
                source: rule_type == "SRC-IP-SUFFIX" || is_src,
                no_resolve: no_resolve || rule_type == "SRC-IP-SUFFIX",
            }
        }
        "SRC-PORT" | "DST-PORT" | "IN-PORT" => {
            let kind = match rule_type {
                "SRC-PORT" => PortKind::Src,
                "DST-PORT" => PortKind::Dst,
                _ => PortKind::In,
            };
            Matcher::Port {
                kind,
                ranges: parse_required_ranges(payload, rule_type)?,
            }
        }
        "DSCP" => {
            let ranges = parse_unsigned_ranges::<u8>(payload, "DSCP")?;
            if payload.is_empty() || ranges.iter().any(|&(_, end)| end > 63) {
                return Err(ConfigError::InvalidValue(format!(
                    "DSCP '{payload}' needs a value or range within 0..=63"
                )));
            }
            Matcher::Dscp { payload: payload.to_owned(), ranges }
        }
        "UID" => {
            if !cfg!(any(target_os = "android", target_os = "linux")) {
                return Err(ConfigError::Unsupported("UID lookup is available on Linux and Android".into()));
            }
            let ranges = parse_required_ranges(payload, "UID")?;
            Matcher::Uid { payload: payload.to_owned(), ranges }
        }
        "NETWORK" => {
            let network = match payload.to_ascii_uppercase().as_str() {
                "TCP" => NetworkKind::Tcp,
                "UDP" => NetworkKind::Udp,
                other => {
                    return Err(ConfigError::Unsupported(format!(
                        "NETWORK '{other}' (only TCP and UDP are implemented)"
                    )))
                }
            };
            Matcher::Network(network)
        }
        "IN-TYPE" => Matcher::InType(parse_in_types(payload)?),
        "IN-NAME" | "IN-USER" | "REMATCH-NAME" => {
            if payload.split('/').any(|value| value.trim().is_empty()) {
                return Err(ConfigError::InvalidValue(format!(
                    "{rule_type} contains an empty value"
                )));
            }
            match rule_type {
                "IN-NAME" => Matcher::InName(payload.to_owned()),
                "IN-USER" => Matcher::InUser(payload.to_owned()),
                _ => Matcher::RematchName(payload.to_owned()),
            }
        }
        "PROCESS-NAME" | "PROCESS-PATH" => Matcher::Process {
            kind: if rule_type == "PROCESS-NAME" {
                ProcessKind::Name
            } else {
                ProcessKind::Path
            },
            pattern: payload.to_owned(),
            regex: false,
        },
        "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX" => {
            RuleRegex::compile(payload)?;
            Matcher::Process {
                kind: if rule_type == "PROCESS-NAME-REGEX" {
                    ProcessKind::Name
                } else {
                    ProcessKind::Path
                },
                pattern: payload.to_owned(),
                regex: true,
            }
        }
        "PROCESS-NAME-WILDCARD" | "PROCESS-PATH-WILDCARD" => {
            if payload.is_empty() {
                return Err(ConfigError::InvalidValue(format!(
                    "{rule_type} needs a non-empty pattern"
                )));
            }
            Matcher::ProcessWildcard {
                kind: if rule_type == "PROCESS-NAME-WILDCARD" {
                    ProcessKind::Name
                } else {
                    ProcessKind::Path
                },
                pattern: payload.to_owned(),
            }
        }
        "RULE-SET" => {
            if !context.providers.contains(payload) {
                return Err(ConfigError::ConfigFailed(format!(
                    "RULE-SET references undefined rule-provider '{payload}'"
                )));
            }
            Matcher::RuleSet {
                name: payload.to_owned(),
                source: is_src,
                no_resolve,
            }
        }
        "SUB-RULE" => {
            let name = target.ok_or_else(|| {
                ConfigError::InvalidValue("SUB-RULE needs a target action".to_string())
            })?;
            if !context.sub_rules.contains(name) {
                return Err(ConfigError::ConfigFailed(format!(
                    "SUB-RULE references undefined sub-rule '{name}'"
                )));
            }
            let gate_source = payload
                .strip_prefix('(')
                .and_then(|rest| rest.strip_suffix(')'))
                .unwrap_or(payload);
            let gate = parse_rule_line(gate_source, false, context)?;
            if matches!(gate.matcher, Matcher::Match | Matcher::SubRule { .. }) {
                return Err(ConfigError::Unsupported(
                    "SUB-RULE gate must be a non-MATCH, non-SUB-RULE rule".to_string(),
                ));
            }
            if preserve_payload {
                original = Some(payload.to_owned());
            }
            Matcher::SubRule {
                gate: Box::new(gate),
                name: name.to_string(),
            }
        }
        "AND" | "OR" | "NOT" => {
            let groups = parse_logic_groups(payload)?;
            let mut rules = Vec::with_capacity(groups.len());
            let mut spellings = Vec::new();
            for group in groups {
                let (inner, spelling) = parse_rule_detail(group, false, context, preserve_payload)?;
                if matches!(inner.matcher, Matcher::Match | Matcher::SubRule { .. }) {
                    return Err(ConfigError::Unsupported(format!(
                        "{rule_type} cannot contain MATCH or SUB-RULE"
                    )));
                }
                if let Some(spelling) = spelling {
                    spellings.resize_with(rules.len(), || None);
                    spellings.push(Some(spelling));
                }
                rules.push(inner);
            }
            let logic = match rule_type {
                "NOT" => {
                    if rules.len() != 1 {
                        return Err(ConfigError::InvalidValue(format!(
                            "NOT must contain exactly one rule, got {}",
                            rules.len()
                        )));
                    }
                    Matcher::Not(Box::new(rules.remove(0)))
                }
                "AND" => Matcher::And(rules),
                _ => Matcher::Or(rules),
            };
            if !spellings.is_empty() {
                original = Some(logic.logical_payload(&spellings));
            }
            logic
        }
        _ => unreachable!("rule type checked above"),
    };

    if preserve_payload && matches!(matcher, Matcher::Port { .. } | Matcher::IpSuffix { .. })
        && matcher.api_fields(None).1 != payload
    {
        original = Some(payload.to_owned());
    }
    Ok((Rule { matcher, action, no_resolve }, original))
}

fn parse_rule_params<'a>(
    rule_type: &str,
    params: impl Iterator<Item = &'a str>,
    action_params: bool,
) -> Result<(bool, bool), ConfigError> {
    let mut is_src = false;
    let mut no_resolve = false;
    let mut names = Vec::new();
    for param in params {
        match param {
            "" => {}
            "src" if action_params => is_src = true,
            "no-resolve" if action_params => no_resolve = true,
            other => names.push(other),
        }
    }
    if !names.is_empty() {
        return Err(ConfigError::Unsupported(format!(
            "rule parameter(s) {} on {rule_type}",
            names.join(", ")
        )));
    }
    if is_src {
        no_resolve = true;
    }
    Ok((is_src, no_resolve))
}

const REGEX_BACKTRACK_LIMIT: usize = 100_000;

/// A case-insensitive regular expression compiled for a routing rule.
#[derive(Clone, Debug)]
pub enum RuleRegex {
    Regular(regex::Regex),
    Extended(Box<fancy_regex::Regex>),
}

impl RuleRegex {
    pub(crate) fn compile(pattern: &str) -> Result<Self, ConfigError> {
        // Keep the linear-time matcher for ordinary rules. Use the bounded
        // backtracking engine for constructs such as lookaround and backreferences.
        if let Ok(regex) = regex::RegexBuilder::new(pattern).case_insensitive(true).build() {
            return Ok(Self::Regular(regex));
        }
        fancy_regex::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .backtrack_limit(REGEX_BACKTRACK_LIMIT)
            .build()
            .map(|regex| Self::Extended(Box::new(regex)))
            .map_err(|error| {
                ConfigError::Unsupported(format!("rule regex {pattern:?} is not supported: {error}"))
            })
    }

    pub fn is_match(&self, value: &str) -> bool {
        match self {
            Self::Regular(regex) => regex.is_match(value),
            Self::Extended(regex) => regex.is_match(value).unwrap_or(false),
        }
    }
}

/// Proxy names are matched case-sensitively unless the pattern opts in to
/// case folding. Bound the work of lookaround and backreferences.
pub(crate) fn compile_proxy_filter(pattern: &str) -> Result<fancy_regex::Regex, ConfigError> {
    fancy_regex::RegexBuilder::new(pattern)
        .backtrack_limit(REGEX_BACKTRACK_LIMIT)
        .build()
        .map_err(|error| ConfigError::Unsupported(format!("invalid proxy filter: {error}")))
}

fn parse_required_ranges<T: FromStr + Ord + Copy>(
    payload: &str,
    kind: &str,
) -> Result<Vec<(T, T)>, ConfigError> {
    let ranges = parse_unsigned_ranges(payload, kind)?;
    if ranges.is_empty() {
        return Err(ConfigError::InvalidValue(format!(
            "{kind} needs a value or range"
        )));
    }
    Ok(ranges)
}

fn parse_unsigned_ranges<T: FromStr + Ord + Copy>(
    payload: &str,
    kind: &str,
) -> Result<Vec<(T, T)>, ConfigError> {
    let text = payload.trim();
    if text.is_empty() || text == "*" {
        return Ok(Vec::new());
    }
    let parts = text.split([',', '/']);
    if parts.clone().count() > 28 {
        return Err(ConfigError::InvalidValue(format!(
            "{kind} has more than 28 ranges"
        )));
    }
    let mut ranges = Vec::new();
    for part in parts.filter(|part| !part.is_empty()) {
        let part = part.trim();
        let parse = |value: &str| {
            value.trim_matches(['[', ']', ' ']).parse::<T>().map_err(|_| {
                ConfigError::InvalidValue(format!("{kind} has an invalid range '{part}'"))
            })
        };
        let (start, end) = part.split_once('-').unwrap_or((part, part));
        let (start, end) = if part.is_empty() {
            (parse("0")?, parse("0")?)
        } else {
            (parse(start)?, parse(end)?)
        };
        ranges.push((start.min(end), start.max(end)));
    }
    Ok(ranges)
}

fn parse_in_types(payload: &str) -> Result<Vec<InType>, ConfigError> {
    let mut types = Vec::new();
    for part in payload.split('/') {
        let name = part.trim().to_ascii_uppercase();
        match name.as_str() {
            "NAIVE" => types.push(InType::Naive),
            "HYSTERIA2" => types.push(InType::Hysteria2),
            "TSUBASA" => types.push(InType::Tsubasa),
            "HTTP" => types.push(InType::Http),
            "HTTPS" => types.push(InType::Https),
            "SOCKS" => types.push(InType::Socks),
            "SOCKS4" => types.push(InType::Socks4),
            "SOCKS5" => types.push(InType::Socks5),
            "TUN" => types.push(InType::Tun),
            "INNER" => types.push(InType::Inner),
            "TUNNEL" => types.push(InType::Tunnel),
            "REDIR" => types.push(InType::Redir),
            "TPROXY" => types.push(InType::Tproxy),
            other => {
                return Err(ConfigError::Unsupported(format!(
                    "IN-TYPE '{other}'"
                )))
            }
        }
    }
    if types.is_empty() {
        return Err(ConfigError::InvalidValue(
            "IN-TYPE needs at least one listener type".to_string(),
        ));
    }
    Ok(types)
}

/// Split `((DOMAIN,a.com),(DOMAIN,b.com))` into its top-level parenthesized
/// groups, rejecting unbalanced input.
fn parse_logic_groups(payload: &str) -> Result<Vec<&str>, ConfigError> {
    let payload = payload.trim();
    if !payload.starts_with('(') || !payload.ends_with(')') {
        return Err(ConfigError::InvalidValue(format!(
            "logic rule payload must be parenthesized: '{payload}'"
        )));
    }
    let mut groups = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (index, ch) in payload.char_indices() {
        match ch {
            '(' => {
                depth += 1;
                if depth == 2 {
                    start = index + 1;
                }
            }
            ')' => {
                depth = depth.checked_sub(1).ok_or_else(|| {
                    ConfigError::InvalidValue(format!("logic rule '{payload}' has an extra ')'"))
                })?;
                if depth == 1 {
                    groups.push(&payload[start..index]);
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(ConfigError::InvalidValue(format!(
            "logic rule '{payload}' is missing ')'"
        )));
    }
    if groups.is_empty() {
        return Err(ConfigError::InvalidValue(format!(
            "logic rule '{payload}' contains no sub-rule"
        )));
    }
    Ok(groups)
}

fn parse_action_with(raw: &str, context: &RuleContext<'_>) -> Result<Action, ConfigError> {
    if let Some(action) = Action::from_builtin(raw) {
        return Ok(action);
    }
    match raw {
        "" => Err(ConfigError::InvalidValue(
            "missing outbound in rule".to_string(),
        )),
        other => (context.named)(other).ok_or_else(|| ConfigError::Unsupported(format!(
            "outbound '{other}' is not a configured proxy or proxy group (DIRECT, REJECT, REJECT-DROP, COMPATIBLE, PASS, PASS-RULE, inline proxies and proxy groups are available)"
        ))),
    }
}

fn parse_rule_providers(
    value: &serde_yaml::Value,
    path: &str,
) -> Result<Vec<RuleProviderConfig>, ConfigError> {
    let mapping = value.as_mapping().ok_or_else(|| {
        ConfigError::InvalidValue(format!("{path}: rule-providers must be a mapping"))
    })?;
    let mut providers = Vec::with_capacity(mapping.len());
    for (key, entry) in mapping {
        let name = key.as_str().ok_or_else(|| {
            ConfigError::InvalidValue(format!("{path}: rule-providers keys must be strings"))
        })?;
        if name.is_empty() {
            return Err(ConfigError::InvalidValue(format!(
                "{path}: rule-providers name must not be empty"
            )));
        }
        let location = format!("{path}: rule-providers.{name}");
        let fields = entry.as_mapping().ok_or_else(|| {
            ConfigError::InvalidValue(format!("{location} must be a mapping"))
        })?;
        let behavior = match optional_string(fields, "behavior")?.as_deref() {
            Some("domain") => RuleBehavior::Domain,
            Some("ipcidr") => RuleBehavior::IpCidr,
            Some("classical") => RuleBehavior::Classical,
            Some(other) => {
                return Err(ConfigError::Unsupported(format!(
                    "{location}: behavior '{other}' (domain, ipcidr and classical are implemented)"
                )))
            }
            None => {
                return Err(ConfigError::InvalidValue(format!(
                    "{location}: behavior is required"
                )))
            }
        };
        let format = match optional_string(fields, "format")?.as_deref() {
            None | Some("") | Some("yaml") => RuleFormat::Yaml,
            Some("text") => RuleFormat::Text,
            Some("mrs") => RuleFormat::Mrs,
            Some(other) => {
                return Err(ConfigError::Unsupported(format!(
                    "{location}: format '{other}' (yaml, text and mrs are implemented)"
                )))
            }
        };
        let vehicle = parse_provider_vehicle(fields, &location)?;
        let path_in_bundle = optional_string(fields, "path-in-bundle")?.filter(|path| !path.is_empty());
        let interval = optional_seconds(fields, "interval")?;
        let payload = optional_string_list(fields, "payload")?;
        let header = parse_provider_header(fields, &location)?;
        let proxy = optional_string(fields, "proxy")?;
        let size_limit = optional_positive_int(fields, "size-limit")?;
        providers.push(RuleProviderConfig {
            name: name.to_string(),
            behavior,
            format,
            vehicle,
            path_in_bundle,
            interval,
            payload,
            header,
            proxy,
            size_limit,
        });
    }
    Ok(providers)
}

fn parse_proxy_providers(
    value: &serde_yaml::Value,
    path: &str,
) -> Result<Vec<ProxyProviderConfig>, ConfigError> {
    let mapping = value.as_mapping().ok_or_else(|| {
        ConfigError::InvalidValue(format!("{path}: proxy-providers must be a mapping"))
    })?;
    let mut providers = Vec::with_capacity(mapping.len());
    for (key, entry) in mapping {
        let name = key.as_str().ok_or_else(|| {
            ConfigError::InvalidValue(format!("{path}: proxy-providers keys must be strings"))
        })?;
        if name == "default" {
            return Err(ConfigError::InvalidValue(format!("{path}: proxy-provider 'default' is reserved")));
        }
        if name.is_empty() {
            return Err(ConfigError::InvalidValue(format!(
                "{path}: proxy-providers name must not be empty"
            )));
        }
        let location = format!("{path}: proxy-providers.{name}");
        let fields = entry.as_mapping().ok_or_else(|| {
            ConfigError::InvalidValue(format!("{location} must be a mapping"))
        })?;
        let vehicle = parse_provider_vehicle(fields, &location)?;
        let interval = optional_seconds(fields, "interval")?;
        // Pinned `NewProxiesParser` splits both filters on a backtick and
        // compiles every piece as its own regexp.
        let filter = optional_string(fields, "filter")?;
        if let Some(pattern) = &filter {
            validate_provider_filter(pattern, &location, "filter")?;
        }
        let exclude_filter = optional_string(fields, "exclude-filter")?;
        if let Some(pattern) = &exclude_filter {
            validate_provider_filter(pattern, &location, "exclude-filter")?;
        }
        // `exclude-type` is a `|`-separated list in the pinned schema.
        let exclude_type = optional_string(fields, "exclude-type")?
            .map(|types| {
                types
                    .split('|')
                    .map(|value| value.trim().to_ascii_lowercase())
                    .filter(|value| !value.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let age_identities = match optional_string(fields, "age-secret-key")? {
            Some(secret) => crate::age_config::AgeIdentities::parse(secret).map_err(|error| {
                ConfigError::InvalidValue(format!("{location}: age-secret-key: {error}"))
            })?,
            None => None,
        };
        let overrides = parse_proxy_override(fields, &location)?;
        let health_check = parse_health_check(fields, &location)?;
        let payload = match optional_value(fields, "payload")? {
            None => Vec::new(),
            Some(value) => value
                .as_sequence()
                .ok_or_else(|| {
                    ConfigError::InvalidValue(format!("{location}: payload must be a list"))
                })?
                .clone(),
        };
        providers.push(ProxyProviderConfig {
            name: name.to_string(),
            vehicle,
            interval,
            filter,
            exclude_filter,
            exclude_type,
            proxy: optional_string(fields, "proxy")?,
            dialer_proxy: optional_string(fields, "dialer-proxy")?,
            overrides,
            size_limit: optional_positive_int(fields, "size-limit")?,
            header: parse_provider_header(fields, &location)?,
            health_check,
            payload,
            age_identities,
        });
    }
    Ok(providers)
}

/// `profile`: `store-selected` gates the selection cache (T23);
/// `store-fake-ip` belongs to the DNS/fake-ip store (T22) and is recorded only.
fn parse_profile(
    value: &serde_yaml::Value,
    path: &str,
    _warnings: &mut Vec<String>,
) -> Result<ProfileConfig, ConfigError> {
    if value.is_null() {
        return Ok(ProfileConfig::default());
    }
    let mapping = value.as_mapping().ok_or_else(|| {
        ConfigError::InvalidValue(format!("{path}: profile must be a mapping"))
    })?;
    let mut profile = ProfileConfig::default();
    for (key, item) in mapping {
        let key = key.as_str().ok_or_else(|| {
            ConfigError::InvalidValue(format!("{path}: profile keys must be strings"))
        })?;
        match key {
            "store-selected" => {
                profile.store_selected = yaml_bool(item, path, "profile.store-selected")?
            }
            "store-fake-ip" => {
                profile.store_fake_ip = yaml_bool(item, path, "profile.store-fake-ip")?
            }
            "x-billow-profile-id" => {
                profile.smart_profile_id = item.as_str().filter(|value| {
                    !value.is_empty() && value.len() <= 128
                        && value.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
                }).map(str::to_owned);
            }
            "x-billow-profile-name" => {
                profile.traffic_profile_name = item.as_str().map(str::trim).filter(|value| {
                    !value.is_empty() && value.len() <= 320
                }).map(str::to_owned);
            }
            // Pinned `RawProfile` declares two standard keys; its decoder
            // tolerates extra keys, so they are ignored the same way.
            _ => {}
        }
    }
    Ok(profile)
}

fn parse_experimental(
    value: &serde_yaml::Value,
    path: &str,
) -> Result<ExperimentalConfig, ConfigError> {
    let mut options = ExperimentalConfig::default();
    if value.is_null() {
        return Ok(options);
    }
    let mapping = value.as_mapping().ok_or_else(|| {
        ConfigError::InvalidValue(format!("{path}: experimental must be a mapping"))
    })?;
    for (key, item) in mapping {
        let key = key.as_str().ok_or_else(|| {
            ConfigError::InvalidValue(format!("{path}: experimental keys must be strings"))
        })?;
        if item.is_null() {
            continue;
        }
        match key {
            "quic-go-disable-gso" => {
                options.quic_socket.disable_gso = parse_bool(item, path, "experimental.quic-go-disable-gso")?;
            }
            "quic-go-disable-ecn" => {
                options.quic_socket.disable_ecn = parse_bool(item, path, "experimental.quic-go-disable-ecn")?;
            }
            "dialer-ip4p-convert" => {
                options.dialer_ip4p_convert = parse_bool(item, path, "experimental.dialer-ip4p-convert")?;
            }
            // Mihomo decodes fingerprints but does not use them.
            "fingerprints" if !item.is_sequence() => {
                return Err(ConfigError::InvalidValue(format!(
                    "{path}: experimental.fingerprints must be a sequence"
                )));
            }
            _ => {}
        }
    }
    Ok(options)
}

/// The pinned default test URL for groups and proxies.
pub const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";

/// `proxy-groups` (T23). Groups are validated as a DAG so a nested reference
/// may point at a group declared later (the pinned engine topological-sorts
/// `proxy-groups` before constructing them).
fn parse_proxy_groups(
    value: &serde_yaml::Value,
    path: &str,
    proxies: &[crate::proxies::Proxy],
    providers: &[ProxyProviderConfig],
    warnings: &mut Vec<String>,
) -> Result<Vec<ProxyGroup>, ConfigError> {
    let seq = match value.as_sequence() {
        Some(seq) => seq,
        None if value.is_null() => return Ok(Vec::new()),
        None => {
            return Err(ConfigError::InvalidValue(format!(
                "{path}: proxy-groups must be a list"
            )))
        }
    };
    let provider_names = providers
        .iter()
        .map(|provider| provider.name.as_str())
        .collect::<BTreeSet<_>>();
    // The same name order drives include-all expansion and member validation.
    // Keep the original positions for empty-fallback and avoid copying names.
    let mut proxy_order = (0..proxies.len()).collect::<Vec<_>>();
    proxy_order.sort_unstable_by_key(|&i| &proxies[i].name);
    let proxy_index = |name: &str| {
        proxy_order.binary_search_by(|&i| proxies[i].name.as_str().cmp(name))
            .ok().map(|position| proxy_order[position])
    };
    let group_names = seq
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let mapping = item.as_mapping().ok_or_else(|| {
                ConfigError::InvalidValue(format!(
                    "{path}: proxy-groups[{index}] must be a mapping"
                ))
            })?;
            let name = optional_string(mapping, "name")?.ok_or_else(|| {
                ConfigError::InvalidValue(format!("{path}: proxy group {index}: missing name"))
            })?;
            if name.is_empty() {
                return Err(ConfigError::InvalidValue(format!(
                    "{path}: proxy group {index}: name must not be empty"
                )));
            }
            Ok(name)
        })
        .collect::<Result<Vec<_>, ConfigError>>()?;
    let mut group_index = BTreeMap::new();
    for (index, name) in group_names.iter().enumerate() {
        if group_index.insert(name.as_str(), index).is_some() {
            return Err(ConfigError::InvalidValue(format!(
                "{path}: ProxyGroup {name}: duplicate group name"
            )));
        }
        if matches!(
            name.as_str(),
            "DIRECT" | "REJECT" | "REJECT-DROP" | "COMPATIBLE" | "PASS" | "PASS-RULE"
        ) || proxy_index(name).is_some()
        {
            return Err(ConfigError::InvalidValue(format!(
                "{path}: proxy group {name}: the duplicate name"
            )));
        }
    }
    verify_group_cycles(seq, &group_names, &group_index)?;

    let mut groups = Vec::with_capacity(seq.len());
    for (index, item) in seq.iter().enumerate() {
        let mapping = item.as_mapping().expect("checked above");
        let location = format!("{path}: proxy group[{index}]");
        let name = group_names[index].clone();
        let location = format!("{location} ({name})");
        let kind_raw = optional_string(mapping, "type")?.unwrap_or_default();
        let kind = match kind_raw.as_str() {
            "select" => GroupKind::Select,
            "url-test" => GroupKind::UrlTest,
            "fallback" => GroupKind::Fallback,
            "load-balance" => GroupKind::LoadBalance,
            "smart" => GroupKind::Smart,
            // Pinned v1.19.34 removed the relay group type with this message.
            "relay" => {
                return Err(ConfigError::Unsupported(format!(
                    "{location}: unsupported type: The group [{name}] with relay type was removed, please using dialer-proxy instead"
                )))
            }
            "" => {
                return Err(ConfigError::InvalidValue(format!(
                    "{location}: format error (type is required)"
                )))
            }
            other => {
                return Err(ConfigError::Unsupported(format!(
                    "{location}: unsupported type: {other}"
                )))
            }
        };
        if kind == GroupKind::Smart {
            for key in ["uselightgbm", "collectdata", "prefer-asn"] {
                if optional_bool(mapping, key).map_err(|e| config_error_with_prefix(e, &location))?
                    .unwrap_or(false)
                {
                    return Err(ConfigError::Unsupported(format!("{location}: Smart option '{key}' is not supported when enabled")));
                }
            }
            for key in ["strategy", "hash-key", "default-selected"] {
                if optional_string(mapping, key).map_err(|e| config_error_with_prefix(e, &location))?
                    .is_some_and(|value| !value.trim().is_empty()) {
                    return Err(ConfigError::Unsupported(format!("{location}: Smart option '{key}' cannot override automatic selection")));
                }
            }
            if let Some(priority) = optional_string(mapping, "policy-priority")
                .map_err(|e| config_error_with_prefix(e, &location))? {
                let neutral = priority.split(';').all(|rule| rule.trim().is_empty()
                    || rule.rsplit_once(':').is_some_and(|(pattern, weight)|
                        !pattern.trim().is_empty() && weight.trim().parse::<f64>() == Ok(1.0)));
                if !neutral {
                    return Err(ConfigError::Unsupported(format!("{location}: non-neutral Smart 'policy-priority' is not supported (priority direction differs between implementations)")));
                }
            }
        }
        // The pinned decoder reads these keys but only logs a removal notice.
        for (key, message) in [
            ("routing-mark", "routing-mark"),
            ("interface-name", "interface-name"),
            ("dialer-proxy", "dialer-proxy"),
        ] {
            if optional_value(mapping, key)?.is_some() {
                warnings.push(format!(
                    "{location}: '{message}' is not allowed on a group; set it on the proxy instead (pinned logs the same and continues)"
                ));
            }
        }
        let mut proxies_list = optional_string_list(mapping, "proxies")?;
        let mut use_providers = optional_string_list(mapping, "use")?;
        let empty_fallback_name = optional_string(mapping, "empty-fallback")?
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty());
        let mut fallback_origin = if empty_fallback_name.is_some() {
            FallbackOrigin::Configured
        } else {
            FallbackOrigin::Default
        };
        let empty_fallback_name = empty_fallback_name
            .unwrap_or_else(|| if kind == GroupKind::Smart { String::new() } else { "COMPATIBLE".into() });
        let include_all = optional_bool(mapping, "include-all")?.unwrap_or(false);
        let mut include_all_proxies = optional_bool(mapping, "include-all-proxies")?.unwrap_or(false);
        let mut include_all_providers =
            optional_bool(mapping, "include-all-providers")?.unwrap_or(false);
        if include_all {
            include_all_providers = true;
            include_all_proxies = true;
        }
        if include_all_providers {
            use_providers = provider_names.iter().map(|&name| name.to_owned()).collect();
        }
        let filter = split_backtick(optional_string(mapping, "filter")?);
        let exclude_filter = split_backtick(optional_string(mapping, "exclude-filter")?);
        let filter_regexes = filter.iter().map(|pattern| {
            compile_proxy_filter(pattern).map_err(|e| {
                config_error_with_prefix(e, &format!("{location}: filter {pattern:?}"))
            })
        }).collect::<Result<Vec<_>, _>>()?;
        for pattern in &exclude_filter {
            compile_proxy_filter(pattern).map_err(|e| {
                config_error_with_prefix(e, &format!("{location}: exclude-filter {pattern:?}"))
            })?;
        }
        if include_all_proxies {
            if filter.is_empty() {
                proxies_list.extend(proxy_order.iter().map(|&i| proxies[i].name.clone()));
            } else {
                for &i in &proxy_order {
                    let candidate = &proxies[i].name;
                    if filter_regexes.iter().any(|regex| regex.is_match(candidate).unwrap_or(false)) {
                        proxies_list.push(candidate.clone());
                    }
                }
            }
            if kind != GroupKind::Smart && proxies_list.is_empty() && use_providers.is_empty() {
                // Pinned `parser.go`: the empty expansion falls back to the
                // configured `empty-fallback` name, not a hard-coded
                // COMPATIBLE. `empty-fallback: REJECT` therefore blocks the
                // group instead of turning it into a direct route.
                if fallback_origin == FallbackOrigin::Default {
                    fallback_origin = FallbackOrigin::ExpandedDefault;
                }
                proxies_list.push(empty_fallback_name.clone());
            }
        }
        if kind != GroupKind::Smart && proxies_list.is_empty() && use_providers.is_empty() {
            return Err(ConfigError::InvalidValue(format!(
                "{location}: `use` or `proxies` missing"
            )));
        }
        for member in &proxies_list {
            let known = matches!(
                member.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP" | "COMPATIBLE" | "PASS" | "PASS-RULE"
            )
                || proxy_index(member).is_some()
                || group_index.contains_key(member.as_str());
            if !known {
                return Err(ConfigError::InvalidValue(format!(
                    "{location}: '{member}' not found"
                )));
            }
        }
        if !proxies_list.is_empty() && provider_names.contains(name.as_str()) {
            return Err(ConfigError::InvalidValue(format!("{location}: duplicate proxy-provider name '{name}'")));
        }
        for provider in &use_providers {
            if !provider_names.contains(provider.as_str()) {
                return Err(ConfigError::InvalidValue(format!(
                    "{location}: '{provider}' not found"
                )));
            }
        }
        let explicit_url = optional_string(mapping, "url")?
            .map(|url| url.trim().to_string())
            .filter(|url| !url.is_empty());
        let url = match &explicit_url {
            Some(url) => url.clone(),
            None => {
                // Pinned uses the first `use` provider's health-check URL when
                // the group has no URL; otherwise the built-in default.
                let from_provider = use_providers.iter().find_map(|name| {
                    providers
                        .iter()
                        .find(|provider| &provider.name == name)
                        .and_then(|provider| provider.health_check.url.clone())
                        .filter(|url| !url.trim().is_empty())
                });
                from_provider.unwrap_or_else(|| DEFAULT_TEST_URL.to_string())
            }
        };
        let mut interval = optional_positive_int(mapping, "interval")?.unwrap_or(0);
        let registration_interval = interval;
        let timeout = optional_positive_int(mapping, "timeout")?.unwrap_or(0);
        let max_failed_times = optional_positive_int(mapping, "max-failed-times")?.unwrap_or(0)
            as usize;
        let lazy = optional_bool(mapping, "lazy")?.unwrap_or(true);
        let expected_status = ExpectedStatus::parse(
            &optional_string_or_number(mapping, "expected-status")?.unwrap_or_default(),
        )
        .map_err(|e| ConfigError::InvalidValue(format!("{location}: {e}")))?;
        let exclude_type = optional_string(mapping, "exclude-type")?
            .map(|types| {
                types
                    .split('|')
                    .map(|value| value.trim().to_ascii_lowercase())
                    .filter(|value| !value.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        // A `select` group has no automatic health check; every other type
        // defaults to 300 s, but only when the group owns an inline member
        // provider (the pinned parser sets it inside that branch).
        if kind != GroupKind::Select && interval == 0 && !proxies_list.is_empty() {
            interval = 300;
        }
        let tolerance = optional_positive_int(mapping, "tolerance")?.unwrap_or(0);
        if tolerance > u64::from(u16::MAX) {
            return Err(ConfigError::InvalidValue(format!(
                "{location}: tolerance {tolerance} exceeds 65535"
            )));
        }
        let tolerance = tolerance as u16;
        let (strategy, hash_key) = if kind == GroupKind::LoadBalance {
            load_balance_options(mapping, &location)?
        } else {
            (LoadBalanceStrategy::ConsistentHashing, HashKey::Default)
        };
        let default_selected = optional_string(mapping, "default-selected")?;
        let empty_fallback = match empty_fallback_name.as_str() {
            "" if kind == GroupKind::Smart => EmptyFallback::Fail,
            "COMPATIBLE" => EmptyFallback::Compatible,
            "DIRECT" => EmptyFallback::Direct,
            "REJECT" => EmptyFallback::Reject,
            "REJECT-DROP" => EmptyFallback::RejectDrop,
            "PASS" => EmptyFallback::Pass,
            "PASS-RULE" => EmptyFallback::PassRule,
            other => match proxy_index(other) {
                Some(index) => EmptyFallback::Proxy(index),
                None => {
                    return Err(ConfigError::InvalidValue(format!(
                        "{location}: empty fallback proxy '{other}' not found"
                    )))
                }
            },
        };
        groups.push(ProxyGroup {
            name,
            synthetic: false,
            kind,
            proxies: proxies_list,
            use_providers,
            url,
            url_explicit: explicit_url.is_some(),
            interval,
            registration_interval,
            timeout,
            lazy,
            max_failed_times,
            expected_status,
            filter,
            exclude_filter,
            exclude_type,
            tolerance,
            strategy,
            hash_key,
            default_selected: default_selected.filter(|name| !name.is_empty()),
            disable_udp: optional_bool(mapping, "disable-udp")?.unwrap_or(false),
            hidden: optional_bool(mapping, "hidden")?.unwrap_or(false),
            icon: optional_string(mapping, "icon")?.unwrap_or_default(),
            empty_fallback,
            fallback_origin,
        });
    }
    Ok(groups)
}

fn split_backtick(raw: Option<String>) -> Vec<String> {
    match raw {
        None => Vec::new(),
        Some(text) => {
            // Pinned `strings.Split(filter, "`")` after a non-empty check: an
            // empty piece is a valid regexp that matches every name.
            if text.is_empty() {
                Vec::new()
            } else {
                text.split('`').map(str::to_string).collect()
            }
        }
    }
}

fn load_balance_options(
    mapping: &serde_yaml::Mapping,
    location: &str,
) -> Result<(LoadBalanceStrategy, HashKey), ConfigError> {
    let strategy = match optional_string(mapping, "strategy")?.as_deref() {
        None | Some("") | Some("consistent-hashing") => {
            LoadBalanceStrategy::ConsistentHashing
        }
        Some("round-robin") => LoadBalanceStrategy::RoundRobin,
        Some("sticky-sessions") => LoadBalanceStrategy::StickySessions,
        Some(other) => {
            return Err(ConfigError::Unsupported(format!(
                "{location}: unsupported strategy: {other}"
            )))
        }
    };
    let hash_key = match optional_string(mapping, "hash-key")?.as_deref() {
        None | Some("") => HashKey::Default,
        Some("in-user") => HashKey::InUser,
        Some(other) => {
            return Err(ConfigError::Unsupported(format!(
                "{location}: unsupported hash-key: {other}"
            )))
        }
    };
    if strategy == LoadBalanceStrategy::RoundRobin && hash_key != HashKey::Default {
        return Err(ConfigError::Unsupported(format!(
            "{location}: unsupported hash-key: round-robin does not hash"
        )));
    }
    Ok((strategy, hash_key))
}

/// Reject group cycles (including self references) with the pinned "loop"
/// wording. Nested references may point forwards; only cycles fail.
fn verify_group_cycles(
    seq: &[serde_yaml::Value],
    names: &[String],
    group_index: &BTreeMap<&str, usize>,
) -> Result<(), ConfigError> {
    let mut edges = Vec::with_capacity(seq.len());
    for item in seq {
        let mapping = item.as_mapping().expect("checked by the caller");
        let members = optional_string_list(mapping, "proxies")?;
        edges.push(members.iter()
            .filter_map(|member| group_index.get(member.as_str()).copied())
            .collect::<Vec<_>>());
    }
    if let Some((start, path)) = find_reference_cycle(&edges) {
        let chain = path[start..].iter().map(|&i| names[i].as_str()).collect::<Vec<_>>();
        return Err(ConfigError::InvalidValue(format!(
            "ProxyGroup {}: loop detected: {}", chain[0], chain.join(" -> ")
        )));
    }
    Ok(())
}

/// Return the first cycle's offset and the path up to the repeated node.
/// Visit each shared subtree once without recursing down long references.
fn find_reference_cycle(edges: &[Vec<usize>]) -> Option<(usize, Vec<usize>)> {
    #[derive(Clone, Copy)]
    enum Visit {
        New,
        Active(usize),
        Done,
    }
    let mut visits = vec![Visit::New; edges.len()];
    let mut stack = Vec::new();
    for root in 0..edges.len() {
        if matches!(visits[root], Visit::Done) {
            continue;
        }
        visits[root] = Visit::Active(0);
        stack.push((root, edges[root].iter()));
        while let Some((node, children)) = stack.last_mut() {
            let Some(&child) = children.next() else {
                visits[*node] = Visit::Done;
                stack.pop();
                continue;
            };
            match visits[child] {
                Visit::Done => {}
                Visit::New => {
                    visits[child] = Visit::Active(stack.len());
                    stack.push((child, edges[child].iter()));
                }
                Visit::Active(start) => {
                    let path = stack.iter().map(|(i, _)| *i).chain(std::iter::once(child)).collect();
                    return Some((start, path));
                }
            }
        }
    }
    None
}

fn validate_provider_filter(
    patterns: &str,
    location: &str,
    key: &str,
) -> Result<(), ConfigError> {
    for pattern in patterns.split('`') {
        if pattern.is_empty() {
            continue;
        }
        compile_proxy_filter(pattern).map_err(|e| {
            config_error_with_prefix(e, &format!("{location}: {key} {pattern:?}"))
        })?;
    }
    Ok(())
}

fn parse_proxy_override(
    fields: &serde_yaml::Mapping,
    location: &str,
) -> Result<ProxyOverride, ConfigError> {
    let mut overrides = ProxyOverride::default();
    let Some(value) = optional_value(fields, "override")?.filter(|value| !value.is_null()) else {
        return Ok(overrides);
    };
    let mapping = value.as_mapping().ok_or_else(|| {
        ConfigError::InvalidValue(format!("{location}: override must be a mapping"))
    })?;
    for (key, value) in mapping {
        let key = key.as_str().ok_or_else(|| {
            ConfigError::InvalidValue(format!("{location}: override keys must be strings"))
        })?;
        if value.is_null() {
            continue;
        }
        let field = format!("override.{key}");
        let boolean = || match value.as_i64() {
            Some(value) => Ok(value != 0),
            None => yaml_bool(value, location, &field),
        };
        let string = || yaml_string(value, location, &field);
        match key {
            "tfo" => overrides.tfo = Some(boolean()?),
            "mptcp" => overrides.mptcp = Some(boolean()?),
            "udp" => overrides.udp = Some(boolean()?),
            "udp-over-tcp" => overrides.udp_over_tcp = Some(boolean()?),
            "up" => overrides.up = Some(string()?),
            "down" => overrides.down = Some(string()?),
            "skip-cert-verify" => overrides.skip_cert_verify = Some(boolean()?),
            "name-cert-verify" => overrides.name_cert_verify = Some(string()?),
            "interface-name" => overrides.interface_name = Some(string()?),
            "ip-version" => overrides.ip_version = Some(string()?),
            "routing-mark" => {
                let mark = value.as_i64().or_else(|| {
                    crate::proxies::parse_go_int(value.as_str()?).map(|mark| mark as i64)
                });
                overrides.routing_mark = Some(mark.ok_or_else(|| {
                    ConfigError::InvalidValue(format!("{location}: {field} must be an integer"))
                })?);
            }
            "dialer-proxy" => overrides.dialer_proxy = Some(string()?),
            "additional-prefix" => overrides.additional_prefix = Some(string()?),
            "additional-suffix" => overrides.additional_suffix = Some(string()?),
            "proxy-name" => {
                let items = value.as_sequence().ok_or_else(|| {
                    ConfigError::InvalidValue(format!(
                        "{location}: override.proxy-name must be a list"
                    ))
                })?;
                for item in items {
                    let item = item.as_mapping().ok_or_else(|| {
                        ConfigError::InvalidValue(format!(
                            "{location}: override.proxy-name entries must be mappings"
                        ))
                    })?;
                    let pattern = optional_string(item, "pattern")?.ok_or_else(|| {
                        ConfigError::InvalidValue(format!(
                            "{location}: override.proxy-name entries need a pattern"
                        ))
                    })?;
                    compile_proxy_filter(&pattern).map_err(|e| {
                        config_error_with_prefix(
                            e,
                            &format!("{location}: override.proxy-name {pattern:?}"),
                        )
                    })?;
                    let target = optional_string(item, "target")?.unwrap_or_default();
                    overrides.proxy_name.push(ProxyNameRewrite { pattern, target });
                }
            }
            other => {
                return Err(ConfigError::Unsupported(format!(
                    "{location}: override.{other} is not implemented"
                )))
            }
        }
    }
    Ok(overrides)
}

fn yaml_bool(
    value: &serde_yaml::Value,
    location: &str,
    key: &str,
) -> Result<bool, ConfigError> {
    match value {
        serde_yaml::Value::Bool(flag) => Ok(*flag),
        other => Err(ConfigError::InvalidValue(format!(
            "{location}: {key} must be a boolean, found {}",
            kind_of(other)
        ))),
    }
}

fn yaml_string(
    value: &serde_yaml::Value,
    location: &str,
    key: &str,
) -> Result<String, ConfigError> {
    match value {
        serde_yaml::Value::String(text) => Ok(text.clone()),
        serde_yaml::Value::Number(number) => Ok(number.to_string()),
        other => Err(ConfigError::InvalidValue(format!(
            "{location}: {key} must be a string, found {}",
            kind_of(other)
        ))),
    }
}

fn parse_health_check(
    fields: &serde_yaml::Mapping,
    location: &str,
) -> Result<HealthCheckConfig, ConfigError> {
    let mut config = HealthCheckConfig::default();
    let Some(value) = optional_value(fields, "health-check")? else {
        return Ok(config);
    };
    let mapping = value.as_mapping().ok_or_else(|| {
        ConfigError::InvalidValue(format!("{location}: health-check must be a mapping"))
    })?;
    config.enable = optional_bool(mapping, "enable")?.unwrap_or(false);
    config.url = optional_string(mapping, "url")?;
    config.interval = optional_seconds(mapping, "interval")?
        .map(|duration| duration.as_secs())
        .unwrap_or(300);
    // Pinned `NewHealthCheck` reads this as milliseconds (`time.Duration(t) *
    // time.Millisecond`), like the group `timeout` key.
    config.timeout = optional_positive_int(mapping, "timeout")?.unwrap_or(0);
    config.lazy = optional_bool(mapping, "lazy")?.unwrap_or(true);
    config.expected_status = match optional_value(mapping, "expected-status")? {
        None | Some(serde_yaml::Value::Null) => String::new(),
        Some(serde_yaml::Value::String(value)) => value.clone(),
        // The pinned schema is a string but the decoder is weakly typed;
        // `expected-status: 204` is the common spelling.
        Some(serde_yaml::Value::Number(value)) => value.to_string(),
        Some(other) => {
            return Err(ConfigError::InvalidValue(format!(
                "{location}: expected-status must be a string or number, found {}",
                kind_of(other)
            )))
        }
    };
    if config.enable && config.url.as_deref().unwrap_or("").is_empty() {
        return Err(ConfigError::InvalidValue(format!(
            "{location}: health-check.enable needs a url"
        )));
    }
    // Validate the expected-status syntax now so a typo fails at load instead
    // of being discovered by the health scheduler.
    if !config.expected_status.trim().is_empty() {
        ExpectedStatus::parse(&config.expected_status)
            .map_err(|e| config_error_with_prefix(ConfigError::InvalidValue(e), location))?;
    }
    Ok(config)
}

fn parse_provider_vehicle(
    fields: &serde_yaml::Mapping,
    location: &str,
) -> Result<ProviderVehicle, ConfigError> {
    let kind = optional_string(fields, "type")?.unwrap_or_default();
    match kind.as_str() {
        "file" => {
            let path = optional_string(fields, "path")?.ok_or_else(|| {
                ConfigError::InvalidValue(format!("{location}: file provider needs a path"))
            })?;
            if path.is_empty() {
                return Err(ConfigError::InvalidValue(format!(
                    "{location}: file provider path must not be empty"
                )));
            }
            Ok(ProviderVehicle::File {
                path: std::path::PathBuf::from(path),
            })
        }
        "http" => {
            let url = optional_string(fields, "url")?.ok_or_else(|| {
                ConfigError::InvalidValue(format!("{location}: http provider needs a url"))
            })?;
            if crate::http_url::parse(&url).is_none() {
                return Err(ConfigError::InvalidValue(format!(
                    "{location}: provider url '{url}' must be http(s)"
                )));
            }
            let path = optional_string(fields, "path")?
                .filter(|path| !path.is_empty())
                .map(std::path::PathBuf::from);
            Ok(ProviderVehicle::Http { url, path })
        }
        "inline" => Ok(ProviderVehicle::Inline),
        other => Err(ConfigError::Unsupported(format!(
            "{location}: provider type '{other}' (file, http and inline are implemented)"
        ))),
    }
}

fn parse_provider_header(
    fields: &serde_yaml::Mapping,
    location: &str,
) -> Result<Vec<(String, String)>, ConfigError> {
    let headers = crate::provider_cache::header_pairs(optional_value(fields, "header")?)
        .map_err(|reason| ConfigError::InvalidValue(format!("{location}: {reason}")))?;
    for (name, value) in &headers {
        if http::HeaderName::from_bytes(name.as_bytes()).is_err() || http::HeaderValue::from_str(value).is_err() {
            return Err(ConfigError::InvalidValue(format!("{location}: invalid HTTP header {name:?}")));
        }
    }
    Ok(headers.into_iter().map(|(key, value)| (key.to_string(), value.to_string())).collect())
}

fn optional_value<'a>(
    fields: &'a serde_yaml::Mapping,
    key: &str,
) -> Result<Option<&'a serde_yaml::Value>, ConfigError> {
    Ok(fields.get(&serde_yaml::Value::String(key.to_string())))
}

fn optional_string(fields: &serde_yaml::Mapping, key: &str) -> Result<Option<String>, ConfigError> {
    match optional_value(fields, key)? {
        None | Some(serde_yaml::Value::Null) => Ok(None),
        Some(serde_yaml::Value::String(value)) => Ok(Some(value.clone())),
        Some(other) => Err(ConfigError::InvalidValue(format!(
            "'{key}' must be a string, found {}",
            kind_of(other)
        ))),
    }
}

/// Strings that the pinned weakly-typed decoder also accepts as numbers
/// (e.g. `expected-status: 204`).
fn optional_string_or_number(
    fields: &serde_yaml::Mapping,
    key: &str,
) -> Result<Option<String>, ConfigError> {
    match optional_value(fields, key)? {
        None | Some(serde_yaml::Value::Null) => Ok(None),
        Some(serde_yaml::Value::String(value)) => Ok(Some(value.clone())),
        Some(serde_yaml::Value::Number(value)) => Ok(Some(value.to_string())),
        Some(other) => Err(ConfigError::InvalidValue(format!(
            "'{key}' must be a string or number, found {}",
            kind_of(other)
        ))),
    }
}

fn optional_bool(fields: &serde_yaml::Mapping, key: &str) -> Result<Option<bool>, ConfigError> {
    match optional_value(fields, key)? {
        None | Some(serde_yaml::Value::Null) => Ok(None),
        Some(serde_yaml::Value::Bool(value)) => Ok(Some(*value)),
        Some(other) => Err(ConfigError::InvalidValue(format!(
            "'{key}' must be a boolean, found {}",
            kind_of(other)
        ))),
    }
}

fn optional_positive_int(
    fields: &serde_yaml::Mapping,
    key: &str,
) -> Result<Option<u64>, ConfigError> {
    match optional_value(fields, key)? {
        None | Some(serde_yaml::Value::Null) => Ok(None),
        Some(value) => {
            let parsed = value.as_u64().or_else(|| {
                value
                    .as_str()
                    .and_then(|text| text.trim().parse::<u64>().ok())
            });
            parsed.map(Some).ok_or_else(|| {
                ConfigError::InvalidValue(format!("'{key}' must be a non-negative integer"))
            })
        }
    }
}

fn optional_seconds(
    fields: &serde_yaml::Mapping,
    key: &str,
) -> Result<Option<Duration>, ConfigError> {
    optional_positive_int(fields, key).map(|value| value.map(Duration::from_secs))
}

fn optional_string_list(
    fields: &serde_yaml::Mapping,
    key: &str,
) -> Result<Vec<String>, ConfigError> {
    match optional_value(fields, key)? {
        None | Some(serde_yaml::Value::Null) => Ok(Vec::new()),
        Some(serde_yaml::Value::Sequence(items)) => items
            .iter()
            .map(|item| {
                item.as_str().map(str::to_string).ok_or_else(|| {
                    ConfigError::InvalidValue(format!("'{key}' entries must be strings"))
                })
            })
            .collect(),
        Some(other) => Err(ConfigError::InvalidValue(format!(
            "'{key}' must be a list, found {}",
            kind_of(other)
        ))),
    }
}
struct ParsedTls {
    roots: Vec<rustls_pki_types::CertificateDer<'static>>,
    /// Top-level `tls.certificate` when it names a file (pinned uses it for
    /// `external-controller-tls`); a directory is read as client trust roots.
    server_certificate: Option<Vec<u8>>,
    /// Top-level `tls.private-key` (controller TLS).
    server_private_key: Option<Vec<u8>>,
    client_auth: ClientAuthMode,
    client_auth_cert: String,
}

fn parse_tls(
    value: &serde_yaml::Value,
    path: &str,
    warnings: &mut Vec<String>,
) -> Result<ParsedTls, ConfigError> {
    let map = value
        .as_mapping()
        .ok_or_else(|| ConfigError::InvalidValue(format!("{path}: tls must be a mapping")))?;
    let base = std::path::Path::new(path).parent().map(|p| p.to_path_buf());
    let mut pems = Vec::new();
    let mut roots = Vec::new();
    let mut server_certificate = None;
    let mut server_private_key = None;
    let mut client_auth = ClientAuthMode::default();
    let mut client_auth_cert = String::new();
    let resolve = |raw: &str| -> std::path::PathBuf {
        let candidate = std::path::PathBuf::from(raw);
        match (&base, candidate.is_absolute()) {
            (Some(dir), false) if !dir.as_os_str().is_empty() => dir.join(candidate),
            _ => candidate,
        }
    };
    for (key, item) in map {
        match key.as_str() {
            // Mihomo uses this spelling and takes inline trust anchors only.
            Some("custom-certifactes") if item.is_null() => {}
            Some("custom-certifactes") => {
                let entries = item.as_sequence().ok_or_else(|| {
                    ConfigError::InvalidValue(format!("{path}: tls.custom-certifactes must be a list"))
                })?;
                for (index, entry) in entries.iter().enumerate() {
                    let count = roots.len();
                    match entry {
                        serde_yaml::Value::String(pem) => {
                            let mut reader = pem.as_bytes();
                            roots.extend(rustls_pemfile::certs(&mut reader).flatten().filter(|der| {
                                rustls::server::ParsedCertificate::try_from(der).is_ok()
                            }));
                        }
                        serde_yaml::Value::Null => continue,
                        serde_yaml::Value::Number(_) | serde_yaml::Value::Bool(_) => {}
                        _ => return Err(ConfigError::InvalidValue(format!(
                            "{path}: tls.custom-certifactes[{index}] must be a scalar string"
                        ))),
                    }
                    if roots.len() == count {
                        warnings.push(format!("tls.custom-certifactes[{index}]: no usable certificate"));
                    }
                }
            }
            Some("custom-cert") => {
                let list = item.as_sequence().ok_or_else(|| {
                    ConfigError::InvalidValue(format!("{path}: tls.custom-cert must be a list of PEM strings"))
                })?;
                for entry in list {
                    let raw = entry.as_str().ok_or_else(|| {
                        ConfigError::InvalidValue(format!("{path}: tls.custom-cert entries must be strings"))
                    })?;
                    let text = if raw.contains("-----BEGIN") {
                        raw.to_string()
                    } else {
                        std::fs::read_to_string(resolve(raw)).map_err(|e| {
                            ConfigError::InvalidValue(format!("{path}: tls.custom-cert {}: {e}", resolve(raw).display()))
                        })?
                    };
                    pems.push(text);
                }
            }
            Some("certificate") => {
                let raw = item.as_str().ok_or_else(|| {
                    ConfigError::InvalidValue(format!("{path}: tls.certificate must be a file, directory or PEM string"))
                })?;
                if raw.contains("-----BEGIN") {
                    // Pinned expects a path; an inline certificate keeps the
                    // controller listener usable without a file.
                    server_certificate = Some(raw.as_bytes().to_vec());
                    continue;
                }
                let candidate = resolve(raw);
                if candidate.is_file() {
                    server_certificate = Some(std::fs::read(&candidate).map_err(|e| {
                        ConfigError::InvalidValue(format!(
                            "{path}: tls.certificate {}: {e}",
                            candidate.display()
                        ))
                    })?);
                    continue;
                }
                let entries = std::fs::read_dir(&candidate).map_err(|e| {
                    ConfigError::InvalidValue(format!("{path}: tls.certificate directory {}: {e}", candidate.display()))
                })?;
                for entry in entries.flatten() {
                    let file = entry.path();
                    if file.is_file() {
                        if let Ok(text) = std::fs::read_to_string(&file) {
                            if text.contains("-----BEGIN CERTIFICATE-----") {
                                pems.push(text);
                            }
                        }
                    }
                }
            }
            Some("private-key") => {
                let raw = item.as_str().ok_or_else(|| {
                    ConfigError::InvalidValue(format!("{path}: tls.private-key must be a file or PEM string"))
                })?;
                server_private_key = Some(if raw.contains("-----BEGIN") {
                    raw.as_bytes().to_vec()
                } else {
                    let candidate = resolve(raw);
                    std::fs::read(&candidate).map_err(|e| {
                        ConfigError::InvalidValue(format!(
                            "{path}: tls.private-key {}: {e}",
                            candidate.display()
                        ))
                    })?
                });
            }
            Some("client-auth-type") if !item.is_null() => {
                client_auth = ClientAuthMode::from_config(&parse_string(item, path, "tls.client-auth-type")?);
            }
            Some("client-auth-cert") if !item.is_null() => {
                client_auth_cert = parse_string(item, path, "tls.client-auth-cert")?;
            }
            Some("client-auth-type" | "client-auth-cert") => {}
            Some(other) => {
                return Err(ConfigError::Unsupported(format!(
                    "{path}: tls.{other} is not implemented"
                )))
            }
            None => return Err(ConfigError::InvalidValue(format!("{path}: tls keys must be strings"))),
        }
    }
    for pem in pems {
        roots.extend(crate::outbound::tls::parse_pem_certs(&pem)?);
    }
    Ok(ParsedTls {
        roots,
        server_certificate,
        server_private_key,
        client_auth,
        client_auth_cert,
    })
}

fn parse_socket_mark(value: &serde_yaml::Value, path: &str, key: &str) -> Result<isize, ConfigError> {
    use serde_yaml::Value;

    // Mihomo decodes a Go int, including numeric YAML floats and null.
    let float_range = isize::MIN as f64..(isize::MAX as f64 + 1.0);
    let mark = match value {
        Value::Null => Some(0),
        Value::Number(number) if number.is_f64() => number
            .as_f64()
            .filter(|mark| float_range.contains(mark))
            .map(|mark| mark as isize),
        Value::Number(number) => number.as_i64().and_then(|mark| isize::try_from(mark).ok()),
        _ => None,
    };
    mark.ok_or_else(|| {
        ConfigError::InvalidValue(format!(
            "{path}: {key} must be a numeric socket mark"
        ))
    })
}

/// `external-controller: 127.0.0.1:9090` (pinned `net.Listen` address).
fn parse_controller_addr(
    value: &serde_yaml::Value,
    path: &str,
    key: &str,
) -> Result<String, ConfigError> {
    let raw = parse_string(value, path, key)?;
    let text = raw.trim();
    if text.is_empty() {
        return Err(ConfigError::InvalidValue(format!("{path}: {key} must not be empty")));
    }
    let (_, port) = text.rsplit_once(':').ok_or_else(|| {
        ConfigError::InvalidValue(format!("{path}: {key} '{raw}' must be host:port"))
    })?;
    // Pinned hands the string to `net.Listen`, where a hostless `:9090`
    // binds every interface; accept it here and let the listener map it to
    // `[::]:9090` (IPv4 wildcard fallback).
    port.parse::<u16>().map_err(|_| {
        ConfigError::InvalidValue(format!("{path}: {key} '{raw}' has an invalid port"))
    })?;
    Ok(text.to_string())
}

/// `external-controller-cors` (pinned `RawCors`).
fn parse_cors(
    value: &serde_yaml::Value,
    path: &str,
    warnings: &mut Vec<String>,
) -> Result<CorsConfig, ConfigError> {
    let mut cors = CorsConfig::default();
    if value.is_null() {
        return Ok(cors);
    }
    let mapping = value.as_mapping().ok_or_else(|| {
        ConfigError::InvalidValue(format!("{path}: external-controller-cors must be a mapping"))
    })?;
    for (key, item) in mapping {
        match key.as_str() {
            Some("allow-origins") => {
                let list = item.as_sequence().ok_or_else(|| {
                    ConfigError::InvalidValue(format!(
                        "{path}: external-controller-cors.allow-origins must be a list"
                    ))
                })?;
                let mut origins = Vec::with_capacity(list.len());
                for (index, entry) in list.iter().enumerate() {
                    let origin = entry.as_str().ok_or_else(|| {
                        ConfigError::InvalidValue(format!(
                            "{path}: external-controller-cors.allow-origins[{index}] must be a string"
                        ))
                    })?;
                    origins.push(origin.to_string());
                }
                cors.allow_origins = origins;
            }
            Some("allow-private-network") => {
                cors.allow_private_network =
                    yaml_bool(item, path, "external-controller-cors.allow-private-network")?;
            }
            Some(other) => warnings.push(format!(
                "external-controller-cors.{other} is not a pinned key and is ignored"
            )),
            None => {
                return Err(ConfigError::InvalidValue(format!(
                    "{path}: external-controller-cors keys must be strings"
                )))
            }
        }
    }
    Ok(cors)
}

/// `authentication: ["user:pass", ...]` (Mihomo `authentication []string`).
pub(crate) fn parse_authentication(
    value: &serde_yaml::Value,
    path: &str,
) -> Result<Vec<(String, String)>, ConfigError> {
    let seq = value.as_sequence().ok_or_else(|| {
        ConfigError::InvalidValue(format!(
            "{path}: authentication must be a list of user:pass"
        ))
    })?;
    let mut users = Vec::with_capacity(seq.len());
    for (index, item) in seq.iter().enumerate() {
        let line = item.as_str().ok_or_else(|| {
            ConfigError::InvalidValue(format!("{path}: authentication[{index}] must be a string"))
        })?;
        let (user, pass) = line.split_once(':').ok_or_else(|| {
            ConfigError::InvalidValue(format!(
                "{path}: authentication[{index}] must be 'user:password'"
            ))
        })?;
        if user.is_empty() || user.len() > 255 || pass.len() > 255 {
            return Err(ConfigError::InvalidValue(format!(
                "{path}: authentication[{index}] requires a non-empty user and a maximum of 255 bytes per credential"
            )));
        }
        users.push((user.to_string(), pass.to_string()));
    }
    Ok(users)
}

/// Shared profiles can include Linux-only transparent proxy ports. Validate
/// the value on every platform but never bind a substitute listener. On a
/// PATCH, None leaves the current listeners (and their UDP sessions) alone.
pub(crate) fn transparent_port(key: &str, port: u16, warnings: &mut Vec<String>) -> Option<u16> {
    if cfg!(target_os = "linux") {
        return Some(port);
    }
    if port != 0 {
        warnings.push(format!(
            "{key}: {port} ignored on {} (transparent proxy listeners require Linux)",
            std::env::consts::OS
        ));
    }
    None
}

fn parse_port(value: &serde_yaml::Value, path: &str, key: &str) -> Result<u16, ConfigError> {
    let port = match value {
        serde_yaml::Value::Number(n) => n.as_u64(),
        serde_yaml::Value::String(s) => s.parse::<u64>().ok(),
        _ => None,
    }
    .ok_or_else(|| {
        ConfigError::InvalidValue(format!(
            "{path}: {key} must be an integer port, found {value:?}"
        ))
    })?;
    // Mihomo uses 0 to mean "this listener is disabled"; the caller records
    // that and never binds an ephemeral port by accident.
    if port > u16::MAX as u64 {
        return Err(ConfigError::InvalidValue(format!(
            "{path}: {key} {port} is out of range 0..=65535"
        )));
    }
    Ok(port as u16)
}

fn parse_bool(value: &serde_yaml::Value, path: &str, key: &str) -> Result<bool, ConfigError> {
    match value {
        serde_yaml::Value::Bool(b) => Ok(*b),
        _ => Err(ConfigError::InvalidValue(format!(
            "{path}: {key} must be a boolean, found {value:?}"
        ))),
    }
}

fn parse_string(value: &serde_yaml::Value, path: &str, key: &str) -> Result<String, ConfigError> {
    match value {
        serde_yaml::Value::String(s) => Ok(s.clone()),
        _ => Err(ConfigError::InvalidValue(format!(
            "{path}: {key} must be a string, found {value:?}"
        ))),
    }
}

/// Human-readable YAML kind, used by the proxy parser's error text too.
pub(crate) fn kind_name(value: &serde_yaml::Value) -> &'static str {
    kind_of(value)
}

fn kind_of(value: &serde_yaml::Value) -> &'static str {
    match value {
        serde_yaml::Value::Null => "null",
        serde_yaml::Value::Bool(_) => "boolean",
        serde_yaml::Value::Number(_) => "number",
        serde_yaml::Value::String(_) => "string",
        serde_yaml::Value::Sequence(_) => "list",
        serde_yaml::Value::Mapping(_) => "mapping",
        serde_yaml::Value::Tagged(_) => "tagged value",
    }
}

fn hex_digest(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// Minimal IP network type so the slice does not pull in an extra crate.
#[allow(non_snake_case)]
pub mod ipnet_like {
    use std::fmt;
    use std::net::IpAddr;
    use std::str::FromStr;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct IpNet {
        addr: IpAddr,
        prefix: u8,
    }

    impl IpNet {
        pub fn new(addr: IpAddr, prefix: u8) -> Result<Self, String> {
            let max = if addr.is_ipv4() { 32 } else { 128 };
            if prefix > max {
                return Err(format!("prefix {prefix} exceeds {max}"));
            }
            Ok(IpNet { addr, prefix })
        }

        pub fn is_v4(&self) -> bool {
            self.addr.is_ipv4()
        }

        /// Bit length of the network part (0..=32/128).
        pub fn prefix(&self) -> u8 {
            self.prefix
        }

        /// Address with all host bits cleared, as stored in the file.
        pub fn network(&self) -> IpAddr {
            self.addr
        }

        /// The network prefix with host bits cleared.
        pub fn masked(&self) -> IpNet {
            let addr = match self.addr {
                IpAddr::V4(addr) => IpAddr::V4(std::net::Ipv4Addr::from(
                    u32::from(addr) & v4_mask(self.prefix),
                )),
                IpAddr::V6(addr) => IpAddr::V6(std::net::Ipv6Addr::from(
                    u128::from(addr) & v6_mask(self.prefix),
                )),
            };
            IpNet {
                addr,
                prefix: self.prefix,
            }
        }

        pub fn contains(&self, ip: IpAddr) -> bool {
            match (self.addr, ip) {
                (IpAddr::V4(net), IpAddr::V4(ip)) => {
                    let mask = v4_mask(self.prefix);
                    (u32::from(net) & mask) == (u32::from(ip) & mask)
                }
                (IpAddr::V6(net), IpAddr::V6(ip)) => {
                    let mask = v6_mask(self.prefix);
                    (u128::from(net) & mask) == (u128::from(ip) & mask)
                }
                _ => false,
            }
        }
    }

    fn v4_mask(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        }
    }

    fn v6_mask(prefix: u8) -> u128 {
        if prefix == 0 {
            0
        } else {
            u128::MAX << (128 - prefix)
        }
    }

    impl FromStr for IpNet {
        type Err = String;

        fn from_str(s: &str) -> Result<Self, Self::Err> {
            let (addr, prefix) = s
                .split_once('/')
                .ok_or_else(|| "missing '/prefix'".to_string())?;
            let addr: IpAddr = addr.parse().map_err(|e| format!("bad address: {e}"))?;
            let prefix: u8 = prefix.parse().map_err(|e| format!("bad prefix: {e}"))?;
            let max = if addr.is_ipv4() { 32 } else { 128 };
            if prefix > max {
                return Err(format!("prefix {prefix} exceeds {max}"));
            }
            Ok(IpNet { addr, prefix })
        }
    }

    impl fmt::Display for IpNet {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

/// The geosite database now lives in [`crate::geodata`]; the re-export keeps
/// existing hosts and tests that import it from `config`.
pub use crate::geodata::GeoSiteDatabase;

/// Duration helper kept here so tests share one place with defaults.
pub fn default_handshake_timeout() -> Duration {
    Duration::from_secs(10)
}

#[cfg(test)]
mod kill_switch_tests {
    use super::*;

    #[test]
    fn tun_kill_switch_parses_and_defaults_off() {
        let loaded = load_profile_config("mixed-port: 1\ntun: {enable: true}\n", "t.yaml").unwrap();
        assert!(!loaded.config.tun.kill_switch && !loaded.config.tun.kill_switch_allow_lan);
        assert_eq!(loaded.config.tun.kill_switch_status(), None);
        assert!(!loaded.warnings.iter().any(|warning| warning.contains("kill-switch")));
        assert!(!loaded.config.feature_summary().contains("kill-switch"));

        let yaml = "mixed-port: 1\ntun: {enable: true, kill-switch: true, kill-switch-allow-lan: true}\n";
        let loaded = load_profile_config(yaml, "t.yaml").unwrap();
        let tun = &loaded.config.tun;
        assert!(tun.kill_switch && tun.kill_switch_allow_lan);
        let summary = loaded.config.feature_summary();
        if TunConfig::kill_switch_supported() {
            assert_eq!(tun.kill_switch_status(), Some("linux-policy-routing"));
            assert!(tun.kill_switch_active());
            assert!(summary.ends_with("; kill-switch=linux-policy-routing"), "{summary}");
            assert!(!loaded.warnings.iter().any(|warning| warning.contains("kill-switch")));
        } else {
            assert_eq!(tun.kill_switch_status(), Some("unsupported"));
            assert!(!tun.kill_switch_active());
            assert!(summary.ends_with("; kill-switch=unsupported"), "{summary}");
            assert!(loaded.warnings.iter().any(|warning| warning.contains("tun.kill-switch is only implemented")));
        }

        let error = load_profile_config("mixed-port: 1\ntun: {enable: true, kill-switch: maybe}\n", "t.yaml");
        assert!(error.is_err());
    }

    #[test]
    fn tun_kill_switch_needs_auto_route() {
        let yaml = "mixed-port: 1\ntun: {enable: true, auto-route: false, kill-switch: true}\n";
        let loaded = load_profile_config(yaml, "t.yaml").unwrap();
        assert!(!loaded.config.tun.kill_switch_active());
        if TunConfig::kill_switch_supported() {
            assert_eq!(loaded.config.tun.kill_switch_status(), Some("requires-auto-route"));
            assert!(loaded.warnings.iter().any(|warning| warning.contains("requires tun.auto-route")));
        }
    }

    #[test]
    fn tun_kill_switch_can_be_patched() {
        let current = TunConfig { enable: true, ..TunConfig::default() };
        let mut fields = serde_json::Map::new();
        fields.insert("enable".into(), serde_json::Value::Bool(true));
        fields.insert("kill-switch".into(), serde_json::Value::Bool(true));
        let patched = patch_tun(&current, fields, &mut Vec::new()).unwrap();
        assert!(patched.kill_switch && !patched.kill_switch_allow_lan);
    }

    #[test]
    fn tun_auto_exclude_vpn_parses_optional_override() {
        let default_loaded = load_profile_config("mixed-port: 1\ntun: {enable: true}\n", "t.yaml").unwrap();
        assert_eq!(default_loaded.config.tun.auto_exclude_vpn, None);

        let enabled = load_profile_config(
            "mixed-port: 1\ntun: {enable: true, auto-exclude-vpn: true}\n",
            "t.yaml",
        )
        .unwrap();
        assert_eq!(enabled.config.tun.auto_exclude_vpn, Some(true));

        let disabled = load_profile_config(
            "mixed-port: 1\ntun: {enable: true, auto-exclude-vpn: false}\n",
            "t.yaml",
        )
        .unwrap();
        assert_eq!(disabled.config.tun.auto_exclude_vpn, Some(false));
    }

    #[test]
    fn tun_dns_hijack_accepts_port_853_dot_doq_interception_and_rejects_other_ports() {
        let yaml = "mixed-port: 1\ntun:\n  enable: true\n  dns-hijack:\n    - any:53\n    - tcp://any:53\n    - any:853\n    - tcp://any:853\n";
        let loaded = load_profile_config(yaml, "t.yaml").unwrap();
        assert_eq!(loaded.config.tun.dns_hijack, vec![SocketAddr::from(([0, 0, 0, 0], 53))]);
        assert!(loaded.config.tun.block_dot_doq_853);
        assert!(loaded.config.tun.dns_hijack_entries.contains(&"any:853".to_string()));
        assert!(loaded.config.tun.dns_hijack_entries.contains(&"tcp://any:853".to_string()));

        let bad_yaml = "mixed-port: 1\ntun:\n  enable: true\n  dns-hijack:\n    - any:5353\n";
        let err = load_profile_config(bad_yaml, "t.yaml").unwrap_err().to_string();
        assert!(err.contains("only supports ports 53 and 853"), "{err}");
    }
}
