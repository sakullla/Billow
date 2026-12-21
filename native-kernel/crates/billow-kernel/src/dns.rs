//! DNS and `hosts` for the local kernel, mirroring the pinned Mihomo
//! v1.19.34 `dns`/`component/resolver`/`component/fakeip` behaviour that a
//! configuration can observe.
//!
//! Scope, in the terms of the pinned source:
//!
//! - `hosts` is a domain trie (`component/trie/domain.go`) with the pinned
//!   exact / `*.x` / `.x` / `+.x` / `sub.*.x` semantics and domain-valued
//!   entries; `use-hosts`/`use-system-hosts` gate the DNS-server middleware,
//!   while rule-time resolution always consults the configured hosts (pinned
//!   `resolver.LookupIPWithResolver` does the same).
//! - `nameserver`, `default-nameserver`, `fallback`, `fallback-filter`,
//!   `nameserver-policy`, `proxy-server-nameserver`, `direct-nameserver` and
//!   their policies; `respect-rules` routes UDP, TCP, TLS, QUIC and HTTPS through
//!   the rule/proxy path.
//! - UDP, TCP, DoT, DoQ, and DoH over HTTP/1.1, HTTP/2 or HTTP/3. TLS upstreams
//!   keep SNI separate from the optional certificate verification name.
//! - `enhanced-mode` normal / redir-host / fake-ip, `fake-ip-range`(6),
//!   `fake-ip-filter`(mode blacklist/whitelist), `fake-ip-ttl`, fake-ip pool
//!   allocation and the IP→host mapping used to rebuild a connection from a
//!   fake destination.
//! - the optional DNS server on `dns.listen` (UDP and TCP) implements the
//!   pinned middleware order hosts → fake-ip → mapping → resolver.
//!
//! See `native-kernel/README.md`
//! for the DNS configuration and transport coverage.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

use futures_util::stream::{FuturesUnordered, StreamExt};
use lru::LruCache;
use rand::seq::SliceRandom;
use serde_yaml::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::watch;

use crate::config::ipnet_like::IpNet;
use crate::config::ConfigError;
use crate::domain_filter::{self, CompiledDomainFilter, DomainFilter};
use crate::geodata::{self, live::{GeoMatch, Selector}};
use crate::rules::RuleSet;
use crate::outbound::tls::ClientTls;
use crate::proxies::IpVersion;

mod cache;
mod dhcp;
mod doh;
pub(crate) use doh::read_http1_body;
mod fake_ip_store;
mod interface_addresses;
pub(crate) use interface_addresses::private_networks;
mod query_json;
pub(crate) mod relay;
mod stream_pool;
pub(crate) mod system;
use cache::Resolver;
pub(crate) use query_json::query_type;
use stream_pool::{StreamKey, StreamPool};

/// Pinned `resolver.DefaultDNSTimeout`.
pub const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_IPV6_TIMEOUT: Duration = Duration::from_millis(100);
const FALLBACK_RECOVERY_WINDOW: Duration = Duration::from_secs(30);
const FALLBACK_MAIN_GRACE: Duration = Duration::from_secs(1);
const FALLBACK_RECOVERY_TTL: u32 = 5;
const QUIC_ADDRESS_GRACE: Duration = Duration::from_millis(300);
const MAX_QUIC_HANDSHAKES: usize = 4;
/// Largest DNS message this module builds or accepts.
pub const DNS_MAX_MESSAGE: usize = 65535;
const DNS_MAX_UDP_MESSAGE: usize = 65507;
/// Pinned minimum fake-ip TTL (`NewEnhancer` clamps `fake-ip-ttl` to 1).
pub const FAKE_IP_MIN_TTL: u32 = 1;
/// Pinned cache size when `cache-max-size` is 0.
pub const DEFAULT_CACHE_SIZE: usize = 4096;
/// Pinned server-failure cache TTL.
const SERVER_FAILURE_TTL: u32 = 5;
/// Pinned fake-ip host mapping LRU size (`lru.WithSize(4096)`).
const MAPPING_SIZE: usize = 4096;
/// Pinned `fakeip.New(Options{Size: 1000})` in-memory store bound.
const FAKE_IP_STORE_SIZE: usize = 1000;
const FAKE_IP_RETIRED_SPANS: usize = 8;

const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_AAAA: u16 = 28;
const TYPE_HTTPS: u16 = 65;
const TYPE_SVCB: u16 = 64;
const CLASS_IN: u16 = 1;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;
const FLAG_AD: u16 = 0x0020;
const FLAG_CD: u16 = 0x0010;

// ---------------------------------------------------------------------------
// Configuration model (parsed in `config.rs` through `DnsConfig::parse`)
// ---------------------------------------------------------------------------

/// Pinned `constant.DNSMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnhancedMode {
    /// `normal`
    Normal,
    /// `redir-host`: record IP→host for every answer.
    RedirHost,
    /// `fake-ip`: answer A/AAAA from the fake pool.
    FakeIp,
}

impl EnhancedMode {
    fn parse(value: &str) -> Option<EnhancedMode> {
        match value.to_ascii_lowercase().as_str() {
            "normal" => Some(EnhancedMode::Normal),
            "redir-host" => Some(EnhancedMode::RedirHost),
            "fake-ip" => Some(EnhancedMode::FakeIp),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            EnhancedMode::Normal => "normal",
            EnhancedMode::RedirHost => "redir-host",
            EnhancedMode::FakeIp => "fake-ip",
        }
    }
}

/// Pinned `constant.FilterMode` (the `rule` mode is rejected by name).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeIpFilterMode {
    Blacklist,
    Whitelist,
    Rule,
}

/// One upstream transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameServerNet {
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
    System,
    Dhcp,
    Tailscale,
    Rcode(u8),
}

impl NameServerNet {
    fn scheme(&self) -> &'static str {
        match self {
            NameServerNet::Udp => "udp",
            NameServerNet::Tcp => "tcp",
            NameServerNet::Tls => "tls",
            NameServerNet::Https => "https",
            NameServerNet::Quic => "quic",
            NameServerNet::System => "system",
            NameServerNet::Tailscale => "tailscale",
            NameServerNet::Dhcp => "dhcp",
            NameServerNet::Rcode(_) => "rcode",
        }
    }
}

/// One parsed `nameserver` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameServer {
    pub net: NameServerNet,
    /// Host name or literal IP (no brackets); DoH keeps its path separately.
    pub host: String,
    pub port: u16,
    /// DoH request path (`https://host/path`).
    pub path: String,
    /// `#key=value` parameters, pinned `NameServer.Params`.
    pub params: BTreeMap<String, String>,
    /// Explicit `#proxy` name. Pinned also injects `RULES` here for
    /// `respect-rules`; [`NameServer::respect_rules`] marks that case.
    pub proxy: Option<String>,
    /// `http://` (plain HTTP DoH, no TLS) rather than `https://`.
    pub plain_http: bool,
    /// `true` when `respect-rules` applies (pinned's `RULES` sentinel).
    pub respect_rules: bool,
    pub prefer_h3: bool,
}

impl NameServer {
    /// Pinned `NameServer.Address()`-style label used in logs and errors.
    pub fn address(&self) -> String {
        match self.net {
            NameServerNet::Https => format!("https://{}:{}{}", self.host, self.port, self.path),
            NameServerNet::Rcode(_) => format!("rcode://{}", self.host),
            NameServerNet::System => "system://".to_string(),
            NameServerNet::Tailscale => format!("tailscale://{}", self.host),
            NameServerNet::Dhcp => format!("dhcp://{}", self.host),
            other => format!("{}://{}:{}", other.scheme(), self.host, self.port),
        }
    }

    fn routed_by_rules(&self) -> bool {
        self.proxy.as_deref() == Some("RULES") || (self.respect_rules && self.proxy.is_none())
    }

    fn named_route(&self) -> Option<&str> {
        self.proxy.as_deref().filter(|name| !matches!(*name, "DIRECT" | "RULES"))
    }

    fn param(&self, key: &str) -> Option<&str> {
        self.params.get(key).map(String::as_str)
    }

    fn skip_cert_verify(&self) -> bool {
        self.param("skip-cert-verify") == Some("true")
    }

    fn name_cert_verify(&self) -> Option<&str> {
        self.param("name-cert-verify").filter(|name| !name.is_empty())
    }

    fn tls_settings(&self) -> crate::proxies::TlsSettings {
        crate::proxies::TlsSettings {
            sni: Some(self.host.clone()),
            name_cert_verify: self.name_cert_verify().map(str::to_owned),
            skip_cert_verify: self.skip_cert_verify(),
            ..Default::default()
        }
    }

    fn disabled_types(&self) -> Vec<u16> {
        let mut out = Vec::new();
        if self.param("disable-ipv4") == Some("true") {
            out.push(TYPE_A);
        }
        if self.param("disable-ipv6") == Some("true") {
            out.push(TYPE_AAAA);
        }
        for (key, value) in &self.params {
            if value != "true" {
                continue;
            }
            if let Some(raw) = key.strip_prefix("disable-qtype-") {
                if let Ok(qtype) = raw.parse::<u16>() {
                    if !matches!(self.net, NameServerNet::Rcode(_))
                        || raw.bytes().all(|byte| byte.is_ascii_digit()) && is_reference_rr_type(qtype)
                    {
                        out.push(qtype);
                    }
                }
            }
        }
        out
    }

    fn immediate_rcode(&self) -> Option<u8> {
        match self.net {
            // In the pinned resolver, ECS and type filters wrap the RCODE
            // client and therefore make it participate in the ordinary race.
            NameServerNet::Rcode(code)
                if self.param("ecs").is_none() && self.disabled_types().is_empty() => Some(code),
            _ => None,
        }
    }
}

// The pinned miekg/dns v1.1.63 TypeToRR table, which the wrapper checks before
// treating a configured numeric QTYPE as a response filter.
fn is_reference_rr_type(qtype: u16) -> bool {
    matches!(
        qtype,
        1..=10 | 12..=21 | 23..=33 | 35..=37 | 39 | 41..=53 | 55..=65
            | 99..=102 | 104..=109 | 128 | 249..=250 | 255..=258 | 260 | 32768..=32769
    )
}

/// `154.1.2.3` (pinned `RawFallbackFilter`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackFilter {
    pub geoip: bool,
    pub geoip_code: String,
    pub ipcidr: Vec<IpNet>,
    /// Plain domain patterns (`fallback-filter.domain`).
    pub domain: Vec<String>,
    /// `geosite:` references.
    pub geosite: Vec<String>,
}

impl FallbackFilter {
    fn default_pinned() -> FallbackFilter {
        FallbackFilter {
            geoip: true,
            geoip_code: "CN".to_string(),
            ipcidr: Vec::new(),
            domain: Vec::new(),
            geosite: Vec::new(),
        }
    }
}

/// One `nameserver-policy` pair; the key is kept raw because `geosite:` and
/// `rule-set:` keys are resolved against the loaded providers at start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameServerPolicy {
    pub key: String,
    pub servers: Vec<NameServer>,
}

/// Parsed `dns:` block (pinned `RawDNS` + `config.DNS` validated form).
#[derive(Debug, Clone, PartialEq)]
pub struct DnsConfig {
    pub enable: bool,
    pub prefer_h3: bool,
    pub ipv6: bool,
    pub ipv6_timeout: Duration,
    pub use_hosts: bool,
    pub use_system_hosts: bool,
    pub respect_rules: bool,
    pub nameserver: Vec<NameServer>,
    pub fallback: Vec<NameServer>,
    pub fallback_filter: FallbackFilter,
    pub fallback_lazy_query: bool,
    pub listen: Option<SocketAddr>,
    pub listen_routing_mark: u32,
    pub enhanced_mode: EnhancedMode,
    pub fake_ip_range: Option<IpNet>,
    pub fake_ip_range6: Option<IpNet>,
    pub fake_ip_filter: Vec<String>,
    pub fake_ip_filter_mode: FakeIpFilterMode,
    pub(crate) fake_ip_rules: Vec<crate::config::Rule>,
    pub fake_ip_ttl: u32,
    pub default_nameserver: Vec<NameServer>,
    pub cache_algorithm: String,
    pub cache_max_size: usize,
    pub nameserver_policy: Vec<NameServerPolicy>,
    pub proxy_server_nameserver: Vec<NameServer>,
    pub proxy_server_nameserver_policy: Vec<NameServerPolicy>,
    pub direct_nameserver: Vec<NameServer>,
    pub direct_nameserver_follow_policy: bool,
}

impl Default for DnsConfig {
    fn default() -> Self {
        // Pinned `DefaultRawConfig().DNS`; parsing replaces only keys present
        // in the YAML, so an omitted `dns:` block behaves like this too.
        DnsConfig {
            enable: false,
            prefer_h3: false,
            ipv6: false,
            ipv6_timeout: DEFAULT_IPV6_TIMEOUT,
            use_hosts: true,
            use_system_hosts: true,
            respect_rules: false,
            nameserver: Vec::new(),
            fallback: Vec::new(),
            fallback_filter: FallbackFilter::default_pinned(),
            fallback_lazy_query: false,
            listen: None,
            listen_routing_mark: 0,
            enhanced_mode: EnhancedMode::RedirHost,
            fake_ip_range: Some("198.18.0.1/16".parse().expect("valid default fake-ip range")),
            fake_ip_range6: None,
            fake_ip_filter: vec![
                "dns.msftnsci.com".to_string(),
                "www.msftnsci.com".to_string(),
                "www.msftconnecttest.com".to_string(),
            ],
            fake_ip_filter_mode: FakeIpFilterMode::Blacklist,
            fake_ip_rules: Vec::new(),
            fake_ip_ttl: 1,
            default_nameserver: Vec::new(),
            cache_algorithm: "lru".to_string(),
            cache_max_size: DEFAULT_CACHE_SIZE,
            nameserver_policy: Vec::new(),
            proxy_server_nameserver: Vec::new(),
            proxy_server_nameserver_policy: Vec::new(),
            direct_nameserver: Vec::new(),
            direct_nameserver_follow_policy: false,
        }
    }
}

impl DnsConfig {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    fn upstreams(&self) -> impl Iterator<Item = &NameServer> {
        let lists = [&self.nameserver, &self.default_nameserver, &self.fallback,
            &self.direct_nameserver, &self.proxy_server_nameserver];
        let policies = self.nameserver_policy.iter().chain(&self.proxy_server_nameserver_policy);
        lists.into_iter().flatten().chain(policies.flat_map(|p| &p.servers))
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    pub(crate) fn uses_system(&self) -> bool {
        self.enable && self.upstreams().any(|s| s.net == NameServerNet::System)
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    pub(crate) fn dhcp_interfaces(&self) -> impl Iterator<Item = &str> {
        self.upstreams().filter(|server| self.enable && server.net == NameServerNet::Dhcp)
            .map(|server| server.host.as_str())
    }

    /// Effective IPv6 switch: pinned `ipv6 := c.IPv6 && generalIPv6`.
    pub fn effective_ipv6(&self, general_ipv6: bool) -> bool {
        self.ipv6 && general_ipv6
    }

    /// Parse the `dns:` mapping. Unknown keys are ignored exactly like the
    /// pinned decoder; every declared key is either honoured or rejected by
    /// name through [`NameServer`] parsing.
    pub fn parse(value: &Value, path: &str, warnings: &mut Vec<String>) -> Result<DnsConfig, ConfigError> {
        if value.is_null() {
            return Ok(DnsConfig::default());
        }
        let mapping = value.as_mapping().ok_or_else(|| {
            ConfigError::InvalidValue(format!("{path}: dns must be a mapping"))
        })?;
        let mut cfg = DnsConfig::default();
        for (key, flag) in [
            ("prefer-h3", &mut cfg.prefer_h3),
            ("respect-rules", &mut cfg.respect_rules),
        ] {
            if let Some(value) = mapping.get(key) {
                *flag = yaml_bool(value, &format!("{path}.dns.{key}"))?;
            }
        }
        let mut default_nameserver_present = false;
        for (key, item) in mapping {
            let key = key.as_str().ok_or_else(|| {
                ConfigError::InvalidValue(format!("{path}: dns keys must be strings"))
            })?;
            let at = format!("{path}.dns.{key}");
            match key {
                "enable" => cfg.enable = yaml_bool(item, &at)?,
                "prefer-h3" | "respect-rules" => {}
                "ipv6" => cfg.ipv6 = yaml_bool(item, &at)?,
                "ipv6-timeout" => {
                    cfg.ipv6_timeout = Duration::from_millis(yaml_u64(item, &at)?)
                }
                "use-hosts" => cfg.use_hosts = yaml_bool(item, &at)?,
                "use-system-hosts" => cfg.use_system_hosts = yaml_bool(item, &at)?,
                "nameserver" => {
                    cfg.nameserver = parse_nameserver_list(item, &at, cfg.respect_rules, cfg.prefer_h3)?
                }
                "fallback" => {
                    cfg.fallback = parse_nameserver_list(item, &at, cfg.respect_rules, cfg.prefer_h3)?
                }
                "fallback-filter" => {
                    cfg.fallback_filter = parse_fallback_filter(item, &at)?
                }
                "fallback-lazy-query" => cfg.fallback_lazy_query = yaml_bool(item, &at)?,
                "listen" => {
                    let text = yaml_string(item, &at)?;
                    let addr: SocketAddr = text.parse().map_err(|e| {
                        ConfigError::InvalidValue(format!(
                            "{at}: '{text}' is not an IP:port address ({e})"
                        ))
                    })?;
                    cfg.listen = Some(addr);
                }
                "enhanced-mode" => {
                    let text = yaml_string(item, &at)?;
                    cfg.enhanced_mode = EnhancedMode::parse(&text).ok_or_else(|| {
                        ConfigError::Unsupported(format!(
                            "{at}: enhanced-mode '{text}' (normal, redir-host and fake-ip are implemented)"
                        ))
                    })?;
                }
                "fake-ip-range" => {
                    cfg.fake_ip_range = Some(parse_prefix(item, &at)?);
                }
                "fake-ip-range6" => {
                    cfg.fake_ip_range6 = Some(parse_prefix(item, &at)?);
                }
                "fake-ip-filter" => {
                    cfg.fake_ip_filter = parse_string_list(item, &at)?;
                }
                "fake-ip-filter-mode" => {
                    let text = yaml_string(item, &at)?.to_ascii_lowercase();
                    cfg.fake_ip_filter_mode = match text.as_str() {
                        "blacklist" => FakeIpFilterMode::Blacklist,
                        "whitelist" => FakeIpFilterMode::Whitelist,
                        "rule" => FakeIpFilterMode::Rule,
                        other => {
                            return Err(ConfigError::InvalidValue(format!(
                                "{at}: unknown fake-ip-filter-mode '{other}'"
                            )))
                        }
                    };
                }
                "fake-ip-ttl" => {
                    let ttl = yaml_u64(item, &at)?;
                    cfg.fake_ip_ttl = u32::try_from(ttl).map_err(|_| {
                        ConfigError::InvalidValue(format!("{at}: fake-ip-ttl is too large"))
                    })?;
                }
                "default-nameserver" => {
                    default_nameserver_present = true;
                    cfg.default_nameserver =
                        parse_nameserver_list(item, &at, false, cfg.prefer_h3)?;
                }
                "cache-algorithm" => {
                    cfg.cache_algorithm = match item {
                        Value::Null => String::new(),
                        Value::Bool(value) => value.to_string(),
                        _ => yaml_string(item, &at)?,
                    }
                }
                "cache-max-size" => {
                    cfg.cache_max_size = usize::try_from(yaml_u64(item, &at)?)
                        .map_err(|_| ConfigError::InvalidValue(format!("{at}: too large")))?
                }
                "nameserver-policy" => {
                    cfg.nameserver_policy =
                        parse_policy(item, &at, cfg.respect_rules, cfg.prefer_h3)?
                }
                "proxy-server-nameserver" => {
                    cfg.proxy_server_nameserver =
                        parse_nameserver_list(item, &at, false, cfg.prefer_h3)?
                }
                "proxy-server-nameserver-policy" => {
                    cfg.proxy_server_nameserver_policy =
                        parse_policy(item, &at, false, cfg.prefer_h3)?
                }
                "direct-nameserver" => {
                    cfg.direct_nameserver =
                        parse_nameserver_list(item, &at, false, cfg.prefer_h3)?
                }
                "direct-nameserver-follow-policy" => {
                    cfg.direct_nameserver_follow_policy = yaml_bool(item, &at)?
                }
                "listen-routing-mark" => {
                    let mark = item.as_i64().filter(|mark| {
                        (i64::from(i32::MIN)..=i64::from(u32::MAX)).contains(mark)
                    }).ok_or_else(|| {
                        ConfigError::InvalidValue(format!("{at}: expected a 32-bit socket mark"))
                    })?;
                    cfg.listen_routing_mark = mark as u32;
                }
                other => warnings.push(format!(
                    "ignored unknown dns key '{other}' (the pinned RawDNS type does not declare it)"
                )),
            }
        }
        // `respect-rules` applies to every main/fallback/policy server,
        // regardless of the YAML key order (pinned parses the struct first).
        if cfg.respect_rules {
            for ns in cfg
                .nameserver
                .iter_mut()
                .chain(cfg.fallback.iter_mut())
            {
                ns.respect_rules = true;
            }
            for policy in cfg.nameserver_policy.iter_mut() {
                for ns in policy.servers.iter_mut() {
                    ns.respect_rules = true;
                }
            }
        }
        if cfg.enable {
            if !mapping.contains_key("nameserver") {
                // The pinned raw config supplies the main resolvers before
                // decoding. An explicit empty list still fails validation.
                cfg.nameserver = ["https://doh.pub/dns-query", "tls://223.5.5.5:853"]
                    .into_iter()
                    .map(|raw| {
                        parse_nameserver(raw, cfg.respect_rules, cfg.prefer_h3, "dns.nameserver")
                    })
                    .collect::<Result<Vec<_>, _>>()?;
            }
            if cfg.nameserver.is_empty() {
                return Err(ConfigError::InvalidValue(
                    "dns.nameserver cannot be empty while dns.enable is true".to_string(),
                ));
            }
            if cfg.respect_rules && cfg.proxy_server_nameserver.is_empty() {
                return Err(ConfigError::InvalidValue(
                    "dns.respect-rules requires dns.proxy-server-nameserver".to_string(),
                ));
            }
            if !cfg.proxy_server_nameserver_policy.is_empty()
                && cfg.proxy_server_nameserver.is_empty()
            {
                return Err(ConfigError::InvalidValue(
                    "dns.proxy-server-nameserver-policy requires dns.proxy-server-nameserver"
                        .to_string(),
                ));
            }
            if default_nameserver_present && cfg.default_nameserver.is_empty() {
                return Err(ConfigError::InvalidValue(
                    "dns.default-nameserver must have at least one nameserver".to_string(),
                ));
            }
            if !default_nameserver_present {
                // Pinned `DefaultRawConfig` defaults.
                cfg.default_nameserver = [
                    "114.114.114.114",
                    "223.5.5.5",
                    "8.8.8.8",
                    "1.0.0.1",
                ]
                .iter()
                .map(|raw| parse_nameserver(raw, false, false, "dns.default-nameserver"))
                .collect::<Result<Vec<_>, _>>()?;
            }
            for ns in &cfg.default_nameserver {
                if ns.net != NameServerNet::System && ns.host.parse::<IpAddr>().is_err() {
                    return Err(ConfigError::InvalidValue(format!(
                        "dns.default-nameserver '{}' must be a pure IP address",
                        ns.address()
                    )));
                }
            }
            if let Some(range) = cfg.fake_ip_range {
                if !range.is_v4() {
                    return Err(ConfigError::InvalidValue(
                        "dns.fake-ip-range must be an IPv4 prefix".to_string(),
                    ));
                }
            }
            if let Some(range) = cfg.fake_ip_range6 {
                if range.is_v4() {
                    return Err(ConfigError::InvalidValue(
                        "dns.fake-ip-range6 must be an IPv6 prefix".to_string(),
                    ));
                }
            }
            if cfg.enhanced_mode == EnhancedMode::FakeIp
                && cfg.fake_ip_range.is_none()
                && cfg.fake_ip_range6.is_none()
            {
                return Err(ConfigError::InvalidValue(
                    "dns.fake-ip-range and dns.fake-ip-range6 are both empty with enhanced-mode fake-ip"
                        .to_string(),
                ));
            }
        }
        Ok(cfg)
    }
}

fn yaml_bool(value: &Value, at: &str) -> Result<bool, ConfigError> {
    match value {
        Value::Bool(flag) => Ok(*flag),
        other => Err(ConfigError::InvalidValue(format!(
            "{at} must be a boolean, found {other:?}"
        ))),
    }
}

fn yaml_u64(value: &Value, at: &str) -> Result<u64, ConfigError> {
    match value {
        Value::Number(number) => number.as_u64().ok_or_else(|| {
            ConfigError::InvalidValue(format!("{at} must be a non-negative integer"))
        }),
        other => Err(ConfigError::InvalidValue(format!(
            "{at} must be a non-negative integer, found {other:?}"
        ))),
    }
}

fn yaml_string(value: &Value, at: &str) -> Result<String, ConfigError> {
    match value {
        Value::String(text) => Ok(text.clone()),
        Value::Number(number) => Ok(number.to_string()),
        other => Err(ConfigError::InvalidValue(format!(
            "{at} must be a string, found {other:?}"
        ))),
    }
}

fn parse_string_list(value: &Value, at: &str) -> Result<Vec<String>, ConfigError> {
    match value {
        Value::Null => Ok(Vec::new()),
        Value::String(text) => Ok(vec![text.clone()]),
        Value::Sequence(items) => items
            .iter()
            .map(|item| yaml_string(item, at))
            .collect(),
        other => Err(ConfigError::InvalidValue(format!(
            "{at} must be a string or a list of strings, found {other:?}"
        ))),
    }
}

fn parse_prefix(value: &Value, at: &str) -> Result<IpNet, ConfigError> {
    let text = yaml_string(value, at)?;
    text.parse::<IpNet>().map_err(|e| {
        ConfigError::InvalidValue(format!("{at}: '{text}' is not a CIDR prefix ({e})"))
    })
}

fn parse_nameserver_list(
    value: &Value,
    at: &str,
    respect_rules: bool,
    prefer_h3: bool,
) -> Result<Vec<NameServer>, ConfigError> {
    let raw = parse_string_list(value, at)?;
    let mut servers = Vec::with_capacity(raw.len());
    for (index, entry) in raw.iter().enumerate() {
        let ns = parse_nameserver(entry, respect_rules, prefer_h3, &format!("{at}[{index}]"))?;
        if !servers.contains(&ns) {
            servers.push(ns);
        }
    }
    Ok(servers)
}

pub(crate) fn parse_nameserver(
    raw: &str,
    respect_rules: bool,
    prefer_h3: bool,
    at: &str,
) -> Result<NameServer, ConfigError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(ConfigError::InvalidValue(format!("{at}: empty nameserver")));
    }
    // Pinned `parsePureDNSServer` + `url.Parse`: a bare IP or host gets
    // `udp://`, `system` is its own scheme.
    let with_scheme = if raw.eq_ignore_ascii_case("system") || raw == "dhcp://system" {
        "system://".to_string()
    } else if raw.contains("://") {
        raw.to_string()
    } else if let Ok(ip) = raw.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(_) => format!("udp://{raw}"),
            IpAddr::V6(_) => format!("udp://[{raw}]"),
        }
    } else {
        format!("udp://{raw}")
    };
    let (scheme, rest) = with_scheme
        .split_once("://")
        .expect("scheme inserted above");
    if matches!(scheme, "ts" | "tailscale") {
        let name = unescape_url_component(rest)
            .map_err(|()| ConfigError::InvalidValue(format!("{at}: invalid Tailscale proxy name")))?;
        if name.trim().is_empty() || name.contains(['/', '#', '\0']) {
            return Err(ConfigError::InvalidValue(format!("{at}: tailscale:// requires a proxy name")));
        }
        return Ok(NameServer {
            net: NameServerNet::Tailscale,
            host: name.into_owned(), port: 0, path: String::new(), params: BTreeMap::new(),
            proxy: None, plain_http: false, respect_rules: false, prefer_h3: false,
        });
    }
    if scheme == "dhcp" {
        if rest.is_empty() || rest.contains(['/', '#', '\0']) {
            return Err(ConfigError::InvalidValue(format!("{at}: dhcp:// requires one interface name")));
        }
        if !dhcp::SUPPORTED {
            return Err(ConfigError::Unsupported(format!(
                "{at}: named-interface DHCP DNS is unavailable on this platform"
            )));
        }
        return Ok(NameServer {
            net: NameServerNet::Dhcp,
            host: rest.to_owned(), port: 0, path: String::new(), params: BTreeMap::new(),
            proxy: None, plain_http: false, respect_rules: false, prefer_h3: false,
        });
    }
    let (rest, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    if scheme.eq_ignore_ascii_case("rcode") {
        return parse_rcode_nameserver(rest, fragment, respect_rules, prefer_h3, at);
    }
    if scheme.eq_ignore_ascii_case("system") {
        if !rest.is_empty() || !fragment.is_empty() {
            return Err(ConfigError::InvalidValue(format!("{at}: use system or system:// without a host or parameters")));
        }
        return Ok(NameServer {
            net: NameServerNet::System,
            host: String::new(), port: 0, path: String::new(), params: BTreeMap::new(),
            proxy: None, plain_http: false, respect_rules: false, prefer_h3: false,
        });
    }
    let fragment = unescape_url_component(fragment)
        .map_err(|()| ConfigError::InvalidValue(format!("{at}: invalid DNS URL escape")))?;
    let (params, proxy) = parse_nameserver_fragment(&fragment);
    let net = match scheme {
        "udp" => NameServerNet::Udp,
        "tcp" => NameServerNet::Tcp,
        "tls" => NameServerNet::Tls,
        "http" | "https" => NameServerNet::Https,
        "quic" => NameServerNet::Quic,
        "et" | "easytier" => {
            return Err(ConfigError::Unsupported(format!(
                "{at}: {scheme}:// overlay nameservers are not implemented"
            )))
        }
        other => {
            return Err(ConfigError::Unsupported(format!(
                "{at}: nameserver scheme '{other}' is not implemented"
            )))
        }
    };
    let (host_port, path) = match rest.split_once('/') {
        Some((host, path)) => (host, format!("/{path}")),
        None => (rest, String::new()),
    };
    let (host, port) = split_host_port(host_port).map_err(|e| {
        ConfigError::InvalidValue(format!("{at}: nameserver '{raw}' has an invalid host: {e}"))
    })?;
    if host.is_empty() {
        return Err(ConfigError::InvalidValue(format!(
            "{at}: nameserver '{raw}' has no host"
        )));
    }
    let default_port = match net {
        NameServerNet::Udp | NameServerNet::Tcp => 53,
        NameServerNet::Tls | NameServerNet::Quic => 853,
        NameServerNet::Https if scheme == "http" => 80,
        NameServerNet::Https => 443,
        NameServerNet::System | NameServerNet::Dhcp | NameServerNet::Tailscale | NameServerNet::Rcode(_) => unreachable!("virtual resolvers have no port"),
    };
    let port = port.unwrap_or(default_port);
    let path = if net == NameServerNet::Https {
        if path.is_empty() {
            "/".to_string()
        } else {
            path
        }
    } else {
        String::new()
    };
    for key in params.keys().filter(|key| key.starts_with("disable-qtype-")) {
        if key.trim_start_matches("disable-qtype-").parse::<u16>().is_err() {
            return Err(ConfigError::InvalidValue(format!(
                "{at}: '{key}' does not name a DNS qtype"
            )));
        }
    }
    if scheme == "http" && params.get("h3").is_some_and(|value| value == "true") {
        return Err(ConfigError::InvalidValue(format!("{at}: h3=true requires https://")));
    }
    Ok(NameServer {
        net,
        host,
        port,
        path,
        params,
        proxy,
        plain_http: scheme == "http",
        respect_rules: respect_rules,
        prefer_h3,
    })
}

fn parse_nameserver_fragment(fragment: &str) -> (BTreeMap<String, String>, Option<String>) {
    let mut params = BTreeMap::new();
    let mut proxy = None;
    for part in fragment.split('&') {
        match part.split_once('=') {
            Some((key, value)) => {
                params.insert(key.to_string(), value.to_string());
            }
            None => proxy = (!part.is_empty()).then(|| part.to_owned()),
        }
    }
    // An invalid subnet leaves the original upstream active, as in Mihomo's
    // wrapClientWithEdns0Subnet. An empty value disables the wrapper quietly.
    if let Some(value) = params.get("ecs") {
        if let Err(error) = ecs_option(value) {
            if !value.is_empty() {
                tracing::warn!(%error, "ignoring invalid DNS ECS option");
            }
            params.remove("ecs");
        }
    }
    (params, proxy)
}

fn parse_rcode_nameserver(
    url: &str,
    fragment: &str,
    respect_rules: bool,
    prefer_h3: bool,
    at: &str,
) -> Result<NameServer, ConfigError> {
    let error = |reason: &str| ConfigError::InvalidValue(format!("{at}: {reason}"));
    if url.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(error("RCODE URL contains a control character"));
    }
    // Go's net/url leaves the raw query untouched and decodes the path,
    // userinfo and fragment. RCODE uses only the host, including any port.
    let invalid_escape = |()| error("invalid RCODE URL escape");
    let without_query = url.split_once('?').map_or(url, |(base, _)| base);
    let (authority, path) = without_query.split_once('/').unwrap_or((without_query, ""));
    let host = if let Some((userinfo, host)) = authority.rsplit_once('@') {
        if !userinfo.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&byte)
        }) {
            return Err(error("invalid RCODE URL userinfo"));
        }
        unescape_url_component(userinfo).map_err(invalid_escape)?;
        host
    } else {
        authority
    };
    let host: http::uri::Authority = host.parse().map_err(|_| error("invalid RCODE URL authority"))?;
    unescape_url_component(path).map_err(invalid_escape)?;
    let fragment = unescape_url_component(fragment).map_err(invalid_escape)?;
    let code = match host.as_str() {
        "success" => 0,
        "format_error" => 1,
        "server_failure" => 2,
        "name_error" => 3,
        "not_implemented" => 4,
        "refused" => 5,
        other => return Err(error(&format!("unsupported RCode type: {other}"))),
    };
    let (params, proxy) = parse_nameserver_fragment(&fragment);
    Ok(NameServer {
        net: NameServerNet::Rcode(code),
        host: host.as_str().to_string(),
        port: 0,
        path: String::new(),
        params,
        proxy,
        plain_http: false,
        respect_rules,
        prefer_h3,
    })
}

fn unescape_url_component(value: &str) -> Result<std::borrow::Cow<'_, str>, ()> {
    if !value.contains('%') {
        return Ok(std::borrow::Cow::Borrowed(value));
    }
    let mut bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    while let Some((&byte, rest)) = bytes.split_first() {
        bytes = rest;
        if byte == b'%' {
            let mut unescaped = [0];
            let digits = bytes.get(..2).ok_or(())?;
            hex::decode_to_slice(digits, &mut unescaped).map_err(|_| ())?;
            decoded.push(unescaped[0]);
            bytes = &bytes[2..];
        } else {
            decoded.push(byte);
        }
    }
    Ok(std::borrow::Cow::Owned(String::from_utf8_lossy(&decoded).into_owned()))
}

/// `host[:port]` with `[v6]` support; the pinned `hostWithDefaultPort`.
fn split_host_port(input: &str) -> Result<(String, Option<u16>), String> {
    if let Some(rest) = input.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| "missing closing ']'".to_string())?;
        host.parse::<Ipv6Addr>()
            .map_err(|e| format!("bad IPv6 address: {e}"))?;
        let port = match tail.strip_prefix(':') {
            Some(port) => Some(port.parse::<u16>().map_err(|e| format!("bad port: {e}"))?),
            None if tail.is_empty() => None,
            None => return Err("unexpected text after ']'".to_string()),
        };
        return Ok((host.to_string(), port));
    }
    match input.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            let port: u16 = port.parse().map_err(|e| format!("bad port: {e}"))?;
            if host.is_empty() {
                return Err("empty host".to_string());
            }
            Ok((host.to_string(), Some(port)))
        }
        _ => {
            if input.contains(':') {
                // A bare IPv6 literal without brackets was handled by the
                // caller's bracket insertion; reaching here means a malformed
                // authority.
                return Err("IPv6 addresses need brackets".to_string());
            }
            Ok((input.to_string(), None))
        }
    }
}

fn parse_fallback_filter(value: &Value, at: &str) -> Result<FallbackFilter, ConfigError> {
    if value.is_null() {
        return Ok(FallbackFilter::default_pinned());
    }
    let mapping = value.as_mapping().ok_or_else(|| {
        ConfigError::InvalidValue(format!("{at} must be a mapping"))
    })?;
    let mut filter = FallbackFilter::default_pinned();
    for (key, item) in mapping {
        let key = key.as_str().ok_or_else(|| {
            ConfigError::InvalidValue(format!("{at} keys must be strings"))
        })?;
        match key {
            "geoip" => filter.geoip = yaml_bool(item, &format!("{at}.geoip"))?,
            "geoip-code" => filter.geoip_code = yaml_string(item, &format!("{at}.geoip-code"))?,
            "ipcidr" => {
                let list = parse_string_list(item, &format!("{at}.ipcidr"))?;
                filter.ipcidr = list
                    .iter()
                    .enumerate()
                    .map(|(index, cidr)| {
                        cidr.parse::<IpNet>().map_err(|e| {
                            ConfigError::InvalidValue(format!(
                                "{at}.ipcidr[{index}]: '{cidr}' is not a CIDR ({e})"
                            ))
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
            }
            "domain" => filter.domain = parse_string_list(item, &format!("{at}.domain"))?,
            "geosite" => filter.geosite = parse_string_list(item, &format!("{at}.geosite"))?,
            other => {
                return Err(ConfigError::Unsupported(format!(
                    "{at}: unknown fallback-filter key '{other}'"
                )))
            }
        }
    }
    Ok(filter)
}

fn parse_policy(
    value: &Value,
    at: &str,
    respect_rules: bool,
    prefer_h3: bool,
) -> Result<Vec<NameServerPolicy>, ConfigError> {
    if value.is_null() {
        return Ok(Vec::new());
    }
    let mapping = value.as_mapping().ok_or_else(|| {
        ConfigError::InvalidValue(format!("{at} must be a mapping of domain -> nameservers"))
    })?;
    let mut policies = Vec::new();
    for (key, item) in mapping {
        let key = key.as_str().ok_or_else(|| {
            ConfigError::InvalidValue(format!("{at} keys must be strings"))
        })?;
        let servers = parse_nameserver_list(
            item,
            &format!("{at}.{key}"),
            respect_rules,
            prefer_h3,
        )?;
        // Pinned expands comma-separated keys (geosite:/rule-set: groups and
        // plain domain lists) into one policy per entry, preserving order.
        for expanded in expand_policy_key(key) {
            policies.push(NameServerPolicy {
                key: expanded,
                servers: servers.clone(),
            });
        }
    }
    Ok(policies)
}

/// Pinned `parseNameServerPolicy` key expansion.
fn expand_policy_key(key: &str) -> Vec<String> {
    let lower = key.to_ascii_lowercase();
    if lower.contains(',') {
        for prefix in ["geosite:", "rule-set:"] {
            if let Some(rest) = lower.strip_prefix(prefix) {
                let _ = rest;
                let subkeys = key.split(':').nth(1).unwrap_or("");
                return subkeys
                    .split(',')
                    .map(|sub| format!("{prefix}{}", sub.trim()))
                    .collect();
            }
        }
        key.split(',').map(|part| part.trim().to_string()).collect()
    } else {
        vec![key.to_string()]
    }
}

// ---------------------------------------------------------------------------
// hosts
// ---------------------------------------------------------------------------

/// One resolved `hosts` value, pinned `resolver.HostValue`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostValue {
    Ips(Vec<IpAddr>),
    Domain(String),
}

impl HostValue {
    pub fn is_domain(&self) -> bool {
        matches!(self, HostValue::Domain(_))
    }

    pub fn domain(&self) -> Option<&str> {
        match self {
            HostValue::Domain(domain) => Some(domain),
            HostValue::Ips(_) => None,
        }
    }

    pub fn ips(&self) -> &[IpAddr] {
        match self {
            HostValue::Ips(ips) => ips,
            HostValue::Domain(_) => &[],
        }
    }
}

/// Parsed top-level `hosts:` (the pinned `RawConfig.Hosts`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostsConfig {
    pub entries: Vec<(String, HostValue)>,
}

impl HostsConfig {
    pub fn parse(value: &Value, path: &str) -> Result<HostsConfig, ConfigError> {
        if value.is_null() {
            return Ok(HostsConfig::default());
        }
        let mapping = value.as_mapping().ok_or_else(|| {
            ConfigError::InvalidValue(format!("{path}: hosts must be a mapping"))
        })?;
        let mut entries = Vec::new();
        let mut lan_addresses: Option<Vec<IpAddr>> = None;
        for (key, item) in mapping {
            let domain = key.as_str().ok_or_else(|| {
                ConfigError::InvalidValue(format!("{path}: hosts keys must be strings"))
            })?;
            let raw = match item {
                Value::String(text) => vec![text.clone()],
                Value::Sequence(items) => items
                    .iter()
                    .map(|item| yaml_string(item, &format!("{path}.hosts.{domain}")))
                    .collect::<Result<Vec<_>, _>>()?,
                Value::Number(number) => vec![number.to_string()],
                other => {
                    return Err(ConfigError::InvalidValue(format!(
                        "{path}: hosts.{domain} must be an IP, a domain or a list, found {other:?}"
                    )))
                }
            };
            if raw.is_empty() {
                return Err(ConfigError::InvalidValue(format!("{path}: hosts.{domain}: empty address list")));
            }
            let value = if raw.as_slice() == ["lan"] {
                if lan_addresses.is_none() {
                    let addresses = interface_addresses::lan().map_err(|error| {
                        ConfigError::InvalidValue(format!(
                            "{path}: hosts.{domain}: cannot enumerate addresses for 'lan': {error}"
                        ))
                    })?;
                    if addresses.is_empty() {
                        return Err(ConfigError::InvalidValue(format!(
                            "{path}: hosts.{domain}: 'lan' requires at least one non-loopback, non-link-local interface address"
                        )));
                    }
                    lan_addresses = Some(addresses);
                }
                HostValue::Ips(lan_addresses.as_ref().expect("LAN snapshot loaded").clone())
            } else if raw.len() == 1 {
                match raw[0].parse::<IpAddr>() {
                    Ok(ip) => HostValue::Ips(vec![ip.to_canonical()]),
                    Err(_) => {
                        let domain = raw[0].trim().trim_matches('.').to_ascii_lowercase();
                        if domain.split('.').count() < 2 {
                            return Err(ConfigError::InvalidValue(format!(
                                "{path}: hosts.{domain}: '{}' is not a valid domain",
                                raw[0]
                            )));
                        }
                        HostValue::Domain(domain)
                    }
                }
            } else {
                let mut ips = Vec::with_capacity(raw.len());
                for entry in &raw {
                    let ip = entry.parse::<IpAddr>().map_err(|_| {
                        ConfigError::InvalidValue(format!(
                            "{path}: hosts.{domain}: '{entry}' is not an IP address (a value list must contain only IPs)"
                        ))
                    })?;
                    ips.push(ip.to_canonical());
                }
                HostValue::Ips(ips)
            };
            entries.push((domain.to_string(), value));
        }
        // Pinned `parseHosts` rejects a cycle in domain-valued entries during
        // parsing, before any listener starts.
        for (domain, value) in &entries {
            let mut cursor = value.domain().map(str::to_string);
            let mut seen = 0usize;
            while let Some(name) = cursor {
                if name == *domain {
                    return Err(ConfigError::InvalidValue(format!(
                        "{path}: hosts.{domain}: there is a cycle in domain name mapping"
                    )));
                }
                seen += 1;
                if seen > entries.len() + 1 {
                    break;
                }
                cursor = entries
                    .iter()
                    .find(|(candidate, _)| candidate == &name)
                    .and_then(|(_, next)| next.domain().map(str::to_string));
            }
        }
        Ok(HostsConfig { entries })
    }
}

/// The runtime hosts table: the built-in `localhost` entry, the configured
/// entries and (when the resolver allows it) the platform hosts file.
pub struct HostsTable {
    trie: DomainTrie<HostValue>,
    system: bool,
    system_cache: Mutex<Option<(Instant, HashMap<String, Vec<IpAddr>>)>>,
}

impl HostsTable {
    /// Pinned `parseHosts`: always inserts `localhost -> 127.0.0.1`, warns and
    /// skips an invalid trie key, and rejects a domain-mapping cycle.
    pub fn build(config: &HostsConfig, system: bool) -> Result<HostsTable, ConfigError> {
        let mut trie = DomainTrie::default();
        trie.insert("localhost", HostValue::Ips(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]))
            .expect("localhost is a valid domain");
        for (domain, value) in &config.entries {
            if let Some(target) = value.domain() {
                // Pinned checks the chain reachable through existing entries.
                let mut cursor = Some(target.to_string());
                let mut seen = 0usize;
                while let Some(name) = cursor {
                    if name == *domain {
                        return Err(ConfigError::InvalidValue(format!(
                            "{domain}: there is a cycle in domain name mapping"
                        )));
                    }
                    seen += 1;
                    if seen > 64 {
                        break;
                    }
                    cursor = trie.search(&name).and_then(|v| v.domain()).map(str::to_string);
                }
            }
            if let Err(error) = trie.insert(domain, value.clone()) {
                // Pinned logs `skip invalid hosts entry` and continues.
                tracing::warn!(domain, %error, "skip invalid hosts entry");
            }
        }
        Ok(HostsTable {
            trie,
            system,
            system_cache: Mutex::new(None),
        })
    }

    pub fn empty() -> HostsTable {
        HostsTable::build(&HostsConfig::default(), false).expect("built-in localhost only")
    }

    /// Pinned `resolver.Hosts.Search(domain, isDomain)`: follow domain-valued
    /// entries until the result kind matches the request, then report whether
    /// the returned value did (the pinned second return value).
    pub fn search(&self, domain: &str, is_domain: bool) -> Option<(HostValue, bool)> {
        if let Some(found) = self.trie.search(domain) {
            let mut value = found;
            loop {
                if is_domain && value.is_domain() {
                    return Some((value.clone(), true));
                }
                let Some(next) = value.domain() else {
                    break;
                };
                match self.trie.search(next) {
                    Some(node) => value = node,
                    None => break,
                }
            }
            return Some((value.clone(), is_domain == value.is_domain()));
        }
        if !is_domain && self.system {
            if let Some(ips) = self.system_lookup(domain) {
                return Some((HostValue::Ips(ips), true));
            }
        }
        None
    }

    /// All IPs known for `domain` (only the IP-valued form).
    pub fn lookup_ips(&self, domain: &str) -> Vec<IpAddr> {
        match self.search(domain, false) {
            Some((HostValue::Ips(ips), true)) => ips,
            _ => Vec::new(),
        }
    }

    /// Pinned `LookupStaticAddr`-equivalent reverse lookup used by redir-host
    /// mapping when a host has several addresses.
    fn system_lookup(&self, domain: &str) -> Option<Vec<IpAddr>> {
        let now = Instant::now();
        let mut cache = self
            .system_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let refresh = cache
            .as_ref()
            .is_none_or(|(stamp, _)| now.duration_since(*stamp) > Duration::from_secs(5));
        if refresh {
            *cache = Some((now, read_system_hosts()));
        }
        let table = &cache.as_ref().expect("filled above").1;
        table.get(system_hosts_name(domain).as_ref()).cloned()
    }
}

fn system_hosts_name(name: &str) -> Cow<'_, str> {
    lowercase_name(name.strip_suffix('.').unwrap_or(name))
}

fn lowercase_name(name: &str) -> Cow<'_, str> {
    if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(name.to_ascii_lowercase())
    } else {
        Cow::Borrowed(name)
    }
}

#[cfg(windows)]
fn system_hosts_path() -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

    let mut path = vec![0u16; 260];
    loop {
        // The API writes at most the supplied number of UTF-16 code units.
        let len = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
        if len == 0 {
            return None;
        }
        if len < path.len() {
            return Some(PathBuf::from(OsString::from_wide(&path[..len])).join("drivers/etc/hosts"));
        }
        path.resize(len, 0);
    }
}

#[cfg(not(windows))]
fn system_hosts_path() -> Option<PathBuf> {
    Some(PathBuf::from("/etc/hosts"))
}

/// Minimal system hosts reader matching Go's `net` package rules: comments,
/// whitespace-separated fields, literal IP first, names case-insensitive.
fn read_system_hosts() -> HashMap<String, Vec<IpAddr>> {
    let mut table: HashMap<String, Vec<IpAddr>> = HashMap::new();
    let Some(bytes) = system_hosts_path().and_then(|path| std::fs::read(path).ok()) else {
        return table;
    };
    let text = String::from_utf8_lossy(&bytes);
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut fields = line.split_whitespace();
        let Some(addr) = fields.next() else { continue };
        let Ok(ip) = addr.parse::<IpAddr>() else { continue };
        for name in fields {
            table
                .entry(system_hosts_name(name).into_owned())
                .or_default()
                .push(ip);
        }
    }
    table
}

// ---------------------------------------------------------------------------
// Domain trie (pinned `component/trie/domain.go`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct TrieNode<T> {
    children: HashMap<String, TrieNode<T>>,
    data: Option<T>,
}

impl<T> Default for TrieNode<T> {
    fn default() -> Self {
        TrieNode {
            children: HashMap::new(),
            data: None,
        }
    }
}

/// Domain trie with the pinned insert/search priority: a static label wins over
/// a `*` label, and the `.`/`+` suffix node is the last fallback.
#[derive(Debug, Clone)]
pub(crate) struct DomainTrie<T> {
    root: TrieNode<T>,
}

impl<T> Default for DomainTrie<T> {
    fn default() -> Self {
        DomainTrie {
            root: TrieNode::default(),
        }
    }
}

impl<T: Clone> DomainTrie<T> {
    pub(crate) fn insert(&mut self, domain: &str, value: T) -> Result<(), String> {
        validate_domain(domain)?;
        let parts = domain.split('.').map(str::to_ascii_lowercase).collect::<Vec<_>>();
        if parts[0] == "+" {
            self.insert_parts(&parts[1..], &value);
            let mut with_dot = parts.clone();
            with_dot[0] = String::new();
            self.insert_parts(&with_dot, &value);
        } else {
            self.insert_parts(&parts, &value);
        }
        Ok(())
    }

    fn insert_parts(&mut self, parts: &[String], value: &T) {
        let mut node = &mut self.root;
        for part in parts.iter().rev() {
            node = node.children.entry(part.clone()).or_default();
        }
        node.data = Some(value.clone());
    }

    pub(crate) fn search(&self, domain: &str) -> Option<&T> {
        if domain.starts_with('.') {
            return None;
        }
        validate_domain(domain).ok()?;
        let domain = lowercase_name(domain);
        Self::search_parts(&self.root, Some(&domain))
    }

    fn search_parts<'a>(node: &'a TrieNode<T>, parts: Option<&str>) -> Option<&'a T> {
        let Some(parts) = parts else {
            return node.data.as_ref();
        };
        let (remaining, last) = parts.rsplit_once('.').map_or((None, parts), |(prefix, last)| (Some(prefix), last));
        if let Some(child) = node.children.get(last) {
            if let Some(found) = Self::search_parts(child, remaining) {
                return Some(found);
            }
        }
        if let Some(child) = node.children.get("*") {
            if let Some(found) = Self::search_parts(child, remaining) {
                return Some(found);
            }
        }
        node.children.get("").and_then(|child| child.data.as_ref())
    }
}

/// Pinned `ValidAndSplitDomain`: lower-case labels, no trailing dot/space,
/// `+` only as the first of several labels, `*` only as a whole label.
pub(crate) fn validate_domain(domain: &str) -> Result<(), &'static str> {
    if domain.is_empty() {
        return Err("domain is empty");
    }
    if domain.ends_with('.') {
        return Err("trailing dot is not allowed");
    }
    if domain.starts_with(char::is_whitespace) || domain.ends_with(char::is_whitespace) {
        return Err("leading/trailing whitespace is not allowed");
    }
    if domain.split('.').skip(1).any(str::is_empty) {
        return Err("empty domain label");
    }
    for (index, part) in domain.split('.').enumerate() {
        if part.contains('+') {
            if part != "+" {
                return Err("'+' wildcard must occupy the entire label");
            }
            if index != 0 {
                return Err("'+' wildcard is only allowed in the first label");
            }
            if domain == "+" {
                return Err("'+' wildcard must be followed by another label");
            }
        }
        if part.contains('*') && part != "*" {
            return Err("'*' wildcard must occupy the entire label");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// DNS wire format
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Question {
    pub name: String,
    pub qtype: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RrData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Presentation(Arc<PresentedRdata>),
    /// The wire payload is immutable and shared by cache hits.
    Other(Arc<[u8]>),
}

#[derive(Debug, PartialEq, Eq)]
struct PresentedRdata {
    text: String,
    wire: Vec<u8>,
}

impl RrData {
    fn presented(text: String, wire: Vec<u8>) -> Self {
        Self::Presentation(Arc::new(PresentedRdata { text, wire }))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Record {
    name: String,
    rtype: u16,
    class: u16,
    ttl: u32,
    data: RrData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Message {
    id: u16,
    flags: u16,
    rcode: u8,
    question: Option<Question>,
    answers: Vec<Record>,
    authority: Vec<Record>,
    additional: Vec<Record>,
}

impl Message {
    fn truncated(&self) -> bool {
        self.flags & FLAG_TC != 0
    }

    fn ips(&self) -> Vec<IpAddr> {
        self.answers
            .iter()
            .filter_map(|record| match record.data {
                RrData::A(ip) => Some(IpAddr::V4(ip)),
                RrData::Aaaa(ip) => Some(IpAddr::V6(ip)),
                _ => None,
            })
            .collect()
    }

    fn completes_upstream_race(&self) -> bool {
        !matches!(self.rcode, 2 | 5)
    }

    fn empty_answer(id: u16, question: &Question) -> Message {
        Message {
            id,
            flags: FLAG_RD | FLAG_RA,
            rcode: 0,
            question: Some(question.clone()),
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
        }
    }

    fn rcode_answer(id: u16, question: &Question, rcode: u8) -> Self {
        Self { rcode, flags: FLAG_RD, ..Self::empty_answer(id, question) }
    }
}

fn build_query(id: u16, question: &Question, extra_bytes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + question.name.len() + extra_bytes);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    encode_name(&mut out, &question.name);
    out.extend_from_slice(&question.qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out
}

fn encode_name(out: &mut Vec<u8>, name: &str) {
    let name = name.trim_end_matches('.');
    if name.is_empty() {
        out.push(0);
        return;
    }
    for label in name.split('.') {
        let bytes = label.as_bytes();
        let len = bytes.len().min(63) as u8;
        out.push(len);
        out.extend_from_slice(&bytes[..len as usize]);
    }
    out.push(0);
}

fn parse_message(raw: &[u8]) -> Result<Message, String> {
    if raw.len() < 12 {
        return Err("DNS message is shorter than its header".to_string());
    }
    let id = u16::from_be_bytes([raw[0], raw[1]]);
    let flags = u16::from_be_bytes([raw[2], raw[3]]);
    if flags & 0x8000 == 0 {
        return Err("DNS message is not a response".to_string());
    }
    let qdcount = u16::from_be_bytes([raw[4], raw[5]]) as usize;
    let ancount = u16::from_be_bytes([raw[6], raw[7]]) as usize;
    let nscount = u16::from_be_bytes([raw[8], raw[9]]) as usize;
    let arcount = u16::from_be_bytes([raw[10], raw[11]]) as usize;
    let mut offset = 12usize;
    let mut question = None;
    for index in 0..qdcount {
        let name = read_name(raw, &mut offset)?;
        if offset + 4 > raw.len() {
            return Err("DNS question is truncated".to_string());
        }
        let qtype = u16::from_be_bytes([raw[offset], raw[offset + 1]]);
        let _class = u16::from_be_bytes([raw[offset + 2], raw[offset + 3]]);
        offset += 4;
        if index == 0 {
            question = Some(Question { name, qtype });
        }
    }
    let mut section = |count| (0..count)
        .map(|_| parse_record(raw, &mut offset))
        .collect::<Result<Vec<_>, _>>();
    let answers = section(ancount)?;
    let authority = section(nscount)?;
    let additional = section(arcount)?.into_iter()
        // These belong to the upstream transaction and may not be relayed.
        .filter(|record| !matches!(record.rtype, 41 | 250))
        .collect();
    let rcode = (flags & 0x000f) as u8;
    Ok(Message {
        id,
        flags,
        rcode,
        question,
        answers,
        authority,
        additional,
    })
}

fn parse_record(raw: &[u8], offset: &mut usize) -> Result<Record, String> {
    let name = read_name(raw, offset)?;
    if *offset + 10 > raw.len() {
        return Err("DNS record is truncated".to_string());
    }
    let rtype = u16::from_be_bytes([raw[*offset], raw[*offset + 1]]);
    let class = u16::from_be_bytes([raw[*offset + 2], raw[*offset + 3]]);
    let ttl = u32::from_be_bytes([
        raw[*offset + 4],
        raw[*offset + 5],
        raw[*offset + 6],
        raw[*offset + 7],
    ]);
    let rdlength = u16::from_be_bytes([raw[*offset + 8], raw[*offset + 9]]) as usize;
    *offset += 10;
    if *offset + rdlength > raw.len() {
        return Err("DNS record data is truncated".to_string());
    }
    let data_start = *offset;
    let data = match rtype {
        TYPE_A if class == CLASS_IN && rdlength == 4 => RrData::A(Ipv4Addr::new(
            raw[*offset],
            raw[*offset + 1],
            raw[*offset + 2],
            raw[*offset + 3],
        )),
        TYPE_AAAA if class == CLASS_IN && rdlength == 16 => {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&raw[*offset..*offset + 16]);
            RrData::Aaaa(Ipv6Addr::from(bytes))
        }
        16 => {
            let wire = &raw[data_start..data_start + rdlength];
            dns_strings(wire).try_for_each(|chunk| chunk.map(|_| ()))?;
            RrData::Other(Arc::from(wire))
        }
        257 => {
            let wire = &raw[data_start..data_start + rdlength];
            caa_fields(wire).ok_or("DNS CAA record is truncated")?;
            RrData::Other(Arc::from(wire))
        }
        _ => parse_rdata(raw, rtype, data_start, data_start + rdlength)?,
    };
    *offset += rdlength;
    Ok(Record {
        name,
        rtype,
        class,
        ttl,
        data,
    })
}

fn dns_strings(mut wire: &[u8]) -> impl Iterator<Item = Result<&[u8], &'static str>> {
    std::iter::from_fn(move || {
        let (&length, payload) = wire.split_first()?;
        let Some((chunk, rest)) = payload.split_at_checked(usize::from(length)) else {
            wire = &[];
            return Some(Err("DNS TXT string exceeds its record"));
        };
        wire = rest;
        Some(Ok(chunk))
    })
}

fn caa_fields(wire: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let [flags, length, contents @ ..] = wire else { return None };
    let (tag, value) = contents.split_at_checked(usize::from(*length))?;
    Some((*flags, tag, value))
}

fn parse_rdata(raw: &[u8], rtype: u16, start: usize, end: usize) -> Result<RrData, String> {
    // Expand the embedded names of RFC 1035 and legacy name-bearing types
    // before re-encoding the response. Unknown RDATA is opaque (RFC 3597).
    let (prefix, names) = match rtype {
        2..=5 | 7..=9 | 12 | 23 | 30 | 39 | 47 => (0, 1),
        6 | 14 | 17 => (0, 2),
        15 | 18 | 21 | 36 | TYPE_SVCB | TYPE_HTTPS | 107 => (2, 1),
        26 => (2, 2),
        33 => (6, 1),
        24 | 46 => (18, 1),
        35 => {
            let mut cursor = start + 4; // order, preference
            for _ in 0..3 {
                let length = raw.get(cursor).filter(|_| cursor < end)
                    .ok_or("DNS NAPTR string is truncated")?;
                cursor += 1 + usize::from(*length);
            }
            (cursor - start, 1)
        }
        _ => return Ok(RrData::Other(Arc::from(&raw[start..end]))),
    };
    let mut cursor = start + prefix;
    if cursor >= end {
        return Err("DNS record is missing its target name".into());
    }
    let mut wire = raw[start..cursor].to_vec();
    let mut text = if matches!(rtype, 24 | 35 | 46) {
        Vec::new()
    } else {
        wire.chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]).to_string())
            .collect()
    };
    let mut scratch = [0u8; 255];
    for _ in 0..names {
        let name = read_wire_name(&raw[..end], &mut cursor, &mut scratch)?;
        text.push(wire_name_text(name));
        wire.extend_from_slice(name);
    }
    let tail = &raw[cursor..end];
    match rtype {
        6 if tail.len() == 20 => {
            text.extend(tail.chunks_exact(4).map(|field| {
                u32::from_be_bytes(field.try_into().expect("four-byte chunk")).to_string()
            }));
        }
        6 => return Err("DNS SOA record has an invalid timing section".into()),
        TYPE_SVCB | TYPE_HTTPS => text.extend(service_params(tail)?),
        24 | 30 | 35 | 46 | 47 => {
            wire.extend_from_slice(tail);
            return Ok(RrData::Other(wire.into()));
        }
        _ if !tail.is_empty() => return Err("DNS target name leaves trailing record data".into()),
        _ => {}
    }
    wire.extend_from_slice(tail);
    Ok(RrData::presented(text.join(" "), wire))
}

fn service_params(mut raw: &[u8]) -> Result<Vec<String>, String> {
    let mut params = Vec::new();
    while let Some((key, value)) = read_service_param(&mut raw)? {
        let size = value.len();
        let param = match key {
            1 => {
                let mut list = value;
                let mut alpn = Vec::new();
                while let Some((&length, item)) = list.split_first() {
                    let length = usize::from(length);
                    alpn.push(String::from_utf8_lossy(item.get(..length).ok_or("invalid DNS ALPN")?));
                    list = &item[length..];
                }
                format!("alpn=\"{}\"", alpn.join(","))
            }
            2 if size == 0 => "no-default-alpn".to_string(),
            3 if size == 2 => format!("port={}", u16::from_be_bytes([value[0], value[1]])),
            4 if size % 4 == 0 => {
                let ips = value.chunks_exact(4).map(|ip| Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).to_string()).collect::<Vec<_>>();
                format!("ipv4hint={}", ips.join(","))
            }
            6 if size % 16 == 0 => {
                let ips = value.chunks_exact(16).map(|ip| Ipv6Addr::from(<[u8; 16]>::try_from(ip).unwrap()).to_string()).collect::<Vec<_>>();
                format!("ipv6hint={}", ips.join(","))
            }
            _ => format!("key{key}=\\#{}", value.iter().map(|b| format!("{b:02x}")).collect::<String>()),
        };
        params.push(param);
    }
    Ok(params)
}

fn read_service_param<'a>(raw: &mut &'a [u8]) -> Result<Option<(u16, &'a [u8])>, String> {
    if raw.is_empty() {
        return Ok(None);
    }
    let [key_hi, key_lo, size_hi, size_lo, rest @ ..] = *raw else {
        return Err("truncated DNS service parameter".into());
    };
    let size = usize::from(u16::from_be_bytes([*size_hi, *size_lo]));
    let (value, next) = rest.split_at_checked(size).ok_or("truncated DNS service parameter value")?;
    *raw = next;
    Ok(Some((u16::from_be_bytes([*key_hi, *key_lo]), value)))
}

fn ech_record(message: &Message) -> Option<Vec<u8>> {
    if message.rcode != 0 {
        return None;
    }
    message.answers.iter().find_map(|answer| {
        if answer.rtype != TYPE_HTTPS || answer.class != CLASS_IN {
            return None;
        }
        let RrData::Presentation(data) = &answer.data else { return None };
        let mut cursor = 2; // SvcPriority, followed by TargetName
        read_wire_name(&data.wire, &mut cursor, &mut [0u8; 255]).ok()?;
        let mut params = &data.wire[cursor..];
        while let Some((key, value)) = read_service_param(&mut params).ok()? {
            if key == 5 && !value.is_empty() {
                return Some(value.to_vec());
            }
        }
        None
    })
}

fn read_wire_name<'a>(raw: &[u8], offset: &mut usize, wire: &'a mut [u8; 255]) -> Result<&'a [u8], String> {
    let mut written = 0;
    let mut cursor = *offset;
    let mut jumped = false;
    let mut jumps = 0usize;
    loop {
        if cursor >= raw.len() {
            return Err("DNS name is truncated".to_string());
        }
        let len = raw[cursor];
        if len == 0 {
            if !jumped {
                *offset = cursor + 1;
            }
            wire[written] = 0;
            return Ok(&wire[..written + 1]);
        }
        if len & 0xc0 == 0xc0 {
            if cursor + 1 >= raw.len() {
                return Err("DNS compression pointer is truncated".to_string());
            }
            let pointer = (((len & 0x3f) as usize) << 8) | raw[cursor + 1] as usize;
            if !jumped {
                *offset = cursor + 2;
            }
            jumped = true;
            jumps += 1;
            if jumps > 16 || pointer >= cursor {
                return Err("DNS compression pointer loops".to_string());
            }
            cursor = pointer;
            continue;
        }
        let end = cursor + 1 + len as usize;
        let next = written + usize::from(len) + 1;
        if len > 63 || next >= wire.len() {
            return Err("DNS name exceeds the label or name length limit".into());
        }
        if end > raw.len() {
            return Err("DNS label is truncated".to_string());
        }
        wire[written..next].copy_from_slice(&raw[cursor..end]);
        written = next;
        cursor = end;
    }
}

fn wire_labels(mut wire: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let (&length, bytes) = wire.split_first()?;
        if length == 0 {
            return None;
        }
        let (label, rest) = bytes.split_at(usize::from(length));
        wire = rest;
        Some(label)
    })
}

fn wire_name_text(wire: &[u8]) -> String {
    let mut name = String::new();
    for label in wire_labels(wire) {
        for byte in label {
            match byte {
                b'.' | b'\\' => {
                    name.push('\\');
                    name.push(char::from(*byte));
                }
                33..=126 => name.push(char::from(*byte)),
                _ => {
                    use std::fmt::Write;
                    let _ = write!(name, "\\{byte:03}");
                }
            }
        }
        name.push('.');
    }
    if name.is_empty() { ".".into() } else { name }
}

fn read_name(raw: &[u8], offset: &mut usize) -> Result<String, String> {
    let mut scratch = [0u8; 255];
    let wire = read_wire_name(raw, offset, &mut scratch)?;
    let mut name = String::with_capacity(wire.len().saturating_sub(1));
    for label in wire_labels(wire) {
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(label).map_err(|_| "DNS label is not UTF-8".to_string())?);
    }
    name.make_ascii_lowercase();
    Ok(name)
}

fn encode_message(message: &Message, question: &Question, query_flags: u16, limit: usize) -> Vec<u8> {
    encode_message_with_ttl(message, question, message.id, query_flags, limit, cache::AnswerTtl::Original, None)
}

fn encode_message_with_ttl(
    message: &Message, question: &Question, id: u16, query_flags: u16, limit: usize,
    ttl: cache::AnswerTtl, edns: Option<&EdnsQuery>,
) -> Vec<u8> {
    let record_limit = if edns.is_some() { limit - 11 } else { limit };
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&id.to_be_bytes());
    let mut flags = 0x8000u16 | 0x0400; // QR, AA
    flags |= 0x0080; // RA, like the pinned DNS server's answers
    flags |= query_flags & 0x0110; // RD and CD are echoed from the request.
    flags |= (message.rcode as u16) & 0x000f;
    if message.truncated() {
        flags |= FLAG_TC;
    }
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&[0; 6]); // Record counts filled after encoding.
    encode_name(&mut out, &question.name);
    out.extend_from_slice(&question.qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    let mut names = BTreeMap::<&str, u16>::new();
    'sections: for (index, records) in [&message.answers, &message.authority, &message.additional].into_iter().enumerate() {
        let elapsed = ttl.section_elapsed(records);
        let mut count = 0u16;
        for record in records {
            let start = out.len();
            if record.name == question.name {
                out.extend_from_slice(&[0xc0, 12]);
            } else if let Some(offset) = names.get(record.name.as_str()) {
                out.extend_from_slice(&(0xc000 | *offset).to_be_bytes());
            } else {
                if start < 0x4000 {
                    names.insert(&record.name, start as u16);
                }
                encode_name(&mut out, &record.name);
            }
            out.extend_from_slice(&record.rtype.to_be_bytes());
            out.extend_from_slice(&record.class.to_be_bytes());
            out.extend_from_slice(&cache::effective_ttl(record.ttl, elapsed).to_be_bytes());
            out.extend_from_slice(&[0; 2]);
            let data_start = out.len();
            match &record.data {
                RrData::A(ip) => out.extend_from_slice(&ip.octets()),
                RrData::Aaaa(ip) => out.extend_from_slice(&ip.octets()),
                RrData::Cname(target) => encode_name(&mut out, target),
                RrData::Presentation(data) => out.extend_from_slice(&data.wire),
                RrData::Other(wire) => out.extend_from_slice(wire),
            }
            if out.len() > record_limit {
                out.truncate(start);
                out[2] |= 0x02; // TC
                out[6 + 2 * index..8 + 2 * index].copy_from_slice(&count.to_be_bytes());
                break 'sections;
            }
            let length = (out.len() - data_start) as u16;
            out[data_start - 2..data_start].copy_from_slice(&length.to_be_bytes());
            count += 1;
        }
        out[6 + 2 * index..8 + 2 * index].copy_from_slice(&count.to_be_bytes());
    }
    if let Some(edns) = edns {
        write_opt(&mut out, 1232, edns.flags & 0x8000, &[]);
        let count = u16::from_be_bytes([out[10], out[11]]) + 1;
        out[10..12].copy_from_slice(&count.to_be_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DnsError {
    #[error("DNS query '{name}' failed: {reason}")]
    Query { name: String, reason: String },
    #[error("DNS query '{0}' timed out after {1:?}")]
    Timeout(String, Duration),
    #[error("no IP found for '{0}'")]
    NotFound(String),
    #[error("DNS name '{0}' is not valid")]
    InvalidName(String),
    #[error("the network path changed during the DNS query")]
    NetworkChanged,
    #[error("DNS upstreams are unavailable while the network is offline")]
    Offline,
}

impl DnsError {
    pub fn is_timeout(&self) -> bool {
        matches!(self, DnsError::Timeout(..))
    }
}

// ---------------------------------------------------------------------------
// Fake-IP pool and mapping
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PoolRange {
    network: IpAddr,
    prefix: u8,
    gateway: IpAddr,
    first: IpAddr,
    last: IpAddr,
}

fn prefix_last(network: IpAddr, prefix: u8) -> IpAddr {
    match network {
        IpAddr::V4(base) => {
            let host = if prefix == 0 { u32::MAX } else { u32::MAX >> prefix };
            IpAddr::V4(Ipv4Addr::from(u32::from(base) | host))
        }
        IpAddr::V6(base) => {
            let host = if prefix == 0 { u128::MAX } else { u128::MAX >> prefix };
            IpAddr::V6(Ipv6Addr::from(u128::from(base) | host))
        }
    }
}

fn add_offset(ip: IpAddr, offset: u128) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(
            u32::from(v4).wrapping_add(offset as u32),
        )),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6).wrapping_add(offset))),
    }
}

fn ip_less(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => u32::from(a) < u32::from(b),
        (IpAddr::V6(a), IpAddr::V6(b)) => u128::from(a) < u128::from(b),
        _ => false,
    }
}

impl PoolRange {
    fn new(prefix: &IpNet) -> Result<PoolRange, DnsError> {
        let network = masked(prefix);
        let gateway = add_offset(network, 1);
        let first = add_offset(network, 4);
        let last = prefix_last(network, prefix.prefix());
        if !ip_less(first, last) {
            return Err(DnsError::Query {
                name: prefix.to_string(),
                reason: "fake-ip range has no usable addresses".to_string(),
            });
        }
        Ok(PoolRange {
            network,
            prefix: prefix.prefix(),
            gateway,
            first,
            last,
        })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        if self.network.is_ipv4() != ip.is_ipv4() {
            return false;
        }
        IpNet::new(self.network, self.prefix)
            .map(|net| net.contains(ip))
            .unwrap_or(false)
    }

    fn allocates(&self, ip: IpAddr) -> bool {
        ip.is_ipv4() == self.first.is_ipv4()
            && !ip_less(ip, self.first)
            && ip_less(ip, self.last)
    }
}

fn masked(prefix: &IpNet) -> IpAddr {
    let addr = prefix.network();
    match (addr, prefix.prefix()) {
        (IpAddr::V4(v4), bits) => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
        }
        (IpAddr::V6(v6), bits) => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

/// Pinned `component/fakeip.Pool`: gateway = network+1, allocation starts at
/// network+4 and wraps at the broadcast address, evicting the reused slot.
#[derive(Debug)]
pub(crate) struct FakeIpPool {
    state: Arc<Mutex<FakeIpState>>,
}

#[derive(Debug)]
struct FakeIpState {
    range: PoolRange,
    parked: bool,
    persistent: bool,
    offset: IpAddr,
    cycle: bool,
    leased_until: Instant,
    by_host: LruCache<String, IpAddr>,
    by_ip: HashMap<IpAddr, String>,
    retired: std::collections::VecDeque<RetiredFakeIpSpan>,
}

#[derive(Clone, Debug)]
struct RetiredFakeIpSpan {
    first: IpAddr,
    end: IpAddr,
    leased_until: Instant,
}

impl RetiredFakeIpSpan {
    fn contains(&self, ip: IpAddr) -> bool {
        ip.is_ipv4() == self.first.is_ipv4()
            && !ip_less(ip, self.first)
            && ip_less(ip, self.end)
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
struct SavedFakeIpSpan {
    first: IpAddr,
    end: IpAddr,
    leased_seconds: u32,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct SavedFakeIpPool {
    first: IpAddr,
    last: IpAddr,
    offset: IpAddr,
    cycle: bool,
    entries: Vec<(IpAddr, String)>,
    #[serde(default)]
    leased_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parked_prefix: Option<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    retired: Vec<SavedFakeIpSpan>,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct SavedFakeIp {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    journal_id: Option<u64>,
    v4: Option<SavedFakeIpPool>,
    v6: Option<SavedFakeIpPool>,
}

impl FakeIpPool {
    fn new(prefix: &IpNet) -> Result<FakeIpPool, DnsError> {
        Ok(Self::from_range(PoolRange::new(prefix)?))
    }

    fn from_range(range: PoolRange) -> Self {
        Self {
            state: Arc::new(Mutex::new(FakeIpState::empty(range))),
        }
    }

    fn state(&self) -> MutexGuard<'_, FakeIpState> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn save(&self, ttl: u32) -> SavedFakeIpPool {
        self.state().save(ttl)
    }

    fn restore(&self, saved: SavedFakeIpPool, ttl: u32, journal: Vec<fake_ip_store::Lease>) {
        let mut state = self.state();
        let range = state.range;
        if saved.first != range.first || saved.last != range.last
            || !range.contains(saved.offset) || !ip_less(saved.offset, range.last)
        {
            return;
        }
        let now = Instant::now();
        state.offset = saved.offset;
        state.cycle = saved.cycle;
        // Older files record the last allocated slot but carry no lease
        // deadline. Clients may still hold the corresponding DNS answer.
        let lease = saved.leased_seconds.unwrap_or(ttl);
        state.leased_until = now + Duration::from_secs(u64::from(lease));
        state.retired.extend(saved.retired.into_iter().take(FAKE_IP_RETIRED_SPANS).filter_map(|span| {
            (span.first.is_ipv4() == range.first.is_ipv4() && ip_less(span.first, span.end))
                .then(|| RetiredFakeIpSpan {
                    first: span.first,
                    end: span.end,
                    leased_until: now + Duration::from_secs(u64::from(span.leased_seconds)),
                })
        }));
        for (ip, host) in saved.entries.into_iter().take(FAKE_IP_STORE_SIZE) {
            if (!range.allocates(ip) && !state.retired.iter().any(|span| span.contains(ip)))
                || host.is_empty() || host.len() > 253
                || state.by_host.contains(&host) || state.by_ip.contains_key(&ip)
            {
                continue;
            }
            state.by_host.put(host.clone(), ip);
            state.by_ip.insert(ip, host);
        }
        for lease in journal {
            if range.allocates(lease.ip) && !lease.host.is_empty() && lease.host.len() <= 253 {
                let until = now + Duration::from_secs(u64::from(lease.ttl));
                if let Some(evicted) = lease.evicted {
                    state.remove_address(evicted);
                }
                state.assign(&lease.host, lease.ip, lease.cycle, until);
            }
        }
    }

    fn restore_family(
        family: &mut Option<Self>,
        saved: SavedFakeIpPool,
        ttl: u32,
        ipv4: bool,
        journal: Vec<fake_ip_store::Lease>,
    ) {
        // Configuration can remove or replace a pool while the kernel is
        // stopped. Active and legacy snapshots record bounds without a prefix.
        if saved.first.is_ipv4() != ipv4 {
            return;
        }
        let network = add_offset(saved.first, u128::MAX - 3);
        let inferred_prefix = match (network, saved.last) {
            (IpAddr::V4(start), IpAddr::V4(end)) => (u32::from(start) ^ u32::from(end)).leading_zeros(),
            (IpAddr::V6(start), IpAddr::V6(end)) => (u128::from(start) ^ u128::from(end)).leading_zeros(),
            _ => return,
        };
        let bits = saved.parked_prefix.unwrap_or(inferred_prefix as u8);
        let Ok(prefix) = IpNet::new(network, bits) else {
            return;
        };
        let Ok(range) = PoolRange::new(&prefix) else {
            return;
        };
        if range.first != saved.first || range.last != saved.last {
            return;
        }
        if let Some(pool) = family {
            if pool.state().range == range {
                pool.restore(saved, ttl, journal);
                return;
            }
        }
        let previous = Self::from_range(range);
        previous.restore(saved, ttl, journal);
        Self::carry_family(family, &previous);
    }

    fn carry_family(family: &mut Option<Self>, old: &Self) {
        match family {
            Some(pool) => pool.inherit(old),
            None => *family = Some(old.park()),
        }
    }

    fn park(&self) -> Self {
        let mut state = self.state();
        if !state.parked {
            let leased_until = state.leased_until;
            state.record_active_span(leased_until);
            state.parked = true;
        }
        Self { state: self.state.clone() }
    }

    // Keep the store across a range change, as Mihomo does, but restart the
    // allocator in the new range. Every DNS generation sees the same cursor.
    fn inherit(&mut self, old: &Self) {
        let range = self.state().range;
        let mut state = old.state();
        if state.range != range {
            let leased_until = state.leased_until;
            state.record_active_span(leased_until);
            state.range = range;
            state.offset = add_offset(range.first, u128::MAX);
            state.cycle = false;
            state.leased_until = Instant::now();
        }
        state.parked = false;
        self.state = old.state.clone();
    }

    fn reverse(&self, ip: IpAddr) -> (Option<String>, bool) {
        let mut state = self.state();
        let classified = state.is_synthetic(ip);
        if state.parked {
            return (None, classified);
        }
        let FakeIpState { by_host, by_ip, .. } = &mut *state;
        let host = by_ip.get(&ip).cloned();
        if let Some(host) = &host {
            by_host.get(host);
        }
        (host, classified)
    }

    fn exists(&self, ip: IpAddr) -> bool {
        let state = self.state();
        !state.parked && state.by_ip.contains_key(&ip)
    }

}

impl FakeIpState {
    fn empty(range: PoolRange) -> Self {
        Self {
            range,
            parked: false,
            persistent: false,
            offset: add_offset(range.first, u128::MAX), // first - 1
            cycle: false,
            leased_until: Instant::now(),
            by_host: LruCache::sparse(NonZeroUsize::new(FAKE_IP_STORE_SIZE).unwrap()),
            by_ip: HashMap::new(),
            retired: Default::default(),
        }
    }

    fn flushed(&self) -> Self {
        let mut next = Self::empty(self.range);
        next.parked = self.parked;
        next.persistent = self.persistent;
        next.retired.clone_from(&self.retired);
        // Clients can still hold earlier answers after the cache is cleared.
        if let Some(span) = self.active_span(self.leased_until) {
            next.record_retired(span);
        }
        next
    }

    fn save(&self, ttl: u32) -> SavedFakeIpPool {
        let now = Instant::now();
        let remaining = |until: Instant| {
            let duration = until.saturating_duration_since(now);
            u32::try_from(duration.as_secs() + u64::from(duration.subsec_nanos() != 0))
                .unwrap_or(u32::MAX)
        };
        // These mappings can be served again after the checkpoint without
        // writing the journal. Keep their possible refreshed TTL on recovery.
        let leased_seconds = if self.by_ip.keys().any(|&ip| self.range.allocates(ip)) {
            remaining(self.leased_until).max(ttl)
        } else {
            remaining(self.leased_until)
        };
        SavedFakeIpPool {
            first: self.range.first,
            last: self.range.last,
            offset: self.offset,
            cycle: self.cycle,
            entries: self.by_host.iter().rev().map(|(host, ip)| (*ip, host.clone())).collect(),
            leased_seconds: Some(leased_seconds),
            parked_prefix: self.parked.then_some(self.range.prefix),
            retired: self.retired.iter().map(|span| {
                let seconds = remaining(span.leased_until);
                let refreshable = self.by_ip.keys().any(|&ip| span.contains(ip));
                SavedFakeIpSpan {
                    first: span.first,
                    end: span.end,
                    leased_seconds: if refreshable { seconds.max(ttl) } else { seconds },
                }
            }).collect(),
        }
    }

    fn refresh(&mut self, host: &str, leased_until: Instant) -> Option<IpAddr> {
        let ip = *self.by_host.get(host)?;
        if self.range.allocates(ip) {
            self.leased_until = self.leased_until.max(leased_until);
        }
        for span in self.retired.iter_mut().filter(|span| span.contains(ip)) {
            span.leased_until = span.leased_until.max(leased_until);
        }
        Some(ip)
    }

    fn next_address(&self, now: Instant) -> Option<(IpAddr, bool)> {
        let range = self.range;
        let next = add_offset(self.offset, 1);
        match self.available(next, range.last, now) {
            Some(ip) => Some((ip, self.cycle)),
            // While old overlapping slots are reserved, the remaining
            // capacity may be much smaller than the configured range. Do
            // not immediately wrap onto a live lease in that smaller space.
            None if self.leased_until > now && self.has_live_overlap(now) => None,
            None => Some((self.available(range.first, next.min(range.last), now)?, true)),
        }
    }

    fn remove_address(&mut self, ip: IpAddr) {
        if let Some(previous) = self.by_ip.remove(&ip) {
            self.by_host.pop(&previous);
        }
    }

    fn assign(&mut self, host: &str, offset: IpAddr, cycle: bool, leased_until: Instant) {
        self.remove_address(offset);
        self.offset = offset;
        self.cycle = cycle;
        self.leased_until = self.leased_until.max(leased_until);
        if let Some((_, evicted_ip)) = self.by_host.push(host.to_owned(), offset) {
            self.by_ip.remove(&evicted_ip);
        }
        self.by_ip.insert(offset, host.to_owned());
    }

    fn active_span(&self, leased_until: Instant) -> Option<RetiredFakeIpSpan> {
        let end = if self.cycle { self.range.last } else { add_offset(self.offset, 1) };
        let first = self.range.first;
        ip_less(first, end).then_some(RetiredFakeIpSpan { first, end, leased_until })
    }

    fn record_active_span(&mut self, leased_until: Instant) {
        if let Some(span) = self.active_span(leased_until) {
            self.record_retired(span);
        }
    }

    fn is_synthetic(&self, ip: IpAddr) -> bool {
        let range = self.range;
        (!self.parked && range.contains(ip) && ip != range.gateway && ip != range.last)
            || self.by_ip.contains_key(&ip)
            || self.retired.iter().any(|span| span.contains(ip))
    }

    fn record_retired(&mut self, mut newest: RetiredFakeIpSpan) {
        self.retired.retain(|span| {
            if newest.end < span.first || span.end < newest.first {
                return true;
            }
            newest.first = newest.first.min(span.first);
            newest.end = newest.end.max(span.end);
            newest.leased_until = newest.leased_until.max(span.leased_until);
            false
        });
        if self.retired.len() == FAKE_IP_RETIRED_SPANS {
            // Prefer retaining recent, still-advertised identities.
            let now = Instant::now();
            let expired = self.retired.iter().position(|span| span.leased_until <= now);
            self.retired.remove(expired.unwrap_or(0));
        }
        self.retired.push_back(newest);
    }

    fn available(&self, mut ip: IpAddr, end: IpAddr, now: Instant) -> Option<IpAddr> {
        while ip_less(ip, end) {
            match self.retired.iter()
                .filter(|span| span.leased_until > now && span.contains(ip))
                .map(|span| span.end).max()
            {
                Some(next) => ip = next,
                None => return Some(ip),
            }
        }
        None
    }

    fn has_live_overlap(&self, now: Instant) -> bool {
        self.retired.iter().any(|span| {
            span.leased_until > now
                && ip_less(span.first, self.range.last)
                && ip_less(self.range.first, span.end)
        })
    }
}

/// Pinned `ResolverEnhancer`: fake pools plus the IP→host mapping (an
/// insertion-ordered map bounded like `lru.WithSize(4096)`).
#[derive(Debug)]
struct Enhancer {
    mode: EnhancedMode,
    pool4: Option<FakeIpPool>,
    pool6: Option<FakeIpPool>,
    filter: Vec<CompiledDomainFilter>,
    filter_mode: FakeIpFilterMode,
    filter_rules: Arc<RuleSet>,
    ttl: u32,
    mapping: LruCache<IpAddr, (String, Instant)>,
    mapping_expiry: Option<Instant>,
    mapping_generation: u64,
    use_hosts: bool,
    storage: FakeIpStorage,
}

#[derive(Debug, Default)]
enum FakeIpStorage {
    #[default]
    Memory,
    Disk(fake_ip_store::Store),
    Unavailable,
    Retired,
}

fn fake_ip_snapshot(v4: &Option<FakeIpPool>, v6: &Option<FakeIpPool>, ttl: u32) -> SavedFakeIp {
    SavedFakeIp {
        journal_id: None,
        v4: v4.as_ref().map(|pool| pool.save(ttl)),
        v6: v6.as_ref().map(|pool| pool.save(ttl)),
    }
}

impl Enhancer {
    fn open_fake_storage(&mut self, path: PathBuf, recover: bool) -> io::Result<()> {
        self.storage = FakeIpStorage::Unavailable;
        let store = fake_ip_store::Store::open(path)?;
        if recover {
            if let Some((state, records)) = store.recover()? {
                let (v4, v6) = records.into_iter().partition(|lease| lease.ip.is_ipv4());
                if let Some(saved) = state.v4 {
                    FakeIpPool::restore_family(&mut self.pool4, saved, self.ttl, true, v4);
                }
                if let Some(saved) = state.v6 {
                    FakeIpPool::restore_family(&mut self.pool6, saved, self.ttl, false, v6);
                }
            }
        }
        self.storage = FakeIpStorage::Disk(store);
        Ok(())
    }

    fn set_pool_persistence(&self) {
        // Live reload can leave older DNS handles sharing these allocators.
        // They must consult the same storage ownership before issuing leases.
        let persistent = !matches!(self.storage, FakeIpStorage::Memory);
        for pool in [&self.pool4, &self.pool6].into_iter().flatten() {
            pool.state().persistent = persistent;
        }
    }

    fn checkpoint_fake_storage(&mut self) -> io::Result<()> {
        if let FakeIpStorage::Disk(store) = &mut self.storage {
            store.checkpoint(fake_ip_snapshot(&self.pool4, &self.pool6, self.ttl))?;
        } else if matches!(self.storage, FakeIpStorage::Unavailable) {
            return Err(io::Error::other("Fake-IP cache is unavailable"));
        }
        Ok(())
    }

    fn retire_fake_storage(&mut self, replacement: Option<&Path>) -> Option<fake_ip_store::Store> {
        let storage = std::mem::replace(&mut self.storage, FakeIpStorage::Retired);
        match storage {
            FakeIpStorage::Disk(store) if Some(store.path()) == replacement => return Some(store),
            FakeIpStorage::Disk(mut store) => {
                if let Err(error) = store.checkpoint(fake_ip_snapshot(&self.pool4, &self.pool6, self.ttl)) {
                    tracing::warn!(%error, "could not checkpoint the retiring Fake-IP cache");
                }
            }
            FakeIpStorage::Memory if replacement.is_none() => self.storage = FakeIpStorage::Memory,
            _ => (),
        }
        None
    }

    fn issue_fake_ip(&mut self, host: &str, question: &Question) -> io::Result<Message> {
        let Self { pool4, pool6, ttl, storage, .. } = self;
        let pool = if question.qtype == TYPE_A { &*pool4 } else { &*pool6 };
        let Some(pool) = pool else { return Ok(Message::empty_answer(0, question)) };
        let mut state = pool.state();
        if state.parked {
            return Ok(Message::empty_answer(0, question));
        }
        if !matches!(storage, FakeIpStorage::Disk(_))
            && (state.persistent || !matches!(storage, FakeIpStorage::Memory))
        {
            return Ok(Message::rcode_answer(0, question, 2));
        }

        let now = Instant::now();
        let duration = Duration::from_secs(u64::from(*ttl));
        if let Some(ip) = state.refresh(host, now + duration) {
            return Ok(fake_answer(0, question, ip, *ttl));
        }
        let Some((ip, cycle)) = state.next_address(now) else {
            return Ok(Message::rcode_answer(0, question, 2));
        };
        let mut leased_until = now + duration;
        if let FakeIpStorage::Disk(store) = storage {
            if store.needs_checkpoint() {
                // The enhancer lock serializes allocations and reloads.
                // Release this family lock while saving both allocators.
                drop(state);
                store.checkpoint(fake_ip_snapshot(pool4, pool6, *ttl))?;
                state = pool.state();
            }
            // Hits move the in-memory LRU without disk writes. Journal the
            // eviction itself so replay removes the same mapping.
            let evicted = if state.by_host.len() == state.by_host.cap().get()
                && !state.by_ip.contains_key(&ip)
            {
                state.by_host.peek_lru().map(|(_, address)| *address)
            } else {
                None
            };
            store.append(&fake_ip_store::Lease { ip, host, cycle, ttl: *ttl, evicted })?;
            leased_until = Instant::now() + duration;
        }
        state.assign(host, ip, cycle, leased_until);
        Ok(fake_answer(0, question, ip, *ttl))
    }

    fn fake_enabled(&self) -> bool {
        self.mode == EnhancedMode::FakeIp
    }

    fn mapping_enabled(&self) -> bool {
        self.mode != EnhancedMode::Normal
    }

    fn pool_for(&self, ip: IpAddr) -> Option<&FakeIpPool> {
        match ip {
            IpAddr::V4(_) => self.pool4.as_ref(),
            IpAddr::V6(_) => self.pool6.as_ref(),
        }
    }

    fn is_fake_ip(&self, ip: IpAddr) -> bool {
        if !self.fake_enabled() {
            return false;
        }
        let Some(pool) = self.pool_for(ip) else {
            return false;
        };
        pool.state().is_synthetic(ip)
    }

    fn is_fake_broadcast(&self, ip: IpAddr) -> bool {
        if !self.fake_enabled() {
            return false;
        }
        self.pool_for(ip).is_some_and(|pool| {
            let state = pool.state();
            !state.parked && state.range.last == ip
        })
    }

    fn is_exist_fake_ip(&self, ip: IpAddr) -> bool {
        if !self.fake_enabled() {
            return false;
        }
        self.pool_for(ip).is_some_and(|pool| pool.exists(ip))
    }

    fn find_host_by_ip(&self, ip: IpAddr) -> Option<String> {
        if let Some(pool) = self.pool_for(ip) {
            let (host, synthetic) = pool.reverse(ip);
            if synthetic {
                return host;
            }
        }
        self.find_redirect_host(ip)
    }

    fn find_redirect_host(&self, ip: IpAddr) -> Option<String> {
        let now = Instant::now();
        self.mapping
            .peek(&ip)
            .filter(|(_, expires)| *expires > now)
            .map(|(host, _)| host.clone())
    }

    fn insert_mapping(&mut self, ip: IpAddr, host: &str, ttl: Duration) {
        let now = Instant::now();
        self.reclaim_expired_mapping(now);
        let expires = now + ttl;
        self.mapping_expiry = Some(self.mapping_expiry.map_or(expires, |previous| previous.min(expires)));
        if let Some((mapped, deadline)) = self.mapping.get_mut(&ip) {
            if mapped != host {
                host.clone_into(mapped);
            }
            *deadline = expires;
        } else {
            self.mapping.put(ip, (host.to_string(), expires));
        }
    }

    fn reclaim_expired_mapping(&mut self, now: Instant) {
        if self.mapping_expiry.is_some_and(|expiry| expiry <= now) {
            // The tracked deadline is a lower bound since a host may have
            // been refreshed or evicted. Recompute it only when it expires.
            let mut next = None;
            self.mapping.retain(|_, (_, expires)| {
                if *expires <= now {
                    return false;
                }
                next = Some(next.map_or(*expires, |previous: Instant| previous.min(*expires)));
                true
            });
            self.mapping_expiry = next;
        }
    }

    fn should_skip(&self, host: &str) -> bool {
        let matched = || self.filter.iter().any(|filter| filter.matches(host, &self.filter_rules));
        match self.filter_mode {
            FakeIpFilterMode::Whitelist => !matched(),
            FakeIpFilterMode::Blacklist => matched(),
            FakeIpFilterMode::Rule => {
                let result = self.filter_rules.evaluate(&crate::rules::Target::new(host, None));
                // Treat the resolver's normal fallthrough as fake-ip.
                result.index != usize::MAX && result.action == crate::config::Action::Direct
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Route hook for `respect-rules` upstreams
// ---------------------------------------------------------------------------

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Established stream to a DNS upstream, handed back by a [`DnsRoute`].
/// One established stream to a DNS upstream (DIRECT or through a proxy).
pub type RouteStreamBox = crate::outbound::BoxStream;

/// Packet egress selected for a single upstream exchange. The resolver is
/// retained only during this dial, so reloading can release the old generation.
pub enum DnsPacketRoute {
    Direct,
    Interface(String),
    Reject,
    Proxy { hops: Vec<Arc<crate::proxies::Proxy>>, dns: Arc<DnsService> },
}

impl DnsPacketRoute {
    fn hops(&self) -> Vec<&crate::proxies::Proxy> {
        match self {
            Self::Proxy { hops, .. } => hops.iter().map(Arc::as_ref).collect(),
            _ => Vec::new(),
        }
    }

    async fn connect_udp(
        &self, addr: SocketAddr, tls: &ClientTls,
    ) -> Result<crate::outbound::udp::PacketTransport, String> {
        let hops = self.hops();
        self.dial(crate::outbound::udp::PacketTransport::connect_resolved(
            vec![addr], &hops, DNS_TIMEOUT, tls,
        )).await.map_err(|e| format!("connect UDP {addr}: {e}"))
    }

    async fn dial<T>(
        &self, operation: impl Future<Output = Result<T, crate::outbound::DialError>>,
    ) -> Result<T, crate::outbound::DialError> {
        match self {
            Self::Direct => operation.await,
            Self::Interface(name) => crate::outbound::with_dialer(interface_options(name), operation).await,
            Self::Proxy { dns, .. } => crate::outbound::with_proxy_dns(dns.clone(), operation).await,
            Self::Reject => Err(crate::outbound::DialError::Chain("DNS upstream rejected by route".into())),
        }
    }
}

fn interface_options(name: &str) -> crate::proxies::DialerOptions {
    crate::proxies::DialerOptions {
        interface_name: Some(name.to_owned()),
        ..Default::default()
    }
}

/// The rule/proxy path used by `respect-rules`: the engine evaluates the
/// upstream destination and returns the outbound stream (DIRECT or a proxy).
pub trait DnsRoute: Send + Sync {
    fn tailscale<'a>(&'a self, _name: &'a str, _raw: &'a [u8]) -> BoxFuture<'a, io::Result<Vec<u8>>> {
        Box::pin(async { Err(io::Error::other("Tailscale DNS route unavailable")) })
    }

    /// Custom routers own explicit names unless they expose a narrower registry.
    fn has_named_proxy(&self, _name: &str) -> bool { true }

    fn connect<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, io::Result<RouteStreamBox>>;

    /// Route a configured upstream name using its independently resolved address.
    /// Existing routes without separate rule metadata keep their IP-only dial.
    fn connect_resolved<'a>(
        &'a self,
        _host: &'a str,
        addr: SocketAddr,
    ) -> BoxFuture<'a, io::Result<RouteStreamBox>> {
        Box::pin(async move { self.connect(&addr.ip().to_string(), addr.port()).await })
    }

    fn connect_named_resolved<'a>(
        &'a self, name: &'a str, _host: &'a str, addr: SocketAddr,
    ) -> BoxFuture<'a, io::Result<RouteStreamBox>> {
        Box::pin(async move { self.connect_named(name, &addr.ip().to_string(), addr.port()).await })
    }

    fn packet_route<'a>(
        &'a self, _host: &'a str, _addr: SocketAddr, _name: Option<&'a str>,
    ) -> BoxFuture<'a, io::Result<DnsPacketRoute>> {
        Box::pin(async { Err(io::Error::new(io::ErrorKind::Unsupported, "DNS route has no packet transport")) })
    }

    fn connect_named<'a>(&'a self, name: &'a str, host: &'a str, port: u16) -> BoxFuture<'a, io::Result<RouteStreamBox>>;
}

// ---------------------------------------------------------------------------
// Resolver
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum PolicyMatcher {
    Trie(DomainTrie<Vec<NameServer>>),
    Domain(CompiledDomainFilter),
}

struct PolicyGroup {
    matcher: PolicyMatcher,
    /// `None` for a trie group (the clients live in the trie data).
    servers: Vec<NameServer>,
}

impl PolicyGroup {
    fn match_servers(&self, host: &str, rules: &RuleSet) -> Option<&[NameServer]> {
        match &self.matcher {
            PolicyMatcher::Trie(trie) => trie.search(host).map(Vec::as_slice),
            PolicyMatcher::Domain(filter) => {
                if filter.matches(host, rules) {
                    Some(self.servers.as_slice())
                } else {
                    None
                }
            }
        }
    }
}

/// The DNS runtime. Constructed only when `dns.enable` is true.
pub struct DnsService {
    resolver: Arc<ResolverState>,
    // The generation owns pending workers. Workers can register nested lookups
    // through the resolver without keeping their own task group alive.
    _workers: Arc<cache::QueryGroup>,
    enhancer: Mutex<Enhancer>,
}

#[derive(Default)]
pub(crate) struct DnsDialOptions {
    pub ipv6: crate::outbound::DialIpv6,
    pub tcp_keepalive: Option<crate::config::TcpKeepalive>,
    pub egress: Option<Arc<crate::outbound::EgressDefaults>>,
}

struct ResolverState {
    hosts: Arc<HostsTable>,
    workers: Weak<cache::QueryGroup>,
    dial: DnsDialOptions,
    ipv6: bool,
    ipv6_timeout: Duration,
    main: Vec<NameServer>,
    fallback: Vec<NameServer>,
    default: Arc<[NameServer]>,
    proxy_server: Vec<NameServer>,
    direct: Vec<NameServer>,
    direct_follow_policy: bool,
    fallback_geoip: Option<GeoMatch>,
    fallback_cidr: Vec<IpNet>,
    fallback_domain: Vec<CompiledDomainFilter>,
    domain_rules: Arc<RuleSet>,
    fallback_lazy: bool,
    policies: Vec<PolicyGroup>,
    proxy_policies: Vec<PolicyGroup>,
    system_uplinks: system::Uplinks,
    dhcp_uplinks: dhcp::Cache,
    caches: cache::ResolverCaches,
    network: watch::Sender<DnsNetwork>,
    streams: Arc<StreamPool>,
    doh_sessions: Arc<StreamPool<doh::SessionSlot>>,
    doq_sessions: OnceLock<Arc<StreamPool<DoqSlot>>>,
    tls: Arc<ClientTls>,
    route: RwLock<Option<Arc<dyn DnsRoute>>>,
    listen: Option<SocketAddr>,
    fake_ranges: [Option<IpNet>; 2],
}

#[derive(Clone, Copy)]
struct DnsNetwork {
    generation: u64,
    online: bool,
    recovered_at: Option<tokio::time::Instant>,
}

impl fmt::Debug for DnsService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsService")
            .field("ipv6", &self.resolver.ipv6)
            .field("main", &self.resolver.main)
            .field("fallback", &self.resolver.fallback)
            .field("listen", &self.resolver.listen)
            .finish_non_exhaustive()
    }
}

impl DnsService {
    /// Build the runtime from the validated `dns` block. `geodata` supplies
    /// `fallback-filter.geoip`/`geosite` and `nameserver-policy` matchers;
    /// `rule_sets` resolves `rule-set:` policies.
    pub fn build(
        config: &DnsConfig,
        general_ipv6: bool,
        hosts: Arc<HostsTable>,
        tls: Arc<ClientTls>,
        providers: &Arc<crate::provider::RuleProviders>,
        warnings: &mut Vec<String>,
        fake_ip_path: Option<PathBuf>,
    ) -> Result<DnsService, ConfigError> {
        Self::build_with_dial_options(
            config, DnsDialOptions { ipv6: crate::outbound::DialIpv6::new(general_ipv6), ..Default::default() },
            hosts, tls, providers, warnings, fake_ip_path,
        )
    }

    pub(crate) fn build_with_dial_options(
        config: &DnsConfig,
        dial: DnsDialOptions,
        hosts: Arc<HostsTable>,
        tls: Arc<ClientTls>,
        providers: &Arc<crate::provider::RuleProviders>,
        warnings: &mut Vec<String>,
        fake_ip_path: Option<PathBuf>,
    ) -> Result<DnsService, ConfigError> {
        let ipv6 = config.effective_ipv6(dial.ipv6.enabled());
        let fallback_geoip = if config.fallback.is_empty() || !config.fallback_filter.geoip {
            None
        } else {
            let code = &config.fallback_filter.geoip_code;
            let matcher = providers.geodata.bind(Selector::DnsCountry(code.clone()))?;
            Some(matcher)
        };
        let mut fallback_domain = Vec::new();
        if !config.fallback.is_empty() {
            for domain in &config.fallback_filter.domain {
                validate_domain(domain).map_err(|e| {
                    ConfigError::InvalidValue(format!("dns.fallback-filter.domain '{domain}': {e}"))
                })?;
                fallback_domain.push(CompiledDomainFilter::Plain(geodata::DomainPattern::parse(domain)));
            }
            for key in &config.fallback_filter.geosite {
                fallback_domain.push(CompiledDomainFilter::geosite(key, providers)?);
            }
        }
        let policies = build_policies(&config.nameserver_policy, providers, "dns.nameserver-policy")?;
        let proxy_policies = build_policies(
            &config.proxy_server_nameserver_policy,
            providers,
            "dns.proxy-server-nameserver-policy",
        )?;

        let mut filter = Vec::new();
        if config.enhanced_mode == EnhancedMode::FakeIp && config.fake_ip_filter_mode != FakeIpFilterMode::Rule {
            let entries = domain_filter::parse(&config.fake_ip_filter, "dns.fake-ip-filter")?;
            filter = domain_filter::compile("dns.fake-ip-filter", &entries, providers)?;
            if config.fake_ip_filter_mode != FakeIpFilterMode::Whitelist {
                for ns in &config.fallback {
                    if ns.host.parse::<IpAddr>().is_err() {
                        filter.push(CompiledDomainFilter::Plain(geodata::DomainPattern::parse(&ns.host)));
                    }
                }
            }
        }

        let domain_rules = RuleSet::compile_rules(&config.fake_ip_rules, &Default::default(), providers.clone())?;
        let pool4 = match config.fake_ip_range {
            Some(range) if config.enhanced_mode == EnhancedMode::FakeIp => {
                Some(FakeIpPool::new(&range).map_err(|e| ConfigError::InvalidValue(e.to_string()))?)
            }
            _ => None,
        };
        let pool6 = match config.fake_ip_range6 {
            Some(range) if config.enhanced_mode == EnhancedMode::FakeIp => {
                Some(FakeIpPool::new(&range).map_err(|e| ConfigError::InvalidValue(e.to_string()))?)
            }
            _ => None,
        };

        if config.enhanced_mode == EnhancedMode::FakeIp && config.fake_ip_filter_mode == FakeIpFilterMode::Whitelist {
            warnings.push(
                "dns.fake-ip-filter-mode: whitelist answers only the listed domains from the fake-ip pool; an empty whitelist sends every name to the real upstreams"
                    .to_string(),
            );
        }
        let mut enhancer = Enhancer {
            mode: config.enhanced_mode,
            pool4,
            pool6,
            filter,
            filter_mode: config.fake_ip_filter_mode,
            filter_rules: domain_rules.clone(),
            ttl: config.fake_ip_ttl.max(FAKE_IP_MIN_TTL),
            mapping: LruCache::sparse(NonZeroUsize::new(MAPPING_SIZE).unwrap()),
            mapping_expiry: None,
            mapping_generation: 0,
            use_hosts: config.use_hosts,
            storage: FakeIpStorage::default(),
        };
        if let Some(path) = fake_ip_path.filter(|_| enhancer.fake_enabled()) {
            if let Err(error) = enhancer.open_fake_storage(path, true) {
                warnings.push(format!("could not restore the Fake-IP cache: {error}"));
            }
            enhancer.set_pool_persistence();
        }
        let workers = Arc::new(cache::QueryGroup::default());
        let dhcp_uplinks = dhcp::Cache::default();
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        // A query can arrive before the desktop monitor has finished its first
        // route check. Record the initial links before exposing the listeners.
        dhcp_uplinks.links_changed(config.dhcp_interfaces());
        Ok(DnsService {
            enhancer: Mutex::new(enhancer),
            resolver: Arc::new(ResolverState {
                hosts,
                workers: Arc::downgrade(&workers),
                dial,
                ipv6,
                ipv6_timeout: if config.ipv6_timeout.is_zero() {
                    DEFAULT_IPV6_TIMEOUT
                } else {
                    config.ipv6_timeout
                },
                main: config.nameserver.clone(),
                fallback: config.fallback.clone(),
                default: Arc::from(config.default_nameserver.as_slice()),
                proxy_server: config.proxy_server_nameserver.clone(),
                direct: config.direct_nameserver.clone(),
                direct_follow_policy: config.direct_nameserver_follow_policy,
                fallback_geoip,
                fallback_cidr: config.fallback_filter.ipcidr.clone(),
                fallback_domain,
                domain_rules,
                fallback_lazy: config.fallback_lazy_query,
                policies,
                proxy_policies,
                system_uplinks: system::Uplinks::default(),
                dhcp_uplinks,
                caches: cache::ResolverCaches::new(config),
                network: watch::channel(DnsNetwork {
                    generation: 0,
                    online: true,
                    recovered_at: None,
                }).0,
                streams: Arc::default(),
                doh_sessions: Arc::default(),
                doq_sessions: OnceLock::new(),
                tls,
                route: RwLock::new(None),
                listen: config.listen,
                fake_ranges: [config.fake_ip_range, config.fake_ip_range6],
            }),
            _workers: workers,
        })
    }

    pub(crate) async fn resolve_upstream_addr(&self, host: &str, port: u16) -> io::Result<SocketAddr> {
        self.resolver.resolve_upstream_addr(host, port).await
    }

    pub fn set_route(&self, route: Arc<dyn DnsRoute>) {
        if let Ok(mut slot) = self.resolver.route.write() {
            *slot = Some(route);
        }
    }

    pub fn listen_addr(&self) -> Option<SocketAddr> {
        self.resolver.listen
    }

    pub fn ipv6_enabled(&self) -> bool {
        self.resolver.ipv6
    }

    pub fn enhanced_mode(&self) -> EnhancedMode {
        self.enhancer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .mode
    }

    /// Pinned `ResolverEnhancer.IsFakeIP`.
    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        self.enhancer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_fake_ip(ip)
    }

    pub fn is_fake_broadcast_ip(&self, ip: IpAddr) -> bool {
        self.enhancer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_fake_broadcast(ip)
    }

    pub fn is_exist_fake_ip(&self, ip: IpAddr) -> bool {
        self.enhancer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_exist_fake_ip(ip)
    }

    pub fn find_host_by_ip(&self, ip: IpAddr) -> Option<String> {
        self.enhancer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .find_host_by_ip(ip)
    }

    pub fn flush_fake_ip(&self) -> io::Result<()> {
        let mut enhancer = self
            .enhancer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Enhancer { pool4, pool6, ttl, storage, mapping, mapping_expiry, mapping_generation, .. } = &mut *enhancer;
        let mut v4 = pool4.as_ref().map(FakeIpPool::state);
        let mut v6 = pool6.as_ref().map(FakeIpPool::state);
        if matches!(storage, FakeIpStorage::Unavailable | FakeIpStorage::Retired)
            || (matches!(storage, FakeIpStorage::Memory)
                && [&v4, &v6].iter().any(|pool| pool.as_ref().is_some_and(|state| state.persistent)))
        {
            return Err(io::Error::other("Fake-IP allocator is unavailable"));
        }
        let next_v4 = v4.as_deref().map(FakeIpState::flushed);
        let next_v6 = v6.as_deref().map(FakeIpState::flushed);
        if let FakeIpStorage::Disk(store) = storage {
            store.checkpoint(SavedFakeIp {
                journal_id: None,
                v4: next_v4.as_ref().map(|state| state.save(*ttl)),
                v6: next_v6.as_ref().map(|state| state.save(*ttl)),
            })?;
        }
        for (old, new) in [(v4.as_deref_mut(), next_v4), (v6.as_deref_mut(), next_v6)] {
            if let (Some(old), Some(new)) = (old, new) {
                *old = new;
            }
        }
        mapping.clear();
        *mapping_expiry = None;
        *mapping_generation = mapping_generation.wrapping_add(1);
        Ok(())
    }

    /// Share live mappings and transfer the exclusive writer before the new
    /// runtime is visible. Already-issued answers keep their mappings.
    pub(crate) fn install_fake_ip(&self, previous: Option<&DnsService>, path: Option<PathBuf>) {
        let mut enhancer = self.enhancer.lock().unwrap_or_else(|error| error.into_inner());
        let path = if enhancer.fake_enabled() { path } else { None };
        let mut transferred = None;
        let mut carried = false;
        if let Some(previous) = previous {
            let mut old = previous.enhancer.lock().unwrap_or_else(|error| error.into_inner());
            let can_carry = !matches!(old.storage, FakeIpStorage::Unavailable | FakeIpStorage::Retired);
            transferred = old.retire_fake_storage(path.as_deref());
            if enhancer.fake_enabled() && can_carry {
                let Enhancer { pool4, pool6, .. } = &mut *enhancer;
                for (pool, old_pool) in [(pool4, &old.pool4), (pool6, &old.pool6)] {
                    if let Some(old_pool) = old_pool {
                        FakeIpPool::carry_family(pool, old_pool);
                        carried = true;
                    }
                }
            }
        }
        if let Some(store) = transferred {
            enhancer.storage = FakeIpStorage::Disk(store);
        } else if let Some(path) = path {
            if let Err(error) = enhancer.open_fake_storage(path, !carried) {
                tracing::warn!(%error, "could not open the installed Fake-IP cache");
            }
        }
        enhancer.set_pool_persistence();
        if let Err(error) = enhancer.checkpoint_fake_storage() {
            tracing::warn!(%error, "could not checkpoint the installed Fake-IP cache");
        }
    }

    pub(crate) fn retire_fake_ip(&self) {
        self.enhancer.lock().unwrap_or_else(|error| error.into_inner()).retire_fake_storage(None);
    }

    pub(crate) fn reclaim_expired_cache(&self) {
        self.enhancer.lock().unwrap_or_else(|error| error.into_inner())
            .reclaim_expired_mapping(Instant::now());
        for cache in self.resolver.caches.client_caches() {
            cache.reclaim_expired();
        }
        self.resolver.caches.bootstrap.reclaim_expired();
        self.resolver.streams.reclaim_expired();
        self.resolver.doh_sessions.reclaim_expired();
        if let Some(pool) = self.resolver.doq_sessions.get() {
            pool.reclaim_expired();
        }
    }

    pub(crate) fn change_network_path(&self, online: bool) {
        self.advance_network_generation(Some(online));
    }

    /// Refresh the upstreams after wake or a resolver change, keeping the
    /// last confirmed reachability and the existing handover grace.
    pub(crate) fn change_resolvers(&self) {
        self.advance_network_generation(None);
    }

    fn advance_network_generation(&self, path_online: Option<bool>) {
        self.resolver.network.send_modify(|network| {
            self.invalidate_cached_answers(true);
            network.generation = network.generation.wrapping_add(1);
            if let Some(online) = path_online {
                network.online = online;
                network.recovered_at = online.then(tokio::time::Instant::now);
            }
        });
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    pub(crate) fn dhcp_links_changed<'a>(&self, interfaces: impl Iterator<Item = &'a str>) -> bool {
        self.resolver.dhcp_uplinks.links_changed(interfaces)
    }

    pub fn clear_cache(&self) {
        self.invalidate_cached_answers(false);
    }

    fn invalidate_cached_answers(&self, network_changed: bool) {
        // Keep previously issued mappings usable for clients with cached IPs.
        // Only answers started in the new generation can change those mappings.
        let mut enhancer = self.enhancer.lock().unwrap_or_else(|error| error.into_inner());
        self.clear_upstream_sessions();
        if network_changed {
            self.resolver.system_uplinks.reset();
            self.resolver.dhcp_uplinks.reset();
            self.resolver.caches.bootstrap.clear();
        }
        for cache in self.resolver.caches.client_caches() {
            cache.clear();
        }
        enhancer.mapping_generation = enhancer.mapping_generation.wrapping_add(1);
    }

    fn clear_upstream_sessions(&self) {
        // A query entering a cleared answer cache must not acquire a stream
        // that was idle before the flush.
        self.resolver.streams.clear();
        self.resolver.doh_sessions.clear();
        if let Some(pool) = self.resolver.doq_sessions.get() {
            pool.clear();
        }
    }

    /// Pinned `preHandleMetadata`: rebuild the destination from a mapped IP
    /// (redir-host) or fake IP, and follow a domain-valued hosts entry.
    pub fn pre_handle(
        &self,
        host: &str,
        ip: Option<IpAddr>,
    ) -> Result<(String, Option<IpAddr>), String> {
        let mut host = host.to_string();
        let mut ip = ip;
        let enhancer = self
            .enhancer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if enhancer.mapping_enabled() && host.is_empty() {
            let current_ip = ip;
            if let Some(ip) = current_ip {
                if let Some(pool) = enhancer.pool_for(ip) {
                    let (mapped, synthetic) = pool.reverse(ip);
                    if let Some(mapped) = mapped {
                        return Ok((mapped, None));
                    }
                    if synthetic {
                        return Err(format!("fake DNS record {ip} missing"));
                    }
                }
            }
            let mapped = current_ip.and_then(|ip| enhancer.find_redirect_host(ip));
            if let Some(mapped) = mapped {
                host = mapped;
                if let Some((HostValue::Ips(ips), true)) = self.resolver.hosts.search(&host, false) {
                    if let Some(chosen) = ips.first() {
                        ip = Some(*chosen);
                    }
                } else if let Some((HostValue::Domain(domain), _)) = self.resolver.hosts.search(&host, true) {
                    host = domain;
                }
            }
        } else if let Some((HostValue::Domain(domain), _)) = self.resolver.hosts.search(&host, true) {
            host = domain;
        }
        Ok((host, ip))
    }

    /// Pinned `resolver.LookupIPWithResolver` (hosts first, then main).
    pub async fn lookup_ip(&self, host: &str) -> Vec<IpAddr> {
        if let Some((HostValue::Ips(ips), true)) = self.resolver.hosts.search(host, false) {
            if !ips.is_empty() {
                return ips;
            }
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return vec![ip];
        }
        let ipv4 = self.lookup_type(host, TYPE_A);
        if !self.dial_ipv6().enabled() {
            return ipv4.await;
        }
        join_address_families(ipv4, self.lookup_type(host, TYPE_AAAA), self.resolver.ipv6_timeout).await
    }

    /// One address preferring IPv4 (pinned `ResolveIP`).
    pub async fn resolve_one(&self, host: &str) -> Option<IpAddr> {
        let ips = self.lookup_ip(host).await;
        ips.iter().find(|ip| ip.is_ipv4()).copied().or_else(|| ips.first().copied())
    }

    /// Direct-outbound resolver (`direct-nameserver` when configured).
    pub async fn resolve_direct(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        if let Some((HostValue::Ips(ips), true)) = self.resolver.hosts.search(host, false) {
            if !ips.is_empty() {
                return Ok(ips);
            }
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        self.lookup_direct_name(host, IpVersion::Dual).await
    }

    /// Resolve an ordinary DIRECT hostname after the caller has applied any
    /// explicit hosts entry and IP-family restrictions.
    pub(crate) async fn lookup_direct_name(
        &self,
        host: &str,
        ip_version: IpVersion,
    ) -> Result<Vec<IpAddr>, DnsError> {
        self.lookup_with(host, Resolver::Direct, ip_version).await
    }

    pub(crate) async fn lookup_main_name(&self, host: &str, ip_version: IpVersion) -> Result<Vec<IpAddr>, DnsError> {
        self.lookup_with(host, Resolver::Main, ip_version).await
    }

    pub(crate) fn dial_ipv6(&self) -> &crate::outbound::DialIpv6 {
        &self.resolver.dial.ipv6
    }

    pub(crate) fn ipv6_timeout(&self) -> Duration {
        self.resolver.ipv6_timeout
    }

    pub(crate) fn has_direct_resolver(&self) -> bool {
        !self.resolver.direct.is_empty()
    }

    /// Proxy-server resolver (`proxy-server-nameserver` when configured).
    pub async fn resolve_proxy_server(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        self.resolve_proxy_server_for(host, IpVersion::Dual).await
    }

    pub(crate) async fn resolve_proxy_ech(&self, name: &str) -> Result<Vec<u8>, DnsError> {
        let name = ech_query_name(name)?;
        let answer = self.resolver.exchange_cached(name, TYPE_HTTPS, Resolver::Proxy, None).await?;
        ech_record(&answer.message).ok_or_else(|| missing_ech_record(name))
    }

    pub(crate) async fn resolve_proxy_server_for(
        &self,
        host: &str,
        ip_version: IpVersion,
    ) -> Result<Vec<IpAddr>, DnsError> {
        if let Some((HostValue::Ips(ips), true)) = self.resolver.hosts.search(host, false) {
            if !ips.is_empty() {
                return Ok(ips);
            }
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if crate::outbound::tailscale::bootstrapping() {
            let r = &self.resolver;
            let selected = r.policy_for(&r.proxy_policies, host)
                .or_else(|| (!r.proxy_server.is_empty()).then_some(r.proxy_server.as_slice()))
                .or_else(|| r.policy_for(&r.policies, host))
                .unwrap_or(&r.main);
            if selected.iter().any(|s| s.net == NameServerNet::Tailscale) {
                return self.lookup_with(host, Resolver::Bootstrap, ip_version).await;
            }
        }
        self.lookup_with(host, Resolver::Proxy, ip_version).await
    }

    /// Try both permitted families concurrently. Once one family has a usable
    /// answer, bound the wait for the other using the configured IPv6 grace.
    async fn lookup_with(
        &self,
        host: &str,
        resolver: Resolver,
        ip_version: IpVersion,
    ) -> Result<Vec<IpAddr>, DnsError> {
        let query = |qtype| async move {
            // The caller can already be inside a stack of proxy transports.
            // Keep independent DNS futures out of its inline dial state.
            Box::pin(self.resolver.exchange_cached(host, qtype, resolver, None))
                .await.map(|answer| answer.message.ips())
        };
        match ip_version {
            IpVersion::V4Only => return query(TYPE_A).await,
            IpVersion::V6Only => return query(TYPE_AAAA).await,
            _ if !self.dial_ipv6().enabled() => return query(TYPE_A).await,
            _ => {}
        }
        let v4 = query(TYPE_A);
        let v6 = query(TYPE_AAAA);
        tokio::pin!(v4, v6);
        let (a, aaaa) = tokio::select! {
            a = &mut v4 => {
                let aaaa = if a.as_ref().is_ok_and(|ips| !ips.is_empty()) {
                    tokio::time::timeout(self.resolver.ipv6_timeout, v6).await.unwrap_or(Ok(Vec::new()))
                } else {
                    v6.await
                };
                (a, aaaa)
            }
            aaaa = &mut v6 => {
                let a = if aaaa.as_ref().is_ok_and(|ips| !ips.is_empty()) {
                    tokio::time::timeout(self.resolver.ipv6_timeout, v4).await.unwrap_or(Ok(Vec::new()))
                } else {
                    v4.await
                };
                (a, aaaa)
            }
        };
        let aaaa = aaaa.unwrap_or_default();
        match a {
            Ok(mut a) => { a.extend(aaaa); Ok(a) }
            Err(_) if !aaaa.is_empty() => Ok(aaaa),
            Err(error) => Err(error),
        }
    }

    async fn lookup_type(&self, host: &str, qtype: u16) -> Vec<IpAddr> {
        self.exchange_question(host, qtype)
            .await
            .map(|answer| answer.message.ips())
            .unwrap_or_default()
    }

    async fn exchange_question(&self, host: &str, qtype: u16) -> Result<cache::Answer, DnsError> {
        self.resolver.exchange_cached(host, qtype, Resolver::Main, None).await
    }
}

/// Pinned `LookupIP` starts both questions immediately and applies the IPv6
/// grace period after the IPv4 query finishes. Keep IPv4 addresses first.
async fn join_address_families(
    ipv4: impl Future<Output = Vec<IpAddr>>,
    ipv6: impl Future<Output = Vec<IpAddr>>,
    ipv6_timeout: Duration,
) -> Vec<IpAddr> {
    tokio::pin!(ipv4, ipv6);
    let (mut ipv4, ipv6) = tokio::select! {
        biased;
        ipv6_result = &mut ipv6 => (ipv4.await, ipv6_result),
        ipv4_result = &mut ipv4 => (
            ipv4_result,
            tokio::time::timeout(ipv6_timeout, ipv6).await.unwrap_or_default(),
        ),
    };
    ipv4.extend(ipv6);
    ipv4
}

async fn retry_after_network_change<T, F>(
    name: &str,
    mut attempt: impl FnMut() -> F,
) -> Result<T, DnsError>
where
    F: Future<Output = Result<T, DnsError>>,
{
    let deadline = tokio::time::Instant::now() + DNS_TIMEOUT;
    let mut answer = attempt().await;
    if !matches!(answer, Err(DnsError::NetworkChanged))
        || DNS_QUERY_PATH.try_with(|path| !path.is_empty()).unwrap_or(false)
    {
        return answer;
    }
    // The host can publish the path and its DNS settings separately. Allow
    // one restart for each while keeping the original deadline.
    for _ in 0..2 {
        if tokio::time::Instant::now() >= deadline {
            return Err(DnsError::Timeout(name.to_owned(), DNS_TIMEOUT));
        }
        answer = tokio::time::timeout_at(deadline, attempt())
            .await
            .map_err(|_| DnsError::Timeout(name.to_owned(), DNS_TIMEOUT))?;
        if !matches!(answer, Err(DnsError::NetworkChanged)) {
            break;
        }
    }
    answer
}

impl ResolverState {
    async fn exchange_cached(
        self: &Arc<Self>,
        host: &str,
        qtype: u16,
        resolver: Resolver,
        edns: Option<&EdnsQuery>,
    ) -> Result<cache::Answer, DnsError> {
        retry_after_network_change(host, || self.exchange_cached_once(host, qtype, resolver, edns)).await
    }

    async fn exchange_cached_once(
        self: &Arc<Self>,
        host: &str,
        qtype: u16,
        resolver: Resolver,
        edns: Option<&EdnsQuery>,
    ) -> Result<cache::Answer, DnsError> {
        let host_name = if host == "." { host } else { host.trim_end_matches('.') };
        let name = lowercase_name(host_name);
        if name.is_empty() {
            return Err(DnsError::InvalidName(host.to_string()));
        }
        let (resolver, cache) = self.caches.select(resolver);
        let (hit, generation) = {
            let network = self.network.borrow();
            if !network.online {
                return Err(DnsError::Offline);
            }
            let (hit, cache) = cache.lookup(&(name.as_ref(), qtype, resolver), true);
            (hit, cache::QueryGeneration { cache, network: network.generation })
        };
        if let Some(hit) = hit {
            if matches!(hit.ttl, cache::AnswerTtl::Stale) {
                let key = (name.into_owned(), qtype, resolver);
                let path = DNS_QUERY_PATH.try_with(Clone::clone).unwrap_or_default();
                if path.len() < 8 && !path.contains(&key) {
                    if let Some(workers) = self.workers.upgrade() {
                        workers.subscribe(&key, generation, self.clone(), path, edns);
                    }
                }
            }
            return Ok(hit);
        }
        let key = (name.into_owned(), qtype, resolver);
        let path = DNS_QUERY_PATH.try_with(Clone::clone).unwrap_or_default();
        if path.contains(&key) || path.len() >= 8 {
            return Err(DnsError::Query {
                name: key.0,
                reason: "recursive DNS upstream route".into(),
            });
        }
        // Bootstrap lookups can share a flight across unrelated top-level
        // questions. A bootstrap transport routed through a named proxy may
        // require DNS itself. Keep its nested misses inline to avoid cycles.
        let share_bootstrap = resolver == Resolver::Bootstrap
            && !path.iter().any(|entry| entry.2 == Resolver::Bootstrap);
        if path.is_empty() || share_bootstrap {
            let waiting = self.workers.upgrade().map(|workers| {
                workers.subscribe(&key, generation, self.clone(), path.clone(), edns)
            });
            match waiting {
                Some(Some(mut waiting)) => {
                    let ready = waiting.wait_for(Option::is_some).await.map_err(|_| {
                        DnsError::Query {
                            name: key.0.clone(),
                            reason: "DNS resolver stopped".into(),
                        }
                    })?;
                    if self.network.borrow().generation != generation.network {
                        return Err(DnsError::NetworkChanged);
                    }
                    return ready.as_ref().unwrap().clone();
                }
                Some(None) if path.is_empty() => {
                    return Err(DnsError::Query {
                        name: key.0,
                        reason: "DNS resolver is at capacity".into(),
                    });
                }
                // A nested bootstrap query can run inline because the
                // admitted parent needs its result to free a flight slot.
                _ => {}
            }
        }
        self.resolve_once(&key, generation, path, edns).await
    }

    async fn resolve_upstream_addr(self: &Arc<Self>, host: &str, port: u16) -> io::Result<SocketAddr> {
        let addrs = self.resolve_upstream_addrs(host, port).await?;
        Ok(addrs.select_one())
    }

    async fn resolve_upstream_addrs(self: &Arc<Self>, host: &str, port: u16) -> io::Result<UpstreamAddrs> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(UpstreamAddrs::One(SocketAddr::new(ip.to_canonical(), port)));
        }
        let ips = match self.hosts.search(host, false) {
            Some((HostValue::Ips(ips), true)) => ips,
            _ => self.bootstrap_ips(host).await,
        };
        let mut addrs: Vec<_> = ips.into_iter().map(|ip| SocketAddr::new(ip.to_canonical(), port)).collect();
        match addrs.as_slice() {
            [] => Err(io::Error::new(io::ErrorKind::AddrNotAvailable, format!("default-nameserver returned no address for {host}"))),
            [addr] => Ok(UpstreamAddrs::One(*addr)),
            _ => {
                crate::outbound::order_addresses(&mut addrs, IpVersion::Dual);
                Ok(UpstreamAddrs::Multiple(addrs.into()))
            }
        }
    }

    async fn bootstrap_ips(self: &Arc<Self>, host: &str) -> Vec<IpAddr> {
        let ipv4 = self.bootstrap_family(host, TYPE_A);
        if !self.dial.ipv6.enabled() {
            return ipv4.await;
        }
        join_address_families(ipv4, self.bootstrap_family(host, TYPE_AAAA), self.ipv6_timeout).await
    }

    fn bootstrap_family<'a>(self: &'a Arc<Self>, host: &'a str, qtype: u16) -> BoxFuture<'a, Vec<IpAddr>> {
        Box::pin(async move {
            match self.exchange_cached(host, qtype, Resolver::Bootstrap, None).await {
                Ok(answer) if answer.message.rcode == 0 => answer.message.ips().into_iter()
                    .filter(|ip| ip.is_ipv4() == (qtype == TYPE_A)).collect(),
                _ => Vec::new(),
            }
        })
    }

    async fn resolve_once(
        self: &Arc<Self>,
        key: &cache::Key,
        generation: cache::QueryGeneration,
        mut path: Vec<cache::Key>,
        edns: Option<&EdnsQuery>,
    ) -> Result<cache::Answer, DnsError> {
        // A preceding flight may have populated the cache between the first
        // lookup and registration of this worker.
        let (_, cache) = self.caches.select(key.2);
        let mut path_changes = self.network.subscribe();
        {
            let network = path_changes.borrow_and_update();
            if network.generation != generation.network {
                return Err(DnsError::NetworkChanged);
            }
            if let (Some(hit), _) = cache.lookup(key, false) {
                return Ok(hit);
            }
        }
        let (name, qtype, resolver) = key;
        let servers = match resolver {
            Resolver::Bootstrap => Some(self.default.as_ref()),
            Resolver::Direct if !self.direct.is_empty() => {
                let policy = self
                    .direct_follow_policy
                    .then(|| self.policy_for(&self.policies, name))
                    .flatten();
                Some(policy.unwrap_or(&self.direct))
            }
            Resolver::Proxy => self.policy_for(&self.proxy_policies, name).or_else(|| {
                (!self.proxy_server.is_empty()).then_some(self.proxy_server.as_slice())
            }),
            _ => None,
        };
        path.push(key.clone());
        let attempt = DNS_QUERY_PATH.scope(path, async {
            match servers {
                Some(servers) => self.query_servers(servers, name, *qtype, edns).await,
                None => self.exchange_uncached(name, *qtype, edns).await,
            }
        });
        let (mut message, cacheable) = tokio::select! {
            biased;
            _ = path_changes.changed() => return Err(DnsError::NetworkChanged),
            result = tokio::time::timeout(DNS_TIMEOUT, attempt) => {
                result.map_err(|_| DnsError::Timeout(name.clone(), DNS_TIMEOUT))??
            }
        };
        message.id = 0;
        message.question = Some(Question {
            name: name.clone(),
            qtype: *qtype,
        });
        let message = Arc::new(message);
        let network = self.network.borrow();
        if network.generation != generation.network {
            return Err(DnsError::NetworkChanged);
        }
        if cacheable || matches!(*qtype, TYPE_A | TYPE_AAAA | TYPE_CNAME) {
            cache.put(key.clone(), generation.cache, message.clone());
        }
        Ok(cache::Answer { message, ttl: cache::AnswerTtl::Original })
    }

    /// Pinned resolver order: policy, IP fallback, then main.
    async fn exchange_uncached(
        self: &Arc<Self>, name: &str, qtype: u16, edns: Option<&EdnsQuery>,
    ) -> Result<(Message, bool), DnsError> {
        let is_ip_request = matches!(qtype, TYPE_A | TYPE_AAAA | TYPE_CNAME);
        if let Some(servers) = self.policy_for(&self.policies, name) {
            self.query_servers(servers, name, qtype, edns).await
        } else if is_ip_request && !self.fallback.is_empty() {
            self.ip_exchange(name, qtype, edns).await
        } else {
            self.query_servers(&self.main, name, qtype, edns).await
        }
    }

    fn policy_for<'a>(&self, groups: &'a [PolicyGroup], host: &str) -> Option<&'a [NameServer]> {
        groups.iter().find_map(|group| group.match_servers(host, &self.domain_rules))
    }

    /// A domain filter sends the query directly to the fallback. Otherwise
    /// prefer a usable main answer and retain the configured lazy/eager order.
    /// During path recovery, a usable fallback can end a stalled main wait.
    async fn ip_exchange(
        self: &Arc<Self>, name: &str, qtype: u16, edns: Option<&EdnsQuery>,
    ) -> Result<(Message, bool), DnsError> {
        let only_fallback = self.fallback_domain.iter().any(|filter| filter.matches(name, &self.domain_rules));
        if only_fallback {
            return self.query_servers(&self.fallback, name, qtype, edns).await;
        }
        let now = tokio::time::Instant::now();
        let grace = self.network.borrow().recovered_at
            .filter(|at| now.saturating_duration_since(*at) < FALLBACK_RECOVERY_WINDOW)
            .map(|_| now + FALLBACK_MAIN_GRACE);
        let usable_main = |result: &Result<(Message, bool), DnsError>| {
            result.as_ref().is_ok_and(|(message, _)| !self.needs_fallback(message))
        };
        let main = self.query_servers(&self.main, name, qtype, edns);
        let fallback = self.query_servers(&self.fallback, name, qtype, edns);
        tokio::pin!(main, fallback);
        if self.fallback_lazy {
            // Keep the fallback unsent until the main returns or spends the
            // recovery grace without an answer.
            let primary = match grace {
                Some(deadline) => tokio::time::timeout_at(deadline, &mut main).await.ok(),
                None => Some((&mut main).await),
            };
            if let Some(result) = primary {
                return if usable_main(&result) { result } else { fallback.await };
            }
        }
        tokio::select! {
            biased;
            primary = &mut main => {
                if usable_main(&primary) { primary } else { fallback.await }
            },
            mut result = &mut fallback => {
                if let (Some(deadline), Ok((message, _))) = (grace, &mut result) {
                    // Keep waiting for the primary after a negative or empty reply.
                    let usable = message.rcode == 0 && !message.truncated()
                        && message.answers.iter().any(|record| {
                            record.class == CLASS_IN && matches!((qtype, &record.data),
                                (TYPE_A, RrData::A(_)) | (TYPE_AAAA, RrData::Aaaa(_))
                                    | (TYPE_CNAME, RrData::Cname(_)))
                        });
                    if usable {
                        return match tokio::time::timeout_at(deadline, &mut main).await {
                            Ok(primary) if usable_main(&primary) => primary,
                            Ok(_) => result,
                            Err(_) => {
                                // The main may recover before the upstream TTL expires.
                                for record in message.answers.iter_mut()
                                    .chain(&mut message.authority)
                                    .chain(&mut message.additional)
                                {
                                    record.ttl = record.ttl.min(FALLBACK_RECOVERY_TTL);
                                }
                                result
                            }
                        };
                    }
                }
                let primary = main.await;
                if usable_main(&primary) { primary } else { result }
            }
        }
    }

    fn needs_fallback(&self, message: &Message) -> bool {
        let ips = message.ips();
        if ips.is_empty() {
            return true;
        }
        ips.iter().any(|ip| self.ip_falls_back(*ip))
    }

    fn ip_falls_back(&self, ip: IpAddr) -> bool {
        if geodata::is_lan(ip) {
            return false;
        }
        if self
            .fallback_cidr
            .iter()
            .any(|cidr| cidr.contains(ip))
        {
            return true;
        }
        self.fallback_geoip
            .as_ref()
            .is_some_and(|matcher| {
                // Mihomo unmaps DNS answer addresses before applying the
                // GEOIP filter, which also exempts IPv4 unspecified and multicast.
                match ip.to_canonical() {
                    IpAddr::V4(ip) if ip.is_unspecified() || ip.is_multicast() => false,
                    canonical if canonical != ip && geodata::is_lan(canonical) => false,
                    canonical => !matcher.matches(canonical),
                }
            })
    }

    /// Pinned `batchExchange`: an unwrapped RCODE server takes priority over
    /// the upstream race. The flag indicates whether the batch allows caching.
    async fn query_servers(
        self: &Arc<Self>,
        servers: &[NameServer],
        name: &str,
        qtype: u16,
        edns: Option<&EdnsQuery>,
    ) -> Result<(Message, bool), DnsError> {
        let id: u16 = rand::random();
        let question = Question {
            name: name.to_string(),
            qtype,
        };
        if let Some(rcode) = servers.iter().find_map(NameServer::immediate_rcode) {
            return Ok((Message::rcode_answer(id, &question, rcode), false));
        }
        if let [server] = servers {
            let message = self.exchange_context().exchange(server, id, &question, edns).await?;
            if message.completes_upstream_race() {
                return Ok((message, true));
            }
            return Err(DnsError::Query {
                name: name.to_string(),
                reason: format!("upstream returned RCODE {}", message.rcode),
            });
        }
        // Poll the upstreams in the current resolver task so they share the
        // question and inherit the same DNS recursion path. Returning drops
        // any remaining attempts as soon as one provides a usable answer.
        let context = self.exchange_context();
        let mut pending: FuturesUnordered<_> = servers
            .iter()
            .map(|server| context.exchange(server, id, &question, edns))
            .collect();
        let mut first_error = None;
        while let Some(result) = pending.next().await {
            match result {
                Ok(message) if message.completes_upstream_race() => return Ok((message, true)),
                Ok(message) => {
                    first_error.get_or_insert_with(|| DnsError::Query {
                        name: name.to_string(),
                        reason: format!("upstream returned RCODE {}", message.rcode),
                    });
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        Err(first_error.unwrap_or_else(|| DnsError::Query {
            name: name.to_string(),
            reason: "all DNS requests failed".to_string(),
        }))
    }

    fn exchange_context(self: &Arc<Self>) -> ExchangeContext {
        ExchangeContext {
            resolver: self.clone(),
            route: self.route.read().ok().and_then(|slot| slot.clone()),
            framed_generation: self.streams.generation(),
            doh_generation: self.doh_sessions.generation(),
        }
    }
}

enum ListenerAnswer {
    Local(Message),
    Resolved(cache::Answer),
}

impl DnsService {
    /// Pinned `withResolver` + `ipv6` gate: an AAAA query while IPv6 is off
    /// gets an empty successful answer.
    async fn exchange_question_via_middleware(
        &self,
        question: &Question,
        edns: Option<&EdnsQuery>,
        mapping_generation: Option<u64>,
    ) -> Result<ListenerAnswer, DnsError> {
        let host = if question.name.is_empty() { "." } else { &question.name };
        if question.qtype == TYPE_AAAA && !self.resolver.ipv6 {
            return Ok(ListenerAnswer::Local(Message::empty_answer(0, question)));
        }
        let answer = self.resolver.exchange_cached_once(host, question.qtype, Resolver::Main, edns).await?;
        if let Some(generation) = mapping_generation {
            let mut enhancer = self.enhancer.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if enhancer.mapping_generation == generation {
                let records = &answer.message.answers;
                let elapsed = answer.ttl.section_elapsed(records);
                for record in records {
                    let ip = match record.data {
                        RrData::A(ip) => IpAddr::V4(ip),
                        RrData::Aaaa(ip) => IpAddr::V6(ip),
                        _ => continue,
                    };
                    if is_global_unicast(ip) {
                        let ttl = cache::effective_ttl(record.ttl, elapsed);
                        enhancer.insert_mapping(ip, host, Duration::from_secs(u64::from(ttl.max(1))));
                    }
                }
            }
        }
        Ok(ListenerAnswer::Resolved(answer))
    }

    pub(crate) async fn query_json(&self, name: &str, qtype: u16) -> Result<serde_json::Value, DnsError> {
        let answer = self.exchange_question(name, qtype).await?;
        Ok(query_json::answer(&answer, name, qtype))
    }

    /// Answer one raw DNS query for the `dns.listen` server (pinned
    /// `newHandler`: hosts → fake-ip → mapping → resolver).
    pub async fn answer_query(&self, raw: &[u8]) -> Vec<u8> {
        self.answer_wire_query(raw, false).await
    }

    pub(crate) async fn answer_udp_query(&self, raw: &[u8]) -> Vec<u8> {
        self.answer_wire_query(raw, true).await
    }

    async fn answer_wire_query(&self, raw: &[u8], udp: bool) -> Vec<u8> {
        let Ok(query) = parse_query(raw) else {
            // Pinned miekg/dns answers FORMERR for an unparsable query.
            return form_error(raw);
        };
        self.answer_parsed_query(query, udp.then_some(DNS_MAX_UDP_MESSAGE)).await
    }

    pub(crate) async fn answer_doh(&self, raw: &[u8]) -> Result<Vec<u8>, String> {
        let query = parse_query(raw)?;
        Ok(self.answer_parsed_query(query, None).await)
    }

    async fn answer_parsed_query(&self, query: ListenerQuery, udp_limit: Option<usize>) -> Vec<u8> {
        let limit = query.reply_limit(udp_limit);
        let Some(q) = query.question else { return form_error_id(query.id) };
        let host = q.name.trim_end_matches('.');
        let mut reply_edns = query.edns.as_ref();

        // hosts (pinned `withHosts`): an IP-valued entry answers directly; a
        // domain-valued entry re-resolves its target and prepends a CNAME.
        // The enhancer guard is taken once and reused: `std::sync::Mutex` is
        // not reentrant, so a second `self.enhancer.lock()` on this thread
        // would deadlock the listener (the pinned handler holds its enhancer
        // while writing the mapping too).
        let mut message: Option<Message> = None;
        let use_hosts = self
            .enhancer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .use_hosts;
        if use_hosts {
            match self.resolver
                .hosts
                .search(host, q.qtype != TYPE_A && q.qtype != TYPE_AAAA)
            {
                Some((value, true)) if matches!(q.qtype, TYPE_A | TYPE_AAAA | TYPE_CNAME) => {
                    let mut answers = Vec::new();
                    let mut enhancer = self
                        .enhancer
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    for ip in value.ips() {
                        match (ip, q.qtype) {
                            (IpAddr::V4(v4), TYPE_A) => answers.push(Record {
                                name: q.name.clone(),
                                rtype: TYPE_A,
                                class: CLASS_IN,
                                ttl: 10,
                                data: RrData::A(*v4),
                            }),
                            (IpAddr::V6(v6), TYPE_AAAA) => answers.push(Record {
                                name: q.name.clone(),
                                rtype: TYPE_AAAA,
                                class: CLASS_IN,
                                ttl: 10,
                                data: RrData::Aaaa(*v6),
                            }),
                            _ => {}
                        }
                        // Pinned `withHosts`: `SetWithExpire(..., now+10s)`.
                        if enhancer.mapping_enabled() {
                            enhancer.insert_mapping(*ip, host, Duration::from_secs(10));
                        }
                    }
                    if q.qtype == TYPE_CNAME {
                        if let Some(domain) = value.domain() {
                            answers.push(Record {
                                name: q.name.clone(),
                                rtype: TYPE_CNAME,
                                class: CLASS_IN,
                                ttl: 10,
                                data: RrData::Cname(domain.to_string()),
                            });
                        }
                    }
                    drop(enhancer);
                    message = Some(Message { answers, ..Message::empty_answer(query.id, &q) });
                }
                Some((HostValue::Domain(domain), false)) => {
                    // Pinned `withHosts` replaces `Question[0].Name` with the
                    // hosts target, resolves it through the remaining
                    // middleware and prepends a CNAME (TTL 10) for the name
                    // that was asked, so the answer is not delegated upstream.
                    let target = Question {
                        name: domain.clone(),
                        qtype: q.qtype,
                    };
                    message = Some(match self.resolve_question_pipeline(&target, query.edns.as_ref()).await {
                        Ok(answer) => {
                            let mut resolved = match answer {
                                ListenerAnswer::Local(message) => message,
                                ListenerAnswer::Resolved(answer) => answer.into_message(),
                            };
                            // The RCODE of an actual response, including a
                            // synthetic SERVFAIL, is separate from an exchange
                            // error, which returns no CNAME.
                            resolved.answers.insert(0, Record {
                                name: q.name.clone(),
                                rtype: TYPE_CNAME,
                                class: CLASS_IN,
                                ttl: 10,
                                data: RrData::Cname(domain),
                            });
                            resolved
                        }
                        Err(_) => {
                            reply_edns = None;
                            Message::rcode_answer(query.id, &q, 2)
                        }
                    });
                }
                _ => {}
            }
        }
        let answer = match message {
            Some(message) => ListenerAnswer::Local(message),
            None => self.resolve_question_pipeline(&q, query.edns.as_ref()).await
                .unwrap_or_else(|_| {
                    reply_edns = None;
                    ListenerAnswer::Local(Message::rcode_answer(query.id, &q, 2))
                }),
        };
        let (message, ttl) = match &answer {
            ListenerAnswer::Local(message) => (message, cache::AnswerTtl::Original),
            ListenerAnswer::Resolved(answer) => (answer.message.as_ref(), answer.ttl),
        };
        encode_message_with_ttl(message, &q, query.id, query.flags, limit, ttl, reply_edns)
    }

    /// Pinned `withFakeIP` + `withMapping` + `withResolver`: the middleware
    /// after `withHosts`. It never consults hosts, so a domain replacement
    /// does not recurse into another replacement.
    async fn resolve_question_pipeline(
        &self, q: &Question, edns: Option<&EdnsQuery>,
    ) -> Result<ListenerAnswer, DnsError> {
        // Retry the middleware too, so successful fresh answers use its new
        // mapping generation and a concurrent manual flush still fences them.
        retry_after_network_change(&q.name, || self.resolve_question_pipeline_once(q, edns)).await
    }

    async fn resolve_question_pipeline_once(
        &self, q: &Question, edns: Option<&EdnsQuery>,
    ) -> Result<ListenerAnswer, DnsError> {
        let host = lowercase_name(q.name.trim_end_matches('.'));
        let mut message: Option<Message> = None;
        let mapping_generation = {
            let mut enhancer = self
                .enhancer
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if enhancer.fake_enabled() && !enhancer.should_skip(&host) {
                match q.qtype {
                    TYPE_A | TYPE_AAAA => {
                        message = Some(enhancer.issue_fake_ip(&host, q).unwrap_or_else(|error| {
                            tracing::warn!(%error, "could not record the Fake-IP lease");
                            Message::rcode_answer(0, q, 2)
                        }));
                    }
                    TYPE_HTTPS | TYPE_SVCB => {
                        message = Some(Message::empty_answer(0, q))
                    }
                    _ => {}
                }
            }
            (enhancer.mapping_enabled() && matches!(q.qtype, TYPE_A | TYPE_AAAA | TYPE_CNAME))
                .then_some(enhancer.mapping_generation)
        };
        match message {
            Some(message) => Ok(ListenerAnswer::Local(message)),
            None => self.exchange_question_via_middleware(q, edns, mapping_generation).await,
        }
    }

    /// `servers` for a policy key; exposed for diagnostics/tests.
    pub fn policy_servers_for(&self, host: &str) -> Vec<String> {
        self.resolver.policy_for(&self.resolver.policies, host)
            .map(|servers| servers.iter().map(NameServer::address).collect())
            .unwrap_or_default()
    }
}

pub(crate) fn tailnet_query(name: &str, v6: bool) -> io::Result<Vec<u8>> {
    validate_domain(name).map_err(io::Error::other)?;
    let question = Question {
        name: name.to_owned(),
        qtype: if v6 { TYPE_AAAA } else { TYPE_A },
    };
    Ok(build_query(rand::random(), &question, 0))
}

pub(crate) fn tailnet_question(raw: &[u8]) -> io::Result<Question> {
    parse_query(raw)
        .map_err(io::Error::other)?
        .question
        .ok_or_else(|| io::Error::other("missing DNS question"))
}

pub(crate) fn tailnet_answer(raw: &[u8], q: &Question, ip: Option<IpAddr>) -> Vec<u8> {
    let id = wire_query_id(raw);
    let response = ip.map_or_else(
        || Message::empty_answer(id, q),
        |ip| fake_answer(id, q, ip, 30),
    );
    encode_message(
        &response,
        q,
        u16::from_be_bytes([raw[2], raw[3]]),
        DNS_MAX_MESSAGE,
    )
}

pub(crate) fn tailnet_ips(query: &[u8], reply: &[u8]) -> io::Result<Vec<IpAddr>> {
    let message = parse_message(reply).map_err(io::Error::other)?;
    if message.id != wire_query_id(query) || message.question != Some(tailnet_question(query)?) {
        return Err(io::Error::other("mismatched Tailscale DNS response"));
    }
    Ok(message.ips())
}

fn fake_answer(id: u16, question: &Question, ip: IpAddr, ttl: u32) -> Message {
    let data = match ip {
        IpAddr::V4(ip) => RrData::A(ip),
        IpAddr::V6(ip) => RrData::Aaaa(ip),
    };
    Message {
        answers: vec![Record {
            name: question.name.clone(),
            rtype: if ip.is_ipv4() { TYPE_A } else { TYPE_AAAA },
            class: CLASS_IN,
            ttl,
            data,
        }],
        ..Message::empty_answer(id, question)
    }
}

fn is_global_unicast(ip: IpAddr) -> bool {
    match ip {
        // Go's `IsGlobalUnicast` (pinned `withMapping`) counts private and
        // unique-local addresses as global unicast; only these are excluded.
        IpAddr::V4(ip) => !(ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_link_local()
            || ip.is_broadcast()),
        IpAddr::V6(ip) => {
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unicast_link_local())
        }
    }
}

fn build_policies(
    policies: &[NameServerPolicy],
    providers: &Arc<crate::provider::RuleProviders>,
    location: &str,
) -> Result<Vec<PolicyGroup>, ConfigError> {
    let mut groups: Vec<PolicyGroup> = Vec::new();
    let mut trie: Option<DomainTrie<Vec<NameServer>>> = None;
    let flush = |trie: &mut Option<DomainTrie<Vec<NameServer>>>, groups: &mut Vec<PolicyGroup>| {
        if let Some(trie) = trie.take() {
            groups.push(PolicyGroup {
                matcher: PolicyMatcher::Trie(trie),
                servers: Vec::new(),
            });
        }
    };
    for (index, policy) in policies.iter().enumerate() {
        let reference = match policy.key.split_once(':') {
            Some((kind, key)) if kind.eq_ignore_ascii_case("geosite") => {
                Some(DomainFilter::GeoSite { index, key: key.to_string() })
            }
            Some((kind, name)) if kind.eq_ignore_ascii_case("rule-set") => {
                Some(DomainFilter::RuleSet { index, name: name.to_string() })
            }
            _ => None,
        };
        if let Some(reference) = reference {
            flush(&mut trie, &mut groups);
            groups.push(PolicyGroup {
                matcher: PolicyMatcher::Domain(reference.compile(location, providers)?),
                servers: policy.servers.clone(),
            });
        } else {
            let domain = policy.key.trim();
            trie.get_or_insert_with(DomainTrie::default)
                .insert(domain, policy.servers.clone())
                .map_err(|e| ConfigError::InvalidValue(format!("{location}: '{}': {e}", policy.key)))?;
        }
    }
    flush(&mut trie, &mut groups);
    Ok(groups)
}

struct ListenerQuery {
    id: u16,
    flags: u16,
    question: Option<Question>,
    edns: Option<EdnsQuery>,
}

impl ListenerQuery {
    fn reply_limit(&self, udp: Option<usize>) -> usize {
        udp.map_or(DNS_MAX_MESSAGE, |max| {
            self.edns.as_ref().map_or(512, |edns| usize::from(edns.udp_size).clamp(512, max))
        })
    }
}

#[derive(Clone)]
struct EdnsQuery {
    udp_size: u16,
    flags: u32,
    options: Arc<[u8]>,
    subnet: Option<std::ops::Range<usize>>,
}

impl EdnsQuery {
    fn from_wire(udp_size: u16, flags: u32, options: Arc<[u8]>) -> Result<Self, String> {
        let mut remaining: &[u8] = &options;
        let mut subnet = None;
        while !remaining.is_empty() {
            let start = options.len() - remaining.len();
            let [code_hi, code_lo, len_hi, len_lo, data @ ..] = remaining else {
                return Err("truncated EDNS option".into());
            };
            let length = u16::from_be_bytes([*len_hi, *len_lo]) as usize;
            let Some((value, next)) = data.split_at_checked(length) else {
                return Err("truncated EDNS option data".into());
            };
            if u16::from_be_bytes([*code_hi, *code_lo]) == 8 {
                match value {
                    [0, 0, 0, _, ..] => {}
                    [0, 1, source, scope, ..] if *source <= 32 && *scope <= 32 => {}
                    [0, 2, source, scope, ..] if *source <= 128 && *scope <= 128 => {}
                    _ => return Err("invalid EDNS Client Subnet".into()),
                }
                subnet.get_or_insert(start..options.len() - next.len());
            }
            remaining = next;
        }
        Ok(Self { udp_size, flags, options, subnet })
    }
}

fn write_opt(out: &mut Vec<u8>, udp_size: u16, flags: u32, options: &[&[u8]]) {
    let length = options.iter().map(|option| option.len()).sum::<usize>() as u16;
    out.extend_from_slice(&[0, 0, 41]);
    out.extend_from_slice(&udp_size.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    for option in options {
        out.extend_from_slice(option);
    }
}

/// The first request that misses the question cache supplies the OPT for
/// that exchange. An upstream's ECS policy only changes its own copy.
fn build_upstream_query(
    id: u16, question: &Question, edns: Option<&EdnsQuery>, server: &NameServer,
) -> Result<Vec<u8>, String> {
    let subnet = edns.and_then(|edns| edns.subnet.as_ref());
    let mut configured = server.param("ecs")
        .filter(|_| subnet.is_none() || server.param("ecs-override") == Some("true"))
        .map(ecs_option)
        .transpose()?;
    let Some(edns) = edns else {
        let Some(option) = configured.as_deref() else { return Ok(build_query(id, question, 0)) };
        let mut query = build_query(id, question, 11 + option.len());
        query[11] = 1;
        // Mihomo's ECS wrapper creates an OPT without an advertised size.
        write_opt(&mut query, 0, 0, &[option]);
        return Ok(query);
    };
    let options = edns.options.as_ref();
    let pieces = match (configured.as_mut(), subnet) {
        (Some(replacement), Some(range)) => {
            replacement[7] = options[range.start + 7]; // Keep Source Scope.
            [&options[..range.start], replacement.as_slice(), &options[range.end..]]
        }
        (Some(option), None) => [options, option.as_slice(), &[]],
        (None, _) => [options, &[], &[]],
    };
    let extra = 11 + pieces.iter().map(|option| option.len()).sum::<usize>();
    let mut query = build_query(id, question, extra);
    if query.len() + extra > DNS_MAX_MESSAGE {
        return Err("DNS query with EDNS exceeds the wire size limit".into());
    }
    query[11] = 1;
    write_opt(&mut query, edns.udp_size, edns.flags, &pieces);
    Ok(query)
}

fn parse_query(raw: &[u8]) -> Result<ListenerQuery, String> {
    if raw.len() < 12 {
        return Err("DNS query is shorter than its header".to_string());
    }
    let id = u16::from_be_bytes([raw[0], raw[1]]);
    let flags = u16::from_be_bytes([raw[2], raw[3]]);
    if flags & 0x8000 != 0 {
        return Err("not a query".to_string());
    }
    let qdcount = u16::from_be_bytes([raw[4], raw[5]]) as usize;
    let mut offset = 12;
    let mut question = None;
    for index in 0..qdcount {
        let name = read_name(raw, &mut offset)?;
        if offset + 4 > raw.len() {
            return Err("DNS query is truncated".to_string());
        }
        let qtype = u16::from_be_bytes([raw[offset], raw[offset + 1]]);
        offset += 4;
        if index == 0 {
            question = Some(Question { name, qtype });
        }
    }
    let answers = usize::from(u16::from_be_bytes([raw[6], raw[7]]));
    let authority = usize::from(u16::from_be_bytes([raw[8], raw[9]]));
    let additional = usize::from(u16::from_be_bytes([raw[10], raw[11]]));
    let mut edns = None;
    for index in 0..answers + authority + additional {
        let record = parse_record(raw, &mut offset)?;
        if index >= answers + authority && record.rtype == 41 {
            if let RrData::Other(options) = record.data {
                edns = Some(EdnsQuery::from_wire(record.class, record.ttl, options)?);
            }
        }
    }
    Ok(ListenerQuery {
        id,
        flags,
        question,
        edns,
    })
}

fn form_error(raw: &[u8]) -> Vec<u8> {
    form_error_id(wire_query_id(raw))
}

fn wire_query_id(raw: &[u8]) -> u16 {
    raw.first_chunk().copied().map_or(0, u16::from_be_bytes)
}

fn form_error_id(id: u16) -> Vec<u8> {
    let question = Question {
        name: ".".to_string(),
        qtype: TYPE_A,
    };
    let mut message = Message::empty_answer(id, &question);
    message.rcode = 1;
    encode_message(&message, &question, 0, DNS_MAX_MESSAGE)
}

// ---------------------------------------------------------------------------
// Upstream exchanges (UDP/TCP/DoT/DoH)
// ---------------------------------------------------------------------------

tokio::task_local! {
    static DNS_QUERY_PATH: Vec<crate::dns::cache::Key>;
}

// Literal upstreams and single-answer bootstrap lookups need no shared list
// allocation. Pools retain the complete list for a multi-address TCP peer.
#[derive(Clone, PartialEq, Eq)]
enum UpstreamAddrs {
    One(SocketAddr),
    Multiple(Arc<[SocketAddr]>),
}

impl UpstreamAddrs {
    // Mihomo ResolveIPWithResolver picks one address in the preferred family
    // when a packet route, rule or L3 adapter needs numeric metadata.
    fn select_one(&self) -> SocketAddr {
        match self {
            Self::One(addr) => *addr,
            Self::Multiple(addrs) => {
                let v4 = addrs.partition_point(SocketAddr::is_ipv4);
                let family = if v4 == 0 { addrs } else { &addrs[..v4] };
                *family.choose(&mut rand::thread_rng()).expect("nonempty upstream address family")
            }
        }
    }
}

enum StreamTarget<'a> {
    NamedProxy(&'a str),
    Interface(&'a str, UpstreamAddrs),
    Rules(SocketAddr),
    Direct(UpstreamAddrs),
}

type DoqSlot = Arc<tokio::sync::Mutex<Option<Arc<DoqSession>>>>;

struct DoqSession {
    connection: quinn::Connection,
    _endpoint: quinn::Endpoint,
}

impl Drop for DoqSession {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"DNS session released");
    }
}

#[derive(Clone)]
struct ExchangeContext {
    resolver: Arc<ResolverState>,
    route: Option<Arc<dyn DnsRoute>>,
    // Capture before resolving the upstream address, including UDP queries
    // that may fall back to TCP after receiving a truncated response.
    framed_generation: u64,
    doh_generation: u64,
}

impl ExchangeContext {
    async fn exchange(
        &self,
        server: &NameServer,
        id: u16,
        question: &Question,
        edns: Option<&EdnsQuery>,
    ) -> Result<Message, DnsError> {
        let Question { name, qtype } = question;
        let qtype = *qtype;
        if server.disabled_types().contains(&qtype) {
            return Ok(Message::empty_answer(0, question));
        }
        if let NameServerNet::Rcode(rcode) = server.net {
            return Ok(Message::rcode_answer(0, question, rcode));
        }
        let query = build_upstream_query(id, question, edns, server)
            .map_err(|reason| DnsError::Query { name: name.clone(), reason })?;
        let exchange = crate::outbound::with_egress(
            self.resolver.dial.egress.clone(), self.exchange_once(server, &query),
        );
        let result = tokio::time::timeout(DNS_TIMEOUT, exchange).await;
        let mut message = match result {
            Err(_) => {
                return Err(DnsError::Timeout(
                    name.to_string(),
                    DNS_TIMEOUT,
                ))
            }
            Ok(Err(reason)) => {
                return Err(DnsError::Query {
                    name: name.to_string(),
                    reason,
                })
            }
            Ok(Ok(message)) => message,
        };
        if message
            .question
            .as_ref()
            .is_some_and(|question| question.qtype != qtype)
        {
            return Err(DnsError::Query {
                name: name.to_string(),
                reason: "response question does not match".to_string(),
            });
        }
        message.question = Some(question.clone());
        Ok(message)
    }

    fn exchange_once<'a>(&'a self, server: &'a NameServer, raw: &'a [u8]) -> BoxFuture<'a, Result<Message, String>> {
        Box::pin(async move {
            let reply = match server.net {
                NameServerNet::Tailscale => self.route.as_ref().ok_or("Tailscale DNS route unavailable")?
                    .tailscale(&server.host, raw).await.map_err(|e| e.to_string()),
                NameServerNet::System => return self.exchange_system(raw).await,
                NameServerNet::Dhcp => {
                    let endpoints = self.resolver.dhcp_uplinks.servers(&server.host).await?;
                    return self.exchange_local_resolvers(&endpoints, Some(&server.host), raw).await
                        .ok_or_else(|| format!("no DHCP DNS resolver on {} responded", server.host));
                }
                NameServerNet::Rcode(_) => unreachable!("virtual RCODE uses a separate exchange"),
                NameServerNet::Tcp | NameServerNet::Tls => {
                    let target = self.stream_target(server).await?;
                    self.exchange_framed(server, &target, raw, server.net == NameServerNet::Tls).await
                }
                NameServerNet::Udp => {
                    self.exchange_udp(server, self.resolve_server(server).await?, raw).await
                }
                NameServerNet::Quic => self.exchange_doq(server, raw).await,
                NameServerNet::Https => {
                    self.exchange_doh(server, &self.stream_target(server).await?, raw).await
                }
            }?;
            parse_message(&reply)
        })
    }

    async fn resolve_server(&self, server: &NameServer) -> Result<SocketAddr, String> {
        self.resolver.resolve_upstream_addr(&server.host, server.port).await
            .map_err(|error| format!("resolve upstream {}: {error}", server.address()))
    }

    async fn resolve_server_addrs(&self, server: &NameServer) -> Result<UpstreamAddrs, String> {
        self.resolver.resolve_upstream_addrs(&server.host, server.port).await
            .map_err(|error| format!("resolve upstream {}: {error}", server.address()))
    }

    fn interface_for<'a>(&self, server: &'a NameServer) -> Option<&'a str> {
        server.named_route().filter(|name| !self.route.as_ref().is_some_and(|route| route.has_named_proxy(name)))
    }

    fn uses_packet_dialer(&self, server: &NameServer) -> bool {
        self.interface_for(server).is_some() || (server.proxy.is_none() && !server.routed_by_rules())
    }

    async fn stream_target<'a>(&self, server: &'a NameServer) -> Result<StreamTarget<'a>, String> {
        if let Some(name) = self.interface_for(server) {
            return Ok(StreamTarget::Interface(name, self.resolve_server_addrs(server).await?));
        }
        match server.named_route() {
            Some(name) => Ok(StreamTarget::NamedProxy(name)),
            None if server.routed_by_rules() => self.resolve_server(server).await.map(StreamTarget::Rules),
            None => Ok(StreamTarget::Direct(self.resolve_server_addrs(server).await?)),
        }
    }

    async fn exchange_system(&self, raw: &[u8]) -> Result<Message, String> {
        #[cfg(target_os = "android")]
        if let Some(result) = system::android::exchange(raw).await {
            return parse_message(&result?);
        }
        let servers = self.resolver.system_uplinks.servers(self.resolver.listen).await;
        self.exchange_local_resolvers(&servers, None, raw).await
            .ok_or_else(|| "no usable system DNS resolver responded".to_string())
    }

    async fn exchange_local_resolvers(
        &self,
        servers: &[SocketAddr],
        interface: Option<&str>,
        raw: &[u8],
    ) -> Option<Message> {
        let servers = servers.iter().copied().filter(|addr| {
            Some(*addr) != self.resolver.listen
                && !self.resolver.fake_ranges.iter().flatten().any(|range| range.contains(addr.ip()))
        });
        query_local_resolvers(servers, interface, raw).await
    }

    async fn stream_for(
        &self,
        server: &NameServer,
        target: &StreamTarget<'_>,
    ) -> Result<RouteStreamBox, String> {
        let (addrs, options) = match target {
            StreamTarget::NamedProxy(name) => {
                let route = self.route.as_ref().ok_or("DNS named proxy route is unavailable")?;
                return route.connect_named(name, &server.host, server.port).await
                    .map_err(|error| format!("route upstream via {name}: {error}"));
            }
            StreamTarget::Rules(addr) => {
                let route = self.route.as_ref().ok_or("respect-rules has no rule route")?;
                return route.connect_resolved(&server.host, *addr).await
                    .map_err(|error| format!("route upstream: {error}"));
            }
            StreamTarget::Direct(addrs) => (addrs, Default::default()),
            StreamTarget::Interface(name, addrs) => (addrs, interface_options(name)),
        };
        let dial = &self.resolver.dial;
        let stream = crate::outbound::with_tcp_keepalive(dial.tcp_keepalive, async {
            match addrs {
                UpstreamAddrs::One(addr) => crate::outbound::connect_resolved(*addr, &options).await,
                UpstreamAddrs::Multiple(addrs) => crate::outbound::connect_bound_candidates(addrs.to_vec(), &options).await.map_err(io::Error::other),
            }
        }).await.map_err(|error| format!("connect {}: {error}", server.address()))?;
        let _ = stream.set_nodelay(true);
        Ok(Box::new(stream))
    }

    async fn packet_route(&self, server: &NameServer, host: &str, addr: SocketAddr) -> Result<DnsPacketRoute, String> {
        if let Some(name) = self.interface_for(server) {
            return Ok(DnsPacketRoute::Interface(name.to_owned()));
        }
        if !server.routed_by_rules() && server.named_route().is_none() {
            return Ok(DnsPacketRoute::Direct);
        }
        let route = self.route.as_ref().ok_or("DNS upstream packet route is unavailable")?;
        route.packet_route(host, addr, server.named_route()).await
            .map_err(|error| format!("route DNS packets to {addr}: {error}"))
    }

    async fn exchange_udp(
        &self,
        server: &NameServer,
        addr: SocketAddr,
        raw: &[u8],
    ) -> Result<Vec<u8>, String> {
        let route = self.packet_route(server, &server.host, addr).await?;
        let addr = if self.uses_packet_dialer(server) { crate::outbound::convert_ip4p(addr) } else { addr };
        let mut socket = route.connect_udp(addr, &self.resolver.tls).await?;
        socket.send(raw).await.map_err(|e| format!("send UDP: {e}"))?;
        // Some relays read their framing into the caller's buffer before
        // stripping it. Leave room for a full datagram on encapsulated paths.
        let size = if matches!(route, DnsPacketRoute::Direct | DnsPacketRoute::Interface(_)) { 4096 } else { crate::outbound::udp::MAX_DATAGRAM };
        let mut buf = vec![0u8; size];
        loop {
            let read = socket.recv(&mut buf).await.map_err(|e| format!("receive UDP: {e}"))?;
            let response = &buf[..read];
            if response.get(..2) != raw.get(..2) {
                continue;
            }
            if response.get(2).is_some_and(|flags| flags & 0x02 != 0) {
                // Validate a truncated response before retrying over TCP.
                // The caller decodes complete responses after the exchange.
                parse_message(response)?;
                drop(socket);
                let target = self.stream_target(server).await?;
                return self.exchange_framed(server, &target, raw, false).await;
            }
            buf.truncate(read);
            return Ok(buf);
        }
    }

    async fn exchange_framed(
        &self,
        server: &NameServer,
        target: &StreamTarget<'_>,
        raw: &[u8],
        tls: bool,
    ) -> Result<Vec<u8>, String> {
        let key = StreamKey::for_server(server, target, tls);
        let pool = &self.resolver.streams;
        if let Some(mut stream) = key.as_ref().and_then(|key| pool.take(self.framed_generation, key)) {
            // A peer may have closed a previously idle connection.
            if let Ok(response) = framed_round_trip(&mut stream, raw).await {
                if let Some(key) = key {
                    pool.put(self.framed_generation, key, stream);
                }
                return Ok(response);
            }
        }
        let mut stream = self.stream_for(server, target).await?;
        if tls {
            stream = self.wrap_dns_tls(stream, server).await?;
        }
        let response = framed_round_trip(&mut stream, raw).await?;
        if let Some(key) = key {
            pool.put(self.framed_generation, key, stream);
        }
        Ok(response)
    }

    async fn wrap_dns_tls(
        &self,
        stream: RouteStreamBox,
        server: &NameServer,
    ) -> Result<RouteStreamBox, String> {
        let settings = server.tls_settings();
        let stream = crate::outbound::tls::wrap_stream(
            WrapStream(stream),
            &server.host,
            &settings,
            &self.resolver.tls,
        )
        .await
        .map_err(|e| format!("TLS to {}: {e}", server.address()))?;
        Ok(Box::new(stream))
    }

    async fn connect_quic(
        &self,
        server: &NameServer,
        addr: SocketAddr,
        alpn: &str,
    ) -> Result<(quinn::Connection, quinn::Endpoint), String> {
        use crate::outbound::quic;
        let settings = server.tls_settings();
        let mut options = quic::QuicOptions::new(vec![alpn.to_string()]);
        options.convert_ip4p = self.uses_packet_dialer(server);
        // Mihomo probes the configured name first. The QUIC socket is routed
        // separately using the numeric remote address returned by that probe.
        if server.routed_by_rules() || server.named_route().is_some() {
            let probe = self.packet_route(server, &server.host, addr).await?;
            // The pinned Reject adapter opens a no-op association. The probe
            // never writes any data, even when the selected adapter is Reject.
            if !matches!(probe, DnsPacketRoute::Reject) {
                drop(probe.connect_udp(addr, &self.resolver.tls).await?);
            }
        }
        let route = self.packet_route(server, &addr.ip().to_string(), addr).await?;
        let hops = route.hops();
        route.dial(quic::connect_via(
            &server.host, &addr.ip().to_string(), addr.port(),
            &settings, &self.resolver.tls, &options, DNS_TIMEOUT, &hops,
        )).await
        .map_err(|e| format!("DNS QUIC handshake ({alpn} {addr}, server {}): {e}", server.host))
    }

    async fn connect_quic_candidates(
        &self,
        server: &NameServer,
        addrs: &UpstreamAddrs,
        alpn: &str,
    ) -> Result<(quinn::Connection, quinn::Endpoint), String> {
        let first = addrs.select_one();
        let UpstreamAddrs::Multiple(addrs) = addrs else {
            return self.connect_quic(server, first, alpn).await;
        };
        // Rule and proxy routes select a numeric destination before dialing.
        // Trying another address could select a different policy or tunnel.
        if server.routed_by_rules()
            || (server.named_route().is_some() && self.interface_for(server).is_none())
        {
            return self.connect_quic(server, first, alpn).await;
        }

        let v4_count = addrs.partition_point(SocketAddr::is_ipv4);
        let (v4, v6) = addrs.split_at(v4_count);
        let (mut next, mut alternate) = if first.is_ipv4() {
            (v6.iter(), v4.iter())
        } else {
            (v4.iter(), v6.iter())
        };
        let mut remaining = std::iter::from_fn(move || {
            let addr = next.next().or_else(|| alternate.next());
            std::mem::swap(&mut next, &mut alternate);
            addr.copied()
        })
        .filter(|addr| *addr != first)
        .peekable();
        let mut handshakes = FuturesUnordered::new();
        handshakes.push(self.connect_quic(server, first, alpn));
        let grace = tokio::time::sleep(QUIC_ADDRESS_GRACE);
        tokio::pin!(grace);
        loop {
            // Only handshake setup participates. Dropping the other futures
            // releases their sockets. The caller sends one DNS request.
            let addr = tokio::select! {
                biased;
                outcome = handshakes.next() => match outcome.expect("one pending handshake") {
                    Ok(connection) => return Ok(connection),
                    Err(error) => match remaining.next() {
                        Some(addr) => addr,
                        None if handshakes.is_empty() => return Err(error),
                        None => continue,
                    },
                },
                _ = &mut grace, if handshakes.len() < MAX_QUIC_HANDSHAKES && remaining.peek().is_some() => {
                    remaining.next().expect("a remaining upstream address")
                }
            };
            handshakes.push(self.connect_quic(server, addr, alpn));
            grace.as_mut().reset(tokio::time::Instant::now() + QUIC_ADDRESS_GRACE);
        }
    }

    async fn exchange_doq(
        &self,
        server: &NameServer,
        raw: &[u8],
    ) -> Result<Vec<u8>, String> {
        // Capture before bootstrap can yield. A late result from the previous
        // network may finish its query but must not enter the new pool epoch.
        let pool = self.resolver.doq_sessions.get_or_init(Arc::default);
        let generation = pool.generation();
        let addrs = self.resolve_server_addrs(server).await?;
        let Some(key) = StreamKey::for_direct_server(server, &addrs, true) else {
            let (connection, _endpoint) = self.connect_quic_candidates(server, &addrs, "doq").await?;
            let streams = connection.open_bi().await.map_err(|error| error.to_string())?;
            return doq_round_trip(streams, raw).await;
        };

        let slot = pool.shared(generation, key);
        let mut retried = false;
        loop {
            let (session, reused) = self.doq_connection(&slot, server, &addrs).await?;
            let (result, retryable) = match session.connection.open_bi().await {
                Ok(streams) => {
                    // Hold the session across cache flush or idle eviction
                    // until this query has finished.
                    let result = doq_round_trip(streams, raw).await;
                    let retryable = result.is_err()
                        && session.connection.close_reason().is_some_and(retryable_doq_close);
                    (result, retryable)
                }
                Err(error) => (Err(error.to_string()), true),
            };
            if !reused || retried || !retryable {
                return result;
            }
            // Retry the DNS query within the original exchange deadline.
            // Another caller may already have replaced this connection.
            let mut cached = slot.lock().await;
            if cached.as_ref().is_some_and(|old| Arc::ptr_eq(old, &session)) {
                cached.take();
            }
            retried = true;
        }
    }

    async fn doq_connection(
        &self,
        slot: &DoqSlot,
        server: &NameServer,
        addrs: &UpstreamAddrs,
    ) -> Result<(Arc<DoqSession>, bool), String> {
        let mut cached = slot.lock().await;
        if let Some(session) = cached.as_ref().filter(|s| s.connection.close_reason().is_none()) {
            return Ok((session.clone(), true));
        }
        cached.take();
        let (connection, endpoint) = self.connect_quic_candidates(server, addrs, "doq").await?;
        let session = Arc::new(DoqSession { connection, _endpoint: endpoint });
        *cached = Some(session.clone());
        Ok((session, false))
    }
}

fn retryable_doq_close(error: quinn::ConnectionError) -> bool {
    use quinn::ConnectionError;

    match error {
        ConnectionError::ApplicationClosed(close) => close.error_code.into_inner() == 0,
        ConnectionError::ConnectionClosed(close) => {
            close.error_code == quinn::TransportErrorCode::NO_ERROR
        }
        ConnectionError::Reset | ConnectionError::TimedOut => true,
        _ => false,
    }
}

async fn doq_round_trip(
    (mut send, mut recv): (quinn::SendStream, quinn::RecvStream),
    raw: &[u8],
) -> Result<Vec<u8>, String> {
    write_dns_stream(&mut send, &zero_id_query(raw)).await?;
    send.finish().map_err(|error| error.to_string())?;
    let bytes = read_dns_stream(&mut recv).await?;
    restore_dns_id(bytes, raw, "DoQ")
}

async fn framed_round_trip(stream: &mut RouteStreamBox, query: &[u8]) -> Result<Vec<u8>, String> {
    write_dns_stream(stream, query).await?;
    let response = read_dns_stream(stream).await?;
    if response.get(..2) != query.get(..2) {
        return Err("upstream DNS response ID does not match".to_string());
    }
    Ok(response)
}

fn ech_query_name(name: &str) -> Result<&str, DnsError> {
    let name = name.trim_end_matches('.');
    if name.parse::<IpAddr>().is_ok() || validate_domain(name).is_err() {
        return Err(DnsError::Query {
            name: name.to_owned(),
            reason: "ECH discovery needs a DNS hostname".to_owned(),
        });
    }
    Ok(name)
}

fn missing_ech_record(name: &str) -> DnsError {
    DnsError::Query {
        name: name.to_owned(),
        reason: "no ECH config found in HTTPS records".to_owned(),
    }
}

/// Use the existing system DNS wire transport when the profile DNS is off.
pub(crate) async fn resolve_system_ech(name: &str) -> Result<Vec<u8>, DnsError> {
    let name = ech_query_name(name)?;
    let id = rand::random();
    let raw = build_query(id, &Question { name: name.to_owned(), qtype: TYPE_HTTPS }, 0);
    let query = async {
        #[cfg(target_os = "android")]
        if let Some(result) = system::android::exchange(&raw).await {
            let reply = result.ok()?;
            return parse_message(&reply).ok();
        }
        static UPLINKS: std::sync::OnceLock<system::Uplinks> = std::sync::OnceLock::new();
        let servers = UPLINKS.get_or_init(system::Uplinks::default).servers(None).await;
        query_local_resolvers(servers.iter().copied(), None, &raw).await
    };
    let reply = tokio::time::timeout(DNS_TIMEOUT, query)
        .await
        .map_err(|_| DnsError::Timeout(name.to_owned(), DNS_TIMEOUT))?
        .ok_or_else(|| missing_ech_record(name))?;
    if reply.id != id {
        return Err(missing_ech_record(name));
    }
    ech_record(&reply).ok_or_else(|| missing_ech_record(name))
}

async fn query_local_resolvers(
    servers: impl IntoIterator<Item = SocketAddr>,
    interface: Option<&str>,
    raw: &[u8],
) -> Option<Message> {
    let raw: Arc<[u8]> = raw.into();
    let options = interface.map(interface_options);
    let mut pending = tokio::task::JoinSet::new();
    for addr in servers {
        let query = raw.clone();
        let options = options.clone();
        pending.spawn(crate::outbound::inherit_egress(async move {
            let mut reply = local_exchange_packet(NameServerNet::Udp, addr, &query, options.as_ref())
                .await.ok()?;
            if reply.get(2).is_some_and(|flags| flags & 2 != 0) {
                reply = local_exchange_packet(NameServerNet::Tcp, addr, &query, options.as_ref())
                    .await.ok()?;
            }
            if reply.get(..2) != query.get(..2) {
                return None;
            }
            let message = parse_message(&reply).ok()?;
            message.completes_upstream_race().then_some(message)
        }));
    }
    while let Some(result) = pending.join_next().await {
        if let Ok(Some(reply)) = result {
            return Some(reply);
        }
    }
    None
}

/// Query a discovered DNS endpoint, optionally on its configured interface.
async fn local_exchange_packet(
    net: NameServerNet,
    addr: SocketAddr,
    raw: &[u8],
    options: Option<&crate::proxies::DialerOptions>,
) -> Result<Vec<u8>, String> {
    if net == NameServerNet::Tcp {
        let mut stream = match options {
            Some(options) => crate::outbound::connect_resolved(addr, options).await,
            None => crate::outbound::connect_bound(addr).await,
        }.map_err(|e| format!("connect {addr}: {e}"))?;
        write_dns_stream(&mut stream, raw).await?;
        return read_dns_stream(&mut stream).await;
    }
    let default = crate::proxies::DialerOptions::default();
    let socket = crate::outbound::peer_udp_socket(addr, options.unwrap_or(&default))
        .and_then(UdpSocket::from_std).map_err(|e| format!("bind UDP: {e}"))?;
    socket
        .connect(addr)
        .await
        .map_err(|e| format!("connect UDP {addr}: {e}"))?;
    socket.send(raw).await.map_err(|e| format!("send UDP: {e}"))?;
    let mut buf = vec![0u8; 4096];
    loop {
        let read = socket.recv(&mut buf).await.map_err(|e| format!("receive UDP: {e}"))?;
        if buf[..read].get(..2) == raw.get(..2) {
            buf.truncate(read);
            return Ok(buf);
        }
    }
}

/// Adapter so a boxed route stream can be passed to `wrap_stream`.
struct WrapStream(RouteStreamBox);

impl tokio::io::AsyncRead for WrapStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for WrapStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

async fn write_dns_stream<S>(stream: &mut S, raw: &[u8]) -> Result<(), String>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let len = u16::try_from(raw.len())
        .map_err(|_| "DNS message too long".to_string())?.to_be_bytes();
    if stream.is_write_vectored() && !raw.is_empty() {
        let mut buffers = [io::IoSlice::new(&len), io::IoSlice::new(raw)];
        let mut pending = buffers.as_mut_slice();
        while !pending.is_empty() {
            let written = stream.write_vectored(pending).await
                .map_err(|e| format!("write DNS frame: {e}"))?;
            if written == 0 {
                return Err("write DNS frame: stream closed".into());
            }
            io::IoSlice::advance_slices(&mut pending, written);
        }
    } else {
        stream.write_all(&len).await.map_err(|e| format!("write DNS length: {e}"))?;
        stream.write_all(raw).await.map_err(|e| format!("write DNS message: {e}"))?;
    }
    stream.flush().await.map_err(|e| format!("flush: {e}"))
}

async fn read_dns_stream<S>(stream: &mut S) -> Result<Vec<u8>, String>
where
    S: tokio::io::AsyncRead + Unpin,
{
    read_dns_stream_with_limit(stream, DNS_MAX_MESSAGE).await
}

async fn read_dns_stream_with_limit<S>(stream: &mut S, limit: usize) -> Result<Vec<u8>, String>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut len = [0u8; 2];
    stream
        .read_exact(&mut len)
        .await
        .map_err(|e| format!("read DNS length: {e}"))?;
    let len = u16::from_be_bytes(len) as usize;
    if len > limit {
        return Err("DNS frame exceeds the stream limit".into());
    }
    let mut body = vec![0u8; len];
    stream
        .read_exact(&mut body)
        .await
        .map_err(|e| format!("read DNS body: {e}"))?;
    Ok(body)
}

/// EDNS Client Subnet option (RFC 7871), with the address truncated to
/// its source prefix and unused bits cleared.
fn ecs_option(value: &str) -> Result<Vec<u8>, String> {
    let (text, prefix) = value.split_once('/').map_or((value, None), |(a, b)| (a, Some(b)));
    let address: IpAddr = text.parse().map_err(|_| "invalid DNS ecs address".to_string())?;
    let (family, mut bytes) = match address {
        IpAddr::V4(ip) => (1u16, ip.octets().to_vec()),
        IpAddr::V6(ip) => (2u16, ip.octets().to_vec()),
    };
    let bits = (bytes.len() * 8) as u8;
    let prefix = prefix.map(|prefix| prefix.parse::<u8>().map_err(|_| "invalid DNS ecs prefix".to_string()))
        .transpose()?.unwrap_or(bits);
    if prefix > bits {
        return Err("DNS ecs prefix exceeds its address family".to_string());
    }
    bytes.truncate(usize::from(prefix).div_ceil(8));
    if prefix % 8 != 0 {
        if let Some(last) = bytes.last_mut() {
            *last &= u8::MAX << (8 - prefix % 8);
        }
    }
    let mut option = vec![0, 8];
    option.extend_from_slice(&((4 + bytes.len()) as u16).to_be_bytes());
    option.extend_from_slice(&family.to_be_bytes());
    option.extend_from_slice(&[prefix, 0]);
    option.extend_from_slice(&bytes);
    Ok(option)
}

// DoQ and DoH carry a zero DNS ID on the wire. The caller still uses its
// original ID to correlate the response (including bootstrap exchanges).
fn zero_id_query(raw: &[u8]) -> Vec<u8> {
    let mut query = raw.to_vec();
    query[..2].fill(0);
    query
}

fn doh_request_path(server: &NameServer, raw: &[u8]) -> String {
    let path = server.path.split('?').next().unwrap_or("/");
    format!("{path}?dns={}", base64_url(&zero_id_query(raw)))
}

fn restore_dns_id(mut reply: Vec<u8>, request: &[u8], transport: &str) -> Result<Vec<u8>, String> {
    if !reply.starts_with(&[0, 0]) {
        return Err(format!("{transport} response did not use a zero DNS ID"));
    }
    reply[..2].copy_from_slice(&request[..2]);
    Ok(reply)
}

fn base64_url(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(triple >> 18) as usize & 63] as char);
        out.push(TABLE[(triple >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(triple >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[triple as usize & 63] as char);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// DNS listener (dns.listen)
// ---------------------------------------------------------------------------

/// Run the UDP and TCP DNS listeners until `stop` fires. Binding happens in
/// [`bind_dns_listeners`] so a bad address fails kernel start, not a task.
pub fn bind_dns_listeners(addr: SocketAddr) -> io::Result<(std::net::UdpSocket, std::net::TcpListener)> {
    bind_dns_listeners_marked(addr, 0, crate::inbound_tcp::Options::default())
}

pub(crate) fn bind_dns_listeners_marked(
    addr: SocketAddr,
    mark: u32,
    options: crate::inbound_tcp::Options,
) -> io::Result<(std::net::UdpSocket, std::net::TcpListener)> {
    let udp = if mark != 0 && crate::inbound_tcp::MARK_SUPPORTED {
        use socket2::{Domain, Protocol, Socket, Type};

        let udp = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        crate::inbound_tcp::set_mark(&udp, mark)?;
        udp.bind(&addr.into())?;
        std::net::UdpSocket::from(udp)
    } else {
        std::net::UdpSocket::bind(addr)?
    };
    udp.set_nonblocking(true)?;
    let tcp = crate::inbound_tcp::bind(udp.local_addr()?, mark, options)?;
    Ok((udp, tcp))
}

/// Serve DNS until the stop channel fires.
pub async fn serve_dns(
    service: Arc<DnsService>,
    udp: std::net::UdpSocket,
    tcp: std::net::TcpListener,
    stop: watch::Receiver<bool>,
) {
    let provider: DnsProvider = Arc::new(move || Some(service.clone()));
    serve_dns_with(provider, udp, tcp, stop).await;
}

/// DNS configuration source for the `dns.listen` server. A reload swaps the
/// kernel generation; the listener asks this provider for the current service
/// on every query instead of keeping the initial resolver (pinned
/// `dns.ReCreateServer` restarts the server with the new config).
pub type DnsProvider = Arc<dyn Fn() -> Option<Arc<DnsService>> + Send + Sync>;

pub async fn serve_dns_with(
    provider: DnsProvider,
    udp: std::net::UdpSocket,
    tcp: std::net::TcpListener,
    stop: watch::Receiver<bool>,
) {
    let udp = match UdpSocket::from_std(udp) {
        Ok(udp) => udp,
        Err(error) => {
            tracing::warn!("DNS UDP listener: {error}");
            return;
        }
    };
    let tcp = match tokio::net::TcpListener::from_std(tcp) {
        Ok(tcp) => tcp,
        Err(error) => {
            tracing::warn!("DNS TCP listener: {error}");
            return;
        }
    };
    serve_bound_dns(provider, Arc::new(udp), Arc::new(tcp), stop).await;
}

pub(crate) async fn serve_bound_dns(
    provider: DnsProvider,
    udp: Arc<UdpSocket>,
    tcp: Arc<tokio::net::TcpListener>,
    mut stop: watch::Receiver<bool>,
) {
    let udp_task = tokio::spawn(dns_udp_loop(provider.clone(), udp, stop.clone()));
    let tcp_task = tokio::spawn(dns_tcp_loop(provider, tcp, stop.clone()));
    let _ = stop.changed().await;
    udp_task.abort();
    tcp_task.abort();
    let _ = udp_task.await;
    let _ = tcp_task.await;
}

async fn dns_udp_loop(provider: DnsProvider, socket: Arc<UdpSocket>, mut stop: watch::Receiver<bool>) {
    enum Datagram {
        Parsed(ListenerQuery),
        Invalid(u16),
        Raw(Vec<u8>),
    }
    let mut pending = tokio::task::JoinSet::new();
    let mut buf = vec![0u8; DNS_MAX_MESSAGE];
    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => return,
            _ = pending.join_next(), if !pending.is_empty() => {}
            read = socket.recv_from(&mut buf), if pending.len() < 64 => {
                let Ok((len, peer)) = read else { continue };
                let Some(service) = provider() else { continue };
                let raw = &buf[..len];
                // Parse conventional queries from the receive buffer. Larger
                // packets keep their parsing work off the socket receiver.
                let datagram = if len <= 512 {
                    match parse_query(raw) {
                        Ok(query) => Datagram::Parsed(query),
                        Err(_) => Datagram::Invalid(wire_query_id(raw)),
                    }
                } else {
                    Datagram::Raw(raw.to_vec())
                };
                let socket = socket.clone();
                pending.spawn(async move {
                    let answer = match datagram {
                        Datagram::Parsed(query) => service.answer_parsed_query(query, Some(DNS_MAX_UDP_MESSAGE)).await,
                        Datagram::Invalid(id) => form_error_id(id),
                        Datagram::Raw(query) => service.answer_udp_query(&query).await,
                    };
                    let _ = socket.send_to(&answer, peer).await;
                });
            }
        }
    }
}

async fn dns_tcp_loop(provider: DnsProvider, listener: Arc<tokio::net::TcpListener>, mut stop: watch::Receiver<bool>) {
    // The pinned listener uses these miekg/dns defaults.
    const FIRST_QUERY_TIMEOUT: Duration = Duration::from_secs(2);
    const IDLE_QUERY_TIMEOUT: Duration = Duration::from_secs(8);
    const MAX_QUERIES: usize = 128;

    let mut clients = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => return,
            _ = clients.join_next(), if !clients.is_empty() => {}
            accepted = listener.accept(), if clients.len() < 128 => {
                let Ok((mut stream, _)) = accepted else { continue };
                let _ = stream.set_nodelay(true);
                let provider = provider.clone();
                clients.spawn(async move {
                    let mut read_timeout = FIRST_QUERY_TIMEOUT;
                    for _ in 0..MAX_QUERIES {
                        let Ok(Ok(raw)) = tokio::time::timeout(read_timeout, read_dns_stream(&mut stream)).await else {
                            return;
                        };
                        let Some(service) = provider() else { return };
                        let answer = service.answer_query(&raw).await;
                        let Ok(Ok(())) = tokio::time::timeout(
                            Duration::from_secs(30),
                            write_dns_stream(&mut stream, &answer),
                        ).await else {
                            return;
                        };
                        read_timeout = IDLE_QUERY_TIMEOUT;
                    }
                });
            }
        }
    }
}
