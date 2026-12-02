//! Bounded domain sniffing for transparent flows.

#[cfg(any(feature = "device-vpn", test))]
pub(crate) mod quic;
pub(crate) mod quic_header;

use std::net::IpAddr;
#[cfg(feature = "device-vpn")]
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;

use serde_yaml::{Mapping, Value};

use crate::config::{ConfigError, RuleBehavior, RuleProviderConfig};
use crate::config::ipnet_like::IpNet;
use crate::geodata::{DomainPattern, DomainSet, Geodata};
use crate::provider::RuleProviders;
use crate::rules::{RuleProviderSlot, RuleSet};

pub(crate) const MAX_PREFIX: usize = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct Sniffer {
    pub enabled: bool,
    pure_ip: bool,
    dns_mapping: bool,
    http: Option<Protocol>,
    tls: Option<Protocol>,
    quic: Option<Protocol>,
    force: Vec<DomainFilter>,
    skip: Vec<DomainFilter>,
    skip_src: Vec<IpNet>,
    skip_dst: Vec<IpNet>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum DomainFilter {
    Plain(String),
    GeoSite { index: usize, key: String },
    RuleSet { index: usize, name: String },
}

#[derive(Debug)]
enum CompiledDomainFilter {
    Plain(DomainPattern),
    GeoSite(DomainSet, bool),
    RuleSet(Arc<RuleProviderSlot>),
}

#[derive(Debug, Default)]
pub(crate) struct DomainFilters {
    force: Vec<CompiledDomainFilter>,
    skip: Vec<CompiledDomainFilter>,
}

impl CompiledDomainFilter {
    fn matches(&self, host: &str, rules: &RuleSet) -> bool {
        match self {
            Self::Plain(pattern) => !host.is_empty() && pattern.matches(host),
            Self::GeoSite(domains, negate) => !host.is_empty() && domains.matches(host) != *negate,
            Self::RuleSet(slot) => rules.matches_provider_domain(slot, host),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Protocol {
    ports: Vec<RangeInclusive<u16>>,
    rewrite: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Inspection {
    NeedMore,
    NoHost,
    Host(String, bool),
}

impl Sniffer {
    pub fn parse(value: &Value, warnings: &mut Vec<String>) -> Result<Self, ConfigError> {
        let error = |message: &str| ConfigError::InvalidValue(format!("sniffer: {message}"));
        if value.is_null() { return Ok(Self::default()); }
        let map = value.as_mapping().ok_or_else(|| error("expected a mapping"))?;
        let enabled = flag(map, "enable")?.unwrap_or(false);
        let mut sniffer = Self {
            enabled,
            force: parse_domain_filters(map, "force-domain")?,
            skip: parse_domain_filters(map, "skip-domain")?,
            ..Self::default()
        };
        if !enabled {
            return Ok(sniffer);
        }
        let rewrite = flag(map, "override-destination")?.unwrap_or(true);
        sniffer.pure_ip = flag(map, "parse-pure-ip")?.unwrap_or(false);
        sniffer.dns_mapping = flag(map, "force-dns-mapping")?.unwrap_or(false);
        sniffer.skip_src = prefixes(map.get("skip-src-address"))?;
        sniffer.skip_dst = prefixes(map.get("skip-dst-address"))?;
        if let Some(options) = map.get("sniff").filter(|options| !options.is_null()) {
            let protocols = options.as_mapping().ok_or_else(|| error("sniff must be a mapping"))?;
            for (name, value) in protocols {
                let name = name.as_str().ok_or_else(|| error("sniff protocol must be a string"))?;
                let options = value.as_mapping();
                if !value.is_null() && options.is_none() {
                    return Err(error("sniff protocol settings must be a mapping"));
                }
                let protocol = Protocol {
                    ports: ports(options.and_then(|map| map.get("ports")))?,
                    rewrite: options.map(|map| flag(map, "override-destination")).transpose()?.flatten().unwrap_or(rewrite),
                };
                sniffer.set_protocol(name, protocol, warnings)?;
            }
        } else {
            let ports = ports(map.get("port-whitelist"))?;
            for name in strings(map.get("sniffing"))? {
                sniffer.set_protocol(&name, Protocol { ports: ports.clone(), rewrite }, warnings)?;
            }
        }
        Ok(sniffer)
    }

    pub(crate) fn validate_filters(
        &self,
        providers: &[RuleProviderConfig],
        warnings: &mut Vec<String>,
    ) -> Result<(), ConfigError> {
        for (field, filters) in [("force-domain", &self.force), ("skip-domain", &self.skip)] {
            for filter in filters {
                let DomainFilter::RuleSet { index, name } = filter else { continue };
                let provider = providers.iter().find(|provider| provider.name == *name)
                    .ok_or_else(|| missing_rule_set(field, *index, name))?;
                match provider.behavior {
                    RuleBehavior::Domain => {}
                    RuleBehavior::Classical => warnings.push(format!(
                        "sniffer.{field}[{index}]: rule-set '{name}' is classical and will be matched with domain metadata"
                    )),
                    RuleBehavior::IpCidr => return Err(ConfigError::InvalidValue(format!(
                        "sniffer.{field}[{index}]: rule-set '{name}' expects domain behavior, found ipcidr"
                    ))),
                }
            }
        }
        Ok(())
    }

    pub(crate) fn geosite_keys(&self) -> impl Iterator<Item = &str> {
        self.force.iter().chain(&self.skip).filter_map(|filter| match filter {
            DomainFilter::GeoSite { key, .. } => Some(key.as_str()),
            _ => None,
        })
    }

    pub(crate) fn compile_filters(&self, providers: &RuleProviders) -> Result<DomainFilters, ConfigError> {
        let geodata = providers.geodata();
        Ok(DomainFilters {
            force: compile_domain_filters("force-domain", &self.force, &geodata, providers)?,
            skip: compile_domain_filters("skip-domain", &self.skip, &geodata, providers)?,
        })
    }

    fn set_protocol(&mut self, name: &str, mut protocol: Protocol, warnings: &mut Vec<String>) -> Result<(), ConfigError> {
        match name.to_ascii_uppercase().as_str() {
            "HTTP" => self.http = Some(protocol),
            "TLS" => self.tls = Some(protocol),
            "QUIC" => {
                if protocol.ports.is_empty() {
                    protocol.ports.push(443..=443);
                }
                self.quic = Some(protocol);
                if !cfg!(feature = "device-vpn") {
                    warnings.push("sniffer: QUIC inspection is unavailable in this kernel".to_string());
                }
            }
            _ => return Err(ConfigError::InvalidValue(format!("unknown sniffer protocol '{name}'"))),
        }
        Ok(())
    }

    pub fn wants_tcp(&self, host: &str, source: IpAddr, destination: IpAddr, port: u16, rules: &RuleSet) -> bool {
        if !self.enabled || (!matches_port(&self.http, port) && !matches_port(&self.tls, port)) ||
            self.skip_src.iter().any(|net| net.contains(source)) ||
            self.skip_dst.iter().any(|net| net.contains(destination)) {
            return false;
        }
        let literal = host.is_empty() || host.parse::<IpAddr>().is_ok();
        (literal && self.pure_ip)
            || (!literal && self.dns_mapping)
            || rules.sniffer_filters.force.iter().any(|filter| filter.matches(host, rules))
    }

    pub fn inspect_tcp(&self, data: &[u8], port: u16, rules: &RuleSet) -> Inspection {
        let Some(first) = data.first() else { return Inspection::NeedMore };
        let (extract, options) = if *first == 22 {
            (inspect_tls as fn(&[u8]) -> Inspection, self.tls.as_ref())
        } else if first.is_ascii_uppercase() {
            (inspect_http as fn(&[u8]) -> Inspection, self.http.as_ref())
        } else {
            return Inspection::NoHost;
        };
        let Some(options) = options.filter(|entry| entry.ports.is_empty() || entry.ports.iter().any(|range| range.contains(&port))) else { return Inspection::NoHost };
        match extract(data) {
            Inspection::Host(host, _) if !rules.sniffer_filters.skip.iter().any(|filter| filter.matches(&host, rules)) => Inspection::Host(host, options.rewrite),
            Inspection::Host(_, _) => Inspection::NoHost,
            Inspection::NeedMore if data.len() >= MAX_PREFIX => Inspection::NoHost,
            other => other,
        }
    }

    #[cfg(feature = "device-vpn")]
    pub fn wants_tun_quic(&self, source: SocketAddr, destination: SocketAddr) -> bool {
        // Like Mihomo, apply UDP eligibility to the original TUN metadata.
        // The DNS mapping precheck is a separate gate for a raw IP packet.
        self.enabled && self.pure_ip && matches_port(&self.quic, destination.port())
            && !self.skip_src.iter().any(|net| net.contains(source.ip()))
            && !self.skip_dst.iter().any(|net| net.contains(destination.ip()))
    }

    #[cfg(feature = "device-vpn")]
    pub fn quic_rewrite(&self, host: &str, rules: &RuleSet) -> Option<bool> {
        let protocol = self.quic.as_ref()?;
        (!rules.sniffer_filters.skip.iter().any(|filter| filter.matches(host, rules)))
            .then_some(protocol.rewrite)
    }
}

fn parse_domain_filters(map: &Mapping, field: &str) -> Result<Vec<DomainFilter>, ConfigError> {
    let mut filters = Vec::new();
    let items = strings(map.get(field))
        .map_err(|error| ConfigError::InvalidValue(format!("sniffer.{field}: {error}")))?;
    for (index, item) in items.into_iter().enumerate() {
        match item.split_once(':') {
            Some((kind, names)) if kind.eq_ignore_ascii_case("geosite") => {
                for key in names.split(':').next().unwrap_or_default().split(',') {
                    let (negation, selector) = key.strip_prefix('!').map_or(("", key), |key| ("!", key));
                    let (list, attrs) = selector.split_once('@').unwrap_or((selector, ""));
                    let list = list.trim().to_ascii_lowercase();
                    if list.is_empty() {
                        return Err(ConfigError::InvalidValue(format!(
                            "sniffer.{field}[{index}]: GEOSITE list name is empty"
                        )));
                    }
                    let mut key = format!("{negation}{list}");
                    if !attrs.is_empty() {
                        key.push('@');
                        key.push_str(&attrs.replace('@', ","));
                    }
                    filters.push(DomainFilter::GeoSite { index, key });
                }
            }
            Some((kind, names)) if kind.eq_ignore_ascii_case("rule-set") => {
                for name in names.split(':').next().unwrap_or_default().split(',') {
                    filters.push(DomainFilter::RuleSet { index, name: name.to_string() });
                }
            }
            _ => {
                crate::dns::valid_and_split_domain(&item).map_err(|error| {
                    ConfigError::InvalidValue(format!("sniffer.{field}[{index}] '{item}': {error}"))
                })?;
                filters.push(DomainFilter::Plain(item));
            }
        }
    }
    Ok(filters)
}

fn compile_domain_filters(
    field: &str,
    filters: &[DomainFilter],
    geodata: &Geodata,
    providers: &RuleProviders,
) -> Result<Vec<CompiledDomainFilter>, ConfigError> {
    filters.iter().map(|filter| match filter {
        DomainFilter::Plain(pattern) => Ok(CompiledDomainFilter::Plain(DomainPattern::parse(pattern))),
        DomainFilter::GeoSite { index, key } => {
            let (domains, negate) = geodata.geosite_sniffer_matcher(key).map_err(|error| {
                ConfigError::InvalidValue(format!("sniffer.{field}[{index}] 'geosite:{key}': {error}"))
            })?;
            if domains.is_empty() {
                tracing::warn!(%key, "GEOSITE sniffer attribute selector matched no domains");
            }
            Ok(CompiledDomainFilter::GeoSite(domains, negate))
        }
        DomainFilter::RuleSet { index, name } => providers.rule_provider(name).cloned()
            .map(CompiledDomainFilter::RuleSet)
            .ok_or_else(|| missing_rule_set(field, *index, name)),
    }).collect()
}

fn missing_rule_set(field: &str, index: usize, name: &str) -> ConfigError {
    ConfigError::InvalidValue(format!("sniffer.{field}[{index}]: rule-set '{name}' was not found"))
}

fn flag(map: &Mapping, name: &str) -> Result<Option<bool>, ConfigError> {
    map.get(name).map(|value| value.as_bool().ok_or_else(|| ConfigError::InvalidValue(format!("sniffer.{name} must be a boolean")))).transpose()
}

fn strings(value: Option<&Value>) -> Result<Vec<String>, ConfigError> {
    let Some(value) = value.filter(|value| !value.is_null()) else { return Ok(Vec::new()); };
    let items = value.as_sequence().ok_or_else(|| ConfigError::InvalidValue("expected a sniffer list".into()))?;
    items.iter().map(|value| {
        value.as_str().map(str::to_string)
            .or_else(|| value.as_u64().map(|value| value.to_string()))
            .ok_or_else(|| ConfigError::InvalidValue("invalid sniffer list entry".into()))
    }).collect()
}

fn prefixes(value: Option<&Value>) -> Result<Vec<IpNet>, ConfigError> {
    strings(value)?.into_iter().map(|value| value.parse().map_err(|error| {
        ConfigError::InvalidValue(format!("sniffer CIDR '{value}': {error}"))
    })).collect()
}

fn ports(value: Option<&Value>) -> Result<Vec<RangeInclusive<u16>>, ConfigError> {
    strings(value)?.iter().flat_map(|value| value.split(',')).map(|value| {
        let (start, end) = value.trim().split_once('-').unwrap_or((value, value));
        let (start, end) = (start.trim().parse::<u16>(), end.trim().parse::<u16>());
        match (start, end) {
            (Ok(start), Ok(end)) if start <= end => Ok(start..=end),
            _ => Err(ConfigError::InvalidValue(format!("sniffer port range '{value}' is invalid"))),
        }
    }).collect()
}

fn matches_port(protocol: &Option<Protocol>, port: u16) -> bool {
    protocol.as_ref().is_some_and(|entry| entry.ports.is_empty() || entry.ports.iter().any(|range| range.contains(&port)))
}

fn validated_host(host: &str) -> Option<String> {
    let host = host.trim().trim_end_matches('.');
    (!host.is_empty() && host.len() <= 253 && host.parse::<IpAddr>().is_err() &&
        host.split('.').all(|label| !label.is_empty() && label.len() <= 63 && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')))
        .then(|| host.to_ascii_lowercase())
}

fn inspect_http(data: &[u8]) -> Inspection {
    let Some(first_line) = data.iter().position(|byte| *byte == b'\n') else { return Inspection::NeedMore };
    let request = &data[..first_line];
    if !request.windows(6).any(|word| word == b" HTTP/") {
        return Inspection::NoHost;
    }
    let Some(end) = data.windows(4).position(|bytes| bytes == b"\r\n\r\n") else { return Inspection::NeedMore };
    let Ok(headers) = std::str::from_utf8(&data[first_line + 1..end + 2]) else { return Inspection::NoHost };
    for line in headers.lines() {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("host") {
                let host = value.trim().split(':').next().unwrap_or_default();
                return validated_host(host).map_or(Inspection::NoHost, |host| Inspection::Host(host, false));
            }
        }
    }
    Inspection::NoHost
}

fn take<'a>(data: &mut &'a [u8], length: usize) -> Option<&'a [u8]> {
    let (prefix, rest) = data.split_at_checked(length)?;
    *data = rest;
    Some(prefix)
}

fn read_length(data: &mut &[u8], bytes: usize) -> Option<usize> {
    Some(take(data, bytes)?.iter().fold(0, |value, byte| value * 256 + usize::from(*byte)))
}

fn inspect_tls(data: &[u8]) -> Inspection {
    let mut input = data;
    let mut handshake = Vec::new();
    loop {
        let Some(record) = take(&mut input, 5) else { return Inspection::NeedMore };
        if record[0] != 22 || record[1] != 3 { return Inspection::NoHost; }
        let length = usize::from(u16::from_be_bytes([record[3], record[4]]));
        let Some(bytes) = take(&mut input, length) else { return Inspection::NeedMore };
        handshake.extend_from_slice(bytes);
        if handshake.first().is_some_and(|kind| *kind != 1) { return Inspection::NoHost; }
        if handshake.len() < 4 { continue; }
        let length = handshake[1..4].iter().fold(0, |n, b| n * 256 + usize::from(*b));
        if length > MAX_PREFIX - 4 { return Inspection::NoHost; }
        if handshake.len() >= length + 4 {
            return client_hello_host(&handshake[4..4+length]).map_or(Inspection::NoHost, |host| Inspection::Host(host, false));
        }
    }
}

fn client_hello_host(mut body: &[u8]) -> Option<String> {
    take(&mut body, 34)?;
    for size in [1, 2, 1] {
        let length = read_length(&mut body, size)?;
        take(&mut body, length)?;
    }
    let length = read_length(&mut body, 2)?;
    let mut extensions = take(&mut body, length)?;
    while !extensions.is_empty() {
        let kind = read_length(&mut extensions, 2)?;
        let length = read_length(&mut extensions, 2)?;
        let mut extension = take(&mut extensions, length)?;
        if kind != 0 { continue; }
        let length = read_length(&mut extension, 2)?;
        let mut names = take(&mut extension, length)?;
        while !names.is_empty() {
            let kind = read_length(&mut names, 1)?;
            let length = read_length(&mut names, 2)?;
            let name = take(&mut names, length)?;
            if kind == 0 { return validated_host(std::str::from_utf8(name).ok()?); }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_http_host_without_consuming_data() {
        assert_eq!(inspect_http(b"GET / HTTP/1.1\r\nHo"), Inspection::NeedMore);
        assert_eq!(inspect_http(b"GET / HTTP/1.1\r\nHost: EXAMPLE.test:80\r\n\r\nbody"), Inspection::Host("example.test".into(), false));
    }

    #[test]
    fn reads_sni_from_a_fragmented_client_hello() {
        let name = b"example.test";
        let mut body = vec![0; 34];
        body.extend([0, 0, 2, 0x13, 1, 1, 0]);
        body.extend((name.len() as u16 + 9).to_be_bytes());
        body.extend([0, 0]);
        body.extend((name.len() as u16 + 5).to_be_bytes());
        body.extend((name.len() as u16 + 3).to_be_bytes());
        body.push(0);
        body.extend((name.len() as u16).to_be_bytes());
        body.extend(name);
        let mut handshake = vec![1, 0];
        handshake.extend((body.len() as u16).to_be_bytes());
        handshake.extend(body);
        let mut wire = Vec::new();
        for record in [&handshake[..24], &handshake[24..]] {
            wire.extend([22, 3, 3]);
            wire.extend((record.len() as u16).to_be_bytes());
            wire.extend(record);
        }
        assert_eq!(inspect_tls(&wire[..12]), Inspection::NeedMore);
        assert_eq!(inspect_tls(&wire), Inspection::Host("example.test".into(), false));
    }
}
