//! Bounded domain sniffing for inbound traffic.

mod address;
mod http;
pub(crate) mod quic;
pub(crate) mod quic_header;

use std::net::IpAddr;
use std::ops::RangeInclusive;

use serde_yaml::{Mapping, Value};

use crate::config::{ConfigError, RuleBehavior, RuleProviderConfig};
use crate::domain_filter::{self, CompiledDomainFilter, DomainFilter};
use crate::provider::RuleProviders;
use crate::rules::RuleSet;
use self::address::{AddressFilter, CompiledAddressFilter};

const TLS_PREFIX_LIMIT: usize = 16 * 1024;
const HTTP_PREFIX_LIMIT: usize = 64 * 1024;

#[derive(Default)]
pub(crate) struct TcpInspector {
    http: Option<http::Inspector>,
}

impl TcpInspector {
    pub(crate) fn limit(&self) -> usize {
        if self.http.is_some() { HTTP_PREFIX_LIMIT } else { TLS_PREFIX_LIMIT }
    }
}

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
    skip_src: Vec<AddressFilter>,
    skip_dst: Vec<AddressFilter>,
}

#[derive(Debug, Default)]
pub(crate) struct Filters {
    force: Vec<CompiledDomainFilter>,
    skip: Vec<CompiledDomainFilter>,
    skip_src: Vec<CompiledAddressFilter>,
    skip_dst: Vec<CompiledAddressFilter>,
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
    pub fn parse(value: &Value) -> Result<Self, ConfigError> {
        let error = |message: &str| ConfigError::InvalidValue(format!("sniffer: {message}"));
        if value.is_null() { return Ok(Self::default()); }
        let map = value.as_mapping().ok_or_else(|| error("expected a mapping"))?;
        let enabled = flag(map, "enable")?.unwrap_or(false);
        let mut sniffer = Self {
            enabled,
            force: parse_domain_filters(map, "force-domain")?,
            skip: parse_domain_filters(map, "skip-domain")?,
            skip_src: parse_address_filters(map, "skip-src-address")?,
            skip_dst: parse_address_filters(map, "skip-dst-address")?,
            ..Self::default()
        };
        if !enabled {
            return Ok(sniffer);
        }
        let rewrite = flag(map, "override-destination")?.unwrap_or(true);
        sniffer.pure_ip = flag(map, "parse-pure-ip")?.unwrap_or(true);
        sniffer.dns_mapping = flag(map, "force-dns-mapping")?.unwrap_or(true);
        let protocols = map.get("sniff").filter(|options| !options.is_null())
            .map(|options| options.as_mapping().ok_or_else(|| error("sniff must be a mapping")))
            .transpose()?;
        if let Some(protocols) = protocols.filter(|protocols| !protocols.is_empty()) {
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
                sniffer.set_protocol(name, protocol)?;
            }
        } else {
            let ports = ports(map.get("port-whitelist"))?;
            for name in strings(map.get("sniffing"))? {
                sniffer.set_protocol(&name, Protocol { ports: ports.clone(), rewrite })?;
            }
        }
        Ok(sniffer)
    }

    pub(crate) fn validate_filters(
        &self,
        providers: &[RuleProviderConfig],
        warnings: &mut Vec<String>,
    ) -> Result<(), ConfigError> {
        let mut validate = |field: &str, index: usize, name: &str, expected: RuleBehavior| {
            let provider = providers.iter().find(|provider| provider.name == name)
                .ok_or_else(|| domain_filter::missing_rule_set(field, index, name))?;
            let expected_name = expected.as_str();
            match provider.behavior {
                RuleBehavior::Classical => warnings.push(format!(
                    "{field}[{index}]: rule-set '{name}' is classical and will be matched with {expected_name} metadata"
                )),
                actual if actual != expected => return Err(ConfigError::InvalidValue(format!(
                    "{field}[{index}]: rule-set '{name}' expects {expected_name} behavior, found {}", actual.as_str()
                ))),
                _ => {}
            }
            Ok(())
        };
        for (field, filters) in [("sniffer.force-domain", &self.force), ("sniffer.skip-domain", &self.skip)] {
            for filter in filters {
                if let DomainFilter::RuleSet { index, name } = filter {
                    validate(field, *index, name, RuleBehavior::Domain)?;
                }
            }
        }
        for (field, filters) in [("sniffer.skip-src-address", &self.skip_src), ("sniffer.skip-dst-address", &self.skip_dst)] {
            for filter in filters {
                if let AddressFilter::RuleSet { index, name } = filter {
                    validate(field, *index, name, RuleBehavior::IpCidr)?;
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

    pub(crate) fn needs_geoip(&self) -> bool {
        self.skip_src.iter().chain(&self.skip_dst).any(|filter| {
            matches!(filter, AddressFilter::GeoIp { code, .. } if code != "lan")
        })
    }

    pub(crate) fn compile_filters(&self, providers: &RuleProviders) -> Result<Filters, ConfigError> {
        Ok(Filters {
            force: domain_filter::compile("sniffer.force-domain", &self.force, providers)?,
            skip: domain_filter::compile("sniffer.skip-domain", &self.skip, providers)?,
            skip_src: address::compile("sniffer.skip-src-address", &self.skip_src, providers)?,
            skip_dst: address::compile("sniffer.skip-dst-address", &self.skip_dst, providers)?,
        })
    }

    fn set_protocol(&mut self, name: &str, mut protocol: Protocol) -> Result<(), ConfigError> {
        let (slot, default_port) = match name.to_ascii_uppercase().as_str() {
            "HTTP" => (&mut self.http, 80),
            "TLS" => (&mut self.tls, 443),
            "QUIC" => (&mut self.quic, 443),
            _ => return Err(ConfigError::InvalidValue(format!("unknown sniffer protocol '{name}'"))),
        };
        if protocol.ports.is_empty() {
            protocol.ports.push(default_port..=default_port);
        }
        *slot = Some(protocol);
        Ok(())
    }

    pub fn wants_tcp(
        &self,
        host: &str,
        source: IpAddr,
        destination: Option<IpAddr>,
        port: u16,
        dns_mapped: bool,
        rules: &RuleSet,
    ) -> bool {
        (matches_port(&self.http, port) || matches_port(&self.tls, port))
            && self.wants_destination(host, source, destination, dns_mapped, rules)
    }

    fn wants_destination(
        &self,
        host: &str,
        source: IpAddr,
        destination: Option<IpAddr>,
        dns_mapped: bool,
        rules: &RuleSet,
    ) -> bool {
        let filters = &rules.sniffer_filters;
        if !self.enabled || filters.skip_src.iter().any(|filter| filter.matches(source, rules)) ||
            destination.is_some_and(|ip| filters.skip_dst.iter().any(|filter| filter.matches(ip, rules))) {
            return false;
        }
        (host.is_empty() && self.pure_ip)
            || (dns_mapped && self.dns_mapping)
            || rules.sniffer_filters.force.iter().any(|filter| filter.matches(host, rules))
    }

    pub fn inspect_tcp(&self, data: &[u8], port: u16, rules: &RuleSet) -> Inspection {
        self.inspect_tcp_prefix(data, port, rules, &mut TcpInspector::default())
    }

    pub(crate) fn inspect_tcp_prefix(
        &self, data: &[u8], port: u16, rules: &RuleSet, inspector: &mut TcpInspector,
    ) -> Inspection {
        let Some(first) = data.first() else { return Inspection::NeedMore };
        let options = if *first == 22 {
            self.tls.as_ref()
        } else if first.is_ascii_alphabetic() {
            self.http.as_ref()
        } else {
            return Inspection::NoHost;
        };
        let Some(options) = options.filter(|entry| entry.ports.iter().any(|range| range.contains(&port))) else { return Inspection::NoHost };
        let inspection = if *first == 22 {
            inspect_tls(data)
        } else {
            inspector.http.get_or_insert_with(http::Inspector::default).inspect(data)
        };
        match inspection {
            Inspection::Host(host, _) if !rules.sniffer_filters.skip.iter().any(|filter| filter.matches(&host, rules)) => Inspection::Host(host, options.rewrite),
            Inspection::Host(_, _) => Inspection::NoHost,
            Inspection::NeedMore if data.len() >= inspector.limit() => Inspection::NoHost,
            other => other,
        }
    }

    pub fn wants_quic(&self, host: &str, source: IpAddr, destination: Option<IpAddr>, port: u16, rules: &RuleSet) -> bool {
        // UDP applies the sniff policy to the original metadata. DNS mapping
        // is checked for a valid destination before sniffing and applied at routing.
        matches_port(&self.quic, port) && self.wants_destination(host, source, destination, false, rules)
    }

    pub fn quic_rewrite(&self, host: &str, rules: &RuleSet) -> Option<bool> {
        let protocol = self.quic.as_ref()?;
        (!rules.sniffer_filters.skip.iter().any(|filter| filter.matches(host, rules)))
            .then_some(protocol.rewrite)
    }
}

fn parse_domain_filters(map: &Mapping, field: &str) -> Result<Vec<DomainFilter>, ConfigError> {
    let location = format!("sniffer.{field}");
    let items = strings(map.get(field))
        .map_err(|error| ConfigError::InvalidValue(format!("{location}: {error}")))?;
    crate::domain_filter::parse(&items, &location)
}

fn parse_address_filters(map: &Mapping, field: &str) -> Result<Vec<AddressFilter>, ConfigError> {
    let location = format!("sniffer.{field}");
    let items = strings(map.get(field))
        .map_err(|error| ConfigError::InvalidValue(format!("{location}: {error}")))?;
    address::parse(&items, &location)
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
    protocol.as_ref().is_some_and(|entry| entry.ports.iter().any(|range| range.contains(&port)))
}

fn validated_host(host: &str) -> Option<String> {
    let host = host.trim().trim_end_matches('.');
    (!host.is_empty() && host.len() <= 253 && host.parse::<IpAddr>().is_err() &&
        host.split('.').all(|label| !label.is_empty() && label.len() <= 63 && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')))
        .then(|| host.to_ascii_lowercase())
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
        if length > TLS_PREFIX_LIMIT - 4 { return Inspection::NoHost; }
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
        assert_eq!(http::Inspector::default().inspect(b"GET / HTTP/1.1\r\nHo"), Inspection::NeedMore);
        for request in [
            b"GET / HTTP/1.1\r\nHost: EXAMPLE.test:80\r\nUnfinished: ".as_slice(),
            b"GET http://example.test/path HTTP/1.1\r\nHost: ignored.test\r\n",
            b"CONNECT example.test:443 HTTP/1.1\r\n",
            b"GET http://127.0.0.1/page HTTP/1.1\r\nHost: example.test\r\n",
        ] {
            assert_eq!(http::Inspector::default().inspect(request), Inspection::Host("example.test".into(), false));
        }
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
