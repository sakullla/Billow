use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use serde::Deserialize;
use serde_yaml::Value;

use super::{parse_action_with, parse_socket_mark, parse_unsigned_ranges, Action, ConfigError, RuleContext};
use crate::inbound::{parse_authority, InboundAuth};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InboundKind {
    Mixed,
    Http,
    Socks,
    Redir,
    Tproxy,
    Forward { host: String, port: u16 },
}

impl InboundKind {
    pub(crate) fn is_transparent(&self) -> bool {
        matches!(self, Self::Redir | Self::Tproxy)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExtraInbound {
    pub addr: SocketAddr,
    pub name: String,
    pub route_name: Option<Arc<str>>,
    pub rule: Option<Arc<str>>,
    pub routing_mark: u32,
    pub kind: InboundKind,
    pub auth: Option<InboundAuth>,
    pub proxy: Option<Action>,
    pub tcp: bool,
    pub udp: bool,
}

impl ExtraInbound {
    pub(crate) fn uses_global_admission(&self) -> bool {
        self.auth.is_none() && !self.kind.is_transparent() && !matches!(self.kind, InboundKind::Forward { .. })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawListener {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default = "all_addresses")]
    listen: IpAddr,
    port: Option<ListenerPorts>,
    rule: Option<String>,
    #[serde(default, rename = "routing-mark")]
    routing_mark: Value,
    proxy: Option<String>,
    users: Option<Vec<User>>,
    udp: Option<bool>,
    target: Option<String>,
    network: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ListenerPorts {
    Number(u16),
    Range(String),
}

const MAX_EXTRA_PORTS: usize = 64;

fn listener_ports(spec: Option<ListenerPorts>, listener: &str) -> Result<Vec<u16>, ConfigError> {
    let spec = match spec {
        None => return Ok(vec![0]),
        Some(ListenerPorts::Number(port)) => return Ok(vec![port]),
        Some(ListenerPorts::Range(spec)) => spec,
    };
    let option = format!("{listener}.port");
    let ranges = parse_unsigned_ranges::<u16>(&spec, &option)?;
    let mut ports = Vec::new();
    for port in ranges.into_iter().flat_map(|(start, end)| start..=end) {
        if ports.len() == MAX_EXTRA_PORTS {
            return Err(ConfigError::InvalidValue(format!(
                "{option}: at most {MAX_EXTRA_PORTS} additional listen ports are supported"
            )));
        }
        if ports.contains(&port) {
            return Err(ConfigError::InvalidValue(format!(
                "{option}: duplicate listen port {port}"
            )));
        }
        ports.push(port);
    }
    if ports.is_empty() {
        ports.push(0);
    }
    Ok(ports)
}

#[derive(Deserialize)]
struct User {
    username: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTunnel {
    network: Vec<String>,
    address: String,
    target: String,
    proxy: Option<String>,
}

fn all_addresses() -> IpAddr {
    Ipv4Addr::UNSPECIFIED.into()
}

pub(super) fn parse(
    listeners: Option<&Value>,
    tunnels: Option<&Value>,
    context: &RuleContext<'_>,
) -> Result<Vec<ExtraInbound>, ConfigError> {
    let mut entries = Vec::new();
    let mut names = BTreeSet::new();
    for (key, list) in [("listeners", listeners), ("tunnels", tunnels)] {
        let Some(list) = list else { continue };
        let list = list
            .as_sequence()
            .ok_or_else(|| ConfigError::InvalidValue(format!("{key} must be a list")))?;
        for (index, value) in list.iter().enumerate() {
            let at = format!("{key}[{index}]");
            let invalid = |reason: String| ConfigError::InvalidValue(format!("{at}: {reason}"));
            let (entry, ports) = if key == "listeners" {
                let raw: RawListener = serde_yaml::from_value(value.clone())
                    .map_err(|error| invalid(error.to_string()))?;
                let ports = listener_ports(raw.port, &at)?;
                let addr = SocketAddr::new(raw.listen, ports[0]);
                let rule = raw.rule.filter(|name| !name.is_empty()).map(Arc::from);
                let routing_mark = parse_socket_mark(&raw.routing_mark, &at, "routing-mark")? as u32;
                let mut entry = if raw.kind == "tunnel" {
                    forward(
                        RawTunnel {
                            network: raw.network.unwrap_or_else(|| vec!["tcp".into()]),
                            address: addr.to_string(),
                            target: raw
                                .target
                                .ok_or_else(|| invalid("target is required".into()))?,
                            proxy: raw.proxy,
                        },
                        raw.name,
                        context,
                        &invalid,
                    )?
                } else {
                    if raw.network.is_some() || raw.target.is_some() {
                        return Err(invalid(
                            "target and network require a tunnel listener".into(),
                        ));
                    }
                    let kind = match raw.kind.as_str() {
                        "mixed" => InboundKind::Mixed,
                        "http" => InboundKind::Http,
                        "socks" => InboundKind::Socks,
                        "redir" if cfg!(target_os = "linux") => InboundKind::Redir,
                        "tproxy" if cfg!(target_os = "linux") => InboundKind::Tproxy,
                        other => {
                            return Err(ConfigError::Unsupported(format!(
                                "{at}: listener type '{other}'"
                            )))
                        }
                    };
                    if kind.is_transparent() && raw.users.is_some() {
                        return Err(invalid(
                            "transparent listeners cannot accept proxy credentials".into(),
                        ));
                    }
                    let udp = kind != InboundKind::Redir && raw.udp.unwrap_or(true);
                    ExtraInbound {
                        addr,
                        route_name: None,
                        rule: None,
                        routing_mark: 0,
                        name: raw.name,
                        kind,
                        auth: raw.users.map(|users| InboundAuth {
                            users: users
                                .into_iter()
                                .map(|user| (user.username, user.password))
                                .collect(),
                        }),
                        proxy: parse_proxy(raw.proxy, context)?,
                        tcp: true,
                        udp,
                    }
                };
                entry.route_name = Some(Arc::from(entry.name.as_str()));
                entry.rule = rule;
                // Mihomo's REDIR and TPROXY constructors bypass the marked
                // inbound ListenConfig used by HTTP, SOCKS, mixed and tunnel.
                if !entry.kind.is_transparent() {
                    entry.routing_mark = routing_mark;
                }
                (entry, ports)
            } else {
                let raw: RawTunnel = if let Some(spec) = value.as_str() {
                    let fields: Vec<_> = spec.split(',').map(str::trim).collect();
                    if !(3..=4).contains(&fields.len()) {
                        return Err(invalid("expected network,address,target[,proxy]".into()));
                    }
                    RawTunnel {
                        network: fields[0].split('/').map(str::to_string).collect(),
                        address: fields[1].into(),
                        target: fields[2].into(),
                        proxy: fields.get(3).map(|proxy| proxy.to_string()),
                    }
                } else {
                    serde_yaml::from_value(value.clone())
                        .map_err(|error| invalid(error.to_string()))?
                };
                let entry = forward(raw, at.clone(), context, &invalid)?;
                let port = entry.addr.port();
                (entry, vec![port])
            };
            if entry.name.is_empty() || !names.insert(entry.name.clone()) {
                return Err(invalid("empty or duplicate listener name".into()));
            }
            if entries.len() + ports.len() > MAX_EXTRA_PORTS {
                return Err(invalid(format!(
                    "at most {MAX_EXTRA_PORTS} additional listen ports are supported"
                )));
            }
            let first = entries.len();
            entries.push(entry);
            for port in ports.into_iter().skip(1) {
                let mut entry = entries[first].clone();
                entry.addr.set_port(port);
                entries.push(entry);
            }
        }
    }
    Ok(entries)
}

fn parse_proxy(
    proxy: Option<String>,
    context: &RuleContext<'_>,
) -> Result<Option<Action>, ConfigError> {
    proxy
        .filter(|name| !name.is_empty())
        .map(|name| parse_action_with(&name, context))
        .transpose()
}

fn forward(
    raw: RawTunnel,
    name: String,
    context: &RuleContext<'_>,
    invalid: &impl Fn(String) -> ConfigError,
) -> Result<ExtraInbound, ConfigError> {
    if raw.network.is_empty()
        || raw
            .network
            .iter()
            .any(|net| !matches!(net.as_str(), "tcp" | "udp"))
    {
        return Err(invalid("expected tcp or udp networks".into()));
    }
    let (host, port) = parse_authority(&raw.target).map_err(|error| invalid(error.to_string()))?;
    let address = if raw.address.starts_with(':') {
        format!("0.0.0.0{}", raw.address)
    } else {
        raw.address
    };
    Ok(ExtraInbound {
        addr: address
            .parse()
            .map_err(|_| invalid(format!("invalid listen address {address}")))?,
        name,
        route_name: None,
        rule: None,
        routing_mark: 0,
        kind: InboundKind::Forward { host, port },
        auth: None,
        proxy: parse_proxy(raw.proxy, context)?,
        tcp: raw.network.iter().any(|net| net == "tcp"),
        udp: raw.network.iter().any(|net| net == "udp"),
    })
}
