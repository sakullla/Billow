use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use serde::Deserialize;
use serde_yaml::Value;

use super::{parse_action_with, Action, ConfigError, RuleContext};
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
    port: u16,
    proxy: Option<String>,
    users: Option<Vec<User>>,
    udp: Option<bool>,
    target: Option<String>,
    network: Option<Vec<String>>,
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
    for (key, list) in [("listeners", listeners), ("tunnels", tunnels)] {
        let Some(list) = list else { continue };
        let list = list
            .as_sequence()
            .ok_or_else(|| ConfigError::InvalidValue(format!("{key} must be a list")))?;
        for (index, value) in list.iter().enumerate() {
            let at = format!("{key}[{index}]");
            let invalid = |reason: String| ConfigError::InvalidValue(format!("{at}: {reason}"));
            let entry = if key == "listeners" {
                let raw: RawListener = serde_yaml::from_value(value.clone())
                    .map_err(|error| invalid(error.to_string()))?;
                if raw.kind == "tunnel" {
                    let mut entry = forward(
                        RawTunnel {
                            network: raw.network.unwrap_or_else(|| vec!["tcp".into()]),
                            address: SocketAddr::new(raw.listen, raw.port).to_string(),
                            target: raw
                                .target
                                .ok_or_else(|| invalid("target is required".into()))?,
                            proxy: raw.proxy,
                        },
                        raw.name,
                        context,
                        &invalid,
                    )?;
                    entry.route_name = Some(Arc::from(entry.name.as_str()));
                    if entries
                        .iter()
                        .any(|old: &ExtraInbound| old.name == entry.name)
                        || entry.name.is_empty()
                    {
                        return Err(invalid("empty or duplicate listener name".into()));
                    }
                    entries.push(entry);
                    continue;
                }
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
                    return Err(invalid("transparent listeners cannot accept proxy credentials".into()));
                }
                let udp = kind != InboundKind::Redir && raw.udp.unwrap_or(true);
                ExtraInbound {
                    addr: SocketAddr::new(raw.listen, raw.port),
                    route_name: Some(Arc::from(raw.name.as_str())),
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
                forward(raw, at.clone(), context, &invalid)?
            };
            if entry.name.is_empty()
                || entries
                    .iter()
                    .any(|old: &ExtraInbound| old.name == entry.name)
            {
                return Err(invalid("empty or duplicate listener name".into()));
            }
            entries.push(entry);
        }
    }
    if entries.len() > 64 {
        return Err(ConfigError::InvalidValue(
            "at most 64 additional listeners are supported".into(),
        ));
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
        kind: InboundKind::Forward { host, port },
        auth: None,
        proxy: parse_proxy(raw.proxy, context)?,
        tcp: raw.network.iter().any(|net| net == "tcp"),
        udp: raw.network.iter().any(|net| net == "udp"),
    })
}
