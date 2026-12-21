//! Build routes only from the authenticated map. An exit route cannot override
//! an unapproved peer, an unknown tailnet address or a disabled subnet route.
use super::control::{key, Key};
use crate::{outbound::ipstack::IpPrefix, proxies::TailscaleOutbound};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::SystemTime,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DerpNode {
    pub host: String,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub derp_port: Option<u16>,
    pub stun_port: Option<u16>,
    pub stun_only: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DerpRegion {
    pub id: u64,
    pub code: String,
    pub name: String,
    pub avoid: bool,
    pub nodes: Vec<DerpNode>,
}

#[derive(Clone, PartialEq)]
pub(super) struct Peer {
    pub key: Key,
    pub region: u64,
    pub disco: Option<Key>,
    pub endpoints: Vec<std::net::SocketAddr>,
    name: String,
    addresses: Vec<IpAddr>,
    allowed: Vec<IpPrefix>,
    primary: Vec<IpPrefix>,
    expires: Option<SystemTime>,
    disabled: bool,
    offline: bool,
    api: [Option<u16>; 2],
}

fn prefixes(value: &Value) -> io::Result<Vec<IpPrefix>> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .map(|s| {
            IpPrefix::parse(s.as_str().unwrap_or_default())
                .map_err(|_| io::Error::other("invalid network map prefix"))
        })
        .collect()
}

fn name(s: &str) -> String {
    s.trim_end_matches('.').to_ascii_lowercase()
}

fn expiry(value: &Value) -> io::Result<Option<SystemTime>> {
    match value.as_str() {
        None | Some("0001-01-01T00:00:00Z") => Ok(None),
        Some(s) => Ok(Some(
            chrono::DateTime::parse_from_rfc3339(s)
                .map_err(io::Error::other)?
                .into(),
        )),
    }
}

fn endpoints(v: &Value) -> Vec<std::net::SocketAddr> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| a.as_str()?.parse::<std::net::SocketAddr>().ok())
        .filter(|a| a.port() != 0)
        .take(32)
        .collect()
}

impl Peer {
    fn parse(v: &Value) -> io::Result<Self> {
        let addresses = prefixes(&v["Addresses"])?;
        let allowed = if v["AllowedIPs"].is_null() {
            addresses.clone()
        } else {
            prefixes(&v["AllowedIPs"])?
        };
        let mut api = [None, None];
        let mut dns = v["Cap"].as_u64().unwrap_or(0) >= 26;
        for service in v["Hostinfo"]["Services"].as_array().into_iter().flatten() {
            let port = service["Port"]
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p > 0);
            match service["Proto"].as_str() {
                Some("peerapi4") => api[0] = port,
                Some("peerapi6") => api[1] = port,
                Some("peerapi-dns-proxy") if port.is_some() => dns = true,
                _ => (),
            }
        }
        Ok(Self {
            key: key(&v["Key"], "nodekey:")?,
            disco: key(&v["DiscoKey"], "discokey:").ok(),
            endpoints: endpoints(&v["Endpoints"]),
            region: v["HomeDERP"]
                .as_u64()
                .or_else(|| {
                    v["DERP"]
                        .as_str()?
                        .strip_prefix("127.3.3.40:")?
                        .parse()
                        .ok()
                })
                .unwrap_or_default(),
            name: name(v["Name"].as_str().unwrap_or_default()),
            addresses: addresses.iter().map(|p| p.addr).collect(),
            allowed,
            primary: prefixes(&v["PrimaryRoutes"])?,
            expires: expiry(&v["KeyExpiry"])?,
            disabled: v["UnsignedPeerAPIOnly"] == true
                || v["Expired"] == true
                || v["MachineAuthorized"] == false,
            offline: v["Online"] == false,
            api: if dns { api } else { [None, None] },
        })
    }

    fn active(&self) -> bool {
        !self.disabled
            && !self.offline
            && self.region != 0
            && self.expires.is_none_or(|t| t > SystemTime::now())
    }

    pub fn dns_name(&self) -> &str {
        &self.name
    }

    pub fn short_name(&self) -> &str {
        self.name
            .split_once('.')
            .map(|(short, _)| short)
            .unwrap_or(&self.name)
    }

    pub fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }

    pub fn is_online(&self) -> bool {
        !self.disabled && !self.offline && self.expires.is_none_or(|t| t > SystemTime::now())
    }

    pub fn is_exit_node(&self) -> bool {
        self.allowed.iter().any(|prefix| prefix.bits == 0)
    }

    pub fn advertised_routes(&self) -> Vec<String> {
        let mut routes = Vec::new();
        for prefix in &self.allowed {
            if prefix.bits == 0 {
                continue;
            }
            let host_bits = if prefix.addr.is_ipv4() { 32 } else { 128 };
            if prefix.bits == host_bits && self.addresses.contains(&prefix.addr) {
                continue;
            }
            let text = format!("{}/{}", prefix.addr, prefix.bits);
            if !routes.contains(&text) {
                routes.push(text);
            }
        }
        routes
    }
}

#[derive(Default, PartialEq)]
pub(super) struct Network {
    pub local: Vec<IpAddr>,
    pub self_hostname: String,
    pub self_dns_name: Option<String>,
    pub self_home_derp: Option<u64>,
    pub tailnet: Option<String>,
    pub key_expiry_rfc3339: Option<String>,
    pub regions: BTreeMap<u64, DerpRegion>,
    peers: BTreeMap<u64, Peer>,
    by_ip: BTreeMap<IpAddr, u64>,
    by_name: BTreeMap<String, Option<u64>>,
    subnets_by_peer: Vec<(IpPrefix, u64)>,
    exits: Vec<u64>,
    exit: Option<String>,
    allow_lan_access: bool,
    subnets: bool,
    dns: Value,
    lan: Vec<IpPrefix>,
    expires: Option<SystemTime>,
}

impl Network {
    pub fn new(option: &TailscaleOutbound) -> Self {
        let allow_lan_access = option.exit_node_allow_lan_access == Some(true);
        let lan = if option.exit_node.is_some() && allow_lan_access {
            crate::dns::private_networks()
        } else {
            Vec::new()
        };
        Self {
            self_hostname: option
                .hostname
                .clone()
                .unwrap_or_else(|| "billow".to_string()),
            lan,
            exit: option.exit_node.as_deref().map(name),
            allow_lan_access,
            subnets: option.accept_routes == Some(true),
            ..Default::default()
        }
    }

    pub fn update(&mut self, v: &Value, local_key: Key) -> io::Result<()> {
        if !v["TKAInfo"].is_null() && v["TKAInfo"]["Disabled"] != true {
            return Err(io::Error::other(
                "Tailnet Lock requires signed node verification",
            ));
        }
        if !v["DNSConfig"].is_null() {
            self.dns = v["DNSConfig"].clone();
        }
        if let Some(domain) = v["Domain"].as_str().filter(|s| !s.is_empty()) {
            self.tailnet = Some(name(domain));
        } else if self.tailnet.is_none() {
            if let Some(domain) = self.dns["Domains"]
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                self.tailnet = Some(name(domain));
            }
        }
        if !v["Node"].is_null() {
            let node = &v["Node"];
            if node["Expired"] == true
                || node["MachineAuthorized"] == false
                || key(&node["Key"], "nodekey:")? != local_key
            {
                return Err(io::Error::other("Tailscale device no longer authorized"));
            }
            self.local = prefixes(&node["Addresses"])?
                .into_iter()
                .map(|p| p.addr)
                .collect();
            self.expires = expiry(&node["KeyExpiry"])?;
            self.key_expiry_rfc3339 = match node["KeyExpiry"].as_str() {
                None | Some("0001-01-01T00:00:00Z") => None,
                Some(s) => Some(s.to_string()),
            };
            if let Some(dns_name) = node["Name"].as_str().filter(|s| !s.is_empty()) {
                let normalized = name(dns_name);
                if self.tailnet.is_none() {
                    if let Some((_, suffix)) = normalized.split_once('.') {
                        if !suffix.is_empty() {
                            self.tailnet = Some(suffix.to_string());
                        }
                    }
                }
                self.self_dns_name = Some(normalized);
            }
            if let Some(hostname) = node["Hostinfo"]["Hostname"]
                .as_str()
                .filter(|s| !s.is_empty())
            {
                self.self_hostname = hostname.to_string();
            }
            if let Some(home) = node["HomeDERP"]
                .as_u64()
                .filter(|id| *id != 0)
                .or_else(|| {
                    node["DERP"]
                        .as_str()?
                        .strip_prefix("127.3.3.40:")?
                        .parse()
                        .ok()
                        .filter(|id: &u64| *id != 0)
                })
            {
                self.self_home_derp = Some(home);
            }
        }
        if !self.valid() {
            return Err(io::Error::other(
                "missing or expired Tailscale device address",
            ));
        }
        if let Some(regions) = v["DERPMap"]["Regions"].as_object() {
            self.regions.clear();
            for (id, region) in regions {
                let Ok(id) = id.parse() else { continue };
                let code = region["RegionCode"]
                    .as_str()
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let region_name = region["RegionName"]
                    .as_str()
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let avoid = region["Avoid"] == true;
                let mut nodes = Vec::new();
                for n in region["Nodes"].as_array().into_iter().flatten() {
                    let Some(host) = n["HostName"].as_str() else {
                        continue;
                    };
                    if host.is_empty()
                        || !host
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b))
                    {
                        continue;
                    }
                    let stun_only = n["STUNOnly"] == true;
                    let derp_port = if stun_only {
                        None
                    } else {
                        match n["DERPPort"].as_i64().unwrap_or(0) {
                            0 => Some(443),
                            p @ 1..=65535 => Some(p as u16),
                            _ => None,
                        }
                    };
                    let stun_port = match n["STUNPort"].as_i64().unwrap_or(0) {
                        0 => Some(3478),
                        p @ 1..=65535 => Some(p as u16),
                        _ => None,
                    };
                    if derp_port.is_none() && stun_port.is_none() {
                        continue;
                    }
                    let ipv4 = n["IPv4"]
                        .as_str()
                        .and_then(|s| s.parse::<Ipv4Addr>().ok())
                        .filter(|ip| !ip.is_unspecified() && !ip.is_multicast());
                    let ipv6 = n["IPv6"]
                        .as_str()
                        .and_then(|s| s.parse::<Ipv6Addr>().ok())
                        .filter(|ip| !ip.is_unspecified() && !ip.is_multicast());
                    nodes.push(DerpNode {
                        host: host.to_string(),
                        ipv4,
                        ipv6,
                        derp_port,
                        stun_port,
                        stun_only,
                    });
                }
                if !nodes.is_empty() {
                    self.regions.insert(
                        id,
                        DerpRegion {
                            id,
                            code,
                            name: region_name,
                            avoid,
                            nodes,
                        },
                    );
                }
            }
        }
        if v["Peers"].is_array() {
            self.peers.clear();
        }
        for field in ["Peers", "PeersChanged"] {
            for p in v[field].as_array().into_iter().flatten() {
                let id = p["ID"]
                    .as_u64()
                    .ok_or_else(|| io::Error::other("missing peer ID"))?;
                self.peers.insert(id, Peer::parse(p)?);
            }
        }
        for id in v["PeersRemoved"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_u64)
        {
            self.peers.remove(&id);
        }
        // Keep the steady-state IP packet path independent of tailnet size.
        // Keepalives and online-only updates leave these indices intact.
        if ["Peers", "PeersChanged", "PeersRemoved"]
            .iter()
            .any(|k| v[k].is_array())
        {
            self.by_ip.clear();
            self.by_name.clear();
            self.subnets_by_peer.clear();
            self.exits.clear();
            for (&id, peer) in &self.peers {
                for &ip in &peer.addresses {
                    self.by_ip.insert(ip, id);
                }
                let mut names = vec![peer.name.as_str()];
                if let Some((short, _)) = peer.name.split_once('.') {
                    names.push(short);
                }
                for name in names.into_iter().filter(|n| !n.is_empty()) {
                    self.by_name
                        .entry(name.to_owned())
                        .and_modify(|v| *v = None)
                        .or_insert(Some(id));
                }
                for &prefix in &peer.allowed {
                    if prefix.bits == 0 {
                        self.exits.push(id);
                    } else if !(prefix.bits == if prefix.addr.is_ipv4() { 32 } else { 128 }
                        && peer.addresses.contains(&prefix.addr))
                    {
                        self.subnets_by_peer.push((prefix, id));
                    }
                }
            }
        }
        for patch in v["PeersChangedPatch"].as_array().into_iter().flatten() {
            let Some(peer) = patch["NodeID"]
                .as_u64()
                .and_then(|id| self.peers.get_mut(&id))
            else {
                continue;
            };
            if let Some(region) = patch["DERPRegion"].as_u64().filter(|id| *id != 0) {
                peer.region = region
            }
            if !patch["Key"].is_null() {
                peer.key = key(&patch["Key"], "nodekey:")?
            }
            if !patch["DiscoKey"].is_null() {
                peer.disco = key(&patch["DiscoKey"], "discokey:").ok();
            }
            if patch["Endpoints"].is_array() {
                peer.endpoints = endpoints(&patch["Endpoints"]);
            }
            if !patch["KeyExpiry"].is_null() {
                peer.expires = expiry(&patch["KeyExpiry"])?
            }
            if let Some(online) = patch["Online"].as_bool() {
                peer.offline = !online;
            }
        }
        if let Some(changes) = v["OnlineChange"].as_object() {
            for (id, status) in changes {
                if let Some(p) = id.parse().ok().and_then(|id: u64| self.peers.get_mut(&id)) {
                    p.offline = status == &false;
                }
            }
        }
        Ok(())
    }

    pub fn valid(&self) -> bool {
        !self.local.is_empty() && self.expires.is_none_or(|t| t > SystemTime::now())
    }

    pub fn derp_endpoints(&self, region: u64) -> Vec<(String, u16)> {
        self.regions
            .get(&region)
            .map(|r| {
                r.nodes
                    .iter()
                    .filter(|n| !n.stun_only)
                    .filter_map(|n| Some((n.host.clone(), n.derp_port?)))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn stun_nodes(
        &self,
        preferred_region: Option<u64>,
    ) -> Vec<(u64, String, Option<Ipv4Addr>, Option<Ipv6Addr>, u16)> {
        let mut regions: Vec<&DerpRegion> = self.regions.values().collect();
        regions.sort_by_key(|r| {
            let is_preferred = preferred_region.is_some_and(|pref| pref == r.id);
            (!is_preferred, r.avoid, r.id)
        });
        let mut out = Vec::new();
        for region in regions {
            for node in &region.nodes {
                if let Some(stun_port) = node.stun_port {
                    out.push((
                        region.id,
                        node.host.clone(),
                        node.ipv4,
                        node.ipv6,
                        stun_port,
                    ));
                }
            }
        }
        out
    }

    pub fn region_info(&self, region: u64) -> Option<(&str, &str)> {
        self.regions
            .get(&region)
            .map(|r| (r.code.as_str(), r.name.as_str()))
    }

    pub fn peers(&self) -> impl Iterator<Item = &Peer> {
        self.peers.values()
    }

    pub fn peer_by_key(&self, peer_key: &Key) -> Option<&Peer> {
        self.peers.values().find(|p| p.key == *peer_key)
    }

    pub fn active_exit_peer(&self) -> Option<&Peer> {
        self.exit_peer(false).or_else(|| self.exit_peer(true))
    }

    pub fn allow_lan_access(&self) -> bool {
        self.allow_lan_access
    }

    pub fn inferred_tailnet(&self) -> Option<String> {
        if let Some(domain) = &self.tailnet {
            return Some(domain.clone());
        }
        if let Some(dns_name) = &self.self_dns_name {
            if let Some((_, suffix)) = dns_name.split_once('.') {
                if !suffix.is_empty() {
                    return Some(suffix.to_string());
                }
            }
        }
        for peer in self.peers.values() {
            if let Some((_, suffix)) = peer.name.split_once('.') {
                if !suffix.is_empty() {
                    return Some(suffix.to_string());
                }
            }
        }
        None
    }

    fn named(&self, host: &str) -> Option<&Peer> {
        self.peers.get(&self.by_name.get(host).copied().flatten()?)
    }

    pub fn lookup(&self, host: &str) -> Option<Vec<IpAddr>> {
        let host = name(host);
        if self.by_name.contains_key(&host) {
            let peer = self.named(&host).filter(|p| p.active());
            return Some(
                peer.into_iter()
                    .flat_map(|p| {
                        p.addresses
                            .iter()
                            .copied()
                            .filter(|ip| self.route(*ip).is_some_and(|r| r.key == p.key))
                    })
                    .collect(),
            );
        }
        let records: Vec<IpAddr> = self.dns["ExtraRecords"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| r["Name"].as_str().is_some_and(|s| name(s) == host))
            .filter_map(|r| r["Value"].as_str()?.parse().ok())
            .collect();
        (!records.is_empty()).then_some(records)
    }

    pub fn resolvers(&self, host: &str) -> Vec<std::net::SocketAddr> {
        let host = name(host);
        let split = self.dns["Routes"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(suffix, v)| (name(suffix), v))
            .filter(|(suffix, _)| host == *suffix || host.ends_with(&format!(".{suffix}")))
            .max_by_key(|(suffix, _)| suffix.len());
        let servers = match split {
            Some((_, servers)) => servers,
            None if !host.contains('.') || host.ends_with(".ts.net") => return vec![],
            None => &self.dns["Resolvers"],
        };
        let use_exit = self.exit_dns(&host).is_some();
        servers
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| {
                if use_exit && r["UseWithExitNode"] != true {
                    return None;
                }
                let addr = r["Addr"].as_str()?;
                addr.parse()
                    .ok()
                    .or_else(|| Some(std::net::SocketAddr::new(addr.parse().ok()?, 53)))
            })
            .collect()
    }

    pub fn allows_lan(&self, ip: IpAddr) -> bool {
        let private = match ip {
            IpAddr::V4(v4) => v4.is_private(),
            IpAddr::V6(v6) => v6.is_unique_local(),
        };
        private
            && self.lan.iter().any(|r| r.contains(ip))
            && self.route(ip).is_some_and(|p| {
                !p.addresses.contains(&ip)
                    && p.allowed.iter().all(|r| r.bits == 0 || !r.contains(ip))
            })
    }

    pub fn route(&self, ip: IpAddr) -> Option<&Peer> {
        if !self.valid()
            || self.local.contains(&ip)
            || ip.is_loopback()
            || ip.is_multicast()
            || ip.is_unspecified()
        {
            return None;
        }
        if let Some(p) = self.by_ip.get(&ip).and_then(|id| self.peers.get(id)) {
            return (p.active() && p.allowed.iter().any(|r| r.bits != 0 && r.contains(ip)))
                .then_some(p);
        }
        if match ip {
            IpAddr::V4(a) => {
                u32::from(a) >> 22 == u32::from(std::net::Ipv4Addr::new(100, 64, 0, 0)) >> 22
            }
            IpAddr::V6(a) => a.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
        } {
            return None;
        }
        let subnet = self
            .subnets_by_peer
            .iter()
            .filter(|(prefix, _)| prefix.contains(ip))
            .map(|(prefix, id)| {
                let p = &self.peers[id];
                ((prefix.bits, p.primary.contains(prefix), p.active()), p)
            })
            .max_by_key(|(rank, _)| *rank);
        if let Some((_, p)) = subnet {
            return (self.subnets && p.active()).then_some(p);
        }
        self.exit_peer(ip.is_ipv6())
    }

    fn exit_peer(&self, v6: bool) -> Option<&Peer> {
        let exit = self.exit.as_deref()?;
        let advertised = |p: &Peer| {
            p.active()
                && p.allowed
                    .iter()
                    .any(|r| r.bits == 0 && r.addr.is_ipv6() == v6)
        };
        let p = if exit == "auto:any" {
            self.exits
                .iter()
                .map(|id| &self.peers[id])
                .find(|p| advertised(p))?
        } else if let Ok(addr) = exit.parse::<IpAddr>() {
            self.peers.get(self.by_ip.get(&addr)?)?
        } else {
            self.named(exit)?
        };
        advertised(p).then_some(p)
    }

    pub fn exit_dns(&self, host: &str) -> Option<std::net::SocketAddr> {
        let host = name(host);
        if !host.contains('.') || host.ends_with(".ts.net") {
            return None;
        }
        let peer = self.exit_peer(false).or_else(|| self.exit_peer(true))?;
        peer.addresses.iter().find_map(|&ip| {
            let port = peer.api[usize::from(ip.is_ipv6())]?;
            if !self.local.iter().any(|a| a.is_ipv4() == ip.is_ipv4())
                || self.route(ip)?.key != peer.key
            {
                return None;
            }
            Some(std::net::SocketAddr::new(ip, port))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn node(id: u8) -> String {
        format!("nodekey:{}", hex::encode([id; 32]))
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn map() -> Network {
        let mut net = Network::default();
        net.update(&json!({
            "Node":{"Key":node(1),"Addresses":["100.64.0.1/32"]},
            "Peers":[
                {"ID":2,"Name":"office.hq.ts.net.","Key":node(2),"Addresses":["100.64.0.2/32"],"DERP":"127.3.3.40:2",
                 "Cap":113,"Hostinfo":{"Services":[{"Proto":"peerapi4","Port":5000}]},
                 "AllowedIPs":["100.64.0.2/32","10.0.0.0/8","0.0.0.0/0"]},
                {"ID":3,"Name":"nas.hq.ts.net.","Key":node(3),"Addresses":["100.64.0.3/32"],"HomeDERP":3,
                 "AllowedIPs":["100.64.0.3/32","10.1.0.0/16"]}
            ],
            "DNSConfig":{"Routes":{"corp":[{"Addr":"10.0.0.1"}],"lab.corp":[{"Addr":"10.1.0.2:5353"}]},
              "Resolvers":[{"Addr":"100.64.0.2"}]}
        }),[1;32]).unwrap();
        net
    }

    #[test]
    fn explicit_routes_select_longest_prefix_and_only_an_advertised_exit() {
        let mut net = map();
        assert_eq!(net.lookup("OFFICE."), Some(vec![ip("100.64.0.2")]));
        assert!(net.route(ip("10.1.3.4")).is_none());
        assert!(net.route(ip("203.0.113.1")).is_none());
        net.exit = Some("nas".into());
        assert!(net.route(ip("203.0.113.1")).is_none());
        net.exit = Some("office".into());
        assert_eq!(
            net.exit_dns("example.net").unwrap().to_string(),
            "100.64.0.2:5000"
        );
        assert!(net.exit_dns("unknown.hq.ts.net").is_none());
        assert!(net.route(ip("10.1.3.4")).is_none());
        net.subnets = true;
        assert_eq!(net.route(ip("10.1.3.4")).unwrap().key, [3; 32]);
        assert_eq!(net.route(ip("10.2.3.4")).unwrap().key, [2; 32]);
        assert_eq!(net.route(ip("203.0.113.1")).unwrap().key, [2; 32]);
        assert!(net.route(ip("2001:db8::1")).is_none());
        assert!(net.route(ip("100.99.0.9")).is_none());
        assert!(!net.allows_lan(ip("192.168.1.3")));
        net.lan = vec![
            IpPrefix::parse("192.168.1.0/24").unwrap(),
            IpPrefix::parse("10.0.0.0/8").unwrap(),
        ];
        assert!(net.allows_lan(ip("192.168.1.3")));
        assert!(!net.allows_lan(ip("192.168.2.3")));
        assert!(!net.allows_lan(ip("10.1.3.4")));
    }

    #[test]
    fn revocations_and_expiry_cannot_be_undone_by_online_changes() {
        let mut net = map();
        net.exit = Some("100.64.0.2".into());
        net.update(
            &json!({"PeersChangedPatch":[{"NodeID":2,"KeyExpiry":"2020-01-01T00:00:00Z"}]}),
            [1; 32],
        )
        .unwrap();
        net.update(
            &json!({"OnlineChange":{"2":true},"PeersRemoved":[3]}),
            [1; 32],
        )
        .unwrap();
        assert!(net.route(ip("100.64.0.2")).is_none());
        assert!(net.route(ip("203.0.113.1")).is_none());
        assert!(net.lookup("nas").is_none());
        assert!(net
            .update(&json!({"Node":{"Key":node(1),"Expired":true}}), [1; 32])
            .is_err());
        assert!(net
            .update(&json!({"TKAInfo":{"Head":"locked"}}), [1; 32])
            .is_err());
    }

    #[test]
    fn split_dns_routes_take_priority_and_unknown_machine_names_stay_private() {
        let net = map();
        assert_eq!(
            net.resolvers("device.LAB.corp.")[0].to_string(),
            "10.1.0.2:5353"
        );
        assert_eq!(net.resolvers("example.com")[0].to_string(), "100.64.0.2:53");
        assert!(net.resolvers("absent").is_empty());
        assert!(net.resolvers("absent.hq.ts.net").is_empty());
    }

    #[test]
    fn derp_map_preserves_region_and_stun_metadata() {
        let mut net = Network::default();
        net.update(
            &json!({
                "Domain": "example.ts.net",
                "Node": {
                    "Key": node(1),
                    "Name": "laptop.example.ts.net.",
                    "HomeDERP": 2,
                    "Hostinfo": {"Hostname": "laptop"},
                    "Addresses": ["100.64.0.1/32"]
                },
                "DERPMap": {
                    "Regions": {
                        "1": {
                            "RegionCode": "nyc",
                            "RegionName": "New York City",
                            "Avoid": true,
                            "Nodes": [
                                {"HostName": "derp1.example", "DERPPort": 443, "STUNPort": -1}
                            ]
                        },
                        "2": {
                            "RegionCode": "tok",
                            "RegionName": "Tokyo",
                            "Nodes": [
                                {"HostName": "derp2.example", "IPv4": "203.0.113.2", "DERPPort": 0, "STUNPort": 0},
                                {"HostName": "stun2.example", "IPv4": "203.0.113.3", "STUNOnly": true, "STUNPort": 13478}
                            ]
                        }
                    }
                }
            }),
            [1; 32],
        )
        .unwrap();
        assert_eq!(net.self_hostname, "laptop");
        assert_eq!(net.self_dns_name.as_deref(), Some("laptop.example.ts.net"));
        assert_eq!(net.inferred_tailnet().as_deref(), Some("example.ts.net"));
        assert_eq!(net.self_home_derp, Some(2));
        assert_eq!(net.region_info(2), Some(("tok", "Tokyo")));
        assert_eq!(
            net.derp_endpoints(2),
            vec![("derp2.example".to_string(), 443)]
        );
        let stun = net.stun_nodes(Some(2));
        assert_eq!(stun.len(), 2);
        assert_eq!(stun[0].1, "derp2.example");
        assert_eq!(stun[0].4, 3478);
        assert_eq!(stun[1].1, "stun2.example");
        assert_eq!(stun[1].4, 13478);
    }
}
