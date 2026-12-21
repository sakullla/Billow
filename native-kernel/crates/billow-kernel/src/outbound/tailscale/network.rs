//! Build routes only from the authenticated map. An exit route cannot override
//! an unapproved peer, an unknown tailnet address or a disabled subnet route.
use super::control::{key, Key};
use crate::{outbound::ipstack::IpPrefix, proxies::TailscaleOutbound};
use serde_json::Value;
use std::{collections::BTreeMap, io, net::IpAddr, time::SystemTime};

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
}

#[derive(Default, PartialEq)]
pub(super) struct Network {
    pub local: Vec<IpAddr>,
    pub regions: BTreeMap<u64, Vec<(String, u16)>>,
    peers: BTreeMap<u64, Peer>,
    by_ip: BTreeMap<IpAddr, u64>,
    by_name: BTreeMap<String, Option<u64>>,
    subnets_by_peer: Vec<(IpPrefix, u64)>,
    exits: Vec<u64>,
    exit: Option<String>,
    subnets: bool,
    dns: Value,
    lan: Vec<IpPrefix>,
    expires: Option<SystemTime>,
}

impl Network {
    pub fn new(option: &TailscaleOutbound) -> Self {
        let lan = if option.exit_node.is_some() && option.exit_node_allow_lan_access == Some(true) {
            crate::dns::private_networks()
        } else {
            Vec::new()
        };
        Self {
            lan,
            exit: option.exit_node.as_deref().map(name),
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
                let mut endpoints = Vec::new();
                for n in region["Nodes"].as_array().into_iter().flatten() {
                    if n["STUNOnly"] == true {
                        continue;
                    }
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
                    let port = match n["DERPPort"].as_i64().unwrap_or(0) {
                        0 => 443,
                        n @ 1..=65535 => n as u16,
                        _ => continue,
                    };
                    endpoints.push((host.to_string(), port));
                }
                if !endpoints.is_empty() {
                    self.regions.insert(id, endpoints);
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
}
