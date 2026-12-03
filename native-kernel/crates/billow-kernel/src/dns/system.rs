//! Discover system DNS uplinks without asking the system resolver to resolve
//! a name, which could route the same query back into the tunnel.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

pub(super) async fn servers() -> Vec<SocketAddr> {
    static CACHE: tokio::sync::Mutex<Option<(Instant, Vec<SocketAddr>)>> =
        tokio::sync::Mutex::const_new(None);
    let mut cache = CACHE.lock().await;
    if let Some((at, servers)) = cache.as_ref() {
        if at.elapsed() < Duration::from_secs(30) {
            return servers.clone();
        }
    }
    let mut servers = tokio::task::spawn_blocking(discover).await.unwrap_or_default();
    servers.retain(|addr| !addr.ip().is_loopback() && !addr.ip().is_unspecified());
    let mut seen = std::collections::HashSet::new();
    servers.retain(|addr| seen.insert(*addr));
    *cache = Some((Instant::now(), servers.clone()));
    servers
}

#[cfg(target_os = "macos")]
fn discover() -> Vec<SocketAddr> {
    let Ok(output) = std::process::Command::new("/usr/sbin/scutil").arg("--dns").output() else {
        return Vec::new();
    };
    if output.status.success() {
        parse_scutil(&String::from_utf8_lossy(&output.stdout))
    } else {
        Vec::new()
    }
}

#[cfg(any(target_os = "macos", test))]
fn parse_scutil(text: &str) -> Vec<SocketAddr> {
    use std::net::{IpAddr, SocketAddrV6};

    let mut addresses = Vec::new();
    for block in text.split("resolver #").skip(1) {
        let scope = block.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            if key.trim() != "if_index" {
                return None;
            }
            let (index, name) = value.trim().split_once(' ')?;
            Some((index.parse::<u32>().ok()?, name.trim().trim_matches(['(', ')'])))
        });
        if scope.is_some_and(|(_, name)| {
            name == "lo0" || ["utun", "tun", "tap", "ipsec", "ppp", "wg"].iter().any(|prefix| name.starts_with(prefix))
        }) {
            continue;
        }
        for line in block.lines() {
            let Some((key, value)) = line.split_once(':') else { continue };
            if !key.trim().starts_with("nameserver[") {
                continue;
            }
            let value = value.trim().split('%').next().unwrap_or_default();
            match value.parse::<IpAddr>() {
                Ok(IpAddr::V6(ip)) if ip.is_unicast_link_local() => {
                    if let Some((index, _)) = scope {
                        addresses.push(SocketAddrV6::new(ip, 53, 0, index).into());
                    }
                }
                Ok(ip) => addresses.push(SocketAddr::new(ip, 53)),
                Err(_) => {}
            }
        }
    }
    addresses
}

#[cfg(target_os = "linux")]
fn discover() -> Vec<SocketAddr> {
    let read = |path| {
        std::fs::read_to_string(path).unwrap_or_default().lines().filter_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next()? == "nameserver").then_some(())?;
            let ip: std::net::IpAddr = fields.next()?.parse().ok()?;
            (!ip.is_loopback()).then_some(SocketAddr::new(ip, 53))
        }).collect::<Vec<_>>()
    };
    let configured = read("/etc/resolv.conf");
    if configured.is_empty() { read("/run/systemd/resolve/resolv.conf") } else { configured }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn discover() -> Vec<SocketAddr> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_discovery_keeps_physical_dns_and_skips_tunnel_resolvers() {
        let text = "DNS configuration\nresolver #1\n  nameserver[0] : 198.18.0.2\n  if_index : 20 (utun4)\n\nDNS configuration (for scoped queries)\nresolver #1\n  nameserver[0] : 192.168.1.1\n  nameserver[1] : fe80::1%en0\n  if_index : 11 (en0)\n";
        assert_eq!(parse_scutil(text), ["192.168.1.1:53".parse().unwrap(), "[fe80::1%11]:53".parse().unwrap()]);
    }
}
