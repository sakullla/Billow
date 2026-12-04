//! Discover system DNS uplinks without asking the system resolver to resolve
//! a name, which could route the same query back into the tunnel.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::OnceCell;

#[cfg(target_os = "android")]
pub(super) mod android;

const UPLINK_TTL: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct Uplinks {
    snapshot: Mutex<Arc<OnceCell<Snapshot>>>,
}

struct Snapshot {
    discovered: Instant,
    servers: Vec<SocketAddr>,
}

impl Uplinks {
    pub(super) fn reset(&self) {
        // An old discovery can finish for its original caller without
        // populating the cache for the new network.
        *self.snapshot.lock().unwrap_or_else(|e| e.into_inner()) = Arc::default();
    }

    pub(super) async fn servers(&self) -> Vec<SocketAddr> {
        self.load_with(discover_now).await
    }

    async fn load_with<F, Fut>(&self, discover: F) -> Vec<SocketAddr>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Vec<SocketAddr>>,
    {
        let snapshot = {
            let mut slot = self.snapshot.lock().unwrap_or_else(|e| e.into_inner());
            if slot
                .get()
                .is_some_and(|s| s.servers.is_empty() || s.discovered.elapsed() >= UPLINK_TTL)
            {
                *slot = Arc::default();
            }
            slot.clone()
        };
        let value = snapshot
            .get_or_init(|| async {
                let mut servers = discover().await;
                let mut seen = std::collections::HashSet::new();
                servers.retain(|addr| {
                    !addr.ip().is_loopback() && !addr.ip().is_unspecified() && seen.insert(*addr)
                });
                Snapshot {
                    discovered: Instant::now(),
                    servers,
                }
            })
            .await;
        value.servers.clone()
    }
}

pub(crate) async fn discover_now() -> Vec<SocketAddr> {
    tokio::task::spawn_blocking(discover).await.unwrap_or_default()
}

#[cfg(target_os = "macos")]
fn discover() -> Vec<SocketAddr> {
    let Ok(output) = std::process::Command::new("/usr/sbin/scutil")
        .arg("--dns")
        .output()
    else {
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
            Some((
                index.parse::<u32>().ok()?,
                name.trim().trim_matches(['(', ')']),
            ))
        });
        if scope.is_some_and(|(_, name)| {
            name == "lo0"
                || ["utun", "tun", "tap", "ipsec", "ppp", "wg"]
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
        }) {
            continue;
        }
        for line in block.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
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

#[cfg(any(target_os = "linux", target_os = "ios"))]
fn discover() -> Vec<SocketAddr> {
    let configured =
        parse_resolv_conf(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default());
    #[cfg(target_os = "linux")]
    if configured.is_empty() {
        return parse_resolv_conf(
            &std::fs::read_to_string("/run/systemd/resolve/resolv.conf").unwrap_or_default(),
        );
    }
    configured
}

#[cfg(any(target_os = "linux", target_os = "ios", all(test, unix)))]
fn parse_resolv_conf(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next()? == "nameserver").then_some(())?;
            let spec = fields.next()?;
            let (address, zone) = spec
                .split_once('%')
                .map_or((spec, None), |(a, z)| (a, Some(z)));
            let ip: std::net::IpAddr = address.parse().ok()?;
            if ip.is_loopback() || ip.is_unspecified() {
                return None;
            }
            #[cfg(target_os = "ios")]
            if ip == std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 1)) {
                // ProviderSupport.networkSettings installs the packet-tunnel DNS here.
                return None;
            }
            match (ip, zone) {
                (std::net::IpAddr::V6(ip), Some(zone)) => {
                    let scope = zone.parse::<u32>().ok().or_else(|| {
                        let name = std::ffi::CString::new(zone).ok()?;
                        Some(unsafe { libc::if_nametoindex(name.as_ptr()) })
                    })?;
                    (scope != 0).then(|| std::net::SocketAddrV6::new(ip, 53, 0, scope).into())
                }
                (_, None) => Some(SocketAddr::new(ip, 53)),
                _ => None,
            }
        })
        .collect()
}

#[cfg(windows)]
pub(in crate::dns) mod windows;
#[cfg(windows)]
use windows::discover;

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "ios", windows)))]
fn discover() -> Vec<SocketAddr> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reset_during_discovery_keeps_new_network_independent() {
        let cache = Uplinks::default();
        let old: SocketAddr = "192.0.2.1:53".parse().unwrap();
        let new: SocketAddr = "192.0.2.2:53".parse().unwrap();
        let (release, held) = tokio::sync::oneshot::channel();
        let lookup = cache.load_with(|| async {
            held.await.unwrap();
            vec![old]
        });
        tokio::pin!(lookup);
        tokio::select! {
            biased;
            _ = &mut lookup => panic!("old discovery finished before release"),
            _ = std::future::ready(()) => {}
        }
        cache.reset();
        assert_eq!(cache.load_with(|| async { vec![new, new] }).await, [new]);
        release.send(()).unwrap();
        assert_eq!(lookup.await, [old]);
        assert_eq!(
            cache
                .load_with(|| async { panic!("old discovery replaced the new snapshot") })
                .await,
            [new]
        );
    }

    #[tokio::test]
    async fn missing_uplinks_are_discovered_again_on_the_next_question() {
        let cache = Uplinks::default();
        let unavailable = ["127.0.0.1:53", "[::]:53"].map(|a| a.parse().unwrap());
        assert!(cache
            .load_with(|| async { unavailable.to_vec() })
            .await
            .is_empty());
        let usable: SocketAddr = "192.0.2.82:53".parse().unwrap();
        assert_eq!(cache.load_with(|| async { vec![usable] }).await, [usable]);
    }

    #[cfg(unix)]
    #[test]
    fn resolver_file_preserves_scoped_ipv6_and_ignores_stubs() {
        let text = "# nameserver 192.0.2.1\nnameserver 127.0.0.53\nnameserver fe80::1%7\nnameserver 192.0.2.2 # wifi\nsearch test";
        assert_eq!(
            parse_resolv_conf(text),
            [
                "[fe80::1%7]:53".parse().unwrap(),
                "192.0.2.2:53".parse().unwrap()
            ]
        );
    }

    #[cfg(not(target_os = "android"))] // This fixture injects discovered UDP endpoints.
    #[tokio::test]
    async fn dns_change_routes_the_same_question_to_the_new_system_server() {
        use crate::dns::{
            encode_message, fake_answer, parse_query, read_dns_stream, write_dns_stream,
            DNS_MAX_MESSAGE,
        };
        use tokio::net::{TcpListener, UdpSocket};

        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config = format!(
            "mixed-port: {port}\nipv6: false\ndns: {{enable: true, nameserver: [system]}}\n"
        );
        let (mut kernel, _) =
            crate::Kernel::start_from_yaml(&config, None, crate::Limits::default()).unwrap();
        let dns = kernel.dns().unwrap();
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpListener::bind(second.local_addr().unwrap())
            .await
            .unwrap();
        // Install controlled OS-discovery results. All subsequent queries use
        // the real cache, network-event handler and UDP/TCP data paths.
        let install = |addr| {
            let cache = dns.resolver.system_uplinks.snapshot.lock().unwrap();
            assert!(cache
                .set(Snapshot {
                    discovered: Instant::now(),
                    servers: vec![addr]
                })
                .is_ok());
        };
        install(first.local_addr().unwrap());
        let old = "192.0.2.1".parse().unwrap();
        let new = "192.0.2.2".parse().unwrap();
        let peers = async {
            let mut buf = [0u8; 512];
            let (n, peer) = first.recv_from(&mut buf).await.unwrap();
            let q = parse_query(&buf[..n]).unwrap();
            let question = q.question.unwrap();
            let reply = fake_answer(q.id, &question, old, 300);
            first
                .send_to(&encode_message(&reply, &question, 0, DNS_MAX_MESSAGE), peer)
                .await
                .unwrap();

            let (n, peer) = second.recv_from(&mut buf).await.unwrap();
            let q = parse_query(&buf[..n]).unwrap();
            let question = q.question.unwrap();
            let stray = fake_answer(q.id.wrapping_add(1), &question, old, 300);
            second
                .send_to(&encode_message(&stray, &question, 0, DNS_MAX_MESSAGE), peer)
                .await
                .unwrap();
            let mut truncated = crate::dns::Message::empty_answer(q.id, &question);
            truncated.truncated = true;
            second
                .send_to(&encode_message(&truncated, &question, 0, DNS_MAX_MESSAGE), peer)
                .await
                .unwrap();
            let (mut stream, _) = tcp.accept().await.unwrap();
            let q = parse_query(&read_dns_stream(&mut stream).await.unwrap()).unwrap();
            let question = q.question.unwrap();
            let reply = fake_answer(q.id, &question, new, 300);
            write_dns_stream(&mut stream, &encode_message(&reply, &question, 0, DNS_MAX_MESSAGE))
                .await
                .unwrap();
        };
        let queries = async {
            assert_eq!(dns.resolve_one("roam.test").await, Some(old));
            kernel
                .control()
                .network_event(crate::network_lifecycle::NetworkEvent::Dns);
            install(second.local_addr().unwrap());
            assert_eq!(dns.resolve_one("roam.test").await, Some(new));
        };
        tokio::time::timeout(Duration::from_secs(4), async {
            tokio::join!(peers, queries);
        })
        .await
        .unwrap();
        kernel.stop().unwrap();
    }

    #[test]
    fn macos_discovery_keeps_physical_dns_and_skips_tunnel_resolvers() {
        let text = "DNS configuration\nresolver #1\n  nameserver[0] : 198.18.0.2\n  if_index : 20 (utun4)\n\nDNS configuration (for scoped queries)\nresolver #1\n  nameserver[0] : 192.168.1.1\n  nameserver[1] : fe80::1%en0\n  if_index : 11 (en0)\n";
        assert_eq!(
            parse_scutil(text),
            [
                "192.168.1.1:53".parse().unwrap(),
                "[fe80::1%11]:53".parse().unwrap()
            ]
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "temporarily writes the system hosts file on an isolated Windows runner"]
    async fn windows_dns_system_hosts_answers_queries() {
        use crate::dns::{
            build_query, dns_tcp_loop, parse_message, read_dns_stream, write_dns_stream, Question,
        };
        use std::io::Write;
        use std::path::PathBuf;

        struct RestoreHosts {
            path: PathBuf,
            original: Vec<u8>,
        }
        impl Drop for RestoreHosts {
            fn drop(&mut self) {
                std::fs::write(&self.path, &self.original).expect("restore the Windows hosts file");
            }
        }

        let path = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32/drivers/etc/hosts");
        let restore = RestoreHosts { original: std::fs::read(&path).unwrap(), path };
        let name = format!("billow-hosts-{}.test", std::process::id());
        let alias = format!("alias-{name}");
        writeln!(
            std::fs::OpenOptions::new().append(true).open(&restore.path).unwrap(),
            "\r\n192.0.2.41\t{} {alias}. # Billow test\r\n2001:db8::41 {name}\r",
            name.to_ascii_uppercase(),
        ).unwrap();
        for enabled in [true, false] {
            let yaml = format!(
                "mixed-port: 0\nipv6: true\ndns: {{enable: true, ipv6: true, use-system-hosts: {enabled}, nameserver: ['rcode://name_error']}}",
            );
            let (mut kernel, _) =
                crate::Kernel::start_from_yaml(&yaml, None, crate::Limits::default()).unwrap();
            let dns = kernel.dns().unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listen = listener.local_addr().unwrap();
            let (stop, stopped) = tokio::sync::watch::channel(false);
            let server = tokio::spawn(dns_tcp_loop(
                Arc::new(move || Some(dns.clone())),
                Arc::new(listener),
                stopped,
            ));
            let mut stream = tokio::net::TcpStream::connect(listen).await.unwrap();
            for (host, qtype, ip) in [(&alias, 1, "192.0.2.41"), (&name, 28, "2001:db8::41")] {
                let request = build_query(qtype, &Question { name: host.clone(), qtype });
                let reply = tokio::time::timeout(Duration::from_secs(3), async {
                    write_dns_stream(&mut stream, &request).await.unwrap();
                    read_dns_stream(&mut stream).await.unwrap()
                }).await.expect("DNS listener reply");
                let message = parse_message(&reply).unwrap();
                if enabled {
                    assert_eq!(message.ips(), [ip.parse::<std::net::IpAddr>().unwrap()]);
                } else {
                    assert_eq!(message.rcode, 3);
                    assert!(message.ips().is_empty());
                }
            }
            drop(stream);
            stop.send(true).unwrap();
            server.await.unwrap();
            kernel.stop().unwrap();
        }
    }
}
