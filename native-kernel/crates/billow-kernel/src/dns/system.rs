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
    servers: Arc<[SocketAddr]>,
}

impl Uplinks {
    pub(super) fn reset(&self) {
        // An old discovery can finish for its original caller without
        // populating the cache for the new network.
        *self.snapshot.lock().unwrap_or_else(|e| e.into_inner()) = Arc::default();
    }

    pub(super) async fn servers(&self, listener: Option<SocketAddr>) -> Arc<[SocketAddr]> {
        self.load_with(discover_now, listener).await
    }

    async fn load_with<F, Fut>(&self, discover: F, listener: Option<SocketAddr>) -> Arc<[SocketAddr]>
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
                servers.retain(|addr| usable_uplink(addr) && seen.insert(*addr));
                if let Some(listener) = listener {
                    exclude_listener(&mut servers, listener);
                }
                Snapshot {
                    discovered: Instant::now(),
                    servers: servers.into(),
                }
            })
            .await;
        value.servers.clone()
    }
}

pub(crate) fn usable_uplink(addr: &SocketAddr) -> bool {
    let ip = addr.ip().to_canonical();
    // Linux can use a loopback system resolver such as systemd-resolved.
    !ip.is_unspecified() && (cfg!(target_os = "linux") || !ip.is_loopback())
}

fn exclude_listener(servers: &mut Vec<SocketAddr>, listener: SocketAddr) {
    let listener_ip = listener.ip().to_canonical();
    let same_port = |server: &SocketAddr| server.port() == listener.port();
    if !listener_ip.is_unspecified() {
        servers.retain(|server| {
            if !same_port(server) || server.ip().to_canonical() != listener_ip {
                return true;
            }
            matches!((listener, *server), (SocketAddr::V6(bound), SocketAddr::V6(peer))
                if bound.scope_id() != 0 && bound.scope_id() != peer.scope_id())
        });
        return;
    }

    // Wildcard listeners also receive connections addressed to local IPs.
    // IPv6 wildcard listeners can receive IPv4 on dual-stack sockets.
    let covered = |server: &SocketAddr| {
        same_port(server) && (listener_ip.is_ipv6() || server.ip().to_canonical().is_ipv4())
    };
    servers.retain(|server| !covered(server) || !server.ip().to_canonical().is_loopback());
    if servers.iter().any(covered) {
        let _ = super::interface_addresses::visit_ip_addresses(|local| {
            let local = local.to_canonical();
            servers.retain(|server| !covered(server) || server.ip().to_canonical() != local);
        });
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
            if ip.is_unspecified() {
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
        let listener = Some("0.0.0.0:53".parse().unwrap());
        let lookup = cache.load_with(
            || async {
                held.await.unwrap();
                vec![old]
            },
            listener,
        );
        tokio::pin!(lookup);
        tokio::select! {
            biased;
            _ = &mut lookup => panic!("old discovery finished before release"),
            _ = std::future::ready(()) => {}
        }
        cache.reset();
        let stub = "127.0.0.53:53".parse().unwrap();
        let current = cache
            .load_with(|| async { vec![new, stub, new] }, listener)
            .await;
        assert_eq!(current.as_ref(), [new]);
        release.send(()).unwrap();
        assert_eq!(lookup.await.as_ref(), [old]);
        let cached = cache
            .load_with(
                || async { panic!("old discovery replaced the new snapshot") },
                listener,
            )
            .await;
        assert!(Arc::ptr_eq(&cached, &current));
    }

    #[tokio::test]
    async fn missing_uplinks_are_discovered_again_on_the_next_question() {
        let cache = Uplinks::default();
        let unavailable = ["0.0.0.0:53", "[::]:53"].map(|a| a.parse().unwrap());
        assert!(cache
            .load_with(|| async { unavailable.to_vec() }, None)
            .await
            .is_empty());
        let usable: SocketAddr = "192.0.2.82:53".parse().unwrap();
        assert_eq!(cache.load_with(|| async { vec![usable] }, None).await.as_ref(), [usable]);
    }

    #[cfg(unix)]
    #[test]
    fn resolver_file_preserves_stubs_and_scoped_ipv6_addresses() {
        let text = "# nameserver 192.0.2.1\nnameserver 127.0.0.53\nnameserver fe80::1%7\nnameserver 192.0.2.2 # wifi\nsearch test";
        assert_eq!(
            parse_resolv_conf(text),
            [
                "127.0.0.53:53".parse().unwrap(),
                "[fe80::1%7]:53".parse().unwrap(),
                "192.0.2.2:53".parse().unwrap()
            ]
        );
    }

    #[cfg(not(target_os = "android"))] // This fixture injects discovered UDP endpoints.
    #[tokio::test]
    async fn dns_change_uses_the_new_system_server_and_preserves_its_mapping() {
        use crate::dns::{
            build_query, encode_message, fake_answer, parse_message, parse_query, read_dns_stream,
            write_dns_stream, Question, DNS_MAX_MESSAGE, TYPE_A,
        };
        use tokio::net::{TcpListener, UdpSocket};

        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config = format!(
            "mixed-port: {port}\nipv6: false\ndns: {{enable: true, nameserver: [system], enhanced-mode: redir-host}}\n"
        );
        let (mut kernel, _) =
            crate::Kernel::start_from_yaml(&config, None, crate::Limits::default()).unwrap();
        let dns = kernel.dns().unwrap();
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let refused = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpListener::bind(second.local_addr().unwrap())
            .await
            .unwrap();
        // Install controlled OS-discovery results. All subsequent queries use
        // the real cache, network-event handler and UDP/TCP data paths.
        let install = |servers| {
            let cache = dns.resolver.system_uplinks.snapshot.lock().unwrap();
            assert!(cache
                .set(Snapshot {
                    discovered: Instant::now(),
                    servers
                })
                .is_ok());
        };
        install(Arc::from([first.local_addr().unwrap()]));
        let old = "192.0.2.1".parse().unwrap();
        let new = "192.0.2.2".parse().unwrap();
        let retried = "192.0.2.3".parse().unwrap();
        let query = |id, name: &str| build_query(id, &Question { name: name.into(), qtype: TYPE_A }, 0);
        let (started, received) = tokio::sync::oneshot::channel();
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

            let (n, stale_peer) = first.recv_from(&mut buf).await.unwrap();
            let stale_query = parse_query(&buf[..n]).unwrap();
            let stale_question = stale_query.question.unwrap();
            assert_eq!(stale_question.name, "before-roam.test");
            started.send(()).unwrap();

            let (n, _) = silent.recv_from(&mut buf).await.unwrap();
            assert_eq!(parse_query(&buf[..n]).unwrap().question.unwrap().name, "before-roam.test");
            let (n, _) = refused.recv_from(&mut buf).await.unwrap();
            assert_eq!(parse_query(&buf[..n]).unwrap().question.unwrap().name, "before-roam.test");
            let (n, peer) = second.recv_from(&mut buf).await.unwrap();
            let query = parse_query(&buf[..n]).unwrap();
            let question = query.question.unwrap();
            assert_eq!(question.name, "before-roam.test");
            let late = fake_answer(stale_query.id, &stale_question, new, 300);
            first
                .send_to(&encode_message(&late, &stale_question, 0, DNS_MAX_MESSAGE), stale_peer)
                .await
                .unwrap();
            let reply = fake_answer(query.id, &question, retried, 300);
            second
                .send_to(&encode_message(&reply, &question, 0, DNS_MAX_MESSAGE), peer)
                .await
                .unwrap();

            let (n, _) = silent.recv_from(&mut buf).await.unwrap();
            assert_eq!(parse_query(&buf[..n]).unwrap().question.unwrap().name, "roam.test");
            let (n, peer) = refused.recv_from(&mut buf).await.unwrap();
            let q = parse_query(&buf[..n]).unwrap();
            let question = q.question.unwrap();
            let refusal = crate::dns::Message::rcode_answer(q.id, &question, 5);
            refused
                .send_to(&encode_message(&refusal, &question, 0, DNS_MAX_MESSAGE), peer)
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
            truncated.flags |= crate::dns::FLAG_TC;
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
            let request = query(1, "roam.test");
            let answer = dns.answer_query(&request).await;
            assert_eq!(parse_message(&answer).unwrap().ips(), [old]);
            let late = tokio::spawn({
                let dns = dns.clone();
                async move { dns.answer_query(&query(2, "before-roam.test")).await }
            });
            received.await.unwrap();
            kernel
                .control()
                .network_event(crate::network_lifecycle::NetworkEvent::Dns);
            install(Arc::from([
                silent.local_addr().unwrap(),
                refused.local_addr().unwrap(),
                second.local_addr().unwrap(),
            ]));
            assert_eq!(parse_message(&late.await.unwrap()).unwrap().ips(), [retried]);
            assert_eq!(dns.find_host_by_ip(retried).as_deref(), Some("before-roam.test"));
            let answer = dns.answer_query(&request).await;
            assert_eq!(parse_message(&answer).unwrap().ips(), [new]);
            assert_eq!(dns.find_host_by_ip(new).as_deref(), Some("roam.test"));
            assert_eq!(dns.pre_handle("", Some(new)).unwrap(), ("roam.test".into(), Some(new)));
            assert_eq!(dns.find_host_by_ip(old).as_deref(), Some("roam.test"));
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
                let request = build_query(qtype, &Question { name: host.clone(), qtype }, 0);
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
