//! T22 DNS/hosts tests: pinned trie semantics, resolver fallback/policy,
//! UDP/TCP/DoT/DoH transports, fake-ip allocation and destination rebuild, and
//! engine rule-time resolution with `no-resolve`.

#[allow(dead_code)]
mod common;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use billow_kernel::dns::{DnsError, DnsService, EnhancedMode, HostValue, HostsConfig, HostsTable};
use billow_kernel::{load_config, Kernel, Limits};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

// ---------------------------------------------------------------------------
// Minimal DNS wire helpers (server side of the tests)
// ---------------------------------------------------------------------------

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;

fn encode_name(out: &mut Vec<u8>, name: &str) {
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

fn parse_question(raw: &[u8]) -> Option<(String, u16, usize)> {
    let mut offset = 12;
    let mut labels = Vec::new();
    loop {
        let len = *raw.get(offset)? as usize;
        offset += 1;
        if len == 0 {
            break;
        }
        labels.push(
            std::str::from_utf8(raw.get(offset..offset + len)?)
                .ok()?
                .to_ascii_lowercase(),
        );
        offset += len;
    }
    let qtype = u16::from_be_bytes([*raw.get(offset)?, *raw.get(offset + 1)?]);
    offset += 4;
    Some((labels.join("."), qtype, offset))
}

/// Build an answer with the selected RCODE and optional IPv4/IPv6 records.
fn build_answer(query: &[u8], ips: &[IpAddr], rcode: u8, ttl: u32) -> Vec<u8> {
    let (name, _, q_end) = match parse_question(query) {
        Some(parts) => parts,
        None => return Vec::new(),
    };
    let id = [query[0], query[1]];
    let mut out = Vec::new();
    out.extend_from_slice(&id);
    let flags = 0x8000u16 | 0x0400 | 0x0080 | u16::from(rcode);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(ips.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query[12..q_end]);
    for ip in ips {
        encode_name(&mut out, &name);
        match ip {
            IpAddr::V4(v4) => {
                out.extend_from_slice(&TYPE_A.to_be_bytes());
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&ttl.to_be_bytes());
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.extend_from_slice(&TYPE_AAAA.to_be_bytes());
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&ttl.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&v6.octets());
            }
        }
    }
    out
}

type AnswerMap = Arc<HashMap<(String, u16), (Vec<IpAddr>, u8, u32)>>;

/// One UDP DNS fixture; queries without a scripted answer get NXDOMAIN.
struct UdpDns {
    port: u16,
    queries: Arc<AtomicU64>,
    a_queries: Arc<AtomicU64>,
}

fn spawn_udp_dns(map: HashMap<(String, u16), (Vec<IpAddr>, u8, u32)>) -> UdpDns {
    spawn_udp_dns_with_silent_type(map, None)
}

fn spawn_udp_dns_with_silent_type(
    map: HashMap<(String, u16), (Vec<IpAddr>, u8, u32)>,
    silent_type: Option<u16>,
) -> UdpDns {
    spawn_udp_dns_with_delays(map, silent_type, HashMap::new())
}

fn spawn_udp_dns_with_delays(
    map: HashMap<(String, u16), (Vec<IpAddr>, u8, u32)>,
    silent_type: Option<u16>,
    delays: HashMap<(String, u16), Duration>,
) -> UdpDns {
    let socket = common::bind_loopback_udp();
    socket.set_nonblocking(true).expect("nonblocking");
    let port = socket.local_addr().unwrap().port();
    let queries = Arc::new(AtomicU64::new(0));
    let counter = queries.clone();
    let a_queries = Arc::new(AtomicU64::new(0));
    let a_counter = a_queries.clone();
    let map: AnswerMap = Arc::new(map);
    std::mem::forget(tokio::spawn(async move {
        let socket = Arc::new(UdpSocket::from_std(socket).unwrap());
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                continue;
            };
            counter.fetch_add(1, Ordering::Relaxed);
            let Some((name, qtype, _)) = parse_question(&buf[..len]) else {
                continue;
            };
            if qtype == TYPE_A {
                a_counter.fetch_add(1, Ordering::Relaxed);
            }
            if silent_type == Some(qtype) {
                continue;
            }
            let key = (name, qtype);
            let (ips, rcode, ttl) = map
                .get(&key)
                .cloned()
                .unwrap_or_else(|| (Vec::new(), 3, 0));
            let answer = build_answer(&buf[..len], &ips, rcode, ttl);
            if let Some(&delay) = delays.get(&key) {
                let socket = socket.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = socket.send_to(&answer, peer).await;
                });
            } else {
                let _ = socket.send_to(&answer, peer).await;
            }
        }
    }));
    UdpDns { port, queries, a_queries }
}

/// A UDP DNS fixture that accepts queries and never answers (timeout case).
fn spawn_silent_udp() -> u16 {
    let socket = common::bind_loopback_udp();
    socket.set_nonblocking(true).expect("nonblocking");
    let port = socket.local_addr().unwrap().port();
    std::mem::forget(tokio::spawn(async move {
        let socket = UdpSocket::from_std(socket).unwrap();
        let mut buf = vec![0u8; 4096];
        loop {
            let _ = socket.recv_from(&mut buf).await;
        }
    }));
    port
}

/// NXDOMAIN with an authority record (TTL 45): the pinned cache keeps the
/// negative answer for the SOA TTL.
fn spawn_negative_cache_dns() -> (u16, Arc<AtomicU64>) {
    let socket = common::bind_loopback_udp();
    socket.set_nonblocking(true).expect("nonblocking");
    let port = socket.local_addr().unwrap().port();
    let queries = Arc::new(AtomicU64::new(0));
    let counter = queries.clone();
    std::mem::forget(tokio::spawn(async move {
        let socket = UdpSocket::from_std(socket).unwrap();
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                continue;
            };
            counter.fetch_add(1, Ordering::Relaxed);
            let Some((name, _qtype, q_end)) = parse_question(&buf[..len]) else {
                continue;
            };
            let mut out = Vec::new();
            out.extend_from_slice(&buf[..2]);
            out.extend_from_slice(&0x8183u16.to_be_bytes()); // QR|RD|RA, NXDOMAIN
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&buf[12..q_end]);
            encode_name(&mut out, &name);
            out.extend_from_slice(&2u16.to_be_bytes()); // NS
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&45u32.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.push(0); // root name as the NS target
            let _ = socket.send_to(&out, peer).await;
        }
    }));
    (port, queries)
}

/// A TCP DNS fixture answering each length-prefixed query.
fn spawn_tcp_dns(map: HashMap<(String, u16), (Vec<IpAddr>, u8, u32)>) -> (u16, Arc<AtomicU64>) {
    spawn_tcp_dns_on(common::bind_loopback(), map)
}

fn spawn_tcp_dns_on(
    std_listener: std::net::TcpListener,
    map: HashMap<(String, u16), (Vec<IpAddr>, u8, u32)>,
) -> (u16, Arc<AtomicU64>) {
    let port = std_listener.local_addr().unwrap().port();
    std_listener.set_nonblocking(true).unwrap();
    let map: AnswerMap = Arc::new(map);
    let accepts = Arc::new(AtomicU64::new(0));
    let count = accepts.clone();
    std::mem::forget(tokio::spawn(async move {
        let listener = TcpListener::from_std(std_listener).unwrap();
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            count.fetch_add(1, Ordering::Relaxed);
            let map = map.clone();
            tokio::spawn(async move {
                loop {
                    let mut len = [0u8; 2];
                    if stream.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
                    if stream.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let (ips, rcode, ttl) = parse_question(&body)
                        .and_then(|(name, qtype, _)| map.get(&(name, qtype)).cloned())
                        .unwrap_or_else(|| (Vec::new(), 3, 0));
                    let answer = build_answer(&body, &ips, rcode, ttl);
                    let _ = stream.write_all(&(answer.len() as u16).to_be_bytes()).await;
                    let _ = stream.write_all(&answer).await;
                }
            });
        }
    }));
    (port, accepts)
}

fn answer_map(entries: &[(&str, IpAddr)]) -> HashMap<(String, u16), (Vec<IpAddr>, u8, u32)> {
    entries
        .iter()
        .map(|(name, ip)| {
            let qtype = if ip.is_ipv4() { TYPE_A } else { TYPE_AAAA };
            (
                (name.to_string(), qtype),
                (vec![*ip], 0, 60),
            )
        })
        .collect()
}

// ---------------------------------------------------------------------------
// TLS fixture for DoT/DoH
// ---------------------------------------------------------------------------

struct CertPair {
    dir: std::path::PathBuf,
    cert_pem: std::path::PathBuf,
    key_pem: std::path::PathBuf,
    ca_pem: std::path::PathBuf,
}

fn make_cert() -> Option<CertPair> {
    make_cert_with_expired_leaf(false)
}

fn make_cert_with_expired_leaf(expired: bool) -> Option<CertPair> {
    use std::process::{Command, Stdio};
    static NEXT_CERT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "billow-dns-cert-{}-{}-{}",
        std::process::id(),
        NEXT_CERT.fetch_add(1, Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).ok()?;
    let ca_key = dir.join("ca.key");
    let ca_pem = dir.join("ca.pem");
    let key_pem = dir.join("server.key");
    let cert_pem = dir.join("server.pem");
    let csr = dir.join("server.csr");
    std::fs::write(dir.join("index.txt"), "").ok()?;
    std::fs::write(dir.join("serial"), "01\n").ok()?;
    std::fs::write(
        dir.join("leaf.cnf"),
        "[ca]\ndefault_ca=local\n[local]\ndatabase=index.txt\nserial=serial\nnew_certs_dir=.\ncertificate=ca.pem\nprivate_key=ca.key\ndefault_md=sha256\ndefault_days=1\npolicy=names\nx509_extensions=leaf\n[names]\ncommonName=supplied\n[leaf]\nsubjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
    ).ok()?;
    let openssl = |args: &[&std::ffi::OsStr]| -> bool {
        Command::new("openssl")
            .args(args)
            .current_dir(&dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    };
    let ok = openssl(&[
        "req".as_ref(),
        "-x509".as_ref(),
        "-newkey".as_ref(),
        "rsa:2048".as_ref(),
        "-nodes".as_ref(),
        "-keyout".as_ref(),
        ca_key.as_os_str(),
        "-out".as_ref(),
        ca_pem.as_os_str(),
        "-days".as_ref(),
        "1".as_ref(),
        "-subj".as_ref(),
        "/CN=billow-dns-test-ca".as_ref(),
        "-addext".as_ref(),
        "basicConstraints=critical,CA:TRUE".as_ref(),
    ]) && openssl(&[
        "req".as_ref(),
        "-newkey".as_ref(),
        "rsa:2048".as_ref(),
        "-nodes".as_ref(),
        "-keyout".as_ref(),
        key_pem.as_os_str(),
        "-out".as_ref(),
        csr.as_os_str(),
        "-subj".as_ref(),
        "/CN=localhost".as_ref(),
    ]);
    let mut sign = vec![
        "ca".as_ref(), "-batch".as_ref(), "-notext".as_ref(),
        "-config".as_ref(), "leaf.cnf".as_ref(), "-in".as_ref(), csr.as_os_str(),
        "-out".as_ref(), cert_pem.as_os_str(),
    ];
    if expired {
        sign.extend([
            "-startdate", "20000101000000Z", "-enddate", "20010101000000Z",
        ].map(std::ffi::OsStr::new));
    }
    if !ok || !openssl(&sign) {
        let _ = std::fs::remove_dir_all(&dir);
        return None;
    }
    Some(CertPair {
        dir,
        cert_pem,
        key_pem,
        ca_pem,
    })
}

fn tls_server_config(cert: &CertPair) -> rustls::ServerConfig {
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    let pem = std::fs::read(&cert.cert_pem).unwrap();
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut std::io::BufReader::new(&pem[..]))
        .flatten()
        .collect();
    let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(
        std::fs::File::open(&cert.key_pem).unwrap(),
    ))
    .unwrap()
    .expect("private key");
    rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key as PrivateKeyDer<'static>)
        .expect("server tls config")
}

fn tls_acceptor(cert: &CertPair) -> tokio_rustls::TlsAcceptor {
    tokio_rustls::TlsAcceptor::from(Arc::new(tls_server_config(cert)))
}

fn spawn_dot_dns(cert: &CertPair, map: HashMap<(String, u16), (Vec<IpAddr>, u8, u32)>) -> u16 {
    let std_listener = common::bind_loopback();
    let port = std_listener.local_addr().unwrap().port();
    std_listener.set_nonblocking(true).unwrap();
    let acceptor = tls_acceptor(cert);
    let map: AnswerMap = Arc::new(map);
    std::mem::forget(tokio::spawn(async move {
        let listener = TcpListener::from_std(std_listener).unwrap();
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let acceptor = acceptor.clone();
            let map = map.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                loop {
                    let mut len = [0u8; 2];
                    if stream.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
                    if stream.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let (ips, rcode, ttl) = parse_question(&body)
                        .and_then(|(name, qtype, _)| map.get(&(name, qtype)).cloned())
                        .unwrap_or_else(|| (Vec::new(), 3, 0));
                    let answer = build_answer(&body, &ips, rcode, ttl);
                    let _ = stream.write_all(&(answer.len() as u16).to_be_bytes()).await;
                    let _ = stream.write_all(&answer).await;
                }
            });
        }
    }));
    port
}

fn spawn_doh_dns(cert: &CertPair, map: HashMap<(String, u16), (Vec<IpAddr>, u8, u32)>) -> u16 {
    let std_listener = common::bind_loopback();
    let port = std_listener.local_addr().unwrap().port();
    std_listener.set_nonblocking(true).unwrap();
    let acceptor = tls_acceptor(cert);
    let map: AnswerMap = Arc::new(map);
    std::mem::forget(tokio::spawn(async move {
        let listener = TcpListener::from_std(std_listener).unwrap();
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let acceptor = acceptor.clone();
            let map = map.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut request = Vec::new();
                let mut buf = [0u8; 2048];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            request.extend_from_slice(&buf[..n]);
                            if request.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let head = String::from_utf8_lossy(&request);
                let path = head
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("");
                let encoded = path.split("dns=").nth(1).unwrap_or("");
                let Some(body) = base64_url_decode(encoded) else {
                    return;
                };
                let (ips, rcode, ttl) = parse_question(&body)
                    .and_then(|(name, qtype, _)| map.get(&(name, qtype)).cloned())
                    .unwrap_or_else(|| (Vec::new(), 3, 0));
                let answer = build_answer(&body, &ips, rcode, ttl);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    answer.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.write_all(&answer).await;
                let _ = stream.shutdown().await;
            });
        }
    }));
    port
}

fn spawn_plain_doh_dns(map: HashMap<(String, u16), (Vec<IpAddr>, u8, u32)>) -> u16 {
    let std_listener = common::bind_loopback();
    let port = std_listener.local_addr().unwrap().port();
    std_listener.set_nonblocking(true).unwrap();
    let map: AnswerMap = Arc::new(map);
    std::mem::forget(tokio::spawn(async move {
        let listener = TcpListener::from_std(std_listener).unwrap();
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let map = map.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buf = [0u8; 2048];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            request.extend_from_slice(&buf[..n]);
                            if request.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let head = String::from_utf8_lossy(&request);
                let path = head
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("");
                let encoded = path.split("dns=").nth(1).unwrap_or("");
                let Some(body) = base64_url_decode(encoded) else {
                    return;
                };
                let (ips, rcode, ttl) = parse_question(&body)
                    .and_then(|(name, qtype, _)| map.get(&(name, qtype)).cloned())
                    .unwrap_or_else(|| (Vec::new(), 3, 0));
                let answer = build_answer(&body, &ips, rcode, ttl);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    answer.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.write_all(&answer).await;
                let _ = stream.shutdown().await;
            });
        }
    }));
    port
}

fn base64_url_decode(input: &str) -> Option<Vec<u8>> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut bits = 0u32;
    let mut count = 0u8;
    let mut out = Vec::new();
    for byte in input.bytes() {
        let value = TABLE.iter().position(|candidate| *candidate == byte)? as u32;
        bits = (bits << 6) | value;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Configuration parsing
// ---------------------------------------------------------------------------

#[test]
fn parses_dns_and_hosts_like_the_pinned_defaults() {
    let loaded = load_config(
        "mixed-port: 18990\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: ['udp://1.1.1.1', 'tls://dns.google']\n  fallback: ['tcp://9.9.9.9:53']\n  fallback-filter: {geoip: false, ipcidr: ['10.0.0.0/8'], domain: ['+.fallback.test']}\n  nameserver-policy:\n    '+.policy.test': ['udp://8.8.4.4']\n  proxy-server-nameserver: ['https://1.0.0.1/dns-query']\n  direct-nameserver: ['tcp://1.1.1.1:53']\n  fake-ip-range: 198.18.0.1/16\n  fake-ip-filter: ['+.filter.test']\n  fake-ip-ttl: 7\nhosts:\n  example.test: 127.0.0.1\n  multi.test: [10.0.0.1, 10.0.0.2]\n  alias.test: canonical.test\n",
        "t.yaml",
    )
    .expect("pinned DNS shape loads");
    let dns = &loaded.config.dns;
    assert!(dns.enable);
    assert_eq!(dns.enhanced_mode, EnhancedMode::FakeIp);
    assert_eq!(dns.nameserver.len(), 2);
    assert_eq!(dns.nameserver[1].host, "dns.google");
    assert_eq!(dns.nameserver[1].port, 853);
    assert_eq!(dns.fallback[0].port, 53);
    assert!(!dns.fallback_filter.geoip);
    assert_eq!(dns.fallback_filter.geoip_code, "CN");
    assert_eq!(dns.nameserver_policy.len(), 1);
    assert_eq!(dns.proxy_server_nameserver[0].port, 443);
    assert_eq!(dns.direct_nameserver[0].host, "1.1.1.1");
    assert_eq!(dns.fake_ip_ttl, 7);
    // Omitted default-nameserver uses the pinned defaults.
    assert_eq!(dns.default_nameserver.len(), 4);
    assert_eq!(loaded.config.hosts.entries.len(), 3);
    assert!(loaded.config.hosts.entries.iter().any(|(domain, value)| {
        domain == "alias.test" && value == &HostValue::Domain("canonical.test".into())
    }));
}

#[test]
fn omitted_main_nameservers_use_pinned_defaults_when_dns_is_enabled() {
    let yaml = "mixed-port: 18990\ndns:\n  enable: true\n  respect-rules: true\n  prefer-h3: true\n  proxy-server-nameserver: [127.0.0.1]\n";
    let dns = load_config(yaml, "t.yaml").unwrap().config.dns;
    let servers = dns.nameserver.iter().map(|server| server.address()).collect::<Vec<_>>();
    assert_eq!(servers, ["https://doh.pub:443/dns-query", "tls://223.5.5.5:853"]);
    assert!(dns.nameserver.iter().all(|server| server.respect_rules && server.prefer_h3));

    let explicit = "mixed-port: 18990\ndns: { enable: true, nameserver: [127.0.0.1] }\n";
    let dns = load_config(explicit, "t.yaml").unwrap().config.dns;
    assert_eq!(dns.nameserver.len(), 1);
    assert_eq!(dns.nameserver[0].address(), "udp://127.0.0.1:53");

    for explicit_empty in ["[]", "null"] {
        let enabled = format!("mixed-port: 18990\ndns: {{ enable: true, nameserver: {explicit_empty} }}\n");
        let error = load_config(&enabled, "t.yaml").expect_err("empty enabled main nameserver");
        assert!(error.to_string().contains("dns.nameserver cannot be empty"), "{error}");

        let disabled = format!("mixed-port: 18990\ndns: {{ enable: false, nameserver: {explicit_empty} }}\n");
        let dns = load_config(&disabled, "t.yaml").unwrap().config.dns;
        assert!(!dns.enable);
        assert!(dns.nameserver.is_empty());
    }
}

#[test]
fn rejects_unimplemented_dns_shapes_by_name() {
    for (nameserver, needle) in [("easytier://peer", "overlay nameservers")] {
        for key in ["nameserver", "fallback"] {
            let yaml = format!(
                "mixed-port: 18990\ndns:\n  enable: true\n  {key}: ['{nameserver}']\n"
            );
            let error = load_config(&yaml, "t").expect_err(nameserver);
            assert_eq!(error.tag(), "unsupported", "{nameserver}: {error}");
            assert!(
                error.to_string().contains(needle),
                "{nameserver}: {error}"
            );
        }
    }
    let rejects = |yaml: &str, needle: &str| {
        let error = load_config(yaml, "t").expect_err(yaml);
        assert!(
            error.to_string().contains(needle),
            "{yaml}: {error}"
        );
    };
    rejects(
        "mixed-port: 18990\ndns:\n  enable: true\n  nameserver: [1.1.1.1]\n  respect-rules: true\n",
        "proxy-server-nameserver",
    );
    rejects(
        "mixed-port: 18990\ndns:\n  enable: true\n  nameserver: [1.1.1.1]\n  enhanced-mode: fake-ip\n  fake-ip-range:\n",
        "fake-ip-range",
    );
    rejects(
        "mixed-port: 18990\ndns:\n  enable: true\n  nameserver: [1.1.1.1]\n  default-nameserver: [dns.google]\n",
        "pure IP",
    );
    rejects(
        "mixed-port: 18990\ndns:\n  enable: false\n  enhanced-mode: bogus\n",
        "enhanced-mode",
    );
    rejects(
        "mixed-port: 18990\nhosts:\n  lan.test: [lan, 192.0.2.4]\n",
        "a value list must contain only IPs",
    );
    rejects(
        "mixed-port: 18990\nhosts:\n  empty.test: []\n",
        "empty address list",
    );
    rejects(
        "mixed-port: 18990\nhosts:\n  a.test: b.test\n  b.test: a.test\n",
        "cycle",
    );
    rejects(
        "mixed-port: 18990\nhosts:\n  multi.test: [1.2.3.4, nope.test]\n",
        "not an IP",
    );
}

#[test]
fn hosts_normalizes_mapped_ipv4_literals() {
    let yaml = "hosts: {one.test: '::ffff:192.0.2.1', many.test: ['::ffff:192.0.2.2', '2001:db8::3']}";
    let config = load_config(yaml, "hosts").unwrap().config;
    assert_eq!(config.hosts.entries[0].1.ips(), ["192.0.2.1".parse::<IpAddr>().unwrap()]);
    assert_eq!(config.hosts.entries[1].1.ips(), ["192.0.2.2".parse::<IpAddr>().unwrap(), "2001:db8::3".parse().unwrap()]);
}

#[test]
fn system_nameserver_aliases_work_as_upstream_and_bootstrap() {
    for alias in ["system", "system://", "dhcp://system"] {
        let yaml = format!("dns: {{enable: true, nameserver: ['{alias}'], default-nameserver: ['{alias}'], direct-nameserver: ['system://']}}");
        let dns = load_config(&yaml, "t").unwrap().config.dns;
        assert_eq!(dns.nameserver[0].address(), "system://");
        assert_eq!(dns.default_nameserver, dns.direct_nameserver);
        assert_eq!(dns.default_nameserver, dns.nameserver);
    }
}

#[test]
fn dns_listener_routing_mark_accepts_the_full_socket_mark_range() {
    for (value, mark) in [("0", 0), ("0x901", 2305), ("-1", u32::MAX), ("4294967295", u32::MAX)] {
        let yaml = format!("dns: {{enable: true, listen-routing-mark: {value}}}");
        let config = load_config(&yaml, "listener routing mark").unwrap().config;
        assert_eq!(config.dns.listen_routing_mark, mark);
    }
    let yaml = "dns: {enable: true, listen-routing-mark: 4294967296}";
    let error = load_config(yaml, "listener routing mark").expect_err("outside u32 range");
    assert!(error.to_string().contains("listen-routing-mark"));
}

#[test]
fn named_dhcp_is_distinct_from_system_dns() {
    let yaml = "dns: {enable: true, nameserver: ['dhcp://en0'], fallback: ['dhcp://en1']}";
    if cfg!(any(target_os = "linux", target_os = "macos", windows)) {
        let config = load_config(yaml, "t").unwrap().config.dns;
        assert_eq!(config.nameserver[0].address(), "dhcp://en0");
        assert_eq!(config.fallback[0].address(), "dhcp://en1");
    } else {
        let error = load_config(yaml, "t").expect_err("named DHCP needs a supported platform");
        assert!(error.to_string().contains("named-interface DHCP DNS"));
    }
    for server in ["dhcp://", "dhcp://en0#PROXY", "dhcp://en0/path"] {
        let yaml = format!("dns: {{enable: true, nameserver: ['{server}']}}");
        let error = load_config(&yaml, "t").expect_err(server);
        assert!(error.to_string().contains("requires one interface name"));
    }
    assert!(load_config("dns: {enable: true, default-nameserver: ['dhcp://en0']}", "t").is_err());
}

#[test]
fn rcode_config_matches_the_pinned_authority_validation() {
    for (server, description) in [
        ("rcode://unexpected", "unsupported RCode type: unexpected"),
        ("rcode://SUCCESS", "unsupported RCode type: SUCCESS"),
        ("rcode://success:53", "unsupported RCode type: success:53"),
        ("rcode://user@unexpected", "unsupported RCode type: unexpected"),
        ("rcode://refused/%zz", "invalid RCODE URL escape"),
        ("rcode://refused#ecs=%zz", "invalid RCODE URL escape"),
        ("rcode://user%zz@refused", "invalid RCODE URL escape"),
    ] {
        let yaml = format!("mixed-port: 18990\ndns:\n  enable: true\n  nameserver: ['{server}']\n");
        let error = load_config(&yaml, "rcode config").expect_err(server);
        assert_eq!(error.tag(), "invalid_value");
        assert!(error.to_string().contains(description), "{error}");
    }
    let bootstrap = "mixed-port: 18990\ndns:\n  enable: true\n  nameserver: [rcode://success]\n  default-nameserver: [rcode://success]\n";
    let error = load_config(bootstrap, "rcode bootstrap").expect_err("pure IP bootstrap");
    assert!(error.to_string().contains("must be a pure IP address"));

    let yaml = "mixed-port: 18990\ndns:\n  enable: true\n  nameserver: ['RCODE://user:p%40ss@name_error/path%20part?unused=%zz']\n  nameserver-policy: { policy.test: ['rcode://refused?unused=value'] }\n";
    let config = load_config(yaml, "rcode config").unwrap().config;
    assert_eq!(config.dns.nameserver[0].address(), "rcode://name_error");
    assert_eq!(config.dns.nameserver_policy[0].servers[0].address(), "rcode://refused");
}

// ---------------------------------------------------------------------------
// hosts trie
// ---------------------------------------------------------------------------

fn hosts_table(entries: &[(&str, HostValue)]) -> HostsTable {
    let mut config = HostsConfig::default();
    for (domain, value) in entries {
        config.entries.push((domain.to_string(), value.clone()));
    }
    HostsTable::build(&config, false).expect("hosts table")
}

#[test]
fn hosts_patterns_follow_the_pinned_trie_priority() {
    let ip = |last: u8| IpAddr::V4(Ipv4Addr::new(10, 0, 0, last));
    let table = hosts_table(&[
        ("exact.test", HostValue::Ips(vec![ip(1)])),
        ("+.suffix.test", HostValue::Ips(vec![ip(2)])),
        ("*.wild.test", HostValue::Ips(vec![ip(3)])),
        (".only.test", HostValue::Ips(vec![ip(4)])),
        ("deep.*.seg.test", HostValue::Ips(vec![ip(5)])),
        ("chain.test", HostValue::Domain("exact.test".into())),
        ("dead.end", HostValue::Domain("nowhere.test".into())),
    ]);
    let lookup = |host: &str| {
        table
            .search(host, false)
            .and_then(|(value, matched)| matched.then(|| value.ips().first().copied()))
            .flatten()
    };
    assert_eq!(lookup("localhost"), Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert_eq!(lookup("exact.test"), Some(ip(1)));
    assert_eq!(lookup("suffix.test"), Some(ip(2)));
    assert_eq!(lookup("a.b.suffix.test"), Some(ip(2)));
    assert_eq!(lookup("a.B.SuFfIx.TeSt"), Some(ip(2)));
    assert_eq!(lookup("a..suffix.test"), None);
    assert_eq!(lookup("a.suffix.test."), None);
    assert_eq!(lookup("wild.test"), None);
    assert_eq!(lookup("a.wild.test"), Some(ip(3)));
    assert_eq!(lookup("a.b.wild.test"), None);
    assert_eq!(lookup("only.test"), None);
    assert_eq!(lookup("a.only.test"), Some(ip(4)));
    assert_eq!(lookup("a.b.only.test"), Some(ip(4)));
    assert_eq!(lookup("deep.x.seg.test"), Some(ip(5)));
    assert_eq!(lookup("deep.x.y.seg.test"), None);
    // A domain-valued entry is followed to its IPs for an IP request.
    assert_eq!(lookup("chain.test"), Some(ip(1)));
    assert_eq!(lookup("dead.end"), None);
    // A domain request sees the mapping itself.
    let (_value, matched) = table.search("chain.test", true).expect("domain entry");
    assert!(matched);
    assert_eq!(
        table.search("chain.test", true).unwrap().0,
        HostValue::Domain("exact.test".into())
    );
}

// ---------------------------------------------------------------------------
// Resolver behaviour against controlled DNS servers
// ---------------------------------------------------------------------------

fn start_kernel(yaml: &str) -> Kernel {
    let (kernel, _warnings) = Kernel::start_from_yaml(yaml, None, Limits::default())
        .expect("kernel with DNS starts");
    kernel
}

// These IPv4-only fixtures count individual upstream requests and transports.
fn dns_block(nameservers: &str, extra: &str) -> String {
    format!(
        "ipv6: false\ndns:\n  enable: true\n  ipv6: false\n  use-hosts: true\n  nameserver: [{nameservers}]\n{extra}"
    )
}

async fn notify_dns_network_event(kernel: &Kernel, event: &str) {
    let mut control = tokio::net::TcpStream::connect(kernel.controller_addrs().0.unwrap()).await.unwrap();
    let request = format!("POST /network/{event} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    control.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    control.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 204"), "{response}");
}

async fn upstream_question(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut packet = [0; 512];
    let (len, peer) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut packet))
        .await
        .expect("upstream received a DNS question")
        .unwrap();
    (packet[..len].to_vec(), peer)
}

#[tokio::test]
async fn cancelled_client_leaves_the_query_available_to_other_clients() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let mut kernel = start_kernel(&format!(
        "mixed-port: {}\n{}",
        free_port(),
        dns_block(&format!("'udp://{addr}'"), "")
    ));
    let dns = kernel.dns().unwrap();
    let host = "cancelled-client.test";
    let first = tokio::spawn({
        let dns = dns.clone();
        async move { dns.resolve_one(host).await }
    });
    let (packet, peer) = upstream_question(&socket).await;
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let second = dns.resolve_one(host);
    tokio::pin!(second);
    tokio::select! {
        biased;
        _ = &mut second => panic!("answered before upstream"),
        _ = std::future::ready(()) => {}
    }
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 81));
    socket
        .send_to(&build_answer(&packet, &[ip], 0, 60), peer)
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), second)
            .await
            .unwrap(),
        Some(ip)
    );
    assert_eq!(dns.resolve_one(host).await, Some(ip));
    assert_eq!(
        socket.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    kernel.stop().unwrap();

}

#[tokio::test]
async fn cache_clear_isolates_inflight_retry_from_new_queries() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let mut kernel = start_kernel(&format!(
        "mixed-port: {}\n{}",
        free_port(),
        dns_block(&format!("'udp://{addr}'"), "")
    ));
    let dns = kernel.dns().unwrap();
    let host = "retry-epoch.test";
    let lookup = || {
        let dns = dns.clone();
        tokio::spawn(async move { dns.resolve_one(host).await })
    };
    let failed = lookup();
    let (packet, peer) = upstream_question(&socket).await;
    socket
        .send_to(&build_answer(&packet, &[], 2, 0), peer)
        .await
        .unwrap();
    assert_eq!(failed.await.unwrap(), None);
    let (retry, retry_peer) = upstream_question(&socket).await;
    let joined = dns.resolve_one(host);
    tokio::pin!(joined);
    tokio::select! {
        biased;
        _ = &mut joined => panic!("retry completed before upstream"),
        _ = std::future::ready(()) => {}
    }
    dns.clear_cache();
    let after_clear = lookup();
    let (fresh, fresh_peer) = upstream_question(&socket).await;
    let old_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 81));
    let new_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 82));
    socket
        .send_to(&build_answer(&fresh, &[new_ip], 0, 60), fresh_peer)
        .await
        .unwrap();
    assert_eq!(after_clear.await.unwrap(), Some(new_ip));
    socket
        .send_to(&build_answer(&retry, &[old_ip], 0, 60), retry_peer)
        .await
        .unwrap();
    assert_eq!(joined.await, Some(old_ip));
    assert_eq!(dns.resolve_one(host).await, Some(new_ip));
    kernel.stop().unwrap();
}

#[tokio::test]
async fn dropping_the_resolver_closes_an_abandoned_upstream_query() {
    for bootstrap in [false, true] {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let (upstream, default_servers) = if bootstrap {
            (
                "'tcp://upstream.test:53'".to_owned(),
                format!("  default-nameserver: ['tcp://{addr}']\n"),
            )
        } else {
            (format!("'tcp://{addr}'"), String::new())
        };
        let mut kernel = start_kernel(&format!(
            "mixed-port: {}\n{}",
            free_port(),
            dns_block(&upstream, &default_servers)
        ));
        let dns = kernel.dns().unwrap();
        let weak = Arc::downgrade(&dns);
        let first = tokio::spawn(async move { dns.resolve_one("abandoned.test").await });
        tokio::time::timeout(Duration::from_secs(2), async {
            let (mut stream, _) = server.accept().await.unwrap();
            let len = stream.read_u16().await.unwrap();
            let mut packet = vec![0; usize::from(len)];
            stream.read_exact(&mut packet).await.unwrap();
            first.abort();
            assert!(first.await.unwrap_err().is_cancelled());
            kernel.stop().unwrap();
            drop(kernel);
            assert_eq!(stream.read(&mut [0; 2]).await.unwrap(), 0);
            assert!(weak.upgrade().is_none());
        })
        .await
        .expect("generation shutdown released the TCP stream before the DNS timeout");
    }
}

#[tokio::test]
async fn late_bootstrap_reply_cannot_replace_the_next_networks_answer() {
    for event in ["dns", "changed", "resume", "reload"] {
        let retries = event != "reload";
        let seed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 82));
        let (tcp, accepts) = spawn_tcp_dns(answer_map(&[("old.test", ip), ("later.test", ip)]));
        let config = format!(
            "mixed-port: {}\nexternal-controller: 127.0.0.1:0\n{}",
            free_port(),
            dns_block(
                &format!("'tcp://upstream.test:{tcp}#disable-reuse=true'"),
                &format!(
                    "  default-nameserver: ['udp://{}']\n",
                    seed.local_addr().unwrap()
                )
            )
        );
        let mut kernel = start_kernel(&config);
        let old = tokio::spawn({
            let dns = kernel.dns().unwrap();
            async move { dns.resolve_one("old.test").await }
        });
        let (pending, old_peer) = upstream_question(&seed).await;
        if event == "reload" {
            kernel
                .reload(&format!("{config}# changed generation\n"))
                .unwrap();
        } else {
            let mut controller =
                tokio::net::TcpStream::connect(kernel.controller_addrs().0.unwrap())
                    .await
                    .unwrap();
            controller.write_all(format!("POST /network/{event} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
            let mut response = String::new();
            tokio::time::timeout(
                Duration::from_secs(2),
                controller.read_to_string(&mut response),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(response.starts_with("HTTP/1.1 204"), "{event}: {response}");
        }
        let dns = kernel.dns().unwrap();
        let new = tokio::spawn({
            let dns = dns.clone();
            async move { dns.resolve_one("new.test").await }
        });
        let (fresh, new_peer) = upstream_question(&seed).await;
        let mut negative = build_answer(&fresh, &[], 3, 0);
        negative[8..10].copy_from_slice(&1u16.to_be_bytes());
        // SOA, TTL 60, root MNAME and RNAME, five 32-bit fields.
        negative.extend_from_slice(&[0xc0, 0x0c, 0, 6, 0, 1, 0, 0, 0, 60, 0, 22]);
        negative.extend_from_slice(&[0; 18]);
        negative.extend_from_slice(&60u32.to_be_bytes());
        seed.send_to(&negative, new_peer).await.unwrap();
        assert_eq!(new.await.unwrap(), None);
        seed.send_to(
            &build_answer(&pending, &[Ipv4Addr::LOCALHOST.into()], 0, 60),
            old_peer,
        )
        .await
        .unwrap();
        assert_eq!(
            old.await.unwrap(),
            if retries { None } else { Some(ip) },
            "{event}: the client must use the current bootstrap answer after a network event"
        );
        assert_eq!(
            dns.resolve_one("later.test").await,
            None,
            "{event}: retained new negative answer"
        );
        assert_eq!(accepts.load(Ordering::Relaxed), u64::from(!retries));
        assert_eq!(
            seed.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        kernel.stop().unwrap();
    }
}

fn free_dns_listener_port() -> u16 {
    for _ in 0..512 {
        // Windows may allocate TCP-only ports from ranges excluded for UDP.
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("ephemeral DNS UDP port");
        let addr = udp.local_addr().expect("local DNS address");
        let Ok(_tcp) = std::net::TcpListener::bind(addr) else { continue };
        if reserve_port(addr.port()) {
            return addr.port();
        }
    }
    panic!("no unused TCP and UDP loopback port in 512 attempts");
}

#[tokio::test]
async fn direct_connect_keeps_the_working_dns_family() {
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let cases = [
        ("v6.builtin.test", Some(v6)),
        ("v6.named.test", Some(v6)),
        ("v4.builtin.test", Some(v4)),
        ("v4.named.test", Some(v4)),
        ("failed.builtin.test", None),
        ("failed.named.test", None),
    ];
    let mut answers = HashMap::new();
    for (host, working_ip) in cases {
        for (qtype, ip, failure) in [(TYPE_A, v4, 2), (TYPE_AAAA, v6, 5)] {
            let answer = if working_ip == Some(ip) {
                (vec![ip], 0, 60)
            } else {
                (Vec::new(), failure, 0)
            };
            answers.insert((host.to_owned(), qtype), answer);
        }
    }
    let upstream = spawn_udp_dns(answers);
    let config = format!(
        r#"mixed-port: {}
ipv6: true
proxies: [{{name: local, type: direct}}]
rules: ['DOMAIN-SUFFIX,named.test,local', 'MATCH,DIRECT']
dns:
  enable: true
  ipv6: true
  nameserver: [rcode://refused]
  direct-nameserver: ['udp://127.0.0.1:{}']
"#,
        free_port(),
        upstream.port,
    );
    let mut kernel = start_kernel(&config);

    for (host, working_ip) in cases {
        let listener = TcpListener::bind((working_ip.unwrap_or(v4), 0)).await.unwrap();
        let authority = format!("{host}:{}", listener.local_addr().unwrap().port());
        tokio::time::timeout(Duration::from_secs(3), async {
            let (mut client, status) = http_connect(kernel.listen_addr(), &authority).await.unwrap();
            if working_ip.is_some() {
                assert!(status.starts_with("HTTP/1.1 200 "), "{authority}: {status}");
                let (mut peer, _) = listener.accept().await.unwrap();
                client.write_all(b"ping").await.unwrap();
                let mut body = [0; 4];
                peer.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"ping");
                peer.write_all(b"pong").await.unwrap();
                client.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"pong");
            } else {
                assert!(status.starts_with("HTTP/1.1 502 "), "{authority}: {status}");
            }
        })
        .await
        .unwrap_or_else(|_| panic!("CONNECT to {authority} timed out"));
    }
    kernel.stop().unwrap();
}

#[tokio::test]
async fn direct_connect_uses_late_dns_when_the_first_candidates_refuse() {
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let cases = [
        ("v6.builtin.test", v6, TYPE_AAAA),
        ("v6.named.test", v6, TYPE_AAAA),
        ("v4.builtin.test", v4, TYPE_A),
        ("v4.named.test", v4, TYPE_A),
    ];
    let mut answers = HashMap::new();
    let mut delays = HashMap::new();
    for (host, _, delayed) in cases {
        for (kind, ip) in [(TYPE_A, v4), (TYPE_AAAA, v6)] {
            answers.insert((host.to_owned(), kind), (vec![ip], 0, 60));
        }
        delays.insert((host.to_owned(), delayed), Duration::from_millis(220));
    }
    let expired = "after-deadline.builtin.test";
    answers.insert((expired.to_owned(), TYPE_A), (vec![v4], 0, 60));
    answers.insert((expired.to_owned(), TYPE_AAAA), (vec![v6], 0, 60));
    delays.insert((expired.to_owned(), TYPE_AAAA), Duration::from_millis(1200));
    let upstream = spawn_udp_dns_with_delays(answers, None, delays);
    let config = format!(
        r#"mixed-port: {}
ipv6: true
proxies: [{{name: local, type: direct}}]
rules: ['DOMAIN-SUFFIX,named.test,local', 'MATCH,DIRECT']
dns:
  enable: true
  ipv6: true
  ipv6-timeout: 40
  nameserver: [rcode://refused]
  direct-nameserver: ['udp://127.0.0.1:{}']
"#,
        free_port(), upstream.port,
    );
    let limits = Limits { dial_timeout: Duration::from_millis(700), ..Limits::default() };
    let (mut kernel, _) = Kernel::start_from_yaml(&config, None, limits).unwrap();
    for (host, expected_ip, _) in cases {
        let listener = TcpListener::bind((expected_ip, 0)).await.unwrap();
        let authority = format!("{host}:{}", listener.local_addr().unwrap().port());
        tokio::time::timeout(Duration::from_secs(3), async {
            let (mut client, status) = http_connect(kernel.listen_addr(), &authority).await.unwrap();
            assert!(status.starts_with("HTTP/1.1 200 "), "{authority}: {status}");
            let (mut peer, _) = listener.accept().await.unwrap();
            client.write_all(b"ping").await.unwrap();
            let mut body = [0; 4];
            peer.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"ping");
            peer.write_all(b"pong").await.unwrap();
            client.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"pong");
        }).await.unwrap_or_else(|_| panic!("CONNECT to {authority} timed out"));
    }
    let listener = TcpListener::bind((v6, 0)).await.unwrap();
    let authority = format!("{expired}:{}", listener.local_addr().unwrap().port());
    let (_, status) = tokio::time::timeout(Duration::from_secs(3), http_connect(kernel.listen_addr(), &authority))
        .await.expect("the original deadline ends the request").unwrap();
    assert!(status.starts_with("HTTP/1.1 502 "), "{authority}: {status}");
    kernel.stop().unwrap();
}

#[tokio::test]
async fn built_in_direct_tries_other_hosts_addresses_and_preserves_ip_literals() {
    let config = format!(
        r#"mixed-port: {}
ipv6: true
tcp-concurrent: true
hosts:
  multi-v4.test: [127.0.0.2, 127.0.0.1]
  dual.test: [127.0.0.2, '::1']
rules: ['MATCH,DIRECT']
"#,
        free_port()
    );
    let mut kernel = start_kernel(&config);
    assert!(kernel.dns().is_none());
    let inbound = kernel.listen_addr();

    for (host, expected_ip) in [
        ("multi-v4.test", IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ("dual.test", IpAddr::V6(Ipv6Addr::LOCALHOST)),
    ] {
        let listener = TcpListener::bind((expected_ip, 0)).await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        for authority in [format!("{host}:{}", endpoint.port()), endpoint.to_string()] {
            tokio::time::timeout(Duration::from_secs(3), async {
                let (mut client, status) = http_connect(inbound, &authority).await.unwrap();
                assert!(status.starts_with("HTTP/1.1 200 "), "{authority}: {status}");
                let (mut peer, _) = listener.accept().await.unwrap();
                client.write_all(b"ping").await.unwrap();
                let mut body = [0; 4];
                peer.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"ping");
                peer.write_all(b"pong").await.unwrap();
                client.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"pong");
            })
            .await
            .unwrap_or_else(|_| panic!("CONNECT to {authority} timed out"));
        }
    }
    kernel.stop().unwrap();
}

#[tokio::test]
async fn named_direct_requests_only_the_configured_dns_family() {
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    for (family, global_ipv6, dns_ipv6, expected_ip, succeeds) in [
        ("ipv4", true, true, v4, true),
        ("ipv6", true, true, v6, true),
        ("ipv6", true, false, v6, true),
        ("ipv6", false, true, v6, false),
    ] {
        let upstream = spawn_udp_dns(HashMap::from([
            (("single.test".to_owned(), TYPE_A), (vec![v4], 0, 60)),
            (("single.test".to_owned(), TYPE_AAAA), (vec![v6], 0, 60)),
        ]));
        let config = format!(
            r#"mixed-port: {}
ipv6: {global_ipv6}
proxies: [{{name: local, type: direct, ip-version: {family}}}]
rules: ['MATCH,local']
dns:
  enable: true
  ipv6: {dns_ipv6}
  nameserver: [rcode://refused]
  direct-nameserver: ['udp://127.0.0.1:{}']
"#,
            free_port(),
            upstream.port,
        );
        let mut kernel = start_kernel(&config);
        let listener = TcpListener::bind((expected_ip, 0)).await.unwrap();
        let authority = format!("single.test:{}", listener.local_addr().unwrap().port());
        tokio::time::timeout(Duration::from_secs(3), async {
            let (mut client, status) = http_connect(kernel.listen_addr(), &authority).await.unwrap();
            if succeeds {
                assert!(status.starts_with("HTTP/1.1 200 "), "{family}: {status}");
                let (mut peer, _) = listener.accept().await.unwrap();
                client.write_all(b"query").await.unwrap();
                let mut body = [0; 5];
                peer.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"query");
                peer.write_all(b"reply").await.unwrap();
                client.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"reply");
            } else {
                assert!(status.starts_with("HTTP/1.1 502 "), "{family}: {status}");
            }
        })
        .await
        .unwrap_or_else(|_| panic!("named {family} CONNECT timed out"));
        assert_eq!(upstream.queries.load(Ordering::Relaxed), u64::from(succeeds));
        kernel.stop().unwrap();
    }
}

#[tokio::test]
async fn direct_and_proxy_dns_keep_results_and_errors_through_policy() {
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let mut answers = HashMap::new();
    let cases = [
        ("a-error.policy.test", (vec![], 2), (vec![v6], 0), Ok(vec![v6])),
        ("aaaa-error.policy.test", (vec![v4], 0), (vec![], 5), Ok(vec![v4])),
        ("a-only.policy.test", (vec![v4], 0), (vec![], 0), Ok(vec![v4])),
        ("aaaa-only.policy.test", (vec![], 0), (vec![v6], 0), Ok(vec![v6])),
        ("dual.policy.test", (vec![v4], 0), (vec![v6], 0), Ok(vec![v4, v6])),
        ("empty.policy.test", (vec![], 0), (vec![], 0), Ok(vec![])),
        ("empty-a.policy.test", (vec![], 0), (vec![], 5), Ok(vec![])),
        ("empty-aaaa.policy.test", (vec![], 2), (vec![], 0), Err("upstream returned RCODE 2")),
        ("failed.policy.test", (vec![], 2), (vec![], 5), Err("upstream returned RCODE 2")),
    ];
    for (host, a, aaaa, _) in &cases {
        answers.insert(((*host).to_owned(), TYPE_A), (a.0.clone(), a.1, 60));
        answers.insert(((*host).to_owned(), TYPE_AAAA), (aaaa.0.clone(), aaaa.1, 60));
    }
    let policy = spawn_udp_dns(answers);
    let config = format!(
        r#"mixed-port: {}
ipv6: true
dns:
  enable: true
  ipv6: true
  nameserver: [rcode://refused]
  direct-nameserver: [rcode://refused]
  direct-nameserver-follow-policy: true
  nameserver-policy:
    '+.policy.test': ['udp://127.0.0.1:{policy_port}']
  proxy-server-nameserver: [rcode://refused]
  proxy-server-nameserver-policy:
    '+.policy.test': ['udp://127.0.0.1:{policy_port}']
"#,
        free_port(),
        policy_port = policy.port,
    );
    let mut kernel = start_kernel(&config);
    let dns = kernel.dns().unwrap();
    for (host, _, _, expected) in cases {
        let expected = expected.map_err(|reason| DnsError::Query {
            name: host.to_owned(),
            reason: reason.to_owned(),
        });
        assert_eq!(dns.resolve_direct(host).await, expected, "DIRECT {host}");
        assert_eq!(dns.resolve_proxy_server(host).await, expected, "proxy server {host}");
    }
    kernel.stop().unwrap();
}

#[tokio::test]
async fn direct_dns_does_not_query_aaaa_with_ipv6_disabled() {
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let upstream = spawn_udp_dns(HashMap::from([
        (("v4-only.test".to_owned(), TYPE_A), (vec![v4], 0, 60)),
        (("v4-only.test".to_owned(), TYPE_AAAA), (vec![v6], 0, 60)),
        (("v4-failed.test".to_owned(), TYPE_A), (Vec::new(), 2, 0)),
        (("v4-failed.test".to_owned(), TYPE_AAAA), (vec![v6], 0, 60)),
    ]));
    let config = format!(
        r#"mixed-port: {}
ipv6: false
dns:
  enable: true
  ipv6: true
  nameserver: [rcode://refused]
  direct-nameserver: ['udp://127.0.0.1:{}']
"#,
        free_port(),
        upstream.port,
    );
    let mut kernel = start_kernel(&config);
    let dns = kernel.dns().unwrap();
    assert_eq!(dns.resolve_direct("v4-only.test").await, Ok(vec![v4]));
    assert_eq!(
        dns.resolve_direct("v4-failed.test").await,
        Err(DnsError::Query {
            name: "v4-failed.test".to_owned(),
            reason: "upstream returned RCODE 2".to_owned(),
        })
    );
    assert_eq!(upstream.queries.load(Ordering::Relaxed), 2);
    kernel.stop().unwrap();
}

#[tokio::test]
async fn named_dns_upstream_bootstraps_when_the_first_default_server_is_silent() {
    let host = "upstream.test";
    let answer_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));
    let silent = spawn_udp_dns_with_silent_type(HashMap::new(), Some(TYPE_A));
    let bootstrap = spawn_udp_dns(answer_map(&[(host, IpAddr::V4(Ipv4Addr::LOCALHOST))]));
    let (upstream, accepts) = spawn_tcp_dns(answer_map(&[("service.test", answer_ip)]));
    let listen = free_dns_listener_port();
    let config = format!(
        r#"mixed-port: {}
dns:
  enable: true
  ipv6: false
  listen: 127.0.0.1:{listen}
  default-nameserver: ['udp://127.0.0.1:{}', 'udp://127.0.0.1:{}']
  nameserver: ['tcp://{host}:{upstream}']
"#,
        free_port(), silent.port, bootstrap.port,
    );
    let kernel = start_kernel(&config);
    let reply = listener_query(SocketAddr::from((Ipv4Addr::LOCALHOST, listen)), "service.test", TYPE_A)
        .await.expect("the second bootstrap resolver allows the query to finish");
    assert_eq!(first_answer_ip(&reply), Some(answer_ip));
    assert_eq!(accepts.load(Ordering::Relaxed), 1);
    drop(kernel);
}

#[tokio::test]
async fn bootstrap_uses_the_configured_http_dns_transport() {
    let bootstrap = spawn_plain_doh_dns(answer_map(&[("upstream.test", Ipv4Addr::LOCALHOST.into())]));
    let ip: IpAddr = "192.0.2.42".parse().unwrap();
    let (upstream, _) = spawn_tcp_dns(answer_map(&[("service.test", ip)]));
    let config = format!(
        "mixed-port: {}\ndns:\n  enable: true\n  default-nameserver: ['http://127.0.0.1:{bootstrap}/dns-query']\n  nameserver: ['tcp://upstream.test:{upstream}']\n",
        free_port(),
    );
    let mut kernel = start_kernel(&config);
    let dns = kernel.dns().unwrap();
    assert_eq!(dns.resolve_direct("service.test").await, Ok(vec![ip]));
    kernel.stop().unwrap();
}

#[tokio::test]
async fn direct_and_proxy_resolution_return_when_only_one_address_family_answers() {
    for (silent, record) in [(TYPE_AAAA, "192.0.2.42"), (TYPE_A, "2001:db8::42")] {
        let ip: IpAddr = record.parse().unwrap();
        let upstream = spawn_udp_dns_with_silent_type(answer_map(&[("dual.test", ip)]), Some(silent));
        let config = format!(
            "mixed-port: {}\ndns:\n  enable: true\n  ipv6: true\n  ipv6-timeout: 50\n  nameserver: ['udp://127.0.0.1:{}']\n",
            free_port(), upstream.port,
        );
        let mut kernel = start_kernel(&config);
        let dns = kernel.dns().unwrap();
        let both = async {
            tokio::join!(dns.resolve_direct("dual.test"), dns.resolve_proxy_server("dual.test"))
        };
        let (direct, proxy) = tokio::time::timeout(Duration::from_secs(2), both)
            .await.expect("a silent address family must not delay a usable answer");
        assert_eq!(direct, Ok(vec![ip]));
        assert_eq!(proxy, Ok(vec![ip]));
        kernel.stop().unwrap();
    }
}

#[tokio::test]
async fn routed_dns_uses_domain_for_rules_and_bootstrap_address_for_direct() {
    let host = "route-upstream.test";
    let answer_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));
    let bootstrap = spawn_udp_dns(answer_map(&[
        (host, IpAddr::V4(Ipv4Addr::LOCALHOST)),
        (host, IpAddr::V6(Ipv6Addr::LOCALHOST)),
    ]));
    let (upstream, accepts) = spawn_tcp_dns(answer_map(&[("routed.test", answer_ip)]));
    for (action, fallback, expected_rcode, expected_ip) in [
        ("DIRECT", "REJECT", 0, Some(answer_ip)),
        ("REJECT", "DIRECT", 2, None),
    ] {
        let listen = free_dns_listener_port();
        let yaml = format!(
            r#"mixed-port: {}
rules: ['DOMAIN,{host},{action}', 'MATCH,{fallback}']
dns:
  enable: true
  listen: 127.0.0.1:{listen}
  default-nameserver: ['udp://127.0.0.1:{}']
  proxy-server-nameserver: ['udp://127.0.0.1:{}']
  respect-rules: true
  nameserver: ['tcp://{host}:{upstream}']
"#,
            free_port(), bootstrap.port, bootstrap.port,
        );
        let mut kernel = start_kernel(&yaml);
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, listen));
        let reply = listener_query(addr, "routed.test", TYPE_A).await.expect("listener reply");
        assert_eq!(reply[3] & 0x0f, expected_rcode, "{action}");
        assert_eq!(first_answer_ip(&reply), expected_ip, "{action}");
        assert_eq!(accepts.load(Ordering::Relaxed), 1, "{action}");
        kernel.stop().unwrap();
    }
}

#[tokio::test]
async fn routed_udp_fallback_follows_live_mode_across_listener_rebind() {
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));
    let fallback = spawn_udp_dns(answer_map(&[("allowed.route.test", ip)]));
    let listen = free_dns_listener_port();
    let upstream = fallback.port;
    let yaml = format!(
        r#"mixed-port: {}
external-controller: 127.0.0.1:0
rules: ['IN-TYPE,INNER,REJECT', 'MATCH,DIRECT']
dns:
  enable: true
  listen: 127.0.0.1:{listen}
  respect-rules: true
  nameserver: [rcode://refused]
  proxy-server-nameserver: ['udp://127.0.0.1:{upstream}']
  fallback: ['udp://127.0.0.1:{upstream}']
  fallback-filter:
    geoip: false
    domain: ['+.route.test']
"#, free_port());
    let mut kernel = start_kernel(&yaml);
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, listen));
    let blocked = listener_query(addr, "blocked.route.test", TYPE_A).await.unwrap();
    assert_eq!(blocked[3] & 0x0f, 2);
    assert_eq!(fallback.queries.load(Ordering::Relaxed), 0);

    let controller = kernel.controller_addrs().0.unwrap();
    let mut client = tokio::net::TcpStream::connect(controller).await.unwrap();
    let patch = serde_json::json!({ "mode": "direct", "mixed-port": free_port() }).to_string();
    let request = format!("PATCH /configs HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{patch}", patch.len());
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    tokio::time::timeout(Duration::from_secs(3), client.read_to_string(&mut response)).await.unwrap().unwrap();
    assert!(response.starts_with("HTTP/1.1 204"), "{response}");

    let allowed = listener_query(addr, "allowed.route.test", TYPE_A).await.unwrap();
    assert_eq!(first_answer_ip(&allowed), Some(ip));
    assert_eq!(fallback.queries.load(Ordering::Relaxed), 1);
    kernel.stop().unwrap();
}

#[tokio::test]
async fn routed_dns_races_bootstrap_servers_before_matching_ipv6_cidr() {
    let nodata_host = "route-upstream-v6-nodata.test";
    let nxdomain_host = "route-upstream-v6-nxdomain.test";
    let answer_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));
    let loopback_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let listener = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    let (upstream, accepts) = spawn_tcp_dns_on(listener, answer_map(&[("routed.test", answer_ip)]));
    for (host, ipv6, expected_rcode, expected_connections) in [
        (nodata_host, false, 2, 0),
        (nodata_host, true, 0, 1),
        (nxdomain_host, true, 0, 2),
    ] {
        let first = spawn_udp_dns_with_silent_type(
            answer_map(&[(nodata_host, loopback_v6), (nxdomain_host, loopback_v6)]),
            Some(TYPE_A),
        );
        let second = spawn_udp_dns_with_silent_type(
            HashMap::from([
                ((nodata_host.to_owned(), TYPE_A), (Vec::new(), 0, 0)),
                ((nxdomain_host.to_owned(), TYPE_A), (Vec::new(), 3, 0)),
            ]),
            Some(TYPE_AAAA),
        );
        let listen = free_dns_listener_port();
        let yaml = format!(
            r#"mixed-port: {}
ipv6: {ipv6}
rules: ['IP-CIDR6,::1/128,DIRECT,no-resolve', 'MATCH,REJECT']
dns:
  enable: true
  ipv6: false
  listen: 127.0.0.1:{listen}
  default-nameserver: ['udp://127.0.0.1:{}', 'udp://127.0.0.1:{}']
  proxy-server-nameserver: ['udp://127.0.0.1:{}']
  respect-rules: true
  nameserver: ['tcp://{host}:{upstream}']
"#,
            free_port(), first.port, second.port, second.port,
        );
        let mut kernel = start_kernel(&yaml);
        let reply = listener_query(SocketAddr::from((Ipv4Addr::LOCALHOST, listen)), "routed.test", TYPE_A)
            .await
            .expect("listener reply");
        assert_eq!(reply[3] & 0x0f, expected_rcode, "{host}, ipv6: {ipv6}");
        assert_eq!(first_answer_ip(&reply), ipv6.then_some(answer_ip));
        assert_eq!(accepts.load(Ordering::Relaxed), expected_connections);
        if ipv6 {
            assert_eq!(second.a_queries.load(Ordering::Relaxed), 1);
        } else {
            tokio::time::timeout(Duration::from_secs(2), async {
                while second.a_queries.load(Ordering::Relaxed) < 2 {
                    tokio::task::yield_now().await;
                }
            }).await.expect("one background retry after rejection");
            assert_eq!(second.queries.load(Ordering::Relaxed), 2, "only queried A");
        }
        kernel.stop().unwrap();
    }
}

#[tokio::test]
async fn routed_dns_uses_the_default_ipv6_timeout_when_configured_zero() {
    async fn receive_question(
        socket: &UdpSocket,
        packet: &mut [u8],
        qtype: u16,
    ) -> (usize, SocketAddr) {
        loop {
            let (len, peer) = socket.recv_from(packet).await.unwrap();
            if parse_question(&packet[..len]).is_some_and(|(_, kind, _)| kind == qtype) {
                return (len, peer);
            }
        }
    }

    let host = "route-upstream-v6-timeout.test";
    let answer_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));
    let listener = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    let (upstream, accepts) = spawn_tcp_dns_on(listener, answer_map(&[("routed.test", answer_ip)]));
    for (timeout, accepted) in [(0, true), (1, false)] {
        let first = common::bind_loopback_udp();
        let second = common::bind_loopback_udp();
        first.set_nonblocking(true).unwrap();
        second.set_nonblocking(true).unwrap();
        let first_port = first.local_addr().unwrap().port();
        let second_port = second.local_addr().unwrap().port();
        let bootstrap = tokio::spawn(async move {
            let first = UdpSocket::from_std(first).unwrap();
            let second = UdpSocket::from_std(second).unwrap();
            let mut a = [0; 512];
            let mut aaaa = [0; 512];
            let ((a_len, a_peer), (aaaa_len, aaaa_peer)) = tokio::join!(
                receive_question(&second, &mut a, TYPE_A),
                receive_question(&first, &mut aaaa, TYPE_AAAA),
            );
            second.send_to(&build_answer(&a[..a_len], &[], 0, 0), a_peer).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
            first.send_to(&build_answer(&aaaa[..aaaa_len], &[ip], 0, 60), aaaa_peer).await.unwrap();
        });
        let listen = free_dns_listener_port();
        let yaml = format!(
            r#"mixed-port: {}
ipv6: true
rules: ['IP-CIDR6,::1/128,DIRECT,no-resolve', 'MATCH,REJECT']
dns:
  enable: true
  ipv6: false
  ipv6-timeout: {timeout}
  listen: 127.0.0.1:{listen}
  default-nameserver: ['udp://127.0.0.1:{first_port}', 'udp://127.0.0.1:{second_port}']
  proxy-server-nameserver: ['udp://127.0.0.1:{second_port}']
  respect-rules: true
  nameserver: ['tcp://{host}:{upstream}']
"#,
            free_port(),
        );
        let loaded = load_config(&yaml, "routed-timeout").unwrap();
        assert_eq!(loaded.config.dns.ipv6_timeout, Duration::from_millis(timeout));
        let mut kernel = start_kernel(&yaml);
        let dns_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, listen));
        let reply = listener_query(dns_addr, "routed.test", TYPE_A).await.expect("listener reply");
        assert_eq!(reply[3] & 0x0f, if accepted { 0 } else { 2 }, "ipv6-timeout: {timeout}");
        assert_eq!(first_answer_ip(&reply), accepted.then_some(answer_ip), "ipv6-timeout: {timeout}");
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
        bootstrap.await.unwrap();
        kernel.stop().unwrap();
    }
}

#[tokio::test]
async fn rcode_listener_preserves_request_and_selects_policy() {
    let listen = free_dns_listener_port();
    let yaml = format!(
        "mixed-port: {}\nhosts:\n  alias.test: servfail.test\ndns:\n  enable: true\n  listen: 127.0.0.1:{listen}\n  nameserver: [rcode://refused]\n  nameserver-policy:\n    success.test: [rcode://success]\n    formerr.test: [rcode://format_error]\n    servfail.test: [rcode://server_failure]\n    nxdomain.test: [rcode://name_error]\n    notimp.test: [rcode://not_implemented]\n",
        free_port(),
    );
    let kernel = start_kernel(&yaml);
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, listen));
    for (name, qtype, expected) in [
        ("success.test", TYPE_A, 0),
        ("formerr.test", TYPE_A, 1),
        ("servfail.test", TYPE_A, 2),
        ("nxdomain.test", TYPE_A, 3),
        ("notimp.test", TYPE_A, 4),
        ("outside.test", TYPE_A, 5),
        ("outside.test", 16, 5),
        ("outside.test", 6, 5),
    ] {
        let answer = listener_query(addr, name, qtype).await.expect("DNS reply");
        assert_eq!(&answer[..2], &[0x12, 0x34], "{name}/{qtype}");
        assert_ne!(answer[2] & 0x80, 0, "response bit for {name}/{qtype}");
        assert_eq!(answer[3] & 0x0f, expected, "{name}/{qtype}");
        let question = parse_question(&answer).expect("response question");
        assert_eq!((question.0.as_str(), question.1), (name, qtype));
        assert!(parse_answers(&answer).is_empty(), "{name}/{qtype}");
    }
    let answer = listener_query(addr, "alias.test", TYPE_A).await.expect("alias reply");
    assert_eq!(answer[3] & 0x0f, 2);
    assert_eq!(
        parse_answers(&answer),
        vec![("alias.test".into(), 5, 10, "servfail.test".into())],
        "a synthesized SERVFAIL is a real response to the hosts target",
    );
    drop(kernel);
}

#[tokio::test]
async fn rcode_upstream_race_and_fallback_follow_pinned_selection() {
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));
    let upstream = spawn_udp_dns(answer_map(&[("a.test", ip)]));
    let udp = format!("udp://127.0.0.1:{}", upstream.port);
    let silent = spawn_silent_udp();
    let refused = spawn_udp_dns(HashMap::from([(("a.test".into(), TYPE_A), (Vec::new(), 5, 0))]));
    for (servers, extra, qtype, expected_rcode, expected_ip) in [
        (
            format!("'udp://127.0.0.1:{silent}', 'udp://127.0.0.1:{}', '{udp}'", refused.port),
            String::new(),
            TYPE_A,
            0,
            Some(ip),
        ),
        (format!("'{udp}', 'rcode://refused', 'rcode://success'"), String::new(), TYPE_A, 5, None),
        (format!("'{udp}', 'rcode://refused#disable-ipv6=true'"), String::new(), TYPE_A, 0, Some(ip)),
        ("'rcode://refused#disable-ipv6=true'".into(), String::new(), TYPE_A, 2, None),
        ("'rcode://refused#disable-ipv6=true'".into(), String::new(), 16, 2, None),
        ("'rcode://refused#disable-ipv4=true'".into(), String::new(), TYPE_A, 0, None),
        ("'rcode://refused'".into(), format!("  fallback: ['{udp}']\n  fallback-filter: {{geoip: false}}\n"), TYPE_A, 0, Some(ip)),
        (format!("'{udp}'"), "  fallback: [rcode://name_error]\n  fallback-filter: {geoip: false, domain: ['+.test']}\n".into(), TYPE_A, 3, None),
    ] {
        let listen = free_dns_listener_port();
        let yaml = format!(
            "mixed-port: {}\ndns:\n  enable: true\n  listen: 127.0.0.1:{listen}\n  nameserver: [{servers}]\n{extra}",
            free_port(),
        );
        let kernel = start_kernel(&yaml);
        let answer = listener_query(SocketAddr::from((Ipv4Addr::LOCALHOST, listen)), "a.test", qtype)
            .await
            .expect("DNS reply");
        assert_eq!(&answer[..2], &[0x12, 0x34], "{servers}/{qtype}");
        assert_eq!(answer[3] & 0x0f, expected_rcode, "{servers}/{qtype}");
        assert_eq!(first_answer_ip(&answer), expected_ip, "{servers}/{qtype}");
        drop(kernel);
    }
}

#[tokio::test]
async fn rcode_url_parameters_wrap_only_when_the_reference_would() {
    let listen = free_dns_listener_port();
    let yaml = format!(
        "mixed-port: {}\ndns:\n  enable: true\n  listen: 127.0.0.1:{listen}\n  nameserver: ['RCODE://user:p%40ss@refused']\n  nameserver-policy:\n    unknown.test: ['rcode://refused#disable-qtype-65530=true']\n    known.test: ['rcode://refused#disable-qtype-6=true']\n    zonemd.test: ['rcode://refused#disable-qtype-63=true']\n    encoded-type.test: ['rcode://refused#%64isable-ipv4%3Dtrue']\n    invalid-ecs.test: ['rcode://refused#ecs=invalid']\n    encoded-ecs.test: ['rcode://refused#ecs=1.2.3.4%2F24']\n",
        free_port(),
    );
    let kernel = start_kernel(&yaml);
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, listen));
    for (name, qtype, expected) in [
        ("outside.test", TYPE_A, 5),
        ("unknown.test", TYPE_A, 5),
        ("known.test", TYPE_A, 2),
        ("known.test", 6, 0),
        ("zonemd.test", TYPE_A, 2),
        ("zonemd.test", 63, 0),
        ("encoded-type.test", TYPE_A, 0),
        ("invalid-ecs.test", TYPE_A, 5),
        ("encoded-ecs.test", TYPE_A, 2),
    ] {
        let answer = listener_query(addr, name, qtype).await.expect("DNS reply");
        assert_eq!(&answer[..2], &[0x12, 0x34], "{name}/{qtype}");
        assert_eq!(answer[3] & 0x0f, expected, "{name}/{qtype}");
        assert!(parse_answers(&answer).is_empty(), "{name}/{qtype}");
    }
    drop(kernel);
}

#[tokio::test]
async fn udp_resolution_and_cache_ttl() {
    let server = spawn_udp_dns(answer_map(&[("cached.test", IpAddr::V4(Ipv4Addr::new(10, 9, 8, 7)))]));
    let listen = free_dns_listener_port();
    let yaml = format!(
        "mixed-port: {}\n{}",
        free_port(),
        dns_block(&format!("udp://127.0.0.1:{}", server.port), &format!("  listen: 127.0.0.1:{listen}\n"))
    );
    let mut kernel = start_kernel(&yaml);
    let dns = kernel.dns().expect("DNS runtime");
    assert_eq!(
        dns.resolve_one("cached.test").await,
        Some(IpAddr::V4(Ipv4Addr::new(10, 9, 8, 7)))
    );
    // Second lookup is answered from the cache: one upstream query only.
    assert_eq!(
        dns.resolve_one("cached.test").await,
        Some(IpAddr::V4(Ipv4Addr::new(10, 9, 8, 7)))
    );
    assert_eq!(server.queries.load(Ordering::Relaxed), 1);
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(("127.0.0.1", listen)).await.unwrap();
    let mut invalid = dns_query_packet("cached.test", TYPE_A);
    invalid[..2].copy_from_slice(&0xb31du16.to_be_bytes());
    invalid[12..14].copy_from_slice(&[0xc0, 12]); // A pointer to itself is invalid.
    client.send(&invalid).await.unwrap();
    let mut reply = [0u8; 512];
    tokio::time::timeout(Duration::from_secs(2), client.recv(&mut reply)).await.unwrap().unwrap();
    assert_eq!(&reply[..2], &[0xb3, 0x1d]);
    assert_eq!(reply[3] & 0xf, 1);

    let valid = dns_query_packet("CaChEd.TeSt", TYPE_A);
    client.send(&valid).await.unwrap();
    let size = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut reply)).await.unwrap().unwrap();
    assert_eq!(&reply[..2], &valid[..2]);
    assert_eq!(first_answer_ip(&reply[..size]), Some(IpAddr::V4(Ipv4Addr::new(10, 9, 8, 7))));

    let mut padded = valid;
    padded[..2].copy_from_slice(&0xab4du16.to_be_bytes());
    padded[10..12].copy_from_slice(&1u16.to_be_bytes());
    padded.push(0); // EDNS OPT record at the root.
    for field in [41u16, 1232, 0, 0x8000, 604, 12, 600] {
        padded.extend_from_slice(&field.to_be_bytes());
    }
    let option_length = padded.len() - 2;
    padded.extend_from_slice(&[0; 600]);
    client.send(&padded).await.unwrap();
    let size = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut reply)).await.unwrap().unwrap();
    assert_eq!(&reply[..2], &padded[..2]);
    assert_eq!(first_answer_ip(&reply[..size]), Some(IpAddr::V4(Ipv4Addr::new(10, 9, 8, 7))));
    assert_eq!(&reply[10..12], &[0, 1]);
    assert_eq!(&reply[size - 11..size], &[0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);

    let mut invalid_edns = padded;
    invalid_edns[option_length..option_length + 2].copy_from_slice(&601u16.to_be_bytes());
    client.send(&invalid_edns).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), client.recv(&mut reply)).await.unwrap().unwrap();
    assert_eq!(&reply[..2], &invalid_edns[..2]);
    assert_eq!(reply[3] & 0xf, 1);
    assert_eq!(server.queries.load(Ordering::Relaxed), 1);
    // NXDOMAIN is an error the caller can observe, not an empty success.
    assert_eq!(dns.resolve_one("missing.test").await, None);
    kernel.stop().ok();
}

#[tokio::test]
async fn cache_clear_invalidates_main_direct_and_proxy_answers() {
    let name = "split-view.test";
    let ips = [1, 2, 3].map(|n| IpAddr::V4(Ipv4Addr::new(192, 0, 2, n)));
    for algorithm in ["arc", "lru"] {
        let [main, direct, proxy] = ips.map(|ip| spawn_udp_dns(answer_map(&[(name, ip)])));
        let yaml = format!(
            "mixed-port: {}\n{}",
            free_port(),
            dns_block(&format!("udp://127.0.0.1:{}", main.port), &format!(
                "  cache-max-size: 1\n  cache-algorithm: {algorithm}\n  direct-nameserver: ['udp://127.0.0.1:{}']\n  proxy-server-nameserver: ['udp://127.0.0.1:{}']\n",
                direct.port, proxy.port,
            )),
        );
        let mut kernel = start_kernel(&yaml);
        let dns = kernel.dns().unwrap();
        for expected in [1, 1, 2] {
            if expected == 2 {
                dns.clear_cache();
            }
            assert_eq!(dns.resolve_one(name).await, Some(ips[0]));
            assert_eq!(dns.resolve_direct(name).await.unwrap(), vec![ips[1]]);
            assert_eq!(dns.resolve_proxy_server(name).await.unwrap(), vec![ips[2]]);
            for upstream in [&main, &direct, &proxy] {
                assert_eq!(upstream.a_queries.load(Ordering::Relaxed), expected);
            }
        }
        kernel.stop().unwrap();
    }
}

#[tokio::test]
async fn concurrent_dns_misses_share_a_query_and_cache_keeps_recent_names() {
    let ip = IpAddr::V4(Ipv4Addr::new(10, 9, 8, 7));
    let upstream = spawn_udp_dns(answer_map(&[
        ("hot.test", ip), ("old.test", ip), ("new.test", ip),
    ]));
    let yaml = format!(
        "mixed-port: {}\n{}",
        free_port(),
        dns_block(&format!("udp://127.0.0.1:{}", upstream.port), "  cache-max-size: 2\n")
    );
    let mut kernel = start_kernel(&yaml);
    let dns = kernel.dns().unwrap();
    let mut requests = tokio::task::JoinSet::new();
    for index in 0..128 {
        let dns = dns.clone();
        let name = if index % 2 == 0 { "hot.test" } else { "HOT.TEST." };
        requests.spawn(async move { dns.resolve_one(name).await });
    }
    while let Some(answer) = requests.join_next().await {
        assert_eq!(answer.unwrap(), Some(ip));
    }
    assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);
    for name in ["old.test", "hot.test", "new.test", "hot.test"] {
        assert_eq!(dns.resolve_one(name).await, Some(ip));
    }
    assert_eq!(upstream.queries.load(Ordering::Relaxed), 3);
    assert_eq!(dns.resolve_one("old.test").await, Some(ip));
    assert_eq!(upstream.queries.load(Ordering::Relaxed), 4);
    kernel.stop().unwrap();
}

#[tokio::test]
async fn a_usable_primary_answer_does_not_wait_for_a_silent_fallback() {
    let ip = IpAddr::V4(Ipv4Addr::new(10, 9, 8, 7));
    let primary = spawn_udp_dns(answer_map(&[("primary.test", ip)]));
    let fallback = spawn_silent_udp();
    let yaml = format!(
        "mixed-port: {}\n{}",
        free_port(),
        dns_block(
            &format!("udp://127.0.0.1:{}", primary.port),
            &format!(
                "  fallback: [udp://127.0.0.1:{fallback}]\n  fallback-filter: {{geoip: false}}\n  fallback-lazy-query: false\n"
            )
        )
    );
    let mut kernel = start_kernel(&yaml);
    let dns = kernel.dns().unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), dns.resolve_one("primary.test")).await.unwrap(),
        Some(ip)
    );
    kernel.stop().unwrap();
    let silent_main = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup = spawn_udp_dns(answer_map(&[("after-roam.test", ip)]));
    for lazy in [false, true] {
        let recovery = format!(
            "mixed-port: 0\nexternal-controller: 127.0.0.1:0\n{}",
            dns_block(
                &format!("tls://{}", silent_main.local_addr().unwrap()),
                &format!(
                    "  fallback: ['udp://127.0.0.1:{}']\n  fallback-filter: {{geoip: false}}\n  fallback-lazy-query: {lazy}\n",
                    backup.port,
                ),
            ),
        );
        let mut kernel = start_kernel(&recovery);
        notify_dns_network_event(&kernel, "changed").await;
        let dns = kernel.dns().unwrap();
        let attempts = backup.queries.load(Ordering::Relaxed);
        let answer = tokio::time::timeout(
            Duration::from_millis(2200),
            dns.answer_query(&dns_query_packet("after-roam.test", TYPE_A)),
        ).await.expect("a positive fallback should not wait out a silent primary after handover");
        assert_eq!(first_answer_ip(&answer), Some(ip));
        assert_eq!(parse_answers(&answer)[0].2, 5);
        assert_eq!(dns.resolve_one("after-roam.test").await, Some(ip));
        assert_eq!(backup.queries.load(Ordering::Relaxed), attempts + 1);
        kernel.stop().unwrap();
    }

    let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let backup = spawn_udp_dns(HashMap::from([
        (("main-private.test".into(), TYPE_A), (vec![IpAddr::from([192, 0, 2, 41])], 0, 60)),
        (("negative-backup.test".into(), TYPE_A), (Vec::new(), 3, 60)),
    ]));
    let recovery = format!(
        "mixed-port: 0\nexternal-controller: 127.0.0.1:0\n{}",
        dns_block(
            &format!("udp://{}", primary.local_addr().unwrap()),
            &format!("  fallback: ['udp://127.0.0.1:{}']\n  fallback-filter: {{geoip: false}}\n", backup.port),
        ),
    );
    let mut kernel = start_kernel(&recovery);
    notify_dns_network_event(&kernel, "changed").await;
    let dns = kernel.dns().unwrap();
    for (name, delay_ms) in [("main-private.test", 120), ("negative-backup.test", 1200)] {
        let request = dns_query_packet(name, TYPE_A);
        let (answer, ()) = tokio::join!(dns.answer_query(&request), async {
            let (query, peer) = upstream_question(&primary).await;
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            primary.send_to(&build_answer(&query, &[ip], 0, 60), peer).await.unwrap();
        });
        assert_eq!(first_answer_ip(&answer), Some(ip), "{name}");
        assert_eq!(parse_answers(&answer)[0].2, 60, "{name}");
    }
    kernel.stop().unwrap();
}

#[tokio::test]
async fn negative_answers_cache_through_the_authority_ttl() {
    let (port, queries) = spawn_negative_cache_dns();
    let yaml = format!(
        "mixed-port: {}\n{}",
        free_port(),
        dns_block(&format!("udp://127.0.0.1:{port}"), "")
    );
    let mut kernel = start_kernel(&yaml);
    let dns = kernel.dns().expect("dns");
    assert_eq!(dns.resolve_one("negative.test").await, None);
    assert_eq!(dns.resolve_one("negative.test").await, None);
    assert_eq!(
        queries.load(Ordering::Relaxed),
        1,
        "the NXDOMAIN answer is cached for the authority TTL"
    );
    kernel.stop().ok();
}

#[tokio::test]
async fn tcp_dns_reuses_streams_only_for_eligible_upstream_addresses() {
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));
    let listener = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    let (port, accepts) = spawn_tcp_dns_on(listener, answer_map(&[
        ("first.test", ip), ("v4-only.test", ip), ("again.test", ip),
    ]));
    let yaml = format!(r#"mixed-port: 0
hosts:
  dual.seed.test: ['255.255.255.255', '::1']
  v4.seed.test: 255.255.255.255
dns:
  enable: true
  ipv6: false
  nameserver: ['tcp://dual.seed.test:{port}']
  nameserver-policy:
    v4-only.test: ['tcp://v4.seed.test:{port}']
"#);
    let mut kernel = start_kernel(&yaml);
    let dns = kernel.dns().unwrap();
    for (name, expected) in [("first.test", Some(ip)), ("v4-only.test", None), ("again.test", Some(ip))] {
        let reply = dns.answer_query(&dns_query_packet(name, TYPE_A)).await;
        assert_eq!(reply[3] & 15, if expected.is_some() { 0 } else { 2 }, "{name}");
        assert_eq!(first_answer_ip(&reply), expected, "{name}");
    }
    assert_eq!(accepts.load(Ordering::Relaxed), 1, "the permitted upstream reused its IPv6 stream");
    kernel.stop().unwrap();
}

#[tokio::test]
async fn dns_flush_retires_tcp_streams_and_resume_restarts_pending_queries() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_dns_listener_port()));
    let mut kernel = start_kernel(&format!(
        "mixed-port: 0\nexternal-controller: 127.0.0.1:0\n{}",
        dns_block(&format!("'tcp://{upstream}'"), &format!("  listen: {addr}\n"))
    ));
    let dns = kernel.dns().unwrap();
    let resolve = |name: &'static str| {
        let dns = dns.clone();
        tokio::spawn(async move { dns.resolve_one(name).await })
    };
    let old_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));
    let new_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 22));
    tokio::time::timeout(Duration::from_secs(4), async {
        let held = resolve("held.test");
        let (mut old, _) = listener.accept().await.unwrap();
        let mut packet = vec![0; usize::from(old.read_u16().await.unwrap())];
        old.read_exact(&mut packet).await.unwrap();
        dns.clear_cache();
        let answer = build_answer(&packet, &[old_ip], 0, 60);
        old.write_u16(answer.len() as u16).await.unwrap();
        old.write_all(&answer).await.unwrap();
        assert_eq!(held.await.unwrap(), Some(old_ip));

        let fresh = resolve("fresh.test");
        let mut byte = [0];
        assert_eq!(old.read(&mut byte).await.unwrap(), 0, "the old stream must close");
        let (mut new, _) = listener.accept().await.unwrap();
        packet.resize(usize::from(new.read_u16().await.unwrap()), 0);
        new.read_exact(&mut packet).await.unwrap();
        assert_eq!(parse_question(&packet).unwrap().0, "fresh.test");
        let answer = build_answer(&packet, &[new_ip], 0, 60);
        new.write_u16(answer.len() as u16).await.unwrap();
        new.write_all(&answer).await.unwrap();
        assert_eq!(fresh.await.unwrap(), Some(new_ip));

        let client_query = dns_query_packet("wake.test", TYPE_A);
        let mut downstream = tokio::net::TcpStream::connect(addr).await.unwrap();
        downstream.write_u16(client_query.len() as u16).await.unwrap();
        downstream.write_all(&client_query).await.unwrap();
        packet.resize(usize::from(new.read_u16().await.unwrap()), 0);
        new.read_exact(&mut packet).await.unwrap();
        assert_eq!(parse_question(&packet).unwrap().0, "wake.test");
        notify_dns_network_event(&kernel, "resume").await;
        assert_eq!(new.read(&mut byte).await.unwrap(), 0, "wake closes the pending upstream socket");
        let (mut recovered, _) = listener.accept().await.unwrap();
        packet.resize(usize::from(recovered.read_u16().await.unwrap()), 0);
        recovered.read_exact(&mut packet).await.unwrap();
        assert_eq!(parse_question(&packet).unwrap().0, "wake.test");
        let answer = build_answer(&packet, &[new_ip], 0, 60);
        recovered.write_u16(answer.len() as u16).await.unwrap();
        recovered.write_all(&answer).await.unwrap();
        packet.resize(usize::from(downstream.read_u16().await.unwrap()), 0);
        downstream.read_exact(&mut packet).await.unwrap();
        assert_eq!(&packet[..2], &client_query[..2]);
        assert_eq!(first_answer_ip(&packet), Some(new_ip));
        let cached = query_dns_stream(&mut downstream, &client_query).await;
        assert_eq!(first_answer_ip(&cached), Some(new_ip));
    }).await.expect("manual flush completes the old exchange and wake retries the pending TCP request");
    kernel.stop().unwrap();
}

#[tokio::test]
async fn plain_http_doh_transport() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::TcpStream;

    async fn question(stream: &mut BufReader<TcpStream>, name: &str) -> Vec<u8> {
        let mut line = String::new();
        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
        let path = line.split_whitespace().nth(1).unwrap();
        let packet = base64_url_decode(path.split_once("dns=").unwrap().1).unwrap();
        assert_eq!(parse_question(&packet).unwrap().0, name);
        while line != "\r\n" {
            line.clear();
            assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
        }
        packet
    }

    async fn answer(stream: &mut BufReader<TcpStream>, body: &[u8], close: bool) {
        let close = if close { "Connection: close\r\n" } else { "" };
        let head = format!("HTTP/1.1 200 OK\r\n{close}Content-Length: {}\r\n\r\n", body.len());
        stream.get_mut().write_all(head.as_bytes()).await.unwrap();
        stream.get_mut().write_all(body).await.unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let yaml = format!(
        "mixed-port: 0\n{}",
        dns_block(&format!("http://127.0.0.1:{port}/dns-query"), "")
    );
    let mut kernel = start_kernel(&yaml);
    let dns = kernel.dns().unwrap();
    let ip = IpAddr::V4(Ipv4Addr::new(10, 4, 0, 1));
    let resolve = |name: &'static str| {
        let dns = dns.clone();
        tokio::spawn(async move { dns.resolve_one(name).await })
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let first = resolve("chunked.test");
        let mut first_stream = BufReader::new(listener.accept().await.unwrap().0);
        let query = question(&mut first_stream, "chunked.test").await;
        let body = build_answer(&query, &[ip], 0, 60);
        let head = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n", body.len());
        first_stream.get_mut().write_all(head.as_bytes()).await.unwrap();
        first_stream.get_mut().write_all(&body).await.unwrap();
        first_stream.get_mut().write_all(b"\r\n0\r\nX-Final: 1\r\n\r\n").await.unwrap();
        assert_eq!(first.await.unwrap(), Some(ip));

        let second = resolve("reused.test");
        let query = question(&mut first_stream, "reused.test").await;
        answer(&mut first_stream, &build_answer(&query, &[ip], 0, 60), true).await;
        assert_eq!(second.await.unwrap(), Some(ip));
        assert_eq!(first_stream.read(&mut [0]).await.unwrap(), 0);

        let held = resolve("held.test");
        let mut retired = BufReader::new(listener.accept().await.unwrap().0);
        let query = question(&mut retired, "held.test").await;
        dns.clear_cache();
        answer(&mut retired, &build_answer(&query, &[ip], 0, 60), false).await;
        assert_eq!(held.await.unwrap(), Some(ip));
        assert_eq!(retired.read(&mut [0]).await.unwrap(), 0);

        let fresh = resolve("fresh.test");
        let mut socket = BufReader::new(listener.accept().await.unwrap().0);
        let query = question(&mut socket, "fresh.test").await;
        answer(&mut socket, &build_answer(&query, &[ip], 0, 60), false).await;
        assert_eq!(fresh.await.unwrap(), Some(ip));
        drop(socket);

        let recovered = resolve("recovered.test");
        let mut socket = BufReader::new(listener.accept().await.unwrap().0);
        let query = question(&mut socket, "recovered.test").await;
        answer(&mut socket, &build_answer(&query, &[ip], 0, 60), false).await;
        assert_eq!(recovered.await.unwrap(), Some(ip));
    }).await.expect("HTTP/1.1 keeps a complete response, closes on flush and redials a stale peer");
    kernel.stop().ok();
}

#[tokio::test]
async fn nameserver_policy_selects_the_configured_server() {
    let main = spawn_udp_dns(answer_map(&[("default.test", IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))]));
    let policy = spawn_udp_dns(answer_map(&[
        ("policy.test", IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3))),
        ("deep.policy.test", IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3))),
    ]));
    let yaml = format!(
        "mixed-port: {}\n{}  nameserver-policy:\n    '+.policy.test': ['udp://127.0.0.1:{}']\n",
        free_port(),
        dns_block(&format!("udp://127.0.0.1:{}", main.port), ""),
        policy.port
    );
    let mut kernel = start_kernel(&yaml);
    let dns = kernel.dns().expect("DNS runtime");
    // `+.policy.test` matches the name and every subdomain, and the policy
    // server answers instead of the main list.
    assert_eq!(
        dns.resolve_one("policy.test").await,
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)))
    );
    assert_eq!(
        dns.resolve_one("deep.policy.test").await,
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)))
    );
    assert_eq!(
        dns.resolve_direct("deep.policy.test").await,
        Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3))])
    );
    assert_eq!(
        dns.resolve_one("default.test").await,
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
    );
    assert_eq!(
        dns.policy_servers_for("deep.policy.test"),
        vec![format!("udp://127.0.0.1:{}", policy.port)]
    );
    kernel.stop().ok();
}

#[tokio::test]
async fn fallback_ip_and_domain_filters() {
    let main = spawn_udp_dns(HashMap::from([
        (
            ("filtered.test".to_string(), TYPE_A),
            (vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))], 0, 60),
        ),
        (
            ("public.test".to_string(), TYPE_A),
            (vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))], 0, 60),
        ),
        (
            ("only.test".to_string(), TYPE_A),
            (vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))], 0, 60),
        ),
    ]));
    let fallback = spawn_udp_dns(HashMap::from([
        (
            ("filtered.test".to_string(), TYPE_A),
            (vec![IpAddr::V4(Ipv4Addr::new(7, 7, 7, 7))], 0, 60),
        ),
        (
            ("only.test".to_string(), TYPE_A),
            (vec![IpAddr::V4(Ipv4Addr::new(6, 6, 6, 6))], 0, 60),
        ),
    ]));
    let yaml = format!(
        "mixed-port: {}\n{}  fallback: ['udp://127.0.0.1:{}']\n  fallback-filter:\n    geoip: false\n    ipcidr: ['1.0.0.0/8']\n    domain: ['+.only.test']\n",
        free_port(),
        dns_block(&format!("udp://127.0.0.1:{}", main.port), ""),
        fallback.port
    );
    let mut kernel = start_kernel(&yaml);
    let dns = kernel.dns().expect("DNS runtime");
    // A main answer inside `ipcidr` falls back.
    assert_eq!(
        dns.resolve_one("filtered.test").await,
        Some(IpAddr::V4(Ipv4Addr::new(7, 7, 7, 7)))
    );
    assert_eq!(
        dns.resolve_direct("filtered.test").await,
        Ok(vec![IpAddr::V4(Ipv4Addr::new(7, 7, 7, 7))])
    );
    // A public main answer wins without the fallback answer.
    assert_eq!(
        dns.resolve_one("public.test").await,
        Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
    );
    // A domain filter sends the query to the fallback only.
    assert_eq!(
        dns.resolve_one("only.test").await,
        Some(IpAddr::V4(Ipv4Addr::new(6, 6, 6, 6)))
    );
    kernel.stop().ok();
}

#[tokio::test]
async fn dot_and_doh_transports_verify_the_server_certificate() {
    let Some(cert) = make_cert() else {
        eprintln!("skipping DoT/DoH: the openssl CLI is unavailable");
        return;
    };
    let map = answer_map(&[
        ("dot.test", IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1))),
        ("doh.test", IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2))),
    ]);
    let dot = spawn_dot_dns(&cert, map.clone());
    let doh = spawn_doh_dns(&cert, map);
    let ca = cert.ca_pem.display().to_string();
    let yaml_dot = format!(
        "mixed-port: {}\ntls:\n  custom-cert: ['{ca}']\n{}",
        free_port(),
        dns_block(&format!("tls://127.0.0.1:{}", dot), "")
    );
    let mut kernel = start_kernel(&yaml_dot);
    assert_eq!(
        kernel.dns().expect("dns").resolve_one("dot.test").await,
        Some(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)))
    );
    kernel.stop().ok();

    let yaml_doh = format!(
        "mixed-port: {}\ntls:\n  custom-cert: ['{ca}']\n{}",
        free_port(),
        dns_block(&format!("https://127.0.0.1:{doh}/dns-query"), "")
    );
    let mut kernel = start_kernel(&yaml_doh);
    assert_eq!(
        kernel.dns().expect("dns").resolve_one("doh.test").await,
        Some(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2)))
    );
    kernel.stop().ok();
    let _ = std::fs::remove_dir_all(&cert.dir);
}

#[tokio::test]
async fn dot_pool_isolates_policies_with_different_certificate_names() {
    if std::process::Command::new("openssl").arg("version").output().is_err() {
        return;
    }
    let cert = make_cert().expect("create DoT test certificate");
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));
    let port = spawn_dot_dns(&cert, answer_map(&[("warm.test", ip), ("strict.test", ip)]));
    let yaml = format!(
        "mixed-port: {}\ntls:\n  custom-cert: ['{}']\ndns:\n  enable: true\n  ipv6: false\n  nameserver: ['tls://127.0.0.1:{port}#name-cert-verify=localhost&skip-cert-verify=true']\n  nameserver-policy:\n    strict.test: ['tls://127.0.0.1:{port}#name-cert-verify=wrong.invalid&skip-cert-verify=true']\n",
        free_port(), cert.ca_pem.display()
    );
    let mut kernel = start_kernel(&yaml);
    let dns = kernel.dns().unwrap();
    assert_eq!(dns.resolve_one("warm.test").await, Some(ip));
    assert_eq!(dns.resolve_one("strict.test").await, None);
    kernel.stop().unwrap();
    std::fs::remove_dir_all(&cert.dir).unwrap();
}

#[tokio::test]
async fn doh_h2_cache_clear_releases_idle_sessions_and_finishes_active_streams() {
    let Some(cert) = make_cert() else { return };
    let mut tls = tls_server_config(&cert);
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (requests, mut received) = tokio::sync::mpsc::channel(4);
    let (closed, mut closures) = tokio::sync::mpsc::channel(2);
    let peer = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        for id in 1..=3 {
            let (stream, _) = listener.accept().await.unwrap();
            let tls = acceptor.clone();
            let requests = requests.clone();
            let closed = closed.clone();
            connections.spawn(async move {
                let stream = tls.accept(stream).await.unwrap();
                let mut session = h2::server::handshake(stream).await.unwrap();
                while let Some(Ok((request, respond))) = session.accept().await {
                    let query = request.uri().query().unwrap().strip_prefix("dns=").unwrap();
                    let wire = base64_url_decode(query).unwrap();
                    requests.send((id, wire, respond)).await.unwrap();
                }
                closed.send(id).await.unwrap();
            });
        }
        while let Some(result) = connections.join_next().await { result.unwrap(); }
    });
    let yaml = format!("mixed-port: {}\ntls:\n  custom-cert: ['{}']\n{}", free_port(), cert.ca_pem.display(),
        dns_block(&format!("'https://127.0.0.1:{port}/dns-query'"), ""));
    let mut kernel = start_kernel(&yaml);
    let dns = kernel.dns().unwrap();
    let resolve = |name: &'static str| {
        let dns = dns.clone();
        tokio::spawn(async move { dns.resolve_one(name).await })
    };
    let expected = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 62));
    let respond = |query: Vec<u8>, mut response: h2::server::SendResponse<bytes::Bytes>| {
        let body = build_answer(&query, &[expected], 0, 60);
        response.send_response(http::Response::new(()), false).unwrap()
            .send_data(body.into(), true).unwrap();
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let first = resolve("first.h2.test");
        let (id, query, reply) = received.recv().await.unwrap();
        assert_eq!(id, 1);
        dns.clear_cache();
        let second = resolve("second.h2.test");
        let (id, fresh, fresh_reply) = received.recv().await.unwrap();
        assert_eq!(id, 2);
        respond(fresh, fresh_reply);
        assert_eq!(second.await.unwrap(), Some(expected));
        respond(query, reply);
        assert_eq!(first.await.unwrap(), Some(expected));
        assert_eq!(closures.recv().await, Some(1));
        dns.clear_cache();
        assert_eq!(closures.recv().await, Some(2));
        let third = resolve("idle.h2.test");
        let (id, idle, idle_reply) = received.recv().await.unwrap();
        assert_eq!(id, 3);
        respond(idle, idle_reply);
        assert_eq!(third.await.unwrap(), Some(expected));
    }).await.expect("active query completed and cache clear closed both HTTP/2 transports");
    tokio::time::timeout(Duration::from_secs(15), async {
        assert_eq!(closures.recv().await, Some(3));
        peer.await.unwrap();
    }).await.expect("an idle HTTP/2 session closed while the resolver was still running");
    kernel.stop().unwrap();
    std::fs::remove_dir_all(cert.dir).unwrap();
}

fn dns_quic_peer_with_silent_ipv4(config: quinn::ServerConfig) -> (quinn::Endpoint, UdpSocket) {
    loop {
        let silent = common::bind_loopback_udp();
        let port = silent.local_addr().unwrap().port();
        match quinn::Endpoint::server(config.clone(), (Ipv6Addr::LOCALHOST, port).into()) {
            Ok(endpoint) => {
                silent.set_nonblocking(true).unwrap();
                return (endpoint, UdpSocket::from_std(silent).unwrap());
            }
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => panic!("bind IPv6 DNS peer: {error}"),
        }
    }
}

#[tokio::test]
async fn forced_doh_http3_carries_dns_and_verifies_the_certificate() {
    use billow_kernel::outbound::h3;
    use quinn::crypto::rustls::QuicServerConfig;

    let Some(cert) = make_cert() else {
        eprintln!("skipping DoH HTTP/3: the openssl CLI is unavailable");
        return;
    };
    let reply = Ipv4Addr::new(10, 3, 0, 1);
    let mut server_config = tls_server_config(&cert);
    server_config.alpn_protocols = vec![b"h3".to_vec()];
    let config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_config).unwrap()));
    let (endpoint, silent) = dns_quic_peer_with_silent_ipv4(config);
    let port = endpoint.local_addr().unwrap().port();
    let bootstrap = spawn_udp_dns(HashMap::from([
        (("upstream.doh.test".into(), TYPE_A), (vec![Ipv4Addr::LOCALHOST.into()], 0, 60)),
        (("upstream.doh.test".into(), TYPE_AAAA), (vec![Ipv6Addr::LOCALHOST.into()], 0, 60)),
    ]));
    let (observed, mut requests) = tokio::sync::mpsc::channel(2);
    let (disconnected, mut closures) = tokio::sync::mpsc::channel(2);
    let peer = tokio::spawn(async move {
        for name in ["doh3.test", "fresh.test"] {
            let client = endpoint.accept().await.unwrap().await.unwrap();
            let mut control = client.open_uni().await.unwrap();
            control.write_all(&[0, 4, 0]).await.unwrap(); // control stream, empty SETTINGS
            let (mut send, mut recv) = client.accept_bi().await.unwrap();
            let (frame_type, payload) = h3::read_frame(&mut recv).await.unwrap().unwrap();
            assert_eq!(frame_type, 1);
            let headers = h3::decode_field_section(&payload).unwrap();
            let path = headers.iter().find(|(key, _)| key == ":path").unwrap().1.as_str();
            let query = base64_url_decode(path.strip_prefix("/dns-query?dns=").unwrap()).unwrap();
            assert_eq!(&query[..2], &[0, 0]);
            assert_eq!(parse_question(&query).unwrap().0, name);
            let (release, wait) = tokio::sync::oneshot::channel();
            observed.send(release).await.unwrap();
            wait.await.unwrap();
            let headers = h3::encode_field_section(&[(":status", "200"), ("content-type", "application/dns-message")]);
            let answer = build_answer(&query, &[IpAddr::V4(reply)], 0, 60);
            let mut response = Vec::new();
            for (kind, payload) in [(1, headers), (0, answer[..12].to_vec()), (0, answer[12..].to_vec())] {
                h3::encode_varint(kind, &mut response);
                h3::encode_varint(payload.len() as u64, &mut response);
                response.extend(payload);
            }
            send.write_all(&response).await.unwrap();
            send.finish().unwrap();
            client.closed().await;
            disconnected.send(name).await.unwrap();
        }
    });
    let ca = cert.ca_pem.display();
    let listen = SocketAddr::from((Ipv4Addr::LOCALHOST, free_dns_listener_port()));
    let yaml = format!(
        "mixed-port: {}\nipv6: true\ntls:\n  custom-cert: ['{ca}']\ndns:\n  enable: true\n  ipv6: false\n  listen: {listen}\n  default-nameserver: ['udp://127.0.0.1:{}']\n  nameserver: ['https://upstream.doh.test:{port}/dns-query#h3=true&name-cert-verify=localhost']\n",
        free_port(), bootstrap.port,
    );
    let mut kernel = start_kernel(&yaml);
    let dns = kernel.dns().unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        for name in ["doh3.test", "fresh.test"] {
            let query = tokio::spawn(listener_query(listen, name, TYPE_A));
            let release = tokio::time::timeout(Duration::from_secs(2), requests.recv())
                .await.expect("HTTP/3 tries IPv6 when the IPv4 handshake receives no answer").unwrap();
            if name == "doh3.test" {
                dns.clear_cache(); // Keep the active stream until the response arrives.
            }
            release.send(()).unwrap();
            let answer = query.await.unwrap().expect("HTTP/3 returned the DNS answer");
            assert_eq!(first_answer_ip(&answer), Some(IpAddr::V4(reply)));
            if name == "fresh.test" {
                dns.clear_cache(); // This session is now idle.
            }
            let retired = tokio::time::timeout(Duration::from_secs(2), closures.recv())
                .await.expect("the peer observed the detached HTTP/3 session close");
            assert_eq!(retired, Some(name));
        }
        peer.await.unwrap();
    }).await.expect("active HTTP/3 queries finish and detached sessions close");
    let mut initial = [0; 1500];
    assert!(silent.try_recv(&mut initial).unwrap() >= 1200);
    assert_eq!(bootstrap.queries.load(Ordering::Relaxed), 2);
    kernel.stop().unwrap();
    let _ = std::fs::remove_dir_all(&cert.dir);
}

#[tokio::test]
async fn timeout_is_reported_and_the_call_returns() {
    let port = spawn_silent_udp();
    let yaml = format!(
        "mixed-port: {}\n{}",
        free_port(),
        dns_block(&format!("udp://127.0.0.1:{port}"), "")
    );
    let mut kernel = start_kernel(&yaml);
    let dns = kernel.dns().expect("dns");
    let started = std::time::Instant::now();
    let result = dns.resolve_one("slow.test").await;
    assert_eq!(result, None);
    assert!(
        started.elapsed() >= Duration::from_secs(4),
        "the pinned 5s DNS timeout applies"
    );
    kernel.stop().ok();
}

// ---------------------------------------------------------------------------
// fake-ip and the DNS server
// ---------------------------------------------------------------------------

fn dns_query_packet(name: &str, qtype: u16) -> Vec<u8> {
    let mut query = Vec::new();
    query.extend_from_slice(&0x1234u16.to_be_bytes());
    query.extend_from_slice(&0x0100u16.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    encode_name(&mut query, name);
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    query
}

async fn dns_query_tcp(addr: SocketAddr, name: &str, qtype: u16) -> Vec<u8> {
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect dns tcp");
    let query = dns_query_packet(name, qtype);
    query_dns_stream(&mut stream, &query).await
}

async fn query_dns_stream(stream: &mut tokio::net::TcpStream, query: &[u8]) -> Vec<u8> {
    stream.write_all(&(query.len() as u16).to_be_bytes()).await.unwrap();
    stream.write_all(query).await.unwrap();
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await.expect("dns length");
    let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut body).await.expect("dns body");
    body
}

#[tokio::test]
async fn tcp_dns_listener_releases_a_used_connection_after_the_pinned_query_budget() {
    let listen = free_dns_listener_port();
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, listen));
    let yaml = format!(
        "mixed-port: {}\nhosts: {{sample.test: 192.0.2.8}}\ndns:\n  enable: true\n  listen: {addr}\n  nameserver: ['rcode://refused']\n",
        free_port(),
    );
    let _kernel = start_kernel(&yaml);
    let ip = Some(Ipv4Addr::new(192, 0, 2, 8).into());
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut query = dns_query_packet("sample.test", TYPE_A);
    for id in 1..=128u16 {
        query[..2].copy_from_slice(&id.to_be_bytes());
        let reply = query_dns_stream(&mut stream, &query).await;
        assert_eq!(reply[..2], id.to_be_bytes());
        assert_eq!(first_answer_ip(&reply), ip);
    }
    let eof = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut [0]))
        .await.expect("listener must close after its 128th response").unwrap();
    assert_eq!(eof, 0);
    assert_eq!(first_answer_ip(&dns_query_tcp(addr, "sample.test", TYPE_A).await), ip);
}

#[tokio::test]
async fn named_dns_outbound_relays_tcp_and_udp_without_contacting_the_destination() {
    async fn socks(inbound: SocketAddr, command: u8, port: u16) -> (tokio::net::TcpStream, SocketAddr) {
        let mut stream = tokio::net::TcpStream::connect(inbound).await.unwrap();
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut auth = [0; 2];
        stream.read_exact(&mut auth).await.unwrap();
        assert_eq!(auth, [5, 0]);
        let [hi, lo] = port.to_be_bytes();
        stream.write_all(&[5, command, 0, 1, 127, 0, 0, 1, hi, lo]).await.unwrap();
        let mut reply = [0; 10];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[..4], [5, 0, 0, 1]);
        (stream, SocketAddr::from(([127, 0, 0, 1], u16::from_be_bytes([reply[8], reply[9]]))))
    }

    let tcp_origin = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    tcp_origin.set_nonblocking(true).unwrap();
    let udp_origin = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp_origin.set_nonblocking(true).unwrap();
    let tcp_port = tcp_origin.local_addr().unwrap().port();
    let udp_port = udp_origin.local_addr().unwrap().port();
    let many_addresses: Vec<_> = (1..=240).map(|last| format!("192.0.2.{last}")).collect();
    let mixed = free_port();
    let yaml = format!(r#"mixed-port: {mixed}
hosts:
  local.relay.test: 192.0.2.42
  large.relay.test: [{}]
proxies:
  - {{name: intercept, type: dns}}
proxy-groups:
  - {{name: resolver, type: select, proxies: [intercept]}}
rules: ['DST-PORT,{tcp_port}/{udp_port},resolver', 'MATCH,REJECT']
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter: ['recursive.relay.test']
  respect-rules: true
  nameserver: ['udp://127.0.0.1:{udp_port}']
  proxy-server-nameserver: ['udp://127.0.0.1:{udp_port}']
"#, many_addresses.join(", "));
    let mut kernel = start_kernel(&yaml);

    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut tcp, _) = socks(kernel.listen_addr(), 1, tcp_port).await;
        let query = dns_query_packet("local.relay.test", TYPE_A);
        let reply = query_dns_stream(&mut tcp, &query).await;
        assert_eq!(&reply[..2], &query[..2]);
        assert_eq!(first_answer_ip(&reply), Some("192.0.2.42".parse().unwrap()));
        let fake = dns_query_packet("fake.relay.test", TYPE_A);
        let reply = query_dns_stream(&mut tcp, &fake).await;
        assert_eq!(first_answer_ip(&reply), Some("198.18.0.4".parse().unwrap()));
        // The same connection handles another DNS frame. This query needs an
        // upstream and that route points back into the relay, so it fails locally.
        let recursive = dns_query_packet("recursive.relay.test", TYPE_A);
        let reply = query_dns_stream(&mut tcp, &recursive).await;
        assert_eq!(reply[3] & 15, 2);

        let (_control, relay) = socks(kernel.listen_addr(), 3, 0).await;
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let [hi, lo] = udp_port.to_be_bytes();
        let header = [0, 0, 0, 1, 127, 0, 0, 1, hi, lo];
        let mut query = dns_query_packet("large.relay.test", TYPE_A);
        query[11] = 1;
        // EDNS permits 4096 bytes. The DNS outbound still caps the UDP size at 2048.
        query.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
        udp.send_to(&[header.as_slice(), &query].concat(), relay).await.unwrap();
        let mut reply = [0; 4096];
        let (received, _) = udp.recv_from(&mut reply).await.unwrap();
        assert_eq!(reply[..header.len()], header);
        let dns = &reply[header.len()..received];
        assert_eq!(&dns[..2], &query[..2]);
        assert!(dns.len() <= 2048);
        assert_ne!(dns[2] & 2, 0);

        kernel.reload(&yaml.replace("  enable: true", "  enable: false")).unwrap();
        let local = dns_query_packet("local.relay.test", TYPE_A);
        let reply = query_dns_stream(&mut tcp, &local).await;
        assert_eq!(reply[3] & 15, 2, "an existing TCP relay uses the replacement DNS service");
        udp.send_to(&[header.as_slice(), &local].concat(), relay).await.unwrap();
        let mut reply = [0; 512];
        let (received, _) = udp.recv_from(&mut reply).await.unwrap();
        assert!(received >= header.len() + 12);
        assert_eq!(reply[13] & 15, 2, "an existing UDP association uses the replacement DNS service");
    }).await.expect("DNS outbound answered each accepted frame or datagram");
    assert_eq!(tcp_origin.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!(udp_origin.recv_from(&mut [0; 512]).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    kernel.stop().unwrap();
}

fn first_answer_ip(message: &[u8]) -> Option<IpAddr> {
    // Header + question, then the first answer's RDATA.
    let (_name, _qtype, q_end) = parse_question(message)?;
    let mut offset = q_end;
    // Answer name: pointer (0xc0) or labels.
    if message.get(offset).copied()? & 0xc0 == 0xc0 {
        offset += 2;
    } else {
        loop {
            let len = *message.get(offset)? as usize;
            offset += 1;
            if len == 0 {
                break;
            }
            offset += len;
        }
    }
    let rtype = u16::from_be_bytes([*message.get(offset)?, *message.get(offset + 1)?]);
    let rdlength = u16::from_be_bytes([*message.get(offset + 8)?, *message.get(offset + 9)?]) as usize;
    offset += 10;
    let data = message.get(offset..offset + rdlength)?;
    match rtype {
        TYPE_A if rdlength == 4 => Some(IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3]))),
        TYPE_AAAA if rdlength == 16 => {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(data);
            Some(IpAddr::V6(std::net::Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

/// Read a possibly-compressed name; returns the name and the next offset in
/// the containing message.
fn read_answer_name(message: &[u8], start: usize) -> (String, usize) {
    let mut labels = Vec::new();
    let mut cursor = start;
    let mut end = start;
    let mut jumped = false;
    for _ in 0..64 {
        let len = match message.get(cursor) {
            Some(len) => *len as usize,
            None => break,
        };
        if len == 0 {
            if !jumped {
                end = cursor + 1;
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            if !jumped {
                end = cursor + 2;
            }
            let pointer =
                ((len & 0x3f) << 8) | message.get(cursor + 1).copied().unwrap_or(0) as usize;
            cursor = pointer;
            jumped = true;
            continue;
        }
        let begin = cursor + 1;
        let stop = begin + len;
        if stop > message.len() {
            break;
        }
        labels.push(String::from_utf8_lossy(&message[begin..stop]).to_ascii_lowercase());
        cursor = stop;
    }
    (labels.join("."), end)
}

/// All answer records as `(owner, rtype, ttl, data)`: A/AAAA data is the
/// address, CNAME data is the target.
fn parse_answers(message: &[u8]) -> Vec<(String, u16, u32, String)> {
    let Some((_name, _qtype, q_end)) = parse_question(message) else {
        return Vec::new();
    };
    let ancount = u16::from_be_bytes([message[6], message[7]]) as usize;
    let mut offset = q_end;
    let mut out = Vec::new();
    for _ in 0..ancount {
        let (owner, next) = read_answer_name(message, offset);
        offset = next;
        let Some(header) = message.get(offset..offset + 10) else {
            break;
        };
        let rtype = u16::from_be_bytes([header[0], header[1]]);
        let ttl = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let rdlength = u16::from_be_bytes([header[8], header[9]]) as usize;
        offset += 10;
        let data_start = offset;
        let data = match rtype {
            TYPE_A if rdlength == 4 => {
                let d = &message[data_start..data_start + 4];
                format!("{}.{}.{}.{}", d[0], d[1], d[2], d[3])
            }
            TYPE_AAAA if rdlength == 16 => {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(&message[data_start..data_start + 16]);
                std::net::Ipv6Addr::from(bytes).to_string()
            }
            TYPE_CNAME => read_answer_name(message, data_start).0,
            _ => String::new(),
        };
        offset = data_start + rdlength;
        out.push((owner, rtype, ttl, data));
    }
    out
}

const TYPE_CNAME: u16 = 5;

#[tokio::test]
async fn fake_ip_pool_ttl_filter_and_dns_server() {
    let upstream = spawn_udp_dns(answer_map(&[
        ("fake.test", IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
        ("real.test", IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
    ]));
    let listen = free_dns_listener_port();
    let yaml = format!(
        "mixed-port: {}\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  listen: 127.0.0.1:{listen}\n  fake-ip-range: 198.18.0.1/16\n  fake-ip-ttl: 3\n  fake-ip-filter: ['real.test']\n  nameserver: ['udp://127.0.0.1:{}']\n",
        free_port(),
        upstream.port
    );
    let mut kernel = start_kernel(&yaml);
    let dns = kernel.dns().expect("dns");
    let addr = dns.listen_addr().expect("dns.listen bound");
    assert_eq!(addr, format!("127.0.0.1:{listen}").parse().unwrap());

    let first = dns_query_tcp(addr, "fake.test", TYPE_A).await;
    assert_eq!(
        first_answer_ip(&first),
        Some(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 4)))
    );
    // The answer TTL is the configured fake-ip-ttl.
    assert_eq!(u32::from_be_bytes([first[first.len() - 10], first[first.len() - 9], first[first.len() - 8], first[first.len() - 7]]), 3);
    // Stable mapping and sequential allocation.
    assert_eq!(
        first_answer_ip(&dns_query_tcp(addr, "fake.test", TYPE_A).await),
        Some(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 4)))
    );
    assert_eq!(
        first_answer_ip(&dns_query_tcp(addr, "other.test", TYPE_A).await),
        Some(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 5)))
    );
    // A filtered domain gets the real answer.
    assert_eq!(
        first_answer_ip(&dns_query_tcp(addr, "real.test", TYPE_A).await),
        Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
    );
    // AAAA is empty because dns.ipv6 is false.
    assert_eq!(
        first_answer_ip(&dns_query_tcp(addr, "fake.test", TYPE_AAAA).await),
        None
    );
    let fake = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 4));
    assert!(dns.is_fake_ip(fake));
    assert_eq!(dns.find_host_by_ip(fake).as_deref(), Some("fake.test"));
    assert_eq!(
        dns.pre_handle("", Some(fake)),
        Ok(("fake.test".to_string(), None))
    );
    assert_eq!(
        dns.pre_handle("", Some(IpAddr::V4(Ipv4Addr::new(198, 18, 9, 9)))),
        Err("fake DNS record 198.18.9.9 missing".to_string())
    );
    kernel.stop().ok();
}

// ---------------------------------------------------------------------------
// Engine integration: rule-time resolution, no-resolve, fake-ip rebuild
// ---------------------------------------------------------------------------

#[tokio::test]
async fn engine_resolves_ip_rules_and_honours_no_resolve() {
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let upstream = spawn_udp_dns(answer_map(&[(
        "loop.test",
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    )]));
    let nameserver = format!("udp://127.0.0.1:{}", upstream.port);
    let mixed = free_port();
    let yaml = format!(
        "mixed-port: {mixed}\nipv6: false\ndns:\n  enable: true\n  nameserver: ['{nameserver}']\nrules:\n  - 'IP-CIDR,127.0.0.0/8,REJECT'\n  - 'MATCH,DIRECT'\n"
    );
    let mut kernel = start_kernel(&yaml);
    let proxy: SocketAddr = format!("127.0.0.1:{mixed}").parse().unwrap();
    let (stream, status) = http_connect(proxy, &format!("loop.test:{}", echo.port))
        .await
        .expect("connect reply");
    assert!(status.contains("403"), "IP-CIDR after DNS must reject: {status}");
    drop(stream);
    assert_eq!(
        upstream.queries.load(Ordering::Relaxed),
        1,
        "the rule-time resolution queried the configured nameserver once"
    );

    // `no-resolve` leaves the rule unresolved, so the IP-CIDR does not match
    // even though the resolve at dial time would return 127.0.0.1.
    let mixed_no = free_port();
    let yaml = format!(
        "mixed-port: {mixed_no}\nipv6: false\ndns:\n  enable: true\n  nameserver: ['{nameserver}']\nrules:\n  - 'IP-CIDR,127.0.0.0/8,REJECT,no-resolve'\n  - 'MATCH,DIRECT'\n"
    );
    let mut kernel_no = start_kernel(&yaml);
    let proxy: SocketAddr = format!("127.0.0.1:{mixed_no}").parse().unwrap();
    let (mut stream, status) = http_connect(proxy, &format!("loop.test:{}", echo.port))
        .await
        .expect("connect reply");
    assert!(status.contains("200"), "no-resolve must skip the IP rule: {status}");
    stream.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ping");
    kernel.stop().ok();
    kernel_no.stop().ok();
}

#[tokio::test]
async fn ipv6_rule_uses_the_grace_period_after_a_finishes() {
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let cases = [
        ("within-grace.test", 180, 225, Vec::new(), true),
        ("after-grace.test", 170, 370, Vec::new(), false),
        ("prefer-v4.test", 150, 40, vec![v4], false),
    ];
    let mut answers = HashMap::new();
    let mut delays = HashMap::new();
    for (host, a_delay, aaaa_delay, ipv4, _) in &cases {
        answers.insert(((*host).to_owned(), TYPE_A), (ipv4.clone(), 0, 60));
        answers.insert(((*host).to_owned(), TYPE_AAAA), (vec![v6], 0, 60));
        delays.insert(((*host).to_owned(), TYPE_A), Duration::from_millis(*a_delay));
        delays.insert(((*host).to_owned(), TYPE_AAAA), Duration::from_millis(*aaaa_delay));
    }
    let dns = spawn_udp_dns_with_delays(answers, None, delays);
    let origin = TcpListener::bind((v6, 0)).await.unwrap();
    let yaml = format!(
        "mixed-port: {}\nipv6: true\ndns:\n  enable: true\n  ipv6-timeout: 100\n  nameserver: ['udp://127.0.0.1:{}']\nrules: ['IP-CIDR,127.0.0.0/8,REJECT','IP-CIDR6,::1/128,DIRECT','MATCH,REJECT']\n",
        free_port(), dns.port,
    );
    let mut kernel = start_kernel(&yaml);
    for (host, _, _, _, allowed) in cases {
        let authority = format!("{host}:{}", origin.local_addr().unwrap().port());
        tokio::time::timeout(Duration::from_secs(3), async {
            let (mut client, status) = http_connect(kernel.listen_addr(), &authority).await.unwrap();
            if allowed {
                assert!(status.starts_with("HTTP/1.1 200 "), "{host}: {status}");
                let (mut peer, _) = origin.accept().await.unwrap();
                client.write_all(b"data").await.unwrap();
                let mut received = [0; 4];
                peer.read_exact(&mut received).await.unwrap();
                assert_eq!(&received, b"data");
            } else {
                assert!(status.starts_with("HTTP/1.1 403 "), "{host}: {status}");
            }
        })
        .await
        .unwrap_or_else(|_| panic!("CONNECT to {authority} timed out"));
    }
    // The one successful DIRECT dial rechecks A because the upstream's
    // empty response has no cacheable SOA. It reuses the cached AAAA answer.
    assert_eq!(dns.a_queries.load(Ordering::Relaxed), 4);
    assert_eq!(dns.queries.load(Ordering::Relaxed), 7);
    kernel.stop().unwrap();
}

#[tokio::test]
async fn hosts_resolve_ip_rules_without_dns() {
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let mixed = free_port();
    let yaml = format!(
        "mixed-port: {mixed}\nhosts:\n  hosts-rule.test: 127.0.0.1\nrules:\n  - 'IP-CIDR,127.0.0.0/8,REJECT'\n  - 'MATCH,DIRECT'\n"
    );
    let mut kernel = start_kernel(&yaml);
    assert!(kernel.dns().is_none());
    let proxy: SocketAddr = format!("127.0.0.1:{mixed}").parse().unwrap();
    let (_stream, status) = http_connect(proxy, &format!("hosts-rule.test:{}", echo.port))
        .await
        .expect("connect reply");
    assert!(
        status.contains("403"),
        "the configured hosts entry feeds IP rules even without dns.enable: {status}"
    );
    kernel.stop().ok();
}

#[tokio::test]
async fn fake_ip_destination_is_rebuilt_to_its_host() {
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let upstream = spawn_udp_dns(answer_map(&[(
        "fake-host.test",
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    )]));
    let listen = free_dns_listener_port();
    let mixed = free_port();
    let yaml = format!(
        "mixed-port: {mixed}\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  listen: 127.0.0.1:{listen}\n  fake-ip-range: 198.18.0.1/16\n  nameserver: ['udp://127.0.0.1:{}']\nrules:\n  - 'MATCH,DIRECT'\n",
        upstream.port
    );
    let mut kernel = start_kernel(&yaml);
    let dns_addr: SocketAddr = format!("127.0.0.1:{listen}").parse().unwrap();
    let answer = dns_query_tcp(dns_addr, "fake-host.test", TYPE_A).await;
    let fake = first_answer_ip(&answer).expect("fake answer");
    assert!(kernel.dns().unwrap().is_fake_ip(fake));
    assert_eq!(
        kernel.dns().unwrap().pre_handle("", Some(fake)),
        Ok(("fake-host.test".to_string(), None))
    );
    assert_eq!(
        kernel.dns().unwrap().resolve_one("fake-host.test").await,
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
    );
    let proxy: SocketAddr = format!("127.0.0.1:{mixed}").parse().unwrap();
    let (mut stream, status) = http_connect(proxy, &format!("{fake}:{}", echo.port))
        .await
        .expect("connect reply");
    assert!(
        status.contains("200"),
        "the fake IP is rebuilt to fake-host.test and resolved to loopback: {status}"
    );
    stream.write_all(b"fake").await.unwrap();
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"fake");
    kernel.stop().ok();
}

async fn issue_fake_ip(dns: &DnsService, name: &str, qtype: u16) -> IpAddr {
    first_answer_ip(&dns.answer_query(&dns_query_packet(name, qtype)).await)
        .expect("Fake-IP answer")
}

#[tokio::test]
async fn fake_ip_reload_shares_live_dual_stack_state() {
    let mixed = free_port();
    let dns_port = free_dns_listener_port();
    let upstream = spawn_udp_dns(HashMap::new());
    let config = format!(
        r#"mixed-port: {mixed}
ipv6: true
hosts: {{'v4.test': 127.0.0.1, 'v6.test': '::1'}}
dns:
  enable: true
  use-hosts: false
  ipv6: true
  listen: 127.0.0.1:{dns_port}
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-range6: 'fd00:beef::1/96'
  nameserver: ['udp://127.0.0.1:{}']
rules: ['DOMAIN,v4.test,DIRECT', 'DOMAIN,v6.test,DIRECT', 'MATCH,REJECT']
"#,
        upstream.port,
    );
    let mut kernel = start_kernel(&config);
    let dns_listen = SocketAddr::from((Ipv4Addr::LOCALHOST, dns_port));
    let v4 = first_answer_ip(&dns_query_tcp(dns_listen, "v4.test", TYPE_A).await).unwrap();
    let v6 = first_answer_ip(&dns_query_tcp(dns_listen, "v6.test", TYPE_AAAA).await).unwrap();
    let previous = kernel.dns().unwrap();

    // Listener preparation can fail after the candidate DNS service has been built.
    let occupied = bind_loopback();
    let bad = config.replace(
        &format!("mixed-port: {mixed}"),
        &format!("mixed-port: {}", occupied.local_addr().unwrap().port()),
    );
    assert!(kernel.reload(&bad).is_err());
    assert!(Arc::ptr_eq(&previous, &kernel.dns().unwrap()));

    let reload1 = format!("{config}# first concurrent reload\n");
    let reload2 = format!("{config}# second concurrent reload\n");
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            barrier.wait();
            kernel.reload(&reload1).unwrap();
        });
        barrier.wait();
        kernel.reload(&reload2).unwrap();
        first.join().unwrap();
    });
    let current = kernel.dns().unwrap();
    assert!(!Arc::ptr_eq(&previous, &current));
    for (name, qtype, original) in [("v4.test", TYPE_A, v4), ("v6.test", TYPE_AAAA, v6)] {
        // The old Arc can still serve in-flight queries after publication. Its
        // allocations must remain visible and advance the current allocator.
        let old_generation = issue_fake_ip(&previous, "late.test", qtype).await;
        let new_generation = issue_fake_ip(&current, "new.test", qtype).await;
        assert_ne!(old_generation, new_generation);
        assert_ne!(original, old_generation);
        assert_eq!(current.find_host_by_ip(old_generation).as_deref(), Some("late.test"));
        assert_eq!(previous.find_host_by_ip(new_generation).as_deref(), Some("new.test"));
        assert_eq!(current.find_host_by_ip(original).as_deref(), Some(name));
    }

    let proxy = kernel.listen_addr();
    for (fake, target) in [(v4, IpAddr::V4(Ipv4Addr::LOCALHOST)), (v6, IpAddr::V6(Ipv6Addr::LOCALHOST))] {
        let listener = TcpListener::bind((target, 0)).await.unwrap();
        let authority = SocketAddr::new(fake, listener.local_addr().unwrap().port());
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut body = [0; 4];
            stream.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"ping");
            stream.write_all(b"pong").await.unwrap();
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            let (mut stream, status) = http_connect(proxy, &authority.to_string()).await.unwrap();
            assert!(status.contains("200"), "{authority}: {status}");
            stream.write_all(b"ping").await.unwrap();
            let mut body = [0; 4];
            stream.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"pong");
            peer.await.unwrap();
        }).await.expect("cached Fake-IP connects after reload");
    }
    kernel.stop().unwrap();
}

#[tokio::test]
async fn fake_ip_reload_keeps_lru_and_persists_the_installed_ranges() {
    let upstream = spawn_udp_dns(HashMap::new());
    let config = format!(
        r#"mixed-port: {}
ipv6: true
profile: {{store-fake-ip: true}}
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-range6: 'fd00:beef::1/96'
  nameserver: ['udp://127.0.0.1:{}']
"#,
        free_port(),
        upstream.port,
    );
    let cache = std::env::temp_dir().join(format!("billow-fake-ip-reload-{}", free_port()));
    let start = |yaml: &str| {
        let loaded = load_config(yaml, "dns-reload.yaml").unwrap();
        let options = billow_kernel::KernelOptions { cache_dir: Some(cache.clone()), ..Default::default() };
        Kernel::start_with_options(&loaded, None, cache.clone(), Limits::default(), &options).unwrap().0
    };
    let mut kernel = start(&config);
    let dns = kernel.dns().unwrap();
    let retained = issue_fake_ip(&dns, "hot.test", TYPE_A).await;
    let evicted = issue_fake_ip(&dns, "cold.test", TYPE_A).await;
    let old_v6 = issue_fake_ip(&dns, "old.test", TYPE_AAAA).await;
    for index in 0..998 {
        issue_fake_ip(&dns, &format!("filler-{index}.test"), TYPE_A).await;
    }
    assert_eq!(dns.find_host_by_ip(retained).as_deref(), Some("hot.test"));

    let no_store = config.replace("store-fake-ip: true", "store-fake-ip: false");
    kernel.reload(&no_store).unwrap();
    let dns = kernel.dns().unwrap();
    issue_fake_ip(&dns, "new.test", TYPE_A).await;
    assert_eq!(dns.find_host_by_ip(retained).as_deref(), Some("hot.test"));
    assert_eq!(dns.find_host_by_ip(evicted), None);
    assert!(dns.pre_handle("", Some(evicted)).is_err());
    assert_eq!(dns.find_host_by_ip(old_v6).as_deref(), Some("old.test"));

    let changed = config.replace("fd00:beef::1/96", "fd00:cafe::1/96");
    kernel.reload(&changed).unwrap();
    let dns = kernel.dns().unwrap();
    assert_eq!(dns.find_host_by_ip(retained).as_deref(), Some("hot.test"));
    assert_eq!(dns.find_host_by_ip(old_v6).as_deref(), Some("old.test"));
    assert_eq!(dns.pre_handle("", Some(old_v6)), Ok(("old.test".into(), None)));
    assert_eq!(issue_fake_ip(&dns, "old.test", TYPE_AAAA).await, old_v6);
    let new_v6 = issue_fake_ip(&dns, "current.test", TYPE_AAAA).await;
    assert_eq!(new_v6, "fd00:cafe::4".parse::<IpAddr>().unwrap());
    kernel.stop().unwrap();

    let mut kernel = start(&changed);
    let dns = kernel.dns().unwrap();
    assert_eq!(dns.find_host_by_ip(retained).as_deref(), Some("hot.test"));
    assert_eq!(dns.find_host_by_ip(evicted), None);
    assert_eq!(dns.pre_handle("", Some(old_v6)), Ok(("old.test".into(), None)));
    assert_eq!(dns.find_host_by_ip(new_v6).as_deref(), Some("current.test"));
    let last_saved = issue_fake_ip(&dns, "last-saved.test", TYPE_AAAA).await;
    let disable_during_change = changed
        .replace("store-fake-ip: true", "store-fake-ip: false")
        .replace("fd00:cafe::1/96", "fd00:d00d::1/96");
    kernel.reload(&disable_during_change).unwrap();
    let dns = kernel.dns().unwrap();
    let unsaved = issue_fake_ip(&dns, "memory-only.test", TYPE_AAAA).await;
    assert_eq!(unsaved, "fd00:d00d::4".parse::<IpAddr>().unwrap());
    kernel.stop().unwrap();

    let mut kernel = start(&changed);
    let dns = kernel.dns().unwrap();
    assert_eq!(dns.find_host_by_ip(new_v6).as_deref(), Some("current.test"));
    assert_eq!(dns.find_host_by_ip(last_saved).as_deref(), Some("last-saved.test"));
    assert_eq!(dns.find_host_by_ip(unsaved), None);
    kernel.stop().unwrap();
    let _ = std::fs::remove_dir_all(cache);
}

#[tokio::test]
async fn fake_ip_reload_drops_evicted_old_range_targets_before_dialing() {
    let upstream = spawn_udp_dns(HashMap::new());
    let config = format!(
        r#"mixed-port: {}
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 127.0.0.1/24
  nameserver: ['udp://127.0.0.1:{}']
rules: ['MATCH,DIRECT']
"#,
        free_port(), upstream.port,
    );
    let mut kernel = start_kernel(&config);
    let previous = kernel.dns().unwrap();
    let old = issue_fake_ip(&previous, "stale.test", TYPE_A).await;
    assert_eq!(old, "127.0.0.4".parse::<IpAddr>().unwrap());
    let changed = config.replace("127.0.0.1/24", "127.1.0.1/16");
    kernel.reload(&changed).unwrap();
    let current = kernel.dns().unwrap();
    assert_eq!(current.pre_handle("", Some(old)), Ok(("stale.test".into(), None)));
    assert_eq!(issue_fake_ip(&current, "stale.test", TYPE_A).await, old);
    for index in 0..1000 {
        issue_fake_ip(&current, &format!("new-{index}.test"), TYPE_A).await;
    }
    assert!(current.find_host_by_ip(old).is_none());
    assert!(current.pre_handle("", Some(old)).is_err());

    let sentinel = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
    let target = SocketAddr::new(old, sentinel.local_addr().unwrap().port());
    let (_stream, status) = http_connect(kernel.listen_addr(), &target.to_string()).await.unwrap();
    assert!(status.contains("502"), "{status}");
    assert!(tokio::time::timeout(Duration::from_millis(100), sentinel.accept()).await.is_err());
    kernel.stop().unwrap();
}

#[tokio::test]
async fn fake_ip_reload_skips_still_advertised_overlapping_slots() {
    let upstream = spawn_udp_dns(HashMap::new());
    let config = format!(
        r#"mixed-port: {}
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-ttl: 60
  nameserver: ['udp://127.0.0.1:{}']
"#,
        free_port(), upstream.port,
    );
    let mut kernel = start_kernel(&config);
    let previous = kernel.dns().unwrap();
    let first = issue_fake_ip(&previous, "first.test", TYPE_A).await;
    let second = issue_fake_ip(&previous, "second.test", TYPE_A).await;
    let replaced = config.replace("198.18.0.1/16", "198.18.0.1/29");
    kernel.reload(&replaced).unwrap();
    let current = kernel.dns().unwrap();

    // The old runtime may answer an in-flight query after the new one
    // publishes. It must skip the same still-live old slots.
    let third = issue_fake_ip(&previous, "third.test", TYPE_A).await;
    assert_eq!([first, second, third], ["198.18.0.4", "198.18.0.5", "198.18.0.6"].map(|s| s.parse::<IpAddr>().unwrap()));
    let exhausted = current.answer_query(&dns_query_packet("fourth.test", TYPE_A)).await;
    assert_eq!(exhausted[3] & 0x0f, 2);
    assert!(first_answer_ip(&exhausted).is_none());
    for (ip, name) in [(first, "first.test"), (second, "second.test"), (third, "third.test")] {
        assert_eq!(current.pre_handle("", Some(ip)), Ok((name.into(), None)));
    }
    let unissued = "198.18.0.31".parse::<IpAddr>().unwrap();
    assert_eq!(current.pre_handle("", Some(unissued)), Ok((String::new(), Some(unissued))));
    kernel.stop().unwrap();
}

#[tokio::test]
async fn fake_ip_removed_family_rejects_cached_addresses_and_can_be_reenabled() {
    let upstream = spawn_udp_dns(HashMap::new());
    let config = format!(
        r#"mixed-port: {}
ipv6: true
profile: {{store-fake-ip: true}}
hosts: {{'native.test': '::1'}}
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-ttl: 60
  fake-ip-range: 198.18.0.1/16
  fake-ip-range6: 'fd00:beef::1/96'
  nameserver: ['udp://127.0.0.1:{}']
rules: ['MATCH,DIRECT']
"#,
        free_port(),
        upstream.port,
    );
    let cache = std::env::temp_dir().join(format!("billow-fake-ip-remove-family-{}", free_port()));
    let start = |yaml: &str| {
        let loaded = load_config(yaml, "dns-remove-family.yaml").unwrap();
        let options = billow_kernel::KernelOptions { cache_dir: Some(cache.clone()), ..Default::default() };
        Kernel::start_with_options(&loaded, None, cache.clone(), Limits::default(), &options).unwrap().0
    };
    let mut kernel = start(&config);
    let previous = kernel.dns().unwrap();
    let old = issue_fake_ip(&previous, "cached.test", TYPE_AAAA).await;
    let existing_v4 = issue_fake_ip(&previous, "cached.test", TYPE_A).await;
    let without_v6 = config.replace("  fake-ip-range6: 'fd00:beef::1/96'\n", "");
    kernel.reload(&without_v6).unwrap();
    let current = kernel.dns().unwrap();
    for dns in [&previous, &current] {
        let answer = dns.answer_query(&dns_query_packet("cached.test", TYPE_AAAA)).await;
        assert_eq!(answer[3] & 0x0f, 0);
        assert_eq!(&answer[6..8], &[0, 0]);
    }
    assert!(current.pre_handle("", Some(old)).is_err());
    assert!(current.is_fake_ip(old));
    assert_eq!(issue_fake_ip(&current, "cached.test", TYPE_A).await, existing_v4);
    assert_eq!(issue_fake_ip(&current, "native.test", TYPE_AAAA).await, IpAddr::V6(Ipv6Addr::LOCALHOST));
    let unissued = "fd00:beef::20".parse::<IpAddr>().unwrap();
    assert_eq!(current.pre_handle("", Some(unissued)), Ok((String::new(), Some(unissued))));
    let authority = SocketAddr::new(old, 443);
    let (_stream, status) = http_connect(kernel.listen_addr(), &authority.to_string()).await.unwrap();
    assert!(status.contains("502"), "{status}");
    kernel.stop().unwrap();

    let mut kernel = start(&without_v6);
    let current = kernel.dns().unwrap();
    assert!(current.pre_handle("", Some(old)).is_err());
    let answer = current.answer_query(&dns_query_packet("new.test", TYPE_AAAA)).await;
    assert_eq!(&answer[6..8], &[0, 0]);
    let overlap = config.replace("fd00:beef::1/96", "fd00:beef::1/125");
    kernel.reload(&overlap).unwrap();
    let current = kernel.dns().unwrap();
    let new = issue_fake_ip(&current, "new.test", TYPE_AAAA).await;
    assert_eq!(new, "fd00:beef::5".parse::<IpAddr>().unwrap());
    assert_eq!(issue_fake_ip(&current, "cached.test", TYPE_AAAA).await, old);
    assert_eq!(current.pre_handle("", Some(old)), Ok(("cached.test".into(), None)));
    kernel.stop().unwrap();
    let _ = std::fs::remove_dir_all(cache);
}

#[tokio::test]
async fn fake_ip_cold_start_parks_omitted_family_from_active_cache() {
    let upstream = spawn_udp_dns(HashMap::new());
    let config = format!(
        r#"mixed-port: {}
ipv6: true
profile: {{store-fake-ip: true}}
hosts: {{'native.test': '::1'}}
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-ttl: 60
  fake-ip-range: 198.18.0.1/16
  fake-ip-range6: 'fd00:beef::1/96'
  nameserver: ['udp://127.0.0.1:{}']
rules: ['MATCH,DIRECT']
"#,
        free_port(),
        upstream.port,
    );
    for legacy in [false, true] {
        let cache = std::env::temp_dir().join(format!("billow-fake-ip-cold-remove-{}", free_port()));
        let start = |yaml: &str| {
            let loaded = load_config(yaml, "dns-cold-remove-family.yaml").unwrap();
            let options = billow_kernel::KernelOptions {
                cache_dir: Some(cache.clone()),
                ..Default::default()
            };
            Kernel::start_with_options(&loaded, None, cache.clone(), Limits::default(), &options)
                .unwrap().0
        };
        let mut kernel = start(&config);
        let dns = kernel.dns().unwrap();
        let active_v4 = issue_fake_ip(&dns, "cached.test", TYPE_A).await;
        let old_v6 = issue_fake_ip(&dns, "cached.test", TYPE_AAAA).await;
        drop(dns);
        kernel.stop().unwrap();
        drop(kernel);

        let path = cache.join("fake-ip.json");
        let mut saved: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(saved["v6"].get("parked_prefix").is_none());
        if legacy {
            for family in ["v4", "v6"] {
                saved[family].as_object_mut().unwrap().remove("leased_seconds");
            }
            std::fs::write(&path, serde_json::to_vec(&saved).unwrap()).unwrap();
        }

        // Change the configuration while stopped, so no live reload can
        // supply an already parked copy of the old IPv6 pool.
        let without_v6 = config.replace("  fake-ip-range6: 'fd00:beef::1/96'\n", "");
        let mut restarted = start(&without_v6);
        let dns = restarted.dns().unwrap();
        assert!(dns.is_fake_ip(old_v6), "legacy cache: {legacy}");
        assert!(dns.pre_handle("", Some(old_v6)).is_err());
        let authority = SocketAddr::new(old_v6, 443);
        let (_stream, status) = http_connect(restarted.listen_addr(), &authority.to_string()).await.unwrap();
        assert!(status.contains("502"), "{status}");
        let answer = dns.answer_query(&dns_query_packet("cached.test", TYPE_AAAA)).await;
        assert_eq!(answer[3] & 0x0f, 0);
        assert_eq!(&answer[6..8], &[0, 0]);
        assert_eq!(issue_fake_ip(&dns, "native.test", TYPE_AAAA).await, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(issue_fake_ip(&dns, "cached.test", TYPE_A).await, active_v4);
        restarted.stop().unwrap();
        let _ = std::fs::remove_dir_all(cache);
    }
}

#[tokio::test]
async fn fake_ip_cold_start_carries_valid_replaced_ranges_from_active_cache() {
    let upstream = spawn_udp_dns(HashMap::new());
    let config = format!(
        r#"mixed-port: {}
profile: {{store-fake-ip: true}}
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-ttl: 60
  fake-ip-range: 198.18.0.1/16
  nameserver: ['udp://127.0.0.1:{}']
"#,
        free_port(),
        upstream.port,
    );
    let cache = std::env::temp_dir().join(format!("billow-fake-ip-cold-replace-{}", free_port()));
    let start = |yaml: &str| {
        let loaded = load_config(yaml, "dns-cold-replace-family.yaml").unwrap();
        let options = billow_kernel::KernelOptions {
            cache_dir: Some(cache.clone()),
            ..Default::default()
        };
        Kernel::start_with_options(&loaded, None, cache.clone(), Limits::default(), &options)
            .unwrap().0
    };
    let mut kernel = start(&config);
    let old = issue_fake_ip(&kernel.dns().unwrap(), "old.test", TYPE_A).await;
    kernel.stop().unwrap();
    drop(kernel);
    let path = cache.join("fake-ip.json");
    let active = std::fs::read(&path).unwrap();

    for (replacement, expected) in [
        ("198.19.0.1/16", "198.19.0.4"),
        ("198.18.0.1/29", "198.18.0.5"),
    ] {
        std::fs::write(&path, &active).unwrap();
        let mut restarted = start(&config.replace("198.18.0.1/16", replacement));
        let dns = restarted.dns().unwrap();
        assert_eq!(dns.pre_handle("", Some(old)), Ok(("old.test".into(), None)));
        // Issue a different name first to verify the overlap is protected by
        // the restored lease itself, without a fresh query for the old name.
        assert_eq!(issue_fake_ip(&dns, "new.test", TYPE_A).await, expected.parse::<IpAddr>().unwrap());
        assert_eq!(issue_fake_ip(&dns, "old.test", TYPE_A).await, old);
        restarted.stop().unwrap();
    }

    let mut malformed: serde_json::Value = serde_json::from_slice(&active).unwrap();
    malformed["v4"]["last"] = serde_json::Value::String("198.18.255.254".into());
    std::fs::write(&path, serde_json::to_vec(&malformed).unwrap()).unwrap();
    let mut restarted = start(&config.replace("198.18.0.1/16", "198.19.0.1/16"));
    let dns = restarted.dns().unwrap();
    assert!(dns.find_host_by_ip(old).is_none());
    assert!(!dns.is_fake_ip(old));
    restarted.stop().unwrap();
    let _ = std::fs::remove_dir_all(cache);
}

#[tokio::test]
async fn fake_ip_legacy_persistence_protects_a_still_advertised_slot_after_reload() {
    let upstream = spawn_udp_dns(HashMap::new());
    let config = format!(
        r#"mixed-port: {}
profile: {{store-fake-ip: true}}
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-ttl: 60
  nameserver: ['udp://127.0.0.1:{}']
"#,
        free_port(),
        upstream.port,
    );
    let cache = std::env::temp_dir().join(format!("billow-fake-ip-legacy-{}", free_port()));
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join("fake-ip.json"), r#"{
        "v4": {
            "first": "198.18.0.4",
            "last": "198.18.255.255",
            "offset": "198.18.0.4",
            "cycle": false,
            "entries": [["198.18.0.4", "legacy.test"]]
        },
        "v6": null
    }"#).unwrap();
    let loaded = load_config(&config, "dns-legacy-fake-ip.yaml").unwrap();
    let options = billow_kernel::KernelOptions { cache_dir: Some(cache.clone()), ..Default::default() };
    let mut kernel = Kernel::start_with_options(&loaded, None, cache.clone(), Limits::default(), &options).unwrap().0;
    let old = "198.18.0.4".parse::<IpAddr>().unwrap();
    assert_eq!(kernel.dns().unwrap().find_host_by_ip(old).as_deref(), Some("legacy.test"));
    // Reconfigure before requesting legacy.test again, so the only lease
    // information available is what the old cache file could restore.
    kernel.reload(&config.replace("198.18.0.1/16", "198.18.0.1/29")).unwrap();
    let current = kernel.dns().unwrap();
    let new = issue_fake_ip(&current, "new.test", TYPE_A).await;
    assert_eq!(new, "198.18.0.5".parse::<IpAddr>().unwrap());
    assert_eq!(current.pre_handle("", Some(old)), Ok(("legacy.test".into(), None)));
    kernel.stop().unwrap();
    let _ = std::fs::remove_dir_all(cache);
}

// ---------------------------------------------------------------------------
// dns.listen hosts middleware in every enhanced mode
// ---------------------------------------------------------------------------

/// Query the listener with a hard timeout: before T22-A2 the enhancer mutex was
/// locked twice on the hosts path, so the first hosts query deadlocked the
/// listener task and every later query hung too.
async fn listener_query(addr: SocketAddr, name: &str, qtype: u16) -> Option<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(3), dns_query_tcp(addr, name, qtype))
        .await
        .ok()
}

/// A wedged DNS listener also wedges `Kernel::stop` (its runtime thread is
/// blocked on the mutex), so a regression leak is better than hanging the
/// whole test binary in the panic-unwind `Drop`.
async fn expect_listener(
    addr: SocketAddr,
    kernel: Kernel,
    name: &str,
    qtype: u16,
) -> (Kernel, Vec<u8>) {
    match listener_query(addr, name, qtype).await {
        Some(answer) => (kernel, answer),
        None => {
            std::mem::forget(kernel);
            panic!("query {name}/{qtype} timed out (DNS listener deadlock)")
        }
    }
}

#[tokio::test]
async fn unknown_record_forwarding_keeps_opaque_data_and_expands_glue_names() {
    const UNKNOWN: u16 = 65280;
    const OPAQUE: &[u8] = b"\xc0\x0c\xff\x42";
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = upstream.local_addr().unwrap().port();
    let peer = tokio::spawn(async move {
        let (request, addr) = upstream_question(&upstream).await;
        let (_, qtype, question_end) = parse_question(&request).unwrap();
        assert_eq!(qtype, UNKNOWN);
        let mut reply = request[..2].to_vec();
        for value in [0x8180u16, 1, 1, 1, 1] {
            reply.extend_from_slice(&value.to_be_bytes());
        }
        reply.extend_from_slice(&request[12..question_end]);
        let append = |reply: &mut Vec<u8>, owner, rtype: u16, data: &[u8]| {
            reply.extend_from_slice(&[0xc0, owner]);
            reply.extend_from_slice(&rtype.to_be_bytes());
            reply.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            reply.extend_from_slice(&(data.len() as u16).to_be_bytes());
            reply.extend_from_slice(data);
        };
        append(&mut reply, 12, UNKNOWN, OPAQUE);
        let ns_name = u8::try_from(reply.len() + 12).unwrap();
        append(&mut reply, 12, 2, b"\x02Ns\xc0\x0c");
        append(&mut reply, ns_name, TYPE_A, &[192, 0, 2, 48]);
        upstream.send_to(&reply, addr).await.unwrap();
    });
    let listen = free_dns_listener_port();
    let yaml = format!(
        "mixed-port: 0\ndns:\n  enable: true\n  listen: 127.0.0.1:{listen}\n  nameserver: ['udp://127.0.0.1:{port}']\n",
    );
    let kernel = start_kernel(&yaml);
    let addr = SocketAddr::from(([127, 0, 0, 1], listen));
    let (mut kernel, response) = expect_listener(addr, kernel, "probe.test", UNKNOWN).await;
    peer.await.unwrap();
    assert_eq!(response[3] & 15, 0);
    assert_eq!(&response[6..12], &[0, 1, 0, 1, 0, 1]);
    let (_, _, question_end) = parse_question(&response).unwrap();
    let (_, answer_header) = read_answer_name(&response, question_end);
    assert_eq!(&response[answer_header + 10..answer_header + 14], OPAQUE);
    let (_, authority_header) = read_answer_name(&response, answer_header + 14);
    let (ns, additional) = read_answer_name(&response, authority_header + 10);
    assert_eq!(ns, "ns.probe.test");
    assert_eq!(&response[authority_header + 10..authority_header + 13], b"\x02Ns");
    let (owner, glue_header) = read_answer_name(&response, additional);
    assert_eq!(owner.to_ascii_lowercase(), "ns.probe.test");
    assert_eq!(&response[glue_header + 10..], &[192, 0, 2, 48]);
    kernel.stop().unwrap();
}

#[tokio::test]
async fn hosts_answers_on_the_listener_in_every_enhanced_mode() {
    let upstream = spawn_udp_dns(answer_map(&[(
        "upstream.test",
        IpAddr::V4(Ipv4Addr::new(5, 5, 5, 5)),
    )]));
    for mode in ["normal", "redir-host", "fake-ip"] {
        let listen = free_dns_listener_port();
        let mut yaml = format!(
            "mixed-port: {}\nhosts:\n  host-only.test: 1.2.3.4\ndns:\n  enable: true\n  enhanced-mode: {mode}\n  listen: 127.0.0.1:{listen}\n  nameserver: ['udp://127.0.0.1:{}']\n",
            free_port(),
            upstream.port
        );
        if mode == "fake-ip" {
            yaml.push_str("  fake-ip-range: 198.18.0.1/16\n  fake-ip-filter: ['upstream.test']\n");
        }
        let mut kernel = start_kernel(&yaml);
        let addr: SocketAddr = format!("127.0.0.1:{listen}").parse().unwrap();

        // The built-in `localhost` entry hits the hosts middleware too.
        let (next, answer) = expect_listener(addr, kernel, "localhost", TYPE_A).await;
        kernel = next;
        assert_eq!(
            first_answer_ip(&answer),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            "{mode}: built-in localhost is answered from hosts with TTL 10"
        );
        assert_eq!(parse_answers(&answer)[0].2, 10, "{mode}");
        // The configured entry.
        let (next, answer) = expect_listener(addr, kernel, "host-only.test", TYPE_A).await;
        kernel = next;
        assert_eq!(
            first_answer_ip(&answer),
            Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
            "{mode}: a configured hosts entry is answered from hosts"
        );
        // The listener still serves other names after a hosts answer.
        let (next, answer) = expect_listener(addr, kernel, "upstream.test", TYPE_A).await;
        kernel = next;
        assert_eq!(
            first_answer_ip(&answer),
            Some(IpAddr::V4(Ipv4Addr::new(5, 5, 5, 5))),
            "{mode}: the listener is not wedged after a hosts answer"
        );
        kernel.stop().ok();
    }
}

#[tokio::test]
async fn redir_host_mapping_refreshes_and_evicts_in_insertion_order() {
    let address = |index| IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + index));
    let capacity = 4096u32;
    let mut yaml = String::from("hosts:\n");
    for index in 1..=capacity + 1 {
        yaml.push_str(&format!("  host-{index}.test: {}\n", address(index)));
    }
    yaml.push_str("  alias.test: 10.0.0.1\ndns: {enable: true, enhanced-mode: redir-host}\n");
    let kernel = start_kernel(&yaml);
    let dns = kernel.dns().unwrap();
    for index in 1..=capacity {
        let query = dns_query_packet(&format!("host-{index}.test"), TYPE_A);
        assert_eq!(first_answer_ip(&dns.answer_query(&query).await), Some(address(index)));
    }
    let refresh = dns_query_packet("alias.test", TYPE_A);
    assert_eq!(first_answer_ip(&dns.answer_query(&refresh).await), Some(address(1)));
    assert_eq!(dns.find_host_by_ip(address(2)).as_deref(), Some("host-2.test"));
    let newest = dns_query_packet("host-4097.test", TYPE_A);
    assert_eq!(first_answer_ip(&dns.answer_query(&newest).await), Some(address(capacity + 1)));
    assert_eq!(dns.find_host_by_ip(address(1)).as_deref(), Some("alias.test"));
    assert!(dns.find_host_by_ip(address(2)).is_none());
    assert_eq!(dns.find_host_by_ip(address(3)).as_deref(), Some("host-3.test"));
    dns.flush_fake_ip().unwrap();
    assert!(dns.find_host_by_ip(address(1)).is_none());
}

#[tokio::test]
async fn listener_follows_a_domain_valued_hosts_entry() {
    let upstream = spawn_udp_dns(answer_map(&[(
        "alias-target.test",
        IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
    )]));
    let listen = free_dns_listener_port();
    let yaml = format!(
        "mixed-port: {}\nhosts:\n  alias.test: alias-target.test\ndns:\n  enable: true\n  listen: 127.0.0.1:{listen}\n  nameserver: ['udp://127.0.0.1:{}']\n",
        free_port(),
        upstream.port
    );
    let kernel = start_kernel(&yaml);
    let addr: SocketAddr = format!("127.0.0.1:{listen}").parse().unwrap();
    let (mut kernel, answer) = expect_listener(addr, kernel, "alias.test", TYPE_A).await;
    let answers = parse_answers(&answer);
    assert_eq!(
        answers,
        vec![
            (
                "alias.test".to_string(),
                TYPE_CNAME,
                10,
                "alias-target.test".to_string()
            ),
            (
                "alias-target.test".to_string(),
                TYPE_A,
                60,
                "9.9.9.9".to_string()
            ),
        ],
        "pinned withHosts replaces the question name, resolves it and prepends a CNAME"
    );
    // The upstream saw the hosts target, not the alias.
    assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);
    // Rule-time handling rewrites the host through the same hosts chain, so
    // the listener and the engine agree on which name is resolved.
    let dns = kernel.dns().expect("dns");
    assert_eq!(
        dns.pre_handle("alias.test", None),
        Ok(("alias-target.test".to_string(), None))
    );
    assert_eq!(
        dns.resolve_one("alias-target.test").await,
        Some(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)))
    );
    kernel.stop().ok();
}

#[tokio::test]
async fn failed_domain_hosts_alias_reports_servfail_without_a_cname() {
    // Pinned `withHosts` prepends its CNAME only when the inner exchange
    // returned `err == nil`; a transport failure is written as an empty
    // SERVFAIL (`dns/server.go`). Rule-time resolution keeps the failure.
    let port = spawn_silent_udp();
    let listen = free_dns_listener_port();
    let yaml = format!(
        "mixed-port: {}\nhosts:\n  alias.test: dead-target.test\ndns:\n  enable: true\n  listen: 127.0.0.1:{listen}\n  nameserver: ['udp://127.0.0.1:{port}']\n",
        free_port()
    );
    let kernel = start_kernel(&yaml);
    let addr: SocketAddr = format!("127.0.0.1:{listen}").parse().unwrap();
    // The silent upstream makes the inner exchange wait for the pinned 5 s
    // timeout, longer than `expect_listener`'s 3 s deadlock guard.
    let mut kernel = kernel;
    let answer = tokio::time::timeout(Duration::from_secs(15), dns_query_tcp(addr, "alias.test", TYPE_A))
        .await
        .expect("alias query timed out (DNS listener deadlock)");
    assert_eq!(answer[3] & 0x0f, 2, "a failed alias exchange is SERVFAIL");
    assert!(
        parse_answers(&answer).is_empty(),
        "no CNAME (or A) may be synthesized for a failed alias target"
    );
    kernel.stop().ok();
}

// ---------------------------------------------------------------------------
// fallback-filter.geoip-code negation
// ---------------------------------------------------------------------------

fn varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

fn field_bytes(field: u64, bytes: &[u8]) -> Vec<u8> {
    let mut out = varint((field << 3) | 2);
    out.extend(varint(bytes.len() as u64));
    out.extend(bytes);
    out
}

fn field_varint(field: u64, value: u64) -> Vec<u8> {
    let mut out = varint(field << 3);
    out.extend(varint(value));
    out
}

/// `GeoIPList { entry: GeoIP { country_code: "zz", cidr: 1.2.3.4/32 } }`.
fn geoip_dat_zz() -> Vec<u8> {
    let mut cidr = field_bytes(1, &[1, 2, 3, 4]);
    cidr.extend(field_varint(2, 32));
    let mut entry = field_bytes(1, b"zz");
    entry.extend(field_bytes(2, &cidr));
    field_bytes(1, &entry)
}

/// A one-node MMDB classifying the lower half of IPv4 as AU.
fn geoip_country_mmdb() -> Vec<u8> {
    fn append_string(bytes: &mut Vec<u8>, value: &str) {
        const STRING: u8 = 2 << 5;
        bytes.push(STRING | value.len() as u8);
        bytes.extend_from_slice(value.as_bytes());
    }

    const MAP: u8 = 7 << 5;
    const UINT: u8 = 5 << 5;
    const NODE_COUNT: u8 = 1;
    const SEPARATOR_LEN: u8 = 16;
    // A 24-bit record per child. Left points to the only country record;
    // right equals node count and therefore has no matching country.
    let mut bytes = vec![0, 0, NODE_COUNT + SEPARATOR_LEN, 0, 0, NODE_COUNT];
    bytes.extend([0; SEPARATOR_LEN as usize]);
    bytes.push(MAP | 1);
    append_string(&mut bytes, "country");
    bytes.push(MAP | 1);
    append_string(&mut bytes, "iso_code");
    append_string(&mut bytes, "AU");
    bytes.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    bytes.push(MAP | 4);
    for (key, value) in [("node_count", NODE_COUNT), ("record_size", 24), ("ip_version", 4)] {
        append_string(&mut bytes, key);
        bytes.extend([UINT | 1, value]);
    }
    append_string(&mut bytes, "database_type");
    append_string(&mut bytes, "GeoLite2-Country");
    bytes
}

#[tokio::test]
async fn fallback_geoip_mmdb_uses_literal_codes_and_keeps_lan_answers() {
    let dir = std::env::temp_dir().join(format!("billow-dns-mmdb-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("Country.mmdb"), geoip_country_mmdb()).unwrap();
    let au = IpAddr::from([1, 1, 1, 1]);
    let foreign = IpAddr::from([203, 0, 113, 6]);
    let lan = IpAddr::from([192, 168, 1, 10]);
    let unspecified = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let multicast = IpAddr::from([224, 0, 0, 1]);
    let mapped_lan = IpAddr::V6(Ipv4Addr::new(192, 168, 1, 10).to_ipv6_mapped());
    let backup = IpAddr::from([192, 0, 2, 21]);
    let backup_v6 = "2001:db8::21".parse().unwrap();
    let primary_answers = [
        ("au.test", au),
        ("foreign.test", foreign),
        ("lan.test", lan),
        ("unspecified.test", unspecified),
        ("multicast.test", multicast),
        ("mapped-lan.test", mapped_lan),
    ];
    let backup_answers = primary_answers.map(|(name, ip)| {
        (name, if ip.is_ipv4() { backup } else { backup_v6 })
    });
    let main = spawn_udp_dns(answer_map(&primary_answers));
    let fallback = spawn_udp_dns(answer_map(&backup_answers));
    for (code, expected_au, fallback_packets) in [
        ("AU", au, 1),
        ("!aU", backup, 2),
        ("lan", backup, 2),
        ("!lan", backup, 2),
    ] {
        let listen = free_dns_listener_port();
        // The regular GEOIP rule also loads MMDB for the !lan case.
        let yaml = format!(
            r#"mixed-port: {}
geodata-mode: false
rules: ['GEOIP,AU,DIRECT,no-resolve', 'MATCH,DIRECT']
dns:
  enable: true
  ipv6: true
  listen: 127.0.0.1:{listen}
  nameserver: ['udp://127.0.0.1:{}']
  fallback: ['udp://127.0.0.1:{}']
  fallback-lazy-query: true
  fallback-filter: {{geoip: true, geoip-code: '{code}'}}
"#,
            free_port(), main.port, fallback.port,
        );
        let (mut kernel, _) = Kernel::start_from_yaml(&yaml, Some(dir.clone()), Limits::default())
            .expect("kernel with Country.mmdb starts");
        let prior_packets = fallback.queries.load(Ordering::Relaxed);
        let dns = SocketAddr::from((Ipv4Addr::LOCALHOST, listen));
        let expected = [expected_au, backup, lan, unspecified, multicast, mapped_lan];
        for ((query, primary), ip) in primary_answers.into_iter().zip(expected) {
            let qtype = if primary.is_ipv4() { TYPE_A } else { TYPE_AAAA };
            let answer = listener_query(dns, query, qtype).await.expect("DNS reply");
            assert_eq!(answer[3] & 0x0f, 0, "geoip-code {code}, query {query}");
            assert_eq!(first_answer_ip(&answer), Some(ip), "geoip-code {code}, query {query}");
        }
        let packets = fallback.queries.load(Ordering::Relaxed) - prior_packets;
        assert_eq!(packets, fallback_packets, "geoip-code {code}");
        kernel.stop().unwrap();
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn fallback_geoip_code_negation_matches_the_pinned_filter() {
    let dir = std::env::temp_dir().join(format!(
        "billow-dns-geoip-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("GeoIP.dat"), geoip_dat_zz()).unwrap();
    let main = spawn_udp_dns(HashMap::from([
        (
            ("classified.test".to_string(), TYPE_A),
            (vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))], 0, 60),
        ),
        (
            ("foreign.test".to_string(), TYPE_A),
            (vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))], 0, 60),
        ),
    ]));
    let fallback = spawn_udp_dns(HashMap::from([
        (
            ("classified.test".to_string(), TYPE_A),
            (vec![IpAddr::V4(Ipv4Addr::new(7, 7, 7, 7))], 0, 60),
        ),
        (
            ("foreign.test".to_string(), TYPE_A),
            (vec![IpAddr::V4(Ipv4Addr::new(6, 6, 6, 6))], 0, 60),
        ),
    ]));
    // `zz` matches 1.2.3.4, so the filter keeps the main answer for it and
    // falls back for any other address; `!zz` is the exact reverse.
    for (code, classified, foreign) in [
        ("zz", Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(6, 6, 6, 6)),
        ("!zz", Ipv4Addr::new(7, 7, 7, 7), Ipv4Addr::new(8, 8, 8, 8)),
    ] {
        let yaml = format!(
            "mixed-port: {}\ngeodata-mode: true\n{}  fallback: ['udp://127.0.0.1:{}']\n  fallback-filter:\n    geoip: true\n    geoip-code: '{code}'\n",
            free_port(),
            dns_block(&format!("udp://127.0.0.1:{}", main.port), ""),
            fallback.port
        );
        let (mut kernel, _warnings) =
            Kernel::start_from_yaml(&yaml, Some(dir.clone()), Limits::default())
                .expect("kernel with GeoIP.dat starts");
        let dns = kernel.dns().expect("dns");
        assert_eq!(
            dns.resolve_one("classified.test").await,
            Some(IpAddr::V4(classified)),
            "geoip-code {code}: the fallback filter direction for a zz address"
        );
        assert_eq!(
            dns.resolve_one("foreign.test").await,
            Some(IpAddr::V4(foreign)),
            "geoip-code {code}: the fallback filter direction for a non-zz address"
        );
        kernel.stop().ok();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn proxy_dns_reports_the_expired_doq_server_and_uses_a_configured_alternative() {
    use quinn::crypto::rustls::QuicServerConfig;

    if std::process::Command::new("openssl").arg("version").output().is_err() {
        return;
    }
    let cert = make_cert_with_expired_leaf(true).expect("create an expired DoQ leaf certificate");
    let mut tls = tls_server_config(&cert);
    tls.alpn_protocols = vec![b"doq".to_vec()];
    let config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let _ = incoming.await;
        }
    });

    let expected = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
    let working = spawn_udp_dns(answer_map(&[("node.test", expected)]));
    let yaml = format!(
        "mixed-port: {}\ntls:\n  custom-cert: ['{}']\ndns:\n  enable: true\n  ipv6: false\n  nameserver: [rcode://refused]\n  proxy-server-nameserver: ['quic://{addr}', 'udp://127.0.0.1:{}']\n  proxy-server-nameserver-policy:\n    broken.test: ['quic://{addr}']\n",
        free_port(), cert.ca_pem.display(), working.port,
    );
    let mut kernel = start_kernel(&yaml);
    let dns = kernel.dns().unwrap();
    let error = dns.resolve_proxy_server("broken.test").await.unwrap_err().to_string();
    assert!(error.contains("expired") && error.contains(&addr.to_string()), "{error}");
    assert_eq!(dns.resolve_proxy_server("node.test").await.unwrap(), vec![expected]);
    kernel.stop().unwrap();
    peer.abort();
    let _ = std::fs::remove_dir_all(&cert.dir);
}

#[tokio::test]
async fn doq_multiplexes_zero_id_queries_and_releases_flushed_sessions() {
    use quinn::crypto::rustls::QuicServerConfig;

    let Some(cert) = make_cert() else { return };
    let reply = Ipv4Addr::new(10, 3, 0, 9);
    let mut server_config = tls_server_config(&cert);
    server_config.alpn_protocols = vec![b"doq".to_vec()];
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_config).unwrap()));
    let endpoint = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (observed, mut pending) = tokio::sync::oneshot::channel();
    let (closed, mut closures) = tokio::sync::mpsc::channel(2);
    let peer = tokio::spawn(async move {
        let mut observed = Some(observed);
        for batch in [1, 3, 1] {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            for _ in 0..batch {
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                let length = recv.read_u16().await.unwrap();
                let mut query = vec![0; usize::from(length)];
                recv.read_exact(&mut query).await.unwrap();
                assert_eq!(&query[..2], &[0, 0]);
                assert_eq!(&query[10..12], &[0, 1]);
                // 192.0.2.255/25 is normalized to 192.0.2.128/25.
                assert!(query.ends_with(&[0, 8, 0, 8, 0, 1, 25, 0, 192, 0, 2, 128]));
                if parse_question(&query).unwrap().0 == "active.doq.test" {
                    let (release, wait) = tokio::sync::oneshot::channel();
                    observed.take().unwrap().send(release).unwrap();
                    wait.await.unwrap();
                }
                let answer = build_answer(&query, &[IpAddr::V4(reply)], 0, 60);
                send.write_u16(answer.len() as u16).await.unwrap();
                send.write_all(&answer).await.unwrap();
                send.finish().unwrap();
            }
            conn.closed().await;
            closed.send(batch).await.unwrap();
        }
    });
    let ca = cert.ca_pem.display();
    let bootstrap_addr = bootstrap.local_addr().unwrap();
    let yaml = format!(
        "mixed-port: {}\ntls:\n  custom-cert: ['{ca}']\n{}",
        free_port(),
        dns_block(
            &format!("'quic://127.0.0.1:{port}#ecs=192.0.2.255/25'"),
            &format!(
                "  default-nameserver: ['udp://{bootstrap_addr}']\n  nameserver-policy:\n    bootstrap-pending.doq.test: ['quic://upstream.doq.test:{port}#name-cert-verify=localhost&ecs=192.0.2.255/25']\n"
            ),
        ),
    );
    let mut kernel = start_kernel(&yaml);
    let dns = kernel.dns().unwrap();
    let expected = Some(IpAddr::V4(reply));
    let slow = tokio::spawn({
        let dns = dns.clone();
        async move { dns.resolve_one("bootstrap-pending.doq.test").await }
    });
    let (query, source) = upstream_question(&bootstrap).await;
    assert_eq!(parse_question(&query).unwrap().0, "upstream.doq.test");
    dns.clear_cache();
    bootstrap.send_to(
        &build_answer(&query, &[Ipv4Addr::LOCALHOST.into()], 0, 60),
        source,
    ).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), slow).await.unwrap().unwrap(),
        expected,
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), closures.recv())
            .await.expect("the pre-flush query released its QUIC connection"),
        Some(1),
    );

    tokio::time::timeout(Duration::from_secs(4), async {
        let (first, second) = tokio::join!(dns.resolve_one("first.doq.test"), dns.resolve_one("second.doq.test"));
        assert_eq!((first, second), (expected, expected));
        let service = dns.clone();
        let active = tokio::spawn(async move { service.resolve_one("active.doq.test").await });
        let release = (&mut pending).await.unwrap();
        dns.clear_cache();
        release.send(()).unwrap();
        assert_eq!(active.await.unwrap(), expected);
        assert_eq!(closures.recv().await, Some(3));

        assert_eq!(dns.resolve_one("fresh.doq.test").await, expected);
        dns.clear_cache();
        assert_eq!(closures.recv().await, Some(1));
        peer.await.unwrap();
    }).await.expect("queries share a carrier, with a fresh one after the flush");
    kernel.stop().unwrap();
    let _ = std::fs::remove_dir_all(&cert.dir);
}

#[tokio::test]
async fn named_dns_route_dials_the_selected_group_member() {
    let proxy = common::spawn_socks5_node();
    let record = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
    let (port, _) = spawn_tcp_dns(answer_map(&[("named.test", record)]));
    let yaml = format!(
        "mixed-port: {}\nproxies:\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {}}}\nproxy-groups:\n  - {{name: via, type: select, proxies: [hop]}}\n{}",
        free_port(), proxy.port, dns_block(&format!("'tcp://127.0.0.1:{port}#via'"), "")
    );
    let mut kernel = start_kernel(&yaml);
    assert_eq!(kernel.dns().unwrap().resolve_one("named.test").await, Some(record));
    assert_eq!(proxy.connections.load(Ordering::Relaxed), 1);
    kernel.stop().unwrap();
}

#[tokio::test]
async fn dns_routing_resolves_the_hop_using_the_proxy_nameserver() {
    let proxy = common::spawn_socks5_node();
    // TCP cannot connect to a broadcast address. An unassigned 127/8 address
    // can stall until the whole DNS deadline on macOS instead of refusing the dial.
    let bootstrap = spawn_udp_dns(HashMap::from([(
        ("socks-node.test".to_string(), TYPE_A),
        (vec![Ipv4Addr::BROADCAST.into(), Ipv4Addr::LOCALHOST.into()], 0, 60),
    )]));
    let record: IpAddr = "192.0.2.42".parse().unwrap();
    let (upstream, _) = spawn_tcp_dns(answer_map(&[("routed.test", record)]));
    let yaml = format!(
        "mixed-port: {}\nproxies:\n  - {{name: hop, type: socks5, server: socks-node.test, port: {}}}\nipv6: false\ndns:\n  enable: true\n  nameserver: ['tcp://127.0.0.1:{upstream}#hop']\n  proxy-server-nameserver: ['udp://127.0.0.1:{}']\n",
        free_port(), proxy.port, bootstrap.port,
    );
    let mut kernel = start_kernel(&yaml);
    assert_eq!(kernel.dns().unwrap().resolve_one("routed.test").await, Some(record));
    assert!(bootstrap.a_queries.load(Ordering::Relaxed) > 0);
    assert_eq!(proxy.connections.load(Ordering::Relaxed), 1);
    kernel.stop().unwrap();
}

#[tokio::test]
async fn recursive_proxy_dns_is_rejected_without_waiting_for_the_timeout() {
    let upstream = free_port();
    let yaml = format!(
        "mixed-port: {}\nproxies:\n  - {{name: hop, type: socks5, server: socks-node.test, port: 1080}}\ndns:\n  enable: true\n  nameserver: ['tcp://127.0.0.1:{upstream}#hop']\n  proxy-server-nameserver: ['tcp://127.0.0.1:{upstream}#hop']\n",
        free_port(),
    );
    let mut kernel = start_kernel(&yaml);
    let dns = kernel.dns().unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), dns.resolve_direct("routed.test"))
        .await.expect("cycle must fail before the DNS timeout").unwrap_err();
    assert!(error.to_string().contains("recursive DNS upstream route"), "{error}");
    kernel.stop().unwrap();
}

#[tokio::test]
async fn fake_ip_rules_choose_real_answers_and_restore_fake_ip_across_restart() {
    let record = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12));
    let server = spawn_udp_dns(answer_map(&[("real.test", record)]));
    let yaml = format!(
        "mixed-port: {}\nipv6: true\nprofile: {{store-fake-ip: true}}\ndns:\n  enable: true\n  ipv6: true\n  nameserver: ['udp://127.0.0.1:{}']\n  enhanced-mode: fake-ip\n  fake-ip-ttl: 60\n  fake-ip-range: 198.18.0.1/16\n  fake-ip-range6: 'fd00:beef::1/96'\n  fake-ip-filter-mode: rule\n  fake-ip-filter: ['DOMAIN,real.test,real-ip', 'MATCH,fake-ip']\n",
        free_port(), server.port,
    );
    let path = std::env::temp_dir().join(format!("billow-fake-ip-test-{}", free_port()));
    let loaded = load_config(&yaml, "dns-cache.yaml").unwrap();
    let start = || Kernel::start_with_options(&loaded, None, path.clone(), Limits::default(),
        &billow_kernel::KernelOptions { cache_dir: Some(path.clone()), ..Default::default() }).unwrap().0;
    let mut kernel = start();
    let dns = kernel.dns().unwrap();
    assert_eq!(issue_fake_ip(&dns, "real.test", TYPE_A).await, record);
    let v4 = issue_fake_ip(&dns, "fake.test", TYPE_A).await;
    let v6 = issue_fake_ip(&dns, "fake.test", TYPE_AAAA).await;
    assert_eq!(v4, "198.18.0.4".parse::<IpAddr>().unwrap());
    assert_eq!(v6, "fd00:beef::4".parse::<IpAddr>().unwrap());
    kernel.stop().unwrap();
    drop(kernel);
    let mut kernel = start();
    let dns = kernel.dns().unwrap();
    for old in [v4, v6] {
        assert_eq!(dns.find_host_by_ip(old).as_deref(), Some("fake.test"));
    }
    let snapshot = path.join("fake-ip.json");
    let backup = path.join("saved-snapshot.json");
    std::fs::rename(&snapshot, &backup).unwrap();
    std::fs::create_dir(&snapshot).unwrap();
    let failed_flush = dns.flush_fake_ip();
    std::fs::remove_dir(&snapshot).unwrap();
    std::fs::rename(backup, snapshot).unwrap();
    assert!(failed_flush.is_err());
    for old in [v4, v6] {
        assert_eq!(dns.find_host_by_ip(old).as_deref(), Some("fake.test"));
    }
    dns.flush_fake_ip().unwrap();
    let fresh_v4 = issue_fake_ip(&dns, "new.test", TYPE_A).await;
    let fresh_v6 = issue_fake_ip(&dns, "new.test", TYPE_AAAA).await;
    assert_ne!(fresh_v4, v4);
    assert_ne!(fresh_v6, v6);
    for old in [v4, v6] {
        assert!(dns.pre_handle("", Some(old)).is_err());
    }
    kernel.stop().unwrap();
    drop(kernel);
    let mut kernel = start();
    let dns = kernel.dns().unwrap();
    for old in [v4, v6] {
        assert!(dns.pre_handle("", Some(old)).is_err());
    }
    for fresh in [fresh_v4, fresh_v6] {
        assert_eq!(dns.find_host_by_ip(fresh).as_deref(), Some("new.test"));
    }
    kernel.stop().unwrap();
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smart_failed_doh_for_one_site_preserves_other_resolvers_and_real_traffic() {
    let bad = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_port = bad.local_addr().unwrap().port();
    let failed_handshakes = Arc::new(AtomicU64::new(0));
    let count = failed_handshakes.clone();
    let blocker = tokio::spawn(async move {
        while let Ok((stream, _)) = bad.accept().await {
            count.fetch_add(1, Ordering::Relaxed);
            drop(stream);
        }
    });
    let dns = spawn_udp_dns(answer_map(&[("reachable.test", IpAddr::from([127, 0, 0, 1]))]));
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let yaml = format!("mixed-port: {}\nipv6: false\ndns:\n  enable: true\n  ipv6: false\n  nameserver: ['udp://127.0.0.1:{}']\n  direct-nameserver-follow-policy: true\n  nameserver-policy:\n    broken.test: ['https://127.0.0.1:{bad_port}/dns-query']\nproxy-groups:\n  - {{name: S, type: smart, proxies: [DIRECT], url: 'http://127.0.0.1:1/status', interval: 3600}}\nrules: ['MATCH,S']\n",
        free_port(), dns.port);
    let mut kernel = start_kernel(&yaml);
    let port = echo.port;
    let bad = tokio::time::timeout(Duration::from_secs(8),
        http_connect(kernel.listen_addr(), &format!("broken.test:{port}"))).await.unwrap();
    assert!(bad.is_err() || !bad.unwrap().1.contains("200"));
    assert!(failed_handshakes.load(Ordering::Relaxed) > 0);
    for _ in 0..2 {
        let (mut flow, status) = http_connect(kernel.listen_addr(), &format!("reachable.test:{port}")).await.unwrap();
        assert!(status.contains("200"), "{status}");
        flow.write_all(b"hello").await.unwrap();
        let mut got = [0u8; 5];
        flow.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
    }
    assert!(dns.a_queries.load(Ordering::Relaxed) > 0);
    assert_eq!(echo.connections.load(Ordering::Relaxed), 2);

    // The TCP peer accepts the encrypted handshake but never sends a record.
    // The UDP peer holds its first answer so both old-path attempts are live.
    let encrypted = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let working = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let handover = format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:0\ndns:\n  enable: true\n  ipv6: false\n  enhanced-mode: redir-host\n  nameserver: ['tls://{}', 'udp://{}']\n",
        kernel.listen_addr().port(), encrypted.local_addr().unwrap(), working.local_addr().unwrap()
    );
    kernel.reload(&handover).unwrap();
    let dns = kernel.dns().unwrap();
    let lookup = tokio::spawn({
        let dns = dns.clone();
        async move { dns.answer_query(&dns_query_packet("handover.test", TYPE_A)).await }
    });
    let (first, old_peer) = upstream_question(&working).await;
    let (mut old_tls, _) = encrypted.accept().await.unwrap();
    assert_ne!(old_tls.read_u8().await.unwrap(), 0);
    let controller = kernel.controller_addrs().0.unwrap();
    let notify = |event| async move {
        let mut control = tokio::net::TcpStream::connect(controller).await.unwrap();
        let request = format!("POST /network/{event} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        control.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        control.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 204"), "{response}");
    };
    notify("changed").await;
    let (next, new_peer) = tokio::time::timeout(Duration::from_secs(1), upstream_question(&working))
        .await.expect("the pending query must start again on the new route");
    assert_eq!(parse_question(&first).unwrap().0, "handover.test");
    assert_eq!(parse_question(&next).unwrap().0, "handover.test");

    // The new path can become usable before its DNS settings are published.
    // Restart the same client request once those settings arrive.
    notify("dns").await;
    let (final_query, final_peer) = tokio::time::timeout(Duration::from_secs(1), upstream_question(&working))
        .await.expect("the pending query must follow the new DNS settings");
    assert_eq!(parse_question(&final_query).unwrap().0, "handover.test");
    let expected = IpAddr::from([192, 0, 2, 91]);
    working.send_to(&build_answer(&final_query, &[expected], 0, 60), final_peer).await.unwrap();
    working.send_to(&build_answer(&first, &[IpAddr::from([192, 0, 2, 90])], 0, 60), old_peer).await.unwrap();
    working.send_to(&build_answer(&next, &[IpAddr::from([192, 0, 2, 89])], 0, 60), new_peer).await.unwrap();
    let packet = tokio::time::timeout(Duration::from_secs(1), lookup).await.unwrap().unwrap();
    assert!(packet.ends_with(&[192, 0, 2, 91]));
    assert_eq!(dns.find_host_by_ip(expected).as_deref(), Some("handover.test"));
    assert!(dns.find_host_by_ip(IpAddr::from([192, 0, 2, 90])).is_none());
    assert!(dns.find_host_by_ip(IpAddr::from([192, 0, 2, 89])).is_none());
    let mut handshake = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), old_tls.read_to_end(&mut handshake))
        .await.expect("the retired encrypted exchange must close").unwrap();

    let churn = tokio::spawn({
        let dns = dns.clone();
        async move { dns.answer_query(&dns_query_packet("churn.test", TYPE_A)).await }
    });
    for _ in 0..3 {
        let (packet, _) = tokio::time::timeout(Duration::from_secs(1), upstream_question(&working))
            .await.unwrap();
        assert_eq!(parse_question(&packet).unwrap().0, "churn.test");
        notify("dns").await;
    }
    let packet = tokio::time::timeout(Duration::from_secs(1), churn).await.unwrap().unwrap();
    assert_eq!(packet[3] & 0x0f, 2);
    let mut buffer = [0; 512];
    assert!(tokio::time::timeout(Duration::from_millis(100), working.recv_from(&mut buffer)).await.is_err());

    notify("offline").await;
    notify("dns").await;
    notify("resume").await;
    let offline_query = dns_query_packet("offline.test", TYPE_A);
    let packet = tokio::time::timeout(Duration::from_secs(1), dns.answer_query(&offline_query))
        .await.expect("offline resolution must return promptly");
    assert_eq!(packet[3] & 0x0f, 2);
    assert!(tokio::time::timeout(Duration::from_millis(100), working.recv_from(&mut buffer)).await.is_err());

    kernel.stop().unwrap();
    blocker.abort();
}

#[tokio::test]
async fn geo_update_reclassifies_cached_dns_and_preserves_existing_fake_addresses() {
    fn site(name: &str) -> Vec<u8> {
        let mut domain = field_varint(1, 3);
        domain.extend(field_bytes(2, name.as_bytes()));
        let mut entry = field_bytes(1, b"CN");
        entry.extend(field_bytes(2, &domain));
        field_bytes(1, &entry)
    }

    let names = ["old.test", "new.test"];
    let [main_ip, special_ip] = [1, 2].map(|n| IpAddr::V4(Ipv4Addr::new(192, 0, 2, n)));
    let main = spawn_udp_dns(answer_map(&names.map(|name| (name, main_ip))));
    let policy = spawn_udp_dns(answer_map(&names.map(|name| (name, special_ip))));
    let dir = std::env::temp_dir().join(format!("billow-geo-dns-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("GeoSite.dat"), site(names[0])).unwrap();
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source = http.local_addr().unwrap();
    let download = tokio::spawn(async move {
        let (mut socket, _) = http.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") { request.push(socket.read_u8().await.unwrap()); }
        assert!(request.starts_with(b"GET /sites HTTP/1.1"));
        let body = site("new.test");
        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes()).await.unwrap();
        socket.write_all(&body).await.unwrap();
    });
    let yaml = format!("mixed-port: 0\nexternal-controller: 127.0.0.1:0\ngeox-url: {{geosite: http://{source}/sites}}\n{}",
        dns_block(&format!("udp://127.0.0.1:{}", main.port), &format!(
        "  nameserver-policy: {{'geosite:cn': 'udp://127.0.0.1:{}'}}\n  enhanced-mode: fake-ip\n  fake-ip-filter: ['geosite:cn']\n", policy.port)));
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, Some(dir.clone()), Limits::default()).unwrap();
    let dns = kernel.dns().unwrap();
    assert_eq!(dns.resolve_one(names[0]).await, Some(special_ip));
    assert_eq!(dns.resolve_one(names[1]).await, Some(main_ip));
    let held_query = dns_query_packet("keep.test", TYPE_A);
    let held = dns.answer_query(&held_query).await;
    assert!(dns.answer_query(&dns_query_packet(names[0], TYPE_A)).await.ends_with(&[192, 0, 2, 2]));
    let mut control = tokio::net::TcpStream::connect(kernel.controller_addrs().0.unwrap()).await.unwrap();
    control.write_all(b"POST /configs/geo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await.unwrap();
    let mut response = String::new();
    control.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 204"), "{response}");
    download.await.unwrap();
    assert_eq!(dns.resolve_one(names[0]).await, Some(main_ip));
    assert_eq!(dns.resolve_one(names[1]).await, Some(special_ip));
    assert!(dns.answer_query(&dns_query_packet(names[1], TYPE_A)).await.ends_with(&[192, 0, 2, 2]));
    let octets: [u8; 4] = held[held.len() - 4..].try_into().unwrap();
    let held_ip = IpAddr::from(octets);
    assert!(dns.is_fake_ip(held_ip));
    assert_eq!(dns.find_host_by_ip(held_ip).as_deref(), Some("keep.test"));
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}


#[test]
fn tailscale_nameservers_keep_the_named_device() {
    for scheme in ["ts", "tailscale"] {
        let yaml = format!("mixed-port: 18990\ndns:\n  enable: true\n  nameserver: ['{scheme}://My%20Device']\n");
        let config = load_config(&yaml, "t.yaml").unwrap().config;
        assert_eq!(config.dns.nameserver[0].address(), "tailscale://My Device");
    }
}
