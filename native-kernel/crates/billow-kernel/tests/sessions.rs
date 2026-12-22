//! End-to-end session tests: real loopback listeners, both inbound protocols,
//! bidirectional and half-closed payloads, REJECT, bounded sessions, stop/restart.

#[allow(dead_code)]
mod common;

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use billow_kernel::config::{Action, NetworkKind};
use billow_kernel::rules::{MatchInput, MatchStep};
use billow_kernel::{Config, Kernel, Limits, RuleSet, Target};
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Running {
    kernel: Option<Kernel>,
    proxy: SocketAddr,
}

impl Running {
    fn start(yaml: &str, limits: Limits) -> (Running, Vec<String>) {
        let (kernel, warnings) =
            Kernel::start_from_yaml(yaml, None, limits).expect("kernel starts");
        let proxy = kernel.listen_addr();
        (
            Running {
                kernel: Some(kernel),
                proxy,
            },
            warnings,
        )
    }

    fn kernel(&self) -> &Kernel {
        self.kernel.as_ref().unwrap()
    }

    fn stop(&mut self) {
        if let Some(mut kernel) = self.kernel.take() {
            kernel.stop().expect("clean stop");
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Build a config for `entries` (one rule per entry). Rules are single-quoted
/// so the comma-separated clauses stay one YAML scalar.
fn config_for(entries: &[&str]) -> String {
    config_on_port(free_port(), entries)
}

fn config_on_port(port: u16, entries: &[&str]) -> String {
    let rules = entries
        .iter()
        .map(|entry| format!("  - '{entry}'\n"))
        .collect::<String>();
    format!("mixed-port: {port}\nlog-level: silent\nrules:\n{rules}")
}

fn direct_config() -> String {
    config_for(&["MATCH,DIRECT"])
}

fn standard_limits() -> Limits {
    Limits {
        half_close_timeout: Duration::from_secs(3),
        ..Limits::default()
    }
}

#[tokio::test]
async fn ip4p_converts_at_connect_time_and_follows_profile_reload() {
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let encoded = format!("2001:0::{:x}:7f00:1", echo.port);
    let inbound = free_port();
    let supplied_port = if echo.port == 9 { 1 } else { 9 };
    let authority = format!("[{encoded}]:{supplied_port}");
    // A host VPN may accept the unconverted IPv6 connection. Reject non-loopback
    // dials at interface binding while keeping the converted echo target local.
    let config = |convert: bool| format!(
        "mixed-port: {inbound}\nlog-level: silent\ninterface-name: billow-ip4p-x\n\
         experimental: {{dialer-ip4p-convert: {convert}}}\n\
         hosts: {{ip4p.test: '{encoded}', only-v6.test: '{encoded}'}}\n\
         proxies: [{{name: V6, type: direct, ip-version: ipv6}}]\n\
         rules: ['DOMAIN,ip4p.test,DIRECT', 'DOMAIN,only-v6.test,V6', 'IP-CIDR6,2001::/32,DIRECT,no-resolve', 'MATCH,REJECT']\n"
    );
    let (running, _) = Running::start(&config(true), Limits {
        dial_timeout: Duration::from_secs(1),
        ..standard_limits()
    });
    let (mut established, status) = http_connect(running.proxy, &authority).await.unwrap();
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
    assert_eq!(echo_roundtrip_on(&mut established, b"literal").await, b"literal");

    let mut by_name = socks5_connect(running.proxy, "ip4p.test", supplied_port).await.unwrap();
    assert_eq!(echo_roundtrip_on(&mut by_name, b"resolved").await, b"resolved");
    assert!(socks5_connect(running.proxy, "only-v6.test", supplied_port).await.is_err());

    running.kernel().reload(&config(false)).unwrap();
    let (_, status) = http_connect(running.proxy, &authority).await.unwrap();
    assert!(status.starts_with("HTTP/1.1 502"), "{status}");
    assert_eq!(echo_roundtrip_on(&mut established, b"still open").await, b"still open");

    running.kernel().reload(&config(true)).unwrap();
    let (mut new, status) = http_connect(running.proxy, &authority).await.unwrap();
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
    assert_eq!(echo_roundtrip_on(&mut new, b"after reload").await, b"after reload");
}

#[tokio::test]
async fn pass_markers_continue_the_correct_rule_list() {
    let endpoint = spawn_endpoint(EchoMode::Echo).await;
    let cases = [
        (
            "  branch: ['MATCH,PASS-RULE', 'MATCH,DIRECT']\n",
            ["SUB-RULE,(NETWORK,TCP),branch", "MATCH,REJECT"],
            "SUB-RULE,(NETWORK,TCP),branch -> DIRECT",
            Action::Direct,
        ),
        (
            "  branch: ['DOMAIN,localhost,PASS-RULE', 'MATCH,DIRECT', 'DOMAIN,localhost,REJECT']\n",
            ["SUB-RULE,(NETWORK,TCP),branch", "MATCH,REJECT"],
            "SUB-RULE,(NETWORK,TCP),branch -> DIRECT",
            Action::Direct,
        ),
        (
            "  branch: ['DOMAIN,localhost,PASS-RULE']\n",
            ["SUB-RULE,(NETWORK,TCP),branch", "MATCH,DIRECT"],
            "MATCH -> DIRECT",
            Action::Direct,
        ),
        (
            "  branch: ['SUB-RULE,(NETWORK,TCP),inner', 'MATCH,DIRECT']\n  inner: ['MATCH,PASS-RULE']\n",
            ["SUB-RULE,(NETWORK,TCP),branch", "MATCH,REJECT"],
            "SUB-RULE,(NETWORK,TCP),branch -> DIRECT",
            Action::Direct,
        ),
        (
            "  branch: ['MATCH,PASS', 'MATCH,REJECT']\n",
            ["SUB-RULE,(NETWORK,TCP),branch", "MATCH,DIRECT"],
            "MATCH -> DIRECT",
            Action::Direct,
        ),
        (
            "  branch: ['MATCH,PassSwitch', 'MATCH,REJECT']\n",
            ["SUB-RULE,(NETWORK,TCP),branch", "MATCH,DIRECT"],
            "MATCH -> DIRECT",
            Action::Direct,
        ),
        (
            "  branch: ['MATCH,RuleSwitch', 'MATCH,DIRECT']\n",
            ["SUB-RULE,(NETWORK,TCP),branch", "MATCH,REJECT"],
            "SUB-RULE,(NETWORK,TCP),branch -> DIRECT",
            Action::Direct,
        ),
        (
            "  branch: ['MATCH,REJECT']\n",
            ["MATCH,REJECT", "MATCH,DIRECT"],
            "MATCH -> REJECT",
            Action::Reject,
        ),
        (
            "  branch: ['MATCH,REJECT']\n",
            ["DOMAIN,localhost,PASS", "DOMAIN,localhost,DIRECT"],
            "DOMAIN,localhost -> DIRECT",
            Action::Direct,
        ),
        (
            "  branch: ['SUB-RULE,(NETWORK,TCP),inner', 'MATCH,DIRECT']\n  inner: ['DOMAIN,miss.test,PASS-RULE', 'MATCH,REJECT']\n",
            ["SUB-RULE,(NETWORK,TCP),branch", "MATCH,DIRECT"],
            "SUB-RULE,(NETWORK,TCP),branch -> REJECT",
            Action::Reject,
        ),
    ];
    // Exercise ordering through the production domain index as well as the
    // rules that require the ordered scan.
    let nonmatching: String = (0..64)
        .map(|index| format!("  - DOMAIN,placeholder-{index}.invalid,REJECT\n"))
        .collect();
    for (branches, entries, expected_label, expected_action) in cases {
        let document = format!(
            "{}{nonmatching}proxy-groups:\n  - {{name: PassSwitch, type: select, proxies: [PASS]}}\n  - {{name: RuleSwitch, type: select, proxies: [PASS-RULE]}}\nsub-rules:\n{branches}",
            config_for(&entries),
        );
        let (running, _) = Running::start(&document, standard_limits());
        let target = Target::new("localhost", None).with_network(NetworkKind::Tcp);
        assert_eq!(
            running.kernel().evaluate_target(&target),
            (expected_action, expected_label.to_string()),
        );
        let before = endpoint.connections.load(Ordering::Relaxed);
        let (mut stream, status) = http_connect(
            running.proxy,
            &format!("localhost:{}", endpoint.port),
        )
        .await
        .unwrap();
        if expected_action == Action::Direct {
            assert!(status.starts_with("HTTP/1.1 200"), "{status}");
            assert_eq!(echo_roundtrip_on(&mut stream, b"pass-rule").await, b"pass-rule");
            assert_eq!(endpoint.connections.load(Ordering::Relaxed), before + 1);
        } else {
            assert_eq!(status, "HTTP/1.1 403 Forbidden");
            assert_eq!(endpoint.connections.load(Ordering::Relaxed), before);
        }
    }
}

#[tokio::test]
async fn pass_rule_keeps_lazy_resolution_for_later_sub_rules() {
    let endpoint = spawn_endpoint(EchoMode::Echo).await;
    let dns_socket = bind_loopback_udp();
    let dns_port = dns_socket.local_addr().unwrap().port();
    dns_socket.set_nonblocking(true).unwrap();
    let dns_socket = tokio::net::UdpSocket::from_std(dns_socket).unwrap();
    let dns = tokio::spawn(async move {
        let mut packet = [0; 512];
        loop {
            let (len, peer) = dns_socket.recv_from(&mut packet).await.unwrap();
            assert_eq!(&packet[12..len], b"\x08resolved\x04test\0\0\x01\0\x01");
            packet[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
            packet[6..8].copy_from_slice(&1_u16.to_be_bytes());
            let mut response = packet[..len].to_vec();
            // A record for the question name, TTL 60, pointing at the echo listener.
            response.extend_from_slice(&[
                0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1,
            ]);
            dns_socket.send_to(&response, peer).await.unwrap();
        }
    });

    let document = format!(
        "{}ipv6: false\ndns: {{enable: true, use-system-hosts: false, nameserver: ['udp://127.0.0.1:{dns_port}']}}\nsub-rules:\n  branch:\n    - IP-CIDR,127.0.0.1/32,PASS-RULE\n    - IP-CIDR,127.0.0.1/32,DIRECT,no-resolve\n",
        config_for(&["SUB-RULE,(NETWORK,TCP),branch", "MATCH,REJECT"]),
    );
    let (running, _) = Running::start(&document, standard_limits());
    let rules = RuleSet::compile(&running.kernel().config(), running.kernel().providers())
        .expect("compile the live rule configuration");
    let target = Target::new("resolved.test", None).with_network(NetworkKind::Tcp);
    assert_eq!(rules.evaluate_step(&target, MatchInput::default(), 0), MatchStep::NeedResolve);
    let mut stream = socks5_connect(running.proxy, "resolved.test", endpoint.port)
        .await
        .expect("later no-resolve rule can use the address resolved for PASS-RULE");
    assert_eq!(echo_roundtrip_on(&mut stream, b"resolved").await, b"resolved");
    dns.abort();
    assert!(dns.await.unwrap_err().is_cancelled());
}

async fn echo_roundtrip_on(stream: &mut tokio::net::TcpStream, payload: &[u8]) -> Vec<u8> {
    stream.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    stream.read_exact(&mut got).await.expect("echo payload");
    got
}

#[tokio::test]
async fn inbound_lan_prefixes_filter_new_connections_after_reload() {
    let yaml = format!("{}lan-allowed-ips: [127.0.0.0/8]\n", direct_config());
    let (running, _) = Running::start(&yaml, standard_limits());
    let mut allowed = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
    allowed.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0; 2];
    allowed.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0]);

    let yaml = format!("{yaml}lan-disallowed-ips: [127.0.0.1/32]\n");
    running.kernel().reload(&yaml).unwrap();
    let mut denied = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(2), denied.read(&mut reply))
        .await
        .expect("denied connection is closed promptly");
    assert_eq!(result.unwrap(), 0);
}

#[tokio::test]
async fn socks5_relays_and_ip_cidr_and_geosite_rules_apply() {
    let endpoint = spawn_endpoint(EchoMode::Echo).await;
    let geo = std::env::temp_dir().join(format!("billow-geosite-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&geo).unwrap();
    std::fs::write(geo.join("test.yaml"), "key: test\ntags:\n  - name: direct-sites\n    rules:\n      - sub_domain: [localhost, example]\n").unwrap();
    let document = config_for(&[
        "GEOSITE,test,DIRECT",
        "IP-CIDR,127.0.0.0/8,DIRECT",
        "MATCH,REJECT",
    ]);
    let (kernel, _) = Kernel::start_from_yaml(&document, Some(geo.clone()), standard_limits())
        .expect("kernel starts with geosite dir");
    let proxy = kernel.listen_addr();

    // GEOSITE via domain name.
    let mut stream = socks5_connect(proxy, "localhost", endpoint.port)
        .await
        .unwrap();
    let got = echo_roundtrip_on(&mut stream, b"geosite").await;
    assert_eq!(got, b"geosite");
    drop(stream);

    // IP-CIDR rule fires when the client sends a literal address (no resolver in this slice).
    let mut stream = socks5_connect(proxy, "127.0.0.1", endpoint.port)
        .await
        .unwrap();
    let got = echo_roundtrip_on(&mut stream, b"cidr").await;
    assert_eq!(got, b"cidr");
    drop(stream);

    assert_eq!(
        kernel.evaluate("localhost", None).1,
        "GEOSITE,test -> DIRECT"
    );
    assert_eq!(
        kernel.evaluate("www.ads.example", None).1,
        "GEOSITE,test -> DIRECT"
    );
    assert_eq!(kernel.evaluate("10.1.2.3", None).1, "MATCH -> REJECT");
    assert_eq!(
        kernel
            .evaluate("10.1.2.3", Some("10.1.2.3".parse().unwrap()))
            .1,
        "MATCH -> REJECT"
    );
    assert_eq!(
        kernel.evaluate("x", Some("127.0.0.1".parse().unwrap())).1,
        "IP-CIDR,127.0.0.0/8 -> DIRECT"
    );

    let mut kernel = kernel;
    kernel.stop().unwrap();
    std::fs::remove_dir_all(&geo).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reject_rule_blocks_both_protocols_without_dialling() {
    let endpoint = spawn_endpoint(EchoMode::Echo).await;
    let document = config_for(&["DOMAIN-SUFFIX,blocked.test,REJECT", "MATCH,DIRECT"]);
    let (running, _) = Running::start(&document, standard_limits());

    let (_stream, status) =
        http_connect(running.proxy, &format!("x.blocked.test:{}", endpoint.port))
            .await
            .unwrap();
    assert_eq!(status, "HTTP/1.1 403 Forbidden");
    let e = socks5_connect(running.proxy, "y.blocked.test", endpoint.port)
        .await
        .err()
        .expect("rejected");
    assert!(e.to_string().contains("0x07"), "{e}");

    wait_until(Duration::from_secs(3), || {
        running.kernel().stats().active == 0
    })
    .await;
    assert_eq!(running.kernel().stats().rejected, 2);
    assert_eq!(
        endpoint.connections.load(Ordering::Relaxed),
        0,
        "REJECT must not dial the target"
    );
}

#[tokio::test]
async fn tcp_proxy_sniffing_routes_http_and_tls_and_replays_the_payload() {
    let endpoint = spawn_endpoint(EchoMode::Echo).await;
    let greeting = bind_loopback();
    greeting.set_nonblocking(true).unwrap();
    let greeting_port = greeting.local_addr().unwrap().port();
    let greeting = tokio::net::TcpListener::from_std(greeting).unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..7 {
            let (mut stream, _) = greeting.accept().await.unwrap();
            stream.write_all(b"server-first").await.unwrap();
        }
    });
    let yaml = format!(
        r#"
mixed-port: {}
hosts: {{tls.test: 127.0.0.1}}
sniffer:
  enable: true
  sniff:
    HTTP: {{ports: [{}, {greeting_port}], override-destination: false}}
    TLS: {{ports: [{}], override-destination: true}}
  skip-domain: [skip.test]
rules:
  - DOMAIN,http.test,DIRECT
  - DOMAIN,www.example.com,DIRECT
  - DOMAIN,tls.test,DIRECT
  - DOMAIN,skip.test,DIRECT
  - DST-PORT,{greeting_port},DIRECT
  - MATCH,REJECT
"#,
        free_port(), endpoint.port, endpoint.port,
    );
    let (running, _) = Running::start(&yaml, standard_limits());
    tokio::time::timeout(Duration::from_secs(6), async {
        let mut socks = socks5_connect(running.proxy, "127.0.0.1", endpoint.port).await.unwrap();
        socks.write_all(b"GET / HTTP/1.1\r\nHo").await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        socks.write_all(b"st: http.test\r\n\r\nbody").await.unwrap();
        let request = b"GET / HTTP/1.1\r\nHost: http.test\r\n\r\nbody";
        let mut echoed = vec![0; request.len()];
        socks.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, request);
        assert_eq!(echo_roundtrip_on(&mut socks, b"next").await, b"next");

        let mut absolute = socks5_connect(running.proxy, "127.0.0.1", endpoint.port).await.unwrap();
        let request = b"GET http://http.test/path HTTP/1.1\r\nHost: ignored.test\r\n\r\n";
        assert_eq!(echo_roundtrip_on(&mut absolute, request).await, request);

        // The first block inserts an empty :authority at dynamic index 62.
        // A continuation finishes the indexed name and its Huffman value.
        let mut h2 = socks5_connect(running.proxy, "127.0.0.1", endpoint.port).await.unwrap();
        let mut wire = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        wire.extend([0, 0, 0, 4, 0, 0, 0, 0, 0]); // SETTINGS
        wire.extend([0, 0, 14, 1, 0x28, 0, 0, 0, 1]); // padded HEADERS with priority
        wire.extend([2, 0, 0, 0, 0, 15, 0x82, 0x86, 0x84, 0x41, 0, 0x0f, 0, 0]);
        h2.write_all(&wire).await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        let first = wire.len();
        wire.extend([0, 0, 14, 9, 4, 0, 0, 0, 1, 0x2f, 0x8c]);
        // RFC 7541 Appendix C.4.1 encodes www.example.com in twelve bytes.
        wire.extend(hex::decode("f1e3c2e5f23a6ba0ab90f4ff").unwrap());
        h2.write_all(&wire[first..]).await.unwrap();
        let mut echoed = vec![0; wire.len()];
        h2.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, wire);

        // A CONTINUATION on another stream cannot supply this connection's target.
        let mut wrong_stream = socks5_connect(running.proxy, "127.0.0.1", endpoint.port).await.unwrap();
        wire[first + 8] = 3;
        wrong_stream.write_all(&wire).await.unwrap();
        assert_eq!(wrong_stream.read(&mut [0]).await.unwrap(), 0);

        let address = format!("127.0.0.2:{}", endpoint.port);
        let (mut connect, reply) = http_connect(running.proxy, &address).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        let tls = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let mut client = rustls::ClientConnection::new(tls.into(), "tls.test".try_into().unwrap()).unwrap();
        let mut hello = Vec::new();
        client.write_tls(&mut hello).unwrap();
        assert_eq!(echo_roundtrip_on(&mut connect, &hello).await, hello);

        let mut skipped = socks5_connect(running.proxy, "127.0.0.1", endpoint.port).await.unwrap();
        skipped.write_all(b"GET / HTTP/1.1\r\nHost: skip.test\r\n\r\n").await.unwrap();
        assert_eq!(skipped.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(endpoint.connections.load(Ordering::Relaxed), 4);

        let mut reader = socks5_connect(running.proxy, "127.0.0.1", greeting_port).await.unwrap();
        let mut greeting = [0; 12];
        reader.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"server-first");

        for _ in 0..5 {
            let mut probe = socks5_connect(running.proxy, "127.0.0.1", greeting_port).await.unwrap();
            probe.write_all(b"\x01plain TCP").await.unwrap();
            probe.read_exact(&mut greeting).await.unwrap();
            assert_eq!(&greeting, b"server-first");
        }
        let mut reader = socks5_connect(running.proxy, "127.0.0.1", greeting_port).await.unwrap();
        tokio::time::timeout(Duration::from_millis(450), reader.read_exact(&mut greeting))
            .await.expect("a repeatedly unsniffable endpoint does not wait for client data").unwrap();
        assert_eq!(&greeting, b"server-first");
        server.await.unwrap();
    }).await.expect("sniffed and server-first connections finish");
}

#[tokio::test]
async fn half_close_delivers_request_then_response() {
    // The endpoint answers only after it sees EOF; the proxy must propagate the
    // client's half-closes in both directions for this to work.
    let endpoint = spawn_endpoint(EchoMode::ReplyAfterEof {
        reply: b"RESPONSE:",
        delay: Duration::from_millis(50),
    })
    .await;
    let document = direct_config();
    let (running, _) = Running::start(
        &document,
        Limits {
            half_close_timeout: Duration::from_secs(5),
            ..Limits::default()
        },
    );

    let mut stream = socks5_connect(running.proxy, "127.0.0.1", endpoint.port)
        .await
        .unwrap();
    let (mut read, mut write) = stream.split();
    // Half-close upload only: shutdown on the SOCKS5 client stream.
    write.write_all(b"REQUEST-BODY").await.unwrap();
    write.shutdown().await.unwrap();
    let mut out = Vec::new();
    read.read_to_end(&mut out).await.unwrap();
    assert_eq!(&out[..9], b"RESPONSE:");
    assert_eq!(
        u64::from_be_bytes(out[9..17].try_into().unwrap()),
        12,
        "endpoint must receive the full request"
    );
    drop(read);
}

#[tokio::test]
async fn http_connect_half_close_then_response() {
    let endpoint = spawn_endpoint(EchoMode::ReplyAfterEof {
        reply: b"OK",
        delay: Duration::from_millis(20),
    })
    .await;
    let document = direct_config();
    let (running, _) = Running::start(&document, standard_limits());
    let (mut stream, status) = http_connect(running.proxy, &format!("127.0.0.1:{}", endpoint.port))
        .await
        .unwrap();
    assert_eq!(status, "HTTP/1.1 200 Connection Established");
    stream.write_all(b"hello").await.unwrap();
    let (mut read, mut write) = stream.into_split();
    write.shutdown().await.unwrap();
    let mut out = Vec::new();
    read.read_to_end(&mut out).await.unwrap();
    assert_eq!(&out[..2], b"OK");
}

#[tokio::test]
async fn http_forward_delivers_a_response_that_outlasts_the_half_close_timeout() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (running, _) = Running::start(
        &direct_config(),
        Limits {
            half_close_timeout: Duration::from_millis(300),
            ..standard_limits()
        },
    );

    let mut client = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
    let request = format!("GET http://{address}/ HTTP/1.1\r\nHost: {address}\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let (mut upstream, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await.unwrap().unwrap();
    assert!(read_http_head(&mut upstream).await.starts_with("GET / HTTP/1.1\r\n"));
    upstream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n")
        .await.unwrap();
    assert!(read_http_head(&mut client).await.starts_with("HTTP/1.1 200"));

    for byte in b"complete" {
        tokio::time::sleep(Duration::from_millis(75)).await;
        upstream.write_u8(*byte).await.unwrap();
        let received = tokio::time::timeout(Duration::from_secs(2), client.read_u8())
            .await.unwrap().unwrap();
        assert_eq!(received, *byte);
    }
    upstream.shutdown().await.unwrap();
    let mut trailing = [0];
    assert_eq!(client.read(&mut trailing).await.unwrap(), 0);
    assert!(wait_until(Duration::from_secs(2), || running.kernel().stats().completed == 1).await);
}

#[tokio::test]
async fn stalled_peer_after_half_close_is_dropped_after_linger() {
    let endpoint = spawn_endpoint(EchoMode::Silent).await;
    let document = direct_config();
    let (running, _) = Running::start(
        &document,
        Limits {
            half_close_timeout: Duration::from_millis(300),
            ..Limits::default()
        },
    );
    let mut stream = socks5_connect(running.proxy, "127.0.0.1", endpoint.port)
        .await
        .unwrap();
    let (mut read, mut write) = stream.split();
    write.write_all(b"x").await.unwrap();
    // Half-close the upload; the target never answers, so the linger deadline must cut it.
    write.shutdown().await.unwrap();
    let started = Instant::now();
    let mut buried = [0u8; 8];
    let result = read.read(&mut buried).await;
    assert_eq!(result.unwrap_or(0), 0, "session must end with EOF");
    assert!(started.elapsed() < Duration::from_secs(3));
    wait_until(Duration::from_secs(2), || {
        running.kernel().stats().active == 0
    })
    .await;
    assert!(running.kernel().stats().failed >= 1);
}

#[tokio::test]
async fn upstream_eof_releases_an_idle_client_session() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (running, _) = Running::start(
        &direct_config(),
        Limits {
            half_close_timeout: Duration::from_millis(400),
            ..standard_limits()
        },
    );
    let mut client = socks5_connect(running.proxy, "127.0.0.1", port).await.unwrap();
    let (mut upstream, _) = listener.accept().await.unwrap();
    upstream.shutdown().await.unwrap();
    let mut byte = [0; 1];
    assert_eq!(client.read(&mut byte).await.unwrap(), 0);
    // Uploads that make progress may outlast the half-close timeout.
    for n in 0..10 {
        client.write_all(&[n]).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), upstream.read_exact(&mut byte))
            .await.unwrap().unwrap();
        assert_eq!(byte, [n]);
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    assert!(wait_until(Duration::from_secs(2), || running.kernel().stats().active == 0).await);
    assert_eq!(running.kernel().stats().failed, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_failures_are_reported_and_sessions_reclaimed() {
    let document = direct_config();
    let (running, _) = Running::start(&document, standard_limits());

    // Unknown first byte (not SOCKS5, not an HTTP method).
    let mut raw = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
    // The kernel closes the connection on the first unknown byte; later writes may fail.
    let _ = raw.write_all(&[0x16, 0x03, 0x01, 0x00]).await;
    let mut closed = Vec::new();
    let _ = raw.read_to_end(&mut closed).await;

    // SOCKS5 BIND is refused explicitly; UDP ASSOCIATE is served (the helper
    // drops its control connection right after the reply, which ends the
    // association and releases its sockets).
    assert_eq!(socks5_command(running.proxy, 0x02).await.unwrap(), 0x07);
    assert_eq!(socks5_command(running.proxy, 0x03).await.unwrap(), 0x00);

    // Origin-form requests have no explicit proxy destination.
    let mut raw = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
    raw.write_all(b"GET / HTTP/1.1\r\nHost: example\r\n\r\n")
        .await
        .unwrap();
    let mut reply = Vec::new();
    let _ = raw.read_to_end(&mut reply).await;
    assert!(
        reply.starts_with(b"HTTP/1.1 400 Bad Request"),
        "{}",
        String::from_utf8_lossy(&reply)
    );

    wait_until(Duration::from_secs(3), || {
        running.kernel().stats().active == 0
    })
    .await;
    let stats = running.kernel().stats();
    // Unknown byte, BIND and the malformed HTTP request fail; the UDP
    // association completes when its control connection closes.
    assert_eq!(stats.failed, 3, "{stats:?}");
    assert_eq!(stats.completed, 1, "{stats:?}");
    assert_eq!(stats.active, 0);
}

#[tokio::test]
async fn socks4a_preserves_fragmented_fields_and_pipelined_payload() {
    let endpoint = spawn_endpoint(EchoMode::Echo).await;
    let yaml = format!("{}hosts: {{origin.test: 127.0.0.1}}\nauthentication: ['office:']\n",
        config_for(&["AND,((IN-TYPE,SOCKS4),(IN-USER,office),(DOMAIN,origin.test)),DIRECT", "MATCH,REJECT"]));
    let (running, _) = Running::start(&yaml, standard_limits());
    let mut client = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
    let [high, low] = endpoint.port.to_be_bytes();
    let header = [4, 1, high, low, 0, 0, 0, 7];
    client.write_all(&header[..3]).await.unwrap();
    client.write_all(&header[3..]).await.unwrap();
    client.write_all(b"off").await.unwrap();
    client.write_all(b"ice\0origin.").await.unwrap();
    client.write_all(b"test\0ping").await.unwrap();
    let mut response = [0; 12];
    tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut response)).await.unwrap().unwrap();
    assert_eq!(response[..8], [0, 90, high, low, 0, 0, 0, 7]);
    assert_eq!(&response[8..], b"ping");
}

#[tokio::test]
async fn socks4_refuses_bind_and_listener_accounts_requiring_passwords() {
    let endpoint = spawn_endpoint(EchoMode::Echo).await;
    let named = free_port();
    let yaml = format!("{}listeners: [{{name: Office, type: socks, listen: 127.0.0.1, port: {named}, users: [{{username: office, password: secret}}]}}]\nskip-auth-prefixes: [127.0.0.0/8]\n",
        config_for(&["MATCH,DIRECT"]));
    let (_running, _) = Running::start(&yaml, standard_limits());
    let [high, low] = endpoint.port.to_be_bytes();
    let connect = || tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, named));
    let mut client = connect().await.unwrap();
    let mut frame = vec![4, 1, high, low, 127, 0, 0, 1];
    frame.extend_from_slice(b"office\0");
    client.write_all(&frame).await.unwrap();
    let mut reply = [0; 8];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [0, 93, high, low, 127, 0, 0, 1]);

    let mut bind = connect().await.unwrap();
    bind.write_all(&[4, 2, high, low, 127, 0, 0, 1]).await.unwrap();
    let mut byte = [0];
    assert_eq!(tokio::time::timeout(Duration::from_secs(1), bind.read(&mut byte)).await.unwrap().unwrap(), 0);
    assert_eq!(endpoint.connections.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn stop_cancels_an_incomplete_inbound_handshake() {
    let limits = Limits { handshake_timeout: Duration::from_secs(6), ..standard_limits() };
    let (mut running, _) = Running::start(&direct_config(), limits);
    let mut client = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
    client.write_all(&[4, 1]).await.unwrap();
    assert!(wait_until(Duration::from_secs(1), || running.kernel().stats().active == 1).await);
    let started = Instant::now();
    running.stop();
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn http_forward_applies_rules_and_rewrites_the_request() {
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    let yaml = format!(
        "{}authentication: ['user:secret']\n",
        config_for(&["AND,((IN-TYPE,HTTP),(IN-NAME,missing/DEFAULT-MIXED),(IN-USER,blocked/user)),DIRECT", "MATCH,REJECT"])
    );
    let (running, _) = Running::start(&yaml, standard_limits());
    let mut denied = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
    denied.write_all(format!("GET http://{addr}/ HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    denied.read_to_end(&mut reply).await.unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 407"), "{reply:?}");

    let mut client = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
    let head = format!(
        "POST http://{addr}/submit?key=value HTTP/1.1\r\nHost: ignored.test\r\n\
         Proxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\nProxy-Connection: X-Internal\r\n\
         X-Internal: secret\r\nX-End-To-End: kept\r\nContent-Length: 5\r\n\r\n"
    );
    client.write_all(format!("{head}hello").as_bytes()).await.unwrap();
    let (mut upstream, _) = tokio::time::timeout(Duration::from_secs(2), origin.accept())
        .await.unwrap().unwrap();
    let received_head = tokio::time::timeout(Duration::from_secs(2), read_http_head(&mut upstream))
        .await.unwrap();
    let mut body = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(2), upstream.read_exact(&mut body))
        .await.unwrap().unwrap();
    let request = format!("{received_head}{}", std::str::from_utf8(&body).unwrap());
    assert_eq!(
        request,
        format!("POST /submit?key=value HTTP/1.1\r\nHost: {addr}\r\nx-end-to-end: kept\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
    );
    upstream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await.unwrap();
    upstream.shutdown().await.unwrap();
    reply.clear();
    client.read_to_end(&mut reply).await.unwrap();
    assert!(reply.ends_with(b"\r\n\r\nok"), "{reply:?}");
}

#[tokio::test]
async fn handshake_deadline_drops_silent_clients() {
    let document = direct_config();
    let (running, _) = Running::start(
        &document,
        Limits {
            handshake_timeout: Duration::from_millis(200),
            ..Limits::default()
        },
    );
    let mut idle = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
    idle.write_all(&[0x05, 0x01]).await.unwrap();
    let mut one = [0u8; 1];
    // Method negotiation waits for the method list; the deadline must cut it.
    let n = tokio::time::timeout(Duration::from_secs(2), idle.read(&mut one))
        .await
        .expect("deadline fires")
        .unwrap_or(0);
    assert_eq!(n, 0);
    wait_until(Duration::from_secs(2), || {
        running.kernel().stats().active == 0
    })
    .await;
    drop(idle);
    assert_eq!(running.kernel().stats().failed, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_cap_bounds_concurrency() {
    let endpoint = spawn_endpoint(EchoMode::Echo).await;
    let document = direct_config();
    let (running, _) = Running::start(
        &document,
        Limits {
            max_sessions: 2,
            ..standard_limits()
        },
    );

    let mut first = socks5_connect(running.proxy, "127.0.0.1", endpoint.port)
        .await
        .unwrap();
    let mut second = socks5_connect(running.proxy, "127.0.0.1", endpoint.port)
        .await
        .unwrap();
    first.write_all(b"a").await.unwrap();
    second.write_all(b"b").await.unwrap();
    // A third client connects; the kernel does not accept it until a slot frees.
    let mut third = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
    let mut probe = [0u8; 1];
    first.read_exact(&mut probe).await.unwrap();
    assert_eq!(&probe, b"a");
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(running.kernel().stats().active, 2);
    let mut got = [0u8; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), third.read(&mut got))
            .await
            .is_err(),
        "capped client must not be served"
    );

    drop(first);
    third.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    third.read_exact(&mut got).await.unwrap();
    assert_eq!(got[0], 0x05);
    drop(second);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_releases_in_flight_sessions_and_restart_binds_again() {
    let endpoint = spawn_endpoint(EchoMode::Echo).await;
    let port = free_port();
    let document = config_on_port(port, &["MATCH,DIRECT"]);
    let limits = Limits {
        half_close_timeout: Duration::from_secs(1),
        ..Limits::default()
    };

    for round in 0..3 {
        let (kernel, _) = Kernel::start_from_yaml(&document, None, limits)
            .unwrap_or_else(|e| panic!("round {round}: {e}"));
        let mut kernel = kernel;
        let proxy = kernel.listen_addr();
        assert_eq!(proxy.port(), port);
        let identity = kernel.identity().clone();
        assert!(!identity.uuid.is_empty(), "instance uuid is exposed");
        assert_eq!(identity.pid, std::process::id());
        assert!(identity.to_line().contains(concat!("version=", env!("CARGO_PKG_VERSION"))));

        let mut open = socks5_connect(proxy, "127.0.0.1", endpoint.port)
            .await
            .unwrap();
        open.write_all(b"live").await.unwrap();
        let mut reply = [0u8; 4];
        open.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"live");

        wait_until(Duration::from_secs(5), || kernel.stats().active == 1).await;
        let started = Instant::now();
        kernel.stop().expect("stop joins sessions");
        assert!(
            started.elapsed() < Duration::from_secs(6),
            "stop must not wait for the linger of an idle peer"
        );
        assert_eq!(kernel.stats().active, 0, "every session must be reclaimed");
        let mut eof = [0u8; 1];
        assert_eq!(
            open.read(&mut eof).await.unwrap_or(0),
            0,
            "in-flight tunnel closes on stop"
        );
        drop(open);

        // A new instance gets a new identity, else logs of restarts could not be told apart.
        let id2 = kernel.identity().uuid.clone();
        drop(kernel);
        let (mut again, _) = Kernel::start_from_yaml(&document, None, limits)
            .unwrap_or_else(|e| panic!("restart {round}: {e}"));
        assert_ne!(again.identity().uuid, id2);
        assert_eq!(again.listen_addr(), proxy, "restart rebinds the same port");
        again.stop().unwrap();
    }
}

#[tokio::test]
async fn direct_dial_failure_reports_502_and_recovers() {
    let closed_port = free_port();
    let document = direct_config();
    let (running, _) = Running::start(&document, standard_limits());
    let (_stream, status) = http_connect(running.proxy, &format!("127.0.0.1:{closed_port}"))
        .await
        .unwrap();
    assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
    let e = socks5_connect(running.proxy, "127.0.0.1", closed_port)
        .await
        .err()
        .expect("dial fails");
    assert!(e.to_string().contains("0x01"), "{e}");
    wait_until(Duration::from_secs(3), || {
        running.kernel().stats().active == 0
    })
    .await;
    assert_eq!(running.kernel().stats().failed, 2);
}

#[test]
fn config_without_rules_goes_direct() {
    let document = format!("mixed-port: {}\n", free_port());
    let (kernel, _) = Kernel::start_from_yaml(&document, None, Limits::default()).unwrap();
    let (action, label) = kernel.evaluate("anything.example", None);
    assert_eq!(action, billow_kernel::Action::Direct);
    assert_eq!(label, "MATCH -> DIRECT");
    let config: std::sync::Arc<Config> = kernel.config();
    assert!(config.empty_rules);
    let mut kernel = kernel;
    kernel.stop().unwrap();
}

/// Using a provider with no health-check URL keeps the only socket traffic in
/// these tests attributable to the clients. Each first hop is a real proxy.
fn smart_session_config(primary_http: u16, backup_socks: u16) -> String {
    format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:0\nlog-level: silent\n\
         proxy-providers:\n  nodes:\n    type: inline\n    payload:\n      \
         - {{name: A, type: http, server: 127.0.0.1, port: {primary_http}}}\n      \
         - {{name: B, type: socks5, server: 127.0.0.1, port: {backup_socks}}}\n\
         proxy-groups:\n  - {{name: Daily, type: smart, use: [nodes]}}\nrules: ['MATCH,Daily']\n",
        free_port(),
    )
}

fn loopback_listener() -> tokio::net::TcpListener {
    let listener = bind_loopback();
    listener.set_nonblocking(true).unwrap();
    tokio::net::TcpListener::from_std(listener).unwrap()
}

async fn read_http_head(stream: &mut tokio::net::TcpStream) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 4096);
        bytes.push(stream.read_u8().await.unwrap());
    }
    String::from_utf8(bytes).unwrap()
}

#[tokio::test]
async fn smart_connect_aborts_on_client_reset_and_fin_still_receives_the_response() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let primary = loopback_listener();
        let backup = spawn_socks5_node();
        let (running, _) = Running::start(
            &smart_session_config(primary.local_addr().unwrap().port(), backup.port),
            standard_limits(),
        );
        // Two completed dials enable the history-based backup for the next dial.
        for host in ["warm-one.test:443", "warm-two.test:443"] {
            tokio::join!(
                async {
                    let (mut client, _) = http_connect(running.proxy, host).await.unwrap();
                    client.write_all(b"x").await.unwrap();
                    assert_eq!(client.read_u8().await.unwrap(), b'y');
                },
                async {
                    let (mut upstream, _) = primary.accept().await.unwrap();
                    assert!(read_http_head(&mut upstream).await.starts_with("CONNECT "));
                    upstream
                        .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                        .await
                        .unwrap();
                    assert_eq!(upstream.read_u8().await.unwrap(), b'x');
                    upstream.write_all(b"y").await.unwrap();
                }
            );
        }
        let head = b"CONNECT cancel.example:443 HTTP/1.1\r\nHost: cancel.example:443\r\n\r\n";
        let mut client = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
        client.write_all(head).await.unwrap();
        let (mut pending, _) = primary.accept().await.unwrap();
        assert!(
            read_http_head(&mut pending)
                .await
                .starts_with("CONNECT cancel.example:443 ")
        );
        socket2::SockRef::from(&client)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(client);
        assert_eq!(pending.read(&mut [0; 1]).await.unwrap(), 0);
        assert_eq!(backup.connections.load(Ordering::Relaxed), 0);

        // The same target keeps its primary. The next client sends application
        // data and a FIN before the upstream handshake completes.
        let mut client = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
        client.write_all(head).await.unwrap();
        client.write_all(b"hello").await.unwrap();
        client.shutdown().await.unwrap();
        let (mut upstream, _) = primary.accept().await.unwrap();
        assert!(
            read_http_head(&mut upstream)
                .await
                .starts_with("CONNECT cancel.example:443 ")
        );
        upstream
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
            .await
            .unwrap();
        assert!(read_http_head(&mut client).await.contains("200"));
        let mut body = Vec::new();
        upstream.read_to_end(&mut body).await.unwrap();
        assert_eq!(body, b"hello");
        upstream.write_all(b"reply").await.unwrap();
        let mut reply = [0; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
        assert_eq!(backup.connections.load(Ordering::Relaxed), 0);
    })
    .await
    .expect("cancelled dial is released and the half-closed client still receives its reply");
}

#[tokio::test]
async fn smart_rescues_one_http_forward_submission_and_reports_the_actual_backup() {
    for warm_dials in [0, 2] {
        verify_smart_http_forward_backup(warm_dials).await;
    }
}

async fn verify_smart_http_forward_backup(warm_dials: usize) {
    tokio::time::timeout(Duration::from_secs(8), async {
        let primary = loopback_listener();
        let backup = spawn_socks5_node();
        let origin = loopback_listener();
        let addr = origin.local_addr().unwrap();
        let (running, _) = Running::start(
            &smart_session_config(primary.local_addr().unwrap().port(), backup.port),
            Limits {
                dial_timeout: Duration::from_secs(2),
                ..standard_limits()
            },
        );

        // The final handshake receives no response, both on a clean start and
        // after the primary has samples from SOCKS and HTTP CONNECT clients.
        let peer = tokio::spawn(async move {
            for _ in 0..warm_dials {
                let (mut stream, _) = primary.accept().await.unwrap();
                assert!(read_http_head(&mut stream).await.starts_with("CONNECT "));
                stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                assert_eq!(stream.read_u8().await.unwrap(), b'x');
                stream.write_all(b"y").await.unwrap();
            }
            let (mut losing, _) = primary.accept().await.unwrap();
            assert!(
                read_http_head(&mut losing)
                    .await
                    .starts_with(&format!("CONNECT {addr} "))
            );
            let mut bytes_after_handshake = Vec::new();
            losing
                .read_to_end(&mut bytes_after_handshake)
                .await
                .unwrap();
            assert!(
                bytes_after_handshake.is_empty(),
                "loser received application data"
            );
        });
        for (i, host) in ["warm-one.test", "warm-two.test"]
            .into_iter()
            .take(warm_dials)
            .enumerate()
        {
            let mut client = if i == 0 {
                socks5_connect(running.proxy, host, 443).await.unwrap()
            } else {
                let (stream, status) = http_connect(running.proxy, &format!("{host}:443"))
                    .await
                    .unwrap();
                assert!(status.contains("200"));
                stream
            };
            client.write_all(b"x").await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), b'y');
        }

        let mut client = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
        client.write_all(format!(
            "POST http://{addr}/submit HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 5\r\n\r\norder"
        ).as_bytes()).await.unwrap();
        let (mut received, _) = tokio::time::timeout(Duration::from_millis(1500), origin.accept())
            .await
            .expect("the spare reaches the origin within the original dialing budget")
            .unwrap();
        assert!(
            read_http_head(&mut received)
                .await
                .starts_with("POST /submit HTTP/1.1\r\n")
        );
        let mut body = [0u8; 5];
        received.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"order");
        assert_eq!(backup.connections.load(Ordering::Relaxed), 1);
        peer.await.unwrap();

        // Keep the request open after its first downstream byte so /connections
        // can verify both the actual exit and the phase observed by the relay.
        received
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no")
            .await
            .unwrap();
        assert!(
            read_http_head(&mut client)
                .await
                .starts_with("HTTP/1.1 200")
        );
        assert_eq!(client.read_u8().await.unwrap(), b'o');
        let controller = running.kernel().controller_addrs().0.unwrap();
        let mut control = tokio::net::TcpStream::connect(controller).await.unwrap();
        control
            .write_all(b"GET /connections HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let header = read_http_head(&mut control).await;
        assert!(header.contains("200 OK"), "{header}");
        let mut json = Vec::new();
        control.read_to_end(&mut json).await.unwrap();
        let snapshot: serde_json::Value = serde_json::from_slice(&json).unwrap();
        let row = snapshot["connections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["metadata"]["destinationPort"] == addr.port().to_string())
            .unwrap();
        assert_eq!(row["chains"], serde_json::json!(["B", "Daily"]));
        assert_eq!(
            row["smartDecision"],
            serde_json::json!({
                "group": "Daily", "member": "B", "reason": "backup", "phase": "first_downstream",
            })
        );
        received.write_all(b"k").await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'k');
    })
    .await
    .expect("warm-up, backup and single submission complete within the bound");
}

#[tokio::test]
async fn smart_never_replays_a_partly_forwarded_upload_on_another_exit() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let primary = loopback_listener();
        let backup = spawn_socks5_node();
        let (running, _) = Running::start(
            &smart_session_config(primary.local_addr().unwrap().port(), backup.port),
            standard_limits(),
        );
        let mut client = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
        client.write_all(b"POST http://upload.test/submit HTTP/1.1\r\nHost: upload.test\r\nContent-Length: 100\r\n\r\nfirst-half").await.unwrap();
        let (mut upstream, _) = primary.accept().await.unwrap();
        assert!(read_http_head(&mut upstream).await.starts_with("CONNECT upload.test:80 "));
        upstream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        assert!(read_http_head(&mut upstream).await.starts_with("POST /submit HTTP/1.1"));
        let mut prefix = [0u8; 10];
        upstream.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"first-half");
        drop(upstream);
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        let _ = client.read_to_end(&mut response).await;
        assert!(wait_until(Duration::from_secs(1), || running.kernel().stats().active == 0).await);
        assert_eq!(backup.connections.load(Ordering::Relaxed), 0);
    }).await.expect("failed upload releases the client without replay");
}

async fn read_crlf_line_raw(stream: &mut tokio::net::TcpStream) -> std::io::Result<String> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n") {
        assert!(bytes.len() < 4096);
        bytes.push(stream.read_u8().await?);
    }
    bytes.truncate(bytes.len() - 2);
    Ok(String::from_utf8(bytes).unwrap())
}

async fn read_chunked_body_decoded(stream: &mut tokio::net::TcpStream) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let size_line = read_crlf_line_raw(stream).await?;
        let size = usize::from_str_radix(size_line.split(';').next().unwrap().trim(), 16).unwrap();
        if size == 0 {
            loop {
                if read_crlf_line_raw(stream).await?.is_empty() {
                    break;
                }
            }
            return Ok(out);
        }
        let start = out.len();
        out.resize(start + size, 0);
        stream.read_exact(&mut out[start..]).await?;
        let mut crlf = [0u8; 2];
        stream.read_exact(&mut crlf).await?;
        assert_eq!(&crlf, b"\r\n");
    }
}

/// Spawn an HTTP/1.1 origin that mimics nginx (`proxy_ignore_client_abort off`):
/// after reading the request head and body, it waits `abort_window` while
/// probing for a premature client TCP FIN. If FIN arrives before the response
/// is written, it closes immediately with 0 bytes (`Empty reply`).
fn spawn_abort_sensitive_origin(
    abort_window: Duration,
) -> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicU64>) {
    let listener = loopback_listener();
    let addr = listener.local_addr().unwrap();
    let requests = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let counter = requests.clone();
    std::mem::forget(tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let counter = counter.clone();
            tokio::spawn(async move {
                let head = read_http_head(&mut stream).await;
                counter.fetch_add(1, Ordering::Relaxed);
                let mut lines = head.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let mut content_length = None::<usize>;
                let mut chunked = false;
                for line in lines {
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            content_length = value.trim().parse().ok();
                        } else if name.eq_ignore_ascii_case("transfer-encoding")
                            && value.trim().eq_ignore_ascii_case("chunked")
                        {
                            chunked = true;
                        }
                    }
                }
                let body = if chunked {
                    match read_chunked_body_decoded(&mut stream).await {
                        Ok(b) => b,
                        Err(_) => return,
                    }
                } else if let Some(len) = content_length {
                    let mut b = vec![0u8; len];
                    if stream.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    b
                } else {
                    Vec::new()
                };
                // Simulate nginx checking for early client FIN during upstream processing.
                let mut probe = [0u8; 1];
                if matches!(
                    tokio::time::timeout(abort_window, stream.read(&mut probe)).await,
                    Ok(Ok(0)) | Ok(Err(_))
                ) {
                    // Abort: close immediately with 0 response bytes!
                    return;
                }
                let payload = format!("{method} {path}:{}", String::from_utf8_lossy(&body));
                let response = if method == "HEAD" {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    )
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    )
                };
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    }));
    (addr, requests)
}

#[tokio::test]
async fn http_forward_does_not_send_premature_fin_to_abort_sensitive_origin() {
    let (origin_addr, _requests) = spawn_abort_sensitive_origin(Duration::from_millis(40));

    // 1. DIRECT outbound across standard HTTP methods and case-insensitive scheme.
    let (direct_running, _) = Running::start(&direct_config(), standard_limits());
    let cases = [
        ("GET", "http", "/get?a=1", ""),
        ("GET", "HTTP", "/upper-scheme", ""),
        ("GET", "Http", "/mixed-scheme", ""),
        ("HEAD", "http", "/head", ""),
        ("POST", "http", "/post", "post-body"),
        ("PUT", "http", "/put", "put-body"),
        ("DELETE", "http", "/delete", ""),
        ("PATCH", "http", "/patch", "patch-body"),
        ("OPTIONS", "http", "/options", ""),
    ];
    for (method, scheme, path, body) in cases {
        let mut client = tokio::net::TcpStream::connect(direct_running.proxy)
            .await
            .unwrap();
        let cl = if body.is_empty() {
            String::new()
        } else {
            format!("Content-Length: {}\r\n", body.len())
        };
        let req = format!(
            "{method} {scheme}://{origin_addr}{path} HTTP/1.1\r\nHost: {origin_addr}\r\n{cl}\r\n{body}"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut reply))
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8(reply).unwrap();
        assert!(
            text.starts_with("HTTP/1.1 200 OK\r\n"),
            "DIRECT {method} {scheme}://{path} got: {text:?}"
        );
        let expected_body = format!("{method} {path}:{body}");
        if method == "HEAD" {
            assert!(text.ends_with("\r\n\r\n"), "{text:?}");
        } else {
            assert!(
                text.ends_with(&format!("\r\n\r\n{expected_body}")),
                "DIRECT {method} {path} body mismatch: {text:?}"
            );
        }
    }
    assert!(
        wait_until(Duration::from_secs(2), || {
            let s = direct_running.kernel().stats();
            s.active == 0 && s.completed == cases.len() as u64 && s.bytes_down > 0
        })
        .await
    );

    // 2. Proxy outbounds (SOCKS5 and HTTP CONNECT upstream hops) must also avoid premature FIN.
    let (socks_origin, _) = spawn_abort_sensitive_origin(Duration::from_millis(40));
    let (http_origin, _) = spawn_abort_sensitive_origin(Duration::from_millis(40));
    let socks_hop = spawn_socks5_node();
    let http_hop = spawn_http_proxy_node(ProxyNodeMode::Forward);
    let proxy_yaml = format!(
        "mixed-port: {}\nlog-level: silent\nproxies:\n  \
         - {{name: S5, type: socks5, server: 127.0.0.1, port: {}}}\n  \
         - {{name: HP, type: http, server: 127.0.0.1, port: {}}}\n\
         rules:\n  - 'DST-PORT,{},S5'\n  - 'DST-PORT,{},HP'\n  - 'MATCH,REJECT'\n",
        free_port(),
        socks_hop.port,
        http_hop.port,
        socks_origin.port(),
        http_origin.port()
    );
    let (proxy_running, _) = Running::start(&proxy_yaml, standard_limits());
    for (label, target_addr, method, body) in [
        ("socks5", socks_origin, "GET", ""),
        ("socks5", socks_origin, "POST", "via-socks-payload"),
        ("http-proxy", http_origin, "GET", ""),
        ("http-proxy", http_origin, "POST", "via-http-payload"),
    ] {
        let mut client = tokio::net::TcpStream::connect(proxy_running.proxy)
            .await
            .unwrap();
        let cl = if body.is_empty() {
            String::new()
        } else {
            format!("Content-Length: {}\r\n", body.len())
        };
        let req = format!(
            "{method} http://{target_addr}/proxy HTTP/1.1\r\nHost: {target_addr}\r\n{cl}\r\n{body}"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut reply))
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8(reply).unwrap();
        assert!(
            text.starts_with("HTTP/1.1 200 OK\r\n"),
            "proxy {label} {method} got: {text:?}"
        );
        assert!(
            text.ends_with(&format!("\r\n\r\n{method} /proxy:{body}")),
            "proxy {label} {method} body mismatch: {text:?}"
        );
    }
    assert!(socks_hop.connections.load(Ordering::Relaxed) >= 2);
    assert!(http_hop.connections.load(Ordering::Relaxed) >= 2);
    assert!(
        wait_until(Duration::from_secs(2), || {
            let s = proxy_running.kernel().stats();
            s.active == 0 && s.completed == 4
        })
        .await
    );
}

#[tokio::test]
async fn http_forward_streams_chunked_body_and_handles_expect_and_errors() {
    let (origin_addr, origin_requests) = spawn_abort_sensitive_origin(Duration::from_millis(30));
    let yaml = config_for(&[
        "DOMAIN,blocked.test,REJECT",
        "MATCH,DIRECT",
    ]);
    let (running, _) = Running::start(
        &yaml,
        Limits {
            buffer_size: 256,
            ..standard_limits()
        },
    );

    // 1. Streaming chunked body + Expect: 100-continue (including chunk > buffer_size, extension, trailer).
    let before_up = running.kernel().stats().bytes_up;
    let mut client = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
    client
        .write_all(
            format!(
                "POST http://{origin_addr}/chunked HTTP/1.1\r\n\
                 Host: {origin_addr}\r\n\
                 Transfer-Encoding: chunked\r\n\
                 Expect: 100-continue\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let interim = tokio::time::timeout(Duration::from_secs(2), read_http_head(&mut client))
        .await
        .expect("proxy must answer 100 Continue for chunked body");
    assert_eq!(interim, "HTTP/1.1 100 Continue\r\n\r\n");

    let big_chunk = "B".repeat(600);
    client.write_all(b"5;ext=1\r\nhello\r\n").await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    client
        .write_all(format!("{:x}\r\n{big_chunk}\r\n", big_chunk.len()).as_bytes())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    client
        .write_all(b"6\r\n world\r\n0\r\nX-Trailer: done\r\n\r\n")
        .await
        .unwrap();

    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8(reply).unwrap();
    let expected_body = format!("POST /chunked:hello{big_chunk} world");
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    assert!(
        text.ends_with(&format!("\r\n\r\n{expected_body}")),
        "{text:?}"
    );
    assert!(
        wait_until(Duration::from_secs(2), || {
            running.kernel().stats().active == 0
                && running.kernel().stats().bytes_up > before_up + big_chunk.len() as u64
        })
        .await
    );

    // 2. Fixed(>0) body + Expect: 100-continue.
    let mut client = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
    client
        .write_all(
            format!(
                "POST http://{origin_addr}/fixed-expect HTTP/1.1\r\n\
                 Host: {origin_addr}\r\n\
                 Content-Length: 5\r\n\
                 Expect: 100-continue\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let interim = tokio::time::timeout(Duration::from_secs(2), read_http_head(&mut client))
        .await
        .expect("proxy must answer 100 Continue for Fixed(>0) body");
    assert_eq!(interim, "HTTP/1.1 100 Continue\r\n\r\n");
    client.write_all(b"fixed").await.unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8(reply).unwrap();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    assert!(text.ends_with("\r\n\r\nPOST /fixed-expect:fixed"), "{text:?}");

    // 3. Fixed(0) + Expect: 100-continue does not emit spurious 100 Continue.
    let mut client = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
    client
        .write_all(
            format!(
                "GET http://{origin_addr}/zero-expect HTTP/1.1\r\n\
                 Host: {origin_addr}\r\n\
                 Expect: 100-continue\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8(reply).unwrap();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");

    let hits_before_errors = origin_requests.load(Ordering::Relaxed);

    // 4. Conflicting Content-Length + Transfer-Encoding -> 400 Bad Request.
    let mut client = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
    client
        .write_all(
            format!(
                "POST http://{origin_addr}/conflict HTTP/1.1\r\n\
                 Host: {origin_addr}\r\n\
                 Content-Length: 5\r\n\
                 Transfer-Encoding: chunked\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    assert!(
        reply.starts_with(b"HTTP/1.1 400 Bad Request"),
        "{}",
        String::from_utf8_lossy(&reply)
    );

    // 5. Unsupported Expect -> 417 Expectation Failed.
    let mut client = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
    client
        .write_all(
            format!(
                "POST http://{origin_addr}/bad-expect HTTP/1.1\r\n\
                 Host: {origin_addr}\r\n\
                 Content-Length: 5\r\n\
                 Expect: 200-magic\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    assert!(
        reply.starts_with(b"HTTP/1.1 417 Expectation Failed"),
        "{}",
        String::from_utf8_lossy(&reply)
    );

    // 6. REJECT rule -> 403 Forbidden for HttpForward.
    let mut client = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
    client
        .write_all(
            format!(
                "GET http://blocked.test:{}/forbidden HTTP/1.1\r\nHost: blocked.test\r\n\r\n",
                origin_addr.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    assert!(
        reply.starts_with(b"HTTP/1.1 403 Forbidden"),
        "{}",
        String::from_utf8_lossy(&reply)
    );

    assert_eq!(
        origin_requests.load(Ordering::Relaxed),
        hits_before_errors,
        "400/417/403 must not dial origin"
    );
    assert!(
        wait_until(Duration::from_secs(2), || {
            let s = running.kernel().stats();
            s.active == 0 && s.rejected == 1
        })
        .await
    );
}

#[tokio::test]
async fn http_forward_supports_slow_ttfb_and_cancels_on_early_client_disconnect() {
    // 1. Slow TTFB (exceeds half_close_timeout) must still succeed while client stays open.
    let slow_origin = loopback_listener();
    let slow_addr = slow_origin.local_addr().unwrap();
    let (slow_running, _) = Running::start(
        &direct_config(),
        Limits {
            half_close_timeout: Duration::from_millis(200),
            ..standard_limits()
        },
    );
    let server = tokio::spawn(async move {
        let (mut upstream, _) = slow_origin.accept().await.unwrap();
        assert!(read_http_head(&mut upstream).await.starts_with("GET /slow HTTP/1.1\r\n"));
        // Wait longer than half_close_timeout before writing the first response byte,
        // and verify no premature TCP FIN arrives.
        let mut probe = [0u8; 1];
        assert!(
            tokio::time::timeout(Duration::from_millis(450), upstream.read(&mut probe))
                .await
                .is_err(),
            "origin must not receive premature FIN during slow TTFB"
        );
        upstream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow")
            .await
            .unwrap();
        upstream.shutdown().await.unwrap();
    });
    let mut client = tokio::net::TcpStream::connect(slow_running.proxy)
        .await
        .unwrap();
    client
        .write_all(format!("GET http://{slow_addr}/slow HTTP/1.1\r\nHost: {slow_addr}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    server.await.unwrap();
    assert!(reply.ends_with(b"\r\n\r\nslow"), "{}", String::from_utf8_lossy(&reply));
    assert!(
        wait_until(Duration::from_secs(2), || {
            let s = slow_running.kernel().stats();
            s.active == 0 && s.completed == 1
        })
        .await
    );

    // 2. Early client disconnect (both normal close FIN and RST) promptly cancels
    //    a hung upstream even when half_close_timeout is long.
    let hung_origin = loopback_listener();
    let hung_addr = hung_origin.local_addr().unwrap();
    let (running, _) = Running::start(
        &direct_config(),
        Limits {
            half_close_timeout: Duration::from_secs(10),
            ..standard_limits()
        },
    );

    for reset in [false, true] {
        let mut client = tokio::net::TcpStream::connect(running.proxy).await.unwrap();
        client
            .write_all(format!("GET http://{hung_addr}/hang HTTP/1.1\r\nHost: {hung_addr}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let (mut upstream, _) = tokio::time::timeout(Duration::from_secs(2), hung_origin.accept())
            .await
            .unwrap()
            .unwrap();
        assert!(read_http_head(&mut upstream).await.starts_with("GET /hang HTTP/1.1\r\n"));
        assert!(wait_until(Duration::from_secs(1), || running.kernel().stats().active == 1).await);

        let started = Instant::now();
        if reset {
            socket2::SockRef::from(&client)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
        }
        drop(client);

        let mut eof = [0u8; 1];
        let upstream_closed = tokio::time::timeout(Duration::from_secs(2), upstream.read(&mut eof))
            .await
            .expect("upstream must be cancelled promptly on client disconnect");
        assert!(
            matches!(upstream_closed, Ok(0) | Err(_)),
            "expected upstream close/reset, got {upstream_closed:?}"
        );
        assert!(
            wait_until(Duration::from_secs(2), || running.kernel().stats().active == 0).await,
            "session must be reclaimed after client disconnect (reset={reset})"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "disconnect cleanup took {:?}, must not wait for 10s half_close_timeout",
            started.elapsed()
        );
    }
}
