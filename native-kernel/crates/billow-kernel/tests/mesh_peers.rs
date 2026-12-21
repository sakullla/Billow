//! T19 mesh adapters against controlled locked-source peers.
//!
//! The peers live in `tool/kernel-compat/peers/{zerotier,tailscale}-peer`
//! and are built by `tool/kernel-compat/family-peers.sh`. Every case is
//! `#[ignore]`d and prints SKIP without its environment variable, so the
//! default `cargo test` stays hermetic.

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use billow_kernel::outbound::tailscale::{
    derp, DerpClient, TailscaleControl, TailscaleError,
};
use billow_kernel::outbound::easytier::{
    EasytierError, EasytierSecureOptions, EasytierSession, PacketType,
};
use billow_kernel::outbound::tls::ClientTls;
use billow_kernel::outbound::zerotier::{self, Identity, ZerotierError};
use tokio::net::{TcpStream, UdpSocket};

struct Peer {
    child: Child,
    port: u16,
    token: String,
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start(bin: &str, args: &[&str]) -> Peer {
    let mut child = Command::new(bin)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn peer");
    let stdout = child.stdout.take().expect("peer stdout");
    let mut line = String::new();
    BufReader::new(stdout)
        .read_line(&mut line)
        .expect("read READY line");
    let fields: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(fields.first().copied(), Some("READY"), "{line}");
    let port = fields
        .get(1)
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("peer port: {line}"));
    let token = fields.get(2).map(|s| s.to_string()).unwrap_or_default();
    Peer { child, port, token }
}

fn env_bin(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

fn skip(case: &str, name: &str) {
    eprintln!("SKIP {case}: {name} is not set");
}

#[tokio::test]
#[ignore]
async fn zerotier_hello_success_and_failure() {
    let Some(bin) = env_bin("KC_ZEROTIER_PEER_BIN") else {
        return skip("zerotier", "KC_ZEROTIER_PEER_BIN");
    };
    let peer = start(&bin, &["-mode", "ok"]);
    let peer_identity = Identity::parse(&peer.token).expect("peer identity");
    let local = Identity::generate();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address: SocketAddr = format!("127.0.0.1:{}", peer.port).parse().unwrap();
    let hello = zerotier::handshake(
        &socket,
        &local,
        &peer_identity,
        address,
        (1, 2),
        false,
        Duration::from_secs(5),
    )
    .await
    .expect("HELLO/OK");
    assert_eq!(hello.address, peer_identity.address());
    assert_eq!(hello.protocol_version, zerotier::PROTOCOL_VERSION);

    // A peer that arms the OK with a different key must fail authentication.
    let bad = start(&bin, &["-mode", "wrong-key"]);
    let bad_identity = Identity::parse(&bad.token).expect("bad peer identity");
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address: SocketAddr = format!("127.0.0.1:{}", bad.port).parse().unwrap();
    let error = zerotier::handshake(
        &socket,
        &local,
        &bad_identity,
        address,
        (1, 2),
        false,
        Duration::from_secs(3),
    )
    .await
    .expect_err("wrong key must fail");
    assert!(
        matches!(error, ZerotierError::Authentication | ZerotierError::Timeout),
        "{error}"
    );

    // A truncated datagram is a boundary, not a silent success.
    let truncated = start(&bin, &["-mode", "truncated"]);
    let truncated_identity = Identity::parse(&truncated.token).expect("truncated identity");
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address: SocketAddr = format!("127.0.0.1:{}", truncated.port).parse().unwrap();
    let error = zerotier::handshake(
        &socket,
        &local,
        &truncated_identity,
        address,
        (1, 2),
        false,
        Duration::from_secs(2),
    )
    .await
    .expect_err("truncated reply must fail");
    assert!(matches!(error, ZerotierError::Timeout), "{error}");
}

#[tokio::test]
#[ignore]
async fn easytier_pinned_core_cleartext_handshake() {
    let Some(bin) = env_bin("KC_EASYTIER_PEER_BIN") else {
        return skip("easytier-core", "KC_EASYTIER_PEER_BIN");
    };
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let listen = format!("127.0.0.1:{port}");
    let peer = start(
        &bin,
        &[
            "-mode",
            "core",
            "-listen",
            &listen,
            "-network",
            "billow",
            "-secret",
            "s3cret",
        ],
    );
    assert_eq!(peer.port, port);
    let address: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let mut session = None;
    for _ in 0..40 {
        match EasytierSession::connect(address, "billow", "s3cret", Duration::from_secs(2)).await {
            Ok(value) => {
                session = Some(value);
                break;
            }
            Err(error) => {
                if !matches!(error, EasytierError::Io(_) | EasytierError::Timeout) {
                    panic!("cleartext handshake failed: {error}");
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    }
    let mut session = session.expect("pinned core did not accept the cleartext handshake");
    session
        .ping(11, Duration::from_secs(3))
        .await
        .expect("pong");

    // Wrong secret and wrong network are named authentication failures.
    // The pinned core may either name the mismatch or reset the connection;
    // both mean no session was established.
    assert!(
        EasytierSession::connect(address, "billow", "wrong", Duration::from_secs(3))
            .await
            .is_err()
    );
    assert!(
        EasytierSession::connect(address, "other", "s3cret", Duration::from_secs(3))
            .await
            .is_err()
    );
}

#[tokio::test]
#[ignore]
async fn easytier_pinned_core_secure_datagram() {
    let Some(bin) = env_bin("KC_EASYTIER_PEER_BIN") else {
        return skip("easytier-secure", "KC_EASYTIER_PEER_BIN");
    };
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let listen = format!("127.0.0.1:{port}");
    let log_path = std::env::temp_dir().join(format!("billow-t20-secure-{port}.log"));
    let log_arg = log_path.to_string_lossy().to_string();
    let peer = start(
        &bin,
        &[
            "-listen",
            &listen,
            "-network",
            "billow",
            "-secret",
            "s3cret",
            "-secure",
            "-encrypt",
            "-log",
            &log_arg,
        ],
    );
    assert_eq!(peer.port, port);
    let address: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let private = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng).to_bytes();
    let options = EasytierSecureOptions {
        private_key: private,
        algorithm: "aes-gcm".to_string(),
        encrypt_data: true,
    };
    let mut session = None;
    for _ in 0..40 {
        match EasytierSession::connect_secure(
            address,
            "billow",
            "s3cret",
            EasytierSecureOptions {
                private_key: private,
                algorithm: "aes-gcm".to_string(),
                encrypt_data: true,
            },
            Duration::from_secs(2),
        )
        .await
        {
            Ok(value) => {
                session = Some(value);
                break;
            }
            Err(error) => {
                if !matches!(error, EasytierError::Io(_) | EasytierError::Timeout) {
                    panic!("secure handshake failed: {error}");
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    }
    let mut session = session.expect("pinned core did not accept the secure handshake");
    session
        .ping(22, Duration::from_secs(3))
        .await
        .expect("pong after secure handshake");

    // Encrypted data frames must be accepted without decrypt failures. The
    // payload is an IPv4 header-shaped buffer; the core may drop it at the
    // route/TUN boundary, but a bad key/tail would log a decrypt failure or
    // invalidate the session.
    let mut packet = vec![0u8; 40];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&40u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[10, 144, 0, 1]);
    packet[16..20].copy_from_slice(&[10, 144, 0, 2]);
    for _ in 0..12 {
        session
            .send_data(PacketType::Data as u8, &packet)
            .await
            .expect("encrypted data");
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    session
        .ping(23, Duration::from_secs(3))
        .await
        .expect("session survives encrypted data");
    let log = std::fs::read_to_string(&log_path).unwrap_or_default();
    assert!(
        !log.contains("secure datagram decrypt failed")
            && !log.contains("decryption failed")
            && !log.contains("secure decrypt failed"),
        "peer reported a decrypt failure: {log}"
    );

    // Wrong secret cannot complete the secure handshake.
    let error = EasytierSession::connect_secure(
        address,
        "billow",
        "wrong",
        EasytierSecureOptions {
            private_key: private,
            algorithm: "aes-gcm".to_string(),
            encrypt_data: true,
        },
        Duration::from_secs(3),
    )
    .await;
    assert!(
        matches!(
            error,
            Err(EasytierError::SecretDigest)
                | Err(EasytierError::NetworkName)
                | Err(EasytierError::Timeout)
                | Err(EasytierError::Io(_))
                | Err(EasytierError::Noise(_))
                | Err(EasytierError::Frame(_))
        ),
        "{error:?}"
    );
    let _ = std::fs::remove_file(log_path);
    let _ = options;
}

#[tokio::test]
#[ignore]
async fn tailscale_control_noise_and_http2() {
    let Some(bin) = env_bin("KC_TAILSCALE_PEER_BIN") else {
        return skip("tailscale-control", "KC_TAILSCALE_PEER_BIN");
    };
    let peer = start(&bin, &["-mode", "control"]);
    let control_public: [u8; 32] = hex::decode(&peer.token)
        .expect("hex key")
        .try_into()
        .expect("32-byte key");
    let machine = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
    let machine_private = machine.to_bytes();
    let tls = ClientTls::new(&[]);
    let control = TailscaleControl::connect(
        &format!("http://127.0.0.1:{}", peer.port),
        machine_private,
        control_public,
        39,
        Duration::from_secs(5),
        &tls,
    )
    .await
    .expect("control handshake");
    let (status, body) = control
        .post_json("/machine/map", "{\"Version\":39}", Duration::from_secs(5))
        .await
        .expect("map request");
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&body).contains("\"Node\""));

    // A different control key cannot complete the Noise handshake.
    let mut wrong = control_public;
    wrong[0] ^= 1;
    let error = match TailscaleControl::connect(
        &format!("http://127.0.0.1:{}", peer.port),
        machine_private,
        wrong,
        39,
        Duration::from_secs(3),
        &tls,
    )
    .await
    {
        Ok(_) => panic!("wrong control key must fail"),
        Err(error) => error,
    };
    assert!(
        matches!(
            error,
            TailscaleError::Authentication | TailscaleError::Io(_) | TailscaleError::Handshake(_)
                | TailscaleError::Timeout
        ),
        "{error}"
    );
}

#[tokio::test]
#[ignore]
async fn tailscale_derp_greeting_and_ping() {
    let Some(bin) = env_bin("KC_TAILSCALE_PEER_BIN") else {
        return skip("tailscale-derp", "KC_TAILSCALE_PEER_BIN");
    };
    let peer = start(&bin, &["-mode", "derp"]);
    let server_public: [u8; 32] = hex::decode(&peer.token)
        .expect("hex key")
        .try_into()
        .expect("32-byte key");
    let client = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
    let stream = TcpStream::connect(("127.0.0.1", peer.port)).await.unwrap();
    let mut derp_client = DerpClient::connect(
        Box::new(stream),
        client.to_bytes(),
        Some(server_public),
        Duration::from_secs(5),
    )
    .await
    .expect("DERP greeting");
    assert_eq!(derp_client.server_public, server_public);
    let pong = derp_client
        .ping([1, 2, 3, 4, 5, 6, 7, 8], Duration::from_secs(5))
        .await
        .expect("pong");
    assert_eq!(pong, [1, 2, 3, 4, 5, 6, 7, 8]);
    derp_client
        .send_packet([9u8; 32], b"packet")
        .await
        .expect("send packet");
    let (kind, body) = derp_client
        .read_frame(Duration::from_secs(5))
        .await
        .expect("recv frame");
    assert_eq!(kind, derp::FRAME_RECV_PACKET);
    assert_eq!(body, b"packet");

    // A pinned server key mismatch is an authentication failure.
    let stream = TcpStream::connect(("127.0.0.1", peer.port)).await.unwrap();
    let mut wrong = server_public;
    wrong[0] ^= 1;
    let error = match DerpClient::connect(
        Box::new(stream),
        client.to_bytes(),
        Some(wrong),
        Duration::from_secs(3),
    )
    .await
    {
        Ok(_) => panic!("wrong DERP key must fail"),
        Err(error) => error,
    };
    assert!(matches!(error, TailscaleError::DerpAuthentication), "{error}");
}

#[tokio::test]
#[ignore]
async fn tailscale_device_registers_once_and_relays_tcp_and_udp() {
    tailnet_echo("tailnet").await;
}

#[tokio::test]
#[ignore]
async fn tailscale_verified_disco_uses_lan_when_derp_only_carries_handshakes() {
    tailnet_echo("tailnet-direct").await;
}

#[tokio::test]
#[ignore]
async fn tailscale_wrong_disco_transaction_keeps_tcp_and_udp_on_derp() {
    tailnet_echo("tailnet-wrong-pong").await;
}

async fn tailnet_echo(mode: &str) {
    use billow_kernel::{
        config::load_config,
        outbound::{dial, tailscale::TailscaleUdp, Target},
        proxies::Protocol,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Some(bin) = env_bin("KC_TAILSCALE_PEER_BIN") else {
        return skip("tailnet", "KC_TAILSCALE_PEER_BIN");
    };
    if env_bin("KC_WIREGUARD_PEER_BIN").is_none() {
        return skip("tailnet", "KC_WIREGUARD_PEER_BIN");
    }
    let mut peer = start(&bin, &["-mode", mode]);
    let yaml = format!("mixed-port: 1\nproxies:\n  - {{name: ts, type: tailscale, control-url: http://127.0.0.1:{}, auth-key: tskey-test, ephemeral: true, udp: true}}\nrules: ['MATCH,ts']\n",peer.port);
    let config = load_config(&yaml, "test.yaml").unwrap().config;
    let proxy = &config.proxies[0];
    let tls = ClientTls::new(&[]);
    let limit = Duration::from_secs(5);
    let mut target = Target {
        host: "Echo".into(),
        port: 8080,
    };
    let wrong = load_config(&yaml.replace("tskey-test", "tskey-invalid"), "denied.yaml").unwrap();
    let Err(denied) = dial(&wrong.config.proxies[0], &target, limit, &tls).await else {
        panic!("invalid key accepted")
    };
    assert!(denied.to_string().contains("registration denied"));
    assert!(!denied.to_string().contains("tskey-invalid"));
    let mut tcp = dial(proxy, &target, limit, &tls).await.unwrap().stream;
    let payload = b"Billow Rust tailnet";
    tcp.write_all(payload).await.unwrap();
    let mut buf = [0; 128];
    tokio::time::timeout(limit, tcp.read_exact(&mut buf[..payload.len()]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..payload.len()], payload);
    let Protocol::Tailscale(p) = &proxy.protocol else {
        panic!()
    };
    let mut udp = TailscaleUdp::connect(p, &[proxy], &tls, limit)
        .await
        .unwrap();
    target.host = "echo.net.ts.net.".into();
    udp.send(&target, payload).await.unwrap();
    let (from, n) = tokio::time::timeout(limit, udp.recv(&mut buf))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(from.host, target.host);
    assert_eq!(&buf[..n], payload);
    for host in ["unknown.ts.net", "1.1.1.1", "127.0.0.1"] {
        target.host = host.into();
        assert!(udp.send(&target, payload).await.is_err());
    }
    peer.child.kill().unwrap();
    tokio::time::timeout(limit, async {
        target.host = "echo".into();
        while udp.send(&target, payload).await.is_ok() {
            tokio::task::yield_now().await
        }
    })
    .await
    .unwrap();
}

#[allow(dead_code)]
mod common;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn tailscale_kernel_dns_socks_and_persistent_identity() {
    tailnet_kernel(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn tailscale_browser_authorization_and_restart() {
    tailnet_kernel(true).await;
}

async fn controller(port: u16, path: &str, headers: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!("{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nX-Billow-Action: tailscale-login\r\n{headers}Content-Length: 0\r\n\r\n");
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    tokio::time::timeout(Duration::from_secs(12), socket.read_to_string(&mut response))
        .await.unwrap().unwrap();
    response
}

async fn tailnet_kernel(browser: bool) {
    use billow_kernel::{Kernel, Limits};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Some(bin) = env_bin("KC_TAILSCALE_PEER_BIN") else {
        return skip("tailnet", "KC_TAILSCALE_PEER_BIN");
    };
    if env_bin("KC_WIREGUARD_PEER_BIN").is_none() {
        return skip("tailnet", "KC_WIREGUARD_PEER_BIN");
    }
    let peer = start(&bin, &["-mode", "tailnet"]);
    let dir = std::env::temp_dir().join(format!("billow-ts-test-{}", rand::random::<u64>()));
    std::fs::create_dir(&dir).unwrap();
    let limit = Duration::from_secs(5);
    // The mock accepts the registration key only once. A restart must
    // authenticate with the saved node identity, without resending auth-key.
    for attempt in 0..2 {
        let api = common::free_port();
        let auth = if browser { "" } else { "tskey-test" };
        let yaml=format!("mixed-port: {}\nexternal-controller: 127.0.0.1:{api}\nsecret: test\nproxies:\n  - {{name: office, type: tailscale, control-url: http://127.0.0.1:{}, auth-key: \"{auth}\", udp: true}}\ndns:\n  enable: true\n  nameserver: ['tailscale://office']\nrules: ['MATCH,office']\n",common::free_port(),peer.port);
        let (mut kernel, _) =
            Kernel::start_from_yaml(&yaml, Some(dir.clone()), Limits::default()).unwrap();
        if browser && attempt == 0 {
            let start = "POST /proxies/office/tailscale/login";
            let check = "POST /proxies/office/tailscale/login?check=1";
            let token = "Authorization: Bearer test\r\n";
            assert!(controller(api, start, "").await.starts_with("HTTP/1.1 401"));
            assert!(controller(api, start, &format!("{token}Origin: https://example.org\r\n")).await.starts_with("HTTP/1.1 403"));
            for action in [start, start, check] {
                let response = controller(api, action, token).await;
                assert!(response.contains("test-login-token"), "{response}");
                assert!(response.contains("Cache-Control: no-store"));
            }
            assert!(!controller(api, "GET /proxies", token).await.contains("test-login-token"));
            assert_eq!(std::fs::read_dir(dir.join("tailscale")).unwrap().count(), 0);
            assert!(common::socks5_connect(kernel.listen_addr(), "echo", 80).await.is_err());
            let response = controller(api, check, token).await;
            assert!(response.contains("authorized"), "{response}");
            assert!(!response.contains("test-login-token"));
        }
        let dns = kernel.dns().unwrap();
        let ip = tokio::time::timeout(limit, dns.resolve_one("echo.net.ts.net"))
            .await
            .unwrap();
        assert_eq!(ip, Some("100.64.0.1".parse().unwrap()));
        let mut tcp = tokio::time::timeout(
            limit,
            common::socks5_connect(kernel.listen_addr(), "echo", 80),
        )
        .await
        .unwrap()
        .unwrap();
        tcp.write_all(b"hello").await.unwrap();
        let mut buf = [0; 5];
        tokio::time::timeout(limit, tcp.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"hello");
        drop(tcp);
        if attempt == 0 {
            let response = controller(api, "POST /network/changed", "Authorization: Bearer test\r\n").await;
            assert!(response.starts_with("HTTP/1.1 204"));
            // A stale stream would still expose only the first map.
            let renewed = tokio::time::timeout(limit, dns.resolve_one("map2.net.ts.net")).await.unwrap();
            assert_eq!(renewed, ip);
        }
        let mut control = TcpStream::connect(kernel.listen_addr()).await.unwrap();
        control.write_all(&[5, 1, 0]).await.unwrap();
        let mut selection = [0; 2];
        control.read_exact(&mut selection).await.unwrap();
        assert_eq!(selection, [5, 0]);
        control
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut response = [0; 10];
        control.read_exact(&mut response).await.unwrap();
        assert_eq!(&response[..4], &[5, 0, 0, 1]);
        let relay = SocketAddr::from((
            [127, 0, 0, 1],
            u16::from_be_bytes([response[8], response[9]]),
        ));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let request = b"\x00\x00\x00\x03\x04echo\x1f\x90test";
        udp.send_to(request, relay).await.unwrap();
        let mut reply = [0; 256];
        let n = tokio::time::timeout(limit, udp.recv(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply[..n], request);
        drop(control);
        drop(dns);
        kernel.stop().unwrap();
    }
    let files = std::fs::read_dir(dir.join("tailscale"))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(files.len(), 1);
    let saved = std::fs::read(files[0].path()).unwrap();
    assert_eq!(saved.len(), 64);
    assert!(!saved.windows(10).any(|s| s == b"tskey-test"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            files[0].metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

async fn controller_req(port: u16, request_line: &str, headers: &str, body: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!(
        "{request_line} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    tokio::time::timeout(Duration::from_secs(12), socket.read_to_string(&mut response))
        .await
        .unwrap()
        .unwrap();
    response
}

fn response_json(raw: &str) -> serde_json::Value {
    let (_, body) = raw
        .split_once("\r\n\r\n")
        .expect("valid HTTP response with body");
    serde_json::from_str(body).unwrap_or_else(|e| panic!("invalid JSON body {body:?}: {e}"))
}

fn identity_file_path(
    base: &std::path::Path,
    state_dir: &str,
    name: &str,
    control_url: &str,
    auth_key: &str,
) -> std::path::PathBuf {
    let mut digest = blake3::Hasher::new();
    for s in [name, control_url, auth_key] {
        digest.update(s.as_bytes()).update(&[0]);
    }
    base.join(state_dir)
        .join(format!("billow-{}.key", digest.finalize().to_hex()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tailscale_controller_status_ping_logout_auth_and_isolation() {
    use billow_kernel::{Kernel, Limits};
    use tokio::net::TcpListener;

    // Stalling control listener so we can verify status is non-blocking while login I/O is pending.
    let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_port = stall_listener.local_addr().unwrap().port();
    let _stall_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = stall_listener.accept().await {
            held.push(stream);
        }
    });

    let dir = std::env::temp_dir().join(format!("billow-ts-ctrl-{}", rand::random::<u64>()));
    std::fs::create_dir_all(dir.join("tailscale")).unwrap();
    let control_url = format!("http://127.0.0.1:{stall_port}");
    let office_key_path = identity_file_path(&dir, "tailscale", "office", &control_url, "");
    let backup_key_path =
        identity_file_path(&dir, "tailscale", "backup", &control_url, "tskey-secret-xyz");
    std::fs::write(&office_key_path, [0x11u8; 64]).unwrap();
    std::fs::write(&backup_key_path, [0x22u8; 64]).unwrap();

    let api = common::free_port();
    let yaml = format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:{api}\nsecret: test\nproxies:\n  - {{name: office, type: tailscale, hostname: office-box, control-url: {control_url}}}\n  - {{name: backup, type: tailscale, control-url: {control_url}, auth-key: tskey-secret-xyz}}\n  - {{name: plain, type: socks5, server: 127.0.0.1, port: 1080}}\nrules: ['MATCH,office']\n",
        common::free_port()
    );
    let (mut kernel, _) =
        Kernel::start_from_yaml(&yaml, Some(dir.clone()), Limits::default()).unwrap();

    let auth = "Authorization: Bearer test\r\n";

    // Auth, Origin, and X-Billow-Action guards across status/ping/logout.
    for (req_line, action, body) in [
        ("GET /proxies/office/tailscale/status", "tailscale-status", ""),
        (
            "POST /proxies/office/tailscale/ping",
            "tailscale-ping",
            r#"{"target":"echo"}"#,
        ),
        ("POST /proxies/office/tailscale/logout", "tailscale-logout", ""),
    ] {
        // Missing bearer -> 401
        let r = controller_req(
            api,
            req_line,
            &format!("X-Billow-Action: {action}\r\n"),
            body,
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 401"), "{req_line}: {r}");

        // Origin header -> 403 + no-store
        let r = controller_req(
            api,
            req_line,
            &format!("{auth}X-Billow-Action: {action}\r\nOrigin: https://evil.test\r\n"),
            body,
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 403"), "{req_line}: {r}");
        assert!(r.contains("Cache-Control: no-store"), "{r}");

        // Missing or wrong X-Billow-Action -> 403
        let r = controller_req(api, req_line, auth, body).await;
        assert!(r.starts_with("HTTP/1.1 403"), "{req_line}: {r}");
        let r = controller_req(
            api,
            req_line,
            &format!("{auth}X-Billow-Action: tailscale-login\r\n"),
            body,
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 403"), "{req_line}: {r}");
    }

    // 404 on unknown or non-tailscale proxy.
    let r = controller_req(
        api,
        "GET /proxies/plain/tailscale/status",
        &format!("{auth}X-Billow-Action: tailscale-status\r\n"),
        "",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 404"), "{r}");

    // 400 on invalid ping body.
    let r = controller_req(
        api,
        "POST /proxies/office/tailscale/ping",
        &format!("{auth}X-Billow-Action: tailscale-ping\r\n"),
        r#"{"target":"   "}"#,
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 400"), "{r}");
    assert!(r.contains("Cache-Control: no-store"), "{r}");

    // Start a slow login request in the background, then verify status returns immediately without blocking.
    let login_headers = format!("{auth}X-Billow-Action: tailscale-login\r\n");
    let slow_login = tokio::spawn(async move {
        controller_req(
            api,
            "POST /proxies/office/tailscale/login",
            &login_headers,
            "",
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    let t0 = std::time::Instant::now();
    let status_resp = controller_req(
        api,
        "GET /proxies/office/tailscale/status",
        &format!("{auth}X-Billow-Action: tailscale-status\r\n"),
        "",
    )
    .await;
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "status blocked on login lock: {:?}",
        t0.elapsed()
    );
    assert!(status_resp.starts_with("HTTP/1.1 200"), "{status_resp}");
    assert!(status_resp.contains("Cache-Control: no-store"), "{status_resp}");
    assert!(!status_resp.contains("tskey-secret-xyz"), "{status_resp}");
    let status_json = response_json(&status_resp);
    assert_eq!(status_json["phase"], "authorized");
    assert_eq!(status_json["self_node"]["hostname"], "office-box");
    assert_eq!(status_json["self_node"]["via_dialer_proxy"], false);

    // Ensure backup status never leaks auth-key either.
    let backup_status = controller_req(
        api,
        "GET /proxies/backup/tailscale/status",
        &format!("{auth}X-Billow-Action: tailscale-status\r\n"),
        "",
    )
    .await;
    assert!(backup_status.starts_with("HTTP/1.1 200"), "{backup_status}");
    assert!(!backup_status.contains("tskey-secret-xyz"), "{backup_status}");

    slow_login.abort();

    // Logout removes ONLY office's key file and leaves backup's key file untouched.
    let logout_resp = controller_req(
        api,
        "POST /proxies/office/tailscale/logout",
        &format!("{auth}X-Billow-Action: tailscale-logout\r\n"),
        "",
    )
    .await;
    assert!(logout_resp.starts_with("HTTP/1.1 200"), "{logout_resp}");
    assert!(logout_resp.contains("Cache-Control: no-store"), "{logout_resp}");
    assert_eq!(response_json(&logout_resp)["status"], "logged_out");
    assert!(!office_key_path.exists(), "office key file must be removed");
    assert!(backup_key_path.exists(), "sibling backup key file must remain");

    let after_logout = response_json(
        &controller_req(
            api,
            "GET /proxies/office/tailscale/status",
            &format!("{auth}X-Billow-Action: tailscale-status\r\n"),
            "",
        )
        .await,
    );
    assert_eq!(after_logout["phase"], "unregistered");

    kernel.stop().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tailscale_dialer_proxy_fails_closed_when_hop_unavailable() {
    use billow_kernel::{Kernel, Limits};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::net::TcpListener;

    // Live control-url listener that counts any direct TCP hit (must stay 0!).
    let direct_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_port = direct_listener.local_addr().unwrap().port();
    let direct_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = direct_hits.clone();
    let _accept_task = tokio::spawn(async move {
        while let Ok((_stream, _)) = direct_listener.accept().await {
            hits_clone.fetch_add(1, Ordering::SeqCst);
        }
    });

    // Closed port for the dialer-proxy hop.
    let dead_port = common::free_port();
    let api = common::free_port();
    let yaml = format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:{api}\nsecret: test\nproxies:\n  - {{name: dead, type: socks5, server: 127.0.0.1, port: {dead_port}}}\n  - {{name: ts, type: tailscale, control-url: http://127.0.0.1:{direct_port}, auth-key: tskey-test, ephemeral: true, udp: true, dialer-proxy: dead}}\ndns:\n  enable: true\n  nameserver: ['tailscale://ts']\nrules: ['MATCH,ts']\n",
        common::free_port()
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, Limits::default()).unwrap();

    // TCP dial via SOCKS5 must fail cleanly.
    assert!(common::socks5_connect(kernel.listen_addr(), "echo", 80).await.is_err());

    // DNS lookup via tailscale://ts must fail cleanly.
    let dns = kernel.dns().unwrap();
    assert_eq!(dns.resolve_one("echo.net.ts.net").await, None);
    drop(dns);

    // Controller login must fail with 502 and ping must return ok: false.
    let auth = "Authorization: Bearer test\r\n";
    let login_resp = controller_req(
        api,
        "POST /proxies/ts/tailscale/login",
        &format!("{auth}X-Billow-Action: tailscale-login\r\n"),
        "",
    )
    .await;
    assert!(login_resp.starts_with("HTTP/1.1 502"), "{login_resp}");

    let ping_resp = controller_req(
        api,
        "POST /proxies/ts/tailscale/ping",
        &format!("{auth}X-Billow-Action: tailscale-ping\r\n"),
        r#"{"target":"echo"}"#,
    )
    .await;
    assert!(ping_resp.starts_with("HTTP/1.1 200"), "{ping_resp}");
    assert_eq!(response_json(&ping_resp)["ok"], false);

    // Zero direct connections bypassed the dead dialer-proxy!
    assert_eq!(
        direct_hits.load(Ordering::SeqCst),
        0,
        "Tailscale must never bypass dialer-proxy to connect directly"
    );

    kernel.stop().unwrap();
}

/// Minimal SOCKS5 TCP relay for testing Tailscale `dialer-proxy` forwarding & shutdown.
struct CountingSocks5 {
    port: u16,
    connections: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    active: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    shutdown: tokio::sync::watch::Sender<bool>,
}

impl CountingSocks5 {
    async fn start() -> Self {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        struct ActiveGuard(Arc<AtomicUsize>);
        impl Drop for ActiveGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let (shutdown, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let counter = connections.clone();
        let active_counter = active.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((mut client, _)) = accepted else { break };
                        let counter = counter.clone();
                        let active_counter = active_counter.clone();
                        let mut stop = shutdown_rx.clone();
                        tokio::spawn(async move {
                            let mut hdr = [0u8; 2];
                            if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 5 {
                                return;
                            }
                            let mut methods = vec![0u8; hdr[1] as usize];
                            if client.read_exact(&mut methods).await.is_err() {
                                return;
                            }
                            if client.write_all(&[5, 0]).await.is_err() {
                                return;
                            }
                            let mut req = [0u8; 4];
                            if client.read_exact(&mut req).await.is_err() || req[1] != 1 {
                                return;
                            }
                            let host = match req[3] {
                                1 => {
                                    let mut ip = [0u8; 4];
                                    if client.read_exact(&mut ip).await.is_err() { return; }
                                    std::net::Ipv4Addr::from(ip).to_string()
                                }
                                3 => {
                                    let mut len = [0u8; 1];
                                    if client.read_exact(&mut len).await.is_err() { return; }
                                    let mut name = vec![0u8; len[0] as usize];
                                    if client.read_exact(&mut name).await.is_err() { return; }
                                    String::from_utf8_lossy(&name).to_string()
                                }
                                4 => {
                                    let mut ip = [0u8; 16];
                                    if client.read_exact(&mut ip).await.is_err() { return; }
                                    std::net::Ipv6Addr::from(ip).to_string()
                                }
                                _ => return,
                            };
                            let mut port_bytes = [0u8; 2];
                            if client.read_exact(&mut port_bytes).await.is_err() {
                                return;
                            }
                            let dst_port = u16::from_be_bytes(port_bytes);
                            let Ok(mut upstream) = TcpStream::connect((host.as_str(), dst_port)).await else {
                                let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                                return;
                            };
                            counter.fetch_add(1, Ordering::SeqCst);
                            active_counter.fetch_add(1, Ordering::SeqCst);
                            let _active_guard = ActiveGuard(active_counter);
                            if client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.is_err() {
                                return;
                            }
                            tokio::select! {
                                _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
                                _ = stop.changed() => {}
                            }
                        });
                    }
                }
            }
        });
        Self {
            port,
            connections,
            active,
            shutdown,
        }
    }

    fn count(&self) -> usize {
        self.connections.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn active(&self) -> usize {
        self.active.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn stop(&self) {
        let _ = self.shutdown.send(true);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn tailscale_dialer_proxy_routes_control_derp_dns_tcp_and_udp_and_fails_when_closed() {
    use billow_kernel::{Kernel, Limits};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let Some(bin) = env_bin("KC_TAILSCALE_PEER_BIN") else {
        return skip("tailnet-dialer", "KC_TAILSCALE_PEER_BIN");
    };
    if env_bin("KC_WIREGUARD_PEER_BIN").is_none() {
        return skip("tailnet-dialer", "KC_WIREGUARD_PEER_BIN");
    }

    // Use tailnet-p2p-blocked or tailnet-p2p: since dialer-proxy is enabled, Tailscale MUST
    // route control + DERP strictly through the SOCKS5 hop and never open direct UDP P2P!
    let _peer = start(&bin, &["-mode", "tailnet-p2p-blocked"]);
    let socks = CountingSocks5::start().await;
    let api = common::free_port();
    let limit = Duration::from_secs(8);
    let yaml = format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:{api}\nsecret: test\nproxies:\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {}}}\n  - {{name: office, type: tailscale, control-url: http://127.0.0.1:{}, auth-key: tskey-test, ephemeral: true, udp: true, dialer-proxy: hop}}\ndns:\n  enable: true\n  nameserver: ['tailscale://office']\nrules: ['MATCH,office']\n",
        common::free_port(),
        socks.port,
        _peer.port,
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, Limits::default()).unwrap();
    let auth = "Authorization: Bearer test\r\n";

    // DNS, TCP, and UDP must all succeed through the SOCKS5 hop.
    let dns = kernel.dns().unwrap();
    let ip = tokio::time::timeout(limit, dns.resolve_one("echo.net.ts.net"))
        .await
        .unwrap();
    assert_eq!(ip, Some("100.64.0.1".parse().unwrap()));

    let mut tcp = tokio::time::timeout(
        limit,
        common::socks5_connect(kernel.listen_addr(), "echo", 80),
    )
    .await
    .unwrap()
    .unwrap();
    tcp.write_all(b"via-hop").await.unwrap();
    let mut buf = [0; 7];
    tokio::time::timeout(limit, tcp.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"via-hop");
    drop(tcp);

    // UDP echo through SOCKS5 UDP ASSOCIATE -> Tailscale -> DERP via dialer-proxy.
    let mut ctrl = TcpStream::connect(kernel.listen_addr()).await.unwrap();
    ctrl.write_all(&[5, 1, 0]).await.unwrap();
    let mut sel = [0; 2];
    ctrl.read_exact(&mut sel).await.unwrap();
    ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    let mut resp = [0; 10];
    ctrl.read_exact(&mut resp).await.unwrap();
    let relay = SocketAddr::from(([127, 0, 0, 1], u16::from_be_bytes([resp[8], resp[9]])));
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let req = b"\x00\x00\x00\x03\x04echo\x1f\x90hop-udp";
    udp.send_to(req, relay).await.unwrap();
    let mut reply = [0; 256];
    let n = tokio::time::timeout(limit, udp.recv(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply[..n], req);
    drop(ctrl);

    // At least 3 connections went through the SOCKS5 hop: /key discovery, /ts2021 control, and /derp relay.
    assert!(
        socks.count() >= 3,
        "expected >= 3 proxied connections (key + control + derp), got {}",
        socks.count()
    );

    // Status reports via_dialer_proxy: true and path: derp.
    let status = response_json(
        &controller_req(
            api,
            "GET /proxies/office/tailscale/status",
            &format!("{auth}X-Billow-Action: tailscale-status\r\n"),
            "",
        )
        .await,
    );
    assert_eq!(status["phase"], "online");
    assert_eq!(status["self_node"]["via_dialer_proxy"], true);
    assert_eq!(status["peers"][0]["path"], "derp");

    // Ping succeeds over DERP through the dialer-proxy.
    let ping = response_json(
        &controller_req(
            api,
            "POST /proxies/office/tailscale/ping",
            &format!("{auth}X-Billow-Action: tailscale-ping\r\n"),
            r#"{"target":"echo.net.ts.net"}"#,
        )
        .await,
    );
    assert_eq!(ping["ok"], true, "{ping}");
    assert_eq!(ping["path"], "derp");

    // Stop the SOCKS5 hop and notify network change -> subsequent traffic MUST fail closed.
    socks.stop();
    let changed = controller_req(api, "POST /network/changed", auth, "").await;
    assert!(changed.starts_with("HTTP/1.1 204"), "{changed}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        common::socks5_connect(kernel.listen_addr(), "echo", 80)
            .await
            .is_err(),
        "must fail closed when dialer-proxy is shut down"
    );

    drop(dns);
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn tailscale_dialer_proxy_hop_switch_terminates_old_session_and_active_udp() {
    use billow_kernel::{Kernel, Limits};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpStream, UdpSocket};

    let Some(bin) = env_bin("KC_TAILSCALE_PEER_BIN") else {
        return skip("tailnet-dialer-switch", "KC_TAILSCALE_PEER_BIN");
    };
    if env_bin("KC_WIREGUARD_PEER_BIN").is_none() {
        return skip("tailnet-dialer-switch", "KC_WIREGUARD_PEER_BIN");
    }

    let _peer = start(&bin, &["-mode", "tailnet-p2p-blocked"]);
    let hop_a = CountingSocks5::start().await;
    let hop_b = CountingSocks5::start().await;
    let api = common::free_port();
    let limit = Duration::from_secs(8);
    let yaml = format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:{api}\nsecret: test\nproxies:\n  - {{name: hop-a, type: socks5, server: 127.0.0.1, port: {}}}\n  - {{name: hop-b, type: socks5, server: 127.0.0.1, port: {}}}\n  - {{name: office, type: tailscale, control-url: http://127.0.0.1:{}, auth-key: tskey-test, ephemeral: true, udp: true, dialer-proxy: upstream}}\nproxy-groups:\n  - {{name: upstream, type: select, proxies: [hop-a, hop-b]}}\nrules: ['MATCH,office']\n",
        common::free_port(),
        hop_a.port,
        hop_b.port,
        _peer.port,
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, Limits::default()).unwrap();
    let auth = "Authorization: Bearer test\r\n";

    // Establish an active SOCKS5 UDP association over hop-a and keep `ctrl_a` open
    // so `TailscaleUdp` retains a live `Arc<Session>` to Session A.
    let mut ctrl_a = TcpStream::connect(kernel.listen_addr()).await.unwrap();
    ctrl_a.write_all(&[5, 1, 0]).await.unwrap();
    let mut sel = [0; 2];
    ctrl_a.read_exact(&mut sel).await.unwrap();
    ctrl_a.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    let mut resp = [0; 10];
    ctrl_a.read_exact(&mut resp).await.unwrap();
    let relay_a = SocketAddr::from(([127, 0, 0, 1], u16::from_be_bytes([resp[8], resp[9]])));
    let udp_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let req_a = b"\x00\x00\x00\x03\x04echo\x1f\x90hop-a-1";
    udp_a.send_to(req_a, relay_a).await.unwrap();
    let mut reply = [0; 256];
    let n = tokio::time::timeout(limit, udp_a.recv(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply[..n], req_a);
    assert!(hop_a.count() >= 3, "expected >=3 dials on hop-a, got {}", hop_a.count());
    assert!(hop_a.active() >= 2, "expected live map+DERP TCP tunnels on hop-a, got {}", hop_a.active());
    assert_eq!(hop_b.count(), 0);

    // Switch the select group from hop-a to hop-b.
    let switched = controller_req(
        api,
        "PUT /proxies/upstream",
        auth,
        r#"{"name":"hop-b"}"#,
    )
    .await;
    assert!(switched.starts_with("HTTP/1.1 204"), "{switched}");

    // New TCP connection over `office` must build a new session through hop-b and
    // cancel Session A even though `ctrl_a` is still open.
    let mut tcp = tokio::time::timeout(
        limit,
        common::socks5_connect(kernel.listen_addr(), "echo", 80),
    )
    .await
    .unwrap()
    .unwrap();
    tcp.write_all(b"via-hop-b").await.unwrap();
    let mut buf = [0; 9];
    tokio::time::timeout(limit, tcp.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"via-hop-b");
    drop(tcp);
    assert!(hop_b.count() >= 3, "expected >=3 dials on hop-b, got {}", hop_b.count());

    // Even while `ctrl_a` is still open, Session A's `/machine/map` and DERP TCP
    // connections through hop-a MUST terminate immediately once Session A is replaced.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while hop_a.active() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        hop_a.active(),
        0,
        "replaced session must close all active map/DERP connections over hop-a even while UDP association stays open"
    );

    // Stop hop-a completely; subsequent datagrams on the STILL-OPEN `udp_a`
    // association must fail over cleanly to Session B via hop-b with zero dials on hop-a.
    let hop_a_count_after_switch = hop_a.count();
    hop_a.stop();
    let next_req = b"\x00\x00\x00\x03\x04echo\x1f\x90rebound";
    udp_a.send_to(next_req, relay_a).await.unwrap();
    let n = tokio::time::timeout(limit, udp_a.recv(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply[..n], next_req);
    assert_eq!(hop_a.count(), hop_a_count_after_switch);
    drop(ctrl_a);

    // A fresh UDP association now succeeds over hop-b.
    let mut ctrl_b = TcpStream::connect(kernel.listen_addr()).await.unwrap();
    ctrl_b.write_all(&[5, 1, 0]).await.unwrap();
    ctrl_b.read_exact(&mut sel).await.unwrap();
    ctrl_b.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    ctrl_b.read_exact(&mut resp).await.unwrap();
    let relay_b = SocketAddr::from(([127, 0, 0, 1], u16::from_be_bytes([resp[8], resp[9]])));
    let udp_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let req_b = b"\x00\x00\x00\x03\x04echo\x1f\x90hop-b-1";
    udp_b.send_to(req_b, relay_b).await.unwrap();
    let n = tokio::time::timeout(limit, udp_b.recv(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply[..n], req_b);
    drop(ctrl_b);

    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn tailscale_stun_call_me_maybe_establishes_p2p_direct_and_reports_status_and_ping() {
    use billow_kernel::{Kernel, Limits};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let Some(bin) = env_bin("KC_TAILSCALE_PEER_BIN") else {
        return skip("tailnet-p2p", "KC_TAILSCALE_PEER_BIN");
    };
    if env_bin("KC_WIREGUARD_PEER_BIN").is_none() {
        return skip("tailnet-p2p", "KC_WIREGUARD_PEER_BIN");
    }

    let _peer = start(&bin, &["-mode", "tailnet-p2p"]);
    let api = common::free_port();
    let limit = Duration::from_secs(10);
    let yaml = format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:{api}\nsecret: test\nproxies:\n  - {{name: office, type: tailscale, control-url: http://127.0.0.1:{}, auth-key: tskey-test, ephemeral: true, udp: true}}\ndns:\n  enable: true\n  nameserver: ['tailscale://office']\nrules: ['MATCH,office']\n",
        common::free_port(),
        _peer.port,
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, Limits::default()).unwrap();
    let auth = "Authorization: Bearer test\r\n";

    // Connect TCP & echo: in tailnet-p2p mode, initial peer Endpoints are empty and DERP drops
    // WireGuard transport packets (type 4), so echo can ONLY succeed once STUN + CallMeMaybe +
    // Disco Ping/Pong establish the direct P2P UDP tunnel!
    let mut tcp = tokio::time::timeout(
        limit,
        common::socks5_connect(kernel.listen_addr(), "echo", 80),
    )
    .await
    .unwrap()
    .unwrap();
    tcp.write_all(b"p2p-direct-ok").await.unwrap();
    let mut buf = [0; 13];
    tokio::time::timeout(limit, tcp.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"p2p-direct-ok");
    drop(tcp);

    // Status reports DERP region metadata + P2P direct path + routes + exit node capability.
    let status = response_json(
        &controller_req(
            api,
            "GET /proxies/office/tailscale/status",
            &format!("{auth}X-Billow-Action: tailscale-status\r\n"),
            "",
        )
        .await,
    );
    assert_eq!(status["phase"], "online", "{status}");
    assert_eq!(status["self_node"]["home_derp_id"], 1, "{status}");
    assert_eq!(status["self_node"]["home_derp_code"], "lab", "{status}");
    assert_eq!(status["self_node"]["home_derp_name"], "Controlled Lab", "{status}");
    assert_eq!(status["self_node"]["via_dialer_proxy"], false, "{status}");
    assert_eq!(status["peers"][0]["name"], "echo", "{status}");
    assert_eq!(status["peers"][0]["path"], "p2p", "{status}");
    assert!(status["peers"][0]["active_endpoint"].is_string(), "{status}");
    assert!(status["peers"][0]["rtt_ms"].is_u64(), "{status}");
    assert_eq!(status["peers"][0]["is_exit_node"], true, "{status}");
    assert_eq!(
        status["peers"][0]["advertised_routes"],
        serde_json::json!(["10.99.0.0/24"]),
        "{status}"
    );

    // Ping succeeds over P2P direct path.
    let ping = response_json(
        &controller_req(
            api,
            "POST /proxies/office/tailscale/ping",
            &format!("{auth}X-Billow-Action: tailscale-ping\r\n"),
            r#"{"target":"echo.net.ts.net"}"#,
        )
        .await,
    );
    assert_eq!(ping["ok"], true, "{ping}");
    assert_eq!(ping["path"], "p2p", "{ping}");
    assert_eq!(ping["resolved_ip"], "100.64.0.1", "{ping}");
    assert!(ping["latency_ms"].as_u64().is_some_and(|ms| ms >= 1), "{ping}");

    // Ping to unknown peer fails cleanly with ok: false.
    let missing = response_json(
        &controller_req(
            api,
            "POST /proxies/office/tailscale/ping",
            &format!("{auth}X-Billow-Action: tailscale-ping\r\n"),
            r#"{"target":"missing-peer.net.ts.net"}"#,
        )
        .await,
    );
    assert_eq!(missing["ok"], false, "{missing}");

    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn tailscale_blocked_udp_falls_back_to_derp_without_interrupting_traffic() {
    use billow_kernel::{Kernel, Limits};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let Some(bin) = env_bin("KC_TAILSCALE_PEER_BIN") else {
        return skip("tailnet-p2p-blocked", "KC_TAILSCALE_PEER_BIN");
    };
    if env_bin("KC_WIREGUARD_PEER_BIN").is_none() {
        return skip("tailnet-p2p-blocked", "KC_WIREGUARD_PEER_BIN");
    }

    let _peer = start(&bin, &["-mode", "tailnet-p2p-blocked"]);
    let api = common::free_port();
    let limit = Duration::from_secs(8);
    let yaml = format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:{api}\nsecret: test\nproxies:\n  - {{name: office, type: tailscale, control-url: http://127.0.0.1:{}, auth-key: tskey-test, ephemeral: true, udp: true}}\nrules: ['MATCH,office']\n",
        common::free_port(),
        _peer.port,
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, Limits::default()).unwrap();
    let auth = "Authorization: Bearer test\r\n";

    let mut tcp = tokio::time::timeout(
        limit,
        common::socks5_connect(kernel.listen_addr(), "echo", 80),
    )
    .await
    .unwrap()
    .unwrap();
    tcp.write_all(b"derp-fallback").await.unwrap();
    let mut buf = [0; 13];
    tokio::time::timeout(limit, tcp.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"derp-fallback");
    drop(tcp);

    let status = response_json(
        &controller_req(
            api,
            "GET /proxies/office/tailscale/status",
            &format!("{auth}X-Billow-Action: tailscale-status\r\n"),
            "",
        )
        .await,
    );
    assert_eq!(status["phase"], "online", "{status}");
    assert_eq!(status["peers"][0]["path"], "derp", "{status}");

    let ping = response_json(
        &controller_req(
            api,
            "POST /proxies/office/tailscale/ping",
            &format!("{auth}X-Billow-Action: tailscale-ping\r\n"),
            r#"{"target":"100.64.0.1"}"#,
        )
        .await,
    );
    assert_eq!(ping["ok"], true, "{ping}");
    assert_eq!(ping["path"], "derp", "{ping}");

    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn tailscale_logout_deletes_identity_and_allows_reauthorization() {
    use billow_kernel::{Kernel, Limits};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let Some(bin) = env_bin("KC_TAILSCALE_PEER_BIN") else {
        return skip("tailnet-logout", "KC_TAILSCALE_PEER_BIN");
    };
    if env_bin("KC_WIREGUARD_PEER_BIN").is_none() {
        return skip("tailnet-logout", "KC_WIREGUARD_PEER_BIN");
    }

    let _peer = start(&bin, &["-mode", "tailnet-p2p"]);
    let dir = std::env::temp_dir().join(format!("billow-ts-logout-{}", rand::random::<u64>()));
    std::fs::create_dir(&dir).unwrap();
    let api = common::free_port();
    let limit = Duration::from_secs(10);
    let yaml = format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:{api}\nsecret: test\nproxies:\n  - {{name: office, type: tailscale, control-url: http://127.0.0.1:{}, auth-key: tskey-relogin, udp: true}}\nrules: ['MATCH,office']\n",
        common::free_port(),
        _peer.port,
    );
    let (mut kernel, _) =
        Kernel::start_from_yaml(&yaml, Some(dir.clone()), Limits::default()).unwrap();
    let auth = "Authorization: Bearer test\r\n";

    // Initial connection creates persisted key file and brings node online.
    let mut tcp = tokio::time::timeout(
        limit,
        common::socks5_connect(kernel.listen_addr(), "echo", 80),
    )
    .await
    .unwrap()
    .unwrap();
    tcp.write_all(b"first").await.unwrap();
    let mut buf = [0; 5];
    tokio::time::timeout(limit, tcp.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"first");
    drop(tcp);

    let key_file = identity_file_path(
        &dir,
        "tailscale",
        "office",
        &format!("http://127.0.0.1:{}", _peer.port),
        "tskey-relogin",
    );
    let first_key_bytes = std::fs::read(&key_file).unwrap();
    assert_eq!(first_key_bytes.len(), 64);

    // Logout removes the persisted key file and drops status to unregistered.
    let logout = controller_req(
        api,
        "POST /proxies/office/tailscale/logout",
        &format!("{auth}X-Billow-Action: tailscale-logout\r\n"),
        "",
    )
    .await;
    assert!(logout.starts_with("HTTP/1.1 200"), "{logout}");
    assert!(!key_file.exists(), "identity key file must be deleted on logout");
    let st = response_json(
        &controller_req(
            api,
            "GET /proxies/office/tailscale/status",
            &format!("{auth}X-Billow-Action: tailscale-status\r\n"),
            "",
        )
        .await,
    );
    assert_eq!(st["phase"], "unregistered");

    // Reconnecting registers a brand-new identity and restores echo traffic.
    let mut tcp2 = tokio::time::timeout(
        limit,
        common::socks5_connect(kernel.listen_addr(), "echo", 80),
    )
    .await
    .unwrap()
    .unwrap();
    tcp2.write_all(b"second").await.unwrap();
    let mut buf2 = [0; 6];
    tokio::time::timeout(limit, tcp2.read_exact(&mut buf2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf2, b"second");
    drop(tcp2);

    let second_key_bytes = std::fs::read(&key_file).unwrap();
    assert_eq!(second_key_bytes.len(), 64);
    assert_ne!(
        first_key_bytes, second_key_bytes,
        "re-registration after logout must generate a fresh device identity"
    );

    kernel.stop().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn tailscale_login_immediately_starts_session_and_reports_online_without_prior_traffic() {
    use billow_kernel::{Kernel, Limits};

    let Some(bin) = env_bin("KC_TAILSCALE_PEER_BIN") else {
        return skip("tailnet-login-online", "KC_TAILSCALE_PEER_BIN");
    };
    if env_bin("KC_WIREGUARD_PEER_BIN").is_none() {
        return skip("tailnet-login-online", "KC_WIREGUARD_PEER_BIN");
    }

    let auth = "Authorization: Bearer test\r\n";
    let login_hdr = format!("{auth}X-Billow-Action: tailscale-login\r\n");
    let status_hdr = format!("{auth}X-Billow-Action: tailscale-status\r\n");

    // 1) Interactive browser auth: POST /login?check=1 immediately starts Session so
    // GET /status reports phase == "online" with self IPs and peers without any SOCKS5 traffic.
    let peer_browser = start(&bin, &["-mode", "tailnet"]);
    let dir = std::env::temp_dir().join(format!("billow-ts-login-online-{}", rand::random::<u64>()));
    std::fs::create_dir(&dir).unwrap();
    {
        let api = common::free_port();
        let yaml = format!(
            "mixed-port: {}\nexternal-controller: 127.0.0.1:{api}\nsecret: test\nproxies:\n  - {{name: office, type: tailscale, control-url: http://127.0.0.1:{}, udp: true}}\nrules: ['MATCH,office']\n",
            common::free_port(),
            peer_browser.port,
        );
        let (mut kernel, _) =
            Kernel::start_from_yaml(&yaml, Some(dir.clone()), Limits::default()).unwrap();

        let st0 = response_json(
            &controller_req(api, "GET /proxies/office/tailscale/status", &status_hdr, "").await,
        );
        assert_eq!(st0["phase"], "unregistered", "{st0}");
        assert_eq!(st0["self_node"]["ips"], serde_json::json!([]), "{st0}");

        // Start login -> pending_auth
        let r1 = controller_req(api, "POST /proxies/office/tailscale/login", &login_hdr, "").await;
        assert!(r1.starts_with("HTTP/1.1 200"), "{r1}");
        assert!(r1.contains("test-login-token"), "{r1}");
        let st1 = response_json(
            &controller_req(api, "GET /proxies/office/tailscale/status", &status_hdr, "").await,
        );
        assert_eq!(st1["phase"], "pending_auth", "{st1}");

        // First check -> mock stays pending once
        let r2 = controller_req(
            api,
            "POST /proxies/office/tailscale/login?check=1",
            &login_hdr,
            "",
        )
        .await;
        assert!(r2.starts_with("HTTP/1.1 200"), "{r2}");
        assert!(r2.contains("test-login-token"), "{r2}");

        // Second check -> mock approves; Device::login must immediately start Session
        let r3 = controller_req(
            api,
            "POST /proxies/office/tailscale/login?check=1",
            &login_hdr,
            "",
        )
        .await;
        assert!(r3.starts_with("HTTP/1.1 200"), "{r3}");
        assert_eq!(response_json(&r3)["status"], "authorized", "{r3}");

        // Immediately query /status with ZERO prior SOCKS5/DNS/ping traffic!
        let st_online = response_json(
            &controller_req(api, "GET /proxies/office/tailscale/status", &status_hdr, "").await,
        );
        assert_eq!(st_online["phase"], "online", "{st_online}");
        assert_eq!(
            st_online["self_node"]["ips"],
            serde_json::json!(["10.13.13.2"]),
            "{st_online}"
        );
        assert_eq!(st_online["self_node"]["tailnet"], "net.ts.net", "{st_online}");
        assert_eq!(st_online["peers"][0]["name"], "echo", "{st_online}");
        assert_eq!(
            st_online["peers"][0]["ips"],
            serde_json::json!(["100.64.0.1"]),
            "{st_online}"
        );

        kernel.stop().unwrap();
    }

    // 2) Restart with persisted identity: before connecting, /status reports phase == "authorized";
    // calling POST /login connects immediately without browser approval or SOCKS5 traffic.
    {
        let api = common::free_port();
        let yaml = format!(
            "mixed-port: {}\nexternal-controller: 127.0.0.1:{api}\nsecret: test\nproxies:\n  - {{name: office, type: tailscale, control-url: http://127.0.0.1:{}, udp: true}}\nrules: ['MATCH,office']\n",
            common::free_port(),
            peer_browser.port,
        );
        let (mut kernel, _) =
            Kernel::start_from_yaml(&yaml, Some(dir.clone()), Limits::default()).unwrap();

        let st_before = response_json(
            &controller_req(api, "GET /proxies/office/tailscale/status", &status_hdr, "").await,
        );
        assert_eq!(st_before["phase"], "authorized", "{st_before}");
        assert_eq!(st_before["self_node"]["ips"], serde_json::json!([]), "{st_before}");

        let connect =
            controller_req(api, "POST /proxies/office/tailscale/login", &login_hdr, "").await;
        assert!(connect.starts_with("HTTP/1.1 200"), "{connect}");
        assert_eq!(response_json(&connect)["status"], "authorized", "{connect}");

        let st_after = response_json(
            &controller_req(api, "GET /proxies/office/tailscale/status", &status_hdr, "").await,
        );
        assert_eq!(st_after["phase"], "online", "{st_after}");
        assert_eq!(
            st_after["self_node"]["ips"],
            serde_json::json!(["10.13.13.2"]),
            "{st_after}"
        );
        assert_eq!(st_after["peers"][0]["name"], "echo", "{st_after}");

        kernel.stop().unwrap();
    }
    let _ = std::fs::remove_dir_all(dir);

    // 3) Auth-key node + dialer-proxy hop switch via POST /login:
    // starts in "idle", connects to "online" on POST /login without SOCKS5 traffic,
    // and replaces the old session when the dialer-proxy select group changes.
    let peer_auth = start(&bin, &["-mode", "tailnet-p2p-blocked"]);
    let hop_a = CountingSocks5::start().await;
    let hop_b = CountingSocks5::start().await;
    let api = common::free_port();
    let yaml = format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:{api}\nsecret: test\nproxies:\n  - {{name: hop-a, type: socks5, server: 127.0.0.1, port: {}}}\n  - {{name: hop-b, type: socks5, server: 127.0.0.1, port: {}}}\n  - {{name: office, type: tailscale, control-url: http://127.0.0.1:{}, auth-key: tskey-test, ephemeral: true, udp: true, dialer-proxy: upstream}}\nproxy-groups:\n  - {{name: upstream, type: select, proxies: [hop-a, hop-b]}}\nrules: ['MATCH,office']\n",
        common::free_port(),
        hop_a.port,
        hop_b.port,
        peer_auth.port,
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, Limits::default()).unwrap();

    let st_idle = response_json(
        &controller_req(api, "GET /proxies/office/tailscale/status", &status_hdr, "").await,
    );
    assert_eq!(st_idle["phase"], "idle", "{st_idle}");

    let r_a = controller_req(api, "POST /proxies/office/tailscale/login", &login_hdr, "").await;
    assert!(r_a.starts_with("HTTP/1.1 200"), "{r_a}");
    assert_eq!(response_json(&r_a)["status"], "authorized", "{r_a}");
    let st_a = response_json(
        &controller_req(api, "GET /proxies/office/tailscale/status", &status_hdr, "").await,
    );
    assert_eq!(st_a["phase"], "online", "{st_a}");
    assert_eq!(st_a["self_node"]["via_dialer_proxy"], true, "{st_a}");
    assert_eq!(
        st_a["self_node"]["ips"],
        serde_json::json!(["10.13.13.2"]),
        "{st_a}"
    );
    assert_eq!(st_a["peers"][0]["name"], "echo", "{st_a}");
    assert!(hop_a.active() >= 1, "expected live control session on hop-a");
    assert_eq!(hop_b.count(), 0);

    // Switch dialer-proxy group to hop-b and reconnect via POST /login: old hop-a session must terminate.
    let switched = controller_req(api, "PUT /proxies/upstream", auth, r#"{"name":"hop-b"}"#).await;
    assert!(switched.starts_with("HTTP/1.1 204"), "{switched}");
    let r_b = controller_req(api, "POST /proxies/office/tailscale/login", &login_hdr, "").await;
    assert!(r_b.starts_with("HTTP/1.1 200"), "{r_b}");
    assert_eq!(response_json(&r_b)["status"], "authorized", "{r_b}");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while hop_a.active() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        hop_a.active(),
        0,
        "POST /login with changed dialer-proxy hop must terminate old session"
    );
    assert!(hop_b.count() >= 2, "expected control session dials on hop-b, got {}", hop_b.count());
    let st_b = response_json(
        &controller_req(api, "GET /proxies/office/tailscale/status", &status_hdr, "").await,
    );
    assert_eq!(st_b["phase"], "online", "{st_b}");
    assert_eq!(st_b["peers"][0]["name"], "echo", "{st_b}");

    hop_a.stop();
    hop_b.stop();
    kernel.stop().unwrap();
}
