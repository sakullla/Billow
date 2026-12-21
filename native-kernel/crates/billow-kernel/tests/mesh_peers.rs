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
