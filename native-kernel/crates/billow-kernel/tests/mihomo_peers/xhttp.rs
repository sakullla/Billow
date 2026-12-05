use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FixtureSecurity {
    Clear,
    Tls,
    ShadowTls(u8),
    Jls,
}

impl FixtureSecurity {
    fn listener_options(self, cover: u16) -> String {
        match self {
            Self::Clear => ", allow-insecure: true".into(),
            Self::Tls => ", certificate: CERT, private-key: KEY".into(),
            Self::ShadowTls(3) => format!(
                ", shadow-tls: {{enable: true, version: 3, users: [{{name: shadow, password: '{ANYTLS_SHADOW_TLS_PASSWORD}'}}], handshake: {{dest: '127.0.0.1:{cover}', proxy: DIRECT}}}}"
            ),
            Self::ShadowTls(version) => format!(
                ", shadow-tls: {{enable: true, version: {version}, password: '{ANYTLS_SHADOW_TLS_PASSWORD}', handshake: {{dest: '127.0.0.1:{cover}', proxy: DIRECT}}}}"
            ),
            Self::Jls => format!(
                ", jls-config: {{enable: true, users: [{{username: '{ANYTLS_JLS_USER}', password: '{ANYTLS_JLS_PASSWORD}'}}], sni: localhost, dest: '127.0.0.1:{cover}', proxy: DIRECT}}"
            ),
        }
    }

    fn proxy_options(self) -> String {
        let tls = ", tls: true, servername: localhost, skip-cert-verify: true";
        match self {
            Self::Clear => String::new(),
            Self::Tls => tls.into(),
            Self::ShadowTls(version) => format!(
                "{tls}, shadow-tls-opts: {{password: '{ANYTLS_SHADOW_TLS_PASSWORD}', version: {version}}}"
            ),
            Self::Jls => format!(
                "{tls}, jls-opts: {{username: '{ANYTLS_JLS_USER}', password: '{ANYTLS_JLS_PASSWORD}'}}"
            ),
        }
    }
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vless_xhttp_modes_reach_mihomo_with_tcp_and_udp() {
    let Some(bin) = mihomo_bin() else {
        skip("xhttp", "set KC_MIHOMO_BIN");
        return;
    };
    install_kernel_log();
    let certs = cert_dir().expect("test certificate");
    let udp = UdpEcho::start();
    let tcp = common::bind_loopback();
    let target = tcp.local_addr().unwrap();
    let cases = [
        (
            "stream-one",
            FixtureSecurity::Tls,
            false,
            "",
            "",
            ", no-grpc-header: true, extra: {scMaxEachPostBytes: 100000}",
        ),
        (
            "stream-up",
            FixtureSecurity::Clear,
            true,
            "",
            ", session-placement: header, session-key: session-id, x-padding-obfs-mode: true, x-padding-placement: queryInHeader, x-padding-key: pad, x-padding-header: X-Session-Pad, x-padding-method: tokenish, x-padding-bytes: '96'",
            ", session-table: Base62, session-length: '24-28', download-settings: {server: localhost, host: xhttp.local, headers: {X-Download: '1'}}",
        ),
        (
            "auto",
            FixtureSecurity::Tls,
            true,
            "",
            ", sc-max-each-post-bytes: '8192'",
            ", sc-min-posts-interval-ms: '2-4', download-settings: {server: localhost, alpn: ['http/1.1'], skip-cert-verify: true}",
        ),
        (
            "packet-up",
            FixtureSecurity::Clear,
            false,
            "",
            ", session-placement: query, seq-placement: header, uplink-data-placement: header, uplink-data-key: record, sc-max-each-post-bytes: '8192', x-padding-obfs-mode: true, x-padding-placement: query, x-padding-key: pad, x-padding-method: tokenish, x-padding-bytes: '144'",
            ", session-table: 'a?b_% +-', session-length: 23, uplink-chunk-size: '700-768', sc-min-posts-interval-ms: '1'",
        ),
        (
            "packet-up",
            FixtureSecurity::Tls,
            false,
            "",
            ", session-placement: cookie, seq-placement: query, uplink-data-placement: cookie, uplink-data-key: record, x-padding-obfs-mode: true, x-padding-placement: header, x-padding-header: x-loc-padding, x-padding-method: tokenish, x-padding-bytes: '80-96', sc-max-each-post-bytes: '8192'",
            ", session-table: 'A,B c+;', session-length: 24, uplink-chunk-size: '1024', uplink-http-method: PUT",
        ),
        (
            "stream-one",
            FixtureSecurity::Tls,
            false,
            ", alpn: ['http/1.1']",
            "",
            "",
        ),
        (
            "stream-up",
            FixtureSecurity::Clear,
            true,
            ", alpn: ['http/1.1']",
            "",
            "",
        ),
        (
            "stream-up",
            FixtureSecurity::Tls,
            true,
            ", alpn: ['http/1.1']",
            ", session-placement: query",
            ", download-settings: {server: localhost, alpn: [h2]}",
        ),
        (
            "packet-up",
            FixtureSecurity::Tls,
            true,
            ", alpn: ['http/1.1']",
            ", sc-max-each-post-bytes: '8192'",
            ", headers: {Connection: close}, sc-min-posts-interval-ms: '1'",
        ),
        (
            "packet-up",
            FixtureSecurity::Clear,
            true,
            ", alpn: ['http/1.1']",
            ", uplink-data-placement: header, uplink-data-key: record, sc-max-each-post-bytes: '8192', x-padding-obfs-mode: true, x-padding-placement: cookie, x-padding-key: pad, x-padding-method: tokenish, x-padding-bytes: '128'",
            ", session-table: 'a?b%# +', session-length: 24, sc-min-posts-interval-ms: '1'",
        ),
        (
            "stream-one",
            FixtureSecurity::ShadowTls(1),
            false,
            ", alpn: ['http/1.1']",
            "",
            "",
        ),
        (
            "packet-up",
            FixtureSecurity::ShadowTls(2),
            true,
            ", alpn: ['http/1.1']",
            ", sc-max-each-post-bytes: 8192",
            ", headers: {Connection: close}, sc-min-posts-interval-ms: 1, download-settings: {server: localhost, alpn: [h2], headers: {}, shadow-tls-opts: {password: shadow-tls-secret, version: 2}}",
        ),
        (
            "stream-up",
            FixtureSecurity::ShadowTls(3),
            false,
            ", alpn: ['http/1.1']",
            "",
            ", download-settings: {server: localhost, alpn: [h2]}",
        ),
        ("stream-one", FixtureSecurity::Jls, false, "", "", ""),
        (
            "stream-up",
            FixtureSecurity::Jls,
            false,
            "",
            "",
            ", download-settings: {server: localhost, alpn: ['http/1.1']}",
        ),
    ];
    let ports = cases.map(|_| free_port());
    let cover = free_port();
    let mut listeners = anytls_camouflage_listener(cover);
    for ((mode, secure, _, _, fields, _), port) in cases.iter().zip(ports) {
        let transport = secure.listener_options(cover);
        listeners.push_str(&listener("vless", port, &format!(
            "{transport}, users: [{{username: user, uuid: {UUID}}}], xhttp-config: {{path: '/data path', host: xhttp.local, mode: {mode}{fields}}}",
        )).replacen("name: in-vless", &format!("name: xhttp-{port}"), 1));
    }
    let mihomo = start_mihomo(bin, certs, target.port(), &listeners, "MATCH,DIRECT", None)
        .expect("Mihomo XHTTP listeners start");
    let echo = std::thread::spawn(move || {
        for _ in cases {
            let (mut socket, _) = tcp.accept().unwrap();
            let mut buffer = [0; 16 * 1024];
            loop {
                let len = socket.read(&mut buffer).unwrap_or(0);
                if len == 0 || socket.write_all(&buffer[..len]).is_err() {
                    break;
                }
            }
        }
    });
    for (index, ((mode, secure, chained, alpn, fields, client), port)) in
        cases.iter().zip(ports).enumerate()
    {
        eprintln!("XHTTP case {index}: {mode}{alpn}{client}");
        let security = secure.proxy_options();
        let hop = chained.then(Socks5Hop::start);
        let chain = if hop.is_some() {
            ", dialer-proxy: hop"
        } else {
            ""
        };
        let mut proxies = format!(
            "  - {{name: p0, type: vless, server: 127.0.0.1, port: {port}, uuid: {UUID}, udp: true{security}{chain}{alpn}, network: xhttp, xhttp-opts: {{mode: {mode}, path: '/data path', host: xhttp.local{fields}{client}}}}}\n"
        );
        if let Some(hop) = &hop {
            proxies.push_str(&format!(
                "  - {{name: hop, type: socks5, server: 127.0.0.1, port: {}}}\n",
                hop.port
            ));
        }
        let from_link = fields.contains("session-key: session-id");
        let running = if from_link {
            // Drive this case from a provider share link. Both the peer's
            // session placement and the SOCKS hop's download target depend on extra.
            let extra = serde_json::json!({
                "sessionIDPlacement": "header", "sessionIDKey": "session-id",
                "sessionIDTable": "Base62", "sessionIDLength": "24-28",
                "xPaddingObfsMode": true, "xPaddingPlacement": "queryInHeader",
                "xPaddingKey": "pad", "xPaddingHeader": "X-Session-Pad",
                "xPaddingMethod": "tokenish", "xPaddingBytes": "96",
                "xmux": {"maxConcurrency": "2-4"},
                "downloadSettings": {
                    "address": "localhost",
                    "xhttpSettings": {"host": "xhttp.local", "headers": {"X-Download": "1"}}
                }
            }).to_string();
            let extra: String = form_urlencoded::byte_serialize(extra.as_bytes()).collect();
            let link = format!(
                "vless://{UUID}@127.0.0.1:{port}?type=xhttp&host=xhttp.local&path=%2Fdata%20path&mode={mode}&extra={extra}#p0\n"
            );
            std::fs::write(mihomo.dir.join("share-links.txt"), link).unwrap();
            let port = free_port();
            let hop = hop.as_ref().unwrap().port;
            let yaml = format!(
                "mixed-port: {port}\nproxies:\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {hop}}}\nproxy-providers:\n  links: {{type: file, path: share-links.txt, override: {{dialer-proxy: hop}}}}\nproxy-groups:\n  - {{name: select, type: select, use: [links]}}\nrules: ['MATCH,select']\n"
            );
            let config = billow_kernel::load_config(&yaml, "peer.yaml").unwrap();
            let (kernel, _) = Kernel::start_with_dir(&config, None, mihomo.dir.clone(), Limits::default())
                .expect("kernel starts with share-link provider");
            Running { proxy: kernel.listen_addr(), kernel: Some(kernel) }
        } else {
            start_kernel(&proxies).0
        };
        let payload = (0..(131 * 1024))
            .map(|i| ((i * 43 + index) % 251) as u8)
            .collect::<Vec<_>>();
        assert_tcp_echo(running.proxy, target, &payload, || {
            format!("{mode} {fields}\n{}", mihomo.log())
        });

        let (_control, relay) = udp_associate(running.proxy);
        let destination = ([127, 0, 0, 1], udp.port).into();
        let udp_client = common::bind_loopback_udp();
        for marker in [
            format!("xhttp-udp-{index}-1"),
            format!("xhttp-udp-{index}-2"),
        ] {
            udp_exchange_associations(destination, &[(&udp_client, relay, marker.as_bytes())]);
        }
        if secure == &FixtureSecurity::Jls && client.contains("download-settings") {
            let wrong = proxies.replace(
                "download-settings: {",
                "download-settings: {jls-opts: {username: jls-user, password: wrong}, ",
            );
            let (running, _) = start_kernel(&wrong);
            let (status, _) = connect(running.proxy, &target.to_string(), b"wrong-jls-download");
            assert_eq!(status, "HTTP/1.1 502 Bad Gateway", "{}", mihomo.log());
        }
        if let Some(hop) = &hop {
            let targets = hop.targets.lock().unwrap();
            let upload = format!("127.0.0.1:{port}");
            let uploads = targets.iter().filter(|addr| *addr == &upload).count();
            if from_link {
                assert_eq!(uploads, 1, "link XMUX reuses the upload carrier: {targets:?}");
            } else {
                assert!(uploads >= 2, "{targets:?}");
            }
            if client.contains("Connection: close") {
                // The 131 KiB upload spans multiple 8 KiB POSTs. The peer
                // closes each POST connection and the SOCKS hop sees each redial.
                assert!(
                    uploads >= 16,
                    "{targets:?}"
                );
            } else if mode == &"packet-up" && alpn.contains("http/1.1") {
                // For TCP and UDP, each session owns a download connection
                // and reuses an upload connection for all its POSTs.
                assert_eq!(targets.len(), 4, "{targets:?}");
            }
            if client.contains("download-settings:") {
                let download = format!("localhost:{port}");
                assert!(
                    targets.iter().filter(|addr| *addr == &download).count() >= 2,
                    "{targets:?}"
                );
            }
        }
    }
    echo.join().unwrap();
}

#[ignore = "set KC_MIHOMO_BIN and KC_XHTTP_H3_PEER and run with --ignored"]
#[test]
fn vless_xhttp_http3_reaches_pinned_peer() {
    let Some(bin) = mihomo_bin() else {
        skip("xhttp-h3", "set KC_MIHOMO_BIN");
        return;
    };
    let Some(h3_bin) = std::env::var_os("KC_XHTTP_H3_PEER") else {
        skip(
            "xhttp-h3",
            "build tool/kernel-compat/peers/xhttp-h3 and set KC_XHTTP_H3_PEER",
        );
        return;
    };
    install_kernel_log();
    let certs = cert_dir().expect("test certificate");
    let udp = UdpEcho::start();
    let tcp = common::bind_loopback();
    let target = tcp.local_addr().unwrap();
    let inbound = free_port();
    let hop = free_port();
    let mihomo = start_mihomo(
        bin,
        certs.clone(),
        target.port(),
        &format!(
            "{}  - {{name: socks5-hop, type: mixed, listen: 127.0.0.1, port: {hop}}}\n",
            listener(
                "vless",
                inbound,
                &format!(", allow-insecure: true, users: [{{username: user, uuid: {UUID}}}]")
            )
        ),
        "MATCH,DIRECT",
        None,
    )
    .expect("plain Mihomo VLESS listener and SOCKS5 relay start");

    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use x25519_dalek::{PublicKey, StaticSecret};

    let fixture_key = StaticSecret::from([0x42; 32]);
    let private_key = URL_SAFE_NO_PAD.encode(fixture_key.to_bytes());
    let public_key = URL_SAFE_NO_PAD.encode(PublicKey::from(&fixture_key).to_bytes());
    let reality_port = free_port();
    let shadow_port = free_port();
    let jls_port = free_port();
    let restls13_port = free_port();
    let restls12_port = free_port();
    let peer_port = free_port();
    let peer_log = mihomo.dir.join("xhttp-h3.log");
    let log = std::fs::File::create(&peer_log).unwrap();
    let mut peer = Peer(
        Command::new(h3_bin)
            .arg(format!("127.0.0.1:{peer_port}"))
            .arg(format!("127.0.0.1:{inbound}"))
            .arg(certs.join("cert.pem"))
            .arg(certs.join("key.pem"))
            .arg(format!("127.0.0.1:{reality_port}"))
            .arg(private_key)
            .arg(format!("127.0.0.1:{shadow_port}"))
            .arg(format!("127.0.0.1:{jls_port}"))
            .arg(format!("127.0.0.1:{restls13_port}"))
            .arg(format!("127.0.0.1:{restls12_port}"))
            .stderr(log)
            .spawn()
            .expect("start pinned XHTTP H3 peer"),
    );
    let log = || std::fs::read_to_string(&peer_log).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while [peer_port, reality_port, shadow_port, jls_port, restls13_port, restls12_port]
        .iter()
        .any(|port| TcpStream::connect(("127.0.0.1", *port)).is_err())
    {
        assert!(
            peer.0.try_wait().unwrap().is_none() && Instant::now() < deadline,
            "{}",
            log()
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // Both mixed directions use the same upstream XHTTP session table.
    let cases = [
        ("stream-one", "h3", "h3", true),
        ("stream-up", "h3", "h3", false),
        ("packet-up", "h3", "h2", false),
        ("stream-up", "http/1.1", "h3", true),
        ("auto", "h3", "h3", false),
    ];
    let echo = std::thread::spawn(move || {
        // Two multiplexed cases each hold three TCP sessions concurrently.
        // The HTTP/1.1 case returns a completed packet upload between two sessions.
        for _ in 0..cases.len() + 16 {
            let (mut reader, _) = tcp.accept().unwrap();
            std::thread::spawn(move || {
                let mut writer = reader.try_clone().unwrap();
                let _ = std::io::copy(&mut reader, &mut writer);
            });
        }
    });
    let payload = (0..768 * 1024).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    for (mode, up, down, chained) in cases {
        eprintln!("XHTTP H3 case {mode}, {up}/{down}, chained={chained}");
        let before = log().len();
        let before_route = mihomo.log().len();
        let pool = if mode == "packet-up" {
            ", reuse-settings: {max-connections: 1}"
        } else {
            ""
        };
        let download = if up == down {
            String::new()
        } else {
            format!(", download-settings: {{server: 127.0.0.1, alpn: ['{down}']{pool}}}")
        };
        let chain = if chained {
            ", dialer-proxy: routed"
        } else {
            ""
        };
        let request_options = if mode == "packet-up" {
            "path: '/tokenish', session-table: 'base36', session-length: 22, x-padding-obfs-mode: true, x-padding-placement: header, x-padding-header: X-Padding, x-padding-method: tokenish, x-padding-bytes: '128'"
        } else {
            "path: '/data path'"
        };
        let proxies = format!(
            "  - {{name: p0, type: vless, server: 127.0.0.1, port: {peer_port}, uuid: {UUID}, udp: true, tls: true, skip-cert-verify: true, alpn: ['{up}']{chain}, network: xhttp, xhttp-opts: {{mode: {mode}, {request_options}, host: xhttp.local, sc-max-each-post-bytes: 16384, sc-min-posts-interval-ms: 1{pool}{download}}}}}\n  - {{name: relay, type: socks5, server: 127.0.0.1, port: {hop}, udp: true}}\nproxy-groups:\n  - {{name: routed, type: select, proxies: [relay]}}\n"
        );
        let (running, _) = start_kernel(&proxies);
        assert_tcp_echo(running.proxy, target, &payload, || {
            format!("{mode} {up}/{down}\n{}\n{}", log(), mihomo.log())
        });

        let (_control, relay) = udp_associate(running.proxy);
        let destination = ([127, 0, 0, 1], udp.port).into();
        let client = common::bind_loopback_udp();
        for marker in [b"xhttp-h3-udp-1", b"xhttp-h3-udp-2"] {
            udp_exchange_associations(destination, &[(&client, relay, marker)]);
        }
        let requests = log();
        let requests = &requests[before..];
        let proto = |alpn| match alpn {
            "h3" => "HTTP/3.0",
            "h2" => "HTTP/2.0",
            "http/1.1" => "HTTP/1.1",
            _ => unreachable!(),
        };
        assert!(
            requests.contains(&format!("{} POST", proto(up))),
            "{requests}"
        );
        if mode != "stream-one" {
            assert!(
                requests.contains(&format!("{} GET", proto(down))),
                "{requests}"
            );
        }
        if mode == "packet-up" {
            let up_peers = request_peers(requests, "HTTP/3.0 POST");
            let down_peers = request_peers(requests, "HTTP/2.0 GET");
            assert!(
                up_peers.len() > 2 && up_peers.iter().all(|peer| peer == &up_peers[0]),
                "{requests}"
            );
            assert_eq!(down_peers.len(), 2, "{requests}");
            assert_eq!(down_peers[0], down_peers[1], "{requests}");
        }
        if chained {
            let route_log = mihomo.log();
            let route_log = &route_log[before_route..];
            assert!(
                route_log.lines().any(|line| line.contains("[UDP]")
                    && line.contains(&format!("--> 127.0.0.1:{peer_port} "))),
                "{route_log}"
            );
        }
    }
    // Verify concurrent streams on one carrier and independently exercise
    // the HTTP/2 concurrency threshold and HTTP/3 acquisition budget.
    for (alpn, protocol, limit) in [
        ("h2", "HTTP/2.0", "max-concurrency: 2"),
        ("h3", "HTTP/3.0", "h-max-request-times: 2"),
    ] {
        let before = log().len();
        let options = format!("mode: stream-one, reuse-settings: {{{limit}}}");
        let (running, _) = start_kernel(&xmux_proxy(peer_port, alpn, &options));
        let held = (0..3)
            .map(|_| xmux_connect(running.proxy, target, b"xmux", &log))
            .collect::<Vec<_>>();
        let events = log();
        let peers = request_peers(&events[before..], &format!("{protocol} POST"));
        assert_eq!(peers.len(), 3, "{events}");
        assert_eq!(peers[0], peers[1], "{events}");
        assert_ne!(peers[1], peers[2], "{events}");
        for socket in held {
            close_gracefully(socket);
        }
    }

    let before = log().len();
    let options = "mode: packet-up, reuse-settings: {}, download-settings: {alpn: [h2]}";
    let (running, _) = start_kernel(&xmux_proxy(peer_port, "http/1.1", options));
    for _ in 0..2 {
        close_gracefully(xmux_connect(running.proxy, target, b"xmux-http1", &log));
    }
    let events = log();
    let peers = request_peers(&events[before..], "HTTP/1.1 POST");
    assert!(
        peers.len() >= 2 && peers.iter().all(|peer| peer == &peers[0]),
        "{events}"
    );
    let reality = format!("reality-opts: {{public-key: '{public_key}', short-id: 'abcd'}}");
    let shadow = format!("shadow-tls-opts: {{password: '{ANYTLS_SHADOW_TLS_PASSWORD}'}}");
    let jls =
        format!("jls-opts: {{username: '{ANYTLS_JLS_USER}', password: '{ANYTLS_JLS_PASSWORD}'}}");
    let restls = |version, password| format!(
        "restls-opts: {{version-hint: {version}, password: '{password}', restls-script: '350,400,800'}}"
    );
    let restls13 = restls("tls13", "restls-upload-fixture");
    let restls12 = restls("tls12", "restls-download-fixture");
    let before = log().len();
    let wrong = restls("tls12", "wrong-download-password");
    let rejected = format!(
        "  - {{name: p0, type: vless, server: 127.0.0.1, port: {restls13_port}, uuid: {UUID}, udp: true, tls: true, skip-cert-verify: true, servername: cover.test, alpn: ['http/1.1'], network: xhttp, {restls13}, xhttp-opts: {{mode: packet-up, host: xhttp.local, path: '/data path', download-settings: {{server: localhost, port: {restls12_port}, alpn: [h2], {wrong}}}}}}}\n"
    );
    let (rejected, _) = start_kernel(&rejected);
    let (status, _) = connect(rejected.proxy, &target.to_string(), b"wrong-restls-download");
    assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
    let events = log();
    assert!(!events[before..].contains("ResTLS13 HTTP/1.1 POST"), "{events}");
    assert!(!events[before..].contains("ResTLS12 HTTP/2.0 GET"), "{events}");
    for (port, alpn, upload, download, up_request, down_request) in [
        (
            peer_port,
            "h3",
            String::new(),
            format!("port: {reality_port}, alpn: [h2], {reality}"),
            "REALITY HTTP/2.0 GET",
            "HTTP/3.0 POST",
        ),
        (
            reality_port,
            "http/1.1",
            format!(", {reality}"),
            format!("port: {peer_port}, alpn: [h3], reality-opts: {{public-key: ''}}"),
            "REALITY HTTP/1.1 POST",
            "HTTP/3.0 GET",
        ),
        (
            shadow_port,
            "http/1.1",
            format!(", {shadow}"),
            format!("port: {jls_port}, alpn: [h2], shadow-tls-opts: {{}}, {jls}"),
            "ShadowTLS HTTP/1.1 POST",
            "JLS HTTP/2.0 GET",
        ),
        (
            jls_port,
            "h2",
            format!(", {jls}"),
            format!("port: {peer_port}, alpn: [h3], jls-opts: {{username: '', password: ''}}"),
            "JLS HTTP/2.0 POST",
            "HTTP/3.0 GET",
        ),
        (
            restls13_port,
            "http/1.1",
            format!(", {restls13}"),
            format!("server: localhost, port: {restls12_port}, alpn: [h2], {restls12}"),
            "ResTLS13 HTTP/1.1 POST",
            "ResTLS12 HTTP/2.0 GET",
        ),
        (
            restls12_port,
            "h2",
            format!(", {restls12}"),
            format!("server: localhost, port: {restls13_port}, alpn: ['http/1.1'], {restls13}"),
            "ResTLS12 HTTP/2.0 POST",
            "ResTLS13 HTTP/1.1 GET",
        ),
        (
            restls13_port,
            "http/1.1",
            format!(", {restls13}"),
            format!("port: {peer_port}, alpn: [h3], restls-opts: {{}}"),
            "ResTLS13 HTTP/1.1 POST",
            "HTTP/3.0 GET",
        ),
    ] {
        let before = log().len();
        let proxies = format!(
            "  - {{name: p0, type: vless, server: 127.0.0.1, port: {port}, uuid: {UUID}, udp: true, tls: true, skip-cert-verify: true, servername: cover.test, alpn: ['{alpn}'], network: xhttp{upload}, xhttp-opts: {{mode: auto, host: xhttp.local, path: '/data path', sc-min-posts-interval-ms: 1, download-settings: {{{download}}}}}}}\n"
        );
        let (running, _) = start_kernel(&proxies);
        if up_request.starts_with("ResTLS") {
            assert_tcp_echo(running.proxy, target, &payload, &log);
        } else {
            close_gracefully(xmux_connect(
                running.proxy,
                target,
                b"xhttp-mixed-security",
                &log,
            ));
        }
        let (_control, relay) = udp_associate(running.proxy);
        let destination = ([127, 0, 0, 1], udp.port).into();
        let marker = b"xhttp-mixed-security-udp";
        assert_eq!(
            try_datagram(relay, destination, marker).as_deref(),
            Some(marker.as_slice()),
            "{}",
            log()
        );
        let events = log();
        let events = &events[before..];
        assert!(
            events.contains(up_request) && events.contains(down_request),
            "{events}"
        );
    }
    // The TLS underlay receives more ciphertext than one rustls read can
    // consume. Exercise that path with a bulk HTTP/2 REALITY stream.
    let proxies = format!(
        "  - {{name: p0, type: vless, server: 127.0.0.1, port: {reality_port}, uuid: {UUID}, tls: true, servername: cover.test, alpn: [h2], network: xhttp, {reality}, xhttp-opts: {{mode: auto, host: xhttp.local, path: '/data path', reuse-settings: {{}}}}}}\n"
    );
    let (running, _) = start_kernel(&proxies);
    assert_tcp_echo(running.proxy, target, &payload, &log);
    echo.join().unwrap();
}

pub(super) fn assert_tcp_echo(
    proxy: SocketAddr,
    target: SocketAddr,
    payload: &[u8],
    diagnostics: impl Fn() -> String,
) {
    let (status, _, socket) = connect_keep(proxy, &target.to_string(), b"");
    assert!(
        status.starts_with("HTTP/1.1 200 "),
        "{status}\n{}",
        diagnostics()
    );
    let mut socket = socket.unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    std::thread::scope(|scope| {
        let mut writer = socket.try_clone().unwrap();
        let send = scope.spawn(move || writer.write_all(payload));
        let mut received = vec![0; payload.len()];
        socket
            .read_exact(&mut received)
            .unwrap_or_else(|error| panic!("{error}\n{}", diagnostics()));
        send.join().unwrap().unwrap();
        assert_eq!(received, payload, "{}", diagnostics());
    });
}

fn xmux_connect(
    proxy: SocketAddr,
    target: SocketAddr,
    data: &[u8],
    log: impl Fn() -> String,
) -> TcpStream {
    let (status, prefix, socket) = connect_keep(proxy, &target.to_string(), data);
    assert!(status.starts_with("HTTP/1.1 200 "), "{status}\n{}", log());
    let mut socket = socket.unwrap();
    let mut reply = vec![0; data.len()];
    reply[..prefix.len()].copy_from_slice(&prefix);
    socket
        .read_exact(&mut reply[prefix.len()..])
        .unwrap_or_else(|error| panic!("XMUX echo failed: {error}\n{}", log()));
    assert_eq!(reply, data, "{}", log());
    socket
}

fn request_peers<'a>(events: &'a str, request: &str) -> Vec<&'a str> {
    events
        .lines()
        .filter_map(|line| {
            line.split_once(request)
                .and_then(|(_, address)| address.split_whitespace().next())
        })
        .collect()
}

fn xmux_proxy(port: u16, alpn: &str, options: &str) -> String {
    format!(
        "  - {{name: p0, type: vless, server: 127.0.0.1, port: {port}, uuid: {UUID}, tls: true, skip-cert-verify: true, alpn: ['{alpn}'], network: xhttp, xhttp-opts: {{path: '/data path', host: xhttp.local, {options}}}}}\n"
    )
}

struct Peer(Child);

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
