use super::*;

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
            true,
            false,
            "",
            "",
            ", no-grpc-header: true, extra: {scMaxEachPostBytes: 100000}",
        ),
        (
            "stream-up",
            false,
            true,
            "",
            ", session-placement: header, session-key: session-id, x-padding-obfs-mode: true, x-padding-placement: queryInHeader, x-padding-key: pad, x-padding-header: X-Session-Pad, x-padding-method: tokenish, x-padding-bytes: '96'",
            ", session-table: Base62, session-length: '24-28', download-settings: {server: localhost, host: xhttp.local, headers: {X-Download: '1'}}",
        ),
        (
            "auto",
            true,
            true,
            "",
            ", sc-max-each-post-bytes: '8192'",
            ", sc-min-posts-interval-ms: '2-4', download-settings: {server: localhost, alpn: ['http/1.1'], skip-cert-verify: true}",
        ),
        (
            "packet-up",
            false,
            false,
            "",
            ", session-placement: query, seq-placement: header, uplink-data-placement: header, uplink-data-key: record, sc-max-each-post-bytes: '8192', x-padding-obfs-mode: true, x-padding-placement: query, x-padding-key: pad, x-padding-method: tokenish, x-padding-bytes: '144'",
            ", session-table: 'a?b_% +-', session-length: 23, uplink-chunk-size: '700-768', sc-min-posts-interval-ms: '1'",
        ),
        (
            "packet-up",
            true,
            false,
            "",
            ", session-placement: cookie, seq-placement: query, uplink-data-placement: cookie, uplink-data-key: record, x-padding-obfs-mode: true, x-padding-placement: header, x-padding-header: x-loc-padding, x-padding-method: tokenish, x-padding-bytes: '80-96', sc-max-each-post-bytes: '8192'",
            ", session-table: 'A,B c+;', session-length: 24, uplink-chunk-size: '1024', uplink-http-method: PUT",
        ),
        ("stream-one", true, false, ", alpn: ['http/1.1']", "", ""),
        ("stream-up", false, true, ", alpn: ['http/1.1']", "", ""),
        (
            "stream-up",
            true,
            true,
            ", alpn: ['http/1.1']",
            ", session-placement: query",
            ", download-settings: {server: localhost, alpn: [h2]}",
        ),
        (
            "packet-up",
            true,
            true,
            ", alpn: ['http/1.1']",
            ", sc-max-each-post-bytes: '8192'",
            ", headers: {Connection: close}, sc-min-posts-interval-ms: '1'",
        ),
        (
            "packet-up",
            false,
            true,
            ", alpn: ['http/1.1']",
            ", uplink-data-placement: header, uplink-data-key: record, sc-max-each-post-bytes: '8192', x-padding-obfs-mode: true, x-padding-placement: cookie, x-padding-key: pad, x-padding-method: tokenish, x-padding-bytes: '128'",
            ", session-table: 'a?b%# +', session-length: 24, sc-min-posts-interval-ms: '1'",
        ),
    ];
    let ports = cases.map(|_| free_port());
    let mut listeners = String::new();
    for ((mode, secure, _, _, fields, _), port) in cases.iter().zip(ports) {
        let transport = if *secure {
            ", certificate: CERT, private-key: KEY"
        } else {
            ", allow-insecure: true"
        };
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
        let security = if *secure {
            ", tls: true, servername: localhost, skip-cert-verify: true"
        } else {
            ""
        };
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
        let (running, _) = start_kernel(&proxies);
        let payload = (0..(131 * 1024))
            .map(|i| ((i * 43 + index) % 251) as u8)
            .collect::<Vec<_>>();
        let (status, prefix, socket) = connect_keep(running.proxy, &target.to_string(), &payload);
        assert!(
            status.starts_with("HTTP/1.1 200 "),
            "{mode} {fields}: {status}\n{}",
            mihomo.log()
        );
        let mut socket = socket.unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(7)))
            .unwrap();
        let mut received = vec![0; payload.len()];
        received[..prefix.len()].copy_from_slice(&prefix);
        socket
            .read_exact(&mut received[prefix.len()..])
            .unwrap_or_else(|error| panic!("{mode} {fields}: {error}\n{}", mihomo.log()));
        assert_eq!(received, payload, "{mode} {fields}: byte stream changed");
        drop(socket);

        let (_control, relay) = udp_associate(running.proxy);
        let destination = ([127, 0, 0, 1], udp.port).into();
        let udp_client = common::bind_loopback_udp();
        for marker in [
            format!("xhttp-udp-{index}-1"),
            format!("xhttp-udp-{index}-2"),
        ] {
            udp_exchange_associations(destination, &[(&udp_client, relay, marker.as_bytes())]);
        }
        if let Some(hop) = &hop {
            let targets = hop.targets.lock().unwrap();
            let upload = format!("127.0.0.1:{port}");
            assert!(
                targets.iter().filter(|addr| *addr == &upload).count() >= 2,
                "{targets:?}"
            );
            if client.contains("Connection: close") {
                // The 131 KiB upload spans multiple 8 KiB POSTs. The peer
                // closes each POST connection and the SOCKS hop sees each redial.
                assert!(
                    targets.iter().filter(|addr| *addr == &upload).count() >= 16,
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
            .stderr(log)
            .spawn()
            .expect("start pinned XHTTP H3 peer"),
    );
    let log = || std::fs::read_to_string(&peer_log).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while [peer_port, reality_port]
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
        for _ in 0..cases.len() + 11 {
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
        assert_xhttp_bulk(running.proxy, target, &payload, || {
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
    for (port, alpn, upload, download, reality_request, quic_request) in [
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
    ] {
        let before = log().len();
        let proxies = format!(
            "  - {{name: p0, type: vless, server: 127.0.0.1, port: {port}, uuid: {UUID}, udp: true, tls: true, skip-cert-verify: true, servername: cover.test, alpn: ['{alpn}'], network: xhttp{upload}, xhttp-opts: {{mode: auto, host: xhttp.local, path: '/data path', sc-min-posts-interval-ms: 1, download-settings: {{{download}}}}}}}\n"
        );
        let (running, _) = start_kernel(&proxies);
        close_gracefully(xmux_connect(running.proxy, target, b"reality-mixed", &log));
        let (_control, relay) = udp_associate(running.proxy);
        let destination = ([127, 0, 0, 1], udp.port).into();
        let marker = b"reality-mixed-udp";
        assert_eq!(
            try_datagram(relay, destination, marker).as_deref(),
            Some(marker.as_slice()),
            "{}",
            log()
        );
        let events = log();
        let events = &events[before..];
        assert!(
            events.contains(reality_request) && events.contains(quic_request),
            "{events}"
        );
    }
    // The TLS underlay receives more ciphertext than one rustls read can
    // consume. Exercise that path with a bulk HTTP/2 REALITY stream.
    let proxies = format!(
        "  - {{name: p0, type: vless, server: 127.0.0.1, port: {reality_port}, uuid: {UUID}, tls: true, servername: cover.test, alpn: [h2], network: xhttp, {reality}, xhttp-opts: {{mode: auto, host: xhttp.local, path: '/data path', reuse-settings: {{}}}}}}\n"
    );
    let (running, _) = start_kernel(&proxies);
    assert_xhttp_bulk(running.proxy, target, &payload, &log);
    echo.join().unwrap();
}

fn assert_xhttp_bulk(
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
