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
            ", session-placement: header, session-key: session-id",
            ", download-settings: {server: localhost, host: xhttp.local, headers: {X-Download: '1'}}",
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
            ", session-placement: query, seq-placement: header, uplink-data-placement: header, uplink-data-key: record, sc-max-each-post-bytes: '8192'",
            ", uplink-chunk-size: '700-768', sc-min-posts-interval-ms: '1'",
        ),
        (
            "packet-up",
            true,
            false,
            "",
            ", session-placement: cookie, seq-placement: query, uplink-data-placement: cookie, uplink-data-key: record, x-padding-obfs-mode: true, x-padding-placement: header, x-padding-header: x-loc-padding, x-padding-bytes: '80-96', sc-max-each-post-bytes: '8192'",
            ", uplink-chunk-size: '1024', uplink-http-method: PUT",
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
            ", uplink-data-placement: header, uplink-data-key: record, sc-max-each-post-bytes: '8192'",
            ", sc-min-posts-interval-ms: '1'",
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
