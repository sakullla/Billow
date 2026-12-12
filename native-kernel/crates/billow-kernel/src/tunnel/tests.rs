//! Unit tests of the packet data plane that do not need a network peer.
//!
//! The end-to-end cases (TCP/UDP/DNS through a real listener) live in
//! `tests/ios_tunnel.rs`, because they start a kernel and real sockets.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::outbound::ipstack;

/// A free loopback port for the kernel's mixed listener. Every test gets its
/// own so the cases can run in parallel.
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    drop(listener);
    port
}

fn config() -> String {
    format!("mixed-port: {}\nrules:\n  - MATCH,DIRECT\n", free_port())
}

/// A private directory with a `config.yaml`, so `reload` reads the same file
/// the tunnel started from.
fn test_dir() -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "billow-tunnel-test-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn test_tunnel(options: TunnelOptions) -> Tunnel {
    let dir = test_dir();
    let yaml = config();
    std::fs::write(dir.join("config.yaml"), &yaml).expect("config.yaml");
    Tunnel::start(&yaml, dir, options, None).expect("tunnel starts")
}

fn ipv4(src: [u8; 4], dst: [u8; 4], protocol: u8, payload: &[u8]) -> Vec<u8> {
    ipstack::build_packet(IpAddr::from(src), IpAddr::from(dst), protocol, payload, 64)
        .expect("packet builds")
}

/// An IPv4 header with a non-zero fragment offset (the stack refuses it).
fn fragment() -> Vec<u8> {
    let mut packet = ipv4(
        [198, 18, 0, 2],
        [93, 184, 216, 34],
        ipstack::IPPROTO_UDP,
        &[0u8; 8],
    );
    packet[6] = 0x20; // fragment offset 4 (non-zero) -> refused
    packet
}

#[test]
fn unsupported_ipv4_protocol_is_answered_with_icmp_protocol_unreachable() {
    let tunnel = test_tunnel(TunnelOptions::default());
    // Protocol 47 (GRE) has no handler in this stack.
    let packet = ipv4([198, 18, 0, 2], [93, 184, 216, 34], 47, &[0u8; 8]);
    assert_eq!(
        tunnel.ingest(&packet),
        Ingest::Dropped("unsupported IP protocol")
    );
    assert_eq!(tunnel.stats().unsupported_protocols, 1);
    let mut out = vec![0u8; 4096];
    let count = tunnel.drain_into(&mut out, 8);
    assert_eq!(count, 1, "one ICMP error is owed");
    let length = u32::from_be_bytes([out[0], out[1], out[2], out[3]]) as usize;
    let reply = &out[4..4 + length];
    let parsed = ipstack::parse_ip_packet(reply).expect("ICMP packet");
    assert_eq!(parsed.protocol, 1);
    assert_eq!(
        (parsed.src, parsed.dst),
        (
            IpAddr::from([93, 184, 216, 34]),
            IpAddr::from([198, 18, 0, 2])
        )
    );
    assert_eq!(parsed.payload[0], 3, "ICMP destination unreachable");
    assert_eq!(parsed.payload[1], 2, "protocol unreachable");
    tunnel.stop();
}

#[test]
fn udp_link_broadcast_is_discarded_before_fake_ip_mapping() {
    let yaml = format!(
        "mixed-port: {}\ndns: {{enable: true, enhanced-mode: fake-ip, nameserver: ['rcode://name_error']}}\nrules: ['MATCH,REJECT']\n",
        free_port(),
    );
    let options = TunnelOptions {
        ipv4_broadcast: Some("198.18.0.3".parse().unwrap()),
        ..TunnelOptions::default()
    };
    let tunnel = Tunnel::start(&yaml, test_dir(), options, None).unwrap();
    let source = "198.18.0.1".parse().unwrap();
    for dst in ["198.18.0.3", "255.255.255.255"] {
        let packet =
            ipstack::build_udp_packet(source, dst.parse().unwrap(), 137, 137, b"discovery", 64)
                .unwrap();
        assert_eq!(
            tunnel.ingest(&packet),
            Ingest::Dropped("UDP link broadcast")
        );
    }
    assert_eq!(tunnel.stats().dropped_inbound, 2);
    assert_eq!(tunnel.stats().udp_flows, 0);
    let unicast = ipstack::build_udp_packet(
        source,
        "198.18.0.4".parse().unwrap(),
        137,
        137,
        b"unicast",
        64,
    )
    .unwrap();
    assert_eq!(tunnel.ingest(&unicast), Ingest::Accepted);
    tunnel.stop();
}

#[test]
fn udp_multicast_is_discarded_instead_of_relayed() {
    // GEOIP,LAN sends multicast DIRECT; a relayed copy would loop into the TUN.
    let yaml = format!("mixed-port: {}\nrules: ['GEOIP,LAN,DIRECT', 'MATCH,DIRECT']\n", free_port());
    let tunnel = Tunnel::start(&yaml, test_dir(), TunnelOptions::default(), None).unwrap();
    let cases = [
        ("fdfe:dcba:9876::1", "ff02::fb", 5353),
        ("fdfe:dcba:9876::1", "ff02::1:3", 5355),
        ("198.18.0.1", "224.0.0.251", 5353),
        ("198.18.0.1", "239.255.255.250", 1900),
    ];
    for (source, destination, port) in cases {
        let packet = ipstack::build_udp_packet(
            source.parse().unwrap(),
            destination.parse().unwrap(),
            50000,
            port,
            b"discovery",
            64,
        )
        .unwrap();
        assert_eq!(tunnel.ingest(&packet), Ingest::Dropped("UDP multicast"), "{destination}");
    }
    let stats = tunnel.stats();
    assert_eq!(stats.dropped_inbound, cases.len() as u64);
    assert_eq!(stats.udp_flows, 0);
    assert_eq!(stats.udp_datagrams, 0);
    tunnel.stop();
}

#[test]
fn fragments_are_refused_by_name_and_counted() {
    let tunnel = test_tunnel(TunnelOptions::default());
    assert_eq!(
        tunnel.ingest(&fragment()),
        Ingest::Dropped("unsupported or malformed IP packet")
    );
    let stats = tunnel.stats();
    assert_eq!(stats.fragments, 1);
    assert_eq!(stats.invalid_packets, 0);
    assert_eq!(tunnel.queued(), 0);
    tunnel.stop();
}

#[test]
fn icmp_is_counted_and_dropped() {
    let tunnel = test_tunnel(TunnelOptions::default());
    let packet = ipv4(
        [198, 18, 0, 2],
        [198, 18, 0, 1],
        1,
        &[8, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(tunnel.ingest(&packet), Ingest::Dropped("ICMP"));
    assert_eq!(tunnel.stats().icmp_dropped, 1);
    tunnel.stop();
}

#[test]
fn malformed_packet_is_counted_and_dropped() {
    let tunnel = test_tunnel(TunnelOptions::default());
    assert_eq!(
        tunnel.ingest(&[0x45, 0x00, 0x00]),
        Ingest::Dropped("unsupported or malformed IP packet")
    );
    assert_eq!(tunnel.stats().invalid_packets, 1);
    tunnel.stop();
}

#[test]
fn stray_tcp_segment_gets_a_reset() {
    let tunnel = test_tunnel(TunnelOptions::default());
    let segment = build_segment(
        IpAddr::from([198, 18, 0, 2]),
        IpAddr::from([93, 184, 216, 34]),
        51_000,
        443,
        100,
        0,
        FLAG_ACK,
        65_535,
        None,
        b"stray",
    );
    let packet = ipv4(
        [198, 18, 0, 2],
        [93, 184, 216, 34],
        ipstack::IPPROTO_TCP,
        &segment,
    );
    assert_eq!(tunnel.ingest(&packet), Ingest::Dropped("no such TCP flow"));
    let mut out = vec![0u8; 4096];
    assert_eq!(tunnel.drain_into(&mut out, 8), 1, "one RST is owed");
    let length = u32::from_be_bytes([out[0], out[1], out[2], out[3]]) as usize;
    let parsed = ipstack::parse_ip_packet(&out[4..4 + length]).expect("RST packet");
    let segment = crate::outbound::tcp::parse_segment(&out[4..4 + length]).expect("RST segment");
    assert_eq!(segment.flags & FLAG_RST, FLAG_RST);
    assert_eq!(
        (parsed.src, parsed.dst),
        (
            IpAddr::from([93, 184, 216, 34]),
            IpAddr::from([198, 18, 0, 2])
        )
    );
    assert_eq!(tunnel.stats().tcp_rejected, 1);
    tunnel.stop();
}

#[test]
fn drain_frames_records_and_leaves_the_rest_queued() {
    let tunnel = test_tunnel(TunnelOptions::default());
    for protocol in [47u8, 48u8, 50u8] {
        let packet = ipv4([198, 18, 0, 2], [93, 184, 216, 34], protocol, &[0u8; 8]);
        assert_eq!(
            tunnel.ingest(&packet),
            Ingest::Dropped("unsupported IP protocol")
        );
    }
    let mut out = vec![0u8; 4096];
    assert_eq!(tunnel.drain_into(&mut out, 2), 2);
    assert_eq!(tunnel.queued(), 1);
    assert_eq!(tunnel.drain_into(&mut out, 8), 1);
    assert_eq!(tunnel.queued(), 0);
    // A buffer that cannot hold the record leaves it queued.
    let packet = ipv4([198, 18, 0, 2], [93, 184, 216, 34], 47, &[0u8; 8]);
    let _ = tunnel.ingest(&packet);
    let mut tiny = [0u8; 8];
    assert_eq!(tunnel.drain_into(&mut tiny, 8), 0);
    assert_eq!(tunnel.queued(), 1);
    tunnel.stop();
}

#[test]
fn egress_queue_is_bounded() {
    let options = TunnelOptions {
        packet_queue: 2,
        ..TunnelOptions::default()
    };
    let tunnel = test_tunnel(options);
    for protocol in [47u8, 48u8, 50u8] {
        let packet = ipv4([198, 18, 0, 2], [93, 184, 216, 34], protocol, &[0u8; 8]);
        let _ = tunnel.ingest(&packet);
    }
    let stats = tunnel.stats();
    assert_eq!(stats.queued_packets, 2);
    assert_eq!(stats.dropped_egress, 1);
    tunnel.stop();
}

#[test]
fn downloaded_udp_bytes_include_replies_dropped_at_the_device_queue() {
    // No sink is installed, so the one-packet host queue is the device queue.
    let tunnel = test_tunnel(TunnelOptions { packet_queue: 1, ..TunnelOptions::default() });
    let inner = &tunnel.inner;
    let session = inner.session().unwrap();
    let key: UdpFlowKey = ("198.18.0.2:51000".parse().unwrap(), "127.0.0.1:53000".parse().unwrap());
    let mut state = UdpState::new(inner, mpsc::channel(1).0);
    let target = crate::rules::Target::new("", Some(key.1.ip()));
    let (_, id) = state.touch(inner, key, &target, tokio::time::Instant::now()).unwrap();
    let (replies, _receiver) = mpsc::channel(1);
    let sender = udp::ReplySender {
        inner: inner.clone(), flow: key, id, smart: None,
        fixed_traffic: None,
        counters: session.counters.clone(),
        epoch: inner.udp_epoch().unwrap(), replies,
    };
    let source = udp::ReplySource::verified(key.1);
    // Replies reach the device straight from the reader, without a
    // per-tunnel reply channel in between.
    assert!(sender.send(source, b"sent"));
    assert!(sender.send(source, b"dropped"));
    assert_eq!(tunnel.stats().udp_replies, 2);
    assert_eq!(tunnel.stats().queued_packets, 1);
    assert_eq!(tunnel.stats().dropped_egress, 1);
    assert_eq!(session.counters.bytes_down.load(Ordering::Relaxed), 11);
    assert_eq!(session.counters.unattributed_traffic().download, 11);
    tunnel.stop();
}

#[test]
fn reload_keeps_the_engine_running_and_resets_flows() {
    let tunnel = test_tunnel(TunnelOptions::default());
    let warnings = tunnel.reload().expect("reload from the same file");
    assert!(warnings.is_empty(), "{warnings:?}");
    let stats = tunnel.stats();
    assert_eq!(stats.reloads, 1);
    assert_eq!(stats.generation, 1);
    assert_eq!(stats.tcp_flows, 0);
    assert_eq!(stats.udp_flows, 0);
    // The tunnel still answers after the reload.
    let packet = ipv4([198, 18, 0, 2], [93, 184, 216, 34], 47, &[0u8; 8]);
    assert_eq!(
        tunnel.ingest(&packet),
        Ingest::Dropped("unsupported IP protocol")
    );
    tunnel.stop();
}

#[test]
fn sniffer_filters_read_the_latest_rule_provider_snapshot() {
    let dir = test_dir();
    let force_path = dir.join("force.txt");
    let skip_path = dir.join("skip.txt");
    let source_path = dir.join("source.txt");
    std::fs::write(&force_path, "original.test\n").unwrap();
    std::fs::write(&skip_path, "DOMAIN,blocked.test\nIP-CIDR,198.51.100.2/32,no-resolve\n").unwrap();
    std::fs::write(&source_path, "198.18.0.3/32\n").unwrap();
    let yaml = r#"
rule-providers:
  Force: {type: file, behavior: domain, format: text, path: force.txt}
  Skip: {type: file, behavior: classical, format: text, path: skip.txt}
  Source: {type: file, behavior: ipcidr, format: text, path: source.txt}
sniffer:
  enable: true
  sniff: {HTTP: {ports: [80], override-destination: true}, QUIC: {ports: [443]}}
  force-domain: ['rule-set:Force', '+.manual.test']
  skip-domain: ['rule-set:Skip', '*.literal.test']
  skip-src-address: ['192.0.2.0/24', 'rule-set:Source']
  skip-dst-address: ['rule-set:Skip', 'GeoIP:LAN']
"#;
    let tunnel = Tunnel::start(yaml, dir.clone(), TunnelOptions::default(), None).unwrap();
    let session = tunnel.inner.session().unwrap();
    let sniffer = &session.runtime.config.sniffer;
    let rules = &session.runtime.rules;
    let source = "198.18.0.2".parse().unwrap();
    let destination = "198.51.100.1".parse().unwrap();
    let blocked_source = "198.18.0.3".parse().unwrap();
    let blocked_destination = "198.51.100.2".parse().unwrap();
    let wants = |host| sniffer.wants_tcp(host, source, Some(destination), 80, false, rules);
    let wants_quic = |source, destination| sniffer.wants_quic("", source, Some(destination), 443, rules);
    let inspect = |host: &str| {
        let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
        sniffer.inspect_tcp(request.as_bytes(), 80, rules)
    };
    assert!(wants("original.test"));
    assert!(!wants("updated.test"));
    assert!(wants("sub.manual.test"));
    assert!(wants_quic(source, destination));
    assert!(!wants_quic(blocked_source, destination));
    assert!(!wants_quic(source, blocked_destination));
    assert!(!wants_quic("192.0.2.123".parse().unwrap(), destination));
    for address in ["127.0.0.1", "224.0.0.1", "0.0.0.0", "::1", "fe80::1"] {
        assert!(!wants_quic(source, address.parse().unwrap()), "GEOIP,LAN should match {address}");
    }
    assert!(!sniffer.wants_tcp("original.test", blocked_source, Some(destination), 80, false, rules));
    assert_eq!(inspect("blocked.test"), crate::sniff::Inspection::Skipped);
    assert_eq!(inspect("one.literal.test"), crate::sniff::Inspection::Skipped);
    assert_eq!(inspect("allowed.test"), crate::sniff::Inspection::Host("allowed.test".into(), true));

    std::fs::write(&force_path, "updated.test\n").unwrap();
    std::fs::write(&skip_path, "DOMAIN,allowed.test\nIP-CIDR,198.51.100.1/32\n").unwrap();
    std::fs::write(&source_path, "198.18.0.2/32\n").unwrap();
    session.runtime.providers.update_rule_provider("Force").unwrap();
    session.runtime.providers.update_rule_provider("Skip").unwrap();
    session.runtime.providers.update_rule_provider("Source").unwrap();
    assert!(!sniffer.wants_tcp("original.test", blocked_source, Some(blocked_destination), 80, false, rules));
    assert!(sniffer.wants_tcp("updated.test", blocked_source, Some(blocked_destination), 80, false, rules));
    assert!(wants_quic(blocked_source, blocked_destination));
    assert!(!wants_quic(source, blocked_destination));
    assert!(!wants_quic(blocked_source, destination));
    assert_eq!(inspect("blocked.test"), crate::sniff::Inspection::Host("blocked.test".into(), true));
    assert_eq!(inspect("allowed.test"), crate::sniff::Inspection::Skipped);
    tunnel.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn sniffer_filters_accept_empty_geosite_attribute_matches() {
    let dir = test_dir();
    std::fs::write(
        dir.join("known.yaml"),
        "key: known\ntags:\n  - name: existing\n    rules:\n      - domain: [known.test]\n",
    ).unwrap();
    let config = |filter| format!(
        r#"
mixed-port: {}
sniffer:
  enable: true
  sniff: {{HTTP: {{ports: [80]}}}}
  force-domain: ['geosite:{filter}']
  skip-domain: ['geosite:{filter}']
"#,
        free_port(),
    );
    let source = "198.18.0.2".parse().unwrap();
    let destination = "127.0.0.1".parse().unwrap();
    let request = b"GET / HTTP/1.1\r\nHost: known.test\r\n\r\n";
    for (filter, negated) in [("known@missing", false), ("!known@missing", true)] {
        let tunnel = Tunnel::start(&config(filter), dir.clone(), TunnelOptions::default(), None).unwrap();
        let session = tunnel.inner.session().unwrap();
        let sniffer = &session.runtime.config.sniffer;
        let rules = &session.runtime.rules;
        assert_eq!(sniffer.wants_tcp("known.test", source, Some(destination), 80, false, rules), negated);
        let expected = if negated {
            crate::sniff::Inspection::Skipped
        } else {
            crate::sniff::Inspection::Host("known.test".into(), true)
        };
        assert_eq!(sniffer.inspect_tcp(request, 80, rules), expected);
        let (domains, inverted) = session.runtime.providers.geodata().geosite_matcher(filter).unwrap();
        assert!(domains.is_empty());
        assert_eq!(inverted, negated);
        tunnel.stop();
    }
    // Use a readable local bundle to exercise the missing-category error offline.
    std::fs::write(
        dir.join("GeoSite.dat"),
        b"\x0a\x1b\x0a\x07fixture\x12\x10\x08\x03\x12\x0cfixture.test",
    )
    .unwrap();
    for filter in ["unknown@missing", "known/unknown@missing"] {
        let result = Tunnel::start(&config(filter), dir.clone(), TunnelOptions::default(), None);
        let error = result.err().expect("a missing GEOSITE category or tag rejects startup");
        assert!(error.contains(filter), "{error}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn sniffer_filters_preserve_explicit_no_destination_override() {
    let dir = test_dir();
    for settings in [
        "override-destination: false\n  sniff: {HTTP: {ports: [80]}}",
        "sniff: {HTTP: {ports: [80], override-destination: false}}",
        "sniff: {HTTP: {override-destination: false}}",
        "override-destination: false\n  sniff: {}\n  sniffing: [HTTP]",
    ] {
        let yaml = format!("sniffer:\n  enable: true\n  {settings}\n");
        let tunnel = Tunnel::start(&yaml, dir.clone(), TunnelOptions::default(), None).unwrap();
        let session = tunnel.inner.session().unwrap();
        let request = b"GET / HTTP/1.1\r\nHost: known.test\r\n\r\n";
        assert_eq!(
            session.runtime.config.sniffer.inspect_tcp(request, 80, &session.runtime.rules),
            crate::sniff::Inspection::Host("known.test".into(), false),
        );
        assert_eq!(
            session.runtime.config.sniffer.inspect_tcp(request, 8080, &session.runtime.rules),
            crate::sniff::Inspection::NoHost,
        );
        tunnel.stop();
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn stats_are_serialisable_and_count_the_basics() {
    let tunnel = test_tunnel(TunnelOptions::default());
    let packet = ipv4([198, 18, 0, 2], [93, 184, 216, 34], 47, &[0u8; 8]);
    let _ = tunnel.ingest(&packet);
    let stats = tunnel.stats();
    assert_eq!(stats.in_packets, 1);
    assert_eq!(stats.in_bytes, packet.len() as u64);
    assert_eq!(stats.out_packets, 1);
    assert!(stats.queue_high >= 1);
    tunnel.stop();
}

#[test]
fn tcp_mss_follows_the_tunnel_mtu() {
    let tunnel = test_tunnel(TunnelOptions {
        mtu: 1400,
        ..TunnelOptions::default()
    });
    assert_eq!(tunnel.inner.mss(IpAddr::from([1, 2, 3, 4])), 1360);
    assert_eq!(
        tunnel.inner.mss(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
        1340
    );
    tunnel.stop();
}

#[test]
fn udp_flow_limit_drops_new_flows() {
    let options = TunnelOptions {
        max_udp_flows: 0,
        ..TunnelOptions::default()
    };
    let tunnel = test_tunnel(options);
    let datagram = ipstack::build_udp_packet(
        IpAddr::from([198, 18, 0, 2]),
        IpAddr::from([93, 184, 216, 34]),
        51_000,
        53,
        b"query",
        64,
    )
    .expect("datagram builds");
    // DNS hijack is off here (`dns.enable` is false), so it reaches the UDP
    // task and is refused by the flow limit.
    assert_eq!(tunnel.ingest(&datagram), Ingest::Accepted);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let stats = tunnel.stats();
        if stats.dropped_inbound >= 1 || std::time::Instant::now() > deadline {
            assert!(stats.dropped_inbound >= 1, "{stats:?}");
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    tunnel.stop();
}

#[test]
fn egress_flush_groups_only_ready_packets_in_order() {
    for (count, sizes) in [(0u8, vec![]), (1, vec![1]), (65, vec![32, 32, 1])] {
        let mut calls = Vec::new();
        let mut next = 0;
        emit_ready((0..count).map(|n| vec![n]), |packets| {
            calls.push(packets.len());
            for packet in packets {
                assert_eq!(packet.as_slice(), &[next]);
                next += 1;
            }
        });
        assert_eq!(calls, sizes);
    }
}

#[test]
fn egress_callback_receives_packets() {
    struct Collector(Mutex<Vec<Vec<u8>>>);
    impl PacketSink for Collector {
        fn emit(&self, packet: &[u8]) -> bool {
            self.0.lock().unwrap().push(packet.to_vec());
            true
        }
    }
    let sink = Arc::new(Collector(Mutex::new(Vec::new())));
    let tunnel = Tunnel::start(
        &config(),
        PathBuf::from("."),
        TunnelOptions::default(),
        Some(sink.clone()),
    )
    .expect("tunnel starts");
    let packet = ipv4([198, 18, 0, 2], [93, 184, 216, 34], 47, &[0u8; 8]);
    let _ = tunnel.ingest(&packet);
    assert_eq!(sink.0.lock().unwrap().len(), 1);
    assert_eq!(tunnel.queued(), 0, "the callback path does not queue");
    assert_eq!(tunnel.stats().out_packets, 1);
    tunnel.stop();
    tunnel.inner.emit(vec![0x45; 20]);
    assert_eq!(sink.0.lock().unwrap().len(), 1, "the stopped callback is detached");
}

#[test]
fn device_source_addresses_are_kept() {
    // A closed-port RST echoes the device 4-tuple, not a placeholder.
    let tunnel = test_tunnel(TunnelOptions::default());
    let segment = build_segment(
        IpAddr::from([198, 18, 0, 9]),
        IpAddr::from([93, 184, 216, 34]),
        12_345,
        8080,
        7,
        0,
        FLAG_ACK,
        65_535,
        None,
        b"",
    );
    let packet = ipv4(
        [198, 18, 0, 9],
        [93, 184, 216, 34],
        ipstack::IPPROTO_TCP,
        &segment,
    );
    let _ = tunnel.ingest(&packet);
    let mut out = vec![0u8; 4096];
    assert_eq!(tunnel.drain_into(&mut out, 8), 1);
    let length = u32::from_be_bytes([out[0], out[1], out[2], out[3]]) as usize;
    let segment = crate::outbound::tcp::parse_segment(&out[4..4 + length]).expect("RST segment");
    assert_eq!(segment.src, IpAddr::from([93, 184, 216, 34]));
    assert_eq!(segment.src_port, 8080);
    assert_eq!(segment.dst, IpAddr::from([198, 18, 0, 9]));
    assert_eq!(segment.dst_port, 12_345);
    let _ = SocketAddr::from(([198, 18, 0, 9], 12_345));
    tunnel.stop();
}
