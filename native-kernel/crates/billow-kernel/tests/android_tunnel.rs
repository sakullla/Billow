//! End-to-end tests of the Android VpnService data plane (`feature = "android-vpn"`).
//!
//! A `UnixDatagram` pair plays the boundary the VpnService crosses: one end is
//! the TUN fd handed to [`AndroidVpn`] (many kernels implement a TUN as a
//! packet-oriented descriptor; a datagram socket preserves packet boundaries
//! the same way), the other end is the device. The tests write whole IP
//! packets and read the packets the engine emits, so the fd plumbing, the
//! bounded writer queue and the shared T7 TCP/UDP/DNS paths are all exercised
//! without an Android device.

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, IntoRawFd, RawFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use billow_kernel::android_vpn::{AndroidVpn, AndroidVpnOptions};
use billow_kernel::outbound::ipstack;
use billow_kernel::outbound::tcp::{
    parse_segment, TcpSegment, FLAG_ACK, FLAG_FIN, FLAG_PSH, FLAG_RST, FLAG_SYN,
};
use billow_kernel::tunnel::TunnelOptions;

/// Device address the VpnService builder assigns to the app side.
const DEVICE_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
const CONTROLLER_SECRET: &str = "android-tun-test";

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    drop(listener);
    port
}

fn direct_config() -> String {
    format!("mixed-port: {}\nrules:\n  - MATCH,DIRECT\n", free_port())
}

fn controller_config() -> (String, u16) {
    let port = free_port();
    (format!("external-controller: 127.0.0.1:{port}\nsecret: {CONTROLLER_SECRET}\nrules: [\"MATCH,DIRECT\"]\n"), port)
}

fn controller_get(port: u16, path: &str) -> std::io::BufReader<TcpStream> {
    use std::io::BufRead;

    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("controller connection");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(stream, "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {CONTROLLER_SECRET}\r\nConnection: close\r\n\r\n").unwrap();
    let mut reader = std::io::BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.starts_with("HTTP/1.1 200"), "{line}");
    while line != "\r\n" {
        line.clear();
        assert_ne!(reader.read_line(&mut line).unwrap(), 0);
    }
    reader
}

fn patch_inbound_config(port: u16, body: serde_json::Value) {
    let body = body.to_string();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("controller connection");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(stream,
        "PATCH /configs HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {CONTROLLER_SECRET}\r\n\
         Connection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len(),
    ).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 204"), "{response}");
}

fn assert_controller_totals(port: u16, upload: u64, download: u64) {
    let totals: serde_json::Value = serde_json::from_reader(controller_get(port, "/connections")).unwrap();
    assert_eq!(
        (totals["uploadTotal"].as_u64(), totals["downloadTotal"].as_u64()),
        (Some(upload), Some(download)),
        "{totals}"
    );
}

fn test_dir(tag: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "billow-android-vpn-{}-{tag}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

#[allow(clippy::too_many_arguments)]
fn tcp_packet(
    src: IpAddr,
    dst: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut segment = Vec::with_capacity(20 + payload.len());
    segment.extend_from_slice(&src_port.to_be_bytes());
    segment.extend_from_slice(&dst_port.to_be_bytes());
    segment.extend_from_slice(&seq.to_be_bytes());
    segment.extend_from_slice(&ack.to_be_bytes());
    segment.push(5 << 4);
    segment.push(flags);
    segment.extend_from_slice(&65_535u16.to_be_bytes());
    segment.extend_from_slice(&[0, 0]);
    segment.extend_from_slice(&[0, 0]);
    segment.extend_from_slice(payload);
    let checksum = ipstack::transport_checksum(src, dst, ipstack::IPPROTO_TCP, &segment);
    segment[16..18].copy_from_slice(&checksum.to_be_bytes());
    ipstack::build_packet(src, dst, ipstack::IPPROTO_TCP, &segment, 64).expect("packet")
}

/// The VpnService side of the fd plus the device socket.
struct Device {
    vpn: AndroidVpn,
    /// The raw number handed to `AndroidVpn` (it owns and closes it).
    fd: RawFd,
    peer: std::os::unix::net::UnixDatagram,
    dir: PathBuf,
    next_port: AtomicU16,
}

impl Device {
    fn start(config: &str, options: TunnelOptions) -> Device {
        Self::start_with_send_buffer(config, options, None)
    }

    fn start_with_send_buffer(
        config: &str,
        options: TunnelOptions,
        send_buffer: Option<libc::c_int>,
    ) -> Device {
        let dir = test_dir("tunnel");
        std::fs::write(dir.join("config.yaml"), config).expect("config.yaml");
        let (host, peer) = std::os::unix::net::UnixDatagram::pair().expect("socketpair");
        host.set_nonblocking(true).expect("VpnService nonblocking fd");
        if let Some(size) = send_buffer {
            assert_eq!(
                unsafe { libc::setsockopt(
                    host.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&size as *const libc::c_int).cast(),
                    std::mem::size_of_val(&size) as libc::socklen_t,
                ) },
                0
            );
        }
        peer.set_read_timeout(Some(Duration::from_millis(200)))
            .expect("read timeout");
        let fd = host.into_raw_fd();
        let vpn = AndroidVpn::start(
            fd,
            config,
            dir.clone(),
            AndroidVpnOptions {
                tunnel: options,
                ..AndroidVpnOptions::default()
            },
        )
        .expect("android tunnel starts");
        Device {
            vpn,
            fd,
            peer,
            dir,
            next_port: AtomicU16::new(40_000),
        }
    }

    fn next_port(&self) -> u16 {
        self.next_port.fetch_add(1, Ordering::Relaxed)
    }

    fn send(&self, packet: &[u8]) {
        self.peer.send(packet).expect("device packet written");
    }

    fn send_tcp(
        &self,
        src_port: u16,
        dst: SocketAddr,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) {
        self.send(&tcp_packet(
            DEVICE_IP,
            dst.ip(),
            src_port,
            dst.port(),
            seq,
            ack,
            flags,
            payload,
        ));
    }

    fn tcp_packets(&self) -> Vec<Vec<u8>> {
        self.wait_for(|packets| {
            packets.iter().any(|packet| {
                ipstack::parse_ip_packet(packet).map(|parsed| parsed.protocol)
                    == Ok(ipstack::IPPROTO_TCP)
            })
        })
    }

    fn wait_tcp(&self, device_port: u16, target: SocketAddr, flags: u8) -> Vec<Vec<u8>> {
        self.wait_for(|packets| packet_for(packets, device_port, target, flags).is_some())
    }

    /// Collects emitted packets until `predicate` accepts the set.
    fn wait_for(&self, predicate: impl Fn(&[Vec<u8>]) -> bool) -> Vec<Vec<u8>> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut packets: Vec<Vec<u8>> = Vec::new();
        loop {
            if predicate(&packets) {
                return packets;
            }
            if Instant::now() > deadline {
                panic!(
                    "timed out waiting for an emitted packet; got {} packets",
                    packets.len()
                );
            }
            let mut buffer = vec![0u8; 65_535];
            match self.peer.recv(&mut buffer) {
                Ok(length) => packets.push(buffer[..length].to_vec()),
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut =>
                {
                    continue
                }
                Err(error) => panic!("device read failed: {error}"),
            }
        }
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        self.vpn.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn packet_for<'a>(
    packets: &'a [Vec<u8>],
    device_port: u16,
    target: SocketAddr,
    flags: u8,
) -> Option<TcpSegment<'a>> {
    packets
        .iter()
        .filter_map(|packet| parse_segment(packet).ok())
        .find(|segment| {
            segment.flags & flags == flags
                && segment.dst_port == device_port
                && segment.src_port == target.port()
                && segment.dst == DEVICE_IP
        })
}

#[test]
fn tcp_stream_crosses_the_fd_in_both_directions_during_lan_switch() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let target = listener.local_addr().expect("addr");
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("accept");
        let mut buffer = [0u8; 64];
        let read = socket.read(&mut buffer).expect("read");
        assert_eq!(&buffer[..read], b"ping");
        socket.write_all(b"response").expect("write");
        let _ = socket.shutdown(std::net::Shutdown::Write);
        read
    });

    let reservation = TcpListener::bind("127.0.0.1:0").expect("mixed listener port");
    let mixed = reservation.local_addr().unwrap().port();
    let (config, controller) = controller_config();
    let config = format!("{config}mixed-port: {mixed}\nallow-lan: false\nbind-address: 127.0.0.1\n");
    drop(reservation);
    let device = Device::start(&config, TunnelOptions::default());
    let port = device.next_port();
    device.send_tcp(port, target, 1000, 0, FLAG_SYN, &[]);
    let packets = device.tcp_packets();
    let syn_ack = packet_for(&packets, port, target, FLAG_SYN | FLAG_ACK).expect("SYN-ACK");
    let our_iss = syn_ack.seq;
    assert_eq!(syn_ack.ack, 1001);
    assert_eq!(syn_ack.dst, DEVICE_IP);
    assert_eq!(syn_ack.dst_port, port);
    let device_next = 1001u32;

    patch_inbound_config(controller, serde_json::json!({ "allow-lan": true, "bind-address": "*" }));
    let enabled: serde_json::Value = serde_json::from_reader(controller_get(controller, "/configs")).unwrap();
    assert_eq!(enabled["allow-lan"], true);
    assert_eq!(enabled["bind-address"], "0.0.0.0");
    assert_eq!(enabled["mixed-port"], mixed);
    device.send_tcp(
        port,
        target,
        device_next,
        our_iss.wrapping_add(1),
        FLAG_ACK | FLAG_PSH,
        b"ping",
    );
    let packets = device.wait_for(|packets| {
        packets.iter().any(|packet| {
            parse_segment(packet)
                .map(|segment| segment.payload == b"response")
                .unwrap_or(false)
        })
    });
    let echo = packets
        .iter()
        .filter_map(|packet| parse_segment(packet).ok())
        .find(|segment| segment.payload == b"response")
        .expect("echo crosses the fd");
    assert_eq!(echo.dst, DEVICE_IP);
    assert_eq!(echo.dst_port, port);
    assert_eq!(echo.src_port, target.port());

    assert_controller_totals(controller, 4, 8);
    let replacement = free_port();
    patch_inbound_config(controller, serde_json::json!({
        "allow-lan": false, "bind-address": "127.0.0.1", "mixed-port": replacement,
        "authentication": ["u:secret"], "lan-allowed-ips": ["127.0.0.0/8"],
    }));
    let disabled: serde_json::Value = serde_json::from_reader(controller_get(controller, "/configs")).unwrap();
    assert_eq!(disabled["allow-lan"], false);
    assert_eq!(disabled["bind-address"], "127.0.0.1");
    assert_eq!(disabled["mixed-port"], replacement);
    assert_eq!(disabled["authentication"], serde_json::json!(["u:secret"]));
    assert_eq!(disabled["lan-allowed-ips"], serde_json::json!(["127.0.0.0/8"]));
    device.send_tcp(
        port,
        target,
        device_next.wrapping_add(4),
        echo.seq.wrapping_add(8),
        FLAG_ACK,
        &[],
    );
    device.send_tcp(
        port,
        target,
        device_next.wrapping_add(4),
        echo.seq.wrapping_add(8),
        FLAG_FIN | FLAG_ACK,
        &[],
    );
    let read = server.join().expect("server finishes");
    assert_eq!(read, 4);

    let stats = device.vpn.stats();
    assert_eq!(stats.tunnel.tcp_opened, 1, "{stats:?}");
    assert!(stats.tunnel.out_packets >= 3, "{stats:?}");
    // The SYN and the data segment must have crossed the fd; later ACK/FIN
    // packets may still be in flight when the echo returns.
    assert!(stats.fd.reads >= 2, "{stats:?}");
    assert!(stats.fd.written >= 3, "{stats:?}");
    assert_eq!(stats.fd.dropped, 0, "{stats:?}");
    device.send_tcp(
        port,
        target,
        device_next.wrapping_add(5),
        echo.seq.wrapping_add(8),
        FLAG_RST,
        &[],
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    while device.vpn.stats().tunnel.tcp_flows != 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(device.vpn.stats().tunnel.tcp_flows, 0);
    assert_controller_totals(controller, 4, 8);
}

#[test]
fn tcp_fin_delivers_its_payload_before_upstream_eof() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let target = listener.local_addr().expect("addr");
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("accept");
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let mut request = Vec::new();
        socket.read_to_end(&mut request).expect("read through EOF");
        socket.write_all(b"received").expect("reply after EOF");
        request
    });

    let device = Device::start(&direct_config(), TunnelOptions::default());
    let port = device.next_port();
    device.send_tcp(port, target, 1000, 0, FLAG_SYN, &[]);
    let packets = device.wait_tcp(port, target, FLAG_SYN | FLAG_ACK);
    let syn_ack = packet_for(&packets, port, target, FLAG_SYN | FLAG_ACK).expect("SYN-ACK");
    device.send_tcp(
        port,
        target,
        syn_ack.ack,
        syn_ack.seq.wrapping_add(1),
        FLAG_ACK,
        &[],
    );
    device.send_tcp(
        port,
        target,
        syn_ack.ack,
        syn_ack.seq.wrapping_add(1),
        FLAG_FIN | FLAG_ACK,
        b"final data",
    );

    assert_eq!(server.join().expect("server finishes"), b"final data");
    device.wait_for(|packets| {
        packets.iter().any(|packet| {
            parse_segment(packet).is_ok_and(|segment| segment.payload == b"received")
        })
    });
}

#[test]
fn udp_datagrams_cross_the_fd_in_both_directions() {
    use std::io::BufRead;

    let server = UdpSocket::bind("127.0.0.1:0").expect("bind");
    let target = server.local_addr().expect("addr");
    let echo = std::thread::spawn(move || {
        let mut buffer = [0u8; 128];
        let (read, from) = server.recv_from(&mut buffer).expect("recv");
        assert_eq!(&buffer[..read], b"pong");
        server.send_to(b"udp reply", from).expect("send");
        read
    });

    let (config, controller) = controller_config();
    let config = format!(
        "{}profile: {{x-billow-profile-id: p1, x-billow-profile-name: 日常}}\n\
         proxies: [{{name: local, type: direct}}]\n\
         proxy-groups: [{{name: fixed, type: select, proxies: [local]}}]\n",
        config.replace("MATCH,DIRECT", "MATCH,fixed")
    );
    let device = Device::start(&config, TunnelOptions::default());
    let mut traffic = controller_get(controller, "/traffic?summary=true");
    let mut sample = || -> serde_json::Value {
        let mut line = String::new();
        traffic.read_line(&mut line).expect("traffic chunk length");
        let length = usize::from_str_radix(line.trim(), 16).unwrap();
        let mut bytes = vec![0; length];
        traffic.read_exact(&mut bytes).unwrap();
        line.clear();
        traffic.read_line(&mut line).expect("traffic chunk boundary");
        assert_eq!(line, "\r\n");
        serde_json::from_slice(&bytes).unwrap()
    };
    let first = sample();
    assert_eq!(first["upTotal"], 0);
    assert_eq!(first["connectionCount"], 0);
    let port = device.next_port();
    let query = ipstack::build_udp_packet(DEVICE_IP, target.ip(), port, target.port(), b"pong", 64)
        .expect("packet");
    device.send(&query);
    let packets = device.wait_for(|packets| {
        packets.iter().any(|packet| {
            ipstack::parse_ip_packet(packet).map(|parsed| parsed.protocol)
                == Ok(ipstack::IPPROTO_UDP)
        })
    });
    let reply = packets
        .iter()
        .find_map(|packet| ipstack::parse_ip_packet(packet).ok())
        .expect("UDP reply");
    assert_eq!(reply.protocol, ipstack::IPPROTO_UDP);
    assert_eq!(reply.src, target.ip());
    assert_eq!(reply.dst, DEVICE_IP);
    let udp = ipstack::parse_udp(&reply).expect("UDP datagram");
    assert_eq!(udp.payload, b"udp reply");
    assert_eq!(udp.dst_port, port);
    assert_eq!(udp.src_port, target.port());
    assert_eq!(echo.join().expect("echo"), 4);

    let stats = device.vpn.stats();
    assert_eq!(stats.tunnel.udp_flows, 1, "{stats:?}");
    assert_eq!(stats.tunnel.udp_replies, 1, "{stats:?}");
    assert_eq!(stats.fd.dropped, 0, "{stats:?}");
    assert_controller_totals(controller, 4, 9);
    let active = sample();
    assert_eq!(active["upTotal"], 4);
    assert_eq!(active["downTotal"], 9);
    // The direct UDP fast path forwards bytes without a tracked connection.
    assert_eq!(active["connectionCount"], 0);
    assert!(active["up"].as_u64().is_some_and(|up| up > 0), "{active}");
    assert!(active["down"].as_u64().is_some_and(|down| down > 0), "{active}");
    let idle = sample();
    assert_eq!(idle["up"], 0);
    assert_eq!(idle["down"], 0);
    assert_eq!(idle["upTotal"], 4);
    assert_eq!(idle["downTotal"], 9);
    let grouped = || {
        serde_json::from_reader::<_, serde_json::Value>(controller_get(
            controller, "/connections?traffic=true&byChain=true&independent=true",
        )).unwrap()
    };
    let sample = grouped();
    assert_eq!(sample["unattributed"], serde_json::json!({"upload": 0, "download": 0}));
    assert_eq!(sample["connections"], serde_json::json!([{
        "id": "chain-0", "chains": ["local", "fixed"], "profile": {"id": "p1", "name": "日常"},
        "upload": 4, "download": 9
    }]));
    device.vpn.reload().unwrap();
    assert_eq!(device.vpn.stats().tunnel.udp_flows, 0);
    assert_eq!(grouped(), sample);
}

#[test]
fn ipv6_follows_the_live_policy_on_the_same_android_fd() {
    let (config, controller) = controller_config();
    let device = Device::start(&format!("ipv6: false\n{config}"), TunnelOptions::default());
    let ipv4 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let ipv6 = UdpSocket::bind("[::1]:0").unwrap();
    let target = ipv6.local_addr().unwrap();
    let source = "fdfe:dcba:9876::1".parse::<IpAddr>().unwrap();
    let udp = ipstack::build_udp_packet(source, target.ip(), device.next_port(), target.port(), b"ipv6", 64).unwrap();
    let tcp = tcp_packet(source, target.ip(), device.next_port(), target.port(), 1, 0, FLAG_SYN, &[]);

    let assert_no_route = |packet: &[u8]| {
        device.send(packet);
        let packets = device.wait_for(|packets| !packets.is_empty());
        let reply = ipstack::parse_ip_packet(&packets[0]).unwrap();
        assert_eq!(reply.dst, source);
        assert_eq!(reply.src, "fdfe:dcba:9876::2".parse::<IpAddr>().unwrap());
        assert_eq!(reply.protocol, ipstack::IPPROTO_ICMPV6);
        assert!(ipstack::transport_checksum_valid(reply.src, reply.dst, reply.protocol, reply.payload));
        assert_eq!(&reply.payload[..2], &[1, 0]);
        assert_eq!(&reply.payload[8..], packet);
    };
    assert_no_route(&udp);
    assert_no_route(&tcp);
    assert_eq!(device.vpn.stats().tunnel.tcp_flows, 0);
    assert_eq!(device.vpn.stats().tunnel.udp_flows, 0);

    let v4_target = ipv4.local_addr().unwrap();
    let v4 = ipstack::build_udp_packet(DEVICE_IP, v4_target.ip(), device.next_port(), v4_target.port(), b"ipv4", 64).unwrap();
    let echo = |socket: &UdpSocket, packet: &[u8], expected: &[u8]| {
        socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        device.send(packet);
        let mut buf = [0; 16];
        let (read, peer) = socket.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..read], expected);
        socket.send_to(expected, peer).unwrap();
        let packets = device.wait_for(|packets| !packets.is_empty());
        let reply = ipstack::parse_ip_packet(&packets[0]).unwrap();
        assert_eq!(ipstack::parse_udp(&reply).unwrap().payload, expected);
    };
    echo(&ipv4, &v4, b"ipv4");

    patch_inbound_config(controller, serde_json::json!({"ipv6": true}));
    echo(&ipv6, &udp, b"ipv6");
    patch_inbound_config(controller, serde_json::json!({"ipv6": false}));
    assert_no_route(&udp);
    echo(&ipv4, &v4, b"ipv4");
    assert_controller_totals(controller, 12, 12);
}

#[cfg(target_os = "linux")]
#[test]
fn a_packet_exceeding_the_fd_send_limit_does_not_stop_the_vpn() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let target = server.local_addr().unwrap();
    let echo = std::thread::spawn(move || {
        let mut buffer = [0u8; 16];
        let (_, from) = server.recv_from(&mut buffer).unwrap();
        server.send_to(&[7; 8192], from).unwrap();
        let (read, from) = server.recv_from(&mut buffer).unwrap();
        server.send_to(&buffer[..read], from).unwrap();
    });
    let device = Device::start_with_send_buffer(&direct_config(), TunnelOptions::default(), Some(2048));
    let port = device.next_port();
    let query = ipstack::build_udp_packet(DEVICE_IP, target.ip(), port, target.port(), b"ping", 64).unwrap();
    device.send(&query);
    let deadline = Instant::now() + Duration::from_secs(2);
    while device.vpn.stats().fd.write_errors == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    let deadline = Instant::now() + Duration::from_secs(1);
    while device.vpn.stats().fd.dropped == 0 && device.vpn.stats().running
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(2));
    }
    let stats = device.vpn.stats();
    assert_eq!(stats.fd.write_errors, 1, "{stats:?}");
    assert!(stats.running, "{stats:?}");
    assert_eq!(stats.fd.dropped, 1, "{stats:?}");
    device.send(&query);
    let packets = device.wait_for(|packets| !packets.is_empty());
    let packet = ipstack::parse_ip_packet(&packets[0]).unwrap();
    assert_eq!(ipstack::parse_udp(&packet).unwrap().payload, b"ping");
    echo.join().unwrap();
}

#[test]
fn dns_queries_are_hijacked_and_answered_through_the_fd() {
    let upstream = UdpSocket::bind("127.0.0.1:0").expect("bind");
    let upstream_addr = upstream.local_addr().expect("addr");
    let resolver = std::thread::spawn(move || {
        let mut buffer = [0u8; 512];
        let (read, from) = upstream.recv_from(&mut buffer).expect("recv");
        assert_eq!(buffer[11], 1);
        assert!(buffer[..read].ends_with(&[
            0, 0, 41, 5, 120, 0, 0, 128, 0, 0, 12, 0, 8, 0, 8, 0, 1, 25, 0, 192, 0, 2, 0,
        ]));
        let mut answer = buffer[..read].to_vec();
        answer[2] |= 0x80; // QR
        answer[3] = (answer[3] & 0xf0) | 3; // NXDOMAIN
        upstream.send_to(&answer, from).expect("send");
    });
    let config = format!(
        "mixed-port: {}\ndns:\n  enable: true\n  nameserver:\n    - 'udp://{}#ecs=192.0.2.23/25&ecs-override=true'\nrules:\n  - MATCH,DIRECT\n",
        free_port(),
        upstream_addr
    );
    let device = Device::start(&config, TunnelOptions::default());
    let port = device.next_port();
    let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
    query.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e']);
    query.extend_from_slice(&[3, b'c', b'o', b'm', 0]);
    query.extend_from_slice(&[0, 1, 0, 1]);
    query.extend_from_slice(&[
        0, 0, 41, 5, 120, 0, 0, 128, 0, 0, 11, 0, 8, 0, 7, 0, 1, 24, 0, 198, 51, 100,
    ]);
    // The VpnService builder configures 172.19.0.2 as the device resolver.
    let dns_addr = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2));
    let packet =
        ipstack::build_udp_packet(DEVICE_IP, dns_addr, port, 53, &query, 64).expect("packet");
    device.send(&packet);
    let packets = device.wait_for(|packets| {
        packets.iter().any(|packet| {
            ipstack::parse_ip_packet(packet)
                .map(|parsed| parsed.protocol == ipstack::IPPROTO_UDP && parsed.src == dns_addr)
                .unwrap_or(false)
        })
    });
    let reply = packets
        .iter()
        .filter_map(|packet| ipstack::parse_ip_packet(packet).ok())
        .find(|parsed| parsed.protocol == ipstack::IPPROTO_UDP && parsed.src == dns_addr)
        .expect("DNS reply");
    let udp = ipstack::parse_udp(&reply).expect("DNS datagram");
    assert_eq!(udp.dst_port, port);
    assert_eq!(udp.src_port, 53);
    assert_eq!(&udp.payload[..2], &[0x12, 0x34]);
    assert_eq!(udp.payload[3] & 0x0f, 3);
    assert_eq!(udp.payload[11], 1);
    assert!(udp.payload.ends_with(&[0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]));
    resolver.join().expect("resolver finishes");
    let stats = device.vpn.stats();
    assert_eq!(stats.tunnel.dns_queries, 1, "{stats:?}");
}

#[test]
fn tcp_dns_drains_complete_frames_before_fin_under_backpressure() {
    let config = format!(
        "mixed-port: {}\nhosts:\n  test.example: [192.0.2.1, 192.0.2.2, 192.0.2.3, 192.0.2.4]\ndns:\n  enable: true\n  use-hosts: true\n  nameserver: ['127.0.0.1:9']\nrules:\n  - MATCH,DIRECT\n",
        free_port(),
    );
    let device = Device::start(&config, TunnelOptions { tcp_buffer_limit: Some(64), ..TunnelOptions::default() });
    let port = device.next_port();
    let target = "172.19.0.2:53".parse().expect("VPN DNS address");
    device.send_tcp(port, target, 1000, 0, FLAG_SYN, &[]);
    let packets = device.wait_tcp(port, target, FLAG_SYN | FLAG_ACK);
    let syn_ack = packet_for(&packets, port, target, FLAG_SYN | FLAG_ACK).expect("SYN-ACK");

    let query = b"\x00\x1e\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04test\x07example\x00\x00\x01\x00\x01";
    let mut next = syn_ack.seq.wrapping_add(1);
    device.send_tcp(port, target, syn_ack.ack, next, FLAG_ACK | FLAG_PSH, &query[..1]);
    device.wait_for(|packets| {
        packet_for(packets, port, target, FLAG_ACK).is_some_and(|ack| ack.ack == syn_ack.ack + 1)
    });
    let mut batch = query[1..].to_vec();
    let mut second = *query;
    second[3] = 0x35;
    batch.extend(second);
    batch.push(0); // EOF in the middle of a third length prefix.
    device.send_tcp(
        port,
        target,
        syn_ack.ack + 1,
        next,
        FLAG_FIN | FLAG_ACK,
        &batch,
    );
    let client_next = syn_ack.ack + 2 + batch.len() as u32;
    let mut replies = Vec::new();
    loop {
        let is_reply = |segment: &TcpSegment<'_>| {
            segment.dst_port == port && segment.src_port == target.port() && segment.seq == next
                && (!segment.payload.is_empty() || segment.flags & (FLAG_FIN | FLAG_RST) != 0)
        };
        let packets = device.wait_for(|packets| {
            packets.iter().filter_map(|packet| parse_segment(packet).ok()).any(|segment| is_reply(&segment))
        });
        let segment = packets.iter().filter_map(|packet| parse_segment(packet).ok()).find(is_reply).unwrap();
        assert_eq!(segment.flags & FLAG_RST, 0);
        replies.extend_from_slice(segment.payload);
        let fin = segment.flags & FLAG_FIN != 0;
        next = next.wrapping_add(segment.payload.len() as u32 + u32::from(fin));
        device.send_tcp(port, target, client_next, next, FLAG_ACK, &[]);
        if fin { break; }
    }
    let mut raw = replies.as_slice();
    for id in [0x34, 0x35] {
        let length = usize::from(u16::from_be_bytes([raw[0], raw[1]]));
        assert!(length > 64 && raw.len() >= 2 + length, "incomplete DNS answer");
        let (reply, remaining) = raw[2..].split_at(length);
        assert_eq!(&reply[..2], &[0x12, id]);
        assert_eq!(&reply[6..8], &[0, 4]);
        raw = remaining;
    }
    assert!(raw.is_empty());
    let stats = device.vpn.stats();
    assert_eq!(stats.tunnel.dns_queries, 2);
    assert_eq!(stats.tunnel.dns_failures, 1, "one truncated frame at EOF");

    let invalid = device.next_port();
    device.send_tcp(invalid, target, 1000, 0, FLAG_SYN, &[]);
    let packets = device.wait_tcp(invalid, target, FLAG_SYN | FLAG_ACK);
    let syn_ack = packet_for(&packets, invalid, target, FLAG_SYN | FLAG_ACK).unwrap();
    device.send_tcp(invalid, target, syn_ack.ack, syn_ack.seq.wrapping_add(1), FLAG_ACK | FLAG_PSH, &[0, 0]);
    device.wait_tcp(invalid, target, FLAG_RST);
    assert_eq!(device.vpn.stats().tunnel.dns_failures, 2);
}

#[test]
fn stop_releases_the_fd_and_every_flow() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let target = listener.local_addr().expect("addr");
    let device = Device::start(&direct_config(), TunnelOptions::default());
    let port = device.next_port();
    device.send_tcp(port, target, 1, 0, FLAG_SYN, &[]);
    let _ = device.wait_tcp(port, target, FLAG_SYN | FLAG_ACK);
    assert_eq!(device.vpn.stats().tunnel.tcp_flows, 1);

    let fd = device.fd;
    device.vpn.stop();
    assert!(
        unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0,
        "the owned TUN fd must be closed by stop"
    );
    let stats = device.vpn.stats();
    assert!(!stats.running);
    assert_eq!(stats.tunnel.tcp_flows, 0, "flows are released: {stats:?}");
    // Idempotent: a host that stops twice (disconnect then drop) is safe.
    device.vpn.stop();
}

#[test]
fn reload_closes_flows_and_keeps_pumping() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let target = listener.local_addr().expect("addr");
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut socket, _)) = listener.accept() else {
                return;
            };
            std::thread::spawn(move || {
                let mut buffer = [0u8; 32];
                if let Ok(read) = socket.read(&mut buffer) {
                    let _ = socket.write_all(&buffer[..read]);
                }
            });
        }
    });
    let device = Device::start(&direct_config(), TunnelOptions::default());
    let port = device.next_port();
    device.send_tcp(port, target, 1, 0, FLAG_SYN, &[]);
    let _ = device.wait_tcp(port, target, FLAG_SYN | FLAG_ACK);
    assert_eq!(device.vpn.stats().tunnel.tcp_flows, 1);
    let warnings = device.vpn.reload().expect("reload");
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(device.vpn.stats().tunnel.tcp_flows, 0);

    let port = device.next_port();
    device.send_tcp(port, target, 1, 0, FLAG_SYN, &[]);
    let packets = device.wait_tcp(port, target, FLAG_SYN | FLAG_ACK);
    assert!(packet_for(&packets, port, target, FLAG_SYN | FLAG_ACK).is_some());
    let _ = server.join();
}

#[test]
fn a_user_tun_block_is_staged_away_instead_of_rejected() {
    let dir = test_dir("staged");
    let yaml = format!(
        "mixed-port: {}\ntun:\n  enable: true\n  stack: gvisor\nsniffer:\n  enable: true\nrules:\n  - MATCH,DIRECT\n",
        free_port()
    );
    std::fs::write(dir.join("config.yaml"), &yaml).expect("config.yaml");
    let (host, peer) = std::os::unix::net::UnixDatagram::pair().expect("socketpair");
    peer.set_read_timeout(Some(Duration::from_millis(200)))
        .expect("read timeout");
    let fd = host.into_raw_fd();
    let vpn = AndroidVpn::start(
        fd,
        &yaml,
        dir.clone(),
        AndroidVpnOptions {
            tunnel: TunnelOptions::default(),
            ..AndroidVpnOptions::default()
        },
    )
    .expect("a user tun block is staged away, not a config rejection");
    let staged = std::fs::read_to_string(dir.join("config.rust.yaml")).expect("staged file");
    let value: serde_yaml::Value = serde_yaml::from_str(&staged).expect("staged YAML");
    assert!(value.get("tun").is_none(), "{staged}");
    assert_eq!(value["sniffer"]["enable"].as_bool(), Some(true), "{staged}");
    vpn.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_invalid_fd_is_refused_before_anything_starts() {
    let dir = test_dir("bad-fd");
    let yaml = direct_config();
    let error = match AndroidVpn::start(-1, &yaml, dir.clone(), AndroidVpnOptions::default()) {
        Ok(vpn) => {
            vpn.stop();
            panic!("a negative fd must be refused");
        }
        Err(error) => error,
    };
    assert!(error.contains("invalid TUN fd"), "{error}");

    // No process can hold this number (above any RLIMIT_NOFILE), so it is a
    // deterministic EBADF even when another test thread opens descriptors.
    let closed = i32::MAX;
    let error = match AndroidVpn::start(closed, &yaml, dir.clone(), AndroidVpnOptions::default()) {
        Ok(vpn) => {
            vpn.stop();
            panic!("a closed fd must be refused");
        }
        Err(error) => error,
    };
    assert!(error.contains("not open"), "{error}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_revoked_device_fd_stops_the_pump_and_is_visible_to_the_host() {
    let dir = test_dir("revoked");
    // A stream socket signals hangup on peer close, including on Linux.
    let (host, peer) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    let vpn = AndroidVpn::start(
        host.as_raw_fd(),
        &direct_config(),
        dir.clone(),
        AndroidVpnOptions::default(),
    )
    .expect("android tunnel starts");
    let _fd = host.into_raw_fd();
    assert!(vpn.stats().running);
    let mut stopped = std::pin::pin!(vpn.wait_for_pump_stop());
    tokio::select! {
        biased;
        _ = &mut stopped => panic!("an idle live pump must keep waiting"),
        _ = std::future::ready(()) => {}
    }
    // The VpnService side closing the descriptor (a revoke) ends the pump; a
    // host that only samples process liveness must still be able to notice.
    drop(peer);
    tokio::time::timeout(Duration::from_secs(5), stopped)
        .await
        .expect("the pump must notify an existing waiter");
    assert!(!vpn.stats().running);
    tokio::time::timeout(Duration::ZERO, vpn.wait_for_pump_stop())
        .await
        .expect("a waiter added after the revoke must return immediately");
    vpn.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_failed_start_leaves_the_descriptor_open_for_the_caller() {
    let dir = test_dir("failed-ownership");
    let (host, _peer) = std::os::unix::net::UnixDatagram::pair().expect("socketpair");
    let fd = host.into_raw_fd();
    let error = match AndroidVpn::start(fd, "not: [valid yaml", dir.clone(), AndroidVpnOptions::default()) {
        Ok(vpn) => {
            vpn.stop();
            panic!("invalid YAML must be refused");
        }
        Err(error) => error,
    };
    assert!(!error.is_empty());
    // The documented ownership rule: a failed start hands the fd back, so the
    // caller closes it exactly once and a later double close cannot happen.
    assert!(
        unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0,
        "a failed start must not close the caller's descriptor"
    );
    unsafe { libc::close(fd) };
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn burst_download_under_tight_egress_queue_applies_backpressure_without_drops() {
    let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let target = listener.local_addr().expect("addr");
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("accept");
        let mut req = [0u8; 4];
        socket.read_exact(&mut req).expect("request");
        socket.write_all(&payload).expect("write payload");
    });

    let dir = test_dir("egress-backpressure");
    let config = direct_config();
    std::fs::write(dir.join("config.yaml"), &config).expect("config.yaml");
    let (host, peer) = std::os::unix::net::UnixDatagram::pair().expect("socketpair");
    host.set_nonblocking(true).expect("nonblocking");
    // macOS defaults AF_UNIX SOCK_DGRAM buffers to ~2 KiB (returning ENOBUFS
    // after 1–2 packets); size the socketpair buffer like a real TUN queue so
    // backpressure is exercised through `egress_queue` rather than ENOBUFS.
    let sock_buf: libc::c_int = 256 * 1024;
    for sock_fd in [host.as_raw_fd(), peer.as_raw_fd()] {
        for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
            unsafe {
                libc::setsockopt(
                    sock_fd,
                    libc::SOL_SOCKET,
                    opt,
                    (&sock_buf as *const libc::c_int).cast(),
                    std::mem::size_of_val(&sock_buf) as libc::socklen_t,
                );
            }
        }
    }
    peer.set_read_timeout(Some(Duration::from_millis(200))).expect("timeout");
    let fd = host.into_raw_fd();
    let vpn = AndroidVpn::start(
        fd,
        &config,
        dir.clone(),
        AndroidVpnOptions {
            tunnel: TunnelOptions {
                tcp_window: 256 * 1024,
                tcp_buffer_limit: Some(256 * 1024),
                buffer_size: 64 * 1024,
                ..TunnelOptions::default()
            },
            // Tight queue that would overflow without egress backpressure.
            egress_queue: 24,
        },
    )
    .expect("android tunnel starts");

    let port: u16 = 45_123;
    // Offer RFC 7323 window scaling (shift 4 -> 1 MiB peer receive window) + MSS 1460.
    let mut syn_seg = Vec::with_capacity(28);
    syn_seg.extend_from_slice(&port.to_be_bytes());
    syn_seg.extend_from_slice(&target.port().to_be_bytes());
    syn_seg.extend_from_slice(&100u32.to_be_bytes());
    syn_seg.extend_from_slice(&0u32.to_be_bytes());
    syn_seg.push(7 << 4); // 28-byte TCP header (20 + 8 bytes of options)
    syn_seg.push(FLAG_SYN);
    syn_seg.extend_from_slice(&65_535u16.to_be_bytes());
    syn_seg.extend_from_slice(&[0, 0]);
    syn_seg.extend_from_slice(&[0, 0]);
    // Options: MSS=1460 (4B), NOP (1B), Window Scale=4 (3B)
    syn_seg.extend_from_slice(&[2, 4, (1460 >> 8) as u8, (1460 & 0xff) as u8, 1, 3, 3, 4]);
    let syn_csum = ipstack::transport_checksum(DEVICE_IP, target.ip(), ipstack::IPPROTO_TCP, &syn_seg);
    syn_seg[16..18].copy_from_slice(&syn_csum.to_be_bytes());
    let syn = ipstack::build_packet(DEVICE_IP, target.ip(), ipstack::IPPROTO_TCP, &syn_seg, 64).unwrap();
    peer.send(&syn).expect("send SYN");

    let mut buffer = vec![0u8; 65_535];
    let syn_ack = loop {
        let n = peer.recv(&mut buffer).expect("recv SYN-ACK");
        let seg = parse_segment(&buffer[..n]).unwrap();
        if seg.flags & (FLAG_SYN | FLAG_ACK) == (FLAG_SYN | FLAG_ACK) {
            break (seg.seq, seg.ack);
        }
    };
    let mut server_next = syn_ack.0.wrapping_add(1);
    let mut device_seq = syn_ack.1;

    // Third ACK + 4-byte trigger request with large scaled window (65535 << 4 = 1 MiB).
    let req_pkt = tcp_packet(
        DEVICE_IP, target.ip(), port, target.port(),
        device_seq, server_next, FLAG_ACK | FLAG_PSH, b"GET!",
    );
    peer.send(&req_pkt).expect("send request");
    device_seq = device_seq.wrapping_add(4);

    let mut received = Vec::with_capacity(expected.len());
    let deadline = Instant::now() + Duration::from_secs(10);
    while received.len() < expected.len() {
        assert!(Instant::now() < deadline, "timed out after {} / {} bytes", received.len(), expected.len());
        match peer.recv(&mut buffer) {
            Ok(n) => {
                let Ok(seg) = parse_segment(&buffer[..n]) else { continue };
                if seg.src != target.ip() || seg.src_port != target.port() || seg.dst_port != port {
                    continue;
                }
                if !seg.payload.is_empty() && seg.seq == server_next {
                    received.extend_from_slice(seg.payload);
                    server_next = server_next.wrapping_add(seg.payload.len() as u32);
                    // Acknowledge every ~8 segments like a real TCP receiver.
                    if received.len() % (8 * 1460) < 1460 || received.len() == expected.len() {
                        let ack_pkt = tcp_packet(
                            DEVICE_IP, target.ip(), port, target.port(),
                            device_seq, server_next, FLAG_ACK, &[],
                        );
                        peer.send(&ack_pkt).expect("send ACK");
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock || err.kind() == std::io::ErrorKind::TimedOut => continue,
            Err(err) => panic!("recv failed: {err}"),
        }
    }

    assert_eq!(received, expected);
    let stats = vpn.stats();
    assert_eq!(stats.fd.dropped, 0, "backpressure must prevent fd egress drops: {stats:?}");
    assert_eq!(stats.tunnel.dropped_egress, 0, "backpressure must prevent tunnel egress drops: {stats:?}");

    vpn.stop();
    let _ = server.join();
    let _ = std::fs::remove_dir_all(&dir);
}
