//! End-to-end tests of the iOS packet data plane (`feature = "ios-vpn"`).
//!
//! A `Tunnel` is started with the same engine configuration the extension
//! uses, a local peer plays the device (it builds IP packets and reads the
//! packets the kernel emits) and the assertions cover the two directions the
//! extension must bridge: TCP (handshake, data, half-close) and UDP, all
//! through the rule/outbound path. DNS hijack is exercised against a local
//! upstream server.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use billow_kernel::outbound::ipstack;
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::CertificateDer;
use billow_kernel::outbound::tcp::{
    parse_segment, TcpSegment, FLAG_ACK, FLAG_FIN, FLAG_PSH, FLAG_RST, FLAG_SYN,
};
use billow_kernel::tunnel::{Ingest, PacketSink, Tunnel, TunnelOptions};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const DEVICE_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));
const DEVICE_IPV6: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfd00, 0xbeef, 0, 0, 0, 0, 0, 2));

fn tcp_device_ip(destination: IpAddr) -> IpAddr {
    if destination.is_ipv4() {
        DEVICE_IP
    } else {
        DEVICE_IPV6
    }
}

/// One TCP segment inside an IP packet, as the device would emit it (the
/// crate's own builder is `pub(crate)`, so the test carries the 20-byte header
/// construction and lets `ipstack::transport_checksum` fill the checksum).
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

struct Collector {
    packets: Mutex<Vec<Vec<u8>>>,
    notify: tokio::sync::Notify,
}

impl Collector {
    fn new() -> Arc<Collector> {
        Arc::new(Collector {
            packets: Mutex::new(Vec::new()),
            notify: tokio::sync::Notify::new(),
        })
    }

    fn take(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.packets.lock().unwrap())
    }

    async fn wait_for(&self, mut predicate: impl FnMut(&[Vec<u8>]) -> bool) -> Vec<Vec<u8>> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            {
                let packets = self.packets.lock().unwrap();
                if predicate(&packets) {
                    drop(packets);
                    return self.take();
                }
            }
            if Instant::now() > deadline {
                let packets = self.take();
                panic!(
                    "timed out waiting for a packet; got {} packets",
                    packets.len()
                );
            }
            let _ = tokio::time::timeout(Duration::from_millis(50), self.notify.notified()).await;
        }
    }
}

impl PacketSink for Collector {
    fn emit(&self, packet: &[u8]) -> bool {
        self.packets.lock().unwrap().push(packet.to_vec());
        self.notify.notify_waiters();
        true
    }
}

/// A tiny UDP DNS server that answers every A query with 127.0.0.1. The TUN
/// association task is spawned, so this proves the task-local
/// `proxy-server-nameserver` scope is re-entered inside the spawned task.
fn spawn_a_record_dns() -> (u16, Arc<std::sync::atomic::AtomicU64>) {
    spawn_record_dns(Some(Ipv4Addr::LOCALHOST), None)
}

fn spawn_record_dns(
    a: Option<Ipv4Addr>,
    aaaa: Option<Ipv6Addr>,
) -> (u16, Arc<std::sync::atomic::AtomicU64>) {
    spawn_record_dns_with_aaaa_delay(a, aaaa, Duration::ZERO)
}

fn spawn_record_dns_with_aaaa_delay(
    a: Option<Ipv4Addr>,
    aaaa: Option<Ipv6Addr>,
    aaaa_delay: Duration,
) -> (u16, Arc<std::sync::atomic::AtomicU64>) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("dns bind");
    socket.set_nonblocking(true).expect("nonblocking dns");
    let port = socket.local_addr().unwrap().port();
    let queries = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let counter = queries.clone();
    tokio::spawn(async move {
        let socket = Arc::new(UdpSocket::from_std(socket).expect("dns socket"));
        let mut buffer = vec![0u8; 2048];
        loop {
            let Ok((read, peer)) = socket.recv_from(&mut buffer).await else {
                continue;
            };
            counter.fetch_add(1, Ordering::Relaxed);
            let query = &buffer[..read];
            if query.len() < 12 {
                continue;
            }
            let mut offset = 12usize;
            while offset < query.len() && query[offset] != 0 {
                offset += 1 + query[offset] as usize;
            }
            offset += 1;
            if offset + 4 > query.len() {
                continue;
            }
            let qtype = u16::from_be_bytes([query[offset], query[offset + 1]]);
            let addr = match qtype {
                1 => a.map(IpAddr::V4),
                28 => aaaa.map(IpAddr::V6),
                _ => None,
            };
            let question_end = offset + 4;
            let mut reply = Vec::new();
            reply.extend_from_slice(&query[..2]);
            reply.extend_from_slice(&[0x81, 0x80]);
            reply.extend_from_slice(&1u16.to_be_bytes());
            let answers = u16::from(addr.is_some());
            reply.extend_from_slice(&answers.to_be_bytes());
            reply.extend_from_slice(&0u16.to_be_bytes());
            reply.extend_from_slice(&0u16.to_be_bytes());
            reply.extend_from_slice(&query[12..question_end]);
            if let Some(addr) = addr {
                reply.extend_from_slice(&[0xc0, 0x0c]);
                reply.extend_from_slice(&qtype.to_be_bytes());
                reply.extend_from_slice(&1u16.to_be_bytes());
                reply.extend_from_slice(&60u32.to_be_bytes());
                match addr {
                    IpAddr::V4(ip) => {
                        reply.extend_from_slice(&4u16.to_be_bytes());
                        reply.extend_from_slice(&ip.octets());
                    }
                    IpAddr::V6(ip) => {
                        reply.extend_from_slice(&16u16.to_be_bytes());
                        reply.extend_from_slice(&ip.octets());
                    }
                }
            }
            if qtype == 28 && !aaaa_delay.is_zero() {
                let socket = Arc::clone(&socket);
                tokio::spawn(async move {
                    tokio::time::sleep(aaaa_delay).await;
                    let _ = socket.send_to(&reply, peer).await;
                });
            } else {
                let _ = socket.send_to(&reply, peer).await;
            }
        }
    });
    (port, queries)
}

struct Device {
    tunnel: Tunnel,
    sink: Arc<Collector>,
    next_port: AtomicU16,
}

impl Device {
    fn start(config: &str, options: TunnelOptions) -> Device {
        Self::start_in(config, PathBuf::from("."), options)
    }

    fn start_in(config: &str, base: PathBuf, options: TunnelOptions) -> Device {
        let sink = Collector::new();
        let tunnel = Tunnel::start(
            config,
            base,
            options,
            Some(sink.clone() as Arc<dyn PacketSink>),
        )
        .expect("tunnel starts");
        Device {
            tunnel,
            sink,
            next_port: AtomicU16::new(50_000),
        }
    }

    fn next_port(&self) -> u16 {
        self.next_port.fetch_add(1, Ordering::Relaxed)
    }

    fn send(&self, packet: &[u8]) {
        assert_eq!(self.tunnel.ingest(packet), Ingest::Accepted);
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
            tcp_device_ip(dst.ip()),
            dst.ip(),
            src_port,
            dst.port(),
            seq,
            ack,
            flags,
            payload,
        ));
    }

    async fn tcp_packets(&self) -> Vec<Vec<u8>> {
        self.sink
            .wait_for(|packets| {
                packets.iter().any(|packet| {
                    ipstack::parse_ip_packet(packet).map(|p| p.protocol) == Ok(ipstack::IPPROTO_TCP)
                })
            })
            .await
    }

    /// Wait until a segment with `flags` for `device_port`/`target` arrives.
    async fn wait_tcp(&self, device_port: u16, target: SocketAddr, flags: u8) -> Vec<Vec<u8>> {
        self.sink
            .wait_for(|packets| packet_for(packets, device_port, target, flags).is_some())
            .await
    }
}

/// The engine always binds its mixed listener, so every test gets a free
/// loopback port for it.
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    drop(listener);
    port
}

fn direct_config() -> String {
    format!("mixed-port: {}\nrules:\n  - MATCH,DIRECT\n", free_port())
}

fn rematch_config() -> String {
    format!(r#"mixed-port: {}
proxies:
  - {{name: local, type: direct}}
  - {{name: classify, type: rematch, target-rematch-name: tun, target-sub-rule: local-only}}
sub-rules:
  local-only: ['REMATCH-NAME,tun,local', 'MATCH,REJECT']
rules: ['MATCH,classify']
"#, free_port())
}

#[tokio::test(flavor = "multi_thread")]
async fn ipv6_patch_keeps_established_tunnel_tcp_and_controls_new_flows() {
    let listener = TcpListener::bind("[::1]:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let controller = free_port();
    let device = Device::start(&format!(
        "{}external-controller: 127.0.0.1:{controller}\nipv6: true\n", direct_config()
    ), TunnelOptions::default());
    let patch = |enabled| async move {
        let mut stream = TcpStream::connect(("127.0.0.1", controller)).await.unwrap();
        let body = format!(r#"{{"ipv6":{enabled}}}"#);
        let request = format!("PATCH /configs HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 204"), "{reply}");
    };
    let begin = || async {
        let port = device.next_port();
        device.send_tcp(port, target, 1000, 0, FLAG_SYN, &[]);
        let packets = device.wait_tcp(port, target, FLAG_SYN | FLAG_ACK).await;
        let ack = packet_for(&packets, port, target, FLAG_SYN | FLAG_ACK).unwrap().seq.wrapping_add(1);
        (port, ack, packets)
    };

    tokio::time::timeout(Duration::from_secs(8), async {
        let (port, ack, _) = begin().await;
        device.send_tcp(port, target, 1001, ack, FLAG_ACK | FLAG_PSH, b"open");
        let (mut established, _) = listener.accept().await.unwrap();
        let mut marker = [0; 4];
        established.read_exact(&mut marker).await.unwrap();
        assert_eq!(&marker, b"open");

        patch(false).await;
        device.send_tcp(port, target, 1005, ack, FLAG_ACK | FLAG_PSH, b"kept");
        established.read_exact(&mut marker).await.unwrap();
        assert_eq!(&marker, b"kept");
        let (blocked, _, packets) = begin().await;
        if packet_for(&packets, blocked, target, FLAG_RST).is_none() {
            device.wait_tcp(blocked, target, FLAG_RST).await;
        }
        assert!(tokio::time::timeout(Duration::from_millis(100), listener.accept()).await.is_err());

        patch(true).await;
        let (port, ack, _) = begin().await;
        device.send_tcp(port, target, 1001, ack, FLAG_ACK | FLAG_PSH, b"open");
        let (mut fresh, _) = listener.accept().await.unwrap();
        fresh.read_exact(&mut marker).await.unwrap();
        assert_eq!(&marker, b"open");
    }).await.expect("IPv6 TUN connections followed both controller changes");
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_stream_crosses_the_tunnel_after_rematch() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buffer = [0u8; 64];
        let read = socket.read(&mut buffer).await.unwrap();
        socket.write_all(&buffer[..read]).await.unwrap();
        // The device half-closes; the server answers with its own FIN.
        let _ = socket.shutdown().await;
        read
    });

    let device = Device::start(&rematch_config(), TunnelOptions::default());
    let port = device.next_port();
    device.send_tcp(port, target, 1000, 0, FLAG_SYN, &[]);
    let packets = device.tcp_packets().await;
    let syn_ack = packet_for(&packets, port, target, FLAG_SYN | FLAG_ACK).expect("SYN-ACK");
    let our_iss = syn_ack.seq;
    // The SYN-ACK acknowledges the device's SYN (seq 1000).
    assert_eq!(syn_ack.ack, 1001);
    assert_eq!(syn_ack.dst, DEVICE_IP);
    assert_eq!(syn_ack.dst_port, port);
    let device_next = 1001u32;

    // Third ACK plus the first data segment (acknowledging the SYN-ACK).
    device.send_tcp(
        port,
        target,
        device_next,
        our_iss.wrapping_add(1),
        FLAG_ACK | FLAG_PSH,
        b"ping",
    );
    // The echo comes back as payload in a segment towards the device.
    let packets = device
        .sink
        .wait_for(|packets| {
            packets.iter().any(|packet| {
                parse_segment(packet)
                    .map(|segment| segment.payload == b"ping")
                    .unwrap_or(false)
            })
        })
        .await;
    let echo = packets
        .iter()
        .filter_map(|packet| parse_segment(packet).ok())
        .find(|segment| segment.payload == b"ping")
        .expect("echo");
    assert_eq!(echo.dst, DEVICE_IP);
    assert_eq!(echo.dst_port, port);
    assert_eq!(echo.src_port, target.port());
    // Acknowledge the echo so the kernel can release the segment.
    device.send_tcp(
        port,
        target,
        device_next.wrapping_add(4),
        echo.seq.wrapping_add(4),
        FLAG_ACK,
        &[],
    );

    // Device half-close: the kernel forwards the FIN upstream.
    device.send_tcp(
        port,
        target,
        device_next.wrapping_add(4),
        echo.seq.wrapping_add(4),
        FLAG_FIN | FLAG_ACK,
        &[],
    );
    let read = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("server finishes")
        .unwrap();
    assert_eq!(read, 4);

    // The server can finish before the tunnel emits the return FIN.
    device.wait_tcp(port, target, FLAG_FIN | FLAG_ACK).await;
    let stats = device.tunnel.stats();
    assert_eq!(stats.tcp_opened, 1, "{stats:?}");
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn tun_tcp_reclaims_an_upstream_reset_but_preserves_a_normal_half_close() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let mut options = TunnelOptions::default();
    options.limits.half_close_timeout = Duration::from_millis(500);
    let device = Device::start(&direct_config(), options);

    tokio::time::timeout(Duration::from_secs(4), async {
        for (reset, ack_fin) in [(true, true), (false, true), (true, false)] {
            let port = device.next_port();
            let first_seq = 1001;
            device.send_tcp(port, target, first_seq - 1, 0, FLAG_SYN, &[]);
            let syn = device.wait_tcp(port, target, FLAG_SYN | FLAG_ACK).await;
            let syn_ack = packet_for(&syn, port, target, FLAG_SYN | FLAG_ACK).unwrap();
            device.send_tcp(port, target, first_seq, syn_ack.seq.wrapping_add(1), FLAG_ACK, &[]);

            let (mut server, _) = listener.accept().await.unwrap();
            server.write_all(b"response").await.unwrap();
            let data = device.sink.wait_for(|packets| {
                packet_for(packets, port, target, FLAG_ACK | FLAG_PSH)
                    .is_some_and(|segment| segment.payload == b"response")
            }).await;
            let data = packet_for(&data, port, target, FLAG_ACK | FLAG_PSH).unwrap();
            let end_of_data = data.seq.wrapping_add(data.payload.len() as u32);

            let mut graceful = if reset {
                socket2::SockRef::from(&server).set_linger(Some(Duration::ZERO)).unwrap();
                drop(server);
                None
            } else {
                server.shutdown().await.unwrap();
                Some(server)
            };
            let terminal = device.sink.wait_for(|packets| {
                packet_for(packets, port, target, FLAG_FIN).is_some()
                    || packet_for(packets, port, target, FLAG_RST).is_some()
            }).await;
            assert!(packet_for(&terminal, port, target, FLAG_RST).is_none());
            let fin = packet_for(&terminal, port, target, FLAG_FIN).expect("device sees EOF");
            assert_eq!(fin.seq, end_of_data);
            let fin_ack = fin.seq.wrapping_add(1);
            if ack_fin {
                device.send_tcp(port, target, first_seq, fin_ack, FLAG_ACK, &[]);
            } else {
                // The device acknowledges the payload, but duplicate ACKs
                // for that sequence must not extend the drain deadline.
                let duplicate_ack = tcp_packet(
                    DEVICE_IP, target.ip(), port, target.port(), first_seq, end_of_data, FLAG_ACK, &[],
                );
                tokio::time::timeout(Duration::from_secs(1), async {
                    while device.tunnel.stats().tcp_flows != 0 {
                        let _ = device.tunnel.ingest(&duplicate_ack);
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }).await.expect("an unacknowledged FIN has a bounded drain");
                assert!(packet_for(&device.sink.take(), port, target, FLAG_RST).is_some());
            }

            if let Some(server) = &mut graceful {
                device.send_tcp(port, target, first_seq, fin_ack, FLAG_ACK | FLAG_PSH, b"late");
                let mut upload = [0; 4];
                server.read_exact(&mut upload).await.unwrap();
                assert_eq!(&upload, b"late");
                device.send_tcp(port, target, first_seq + 4, fin_ack, FLAG_FIN | FLAG_ACK, &[]);
            }
            tokio::time::timeout(Duration::from_secs(1), async {
                while device.tunnel.stats().tcp_flows != 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }).await.unwrap_or_else(|_| panic!("TCP flow retained after upstream reset={reset}"));
        }
    }).await.expect("reset and graceful shutdown both complete");
    device.tunnel.stop();
}

/// Accept a business CONNECT on each exit. Initial health probes can arrive
/// on the same listeners, so separate them by their actual destination.
async fn smart_tun_exit(
    listener: TcpListener,
    destination: SocketAddr,
    name: &'static str,
    accepted: tokio::sync::mpsc::UnboundedSender<(&'static str, BufReader<TcpStream>)>,
) {
    let business = format!("CONNECT {destination} HTTP/1.1\r\n");
    loop {
        let (socket, _) = listener.accept().await.expect("accept proxy connection");
        let mut socket = BufReader::new(socket);
        let mut first = String::new();
        if socket.read_line(&mut first).await.unwrap_or(0) == 0 {
            continue;
        }
        let mut line = String::new();
        loop {
            line.clear();
            if socket.read_line(&mut line).await.unwrap_or(0) == 0 || line == "\r\n" {
                break;
            }
        }
        if first == business {
            accepted.send((name, socket)).expect("observer is alive");
        } else {
            // Finish the probe locally, independently of the real exits.
            let _ = socket.write_all(b"HTTP/1.1 503 Unavailable\r\n\r\n").await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn smart_tun_tcp_delivers_buffered_data_once_and_registers_the_backup() {
    let target: SocketAddr = "192.0.2.44:443".parse().unwrap();
    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let first_port = first.local_addr().unwrap().port();
    let second_port = second.local_addr().unwrap().port();
    let controller = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let controller_addr = controller.local_addr().unwrap();
    let mixed_port = free_port();
    let config = format!(
        r#"mixed-port: {mixed_port}
external-controller: {controller_addr}
secret: smart-tun-test
proxies:
  - {{name: east, type: http, server: 127.0.0.1, port: {first_port}}}
  - {{name: west, type: http, server: 127.0.0.1, port: {second_port}}}
proxy-groups:
  - {{name: adaptive, type: smart, proxies: [east, west]}}
rules: ['MATCH,adaptive']
"#
    );
    let (send, mut accepted) = tokio::sync::mpsc::unbounded_channel();
    let east = tokio::spawn(smart_tun_exit(first, target, "east", send.clone()));
    let west = tokio::spawn(smart_tun_exit(second, target, "west", send));
    drop(controller);
    let device = Device::start(&config, TunnelOptions::default());
    let client_port = device.next_port();
    device.send_tcp(client_port, target, 1000, 0, FLAG_SYN, &[]);
    let packets = device
        .wait_tcp(client_port, target, FLAG_SYN | FLAG_ACK)
        .await;
    let ack = packet_for(&packets, client_port, target, FLAG_SYN | FLAG_ACK)
        .unwrap()
        .seq
        .wrapping_add(1);
    let payload = b"one submission";
    device.send_tcp(client_port, target, 1001, ack, FLAG_ACK | FLAG_PSH, payload);

    tokio::time::timeout(Duration::from_secs(5), async {
        // The first exit accepts the CONNECT and leaves its response pending.
        let (first_name, mut losing) = accepted.recv().await.unwrap();
        let (winner_name, mut winner) = accepted.recv().await.unwrap();
        assert_ne!(first_name, winner_name);
        winner.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        let mut lost_bytes = Vec::new();
        losing.read_to_end(&mut lost_bytes).await.unwrap();
        assert!(lost_bytes.is_empty(), "the failed exit saw business bytes");
        let mut received = vec![0; payload.len()];
        winner.read_exact(&mut received).await.unwrap();
        assert_eq!(received, payload);
        winner.write_all(b"receipt").await.unwrap();
        let frames = device.sink.wait_for(|frames| {
            frames.iter().any(|frame| parse_segment(frame).is_ok_and(|s| s.payload == b"receipt"))
        }).await;
        let reply = frames.iter().filter_map(|frame| parse_segment(frame).ok())
            .find(|segment| segment.payload == b"receipt").unwrap();

        let mut ctl = TcpStream::connect(controller_addr).await.unwrap();
        ctl.write_all(b"GET /connections HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer smart-tun-test\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut body = String::new();
        ctl.read_to_string(&mut body).await.unwrap();
        let (headers, body) = body.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("HTTP/1.1 200 "));
        let data: serde_json::Value = serde_json::from_str(body).unwrap();
        let row = &data["connections"][0];
        assert_eq!(row["metadata"]["type"], "Tun");
        assert_eq!(row["chains"], serde_json::json!([winner_name, "adaptive"]));
        assert_eq!(row["smartDecision"]["member"], winner_name);
        assert_eq!(row["smartDecision"]["reason"], "backup");

        device.send_tcp(client_port, target, 1001 + payload.len() as u32,
            reply.seq.wrapping_add(reply.payload.len() as u32), FLAG_FIN | FLAG_ACK, &[]);
        let mut tail = Vec::new();
        winner.read_to_end(&mut tail).await.unwrap();
        assert!(tail.is_empty(), "the chosen exit received duplicate data");
    }).await.expect("one TUN connection must finish with the second exit");
    device.tunnel.stop();
    east.abort();
    west.abort();
}

fn tls_client_hello(host: &'static str) -> Vec<u8> {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let mut connection = rustls::ClientConnection::new(
        Arc::new(config),
        rustls::pki_types::ServerName::try_from(host).unwrap(),
    )
    .unwrap();
    let mut payload = Vec::new();
    connection.write_tls(&mut payload).unwrap();
    payload
}

fn missing_fake_ip_sniffer_config(range: &str, sniffer: &str, rules: &str) -> String {
    format!(
        r#"mixed-port: 0
ipv6: true
hosts: {{'sniff-v4.test': 127.0.0.1, 'sniff-v6.test': '::1'}}
dns:
  enable: true
  use-hosts: false
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: {range}
  fake-ip-range6: 'fd00:beef::1/96'
  nameserver: ['rcode://name_error']
sniffer:
{sniffer}
rules: {rules}
"#,
    )
}

const SNIFFED_HTTP: &[u8] = b"GET / HTTP/1.1\r\nHost: sniff-v4.test\r\n\r\n";

#[tokio::test(flavor = "multi_thread")]
async fn tcp_missing_fake_ip_mapping_recovers_http_and_tls_for_both_families() {
    let ipv4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ipv6 = TcpListener::bind("[::1]:0").await.unwrap();
    let port4 = ipv4.local_addr().unwrap().port();
    let port6 = ipv6.local_addr().unwrap().port();
    let config = missing_fake_ip_sniffer_config(
        "198.19.0.1/16",
        &format!(
            "  enable: true\n  parse-pure-ip: true\n  sniff:\n    HTTP: {{ports: [{port4}]}}\n    TLS: {{ports: [{port6}]}}"
        ),
        "['DOMAIN,sniff-v4.test,DIRECT', 'DOMAIN,sniff-v6.test,DIRECT', 'MATCH,REJECT']",
    );
    let device = Device::start(&config, TunnelOptions::default());
    let tls = tls_client_hello("sniff-v6.test");
    for (ip, listener, payload, prefix) in [
        ("198.19.0.4".parse().unwrap(), &ipv4, SNIFFED_HTTP, 19),
        ("fd00:beef::4".parse().unwrap(), &ipv6, tls.as_slice(), 9),
        (IpAddr::V4(Ipv4Addr::LOCALHOST), &ipv4, SNIFFED_HTTP, 19),
    ] {
        // No DNS request has allocated either fake address. The host rule is
        // the only way to reach the real listener.
        let target = SocketAddr::new(ip, listener.local_addr().unwrap().port());
        let source = device.next_port();
        device.send_tcp(source, target, 1000, 0, FLAG_SYN, &[]);
        let packets = device.wait_tcp(source, target, FLAG_SYN | FLAG_ACK).await;
        let syn_ack = packet_for(&packets, source, target, FLAG_SYN | FLAG_ACK).unwrap();
        let ack = syn_ack.seq.wrapping_add(1);
        if ip.is_ipv6() {
            // The ACK carries no sniffable bytes. Delayed application data
            // and then a delayed ClientHello fragment exercise both windows.
            device.send_tcp(source, target, 1001, ack, FLAG_ACK, &[]);
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
        device.send_tcp(
            source, target, 1001, ack, FLAG_ACK | FLAG_PSH, &payload[..prefix],
        );
        if ip.is_ipv6() {
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
        device.send_tcp(
            source,
            target,
            1001 + prefix as u32,
            ack,
            FLAG_ACK | FLAG_PSH,
            &payload[prefix..],
        );

        tokio::time::timeout(Duration::from_secs(3), async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut received = vec![0; payload.len()];
            socket.read_exact(&mut received).await.unwrap();
            assert_eq!(received, payload);
            socket.write_all(b"accepted").await.unwrap();
        })
        .await
        .expect("sniffed hostname reaches the configured real endpoint with the full prefix");
        device.sink
            .wait_for(|packets| {
                packets.iter().any(|packet| {
                    parse_segment(packet).is_ok_and(|segment| {
                        segment.src == target.ip()
                            && segment.dst == tcp_device_ip(target.ip())
                            && segment.dst_port == source
                            && segment.payload == b"accepted"
                    })
                })
            })
            .await;
    }
    assert_eq!(device.tunnel.stats().tcp_rejected, 0);
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_missing_fake_ip_mapping_without_usable_sniff_does_not_dial() {
    // Both the fake address and the sniffed host are loopback. A wildcard
    // listener catches either kind of erroneous dial without external traffic.
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let target = SocketAddr::new(
        "127.0.0.4".parse().unwrap(),
        listener.local_addr().unwrap().port(),
    );
    let port = target.port();
    let enabled = format!("  enable: true\n  parse-pure-ip: true\n  sniff: {{HTTP: {{ports: [{port}]}}}}");
    let other_port = if port == 80 { 81 } else { 80 };
    let incomplete = b"GET / HTTP/1.1\r\nHost: sniff-v4.test".as_slice();
    for (case, sniffer, payload, fin) in [
        ("disabled", "  enable: false".into(), SNIFFED_HTTP, false),
        (
            "pure IP disabled",
            format!("  enable: true\n  parse-pure-ip: false\n  force-dns-mapping: true\n  sniff: {{HTTP: {{ports: [{port}]}}}}"),
            SNIFFED_HTTP,
            false,
        ),
        (
            "port excluded",
            format!("  enable: true\n  parse-pure-ip: true\n  sniff: {{HTTP: {{ports: [{other_port}]}}}}"),
            SNIFFED_HTTP,
            false,
        ),
        ("source excluded", format!("{enabled}\n  skip-src-address: ['198.18.0.2/32']"), SNIFFED_HTTP, false),
        ("destination excluded", format!("{enabled}\n  skip-dst-address: ['127.0.0.4/32']"), SNIFFED_HTTP, false),
        ("domain excluded", format!("{enabled}\n  skip-domain: ['sniff-v4.test']"), SNIFFED_HTTP, false),
        ("rewrite disabled", format!("{enabled}\n  override-destination: false"), SNIFFED_HTTP, false),
        ("non-HTTP/TLS", enabled.clone(), b"\x01plain TCP".as_slice(), false),
        ("incomplete prefix", enabled.clone(), incomplete, false),
        ("incomplete prefix with FIN", enabled, incomplete, true),
    ] {
        let config = missing_fake_ip_sniffer_config("127.0.0.1/29", &sniffer, "['MATCH,DIRECT']");
        let device = Device::start(&config, TunnelOptions::default());
        let source = device.next_port();
        device.send_tcp(source, target, 1000, 0, FLAG_SYN, &[]);
        let packets = device.wait_tcp(source, target, FLAG_SYN | FLAG_ACK).await;
        let syn_ack = packet_for(&packets, source, target, FLAG_SYN | FLAG_ACK).unwrap();
        if packet_for(&packets, source, target, FLAG_RST).is_none() {
            let packet = tcp_packet(
                DEVICE_IP,
                target.ip(),
                source,
                port,
                1001,
                syn_ack.seq.wrapping_add(1),
                FLAG_ACK | FLAG_PSH | if fin { FLAG_FIN } else { 0 },
                payload,
            );
            // Policy can reset the flow before the next segment arrives.
            // Check the device-visible reset and the outbound listener.
            let _ = device.tunnel.ingest(&packet);
            let budget = Duration::from_millis(if fin { 500 } else { 2_000 });
            tokio::time::timeout(budget, device.wait_tcp(source, target, FLAG_RST))
                .await
                .unwrap_or_else(|_| panic!("{case}: missing mapping was not refused within the sniff budget"));
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(25), listener.accept()).await.is_err(),
            "{case}: missing mapping produced an outbound connection",
        );
        device.tunnel.stop();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sniffer_filters_control_http_and_tls_tunnel_routes() {
    let root = std::env::temp_dir().join(format!("billow-sniffer-test-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    for (list, host) in [("forcegeo", "original.test"), ("skipgeo", "blocked-tls.test")] {
        std::fs::write(
            root.join(format!("{list}.yaml")),
            format!("key: {list}\ntags:\n  - name: default\n    rules:\n      - domain: [{host}]\n"),
        ).unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (dns, _) = spawn_a_record_dns();
    let config = format!(
        r#"
mixed-port: {}
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.19.0.1/16
  nameserver: ['127.0.0.1:{dns}']
hosts:
  allowed-http.test: 127.0.0.1
  allowed-tls.test: 127.0.0.1
  blocked-http.test: 127.0.0.1
  blocked-tls.test: 127.0.0.1
rule-providers:
  Skip: {{type: inline, behavior: domain, payload: ['blocked-http.test']}}
sniffer:
  enable: true
  parse-pure-ip: false
  force-dns-mapping: false
  sniff: {{HTTP: {{ports: [{port}]}}, TLS: {{ports: [{port}]}}}}
  force-domain: ['GeoSite:forcegeo']
  skip-domain: ['RULE-SET:Skip', 'geosite:skipgeo']
# Refuse the domain restored from Fake-IP until a filter permits sniffing.
rules: ['DOMAIN,original.test,REJECT', 'DOMAIN-SUFFIX,test,DIRECT', 'MATCH,REJECT']
"#,
        free_port(),
    );
    let device = Device::start_in(&config, root.clone(), TunnelOptions::default());
    let dns_ip = "198.19.0.1".parse().unwrap();
    let mut question = vec![0x13, 0x37, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    question.extend_from_slice(b"\x08original\x04test\0\0\x01\0\x01");
    let dns_port = device.next_port();
    device.send(&ipstack::build_udp_packet(DEVICE_IP, dns_ip, dns_port, 53, &question, 64).unwrap());
    let reply = device.sink.wait_for(|packets| !packets.is_empty()).await;
    let packet = ipstack::parse_ip_packet(&reply[0]).unwrap();
    let answer = ipstack::parse_udp(&packet).unwrap().payload;
    assert_eq!(&answer[6..8], &[0, 1]);
    let address: [u8; 4] = answer[answer.len() - 4..].try_into().unwrap();
    assert_eq!(&address[..2], &[198, 19]);
    let target = SocketAddr::from((address, port));

    let http = |host| format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes();
    let allowed_http = http("allowed-http.test");
    let allowed_tls = tls_client_hello("allowed-tls.test");
    let expected = [allowed_http.clone(), allowed_tls.clone()];
    let server = tokio::spawn(async move {
        for payload in expected {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut received = vec![0; payload.len()];
            socket.read_exact(&mut received).await.unwrap();
            assert_eq!(received, payload);
            socket.write_all(b"accepted").await.unwrap();
        }
    });
    for (payload, allowed) in [
        (http("blocked-http.test"), false),
        (allowed_http, true),
        (tls_client_hello("blocked-tls.test"), false),
        (allowed_tls, true),
    ] {
        let source = device.next_port();
        device.send_tcp(source, target, 1000, 0, FLAG_SYN, &[]);
        let packets = device.wait_tcp(source, target, FLAG_SYN | FLAG_ACK).await;
        let syn_ack = packet_for(&packets, source, target, FLAG_SYN | FLAG_ACK).unwrap();
        device.send_tcp(source, target, 1001, syn_ack.seq.wrapping_add(1), FLAG_ACK | FLAG_PSH, &payload);
        if allowed {
            device.sink.wait_for(|packets| packets.iter().any(|packet| {
                parse_segment(packet).is_ok_and(|segment| segment.dst_port == source && segment.payload == b"accepted")
            })).await;
        } else {
            device.wait_tcp(source, target, FLAG_RST).await;
        }
    }
    tokio::time::timeout(Duration::from_secs(3), server).await.unwrap().unwrap();
    assert_eq!(device.tunnel.stats().tcp_rejected, 2);
    device.tunnel.stop();
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn sniffer_routes_fake_ip_by_http_host_without_rewriting_destination() {
    verify_fake_ip_http_without_rewriting("127.0.0.1", "DOMAIN,sniffed.test,DIRECT").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sniffer_routes_fake_ip_by_original_ip_cidr_without_rewriting_destination() {
    verify_fake_ip_http_without_rewriting("127.0.0.1", "IP-CIDR,127.0.0.1/32,DIRECT").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sniffer_no_rewrite_keeps_original_dial_candidates_after_ip_rule() {
    // The first original hosts address matches the rule and has no listener.
    // The real endpoint remains the second candidate of the original hostname.
    verify_fake_ip_http_without_rewriting(
        "[127.0.0.3, 127.0.0.1]",
        "IP-CIDR,127.0.0.3/32,DIRECT,no-resolve",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_direct_uses_dedicated_dns_after_the_ip_rule_resolves_a_domain() {
    let (main_dns, main_queries) = spawn_record_dns(Some(Ipv4Addr::new(127, 0, 0, 2)), None);
    let (direct_dns, direct_queries) = spawn_record_dns_with_aaaa_delay(
        Some(Ipv4Addr::new(127, 0, 0, 2)),
        Some(Ipv6Addr::LOCALHOST),
        Duration::from_millis(220),
    );
    let listener = TcpListener::bind("[::1]:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = format!(
        r#"mixed-port: 0
ipv6: true
dns:
  enable: true
  ipv6: true
  ipv6-timeout: 40
  enhanced-mode: fake-ip
  fake-ip-range: 198.19.0.1/16
  fake-ip-range6: 'fd00:beef::1/96'
  nameserver: ['udp://127.0.0.1:{main_dns}']
  direct-nameserver: ['udp://127.0.0.1:{direct_dns}']
sniffer:
  enable: true
  parse-pure-ip: true
  force-dns-mapping: false
  override-destination: true
  sniff: {{HTTP: {{ports: [{port}]}}}}
rules: ['IP-CIDR,127.0.0.2/32,DIRECT', 'IP-CIDR6,::1/128,DIRECT,no-resolve', 'MATCH,REJECT']
"#,
    );
    let device = Device::start(&config, TunnelOptions::default());
    let mut question = vec![0x13, 0x37, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    question.extend_from_slice(b"\x06mapped\x04test\0\0\x1c\0\x01");
    let dns_source = SocketAddr::new(DEVICE_IP, device.next_port());
    let reply = tunnel_udp_exchange(&device, dns_source, "198.19.0.1:53".parse().unwrap(), &question).await;
    assert_eq!(&reply[6..8], &[0, 1]);
    let fake = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&reply[reply.len() - 16..]).unwrap()));
    assert_eq!(fake, "fd00:beef::4".parse::<IpAddr>().unwrap());

    for (ip, payload, expects_dns) in [
        (fake, b"mapped flow".as_slice(), true),
        (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), b"GET / HTTP/1.1\r\nHost: rewrite.test\r\n\r\n", true),
        (IpAddr::V6(Ipv6Addr::LOCALHOST), b"literal flow", false),
    ] {
        let main_before = main_queries.load(Ordering::Relaxed);
        let direct_before = direct_queries.load(Ordering::Relaxed);
        let target = SocketAddr::new(ip, port);
        let source = device.next_port();
        device.send_tcp(source, target, 1000, 0, FLAG_SYN, &[]);
        let packets = device.wait_tcp(source, target, FLAG_SYN | FLAG_ACK).await;
        let ack = packet_for(&packets, source, target, FLAG_SYN | FLAG_ACK).unwrap().seq;
        device.send_tcp(source, target, 1001, ack.wrapping_add(1), FLAG_ACK | FLAG_PSH, payload);
        tokio::time::timeout(Duration::from_secs(3), async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut received = vec![0; payload.len()];
            socket.read_exact(&mut received).await.unwrap();
            assert_eq!(received, payload);
            socket.write_all(b"pong").await.unwrap();
        }).await.expect("DIRECT reaches the real IPv6 endpoint");
        device.sink.wait_for(|packets| {
            packets.iter().any(|packet| {
                parse_segment(packet).is_ok_and(|segment| {
                    segment.src == target.ip() && segment.dst_port == source && segment.payload == b"pong"
                })
            })
        }).await;
        assert_eq!(main_queries.load(Ordering::Relaxed) > main_before, expects_dns);
        assert_eq!(direct_queries.load(Ordering::Relaxed) > direct_before, expects_dns);
    }
    device.tunnel.stop();
}

async fn verify_fake_ip_http_without_rewriting(original_hosts: &str, rule: &str) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = format!(
        r#"
mixed-port: {}
tcp-concurrent: true
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.19.0.1/16
  use-hosts: false
  nameserver: ['rcode://name_error']
hosts:
  original.test: {original_hosts}
  sniffed.test: 127.0.0.2
rule-providers:
  Force: {{type: inline, behavior: domain, payload: ['original.test']}}
sniffer:
  enable: true
  override-destination: false
  parse-pure-ip: false
  force-dns-mapping: false
  sniff: {{HTTP: {{ports: [{port}]}}}}
  force-domain: ['RULE-SET:Force']
rules: ['{rule}', 'MATCH,REJECT']
"#,
        free_port(),
    );
    let device = Device::start(&config, TunnelOptions::default());
    let dns_ip = "198.19.0.1".parse().unwrap();
    let dns_port = device.next_port();
    let mut question = vec![0x13, 0x37, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    question.extend_from_slice(b"\x08original\x04test\0\0\x01\0\x01");
    device.send(&ipstack::build_udp_packet(DEVICE_IP, dns_ip, dns_port, 53, &question, 64).unwrap());
    let replies = device.sink.wait_for(|packets| !packets.is_empty()).await;
    let reply = ipstack::parse_ip_packet(&replies[0]).unwrap();
    let answer = ipstack::parse_udp(&reply).unwrap().payload;
    assert_eq!(&answer[6..8], &[0, 1]);
    let address: [u8; 4] = answer[answer.len() - 4..].try_into().unwrap();
    assert_eq!(&address[..2], &[198, 19]);
    let target = SocketAddr::from((address, port));

    let source = device.next_port();
    device.send_tcp(source, target, 1000, 0, FLAG_SYN, &[]);
    let packets = device.wait_tcp(source, target, FLAG_SYN | FLAG_ACK).await;
    let syn_ack = packet_for(&packets, source, target, FLAG_SYN | FLAG_ACK).unwrap();
    let request = b"GET / HTTP/1.1\r\nHost: sniffed.test\r\n\r\n";
    device.send_tcp(
        source, target, 1001, syn_ack.seq.wrapping_add(1), FLAG_ACK | FLAG_PSH, request,
    );

    // The sniffed hostname and the original IP select routes through separate
    // rules. In both cases the original hostname resolves to this listener.
    tokio::time::timeout(Duration::from_secs(3), async {
        let (mut connection, _) = listener.accept().await.unwrap();
        let mut received = vec![0; request.len()];
        connection.read_exact(&mut received).await.unwrap();
        assert_eq!(received.as_slice(), request);
        connection.write_all(&received).await.unwrap();
    })
    .await
    .expect("original hostname receives the HTTP request");
    device.sink
        .wait_for(|packets| {
            packets.iter().any(|packet| {
                parse_segment(packet).is_ok_and(|segment| {
                    segment.src == target.ip()
                        && segment.src_port == target.port()
                        && segment.dst_port == source
                        && segment.payload == request
                })
            })
        })
        .await;
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn udp_datagrams_cross_the_tunnel_in_both_directions() {
    verify_udp_echo(&direct_config(), DEVICE_IP, "127.0.0.1:0").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ipv6_udp_datagrams_cross_the_tunnel_in_both_directions() {
    verify_udp_echo(
        &direct_config(),
        "fdfe:dcba:9876::1".parse().unwrap(),
        "[::1]:0",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn named_direct_udp_crosses_the_tunnel_after_rematch() {
    verify_udp_echo(&rematch_config(), DEVICE_IP, "127.0.0.1:0").await;
    verify_udp_echo(
        "mode: global\n\
         proxy-groups: [{name: GLOBAL, type: select, proxies: [COMPATIBLE], disable-udp: true}]\n\
         rules: ['MATCH,REJECT']\n",
        DEVICE_IP,
        "127.0.0.1:0",
    ).await;

    let blocked = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = blocked.local_addr().unwrap();
    let config = format!(
        "proxies: [{{name: Closed, type: reject}}]\n\
         proxy-groups: [{{name: Skip, type: select, proxies: [PASS-RULE], disable-udp: true}}]\n\
         sub-rules:\n  branch: ['MATCH,Skip', 'DST-PORT,{},Closed', 'MATCH,DIRECT']\n\
         rules: ['SUB-RULE,(NETWORK,UDP),branch', 'MATCH,DIRECT']\n",
        target.port(),
    );
    let device = Device::start(&config, TunnelOptions::default());
    let source = SocketAddr::new(DEVICE_IP, device.next_port());
    send_tunnel_udp(&device, source, target, b"blocked");
    wait_dropped_udp(&device, 1).await;
    assert_eq!(device.tunnel.stats().udp_replies, 0);
    assert_eq!(
        blocked.try_recv_from(&mut [0; 16]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
    );
    device.tunnel.stop();
}

async fn verify_udp_echo(config: &str, device_ip: IpAddr, bind: &str) {
    let server = UdpSocket::bind(bind).await.unwrap();
    let target = server.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0u8; 128];
        let (read, from) = server.recv_from(&mut buffer).await.unwrap();
        server.send_to(&buffer[..read], from).await.unwrap();
    });

    let device = Device::start(config, TunnelOptions::default());
    let port = device.next_port();
    let query = ipstack::build_udp_packet(device_ip, target.ip(), port, target.port(), b"pong", 64)
        .unwrap();
    device.send(&query);
    let packets = device
        .sink
        .wait_for(|packets| {
            packets.iter().any(|packet| {
                ipstack::parse_ip_packet(packet).map(|p| p.protocol) == Ok(ipstack::IPPROTO_UDP)
            })
        })
        .await;
    let reply = packets
        .iter()
        .find_map(|packet| ipstack::parse_ip_packet(packet).ok())
        .expect("UDP reply");
    assert_eq!(reply.protocol, ipstack::IPPROTO_UDP);
    assert_eq!(reply.src, target.ip());
    assert_eq!(reply.dst, device_ip);
    let udp = ipstack::parse_udp(&reply).expect("UDP datagram");
    assert_eq!(udp.payload, b"pong");
    assert_eq!(udp.dst_port, port);
    assert_eq!(udp.src_port, target.port());
    // The sink can publish the reply before the sender updates its counters.
    let stats = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let stats = device.tunnel.stats();
            if stats.udp_replies != 0 {
                break stats;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("UDP reply counter");
    assert_eq!(stats.udp_flows, 1, "{stats:?}");
    assert_eq!(stats.udp_flow_high, 1, "{stats:?}");
    assert_eq!(stats.udp_replies, 1, "{stats:?}");
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn tun_udp_routes_ipv4_and_ipv6_using_dscp_without_ecn() {
    for (source, bind) in [(DEVICE_IP, "127.0.0.1:0"), ("fd00::2".parse().unwrap(), "[::1]:0")] {
        let peer = UdpSocket::bind(bind).await.unwrap();
        let target = peer.local_addr().unwrap();
        let yaml = direct_config().replace("MATCH,DIRECT", "DSCP,46/20-22,DIRECT\n  - MATCH,REJECT");
        let device = Device::start(&yaml, TunnelOptions::default());
        let port = device.next_port();
        let make_packet = |data: &[u8]| {
            ipstack::build_udp_packet(source, target.ip(), port, target.port(), data, 64).unwrap()
        };
        device.send(&make_packet(b"default"));
        let mut marked = make_packet(b"marked");
        let traffic_class = (46 << 2) | 3;
        if source.is_ipv4() {
            marked[1] = traffic_class;
            // Only the IPv4 DS field changed, so update the one's-complement
            // checksum using the previous header sum.
            let previous = u16::from_be_bytes([marked[10], marked[11]]);
            let sum = u32::from(!previous) + u32::from(traffic_class);
            let checksum = !((sum as u16) + ((sum >> 16) as u16));
            marked[10..12].copy_from_slice(&checksum.to_be_bytes());
        } else {
            marked[0] |= traffic_class >> 4;
            marked[1] |= traffic_class << 4;
        }
        device.send(&marked);
        let mut buffer = [0u8; 32];
        let received = tokio::time::timeout(Duration::from_secs(2), peer.recv(&mut buffer))
            .await.unwrap().unwrap();
        assert_eq!(&buffer[..received], b"marked");
        device.tunnel.stop();
    }
}

/// A minimal SOCKS5 server with a UDP relay: RFC 1928 method negotiation,
/// `UDP ASSOCIATE`, and one datagram round-trip per client packet. It proves
/// the TUN data plane really uses `Socks5Udp`, not a DIRECT fallback.
async fn socks5_udp_peer() -> u16 {
    let (port, relay) = socks5_udp_relay().await;

    tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_535];
        loop {
            let Ok((read, from)) = relay.recv_from(&mut buffer).await else {
                return;
            };
            let Some(datagram) = billow_kernel::outbound::udp::parse_datagram(&buffer[..read])
            else {
                continue;
            };
            let payload = buffer[datagram.offset..read].to_vec();
            let host = match datagram.target.host.as_str() {
                "udp-probe.test" => "127.0.0.1",
                host => host,
            };
            let Ok(ip) = host.parse::<IpAddr>() else {
                continue;
            };
            let target = SocketAddr::new(ip, datagram.target.port);
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let _ = peer.send_to(&payload, target).await;
            let mut reply = vec![0u8; 65_535];
            let Ok(Ok((n, source))) =
                tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut reply)).await
            else {
                continue;
            };
            let origin = billow_kernel::outbound::Target {
                host: source.ip().to_string(),
                port: source.port(),
            };
            let mut packet = vec![0u8, 0u8, 0u8];
            packet.extend_from_slice(&billow_kernel::outbound::udp::address_header(&origin));
            packet.extend_from_slice(&reply[..n]);
            let _ = relay.send_to(&packet, from).await;
        }
    });

    port
}

async fn socks5_udp_relay() -> (u16, UdpSocket) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let relay_addr = relay_addr;
            tokio::spawn(async move {
                let mut greeting = [0u8; 2];
                if stream.read_exact(&mut greeting).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; greeting[1] as usize];
                if stream.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if stream.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }
                let mut request = [0u8; 4];
                if stream.read_exact(&mut request).await.is_err() {
                    return;
                }
                let skip = match request[3] {
                    0x01 => 4,
                    0x04 => 16,
                    0x03 => {
                        let mut len = [0u8; 1];
                        if stream.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        1 + len[0] as usize
                    }
                    _ => return,
                };
                let mut rest = vec![0u8; skip + 2];
                if stream.read_exact(&mut rest).await.is_err() {
                    return;
                }
                let mut reply = vec![0x05, 0x00, 0x00, 0x01];
                reply.extend_from_slice(&[127, 0, 0, 1]);
                reply.extend_from_slice(&relay_addr.port().to_be_bytes());
                if stream.write_all(&reply).await.is_err() {
                    return;
                }
                // Keep the control connection alive: the association ends with
                // it, and the kernel keeps it open while a flow is live.
                let mut scratch = [0u8; 64];
                while stream.read(&mut scratch).await.unwrap_or(0) > 0 {}
            });
        }
    });
    (port, relay)
}

// ---------------------------------------------------------------------------
// TUIC `udp-over-stream` peer: proves the TUN data plane opens one UoT stream
// per destination instead of refusing the family.
// ---------------------------------------------------------------------------

struct PeerCert {
    der: Vec<u8>,
    key: PathBuf,
    dir: PathBuf,
}

impl Drop for PeerCert {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn make_peer_cert() -> PeerCert {
    let dir = std::env::temp_dir().join(format!(
        "billow-tun-tuic-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("key.pem");
    let cert = dir.join("cert.pem");
    let status = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes"])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .args([
            "-days",
            "1",
            "-subj",
            "/CN=billow-tun-tuic",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("openssl is required for the TUIC UoT peer");
    assert!(status.success(), "openssl failed to mint the peer certificate");
    let pem = std::fs::read_to_string(&cert).unwrap();
    let der = rustls_pemfile::certs(&mut pem.as_bytes())
        .next()
        .unwrap()
        .unwrap()
        .as_ref()
        .to_vec();
    PeerCert { der, key, dir }
}

fn peer_tls_config(cert: &PeerCert) -> rustls::ServerConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der.clone())],
            rustls_pemfile::private_key(&mut std::io::BufReader::new(
                std::fs::File::open(&cert.key).unwrap(),
            ))
            .unwrap()
            .unwrap(),
        )
        .unwrap()
}

fn peer_server_config(cert: &PeerCert, alpn: &[u8]) -> quinn::ServerConfig {
    let mut config = peer_tls_config(cert);
    config.alpn_protocols = vec![alpn.to_vec()];
    let crypto = QuicServerConfig::try_from(config).unwrap();
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(64 * 1024));
    transport.datagram_send_buffer_size(64 * 1024);
    server.transport_config(Arc::new(transport));
    server
}

#[tokio::test(flavor = "multi_thread")]
async fn anytls_keeps_the_tun_download_open_after_the_device_sends_fin() {
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(peer_tls_config(&make_peer_cert())));
    for via_http in [false, true] {
        verify_anytls_tun_half_close(acceptor.clone(), via_http).await;
    }
}

async fn verify_anytls_tun_half_close(acceptor: tokio_rustls::TlsAcceptor, via_http: bool) {
    const WASTE: u8 = 0;
    const SYN: u8 = 1;
    const PSH: u8 = 2;
    const FIN: u8 = 3;
    const SETTINGS: u8 = 4;
    const REQUEST: &[u8] = b"device request";
    const RESPONSE: &[u8] = b"delayed reply through AnyTLS";

    async fn read_frame(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> (u8, u32, Vec<u8>) {
        loop {
            let command = stream.read_u8().await.unwrap();
            let id = stream.read_u32().await.unwrap();
            let size = stream.read_u16().await.unwrap();
            let mut data = vec![0; size as usize];
            stream.read_exact(&mut data).await.unwrap();
            if command != WASTE {
                return (command, id, data);
            }
        }
    }

    async fn write_frame(stream: &mut (impl tokio::io::AsyncWrite + Unpin), command: u8, data: &[u8]) {
        stream.write_u8(command).await.unwrap();
        stream.write_u32(1).await.unwrap();
        stream.write_u16(data.len() as u16).await.unwrap();
        stream.write_all(data).await.unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_port = listener.local_addr().unwrap().port();
    let target: SocketAddr = "192.0.2.24:443".parse().unwrap();
    let http_server: SocketAddr = "192.0.2.25:8080".parse().unwrap();
    let anytls_target = if via_http { http_server } else { target };
    let peer = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        let mut auth = [0; 32];
        stream.read_exact(&mut auth).await.unwrap();
        let size = stream.read_u16().await.unwrap();
        stream.read_exact(&mut vec![0; size as usize]).await.unwrap();
        assert_eq!(read_frame(&mut stream).await.0, SETTINGS);
        assert_eq!(read_frame(&mut stream).await, (SYN, 1, vec![]));
        let IpAddr::V4(ip) = anytls_target.ip() else { unreachable!() };
        let mut destination = vec![1];
        destination.extend(ip.octets());
        destination.extend(anytls_target.port().to_be_bytes());
        assert_eq!(read_frame(&mut stream).await, (PSH, 1, destination));
        if via_http {
            let (cmd, sid, connect) = read_frame(&mut stream).await;
            assert_eq!((cmd, sid), (PSH, 1));
            assert!(connect.starts_with(format!("CONNECT {target} HTTP/1.1\r\n").as_bytes()));
            write_frame(&mut stream, PSH, b"HTTP/1.1 200 OK\r\n\r\n").await;
            stream.flush().await.unwrap();
        }
        assert_eq!(read_frame(&mut stream).await, (PSH, 1, REQUEST.to_vec()));

        // The device sent its FIN with the request. The carrier must stay
        // open until the peer replies and ends the logical stream.
        let early = tokio::time::timeout(Duration::from_millis(150), read_frame(&mut stream)).await;
        assert!(early.is_err(), "AnyTLS received a premature frame: {early:?}");
        write_frame(&mut stream, PSH, RESPONSE).await;
        write_frame(&mut stream, FIN, &[]).await;
        stream.flush().await.unwrap();
    });

    let anytls = format!(
        "  - {{name: anytls, type: anytls, server: 127.0.0.1, port: {peer_port}, password: fixture, skip-cert-verify: true}}\n",
    );
    let yaml = if via_http {
        format!(
            "proxies:\n{anytls}  - {{name: exit, type: http, server: {}, port: {}, dialer-proxy: anytls}}\nrules: ['MATCH,exit']\n",
            http_server.ip(), http_server.port(),
        )
    } else {
        format!("proxies:\n{anytls}rules: ['MATCH,anytls']\n")
    };
    let device = Device::start(&yaml, TunnelOptions::default());
    let port = device.next_port();
    device.send_tcp(port, target, 1000, 0, FLAG_SYN, &[]);
    let packets = device.wait_tcp(port, target, FLAG_SYN | FLAG_ACK).await;
    let syn_ack = packet_for(&packets, port, target, FLAG_SYN | FLAG_ACK).unwrap();
    device.send_tcp(port, target, 1001, syn_ack.seq.wrapping_add(1), FLAG_ACK | FLAG_PSH | FLAG_FIN, REQUEST);

    tokio::time::timeout(Duration::from_secs(3), peer).await.unwrap().unwrap();
    let packets = device.wait_tcp(port, target, FLAG_FIN | FLAG_ACK).await;
    let received: Vec<_> = packets.iter().filter_map(|packet| parse_segment(packet).ok())
        .flat_map(|segment| segment.payload.iter().copied()).collect();
    assert_eq!(received, RESPONSE);
    let fin = packet_for(&packets, port, target, FLAG_FIN | FLAG_ACK).unwrap();
    device.send_tcp(
        port, target, 1002 + REQUEST.len() as u32,
        fin.seq.wrapping_add(fin.payload.len() as u32 + 1), FLAG_ACK, &[],
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        while device.tunnel.stats().tcp_flows != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("device ACK releases the completed tunnel flow");
    device.tunnel.stop();
}

/// TUIC address (`type` 0 = domain, 1 = IPv4, 2 = IPv6, then port).
async fn peer_read_address(recv: &mut quinn::RecvStream) -> std::io::Result<(String, u16)> {
    let mut kind = [0u8; 1];
    recv.read_exact(&mut kind)
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let host = match kind[0] {
        0 => {
            let mut len = [0u8; 1];
            recv.read_exact(&mut len)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            let mut name = vec![0u8; len[0] as usize];
            recv.read_exact(&mut name)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            String::from_utf8(name).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "domain")
            })?
        }
        1 => {
            let mut addr = [0u8; 4];
            recv.read_exact(&mut addr)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            Ipv4Addr::from(addr).to_string()
        }
        2 => {
            let mut addr = [0u8; 16];
            recv.read_exact(&mut addr)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            std::net::Ipv6Addr::from(addr).to_string()
        }
        other => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("bad TUIC address type {other}"),
            ))
        }
    };
    let mut port = [0u8; 2];
    recv.read_exact(&mut port)
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok((host, u16::from_be_bytes(port)))
}

/// UoT address (`sing/common/uot`): 0 = IPv4, 1 = IPv6, 2 = FQDN, then port.
async fn peer_read_uot_address(recv: &mut quinn::RecvStream) -> std::io::Result<(String, u16)> {
    let mut kind = [0u8; 1];
    recv.read_exact(&mut kind)
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let host = match kind[0] {
        0 => {
            let mut addr = [0u8; 4];
            recv.read_exact(&mut addr)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            Ipv4Addr::from(addr).to_string()
        }
        1 => {
            let mut addr = [0u8; 16];
            recv.read_exact(&mut addr)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            std::net::Ipv6Addr::from(addr).to_string()
        }
        2 => {
            let mut len = [0u8; 1];
            recv.read_exact(&mut len)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            let mut name = vec![0u8; len[0] as usize];
            recv.read_exact(&mut name)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            String::from_utf8(name)
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "domain"))?
        }
        other => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("bad UoT address type {other}"),
            ))
        }
    };
    let mut port = [0u8; 2];
    recv.read_exact(&mut port)
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok((host, u16::from_be_bytes(port)))
}

/// Minimal TUIC v5 + `sp.v2.udp-over-tcp.arpa` server: authenticate with the
/// exporter token, read the v2 unconnected request and echo addressed datagrams.
async fn tuic_uot_peer() -> (u16, Arc<Mutex<Vec<String>>>) {
    const PASSWORD: &[u8] = b"tun-tuic-secret";
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    drop(socket);
    let cert = make_peer_cert();
    let endpoint = quinn::Endpoint::server(
        peer_server_config(&cert, b"h3"),
        SocketAddr::from(([127, 0, 0, 1], port)),
    )
    .expect("TUIC UoT endpoint");
    let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let log_task = log.clone();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let log = log_task.clone();
            tokio::spawn(async move {
                let Ok(connection) = incoming.await else {
                    return;
                };
                let mut auth = match connection.accept_uni().await {
                    Ok(stream) => stream,
                    Err(_) => return,
                };
                let mut header = [0u8; 50];
                if auth.read_exact(&mut header).await.is_err()
                    || header[0] != 0x05
                    || header[1] != 0x00
                {
                    connection.close(quinn::VarInt::from_u32(0xffff_fff1), b"auth");
                    return;
                }
                let mut expected = [0u8; 32];
                if connection
                    .export_keying_material(&mut expected, &header[2..18], PASSWORD)
                    .is_err()
                    || expected != header[18..50]
                {
                    connection.close(quinn::VarInt::from_u32(0xffff_fff1), b"auth");
                    return;
                }
                log.lock().unwrap().push("auth-ok".to_string());
                let (mut send, mut recv) = match connection.accept_bi().await {
                    Ok(pair) => pair,
                    Err(_) => return,
                };
                let mut head = [0u8; 2];
                if recv.read_exact(&mut head).await.is_err() || head != [0x05, 0x01] {
                    return;
                }
                let Ok((magic, _)) = peer_read_address(&mut recv).await else {
                    return;
                };
                log.lock().unwrap().push(format!("magic={magic}"));
                let mut connect = [0u8; 1];
                if recv.read_exact(&mut connect).await.is_err() || connect[0] != 0 {
                    return;
                }
                let Ok((target, target_port)) = peer_read_address(&mut recv).await else {
                    return;
                };
                log.lock()
                    .unwrap()
                    .push(format!("target={target}:{target_port}"));
                loop {
                    let Ok((host, port)) = peer_read_uot_address(&mut recv).await else {
                        return;
                    };
                    // The mock uses an IPv4 echo target. Its UoT frame has a
                    // different address family byte from the request above.
                    let Ok(ip) = host.parse::<std::net::Ipv4Addr>() else {
                        return;
                    };
                    let mut length = [0u8; 2];
                    if recv.read_exact(&mut length).await.is_err() {
                        return;
                    }
                    let length = u16::from_be_bytes(length) as usize;
                    let mut payload = vec![0u8; length];
                    if recv.read_exact(&mut payload).await.is_err() {
                        return;
                    }
                    let mut address = vec![0];
                    address.extend_from_slice(&ip.octets());
                    address.extend_from_slice(&port.to_be_bytes());
                    if send.write_all(&address).await.is_err()
                        || send.write_all(&(length as u16).to_be_bytes()).await.is_err()
                        || send.write_all(&payload).await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    (port, log)
}

#[tokio::test(flavor = "multi_thread")]
async fn tuic_udp_over_stream_datagrams_cross_the_tunnel() {
    let (peer, log) = tuic_uot_peer().await;
    let config = format!(
        "mixed-port: {}\nlog-level: warn\nproxies:\n  - {{name: t1, type: tuic, server: 127.0.0.1, port: {peer}, uuid: 9d0cb9d0-964f-4ef6-897d-6c6b3ccf9e68, password: tun-tuic-secret, skip-cert-verify: true, udp-over-stream: true, udp-over-stream-version: 2}}\nrules:\n  - 'MATCH,t1'\n",
        free_port()
    );
    let device = Device::start(&config, TunnelOptions::default());
    let target = SocketAddr::from(([127, 0, 0, 1], 5353));
    let port = device.next_port();
    let query = ipstack::build_udp_packet(
        DEVICE_IP,
        target.ip(),
        port,
        target.port(),
        b"tun-tuic-uot",
        64,
    )
    .unwrap();
    device.send(&query);
    let packets = device
        .sink
        .wait_for(|packets| {
            packets.iter().any(|packet| {
                ipstack::parse_ip_packet(packet).map(|p| p.protocol) == Ok(ipstack::IPPROTO_UDP)
            })
        })
        .await;
    let reply = packets
        .iter()
        .find_map(|packet| ipstack::parse_ip_packet(packet).ok())
        .expect("UDP reply");
    assert_eq!(reply.protocol, ipstack::IPPROTO_UDP);
    assert_eq!(reply.src, target.ip());
    assert_eq!(reply.dst, DEVICE_IP);
    let udp = ipstack::parse_udp(&reply).expect("UDP datagram");
    assert_eq!(udp.payload, b"tun-tuic-uot");
    assert_eq!(udp.dst_port, port);
    assert_eq!(udp.src_port, target.port());
    let entries = log.lock().unwrap().clone();
    assert!(entries.iter().any(|entry| entry == "auth-ok"), "{entries:?}");
    assert!(
        entries
            .iter()
            .any(|entry| entry == "magic=sp.v2.udp-over-tcp.arpa"),
        "{entries:?}"
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry == "target=127.0.0.1:5353"),
        "{entries:?}"
    );
    let stats = device.tunnel.stats();
    assert_eq!(stats.udp_replies, 1, "{stats:?}");
    assert_eq!(stats.unsupported_protocols, 0, "{stats:?}");
    device.tunnel.stop();
}

/// Minimal Hysteria v1 peer: control hello, then the `udp=1` stream and QUIC
/// datagram echo (proves the TUN data plane uses the v1 UDP session).
async fn hysteria_udp_peer() -> u16 {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    drop(socket);
    let cert = make_peer_cert();
    let endpoint = quinn::Endpoint::server(
        peer_server_config(&cert, b"hysteria"),
        SocketAddr::from(([127, 0, 0, 1], port)),
    )
    .expect("hysteria endpoint");
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(connection) = incoming.await else {
                    return;
                };
                let Ok((mut control_send, mut control_recv)) = connection.accept_bi().await else {
                    return;
                };
                let mut head = [0u8; 19];
                if control_recv.read_exact(&mut head).await.is_err() {
                    return;
                }
                let send_bps = u64::from_be_bytes(head[1..9].try_into().unwrap());
                let recv_bps = u64::from_be_bytes(head[9..17].try_into().unwrap());
                let auth_len = u16::from_be_bytes([head[17], head[18]]) as usize;
                let mut auth = vec![0u8; auth_len];
                if control_recv.read_exact(&mut auth).await.is_err() {
                    return;
                }
                let mut hello = vec![1u8];
                hello.extend_from_slice(&send_bps.to_be_bytes());
                hello.extend_from_slice(&recv_bps.to_be_bytes());
                hello.extend_from_slice(&0u16.to_be_bytes());
                let _ = control_send.write_all(&hello).await;
                let _ = control_send.finish();
                let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                    return;
                };
                let mut request = [0u8; 5];
                if recv.read_exact(&mut request).await.is_err() || request[0] != 1 {
                    return;
                }
                let mut response = vec![1u8];
                response.extend_from_slice(&7u32.to_be_bytes());
                response.extend_from_slice(&0u16.to_be_bytes());
                let _ = send.write_all(&response).await;
                let echo = connection.clone();
                tokio::spawn(async move {
                    while let Ok(datagram) = echo.read_datagram().await {
                        if echo.send_datagram(datagram).is_err() {
                            break;
                        }
                    }
                });
                let mut buffer = [0u8; 64];
                while let Ok(Some(_)) = recv.read(&mut buffer).await {}
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn hysteria_udp_session_crosses_the_tunnel() {
    let peer = hysteria_udp_peer().await;
    let config = format!(
        "mixed-port: {}\nlog-level: warn\nproxies:\n  - {{name: h1, type: hysteria, server: 127.0.0.1, port: {peer}, up: 50 Mbps, down: 50 Mbps, auth-str: hysteria-secret, skip-cert-verify: true}}\nrules:\n  - 'MATCH,h1'\n",
        free_port()
    );
    let device = Device::start(&config, TunnelOptions::default());
    let target = SocketAddr::from(([127, 0, 0, 1], 5353));
    let port = device.next_port();
    let query = ipstack::build_udp_packet(
        DEVICE_IP,
        target.ip(),
        port,
        target.port(),
        b"tun-hysteria-udp",
        64,
    )
    .unwrap();
    device.send(&query);
    let packets = device
        .sink
        .wait_for(|packets| {
            packets.iter().any(|packet| {
                ipstack::parse_ip_packet(packet).map(|p| p.protocol) == Ok(ipstack::IPPROTO_UDP)
            })
        })
        .await;
    let reply = packets
        .iter()
        .find_map(|packet| ipstack::parse_ip_packet(packet).ok())
        .expect("UDP reply");
    assert_eq!(reply.protocol, ipstack::IPPROTO_UDP);
    assert_eq!(reply.src, target.ip());
    assert_eq!(reply.dst, DEVICE_IP);
    let udp = ipstack::parse_udp(&reply).expect("UDP datagram");
    assert_eq!(udp.payload, b"tun-hysteria-udp");
    assert_eq!(udp.dst_port, port);
    assert_eq!(udp.src_port, target.port());
    let stats = device.tunnel.stats();
    assert_eq!(stats.udp_replies, 1, "{stats:?}");
    assert_eq!(stats.unsupported_protocols, 0, "{stats:?}");
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn socks5_udp_datagrams_cross_the_tunnel_in_both_directions() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0; 8192];
        while let Ok((read, from)) = echo.recv_from(&mut buffer).await {
            let _ = echo.send_to(&buffer[..read], from).await;
        }
    });
    let peer = socks5_udp_peer().await;
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let controller = control.local_addr().unwrap();
    let config = format!(
        r#"mixed-port: {}
log-level: warn
external-controller: {controller}
secret: tun-udp
profile: {{x-billow-profile-id: p2, x-billow-profile-name: 视频}}
proxies:
  - {{name: s5, type: socks5, server: 127.0.0.1, port: {peer}, udp: true}}
proxy-groups:
  - {{name: outer, type: select, proxies: [tcp-only]}}
  - {{name: tcp-only, type: select, proxies: [REJECT], disable-udp: true}}
  - {{name: fallback, type: select, proxies: [s5]}}
rules: ['IP-CIDR,127.0.0.1/32,outer', 'IP-CIDR,127.0.0.1/32,fallback', 'MATCH,REJECT']
"#,
        free_port()
    );
    drop(control);
    let device = Device::start(&config, TunnelOptions::default());
    let port = device.next_port();
    let large = vec![0xa5; 8192];
    let mut total = 0;
    for payload in [b"tun-socks5".as_slice(), &large] {
        let query = ipstack::build_udp_packet(
            DEVICE_IP,
            echo_addr.ip(),
            port,
            echo_addr.port(),
            payload,
            64,
        )
        .unwrap();
        device.send(&query);
        let packets = device
            .sink
            .wait_for(|packets| {
                packets.iter().any(|packet| {
                    ipstack::parse_ip_packet(packet).map(|p| p.protocol) == Ok(ipstack::IPPROTO_UDP)
                })
            })
            .await;
        let reply = packets
            .iter()
            .filter_map(|packet| ipstack::parse_ip_packet(packet).ok())
            .find(|packet| packet.protocol == ipstack::IPPROTO_UDP)
            .expect("UDP reply");
        assert_eq!(reply.src, echo_addr.ip());
        assert_eq!(reply.dst, DEVICE_IP);
        let udp = ipstack::parse_udp(&reply).expect("UDP datagram");
        assert_eq!(udp.payload, payload);
        assert_eq!(udp.dst_port, port);
        assert_eq!(udp.src_port, echo_addr.port());
        total += payload.len();
    }
    let stats = device.tunnel.stats();
    assert_eq!(stats.udp_replies, 2, "{stats:?}");
    assert_eq!(stats.unsupported_protocols, 0, "{stats:?}");
    let traffic = smart_udp_control(controller, "GET", "/connections?traffic=true&byChain=true").await;
    let (headers, body) = traffic.split_once("\r\n\r\n").unwrap();
    assert!(headers.starts_with("HTTP/1.1 200 "));
    assert_eq!(serde_json::from_str::<serde_json::Value>(body).unwrap(), serde_json::json!({
        "byChain": true, "uploadTotal": total, "downloadTotal": total,
        "connections": [{
            "id": "chain-0", "chains": ["s5", "fallback"], "profile": {"id": "p2", "name": "视频"},
            "upload": total, "download": total
        }]
    }));
    device.tunnel.stop();
}

/// A TUN UDP association is spawned as its own task; it must re-enter the
/// engine's `proxy-server-nameserver` scope. The proxy server name exists only
/// in the test DNS server, so the data plane cannot reach the peer otherwise.
#[tokio::test(flavor = "multi_thread")]
async fn spawned_tun_udp_association_uses_proxy_server_nameserver() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0u8; 128];
        if let Ok((read, from)) = echo.recv_from(&mut buffer).await {
            let _ = echo.send_to(&buffer[..read], from).await;
        }
    });
    let peer = socks5_udp_peer().await;
    let (dns_port, queries) = spawn_a_record_dns();
    let dead = free_port();
    let config = format!(
        "mixed-port: {}\nlog-level: warn\ndns:\n  enable: true\n  ipv6: false\n  nameserver: ['udp://127.0.0.1:{dead}']\n  proxy-server-nameserver: ['udp://127.0.0.1:{dns_port}']\nproxies:\n  - {{name: s5, type: socks5, server: s5.pool.test, port: {peer}, udp: true, ip-version: ipv4}}\nrules:\n  - 'MATCH,s5'\n",
        free_port()
    );
    let device = Device::start(&config, TunnelOptions::default());
    let port = device.next_port();
    let query = ipstack::build_udp_packet(
        DEVICE_IP,
        echo_addr.ip(),
        port,
        echo_addr.port(),
        b"tun-pool-dns",
        64,
    )
    .unwrap();
    device.send(&query);
    let packets = device
        .sink
        .wait_for(|packets| {
            packets.iter().any(|packet| {
                ipstack::parse_ip_packet(packet).map(|p| p.protocol) == Ok(ipstack::IPPROTO_UDP)
            })
        })
        .await;
    let reply = packets
        .iter()
        .find_map(|packet| ipstack::parse_ip_packet(packet).ok())
        .expect("UDP reply");
    let udp = ipstack::parse_udp(&reply).expect("UDP datagram");
    assert_eq!(udp.payload, b"tun-pool-dns");
    assert!(
        queries.load(Ordering::Relaxed) > 0,
        "the spawned association must query proxy-server-nameserver"
    );
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn proxied_udp_replies_preserve_the_device_fake_ip() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let (seen, request) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut buffer = [0u8; 128];
        let (read, source) = echo.recv_from(&mut buffer).await.unwrap();
        echo.send_to(&buffer[..read], source).await.unwrap();
        let _ = seen.send(buffer[..read].to_vec());
    });
    let peer = socks5_udp_peer().await;
    let (dns, _) = spawn_a_record_dns();
    let config = format!(
        "mixed-port: {}\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.19.0.1/16\n  nameserver: ['udp://127.0.0.1:{dns}']\nproxies:\n  - {{name: s5, type: socks5, server: 127.0.0.1, port: {peer}, udp: true}}\nrules: ['DOMAIN,udp-probe.test,s5', 'MATCH,REJECT']\n",
        free_port()
    );
    let device = Device::start(&config, TunnelOptions::default());
    let dns_ip = "198.19.0.1".parse().unwrap();
    let mut question = vec![0x13, 0x37, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    question.extend_from_slice(b"\x09udp-probe\x04test\0\0\x01\0\x01");
    let dns_port = device.next_port();
    device.send(&ipstack::build_udp_packet(DEVICE_IP, dns_ip, dns_port, 53, &question, 64).unwrap());
    let packets = device.sink.wait_for(|packets| !packets.is_empty()).await;
    let packet = ipstack::parse_ip_packet(&packets[0]).unwrap();
    let answer = ipstack::parse_udp(&packet).unwrap().payload;
    assert_eq!(&answer[6..8], &[0, 1]);
    let address: [u8; 4] = answer[answer.len() - 4..].try_into().unwrap();
    assert_eq!(&address[..2], &[198, 19]);
    let fake_ip = IpAddr::from(address);
    let source = device.next_port();
    device.send(&ipstack::build_udp_packet(DEVICE_IP, fake_ip, source, echo_port, b"turn-probe", 64).unwrap());
    let received = tokio::time::timeout(Duration::from_secs(3), request).await
        .expect("proxy delivered the datagram to the peer").unwrap();
    assert_eq!(received, b"turn-probe");
    let packets = device.sink.wait_for(|packets| !packets.is_empty()).await;
    let packet = ipstack::parse_ip_packet(&packets[0]).unwrap();
    let reply = ipstack::parse_udp(&packet).unwrap();
    assert_eq!((reply.src, reply.src_port, reply.dst_port), (fake_ip, echo_port, source));
    assert_eq!(reply.payload, b"turn-probe");
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn dual_stack_fake_ip_udp_flows_survive_tunnel_reload() {
    let (dns, _) = spawn_a_record_dns();
    let mixed = free_port();
    let config = format!(
        r#"mixed-port: {mixed}
ipv6: true
hosts: {{'udp-v4.test': 127.0.0.1, 'udp-v6.test': '::1'}}
dns:
  enable: true
  use-hosts: false
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.19.0.1/16
  fake-ip-range6: 'fd00:beef::1/96'
  nameserver: ['udp://127.0.0.1:{dns}']
rules: ['DOMAIN,udp-v4.test,DIRECT', 'DOMAIN,udp-v6.test,DIRECT', 'MATCH,REJECT']
"#,
    );
    let root = std::env::temp_dir().join(format!(
        "billow-fake-ip-udp-reload-{}-{mixed}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("config.yaml");
    std::fs::write(&path, &config).unwrap();
    let device = Device::start_in(&config, root.clone(), TunnelOptions::default());

    let mut fake = Vec::new();
    for (label, qtype) in [(b"udp-v4", 1), (b"udp-v6", 28)] {
        let mut question = vec![0x13, 0x37, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        question.push(label.len() as u8);
        question.extend_from_slice(label);
        question.extend_from_slice(b"\x04test\0");
        question.extend_from_slice(&[0, qtype, 0, 1]);
        let dns_target = "198.19.0.1:53".parse().unwrap();
        let source = SocketAddr::new(DEVICE_IP, device.next_port());
        let answer = tunnel_udp_exchange(&device, source, dns_target, &question).await;
        assert_eq!(&answer[6..8], &[0, 1]);
        fake.push(if qtype == 1 {
            IpAddr::from(<[u8; 4]>::try_from(&answer[answer.len() - 4..]).unwrap())
        } else {
            IpAddr::from(<[u8; 16]>::try_from(&answer[answer.len() - 16..]).unwrap())
        });
    }
    assert_eq!(fake, ["198.19.0.4".parse::<IpAddr>().unwrap(), "fd00:beef::4".parse().unwrap()]);

    let mut peers = Vec::new();
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let socket = UdpSocket::bind(bind).await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let peer = tokio::spawn(async move {
            let mut buffer = [0u8; 32];
            for expected in [b"before".as_slice(), b"after".as_slice()] {
                let (n, source) = socket.recv_from(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..n], expected);
                socket.send_to(&buffer[..n], source).await.unwrap();
            }
        });
        peers.push((port, peer));
    }
    for payload in [b"before".as_slice(), b"after".as_slice()] {
        if payload == b"after" {
            std::fs::write(&path, format!("{config}# same pools after reload\n")).unwrap();
            device.tunnel.reload().unwrap();
        }
        for (index, src) in [DEVICE_IP, "fd00:beef::2".parse().unwrap()].into_iter().enumerate() {
            let target = SocketAddr::new(fake[index], peers[index].0);
            let source = SocketAddr::new(src, device.next_port());
            let reply = tunnel_udp_exchange(&device, source, target, payload).await;
            assert_eq!(&reply, payload);
        }
    }
    for (_, peer) in peers {
        peer.await.unwrap();
    }
    device.tunnel.stop();
    let _ = std::fs::remove_dir_all(root);
}

async fn tunnel_udp_exchange(
    device: &Device,
    source: SocketAddr,
    target: SocketAddr,
    data: &[u8],
) -> Vec<u8> {
    let packet = ipstack::build_udp_packet(
        source.ip(), target.ip(), source.port(), target.port(), data, 64,
    ).unwrap();
    device.send(&packet);
    let reply = |packet: &[u8]| {
        let ip = ipstack::parse_ip_packet(packet).ok()?;
        if (ip.src, ip.dst) != (target.ip(), source.ip()) {
            return None;
        }
        let udp = ipstack::parse_udp(&ip).ok()?;
        ((udp.src_port, udp.dst_port) == (target.port(), source.port())).then(|| udp.payload.to_vec())
    };
    let packets = device.sink.wait_for(|packets| packets.iter().any(|packet| reply(packet).is_some())).await;
    packets.iter().find_map(|packet| reply(packet)).expect("UDP reply")
}

#[tokio::test(flavor = "multi_thread")]
async fn fake_ip_udp_reuse_switches_the_direct_peer_for_the_same_device_socket() {
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = first.local_addr().unwrap().port();
    let second = UdpSocket::bind(("::1", port)).await.unwrap();
    let (dns, _) = spawn_a_record_dns();
    let config = format!(
        r#"mixed-port: {}
ipv6: true
hosts: {{'first.test': 127.0.0.1, 'second.test': '::1'}}
dns:
  enable: true
  use-hosts: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.19.0.1/29
  nameserver: ['udp://127.0.0.1:{dns}']
rules: ['DOMAIN,first.test,DIRECT', 'DOMAIN,second.test,DIRECT', 'MATCH,REJECT']
"#,
        free_port(),
    );
    let device = Device::start(&config, TunnelOptions::default());
    let mut fake = Vec::new();
    let source = SocketAddr::new(DEVICE_IP, device.next_port());
    for (lookup, label) in [b"first".as_slice(), b"pad-a", b"pad-b", b"second"].into_iter().enumerate() {
        let mut question = vec![0x17, 0x03, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        question.push(label.len() as u8);
        question.extend_from_slice(label);
        question.extend_from_slice(b"\x04test\0\0\x01\0\x01");
        let dns_source = SocketAddr::new(DEVICE_IP, device.next_port());
        let answer = tunnel_udp_exchange(&device, dns_source, "198.19.0.1:53".parse().unwrap(), &question).await;
        assert_eq!(&answer[6..8], &[0, 1]);
        let ip = IpAddr::from(<[u8; 4]>::try_from(&answer[answer.len() - 4..]).unwrap());
        fake.push(ip);
        if lookup == 0 {
            let toward_first = tunnel_udp_exchange(&device, source, SocketAddr::new(ip, port), b"old peer");
            let peer = echo_tunnel_datagram(&first, b"old peer");
            let (reply, ()) = tokio::join!(toward_first, peer);
            assert_eq!(reply, b"old peer");
        }
    }
    assert_eq!(fake, ["198.19.0.4", "198.19.0.5", "198.19.0.6", "198.19.0.4"].map(|s| s.parse::<IpAddr>().unwrap()));

    let toward_second = tunnel_udp_exchange(&device, source, SocketAddr::new(fake[3], port), b"new peer");
    let peer = echo_tunnel_datagram(&second, b"new peer");
    let (reply, ()) = tokio::join!(toward_second, peer);
    assert_eq!(reply, b"new peer");
    let mut unexpected = [0; 32];
    assert!(tokio::time::timeout(Duration::from_millis(100), first.recv_from(&mut unexpected)).await.is_err());
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn udp_direct_selects_one_peer_from_dedicated_dns_or_the_rule_address() {
    let ipv4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = ipv4.local_addr().unwrap().port();
    let ipv6 = UdpSocket::bind(("::1", port)).await.unwrap();
    let (main_dns, _) = spawn_record_dns(Some(Ipv4Addr::LOCALHOST), Some(Ipv6Addr::LOCALHOST));
    let (direct_dns, direct_queries) = spawn_record_dns(None, Some(Ipv6Addr::LOCALHOST));

    for (outbound, dedicated, enable_ipv6, expected_v6) in [
        ("DIRECT", true, true, Some(true)),
        ("local", true, true, Some(true)),
        ("DIRECT", false, true, Some(false)),
        ("local", false, true, Some(true)),
        ("DIRECT", false, false, Some(false)),
        ("local", false, false, None),
    ] {
        let direct_before = direct_queries.load(Ordering::Relaxed);
        let direct_config = if dedicated {
            format!("  direct-nameserver: ['udp://127.0.0.1:{direct_dns}']\n")
        } else {
            String::new()
        };
        let config = format!(
            r#"mixed-port: 0
ipv6: {enable_ipv6}
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.19.0.1/16
  nameserver: ['udp://127.0.0.1:{main_dns}']
{direct_config}proxies: [{{name: local, type: direct, ip-version: ipv6}}]
rules: ['IP-CIDR,127.0.0.1/32,{outbound}', 'MATCH,REJECT']
"#
        );
        let device = Device::start(&config, TunnelOptions::default());
        let mut question = vec![0x13, 0x37, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        question.extend_from_slice(b"\x03udp\x04test\0\0\x01\0\x01");
        let dns_source = SocketAddr::new(DEVICE_IP, device.next_port());
        let reply = tunnel_udp_exchange(&device, dns_source, "198.19.0.1:53".parse().unwrap(), &question).await;
        assert_eq!(&reply[6..8], &[0, 1]);
        let fake = IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&reply[reply.len() - 4..]).unwrap()));
        let source = SocketAddr::new(DEVICE_IP, device.next_port());
        let target = SocketAddr::new(fake, port);
        let payload = b"one peer only";
        let mut unexpected = [0; 32];
        if let Some(expected_v6) = expected_v6 {
            let (selected, other) = if expected_v6 { (&ipv6, &ipv4) } else { (&ipv4, &ipv6) };
            let (reply, ()) = tokio::join!(
                tunnel_udp_exchange(&device, source, target, payload),
                echo_tunnel_datagram(selected, payload),
            );
            assert_eq!(reply, payload);
            assert!(tokio::time::timeout(Duration::from_millis(50), other.recv_from(&mut unexpected)).await.is_err());
        } else {
            let dropped_before = device.tunnel.stats().dropped_inbound;
            send_tunnel_udp(&device, source, target, payload);
            wait_dropped_udp(&device, dropped_before + 1).await;
            assert!(ipv4.try_recv_from(&mut unexpected).is_err());
            assert!(ipv6.try_recv_from(&mut unexpected).is_err());
        }
        assert_eq!(direct_queries.load(Ordering::Relaxed) > direct_before, dedicated);
        device.tunnel.stop();
    }
}

async fn echo_tunnel_datagram(socket: &UdpSocket, expected: &[u8]) {
    let mut payload = [0; 32];
    let (len, source) = tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut payload))
        .await.expect("direct UDP reached the selected peer").unwrap();
    assert_eq!(&payload[..len], expected);
    socket.send_to(expected, source).await.unwrap();
}


// RFC-keyed client Initials used by the parser regressions. The fragmented
// ClientHello advertises padding that is intentionally withheld.
const TUN_QUIC_INITIAL: &str = concat!(
    "c100000001088394c8f03e51570800004060bc46b451919b7ca360c0a54f94c48b73c6241718f7a15b1b16bf79af7f88",
    "3514a11a62fc775e106b44620827fb13e5e574e90274d71ae3b974a7d9d08b3178143caa5057898c6aed930b39ec11aa",
    "50dbb0e140b5f4112f27d5c980503dc328f2",
);
const TUN_QUIC_HEAD: &str = concat!(
    "c100000001088394c8f03e515708000040589f3346b451989b7cf36dc0a54f94c48b73c6241718f7a15b1b16bf79af7f",
    "883514a11a62fc775e106b44620827fb13e5e574e95277d71ae3b974a7d9d08b3179143daa50509d81623fa88751d0a2",
    "77d7377677d046a40dff",
);
const TUN_QUIC_TAIL: &str = concat!(
    "c700000001088394c8f03e51570800001e78276c7ae9b46af7aeabcfbef3c9807b5233337753f074c574d2bd72e1a5",
);

fn send_tunnel_udp(device: &Device, source: SocketAddr, target: SocketAddr, data: &[u8]) {
    device.send(&ipstack::build_udp_packet(
        source.ip(), target.ip(), source.port(), target.port(), data, 64,
    ).unwrap());
}

async fn observe_socks_udp(
    relay: &UdpSocket,
    host: &str,
    port: u16,
    expected: &[u8],
    reply_from: IpAddr,
) {
    let mut packet = [0; 2048];
    let (read, peer) = tokio::time::timeout(Duration::from_secs(5), relay.recv_from(&mut packet))
        .await.expect("SOCKS UDP relay received data").unwrap();
    let datagram = billow_kernel::outbound::udp::parse_datagram(&packet[..read]).unwrap();
    assert_eq!(datagram.target.host, host);
    assert_eq!(datagram.target.port, port);
    assert_eq!(&packet[datagram.offset..read], expected);

    let mut reply = vec![0, 0, 0];
    reply.extend_from_slice(&billow_kernel::outbound::udp::address_header(
        &billow_kernel::outbound::Target { host: reply_from.to_string(), port },
    ));
    reply.extend_from_slice(expected);
    relay.send_to(&reply, peer).await.unwrap();
}

async fn wait_dropped_udp(device: &Device, at_least: u64) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while device.tunnel.stats().dropped_inbound < at_least {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("tunnel counted the discarded datagrams");
}

#[tokio::test(flavor = "multi_thread")]
async fn quic_missing_fake_ip_is_discarded_and_recovers_after_dns() {
    let (peer, relay) = socks5_udp_relay().await;
    let (dns, _) = spawn_a_record_dns();
    let config = format!(
        r#"mixed-port: {}
ipv6: true
dns:
  enable: true
  use-hosts: false
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.19.0.1/16
  fake-ip-range6: 'fd00:beef::1/96'
  nameserver: ['udp://127.0.0.1:{dns}']
sniffer:
  enable: true
  parse-pure-ip: true
  sniff: {{QUIC: {{}}}}
proxies:
  - {{name: s5, type: socks5, server: 127.0.0.1, port: {peer}, udp: true}}
rules: ['MATCH,s5']
"#,
        free_port(),
    );
    let device = Device::start(&config, TunnelOptions::default());
    let initial = hex::decode(TUN_QUIC_INITIAL).unwrap();
    let head = hex::decode(TUN_QUIC_HEAD).unwrap();
    let tail = hex::decode(TUN_QUIC_TAIL).unwrap();
    let targets: [SocketAddr; 2] = ["198.19.0.4:443", "[fd00:beef::4]:443"].map(|addr| addr.parse().unwrap());
    let sources = [DEVICE_IP, DEVICE_IPV6].map(|ip| SocketAddr::new(ip, device.next_port()));
    for (source, target) in sources.into_iter().zip(targets) {
        send_tunnel_udp(&device, source, target, &initial);
        send_tunnel_udp(&device, source, target, b"ordinary");
    }
    wait_dropped_udp(&device, 4).await;
    assert!(tokio::time::timeout(Duration::from_millis(100), relay.recv_from(&mut [0u8; 2048]))
        .await.is_err());

    for (index, qtype) in [1, 28].into_iter().enumerate() {
        let label = [b"udp-v4", b"udp-v6"][index];
        let mut question = vec![0x13, 0x37, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        question.push(label.len() as u8);
        question.extend_from_slice(label);
        question.extend_from_slice(b"\x04test\0");
        question.extend_from_slice(&[0, qtype, 0, 1]);
        let dns_source = SocketAddr::new(DEVICE_IP, device.next_port());
        let answer = tunnel_udp_exchange(&device, dns_source, "198.19.0.1:53".parse().unwrap(), &question).await;
        assert_eq!(&answer[6..8], &[0, 1]);
        let packed = match targets[index].ip() {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        assert!(answer.ends_with(&packed));
        send_tunnel_udp(&device, sources[index], targets[index], &head);
    }

    // The unrelated plain datagram must pass while both Initials are pending.
    let side_source = SocketAddr::new(DEVICE_IP, device.next_port());
    let side_target = "198.51.100.17:443".parse::<SocketAddr>().unwrap();
    send_tunnel_udp(&device, side_source, side_target, b"ordinary");
    tokio::time::timeout(Duration::from_secs(1), observe_socks_udp(
        &relay, "198.51.100.17", 443, b"ordinary", side_target.ip(),
    )).await.expect("unrelated UDP bypasses QUIC read-ahead");

    for (source, target) in sources.into_iter().zip(targets) {
        send_tunnel_udp(&device, source, target, &tail);
        for payload in [&head, &tail] {
            observe_socks_udp(&relay, "example.com", 443, payload, Ipv4Addr::LOCALHOST.into()).await;
        }
    }

    let packets = device.sink.wait_for(|packets| packets.len() >= 5).await;
    for (source, target) in sources.into_iter().zip(targets) {
        let replies: Vec<_> = packets.iter().filter_map(|bytes| {
            let ip = ipstack::parse_ip_packet(bytes).ok()?;
            let udp = ipstack::parse_udp(&ip).ok()?;
            ((SocketAddr::new(udp.src, udp.src_port), SocketAddr::new(udp.dst, udp.dst_port)) == (target, source))
                .then(|| udp.payload.to_vec())
        }).collect();
        assert_eq!(replies, [head.clone(), tail.clone()]);
    }
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn quic_tun_obeys_filters_and_override_controls() {
    let (peer, relay) = socks5_udp_relay().await;
    let initial = hex::decode(TUN_QUIC_INITIAL).unwrap();
    for (parse_ip, policy, filters, port, rule, expected) in [
        (true, true, "", 443, "DOMAIN,quic.example,s5", "quic.example"),
        (true, false, "", 443, "DOMAIN,quic.example,s5", "198.51.100.17"),
        (true, true, "", 8443, "MATCH,s5", "198.51.100.17"),
        (true, true, "  skip-src-address: ['198.18.0.0/24']\n", 443, "MATCH,s5", "198.51.100.17"),
        (true, true, "  skip-dst-address: ['198.51.100.0/24']\n", 443, "MATCH,s5", "198.51.100.17"),
        (true, true, "  skip-domain: ['quic.example']\n", 443, "MATCH,s5", "198.51.100.17"),
        (false, true, "  force-dns-mapping: true\n  force-domain: ['quic.example']\n", 443, "MATCH,s5", "198.51.100.17"),
    ] {
        let rules = if rule == "MATCH,s5" {
            "['MATCH,s5']".to_owned()
        } else {
            format!("['{rule}', 'MATCH,REJECT']")
        };
        let config = format!(
            r#"mixed-port: {}
sniffer:
  enable: true
  parse-pure-ip: {parse_ip}
  override-destination: true
{filters}  sniff:
    QUIC: {{override-destination: {policy}}}
proxies:
  - {{name: s5, type: socks5, server: 127.0.0.1, port: {peer}, udp: true}}
rules: {rules}
"#,
            free_port(),
        );
        let device = Device::start(&config, TunnelOptions::default());
        let source = SocketAddr::new(DEVICE_IP, device.next_port());
        let target = SocketAddr::new("198.51.100.17".parse().unwrap(), port);
        send_tunnel_udp(&device, source, target, &initial);
        let reply_from = if expected == "quic.example" { Ipv4Addr::LOCALHOST.into() } else { target.ip() };
        observe_socks_udp(&relay, expected, port, &initial, reply_from).await;
        let packets = device.sink.wait_for(|packets| !packets.is_empty()).await;
        let ip = ipstack::parse_ip_packet(&packets[0]).unwrap();
        let reply = ipstack::parse_udp(&ip).unwrap();
        assert_eq!((reply.src, reply.src_port, reply.dst_port), (target.ip(), port, source.port()));
        assert_eq!(reply.payload, initial);
        device.tunnel.stop();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn quic_no_rewrite_selects_the_rule_and_keeps_the_original_direct_peer() {
    let original = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = original.local_addr().unwrap();
    let port = target.port();
    let rewritten = UdpSocket::bind((Ipv6Addr::LOCALHOST, port)).await.unwrap();
    let config = format!(
        r#"mixed-port: {}
ipv6: true
hosts: {{'quic.example': '::1'}}
sniffer:
  enable: true
  parse-pure-ip: true
  sniff: {{QUIC: {{ports: [{port}], override-destination: false}}}}
rules: ['DOMAIN,quic.example,DIRECT', 'MATCH,REJECT']
"#,
        free_port(),
    );
    let device = Device::start(&config, TunnelOptions::default());
    let initial = hex::decode(TUN_QUIC_INITIAL).unwrap();
    let source = SocketAddr::new(DEVICE_IP, device.next_port());
    send_tunnel_udp(&device, source, target, &initial);

    let mut payload = [0; 512];
    let (read, peer) = tokio::time::timeout(Duration::from_secs(2), original.recv_from(&mut payload))
        .await.expect("sniffed rule kept the original address").unwrap();
    assert_eq!(&payload[..read], initial);
    original.send_to(&payload[..read], peer).await.unwrap();
    let packets = device.sink.wait_for(|packets| !packets.is_empty()).await;
    let ip = ipstack::parse_ip_packet(&packets[0]).unwrap();
    let reply = ipstack::parse_udp(&ip).unwrap();
    assert_eq!((reply.src, reply.src_port, reply.dst_port), (target.ip(), port, source.port()));
    assert_eq!(reply.payload, initial);
    assert!(tokio::time::timeout(Duration::from_millis(100), rewritten.recv_from(&mut payload)).await.is_err());
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn quic_rewrite_uses_sni_for_rules_and_the_hosts_alias_on_the_wire() {
    let (peer, relay) = socks5_udp_relay().await;
    let config = format!(
        r#"mixed-port: {}
hosts: {{'example.com': canonical.invalid}}
sniffer:
  enable: true
  parse-pure-ip: true
  sniff: {{QUIC: {{ports: [443], override-destination: true}}}}
proxies:
  - {{name: s5, type: socks5, server: 127.0.0.1, port: {peer}, udp: true}}
rules: ['DOMAIN,example.com,s5', 'MATCH,REJECT']
"#,
        free_port(),
    );
    let device = Device::start(&config, TunnelOptions::default());
    let source = SocketAddr::new(DEVICE_IP, device.next_port());
    let target: SocketAddr = "198.51.100.17:443".parse().unwrap();
    let head = hex::decode(TUN_QUIC_HEAD).unwrap();
    let tail = hex::decode(TUN_QUIC_TAIL).unwrap();
    for payload in [&head, &tail] {
        send_tunnel_udp(&device, source, target, payload);
    }
    for payload in [&head, &tail] {
        observe_socks_udp(&relay, "canonical.invalid", 443, payload, Ipv4Addr::LOCALHOST.into())
            .await;
    }
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn quic_replay_waiting_on_direct_dns_does_not_block_another_udp_flow() {
    let silent_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = silent_dns.local_addr().unwrap();
    let side = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let side_target = side.local_addr().unwrap();
    let config = format!(
        r#"mixed-port: {}
ipv6: false
dns:
  enable: true
  nameserver: ['rcode://name_error']
  direct-nameserver: ['udp://{upstream}']
sniffer:
  enable: true
  parse-pure-ip: true
  sniff: {{QUIC: {{ports: [443], override-destination: true}}}}
rules: ['DOMAIN,example.com,DIRECT', 'IP-CIDR,127.0.0.1/32,DIRECT,no-resolve', 'MATCH,REJECT']
"#,
        free_port(),
    );
    let device = Device::start(&config, TunnelOptions::default());
    let side_source = SocketAddr::new(DEVICE_IP, device.next_port());
    let (reply, ()) = tokio::join!(
        tunnel_udp_exchange(&device, side_source, side_target, b"before DNS"),
        echo_tunnel_datagram(&side, b"before DNS"),
    );
    assert_eq!(reply, b"before DNS");

    let source = SocketAddr::new(DEVICE_IP, device.next_port());
    let target = "198.51.100.17:443".parse().unwrap();
    let head = hex::decode(TUN_QUIC_HEAD).unwrap();
    let tail = hex::decode(TUN_QUIC_TAIL).unwrap();
    let dropped_before = device.tunnel.stats().dropped_inbound;
    for payload in [&head, &head, &tail] {
        send_tunnel_udp(&device, source, target, payload);
    }
    let mut query = [0; 512];
    let (read, _) = tokio::time::timeout(Duration::from_secs(2), silent_dns.recv_from(&mut query))
        .await
        .expect("QUIC replay starts the configured DIRECT DNS query")
        .unwrap();
    assert!(query[..read].get(12..).is_some_and(|question| {
        question.starts_with(b"\x07example\x03com\0\0\x01\0\x01")
    }));

    let (reply, ()) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(
            tunnel_udp_exchange(&device, side_source, side_target, b"during DNS"),
            echo_tunnel_datagram(&side, b"during DNS"),
        )
    })
    .await
    .expect("the established DIRECT flow keeps forwarding while the DNS server is silent");
    assert_eq!(reply, b"during DNS");

    // One timeout discards the whole batch. The resolver retries the single
    // failed lookup independently, even after the packets have been dropped.
    let question = query[12..read].to_vec();
    tokio::time::timeout(billow_kernel::dns::DNS_TIMEOUT + Duration::from_secs(2), async {
        while device.tunnel.stats().dropped_inbound < dropped_before + 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let (read, peer) = silent_dns.recv_from(&mut query).await.unwrap();
        assert_eq!(&query[12..read], question);
        // NXDOMAIN finishes the background retry.
        query[2..4].copy_from_slice(&0x8183u16.to_be_bytes());
        silent_dns.send_to(&query[..read], peer).await.unwrap();
    }).await.expect("one timeout discarded all three packets and triggered one DNS retry");
    assert!(tokio::time::timeout(Duration::from_millis(100), silent_dns.recv_from(&mut query))
        .await
        .is_err());
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn quic_controller_reload_discards_old_prefix_and_switches_udp_policy() {
    let (old_peer, old_relay) = socks5_udp_relay().await;
    let (new_peer, new_relay) = socks5_udp_relay().await;
    let mixed_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mixed = mixed_reservation.local_addr().unwrap().port();
    let controller = controller_reservation.local_addr().unwrap();
    let config = |sniff: bool, outbound: &str| {
        format!(
            r#"mixed-port: {mixed}
external-controller: {controller}
secret: quic-reload-test
sniffer:
  enable: {sniff}
  parse-pure-ip: true
  sniff: {{QUIC: {{ports: [443]}}}}
proxies:
  - {{name: old, type: socks5, server: 127.0.0.1, port: {old_peer}, udp: true}}
  - {{name: new, type: socks5, server: 127.0.0.1, port: {new_peer}, udp: true}}
rules: ['MATCH,{outbound}']
"#,
        )
    };
    drop(controller_reservation);
    drop(mixed_reservation);
    let device = Device::start(&config(true, "old"), TunnelOptions::default());
    let head = hex::decode(TUN_QUIC_HEAD).unwrap();
    let tail = hex::decode(TUN_QUIC_TAIL).unwrap();
    let initial = hex::decode(TUN_QUIC_INITIAL).unwrap();
    let source = SocketAddr::new(DEVICE_IP, device.next_port());
    let marker_source = SocketAddr::new(DEVICE_IP, device.next_port());
    let target: SocketAddr = "198.51.100.17:443".parse().unwrap();

    send_tunnel_udp(&device, source, target, &head);
    send_tunnel_udp(&device, marker_source, target, b"before controller reload");
    // The old relay sees the later marker while the first flow is waiting for a tail.
    tokio::time::timeout(Duration::from_secs(1), observe_socks_udp(
        &old_relay, "198.51.100.17", 443, b"before controller reload", target.ip(),
    )).await.expect("the old generation processed the prefix and subsequent marker");

    let body = serde_json::json!({"payload": config(false, "new")}).to_string();
    let response = tokio::time::timeout(Duration::from_secs(2), async {
        let mut stream = TcpStream::connect(controller).await.unwrap();
        let request = format!(
            "PUT /configs?force=true HTTP/1.1\r\nHost: {controller}\r\n\
             Authorization: Bearer quic-reload-test\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len(),
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        response
    })
    .await
    .expect("loopback controller completed config reload");
    assert!(response.starts_with(b"HTTP/1.1 204 "), "{}", String::from_utf8_lossy(&response));

    send_tunnel_udp(&device, source, target, &tail);
    observe_socks_udp(&new_relay, "198.51.100.17", 443, &tail, target.ip()).await;
    send_tunnel_udp(&device, marker_source, target, &initial);
    observe_socks_udp(&new_relay, "198.51.100.17", 443, &initial, target.ip()).await;
    let mut unexpected = [0; 2048];
    // Only the two post-reload inputs may reach a relay. Neither the held
    // head nor any input sent after the PUT may use the original relay.
    assert!(tokio::time::timeout(Duration::from_millis(100), old_relay.recv_from(&mut unexpected))
        .await
        .is_err());
    assert!(tokio::time::timeout(Duration::from_millis(100), new_relay.recv_from(&mut unexpected))
        .await
        .is_err());
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn quic_reload_discards_prefix_and_timeout_replays_to_original_peer() {
    let (peer, relay) = socks5_udp_relay().await;
    let mixed = free_port();
    let config = format!(
        r#"mixed-port: {mixed}
sniffer:
  enable: true
  parse-pure-ip: true
  sniff: {{QUIC: {{ports: [443]}}}}
proxies:
  - {{name: s5, type: socks5, server: 127.0.0.1, port: {peer}, udp: true}}
rules: ['MATCH,s5']
"#,
    );
    let root = std::env::temp_dir().join(format!("billow-quic-reload-{}-{mixed}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("config.yaml"), &config).unwrap();
    let device = Device::start_in(&config, root.clone(), TunnelOptions::default());
    let head = hex::decode(TUN_QUIC_HEAD).unwrap();
    let tail = hex::decode(TUN_QUIC_TAIL).unwrap();
    let source = SocketAddr::new(DEVICE_IP, device.next_port());
    let target = "198.51.100.17:443".parse::<SocketAddr>().unwrap();

    send_tunnel_udp(&device, source, target, &head);
    tokio::time::timeout(Duration::from_secs(1), async {
        while device.tunnel.stats().udp_flows != 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }).await.unwrap();
    device.tunnel.reload().unwrap();
    wait_dropped_udp(&device, 1).await;

    send_tunnel_udp(&device, source, target, &tail);
    observe_socks_udp(&relay, "198.51.100.17", 443, &tail, target.ip()).await;
    let packets = device.sink.wait_for(|packets| !packets.is_empty()).await;
    let ip = ipstack::parse_ip_packet(&packets[0]).unwrap();
    assert_eq!(ipstack::parse_udp(&ip).unwrap().payload, tail);
    let mut unexpected = [0; 2048];
    assert!(tokio::time::timeout(Duration::from_millis(100), relay.recv_from(&mut unexpected)).await.is_err());
    device.tunnel.stop();
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test(flavor = "multi_thread")]
async fn quic_pending_flow_cap_bypasses_and_idle_expiry_releases_the_slots() {
    let (peer, relay) = socks5_udp_relay().await;
    let config = format!(
        r#"mixed-port: {}
sniffer:
  enable: true
  parse-pure-ip: true
  sniff: {{QUIC: {{}}}}
proxies:
  - {{name: s5, type: socks5, server: 127.0.0.1, port: {peer}, udp: true}}
rules: ['MATCH,s5']
"#,
        free_port(),
    );
    let device = Device::start(&config, TunnelOptions {
        udp_idle: Duration::from_secs(1),
        ..TunnelOptions::default()
    });
    let head = hex::decode(TUN_QUIC_HEAD).unwrap();
    let tail = hex::decode(TUN_QUIC_TAIL).unwrap();
    for last in 1..=9 {
        let source = SocketAddr::new(DEVICE_IP, device.next_port());
        let target = SocketAddr::new(Ipv4Addr::new(198, 51, 100, last).into(), 443);
        send_tunnel_udp(&device, source, target, &head);
    }
    // The ninth candidate takes its original path immediately. The first
    // eight retain their datagrams and then release them at UDP idle expiry.
    tokio::time::timeout(Duration::from_secs(1), observe_socks_udp(
        &relay, "198.51.100.9", 443, &head, Ipv4Addr::new(198, 51, 100, 9).into(),
    )).await.expect("read-ahead flow cap leaves later traffic usable");
    wait_dropped_udp(&device, 8).await;

    let source = SocketAddr::new(DEVICE_IP, device.next_port());
    let target = "198.51.100.10:443".parse().unwrap();
    send_tunnel_udp(&device, source, target, &head);
    send_tunnel_udp(&device, source, target, &tail);
    for payload in [&head, &tail] {
        observe_socks_udp(&relay, "example.com", 443, payload, Ipv4Addr::LOCALHOST.into()).await;
    }
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_device_sockets_to_one_remote_keep_their_replies() {
    // Two device sockets (different source ports) reach the same remote at
    // the same time. The shared-socket design would broadcast each reply to
    // both sockets; the per-flow NAT key must deliver each payload exactly to
    // the socket that sent it.
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = server.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 8192];
        loop {
            let Ok((read, from)) = server.recv_from(&mut buffer).await else {
                return;
            };
            let payload = buffer[..read].to_vec();
            if server.send_to(&payload, from).await.is_err() {
                return;
            }
        }
    });

    let device = Device::start(&direct_config(), TunnelOptions::default());
    let first = device.next_port();
    let second = device.next_port();
    let second_payload = vec![0xa5; 8192];
    for (port, payload) in [(first, b"first".as_slice()), (second, second_payload.as_slice())] {
        let packet = ipstack::build_udp_packet(
            DEVICE_IP,
            target.ip(),
            port,
            target.port(),
            payload,
            64,
        )
        .unwrap();
        device.send(&packet);
    }
    let packets = device
        .sink
        .wait_for(|packets| {
            let mut replies = 0;
            for packet in packets {
                if let Ok(parsed) = ipstack::parse_ip_packet(packet) {
                    if parsed.protocol == ipstack::IPPROTO_UDP {
                        replies += 1;
                    }
                }
            }
            replies >= 2
        })
        .await;
    let mut by_port = std::collections::HashMap::new();
    for packet in &packets {
        let Ok(parsed) = ipstack::parse_ip_packet(packet) else {
            continue;
        };
        if parsed.protocol != ipstack::IPPROTO_UDP {
            continue;
        }
        let udp = ipstack::parse_udp(&parsed).expect("UDP reply");
        by_port.insert(udp.dst_port, udp.payload.to_vec());
    }
    assert_eq!(by_port.get(&first).map(Vec::as_slice), Some(b"first".as_slice()));
    assert_eq!(by_port.get(&second).map(Vec::as_slice), Some(second_payload.as_slice()));
    let stats = device.tunnel.stats();
    assert_eq!(stats.udp_flows, 2, "{stats:?}");
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_queries_are_answered_from_the_configured_resolver() {
    // A fake upstream resolver: answers every query with NXDOMAIN-shaped
    // header flags so the test only asserts routing, not DNS semantics.
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0u8; 512];
        while let Ok((read, from)) = upstream.recv_from(&mut buffer).await {
            let mut answer = buffer[..read].to_vec();
            answer[2] |= 0x80; // QR
            answer[3] = (answer[3] & 0xf0) | 3; // NXDOMAIN
            let _ = upstream.send_to(&answer, from).await;
        }
    });
    let config = format!(
        "mixed-port: {}\ndns:\n  enable: true\n  nameserver:\n    - '{}'\nrules:\n  - MATCH,DIRECT\n",
        free_port(),
        upstream_addr
    );
    let device = Device::start(&config, TunnelOptions::default());
    let port = device.next_port();
    // A minimal query for "example.com" A.
    let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e']);
    query.extend_from_slice(&[3, b'c', b'o', b'm', 0]);
    query.extend_from_slice(&[0, 1, 0, 1]);
    let dns_addr = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1));
    let packet = ipstack::build_udp_packet(DEVICE_IP, dns_addr, port, 53, &query, 64).unwrap();
    device.send(&packet);
    let packets = device
        .sink
        .wait_for(|packets| {
            packets.iter().any(|packet| {
                ipstack::parse_ip_packet(packet)
                    .map(|parsed| parsed.protocol == ipstack::IPPROTO_UDP && parsed.src == dns_addr)
                    .unwrap_or(false)
            })
        })
        .await;
    let reply = packets
        .iter()
        .filter_map(|packet| ipstack::parse_ip_packet(packet).ok())
        .find(|parsed| parsed.protocol == ipstack::IPPROTO_UDP && parsed.src == dns_addr)
        .expect("DNS reply");
    let udp = ipstack::parse_udp(&reply).expect("DNS datagram");
    assert_eq!(udp.dst_port, port);
    assert_eq!(udp.src_port, 53);
    assert!(!udp.payload.is_empty());
    assert_eq!(
        &udp.payload[..2],
        &[0x12, 0x34],
        "the transaction id is echoed"
    );
    let stats = device.tunnel.stats();
    assert_eq!(stats.dns_queries, 1, "{stats:?}");
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn rejected_tcp_flows_send_resets_and_release_their_slots() {
    let config = format!(
        "mixed-port: {}\nrules:\n  - IP-CIDR,93.184.216.0/24,REJECT\n  - MATCH,DIRECT\n",
        free_port()
    );
    let device = Device::start(
        &config,
        TunnelOptions {
            max_tcp_flows: 1,
            ..TunnelOptions::default()
        },
    );
    let target: SocketAddr = "93.184.216.34:443".parse().unwrap();
    for rejected in 1..=2 {
        let port = device.next_port();
        device.send_tcp(port, target, 7, 0, FLAG_SYN, &[]);
        let packets = device.wait_tcp(port, target, FLAG_RST).await;
        assert!(packet_for(&packets, port, target, FLAG_RST).is_some());

        tokio::time::timeout(Duration::from_secs(5), async {
            while device.tunnel.stats().tcp_closed < rejected {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("rejected flow exits");
        let stats = device.tunnel.stats();
        assert_eq!(stats.tcp_rejected, rejected);
        assert_eq!(stats.tcp_flows, 0);
    }
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn reload_closes_flows_and_keeps_forwarding() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 32];
                if let Ok(read) = socket.read(&mut buffer).await {
                    let _ = socket.write_all(&buffer[..read]).await;
                }
            });
        }
    });
    let root = std::env::temp_dir().join(format!("billow-t7-reload-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let yaml = direct_config();
    std::fs::write(root.join("config.yaml"), &yaml).unwrap();
    let sink = Collector::new();
    let tunnel = Tunnel::start(
        &yaml,
        root.clone(),
        TunnelOptions::default(),
        Some(sink.clone() as Arc<dyn PacketSink>),
    )
    .expect("tunnel starts");
    let device = Device {
        tunnel,
        sink,
        next_port: AtomicU16::new(51_000),
    };
    let port = device.next_port();
    device.send_tcp(port, target, 1, 0, FLAG_SYN, &[]);
    let _ = device.tcp_packets().await;
    assert_eq!(device.tunnel.stats().tcp_flows, 1);
    let warnings = device.tunnel.reload().expect("reload");
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(
        device.tunnel.stats().tcp_flows,
        0,
        "the flow index is released"
    );
    // A new connection is served by the new generation.
    let port = device.next_port();
    device.send_tcp(port, target, 1, 0, FLAG_SYN, &[]);
    let packets = device.wait_tcp(port, target, FLAG_SYN | FLAG_ACK).await;
    assert!(packet_for(&packets, port, target, FLAG_SYN | FLAG_ACK).is_some());
    device.tunnel.stop();
    let _ = std::fs::remove_dir_all(&root);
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
                && segment.src == target.ip()
                && segment.dst == tcp_device_ip(target.ip())
        })
}

async fn smart_udp_control(controller: SocketAddr, method: &str, path: &str) -> String {
    let mut stream = TcpStream::connect(controller).await.unwrap();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tun-udp\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    response
}

async fn smart_udp_connections(controller: SocketAddr) -> Vec<serde_json::Value> {
    let response = smart_udp_control(controller, "GET", "/connections").await;
    let (headers, body) = response.split_once("\r\n\r\n").unwrap();
    assert!(headers.starts_with("HTTP/1.1 200 "));
    serde_json::from_str::<serde_json::Value>(body).unwrap()["connections"]
        .as_array()
        .unwrap()
        .clone()
}

async fn selected_udp_exit(
    relays: &[UdpSocket; 2],
    target: SocketAddr,
    expected: &[u8],
) -> (usize, SocketAddr, Vec<u8>) {
    let mut first = [0u8; 2048];
    let mut second = [0u8; 2048];
    let (exit, addr, packet) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::select! {
            result = relays[0].recv_from(&mut first) => {
                let (n, addr) = result.unwrap();
                (0, addr, first[..n].to_vec())
            }
            result = relays[1].recv_from(&mut second) => {
                let (n, addr) = result.unwrap();
                (1, addr, second[..n].to_vec())
            }
        }
    })
    .await
    .expect("UDP submission at a single SOCKS exit");
    let parsed = billow_kernel::outbound::udp::parse_datagram(&packet).unwrap();
    assert_eq!(parsed.target.host, target.ip().to_string());
    assert_eq!(parsed.target.port, target.port());
    assert_eq!(&packet[parsed.offset..], expected);
    (exit, addr, packet)
}

#[tokio::test(flavor = "multi_thread")]
async fn smart_tun_udp_silence_changes_new_flows_and_reset_discards_late_replies() {
    let (first, left) = socks5_udp_relay().await;
    let (second, right) = socks5_udp_relay().await;
    let relays = [left, right];
    let controller = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = controller.local_addr().unwrap();
    let yaml = format!(
        "mixed-port: {}\nexternal-controller: {address}\nsecret: tun-udp\n\
         proxies:\n  - {{name: tcp-only, type: socks5, server: 127.0.0.1, port: {first}, udp: false}}\n  - {{name: left, type: socks5, server: 127.0.0.1, port: {first}, udp: true}}\n  \
         - {{name: right, type: socks5, server: 127.0.0.1, port: {second}, udp: true}}\n\
         proxy-groups: [{{name: adaptive, type: smart, proxies: [tcp-only, left, right]}}]\nrules: ['MATCH,adaptive']\n",
        free_port(),
    );
    drop(controller);
    let device = Device::start(
        &yaml,
        TunnelOptions {
            dns_hijack: vec![],
            ..TunnelOptions::default()
        },
    );
    let target = "192.0.2.44:53".parse().unwrap();
    let source = SocketAddr::new(DEVICE_IP, device.next_port());
    let mut question =
        b"\x01\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x04test\x00\x00\x01\x00\x01"
            .to_vec();
    send_tunnel_udp(&device, source, target, &question);
    let (initial, old_peer, mut delayed) = selected_udp_exit(&relays, target, &question).await;
    let one_way: SocketAddr = "192.0.2.55:9000".parse().unwrap();
    let beacon = b"outgoing conference telemetry";
    send_tunnel_udp(&device, source, one_way, beacon);
    let (beacon_exit, beacon_peer, echoed) = selected_udp_exit(&relays, one_way, beacon).await;
    // The server received the query, but returns no answer during two separate windows.
    tokio::time::sleep(Duration::from_millis(3200)).await;
    question[1] += 1;
    send_tunnel_udp(&device, source, target, &question);
    assert_eq!(
        selected_udp_exit(&relays, target, &question).await.0,
        initial
    );
    tokio::time::sleep(Duration::from_millis(3200)).await;
    let rows = smart_udp_connections(address).await;
    assert_eq!(rows.len(), 2);
    assert!(rows
        .iter()
        .any(|row| row["metadata"]["destinationPort"] == "53"
            && row["smartDecision"]["phase"] == "unanswered"));
    assert!(rows
        .iter()
        .any(|row| row["metadata"]["destinationPort"] == "9000"
            && row["smartDecision"]["phase"] == "sent"));
    // The unrelated one-way stream now returns its first real echo.
    relays[beacon_exit]
        .send_to(&echoed, beacon_peer)
        .await
        .unwrap();
    let echo = device.sink.wait_for(|p| !p.is_empty()).await;
    let ip = ipstack::parse_ip_packet(&echo[0]).unwrap();
    assert_eq!(ipstack::parse_udp(&ip).unwrap().payload, beacon);

    // Even with the old path degraded, packets from the original socket stay there.
    question[1] += 1;
    send_tunnel_udp(&device, source, target, &question);
    assert_eq!(
        selected_udp_exit(&relays, target, &question).await.0,
        initial
    );
    let retry = SocketAddr::new(DEVICE_IP, device.next_port());
    question[1] += 1;
    send_tunnel_udp(&device, retry, target, &question);
    let (alternative, peer, mut answer) = selected_udp_exit(&relays, target, &question).await;
    assert_ne!(initial, alternative);
    let dns_offset = answer.len() - question.len();
    answer[dns_offset + 2] |= 0x80;
    relays[alternative].send_to(&answer, peer).await.unwrap();
    let packets = device.sink.wait_for(|p| !p.is_empty()).await;
    assert_eq!(packets.len(), 1);
    let ip = ipstack::parse_ip_packet(&packets[0]).unwrap();
    let udp = ipstack::parse_udp(&ip).unwrap();
    assert_eq!(udp.dst_port, retry.port());
    assert_eq!(udp.payload, &answer[dns_offset..]);
    let rows = smart_udp_connections(address).await;
    let winner = ["left", "right"][alternative];
    assert!(rows
        .iter()
        .any(|row| row["smartDecision"]["phase"] == "first_downstream"
            && row["chains"] == serde_json::json!([winner, "adaptive"])));
    let traffic = smart_udp_control(address, "GET", "/connections?traffic=true&byChain=true&independent=true").await;
    let (_, body) = traffic.split_once("\r\n\r\n").unwrap();
    let grouped: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(grouped["unattributed"], serde_json::json!({"upload": 0, "download": 0}));
    let uploaded = (beacon.len() + 4 * question.len()) as u64;
    let downloaded = (beacon.len() + question.len()) as u64;
    assert_eq!(grouped["uploadTotal"], uploaded);
    assert_eq!(grouped["downloadTotal"], downloaded);
    let rows = grouped["connections"].as_array().unwrap();
    for (direction, expected) in [("upload", uploaded), ("download", downloaded)] {
        assert_eq!(rows.iter().map(|row| row[direction].as_u64().unwrap()).sum::<u64>(), expected);
    }

    device.tunnel.reset_flows();
    question[1] += 1;
    send_tunnel_udp(&device, source, target, &question);
    selected_udp_exit(&relays, target, &question).await;
    delayed[dns_offset + 2] |= 0x80;
    relays[initial].send_to(&delayed, old_peer).await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        device.sink.take().is_empty(),
        "stale reply entered the replacement flow"
    );
    let rows = smart_udp_connections(address).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["smartDecision"]["phase"], "sent");
    let close_path = format!("/connections/{}", rows[0]["id"].as_str().unwrap());
    assert!(smart_udp_control(address, "DELETE", &close_path)
        .await
        .starts_with("HTTP/1.1 204 "));
    tokio::time::timeout(Duration::from_secs(2), async {
        while device.tunnel.stats().udp_flows != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("closing the registered flow releases the relay");
    // Every numbered request was consumed once at its selected exit.
    for relay in relays {
        assert!(relay.try_recv_from(&mut [0u8; 2048]).is_err());
    }
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn smart_tun_quic_handshake_and_application_datagram_use_the_registered_exit() {
    let cert = make_peer_cert();
    let server = quinn::Endpoint::server(
        peer_server_config(&cert, b"tun-smart"),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let target = server.local_addr().unwrap();
    let controller = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = controller.local_addr().unwrap();
    let yaml = format!(
        "mixed-port: {}\nexternal-controller: {address}\nsecret: tun-udp\n\
         sniffer: {{enable: true, parse-pure-ip: true, sniff: {{QUIC: {{ports: [{}], override-destination: false}}}}}}\n\
         proxies: [{{name: loopback, type: direct}}]\nproxy-groups: [{{name: adaptive, type: smart, proxies: [loopback]}}]\nrules: ['MATCH,adaptive']\n",
        free_port(), target.port(),
    );
    drop(controller);
    let device = Device::start(&yaml, TunnelOptions::default());
    let source = SocketAddr::new(DEVICE_IP, device.next_port());
    let bridge = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bridge_addr = bridge.local_addr().unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(cert.der.clone())).unwrap();
    let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    crypto.alpn_protocols = vec![b"tun-smart".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let client_addr = client.local_addr().unwrap();
    let session = async {
        let (connection, server_connection) =
            tokio::join!(client.connect(bridge_addr, "localhost").unwrap(), async {
                server.accept().await.unwrap().await
            },);
        let connection = connection.unwrap();
        let server_connection = server_connection.unwrap();
        connection
            .send_datagram(b"conference frame 1".to_vec().into())
            .unwrap();
        let frame = server_connection.read_datagram().await.unwrap();
        assert_eq!(frame.as_ref(), b"conference frame 1");
        server_connection.send_datagram(frame).unwrap();
        assert_eq!(
            connection.read_datagram().await.unwrap().as_ref(),
            b"conference frame 1"
        );
    };
    let pump = async {
        let mut buffer = [0u8; 65535];
        loop {
            tokio::select! {
                event = bridge.recv_from(&mut buffer) => {
                    let (length, peer) = event.unwrap();
                    assert_eq!(peer, client_addr);
                    send_tunnel_udp(&device, source, target, &buffer[..length]);
                }
                packets = device.sink.wait_for(|p| !p.is_empty()) => {
                    for packet in packets {
                        let ip = ipstack::parse_ip_packet(&packet).unwrap();
                        let udp = ipstack::parse_udp(&ip).unwrap();
                        assert_eq!(udp.dst_port, source.port());
                        bridge.send_to(udp.payload, client_addr).await.unwrap();
                    }
                }
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(8), async {
        tokio::select! { () = session => {}, () = pump => unreachable!() }
    })
    .await
    .expect("QUIC handshake and one application datagram through the TUN");
    let rows = smart_udp_connections(address).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0]["chains"],
        serde_json::json!(["loopback", "adaptive"])
    );
    assert!(
        matches!(
            rows[0]["smartDecision"]["phase"].as_str(),
            Some("first_downstream" | "bidirectional")
        ),
        "{rows:?}"
    );
    device.tunnel.stop();
}

async fn receive_socks_submission(
    socket: &UdpSocket,
    host: &str,
    port: u16,
    payload: &[u8],
) -> SocketAddr {
    let mut buffer = [0u8; 2048];
    let (n, peer) = tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut buffer))
        .await
        .expect("SOCKS received the device submission")
        .unwrap();
    let parsed = billow_kernel::outbound::udp::parse_datagram(&buffer[..n]).unwrap();
    assert_eq!(
        (parsed.target.host.as_str(), parsed.target.port),
        (host, port)
    );
    assert_eq!(&buffer[parsed.offset..n], payload);
    peer
}

async fn send_socks_reply(
    socket: &UdpSocket,
    peer: SocketAddr,
    source: SocketAddr,
    payload: &[u8],
) {
    let mut packet = vec![0, 0, 0];
    packet.extend(billow_kernel::outbound::udp::address_header(
        &billow_kernel::outbound::Target {
            host: source.ip().to_string(),
            port: source.port(),
        },
    ));
    packet.extend_from_slice(payload);
    socket.send_to(&packet, peer).await.unwrap();
}

async fn expect_device_udp(device: &Device, src: SocketAddr, dst: SocketAddr, payload: &[u8]) {
    let frames = device.sink.wait_for(|frames| !frames.is_empty()).await;
    assert_eq!(frames.len(), 1);
    let ip = ipstack::parse_ip_packet(&frames[0]).unwrap();
    let udp = ipstack::parse_udp(&ip).unwrap();
    assert_eq!((udp.src, udp.src_port), (src.ip(), src.port()));
    assert_eq!((udp.dst, udp.dst_port), (dst.ip(), dst.port()));
    assert_eq!(udp.payload, payload);
}

#[tokio::test(flavor = "multi_thread")]
async fn smart_tun_proxy_forwards_negotiated_ports_to_the_owning_socket_and_reuses_its_association()
{
    let (port, relay) = socks5_udp_relay().await;
    let ctl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = ctl.local_addr().unwrap();
    let yaml = format!("mixed-port: {}\nexternal-controller: {address}\nsecret: tun-udp\nproxies: [{{name: exit, type: socks5, server: 127.0.0.1, port: {port}, udp: true}}]\nproxy-groups: [{{name: adaptive, type: smart, proxies: [exit]}}]\nrules: ['DST-PORT,13003,REJECT', 'MATCH,adaptive']\n", free_port());
    drop(ctl);
    let device = Device::start(&yaml, Default::default());
    let target: SocketAddr = "192.0.2.18:69".parse().unwrap();
    let host = "192.0.2.18";
    let rrq = b"\x00\x01file\x00octet\x00";
    let first = SocketAddr::new(DEVICE_IP, device.next_port());
    let second = SocketAddr::new(DEVICE_IP, device.next_port());
    send_tunnel_udp(&device, first, target, rrq);
    let a = receive_socks_submission(&relay, host, 69, rrq).await;
    send_tunnel_udp(&device, second, target, rrq);
    let b = receive_socks_submission(&relay, host, 69, rrq).await;
    assert_ne!(a, b);
    let transfer = SocketAddr::new(target.ip(), 13001);
    // A reply with another source port is delivered to its owning socket.
    // Only a matching TFTP opening response can establish that transfer port.
    send_socks_reply(&relay, a, transfer, b"ordinary").await;
    expect_device_udp(&device, transfer, first, b"ordinary").await;
    assert!(smart_udp_connections(address)
        .await
        .iter()
        .all(|r| r["smartDecision"]["phase"] == "sent"));
    let data = b"\x00\x03\x00\x01payload";
    let ack = b"\x00\x04\x00\x01";
    for (src, endpoint) in [(first, a), (second, b)] {
        send_socks_reply(&relay, endpoint, transfer, data).await;
        expect_device_udp(&device, transfer, src, data).await;
        send_tunnel_udp(&device, src, transfer, ack);
        assert_eq!(
            receive_socks_submission(&relay, host, transfer.port(), ack).await,
            endpoint
        );
    }
    let denied = SocketAddr::new(target.ip(), 13003);
    let third = SocketAddr::new(DEVICE_IP, device.next_port());
    send_tunnel_udp(&device, third, target, rrq);
    let c = receive_socks_submission(&relay, host, 69, rrq).await;
    send_socks_reply(&relay, c, denied, data).await;
    expect_device_udp(&device, denied, third, data).await;
    let dropped = device.tunnel.stats().dropped_inbound;
    send_tunnel_udp(&device, third, denied, ack);
    wait_dropped_udp(&device, dropped + 1).await;
    assert!(relay.try_recv_from(&mut [0; 64]).is_err());
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn smart_tun_direct_tftp_ack_has_the_same_source_socket_as_the_read_request() {
    let rendezvous = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let transfer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = rendezvous.local_addr().unwrap();
    let tid = transfer.local_addr().unwrap();
    let yaml = format!("mixed-port: {}\nproxy-groups: [{{name: adaptive, type: smart, proxies: [DIRECT]}}]\nrules: ['MATCH,adaptive']\n", free_port());
    let device = Device::start(&yaml, Default::default());
    let source = SocketAddr::new(DEVICE_IP, device.next_port());
    let rrq = b"\x00\x01file\x00octet\x00";
    send_tunnel_udp(&device, source, target, rrq);
    let mut buffer = [0; 128];
    let (n, peer) = tokio::time::timeout(Duration::from_secs(3), rendezvous.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..n], rrq);
    let data = b"\x00\x03\x00\x01file bytes";
    transfer.send_to(data, peer).await.unwrap();
    expect_device_udp(&device, tid, source, data).await;
    let ack = b"\x00\x04\x00\x01";
    send_tunnel_udp(&device, source, tid, ack);
    let (n, ack_from) =
        tokio::time::timeout(Duration::from_secs(3), transfer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(peer, ack_from);
    assert_eq!(&buffer[..n], ack);
    // Reusing the device socket for a later transfer negotiates a fresh TID.
    let next_transfer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let next_tid = next_transfer.local_addr().unwrap();
    send_tunnel_udp(&device, source, target, rrq);
    let (_, next_peer) =
        tokio::time::timeout(Duration::from_secs(3), rendezvous.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(next_peer, peer);
    // An old DATA1 retransmission still belongs to the older TID; the new
    // RRQ is awaiting its own peer even when that older block reaches us first.
    transfer.send_to(data, peer).await.unwrap();
    expect_device_udp(&device, tid, source, data).await;
    next_transfer.send_to(data, peer).await.unwrap();
    expect_device_udp(&device, next_tid, source, data).await;
    send_tunnel_udp(&device, source, next_tid, ack);
    let (n, next_ack_from) =
        tokio::time::timeout(Duration::from_secs(3), next_transfer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
    assert_eq!((next_ack_from, &buffer[..n]), (peer, ack.as_slice()));
    let write = b"\x00\x02upload\x00octet\x00";
    send_tunnel_udp(&device, source, target, write);
    let (n, from) = tokio::time::timeout(Duration::from_secs(3), rendezvous.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((from, &buffer[..n]), (peer, write.as_slice()));
    let ack0 = b"\x00\x04\x00\x00";
    next_transfer.send_to(ack0, peer).await.unwrap();
    expect_device_udp(&device, next_tid, source, ack0).await;
    send_tunnel_udp(&device, source, next_tid, data);
    let (n, from) =
        tokio::time::timeout(Duration::from_secs(3), next_transfer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
    assert_eq!((from, &buffer[..n]), (peer, data.as_slice()));
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn smart_tun_remote_quic_tracks_the_correlated_numeric_peer_and_negotiated_initial() {
    let (port, relay) = socks5_udp_relay().await;
    let ctl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = ctl.local_addr().unwrap();
    let (dns, _) = spawn_a_record_dns();
    let yaml = format!("mixed-port: {}\nexternal-controller: {address}\nsecret: tun-udp\ndns: {{enable: true, enhanced-mode: fake-ip, fake-ip-range: 198.19.0.1/16, nameserver: ['udp://127.0.0.1:{dns}']}}\nproxies: [{{name: exit, type: socks5, server: 127.0.0.1, port: {port}, udp: true}}]\nproxy-groups: [{{name: adaptive, type: smart, proxies: [exit]}}]\nrules: ['MATCH,adaptive']\n", free_port());
    drop(ctl);
    let device = Device::start(&yaml, Default::default());
    let source = SocketAddr::new(DEVICE_IP, device.next_port());
    let host = "udp-probe.test";
    let query = b"\x13\x37\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09udp-probe\x04test\x00\x00\x01\x00\x01";
    let answer =
        tunnel_udp_exchange(&device, source, "198.19.0.1:53".parse().unwrap(), query).await;
    let fake: [u8; 4] = answer[answer.len() - 4..].try_into().unwrap();
    let target = SocketAddr::new(IpAddr::from(fake), 443);
    let server: SocketAddr = "192.0.2.4:443".parse().unwrap();
    let wrong_server: SocketAddr = "192.0.2.5:443".parse().unwrap();
    // Controlled headers exercise correlation, independently of the encrypted Quinn test.
    let mut initial = vec![
        0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 2, 0xab, 0xcd, 0, 20,
    ];
    initial.resize(1200, 0);
    send_tunnel_udp(&device, source, target, &initial);
    let peer = receive_socks_submission(&relay, host, 443, &initial).await;
    let mut response = vec![0x84, 0, 0, 0, 1, 2, 0xab, 0xcd, 1, 7, 0, 20];
    response.resize(response.len() + 20, 0);
    send_socks_reply(&relay, peer, server, &response).await;
    expect_device_udp(&device, target, source, &response).await;
    let short = b"\x40\xab\xcdnumbered frame";
    send_tunnel_udp(&device, source, target, short);
    assert_eq!(
        receive_socks_submission(&relay, host, 443, short).await,
        peer
    );
    send_socks_reply(&relay, peer, wrong_server, short).await;
    expect_device_udp(&device, target, source, short).await;
    assert_eq!(
        smart_udp_connections(address).await[0]["smartDecision"]["phase"],
        "first_downstream"
    );
    send_socks_reply(&relay, peer, server, short).await;
    expect_device_udp(&device, target, source, short).await;
    assert_eq!(
        smart_udp_connections(address).await[0]["smartDecision"]["phase"],
        "bidirectional"
    );

    let second = SocketAddr::new(DEVICE_IP, device.next_port());
    send_tunnel_udp(&device, second, target, &initial);
    let other_peer = receive_socks_submission(&relay, host, 443, &initial).await;
    let vn = [
        0x81, 0, 0, 0, 0, 2, 0xab, 0xcd, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0x6b, 0x33, 0x43, 0xcf,
    ];
    send_socks_reply(&relay, other_peer, server, &vn).await;
    expect_device_udp(&device, target, second, &vn).await;
    initial[0] = 0xd0;
    initial[1..5].copy_from_slice(&[0x6b, 0x33, 0x43, 0xcf]);
    send_tunnel_udp(&device, second, target, &initial);
    assert_eq!(
        receive_socks_submission(&relay, host, 443, &initial).await,
        other_peer
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let rows = smart_udp_connections(address).await;
            if rows.iter().any(|row| {
                row["metadata"]["sourcePort"] == second.port().to_string()
                    && row["smartDecision"]["phase"] == "unanswered"
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("a new Initial after version negotiation still expects a reply");
    device.tunnel.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn smart_tun_tftp_remote_name_keeps_its_fake_address_and_sends_to_the_negotiated_numeric_tid()
{
    let (port, relay) = socks5_udp_relay().await;
    let (dns, _) = spawn_a_record_dns();
    let ctl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = ctl.local_addr().unwrap();
    let yaml = format!("mixed-port: {}\nexternal-controller: {address}\nsecret: tun-udp\ndns: {{enable: true, enhanced-mode: fake-ip, fake-ip-range: 198.19.0.1/16, nameserver: ['udp://127.0.0.1:{dns}']}}\nproxies: [{{name: exit, type: socks5, server: 127.0.0.1, port: {port}, udp: true}}]\nproxy-groups: [{{name: adaptive, type: smart, proxies: [exit]}}]\nrules: ['IP-CIDR,203.0.113.9/32,REJECT,no-resolve', 'MATCH,adaptive']\n", free_port());
    drop(ctl);
    let device = Device::start(&yaml, Default::default());
    let src = SocketAddr::new(DEVICE_IP, device.next_port());
    let query = b"\x13\x37\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09udp-probe\x04test\x00\x00\x01\x00\x01";
    let answer = tunnel_udp_exchange(&device, src, "198.19.0.1:53".parse().unwrap(), query).await;
    let fake: [u8; 4] = answer[answer.len() - 4..].try_into().unwrap();
    let fake = IpAddr::from(fake);
    let rrq = b"\x00\x01first\x00octet\x00blksize\x001024\x00";
    send_tunnel_udp(&device, src, SocketAddr::new(fake, 69), rrq);
    let peer = receive_socks_submission(&relay, "udp-probe.test", 69, rrq).await;
    let actual: SocketAddr = "192.0.2.23:13001".parse().unwrap();
    let device_tid = SocketAddr::new(fake, actual.port());
    let oack = b"\x00\x06blksize\x00512\x00";
    send_socks_reply(&relay, peer, actual, oack).await;
    expect_device_udp(&device, device_tid, src, oack).await;
    let ack0 = b"\x00\x04\x00\x00";
    send_tunnel_udp(&device, src, device_tid, ack0);
    assert_eq!(
        receive_socks_submission(&relay, "192.0.2.23", actual.port(), ack0).await,
        peer
    );
    send_socks_reply(&relay, peer, actual, b"unrelated").await;
    expect_device_udp(&device, device_tid, src, b"unrelated").await;
    assert_eq!(
        smart_udp_connections(address).await[0]["smartDecision"]["phase"],
        "first_downstream"
    );
    let data = b"\x00\x03\x00\x01numbered first block";
    send_socks_reply(&relay, peer, actual, data).await;
    expect_device_udp(&device, device_tid, src, data).await;
    let ack1 = b"\x00\x04\x00\x01";
    send_tunnel_udp(&device, src, device_tid, ack1);
    assert_eq!(
        receive_socks_submission(&relay, "192.0.2.23", actual.port(), ack1).await,
        peer
    );
    assert_eq!(
        smart_udp_connections(address).await[0]["smartDecision"]["phase"],
        "bidirectional"
    );

    // The second request is approved by name, but its negotiated numeric peer
    // falls under a deny rule. Its ACK must never reach that address.
    let second = b"\x00\x01second\x00octet\x00";
    send_tunnel_udp(&device, src, SocketAddr::new(fake, 69), second);
    assert_eq!(
        receive_socks_submission(&relay, "udp-probe.test", 69, second).await,
        peer
    );
    send_socks_reply(&relay, peer, actual, oack).await;
    expect_device_udp(&device, device_tid, src, oack).await;
    let denied: SocketAddr = "203.0.113.9:14009".parse().unwrap();
    let denied_tid = SocketAddr::new(fake, denied.port());
    send_socks_reply(&relay, peer, denied, data).await;
    expect_device_udp(&device, denied_tid, src, data).await;
    let before = device.tunnel.stats().dropped_inbound;
    send_tunnel_udp(&device, src, denied_tid, ack1);
    wait_dropped_udp(&device, before + 1).await;
    assert!(relay.try_recv_from(&mut [0u8; 64]).is_err());
    device.tunnel.stop();
}
