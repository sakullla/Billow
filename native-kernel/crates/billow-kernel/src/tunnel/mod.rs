//! Userspace IP data plane for device tunnels (feature `device-vpn`).
//!
//! Both device entries hand whole IP packets to this module and expect IP
//! packets back: the iOS Packet Tunnel through `packetFlow` and the Android
//! VpnService through an inherited TUN fd. The module terminates the device's
//! TCP and UDP flows in userspace, routes every flow through the engine
//! (rules, proxy groups, outbound dialling, DNS) and emits the replies as IP
//! packets. It is deliberately independent of Tauri/NetworkExtension so a host
//! can drive it in tests; the C ABIs in `ios_vpn` and `android_vpn` are thin
//! wrappers, and [`stage`] prepares the shared `config.yaml` for either.
//!
//! Layout:
//! * [`tcp_server`] — the passive-open TCP endpoint (device -> kernel);
//! * [`udp`] — UDP associations (the same transports the mixed listener uses);
//! * [`route`] — rule/group/outbound decisions shared with the listener path;
//! * [`stage`] — device-side config staging (TUN ownership and provider paths).
//!
//! Bounds (R3/R4): one task per TCP flow up to [`TunnelOptions::max_tcp_flows`],
//! at most [`TunnelOptions::max_udp_flows`] UDP flows, an inbound queue per flow
//! and one datagram queue, a bounded egress queue (drain mode) and a fixed
//! number of UDP associations. Every drop is counted and named; nothing is
//! buffered without a limit.

mod route;
pub mod stage;
pub mod tcp_server;
pub mod udp;
mod udp_flow;
mod udp_sniff;
use udp_flow::{DeviceFlow, Feedback, SmartBinding};

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::{ready, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

use crate::config::NetworkKind;
use crate::engine::{ControlCore, Kernel, KernelOptions, Limits, RuntimeSnapshot, SessionContext, UdpChainTraffic};
use crate::groups::{DialCandidate, DialPlan};
use crate::outbound::ipstack;
use crate::rules::{RuleMatch, Target};
#[cfg(test)]
use crate::outbound::tcp::build_segment;
use crate::outbound::tcp::{
    build_tcp_packet, parse_segment_from_ip, FLAG_ACK, FLAG_FIN, FLAG_RST, FLAG_SYN,
};
use crate::sniff::Inspection;
use crate::tunnel::tcp_server::{IncomingSegment, ServerConfig, ServerTcp};
use crate::tunnel::udp::{direct_reader, AssocCommand, UdpFlowKey, UdpReply};

/// Default tunnel MTU: the extension configures 9000 for the Mihomo (gVisor)
/// stack, but this stack advertises a conservative Ethernet-sized MSS so the
/// kernel never builds a segment larger than a normal network path.
pub const DEFAULT_MTU: usize = 1500;
/// Minimum accepted custom tunnel MTU (RFC 791 IPv4 minimum reassembly size).
pub const MIN_TUNNEL_MTU: usize = 576;
/// Maximum accepted custom tunnel MTU (jumbo/Apple Packet Tunnel cap).
pub const MAX_TUNNEL_MTU: usize = 9000;
/// Fixed hop limit of emitted packets (nothing routes them further).
const HOP_LIMIT: u8 = 64;
/// Upper bound for the explicit `Tunnel::stop` teardown wait.
const STOP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// DNS queries answered concurrently (each is one UDP packet in flight).
const DNS_SLOTS: usize = 32;
/// Upper bound on one TCP flow's inbound segment queue.
const MAX_FLOW_QUEUE: usize = 4096;

// The bytes go into the flow's send queue within the same poll. Idle reads
// release the scratch buffer immediately, so each tunnel worker only needs one.
thread_local! {
    static TCP_READ_BUFFER: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Tunables shared by the device tunnel hosts.
#[derive(Debug, Clone)]
pub struct TunnelOptions {
    /// Optional logger installed by a host that owns the process.
    pub log_bus: Option<crate::LogBus>,
    /// Stable path for standalone clients. Billow mobile hosts supply their local ID in the staged profile.
    pub smart_profile_id: Option<String>,
    /// Tunnel MTU used for the advertised TCP MSS (never for receiving).
    pub mtu: usize,
    /// TCP flows alive at once; a new SYN beyond this is refused with RST.
    pub max_tcp_flows: usize,
    /// UDP flows (device 4-tuples) tracked at once.
    pub max_udp_flows: usize,
    /// Packets held for a polling host when no egress callback is installed.
    pub packet_queue: usize,
    /// Packets queued per flow before the device side is dropped (bounded).
    pub inbound_queue: usize,
    /// Datagrams queued for the UDP task before they are dropped.
    pub datagram_queue: usize,
    /// An idle UDP flow is released after this long.
    pub udp_idle: Duration,
    /// An idle TCP flow is closed after this long.
    pub tcp_idle: Duration,
    /// Pinned `ShouldHijackDns`: exact targets, or an unspecified entry that
    /// matches any target on port 53.
    pub dns_hijack: Vec<SocketAddr>,
    /// Directed broadcast address of the IPv4 subnet assigned to the device.
    pub ipv4_broadcast: Option<std::net::Ipv4Addr>,
    /// Maximum size of each upstream TCP read.
    pub buffer_size: usize,
    /// Optional cap for device-side TCP send (queued + in-flight) and receive bytes.
    pub tcp_buffer_limit: Option<usize>,
    /// Per-flow device-side TCP window (send and receive buffer). Above
    /// 64 KiB it needs the device to negotiate window scaling.
    pub tcp_window: usize,
    /// GEO data directory, falling back to the tunnel home.
    pub geodata_dir: Option<PathBuf>,
    /// Persistent runtime state, falling back to the tunnel home.
    pub cache_dir: Option<PathBuf>,
    /// Engine limits (dial timeouts, UDP association idle) for this host.
    pub limits: Limits,
}

impl Default for TunnelOptions {
    fn default() -> Self {
        TunnelOptions {
            log_bus: None,
            smart_profile_id: None,
            mtu: DEFAULT_MTU,
            max_tcp_flows: 128,
            max_udp_flows: 256,
            packet_queue: 128,
            inbound_queue: 32,
            datagram_queue: 256,
            udp_idle: Duration::from_secs(60),
            tcp_idle: Duration::from_secs(300),
            dns_hijack: vec![SocketAddr::from(([0, 0, 0, 0], 53))],
            ipv4_broadcast: None,
            buffer_size: 16 * 1024,
            tcp_buffer_limit: None,
            tcp_window: tcp_server::SEND_BUFFER,
            geodata_dir: None,
            cache_dir: None,
            limits: Limits {
                // The extension relays whole packets; a 16 KiB copy buffer per
                // direction matches the engine default and keeps R3 in reach.
                buffer_size: 16 * 1024,
                max_sessions: 256,
                ..Limits::default()
            },
        }
    }
}

impl TunnelOptions {
    /// Pinned `ShouldHijackDns`: exact target match, or an unspecified entry
    /// matching any target on its configured port (typically port 53).
    pub fn should_hijack_dns(&self, target: SocketAddr) -> bool {
        should_hijack_dns_in(&self.dns_hijack, target)
    }

    /// Apply optional `tun.mtu` (576..=9000) and `tun.dns-hijack` overrides
    /// from raw YAML / `#billow-json` config text, followed by environment
    /// overrides (`BILLOW_TUNNEL_MTU`, `BILLOW_TUNNEL_DNS_HIJACK`). Unset or
    /// invalid values keep existing defaults intact.
    pub fn apply_config_and_env(
        &mut self,
        yaml: Option<&str>,
        env_mtu: Option<&str>,
        env_dns_hijack: Option<&str>,
    ) {
        if let Some(yaml) = yaml {
            let (mtu, dns_hijack) = parse_tun_overrides_from_yaml(yaml);
            if let Some(mtu) = mtu {
                self.mtu = mtu;
            }
            if let Some(dns_hijack) = dns_hijack {
                self.dns_hijack = dns_hijack;
            }
        }
        if let Some(mtu) = env_mtu.and_then(parse_tunnel_mtu) {
            self.mtu = mtu;
        }
        if let Some(dns_hijack) = env_dns_hijack.and_then(parse_dns_hijack_env) {
            self.dns_hijack = dns_hijack;
        }
    }
}

pub(crate) fn should_hijack_dns_in(entries: &[SocketAddr], target: SocketAddr) -> bool {
    entries
        .iter()
        .any(|entry| *entry == target || (entry.ip().is_unspecified() && target.port() == entry.port()))
}

/// Parse a custom tunnel MTU value within `576..=9000`.
pub fn parse_tunnel_mtu(raw: &str) -> Option<usize> {
    let mtu = raw.trim().parse::<usize>().ok()?;
    (MIN_TUNNEL_MTU..=MAX_TUNNEL_MTU).contains(&mtu).then_some(mtu)
}

/// Parse one Mihomo/Clash `dns-hijack` entry (`any:53`, `udp://any:53`,
/// `tcp://198.18.0.1:53`, `8.8.8.8:53`, `[::]:53`).
pub fn parse_dns_hijack_entry(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = if let Some((scheme, rest)) = trimmed.split_once("://") {
        if scheme.eq_ignore_ascii_case("udp") || scheme.eq_ignore_ascii_case("tcp") {
            rest
        } else {
            return None;
        }
    } else {
        trimmed
    };
    let normalized = if without_scheme
        .as_bytes()
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"any:"))
    {
        format!("0.0.0.0:{}", &without_scheme[4..])
    } else if let Some(port) = without_scheme.strip_prefix("*:") {
        format!("0.0.0.0:{port}")
    } else {
        without_scheme.to_string()
    };
    let addr: SocketAddr = normalized.parse().ok()?;
    (addr.port() != 0).then_some(addr)
}

/// Parse a slice of `dns-hijack` entries into deduplicated socket addresses.
/// An empty slice returns `Some(Vec::new())` (explicitly disabled); a non-empty
/// slice with zero valid entries returns `None` so defaults remain intact.
pub fn parse_dns_hijack_entries<S: AsRef<str>>(entries: &[S]) -> Option<Vec<SocketAddr>> {
    if entries.is_empty() {
        return Some(Vec::new());
    }
    let mut parsed = Vec::with_capacity(entries.len());
    for entry in entries {
        if let Some(addr) = parse_dns_hijack_entry(entry.as_ref()) {
            if !parsed.contains(&addr) {
                parsed.push(addr);
            }
        }
    }
    (!parsed.is_empty()).then_some(parsed)
}

/// Parse `BILLOW_TUNNEL_DNS_HIJACK` environment variable value.
/// Accepts JSON string arrays, comma/semicolon/newline-separated address lists,
/// or `"none"` / `"off"` / `"[]"` to explicitly disable hijacking.
pub fn parse_dns_hijack_env(raw: &str) -> Option<Vec<SocketAddr>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("off")
        || trimmed == "[]"
    {
        return Some(Vec::new());
    }
    if trimmed.starts_with('[') {
        if let Ok(items) = serde_json::from_str::<Vec<String>>(trimmed) {
            return parse_dns_hijack_entries(&items);
        }
    }
    let parts: Vec<&str> = trimmed
        .split(|ch| matches!(ch, ',' | ';' | '\n'))
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    parse_dns_hijack_entries(&parts)
}

/// Extract optional `tun.mtu` (`576..=9000`) and `tun.dns-hijack` entries from
/// a raw YAML or compact `#billow-json` configuration document without
/// materializing the full configuration DOM (preserving iOS 40 MB memory budget).
pub fn parse_tun_overrides_from_yaml(yaml: &str) -> (Option<usize>, Option<Vec<SocketAddr>>) {
    if !yaml.contains("tun") {
        return (None, None);
    }
    if let Some(json_body) = yaml.strip_prefix(crate::config::PACKET_CONFIG_JSON) {
        return parse_tun_overrides_from_json(json_body);
    }
    parse_tun_overrides_from_streaming_yaml(yaml)
}

#[derive(serde::Deserialize)]
struct CompactTunEnvelope {
    #[serde(default)]
    tun: Option<serde_json::Value>,
}

fn parse_tun_overrides_from_json(json_body: &str) -> (Option<usize>, Option<Vec<SocketAddr>>) {
    let Ok(envelope) = serde_json::from_str::<CompactTunEnvelope>(json_body) else {
        return (None, None);
    };
    let Some(tun) = envelope.tun.as_ref().and_then(serde_json::Value::as_object) else {
        return (None, None);
    };
    let mtu = tun
        .get("mtu")
        .and_then(|value| match value {
            serde_json::Value::Number(number) => number.as_u64().and_then(|n| usize::try_from(n).ok()),
            serde_json::Value::String(text) => parse_tunnel_mtu(text),
            _ => None,
        })
        .filter(|mtu| (MIN_TUNNEL_MTU..=MAX_TUNNEL_MTU).contains(mtu));
    let dns_hijack = tun.get("dns-hijack").and_then(|value| {
        let items = value.as_array()?;
        if items.is_empty() {
            return Some(Vec::new());
        }
        let strings: Vec<String> = items
            .iter()
            .filter_map(|item| match item {
                serde_json::Value::String(text) => Some(text.clone()),
                serde_json::Value::Number(number) => Some(number.to_string()),
                _ => None,
            })
            .collect();
        if strings.is_empty() {
            return None;
        }
        parse_dns_hijack_entries(&strings)
    });
    (mtu, dns_hijack)
}

fn parse_tun_overrides_from_streaming_yaml(source: &str) -> (Option<usize>, Option<Vec<SocketAddr>>) {
    use std::mem::MaybeUninit;
    use unsafe_libyaml as y;

    enum Event {
        StreamStart,
        StreamEnd,
        DocumentStart,
        DocumentEnd,
        MappingStart,
        MappingEnd,
        SequenceStart,
        SequenceEnd,
        Scalar(Option<String>),
        Alias,
    }

    struct StreamParser<'a> {
        raw: Box<MaybeUninit<y::yaml_parser_t>>,
        _source: &'a str,
    }

    impl<'a> StreamParser<'a> {
        fn new(source: &'a str) -> Option<Self> {
            let mut raw = Box::<MaybeUninit<y::yaml_parser_t>>::new(MaybeUninit::uninit());
            let ptr = raw.as_mut_ptr();
            // libyaml retains pointers to the parser and source buffer until delete.
            unsafe {
                if y::yaml_parser_initialize(ptr).fail {
                    return None;
                }
                y::yaml_parser_set_encoding(ptr, y::YAML_UTF8_ENCODING);
                y::yaml_parser_set_input_string(ptr, source.as_ptr(), source.len() as u64);
            }
            Some(Self { raw, _source: source })
        }

        fn next(&mut self, want_scalar: bool) -> Option<Event> {
            let mut raw = MaybeUninit::uninit();
            unsafe {
                if y::yaml_parser_parse(self.raw.as_mut_ptr(), raw.as_mut_ptr()).fail {
                    return None;
                }
                let mut raw = raw.assume_init();
                let event = match raw.type_ {
                    y::YAML_STREAM_START_EVENT => Some(Event::StreamStart),
                    y::YAML_STREAM_END_EVENT => Some(Event::StreamEnd),
                    y::YAML_DOCUMENT_START_EVENT => Some(Event::DocumentStart),
                    y::YAML_DOCUMENT_END_EVENT => Some(Event::DocumentEnd),
                    y::YAML_MAPPING_START_EVENT => Some(Event::MappingStart),
                    y::YAML_MAPPING_END_EVENT => Some(Event::MappingEnd),
                    y::YAML_SEQUENCE_START_EVENT => Some(Event::SequenceStart),
                    y::YAML_SEQUENCE_END_EVENT => Some(Event::SequenceEnd),
                    y::YAML_ALIAS_EVENT => Some(Event::Alias),
                    y::YAML_SCALAR_EVENT => {
                        let text = if want_scalar {
                            let data = raw.data.scalar;
                            let bytes = if data.value.is_null() {
                                &[]
                            } else {
                                std::slice::from_raw_parts(data.value, data.length as usize)
                            };
                            std::str::from_utf8(bytes).ok().map(str::to_owned)
                        } else {
                            None
                        };
                        Some(Event::Scalar(text))
                    }
                    _ => None,
                };
                y::yaml_event_delete(&mut raw);
                event
            }
        }

        fn skip_container(&mut self) -> Option<()> {
            let mut depth = 1usize;
            while depth > 0 {
                match self.next(false)? {
                    Event::MappingStart | Event::SequenceStart => depth += 1,
                    Event::MappingEnd | Event::SequenceEnd => depth -= 1,
                    Event::Scalar(_) | Event::Alias => {}
                    _ => return None,
                }
            }
            Some(())
        }

        fn skip_node(&mut self, first: Event) -> Option<()> {
            match first {
                Event::MappingStart | Event::SequenceStart => self.skip_container(),
                Event::Scalar(_) | Event::Alias => Some(()),
                _ => None,
            }
        }
    }

    impl Drop for StreamParser<'_> {
        fn drop(&mut self) {
            unsafe { y::yaml_parser_delete(self.raw.as_mut_ptr()) };
        }
    }

    let Some(mut parser) = StreamParser::new(source) else {
        return (None, None);
    };
    if !matches!(parser.next(false), Some(Event::StreamStart)) {
        return (None, None);
    }
    if !matches!(parser.next(false), Some(Event::DocumentStart)) {
        return (None, None);
    }
    if !matches!(parser.next(false), Some(Event::MappingStart)) {
        return (None, None);
    }
    loop {
        let Some(key_event) = parser.next(true) else {
            return (None, None);
        };
        match key_event {
            Event::MappingEnd | Event::DocumentEnd | Event::StreamEnd => return (None, None),
            Event::Scalar(Some(ref key)) if key == "tun" => {
                let Some(val_event) = parser.next(false) else {
                    return (None, None);
                };
                if !matches!(val_event, Event::MappingStart) {
                    let _ = parser.skip_node(val_event);
                    return (None, None);
                }
                let mut mtu = None;
                let mut dns_hijack = None;
                loop {
                    let Some(tun_key) = parser.next(true) else {
                        return (mtu, dns_hijack);
                    };
                    match tun_key {
                        Event::MappingEnd => return (mtu, dns_hijack),
                        Event::Scalar(Some(ref field)) if field == "mtu" => {
                            let Some(val) = parser.next(true) else {
                                return (mtu, dns_hijack);
                            };
                            match val {
                                Event::Scalar(Some(text)) => {
                                    mtu = parse_tunnel_mtu(&text);
                                }
                                other => {
                                    if parser.skip_node(other).is_none() {
                                        return (mtu, dns_hijack);
                                    }
                                }
                            }
                        }
                        Event::Scalar(Some(ref field)) if field == "dns-hijack" => {
                            let Some(val) = parser.next(false) else {
                                return (mtu, dns_hijack);
                            };
                            match val {
                                Event::SequenceStart => {
                                    let mut saw_any = false;
                                    let mut strings = Vec::new();
                                    loop {
                                        let Some(item) = parser.next(true) else {
                                            return (mtu, dns_hijack);
                                        };
                                        match item {
                                            Event::SequenceEnd => break,
                                            Event::Scalar(Some(text)) => {
                                                saw_any = true;
                                                strings.push(text);
                                            }
                                            other => {
                                                saw_any = true;
                                                if parser.skip_node(other).is_none() {
                                                    return (mtu, dns_hijack);
                                                }
                                            }
                                        }
                                    }
                                    dns_hijack = if !saw_any {
                                        Some(Vec::new())
                                    } else if strings.is_empty() {
                                        None
                                    } else {
                                        parse_dns_hijack_entries(&strings)
                                    };
                                }
                                other => {
                                    if parser.skip_node(other).is_none() {
                                        return (mtu, dns_hijack);
                                    }
                                }
                            }
                        }
                        other => {
                            if parser.skip_node(other).is_none() {
                                return (mtu, dns_hijack);
                            }
                            let Some(val) = parser.next(false) else {
                                return (mtu, dns_hijack);
                            };
                            if parser.skip_node(val).is_none() {
                                return (mtu, dns_hijack);
                            }
                        }
                    }
                }
            }
            other => {
                if parser.skip_node(other).is_none() {
                    return (None, None);
                }
                let Some(val) = parser.next(false) else {
                    return (None, None);
                };
                if parser.skip_node(val).is_none() {
                    return (None, None);
                }
            }
        }
    }
}

/// Maximum number of already-ready packets in one callback.
pub(crate) const EGRESS_BATCH: usize = 32;

/// Where emitted packets go. The iOS extension installs a callback that writes
/// to `packetFlow`; tests and polling hosts leave it unset and drain.
pub trait PacketSink: Send + Sync {
    /// Deliver one IP packet; the slice is only valid during the call.
    /// `false` means the host refused it (counted as a drop).
    fn emit(&self, packet: &[u8]) -> bool;

    /// Queue-based sinks can take ownership of the packet without copying it.
    fn emit_owned(&self, packet: Vec<u8>) -> bool {
        self.emit(&packet)
    }

    /// Deliver a ready burst, returning the accepted packet and byte counts.
    /// Queue-based implementations can keep ownership of each packet.
    fn emit_batch(&self, packets: &mut [Vec<u8>]) -> (usize, usize) {
        let mut accepted = (0, 0);
        for packet in packets {
            let len = packet.len();
            if self.emit_owned(std::mem::take(packet)) {
                accepted.0 += 1;
                accepted.1 += len;
            }
        }
        accepted
    }

    /// Approximate number of additional TCP data packets the sink can queue
    /// right now without dropping. Non-blocking control traffic (ACK, RST, DNS,
    /// UDP) still emits directly through `emit`/`emit_batch`.
    fn available_data_slots(&self) -> usize {
        usize::MAX
    }

    /// Signalled when a backpressured sink drains enough packets to accept TCP
    /// data again (or when the sink stops).
    fn capacity_notify(&self) -> Option<Arc<tokio::sync::Notify>> {
        None
    }
}

/// Why an inbound packet did not start or continue a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ingest {
    Accepted,
    /// A named rejection: malformed packet, unsupported protocol, refused flow.
    Dropped(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct FlowKey {
    pub proto: u8,
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

struct TcpFlowEntry {
    id: u64,
    sender: mpsc::Sender<IncomingSegment>,
}

struct TcpFlowRegistration {
    inner: Arc<Inner>,
    key: FlowKey,
    id: u64,
}

impl Drop for TcpFlowRegistration {
    fn drop(&mut self) {
        let mut flows = self
            .inner
            .tcp
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        // A reload can clear the index and admit the same 4-tuple again.
        if flows.get(&self.key).is_some_and(|entry| entry.id == self.id) {
            flows.remove(&self.key);
        }
        self.inner.stats.tcp_closed.fetch_add(1, Ordering::Relaxed);
    }
}

/// One device UDP datagram on its way through the engine.
struct UdpIn {
    src: SocketAddr,
    dst: SocketAddr,
    dscp: u8,
    payload: Vec<u8>,
    epoch: UdpEpoch,
    reservation: Option<udp_sniff::QueueReservation>,
}

/// A host flow reset or a controller runtime replacement invalidates UDP work.
/// The weak reference keeps the allocation identity unique without retaining old rules.
#[derive(Clone)]
pub(crate) struct UdpEpoch {
    reset: u64,
    runtime: Weak<RuntimeSnapshot>,
}

impl UdpEpoch {
    fn from_session(reset: u64, session: &SessionContext) -> Self {
        Self { reset, runtime: Arc::downgrade(&session.runtime) }
    }

    fn matches(&self, other: &Self) -> bool {
        self.reset == other.reset && Weak::ptr_eq(&self.runtime, &other.runtime)
    }
}

impl UdpIn {
    fn key(&self) -> UdpFlowKey {
        (self.src, self.dst)
    }
}

/// Control message of the UDP task (a reload drops every association so the
/// previous generation's transports and rules are released).
enum UdpCommand {
    Datagram(UdpIn),
    Close(UdpFlowKey, u64),
    Reload,
}

#[derive(Default)]
pub(crate) struct Stats {
    in_packets: AtomicU64,
    in_bytes: AtomicU64,
    out_packets: AtomicU64,
    out_bytes: AtomicU64,
    tcp_opened: AtomicU64,
    tcp_closed: AtomicU64,
    tcp_rejected: AtomicU64,
    udp_datagrams: AtomicU64,
    udp_replies: AtomicU64,
    udp_flow_high: AtomicUsize,
    dns_queries: AtomicU64,
    dns_failures: AtomicU64,
    invalid_packets: AtomicU64,
    fragments: AtomicU64,
    unsupported_protocols: AtomicU64,
    icmp_dropped: AtomicU64,
    dropped_inbound: AtomicU64,
    dropped_egress: AtomicU64,
    queue_high: AtomicUsize,
    tcp_flow_high: AtomicUsize,
    reloads: AtomicU64,
    generation: AtomicU64,
}

/// A point-in-time copy, printed by `billow_ios_vpn_stats`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelStats {
    pub in_packets: u64,
    pub in_bytes: u64,
    pub out_packets: u64,
    pub out_bytes: u64,
    pub tcp_opened: u64,
    pub tcp_closed: u64,
    pub tcp_rejected: u64,
    pub udp_datagrams: u64,
    pub udp_replies: u64,
    pub dns_queries: u64,
    pub dns_failures: u64,
    pub invalid_packets: u64,
    pub fragments: u64,
    pub unsupported_protocols: u64,
    pub icmp_dropped: u64,
    pub dropped_inbound: u64,
    pub dropped_egress: u64,
    pub queue_high: u64,
    pub tcp_flow_high: u64,
    pub udp_flow_high: u64,
    pub reloads: u64,
    pub generation: u64,
    /// Live TCP flows and queued packets at the moment of the snapshot.
    pub tcp_flows: u64,
    pub udp_flows: u64,
    pub queued_packets: u64,
}

pub(crate) struct Inner {
    kernel: Mutex<Option<Kernel>>,
    core: std::sync::Weak<ControlCore>,
    config_path: PathBuf,
    options: TunnelOptions,
    mtu: AtomicUsize,
    dns_hijack: RwLock<Vec<SocketAddr>>,
    /// Egress callback. A TUN pump installs the device sink after the engine
    /// has started; polling hosts leave it unset and drain the queue.
    sink: RwLock<Option<Arc<dyn PacketSink>>>,
    queue: Mutex<VecDeque<Vec<u8>>>,
    tcp: Mutex<HashMap<FlowKey, TcpFlowEntry>>,
    udp: Mutex<Option<mpsc::Sender<UdpCommand>>>,
    udp_generation: AtomicU64,
    udp_flows: Arc<Mutex<HashMap<UdpFlowKey, DeviceFlow>>>,
    associations: Mutex<HashMap<String, mpsc::Sender<AssocCommand>>>,
    dns_slots: Arc<tokio::sync::Semaphore>,
    stats: Stats,
    closed: AtomicBool,
    runtime: Mutex<Option<tokio::runtime::Handle>>,
}

impl Inner {
    pub(crate) fn session(&self) -> Option<Arc<SessionContext>> {
        if self.closed.load(Ordering::Relaxed) {
            return None;
        }
        self.core.upgrade().map(|core| core.packet_session())
    }

    pub(crate) fn udp_idle(&self) -> Duration {
        self.options.udp_idle
    }

    pub(crate) fn should_hijack_dns(&self, target: SocketAddr) -> bool {
        let entries = self
            .dns_hijack
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        should_hijack_dns_in(&entries, target)
    }

    fn udp_epoch(&self) -> Option<UdpEpoch> {
        let reset = self.udp_generation.load(Ordering::Acquire);
        let runtime = self.core.upgrade()?.runtime.snapshot();
        Some(UdpEpoch { reset, runtime: Arc::downgrade(&runtime) })
    }

    fn udp_epoch_current(&self, epoch: &UdpEpoch) -> bool {
        if self.closed.load(Ordering::Relaxed) || self.udp_generation.load(Ordering::Acquire) != epoch.reset {
            return false;
        }
        self.core.upgrade().is_some_and(|core| Arc::as_ptr(&core.runtime.snapshot()) == epoch.runtime.as_ptr())
    }

    pub(crate) fn note_udp_unsupported(&self, proxy: &str, family: &'static str) {
        self.stats
            .unsupported_protocols
            .fetch_add(1, Ordering::Relaxed);
        tracing::debug!(
            proxy,
            family,
            "UDP datagram dropped: no UDP association for this proxy type"
        );
    }

    pub(crate) fn note_udp_association_error(&self, proxy: &str, error: &str) {
        self.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(proxy, error, "UDP association failed");
    }

    pub(crate) fn note_udp_association_ready(&self, proxy: &str) {
        tracing::debug!(proxy, "UDP association established");
    }

    pub(crate) fn note_udp_association_closed(&self, proxy: &str) {
        tracing::debug!(proxy, "UDP association closed");
    }

    /// Emit one packet: the host callback when installed, the bounded queue
    /// otherwise.
    fn emit(&self, packet: Vec<u8>) {
        if !packet.is_empty() {
            let _ = self.emit_batch(&mut [packet]);
        }
    }

    fn available_data_slots(&self) -> usize {
        if self.closed.load(Ordering::Relaxed) {
            return 0;
        }
        let sink = self.sink.read().unwrap_or_else(|error| error.into_inner());
        sink.as_ref().map_or(usize::MAX, |sink| sink.available_data_slots())
    }

    fn egress_space_notify(&self) -> Option<Arc<tokio::sync::Notify>> {
        let sink = self.sink.read().unwrap_or_else(|error| error.into_inner());
        sink.as_ref().and_then(|sink| sink.capacity_notify())
    }

    fn emit_batch(&self, packets: &mut [Vec<u8>]) -> usize {
        let sink = self.sink.read().unwrap_or_else(|error| error.into_inner());
        if self.closed.load(Ordering::Relaxed) {
            return packets.len();
        }
        let (count, bytes) = if let Some(sink) = sink.as_ref() {
            sink.emit_batch(packets)
        } else {
            let mut queue = self.queue.lock().unwrap_or_else(|error| error.into_inner());
            let count = packets.len().min(self.options.packet_queue.saturating_sub(queue.len()));
            let mut bytes = 0;
            for packet in &mut packets[..count] {
                bytes += packet.len();
                queue.push_back(std::mem::take(packet));
            }
            self.stats.queue_high.fetch_max(queue.len(), Ordering::Relaxed);
            (count, bytes)
        };
        self.stats.out_packets.fetch_add(count as u64, Ordering::Relaxed);
        self.stats.out_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        let dropped = packets.len().saturating_sub(count);
        if dropped > 0 {
            self.stats.dropped_egress.fetch_add(dropped as u64, Ordering::Relaxed);
        }
        dropped
    }

    fn spawn<F>(&self, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        if let Some(handle) = self
            .runtime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .cloned()
        {
            handle.spawn(future);
        }
    }
}

/// One running tunnel: the engine plus the device data plane.
pub struct Tunnel {
    pub(crate) inner: Arc<Inner>,
    /// Taken by [`Tunnel::stop`] so the shutdown can wait for the flow tasks.
    runtime: Mutex<Option<tokio::runtime::Runtime>>,
}

impl Tunnel {
    /// Load `config_yaml` (already the effictive configuration) from
    /// `base_dir`, start the engine and the data plane.
    pub fn start(
        config_yaml: &str,
        base_dir: PathBuf,
        options: TunnelOptions,
        sink: Option<Arc<dyn PacketSink>>,
    ) -> Result<Tunnel, String> {
        let config_path = base_dir.join("config.yaml");
        Self::start_at(config_yaml, config_path, base_dir, options, sink)
    }

    /// [`Tunnel::start`] with an explicit configuration file: the iOS host
    /// stages a Rust-specific view (`config.rust.yaml`, `tun` stripped and
    /// referenced assets copied into the home) while the shared `config.yaml`
    /// stays untouched for the Mihomo extension.
    pub fn start_at(
        config_yaml: &str,
        config_path: PathBuf,
        base_dir: PathBuf,
        options: TunnelOptions,
        sink: Option<Arc<dyn PacketSink>>,
    ) -> Result<Tunnel, String> {
        let loaded = crate::config::load_profile_config(config_yaml, &config_path.display().to_string())
            .map_err(|error| format!("configuration: {error}"))?;
        let log_bus = options.log_bus.clone();
        #[cfg(any(target_os = "android", target_os = "ios", all(target_os = "macos", feature = "ios-vpn")))]
        let log_bus = log_bus.or_else(|| {
            static BUS: std::sync::OnceLock<crate::LogBus> = std::sync::OnceLock::new();
            Some(BUS.get_or_init(|| {
                let bus = crate::LogBus::new();
                bus.install_config_logger(&loaded.config, cfg!(target_os = "android"));
                bus
            }).clone())
        });
        let (kernel, warnings) = Kernel::start_loaded(
            loaded,
            Some(options.geodata_dir.clone().unwrap_or_else(|| base_dir.clone())),
            base_dir.clone(),
            options.limits,
            &KernelOptions {
                smart_profile_id: options.smart_profile_id.clone(),
                cache_dir: options.cache_dir.clone().or(Some(base_dir)),
                log_bus,
            },
        )
        .map_err(|error| format!("kernel start: {error}"))?;
        for warning in &warnings {
            tracing::warn!(warning, "kernel configuration warning");
        }
        let core = Arc::downgrade(&kernel.control());
        Self::start_data_plane(Some(kernel), core, config_path, options, sink)
    }

    #[cfg(feature = "desktop-tun")]
    pub(crate) fn start_attached(
        core: &Arc<ControlCore>,
        options: TunnelOptions,
    ) -> Result<Self, String> {
        Self::start_data_plane(None, Arc::downgrade(core), core.base_dir.join("config.yaml"), options, None)
    }

    fn start_data_plane(
        kernel: Option<Kernel>,
        core: std::sync::Weak<ControlCore>,
        config_path: PathBuf,
        options: TunnelOptions,
        sink: Option<Arc<dyn PacketSink>>,
    ) -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("billow-tunnel")
            .enable_all()
            .build()
            .map_err(|error| format!("tunnel runtime: {error}"))?;
        let mtu = options.mtu;
        let dns_hijack = options.dns_hijack.clone();
        let datagram_queue = options.datagram_queue;
        let inner = Arc::new(Inner {
            kernel: Mutex::new(kernel),
            core,
            config_path,
            options,
            mtu: AtomicUsize::new(mtu),
            dns_hijack: RwLock::new(dns_hijack),
            sink: RwLock::new(sink),
            queue: Mutex::new(VecDeque::new()),
            tcp: Mutex::new(HashMap::new()),
            udp: Mutex::new(None),
            udp_generation: AtomicU64::new(0),
            udp_flows: Arc::new(Mutex::new(HashMap::new())),
            associations: Mutex::new(HashMap::new()),
            dns_slots: Arc::new(tokio::sync::Semaphore::new(DNS_SLOTS)),
            stats: Stats::default(),
            closed: AtomicBool::new(false),
            runtime: Mutex::new(Some(runtime.handle().clone())),
        });
        if let Some(core) = inner.core.upgrade() {
            *core.device_tunnel.lock().unwrap_or_else(|error| error.into_inner()) = Arc::downgrade(&inner);
        }
        let (udp_tx, udp_rx) = mpsc::channel::<UdpCommand>(datagram_queue.max(1));
        *inner
            .udp
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(udp_tx);
        let (reply_tx, reply_rx) = mpsc::channel::<UdpReply>(datagram_queue.max(1));
        let task_inner = inner.clone();
        runtime.spawn(udp_task(task_inner, udp_rx, reply_rx, reply_tx));
        tracing::info!(
            listen = %inner
                .session()
                .map(|session| session.listen_port().to_string())
                .unwrap_or_else(|| "?".to_string()),
            mtu = mtu,
            "tunnel data plane started"
        );
        Ok(Tunnel {
            inner,
            runtime: Mutex::new(Some(runtime)),
        })
    }

    /// Feed one IP packet from the device. Never blocks: work is queued to the
    /// flow tasks and a full queue is a counted drop.
    pub fn ingest(&self, packet: &[u8]) -> Ingest {
        self.ingest_packet(packet, None)
    }

    #[cfg(feature = "android-vpn")]
    pub(crate) fn ingest_android(&self, packet: &[u8]) -> Ingest {
        // The VpnService keeps both default routes until the fd is replaced.
        // Apply the active profile's policy even during a controller reload.
        const ROUTER: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2);
        self.ingest_packet(packet, Some(ROUTER))
    }

    fn ingest_packet(&self, packet: &[u8], ipv6_router: Option<std::net::Ipv6Addr>) -> Ingest {
        let stats = &self.inner.stats;
        stats.in_packets.fetch_add(1, Ordering::Relaxed);
        stats
            .in_bytes
            .fetch_add(packet.len() as u64, Ordering::Relaxed);
        if self.inner.closed.load(Ordering::Relaxed) {
            return Ingest::Dropped("tunnel stopped");
        }
        let parsed = match ipstack::parse_ip_packet(packet) {
            Ok(parsed) => parsed,
            Err(error) => {
                match &error {
                    ipstack::IpError::Unsupported(what) => {
                        if what.contains("fragment") {
                            stats.fragments.fetch_add(1, Ordering::Relaxed);
                        } else {
                            stats.unsupported_protocols.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    ipstack::IpError::Malformed(_) => {
                        stats.invalid_packets.fetch_add(1, Ordering::Relaxed);
                    }
                }
                tracing::debug!(error = %error, "device packet dropped");
                return Ingest::Dropped("unsupported or malformed IP packet");
            }
        };
        if let Some(router) = ipv6_router.filter(|_| parsed.src.is_ipv6() && !self.ipv6_enabled()) {
            stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
            if let Some(reply) = build_icmpv6_no_route(packet, &parsed, router) {
                self.inner.emit(reply);
            }
            return Ingest::Dropped("IPv6 disabled");
        }
        match parsed.protocol {
            ipstack::IPPROTO_TCP => self.ingest_tcp(&parsed),
            ipstack::IPPROTO_UDP => self.ingest_udp(&parsed),
            // ICMP is not answered by this stack (the pinned adapter answers
            // ping through gVisor); it is counted and dropped by name.
            1 | ipstack::IPPROTO_ICMPV6 => {
                stats.icmp_dropped.fetch_add(1, Ordering::Relaxed);
                Ingest::Dropped("ICMP")
            }
            other => {
                stats.unsupported_protocols.fetch_add(1, Ordering::Relaxed);
                if let Some(reply) = build_icmp_unreachable(packet, 2) {
                    self.inner.emit(reply);
                }
                tracing::debug!(protocol = other, "device packet dropped: no handler");
                Ingest::Dropped("unsupported IP protocol")
            }
        }
    }

    fn ingest_tcp(&self, parsed: &ipstack::IpPacket<'_>) -> Ingest {
        let segment = match parse_segment_from_ip(parsed) {
            Ok(segment) => segment,
            Err(error) => {
                self.inner
                    .stats
                    .invalid_packets
                    .fetch_add(1, Ordering::Relaxed);
                tracing::debug!(error, "TCP segment dropped");
                return Ingest::Dropped("malformed TCP segment");
            }
        };
        let key = FlowKey {
            proto: ipstack::IPPROTO_TCP,
            src: SocketAddr::new(parsed.src, segment.src_port),
            dst: SocketAddr::new(parsed.dst, segment.dst_port),
        };
        let mut map = self
            .inner
            .tcp
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = map.get(&key) {
            let Ok(permit) = entry.sender.try_reserve() else {
                self.inner
                    .stats
                    .dropped_inbound
                    .fetch_add(1, Ordering::Relaxed);
                return Ingest::Dropped("flow queue full");
            };
            permit.send(segment.into());
            return Ingest::Accepted;
        }
        if segment.flags & FLAG_SYN == 0 || segment.flags & FLAG_ACK != 0 {
            drop(map);
            // Not a connection attempt and no flow knows the segment: answer a
            // RST the way a closed port does, so the device fails fast.
            if let Some(reply) = reset_for(&segment) {
                self.inner.emit(reply);
            }
            self.inner
                .stats
                .tcp_rejected
                .fetch_add(1, Ordering::Relaxed);
            return Ingest::Dropped("no such TCP flow");
        }
        if map.len() >= self.inner.options.max_tcp_flows {
            drop(map);
            if let Some(reply) = reset_for(&segment) {
                self.inner.emit(reply);
            }
            self.inner
                .stats
                .tcp_rejected
                .fetch_add(1, Ordering::Relaxed);
            return Ingest::Dropped("TCP flow limit");
        }
        let config = ServerConfig {
            local: parsed.dst,
            remote: parsed.src,
            local_port: segment.dst_port,
            remote_port: segment.src_port,
            mss: self.inner.mss(parsed.dst),
            initial_seq: rand::random::<u32>(),
            hop_limit: HOP_LIMIT,
        };
        let tcp = ServerTcp::accept_with_window(
            config, &segment, self.inner.options.tcp_buffer_limit, self.inner.options.tcp_window,
        );
        // A full queue drops the segment and, without reordering, costs the
        // device a retransmission of everything after it. Hold one window of
        // full-size segments (plus their ACKs) so a window above 64 KiB is
        // not cut back by the queue.
        let window_segments = self.inner.options.tcp_window.div_ceil(usize::from(config.mss.max(1))) + 16;
        let queue = self.inner.options.inbound_queue.max(window_segments.min(MAX_FLOW_QUEUE));
        let (sender, receiver) = mpsc::channel(queue.max(1));
        let id = self.inner.stats.tcp_opened.fetch_add(1, Ordering::Relaxed);
        map.insert(key, TcpFlowEntry { id, sender });
        let len = map.len();
        drop(map);
        self.inner
            .stats
            .tcp_flow_high
            .fetch_max(len, Ordering::Relaxed);
        let registration = TcpFlowRegistration {
            inner: self.inner.clone(),
            key,
            id,
        };
        self.inner.spawn(tcp_flow(registration, tcp, receiver, parsed.dscp));
        Ingest::Accepted
    }

    fn ingest_udp(&self, parsed: &ipstack::IpPacket<'_>) -> Ingest {
        let datagram = match ipstack::parse_udp(parsed) {
            Ok(datagram) => datagram,
            Err(error) => {
                self.inner
                    .stats
                    .invalid_packets
                    .fetch_add(1, Ordering::Relaxed);
                tracing::debug!(error = %error, "UDP datagram dropped");
                return Ingest::Dropped("malformed UDP datagram");
            }
        };
        let src = SocketAddr::new(datagram.src, datagram.src_port);
        let dst = SocketAddr::new(datagram.dst, datagram.dst_port);
        if let IpAddr::V4(ip) = dst.ip() {
            if ip.is_broadcast() || self.inner.options.ipv4_broadcast == Some(ip) {
                // Discovery packets addressed to the TUN's own link have no
                // upstream destination. In particular, on a /30 they use the
                // address immediately before the first allocatable Fake-IP.
                self.inner
                    .stats
                    .dropped_inbound
                    .fetch_add(1, Ordering::Relaxed);
                return Ingest::Dropped("UDP link broadcast");
            }
        }
        if dst.ip().is_multicast() {
            // Host discovery (mDNS, LLMNR, SSDP) also reaches the TUN link.
            // A relayed multicast socket ignores the unicast interface
            // binding and re-enters the TUN, so each hop opens another flow.
            self.inner
                .stats
                .dropped_inbound
                .fetch_add(1, Ordering::Relaxed);
            return Ingest::Dropped("UDP multicast");
        }
        if self.inner.should_hijack_dns(dst) {
            if let Some(session) = self.inner.session() {
                if let Some(dns) = session.runtime.dns.clone() {
                    let Ok(slot) = self.inner.dns_slots.clone().try_acquire_owned() else {
                        self.inner
                            .stats
                            .dropped_inbound
                            .fetch_add(1, Ordering::Relaxed);
                        return Ingest::Dropped("DNS concurrency limit");
                    };
                    let query = datagram.payload.to_vec();
                    let inner = self.inner.clone();
                    self.inner.spawn(async move {
                        let _slot = slot;
                        inner.stats.dns_queries.fetch_add(1, Ordering::Relaxed);
                        let answer = dns.answer_udp_query(&query).await;
                        if answer.is_empty() {
                            inner.stats.dns_failures.fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                        match ipstack::build_udp_packet(
                            dst.ip(),
                            src.ip(),
                            dst.port(),
                            src.port(),
                            &answer,
                            HOP_LIMIT,
                        ) {
                            Ok(reply) => inner.emit(reply),
                            Err(error) => {
                                tracing::debug!(error = %error, "DNS reply could not be built");
                                inner.stats.dns_failures.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    });
                    return Ingest::Accepted;
                }
            }
        }
        self.inner
            .stats
            .udp_datagrams
            .fetch_add(1, Ordering::Relaxed);
        let Some(epoch) = self.inner.udp_epoch() else {
            self.inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
            return Ingest::Dropped("UDP engine stopped");
        };
        let command = UdpCommand::Datagram(UdpIn {
            src,
            dst,
            dscp: parsed.dscp,
            payload: datagram.payload.to_vec(),
            epoch,
            reservation: None,
        });
        let sender = self
            .inner
            .udp
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        match sender {
            Some(sender) => {
                if sender.try_send(command).is_err() {
                    self.inner
                        .stats
                        .dropped_inbound
                        .fetch_add(1, Ordering::Relaxed);
                    Ingest::Dropped("UDP queue full")
                } else {
                    Ingest::Accepted
                }
            }
            None => Ingest::Dropped("UDP task stopped"),
        }
    }

    /// Install or replace the egress callback after start. The desktop TUN
    /// pump builds its bounded device sink around a running [`Tunnel`]; an
    /// existing sink is replaced and its queued egress is left untouched.
    pub fn set_sink(&self, sink: Arc<dyn PacketSink>) {
        *self
            .inner
            .sink
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(sink);
    }

    /// Packets waiting for a polling host, as `[4-byte big-endian
    /// length][packet]` records. Returns the number of records copied; a
    /// record that does not fit is left in the queue.
    pub fn drain_into(&self, out: &mut [u8], max_count: usize) -> usize {
        let mut queue = self
            .inner
            .queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut count = 0;
        let mut offset = 0;
        while count < max_count {
            let Some(front) = queue.front() else {
                break;
            };
            let needed = 4 + front.len();
            if offset + needed > out.len() {
                break;
            }
            out[offset..offset + 4].copy_from_slice(&(front.len() as u32).to_be_bytes());
            out[offset + 4..offset + needed].copy_from_slice(front);
            offset += needed;
            count += 1;
            queue.pop_front();
        }
        count
    }

    /// Queued packets waiting for [`Tunnel::drain_into`].
    pub fn queued(&self) -> usize {
        self.inner
            .queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// Reload the same configuration file. A rejected reload keeps the running
    /// generation; an accepted one closes every flow and association so the
    /// previous generation's rules/providers are released (R4).
    pub fn reload(&self) -> Result<Vec<String>, String> {
        let yaml = std::fs::read_to_string(&self.inner.config_path)
            .map_err(|error| format!("read {}: {error}", self.inner.config_path.display()))?;
        let warnings = {
            let mut guard = self
                .inner
                .kernel
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let kernel = guard.as_mut().ok_or_else(|| "kernel stopped".to_string())?;
            let loaded = crate::config::load_profile_config_in(&yaml, "<reload>", &kernel.control().base_dir)
                .map_err(crate::StartError::from)
                .map_err(|error| error.to_string())?;
            drop(yaml);
            kernel.control().reload_loaded(loaded).map_err(|error| error.to_string())?
        };
        self.inner.stats.reloads.fetch_add(1, Ordering::Relaxed);
        self.inner.stats.generation.fetch_add(1, Ordering::Relaxed);
        self.reset_flows();
        Ok(warnings)
    }

    /// Update the runtime MTU (when within `576..=9000`) and DNS hijack target
    /// list, e.g. after an Apple Packet Tunnel reload.
    pub fn update_tuning(&self, mtu: usize, dns_hijack: Vec<SocketAddr>) {
        if (MIN_TUNNEL_MTU..=MAX_TUNNEL_MTU).contains(&mtu) {
            self.inner.mtu.store(mtu, Ordering::Relaxed);
        }
        *self
            .inner
            .dns_hijack
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = dns_hijack;
    }

    /// Currently active tunnel MTU used for advertised TCP MSS.
    pub fn current_mtu(&self) -> usize {
        self.inner.mtu.load(Ordering::Relaxed)
    }

    /// Currently active DNS hijack targets.
    pub fn current_dns_hijack(&self) -> Vec<SocketAddr> {
        self.inner
            .dns_hijack
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Close every flow and association (a reload, or a host request).
    pub fn reset_flows(&self) {
        self.inner.reset_flows();
    }

    /// Forget sockets and upstream DNS answers tied to a previous network.
    /// Fake-IP mappings and the configured policy still belong to the device.
    pub fn network_changed(&self) {
        self.network_event(crate::network_lifecycle::NetworkEvent::Changed);
    }

    pub(crate) fn network_event(&self, event: crate::network_lifecycle::NetworkEvent) {
        if let Some(core) = self.inner.core.upgrade() {
            core.network_event(event);
        }
    }

    /// Identity line of the engine inside this tunnel. The iOS and Android
    /// hosts print it so a launch can be verified by instance, not just by a
    /// listening port.
    pub fn identity(&self) -> Option<crate::identity::Identity> {
        if self.inner.closed.load(Ordering::Relaxed) {
            return None;
        }
        self.inner.core.upgrade().map(|core| core.identity())
    }

    /// Live counters for the extension (`billow_ios_vpn_stats`).
    #[cfg(feature = "ios-vpn")]
    pub(crate) fn controller_port(&self) -> Option<u16> {
        let core = self.inner.core.upgrade()?;
        let address = core.controller_updates.borrow().addresses().0?;
        (address.ip().is_loopback() || address.ip().is_unspecified()).then_some(address.port())
    }

    pub(crate) fn ipv6_enabled(&self) -> bool {
        self.inner.core.upgrade().is_some_and(|core| core.runtime.snapshot().groups.ipv6.enabled())
    }

    /// Proxy payload bytes, using the same counters as the controller.
    #[cfg(feature = "ios-vpn")]
    pub(crate) fn traffic_totals(&self) -> (u64, u64) {
        self.inner.core.upgrade().map_or((0, 0), |core| {
            (
                core.counters.bytes_up.load(Ordering::Relaxed),
                core.counters.bytes_down.load(Ordering::Relaxed),
            )
        })
    }

    pub fn stats(&self) -> TunnelStats {
        let stats = &self.inner.stats;
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        TunnelStats {
            in_packets: load(&stats.in_packets),
            in_bytes: load(&stats.in_bytes),
            out_packets: load(&stats.out_packets),
            out_bytes: load(&stats.out_bytes),
            tcp_opened: load(&stats.tcp_opened),
            tcp_closed: load(&stats.tcp_closed),
            tcp_rejected: load(&stats.tcp_rejected),
            udp_datagrams: load(&stats.udp_datagrams),
            udp_replies: load(&stats.udp_replies),
            dns_queries: load(&stats.dns_queries),
            dns_failures: load(&stats.dns_failures),
            invalid_packets: load(&stats.invalid_packets),
            fragments: load(&stats.fragments),
            unsupported_protocols: load(&stats.unsupported_protocols),
            icmp_dropped: load(&stats.icmp_dropped),
            dropped_inbound: load(&stats.dropped_inbound),
            dropped_egress: load(&stats.dropped_egress),
            queue_high: stats.queue_high.load(Ordering::Relaxed) as u64,
            tcp_flow_high: stats.tcp_flow_high.load(Ordering::Relaxed) as u64,
            udp_flow_high: stats.udp_flow_high.load(Ordering::Relaxed) as u64,
            reloads: load(&stats.reloads),
            generation: load(&stats.generation),
            tcp_flows: self
                .inner
                .tcp
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len() as u64,
            udp_flows: self
                .inner
                .udp_flows
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len() as u64,
            queued_packets: self.queued() as u64,
        }
    }

    /// Stop the data plane and the engine; every buffer, flow and socket is
    /// released before this returns.
    pub fn stop(&self) {
        self.inner.closed.store(true, Ordering::Relaxed);
        // Drain in-flight native callbacks before releasing the provider context.
        self.inner.sink.write().unwrap_or_else(|error| error.into_inner()).take();
        self.inner.udp_flows.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.inner
            .tcp
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        self.inner
            .associations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        *self
            .inner
            .udp
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        *self
            .inner
            .runtime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        if let Some(runtime) = self
            .runtime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            // The FFI contract says stop must not return while a task can
            // still call the packet sink. `shutdown_timeout` cancels and joins
            // every task; dropping the runtime on a plain thread keeps the
            // call safe even when a host invokes stop from an async context.
            let stopper = std::thread::Builder::new()
                .name("billow-tunnel-stop".to_string())
                .spawn(move || runtime.shutdown_timeout(STOP_TIMEOUT));
            match stopper {
                Ok(thread) => {
                    let _ = thread.join();
                }
                Err(error) => {
                    tracing::warn!(%error, "tunnel stop thread could not start; tasks are detached");
                }
            }
        }
        // Take the kernel out of the lock first: stopping it joins its
        // supervisor thread, and a tunnel task may still be asking for a
        // session snapshot.
        let kernel = self
            .inner
            .kernel
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(mut kernel) = kernel {
            let _ = kernel.stop();
        }
        self.inner
            .queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        tracing::info!("tunnel data plane stopped");
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        // `stop` consumes the tunnel; dropping it is the same teardown minus
        // the shutdown wait the explicit path performs.
        self.inner.closed.store(true, Ordering::Relaxed);
        self.inner
            .tcp
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        self.inner
            .udp
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        let kernel = self
            .inner
            .kernel
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(mut kernel) = kernel {
            let _ = kernel.stop();
        }
    }
}

impl Inner {
    pub(crate) fn reset_flows(&self) {
        if let Some(session) = self.session() {
            session.runtime.groups.invalidate_outbound_carriers();
        }
        self.clear_flows();
    }

    pub(crate) fn clear_flows(&self) {
        self
            .tcp
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        self
            .associations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        self.udp_generation.fetch_add(1, Ordering::Release);
        self.udp_flows.lock().unwrap_or_else(|e| e.into_inner()).clear();
        if let Some(sender) = self
            .udp
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
        {
            let _ = sender.try_send(UdpCommand::Reload);
        }
        let mut queue = self
            .queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        queue.clear();
    }

    fn mss(&self, dst: IpAddr) -> u16 {
        let overhead = if dst.is_ipv4() {
            ipstack::IPV4_TCP_OVERHEAD
        } else {
            ipstack::IPV6_TCP_OVERHEAD
        };
        self.mtu
            .load(Ordering::Relaxed)
            .saturating_sub(overhead)
            .clamp(536, 65_495) as u16
    }
}

fn build_icmp_unreachable(original: &[u8], code: u8) -> Option<Vec<u8>> {
    // Only IPv4 is answered: an ICMP error quotes the original IP header plus
    // 8 bytes (RFC 792), and IPv6 has no equivalent shape here.
    if original.first().map(|byte| byte >> 4) != Some(4) || original.len() < 20 {
        return None;
    }
    let header_len = usize::from(original[0] & 0x0f) * 4;
    if header_len < 20 || header_len > original.len() {
        return None;
    }
    let quote_end = (header_len + 8).min(original.len());
    let mut icmp = vec![3u8, code, 0, 0, 0, 0, 0, 0];
    icmp.extend_from_slice(&original[..quote_end]);
    let checksum = ipstack::checksum16(&icmp);
    icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
    let src = IpAddr::V4(std::net::Ipv4Addr::new(
        original[16],
        original[17],
        original[18],
        original[19],
    ));
    let dst = IpAddr::V4(std::net::Ipv4Addr::new(
        original[12],
        original[13],
        original[14],
        original[15],
    ));
    ipstack::build_packet(src, dst, 1, &icmp, 64).ok()
}

fn build_icmpv6_no_route(
    original: &[u8],
    parsed: &ipstack::IpPacket<'_>,
    router: std::net::Ipv6Addr,
) -> Option<Vec<u8>> {
    if !matches!(parsed.protocol, ipstack::IPPROTO_TCP | ipstack::IPPROTO_UDP)
        || parsed.src.is_unspecified() || parsed.src.is_multicast() || parsed.dst.is_multicast()
    {
        return None;
    }
    // RFC 4443 quotes the packet without exceeding IPv6's minimum MTU.
    let quote_end = original.len().min(1280 - 40 - 8);
    let mut icmp = Vec::with_capacity(8 + quote_end);
    icmp.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
    icmp.extend_from_slice(&original[..quote_end]);
    let src = IpAddr::V6(router);
    let checksum = ipstack::transport_checksum(src, parsed.src, ipstack::IPPROTO_ICMPV6, &icmp);
    icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
    ipstack::build_packet(src, parsed.src, ipstack::IPPROTO_ICMPV6, &icmp, HOP_LIMIT).ok()
}

/// A RST for a segment that no flow accepts.
fn reset_for(segment: &crate::outbound::tcp::TcpSegment<'_>) -> Option<Vec<u8>> {
    let mut ack = segment.seq.wrapping_add(segment.payload.len() as u32);
    if segment.flags & FLAG_SYN != 0 || segment.flags & FLAG_FIN != 0 {
        ack = ack.wrapping_add(1);
    }
    let seq = if segment.flags & FLAG_ACK != 0 {
        segment.ack
    } else {
        0
    };
    let flags = if segment.flags & FLAG_ACK != 0 {
        FLAG_RST
    } else {
        FLAG_RST | FLAG_ACK
    };
    build_tcp_packet(
        segment.dst,
        segment.src,
        segment.dst_port,
        segment.src_port,
        seq,
        ack,
        flags,
        0,
        None,
        &[],
        HOP_LIMIT,
    )
    .ok()
}

fn flush(inner: &Inner, tcp: &mut ServerTcp) {
    let ready = std::iter::from_fn(|| tcp.poll_transmit(Instant::now()));
    emit_ready(ready, |packets| {
        let _ = inner.emit_batch(packets);
    });
}

/// Flushes control and data packets while respecting sink egress backpressure.
/// Returns `true` when stream data remains queued waiting for egress space.
fn flush_tcp(inner: &Inner, tcp: &mut ServerTcp) -> bool {
    let mut batch = Vec::with_capacity(EGRESS_BATCH);
    loop {
        let data_budget = inner.available_data_slots().min(EGRESS_BATCH);
        let mut data_emitted = 0;
        while batch.len() < EGRESS_BATCH {
            let allow_data = data_emitted < data_budget;
            let Some(packet) = tcp.poll_transmit_with_data(Instant::now(), allow_data) else {
                break;
            };
            if allow_data {
                data_emitted += 1;
            }
            batch.push(packet);
        }
        if batch.is_empty() {
            break;
        }
        let dropped = inner.emit_batch(&mut batch);
        batch.clear();
        if dropped > 0 || inner.available_data_slots() == 0 {
            break;
        }
    }
    inner.available_data_slots() == 0 && tcp.has_pending_data()
}

fn emit_ready(mut ready: impl Iterator<Item = Vec<u8>>, mut emit: impl FnMut(&mut [Vec<u8>])) {
    let Some(first) = ready.next() else { return };
    let Some(second) = ready.next() else {
        emit(&mut [first]);
        return;
    };
    let mut batch = Vec::with_capacity(EGRESS_BATCH);
    batch.extend([first, second]);
    for packet in ready {
        batch.push(packet);
        if batch.len() == EGRESS_BATCH {
            emit(&mut batch);
            batch.clear();
        }
    }
    if !batch.is_empty() { emit(&mut batch); }
}

/// One device TCP flow: answer the handshake, route the connection through the
/// engine and splice the byte stream to the outbound socket.
async fn tcp_flow(
    registration: TcpFlowRegistration,
    mut tcp: ServerTcp,
    mut rx: mpsc::Receiver<IncomingSegment>,
    dscp: u8,
) {
    let inner = registration.inner.as_ref();
    let key = registration.key;
    let Some(session) = inner.session() else {
        tcp.reset();
        flush(inner, &mut tcp);
        return;
    };
    // The SYN-ACK goes out before any dial so the device does not retransmit
    // while the outbound is being established.
    flush(inner, &mut tcp);
    let idle_limit = inner.options.tcp_idle;
    let mut idle = Instant::now() + idle_limit;

    let dial_deadline = tokio::time::Instant::now() + session.limits.dial_timeout;
    let destination = tokio::time::timeout_at(
        dial_deadline,
        route::destination(&session, key.dst.ip(), key.dst.port(), NetworkKind::Tcp, key.src, dscp),
    )
    .await;
    let destination = match destination {
        Ok(destination) => destination,
        Err(_) => {
            tracing::warn!(dst = %key.dst, "tunnel TCP destination mapping timed out");
            tcp.reset();
            flush(inner, &mut tcp);
            inner.stats.tcp_rejected.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };
    if destination.is_ok() && inner.should_hijack_dns(key.dst) {
        if let Some(dns) = session.runtime.dns.clone() {
            Box::pin(dns_tcp_flow(inner, tcp, rx, dns, idle_limit)).await;
            return;
        }
    }

    // A missing Fake-IP mapping has no hostname. Apply the same sniffing
    // policy as for other flows with only a destination IP.
    let (host, ip) = destination.as_ref().map_or(("", Some(key.dst.ip())), |target| {
        (target.host.as_str(), target.ip)
    });
    let sniffer = &session.runtime.config.sniffer;
    let rules = &session.runtime.rules;
    let sniffed = if let Some(attempt) = session.runtime.begin_tcp_sniff(host, key.src.ip(), ip, key.dst.port(), !host.is_empty() && ip.is_some()) {
        let mut prefix = Vec::new();
        let mut inspector = crate::sniff::TcpInspector::default();
        let sniff_deadline = || dial_deadline.min(tokio::time::Instant::now() + crate::sniff::TCP_READ_WINDOW);
        let mut deadline = sniff_deadline();
        let inspection = loop {
            let limit = inspector.limit();
            let waiting_for_first_data = prefix.is_empty();
            tcp.append_received_prefix(&mut prefix, limit);
            let inspection = sniffer.inspect_tcp_prefix(&prefix, key.dst.port(), rules, &mut inspector);
            if inspection != Inspection::NeedMore {
                break inspection;
            }
            if waiting_for_first_data && !prefix.is_empty() {
                // A pure ACK cannot start the separate window for reassembly.
                deadline = sniff_deadline();
            }
            if prefix.len() == limit && inspector.limit() > limit {
                continue;
            }
            if tcp.peer_closed() || tokio::time::Instant::now() >= deadline {
                break Inspection::NoHost;
            }
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(packet)) => {
                    tcp.on_segment(packet, Instant::now());
                    flush(inner, &mut tcp);
                    if tcp.failure().is_some() {
                        return;
                    }
                }
                Ok(None) => return,
                Err(_) => break Inspection::NoHost,
            }
        };
        attempt.finish(&inspection);
        if let Inspection::Host(host, rewrite) = inspection {
            Some((host, rewrite))
        } else {
            None
        }
    } else {
        None
    };

    // 1. Route the flow (rule -> group -> outbound).
    let mut target = match destination {
        Ok(target) => target,
        Err(reason) => match &sniffed {
            Some((_, true)) => route::device_target(
                &session,
                key.dst,
                key.src,
                NetworkKind::Tcp,
                dscp,
                "",
                None,
            ),
            result => {
                let sniff_failure = if result.is_some() {
                    "destination override disabled"
                } else {
                    "no usable sniffed hostname"
                };
                tracing::warn!(
                    dst = %key.dst,
                    reason,
                    sniff_failure,
                    "tunnel destination mapping failed"
                );
                tcp.reset();
                flush(inner, &mut tcp);
                inner.stats.tcp_rejected.fetch_add(1, Ordering::Relaxed);
                return;
            }
        },
    };
    if let Some((host, rewrite)) = sniffed {
        target.apply_sniffed_host(host, rewrite);
    }
    // Resolve and dial while acknowledging incoming device data. These bytes
    // stay on the device side until there is a single committed upstream.
    let routed = {
        // The dial can hold DNS, TLS and nested proxy handshakes. Keep its
        // state out of the long-lived relay task and release it after dialing.
        let mut dial = Box::pin(session.runtime.groups.egress.scope(crate::outbound::with_tcp_keepalive(
            session.runtime.config.tcp_keepalive,
            crate::outbound::with_dial_ipv6(
                session.runtime.groups.ipv6.clone(),
                crate::outbound::with_direct_hosts(
                    session.runtime.hosts.clone(),
                    route::dial_tcp(&session, &mut target, dial_deadline),
                ),
            ),
        )));
        loop {
            let deadline = tcp.next_timer().unwrap_or(idle).min(idle);
            tokio::select! {
                biased;
                result = &mut dial => break result,
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                    let now = Instant::now();
                    if now >= idle {
                        tcp.reset();
                        flush(inner, &mut tcp);
                        return;
                    }
                    tcp.on_timer(now);
                    flush(inner, &mut tcp);
                    if tcp.failure().is_some() {
                        return;
                    }
                },
                packet = rx.recv() => match packet {
                    Some(packet) => {
                        tcp.on_segment(packet, Instant::now());
                        flush(inner, &mut tcp);
                        if tcp.failure().is_some() {
                            return;
                        }
                    }
                    None => {
                        tcp.reset();
                        flush(inner, &mut tcp);
                        return;
                    }
                },
            }
        }
    };
    let routed = match routed {
        Ok(routed) => routed,
        Err(route::TcpRouteFailure::Refused(reason)) => {
            tracing::info!(dst = %key.dst, %reason, "tunnel TCP flow refused");
            tcp.reset();
            flush(inner, &mut tcp);
            inner.stats.tcp_rejected.fetch_add(1, Ordering::Relaxed);
            return;
        }
        Err(route::TcpRouteFailure::Dial(failure)) => {
            if cfg!(target_os = "android") && failure.is_lan_echo_refusal(key.dst) {
                tracing::debug!(dst = %key.dst, reason = %failure, "LAN TCP echo connection refused");
            } else {
                tracing::warn!(dst = %key.dst, reason = %failure, "tunnel TCP dial failed");
            }
            tcp.reset();
            flush(inner, &mut tcp);
            return;
        }
    };
    tracing::info!(
        dst = %key.dst,
        rule = %routed.rule,
        outbound = %routed.outbound,
        "tunnel TCP flow established"
    );
    idle = Instant::now() + idle_limit;

    // 3. Register the flow for the control API (`/connections`).
    let upload = Arc::new(AtomicU64::new(0));
    let download = Arc::new(AtomicU64::new(0));
    let closed = Arc::new(tokio::sync::Notify::new());
    let connection_id = uuid::Uuid::new_v4().to_string();
    let _registration = session.connections.register(crate::engine::OpenConnection {
        id: connection_id,
        traffic_profile: session.runtime.traffic_profile.clone(),
        host: routed.host.clone(),
        sniffed_dns_mode: session.runtime.sniffed_dns_mode(&target),
        sniffed_host: target.sniffed_host.take(),
        destination_ip: routed.ip,
        destination_port: key.dst.port(),
        source_ip: key.src.ip(),
        source_port: key.src.port(),
        kind: "Tun",
        network: "tcp",
        inbound_name: target.inbound_name().to_owned(),
        inbound_user: None,
        special_rules: target.special_rules.clone(),
        rematch_name: target.rematch_name.clone(),
        process_name: target.process_name.clone(),
        process_path: target.process_path.clone(),
        uid: target.uid,
        dscp: target.dscp,
        inbound_port: session.listen_port(),
        chains: routed.chains,
        smart_decision: routed.smart_decision,
        rule: routed.rule_kind.clone(),
        rule_payload: routed.rule_payload.clone(),
        start: std::time::SystemTime::now(),
        upload: upload.clone(),
        download: download.clone(),
        close: closed.clone(),
    });

    // 4. Relay.
    let supports_half_close = routed.supports_half_close;
    let (read_half, write_half) = tokio::io::split(routed.stream);
    let mut read_half = Some(read_half);
    let mut write_half = Some(write_half);
    let buffer_size = inner.options.buffer_size.clamp(1, inner.options.tcp_window.clamp(1, tcp_server::MAX_WINDOW));
    // Hold at most one bounded upload batch while the upstream write is blocked.
    // Keep processing device packets, reads and deadlines during that wait.
    let mut pending_write = None;
    let mut write_offset = 0;
    let mut upstream_half_closed = false;
    let mut upstream_needs_flush = false;
    let drain_timeout = session.limits.half_close_timeout;
    loop {
        if let Some(error) = tcp.failure() {
            tracing::debug!(dst = %key.dst, error = %error, "tunnel TCP flow failed");
            break;
        }
        let upstream_writable = write_half.is_some();
        if !upstream_writable {
            tcp.discard_received();
        } else if pending_write.is_none() {
            pending_write = tcp.take_received_batch(buffer_size);
            write_offset = 0;
        }
        let egress_backpressured = flush_tcp(inner, &mut tcp);
        if !upstream_writable && tcp.output_finished() {
            break;
        }
        let shutdown_due = tcp.peer_closed() && !upstream_half_closed;
        if tcp.finished() && pending_write.is_none() && !shutdown_due && !upstream_needs_flush {
            break;
        }
        let deadline = tcp.next_timer().unwrap_or(idle).min(idle);
        let space_notify = egress_backpressured
            .then(|| inner.egress_space_notify())
            .flatten();
        let wait_egress = space_notify.is_some();
        tokio::select! {
            packet = rx.recv() => match packet {
                Some(packet) => {
                    let now = Instant::now();
                    let output_ack = tcp.output_ack();
                    tcp.on_segment(packet, now);
                    // Coalesce already queued ACKs and small uploads. Bound
                    // each batch so upstream I/O and other flows keep running.
                    for _ in 0..15 {
                        let Ok(packet) = rx.try_recv() else { break };
                        tcp.on_segment(packet, now);
                    }
                    if upstream_writable {
                        idle = now + idle_limit;
                    } else if tcp.output_ack() != output_ack {
                        idle = now + drain_timeout;
                    }
                }
                None => {
                    tcp.reset();
                    flush(inner, &mut tcp);
                    break;
                }
            },
            _ = async {
                if let Some(notify) = &space_notify {
                    let mut notified = std::pin::pin!(notify.notified());
                    notified.as_mut().enable();
                    if inner.available_data_slots() == 0 {
                        notified.await;
                    }
                }
            }, if wait_egress => {},
            write = async {
                let write_half = write_half.as_mut().expect("writable upstream");
                if let Some(data) = &pending_write {
                    // write is cancellation safe; retain the offset across polls.
                    write_half.write(&data[write_offset..]).await.map(Some)
                } else if shutdown_due && supports_half_close {
                    write_half.shutdown().await.map(|()| None)
                } else {
                    write_half.flush().await.map(|()| None)
                }
            }, if upstream_writable && (pending_write.is_some() || shutdown_due || upstream_needs_flush) => match write {
                Ok(Some(written)) if written > 0 => {
                    idle = Instant::now() + idle_limit;
                    upstream_needs_flush = true;
                    session.counters.record_upload(written as u64, Some(&upload));
                    write_offset += written;
                    if pending_write.as_ref().is_some_and(|data| write_offset == data.len()) {
                        pending_write = None;
                    }
                }
                Ok(None) => {
                    upstream_needs_flush = false;
                    upstream_half_closed |= shutdown_due;
                    if shutdown_due && !supports_half_close {
                        // Keep reading the response after flushing the last upload.
                        // Dropping this split half sends no transport FIN.
                        write_half = None;
                        idle = Instant::now() + drain_timeout;
                    }
                }
                _ if shutdown_due && pending_write.is_none() && supports_half_close => {
                    upstream_needs_flush = false;
                    upstream_half_closed = true;
                }
                _ => {
                    tcp.reset();
                    flush(inner, &mut tcp);
                    break;
                }
            },
            read = async {
                let read_half = read_half.as_mut().expect("readable upstream");
                read_into_tcp(read_half, &mut tcp, buffer_size).await
            }, if read_half.is_some() && !egress_backpressured && tcp.can_accept() => match read {
                Ok(0) => {
                    read_half = None;
                    tcp.shutdown();
                }
                Ok(read) => {
                    idle = Instant::now() + if upstream_writable { idle_limit } else { drain_timeout };
                    session.counters.record_download(read as u64, Some(&download));
                }
                Err(error) => {
                    tracing::debug!(dst = %key.dst, error = %error, "tunnel TCP upstream read failed");
                    read_half = None;
                    write_half = None;
                    pending_write = None;
                    upstream_needs_flush = false;
                    // Deliver the queued response and FIN to the device. A
                    // failed upstream has no upload side left to half-close.
                    tcp.shutdown();
                    idle = Instant::now() + drain_timeout;
                }
            },
            _ = closed.notified() => {
                tcp.reset();
                flush(inner, &mut tcp);
                break;
            },
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                let now = Instant::now();
                if now >= idle {
                    tracing::debug!(dst = %key.dst, "tunnel TCP flow idle timeout");
                    tcp.reset();
                    flush(inner, &mut tcp);
                    break;
                }
                tcp.on_timer(now);
            },
        }
    }
}

async fn read_into_tcp(
    reader: &mut (impl AsyncRead + Unpin),
    tcp: &mut ServerTcp,
    buffer_size: usize,
) -> io::Result<usize> {
    // Leave excess data upstream until ACKs free space in the send queue.
    let limit = buffer_size.min(tcp.send_capacity());
    poll_fn(|cx| {
        TCP_READ_BUFFER.with_borrow_mut(|scratch| {
            if scratch.len() < buffer_size {
                *scratch = vec![0; buffer_size];
            }
            let mut read = ReadBuf::new(&mut scratch[..limit]);
            ready!(Pin::new(&mut *reader).poll_read(cx, &mut read))?;
            let accepted = tcp.enqueue(read.filled());
            debug_assert_eq!(accepted, read.filled().len());
            Poll::Ready(Ok(accepted))
        })
    })
    .await
}

/// DNS over the tunnel's own TCP listener (`:53` hijack): read length-prefixed
/// queries, answer from the configured resolver, never dial.
async fn dns_tcp_flow(
    inner: &Inner,
    mut tcp: ServerTcp,
    mut rx: mpsc::Receiver<IncomingSegment>,
    dns: Arc<crate::dns::DnsService>,
    idle_limit: Duration,
) {
    let mut pending = Vec::new();
    let mut cursor = 0;
    let mut reply: Option<(Vec<u8>, usize)> = None;
    let mut idle = Instant::now() + idle_limit;
    loop {
        flush(inner, &mut tcp);
        if tcp.finished() || tcp.failure().is_some() {
            break;
        }
        let mut need_input = false;
        while tcp.can_accept() {
            if let Some((answer, sent)) = &mut reply {
                let length = (answer.len() as u16).to_be_bytes();
                if *sent < length.len() {
                    *sent += tcp.enqueue(&length[*sent..]);
                }
                if *sent >= length.len() {
                    *sent += tcp.enqueue(&answer[*sent - length.len()..]);
                }
                if *sent == length.len() + answer.len() {
                    reply = None;
                }
                flush(inner, &mut tcp);
                continue;
            }

            let frame = &pending[cursor..];
            let length = frame.first_chunk::<2>().copied().map(u16::from_be_bytes).map(usize::from);
            if length == Some(0) {
                inner.stats.dns_failures.fetch_add(1, Ordering::Relaxed);
                tcp.reset();
                flush(inner, &mut tcp);
                return;
            }
            if let Some(query) = length.and_then(|length| frame.get(2..2 + length)) {
                inner.stats.dns_queries.fetch_add(1, Ordering::Relaxed);
                let answer = dns.answer_query(query).await;
                cursor += 2 + query.len();
                if cursor == pending.len() {
                    pending = Vec::new();
                    cursor = 0;
                }
                if answer.is_empty() || answer.len() > crate::dns::DNS_MAX_MESSAGE {
                    inner.stats.dns_failures.fetch_add(1, Ordering::Relaxed);
                } else {
                    reply = Some((answer, 0));
                }
                continue;
            }

            // Reuse an owned segment for complete frames. A split frame keeps
            // only its incomplete tail and the next segment; the TCP window
            // holds back later input while a reply is waiting to be sent.
            let Some(data) = tcp.take_received() else {
                need_input = true;
                break;
            };
            if cursor == pending.len() {
                pending = data;
            } else {
                pending.drain(..cursor);
                pending.extend_from_slice(&data);
            }
            cursor = 0;
            flush(inner, &mut tcp);
        }
        if tcp.peer_closed() && reply.is_none() && tcp.received_empty()
            && (need_input || pending.len() == cursor)
        {
            if pending.len() != cursor {
                inner.stats.dns_failures.fetch_add(1, Ordering::Relaxed);
                pending = Vec::new();
                cursor = 0;
            }
            tcp.shutdown();
            flush(inner, &mut tcp);
        }
        let timer = tcp
            .next_timer()
            .map(tokio::time::Instant::from_std)
            .unwrap_or_else(|| tokio::time::Instant::now() + idle_limit);
        tokio::select! {
            biased;
            packet = rx.recv() => match packet {
                Some(packet) => {
                    idle = Instant::now() + idle_limit;
                    tcp.on_segment(packet, Instant::now());
                }
                None => {
                    tcp.reset();
                    flush(inner, &mut tcp);
                    break;
                }
            },
            _ = tokio::time::sleep_until(timer) => tcp.on_timer(Instant::now()),
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(idle)) => {
                tcp.reset();
                flush(inner, &mut tcp);
                break;
            },
        }
    }
}

struct ProxyUdpAssociation {
    proxy: Arc<crate::proxies::Proxy>,
    fake_host: Option<Arc<str>>,
    commands: mpsc::Sender<AssocCommand>,
    worker: tokio::task::JoinHandle<()>,
}

struct DirectUdpAssociation {
    proxy: Option<Arc<crate::proxies::Proxy>>,
    fake_host: Option<Arc<str>>,
    socket: Arc<tokio::net::UdpSocket>,
    peer: SocketAddr,
    reader: tokio::task::JoinHandle<()>,
    traffic: Option<Arc<UdpChainTraffic>>,
}

struct UdpRelay {
    id: u64,
    owner: Option<Box<crate::process::OwnerObservation>>,
    smart: Option<Feedback>,
    direct: Option<DirectUdpAssociation>,
    proxy: Option<ProxyUdpAssociation>,
}

impl UdpRelay {
    fn new(id: u64) -> Self {
        Self { id, owner: None, smart: None, direct: None, proxy: None }
    }
}

impl Drop for UdpRelay {
    fn drop(&mut self) {
        if let Some(proxy) = &self.proxy {
            proxy.worker.abort();
        }
    }
}

struct QuicRelay {
    budget: udp_sniff::QueueBudget,
    datagrams: mpsc::Sender<UdpIn>,
    worker: tokio::task::JoinHandle<()>,
}

impl Drop for QuicRelay {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

struct PendingAssociation {
    id: u64,
    budget: udp_sniff::QueueBudget,
    datagrams: Vec<UdpIn>,
    worker: tokio::task::JoinHandle<()>,
}

impl Drop for PendingAssociation {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

type PreparedAssociation = (
    Box<crate::smart_udp::PreparedAssociation>,
    tokio::sync::OwnedSemaphorePermit,
);

struct AssociationReady {
    key: UdpFlowKey,
    id: u64,
    route: UdpRoute,
    rule: RuleMatch,
    selected: Option<(DialCandidate, PreparedAssociation)>,
}

struct UdpRoute {
    target: Target,
    original_dial_ip: Option<IpAddr>,
    fake_ip: bool,
}

impl UdpRoute {
    fn new(target: Target) -> Self {
        Self {
            original_dial_ip: target.ip,
            fake_ip: target.ip.is_none() && !target.host.is_empty(),
            target,
        }
    }
}

impl Drop for DirectUdpAssociation {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

struct UdpState {
    flows: Arc<Mutex<HashMap<UdpFlowKey, DeviceFlow>>>,
    next_id: u64,
    relays: HashMap<UdpFlowKey, UdpRelay>,
    quic_relays: HashMap<UdpFlowKey, QuicRelay>,
    pending_associations: HashMap<UdpFlowKey, PendingAssociation>,
    association_ready: mpsc::Sender<AssociationReady>,
    proxy_slots: Arc<tokio::sync::Semaphore>,
    sniffs: udp_sniff::UdpSniffs,
    next_expiry: Option<tokio::time::Instant>,
}

impl UdpState {
    fn new(inner: &Inner, association_ready: mpsc::Sender<AssociationReady>) -> Self {
        Self {
            flows: inner.udp_flows.clone(),
            next_id: 0,
            relays: HashMap::new(),
            quic_relays: HashMap::new(),
            pending_associations: HashMap::new(),
            association_ready,
            // Each tracked flow owns at most one association.
            proxy_slots: Arc::new(tokio::sync::Semaphore::new(inner.options.max_udp_flows.max(1))),
            sniffs: udp_sniff::UdpSniffs::default(),
            next_expiry: None,
        }
    }

    fn touch(&mut self, inner: &Inner, key: UdpFlowKey, target: &crate::rules::Target, now: tokio::time::Instant) -> Option<(bool, u64)> {
        let expiry = now + inner.udp_idle();
        let mut live = self.flows.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(flow) = live.get_mut(&key) {
            if flow.deadline > now && flow.original_host == target.host && flow.original_ip == target.ip
                && flow.smart.as_ref().is_none_or(|smart| smart.feedback.flow.is_current())
            {
                flow.deadline = expiry;
                return Some((false, flow.id));
            }
            if flow.deadline <= now {
                flow.end();
            }
        } else if live.len() >= inner.options.max_udp_flows {
            inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(dst = %key.1, "UDP flow limit reached");
            return None;
        }
        self.next_id += 1;
        let id = self.next_id;
        let replaced = live.insert(key, DeviceFlow {
            id, deadline: expiry, original_host: target.host.clone(), original_ip: target.ip, smart: None,
        }).is_some();
        inner.stats.udp_flow_high.fetch_max(live.len(), Ordering::Relaxed);
        drop(live);
        self.next_expiry = Some(self.next_expiry.map_or(expiry, |next| next.min(expiry)));
        if replaced {
            self.discard_transports(inner, key);
        }
        Some((true, id))
    }

    fn discard_transports(&mut self, inner: &Inner, key: UdpFlowKey) {
        self.relays.remove(&key);
        self.quic_relays.remove(&key);
        if let Some(pending) = self.pending_associations.remove(&key) {
            inner.stats.dropped_inbound.fetch_add(pending.datagrams.len() as u64, Ordering::Relaxed);
        }
        let dropped = self.sniffs.discard(key);
        inner.stats.dropped_inbound.fetch_add(dropped as u64, Ordering::Relaxed);
    }

    fn forget(&mut self, inner: &Inner, key: UdpFlowKey) {
        self.discard_transports(inner, key);
        self.flows.lock().unwrap_or_else(|error| error.into_inner()).remove(&key);
    }

    fn reset(&mut self, inner: &Inner) {
        self.relays.clear();
        self.quic_relays.clear();
        self.flows.lock().unwrap_or_else(|error| error.into_inner()).clear();
        let dropped = self.sniffs.retain(|_| false)
            + self.pending_associations.drain().map(|(_, pending)| pending.datagrams.len()).sum::<usize>();
        inner.stats.dropped_inbound.fetch_add(dropped as u64, Ordering::Relaxed);
        self.next_expiry = None;
    }

    fn expire(&mut self, inner: &Inner, now: tokio::time::Instant) {
        if self.next_expiry.is_none_or(|deadline| deadline > now) {
            return;
        }
        let mut live = self.flows.lock().unwrap_or_else(|error| error.into_inner());
        live.retain(|_, flow| {
            if flow.deadline > now { return true }
            flow.end();
            false
        });
        self.next_expiry = live.values().map(|flow| flow.deadline).min();
        // Expired flow slots release their sockets and all sniff read-ahead.
        self.relays.retain(|key, _| live.contains_key(key));
        self.quic_relays.retain(|key, _| live.contains_key(key));
        let mut dropped = self.sniffs.retain(|key| live.contains_key(key));
        self.pending_associations.retain(|key, pending| {
            if live.contains_key(key) {
                return true;
            }
            dropped += pending.datagrams.len();
            false
        });
        inner.stats.dropped_inbound.fetch_add(dropped as u64, Ordering::Relaxed);
    }
}

/// The UDP data plane owns the sockets and associations. The flow index is
/// shared with the statistics sampler.
async fn udp_task(
    inner: Arc<Inner>,
    mut rx: mpsc::Receiver<UdpCommand>,
    mut replies: mpsc::Receiver<UdpReply>,
    reply_tx: mpsc::Sender<UdpReply>,
) {
    let generation = inner.udp_generation.load(Ordering::Acquire);
    let Some(mut session) = inner.session() else {
        return;
    };
    let Some(mut control_updates) = inner.core.upgrade().map(|core| core.controller_updates.subscribe()) else {
        return;
    };
    let mut epoch = UdpEpoch::from_session(generation, &session);
    let (ready_tx, mut ready_rx) = mpsc::channel(inner.options.max_udp_flows.max(1));
    let mut state = UdpState::new(&inner, ready_tx);
    enum Event {
        Command(Option<UdpCommand>),
        Reply(Option<UdpReply>),
        AssociationReady(AssociationReady),
        ConfigChanged,
        Timer,
    }
    loop {
        let deadline = state.next_expiry.into_iter().chain(state.sniffs.next_deadline()).min();
        let event = tokio::select! {
            command = rx.recv() => Event::Command(command),
            reply = replies.recv() => Event::Reply(reply),
            Some(ready) = ready_rx.recv() => Event::AssociationReady(ready),
            _ = control_updates.changed() => Event::ConfigChanged,
            _ = async {
                match deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            } => Event::Timer,
        };
        // The generation also invalidates queued work when the control
        // notification could not enter a full datagram channel.
        let Some(current) = inner.udp_epoch() else { return };
        if !epoch.matches(&current) {
            state.reset(&inner);
            let Some(refreshed) = inner.session() else { return };
            session = refreshed;
            epoch = UdpEpoch::from_session(current.reset, &session);
        }
        match event {
            Event::Command(Some(UdpCommand::Datagram(datagram))) => {
                if datagram.epoch.matches(&epoch) {
                    handle_datagram(&inner, &session, datagram, &mut state, &reply_tx).await;
                } else {
                    inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
                }
            }
            Event::Command(Some(UdpCommand::Close(key, id))) => {
                let current = state.flows.lock().unwrap_or_else(|e| e.into_inner())
                    .get(&key).is_some_and(|flow| flow.id == id);
                if current {
                    state.forget(&inner, key);
                }
            }
            Event::Command(Some(UdpCommand::Reload)) | Event::ConfigChanged => {}
            Event::Reply(Some(reply)) => emit_udp_reply(&inner, &reply.path, &reply.payload),
            Event::AssociationReady(ready) => {
                finish_association(&inner, &session, ready, &mut state, &reply_tx).await;
            }
            Event::Command(None) | Event::Reply(None) => return,
            Event::Timer => {
                let now = tokio::time::Instant::now();
                state.expire(&inner, now);
                for expired in state.sniffs.expired(now) {
                    flush_timed_out(&inner, &session, expired, &mut state, &reply_tx).await;
                }
            },
        }
    }
}

async fn udp_destination(
    session: &SessionContext,
    datagram: &UdpIn,
) -> Result<crate::rules::Target, String> {
    route::destination(
        session,
        datagram.dst.ip(),
        datagram.dst.port(),
        NetworkKind::Udp,
        datagram.src,
        datagram.dscp,
    )
    .await
}

async fn handle_datagram(
    inner: &Arc<Inner>,
    session: &Arc<SessionContext>,
    mut datagram: UdpIn,
    state: &mut UdpState,
    reply_tx: &mpsc::Sender<UdpReply>,
) {
    let key = datagram.key();
    // Mihomo pre-checks mapping without mutating raw metadata before any
    // sniffing, rule evaluation or outbound setup, even for valid QUIC.
    let target = match udp_destination(session, &datagram).await {
        Ok(target) => target,
        Err(reason) => {
            state.forget(inner, key);
            tracing::warn!(dst = %datagram.dst, reason, "tunnel UDP destination mapping failed");
            inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };
    if udp_flow::forward_tftp_transfer(inner, session, &mut datagram, &target, state).await {
        return;
    }
    let now = tokio::time::Instant::now();
    let Some((new_flow, id)) = state.touch(inner, key, &target, now) else { return };
    if let Some(relay) = state.quic_relays.get(&key) {
        if relay.budget.buffer(datagram).is_none_or(|packet| relay.datagrams.try_send(packet).is_err()) {
            inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
        }
        return;
    }
    if let Some(pending) = state.pending_associations.get_mut(&key) {
        if let Some(datagram) = pending.budget.buffer(datagram) {
            pending.datagrams.push(datagram);
        } else {
            inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
        }
        return;
    }
    match state.sniffs.receive(session, &target, datagram, new_flow, now) {
        udp_sniff::Receive::Pending => {}
        udp_sniff::Receive::Plain(datagram) => {
            let relay = state.relays.entry(key).or_insert_with(|| UdpRelay::new(id));
            let mut route = UdpRoute::new(target);
            let selected = if relay.smart.is_some() {
                None
            } else {
                let Some((plan, rule)) = select_udp_plan(inner, session, relay, &mut route.target, datagram.dst).await else {
                    return;
                };
                if crate::smart_udp::association_backup(&plan).is_some() {
                    start_association(inner, session, datagram, route, plan, rule, id, state);
                    return;
                }
                Some((plan.primary, rule))
            };
            forward_routed_udp(inner, session, datagram, route, false, relay, &state.proxy_slots, reply_tx, selected, None).await;
        }
        udp_sniff::Receive::Activate(activation) => {
            start_quic_relay(inner, session, target, activation, state, reply_tx);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn start_association(
    inner: &Arc<Inner>,
    session: &Arc<SessionContext>,
    datagram: UdpIn,
    route: UdpRoute,
    plan: DialPlan,
    rule: RuleMatch,
    id: u64,
    state: &mut UdpState,
) {
    let key = datagram.key();
    let budget = state.sniffs.queue_budget();
    let Ok(slot) = state.proxy_slots.clone().try_acquire_owned() else {
        inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let Some(datagram) = budget.buffer(datagram) else {
        inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let (inner, session, completions) = (inner.clone(), session.clone(), state.association_ready.clone());
    let epoch = datagram.epoch.clone();
    let dst = datagram.dst;
    let worker = tokio::spawn(async move {
        let selected = if inner.udp_epoch_current(&epoch) {
            let outgoing = udp_outgoing(route.target.host.clone(), route.target.ip, dst);
            open_recovering_association(&inner, &session, &plan, &outgoing, slot).await
        } else {
            None
        };
        let _ = completions.send(AssociationReady { key, id, route, rule, selected }).await;
    });
    state.pending_associations.insert(key, PendingAssociation { id, budget, datagrams: vec![datagram], worker });
}

async fn finish_association(
    inner: &Arc<Inner>,
    session: &Arc<SessionContext>,
    ready: AssociationReady,
    state: &mut UdpState,
    reply_tx: &mpsc::Sender<UdpReply>,
) {
    let AssociationReady { key, id, route, rule, selected } = ready;
    if state.pending_associations.get(&key).is_none_or(|pending| pending.id != id) {
        return;
    }
    let mut pending = state.pending_associations.remove(&key).expect("checked pending flow");
    let mut queued = std::mem::take(&mut pending.datagrams).into_iter();
    if let Some((candidate, prepared)) = selected {
        let first = queued.next().expect("first datagram opened the association");
        let relay = state.relays.entry(key).or_insert_with(|| UdpRelay::new(id));
        if forward_routed_udp(
            inner, session, first, route, false, relay, &state.proxy_slots, reply_tx,
            Some((candidate, rule)), Some(prepared),
        ).await {
            for datagram in queued {
                handle_datagram(inner, session, datagram, state, reply_tx).await;
            }
            return;
        }
    }
    inner.stats.dropped_inbound.fetch_add(queued.len() as u64, Ordering::Relaxed);
}

async fn select_udp_plan(
    inner: &Inner,
    session: &SessionContext,
    relay: &mut UdpRelay,
    target: &mut Target,
    dst: SocketAddr,
) -> Option<(DialPlan, RuleMatch)> {
    let cached = relay.owner.as_deref().and_then(crate::process::OwnerObservation::recent);
    let decision = route::decide_udp(session, target, cached).await;
    if cached.is_none() {
        relay.owner = crate::process::OwnerObservation::from_target(target).map(Box::new);
    }
    match decision {
        Ok(pair) => Some(pair),
        Err(failure) => {
            tracing::info!(%dst, reason = %failure.reason, "tunnel UDP refused");
            inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
            None
        }
    }
}

async fn open_recovering_association(
    inner: &Inner,
    session: &SessionContext,
    plan: &DialPlan,
    target: &crate::outbound::Target,
    slot: tokio::sync::OwnedSemaphorePermit,
) -> Option<(DialCandidate, PreparedAssociation)> {
    let backup = crate::smart_udp::association_backup(plan)?;
    match crate::smart_udp::prepare_association(session, plan, backup, target).await {
        Ok((candidate, transport)) => Some((candidate, (transport, slot))),
        Err(error) => {
            inner.note_udp_association_error(&plan.primary.leaf, &error.to_string());
            None
        }
    }
}

async fn flush_timed_out(
    inner: &Arc<Inner>,
    session: &Arc<SessionContext>,
    expired: udp_sniff::TimedOut,
    state: &mut UdpState,
    reply_tx: &mpsc::Sender<UdpReply>,
) {
    let Some(first) = expired.activation.datagrams.first() else { return };
    let destination = udp_destination(session, first).await;
    match destination {
        Ok(target) if expired.original.matches(&target) => {
            start_quic_relay(inner, session, target, expired.activation, state, reply_tx);
        }
        _ => {
            state.forget(inner, first.key());
            inner.stats.dropped_inbound.fetch_add(expired.activation.datagrams.len() as u64, Ordering::Relaxed);
            tracing::debug!(dst = %first.dst, "buffered UDP flow lost its original destination mapping");
        }
    }
}

fn start_quic_relay(
    inner: &Arc<Inner>,
    session: &Arc<SessionContext>,
    target: crate::rules::Target,
    activation: udp_sniff::Activation,
    state: &mut UdpState,
    reply_tx: &mpsc::Sender<UdpReply>,
) {
    let udp_sniff::Activation { budget, slot, datagrams, sniffed, dropped } = activation;
    inner.stats.dropped_inbound.fetch_add(dropped as u64, Ordering::Relaxed);
    let Some(first) = datagrams.first() else { return };
    let key = first.key();
    let Some(id) = state.flows.lock().unwrap_or_else(|e| e.into_inner()).get(&key).map(|flow| flow.id) else { return };
    let inner = inner.clone();
    let session = session.clone();
    let replies = reply_tx.clone();
    let proxy_slots = state.proxy_slots.clone();
    let (sender, mut input) = mpsc::channel(16);
    let worker = tokio::spawn(async move {
        let mut relay = UdpRelay::new(id);
        let mut remaining = datagrams.len();
        let outcome = tokio::time::timeout(session.limits.dial_timeout, async {
            for datagram in datagrams {
                let success = forward_datagram(
                    &inner, &session, datagram, target.clone(), sniffed.as_ref(), &mut relay,
                    &proxy_slots, &replies,
                ).await;
                remaining -= 1;
                if !success {
                    return false;
                }
            }
            true
        }).await;
        drop(slot);
        if !matches!(outcome, Ok(true)) {
            // A failed resolve/dial is one attempt for the batch. Packets
            // that arrived while preparing the same flow share that failure.
            for _ in 0..input.len() {
                if input.try_recv().is_ok() {
                    remaining += 1;
                }
            }
            inner.stats.dropped_inbound.fetch_add(remaining as u64, Ordering::Relaxed);
            if outcome.is_err() {
                tracing::debug!(dst = %key.1, "UDP QUIC flow preparation timed out");
            }
        }
        while let Some(datagram) = input.recv().await {
            let forward = forward_datagram(
                &inner, &session, datagram, target.clone(), sniffed.as_ref(), &mut relay,
                &proxy_slots, &replies,
            );
            if tokio::time::timeout(session.limits.dial_timeout, forward).await.is_err() {
                inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    state.quic_relays.insert(key, QuicRelay { budget, datagrams: sender, worker });
}

#[allow(clippy::too_many_arguments)]
async fn forward_datagram(
    inner: &Arc<Inner>,
    session: &Arc<SessionContext>,
    datagram: UdpIn,
    mut target: crate::rules::Target,
    sniffed: Option<&udp_sniff::SniffedName>,
    relay: &mut UdpRelay,
    proxy_slots: &Arc<tokio::sync::Semaphore>,
    reply_tx: &mpsc::Sender<UdpReply>,
) -> bool {
    if !inner.udp_epoch_current(&datagram.epoch) {
        inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    if datagram.reservation.is_some()
        && !udp_destination(session, &datagram).await.is_ok_and(|current| {
            current.host == target.host && current.ip == target.ip
        })
    {
        inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    target.dscp = datagram.dscp;
    // A device destination is always an IP. Preprocessing clears it when
    // recovering the domain from a Fake-IP, before rule-time DNS can fill it in.
    let fake_ip = target.ip.is_none() && !target.host.is_empty();
    if let Some(sniffed) = sniffed {
        if sniffed.rewrite {
            let (host, ip) = match crate::engine::pre_handle_destination(session, &sniffed.host, None).await {
                Ok(mapped) => mapped,
                Err(reason) => {
                    tracing::warn!(dst = %datagram.dst, reason, "UDP sniffed destination mapping failed");
                    inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
            };
            target.host = host;
            target.ip = ip;
        }
        target.apply_sniffed_host(sniffed.host.clone(), false);
    }
    let mut route = UdpRoute { original_dial_ip: target.ip, target, fake_ip };
    let mut prepared = None;
    let selected = if relay.smart.is_some() {
        None
    } else {
        let Some((plan, rule)) = select_udp_plan(inner, session, relay, &mut route.target, datagram.dst).await else {
            return true; // A later datagram may use another DSCP rule.
        };
        let candidate = if crate::smart_udp::association_backup(&plan).is_some() {
            let Ok(slot) = proxy_slots.clone().try_acquire_owned() else {
                inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(proxy = %plan.primary.leaf, "UDP association limit reached");
                return false;
            };
            let outgoing = udp_outgoing(route.target.host.clone(), route.target.ip, datagram.dst);
            let Some((candidate, association)) = open_recovering_association(inner, session, &plan, &outgoing, slot).await else {
                inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
                return false;
            };
            prepared = Some(association);
            candidate
        } else {
            plan.primary
        };
        Some((candidate, rule))
    };
    forward_routed_udp(
        inner, session, datagram, route, sniffed.is_some_and(|name| name.rewrite),
        relay, proxy_slots, reply_tx, selected, prepared,
    ).await
}

fn udp_outgoing(mut host: String, ip: Option<IpAddr>, dst: SocketAddr) -> crate::outbound::Target {
    if host.is_empty() {
        host = ip.unwrap_or_else(|| dst.ip()).to_string();
    }
    crate::outbound::Target { host, port: dst.port() }
}

#[allow(clippy::too_many_arguments)]
async fn forward_routed_udp(
    inner: &Arc<Inner>,
    session: &Arc<SessionContext>,
    datagram: UdpIn,
    route: UdpRoute,
    rewrite: bool,
    relay: &mut UdpRelay,
    proxy_slots: &Arc<tokio::sync::Semaphore>,
    reply_tx: &mpsc::Sender<UdpReply>,
    selected: Option<(DialCandidate, RuleMatch)>,
    mut prepared: Option<PreparedAssociation>,
) -> bool {
    if !inner.udp_epoch_current(&datagram.epoch) {
        inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    let key = datagram.key();
    let UdpRoute { target, original_dial_ip, fake_ip } = route;
    let (proxy, fixed) = if let Some((candidate, rule)) = selected {
        let proxy = match &candidate.selected {
            crate::groups::Selected::Proxy { proxy, .. } => Some(proxy.clone()),
            _ => None, // decide_udp rejects both REJECT forms.
        };
        if proxy.as_ref().is_some_and(|proxy| matches!(proxy.protocol, crate::proxies::Protocol::Dns)) {
            relay.direct = None;
            relay.proxy = None;
            if datagram.payload.len() > crate::dns::relay::UDP_LIMIT {
                return true;
            }
            let Ok(slot) = inner.dns_slots.clone().try_acquire_owned() else {
                inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
                return true;
            };
            let dns = session.current_dns();
            let replies = udp::ReplySender {
                inner: inner.clone(), flow: key, id: relay.id, smart: None,
                fixed_traffic: None,
                counters: session.counters.clone(),
                epoch: datagram.epoch.clone(), replies: reply_tx.clone(),
            };
            let counters = session.counters.clone();
            inner.spawn(async move {
                let _slot = slot;
                if !replies.inner.udp_epoch_current(&datagram.epoch) {
                    return;
                }
                replies.inner.stats.dns_queries.fetch_add(1, Ordering::Relaxed);
                counters.record_upload(datagram.payload.len() as u64, None);
                match crate::dns::relay::answer(dns.as_deref(), &datagram.payload, true).await {
                    Some(answer) => {
                        replies.send(udp::ReplySource::verified(datagram.dst), &answer);
                    }
                    None => {
                        replies.inner.stats.dns_failures.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
            return true;
        }
        if candidate.smart.is_empty() {
            (proxy, Some(candidate))
        } else {
            if !session.runtime.groups.current_smart_flow(&candidate) {
                inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            let Some(flow) = crate::smart_udp::UdpFlow::new(session.runtime.groups.clone(), candidate, target.port)
                else { return false };
            let mut flows = inner.udp_flows.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = flows.get_mut(&key).filter(|entry| entry.id == relay.id) else { return false };
            let binding = SmartBinding::register(inner, session, key, entry.id, &target, rule, flow,
                crate::smart_udp::TftpRequest::parse(&datagram.payload).is_some());
            relay.direct = None;
            relay.proxy = None;
            relay.smart = Some(binding.feedback.clone());
            entry.smart = Some(binding);
            (proxy, None)
        }
    } else {
        let proxy = relay.smart.as_ref().and_then(|smart| match &smart.flow.candidate().selected {
            crate::groups::Selected::Proxy { proxy, .. } => Some(proxy.clone()),
            _ => None,
        });
        (proxy, None)
    };
    if !inner.udp_epoch_current(&datagram.epoch) {
        inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    let has_fake_host = fake_ip || rewrite;
    let fake_host = has_fake_host.then_some(target.host.as_str());
    // As with a tracked connection, replies use the route that opened the
    // association. Packet-time rule checks may reuse its socket.
    let chain_traffic = || fixed.as_ref().map(|candidate| {
        session.connections.udp_chain_traffic(&session.runtime.traffic_profile, candidate)
    });
    let reply_sender = |smart: Option<Feedback>, fixed_traffic| udp::ReplySender {
        inner: inner.clone(), flow: key, id: relay.id, smart,
        fixed_traffic,
        counters: session.counters.clone(),
        epoch: datagram.epoch.clone(), replies: reply_tx.clone(),
    };
    match proxy {
        proxy if proxy.as_ref().is_none_or(|proxy| matches!(proxy.protocol, crate::proxies::Protocol::Direct)) => {
            relay.proxy = None;
            if relay.direct.as_ref().is_some_and(|active| {
                active.proxy != proxy || active.fake_host.as_deref() != fake_host || active.reader.is_finished()
            }) {
                relay.direct = None;
            }
            if relay.direct.is_none() {
                // Metadata that already names a real IP is authoritative.
                // A hostname resolved by a rule may still use DIRECT DNS.
                let (host, ip) = if let Some(ip) = original_dial_ip {
                    ("", Some(ip))
                } else {
                    (&target.host[..], target.ip)
                };
                let address = match crate::engine::direct_udp_destination(
                    session, host, ip, datagram.dst.port(), proxy.as_deref(),
                ).await {
                    Ok(address) => address,
                    Err(error) => {
                        tracing::warn!(dst = %datagram.dst, %error, "UDP DIRECT resolution failed");
                        inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
                        return false;
                    }
                };
                if !inner.udp_epoch_current(&datagram.epoch) {
                    inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                match session.runtime.groups.egress.scope(
                    crate::outbound::bind_direct_udp(address, proxy.as_deref())
                ).await {
                    Ok(socket) => {
                        if !relay.smart.as_ref().is_some_and(Feedback::tftp) {
                            if let Err(error) = socket.connect(address).await {
                                if udp::remote_io_failure(&error) && inner.udp_epoch_current(&datagram.epoch) {
                                    if let Some(smart) = &relay.smart { smart.flow.failed(); }
                                }
                                tracing::warn!(dst = %datagram.dst, %error, "UDP DIRECT connect failed");
                                inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
                                return false;
                            }
                        }
                        if !inner.udp_epoch_current(&datagram.epoch) {
                            inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
                            return false;
                        }
                        let socket = Arc::new(socket);
                        let traffic = chain_traffic();
                        let reader = tokio::spawn(direct_reader(
                            socket.clone(), address, reply_sender(relay.smart.clone(), traffic.clone()),
                        ));
                        relay.direct = Some(DirectUdpAssociation {
                            proxy,
                            fake_host: fake_host.map(Arc::from),
                            socket,
                            peer: address,
                            reader,
                            traffic,
                        });
                    }
                    Err(error) => {
                        tracing::warn!(%error, "UDP DIRECT bind failed");
                        inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
                        return false;
                    }
                }
            }
            let direct = relay.direct.as_ref().expect("bound above");
            let sent = if relay.smart.as_ref().is_some_and(Feedback::tftp) {
                direct.socket.send_to(&datagram.payload, direct.peer).await
            } else {
                direct.socket.send(&datagram.payload).await
            };
            if let Err(error) = sent {
                if udp::remote_io_failure(&error) && inner.udp_epoch_current(&datagram.epoch) {
                    if let Some(smart) = &relay.smart { smart.flow.failed(); }
                }
                tracing::debug!(dst = %datagram.dst, %error, "UDP DIRECT send failed");
                inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            let bytes = datagram.payload.len() as u64;
            let route = relay.smart.as_ref().map(|smart| smart.upload.as_ref())
                .or_else(|| direct.traffic.as_ref().map(|traffic| &traffic.upload));
            session.counters.record_upload(bytes, route);
            if inner.udp_epoch_current(&datagram.epoch) {
                if let Some(smart) = &relay.smart { smart.sent(&datagram.payload); }
            }
        }
        Some(proxy) => {
            relay.direct = None;
            if relay.proxy.as_ref().is_some_and(|active| {
                active.proxy != proxy
                    || active.fake_host.as_deref() != fake_host
                    || active.commands.is_closed()
            }) {
                relay.proxy = None;
            }
            let outgoing = udp_outgoing(target.host, target.ip, datagram.dst);
            // One eighth of the tunnel datagram queue per association: the
            // mobile default keeps 32, desktop absorbs a burst instead of
            // dropping while the association task is inside a send.
            let burst = (inner.options.datagram_queue / 8).max(32);
            let queue = if datagram.reservation.is_some() { udp_sniff::MAX_FLOW_DATAGRAMS.max(burst) } else { burst };
            let mut command = AssocCommand::Send {
                target: outgoing,
                payload: datagram.payload,
                reservation: datagram.reservation,
            };
            // The old worker can close after the is_closed check above.
            // Preserve this datagram if the channel rejected it without sending.
            for _ in 0..2 {
                if relay.proxy.is_none() {
                    let (prepared_association, slot) = if let Some((association, slot)) = prepared.take() {
                        (Some(association), slot)
                    } else {
                        let Ok(slot) = proxy_slots.clone().try_acquire_owned() else {
                            inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
                            tracing::debug!(proxy = %proxy.name, "UDP association limit reached");
                            return false;
                        };
                        (None, slot)
                    };
                    let (sender, receiver) = mpsc::channel::<AssocCommand>(queue);
                    let AssocCommand::Send { target, .. } = &command;
                    let fake_host = has_fake_host.then(|| Arc::<str>::from(target.host.as_str()));
                    let run = udp::association_task(
                        session.clone(), proxy.clone(), reply_sender(relay.smart.clone(), chain_traffic()),
                        fake_host.clone(), receiver, prepared_association,
                    );
                    let worker = tokio::spawn(async move {
                        let _slot = slot;
                        run.await;
                    });
                    relay.proxy = Some(ProxyUdpAssociation {
                        proxy: proxy.clone(),
                        fake_host,
                        commands: sender,
                        worker,
                    });
                }
                let active = relay.proxy.as_ref().expect("associated above");
                match active.commands.try_send(command) {
                    Ok(()) => return true,
                    Err(mpsc::error::TrySendError::Closed(unsent)) => {
                        relay.proxy = None;
                        command = unsent;
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => break,
                }
            }
            inner.stats.dropped_inbound.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        None => unreachable!("the direct branch handles the built-in route"),
    }
    true
}

fn emit_udp_reply(inner: &Inner, path: &udp::ReplyPath, payload: &[u8]) {
    let (src, _) = path.flow;
    let Some(from) = path.received(inner, payload) else {
        tracing::debug!(from = %path.source.address, src = %src, "UDP reply for a retired device flow dropped");
        return;
    };
    match ipstack::build_udp_packet(
        from.ip(),
        src.ip(),
        from.port(),
        src.port(),
        payload,
        HOP_LIMIT,
    ) {
        Ok(packet) => {
            inner.emit(packet);
            inner.stats.udp_replies.fetch_add(1, Ordering::Relaxed);
        }
        Err(error) => {
            tracing::debug!(error = %error, "UDP reply could not be built");
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod tuning_tests {
    use super::*;

    #[test]
    fn parse_tunnel_mtu_respects_bounds() {
        assert_eq!(parse_tunnel_mtu("576"), Some(576));
        assert_eq!(parse_tunnel_mtu("1500"), Some(1500));
        assert_eq!(parse_tunnel_mtu(" 9000 "), Some(9000));
        assert_eq!(parse_tunnel_mtu("0"), None);
        assert_eq!(parse_tunnel_mtu("575"), None);
        assert_eq!(parse_tunnel_mtu("9001"), None);
        assert_eq!(parse_tunnel_mtu("auto"), None);
        assert_eq!(parse_tunnel_mtu(""), None);
    }

    #[test]
    fn parse_dns_hijack_supports_clash_forms_and_deduplicates() {
        assert_eq!(parse_dns_hijack_entry("any:53"), Some(SocketAddr::from(([0, 0, 0, 0], 53))));
        assert_eq!(parse_dns_hijack_entry("udp://any:53"), Some(SocketAddr::from(([0, 0, 0, 0], 53))));
        assert_eq!(parse_dns_hijack_entry("TCP://198.18.0.1:53"), Some(SocketAddr::from(([198, 18, 0, 1], 53))));
        assert_eq!(parse_dns_hijack_entry("[::]:53"), Some("[::]:53".parse().unwrap()));
        assert_eq!(parse_dns_hijack_entry("http://198.18.0.1:53"), None);
        assert_eq!(parse_dns_hijack_entry("198.18.0.1:0"), None);
        assert_eq!(parse_dns_hijack_entry("not-an-addr"), None);
        // Multi-byte UTF-8 inputs must never panic on ASCII prefix slicing.
        for bad in ["默认:53", "a🌊", "ab中", "udp://默认:53", "any:🌊", "*:🌊"] {
            assert_eq!(parse_dns_hijack_entry(bad), None, "input {bad:?}");
        }

        let parsed = parse_dns_hijack_entries(&["any:53", "tcp://any:53", "8.8.8.8:53", "bad"]).unwrap();
        assert_eq!(
            parsed,
            vec![
                SocketAddr::from(([0, 0, 0, 0], 53)),
                SocketAddr::from(([8, 8, 8, 8], 53)),
            ]
        );
        assert_eq!(parse_dns_hijack_entries::<&str>(&[]), Some(Vec::new()));
        assert_eq!(parse_dns_hijack_entries(&["bad", "also-bad"]), None);
    }

    #[test]
    fn parse_dns_hijack_env_handles_csv_json_and_disable_tokens() {
        assert_eq!(parse_dns_hijack_env(""), None);
        assert_eq!(parse_dns_hijack_env("   "), None);
        assert_eq!(parse_dns_hijack_env("none"), Some(Vec::new()));
        assert_eq!(parse_dns_hijack_env("OFF"), Some(Vec::new()));
        assert_eq!(parse_dns_hijack_env("[]"), Some(Vec::new()));
        assert_eq!(
            parse_dns_hijack_env("198.18.0.1:53, tcp://198.18.0.1:53; [::]:53"),
            Some(vec![
                SocketAddr::from(([198, 18, 0, 1], 53)),
                "[::]:53".parse().unwrap(),
            ])
        );
        assert_eq!(
            parse_dns_hijack_env(r#"["udp://8.8.8.8:53","1.1.1.1:53"]"#),
            Some(vec![
                SocketAddr::from(([8, 8, 8, 8], 53)),
                SocketAddr::from(([1, 1, 1, 1], 53)),
            ])
        );
        assert_eq!(parse_dns_hijack_env("invalid-only"), None);
    }

    #[test]
    fn apply_config_and_env_preserves_defaults_and_applies_precedence() {
        let mut defaults = TunnelOptions::default();
        defaults.apply_config_and_env(None, None, None);
        assert_eq!(defaults.mtu, DEFAULT_MTU);
        assert_eq!(defaults.dns_hijack, vec![SocketAddr::from(([0, 0, 0, 0], 53))]);

        // YAML config overrides defaults (including both standard YAML and compact JSON).
        let yaml = "tun:\n  enable: true\n  mtu: 1420\n  dns-hijack:\n    - 198.18.0.1:53\n    - tcp://198.18.0.1:53\n";
        let mut from_yaml = TunnelOptions::default();
        from_yaml.apply_config_and_env(Some(yaml), None, None);
        assert_eq!(from_yaml.mtu, 1420);
        assert_eq!(from_yaml.dns_hijack, vec![SocketAddr::from(([198, 18, 0, 1], 53))]);
        assert!(from_yaml.should_hijack_dns(SocketAddr::from(([198, 18, 0, 1], 53))));
        assert!(!from_yaml.should_hijack_dns(SocketAddr::from(([8, 8, 8, 8], 53))));

        let compact = format!(
            "{}{}\n",
            crate::config::PACKET_CONFIG_JSON,
            r#"{"tun":{"enable":false,"mtu":4096,"dns-hijack":[]},"rules":["MATCH,DIRECT"]}"#
        );
        let mut from_compact = TunnelOptions::default();
        from_compact.apply_config_and_env(Some(&compact), None, None);
        assert_eq!(from_compact.mtu, 4096);
        assert!(from_compact.dns_hijack.is_empty());
        assert!(!from_compact.should_hijack_dns(SocketAddr::from(([8, 8, 8, 8], 53))));

        // Valid env overrides config; invalid env leaves config intact.
        let mut env_override = TunnelOptions::default();
        env_override.apply_config_and_env(Some(yaml), Some("1280"), Some("8.8.8.8:53"));
        assert_eq!(env_override.mtu, 1280);
        assert_eq!(env_override.dns_hijack, vec![SocketAddr::from(([8, 8, 8, 8], 53))]);

        let mut bad_env = TunnelOptions::default();
        bad_env.apply_config_and_env(Some(yaml), Some("99999"), Some("not-valid"));
        assert_eq!(bad_env.mtu, 1420);
        assert_eq!(bad_env.dns_hijack, vec![SocketAddr::from(([198, 18, 0, 1], 53))]);
    }

    #[test]
    fn tunnel_update_tuning_updates_runtime_mtu_and_dns_hijack() {
        let dir = std::env::temp_dir().join(format!("billow-tunnel-tuning-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let yaml = "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n";
        let tunnel = Tunnel::start(yaml, dir.clone(), TunnelOptions::default(), None).unwrap();
        assert_eq!(tunnel.current_mtu(), DEFAULT_MTU);
        assert!(tunnel.inner.should_hijack_dns(SocketAddr::from(([8, 8, 8, 8], 53))));

        tunnel.update_tuning(1400, vec![SocketAddr::from(([198, 18, 0, 1], 53))]);
        assert_eq!(tunnel.current_mtu(), 1400);
        assert_eq!(tunnel.current_dns_hijack(), vec![SocketAddr::from(([198, 18, 0, 1], 53))]);
        assert!(tunnel.inner.should_hijack_dns(SocketAddr::from(([198, 18, 0, 1], 53))));
        assert!(!tunnel.inner.should_hijack_dns(SocketAddr::from(([8, 8, 8, 8], 53))));

        // Out-of-range MTU is ignored while dns_hijack still updates.
        tunnel.update_tuning(100, Vec::new());
        assert_eq!(tunnel.current_mtu(), 1400);
        assert!(tunnel.current_dns_hijack().is_empty());

        tunnel.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn streaming_and_compact_tun_override_extraction_handles_large_configs() {
        use std::fmt::Write as _;

        // Large legacy YAML with anchors/aliases and 2,000 proxies before `tun:`.
        let mut large_yaml = String::from("base: &node {type: direct}\nproxies:\n");
        for i in 0..2_000usize {
            let _ = writeln!(large_yaml, "  - {{name: 'node-{i}', <<: *node}}");
        }
        large_yaml.push_str(
            "tun:\n  enable: true\n  mtu: '1380'\n  dns-hijack:\n    - udp://198.18.0.2:53\n    - tcp://198.18.0.2:53\n    - '[::]:53'\nrules:\n  - MATCH,DIRECT\n",
        );
        let (mtu, dns_hijack) = parse_tun_overrides_from_yaml(&large_yaml);
        assert_eq!(mtu, Some(1380));
        assert_eq!(
            dns_hijack,
            Some(vec![
                SocketAddr::from(([198, 18, 0, 2], 53)),
                "[::]:53".parse().unwrap(),
            ])
        );

        // Flow-style YAML and explicit empty dns-hijack list.
        let flow = "{proxies: [{name: p, type: direct}], tun: {mtu: 9000, dns-hijack: []}, rules: ['MATCH,DIRECT']}\n";
        assert_eq!(parse_tun_overrides_from_yaml(flow), (Some(9000), Some(Vec::new())));

        // Non-mapping `tun` values (null / bool) are ignored safely.
        assert_eq!(parse_tun_overrides_from_yaml("tun: false\nrules: []\n"), (None, None));
        assert_eq!(parse_tun_overrides_from_yaml("tun: null\nrules: []\n"), (None, None));

        // Large compact `#billow-json` document skips non-tun keys without full DOM.
        let mut compact = format!("{}{{\"proxies\":[", crate::config::PACKET_CONFIG_JSON);
        for i in 0..1_000usize {
            if i > 0 {
                compact.push(',');
            }
            let _ = write!(compact, r#"{{"name":"n{i}","type":"direct"}}"#);
        }
        compact.push_str(
            r#"],"tun":{"enable":true,"mtu":1450,"dns-hijack":["198.18.0.1:53","any:53"]},"rules":["MATCH,DIRECT"]}"#,
        );
        let (mtu, dns_hijack) = parse_tun_overrides_from_yaml(&compact);
        assert_eq!(mtu, Some(1450));
        assert_eq!(
            dns_hijack,
            Some(vec![
                SocketAddr::from(([198, 18, 0, 1], 53)),
                SocketAddr::from(([0, 0, 0, 0], 53)),
            ])
        );

        // Compact JSON with non-object `tun: false` does not fail.
        let compact_off = format!("{}{{\"tun\":false,\"rules\":[]}}\n", crate::config::PACKET_CONFIG_JSON);
        assert_eq!(parse_tun_overrides_from_yaml(&compact_off), (None, None));
    }
}
