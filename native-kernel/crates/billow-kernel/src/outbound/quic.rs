//! QUIC transport shared by the T10 families (`hysteria`, `hysteria2`, `tuic`,
//! `shadowquic`).
//!
//! `quinn` 0.11 is the QUIC implementation. It is configured from the same
//! `ClientTls` roots and `TlsSettings` as the TCP/TLS outbounds, but a QUIC
//! handshake always uses TLS 1.3 and a non-empty ALPN list. Each carrier owns
//! its endpoint (UDP socket) and the outbound decides which sessions share it.
//!
//! A bidirectional QUIC stream is exposed as the kernel's normal
//! `AsyncRead + AsyncWrite` stream. The wrapper keeps the `Connection` and
//! `Endpoint` alive for as long as the stream is used.

use std::collections::HashMap;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use sha2::Sha256;
use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{
    AsyncUdpSocket, ClientConfig, Connection, Endpoint, RecvStream, SendStream, TransportConfig,
    UdpPoller, VarInt,
};
use rand::{seq::SliceRandom, RngCore};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::tls::{self, ClientTls};
use super::quic_pool::CarrierPath;
use super::DialError;
use crate::proxies::{DialerOptions, Proxy, TlsSettings};
use crate::smart_udp::{QuicHandshake, DIALER_FEEDBACK};

mod brutal_pacing;

use brutal_pacing::BrutalPacedSocket;
pub(super) use brutal_pacing::BrutalSendRate;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SocketOptions {
    pub(crate) disable_gso: bool,
    pub(crate) disable_ecn: bool,
}

impl Default for SocketOptions {
    fn default() -> Self {
        Self {
            disable_gso: false,
            disable_ecn: true,
        }
    }
}

impl SocketOptions {
    fn current() -> Self {
        super::experimental().quic_socket
    }

    fn apply(self, socket: Arc<dyn AsyncUdpSocket>) -> Arc<dyn AsyncUdpSocket> {
        if self.disable_ecn || (self.disable_gso && socket.max_transmit_segments() > 1) {
            Arc::new(ConfiguredSocket {
                socket,
                options: self,
            })
        } else {
            socket
        }
    }
}

// Quinn uses the socket's segment limit before building datagram batches.
// Filtering ECN here changes only the packet metadata.
#[derive(Debug)]
struct ConfiguredSocket {
    socket: Arc<dyn AsyncUdpSocket>,
    options: SocketOptions,
}

impl AsyncUdpSocket for ConfiguredSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.socket.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if self.options.disable_ecn && transmit.ecn.is_some() {
            let transmit = Transmit {
                ecn: None,
                ..transmit.clone()
            };
            self.socket.try_send(&transmit)
        } else {
            self.socket.try_send(transmit)
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = std::task::ready!(self.socket.poll_recv(cx, bufs, meta))?;
        if self.options.disable_ecn {
            for packet in &mut meta[..count] {
                packet.ecn = None;
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        if self.options.disable_gso {
            1
        } else {
            self.socket.max_transmit_segments()
        }
    }

    fn max_receive_segments(&self) -> usize {
        self.socket.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }
}

/// Socket and trust inputs that must agree before a carrier can be reused.
#[derive(Clone)]
pub(super) struct DialRoute {
    dialer: DialerOptions,
    ipv6: bool,
    socket_options: SocketOptions,
    dialer_ip4p_convert: bool,
    hops: Vec<u64>,
    roots: Arc<rustls::RootCertStore>,
}

impl DialRoute {
    pub(super) fn current(hops: &[&Proxy], tls: &ClientTls) -> Self {
        use super::{PROXY_DNS, current_dialer, dial_ipv6, merge_egress_defaults};

        let dialer = hops
            .last()
            .map(|hop| hop.dialer.clone())
            .or_else(current_dialer)
            .unwrap_or_default();
        let dialer = merge_egress_defaults(&dialer, IpAddr::from([0; 4]));
        let ipv6 = PROXY_DNS
            .try_with(|dns| dial_ipv6(Some(dns)))
            .unwrap_or_else(|_| dial_ipv6(None));
        let experimental = super::experimental();
        Self {
            dialer,
            ipv6,
            socket_options: experimental.quic_socket,
            dialer_ip4p_convert: experimental.dialer_ip4p_convert,
            hops: hops.iter().map(|proxy| proxy.instance_id()).collect(),
            roots: Arc::clone(tls.trust_store()),
        }
    }

    pub(super) fn matches(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.roots, &other.roots)
            && self.dialer == other.dialer
            && self.ipv6 == other.ipv6
            && self.socket_options == other.socket_options
            && self.dialer_ip4p_convert == other.dialer_ip4p_convert
            && self.hops == other.hops
    }
}

/// A bidirectional QUIC stream plus the handles that keep its connection and
/// UDP endpoint alive while the stream is in use.
pub struct QuicStream {
    send: SendStream,
    recv: RecvStream,
    connection: Connection,
    endpoint: Endpoint,
    /// Streams that must stay open while this session is used (HTTP/3 control
    /// and QPACK streams for Hysteria2).
    hold: Vec<SendStream>,
}

impl QuicStream {
    pub fn new(
        send: SendStream,
        recv: RecvStream,
        connection: Connection,
        endpoint: Endpoint,
    ) -> QuicStream {
        QuicStream::with_hold(send, recv, connection, endpoint, Vec::new())
    }

    pub fn with_hold(
        send: SendStream,
        recv: RecvStream,
        connection: Connection,
        endpoint: Endpoint,
        hold: Vec<SendStream>,
    ) -> QuicStream {
        QuicStream {
            send,
            recv,
            connection,
            endpoint,
            hold,
        }
    }

    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Split into the send/receive halves while keeping the connection alive in
    /// both halves (used by UDP associations).
    pub fn into_halves(
        self,
    ) -> (
        SendStream,
        RecvStream,
        Connection,
        Endpoint,
        Vec<SendStream>,
    ) {
        (
            self.send,
            self.recv,
            self.connection,
            self.endpoint,
            self.hold,
        )
    }
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map(|result| result.map_err(|e| io::Error::other(e.to_string())))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        // quinn flushes on every write; there is no separate flush state.
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        // `finish` sends the QUIC FIN; the connection stays alive for the
        // peer's response and the wrapper's other direction.
        std::pin::Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// QUIC congestion controller selected by a family's `congestion-controller`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CongestionController {
    /// Keep quinn's default (CUBIC).
    #[default]
    Default,
    Cubic,
    NewReno,
    Bbr,
}

/// Knobs a family sets on the QUIC handshake. The pinned clients differ in
/// keep-alive, idle timeout and datagram buffers; only values that change the
/// handshake/transport behaviour are carried here.
#[derive(Debug, Clone)]
pub struct QuicOptions {
    /// Endpoints resolved by the system dialer use the configured IP4P policy.
    pub(crate) convert_ip4p: bool,
    /// ALPN protocols; a QUIC handshake requires at least one.
    pub alpn: Vec<String>,
    /// QUIC idle timeout; `None` keeps quinn's default (30 s).
    pub max_idle_timeout: Option<Duration>,
    /// Keep-alive interval; `None` disables keep-alive.
    pub keep_alive: Option<Duration>,
    /// Advertise and buffer QUIC datagrams (TUIC native UDP, hysteria UDP).
    pub datagrams: bool,
    /// `disable-sni`: send no SNI and accept any certificate (TUIC).
    pub disable_sni: bool,
    /// Per-stream receive window (local flow control, not a wire format).
    pub stream_receive_window: u32,
    /// Per-connection receive window (local flow control).
    pub connection_receive_window: u32,
    /// Send window (local flow control).
    pub send_window: u32,
    /// Inbound stream limits; `None` keeps quinn's defaults.
    pub max_concurrent_uni_streams: Option<u64>,
    pub max_concurrent_bidi_streams: Option<u64>,
    /// DPLPMTUD on/off (`disable-mtu-discovery: true` turns it off).
    pub mtu_discovery: bool,
    /// QUIC datagram buffers when `datagrams` is set.
    pub datagram_receive_buffer: Option<usize>,
    pub datagram_send_buffer: Option<usize>,
    /// Congestion controller. Hysteria2 starts with BBR and can negotiate Brutal.
    pub congestion_controller: CongestionController,
    /// Initial congestion window in bytes.
    pub initial_congestion_window: Option<u64>,
    /// Per-carrier rate selected after authentication or an optional upgrade.
    pub(super) brutal_send_rate: Option<Arc<BrutalSendRate>>,
    pub(super) carrier_path: Option<Arc<CarrierPath>>,
    /// ShadowQUIC switches to BBR when the peer selects auto.
    pub(super) negotiated_bbr_window: Option<u64>,
    /// Hysteria2 `bbr-profile`: `conservative`/`standard`/`aggressive`.
    /// quinn's BBR has no profile selector, so the profile is mapped to the
    /// initial window (a documented approximation, not wire-visible) and takes
    /// precedence over `initial_congestion_window` (`cwnd`).
    pub bbr_profile: Option<BbrProfile>,
    /// Hysteria2 `udp-mtu`: the Hysteria UDP session payload MTU. quinn has no
    /// Hysteria UDP session, so it is applied to the QUIC initial path MTU as
    /// `udp-mtu + 3` (the pinned default 1197 comes from 1200 - 3).
    pub udp_mtu: Option<u16>,
    /// Hysteria2 `obfs`: Salamander's BLAKE2b-256 salt/XOR, and Gecko's
    /// long-header fragmentation on top, applied at the UDP socket boundary.
    pub obfs: Option<Obfs>,
    /// Hysteria2 `ports`/`hop-interval`: destination-port hopping.
    pub hop: Option<HopConfig>,
}

impl QuicOptions {
    pub fn new(alpn: Vec<String>) -> QuicOptions {
        QuicOptions {
            convert_ip4p: true,
            alpn,
            max_idle_timeout: Some(Duration::from_secs(30)),
            keep_alive: None,
            datagrams: false,
            disable_sni: false,
            stream_receive_window: 512 * 1024,
            connection_receive_window: 2 * 1024 * 1024,
            send_window: 2 * 1024 * 1024,
            max_concurrent_uni_streams: None,
            max_concurrent_bidi_streams: None,
            mtu_discovery: true,
            datagram_receive_buffer: None,
            datagram_send_buffer: None,
            congestion_controller: CongestionController::Default,
            initial_congestion_window: None,
            brutal_send_rate: None,
            carrier_path: None,
            negotiated_bbr_window: None,
            bbr_profile: None,
            udp_mtu: None,
            obfs: None,
            hop: None,
        }
    }
}

/// The pinned `bbr-profile` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BbrProfile {
    Conservative,
    Standard,
    Aggressive,
}

impl BbrProfile {
    /// Parse the pinned values. Empty is the pinned default and is not a
    /// profile (the caller keeps the default BBR).
    pub fn parse(value: &str) -> Option<BbrProfile> {
        match value {
            "conservative" => Some(BbrProfile::Conservative),
            "standard" => Some(BbrProfile::Standard),
            "aggressive" => Some(BbrProfile::Aggressive),
            _ => None,
        }
    }

    /// The profile's approximation as the BBR initial window in packets. The
    /// pinned sender keeps the initial window at `cwnd` (default 32) and
    /// changes the startup/drain gains instead; quinn exposes only the window,
    /// so the profile is written here and takes precedence over `cwnd`.
    pub fn initial_window_packets(self) -> u64 {
        match self {
            BbrProfile::Conservative => 24,
            BbrProfile::Standard => 32,
            BbrProfile::Aggressive => 40,
        }
    }

    pub fn initial_window(self) -> u64 {
        self.initial_window_packets() * 1200
    }
}

/// The congestion window a BBR transport starts with. A `bbr-profile` maps to
/// its packet count (documented approximation); otherwise the hysteria2 `cwnd`
/// value passes through.
pub fn bbr_initial_window(options: &QuicOptions) -> Option<u64> {
    options
        .bbr_profile
        .map(BbrProfile::initial_window)
        .or(options.initial_congestion_window)
}

/// Hysteria2 Salamander obfuscation (`sing-quic/hysteria2/salamander.go`):
/// `salt[8] || packet XOR BLAKE2b-256(password || salt)`.
#[derive(Clone)]
pub struct Salamander {
    pub password: Vec<u8>,
}

impl std::fmt::Debug for Salamander {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Salamander").finish_non_exhaustive()
    }
}

/// Hysteria v1 XPlus obfuscation (`transport/hysteria/obfs/xplus.go`):
/// `salt[16] || payload XOR SHA-256(key || salt)`, with the 32-byte digest
/// repeated across the payload.
#[derive(Clone)]
pub struct XPlus {
    pub key: Vec<u8>,
}

impl std::fmt::Debug for XPlus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XPlus").finish_non_exhaustive()
    }
}

/// Hysteria v1 `protocol: wechat` (`transport/hysteria/conns/wechat`): a
/// 13-byte Wenxin-style header per datagram, then the XPlus (or identity)
/// payload.
#[derive(Clone)]
pub struct WeChat {
    /// `obfs` key; `None` is the pinned dummy (identity) obfuscator.
    pub key: Option<Vec<u8>>,
}

impl std::fmt::Debug for WeChat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WeChat").finish_non_exhaustive()
    }
}

/// The Hysteria2 packet obfuscators. Gecko is Salamander plus fragmentation of
/// every long-header packet (pinned `NewGeckoConn` wraps `NewSalamanderConn`).
#[derive(Clone)]
pub enum Obfs {
    Salamander(Salamander),
    Gecko(Gecko),
    XPlus(XPlus),
    WeChat(WeChat),
}

impl std::fmt::Debug for Obfs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Obfs::Salamander(salamander) => f.debug_tuple("Salamander").field(salamander).finish(),
            Obfs::Gecko(gecko) => f.debug_tuple("Gecko").field(gecko).finish(),
            Obfs::XPlus(xplus) => f.debug_tuple("XPlus").field(xplus).finish(),
            Obfs::WeChat(wechat) => f.debug_tuple("WeChat").field(wechat).finish(),
        }
    }
}

const GECKO_FRAGMENT_FLAG: u8 = 0x80;
const GECKO_HEADER_LEN: usize = 5;
const GECKO_MIN_CHUNKS: usize = 2;
const GECKO_MAX_CHUNKS: usize = 8;
const GECKO_DEFAULT_MIN_PACKET_SIZE: usize = 512;
const GECKO_DEFAULT_MAX_PACKET_SIZE: usize = 1200;
const GECKO_REASSEMBLY_TTL: Duration = Duration::from_secs(8);
const GECKO_MAX_REASSEMBLY: usize = 4096;
const GECKO_MAX_PER_SOURCE: usize = 8;
const SALAMANDER_SALT_LEN: usize = 8;

/// Hysteria2 Gecko obfuscation (`sing-quic/hysteria2/gecko.go`): Salamander on
/// every datagram, and every packet whose first byte is a QUIC long header is
/// split into 2..8 padded chunks:
///
/// ```text
/// 0x80 | message id | (chunk index << 4 | total chunks) | pad length (u16) | pad | chunk
/// ```
///
/// The whole frame is then Salamander-obfuscated, so each fragment carries its
/// own 8-byte salt. Replies are reassembled with the pinned TTL, per-source and
/// global caps.
#[derive(Clone)]
pub struct Gecko {
    password: Vec<u8>,
    min_packet_size: usize,
    max_packet_size: usize,
    state: Arc<Mutex<GeckoState>>,
}

impl std::fmt::Debug for Gecko {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gecko")
            .field("min_packet_size", &self.min_packet_size)
            .field("max_packet_size", &self.max_packet_size)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct GeckoState {
    msg_id: u32,
    reassembly: HashMap<(SocketAddr, u8), GeckoEntry>,
    per_source: HashMap<SocketAddr, usize>,
    last_sweep: Option<Instant>,
}

struct GeckoEntry {
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    total: u8,
    deadline: Instant,
}

impl Gecko {
    /// `min`/`max` are the pinned packet sizes; zero selects the pinned
    /// defaults. The caller validates the range when the block is parsed.
    pub fn new(password: Vec<u8>, min_packet_size: usize, max_packet_size: usize) -> Gecko {
        Gecko {
            password,
            min_packet_size: if min_packet_size == 0 {
                GECKO_DEFAULT_MIN_PACKET_SIZE
            } else {
                min_packet_size
            },
            max_packet_size: if max_packet_size == 0 {
                GECKO_DEFAULT_MAX_PACKET_SIZE
            } else {
                max_packet_size
            },
            state: Arc::new(Mutex::new(GeckoState::default())),
        }
    }

    fn random_pad_len(&self, chunk_len: usize) -> usize {
        let base = SALAMANDER_SALT_LEN + GECKO_HEADER_LEN + chunk_len;
        let low = self.min_packet_size.max(base);
        if low > self.max_packet_size {
            return 0;
        }
        low - base + (rand::random::<u32>() as usize) % (self.max_packet_size - low + 1)
    }

    /// One on-wire datagram per QUIC segment. A short-header packet is only
    /// Salamander-obfuscated; a long-header packet is fragmented first.
    fn frames(&self, packet: &[u8]) -> Vec<Vec<u8>> {
        if packet.is_empty() {
            return Vec::new();
        }
        if packet[0] & GECKO_FRAGMENT_FLAG == 0 {
            return vec![salamander_frame(&self.password, packet)];
        }
        let chunks = GECKO_MIN_CHUNKS
            + (rand::random::<u32>() as usize) % (GECKO_MAX_CHUNKS - GECKO_MIN_CHUNKS + 1);
        let chunk_size = packet.len() / chunks;
        if chunk_size == 0 {
            return vec![salamander_frame(&self.password, packet)];
        }
        let msg_id = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let id = state.msg_id.wrapping_add(1);
            state.msg_id = id;
            (id & 0xff) as u8
        };
        let mut frames = Vec::with_capacity(chunks);
        for index in 0..chunks {
            let start = index * chunk_size;
            let end = if index < chunks - 1 {
                start + chunk_size
            } else {
                packet.len()
            };
            let chunk = &packet[start..end];
            let pad_len = self.random_pad_len(chunk.len());
            let mut frame = Vec::with_capacity(GECKO_HEADER_LEN + pad_len + chunk.len());
            frame.push(GECKO_FRAGMENT_FLAG);
            frame.push(msg_id);
            frame.push(((index as u8) << 4) | (chunks as u8 & 0x0f));
            frame.extend_from_slice(&(pad_len as u16).to_be_bytes());
            if pad_len > 0 {
                let mut pad = vec![0u8; pad_len];
                rand::thread_rng().fill_bytes(&mut pad);
                frame.extend_from_slice(&pad);
            }
            frame.extend_from_slice(chunk);
            frames.push(salamander_frame(&self.password, &frame));
        }
        frames
    }

    /// Feed one de-Salamandered datagram. `Some(message)` once the last chunk
    /// of a message is present; `None` when it was buffered.
    fn accept(&self, from: SocketAddr, body: &[u8]) -> Option<Vec<u8>> {
        if body.len() < GECKO_HEADER_LEN {
            return None;
        }
        if body[0] & GECKO_FRAGMENT_FLAG == 0 {
            return Some(body.to_vec());
        }
        let msg_id = body[1];
        let chunk_index = body[2] >> 4;
        let total = body[2] & 0x0f;
        let pad_len = usize::from(u16::from_be_bytes([body[3], body[4]]));
        if !(GECKO_MIN_CHUNKS as u8..=GECKO_MAX_CHUNKS as u8).contains(&total)
            || chunk_index >= total
        {
            return None;
        }
        let payload_start = GECKO_HEADER_LEN + pad_len;
        if payload_start > body.len() {
            return None;
        }
        let payload = &body[payload_start..];

        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state
            .last_sweep
            .map(|last| now.duration_since(last) >= GECKO_REASSEMBLY_TTL / 2)
            .unwrap_or(true)
        {
            sweep_expired(&mut state, now);
        }
        let key = (from, msg_id);
        if !state.reassembly.contains_key(&key) {
            if state.per_source.get(&from).copied().unwrap_or(0) >= GECKO_MAX_PER_SOURCE {
                return None;
            }
            if state.reassembly.len() >= GECKO_MAX_REASSEMBLY {
                evict_oldest(&mut state);
            }
            state.reassembly.insert(
                key,
                GeckoEntry {
                    chunks: vec![None; usize::from(total)],
                    received: 0,
                    total,
                    deadline: now + GECKO_REASSEMBLY_TTL,
                },
            );
            *state.per_source.entry(from).or_insert(0) += 1;
        }
        let entry = state.reassembly.get_mut(&key)?;
        if entry.total != total {
            return None;
        }
        let slot = entry.chunks.get_mut(usize::from(chunk_index))?;
        if slot.is_some() {
            return None;
        }
        *slot = Some(payload.to_vec());
        entry.received += 1;
        if entry.received < usize::from(entry.total) {
            return None;
        }
        let entry = state.reassembly.remove(&key)?;
        drop_entry_source(&mut state, from);
        let mut out = Vec::new();
        for chunk in entry.chunks {
            out.extend_from_slice(&chunk?);
        }
        Some(out)
    }
}

fn sweep_expired(state: &mut GeckoState, now: Instant) {
    let expired: Vec<(SocketAddr, u8)> = state
        .reassembly
        .iter()
        .filter(|(_, entry)| now > entry.deadline)
        .map(|(key, _)| *key)
        .collect();
    for key in expired {
        if state.reassembly.remove(&key).is_some() {
            drop_entry_source(state, key.0);
        }
    }
    state.last_sweep = Some(now);
}

fn evict_oldest(state: &mut GeckoState) {
    let oldest = state
        .reassembly
        .iter()
        .min_by_key(|(_, entry)| entry.deadline)
        .map(|(key, _)| *key);
    if let Some(key) = oldest {
        if state.reassembly.remove(&key).is_some() {
            drop_entry_source(state, key.0);
        }
    }
}

fn drop_entry_source(state: &mut GeckoState, from: SocketAddr) {
    if let Some(count) = state.per_source.get_mut(&from) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            state.per_source.remove(&from);
        }
    }
}

/// `salt[8] || packet XOR BLAKE2b-256(password || salt)`.
fn salamander_frame(password: &[u8], plain: &[u8]) -> Vec<u8> {
    let mut salt = [0u8; SALAMANDER_SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(password);
    hasher.update(salt);
    let key = hasher.finalize();
    let mut out = Vec::with_capacity(SALAMANDER_SALT_LEN + plain.len());
    out.extend_from_slice(&salt);
    for (index, byte) in plain.iter().enumerate() {
        out.push(byte ^ key[index % key.len()]);
    }
    out
}

/// Strip one Salamander salt in place; returns the plain length.
fn salamander_unframe(password: &[u8], buffer: &mut [u8]) -> usize {
    if buffer.len() <= SALAMANDER_SALT_LEN {
        return 0;
    }
    let salt: [u8; SALAMANDER_SALT_LEN] = buffer[..SALAMANDER_SALT_LEN]
        .try_into()
        .expect("salt slice");
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(password);
    hasher.update(salt);
    let key = hasher.finalize();
    let len = buffer.len() - SALAMANDER_SALT_LEN;
    for index in 0..len {
        buffer[index] = buffer[SALAMANDER_SALT_LEN + index] ^ key[index % key.len()];
    }
    len
}

const XPLUS_SALT_LEN: usize = 16;
const WECHAT_HEADER_LEN: usize = 13;
const WECHAT_HEADER: [u8; WECHAT_HEADER_LEN] = [
    0xa1, 0x08, 0, 0, 0, 0, 0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30,
];

/// `XPlusObfuscator.Obfuscate`: a fresh 16-byte salt followed by the payload
/// XORed with `SHA-256(key || salt)`.
fn append_xplus_frame(out: &mut Vec<u8>, key: &[u8], salt: &[u8; XPLUS_SALT_LEN], plain: &[u8]) {
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(salt);
    let digest = hasher.finalize();
    out.extend_from_slice(salt);
    for (index, byte) in plain.iter().enumerate() {
        out.push(byte ^ digest[index % digest.len()]);
    }
}

/// In-place `XPlusObfuscator.Deobfuscate`; returns the plaintext length
/// (0 for a frame too short to carry the salt, which the pinned client drops).
fn xplus_unframe(key: &[u8], buffer: &mut [u8]) -> usize {
    if buffer.len() <= XPLUS_SALT_LEN {
        return 0;
    }
    let salt: [u8; XPLUS_SALT_LEN] = buffer[..XPLUS_SALT_LEN]
        .try_into()
        .expect("salt slice");
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(salt);
    let digest = hasher.finalize();
    let len = buffer.len() - XPLUS_SALT_LEN;
    for index in 0..len {
        buffer[index] = buffer[XPLUS_SALT_LEN + index] ^ digest[index % digest.len()];
    }
    len
}

/// In-place WeChat header strip plus the optional XPlus deobfuscation.
fn wechat_unframe(key: Option<&[u8]>, buffer: &mut [u8]) -> usize {
    if buffer.len() <= WECHAT_HEADER_LEN {
        return 0;
    }
    let payload_len = match key {
        Some(key) => xplus_unframe(key, &mut buffer[WECHAT_HEADER_LEN..]),
        None => buffer.len() - WECHAT_HEADER_LEN,
    };
    if payload_len == 0 {
        return 0;
    }
    buffer.copy_within(WECHAT_HEADER_LEN..WECHAT_HEADER_LEN + payload_len, 0);
    payload_len
}

/// Hysteria port policy. V1 replaces the UDP socket on each tick. V2 keeps
/// the socket and updates only its destination port.
#[derive(Clone, Debug)]
pub struct HopConfig {
    ports: Arc<[u16]>,
    interval: Duration,
    interval_max: Duration,
    replace_socket: bool,
}

impl HopConfig {
    pub(super) fn new(
        ports: &[u16],
        interval: Duration,
        interval_max: Duration,
        replace_socket: bool,
    ) -> Self {
        let mut ports = ports.to_vec();
        ports.sort_unstable();
        ports.dedup();
        Self {
            ports: ports.into(),
            interval,
            interval_max,
            replace_socket,
        }
    }

    fn choose_port(&self) -> u16 {
        *self.ports.choose(&mut rand::thread_rng()).expect("nonempty port pool")
    }

    fn changes_port(&self, first_port: u16) -> bool {
        !self.replace_socket && (self.ports.len() > 1 || !self.ports.contains(&first_port))
    }

    fn next_interval(&self) -> Duration {
        if self.interval_max <= self.interval {
            return self.interval;
        }
        let spread = (self.interval_max - self.interval).as_millis() as u64;
        let extra = if spread == 0 {
            0
        } else {
            rand::random::<u64>() % (spread + 1)
        };
        self.interval + Duration::from_millis(extra)
    }
}

#[derive(Debug)]
struct HopState {
    ports: Arc<[u16]>,
    first_port: u16,
    port: Arc<AtomicU16>,
    timer: Option<tokio::task::JoinHandle<()>>,
}

impl HopState {
    fn new(policy: &HopConfig, first_port: u16) -> Self {
        let port = Arc::new(AtomicU16::new(first_port));
        let timer = policy.changes_port(first_port).then(|| {
            let policy = policy.clone();
            let port = port.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(policy.next_interval()).await;
                    port.store(policy.choose_port(), Ordering::Relaxed);
                }
            })
        });
        Self {
            ports: policy.ports.clone(),
            first_port,
            port,
            timer,
        }
    }
}

impl Drop for HopState {
    fn drop(&mut self) {
        if let Some(timer) = &self.timer {
            timer.abort();
        }
    }
}

/// A UDP socket wrapper that applies the Hysteria2 obfuscator and port hop
/// before/after the runtime socket. The layer is transparent to quinn's
/// connection state: hopping only rewrites the destination port, and replies
/// are reported from the configured base address.
struct LayeredSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    observed: Option<ObservedRelay>,
    carrier_path: Option<Arc<CarrierPath>>,
    base: SocketAddr,
    obfs: Option<Obfs>,
    hop: Option<HopState>,
    /// Wenxin-style sequence number for `protocol: wechat`.
    wechat_sn: AtomicU32,
}

struct ObservedRelay {
    socket: Arc<RelayedSocket>,
    handshake: Weak<QuicHandshake>,
}

impl std::fmt::Debug for LayeredSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LayeredSocket")
            .field("base", &self.base)
            .field("obfs", &self.obfs.is_some())
            .field("hop", &self.hop.is_some())
            .finish()
    }
}

impl LayeredSocket {
    fn queue_initial(&self, packet: &[u8]) -> bool {
        self.observed.as_ref()
            .and_then(|relay| relay.handshake.upgrade())
            .is_some_and(|handshake| handshake.queue_initial(packet))
    }

    fn send_frame(&self, transmit: &Transmit, initial: bool) -> io::Result<()> {
        if initial {
            if let Some(relay) = &self.observed {
                return relay.socket.enqueue(transmit, true);
            }
        }
        self.inner.try_send(transmit)
    }

    fn observe_receive(&self, packet: &[u8]) {
        // A packet from the expected source is enough to veto a silence
        // observation. Quinn remains responsible for authenticating it.
        if let Some(path) = &self.carrier_path {
            if packet.len() > 16 {
                path.clear();
            }
        }
        if let Some(handshake) = self.observed.as_ref().and_then(|relay| relay.handshake.upgrade()) {
            handshake.received(packet);
        }
    }

    fn accepts(&self, from: SocketAddr) -> bool {
        self.hop.as_ref().is_none_or(|hop| {
            from.ip() == self.base.ip()
                && (from.port() == hop.first_port || hop.ports.binary_search(&from.port()).is_ok())
        })
    }

    fn destination(&self, original: SocketAddr) -> SocketAddr {
        match &self.hop {
            Some(hop) => SocketAddr::new(original.ip(), hop.port.load(Ordering::Relaxed)),
            None => original,
        }
    }

    /// One datagram (or each GRO segment) gets an independent salt. XPlus and
    /// WeChat follow the Hysteria v1 framing; Gecko is handled separately
    /// because it fragments one datagram into several frames.
    fn obfuscate(&self, contents: &[u8], segment_size: Option<usize>) -> (Vec<u8>, Option<usize>) {
        let stride = segment_size.unwrap_or(contents.len());
        if stride == 0 {
            return (Vec::new(), segment_size);
        }
        match &self.obfs {
            Some(Obfs::Salamander(salamander)) => {
                let segments = contents.len().div_ceil(stride);
                let mut out = Vec::with_capacity(contents.len() + segments * 8);
                let mut offset = 0;
                while offset < contents.len() {
                    let end = (offset + stride).min(contents.len());
                    let mut salt = [0u8; 8];
                    rand::thread_rng().fill_bytes(&mut salt);
                    let mut hasher = Blake2b::<U32>::new();
                    hasher.update(&salamander.password);
                    hasher.update(&salt);
                    let key = hasher.finalize();
                    out.extend_from_slice(&salt);
                    for (index, byte) in contents[offset..end].iter().enumerate() {
                        out.push(byte ^ key[index % key.len()]);
                    }
                    offset = end;
                }
                (out, segment_size.map(|size| size + 8))
            }
            Some(Obfs::XPlus(xplus)) => {
                let segments = contents.len().div_ceil(stride);
                let mut out = Vec::with_capacity(contents.len() + segments * XPLUS_SALT_LEN);
                let mut offset = 0;
                while offset < contents.len() {
                    let end = (offset + stride).min(contents.len());
                    let mut salt = [0u8; XPLUS_SALT_LEN];
                    rand::thread_rng().fill_bytes(&mut salt);
                    append_xplus_frame(&mut out, &xplus.key, &salt, &contents[offset..end]);
                    offset = end;
                }
                (out, segment_size.map(|size| size + XPLUS_SALT_LEN))
            }
            Some(Obfs::WeChat(wechat)) => {
                let overhead = WECHAT_HEADER_LEN + usize::from(wechat.key.is_some()) * XPLUS_SALT_LEN;
                let segments = contents.len().div_ceil(stride);
                let mut out = Vec::with_capacity(contents.len() + segments * overhead);
                let mut offset = 0;
                while offset < contents.len() {
                    let end = (offset + stride).min(contents.len());
                    let mut header = WECHAT_HEADER;
                    let sn = self.wechat_sn.fetch_add(1, Ordering::Relaxed);
                    header[2..6].copy_from_slice(&sn.to_be_bytes());
                    out.extend_from_slice(&header);
                    match &wechat.key {
                        Some(key) => {
                            let mut salt = [0u8; XPLUS_SALT_LEN];
                            rand::thread_rng().fill_bytes(&mut salt);
                            append_xplus_frame(&mut out, key, &salt, &contents[offset..end]);
                        }
                        None => out.extend_from_slice(&contents[offset..end]),
                    }
                    offset = end;
                }
                (out, segment_size.map(|size| size + overhead))
            }
            _ => (contents.to_vec(), segment_size),
        }
    }

    /// Remove the framing per GRO segment in place and compact the buffer.
    fn deobfuscate(&self, buffer: &mut [u8], meta: &mut RecvMeta) {
        let framed = match &self.obfs {
            Some(Obfs::Salamander(_)) => SALAMANDER_SALT_LEN,
            Some(Obfs::XPlus(_)) => XPLUS_SALT_LEN,
            Some(Obfs::WeChat(wechat)) => {
                WECHAT_HEADER_LEN + usize::from(wechat.key.is_some()) * XPLUS_SALT_LEN
            }
            _ => return,
        };
        let stride = if meta.stride == 0 {
            meta.len
        } else {
            meta.stride
        };
        if stride == 0 {
            return;
        }
        let mut read = 0usize;
        let mut write = 0usize;
        while read < meta.len {
            let end = (read + stride).min(meta.len);
            let plain_len = match &self.obfs {
                Some(Obfs::Salamander(salamander)) => {
                    salamander_unframe(&salamander.password, &mut buffer[read..end])
                }
                Some(Obfs::XPlus(xplus)) => {
                    xplus_unframe(&xplus.key, &mut buffer[read..end])
                }
                Some(Obfs::WeChat(wechat)) => {
                    wechat_unframe(wechat.key.as_deref(), &mut buffer[read..end])
                }
                _ => end - read,
            };
            if plain_len > 0 && write != read {
                buffer.copy_within(read..read + plain_len, write);
            }
            write += plain_len;
            read = end;
        }
        meta.len = write;
        meta.stride = stride.saturating_sub(framed).max(1);
    }

    /// Gecko reads may consume several fragments before one message is
    /// complete. The inner poll is invoked with a single buffer (see
    /// `max_receive_segments`), so a reassembled message never needs to
    /// straddle quinn's receive array.
    fn poll_recv_gecko(
        &self,
        gecko: &Gecko,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            let read = {
                let mut single_bufs = [io::IoSliceMut::new(&mut bufs[0])];
                let mut single_meta = [RecvMeta::default()];
                match self.inner.poll_recv(cx, &mut single_bufs, &mut single_meta) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(0)) => continue,
                    Poll::Ready(Ok(_)) => {
                        meta[0] = single_meta[0];
                        meta[0].len
                    }
                }
            };
            let from = meta[0].addr;
            if !self.accepts(from) {
                continue;
            }
            let plain_len = {
                let buffer = &mut bufs[0][..read];
                salamander_unframe(&gecko.password, buffer)
            };
            let message = {
                let buffer = &bufs[0][..plain_len];
                gecko.accept(from, buffer)
            };
            let Some(message) = message else {
                continue;
            };
            if message.len() > bufs[0].len() {
                // A reassembled message too large for quinn's buffer is
                // dropped, exactly like a truncated inner read.
                continue;
            }
            bufs[0][..message.len()].copy_from_slice(&message);
            meta[0].len = message.len();
            meta[0].stride = message.len();
            self.observe_receive(&message);
            if self.hop.is_some() {
                meta[0].addr = self.base;
            }
            return Poll::Ready(Ok(1));
        }
    }
}

impl AsyncUdpSocket for LayeredSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let destination = self.destination(transmit.destination);
        if let Some(Obfs::Gecko(gecko)) = &self.obfs {
            let stride = transmit.segment_size.unwrap_or(transmit.contents.len());
            if stride == 0 {
                return Ok(());
            }
            for segment in transmit.contents.chunks(stride) {
                let initial = self.queue_initial(segment);
                let mut frames = gecko.frames(segment).into_iter().peekable();
                while let Some(frame) = frames.next() {
                    let transmit = Transmit {
                        destination,
                        ecn: transmit.ecn,
                        contents: &frame,
                        segment_size: None,
                        src_ip: transmit.src_ip,
                    };
                    // The final queued frame confirms all fragments of the
                    // Initial have passed through the relay in wire order.
                    self.send_frame(&transmit, initial && frames.peek().is_none())?;
                }
            }
            return Ok(());
        }
        if self.obfs.is_none() {
            let transmit = Transmit {
                destination,
                ..*transmit
            };
            return self.send_frame(&transmit, self.queue_initial(transmit.contents));
        }
        let initial = self.queue_initial(transmit.contents);
        let (contents, segment_size) = self.obfuscate(transmit.contents, transmit.segment_size);
        let transmit = Transmit {
            destination,
            ecn: transmit.ecn,
            contents: &contents,
            segment_size,
            src_ip: transmit.src_ip,
        };
        self.send_frame(&transmit, initial)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if let Some(Obfs::Gecko(gecko)) = &self.obfs {
            return self.poll_recv_gecko(gecko, cx, bufs, meta);
        }
        match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(count)) => {
                for index in 0..count.min(bufs.len()).min(meta.len()) {
                    if !self.accepts(meta[index].addr) {
                        // Quinn skips zero-length metadata slots, so other
                        // datagrams in this receive batch stay in place.
                        meta[index].len = 0;
                        continue;
                    }
                    let buffer = &mut bufs[index];
                    let buffer = &mut buffer[..meta[index].len];
                    self.deobfuscate(buffer, &mut meta[index]);
                    self.observe_receive(&buffer[..meta[index].len]);
                    if self.hop.is_some() {
                        meta[index].addr = self.base;
                    }
                }
                Poll::Ready(Ok(count))
            }
            other => other,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        if matches!(self.obfs, Some(Obfs::Gecko(_))) {
            1
        } else {
            self.inner.max_receive_segments()
        }
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// Bridge Quinn's poll-based socket to a UDP association without opening a
/// local route to the peer. The queue bounds the work held by the endpoint.
#[derive(Debug)]
struct RelayedSocket {
    peer: SocketAddr,
    changing_port: bool,
    outgoing: tokio::sync::mpsc::Sender<(u16, Vec<u8>, bool)>,
    incoming: Mutex<tokio::sync::mpsc::Receiver<io::Result<(SocketAddr, Vec<u8>)>>>,
    task: tokio::task::JoinHandle<()>,
}

impl RelayedSocket {
    fn new(
        peer: SocketAddr,
        mut association: super::udp::PacketTransport,
        timeout: Duration,
        changing_port: bool,
        handshake: Option<Weak<QuicHandshake>>,
        carrier_path: Option<Arc<CarrierPath>>,
    ) -> Self {
        let (outgoing, mut tx) = tokio::sync::mpsc::channel::<(u16, Vec<u8>, bool)>(32);
        let (rx, incoming) = tokio::sync::mpsc::channel(32);
        let task = tokio::spawn(async move {
            let mut buffer = vec![0u8; super::udp::MAX_DATAGRAM];
            let error = loop {
                tokio::select! {
                    data = tx.recv() => {
                        let Some((port, data, initial)) = data else { return };
                        let send = async {
                            if changing_port {
                                association.send_to_port(port, &data).await
                            } else {
                                association.send(&data).await
                            }
                        };
                        match tokio::time::timeout(timeout, send).await {
                            Ok(Ok(())) => {
                                if let Some(path) = &carrier_path {
                                    path.sent();
                                }
                                if initial {
                                    if let Some(handshake) = handshake.as_ref().and_then(Weak::upgrade) {
                                        handshake.confirm_initial_sent();
                                    }
                                }
                            }
                            Ok(Err(error)) => break error,
                            Err(error) => break io::Error::new(io::ErrorKind::TimedOut, error),
                        }
                    }
                    result = async {
                        if changing_port {
                            association.recv_from_peer(&mut buffer, peer.ip()).await
                        } else {
                            association.recv(&mut buffer).await.map(|read| (read, peer))
                        }
                    } => match result {
                        Ok((read, from)) => {
                            if let Ok(slot) = rx.try_reserve() {
                                slot.send(Ok((from, buffer[..read].to_vec())));
                            }
                        }
                        Err(error) => break error,
                    },
                }
            };
            if let Some(handshake) = handshake.as_ref().and_then(Weak::upgrade) {
                handshake.finish();
            }
            if let Some(path) = &carrier_path {
                path.clear();
            }
            drop(tx);
            let _ = rx.send(Err(error)).await;
        });
        Self {
            peer,
            changing_port,
            outgoing,
            incoming: Mutex::new(incoming),
            task,
        }
    }
    fn enqueue(&self, transmit: &Transmit, initial: bool) -> io::Result<()> {
        if transmit.destination.ip() != self.peer.ip()
            || (!self.changing_port && transmit.destination.port() != self.peer.port())
            || transmit.segment_size.is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid relayed QUIC destination or segmentation",
            ));
        }
        self.outgoing
            .try_reserve()
            .map_err(|error| match error {
                tokio::sync::mpsc::error::TrySendError::Full(()) => io::ErrorKind::WouldBlock,
                tokio::sync::mpsc::error::TrySendError::Closed(()) => io::ErrorKind::BrokenPipe,
            })?
            .send((transmit.destination.port(), transmit.contents.to_vec(), initial));
        Ok(())
    }
}

impl Drop for RelayedSocket {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl AsyncUdpSocket for RelayedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(RelayedPoller {
            sender: self.outgoing.clone(),
            waiting: Mutex::new(None),
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.enqueue(transmit, false)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut incoming = self.incoming.lock().expect("QUIC relay receive queue");
        loop {
            let Some(result) = std::task::ready!(incoming.poll_recv(cx)) else {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            };
            let (from, data) = result?;
            if data.len() > bufs[0].len() {
                continue;
            }
            bufs[0][..data.len()].copy_from_slice(&data);
            meta[0] = RecvMeta {
                addr: from,
                len: data.len(),
                stride: data.len(),
                ecn: None,
                dst_ip: None,
            };
            return Poll::Ready(Ok(1));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        let ip = if self.peer.is_ipv4() {
            IpAddr::from([0; 4])
        } else {
            IpAddr::from([0u16; 8])
        };
        Ok(SocketAddr::new(ip, 0))
    }
}

type WaitWritable = Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send>>;

struct RelayedPoller {
    sender: tokio::sync::mpsc::Sender<(u16, Vec<u8>, bool)>,
    waiting: Mutex<Option<WaitWritable>>,
}

impl std::fmt::Debug for RelayedPoller {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RelayedPoller")
            .finish_non_exhaustive()
    }
}

impl UdpPoller for RelayedPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let waiting = this.waiting.get_mut().expect("QUIC relay readiness");
        if waiting.is_none() {
            match this.sender.try_reserve() {
                Ok(_) => return Poll::Ready(Ok(())),
                Err(tokio::sync::mpsc::error::TrySendError::Closed(())) => {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                Err(tokio::sync::mpsc::error::TrySendError::Full(())) => {}
            }
        }
        let future = waiting.get_or_insert_with(|| {
            let sender = this.sender.clone();
            Box::pin(async move {
                sender
                    .reserve()
                    .await
                    .map(drop)
                    .map_err(|_| io::ErrorKind::BrokenPipe.into())
            })
        });
        let result = future.as_mut().poll(cx);
        if result.is_ready() {
            *waiting = None;
        }
        result
    }
}

/// The Brutal congestion window shared by Hysteria and ShadowQUIC.
/// The ACK-rate adjustment and window (`bps * smoothed_rtt * 2 / ack_rate`)
/// follow `sing-quic/hysteria2/congestion/brutal.go`. The initial window
/// before an RTT sample is 10 KiB. Send pacing runs at the UDP socket.
#[derive(Debug, Clone)]
struct Brutal {
    max_datagram_size: u64,
    smoothed_rtt: Option<Duration>,
    ack_rate: f64,
    slots: [(i64, u64, u64); 5],
    epoch: std::time::Instant,
}

impl Brutal {
    fn new(mtu: u16, epoch: std::time::Instant) -> Brutal {
        Brutal {
            max_datagram_size: u64::from(mtu.max(1200)),
            smoothed_rtt: None,
            ack_rate: 1.0,
            slots: [(0, 0, 0); 5],
            epoch,
        }
    }

    fn record(&mut self, now: std::time::Instant, acked: u64, lost: u64) {
        let second = now.saturating_duration_since(self.epoch).as_secs() as i64;
        let slot = (second % 5) as usize;
        if self.slots[slot].0 == second {
            self.slots[slot].1 += acked;
            self.slots[slot].2 += lost;
        } else {
            self.slots[slot] = (second, acked, lost);
        }
        let min = second - 4;
        let (mut ack, mut loss) = (0u64, 0u64);
        for (timestamp, ack_count, loss_count) in self.slots {
            if timestamp >= min {
                ack += ack_count;
                loss += loss_count;
            }
        }
        if ack + loss >= 50 {
            let rate = ack as f64 / (ack + loss) as f64;
            self.ack_rate = rate.max(0.8);
        } else {
            self.ack_rate = 1.0;
        }
    }

    fn window_at_rate(&self, bps: f64) -> u64 {
        match self.smoothed_rtt {
            Some(rtt) if !rtt.is_zero() => {
                let window = bps * rtt.as_secs_f64() * 2.0 / self.ack_rate;
                // Quinn reserves a full datagram and blocks at the window
                // boundary, even with no bytes in flight.
                (window as u64).max(2 * self.max_datagram_size)
            }
            _ => 10240,
        }
    }
}

struct NegotiatedCongestionConfig {
    rate: Arc<BrutalSendRate>,
    fallback: Arc<dyn ControllerFactory + Send + Sync>,
    bbr: Option<Arc<quinn::congestion::BbrConfig>>,
}

impl ControllerFactory for NegotiatedCongestionConfig {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(NegotiatedCongestion {
            rate: Arc::clone(&self.rate),
            fallback: Arc::clone(&self.fallback).build(now, mtu),
            bbr: self.bbr.as_ref().map(|factory| Arc::clone(factory).build(now, mtu)),
            brutal: Brutal::new(mtu, now),
        })
    }
}

/// Quinn installs its controller at connect time. Keep the initial controller during
/// authentication and use the published Brutal rate once it is negotiated.
/// Cloned path controllers keep the same carrier's decision during migration.
struct NegotiatedCongestion {
    rate: Arc<BrutalSendRate>,
    fallback: Box<dyn Controller>,
    bbr: Option<Box<dyn Controller>>,
    brutal: Brutal,
}

impl NegotiatedCongestion {
    fn adaptive(&self) -> &dyn Controller {
        if self.rate.selects_bbr() {
            if let Some(bbr) = &self.bbr {
                return bbr.as_ref();
            }
        }
        self.fallback.as_ref()
    }

    fn adaptive_mut(&mut self) -> &mut dyn Controller {
        if self.rate.selects_bbr() {
            if let Some(bbr) = &mut self.bbr {
                return bbr.as_mut();
            }
        }
        self.fallback.as_mut()
    }

    fn update_pacing(&self, previous_ack_rate: f64) {
        if self.brutal.ack_rate != previous_ack_rate {
            self.rate.account_for_loss(self.brutal.ack_rate);
        }
    }
}

impl Controller for NegotiatedCongestion {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        if self.rate.negotiated() == 0 {
            self.adaptive_mut().on_sent(now, bytes, last_packet_number);
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        if self.rate.negotiated() == 0 {
            self.brutal.smoothed_rtt = Some(rtt.get());
            self.adaptive_mut().on_ack(now, sent, bytes, app_limited, rtt);
        } else {
            let previous_ack_rate = self.brutal.ack_rate;
            self.brutal.smoothed_rtt = Some(rtt.get());
            self.brutal.record(now, 1, 0);
            self.update_pacing(previous_ack_rate);
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        if self.rate.negotiated() == 0 {
            self.adaptive_mut().on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        persistent: bool,
        lost_bytes: u64,
    ) {
        if self.rate.negotiated() == 0 {
            self.adaptive_mut().on_congestion_event(now, sent, persistent, lost_bytes);
        } else {
            let previous_ack_rate = self.brutal.ack_rate;
            self.brutal.record(now, 0, u64::from(lost_bytes > 0));
            self.update_pacing(previous_ack_rate);
        }
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        self.fallback.on_mtu_update(mtu);
        if let Some(bbr) = &mut self.bbr {
            bbr.on_mtu_update(mtu);
        }
        self.brutal.max_datagram_size = u64::from(mtu.max(1200));
    }

    fn window(&self) -> u64 {
        match self.rate.negotiated() {
            0 => self.adaptive().window(),
            rate => self.brutal.window_at_rate(rate as f64),
        }
    }

    fn initial_window(&self) -> u64 {
        match self.rate.negotiated() {
            0 => self.adaptive().initial_window(),
            rate => self.brutal.window_at_rate(rate as f64),
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        match self.rate.negotiated() {
            0 => self.adaptive().metrics(),
            rate => {
                let mut metrics = ControllerMetrics::default();
                metrics.congestion_window = self.brutal.window_at_rate(rate as f64);
                metrics
            }
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            rate: Arc::clone(&self.rate),
            fallback: self.fallback.clone_box(),
            bbr: self.bbr.as_ref().map(|controller| controller.clone_box()),
            brutal: self.brutal.clone(),
        })
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

/// Establish one QUIC connection to `server:port`.
///
/// `address` is the host actually dialled (`tuic`'s `ip` option overrides the
/// configured server while the certificate name stays `server`/`sni`).
pub async fn connect(
    server: &str,
    address: &str,
    port: u16,
    settings: &TlsSettings,
    tls: &ClientTls,
    options: &QuicOptions,
    timeout: Duration,
) -> Result<(Connection, Endpoint), DialError> {
    connect_via(server, address, port, settings, tls, options, timeout, &[]).await
}

pub(crate) async fn connect_via(
    server: &str,
    address: &str,
    port: u16,
    settings: &TlsSettings,
    tls: &ClientTls,
    options: &QuicOptions,
    timeout: Duration,
    hops: &[&crate::proxies::Proxy],
) -> Result<(Connection, Endpoint), DialError> {
    let crypto = client_crypto(server, settings, tls, options).await?;
    connect_crypto_via(server, address, port, settings, options, timeout, crypto, tls, hops).await
}

async fn client_crypto(
    server: &str,
    settings: &TlsSettings,
    tls: &ClientTls,
    options: &QuicOptions,
) -> Result<Arc<dyn quinn::crypto::ClientConfig>, DialError> {
    if options.alpn.is_empty() {
        return Err(DialError::Handshake {
            protocol: "quic",
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "a QUIC handshake needs at least one ALPN protocol",
            ),
        });
    }
    let rustls_config = tls::quic_client_config_for(server, settings, tls, &options.alpn, !options.disable_sni)
        .await
        .map_err(|source| DialError::Handshake {
            protocol: "quic tls",
            source,
        })?;
    let quic_crypto =
        QuicClientConfig::try_from(rustls_config).map_err(|e| DialError::Handshake {
            protocol: "quic tls",
            source: io::Error::new(io::ErrorKind::InvalidInput, e.to_string()),
        })?;
    Ok(Arc::new(quic_crypto))
}

async fn connect_crypto_via(
    server: &str,
    address: &str,
    port: u16,
    settings: &TlsSettings,
    options: &QuicOptions,
    timeout: Duration,
    crypto: Arc<dyn quinn::crypto::ClientConfig>,
    tls: &ClientTls,
    hops: &[&Proxy],
) -> Result<(Connection, Endpoint), DialError> {
    let Some(last) = hops.last() else {
        return connect_with_crypto(server, address, port, settings, options, timeout, crypto)
            .await;
    };
    let resolved = super::with_dialer(last.dialer.clone(), super::resolve(address, port)).await?;
    let (target, wire_port) = quic_dial_addresses(resolved, options);
    let mut wire_peer = target;
    wire_peer.set_port(wire_port);
    let changing_port = options.hop.as_ref().is_some_and(|hop| hop.changes_port(wire_port));
    // The observation belongs to the handshake, even when the resulting
    // socket lives considerably longer inside an authenticated carrier.
    let handshake = if hops.len() == 1 {
        DIALER_FEEDBACK
            .try_with(|feedback| feedback.matches(last).then(|| feedback.quic_handshake()))
            .ok()
            .flatten()
    } else {
        None
    };
    let socket = relayed_socket(
        wire_peer,
        hops,
        timeout,
        tls,
        changing_port,
        handshake.clone(),
        options.carrier_path.clone(),
    )
    .await?;
    let observed = handshake.map(|handshake| ObservedRelay { socket: socket.clone(), handshake });
    Box::pin(connect_with_async_socket(
        socket, target, server, settings, options, timeout, crypto, wire_peer.port(), observed,
    ))
    .await
}

async fn relayed_socket(
    peer: SocketAddr,
    hops: &[&Proxy],
    timeout: Duration,
    tls: &ClientTls,
    changing_port: bool,
    handshake: Option<Weak<QuicHandshake>>,
    carrier_path: Option<Arc<CarrierPath>>,
) -> Result<Arc<RelayedSocket>, DialError> {
    let association =
        super::udp::PacketTransport::connect_resolved(vec![peer], hops, timeout, tls).await?;
    if changing_port && !association.can_change_destination() {
        return Err(DialError::Chain(format!(
            "Hysteria2 port hopping needs a relay that can change UDP destinations ({} is bound to one destination)",
            hops[0].name,
        )));
    }
    Ok(Arc::new(RelayedSocket::new(peer, association, timeout, changing_port, handshake, carrier_path)))
}

/// Establish one QUIC connection with a caller-built TLS client configuration
/// (the MASQUE WARP path needs the generated client certificate and the
/// endpoint-key pin, which the shared `TlsSettings` surface cannot express).
pub async fn connect_with_tls_config(
    server: &str,
    address: &str,
    port: u16,
    options: &QuicOptions,
    client_config: Arc<rustls::ClientConfig>,
    timeout: Duration,
) -> Result<(Connection, Endpoint), DialError> {
    if options.alpn.is_empty() {
        return Err(DialError::Handshake {
            protocol: "quic",
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "a QUIC handshake needs at least one ALPN protocol",
            ),
        });
    }
    let quic_crypto =
        QuicClientConfig::try_from(client_config).map_err(|e| DialError::Handshake {
            protocol: "quic tls",
            source: io::Error::new(io::ErrorKind::InvalidInput, e.to_string()),
        })?;
    let settings = TlsSettings {
        sni: None,
        skip_cert_verify: false,
        alpn: Vec::new(),
        ..Default::default()
    };
    connect_with_crypto(
        server,
        address,
        port,
        &settings,
        options,
        timeout,
        Arc::new(quic_crypto),
    )
    .await
}

/// Establish one ShadowQUIC QUIC connection: the same transport as
/// [`connect`], but with the JLS-sealing TLS session and the JLS-aware
/// certificate verifier.
pub async fn connect_jls(
    server: &str,
    address: &str,
    port: u16,
    settings: &TlsSettings,
    tls: &ClientTls,
    options: &QuicOptions,
    timeout: Duration,
    credentials: &super::jls::JlsCredentials,
) -> Result<(Connection, Endpoint), DialError> {
    connect_jls_via(server, address, port, settings, tls, options, timeout, credentials, &[]).await
}

pub(super) async fn connect_jls_via(
    server: &str,
    address: &str,
    port: u16,
    settings: &TlsSettings,
    tls: &ClientTls,
    options: &QuicOptions,
    timeout: Duration,
    credentials: &super::jls::JlsCredentials,
    hops: &[&Proxy],
) -> Result<(Connection, Endpoint), DialError> {
    if options.alpn.is_empty() {
        return Err(DialError::Handshake {
            protocol: "quic",
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "a QUIC handshake needs at least one ALPN protocol",
            ),
        });
    }
    let state = Arc::new(super::jls::JlsState::new());
    let rustls_config = tls::jls_quic_client_config(tls, &options.alpn, state.clone()).map_err(
        |source| DialError::Handshake {
            protocol: "shadowquic tls",
            source,
        },
    )?;
    let quic_crypto =
        QuicClientConfig::try_from(rustls_config).map_err(|e| DialError::Handshake {
            protocol: "shadowquic tls",
            source: io::Error::new(io::ErrorKind::InvalidInput, e.to_string()),
        })?;
    let crypto = super::jls::JlsClientConfig::new(quic_crypto, credentials.clone(), state);
    connect_crypto_via(
        server, address, port, settings, options, timeout, Arc::new(crypto), tls, hops,
    ).await
}

async fn connect_with_crypto(
    server: &str,
    address: &str,
    port: u16,
    settings: &TlsSettings,
    options: &QuicOptions,
    timeout: Duration,
    crypto: Arc<dyn quinn::crypto::ClientConfig>,
) -> Result<(Connection, Endpoint), DialError> {
    let resolved = super::resolve(address, port).await?;
    let (target, wire_port) = quic_dial_addresses(resolved, options);
    let dialer = super::current_dialer().unwrap_or_default();
    let socket = direct_socket(target, &dialer)?;
    connect_with_socket(socket, target, wire_port, server, settings, options, timeout, crypto).await
}

fn quic_dial_addresses(resolved: SocketAddr, options: &QuicOptions) -> (SocketAddr, u16) {
    let target = if options.convert_ip4p {
        super::convert_ip4p(resolved)
    } else {
        resolved
    };
    // Hysteria v1 applies hopping after resolution. Hysteria2 selects an
    // initial port before dialing, so IP4P can replace that initial port.
    let wire_port = options.hop.as_ref()
        .filter(|hop| target == resolved || hop.replace_socket)
        .map_or(target.port(), HopConfig::choose_port);
    (target, wire_port)
}

fn direct_socket(
    target: SocketAddr,
    dialer: &DialerOptions,
) -> Result<std::net::UdpSocket, DialError> {
    // The endpoint owns the UDP socket; create it here so interface-name and
    // routing-mark are applied before QUIC sends anything.
    super::peer_udp_socket(target, dialer).map_err(|source| DialError::Connect {
        addr: target.to_string(),
        source,
    })
}

/// Establish one QUIC connection over an already bound UDP socket (the realm
/// rendezvous punches on one socket and runs the handshake on it).
pub async fn connect_over_socket(
    socket: std::net::UdpSocket,
    target: SocketAddr,
    server: &str,
    settings: &TlsSettings,
    tls: &ClientTls,
    options: &QuicOptions,
    timeout: Duration,
) -> Result<(Connection, Endpoint), DialError> {
    let crypto = client_crypto(server, settings, tls, options).await?;
    let wire_port = options.hop.as_ref().map_or(target.port(), HopConfig::choose_port);
    connect_with_socket(socket, target, wire_port, server, settings, options, timeout, crypto).await
}

pub(super) async fn connect_over_relay(
    mut association: super::udp::PacketTransport,
    target: SocketAddr,
    server: &str,
    settings: &TlsSettings,
    tls: &ClientTls,
    options: &QuicOptions,
    timeout: Duration,
) -> Result<(Connection, Endpoint), DialError> {
    let crypto = client_crypto(server, settings, tls, options).await?;
    association.bind_peer(target);
    let socket = Arc::new(RelayedSocket::new(target, association, timeout, false, None, None));
    connect_with_async_socket(socket, target, server, settings, options, timeout, crypto, target.port(), None)
        .await
}

async fn connect_with_socket(
    socket: std::net::UdpSocket,
    target: SocketAddr,
    wire_port: u16,
    server: &str,
    settings: &TlsSettings,
    options: &QuicOptions,
    timeout: Duration,
    crypto: Arc<dyn quinn::crypto::ClientConfig>,
) -> Result<(Connection, Endpoint), DialError> {
    let bind = socket
        .local_addr()
        .map(|address| address.to_string())
        .unwrap_or_else(|_| target.to_string());
    let runtime = quinn::default_runtime().ok_or_else(|| DialError::Connect {
        addr: bind.clone(),
        source: io::Error::other("quinn has no default async runtime"),
    })?;
    let abstract_socket = runtime
        .wrap_udp_socket(socket)
        .map_err(|source| DialError::Connect {
            addr: bind.clone(),
            source,
        })?;
    connect_with_async_socket(
        abstract_socket,
        target,
        server,
        settings,
        options,
        timeout,
        crypto,
        wire_port,
        None,
    )
    .await
}

fn layer_socket(
    socket: Arc<dyn AsyncUdpSocket>,
    target: SocketAddr,
    runtime: &Arc<dyn quinn::Runtime>,
    options: &QuicOptions,
    wire_port: u16,
    observed: Option<ObservedRelay>,
) -> Arc<dyn AsyncUdpSocket> {
    let socket = if options.obfs.is_some() || options.hop.is_some() || observed.is_some() || options.carrier_path.is_some() {
        Arc::new(LayeredSocket {
            inner: socket,
            observed,
            carrier_path: options.carrier_path.clone(),
            base: target,
            obfs: options.obfs.clone(),
            hop: options.hop.as_ref().map(|hop| HopState::new(hop, wire_port)),
            wechat_sn: AtomicU32::new(rand::random()),
        }) as Arc<dyn AsyncUdpSocket>
    } else {
        socket
    };
    match &options.brutal_send_rate {
        Some(rate) => Arc::new(BrutalPacedSocket::new(
            socket,
            Arc::clone(runtime),
            Arc::clone(rate),
        )),
        None => socket,
    }
}

pub(super) fn start_socket_hopping<T: Send + Sync + 'static>(
    carrier: &Arc<super::quic_pool::Carrier<T>>,
    options: QuicOptions,
    hops: &[&Proxy],
    tls: &ClientTls,
    timeout: Duration,
) {
    let Some(policy) = options.hop.as_ref().filter(|hop| hop.replace_socket).cloned() else {
        return;
    };
    let Some(runtime) = quinn::default_runtime() else {
        return;
    };
    let carrier_ref = Arc::downgrade(carrier);
    // Carrier::drop closes the connection. This handle wakes the worker on
    // release without keeping the carrier or its endpoint alive.
    let connection = carrier.connection.clone();
    let target = connection.remote_address();
    let hops: Vec<_> = hops.iter().map(|hop| (*hop).clone()).collect();
    let tls = tls.clone();
    let dialer = super::current_dialer().unwrap_or_default();
    let dns = super::PROXY_DNS.try_with(Arc::clone).ok();
    let hosts = super::DIRECT_HOSTS.try_with(Arc::clone).ok();
    let ipv6 = super::DIAL_IPV6.try_with(Clone::clone).ok();
    let keepalive = super::TCP_KEEPALIVE.try_with(|settings| *settings).ok().flatten();
    let socket_options = SocketOptions::current();
    let worker = async move {
        let hops: Vec<_> = hops.iter().collect();
        loop {
            let replace = async {
                tokio::time::sleep(policy.next_interval()).await;
                let mut peer = target;
                peer.set_port(policy.choose_port());
                let socket = if hops.is_empty() {
                    direct_socket(peer, &dialer).and_then(|socket| {
                        runtime.wrap_udp_socket(socket).map_err(|source| DialError::Connect {
                            addr: peer.to_string(),
                            source,
                        })
                    })
                } else {
                    relayed_socket(peer, &hops, timeout, &tls, false, None, None)
                        .await
                        .map(|socket| socket as Arc<dyn AsyncUdpSocket>)
                };
                socket.map(|socket| {
                    let socket = layer_socket(socket, target, &runtime, &options, peer.port(), None);
                    socket_options.apply(socket)
                })
            };
            let socket = tokio::select! {
                _ = connection.closed() => return,
                socket = replace => socket,
            };
            let Some(carrier) = carrier_ref.upgrade() else {
                return;
            };
            let result = socket.and_then(|socket| {
                carrier.endpoint.rebind_abstract(socket).map_err(|source| DialError::Connect {
                    addr: target.to_string(),
                    source,
                })
            });
            if let Err(error) = result {
                tracing::debug!(%target, %error, "Hysteria kept its current UDP socket");
            }
        }
    };
    let worker = super::with_tcp_keepalive(keepalive, worker);
    let worker = async move {
        match ipv6 {
            Some(ipv6) => super::with_dial_ipv6(ipv6, worker).await,
            None => worker.await,
        }
    };
    let worker = async move {
        match hosts {
            Some(hosts) => super::with_direct_hosts(hosts, worker).await,
            None => worker.await,
        }
    };
    tokio::spawn(super::inherit_egress(async move {
        match dns {
            Some(dns) => super::with_proxy_dns(dns, worker).await,
            None => worker.await,
        }
    }));
}

async fn connect_with_async_socket(
    abstract_socket: Arc<dyn AsyncUdpSocket>,
    target: SocketAddr,
    server: &str,
    settings: &TlsSettings,
    options: &QuicOptions,
    timeout: Duration,
    crypto: Arc<dyn quinn::crypto::ClientConfig>,
    wire_port: u16,
    observed: Option<ObservedRelay>,
) -> Result<(Connection, Endpoint), DialError> {
    let bind = abstract_socket
        .local_addr()
        .map_or_else(|_| target.to_string(), |addr| addr.to_string());
    let runtime = quinn::default_runtime().ok_or_else(|| DialError::Connect {
        addr: bind.clone(),
        source: io::Error::other("quinn has no default async runtime"),
    })?;
    let socket = layer_socket(abstract_socket, target, &runtime, options, wire_port, observed);
    let socket = SocketOptions::current().apply(socket);
    let endpoint = Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        runtime,
    )
    .map_err(|source| DialError::Connect {
        addr: bind.clone(),
        source,
    })?;

    let mut client_config = ClientConfig::new(crypto);
    let mut transport = TransportConfig::default();
    // T7's 40 MB iOS budget: the quinn defaults are 1.25 MB per stream
    // receive window, a 10 MB send window and an unbounded connection receive
    // window. Those defaults are for a desktop proxy, not a Network Extension;
    // cap them here and record the numbers in evidence/t10-feasibility.json.
    // Window sizes are local flow-control choices and do not change the wire
    // protocol.
    transport.stream_receive_window(VarInt::from_u32(options.stream_receive_window));
    transport.receive_window(VarInt::from_u32(options.connection_receive_window));
    transport.send_window(options.send_window as u64);
    if let Some(streams) = options.max_concurrent_uni_streams {
        transport.max_concurrent_uni_streams(VarInt::from_u64(streams).unwrap_or(VarInt::MAX));
    }
    if let Some(streams) = options.max_concurrent_bidi_streams {
        transport.max_concurrent_bidi_streams(VarInt::from_u64(streams).unwrap_or(VarInt::MAX));
    }
    if !options.mtu_discovery {
        transport.mtu_discovery_config(None);
    } else if cfg!(windows) {
        // A 1500-byte adapter MTU does not guarantee Quinn's default 1452-byte
        // UDP probe fits the path. Leave room for Windows tunnels and avoid
        // repeated WSAEMSGSIZE while retaining discovery below that ceiling.
        let upper = options.udp_mtu.map_or(1350, |mtu| mtu.saturating_add(3).clamp(1350, 1452));
        let mut discovery = quinn::MtuDiscoveryConfig::default();
        discovery.upper_bound(upper);
        transport.mtu_discovery_config(Some(discovery));
    }
    if let Some(idle) = options.max_idle_timeout {
        let idle = quinn::IdleTimeout::try_from(idle).map_err(|_| DialError::Handshake {
            protocol: "quic",
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "QUIC idle timeout out of range",
            ),
        })?;
        transport.max_idle_timeout(Some(idle));
    }
    transport.keep_alive_interval(options.keep_alive);
    if let Some(mtu) = options.udp_mtu {
        // `udp-mtu` is the Hysteria UDP payload size; the pinned default 1197
        // comes from quic-go's 1200-byte max datagram minus a 3-byte frame.
        let initial = mtu.saturating_add(3).clamp(1200, 1452);
        transport.initial_mtu(initial);
    }
    if options.datagrams {
        transport.datagram_receive_buffer_size(Some(
            options.datagram_receive_buffer.unwrap_or(64 * 1024).max(1200),
        ));
        transport.datagram_send_buffer_size(
            options.datagram_send_buffer.unwrap_or(64 * 1024).max(1200),
        );
    }
    let congestion: Option<Arc<dyn ControllerFactory + Send + Sync>> =
        match options.congestion_controller {
            CongestionController::Default
                if options.initial_congestion_window.is_none()
                    && options.brutal_send_rate.is_none() =>
            {
                None
            }
            CongestionController::Default | CongestionController::Cubic => {
                let mut config = quinn::congestion::CubicConfig::default();
                if let Some(window) = options.initial_congestion_window {
                    config.initial_window(window);
                }
                Some(Arc::new(config))
            }
            CongestionController::NewReno => {
                let mut config = quinn::congestion::NewRenoConfig::default();
                if let Some(window) = options.initial_congestion_window {
                    config.initial_window(window);
                }
                Some(Arc::new(config))
            }
            CongestionController::Bbr => {
                let mut config = quinn::congestion::BbrConfig::default();
                if let Some(window) = bbr_initial_window(options) {
                    config.initial_window(window);
                }
                Some(Arc::new(config))
            }
        };
    if let Some(fallback) = congestion {
        let factory = match &options.brutal_send_rate {
            Some(rate) => Arc::new(NegotiatedCongestionConfig {
                rate: Arc::clone(rate),
                fallback,
                bbr: options.negotiated_bbr_window.map(|window| {
                    let mut config = quinn::congestion::BbrConfig::default();
                    config.initial_window(window);
                    Arc::new(config)
                }),
            }),
            None => fallback,
        };
        transport.congestion_controller_factory(factory);
    }
    client_config.transport_config(Arc::new(transport));

    // The certificate name is `sni` when set, else the configured server (never
    // the `ip` override: that is only the address that is dialled).
    let server_name = settings.sni.as_deref().unwrap_or(server).to_string();
    let connecting = endpoint
        .connect_with(client_config, target, &server_name)
        .map_err(|e| DialError::Connect {
            addr: target.to_string(),
            source: io::Error::other(e.to_string()),
        })?;
    let connection = tokio::time::timeout(timeout, connecting)
        .await
        .map_err(|_| DialError::Timeout(timeout))?
        .map_err(|e| DialError::Handshake {
            protocol: "quic",
            source: io::Error::other(e.to_string()),
        })?;
    Ok((connection, endpoint))
}

/// Export TLS keying material (TUIC v5 token). `label`/`context` are the exact
/// bytes the pinned `GenToken` passes to `ExportKeyingMaterial`.
pub fn export_keying_material(
    connection: &Connection,
    output: &mut [u8],
    label: &[u8],
    context: &[u8],
) -> Result<(), DialError> {
    connection
        .export_keying_material(output, label, context)
        .map_err(|e| DialError::Handshake {
            protocol: "quic exporter",
            source: io::Error::other(format!("TLS exporter failed: {e:?}")),
        })
}

/// Error code helper for QUIC application close codes.
pub fn varint(value: u64) -> VarInt {
    VarInt::from_u64(value).unwrap_or(VarInt::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn experimental_socket_options_control_loopback_udp() {
        use quinn::udp::EcnCodepoint;

        let runtime = quinn::default_runtime().unwrap();
        let bind = || {
            runtime
                .wrap_udp_socket(std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
                .unwrap()
        };
        let server = bind();
        let client = bind();
        let configured = SocketOptions {
            disable_gso: true,
            disable_ecn: true,
        }
        .apply(client.clone());
        assert_eq!(configured.max_transmit_segments(), 1);
        assert_eq!(configured.max_receive_segments(), client.max_receive_segments());
        let enabled = SocketOptions {
            disable_gso: false,
            disable_ecn: false,
        }
        .apply(client.clone());
        assert_eq!(enabled.max_transmit_segments(), client.max_transmit_segments());
        assert!(Arc::ptr_eq(&enabled, &client));

        async fn send_and_receive(
            sender: Arc<dyn AsyncUdpSocket>,
            receiver: &dyn AsyncUdpSocket,
        ) -> Option<EcnCodepoint> {
            let mut poller = sender.clone().create_io_poller();
            let transmit = Transmit {
                destination: receiver.local_addr().unwrap(),
                ecn: Some(EcnCodepoint::Ect0),
                contents: b"QUIC UDP payload",
                segment_size: None,
                src_ip: None,
            };
            let mut data = [0; 32];
            let mut buffers = [IoSliceMut::new(&mut data)];
            let mut meta = [RecvMeta::default()];
            tokio::time::timeout(Duration::from_secs(3), async {
                std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)).await.unwrap();
                sender.try_send(&transmit).unwrap();
                std::future::poll_fn(|cx| receiver.poll_recv(cx, &mut buffers, &mut meta))
                    .await.unwrap()
            })
            .await
            .expect("UDP did not arrive");
            assert_eq!(&data[..meta[0].len], transmit.contents);
            meta[0].ecn
        }

        assert_eq!(send_and_receive(enabled, server.as_ref()).await, Some(EcnCodepoint::Ect0));
        assert_eq!(send_and_receive(configured.clone(), server.as_ref()).await, None);
        assert_eq!(send_and_receive(server.clone(), client.as_ref()).await, Some(EcnCodepoint::Ect0));
        assert_eq!(send_and_receive(server, configured.as_ref()).await, None);
    }

    #[test]
    fn varint_never_panics_on_out_of_range_values() {
        assert_eq!(varint(0).into_inner(), 0);
        assert_eq!(varint(u64::MAX), VarInt::MAX);
    }

    fn salamander_bytes(password: &[u8], salt: &[u8; 8], plain: &[u8]) -> Vec<u8> {
        let mut hasher = Blake2b::<U32>::new();
        hasher.update(password);
        hasher.update(salt);
        let key = hasher.finalize();
        let mut out = salt.to_vec();
        for (index, byte) in plain.iter().enumerate() {
            out.push(byte ^ key[index % key.len()]);
        }
        out
    }

    #[test]
    fn xplus_unframes_the_pinned_go_frames() {
        // Frames built with the pinned
        // `transport/hysteria/obfs.NewXPlusObfuscator([]byte("xplus"))`
        // (`sha256(key || salt)` XOR, 16-byte salt `00..0f`), then verified
        // with the pinned `Deobfuscate`; see the T32 evidence generator.
        for (frame, expected) in [
            (
                "000102030405060708090a0b0c0d0e0ffb5156fc05ddbd3b6ab3",
                "HelloWorld",
            ),
            (
                "000102030405060708090a0b0c0d0e0fe1515de20ffef22075f7b690cb14844abc87e1400f271dcb569e76d7cc9958a5c7145be44afebb2463f7a897d916c147bc9be653096e1ac957cd37d4d1885df5ca5b4fb00cefb7256fb9bbc5d409cf4ebc8cfc530d",
                "Regret is just a horrible attempt at time travel that ends with you feeling like crap",
            ),
        ] {
            let mut buffer = (0..frame.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(&frame[index..index + 2], 16).unwrap())
                .collect::<Vec<u8>>();
            let plain = xplus_unframe(b"xplus", &mut buffer);
            assert_eq!(&buffer[..plain], expected.as_bytes());
        }
        // The empty payload frame is just the salt; the pinned deobfuscator
        // drops it (pLen <= 0).
        let mut salt_only = (0u8..16).collect::<Vec<u8>>();
        assert_eq!(xplus_unframe(b"xplus", &mut salt_only), 0);
    }

    #[test]
    fn wechat_framing_strips_the_pinned_header() {
        let mut frame = WECHAT_HEADER.to_vec();
        frame.extend_from_slice(b"payload");
        assert_eq!(wechat_unframe(None, &mut frame), 7);
        assert_eq!(&frame[..7], b"payload");
        // The 13-byte header alone is not a datagram.
        let mut header_only = WECHAT_HEADER.to_vec();
        assert_eq!(wechat_unframe(None, &mut header_only), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn layered_socket_obfuscates_and_rewrites_the_hop_port() {
        let password = b"hysteria2-obfs-secret".to_vec();
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let server_addr = server.local_addr().unwrap();
        let base = SocketAddr::new(server_addr.ip(), server_addr.port().wrapping_add(1).max(1));
        let local = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let runtime = quinn::default_runtime().unwrap();
        let inner = runtime.wrap_udp_socket(local).unwrap();
        let policy = HopConfig::new(
            &[server_addr.port()],
            Duration::from_secs(5),
            Duration::from_secs(7),
            false,
        );
        for _ in 0..8 {
            assert!((policy.interval..=policy.interval_max).contains(&policy.next_interval()));
        }
        let hop = HopState::new(&policy, server_addr.port());
        let mut socket = Arc::new(LayeredSocket {
            inner,
            observed: None,
            carrier_path: None,
            base,
            obfs: Some(Obfs::Salamander(Salamander {
                password: password.clone(),
            })),
            hop: Some(hop),
            wechat_sn: AtomicU32::new(rand::random()),
        });

        let plain = b"quic-initial";
        let transmit = Transmit {
            destination: base,
            ecn: None,
            contents: plain,
            segment_size: None,
            src_ip: None,
        };
        let mut poller = socket.clone().create_io_poller();
        std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
            .await
            .unwrap();
        socket.try_send(&transmit).unwrap();

        let mut buffer = [0u8; 128];
        // The datagram arrived at the hop port even though quinn passed the
        // base address (which is not bound anywhere).
        let (read, from) = server.recv_from(&mut buffer).unwrap();
        assert!(read > 8);
        let salt: [u8; 8] = buffer[..8].try_into().unwrap();
        let decoded = salamander_bytes(&password, &salt, &buffer[8..read]);
        assert_eq!(&decoded[8..], plain);

        // The server replies from the hop port; the layer must decode it and
        // report the configured base address so quinn keeps one connection.
        let reply = salamander_bytes(&password, &[9u8; 8], b"server-reply");
        let wrong_source = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let wrong_reply = salamander_bytes(&password, &[10u8; 8], b"wrong-source");
        wrong_source.send_to(&wrong_reply, from).unwrap();
        server.send_to(&reply, from).unwrap();
        let mut received = [0u8; 128];
        let mut bufs = [IoSliceMut::new(&mut received)];
        let mut meta = [RecvMeta::default()];
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let count = std::future::poll_fn(|cx| socket.poll_recv(cx, &mut bufs, &mut meta))
                    .await
                    .unwrap();
                if count != 0 && meta[0].len != 0 {
                    break;
                }
            }
        })
        .await
        .expect("valid reply");
        assert_eq!(meta[0].addr, base);
        assert_eq!(&received[..meta[0].len], b"server-reply");

        let socket = Arc::get_mut(&mut socket).unwrap();
        let frames = b"firstlast";
        for (obfs, overhead) in [
            (Obfs::XPlus(XPlus { key: password.clone() }), XPLUS_SALT_LEN),
            (Obfs::WeChat(WeChat { key: None }), WECHAT_HEADER_LEN),
            (
                Obfs::WeChat(WeChat { key: Some(password.clone()) }),
                WECHAT_HEADER_LEN + XPLUS_SALT_LEN,
            ),
        ] {
            socket.obfs = Some(obfs);
            let (mut encoded, stride) = socket.obfuscate(frames, Some(5));
            assert_eq!(stride, Some(5 + overhead));
            let mut batch = RecvMeta {
                len: encoded.len(),
                stride: stride.unwrap(),
                ..RecvMeta::default()
            };
            socket.deobfuscate(&mut encoded, &mut batch);
            assert_eq!(batch.stride, 5);
            assert_eq!(&encoded[..batch.len], frames);
        }
    }

    #[test]
    fn bbr_profile_selects_the_initial_window() {
        let mut options = QuicOptions::new(vec!["h3".to_string()]);
        options.congestion_controller = CongestionController::Bbr;
        options.initial_congestion_window = Some(48 * 1200);
        assert_eq!(bbr_initial_window(&options), Some(48 * 1200));
        options.bbr_profile = Some(BbrProfile::Conservative);
        assert_eq!(bbr_initial_window(&options), Some(24 * 1200));
        options.bbr_profile = Some(BbrProfile::Standard);
        assert_eq!(bbr_initial_window(&options), Some(32 * 1200));
        options.bbr_profile = Some(BbrProfile::Aggressive);
        assert_eq!(bbr_initial_window(&options), Some(40 * 1200));
        // The same value reaches quinn's controller factory, so the profile is
        // observable beyond the helper.
        let mut config = quinn::congestion::BbrConfig::default();
        config.initial_window(bbr_initial_window(&options).unwrap());
        let controller =
            Arc::new(config).build(std::time::Instant::now(), 1200);
        assert_eq!(controller.initial_window(), 40 * 1200);

        // Hysteria2 keeps the profile during authentication and if the peer
        // selects auto. A negotiated rate also reaches cloned path controllers.
        let rate = Arc::new(BrutalSendRate::default());
        let mut brutal = Brutal::new(1200, Instant::now());
        brutal.smoothed_rtt = Some(Duration::from_millis(50));
        let hysteria2 = NegotiatedCongestion {
            rate: Arc::clone(&rate),
            fallback: controller,
            bbr: None,
            brutal,
        };
        let migrated = hysteria2.clone_box();
        assert_eq!(hysteria2.initial_window(), 40 * 1200);
        rate.select(1_000_000);
        assert_eq!(hysteria2.window(), 100_000);
        assert_eq!(migrated.metrics().congestion_window, 100_000);

        let mut local = hysteria2;
        local.brutal.smoothed_rtt = Some(Duration::from_micros(100));
        assert_eq!(local.window(), 2 * 1200);

        // ShadowQUIC can switch from Cubic to BBR on a successful auto reply.
        let rate = Arc::new(BrutalSendRate::default());
        let mut bbr = quinn::congestion::BbrConfig::default();
        bbr.initial_window(24 * 1200);
        let config = Arc::new(NegotiatedCongestionConfig {
            rate: Arc::clone(&rate),
            fallback: Arc::new(quinn::congestion::CubicConfig::default()),
            bbr: Some(Arc::new(bbr)),
        });
        let shadowquic = config.build(Instant::now(), 1200);
        let initial = shadowquic.initial_window();
        assert_ne!(initial, 24 * 1200);
        rate.select_bbr();
        assert_eq!(shadowquic.initial_window(), 24 * 1200);
        assert_eq!(shadowquic.clone_box().initial_window(), 24 * 1200);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gecko_fragments_long_headers_and_reassembles_them() {
        let password = b"hysteria2-gecko-secret".to_vec();
        let gecko = Gecko::new(password.clone(), 512, 1200);
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let server_addr = server.local_addr().unwrap();
        let local = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let runtime = quinn::default_runtime().unwrap();
        let inner = runtime.wrap_udp_socket(local).unwrap();
        let socket = Arc::new(LayeredSocket {
            inner,
            observed: None,
            carrier_path: None,
            base: server_addr,
            obfs: Some(Obfs::Gecko(gecko.clone())),
            hop: None,
            wechat_sn: AtomicU32::new(rand::random()),
        });
        let mut plain = vec![0u8; 900];
        rand::thread_rng().fill_bytes(&mut plain);
        plain[0] = 0xc0;
        let transmit = Transmit {
            destination: server_addr,
            ecn: None,
            contents: &plain,
            segment_size: None,
            src_ip: None,
        };
        let mut poller = socket.clone().create_io_poller();
        std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
            .await
            .unwrap();
        socket.try_send(&transmit).unwrap();

        // Every long-header packet is split into 2..8 padded frames, each one
        // Salamander-obfuscated and in the configured on-wire range.
        let mut chunks: Vec<Option<Vec<u8>>> = Vec::new();
        let mut total = 0u8;
        let mut frames = 0;
        let mut buffer = [0u8; 2048];
        let mut from = None;
        loop {
            let Ok((read, source)) = server.recv_from(&mut buffer) else {
                break;
            };
            from = Some(source);
            frames += 1;
            let plain_len = salamander_unframe(&password, &mut buffer[..read]);
            let body = &buffer[..plain_len];
            assert!(
                body[0] & GECKO_FRAGMENT_FLAG != 0,
                "long header was not fragmented"
            );
            assert!(
                (512..=1200).contains(&read),
                "on-wire frame {read} outside range"
            );
            let index = usize::from(body[2] >> 4);
            let count = body[2] & 0x0f;
            total = count;
            let pad = usize::from(u16::from_be_bytes([body[3], body[4]]));
            if chunks.len() < usize::from(count) {
                chunks.resize(usize::from(count), None);
            }
            chunks[index] = Some(body[GECKO_HEADER_LEN + pad..].to_vec());
        }
        assert!((2..=8).contains(&frames), "{frames} gecko frames");
        assert!((2..=8).contains(&total));
        let reassembled: Vec<u8> = chunks
            .into_iter()
            .map(|chunk| chunk.expect("every chunk arrived"))
            .flatten()
            .collect();
        assert_eq!(reassembled, plain);

        // The server fragments a reply the same way; the layer reassembles it
        // before quinn sees it.
        let mut reply = vec![0u8; 400];
        rand::thread_rng().fill_bytes(&mut reply);
        reply[0] = 0x80;
        for frame in gecko.frames(&reply) {
            server.send_to(&frame, from.unwrap()).unwrap();
        }
        let mut received = [0u8; 2048];
        let mut bufs = [IoSliceMut::new(&mut received)];
        let mut meta = [RecvMeta::default()];
        let count = std::future::poll_fn(|cx| socket.poll_recv(cx, &mut bufs, &mut meta))
            .await
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(&received[..meta[0].len], &reply[..]);
    }
}
