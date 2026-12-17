//! Passive-open TCP endpoint for the packet tunnel (feature `ios-vpn`).
//!
//! The iOS Packet Tunnel receives the device's own TCP segments, so unlike
//! the MASQUE client in `outbound::tcp` the kernel is the *server* side of
//! every connection: the device sends the SYN, the kernel answers SYN-ACK and
//! the byte stream is spliced onto the routed upstream socket.
//!
//! Limits, written down instead of hidden (R3/R4):
//!
//! * one flow per 4-tuple, driven by one task in `tunnel::Tunnel`;
//! * a per-flow window ([`SEND_BUFFER`] by default, at most [`MAX_WINDOW`])
//!   sizes the send buffer (queued + unacked) and the receive buffer;
//! * out-of-order segments are dropped and acknowledged with the current
//!   `RCV.NXT` (the peer retransmits), so no reordering map is allocated per
//!   flow;
//! * window scaling (RFC 7323) when the device's SYN offers it, so a window
//!   larger than 64 KiB is usable in both directions; no SACK, timestamps or
//!   urgent data; MSS is the value the tunnel advertises;
//! * retransmission with a fixed 1 s initial RTO, exponential backoff to 8 s
//!   and at most 8 retries; a failed connection sends one RST and stops.
//!
//! The state machine is synchronous and owns no sockets: the tunnel actor
//! feeds it packets and timer ticks and takes the packets it wants to emit,
//! which keeps the wire logic unit-testable against scripted peers.

use std::collections::VecDeque;
use std::io;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::outbound::tcp::{
    build_tcp_packet_with_ws, parse_segment, TcpSegment, FLAG_ACK, FLAG_FIN, FLAG_PSH, FLAG_RST, FLAG_SYN,
};

/// Default per-flow window: bytes the application may queue for transmission.
pub const SEND_BUFFER: usize = 64 * 1024;
/// Largest per-flow window a host may configure.
pub const MAX_WINDOW: usize = 16 * 1024 * 1024;
/// RFC 7323 §2.3 caps the shift at 14.
const MAX_WINDOW_SHIFT: u8 = 14;
/// Keep space for an ordinary relay read on established, drained connections.
const RETAINED_SEND_BUFFER: usize = 16 * 1024;
/// Bytes buffered for the application (the default window).
pub const RECEIVE_BUFFER: usize = SEND_BUFFER;
/// Largest value of the 16-bit window field.
const ADVERTISED_WINDOW: u16 = u16::MAX;
/// MSS assumed when the device sends no MSS option (RFC 1122 §4.2.2.6).
const DEFAULT_MSS: u16 = 536;
/// RFC 6298 initial RTO before any RTT measurement.
const INITIAL_RTO: Duration = Duration::from_secs(1);
/// Minimum RTO after an RTT sample: a local TUN has sub-millisecond RTT, so
/// recovering a tail drop in 50 ms avoids multi-second stalls without spurious
/// retransmissions under mobile scheduling jitter.
const MIN_RTO: Duration = Duration::from_millis(50);
const RTT_GRANULARITY: Duration = Duration::from_millis(20);
const MAX_RTO: Duration = Duration::from_secs(8);
const MAX_RETRIES: u32 = 8;

/// Connection states of the passive endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerState {
    /// The SYN arrived and the SYN-ACK is owed or in flight.
    SynReceived,
    Established,
    /// The device sent FIN; the application may still write.
    CloseWait,
    /// The application sent FIN while the device connection is open.
    FinWait,
    /// Our FIN was acknowledged and the device FIN is still owed.
    FinWait2,
    /// Both sides sent FIN; our FIN is unacknowledged.
    Closing,
    /// The device FIN was answered by our FIN and acknowledged.
    LastAck,
    Closed,
}

impl ServerState {
    pub fn as_str(self) -> &'static str {
        match self {
            ServerState::SynReceived => "SYN-RECEIVED",
            ServerState::Established => "ESTABLISHED",
            ServerState::CloseWait => "CLOSE-WAIT",
            ServerState::FinWait => "FIN-WAIT-1",
            ServerState::FinWait2 => "FIN-WAIT-2",
            ServerState::Closing => "CLOSING",
            ServerState::LastAck => "LAST-ACK",
            ServerState::Closed => "CLOSED",
        }
    }
}

/// How one device connection is described: `local` is the address the device
/// dialled (the tunnel side), `remote` is the device.
#[derive(Debug, Clone, Copy)]
pub struct ServerConfig {
    pub local: IpAddr,
    pub remote: IpAddr,
    pub local_port: u16,
    pub remote_port: u16,
    /// MSS the tunnel advertises (tunnel MTU minus the IP/TCP headers).
    pub mss: u16,
    pub initial_seq: u32,
    pub hop_limit: u8,
}

/// One segment sent and not cumulatively acknowledged.
struct Sent {
    seq: u32,
    flags: u8,
    len: usize,
    payload: Vec<u8>,
    mss: Option<u16>,
    sent_at: Instant,
    retransmits: u32,
}

/// A validated segment queued to its TCP flow. The flow key already identifies
/// the endpoints, so only the header fields the state machine uses are kept.
pub(super) struct IncomingSegment {
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: Vec<u8>,
}

impl From<TcpSegment<'_>> for IncomingSegment {
    fn from(segment: TcpSegment<'_>) -> Self {
        Self {
            seq: segment.seq,
            ack: segment.ack,
            flags: segment.flags,
            window: segment.window,
            payload: segment.payload.to_vec(),
        }
    }
}

/// The kernel side of one tunnel TCP connection.
pub struct ServerTcp {
    cfg: ServerConfig,
    buffer_limit: Option<usize>,
    /// Send and receive buffer size without a `buffer_limit`.
    window: usize,
    /// Negotiated window scaling: the device's shift for its windows and
    /// ours for the windows we advertise. `None` without RFC 7323.
    scale: Option<(u8, u8)>,
    state: ServerState,
    snd_una: u32,
    snd_nxt: u32,
    /// Peer window in bytes (already scaled).
    snd_wnd: u32,
    snd_mss: u16,
    snd_wl1: u32,
    snd_wl2: u32,
    rcv_nxt: u32,
    send_queue: VecDeque<u8>,
    unacked: VecDeque<Sent>,
    received: VecDeque<Vec<u8>>,
    buffered: usize,
    ack_pending: bool,
    app_shutdown: bool,
    fin_sent: bool,
    fin_acked: bool,
    fin_received: bool,
    srtt: Option<Duration>,
    rttvar: Duration,
    rto: Duration,
    window_probe: Option<Instant>,
    window_probe_interval: Duration,
    dup_acks: u32,
    fast_recovery_end: Option<u32>,
    error: Option<io::Error>,
    outbox: VecDeque<Vec<u8>>,
    reset_pending: bool,
    /// Set when the application half-closed or the connection ended so the
    /// actor knows to half-close the upstream socket.
    upstream_eof: bool,
}

impl ServerTcp {
    /// Accept one SYN: the sequence numbers and the peer's window follow the
    /// segment, the SYN-ACK is produced by the next [`ServerTcp::poll_transmit`].
    pub fn accept(cfg: ServerConfig, syn: &TcpSegment<'_>) -> ServerTcp {
        Self::accept_with_buffer_limit(cfg, syn, None)
    }

    pub(super) fn accept_with_buffer_limit(
        cfg: ServerConfig,
        syn: &TcpSegment<'_>,
        buffer_limit: Option<usize>,
    ) -> ServerTcp {
        Self::accept_with_window(cfg, syn, buffer_limit, SEND_BUFFER)
    }

    /// Accept with a per-flow `window` (clamped to [`MAX_WINDOW`]). A limit
    /// smaller than the window bounds queued + in-flight bytes instead.
    pub(super) fn accept_with_window(
        cfg: ServerConfig,
        syn: &TcpSegment<'_>,
        buffer_limit: Option<usize>,
        window: usize,
    ) -> ServerTcp {
        let window = window.clamp(1, MAX_WINDOW);
        let buffer_limit = buffer_limit.map(|limit| limit.clamp(1, window));
        let receive = buffer_limit.unwrap_or(window);
        // A device that offers scaling gets ours even at shift 0: that lets
        // it advertise its own window beyond 64 KiB.
        let scale = syn.ws.map(|shift| (shift.min(MAX_WINDOW_SHIFT), window_shift(receive)));
        let mut connection = ServerTcp {
            cfg,
            buffer_limit,
            window,
            scale,
            state: ServerState::SynReceived,
            snd_una: cfg.initial_seq,
            snd_nxt: cfg.initial_seq,
            snd_wnd: 0,
            snd_mss: DEFAULT_MSS,
            snd_wl1: 0,
            snd_wl2: 0,
            rcv_nxt: syn.seq.wrapping_add(1),
            send_queue: VecDeque::new(),
            unacked: VecDeque::new(),
            received: VecDeque::new(),
            buffered: 0,
            ack_pending: false,
            app_shutdown: false,
            fin_sent: false,
            fin_acked: false,
            fin_received: false,
            srtt: None,
            rttvar: Duration::ZERO,
            rto: INITIAL_RTO,
            window_probe: None,
            window_probe_interval: INITIAL_RTO,
            dup_acks: 0,
            fast_recovery_end: None,
            error: None,
            outbox: VecDeque::new(),
            reset_pending: false,
            upstream_eof: false,
        };
        // RFC 7323 §2.2: the window of a SYN is never scaled.
        connection.snd_wnd = u32::from(syn.window);
        connection.snd_mss = cfg.mss.min(syn.mss.unwrap_or(DEFAULT_MSS)).max(1);
        connection
    }

    pub fn state(&self) -> ServerState {
        self.state
    }

    pub fn established(&self) -> bool {
        matches!(
            self.state,
            ServerState::Established
                | ServerState::CloseWait
                | ServerState::FinWait
                | ServerState::FinWait2
                | ServerState::Closing
                | ServerState::LastAck
        )
    }

    /// True once the device closed its direction: the upstream write side is
    /// finished.
    pub fn peer_closed(&self) -> bool {
        self.fin_received
    }

    /// True once the upstream write half must be closed: the device sent FIN,
    /// or the application half-closed its side.
    pub fn write_side_closed(&self) -> bool {
        self.upstream_eof
    }

    pub fn failure(&self) -> Option<&io::Error> {
        self.error.as_ref()
    }

    pub fn finished(&self) -> bool {
        self.state == ServerState::Closed && self.unacked.is_empty() && self.outbox.is_empty()
    }

    /// A cumulative ACK covered our FIN and every preceding byte.
    pub(super) fn output_finished(&self) -> bool {
        self.fin_acked
    }

    pub(super) fn output_ack(&self) -> u32 {
        self.snd_una
    }

    /// Whether the application may hand over more bytes.
    pub fn can_accept(&self) -> bool {
        self.send_capacity() > 0
    }

    pub(super) fn send_capacity(&self) -> usize {
        if self.error.is_none()
            && matches!(
                self.state,
                ServerState::Established | ServerState::CloseWait
            )
            && !self.app_shutdown
        {
            let (limit, inflight) = self.buffer_limit.map_or((self.window, 0), |limit| {
                (limit, self.snd_nxt.wrapping_sub(self.snd_una) as usize)
            });
            limit.saturating_sub(self.send_queue.len() + inflight)
        } else {
            0
        }
    }

    /// Queue application bytes; returns how many were accepted (0 when the
    /// send buffer is full or the connection cannot carry data).
    pub fn enqueue(&mut self, data: &[u8]) -> usize {
        let accepted = data.len().min(self.send_capacity());
        let queued = self.send_queue.len();
        let capacity = self.send_queue.capacity();
        if queued + accepted > capacity {
            // Geometric growth can otherwise allocate nearly twice the
            // configured send limit when a nearly full queue grows once.
            let limit = self.buffer_limit.unwrap_or(self.window);
            let next = capacity.saturating_mul(2).max(8).max(queued + accepted).min(limit);
            self.send_queue.reserve_exact(next - queued);
        }
        self.send_queue.extend(&data[..accepted]);
        accepted
    }

    /// Half-close: send FIN once the queued data has been sent (the upstream
    /// direction reached EOF).
    pub fn shutdown(&mut self) {
        if !self.app_shutdown {
            self.app_shutdown = true;
            self.upstream_eof = true;
        }
    }

    /// Abort with one RST (dial failure, or the actor is being torn down).
    pub fn reset(&mut self) {
        if self.error.is_none() && self.state != ServerState::Closed {
            self.reset_pending = true;
            self.state = ServerState::Closed;
            self.unacked.clear();
            self.send_queue.clear();
            self.received.clear();
            self.buffered = 0;
        }
    }

    /// The next in-order payload for the application.
    pub fn take_received(&mut self) -> Option<Vec<u8>> {
        let data = self.received.pop_front()?;
        self.buffered -= data.len();
        self.ack_pending = true;
        Some(data)
    }

    pub(super) fn discard_received(&mut self) {
        if self.buffered != 0 {
            self.received.clear();
            self.buffered = 0;
            self.ack_pending = true;
        }
    }

    pub(crate) fn take_received_batch(&mut self, limit: usize) -> Option<Vec<u8>> {
        let mut batch = self.take_received()?;
        while self.received.front().is_some_and(|next| batch.len() + next.len() <= limit) {
            batch.extend_from_slice(&self.take_received().expect("front exists"));
        }
        Some(batch)
    }

    pub(crate) fn append_received_prefix(&self, out: &mut Vec<u8>, limit: usize) {
        let mut copied = out.len();
        for data in &self.received {
            if copied >= data.len() {
                copied -= data.len();
                continue;
            }
            let length = (data.len() - copied).min(limit - out.len());
            out.extend_from_slice(&data[copied..copied + length]);
            copied = 0;
            if out.len() == limit { break; }
        }
    }

    pub fn received_empty(&self) -> bool {
        self.received.is_empty()
    }

    /// Feed one inbound IP packet; segments of another connection are ignored.
    pub fn on_packet(&mut self, packet: &[u8], now: Instant) {
        if self.state == ServerState::Closed {
            // A closed connection ignores everything: a late retransmission
            // must not reopen it.
            return;
        }
        let segment = match parse_segment(packet) {
            Ok(segment) => segment,
            Err(_) => return,
        };
        if segment.src != self.cfg.remote
            || segment.dst != self.cfg.local
            || segment.src_port != self.cfg.remote_port
            || segment.dst_port != self.cfg.local_port
        {
            return;
        }
        self.on_segment(segment.into(), now);
    }

    pub(super) fn on_segment(&mut self, segment: IncomingSegment, now: Instant) {
        if self.state == ServerState::Closed {
            return;
        }
        if segment.flags & FLAG_RST != 0 {
            self.fail(io::ErrorKind::ConnectionReset, "connection reset by device");
            return;
        }
        if self.state == ServerState::SynReceived {
            self.on_handshake(segment);
            return;
        }
        if segment.flags & FLAG_ACK == 0 {
            return;
        }
        self.on_ack(&segment, now);
        self.on_payload_and_fin(segment);
        if self.error.is_some() {
            return;
        }
        self.advance_close_state();
    }

    fn on_handshake(&mut self, segment: IncomingSegment) {
        if segment.flags & FLAG_SYN != 0 && segment.flags & FLAG_ACK == 0 {
            // The device retransmitted its SYN before our SYN-ACK arrived:
            // answer again from the same ISS.
            self.outbox.clear();
            return;
        }
        // The third ACK must acknowledge everything sent so far (the
        // SYN-ACK's sequence number).
        if segment.flags & FLAG_ACK == 0 || segment.ack != self.snd_nxt {
            return;
        }
        self.snd_una = segment.ack;
        self.snd_wnd = self.peer_window(segment.window);
        self.snd_wl1 = segment.seq;
        self.snd_wl2 = segment.ack;
        self.unacked.clear();
        self.state = ServerState::Established;
        self.rto = INITIAL_RTO;
        // The third ACK may carry data (the device sends immediately).
        self.on_payload_and_fin(segment);
    }

    fn on_ack(&mut self, segment: &IncomingSegment, now: Instant) {
        if seq_after(segment.ack, self.snd_nxt) {
            return;
        }
        if seq_after(segment.ack, self.snd_una) {
            self.snd_una = segment.ack;
            let mut rtt_sample = None;
            while let Some(front) = self.unacked.front() {
                let end = front.seq.wrapping_add(front.len as u32);
                if !seq_after(end, self.snd_una) {
                    let sent = self.unacked.pop_front().expect("front exists");
                    if sent.retransmits == 0 && sent.flags & FLAG_SYN == 0 && sent.len > 0 {
                        rtt_sample = Some(now.saturating_duration_since(sent.sent_at));
                    }
                    if sent.flags & FLAG_FIN != 0 {
                        self.fin_acked = true;
                    }
                } else {
                    break;
                }
            }
            if let Some(sample) = rtt_sample {
                self.update_rtt(sample);
            }
            self.rto = self.base_rto();
            self.dup_acks = 0;
            // NewReno partial-ACK recovery: if multiple segments in one burst
            // were dropped, retransmit the next missing head immediately rather
            // than waiting for the retransmission timer.
            let partial_ack = self
                .fast_recovery_end
                .is_some_and(|recover| seq_before(self.snd_una, recover));
            if !partial_ack {
                self.fast_recovery_end = None;
            }
            for sent in self.unacked.iter_mut() {
                sent.retransmits = 0;
            }
            if partial_ack && !self.unacked.is_empty() {
                self.retransmit_front(now, 1);
            }
            // A slow device can grow the send queue to its full window. Free
            // that extra capacity once all data was delivered, without a timer.
            if self.unacked.is_empty() && self.send_queue.is_empty()
                && self.send_queue.capacity() > RETAINED_SEND_BUFFER
            {
                self.send_queue = VecDeque::new();
            }
        } else if segment.ack == self.snd_una
            && segment.flags & (FLAG_SYN | FLAG_FIN) == 0
            && segment.payload.is_empty()
            && segment.window != 0
            && self.peer_window(segment.window) == self.snd_wnd
            && self.unacked.len() > 1
        {
            self.dup_acks = self.dup_acks.saturating_add(1);
            if self.dup_acks == 3 && self.unacked.front().is_some_and(|sent| sent.retransmits == 0) {
                self.fast_recovery_end = Some(self.snd_nxt);
                self.retransmit_front(now, 1);
            }
        }
        // RFC 9293 allows a pure window update with unchanged SEQ and ACK.
        if !seq_before(segment.ack, self.snd_una)
            && (seq_after(segment.seq, self.snd_wl1)
                || (segment.seq == self.snd_wl1 && !seq_before(segment.ack, self.snd_wl2)))
        {
            self.snd_wnd = self.peer_window(segment.window);
            self.snd_wl1 = segment.seq;
            self.snd_wl2 = segment.ack;
            if self.snd_wnd != 0 {
                self.window_probe = None;
                self.window_probe_interval = INITIAL_RTO;
            }
        }
    }

    fn on_payload_and_fin(&mut self, segment: IncomingSegment) {
        let end = segment.seq.wrapping_add(segment.payload.len() as u32);
        self.on_payload(segment.seq, segment.payload);
        if self.error.is_none() && segment.flags & FLAG_FIN != 0 {
            self.on_fin(end);
        }
    }

    fn on_payload(&mut self, mut seq: u32, mut payload: Vec<u8>) {
        if payload.is_empty() {
            return;
        }
        if seq_before(seq, self.rcv_nxt) {
            let skip = self.rcv_nxt.wrapping_sub(seq) as usize;
            if skip >= payload.len() {
                // Entirely old data: acknowledge it again.
                self.ack_pending = true;
                return;
            }
            payload = payload[skip..].to_vec();
            seq = self.rcv_nxt;
        }
        if seq != self.rcv_nxt {
            // Out of order: acknowledge what is contiguous so the device
            // retransmits the gap (no reordering map is allocated per flow).
            self.ack_pending = true;
            return;
        }
        if self.buffered + payload.len() > self.buffer_limit.unwrap_or(self.window) {
            self.ack_pending = true;
            return;
        }
        self.buffered += payload.len();
        self.rcv_nxt = self.rcv_nxt.wrapping_add(payload.len() as u32);
        self.received.push_back(payload);
        self.ack_pending = true;
    }

    fn on_fin(&mut self, end: u32) {
        if self.fin_received {
            return;
        }
        if end != self.rcv_nxt {
            self.ack_pending = true;
            return;
        }
        self.fin_received = true;
        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        self.ack_pending = true;
        self.upstream_eof = true;
        self.state = match self.state {
            ServerState::Established => ServerState::CloseWait,
            ServerState::FinWait => ServerState::Closing,
            ServerState::FinWait2 => ServerState::Closed,
            other => other,
        };
    }

    fn advance_close_state(&mut self) {
        if self.fin_acked && self.fin_received {
            match self.state {
                ServerState::LastAck | ServerState::Closing | ServerState::FinWait2 => {
                    self.state = ServerState::Closed
                }
                ServerState::FinWait => self.state = ServerState::Closing,
                _ => {}
            }
        } else if self.fin_acked && self.state == ServerState::FinWait {
            // Our direction is closed and acknowledged; the device may keep
            // writing, which still needs ACKs.
            self.state = ServerState::FinWait2;
        }
    }

    fn fail(&mut self, kind: io::ErrorKind, message: &str) {
        if self.error.is_none() {
            self.error = Some(io::Error::new(kind, message.to_string()));
        }
    }

    /// Retransmission timer.
    pub fn on_timer(&mut self, now: Instant) {
        if self.error.is_some() || self.state == ServerState::Closed {
            return;
        }
        if self.window_probe.is_some_and(|deadline| now >= deadline) {
            // A sequence just behind SND.NXT asks the peer for a fresh ACK
            // carrying its window without consuming any queued stream data.
            let seq = self.snd_nxt.wrapping_sub(1);
            let packet = self.packet(seq, self.rcv_nxt, FLAG_ACK, None, &[]);
            self.outbox.push_back(packet);
            self.window_probe_interval = (self.window_probe_interval * 2).min(MAX_RTO);
            self.window_probe = Some(now + self.window_probe_interval);
        }
        if let Some(front) = self.unacked.front() {
            let due = front.sent_at + self.rto;
            if now >= due {
                let retransmits = front.retransmits + 1;
                if retransmits > MAX_RETRIES {
                    self.fail(
                        io::ErrorKind::TimedOut,
                        "TCP retransmission limit reached (the device stopped acknowledging)",
                    );
                    return;
                }
                self.rto = (self.rto * 2).min(MAX_RTO);
                self.retransmit_front(now, retransmits);
                return;
            }
        }
    }

    fn update_rtt(&mut self, sample: Duration) {
        match self.srtt {
            None => {
                self.srtt = Some(sample);
                self.rttvar = sample / 2;
            }
            Some(srtt) => {
                let delta = srtt.abs_diff(sample);
                self.rttvar = (self.rttvar * 3 + delta) / 4;
                self.srtt = Some((srtt * 7 + sample) / 8);
            }
        }
    }

    fn base_rto(&self) -> Duration {
        let Some(srtt) = self.srtt else {
            return INITIAL_RTO;
        };
        let variance = (self.rttvar * 4).max(RTT_GRANULARITY);
        srtt.saturating_add(variance).clamp(MIN_RTO, MAX_RTO)
    }

    fn retransmit_front(&mut self, now: Instant, retransmits: u32) {
        let Some(front) = self.unacked.front_mut() else {
            return;
        };
        front.sent_at = now;
        front.retransmits = retransmits;
        let front = &self.unacked[0];
        let packet = self.packet(front.seq, self.rcv_nxt, front.flags, front.mss, &front.payload);
        self.outbox.push_back(packet);
    }

    /// True when queued stream bytes or a pending FIN are ready to transmit
    /// within the peer's receive window (used to pause and resume emission
    /// under egress backpressure).
    pub(super) fn has_pending_data(&self) -> bool {
        if self.error.is_some()
            || !matches!(
                self.state,
                ServerState::Established | ServerState::CloseWait
            )
        {
            return false;
        }
        let fin_due = self.app_shutdown && self.send_queue.is_empty() && !self.fin_sent;
        if self.send_queue.is_empty() && !fin_due {
            return false;
        }
        let inflight = self.snd_nxt.wrapping_sub(self.snd_una) as usize;
        (self.snd_wnd as usize).saturating_sub(inflight) > 0
    }

    /// The next IP packet this connection wants to emit, if any.
    pub fn poll_transmit(&mut self, now: Instant) -> Option<Vec<u8>> {
        self.poll_transmit_with_data(now, true)
    }

    /// Like [`ServerTcp::poll_transmit`], but when `allow_data` is false only
    /// control packets (RST, retransmissions, SYN-ACK, ACKs) are emitted while
    /// queued stream data waits for egress capacity.
    pub(super) fn poll_transmit_with_data(&mut self, now: Instant, allow_data: bool) -> Option<Vec<u8>> {
        if self.reset_pending {
            self.reset_pending = false;
            return Some(self.packet(self.snd_nxt, self.rcv_nxt, FLAG_RST | FLAG_ACK, None, &[]));
        }
        if let Some(packet) = self.outbox.pop_front() {
            return Some(packet);
        }
        if self.state == ServerState::SynReceived {
            if !self.unacked.is_empty() {
                return None;
            }
            // A duplicate SYN cleared the outbox: rebuild the SYN-ACK from the
            // original ISS.
            let seq = self.cfg.initial_seq;
            let packet = self.packet(
                seq,
                self.rcv_nxt,
                FLAG_SYN | FLAG_ACK,
                Some(self.cfg.mss),
                &[],
            );
            self.unacked.push_back(Sent {
                seq,
                flags: FLAG_SYN | FLAG_ACK,
                len: 1,
                payload: Vec::new(),
                mss: Some(self.cfg.mss),
                sent_at: now,
                retransmits: 0,
            });
            self.snd_nxt = seq.wrapping_add(1);
            return Some(packet);
        }
        if self.ack_pending && self.error.is_none() {
            self.ack_pending = false;
            return Some(self.packet(self.snd_nxt, self.rcv_nxt, FLAG_ACK, None, &[]));
        }
        if self.state == ServerState::Closed || !allow_data {
            return None;
        }
        let can_send = matches!(
            self.state,
            ServerState::Established | ServerState::CloseWait
        ) && self.error.is_none();
        let inflight = self.snd_nxt.wrapping_sub(self.snd_una) as usize;
        let allowed = (self.snd_wnd as usize).saturating_sub(inflight);
        if can_send {
            let count = self
                .send_queue
                .len()
                .min(usize::from(self.snd_mss))
                .min(allowed);
            if count > 0 {
                // Copy the contiguous halves; collecting a byte drain is a
                // per-byte loop on the hottest download path.
                let mut payload = Vec::with_capacity(count);
                let (front, back) = self.send_queue.as_slices();
                let head = front.len().min(count);
                payload.extend_from_slice(&front[..head]);
                payload.extend_from_slice(&back[..count - head]);
                self.send_queue.drain(..count);
                let seq = self.snd_nxt;
                let packet = self.packet(seq, self.rcv_nxt, FLAG_ACK | FLAG_PSH, None, &payload);
                self.unacked.push_back(Sent {
                    seq,
                    flags: FLAG_ACK | FLAG_PSH,
                    len: count,
                    payload,
                    mss: None,
                    sent_at: now,
                    retransmits: 0,
                });
                self.snd_nxt = seq.wrapping_add(count as u32);
                return Some(packet);
            }
        }
        let fin_due = can_send && self.app_shutdown && self.send_queue.is_empty() && !self.fin_sent;
        if fin_due && allowed > 0 {
            let seq = self.snd_nxt;
            let packet = self.packet(seq, self.rcv_nxt, FLAG_FIN | FLAG_ACK, None, &[]);
            self.fin_sent = true;
            self.unacked.push_back(Sent {
                seq,
                flags: FLAG_FIN | FLAG_ACK,
                len: 1,
                payload: Vec::new(),
                mss: None,
                sent_at: now,
                retransmits: 0,
            });
            self.snd_nxt = seq.wrapping_add(1);
            self.state = match self.state {
                ServerState::Established => ServerState::FinWait,
                ServerState::CloseWait => ServerState::LastAck,
                other => other,
            };
            return Some(packet);
        }
        if can_send && self.snd_wnd == 0 && inflight == 0
            && (!self.send_queue.is_empty() || fin_due)
        {
            self.window_probe.get_or_insert(now + self.window_probe_interval);
        }
        None
    }

    /// The next timer deadline, or `None` when only inbound traffic can make
    /// progress.
    pub fn next_timer(&self) -> Option<Instant> {
        if self.error.is_some() || self.state == ServerState::Closed {
            return None;
        }
        self.unacked.front().map(|sent| sent.sent_at + self.rto).or(self.window_probe)
    }

    /// Window field for an outgoing segment. A SYN-ACK's window is never
    /// scaled (RFC 7323 §2.2).
    fn advertised_window(&self, syn: bool) -> u16 {
        let free = self.buffer_limit.unwrap_or(self.window).saturating_sub(self.buffered);
        let shift = match self.scale {
            Some((_, ours)) if !syn => ours,
            _ => 0,
        };
        (free >> shift).min(usize::from(ADVERTISED_WINDOW)) as u16
    }

    /// Peer window in bytes from a non-SYN segment's window field.
    fn peer_window(&self, window: u16) -> u32 {
        u32::from(window) << self.scale.map_or(0, |(peer, _)| peer)
    }

    fn packet(&self, seq: u32, ack: u32, flags: u8, mss: Option<u16>, payload: &[u8]) -> Vec<u8> {
        let syn = flags & FLAG_SYN != 0;
        build_tcp_packet_with_ws(
            self.cfg.local,
            self.cfg.remote,
            self.cfg.local_port,
            self.cfg.remote_port,
            seq,
            ack,
            flags,
            self.advertised_window(syn),
            mss,
            self.scale.filter(|_| syn).map(|(_, ours)| ours),
            payload,
            self.cfg.hop_limit,
        )
        .unwrap_or_default()
    }
}

/// Smallest shift that lets the 16-bit field describe `window` bytes.
fn window_shift(window: usize) -> u8 {
    let mut shift = 0;
    while shift < MAX_WINDOW_SHIFT && (window >> shift) > usize::from(ADVERTISED_WINDOW) {
        shift += 1;
    }
    shift
}

fn seq_after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

fn seq_before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::{ipstack, tcp::{build_segment, build_tcp_packet}};

    fn config() -> ServerConfig {
        ServerConfig {
            local: IpAddr::from([198, 18, 1, 1]),
            remote: IpAddr::from([198, 18, 0, 2]),
            local_port: 443,
            remote_port: 51_000,
            mss: 1460,
            initial_seq: 7000,
            hop_limit: 64,
        }
    }

    fn syn_packet(seq: u32, mss: Option<u16>) -> Vec<u8> {
        let segment = build_segment(
            config().remote,
            config().local,
            config().remote_port,
            config().local_port,
            seq,
            0,
            FLAG_SYN,
            65_535,
            mss,
            &[],
        );
        ipstack::build_packet(
            config().remote,
            config().local,
            ipstack::IPPROTO_TCP,
            &segment,
            64,
        )
        .unwrap()
    }

    /// Answer like a device: drain the SYN-ACK and send the third ACK.
    /// Returns the device's next sequence number.
    fn permissive_peer(connection: &mut ServerTcp) -> u32 {
        // Drain the SYN-ACK and acknowledge it like the device would.
        let syn_ack = connection.poll_transmit(Instant::now()).expect("SYN-ACK");
        let parsed = parse_segment(&syn_ack).unwrap();
        assert_eq!(parsed.flags & (FLAG_SYN | FLAG_ACK), FLAG_SYN | FLAG_ACK);
        assert_eq!(parsed.ack, 2);
        let segment = build_segment(
            config().remote,
            config().local,
            config().remote_port,
            config().local_port,
            parsed.ack,
            parsed.seq.wrapping_add(1),
            FLAG_ACK,
            65_535,
            None,
            &[],
        );
        let packet = ipstack::build_packet(
            config().remote,
            config().local,
            ipstack::IPPROTO_TCP,
            &segment,
            64,
        )
        .unwrap();
        connection.on_packet(&packet, Instant::now());
        assert_eq!(connection.state(), ServerState::Established);
        // The device's next sequence number (it sent SYN at `seq`).
        parsed.ack
    }

    #[test]
    fn syn_is_answered_with_syn_ack_carrying_the_mss() {
        let syn_bytes = syn_packet(1, Some(1200));
        let syn = parse_segment(&syn_bytes).unwrap();
        let mut connection = ServerTcp::accept(config(), &syn);
        assert_eq!(connection.state(), ServerState::SynReceived);
        let packet = connection.poll_transmit(Instant::now()).unwrap();
        let parsed = parse_segment(&packet).unwrap();
        assert_eq!(parsed.flags & (FLAG_SYN | FLAG_ACK), FLAG_SYN | FLAG_ACK);
        assert_eq!(parsed.seq, 7000);
        assert_eq!(parsed.ack, 2);
        // The SYN-ACK advertises the tunnel's MSS; the device's MSS clamps
        // what the kernel sends instead.
        assert_eq!(parsed.mss, Some(1460));
        // The receive path is established only after the third ACK.
        assert!(connection.poll_transmit(Instant::now()).is_none());
    }

    fn syn_with_ws(window: u16, ws: Option<u8>) -> Vec<u8> {
        let segment = crate::outbound::tcp::build_segment_with_ws(
            config().remote, config().local, config().remote_port, config().local_port,
            1, 0, FLAG_SYN, window, Some(1460), ws, &[],
        );
        ipstack::build_packet(config().remote, config().local, ipstack::IPPROTO_TCP, &segment, 64).unwrap()
    }

    fn device_ack(ack: u32, window: u16) -> Vec<u8> {
        build_tcp_packet(
            config().remote, config().local, config().remote_port, config().local_port,
            2, ack, FLAG_ACK, window, None, &[], 64,
        )
        .unwrap()
    }

    #[test]
    fn window_scaling_is_negotiated_when_the_device_offers_it() {
        let syn_bytes = syn_with_ws(65_535, Some(6));
        let syn = parse_segment(&syn_bytes).unwrap();
        let mut connection = ServerTcp::accept_with_window(config(), &syn, None, 1024 * 1024);
        let syn_ack = connection.poll_transmit(Instant::now()).unwrap();
        let parsed = parse_segment(&syn_ack).unwrap();
        // 1 MiB needs shift 5; the SYN-ACK window itself is never scaled.
        assert_eq!(parsed.ws, Some(5));
        assert_eq!(parsed.window, 65_535);
        assert_eq!(parsed.mss, Some(1460));

        // The device's later windows are scaled by its own shift (6).
        connection.on_packet(&device_ack(parsed.seq.wrapping_add(1), 16_384), Instant::now());
        assert_eq!(connection.state(), ServerState::Established);
        assert_eq!(connection.snd_wnd, 16_384 << 6);

        // Our later windows describe the full 1 MiB buffer.
        let accepted = connection.enqueue(&vec![7; 512 * 1024]);
        assert_eq!(accepted, 512 * 1024);
        let mut sent = 0;
        let mut window = None;
        while let Some(packet) = connection.poll_transmit(Instant::now()) {
            let segment = parse_segment(&packet).unwrap();
            sent += segment.payload.len();
            window = Some(segment.window);
        }
        // More than 64 KiB went out without waiting for an ACK.
        assert_eq!(sent, 512 * 1024);
        assert_eq!(window, Some((1024 * 1024 >> 5) as u16));
    }

    #[test]
    fn without_window_scaling_the_window_stays_within_16_bits() {
        let syn_bytes = syn_with_ws(65_535, None);
        let syn = parse_segment(&syn_bytes).unwrap();
        let mut connection = ServerTcp::accept_with_window(config(), &syn, None, 1024 * 1024);
        let syn_ack = connection.poll_transmit(Instant::now()).unwrap();
        let parsed = parse_segment(&syn_ack).unwrap();
        assert_eq!(parsed.ws, None);
        connection.on_packet(&device_ack(parsed.seq.wrapping_add(1), 65_535), Instant::now());
        assert_eq!(connection.snd_wnd, 65_535);
        connection.enqueue(&vec![7; 256 * 1024]);
        let mut sent = 0;
        while let Some(packet) = connection.poll_transmit(Instant::now()) {
            let segment = parse_segment(&packet).unwrap();
            assert_eq!(segment.window, u16::MAX);
            sent += segment.payload.len();
        }
        // An unscaled peer window bounds what is in flight.
        assert_eq!(sent, 65_535);
    }

    #[test]
    fn window_shift_fits_the_window_into_16_bits() {
        assert_eq!(window_shift(64 * 1024 - 1), 0);
        assert_eq!(window_shift(64 * 1024), 1);
        assert_eq!(window_shift(1024 * 1024), 5);
        assert_eq!(window_shift(MAX_WINDOW), 9);
        assert_eq!(window_shift(usize::MAX), MAX_WINDOW_SHIFT);
    }

    #[test]
    fn transmitted_payload_spans_a_wrapped_send_queue() {
        let syn_bytes = syn_packet(1, Some(1460));
        let syn = parse_segment(&syn_bytes).unwrap();
        let mut connection = ServerTcp::accept(config(), &syn);
        permissive_peer(&mut connection);
        // Rotate the ring so the next segment is split across both halves.
        let first: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        connection.enqueue(&first);
        while connection.poll_transmit(Instant::now()).is_some() {}
        let second: Vec<u8> = (0..3000u32).map(|i| (i * 7) as u8).collect();
        connection.enqueue(&second);
        let mut payload = Vec::new();
        while let Some(packet) = connection.poll_transmit(Instant::now()) {
            payload.extend_from_slice(parse_segment(&packet).unwrap().payload);
        }
        assert_eq!(payload, second);
    }

    #[test]
    fn third_ack_establishes_and_data_flows_both_ways() {
        let syn_bytes = syn_packet(1, None);
        let syn = parse_segment(&syn_bytes).unwrap();
        let mut connection = ServerTcp::accept(config(), &syn);
        let device_seq = permissive_peer(&mut connection);
        assert_eq!(connection.state(), ServerState::Established);
        assert_eq!(device_seq, 2);

        // Device -> kernel.
        let data = build_segment(
            config().remote,
            config().local,
            config().remote_port,
            config().local_port,
            device_seq,
            connection.snd_una,
            FLAG_ACK | FLAG_PSH,
            65_535,
            None,
            b"GET / HTTP/1.1\r\n",
        );
        let packet = ipstack::build_packet(
            config().remote,
            config().local,
            ipstack::IPPROTO_TCP,
            &data,
            64,
        )
        .unwrap();
        connection.on_packet(&packet, Instant::now());
        assert_eq!(connection.take_received().unwrap(), b"GET / HTTP/1.1\r\n");
        // The ACK for the data is owed.
        let ack = connection.poll_transmit(Instant::now()).unwrap();
        assert_eq!(parse_segment(&ack).unwrap().flags & FLAG_ACK, FLAG_ACK);

        // Kernel -> device.
        assert_eq!(connection.enqueue(b"HTTP/1.1 200 OK\r\n"), 17);
        let response = connection.poll_transmit(Instant::now()).unwrap();
        let parsed = parse_segment(&response).unwrap();
        assert_eq!(parsed.payload, b"HTTP/1.1 200 OK\r\n");
        assert_eq!(parsed.flags & FLAG_ACK, FLAG_ACK);
        assert_eq!(connection.take_received(), None);
    }

    #[test]
    fn limited_buffer_accounts_for_in_flight_bytes_until_acked() {
        let syn_bytes = syn_packet(1, Some(1460));
        let syn = parse_segment(&syn_bytes).unwrap();
        let mut connection = ServerTcp::accept_with_buffer_limit(config(), &syn, Some(4096));
        let device_seq = permissive_peer(&mut connection);
        assert_eq!(connection.advertised_window(false), 4096);
        assert_eq!(connection.enqueue(&[42; 8192]), 4096);
        let sent = connection.poll_transmit(Instant::now()).unwrap();
        let sent = parse_segment(&sent).unwrap();
        assert_eq!(connection.send_capacity(), 0);
        connection.on_segment(IncomingSegment {
            seq: device_seq,
            ack: sent.seq + sent.payload.len() as u32,
            flags: FLAG_ACK,
            window: 65_535,
            payload: Vec::new(),
        }, Instant::now());
        assert_eq!(connection.send_capacity(), sent.payload.len());
    }

    #[tokio::test]
    async fn upstream_read_leaves_excess_data_upstream_until_the_queue_drains() {
        let syn = syn_packet(1, Some(1460));
        let mut connection = ServerTcp::accept(config(), &parse_segment(&syn).unwrap());
        let seq = permissive_peer(&mut connection);
        assert_eq!(connection.enqueue(&vec![0; SEND_BUFFER - 3]), SEND_BUFFER - 3);

        let mut upstream = b"hello".as_slice();
        let read = crate::tunnel::read_into_tcp(&mut upstream, &mut connection, 16 * 1024)
            .await
            .unwrap();
        assert_eq!(read, 3);
        assert_eq!(upstream, b"lo");
        assert!(!connection.can_accept());

        connection.poll_transmit(Instant::now()).expect("data");
        let read = crate::tunnel::read_into_tcp(&mut upstream, &mut connection, 16 * 1024)
            .await
            .unwrap();
        assert_eq!(read, 2);
        assert!(upstream.is_empty());

        let now = Instant::now();
        let ack = |ack| IncomingSegment {
            seq, ack, flags: FLAG_ACK, window: u16::MAX, payload: Vec::new(),
        };
        let first_end = connection.snd_nxt;
        connection.on_segment(ack(first_end), now);
        assert_eq!(connection.send_queue.capacity(), SEND_BUFFER);
        while connection.poll_transmit(now).is_some() {}
        assert!(connection.send_queue.is_empty());
        assert_eq!(connection.send_queue.capacity(), SEND_BUFFER);
        let end = connection.snd_nxt;
        connection.on_segment(ack(end), now);
        assert_eq!(connection.send_queue.capacity(), 0);
        assert_eq!(connection.enqueue(b"next response"), 13);
        let response = connection.poll_transmit(now).unwrap();
        assert_eq!(parse_segment(&response).unwrap().payload, b"next response");
    }

    #[test]
    fn pure_window_update_resumes_transmission_after_zero_window() {
        let cfg = config();
        let syn = syn_packet(1, Some(cfg.mss));
        let mut connection = ServerTcp::accept(cfg, &parse_segment(&syn).unwrap());
        let seq = permissive_peer(&mut connection);
        let ack = connection.snd_una;
        let window_update = |seq, window| {
            build_tcp_packet(
                cfg.remote, cfg.local, cfg.remote_port, cfg.local_port, seq, ack, FLAG_ACK,
                window, None, &[], cfg.hop_limit,
            )
            .unwrap()
        };
        let now = Instant::now();
        connection.on_packet(&window_update(seq, 0), now);
        assert_eq!(connection.enqueue(b"resume"), 6);
        assert!(connection.poll_transmit(now).is_none());
        let probe_at = connection.next_timer().expect("zero window probe timer");
        assert_eq!(probe_at, now + INITIAL_RTO);
        connection.on_timer(probe_at);
        let probe = connection.poll_transmit(probe_at).expect("window probe");
        let probe = parse_segment(&probe).unwrap();
        assert_eq!(probe.seq, ack.wrapping_sub(1));
        assert_eq!(probe.flags, FLAG_ACK);
        assert!(probe.payload.is_empty());
        assert_eq!(connection.next_timer(), Some(probe_at + INITIAL_RTO * 2));

        connection.on_packet(&window_update(seq, 4096), probe_at);
        connection.on_packet(&window_update(seq.wrapping_sub(1), 0), probe_at);
        assert!(connection.next_timer().is_none());
        let packet = connection.poll_transmit(probe_at).expect("the device reopened its window");
        assert_eq!(parse_segment(&packet).unwrap().payload, b"resume");
    }

    #[test]
    fn acknowledging_payload_alone_cannot_acknowledge_the_fin() {
        let cfg = config();
        let syn = syn_packet(1, Some(cfg.mss));
        let mut connection = ServerTcp::accept(cfg, &parse_segment(&syn).unwrap());
        let seq = permissive_peer(&mut connection);
        let now = Instant::now();
        assert_eq!(connection.enqueue(b"last"), 4);
        connection.shutdown();
        let data = connection.poll_transmit(now).unwrap();
        assert_eq!(parse_segment(&data).unwrap().payload, b"last");
        let fin = connection.poll_transmit(now).unwrap();
        let fin = parse_segment(&fin).unwrap();
        assert_ne!(fin.flags & FLAG_FIN, 0);
        let ack_data = build_tcp_packet(
            cfg.remote, cfg.local, cfg.remote_port, cfg.local_port, seq, fin.seq,
            FLAG_ACK, u16::MAX, None, &[], cfg.hop_limit,
        )
        .unwrap();
        connection.on_packet(&ack_data, now);
        assert_eq!(connection.state(), ServerState::FinWait);
        let deadline = connection.next_timer().expect("the FIN is still pending");
        connection.on_timer(deadline);
        let retry = connection.poll_transmit(deadline).unwrap();
        let retry = parse_segment(&retry).unwrap();
        assert_eq!((retry.seq, retry.flags), (fin.seq, fin.flags));
    }

    #[test]
    fn device_fin_ends_the_write_side_and_app_fin_closes() {
        let syn_bytes = syn_packet(1, None);
        let syn = parse_segment(&syn_bytes).unwrap();
        let mut connection = ServerTcp::accept(config(), &syn);
        let device_seq = permissive_peer(&mut connection);
        let fin = build_segment(
            config().remote,
            config().local,
            config().remote_port,
            config().local_port,
            device_seq,
            connection.snd_una,
            FLAG_FIN | FLAG_ACK,
            65_535,
            None,
            &[],
        );
        let packet = ipstack::build_packet(
            config().remote,
            config().local,
            ipstack::IPPROTO_TCP,
            &fin,
            64,
        )
        .unwrap();
        connection.on_packet(&packet, Instant::now());
        assert_eq!(connection.state(), ServerState::CloseWait);
        assert!(connection.peer_closed());
        // The device closed its direction, so the upstream write half is done
        // even before the application half-closes.
        assert!(connection.write_side_closed());
        connection.shutdown();
        assert!(connection.write_side_closed());
        // The ACK for the device FIN is owed first, then our FIN.
        let mut fin = None;
        for _ in 0..4 {
            let Some(packet) = connection.poll_transmit(Instant::now()) else {
                break;
            };
            let segment = parse_segment(&packet).unwrap();
            if segment.flags & FLAG_FIN != 0 {
                fin = Some((segment.seq, segment.ack));
                break;
            }
        }
        let (fin_seq, fin_ack) = fin.expect("our FIN is emitted");
        assert_eq!(connection.state(), ServerState::LastAck);
        // Acknowledge our FIN: the connection is done.
        let ack = build_segment(
            config().remote,
            config().local,
            config().remote_port,
            config().local_port,
            fin_ack,
            fin_seq.wrapping_add(1),
            FLAG_ACK,
            65_535,
            None,
            &[],
        );
        let packet = ipstack::build_packet(
            config().remote,
            config().local,
            ipstack::IPPROTO_TCP,
            &ack,
            64,
        )
        .unwrap();
        connection.on_packet(&packet, Instant::now());
        assert_eq!(connection.state(), ServerState::Closed);
        assert!(connection.finished());
    }

    #[test]
    fn reset_is_emitted_once_for_a_dial_failure() {
        let syn_bytes = syn_packet(1, None);
        let syn = parse_segment(&syn_bytes).unwrap();
        let mut connection = ServerTcp::accept(config(), &syn);
        permissive_peer(&mut connection);
        connection.reset();
        let packet = connection.poll_transmit(Instant::now()).expect("RST");
        assert_eq!(parse_segment(&packet).unwrap().flags & FLAG_RST, FLAG_RST);
        assert!(connection.poll_transmit(Instant::now()).is_none());
        assert!(connection.finished());
    }

    #[test]
    fn retransmission_backs_off_after_the_rto() {
        let syn_bytes = syn_packet(1, None);
        let syn = parse_segment(&syn_bytes).unwrap();
        let mut connection = ServerTcp::accept(config(), &syn);
        let first = connection.poll_transmit(Instant::now()).unwrap();
        // No ACK at all: the same SYN-ACK is retransmitted after the RTO.
        connection.on_timer(Instant::now() + Duration::from_millis(900));
        assert!(connection.poll_transmit(Instant::now()).is_none());
        connection.on_timer(Instant::now() + Duration::from_millis(1_100));
        let again = connection
            .poll_transmit(Instant::now())
            .expect("retransmission");
        let (a, b) = (
            parse_segment(&first).unwrap(),
            parse_segment(&again).unwrap(),
        );
        assert_eq!((a.seq, a.ack, a.flags), (b.seq, b.ack, b.flags));
    }

    #[test]
    fn three_duplicate_acks_retransmit_without_waiting_for_the_timer() {
        let syn_bytes = syn_packet(1, Some(1200));
        let syn = parse_segment(&syn_bytes).unwrap();
        let mut connection = ServerTcp::accept(config(), &syn);
        let device_seq = permissive_peer(&mut connection);
        let now = Instant::now();
        assert_eq!(connection.enqueue(&[42; 4800]), 4800);
        let missing = connection.poll_transmit(now).unwrap();
        for _ in 0..3 {
            assert!(connection.poll_transmit(now).is_some());
        }
        let missing = parse_segment(&missing).unwrap();
        let ack = build_tcp_packet(
            config().remote, config().local, config().remote_port, config().local_port,
            device_seq, missing.seq, FLAG_ACK, 65_535, None, &[], 64,
        ).unwrap();
        let soon = now + Duration::from_millis(20);
        for _ in 0..2 {
            connection.on_packet(&ack, soon);
            assert!(connection.poll_transmit(soon).is_none());
        }
        connection.on_packet(&ack, soon);
        let retransmission = connection.poll_transmit(soon).expect("fast retransmit");
        let retransmission = parse_segment(&retransmission).unwrap();
        assert_eq!(retransmission.seq, missing.seq);
        assert_eq!(retransmission.payload, missing.payload);
        connection.on_packet(&ack, soon);
        assert!(connection.poll_transmit(soon).is_none(), "one retransmit per gap");
    }

    #[test]
    fn out_of_order_data_is_acknowledged_without_buffering() {
        let syn_bytes = syn_packet(1, None);
        let syn = parse_segment(&syn_bytes).unwrap();
        let mut connection = ServerTcp::accept(config(), &syn);
        let device_seq = permissive_peer(&mut connection);
        let data = build_segment(
            config().remote,
            config().local,
            config().remote_port,
            config().local_port,
            device_seq.wrapping_add(10),
            connection.snd_una,
            FLAG_ACK | FLAG_PSH,
            65_535,
            None,
            b"late",
        );
        let packet = ipstack::build_packet(
            config().remote,
            config().local,
            ipstack::IPPROTO_TCP,
            &data,
            64,
        )
        .unwrap();
        connection.on_packet(&packet, Instant::now());
        assert!(connection.take_received().is_none());
        // The ACK repeats RCV.NXT (ISS + 1), so the device retransmits.
        let ack = connection.poll_transmit(Instant::now()).unwrap();
        assert_eq!(parse_segment(&ack).unwrap().ack, device_seq);
    }

    #[test]
    fn a_segment_of_another_connection_is_ignored() {
        let syn_bytes = syn_packet(1, None);
        let syn = parse_segment(&syn_bytes).unwrap();
        let mut connection = ServerTcp::accept(config(), &syn);
        permissive_peer(&mut connection);
        let other = build_segment(
            IpAddr::from([198, 18, 0, 3]),
            config().local,
            1234,
            config().local_port,
            1,
            connection.snd_una,
            FLAG_ACK,
            65_535,
            None,
            b"stray",
        );
        let packet = ipstack::build_packet(
            IpAddr::from([198, 18, 0, 3]),
            config().local,
            ipstack::IPPROTO_TCP,
            &other,
            64,
        )
        .unwrap();
        connection.on_packet(&packet, Instant::now());
        assert!(connection.failure().is_none());
        assert!(connection.take_received().is_none());
    }

    #[test]
    fn rtt_estimation_lowers_rto_for_fast_local_tun_and_ignores_retransmits() {
        let syn_bytes = syn_packet(1, Some(1200));
        let syn = parse_segment(&syn_bytes).unwrap();
        let mut connection = ServerTcp::accept(config(), &syn);
        let device_seq = permissive_peer(&mut connection);
        let t0 = Instant::now();
        assert_eq!(connection.enqueue(&[1u8; 2400]), 2400);
        let first_raw = connection.poll_transmit(t0).unwrap();
        let first = parse_segment(&first_raw).unwrap();
        let second_raw = connection.poll_transmit(t0).unwrap();
        let second = parse_segment(&second_raw).unwrap();

        // Acknowledge first segment after a 2 ms local TUN round trip.
        let t1 = t0 + Duration::from_millis(2);
        let ack1 = build_tcp_packet(
            config().remote, config().local, config().remote_port, config().local_port,
            device_seq, first.seq.wrapping_add(first.payload.len() as u32),
            FLAG_ACK, 65_535, None, &[], 64,
        ).unwrap();
        connection.on_packet(&ack1, t1);
        assert_eq!(connection.rto, MIN_RTO);

        // Second segment times out at MIN_RTO (50 ms), not INITIAL_RTO (1 s).
        let t2 = t0 + MIN_RTO;
        connection.on_timer(t2);
        let retry_raw = connection.poll_transmit(t2).unwrap();
        let retry = parse_segment(&retry_raw).unwrap();
        assert_eq!(retry.seq, second.seq);
        assert_eq!(connection.rto, MIN_RTO * 2);

        // Karn's algorithm: acknowledging a retransmitted segment resets RTO to
        // base_rto without folding the retransmission delay into SRTT.
        let t3 = t2 + Duration::from_millis(400);
        let ack2 = build_tcp_packet(
            config().remote, config().local, config().remote_port, config().local_port,
            device_seq, second.seq.wrapping_add(second.payload.len() as u32),
            FLAG_ACK, 65_535, None, &[], 64,
        ).unwrap();
        connection.on_packet(&ack2, t3);
        assert_eq!(connection.rto, MIN_RTO);
    }

    #[test]
    fn partial_ack_in_fast_recovery_retransmits_next_missing_segment() {
        let syn_bytes = syn_packet(1, Some(1200));
        let syn = parse_segment(&syn_bytes).unwrap();
        let mut connection = ServerTcp::accept(config(), &syn);
        let device_seq = permissive_peer(&mut connection);
        let now = Instant::now();
        assert_eq!(connection.enqueue(&[7u8; 6000]), 6000);
        let mut sent = Vec::new();
        while let Some(pkt) = connection.poll_transmit(now) {
            sent.push(parse_segment(&pkt).unwrap().seq);
        }
        assert_eq!(sent.len(), 5);

        // Simulate segments 0 and 1 dropped while 2, 3, 4 arrive -> 3 dup ACKs for sent[0].
        let dup_ack = build_tcp_packet(
            config().remote, config().local, config().remote_port, config().local_port,
            device_seq, sent[0], FLAG_ACK, 65_535, None, &[], 64,
        ).unwrap();
        let soon = now + Duration::from_millis(5);
        for _ in 0..3 {
            connection.on_packet(&dup_ack, soon);
        }
        let r0_raw = connection.poll_transmit(soon).unwrap();
        let r0 = parse_segment(&r0_raw).unwrap();
        assert_eq!(r0.seq, sent[0]);

        // Device receives r0 and sends a partial ACK for sent[1] (still missing sent[1]).
        let partial_ack = build_tcp_packet(
            config().remote, config().local, config().remote_port, config().local_port,
            device_seq, sent[1], FLAG_ACK, 65_535, None, &[], 64,
        ).unwrap();
        connection.on_packet(&partial_ack, soon + Duration::from_millis(2));
        let r1_raw = connection.poll_transmit(soon + Duration::from_millis(2)).unwrap();
        let r1 = parse_segment(&r1_raw).unwrap();
        assert_eq!(r1.seq, sent[1], "NewReno partial ACK must immediately retransmit next gap");
    }

    #[test]
    fn egress_backpressure_pauses_data_while_allowing_acks() {
        let syn_bytes = syn_packet(1, Some(1200));
        let syn = parse_segment(&syn_bytes).unwrap();
        let mut connection = ServerTcp::accept(config(), &syn);
        let device_seq = permissive_peer(&mut connection);
        let now = Instant::now();

        // Device sends data -> our ACK is pending; upstream also queues data.
        let inbound = build_tcp_packet(
            config().remote, config().local, config().remote_port, config().local_port,
            device_seq, connection.snd_una, FLAG_ACK | FLAG_PSH, 65_535, None, b"ping", 64,
        ).unwrap();
        connection.on_packet(&inbound, now);
        assert_eq!(connection.enqueue(&[9u8; 2400]), 2400);
        assert!(connection.has_pending_data());

        // Under backpressure, the pure ACK goes out but stream data stays queued.
        let ack_raw = connection.poll_transmit_with_data(now, false).unwrap();
        let ack = parse_segment(&ack_raw).unwrap();
        assert_eq!(ack.flags & FLAG_ACK, FLAG_ACK);
        assert!(ack.payload.is_empty());
        assert!(connection.poll_transmit_with_data(now, false).is_none());
        assert!(connection.has_pending_data());

        // Once capacity returns, all 2400 queued bytes transmit cleanly.
        let mut sent = 0;
        while let Some(pkt) = connection.poll_transmit_with_data(now, true) {
            sent += parse_segment(&pkt).unwrap().payload.len();
        }
        assert_eq!(sent, 2400);
        assert!(!connection.has_pending_data());
    }
}
