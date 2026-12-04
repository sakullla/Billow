//! mKCP (`transport/mkcp`, the KCP transport used by VMess `network: mkcp`).
//!
//! Each UDP datagram carries exactly one KCP segment. The segment stream is
//! optionally prefixed with a camouflage header (`srtp`, `utp`, `wechat-video`,
//! `dtls`, `wireguard`) and authenticated with either the pinned
//! `simpleAuthenticator` (FNV-1a checksum + length, no key) or, when `seed` is
//! set, AES-128-GCM keyed by `SHA-256(seed)[..16]`.
//!
//! The state machine is a direct translation of the pinned `conn.go` subset a
//! client needs: the send window with retransmission, ACK assembly, receive
//! reordering, the ping/terminate commands and the RTT estimator. Congestion
//! control follows the pinned `congestion` flag. The worker owns a blocking
//! UDP socket or exchanges datagrams with an async relay when a dialer is set.

use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::mpsc as blocking_mpsc;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use bytes::Bytes;
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::mpsc;
use tokio::time::{self, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use crate::proxies::{MkcpOptions, Proxy};

use super::tls::ClientTls;
use super::udp::{MAX_DATAGRAM, PacketTransport};
use super::{BoxStream, DialError, handshake};

/// The blocking packet transport for mKCP over UDP. `recv` returns
/// `WouldBlock` on its short poll timeout so the worker can still flush.
pub trait PacketIo: Send {
    fn send(&mut self, packet: Vec<u8>) -> io::Result<()>;
    fn recv(&mut self, buffer: &mut [u8]) -> io::Result<usize>;
}

struct UdpIo {
    socket: UdpSocket,
}

impl PacketIo for UdpIo {
    fn send(&mut self, packet: Vec<u8>) -> io::Result<()> {
        self.socket.send(&packet).map(|_| ())
    }

    fn recv(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.socket.recv(buffer)
    }
}

const RELAY_QUEUE: usize = 64;
const RECEIVE_TIMEOUT: Duration = Duration::from_millis(50);
const APP_WRITE_BUFFER: usize = 64 * 1024;

/// Keep the async relay on its runtime and give the KCP worker bounded
/// queues. Packet loss when a queue fills is recovered by KCP.
struct RelayedIo {
    outgoing: mpsc::Sender<Vec<u8>>,
    incoming: blocking_mpsc::Receiver<io::Result<Vec<u8>>>,
    task: tokio::task::JoinHandle<()>,
}

impl RelayedIo {
    fn new(mut transport: PacketTransport, timeout: Duration) -> Self {
        let (outgoing, mut writes) = mpsc::channel::<Vec<u8>>(RELAY_QUEUE);
        let (reads, incoming) = blocking_mpsc::sync_channel(RELAY_QUEUE);
        let task = tokio::spawn(async move {
            let mut buffer = vec![0; MAX_DATAGRAM];
            let error = loop {
                tokio::select! {
                    packet = writes.recv() => {
                        let Some(packet) = packet else { return };
                        match tokio::time::timeout(timeout, transport.send(&packet)).await {
                            Ok(Ok(())) => {}
                            Ok(Err(error)) => break error,
                            Err(error) => break io::Error::new(io::ErrorKind::TimedOut, error),
                        }
                    }
                    result = transport.recv(&mut buffer) => match result {
                        Ok(read) => {
                            if let Err(blocking_mpsc::TrySendError::Disconnected(_)) =
                                reads.try_send(Ok(buffer[..read].to_vec()))
                            {
                                return;
                            }
                        }
                        Err(error) => break error,
                    }
                }
            };
            let _ = reads.try_send(Err(error));
        });
        Self { outgoing, incoming, task }
    }
}

impl Drop for RelayedIo {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl PacketIo for RelayedIo {
    fn send(&mut self, packet: Vec<u8>) -> io::Result<()> {
        self.outgoing.try_send(packet).map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock,
            mpsc::error::TrySendError::Closed(_) => io::ErrorKind::BrokenPipe,
        }).map_err(io::Error::from)
    }

    fn recv(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let packet = self.incoming.recv_timeout(RECEIVE_TIMEOUT).map_err(|error| match error {
            blocking_mpsc::RecvTimeoutError::Timeout => io::ErrorKind::WouldBlock,
            blocking_mpsc::RecvTimeoutError::Disconnected => io::ErrorKind::BrokenPipe,
        })??;
        let count = packet.len().min(buffer.len());
        buffer[..count].copy_from_slice(&packet[..count]);
        Ok(count)
    }
}

const DATA_OVERHEAD: usize = 18;
const COMMAND_ACK: u8 = 0;
const COMMAND_DATA: u8 = 1;
const COMMAND_TERMINATE: u8 = 2;
const COMMAND_PING: u8 = 3;
const OPTION_CLOSE: u8 = 1;

/// The runtime knobs `MkcpOptions` resolves to (pinned `Config` defaults).
#[derive(Debug)]
struct Config {
    mtu: u32,
    tti: u32,
    uplink_capacity: u32,
    downlink_capacity: u32,
    congestion: bool,
    write_buffer: u32,
    read_buffer: u32,
}

impl Config {
    fn new(options: &MkcpOptions) -> Config {
        Config {
            mtu: if options.mtu == 0 { 1350 } else { options.mtu },
            tti: if options.tti == 0 { 50 } else { options.tti },
            uplink_capacity: if options.uplink_capacity == 0 {
                5
            } else {
                options.uplink_capacity
            },
            downlink_capacity: if options.downlink_capacity == 0 {
                20
            } else {
                options.downlink_capacity
            },
            congestion: options.congestion,
            write_buffer: if options.write_buffer == 0 {
                2 * 1024 * 1024
            } else {
                options.write_buffer
            },
            read_buffer: if options.read_buffer == 0 {
                2 * 1024 * 1024
            } else {
                options.read_buffer
            },
        }
    }

    fn sending_in_flight(&self) -> u32 {
        (self.uplink_capacity * 1024 * 1024 / self.mtu / (1000 / self.tti)).max(8)
    }

    fn receiving_in_flight(&self) -> u32 {
        (self.downlink_capacity * 1024 * 1024 / self.mtu / (1000 / self.tti)).max(8)
    }

    fn sending_buffer(&self) -> u32 {
        self.write_buffer / self.mtu
    }

    fn receive_slots(&self) -> u32 {
        self.receiving_in_flight()
            .min((self.read_buffer / self.mtu).max(1))
    }
}

/// Packet-level header of the pinned `header.go`.
#[derive(Debug, Clone)]
enum Header {
    None,
    Srtp { number: u16 },
    Utp { connection: u16 },
    Wechat { sequence: u32 },
    Dtls { epoch: u16, length: u16, sequence: u32 },
    Wireguard,
}

impl Header {
    fn new(name: &str) -> Header {
        let mut random = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut random);
        let value = u16::from_be_bytes([random[0], random[1]]);
        match name.to_ascii_lowercase().as_str() {
            "srtp" => Header::Srtp { number: value },
            "utp" => Header::Utp { connection: value },
            "wechat-video" | "wechat" => Header::Wechat {
                sequence: u32::from(value),
            },
            "dtls" => Header::Dtls {
                epoch: value,
                length: 17,
                sequence: 0,
            },
            "wireguard" => Header::Wireguard,
            _ => Header::None,
        }
    }

    fn size(&self) -> usize {
        match self {
            Header::None => 0,
            Header::Srtp { .. } | Header::Utp { .. } | Header::Wireguard => 4,
            Header::Wechat { .. } | Header::Dtls { .. } => 13,
        }
    }

    fn serialize(&mut self, out: &mut Vec<u8>) {
        match self {
            Header::None => {}
            Header::Srtp { number } => {
                *number = number.wrapping_add(1);
                out.extend_from_slice(&0xb5e8u16.to_be_bytes());
                out.extend_from_slice(&number.to_be_bytes());
            }
            Header::Utp { connection } => {
                out.extend_from_slice(&connection.to_be_bytes());
                out.push(1);
                out.push(0);
            }
            Header::Wechat { sequence } => {
                *sequence = sequence.wrapping_add(1);
                out.push(0xa1);
                out.push(0x08);
                out.extend_from_slice(&sequence.to_be_bytes());
                out.extend_from_slice(&[0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
            }
            Header::Dtls {
                epoch,
                length,
                sequence,
            } => {
                out.push(23);
                out.push(254);
                out.push(253);
                out.extend_from_slice(&epoch.to_be_bytes());
                out.push(0);
                out.push(0);
                out.extend_from_slice(&sequence.to_be_bytes());
                *sequence = sequence.wrapping_add(1);
                out.extend_from_slice(&length.to_be_bytes());
                *length = length.wrapping_add(17);
                if *length > 100 {
                    *length = length.wrapping_sub(50);
                }
            }
            Header::Wireguard => out.extend_from_slice(&[0x04, 0x00, 0x00, 0x00]),
        }
    }
}

/// The pinned `simpleAuthenticator` or seed-derived AES-128-GCM.
#[derive(Clone)]
enum Security {
    Simple,
    AesGcm(Box<Aes128Gcm>),
}

impl Security {
    fn new(seed: &str) -> Security {
        if seed.is_empty() {
            return Security::Simple;
        }
        let digest = Sha256::digest(seed.as_bytes());
        let key = aes_gcm::Key::<Aes128Gcm>::from_slice(&digest[..16]);
        Security::AesGcm(Box::new(Aes128Gcm::new(key)))
    }

    fn overhead(&self) -> usize {
        match self {
            Security::Simple => 6,
            Security::AesGcm(_) => 16,
        }
    }

    fn seal(&self, payload: &[u8]) -> Vec<u8> {
        match self {
            Security::Simple => {
                let mut out = Vec::with_capacity(6 + payload.len());
                out.extend_from_slice(&[0, 0, 0, 0]);
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                out.extend_from_slice(payload);
                let checksum = fnv1a32(&out[4..]);
                out[..4].copy_from_slice(&checksum.to_be_bytes());
                // The pinned writer pads to a 4-byte boundary for the XOR
                // chain but returns the unpadded length.
                let dst_len = out.len();
                let padding = 4 - dst_len % 4;
                if padding != 4 {
                    out.resize(dst_len + padding, 0);
                    xorfwd(&mut out);
                    out.truncate(dst_len);
                } else {
                    xorfwd(&mut out);
                }
                out
            }
            Security::AesGcm(gcm) => {
                let mut nonce = [0u8; 12];
                rand::thread_rng().fill_bytes(&mut nonce);
                let sealed = gcm
                    .encrypt(Nonce::from_slice(&nonce), Payload { msg: payload, aad: &[] })
                    .expect("AES-GCM encryption cannot fail for a valid key");
                let mut out = Vec::with_capacity(12 + sealed.len());
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&sealed);
                out
            }
        }
    }

    fn open(&self, ciphertext: &[u8]) -> Option<Vec<u8>> {
        match self {
            Security::Simple => {
                let mut data = ciphertext.to_vec();
                let dst_len = data.len();
                let padding = 4 - dst_len % 4;
                if padding != 4 {
                    data.resize(dst_len + padding, 0);
                    xorbkd(&mut data);
                    data.truncate(dst_len);
                } else {
                    xorbkd(&mut data);
                }
                if data.len() < 6 {
                    return None;
                }
                let checksum = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                if checksum != fnv1a32(&data[4..]) {
                    return None;
                }
                let length = u16::from_be_bytes([data[4], data[5]]) as usize;
                if data.len() - 6 != length {
                    return None;
                }
                Some(data[6..].to_vec())
            }
            Security::AesGcm(gcm) => {
                if ciphertext.len() < 12 + 16 {
                    return None;
                }
                gcm.decrypt(
                    Nonce::from_slice(&ciphertext[..12]),
                    Payload {
                        msg: &ciphertext[12..],
                        aad: &[],
                    },
                )
                .ok()
            }
        }
    }
}

fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    for byte in data {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn xorfwd(data: &mut [u8]) {
    for index in 4..data.len() {
        data[index] ^= data[index - 4];
    }
}

fn xorbkd(data: &mut [u8]) {
    for index in (4..data.len()).rev() {
        data[index] ^= data[index - 4];
    }
}

#[derive(Debug, Clone)]
struct DataSegment {
    conv: u16,
    option: u8,
    timestamp: u32,
    number: u32,
    sending_next: u32,
    payload: Vec<u8>,
    timeout: u32,
    transmit: u32,
    accelerated: bool,
}

#[derive(Debug, Clone)]
struct AckSegment {
    conv: u16,
    option: u8,
    receiving_window: u32,
    receiving_next: u32,
    timestamp: u32,
    numbers: Vec<u32>,
}

#[derive(Debug, Clone)]
struct CmdSegment {
    conv: u16,
    cmd: u8,
    option: u8,
    sending_next: u32,
    receiving_next: u32,
    peer_rto: u32,
}

#[derive(Debug, Clone)]
enum Segment {
    Data(DataSegment),
    Ack(AckSegment),
    Cmd(CmdSegment),
}

fn read_segments(mut data: &[u8]) -> Vec<Segment> {
    let mut out = Vec::new();
    while data.len() >= 4 {
        let conv = u16::from_be_bytes([data[0], data[1]]);
        let command = data[2];
        let option = data[3];
        data = &data[4..];
        match command {
            COMMAND_DATA => {
                if data.len() < 14 {
                    break;
                }
                let length =
                    u16::from_be_bytes([data[12], data[13]]) as usize;
                if data.len() < 14 + length {
                    break;
                }
                out.push(Segment::Data(DataSegment {
                    conv,
                    option,
                    timestamp: u32::from_be_bytes([data[0], data[1], data[2], data[3]]),
                    number: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
                    sending_next: u32::from_be_bytes([
                        data[8], data[9], data[10], data[11],
                    ]),
                    payload: data[14..14 + length].to_vec(),
                    timeout: 0,
                    transmit: 0,
                    accelerated: false,
                }));
                data = &data[14 + length..];
            }
            COMMAND_ACK => {
                if data.len() < 13 {
                    break;
                }
                let count = data[12] as usize;
                if data.len() < 13 + count * 4 {
                    break;
                }
                let mut numbers = Vec::with_capacity(count);
                for index in 0..count {
                    let at = 13 + index * 4;
                    numbers.push(u32::from_be_bytes([
                        data[at],
                        data[at + 1],
                        data[at + 2],
                        data[at + 3],
                    ]));
                }
                out.push(Segment::Ack(AckSegment {
                    conv,
                    option,
                    receiving_window: u32::from_be_bytes([data[0], data[1], data[2], data[3]]),
                    receiving_next: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
                    timestamp: u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
                    numbers,
                }));
                data = &data[13 + count * 4..];
            }
            _ => {
                if data.len() < 12 {
                    break;
                }
                out.push(Segment::Cmd(CmdSegment {
                    conv,
                    cmd: command,
                    option,
                    sending_next: u32::from_be_bytes([data[0], data[1], data[2], data[3]]),
                    receiving_next: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
                    peer_rto: u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
                }));
                data = &data[12..];
            }
        }
    }
    out
}

fn serialize(segment: &Segment) -> Vec<u8> {
    match segment {
        Segment::Data(data) => {
            let mut out = Vec::with_capacity(18 + data.payload.len());
            out.extend_from_slice(&data.conv.to_be_bytes());
            out.extend_from_slice(&[COMMAND_DATA, data.option]);
            out.extend_from_slice(&data.timestamp.to_be_bytes());
            out.extend_from_slice(&data.number.to_be_bytes());
            out.extend_from_slice(&data.sending_next.to_be_bytes());
            out.extend_from_slice(&(data.payload.len() as u16).to_be_bytes());
            out.extend_from_slice(&data.payload);
            out
        }
        Segment::Ack(ack) => {
            let mut out = Vec::with_capacity(17 + ack.numbers.len() * 4);
            out.extend_from_slice(&ack.conv.to_be_bytes());
            out.extend_from_slice(&[COMMAND_ACK, ack.option]);
            out.extend_from_slice(&ack.receiving_window.to_be_bytes());
            out.extend_from_slice(&ack.receiving_next.to_be_bytes());
            out.extend_from_slice(&ack.timestamp.to_be_bytes());
            out.push(ack.numbers.len() as u8);
            for number in &ack.numbers {
                out.extend_from_slice(&number.to_be_bytes());
            }
            out
        }
        Segment::Cmd(cmd) => {
            let mut out = Vec::with_capacity(16);
            out.extend_from_slice(&cmd.conv.to_be_bytes());
            out.extend_from_slice(&[cmd.cmd, cmd.option]);
            out.extend_from_slice(&cmd.sending_next.to_be_bytes());
            out.extend_from_slice(&cmd.receiving_next.to_be_bytes());
            out.extend_from_slice(&cmd.peer_rto.to_be_bytes());
            out
        }
    }
}

#[derive(Debug)]
struct AckItem {
    timestamp: u32,
    next_flush: u32,
}

/// Share the reorder buffer with the reader. Bytes stay charged to the
/// window until the application reads them, including after the worker exits.
#[derive(Default)]
struct Received {
    packets: HashMap<u32, Vec<u8>>,
    bytes: usize,
    next_received: u32,
    next_read: u32,
    offset: usize,
    closed: bool,
    reader: Option<Waker>,
}

impl Received {
    fn insert(&mut self, number: u32, payload: Vec<u8>, slots: u32, capacity: usize) -> bool {
        if number.wrapping_sub(self.next_read) >= slots {
            return false;
        }
        if self.packets.contains_key(&number) {
            return true;
        }
        // Always leave a path for the packet that unblocks the reader, even
        // if the peer's datagram exceeds our available byte allowance.
        if number != self.next_read && payload.len() > capacity.saturating_sub(self.bytes) {
            return false;
        }
        self.bytes += payload.len();
        self.packets.insert(number, payload);
        while self.packets.contains_key(&self.next_received) {
            self.next_received = self.next_received.wrapping_add(1);
        }
        true
    }

    fn read(&mut self, cx: &Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        while let Some(payload) = self.packets.get(&self.next_read) {
            let count = (payload.len() - self.offset).min(buf.remaining());
            buf.put_slice(&payload[self.offset..self.offset + count]);
            self.offset += count;
            if self.offset == payload.len() {
                // A partial read still retains its original Vec allocation.
                self.bytes -= payload.len();
                self.packets.remove(&self.next_read);
                self.next_read = self.next_read.wrapping_add(1);
                self.offset = 0;
            }
            if buf.remaining() == 0 {
                break;
            }
        }
        if buf.filled().len() != before || self.closed {
            return Poll::Ready(Ok(()));
        }
        self.reader = Some(cx.waker().clone());
        Poll::Pending
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Active,
    ReadyToClose,
    PeerClosed,
    Terminating,
    PeerTerminating,
    Terminated,
}

struct Worker {
    cfg: Config,
    conv: u16,
    created: Instant,
    header: Header,
    security: Security,

    send_window: Vec<DataSegment>,
    send_next: u32,
    first_unacked: u32,
    remote_recv_win: u32,
    total_in_flight: u32,
    control_window: u32,
    first_unacked_updated: bool,

    incoming: Arc<Mutex<Received>>,
    advertised_window: u32,
    ack_list: HashMap<u32, AckItem>,
    ack_dirty: bool,

    rto: u32,
    srtt: u32,
    rtt_variation: u32,
    min_rtt: u32,
    rto_updated: u32,

    state: State,
    state_begin: u32,
    last_incoming: u32,
    last_ping: u32,
}

impl Worker {
    fn new(options: &MkcpOptions, conv: u16) -> Self {
        let cfg = Config::new(options);
        let min_rtt = cfg.tti;
        let control_window = cfg.sending_in_flight();
        let advertised_window = cfg.receive_slots();
        Self {
            cfg,
            conv,
            created: Instant::now(),
            header: Header::new(&options.header),
            security: Security::new(&options.seed),
            send_window: Vec::new(),
            send_next: 0,
            first_unacked: 0,
            remote_recv_win: 32,
            total_in_flight: 0,
            control_window,
            first_unacked_updated: false,
            incoming: Arc::new(Mutex::new(Received::default())),
            advertised_window,
            ack_list: HashMap::new(),
            ack_dirty: false,
            rto: 100,
            srtt: 0,
            rtt_variation: 0,
            min_rtt,
            rto_updated: 0,
            state: State::Active,
            state_begin: 0,
            last_incoming: 0,
            last_ping: 0,
        }
    }

    fn elapsed(&self) -> u32 {
        self.created.elapsed().as_millis() as u32
    }

    fn write_chunk_len(&self) -> usize {
        (self.cfg.mtu as usize)
            .saturating_sub(self.security.overhead() + self.header.size() + DATA_OVERHEAD)
            .clamp(576, APP_WRITE_BUFFER)
    }

    fn can_queue_data(&self) -> bool {
        self.state == State::Active && self.send_window.len() < self.cfg.sending_buffer().max(1) as usize
    }

    fn poll_app_writes(
        &mut self,
        writes: &mut DuplexStream,
        buffer: &mut [u8],
        mut budget: usize,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let initial_budget = budget;
        while self.can_queue_data() && budget > 0 {
            let chunk = buffer.len().min(budget);
            let mut read = ReadBuf::new(&mut buffer[..chunk]);
            match Pin::new(&mut *writes).poll_read(cx, &mut read) {
                Poll::Pending if budget == initial_budget => return Poll::Pending,
                Poll::Pending => break,
                Poll::Ready(result) => result?,
            }
            let payload = read.filled();
            if payload.is_empty() {
                self.set_state(State::ReadyToClose);
                break;
            }
            self.send_window.push(DataSegment {
                conv: self.conv,
                option: 0,
                timestamp: 0,
                number: self.send_next,
                sending_next: self.first_unacked,
                payload: payload.to_vec(),
                timeout: 0,
                transmit: 0,
                accelerated: false,
            });
            self.send_next = self.send_next.wrapping_add(1);
            budget -= payload.len();
        }
        Poll::Ready(Ok(()))
    }

    fn set_state(&mut self, state: State) {
        if self.state == state {
            return;
        }
        self.state = state;
        self.state_begin = self.elapsed();
        if matches!(
            state,
            State::ReadyToClose
                | State::PeerClosed
                | State::Terminating
                | State::PeerTerminating
                | State::Terminated
        ) {
            if matches!(
                state,
                State::PeerClosed | State::Terminating | State::PeerTerminating | State::Terminated
            ) {
                self.send_window.clear();
            }
        }
    }

    fn input(&mut self, segments: Vec<Segment>) {
        if segments.is_empty() || self.state == State::Terminated {
            return;
        }
        let current = self.elapsed();
        self.last_incoming = current;
        for segment in segments {
            let conv = match &segment {
                Segment::Data(data) => data.conv,
                Segment::Ack(ack) => ack.conv,
                Segment::Cmd(cmd) => cmd.conv,
            };
            if conv != self.conv {
                break;
            }
            match segment {
                Segment::Data(data) => {
                    self.handle_option(data.option);
                    self.process_sending_next(data.sending_next);
                    self.receive_data(data);
                }
                Segment::Ack(ack) => {
                    self.handle_option(ack.option);
                    if ack.receiving_window > self.remote_recv_win {
                        self.remote_recv_win = ack.receiving_window;
                    }
                    self.process_receiving_next(ack.receiving_next);
                    if ack.numbers.is_empty() {
                        continue;
                    }
                    let mut max_ack = 0;
                    let mut max_removed = false;
                    for number in ack.numbers {
                        let removed = self.process_ack(number);
                        if max_ack < number {
                            max_ack = number;
                            max_removed = removed;
                        }
                    }
                    if max_removed {
                        self.accelerate_retransmission(max_ack, ack.timestamp);
                        let rtt = current.wrapping_sub(ack.timestamp);
                        if rtt < 10_000 {
                            self.update_rtt(rtt);
                        }
                    }
                }
                Segment::Cmd(cmd) => {
                    self.handle_option(cmd.option);
                    if cmd.cmd == COMMAND_TERMINATE {
                        match self.state {
                            State::Active | State::PeerClosed => {
                                self.set_state(State::PeerTerminating)
                            }
                            State::ReadyToClose => self.set_state(State::Terminating),
                            State::Terminating => self.set_state(State::Terminated),
                            _ => {}
                        }
                    }
                    self.process_receiving_next(cmd.receiving_next);
                    self.process_sending_next(cmd.sending_next);
                    self.update_peer_rto(cmd.peer_rto);
                    self.ack_dirty |= cmd.cmd == COMMAND_PING;
                }
            }
        }
    }

    fn handle_option(&mut self, option: u8) {
        if option & OPTION_CLOSE != 0 {
            match self.state {
                State::ReadyToClose => self.set_state(State::Terminating),
                State::Active => self.set_state(State::PeerClosed),
                _ => {}
            }
        }
    }

    fn receive_data(&mut self, data: DataSegment) {
        let wake = {
            let mut incoming = self.incoming.lock().expect("mKCP receive buffer");
            let prior_next = incoming.next_received;
            if !incoming.insert(
                data.number,
                data.payload,
                self.cfg.receive_slots(),
                self.cfg.read_buffer as usize,
            ) {
                return;
            }
            if incoming.next_received != prior_next {
                incoming.reader.take()
            } else {
                None
            }
        };
        self.ack_list.entry(data.number).or_insert(AckItem {
            timestamp: data.timestamp,
            next_flush: 0,
        });
        if let Some(waker) = wake {
            waker.wake();
        }
    }

    fn process_sending_next(&mut self, next: u32) {
        self.ack_list.retain(|number, _| number.wrapping_sub(next) <= 0x7fff_ffff);
    }

    fn process_receiving_next(&mut self, next: u32) {
        self.send_window.retain(|segment| segment.number >= next);
        self.update_first_unacked();
    }

    fn process_ack(&mut self, number: u32) -> bool {
        if number.wrapping_sub(self.first_unacked) > 0x7fff_ffff
            || number.wrapping_sub(self.send_next) < 0x7fff_ffff
        {
            return false;
        }
        if let Some(index) = self.send_window.iter().position(|segment| segment.number == number) {
            self.send_window.remove(index);
            self.total_in_flight = self.total_in_flight.saturating_sub(1);
            self.update_first_unacked();
            return true;
        }
        false
    }

    fn update_first_unacked(&mut self) {
        let first = self
            .send_window
            .first()
            .map_or(self.send_next, |segment| segment.number);
        self.first_unacked_updated |= self.first_unacked != first;
        self.first_unacked = first;
    }

    fn accelerate_retransmission(&mut self, acknowledged: u32, timestamp: u32) {
        let reduction = self.rto / 3;
        if reduction == 0 {
            return;
        }
        for segment in &mut self.send_window {
            let distance = acknowledged.wrapping_sub(segment.number);
            if distance == 0 || distance > 0x7fff_ffff {
                break;
            }
            // A burst of selective ACKs can arrive before the retransmission
            // has crossed the link. Shorten this transmission's timer once.
            if segment.transmit > 0
                && !segment.accelerated
                && timestamp.wrapping_sub(segment.timestamp) <= 0x7fff_ffff
                && segment.timeout > reduction
            {
                segment.timeout -= reduction;
                segment.accelerated = true;
            }
        }
    }

    fn update_rtt(&mut self, rtt: u32) {
        if rtt > 0x7fff_ffff {
            return;
        }
        if self.srtt == 0 {
            self.srtt = rtt;
            self.rtt_variation = rtt / 2;
        } else {
            let delta = if self.srtt > rtt {
                self.srtt - rtt
            } else {
                rtt - self.srtt
            };
            self.rtt_variation = (3 * self.rtt_variation + delta) / 4;
            self.srtt = (7 * self.srtt + rtt) / 8;
            if self.srtt < self.min_rtt {
                self.srtt = self.min_rtt;
            }
        }
        let rto = if self.min_rtt < 4 * self.rtt_variation {
            self.srtt + 4 * self.rtt_variation
        } else {
            self.srtt + self.rtt_variation
        };
        self.rto = rto.min(10_000) * 5 / 4;
        self.rto_updated = self.elapsed();
    }

    fn update_peer_rto(&mut self, rto: u32) {
        let current = self.elapsed();
        if rto == 0 || current.wrapping_sub(self.rto_updated) < 3_000 {
            return;
        }
        self.rto_updated = current;
        self.rto = rto;
    }

    fn flush(&mut self, mut send: impl FnMut(Vec<u8>)) {
        let current = self.elapsed();
        if self.state == State::Terminated {
            return;
        }
        if self.state == State::Active && current.wrapping_sub(self.last_incoming) >= 30_000 {
            self.set_state(State::ReadyToClose);
        }
        if self.state == State::ReadyToClose && self.send_window.is_empty() {
            self.set_state(State::Terminating);
        }
        if self.state == State::Terminating {
            let segment = self.ping(COMMAND_TERMINATE, current);
            send(self.encode(segment));
            if current.wrapping_sub(self.state_begin) > 8_000 {
                self.set_state(State::Terminated);
            }
            return;
        }
        if self.state == State::PeerTerminating && current.wrapping_sub(self.state_begin) > 4_000 {
            self.set_state(State::Terminating);
        }
        if self.state == State::ReadyToClose && current.wrapping_sub(self.state_begin) > 15_000 {
            self.set_state(State::Terminating);
        }
        let mut segments = self.flush_acks(current);
        segments.extend(self.flush_send(current));
        if current.wrapping_sub(self.last_ping) >= 3_000 {
            segments.push(self.ping(COMMAND_PING, current));
        }
        for segment in segments {
            send(self.encode(segment));
        }
    }

    fn flush_acks(&mut self, current: u32) -> Vec<Segment> {
        let (next_received, next_read) = {
            let incoming = self.incoming.lock().expect("mKCP receive buffer");
            (incoming.next_received, incoming.next_read)
        };
        let slots = self.cfg.receive_slots();
        // Receipt advances the cumulative ACK. Reads advance the right edge.
        let limit = next_read.wrapping_add(slots);
        let oldest = next_read.wrapping_sub(slots);
        // Retain a recent selective-ACK history alongside the active window.
        self.ack_list
            .retain(|number, _| number.wrapping_sub(oldest) < slots.saturating_mul(2));
        let window_changed = limit != self.advertised_window;
        if self.ack_list.is_empty() && !self.ack_dirty && !window_changed {
            return Vec::new();
        }
        let mut segments = Vec::new();
        let template = self.new_ack(next_received, limit);
        let mut ack = template.clone();
        for (&number, item) in &mut self.ack_list {
            if item.next_flush > current {
                continue;
            }
            ack.numbers.push(number);
            if item.timestamp.wrapping_sub(ack.timestamp) < 0x7fff_ffff {
                ack.timestamp = item.timestamp;
            }
            item.next_flush = current + (self.rto / 2).max(20);
            if ack.numbers.len() == 128 {
                segments.push(Segment::Ack(ack));
                ack = template.clone();
            }
        }
        if !ack.numbers.is_empty() || (segments.is_empty() && (self.ack_dirty || window_changed)) {
            segments.push(Segment::Ack(ack));
        }
        if !segments.is_empty() {
            self.ack_dirty = false;
            self.advertised_window = limit;
        }
        segments
    }

    fn flush_send(&mut self, current: u32) -> Vec<Segment> {
        if self.send_window.is_empty() {
            if self.first_unacked_updated {
                self.first_unacked_updated = false;
                return vec![self.ping(COMMAND_PING, current)];
            }
            return Vec::new();
        }
        let mut cwnd = self.cfg.sending_in_flight();
        let remote = self.remote_recv_win.wrapping_sub(self.first_unacked);
        if cwnd > remote {
            cwnd = remote;
        }
        if self.cfg.congestion && cwnd > self.control_window {
            cwnd = self.control_window;
        }
        let cwnd = cwnd.saturating_mul(20).max(1);

        let mut lost = 0u32;
        let mut in_flight = 0u32;
        let mut segments = Vec::new();
        for segment in &mut self.send_window {
            // `current - timeout` wraps when the timeout is in the future.
            if current.wrapping_sub(segment.timeout) >= 0x7fff_ffff {
                continue;
            }
            if segment.transmit == 0 {
                self.total_in_flight += 1;
            } else {
                lost += 1;
            }
            segment.timestamp = current;
            segment.sending_next = self.first_unacked;
            segment.option = if self.state == State::ReadyToClose {
                OPTION_CLOSE
            } else {
                0
            };
            segment.transmit += 1;
            segment.accelerated = false;
            segment.timeout = current + self.rto.max(self.cfg.tti);
            segments.push(Segment::Data(segment.clone()));
            in_flight += 1;
            if in_flight >= cwnd {
                break;
            }
        }
        if self.cfg.congestion && in_flight > 0 && self.total_in_flight != 0 {
            let rate = lost * 100 / self.total_in_flight;
            self.on_packet_loss(rate);
        }
        self.first_unacked_updated = false;
        segments
    }

    fn on_packet_loss(&mut self, rate: u32) {
        if rate >= 15 {
            self.control_window = 3 * self.control_window / 4;
        } else if rate <= 5 {
            self.control_window += self.control_window / 4;
        }
        self.control_window = self.control_window.max(16);
        self.control_window = self
            .control_window
            .min(2 * self.cfg.sending_in_flight());
    }

    fn new_ack(&self, receiving_next: u32, receiving_window: u32) -> AckSegment {
        AckSegment {
            conv: self.conv,
            option: if self.state == State::ReadyToClose {
                OPTION_CLOSE
            } else {
                0
            },
            receiving_window,
            receiving_next,
            timestamp: 0,
            numbers: Vec::new(),
        }
    }

    fn ping(&mut self, cmd: u8, current: u32) -> Segment {
        self.last_ping = current;
        let receiving_next = self
            .incoming
            .lock()
            .expect("mKCP receive buffer")
            .next_received;
        Segment::Cmd(CmdSegment {
            conv: self.conv,
            cmd,
            option: if self.state == State::ReadyToClose {
                OPTION_CLOSE
            } else {
                0
            },
            sending_next: self.first_unacked,
            receiving_next,
            peer_rto: self.rto,
        })
    }

    fn encode(&mut self, segment: Segment) -> Vec<u8> {
        let payload = serialize(&segment);
        let mut packet = Vec::with_capacity(self.header.size() + self.security.overhead() + payload.len());
        self.header.serialize(&mut packet);
        let sealed = self.security.seal(&payload);
        packet.extend_from_slice(&sealed);
        packet
    }

    fn receive(&mut self, packet: &[u8]) -> bool {
        let Some(plain) = packet
            .get(self.header.size()..)
            .filter(|data| !data.is_empty())
            .and_then(|data| self.security.open(data))
        else {
            return false;
        };
        let segments = read_segments(&plain);
        if segments.is_empty() {
            return false;
        }
        self.input(segments);
        true
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let waker = {
            let mut incoming = self.incoming.lock().expect("mKCP receive buffer");
            incoming.closed = true;
            incoming.reader.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// The application stream backed by the KCP worker.
struct MkcpStream {
    outgoing: DuplexStream,
    incoming: Arc<Mutex<Received>>,
}

impl AsyncRead for MkcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.incoming
            .lock()
            .expect("mKCP receive buffer")
            .read(cx, buf)
    }
}

impl AsyncWrite for MkcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.outgoing).poll_write(cx, buf)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.outgoing).poll_shutdown(cx)
    }
}

/// Dial a mKCP stream to `address` (`server:port` already resolved by the
/// caller or resolved here).
pub async fn connect(
    address: &str,
    port: u16,
    options: &MkcpOptions,
) -> io::Result<super::BoxStream> {
    let target = super::resolve(address, port)
        .await
        .map_err(|error| io::Error::other(error.to_string()))?;
    let ip_version = super::current_dialer().map_or(Default::default(), |options| options.ip_version);
    connect_resolved(super::socket_dial_address(target, ip_version)?, options)
}

pub(super) async fn connect_via(
    address: &str,
    port: u16,
    options: &MkcpOptions,
    hops: &[&Proxy],
    timeout: Duration,
    tls: &ClientTls,
) -> Result<(BoxStream, SocketAddr), DialError> {
    // The first packet hop sends to the mKCP server. The remaining hops
    // control how its own relay socket is reached.
    let dialer = hops.first().map(|hop| hop.dialer.clone())
        .or_else(super::current_dialer).unwrap_or_default();
    let target = super::with_dialer(dialer.clone(), super::resolve(address, port)).await?;
    let target = super::socket_dial_address(target, dialer.ip_version)
        .map_err(|error| handshake("vmess mkcp", error))?;
    let stream = if hops.is_empty() {
        connect_resolved(target, options)
    } else {
        let transport = PacketTransport::connect_resolved(vec![target], hops, timeout, tls).await?;
        connect_packet_io(Box::new(RelayedIo::new(transport, timeout)), options)
    }.map_err(|error| handshake("vmess mkcp", error))?;
    Ok((stream, target))
}

pub(super) fn connect_resolved(
    target: SocketAddr,
    options: &MkcpOptions,
) -> io::Result<super::BoxStream> {
    let socket = super::peer_udp_socket(target, &super::current_dialer().unwrap_or_default())?;
    socket.set_nonblocking(false)?;
    socket.connect(target)?;
    socket.set_read_timeout(Some(RECEIVE_TIMEOUT))?;
    connect_packet_io(Box::new(UdpIo { socket }), options)
}

/// Run KCP over a blocking packet transport with a short receive timeout.
pub fn connect_packet_io(
    mut io: Box<dyn PacketIo>,
    options: &MkcpOptions,
) -> io::Result<super::BoxStream> {
    let (outgoing, app_writes) = tokio::io::duplex(APP_WRITE_BUFFER);
    let conv = rand::thread_rng().next_u32() as u16;
    let mut worker = Worker::new(options, conv);
    let incoming = worker.incoming.clone();
    std::thread::Builder::new()
        .name("billow-mkcp".to_string())
        .spawn(move || {
            let interval = Duration::from_millis(u64::from(worker.cfg.tti));
            let mut buffer = vec![0u8; 64 * 1024];
            let mut write_buffer = vec![0; worker.write_chunk_len()];
            let mut app_writes = Some(app_writes);
            // The carrier receive timeout already wakes the worker periodically.
            let mut cx = Context::from_waker(Waker::noop());
            let mut next_flush = Instant::now();
            while Arc::strong_count(&worker.incoming) > 1 {
                if let Some(writes) = &mut app_writes {
                    if let Poll::Ready(Err(_)) = worker.poll_app_writes(writes, &mut write_buffer, usize::MAX, &mut cx) {
                        break;
                    }
                }
                if Instant::now() >= next_flush {
                    worker.flush(|packet| { let _ = io.send(packet); });
                    next_flush = Instant::now() + interval;
                }
                match io.recv(&mut buffer) {
                    Ok(read) => {
                        if worker.receive(&buffer[..read]) {
                            worker.flush(|packet| { let _ = io.send(packet); });
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => break,
                }
                if worker.state == State::Terminated {
                    break;
                }
                if worker.state != State::Active {
                    drop(app_writes.take());
                }
                // Avoid a busy spin when the socket read times out: the loop
                // is paced by the 50 ms socket timeout.
            }
        })
        .map_err(|error| io::Error::other(format!("mkcp worker: {error}")))?;
    Ok(Box::new(MkcpStream { outgoing, incoming }))
}

/// Drive KCP on the async runtime when the carrier already exposes bounded queues.
pub(super) fn connect_packet_queues(
    mut packets: mpsc::Receiver<Bytes>,
    output: mpsc::Sender<Bytes>,
    cancel: CancellationToken,
    options: &MkcpOptions,
) -> super::BoxStream {
    let (outgoing, writes) = tokio::io::duplex(APP_WRITE_BUFFER);
    let mut worker = Worker::new(options, rand::thread_rng().next_u32() as u16);
    let incoming = worker.incoming.clone();
    tokio::spawn(async move {
        let _cancel = cancel.drop_guard();
        let mut ticker = time::interval(Duration::from_millis(u64::from(worker.cfg.tti)));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut write_buffer = vec![0; worker.write_chunk_len()];
        let mut app_writes = Some(writes);
        while Arc::strong_count(&worker.incoming) > 1 && worker.state != State::Terminated {
            if worker.state != State::Active {
                app_writes.take();
            }
            let flush = tokio::select! {
                packet = packets.recv() => {
                    let Some(packet) = packet else { break };
                    worker.receive(&packet)
                }
                result = poll_fn(|cx| worker.poll_app_writes(
                    app_writes.as_mut().expect("active KCP writer"), &mut write_buffer, APP_WRITE_BUFFER, cx
                )), if app_writes.is_some() && worker.can_queue_data() => {
                    if result.is_err() {
                        break;
                    }
                    true
                }
                _ = ticker.tick() => true,
            };
            if flush {
                // KCP retransmits when the bounded carrier queue drops a packet.
                worker.flush(|packet| {
                    if let Ok(slot) = output.try_reserve() {
                        slot.send(Bytes::from(packet));
                    }
                });
            }
        }
    });
    Box::new(MkcpStream { outgoing, incoming })
}

/// Expose the resolved server address type for callers that need it.
pub type MkcpTarget = SocketAddr;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_selective_ack_accelerates_only_older_sent_segments() {
        let mut worker = Worker::new(&MkcpOptions::default(), 7);
        worker.send_window = (1..=5)
            .map(|number| DataSegment {
                conv: worker.conv,
                option: 0,
                timestamp: 0,
                number,
                sending_next: 1,
                payload: vec![number as u8],
                timeout: 120,
                transmit: u32::from(number != 2),
                accelerated: false,
            })
            .collect();
        worker.first_unacked = 1;
        worker.send_next = 6;
        worker.total_in_flight = 4;
        worker.rto = 90;
        let ack = AckSegment {
            conv: worker.conv,
            option: 0,
            receiving_window: 32,
            receiving_next: 1,
            // A future timestamp keeps the RTT estimator out of this case.
            timestamp: 10_000,
            numbers: vec![3],
        };
        worker.input(vec![Segment::Ack(ack.clone())]);
        worker.input(vec![Segment::Ack(ack.clone())]);
        worker.input(vec![Segment::Ack(AckSegment {
            numbers: vec![4],
            ..ack
        })]);
        assert!(worker.flush_send(89).is_empty());
        let retries = worker.flush_send(90);
        assert_eq!(retries.len(), 1);
        let Segment::Data(data) = &retries[0] else {
            panic!("expected retransmitted data");
        };
        assert_eq!((data.number, data.transmit), (1, 2));
    }

    #[test]
    fn receive_window_follows_the_reader_and_preserves_the_tail_on_close() {
        let options = MkcpOptions {
            read_buffer: 2700,
            ..MkcpOptions::default()
        };
        let mut worker = Worker::new(&options, 7);
        let incoming = worker.incoming.clone();
        let data = |number, payload: &[u8]| Segment::Data(DataSegment {
            conv: 7,
            option: 0,
            timestamp: 0,
            number,
            sending_next: 0,
            payload: payload.to_vec(),
            timeout: 0,
            transmit: 0,
            accelerated: false,
        });

        worker.input(vec![data(1, b"tail"), data(1, b"tail"), data(2, b"more")]);
        let acks = worker.flush_acks(0);
        let [Segment::Ack(first)] = acks.as_slice() else {
            panic!("expected one ACK");
        };
        assert_eq!((first.receiving_next, first.receiving_window), (0, 2));
        assert_eq!(first.numbers, vec![1]);

        worker.input(vec![data(0, b"head")]);
        let acks = worker.flush_acks(1);
        let [Segment::Ack(full)] = acks.as_slice() else {
            panic!("expected one ACK");
        };
        assert_eq!((full.receiving_next, full.receiving_window), (2, 2));

        let cx = Context::from_waker(Waker::noop());
        let mut head = [0; 4];
        let mut buf = ReadBuf::new(&mut head);
        assert!(incoming.lock().unwrap().read(&cx, &mut buf).is_ready());
        assert_eq!(buf.filled(), b"head");
        let acks = worker.flush_acks(2);
        let [Segment::Ack(reopened)] = acks.as_slice() else {
            panic!("expected a window update");
        };
        assert_eq!((reopened.receiving_next, reopened.receiving_window), (2, 3));
        assert!(reopened.numbers.is_empty());

        worker.input(vec![Segment::Cmd(CmdSegment {
            conv: 7,
            cmd: COMMAND_PING,
            option: 0,
            sending_next: 2,
            receiving_next: 0,
            peer_rto: 100,
        })]);
        let acks = worker.flush_acks(3);
        let [Segment::Ack(retried)] = acks.as_slice() else {
            panic!("expected the window update to be repeated for the peer's ping");
        };
        assert_eq!(retried.receiving_window, 3);

        worker.input(vec![data(2, b"more")]);
        drop(worker);
        let mut tail = [0; 8];
        let mut buf = ReadBuf::new(&mut tail);
        assert!(incoming.lock().unwrap().read(&cx, &mut buf).is_ready());
        assert_eq!(buf.filled(), b"tailmore");
        buf.clear();
        assert!(incoming.lock().unwrap().read(&cx, &mut buf).is_ready());
        assert!(buf.filled().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn queued_carrier_wakes_for_writes_and_drains_packets_before_closing() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (peer, input) = mpsc::channel(8);
        let (output, mut sent) = mpsc::channel(8);
        let cancel = CancellationToken::new();
        let mut stream = connect_packet_queues(input, output, cancel.clone(), &MkcpOptions::default());
        tokio::task::yield_now().await;
        let started = time::Instant::now();
        stream.write_all(b"request").await.unwrap();
        let packet = time::timeout(Duration::from_millis(100), sent.recv()).await.unwrap().unwrap();
        assert_eq!(time::Instant::now(), started);
        let sent = read_segments(&Security::Simple.open(&packet).unwrap());
        let [Segment::Data(request)] = sent.as_slice() else {
            panic!("expected the request packet");
        };
        assert_eq!(request.payload, b"request");

        for (number, payload) in [(1, b"tail"), (0, b"head")] {
            let reply = Segment::Data(DataSegment {
                conv: request.conv,
                option: 0,
                timestamp: 0,
                number,
                sending_next: 0,
                payload: payload.to_vec(),
                timeout: 0,
                transmit: 0,
                accelerated: false,
            });
            peer.send(Bytes::from(Security::Simple.seal(&serialize(&reply)))).await.unwrap();
        }
        drop(peer);
        let mut reply = Vec::new();
        time::timeout(Duration::from_millis(100), stream.read_to_end(&mut reply)).await.unwrap().unwrap();
        assert_eq!(reply, b"headtail");
        assert!(cancel.is_cancelled());
    }

    #[test]
    fn header_sizes_and_wireguard_layout_match_the_pinned_header() {
        assert_eq!(Header::new("none").size(), 0);
        assert_eq!(Header::new("srtp").size(), 4);
        assert_eq!(Header::new("utp").size(), 4);
        assert_eq!(Header::new("wechat-video").size(), 13);
        assert_eq!(Header::new("dtls").size(), 13);
        let mut header = Header::new("wireguard");
        let mut out = Vec::new();
        header.serialize(&mut out);
        assert_eq!(out, vec![4, 0, 0, 0]);
    }

    #[test]
    fn simple_authenticator_round_trips_and_pads_without_changing_the_length() {
        let security = Security::Simple;
        for length in [0usize, 1, 3, 4, 5, 4096] {
            let payload: Vec<u8> = (0..length).map(|index| index as u8).collect();
            let sealed = security.seal(&payload);
            assert_eq!(sealed.len(), length + 6);
            assert_eq!(security.open(&sealed).unwrap(), payload);
        }
    }

    #[test]
    fn segment_round_trip_carries_all_fields() {
        let segment = Segment::Data(DataSegment {
            conv: 0x1234,
            option: 1,
            timestamp: 7,
            number: 9,
            sending_next: 11,
            payload: b"hello".to_vec(),
            timeout: 0,
            transmit: 0,
            accelerated: false,
        });
        let bytes = serialize(&segment);
        let parsed = read_segments(&bytes);
        match &parsed[0] {
            Segment::Data(data) => {
                assert_eq!(data.timestamp, 7);
                assert_eq!(data.number, 9);
                assert_eq!(data.sending_next, 11);
                assert_eq!(data.payload, b"hello");
            }
            other => panic!("expected data, got {other:?}"),
        }
    }
}
