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
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::mpsc as blocking_mpsc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::mpsc;

use crate::proxies::{MkcpOptions, Proxy};

use super::tls::ClientTls;
use super::udp::{MAX_DATAGRAM, PacketTransport};
use super::{BoxStream, DialError, handshake};

/// The packet transport under KCP. mKCP uses a connected UDP socket; mekya
/// uses HTTP/2 bundles over a TLS connection. `recv` returns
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
    number: u32,
    timestamp: u32,
    next_flush: u32,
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
    io: Box<dyn PacketIo>,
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

    recv_cache: HashMap<u32, Vec<u8>>,
    recv_next: u32,
    ack_list: Vec<AckItem>,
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
    fn new(io: Box<dyn PacketIo>, options: &MkcpOptions, conv: u16) -> Self {
        let cfg = Config::new(options);
        let min_rtt = cfg.tti;
        let control_window = cfg.sending_in_flight();
        Self {
            io,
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
            recv_cache: HashMap::new(),
            recv_next: 0,
            ack_list: Vec::new(),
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

    fn input(&mut self, segments: Vec<Segment>, incoming: &mpsc::UnboundedSender<Vec<u8>>) {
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
                    let index = data.number.wrapping_sub(self.recv_next);
                    if index < self.cfg.receiving_in_flight() {
                        self.ack_list.push(AckItem {
                            number: data.number,
                            timestamp: data.timestamp,
                            next_flush: 0,
                        });
                        self.ack_dirty = true;
                        self.recv_cache.entry(data.number).or_insert(data.payload);
                    }
                    self.deliver(incoming);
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

    fn deliver(&mut self, incoming: &mpsc::UnboundedSender<Vec<u8>>) {
        while let Some(payload) = self.recv_cache.remove(&self.recv_next) {
            self.recv_next = self.recv_next.wrapping_add(1);
            if incoming.send(payload).is_err() {
                self.set_state(State::Terminated);
                return;
            }
        }
    }

    fn process_sending_next(&mut self, next: u32) {
        if !self.ack_list.is_empty() {
            self.ack_list.retain(|ack| ack.number >= next);
        }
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

    fn flush(&mut self) {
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
            self.write(segment);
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
            self.write(segment);
        }
    }

    fn flush_acks(&mut self, current: u32) -> Vec<Segment> {
        if self.ack_list.is_empty() {
            return Vec::new();
        }
        let mut segments = Vec::new();
        let mut ack = self.new_ack();
        for index in 0..self.ack_list.len() {
            let item = &mut self.ack_list[index];
            if item.next_flush > current {
                continue;
            }
            ack.numbers.push(item.number);
            if item.timestamp.wrapping_sub(ack.timestamp) < 0x7fff_ffff {
                ack.timestamp = item.timestamp;
            }
            item.next_flush = current + (self.rto / 2).max(20);
            if ack.numbers.len() == 128 {
                segments.push(Segment::Ack(ack));
                ack = self.new_ack();
                self.ack_dirty = false;
            }
        }
        if self.ack_dirty || !ack.numbers.is_empty() {
            segments.push(Segment::Ack(ack));
            self.ack_dirty = false;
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

    fn new_ack(&self) -> AckSegment {
        AckSegment {
            conv: self.conv,
            option: if self.state == State::ReadyToClose {
                OPTION_CLOSE
            } else {
                0
            },
            receiving_window: self.recv_next.wrapping_add(self.cfg.receiving_in_flight()),
            receiving_next: self.recv_next,
            timestamp: 0,
            numbers: Vec::new(),
        }
    }

    fn ping(&mut self, cmd: u8, current: u32) -> Segment {
        self.last_ping = current;
        Segment::Cmd(CmdSegment {
            conv: self.conv,
            cmd,
            option: if self.state == State::ReadyToClose {
                OPTION_CLOSE
            } else {
                0
            },
            sending_next: self.first_unacked,
            receiving_next: self.recv_next,
            peer_rto: self.rto,
        })
    }

    fn write(&mut self, segment: Segment) {
        let payload = serialize(&segment);
        let mut packet = Vec::with_capacity(self.header.size() + self.security.overhead() + payload.len());
        self.header.serialize(&mut packet);
        let sealed = self.security.seal(&payload);
        packet.extend_from_slice(&sealed);
        let _ = self.io.send(packet);
    }

    fn receive(&mut self, buffer: &mut [u8]) -> io::Result<Option<Vec<Segment>>> {
        let read = self.io.recv(buffer)?;
        let mut data = &buffer[..read];
        if data.len() <= self.header.size() {
            return Ok(None);
        }
        data = &data[self.header.size()..];
        let Some(plain) = self.security.open(data) else {
            return Ok(None);
        };
        let segments = read_segments(&plain);
        if segments.is_empty() {
            return Ok(None);
        }
        Ok(Some(segments))
    }
}

/// The async handle over the worker thread.
struct MkcpStream {
    outgoing: DuplexStream,
    incoming: mpsc::UnboundedReceiver<Vec<u8>>,
    buffered: Vec<u8>,
    at: usize,
}

impl AsyncRead for MkcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.at < self.buffered.len() {
                let take = (self.buffered.len() - self.at).min(buf.remaining());
                buf.put_slice(&self.buffered[self.at..self.at + take]);
                self.at += take;
                if self.at == self.buffered.len() {
                    self.buffered.clear();
                    self.at = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match self.incoming.poll_recv(cx) {
                Poll::Ready(Some(payload)) => {
                    self.buffered = payload;
                    self.at = 0;
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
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

/// Run KCP over an already-established packet transport (mekya's HTTP/2
/// request bundles). The transport's `recv` must poll with a short timeout.
pub fn connect_packet_io(
    io: Box<dyn PacketIo>,
    options: &MkcpOptions,
) -> io::Result<super::BoxStream> {
    let options = options.clone();
    let (outgoing, app_writes) = tokio::io::duplex(APP_WRITE_BUFFER);
    let (incoming_tx, incoming_rx) = mpsc::unbounded_channel();
    std::thread::Builder::new()
        .name("billow-mkcp".to_string())
        .spawn(move || {
            let mut random = [0u8; 2];
            rand::thread_rng().fill_bytes(&mut random);
            let conv = u16::from_be_bytes(random);
            let mut worker = Worker::new(io, &options, conv);
            let mss = (worker.cfg.mtu as usize)
                .saturating_sub(worker.security.overhead() + worker.header.size())
                .saturating_sub(DATA_OVERHEAD)
                .max(576);
            let write_window = worker.cfg.sending_buffer().max(1);
            let interval = Duration::from_millis(u64::from(worker.cfg.tti));
            let mut buffer = vec![0u8; 64 * 1024];
            let mut write_buffer = vec![0; mss.min(APP_WRITE_BUFFER)];
            let mut app_writes = Some(app_writes);
            // The carrier receive timeout already wakes the worker periodically.
            let mut cx = Context::from_waker(Waker::noop());
            let mut next_flush = Instant::now();
            'outer: while !incoming_tx.is_closed() {
                while worker.state == State::Active
                    && (worker.send_window.len() as u32) < write_window
                {
                    let Some(writes) = &mut app_writes else {
                        break;
                    };
                    let mut read = ReadBuf::new(&mut write_buffer);
                    match Pin::new(writes).poll_read(&mut cx, &mut read) {
                        Poll::Pending => break,
                        Poll::Ready(Err(_)) => break 'outer,
                        Poll::Ready(Ok(())) if read.filled().is_empty() => {
                            worker.set_state(State::ReadyToClose);
                            break;
                        }
                        Poll::Ready(Ok(())) => {}
                    }
                    worker.send_window.push(DataSegment {
                        conv: worker.conv,
                        option: 0,
                        timestamp: 0,
                        number: worker.send_next,
                        sending_next: worker.first_unacked,
                        payload: read.filled().to_vec(),
                        timeout: 0,
                        transmit: 0,
                        accelerated: false,
                    });
                    worker.send_next = worker.send_next.wrapping_add(1);
                }
                if Instant::now() >= next_flush {
                    worker.flush();
                    next_flush = Instant::now() + interval;
                }
                match worker.receive(&mut buffer) {
                    Ok(Some(segments)) => {
                        worker.input(segments, &incoming_tx);
                        worker.flush();
                    }
                    Ok(None) => {}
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
    Ok(Box::new(MkcpStream {
        outgoing,
        incoming: incoming_rx,
        buffered: Vec::new(),
        at: 0,
    }))
}

/// Expose the resolved server address type for callers that need it.
pub type MkcpTarget = SocketAddr;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_selective_ack_accelerates_only_older_sent_segments() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut worker = Worker::new(Box::new(UdpIo { socket }), &MkcpOptions::default(), 7);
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
        let (incoming, _receiver) = mpsc::unbounded_channel();
        let ack = AckSegment {
            conv: worker.conv,
            option: 0,
            receiving_window: 32,
            receiving_next: 1,
            // A future timestamp keeps the RTT estimator out of this case.
            timestamp: 10_000,
            numbers: vec![3],
        };
        worker.input(vec![Segment::Ack(ack.clone())], &incoming);
        worker.input(vec![Segment::Ack(ack.clone())], &incoming);
        worker.input(
            vec![Segment::Ack(AckSegment {
                numbers: vec![4],
                ..ack
            })],
            &incoming,
        );
        assert!(worker.flush_send(89).is_empty());
        let retries = worker.flush_send(90);
        assert_eq!(retries.len(), 1);
        let Segment::Data(data) = &retries[0] else {
            panic!("expected retransmitted data");
        };
        assert_eq!((data.number, data.transmit), (1, 2));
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
