//! ShadowQUIC outbound (QUIC v1 only with this quinn build).
//!
//! The framing below is an independent Rust implementation of the observable
//! ShadowQUIC data path: a command byte + SOCKS5 address on a bidirectional
//! stream for TCP, and a command byte + unspecified address on a control
//! stream with `u16` id mappings for UDP (QUIC datagrams or one uni stream per
//! destination with `u16` lengths). The process and the black-box observations
//! are recorded in `tool/kernel-compat/evidence/t15-cleanroom.md`; no GPL-3.0
//! source is vendored, linked, or copied. The JLS license/text is in
//! `native-kernel/THIRD_PARTY_NOTICES.md`.
//!
//! One QUIC connection carries every session:
//!
//! ```text
//! CommandConnect           0x01  + SOCKS5 address, then the raw stream
//! CommandAssociateDatagram 0x03  + unspecified address, UDP via QUIC datagrams
//! CommandAssociateStream   0x04  + unspecified address, UDP via uni streams
//! ```
//!
//! A UDP association is one bidirectional control stream plus per-destination
//! ids:
//!
//! - each side writes `address + u16 id` on the control stream to map an id;
//! - datagram mode sends `u16 id + payload` in QUIC datagrams;
//! - stream mode sends one uni stream per destination, `u16 id` then repeated
//!   `u16 length + payload`.
//!
//! TCP and UDP sessions share a carrier. The optional Mihomo Brutal extension
//! negotiates its upload pacing after the authenticated connection opens.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, join};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::jls::JlsCredentials;
use super::quic::{self, BrutalSendRate, CongestionController, QuicOptions};
use super::quic_pool::{Carrier, Lease, QuicPool};
use super::tls::ClientTls;
use super::{DialError, Dialed, SocksAddr, Target};
use crate::proxies::ShadowQuicOutbound;

mod router;
use router::{Association, Packet, Router, SendId};

pub(crate) type ShadowQuicPool = QuicPool<Router>;

pub const COMMAND_CONNECT: u8 = 0x01;
pub const COMMAND_ASSOCIATE_DATAGRAM: u8 = 0x03;
pub const COMMAND_ASSOCIATE_STREAM: u8 = 0x04;
pub const COMMAND_EXTENSION: u8 = 0xff;

/// Private mihomo Brutal extension opcode: ASCII "mihomo" + extension id 1.
const BRUTAL_OPCODE: u64 = 0x6d69_686f_6d6f_0001;
const BRUTAL_VERSION: u8 = 1;
const BRUTAL_FLAG_RX_AUTO: u8 = 1 << 0;
const BRUTAL_TIMEOUT: Duration = Duration::from_secs(10);

const MAX_UDP_PACKET: usize = 0xffff;
const UNSPECIFIED_ADDRESS: [u8; 7] = [0x01, 0, 0, 0, 0, 0, 0];

fn handshake(kind: io::ErrorKind, message: impl Into<String>) -> DialError {
    DialError::Handshake {
        protocol: "shadowquic",
        source: io::Error::new(kind, message.into()),
    }
}

/// Write the private mihomo Brutal negotiation request and read the reply.
///
/// ```text
/// request:  0xff | opcode (u64 BE) | 1 | flags (u8) | len (u16 BE) | rx (u64 BE)
/// response:                       1 | flags (u8) | len (u16 BE) | rx (u64 BE)
/// ```
///
/// `rx` is the desired receive bandwidth (0 = auto). The reply's `rx` is the
/// peer's receive rate and `RX_AUTO` asks the client to use BBR.
async fn negotiate_brutal(connection: &Connection, receive_bps: u64) -> io::Result<(u64, bool)> {
    let (mut send, mut recv) = connection.open_bi().await.map_err(io::Error::other)?;
    let mut request = Vec::with_capacity(1 + 8 + 12);
    request.push(COMMAND_EXTENSION);
    request.extend_from_slice(&BRUTAL_OPCODE.to_be_bytes());
    request.push(BRUTAL_VERSION);
    request.push(0);
    request.extend_from_slice(&8u16.to_be_bytes());
    request.extend_from_slice(&receive_bps.to_be_bytes());
    send.write_all(&request)
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    let mut header = [0u8; 4];
    recv.read_exact(&mut header)
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    if header[0] != BRUTAL_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "brutal: unsupported negotiation version",
        ));
    }
    let length = u16::from_be_bytes([header[2], header[3]]) as usize;
    if !(8..=64).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "brutal: invalid frame length",
        ));
    }
    let mut payload = [0u8; 64];
    recv.read_exact(&mut payload[..length])
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    let rx = u64::from_be_bytes(payload[..8].try_into().expect("rate slice"));
    Ok((rx, header[1] & BRUTAL_FLAG_RX_AUTO != 0))
}

/// Read one SOCKS5 address (`socks5.Addr`) from a stream.
async fn read_address<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Target> {
    let kind = reader.read_u8().await?;
    let host = match kind {
        0x01 => {
            let mut raw = [0u8; 4];
            reader.read_exact(&mut raw).await?;
            std::net::Ipv4Addr::from(raw).to_string()
        }
        0x04 => {
            let mut raw = [0u8; 16];
            reader.read_exact(&mut raw).await?;
            std::net::Ipv6Addr::from(raw).to_string()
        }
        0x03 => {
            let len = reader.read_u8().await? as usize;
            if len == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "shadowquic: empty domain address",
                ));
            }
            let mut name = vec![0u8; len];
            reader.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "shadowquic: non-UTF-8 domain")
            })?
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("shadowquic: address type {other:#x} is invalid"),
            ));
        }
    };
    let port = reader.read_u16().await?;
    Ok(Target { host, port })
}

async fn connect_carrier(
    option: &ShadowQuicOutbound,
    hops: &[&crate::proxies::Proxy],
    tls: &ClientTls,
    timeout: Duration,
) -> Result<Arc<Carrier<Router>>, DialError> {
    let alpn = if option.alpn.is_empty() {
        vec!["h3".to_string()]
    } else {
        option.alpn.clone()
    };
    let mut quic_options = QuicOptions::new(alpn);
    quic_options.datagrams = true;
    quic_options.keep_alive =
        (option.keep_alive_interval > 0).then(|| Duration::from_millis(option.keep_alive_interval));
    quic_options.stream_receive_window = option.recv_window_conn;
    quic_options.connection_receive_window = option.recv_window;
    quic_options.max_concurrent_uni_streams = Some(option.max_open_streams);
    quic_options.max_concurrent_bidi_streams = Some(option.max_open_streams);
    quic_options.mtu_discovery = !option.disable_mtu_discovery;
    quic_options.datagram_receive_buffer = Some(option.max_datagram_frame_size);
    quic_options.datagram_send_buffer = Some(option.max_datagram_frame_size);
    let (controller, initial) = super::tuic::congestion_tuning_profile(
        option.congestion_controller.as_deref(),
        option.cwnd,
        option.bbr_profile.as_deref(),
        1280,
    );
    quic_options.congestion_controller = controller;
    quic_options.initial_congestion_window = initial;
    let rate = (option.send_bps > 0 || option.receive_bps > 0)
        .then(|| Arc::new(BrutalSendRate::default()));
    if rate.is_some() {
        let (_, bbr_window) = super::tuic::congestion_tuning_profile(
            Some("bbr"),
            option.cwnd,
            option.bbr_profile.as_deref(),
            1280,
        );
        if controller != CongestionController::Bbr || initial != bbr_window {
            quic_options.negotiated_bbr_window = bbr_window;
        }
    }
    quic_options.brutal_send_rate = rate.clone();

    let settings = crate::proxies::TlsSettings {
        sni: option.sni.clone(),
        skip_cert_verify: false,
        alpn: quic_options.alpn.clone(),
        ..Default::default()
    };
    let credentials = JlsCredentials {
        username: option.username.clone(),
        password: option.password.clone(),
    };
    let (connection, endpoint) = quic::connect_jls_via(
        &option.server,
        &option.server,
        option.port,
        &settings,
        tls,
        &quic_options,
        timeout,
        &credentials,
        hops,
    )
    .await?;
    if let Some(rate) = rate {
        let connection = connection.clone();
        let receive_bps = option.receive_bps;
        let send_bps = option.send_bps;
        // Negotiation has its own bounded lifetime. Peers without the
        // extension continue using the configured controller.
        tokio::spawn(async move {
            if let Ok(Ok((peer_rx, auto))) =
                tokio::time::timeout(BRUTAL_TIMEOUT, negotiate_brutal(&connection, receive_bps))
                    .await
            {
                let rate_bps = if peer_rx == 0 {
                    send_bps
                } else {
                    send_bps.min(peer_rx)
                };
                let use_bbr = auto || rate_bps == 0;
                if use_bbr {
                    rate.select_bbr();
                } else {
                    rate.select(rate_bps);
                }
                tracing::debug!(
                    server = %connection.remote_address(),
                    controller = if use_bbr { "bbr" } else { "brutal" },
                    send_bps = if use_bbr { 0 } else { rate_bps },
                    "ShadowQUIC upload congestion configured"
                );
            }
        });
    }
    let carrier = Carrier::new(connection, endpoint, Router::default());
    Router::start(&carrier, option.udp_over_stream);
    Ok(carrier)
}

/// Dial `target` through a ShadowQUIC server.
pub async fn dial(
    option: &ShadowQuicOutbound,
    target: &Target,
    tls: &ClientTls,
    timeout: Duration,
) -> Result<Dialed, DialError> {
    dial_via(option, target, &[], tls, timeout).await
}

pub(super) async fn dial_via(
    option: &ShadowQuicOutbound,
    target: &Target,
    hops: &[&crate::proxies::Proxy],
    tls: &ClientTls,
    timeout: Duration,
) -> Result<Dialed, DialError> {
    let (lease, setup, mut send, recv) = option
        .pool
        .open_stream(hops, tls, timeout, || connect_carrier(option, hops, tls, timeout))
        .await?;
    let server = lease.connection().remote_address();
    let mut request = Vec::with_capacity(1 + target.host.len() + 8);
    request.push(COMMAND_CONNECT);
    request.extend_from_slice(&SocksAddr::encode(target));
    if let Err(e) = send.write_all(&request).await {
        return Err(handshake(io::ErrorKind::BrokenPipe, e.to_string()));
    }
    Ok(Dialed {
        setup,
        stream: Box::new(join(lease.reader(recv), send)),
        server,
    })
}

/// One UDP association. The carrier owns receive routing and the association
/// owns its control stream and outgoing IDs.
pub struct ShadowQuicUdp {
    lease: Lease<Router>,
    control: Option<Control>,
    command: u8,
    timeout: Duration,
    max_datagram: usize,
    send_ids: HashMap<Target, SendId>,
    uni: HashMap<Target, SendStream>,
}

impl ShadowQuicUdp {
    pub async fn connect(
        option: &ShadowQuicOutbound,
        tls: &ClientTls,
        timeout: Duration,
    ) -> Result<Self, DialError> {
        Self::connect_via(option, &[], tls, timeout).await
    }

    pub(crate) async fn connect_via(
        option: &ShadowQuicOutbound,
        hops: &[&crate::proxies::Proxy],
        tls: &ClientTls,
        timeout: Duration,
    ) -> Result<Self, DialError> {
        let (lease, _, send, recv) = option
            .pool
            .open_stream(hops, tls, timeout, || connect_carrier(option, hops, tls, timeout))
            .await?;
        Self::open(
            lease,
            send,
            recv,
            option.udp_over_stream,
            option.max_datagram_frame_size,
            timeout,
        )
        .await
        .map_err(|e| handshake(e.kind(), e.to_string()))
    }

    #[doc(hidden)]
    pub async fn from_connection_for_test(
        connection: Connection,
        endpoint: Endpoint,
        over_stream: bool,
        max_datagram: usize,
    ) -> io::Result<Self> {
        let (send, recv) = connection.open_bi().await.map_err(io::Error::other)?;
        let carrier = Carrier::new(connection, endpoint, Router::default());
        Router::start(&carrier, over_stream);
        Self::open(
            Lease::unpooled(carrier),
            send,
            recv,
            over_stream,
            max_datagram,
            Duration::from_secs(5),
        )
        .await
    }

    async fn open(
        lease: Lease<Router>,
        send: SendStream,
        recv: RecvStream,
        over_stream: bool,
        max_datagram: usize,
        timeout: Duration,
    ) -> io::Result<Self> {
        let command = if over_stream {
            COMMAND_ASSOCIATE_STREAM
        } else {
            COMMAND_ASSOCIATE_DATAGRAM
        };
        let control =
            tokio::time::timeout(timeout, Control::open(&lease.carrier, send, recv, command))
                .await??;
        Ok(Self {
            lease,
            control: Some(control),
            command,
            timeout,
            max_datagram,
            send_ids: HashMap::new(),
            uni: HashMap::new(),
        })
    }

    /// Send one UDP payload to `target`.
    pub async fn send(&mut self, target: &Target, payload: &[u8]) -> io::Result<()> {
        if payload.len() > MAX_UDP_PACKET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shadowquic: UDP payload is too large",
            ));
        }
        if self
            .control
            .as_ref()
            .is_none_or(|control| control.association.closed.is_cancelled())
        {
            self.reopen_control().await?;
        }
        let id = match self.send_ids.get(target) {
            Some(id) => id.id,
            None => {
                let id = Router::allocate(&self.lease.carrier)?;
                let mut entry = SocksAddr::encode(target);
                entry.extend_from_slice(&id.id.to_be_bytes());
                self.write_control(&entry).await?;
                let allocated = id.id;
                self.send_ids.insert(target.clone(), id);
                allocated
            }
        };

        if self.command == COMMAND_ASSOCIATE_STREAM {
            // A peer may stop/reset a uni stream at any time (the pinned server
            // closes its per-destination stream when the association is torn
            // down). Remove the cached stream and rebuild it once; the id
            // mapping itself stays on the control stream.
            for attempt in 0..2 {
                let mut stream = match self.uni.remove(target) {
                    Some(stream) => stream,
                    None => self.open_uni(id).await?,
                };
                let written = async {
                    stream.write_u16(payload.len() as u16).await?;
                    stream
                        .write_all(payload)
                        .await
                        .map_err(|e| io::Error::other(e.to_string()))
                }
                .await;
                match written {
                    Ok(()) => {
                        self.uni.insert(target.clone(), stream);
                        return Ok(());
                    }
                    Err(error) if attempt == 0 => {
                        // Dropping the stream sends its reset; the next loop
                        // opens a fresh uni stream with the same id.
                        let _ = error;
                    }
                    Err(error) => return Err(error),
                }
            }
            unreachable!("the loop returns on success or the second error")
        } else {
            // `max_datagram_frame_size` is the configured frame limit; the
            // usable payload is also bounded by the path MTU, which quinn
            // exposes once the handshake has completed.
            let limit = self
                .lease
                .connection()
                .max_datagram_size()
                .unwrap_or(self.max_datagram)
                .min(self.max_datagram);
            if payload.len() + 2 > limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "shadowquic: UDP payload {} plus the 2-byte id exceeds the usable datagram size {limit} (max-datagram-frame-size {}); use udp-over-stream for larger packets",
                        payload.len(),
                        self.max_datagram
                    ),
                ));
            }
            let mut packet = Vec::with_capacity(2 + payload.len());
            packet.extend_from_slice(&id.to_be_bytes());
            packet.extend_from_slice(payload);
            self.lease
                .connection()
                .send_datagram(Bytes::from(packet))
                .map_err(|e| io::Error::other(e.to_string()))
        }
    }

    /// Open one client-to-server uni stream and write its id.
    async fn open_uni(&self, id: u16) -> io::Result<SendStream> {
        let mut stream = self
            .lease
            .connection()
            .open_uni()
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        stream
            .write_all(&id.to_be_bytes())
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(stream)
    }

    /// Write one control entry, reopening the control stream (and the server
    /// association) once if the old stream was closed by the peer.
    async fn write_control(&mut self, entry: &[u8]) -> io::Result<()> {
        if let Some(control) = self.control.as_mut() {
            match control.send.write_all(entry).await {
                Ok(()) => return Ok(()),
                Err(_) => {
                    // The write half was stopped/reset; drop it and rebuild the
                    // whole association below.
                    self.control = None;
                }
            }
        }
        self.reopen_control().await?;
        self.control
            .as_mut()
            .expect("reopen_control installs a stream")
            .send
            .write_all(entry)
            .await
            .map_err(|e| io::Error::other(e.to_string()))
    }

    /// Re-create the control stream and re-register every live target id. The
    /// peer treats a new control stream as a new association, so cached uni
    /// streams belong to the old one and are dropped.
    async fn reopen_control(&mut self) -> io::Result<()> {
        self.control = None;
        self.uni.clear();
        let control = tokio::time::timeout(self.timeout, async {
            let (send, recv) = self
                .lease
                .connection()
                .open_bi()
                .await
                .map_err(io::Error::other)?;
            let mut control = Control::open(&self.lease.carrier, send, recv, self.command).await?;
            for (target, id) in &self.send_ids {
                let mut entry = SocksAddr::encode(target);
                entry.extend_from_slice(&id.id.to_be_bytes());
                control.send.write_all(&entry).await?;
            }
            Ok::<_, io::Error>(control)
        })
        .await??;
        self.control = Some(control);
        Ok(())
    }

    pub async fn recv(&mut self, buffer: &mut [u8]) -> io::Result<Option<(Target, usize)>> {
        let Some(control) = self.control.as_mut() else {
            return Ok(None);
        };
        loop {
            let packet = tokio::select! {
                biased;
                _ = control.association.closed.cancelled() => return Ok(None),
                packet = control.inbound.recv() => packet,
            };
            let Some((target, payload)) = packet else {
                return Ok(None);
            };
            if payload.len() <= buffer.len() {
                buffer[..payload.len()].copy_from_slice(&payload);
                return Ok(Some((target, payload.len())));
            }
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        let ip = self
            .lease
            .connection()
            .local_ip()
            .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        Ok(SocketAddr::new(ip, 0))
    }
}

struct Control {
    send: SendStream,
    inbound: mpsc::Receiver<Packet>,
    association: Arc<Association>,
    carrier: Arc<Carrier<Router>>,
    reader: JoinHandle<()>,
}

impl Control {
    async fn open(
        carrier: &Arc<Carrier<Router>>,
        mut send: SendStream,
        mut recv: RecvStream,
        command: u8,
    ) -> io::Result<Self> {
        let mut request = [0; 8];
        request[0] = command;
        request[1..].copy_from_slice(&UNSPECIFIED_ADDRESS);
        send.write_all(&request).await?;
        let (association, inbound) = Association::new();
        let weak = Arc::downgrade(carrier);
        let registration = Arc::clone(&association);
        let reader = tokio::spawn(async move {
            while let Ok(target) = read_address(&mut recv).await {
                let Ok(id) = recv.read_u16().await else { break };
                let Some(carrier) = weak.upgrade() else { break };
                if !carrier.state.map(id, target, &registration) {
                    break;
                }
            }
            if let Some(carrier) = weak.upgrade() {
                carrier.state.close(&registration);
            }
        });
        Ok(Self {
            send,
            inbound,
            association,
            carrier: Arc::clone(carrier),
            reader,
        })
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        self.carrier.state.close(&self.association);
        self.reader.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn address_round_trip_and_invalid_frames() {
        for target in [
            Target {
                host: "example.org".to_string(),
                port: 443,
            },
            Target {
                host: "127.0.0.1".to_string(),
                port: 53,
            },
            Target {
                host: "2001:db8::1".to_string(),
                port: 853,
            },
        ] {
            let bytes = SocksAddr::encode(&target);
            let read = read_address(&mut bytes.as_slice()).await.expect("address");
            assert_eq!(read, target);
        }
        assert!(read_address(&mut [0x02u8, 0, 1].as_slice()).await.is_err());
        assert!(read_address(&mut [0x03u8, 0].as_slice()).await.is_err());
        assert!(read_address(&mut [0x01u8, 1, 2].as_slice()).await.is_err());
    }
}
