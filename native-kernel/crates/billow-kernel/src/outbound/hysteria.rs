//! Hysteria v1 outbound (`adapter/outbound/hysteria.go`,
//! `transport/hysteria/core`).
//!
//! One QUIC connection (ALPN `hysteria` by default) carries a control stream
//! with a binary hello and one bidirectional stream per TCP session:
//!
//! - control: `version=3 (u8) || sendBPS (u64 BE) || recvBPS (u64 BE) ||
//!   auth length (u16 BE) || auth`, answered by `ok (u8) || sendBPS (u64) ||
//!   recvBPS (u64) || message length (u16) || message`;
//! - session: `udp (u8=0) || host length (u16 BE) || host || port (u16 BE)`,
//!   answered by `ok (u8) || udp session id (u32) || message length (u16) ||
//!   message`, then the raw byte stream.
//!
//! Implemented: TCP, the `udp=1` datagram session (one stream for the
//! server-assigned session id, `session|host|port|msg/frag|data` datagrams),
//! `auth`/`auth-str`, `sni`/`skip-cert-verify`/`alpn`, `up`/`down` validation,
//! port hopping (`ports`/`hop-interval`), the XPlus obfuscator (`obfs`), the
//! `wechat[-video]` transport and `fast-open`. `faketcp` is refused by name at
//! dial time (raw-socket TCP stack). TCP and UDP reuse an authenticated
//! connection and share the upload rate selected by the peer.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf, join};

use super::hysteria_pool::{self, PacketSession, Sessions};
use super::quic::{self, BrutalSendRate, HopConfig, Obfs, QuicOptions, QuicStream, WeChat, XPlus};
use super::tls::ClientTls;
use super::{DialError, Dialed, Target};

use crate::proxies::{HysteriaOutbound, HysteriaProtocol};

const PROTOCOL_VERSION: u8 = 3;

/// Decode standard base64 (the `auth` option is `base64.StdEncoding` in the
/// pinned client). Padding is required, as Go's decoder requires it by default.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err("base64 length is not a multiple of 4".to_string());
    }
    let value = |c: u8| -> Option<u8> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (index, chunk) in bytes.chunks(4).enumerate() {
        let last = index + 1 == bytes.len() / 4;
        let pad = chunk.iter().rev().take_while(|c| **c == b'=').count();
        if pad > 2 || (!last && pad > 0) {
            return Err("base64 padding is misplaced".to_string());
        }
        let mut block = [0u8; 4];
        for (slot, byte) in block.iter_mut().zip(chunk) {
            *slot = if *byte == b'=' {
                0
            } else {
                value(*byte).ok_or_else(|| "base64 has an invalid character".to_string())?
            };
        }
        let triple = ((block[0] as u32) << 18)
            | ((block[1] as u32) << 12)
            | ((block[2] as u32) << 6)
            | block[3] as u32;
        out.push((triple >> 16) as u8);
        if pad < 2 {
            out.push((triple >> 8) as u8);
        }
        if pad < 1 {
            out.push(triple as u8);
        }
    }
    Ok(out)
}

/// `utils.StringToBps`: a bare integer means Mbps (1e6 bits/s = 125000
/// bytes/s); otherwise `^(\d+)\s*([KMGT]?)([Bb])ps$`, where `bps` is bits and
/// `Bps` is bytes.
pub fn string_to_bps(input: &str) -> u64 {
    if input.is_empty() {
        return 0;
    }
    if let Ok(value) = input.parse::<u64>() {
        return value.saturating_mul(125_000);
    }
    let Some((number, rest)) = input.split_once(|c: char| !c.is_ascii_digit()) else {
        return 0;
    };
    let Ok(value) = number.parse::<u64>() else {
        return 0;
    };
    let rest = rest.trim_start();
    let (multiplier, tail) = match rest.chars().next() {
        Some('K') => (1_000u64, &rest[1..]),
        Some('M') => (1_000_000, &rest[1..]),
        Some('G') => (1_000_000_000, &rest[1..]),
        Some('T') => (1_000_000_000_000, &rest[1..]),
        _ => (1, rest),
    };
    let mut bps = value.saturating_mul(multiplier);
    match tail {
        "bps" => bps /= 8,
        "Bps" => {}
        _ => return 0,
    }
    bps
}

/// `utils.StringToBps` validation: a bare integer means Mbps; otherwise the
/// pinned regex is `^(\d+)\s*([KMGT]?)([Bb])ps$`.
pub fn valid_speed(input: &str) -> bool {
    string_to_bps(input) > 0
}

fn write_u16(out: &mut Vec<u8>, value: usize) -> Result<(), DialError> {
    let value = u16::try_from(value).map_err(|_| DialError::Handshake {
        protocol: "hysteria",
        source: io::Error::new(io::ErrorKind::InvalidInput, "field longer than 65535 bytes"),
    })?;
    out.extend_from_slice(&value.to_be_bytes());
    Ok(())
}

/// Build the QUIC transport options shared by the TCP and UDP sessions.
fn transport_options(option: &HysteriaOutbound) -> Result<QuicOptions, DialError> {
    let alpn = if option.alpn.is_empty() {
        vec!["hysteria".to_string()]
    } else {
        option.alpn.clone()
    };
    let mut quic_options = QuicOptions::new(alpn);
    quic_options.keep_alive = Some(Duration::from_secs(10));
    quic_options.datagrams = true;
    quic_options.mtu_discovery = !option.disable_mtu_discovery;
    if let Some(window) = option.stream_receive_window {
        quic_options.stream_receive_window = window;
    }
    if let Some(window) = option.connection_receive_window {
        quic_options.connection_receive_window = window;
    }
    let obfs_key = option.obfs.as_ref().map(|key| key.as_bytes().to_vec());
    quic_options.obfs = match option.protocol {
        // The pinned `wechat` transport always wraps the socket: with no
        // `obfs` it uses the dummy (identity) obfuscator under the header.
        HysteriaProtocol::WeChat => Some(Obfs::WeChat(WeChat { key: obfs_key })),
        HysteriaProtocol::FakeTcp => {
            // The pinned Linux build implements this as a userspace TCP stack
            // over raw `IPConn` handles plus iptables (`conns/faketcp/tcp_linux.go`,
            // build tags `linux && !no_fake_tcp`); every other platform returns
            // "faketcp is not supported on this platform" (`tcp_stub.go`).
            // Reproducing it needs CAP_NET_RAW, an iptables rule and a TCP
            // state machine, none of which a sandboxed proxy kernel can assume.
            return Err(DialError::Handshake {
                protocol: "hysteria",
                source: io::Error::new(
                    io::ErrorKind::Unsupported,
                    "protocol 'faketcp' needs a raw-socket TCP stack (CAP_NET_RAW + iptables + a gopacket-based TCP implementation); the pinned engine implements it on Linux only and returns 'faketcp is not supported on this platform' elsewhere",
                ),
            });
        }
        HysteriaProtocol::Udp => obfs_key.map(|key| Obfs::XPlus(XPlus { key })),
    };
    // The pinned client only hops on the plain UDP transport; `wechat` and
    // `faketcp` ignore `ports` (the transport selects its own socket).
    if option.protocol == HysteriaProtocol::Udp && !option.ports.is_empty() {
        let interval = Duration::from_secs(option.hop_interval.max(1));
        quic_options.hop = Some(HopConfig::new(&option.ports, interval, interval, true));
    }
    Ok(quic_options)
}

/// Open the QUIC connection and complete the binary control hello.
async fn connect_control(
    option: &HysteriaOutbound,
    hops: &[&crate::proxies::Proxy],
    tls: &ClientTls,
    timeout: Duration,
) -> Result<Arc<super::quic_pool::Carrier<Sessions>>, DialError> {
    let rate = Arc::new(BrutalSendRate::default());
    let mut quic_options = transport_options(option)?;
    quic_options.brutal_send_rate = Some(Arc::clone(&rate));
    let (connection, endpoint) = quic::connect_via(
        &option.server,
        &option.server,
        option.port,
        &option.tls_settings,
        tls,
        &quic_options,
        timeout,
        hops,
    )
    .await?;

    let peer_rate = tokio::time::timeout(timeout, exchange_hello(option, &connection))
        .await
        .map_err(|_| DialError::Timeout(timeout))??;
    // A successful server normally supplies its receive rate. Retain the
    // configured upload rate if an older peer supplies a zero placeholder.
    let send_bps = if peer_rate == 0 {
        option.send_bps
    } else {
        peer_rate
    };
    rate.select(send_bps);
    tracing::debug!(
        server = %connection.remote_address(),
        send_bps,
        "Hysteria upload congestion configured"
    );
    let udp_enabled = connection.max_datagram_size().is_some();
    let carrier = hysteria_pool::authenticated(
        "hysteria",
        connection,
        endpoint,
        Vec::new(),
        udp_enabled,
        None,
    );
    quic::start_socket_hopping(&carrier, quic_options, hops, tls, timeout);
    Ok(carrier)
}

async fn exchange_hello(
    option: &HysteriaOutbound,
    connection: &quinn::Connection,
) -> Result<u64, DialError> {
    let (mut control_send, mut control_recv) =
        connection
            .open_bi()
            .await
            .map_err(|e| DialError::Handshake {
                protocol: "hysteria",
                source: io::Error::other(format!("open control stream: {e}")),
            })?;
    let mut hello = Vec::with_capacity(19 + option.auth.len());
    hello.push(PROTOCOL_VERSION);
    hello.extend_from_slice(&option.send_bps.to_be_bytes());
    hello.extend_from_slice(&option.receive_bps.to_be_bytes());
    write_u16(&mut hello, option.auth.len())?;
    hello.extend_from_slice(&option.auth);
    control_send
        .write_all(&hello)
        .await
        .map_err(|e| DialError::Handshake {
            protocol: "hysteria",
            source: io::Error::other(format!("client hello: {e}")),
        })?;

    let mut head = [0u8; 19];
    control_recv
        .read_exact(&mut head)
        .await
        .map_err(|e| DialError::Handshake {
            protocol: "hysteria",
            source: io::Error::other(format!("server hello: {e}")),
        })?;
    if head[0] != 1 {
        let message_len = u16::from_be_bytes([head[17], head[18]]) as usize;
        let mut message = vec![0u8; message_len.min(2048)];
        let _ = control_recv.read_exact(&mut message).await;
        return Err(DialError::Handshake {
            protocol: "hysteria",
            source: io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "authentication failed: {}",
                    String::from_utf8_lossy(&message)
                ),
            ),
        });
    }
    // The control stream is not used after the hello.
    let _ = control_send.finish();
    Ok(u64::from_be_bytes(
        head[9..17].try_into().expect("server receive rate"),
    ))
}

/// Dial `target` through a Hysteria v1 server.
pub async fn dial(
    option: &HysteriaOutbound,
    target: &Target,
    tls: &ClientTls,
    timeout: Duration,
) -> Result<Dialed, DialError> {
    dial_via(option, target, &[], tls, timeout).await
}

pub(super) async fn dial_via(
    option: &HysteriaOutbound,
    target: &Target,
    hops: &[&crate::proxies::Proxy],
    tls: &ClientTls,
    timeout: Duration,
) -> Result<Dialed, DialError> {
    let (lease, setup, mut send, recv) = option
        .pool
        .open_stream(hops, tls, timeout, || {
            connect_control(option, hops, tls, timeout)
        })
        .await?;
    let mut request = Vec::with_capacity(5 + target.host.len());
    request.push(0); // TCP, not UDP
    write_u16(&mut request, target.host.len())?;
    request.extend_from_slice(target.host.as_bytes());
    request.extend_from_slice(&target.port.to_be_bytes());
    send.write_all(&request)
        .await
        .map_err(|e| DialError::Handshake {
            protocol: "hysteria",
            source: io::Error::other(format!("client request: {e}")),
        })?;

    let server = lease.connection().remote_address();
    let mut reader = lease.reader(recv);
    let stream: super::BoxStream = if option.fast_open {
        // Read the server verdict on the first read, after sending early data.
        Box::new(join(EarlyResponse::new(reader), send))
    } else {
        tokio::time::timeout(timeout, read_response(&mut reader))
            .await
            .map_err(|_| DialError::Timeout(timeout))??;
        Box::new(join(reader, send))
    };
    Ok(Dialed {
        setup,
        stream,
        server,
    })
}

/// A Hysteria v1 UDP session: the control connection, the UDP request stream
/// (kept open for the session lifetime) and the server-assigned session id.
pub struct HysteriaUdpSession {
    pub connection: quinn::Connection,
    pub endpoint: quinn::Endpoint,
    pub stream: QuicStream,
    pub session_id: u32,
    packets: PacketSession,
}

impl HysteriaUdpSession {
    pub async fn recv_datagram(&mut self) -> Option<Bytes> {
        // The peer can close this request stream independently of the carrier.
        let mut discarded = [0; 64];
        loop {
            tokio::select! {
                biased;
                result = self.stream.read(&mut discarded) => match result {
                    Ok(n) if n > 0 => {}
                    _ => return None,
                },
                packet = self.packets.incoming.recv() => return packet,
            }
        }
    }
}

/// Open a Hysteria v1 UDP session (`core.Client.DialUDP`): `udp=1` request on a
/// bidirectional stream, then a 7-byte response carrying the session id. The
/// stream is held open; datagrams flow on the connection.
pub async fn dial_udp(
    option: &HysteriaOutbound,
    tls: &ClientTls,
    timeout: Duration,
) -> Result<HysteriaUdpSession, DialError> {
    dial_udp_via(option, &[], tls, timeout).await
}

pub(super) async fn dial_udp_via(
    option: &HysteriaOutbound,
    hops: &[&crate::proxies::Proxy],
    tls: &ClientTls,
    timeout: Duration,
) -> Result<HysteriaUdpSession, DialError> {
    let (lease, _, mut send, recv) = option
        .pool
        .open_stream(hops, tls, timeout, || {
            connect_control(option, hops, tls, timeout)
        })
        .await?;
    // `WriteClientRequest{UDP: true}`: flag, empty host, port 0.
    send.write_all(&[1, 0, 0, 0, 0])
        .await
        .map_err(|e| DialError::Handshake {
            protocol: "hysteria",
            source: io::Error::other(format!("UDP request: {e}")),
        })?;
    let connection = lease.connection().clone();
    let endpoint = lease.endpoint().clone();
    let mut stream = QuicStream::new(send, recv, connection.clone(), endpoint.clone());
    let session_id = tokio::time::timeout(timeout, read_response(&mut stream))
        .await
        .map_err(|_| DialError::Timeout(timeout))??;
    let packets = lease.register_udp(Some(session_id))?;
    Ok(HysteriaUdpSession {
        connection,
        endpoint,
        stream,
        session_id,
        packets,
    })
}

/// Read the 7-byte session response and, on failure, its message. Returns the
/// server-assigned UDP session id (0 for TCP sessions).
pub(crate) async fn read_response<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<u32, DialError> {
    let mut response = [0u8; 7];
    stream
        .read_exact(&mut response)
        .await
        .map_err(|e| DialError::Handshake {
            protocol: "hysteria",
            source: io::Error::other(format!("server response: {e}")),
        })?;
    if response[0] != 1 {
        let message_len = u16::from_be_bytes([response[5], response[6]]) as usize;
        let mut message = vec![0u8; message_len.min(2048)];
        let _ = stream.read_exact(&mut message).await;
        return Err(DialError::Handshake {
            protocol: "hysteria",
            source: io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("connection rejected: {}", String::from_utf8_lossy(&message)),
            ),
        });
    }
    Ok(u32::from_be_bytes([
        response[1],
        response[2],
        response[3],
        response[4],
    ]))
}

/// A stream whose 7-byte session response is read lazily (`fast-open`).
struct EarlyResponse<S> {
    inner: S,
    pending: Option<[u8; 7]>,
    filled: usize,
}

impl<S> EarlyResponse<S> {
    fn new(inner: S) -> EarlyResponse<S> {
        EarlyResponse {
            inner,
            pending: Some([0u8; 7]),
            filled: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for EarlyResponse<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(pending) = &mut this.pending {
            while this.filled < pending.len() {
                let mut slot = [0u8; 7];
                let available = pending.len() - this.filled;
                let mut read = ReadBuf::new(&mut slot[..available]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut read) {
                    Poll::Ready(Ok(())) => {
                        let count = read.filled().len();
                        if count == 0 {
                            this.pending = None;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "hysteria: the connection closed before the server response",
                            )));
                        }
                        pending[this.filled..this.filled + count]
                            .copy_from_slice(&read.filled()[..count]);
                        this.filled += count;
                    }
                    Poll::Ready(Err(error)) => {
                        this.pending = None;
                        return Poll::Ready(Err(error));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            if pending[0] != 1 {
                this.pending = None;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "hysteria: the server rejected the TCP request",
                )));
            }
            this.pending = None;
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_the_standard_alphabet() {
        for (raw, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("hello world", "aGVsbG8gd29ybGQ="),
        ] {
            assert_eq!(decode_base64(encoded).unwrap(), raw.as_bytes());
        }
        assert!(decode_base64("Zg=").is_err());
        assert!(decode_base64("!!!!").is_err());
    }

    #[test]
    fn speed_validation_matches_the_pinned_regex() {
        for good in ["50", "50 Mbps", "1 Gbps", "1000 bps", "2KBps"] {
            assert!(valid_speed(good), "{good}");
        }
        for bad in ["", "0", "50 mbps", "fast", "Mbps"] {
            assert!(!valid_speed(bad), "{bad}");
        }
    }
}
