//! Hysteria2 outbound (`adapter/outbound/hysteria2.go`,
//! `sing-quic/hysteria2`).
//!
//! The authentication request is HTTP/3: a POST to `https://hysteria/auth`
//! with the password in `Hysteria-Auth`, the receive rate in
//! `Hysteria-CC-RX` and random padding in `Hysteria-Padding`; the server
//! answers status `233` when the password is accepted. After that each TCP
//! session is a bidirectional QUIC stream with a Hysteria2 request frame:
//!
//! ```text
//! 0x401 (QUIC varint) || address length (varint) || address ||
//! padding length (varint) || padding
//! ```
//!
//! and the server answers `status (0=ok,1=error) || message length (varint) ||
//! message || padding length (varint) || padding`, then the byte stream.
//! The client reads that answer on the first read so the application can
//! send before a server that prefixes its answer to the first reply.
//!
//! Implemented: TCP, UDP (QUIC datagram sessions, see `outbound::udp::
//! Hysteria2Udp`), `password`, `sni`/`skip-cert-verify`/`alpn`, `up`/`down`
//! validation, `handshake-timeout`, `ports`/`hop-interval`, `obfs:
//! salamander|gecko`, `udp-mtu`, `bbr-profile`, `realm-opts` (the rendezvous
//! is in `hysteria2_realm`) and the QUIC receive/congestion tuning.
//!
//! TCP streams and UDP sessions share an authenticated carrier per outbound
//! and route. UDP replies are routed by session ID.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, ReadBuf, join};

use super::h3;
use super::quic::{
    self, BbrProfile, CongestionController, Gecko, HopConfig, Hysteria2SendRate, Obfs, QuicOptions,
    Salamander,
};
use super::tls::ClientTls;
use super::{DialError, DialSetup, Dialed, Target};
use quinn::{Connection, Endpoint, RecvStream, SendStream};

use crate::proxies::Hysteria2Outbound;

mod pool;

pub(crate) use pool::Hysteria2Pool;
use pool::Lease;
pub(super) use pool::PacketSession;

const AUTH_STATUS: u16 = 233;
const TCP_REQUEST: u64 = 0x401;

fn timeout_error(timeout: Duration) -> DialError {
    DialError::Timeout(timeout)
}

fn handshake(protocol: &'static str, message: impl std::fmt::Display) -> DialError {
    DialError::Handshake {
        protocol,
        source: io::Error::other(message.to_string()),
    }
}

/// The numeric peer rate caps the configured upload rate. Zero or a missing
/// rate means the local setting applies, and `auto` selects BBR.
fn negotiated_send_rate(local_bps: u64, peer_rx: Option<&str>) -> u64 {
    match peer_rx {
        Some("auto") => 0,
        Some(value) if value.bytes().all(|byte| byte.is_ascii_digit()) => {
            match value.parse::<u64>() {
                Ok(rate) if rate != 0 => local_bps.min(rate),
                _ => local_bps,
            }
        }
        _ => local_bps,
    }
}

async fn read_varint(recv: &mut RecvStream) -> io::Result<u64> {
    h3::read_varint_async(recv).await?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Hysteria2 TCP response is incomplete",
        )
    })
}

async fn read_tcp_response(mut recv: RecvStream) -> io::Result<RecvStream> {
    let mut status = [0u8; 1];
    recv.read_exact(&mut status)
        .await
        .map_err(io::Error::other)?;
    let message_len = read_varint(&mut recv).await?;
    if message_len > 2048 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Hysteria2 TCP response message too long",
        ));
    }
    let mut message = vec![0u8; message_len as usize];
    recv.read_exact(&mut message)
        .await
        .map_err(io::Error::other)?;
    let padding_len = read_varint(&mut recv).await?;
    if padding_len > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Hysteria2 TCP response padding too long",
        ));
    }
    let mut padding = vec![0u8; padding_len as usize];
    recv.read_exact(&mut padding)
        .await
        .map_err(io::Error::other)?;
    if status[0] == 0 {
        Ok(recv)
    } else {
        Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!(
                "Hysteria2 remote error: {}",
                String::from_utf8_lossy(&message)
            ),
        ))
    }
}

enum Receive {
    Answer(Pin<Box<dyn Future<Output = io::Result<RecvStream>> + Send>>),
    Data(RecvStream),
    Closed,
}

/// A server can prefix its response to the first upstream payload. Keep the
/// write direction available while the initial read is still waiting for it.
struct TcpReader {
    recv: Receive,
    _lease: Lease,
}

impl AsyncRead for TcpReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let state = &mut self.get_mut().recv;
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Receive::Answer(answer) = state {
            match ready!(answer.as_mut().poll(cx)) {
                Ok(recv) => *state = Receive::Data(recv),
                Err(error) => {
                    *state = Receive::Closed;
                    return Poll::Ready(Err(error));
                }
            }
        }
        match state {
            Receive::Data(recv) => Pin::new(recv).poll_read(cx, buffer),
            _ => Poll::Ready(Ok(())),
        }
    }
}

/// A Hysteria2 QUIC connection after the HTTP/3 authentication succeeded.
/// The `hold` streams are the client control/QPACK streams the HTTP/3 session
/// opened; they must stay alive while the connection carries TCP or UDP.
struct Authenticated {
    connection: Connection,
    _endpoint: Endpoint,
    _hold: Vec<SendStream>,
    udp_enabled: bool,
}

/// Establish the QUIC connection and perform the Hysteria2 HTTP/3
/// authentication. Shared by the TCP dial and the UDP association.
async fn connect_authenticated(
    option: &Hysteria2Outbound,
    hops: &[&crate::proxies::Proxy],
    tls: &ClientTls,
    timeout: Duration,
) -> Result<Authenticated, DialError> {
    let quic_options = quic_options(option)?;
    let handshake_timeout = if option.handshake_timeout == 0 {
        timeout
    } else {
        Duration::from_secs(option.handshake_timeout)
    };
    let (connection, endpoint) = if let Some(realm) = &option.realm {
        if !hops.is_empty() {
            return Err(DialError::Chain(
                "Hysteria2 realm rendezvous over a dialer-proxy is unsupported".into(),
            ));
        }
        // The realm rendezvous owns the UDP socket: STUN discovery, the HTTP
        // control exchange and hole punching happen before the same socket
        // carries the QUIC handshake to the returned peer address.
        let rendezvous: Pin<
            Box<dyn Future<Output = Result<(Connection, Endpoint), DialError>> + Send>,
        > = Box::pin(super::hysteria2_realm::connect(
            realm,
            &option.server,
            &option.tls_settings,
            tls,
            &quic_options,
            timeout,
            handshake_timeout,
        ));
        rendezvous.await?
    } else {
        quic::connect_via(
            &option.server,
            &option.server,
            option.port,
            &option.tls_settings,
            tls,
            &quic_options,
            handshake_timeout,
            hops,
        )
        .await?
    };

    // HTTP/3 authentication.
    let session = h3::Session::open(connection.clone(), endpoint.clone())
        .await
        .map_err(|e| handshake("hysteria2", format!("HTTP/3 session: {e}")))?;
    let padding = "a".repeat(256);
    let receive = option.receive_bps.to_string();
    let headers = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "hysteria"),
        (":path", "/auth"),
        ("hysteria-auth", option.password.expose()),
        ("hysteria-cc-rx", receive.as_str()),
        ("hysteria-padding", padding.as_str()),
    ];
    let response = tokio::time::timeout(handshake_timeout, session.request(&headers))
        .await
        .map_err(|_| timeout_error(handshake_timeout))?
        .map_err(|e| handshake("hysteria2", format!("auth request: {e}")))?;
    if response.status != AUTH_STATUS {
        return Err(DialError::Handshake {
            protocol: "hysteria2",
            source: io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("authentication failed, status code: {}", response.status),
            ),
        });
    }
    let send_bps = negotiated_send_rate(option.send_bps, response.get("hysteria-cc-rx"));
    if let Some(rate) = &quic_options.hysteria2_send_rate {
        rate.select(send_bps);
    }
    tracing::debug!(
        server = %connection.remote_address(),
        controller = if send_bps == 0 { "bbr" } else { "brutal" },
        send_bps,
        "Hysteria2 upload congestion configured"
    );
    let hold = session.into_hold();
    Ok(Authenticated {
        connection,
        _endpoint: endpoint,
        _hold: hold,
        udp_enabled: matches!(
            response.get("hysteria-udp"),
            Some("1" | "t" | "T" | "true" | "True" | "TRUE")
        ),
    })
}

/// Dial `target` through a Hysteria2 server.
pub async fn dial(
    option: &Hysteria2Outbound,
    target: &Target,
    tls: &ClientTls,
    timeout: Duration,
) -> Result<Dialed, DialError> {
    let (mut lease, mut setup) = option.pool.acquire(option, &[], tls, timeout).await?;
    let mut opened = tokio::time::timeout(timeout, lease.connection().open_bi())
        .await
        .map_err(|_| timeout_error(timeout))?;
    if opened.is_err() && setup == DialSetup::Reused {
        // The carrier closed before any bytes from this dial were written.
        drop(lease);
        (lease, setup) = option.pool.acquire(option, &[], tls, timeout).await?;
        opened = tokio::time::timeout(timeout, lease.connection().open_bi())
            .await
            .map_err(|_| timeout_error(timeout))?;
    }
    let (mut send, recv) =
        opened.map_err(|e| handshake("hysteria2", format!("open stream: {e}")))?;
    let mut request = Vec::with_capacity(target.host.len() + 20);
    h3::encode_varint(TCP_REQUEST, &mut request);
    h3::encode_varint(target.authority().len() as u64, &mut request);
    request.extend_from_slice(target.authority().as_bytes());
    h3::encode_varint(0, &mut request); // padding length
    send.write_all(&request)
        .await
        .map_err(|e| handshake("hysteria2", format!("TCP request: {e}")))?;
    let server = lease.connection().remote_address();
    let reader = TcpReader {
        recv: Receive::Answer(Box::pin(read_tcp_response(recv))),
        _lease: lease,
    };
    Ok(Dialed {
        setup,
        stream: Box::new(join(reader, send)),
        server,
    })
}

/// The Hysteria UDP session payload MTU: `udp-mtu`, or the pinned default
/// (quic-go's 1200-byte maximum datagram minus a 3-byte datagram frame).
pub(crate) fn udp_session_mtu(option: &Hysteria2Outbound) -> usize {
    if option.udp_mtu == 0 {
        1197
    } else {
        usize::from(option.udp_mtu)
    }
}

/// Map the parsed Hysteria2 block onto the shared QUIC transport, including
/// the pinned "hysteria2 always selects BBR" rule and its initial window.
fn quic_options(option: &Hysteria2Outbound) -> Result<QuicOptions, DialError> {
    let alpn = if option.alpn.is_empty() {
        vec!["h3".to_string()]
    } else {
        option.alpn.clone()
    };
    let mut quic_options = QuicOptions::new(alpn);
    quic_options.keep_alive = Some(Duration::from_secs(10));
    quic_options.datagrams = true;
    if option.udp_mtu != 0 {
        quic_options.udp_mtu = Some(option.udp_mtu);
    }
    if !option.ports.is_empty() {
        quic_options.hop = Some(HopConfig {
            ports: option.ports.clone(),
            interval: Duration::from_secs(option.hop_interval.0),
            interval_max: Duration::from_secs(option.hop_interval.1),
        });
    }
    if let (Some(kind), Some(password)) = (option.obfs.as_deref(), &option.obfs_password) {
        let password = password.expose().as_bytes().to_vec();
        quic_options.obfs = match kind {
            "salamander" => Some(Obfs::Salamander(Salamander { password })),
            "gecko" => Some(Obfs::Gecko(Gecko::new(
                password,
                option.obfs_min_packet_size as usize,
                option.obfs_max_packet_size as usize,
            ))),
            other => {
                return Err(handshake(
                    "hysteria2",
                    format!("obfs '{other}' is not implemented"),
                ))
            }
        };
    }
    if let Some(profile) = option.bbr_profile.as_deref().and_then(BbrProfile::parse) {
        quic_options.bbr_profile = Some(profile);
    }
    quic_options.hysteria2_send_rate =
        (option.send_bps != 0).then(|| Arc::new(Hysteria2SendRate::default()));
    // The BBR fallback uses `cwnd` packets (default 32) as its initial
    // window. `bbr-profile` is
    // the pinned BBR gain profile; quinn has no gain selector, so
    // `quic::bbr_initial_window` maps the profile onto the window and it wins
    // over `cwnd` when both are set.
    let packets = if option.cwnd == 0 { 32 } else { option.cwnd };
    quic_options.congestion_controller = CongestionController::Bbr;
    quic_options.initial_congestion_window = Some(u64::from(packets) * 1200);
    if let Some(window) = option.stream_receive_window {
        quic_options.stream_receive_window = window;
    }
    if let Some(window) = option.connection_receive_window {
        quic_options.connection_receive_window = window;
    }
    Ok(quic_options)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_response_selects_the_upload_rate() {
        for (local, peer, expected) in [
            (10_000_000, Some("1000000"), 1_000_000),
            (1_000_000, Some("10000000"), 1_000_000),
            (10_000_000, Some("auto"), 0),
            (10_000_000, Some("0"), 10_000_000),
            (10_000_000, None, 10_000_000),
            (10_000_000, Some("+1000000"), 10_000_000),
            (0, Some("1000000"), 0),
        ] {
            assert_eq!(negotiated_send_rate(local, peer), expected, "{peer:?}");
        }
    }

    #[test]
    fn tcp_request_frame_has_the_pinned_layout() {
        let target = Target {
            host: "example.com".into(),
            port: 443,
        };
        let mut frame = Vec::new();
        h3::encode_varint(TCP_REQUEST, &mut frame);
        h3::encode_varint(target.authority().len() as u64, &mut frame);
        frame.extend_from_slice(target.authority().as_bytes());
        h3::encode_varint(0, &mut frame);
        assert_eq!(&frame[..2], &[0x44, 0x01]); // 0x401 in two-byte QUIC varint
        assert_eq!(frame[2], 15); // "example.com:443"
        assert_eq!(&frame[3..18], b"example.com:443");
        assert_eq!(frame[18], 0);
    }
}
