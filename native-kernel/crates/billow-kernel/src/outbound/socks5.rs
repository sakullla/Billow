//! SOCKS5 outbound (RFC 1928 + RFC 1929 username/password), optionally over TLS.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{connect_hop, handshake, tls, BoxStream, DialError, DialSetup, Dialed, SocksAddr, Target};
use crate::proxies::{Proxy, Socks5Outbound};
use crate::smart_udp::{DialerFeedback, DIALER_FEEDBACK};

use super::tls::ClientTls;
use super::udp::{self, PacketTransport};

const ACTIVE_RELAY_CLOSE_WINDOW: Duration = Duration::from_secs(2);

pub async fn dial(
    option: &Socks5Outbound,
    target: &Target,
    via: &[&Proxy],
    _timeout: Duration,
    tls: &ClientTls,
) -> Result<Dialed, DialError> {
    if !via.is_empty() {
        return Err(DialError::Chain(format!(
            "socks5 '{}' reached through a dialer-proxy chain: internal dispatch reached dial() instead of tunnel()",
            option.server
        )));
    }
    let (tcp, server) = connect_hop(&option.server, option.port).await?;
    let stream = connect_stream(Box::new(tcp), option, target, tls).await?;
    Ok(Dialed { stream, server, setup: DialSetup::Fresh })
}

/// Open a SOCKS5 CONNECT tunnel and return its read and write halves.
pub async fn tunnel(
    option: &Socks5Outbound,
    target: &str,
    port: u16,
    via: &[&Proxy],
    timeout: Duration,
    tls: &ClientTls,
) -> Result<(tokio::io::ReadHalf<BoxStream>, tokio::io::WriteHalf<BoxStream>), DialError> {
    let target = Target {
        host: target.to_string(),
        port,
    };
    let dialed = dial(option, &target, via, timeout, tls).await?;
    Ok(tokio::io::split(dialed.stream))
}

/// Negotiate SOCKS5 over a locally connected or tunnelled server stream.
pub(super) async fn connect_stream(
    mut stream: BoxStream,
    option: &Socks5Outbound,
    target: &Target,
    tls: &ClientTls,
) -> Result<BoxStream, DialError> {
    if option.tls {
        stream = Box::new(
            tls::wrap_stream(stream, &option.server, &option.tls_settings, tls)
                .await
                .map_err(|e| handshake("socks5 tls", e))?,
        );
    }
    negotiate(&mut stream, option, target)
        .await
        .map_err(|e| handshake("socks5", e))?;
    Ok(stream)
}

async fn negotiate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    option: &Socks5Outbound,
    target: &Target,
) -> io::Result<()> {
    authenticate(stream, option).await?;
    request(stream, 0x01, target).await.map(|_| ())
}

#[cfg(test)]
#[tokio::test]
async fn negotiation_flushes_each_request_on_a_buffered_hop() {
    let loaded = crate::config::load_profile_config(
        "proxies: [{name: exit, type: socks5, server: 127.0.0.1, port: 1080, username: u, password: p}]",
        "fixture",
    ).unwrap();
    let crate::proxies::Protocol::Socks5(option) = &loaded.config.proxies[0].protocol else {
        panic!("expected SOCKS5 outbound");
    };
    let target = Target { host: "127.0.0.1".into(), port: 443 };
    let (client, mut peer) = tokio::io::duplex(64);
    let mut client = tokio::io::BufWriter::new(client);
    let exchange = async {
        for (request, response) in [
            (b"\x05\x02\x00\x02".as_slice(), b"\x05\x02".as_slice()),
            (b"\x01\x01u\x01p".as_slice(), b"\x01\x00".as_slice()),
            (b"\x05\x01\x00\x01\x7f\x00\x00\x01\x01\xbb".as_slice(),
             b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00".as_slice()),
        ] {
            let mut received = vec![0; request.len()];
            peer.read_exact(&mut received).await.unwrap();
            assert_eq!(received, request);
            peer.write_all(response).await.unwrap();
        }
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(1), async {
        tokio::join!(negotiate(&mut client, option, &target), exchange)
    }).await.expect("SOCKS5 negotiation stalled");
    result.unwrap();
}

/// RFC 1928 method negotiation plus RFC 1929 authentication.
async fn authenticate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    option: &Socks5Outbound,
) -> io::Result<()> {
    if option.username.is_some() {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    stream.flush().await?;
    let mut selection = [0u8; 2];
    stream.read_exact(&mut selection).await?;
    if selection[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a SOCKS5 server",
        ));
    }
    match selection[1] {
        0x00 => {}
        0x02 => {
            let Some(username) = &option.username else {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 server requires username/password but none was configured",
                ));
            };
            let password = option.password.as_ref().map(|p| p.expose()).unwrap_or("");
            let mut auth = vec![0x01, username.expose().len() as u8];
            auth.extend_from_slice(username.expose().as_bytes());
            auth.push(password.len() as u8);
            auth.extend_from_slice(password.as_bytes());
            stream.write_all(&auth).await?;
            stream.flush().await?;
            let mut status = [0u8; 2];
            stream.read_exact(&mut status).await?;
            if status[1] != 0x00 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 username/password authentication failed",
                ));
            }
        }
        0xFF => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 server accepted none of the offered methods",
            ));
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("SOCKS5 server selected unoffered method {other:#x}"),
            ));
        }
    }
    Ok(())
}

/// Send one CONNECT/UDP-ASSOCIATE request and return the server's bound address.
async fn request<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    command: u8,
    target: &Target,
) -> io::Result<SocketAddr> {
    let mut request = Vec::with_capacity(3 + 3 + target.host.len());
    request.extend_from_slice(&[0x05, command, 0x00]);
    request.extend_from_slice(&SocksAddr::encode(target));
    stream.write_all(&request).await?;
    stream.flush().await?;
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await?;
    if reply[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad SOCKS5 reply version",
        ));
    }
    if reply[1] != 0x00 {
        let reason = match reply[1] {
            0x01 => "general failure",
            0x02 => "not allowed by ruleset",
            0x03 => "network unreachable",
            0x04 => "host unreachable",
            0x05 => "connection refused",
            0x06 => "TTL expired",
            0x07 => "command not supported",
            0x08 => "address type not supported",
            _ => "unknown",
        };
        let command = if command == 0x03 { "UDP ASSOCIATE" } else { "CONNECT" };
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 {command} failed: {reason} ({:#04x})", reply[1]),
        ));
    }
    // BND.ADDR/BND.PORT: the relay the client must use for UDP.
    let host = match reply[3] {
        0x01 => {
            let mut addr = [0u8; 4];
            stream.read_exact(&mut addr).await?;
            IpAddr::from(addr)
        }
        0x04 => {
            let mut addr = [0u8; 16];
            stream.read_exact(&mut addr).await?;
            IpAddr::from(addr)
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            match String::from_utf8_lossy(&name).parse::<IpAddr>() {
                Ok(ip) => ip,
                // A named relay is unusual; resolve it through the system.
                Err(_) => {
                    let name = String::from_utf8_lossy(&name).to_string();
                    let mut port = [0u8; 2];
                    stream.read_exact(&mut port).await?;
                    let addrs = tokio::net::lookup_host((name.as_str(), u16::from_be_bytes(port)))
                        .await?;
                    return addrs.into_iter().next().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::NotFound, "relay name resolved to nothing")
                    });
                }
            }
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("SOCKS5 reply address type {other}"),
            ))
        }
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(SocketAddr::new(host, u16::from_be_bytes(port)))
}

/// Client side of SOCKS5 `UDP ASSOCIATE`: the control connection stays open for
/// the lifetime of the association and each datagram is sent to the relay the
/// server named, wrapped in the RFC 1928 UDP request header.
pub struct Socks5Udp {
    transport: PacketTransport,
    relay: SocketAddr,
    control: BoxStream,
    dialer_feedback: Option<Box<AssociationFeedback>>,
}

struct AssociationFeedback {
    dialer: Arc<DialerFeedback>,
    last_send: Option<tokio::time::Instant>,
}

impl Socks5Udp {
    pub(crate) fn shares_read_scratch(&self) -> bool {
        self.transport.reads_whole_datagrams()
    }

    pub async fn connect(
        option: &Socks5Outbound,
        timeout: Duration,
        tls: &ClientTls,
    ) -> Result<Socks5Udp, DialError> {
        Self::connect_via(option, &[], timeout, tls).await
    }

    pub(crate) async fn connect_via(
        option: &Socks5Outbound,
        via: &[&Proxy],
        timeout: Duration,
        tls: &ClientTls,
    ) -> Result<Socks5Udp, DialError> {
        let hops = via.get(1..).unwrap_or_default();
        let (stream, peer): (BoxStream, Option<SocketAddr>) = if hops.is_empty() {
            let (tcp, peer) = connect_hop(&option.server, option.port).await?;
            (Box::new(tcp), Some(peer))
        } else {
            let stream = udp::server_stream(&option.server, option.port, via, timeout, tls).await?;
            (stream, None)
        };
        let mut control: BoxStream = if option.tls {
            Box::new(
                tls::wrap_stream(stream, &option.server, &option.tls_settings, tls)
                    .await
                    .map_err(|e| handshake("socks5-udp tls", e))?,
            )
        } else {
            stream
        };
        let inner = async {
            authenticate(&mut control, option).await?;
            let any = Target {
                host: "0.0.0.0".to_string(),
                port: 0,
            };
            request(&mut control, 0x03, &any).await
        };
        let relay = match tokio::time::timeout(timeout, inner).await {
            Ok(Ok(relay)) => relay,
            Ok(Err(e)) => return Err(handshake("socks5-udp", e)),
            Err(_) => return Err(DialError::Timeout(timeout)),
        };
        // An unspecified relay address refers to the SOCKS5 server itself.
        let relay = if relay.ip().is_unspecified() {
            let peer = match peer {
                Some(peer) => peer,
                None => super::convert_ip4p(super::resolve(&option.server, option.port).await?),
            };
            SocketAddr::new(peer.ip(), relay.port())
        } else {
            relay
        };
        let transport = PacketTransport::connect_resolved(vec![relay], hops, timeout, tls).await?;
        let dialer_feedback = if let [proxy] = via {
            DIALER_FEEDBACK
                .try_with(|dialer| {
                    dialer.matches(proxy).then(|| {
                        Box::new(AssociationFeedback {
                            dialer: dialer.clone(),
                            last_send: None,
                        })
                    })
                })
                .ok()
                .flatten()
        } else {
            None
        };
        Ok(Socks5Udp {
            transport,
            relay,
            control,
            dialer_feedback,
        })
    }

    pub fn relay(&self) -> SocketAddr {
        self.relay
    }

    /// Send one payload to `target` through the relay.
    pub async fn send(&mut self, target: &Target, payload: &[u8]) -> io::Result<()> {
        let mut packet = vec![0u8, 0u8, 0u8];
        packet.extend_from_slice(&SocksAddr::encode(target));
        packet.extend_from_slice(payload);
        self.transport.send(&packet).await?;
        if let Some(feedback) = &mut self.dialer_feedback {
            feedback.last_send = Some(tokio::time::Instant::now());
        }
        Ok(())
    }

    /// Receive one relayed datagram; `None` when the SOCKS5 header is invalid.
    pub async fn recv(&mut self, buffer: &mut [u8]) -> io::Result<Option<(Target, usize)>> {
        let mut probe = [0; 16];
        let read = loop {
            tokio::select! {
                read = self.transport.recv(buffer) => break read?,
                control = self.control.read(&mut probe) => {
                    if control? == 0 {
                        return Err(self.closed());
                    }
                }
            }
        };
        let Some(datagram) = super::udp::parse_datagram(&buffer[..read]) else {
            return Ok(None);
        };
        if let Some(feedback) = &mut self.dialer_feedback {
            feedback.last_send = None;
        }
        let payload = &buffer[datagram.offset..read];
        let len = payload.len();
        buffer.copy_within(datagram.offset..read, 0);
        Ok(Some((datagram.target, len)))
    }

    fn closed(&mut self) -> io::Error {
        let Some(feedback) = &mut self.dialer_feedback else {
            return udp::dialer_closed();
        };
        // An idle control connection can close as part of normal proxy cleanup.
        // A recent send plus a control EOF proves interruption of that relay.
        if feedback
            .last_send
            .take()
            .is_some_and(|sent| sent.elapsed() < ACTIVE_RELAY_CLOSE_WINDOW)
        {
            feedback.dialer.active_close();
        }
        udp::smart_dialer_closed()
    }
}
