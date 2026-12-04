//! VLESS outbound over TLS, optionally with the WebSocket transport.
//!
//! Request header (VLESS spec / v2ray): version `0`, 16-byte user id,
//! addon length `0`, command `1` (TCP), port (BE), address type + address,
//! then the payload. The address is the domain form when the target is a
//! name, so the server resolves it; `network: ws` wraps the whole stream in a
//! WebSocket binary stream (WHATWG path matching the listener's `ws-path`).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::{net::SocketAddr, time::Duration};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::{connect_tcp, grpc, h2_stream::ClientSecurity, handshake, http_mask, tls, ws, xhttp, BoxStream, DialError, DialSetup, Dialed, Target};
use crate::proxies::{GrpcSettings, Proxy, VlessNetwork, VlessOutbound, xhttp::{HttpVersion, Mode}};

use super::tls::ClientTls;

mod vision;

pub(crate) const VISION_FLOW: &str = "xtls-rprx-vision";

const VERSION: u8 = 0;
pub(super) const CMD_TCP: u8 = 1;
/// VLESS command 2: one UDP destination per stream, length-framed payloads.
pub const CMD_UDP: u8 = 2;
/// VLESS command 3: the XUDP frames carry their own destination.
pub const CMD_MUX: u8 = 3;

/// Bytes the VLESS client sends before the payload.
pub fn request_header(uuid: &[u8; 16], target: &Target) -> Vec<u8> {
    request_header_command(uuid, Some(target), CMD_TCP)
}

/// Request header for a command. `target` is `None` for the mux command,
/// whose frames carry the destination instead.
pub fn request_header_command(uuid: &[u8; 16], target: Option<&Target>, command: u8) -> Vec<u8> {
    request_with_flow(uuid, target, command, None)
}

fn request_with_flow(uuid: &[u8; 16], target: Option<&Target>, command: u8, flow: Option<&str>) -> Vec<u8> {
    let mut out = Vec::with_capacity(23 + target.map(|t| t.host.len()).unwrap_or(0));
    out.push(VERSION);
    out.extend_from_slice(uuid);
    if let Some(flow) = flow {
        out.extend_from_slice(&[(flow.len() + 2) as u8, 0x0a, flow.len() as u8]);
        out.extend_from_slice(flow.as_bytes());
    } else {
        out.push(0); // addon length
    }
    out.push(command);
    let Some(target) = target else {
        return out;
    };
    out.extend_from_slice(&target.port.to_be_bytes());
    if let Ok(ip) = target.host.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            std::net::IpAddr::V6(v6) => {
                out.push(0x03);
                out.extend_from_slice(&v6.octets());
            }
        }
    } else {
        out.push(0x02);
        out.push(target.host.len() as u8);
        out.extend_from_slice(target.host.as_bytes());
    }
    out
}

pub async fn dial(
    option: &VlessOutbound,
    target: &Target,
    tls: &ClientTls,
) -> Result<Dialed, DialError> {
    dial_via(option, target, &[], Duration::from_secs(10), tls).await
}

pub(super) async fn dial_via(
    option: &VlessOutbound,
    target: &Target,
    hops: &[&Proxy],
    timeout: Duration,
    tls: &ClientTls,
) -> Result<Dialed, DialError> {
    if let VlessNetwork::Grpc(settings) = &option.network {
        let header = request_header(&option.uuid, target);
        let (stream, server, setup) =
            dial_grpc(option, settings, hops, timeout, tls, &header).await?;
        return Ok(Dialed {
            stream: strip_response(stream),
            server,
            setup,
        });
    }
    if let VlessNetwork::Xhttp(settings) = &option.network {
        if settings.needs_transport_dial() {
            let header = request_header(&option.uuid, target);
            let (stream, server, setup) = Box::pin(dial_xhttp(option, hops, timeout, tls, &header)).await?;
            return Ok(Dialed { stream: strip_response(stream), server, setup });
        }
    }
    super::refuse_chain(hops, "vless")?;
    let tcp = connect_tcp(&option.server, option.port).await?;
    let server = tcp.peer_addr().map_err(|e| handshake("vless", e))?;
    let stream = connect_stream(Box::new(tcp), option, target, tls).await?;
    Ok(Dialed {
        stream,
        server,
        setup: DialSetup::Fresh,
    })
}

pub(super) async fn connect_stream(
    stream: BoxStream,
    option: &VlessOutbound,
    target: &Target,
    tls: &ClientTls,
) -> Result<BoxStream, DialError> {
    if matches!(option.network, VlessNetwork::Tcp)
        && (option.flow.as_deref() == Some(VISION_FLOW) || option.reality.is_some())
    {
        return protected_client(stream, option, Some(target), CMD_TCP, tls).await;
    }
    let header = request_header(&option.uuid, target);
    let stream = open_transport(stream, option, tls, &header).await?;
    Ok(strip_response(stream))
}

pub(super) async fn open_transport(
    stream: BoxStream,
    option: &VlessOutbound,
    tls: &ClientTls,
    header: &[u8],
) -> Result<BoxStream, DialError> {
    let security = ClientSecurity::new(
        option.tls.then_some(&option.tls_settings),
        option.reality.as_ref(),
    );
    if let VlessNetwork::Xhttp(settings) = &option.network {
        let stream = Box::pin(xhttp::open(
            stream,
            settings.clone(),
            &option.server,
            option.tls.then_some(&option.tls_settings),
            tls,
        )).await?;
        return send_header(stream, header).await;
    }
    if let VlessNetwork::Grpc(settings) = &option.network {
        let address = Target {
            host: option.server.clone(),
            port: option.port,
        };
        let stream = grpc::over_stream(settings, &address, security, stream, tls).await?;
        return send_header(stream, header).await;
    }
    if let VlessNetwork::H2(settings) = &option.network {
        let stream = http_mask::h2(stream, &option.server, settings, security, tls).await?;
        return send_header(stream, header).await;
    }
    let stream: BoxStream = if let Some(reality) = &option.reality {
        Box::new(
            super::reality::connect(stream, &option.server, &option.tls_settings, reality)
                .await
                .map_err(|error| handshake("vless reality", error))?,
        )
    } else if option.tls {
        Box::new(
            tls::wrap_stream(stream, &option.server, &option.tls_settings, tls)
                .await
                .map_err(|e| handshake("vless tls", e))?,
        )
    } else {
        stream
    };
    match &option.network {
        VlessNetwork::Ws(settings) => {
            let host = option.tls_settings.sni.as_deref().unwrap_or(&option.server);
            let tunnel = ws::connect_with_prefix(stream, host, settings, header)
                .await
                .map_err(|e| handshake("vless ws", e))?;
            Ok(Box::new(tunnel))
        }
        VlessNetwork::Http(settings) => {
            http_mask::http(stream, &option.server, settings, header).await
        }
        _ => send_header(stream, header).await,
    }
}

pub(super) async fn dial_xhttp(
    option: &VlessOutbound,
    hops: &[&Proxy],
    timeout: Duration,
    tls: &ClientTls,
    header: &[u8],
) -> Result<(BoxStream, SocketAddr, DialSetup), DialError> {
    let VlessNetwork::Xhttp(settings) = &option.network else {
        unreachable!()
    };
    let secure = option.tls.then_some(&option.tls_settings);
    let connect = |server, port, request, secure| {
        connect_xhttp(server, port, request, secure, hops, timeout, tls)
    };
    for attempt in 0..2 {
        let upload = connect(
            option.server.as_str(),
            option.port,
            &settings.request,
            secure,
        );
        let download = async {
            if !settings.needs_split() {
                return Ok(None);
            }
            let (server, port, secure) = settings.download.as_ref().map_or(
                (option.server.as_str(), option.port, secure),
                |download| {
                    (
                        download.server.as_str(),
                        download.port,
                        download.tls.as_ref(),
                    )
                },
            );
            connect(server, port, settings.download_request(), secure)
                .await
                .map(Some)
        };
        let (upload, download) = tokio::try_join!(Box::pin(upload), Box::pin(download))?;
        let server = upload.peer;
        let setup = if download
            .as_ref()
            .is_some_and(|download| download.setup == DialSetup::Fresh)
        {
            DialSetup::Fresh
        } else {
            upload.setup
        };
        let stale_upload = (upload.setup == DialSetup::Reused)
            .then(|| upload.lease.clone())
            .flatten();
        let stale_download = download
            .as_ref()
            .filter(|download| download.setup == DialSetup::Reused)
            .and_then(|download| download.lease.clone());
        let redial = (settings.mode == Mode::PacketUp
            && settings.request.version == HttpVersion::H1)
            .then(|| xhttp_redial(option, &settings.request, hops, timeout, tls));
        match xhttp::open_session(
            upload.connection,
            upload.lease,
            download,
            settings.clone(),
            redial,
        )
        .await
        {
            Ok(stream) => return Ok((send_header(stream, header).await?, server, setup)),
            Err(_) if attempt == 0 && (stale_upload.is_some() || stale_download.is_some()) => {
                // Re-establish an XHTTP session only before sending any VLESS data.
                for stale in stale_upload.into_iter().chain(stale_download) {
                    stale.retire();
                }
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!("XHTTP dial attempts")
}

async fn connect_xhttp(
    server: &str,
    port: u16,
    settings: &crate::proxies::xhttp::RequestSettings,
    secure: Option<&crate::proxies::TlsSettings>,
    hops: &[&Proxy],
    timeout: Duration,
    tls: &ClientTls,
) -> Result<xhttp::Checkout, DialError> {
    let connect = || async {
        if settings.version == HttpVersion::H3 {
            return Box::pin(xhttp::Connection::over_quic(
                server, port, secure, settings, tls, hops, timeout,
            ))
            .await;
        }
        let (stream, peer) = connect_xhttp_server(server, port, hops, timeout, tls).await?;
        let connection = xhttp::Connection::over_tcp(stream, settings, server, secure, tls).await?;
        Ok((connection, peer))
    };
    xhttp::dial_endpoint(settings, hops, tls, timeout, connect).await
}

fn xhttp_redial(
    option: &VlessOutbound,
    request: &crate::proxies::xhttp::RequestSettings,
    hops: &[&Proxy],
    timeout: Duration,
    tls: &ClientTls,
) -> xhttp::Redial {
    // Packet POSTs may outlive their initial HTTP/1.1 connection. A redial
    // in the upload task needs the original session's socket and DNS policy.
    let route = Arc::new(XhttpRoute {
        target: Target { host: option.server.clone(), port: option.port },
        hops: hops.iter().map(|hop| (*hop).clone()).collect(),
        timeout,
        tls: tls.clone(),
        secure: option.tls.then(|| option.tls_settings.clone()),
        security: request.security.clone(),
        dialer: super::current_dialer().unwrap_or_default(),
        keepalive: super::TCP_KEEPALIVE.try_with(|value| *value).ok().flatten(),
        dns: super::PROXY_DNS.try_with(Arc::clone).ok(),
        hosts: super::DIRECT_HOSTS.try_with(Arc::clone).ok(),
        ipv6: super::DIAL_IPV6.try_with(Clone::clone).ok(),
        egress: super::current_egress(),
    });
    Box::new(move || {
        let route = route.clone();
        Box::pin(async move { route.open().await.map_err(io::Error::other) })
    })
}

struct XhttpRoute {
    target: Target,
    hops: Vec<Proxy>,
    timeout: Duration,
    tls: ClientTls,
    secure: Option<crate::proxies::TlsSettings>,
    security: crate::proxies::xhttp::Security,
    dialer: crate::proxies::DialerOptions,
    keepalive: Option<crate::config::TcpKeepalive>,
    dns: Option<Arc<crate::dns::DnsService>>,
    hosts: Option<Arc<crate::dns::HostsTable>>,
    ipv6: Option<super::DialIpv6>,
    egress: Option<Arc<super::EgressDefaults>>,
}

impl XhttpRoute {
    async fn open(&self) -> Result<BoxStream, DialError> {
        // Keep the hop and TLS futures out of the nested task-local scopes.
        let future = Box::pin(async {
            let hops: Vec<_> = self.hops.iter().collect();
            let (stream, _) = Box::pin(connect_xhttp_server(
                &self.target.host, self.target.port, &hops, self.timeout, &self.tls,
            )).await?;
            Box::pin(xhttp::wrap_tls(
                stream,
                &self.target.host,
                self.secure.as_ref(),
                &self.security,
                HttpVersion::H1,
                &self.tls,
            )).await
        });
        let future = async {
            if let Some(dns) = &self.dns {
                super::with_proxy_dns(dns.clone(), future).await
            } else {
                future.await
            }
        };
        let future = async {
            if let Some(hosts) = &self.hosts {
                super::with_direct_hosts(hosts.clone(), future).await
            } else {
                future.await
            }
        };
        let future = async {
            if let Some(ipv6) = &self.ipv6 {
                super::with_dial_ipv6(ipv6.clone(), future).await
            } else {
                future.await
            }
        };
        let future = super::with_egress(self.egress.clone(), future);
        super::with_dial_timeout(self.timeout, super::with_dialer(
            self.dialer.clone(), super::with_tcp_keepalive(self.keepalive, future),
        )).await?
    }
}

async fn connect_xhttp_server(
    server: &str,
    port: u16,
    hops: &[&Proxy],
    timeout: Duration,
    tls: &ClientTls,
) -> Result<(BoxStream, SocketAddr), DialError> {
    if hops.is_empty() {
        let (tcp, peer) = super::connect_hop(server, port).await?;
        return Ok((Box::new(tcp), peer));
    }
    let destination = Target { host: server.to_owned(), port };
    let stream = super::connect_via_hops(hops, &destination, timeout, tls).await?;
    let peer = server.parse().map(|ip| SocketAddr::new(ip, port))
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], port)));
    Ok((stream, peer))
}

pub(super) async fn dial_grpc(
    option: &VlessOutbound,
    settings: &GrpcSettings,
    hops: &[&Proxy],
    timeout: Duration,
    tls: &ClientTls,
    header: &[u8],
) -> Result<(BoxStream, SocketAddr, DialSetup), DialError> {
    let address = Target {
        host: option.server.clone(),
        port: option.port,
    };
    let (stream, server, setup) = grpc::dial(
        settings,
        &address,
        ClientSecurity::new(option.tls.then_some(&option.tls_settings), option.reality.as_ref()),
        hops,
        timeout,
        tls,
    )
    .await?;
    Ok((send_header(stream, header).await?, server, setup))
}

async fn send_header(mut stream: BoxStream, header: &[u8]) -> Result<BoxStream, DialError> {
    stream
        .write_all(header)
        .await
        .map_err(|e| handshake("vless", e))?;
    stream.flush().await.map_err(|e| handshake("vless", e))?;
    Ok(stream)
}

/// Consume the VLESS response prefix on first read so the inner protocol
/// only sees the stream it requested.
pub(super) fn strip_response(stream: BoxStream) -> BoxStream {
    Box::new(ResponseStream {
        stream,
        header: [0; 2],
        header_read: 0,
        addons: 0,
    })
}

struct ResponseStream {
    stream: BoxStream,
    header: [u8; 2],
    header_read: usize,
    addons: usize,
}

impl AsyncRead for ResponseStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while this.header_read < this.header.len() {
            let mut part = ReadBuf::new(&mut this.header[this.header_read..]);
            ready!(Pin::new(&mut this.stream).poll_read(cx, &mut part))?;
            if part.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            this.header_read += part.filled().len();
            if this.header_read == this.header.len() {
                if this.header[0] != VERSION {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid VLESS response version",
                    )));
                }
                this.addons = usize::from(this.header[1]);
            }
        }
        while this.addons != 0 {
            let mut scratch = [0u8; u8::MAX as usize];
            let mut part = ReadBuf::new(&mut scratch[..this.addons]);
            ready!(Pin::new(&mut this.stream).poll_read(cx, &mut part))?;
            if part.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            this.addons -= part.filled().len();
        }
        Pin::new(&mut this.stream).poll_read(cx, buffer)
    }
}

impl AsyncWrite for ResponseStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

pub(crate) async fn protected_client<S: super::Stream + 'static>(
    stream: S,
    option: &VlessOutbound,
    target: Option<&Target>,
    command: u8,
    tls_config: &ClientTls,
) -> Result<BoxStream, DialError> {
    let stream = vision::RecordStream::new(stream);
    let use_vision = option.flow.as_deref() == Some(VISION_FLOW);
    let header = request_with_flow(&option.uuid, target, command, use_vision.then_some(VISION_FLOW));
    if let Some(settings) = &option.reality {
        let stream = super::reality::connect(stream, &option.server, &option.tls_settings, settings)
            .await.map_err(|error| handshake("vless reality", error))?;
        return finish_protected(stream, &header, option.uuid, use_vision).await;
    }
    let stream = tls::wrap_stream(stream, &option.server, &option.tls_settings, tls_config)
        .await.map_err(|error| handshake("vless vision tls", error))?;
    finish_protected(stream, &header, option.uuid, use_vision).await
}

async fn finish_protected<T: vision::Transport + 'static>(
    mut stream: T,
    header: &[u8],
    uuid: [u8; 16],
    vision: bool,
) -> Result<BoxStream, DialError> {
    stream.write_all(header).await.map_err(|error| handshake("vless", error))?;
    stream.flush().await.map_err(|error| handshake("vless", error))?;
    let client = vision::Client::new(stream, uuid, vision).map_err(|error| handshake("vless", error))?;
    Ok(Box::new(client))
}

/// Parse the request header the way a VLESS server does (tests and diagnostics).
pub fn parse_header(raw: &[u8]) -> io::Result<([u8; 16], Target)> {
    let invalid = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
    if raw.len() < 19 {
        return Err(invalid("vless header too short"));
    }
    if raw[0] != VERSION {
        return Err(invalid("bad vless version"));
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&raw[1..17]);
    let addon = raw[17] as usize;
    let cmd = raw[18];
    if cmd != CMD_TCP {
        return Err(invalid("unsupported vless command"));
    }
    let mut pos = 19 + addon;
    if raw.len() < pos + 3 {
        return Err(invalid("vless header cut"));
    }
    let port = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
    pos += 2;
    let atyp = raw[pos];
    pos += 1;
    let host = match atyp {
        0x01 => {
            std::net::Ipv4Addr::new(raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]).to_string()
        }
        0x02 | 0x03 => {
            let len = raw[pos] as usize;
            pos += 1;
            if raw.len() < pos + len {
                return Err(invalid("vless address cut"));
            }
            String::from_utf8_lossy(&raw[pos..pos + len]).to_string()
        }
        _ => return Err(invalid("bad vless address type")),
    };
    Ok((uuid, Target { host, port }))
}
