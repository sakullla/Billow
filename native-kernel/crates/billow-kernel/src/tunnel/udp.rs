//! UDP egress shared by the desktop and mobile packet tunnels.
//!
//! The device sends UDP datagrams as IP packets; each one is routed through
//! the engine (rule -> group -> outbound) exactly like a SOCKS5 `UDP
//! ASSOCIATE` datagram. The transports are the same association types the
//! mixed listener uses (`socks5`, `ss` including UoT, `anytls`, `vless`,
//! `vmess`, `snell`, `trojan`, `sudoku`, `trusttunnel`,
//! `ssr`, `masque`, `shadowquic`, `hysteria`, `hysteria2`, `tuic` including
//! `udp-over-stream`), plus `DIRECT`. `wireguard`, `tailscale` and `openvpn` use the shared
//! userspace L3 stack (`outbound::l3`): one unconnected smoltcp UDP socket per
//! association carries every destination of the flow. A family without a UDP
//! association in this kernel is refused by name instead of being sent the
//! wrong way. The mesh families `zerotier`/`easytier` still have no
//! TUN transport; that is registered in the
//! evidence rather than silently accepted.
//!
//! Memory is bounded: at most [`crate::tunnel::TunnelOptions::max_udp_flows`]
//! tracked device flows. Each flow owns its DIRECT socket or at most one
//! proxy association, so replies are delivered by the exact
//! `(device src, device dst)` key. DIRECT readers, and SOCKS5 and
//! Shadowsocks readers on a socket or a stream relay, share receive scratch
//! per worker thread. Other proxy associations own one full-size buffer.
//! Expired flows abort their reader and drop the association channel.

use std::cell::RefCell;
use std::future::{poll_fn, Future};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::task::{ready, Poll};

use tokio::io::ReadBuf;
use tokio::sync::mpsc;

use crate::outbound::{
    gost_relay::GostRelayUdp,
    self,
    l3::L3UdpSocket,
    masque::MasqueUdpAssociation,
    shadowquic::ShadowQuicUdp,
    snell_v6::SnellUdp,
    trusttunnel::TrustTunnelUdp,
    udp::{
        connect_stream_udp, stream_udp, Hysteria2Udp, HysteriaUdp, SsUdp, SsrUdp, StreamReader, StreamWriter,
        SudokuUdp, TrojanUdp, MAX_DATAGRAM,
    },
};
use crate::proxies::{Protocol, Proxy};
use crate::smart_udp::PreparedAssociation;

use crate::tunnel::{udp_flow::Feedback, udp_sniff::QueueReservation, Inner, UdpEpoch};

fn with_udp_read_buffer<T>(read: impl FnOnce(&mut [u8]) -> T) -> T {
    thread_local! {
        static BUFFER: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }
    BUFFER.with_borrow_mut(|scratch| {
        if scratch.is_empty() {
            scratch.resize(MAX_DATAGRAM, 0);
        }
        read(scratch)
    })
}

pub(super) fn remote_io_failure(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::TimedOut
            | io::ErrorKind::UnexpectedEof
    )
}

fn remote_dial_failure(error: &outbound::DialError) -> bool {
    match error {
        outbound::DialError::Timeout(_) => true,
        outbound::DialError::Connect { source, .. }
        | outbound::DialError::Handshake { source, .. } => remote_io_failure(source),
        _ => false,
    }
}

fn note_failure(inner: &Inner, epoch: &UdpEpoch, smart: Option<&Feedback>) {
    if inner.udp_epoch_current(epoch) {
        if let Some(smart) = smart {
            smart.flow.failed();
        }
    }
}

/// A framed UDP stream cannot cancel a partial read when another datagram
/// arrives. Keep one reader per device flow and send replies straight to the
/// bounded device queue. The writer owns the reader's lifetime.
struct StreamAssociation {
    target: outbound::Target,
    writer: StreamWriter,
    reader: tokio::task::JoinHandle<()>,
}

impl Drop for StreamAssociation {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

async fn stream_association_task(
    inner: &Inner,
    session: &crate::engine::SessionContext,
    proxy: &Arc<Proxy>,
    replies: ReplySender,
    fake_host: Option<Arc<str>>,
    mut commands: mpsc::Receiver<AssocCommand>,
    mut prepared: Option<Box<PreparedAssociation>>,
) {
    let flow = replies.flow;
    let epoch = &replies.epoch;
    let smart = &replies.smart;
    let mut association: Option<StreamAssociation> = None;
    let timeout = session.limits.dial_timeout;
    let ip_only = match &proxy.protocol {
        Protocol::Vless(option) => option.packet_addr && !option.xudp,
        Protocol::Vmess(option) => option.packet_addr && !option.xudp,
        Protocol::Mieru(_) => true,
        _ => false,
    };
    let mut resolved = None;
    while let Some(AssocCommand::Send { mut target, payload, reservation: _reservation }) = commands.recv().await {
        if !inner.udp_epoch_current(epoch) {
            break;
        }
        if ip_only && target.host.parse::<IpAddr>().is_err() {
            // All datagrams from this device flow target the same destination.
            // Reuse its resolved address for the lifetime of the association.
            let cached: Option<&(outbound::Target, outbound::Target)> = resolved.as_ref();
            let address = match cached {
                Some((original, address)) if original == &target => address.clone(),
                _ => match resolve_ip_only_target(session, proxy, target.clone()).await {
                    Ok(address) => {
                        resolved = Some((target.clone(), address.clone()));
                        address
                    }
                    Err(error) => {
                        inner.note_udp_association_error(&proxy.name, &error.to_string());
                        continue;
                    }
                },
            };
            target = address;
        }
        if association.as_ref().is_none_or(|stream| stream.target != target || stream.reader.is_finished()) {
            drop(association.take());
            let destination = &target;
            let tls = &session.runtime.tls;
            let connect = outbound::with_dialer(
                proxy.dialer.clone(),
                crate::smart_udp::connect_chain(&session.runtime.groups, proxy, timeout, |chain, timeout| Box::pin(async move {
                    let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
                    connect_stream_udp(proxy, destination, &hops, timeout, tls).await
                })),
            );
            let opened = if let Some(association) = prepared.take() {
                let PreparedAssociation::Anytls(reader, writer) = *association else {
                    unreachable!("prepared stream association is AnyTLS");
                };
                Ok(Ok((StreamReader::Bound(reader), StreamWriter::Bound(writer))))
            } else {
                tokio::time::timeout(timeout, connect).await
            };
            let (mut reader, writer) = match opened {
                Ok(Ok(pair)) => pair,
                Ok(Err(error)) => {
                    if remote_dial_failure(&error) { note_failure(inner, epoch, smart.as_ref()); }
                    inner.note_udp_association_error(&proxy.name, &error.to_string());
                    break;
                }
                Err(_) => {
                    note_failure(inner, epoch, smart.as_ref());
                    inner.note_udp_association_error(&proxy.name, "UDP stream connect timed out");
                    break;
                }
            };
            let reply_tx = replies.clone();
            let destination = target.clone();
            let fake_host = fake_host.clone();
            let reader = tokio::spawn(async move {
                let mut buffer = Vec::new();
                loop {
                    let (from, length) = match reader.recv(&mut buffer).await {
                        Ok(Some(frame)) => frame,
                        Ok(None) => {
                            reply_tx.read_failed();
                            break;
                        }
                        Err(error) => {
                            if remote_io_failure(&error) {
                                reply_tx.read_failed();
                            }
                            break;
                        }
                    };
                    let source = if from.port == destination.port
                        && from.host.eq_ignore_ascii_case(&destination.host)
                    {
                        ReplySource::verified(flow.1)
                    } else if let Some(source) = reply_source(flow.1, fake_host.as_deref(), None, &from) {
                        source
                    } else {
                        continue;
                    };
                    if !reply_tx.send(source, &buffer[..length]) { break; }
                }
            });
            association = Some(StreamAssociation { target: target.clone(), writer, reader });
            inner.note_udp_association_ready(&proxy.name);
        }
        if !inner.udp_epoch_current(epoch) {
            break;
        }
        let Some(stream) = &mut association else { continue };
        match tokio::time::timeout(timeout, stream.writer.send(&target, &payload)).await {
            Ok(Ok(())) => {
                let bytes = payload.len() as u64;
                replies.record_upload(bytes);
                if inner.udp_epoch_current(epoch) {
                    if let Some(smart) = smart { smart.sent(&payload); }
                }
            }
            result => {
                if result.as_ref().is_err() || matches!(&result, Ok(Err(error)) if remote_io_failure(error)) {
                    note_failure(inner, epoch, smart.as_ref());
                }
                let error = match result {
                    Ok(Err(error)) => error.to_string(),
                    Err(_) => "UDP stream write timed out".to_string(),
                    Ok(Ok(())) => unreachable!(),
                };
                inner.note_udp_association_error(&proxy.name, &error);
                association = None;
            }
        }
    }
    inner.note_udp_association_closed(&proxy.name);
}

/// One UDP association terminated by the shared userspace IP stack
/// (`wireguard`/`openvpn`). The smoltcp socket is unconnected, so one
/// association carries every destination of its flow.
pub(crate) struct L3Association {
    socket: L3UdpSocket,
    protocol: &'static str,
}

impl L3Association {
    fn new(socket: L3UdpSocket, protocol: &'static str) -> L3Association {
        L3Association { socket, protocol }
    }

    async fn send(&mut self, target: &outbound::Target, payload: &[u8]) -> io::Result<()> {
        let ip: IpAddr = target.host.parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} UDP association needs a resolved IP destination, got '{}'",
                    self.protocol, target.host
                ),
            )
        })?;
        self.socket.send(SocketAddr::new(ip, target.port), payload).await
    }

    async fn recv(&mut self, buffer: &mut [u8]) -> io::Result<Option<(SocketAddr, usize)>> {
        self.socket.recv(buffer).await.map(Some)
    }
}

/// Device 4-tuple of one UDP flow.
pub(crate) type UdpFlowKey = (SocketAddr, SocketAddr);

#[derive(Clone, Copy)]
pub(super) struct ReplySource {
    pub address: SocketAddr,
    pub proxy_peer: Option<SocketAddr>,
    pub verified: bool,
}

impl ReplySource {
    pub(super) fn verified(address: SocketAddr) -> Self {
        Self {
            address,
            proxy_peer: None,
            verified: true,
        }
    }

    fn numeric_proxy(destination: SocketAddr, actual: SocketAddr, resolved: Option<IpAddr>) -> Self {
        let verified = resolved == Some(actual.ip());
        // Keep the baseline wire address for unrelated ports. The owner of a
        // validated TFTP exchange can map its transfer ID to the app's Fake-IP.
        let address = if verified || actual.port() == destination.port() {
            SocketAddr::new(destination.ip(), actual.port())
        } else {
            actual
        };
        Self { address, proxy_peer: Some(actual), verified }
    }
}

fn reply_source(
    destination: SocketAddr,
    fake_host: Option<&str>,
    resolved_peer: Option<IpAddr>,
    from: &outbound::Target,
) -> Option<ReplySource> {
    let source = from.host.parse::<IpAddr>().ok();
    if let Some(host) = fake_host {
        let device_address = SocketAddr::new(destination.ip(), from.port);
        if host.eq_ignore_ascii_case(&from.host) {
            return Some(ReplySource::verified(device_address));
        }
        return source.map(|ip| ReplySource::numeric_proxy(
            destination, SocketAddr::new(ip, from.port), resolved_peer,
        ));
    }
    source.map(|ip| ReplySource::verified(SocketAddr::new(ip, from.port)))
}

pub(super) struct ReplyPath {
    pub flow: UdpFlowKey,
    id: u64,
    from_smart: bool,
    epoch: UdpEpoch,
    pub source: ReplySource,
}

impl ReplyPath {
    pub fn received(&self, inner: &Inner, payload: &[u8]) -> Option<SocketAddr> {
        if !inner.udp_epoch_current(&self.epoch) {
            return None;
        }
        let mut flows = inner.udp_flows.lock().unwrap_or_else(|e| e.into_inner());
        let flow = flows.get_mut(&self.flow)?;
        let now = tokio::time::Instant::now();
        if flow.id != self.id || flow.deadline <= now {
            return None;
        }
        let address = if let Some(binding) = &flow.smart {
            if !self.from_smart || !binding.feedback.flow.is_current() {
                return None;
            }
            binding.feedback.received(self.flow.1, self.source, payload)
        } else {
            self.source.address
        };
        flow.deadline = now + inner.udp_idle();
        Some(address)
    }
}

pub(super) struct UdpReply {
    pub path: ReplyPath,
    pub payload: Vec<u8>,
}

#[derive(Clone)]
pub(super) struct ReplySender {
    pub inner: Arc<Inner>,
    pub flow: UdpFlowKey,
    pub id: u64,
    pub smart: Option<Feedback>,
    pub fixed_traffic: Option<Arc<crate::engine::UdpChainTraffic>>,
    pub counters: Arc<crate::engine::Counters>,
    pub epoch: UdpEpoch,
    pub replies: mpsc::Sender<UdpReply>,
}

impl ReplySender {
    fn record_upload(&self, bytes: u64) {
        let route = self.smart.as_ref().map(|smart| smart.upload.as_ref())
            .or_else(|| self.fixed_traffic.as_ref().map(|traffic| &traffic.upload));
        self.counters.record_upload(bytes, route);
    }

    fn read_failed(&self) {
        if self.inner.udp_epoch_current(&self.epoch) {
            if let Some(smart) = &self.smart {
                smart.flow.read_failed();
            }
        }
    }

    /// Emit the reply on the device directly from the reader task. A full
    /// device queue is a local drop. An actual upstream reply still rules out
    /// a black hole even when the device cannot consume it.
    ///
    /// The flow index check in [`ReplyPath::received`] is the only state the
    /// reply needs, so it does not serialize through the UDP control task.
    pub(super) fn send(&self, source: ReplySource, payload: &[u8]) -> bool {
        // Count the payload read from the outbound once, before the
        // device queue can discard it. Forwarding and Smart feedback are separate.
        let bytes = payload.len() as u64;
        let route = self.smart.as_ref().map(|smart| smart.download.as_ref())
            .or_else(|| self.fixed_traffic.as_ref().map(|traffic| &traffic.download));
        self.counters.record_download(bytes, route);
        let path = ReplyPath {
            flow: self.flow,
            id: self.id,
            from_smart: self.smart.is_some(),
            epoch: self.epoch.clone(),
            source,
        };
        if self.replies.is_closed() {
            return false;
        }
        super::emit_udp_reply(&self.inner, &path, payload);
        true
    }
}

/// Outgoing work for one association task.
pub(crate) enum AssocCommand {
    Send {
        target: outbound::Target,
        payload: Vec<u8>,
        reservation: Option<QueueReservation>,
    },
}

enum Transport {
    Socks5(crate::outbound::socks5::Socks5Udp),
    Ss(SsUdp),
    Trojan(TrojanUdp),
    Sudoku(SudokuUdp),
    Snell(SnellUdp),
    GostRelay(GostRelayUdp),
    TrustTunnel(TrustTunnelUdp),
    Ssr(SsrUdp),
    Masque(MasqueUdpAssociation),
    ShadowQuic(ShadowQuicUdp),
    Hysteria(HysteriaUdp),
    Hysteria2(Hysteria2Udp),
    Tailscale(crate::outbound::tailscale::TailscaleUdp),
    Tuic(crate::outbound::tuic::TuicUdp),
    L3(L3Association),
}

impl Transport {
    /// Whether a pending read can drop its borrowed buffer without losing a
    /// partial datagram (see [`outbound::udp::PacketTransport::reads_whole_datagrams`]).
    fn shares_read_scratch(&self) -> bool {
        match self {
            Self::Socks5(transport) => transport.shares_read_scratch(),
            Self::Ss(transport) => transport.shares_read_scratch(),
            _ => false,
        }
    }

    async fn send(&mut self, target: &outbound::Target, payload: &[u8]) -> io::Result<()> {
        match self {
            Transport::Socks5(transport) => transport.send(target, payload).await,
            Transport::Ss(transport) => transport.send(target, payload).await,
            Transport::Trojan(transport) => transport.send(target, payload).await,
            Transport::Sudoku(transport) => transport.send(target, payload).await,
            Transport::Snell(transport) => transport.send(target, payload).await,
            Transport::GostRelay(transport) => transport.send(payload).await,
            Transport::TrustTunnel(transport) => transport.send(target, payload).await,
            Transport::Ssr(transport) => transport.send(target, payload).await,
            Transport::Masque(transport) => transport.send(target, payload).await,
            Transport::ShadowQuic(transport) => transport.send(target, payload).await,
            Transport::Hysteria(transport) => transport.send(target, payload).await,
            Transport::Hysteria2(transport) => transport.send(target, payload).await,
            Transport::Tailscale(transport) => transport.send(target, payload).await,
            Transport::Tuic(transport) => transport.send(target, payload).await,
            Transport::L3(transport) => transport.send(target, payload).await,
        }
    }

    /// One reply, already mapped to the remote address. `None` on EOF.
    async fn recv(
        &mut self,
        buffer: &mut [u8],
        destination: SocketAddr,
        fake_host: Option<&str>,
        resolved_peer: Option<IpAddr>,
    ) -> io::Result<Option<(ReplySource, usize)>> {
        loop {
            let result = match self {
                // SOCKS5 uses None for an unrelated or malformed packet.
                Transport::Socks5(transport) => {
                    let Some(reply) = transport.recv(buffer).await? else { continue };
                    Ok(Some(reply))
                }
                Transport::Ss(transport) => {
                    let Some(reply) = transport.recv(buffer).await? else {
                        continue;
                    };
                    Ok(Some(reply))
                }
                Transport::Trojan(transport) => transport.recv(buffer).await,
                Transport::Sudoku(transport) => transport.recv(buffer).await,
                Transport::Snell(transport) => transport.recv(buffer).await,
                Transport::GostRelay(transport) => transport
                    .recv(buffer)
                    .await
                    .map(|read| read.map(|len| (transport.target().clone(), len))),
                Transport::TrustTunnel(transport) => transport.recv(buffer).await,
                Transport::Ssr(transport) => {
                    let Some(reply) = transport.recv(buffer).await? else {
                        continue;
                    };
                    Ok(Some(reply))
                }
                Transport::Masque(transport) => transport.recv(buffer).await,
                Transport::ShadowQuic(transport) => transport.recv(buffer).await,
                Transport::Hysteria(transport) => transport.recv(buffer).await,
                Transport::Hysteria2(transport) => transport.recv(buffer).await,
                Transport::Tailscale(transport) => transport.recv(buffer).await,
                Transport::Tuic(transport) => transport.recv(buffer).await,
                // The smoltcp socket already supplies a parsed address.
                Transport::L3(transport) => {
                    return transport.recv(buffer).await.map(|received| received.map(|(from, read)| {
                        let source = if fake_host.is_some() {
                            ReplySource::numeric_proxy(destination, from, resolved_peer)
                        } else {
                            ReplySource::verified(from)
                        };
                        (source, read)
                    }));
                }
            };
            let Some((target, read)) = result? else { return Ok(None) };
            if let Some(source) = reply_source(destination, fake_host, resolved_peer, &target) {
                return Ok(Some((source, read)));
            }
            // An unrelated domain cannot be returned in an IP packet. Keep
            // the association available for subsequent valid replies.
        }
    }
}

async fn forward_reply(
    transport: &mut Transport,
    owned_buffer: &mut Option<Vec<u8>>,
    replies: &ReplySender,
    fake_host: Option<&str>,
    resolved_peer: Option<IpAddr>,
) -> io::Result<Option<bool>> {
    let destination = replies.flow.1;
    if let Some(buffer) = owned_buffer {
        return transport
            .recv(buffer, destination, fake_host, resolved_peer)
            .await
            .map(|reply| reply.map(|(source, len)| replies.send(source, &buffer[..len])));
    }
    // A pending socket, stream relay channel or SOCKS5 control read has
    // consumed no partial datagram. Decode and enqueue a ready reply before
    // releasing the scratch.
    poll_fn(|cx| {
        with_udp_read_buffer(|buffer| loop {
            let packet = match transport {
                Transport::Socks5(transport) => ready!(pin!(transport.recv(buffer)).poll(cx))?,
                Transport::Ss(transport) => ready!(pin!(transport.recv(buffer)).poll(cx))?,
                _ => unreachable!("only SOCKS5 and Shadowsocks with whole-datagram reads share scratch"),
            };
            if let Some((target, len)) = packet {
                if let Some(source) = reply_source(destination, fake_host, resolved_peer, &target) {
                    return Poll::Ready(Ok(Some(replies.send(source, &buffer[..len]))));
                }
            }
        })
    })
    .await
}

/// IP-only packet formats (`trusttunnel`'s `_udp2`) need a resolved
/// destination. The mixed inbound resolves before dispatch; the TUN path can
/// still carry a fake-ip-mapped name in `target.host`, so resolve it through
/// the session resolver (pinned `Base.ResolveUDP`).
async fn resolve_ip_only_target(
    session: &crate::engine::SessionContext,
    proxy: &Proxy,
    target: outbound::Target,
) -> Result<outbound::Target, io::Error> {
    if target.host.parse::<IpAddr>().is_ok() {
        return Ok(target);
    }
    let address = crate::engine::proxy_udp_destination(
        session,
        proxy.dialer.ip_version,
        &target.host,
        None,
        target.port,
    )
    .await?;
    Ok(outbound::Target {
        host: address.ip().to_string(),
        port: address.port(),
    })
}

/// The one association task: connect once, then multiplex every destination
/// of that proxy over it (the pinned association is destination-agnostic).
///
/// A spawned association is a fresh task and does not inherit task-local dial
/// scopes from the engine. Keep `EGRESS`, `TCP_KEEPALIVE`, `DIAL_IPV6`,
/// `DIRECT_HOSTS`, and `PROXY_DNS` active across the full connect + send
/// lifecycle so lazy dials during `transport.send()` (e.g. Tailscale DERP
/// relays, `dialer-proxy` hops, and LAN bypass sockets) honor `interface-name`,
/// `routing-mark`, `proxy-server-nameserver`, `hosts`, and `ipv6` just like
/// mixed/SOCKS5 UDP (`engine::run_pinned_udp` + `route_udp`).
pub(super) async fn association_task(
    session: Arc<crate::engine::SessionContext>,
    proxy: Arc<Proxy>,
    replies: ReplySender,
    fake_host: Option<Arc<str>>,
    commands: mpsc::Receiver<AssocCommand>,
    prepared: Option<Box<PreparedAssociation>>,
) {
    let egress = session.runtime.groups.egress.clone();
    let keepalive = session.runtime.config.tcp_keepalive;
    let ipv6 = session.runtime.groups.ipv6.clone();
    let hosts = session.runtime.hosts.clone();
    let proxy_dns = session.runtime.dns.clone();
    let run = association_task_inner(session, proxy, replies, fake_host, commands, prepared);
    let run = async move {
        match proxy_dns {
            Some(dns) => outbound::with_proxy_dns(dns, run).await,
            None => run.await,
        }
    };
    egress
        .scope(outbound::with_tcp_keepalive(
            keepalive,
            outbound::with_dial_ipv6(ipv6, outbound::with_direct_hosts(hosts, run)),
        ))
        .await;
}

async fn association_task_inner(
    session: Arc<crate::engine::SessionContext>,
    proxy: Arc<Proxy>,
    replies: ReplySender,
    fake_host: Option<Arc<str>>,
    mut commands: mpsc::Receiver<AssocCommand>,
    prepared: Option<Box<PreparedAssociation>>,
) {
    let inner = &replies.inner;
    let epoch = &replies.epoch;
    let smart = &replies.smart;
    let flow = replies.flow;
    let name = &proxy.name;
    if !inner.udp_epoch_current(epoch) {
        return;
    }
    if stream_udp(&proxy.protocol) {
        stream_association_task(inner, &session, &proxy, replies.clone(), fake_host, commands, prepared).await;
        return;
    }
    let timeout = session.limits.dial_timeout;
    let tls = session.runtime.tls.clone();
    let family = proxy.type_name();
    let supported = match &proxy.protocol {
        Protocol::Socks5(option) => option.udp,
        Protocol::Shadowsocks(option) => option.udp,
        Protocol::Trojan(option) => option.udp,
        Protocol::TrustTunnel(option) => option.udp,
        Protocol::Sudoku(option) => option.udp,
        Protocol::Snell(option) => option.udp,
        Protocol::GostRelay(option) => option.udp,
        Protocol::Ssr(option) => option.udp,
        Protocol::Masque(option) => option.udp,
        Protocol::ShadowQuic(_) => true,
        // Hysteria v1, Hysteria2 and TUIC always enable UDP in the pinned
        // outbound. Hysteria v1 uses the `udp=1` session with QUIC datagrams;
        // TUIC `udp-over-stream` opens one stream per destination below.
        Protocol::Tailscale(option) => option.udp,
        Protocol::Hysteria(_) | Protocol::Hysteria2(_) | Protocol::Tuic(_) => true,
        // WireGuard states the UDP capability with `udp`; OpenVPN always
        // carries UDP in the pinned outbound.
        Protocol::Wireguard(option) => option.udp,
        Protocol::OpenVpn(_) => true,
        _ => false,
    };
    if !supported {
        inner.note_udp_unsupported(name, family);
        return;
    }
    let (exit, tls, target_host) = (&proxy, &tls, &fake_host);
    let open = move |chain: Vec<Arc<Proxy>>, timeout| async move {
        let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
        match &exit.protocol {
            Protocol::Socks5(option) => {
                crate::outbound::socks5::Socks5Udp::connect_via(option, &hops, timeout, &tls)
                    .await
                    .map(Transport::Socks5)
            }
            Protocol::Shadowsocks(option) => {
                SsUdp::connect(option, &hops, timeout, &tls)
                    .await
                    .map(Transport::Ss)
            }
            Protocol::Trojan(option) => {
                TrojanUdp::connect(option, &hops, timeout, &tls)
                    .await
                    .map(Transport::Trojan)
            }
            Protocol::TrustTunnel(option) => {
                TrustTunnelUdp::connect(option, &hops, timeout, &tls)
                    .await
                    .map(Transport::TrustTunnel)
            }
            Protocol::GostRelay(option) => {
                let target = outbound::Target {
                    host: target_host
                        .as_ref()
                        .map_or_else(|| flow.1.ip().to_string(), |host| host.to_string()),
                    port: flow.1.port(),
                };
                GostRelayUdp::connect_via(option, &target, &hops, timeout, &tls)
                    .await
                    .map(Transport::GostRelay)
            }
            Protocol::Snell(option) => {
                tokio::time::timeout(timeout, SnellUdp::connect_via(option, &hops, timeout, &tls))
                    .await
                    .map_err(|error| {
                        outbound::handshake(
                            "Snell v6 UDP",
                            io::Error::new(io::ErrorKind::TimedOut, error),
                        )
                    })?
                    .map(Transport::Snell)
            }
            Protocol::Sudoku(option) => {
                SudokuUdp::connect(option, &hops, timeout, &tls)
                    .await
                    .map(Transport::Sudoku)
            }
            Protocol::Ssr(option) => {
                SsrUdp::connect(option, &hops, timeout, &tls)
                    .await
                    .map(Transport::Ssr)
            }
            Protocol::Masque(option) => {
                MasqueUdpAssociation::connect(option, &tls, timeout)
                    .await
                    .map(Transport::Masque)
            }
            Protocol::ShadowQuic(option) => ShadowQuicUdp::connect_via(option, &hops[1..], &tls, timeout)
                .await
                .map(Transport::ShadowQuic),
            Protocol::Hysteria(option) => HysteriaUdp::connect(option, &hops, timeout, &tls)
                .await
                .map(Transport::Hysteria),
            Protocol::Hysteria2(option) => Hysteria2Udp::connect(option, &hops, timeout, &tls)
                .await
                .map(Transport::Hysteria2),
            Protocol::Tailscale(option) => crate::outbound::tailscale::TailscaleUdp::connect(
                option, &hops, &tls, timeout,
            )
            .await
            .map(Transport::Tailscale),
            Protocol::Tuic(option) => crate::outbound::tuic::TuicUdp::connect(
                option, &hops, &tls, timeout,
            )
            .await
            .map(Transport::Tuic),
            Protocol::Wireguard(option) => {
                let stack = crate::outbound::wireguard::connect_stack(option, timeout)
                    .await
                    .map_err(|error| crate::outbound::DialError::Handshake {
                        protocol: "wireguard",
                        source: io::Error::other(error.to_string()),
                    })?;
                stack
                    .udp_socket()
                    .map(|socket| Transport::L3(L3Association::new(socket, "wireguard")))
                    .map_err(|source| crate::outbound::DialError::Handshake {
                        protocol: "wireguard",
                        source,
                    })
            }
            Protocol::OpenVpn(option) => {
                let stack = crate::outbound::openvpn::connect_stack(option, timeout)
                    .await
                    .map_err(|error| crate::outbound::DialError::Handshake {
                        protocol: "openvpn",
                        source: io::Error::other(error.to_string()),
                    })?;
                stack
                    .udp_socket()
                    .map(|socket| Transport::L3(L3Association::new(socket, "openvpn")))
                    .map_err(|source| crate::outbound::DialError::Handshake {
                        protocol: "openvpn",
                        source,
                    })
            }
            _ => unreachable!("supported was checked above"),
        }
    };
    let connect = outbound::with_dialer(
        proxy.dialer.clone(),
        crate::smart_udp::connect_chain(&session.runtime.groups, &proxy, timeout, |chain, timeout| {
            Box::pin(open(chain, timeout))
        }),
    );
    let transport = match prepared {
        Some(association) => Ok(match *association {
            PreparedAssociation::Socks5(association) => Transport::Socks5(association),
            PreparedAssociation::Trojan(association) => Transport::Trojan(association),
            PreparedAssociation::Anytls(..) => unreachable!("AnyTLS uses the stream association"),
        }),
        None => connect.await,
    };
    let mut transport = match transport {
        Ok(transport) => transport,
        Err(error) => {
            if remote_dial_failure(&error) { note_failure(inner, epoch, smart.as_ref()); }
            inner.note_udp_association_error(name, &error.to_string());
            return;
        }
    };
    inner.note_udp_association_ready(name);
    // Thousands of idle proxy flows must not each pin a 64 KiB buffer.
    let mut buffer = (!transport.shares_read_scratch()).then(|| vec![0u8; MAX_DATAGRAM]);
    let mut resolved_peer = None;
    let idle_limit = inner.udp_idle();
    let mut idle = tokio::time::Instant::now() + idle_limit;
    loop {
        tokio::select! {
            biased;
            reply = forward_reply(&mut transport, &mut buffer, &replies, fake_host.as_deref(), resolved_peer) => match reply {
                Ok(Some(true)) => {
                    idle = tokio::time::Instant::now() + idle_limit;
                }
                Ok(Some(false)) => break,
                Ok(None) => {
                    replies.read_failed();
                    break;
                }
                Err(error) if outbound::udp::is_smart_dialer_closed(&error) => {
                    if let Some(smart) = smart {
                        smart.flow.discard_pending();
                    }
                    break;
                }
                Err(error) if outbound::udp::is_dialer_closed(&error) => {
                    replies.read_failed();
                    break;
                }
                Err(error) => {
                    if remote_io_failure(&error) { replies.read_failed(); }
                    inner.note_udp_association_error(name, &error.to_string());
                    break;
                }
            },
            command = commands.recv() => match command {
                Some(AssocCommand::Send { target, payload, reservation: _reservation }) => {
                    if !inner.udp_epoch_current(epoch) {
                        break;
                    }
                    idle = tokio::time::Instant::now() + idle_limit;
                    let target = match &transport {
                        Transport::TrustTunnel(_) | Transport::L3(_) => {
                            match resolve_ip_only_target(&session, &proxy, target).await {
                                Ok(target) => target,
                                Err(error) => {
                                    inner.note_udp_association_error(name, &error.to_string());
                                    break;
                                }
                            }
                        }
                        _ => target,
                    };
                    if !inner.udp_epoch_current(epoch) {
                        break;
                    }
                    if let Err(error) = transport.send(&target, &payload).await {
                        if remote_io_failure(&error) { note_failure(inner, epoch, smart.as_ref()); }
                        inner.note_udp_association_error(name, &error.to_string());
                        break;
                    }
                    let bytes = payload.len() as u64;
                    replies.record_upload(bytes);
                    resolved_peer = target.host.parse::<IpAddr>().ok();
                    if inner.udp_epoch_current(epoch) {
                        if let Some(smart) = smart { smart.sent(&payload); }
                    }
                }
                None => break,
            },
            _ = tokio::time::sleep_until(idle) => break,
        }
    }
    inner.note_udp_association_closed(name);
}

/// A device flow owns one DIRECT UDP socket. TFTP keeps it unconnected so
/// DATA can arrive from the server's negotiated port. Every response still
/// belongs to this device socket and must come from the resolved server IP.
pub(super) async fn direct_reader(
    socket: Arc<tokio::net::UdpSocket>,
    peer: SocketAddr,
    replies: ReplySender,
) {
    loop {
        let received = poll_fn(|cx| {
            with_udp_read_buffer(|scratch| {
                // The scratch is borrowed during a single poll only. Pending
                // readers keep their socket and waker without a packet buffer.
                let mut buffer = ReadBuf::new(scratch);
                socket.poll_recv_from(cx, &mut buffer).map(|result| {
                    result.map(|from| {
                        if from.ip() != peer.ip() { return true; }
                        let device_peer = SocketAddr::new(replies.flow.1.ip(), from.port());
                        replies.send(ReplySource::verified(device_peer), buffer.filled())
                    })
                })
            })
        }).await;
        match received {
            Ok(true) => {}
            Ok(false) => break,
            Err(error) => {
                if remote_io_failure(&error) {
                    replies.read_failed();
                }
                break;
            }
        }
    }
}
