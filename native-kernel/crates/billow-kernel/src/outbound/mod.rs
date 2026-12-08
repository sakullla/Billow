//! Protocol outbounds: dial one configured proxy to reach a destination.
//!
//! Every variant establishes a real TCP connection to the configured server
//! (optionally TLS / WebSocket), performs the protocol handshake and hands
//! back a byte stream. Boundaries are explicit:
//!
//! - `udp` on the rule path is accepted only where a UDP transport exists
//!   (ss and trojan associations); the inbound still refuses UDP ASSOCIATE,
//!   so no rule traffic reaches those paths yet (see `CAPABILITY.md`).
//! - Any failed handshake, TLS verification or authentication aborts the
//!   session; the client sees the inbound failure reply.

pub mod anytls;
pub mod blake3;
pub mod easytier;
pub mod gost_relay;
pub(crate) mod grpc;
mod h2_stream;
pub(crate) mod xhttp;
pub mod h3;
pub mod http;
pub(crate) mod http_mask;
pub(crate) mod http_probe;
pub mod hysteria;
pub mod hysteria2;
pub mod hysteria2_realm;
pub(crate) mod hysteria_pool;
pub mod ipstack;
pub mod jls;
pub mod l3;
pub mod masque;
pub mod masque_ip;
pub mod mekya;
pub mod mieru;
pub mod mkcp;
pub mod openvpn;
pub mod shadowsocks;
pub mod tailscale;
pub mod tcp;
pub mod zerotier;
pub mod shadowquic;
pub mod shadow_tls;
mod simple_obfs;
pub(crate) mod restls;
pub mod snell;
pub mod snell_v6;
mod snell_v6_profile;
pub mod socks5;
pub mod smux;
mod ss_websocket;
pub mod sudoku;
pub mod ssh;
pub mod ssr;
pub mod quic;
pub(crate) mod quic_pool;
mod reality;
mod system_lookup;
pub mod tls;
pub(crate) mod tls_ech;
pub mod tls_io;
pub mod tlsmirror;
pub mod trojan;
pub mod trusttunnel;
pub mod tuic;
pub mod udp;
pub mod vless;
pub mod vmess;
pub mod warp;
pub mod wireguard;
pub mod ws;

use std::cell::Cell;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::config::TcpKeepalive;
use crate::proxies::{DialerOptions, IpVersion, Protocol, Proxy, VmessNetwork};

use self::tls::ClientTls;

/// Boxed duplex stream with half-close support (plain TCP, TLS, TLS+WS, ...).
pub type BoxStream = Box<dyn Stream>;

pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

/// One dial target as requested by the inbound.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl Target {
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// SOCKS5 address encoding used by SOCKS5 requests, Shadowsocks and Trojan.
pub enum SocksAddr {}

impl SocksAddr {
    pub fn encode(target: &Target) -> Vec<u8> {
        let mut out = Vec::with_capacity(target.host.len() + 20);
        if let Ok(ip) = target.host.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    out.push(0x01);
                    out.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    out.push(0x04);
                    out.extend_from_slice(&v6.octets());
                }
            }
        } else {
            out.push(0x03);
            out.push(target.host.len().min(255) as u8);
            out.extend_from_slice(&target.host.as_bytes()[..target.host.len().min(255)]);
        }
        out.extend_from_slice(&target.port.to_be_bytes());
        out
    }
}

/// Failure of one outbound attempt; `err` is logged, the session fails.
#[derive(Debug, thiserror::Error)]
pub enum DialError {
    #[error("resolve {host}: {source}")]
    Resolve { host: String, source: io::Error },
    #[error("connect {addr}: {source}")]
    Connect {
        addr: String,
        #[source]
        source: io::Error,
    },
    #[error("{protocol} handshake: {source}")]
    Handshake {
        protocol: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("timed out after {0:?}")]
    Timeout(Duration),
    #[error("DIRECT DNS resolution timed out after {0:?}")]
    DirectResolveTimeout(Duration),
    #[error("DIRECT TCP connect timed out after {0:?}")]
    DirectConnectTimeout(Duration),
    #[error("dialer-proxy chain: {0}")]
    Chain(String),
    #[error("pooled QUIC carrier stopped receiving peer packets")]
    UnresponsiveQuicCarrier { report: bool },
}

/// The carrier used to open a logical stream, observed by the protocol adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DialSetup {
    Fresh,
    Reused,
    /// A tunnel, chain or mixed attempt obscured the physical setup time.
    Unknown,
}

/// An established outbound session before the inbound success reply.
pub struct Dialed {
    pub setup: DialSetup,
    pub stream: BoxStream,
    /// Where the protocol server was reached (logged as the session exit).
    pub server: SocketAddr,
}

/// Best-effort peer address for a hop reached through a chain (its server may
/// be a name the first hop resolved).
pub fn peer_of(proxy: &Proxy) -> SocketAddr {
    let (host, port) = proxy.server();
    match host.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, port),
        Err(_) => SocketAddr::from(([0, 0, 0, 0], port)),
    }
}

/// Dial `target` through `proxy`.
pub async fn dial(
    proxy: &Proxy,
    target: &Target,
    timeout: Duration,
    tls: &ClientTls,
) -> Result<Dialed, DialError> {
    let transport = dial_inner(&proxy.protocol, target, &[], timeout, tls, TcpDestination::Internal);
    let inner = with_dial_timeout(timeout, transport);
    with_dialer(proxy.dialer.clone(), inner).await?
}

/// Dial `target` through the `dialer-proxy` chain that starts at `chain[0]`;
/// Each subsequent entry is the concrete proxy selected for the previous hop.
/// `chain[0]` is the exit the rule selected; the exit is never dropped:
/// its server connection is tunnelled through `chain[1..]` (the last hop is
/// dialled locally, every earlier hop is entered through the hop after it),
/// then the exit protocol runs over that transport toward `target`. The total is
/// bounded by the caller's timeout.
pub async fn dial_chain(
    chain: &[&Proxy],
    target: &Target,
    timeout: Duration,
    tls: &ClientTls,
) -> Result<Dialed, DialError> {
    dial_chain_for(chain, target, timeout, tls, TcpDestination::Internal).await
}

pub(crate) fn dial_dns(provider: impl Fn() -> Option<Arc<crate::dns::DnsService>> + Send + 'static) -> Dialed {
    Dialed {
        stream: Box::new(crate::dns::relay::open(provider)),
        server: SocketAddr::from(([127, 0, 0, 1], 53)),
        setup: DialSetup::Unknown,
    }
}

/// Hosts mapped by the inbound tunnel become IP destinations before the exit
/// dials. Internal probes and proxy-hop names use the resolver's hosts table.
#[derive(Clone, Copy)]
pub(crate) enum TcpDestination {
    Client,
    Internal,
}

pub(crate) async fn dial_chain_for(
    chain: &[&Proxy], target: &Target, timeout: Duration, tls: &ClientTls, destination: TcpDestination,
) -> Result<Dialed, DialError> {
    let Some(local) = chain.last() else {
        return Err(DialError::Chain("empty dialer-proxy chain".to_string()));
    };
    // Keep the chained handshakes out of the timeout and task-local state.
    let inner = Box::pin(dial_through(chain, target, timeout, tls, destination));
    // The last hop is the only one dialled locally; its BasicOption knobs own
    // the socket. A chain with no hops is the exit itself.
    with_dialer(local.dialer.clone(), with_dial_timeout(timeout, inner)).await?
}

#[derive(Clone, Copy)]
pub(crate) enum DirectStage {
    Resolve,
    Connect,
}

tokio::task_local! {
    static DIRECT_STAGE: Cell<Option<DirectStage>>;
}

/// Preserve the active DIRECT stage at any enclosing dial deadline.
pub(crate) fn with_dial_timeout<F: Future>(
    timeout: Duration,
    future: F,
) -> impl Future<Output = Result<F::Output, DialError>> {
    let timer = tokio::time::timeout(timeout, future);
    async move {
        let dial = async move {
            tokio::pin!(timer);
            // Inspect the stage before dropping the timed-out dial and its guard.
            timer.as_mut().await.map_err(|_| match DIRECT_STAGE.with(Cell::get) {
                Some(DirectStage::Resolve) => DialError::DirectResolveTimeout(timeout),
                Some(DirectStage::Connect) => DialError::DirectConnectTimeout(timeout),
                None => DialError::Timeout(timeout),
            })
        };
        if DIRECT_STAGE.try_with(|_| ()).is_ok() {
            dial.await
        } else {
            DIRECT_STAGE.scope(Cell::new(None), dial).await
        }
    }
}

pub(crate) async fn with_direct_stage<F: Future>(stage: DirectStage, future: F) -> F::Output {
    struct ResetStage;
    impl Drop for ResetStage {
        fn drop(&mut self) {
            let _ = DIRECT_STAGE.try_with(|active| active.set(None));
        }
    }

    // A resolver may need to dial a DNS server through DIRECT. Keep the
    // enclosing resolution stage until that resolver returns to its caller.
    let _reset = DIRECT_STAGE
        .try_with(|active| {
            if active.get().is_some() {
                return None;
            }
            active.set(Some(stage));
            Some(ResetStage)
        })
        .ok()
        .flatten();
    future.await
}

/// Establish `exit` over `hops`, then run the exit protocol toward `target`.
async fn dial_through(
    chain: &[&Proxy],
    target: &Target,
    timeout: Duration,
    tls: &ClientTls,
    destination: TcpDestination,
) -> Result<Dialed, DialError> {
    let (exit, hops) = chain.split_first().expect("nonempty dialer chain");
    if let Protocol::Anytls(option) = &exit.protocol {
        return anytls::dial_via(option, target, tls, timeout, chain).await;
    }
    if hops.is_empty() || needs_transport_dial(&exit.protocol) || exit.protocol.grpc().is_some() {
        return dial_inner(&exit.protocol, target, hops, timeout, tls, destination).await;
    }
    if let Protocol::Sudoku(option) = &exit.protocol {
        // Sudoku owns the hop stream: with `multiplex: on` a cached session is
        // reused before any hop connection is opened, and a new session needs
        // the KIP `StartMux` handshake over the hop tunnel.
        return sudoku::dial_chained(
            option,
            target,
            hops,
            peer_of(exit),
            timeout,
            tls,
        )
        .await;
    }
    if !supports_stream_transport(exit) {
        return Err(exit_over_stream_error(exit));
    }
    // The exit's own server is the destination of its dialer hop.
    let exit_server = server_target(exit);
    let stream = connect_via_hops(hops, &exit_server, timeout, tls).await?;
    dial_over(exit, stream, target, tls).await
}

/// The QUIC protocols whose server transport can use a packet relay.
pub(crate) fn uses_quic_relay(protocol: &Protocol) -> bool {
    matches!(
        protocol,
        Protocol::Tuic(_) | Protocol::Hysteria(_) | Protocol::Hysteria2(_) | Protocol::ShadowQuic(_)
    ) || matches!(protocol, Protocol::Vless(option)
        if matches!(&option.network, crate::proxies::VlessNetwork::Xhttp(settings) if settings.uses_quic()))
}

fn needs_transport_dial(protocol: &Protocol) -> bool {
    uses_quic_relay(protocol)
        || matches!(protocol, Protocol::Ssh(_))
        || matches!(protocol, Protocol::Vmess(option) if matches!(option.network, VmessNetwork::Mkcp(_) | VmessNetwork::Mekya(_)))
        || matches!(protocol, Protocol::Vless(option)
            if matches!(&option.network, crate::proxies::VlessNetwork::Xhttp(settings) if settings.needs_transport_dial()))
}

pub(crate) fn chain_supports_half_close(chain: &[Arc<Proxy>]) -> bool {
    use crate::proxies::{SudokuMultiplex, VlessNetwork};

    // Start at the exit. A logical request or stream can finish its write
    // side without shutting down the underlying carrier. Raw stream
    // adapters pass shutdown through to the next hop.
    for proxy in chain {
        match &proxy.protocol {
            Protocol::Anytls(_) => return false,
            Protocol::Vless(option)
                if matches!(option.network, VlessNetwork::H2(_) | VlessNetwork::Xhttp(_)) => return true,
            Protocol::Vmess(option) if matches!(option.network, VmessNetwork::H2(_)) => return true,
            Protocol::Sudoku(option) if option.multiplex == SudokuMultiplex::On => return true,
            protocol if protocol.grpc().is_some() || needs_transport_dial(protocol) => return true,
            _ => {}
        }
    }
    true
}

fn exit_over_stream_error(exit: &Proxy) -> DialError {
    DialError::Chain(format!(
        "dialer-proxy exit {}({}) is not supported: its protocol cannot run over a connection established through a hop",
        exit.name,
        exit.type_name()
    ))
}

#[derive(Clone, Copy)]
pub(crate) enum LocalHopStage {
    Unseen,
    Dialing,
    Ready(Option<Duration>),
    Failed,
}

pub(crate) struct LocalHopTrace {
    proxy: u64,
    stage: Mutex<LocalHopStage>,
    started_at: OnceLock<tokio::time::Instant>,
    started: tokio::sync::Notify,
}

impl LocalHopTrace {
    pub(crate) fn new(proxy: &Proxy) -> Arc<Self> {
        Arc::new(Self {
            proxy: proxy.instance_id(),
            stage: Mutex::new(LocalHopStage::Unseen),
            started_at: OnceLock::new(),
            started: tokio::sync::Notify::new(),
        })
    }

    pub(crate) fn stage(&self) -> LocalHopStage {
        *self.stage.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn set(&self, stage: LocalHopStage) {
        *self.stage.lock().unwrap_or_else(|error| error.into_inner()) = stage;
    }

    pub(crate) async fn wait_for_start(&self) -> tokio::time::Instant {
        self.started.notified().await;
        *self.started_at.get().expect("local hop timestamp recorded before notification")
    }

    fn begin(&self) -> Option<tokio::time::Instant> {
        let mut stage = self.stage.lock().unwrap_or_else(|error| error.into_inner());
        if !matches!(*stage, LocalHopStage::Unseen) {
            return None;
        }
        let now = tokio::time::Instant::now();
        self.started_at.get_or_init(|| now);
        *stage = LocalHopStage::Dialing;
        drop(stage);
        self.started.notify_one();
        Some(now)
    }
}

tokio::task_local! {
    pub(crate) static LOCAL_HOP_TRACE: Arc<LocalHopTrace>;
}

/// A stream connected to `destination`, tunnelled through `hops`: `hops[0]`
/// carries the connection, and when there are more hops its own server is
/// reached through them (`hops[0]`'s server is `hops[1]`'s destination).
pub(crate) async fn connect_via_hops(
    hops: &[&Proxy],
    destination: &Target,
    timeout: Duration,
    tls: &ClientTls,
) -> Result<BoxStream, DialError> {
    let Some(last) = hops.last() else {
        return Err(DialError::Chain("empty dialer-proxy hop list".to_string()));
    };
    // QUIC and split XHTTP create their own server transports through the
    // remaining hops. Wrap the preceding TCP layers after that dial.
    let base = hops.iter()
        .position(|hop| needs_transport_dial(&hop.protocol))
        .unwrap_or(hops.len() - 1);
    let (inner, suffix) = hops.split_at(base);
    for hop in inner {
        if !supports_stream_transport(hop) {
            return Err(exit_over_stream_error(hop));
        }
    }
    let target = inner.last().map(|hop| server_target(hop));
    let trace = LOCAL_HOP_TRACE.try_with(|trace| {
        if suffix.len() != 1 || trace.proxy != last.instance_id() {
            return None;
        }
        Some((trace.clone(), trace.begin()?))
    }).ok().flatten();
    let dialed = with_dialer(
        last.dialer.clone(),
        dial_inner(
            &suffix[0].protocol,
            target.as_ref().unwrap_or(destination),
            &suffix[1..],
            timeout,
            tls,
            TcpDestination::Internal,
        ),
    )
    .await;
    if let Some((trace, started)) = trace {
        trace.set(match &dialed {
            Ok(dialed) => LocalHopStage::Ready(
                (dialed.setup == DialSetup::Fresh
                    && matches!(last.protocol, Protocol::Http(_) | Protocol::Socks5(_)))
                    .then(|| started.elapsed()),
            ),
            Err(_) => LocalHopStage::Failed,
        });
    }
    let mut stream = dialed?.stream;
    for (index, hop) in inner.iter().enumerate().rev() {
        let target = index.checked_sub(1).map(|previous| server_target(inner[previous]));
        stream = dial_over(hop, stream, target.as_ref().unwrap_or(destination), tls).await?.stream;
    }
    Ok(stream)
}

/// `server:port` of a proxy as a dial destination.
fn server_target(proxy: &Proxy) -> Target {
    let (host, port) = proxy.server();
    Target {
        host: host.to_string(),
        port,
    }
}

fn supports_stream_transport(proxy: &Proxy) -> bool {
    proxy.protocol.grpc().is_some() || matches!(
        proxy.protocol,
        Protocol::Socks5(_)
            | Protocol::Http(_)
            | Protocol::Shadowsocks(_)
            | Protocol::Snell(_)
            | Protocol::Anytls(_)
            | Protocol::Vless(_)
            | Protocol::Vmess(crate::proxies::VmessOutbound {
                network: crate::proxies::VmessNetwork::Http(_) | crate::proxies::VmessNetwork::H2(_),
                ..
            })
    )
}

/// Run a proxy's handshake over the established tunnel to its server.
async fn dial_over(
    proxy: &Proxy,
    stream: BoxStream,
    target: &Target,
    tls: &ClientTls,
) -> Result<Dialed, DialError> {
    let stream = match &proxy.protocol {
        Protocol::Socks5(option) => socks5::connect_stream(stream, option, target, tls).await?,
        Protocol::Http(option) => http::connect_stream(stream, option, target, tls).await?,
        Protocol::Shadowsocks(option) => shadowsocks::connect_outbound(stream, option, target, tls)
            .await
            .map_err(|error| handshake("ss", error))?,
        Protocol::Anytls(option) => {
            anytls::connect_stream(stream, option, target, peer_of(proxy), tls).await?
        }
        Protocol::Snell(option) => {
            snell::connect_stream(stream, peer_of(proxy), option, target).await?
        }
        Protocol::Vless(option) => vless::connect_stream(stream, option, target, tls).await?,
        Protocol::Trojan(option) if proxy.protocol.grpc().is_some() => {
            trojan::start(stream, option, target, 1, tls).await?
        }
        Protocol::Vmess(option) if supports_stream_transport(proxy) => {
            vmess::connect_stream(stream, option, target, tls).await?
        }
        _ => return Err(exit_over_stream_error(proxy)),
    };
    Ok(Dialed {
        setup: DialSetup::Unknown,
        stream,
        server: peer_of(proxy),
    })
}

/// Dispatch one hop's protocol over its server connection; `via` is that
/// hop's own `dialer-proxy` chain (empty for a direct server connection).
/// Select a protocol before constructing its future so each pending dial
/// holds only the state for the selected handshake.
fn dial_inner<'a>(
    protocol: &'a Protocol,
    target: &'a Target,
    via: &'a [&'a Proxy],
    timeout: Duration,
    tls: &'a ClientTls,
    destination: TcpDestination,
) -> Pin<Box<dyn Future<Output = Result<Dialed, DialError>> + Send + 'a>> {
    match protocol {
        Protocol::Unavailable(reason) => Box::pin(async move {
            Err(handshake("unavailable node", io::Error::new(io::ErrorKind::Unsupported, *reason)))
        }),
        Protocol::Direct => Box::pin(async move {
            refuse_chain(via, "direct")?;
            dial_direct(target, destination).await
        }),
        Protocol::Dns => Box::pin(async move {
            let dns = PROXY_DNS.try_with(Arc::clone).ok();
            Ok(dial_dns(move || dns.clone()))
        }),
        Protocol::Reject | Protocol::Pass | Protocol::PassRule | Protocol::Rematch(_) => Box::pin(async move {
            let (stream, _) = tokio::io::duplex(1);
            Ok(Dialed {
                stream: Box::new(stream),
                server: SocketAddr::from(([0, 0, 0, 0], 0)),
                setup: DialSetup::Unknown,
            })
        }),
        Protocol::Socks5(p) => Box::pin(socks5::dial(p, target, via, timeout, tls)),
        Protocol::Http(p) => Box::pin(async move {
            refuse_chain(via, "http")?;
            http::dial(p, target, tls).await
        }),
        Protocol::Shadowsocks(p) => Box::pin(async move {
            refuse_chain(via, "ss")?;
            shadowsocks::dial(p, target, tls).await
        }),
        Protocol::Trojan(p) => Box::pin(trojan::dial_via(p, target, via, timeout, tls)),
        Protocol::Vless(p) => Box::pin(vless::dial_via(p, target, via, timeout, tls)),
        Protocol::Anytls(p) => Box::pin(async move {
            refuse_chain(via, "anytls")?;
            anytls::dial(p, target, tls, timeout).await
        }),
        Protocol::Vmess(p) => Box::pin(async move {
            if protocol.grpc().is_none() && !needs_transport_dial(protocol) {
                refuse_chain(via, "vmess")?;
            }
            vmess::dial(p, target, via, timeout, tls).await
        }),
        Protocol::Snell(p) => Box::pin(async move {
            refuse_chain(via, "snell")?;
            snell::dial(p, target).await
        }),
        Protocol::TrustTunnel(p) => Box::pin(async move {
            refuse_chain(via, "trusttunnel")?;
            trusttunnel::dial(p, target, tls).await
        }),
        Protocol::GostRelay(p) => Box::pin(async move {
            refuse_chain(via, "gost-relay")?;
            gost_relay::dial(p, target, tls).await
        }),
        Protocol::Ssh(p) if via.is_empty() => Box::pin(ssh::dial(p, target)),
        Protocol::Ssh(p) => Box::pin(ssh::dial_via(p, target, via, timeout, tls)),
        Protocol::Ssr(p) => Box::pin(async move {
            refuse_chain(via, "ssr")?;
            ssr::dial(p, target).await
        }),
        Protocol::Tuic(p) => Box::pin(tuic::dial_via(p, target, via, tls, timeout)),
        Protocol::Hysteria(p) => Box::pin(hysteria::dial_via(p, target, via, tls, timeout)),
        Protocol::Hysteria2(p) => Box::pin(hysteria2::dial_via(p, target, via, tls, timeout)),
        Protocol::Mieru(p) => Box::pin(async move {
            refuse_chain(via, "mieru")?;
            mieru::dial(p, target).await
        }),
        Protocol::Sudoku(p) => Box::pin(async move {
            refuse_chain(via, "sudoku")?;
            sudoku::dial(p, target).await
        }),
        Protocol::Masque(p) => Box::pin(async move {
            refuse_chain(via, "masque")?;
            masque::dial(p, target, tls, timeout).await
        }),
        Protocol::ShadowQuic(p) => Box::pin(shadowquic::dial_via(p, target, via, tls, timeout)),
        Protocol::OpenVpn(p) => Box::pin(async move {
            refuse_chain(via, "openvpn")?;
            openvpn::dial(p, target, timeout).await
        }),
        Protocol::Tailscale(_) => Box::pin(async move {
            refuse_chain(via, "tailscale")?;
            Err(handshake(
                "tailscale",
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "the control-plane Noise transport, HTTP/2 control request and DERP frame codec are implemented in outbound/tailscale.rs, but TCP/UDP through the tunnel needs the userspace IP stack and TUN device owned by T6/T7",
                ),
            ))
        }),
        Protocol::Easytier(_) => Box::pin(async move {
            refuse_chain(via, "easytier")?;
            Err(handshake(
                "easytier",
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "the LGPL-3.0-derived cleartext host/discovery frame, HandshakeRequest, PeerManagerHeader and PingPong are implemented in outbound/easytier.rs, but TCP/UDP through the network needs the userspace IP stack and TUN device owned by T6/T7; the secure-datagram path is available to the T6/T7 layer",
                ),
            ))
        }),
        Protocol::Zerotier(_) => Box::pin(async move {
            refuse_chain(via, "zerotier")?;
            Err(handshake(
                "zerotier",
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "the identity, planet, VL1 armor/HELLO/OK and VL2 frame layers are implemented in outbound/zerotier.rs, but TCP/UDP through the network needs the userspace IP stack and TUN device owned by T6/T7",
                ),
            ))
        }),
        Protocol::Wireguard(p) => Box::pin(async move {
            refuse_chain(via, "wireguard")?;
            wireguard::dial(p, target, timeout).await
        }),
    }
}

/// Only a socks5 hop can be entered through a previous hop (its handshake is
/// plain bytes over a stream); the TLS-bearing protocols need their own server
/// socket, so they are refused as later hops instead of silently bypassing the
/// previous hop.
fn refuse_chain(via: &[&Proxy], kind: &'static str) -> Result<(), DialError> {
    match via.first() {
        None => Ok(()),
        Some(previous) => Err(DialError::Chain(format!(
            "{kind} hop reached through {}({}) is not supported: only a socks5 hop can be reached through a dialer-proxy chain",
            previous.name,
            previous.type_name()
        ))),
    }
}

/// Open a hop's server connection locally (no `dialer-proxy` in this tree:
/// only the first hop of a chain is dialled locally, later hops arrive as
/// tunnels of the previous hop).
pub(crate) async fn connect_hop(
    server: &str,
    port: u16,
) -> Result<(TcpStream, SocketAddr), DialError> {
    let stream = connect_tcp(server, port).await?;
    let peer = stream.peer_addr().map_err(|e| handshake("connect", e))?;
    Ok((stream, peer))
}

tokio::task_local! {
    /// BasicOption socket knobs of the proxy whose server is dialled locally.
    static DIALER: DialerOptions;
}

/// Run `future` with `options` as the socket knobs for locally dialled
/// proxy-server connections.
pub(crate) fn with_dialer<F: Future>(options: DialerOptions, future: F) -> impl Future<Output = F::Output> {
    // A separate async wrapper also reserves storage for the input future.
    DIALER.scope(options, future)
}

tokio::task_local! {
    static TCP_KEEPALIVE: Option<TcpKeepalive>;
}

pub(crate) fn with_tcp_keepalive<F: Future>(
    settings: Option<TcpKeepalive>,
    future: F,
) -> impl Future<Output = F::Output> {
    TCP_KEEPALIVE.scope(settings, future)
}

fn tcp_concurrent() -> bool {
    EGRESS.try_with(|defaults| defaults.as_ref().is_some_and(|defaults| defaults.tcp_concurrent()))
        .unwrap_or(false)
}

pub(crate) fn apply_tcp_keepalive(stream: &TcpStream, settings: Option<TcpKeepalive>) {
    let Some(settings) = settings else { return };
    let socket = socket2::SockRef::from(stream);
    let result = if settings.disabled {
        socket.set_keepalive(false)
    } else {
        let effective = |value: Duration| {
            if value.is_zero() { Duration::from_secs(15) } else { value }
        };
        let keepalive = socket2::TcpKeepalive::new()
            .with_time(effective(settings.idle))
            .with_interval(effective(settings.interval));
        socket.set_tcp_keepalive(&keepalive)
    };
    if let Err(error) = result {
        warn_once("tcp-keepalive", &format!("unable to set TCP keep-alive: {error}"));
    }
}

tokio::task_local! {
    /// Proxy-server resolver installed for a session or health probe: the
    /// pinned engine resolves proxy `server` names through
    /// `proxy-server-nameserver` (`resolver.ProxyServerHostResolver`), not
    /// through the OS resolver.
    static PROXY_DNS: Arc<crate::dns::DnsService>;
}

/// Run `future` with `dns` as the resolver for proxy server names.
pub(crate) async fn with_proxy_dns<F: Future>(dns: Arc<crate::dns::DnsService>, future: F) -> F::Output {
    PROXY_DNS.scope(dns, future).await
}

/// Per-generation resolution policy. A PATCH affects the next lookup, even
/// inside an existing UDP association or a scheduled health check.
#[derive(Clone, Debug, Default)]
pub(crate) struct DialIpv6(Arc<AtomicBool>);

impl DialIpv6 {
    pub(crate) fn new(enabled: bool) -> Self {
        Self(Arc::new(enabled.into()))
    }

    pub(crate) fn enabled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    pub(crate) fn set(&self, enabled: bool) {
        self.0.store(enabled, Ordering::Relaxed);
    }
}

tokio::task_local! {
    static DIRECT_HOSTS: Arc<crate::dns::HostsTable>;
    static DIAL_IPV6: DialIpv6;
}

pub(crate) fn with_direct_hosts<F: Future>(
    hosts: Arc<crate::dns::HostsTable>,
    future: F,
) -> impl Future<Output = F::Output> {
    DIRECT_HOSTS.scope(hosts, future)
}

/// Scope the session's top-level IPv6 setting even when DNS is disabled.
pub(crate) fn with_dial_ipv6<F: Future>(
    policy: DialIpv6,
    future: F,
) -> impl Future<Output = F::Output> {
    DIAL_IPV6.scope(policy, future)
}

/// The `ip-version` of the dial currently in progress (`dual` when none is
/// scoped, e.g. a direct/health path).
fn current_dialer() -> Option<DialerOptions> {
    DIALER.try_with(|options| options.clone()).ok()
}

/// The BasicOption dialer knobs in scope for the current async dial.
pub(crate) fn current_dialer_options() -> DialerOptions {
    current_dialer().unwrap_or_default()
}

/// Retain the original socket and resolution policy for background redials.
struct DialContext {
    dialer: DialerOptions,
    keepalive: Option<TcpKeepalive>,
    dns: Option<Arc<crate::dns::DnsService>>,
    hosts: Option<Arc<crate::dns::HostsTable>>,
    ipv6: Option<DialIpv6>,
    egress: Option<Arc<EgressDefaults>>,
}

impl DialContext {
    fn capture() -> Self {
        Self {
            dialer: current_dialer().unwrap_or_default(),
            keepalive: TCP_KEEPALIVE.try_with(|value| *value).ok().flatten(),
            dns: PROXY_DNS.try_with(Arc::clone).ok(),
            hosts: DIRECT_HOSTS.try_with(Arc::clone).ok(),
            ipv6: DIAL_IPV6.try_with(Clone::clone).ok(),
            egress: current_egress(),
        }
    }

    async fn scope<F: Future>(&self, future: F) -> F::Output {
        let future = async {
            if let Some(dns) = &self.dns {
                with_proxy_dns(dns.clone(), future).await
            } else {
                future.await
            }
        };
        let future = async {
            if let Some(hosts) = &self.hosts {
                with_direct_hosts(hosts.clone(), future).await
            } else {
                future.await
            }
        };
        let future = async {
            if let Some(ipv6) = &self.ipv6 {
                with_dial_ipv6(ipv6.clone(), future).await
            } else {
                future.await
            }
        };
        with_dialer(
            self.dialer.clone(),
            with_tcp_keepalive(self.keepalive, with_egress(self.egress.clone(), future)),
        )
        .await
    }
}

/// Defaults of one installed profile. A patch affects new sockets in the same
/// generation, including future dials from existing associations.
#[derive(Debug, Default)]
pub(crate) struct EgressDefaults {
    interface: std::sync::RwLock<String>,
    tcp_concurrent: AtomicBool,
    pub(crate) mark: i32,
    experimental: crate::config::ExperimentalConfig,
    l3_cache: OnceLock<Arc<l3::StackCache>>,
    sudoku_tables: sudoku::TableCache,
    sudoku_mux: sudoku::mux::Pool,
}

impl EgressDefaults {
    pub(crate) fn new(config: &crate::config::Config) -> Arc<Self> {
        Arc::new(Self {
            interface: std::sync::RwLock::new(config.interface_name.clone()),
            tcp_concurrent: AtomicBool::new(config.tcp_concurrent),
            mark: config.routing_mark,
            experimental: config.experimental,
            l3_cache: OnceLock::new(),
            sudoku_tables: sudoku::TableCache::default(),
            sudoku_mux: sudoku::mux::Pool::default(),
        })
    }

    fn l3_cache(&self) -> Arc<l3::StackCache> {
        self.l3_cache.get_or_init(|| Arc::new(l3::StackCache::new())).clone()
    }

    pub(crate) fn invalidate_l3_stacks(&self) {
        if let Some(cache) = self.l3_cache.get() {
            cache.invalidate();
        }
    }

    pub(crate) fn invalidate_sudoku_carriers(&self) {
        self.sudoku_mux.invalidate();
    }

    pub(crate) fn retire_sudoku(&self) {
        self.sudoku_mux.retire();
        self.sudoku_tables.retire();
    }

    pub(crate) fn interface(&self) -> String {
        self.interface.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(crate) fn set_interface(&self, name: String) -> bool {
        let mut previous = self.interface.write().unwrap_or_else(|e| e.into_inner());
        if *previous == name {
            return false;
        }
        *previous = name;
        true
    }

    pub(crate) fn tcp_concurrent(&self) -> bool {
        self.tcp_concurrent.load(Ordering::Relaxed)
    }

    pub(crate) fn set_tcp_concurrent(&self, enabled: bool) {
        self.tcp_concurrent.store(enabled, Ordering::Relaxed);
    }

    pub(crate) fn scope<F: Future>(self: &Arc<Self>, future: F) -> impl Future<Output = F::Output> + use<F> {
        with_egress(Some(self.clone()), future)
    }

    pub(crate) fn in_thread<T>(self: &Arc<Self>, run: impl FnOnce() -> T) -> T {
        EGRESS.sync_scope(Some(self.clone()), run)
    }
}

tokio::task_local! { static EGRESS: Option<Arc<EgressDefaults>>; }

pub(crate) fn inherit_egress<F: Future>(future: F) -> impl Future<Output = F::Output> {
    with_egress(current_egress(), future)
}

fn current_egress() -> Option<Arc<EgressDefaults>> {
    EGRESS.try_with(Clone::clone).ok().flatten()
}

fn experimental() -> crate::config::ExperimentalConfig {
    EGRESS
        .try_with(|defaults| defaults.as_ref().map(|defaults| defaults.experimental))
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Decode an IP4P endpoint at the dial boundary. Keeping this separate from
/// resolution leaves DNS replies, routing metadata and proxied targets intact.
pub(crate) fn convert_ip4p(addr: SocketAddr) -> SocketAddr {
    if let IpAddr::V6(ip) = addr.ip() {
        let octets = ip.octets();
        if octets[..4] == [0x20, 0x01, 0x00, 0x00] && experimental().dialer_ip4p_convert {
            let ip = [octets[12], octets[13], octets[14], octets[15]];
            let port = u16::from_be_bytes([octets[10], octets[11]]);
            return SocketAddr::from((ip, port));
        }
    }
    addr
}

fn socket_dial_address(addr: SocketAddr, ip_version: IpVersion) -> io::Result<SocketAddr> {
    let peer = convert_ip4p(addr);
    if peer != addr && ip_version == IpVersion::V6Only {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "IP4P endpoint requires an IPv4 socket",
        ));
    }
    Ok(peer)
}

pub(crate) fn with_egress<F: Future>(defaults: Option<Arc<EgressDefaults>>, future: F) -> impl Future<Output = F::Output> {
    EGRESS.scope(defaults, future)
}

fn default_interface_slot() -> &'static Mutex<Option<String>> {
    static SLOT: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

/// Physical interface kernel-originated sockets must leave through. A desktop
/// TUN with `auto-detect-interface` installs the detected default interface so
/// proxy-server dials, DIRECT TCP/UDP and DNS queries cannot be captured by the
/// TUN again. `None` clears it (tunnel stop).
pub fn set_default_interface(name: Option<String>) {
    let mut slot = default_interface_slot()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *slot = name.filter(|name| !name.is_empty());
}

/// The process-wide physical interface, when one is installed.
pub fn default_interface() -> Option<String> {
    default_interface_slot()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

/// Socket options take precedence over the profile and TUN defaults.
pub(crate) fn merge_egress_defaults(options: &DialerOptions, address: IpAddr) -> DialerOptions {
    let mut merged = options.clone();
    let _ = EGRESS.try_with(|defaults| {
        let Some(defaults) = defaults else { return };
        if merged.routing_mark == 0 {
            merged.routing_mark = defaults.mark as u32;
        }
        if merged.interface_name.is_none() && !address.to_canonical().is_loopback() {
            let name = defaults.interface();
            merged.interface_name = (!name.is_empty()).then_some(name);
        }
    });
    if merged.interface_name.is_none() && !address.to_canonical().is_loopback() {
        merged.interface_name = default_interface();
    }
    merged
}

/// Sort (and, for `ipv4`/`ipv6`, filter) addresses the way the pinned
/// `dialer.WithPreferIPv4`/`WithOnlySingleStack` options do.
pub(crate) fn order_addresses(addrs: &mut Vec<SocketAddr>, ip_version: IpVersion) {
    match ip_version {
        IpVersion::V4Only => addrs.retain(SocketAddr::is_ipv4),
        IpVersion::V6Only => addrs.retain(SocketAddr::is_ipv6),
        IpVersion::Dual | IpVersion::V4Prefer => {
            addrs.sort_by_key(|addr| if addr.is_ipv4() { 0 } else { 1 })
        }
        IpVersion::V6Prefer => addrs.sort_by_key(|addr| if addr.is_ipv6() { 0 } else { 1 }),
    }
}

/// Every address a proxy `server` name resolves to, with the in-scope
/// `ip-version` applied (filter for `ipv4`/`ipv6`, order for the prefer
/// values). Proxy server names go through `proxy-server-nameserver` when the
/// caller scoped [`with_proxy_dns`], exactly like [`resolve`]; the OS resolver
/// is only the fallback when DNS is off.
pub(crate) async fn resolve_all(
    server: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, DialError> {
    let ip_version = current_dialer().map(|options| options.ip_version).unwrap_or_default();
    let dns = PROXY_DNS.try_with(Arc::clone).ok();
    let ipv6 = dial_ipv6(dns.as_deref());
    if !ipv6 && ip_version == IpVersion::V6Only {
        return Err(DialError::Resolve { host: server.to_owned(), source: io::Error::new(io::ErrorKind::NotFound, "IPv6 is disabled") });
    }
    if let Ok(ip) = server.parse::<IpAddr>() {
        if (!ipv6 || ip_version == IpVersion::V4Only) && !ip.to_canonical().is_ipv4()
            || ip_version == IpVersion::V6Only && !ip.is_ipv6()
        {
            return Err(DialError::Resolve {
                host: server.to_string(),
                source: io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("address does not match ip-version {}", ip_version.as_str()),
                ),
            });
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let mut addrs = if let Some(dns) = dns {
        dns.resolve_proxy_server_for(server, ip_version)
            .await
            .map_err(|error| DialError::Resolve {
                host: server.to_string(),
                source: io::Error::other(error.to_string()),
            })?
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect::<Vec<_>>()
    } else {
        let hosted = DIRECT_HOSTS.try_with(|hosts| hosts.lookup_ips(server)).unwrap_or_default();
        if hosted.is_empty() {
            lookup_direct_system_for_version(server, port, ip_version, ipv6)
                .await.map_err(|source| DialError::Resolve { host: server.to_owned(), source })?
        } else {
            hosted.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()
        }
    };
    order_addresses(&mut addrs, ip_version);
    addrs.dedup();
    if addrs.is_empty() {
        return Err(DialError::Resolve {
            host: server.to_string(),
            source: io::Error::new(io::ErrorKind::NotFound, "resolved to no address"),
        });
    }
    Ok(addrs)
}

fn required_system_family(
    ip_version: IpVersion,
    ipv6: bool,
) -> Option<system_lookup::Family> {
    match ip_version {
        IpVersion::V4Only => Some(system_lookup::Family::V4),
        IpVersion::V6Only => Some(system_lookup::Family::V6),
        _ if !ipv6 => Some(system_lookup::Family::V4),
        _ => None,
    }
}

pub(crate) async fn lookup_direct_system(
    host: &str,
    port: u16,
    ipv6: bool,
) -> io::Result<Vec<SocketAddr>> {
    lookup_direct_system_for_version(host, port, IpVersion::Dual, ipv6).await
}

pub(crate) async fn lookup_direct_system_for_version(
    host: &str,
    port: u16,
    ip_version: IpVersion,
    ipv6: bool,
) -> io::Result<Vec<SocketAddr>> {
    if let Some(family) = required_system_family(ip_version, ipv6) {
        return system_lookup::lookup(host, port, family).await;
    }
    Ok(tokio::net::lookup_host((host, port)).await?.collect())
}

/// Resolve a DIRECT endpoint using its own resolver and address-family policy.
/// Explicit hosts remain authoritative, even if none match the chosen family.
pub(crate) async fn resolve_direct_addresses(
    host: &str,
    port: u16,
    ip_version: IpVersion,
    hosts: Option<&crate::dns::HostsTable>,
    dns: Option<&crate::dns::DnsService>,
    ipv6: bool,
) -> Result<Vec<SocketAddr>, DialError> {
    let resolve_error = |source| DialError::Resolve { host: host.to_string(), source };
    if !ipv6 && ip_version == IpVersion::V6Only {
        return Err(resolve_error(io::Error::new(io::ErrorKind::NotFound, "IPv6 is disabled")));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        let ip = ip.to_canonical();
        if ip_version == IpVersion::V4Only && !ip.is_ipv4()
            || ip_version == IpVersion::V6Only && !ip.is_ipv6()
        {
            return Err(resolve_error(io::Error::new(
                io::ErrorKind::NotFound,
                format!("address does not match ip-version {}", ip_version.as_str()),
            )));
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let hosted = hosts.map(|hosts| hosts.lookup_ips(host)).unwrap_or_default();
    let from_hosts = !hosted.is_empty();
    let mut addrs: Vec<_> = if from_hosts {
        hosted.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()
    } else if let Some(dns) = dns {
        dns.lookup_direct_name(host, ip_version)
            .await
            .map_err(|error| resolve_error(io::Error::other(error.to_string())))?
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect()
    } else {
        lookup_direct_system_for_version(host, port, ip_version, ipv6)
            .await
            .map_err(&resolve_error)?
    };
    for addr in &mut addrs {
        let ip = addr.ip().to_canonical();
        if ip != addr.ip() {
            addr.set_ip(ip);
        }
    }
    order_addresses(&mut addrs, ip_version);
    addrs.dedup();
    if addrs.is_empty() {
        let reason = if from_hosts {
            format!("hosts addresses do not match ip-version {}", ip_version.as_str())
        } else {
            "resolved to no address".to_string()
        };
        return Err(resolve_error(io::Error::new(io::ErrorKind::NotFound, reason)));
    }
    Ok(addrs)
}

pub(crate) fn retain_ipv4(addrs: &mut Vec<SocketAddr>, host: &str) -> Result<(), DialError> {
    addrs.retain(|addr| addr.ip().to_canonical().is_ipv4());
    if addrs.is_empty() {
        return Err(DialError::Resolve { host: host.to_owned(), source: io::Error::new(io::ErrorKind::NotFound, "IPv6 is disabled") });
    }
    Ok(())
}

fn dial_ipv6(dns: Option<&crate::dns::DnsService>) -> bool {
    DIAL_IPV6.try_with(DialIpv6::enabled)
        .unwrap_or_else(|_| dns.is_none_or(|dns| dns.dial_ipv6().enabled()))
}

pub(crate) async fn dial_direct(target: &Target, destination: TcpDestination) -> Result<Dialed, DialError> {
    let options = current_dialer().unwrap_or_default();
    // Android DIRECT may have to read a server greeting before it has
    // anything to write. TCP_FASTOPEN_CONNECT can defer its SYN until write.
    #[cfg(target_os = "android")]
    let options = DialerOptions { tfo: false, ..options };
    let hosts = DIRECT_HOSTS.try_with(Arc::clone).ok();
    let dns = PROXY_DNS.try_with(Arc::clone).ok();
    let ipv6 = dial_ipv6(dns.as_deref());
    let stream = connect_direct_host(
        &target.host, target.port, &options, hosts.as_deref(), dns.as_deref(), ipv6, destination,
    ).await?;
    let server = stream.peer_addr().map_err(|source| handshake("direct", source))?;
    let _ = stream.set_nodelay(true);
    Ok(Dialed { setup: DialSetup::Fresh, stream: Box::new(stream), server })
}

pub(crate) async fn connect_direct_host(
    host: &str,
    port: u16,
    options: &DialerOptions,
    hosts: Option<&crate::dns::HostsTable>,
    dns: Option<&crate::dns::DnsService>,
    ipv6: bool,
    destination: TcpDestination,
) -> Result<TcpStream, DialError> {
    let is_literal = host.parse::<IpAddr>().is_ok();
    if let Some(dns) = dns.filter(|_| {
        ipv6 && !is_literal
            && !matches!(options.ip_version, IpVersion::V4Only | IpVersion::V6Only)
            && hosts.is_none_or(|hosts| hosts.lookup_ips(host).is_empty())
    }) {
        // This can run inside an already nested DNS or proxy dial. Keep the
        // two live family queries out of the caller's inline future.
        return Box::pin(connect_direct_dns_families(host, port, options, dns)).await;
    }
    let mut addrs = with_direct_stage(
        DirectStage::Resolve,
        resolve_direct_addresses(host, port, options.ip_version, hosts, dns, ipv6),
    ).await?;
    if !ipv6 && (matches!(destination, TcpDestination::Client) || is_literal) {
        retain_ipv4(&mut addrs, host)?;
    }
    with_direct_stage(DirectStage::Connect, connect_direct_candidates(addrs, options, options.ip_version)).await
}

async fn connect_direct_dns_families(
    host: &str,
    port: u16,
    options: &DialerOptions,
    dns: &crate::dns::DnsService,
) -> Result<TcpStream, DialError> {
    let query = |family| async move {
        let resolve_error = |source| DialError::Resolve { host: host.to_owned(), source };
        let ips = Box::pin(dns.lookup_direct_name(host, family)).await
            .map_err(|error| resolve_error(io::Error::other(error.to_string())))?;
        if ips.is_empty() {
            return Err(resolve_error(io::Error::new(io::ErrorKind::NotFound, "resolved to no address")));
        }
        Ok(ips.into_iter().map(|ip| SocketAddr::new(ip.to_canonical(), port)).collect::<Vec<_>>())
    };
    let v4 = query(IpVersion::V4Only);
    let v6 = query(IpVersion::V6Only);
    tokio::pin!(v4, v6);
    let (v4, v6) = (v4.as_mut(), v6.as_mut());
    let ip_version = options.ip_version;
    let (addresses, late, prefer_first) = with_direct_stage(DirectStage::Resolve, async move {
        let (mut v4, mut v6) = (v4, v6);
        let (first, mut pending) = tokio::select! {
            result = &mut v4 => (result, v6),
            result = &mut v6 => (result, v4),
        };
        let mut addresses = match first {
            Ok(addresses) => addresses,
            Err(first_error) => return pending.await.or(Err(first_error)).map(|addresses| (addresses, None, false)),
        };
        match tokio::time::timeout(dns.ipv6_timeout(), &mut pending).await {
            Ok(Ok(other)) => {
                addresses.extend(other);
                Ok((addresses, None, false))
            }
            Ok(Err(_)) => Ok((addresses, None, false)),
            Err(_) => {
                let preferred = match ip_version {
                    IpVersion::V4Prefer => addresses.iter().any(SocketAddr::is_ipv4),
                    IpVersion::V6Prefer => addresses.iter().any(SocketAddr::is_ipv6),
                    _ => false,
                };
                Ok((addresses, Some(pending), preferred))
            }
        }
    }).await?;

    let primary = connect_direct_candidates(addresses, options, ip_version);
    let Some(mut late) = late else {
        return with_direct_stage(DirectStage::Connect, primary).await;
    };
    tokio::pin!(primary);
    // Begin dialing when the grace window ends while keeping the other DNS
    // query alive. A successful dial drops the unused query and connection.
    let (result, pending) = with_direct_stage(DirectStage::Connect, async {
        tokio::select! {
            result = &mut primary => (result, true),
            other = &mut late => {
                let result = match other {
                    Ok(addresses) => race_tcp_families(
                        primary.as_mut(), connect_direct_candidates(addresses, options, ip_version), prefer_first,
                    ).await,
                    Err(_) => primary.as_mut().await,
                };
                (result, false)
            }
        }
    }).await;
    if result.is_err() && pending {
        // Once the first socket has failed, any remaining wait is DNS again.
        if let Ok(addresses) = with_direct_stage(DirectStage::Resolve, late).await {
            return with_direct_stage(DirectStage::Connect, connect_direct_candidates(addresses, options, ip_version)).await;
        }
    }
    result
}

/// Keep each racing dial bounded. Dropping the set cancels outstanding
/// socket connects as soon as an address succeeds or the caller times out.
async fn race_tcp_candidates<T, F>(
    addrs: &[SocketAddr],
    connect: &impl Fn(SocketAddr) -> F,
) -> Result<T, DialError>
where
    T: Send + 'static,
    F: Future<Output = Result<T, DialError>> + Send + 'static,
{
    const CONCURRENT_ADDRESSES: usize = 8;
    let mut addresses = addrs.iter().copied();
    let mut pending = tokio::task::JoinSet::new();
    let keepalive = TCP_KEEPALIVE.try_with(|settings| *settings).ok().flatten();
    let mut last = None;
    loop {
        while pending.len() < CONCURRENT_ADDRESSES {
            let Some(addr) = addresses.next() else { break };
            pending.spawn(inherit_egress(with_tcp_keepalive(keepalive, connect(addr))));
        }
        match pending.join_next().await {
            Some(Ok(Ok(stream))) => return Ok(stream),
            Some(Ok(Err(error))) => last = Some(error),
            Some(Err(error)) => last = Some(DialError::Connect { addr: "resolved addresses".into(), source: io::Error::other(error) }),
            None => return Err(last.unwrap_or_else(|| DialError::Connect {
                addr: "resolved addresses".into(),
                source: io::Error::new(io::ErrorKind::NotFound, "no address"),
            })),
        }
    }
}

/// Try a nonempty list grouped by family, with the preferred family first.
/// Unless configured to race all addresses, give both families the caller's
/// full dial budget and handle candidates within each family independently.
async fn dial_tcp_addresses<T, F, Fut>(
    addrs: &[SocketAddr],
    ip_version: IpVersion,
    connect: F,
) -> Result<T, DialError>
where
    T: Send + 'static,
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, DialError>> + Send + 'static,
{
    if let [addr] = addrs {
        return connect(*addr).await;
    }
    let concurrent = tcp_concurrent();
    let prefer_primary = matches!(ip_version, IpVersion::V4Prefer | IpVersion::V6Prefer);
    if concurrent && !prefer_primary {
        return race_tcp_candidates(addrs, &connect).await;
    }
    let dial_family = async |family: &[SocketAddr]| {
        if concurrent && family.len() > 1 {
            race_tcp_candidates(family, &connect).await
        } else {
            dial_tcp_in_order(family, &connect).await
        }
    };
    let first_family = addrs[0].is_ipv4();
    let Some(split) = addrs.iter().position(|addr| addr.is_ipv4() != first_family) else {
        return dial_family(addrs).await;
    };
    let (primary, secondary) = addrs.split_at(split);
    race_tcp_families(dial_family(primary), dial_family(secondary), prefer_primary).await
}

async fn dial_tcp_in_order<T, Fut>(
    addrs: &[SocketAddr],
    connect: &impl Fn(SocketAddr) -> Fut,
) -> Result<T, DialError>
where
    Fut: Future<Output = Result<T, DialError>>,
{
    let mut last = None;
    for &addr in addrs {
        match connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = Some(error),
        }
    }
    Err(last.expect("resolver returns at least one address"))
}

/// Each address family dials independently. When a family is preferred,
/// hold a successful secondary connection until the next 300 ms fallback tick
/// or until the primary fails, following Mihomo's `dualStackDialContext`.
async fn race_tcp_families<T, E>(
    primary: impl Future<Output = Result<T, E>>,
    secondary: impl Future<Output = Result<T, E>>,
    prefer_primary: bool,
) -> Result<T, E> {
    tokio::pin!(primary, secondary);
    let interval = Duration::from_millis(300);
    let mut fallback = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
    let mut standby = None;
    loop {
        tokio::select! {
            result = &mut primary => return match result {
                Ok(stream) => Ok(stream),
                Err(error) => match standby {
                    Some(stream) => Ok(stream),
                    None => secondary.await.or(Err(error)),
                },
            },
            result = &mut secondary, if standby.is_none() => match result {
                Ok(stream) if prefer_primary => standby = Some(stream),
                Ok(stream) => return Ok(stream),
                Err(_) => return primary.await,
            },
            _ = fallback.tick(), if prefer_primary => if let Some(stream) = standby.take() {
                return Ok(stream);
            },
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn is_global_unicast(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(ip) => !ip.is_broadcast() && !ip.is_link_local(),
            IpAddr::V6(ip) => !ip.is_unicast_link_local(),
        }
}

/// Resolve the server name once, applying the in-scope `ip-version`.
pub(crate) async fn resolve(server: &str, port: u16) -> Result<SocketAddr, DialError> {
    resolve_all(server, port)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| DialError::Resolve {
            host: server.to_string(),
            source: io::Error::new(io::ErrorKind::NotFound, "resolved to no address"),
        })
}

pub(crate) async fn connect_tcp(server: &str, port: u16) -> Result<TcpStream, DialError> {
    let options = current_dialer().unwrap_or_default();
    let connect = |addr: SocketAddr| {
        let options = options.clone();
        async move {
            connect_resolved(addr, &options).await
                .map_err(|source| DialError::Connect { addr: addr.to_string(), source })
        }
    };
    let addresses = resolve_all(server, port).await?;
    let stream = dial_tcp_addresses(&addresses, options.ip_version, connect).await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Connect with the BasicOption socket knobs. With no options set this is
/// tokio's own connect; otherwise the socket is created through `socket2`, the
/// options are applied and the non-blocking connect is awaited by tokio.
pub(crate) async fn connect_resolved(
    addr: SocketAddr,
    options: &DialerOptions,
) -> io::Result<TcpStream> {
    let addr = socket_dial_address(addr, options.ip_version)?;
    let options = tcp_options(options, addr.ip());
    connect_socket(addr, &options).await
}

fn tcp_options(options: &DialerOptions, address: IpAddr) -> DialerOptions {
    let options = merge_egress_defaults(options, address);
    // Linux skips SO_BINDTODEVICE and SO_MARK for non-unicast TCP targets.
    #[cfg(target_os = "linux")]
    if !is_global_unicast(address) {
        return DialerOptions { interface_name: None, routing_mark: 0, ..options };
    }
    options
}

async fn connect_socket(addr: SocketAddr, options: &DialerOptions) -> io::Result<TcpStream> {
    let stream = if options == &DialerOptions::default() {
        TcpStream::connect(addr).await?
    } else {
        dial_socket(addr, options, apply_tfo)?.connect(addr).await?
    };
    let keepalive = TCP_KEEPALIVE.try_with(|settings| *settings).ok().flatten();
    apply_tcp_keepalive(&stream, keepalive);
    Ok(stream)
}

/// DIRECT TCP dial that honours the process-wide physical-interface binding
/// (the TUN anti-loop path).
pub(crate) async fn connect_bound(addr: SocketAddr) -> io::Result<TcpStream> {
    connect_resolved(addr, &DialerOptions::default()).await
}

/// Dial a nonempty set of built-in DIRECT targets with the same socket
/// controls as a single bound connection.
pub(crate) async fn connect_bound_candidates(
    addrs: Vec<SocketAddr>,
    options: &DialerOptions,
) -> Result<TcpStream, DialError> {
    connect_direct_candidates(addrs, options, IpVersion::Dual).await
}

async fn connect_direct_candidates(
    mut addrs: Vec<SocketAddr>,
    options: &DialerOptions,
    ip_version: IpVersion,
) -> Result<TcpStream, DialError> {
    for addr in &mut addrs {
        let ip = addr.ip().to_canonical();
        if ip != addr.ip() {
            addr.set_ip(ip);
        }
    }
    order_addresses(&mut addrs, ip_version);
    addrs.dedup();
    let connect = |addr: SocketAddr| {
        let options = options.clone();
        async move {
            connect_resolved(addr, &options).await
                .map_err(|source| DialError::Connect { addr: addr.to_string(), source })
        }
    };
    dial_tcp_addresses(&addrs, ip_version, connect).await
}

/// Bind a UDP socket with the in-scope BasicOption knobs (interface-name and
/// routing-mark; tfo/mptcp are TCP-only).
pub(crate) async fn bind_udp(addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    let options = current_dialer().unwrap_or_default();
    let socket = udp_socket_std(addr, &options)?;
    tokio::net::UdpSocket::from_std(socket)
}

/// Bind a local UDP socket for a direct route. Mihomo chooses the interface
/// using the remote address and leaves loopback datagrams unbound to an interface.
pub(crate) async fn bind_direct_udp(
    destination: SocketAddr,
    proxy: Option<&Proxy>,
) -> io::Result<tokio::net::UdpSocket> {
    let default = DialerOptions::default();
    let options = proxy.map_or(&default, |proxy| &proxy.dialer);
    tokio::net::UdpSocket::from_std(peer_udp_socket(destination, options)?)
}

/// A datagram socket for a known peer. A loopback peer stays accessible even
/// when the profile or desktop TUN selects a physical uplink.
pub(crate) fn peer_udp_socket(destination: SocketAddr, options: &DialerOptions) -> io::Result<std::net::UdpSocket> {
    let bind = if destination.is_ipv4() {
        SocketAddr::from(([0; 4], 0))
    } else {
        SocketAddr::from(([0; 8], 0))
    };
    let mut options = merge_egress_defaults(options, destination.ip());
    if destination.ip().to_canonical().is_loopback() {
        options.interface_name = None;
    }
    let socket = udp_socket_with_options(bind, &options)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// The raw bound socket for QUIC endpoints, which need to own the socket.
pub(crate) fn udp_socket_std(addr: SocketAddr, options: &DialerOptions) -> io::Result<std::net::UdpSocket> {
    let socket = build_udp_socket(addr, options)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// A bound UDP socket that stays in blocking mode (mKCP's packet loop uses
/// `set_read_timeout` + blocking reads).
pub(crate) fn udp_socket_std_blocking(
    addr: SocketAddr,
    options: &DialerOptions,
) -> io::Result<std::net::UdpSocket> {
    let socket = build_udp_socket(addr, options)?;
    Ok(socket.into())
}

fn build_udp_socket(addr: SocketAddr, options: &DialerOptions) -> io::Result<socket2::Socket> {
    let options = merge_egress_defaults(options, addr.ip());
    udp_socket_with_options(addr, &options)
}

fn udp_socket_with_options(addr: SocketAddr, options: &DialerOptions) -> io::Result<socket2::Socket> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    enlarge_udp_buffers(&socket);
    apply_interface(&socket, addr, options.interface_name.as_deref())?;
    apply_routing_mark(&socket, options.routing_mark)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}

/// Kernel buffer requested for each outbound UDP socket on desktop hosts.
/// The default (~200-800 KiB) overflows during a burst while the reader task
/// is descheduled, which a tunnel then reports as UDP loss.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
const UDP_SOCKET_BUFFER: usize = 4 * 1024 * 1024;

/// Best effort: the system clamps the request to its maximum (and Linux
/// doubles it); a refusal keeps the default.
fn enlarge_udp_buffers(socket: &socket2::Socket) {
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        let _ = socket.set_recv_buffer_size(UDP_SOCKET_BUFFER);
        let _ = socket.set_send_buffer_size(UDP_SOCKET_BUFFER);
    }
    #[cfg(any(target_os = "ios", target_os = "android"))]
    let _ = socket;
}

/// A blocking TCP connection with the process-wide interface binding (provider
/// downloads and other synchronous kernel-originated requests).
pub(crate) fn tcp_stream_std_blocking(
    addr: SocketAddr,
    timeout: Duration,
) -> io::Result<std::net::TcpStream> {
    tcp_stream_std_blocking_with_options(addr, timeout, &DialerOptions::default())
}

/// Blocking TCP connection with explicit BasicOption knobs (OpenVPN's control
/// channel and other synchronous carriers).
pub(crate) fn tcp_stream_std_blocking_with_options(
    addr: SocketAddr,
    timeout: Duration,
    options: &DialerOptions,
) -> io::Result<std::net::TcpStream> {
    let options = tcp_options(options, addr.ip());
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    apply_interface(&socket, addr, options.interface_name.as_deref())?;
    apply_routing_mark(&socket, options.routing_mark)?;
    socket.connect_timeout(&addr.into(), timeout)?;
    Ok(socket.into())
}

/// Create a non-blocking TCP socket using the caller's effective options.
fn dial_socket(
    addr: SocketAddr,
    options: &DialerOptions,
    configure_tfo: impl FnOnce(&socket2::Socket, bool),
) -> io::Result<tokio::net::TcpSocket> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let protocol = mptcp_protocol(options.mptcp);
    let socket = match socket2::Socket::new(domain, socket2::Type::STREAM, Some(protocol)) {
        Ok(socket) => socket,
        Err(error) if options.mptcp => {
            // Go's net package falls back to TCP when the MPTCP protocol is
            // not available; keep the configuration usable the same way.
            tracing::warn!("mptcp: socket creation failed ({error}); falling back to TCP");
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?
        }
        Err(error) => return Err(error),
    };
    apply_interface(&socket, addr, options.interface_name.as_deref())?;
    apply_routing_mark(&socket, options.routing_mark)?;
    configure_tfo(&socket, options.tfo);
    socket.set_nonblocking(true)?;
    let std_stream: std::net::TcpStream = socket.into();
    Ok(tokio::net::TcpSocket::from_std_stream(std_stream))
}

fn mptcp_protocol(enabled: bool) -> socket2::Protocol {
    if !enabled {
        return socket2::Protocol::TCP;
    }
    #[cfg(target_os = "linux")]
    {
        // `IPPROTO_MPTCP`; the kernel falls back to TCP when the stack does
        // not implement it.
        socket2::Protocol::from(262)
    }
    #[cfg(not(target_os = "linux"))]
    {
        warn_once(
            "mptcp",
            "multipath TCP is not available on this platform; the connection uses TCP",
        );
        socket2::Protocol::TCP
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn apply_interface(
    socket: &socket2::Socket,
    _addr: SocketAddr,
    name: Option<&str>,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let Some(name) = name else {
        return Ok(());
    };
    let bytes = name.as_bytes();
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            bytes.as_ptr().cast(),
            bytes.len() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(crate) fn apply_interface(
    socket: &socket2::Socket,
    addr: SocketAddr,
    name: Option<&str>,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let Some(name) = name else {
        return Ok(());
    };
    let c_name = std::ffi::CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name has a NUL"))?;
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if index == 0 {
        return Err(io::Error::last_os_error());
    }
    // Darwin binds sockets with IP_BOUND_IF / IPV6_BOUND_IF rather than
    // SO_BINDTODEVICE.
    const IP_BOUND_IF: libc::c_int = 25;
    const IPV6_BOUND_IF: libc::c_int = 125;
    let (level, option) = if addr.is_ipv4() {
        (libc::IPPROTO_IP, IP_BOUND_IF)
    } else {
        (libc::IPPROTO_IPV6, IPV6_BOUND_IF)
    };
    let index = index as libc::c_int;
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            (&index as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn apply_interface(
    socket: &socket2::Socket,
    addr: SocketAddr,
    name: Option<&str>,
) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    let Some(name) = name else {
        return Ok(());
    };
    // Winsock `IP_UNICAST_IF` takes the interface index in network byte order
    // for IPv4 and host byte order for IPv6.
    const IPPROTO_IP: i32 = 0;
    const IPPROTO_IPV6: i32 = 41;
    const IP_UNICAST_IF: i32 = 31;
    const IPV6_UNICAST_IF: i32 = 31;

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(
            socket: usize,
            level: i32,
            option: i32,
            value: *const i8,
            length: i32,
        ) -> i32;
    }

    let index = windows_interface_index(name)?;
    let (level, option, value) = if addr.is_ipv4() {
        (IPPROTO_IP, IP_UNICAST_IF, index.to_be())
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index)
    };
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            level,
            option,
            (&value as *const u32).cast(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "windows")]
pub(crate) fn windows_interface_index(name: &str) -> io::Result<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex, if_nametoindex,
    };
    let c_name = std::ffi::CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name has a NUL"))?;
    let mut index = unsafe { if_nametoindex(c_name.as_ptr().cast()) };
    if index != 0 {
        return Ok(index);
    }
    // The app and Get-NetRoute use Unicode aliases such as "Wi-Fi".
    let alias: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut luid = Default::default();
    let result = unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) };
    if result != 0 {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!(
            "interface-name {name:?}: {}", io::Error::from_raw_os_error(result as i32)
        )));
    }
    let result = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    Ok(index)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios", target_os = "windows")))]
fn apply_interface(
    _socket: &socket2::Socket,
    _addr: SocketAddr,
    name: Option<&str>,
) -> io::Result<()> {
    match name {
        None => Ok(()),
        Some(name) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "interface-name '{name}' is not implemented on this platform (Linux SO_BINDTODEVICE, macOS IP_BOUND_IF and Windows IP_UNICAST_IF are the implemented bindings)"
            ),
        )),
    }
}

#[cfg(target_os = "linux")]
fn apply_routing_mark(socket: &socket2::Socket, mark: u32) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    if mark == 0 {
        return Ok(());
    }
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&mark as *const u32).cast(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn apply_routing_mark(_socket: &socket2::Socket, mark: u32) -> io::Result<()> {
    if mark != 0 {
        warn_once(
            "routing-mark",
            "routing mark on sockets is not supported on this platform (the pinned dialer also only logs this)",
        );
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn apply_tfo(socket: &socket2::Socket, enabled: bool) {
    use std::os::fd::AsRawFd;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const OPTION: (libc::c_int, &str) = (30, "TCP_FASTOPEN_CONNECT");
    #[cfg(target_os = "macos")]
    const OPTION: (libc::c_int, &str) = (0x105, "TCP_FASTOPEN");
    #[cfg(target_os = "macos")]
    static OPTION_UNAVAILABLE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    #[cfg(target_os = "macos")]
    if OPTION_UNAVAILABLE.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    static REJECTION_REPORTED: std::sync::Once = std::sync::Once::new();
    configure_tfo_option(enabled, OPTION.1, &REJECTION_REPORTED, || {
        let enabled: libc::c_int = 1;
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                OPTION.0,
                (&enabled as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            let error = io::Error::last_os_error();
            #[cfg(target_os = "macos")]
            if matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOPROTOOPT | libc::EOPNOTSUPP)) {
                OPTION_UNAVAILABLE.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            Err(error)
        }
    });
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos", test))]
fn configure_tfo_option(
    enabled: bool,
    option: &str,
    rejection_reported: &std::sync::Once,
    set_option: impl FnOnce() -> io::Result<()>,
) {
    if !enabled {
        return;
    }
    if let Err(error) = set_option() {
        // tfo-go falls back to a normal connect when the option is rejected.
        rejection_reported.call_once(|| tracing::warn!(
            option,
            reason = %error,
            "TCP Fast Open socket option rejected; using a regular TCP connection"
        ));
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn apply_tfo(_socket: &socket2::Socket, enabled: bool) {
    if enabled {
        // Never a silent success: a configuration that asks for TFO on a
        // platform this dialer cannot express it on is logged once and uses a
        // normal connect, the same fallback tfo-go uses.
        warn_once(
            "tfo",
            if cfg!(windows) {
                "Windows TCP Fast Open requires sending initial data with ConnectEx; this dialer uses a regular TCP connection"
            } else {
                "TCP Fast Open is unavailable in the dialer on this platform; using a regular TCP connection"
            },
        );
    }
}

/// Upstream logs an unsupported platform knob once; do the same instead of
/// rejecting a configuration the pinned engine accepts.
fn warn_once(key: &'static str, message: &str) {
    static WARNED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<&'static str>>> =
        std::sync::OnceLock::new();
    let warned = WARNED.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    let mut guard = warned
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.insert(key) {
        tracing::warn!("{message}");
    }
}

pub(crate) fn handshake(protocol: &'static str, source: io::Error) -> DialError {
    DialError::Handshake { protocol, source }
}

/// `base64(user:pass)` for HTTP Proxy-Authorization.
/// `base64` for the HTTP and WebSocket handshakes (public for the fixtures).
pub fn http_pub_base64(input: &[u8]) -> String {
    base64(input)
}

pub(crate) fn base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(triple >> 18) as usize & 63] as char);
        out.push(TABLE[(triple >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(triple >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[triple as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn explicit_interface_reaches_tcp_and_udp_sockets() {
        use std::os::fd::{AsRawFd, RawFd};
        fn bound_index(fd: RawFd, level: i32, option: i32) -> u32 {
            let mut index = 0u32;
            let mut len = std::mem::size_of_val(&index) as libc::socklen_t;
            let result = unsafe { libc::getsockopt(fd, level, option, (&mut index as *mut u32).cast(), &mut len) };
            assert_eq!(result, 0);
            index
        }
        let index = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
        assert_ne!(index, 0);
        for (bind, level, option) in [("127.0.0.1:0", libc::IPPROTO_IP, 25), ("[::1]:0", libc::IPPROTO_IPV6, 125)] {
            let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let options = DialerOptions { interface_name: Some("lo0".into()), ..Default::default() };
            let tcp = connect_bound_candidates(vec![addr], &options).await.unwrap();
            let udp = udp_socket_std(bind.parse().unwrap(), &options).unwrap();
            assert_eq!(bound_index(tcp.as_raw_fd(), level, option), index);
            assert_eq!(bound_index(udp.as_raw_fd(), level, option), index);
            let missing = DialerOptions { interface_name: Some("billow-missing".into()), ..Default::default() };
            assert!(connect_bound_candidates(vec![addr], &missing).await.is_err());
            assert!(udp_socket_std(bind.parse().unwrap(), &missing).is_err());
        }
    }


    #[tokio::test]
    async fn tfo_rejection_warns_once_and_the_socket_transfers_both_ways() {
        use std::fmt::Write as _;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tracing::span::{Attributes, Id, Record};
        use tracing::{Event, Level, Metadata, Subscriber};

        #[derive(Default)]
        struct Fields(String);
        impl tracing::field::Visit for Fields {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                write!(self.0, " {}={value:?}", field.name()).unwrap();
            }
        }

        struct Diagnostics(Arc<Mutex<Vec<(Level, String)>>>);
        impl Subscriber for Diagnostics {
            fn enabled(&self, metadata: &Metadata<'_>) -> bool {
                *metadata.level() <= Level::INFO
            }
            fn new_span(&self, _span: &Attributes<'_>) -> Id { Id::from_u64(1) }
            fn record(&self, _span: &Id, _values: &Record<'_>) {}
            fn record_follows_from(&self, _span: &Id, _follows: &Id) {}
            fn enter(&self, _span: &Id) {}
            fn exit(&self, _span: &Id) {}
            fn event(&self, event: &Event<'_>) {
                let mut fields = Fields::default();
                event.record(&mut fields);
                self.0.lock().unwrap().push((*event.metadata().level(), fields.0));
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let options = DialerOptions { tfo: true, ..DialerOptions::default() };
        let diagnostics = Arc::new(Mutex::new(Vec::new()));
        let rejection_reported = std::sync::Once::new();
        let socket = tracing::subscriber::with_default(Diagnostics(diagnostics.clone()), || {
            let make_socket = || dial_socket(addr, &options, |_socket, enabled| {
                configure_tfo_option(enabled, "TCP_FASTOPEN_CONNECT", &rejection_reported, || {
                    Err(io::Error::new(io::ErrorKind::PermissionDenied, "fixture rejected option"))
                });
            }).unwrap();
            let socket = make_socket();
            drop(make_socket());
            socket
        });
        {
            let events = diagnostics.lock().unwrap();
            assert_eq!(events.len(), 1);
            let (level, message) = &events[0];
            assert_eq!(*level, Level::WARN);
            assert!(message.contains("TCP_FASTOPEN_CONNECT"));
            assert!(message.contains("fixture rejected option"));
            assert!(message.contains("using a regular TCP connection"));
        }

        tokio::time::timeout(Duration::from_secs(3), async {
            let mut client = socket.connect(addr).await.unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut payload = [0u8; 4];
            client.write_all(b"ping").await.unwrap();
            peer.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"ping");
            peer.write_all(b"pong").await.unwrap();
            client.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"pong");
        }).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn direct_resolution_timeout_survives_an_enclosing_deadline() {
        let timeout = Duration::from_secs(1);
        let result = with_dial_timeout(timeout, async {
            with_dial_timeout(
                timeout * 2,
                with_direct_stage(DirectStage::Resolve, async {
                    with_direct_stage(DirectStage::Connect, std::future::pending::<()>()).await;
                }),
            ).await
        }).await;

        assert!(matches!(result, Err(DialError::DirectResolveTimeout(limit)) if limit == timeout));
    }

    #[tokio::test(start_paused = true)]
    async fn direct_connect_timeout_uses_the_budget_remaining_after_resolution() {
        let timeout = Duration::from_secs(1);
        let start = tokio::time::Instant::now();
        let result = with_dial_timeout(timeout, async {
            let address = with_direct_stage(DirectStage::Resolve, async {
                tokio::time::sleep(Duration::from_millis(750)).await;
                SocketAddr::from(([127, 0, 0, 1], 443))
            }).await;
            assert_eq!(address.port(), 443);
            with_direct_stage(DirectStage::Connect, std::future::pending::<()>()).await;
        }).await;

        assert!(matches!(result, Err(DialError::DirectConnectTimeout(limit)) if limit == timeout));
        assert_eq!(start.elapsed(), timeout);
    }

    #[tokio::test(start_paused = true)]
    async fn direct_stage_clears_after_success_or_a_nested_timeout() {
        let timeout = Duration::from_secs(3);
        let result = with_dial_timeout(timeout, async {
            with_direct_stage(DirectStage::Connect, async {}).await;
            let inner = with_dial_timeout(
                Duration::from_secs(1),
                with_direct_stage(DirectStage::Resolve, std::future::pending::<()>()),
            ).await;
            assert!(matches!(inner, Err(DialError::DirectResolveTimeout(_))));
            // A later proxy handshake has its own generic failure.
            std::future::pending::<()>().await;
        }).await;

        assert!(matches!(result, Err(DialError::Timeout(limit)) if limit == timeout));
    }

    #[tokio::test]
    async fn named_direct_does_not_resolve_past_a_hosts_family_mismatch() {
        let yaml = "hosts: {localhost: 127.0.0.1}";
        let config = crate::load_config(yaml, "test").unwrap().config;
        let hosts = Arc::new(crate::dns::HostsTable::build(&config.hosts, false).unwrap());
        let result = resolve_direct_addresses(
            "localhost", 80, IpVersion::V6Only, Some(&hosts), None, true,
        ).await;
        let error = result.expect_err("the configured IPv4 address rules out an IPv6 dial");
        assert!(error.to_string().contains("hosts addresses do not match ip-version ipv6"));
    }

    #[tokio::test(start_paused = true)]
    async fn named_direct_falls_back_while_the_preferred_family_is_pending() {
        let start = tokio::time::Instant::now();
        let chosen = race_tcp_families(
            std::future::pending::<Result<_, ()>>(),
            async {
                tokio::time::sleep(Duration::from_millis(25)).await;
                Ok("secondary")
            },
            true,
        )
        .await;
        assert_eq!(chosen, Ok("secondary"));
        assert_eq!(start.elapsed(), Duration::from_millis(300));
    }

    #[tokio::test(start_paused = true)]
    async fn named_direct_respects_preference_and_keeps_dual_mode_unbiased() {
        let start = tokio::time::Instant::now();
        let chosen = race_tcp_families(
            async {
                tokio::time::sleep(Duration::from_millis(90)).await;
                Ok::<_, ()>("preferred")
            },
            async { Ok("secondary") },
            true,
        )
        .await;
        assert_eq!(chosen, Ok("preferred"));
        assert_eq!(start.elapsed(), Duration::from_millis(90));

        let start = tokio::time::Instant::now();
        let chosen = race_tcp_families(
            std::future::pending::<Result<_, ()>>(),
            async { Ok("secondary") },
            false,
        )
        .await;
        assert_eq!(chosen, Ok("secondary"));
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn system_direct_respects_disabled_ipv6_even_if_ipv6_would_dial_faster() {
        let a: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let aaaa: SocketAddr = "[::1]:80".parse().unwrap();

        for (ipv6_enabled, expected) in [(false, a), (true, aaaa)] {
            // The fake native resolver only returns candidates for the family
            // it was asked for. The dial race does not filter candidates.
            let hint = required_system_family(IpVersion::Dual, ipv6_enabled);
            let candidates: Vec<_> = [aaaa, a].into_iter()
                .filter(|addr| hint.is_none_or(|family| family.matches(addr)))
                .collect();
            let selected = dial_tcp_addresses(&candidates, IpVersion::Dual, |addr| async move {
                if addr == a {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Ok(addr)
            }).await.unwrap();
            assert_eq!(selected, expected);
        }
    }

    #[test]
    fn system_direct_selects_native_hints_only_when_bound_to_one_family() {
        use system_lookup::Family::{V4, V6};
        assert_eq!(required_system_family(IpVersion::V4Only, true), Some(V4));
        assert_eq!(required_system_family(IpVersion::V6Only, true), Some(V6));
        for version in [IpVersion::Dual, IpVersion::V4Prefer, IpVersion::V6Prefer] {
            assert_eq!(required_system_family(version, false), Some(V4));
            assert_eq!(required_system_family(version, true), None);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn direct_candidates_try_the_other_family_within_the_caller_deadline() {
        let ipv4: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let ipv6: SocketAddr = "[::1]:80".parse().unwrap();
        let addrs = [ipv4, ipv6];
        let deadline = Duration::from_millis(100);
        let started = tokio::time::Instant::now();
        let selected = tokio::time::timeout(
            deadline,
            dial_tcp_addresses(&addrs, IpVersion::Dual, |addr| async move {
                if addr == ipv4 {
                    return std::future::pending().await;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
                Ok(addr)
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(selected, ipv6);
        assert_eq!(started.elapsed(), Duration::from_millis(25));

        let started = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            deadline,
            dial_tcp_addresses(&addrs, IpVersion::Dual, |_| {
                std::future::pending::<Result<(), DialError>>()
            }),
        )
        .await;
        assert!(result.is_err());
        assert_eq!(started.elapsed(), deadline);

        let blocked: SocketAddr = "127.0.0.2:80".parse().unwrap();
        let same_family = [blocked, ipv4];
        let defaults = Arc::new(EgressDefaults::default());
        let connect = |addr| async move {
            if addr == blocked {
                std::future::pending().await
            } else {
                Ok(addr)
            }
        };
        defaults.scope(async {
            assert!(tokio::time::timeout(
                deadline, dial_tcp_addresses(&same_family, IpVersion::Dual, connect),
            ).await.is_err());
            defaults.set_tcp_concurrent(true);
            assert_eq!(dial_tcp_addresses(&same_family, IpVersion::Dual, connect).await.unwrap(), ipv4);
        }).await;
    }

    #[tokio::test]
    async fn direct_candidates_exhaust_both_families_before_failing() {
        let addrs: Vec<SocketAddr> = ["127.0.0.2:80", "127.0.0.1:80", "[::1]:80"]
            .into_iter()
            .map(|addr| addr.parse().unwrap())
            .collect();
        let attempted = std::cell::RefCell::new(Vec::new());
        let result = dial_tcp_addresses(&addrs, IpVersion::Dual, |addr| {
            attempted.borrow_mut().push(addr);
            std::future::ready(Err::<(), _>(DialError::Connect {
                addr: addr.to_string(),
                source: io::ErrorKind::ConnectionRefused.into(),
            }))
        })
        .await;
        let attempted = attempted.into_inner();
        let ipv4: Vec<_> = attempted.iter().copied().filter(SocketAddr::is_ipv4).collect();
        let ipv6: Vec<_> = attempted.iter().copied().filter(SocketAddr::is_ipv6).collect();
        assert_eq!(ipv4, addrs[..2]);
        assert_eq!(ipv6, addrs[2..]);
        assert!(matches!(result, Err(DialError::Connect { addr, .. }) if addr == addrs[1].to_string()));
    }

    #[test]
    fn named_direct_classifies_addresses_for_linux_socket_controls() {
        for ip in ["0.0.0.0", "127.0.0.1", "::1", "::ffff:127.0.0.1", "255.255.255.255",
            "169.254.20.1", "fe80::1234", "224.0.0.1", "ff02::1", "::"]
        {
            assert!(!is_global_unicast(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "192.168.1.1", "2400:3200::1", "fd00::1"] {
            assert!(is_global_unicast(ip.parse().unwrap()), "{ip}");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn named_direct_linux_can_reach_loopback_with_interface_and_mark_options() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let options = DialerOptions {
            interface_name: Some("does_not_exist".to_string()),
            routing_mark: 32,
            ..Default::default()
        };
        let dialed = dial_named_direct_address(target, &options).await.unwrap();
        assert_eq!(dialed.server, target);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn tcp_keepalive_from_config_is_applied_only_to_its_dials() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let setting = |yaml| crate::load_config(yaml, "test").unwrap().config.tcp_keepalive;
        for (keepalive, expected) in [
            (setting("keep-alive-idle: 60\nkeep-alive-interval: 30\n"), Some((60, 30))),
            (setting("keep-alive-idle: 0\n"), Some((15, 15))),
            (setting("keep-alive-idle: 60\ndisable-keep-alive: true\n"), None),
            (None, None),
        ] {
            let (result, peer) = tokio::join!(
                with_tcp_keepalive(keepalive, connect_bound(address)),
                listener.accept(),
            );
            let stream = result.unwrap();
            let _peer = peer.unwrap();
            let socket = socket2::SockRef::from(&stream);
            assert_eq!(socket.keepalive().unwrap(), expected.is_some());
            if let Some((idle, interval)) = expected {
                assert_eq!(socket.tcp_keepalive_time().unwrap(), Duration::from_secs(idle));
                assert_eq!(socket.tcp_keepalive_interval().unwrap(), Duration::from_secs(interval));
            }
        }
    }

    #[test]
    fn base64_matches_rfc4648() {
        for (raw, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("user:pa ss", "dXNlcjpwYSBzcw=="),
        ] {
            assert_eq!(base64(raw.as_bytes()), encoded);
        }
    }

    #[test]
    fn socks_address_forms() {
        assert_eq!(
            SocksAddr::encode(&Target {
                host: "1.2.3.4".into(),
                port: 80
            }),
            vec![1, 1, 2, 3, 4, 0, 80]
        );
        assert_eq!(
            SocksAddr::encode(&Target {
                host: "a.example".into(),
                port: 443
            }),
            vec![3, 9, b'a', b'.', b'e', b'x', b'a', b'm', b'p', b'l', b'e', 1, 187]
        );
        let v6 = SocksAddr::encode(&Target {
            host: "::1".into(),
            port: 1,
        });
        assert_eq!(v6[0], 4);
        assert_eq!(v6.len(), 19);
    }

    static DEFAULT_INTERFACE_TEST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn default_interface_can_be_installed_and_cleared() {
        let _guard = DEFAULT_INTERFACE_TEST.lock().await;
        let interface = "billow-missing";
        set_default_interface(Some(interface.to_string()));
        assert_eq!(default_interface().as_deref(), Some(interface));
        let remote = "192.0.2.1".parse().unwrap();
        let merged = merge_egress_defaults(&DialerOptions::default(), remote);
        for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert!(merge_egress_defaults(&DialerOptions::default(), ip.parse().unwrap()).interface_name.is_none());
        }
        assert_eq!(merged.interface_name.as_deref(), Some(interface));
        let config = crate::config::load_config("interface-name: profile\nrouting-mark: 75\n", "egress").unwrap();
        let defaults = EgressDefaults::new(&config.config);
        defaults.in_thread(|| {
            let merged = merge_egress_defaults(&DialerOptions::default(), remote);
            assert_eq!(merged.interface_name.as_deref(), Some("profile"));
            assert_eq!(merged.routing_mark, 75);
            let node = DialerOptions { interface_name: Some("node".into()), routing_mark: 23, ..Default::default() };
            assert_eq!(merge_egress_defaults(&node, remote), node);
            assert!(defaults.set_interface(String::new()));
            assert_eq!(merge_egress_defaults(&DialerOptions::default(), remote).interface_name.as_deref(), Some(interface));
        });
        // A per-proxy value wins over the process default.
        let configured = DialerOptions {
            interface_name: Some("en0".to_string()),
            ..DialerOptions::default()
        };
        assert_eq!(
            merge_egress_defaults(&configured, remote).interface_name.as_deref(),
            Some("en0")
        );
        // For a named direct link-local dial, the caller clears the
        // interface before entering this socket constructor.
        let link_local = "169.254.10.1:80".parse().unwrap();
        let options = DialerOptions { ip_version: IpVersion::V4Only, ..Default::default() };
        let socket = dial_socket(link_local, &options, apply_tfo);
        set_default_interface(None);
        assert!(socket.is_ok(), "{socket:?}");
        assert!(default_interface().is_none());
    }

    /// Local services remain reachable when the TUN selects a physical interface.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn direct_loopback_dial_bypasses_the_process_interface() {
        let _guard = DEFAULT_INTERFACE_TEST.lock().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        set_default_interface(Some("en0".to_string()));
        let dialed = connect_bound(addr).await;
        set_default_interface(None);
        assert!(dialed.is_ok(), "{dialed:?}");
        listener.accept().await.unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn blocking_socket_helpers_use_the_process_interface() {
        let _guard = DEFAULT_INTERFACE_TEST.blocking_lock();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        set_default_interface(Some("lo0".to_string()));
        let socket = udp_socket_std_blocking(
            "0.0.0.0:0".parse().unwrap(),
            &DialerOptions::default(),
        );
        let stream = tcp_stream_std_blocking(addr, Duration::from_secs(2));
        set_default_interface(None);
        let socket = socket.expect("blocking UDP bind with the interface");
        use std::os::fd::AsRawFd;
        let flags = unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(flags & libc::O_NONBLOCK, 0, "mKCP needs blocking reads");
        let _stream = stream.expect("blocking TCP connect with the interface");
        let _peer = listener.accept().unwrap();
    }
}
