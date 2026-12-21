//! Shared UDP socket multiplexer, STUN endpoint discovery, and authenticated
//! Disco LAN/P2P direct paths with automatic fallback to DERP.
//!
//! Security invariants:
//! - A map or CallMeMaybe endpoint is only a candidate; never send or accept
//!   WireGuard transport packets on an endpoint until an authenticated Disco
//!   Pong with a matching 12-byte TxID proves reachability from that exact peer.
//! - When `dialer-proxy` is configured (`UdpMux` is absent), no direct UDP
//!   sockets or STUN probes are created so traffic stays strictly inside the
//!   configured proxy chain.
use super::{
    box_open, box_seal,
    control::{public, Key},
    network::Network,
    stun,
};
use crate::{
    outbound::{self, ipstack::IpPrefix, wireguard::RelayTx},
    proxies::DialerOptions,
};
use futures_util::FutureExt;
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex as StdMutex, RwLock,
    },
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot, Notify},
};
use tokio_util::task::AbortOnDropHandle;

pub(super) const DISCO_MAGIC: &[u8] = "TS💬".as_bytes();
const DISCO_MSG_PING: u8 = 0x01;
const DISCO_MSG_PONG: u8 = 0x02;
const DISCO_MSG_CALL_ME_MAYBE: u8 = 0x03;

const DIRECT_STALE_AFTER: Duration = Duration::from_secs(15);
const DIRECT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(3);
const DIRECT_PROBE_TIMEOUT: Duration = Duration::from_millis(350);
const STUN_PROBE_TIMEOUT: Duration = Duration::from_millis(1200);
const MAX_LOCAL_ENDPOINTS: usize = 16;
const MAX_CANDIDATES_PER_PEER: usize = 8;

type Routes = Arc<RwLock<Network>>;
pub(super) type DerpPongWaiters = Arc<StdMutex<HashMap<[u8; 12], (Key, oneshot::Sender<Instant>)>>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DirectPathKind {
    Idle,
    Derp,
    Lan,
    P2p,
}

impl DirectPathKind {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Derp => "derp",
            Self::Lan => "lan",
            Self::P2p => "p2p",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct PeerPathSnapshot {
    pub path: Option<DirectPathKind>,
    pub active_endpoint: Option<SocketAddr>,
    pub rtt_ms: Option<u64>,
}

fn is_tailscale_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            u32::from(v4) >> 22 == u32::from(Ipv4Addr::new(100, 64, 0, 0)) >> 22
        }
        IpAddr::V6(v6) => v6.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

fn is_on_link_lan(addr: SocketAddr, lan: &[IpPrefix]) -> bool {
    let ip = addr.ip();
    let private = match ip {
        IpAddr::V4(v) => v.is_private(),
        IpAddr::V6(v) => v.is_unique_local() && !is_tailscale_ip(ip),
    };
    private
        && !lan.iter().any(|p| p.addr == ip)
        && lan.iter().any(|prefix| {
            if !prefix.contains(ip) {
                return false;
            }
            if let IpAddr::V4(v4) = ip {
                if prefix.bits < 31 {
                    let host = u32::MAX >> prefix.bits;
                    let suffix = u32::from(v4) & host;
                    return suffix != 0 && suffix != host;
                }
            }
            true
        })
}

/// Classify a peer's candidate UDP endpoint into `Lan`, `P2p`, or `None` (rejected).
pub(super) fn classify_endpoint(
    addr: SocketAddr,
    lan: &[IpPrefix],
    local_test: bool,
) -> Option<DirectPathKind> {
    if addr.port() == 0 {
        return None;
    }
    let ip = addr.ip();
    if ip.is_unspecified() || ip.is_multicast() || is_tailscale_ip(ip) {
        return None;
    }
    if ip.is_loopback() {
        return local_test.then_some(DirectPathKind::P2p);
    }
    if lan.iter().any(|p| p.addr == ip) {
        return None;
    }
    if is_on_link_lan(addr, lan) {
        return Some(DirectPathKind::Lan);
    }
    // Reject subnet network/broadcast addresses on local LAN prefixes.
    if let IpAddr::V4(v4) = ip {
        if v4.is_broadcast() || v4.is_link_local() {
            return None;
        }
        if lan.iter().any(|prefix| {
            if !prefix.contains(ip) || prefix.bits >= 31 {
                return false;
            }
            let host = u32::MAX >> prefix.bits;
            let suffix = u32::from(v4) & host;
            suffix == 0 || suffix == host
        }) {
            return None;
        }
    } else if let IpAddr::V6(v6) = ip {
        if v6.is_unicast_link_local() {
            return None;
        }
    }
    Some(DirectPathKind::P2p)
}

pub(super) fn seal_disco(private: &Key, sender_pub: &Key, remote_pub: &Key, msg: &[u8]) -> Vec<u8> {
    [
        DISCO_MAGIC,
        sender_pub.as_slice(),
        &box_seal(private, remote_pub, msg),
    ]
    .concat()
}

pub(super) fn open_disco(private: &Key, expected_remote: &Key, packet: &[u8]) -> Option<Vec<u8>> {
    let sealed = packet
        .strip_prefix(DISCO_MAGIC)?
        .strip_prefix(expected_remote.as_slice())?;
    box_open(private, expected_remote, sealed)
}

pub(super) fn encode_ping(txid: &[u8; 12], node_public: &Key) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 12 + 32);
    out.push(DISCO_MSG_PING);
    out.push(0);
    out.extend_from_slice(txid);
    out.extend_from_slice(node_public);
    out
}

pub(super) fn encode_pong(txid: &[u8; 12], src: Option<SocketAddr>) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.push(DISCO_MSG_PONG);
    out.push(0);
    out.extend_from_slice(txid);
    match src {
        Some(addr) => {
            let ip = match addr.ip() {
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                IpAddr::V6(v6) => v6,
            };
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        None => {
            out.extend_from_slice(&[0u8; 18]);
        }
    }
    out
}

pub(super) fn encode_call_me_maybe(endpoints: &[SocketAddr]) -> Vec<u8> {
    let count = endpoints.len().min(MAX_LOCAL_ENDPOINTS);
    let mut out = Vec::with_capacity(2 + count * 18);
    out.push(DISCO_MSG_CALL_ME_MAYBE);
    out.push(0);
    for &addr in endpoints.iter().take(count) {
        let ip = match addr.ip() {
            IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            IpAddr::V6(v6) => v6,
        };
        out.extend_from_slice(&ip.octets());
        out.extend_from_slice(&addr.port().to_be_bytes());
    }
    out
}

pub(super) fn parse_call_me_maybe(msg: &[u8]) -> Option<Vec<SocketAddr>> {
    if msg.len() < 2 || msg[0] != DISCO_MSG_CALL_ME_MAYBE || msg[1] != 0 {
        return None;
    }
    let body = &msg[2..];
    if body.len() % 18 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity((body.len() / 18).min(MAX_LOCAL_ENDPOINTS));
    for chunk in body.chunks_exact(18).take(MAX_LOCAL_ENDPOINTS) {
        let raw_ip: [u8; 16] = chunk[..16].try_into().ok()?;
        let port = u16::from_be_bytes([chunk[16], chunk[17]]);
        if port == 0 {
            continue;
        }
        let v6 = Ipv6Addr::from(raw_ip);
        let ip = match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        };
        out.push(SocketAddr::new(ip, port));
    }
    Some(out)
}

#[derive(Clone)]
struct ActiveDirectPath {
    socket: Arc<UdpSocket>,
    addr: SocketAddr,
    kind: DirectPathKind,
    rtt_ms: u64,
    last_pong: Instant,
}

fn should_replace_direct_path(
    current: Option<(SocketAddr, DirectPathKind, u64, Instant)>,
    candidate_addr: SocketAddr,
    candidate_kind: DirectPathKind,
    candidate_rtt_ms: u64,
    now: Instant,
) -> bool {
    let Some((cur_addr, cur_kind, cur_rtt_ms, cur_last_pong)) = current else {
        return true;
    };
    if now.saturating_duration_since(cur_last_pong) > DIRECT_STALE_AFTER {
        return true;
    }
    if cur_addr == candidate_addr {
        return true;
    }
    match (cur_kind, candidate_kind) {
        // Never downgrade a fresh LAN path to a P2P (e.g. hairpinned public) endpoint.
        (DirectPathKind::Lan, DirectPathKind::P2p) => false,
        // Always upgrade from P2P to a verified LAN endpoint.
        (DirectPathKind::P2p, DirectPathKind::Lan) => true,
        // For same-tier endpoints, switch only when strictly lower RTT to avoid flapping.
        _ => candidate_rtt_ms < cur_rtt_ms,
    }
}

struct PendingPing {
    addr: SocketAddr,
    sent_at: Instant,
    reply: Option<oneshot::Sender<Duration>>,
}

struct PeerDirectControl {
    peer_key: Key,
    peer_disco: Key,
    inbound: mpsc::Sender<Vec<u8>>,
    active: RwLock<Option<ActiveDirectPath>>,
    pending_pings: StdMutex<HashMap<[u8; 12], PendingPing>>,
    cmm_endpoints: StdMutex<Vec<SocketAddr>>,
    started: Instant,
    last_traffic_ms: AtomicU64,
    traffic_notify: Notify,
    probe_notify: Notify,
}

impl PeerDirectControl {
    fn touch_traffic(&self) {
        let elapsed_ms = self.started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        self.last_traffic_ms.store(elapsed_ms, Ordering::Relaxed);
    }

    fn idle_duration(&self) -> Duration {
        let last = Duration::from_millis(self.last_traffic_ms.load(Ordering::Relaxed));
        self.started.elapsed().saturating_sub(last)
    }

    fn snapshot(&self) -> PeerPathSnapshot {
        let guard = self.active.read().unwrap();
        match guard.as_ref() {
            Some(path) if path.last_pong.elapsed() <= DIRECT_STALE_AFTER => PeerPathSnapshot {
                path: Some(path.kind),
                active_endpoint: Some(path.addr),
                rtt_ms: Some(path.rtt_ms),
            },
            _ => PeerPathSnapshot {
                path: Some(DirectPathKind::Derp),
                active_endpoint: None,
                rtt_ms: None,
            },
        }
    }

    fn clear_active(&self, wg_routes: &RwLock<HashMap<SocketAddr, (Key, mpsc::Sender<Vec<u8>>)>>) {
        let old = self.active.write().unwrap().take();
        if let Some(old) = old {
            let mut routes = wg_routes.write().unwrap();
            if routes
                .get(&old.addr)
                .is_some_and(|(k, _)| *k == self.peer_key)
            {
                routes.remove(&old.addr);
            }
        }
    }
}

/// Shared session-scoped UDP socket multiplexer for STUN, Disco, and direct WireGuard.
pub(super) struct UdpMux {
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
    disco_private: Key,
    disco_public: Key,
    node_public: Key,
    lan: Vec<IpPrefix>,
    local_test: bool,
    routes: Routes,
    local_endpoints: RwLock<Vec<SocketAddr>>,
    stun_waiters: StdMutex<HashMap<[u8; 12], oneshot::Sender<SocketAddr>>>,
    peers: RwLock<HashMap<Key, Arc<PeerDirectControl>>>,
    peers_by_disco: RwLock<HashMap<Key, Arc<PeerDirectControl>>>,
    wg_routes: RwLock<HashMap<SocketAddr, (Key, mpsc::Sender<Vec<u8>>)>>,
    _tasks: RwLock<Vec<AbortOnDropHandle<()>>>,
}

impl UdpMux {
    pub(super) fn new(
        disco_private: Key,
        node_public: Key,
        routes: Routes,
        lan: Vec<IpPrefix>,
        local_test: bool,
        options: &DialerOptions,
    ) -> Option<Arc<Self>> {
        let v4_hint = if local_test {
            SocketAddr::from((Ipv4Addr::LOCALHOST, 1))
        } else {
            SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 1))
        };
        let v4 = outbound::peer_udp_socket(v4_hint, options)
            .ok()
            .and_then(|s| UdpSocket::from_std(s).ok())
            .map(Arc::new);
        let v6_hint = if local_test {
            SocketAddr::from((Ipv6Addr::LOCALHOST, 1))
        } else {
            SocketAddr::from((Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111), 1))
        };
        let v6 = outbound::peer_udp_socket(v6_hint, options)
            .ok()
            .and_then(|s| UdpSocket::from_std(s).ok())
            .map(Arc::new);
        if v4.is_none() && v6.is_none() {
            return None;
        }
        let initial_endpoints = gather_local_endpoints(v4.as_deref(), v6.as_deref(), &lan, local_test);
        let mux = Arc::new(Self {
            v4: v4.clone(),
            v6: v6.clone(),
            disco_private,
            disco_public: public(disco_private),
            node_public,
            lan,
            local_test,
            routes,
            local_endpoints: RwLock::new(initial_endpoints),
            stun_waiters: StdMutex::default(),
            peers: RwLock::default(),
            peers_by_disco: RwLock::default(),
            wg_routes: RwLock::default(),
            _tasks: RwLock::default(),
        });
        let mut tasks = Vec::new();
        if let Some(sock) = v4 {
            let m = mux.clone();
            tasks.push(AbortOnDropHandle::new(tokio::spawn(outbound::inherit_egress(
                async move { m.run_reader(sock).await },
            ))));
        }
        if let Some(sock) = v6 {
            let m = mux.clone();
            tasks.push(AbortOnDropHandle::new(tokio::spawn(outbound::inherit_egress(
                async move { m.run_reader(sock).await },
            ))));
        }
        *mux._tasks.write().unwrap() = tasks;
        Some(mux)
    }

    pub(super) fn local_endpoints(&self) -> Vec<SocketAddr> {
        self.local_endpoints.read().unwrap().clone()
    }

    pub(super) fn notify_all_peers(&self) {
        for peer in self.peers.read().unwrap().values() {
            peer.probe_notify.notify_one();
        }
    }

    fn socket_for(&self, addr: SocketAddr) -> Option<Arc<UdpSocket>> {
        if addr.is_ipv4() {
            self.v4.clone()
        } else {
            self.v6.clone()
        }
    }

    /// Run bounded STUN binding probes against up to 3 DERP/STUN servers over
    /// the shared UDP socket, merge valid mapped endpoints, and return the
    /// deduplicated endpoint list to report to control.
    pub(super) async fn discover_stun(&self, preferred_region: Option<u64>) -> Vec<SocketAddr> {
        let stun_nodes = self.routes.read().unwrap().stun_nodes(preferred_region);
        let mut discovered = Vec::new();
        let mut probed = 0usize;
        for (_, host, ipv4, ipv6, port) in stun_nodes {
            if probed >= 3 {
                break;
            }
            let mut targets = Vec::new();
            if let Some(ip) = ipv4 {
                targets.push(SocketAddr::new(IpAddr::V4(ip), port));
            }
            if let Some(ip) = ipv6 {
                targets.push(SocketAddr::new(IpAddr::V6(ip), port));
            }
            if targets.is_empty() {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    targets.push(SocketAddr::new(ip, port));
                } else if let Ok(Ok(addrs)) = tokio::time::timeout(
                    Duration::from_millis(800),
                    super::BOOTSTRAP.scope((), outbound::resolve_all(&host, port)),
                )
                .await
                {
                    targets.extend(addrs.into_iter().take(2));
                }
            }
            if targets.is_empty() {
                continue;
            }
            probed += 1;
            for target in targets {
                if let Some(mapped) = self.probe_stun_server(target).await {
                    if !discovered.contains(&mapped) {
                        discovered.push(mapped);
                    }
                }
            }
            if !discovered.is_empty() {
                break;
            }
        }
        let mut merged = self.local_endpoints.write().unwrap();
        let base = gather_local_endpoints(
            self.v4.as_deref(),
            self.v6.as_deref(),
            &self.lan,
            self.local_test,
        );
        let mut next = Vec::with_capacity(MAX_LOCAL_ENDPOINTS);
        for addr in discovered.into_iter().chain(base) {
            if next.len() >= MAX_LOCAL_ENDPOINTS {
                break;
            }
            if !next.contains(&addr) {
                next.push(addr);
            }
        }
        *merged = next.clone();
        next
    }

    async fn probe_stun_server(&self, server: SocketAddr) -> Option<SocketAddr> {
        if server.ip().is_loopback() && !self.local_test {
            return None;
        }
        let socket = self.socket_for(server)?;
        let txid: [u8; 12] = rand::random();
        let req = stun::build_binding_request(&txid);
        let (tx, rx) = oneshot::channel();
        self.stun_waiters.lock().unwrap().insert(txid, tx);
        if socket.send_to(&req, server).await.is_err() {
            self.stun_waiters.lock().unwrap().remove(&txid);
            return None;
        }
        let result = tokio::time::timeout(STUN_PROBE_TIMEOUT, rx).await;
        self.stun_waiters.lock().unwrap().remove(&txid);
        let mapped = result.ok()?.ok()?;
        if mapped.port() == 0
            || mapped.ip().is_unspecified()
            || mapped.ip().is_multicast()
            || is_tailscale_ip(mapped.ip())
            || (mapped.ip().is_loopback() && !self.local_test)
        {
            return None;
        }
        Some(mapped)
    }

    async fn run_reader(self: Arc<Self>, socket: Arc<UdpSocket>) {
        let mut buf = [0u8; 2048];
        loop {
            let (n, from) = match socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => break,
            };
            let packet = &buf[..n];
            if stun::is_stun_packet(packet) {
                if let Some(txid) = stun::txid(packet) {
                    let waiter = self.stun_waiters.lock().unwrap().remove(&txid);
                    if let Some(waiter) = waiter {
                        if let Some(mapped) = stun::parse_binding_response(packet, &txid) {
                            let _ = waiter.send(mapped);
                        }
                    }
                }
                continue;
            }
            if packet.starts_with(DISCO_MAGIC) && packet.len() >= DISCO_MAGIC.len() + 32 + 40 {
                self.handle_udp_disco(&socket, from, packet);
                continue;
            }
            if matches!(packet.get(0..4), Some([4, 0, 0, 0])) {
                let target = self
                    .wg_routes
                    .read()
                    .unwrap()
                    .get(&from)
                    .map(|(k, tx)| (*k, tx.clone()));
                if let Some((peer_key, tx)) = target {
                    if let Some(peer) = self.peers.read().unwrap().get(&peer_key) {
                        peer.touch_traffic();
                    }
                    let _ = tx.try_send(packet.to_vec());
                }
            }
        }
    }

    fn handle_udp_disco(&self, socket: &Arc<UdpSocket>, from: SocketAddr, packet: &[u8]) {
        let sender_disco: Key = match packet[DISCO_MAGIC.len()..DISCO_MAGIC.len() + 32].try_into() {
            Ok(k) => k,
            Err(_) => return,
        };
        let peer = self
            .peers_by_disco
            .read()
            .unwrap()
            .get(&sender_disco)
            .cloned();
        let Some(peer) = peer else { return };
        let Some(msg) = open_disco(&self.disco_private, &peer.peer_disco, packet) else {
            return;
        };
        if msg.len() >= 46 && msg[0] == DISCO_MSG_PING && msg[1] == 0 && msg[14..46] == peer.peer_key
        {
            let txid: [u8; 12] = msg[2..14].try_into().unwrap();
            let reply = seal_disco(
                &self.disco_private,
                &self.disco_public,
                &peer.peer_disco,
                &encode_pong(&txid, Some(from)),
            );
            let _ = socket.try_send_to(&reply, from);
            if classify_endpoint(from, &self.lan, self.local_test).is_some() {
                let mut cmm = peer.cmm_endpoints.lock().unwrap();
                let added = !cmm.contains(&from);
                if added {
                    if cmm.len() >= MAX_CANDIDATES_PER_PEER {
                        cmm.remove(0);
                    }
                    cmm.push(from);
                }
                drop(cmm);
                if added || peer.active.read().unwrap().is_none() {
                    peer.probe_notify.notify_one();
                }
            }
        } else if msg.len() >= 32 && msg[0] == DISCO_MSG_PONG && msg[1] == 0 {
            let txid: [u8; 12] = msg[2..14].try_into().unwrap();
            let pending = peer.pending_pings.lock().unwrap().remove(&txid);
            let Some(pending) = pending else { return };
            // Verify the Pong came from the exact candidate endpoint we pinged.
            if pending.addr != from {
                return;
            }
            let Some(kind) = classify_endpoint(from, &self.lan, self.local_test) else {
                return;
            };
            let peer_allowed = self.routes.read().unwrap().peer_by_key(&peer.peer_key).is_some_and(
                |p| p.is_online() && p.disco == Some(peer.peer_disco),
            );
            if !peer_allowed {
                return;
            }
            let now = Instant::now();
            let rtt = now.saturating_duration_since(pending.sent_at);
            let rtt_ms = rtt.as_millis().max(1) as u64;
            let endpoint_changed = {
                let mut active = peer.active.write().unwrap();
                let current = active
                    .as_ref()
                    .map(|a| (a.addr, a.kind, a.rtt_ms, a.last_pong));
                if should_replace_direct_path(current, from, kind, rtt_ms, now) {
                    let previous_addr = active.as_ref().map(|a| a.addr);
                    *active = Some(ActiveDirectPath {
                        socket: socket.clone(),
                        addr: from,
                        kind,
                        rtt_ms,
                        last_pong: now,
                    });
                    let mut wg_routes = self.wg_routes.write().unwrap();
                    if let Some(prev) = previous_addr.filter(|prev| *prev != from) {
                        if wg_routes
                            .get(&prev)
                            .is_some_and(|(k, _)| *k == peer.peer_key)
                        {
                            wg_routes.remove(&prev);
                        }
                    }
                    wg_routes.insert(from, (peer.peer_key, peer.inbound.clone()));
                    previous_addr != Some(from)
                } else {
                    false
                }
            };
            if let Some(reply) = pending.reply {
                let _ = reply.send(rtt);
            }
            if endpoint_changed {
                peer.probe_notify.notify_one();
            }
        }
    }

    pub(super) fn handle_call_me_maybe(&self, sender_node_key: Key, endpoints: Vec<SocketAddr>) {
        let Some(peer) = self.peers.read().unwrap().get(&sender_node_key).cloned() else {
            return;
        };
        let valid: Vec<SocketAddr> = endpoints
            .into_iter()
            .filter(|&addr| classify_endpoint(addr, &self.lan, self.local_test).is_some())
            .take(MAX_CANDIDATES_PER_PEER)
            .collect();
        if valid.is_empty() {
            return;
        }
        *peer.cmm_endpoints.lock().unwrap() = valid;
        peer.probe_notify.notify_one();
    }

    pub(super) fn peer_snapshot(&self, peer_key: &Key) -> Option<PeerPathSnapshot> {
        self.peers
            .read()
            .unwrap()
            .get(peer_key)
            .map(|p| p.snapshot())
    }

    pub(super) async fn ping_active_peer(
        &self,
        peer_key: &Key,
        timeout: Duration,
    ) -> Option<(DirectPathKind, SocketAddr, Duration)> {
        let peer = self.peers.read().unwrap().get(peer_key).cloned()?;
        peer.touch_traffic();
        let active = peer.active.read().unwrap().clone()?;
        if active.last_pong.elapsed() > DIRECT_STALE_AFTER {
            peer.clear_active(&self.wg_routes);
            return None;
        }
        let txid: [u8; 12] = rand::random();
        let (tx, rx) = oneshot::channel();
        peer.pending_pings.lock().unwrap().insert(
            txid,
            PendingPing {
                addr: active.addr,
                sent_at: Instant::now(),
                reply: Some(tx),
            },
        );
        let packet = seal_disco(
            &self.disco_private,
            &self.disco_public,
            &peer.peer_disco,
            &encode_ping(&txid, &self.node_public),
        );
        if active.socket.send_to(&packet, active.addr).await.is_err() {
            peer.pending_pings.lock().unwrap().remove(&txid);
            peer.clear_active(&self.wg_routes);
            return None;
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(rtt)) => Some((active.kind, active.addr, rtt)),
            _ => {
                peer.pending_pings.lock().unwrap().remove(&txid);
                None
            }
        }
    }
}

fn gather_local_endpoints(
    v4: Option<&UdpSocket>,
    v6: Option<&UdpSocket>,
    lan: &[IpPrefix],
    local_test: bool,
) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let v4_port = v4.and_then(|s| s.local_addr().ok()).map(|a| a.port());
    let v6_port = v6.and_then(|s| s.local_addr().ok()).map(|a| a.port());
    if local_test {
        if let Some(port) = v4_port {
            out.push(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        }
    }
    for prefix in lan {
        if out.len() >= MAX_LOCAL_ENDPOINTS {
            break;
        }
        if is_tailscale_ip(prefix.addr) || prefix.addr.is_loopback() {
            continue;
        }
        let port = match prefix.addr {
            IpAddr::V4(_) => v4_port,
            IpAddr::V6(_) => v6_port,
        };
        if let Some(port) = port {
            let addr = SocketAddr::new(prefix.addr, port);
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}

/// Handle a DERP-relayed Disco packet (`TS💬...`). Works even when `UdpMux` is
/// absent (e.g. `dialer-proxy` mode) for DERP Disco Ping/Pong reachability.
pub(super) fn handle_derp_disco(
    disco_private: &Key,
    disco_public: &Key,
    routes: &Routes,
    udp_mux: Option<&Arc<UdpMux>>,
    derp_pong_waiters: &DerpPongWaiters,
    sender_node_key: Key,
    packet: &[u8],
    derp_tx: &RelayTx,
) {
    if !packet.starts_with(DISCO_MAGIC) || packet.len() < DISCO_MAGIC.len() + 32 + 40 {
        return;
    }
    let sender_disco: Key = match packet[DISCO_MAGIC.len()..DISCO_MAGIC.len() + 32].try_into() {
        Ok(k) => k,
        Err(_) => return,
    };
    let expected = routes
        .read()
        .unwrap()
        .peer_by_key(&sender_node_key)
        .and_then(|p| p.disco);
    if expected != Some(sender_disco) {
        return;
    }
    let Some(msg) = open_disco(disco_private, &sender_disco, packet) else {
        return;
    };
    if msg.len() < 2 || msg[1] != 0 {
        return;
    }
    match msg[0] {
        DISCO_MSG_CALL_ME_MAYBE => {
            if let Some(mux) = udp_mux {
                if let Some(endpoints) = parse_call_me_maybe(&msg) {
                    mux.handle_call_me_maybe(sender_node_key, endpoints);
                }
            }
        }
        DISCO_MSG_PING if msg.len() >= 46 && msg[14..46] == sender_node_key => {
            let txid: [u8; 12] = msg[2..14].try_into().unwrap();
            let reply = seal_disco(
                disco_private,
                disco_public,
                &sender_disco,
                &encode_pong(&txid, None),
            );
            let _ = derp_tx.try_send((sender_node_key, reply));
        }
        DISCO_MSG_PONG if msg.len() >= 14 => {
            let txid: [u8; 12] = msg[2..14].try_into().unwrap();
            let mut waiters = derp_pong_waiters.lock().unwrap();
            if let Some((expected_peer, _)) = waiters.get(&txid) {
                if *expected_peer == sender_node_key {
                    if let Some((_, tx)) = waiters.remove(&txid) {
                        let _ = tx.send(Instant::now());
                    }
                }
            }
        }
        _ => {}
    }
}

pub(super) async fn ping_peer_derp(
    disco_private: Key,
    node_public: Key,
    peer_key: Key,
    peer_disco: Key,
    derp_tx: &RelayTx,
    waiters: &DerpPongWaiters,
    timeout: Duration,
) -> Option<Duration> {
    let local = x25519_dalek::StaticSecret::from(disco_private);
    if !local.diffie_hellman(&peer_disco.into()).was_contributory() {
        return None;
    }
    let disco_public = public(disco_private);
    let txid: [u8; 12] = rand::random();
    let (tx, rx) = oneshot::channel();
    let started = Instant::now();
    waiters.lock().unwrap().insert(txid, (peer_key, tx));
    let packet = seal_disco(
        &disco_private,
        &disco_public,
        &peer_disco,
        &encode_ping(&txid, &node_public),
    );
    if derp_tx.send((peer_key, packet)).await.is_err() {
        waiters.lock().unwrap().remove(&txid);
        return None;
    }
    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(received_at)) => Some(received_at.saturating_duration_since(started)),
        _ => {
            waiters.lock().unwrap().remove(&txid);
            None
        }
    }
}

pub(crate) struct Direct {
    mux: Arc<UdpMux>,
    control: Arc<PeerDirectControl>,
    task: AbortOnDropHandle<()>,
}

impl Drop for Direct {
    fn drop(&mut self) {
        self.control.clear_active(&self.mux.wg_routes);
        let mut peers = self.mux.peers.write().unwrap();
        if peers
            .get(&self.control.peer_key)
            .is_some_and(|p| Arc::ptr_eq(p, &self.control))
        {
            peers.remove(&self.control.peer_key);
        }
        let mut by_disco = self.mux.peers_by_disco.write().unwrap();
        if by_disco
            .get(&self.control.peer_disco)
            .is_some_and(|p| Arc::ptr_eq(p, &self.control))
        {
            by_disco.remove(&self.control.peer_disco);
        }
    }
}

impl Direct {
    pub(super) fn start(
        mux: Arc<UdpMux>,
        peer_key: Key,
        peer_disco: Key,
        derp_tx: RelayTx,
        inbound: mpsc::Sender<Vec<u8>>,
    ) -> Option<Self> {
        Self::start_with_keepalive(
            mux,
            peer_key,
            peer_disco,
            derp_tx,
            inbound,
            DIRECT_KEEPALIVE_INTERVAL,
        )
    }

    fn start_with_keepalive(
        mux: Arc<UdpMux>,
        peer_key: Key,
        peer_disco: Key,
        derp_tx: RelayTx,
        inbound: mpsc::Sender<Vec<u8>>,
        keepalive_interval: Duration,
    ) -> Option<Self> {
        let local = x25519_dalek::StaticSecret::from(mux.disco_private);
        if !local.diffie_hellman(&peer_disco.into()).was_contributory() {
            return None;
        }
        let control = Arc::new(PeerDirectControl {
            peer_key,
            peer_disco,
            inbound,
            active: RwLock::new(None),
            pending_pings: StdMutex::default(),
            cmm_endpoints: StdMutex::default(),
            started: Instant::now(),
            last_traffic_ms: AtomicU64::new(0),
            traffic_notify: Notify::new(),
            probe_notify: Notify::new(),
        });
        mux.peers
            .write()
            .unwrap()
            .insert(peer_key, control.clone());
        mux.peers_by_disco
            .write()
            .unwrap()
            .insert(peer_disco, control.clone());

        let probe_mux = mux.clone();
        let probe_ctrl = control.clone();
        let probe = async move {
            loop {
                let candidates = collect_candidates(&probe_mux, &probe_ctrl);
                // Always send CallMeMaybe over DERP if we have local/STUN endpoints
                // so the remote peer can simultaneously punch toward us.
                let our_endpoints = probe_mux.local_endpoints();
                if !our_endpoints.is_empty() {
                    let cmm = seal_disco(
                        &probe_mux.disco_private,
                        &probe_mux.disco_public,
                        &probe_ctrl.peer_disco,
                        &encode_call_me_maybe(&our_endpoints),
                    );
                    let _ = derp_tx.try_send((probe_ctrl.peer_key, cmm));
                }

                // Send authenticated Disco Ping to every valid candidate.
                let mut sent_any = false;
                for addr in candidates {
                    if let Some(socket) = probe_mux.socket_for(addr) {
                        let txid: [u8; 12] = rand::random();
                        probe_ctrl.pending_pings.lock().unwrap().insert(
                            txid,
                            PendingPing {
                                addr,
                                sent_at: Instant::now(),
                                reply: None,
                            },
                        );
                        let ping = seal_disco(
                            &probe_mux.disco_private,
                            &probe_mux.disco_public,
                            &probe_ctrl.peer_disco,
                            &encode_ping(&txid, &probe_mux.node_public),
                        );
                        if socket.send_to(&ping, addr).await.is_ok() {
                            sent_any = true;
                        } else {
                            probe_ctrl.pending_pings.lock().unwrap().remove(&txid);
                        }
                    }
                }

                // Wait briefly for a Pong or incoming CallMeMaybe.
                let wait_until = tokio::time::Instant::now() + DIRECT_PROBE_TIMEOUT;
                if sent_any || !our_endpoints.is_empty() {
                    loop {
                        if probe_ctrl.active.read().unwrap().is_some() {
                            break;
                        }
                        if tokio::time::timeout_at(wait_until, probe_ctrl.probe_notify.notified())
                            .await
                            .is_err()
                        {
                            break;
                        }
                        // If a CallMeMaybe arrived with fresh endpoints, break out to send Pings immediately.
                        if !probe_ctrl.cmm_endpoints.lock().unwrap().is_empty()
                            && probe_ctrl.active.read().unwrap().is_none()
                        {
                            break;
                        }
                    }
                }

                // Prune expired pending pings.
                {
                    let mut pending = probe_ctrl.pending_pings.lock().unwrap();
                    pending.retain(|_, p| p.sent_at.elapsed() < Duration::from_secs(5));
                }

                // Keepalive loop while a verified direct path is active.
                loop {
                    let active = { probe_ctrl.active.read().unwrap().clone() };
                    let Some(active) = active else {
                        break;
                    };
                    let still_allowed = peer_endpoint_allowed(
                        &probe_mux,
                        &probe_ctrl,
                        active.addr,
                    );
                    if !still_allowed || active.last_pong.elapsed() > DIRECT_STALE_AFTER {
                        probe_ctrl.clear_active(&probe_mux.wg_routes);
                        break;
                    }
                    let deadline = tokio::time::Instant::now() + keepalive_interval;
                    let mut active_cleared = false;
                    loop {
                        tokio::select! {
                            _ = tokio::time::sleep_until(deadline) => {
                                break;
                            }
                            _ = probe_ctrl.probe_notify.notified() => {
                                let current = probe_ctrl.active.read().unwrap().clone();
                                match current {
                                    None => {
                                        active_cleared = true;
                                        break;
                                    }
                                    Some(cur)
                                        if !peer_endpoint_allowed(
                                            &probe_mux,
                                            &probe_ctrl,
                                            cur.addr,
                                        ) || cur.last_pong.elapsed() > DIRECT_STALE_AFTER =>
                                    {
                                        probe_ctrl.clear_active(&probe_mux.wg_routes);
                                        active_cleared = true;
                                        break;
                                    }
                                    Some(_) => {}
                                }
                            }
                        }
                    }
                    if active_cleared {
                        break;
                    }
                    let active = { probe_ctrl.active.read().unwrap().clone() };
                    let Some(active) = active else {
                        break;
                    };
                    if !peer_endpoint_allowed(&probe_mux, &probe_ctrl, active.addr)
                        || active.last_pong.elapsed() > DIRECT_STALE_AFTER
                    {
                        probe_ctrl.clear_active(&probe_mux.wg_routes);
                        break;
                    }
                    // Stop active keepalive probes once the peer has carried no traffic
                    // for 3 keepalive intervals. Drain any stale notification before
                    // checking `idle_duration` so the backoff wait below sleeps until
                    // fresh traffic or an incoming CallMeMaybe arrives.
                    let _ = probe_ctrl.traffic_notify.notified().now_or_never();
                    if probe_ctrl.idle_duration() >= keepalive_interval * 3 {
                        probe_ctrl.clear_active(&probe_mux.wg_routes);
                        break;
                    }
                    let txid: [u8; 12] = rand::random();
                    let (tx, rx) = oneshot::channel();
                    probe_ctrl.pending_pings.lock().unwrap().insert(
                        txid,
                        PendingPing {
                            addr: active.addr,
                            sent_at: Instant::now(),
                            reply: Some(tx),
                        },
                    );
                    let ping = seal_disco(
                        &probe_mux.disco_private,
                        &probe_mux.disco_public,
                        &probe_ctrl.peer_disco,
                        &encode_ping(&txid, &probe_mux.node_public),
                    );
                    if active.socket.send_to(&ping, active.addr).await.is_err() {
                        probe_ctrl.pending_pings.lock().unwrap().remove(&txid);
                        probe_ctrl.clear_active(&probe_mux.wg_routes);
                        break;
                    }
                    if tokio::time::timeout(Duration::from_secs(2), rx).await.is_err() {
                        probe_ctrl.pending_pings.lock().unwrap().remove(&txid);
                        // Missing pong: check if stale, otherwise fall back immediately to DERP.
                        probe_ctrl.clear_active(&probe_mux.wg_routes);
                        break;
                    }
                }

                // Backoff before re-probing, or wake immediately on incoming CallMeMaybe / traffic.
                tokio::select! {
                    _ = probe_ctrl.probe_notify.notified() => {
                        if probe_ctrl.cmm_endpoints.lock().unwrap().is_empty() {
                            tokio::time::sleep(Duration::from_millis(250)).await;
                        }
                    }
                    _ = async {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        probe_ctrl.traffic_notify.notified().await;
                    } => {}
                }
            }
        };
        let task = AbortOnDropHandle::new(tokio::spawn(outbound::inherit_egress(probe)));
        Some(Self { mux, control, task })
    }

    pub(crate) fn try_send(&self, packet: &[u8]) -> bool {
        self.control.touch_traffic();
        self.control.traffic_notify.notify_one();
        if self.task.is_finished() {
            return false;
        }
        let active = self.control.active.read().unwrap().clone();
        let Some(active) = active else {
            return false;
        };
        if active.last_pong.elapsed() > DIRECT_STALE_AFTER {
            self.control.clear_active(&self.mux.wg_routes);
            self.control.probe_notify.notify_one();
            return false;
        }
        match active.socket.try_send_to(packet, active.addr) {
            Ok(_) => true,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => false,
            Err(_) => {
                self.control.clear_active(&self.mux.wg_routes);
                self.control.probe_notify.notify_one();
                false
            }
        }
    }
}

fn collect_candidates(mux: &UdpMux, ctrl: &PeerDirectControl) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let cmm = ctrl.cmm_endpoints.lock().unwrap().clone();
    let map_eps = mux
        .routes
        .read()
        .unwrap()
        .peer_by_key(&ctrl.peer_key)
        .filter(|p| p.is_online() && p.disco == Some(ctrl.peer_disco))
        .map(|p| p.endpoints.clone())
        .unwrap_or_default();
    for addr in cmm.into_iter().chain(map_eps) {
        if out.len() >= MAX_CANDIDATES_PER_PEER {
            break;
        }
        if classify_endpoint(addr, &mux.lan, mux.local_test).is_some() && seen.insert(addr) {
            out.push(addr);
        }
    }
    out
}

fn peer_endpoint_allowed(mux: &UdpMux, ctrl: &PeerDirectControl, addr: SocketAddr) -> bool {
    let net = mux.routes.read().unwrap();
    let Some(peer) = net.peer_by_key(&ctrl.peer_key) else {
        return false;
    };
    if !peer.is_online() || peer.disco != Some(ctrl.peer_disco) {
        return false;
    }
    if peer.endpoints.contains(&addr) {
        return true;
    }
    ctrl.cmm_endpoints.lock().unwrap().contains(&addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disco_candidates_classify_lan_p2p_and_reject_invalid() {
        let lan = [
            IpPrefix::parse("192.168.1.4/24").unwrap(),
            IpPrefix::parse("fd11::4/64").unwrap(),
            IpPrefix::parse("fd7a:115c:a1e0::4/48").unwrap(),
        ];
        for ip in ["192.168.1.5", "fd11::5"] {
            assert_eq!(
                classify_endpoint(SocketAddr::new(ip.parse().unwrap(), 41641), &lan, false),
                Some(DirectPathKind::Lan),
                "{ip}"
            );
        }
        for ip in ["203.0.113.2", "192.168.2.5", "2001:db8::5"] {
            assert_eq!(
                classify_endpoint(SocketAddr::new(ip.parse().unwrap(), 41641), &lan, false),
                Some(DirectPathKind::P2p),
                "{ip}"
            );
        }
        for ip in [
            "192.168.1.4",
            "192.168.1.0",
            "192.168.1.255",
            "127.0.0.1",
            "100.64.0.1",
            "::1",
            "fd7a:115c:a1e0::5",
            "0.0.0.0",
            "224.0.0.1",
        ] {
            assert_eq!(
                classify_endpoint(SocketAddr::new(ip.parse().unwrap(), 41641), &lan, false),
                None,
                "{ip}"
            );
        }
        assert_eq!(
            classify_endpoint("127.0.0.1:41641".parse().unwrap(), &lan, true),
            Some(DirectPathKind::P2p)
        );
    }

    #[test]
    fn call_me_maybe_roundtrips_ipv4_and_ipv6() {
        let addrs: Vec<SocketAddr> = vec![
            "203.0.113.9:41641".parse().unwrap(),
            "[2001:db8::1]:51820".parse().unwrap(),
        ];
        let encoded = encode_call_me_maybe(&addrs);
        assert_eq!(encoded.len(), 2 + 36);
        assert_eq!(parse_call_me_maybe(&encoded), Some(addrs));
        assert_eq!(parse_call_me_maybe(&[0x03, 0x00, 1, 2, 3]), None);
    }

    #[test]
    fn direct_path_selection_prefers_lan_and_avoids_slower_downgrade() {
        let now = Instant::now();
        let lan_a: SocketAddr = "192.168.1.10:41641".parse().unwrap();
        let lan_b: SocketAddr = "192.168.1.11:41641".parse().unwrap();
        let p2p_a: SocketAddr = "203.0.113.10:41641".parse().unwrap();
        let p2p_b: SocketAddr = "203.0.113.11:41641".parse().unwrap();

        // Empty active accepts any valid candidate.
        assert!(should_replace_direct_path(None, p2p_a, DirectPathKind::P2p, 30, now));

        // Fresh LAN path is never downgraded to P2P even if P2P claims lower RTT.
        assert!(!should_replace_direct_path(
            Some((lan_a, DirectPathKind::Lan, 5, now)),
            p2p_a,
            DirectPathKind::P2p,
            2,
            now
        ));

        // Fresh P2P path always upgrades to verified LAN path.
        assert!(should_replace_direct_path(
            Some((p2p_a, DirectPathKind::P2p, 2, now)),
            lan_a,
            DirectPathKind::Lan,
            5,
            now
        ));

        // Same endpoint always refreshes (keepalive Pong).
        assert!(should_replace_direct_path(
            Some((lan_a, DirectPathKind::Lan, 3, now)),
            lan_a,
            DirectPathKind::Lan,
            8,
            now
        ));

        // Same tier switches only when strictly faster.
        assert!(!should_replace_direct_path(
            Some((p2p_a, DirectPathKind::P2p, 15, now)),
            p2p_b,
            DirectPathKind::P2p,
            15,
            now
        ));
        assert!(!should_replace_direct_path(
            Some((p2p_a, DirectPathKind::P2p, 15, now)),
            p2p_b,
            DirectPathKind::P2p,
            25,
            now
        ));
        assert!(should_replace_direct_path(
            Some((p2p_a, DirectPathKind::P2p, 15, now)),
            p2p_b,
            DirectPathKind::P2p,
            9,
            now
        ));
        assert!(should_replace_direct_path(
            Some((lan_a, DirectPathKind::Lan, 5, now)),
            lan_b,
            DirectPathKind::Lan,
            2,
            now
        ));

        // Stale LAN path can be replaced by P2P.
        let stale = now - (DIRECT_STALE_AFTER + Duration::from_secs(1));
        assert!(should_replace_direct_path(
            Some((lan_a, DirectPathKind::Lan, 2, stale)),
            p2p_a,
            DirectPathKind::P2p,
            40,
            now
        ));
    }

    #[test]
    fn peer_direct_control_tracks_idle_duration_independently_of_keepalive() {
        let (tx, _rx) = mpsc::channel(1);
        let started = Instant::now() - Duration::from_secs(12);
        let ctrl = PeerDirectControl {
            peer_key: [1u8; 32],
            peer_disco: [2u8; 32],
            inbound: tx,
            active: RwLock::new(None),
            pending_pings: StdMutex::default(),
            cmm_endpoints: StdMutex::default(),
            started,
            last_traffic_ms: AtomicU64::new(0),
            traffic_notify: Notify::new(),
            probe_notify: Notify::new(),
        };
        // 12s since last traffic exceeds the 3 * DIRECT_KEEPALIVE_INTERVAL (9s) idle threshold.
        assert!(ctrl.idle_duration() >= DIRECT_KEEPALIVE_INTERVAL * 3);
        // Touching traffic resets idle_duration to near zero.
        ctrl.touch_traffic();
        assert!(ctrl.idle_duration() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn keepalive_pings_stay_paced_after_keepalive_and_explicit_ping() {
        use serde_json::json;

        fn hex_key(key: &Key) -> String {
            key.iter().map(|b| format!("{b:02x}")).collect()
        }

        let local_node_priv = [7u8; 32];
        let local_node_pub = public(local_node_priv);
        let local_disco_priv = [8u8; 32];
        let local_disco_pub = public(local_disco_priv);
        let peer_node_priv = [9u8; 32];
        let peer_node_pub = public(peer_node_priv);
        let peer_disco_priv = [10u8; 32];
        let peer_disco_pub = public(peer_disco_priv);

        let remote_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let remote_addr = remote_sock.local_addr().unwrap();

        let mut net = Network::default();
        net.update(
            &json!({
                "Node": {
                    "Key": format!("nodekey:{}", hex_key(&local_node_pub)),
                    "Name": "local.example.ts.net.",
                    "HomeDERP": 1,
                    "Addresses": ["100.64.0.1/32"]
                },
                "Peers": [{
                    "ID": 2,
                    "Key": format!("nodekey:{}", hex_key(&peer_node_pub)),
                    "DiscoKey": format!("discokey:{}", hex_key(&peer_disco_pub)),
                    "Name": "peer.example.ts.net.",
                    "HomeDERP": 1,
                    "Online": true,
                    "Addresses": ["100.64.0.2/32"],
                    "Endpoints": [remote_addr.to_string()]
                }]
            }),
            local_node_pub,
        )
        .unwrap();
        let routes = Arc::new(RwLock::new(net));
        let mux = UdpMux::new(
            local_disco_priv,
            local_node_pub,
            routes,
            Vec::new(),
            true,
            &DialerOptions::default(),
        )
        .expect("local test UdpMux");

        let (ping_tx, mut ping_rx) = mpsc::unbounded_channel::<Instant>();
        let responder_sock = remote_sock.clone();
        let responder = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, from)) = responder_sock.recv_from(&mut buf).await else {
                    break;
                };
                let packet = &buf[..n];
                if let Some(msg) = open_disco(&peer_disco_priv, &local_disco_pub, packet) {
                    if msg.len() >= 46
                        && msg[0] == DISCO_MSG_PING
                        && msg[1] == 0
                        && msg[14..46] == local_node_pub
                    {
                        let _ = ping_tx.send(Instant::now());
                        let txid: [u8; 12] = msg[2..14].try_into().unwrap();
                        let reply = seal_disco(
                            &peer_disco_priv,
                            &peer_disco_pub,
                            &local_disco_pub,
                            &encode_pong(&txid, Some(from)),
                        );
                        let _ = responder_sock.send_to(&reply, from).await;
                    }
                }
            }
        }));

        let (derp_tx, _derp_rx) = mpsc::channel(16);
        let (inbound_tx, _inbound_rx) = mpsc::channel(16);
        let keepalive_interval = Duration::from_millis(120);
        let direct = Direct::start_with_keepalive(
            mux.clone(),
            peer_node_pub,
            peer_disco_pub,
            derp_tx,
            inbound_tx,
            keepalive_interval,
        )
        .expect("direct task");

        // 1. Wait for initial probe Ping and verified direct path establishment.
        let initial_ping = tokio::time::timeout(Duration::from_secs(1), ping_rx.recv())
            .await
            .expect("initial probe ping arrives")
            .expect("responder channel open");
        let established_at = {
            let deadline = Instant::now() + Duration::from_secs(1);
            loop {
                let snap = mux.peer_snapshot(&peer_node_pub).unwrap();
                if snap.path == Some(DirectPathKind::P2p) && snap.active_endpoint == Some(remote_addr)
                {
                    break Instant::now();
                }
                assert!(Instant::now() < deadline, "direct path did not become active");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        assert!(established_at >= initial_ping);

        // 2. Trigger an explicit ping_active_peer, notify_all_peers, CallMeMaybe, and an
        // incoming peer Disco Ping while active — none of them may short-circuit the
        // keepalive sleep or trigger a Pong->probe_notify storm.
        let ping_res = mux
            .ping_active_peer(&peer_node_pub, Duration::from_secs(1))
            .await;
        assert!(ping_res.is_some(), "ping_active_peer should succeed");
        let _explicit_ping = tokio::time::timeout(Duration::from_secs(1), ping_rx.recv())
            .await
            .expect("explicit ping recorded")
            .expect("responder channel open");

        mux.notify_all_peers();
        mux.handle_call_me_maybe(peer_node_pub, vec![remote_addr]);
        if let Some(local_ep) = mux.local_endpoints().into_iter().next() {
            let peer_ping = seal_disco(
                &peer_disco_priv,
                &peer_disco_pub,
                &local_disco_pub,
                &encode_ping(&[42u8; 12], &peer_node_pub),
            );
            let _ = remote_sock.send_to(&peer_ping, local_ep).await;
        }

        // 3. Observe keepalive pings across ~3.3 keepalive intervals while keeping traffic alive.
        let mut keepalive_pings = Vec::new();
        let observe_until = tokio::time::Instant::now() + Duration::from_millis(410);
        let mut traffic_tick = tokio::time::interval(Duration::from_millis(90));
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(observe_until) => break,
                _ = traffic_tick.tick() => {
                    assert!(direct.try_send(&[4, 0, 0, 0, 1, 2, 3, 4]));
                }
                maybe_ts = ping_rx.recv() => {
                    if let Some(ts) = maybe_ts {
                        keepalive_pings.push(ts);
                    }
                }
            }
        }

        assert!(
            (2..=4).contains(&keepalive_pings.len()),
            "expected 2..=4 paced keepalive pings over 410ms (interval={keepalive_interval:?}), got {}",
            keepalive_pings.len()
        );
        assert!(
            keepalive_pings[0].saturating_duration_since(established_at) >= Duration::from_millis(80),
            "first keepalive fired too early: {:?}",
            keepalive_pings[0].saturating_duration_since(established_at)
        );
        for pair in keepalive_pings.windows(2) {
            let gap = pair[1].saturating_duration_since(pair[0]);
            assert!(
                gap >= Duration::from_millis(80),
                "keepalive pings were not paced at {keepalive_interval:?}: gap={gap:?}"
            );
        }

        // 4. Stop sending traffic and confirm keepalive halts and clears the active path after 3 intervals.
        let idle_deadline = Instant::now() + keepalive_interval * 5;
        loop {
            let snap = mux.peer_snapshot(&peer_node_pub).unwrap();
            if snap.path == Some(DirectPathKind::Derp) && snap.active_endpoint.is_none() {
                break;
            }
            assert!(
                Instant::now() < idle_deadline,
                "active direct path should clear after 3 idle keepalive intervals"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        drop(direct);
        drop(responder);
    }
}
