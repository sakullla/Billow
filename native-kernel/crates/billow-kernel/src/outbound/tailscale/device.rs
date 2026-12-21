//! A lazy device per configured outbound. No operating-system tunnel or daemon.
//! One DERP connection per region multiplexes the active WireGuard peers.
use super::{
    control::{self, Key, Map, Registration},
    derp,
    network::Network,
    open_transport, DerpClient,
};
use crate::{
    outbound::{
        self,
        ipstack::parse_ip_packet,
        l3::{L3UdpSocket, Stack, StackConfig},
        tls::ClientTls,
        wireguard::{Datagram, RelayTx, WireguardPeer, WireguardTunnel},
        DialError, Dialed, Target,
    },
    proxies::{Proxy, TailscaleOutbound},
};
use std::{
    collections::HashMap,
    fs,
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock, RwLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, oneshot, Mutex},
    time::timeout,
};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

type Task = AbortOnDropHandle<()>;
type Channels = Arc<RwLock<HashMap<Key, mpsc::Sender<Vec<u8>>>>>;
type Routes = Arc<RwLock<Network>>;

pub(crate) struct Device {
    name: String,
    base: OnceLock<PathBuf>,
    state: Mutex<State>,
    network: std::sync::Mutex<CancellationToken>,
}

#[derive(Default)]
struct State {
    identity: Option<[Key; 2]>,
    registered: bool,
    pending: Option<(Instant, String)>,
    session: Option<Arc<Session>>,
}

impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TailscaleDevice")
    }
}
impl PartialEq for Device {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.base == other.base
    }
}
impl Eq for Device {}

impl Device {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            base: OnceLock::new(),
            state: Mutex::default(),
            network: Default::default(),
        }
    }
    pub fn set_base(&self, base: &Path) {
        let _ = self.base.set(base.into());
    }

    fn path(&self, p: &TailscaleOutbound) -> io::Result<Option<PathBuf>> {
        if p.ephemeral {
            return Ok(None);
        }
        let Some(base) = self.base.get() else {
            return Ok(None);
        };
        let mut dir = base.clone();
        for component in Path::new(&p.state_dir).components() {
            if !matches!(component, std::path::Component::Normal(_)) {
                return Err(io::Error::other("unsafe Tailscale state-dir"));
            }
            dir.push(component);
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            if let Err(err) = builder.create(&dir) {
                if err.kind() != io::ErrorKind::AlreadyExists || !dir.symlink_metadata()?.is_dir() {
                    return Err(io::Error::other("unsafe Tailscale state-dir"));
                }
            }
        }
        let mut digest = blake3::Hasher::new();
        for s in [
            &self.name[..],
            p.control_url.as_deref().unwrap_or(control::DEFAULT_URL),
            p.auth_key.as_ref().map(|a| a.expose()).unwrap_or_default(),
        ] {
            digest.update(s.as_bytes()).update(&[0]);
        }
        Ok(Some(dir.join(format!(
            "billow-{}.key",
            digest.finalize().to_hex()
        ))))
    }

    pub(crate) fn isolated(&self) -> Arc<Self> {
        Arc::new(Self {
            name: self.name.clone(),
            base: self.base.clone(),
            state: Mutex::default(),
            network: Default::default(),
        })
    }

    // Host network events are synchronous. Cancellation must not queue behind
    // an in-flight registration or lose the device identity during handover.
    pub(crate) fn invalidate(&self) {
        let old = std::mem::take(&mut *self.network.lock().unwrap());
        old.cancel();
    }

    fn identity(
        &self,
        state: &mut State,
        p: &TailscaleOutbound,
    ) -> io::Result<([Key; 2], Option<PathBuf>)> {
        let path = self.path(p)?;
        if state.identity.is_none() {
            if let Some(path) = &path {
                match path.symlink_metadata() {
                    Ok(m) if m.is_file() && m.len() == 64 => {
                        let bytes = fs::read(path)?;
                        if bytes.len() != 64 {
                            return Err(io::Error::other("invalid Tailscale identity"));
                        }
                        state.identity = Some([
                            bytes[..32].try_into().unwrap(),
                            bytes[32..].try_into().unwrap(),
                        ]);
                        state.registered = true;
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                    _ => return Err(io::Error::other("unsafe Tailscale identity file")),
                }
            }
        }
        let identity = *state
            .identity
            .get_or_insert_with(|| [control::random_key(), control::random_key()]);
        Ok((identity, path))
    }

    fn authorized(state: &mut State, identity: [Key; 2], path: Option<PathBuf>) -> io::Result<()> {
        if !state.registered {
            if let Some(path) = path {
                let mut options = fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                let mut file = options.open(path)?;
                file.write_all(&identity.concat())?;
                file.sync_all()?;
            }
            state.registered = true;
        }
        state.pending = None;
        Ok(())
    }

    // A regular connection must never initiate interactive registration.
    // Followup reuses both keys and the exact URL returned by control.
    pub(crate) async fn login(
        &self,
        p: &TailscaleOutbound,
        tls: &ClientTls,
        limit: Duration,
        check: bool,
    ) -> io::Result<Option<String>> {
        let mut state = self.state.lock().await;
        if state.session.as_ref().is_some_and(|s| s.active()) {
            return Ok(None);
        }
        let (identity, path) = self.identity(&mut state, p)?;
        if state
            .pending
            .as_ref()
            .is_some_and(|(at, _)| at.elapsed() >= Duration::from_secs(300))
        {
            state.pending = None;
        }
        let followup = state.pending.as_ref().map(|(_, link)| link.as_str());
        if !check && followup.is_some() {
            return Ok(followup.map(str::to_owned));
        }
        match control::register(p, identity, !state.registered, followup, tls, limit).await? {
            Registration::Authorized(..) => {
                Self::authorized(&mut state, identity, path)?;
                Ok(None)
            }
            Registration::Pending(link) => {
                if followup != Some(&link) {
                    state.pending = Some((Instant::now(), link.clone()));
                }
                Ok(Some(link))
            }
        }
    }

    async fn session(
        &self,
        p: &TailscaleOutbound,
        tls: &ClientTls,
        limit: Duration,
    ) -> io::Result<Arc<Session>> {
        let mut state = self.state.lock().await;
        if let Some(s) = &state.session {
            if s.active() {
                return Ok(s.clone());
            }
        }
        state.session = None;
        let stop = self.network.lock().unwrap().child_token();
        let session = stop
            .run_until_cancelled(self.connect(&mut state, p, tls, limit, stop.clone()))
            .await
            .ok_or_else(|| io::Error::other("Tailscale network changed"))??;
        state.session = Some(session.clone());
        Ok(session)
    }

    async fn connect(
        &self,
        state: &mut State,
        p: &TailscaleOutbound,
        tls: &ClientTls,
        limit: Duration,
        stop: CancellationToken,
    ) -> io::Result<Arc<Session>> {
        let (identity, path) = self.identity(state, p)?;
        let required =
            || io::Error::other("Tailscale login required in Settings or configure auth-key");
        if p.auth_key.is_none() && (!state.registered || state.pending.is_some()) {
            return Err(required());
        }
        let Registration::Authorized(http, request, disco) =
            control::register(p, identity, !state.registered, None, tls, limit).await?
        else {
            return Err(required());
        };
        Self::authorized(state, identity, path)?;
        let mut map = Map::start((http, request)).await?;
        let node = identity[1];
        let mut network = Network::new(p);
        loop {
            let first = map.next().await?;
            if first["KeepAlive"] == true {
                continue;
            }
            network.update(&first, control::public(node))?;
            break;
        }
        Ok(Arc::new(Session::start(
            stop,
            network,
            map,
            node,
            disco,
            tls.clone(),
            p.control_url
                .as_deref()
                .is_some_and(|s| s.starts_with("http://")),
        )?))
    }
}

struct Session {
    stack: Arc<Stack>,
    routes: Routes,
    node: Key,
    disco: Key,
    lan_networks: Vec<outbound::ipstack::IpPrefix>,
    tls: ClientTls,
    local_test: bool,
    monitor: Task,
    stop: CancellationToken,
    links: Mutex<Links>,
    packets: Channels,
    inbound: Channels,
}

#[derive(Default)]
struct Links {
    home: Option<oneshot::Sender<u64>>,
    relays: HashMap<u64, (RelayTx, Task)>,
    peers: HashMap<Key, Arc<Mutex<Option<(u64, Task)>>>>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stop.cancel();
        self.stack.fail("Tailscale session closed")
    }
}

impl Session {
    fn active(&self) -> bool {
        !self.stop.is_cancelled()
            && self.stack.fatal_error().is_none()
            && !self.monitor.is_finished()
            && self.routes.read().unwrap().valid()
    }

    fn start(
        stop: CancellationToken,
        net: Network,
        mut map: Map,
        node: Key,
        disco: Key,
        tls: ClientTls,
        local_test: bool,
    ) -> io::Result<Self> {
        let v4 = net.local.iter().find_map(|a| {
            if let IpAddr::V4(ip) = a {
                Some(*ip)
            } else {
                None
            }
        });
        let v6 = net.local.iter().find_map(|a| {
            if let IpAddr::V6(ip) = a {
                Some(*ip)
            } else {
                None
            }
        });
        let stack =
            Stack::new(StackConfig::new(v4, v6, 1280, "tailscale")).map_err(io::Error::other)?;
        let routes = Arc::new(RwLock::new(net));
        let packets = Channels::default();
        let (home, mut preferred) = oneshot::channel();
        let monitor = {
            let stop = stop.clone();
            let stack = stack.clone();
            let routes = routes.clone();
            let packets = packets.clone();
            let local_key = control::public(node);
            AbortOnDropHandle::new(tokio::spawn(async move {
                let update = async {
                    let mut announced = false;
                    loop {
                        tokio::select! {
                            value = &mut preferred, if !announced => {
                                announced = true;
                                let region = value.map_err(io::Error::other)?;
                                timeout(Duration::from_secs(15), map.home(region)).await??;
                            }
                            frame = timeout(Duration::from_secs(125), map.next()) => {
                                let frame = frame??;
                                let mut net = routes.write().unwrap();
                                let old = net.local.clone();
                                net.update(&frame, local_key)?;
                                if net.local != old {
                                    return Err::<(), io::Error>(io::Error::other("Tailscale addresses changed"))
                                }
                            }
                        }
                    }
                };
                tokio::select! {
                    _ = update => (),
                    _ = dispatch(&stack, &routes, &packets) => (),
                    _ = stop.cancelled() => (),
                }
                stop.cancel();
                routes.write().unwrap().local.clear();
                stack.fail("Tailscale network map disconnected or expired");
            }))
        };
        Ok(Self {
            stack,
            routes,
            node,
            disco,
            lan_networks: crate::dns::private_networks(),
            tls,
            local_test,
            monitor,
            stop,
            links: Mutex::new(Links {
                home: Some(home),
                ..Default::default()
            }),
            packets,
            inbound: Channels::default(),
        })
    }

    async fn relay(&self, region: u64, limit: Duration) -> io::Result<(RelayTx, Task)> {
        let endpoints = self
            .routes
            .read()
            .unwrap()
            .regions
            .get(&region)
            .cloned()
            .unwrap_or_default();
        for (host, port) in endpoints {
            let secure =
                !(self.local_test && host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()));
            let Ok(stream) = open_transport(&host, port, secure, &self.tls).await else {
                continue;
            };
            let Ok(client) = DerpClient::connect_host(stream, self.node, None, limit, &host).await
            else {
                continue;
            };
            let (tx, rx) = mpsc::channel(256);
            let inbound = self.inbound.clone();
            let stack = self.stack.clone();
            let stop = self.stop.clone();
            let task = tokio::spawn(async move {
                tokio::select! {
                    _ = stop.cancelled() => return,
                    _ = run_relay(client, rx, inbound) => (),
                }
                stack.fail("Tailscale DERP connection lost");
                stop.cancel();
            });
            return Ok((tx, AbortOnDropHandle::new(task)));
        }
        Err(io::Error::other("no available Tailscale DERP relay"))
    }

    // LAN exceptions only apply to literal private addresses on a connected
    // network with a working exit route. Never retry a failed overlay dial locally.
    fn lan(&self, target: &Target) -> Option<SocketAddr> {
        let ip = target.host.parse().ok()?;
        (self.stack.fatal_error().is_none() && self.routes.read().unwrap().allows_lan(ip))
            .then_some(SocketAddr::new(ip, target.port))
    }

    async fn remote(&self, target: &Target, limit: Duration) -> io::Result<SocketAddr> {
        use crate::proxies::IpVersion;
        if let Ok(ip) = target.host.parse() {
            return self.ensure(SocketAddr::new(ip, target.port), limit).await;
        }
        let families: &[bool] = match outbound::current_dialer_options().ip_version {
            IpVersion::V4Only => &[false],
            IpVersion::V6Only => &[true],
            IpVersion::V6Prefer => &[true, false],
            _ => &[false, true],
        };
        let mut last = None;
        for &v6 in families {
            if (v6 && self.stack.ipv6().is_none()) || (!v6 && self.stack.ipv4().is_none()) {
                continue;
            }
            let query = crate::dns::tailnet_query(target.host.trim_end_matches('.'), v6)?;
            let reply = match self.query(&query, limit).await {
                Ok(reply) => reply,
                Err(e) => {
                    last = Some(e);
                    continue;
                }
            };
            for ip in crate::dns::tailnet_ips(&query, &reply)?
                .into_iter()
                .filter(|ip| ip.is_ipv6() == v6)
            {
                match self.ensure(SocketAddr::new(ip, target.port), limit).await {
                    Ok(addr) => return Ok(addr),
                    Err(e) => last = Some(e),
                }
            }
        }
        Err(last.unwrap_or_else(|| io::Error::other("no usable Tailscale DNS address")))
    }

    async fn query(&self, raw: &[u8], limit: Duration) -> io::Result<Vec<u8>> {
        let q = crate::dns::tailnet_question(raw)?;
        let (servers, exit) = {
            let net = self.routes.read().unwrap();
            if let Some(ips) = net.lookup(&q.name) {
                let ip = ips
                    .into_iter()
                    .find(|ip| q.qtype == if ip.is_ipv4() { 1 } else { 28 });
                return Ok(crate::dns::tailnet_answer(raw, &q, ip));
            }
            (net.resolvers(&q.name), net.exit_dns(&q.name))
        };
        if let Some(server) = exit.filter(|_| servers.is_empty()) {
            self.ensure(server, limit).await?;
            let mut stream = self.stack.dial_tcp(server, limit).await?;
            let header=format!("POST /dns-query HTTP/1.1\r\nHost: {server}\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", raw.len());
            stream.write_all(header.as_bytes()).await?;
            stream.write_all(raw).await?;
            stream.flush().await?;
            let (reply, _) = crate::dns::read_http1_body(tokio::io::BufReader::new(stream)).await?;
            crate::dns::tailnet_ips(raw, &reply)?;
            return Ok(reply);
        }
        for server in servers {
            if self.ensure(server, limit).await.is_err() {
                continue;
            }
            let socket = self.stack.udp_socket()?;
            socket.send(server, raw).await?;
            let mut buf = vec![0; 4096];
            if let Ok(Ok((from, n))) = timeout(Duration::from_secs(2), socket.recv(&mut buf)).await
            {
                if from == server && crate::dns::tailnet_ips(raw, &buf[..n]).is_ok() {
                    buf.truncate(n);
                    return Ok(buf);
                }
            }
        }
        Err(io::Error::other(
            "unknown MagicDNS peer or unavailable tailnet DNS resolver",
        ))
    }

    async fn ensure(&self, addr: SocketAddr, limit: Duration) -> io::Result<SocketAddr> {
        let (key, region) = {
            let net = self.routes.read().unwrap();
            let peer = net
                .route(addr.ip())
                .ok_or_else(|| io::Error::other("no authorized Tailscale route to destination"))?;
            (peer.key, peer.region)
        };
        // Only dials to the same peer share a pending WireGuard handshake.
        let slot = {
            let mut links = self.links.lock().await;
            if links.peers.len() >= 128 && !links.peers.contains_key(&key) {
                links.peers.retain(|_, slot| {
                    Arc::strong_count(slot) > 1
                        || slot.try_lock().is_ok_and(|link| {
                            link.as_ref().is_some_and(|(_, task)| !task.is_finished())
                        })
                });
                if links.peers.len() >= 128 {
                    return Err(io::Error::other("Tailscale active peer limit"));
                }
            }
            links.peers.entry(key).or_default().clone()
        };
        let mut link = slot.lock().await;
        if link
            .as_ref()
            .is_some_and(|(r, task)| *r == region && !task.is_finished())
        {
            return Ok(addr);
        }
        *link = None;
        let mut links = self.links.lock().await;
        if !links.relays.contains_key(&region) {
            if links.relays.len() >= 32 {
                return Err(io::Error::other("Tailscale relay limit"));
            }
            links
                .relays
                .insert(region, self.relay(region, limit).await?);
            if let Some(home) = links.home.take() {
                let _ = home.send(region);
            }
        }
        let tx = links.relays[&region].0.clone();
        drop(links);
        let (sender, rx) = mpsc::channel(128);
        let direct = super::Direct::start(
            self.disco,
            control::public(self.node),
            self.routes.clone(),
            addr.ip(),
            &self.lan_networks,
            self.local_test,
            sender.clone(),
        );
        {
            let mut inbound = self.inbound.write().unwrap();
            inbound.retain(|_, tx| !tx.is_closed());
            inbound.insert(key, sender);
        }
        let peer = WireguardPeer {
            endpoint: addr,
            public_key: key.into(),
            preshared_key: None,
            reserved: [0; 3],
            allowed_ips: vec![],
        };
        let tunnel = WireguardTunnel::connect_datagram(
            self.node,
            peer,
            1280,
            0,
            limit,
            Datagram::Relay {
                key,
                tx,
                rx,
                direct,
            },
        )
        .await
        .map_err(io::Error::other)?;
        let (sender, rx) = mpsc::channel(128);
        self.packets.write().unwrap().insert(key, sender);
        let stack = self.stack.clone();
        let routes = self.routes.clone();
        let stop = self.stop.clone();
        let task = tokio::spawn(async move {
            tokio::select! {
                _ = stop.cancelled() => (),
                _ = run_peer(tunnel, key, rx, stack, routes) => stop.cancel(),
            }
        });
        *link = Some((region, AbortOnDropHandle::new(task)));
        Ok(addr)
    }
}

async fn dispatch(stack: &Arc<Stack>, routes: &Routes, packets: &Channels) {
    let notify = stack.transmit_signal();
    loop {
        let pending = notify.notified();
        while let Some(packet) = stack.take_tx_packet() {
            let Ok(ip) = parse_ip_packet(&packet) else {
                continue;
            };
            let net = routes.read().unwrap();
            if !net.local.contains(&ip.src) {
                continue;
            }
            let Some(peer) = net.route(ip.dst) else {
                continue;
            };
            if let Some(tx) = packets.read().unwrap().get(&peer.key) {
                let _ = tx.try_send(packet);
            }
        }
        pending.await;
    }
}

async fn run_peer(
    mut tunnel: WireguardTunnel,
    key: Key,
    mut packets: mpsc::Receiver<Vec<u8>>,
    stack: Arc<Stack>,
    routes: Routes,
) {
    let mut buf = [0; 1280];
    loop {
        tokio::select! {
            packet = packets.recv() => {
                let Some(packet) = packet else { return };
                if tunnel.send_packet(&packet).await.is_err() { break }
            }
            result = tunnel.recv_packet(&mut buf) => {
                let Ok(n) = result else { break };
                let Ok(ip) = parse_ip_packet(&buf[..n]) else { continue };
                let allowed = {
                    let net = routes.read().unwrap();
                    net.local.contains(&ip.dst) && net.route(ip.src).is_some_and(|peer| peer.key == key)
                };
                if allowed { stack.push_rx_packet(&buf[..n]); }
            }
        }
    }
    stack.fail("Tailscale WireGuard transport failed");
}

async fn run_relay(
    client: DerpClient,
    mut outgoing: mpsc::Receiver<(Key, Vec<u8>)>,
    inbound: Channels,
) -> io::Result<()> {
    let DerpClient {
        mut read,
        mut write,
        ..
    } = client;
    let (pong, mut pongs) = mpsc::channel(8);
    let reader = async {
        loop {
            let kind = timeout(Duration::from_secs(120), read.read_u8()).await??;
            let len = timeout(Duration::from_secs(15), read.read_u32()).await?? as usize;
            if len > 1 << 20 {
                return Err(io::Error::other("oversized DERP frame"));
            }
            let mut body = vec![0; len];
            timeout(Duration::from_secs(15), read.read_exact(&mut body)).await??;
            match kind {
                derp::FRAME_PING if len == 8 => {
                    let _ = pong.try_send(body);
                }
                derp::FRAME_RECV_PACKET if (36..=2048).contains(&len) => {
                    let key: Key = body[..32].try_into().unwrap();
                    if let Some(tx) = inbound.read().unwrap().get(&key) {
                        if matches!(body[32..36], [2..=4, 0, 0, 0]) {
                            let _ = tx.try_send(body.split_off(32));
                        }
                    }
                }
                _ => (),
            }
        }
    };
    let writer = async {
        loop {
            let (kind, body) = tokio::select! {
                Some(ping) = pongs.recv() => (derp::FRAME_PONG, ping),
                packet = outgoing.recv() => {
                    let Some((key, packet)) = packet else { return Ok(()) };
                    (derp::FRAME_SEND_PACKET, [key.as_slice(), &packet].concat())
                }
            };
            write.write_u8(kind).await?;
            write.write_u32(body.len() as u32).await?;
            write.write_all(&body).await?;
            write.flush().await?;
        }
    };
    tokio::select! {r=reader=>r,r=writer=>r}
}

fn error(source: io::Error) -> DialError {
    outbound::handshake("tailscale", source)
}

pub(crate) async fn dial(
    p: &TailscaleOutbound,
    target: &Target,
    tls: &ClientTls,
    limit: Duration,
) -> Result<Dialed, DialError> {
    timeout(limit, async {
        let s = p.device.session(p, tls, limit).await?;
        if let Some(server) = s.lan(target) {
            let stream =
                outbound::connect_resolved(server, &outbound::current_dialer_options()).await?;
            return Ok(Dialed {
                stream: Box::new(stream),
                server,
                setup: outbound::DialSetup::Unknown,
            });
        }
        let server = s.remote(target, limit).await?;
        let stream = s.stack.dial_tcp(server, limit).await?;
        Ok(Dialed {
            stream,
            server,
            setup: outbound::DialSetup::Unknown,
        })
    })
    .await
    .map_err(|_| DialError::Timeout(limit))?
    .map_err(error)
}

pub struct TailscaleUdp {
    socket: L3UdpSocket,
    session: Arc<Session>,
    limit: Duration,
    sent: HashMap<SocketAddr, Target>,
    lan: [Option<tokio::net::UdpSocket>; 2],
    options: crate::proxies::DialerOptions,
}

impl TailscaleUdp {
    pub async fn connect(
        p: &TailscaleOutbound,
        hops: &[&Proxy],
        tls: &ClientTls,
        limit: Duration,
    ) -> Result<Self, DialError> {
        outbound::refuse_chain(hops.get(1..).unwrap_or_default(), "tailscale")?;
        if !p.udp {
            return Err(error(io::Error::other("Tailscale UDP disabled")));
        }
        let session = timeout(limit, p.device.session(p, tls, limit))
            .await
            .map_err(|_| DialError::Timeout(limit))?
            .map_err(error)?;
        let socket = session.stack.udp_socket().map_err(error)?;
        Ok(Self {
            socket,
            session,
            limit,
            sent: HashMap::new(),
            lan: [None, None],
            options: outbound::current_dialer_options(),
        })
    }

    pub async fn send(&mut self, target: &Target, payload: &[u8]) -> io::Result<()> {
        let addr = if let Some(addr) = self.session.lan(target) {
            let slot = &mut self.lan[usize::from(addr.is_ipv6())];
            if slot.is_none() {
                *slot = Some(tokio::net::UdpSocket::from_std(outbound::peer_udp_socket(
                    addr,
                    &self.options,
                )?)?);
            }
            slot.as_ref().unwrap().send_to(payload, addr).await?;
            addr
        } else {
            let remote = outbound::with_dialer(
                self.options.clone(),
                self.session.remote(target, self.limit),
            );
            let addr = timeout(self.limit, remote).await??;
            self.socket.send(addr, payload).await?;
            addr
        };
        if self.sent.len() >= 256 && !self.sent.contains_key(&addr) {
            if let Some(old) = self.sent.keys().next().copied() {
                self.sent.remove(&old);
            }
        }
        self.sent.insert(addr, target.clone());
        Ok(())
    }

    pub async fn recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(Target, usize)>> {
        loop {
            let (addr, n, local) = tokio::select! {
                result = self.socket.recv(buf) => {
                    let (addr, n) = result?;
                    (addr, n, false)
                }
                result = ready_lan(&self.lan) => match result?.try_recv_from(buf) {
                    Ok((n, addr)) => (addr, n, true),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(e),
                }
            };
            if let Some(target) = self.sent.get(&addr) {
                if local == self.session.lan(target).is_some() {
                    return Ok(Some((target.clone(), n)));
                }
            }
        }
    }
}

pub(crate) async fn dns(
    p: &TailscaleOutbound,
    raw: &[u8],
    tls: &ClientTls,
    limit: Duration,
) -> io::Result<Vec<u8>> {
    timeout(limit, async {
        let session = p.device.session(p, tls, limit).await?;
        session.query(raw, limit).await
    })
    .await?
}

async fn ready_lan(
    sockets: &[Option<tokio::net::UdpSocket>; 2],
) -> io::Result<&tokio::net::UdpSocket> {
    async fn ready(socket: &Option<tokio::net::UdpSocket>) -> io::Result<&tokio::net::UdpSocket> {
        let Some(socket) = socket else {
            return std::future::pending().await;
        };
        socket.readable().await?;
        Ok(socket)
    }
    tokio::select! {
        v4 = ready(&sockets[0]) => v4,
        v6 = ready(&sockets[1]) => v6,
    }
}
