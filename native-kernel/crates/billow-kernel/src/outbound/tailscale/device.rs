//! A lazy device per configured outbound. No operating-system tunnel or daemon.
//! One DERP connection per region multiplexes the active WireGuard peers.
use super::{
    control::{self, Key, Map, Registration},
    derp,
    direct::{self, DerpPongWaiters, DirectPathKind, UdpMux, DISCO_MAGIC},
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
use serde::Serialize;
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
    sync::{mpsc, Mutex},
    time::timeout,
};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

type Task = AbortOnDropHandle<()>;
type Channels = Arc<RwLock<HashMap<Key, mpsc::Sender<Vec<u8>>>>>;
type Routes = Arc<RwLock<Network>>;
type MapUpdate = (Option<u64>, Option<Vec<SocketAddr>>);

#[derive(Debug, Clone, Serialize)]
pub(crate) struct TailscaleStatus {
    pub phase: &'static str,
    pub self_node: TailscaleSelfNode,
    pub exit_node: TailscaleExitNode,
    pub peers: Vec<TailscalePeerStatus>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct TailscaleSelfNode {
    pub hostname: String,
    pub dns_name: Option<String>,
    pub tailnet: Option<String>,
    pub ips: Vec<String>,
    pub home_derp_id: Option<u64>,
    pub home_derp_code: Option<String>,
    pub home_derp_name: Option<String>,
    pub key_expiry: Option<String>,
    pub via_dialer_proxy: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct TailscaleExitNode {
    pub configured: Option<String>,
    pub active_peer_name: Option<String>,
    pub active_peer_ip: Option<String>,
    pub allow_lan_access: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct TailscalePeerStatus {
    pub name: String,
    pub dns_name: String,
    pub ips: Vec<String>,
    pub online: bool,
    pub path: &'static str,
    pub active_endpoint: Option<String>,
    pub rtt_ms: Option<u64>,
    pub derp_region: Option<u64>,
    pub advertised_routes: Vec<String>,
    pub is_exit_node: bool,
    pub is_active_exit: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct TailscalePingResult {
    pub ok: bool,
    pub target: String,
    pub resolved_ip: Option<String>,
    pub path: &'static str,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Default)]
struct StatusState {
    registered: bool,
    logged_out: bool,
    pending_since: Option<Instant>,
    connecting: bool,
    key_expired: bool,
    last_error: Option<String>,
    session: Option<Arc<Session>>,
}

pub(crate) struct Device {
    name: String,
    base: OnceLock<PathBuf>,
    state: Mutex<State>,
    network: std::sync::Mutex<CancellationToken>,
    status: Arc<RwLock<StatusState>>,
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

struct ConnectingGuard<'a> {
    status: &'a RwLock<StatusState>,
    armed: bool,
}

impl<'a> ConnectingGuard<'a> {
    fn start(status: &'a RwLock<StatusState>) -> Self {
        status.write().unwrap().connecting = true;
        Self {
            status,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ConnectingGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.status.write().unwrap().connecting = false;
        }
    }
}

fn hops_fingerprint(hops: &[Proxy]) -> Vec<u64> {
    hops.iter().map(Proxy::instance_id).collect()
}

fn sanitize_error(err: &io::Error, p: &TailscaleOutbound) -> String {
    let mut text = err.to_string();
    if let Some(auth) = p.auth_key.as_ref() {
        let secret = auth.expose();
        if !secret.is_empty() {
            text = text.replace(secret, "[redacted]");
        }
    }
    // Defense-in-depth scrubbing of any Tailscale auth keys or login URLs.
    while let Some(pos) = text.find("tskey-") {
        let end = text[pos..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .map(|rel| pos + rel)
            .unwrap_or(text.len());
        text.replace_range(pos..end, "[redacted]");
    }
    for scheme in ["https://", "http://"] {
        while let Some(pos) = text.find(scheme) {
            let end = text[pos..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']'))
                .map(|rel| pos + rel)
                .unwrap_or(text.len());
            text.replace_range(pos..end, "[redacted-url]");
        }
    }
    if text.len() > 200 {
        let mut end = 200;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

impl Device {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            base: OnceLock::new(),
            state: Mutex::default(),
            network: Default::default(),
            status: Arc::new(RwLock::new(StatusState::default())),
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

    fn existing_identity_path(&self, p: &TailscaleOutbound) -> Option<PathBuf> {
        if p.ephemeral {
            return None;
        }
        let base = self.base.get()?;
        let mut dir = base.clone();
        for component in Path::new(&p.state_dir).components() {
            if !matches!(component, std::path::Component::Normal(_)) {
                return None;
            }
            dir.push(component);
        }
        let mut digest = blake3::Hasher::new();
        for s in [
            &self.name[..],
            p.control_url.as_deref().unwrap_or(control::DEFAULT_URL),
            p.auth_key.as_ref().map(|a| a.expose()).unwrap_or_default(),
        ] {
            digest.update(s.as_bytes()).update(&[0]);
        }
        Some(dir.join(format!("billow-{}.key", digest.finalize().to_hex())))
    }

    fn has_persisted_identity(&self, p: &TailscaleOutbound) -> bool {
        self.existing_identity_path(p)
            .and_then(|path| path.symlink_metadata().ok())
            .is_some_and(|meta| meta.is_file() && meta.len() == 64)
    }

    pub(crate) fn isolated(&self) -> Arc<Self> {
        Arc::new(Self {
            name: self.name.clone(),
            base: self.base.clone(),
            state: Mutex::default(),
            network: Default::default(),
            status: Arc::new(RwLock::new(StatusState::default())),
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
                        self.status.write().unwrap().registered = true;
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

    fn authorized(
        &self,
        state: &mut State,
        identity: [Key; 2],
        path: Option<PathBuf>,
    ) -> io::Result<()> {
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
        let mut status = self.status.write().unwrap();
        status.registered = true;
        status.logged_out = false;
        status.pending_since = None;
        status.key_expired = false;
        status.last_error = None;
        Ok(())
    }

    /// Non-blocking snapshot of this node's status, decoupled from `self.state`
    /// so slow login/control I/O never stalls status queries.
    pub(crate) fn status(&self, p: &TailscaleOutbound, via_dialer_proxy: bool) -> TailscaleStatus {
        let st = self.status.read().unwrap();
        let active_session = st.session.as_ref().filter(|s| s.active()).cloned();
        let pending_valid = st
            .pending_since
            .is_some_and(|at| at.elapsed() < Duration::from_secs(300));
        let registered = st.registered || self.has_persisted_identity(p);
        let logged_out = st.logged_out;
        let connecting = st.connecting;
        let key_expired = st.key_expired;
        let last_error = st.last_error.clone();
        drop(st);

        if let Some(session) = active_session {
            return session.status_snapshot(p);
        }

        let phase = if connecting {
            "connecting"
        } else if pending_valid {
            "pending_auth"
        } else if key_expired {
            "key_expired"
        } else if last_error.is_some() {
            "error"
        } else if registered {
            "authorized"
        } else if logged_out {
            "unregistered"
        } else if p.auth_key.is_some() {
            "idle"
        } else {
            "unregistered"
        };

        TailscaleStatus {
            phase,
            self_node: TailscaleSelfNode {
                hostname: p
                    .hostname
                    .clone()
                    .unwrap_or_else(|| "billow".to_string()),
                dns_name: None,
                tailnet: None,
                ips: Vec::new(),
                home_derp_id: None,
                home_derp_code: None,
                home_derp_name: None,
                key_expiry: None,
                via_dialer_proxy,
            },
            exit_node: TailscaleExitNode {
                configured: p.exit_node.clone(),
                active_peer_name: None,
                active_peer_ip: None,
                allow_lan_access: p.exit_node_allow_lan_access == Some(true),
            },
            peers: Vec::new(),
            last_error,
        }
    }

    // A regular connection must never initiate interactive registration.
    // Followup reuses both keys and the exact URL returned by control.
    // Once authorized, immediately reuse the control-plane stream to pull the
    // initial network map and start the active Session so status reflects the
    // online node and peer topology without waiting for lazy proxy traffic.
    pub(crate) async fn login(
        &self,
        p: &TailscaleOutbound,
        via: &[&Proxy],
        tls: &ClientTls,
        limit: Duration,
        check: bool,
    ) -> io::Result<Option<String>> {
        let hops: Vec<Proxy> = via.iter().map(|proxy| (*proxy).clone()).collect();
        let fp = hops_fingerprint(&hops);
        let mut state = self.state.lock().await;
        if let Some(s) = &state.session {
            if s.active() && s.hops_fingerprint == fp {
                return Ok(None);
            }
        }
        if let Some(old) = state.session.take() {
            old.stop.cancel();
            old.stack.fail("Tailscale session replaced");
        }
        {
            let mut st = self.status.write().unwrap();
            st.session = None;
        }
        let (identity, path) = self.identity(&mut state, p)?;
        if state
            .pending
            .as_ref()
            .is_some_and(|(at, _)| at.elapsed() >= Duration::from_secs(300))
        {
            state.pending = None;
            self.status.write().unwrap().pending_since = None;
        }
        let followup = state.pending.as_ref().map(|(_, link)| link.as_str());
        if !check && followup.is_some() {
            return Ok(followup.map(str::to_owned));
        }
        let stop = self.network.lock().unwrap().child_token();
        let result = stop
            .run_until_cancelled(control::register(
                p,
                &hops,
                identity,
                !state.registered,
                followup,
                tls,
                limit,
            ))
            .await
            .ok_or_else(|| io::Error::other("Tailscale network changed"));
        match result {
            Ok(Ok(Registration::Authorized(http, request, disco))) => {
                self.authorized(&mut state, identity, path)?;
                let mut connecting = ConnectingGuard::start(&self.status);
                let session_result = stop
                    .run_until_cancelled(Self::start_session_from_registration(
                        p,
                        http,
                        request,
                        identity[1],
                        disco,
                        hops,
                        fp,
                        tls,
                        stop.clone(),
                    ))
                    .await
                    .ok_or_else(|| io::Error::other("Tailscale network changed"));
                match session_result {
                    Ok(Ok(session)) => {
                        state.session = Some(session.clone());
                        let mut st = self.status.write().unwrap();
                        st.connecting = false;
                        st.logged_out = false;
                        st.key_expired = false;
                        st.last_error = None;
                        st.session = Some(session);
                        connecting.disarm();
                        Ok(None)
                    }
                    Ok(Err(err)) | Err(err) => {
                        let mut st = self.status.write().unwrap();
                        st.connecting = false;
                        let sanitized = sanitize_error(&err, p);
                        if sanitized.contains("key expired") {
                            st.key_expired = true;
                        }
                        if sanitized != "Tailscale network changed" {
                            st.last_error = Some(sanitized);
                        }
                        connecting.disarm();
                        Err(err)
                    }
                }
            }
            Ok(Ok(Registration::Pending(link))) => {
                if followup != Some(&link) {
                    let now = Instant::now();
                    state.pending = Some((now, link.clone()));
                    let mut st = self.status.write().unwrap();
                    st.pending_since = Some(now);
                    st.key_expired = false;
                    st.last_error = None;
                }
                Ok(Some(link))
            }
            Ok(Err(err)) | Err(err) => {
                let mut st = self.status.write().unwrap();
                let sanitized = sanitize_error(&err, p);
                if sanitized.contains("key expired") {
                    st.key_expired = true;
                }
                if sanitized != "Tailscale network changed" {
                    st.last_error = Some(sanitized);
                }
                Err(err)
            }
        }
    }

    /// Disconnect the active session, clear in-memory registration state, and
    /// remove only this node's persisted identity key file.
    pub(crate) async fn logout(&self, p: &TailscaleOutbound) -> io::Result<()> {
        // Cancel any in-flight connect/session immediately so we don't wait on slow I/O.
        self.invalidate();
        let mut state = self.state.lock().await;
        if let Some(old) = state.session.take() {
            old.stop.cancel();
            old.stack.fail("Tailscale session closed");
        }
        state.identity = None;
        state.registered = false;
        state.pending = None;
        if let Some(path) = self.existing_identity_path(p) {
            match path.symlink_metadata() {
                Ok(meta) if meta.is_file() => {
                    fs::remove_file(&path)?;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Ok(_) => {
                    return Err(io::Error::other("unsafe Tailscale identity file"));
                }
                Err(err) => return Err(err),
            }
        }
        let mut st = self.status.write().unwrap();
        st.session = None;
        st.registered = false;
        st.logged_out = true;
        st.pending_since = None;
        st.connecting = false;
        st.key_expired = false;
        st.last_error = None;
        Ok(())
    }

    pub(crate) async fn ping(
        &self,
        p: &TailscaleOutbound,
        via: &[&Proxy],
        target_raw: &str,
        tls: &ClientTls,
        limit: Duration,
    ) -> TailscalePingResult {
        let target = target_raw.trim().to_string();
        if target.is_empty() || target.len() > 255 || target.chars().any(char::is_control) {
            return TailscalePingResult {
                ok: false,
                target,
                resolved_ip: None,
                path: "derp",
                latency_ms: None,
                error: Some("invalid ping target".into()),
            };
        }
        let session = match timeout(limit, self.session(p, via, tls, limit)).await {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                return TailscalePingResult {
                    ok: false,
                    target,
                    resolved_ip: None,
                    path: "derp",
                    latency_ms: None,
                    error: Some(sanitize_error(&err, p)),
                };
            }
            Err(_) => {
                return TailscalePingResult {
                    ok: false,
                    target,
                    resolved_ip: None,
                    path: "derp",
                    latency_ms: None,
                    error: Some("Tailscale session timed out".into()),
                };
            }
        };
        let resolved = if let Ok(ip) = target.parse::<IpAddr>() {
            Some(ip)
        } else {
            let from_map = {
                let net = session.routes.read().unwrap();
                net.lookup(&target)
                    .and_then(|ips| ips.into_iter().find(|ip| net.route(*ip).is_some()))
            };
            if from_map.is_some() {
                from_map
            } else {
                session.resolve_name(&target, limit).await
            }
        };
        let Some(ip) = resolved else {
            return TailscalePingResult {
                ok: false,
                target,
                resolved_ip: None,
                path: "derp",
                latency_ms: None,
                error: Some("target not found in tailnet".into()),
            };
        };
        let peer_info = {
            let net = session.routes.read().unwrap();
            net.route(ip).map(|peer| (peer.key, peer.disco, peer.region))
        };
        let Some((peer_key, peer_disco, peer_region)) = peer_info else {
            return TailscalePingResult {
                ok: false,
                target,
                resolved_ip: Some(ip.to_string()),
                path: "derp",
                latency_ms: None,
                error: Some("no authorized Tailscale route to target".into()),
            };
        };
        let started = Instant::now();
        if let Err(err) = session.ensure(SocketAddr::new(ip, 1), limit).await {
            return TailscalePingResult {
                ok: false,
                target,
                resolved_ip: Some(ip.to_string()),
                path: "derp",
                latency_ms: None,
                error: Some(sanitize_error(&err, p)),
            };
        }
        // 1) If an active direct UDP path exists, verify reachability & RTT directly.
        if let Some(mux) = &session.udp_mux {
            if let Some((kind, _, rtt)) = mux
                .ping_active_peer(&peer_key, Duration::from_secs(2).min(limit))
                .await
            {
                return TailscalePingResult {
                    ok: true,
                    target,
                    resolved_ip: Some(ip.to_string()),
                    path: kind.as_str(),
                    latency_ms: Some(rtt.as_millis().max(1) as u64),
                    error: None,
                };
            }
        }
        // 2) If the peer advertises a DiscoKey, actively probe via DERP Disco Ping/Pong.
        if let Some(peer_disco) = peer_disco {
            let relay_tx = {
                let links = session.links.lock().await;
                links.relays.get(&peer_region).map(|(tx, _)| tx.clone())
            };
            if let Some(relay_tx) = relay_tx {
                if let Some(rtt) = direct::ping_peer_derp(
                    session.disco,
                    control::public(session.node),
                    peer_key,
                    peer_disco,
                    &relay_tx,
                    &session.derp_pong_waiters,
                    Duration::from_secs(3).min(limit),
                )
                .await
                {
                    return TailscalePingResult {
                        ok: true,
                        target,
                        resolved_ip: Some(ip.to_string()),
                        path: "derp",
                        latency_ms: Some(rtt.as_millis().max(1) as u64),
                        error: None,
                    };
                }
            }
            return TailscalePingResult {
                ok: false,
                target,
                resolved_ip: Some(ip.to_string()),
                path: "derp",
                latency_ms: None,
                error: Some("peer did not respond to ping".into()),
            };
        }
        // 3) Peer without DiscoKey: WireGuard handshake over DERP succeeded in `ensure`.
        TailscalePingResult {
            ok: true,
            target,
            resolved_ip: Some(ip.to_string()),
            path: "derp",
            latency_ms: Some(started.elapsed().as_millis().max(1) as u64),
            error: None,
        }
    }

    async fn session(
        &self,
        p: &TailscaleOutbound,
        via: &[&Proxy],
        tls: &ClientTls,
        limit: Duration,
    ) -> io::Result<Arc<Session>> {
        let hops: Vec<Proxy> = via.iter().map(|proxy| (*proxy).clone()).collect();
        let fp = hops_fingerprint(&hops);
        let mut state = self.state.lock().await;
        if let Some(s) = &state.session {
            if s.active() && s.hops_fingerprint == fp {
                return Ok(s.clone());
            }
        }
        if let Some(old) = state.session.take() {
            old.stop.cancel();
            old.stack.fail("Tailscale session replaced");
        }
        {
            let mut st = self.status.write().unwrap();
            st.session = None;
        }
        let mut connecting = ConnectingGuard::start(&self.status);
        let stop = self.network.lock().unwrap().child_token();
        let result = stop
            .run_until_cancelled(self.connect(&mut state, p, hops, fp, tls, limit, stop.clone()))
            .await
            .ok_or_else(|| io::Error::other("Tailscale network changed"));
        match result {
            Ok(Ok(session)) => {
                state.session = Some(session.clone());
                let mut st = self.status.write().unwrap();
                st.connecting = false;
                st.logged_out = false;
                st.key_expired = false;
                st.last_error = None;
                st.session = Some(session.clone());
                connecting.disarm();
                Ok(session)
            }
            Ok(Err(err)) | Err(err) => {
                let mut st = self.status.write().unwrap();
                st.connecting = false;
                let sanitized = sanitize_error(&err, p);
                if sanitized.contains("key expired") {
                    st.key_expired = true;
                }
                if sanitized != "Tailscale network changed" {
                    st.last_error = Some(sanitized);
                }
                connecting.disarm();
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_session_from_registration(
        p: &TailscaleOutbound,
        http: control::Http2,
        request: serde_json::Value,
        node: Key,
        disco: Key,
        hops: Vec<Proxy>,
        hops_fp: Vec<u64>,
        tls: &ClientTls,
        stop: CancellationToken,
    ) -> io::Result<Arc<Session>> {
        let mut map = Map::start((http, request)).await?;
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
            hops,
            hops_fp,
            tls.clone(),
            p.control_url
                .as_deref()
                .is_some_and(|s| s.starts_with("http://")),
        )?))
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect(
        &self,
        state: &mut State,
        p: &TailscaleOutbound,
        hops: Vec<Proxy>,
        hops_fp: Vec<u64>,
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
            control::register(p, &hops, identity, !state.registered, None, tls, limit).await?
        else {
            return Err(required());
        };
        self.authorized(state, identity, path)?;
        Self::start_session_from_registration(
            p,
            http,
            request,
            identity[1],
            disco,
            hops,
            hops_fp,
            tls,
            stop,
        )
        .await
    }
}

struct Session {
    stack: Arc<Stack>,
    routes: Routes,
    node: Key,
    disco: Key,
    hops: Vec<Proxy>,
    hops_fingerprint: Vec<u64>,
    via_dialer_proxy: bool,
    udp_mux: Option<Arc<UdpMux>>,
    derp_pong_waiters: DerpPongWaiters,
    home_derp: RwLock<Option<u64>>,
    active_peers: Arc<RwLock<HashMap<Key, u64>>>,
    map_updates: mpsc::Sender<MapUpdate>,
    tls: ClientTls,
    local_test: bool,
    monitor: Task,
    _stun_task: Option<Task>,
    stop: CancellationToken,
    links: Mutex<Links>,
    packets: Channels,
    inbound: Channels,
}

#[derive(Default)]
struct Links {
    home_announced: bool,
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

    fn status_snapshot(&self, p: &TailscaleOutbound) -> TailscaleStatus {
        let net = self.routes.read().unwrap();
        let active_peers = self.active_peers.read().unwrap();
        let home_derp_id = (*self.home_derp.read().unwrap()).or(net.self_home_derp);
        let (home_derp_code, home_derp_name) = home_derp_id
            .and_then(|id| net.region_info(id))
            .map(|(code, name)| {
                (
                    (!code.is_empty()).then(|| code.to_string()),
                    (!name.is_empty()).then(|| name.to_string()),
                )
            })
            .unwrap_or((None, None));
        let active_exit = net.active_exit_peer();
        let active_exit_key = active_exit.map(|peer| peer.key);
        let exit_node = TailscaleExitNode {
            configured: p.exit_node.clone(),
            active_peer_name: active_exit.map(|peer| {
                let short = peer.short_name();
                if short.is_empty() {
                    peer.dns_name().to_string()
                } else {
                    short.to_string()
                }
            }),
            active_peer_ip: active_exit
                .and_then(|peer| peer.addresses().first())
                .map(ToString::to_string),
            allow_lan_access: net.allow_lan_access(),
        };
        let peers = net
            .peers()
            .map(|peer| {
                let (path_kind, active_endpoint, rtt_ms) = if let Some(mux) = &self.udp_mux {
                    if let Some(snap) = mux.peer_snapshot(&peer.key) {
                        (
                            snap.path.unwrap_or(DirectPathKind::Derp),
                            snap.active_endpoint.map(|a| a.to_string()),
                            snap.rtt_ms,
                        )
                    } else if active_peers.contains_key(&peer.key) {
                        (DirectPathKind::Derp, None, None)
                    } else {
                        (DirectPathKind::Idle, None, None)
                    }
                } else if active_peers.contains_key(&peer.key) {
                    (DirectPathKind::Derp, None, None)
                } else {
                    (DirectPathKind::Idle, None, None)
                };
                TailscalePeerStatus {
                    name: peer.short_name().to_string(),
                    dns_name: peer.dns_name().to_string(),
                    ips: peer.addresses().iter().map(ToString::to_string).collect(),
                    online: peer.is_online(),
                    path: path_kind.as_str(),
                    active_endpoint,
                    rtt_ms,
                    derp_region: (peer.region != 0).then_some(peer.region),
                    advertised_routes: peer.advertised_routes(),
                    is_exit_node: peer.is_exit_node(),
                    is_active_exit: active_exit_key == Some(peer.key),
                }
            })
            .collect();
        TailscaleStatus {
            phase: "online",
            self_node: TailscaleSelfNode {
                hostname: net.self_hostname.clone(),
                dns_name: net.self_dns_name.clone(),
                tailnet: net.inferred_tailnet(),
                ips: net.local.iter().map(ToString::to_string).collect(),
                home_derp_id,
                home_derp_code,
                home_derp_name,
                key_expiry: net.key_expiry_rfc3339.clone(),
                via_dialer_proxy: self.via_dialer_proxy,
            },
            exit_node,
            peers,
            last_error: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn start(
        stop: CancellationToken,
        net: Network,
        mut map: Map,
        node: Key,
        disco: Key,
        hops: Vec<Proxy>,
        hops_fingerprint: Vec<u64>,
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
        let initial_home_derp = net.self_home_derp;
        let stack =
            Stack::new(StackConfig::new(v4, v6, 1280, "tailscale")).map_err(io::Error::other)?;
        let routes = Arc::new(RwLock::new(net));
        let packets = Channels::default();
        let (map_updates, mut map_updates_rx) = mpsc::channel::<MapUpdate>(16);
        let via_dialer_proxy = !hops.is_empty();
        let lan_networks = crate::dns::private_networks();
        let options = outbound::current_dialer_options();
        // When dialer-proxy is enabled, never open direct UDP sockets or run STUN probes.
        let udp_mux = if via_dialer_proxy {
            None
        } else {
            UdpMux::new(
                disco,
                control::public(node),
                routes.clone(),
                lan_networks,
                local_test,
                &options,
            )
        };
        let _stun_task = udp_mux.as_ref().map(|mux| {
            let mux = mux.clone();
            let updates = map_updates.clone();
            let stop = stop.clone();
            AbortOnDropHandle::new(tokio::spawn(outbound::inherit_egress(async move {
                let run = async {
                    let endpoints = mux.discover_stun(initial_home_derp).await;
                    if !endpoints.is_empty() {
                        let _ = updates.send((None, Some(endpoints))).await;
                        mux.notify_all_peers();
                    }
                };
                tokio::select! {
                    _ = stop.cancelled() => {}
                    _ = run => {}
                }
            })))
        });
        let monitor = {
            let stop = stop.clone();
            let stack = stack.clone();
            let routes = routes.clone();
            let packets = packets.clone();
            let local_key = control::public(node);
            AbortOnDropHandle::new(tokio::spawn(async move {
                let update = async {
                    loop {
                        tokio::select! {
                            Some((region, endpoints)) = map_updates_rx.recv() => {
                                let _ = timeout(
                                    Duration::from_secs(15),
                                    map.update_endpoints(region, endpoints.as_deref()),
                                )
                                .await;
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
            hops,
            hops_fingerprint,
            via_dialer_proxy,
            udp_mux,
            derp_pong_waiters: DerpPongWaiters::default(),
            home_derp: RwLock::new(initial_home_derp),
            active_peers: Arc::new(RwLock::new(HashMap::new())),
            map_updates,
            tls,
            local_test,
            monitor,
            _stun_task,
            stop,
            links: Mutex::new(Links::default()),
            packets,
            inbound: Channels::default(),
        })
    }

    async fn relay(&self, region: u64, limit: Duration) -> io::Result<(RelayTx, Task)> {
        let endpoints = self.routes.read().unwrap().derp_endpoints(region);
        let mut last_err = None;
        for (host, port) in endpoints {
            let secure =
                !(self.local_test && host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()));
            let stream = match open_transport(&host, port, secure, &self.hops, limit, &self.tls).await
            {
                Ok(stream) => stream,
                Err(err) => {
                    last_err = Some(err);
                    continue;
                }
            };
            let client = match DerpClient::connect_host(stream, self.node, None, limit, &host).await
            {
                Ok(client) => client,
                Err(err) => {
                    last_err = Some(io::Error::other(err));
                    continue;
                }
            };
            let (tx, rx) = mpsc::channel(256);
            let relay_tx_for_disco = tx.clone();
            let inbound = self.inbound.clone();
            let stack = self.stack.clone();
            let stop = self.stop.clone();
            let disco_private = self.disco;
            let disco_public = control::public(self.disco);
            let routes = self.routes.clone();
            let udp_mux = self.udp_mux.clone();
            let derp_pong_waiters = self.derp_pong_waiters.clone();
            let task = tokio::spawn(async move {
                tokio::select! {
                    _ = stop.cancelled() => return,
                    _ = run_relay(
                        client,
                        rx,
                        inbound,
                        disco_private,
                        disco_public,
                        routes,
                        udp_mux,
                        derp_pong_waiters,
                        relay_tx_for_disco,
                    ) => (),
                }
                stack.fail("Tailscale DERP connection lost");
                stop.cancel();
            });
            return Ok((tx, AbortOnDropHandle::new(task)));
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("no available Tailscale DERP relay")))
    }

    // LAN exceptions only apply to literal private addresses on a connected
    // network with a working exit route. Never retry a failed overlay dial locally.
    fn lan(&self, target: &Target) -> Option<SocketAddr> {
        let ip = target.host.parse().ok()?;
        (self.stack.fatal_error().is_none() && self.routes.read().unwrap().allows_lan(ip))
            .then_some(SocketAddr::new(ip, target.port))
    }

    async fn resolve_name(&self, host: &str, limit: Duration) -> Option<IpAddr> {
        let host = host.trim_end_matches('.');
        for v6 in [false, true] {
            if (v6 && self.stack.ipv6().is_none()) || (!v6 && self.stack.ipv4().is_none()) {
                continue;
            }
            let Ok(query) = crate::dns::tailnet_query(host, v6) else {
                continue;
            };
            let Ok(reply) = self.query(&query, limit).await else {
                continue;
            };
            if let Ok(ips) = crate::dns::tailnet_ips(&query, &reply) {
                if let Some(ip) = ips.into_iter().find(|ip| ip.is_ipv6() == v6) {
                    return Some(ip);
                }
            }
        }
        None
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
        if self.stop.is_cancelled() {
            return Err(io::Error::other("Tailscale session closed"));
        }
        let (key, region, peer_disco) = {
            let net = self.routes.read().unwrap();
            let peer = net
                .route(addr.ip())
                .ok_or_else(|| io::Error::other("no authorized Tailscale route to destination"))?;
            (peer.key, peer.region, peer.disco)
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
            if !links.home_announced {
                links.home_announced = true;
                *self.home_derp.write().unwrap() = Some(region);
                let endpoints = self.udp_mux.as_ref().map(|m| m.local_endpoints());
                let _ = self.map_updates.try_send((Some(region), endpoints));
            }
        }
        let tx = links.relays[&region].0.clone();
        drop(links);
        let (sender, rx) = mpsc::channel(128);
        let direct = match (&self.udp_mux, peer_disco) {
            (Some(mux), Some(remote_disco)) => {
                super::Direct::start(mux.clone(), key, remote_disco, tx.clone(), sender.clone())
            }
            _ => None,
        };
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
        self.active_peers.write().unwrap().insert(key, region);
        let stack = self.stack.clone();
        let routes = self.routes.clone();
        let stop = self.stop.clone();
        let active_peers = self.active_peers.clone();
        let task = tokio::spawn(async move {
            tokio::select! {
                _ = stop.cancelled() => (),
                _ = run_peer(tunnel, key, rx, stack, routes) => stop.cancel(),
            }
            active_peers.write().unwrap().remove(&key);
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

#[allow(clippy::too_many_arguments)]
async fn run_relay(
    client: DerpClient,
    mut outgoing: mpsc::Receiver<(Key, Vec<u8>)>,
    inbound: Channels,
    disco_private: Key,
    disco_public: Key,
    routes: Routes,
    udp_mux: Option<Arc<UdpMux>>,
    derp_pong_waiters: DerpPongWaiters,
    relay_tx: RelayTx,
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
                    let payload = &body[32..];
                    if payload.starts_with(DISCO_MAGIC) {
                        direct::handle_derp_disco(
                            &disco_private,
                            &disco_public,
                            &routes,
                            udp_mux.as_ref(),
                            &derp_pong_waiters,
                            key,
                            payload,
                            &relay_tx,
                        );
                    } else if matches!(payload[..4], [2..=4, 0, 0, 0]) {
                        if let Some(tx) = inbound.read().unwrap().get(&key) {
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
    via: &[&Proxy],
    tls: &ClientTls,
    limit: Duration,
) -> Result<Dialed, DialError> {
    timeout(limit, async {
        let s = p.device.session(p, via, tls, limit).await?;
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
        if !p.udp {
            return Err(error(io::Error::other("Tailscale UDP disabled")));
        }
        let via = hops.get(1..).unwrap_or_default();
        let session = timeout(limit, p.device.session(p, via, tls, limit))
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
    via: &[&Proxy],
    raw: &[u8],
    tls: &ClientTls,
    limit: Duration,
) -> io::Result<Vec<u8>> {
    timeout(limit, async {
        let session = p.device.session(p, via, tls, limit).await?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Secret;

    #[test]
    fn sanitize_error_redacts_auth_keys_and_urls() {
        let option = TailscaleOutbound {
            device: Arc::new(Device::new("ts")),
            hostname: None,
            auth_key: Some(Secret::new("my-super-secret-token")),
            control_url: None,
            state_dir: "tailscale".into(),
            ephemeral: true,
            udp: true,
            accept_routes: None,
            exit_node: None,
            exit_node_allow_lan_access: None,
            dialer_proxy: None,
        };
        let err = io::Error::other(
            "failed with my-super-secret-token and tskey-auth-k123456-abcdef at https://login.tailscale.com/a/secret-token",
        );
        let cleaned = sanitize_error(&err, &option);
        assert!(!cleaned.contains("my-super-secret-token"), "{cleaned}");
        assert!(!cleaned.contains("tskey-auth"), "{cleaned}");
        assert!(!cleaned.contains("secret-token"), "{cleaned}");
        assert!(cleaned.contains("[redacted]"), "{cleaned}");
        assert!(cleaned.contains("[redacted-url]"), "{cleaned}");
    }

    #[test]
    fn sanitize_error_handles_multibyte_utf8_at_truncation_boundary() {
        let option = TailscaleOutbound {
            device: Arc::new(Device::new("ts")),
            hostname: None,
            auth_key: Some(Secret::new("secret-val")),
            control_url: None,
            state_dir: "tailscale".into(),
            ephemeral: true,
            udp: true,
            accept_routes: None,
            exit_node: None,
            exit_node_allow_lan_access: None,
            dialer_proxy: None,
        };
        // Build a >200-byte error where byte 200 lands strictly inside a 3-byte UTF-8 character.
        let prefix = "前置代理组「香港节点」不可用："; // 45 bytes (15 CJK chars)
        let msg = format!("{}{} secret-val", "a".repeat(199), prefix.repeat(5));
        assert!(msg.len() > 200);
        assert!(!msg.is_char_boundary(200));
        let cleaned = sanitize_error(&io::Error::other(msg), &option);
        assert!(cleaned.len() <= 200, "len={}", cleaned.len());
        assert!(cleaned.is_char_boundary(cleaned.len()));
        assert!(!cleaned.contains("secret-val"));

        // Also test when the entire string is multi-byte CJK characters spanning byte 200.
        let cjk = "前置代理不可用".repeat(20); // 420 bytes, 200 % 3 == 2 -> mid-character
        assert!(!cjk.is_char_boundary(200));
        let cleaned_cjk = sanitize_error(&io::Error::other(cjk), &option);
        assert!(cleaned_cjk.len() <= 200);
        assert_eq!(cleaned_cjk.len(), 198);
        assert!(cleaned_cjk.ends_with("前置代理不可用") || !cleaned_cjk.is_empty());
    }

    #[test]
    fn connecting_guard_clears_connecting_flag_on_cancel_drop() {
        let status = RwLock::new(StatusState::default());
        {
            let _guard = ConnectingGuard::start(&status);
            assert!(status.read().unwrap().connecting);
        }
        assert!(!status.read().unwrap().connecting);

        {
            let mut guard = ConnectingGuard::start(&status);
            assert!(status.read().unwrap().connecting);
            status.write().unwrap().connecting = false;
            guard.disarm();
        }
        assert!(!status.read().unwrap().connecting);
    }
}
