//! SSH outbound (`adapter/outbound/ssh.go`).
//!
//! Each target uses a separate `direct-tcpip` channel on an authenticated
//! carrier for the selected route. The SSH carrier uses the shared dialer and
//! can traverse the configured dialer-proxy hops.

use std::borrow::Cow;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use russh::client;
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKey};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{watch, Mutex as AsyncMutex};
use tokio_util::sync::CancellationToken;

use super::ClientTls;
use super::{
    connect_tcp, connect_via_hops, handshake, BoxStream, DialError, DialSetup, Dialed, Target,
};
use crate::proxies::{Proxy, SshOutbound};

const MAX_ROUTES: usize = 4;
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

type Routes = lru::LruCache<Vec<u64>, Arc<Route>>;

#[derive(Default)]
pub(crate) struct SessionPool {
    routes: OnceLock<Mutex<Routes>>,
    retired: AtomicBool,
}

impl std::fmt::Debug for SessionPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionPool")
    }
}

impl PartialEq for SessionPool {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for SessionPool {}

impl SessionPool {
    fn route(&self, hops: &[&Proxy]) -> Result<Arc<Route>, DialError> {
        let routes = self.routes.get_or_init(|| {
            Mutex::new(lru::LruCache::new(
                std::num::NonZeroUsize::new(MAX_ROUTES).unwrap(),
            ))
        });
        let mut routes = routes.lock().unwrap_or_else(|error| error.into_inner());
        if self.retired.load(Ordering::Acquire) {
            return Err(error("outbound configuration was replaced"));
        }
        let key = hops.iter().map(|hop| hop.instance_id()).collect();
        Ok(routes
            .get_or_insert(key, || Arc::new(Route::default()))
            .clone())
    }

    pub(crate) fn invalidate(&self) {
        if let Some(routes) = self.routes.get() {
            let mut routes = routes.lock().unwrap_or_else(|error| error.into_inner());
            for (_, route) in routes.iter() {
                route.cancel.cancel();
            }
            routes.clear();
        }
    }

    pub(crate) fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        self.invalidate();
    }
}

#[derive(Default)]
struct Route {
    cached: AsyncMutex<Option<Arc<Session>>>,
    cancel: CancellationToken,
}

impl Drop for Route {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

struct Session {
    handle: client::Handle<Handler>,
    server: SocketAddr,
    active: AtomicUsize,
    activity: watch::Sender<()>,
    idle_cancel: CancellationToken,
}

struct Lease(Arc<Session>);

impl Lease {
    fn new(session: &Arc<Session>) -> Self {
        if session.active.fetch_add(1, Ordering::AcqRel) == 0 {
            session.activity.send_replace(());
        }
        Self(session.clone())
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if self.0.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.activity.send_replace(());
        }
    }
}

fn expire_idle(route: &Arc<Route>, session: &Arc<Session>) {
    let route_ref = Arc::downgrade(route);
    let cancel = session.idle_cancel.clone();
    let session = session.clone();
    let mut activity = session.activity.subscribe();
    tokio::spawn(async move {
        loop {
            activity.borrow_and_update();
            if session.active.load(Ordering::Acquire) != 0 {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = activity.changed() => continue,
                }
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                _ = activity.changed() => continue,
                _ = tokio::time::sleep(IDLE_TIMEOUT) => {}
            }
            let Some(route) = route_ref.upgrade() else {
                return;
            };
            let mut cached = route.cached.lock().await;
            if !cached
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &session))
            {
                return;
            }
            if session.active.load(Ordering::Acquire) == 0
                && !activity.has_changed().unwrap_or(true)
            {
                cached.take();
                return;
            }
        }
    });
}

/// Client handler: accepts any host key when the configuration pins none,
/// otherwise requires a byte-identical `key_data` match with one of the
/// authorized keys.
struct Handler {
    host_keys: Vec<PublicKey>,
}

impl client::Handler for Handler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        if self.host_keys.is_empty() {
            return Ok(true);
        }
        Ok(self
            .host_keys
            .iter()
            .any(|expected| expected.key_data() == server_public_key.key_data()))
    }
}

/// A `direct-tcpip` channel kept alive by its owning client handle.
struct SshStream {
    inner: russh::ChannelStream<client::Msg>,
    _session: Lease,
}

impl AsyncRead for SshStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for SshStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn error(message: impl std::fmt::Display) -> DialError {
    handshake("ssh", io::Error::other(message.to_string()))
}

fn load_private_key(option: &SshOutbound) -> Result<PrivateKey, DialError> {
    let pem = option
        .private_key
        .as_ref()
        .expect("caller checked private_key");
    let parsed = PrivateKey::from_openssh(pem.expose().as_bytes())
        .map_err(|e| error(format!("private key: {e}")))?;
    if parsed.is_encrypted() {
        let passphrase = option
            .private_key_passphrase
            .as_ref()
            .ok_or_else(|| error("private key is encrypted but no passphrase is configured"))?;
        parsed
            .decrypt(passphrase.expose().as_bytes())
            .map_err(|e| error(format!("private key passphrase: {e}")))
    } else {
        Ok(parsed)
    }
}

pub async fn dial(option: &SshOutbound, target: &Target) -> Result<Dialed, DialError> {
    dial_on_route(option, target, &[], || async {
        let tcp = connect_tcp(&option.server, option.port).await?;
        let server = tcp
            .peer_addr()
            .map_err(|e| error(format!("peer address: {e}")))?;
        Ok((Box::new(tcp) as BoxStream, server))
    })
    .await
}

pub(super) async fn dial_via(
    option: &SshOutbound,
    target: &Target,
    hops: &[&Proxy],
    timeout: Duration,
    tls: &ClientTls,
) -> Result<Dialed, DialError> {
    let destination = Target {
        host: option.server.clone(),
        port: option.port,
    };
    let server = option.server.parse().map_or_else(
        |_| super::peer_of(hops[0]),
        |ip| SocketAddr::new(ip, option.port),
    );
    dial_on_route(option, target, hops, || async {
        let stream = Box::pin(connect_via_hops(hops, &destination, timeout, tls)).await?;
        Ok((stream, server))
    })
    .await
}

async fn dial_on_route<F, Transport>(
    option: &SshOutbound,
    target: &Target,
    hops: &[&Proxy],
    open_transport: F,
) -> Result<Dialed, DialError>
where
    F: Fn() -> Transport,
    Transport: Future<Output = Result<(BoxStream, SocketAddr), DialError>>,
{
    let route = option.pool.route(hops)?;
    let dial = async {
        let mut retry = true;
        loop {
            let (lease, reused) = {
                let mut cached = route.cached.lock().await;
                if let Some(session) = cached
                    .as_ref()
                    .filter(|session| !session.handle.is_closed())
                {
                    (Lease::new(session), true)
                } else {
                    if let Some(old) = cached.take() {
                        old.idle_cancel.cancel();
                    }
                    let (stream, server) = open_transport().await?;
                    let session =
                        connect(option, stream, server, route.cancel.child_token()).await?;
                    let lease = Lease::new(&session);
                    expire_idle(&route, &session);
                    *cached = Some(session);
                    (lease, false)
                }
            };
            let session = &lease.0;
            let result = session
                .handle
                .channel_open_direct_tcpip(
                    target.host.clone(),
                    u32::from(target.port),
                    "127.0.0.1",
                    0,
                )
                .await;
            match result {
                Ok(channel) => {
                    let server = session.server;
                    let stream = Box::new(SshStream {
                        inner: channel.into_stream(),
                        _session: lease,
                    });
                    let setup = if reused {
                        DialSetup::Reused
                    } else {
                        DialSetup::Fresh
                    };
                    return Ok(Dialed {
                        stream,
                        server,
                        setup,
                    });
                }
                Err(cause)
                    if retry && reused && !matches!(cause, russh::Error::ChannelOpenFailure(_)) =>
                {
                    let mut cached = route.cached.lock().await;
                    if cached
                        .as_ref()
                        .is_some_and(|current| Arc::ptr_eq(current, session))
                    {
                        cached.take();
                        session.idle_cancel.cancel();
                    }
                    retry = false;
                    // A channel was never delivered to the caller, so no
                    // application data can be replayed by opening a new one.
                }
                Err(cause) => {
                    return Err(error(format!(
                        "direct-tcpip {}: {cause}",
                        target.authority()
                    )))
                }
            }
        }
    };
    tokio::select! {
        biased;
        _ = route.cancel.cancelled() => Err(error("SSH route changed")),
        result = dial => result,
    }
}

async fn connect(
    option: &SshOutbound,
    stream: BoxStream,
    server: SocketAddr,
    idle_cancel: CancellationToken,
) -> Result<Arc<Session>, DialError> {
    let mut preferred = russh::Preferred::default();
    if !option.host_key_algorithms.is_empty() {
        use std::str::FromStr;
        let mut algorithms = Vec::with_capacity(option.host_key_algorithms.len());
        for name in &option.host_key_algorithms {
            algorithms.push(
                russh::keys::Algorithm::from_str(name)
                    .map_err(|e| error(format!("host-key-algorithms '{name}': {e}")))?,
            );
        }
        preferred.key = Cow::Owned(algorithms);
    }
    let config = client::Config {
        client_id: russh::SshId::Standard("SSH-2.0-OpenSSH_8.9".to_string()),
        preferred,
        nodelay: true,
        ..client::Config::default()
    };
    let mut host_keys = Vec::with_capacity(option.host_key.len());
    for line in &option.host_key {
        host_keys.push(
            PublicKey::from_openssh(line).map_err(|e| error(format!("host-key '{line}': {e}")))?,
        );
    }
    let handler = Handler { host_keys };
    let mut session = client::connect_stream(Arc::new(config), stream, handler)
        .await
        .map_err(|e| error(format!("connect: {e}")))?;

    let mut authenticated = false;
    if option.private_key.is_some() {
        let key = Arc::new(load_private_key(option)?);
        let hash = session
            .best_supported_rsa_hash()
            .await
            .map_err(|e| error(format!("rsa hash negotiation: {e}")))?
            .flatten();
        let result = session
            .authenticate_publickey(
                option.username.clone(),
                PrivateKeyWithHashAlg::new(key, hash),
            )
            .await
            .map_err(|e| error(format!("publickey authentication: {e}")))?;
        if !result.success() {
            return Err(error("publickey authentication was rejected by the server"));
        }
        authenticated = true;
    }
    if !authenticated {
        if let Some(password) = &option.password {
            let result = session
                .authenticate_password(option.username.clone(), password.expose().to_string())
                .await
                .map_err(|e| error(format!("password authentication: {e}")))?;
            if !result.success() {
                return Err(error("password authentication was rejected by the server"));
            }
        } else {
            let result = session
                .authenticate_none(option.username.clone())
                .await
                .map_err(|e| error(format!("none authentication: {e}")))?;
            if !result.success() {
                return Err(error("no authentication method was accepted"));
            }
        }
    }

    Ok(Arc::new(Session {
        handle: session,
        server,
        active: AtomicUsize::new(0),
        activity: watch::Sender::new(()),
        idle_cancel,
    }))
}
