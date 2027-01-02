//! RESTful control API (T25): the subset of Mihomo's external-controller that
//! Billow consumes, with the pinned response shapes and status codes.
//!
//! The server speaks HTTP/1.1 over TCP (`external-controller`), a Unix socket
//! (`external-controller-unix`). The TLS listener negotiates HTTP/2 or HTTP/1.1
//! using the top-level `tls.certificate`/`tls.private-key`. Authentication, CORS,
//! streaming (`/logs`, `/traffic`, `/memory`) and WebSocket upgrades follow
//! the pinned `hub/route` handlers. A reload swaps the live runtime generation
//! (see `engine::ControlCore`); the previous one is released by its last
//! session, so no rule/provider/DNS object leaks across reloads.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::broadcast;

use crate::config::{Action, ControllerConfig, Matcher, NetworkKind, ProviderVehicle};
use crate::engine::{ControlCore, Kernel, OpenConnection, RuntimeSnapshot, VERSION};
use crate::provider::ProxyProviderSnapshot;
use crate::proxies::Proxy;
use crate::rules::Target;

mod http2;
mod memory;
#[cfg(windows)]
mod pipe;
mod storage;
mod ui;

pub use crate::logging::{LogBus, LogRecord};
use crate::logging::LogLevel;

type BoxConn = Box<dyn ConnIo>;

trait ConnIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ConnIo for T {}

/// One bound controller listener set. `stop` closes every accept loop and the
/// connection tasks; `Kernel::stop` joins the threads before the supervisor.
pub struct Controller {
    stops: Vec<tokio::sync::watch::Sender<bool>>,
    threads: Vec<std::thread::JoinHandle<()>>,
    unix_path: Option<PathBuf>,
}

impl Controller {
    /// Starts every configured listener. A listener that cannot bind is logged
    /// and skipped (pinned `hub/route.start*` logs `External controller listen
    /// error` and returns without failing the process); the mixed inbound and
    /// the other listeners keep running.
    pub(crate) fn start(
        kernel: &Kernel,
        handle: &tokio::runtime::Handle,
        updates: tokio::sync::watch::Receiver<TcpControllers>,
    ) -> Option<Controller> {
        let core = kernel.control();
        let runtime = core.runtime.snapshot();
        let config = runtime.config.controller.clone();
        let state = Arc::new(ControlState {
            core: core.clone(),
            traffic_clock: Instant::now(),
            ui_update: tokio::sync::Mutex::new(()),
            h2_request_bytes: tokio::sync::Semaphore::new(MAX_REQUEST_BODY_BYTES),
            storage: Arc::new(storage::Storage::load(
                core.options.cache_dir.as_ref().map(|dir| dir.join("controller-storage.json")),
            )),
        });
        let mut controller = Controller {
            stops: Vec::new(),
            threads: Vec::new(),
            unix_path: None,
        };
        let _runtime = handle.enter();
        if let Ok(listeners) = TcpControllers::prepare(&runtime.config, &core, &TcpControllers::default(), true) {
            core.controller_updates.send_replace(listeners);
        }
        handle.spawn(accept_tcp(updates, state.clone()));
        #[cfg(unix)]
        if let Some(path) = &config.external_controller_unix {
            match bind_unix(path) {
                Ok(listener) => {
                    let stop = spawn_unix(state.clone(), listener, &mut controller.threads);
                    controller.stops.push(stop);
                    controller.unix_path = Some(path.clone());
                    core.log_bus.publish(
                        "info",
                        format!("RESTful API unix listening at: {}", path.display()),
                    );
                }
                Err(error) => {
                    tracing::error!(
                        "External controller unix listen error at {}: {error}",
                        path.display()
                    );
                    core.log_bus.publish(
                        "error",
                        format!(
                            "External controller unix listen error at {}: {error}",
                            path.display()
                        ),
                    );
                }
            }
        }
        #[cfg(not(unix))]
        if config.external_controller_unix.is_some() {
            tracing::warn!(
                "external-controller-unix is configured but Unix sockets are not available on this platform; no unix listener is started"
            );
        }
        #[cfg(windows)]
        if let Some(name) = config.external_controller_pipe {
            match pipe::spawn(name, state) {
                Ok((stop, thread)) => {
                    controller.stops.push(stop);
                    controller.threads.push(thread);
                }
                Err(error) => tracing::error!("External controller pipe thread failed: {error}"),
            }
        }
        Some(controller)
    }

    /// Configured Unix socket path.
    pub(crate) fn unix_path(&self) -> Option<&std::path::Path> {
        self.unix_path.as_deref()
    }

    pub fn stop(&mut self) {
        for stop in &self.stops {
            let _ = stop.send(true);
        }
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        self.stops.clear();
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        self.stop();
    }
}

struct ControlState {
    core: Arc<ControlCore>,
    traffic_clock: Instant,
    ui_update: tokio::sync::Mutex<()>,
    storage: Arc<storage::Storage>,
    h2_request_bytes: tokio::sync::Semaphore,
}

const MAX_REQUEST_BODY_BYTES: usize = 32 * 1024 * 1024;

fn bind_tcp(spec: &str, routing_mark: isize, options: crate::inbound_tcp::Options) -> io::Result<std::net::TcpListener> {
    use std::net::ToSocketAddrs;
    let bind = |addr| crate::inbound_tcp::bind(addr, routing_mark as u32, options);
    // Pinned passes the string straight to `net.Listen("tcp", addr)`, so a
    // hostless `:9090` binds every interface (`[::]` with the platform's
    // dual-stack default). `to_socket_addrs` rejects that form, so resolve it
    // explicitly and fall back to IPv4 wildcard where IPv6 is unavailable.
    if let Some(port) = spec.strip_prefix(':') {
        let port: u16 = port.parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("external-controller '{spec}' has an invalid port"),
            )
        })?;
        bind((std::net::Ipv6Addr::UNSPECIFIED, port).into())
            .or_else(|_| bind((std::net::Ipv4Addr::UNSPECIFIED, port).into()))
    } else {
        let mut addrs = spec.to_socket_addrs()?;
        let addr = addrs.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("external-controller '{spec}' resolved to no address"),
            )
        })?;
        bind(addr)
    }
}

#[cfg(unix)]
fn bind_unix(path: &std::path::Path) -> io::Result<std::os::unix::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() && !dir.exists() {
            std::fs::create_dir_all(dir)?;
        }
    }
    // Pinned unlinks a stale socket path before binding.
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666));
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn build_tls_config(
    config: &ControllerConfig,
    core: &ControlCore,
) -> Option<Arc<rustls::ServerConfig>> {
    let cert = config.certificate.as_ref()?;
    let key = config.private_key.as_ref()?;
    let mut cert_reader = std::io::BufReader::new(cert.as_slice());
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .filter_map(Result::ok)
        .collect();
    if certs.is_empty() {
        core.log_bus
            .publish("error", "External controller tls: tls.certificate has no PEM certificate");
        return None;
    }
    let mut key_reader = std::io::BufReader::new(key.as_slice());
    let private_key = match rustls_pemfile::private_key(&mut key_reader) {
        Ok(Some(key)) => key,
        _ => {
            core.log_bus.publish(
                "error",
                "External controller tls: tls.private-key is not a PEM private key",
            );
            return None;
        }
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = match crate::server_tls::client_policy(
        config.client_auth, &config.client_auth_cert, &core.base_dir, provider.clone(),
    ) {
        Ok(policy) => policy.verifier,
        Err(error) => {
            core.log_bus.publish("error", format!("External controller TLS client authentication: {error}"));
            return None;
        }
    };
    match rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .ok()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, private_key)
    {
        Ok(mut server) => {
            server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Some(Arc::new(server))
        }
        Err(error) => {
            core.log_bus.publish(
                "error",
                format!("External controller tls certificate rejected: {error}"),
            );
            None
        }
    }
}

#[derive(Clone)]
struct TcpController {
    spec: String,
    listener: Arc<tokio::net::TcpListener>,
    tls: Option<Arc<rustls::ServerConfig>>,
}

#[derive(Clone, Default)]
pub(crate) struct TcpControllers {
    plain: Option<TcpController>,
    tls: Option<TcpController>,
}

impl TcpControllers {
    pub(crate) fn prepare(
        config: &crate::config::Config,
        core: &ControlCore,
        previous: &Self,
        startup: bool,
    ) -> Result<Self, crate::StartError> {
        let options = config.inbound_tcp;
        let config = &config.controller;
        let mut available = [previous.plain.as_ref(), previous.tls.as_ref()];
        let mut bind = |spec: &Option<String>, tls: Option<Arc<rustls::ServerConfig>>, secure| {
            let Some(spec) = spec else { return Ok(None) };
            let result = if secure && tls.is_none() {
                Err(io::Error::new(io::ErrorKind::InvalidInput, "missing or invalid controller TLS credentials"))
            } else {
                let existing = available.iter_mut().find(|entry| {
                    entry.is_some_and(|old| old.spec == *spec || (
                        cfg!(any(target_os = "ios", all(target_os = "macos", feature = "ios-vpn"))) && old.listener.local_addr().ok()
                            .is_some_and(|addr| spec.parse::<SocketAddr>().ok() == Some(addr))
                    ))
                }).and_then(Option::take);
                let listener = if let Some(old) = existing {
                    // The pinned /configs reload leaves existing controller sockets alone.
                    Ok(old.listener.clone())
                } else {
                    let listener = bind_tcp(spec, config.routing_mark, options);
                    #[cfg(any(target_os = "ios", all(target_os = "macos", feature = "ios-vpn")))]
                    let listener = listener.or_else(|error| {
                        if startup && !secure && error.kind() == io::ErrorKind::AddrInUse
                            && spec.parse::<SocketAddr>().is_ok_and(|addr| addr.ip().is_loopback())
                        {
                            return bind_tcp("127.0.0.1:0", config.routing_mark, options);
                        }
                        Err(error)
                    });
                    listener.and_then(tokio::net::TcpListener::from_std).map(Arc::new)
                };
                listener.map(|listener| Some(TcpController { spec: spec.clone(), listener, tls }))
            };
            match result {
                Err(error) if startup => {
                    let message = format!("External controller listen error at {spec}: {error}");
                    tracing::error!("{message}");
                    core.log_bus.publish("error", message);
                    Ok(None)
                }
                Err(error) => Err(crate::StartError::Limits(format!("external controller at {spec}: {error}"))),
                Ok(entry) => Ok(entry),
            }
        };
        let plain = bind(&config.external_controller, None, false)?;
        let tls_config = config.external_controller_tls.as_ref().and_then(|_| build_tls_config(config, core));
        let tls = bind(&config.external_controller_tls, tls_config, true)?;
        Ok(Self { plain, tls })
    }

    pub(crate) fn addresses(&self) -> (Option<SocketAddr>, Option<SocketAddr>) {
        let addr = |entry: &Option<TcpController>| entry.as_ref().and_then(|entry| entry.listener.local_addr().ok());
        (addr(&self.plain), addr(&self.tls))
    }
}

#[cfg(unix)]
fn spawn_unix(
    state: Arc<ControlState>,
    listener: std::os::unix::net::UnixListener,
    threads: &mut Vec<std::thread::JoinHandle<()>>,
) -> tokio::sync::watch::Sender<bool> {
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let handle = std::thread::Builder::new()
        .name("billow-controller-unix".to_string())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    tracing::error!("controller runtime build failed: {error}");
                    return;
                }
            };
            runtime.block_on(async move {
                let listener = match tokio::net::UnixListener::from_std(listener) {
                    Ok(listener) => listener,
                    Err(error) => {
                        tracing::error!("controller unix listener adopt failed: {error}");
                        return;
                    }
                };
                accept_unix(listener, state, stop_rx).await;
            });
        });
    match handle {
        Ok(handle) => threads.push(handle),
        Err(error) => tracing::error!("controller thread spawn failed: {error}"),
    }
    stop_tx
}

async fn accept_controller(
    endpoint: Option<&TcpController>,
) -> io::Result<(tokio::net::TcpStream, Option<Arc<rustls::ServerConfig>>)> {
    let Some(endpoint) = endpoint else { return std::future::pending().await };
    endpoint.listener.accept().await.map(|(stream, _)| (stream, endpoint.tls.clone()))
}

async fn accept_tcp(
    mut updates: tokio::sync::watch::Receiver<TcpControllers>,
    state: Arc<ControlState>,
) {
    let mut listeners = updates.borrow_and_update().clone();
    let mut sessions = tokio::task::JoinSet::new();
    let mut dashboard = tokio::task::JoinSet::new();
    let mut dashboard_pending = ui::auto_enabled(&state.core.runtime.snapshot().config.controller);
    loop {
        if dashboard_pending && dashboard.is_empty() {
            dashboard_pending = false;
            let state = state.clone();
            dashboard.spawn(async move {
                if let Err(error) = ui::upgrade(&state, true).await {
                    tracing::warn!("external UI download failed: {error}");
                }
            });
        }
        let accepted = tokio::select! {
            biased;
            update = updates.changed() => {
                if update.is_err() { break; }
                listeners = updates.borrow_and_update().clone();
                dashboard_pending = ui::auto_enabled(&state.core.runtime.snapshot().config.controller);
                continue;
            }
            _ = dashboard.join_next(), if !dashboard.is_empty() => continue,
            _ = sessions.join_next(), if !sessions.is_empty() => continue,
            accepted = accept_controller(listeners.plain.as_ref()), if sessions.len() < 256 => accepted,
            accepted = accept_controller(listeners.tls.as_ref()), if sessions.len() < 256 => accepted,
        };
        let Ok((stream, tls)) = accepted else { continue };
        let local = stream.peer_addr().is_ok_and(|addr| addr.ip().to_canonical().is_loopback());
        let state = state.clone();
        sessions.spawn(async move {
            if let Some(config) = tls {
                let acceptor = tokio_rustls::TlsAcceptor::from(config);
                let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(15), acceptor.accept(stream)).await else {
                    return;
                };
                if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
                    http2::serve(stream, state, local).await;
                } else {
                    serve_connection(Box::new(stream), state, true, local).await;
                }
            } else {
                serve_connection(Box::new(stream), state, true, local).await;
            }
        });
    }
}

#[cfg(unix)]
async fn accept_unix(
    listener: tokio::net::UnixListener,
    state: Arc<ControlState>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            accepted = listener.accept() => {
                let Ok((stream, _peer)) = accepted else { continue };
                let state = state.clone();
                tokio::spawn(async move {
                    // Pinned starts the Unix router with an empty secret; the
                    // socket permission is the access control there.
                    serve_connection(Box::new(stream), state, false, true).await;
                });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP/1.1 framing
// ---------------------------------------------------------------------------

struct Request {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    fn query(&self, name: &str) -> Option<&str> {
        self.query.get(name).map(String::as_str)
    }

    fn is_websocket(&self) -> bool {
        self.header("upgrade")
            .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
    }
}

async fn serve_connection(mut conn: BoxConn, state: Arc<ControlState>, enforce_auth: bool, local: bool) {
    let mut request = match tokio::time::timeout(Duration::from_secs(15), read_request(&mut conn)).await
    {
        Ok(Ok(Some(request))) => request,
        Ok(Ok(None)) => return,
        Ok(Err(error)) => {
            let _ = write_simple(&mut conn, 400, "Bad Request", error.as_bytes()).await;
            return;
        }
        Err(_) => return,
    };
    match dispatch(&mut request, &state, enforce_auth, local).await {
        Dispatch::Reply(response) => write_response(&mut conn, &request, &state, response).await,
        Dispatch::Stream(kind) => run_stream(&mut conn, &request, &state, kind).await,
    }
}

async fn read_request(conn: &mut BoxConn) -> Result<Option<Request>, String> {
    let mut buffer = Vec::with_capacity(4096);
    let head_end;
    loop {
        if buffer.len() > 64 * 1024 {
            return Err("request head too large".to_string());
        }
        let mut chunk = [0u8; 4096];
        let read = conn
            .read(&mut chunk)
            .await
            .map_err(|e| format!("read failed: {e}"))?;
        if read == 0 {
            return Ok(None);
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(position) = find_subsequence(&buffer, b"\r\n\r\n") {
            head_end = position;
            break;
        }
    }
    let head = String::from_utf8_lossy(&buffer[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    if method.is_empty() || target.is_empty() {
        return Err("malformed request line".to_string());
    }
    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
    }
    let (path, query) = split_target(&target);
    let mut body = buffer[head_end + 4..].to_vec();
    if headers
        .get("transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
    {
        body = read_chunked(conn, body).await?;
    } else if let Some(length) = headers
        .get("content-length")
        .and_then(|value| value.trim().parse::<usize>().ok())
    {
        if length > MAX_REQUEST_BODY_BYTES {
            return Err("request body too large".to_string());
        }
        while body.len() < length {
            let mut chunk = [0u8; 8192];
            let read = conn
                .read(&mut chunk)
                .await
                .map_err(|e| format!("read body failed: {e}"))?;
            if read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..read]);
        }
        body.truncate(length);
    }
    Ok(Some(Request {
        method,
        path,
        query,
        headers,
        body,
    }))
}

async fn read_chunked(conn: &mut BoxConn, mut pending: Vec<u8>) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line_end = loop {
            if let Some(position) = find_subsequence(&pending, b"\r\n") {
                if position > 64 * 1024 {
                    return Err("chunk header too large".to_string());
                }
                break position;
            }
            if pending.len() > 64 * 1024 + 1 {
                return Err("chunk header too large".to_string());
            }
            let mut chunk = [0u8; 4096];
            let read = conn
                .read(&mut chunk)
                .await
                .map_err(|e| format!("chunk read failed: {e}"))?;
            if read == 0 {
                return Err("chunked body truncated".to_string());
            }
            pending.extend_from_slice(&chunk[..read]);
        };
        let line = String::from_utf8_lossy(&pending[..line_end]).to_string();
        let size_text = line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| "invalid chunk size".to_string())?;
        pending.drain(..line_end + 2);
        if size == 0 {
            return Ok(out);
        }
        // Apply the same cumulative budget as Content-Length and HTTP/2.
        if size > MAX_REQUEST_BODY_BYTES - out.len() {
            return Err("request body too large".to_string());
        }
        while pending.len() < size + 2 {
            let mut chunk = [0u8; 4096];
            let read = conn
                .read(&mut chunk)
                .await
                .map_err(|e| format!("chunk read failed: {e}"))?;
            if read == 0 {
                return Err("chunked body truncated".to_string());
            }
            pending.extend_from_slice(&chunk[..read]);
        }
        if &pending[size..size + 2] != b"\r\n" {
            return Err("invalid chunk terminator".to_string());
        }
        out.extend_from_slice(&pending[..size]);
        pending.drain(..size + 2);
    }
}

#[cfg(test)]
#[tokio::test]
async fn chunked_requests_obey_the_controller_body_budget() {
    let mut conn: BoxConn = Box::new(tokio::io::empty());
    let valid = b"3;ext=1\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
    assert_eq!(read_chunked(&mut conn, valid.to_vec()).await.unwrap(), b"abcde");
    let over = format!("1\r\na\r\n{MAX_REQUEST_BODY_BYTES:x}\r\n");
    assert_eq!(read_chunked(&mut conn, over.into_bytes()).await.unwrap_err(), "request body too large");
    assert!(read_chunked(&mut conn, vec![b'1'; 65_538]).await.is_err());
    assert!(read_chunked(&mut conn, b"1\r\naXX0\r\n\r\n".to_vec()).await.is_err());
}

fn split_target(target: &str) -> (String, BTreeMap<String, String>) {
    let (raw_path, raw_query) = target.split_once('?').unwrap_or((target, ""));
    let mut query = BTreeMap::new();
    for pair in raw_query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        query.insert(percent_decode(key, true), percent_decode(value, true));
    }
    (raw_path.to_string(), query)
}

fn percent_decode(text: &str, query: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok();
                match hex.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
                    Some(byte) => {
                        out.push(byte);
                        index += 3;
                    }
                    None => {
                        out.push(bytes[index]);
                        index += 1;
                    }
                }
            }
            b'+' if query => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

struct Response {
    status: u16,
    reason: &'static str,
    content_type: Option<&'static str>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Response {
    fn empty(status: u16, reason: &'static str) -> Self {
        Response {
            status,
            reason,
            content_type: None,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn json(status: u16, reason: &'static str, value: impl Serialize) -> Self {
        // Pinned `render.JSON` uses `json.Encoder`, which terminates every
        // body with a newline; keep byte-for-byte parity for clients that
        // compare lengths.
        let mut body = serde_json::to_vec(&value).unwrap_or_default();
        body.push(b'\n');
        Response {
            status,
            reason,
            content_type: Some("application/json"),
            headers: Vec::new(),
            body,
        }
    }

    fn message(status: u16, reason: &'static str, message: impl Into<String>) -> Self {
        Self::json(status, reason, json!({ "message": message.into() }))
    }

    fn text(status: u16, reason: &'static str, message: &str) -> Self {
        Self {
            content_type: Some("text/plain; charset=utf-8"),
            body: message.as_bytes().to_vec(),
            ..Self::empty(status, reason)
        }
    }

    fn not_found() -> Self {
        Response {
            status: 404,
            reason: "Not Found",
            content_type: Some("text/plain; charset=utf-8"),
            headers: vec![("X-Content-Type-Options".to_string(), "nosniff".to_string())],
            body: b"404 page not found".to_vec(),
        }
    }

    fn method_not_allowed(allow: &[&str]) -> Self {
        let mut response = Response::empty(405, "Method Not Allowed");
        for method in allow {
            response.headers.push(("Allow".to_string(), method.to_string()));
        }
        response
    }
}

fn common_headers(request: &Request, state: &ControlState) -> Vec<(String, String)> {
    let mut headers = vec![("Vary".to_string(), "Origin".to_string())];
    if let Some(origin) = request.header("origin") {
        if cors_allows(state, origin) {
            let value = if state.core.runtime.snapshot().config.controller.cors.allow_origins.iter().any(|entry| entry == "*") {
                "*".to_string()
            } else {
                origin.to_string()
            };
            headers.push(("Access-Control-Allow-Origin".to_string(), value));
        }
    }
    headers
}

fn cors_allows(state: &ControlState, origin: &str) -> bool {
    state.core.runtime.snapshot().config.controller
        .cors
        .allow_origins
        .iter()
        .any(|entry| entry == "*" || entry.eq_ignore_ascii_case(origin))
}

fn preflight_response(request: &Request, state: &ControlState) -> Response {
    let mut headers = Vec::new();
    headers.push((
        "Access-Control-Allow-Methods".to_string(),
        request
            .header("access-control-request-method")
            .unwrap_or("GET")
            .to_string(),
    ));
    if let Some(requested) = request.header("access-control-request-headers") {
        headers.push((
            "Access-Control-Allow-Headers".to_string(),
            requested
                .split(',')
                .map(str::trim)
                .collect::<Vec<_>>()
                .join(", "),
        ));
    }
    headers.push(("Access-Control-Max-Age".to_string(), "300".to_string()));
    if state.core.runtime.snapshot().config.controller.cors.allow_private_network
        && request
            .header("access-control-request-private-network")
            .is_some_and(|value| value.eq_ignore_ascii_case("true"))
    {
        headers.push((
            "Access-Control-Allow-Private-Network".to_string(),
            "true".to_string(),
        ));
    }
    headers.push(("Vary".to_string(), "Access-Control-Request-Method".to_string()));
    headers.push(("Vary".to_string(), "Access-Control-Request-Headers".to_string()));
    Response {
        status: 200,
        reason: "OK",
        content_type: None,
        headers,
        body: Vec::new(),
    }
}

async fn write_response(
    conn: &mut BoxConn,
    request: &Request,
    state: &ControlState,
    mut response: Response,
) {
    response.headers.extend(common_headers(request, state));
    response.headers.push(("Connection".to_string(), "close".to_string()));
    let body_length = if response.status == 204 || response.status == 304 {
        String::new()
    } else {
        format!("Content-Length: {}\r\n", response.body.len())
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\n{}{}{body_length}\r\n",
        response.status,
        response.reason,
        response
            .content_type
            .map(|value| format!("Content-Type: {value}\r\n"))
            .unwrap_or_default(),
        response
            .headers
            .iter()
            .map(|(name, value)| format!("{name}: {value}\r\n"))
            .collect::<String>(),
    );
    if conn.write_all(head.as_bytes()).await.is_err() {
        return;
    }
    let _ = conn.write_all(&response.body).await;
    let _ = conn.flush().await;
}

async fn write_simple(
    conn: &mut BoxConn,
    status: u16,
    reason: &'static str,
    body: &[u8],
) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    conn.write_all(head.as_bytes()).await?;
    conn.write_all(body).await?;
    conn.flush().await
}

async fn write_stream_head(
    conn: &mut BoxConn,
    request: &Request,
    state: &ControlState,
) -> io::Result<()> {
    let headers = common_headers(request, state);
    let mut head = String::from("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    conn.write_all(head.as_bytes()).await
}

async fn write_chunk(conn: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    let mut header = [0; 2 * std::mem::size_of::<usize>() + 2];
    let mut output = io::Cursor::new(header.as_mut_slice());
    write!(output, "{:x}\r\n", bytes.len())?;
    let length = output.position() as usize;
    conn.write_all(&header[..length]).await?;
    conn.write_all(bytes).await?;
    conn.write_all(b"\r\n").await?;
    conn.flush().await
}

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

fn segments(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| percent_decode(segment, false))
        .collect()
}

enum Dispatch {
    Reply(Response),
    Stream(StreamKind),
}

async fn dispatch(
    request: &mut Request,
    state: &Arc<ControlState>,
    enforce_auth: bool,
    local: bool,
) -> Dispatch {
    // CORS preflight is answered before routing/auth, like the pinned `chi/cors`
    // middleware. An OPTIONS request without the preflight headers falls through
    // to the router (and usually gets 405).
    if request.method == "OPTIONS"
        && request.header("origin").is_some()
        && request.header("access-control-request-method").is_some()
    {
        return Dispatch::Reply(preflight_response(request, state));
    }
    let parts = segments(&request.path);
    if parts.first().is_some_and(|path| path == "ui") {
        let runtime = state.core.runtime.snapshot();
        let config = &runtime.config.controller;
        if config.external_ui.is_some() || config.external_ui_name.is_some() {
            let dir = ui::directory(config);
            let response = ui::serve(request, state.core.base_dir.clone(), dir, &parts[1..]).await;
            return Dispatch::Reply(response);
        }
    }
    let route = match resolve_route(request, &parts) {
        Ok(route) => route,
        Err(response) => {
            let runtime = state.core.runtime.snapshot();
            if response.status == 404
                && runtime.config.controller.external_doh_server.as_deref().is_some_and(|mount| {
                    let mount = mount.trim_end_matches('/');
                    request.path == mount || request.path.strip_prefix(mount)
                        .is_some_and(|suffix| suffix.starts_with('/'))
                })
            {
                return Dispatch::Reply(serve_doh(request, runtime.dns.as_deref()).await);
            }
            return Dispatch::Reply(response);
        }
    };
    // Authentication comes after routing, exactly like the pinned group
    // middleware: an unknown path is a 404 even without a secret, a known
    // method without credentials is a 401.
    if enforce_auth && !authenticated(request, state) {
        return Dispatch::Reply(Response::message(401, "Unauthorized", "Unauthorized"));
    }
    let expected_tailscale_action = match &route {
        Route::TailscaleLogin(_) => Some("tailscale-login"),
        Route::TailscaleStatus(_) => Some("tailscale-status"),
        Route::TailscalePing(_) => Some("tailscale-ping"),
        Route::TailscaleLogout(_) => Some("tailscale-logout"),
        _ => None,
    };
    if let Some(action) = expected_tailscale_action {
        if !local
            || request.header("origin").is_some()
            || request.is_websocket()
            || request.header("x-billow-action") != Some(action)
        {
            let mut response = Response::message(403, "Forbidden", "Local client required");
            response
                .headers
                .push(("Cache-Control".into(), "no-store".into()));
            return Dispatch::Reply(response);
        }
    }
    if matches!(route, Route::SmartCacheCheckpoint) && !local {
        return Dispatch::Reply(Response::message(403, "Forbidden", "Local host required"));
    }
    match route.stream(request) {
        Some(Ok(kind)) => Dispatch::Stream(kind),
        Some(Err(response)) => Dispatch::Reply(response),
        None => Dispatch::Reply(route.respond(request, state).await),
    }
}

async fn serve_doh(request: &Request, dns: Option<&crate::dns::DnsService>) -> Response {
    let Some(dns) = dns else {
        return Response::text(500, "Internal Server Error", "DNS section is disabled");
    };
    let decoded;
    let raw = match request.method.as_str() {
        "GET" => {
            decoded = match URL_SAFE_NO_PAD.decode(request.query("dns").unwrap_or_default()) {
                Ok(decoded) => decoded,
                Err(error) => return Response::text(500, "Internal Server Error", &error.to_string()),
            };
            decoded.as_slice()
        }
        "POST" if request.header("content-type") == Some("application/dns-message") => {
            &request.body[..request.body.len().min(65_535)]
        }
        "POST" => return Response::text(500, "Internal Server Error", "invalid content-type"),
        _ => return Response::text(405, "Method Not Allowed", "method not allowed"),
    };
    match dns.answer_doh(raw).await {
        Ok(body) => Response {
            content_type: Some("application/dns-message"),
            body,
            ..Response::empty(200, "OK")
        },
        Err(error) => Response::text(500, "Internal Server Error", &error),
    }
}

fn authenticated(request: &Request, state: &ControlState) -> bool {
    let runtime = state.core.runtime.snapshot();
    let secret = &runtime.config.controller.secret;
    if secret.is_empty() {
        return true;
    }
    if request.is_websocket() {
        if let Some(token) = request.query("token") {
            if token == secret {
                return true;
            }
        }
    }
    request
        .header("authorization")
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|token| token == secret)
}

enum Route {
    Hello,
    Version,
    ConfigsGet,
    ConfigsPut,
    GeoUpdate,
    UpgradeUi,
    ConfigsPatch,
    DnsQuery,
    CacheFlush { fake_ip: bool },
    Network(crate::network_lifecycle::NetworkEvent),
    ReclaimMemory,
    Proxies,
    ProxyGet(String),
    ProxyDelay(String),
    TailscaleLogin(String),
    TailscaleStatus(String),
    TailscalePing(String),
    TailscaleLogout(String),
    ProxyPut(String),
    ProxyDelete(String),
    Groups,
    GroupGet(String),
    GroupDelay(String),
    StorageGet(String),
    StoragePut(String),
    StorageDelete(String),
    Rules,
    Connections,
    ConnectionDeleteAll,
    SmartCacheClear,
    SmartCacheCheckpoint,
    ConnectionDelete(String),
    ProxyProviders,
    ProxyProviderGet(String),
    ProxyProviderPut(String),
    ProxyProviderHealth(String),
    ProxyProviderNodeGet(String, String),
    ProxyProviderNodeHealth(String, String),
    RuleProviders,
    RuleProviderPut(String),
    BillowDiagnosticsConnections,
    BillowDiagnosticsConnectionsDelete,
    BillowProcessTree,
    BillowSessionsGet,
    BillowSessionsPost,
    BillowSessionsDelete(Option<String>),
    BillowCircuitBreakGet,
    BillowCircuitBreakPost,
    BillowCircuitBreakDelete(Option<String>),
    Logs,
    Traffic,
    Memory,
}

impl Route {
    fn stream(&self, request: &Request) -> Option<Result<StreamKind, Response>> {
        match self {
            Route::Logs => Some(requested_log_level(request).map(StreamKind::Logs)),
            Route::Traffic => {
                let summary = request.query("summary") == Some("true");
                let period = match request.query("interval") {
                    Some("2000") if summary => Duration::from_secs(2),
                    _ => Duration::from_secs(1),
                };
                Some(Ok(StreamKind::Traffic { summary, period }))
            }
            Route::Memory => Some(Ok(StreamKind::Memory)),
            Route::Connections if request.is_websocket() => {
                let interval = request.query("interval").unwrap_or("1000").parse::<u64>();
                Some(match interval {
                    Ok(interval) if interval > 0 => Ok(StreamKind::Connections { interval }),
                    _ => Err(Response::message(400, "Bad Request", "Body invalid")),
                })
            }
            _ => None,
        }
    }

    async fn respond(&self, request: &mut Request, state: &Arc<ControlState>) -> Response {
        let core = &state.core;
        match self {
            Route::Hello => Response::json(200, "OK", json!({"hello": "mihomo"})),
            Route::Version => Response::json(
                200,
                "OK",
                json!({"meta": false, "version": VERSION}),
            ),
            Route::ConfigsGet => {
                let runtime = core.runtime.snapshot();
                Response::json(200, "OK", configs_json(&runtime, core.tun_enabled(), core.log_bus.output_level()))
            }
            Route::ConfigsPatch => patch_configs(request, state).await,
            Route::ConfigsPut => put_configs(request, state).await,
            Route::GeoUpdate => match core.runtime.snapshot().update_geo().await {
                Ok(()) => Response::empty(204, "No Content"),
                Err(error) => Response::message(500, "Internal Server Error", error),
            },
            Route::UpgradeUi => match ui::upgrade(state, false).await {
                Ok(()) => Response::json(200, "OK", json!({"status": "ok"})),
                Err(error) => Response::message(500, "Internal Server Error", error.to_string()),
            },
            Route::DnsQuery => {
                let runtime = core.runtime.snapshot();
                let Some(dns) = &runtime.dns else {
                    return Response::message(500, "Internal Server Error", "DNS section is disabled");
                };
                let Some(qtype) = crate::dns::query_type(request.query("type").unwrap_or_default()) else {
                    return Response::message(400, "Bad Request", "invalid query type");
                };
                let name = match request.query("name").unwrap_or_default() {
                    "" | "." => ".",
                    name => {
                        let name = name.strip_suffix('.').unwrap_or(name);
                        if name.len() > 253 || name.split('.').any(|label| {
                            label.is_empty() || label.len() > 63 || !label.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                        }) {
                            return Response::message(400, "Bad Request", "invalid query name");
                        }
                        name
                    }
                };
                match dns.query_json(name, qtype).await {
                    Ok(answer) => Response::json(200, "OK", answer),
                    Err(error) => Response::message(500, "Internal Server Error", error.to_string()),
                }
            }
            Route::Network(event) => {
                if request.header("x-billow-instance").is_some_and(|expected| expected != core.identity().uuid) {
                    return Response::message(409, "Conflict", "kernel instance changed");
                }
                if let Some(header) = request.header("x-billow-network-event") {
                    let Some(id) = header.parse::<u64>().ok().filter(|id| *id > 0) else {
                        return Response::message(400, "Bad Request", "invalid network event sequence");
                    };
                    core.deliver_network_event(*event, id);
                } else {
                    core.network_event(*event);
                }
                Response::empty(204, "No Content")
            }
            Route::CacheFlush { fake_ip } => {
                if let Some(dns) = &core.runtime.snapshot().dns {
                    if *fake_ip {
                        if let Err(error) = dns.flush_fake_ip() {
                            return Response::message(500, "Internal Server Error", &error.to_string());
                        }
                    } else {
                        dns.clear_cache();
                    }
                }
                Response::empty(204, "No Content")
            }
            Route::ReclaimMemory => {
                let runtime = core.runtime.snapshot();
                if runtime.config.log_level.as_deref() != Some("debug") {
                    return Response::not_found();
                }
                let dns = runtime.dns.clone();
                drop(runtime);
                let result = tokio::task::spawn_blocking(move || {
                    if let Some(dns) = dns {
                        dns.reclaim_expired_cache();
                    }
                    memory::reclaim_allocator_memory();
                }).await;
                if result.is_err() {
                    return Response::message(500, "Internal Server Error", "memory reclaim worker stopped");
                }
                Response::empty(204, "No Content")
            }
            Route::Proxies => {
                let runtime = core.runtime.snapshot();
                Response::json(200, "OK", BTreeMap::from([("proxies", ProxyCatalog(&runtime))]))
            }
            Route::ProxyGet(name) => {
                let runtime = core.runtime.snapshot();
                match proxy_value(&runtime, name) {
                    Some(value) => Response::json(200, "OK", value),
                    None => Response::message(404, "Not Found", "Resource not found"),
                }
            }
            Route::ProxyPut(name) => put_selection(request, state, name),
            Route::ProxyDelete(name) => delete_selection(name, state),
            Route::TailscaleLogin(name) => {
                let mut response = tailscale_login(state, name, request.query("check") == Some("1")).await;
                response.headers.push(("Cache-Control".into(), "no-store".into()));
                response
            }
            Route::TailscaleStatus(name) => {
                let mut response = tailscale_status(state, name);
                response.headers.push(("Cache-Control".into(), "no-store".into()));
                response
            }
            Route::TailscalePing(name) => {
                let mut response = tailscale_ping(state, name, &request.body).await;
                response.headers.push(("Cache-Control".into(), "no-store".into()));
                response
            }
            Route::TailscaleLogout(name) => {
                let mut response = tailscale_logout(state, name).await;
                response.headers.push(("Cache-Control".into(), "no-store".into()));
                response
            }
            Route::ProxyDelay(name) => proxy_delay(request, state, name, None).await,
            Route::Groups => {
                let runtime = core.runtime.snapshot();
                let groups: Vec<_> = runtime.groups.snapshot().iter()
                    .map(|group| group_json(&runtime, group))
                    .collect();
                Response::json(200, "OK", json!({ "proxies": groups }))
            }
            Route::GroupGet(name) => {
                let runtime = core.runtime.snapshot();
                match runtime.groups.group_status(name) {
                    Some(group) => Response::json(200, "OK", group_json(&runtime, &group)),
                    None => Response::message(404, "Not Found", "Resource not found"),
                }
            }
            Route::GroupDelay(name) => {
                let keep_fixed = request.query("keep-fixed") == Some("true");
                let group = core.update_runtime(|runtime| {
                    let position = runtime.groups.group_index(name)?;
                    if !keep_fixed {
                        runtime.groups.clear_fixed_selection(position);
                    }
                    Some((runtime, position))
                });
                let Some((runtime, position)) = group else {
                    return Response::message(404, "Not Found", "Resource not found");
                };
                let timeout = request.query("timeout").and_then(|text| text.parse::<i32>().ok());
                let expected = crate::config::ExpectedStatus::parse(request.query("expected").unwrap_or_default());
                let (Some(timeout), Ok(expected)) = (timeout, expected) else {
                    return Response::message(400, "Bad Request", "Body invalid");
                };
                let url = request.query("url").unwrap_or_default().to_string();
                let delays = runtime.groups.test_group_url(
                    position, url, expected, Duration::from_millis(timeout.max(0) as u64),
                ).await;
                if delays.is_empty() {
                    Response::message(504, "Gateway Timeout", "get delay: all proxies timeout")
                } else {
                    Response::json(200, "OK", json!(delays))
                }
            }
            Route::StorageGet(key) => Response {
                content_type: Some("application/json"),
                body: state.storage.get(key),
                ..Response::empty(200, "OK")
            },
            Route::StoragePut(key) => {
                if serde_json::from_slice::<serde::de::IgnoredAny>(&request.body).is_err() {
                    return Response::message(400, "Bad Request", "Body invalid");
                }
                if request.body.len() > storage::MAX_BYTES {
                    return Response::message(413, "Payload Too Large", "payload exceeds 1MB limit");
                }
                let Ok(json) = std::str::from_utf8(&request.body) else {
                    return Response::message(400, "Bad Request", "Body invalid");
                };
                update_storage(state, key, Some(json.to_string())).await
            }
            Route::StorageDelete(key) => update_storage(state, key, None).await,
            Route::Rules => {
                let runtime = core.runtime.snapshot();
                Response::json(200, "OK", rules_response(&runtime))
            }
            Route::Connections if request.query("summary") == Some("true") => {
                Response::json(200, "OK", json!({
                    "connectionCount": core.connections.len(),
                    "downloadTotal": core.counters.bytes_down.load(Ordering::Relaxed),
                    "uploadTotal": core.counters.bytes_up.load(Ordering::Relaxed),
                }))
            }
            Route::Connections if request.query("traffic") == Some("true") => {
                let upload_total = core.counters.bytes_up.load(Ordering::Acquire);
                let download_total = core.counters.bytes_down.load(Ordering::Acquire);
                if request.query("byChain") == Some("true") {
                    // Route totals are cumulative across active and closed
                    // flows. An unchanged sample does not need the registry.
                    let previous = request.header("x-billow-traffic-after")
                        .and_then(|value| value.split_once(','))
                        .and_then(|(up, down)| Some((up.parse::<u64>().ok()?, down.parse::<u64>().ok()?)));
                    if previous == Some((upload_total, download_total)) {
                        return Response::empty(204, "No Content");
                    }
                    let (rows, mut unattributed) = core.connections.traffic_by_chain();
                    let (upload_total, download_total, unattributed) =
                        if request.query("independent") == Some("true") {
                            let counters = core.counters.unattributed_traffic();
                            unattributed.add(counters.upload, counters.download);
                            (upload_total, download_total, Some(unattributed))
                        } else {
                            // Older clients use aggregate totals as the budget
                            // for route deltas. Preserve their response shape.
                            let (up, down) = rows.iter().fold((0u64, 0u64), |(up, down), row| {
                                (up.saturating_add(row.upload), down.saturating_add(row.download))
                            });
                            (upload_total.max(up), download_total.max(down), None)
                        };
                    return Response::json(200, "OK", ConnectionTrafficSnapshot {
                        upload_total,
                        download_total,
                        by_chain: Some(true),
                        unattributed,
                        connections: ChainTrafficRows(rows),
                    });
                }
                Response::json(
                    200,
                    "OK",
                    ConnectionTrafficSnapshot {
                        upload_total,
                        download_total,
                        by_chain: None,
                        unattributed: None,
                        connections: ConnectionTrafficRows(core.connections.snapshot()),
                    },
                )
            }
            Route::Connections => Response::json(200, "OK", connections_json(core)),
            Route::SmartCacheClear | Route::SmartCacheCheckpoint => {
                let core = core.clone();
                let expected = match request.header("x-billow-smart-profile") {
                    None => None,
                    Some(encoded) => match URL_SAFE_NO_PAD.decode(encoded).ok().and_then(|v| String::from_utf8(v).ok()) {
                        Some(id) if !id.is_empty() && id.len() <= 2048 => Some(id),
                        _ => return Response::message(400, "Bad Request", "invalid profile identity"),
                    }
                };
                if matches!(self, Route::SmartCacheCheckpoint) {
                    let (Some(profile), Some(instance)) = (expected, request.header("x-billow-instance")) else {
                        return Response::message(400, "Bad Request", "instance and profile identities required");
                    };
                    let instance = instance.to_owned();
                    let bearer = request.header("authorization").and_then(|h| h.strip_prefix("Bearer ")).unwrap_or_default().to_owned();
                    return match tokio::task::spawn_blocking(move || core.checkpoint_smart_history(&profile, &instance, &bearer)).await {
                        Ok(Ok(true)) => Response::empty(204, "No Content"),
                        Ok(Ok(false)) => Response::message(409, "Conflict", "instance or profile changed"),
                        Ok(Err(error)) if error.kind() == io::ErrorKind::PermissionDenied => Response::message(401, "Unauthorized", "Unauthorized"),
                        _ => Response::message(500, "Internal Server Error", "Smart history could not be saved on disk"),
                    };
                }
                match tokio::task::spawn_blocking(move || core.clear_smart_history(expected.as_deref())).await {
                    Ok(Ok(true)) => Response::empty(204, "No Content"),
                    Ok(Ok(false)) => Response::message(409, "Conflict", "the active profile changed"),
                    _ => Response::message(500, "Internal Server Error", "Smart history could not be cleared on disk"),
                }
            }
            Route::ConnectionDeleteAll => {
                core.connections.close_all();
                #[cfg(feature = "device-vpn")]
                if let Some(tunnel) = core.device_tunnel.lock()
                    .unwrap_or_else(|error| error.into_inner()).upgrade()
                {
                    tunnel.reset_flows();
                }
                Response::empty(204, "No Content")
            }
            Route::ConnectionDelete(id) => {
                core.connections.close(id);
                Response::empty(204, "No Content")
            }
            Route::ProxyProviders => {
                let runtime = core.runtime.snapshot();
                Response::json(200, "OK", BTreeMap::from([("providers", ProxyProviders(&runtime))]))
            }
            Route::ProxyProviderGet(name) => {
                let runtime = core.runtime.snapshot();
                match proxy_provider(&runtime, name) {
                    Some(value) => Response::json(200, "OK", value),
                    None => Response::message(404, "Not Found", "Resource not found"),
                }
            }
            Route::ProxyProviderPut(name) => {
                let runtime = core.runtime.snapshot();
                if runtime.providers.proxy_provider(name).is_none() {
                    // Groups and the built-in `default` provider are
                    // Compatible providers whose Update is a no-op upstream.
                    if provider_is_compatible(&runtime, name) {
                        return Response::empty(204, "No Content");
                    }
                    return Response::message(404, "Not Found", "Resource not found");
                }
                // `update_proxy_provider` fetches http(s) providers with a
                // blocking socket; keep it off this current_thread runtime.
                let groups = runtime.groups.clone();
                let runtime = runtime.clone();
                let name_for_task = name.clone();
                let update = tokio::task::spawn_blocking(move || {
                    runtime.providers.update_proxy_provider(&name_for_task)
                })
                .await;
                match update {
                    Ok(Ok(update)) => {
                        groups.note_provider_update(name);
                        core.log_bus.publish(
                            "info",
                            format!(
                                "proxy provider '{}' updated (generation {}, {} proxies)",
                                name, update.generation, update.entries
                            ),
                        );
                        Response::empty(204, "No Content")
                    }
                    Ok(Err(error)) => {
                        core.log_bus.publish(
                            "warning",
                            format!("proxy provider '{name}' update failed: {error}"),
                        );
                        Response::message(503, "Service Unavailable", error.to_string())
                    }
                    Err(error) => {
                        core.log_bus.publish(
                            "warning",
                            format!("proxy provider '{name}' update task failed: {error}"),
                        );
                        Response::message(503, "Service Unavailable", "provider update failed")
                    }
                }
            }
            Route::ProxyProviderHealth(name) => {
                let runtime = core.runtime.snapshot();
                if runtime.providers.proxy_provider(name).is_none() {
                    if name == "default" {
                        return Response::empty(204, "No Content");
                    }
                    if runtime.groups.compatible_provider_group(name).is_some() {
                        let groups = runtime.groups.clone();
                        let name = name.clone();
                        tokio::spawn(async move {
                            groups.probe_compatible_provider(&name).await;
                        });
                        return Response::empty(204, "No Content");
                    }
                    return Response::message(404, "Not Found", "Resource not found");
                }
                let groups = runtime.groups.clone();
                let _ = groups.probe_provider_named(name).await;
                Response::empty(204, "No Content")
            }
            Route::ProxyProviderNodeGet(provider, name) => {
                let runtime = core.runtime.snapshot();
                if let Some(proxy) = provider_node(&runtime, provider, name) {
                    return Response::json(
                        200,
                        "OK",
                        proxy_json(&proxy, Some(provider)),
                    );
                }
                if provider_is_compatible(&runtime, provider)
                    && compatible_provider_has_node(&runtime, provider, name)
                {
                    if let Some(value) = proxy_value(&runtime, name) {
                        return Response::json(200, "OK", value);
                    }
                }
                Response::message(404, "Not Found", "Resource not found")
            }
            Route::ProxyProviderNodeHealth(provider, name) => {
                let runtime = core.runtime.snapshot();
                if runtime.providers.proxy_provider(provider).is_none()
                    && !(provider_is_compatible(&runtime, provider)
                        && compatible_provider_has_node(&runtime, provider, name))
                {
                    return Response::message(404, "Not Found", "Resource not found");
                }
                proxy_delay(request, state, name, Some(provider)).await
            }
            Route::RuleProviders => {
                let runtime = core.runtime.snapshot();
                Response::json(200, "OK", json!({ "providers": rule_providers_map(&runtime) }))
            }
            Route::BillowDiagnosticsConnections => billow_diagnostics_connections(request, core),
            Route::BillowDiagnosticsConnectionsDelete => billow_diagnostics_connections_delete(core),
            Route::BillowProcessTree => billow_process_tree(request, core),
            Route::BillowSessionsGet => Response::json(
                200,
                "OK",
                json!({ "sessions": core.lineage.list_sessions() }),
            ),
            Route::BillowSessionsPost => billow_sessions_post(request, core),
            Route::BillowSessionsDelete(path_id) => {
                billow_sessions_delete(request, core, path_id.as_deref())
            }
            Route::BillowCircuitBreakGet => Response::json(
                200,
                "OK",
                json!({ "circuitBreakers": core.circuit_breakers.list() }),
            ),
            Route::BillowCircuitBreakPost => billow_circuit_break_post(request, core),
            Route::BillowCircuitBreakDelete(path_id) => {
                billow_circuit_break_delete(request, core, path_id.as_deref())
            }
            Route::RuleProviderPut(name) => {
                let runtime = core.runtime.snapshot();
                let Some(slot) = runtime.providers.rule_provider(name) else {
                    return Response::message(404, "Not Found", "Resource not found");
                };
                if matches!(slot.config.vehicle, ProviderVehicle::Inline) {
                    // Pinned inline `Update` only refreshes the timestamp.
                    return Response::empty(204, "No Content");
                }
                // Blocking file/http read; keep it off the control runtime.
                let runtime = runtime.clone();
                let name_for_task = name.clone();
                let update = tokio::task::spawn_blocking(move || {
                    runtime.providers.update_rule_provider(&name_for_task)
                })
                .await;
                match update {
                    Ok(Ok(update)) => {
                        core.log_bus.publish(
                            "info",
                            format!(
                                "rule provider '{}' updated (generation {}, {} entries)",
                                name, update.generation, update.entries
                            ),
                        );
                        Response::empty(204, "No Content")
                    }
                    Ok(Err(error)) => {
                        core.log_bus.publish(
                            "warning",
                            format!("rule provider '{name}' update failed: {error}"),
                        );
                        Response::message(503, "Service Unavailable", error.to_string())
                    }
                    Err(error) => {
                        core.log_bus.publish(
                            "warning",
                            format!("rule provider '{name}' update task failed: {error}"),
                        );
                        Response::message(503, "Service Unavailable", "provider update failed")
                    }
                }
            }
            Route::Logs | Route::Traffic | Route::Memory => {
                let _ = request;
                Response::empty(204, "No Content")
            }
        }
    }
}

fn resolve_route(request: &Request, parts: &[String]) -> Result<Route, Response> {
    let method = request.method.as_str();
    let allow = |methods: &[&str]| -> Response { Response::method_not_allowed(methods) };
    let matched = |route: Route, methods: &[&str]| {
        if methods.contains(&method) {
            Ok(route)
        } else {
            Err(allow(methods))
        }
    };
    match parts {
        [] => matched(Route::Hello, &["GET"]),
        [one] if one == "version" => matched(Route::Version, &["GET"]),
        [one] if one == "logs" => matched(Route::Logs, &["GET"]),
        [one] if one == "traffic" => matched(Route::Traffic, &["GET"]),
        [one] if one == "memory" => matched(Route::Memory, &["GET"]),
        [one] if one == "configs" => match method {
            "GET" => Ok(Route::ConfigsGet),
            "PUT" => Ok(Route::ConfigsPut),
            "PATCH" => Ok(Route::ConfigsPatch),
            _ => Err(allow(&["GET", "PUT", "PATCH"])),
        },
        [prefix, geo] if matches!(prefix.as_str(), "configs" | "upgrade") && geo == "geo" => matched(Route::GeoUpdate, &["POST"]),
        [network, event] if network == "network" => {
            let event = crate::network_lifecycle::NetworkEvent::parse(event).ok_or_else(Response::not_found)?;
            matched(Route::Network(event), &["POST"])
        }
        [dns, query] if dns == "dns" && query == "query" => matched(Route::DnsQuery, &["GET"]),
        [cache, smart, checkpoint] if cache == "cache" && smart == "smart" && checkpoint == "checkpoint" =>
            matched(Route::SmartCacheCheckpoint, &["POST"]),
        [cache, smart] if cache == "cache" && smart == "smart" => matched(Route::SmartCacheClear, &["DELETE"]),
        [cache, which, flush] if cache == "cache" && flush == "flush" && matches!(which.as_str(), "dns" | "fakeip") => {
            matched(Route::CacheFlush { fake_ip: which == "fakeip" }, &["POST"])
        }
        [debug, gc] if debug == "debug" && gc == "gc" => matched(Route::ReclaimMemory, &["PUT"]),
        [one] if one == "rules" => matched(Route::Rules, &["GET"]),
        [one] if one == "connections" => match method {
            "GET" => Ok(Route::Connections),
            "DELETE" => Ok(Route::ConnectionDeleteAll),
            _ => Err(allow(&["GET", "DELETE"])),
        },
        [connections, id] if connections == "connections" => match method {
            "DELETE" => Ok(Route::ConnectionDelete(id.clone())),
            _ => Err(allow(&["DELETE"])),
        },
        [upgrade, ui] if upgrade == "upgrade" && ui == "ui" => matched(Route::UpgradeUi, &["POST"]),
        [one] if one == "proxies" => matched(Route::Proxies, &["GET"]),
        [proxies, name] if proxies == "proxies" => match method {
            "GET" => Ok(Route::ProxyGet(name.clone())),
            "PUT" => Ok(Route::ProxyPut(name.clone())),
            "DELETE" => Ok(Route::ProxyDelete(name.clone())),
            _ => Err(allow(&["GET", "PUT", "DELETE"])),
        },
        [proxies, name, protocol, action]
            if proxies == "proxies" && protocol == "tailscale" =>
        {
            match action.as_str() {
                "login" => matched(Route::TailscaleLogin(name.clone()), &["POST"]),
                "status" => matched(Route::TailscaleStatus(name.clone()), &["GET"]),
                "ping" => matched(Route::TailscalePing(name.clone()), &["POST"]),
                "logout" => matched(Route::TailscaleLogout(name.clone()), &["POST"]),
                _ => Err(Response::not_found()),
            }
        }
        [proxies, name, delay] if proxies == "proxies" && delay == "delay" => {
            matched(Route::ProxyDelay(name.clone()), &["GET"])
        }
        [one] if one == "group" => matched(Route::Groups, &["GET"]),
        [group, name] if group == "group" => matched(Route::GroupGet(name.clone()), &["GET"]),
        [group, name, delay] if group == "group" && delay == "delay" => {
            matched(Route::GroupDelay(name.clone()), &["GET"])
        }
        [storage, key] if storage == "storage" => match method {
            "GET" => Ok(Route::StorageGet(key.clone())),
            "PUT" => Ok(Route::StoragePut(key.clone())),
            "DELETE" => Ok(Route::StorageDelete(key.clone())),
            _ => Err(allow(&["GET", "PUT", "DELETE"])),
        },
        [providers, proxies] if providers == "providers" && proxies == "proxies" => {
            matched(Route::ProxyProviders, &["GET"])
        }
        [providers, proxies, name] if providers == "providers" && proxies == "proxies" => {
            match method {
                "GET" => Ok(Route::ProxyProviderGet(name.clone())),
                "PUT" => Ok(Route::ProxyProviderPut(name.clone())),
                _ => Err(allow(&["GET", "PUT"])),
            }
        }
        [providers, proxies, name, health] if providers == "providers"
            && proxies == "proxies"
            && health == "healthcheck" =>
        {
            matched(Route::ProxyProviderHealth(name.clone()), &["GET"])
        }
        [providers, proxies, provider, name] if providers == "providers" && proxies == "proxies" => {
            match method {
                "GET" => Ok(Route::ProxyProviderNodeGet(provider.clone(), name.clone())),
                _ => Err(allow(&["GET"])),
            }
        }
        [providers, proxies, provider, name, health] if providers == "providers"
            && proxies == "proxies"
            && health == "healthcheck" =>
        {
            matched(
                Route::ProxyProviderNodeHealth(provider.clone(), name.clone()),
                &["GET"],
            )
        }
        [providers, rules] if providers == "providers" && rules == "rules" => {
            matched(Route::RuleProviders, &["GET"])
        }
        [providers, rules, name] if providers == "providers" && rules == "rules" => {
            matched(Route::RuleProviderPut(name.clone()), &["PUT"])
        }
        [billow, diag, conns]
            if billow == "billow" && diag == "diagnostics" && conns == "connections" =>
        {
            match method {
                "GET" => Ok(Route::BillowDiagnosticsConnections),
                "DELETE" => Ok(Route::BillowDiagnosticsConnectionsDelete),
                _ => Err(allow(&["GET", "DELETE"])),
            }
        }
        [billow, tree] if billow == "billow" && tree == "process-tree" => {
            matched(Route::BillowProcessTree, &["GET"])
        }
        [billow, sessions] if billow == "billow" && sessions == "sessions" => match method {
            "GET" => Ok(Route::BillowSessionsGet),
            "POST" => Ok(Route::BillowSessionsPost),
            "DELETE" => Ok(Route::BillowSessionsDelete(None)),
            _ => Err(allow(&["GET", "POST", "DELETE"])),
        },
        [billow, sessions, id] if billow == "billow" && sessions == "sessions" => match method {
            "DELETE" => Ok(Route::BillowSessionsDelete(Some(id.clone()))),
            _ => Err(allow(&["DELETE"])),
        },
        [billow, cb] if billow == "billow" && cb == "circuit-break" => match method {
            "GET" => Ok(Route::BillowCircuitBreakGet),
            "POST" => Ok(Route::BillowCircuitBreakPost),
            "DELETE" => Ok(Route::BillowCircuitBreakDelete(None)),
            _ => Err(allow(&["GET", "POST", "DELETE"])),
        },
        [billow, cb, id] if billow == "billow" && cb == "circuit-break" => match method {
            "DELETE" => Ok(Route::BillowCircuitBreakDelete(Some(id.clone()))),
            _ => Err(allow(&["DELETE"])),
        },
        _ => Err(Response::not_found()),
    }
}

async fn update_storage(state: &ControlState, key: &str, json: Option<String>) -> Response {
    let storage = state.storage.clone();
    let key = key.to_string();
    match tokio::task::spawn_blocking(move || storage.update(&key, json)).await {
        Ok(Ok(())) => Response::empty(204, "No Content"),
        Ok(Err(error)) => {
            tracing::warn!(%error, "controller storage update failed");
            Response::message(500, "Internal Server Error", "Could not update storage")
        }
        Err(error) => {
            tracing::warn!(%error, "controller storage task failed");
            Response::message(500, "Internal Server Error", "Could not update storage")
        }
    }
}

// ---------------------------------------------------------------------------
// /configs
// ---------------------------------------------------------------------------

fn configs_json(runtime: &crate::engine::RuntimeSnapshot, tun_enabled: bool, log_level: LogLevel) -> Value {
    let config = &runtime.config;
    let mut object = Map::new();
    object.insert("port".into(), json!(config.http_port));
    object.insert("socks-port".into(), json!(config.socks_port));
    object.insert("redir-port".into(), json!(config.redir_port));
    object.insert("tproxy-port".into(), json!(config.tproxy_port));
    object.insert("mixed-port".into(), json!(config.listen.port()));
    let mut tun = json!({
        "enable": tun_enabled,
        "device": config.tun.device,
        "stack": match config.tun.stack.as_str() {
            "system" => "System", "mixed" => "Mixed", "gvisor" => "gVisor", _ => "Mips",
        },
        "mtu": config.tun.mtu,
        "auto-route": config.tun.auto_route,
        "auto-detect-interface": config.tun.auto_detect_interface,
        "strict-route": config.tun.strict_route,
        "dns-hijack": config.tun.dns_hijack_entries,
        "dns-mode": config.tun.dns_mode.as_str(),
        "iproute2-table-index": config.tun.iproute2_table_index,
        "iproute2-rule-index": config.tun.iproute2_rule_index,
    });
    for (key, prefixes) in [
        ("inet6-address", &config.tun.inet6_address),
        ("route-address", &config.tun.route_address),
        ("route-exclude-address", &config.tun.route_exclude_address),
        ("inet4-route-address", &config.tun.inet4_route_address),
        ("inet6-route-address", &config.tun.inet6_route_address),
        ("inet4-route-exclude-address", &config.tun.inet4_route_exclude_address),
        ("inet6-route-exclude-address", &config.tun.inet6_route_exclude_address),
    ] {
        if !prefixes.is_empty() {
            tun[key] = json!(prefixes);
        }
    }
    object.insert("tun".into(), tun);
    object.insert(
        "tuic-server".into(),
        json!({"enable": false, "listen": "", "certificate": "", "private-key": ""}),
    );
    object.insert("ss-config".into(), json!(""));
    object.insert("vmess-config".into(), json!(""));
    {
        let policy = runtime.inbound_policy();
        let users = &policy.auth.users;
        let authentication = (!users.is_empty()).then(|| users.iter()
            .map(|(user, pass)| format!("{user}:{pass}"))
            .collect::<Vec<_>>());
        object.insert("authentication".into(), json!(authentication));
        let admission = &policy.admission;
        for (key, prefixes) in [
            ("skip-auth-prefixes", &admission.skip_auth),
            ("lan-allowed-ips", &admission.allowed),
            ("lan-disallowed-ips", &admission.denied),
        ] {
            let values = prefixes.as_ref()
                .map(|prefixes| prefixes.iter().map(ToString::to_string).collect::<Vec<_>>());
            object.insert(key.into(), json!(values));
        }
    }
    object.insert("allow-lan".into(), json!(config.allow_lan));
    object.insert("bind-address".into(), json!(config.listen.ip().to_string()));
    object.insert("inbound-tfo".into(), json!(config.inbound_tcp.fast_open));
    object.insert("inbound-mptcp".into(), json!(config.inbound_tcp.multipath));
    object.insert("mode".into(), json!(runtime.mode().as_str()));
    object.insert("unified-delay".into(), json!(runtime.groups.unified_delay()));
    if let Some(keepalive) = config.tcp_keepalive {
        object.insert("keep-alive-idle".into(), json!(keepalive.idle.as_secs()));
        object.insert("keep-alive-interval".into(), json!(keepalive.interval.as_secs()));
        object.insert("disable-keep-alive".into(), json!(keepalive.disabled));
    }
    object.insert("tcp-concurrent".into(), json!(runtime.groups.egress.tcp_concurrent()));
    object.insert("interface-name".into(), json!(runtime.groups.egress.interface()));
    object.insert("routing-mark".into(), json!(runtime.groups.egress.mark));
    object.insert("global-ua".into(), json!(config.resource_http.user_agent));
    object.insert("etag-support".into(), json!(config.resource_http.etag));
    object.insert("find-process-mode".into(), json!(runtime.process_mode.get().as_str()));
    object.insert("sniffing".into(), json!(runtime.sniffing()));
    object.insert("log-level".into(), json!(log_level.as_str()));
    object.insert("ipv6".into(), json!(runtime.groups.ipv6.enabled()));
    object.insert("geodata-mode".into(), json!(config.geodata_mode));
    object.insert("geodata-loader".into(), json!(config.geodata_loader));
    object.insert("geosite-matcher".into(), json!(config.geosite_matcher));
    object.insert("geo-auto-update".into(), json!(config.geo_auto_update));
    object.insert("geo-update-interval".into(), json!(config.geo_update_interval));
    let urls = &config.geox_url;
    object.insert("geox-url".into(), json!({"geo-ip": urls.geoip, "geo-site": urls.geosite, "mmdb": urls.mmdb, "asn": urls.asn}));
    Value::Object(object)
}

async fn put_configs(request: &mut Request, state: &ControlState) -> Response {
    // Decoding a large profile and loading providers must both stay off
    // the controller's single-threaded event loop. Move the payload through
    // each stage so the old request does not pin extra copies during reload.
    let raw = std::mem::take(&mut request.body);
    let core = state.core.clone();
    let built = tokio::task::spawn_blocking(move || -> Result<(), Response> {
        let mut body = serde_json::from_slice::<Value>(&raw)
            .map_err(|_| Response::message(400, "Bad Request", "Body invalid"))?;
        drop(raw);
        let mut take_string = |key: &str| match body.get_mut(key).map(Value::take) {
            Some(Value::String(value)) => value,
            _ => String::new(),
        };
        let payload = take_string("payload");
        let path = take_string("path");
        drop(body);
        if payload.is_empty() && path.is_empty() {
            return Err(Response::message(
                400,
                "Bad Request",
                "config path is empty and no payload was given",
            ));
        }
        let yaml = if !payload.is_empty() {
            payload
        } else {
            let path = std::path::PathBuf::from(&path);
            if !path.is_absolute() {
                return Err(Response::message(400, "Bad Request", "path is not a absolute path"));
            }
            let base = core
                .base_dir
                .canonicalize()
                .unwrap_or_else(|_| core.base_dir.clone());
            let candidate = path.canonicalize().unwrap_or_else(|_| path.clone());
            if !candidate.starts_with(&base) {
                return Err(Response::message(
                    400,
                    "Bad Request",
                    format!("path is not a safe path: {}", path.display()),
                ));
            }
            match std::fs::read_to_string(&candidate) {
                Ok(text) => text,
                Err(error) => {
                    return Err(Response::message(
                        400,
                        "Bad Request",
                        format!("{}: {error}", candidate.display()),
                    ))
                }
            }
        };
        let warnings = core.reload(&yaml).map_err(|error| {
            core.log_bus.publish(
                "warning",
                format!("configuration reload failed: {error}"),
            );
            Response::message(400, "Bad Request", error.to_string())
        })?;
        for warning in warnings {
            core.log_bus.publish("warning", warning);
        }
        Ok(())
    })
    .await;
    match built {
        Ok(Ok(())) => {
            state.core.log_bus.publish("info", "configuration reloaded");
            Response::empty(204, "No Content")
        }
        Ok(Err(response)) => response,
        Err(error) => {
            state.core.log_bus.publish(
                "error",
                format!("configuration reload task failed: {error}"),
            );
            Response::message(500, "Internal Server Error", "reload task failed")
        }
    }
}

async fn patch_configs(request: &Request, state: &ControlState) -> Response {
    let body = match serde_json::from_slice::<Value>(&request.body) {
        Ok(Value::Object(body)) => body,
        _ => return Response::message(400, "Bad Request", "Body invalid"),
    };
    let mut changed = Vec::new();
    let mut warnings = Vec::new();
    let mut patch = crate::engine::ConfigPatch::default();
    for (key, value) in &body {
        let unsupported = |detail: String| Response::message(400, "Bad Request", detail);
        match key.as_str() {
            "tun" if value.is_null() => {}
            // The pinned PATCH request has no fields for listener TCP options.
            "inbound-tfo" | "inbound-mptcp" => {}
            "tun" => {
                let Some(tun) = value.as_object() else {
                    return unsupported("tun must be a mapping".into());
                };
                patch.tun = Some(tun.clone());
            }
            "mode" => {
                patch.mode = value.as_str().and_then(crate::config::RoutingMode::parse);
                if patch.mode.is_none() {
                    return unsupported(format!("invalid mode {value}"));
                }
            }
            "unified-delay" => {
                patch.unified_delay = value.as_bool();
                if patch.unified_delay.is_none() {
                    return unsupported("unified-delay must be a boolean".into());
                }
            }
            "interface-name" => {
                if !value.is_null() {
                    let Some(name) = value.as_str() else {
                        return unsupported("interface-name must be a string".into());
                    };
                    patch.interface_name = Some(name.to_owned());
                }
            }
            "authentication" => {
                let Ok(value) = serde_yaml::to_value(value) else {
                    return unsupported("authentication must be a list of user:pass".into());
                };
                match crate::config::parse_authentication(&value, "PATCH /configs") {
                    Ok(users) => patch.authentication = Some(users),
                    Err(error) => return unsupported(error.to_string()),
                }
            }
            "skip-auth-prefixes" | "lan-allowed-ips" | "lan-disallowed-ips" => {
                let Ok(prefixes) = serde_json::from_value::<Option<Vec<String>>>(value.clone()) else {
                    return unsupported(format!("{key} must be a list of CIDRs"));
                };
                if let Some(prefixes) = prefixes {
                    let parsed = prefixes.iter().map(|prefix| prefix.parse()).collect::<Result<Vec<_>, _>>();
                    let prefixes = match parsed {
                        Ok(prefixes) => Some(prefixes),
                        Err(error) => return unsupported(format!("{key}: {error}")),
                    };
                    match key.as_str() {
                        "lan-allowed-ips" => patch.lan_allowed_ips = prefixes,
                        "lan-disallowed-ips" => patch.lan_disallowed_ips = prefixes,
                        _ => patch.skip_auth_prefixes = prefixes,
                    }
                }
            }
            "find-process-mode" if value.is_null() => {}
            "find-process-mode" => {
                let Some(mode) = value.as_str().and_then(crate::process::FindProcessMode::parse) else {
                    return Response::message(400, "Bad Request", "Body invalid");
                };
                patch.process_mode = Some(mode);
            }
            "sniffing" if value.is_null() => {}
            "sniffing" => {
                let Some(enabled) = value.as_bool() else {
                    return Response::message(400, "Bad Request", "Body invalid");
                };
                patch.sniffing = Some(enabled);
            }
            "tcp-concurrent" if value.is_null() => {}
            "tcp-concurrent" => {
                let Some(enabled) = value.as_bool() else {
                    return unsupported("tcp-concurrent must be a boolean".into());
                };
                patch.tcp_concurrent = Some(enabled);
            }
            "log-level" if value.is_null() => {}
            "log-level" => {
                let Some(level) = value.as_str().and_then(LogLevel::parse) else {
                    return Response::message(400, "Bad Request", "Body invalid");
                };
                patch.log_level = Some(level);
            }
            "port" | "socks-port" | "mixed-port" | "redir-port" | "tproxy-port" => {
                let Some(port) = value.as_u64().and_then(|n| u16::try_from(n).ok()) else {
                    return unsupported(format!("{key} must be between 0 and 65535"));
                };
                match key.as_str() {
                    "port" => patch.http_port = Some(port),
                    "socks-port" => patch.socks_port = Some(port),
                    "redir-port" => {
                        patch.redir_port = crate::config::transparent_port(key, port, &mut warnings);
                    }
                    "tproxy-port" => {
                        patch.tproxy_port = crate::config::transparent_port(key, port, &mut warnings);
                    }
                    _ => patch.mixed_port = Some(port),
                }
            }
            "bind-address" => {
                patch.bind_ip = match value.as_str() {
                    Some("*") => Some(None),
                    Some(addr) => match addr.parse() {
                        Ok(addr) => Some(Some(addr)),
                        Err(_) => return unsupported("bind-address must be an IP address or *".into()),
                    },
                    None => return unsupported("bind-address must be a string".into()),
                };
            }
            "ipv6" if value.is_null() => {}
            "ipv6" => {
                let Some(enabled) = value.as_bool() else {
                    return Response::message(400, "Bad Request", "Body invalid");
                };
                patch.ipv6 = Some(enabled);
            }
            "allow-lan" => {
                patch.allow_lan = value.as_bool();
                if patch.allow_lan.is_none() {
                    return unsupported("allow-lan must be a boolean".into());
                }
            }
            other => changed.push(other.to_string()),
        }
    }
    if let Some(key) = changed.first() {
        return Response::message(
            400,
            "Bad Request",
            format!("{key} cannot be applied by this kernel at runtime"),
        );
    }
    let core = state.core.clone();
    match tokio::task::spawn_blocking(move || core.patch(patch)).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return Response::message(400, "Bad Request", error.to_string()),
        Err(error) => return Response::message(500, "Internal Server Error", error.to_string()),
    }
    for warning in warnings {
        state.core.log_bus.publish("warning", warning);
    }
    state.core.log_bus.publish("info", "configuration patched");
    Response::empty(204, "No Content")
}

// ---------------------------------------------------------------------------
// /proxies
// ---------------------------------------------------------------------------

fn proxy_name_uuid(name: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(name.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn adapter_fields(
    name: &str,
    type_name: &str,
    udp: bool,
    provider: Option<&str>,
    dialer_proxy: Option<&str>,
    with_id: bool,
) -> Map<String, Value> {
    let mut object = Map::new();
    object.insert("type".into(), json!(type_name));
    object.insert("name".into(), json!(name));
    object.insert("udp".into(), json!(udp));
    object.insert("uot".into(), json!(false));
    object.insert("xudp".into(), json!(false));
    object.insert("tfo".into(), json!(false));
    object.insert("mptcp".into(), json!(false));
    object.insert("smux".into(), json!(false));
    object.insert("interface".into(), json!(""));
    object.insert("routing-mark".into(), json!(0));
    object.insert("provider-name".into(), json!(provider.unwrap_or("")));
    object.insert("dialer-proxy".into(), json!(dialer_proxy.unwrap_or("")));
    object.insert("history".into(), json!([]));
    object.insert("extra".into(), json!({}));
    object.insert("alive".into(), json!(true));
    if with_id {
        object.insert("id".into(), json!(proxy_name_uuid(name)));
    }
    object
}

fn apply_probe_history(object: &mut Map<String, Value>, history: &crate::groups::ProbeHistory) {
    let snapshot = history.snapshot();
    let samples_json = |samples: &crate::groups::ProbeSamples| {
        Value::Array(samples.history.iter().map(|sample| {
            json!({ "time": system_time_rfc3339(sample.time), "delay": sample.delay })
        }).collect())
    };
    let urls: Map<_, _> = snapshot.urls.into_iter().map(|(url, samples)| {
        (url, json!({ "alive": samples.alive(), "history": samples_json(&samples) }))
    }).collect();
    object.insert("alive".into(), json!(snapshot.latest.alive()));
    object.insert("history".into(), samples_json(&snapshot.latest));
    object.insert("extra".into(), Value::Object(urls));
}

fn proxy_json(proxy: &Proxy, provider: Option<&str>) -> Value {
    let mut object = adapter_fields(
        &proxy.name,
        proxy.adapter_type_name(),
        proxy.udp_enabled(),
        provider,
        proxy.dialer_proxy(),
        true,
    );
    apply_probe_history(&mut object, proxy.probe_history());
    if let Some(reason) = proxy.unavailable_reason() {
        object.insert("alive".into(), json!(false));
        object.insert("error".into(), json!(reason));
    }
    Value::Object(object)
}

fn group_json(
    runtime: &crate::engine::RuntimeSnapshot,
    status: &crate::groups::GroupStatus,
) -> Value {
    let group_type = match status.kind {
        "select" => "Selector",
        "url-test" => "URLTest",
        "fallback" => "Fallback",
        "load-balance" => "LoadBalance",
        "smart" => "Smart",
        other => other,
    };
    let definition = runtime.groups.group_definition(&status.name);
    let udp = definition.map(|group| !group.disable_udp).unwrap_or(true);
    let mut object = adapter_fields(&status.name, group_type, udp, None, None, false);
    if let Some(reference) = runtime.groups.adapter_ref(&status.name) {
        let health = runtime.groups.adapter_probe_history(&status.name, &reference);
        apply_probe_history(&mut object, health);
    }
    object.insert("all".into(), json!(status.all));
    object.insert("hidden".into(), json!(status.hidden));
    object.insert("icon".into(), json!(status.icon));
    object.insert("emptyFallback".into(), json!(status.empty_fallback));
    match status.kind {
        "select" => {
            object.insert("now".into(), json!(status.now));
            let test_url = if status.test_url == crate::config::DEFAULT_TEST_URL {
                ""
            } else {
                status.test_url.as_str()
            };
            object.insert("testUrl".into(), json!(test_url));
        }
        "url-test" | "fallback" => {
            object.insert("now".into(), json!(status.now));
            object.insert(
                "testUrl".into(),
                json!(status.test_url),
            );
            object.insert("expectedStatus".into(), json!(status.expected_status));
            object.insert(
                "fixed".into(),
                json!(status.fixed.clone().unwrap_or_default()),
            );
        }
        "load-balance" | "smart" => {
            if status.kind == "smart" {
                object.insert("now".into(), json!(status.now));
            }
            object.insert("testUrl".into(), json!(status.test_url));
            object.insert("expectedStatus".into(), json!(status.expected_status));
        }
        _ => {}
    }
    Value::Object(object)
}

struct ProxyCatalog<'a>(&'a RuntimeSnapshot);

impl Serialize for ProxyCatalog<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        enum Entry<'a> {
            Builtin,
            Proxy(&'a Proxy),
            Group(&'a crate::groups::GroupStatus),
        }

        let runtime = self.0;
        let groups = runtime.groups.snapshot();
        // Keep the same key order and overwrite precedence as the JSON map,
        // but encode each adapter before materializing the next one.
        let mut entries = BTreeMap::new();
        for name in ["DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE"] {
            entries.insert(name, Entry::Builtin);
        }
        for name in ["PASS", "PASS-RULE"] {
            if let Some(proxy) = runtime.groups.pass_adapter(name) {
                entries.insert(name, Entry::Proxy(proxy));
            }
        }
        for proxy in &runtime.config.proxies {
            entries.insert(proxy.name.as_str(), Entry::Proxy(proxy));
        }
        for status in &groups {
            entries.insert(status.name.as_str(), Entry::Group(status));
        }

        let mut map = serializer.serialize_map(Some(entries.len()))?;
        for (name, entry) in entries {
            let value = match entry {
                Entry::Builtin => builtin_json(runtime, name),
                Entry::Proxy(proxy) => proxy_json(proxy, None),
                Entry::Group(status) => group_json(runtime, status),
            };
            map.serialize_entry(name, &value)?;
        }
        map.end()
    }
}

fn builtin_json(runtime: &crate::engine::RuntimeSnapshot, name: &str) -> Value {
    let kind = match name {
        "DIRECT" => "Direct",
        "REJECT" => "Reject",
        "REJECT-DROP" => "RejectDrop",
        "COMPATIBLE" => "Compatible",
        _ => "Direct",
    };
    let mut object = adapter_fields(name, kind, true, None, None, true);
    apply_probe_history(&mut object, runtime.groups.builtin_probe_history(name));
    Value::Object(object)
}

fn proxy_value(runtime: &crate::engine::RuntimeSnapshot, name: &str) -> Option<Value> {
    if matches!(name, "DIRECT" | "COMPATIBLE" | "REJECT" | "REJECT-DROP") {
        return Some(builtin_json(runtime, name));
    }
    if let Some(proxy) = runtime.groups.pass_adapter(name) {
        return Some(proxy_json(proxy, None));
    }
    if let Some(status) = runtime.groups.group_status(name) {
        return Some(group_json(runtime, &status));
    }
    if let Some(crate::groups::MemberRef::Proxy(proxy)) = runtime.groups.adapter_ref(name) {
        return Some(proxy_json(&proxy, None));
    }
    None
}

fn put_selection(request: &Request, state: &ControlState, group: &str) -> Response {
    let body = match serde_json::from_slice::<Value>(&request.body) {
        Ok(value) => value,
        Err(_) => return Response::message(400, "Bad Request", "Body invalid"),
    };
    let Some(name) = body.get("name").and_then(Value::as_str) else {
        return Response::message(400, "Bad Request", "Body invalid");
    };
    let selection = state.core.update_runtime(|runtime| runtime.groups.select(group, name));
    match selection {
        Ok(true) => {
            state.core.log_bus.publish(
                "info",
                format!("group '{group}' selected '{name}'"),
            );
            Response::empty(204, "No Content")
        }
        Ok(false) => Response::message(
            400,
            "Bad Request",
            "Selector update error: proxy not exist",
        ),
        Err(crate::groups::GroupError::UnknownGroup(_)) => {
            Response::message(404, "Not Found", "Resource not found")
        }
        Err(crate::groups::GroupError::UnknownMember(_, _)) => Response::message(
            400,
            "Bad Request",
            "Selector update error: proxy not exist",
        ),
        Err(error) => Response::message(400, "Bad Request", error.to_string()),
    }
}

fn delete_selection(group: &str, state: &ControlState) -> Response {
    state.core.update_runtime(|runtime| {
        if let Some(position) = runtime.groups.group_index(group) {
            if runtime.groups.clear_fixed_selection(position) {
                return Response::empty(204, "No Content");
            }
        } else if runtime.groups.adapter_ref(group).is_none() {
            return Response::message(404, "Not Found", "Resource not found");
        }
        Response::message(400, "Bad Request", "Body invalid")
    })
}

// ---------------------------------------------------------------------------
// /providers/proxies
// ---------------------------------------------------------------------------

fn provider_vehicle(vehicle: &ProviderVehicle) -> &'static str {
    match vehicle {
        ProviderVehicle::File { .. } => "File",
        ProviderVehicle::Http { .. } => "HTTP",
        ProviderVehicle::Inline => "Inline",
    }
}

fn rule_format_name(format: crate::config::RuleFormat) -> &'static str {
    match format {
        crate::config::RuleFormat::Yaml => "YamlRule",
        crate::config::RuleFormat::Text => "TextRule",
        crate::config::RuleFormat::Mrs => "MrsRule",
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProxyProvider<'a> {
    expected_status: Cow<'a, str>,
    name: &'a str,
    proxies: ProviderProxyRows<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subscription_info: Option<Value>,
    test_url: &'a str,
    #[serde(rename = "type")]
    provider_type: &'static str,
    updated_at: Cow<'a, str>,
    vehicle_type: &'static str,
}

enum ProviderProxyRows<'a> {
    Configured { provider: &'a str, snapshot: Arc<ProxyProviderSnapshot> },
    Default(&'a RuntimeSnapshot),
    Group(&'a RuntimeSnapshot, &'a [String]),
}

impl Serialize for ProviderProxyRows<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Configured { provider, snapshot } => {
                serializer.collect_seq(snapshot.proxies.iter().map(|proxy| proxy_json(proxy, Some(provider))))
            }
            Self::Default(runtime) => {
                let builtins = crate::config::DEFAULT_PROXY_PROVIDER_BUILTINS.into_iter()
                    .map(|name| builtin_json(runtime, name));
                let proxies = runtime.config.proxies.iter().map(|proxy| proxy_json(proxy, None));
                let groups = runtime.config.proxy_groups.iter().filter(|group| !group.synthetic)
                    .filter_map(|group| runtime.groups.group_status(&group.name))
                    .map(|status| group_json(runtime, &status));
                serializer.collect_seq(builtins.chain(proxies).chain(groups))
            }
            Self::Group(runtime, members) => {
                serializer.collect_seq(members.iter().filter_map(|name| proxy_value(runtime, name)))
            }
        }
    }
}

fn proxy_provider<'a>(runtime: &'a RuntimeSnapshot, provider: &'a str) -> Option<ProxyProvider<'a>> {
    if let Some(slot) = runtime.providers.proxy_provider(provider) {
        let snapshot = slot.snapshot();
        let (updated_at, subscription) = runtime.providers.proxy_refresh_info(provider, snapshot.updated_at);
        return Some(ProxyProvider {
            expected_status: Cow::Borrowed(&slot.config.health_check.expected_status),
            name: provider,
            proxies: ProviderProxyRows::Configured { provider, snapshot },
            subscription_info: subscription.map(|info| json!(info)),
            test_url: slot.config.health_check.url.as_deref().unwrap_or_default(),
            provider_type: "Proxy",
            updated_at: Cow::Owned(system_time_rfc3339(updated_at)),
            vehicle_type: provider_vehicle(&slot.config.vehicle),
        });
    }
    let (proxies, test_url, expected_status) = if provider == "default" {
        (ProviderProxyRows::Default(runtime), "", Cow::Borrowed("*"))
    } else {
        let group = runtime.groups.compatible_provider_group(provider)?;
        (ProviderProxyRows::Group(runtime, &group.proxies), group.url.as_str(), Cow::Owned(group.expected_status.as_spec()))
    };
    Some(ProxyProvider {
        expected_status,
        name: provider,
        proxies,
        subscription_info: None,
        test_url,
        provider_type: "Proxy",
        updated_at: Cow::Borrowed("0001-01-01T00:00:00Z"),
        vehicle_type: "Compatible",
    })
}

fn provider_is_compatible(runtime: &crate::engine::RuntimeSnapshot, provider: &str) -> bool {
    provider == "default" || runtime.groups.compatible_provider_group(provider).is_some()
}

fn compatible_provider_has_node(
    runtime: &crate::engine::RuntimeSnapshot,
    provider: &str,
    name: &str,
) -> bool {
    if provider == "default" {
        return crate::config::default_proxy_provider_names(&runtime.config.proxies, &runtime.config.proxy_groups)
            .any(|member| member == name);
    }
    runtime.groups.compatible_provider_group(provider)
        .is_some_and(|group| group.proxies.iter().any(|member| member == name))
}

struct ProxyProviders<'a>(&'a RuntimeSnapshot);

impl Serialize for ProxyProviders<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let runtime = self.0;
        let mut names: BTreeSet<_> = runtime.providers.proxy_provider_names().into_iter().collect();
        names.insert("default");
        names.extend(runtime.config.proxy_groups.iter()
            .filter(|group| !group.synthetic && !group.proxies.is_empty())
            .map(|group| group.name.as_str()));

        let mut map = serializer.serialize_map(None)?;
        for name in names {
            if let Some(provider) = proxy_provider(runtime, name) {
                map.serialize_entry(name, &provider)?;
            }
        }
        map.end()
    }
}

fn provider_node(
    runtime: &crate::engine::RuntimeSnapshot,
    provider: &str,
    name: &str,
) -> Option<Proxy> {
    runtime
        .providers
        .proxy_provider(provider)?
        .snapshot()
        .proxies
        .iter()
        .find(|proxy| proxy.name == name)
        .cloned()
}

/// Serialize each row straight into the response. A large ruleset otherwise
/// builds and clones a tree of JSON maps in addition to the encoded body.
#[derive(Serialize)]
struct RulesSnapshot<'a> {
    rules: RuleRows<'a>,
}

struct RuleRows<'a>(&'a RuntimeSnapshot);

impl Serialize for RuleRows<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Extra {
            hit_count: u64,
            last_hit: String,
        }

        #[derive(Serialize)]
        struct Row<'a> {
            index: usize,
            #[serde(rename = "type")]
            kind: &'static str,
            payload: Cow<'a, str>,
            proxy: &'a str,
            size: i64,
            extra: Extra,
        }

        let runtime = self.0;
        let config = &runtime.config;
        serializer.collect_seq(config.rules.iter().enumerate().map(|(index, rule)| {
            let size = match &rule.matcher {
                Matcher::RuleSet { name, .. } => runtime.providers.rule_provider(name)
                    .map_or(-1, |slot| i64::try_from(slot.snapshot().compiled.count).unwrap_or(i64::MAX)),
                _ => -1,
            };
            let proxy = match &rule.matcher {
                Matcher::SubRule { name, .. } => name.as_str(),
                _ => config.action_name_ref(rule.action),
            };
            let stat = runtime.rules.hit_stat(index);
            let last_hit = if stat.hit_count == 0 || stat.last_hit_ms == 0 {
                String::new()
            } else {
                system_time_rfc3339(UNIX_EPOCH + Duration::from_millis(stat.last_hit_ms))
            };
            let (kind, payload) = config.rule_fields(&rule.matcher, index, None);
            Row {
                index, kind, payload, proxy, size,
                extra: Extra { hit_count: stat.hit_count, last_hit },
            }
        }))
    }
}

fn rules_response(runtime: &RuntimeSnapshot) -> RulesSnapshot<'_> {
    RulesSnapshot { rules: RuleRows(runtime) }
}

// ---------------------------------------------------------------------------
// /providers/rules
// ---------------------------------------------------------------------------

fn rule_providers_map(runtime: &crate::engine::RuntimeSnapshot) -> Map<String, Value> {
    let mut map = Map::new();
    for name in runtime.providers.rule_provider_names() {
        let Some(slot) = runtime.providers.rule_provider(name) else {
            continue;
        };
        let snapshot = slot.snapshot();
        let mut object = Map::new();
        object.insert("behavior".into(), json!(match slot.config.behavior {
            crate::config::RuleBehavior::Domain => "Domain",
            crate::config::RuleBehavior::IpCidr => "IPCIDR",
            crate::config::RuleBehavior::Classical => "Classical",
        }));
        // Pinned inline providers leave `format` at its zero value (""); file
        // providers report the parsed format.
        object.insert(
            "format".into(),
            if matches!(slot.config.vehicle, ProviderVehicle::Inline) {
                json!("")
            } else {
                json!(rule_format_name(slot.config.format))
            },
        );
        object.insert("name".into(), json!(name));
        object.insert("ruleCount".into(), json!(snapshot.compiled.count));
        object.insert("type".into(), json!("Rule"));
        object.insert("vehicleType".into(), json!(provider_vehicle(&slot.config.vehicle)));
        object.insert(
            "updatedAt".into(),
            json!(system_time_rfc3339(runtime.providers.last_rule_check(name, snapshot.updated_at))),
        );
        if matches!(slot.config.vehicle, ProviderVehicle::Inline) {
            object.insert("payload".into(), json!(snapshot.payload.entries));
        }
        map.insert(name.to_string(), Value::Object(object));
    }
    map
}

// ---------------------------------------------------------------------------
// /connections
// ---------------------------------------------------------------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectionsSnapshot {
    connections: ConnectionRows,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    smart_events: Vec<crate::groups::SmartEvent>,
    download_total: u64,
    memory: u64,
    upload_total: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectionTrafficSnapshot<Rows> {
    upload_total: u64,
    download_total: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    by_chain: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unattributed: Option<crate::engine::TrafficBytes>,
    connections: Rows,
}

struct ChainTrafficRows(Vec<crate::engine::ChainTraffic>);

impl Serialize for ChainTrafficRows {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Row<'a> {
            id: String,
            chains: [&'a str; 2],
            #[serde(skip_serializing_if = "Option::is_none")]
            profile: Option<&'a crate::engine::TrafficProfile>,
            // Host and process for traffic insights; rows without them keep
            // the earlier shape.
            #[serde(skip_serializing_if = "Option::is_none")]
            metadata: Option<&'a crate::engine::TrafficMeta>,
            upload: u64,
            download: u64,
        }

        let rows = self.0.iter().enumerate().filter(|(_, row)| row.upload != 0 || row.download != 0);
        serializer.collect_seq(rows.map(|(index, row)| Row {
            id: format!("chain-{index}"),
            chains: [row.node.as_ref(), row.group.as_ref()],
            profile: row.profile.as_deref(),
            metadata: row.meta.as_deref(),
            upload: row.upload,
            download: row.download,
        }))
    }
}

struct ConnectionTrafficRows(Vec<Arc<OpenConnection>>);

impl Serialize for ConnectionTrafficRows {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Row<'a> {
            id: &'a str,
            chains: &'a [String],
            upload: u64,
            download: u64,
        }

        serializer.collect_seq(self.0.iter().map(|entry| Row {
            id: &entry.id,
            chains: &entry.chains,
            upload: entry.upload.load(Ordering::Relaxed),
            download: entry.download.load(Ordering::Relaxed),
        }))
    }
}

struct ConnectionRows {
    entries: Vec<Arc<OpenConnection>>,
    dns_mode: &'static str,
}

impl Serialize for ConnectionRows {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.entries.is_empty() {
            return serializer.serialize_none();
        }
        // Format one row at a time without retaining a second tree of all metadata.
        serializer.collect_seq(self.entries.iter().map(|entry| connection_json(entry, self.dns_mode)))
    }
}

fn connections_json(core: &ControlCore) -> ConnectionsSnapshot {
    let stats = core.counters.snapshot();
    ConnectionsSnapshot {
        smart_events: core.runtime.snapshot().groups.smart_events(),
        connections: ConnectionRows {
            entries: core.connections.snapshot(),
            dns_mode: core.runtime.snapshot().config.dns.enhanced_mode.as_str(),
        },
        download_total: stats.bytes_down,
        memory: rss_bytes(),
        upload_total: stats.bytes_up,
    }
}

fn connection_json(entry: &OpenConnection, dns_mode: &str) -> Value {
    let destination_ip = entry
        .destination_ip
        .map(|ip| ip.to_string())
        .unwrap_or_default();
    let mut row = json!({
        "id": entry.id,
        "metadata": {
            "network": entry.network,
            "type": entry.kind,
            "sourceIP": entry.source_ip.to_string(),
            "destinationIP": destination_ip,
            "sourceGeoIP": Value::Null,
            "destinationGeoIP": Value::Null,
            "sourceIPASN": "",
            "destinationIPASN": "",
            "sourcePort": entry.source_port.to_string(),
            "destinationPort": entry.destination_port.to_string(),
            "inboundIP": inbound_ip(entry),
            "inboundPort": entry.inbound_port.to_string(),
            "inboundName": entry.inbound_name,
            "inboundUser": entry.inbound_user.as_deref().unwrap_or_default(),
            "rematchName": entry.rematch_name.as_deref().unwrap_or_default(),
            "host": entry.host,
            "dnsMode": entry.sniffed_dns_mode.map_or(dns_mode, |mode| mode.as_str()),
            "uid": entry.uid.unwrap_or_default(),
            "dscp": entry.dscp,
            "process": entry.process_name.as_deref().unwrap_or_default(),
            "processPath": entry.process_path.as_deref().unwrap_or_default(),
            "processPid": entry.process_pid,
            "matchOrigin": entry.match_origin.map(crate::process::MatchOrigin::as_str),
            "appRuleId": entry.app_rule_id,
            "splitLaneId": entry.split_lane_id,
            "sessionId": entry.process_lineage.as_ref().and_then(|l| l.session_id.as_deref()),
            "lineage": entry.process_lineage.as_ref().map(|l| &l.chain),
            "specialProxy": "",
            "specialRules": entry.special_rules.as_deref().unwrap_or_default(),
            "remoteDestination": if entry.host.is_empty() { destination_ip } else { entry.host.clone() },
            "sniffHost": entry.sniffed_host.as_deref().unwrap_or_default(),
        },
        "upload": entry.upload.load(Ordering::Relaxed),
        "download": entry.download.load(Ordering::Relaxed),
        "start": system_time_rfc3339(entry.start),
        "chains": entry.chains,
        "providerChains": [],
        "rule": entry.rule,
        "rulePayload": entry.rule_payload,
    });
    if let Some(decision) = &entry.smart_decision {
        row["smartDecision"] = json!(decision);
    }
    row
}

fn inbound_ip(entry: &OpenConnection) -> String {
    entry.source_ip.to_string()
}

// ---------------------------------------------------------------------------
// /billow/* endpoints (R6, R9, R10)
// ---------------------------------------------------------------------------

fn billow_diagnostics_connections(request: &Request, core: &ControlCore) -> Response {
    let limit = match request.query("limit") {
        None | Some("") => None,
        Some(raw) => match raw.parse::<usize>() {
            Ok(n) if n > 0 => Some(n),
            _ => return Response::message(400, "Bad Request", "invalid limit"),
        },
    };
    let code_filter = match request.query("code") {
        None | Some("") => None,
        Some(raw) => match crate::engine::DiagnosticCode::parse(raw) {
            Some(code) => Some(code),
            None => return Response::message(400, "Bad Request", "invalid diagnostic code"),
        },
    };
    let process_filter = request.query("process");
    let inbound_filter = request.query("inbound");
    let events = core
        .diagnostics
        .snapshot(limit, code_filter, process_filter, inbound_filter);
    Response::json(
        200,
        "OK",
        json!({
            "events": events,
            "total": core.diagnostics.len(),
            "capacity": crate::engine::MAX_DIAGNOSTIC_EVENTS,
            "circuitBreakers": core.circuit_breakers.list(),
        }),
    )
}

fn billow_diagnostics_connections_delete(core: &ControlCore) -> Response {
    let cleared = core.diagnostics.len();
    core.diagnostics.clear();
    Response::json(
        200,
        "OK",
        json!({
            "cleared": cleared,
            "total": core.diagnostics.len(),
        }),
    )
}

fn billow_process_tree(request: &Request, core: &ControlCore) -> Response {
    let mut snapshot = core.lineage.snapshot_tree();
    let filter = request
        .query("filter")
        .map(str::trim)
        .unwrap_or("all")
        .to_ascii_lowercase();
    let only_with_connections = request
        .query("onlyWithConnections")
        .or_else(|| request.query("only_with_connections"))
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");

    if filter != "all" || only_with_connections {
        fn filter_node(
            mut node: crate::process::ProcessTreeNode,
            filter: &str,
            only_with_connections: bool,
        ) -> Option<crate::process::ProcessTreeNode> {
            let children: Vec<_> = node
                .children
                .into_iter()
                .filter_map(|child| filter_node(child, filter, only_with_connections))
                .collect();
            let self_filter_ok = match filter {
                "controlled" => node.rule_id.is_some() || node.session_id.is_some(),
                "cli" => {
                    node.session_id.is_some()
                        || matches!(
                            node.origin,
                            crate::process::MatchOrigin::Cli
                                | crate::process::MatchOrigin::Shim
                                | crate::process::MatchOrigin::Job
                        )
                }
                _ => true,
            };
            let self_conn_ok = !only_with_connections || node.active_connections > 0;
            if (self_filter_ok && self_conn_ok) || !children.is_empty() {
                node.children = children;
                Some(node)
            } else {
                None
            }
        }

        fn count_nodes(nodes: &[crate::process::ProcessTreeNode]) -> usize {
            nodes.iter().map(|n| 1 + count_nodes(&n.children)).sum()
        }

        snapshot.trees = snapshot
            .trees
            .into_iter()
            .filter_map(|tree| filter_node(tree, &filter, only_with_connections))
            .collect();
        snapshot.total_trees = snapshot.trees.len();
        snapshot.total_nodes = count_nodes(&snapshot.trees);
    }

    Response::json(200, "OK", snapshot)
}

#[derive(Deserialize)]
struct SessionRegisterBody {
    #[serde(default, alias = "sessionId")]
    session_id: String,
    #[serde(alias = "rootPid")]
    root_pid: u32,
    #[serde(default, alias = "rootCreationTime")]
    root_creation_time: u64,
    #[serde(default, alias = "jobId")]
    job_id: Option<String>,
    #[serde(default)]
    origin: crate::process::MatchOrigin,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    strict: bool,
    #[serde(default, alias = "failClosed")]
    fail_closed: bool,
    #[serde(default, alias = "allowQuic")]
    allow_quic: bool,
    #[serde(default = "default_true_bool", alias = "inheritChildren")]
    inherit_children: bool,
    #[serde(default, alias = "bypassTailscale")]
    bypass_tailscale: bool,
    #[serde(default, alias = "bypassLan")]
    bypass_lan: bool,
    #[serde(default, alias = "ruleId")]
    rule_id: Option<String>,
}

fn default_true_bool() -> bool {
    true
}

fn billow_sessions_post(request: &Request, core: &ControlCore) -> Response {
    let body: SessionRegisterBody = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(_) => return Response::message(400, "Bad Request", "Body invalid"),
    };
    if body.root_pid == 0 {
        return Response::message(400, "Bad Request", "root_pid must be non-zero");
    }
    if body.strict
        && body
            .target
            .as_deref()
            .is_some_and(|t| t.trim().eq_ignore_ascii_case("DIRECT"))
    {
        return Response::message(400, "Bad Request", "strict session cannot target DIRECT");
    }
    let session_id = if body.session_id.trim().is_empty() {
        uuid::Uuid::new_v4().to_string()
    } else {
        body.session_id.trim().to_string()
    };
    let created_at_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let session = crate::process::CliSession {
        session_id: session_id.clone(),
        root_pid: body.root_pid,
        root_creation_time: body.root_creation_time,
        job_id: body.job_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        origin: body.origin,
        target: body.target.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        strict: body.strict,
        fail_closed: body.fail_closed,
        allow_quic: body.allow_quic,
        inherit_children: body.inherit_children,
        bypass_tailscale: body.bypass_tailscale,
        bypass_lan: body.bypass_lan,
        rule_id: body.rule_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        created_at_ms,
    };
    core.lineage.register_session(session.clone());
    let stored = core
        .lineage
        .list_sessions()
        .into_iter()
        .find(|s| s.session_id == session_id)
        .unwrap_or(session);
    Response::json(200, "OK", json!({ "session": stored }))
}

#[derive(Deserialize, Default)]
struct SessionDeleteBody {
    #[serde(default, alias = "sessionId", alias = "id")]
    session_id: Option<String>,
    #[serde(default = "default_true_bool", alias = "closeConnections")]
    close_connections: bool,
}

fn billow_sessions_delete(
    request: &Request,
    core: &ControlCore,
    path_id: Option<&str>,
) -> Response {
    let body: SessionDeleteBody = if request.body.is_empty() {
        SessionDeleteBody::default()
    } else {
        match serde_json::from_slice(&request.body) {
            Ok(body) => body,
            Err(_) => return Response::message(400, "Bad Request", "Body invalid"),
        }
    };
    let id = path_id
        .or_else(|| request.query("id"))
        .or_else(|| request.query("session_id"))
        .or_else(|| request.query("sessionId"))
        .or(body.session_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(id) = id else {
        return Response::message(400, "Bad Request", "session_id is required");
    };
    let removed = core.lineage.unregister_session(id);
    let closed = if body.close_connections {
        core.connections.close_matching(|conn| {
            conn.process_lineage
                .as_ref()
                .and_then(|l| l.session_id.as_deref())
                == Some(id)
        })
    } else {
        0
    };
    if removed.is_none() {
        return Response::message(404, "Not Found", "Session not found");
    }
    Response::json(
        200,
        "OK",
        json!({
            "removed": true,
            "sessionId": id,
            "closedConnections": closed,
        }),
    )
}

#[derive(Deserialize)]
struct CircuitBreakPostBody {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default, alias = "ruleId")]
    rule_id: Option<String>,
    #[serde(default, alias = "inboundName")]
    inbound_name: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default = "default_true_bool", alias = "closeExisting")]
    close_existing: bool,
}

fn billow_circuit_break_post(request: &Request, core: &ControlCore) -> Response {
    let body: CircuitBreakPostBody = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(_) => return Response::message(400, "Bad Request", "Body invalid"),
    };
    let group = body.group.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let rule_id = body.rule_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let inbound_name = body
        .inbound_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if group.is_none() && rule_id.is_none() && inbound_name.is_none() {
        return Response::message(
            400,
            "Bad Request",
            "at least one of group, rule_id, or inbound_name is required",
        );
    }
    let id = body
        .id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            crate::engine::CircuitBreakerEntry::derived_id(
                group.as_deref(),
                rule_id.as_deref(),
                inbound_name.as_deref(),
            )
        });
    let created_at_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let entry = crate::engine::CircuitBreakerEntry {
        id,
        group,
        rule_id,
        inbound_name,
        reason: body.reason.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        created_at_ms,
    };
    let active = core.circuit_breakers.trip(entry);
    let closed_connections = if body.close_existing {
        core.connections
            .close_matching(|conn| active.matches_connection(conn))
    } else {
        0
    };
    Response::json(
        200,
        "OK",
        json!({
            "circuitBreaker": active,
            "closedConnections": closed_connections,
            "circuitBreakers": core.circuit_breakers.list(),
        }),
    )
}

#[derive(Deserialize, Default)]
struct CircuitBreakDeleteBody {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default, alias = "ruleId")]
    rule_id: Option<String>,
    #[serde(default, alias = "inboundName")]
    inbound_name: Option<String>,
}

fn billow_circuit_break_delete(
    request: &Request,
    core: &ControlCore,
    path_id: Option<&str>,
) -> Response {
    let body: CircuitBreakDeleteBody = if request.body.is_empty() {
        CircuitBreakDeleteBody::default()
    } else {
        match serde_json::from_slice(&request.body) {
            Ok(body) => body,
            Err(_) => return Response::message(400, "Bad Request", "Body invalid"),
        }
    };
    let id = path_id
        .or_else(|| request.query("id"))
        .or(body.id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let group = request
        .query("group")
        .or(body.group.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let rule_id = request
        .query("rule_id")
        .or_else(|| request.query("ruleId"))
        .or(body.rule_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let inbound_name = request
        .query("inbound_name")
        .or_else(|| request.query("inboundName"))
        .or(body.inbound_name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let removed = if let Some(exact_id) = id {
        if group.is_none() && rule_id.is_none() && inbound_name.is_none() {
            usize::from(core.circuit_breakers.remove_by_id(exact_id).is_some())
        } else {
            core.circuit_breakers
                .clear_matching(Some(exact_id), group, rule_id, inbound_name)
        }
    } else {
        core.circuit_breakers
            .clear_matching(None, group, rule_id, inbound_name)
    };
    Response::json(
        200,
        "OK",
        json!({
            "removed": removed,
            "circuitBreakers": core.circuit_breakers.list(),
        }),
    )
}

// ---------------------------------------------------------------------------
// Delay tests
// ---------------------------------------------------------------------------

enum DelayError {
    Failed(String),
}

fn expected_matches(spec: Option<&str>, status: u16) -> bool {
    let Some(spec) = spec.map(str::trim).filter(|spec| !spec.is_empty()) else {
        return true;
    };
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() || part == "*" {
            return true;
        }
        if let Some((start, end)) = part.split_once('-') {
            let (Ok(start), Ok(end)) = (start.trim().parse::<u16>(), end.trim().parse::<u16>())
            else {
                return false;
            };
            if (start..=end).contains(&status) {
                return true;
            }
        } else if part.parse::<u16>() == Ok(status) {
            return true;
        }
    }
    false
}

fn resolve_tailscale_proxy(
    runtime: &crate::engine::RuntimeSnapshot,
    name: &str,
) -> Result<Arc<crate::proxies::Proxy>, Response> {
    let missing = || Response::message(404, "Not Found", "Tailscale node not found");
    let proxy = match runtime.groups.adapter_ref(name) {
        Some(crate::groups::MemberRef::Proxy(proxy)) => proxy,
        None => {
            let mut matches = runtime
                .providers
                .proxy_provider_names()
                .into_iter()
                .filter_map(|provider| provider_node(runtime, provider, name));
            let Some(proxy) = matches.next() else {
                return Err(missing());
            };
            if matches.next().is_some() {
                return Err(Response::message(409, "Conflict", "Ambiguous Tailscale node"));
            }
            Arc::new(proxy)
        }
        _ => return Err(missing()),
    };
    if !matches!(proxy.protocol, crate::proxies::Protocol::Tailscale(_)) {
        return Err(missing());
    }
    Ok(proxy)
}

async fn tailscale_login(state: &Arc<ControlState>, name: &str, check: bool) -> Response {
    use crate::outbound;
    let runtime = state.core.runtime.snapshot();
    let proxy = match resolve_tailscale_proxy(&runtime, name) {
        Ok(proxy) => proxy,
        Err(response) => return response,
    };
    let crate::proxies::Protocol::Tailscale(option) = &proxy.protocol else {
        unreachable!("validated above")
    };
    let chain = match runtime
        .groups
        .proxy_chain(&proxy, crate::config::NetworkKind::Tcp, false)
    {
        Ok(chain) => chain,
        Err(_) => {
            return Response::message(
                502,
                "Bad Gateway",
                "Tailscale dialer-proxy unavailable",
            );
        }
    };
    let via: Vec<&crate::proxies::Proxy> = chain.iter().skip(1).map(Arc::as_ref).collect();
    let limit = Duration::from_secs(10);
    let login = option.device.login(option, &via, &runtime.tls, limit, check);
    let login = outbound::with_dialer(proxy.dialer.clone(), login);
    let login = outbound::with_direct_hosts(runtime.hosts.clone(), login);
    let login = outbound::with_dial_ipv6(runtime.groups.ipv6.clone(), login);
    let login = outbound::with_tcp_keepalive(runtime.config.tcp_keepalive, login);
    let login = runtime.groups.egress.scope(login);
    let login = async {
        match &runtime.dns {
            Some(dns) => outbound::with_proxy_dns(dns.clone(), login).await,
            None => login.await,
        }
    };
    let mut changes = runtime.groups.probe_changes();
    if !runtime.groups.health_probes_enabled() {
        return Response::message(503, "Service Unavailable", "Network paused");
    }
    tokio::select! {
        _ = changes.changed() => Response::message(503, "Service Unavailable", "Configuration changed"),
        result = tokio::time::timeout(limit, login) => match result {
            Ok(Ok(Some(link))) => Response::json(200, "OK", json!({"status":"pending", "auth_url":link})),
            Ok(Ok(None)) => Response::json(200, "OK", json!({"status":"authorized"})),
            Ok(Err(_)) => Response::message(502, "Bad Gateway", "Tailscale registration failed"),
            Err(_) => Response::message(504, "Gateway Timeout", "Tailscale registration timed out"),
        }
    }
}

fn tailscale_status(state: &Arc<ControlState>, name: &str) -> Response {
    let runtime = state.core.runtime.snapshot();
    let proxy = match resolve_tailscale_proxy(&runtime, name) {
        Ok(proxy) => proxy,
        Err(response) => return response,
    };
    let crate::proxies::Protocol::Tailscale(option) = &proxy.protocol else {
        unreachable!("validated above")
    };
    let via_dialer_proxy = option
        .dialer_proxy
        .as_deref()
        .is_some_and(|v| !v.is_empty() && !v.eq_ignore_ascii_case("DIRECT"));
    let status = option.device.status(option, via_dialer_proxy);
    Response::json(200, "OK", status)
}

#[derive(serde::Deserialize)]
struct TailscalePingBody {
    target: String,
}

async fn tailscale_ping(state: &Arc<ControlState>, name: &str, body: &[u8]) -> Response {
    use crate::outbound;
    let Ok(parsed) = serde_json::from_slice::<TailscalePingBody>(body) else {
        return Response::message(400, "Bad Request", "Body invalid");
    };
    let target = parsed.target.trim().to_string();
    if target.is_empty() || target.len() > 255 || target.chars().any(char::is_control) {
        return Response::message(400, "Bad Request", "Body invalid");
    }
    let runtime = state.core.runtime.snapshot();
    let proxy = match resolve_tailscale_proxy(&runtime, name) {
        Ok(proxy) => proxy,
        Err(response) => return response,
    };
    let crate::proxies::Protocol::Tailscale(option) = &proxy.protocol else {
        unreachable!("validated above")
    };
    if !runtime.groups.health_probes_enabled() {
        return Response::message(503, "Service Unavailable", "Network paused");
    }
    let chain = match runtime
        .groups
        .proxy_chain(&proxy, crate::config::NetworkKind::Tcp, false)
    {
        Ok(chain) => chain,
        Err(_) => {
            return Response::json(
                200,
                "OK",
                crate::outbound::tailscale::TailscalePingResult {
                    ok: false,
                    target,
                    resolved_ip: None,
                    path: "derp",
                    latency_ms: None,
                    error: Some("Tailscale dialer-proxy unavailable".into()),
                },
            );
        }
    };
    let via: Vec<&crate::proxies::Proxy> = chain.iter().skip(1).map(Arc::as_ref).collect();
    let limit = Duration::from_secs(10);
    let ping = option
        .device
        .ping(option, &via, &target, &runtime.tls, limit);
    let ping = outbound::with_dialer(proxy.dialer.clone(), ping);
    let ping = outbound::with_direct_hosts(runtime.hosts.clone(), ping);
    let ping = outbound::with_dial_ipv6(runtime.groups.ipv6.clone(), ping);
    let ping = outbound::with_tcp_keepalive(runtime.config.tcp_keepalive, ping);
    let ping = runtime.groups.egress.scope(ping);
    let ping = async {
        match &runtime.dns {
            Some(dns) => outbound::with_proxy_dns(dns.clone(), ping).await,
            None => ping.await,
        }
    };
    let mut changes = runtime.groups.probe_changes();
    tokio::select! {
        _ = changes.changed() => Response::message(503, "Service Unavailable", "Configuration changed"),
        result = tokio::time::timeout(limit, ping) => match result {
            Ok(outcome) => Response::json(200, "OK", outcome),
            Err(_) => Response::json(
                200,
                "OK",
                crate::outbound::tailscale::TailscalePingResult {
                    ok: false,
                    target,
                    resolved_ip: None,
                    path: "derp",
                    latency_ms: None,
                    error: Some("Tailscale ping timed out".into()),
                },
            ),
        }
    }
}

async fn tailscale_logout(state: &Arc<ControlState>, name: &str) -> Response {
    let runtime = state.core.runtime.snapshot();
    let proxy = match resolve_tailscale_proxy(&runtime, name) {
        Ok(proxy) => proxy,
        Err(response) => return response,
    };
    let crate::proxies::Protocol::Tailscale(option) = &proxy.protocol else {
        unreachable!("validated above")
    };
    match option.device.logout(option).await {
        Ok(()) => Response::json(200, "OK", json!({"status": "logged_out"})),
        Err(_) => Response::message(500, "Internal Server Error", "Tailscale logout failed"),
    }
}

async fn proxy_delay(
    request: &Request,
    state: &ControlState,
    name: &str,
    provider: Option<&str>,
) -> Response {
    let Some(timeout_text) = request.query("timeout") else {
        return Response::message(400, "Bad Request", "Body invalid");
    };
    let Ok(timeout_ms) = timeout_text.parse::<i64>() else {
        return Response::message(400, "Bad Request", "Body invalid");
    };
    if !(i16::MIN as i64..=i16::MAX as i64).contains(&timeout_ms) {
        return Response::message(400, "Bad Request", "Body invalid");
    }
    if let Some(expected) = request.query("expected") {
        if expected != "*" && !expected_ranges_valid(expected) {
            return Response::message(400, "Bad Request", "Body invalid");
        }
    }
    let url = request.query("url").unwrap_or_default();
    let runtime = state.core.runtime.snapshot();
    let node = match provider {
        Some(provider) => match provider_node(&runtime, provider, name) {
            Some(proxy) => crate::groups::MemberRef::Proxy(Arc::new(proxy)),
            None => {
                // A Compatible provider (group or reserved `default`) exposes
                // its members through the same route; resolve them like
                // `/proxies/:name/delay` once membership is confirmed.
                match runtime.groups.adapter_ref(name) {
                    Some(node)
                        if provider_is_compatible(&runtime, provider)
                            && compatible_provider_has_node(&runtime, provider, name) =>
                    {
                        node
                    }
                    _ => return Response::message(404, "Not Found", "Resource not found"),
                }
            }
        },
        None => match runtime.groups.adapter_ref(name) {
            Some(node) => node,
            None => return Response::message(404, "Not Found", "Resource not found"),
        },
    };
    let timeout = Duration::from_millis(timeout_ms.max(1) as u64);
    let expected = request.query("expected").map(str::to_string);
    let tls = runtime.tls.clone();
    let counters = state.core.counters.clone();
    let mut changes = runtime.groups.probe_changes();
    let Some(epoch) = *changes.borrow_and_update() else {
        return Response::message(503, "Service Unavailable", "Delay test configuration retired");
    };
    if !runtime.groups.health_probes_enabled() {
        return Response::message(503, "Service Unavailable", "Delay test unavailable while the network is paused");
    }
    let measure = crate::outbound::with_direct_hosts(
        runtime.hosts.clone(),
        measure_delay(&runtime, &node, url, timeout, &tls),
    );
    let measure = crate::outbound::with_dial_ipv6(runtime.groups.ipv6.clone(), measure);
    let measure = runtime.groups.egress.scope(measure);
    let measure = crate::outbound::with_tcp_keepalive(
        runtime.config.tcp_keepalive,
        async {
            match &runtime.dns {
                Some(dns) => crate::outbound::with_proxy_dns(dns.clone(), measure).await,
                None => measure.await,
            }
        },
    );
    let result = tokio::select! {
        biased;
        _ = changes.changed() => {
            return Response::message(
                503, "Service Unavailable", "Delay test cancelled by a network or configuration change",
            );
        }
        result = tokio::time::timeout(timeout, measure) => result,
    };
    let history = runtime.groups.adapter_probe_history(name, &node);
    if let Ok(Ok(measurement)) = &result {
        counters.record_download(measurement.received, None);
        let matched = expected_matches(expected.as_deref(), measurement.status);
        runtime.groups.record_probe(epoch, history, url, measurement.delay, matched, false);
    } else {
        runtime.groups.record_probe(epoch, history, url, 0, false, false);
    }
    match result {
        Err(_) => Response::message(504, "Gateway Timeout", "Timeout"),
        Ok(Ok(measurement)) => Response::json(200, "OK", json!({ "delay": measurement.delay })),
        Ok(Err(DelayError::Failed(detail))) => {
            tracing::debug!("delay test failed: {detail}");
            Response::message(
                503,
                "Service Unavailable",
                "An error occurred in the delay test",
            )
        }
    }
}

fn expected_ranges_valid(spec: &str) -> bool {
    spec.split(',').all(|part| {
        let part = part.trim();
        if part.is_empty() {
            return true;
        }
        match part.split_once('-') {
            Some((start, end)) => {
                start.trim().parse::<u16>().is_ok() && end.trim().parse::<u16>().is_ok()
            }
            None => part.parse::<u16>().is_ok(),
        }
    })
}

async fn measure_delay(
    runtime: &Arc<crate::engine::RuntimeSnapshot>,
    node: &crate::groups::MemberRef,
    url: &str,
    timeout: Duration,
    tls: &Arc<crate::outbound::tls::ClientTls>,
) -> Result<crate::outbound::http_probe::Measurement, DelayError> {
    use crate::groups::{Builtin, MemberRef, Selected};
    use crate::outbound::http_probe::ProbeUrl;
    let Some(ProbeUrl { host, tls: https, port, path }) = ProbeUrl::parse(url) else {
        return Err(DelayError::Failed("unsupported url".to_string()));
    };
    let target = Target::new(&host, host.parse().ok()).with_port(port);
    let selected = match node {
        MemberRef::Builtin(Builtin::Direct | Builtin::Compatible) => Selected::Direct,
        MemberRef::Builtin(Builtin::Reject) => Selected::Reject,
        MemberRef::Builtin(Builtin::RejectDrop) => Selected::RejectDrop,
        MemberRef::Proxy(proxy) => Selected::Proxy {
            proxy: proxy.clone(),
            path: Vec::new(),
        },
        MemberRef::Group(index) => runtime
            .groups
            .resolve_action(Action::Group(*index), &target, false)
            .map_err(|error| DelayError::Failed(error.to_string()))?,
    };
    let start = Instant::now();
    let stream: crate::outbound::BoxStream = match &selected {
        Selected::Direct => {
            crate::outbound::dial_direct(
                &crate::outbound::Target { host: host.clone(), port }, crate::outbound::TcpDestination::Internal,
            )
                .await.map_err(|error| DelayError::Failed(error.to_string()))?.stream
        }
        Selected::Proxy { proxy, .. } => {
            let chain = runtime.groups.proxy_chain(proxy, NetworkKind::Tcp, true)
                .map_err(|error| DelayError::Failed(error.to_string()))?;
            let hops: Vec<_> = chain.iter().map(Arc::as_ref).collect();
            let dialed = crate::outbound::dial_chain(
                &hops,
                &crate::outbound::Target {
                    host: host.clone(),
                    port,
                },
                Duration::from_secs(10),
                tls,
            )
            .await
            .map_err(|error| DelayError::Failed(error.to_string()))?;
            dialed.stream
        }
        Selected::Reject | Selected::RejectDrop => {
            return Err(DelayError::Failed("rejected".to_string()))
        }
    };
    let stream = if https {
        let settings = crate::proxies::TlsSettings::default();
        Box::new(crate::outbound::tls::wrap_stream(stream, &host, &settings, tls)
            .await.map_err(|error| DelayError::Failed(format!("tls: {error}")))?) as crate::outbound::BoxStream
    } else {
        stream
    };
    crate::outbound::http_probe::measure(
        stream, &host, port, https, &path, runtime.groups.unified_delay(), start, timeout,
    ).await.map_err(|error| DelayError::Failed(error.to_string()))
}

// ---------------------------------------------------------------------------
// Streams
// ---------------------------------------------------------------------------

enum StreamKind {
    Logs(LogLevel),
    Traffic { summary: bool, period: Duration },
    Memory,
    Connections { interval: u64 },
}

async fn run_stream(
    conn: &mut BoxConn,
    request: &Request,
    state: &ControlState,
    kind: StreamKind,
) {
    // Subscribe before the successful response head reaches the client.
    let subscription = match kind {
        StreamKind::Logs(level) => Some(state.core.log_bus.subscribe(level)),
        _ => None,
    };
    let websocket = request.is_websocket();
    if websocket {
        if !write_websocket_upgrade(conn, request, state).await { return }
    } else if write_stream_head(conn, request, state).await.is_err() {
        return;
    }
    match kind {
        StreamKind::Logs(level) => {
            log_stream(conn, request, level, subscription.expect("log subscription")).await;
        }
        StreamKind::Traffic { summary, period } => {
            let mut samples = TrafficSampler::default();
            if websocket {
                websocket_samples(conn, Duration::from_secs(1), || {
                    samples.sample(state, Instant::now(), false)
                }).await;
            } else {
                ndjson_samples(conn, period, || samples.sample(state, Instant::now(), summary)).await;
            }
        }
        StreamKind::Memory if websocket => {
            websocket_samples(conn, Duration::from_secs(1), memory_sample).await;
        }
        StreamKind::Memory => ndjson_samples(conn, Duration::from_secs(1), memory_sample).await,
        StreamKind::Connections { interval } => {
            websocket_samples(conn, Duration::from_millis(interval), || connections_json(&state.core)).await;
        }
    }
}

fn requested_log_level(request: &Request) -> Result<LogLevel, Response> {
    let level = match request.query("level") {
        None | Some("") => "info",
        Some(level) => level,
    };
    LogLevel::parse(level)
        .filter(|parsed| parsed.as_str() == level)
        .ok_or_else(|| Response::message(400, "Bad Request", "Body invalid"))
}

fn log_record_json(record: &LogRecord, structured: bool) -> Vec<u8> {
    if structured {
        let level = match record.level {
            "warning" => "warn",
            other => other,
        };
        let value = json!({
            "time": local_time_only(),
            "level": level,
            "message": record.payload,
            "fields": [],
        });
        let mut bytes = serde_json::to_vec(&value).unwrap_or_default();
        bytes.push(b'\n');
        bytes
    } else {
        let value = json!({"type": record.level, "payload": record.payload});
        let mut bytes = serde_json::to_vec(&value).unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }
}

// Log streams may stay quiet indefinitely. Observe the peer independently of
// the next matching record so closing the GUI releases the socket and receiver.
async fn log_stream(
    conn: &mut BoxConn,
    request: &Request,
    level: LogLevel,
    mut subscription: crate::logging::LogSubscription<'_>,
) {
    let websocket = request.is_websocket();
    let structured = request.query("format") == Some("structured");
    let (mut reader, mut writer) = tokio::io::split(conn);
    let mut probe_delay = None;
    loop {
        let delay = probe_delay;
        let inbound = async {
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
                Ok(StreamPeerEvent::HttpEof)
            } else {
                stream_peer_event(&mut reader, websocket).await
            }
        };
        tokio::pin!(inbound);
        loop {
            tokio::select! {
                control = &mut inbound => {
                    match control {
                        Ok(StreamPeerEvent::HttpEof) => {
                            // A client can half-close its request and keep reading.
                            // Whitespace is legal between JSON records. A second
                            // small write detects a fully closed TCP peer.
                            if write_chunk(&mut writer, b" ").await.is_err() { return }
                            probe_delay = Some(if probe_delay.is_none() {
                                Duration::from_millis(100)
                            } else { Duration::from_secs(30) });
                        }
                        Ok(StreamPeerEvent::Ping(bytes)) => {
                            if write_ws_frame(&mut writer, 0xA, &bytes).await.is_err() { return }
                        }
                        Ok(StreamPeerEvent::Close(bytes)) => {
                            let _ = write_ws_frame(&mut writer, 0x8, &bytes).await;
                            return;
                        }
                        Err(_) => return,
                    }
                    break;
                }
                record = subscription.records.recv() => {
                    let record = match record {
                        Ok(record) if level.includes_record(record.level) => record,
                        Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => return,
                    };
                    let bytes = log_record_json(&record, structured);
                    let sent = if websocket {
                        write_ws_frame(&mut writer, 1, &bytes).await
                    } else {
                        write_chunk(&mut writer, &bytes).await
                    };
                    if sent.is_err() { return }
                }
            }
        }
    }
}

enum StreamPeerEvent {
    HttpEof,
    Ping(Vec<u8>),
    Close(Vec<u8>),
}

async fn stream_peer_event(reader: &mut (impl AsyncRead + Unpin), websocket: bool) -> io::Result<StreamPeerEvent> {
    if !websocket {
        // HTTP/1.1 response uses Connection: close. There is no next request.
        let mut discard = [0u8; 64];
        while reader.read(&mut discard).await? != 0 {}
        return Ok(StreamPeerEvent::HttpEof);
    }
    loop {
        let header = reader.read_u16().await?;
        let opcode = ((header >> 8) & 15) as u8;
        let short = header & 127;
        let control = opcode >= 8;
        if header & 0x7080 != 0x0080 || (control && (header & 0x8000 == 0 || short > 125)) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let len = match short {
            126 => u64::from(reader.read_u16().await?),
            127 => reader.read_u64().await?,
            n => u64::from(n),
        };
        let mut mask = [0; 4];
        reader.read_exact(&mut mask).await?;
        if matches!(opcode, 8 | 9) {
            let mut bytes = vec![0; len as usize]; // control frames are at most 125 bytes
            reader.read_exact(&mut bytes).await?;
            for (i, byte) in bytes.iter_mut().enumerate() { *byte ^= mask[i % 4]; }
            return Ok(if opcode == 8 { StreamPeerEvent::Close(bytes) } else { StreamPeerEvent::Ping(bytes) });
        }
        // Controller streams only publish updates. Discard application data and
        // pong frames without allocating a client-sized payload buffer.
        if tokio::io::copy(&mut reader.take(len), &mut tokio::io::sink()).await? < len {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TrafficSample {
    up: u64,
    down: u64,
    up_total: u64,
    down_total: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    connection_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    elapsed_micros: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sampled_micros: Option<u64>,
}

#[derive(Default)]
struct TrafficSampler {
    last: Option<(Instant, u64, u64)>,
}

impl TrafficSampler {
    fn sample(&mut self, state: &ControlState, now: Instant, summary: bool) -> TrafficSample {
        let up_total = state.core.counters.bytes_up.load(Ordering::Relaxed);
        let down_total = state.core.counters.bytes_down.load(Ordering::Relaxed);
        let (up, down, elapsed) = self.last.replace((now, up_total, down_total))
            .map_or((0, 0, Duration::ZERO), |(previous, up, down)| {
                let elapsed = now.duration_since(previous);
                if elapsed.is_zero() {
                    return (0, 0, elapsed);
                }
                let rate = |total: u64, last| (total.saturating_sub(last) as f64 / elapsed.as_secs_f64()).round() as u64;
                (rate(up_total, up), rate(down_total, down), elapsed)
            });
        TrafficSample {
            up,
            down,
            up_total,
            down_total,
            connection_count: summary.then(|| state.core.connections.len()),
            elapsed_micros: summary.then(|| elapsed.as_micros().try_into().unwrap_or(u64::MAX)),
            sampled_micros: summary.then(|| {
                now.duration_since(state.traffic_clock).as_micros().try_into().unwrap_or(u64::MAX)
            }),
        }
    }
}

#[derive(Serialize)]
struct MemorySample {
    inuse: u64,
    oslimit: u64,
}

fn memory_sample() -> MemorySample {
    MemorySample { inuse: rss_bytes(), oslimit: 0 }
}

async fn ndjson_samples<T: Serialize>(
    conn: &mut BoxConn,
    period: Duration,
    mut sample: impl FnMut() -> T,
) {
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut bytes = Vec::new();
    loop {
        ticker.tick().await;
        bytes.clear();
        if serde_json::to_writer(&mut bytes, &sample()).is_err() {
            break;
        }
        bytes.push(b'\n');
        if write_chunk(conn, &bytes).await.is_err() {
            break;
        }
    }
}

async fn websocket_samples<T: Serialize>(
    conn: &mut BoxConn,
    period: Duration,
    mut sample: impl FnMut() -> T,
) {
    let (mut reader, mut writer) = tokio::io::split(conn);
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut frame = Vec::new();
    loop {
        // Keep a partially read peer frame across samples.
        let inbound = stream_peer_event(&mut reader, true);
        tokio::pin!(inbound);
        loop {
            tokio::select! {
                biased;
                event = &mut inbound => {
                    match event {
                        Ok(StreamPeerEvent::Ping(bytes)) => {
                            if write_ws_frame(&mut writer, 0xA, &bytes).await.is_err() { return }
                        }
                        Ok(StreamPeerEvent::Close(bytes)) => {
                            let _ = write_ws_frame(&mut writer, 0x8, &bytes).await;
                            return;
                        }
                        Ok(StreamPeerEvent::HttpEof) | Err(_) => return,
                    }
                    break;
                }
                _ = ticker.tick() => {
                    frame.resize(WS_HEADER_BYTES, 0);
                    if serde_json::to_writer(&mut frame, &sample()).is_err()
                        || write_ws_buffer(&mut writer, 1, &mut frame).await.is_err()
                    {
                        return;
                    }
                    // A short-lived spike in active connections can enlarge
                    // a snapshot. Release that capacity once the list shrinks.
                    if frame.capacity() > frame.len().saturating_mul(4).max(64 * 1024) {
                        frame.shrink_to_fit();
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// WebSocket framing
// ---------------------------------------------------------------------------

async fn write_websocket_upgrade(
    conn: &mut BoxConn,
    request: &Request,
    state: &ControlState,
) -> bool {
    let Some(key) = request.header("sec-websocket-key") else {
        let _ = write_simple(conn, 400, "Bad Request", b"handshake error: bad Sec-WebSocket-Key header").await;
        return false;
    };
    if key.len() != 24 {
        let _ = write_simple(conn, 400, "Bad Request", b"handshake error: bad Sec-WebSocket-Key header").await;
        return false;
    }
    let connection = request
        .header("connection")
        .map(|value| value.to_ascii_lowercase())
        .unwrap_or_default();
    if !connection.contains("upgrade") {
        let _ = write_simple(conn, 400, "Bad Request", b"handshake error: bad Connection header").await;
        return false;
    }
    let accept = websocket_accept(key);
    let headers = common_headers(request, state);
    let mut head = String::from("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n");
    head.push_str(&format!("Sec-WebSocket-Accept: {accept}\r\n"));
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    conn.write_all(head.as_bytes()).await.is_ok()
}

const WS_HEADER_BYTES: usize = 10;

async fn write_ws_frame(conn: &mut (impl AsyncWrite + Unpin), opcode: u8, payload: &[u8]) -> io::Result<()> {
    let mut frame = Vec::with_capacity(payload.len() + WS_HEADER_BYTES);
    frame.resize(WS_HEADER_BYTES, 0);
    frame.extend_from_slice(payload);
    write_ws_buffer(conn, opcode, &mut frame).await
}

async fn write_ws_buffer(
    conn: &mut (impl AsyncWrite + Unpin),
    opcode: u8,
    frame: &mut [u8],
) -> io::Result<()> {
    let start = match frame.len() - WS_HEADER_BYTES {
        length @ 0..=125 => {
            frame[9] = length as u8;
            8
        }
        length @ 126..=65535 => {
            frame[7] = 126;
            frame[8..10].copy_from_slice(&(length as u16).to_be_bytes());
            6
        }
        length => {
            frame[1] = 127;
            frame[2..10].copy_from_slice(&(length as u64).to_be_bytes());
            0
        }
    };
    frame[start] = 0x80 | opcode;
    conn.write_all(&frame[start..]).await?;
    conn.flush().await
}

fn websocket_accept(key: &str) -> String {
    use sha1::{Digest, Sha1};
    const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(GUID.as_bytes());
    base64(&hasher.finalize())
}

fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0] as u32;
        let second = chunk.get(1).copied().unwrap_or(0) as u32;
        let third = chunk.get(2).copied().unwrap_or(0) as u32;
        let combined = (first << 16) | (second << 8) | third;
        out.push(TABLE[((combined >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((combined >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((combined >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(combined & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Small utilities
// ---------------------------------------------------------------------------

fn system_time_rfc3339(time: SystemTime) -> String {
    let duration = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = duration.as_secs();
    let millis = duration.subsec_millis();
    let days = (secs / 86_400) as i64;
    let seconds_of_day = secs % 86_400;
    let (year, month, day) = crate::calendar::civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        seconds_of_day / 3600,
        seconds_of_day / 60 % 60,
        seconds_of_day % 60
    )
}

fn local_time_only() -> String {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seconds_of_day = duration.as_secs() % 86_400;
    format!(
        "{:02}:{:02}:{:02}Z",
        seconds_of_day / 3600,
        seconds_of_day / 60 % 60,
        seconds_of_day % 60
    )
}

pub(crate) fn rss_bytes() -> u64 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // ru_maxrss can retain the launcher's peak across exec. statm reports
        // this process's resident pages at the time of the request.
        let Ok(statm) = std::fs::read_to_string("/proc/self/statm") else {
            return 0;
        };
        let resident = statm
            .split_whitespace()
            .nth(1)
            .and_then(|pages| pages.parse::<u64>().ok())
            .unwrap_or(0);
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(0) as u64;
        resident.saturating_mul(page_size)
    }
    #[cfg(target_vendor = "apple")]
    {
        let mut info = std::mem::MaybeUninit::<libc::mach_task_basic_info>::uninit();
        let mut count = libc::MACH_TASK_BASIC_INFO_COUNT;
        // task_info fills MACH_TASK_BASIC_INFO_COUNT words, including the current RSS in bytes.
        #[allow(deprecated)]
        let status = unsafe {
            libc::task_info(libc::mach_task_self_, libc::MACH_TASK_BASIC_INFO,
                info.as_mut_ptr().cast(), &mut count)
        };
        if status != libc::KERN_SUCCESS || count < libc::MACH_TASK_BASIC_INFO_COUNT {
            return 0;
        }
        unsafe { info.assume_init() }.resident_size
    }
    #[cfg(all(unix, not(any(target_vendor = "apple", target_os = "linux", target_os = "android"))))]
    {
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } == 0 {
            return (usage.ru_maxrss.max(0) as u64).saturating_mul(1024);
        }
        0
    }
    #[cfg(windows)]
    {
        use std::ffi::c_void;

        #[repr(C)]
        #[derive(Default)]
        struct ProcessMemoryCounters {
            size: u32,
            page_fault_count: u32,
            peak_working_set_size: usize,
            working_set_size: usize,
            peak_paged_pool_usage: usize,
            paged_pool_usage: usize,
            peak_non_paged_pool_usage: usize,
            non_paged_pool_usage: usize,
            pagefile_usage: usize,
            peak_pagefile_usage: usize,
        }

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetCurrentProcess() -> *mut c_void;
            fn K32GetProcessMemoryInfo(
                process: *mut c_void,
                counters: *mut ProcessMemoryCounters,
                size: u32,
            ) -> i32;
        }

        let size = std::mem::size_of::<ProcessMemoryCounters>() as u32;
        let mut counters = ProcessMemoryCounters { size, ..Default::default() };
        // GetCurrentProcess is a pseudo-handle and does not need to be closed.
        if unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, size) } != 0 {
            return counters.working_set_size as u64;
        }
        0
    }
    #[cfg(not(any(unix, windows)))]
    {
        0
    }
}

#[cfg(test)]
mod rules_api_tests {
    use super::*;
    use crate::engine::{rule_dial_plan, Limits};

    #[test]
    fn rules_preserve_source_names_and_report_the_pinned_logical_payloads() {
        let yaml = r#"
mixed-port: 0
rule-providers:
  Source: {type: inline, behavior: ipcidr, payload: ['192.0.2.0/24']}
sub-rules:
  inner: ['MATCH,DIRECT']
rules:
  - 'RULE-SET,Source,REJECT,src,no-resolve'
  - 'NETWORK,UDP,DIRECT'
  - 'NOT,((NETWORK,TCP)),REJECT'
  - 'OR,((AND,((DOMAIN,local.example),(DST-PORT,12))),(NETWORK,UDP)),REJECT'
  - 'SUB-RULE,(DOMAIN,Sample.Example),inner'
  - 'SUB-RULE,(AND,((NETWORK,TCP),(DST-PORT,22))),inner'
  - 'DST-PORT,00042/0099-0101,DIRECT'
  - 'AND,((DST-PORT,00042/0099-0101),(NETWORK,TCP)),REJECT'
  - 'NOT,((DST-PORT,00042)),REJECT'
  - 'OR,((AND,((SRC-PORT,00044),(NETWORK,UDP))),(DST-PORT,0077)),REJECT'
  - 'OR,((SRC-IP-SUFFIX,2001:0DB8:0000::DEAD/16),(IP-SUFFIX,::0001/127)),REJECT'
  - 'DOMAIN-REGEX,^([a-z]{1,3})ab,REJECT'
  - 'MATCH,REJECT'
"#;
        let (mut kernel, _) = Kernel::start_from_yaml(yaml, None, Limits::default()).unwrap();
        let runtime = kernel.control().runtime.snapshot();
        let response = Response::json(200, "OK", rules_response(&runtime));
        assert_eq!(response.body.last(), Some(&b'\n'));
        let value: Value = serde_json::from_slice(&response.body).unwrap();
        let rows = value["rules"].as_array().unwrap();
        let expected = [
            ("RuleSet", "Source", "REJECT"),
            ("Network", "udp", "DIRECT"),
            ("NOT", "(!(Network,tcp))", "REJECT"),
            ("OR", "((AND,((Domain,local.example) && (DstPort,12))) || (Network,udp))", "REJECT"),
            ("SubRules", "(DOMAIN,Sample.Example)", "inner"),
            ("SubRules", "(AND,((NETWORK,TCP),(DST-PORT,22)))", "inner"),
            ("DstPort", "00042/0099-0101", "DIRECT"),
            ("AND", "((DstPort,00042/0099-0101) && (Network,tcp))", "REJECT"),
            ("NOT", "(!(DstPort,00042))", "REJECT"),
            ("OR", "((AND,((SrcPort,00044) && (Network,udp))) || (DstPort,0077))", "REJECT"),
            ("OR", "((SrcIPSuffix,2001:0DB8:0000::DEAD/16) || (IPSuffix,::0001/127))", "REJECT"),
            ("DomainRegex", "^([a-z]{1,3})ab", "REJECT"),
            ("Match", "", "REJECT"),
        ];
        assert_eq!(rows.len(), expected.len());
        for (index, (kind, payload, proxy)) in expected.into_iter().enumerate() {
            let row = &rows[index];
            assert_eq!(row["index"], index);
            assert_eq!(row["type"], kind);
            assert_eq!(row["payload"], payload, "{row}");
            assert_eq!(row["proxy"], proxy);
        }
        kernel.stop().unwrap();
    }

    #[tokio::test]
    async fn rules_endpoint_reports_rule_set_size_hit_counts_and_reload_reset() {
        let yaml = r#"
mixed-port: 0
rule-providers:
  inline-domains:
    type: inline
    behavior: domain
    payload:
      - one.example
      - two.example
      - three.example
rules:
  - RULE-SET,inline-domains,DIRECT
  - DOMAIN,direct.example,DIRECT
  - MATCH,DIRECT
"#;
        let (mut kernel, _) = Kernel::start_from_yaml(yaml, None, Limits::default()).unwrap();
        let core = kernel.control();

        // Initial snapshot: RuleSet has real entry count 3, others -1; hits 0, lastHit empty.
        let initial = serde_json::to_value(rules_response(&core.runtime.snapshot())).unwrap();
        let rows = initial["rules"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["type"], "RuleSet");
        assert_eq!(rows[0]["size"], 3);
        assert_eq!(rows[0]["extra"]["hitCount"], 0);
        assert_eq!(rows[0]["extra"]["lastHit"], "");
        assert_eq!(rows[1]["type"], "Domain");
        assert_eq!(rows[1]["size"], -1);
        assert_eq!(rows[1]["extra"]["hitCount"], 0);
        assert_eq!(rows[1]["extra"]["lastHit"], "");
        assert_eq!(rows[2]["size"], -1);

        // Live evaluations through rule_dial_plan increment the winning rule's extra fields.
        let session = core.test_session();
        let mut t1 = Target::new("two.example", None);
        let _ = rule_dial_plan(&session, &mut t1, None).await;
        let mut t2 = Target::new("direct.example", None);
        let _ = rule_dial_plan(&session, &mut t2, None).await;
        let mut t3 = Target::new("direct.example", None);
        let _ = rule_dial_plan(&session, &mut t3, None).await;

        let after_hits = serde_json::to_value(rules_response(&core.runtime.snapshot())).unwrap();
        let rows = after_hits["rules"].as_array().unwrap();
        assert_eq!(rows[0]["extra"]["hitCount"], 1);
        let last0 = rows[0]["extra"]["lastHit"].as_str().unwrap();
        assert!(last0.ends_with('Z') && last0.contains('T'), "expected RFC3339, got {last0:?}");
        assert_eq!(rows[1]["extra"]["hitCount"], 2);
        let last1 = rows[1]["extra"]["lastHit"].as_str().unwrap();
        assert!(last1.ends_with('Z') && last1.contains('T'), "expected RFC3339, got {last1:?}");
        assert_eq!(rows[2]["extra"]["hitCount"], 0);
        assert_eq!(rows[2]["extra"]["lastHit"], "");

        // Reloading resets all hit counters and timestamps on the new RuntimeSnapshot.
        let loaded = crate::config::load_profile_config(yaml, "<reload>").unwrap();
        core.reload_loaded(loaded).unwrap();
        let after_reload = serde_json::to_value(rules_response(&core.runtime.snapshot())).unwrap();
        for row in after_reload["rules"].as_array().unwrap() {
            assert_eq!(row["extra"]["hitCount"], 0);
            assert_eq!(row["extra"]["lastHit"], "");
        }

        let _ = kernel.stop();
    }

    async fn http_call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        secret: Option<&str>,
        body: Option<&str>,
    ) -> (u16, Value) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let body_bytes = body.unwrap_or("").as_bytes();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
            body_bytes.len()
        );
        if let Some(tok) = secret {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        if !body_bytes.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        if !body_bytes.is_empty() {
            stream.write_all(body_bytes).await.unwrap();
        }
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        let (head, body_str) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let json = serde_json::from_str(body_str.trim()).unwrap_or(Value::Null);
        (status, json)
    }

    #[tokio::test]
    async fn billow_controller_endpoints_auth_sessions_circuit_break_diagnostics_and_process_tree() {
        let yaml = r#"
mixed-port: 0
external-controller: 127.0.0.1:0
secret: top-secret
proxies:
  - name: jp-node
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: JP
    type: select
    proxies: [jp-node]
rules:
  - DOMAIN,jp.example.com,JP
  - MATCH,DIRECT
"#;
        let (mut kernel, _) = Kernel::start_from_yaml(yaml, None, Limits::default()).unwrap();
        let ctrl_addr = kernel.controller_addrs().0.expect("controller TCP addr");
        let core = kernel.control();

        // 1. Auth enforcement on /billow/* endpoints.
        let (status, _) = http_call(ctrl_addr, "GET", "/billow/diagnostics/connections", None, None).await;
        assert_eq!(status, 401);
        let (status, _) = http_call(ctrl_addr, "GET", "/billow/process-tree", Some("wrong"), None).await;
        assert_eq!(status, 401);

        // 2. POST /billow/sessions validation & registration.
        let (status, _) = http_call(
            ctrl_addr,
            "POST",
            "/billow/sessions",
            Some("top-secret"),
            Some(r#"{"root_pid": 0}"#),
        )
        .await;
        assert_eq!(status, 400);

        let (status, _) = http_call(
            ctrl_addr,
            "POST",
            "/billow/sessions",
            Some("top-secret"),
            Some(r#"{"root_pid": 9001, "strict": true, "target": "DIRECT"}"#),
        )
        .await;
        assert_eq!(status, 400);

        let (status, created) = http_call(
            ctrl_addr,
            "POST",
            "/billow/sessions",
            Some("top-secret"),
            Some(r#"{"session_id":"cli-sess-1","root_pid":9001,"target":"JP","strict":true,"allow_quic":true}"#),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(created["session"]["session_id"], "cli-sess-1");
        assert_eq!(created["session"]["allow_quic"], true);

        let (status, listed) = http_call(ctrl_addr, "GET", "/billow/sessions", Some("top-secret"), None).await;
        assert_eq!(status, 200);
        assert_eq!(listed["sessions"].as_array().unwrap().len(), 1);

        // Register a live process tree + open connection with lineage & WSL inbound_name.
        let parent_meta = crate::process::ProcessMetadata {
            pid: 9001,
            creation_time: 1000,
            ppid: None,
            name: Some("cursor.exe".into()),
            image_path: Some("C:\\Apps\\Cursor\\cursor.exe".into()),
            cmdline: Some("cursor --token=secret".into()),
            redacted_cmdline: None,
            cwd: Some("C:\\work\\repo".into()),
            msix_package_family: None,
            uid: None,
        };
        let child_meta = crate::process::ProcessMetadata {
            pid: 9002,
            creation_time: 1010,
            ppid: Some(9001),
            name: Some("node.exe".into()),
            image_path: Some("C:\\Program Files\\nodejs\\node.exe".into()),
            cmdline: Some("node cli.js".into()),
            redacted_cmdline: None,
            cwd: Some("C:\\work\\repo".into()),
            msix_package_family: None,
            uid: None,
        };
        core.lineage.observe_live(parent_meta.clone());
        let lineage = Arc::new(core.lineage.resolve_lineage_with(
            child_meta.clone(),
            |pid| (pid == 9001).then(|| parent_meta.clone()),
            |_, _| false,
        ));
        let conn_guard = core.connections.register(OpenConnection {
            id: "conn-lineage-1".into(),
            host: "api.anthropic.com".into(),
            sniffed_host: None,
            sniffed_dns_mode: None,
            destination_ip: None,
            destination_port: 443,
            source_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            source_port: 55555,
            kind: "HTTPS",
            network: "tcp",
            process_name: Some("node.exe".into()),
            process_path: Some("C:\\Program Files\\nodejs\\node.exe".into()),
            process_pid: Some(9002),
            process_lineage: Some(lineage),
            app_rule_id: Some("ide-rule".into()),
            match_origin: Some(crate::process::MatchOrigin::Cli),
            split_lane_id: Some("lane-ai".into()),
            uid: None,
            dscp: 0,
            inbound_name: "WSL 代理".into(),
            inbound_user: None,
            special_rules: None,
            rematch_name: None,
            inbound_port: 7899,
            chains: vec!["jp-node".into(), "JP".into()],
            traffic_profile: None,
            smart_decision: None,
            rule: "AppRule",
            rule_payload: "app-rule:ide-rule:lane:lane-ai".into(),
            start: SystemTime::now(),
            upload: Arc::new(std::sync::atomic::AtomicU64::new(128)),
            download: Arc::new(std::sync::atomic::AtomicU64::new(256)),
            close: Arc::default(),
            close_requested: Default::default(),
        });

        // 3. GET /connections exposes lineage fields & inboundName.
        let (status, conns_json) = http_call(ctrl_addr, "GET", "/connections", Some("top-secret"), None).await;
        assert_eq!(status, 200);
        let row = &conns_json["connections"][0];
        assert_eq!(row["metadata"]["inboundName"], "WSL 代理");
        assert_eq!(row["metadata"]["processPid"], 9002);
        assert_eq!(row["metadata"]["matchOrigin"], "cli");
        assert_eq!(row["metadata"]["appRuleId"], "ide-rule");
        assert_eq!(row["metadata"]["splitLaneId"], "lane-ai");
        assert_eq!(row["metadata"]["sessionId"], "cli-sess-1");
        assert_eq!(row["metadata"]["lineage"].as_array().unwrap().len(), 2);

        // 4. GET /connections?traffic=true&byChain=true includes inboundName in TrafficMeta.
        let (status, traffic_json) = http_call(
            ctrl_addr,
            "GET",
            "/connections?traffic=true&byChain=true",
            Some("top-secret"),
            None,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(
            traffic_json["connections"][0]["metadata"]["inboundName"],
            "WSL 代理"
        );

        // 5. GET /billow/process-tree returns nested tree with active_connections & top_domains.
        let (status, tree_json) = http_call(
            ctrl_addr,
            "GET",
            "/billow/process-tree?filter=cli&onlyWithConnections=true",
            Some("top-secret"),
            None,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(tree_json["total_trees"], 1);
        let root_node = &tree_json["trees"][0];
        assert_eq!(root_node["pid"], 9001);
        let child_node = &root_node["children"][0];
        assert_eq!(child_node["pid"], 9002);
        assert_eq!(child_node["active_connections"], 1);
        assert_eq!(child_node["top_domains"][0][0], "api.anthropic.com");

        // 6. POST /billow/circuit-break trips breaker, closes matching live connection, and blocks subsequent evals.
        let (status, cb_resp) = http_call(
            ctrl_addr,
            "POST",
            "/billow/circuit-break",
            Some("top-secret"),
            Some(r#"{"group":"JP","reason":"country_drift"}"#),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(cb_resp["circuitBreaker"]["id"], "group:JP");
        assert_eq!(cb_resp["closedConnections"], 1);
        assert!(conn_guard.entry.close_requested.load(Ordering::Acquire));

        let session = core.test_session();
        let mut target = Target::new("jp.example.com", None).with_port(443);
        let (decision, _) = rule_dial_plan(&session, &mut target, None).await;
        assert_eq!(decision.action, Action::Reject);

        // 7. GET /billow/diagnostics/connections reports exit_guard_blocked event.
        let (status, diag_json) = http_call(
            ctrl_addr,
            "GET",
            "/billow/diagnostics/connections?code=exit_guard_blocked",
            Some("top-secret"),
            None,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(diag_json["capacity"], 512);
        let events = diag_json["events"].as_array().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["diagnosticCode"], "exit_guard_blocked");
        assert_eq!(events[0]["host"], "jp.example.com");

        // 7b. DELETE /billow/diagnostics/connections clears buffered anomalies.
        let (status, cleared_json) = http_call(
            ctrl_addr,
            "DELETE",
            "/billow/diagnostics/connections",
            Some("top-secret"),
            None,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(cleared_json["cleared"], 1);
        assert_eq!(cleared_json["total"], 0);
        let (status, diag_after) = http_call(
            ctrl_addr,
            "GET",
            "/billow/diagnostics/connections",
            Some("top-secret"),
            None,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(diag_after["events"].as_array().unwrap().len(), 0);

        // 8. DELETE /billow/circuit-break/:id clears breaker and restores routing.
        let (status, del_cb) = http_call(
            ctrl_addr,
            "DELETE",
            "/billow/circuit-break/group:JP",
            Some("top-secret"),
            None,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(del_cb["removed"], 1);
        let mut target_after = Target::new("jp.example.com", None).with_port(443);
        let (decision_after, _) = rule_dial_plan(&session, &mut target_after, None).await;
        assert!(matches!(decision_after.action, Action::Group(_)));

        // 9. DELETE /billow/sessions/:id unregisters session.
        let (status, del_sess) = http_call(
            ctrl_addr,
            "DELETE",
            "/billow/sessions/cli-sess-1",
            Some("top-secret"),
            None,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(del_sess["removed"], true);
        assert!(core.lineage.list_sessions().is_empty());

        drop(conn_guard);
        let _ = kernel.stop();
    }
}
