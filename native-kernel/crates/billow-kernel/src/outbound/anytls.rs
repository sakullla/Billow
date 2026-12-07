//! AnyTLS outbound (Mihomo `adapter/outbound/anytls.go`, protocol version 2).
//!
//! One TLS connection carries a session of multiplexed streams. The client
//! opens with `SHA-256(password) || u16 padding length`, then sends a settings
//! frame (`v=2`, `padding-md5`), one `SYN` and the destination in the server's
//! address serialiser (ATYP 1/4 for IPs, the FQDN form for names, then the
//! port - as `sing`'s SocksaddrSerializer writes it), then `PSH` frames.
//!
//! Frame: `cmd(1) | stream id(4, BE) | length(2, BE) | data`.
//! Each carrier handles one active stream at a time. A peer's padding update
//! is shared with subsequent connections to that outbound.

mod padding;

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::{poll_fn, Future};
use std::io;
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use ring::digest::{digest, SHA256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::runtime::{Handle, Id};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::PollSender;

use super::{connect_tcp, handshake, tls, BoxStream, DialError, DialSetup, Dialed, Target};
use crate::proxies::{AnytlsOutbound, Proxy};

use super::tls::ClientTls;

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_UPDATE_PADDING: u8 = 6;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQUEST: u8 = 8;
const CMD_HEART_RESPONSE: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;

const AUTH_HEADER: usize = 34;
const HEADER: usize = 7;
const MAX_FRAME: usize = 0xFF_FF;
const RECEIVE_BUFFER: usize = MAX_FRAME + 1;
const WRITE_FRAME: usize = 16 * 1024;
const REUSED_STREAM_ACK_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_MAX_IDLE_SESSIONS: usize = 16;

fn frame(cmd: u8, sid: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER + data.len());
    out.push(cmd);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// The destination as `sing`'s SocksaddrSerializer writes it (ATYP, address, port).
pub fn write_destination(target: &Target) -> Vec<u8> {
    let mut out = Vec::with_capacity(target.host.len() + 9);
    if let Ok(ip) = target.host.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => {
                out.push(1);
                out.extend_from_slice(&v4.octets());
            }
            std::net::IpAddr::V6(v6) => {
                out.push(4);
                out.extend_from_slice(&v6.octets());
            }
        }
    } else {
        out.push(3);
        out.push(target.host.len() as u8);
        out.extend_from_slice(target.host.as_bytes());
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    out
}

/// The first TLS write contains only authentication and its padding.
fn hello(password: &str, padding: u16) -> Vec<u8> {
    let message_len = AUTH_HEADER + usize::from(padding);
    let mut out = Vec::with_capacity(message_len);
    out.extend_from_slice(digest(&SHA256, password.as_bytes()).as_ref());
    out.extend_from_slice(&padding.to_be_bytes());
    out.resize(message_len, 0);
    out
}

fn settings(client_metadata: Option<&str>, padding_digest: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"client=");
    out.extend_from_slice(client_metadata.unwrap_or("").as_bytes());
    out.extend_from_slice(b"\npadding-md5=");
    out.extend_from_slice(padding_digest.as_bytes());
    out.extend_from_slice(b"\nv=2");
    out
}

struct StreamState {
    recv: Mutex<Option<std::task::Waker>>,
    inbox: Mutex<Option<VecDeque<u8>>>,
    space: tokio::sync::Notify,
    peer_finished: AtomicBool,
    closed: Mutex<Option<io::Result<()>>>,
}

impl StreamState {
    fn receive_buffer(&self, len: usize) -> Vec<u8> {
        if len == 0 {
            return Vec::new();
        }
        {
            let mut inbox = self.inbox.lock().expect("anytls inbox");
            if let Some(empty) = inbox
                .as_mut()
                .filter(|inbox| inbox.is_empty() && inbox.capacity() >= len)
            {
                // Read the next frame into the drained allocation. The inbox
                // gets it back only after the entire frame arrives.
                return std::mem::take(empty).into();
            }
        }
        Vec::with_capacity(len)
    }

    async fn enqueue(&self, data: Vec<u8>) {
        if data.is_empty() {
            return;
        }
        loop {
            {
                let mut inbox = self.inbox.lock().expect("anytls inbox");
                let Some(inbox) = inbox.as_mut() else { return };
                if data.len() <= RECEIVE_BUFFER - inbox.len() {
                    let needed = inbox.len() + data.len();
                    if inbox.is_empty() && needed > inbox.capacity() {
                        // Take ownership of the frame when there is no queued
                        // data and the inbox would need a new allocation.
                        *inbox = VecDeque::from(data);
                    } else {
                        if needed > inbox.capacity() {
                            let capacity = (inbox.capacity() * 2).clamp(needed, RECEIVE_BUFFER);
                            inbox.reserve_exact(capacity - inbox.len());
                        }
                        inbox.extend(data);
                    }
                    break;
                }
            }
            // The session carries one active stream. Stop reading the
            // carrier until the relay frees space, propagating TCP backpressure.
            self.space.notified().await;
        }
        self.wake();
    }

    fn fail(&self, error: io::Error) {
        let mut closed = self.closed.lock().expect("anytls closed");
        if closed.is_none() {
            *closed = Some(Err(error));
        }
        drop(closed);
        self.wake();
    }

    fn wake(&self) {
        if let Some(waker) = self.recv.lock().expect("anytls waker").take() {
            waker.wake();
        }
    }
}

struct WriteCommand {
    bytes: Vec<u8>,
    flushed: Option<oneshot::Sender<io::Result<()>>>,
}

struct Session {
    runtime: Handle,
    sequence: u64,
    padding: Option<Arc<padding::Padding>>,
    /// Chained carriers include the exit and every resolved dialer instance.
    /// Direct carriers use the outbound's original empty route.
    route: Box<[u64]>,
    writes: mpsc::Sender<WriteCommand>,
    streams: Mutex<HashMap<u32, Arc<StreamState>>>,
    next_sid: AtomicU32,
    peer_supports_ack: AtomicBool,
    pending_open_ack: watch::Sender<Option<(u32, tokio::time::Instant)>>,
    active: AtomicUsize,
    closed: AtomicBool,
    shutdown: tokio::sync::Notify,
    /// Called (once per transition to zero active streams) by the stream drop
    /// so the outbound's idle-session pool can take the session back.
    idle_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl Session {
    fn new(
        writes: mpsc::Sender<WriteCommand>,
        route: Box<[u64]>,
        sequence: u64,
        padding: Option<Arc<padding::Padding>>,
    ) -> Self {
        Self {
            runtime: Handle::current(),
            sequence,
            padding,
            route,
            writes,
            streams: Mutex::new(HashMap::new()),
            next_sid: AtomicU32::new(0),
            peer_supports_ack: AtomicBool::new(false),
            pending_open_ack: watch::Sender::new(None),
            active: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            shutdown: tokio::sync::Notify::new(),
            idle_hook: Mutex::new(None),
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    async fn reused_stream_ack_timeout(&self) -> io::Error {
        let mut pending = self.pending_open_ack.subscribe();
        loop {
            let (_, deadline) = (*pending.wait_for(Option::is_some).await.expect("AnyTLS ACK sender")).unwrap();
            tokio::select! {
                biased;
                _ = pending.changed() => {}
                _ = tokio::time::sleep_until(deadline) => {
                    return io::Error::new(io::ErrorKind::TimedOut, "AnyTLS peer did not confirm the reused stream");
                }
            }
        }
    }

    /// Stop the receive loop and fail every open stream. Frames already queued
    /// on the socket are not drained; the peer observes a closed connection.
    fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.shutdown.notify_one();
            self.fail_streams(io::ErrorKind::ConnectionAborted, "anytls session closed");
        }
    }

    fn fail_streams(&self, kind: io::ErrorKind, message: &str) {
        for state in self.streams.lock().expect("anytls streams").values() {
            state.fail(io::Error::new(kind, message.to_owned()));
        }
    }

    async fn send(&self, bytes: Vec<u8>) -> io::Result<()> {
        let (flushed, reply) = oneshot::channel();
        self.writes.send(WriteCommand { bytes, flushed: Some(flushed) })
            .await.map_err(|_| writer_closed())?;
        reply.await.map_err(|_| writer_closed())?
    }
}

fn writer_closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "anytls session writer closed")
}

/// The writer type used by the boxed carrier.
pub type BoxWriter = tokio::io::WriteHalf<BoxStream>;

/// The AnyTLS stream handed to the relay. The carrier task owns the writer.
pub struct AnytlsStream<W = BoxWriter> {
    session: Arc<Session>,
    state: Arc<StreamState>,
    sid: u32,
    writes: PollSender<WriteCommand>,
    flushing: Option<oneshot::Receiver<io::Result<()>>>,
    needs_flush: bool,
    opening_flushed: bool,
    fin_sent: bool,
    writer_type: PhantomData<fn() -> W>,
}

impl<W> AnytlsStream<W> {
    fn poll_frame(&mut self, cx: &mut Context<'_>, cmd: u8, bytes: &[u8]) -> Poll<io::Result<()>> {
        ready!(self.writes.poll_reserve(cx)).map_err(|_| writer_closed())?;
        let bytes = frame(cmd, self.sid, bytes);
        self.writes.send_item(WriteCommand { bytes, flushed: None })
            .map_err(|_| writer_closed())?;
        self.needs_flush = true;
        Poll::Ready(Ok(()))
    }
}

impl<W> AsyncWrite for AnytlsStream<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.fin_sent || this.state.peer_finished.load(Ordering::Acquire) {
            return Poll::Ready(Err(writer_closed()));
        }
        let len = buf.len().min(WRITE_FRAME);
        ready!(this.poll_frame(cx, CMD_PSH, &buf[..len]))?;
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if let Some(reply) = &mut this.flushing {
                let result = ready!(Pin::new(reply).poll(cx));
                this.flushing = None;
                result.map_err(|_| writer_closed())??;
            }
            if !this.needs_flush {
                return Poll::Ready(Ok(()));
            }
            ready!(this.writes.poll_reserve(cx)).map_err(|_| writer_closed())?;
            let (flushed, reply) = oneshot::channel();
            this.writes.send_item(WriteCommand { bytes: Vec::new(), flushed: Some(flushed) })
                .map_err(|_| writer_closed())?;
            this.flushing = Some(reply);
            this.needs_flush = false;
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.state.peer_finished.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        if !self.fin_sent {
            ready!(self.poll_frame(cx, CMD_FIN, &[]))?;
            self.fin_sent = true;
            // FIN ends the logical stream in both directions. A peer may
            // close it locally without returning another FIN.
            self.state.inbox.lock().expect("anytls inbox").take();
            self.state.closed.lock().expect("anytls closed").get_or_insert(Ok(()));
            self.state.space.notify_one();
            self.state.wake();
        }
        self.poll_flush(cx)
    }
}

impl<W> AsyncRead for AnytlsStream<W> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            {
                let mut inbox = this.state.inbox.lock().expect("anytls inbox");
                if let Some(inbox) = inbox.as_mut().filter(|inbox| !inbox.is_empty()) {
                    let n = buf.remaining().min(inbox.len());
                    let (first, second) = inbox.as_slices();
                    let split = n.min(first.len());
                    buf.put_slice(&first[..split]);
                    buf.put_slice(&second[..n - split]);
                    inbox.drain(..n);
                    if inbox.is_empty() && inbox.capacity() > 16 * 1024 {
                        *inbox = VecDeque::new();
                    }
                    this.state.space.notify_one();
                    return Poll::Ready(Ok(()));
                }
            }
            {
                let mut closed = this.state.closed.lock().expect("anytls closed");
                if let Some(result) = closed.as_mut() {
                    return Poll::Ready(std::mem::replace(result, Ok(())));
                }
            }
            *this.state.recv.lock().expect("anytls waker") = Some(cx.waker().clone());
            // The receive loop may have queued bytes or a close between the
            // check above and the waker registration. Re-check after the
            // waker is visible so no wakeup is lost; the loop delivers it.
            let ready = {
                let inbox = this.state.inbox.lock().expect("anytls inbox");
                inbox.as_ref().is_some_and(|bytes| !bytes.is_empty())
            } || this.state.closed.lock().expect("anytls closed").is_some();
            if ready {
                // Drop our waker (the receive loop may already have taken it
                // and woken us, which is harmless) and deliver the state.
                *this.state.recv.lock().expect("anytls waker") = None;
                continue;
            }
            return Poll::Pending;
        }
    }
}

impl<W> Drop for AnytlsStream<W> {
    fn drop(&mut self) {
        // A cancelled dial may leave a partially written SYN/destination on
        // this carrier. Only a fully opened stream may return it to the pool.
        // An unacknowledged v2 open may also indicate a stalled carrier.
        let awaiting_ack = self
            .session
            .pending_open_ack
            .borrow()
            .is_some_and(|(sid, _)| sid == self.sid);
        if !self.opening_flushed || awaiting_ack {
            self.session.close();
        } else if !self.fin_sent
            && !self.state.peer_finished.load(Ordering::Acquire)
            && !self.session.is_closed()
        {
            // A cancelled relay can drop an open stream before poll_shutdown.
            // Queue its FIN before the pool can lend the carrier again.
            let fin = WriteCommand { bytes: frame(CMD_FIN, self.sid, &[]), flushed: None };
            if self.session.writes.try_send(fin).is_err() {
                self.session.close();
            }
        }
        self.state.inbox.lock().expect("anytls inbox").take();
        self.state.recv.lock().expect("anytls waker").take();
        self.state.space.notify_one();
        let _ = self
            .session
            .streams
            .lock()
            .expect("anytls streams")
            .remove(&self.sid);
        if self
            .session
            .active
            .fetch_sub(1, Ordering::AcqRel)
            == 1
        {
            let hook = self
                .session
                .idle_hook
                .lock()
                .expect("anytls idle hook")
                .clone();
            if let Some(hook) = hook {
                hook();
            }
        }
    }
}

// Pass the guard into the future so cancellation also cleans up a worker
// the owning runtime shuts down before its first poll.
struct SessionWorker {
    session: Arc<Session>,
    pool: Weak<AnytlsPool>,
}

impl Drop for SessionWorker {
    fn drop(&mut self) {
        self.session.close();
        if let Some(pool) = self.pool.upgrade() {
            pool.remove_closed(&self.session);
        }
    }
}

/// A single task drives the carrier. Shutdown cancels both directions, even
/// during a partial frame or while awaiting space in the application inbox.
async fn run_session<R, W>(
    mut reader: R,
    mut writer: W,
    mut writes: mpsc::Receiver<WriteCommand>,
    worker: SessionWorker,
    initial_settings: Vec<u8>,
)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let session = &worker.session;
    let failure = tokio::select! {
        biased;
        _ = session.shutdown.notified() => None,
        result = send_frames(&mut writer, &mut writes, session.padding.as_deref(), initial_settings) =>
            Some(result.err().unwrap_or_else(writer_closed)),
        _ = recv_frames(&mut reader, session) =>
            Some(io::Error::new(io::ErrorKind::UnexpectedEof, "anytls session closed")),
        timeout = session.reused_stream_ack_timeout() => Some(timeout),
    };
    if let Some(failure) = failure {
        session.closed.store(true, Ordering::Release);
        session.fail_streams(failure.kind(), &failure.to_string());
    }
}

async fn send_frames<W: AsyncWrite + Unpin>(
    writer: &mut W,
    writes: &mut mpsc::Receiver<WriteCommand>,
    padding: Option<&padding::Padding>,
    initial_settings: Vec<u8>,
) -> io::Result<()> {
    let mut framing = padding::Writer::new(initial_settings);
    while let Some(command) = writes.recv().await {
        let result = async {
            framing.write(writer, padding, command.bytes).await?;
            // Flush at explicit barriers or the end of a burst. The carrier
            // can buffer several records without a flush between each one.
            if command.flushed.is_some() || writes.is_empty() {
                writer.flush().await?;
            }
            Ok(())
        }.await;
        if let Some(reply) = command.flushed {
            let ack = result.as_ref().map(|()| ()).map_err(|error: &io::Error| {
                io::Error::new(error.kind(), error.to_string())
            });
            let _ = reply.send(ack);
        }
        result?;
    }
    Ok(())
}

async fn recv_frames<R: AsyncRead + Unpin>(reader: &mut R, session: &Session) {
    let mut header = [0u8; HEADER];
    'frames: loop {
        if reader.read_exact(&mut header).await.is_err() {
            break;
        }
        let cmd = header[0];
        let sid = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
        let len = u16::from_be_bytes([header[5], header[6]]) as usize;
        let stream = if cmd == CMD_PSH {
            session
                .streams
                .lock()
                .expect("anytls streams")
                .get(&sid)
                .cloned()
        } else {
            None
        };
        if cmd == CMD_WASTE || (cmd == CMD_PSH && stream.is_none()) {
            if discard_frame_body(reader, len).await.is_err() {
                break;
            }
            continue;
        }
        let mut data = stream
            .as_ref()
            .map_or_else(|| Vec::with_capacity(len), |state| state.receive_buffer(len));
        let mut body = (&mut *reader).take(len as u64);
        while body.limit() > 0 {
            if !matches!(body.read_buf(&mut data).await, Ok(count) if count > 0) {
                break 'frames;
            }
        }
        if let Some(stream) = stream {
            stream.enqueue(data).await;
            continue;
        }
        let state = {
            let mut streams = session.streams.lock().expect("anytls streams");
            if cmd == CMD_FIN {
                streams.remove(&sid)
            } else {
                streams.get(&sid).cloned()
            }
        };
        match cmd {
            CMD_SYNACK => {
                session.pending_open_ack.send_if_modified(|pending| {
                    if pending.is_some_and(|(expected, _)| expected == sid) {
                        *pending = None;
                        true
                    } else {
                        false
                    }
                });
                if let Some(state) = state.filter(|_| !data.is_empty()) {
                    state.fail(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "AnyTLS proxy rejected the destination",
                    ));
                }
            }
            CMD_FIN => {
                if let Some(state) = &state {
                    state.peer_finished.store(true, Ordering::Release);
                    // Preserve an earlier rejection until the application reads it.
                    state.closed.lock().expect("anytls closed").get_or_insert(Ok(()));
                    state.wake();
                }
            }
            CMD_ALERT => {
                let message = format!("anytls server alert: {}", String::from_utf8_lossy(&data));
                for state in session.streams.lock().expect("anytls streams").values() {
                    state.fail(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        message.clone(),
                    ));
                }
                break 'frames;
            }
            CMD_HEART_REQUEST => {
                if session.send(frame(CMD_HEART_RESPONSE, sid, &[])).await.is_err() {
                    break;
                }
            }
            CMD_SERVER_SETTINGS => {
                if let Some(version) = std::str::from_utf8(&data).ok()
                    .and_then(|settings| settings.lines().find_map(|line| line.strip_prefix("v=")))
                    .and_then(|version| version.parse::<u8>().ok())
                {
                    session.peer_supports_ack.store(version >= 2, Ordering::Release);
                }
            }
            CMD_UPDATE_PADDING => {
                if let Some(padding) = &session.padding {
                    padding.update(&data);
                }
            }
            CMD_SETTINGS | CMD_HEART_RESPONSE => {}
            _ => {}
        }
    }
}

async fn discard_frame_body(
    reader: &mut (impl AsyncRead + Unpin),
    mut remaining: usize,
) -> io::Result<()> {
    poll_fn(|cx| {
        // Borrow scratch only during the poll so idle carriers retain none.
        let mut scratch = [MaybeUninit::<u8>::uninit(); 2048];
        while remaining > 0 {
            let chunk = remaining.min(scratch.len());
            let mut buffer = ReadBuf::uninit(&mut scratch[..chunk]);
            ready!(Pin::new(&mut *reader).poll_read(cx, &mut buffer))?;
            let read = buffer.filled().len();
            if read == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            remaining -= read;
        }
        Poll::Ready(Ok(()))
    })
    .await
}

/// One AnyTLS stream over a pooled session, as handed to the UDP relay.
pub type AnyUotStream = AnytlsStream<BoxWriter>;

/// One idle session plus the server address it was dialled at.
struct IdleSession {
    session: Arc<Session>,
    server: std::net::SocketAddr,
    since: Instant,
}

/// Per-outbound idle-session pool (pinned `anytls/session.Client`).
///
/// `client-metadata` is sent in the settings frame of every new session;
/// `disable-reuse` never pools (a stream's session is closed when it ends);
/// a background ticker sweeps expired sessions every
/// `idle-session-check-interval`, and `idle-session-timeout` / `min-idle-session`
/// decide which idle sessions are kept. After a burst the pool retains the
/// newest idle sessions up to the default limit or a larger configured minimum.
/// Equality ignores runtime pool state. Dropping the pool aborts the ticker
/// and closes idle sessions. A replaced configuration retires its pools while
/// active streams continue forwarding against their original snapshot.
#[derive(Default)]
pub struct AnytlsPool {
    check_interval: u64,
    timeout: u64,
    min_idle: usize,
    // A subscription can contain many AnyTLS nodes that are never dialed.
    state: OnceLock<Box<PoolState>>,
    retired: AtomicBool,
}

#[derive(Default)]
struct PoolState {
    generation: AtomicU64,
    next_sequence: AtomicU64,
    padding: Arc<padding::Padding>,
    idle: Mutex<IdleCarriers>,
}

#[derive(Default)]
struct IdleCarriers {
    // The reference prefers the newest carrier by creation order, even if
    // an older carrier finished its last request more recently.
    entries: BTreeMap<Reverse<u64>, IdleSession>,
    // Keep one sweeper per pool. Its runtime must own an idle carrier while
    // there are sessions to expire, so stopping that runtime can hand it off.
    ticker: Option<(Id, JoinHandle<()>)>,
}

impl IdleCarriers {
    fn stop_ticker(&mut self) {
        if let Some((_, ticker)) = self.ticker.take() {
            ticker.abort();
        }
    }
}

impl Drop for IdleCarriers {
    fn drop(&mut self) {
        self.stop_ticker();
        for entry in self.entries.values() {
            entry.session.close();
        }
    }
}

impl std::fmt::Debug for AnytlsPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnytlsPool")
            .field("check_interval", &self.check_interval)
            .field("timeout", &self.timeout)
            .field("min_idle", &self.min_idle)
            .finish()
    }
}

impl PartialEq for AnytlsPool {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for AnytlsPool {}

impl AnytlsPool {
    pub fn new(
        check_interval: u64,
        timeout: u64,
        min_idle: usize,
        _disable_reuse: bool,
    ) -> Arc<AnytlsPool> {
        Arc::new(AnytlsPool {
            check_interval,
            timeout,
            min_idle,
            state: OnceLock::new(),
            retired: AtomicBool::new(false),
        })
    }

    fn state(&self) -> &PoolState {
        self.state.get_or_init(Box::default)
    }

    /// The pinned check interval decides how often the background ticker
    /// sweeps expired sessions.
    pub fn check_interval(&self) -> u64 {
        self.check_interval
    }

    fn sweep(&self, idle: &mut IdleCarriers) {
        let now = Instant::now();
        let timeout = Duration::from_secs(self.timeout);
        let mut index = 0;
        idle.entries.retain(|_, entry| {
            if entry.session.is_closed() { return false }
            let keep_minimum = index < self.min_idle;
            index += 1;
            if now.duration_since(entry.since) < timeout { return true }
            if keep_minimum {
                entry.since = now;
                true
            } else {
                entry.session.close();
                false
            }
        });
    }

    pub(crate) fn invalidate(&self) {
        let Some(state) = self.state.get() else {
            return;
        };
        let mut idle = state.idle.lock().expect("anytls pool");
        state.generation.fetch_add(1, Ordering::AcqRel);
        idle.stop_ticker();
        let retired = std::mem::take(&mut idle.entries);
        drop(idle);
        for entry in retired.into_values() {
            entry.session.close();
        }
    }

    pub(crate) fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        self.invalidate();
    }

    pub(crate) fn is_retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    fn take(self: &Arc<Self>, route: &[&Proxy]) -> Option<(Arc<Session>, std::net::SocketAddr)> {
        let mut idle = self.state.get()?.idle.lock().expect("anytls pool");
        if self.is_retired() {
            return None;
        }
        let sequence = *idle.entries.iter().find(|(_, entry)| {
            !entry.session.is_closed()
                && entry.session.route.iter().copied().eq(route.iter().map(|node| node.instance_id()))
        })?.0;
        let entry = idle.entries.remove(&sequence).expect("selected idle carrier");
        self.ensure_ticker(&mut idle);
        Some((entry.session, entry.server))
    }

    fn put(self: &Arc<Self>, session: Arc<Session>, server: std::net::SocketAddr, generation: u64) {
        let state = self.state();
        let mut idle = state.idle.lock().expect("anytls pool");
        if self.is_retired()
            || generation != state.generation.load(Ordering::Acquire)
            || session.is_closed()
        {
            session.close();
            return;
        }
        idle.entries.insert(Reverse(session.sequence), IdleSession { session, server, since: Instant::now() });
        let max_idle = DEFAULT_MAX_IDLE_SESSIONS.max(self.min_idle);
        let excess = if idle.entries.len() > max_idle {
            idle.entries.pop_last()
        } else {
            None
        };
        self.ensure_ticker(&mut idle);
        drop(idle);
        if let Some((_, entry)) = excess {
            entry.session.close();
        }
    }

    fn remove_closed(self: &Arc<Self>, session: &Session) {
        let Some(state) = self.state.get() else { return };
        let mut idle = state.idle.lock().expect("anytls pool");
        // Close notifications must evict even the minimum idle carriers, when
        // the sweep is parked and might never run again.
        if idle.entries.remove(&Reverse(session.sequence)).is_some() {
            self.ensure_ticker(&mut idle);
        }
    }

    fn ensure_ticker(self: &Arc<Self>, idle: &mut IdleCarriers) {
        if idle.entries.len() <= self.min_idle {
            idle.stop_ticker();
            return;
        }
        if idle.ticker.as_ref().is_some_and(|(owner, task)| {
            !task.is_finished() && idle.entries.values().any(|entry| entry.session.runtime.id() == *owner)
        }) {
            return;
        }
        idle.stop_ticker();
        let Some(entry) = idle.entries.values().find(|entry| !entry.session.is_closed()) else { return };
        let runtime = &entry.session.runtime;
        let interval = Duration::from_secs(self.check_interval.max(1));
        let weak = Arc::downgrade(self);
        let task = runtime.spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                let Some(pool) = weak.upgrade() else { break };
                let mut idle = pool.state().idle.lock().expect("anytls pool");
                // A retired task can still be waiting for this lock when its
                // replacement is installed.
                if idle.ticker.as_ref().is_none_or(|(_, task)| task.id() != tokio::task::id()) {
                    break;
                }
                pool.sweep(&mut idle);
                if idle.entries.len() <= pool.min_idle {
                    idle.ticker.take();
                    break;
                }
                pool.ensure_ticker(&mut idle);
            }
        });
        idle.ticker = Some((runtime.id(), task));
    }
}

async fn start_session(
    option: &AnytlsOutbound,
    tls: &ClientTls,
    stream: BoxStream,
    server: std::net::SocketAddr,
    reuse: Option<(u64, Box<[u64]>)>,
) -> Result<Arc<Session>, DialError> {
    let mut stream: BoxStream = match &option.security {
        crate::proxies::TlsSecurity::None => Box::new(
            Box::pin(tls::wrap_stream(stream, &option.server, &option.tls_settings, tls))
                .await
                .map_err(|e| handshake("anytls tls", e))?,
        ),
        crate::proxies::TlsSecurity::ShadowTls { password, version } => {
            // ShadowTLS replaces the TLS layer entirely: the camouflage
            // handshake *is* the TLS session, and the AnyTLS frames then travel
            // inside its plaintext records (pinned `StreamTLSConn` returns the
            // ShadowTLS connection without a second handshake).
            Box::pin(super::shadow_tls::wrap(
                stream,
                &option.server,
                &option.tls_settings,
                tls,
                password.expose(),
                *version,
            ))
            .await
            .map_err(|e| handshake("anytls shadow-tls", e))?
        }
        crate::proxies::TlsSecurity::Restls(option_tls) => {
            Box::pin(super::restls::connect(
                stream, &option.server, &option.tls_settings, tls,
                option_tls,
            )).await.map_err(|e| handshake("anytls restls", e))?
        }
        crate::proxies::TlsSecurity::Jls { username, password } => {
            let credentials = super::jls::JlsCredentials {
                username: username.expose().to_string(),
                password: password.expose().to_string(),
            };
            Box::new(
                Box::pin(super::tls_io::connect_jls(
                    stream,
                    &option.server,
                    &option.tls_settings,
                    tls,
                    &credentials,
                ))
                .await
                .map_err(|e| handshake("anytls jls", e))?,
            )
        }
    };
    let pool = option.session_pool.state();
    let padding = pool.padding.clone();
    let scheme = padding.current();
    let opening = hello(option.password.expose(), scheme.authentication_size());
    stream
        .write_all(&opening)
        .await
        .map_err(|e| handshake("anytls", e))?;
    stream.flush().await.map_err(|e| handshake("anytls", e))?;
    let (reader, writer) = tokio::io::split(stream);
    // One queued frame plus the frame being written per carrier.
    let (tx, rx) = mpsc::channel(1);
    let (generation, route) = reuse.map_or_else(
        || (None, Box::default()),
        |(generation, route)| (Some(generation), route),
    );
    let sequence = generation.map_or(0, |_| pool.next_sequence.fetch_add(1, Ordering::Relaxed));
    let initial_settings = frame(
        CMD_SETTINGS,
        0,
        &settings(option.client_metadata.as_deref(), scheme.digest()),
    );
    let session = Arc::new(Session::new(tx, route, sequence, Some(padding)));
    let weak_pool = generation.map_or_else(Weak::new, |_| Arc::downgrade(&option.session_pool));
    tokio::spawn(run_session(
        reader,
        writer,
        rx,
        SessionWorker { session: session.clone(), pool: weak_pool.clone() },
        initial_settings,
    ));
    // Install the return/close hook once the session exists.
    let weak_session = Arc::downgrade(&session);
    let hook: Arc<dyn Fn() + Send + Sync> = if let Some(generation) = generation {
        Arc::new(move || {
            if let Some(session) = weak_session.upgrade() {
                match weak_pool.upgrade() {
                    Some(pool) => pool.put(session, server, generation),
                    None => session.close(),
                }
            }
        })
    } else {
        Arc::new(move || {
            if let Some(session) = weak_session.upgrade() { session.close(); }
        })
    };
    *session.idle_hook.lock().expect("anytls idle hook") = Some(hook);
    Ok(session)
}

async fn dial_pooled_stream(
    option: &AnytlsOutbound,
    target: &Target,
    tls: &ClientTls,
    via: &[&Proxy],
    timeout: Duration,
) -> Result<(AnytlsStream, std::net::SocketAddr, DialSetup), DialError> {
    let route = if via.len() > 1 { via } else { &[] };
    let reuse = if option.disable_reuse || option.session_pool.is_retired() {
        None
    } else {
        if let Some((session, server)) = option.session_pool.take(route) {
            match open_stream(session, target).await {
                Ok(stream) => return Ok((stream, server, DialSetup::Reused)),
                Err(error) => {
                    // Only the SYN and destination have been sent. No app bytes
                    // or UoT requests can have reached this carrier yet.
                    tracing::debug!(%error, "AnyTLS reused carrier failed during stream open, dialing fresh");
                }
            }
        }
        let generation = option.session_pool.state().generation.load(Ordering::Acquire);
        Some((generation, route.iter().map(|node| node.instance_id()).collect()))
    };
    let (stream, server, setup): (BoxStream, _, _) = if route.is_empty() {
        let stream = connect_tcp(&option.server, option.port).await?;
        let server = stream.peer_addr().map_err(|e| handshake("anytls", e))?;
        (Box::new(stream), server, DialSetup::Fresh)
    } else {
        // A UDP relay can already be several handshakes deep when it opens
        // this hop. Keep the nested transport future out of the dial frame.
        let stream = Box::pin(super::udp::server_stream(
            &option.server, option.port, via, timeout, tls,
        ))
        .await?;
        (stream, super::peer_of(via[0]), DialSetup::Unknown)
    };
    let session = start_session(option, tls, stream, server, reuse).await?;
    Ok((open_stream(session, target).await?, server, setup))
}

/// Open one stream on `session`, sending the destination first.
async fn open_stream(
    session: Arc<Session>,
    target: &Target,
) -> Result<AnytlsStream, DialError> {
    let sid = session.next_sid.fetch_add(1, Ordering::AcqRel) + 1;
    let state = Arc::new(StreamState {
        recv: Mutex::new(None),
        inbox: Mutex::new(Some(VecDeque::new())),
        space: tokio::sync::Notify::new(),
        peer_finished: AtomicBool::new(false),
        closed: Mutex::new(None),
    });
    session
        .streams
        .lock()
        .expect("anytls streams")
        .insert(sid, state.clone());
    session.active.fetch_add(1, Ordering::AcqRel);
    let mut opening = frame(CMD_SYN, sid, &[]);
    opening.extend_from_slice(&frame(CMD_PSH, sid, &write_destination(target)));
    let mut stream = AnytlsStream {
        writes: PollSender::new(session.writes.clone()),
        session,
        state,
        sid,
        flushing: None,
        needs_flush: false,
        opening_flushed: false,
        fin_sent: false,
        writer_type: PhantomData,
    };
    // Leave the stream usable immediately. If a v2 peer does not confirm the
    // open on a reused carrier, close it without replaying the request.
    if sid > 1 && stream.session.peer_supports_ack.load(Ordering::Acquire) {
        let deadline = tokio::time::Instant::now() + REUSED_STREAM_ACK_TIMEOUT;
        stream.session.pending_open_ack.send_replace(Some((sid, deadline)));
    }
    if let Err(error) = stream.session.send(opening).await {
        stream.session.close();
        return Err(handshake("anytls", error));
    }
    stream.opening_flushed = true;
    Ok(stream)
}

pub(super) async fn connect_stream(
    stream: BoxStream,
    option: &AnytlsOutbound,
    target: &Target,
    server: std::net::SocketAddr,
    tls: &ClientTls,
) -> Result<BoxStream, DialError> {
    let session = start_session(option, tls, stream, server, None).await?;
    Ok(Box::new(open_stream(session, target).await?))
}

pub async fn dial(
    option: &AnytlsOutbound,
    target: &Target,
    tls: &ClientTls,
    timeout: Duration,
) -> Result<Dialed, DialError> {
    dial_via(option, target, tls, timeout, &[]).await
}

pub(super) async fn dial_via(
    option: &AnytlsOutbound,
    target: &Target,
    tls: &ClientTls,
    timeout: Duration,
    via: &[&Proxy],
) -> Result<Dialed, DialError> {
    let (stream, server, setup) = dial_pooled_stream(option, target, tls, via, timeout).await?;
    Ok(Dialed {
        setup,
        stream: Box::new(stream),
        server,
    })
}

/// UoT magic destination (`sing/common/uot.RequestDestination(2)`).
pub const UOT_MAGIC: &str = "sp.v2.udp-over-tcp.arpa";

/// Open the AnyTLS stream a UDP association uses: a stream to the UoT magic
/// destination followed by the v2 request (`isConnect=0`, initial destination).
pub async fn dial_uot(
    option: &AnytlsOutbound,
    target: &Target,
    via: &[&crate::proxies::Proxy],
    timeout: Duration,
    tls: &ClientTls,
) -> Result<(AnytlsStream, std::net::SocketAddr), DialError> {
    let magic = Target {
        host: UOT_MAGIC.to_string(),
        port: 0,
    };
    let (mut stream, server, _) = dial_pooled_stream(option, &magic, tls, via, timeout).await?;
    stream
        .write_all(&super::udp::uot_v2_request(target))
        .await
        .map_err(|e| handshake("anytls uot", e))?;
    stream
        .flush()
        .await
        .map_err(|e| handshake("anytls uot", e))?;
    Ok((stream, server))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start_mock_session(
        capacity: usize,
        pool: Weak<AnytlsPool>,
    ) -> (Arc<Session>, tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
        let (client, peer) = tokio::io::duplex(capacity);
        let (reader, writer) = tokio::io::split(client);
        let (tx, rx) = mpsc::channel(1);
        let sequence = pool.upgrade().map_or(0, |pool| pool.state().next_sequence.fetch_add(1, Ordering::Relaxed));
        let session = Arc::new(Session::new(tx, Box::default(), sequence, None));
        let worker = tokio::spawn(run_session(
            reader, writer, rx, SessionWorker { session: session.clone(), pool }, Vec::new(),
        ));
        (session, peer, worker)
    }

    #[tokio::test(start_paused = true)]
    async fn idle_bursts_keep_the_newest_sessions_and_honor_a_larger_minimum() {
        for min_idle in [0, DEFAULT_MAX_IDLE_SESSIONS + 2] {
            let pool = AnytlsPool::new(30, 30, min_idle, false);
            let server = ([127, 0, 0, 1], 443).into();
            let limit = DEFAULT_MAX_IDLE_SESSIONS.max(min_idle);
            let sessions: Vec<_> = (0..limit + 3)
                .map(|_| start_mock_session(1024, Arc::downgrade(&pool)))
                .collect();
            // Connect order takes priority even if old sessions finish last.
            for (session, _, _) in sessions.iter().rev() {
                pool.put(session.clone(), server, 0);
            }
            for (index, (session, _, _)) in sessions.iter().enumerate() {
                assert_eq!(session.is_closed(), index < 3);
            }
            let (chosen, _) = pool.take(&[]).unwrap();
            assert!(Arc::ptr_eq(&chosen, &sessions.last().unwrap().0));
            let idle = pool.state().idle.lock().unwrap();
            assert_eq!(idle.entries.len(), limit - 1);
            assert_eq!(idle.ticker.is_none(), min_idle == limit);
            drop(idle);
            chosen.close();
            pool.invalidate();
            for (_, _peer, worker) in sessions {
                worker.await.unwrap();
            }
        }
    }

    #[test]
    fn reload_retires_idle_carriers_while_the_old_configuration_is_held() {
        let yaml = "mixed-port: 0\n\
                    proxies: [{name: exit, type: anytls, server: localhost, port: 443, password: fixture, min-idle-session: 1}]";
        let loaded = crate::load_config(yaml, "test").unwrap();
        let start = || crate::Kernel::start_with_yaml(&loaded, None, crate::Limits::default()).unwrap().0;
        let kernel = start();
        let sibling = start();
        let config = kernel.config();
        let sibling_config = sibling.config();
        let crate::proxies::Protocol::Anytls(option) = &config.proxies[0].protocol else {
            panic!("expected AnyTLS outbound");
        };
        let pool = &option.session_pool;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let server = ([127, 0, 0, 1], 443).into();
        let ((idle, _idle_peer, idle_worker), (active, _active_peer, active_worker)) =
            runtime.block_on(async {
                let idle = start_mock_session(1024, Arc::downgrade(pool));
                let active = start_mock_session(1024, Arc::downgrade(pool));
                pool.put(idle.0.clone(), server, 0);
                (idle, active)
            });

        assert!(kernel.reload("mixed-port: invalid").is_err());
        assert!(!idle.is_closed());
        kernel.reload("mixed-port: 0\nmode: direct").unwrap();
        assert!(idle.is_closed());
        assert!(!active.is_closed());
        let crate::proxies::Protocol::Anytls(sibling_option) = &sibling_config.proxies[0].protocol else {
            panic!("expected AnyTLS outbound");
        };
        assert!(!sibling_option.session_pool.is_retired());

        runtime.block_on(async {
            let generation = pool.state().generation.load(Ordering::Acquire);
            pool.put(active.clone(), server, generation);
            assert!(active.is_closed());
            tokio::time::timeout(Duration::from_secs(1), async {
                idle_worker.await.unwrap();
                active_worker.await.unwrap();
            })
            .await
            .unwrap();
            assert!(pool.state().idle.lock().unwrap().entries.is_empty());
        });
    }

    #[tokio::test(start_paused = true)]
    async fn closed_idle_carrier_is_evicted_even_with_a_minimum_idle_count() {
        let pool = AnytlsPool::new(30, 30, 1, false);
        let (older, _older_peer, older_worker) = start_mock_session(1024, Arc::downgrade(&pool));
        let (newer, newer_peer, newer_worker) = start_mock_session(1024, Arc::downgrade(&pool));
        let server = ([127, 0, 0, 1], 443).into();
        pool.put(newer.clone(), server, 0);
        tokio::time::advance(Duration::from_secs(1)).await;
        pool.put(older.clone(), server, 0);
        let (chosen, _) = pool.take(&[]).unwrap();
        assert!(Arc::ptr_eq(&chosen, &newer));
        pool.put(chosen, server, 0);
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(31)).await;
        tokio::task::yield_now().await;
        older_worker.await.unwrap();
        assert!(older.is_closed());
        {
            let idle = pool.state().idle.lock().unwrap();
            assert_eq!(idle.entries.len(), 1);
            assert!(idle.ticker.is_none());
        }

        drop(newer_peer);
        newer_worker.await.unwrap();
        assert!(newer.is_closed());
        assert!(pool.state().idle.lock().unwrap().entries.is_empty());
    }

    #[test]
    fn stopping_one_runtime_reclaims_its_carriers_and_keeps_the_shared_pool_expiring() {
        let runtime = || tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        let stopped = runtime();
        let running = runtime();
        let pool = AnytlsPool::new(1, 1, 0, false);
        let server = ([127, 0, 0, 1], 443).into();
        let put_carrier = || async {
            let (session, peer, worker) = start_mock_session(1024, Arc::downgrade(&pool));
            pool.put(session.clone(), server, 0);
            (session, peer, worker)
        };
        let ((old, _old_peer, old_worker), mut active_stream, _active_peer) = stopped.block_on(async {
            let (session, peer, _) = start_mock_session(1024, Arc::downgrade(&pool));
            let target = Target { host: "account.test".into(), port: 443 };
            let stream = open_stream(session, &target).await.unwrap();
            (put_carrier().await, stream, peer)
        });
        let (new, _new_peer, new_worker) = running.block_on(put_carrier());
        drop(stopped);

        running.block_on(async {
            assert!(old_worker.await.unwrap_err().is_cancelled());
            let old_closed = old.is_closed();
            let old_evicted = !pool.state().idle.lock().unwrap().entries.contains_key(&Reverse(old.sequence));
            let new_expired = tokio::time::timeout(Duration::from_secs(3), new_worker).await
                .is_ok_and(|outcome| outcome.is_ok())
                && new.is_closed();
            assert_eq!((old_closed, old_evicted, new_expired), (true, true, true));
            let error = tokio::time::timeout(Duration::from_secs(1), active_stream.read_u8()).await
                .expect("active reader must be released on cancellation").unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
            let idle = pool.state().idle.lock().unwrap();
            assert!(idle.entries.is_empty());
            assert!(idle.ticker.is_none());
        });
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_partial_open_cannot_return_an_unfinished_carrier_to_the_pool() {
        let (session, mut peer, worker) = start_mock_session(1, Weak::new());
        let target = Target { host: "account.test".into(), port: 443 };
        let pending = open_stream(session.clone(), &target);
        assert!(tokio::time::timeout(Duration::from_millis(20), pending).await.is_err());
        assert!(session.is_closed());
        assert_eq!(session.active.load(Ordering::Acquire), 0);
        assert!(session.streams.lock().unwrap().is_empty());
        tokio::time::timeout(Duration::from_secs(1), worker).await.unwrap().unwrap();
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, [CMD_SYN]);
    }

    #[tokio::test]
    async fn carrier_lost_during_a_reused_open_redials_before_application_data() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        let config = crate::load_config(&format!(
            "proxies: [{{name: exit, type: anytls, server: 127.0.0.1, port: {}, password: fixture, skip-cert-verify: true}}]",
            server.port()
        ), "test").unwrap().config;
        let crate::proxies::Protocol::Anytls(option) = &config.proxies[0].protocol else {
            panic!("expected AnyTLS outbound");
        };
        assert!(option.session_pool.take(&[]).is_none());
        option.session_pool.invalidate();
        assert!(option.session_pool.state.get().is_none());
        let (writes, mut commands) = mpsc::channel(1);
        let stale = Arc::new(Session::new(writes, Box::default(), 0, None));
        stale.next_sid.store(1, Ordering::Relaxed);
        option.session_pool.put(stale.clone(), server, 0);
        let target = Target { host: "example.test".into(), port: 443 };
        let tls = ClientTls::new(&[]);
        let close_during_open = async {
            let opening = commands.recv().await.unwrap();
            let mut expected = frame(CMD_SYN, 2, &[]);
            expected.extend(frame(CMD_PSH, 2, &write_destination(&target)));
            assert_eq!(opening.bytes, expected);
            drop(opening);
            drop(commands);
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut record_type = [0];
            stream.read_exact(&mut record_type).await.unwrap();
            assert_eq!(record_type, [22], "the replacement starts with TLS");
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(dial(option, &target, &tls, Duration::from_secs(3)), close_during_open)
        }).await.expect("fresh connection after the reused open fails");
        assert!(matches!(result, Err(DialError::Handshake { protocol: "anytls tls", .. })));
        assert!(stale.is_closed());
        assert!(option.session_pool.state().idle.lock().unwrap().entries.is_empty());
    }

    #[tokio::test]
    async fn dropped_stream_closes_carrier_when_its_fin_cannot_be_queued() {
        let (writes, mut commands) = mpsc::channel(1);
        let session = Arc::new(Session::new(writes, Box::default(), 0, None));
        let target = Target { host: "account.test".into(), port: 443 };
        let acknowledge_open = async {
            let opening = commands.recv().await.unwrap();
            opening.flushed.unwrap().send(Ok(())).unwrap();
        };
        let (stream, ()) = tokio::join!(open_stream(session.clone(), &target), acknowledge_open);
        let stream = stream.unwrap();
        session.writes.try_send(WriteCommand {
            bytes: frame(CMD_PSH, stream.sid, b"queued"),
            flushed: None,
        }).unwrap();
        drop(stream);
        assert!(session.is_closed());
        assert_eq!(session.active.load(Ordering::Acquire), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn rejected_synack_wakes_the_reader_and_survives_immediate_fin() {
        let (session, mut peer, worker) = start_mock_session(1024, Weak::new());
        let target = Target { host: "example.test".into(), port: 443 };
        let mut stream = open_stream(session.clone(), &target).await.unwrap();
        let mut rejection = frame(CMD_SYNACK, stream.sid, b"destination refused");
        rejection.extend(frame(CMD_FIN, stream.sid, &[]));
        let reader = tokio::spawn(async move { stream.read_u8().await });
        tokio::task::yield_now().await;
        assert!(!reader.is_finished());
        peer.write_all(&rejection).await.unwrap();
        let error = tokio::time::timeout(Duration::from_secs(1), reader).await
            .unwrap().unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        session.close();
        worker.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn reused_carrier_expires_only_when_its_v2_open_goes_unacknowledged() {
        let (session, mut peer, worker) = start_mock_session(1024, Weak::new());
        let target = Target { host: "example.test".into(), port: 443 };
        peer.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=2")).await.unwrap();

        for sid in [1, 2] {
            let mut stream = open_stream(session.clone(), &target).await.unwrap();
            peer.write_all(&frame(CMD_SYNACK, sid, &[])).await.unwrap();
            peer.write_all(&frame(CMD_PSH, sid, b"x")).await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'x');
            drop(stream);
            tokio::time::sleep(Duration::from_secs(4)).await;
            assert!(!session.is_closed());
        }

        let mut stream = open_stream(session.clone(), &target).await.unwrap();
        // A late ACK for an earlier stream cannot make this carrier healthy.
        peer.write_all(&frame(CMD_SYNACK, 2, &[])).await.unwrap();
        let error = tokio::time::timeout(Duration::from_secs(4), stream.read_u8()).await
            .expect("unacknowledged reuse must finish within four seconds")
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(session.is_closed());
        worker.await.unwrap();

        let (session, mut peer, worker) = start_mock_session(1024, Weak::new());
        peer.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=2")).await.unwrap();
        let mut stream = open_stream(session.clone(), &target).await.unwrap();
        peer.write_all(&frame(CMD_PSH, 1, b"x")).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'x');
        drop(stream);
        assert!(!session.is_closed());

        // The local caller gives up before the acknowledgement deadline.
        let stream = open_stream(session.clone(), &target).await.unwrap();
        assert!(session.pending_open_ack.borrow().is_some());
        drop(stream);
        assert!(session.is_closed(), "a cancelled unconfirmed stream must retire its carrier");
        worker.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn slow_receiver_backpressures_the_carrier_and_preserves_bytes() {
        let (session, mut peer, receiver) = start_mock_session(MAX_FRAME, Weak::new());
        let target = Target { host: "example.test".to_owned(), port: 443 };
        let mut stream = open_stream(session.clone(), &target).await.unwrap();
        let sid = stream.sid;
        let mut opening = vec![0; 2 * HEADER + write_destination(&target).len()];
        peer.read_exact(&mut opening).await.unwrap();
        let sender = tokio::spawn(async move {
            peer.write_all(&frame(CMD_WASTE, 0, &vec![0; MAX_FRAME])).await.unwrap();
            for index in 0..32u8 {
                peer.write_all(&frame(CMD_PSH, sid, &vec![index; MAX_FRAME])).await.unwrap();
            }
            peer.write_all(&frame(CMD_FIN, sid, &[])).await.unwrap();
            peer
        });
        let mut sender = sender;
        // The duplex buffer holds one frame. A stalled relay cannot accept
        // the entire burst, and reading again must unblock it without loss.
        assert!(tokio::time::timeout(Duration::from_millis(50), &mut sender).await.is_err());
        let buffered = stream.state.inbox.lock().unwrap().as_ref().unwrap().len();
        assert!(buffered > 0 && buffered <= RECEIVE_BUFFER);
        let mut buffer = vec![0; MAX_FRAME];
        for index in 0..32u8 {
            tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut buffer))
                .await.unwrap().unwrap();
            assert!(buffer.iter().all(|byte| *byte == index));
        }
        let mut peer = sender.await.unwrap();
        assert_eq!(stream.read(&mut buffer).await.unwrap(), 0);
        assert_eq!(stream.write(b"late").await.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        stream.shutdown().await.unwrap();
        drop(stream);

        let mut next = open_stream(session.clone(), &target).await.unwrap();
        // The first frame after the peer's FIN opens the next stream.
        let mut next_opening = frame(CMD_SYN, sid + 1, &[]);
        next_opening.extend(frame(CMD_PSH, sid + 1, &write_destination(&target)));
        peer.read_exact(&mut opening).await.unwrap();
        assert_eq!(opening, next_opening);
        peer.write_all(&frame(CMD_PSH, sid + 1, b"ok")).await.unwrap();
        let mut reply = [0; 2];
        next.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");

        let next_frame = frame(CMD_PSH, sid + 1, b"go");
        peer.write_all(&next_frame[..HEADER + 1]).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(50), next.read_u8())
            .await
            .is_err());
        let pending_capacity = next.state.inbox.lock().unwrap().as_ref().unwrap().capacity();
        assert_eq!(
            pending_capacity, 0,
            "the partial frame borrows the drained receive buffer"
        );
        peer.write_all(&next_frame[HEADER + 1..]).await.unwrap();
        next.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"go");
        session.close();
        receiver.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn closing_session_releases_a_reader_waiting_for_the_rest_of_a_frame() {
        for (command, sid) in [(CMD_PSH, 1), (CMD_WASTE, 0)] {
            let (session, mut peer, receiver) = start_mock_session(1, Weak::new());
            let weak = Arc::downgrade(&session);
            let bytes = frame(command, sid, &[0; 16]);
            peer.write_all(&bytes[..HEADER + 1]).await.unwrap();
            session.close();
            drop(session);
            tokio::time::timeout(Duration::from_secs(1), receiver).await.unwrap().unwrap();
            assert!(weak.upgrade().is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn slow_carrier_keeps_partial_frames_in_order_and_sends_fin_once() {
        let (session, mut peer, driver) = start_mock_session(64, Weak::new());
        let target = Target { host: "example.test".to_owned(), port: 443 };
        let payload: Vec<u8> = (0..(3 * WRITE_FRAME + 20)).map(|i| (i % 251) as u8).collect();
        let sender = async {
            let mut stream = open_stream(session.clone(), &target).await.unwrap();
            stream.write_all(&payload).await.unwrap();
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
            stream.shutdown().await.unwrap();
            assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
        };
        let receiver = async {
            let mut opening = frame(CMD_SYN, 1, &[]);
            opening.extend(frame(CMD_PSH, 1, &write_destination(&target)));
            let mut received = vec![0; opening.len()];
            peer.read_exact(&mut received).await.unwrap();
            assert_eq!(received, opening);
            // The 64-byte carrier fills before one frame completes.
            tokio::time::sleep(Duration::from_millis(20)).await;
            for chunk in payload.chunks(WRITE_FRAME) {
                let expected = frame(CMD_PSH, 1, chunk);
                received.resize(expected.len(), 0);
                peer.read_exact(&mut received).await.unwrap();
                assert_eq!(received, expected);
            }
            let mut fin = [0; HEADER];
            peer.read_exact(&mut fin).await.unwrap();
            assert_eq!(fin.as_slice(), frame(CMD_FIN, 1, &[]));
            assert!(tokio::time::timeout(Duration::from_millis(10), peer.read_u8()).await.is_err());
        };
        tokio::time::timeout(Duration::from_secs(1), async { tokio::join!(sender, receiver); })
            .await.unwrap();
        session.close();
        driver.await.unwrap();
    }
}
