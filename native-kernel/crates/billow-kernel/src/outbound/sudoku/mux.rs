// SPDX-License-Identifier: GPL-3.0-only
//
// Derived from Mihomo `transport/sudoku` (GPL-3.0).
// Upstream: https://github.com/MetaCubeX/mihomo
// Version: v1.19.34
// Commit: 0455d0d28c4526937380505153e65a843d8612e8
// Source paths: transport/sudoku/multiplex/session.go, transport/sudoku/multiplex_dialer.go
//
// This file is a Rust translation of that GPL-3.0 code. The kernel workspace
// therefore carries GPL-3.0 obligations for the sudoku module; see
// native-kernel/THIRD_PARTY_NOTICES.md and native-kernel/COPYING.GPL-3.0.
//
//! Client side of the Sudoku session multiplexer (`multiplex: on`).
//!
//! After the KIP handshake the client sends `KIPTypeStartMux` instead of
//! `KIPTypeOpenTCP`; the record stream then carries mux frames:
//!
//! ```text
//! type(1) | stream id(u32 BE) | payload length(u32 BE) | payload
//! ```
//!
//! `open(1)` carries the SOCKS5-encoded target and creates a stream, `data(2)`
//! carries payload, `close(3)` half-closes the sender, `reset(4)` aborts a
//! stream, and `ping(5)`/`pong(6)` keep the shared session alive. The pinned
//! implementation coalesces small frames for bandwidth; this port writes each
//! frame atomically through one queue (same wire format, no interleaving).
//!
//! One session is shared by every dial with the same configuration and is
//! recreated when it fails, like `MultiplexDialer`.

use std::collections::{HashMap, VecDeque};
use std::future::{poll_fn, Future};
use std::io;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{connect, Handshake, Wakers, SUDOKU_MAX_FRAME};
use crate::outbound::{BoxStream, DialError, Target};
use crate::proxies::SudokuOutbound;

const FRAME_OPEN: u8 = 0x01;
const FRAME_DATA: u8 = 0x02;
const FRAME_CLOSE: u8 = 0x03;
const FRAME_RESET: u8 = 0x04;
const FRAME_PING: u8 = 0x05;
const FRAME_PONG: u8 = 0x06;

const HEADER_SIZE: usize = 9;
/// `maxQueuedBytesPerStream`: a stream that exceeds this is reset.
const MAX_QUEUED_PER_STREAM: usize = 4 * 1024 * 1024;
/// `maxDataPayload` from the pinned session; this port caps writes lower.
const MAX_DATA: usize = 32 * 1024;
/// Bound on bytes waiting to be written by the session writer task.
const MAX_QUEUED_WRITE: usize = 4 * 1024 * 1024;
const KEEPALIVE: Duration = Duration::from_secs(15);
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const RETIRED_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

fn frame(kind: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_SIZE + payload.len());
    out.push(kind);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Whole frames waiting for the session writer. Whole-frame queueing is what
/// keeps frames from different streams from interleaving on the wire.
struct WriteQueue {
    state: Mutex<WriteState>,
    notify: Notify,
    capacity: Wakers,
}

#[derive(Default)]
struct WriteState {
    frames: VecDeque<Vec<u8>>,
    bytes: usize,
    submitted: u64,
    flushed: u64,
    closed: bool,
}

impl WriteQueue {
    fn new() -> WriteQueue {
        WriteQueue {
            state: Mutex::default(),
            notify: Notify::new(),
            capacity: Wakers::new(),
        }
    }

    fn try_push(&self, frame: &mut Vec<u8>) -> io::Result<Option<u64>> {
        let mut state = self.state.lock().expect("sudoku mux queue");
        if state.closed {
            return Err(session_closed());
        }
        if frame.len() > MAX_QUEUED_WRITE - state.bytes {
            return Ok(None);
        }
        state.bytes += frame.len();
        state.frames.push_back(std::mem::take(frame));
        state.submitted += 1;
        let sequence = state.submitted;
        drop(state);
        self.notify.notify_one();
        Ok(Some(sequence))
    }

    fn poll_push(&self, cx: &mut Context<'_>, frame: &mut Vec<u8>) -> Poll<io::Result<u64>> {
        self.capacity.register(cx.waker());
        match self.try_push(frame) {
            Ok(Some(sequence)) => Poll::Ready(Ok(sequence)),
            Ok(None) => Poll::Pending,
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    fn pop(&self) -> Option<Vec<u8>> {
        self.state.lock().expect("sudoku mux queue").frames.pop_front()
    }

    fn sent(&self, len: usize) {
        let mut state = self.state.lock().expect("sudoku mux queue");
        if !state.closed {
            state.bytes -= len;
            state.flushed += 1;
        }
        drop(state);
        self.capacity.wake_all();
    }

    fn close(&self) {
        let mut state = self.state.lock().expect("sudoku mux queue");
        *state = WriteState { closed: true, flushed: state.flushed, ..WriteState::default() };
        drop(state);
        self.capacity.wake_all();
    }

    fn poll_flushed(&self, cx: &mut Context<'_>, sequence: u64) -> Poll<io::Result<()>> {
        let state = self.state.lock().expect("sudoku mux queue");
        if state.flushed >= sequence {
            Poll::Ready(Ok(()))
        } else if state.closed {
            Poll::Ready(Err(session_closed()))
        } else {
            self.capacity.register(cx.waker());
            Poll::Pending
        }
    }
}

fn session_closed() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "sudoku mux: session is closed")
}

#[derive(Default)]
struct Inbox {
    bytes: Vec<u8>,
    delivered: usize,
}

struct StreamState {
    inbox: Mutex<Inbox>,
    closed: Mutex<Option<io::Result<()>>>,
    wakers: Wakers,
    remote_write_closed: AtomicBool,
    queued: AtomicUsize,
}

impl StreamState {
    fn new() -> StreamState {
        StreamState {
            inbox: Mutex::new(Inbox::default()),
            closed: Mutex::new(None),
            wakers: Wakers::new(),
            remote_write_closed: AtomicBool::new(false),
            queued: AtomicUsize::new(0),
        }
    }

    fn deliver(&self, payload: &[u8]) -> bool {
        let queued = self.queued.fetch_add(payload.len(), Ordering::SeqCst) + payload.len();
        if queued > MAX_QUEUED_PER_STREAM {
            self.queued.fetch_sub(payload.len(), Ordering::SeqCst);
            return false;
        }
        let mut inbox = self.inbox.lock().expect("sudoku mux inbox");
        if inbox.delivered == inbox.bytes.len() {
            inbox.bytes.clear();
            inbox.delivered = 0;
        }
        inbox.bytes.extend_from_slice(payload);
        drop(inbox);
        self.wakers.wake_all();
        true
    }

    fn fail(&self, error: io::Error) {
        let mut closed = self.closed.lock().expect("sudoku mux closed");
        if closed.is_none() {
            *closed = Some(Err(error));
        }
        drop(closed);
        self.wakers.wake_all();
    }

}

/// The shared mux session.
pub struct MuxClient {
    queue: WriteQueue,
    streams: Mutex<Streams>,
    changed: Notify,
    closed: AtomicBool,
    stop: CancellationToken,
    server: std::net::SocketAddr,
}

struct Streams {
    active: HashMap<u32, Arc<StreamState>>,
    next_id: u32,
    idle_since: Instant,
    retired_at: Option<Instant>,
}

impl Streams {
    fn deadline(&self) -> Option<Instant> {
        if !self.active.is_empty() {
            return None;
        }
        Some(match self.retired_at {
            Some(retired) => self.idle_since.max(retired) + RETIRED_DRAIN_TIMEOUT,
            None => self.idle_since + IDLE_TIMEOUT,
        })
    }
}

struct Carrier(Arc<MuxClient>);

impl Carrier {
    async fn run(self, stream: BoxStream) {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let client = &self.0;
        tokio::select! {
            _ = client.stop.cancelled() => {}
            _ = client.read_loop(&mut reader) => {}
            _ = client.write_loop(&mut writer) => {}
            _ = client.maintain() => {}
        }
    }
}

impl Drop for Carrier {
    fn drop(&mut self) {
        self.0.close_with("sudoku mux: carrier stopped");
    }
}

impl MuxClient {
    /// Open the mux session: KIP handshake with `KIPTypeStartMux`.
    pub async fn connect(option: &SudokuOutbound) -> Result<Arc<MuxClient>, DialError> {
        let (stream, server) = connect(option, Handshake::StartMux, None).await?;
        MuxClient::connect_stream(stream, server).await
    }

    /// Open the mux session over a stream a `dialer-proxy` hop established.
    pub async fn connect_stream(
        stream: BoxStream,
        server: std::net::SocketAddr,
    ) -> Result<Arc<MuxClient>, DialError> {
        let client = Arc::new(MuxClient {
            queue: WriteQueue::new(),
            streams: Mutex::new(Streams {
                active: HashMap::new(),
                next_id: 0,
                idle_since: Instant::now(),
                retired_at: None,
            }),
            changed: Notify::new(),
            closed: AtomicBool::new(false),
            stop: CancellationToken::new(),
            server,
        });
        tokio::spawn(Carrier(client.clone()).run(stream));
        Ok(client)
    }

    pub fn server(&self) -> std::net::SocketAddr {
        self.server
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn accepting(&self) -> bool {
        !self.is_closed() && self.streams.lock().expect("sudoku mux streams").retired_at.is_none()
    }

    fn retire(&self) {
        self.streams.lock().expect("sudoku mux streams").retired_at.get_or_insert_with(Instant::now);
        self.changed.notify_one();
    }

    fn close_with(&self, reason: &str) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.queue.close();
        let active = std::mem::take(&mut self.streams.lock().expect("sudoku mux streams").active);
        for state in active.values() {
            state.fail(io::Error::new(io::ErrorKind::ConnectionAborted, reason.to_owned()));
        }
        self.stop.cancel();
    }

    /// Queue one frame and wait until the writer has room for it.
    async fn send(&self, kind: u8, stream_id: u32, payload: &[u8]) -> io::Result<u64> {
        let mut frame = frame(kind, stream_id, payload);
        poll_fn(|cx| self.queue.poll_push(cx, &mut frame)).await
    }

    fn try_send(&self, kind: u8, stream_id: u32, payload: &[u8]) -> bool {
        self.queue.try_push(&mut frame(kind, stream_id, payload)).is_ok_and(|queued| queued.is_some())
    }

    fn remove_stream(&self, id: u32) {
        let mut streams = self.streams.lock().expect("sudoku mux streams");
        if streams.active.remove(&id).is_some() && streams.active.is_empty() {
            streams.idle_since = Instant::now();
            self.changed.notify_one();
        }
    }

    async fn open(self: &Arc<Self>, address: &[u8]) -> io::Result<MuxStream> {
        let state = Arc::new(StreamState::new());
        let id = {
            let mut streams = self.streams.lock().expect("sudoku mux streams");
            if self.is_closed() || streams.retired_at.is_some() {
                return Err(session_closed());
            }
            let id = streams.next_id.wrapping_add(1).max(1);
            streams.next_id = id;
            streams.active.insert(id, state.clone());
            if streams.active.len() == 1 {
                self.changed.notify_one();
            }
            id
        };
        // If sending OPEN is cancelled while the queue is full, Drop removes
        // the reservation without sending CLOSE for an unopened stream.
        let mut stream = MuxStream {
            client: Arc::clone(self),
            id,
            state,
            pending: Vec::new(),
            pending_len: 0,
            last_write: 0,
            write_closed: true,
            eof_returned: false,
        };
        stream.last_write = self.send(FRAME_OPEN, id, address).await?;
        stream.write_closed = false;
        Ok(stream)
    }

    async fn write_loop(&self, writer: &mut (impl AsyncWrite + Unpin)) {
        loop {
            let Some(frame) = self.queue.pop() else {
                self.queue.notify.notified().await;
                continue;
            };
            if writer.write_all(&frame).await.is_err() || writer.flush().await.is_err() {
                self.close_with("sudoku mux: write failed");
                return;
            }
            self.queue.sent(frame.len());
        }
    }

    async fn maintain(&self) {
        let mut keepalive = tokio::time::interval_at(Instant::now() + KEEPALIVE, KEEPALIVE);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let deadline = {
                let mut streams = self.streams.lock().expect("sudoku mux streams");
                let deadline = streams.deadline();
                let now = Instant::now();
                if deadline.is_some_and(|deadline| deadline <= now) {
                    streams.retired_at = Some(now);
                    return;
                }
                deadline
            };
            let expiry = async {
                match deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = self.changed.notified() => {}
                _ = expiry => {}
                _ = keepalive.tick() => { self.try_send(FRAME_PING, 0, &[]); }
            }
        }
    }

    async fn read_loop<R: AsyncRead + Unpin>(&self, reader: &mut R) {
        let mut header = [0u8; HEADER_SIZE];
        loop {
            if let Err(error) = reader.read_exact(&mut header).await {
                if !self.is_closed() {
                    self.close_with(&format!("sudoku mux: read failed ({error})"));
                }
                return;
            }
            let kind = header[0];
            let id = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
            let len = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
            if len > SUDOKU_MAX_FRAME {
                self.close_with("sudoku mux: frame too large");
                return;
            }
            let mut payload = vec![0u8; len];
            if len > 0 {
                if let Err(error) = reader.read_exact(&mut payload).await {
                    if !self.is_closed() {
                        self.close_with(&format!("sudoku mux: read failed ({error})"));
                    }
                    return;
                }
            }
            match kind {
                FRAME_PING => {
                    if id != 0 || !payload.is_empty() {
                        self.close_with("sudoku mux: invalid ping");
                        return;
                    }
                    let _ = self.try_send(FRAME_PONG, 0, &[]);
                }
                FRAME_PONG => {}
                FRAME_DATA => {
                    let state = self.streams.lock().expect("sudoku mux streams").active.get(&id).cloned();
                    let Some(state) = state else { continue };
                    if payload.is_empty() {
                        continue;
                    }
                    if !state.deliver(&payload) {
                        state.fail(io::Error::new(
                            io::ErrorKind::Other,
                            "sudoku mux: stream receive queue full",
                        ));
                        self.remove_stream(id);
                        let _ = self.try_send(FRAME_RESET, id, b"mux receive queue full");
                    }
                }
                FRAME_CLOSE => {
                    let state = self.streams.lock().expect("sudoku mux streams").active.get(&id).cloned();
                    if let Some(state) = state {
                        state.remote_write_closed.store(true, Ordering::SeqCst);
                        state.wakers.wake_all();
                    }
                }
                FRAME_RESET => {
                    let state = self.streams.lock().expect("sudoku mux streams").active.get(&id).cloned();
                    if let Some(state) = state {
                        let message = String::from_utf8_lossy(&payload).trim().to_string();
                        let message = if message.is_empty() {
                            "reset".to_string()
                        } else {
                            message
                        };
                        state.fail(io::Error::new(io::ErrorKind::ConnectionAborted, message));
                    }
                    self.remove_stream(id);
                }
                FRAME_OPEN => {
                    let _ = self.try_send(FRAME_RESET, id, b"unexpected open");
                }
                other => {
                    self.close_with(&format!("sudoku mux: unknown frame type {other}"));
                    return;
                }
            }
        }
    }
}

/// One logical stream of a mux session.
pub struct MuxStream {
    client: Arc<MuxClient>,
    id: u32,
    state: Arc<StreamState>,
    pending: Vec<u8>,
    /// Length of the caller buffer represented by a queued `pending` frame.
    pending_len: usize,
    last_write: u64,
    write_closed: bool,
    eof_returned: bool,
}

impl MuxStream {
    fn client(&self) -> &MuxClient {
        &self.client
    }
}

impl MuxStream {
    /// Queue the frame built by the previous `poll_write`. Returns `Ready(Ok(true))`
    /// once it was accepted, `Ready(Ok(false))` when nothing was pending, and
    /// `Pending` while the writer queue is full.
    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        if self.pending.is_empty() {
            return Poll::Ready(Ok(false));
        }
        self.client.queue.poll_push(cx, &mut self.pending).map_ok(|sequence| {
            self.last_write = sequence;
            true
        })
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // A previously built frame is retried first; the caller's buffer is
        // the same one it passed when the write returned Pending.
        match this.poll_pending(cx) {
            Poll::Ready(Ok(true)) => {
                let len = this.pending_len;
                return Poll::Ready(Ok(len));
            }
            Poll::Ready(Ok(false)) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "sudoku mux: stream write half is closed",
            )));
        }
        let len = buf.len().min(MAX_DATA);
        this.pending = frame(FRAME_DATA, this.id, &buf[..len]);
        this.pending_len = len;
        match this.client.queue.try_push(&mut this.pending) {
            Ok(Some(sequence)) => {
                this.last_write = sequence;
                Poll::Ready(Ok(len))
            }
            Ok(None) => this.poll_pending(cx).map_ok(|_| len),
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_pending(cx) {
            Poll::Ready(Ok(_)) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        this.client.queue.poll_flushed(cx, this.last_write)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_closed || this.client.is_closed() {
            return this.client.queue.poll_flushed(cx, this.last_write);
        }
        match this.poll_pending(cx) {
            Poll::Ready(Ok(_)) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        match this.client.queue.poll_push(cx, &mut frame(FRAME_CLOSE, this.id, &[])) {
            Poll::Ready(Ok(sequence)) => {
                this.last_write = sequence;
                this.write_closed = true;
                this.client.queue.poll_flushed(cx, sequence)
            }
            Poll::Ready(Err(_)) => {
                this.write_closed = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            this.state.wakers.register(cx.waker());
            {
                let mut inbox = this.state.inbox.lock().expect("sudoku mux inbox");
                if inbox.delivered < inbox.bytes.len() {
                    let remaining = &inbox.bytes[inbox.delivered..];
                    let n = buf.remaining().min(remaining.len());
                    buf.put_slice(&remaining[..n]);
                    inbox.delivered += n;
                    if inbox.delivered == inbox.bytes.len() {
                        inbox.bytes.clear();
                        inbox.delivered = 0;
                    }
                    this.state.queued.fetch_sub(n, Ordering::SeqCst);
                    return Poll::Ready(Ok(()));
                }
                inbox.bytes.clear();
                inbox.delivered = 0;
            }
            if this.eof_returned {
                return Poll::Ready(Ok(()));
            }
            if let Some(result) = this.state.closed.lock().expect("sudoku mux closed").take() {
                this.eof_returned = true;
                return Poll::Ready(result.map(|()| ()));
            }
            if this.state.remote_write_closed.load(Ordering::SeqCst) {
                this.eof_returned = true;
                return Poll::Ready(Ok(()));
            }
            return Poll::Pending;
        }
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        let client = self.client();
        if !self.write_closed && !client.is_closed() {
            // Best effort: tell the peer the stream is gone. The queue is
            // drained by the writer task.
            let _ = client.try_send(FRAME_CLOSE, self.id, &[]);
        }
        self.client.remove_stream(self.id);
    }
}

/// Open a mux stream for one dial, creating or reusing the cached session.
pub async fn dial(
    option: &SudokuOutbound,
    target: &Target,
    cache_key: &str,
) -> Result<(BoxStream, std::net::SocketAddr), DialError> {
    dial_session(option, target, cache_key, None).await
}

/// Parameters for opening a session through a `dialer-proxy` hop chain. The
/// hop connection is opened only when a new session is actually needed, so a
/// cache hit never dials the exit server and closes it again.
struct ChainContext<'a> {
    hops: &'a [&'a crate::proxies::Proxy],
    server: std::net::SocketAddr,
    timeout: std::time::Duration,
    tls: &'a crate::outbound::tls::ClientTls,
}

const MAX_CACHED_ROUTES: NonZeroUsize = NonZeroUsize::new(8).unwrap();
type Routes = lru::LruCache<String, Arc<Route>>;

#[derive(Debug, Default)]
pub(crate) struct Pool(Mutex<PoolState>);

#[derive(Debug, Default)]
struct PoolState {
    retired: bool,
    routes: Option<Box<Routes>>,
}

impl Pool {
    fn route(&self, key: &str) -> Option<Arc<Route>> {
        let mut pool = self.0.lock().expect("sudoku mux pool");
        if pool.retired {
            return None;
        }
        let routes = pool.routes.get_or_insert_with(|| Box::new(Routes::sparse(MAX_CACHED_ROUTES)));
        if let Some(route) = routes.get(key) {
            return Some(route.clone());
        }
        let route = Arc::new(Route::default());
        if let Some((_, evicted)) = routes.push(key.to_owned(), route.clone()) {
            evicted.retire();
        }
        Some(route)
    }

    pub(crate) fn invalidate(&self) {
        self.reset(false);
    }

    pub(crate) fn retire(&self) {
        self.reset(true);
    }

    fn reset(&self, retire: bool) {
        let mut pool = self.0.lock().expect("sudoku mux pool");
        pool.retired |= retire;
        if let Some(routes) = pool.routes.take() {
            for (_, route) in routes.iter() {
                route.retire();
            }
        }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.retire();
    }
}

#[derive(Default)]
struct Route {
    state: Mutex<RouteState>,
    // A slow handshake only delays callers sharing this exact route.
    creating: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct RouteState {
    retired: bool,
    client: Weak<MuxClient>,
}

impl Route {
    async fn client(
        &self,
        connect: impl Future<Output = Result<Arc<MuxClient>, DialError>>,
    ) -> Result<Option<Arc<MuxClient>>, DialError> {
        let _creating = self.creating.lock().await;
        {
            let state = self.state.lock().expect("sudoku mux route");
            if state.retired {
                return Ok(None);
            }
            if let Some(client) = state.client.upgrade().filter(|client| client.accepting()) {
                return Ok(Some(client));
            }
        }
        let client = connect.await?;
        let mut state = self.state.lock().expect("sudoku mux route");
        if state.retired {
            client.close_with("sudoku mux: route changed during dial");
            return Ok(None);
        }
        state.client = Arc::downgrade(&client);
        Ok(Some(client))
    }

    fn retire(&self) {
        let mut state = self.state.lock().expect("sudoku mux route");
        state.retired = true;
        if let Some(client) = std::mem::take(&mut state.client).upgrade() {
            client.retire();
        }
    }
}

/// A chained dial: a new session performs the KIP `StartMux` handshake over the
/// hop tunnel; a live cached session is reused without opening a hop
/// connection.
pub async fn dial_chained(
    option: &SudokuOutbound,
    target: &Target,
    cache_key: &str,
    hops: &[&crate::proxies::Proxy],
    server: std::net::SocketAddr,
    timeout: std::time::Duration,
    tls: &crate::outbound::tls::ClientTls,
) -> Result<(BoxStream, std::net::SocketAddr), DialError> {
    dial_session(
        option,
        target,
        cache_key,
        Some(ChainContext {
            hops,
            server,
            timeout,
            tls,
        }),
    )
    .await
}

async fn dial_session(
    option: &SudokuOutbound,
    target: &Target,
    cache_key: &str,
    chain: Option<ChainContext<'_>>,
) -> Result<(BoxStream, std::net::SocketAddr), DialError> {
    let address = crate::outbound::SocksAddr::encode(target);
    let egress = super::super::current_egress();
    for attempt in 0..2 {
        let connect = async {
            match chain.as_ref() {
                Some(context) => connect_chained(option, context).await,
                None => MuxClient::connect(option).await,
            }
        };
        let route = egress.as_ref().and_then(|egress| egress.sudoku_mux.route(cache_key));
        let client = if let Some(route) = &route {
            let Some(client) = route.client(connect).await? else { continue };
            client
        } else {
            connect.await?
        };
        let stream = client.open(&address).await;
        let retry = stream.is_err() && !client.accepting();
        if route.is_none() {
            client.retire();
        }
        match stream {
            Ok(stream) => {
                return Ok((Box::new(stream) as BoxStream, client.server()));
            }
            Err(_error) if attempt == 0 && retry => continue,
            Err(error) => {
                return Err(super::handshake(
                    "sudoku mux",
                    io::Error::new(io::ErrorKind::ConnectionAborted, error.to_string()),
                ))
            }
        }
    }
    Err(super::handshake(
        "sudoku mux",
        io::Error::new(io::ErrorKind::ConnectionAborted, "sudoku mux: session failed twice"),
    ))
}

/// Open a new session through the hop chain: reach the exit server over the
/// hops, run the KIP `StartMux` handshake on that tunnel, then split the mux
/// transport into the client.
async fn connect_chained(
    option: &SudokuOutbound,
    context: &ChainContext<'_>,
) -> Result<Arc<MuxClient>, DialError> {
    let exit_target = Target {
        host: option.server.clone(),
        port: option.port,
    };
    let raw = crate::outbound::connect_via_hops(
        context.hops,
        &exit_target,
        context.timeout,
        context.tls,
    )
    .await?;
    let (stream, server) = super::connect_stream(
        option,
        Handshake::StartMux,
        None,
        raw,
        context.server,
    )
    .await?;
    MuxClient::connect_stream(stream, server).await
}

/// `trimASCII` of the pinned reset reason (kept for parity in tests).
#[cfg(test)]
fn trim_ascii(bytes: &[u8]) -> String {
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && matches!(bytes[start], b' ' | b'\n' | b'\r' | b'\t') {
        start += 1;
    }
    while end > start && matches!(bytes[end - 1], b' ' | b'\n' | b'\r' | b'\t') {
        end -= 1;
    }
    String::from_utf8_lossy(&bytes[start..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_use_the_pinned_header() {
        let wire = frame(FRAME_OPEN, 7, b"addr");
        assert_eq!(wire[0], FRAME_OPEN);
        assert_eq!(&wire[1..5], &7u32.to_be_bytes());
        assert_eq!(&wire[5..9], &4u32.to_be_bytes());
        assert_eq!(&wire[9..], b"addr");
    }

    #[test]
    fn the_write_queue_is_bounded_and_whole_frame() {
        let queue = WriteQueue::new();
        let first = queue.try_push(&mut vec![1, 2, 3]).unwrap().unwrap();
        assert_eq!(queue.pop(), Some(vec![1, 2, 3]));
        assert_eq!(queue.pop(), None);
        let mut big = vec![7u8; MAX_QUEUED_WRITE];
        assert!(queue.try_push(&mut big).unwrap().is_none());
        assert_eq!(big.len(), MAX_QUEUED_WRITE);
        queue.sent(3);
        let second = queue.try_push(&mut big).unwrap().unwrap();
        assert!(big.is_empty());
        assert_eq!(queue.pop().unwrap().len(), MAX_QUEUED_WRITE);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(queue.poll_flushed(&mut cx, first), Poll::Ready(Ok(()))));
        assert!(queue.poll_flushed(&mut cx, second).is_pending());
        queue.close();
        queue.sent(MAX_QUEUED_WRITE);
        assert!(queue.try_push(&mut vec![1]).is_err());
    }

    #[test]
    fn a_stream_receive_queue_overflow_is_rejected() {
        let state = StreamState::new();
        let chunk = vec![0u8; 1024 * 1024];
        for _ in 0..4 {
            assert!(state.deliver(&chunk));
        }
        assert!(!state.deliver(&chunk));
    }

    #[test]
    fn trim_ascii_matches_the_pinned_helper() {
        assert_eq!(trim_ascii(b"  reset \r\n"), "reset");
        assert_eq!(trim_ascii(b"\n\t "), "");
    }

    #[tokio::test(start_paused = true)]
    async fn frames_are_demultiplexed_and_half_closed() {
        let (client_side, mut server_side) = tokio::io::duplex(4096);
        let client = MuxClient::connect_stream(
            Box::new(client_side), ([127, 0, 0, 1], 0).into(),
        ).await.unwrap();

        let stream = client.open(b"example:443").await.unwrap();
        // The server sees OPEN.
        let mut header = [0u8; HEADER_SIZE];
        server_side.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], FRAME_OPEN);
        let len = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
        let mut payload = vec![0u8; len];
        server_side.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"example:443");
        let id = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);

        // Server sends DATA; the stream reads it.
        server_side
            .write_all(&frame(FRAME_DATA, id, b"hello"))
            .await
            .unwrap();
        let mut stream = stream;
        let mut buffer = [0u8; 5];
        stream.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"hello");

        // Stream shutdown sends CLOSE.
        stream.shutdown().await.unwrap();
        let mut header = [0u8; HEADER_SIZE];
        server_side.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], FRAME_CLOSE);
        assert_eq!(
            u32::from_be_bytes([header[1], header[2], header[3], header[4]]),
            id
        );
        drop(stream);
        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_secs(61), server_side.read_to_end(&mut tail))
            .await.expect("an unused carrier must close even with the peer still open").unwrap();
        assert!(client.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn route_retirement_drains_active_streams_and_discards_inflight_carriers() {
        let pool = Pool::default();
        let route = pool.route("current").unwrap();
        let addr = ([127, 0, 0, 1], 0).into();
        let (local, mut peer) = tokio::io::duplex(4096);
        let (first, second) = tokio::join!(biased;
            route.client(async {
                tokio::task::yield_now().await;
                MuxClient::connect_stream(Box::new(local), addr).await
            }),
            route.client(async { panic!("a concurrent dial must reuse the same carrier") }),
        );
        let carrier = first.unwrap().unwrap();
        assert!(Arc::ptr_eq(&carrier, &second.unwrap().unwrap()));
        let mut stream = carrier.open(b"example:443").await.unwrap();
        let mut open = [0u8; HEADER_SIZE + 11];
        peer.read_exact(&mut open).await.unwrap();
        assert_eq!(open, frame(FRAME_OPEN, stream.id, b"example:443").as_slice());

        let pending_route = pool.route("connecting").unwrap();
        let (pending_local, mut pending_peer) = tokio::io::duplex(4096);
        let started = Notify::new();
        let resume = Notify::new();
        let pending = pending_route.client(async {
            started.notify_one();
            resume.notified().await;
            MuxClient::connect_stream(Box::new(pending_local), addr).await
        });
        let checks = async {
            started.notified().await;
            pool.invalidate();
            assert!(!Arc::ptr_eq(&route, &pool.route("current").unwrap()));
            assert!(carrier.open(b"example:80").await.is_err());
            tokio::time::advance(RETIRED_DRAIN_TIMEOUT * 2).await;
            peer.write_all(&frame(FRAME_DATA, stream.id, b"x")).await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'x');
            drop(stream);
            let mut tail = Vec::new();
            tokio::time::timeout(RETIRED_DRAIN_TIMEOUT * 2, peer.read_to_end(&mut tail))
                .await.unwrap().unwrap();
            assert!(carrier.is_closed());
            resume.notify_one();
            let mut byte = [0];
            assert_eq!(pending_peer.read(&mut byte).await.unwrap(), 0);
        };
        let (pending, ()) = tokio::join!(pending, checks);
        assert!(pending.unwrap().is_none());
        pool.retire();
        assert!(pool.route("current").is_none());
    }
}
