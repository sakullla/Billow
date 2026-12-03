//! The Gun transport used by Mihomo: bidirectional gRPC over HTTP/2.
//! Each message carries one protobuf bytes field. A bounded write buffer
//! allows HTTP/2 flow control to split the message across any DATA frames.

use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{ready, Context, Poll},
    time::Duration,
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use h2::{client, RecvStream, SendStream};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    task::JoinHandle,
    time::{self, Instant},
};

use crate::proxies::{GrpcSettings, Proxy, TlsSettings};

use super::{
    connect_tcp, connect_via_hops, handshake,
    quic::DialRoute,
    tls::{self, ClientTls},
    BoxStream, DialError, DialSetup, Target,
};

const MAX_WRITE: usize = 16 * 1024;
const MAX_MESSAGE: usize = 16 * 1024 * 1024;
const IDLE: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(crate) struct Pool {
    state: Mutex<PoolState>,
    opening: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct PoolState {
    generation: u64,
    carriers: Vec<(DialRoute, Arc<Carrier>)>,
}

impl std::fmt::Debug for Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcPool").finish_non_exhaustive()
    }
}

impl PartialEq for Pool {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for Pool {}

impl Pool {
    #[cfg(any(test, feature = "device-vpn"))]
    pub(crate) fn invalidate(&self) {
        let mut state = self.state.lock().unwrap();
        state.generation = state.generation.wrapping_add(1);
        for (_, carrier) in state.carriers.drain(..) {
            carrier.driver.abort();
        }
    }
}

impl PoolState {
    fn reuse(&mut self, route: &DialRoute, options: &GrpcSettings) -> Option<Lease> {
        self.carriers
            .retain(|(_, carrier)| !carrier.driver.is_finished());
        let mut count = 0;
        let mut current: Option<(usize, &Arc<Carrier>)> = None;
        for (key, carrier) in &self.carriers {
            if key.matches(route) {
                count += 1;
                let active = carrier.activity.lock().unwrap().active;
                if current.is_none_or(|(least, _)| active < least) {
                    current = Some((active, carrier));
                }
            }
        }
        let (active, carrier) = current?;
        let max_connections =
            if options.max_connections == 0 && options.min_streams == 0 && options.max_streams == 0
            {
                1
            } else {
                options.max_connections
            };
        // Mihomo gives max-connections precedence over max-streams.
        let reuse = active == 0
            || if max_connections > 0 {
                count >= max_connections || active < options.min_streams
            } else {
                options.max_streams > 0 && active < options.max_streams
            };
        reuse.then(|| Lease::new(carrier))
    }
}

struct Carrier {
    sender: client::SendRequest<Bytes>,
    driver: JoinHandle<()>,
    server: SocketAddr,
    activity: Arc<Mutex<Activity>>,
}

struct Activity {
    active: usize,
    last_closed: Instant,
}

impl Drop for Carrier {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

struct Lease(Arc<Carrier>);

impl Lease {
    fn new(carrier: &Arc<Carrier>) -> Self {
        carrier.activity.lock().unwrap().active += 1;
        Self(Arc::clone(carrier))
    }

    async fn open(self, request: http::Request<()>) -> Result<GrpcStream, h2::Error> {
        let (response, send) = self
            .0
            .sender
            .clone()
            .ready()
            .await?
            .send_request(request, false)?;
        Ok(GrpcStream {
            _carrier: self,
            response: Some(response),
            send,
            recv: None,
            chunk: Bytes::new(),
            header: [0; 11],
            header_len: 0,
            remaining: 0,
            pending: Bytes::new(),
            read_eof: false,
            write_eof: false,
        })
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut activity = self.0.activity.lock().unwrap();
        activity.active -= 1;
        if activity.active == 0 {
            activity.last_closed = Instant::now();
        }
    }
}

fn dial_error(error: impl Into<io::Error>) -> DialError {
    handshake("grpc", error.into())
}

fn h2_error(error: h2::Error) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, error)
}

async fn carrier(
    stream: BoxStream,
    server: &str,
    peer: SocketAddr,
    secure: Option<&TlsSettings>,
    tls: &ClientTls,
    ping_interval: u64,
    owner: Weak<Pool>,
) -> Result<Arc<Carrier>, DialError> {
    let stream: BoxStream = if let Some(settings) = secure {
        let mut settings = settings.clone();
        settings.alpn = vec!["h2".into()];
        let stream = tls::wrap_stream(stream, server, &settings, tls)
            .await
            .map_err(dial_error)?;
        if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
            return Err(dial_error(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS peer did not negotiate h2",
            )));
        }
        Box::new(stream)
    } else {
        stream
    };
    let last_read = (ping_interval > 0).then(|| Arc::new(Mutex::new(Instant::now())));
    let stream: BoxStream = if let Some(clock) = &last_read {
        Box::new(ReadClock {
            stream,
            last_read: Arc::clone(clock),
        })
    } else {
        stream
    };
    let (sender, mut connection) = client::handshake(stream)
        .await
        .map_err(|err| dial_error(h2_error(err)))?;
    let mut ping = (ping_interval > 0)
        .then(|| connection.ping_pong())
        .flatten();
    let activity = Arc::new(Mutex::new(Activity {
        active: 0,
        last_closed: Instant::now(),
    }));
    let observed = Arc::clone(&activity);
    let driver = tokio::spawn(async move {
        let idle = async {
            loop {
                time::sleep(Duration::from_secs(5)).await;
                let state = observed.lock().unwrap();
                if state.active == 0 && state.last_closed.elapsed() >= IDLE {
                    return;
                }
            }
        };
        let keepalive = async {
            let (Some(ping), Some(last_read)) = (ping.as_mut(), last_read) else {
                return std::future::pending::<()>().await;
            };
            let interval = Duration::from_secs(ping_interval);
            loop {
                let elapsed = last_read.lock().unwrap().elapsed();
                if elapsed < interval {
                    time::sleep(interval - elapsed).await;
                    continue;
                }
                if !matches!(
                    time::timeout(Duration::from_secs(15), ping.ping(h2::Ping::opaque())).await,
                    Ok(Ok(_))
                ) {
                    return;
                }
            }
        };
        tokio::select! {
            _ = connection => {},
            _ = idle => {},
            _ = keepalive => {},
        }
        if let Some(pool) = owner.upgrade() {
            pool.state
                .lock()
                .unwrap()
                .carriers
                .retain(|(_, carrier)| !Arc::ptr_eq(&carrier.activity, &observed));
        }
    });
    Ok(Arc::new(Carrier {
        sender,
        driver,
        server: peer,
        activity,
    }))
}

/// Read-idle pings run only when configured. Tracking the underlay also counts
/// SETTINGS, WINDOW_UPDATE and ping acknowledgments as received activity.
struct ReadClock {
    stream: BoxStream,
    last_read: Arc<Mutex<Instant>>,
}

impl AsyncRead for ReadClock {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.stream).poll_read(cx, buf))?;
        if buf.filled().len() > before {
            *self.last_read.lock().unwrap() = Instant::now();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ReadClock {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

fn request(options: &GrpcSettings) -> io::Result<http::Request<()>> {
    http::Request::post(options.uri.clone())
        .header(http::header::CONTENT_TYPE, "application/grpc")
        .header(http::header::USER_AGENT, options.user_agent.clone())
        .header(http::header::TE, "trailers")
        .body(())
        .map_err(io::Error::other)
}

pub(super) async fn over_stream(
    options: &GrpcSettings,
    address: &Target,
    settings: Option<&TlsSettings>,
    stream: BoxStream,
    tls: &ClientTls,
) -> Result<BoxStream, DialError> {
    let peer = SocketAddr::from(([0, 0, 0, 0], address.port));
    let request = request(options).map_err(dial_error)?;
    let carrier = carrier(
        stream,
        &address.host,
        peer,
        settings,
        tls,
        options.ping_interval,
        Weak::new(),
    )
    .await?;
    let stream = Lease::new(&carrier)
        .open(request)
        .await
        .map_err(|err| dial_error(h2_error(err)))?;
    Ok(Box::new(stream))
}

pub(super) async fn dial(
    options: &GrpcSettings,
    address: &Target,
    settings: Option<&TlsSettings>,
    hops: &[&Proxy],
    timeout: Duration,
    tls: &ClientTls,
) -> Result<(BoxStream, SocketAddr, DialSetup), DialError> {
    let pool = &options.pool;
    let route = DialRoute::current(hops, tls);
    let generation = pool.state.lock().unwrap().generation;
    let connect = || async {
        let (stream, peer): (BoxStream, _) = if let Some(hop) = hops.first() {
            (
                connect_via_hops(hops, address, timeout, tls).await?,
                super::peer_of(hop),
            )
        } else {
            let tcp = connect_tcp(&address.host, address.port).await?;
            let peer = tcp.peer_addr().map_err(dial_error)?;
            (Box::new(tcp), peer)
        };
        carrier(
            stream,
            &address.host,
            peer,
            settings,
            tls,
            options.ping_interval,
            Arc::downgrade(pool),
        )
        .await
    };
    // Only retry before handing out a stream. Protocol bytes have not been
    // submitted on a carrier that lost its readiness during selection.
    for attempt in 0..2 {
        let (lease, setup) = acquire(options, &route, generation, &connect).await?;
        let server = lease.0.server;
        let driver_id = lease.0.driver.id();
        match lease.open(request(options).map_err(dial_error)?).await {
            Ok(stream) => return Ok((Box::new(stream), server, setup)),
            Err(error) if setup == DialSetup::Fresh || attempt == 1 => {
                return Err(dial_error(h2_error(error)))
            }
            Err(_) => pool
                .state
                .lock()
                .unwrap()
                .carriers
                .retain(|(_, entry)| entry.driver.id() != driver_id),
        }
    }
    unreachable!("gRPC open attempts");
}

async fn acquire<F, Fut>(
    options: &GrpcSettings,
    route: &DialRoute,
    generation: u64,
    connect: F,
) -> Result<(Lease, DialSetup), DialError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Arc<Carrier>, DialError>>,
{
    let pool = &options.pool;
    let check = |state: &PoolState| {
        if state.generation != generation {
            return Err(dial_error(io::Error::new(
                io::ErrorKind::Interrupted,
                "network changed during gRPC dial",
            )));
        }
        Ok(())
    };
    {
        let mut state = pool.state.lock().unwrap();
        check(&state)?;
        if let Some(lease) = state.reuse(route, options) {
            return Ok((lease, DialSetup::Reused));
        }
    }
    let _opening = pool.opening.lock().await;
    {
        let mut state = pool.state.lock().unwrap();
        check(&state)?;
        if let Some(lease) = state.reuse(route, options) {
            return Ok((lease, DialSetup::Reused));
        }
    }
    let carrier = connect().await?;
    let mut state = pool.state.lock().unwrap();
    check(&state)?;
    let lease = Lease::new(&carrier);
    state.carriers.push((route.clone(), carrier));
    Ok((lease, DialSetup::Fresh))
}

struct GrpcStream {
    _carrier: Lease,
    response: Option<client::ResponseFuture>,
    send: SendStream<Bytes>,
    recv: Option<RecvStream>,
    chunk: Bytes,
    header: [u8; 11],
    header_len: usize,
    remaining: usize,
    pending: Bytes,
    read_eof: bool,
    write_eof: bool,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn status(headers: &http::HeaderMap) -> io::Result<()> {
    if let Some(status) = headers.get("grpc-status").filter(|status| *status != "0") {
        return Err(io::Error::other(format!("gRPC status {status:?}")));
    }
    Ok(())
}

impl GrpcStream {
    fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        if let Some(response) = &mut self.response {
            let response = ready!(Pin::new(response).poll(cx)).map_err(h2_error)?;
            self.response = None;
            if response.status() != http::StatusCode::OK {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("gRPC HTTP response {}", response.status()),
                )));
            }
            status(response.headers())?;
            if !response
                .headers()
                .get(http::header::CONTENT_TYPE)
                .is_some_and(|value| value.as_bytes().starts_with(b"application/grpc"))
            {
                return Poll::Ready(Err(invalid("invalid gRPC content type")));
            }
            self.recv = Some(response.into_body());
        }
        let recv = self
            .recv
            .as_mut()
            .ok_or_else(|| invalid("gRPC response has no body"))?;
        if let Some(chunk) = ready!(recv.poll_data(cx)) {
            self.chunk = chunk.map_err(h2_error)?;
            return Poll::Ready(Ok(true));
        }
        if let Some(trailers) = ready!(recv.poll_trailers(cx)).map_err(h2_error)? {
            status(&trailers)?;
        }
        self.read_eof = true;
        if self.remaining != 0 || self.header_len != 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated gRPC message",
            )));
        }
        Poll::Ready(Ok(false))
    }

    fn consume(&mut self, bytes: usize) -> io::Result<()> {
        self.chunk.advance(bytes);
        self.recv
            .as_mut()
            .unwrap()
            .flow_control()
            .release_capacity(bytes)
            .map_err(h2_error)
    }

    fn take_header(&mut self) -> io::Result<()> {
        let mut consumed = 0;
        for &byte in &self.chunk {
            self.header[self.header_len] = byte;
            self.header_len += 1;
            consumed += 1;
            if self.header_len == 6 && (self.header[0] != 0 || byte != 0x0a) {
                return Err(invalid("unsupported gRPC message encoding"));
            }
            if self.header_len <= 6 {
                continue;
            }
            if byte & 0x80 != 0 {
                if self.header_len == self.header.len() {
                    return Err(invalid("invalid protobuf bytes length"));
                }
                continue;
            }
            let length = self.header[6..self.header_len]
                .iter()
                .enumerate()
                .fold(0u64, |value, (index, byte)| {
                    value | (u64::from(byte & 0x7f) << (index * 7))
                });
            let message = u32::from_be_bytes(self.header[1..5].try_into().unwrap());
            if length > MAX_MESSAGE as u64
                || u64::from(message) != length + (self.header_len - 5) as u64
            {
                return Err(invalid("invalid gRPC message length"));
            }
            self.remaining = length as usize;
            self.header_len = 0;
            break;
        }
        self.consume(consumed)
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            self.send.reserve_capacity(self.pending.len());
            let capacity = match ready!(self.send.poll_capacity(cx)) {
                Some(Ok(0)) => return Poll::Pending,
                Some(Ok(capacity)) => capacity.min(self.pending.len()),
                Some(Err(error)) => return Poll::Ready(Err(h2_error(error))),
                None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            };
            self.send
                .send_data(self.pending.split_to(capacity), false)
                .map_err(h2_error)?;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 || self.read_eof {
            return Poll::Ready(Ok(()));
        }
        for _ in 0..64 {
            if self.chunk.is_empty() {
                if !ready!(self.poll_chunk(cx))? {
                    return Poll::Ready(Ok(()));
                }
                if self.chunk.is_empty() {
                    continue;
                }
            }
            if self.remaining == 0 {
                self.take_header()?;
            } else {
                let take = self.remaining.min(self.chunk.len()).min(buf.remaining());
                buf.put_slice(&self.chunk[..take]);
                self.consume(take)?;
                self.remaining -= take;
                return Poll::Ready(Ok(()));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_eof {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.drain(cx))?;
        let len = buf.len().min(MAX_WRITE);
        let mut encoded = [0u8; 3];
        let mut tail = len;
        let mut digits = 0;
        while tail >= 128 {
            encoded[digits] = (tail as u8 & 0x7f) | 0x80;
            tail >>= 7;
            digits += 1;
        }
        encoded[digits] = tail as u8;
        digits += 1;
        let mut message = BytesMut::with_capacity(6 + digits + len);
        message.put_u8(0);
        message.put_u32((1 + digits + len) as u32);
        message.put_u8(0x0a);
        message.extend_from_slice(&encoded[..digits]);
        message.extend_from_slice(&buf[..len]);
        self.pending = message.freeze();
        if let Poll::Ready(Err(error)) = self.drain(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.drain(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        if !self.write_eof {
            self.send.send_data(Bytes::new(), true).map_err(h2_error)?;
            self.write_eof = true;
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test(start_paused = true)]
    async fn fragmented_messages_obey_flow_control_and_idle_carriers_are_released() {
        let options = GrpcSettings {
            uri: "https://example.test/GunService/Tun".parse().unwrap(),
            user_agent: http::HeaderValue::from_static("grpc-test"),
            ping_interval: 0,
            max_connections: 0,
            min_streams: 0,
            max_streams: 0,
            pool: Arc::new(Pool::default()),
        };
        let tls = ClientTls::new(&[]);
        let route = DialRoute::current(&[], &tls);
        let connect = || async {
            let (client, server) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut connection = h2::server::Builder::new()
                    .initial_window_size(8)
                    .handshake::<_, Bytes>(server)
                    .await
                    .unwrap();
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    assert_eq!(request.uri().path(), "/GunService/Tun");
                    assert_eq!(request.headers()[http::header::USER_AGENT], "grpc-test");
                    tokio::spawn(async move {
                        let mut inbound = request.into_body();
                        let mut bytes = Vec::new();
                        while let Some(chunk) = inbound.data().await {
                            let chunk = chunk.unwrap();
                            bytes.extend_from_slice(&chunk);
                            inbound
                                .flow_control()
                                .release_capacity(chunk.len())
                                .unwrap();
                        }
                        assert_eq!(bytes, b"\0\0\0\0\x0e\x0a\x0cfirst-flight");
                        let response = http::Response::builder()
                            .header(http::header::CONTENT_TYPE, "application/grpc")
                            .body(())
                            .unwrap();
                        let mut outbound = respond.send_response(response, false).unwrap();
                        outbound
                            .send_data(Bytes::from_static(b"\0\0\0"), false)
                            .unwrap();
                        outbound
                            .send_data(Bytes::from_static(b"\0\x07\x0a\x05reply"), true)
                            .unwrap();
                    });
                }
            });
            carrier(
                Box::new(client),
                "example.test",
                "127.0.0.1:443".parse().unwrap(),
                None,
                &tls,
                0,
                Arc::downgrade(&options.pool),
            )
            .await
        };

        time::timeout(Duration::from_secs(2), async {
            for expected in [DialSetup::Fresh, DialSetup::Reused] {
                let generation = options.pool.state.lock().unwrap().generation;
                let (lease, setup) = acquire(&options, &route, generation, &connect)
                    .await
                    .unwrap();
                assert_eq!(setup, expected);
                let mut stream = lease.open(request(&options).unwrap()).await.unwrap();
                stream.write_all(b"first-flight").await.unwrap();
                stream.shutdown().await.unwrap();
                let mut response = Vec::new();
                stream.read_to_end(&mut response).await.unwrap();
                assert_eq!(&response, b"reply");
            }
        })
        .await
        .expect("gRPC flow control stalled");

        time::advance(IDLE + Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert!(options.pool.state.lock().unwrap().carriers.is_empty());
        let generation = options.pool.state.lock().unwrap().generation;
        let (_, setup) = acquire(&options, &route, generation, &connect)
            .await
            .unwrap();
        assert_eq!(setup, DialSetup::Fresh);
        options.pool.invalidate();
        assert!(options.pool.state.lock().unwrap().carriers.is_empty());
        assert!(acquire(&options, &route, generation, &connect)
            .await
            .is_err());
    }
}
