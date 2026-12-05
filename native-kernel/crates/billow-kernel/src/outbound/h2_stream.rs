//! Flow-controlled HTTP/2 request and response bodies for byte streams.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use h2::{Ping, PingPong, RecvStream, SendStream, client::ResponseFuture};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{self, Instant};

use super::{BoxStream, jls::JlsCredentials, reality, shadow_tls, tls, tls_io};
use crate::proxies::{RealitySettings, TlsSecurity, TlsSettings};

#[derive(Clone, Copy)]
pub(super) enum ClientSecurity<'a> {
    Plain,
    Tls(&'a TlsSettings),
    Reality(&'a TlsSettings, &'a RealitySettings),
    Camouflage(&'a TlsSettings, &'a TlsSecurity),
}

impl<'a> ClientSecurity<'a> {
    pub(super) fn new(tls: Option<&'a TlsSettings>, reality: Option<&'a RealitySettings>) -> Self {
        match (tls, reality) {
            (Some(tls), Some(reality)) => Self::Reality(tls, reality),
            (Some(tls), None) => Self::Tls(tls),
            (None, _) => Self::Plain,
        }
    }

    pub(super) fn with_camouflage(self, security: &'a TlsSecurity) -> Self {
        match (self, security) {
            (Self::Tls(tls), TlsSecurity::ShadowTls { .. } | TlsSecurity::Jls { .. } | TlsSecurity::Restls(_)) => {
                Self::Camouflage(tls, security)
            }
            _ => self,
        }
    }

    pub(super) async fn connect(
        self,
        stream: BoxStream,
        server: &str,
        tls: &tls::ClientTls,
        require_alpn: bool,
    ) -> io::Result<BoxStream> {
        self.wrap(stream, server, tls, Some("h2"), require_alpn).await
    }

    pub(super) async fn wrap(
        self,
        stream: BoxStream,
        server: &str,
        tls: &tls::ClientTls,
        alpn: Option<&str>,
        require_alpn: bool,
    ) -> io::Result<BoxStream> {
        let (stream, _) = self.negotiate(stream, server, tls, alpn, require_alpn).await?;
        Ok(stream)
    }

    /// Return the stream and whether to use HTTP/2. Plain and ShadowTLS
    /// carriers use HTTP/2 prior knowledge, as in the pinned Mekya client.
    pub(super) async fn negotiate(
        self,
        stream: BoxStream,
        server: &str,
        tls: &tls::ClientTls,
        alpn: Option<&str>,
        require_alpn: bool,
    ) -> io::Result<(BoxStream, bool)> {
        let configure_alpn = |settings: &'a TlsSettings| match alpn {
            None => std::borrow::Cow::Borrowed(settings),
            Some(alpn) => {
                let mut settings = settings.clone();
                settings.alpn = vec![alpn.to_owned()];
                std::borrow::Cow::Owned(settings)
            }
        };
        let check_alpn = |negotiated: Option<&[u8]>| match alpn {
            None => Ok(()),
            Some(expected) if negotiated == Some(expected.as_bytes()) => Ok(()),
            Some(_) if negotiated.is_none() && !require_alpn => Ok(()),
            Some(expected) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("TLS peer did not negotiate {expected}"),
            )),
        };
        // Allocate the selected handshake on demand so its state does not
        // inflate every caller's future, including nested proxy chains.
        match self {
            Self::Plain => Ok((stream, true)),
            Self::Tls(settings) => {
                let stream = Box::pin(tls::wrap_stream(stream, server, &configure_alpn(settings), tls)).await?;
                let negotiated = stream.get_ref().1.alpn_protocol();
                check_alpn(negotiated)?;
                let h2 = negotiated == Some(b"h2");
                Ok((Box::new(stream), h2))
            }
            Self::Reality(settings, authentication) => {
                // Mihomo serves HTTP/2 inside authenticated REALITY without
                // requiring the cover server to have negotiated h2.
                let stream = Box::pin(reality::connect(stream, server, settings, authentication)).await?;
                let h2 = stream.alpn_protocol() == Some(b"h2");
                Ok((Box::new(stream), h2))
            }
            Self::Camouflage(settings, TlsSecurity::ShadowTls { password, version }) => {
                let stream = Box::pin(shadow_tls::wrap(
                    stream, server, &configure_alpn(settings), tls, password.expose(), *version,
                )).await?;
                Ok((stream, true))
            }
            Self::Camouflage(settings, TlsSecurity::Restls(security)) => {
                let stream = Box::pin(super::restls::connect(
                    stream, server, &configure_alpn(settings), tls,
                    security,
                )).await?;
                Ok((stream, true))
            }
            Self::Camouflage(settings, TlsSecurity::Jls { username, password }) => {
                let credentials = JlsCredentials {
                    username: username.expose().to_owned(),
                    password: password.expose().to_owned(),
                };
                let stream = Box::pin(tls_io::connect_jls(
                    stream, server, &configure_alpn(settings), tls, &credentials,
                )).await?;
                let negotiated = stream.alpn_protocol();
                check_alpn(negotiated)?;
                let h2 = negotiated == Some(b"h2");
                Ok((Box::new(stream), h2))
            }
            Self::Camouflage(_, TlsSecurity::None) => unreachable!("camouflage requires a security mode"),
        }
    }
}

/// Read and write halves may be polled by different tasks. Drive the
/// connection independently and tie it to the lifetime of its owner.
pub(super) struct Driver(tokio::task::JoinHandle<Result<(), h2::Error>>);

impl Driver {
    pub(super) fn is_finished(&self) -> bool {
        self.0.is_finished()
    }

    pub(super) fn abort(&self) {
        self.0.abort();
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) async fn open<S>(stream: S) -> io::Result<(h2::client::SendRequest<Bytes>, Driver)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    open_with_builder(stream, &h2::client::Builder::new()).await
}

async fn open_with_builder<S>(
    stream: S,
    builder: &h2::client::Builder,
) -> io::Result<(h2::client::SendRequest<Bytes>, Driver)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, connection) = builder.handshake(stream).await.map_err(io::Error::other)?;
    Ok((sender, Driver(tokio::spawn(connection))))
}

pub(super) async fn open_with_keep_alive<S>(
    stream: S,
    builder: &h2::client::Builder,
    interval: Option<Duration>,
) -> io::Result<(h2::client::SendRequest<Bytes>, Driver)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(interval) = interval else {
        return open_with_builder(stream, builder).await;
    };
    let last_read = Arc::new(Mutex::new(Instant::now()));
    let (sender, mut connection) = builder.handshake(ReadClock {
        stream,
        last_read: Arc::clone(&last_read),
    })
    .await
    .map_err(io::Error::other)?;
    let mut ping = connection.ping_pong();
    let driver = tokio::spawn(async move {
        tokio::select! {
            result = connection => result,
            _ = keep_alive(ping.as_mut(), Some(last_read), interval) => Ok(()),
        }
    });
    Ok((sender, Driver(driver)))
}

pub(super) async fn keep_alive(
    ping: Option<&mut PingPong>,
    last_read: Option<Arc<Mutex<Instant>>>,
    interval: Duration,
) {
    let (Some(ping), Some(last_read)) = (ping, last_read) else {
        return std::future::pending().await;
    };
    loop {
        let elapsed = last_read.lock().unwrap().elapsed();
        if elapsed < interval {
            time::sleep(interval - elapsed).await;
            continue;
        }
        if !matches!(
            time::timeout(Duration::from_secs(15), ping.ping(Ping::opaque())).await,
            Ok(Ok(_))
        ) {
            return;
        }
    }
}

/// Read-idle pings run only when configured. Tracking the underlay also counts
/// SETTINGS, WINDOW_UPDATE and ping acknowledgments as received activity.
pub(super) struct ReadClock<S> {
    pub(super) stream: S,
    pub(super) last_read: Arc<Mutex<Instant>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for ReadClock<S> {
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

impl<S: AsyncWrite + Unpin> AsyncWrite for ReadClock<S> {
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

pub(super) async fn request(
    sender: &h2::client::SendRequest<Bytes>,
    request: http::Request<()>,
    end: bool,
) -> io::Result<(ResponseFuture, SendStream<Bytes>)> {
    sender
        .clone()
        .ready()
        .await
        .map_err(io::Error::other)?
        .send_request(request, end)
        .map_err(io::Error::other)
}

pub struct H2Tunnel {
    read: BodyReader,
    write: BodyWriter,
    _driver: Driver,
}

impl H2Tunnel {
    pub(super) async fn connect<S>(
        stream: S,
        head: http::Request<()>,
        protocol: &'static str,
    ) -> io::Result<(Self, http::StatusCode)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (sender, driver) = open(stream).await?;
        let (response, send) = request(&sender, head, false).await?;
        let response = response.await.map_err(io::Error::other)?;
        let status = response.status();
        Ok((
            Self {
                read: BodyReader::new(response.into_body(), protocol),
                write: BodyWriter::new(send, protocol),
                _driver: driver,
            },
            status,
        ))
    }
}

impl AsyncRead for H2Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl AsyncWrite for H2Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

enum Receive {
    Headers(ResponseFuture),
    Body(RecvStream),
    Eof,
}

pub(super) struct BodyReader {
    protocol: &'static str,
    receive: Receive,
    pending: Bytes,
}

impl BodyReader {
    pub(super) fn new(body: RecvStream, protocol: &'static str) -> Self {
        Self {
            protocol,
            receive: Receive::Body(body),
            pending: Bytes::new(),
        }
    }

    pub(super) fn after_headers(response: ResponseFuture, protocol: &'static str) -> Self {
        Self {
            protocol,
            receive: Receive::Headers(response),
            pending: Bytes::new(),
        }
    }
}

impl AsyncRead for BodyReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.as_mut().get_mut();
        loop {
            match &mut this.receive {
                Receive::Headers(response) => {
                    let response = ready!(Pin::new(response).poll(cx));
                    this.receive = Receive::Eof;
                    let response = response.map_err(io::Error::other)?;
                    if !response.status().is_success() {
                        return Poll::Ready(Err(io::Error::other(format!(
                            "{} response status {}",
                            this.protocol,
                            response.status()
                        ))));
                    }
                    this.receive = Receive::Body(response.into_body());
                }
                Receive::Body(body) => {
                    if !this.pending.is_empty() {
                        let take = this.pending.len().min(buf.remaining());
                        body.flow_control()
                            .release_capacity(take)
                            .map_err(io::Error::other)?;
                        buf.put_slice(&this.pending.split_to(take));
                        if this.pending.is_empty() {
                            this.pending = Bytes::new();
                        }
                        return Poll::Ready(Ok(()));
                    }
                    match ready!(body.poll_data(cx)) {
                        Some(Ok(data)) => this.pending = data,
                        Some(Err(error)) => {
                            return Poll::Ready(Err(stream_error(this.protocol, error)));
                        }
                        None => this.receive = Receive::Eof,
                    }
                }
                Receive::Eof => return Poll::Ready(Ok(())),
            }
        }
    }
}

fn stream_error(protocol: &str, error: h2::Error) -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        format!("{protocol} stream: {error}"),
    )
}

pub(super) struct BodyWriter {
    protocol: &'static str,
    send: SendStream<Bytes>,
    end: bool,
}

impl BodyWriter {
    pub(super) fn new(send: SendStream<Bytes>, protocol: &'static str) -> Self {
        Self {
            protocol,
            send,
            end: false,
        }
    }

    /// Queue at most the granted HTTP/2 flow-control window.
    fn poll_grant(&mut self, cx: &mut Context<'_>, len: usize) -> Poll<io::Result<usize>> {
        self.send.reserve_capacity(len);
        loop {
            match ready!(self.send.poll_capacity(cx)) {
                Some(Ok(0)) => continue,
                Some(Ok(capacity)) => return Poll::Ready(Ok(capacity.min(len))),
                Some(Err(error)) => return Poll::Ready(Err(stream_error(self.protocol, error))),
                None => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        format!("{} stream closed by the peer", self.protocol),
                    )));
                }
            }
        }
    }

    /// Forward an already-owned body without copying it into a second buffer.
    pub(super) async fn send_body(&mut self, mut bytes: Bytes) -> io::Result<()> {
        while !bytes.is_empty() {
            let take = std::future::poll_fn(|cx| self.poll_grant(cx, bytes.len())).await?;
            let data = bytes.split_to(take);
            let end = bytes.is_empty();
            self.send
                .send_data(data, end)
                .map_err(|error| stream_error(self.protocol, error))?;
            self.end = end;
        }
        Ok(())
    }
}

impl AsyncWrite for BodyWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.end {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 request body closed",
            )));
        }
        let take = ready!(self.poll_grant(cx, buf.len()))?;
        self.send
            .send_data(Bytes::copy_from_slice(&buf[..take]), false)
            .map_err(|error| stream_error(self.protocol, error))?;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The connection driver sends queued DATA independently.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.end {
            self.end = true;
            self.send
                .send_data(Bytes::new(), true)
                .map_err(|error| stream_error(self.protocol, error))?;
        }
        Poll::Ready(Ok(()))
    }
}
