//! Flow-controlled HTTP/2 request and response bodies for byte streams.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use h2::{RecvStream, SendStream, client::ResponseFuture};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Read and write halves may be polled by different tasks. Drive the
/// connection independently and tie it to the lifetime of its owner.
pub(super) struct Driver(tokio::task::JoinHandle<Result<(), h2::Error>>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) async fn open<S>(stream: S) -> io::Result<(h2::client::SendRequest<Bytes>, Driver)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, connection) = h2::client::handshake(stream)
        .await
        .map_err(io::Error::other)?;
    Ok((sender, Driver(tokio::spawn(connection))))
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
