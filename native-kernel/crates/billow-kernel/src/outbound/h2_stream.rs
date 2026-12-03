//! An HTTP/2 request and response body presented as a bidirectional stream.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use h2::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

struct Driver(tokio::task::JoinHandle<Result<(), h2::Error>>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A duplex HTTP/2 body. The connection is polled by an owned task because
/// split readers and writers may otherwise overwrite each other's I/O wakers.
pub struct H2Tunnel {
    protocol: &'static str,
    send: SendStream<Bytes>,
    recv: RecvStream,
    _driver: Driver,
    read_buf: Bytes,
    read_eof: bool,
    write_eof: bool,
}

impl H2Tunnel {
    pub(super) async fn connect<S>(
        stream: S,
        request: http::Request<()>,
        protocol: &'static str,
    ) -> io::Result<(Self, http::StatusCode)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sender, connection) = h2::client::handshake(stream)
            .await
            .map_err(io::Error::other)?;
        let (response, send) = sender
            .send_request(request, false)
            .map_err(io::Error::other)?;
        let driver = Driver(tokio::spawn(connection));
        let response = response.await.map_err(io::Error::other)?;
        let status = response.status();
        Ok((
            Self {
                protocol,
                send,
                recv: response.into_body(),
                _driver: driver,
                read_buf: Bytes::new(),
                read_eof: false,
                write_eof: false,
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
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.read_buf.is_empty() {
                let take = self.read_buf.len().min(buf.remaining());
                let chunk = self.read_buf.split_to(take);
                buf.put_slice(&chunk);
                if self.read_buf.is_empty() {
                    self.read_buf = Bytes::new();
                }
                // Return the consumed flow-control window to the peer.
                let _ = self.recv.flow_control().release_capacity(take);
                return Poll::Ready(Ok(()));
            }
            if self.read_eof {
                return Poll::Ready(Ok(()));
            }
            match self.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    if data.is_empty() {
                        let _ = self.recv.flow_control().release_capacity(0);
                        continue;
                    }
                    self.read_buf = data;
                }
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("{} stream: {error}", self.protocol),
                    )))
                }
                Poll::Ready(None) => {
                    self.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for H2Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_eof {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("{} stream is already half-closed", self.protocol),
            )));
        }
        // h2 assigns capacity only after it is requested (see
        // `SendStream::reserve_capacity`), so request the whole buffer first.
        self.send.reserve_capacity(buf.len());
        match self.send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(0))) => Poll::Pending,
            Poll::Ready(Some(Ok(capacity))) => {
                let take = capacity.min(buf.len());
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..take]), false)
                    .map_err(|error| {
                        io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            format!("{} stream: {error}", self.protocol),
                        )
                    })?;
                Poll::Ready(Ok(take))
            }
            Poll::Ready(Some(Err(error))) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("{} stream: {error}", self.protocol),
            ))),
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("{} stream closed by the peer", self.protocol),
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The connection driver sends queued DATA independently.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_eof {
            self.write_eof = true;
            self.send.send_data(Bytes::new(), true).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    format!("{} stream: {error}", self.protocol),
                )
            })?;
        }
        Poll::Ready(Ok(()))
    }
}
