//! WebSocket carriers for the Shadowsocks SIP003 plugins.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{smux, tls, ws, BoxStream};
use crate::proxies::{SsWebSocket, SsWebSocketMux};

const MAX_WRITE: usize = 16 * 1024;

pub(super) async fn connect(
    mut stream: BoxStream,
    server: &str,
    plugin: &Arc<SsWebSocket>,
    client: &tls::ClientTls,
) -> io::Result<BoxStream> {
    if let Some(settings) = &plugin.tls {
        stream = Box::new(Box::pin(tls::wrap_stream(stream, server, settings, client)).await?);
    }
    let stream: BoxStream = if plugin.ws.max_early_data == 0 {
        ws::connect_plugin(stream, &plugin.host, &plugin.ws, &[]).await?
    } else {
        Box::new(EarlyData {
            initial: Some((stream, Arc::clone(plugin))),
            opening: None,
            stream: None,
            read_waiter: None,
            write_waiter: None,
        })
    };
    match plugin.mux {
        SsWebSocketMux::Disabled => Ok(stream),
        SsWebSocketMux::Gost => Ok(Box::new(smux::open(stream).await?)),
        SsWebSocketMux::V2ray => Ok(Box::new(V2rayMux::new(stream))),
    }
}

type Open = Pin<Box<dyn Future<Output = io::Result<BoxStream>> + Send>>;

/// A path with `ed` puts the first write in the WebSocket upgrade request.
struct EarlyData {
    initial: Option<(BoxStream, Arc<SsWebSocket>)>,
    opening: Option<Open>,
    stream: Option<BoxStream>,
    read_waiter: Option<Waker>,
    write_waiter: Option<Waker>,
}

impl EarlyData {
    fn poll_open(
        &mut self,
        cx: &mut Context<'_>,
        reading: bool,
    ) -> Poll<io::Result<&mut BoxStream>> {
        if self.stream.is_none() {
            if self.opening.is_none() && self.initial.is_none() {
                return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
            }
            if reading {
                self.read_waiter = Some(cx.waker().clone());
            } else {
                self.write_waiter = Some(cx.waker().clone());
            }
            let Some(opening) = self.opening.as_mut() else {
                return Poll::Pending;
            };
            let result = ready!(opening.as_mut().poll(cx));
            self.opening = None;
            if let Some(waiter) = self.read_waiter.take().filter(|w| !w.will_wake(cx.waker())) {
                waiter.wake();
            }
            if let Some(waiter) = self
                .write_waiter
                .take()
                .filter(|w| !w.will_wake(cx.waker()))
            {
                waiter.wake();
            }
            self.stream = Some(result?);
        }
        Poll::Ready(Ok(self.stream.as_mut().expect("opened WebSocket")))
    }
}

impl AsyncRead for EarlyData {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        Pin::new(ready!(self.poll_open(cx, true))?).poll_read(cx, buf)
    }
}

impl AsyncWrite for EarlyData {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some((stream, plugin)) = self.initial.take() {
            let count = data.len().min(MAX_WRITE);
            let prefix = data[..count].to_vec();
            self.opening = Some(Box::pin(async move {
                ws::connect_plugin(stream, &plugin.host, &plugin.ws, &prefix).await
            }));
            if let Poll::Ready(Err(error)) = self.poll_open(cx, false) {
                return Poll::Ready(Err(error));
            }
            return Poll::Ready(Ok(count));
        }
        Pin::new(ready!(self.poll_open(cx, false))?).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.initial.is_some() {
            return Poll::Ready(Ok(()));
        }
        Pin::new(ready!(self.poll_open(cx, false))?).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some((stream, _)) = &mut self.initial {
            return Pin::new(stream).poll_shutdown(cx);
        }
        Pin::new(ready!(self.poll_open(cx, false))?).poll_shutdown(cx)
    }
}

const SESSION_NEW: u8 = 1;
const SESSION_KEEP: u8 = 2;
const SESSION_END: u8 = 3;
const SESSION_HEARTBEAT: u8 = 4;
const OPTION_DATA: u8 = 1;
const OPTION_ERROR: u8 = 2;
const MAX_METADATA: usize = 512;

/// One TCP session (ID zero) inside v2ray-plugin's Mux.Cool stream.
struct V2rayMux {
    inner: BoxStream,
    outgoing: Vec<u8>,
    sent: usize,
    header: [u8; 2 + MAX_METADATA + 2],
    filled: usize,
    remaining: usize,
    peer_end: bool,
    started: bool,
    shutdown: bool,
}

impl V2rayMux {
    fn new(inner: BoxStream) -> Self {
        Self {
            inner,
            outgoing: Vec::new(),
            sent: 0,
            header: [0; 2 + MAX_METADATA + 2],
            filled: 0,
            remaining: 0,
            peer_end: false,
            started: false,
            shutdown: false,
        }
    }

    fn poll_header(&mut self, cx: &mut Context<'_>, len: usize) -> Poll<io::Result<bool>> {
        while self.filled < len {
            let mut part = ReadBuf::new(&mut self.header[self.filled..len]);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut part))?;
            if part.filled().is_empty() {
                return Poll::Ready(if self.filled == 0 {
                    Ok(false)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            self.filled += part.filled().len();
        }
        Poll::Ready(Ok(true))
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.outgoing.len() {
            let size =
                ready!(Pin::new(&mut self.inner).poll_write(cx, &self.outgoing[self.sent..]))?;
            if size == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += size;
        }
        self.sent = 0;
        self.outgoing.clear();
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for V2rayMux {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        for _ in 0..32 {
            if this.remaining != 0 {
                let want = buf.remaining().min(this.remaining);
                let mut part = ReadBuf::new(buf.initialize_unfilled_to(want));
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut part))?;
                let size = part.filled().len();
                if size == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                buf.advance(size);
                this.remaining -= size;
                return Poll::Ready(Ok(()));
            }
            if this.peer_end || !ready!(this.poll_header(cx, 2))? {
                return Poll::Ready(Ok(()));
            }
            let metadata = usize::from(u16::from_be_bytes([this.header[0], this.header[1]]));
            if !(4..=MAX_METADATA).contains(&metadata) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid v2ray mux metadata length",
                )));
            }
            let end = 2 + metadata;
            ready!(this.poll_header(cx, end))?;
            let command = this.header[4];
            let option = this.header[5];
            if command != SESSION_HEARTBEAT {
                if this.header[2..4] != [0, 0] || !matches!(command, SESSION_KEEP | SESSION_END) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected v2ray mux session",
                    )));
                }
                if option & OPTION_ERROR != 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "v2ray mux peer closed the session with an error",
                    )));
                }
                if option & OPTION_DATA != 0 {
                    ready!(this.poll_header(cx, end + 2))?;
                    this.remaining =
                        usize::from(u16::from_be_bytes([this.header[end], this.header[end + 1]]));
                }
                this.peer_end = command == SESSION_END;
            }
            this.filled = 0;
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl AsyncWrite for V2rayMux {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.shutdown || this.peer_end {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(this.drain(cx))?;
        if !this.started {
            // New session, TCP, port 0, IPv4 127.0.0.1. The plugin server
            // unwraps the stream for its local Shadowsocks service.
            this.outgoing.extend_from_slice(&[
                0,
                12,
                0,
                0,
                SESSION_NEW,
                0,
                1,
                0,
                0,
                1,
                127,
                0,
                0,
                1,
            ]);
            this.started = true;
        }
        let limit = data.len().min(MAX_WRITE);
        this.outgoing
            .extend_from_slice(&[0, 4, 0, 0, SESSION_KEEP, OPTION_DATA]);
        this.outgoing
            .extend_from_slice(&(limit as u16).to_be_bytes());
        this.outgoing.extend_from_slice(&data[..limit]);
        if let Poll::Ready(Err(error)) = this.drain(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(limit))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        if this.started && !this.shutdown && !this.peer_end {
            this.outgoing
                .extend_from_slice(&[0, 4, 0, 0, SESSION_END, 0]);
        }
        this.shutdown = true;
        ready!(this.drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
