//! HTTP/3 requests for XHTTP. DATA payloads are read under QUIC flow control,
//! without allocating a buffer of the frame's advertised length.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use http::Request;
use quinn::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf, Take};
use tokio::task::JoinHandle;

use super::super::{DialError, h3, handshake, quic, tls};
use super::PROTOCOL;
use crate::proxies::{Proxy, TlsSettings, xhttp::RequestSettings};

const H3_NO_ERROR: u32 = 0x100;
const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
const MAX_FIELD_SECTION_SIZE: usize = 64 * 1024;

pub(in crate::outbound) struct Carrier {
    session: h3::Session,
    control: Option<Control>,
}

struct Control {
    first_rejected: Arc<AtomicU64>,
    task: JoinHandle<()>,
}

impl Drop for Control {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Carrier {
    pub(super) async fn connect(
        server: &str,
        port: u16,
        secure: &TlsSettings,
        settings: &RequestSettings,
        tls: &tls::ClientTls,
        hops: &[&Proxy],
        timeout: Duration,
    ) -> Result<(Self, SocketAddr), DialError> {
        let mut options = quic::QuicOptions::new(vec!["h3".into()]);
        options.max_concurrent_uni_streams = Some(8);
        options.max_concurrent_bidi_streams = Some(0);
        options.keep_alive = settings.keep_alive();
        options.max_idle_timeout = Some(Duration::from_secs(300));
        let (connection, endpoint) =
            quic::connect_via(server, server, port, secure, tls, &options, timeout, hops).await?;
        let peer = connection.remote_address();
        let fields = [(
            SETTINGS_MAX_FIELD_SECTION_SIZE,
            MAX_FIELD_SECTION_SIZE as u64,
        )];
        let mut session = tokio::time::timeout(
            timeout,
            h3::Session::open_with_settings(connection, endpoint, &fields),
        )
        .await
        .map_err(|_| DialError::Timeout(timeout))?
        .map_err(|error| handshake(PROTOCOL, error))?;
        let control = settings.pool.as_ref().map(|_| {
            let first_rejected = Arc::new(AtomicU64::new(u64::MAX));
            let connection = session.connection().clone();
            let recv = session.take_peer_control();
            let task = tokio::spawn(watch_control(connection, recv, Arc::clone(&first_rejected)));
            Control {
                first_rejected,
                task,
            }
        });
        Ok((Self { session, control }, peer))
    }

    pub(super) fn usable(&self) -> bool {
        self.session.connection().close_reason().is_none()
            && self
                .control
                .as_ref()
                .is_none_or(|control| control.first_rejected.load(Ordering::Acquire) == u64::MAX)
    }

    #[cfg(any(test, feature = "device-vpn"))]
    pub(super) fn invalidate(&self) {
        self.session.close(H3_NO_ERROR, "network changed");
    }

    pub(super) async fn request(&self, request: Request<()>) -> io::Result<(SendStream, Reader)> {
        let (parts, ()) = request.into_parts();
        let authority = parts.uri.authority().unwrap().as_str();
        let path = parts.uri.path_and_query().unwrap().as_str();
        let mut fields = vec![
            (":method", parts.method.as_str()),
            (":scheme", "https"),
            (":authority", authority),
            (":path", path),
        ];
        for (name, value) in &parts.headers {
            fields.push((
                name.as_str(),
                std::str::from_utf8(value.as_bytes()).map_err(io::Error::other)?,
            ));
        }
        let goaway = self
            .control
            .as_ref()
            .map(|control| control.first_rejected.as_ref());
        let (send, mut recv) = self
            .session
            .open_request_with_limit(&fields, goaway)
            .await?;
        Ok((
            send,
            Reader::Headers(Box::pin(async move {
                let response = h3::read_response_limited(
                    &mut recv,
                    MAX_FIELD_SECTION_SIZE as u64,
                    MAX_FIELD_SECTION_SIZE,
                )
                .await?;
                if !(200..300).contains(&response.status) {
                    return Err(io::Error::other(format!(
                        "{PROTOCOL} HTTP/3 status {}",
                        response.status
                    )));
                }
                Ok(Body::new(recv))
            })),
        ))
    }
}

impl Drop for Carrier {
    fn drop(&mut self) {
        self.session.close(H3_NO_ERROR, "XHTTP carrier released");
    }
}

async fn watch_control(
    connection: quinn::Connection,
    mut recv: RecvStream,
    first_rejected: Arc<AtomicU64>,
) {
    let (code, reason) = loop {
        match h3::read_frame_limited(&mut recv, 64 * 1024).await {
            Ok(Some((0x07, payload))) => {
                let mut pos = 0;
                let Some(limit) = h3::decode_varint(&payload, &mut pos)
                    .filter(|id| pos == payload.len() && id % 4 == 0)
                else {
                    break (0x108, "invalid HTTP/3 GOAWAY stream ID");
                };
                let previous = first_rejected.fetch_min(limit, Ordering::AcqRel);
                if limit > previous {
                    break (0x108, "increasing HTTP/3 GOAWAY stream ID");
                }
            }
            Ok(Some((0x00..=0x06 | 0x08 | 0x09 | 0x0d, _))) => {
                break (0x105, "unexpected HTTP/3 control frame");
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break (0x104, "HTTP/3 peer control stream closed"),
        }
    };
    connection.close(quinn::VarInt::from_u32(code), reason.as_bytes());
}

pub(super) fn finish(send: &mut SendStream) -> io::Result<()> {
    send.finish().map_err(io::Error::other)
}

pub(super) async fn send_body(send: &mut SendStream, data: &[u8]) -> io::Result<()> {
    if !data.is_empty() {
        write_data(send, data, &mut Vec::new()).await?;
    }
    finish(send)
}

pub(super) async fn pump(
    mut input: impl AsyncRead + Unpin,
    mut send: SendStream,
) -> io::Result<()> {
    let mut data = [0; 16 * 1024];
    let mut head = Vec::new();
    loop {
        let count = input.read(&mut data).await?;
        if count == 0 {
            return finish(&mut send);
        }
        write_data(&mut send, &data[..count], &mut head).await?;
    }
}

async fn write_data(send: &mut SendStream, data: &[u8], head: &mut Vec<u8>) -> io::Result<()> {
    head.clear();
    h3::encode_varint(0, head);
    h3::encode_varint(data.len() as u64, head);
    send.write_all(head).await.map_err(io::Error::other)?;
    send.write_all(data).await.map_err(io::Error::other)
}

type Response = Pin<Box<dyn Future<Output = io::Result<Body>> + Send>>;

pub(super) enum Reader {
    Headers(Response),
    Body(Body),
    Closed,
}

impl Reader {
    pub(super) async fn drain(mut self) -> io::Result<()> {
        let mut scratch = [0; 1024];
        while self.read(&mut scratch).await? != 0 {}
        Ok(())
    }
}

impl AsyncRead for Reader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Self::Headers(response) = &mut *self {
            let response = ready!(response.as_mut().poll(cx));
            *self = Self::Closed;
            *self = Self::Body(response?);
        }
        let Self::Body(body) = &mut *self else {
            return Poll::Ready(Ok(()));
        };
        body.poll_read(cx, buf)
    }
}

pub(super) struct Body {
    recv: Take<RecvStream>,
    varint: [u8; 8],
    used: usize,
    frame_type: Option<u64>,
    data: bool,
    trailers: bool,
}

impl Body {
    fn new(recv: RecvStream) -> Self {
        Self {
            recv: recv.take(0),
            varint: [0; 8],
            used: 0,
            frame_type: None,
            data: false,
            trailers: false,
        }
    }

    fn poll_varint(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<u64>>> {
        loop {
            let end = if self.used == 0 {
                1
            } else {
                1 << (self.varint[0] >> 6)
            };
            if self.used == end {
                self.used = 0;
                return Poll::Ready(Ok(h3::decode_varint(&self.varint[..end], &mut 0)));
            }
            let count = ready!(
                self.recv
                    .get_mut()
                    .poll_read(cx, &mut self.varint[self.used..end])
            )?;
            if count == 0 {
                return Poll::Ready(if self.used == 0 {
                    Ok(None)
                } else {
                    Err(truncated_frame())
                });
            }
            self.used += count;
        }
    }

    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        for _ in 0..32 {
            if self.recv.limit() != 0 {
                let before = self.recv.limit();
                if self.data {
                    ready!(Pin::new(&mut self.recv).poll_read(cx, output))?;
                } else {
                    let mut skip = [std::mem::MaybeUninit::uninit(); 1024];
                    ready!(
                        Pin::new(&mut self.recv).poll_read(cx, &mut ReadBuf::uninit(&mut skip))
                    )?;
                }
                if self.recv.limit() == before {
                    return Poll::Ready(Err(truncated_frame()));
                }
                if self.data {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            let frame_type = match self.frame_type {
                Some(frame_type) => frame_type,
                None => {
                    let Some(frame_type) = ready!(self.poll_varint(cx))? else {
                        return Poll::Ready(Ok(()));
                    };
                    self.frame_type = Some(frame_type);
                    frame_type
                }
            };
            let length = ready!(self.poll_varint(cx))?.ok_or_else(truncated_frame)?;
            self.frame_type = None;
            self.data = frame_type == 0;
            match frame_type {
                0 | 1 if self.trailers => return Poll::Ready(Err(unexpected_frame())),
                1 => self.trailers = true,
                0x02..=0x09 | 0x0d => return Poll::Ready(Err(unexpected_frame())),
                _ => {}
            }
            self.recv.set_limit(length);
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

fn truncated_frame() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "truncated XHTTP HTTP/3 frame")
}

fn unexpected_frame() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "unexpected XHTTP HTTP/3 frame")
}
