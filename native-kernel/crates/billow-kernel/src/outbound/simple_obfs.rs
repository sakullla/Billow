//! Client framing for simple-obfs HTTP and TLS streams.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::URL_SAFE};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The simple-obfs HTTP layer: the first write becomes a GET request whose
/// body is that write, and the first read skips the server's HTTP response.
///
/// The request is queued once and drained before any subsequent write.
pub struct HttpObfs<S> {
    inner: S,
    host: String,
    port: u16,
    first_write: bool,
    first_read: bool,
    pending: Vec<u8>,
    pending_pos: usize,
    read_buf: Vec<u8>,
    read_pos: usize,
    /// Partial HTTP response header, kept across `Pending` polls.
    header_buf: Vec<u8>,
}

impl<S> HttpObfs<S> {
    pub(super) fn with_host(inner: S, host: &str, port: u16) -> HttpObfs<S> {
        HttpObfs {
            inner,
            host: host.to_owned(),
            port,
            first_write: true,
            first_read: true,
            pending: Vec::new(),
            pending_pos: 0,
            read_buf: Vec::new(),
            read_pos: 0,
            header_buf: Vec::new(),
        }
    }
}

impl<S: AsyncWrite + Unpin> HttpObfs<S> {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_pos < self.pending.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "simple-obfs write returned 0",
                    )));
                }
                Poll::Ready(Ok(written)) => self.pending_pos += written,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HttpObfs<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.read_pos < self.read_buf.len() {
            let available = &self.read_buf[self.read_pos..];
            let take = available.len().min(buf.remaining());
            buf.put_slice(&available[..take]);
            self.read_pos += take;
            if self.read_pos == self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if !self.first_read {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        // Skip the server's HTTP response header; keep whatever body bytes
        // arrived in the same read. A partial header stays in `header_buf`
        // across `Pending` polls instead of being dropped.
        let mut scratch = [0u8; 1024];
        loop {
            let mut read = ReadBuf::new(&mut scratch);
            match Pin::new(&mut self.inner).poll_read(cx, &mut read) {
                Poll::Ready(Ok(())) => {
                    let n = read.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "simple-obfs peer closed before its HTTP response",
                        )));
                    }
                    self.header_buf.extend_from_slice(&scratch[..n]);
                    if let Some(end) = self.header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let body = self.header_buf[end + 4..].to_vec();
                        self.header_buf.clear();
                        self.first_read = false;
                        self.read_buf = body;
                        self.read_pos = 0;
                        if self.read_buf.is_empty() {
                            // The header arrived alone: read the first record
                            // body with the normal path instead of reporting a
                            // zero-length read (which would look like EOF).
                            return Pin::new(&mut self.inner).poll_read(cx, buf);
                        }
                        let available = &self.read_buf[self.read_pos..];
                        let take = available.len().min(buf.remaining());
                        buf.put_slice(&available[..take]);
                        self.read_pos += take;
                        return Poll::Ready(Ok(()));
                    }
                    if self.header_buf.len() > 16 * 1024 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "simple-obfs response header is too large",
                        )));
                    }
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpObfs<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.first_write {
            let mut key = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut key);
            let key = URL_SAFE.encode(key);
            let host_header = if self.port == 80 {
                self.host.clone()
            } else {
                format!("{}:{}", self.host, self.port)
            };
            let head = format!(
                "GET / HTTP/1.1\r\nHost: {}\r\nUser-Agent: curl/7.64.0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nContent-Length: {}\r\n\r\n",
                host_header,
                key,
                buf.len()
            );
            self.pending = head.into_bytes();
            self.pending.extend_from_slice(buf);
            self.pending_pos = 0;
            self.first_write = false;
            return match self.drain(cx) {
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                _ => Poll::Ready(Ok(buf.len())),
            };
        }
        if !self.pending.is_empty() {
            match self.drain(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

const MAX_RECORD: usize = 16 * 1024;
const HEADER: usize = 5;
// The peer sends a 91-byte ServerHello and a one-byte ChangeCipherSpec
// before the first payload record, each with its own five-byte header.
const SERVER_PREFIX: usize = (HEADER + 91) + (HEADER + 1);

/// The first ciphertext bytes travel in the ClientHello session-ticket
/// extension. Later writes use application-data records around the ciphertext.
pub(super) struct TlsObfs<S> {
    inner: S,
    host: Option<String>,
    outgoing: Vec<u8>,
    written: usize,
    server_prefix: usize,
    header: [u8; HEADER],
    header_read: usize,
    remaining: usize,
}

impl<S> TlsObfs<S> {
    pub(super) fn new(inner: S, host: &str) -> Self {
        Self {
            inner,
            host: Some(host.to_owned()),
            outgoing: Vec::new(),
            written: 0,
            server_prefix: SERVER_PREFIX,
            header: [0; HEADER],
            header_read: 0,
            remaining: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TlsObfs<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        to: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if to.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut scratch = [0; SERVER_PREFIX];
        while this.server_prefix != 0 {
            let mut part = ReadBuf::new(&mut scratch[..this.server_prefix]);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut part))?;
            if part.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            this.server_prefix -= part.filled().len();
        }
        if this.remaining == 0 {
            while this.header_read < HEADER {
                let mut part = ReadBuf::new(&mut this.header[this.header_read..]);
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut part))?;
                if part.filled().is_empty() {
                    return Poll::Ready(if this.header_read == 0 {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    });
                }
                this.header_read += part.filled().len();
            }
            let [kind, major, minor, hi, lo] = this.header;
            let length = usize::from(u16::from_be_bytes([hi, lo]));
            if !matches!(kind, 22 | 23)
                || major != 3
                || minor != 3
                || !(1..=MAX_RECORD).contains(&length)
            {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid simple-obfs TLS payload record",
                )));
            }
            this.remaining = length;
            this.header_read = 0;
        }
        let capacity = this.remaining.min(to.remaining());
        let mut part = ReadBuf::new(to.initialize_unfilled_to(capacity));
        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut part))?;
        let read = part.filled().len();
        if read == 0 {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        to.advance(read);
        this.remaining -= read;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> TlsObfs<S> {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.outgoing.len() {
            let written =
                ready!(Pin::new(&mut self.inner).poll_write(cx, &self.outgoing[self.written..]))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += written;
        }
        self.outgoing.clear();
        self.written = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TlsObfs<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(this.drain(cx))?;
        let count = data.len().min(MAX_RECORD);
        if let Some(host) = this.host.take() {
            client_hello(&mut this.outgoing, host.as_bytes(), &data[..count]);
        } else {
            this.outgoing.extend_from_slice(&[23, 3, 3]);
            put_u16(&mut this.outgoing, count);
            this.outgoing.extend_from_slice(&data[..count]);
        }
        if let Poll::Ready(Err(error)) = this.drain(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

fn put_u16(dest: &mut Vec<u8>, value: usize) {
    dest.extend_from_slice(&(value as u16).to_be_bytes());
}

fn client_hello(out: &mut Vec<u8>, host: &[u8], ticket: &[u8]) {
    // simple-obfs requires the session ticket at a fixed offset, followed by
    // the server name and the original advertised extensions.
    const SUITES: [u16; 28] = [
        0xc02c, 0xc030, 0x009f, 0xcca9, 0xcca8, 0xccaa, 0xc02b, 0xc02f, 0x009e, 0xc024, 0xc028,
        0x006b, 0xc023, 0xc027, 0x0067, 0xc00a, 0xc014, 0x0039, 0xc009, 0xc013, 0x0033, 0x009d,
        0x009c, 0x003d, 0x003c, 0x0035, 0x002f, 0x00ff,
    ];
    const EXTENSIONS: &[u8] = &[
        // EC point formats and named groups.
        0, 11, 0, 4, 3, 1, 0, 2, 0, 10, 0, 10, 0, 8, 0, 29, 0, 23, 0, 25, 0, 24,
        // Signature algorithms.
        0, 13, 0, 32, 0, 30, 6, 1, 6, 2, 6, 3, 5, 1, 5, 2, 5, 3, 4, 1, 4, 2, 4, 3, 3, 1, 3, 2, 3, 3,
        2, 1, 2, 2, 2, 3, // Encrypt-then-MAC and extended master secret.
        0, 22, 0, 0, 0, 23, 0, 0,
    ];
    let extensions = 4 + ticket.len() + 9 + host.len() + EXTENSIONS.len();
    out.reserve(HEADER + 4 + 73 + SUITES.len() * 2 + extensions);
    out.extend_from_slice(&[22, 3, 1, 0, 0, 1, 0, 0, 0]);
    out.extend_from_slice(&[3, 3]);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut random = [0; 60];
    rand::thread_rng().fill_bytes(&mut random);
    out.extend_from_slice(&(now as u32).to_be_bytes());
    out.extend_from_slice(&random[..28]);
    out.push(32);
    out.extend_from_slice(&random[28..]);

    put_u16(out, SUITES.len() * 2);
    for suite in SUITES {
        out.extend_from_slice(&suite.to_be_bytes());
    }
    out.extend_from_slice(&[1, 0]);
    put_u16(out, extensions);
    out.extend_from_slice(&[0, 35]);
    put_u16(out, ticket.len());
    out.extend_from_slice(ticket);
    out.extend_from_slice(&[0, 0]);
    put_u16(out, 5 + host.len());
    put_u16(out, 3 + host.len());
    out.push(0);
    put_u16(out, host.len());
    out.extend_from_slice(host);
    out.extend_from_slice(EXTENSIONS);
    let record_length = out.len() - HEADER;
    out[3..5].copy_from_slice(&(record_length as u16).to_be_bytes());
    out[7..9].copy_from_slice(&((record_length - 4) as u16).to_be_bytes());
}
