//! Minimal RFC 6455 WebSocket client for the `network: ws` transport.
//!
//! Only what a proxy tunnel needs: an HTTP/1.1 upgrade, then binary frames in
//! both directions with client-side masking, fragmentation reassembly,
//! ping/pong and close. Text and compressed (per-message deflate) frames are
//! not negotiated and are refused if a peer sends them anyway.
//!
//! Two handshakes exist in the pinned version:
//! - the standard WebSocket upgrade (a `Sec-WebSocket-Key` and a checked
//!   `Sec-WebSocket-Accept`), and
//! - `ws-opts.v2ray-http-upgrade: true`, where the client sends `Upgrade:
//!   websocket` *without* a key and both sides treat the connection as a raw
//!   byte tunnel after the `101` (Mihomo detects it as `IsV2rayHttpUpdate`).
//!
//! `ws-opts.headers` may override `Host` (a CDN front often needs that while
//! the TLS name stays the `sni`). The upgrade owns the protocol headers.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::proxies::WsSettings;

const OP_CONT: u8 = 0x0;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;
/// Upper bound for one incoming frame; a tunnel never needs more.
const MAX_FRAME: usize = 1 << 20;
const MAX_HEAD_BYTES: usize = 16 * 1024;

enum UpgradeMode {
    Framed,
    Raw { fast_open: bool },
}

/// Upgrade an established stream to a WebSocket tunnel.
///
/// `host_header` is the `Host` of the upgrade request (the TLS name / server),
/// `path` the request target, `headers` extra request headers.
pub async fn connect<S>(
    stream: S,
    host_header: &str,
    path: &str,
    headers: &[(String, String)],
    v2ray_http_upgrade: bool,
) -> io::Result<Tunnel<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mode = if v2ray_http_upgrade {
        UpgradeMode::Raw { fast_open: false }
    } else {
        UpgradeMode::Framed
    };
    upgrade(stream, host_header, path, headers, mode, None, &[]).await
}

/// Complete the upgrade and send the initial proxy request exactly once.
pub(super) async fn connect_with_prefix<S>(
    stream: S,
    host_header: &str,
    options: &WsSettings,
    prefix: &[u8],
) -> io::Result<Tunnel<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (early, prefix) = early_data(options, prefix);
    let mode = if options.v2ray_http_upgrade {
        UpgradeMode::Raw {
            fast_open: options.v2ray_http_upgrade_fast_open,
        }
    } else {
        UpgradeMode::Framed
    };
    upgrade(
        stream,
        host_header,
        &options.path,
        &options.headers,
        mode,
        early,
        prefix,
    )
    .await
}

fn early_data<'a, 'b>(
    options: &'a WsSettings,
    prefix: &'b [u8],
) -> (Option<(Option<&'a str>, String)>, &'b [u8]) {
    let limit = usize::try_from(options.max_early_data).unwrap_or(usize::MAX);
    let sent = prefix.len().min(limit);
    let encoded = (sent > 0).then(|| {
        let name = options
            .early_data_header_name
            .as_deref()
            .filter(|name| !name.is_empty());
        (name, URL_SAFE_NO_PAD.encode(&prefix[..sent]))
    });
    (encoded, &prefix[sent..])
}

async fn upgrade<S>(
    mut stream: S,
    host_header: &str,
    path: &str,
    headers: &[(String, String)],
    mode: UpgradeMode,
    early: Option<(Option<&str>, String)>,
    prefix: &[u8],
) -> io::Result<Tunnel<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut request, key) = request_bytes(
        host_header,
        path,
        headers,
        matches!(mode, UpgradeMode::Framed),
        early,
    );
    let prefix = if matches!(mode, UpgradeMode::Raw { fast_open: true }) {
        request.extend_from_slice(prefix);
        &[]
    } else {
        prefix
    };
    stream.write_all(&request).await?;
    stream.flush().await?;
    drop(request);

    let mut head = Vec::with_capacity(512);
    // Keep raw tunnels unbuffered. The framed transport already retains
    // incoming bytes, so it can keep the first frame from the same read.
    let read_size = if matches!(mode, UpgradeMode::Framed) {
        512
    } else {
        1
    };
    let head_end = loop {
        let allowed = read_size.min(MAX_HEAD_BYTES - head.len());
        if allowed == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket response head too large",
            ));
        }
        let scan = head.len().saturating_sub(3);
        let read = (&mut stream)
            .take(allowed as u64)
            .read_buf(&mut head)
            .await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "WebSocket upgrade closed without a response",
            ));
        }
        if let Some(offset) = head[scan..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            break scan + offset + 4;
        }
    };
    let framed = matches!(mode, UpgradeMode::Framed);
    validate_upgrade(&head[..head_end], framed.then_some(key.as_str()))?;
    if !framed {
        if !prefix.is_empty() {
            stream.write_all(prefix).await?;
            stream.flush().await?;
        }
        return Ok(Tunnel::Raw(stream));
    }
    let raw = if head_end < head.len() {
        head.split_off(head_end)
    } else {
        Vec::new()
    };
    let mut stream = WebSocketStream {
        inner: stream,
        raw,
        read_buf: Vec::new(),
        read_pos: 0,
        fragment: Vec::new(),
        pending_write: Vec::new(),
        write_pos: 0,
        pending_len: 0,
        control: Vec::new(),
        control_pos: 0,
        closed: false,
    };
    if !prefix.is_empty() {
        stream.write_all(prefix).await?;
        stream.flush().await?;
    }
    Ok(Tunnel::Framed(stream))
}

fn request_bytes(
    host_header: &str,
    path: &str,
    headers: &[(String, String)],
    framed: bool,
    early: Option<(Option<&str>, String)>,
) -> (Vec<u8>, String) {
    // A `headers` entry named Host overrides the TLS/SNI-derived value, as in
    // the pinned client. The upgrade owns the other protocol headers.
    let host = headers
        .iter()
        .find(|(name, value)| name.eq_ignore_ascii_case("host") && !value.is_empty())
        .map(|(_, value)| value.as_str())
        .unwrap_or(host_header);
    let mut key = String::new();
    let mut request = String::from("GET ");
    if let Some((None, encoded)) = &early {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        request.push_str(path);
        request.push_str(encoded);
        if !query.is_empty() {
            request.push('?');
            request.push_str(query);
        }
    } else {
        request.push_str(path);
    }
    request.push_str(&format!(
        " HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
    ));
    if framed {
        let mut key_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut key_bytes);
        key = super::base64(&key_bytes);
        request.push_str(&format!(
            "Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
        ));
    }
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("upgrade")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("sec-websocket-key")
            || name.eq_ignore_ascii_case("sec-websocket-version")
            || early
                .as_ref()
                .and_then(|(name, _)| *name)
                .is_some_and(|early_name| name.eq_ignore_ascii_case(early_name))
        {
            continue;
        }
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some((Some(name), encoded)) = early {
        request.push_str(&format!("{name}: {encoded}\r\n"));
    }
    request.push_str("\r\n");
    (request.into_bytes(), key)
}

fn validate_upgrade(head: &[u8], key: Option<&str>) -> io::Result<()> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r'));
    let status = lines.next().unwrap_or_default();
    let code = status
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok());
    if code != Some(101) {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("WebSocket upgrade refused: {status}"),
        ));
    }
    let mut accept = None;
    let mut upgrade = None;
    let mut connection = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            if name.eq_ignore_ascii_case("sec-websocket-accept") {
                accept = Some(value.trim().to_string());
            } else if name.eq_ignore_ascii_case("upgrade") {
                upgrade = Some(value.trim().to_string());
            } else if name.eq_ignore_ascii_case("connection") {
                connection = Some(value.trim().to_string());
            }
        }
    }
    let Some(key) = key else {
        // The pinned server answers a key-less upgrade with the same header
        // pair and then treats the stream as raw bytes.
        if !upgrade
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
            || !connection
                .as_deref()
                .is_some_and(|value| value.to_ascii_lowercase().contains("upgrade"))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "v2ray HTTP upgrade: response is not a websocket upgrade",
            ));
        }
        return Ok(());
    };
    let expected = base64_sha1(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes());
    if accept.as_deref() != Some(expected.as_str()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WebSocket upgrade: bad Sec-WebSocket-Accept",
        ));
    }
    Ok(())
}

/// Open the transport used by the Shadowsocks plugins. With HTTP fast-open,
/// only the read half waits for the server to confirm the upgrade.
pub(super) async fn connect_plugin(
    mut stream: super::BoxStream,
    host: &str,
    options: &WsSettings,
    prefix: &[u8],
) -> io::Result<super::BoxStream> {
    if !(options.v2ray_http_upgrade && options.v2ray_http_upgrade_fast_open) {
        return Ok(Box::new(
            connect_with_prefix(stream, host, options, prefix).await?,
        ));
    }
    let (early, remaining) = early_data(options, prefix);
    let (mut request, _) = request_bytes(host, &options.path, &options.headers, false, early);
    request.extend_from_slice(remaining);
    stream.write_all(&request).await?;
    stream.flush().await?;
    Ok(Box::new(FastOpen {
        inner: stream,
        response: FastOpenRead::Header(Vec::new()),
    }))
}

enum FastOpenRead {
    Header(Vec<u8>),
    Buffered { bytes: Vec<u8>, offset: usize },
    Raw,
    Failed,
}

struct FastOpen {
    inner: super::BoxStream,
    response: FastOpenRead,
}

impl AsyncRead for FastOpen {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        loop {
            match &mut this.response {
                FastOpenRead::Raw => return Pin::new(&mut this.inner).poll_read(cx, buf),
                FastOpenRead::Failed => {
                    return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()))
                }
                FastOpenRead::Buffered { bytes, offset } => {
                    let count = (bytes.len() - *offset).min(buf.remaining());
                    buf.put_slice(&bytes[*offset..*offset + count]);
                    *offset += count;
                    if *offset == bytes.len() {
                        this.response = FastOpenRead::Raw;
                    }
                    return Poll::Ready(Ok(()));
                }
                FastOpenRead::Header(head) => {
                    let allowed = (MAX_HEAD_BYTES - head.len()).min(512);
                    if allowed == 0 {
                        this.response = FastOpenRead::Failed;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "WebSocket response head too large",
                        )));
                    }
                    let mut scratch = [0; 512];
                    let mut read = ReadBuf::new(&mut scratch[..allowed]);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
                    if read.filled().is_empty() {
                        this.response = FastOpenRead::Failed;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "WebSocket upgrade closed without a response",
                        )));
                    }
                    let scan = head.len().saturating_sub(3);
                    head.extend_from_slice(read.filled());
                    if let Some(end) = head[scan..]
                        .windows(4)
                        .position(|bytes| bytes == b"\r\n\r\n")
                    {
                        let offset = scan + end + 4;
                        if let Err(error) = validate_upgrade(&head[..offset], None) {
                            this.response = FastOpenRead::Failed;
                            return Poll::Ready(Err(error));
                        }
                        this.response = if offset < head.len() {
                            FastOpenRead::Buffered {
                                bytes: std::mem::take(head),
                                offset,
                            }
                        } else {
                            FastOpenRead::Raw
                        };
                    }
                }
            }
        }
    }
}

impl AsyncWrite for FastOpen {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if matches!(self.response, FastOpenRead::Failed) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The transport a `network: ws` dial ends up with.
pub enum Tunnel<S> {
    /// Framed WebSocket (the standard upgrade).
    Framed(WebSocketStream<S>),
    /// Raw byte tunnel after a key-less upgrade (`v2ray-http-upgrade: true`).
    Raw(S),
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Tunnel<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Tunnel::Framed(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            Tunnel::Raw(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tunnel<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.get_mut() {
            Tunnel::Framed(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            Tunnel::Raw(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Tunnel::Framed(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            Tunnel::Raw(stream) => std::pin::Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Tunnel::Framed(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            Tunnel::Raw(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// `base64(SHA-1(input))`, the RFC 6455 handshake digest.
pub fn base64_sha1(input: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, input);
    super::base64(digest.as_ref())
}

/// One stream carrying WebSocket frames.
pub struct WebSocketStream<S> {
    inner: S,
    /// Bytes already read from the transport but not parsed yet.
    raw: Vec<u8>,
    /// Reassembled application bytes ready for the caller.
    read_buf: Vec<u8>,
    read_pos: usize,
    fragment: Vec<u8>,
    /// Encoded frame bytes waiting for the transport.
    pending_write: Vec<u8>,
    write_pos: usize,
    pending_len: usize,
    /// Control frames (pong, close) waiting for the transport; written ahead of
    /// application data and retried on every poll.
    control: Vec<u8>,
    control_pos: usize,
    closed: bool,
}

/// What one parsed frame turned out to be.
enum Frame {
    /// Not enough bytes buffered yet.
    NeedMore,
    /// A complete application message (binary, possibly reassembled fragments).
    Message(Vec<u8>),
    /// A control frame already handled (ping answered, pong or close seen).
    Control,
    /// A frame the tunnel cannot interpret; the session fails with this text.
    Bad(&'static str),
}

impl<S> WebSocketStream<S> {
    fn frame(opcode: u8, payload: &[u8], mask: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(payload.len() + 14);
        out.push(0x80 | opcode);
        let mask_bit = if mask { 0x80 } else { 0 };
        if payload.len() < 126 {
            out.push(mask_bit | payload.len() as u8);
        } else if payload.len() <= u16::MAX as usize {
            out.push(mask_bit | 126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            out.push(mask_bit | 127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        if mask {
            let mut key = [0u8; 4];
            rand::thread_rng().fill_bytes(&mut key);
            out.extend_from_slice(&key);
            out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
        } else {
            out.extend_from_slice(payload);
        }
        out
    }

    /// Parse one frame from `raw` (consuming its bytes). No I/O and no future
    /// state: a poll that ends early continues from the same buffered bytes.
    /// The caller turns `Unsupported` outcomes into a session error.
    fn parse(raw: &mut Vec<u8>, fragment: &mut Vec<u8>, control: &mut Vec<u8>) -> Frame {
        if raw.len() < 2 {
            return Frame::NeedMore;
        }
        if raw[0] & 0x70 != 0 {
            // RSV bits: compression is not negotiated.
            return Frame::Bad("websocket RSV bits set (compression not negotiated)");
        }
        let fin = raw[0] & 0x80 != 0;
        let opcode = raw[0] & 0x0F;
        let masked = raw[1] & 0x80 != 0;
        let short = (raw[1] & 0x7F) as usize;
        let mut offset = 2;
        let len = match short {
            126 => {
                if raw.len() < offset + 2 {
                    return Frame::NeedMore;
                }
                let value = u16::from_be_bytes([raw[offset], raw[offset + 1]]) as usize;
                offset += 2;
                value
            }
            127 => {
                if raw.len() < offset + 8 {
                    return Frame::NeedMore;
                }
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(&raw[offset..offset + 8]);
                offset += 8;
                let value = u64::from_be_bytes(bytes);
                if value > MAX_FRAME as u64 {
                    return Frame::Bad("websocket frame too large");
                }
                value as usize
            }
            other => other,
        };
        if len > MAX_FRAME {
            return Frame::Bad("websocket frame too large");
        }
        if masked {
            offset += 4;
        }
        if raw.len() < offset + len {
            return Frame::NeedMore;
        }
        let mask = if masked {
            let mut key = [0u8; 4];
            key.copy_from_slice(&raw[offset - 4..offset]);
            Some(key)
        } else {
            None
        };
        let mut payload = raw[offset..offset + len].to_vec();
        raw.drain(..offset + len);
        if let Some(key) = mask {
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= key[i % 4];
            }
        }
        match opcode {
            OP_BINARY => {
                if fragment.len() + payload.len() > MAX_FRAME {
                    return Frame::Bad("websocket message too large");
                }
                fragment.extend_from_slice(&payload);
                if fin {
                    Frame::Message(std::mem::take(fragment))
                } else {
                    Frame::Control
                }
            }
            OP_CONT => {
                if fragment.len() + payload.len() > MAX_FRAME {
                    return Frame::Bad("websocket message too large");
                }
                fragment.extend_from_slice(&payload);
                if fin {
                    Frame::Message(std::mem::take(fragment))
                } else {
                    Frame::Control
                }
            }
            OP_PING => {
                control.extend_from_slice(&Self::frame(OP_PONG, &payload, true));
                Frame::Control
            }
            OP_PONG | OP_CLOSE => Frame::Control,
            // Text and unknown opcodes are refused rather than guessed.
            _ => Frame::Bad("websocket text or unknown opcode where proxy data was expected"),
        }
    }
}

/// Write every queued byte to the transport (`Pending` keeps the position).
fn flush_queue<S: AsyncWrite + Unpin>(
    inner: &mut S,
    queue: &[u8],
    pos: &mut usize,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    while *pos < queue.len() {
        match Pin::new(&mut *inner).poll_write(cx, &queue[*pos..]) {
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "websocket peer closed",
                )))
            }
            Poll::Ready(Ok(n)) => *pos += n,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
    }
    Poll::Ready(Ok(()))
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WebSocketStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Answer a pending ping first.
        if this.control_pos < this.control.len() {
            match flush_queue(&mut this.inner, &this.control, &mut this.control_pos, cx) {
                Poll::Ready(Ok(())) => {
                    this.control.clear();
                    this.control_pos = 0;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let len = buf.len().min(MAX_FRAME);
        // `poll_write` is polled again with the same buffer after `Pending`;
        // the frame must not be re-encoded then.
        let resumed = this.pending_len == len && !this.pending_write.is_empty();
        if !resumed {
            this.pending_write = Self::frame(OP_BINARY, &buf[..len], true);
            this.write_pos = 0;
            this.pending_len = len;
        }
        match flush_queue(
            &mut this.inner,
            &this.pending_write,
            &mut this.write_pos,
            cx,
        ) {
            Poll::Ready(Ok(())) => {
                this.pending_write.clear();
                this.write_pos = 0;
                this.pending_len = 0;
                Poll::Ready(Ok(len))
            }
            other => other.map(|r| r.map(|_| 0)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.control_pos < this.control.len() {
            match flush_queue(&mut this.inner, &this.control, &mut this.control_pos, cx) {
                Poll::Ready(Ok(())) => {
                    this.control.clear();
                    this.control_pos = 0;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        match flush_queue(
            &mut this.inner,
            &this.pending_write,
            &mut this.write_pos,
            cx,
        ) {
            Poll::Ready(Ok(())) => {
                this.pending_write.clear();
                this.write_pos = 0;
                this.pending_len = 0;
                Pin::new(&mut this.inner).poll_flush(cx)
            }
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.closed {
            this.closed = true;
            // Best effort: a peer that already left must not block shutdown.
            let close = Self::frame(OP_CLOSE, &1000u16.to_be_bytes(), true);
            this.control.extend_from_slice(&close);
        }
        match Pin::new(&mut *this).poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WebSocketStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.read_pos < this.read_buf.len() {
                let n = buf.remaining().min(this.read_buf.len() - this.read_pos);
                buf.put_slice(&this.read_buf[this.read_pos..this.read_pos + n]);
                this.read_pos += n;
                if this.read_pos == this.read_buf.len() {
                    this.read_buf.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            this.read_buf.clear();
            this.read_pos = 0;
            match Self::parse(&mut this.raw, &mut this.fragment, &mut this.control) {
                Frame::Message(message) => {
                    if message.is_empty() {
                        continue;
                    }
                    this.read_buf = message;
                    this.read_pos = 0;
                    continue;
                }
                Frame::Control => {
                    // Answer a ping that was just parsed, without blocking the
                    // read: a pong that cannot be sent now is retried later.
                    if this.control_pos < this.control.len() {
                        if let Poll::Ready(Err(e)) =
                            flush_queue(&mut this.inner, &this.control, &mut this.control_pos, cx)
                        {
                            return Poll::Ready(Err(e));
                        }
                        if this.control_pos >= this.control.len() {
                            this.control.clear();
                            this.control_pos = 0;
                        }
                    }
                    continue;
                }
                Frame::Bad(reason) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, reason)))
                }
                Frame::NeedMore => {
                    let mut scratch = [0u8; 4096];
                    let mut view = ReadBuf::new(&mut scratch);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut view) {
                        Poll::Ready(Ok(())) => {
                            if view.filled().is_empty() {
                                // Peer closed the transport (a TCP FIN or close_notify).
                                return Poll::Ready(Ok(()));
                            }
                            this.raw.extend_from_slice(view.filled());
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn upgrade_sends_each_prefix_byte_once_and_keeps_coalesced_payload() {
        for raw in [false, true] {
            let (stream, mut peer) = tokio::io::duplex(4096);
            let options = WsSettings {
                path: "/test?retained=yes".into(),
                headers: vec![("X-Early".into(), "replaced".into())],
                max_early_data: 2,
                early_data_header_name: Some("X-Early".into()),
                v2ray_http_upgrade: raw,
                v2ray_http_upgrade_fast_open: raw,
            };
            let server = async {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(peer.read_u8().await.unwrap());
                }
                let text = std::str::from_utf8(&request).unwrap();
                assert!(text.starts_with("GET /test?retained=yes HTTP/1.1\r\n"));
                assert_eq!(
                    text.lines()
                        .filter_map(|line| line.strip_prefix("X-Early: "))
                        .collect::<Vec<_>>(),
                    ["YWI"]
                );
                let mut response = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n".to_vec();
                if raw {
                    let mut prefix = [0; 4];
                    peer.read_exact(&mut prefix).await.unwrap();
                    assert_eq!(&prefix, b"cdef");
                    response.extend_from_slice(b"\r\nok");
                } else {
                    let key = text
                        .lines()
                        .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
                        .unwrap();
                    let accept = base64_sha1(
                        format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
                    );
                    response.extend_from_slice(
                        format!("Sec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes(),
                    );
                    response.extend_from_slice(b"\x82\x02ok");
                }
                peer.write_all(&response).await.unwrap();
                if !raw {
                    let mut frame = [0; 10];
                    peer.read_exact(&mut frame).await.unwrap();
                    assert_eq!(frame[..2], [0x82, 0x84]);
                    let decoded = std::array::from_fn::<_, 4, _>(|i| frame[i + 6] ^ frame[i + 2]);
                    assert_eq!(&decoded, b"cdef");
                }
            };
            let client = async {
                let mut tunnel = connect_with_prefix(stream, "example.test", &options, b"abcdef")
                    .await
                    .unwrap();
                let mut response = [0; 2];
                tunnel.read_exact(&mut response).await.unwrap();
                assert_eq!(&response, b"ok");
            };
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                tokio::join!(client, server);
            })
            .await
            .expect("upgrade stalled");
        }
    }
}
