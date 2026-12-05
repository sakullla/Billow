//! HTTP/1.1 message framing for XHTTP.

use std::future::{Future, poll_fn};
use std::io::{self, Write};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use http::{Request, StatusCode};
use tokio::io::{
    AsyncBufRead, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader, ReadBuf, ReadHalf, WriteHalf,
};

use super::{BoxStream, PROTOCOL, reuse::Lease};

const HEAD_LIMIT: usize = 32 * 1024;
const CHUNK_LINE_LIMIT: usize = 1024;

pub(in crate::outbound) type Redial =
    Box<dyn Fn() -> Pin<Box<dyn Future<Output = io::Result<BoxStream>> + Send>> + Send + Sync>;

pub(super) struct StreamReader {
    reader: Option<Reader<ReadHalf<BoxStream>>>,
    restore: Option<Arc<Restore>>,
}

impl StreamReader {
    fn new(reader: Reader<ReadHalf<BoxStream>>, restore: Option<Arc<Restore>>) -> Self {
        Self {
            reader: Some(reader),
            restore,
        }
    }

    pub(super) async fn drain(&mut self) -> io::Result<()> {
        self.reader.as_mut().expect("HTTP/1.1 reader").drain().await
    }
}

impl AsyncRead for StreamReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.reader.as_mut().expect("HTTP/1.1 reader")).poll_read(cx, buf)
    }
}

impl Drop for StreamReader {
    fn drop(&mut self) {
        if let (Some(restore), Some(reader)) = (&self.restore, self.reader.take()) {
            if reader.can_reuse() {
                restore.complete(|parts| parts.read = Some(reader.io.into_inner()));
            }
        }
    }
}

pub(super) struct StreamWriter {
    writer: WriteHalf<BoxStream>,
    restore: Option<Arc<Restore>>,
}

// Each half is returned only after reaching the HTTP message boundary. An
// interrupted body drops its half and the unfinished connection is discarded.
struct Restore {
    lease: Arc<Lease>,
    parts: Mutex<Parts>,
}

#[derive(Default)]
struct Parts {
    read: Option<ReadHalf<BoxStream>>,
    write: Option<WriteHalf<BoxStream>>,
}

impl Restore {
    fn new(lease: Arc<Lease>) -> Self {
        Self {
            lease,
            parts: Mutex::default(),
        }
    }

    fn complete(&self, update: impl FnOnce(&mut Parts)) {
        let stream = {
            let mut parts = self.parts.lock().expect("HTTP/1.1 connection parts");
            update(&mut parts);
            if parts.read.is_none() || parts.write.is_none() {
                return;
            }
            parts
                .read
                .take()
                .unwrap()
                .unsplit(parts.write.take().unwrap())
        };
        self.lease.return_http1(stream);
    }
}

pub(super) async fn idle(stream: &mut BoxStream) -> bool {
    // A healthy idle socket has no buffered data, EOF or transport error.
    poll_fn(|cx| {
        let mut byte = [0; 1];
        let mut probe = ReadBuf::new(&mut byte);
        Poll::Ready(
            Pin::new(&mut *stream)
                .poll_read(cx, &mut probe)
                .is_pending(),
        )
    })
    .await
}

enum Framing {
    Empty,
    Length(usize),
    Chunked,
}

async fn send_head(
    stream: &mut BoxStream,
    request: Request<()>,
    framing: Framing,
) -> io::Result<()> {
    let uri = request.uri();
    let host = uri
        .authority()
        .ok_or_else(|| bad("missing HTTP/1.1 authority"))?;
    let target = uri.path_and_query().map_or("/", |path| path.as_str());
    let mut head = Vec::new();
    write!(
        head,
        "{} {target} HTTP/1.1\r\nHost: {host}\r\n",
        request.method()
    )?;
    for (name, value) in request.headers() {
        match *name {
            http::header::HOST | http::header::TRANSFER_ENCODING | http::header::CONTENT_LENGTH => {
            }
            _ => {
                write!(head, "{name}: ")?;
                head.extend_from_slice(value.as_bytes());
                head.extend_from_slice(b"\r\n");
            }
        }
    }
    match framing {
        Framing::Empty => {}
        Framing::Length(bytes) => write!(head, "Content-Length: {bytes}\r\n")?,
        Framing::Chunked => head.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
    }
    head.extend_from_slice(b"\r\n");
    stream.write_all(&head).await
}

pub(super) async fn download(
    mut stream: BoxStream,
    request: Request<()>,
    lease: Option<Arc<Lease>>,
) -> io::Result<StreamReader> {
    send_head(&mut stream, request, Framing::Empty).await?;
    stream.flush().await?;
    let (read, write) = tokio::io::split(stream);
    let restore = lease.map(|lease| {
        let restore = Arc::new(Restore::new(lease));
        restore.complete(|parts| parts.write = Some(write));
        restore
    });
    Ok(StreamReader::new(Reader::new(read), restore))
}

pub(super) async fn stream(
    mut stream: BoxStream,
    request: Request<()>,
    lease: Option<Arc<Lease>>,
) -> io::Result<(StreamReader, StreamWriter)> {
    let head_only = request.method() == http::Method::HEAD;
    send_head(&mut stream, request, Framing::Chunked).await?;
    stream.flush().await?;
    let (read, write) = tokio::io::split(stream);
    let mut reply = Reader::new(read);
    reply.begin_response(head_only);
    let restore = lease.map(|lease| Arc::new(Restore::new(lease)));
    Ok((
        StreamReader::new(reply, restore.clone()),
        StreamWriter {
            writer: write,
            restore,
        },
    ))
}

pub(super) async fn send_chunks(
    mut input: tokio::io::DuplexStream,
    output: StreamWriter,
) -> io::Result<()> {
    let StreamWriter {
        mut writer,
        restore,
    } = output;
    // Six bytes suffice for a four-digit length and CRLF. Putting the
    // framing in the same buffer avoids separate writes for one chunk.
    let mut frame = vec![0u8; 6 + 8192 + 2];
    loop {
        let count = input.read(&mut frame[6..6 + 8192]).await?;
        if count == 0 {
            writer.write_all(b"0\r\n\r\n").await?;
            writer.flush().await?;
            if let Some(restore) = restore {
                restore.complete(|parts| parts.write = Some(writer));
            }
            return Ok(());
        }
        let digits = ((usize::BITS - count.leading_zeros()) as usize).div_ceil(4);
        let start = 4 - digits;
        write!(&mut frame[start..6], "{count:x}\r\n")?;
        let end = 6 + count;
        frame[end..end + 2].copy_from_slice(b"\r\n");
        writer.write_all(&frame[start..end + 2]).await?;
        writer.flush().await?;
    }
}

pub(super) struct PacketSender {
    connection: Option<Reader<BoxStream>>,
    redial: Redial,
    lease: Option<Arc<Lease>>,
    used: bool,
}

impl PacketSender {
    pub(super) fn new(stream: BoxStream, redial: Redial, lease: Option<Arc<Lease>>) -> Self {
        Self {
            connection: Some(Reader::new(stream)),
            redial,
            lease,
            used: false,
        }
    }

    pub(super) async fn send(&mut self, request: Request<()>, data: Bytes) -> io::Result<()> {
        let connection = self
            .connection
            .as_mut()
            .expect("HTTP/1.1 packet connection");
        if self.used && !connection.available_for_request().await {
            // Retire the closed carrier. The replacement belongs to this
            // upload until all of its outstanding data has been sent.
            if let Some(lease) = self.lease.take() {
                lease.retire();
            }
            *connection = Reader::new((self.redial)().await?);
        }
        connection.send_fixed(request, &data).await?;
        // After a write, a connection error may mean the server already saw
        // this sequence number. Never replay that request on a new connection.
        self.used = true;
        connection.drain().await
    }
}

impl Drop for PacketSender {
    fn drop(&mut self) {
        if let (Some(lease), Some(connection)) = (&self.lease, self.connection.take()) {
            if connection.can_reuse() {
                lease.return_http1(connection.io.into_inner());
            }
        }
    }
}

enum Phase {
    Head,
    Fixed(u64),
    ChunkSize,
    ChunkData(u64),
    ChunkEnd,
    Trailers(usize),
    UntilClose,
    Eof,
}

pub(in crate::outbound) struct Reader<R> {
    io: BufReader<R>,
    protocol: &'static str,
    scratch: Vec<u8>,
    phase: Phase,
    informational: usize,
    keep_alive: bool,
    head_only: bool,
}

impl<R: AsyncRead + Unpin> Reader<R> {
    fn new(io: R) -> Self {
        Self::for_protocol(io, PROTOCOL)
    }

    pub(in crate::outbound) fn for_protocol(io: R, protocol: &'static str) -> Self {
        Self {
            io: BufReader::with_capacity(2048, io),
            protocol,
            scratch: Vec::new(),
            phase: Phase::Head,
            informational: 0,
            keep_alive: false,
            head_only: false,
        }
    }

    fn begin_response(&mut self, head_only: bool) {
        self.scratch.clear();
        self.phase = Phase::Head;
        self.informational = 0;
        self.keep_alive = false;
        self.head_only = head_only;
    }

    pub(in crate::outbound) fn can_reuse(&self) -> bool {
        self.keep_alive && matches!(self.phase, Phase::Eof) && self.io.buffer().is_empty()
    }

    async fn available_for_request(&mut self) -> bool {
        self.can_reuse() && self.is_idle().await
    }

    pub(in crate::outbound) async fn is_idle(&mut self) -> bool {
        // EOF or unsolicited bytes on an idle HTTP/1.1 connection make it
        // unsuitable for reuse. A Pending read is the normal idle state.
        poll_fn(|cx| Poll::Ready(Pin::new(&mut self.io).poll_fill_buf(cx).is_pending())).await
    }

    pub(super) async fn drain(&mut self) -> io::Result<()> {
        poll_fn(|cx| {
            loop {
                let mut scratch = [std::mem::MaybeUninit::uninit(); 1024];
                let mut buffer = ReadBuf::uninit(&mut scratch);
                ready!(Pin::new(&mut *self).poll_read(cx, &mut buffer))?;
                if buffer.filled().is_empty() {
                    return Poll::Ready(Ok(()));
                }
            }
        })
        .await
    }
}

impl Reader<BoxStream> {
    pub(in crate::outbound) async fn send_fixed(
        &mut self,
        request: Request<()>,
        body: &[u8],
    ) -> io::Result<()> {
        self.begin_response(request.method() == http::Method::HEAD);
        let stream = self.io.get_mut();
        send_head(stream, request, Framing::Length(body.len())).await?;
        stream.write_all(body).await?;
        stream.flush().await
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Reader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        loop {
            match this.phase {
                Phase::Head => {
                    ready!(poll_line(&mut this.io, &mut this.scratch, HEAD_LIMIT, cx))?;
                    if !this.scratch.ends_with(b"\r\n\r\n") {
                        continue;
                    }
                    let head = parse_response(&this.scratch, this.head_only)?;
                    this.scratch.clear();
                    if head.status.is_informational() {
                        this.informational += 1;
                        if this.informational > 8 || head.status == StatusCode::SWITCHING_PROTOCOLS
                        {
                            return Poll::Ready(Err(bad(
                                "unexpected HTTP/1.1 informational response",
                            )));
                        }
                        continue;
                    }
                    if this.scratch.capacity() > 4096 {
                        this.scratch = Vec::new();
                    }
                    if !head.status.is_success() {
                        this.phase = Phase::Eof;
                        return Poll::Ready(Err(io::Error::other(format!(
                            "{} response status {}",
                            this.protocol, head.status
                        ))));
                    }
                    this.keep_alive = head.keep_alive;
                    this.phase = head.phase;
                }
                Phase::Fixed(0) => this.phase = Phase::Eof,
                Phase::ChunkData(0) => this.phase = Phase::ChunkEnd,
                Phase::Fixed(remaining) | Phase::ChunkData(remaining) => {
                    let input = ready!(Pin::new(&mut this.io).poll_fill_buf(cx))?;
                    if input.is_empty() {
                        return Poll::Ready(Err(unexpected_eof()));
                    }
                    let n = (input.len().min(output.remaining()) as u64).min(remaining) as usize;
                    output.put_slice(&input[..n]);
                    Pin::new(&mut this.io).consume(n);
                    let left = remaining - n as u64;
                    this.phase = match this.phase {
                        Phase::Fixed(_) => Phase::Fixed(left),
                        _ => Phase::ChunkData(left),
                    };
                    return Poll::Ready(Ok(()));
                }
                Phase::ChunkSize => {
                    ready!(poll_line(
                        &mut this.io,
                        &mut this.scratch,
                        CHUNK_LINE_LIMIT,
                        cx
                    ))?;
                    let line = &this.scratch[..this.scratch.len() - 2];
                    let hex = line.split(|byte| *byte == b';').next().unwrap_or_default();
                    if hex.is_empty() || !hex.iter().all(u8::is_ascii_hexdigit) {
                        return Poll::Ready(Err(bad("invalid HTTP/1.1 chunk length")));
                    }
                    let n = u64::from_str_radix(std::str::from_utf8(hex).unwrap(), 16)
                        .map_err(|_| bad("HTTP/1.1 chunk length overflow"))?;
                    this.scratch.clear();
                    this.phase = if n == 0 {
                        Phase::Trailers(0)
                    } else {
                        Phase::ChunkData(n)
                    };
                }
                Phase::ChunkEnd => {
                    ready!(poll_line(&mut this.io, &mut this.scratch, 2, cx))?;
                    this.scratch.clear();
                    this.phase = Phase::ChunkSize;
                }
                Phase::Trailers(seen) => {
                    ready!(poll_line(
                        &mut this.io,
                        &mut this.scratch,
                        HEAD_LIMIT - seen,
                        cx
                    ))?;
                    let len = this.scratch.len();
                    this.scratch.clear();
                    this.phase = if len == 2 {
                        Phase::Eof
                    } else {
                        Phase::Trailers(seen + len)
                    };
                }
                Phase::UntilClose => {
                    let before = output.filled().len();
                    ready!(Pin::new(&mut this.io).poll_read(cx, output))?;
                    if output.filled().len() == before {
                        this.phase = Phase::Eof;
                    }
                    return Poll::Ready(Ok(()));
                }
                Phase::Eof => return Poll::Ready(Ok(())),
            }
        }
    }
}

fn poll_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    bytes: &mut Vec<u8>,
    limit: usize,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    loop {
        let input = ready!(Pin::new(&mut *reader).poll_fill_buf(cx))?;
        if input.is_empty() {
            return Poll::Ready(Err(unexpected_eof()));
        }
        let newline = input.iter().position(|byte| *byte == b'\n');
        let count = newline.map_or(input.len(), |index| index + 1);
        if count > limit.saturating_sub(bytes.len()) {
            return Poll::Ready(Err(bad("HTTP/1.1 framing line exceeds its limit")));
        }
        bytes.extend_from_slice(&input[..count]);
        Pin::new(&mut *reader).consume(count);
        if newline.is_some() {
            return Poll::Ready(if bytes.ends_with(b"\r\n") {
                Ok(())
            } else {
                Err(bad("HTTP/1.1 requires CRLF"))
            });
        }
    }
}

struct ResponseHead {
    status: StatusCode,
    phase: Phase,
    keep_alive: bool,
}

fn parse_response(head: &[u8], head_only: bool) -> io::Result<ResponseHead> {
    let mut lines = head
        .split(|byte| *byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line));
    let mut status_line = lines
        .next()
        .unwrap_or_default()
        .splitn(3, |byte| *byte == b' ');
    let version = status_line.next().unwrap_or_default();
    if !matches!(version, b"HTTP/1.1" | b"HTTP/1.0") {
        return Err(bad("invalid HTTP/1.x response version"));
    }
    let status = StatusCode::from_bytes(status_line.next().unwrap_or_default())
        .map_err(|_| bad("invalid HTTP/1.1 response status"))?;
    let mut length = None;
    let mut chunked = false;
    let mut close = false;
    let mut keep_alive = version == b"HTTP/1.1";
    for line in lines.take_while(|line| !line.is_empty()) {
        let split = line
            .iter()
            .position(|byte| *byte == b':')
            .ok_or_else(|| bad("malformed HTTP/1.1 header"))?;
        let name = http::header::HeaderName::from_bytes(&line[..split])
            .map_err(|_| bad("invalid HTTP/1.1 header name"))?;
        let values = line[split + 1..]
            .split(|byte| *byte == b',')
            .map(|value| value.trim_ascii());
        match name {
            http::header::CONTENT_LENGTH => {
                for value in values {
                    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                        return Err(bad("invalid HTTP/1.1 Content-Length"));
                    }
                    let n = std::str::from_utf8(value)
                        .unwrap()
                        .parse::<u64>()
                        .map_err(|_| bad("HTTP/1.1 Content-Length overflow"))?;
                    if length.replace(n).is_some_and(|old| old != n) {
                        return Err(bad("conflicting HTTP/1.1 Content-Length values"));
                    }
                }
            }
            http::header::TRANSFER_ENCODING => {
                for value in values {
                    if chunked || !value.eq_ignore_ascii_case(b"chunked") || version != b"HTTP/1.1"
                    {
                        return Err(bad("unsupported HTTP/1.1 Transfer-Encoding"));
                    }
                    chunked = true;
                }
            }
            http::header::CONNECTION => {
                for value in values {
                    close |= value.eq_ignore_ascii_case(b"close");
                    keep_alive |= value.eq_ignore_ascii_case(b"keep-alive");
                }
            }
            _ => {}
        }
    }
    let phase = if head_only
        || status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
    {
        Phase::Eof
    } else if chunked {
        if length.is_some() {
            return Err(bad("conflicting HTTP/1.1 response framing"));
        }
        Phase::ChunkSize
    } else if let Some(length) = length {
        Phase::Fixed(length)
    } else {
        Phase::UntilClose
    };
    let keep_alive = keep_alive && !close && !matches!(phase, Phase::UntilClose);
    Ok(ResponseHead {
        status,
        phase,
        keep_alive,
    })
}

fn bad(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn unexpected_eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "truncated HTTP/1.1 response")
}
