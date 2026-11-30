//! Client-side XTLS Vision framing over a TLS 1.3 connection.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::client::TlsStream;
use crate::outbound::{tls_io::TlsIo, Stream};

const CONTINUE: u8 = 0;
const END: u8 = 1;
const DIRECT: u8 = 2;
const FRAME_BYTES: usize = 16 * 1024;

/// Limit the TLS reader to one record at a time so rustls cannot buffer the
/// next, raw packet before the Vision decoder sees a Direct command.
pub(super) struct RecordStream<S> {
    inner: S,
    header: [u8; 5],
    read: usize,
    sent: usize,
    body: usize,
}

impl<S> RecordStream<S> {
    pub(super) fn new(inner: S) -> Self {
        Self { inner, header: [0; 5], read: 0, sent: 0, body: 0 }
    }
}

fn poll_limited(
    reader: &mut (impl AsyncRead + Unpin),
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
    limit: usize,
) -> Poll<io::Result<usize>> {
    let mut dest = buf.take(limit);
    ready!(Pin::new(reader).poll_read(cx, &mut dest))?;
    let read = dest.filled().len();
    // `take` borrowed the unfilled portion of `buf`. The underlying reader
    // initialized exactly the bytes it reports as filled.
    unsafe { buf.assume_init(read) };
    buf.advance(read);
    Poll::Ready(Ok(read))
}

fn truncated() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "truncated VLESS Vision stream")
}

impl<S: AsyncRead + Unpin> AsyncRead for RecordStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 { return Poll::Ready(Ok(())); }
        let this = self.as_mut().get_mut();
        if this.body != 0 {
            let read = ready!(poll_limited(&mut this.inner, cx, buf, this.body))?;
            if read == 0 { return Poll::Ready(Err(truncated())); }
            this.body -= read;
            return Poll::Ready(Ok(()));
        }
        while this.read < this.header.len() {
            let mut part = ReadBuf::new(&mut this.header[this.read..]);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut part))?;
            let amount = part.filled().len();
            if amount == 0 {
                return Poll::Ready(if this.read == 0 { Ok(()) } else { Err(truncated()) });
            }
            this.read += amount;
        }
        let end = (this.sent + buf.remaining()).min(this.header.len());
        buf.put_slice(&this.header[this.sent..end]);
        this.sent = end;
        if end == this.header.len() {
            this.body = usize::from(u16::from_be_bytes([this.header[3], this.header[4]]));
            this.read = 0;
            this.sent = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RecordStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy)]
enum ReadStage {
    Response,
    Addons,
    Uuid,
    Header,
    Content,
    Padding,
    Tls,
    Direct,
}

/// Only the authenticated TLS transport can expose its underlying stream.
pub(super) trait Transport: Stream {
    fn raw(&mut self) -> &mut dyn Stream;
    fn version(&self) -> Option<rustls::ProtocolVersion>;
}

impl<S: Stream> Transport for TlsStream<RecordStream<S>> {
    fn raw(&mut self) -> &mut dyn Stream { &mut self.get_mut().0.inner }
    fn version(&self) -> Option<rustls::ProtocolVersion> { self.get_ref().1.protocol_version() }
}

impl<S: Stream> Transport for TlsIo<RecordStream<S>> {
    fn raw(&mut self) -> &mut dyn Stream { &mut self.raw_stream().inner }
    fn version(&self) -> Option<rustls::ProtocolVersion> { self.protocol_version() }
}

pub(super) struct Client<T> {
    tls: T,
    uuid: [u8; 16],
    vision: bool,
    read_stage: ReadStage,
    header: [u8; 16],
    header_read: usize,
    content: usize,
    padding: usize,
    read_command: u8,
    first_write: bool,
    write_frames: u8,
    write_command: u8,
    pending: Vec<u8>,
    sent: usize,
    write_direct: bool,
    server_hello: Vec<u8>,
    inner_tls13: bool,
}

impl<T: Transport> Client<T> {
    pub(super) fn new(tls: T, uuid: [u8; 16], vision: bool) -> io::Result<Self> {
        if tls.version() != Some(rustls::ProtocolVersion::TLSv1_3) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "VLESS Vision requires TLS 1.3"));
        }
        Ok(Self {
            tls, uuid, vision, read_stage: ReadStage::Response, header: [0; 16], header_read: 0,
            content: 0, padding: 0, read_command: CONTINUE, first_write: true, write_frames: 0,
            write_command: if vision { CONTINUE } else { END }, pending: Vec::new(), sent: 0, write_direct: false,
            server_hello: Vec::new(), inner_tls13: false,
        })
    }

    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.pending.len() {
            let n = ready!(Pin::new(&mut self.tls).poll_write(cx, &self.pending[self.sent..]))?;
            if n == 0 { return Poll::Ready(Err(io::ErrorKind::WriteZero.into())); }
            self.sent += n;
        }
        if self.write_command == DIRECT && !self.write_direct {
            ready!(Pin::new(&mut self.tls).poll_flush(cx))?;
            self.write_direct = true;
        }
        self.pending.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }

    fn observe_server_hello(&mut self, data: &[u8]) {
        const LIMIT: usize = 4096;
        if self.inner_tls13 || self.server_hello.len() >= LIMIT { return; }
        let n = data.len().min(LIMIT - self.server_hello.len());
        self.server_hello.extend_from_slice(&data[..n]);
        self.inner_tls13 = server_hello_uses_tls13(&self.server_hello);
        if self.inner_tls13 { self.server_hello.clear(); }
    }
}

impl<T: Transport> AsyncRead for Client<T> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 { return Poll::Ready(Ok(())); }
        if !this.pending.is_empty() {
            if let Poll::Ready(result) = this.poll_pending(cx) { result?; }
        }
        for _ in 0..64 {
            let read_bytes = match this.read_stage {
                ReadStage::Tls => return Pin::new(&mut this.tls).poll_read(cx, buf),
                ReadStage::Direct => return Pin::new(this.tls.raw()).poll_read(cx, buf),
                ReadStage::Content if this.content != 0 => {
                    let before = buf.filled().len();
                    let n = ready!(poll_limited(&mut this.tls, cx, buf, this.content))?;
                    if n == 0 { return Poll::Ready(Err(truncated())); }
                    this.content -= n;
                    this.observe_server_hello(&buf.filled()[before..]);
                    if this.content == 0 { this.read_stage = ReadStage::Padding; }
                    return Poll::Ready(Ok(()));
                }
                ReadStage::Content => { this.read_stage = ReadStage::Padding; continue; }
                ReadStage::Padding | ReadStage::Addons => {
                    if this.padding != 0 {
                        let mut scratch = [0u8; 512];
                        let limit = this.padding.min(scratch.len());
                        let mut part = ReadBuf::new(&mut scratch[..limit]);
                        ready!(Pin::new(&mut this.tls).poll_read(cx, &mut part))?;
                        let n = part.filled().len();
                        if n == 0 { return Poll::Ready(Err(truncated())); }
                        this.padding -= n;
                        continue;
                    }
                    this.read_stage = if matches!(this.read_stage, ReadStage::Addons) {
                        if this.vision { ReadStage::Uuid } else { ReadStage::Tls }
                    } else {
                        match this.read_command {
                            CONTINUE => ReadStage::Header,
                            END => ReadStage::Tls,
                            DIRECT => ReadStage::Direct,
                            _ => unreachable!("command validated at header"),
                        }
                    };
                    continue;
                }
                ReadStage::Response => 2,
                ReadStage::Uuid => 16,
                ReadStage::Header => 5,
            };
            let mut part = ReadBuf::new(&mut this.header[this.header_read..read_bytes]);
            ready!(Pin::new(&mut this.tls).poll_read(cx, &mut part))?;
            let n = part.filled().len();
            if n == 0 {
                return Poll::Ready(if this.header_read == 0 && !matches!(this.read_stage, ReadStage::Response) {
                    Ok(())
                } else { Err(truncated()) });
            }
            this.header_read += n;
            if this.header_read != read_bytes { continue; }
            this.header_read = 0;
            this.read_stage = match this.read_stage {
                ReadStage::Response if this.header[0] == 0 => {
                    this.padding = usize::from(this.header[1]);
                    ReadStage::Addons
                }
                ReadStage::Uuid if this.header == this.uuid => ReadStage::Header,
                ReadStage::Header if this.header[0] <= DIRECT => {
                    this.read_command = this.header[0];
                    this.content = usize::from(u16::from_be_bytes([this.header[1], this.header[2]]));
                    this.padding = usize::from(u16::from_be_bytes([this.header[3], this.header[4]]));
                    ReadStage::Content
                }
                _ => return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "invalid VLESS Vision frame"))),
            };
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<T: Transport> AsyncWrite for Client<T> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx))?;
        if this.write_direct { return Pin::new(this.tls.raw()).poll_write(cx, data); }
        if this.write_command == END { return Pin::new(&mut this.tls).poll_write(cx, data); }
        if data.is_empty() { return Poll::Ready(Ok(0)); }
        let n = data.len().min(FRAME_BYTES);
        let data = &data[..n];
        let tls_handshake = data.starts_with(&[0x16, 0x03]);
        let direct = this.inner_tls13 && complete_application_records(data);
        let finish = this.first_write && !tls_handshake || this.write_frames >= 7;
        let command = if direct { DIRECT } else if finish { END } else { CONTINUE };
        let padding = if tls_handshake && n < 900 { 900 - n + rand::thread_rng().gen_range(0..128) }
            else { rand::thread_rng().gen_range(0..128) };
        if this.first_write {
            this.pending.extend_from_slice(&this.uuid);
            this.first_write = false;
        }
        this.pending.push(command);
        this.pending.extend_from_slice(&(n as u16).to_be_bytes());
        this.pending.extend_from_slice(&(padding as u16).to_be_bytes());
        this.pending.extend_from_slice(data);
        this.pending.resize(this.pending.len() + padding, 0);
        this.write_frames = this.write_frames.saturating_add(1);
        this.write_command = command;
        if let Poll::Ready(result) = this.poll_pending(cx) { result?; }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx))?;
        if this.write_direct { Pin::new(this.tls.raw()).poll_flush(cx) }
        else { Pin::new(&mut this.tls).poll_flush(cx) }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        let this = self.get_mut();
        if this.write_direct { Pin::new(this.tls.raw()).poll_shutdown(cx) }
        else { Pin::new(&mut this.tls).poll_shutdown(cx) }
    }
}

fn complete_application_records(mut bytes: &[u8]) -> bool {
    if bytes.is_empty() { return false; }
    while !bytes.is_empty() {
        if bytes.len() < 5 || !bytes.starts_with(&[0x17, 0x03, 0x03]) { return false; }
        let n = usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
        let Some(rest) = bytes.get(5 + n..) else { return false };
        bytes = rest;
    }
    true
}

fn server_hello_uses_tls13(bytes: &[u8]) -> bool {
    fn parse(bytes: &[u8]) -> Option<bool> {
        if !bytes.starts_with(&[0x16, 0x03, 0x03]) || *bytes.get(5)? != 2 { return None; }
        let record_len = usize::from(u16::from_be_bytes(bytes.get(3..5)?.try_into().ok()?));
        let record = bytes.get(5..5 + record_len)?;
        let session_len = usize::from(*record.get(38)?);
        let cipher_pos = 39 + session_len;
        let cipher = u16::from_be_bytes(record.get(cipher_pos..cipher_pos+2)?.try_into().ok()?);
        if !matches!(cipher, 0x1301..=0x1304) { return None; }
        let ext_pos = cipher_pos + 3;
        let ext_len = usize::from(u16::from_be_bytes(record.get(ext_pos..ext_pos+2)?.try_into().ok()?));
        let mut extensions = record.get(ext_pos+2..ext_pos+2+ext_len)?;
        while !extensions.is_empty() {
            let header = extensions.get(..4)?;
            let n = usize::from(u16::from_be_bytes([header[2], header[3]]));
            let data = extensions.get(4..4+n)?;
            if header[..2] == [0, 43] { return Some(data == [3, 4]); }
            extensions = extensions.get(4+n..)?;
        }
        None
    }
    parse(bytes).unwrap_or(false)
}
