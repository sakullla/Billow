//! VLESS and VMess legacy HTTP transports. HTTP/1.1 prefixes the byte
//! stream with a request and a response head; HTTP/2 uses a PUT stream.

use std::{
    io::{self, Write},
    pin::Pin,
    task::{ready, Context, Poll},
};

use bytes::{Buf, Bytes};
use http::header;
use rand::seq::SliceRandom;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::{h2_stream::H2Tunnel, handshake, tls, BoxStream, DialError};
use crate::proxies::{H2MaskSettings, HttpMaskSettings, TlsSettings};

const MAX_HEAD: usize = 16 * 1024;

/// The configured paths represent URL paths, as in the pinned Go client.
/// Query delimiters and percent signs in a path are encoded as path data.
pub(crate) fn escape_path(path: &str) -> String {
    let mut result = String::with_capacity(path.len() + 1);
    if !path.starts_with('/') {
        result.push('/');
    }
    push_escaped_path(&mut result, path);
    result
}

pub(super) fn push_escaped_path(result: &mut String, path: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/:@&=+$,;".contains(&byte) {
            result.push(char::from(byte));
        } else {
            result.push('%');
            result.push(char::from(HEX[(byte >> 4) as usize]));
            result.push(char::from(HEX[(byte & 15) as usize]));
        }
    }
}

pub(super) async fn http(
    mut stream: BoxStream,
    server: &str,
    settings: &HttpMaskSettings,
    prefix: &[u8],
) -> Result<BoxStream, DialError> {
    let mut request = Vec::with_capacity(prefix.len() + 160);
    {
        let mut rng = rand::thread_rng();
        let path = settings.paths.choose(&mut rng).map_or("/", String::as_str);
        write!(request, "{} {path} HTTP/1.1\r\nHost: ", settings.method).unwrap();
        if let Some(value) = settings
            .headers
            .iter()
            .find(|(key, _)| *key == header::HOST)
            .and_then(|(_, values)| values.choose(&mut rng))
        {
            request.extend_from_slice(value.as_bytes());
        } else if server.contains(':') {
            write!(request, "[{server}]").unwrap();
        } else {
            request.extend_from_slice(server.as_bytes());
        }
        request.extend_from_slice(b"\r\n");
        let mut default_agent = true;
        for (name, values) in &settings.headers {
            if [
                header::HOST,
                header::CONTENT_LENGTH,
                header::TRANSFER_ENCODING,
                header::TRAILER,
            ]
            .contains(name)
            {
                continue;
            }
            let Some(value) = values.choose(&mut rng) else {
                continue;
            };
            if name == header::USER_AGENT {
                default_agent = false;
                if value.is_empty() {
                    continue;
                }
            }
            request.extend_from_slice(name.as_str().as_bytes());
            request.extend_from_slice(b": ");
            request.extend_from_slice(value.as_bytes());
            request.extend_from_slice(b"\r\n");
        }
        if default_agent {
            request.extend_from_slice(b"User-Agent: Go-http-client/1.1\r\n");
        }
    }
    write!(request, "Content-Length: {}\r\n\r\n", prefix.len()).unwrap();
    request.extend_from_slice(prefix);
    stream
        .write_all(&request)
        .await
        .map_err(|e| handshake("http transport", e))?;
    stream
        .flush()
        .await
        .map_err(|e| handshake("http transport", e))?;
    Ok(Box::new(HttpStream {
        inner: stream,
        head: Some(ResponseHead {
            remaining: MAX_HEAD,
            read_status_line: false,
            line_bytes: 0,
            last_cr: false,
        }),
        first_payload: Bytes::new(),
    }))
}

pub(super) async fn h2(
    stream: BoxStream,
    server: &str,
    settings: &H2MaskSettings,
    secure: Option<&TlsSettings>,
    tls: &tls::ClientTls,
) -> Result<BoxStream, DialError> {
    let stream: BoxStream = if let Some(secure) = secure {
        let mut secure = secure.clone();
        secure.alpn = vec!["h2".to_owned()];
        let stream = tls::wrap_stream(stream, server, &secure, tls)
            .await
            .map_err(|e| handshake("h2 tls", e))?;
        if stream
            .get_ref()
            .1
            .alpn_protocol()
            .is_some_and(|protocol| protocol != b"h2")
        {
            return Err(handshake(
                "h2 tls",
                io::Error::new(io::ErrorKind::InvalidData, "unexpected HTTP/2 ALPN"),
            ));
        }
        Box::new(stream)
    } else {
        stream
    };
    let uri = settings
        .uris
        .choose(&mut rand::thread_rng())
        .ok_or_else(|| {
            handshake(
                "h2 transport",
                io::Error::new(io::ErrorKind::InvalidInput, "no HTTP/2 authorities"),
            )
        })?;
    let request = http::Request::put(uri.clone())
        .header(header::ACCEPT_ENCODING, "identity")
        .header(header::USER_AGENT, "Go-http-client/2.0")
        .body(())
        .map_err(|e| handshake("h2 transport", io::Error::other(e)))?;
    // The transport hands the response body to the inner proxy protocol.
    let (tunnel, _) = H2Tunnel::connect(stream, request, "h2 transport")
        .await
        .map_err(|e| handshake("h2 transport", e))?;
    Ok(Box::new(tunnel))
}

struct HttpStream {
    inner: BoxStream,
    head: Option<ResponseHead>,
    first_payload: Bytes,
}

struct ResponseHead {
    remaining: usize,
    read_status_line: bool,
    line_bytes: usize,
    last_cr: bool,
}

impl ResponseHead {
    fn consume(&mut self, bytes: &[u8]) -> Option<usize> {
        for (offset, byte) in bytes.iter().copied().enumerate() {
            self.remaining -= 1;
            if byte == b'\n' {
                if self.read_status_line && self.line_bytes == usize::from(self.last_cr) {
                    return Some(offset + 1);
                }
                self.read_status_line = true;
                self.line_bytes = 0;
            } else {
                self.line_bytes += 1;
            }
            self.last_cr = byte == b'\r';
        }
        None
    }
}

impl AsyncRead for HttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        if !this.first_payload.is_empty() {
            let count = this.first_payload.len().min(output.remaining());
            output.put_slice(&this.first_payload[..count]);
            if count == this.first_payload.len() {
                this.first_payload = Bytes::new();
            } else {
                this.first_payload.advance(count);
            }
            return Poll::Ready(Ok(()));
        }
        let Some(head) = this.head.as_mut() else {
            return Pin::new(&mut this.inner).poll_read(cx, output);
        };
        let mut scratch = [0u8; 512];
        while head.remaining > 0 {
            let read_limit = head.remaining.min(scratch.len());
            let mut input = ReadBuf::new(&mut scratch[..read_limit]);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut input))?;
            let bytes = input.filled();
            if bytes.is_empty() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "HTTP transport closed before response head",
                )));
            }
            if let Some(end) = head.consume(bytes) {
                this.head = None;
                let body = &bytes[end..];
                if body.is_empty() {
                    return Pin::new(&mut this.inner).poll_read(cx, output);
                }
                let take = body.len().min(output.remaining());
                output.put_slice(&body[..take]);
                if take < body.len() {
                    this.first_payload = Bytes::copy_from_slice(&body[take..]);
                }
                return Poll::Ready(Ok(()));
            }
        }
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP transport response head too large",
        )))
    }
}

impl AsyncWrite for HttpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
