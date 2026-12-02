//! HTTP CONNECT outbound with optional Basic authentication and TLS (`tls: true`).

use std::io;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use super::{base64, connect_tcp, handshake, tls, BoxStream, DialError, DialSetup, Dialed, Target};
use crate::proxies::HttpOutbound;

use super::tls::ClientTls;

const MAX_HEAD: usize = 16 * 1024;

pub async fn dial(
    option: &HttpOutbound,
    target: &Target,
    tls: &ClientTls,
) -> Result<Dialed, DialError> {
    let tcp = connect_tcp(&option.server, option.port).await?;
    let server = tcp.peer_addr().map_err(|e| handshake("http", e))?;
    let stream = connect_stream(Box::new(tcp), option, target, tls).await?;
    Ok(Dialed { stream, server, setup: DialSetup::Fresh })
}

pub(super) async fn connect_stream(
    stream: BoxStream,
    option: &HttpOutbound,
    target: &Target,
    tls: &ClientTls,
) -> Result<BoxStream, DialError> {
    let stream: BoxStream = if option.tls {
        Box::new(
            tls::wrap_stream(stream, &option.server, &option.tls_settings, tls)
                .await
                .map_err(|e| handshake("http tls", e))?,
        )
    } else {
        stream
    };
    let mut buffered = BufReader::with_capacity(1024, stream);
    connect_request(&mut buffered, option, target)
        .await
        .map_err(|e| handshake("http", e))?;
    // A server-first protocol can send payload in the CONNECT response packet.
    if buffered.buffer().is_empty() {
        Ok(buffered.into_inner())
    } else {
        Ok(Box::new(buffered))
    }
}

async fn connect_request<S: AsyncBufRead + AsyncWrite + Unpin>(
    stream: &mut S,
    option: &HttpOutbound,
    target: &Target,
) -> io::Result<()> {
    let authority = target.authority();
    let mut request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(username) = &option.username {
        let password = option.password.as_ref().map(|p| p.expose()).unwrap_or("");
        let token = base64(format!("{}:{password}", username.expose()).as_bytes());
        request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    for (name, value) in &option.headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let mut head = Vec::new();
    let mut limited = stream.take(MAX_HEAD as u64);
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP CONNECT response head too large",
            ));
        }
        if limited.read_until(b'\n', &mut head).await? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "HTTP proxy closed without a CONNECT response",
            ));
        }
    }
    let text = String::from_utf8_lossy(&head);
    let status = text.split("\r\n").next().unwrap_or_default();
    let code = status
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok());
    match code {
        Some(200..=299) => Ok(()),
        Some(407) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("HTTP CONNECT authentication failed: {status}"),
        )),
        Some(_) => Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("HTTP CONNECT refused: {status}"),
        )),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("not an HTTP response: {status}"),
        )),
    }
}
