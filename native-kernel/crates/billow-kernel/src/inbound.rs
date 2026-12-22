//! Mixed inbound: one TCP port that speaks SOCKS4/4a, SOCKS5 (RFC 1928, optional
//! RFC 1929 username/password), HTTP CONNECT and HTTP forwarding on one listener.
//!
//! Either way the handshake ends in a [`Request`] that the engine evaluates
//! against the rule set before dialling (DIRECT) or refusing (REJECT). SOCKS5
//! `UDP ASSOCIATE` is accepted as well: the engine answers with its relay
//! socket and forwards each datagram through the same rules.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Upper bound for the inbound handshake, independent of the host size limit.
const MAX_HANDSHAKE_BYTES: usize = 8 * 1024;
/// Maximum host/authority length accepted in a request line.
pub const MAX_HOST_BYTES: usize = 255;

/// What the client asked for before the reply is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub host: String,
    pub port: u16,
    pub protocol: Protocol,
    pub command: Command,
    /// HTTP request headers (lowercased names), empty for SOCKS.
    pub headers: Vec<(String, String)>,
    pub(crate) http_forward: Option<HttpForward>,
    pub(crate) auth_user: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HttpForwardBody {
    Fixed(u64),
    Chunked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpForward {
    pub head: String,
    pub body: HttpForwardBody,
    pub expect_continue: bool,
}

impl HttpForward {
    pub(crate) fn expects_body(&self) -> bool {
        matches!(self.body, HttpForwardBody::Fixed(1..) | HttpForwardBody::Chunked)
    }
}

/// The inbound command of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// TCP CONNECT (the only command HTTP CONNECT maps to).
    Connect,
    /// SOCKS5 `UDP ASSOCIATE`; `host`/`port` are the client's hint, usually
    /// `0.0.0.0:0`.
    UdpAssociate,
}

impl Request {
    pub fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Socks4,
    Socks5,
    HttpConnect,
    HttpForward,
    Forward,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Socks4 => "socks4",
            Protocol::Socks5 => "socks5",
            Protocol::HttpConnect => "http-connect",
            Protocol::HttpForward => "http-forward",
            Protocol::Forward => "tunnel",
        }
    }
}

/// Handshake failure. `status` is what the engine maps to the reply the
/// client receives and `code` is a stable metric/log tag.
/// Credentials accepted on the mixed inbound (global `authentication` or a
/// listener-level `users` list). `None` means no authentication is configured.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InboundAuth {
    pub users: Vec<(String, String)>,
}

impl InboundAuth {
    pub fn none() -> Self {
        InboundAuth { users: Vec::new() }
    }

    pub fn is_enabled(&self) -> bool {
        !self.users.is_empty()
    }

    pub(crate) fn still_accepts_user(&self, user: &str, original: &Self) -> bool {
        // The handshake records the username. If it has multiple configured
        // passwords, keep the relay only while all possible matches are valid.
        let mut credentials = original.users.iter().filter(|(name, _)| name == user).peekable();
        credentials.peek().is_some() && credentials.all(|entry| self.users.contains(entry))
    }

    fn accepts(&self, username: &[u8], password: &[u8]) -> bool {
        self.users
            .iter()
            .any(|(u, p)| u.as_bytes() == username && p.as_bytes() == password)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    #[error("client closed during handshake")]
    Closed,
    #[error("SOCKS4: {0}")]
    Socks4(&'static str),
    #[error("SOCKS5: unsupported request {0}")]
    SocksUnsupported(&'static str),
    #[error("SOCKS5: no acceptable authentication method offered")]
    SocksAuthRequired,
    #[error("SOCKS5: username/password authentication failed")]
    SocksAuthFailed,
    #[error("unsupported first byte on this listener: 0x{0:02x}")]
    UnknownProtocol(u8),
    #[error("unsupported protocol: {0}")]
    UnsupportedProtocol(String),
    #[error("bad HTTP request: {0}")]
    BadHttp(&'static str),
    #[error("HTTP expectation failed")]
    ExpectationFailed,
    #[error("host name exceeds {MAX_HOST_BYTES} bytes")]
    HostTooLong,
    #[error("handshake exceeded {MAX_HANDSHAKE_BYTES} bytes or its deadline")]
    TooLarge,
    #[error("I/O error: {0}")]
    Io(io::Error),
}

impl HandshakeError {
    /// Stable tag for logs/metrics.
    pub fn code(&self) -> &'static str {
        match self {
            HandshakeError::Closed => "closed",
            HandshakeError::Socks4(_) => "socks4_handshake",
            HandshakeError::SocksUnsupported(_) => "socks_unsupported",
            HandshakeError::SocksAuthRequired => "socks_auth_required",
            HandshakeError::SocksAuthFailed => "socks_auth_failed",
            HandshakeError::UnknownProtocol(_) => "unknown_protocol",
            HandshakeError::UnsupportedProtocol(_) => "unsupported_protocol",
            HandshakeError::BadHttp(_) => "bad_http",
            HandshakeError::ExpectationFailed => "expectation_failed",
            HandshakeError::HostTooLong => "host_too_long",
            HandshakeError::TooLarge => "handshake_too_large",
            HandshakeError::Io(_) => "io",
        }
    }
}

impl From<io::Error> for HandshakeError {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            HandshakeError::Closed
        } else {
            HandshakeError::Io(e)
        }
    }
}

/// SOCKS5 reply code for a handshake/outbound failure.
pub fn socks_reply_code(err: &HandshakeError) -> u8 {
    match err {
        HandshakeError::SocksUnsupported("command") => 0x07,
        HandshakeError::SocksUnsupported(_) => 0x08,
        HandshakeError::SocksAuthRequired => 0x07,
        HandshakeError::SocksAuthFailed => 0x01,
        HandshakeError::UnknownProtocol(_)
        | HandshakeError::UnsupportedProtocol(_)
        | HandshakeError::BadHttp(_)
        | HandshakeError::ExpectationFailed => 0x07,
        _ => 0x01,
    }
}

/// Read the request without writing any bytes yet (no inbound authentication).
pub async fn accept_request<S>(stream: &mut S) -> Result<Request, HandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    accept_request_with_auth(stream, &InboundAuth::none()).await
}

/// Like [`accept_request`], enforcing SOCKS5 username/password when `auth`
/// lists users. HTTP CONNECT authentication is checked by the engine after
/// the head is parsed (it needs the `Proxy-Authorization` header).
pub async fn accept_request_with_auth<S>(
    stream: &mut S,
    auth: &InboundAuth,
) -> Result<Request, HandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    accept_filtered_request(stream, auth, true, true).await
}

pub(crate) async fn accept_filtered_request<S>(
    stream: &mut S,
    auth: &InboundAuth,
    socks: bool,
    http: bool,
) -> Result<Request, HandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut first = [0u8; 1];
    if stream.read(&mut first).await? == 0 {
        return Err(HandshakeError::Closed);
    }
    if socks {
        match first[0] {
            4 => return socks4_request(stream, auth).await,
            5 => return socks5_request(stream, auth).await,
            _ => {}
        }
    }
    if http && first[0].is_ascii_uppercase() {
        match http_request(stream, first[0]).await {
            Err(HandshakeError::UnsupportedProtocol(method)) => {
                stream
                    .write_all(http_error("405 Method Not Allowed").as_bytes())
                    .await?;
                let _ = stream.flush().await;
                Err(HandshakeError::UnsupportedProtocol(method))
            }
            Err(HandshakeError::ExpectationFailed) => {
                let _ = stream
                    .write_all(http_error("417 Expectation Failed").as_bytes())
                    .await;
                let _ = stream.flush().await;
                Err(HandshakeError::ExpectationFailed)
            }
            Err(error @ (HandshakeError::BadHttp(_) | HandshakeError::HostTooLong)) => {
                let _ = stream.write_all(http_error("400 Bad Request").as_bytes()).await;
                let _ = stream.flush().await;
                Err(error)
            }
            other => other,
        }
    } else {
        Err(HandshakeError::UnknownProtocol(first[0]))
    }
}

/// Reply to a SOCKS5 `UDP ASSOCIATE` with the relay socket the client must
/// send its datagrams to.
pub async fn reply_udp_associate<S>(stream: &mut S, relay: std::net::SocketAddr) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut reply = vec![0x05, 0x00, 0x00];
    match relay.ip() {
        std::net::IpAddr::V4(v4) => {
            reply.push(0x01);
            reply.extend_from_slice(&v4.octets());
        }
        std::net::IpAddr::V6(v6) => {
            reply.push(0x04);
            reply.extend_from_slice(&v6.octets());
        }
    }
    reply.extend_from_slice(&relay.port().to_be_bytes());
    stream.write_all(&reply).await
}

/// Reply success and return the stream positioned at the tunnel payload.
pub async fn reply_success<S>(stream: &mut S, request: &Request) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    match request.protocol {
        // SOCKS4 acknowledges the handshake before routing, as Mihomo does.
        Protocol::Socks4 | Protocol::Forward | Protocol::HttpForward => Ok(()),
        Protocol::Socks5 => {
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
        }
        Protocol::HttpConnect => {
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: billow-kernel\r\n\r\n")
                .await
        }
    }
}

/// Extract a verified user for routing when the listener requires authentication.
pub(crate) fn http_auth_user(request: &Request, auth: &InboundAuth) -> Result<Option<String>, ()> {
    if !auth.is_enabled() {
        return Ok(None);
    }
    let value = request
        .headers
        .iter()
        .find(|(name, _)| name == "proxy-authorization")
        .map(|(_, value)| value)
        .ok_or(())?;
    let token = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))
        .ok_or(())?;
    let decoded = base64_decode(token.trim()).ok_or(())?;
    let at = decoded.iter().position(|b| *b == b':').ok_or(())?;
    let (user, pass) = (&decoded[..at], &decoded[at + 1..]);
    if !auth.accepts(user, pass) {
        return Err(());
    }
    Ok(Some(String::from_utf8_lossy(user).into_owned()))
}

/// Reply `407 Proxy Authentication Required` for an unauthenticated CONNECT and close.
pub async fn reply_http_auth_required<S>(stream: &mut S)
where
    S: AsyncWrite + Unpin,
{
    let _ = stream
        .write_all(
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"billow\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
    let _ = stream.shutdown().await;
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn value(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a') as u32 + 26),
            b'0'..=b'9' => Some((c - b'0') as u32 + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|c| *c != b'\r' && *c != b'\n')
        .collect();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().rev().take_while(|c| **c == b'=').count();
        if pad > 2 {
            return None;
        }
        let mut triple = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            let v = if *c == b'=' { 0 } else { value(*c)? };
            triple |= v << (18 - 6 * i);
        }
        out.push((triple >> 16) as u8);
        if pad < 2 {
            out.push((triple >> 8) as u8);
        }
        if pad < 1 {
            out.push(triple as u8);
        }
    }
    Some(out)
}

pub async fn reply_failure<S>(stream: &mut S, protocol: Protocol, code: u8)
where
    S: AsyncWrite + Unpin,
{
    match protocol {
        Protocol::Socks4 | Protocol::Forward => {}
        Protocol::Socks5 => {
            let _ = stream
                .write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
        }
        Protocol::HttpConnect | Protocol::HttpForward => {
            let status = if code == 0x07 {
                "403 Forbidden"
            } else {
                "502 Bad Gateway"
            };
            let _ = stream.write_all(http_error(status).as_bytes()).await;
        }
    }
    let _ = stream.shutdown().await;
}

fn http_error(status: &str) -> String {
    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nProxy-Agent: billow-kernel\r\nConnection: close\r\n\r\n")
}

/// SOCKS4 fields are NUL-terminated. Read only through the terminator:
/// clients may pipeline tunnel data in the same packet as the handshake.
async fn socks4_field<S: AsyncRead + Unpin>(stream: &mut S) -> Result<String, HandshakeError> {
    let mut field = Vec::new();
    loop {
        match stream.read_u8().await? {
            0 => return String::from_utf8(field).map_err(|_| HandshakeError::Socks4("invalid UTF-8 field")),
            _ if field.len() == 256 => return Err(HandshakeError::Socks4("field exceeds 256 bytes")),
            byte => field.push(byte),
        }
    }
}

async fn socks4_request<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    auth: &InboundAuth,
) -> Result<Request, HandshakeError> {
    // First byte (version) is consumed by the listener. The response echoes
    // the original port and IPv4 address, including the SOCKS4a sentinel.
    let mut frame = [0u8; 8];
    stream.read_exact(&mut frame[1..]).await?;
    if frame[1] != 1 {
        return Err(HandshakeError::Socks4("unsupported command"));
    }
    let port = u16::from_be_bytes([frame[2], frame[3]]);
    let ip = std::net::Ipv4Addr::new(frame[4], frame[5], frame[6], frame[7]);
    let user = socks4_field(stream).await?;
    let domain = if matches!(ip.octets(), [0, 0, 0, 1..=255]) {
        socks4_field(stream).await?
    } else {
        String::new()
    };
    // SOCKS4 has no password field. A configured account must explicitly
    // accept an empty password for its USERID to authenticate.
    let granted = !auth.is_enabled() || auth.accepts(user.as_bytes(), b"");
    frame[1] = if granted { 90 } else { 93 };
    stream.write_all(&frame).await?;
    if !granted {
        return Err(HandshakeError::Socks4("USERID authentication failed"));
    }
    Ok(Request {
        host: if domain.is_empty() { ip.to_string() } else { domain },
        port,
        protocol: Protocol::Socks4,
        command: Command::Connect,
        headers: Vec::new(),
        http_forward: None,
        auth_user: (!user.is_empty()).then_some(user),
    })
}

async fn socks5_request<S>(stream: &mut S, auth: &InboundAuth) -> Result<Request, HandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // `first` was the version byte; the method count follows.
    let mut head = [0u8; 1];
    stream.read_exact(&mut head).await?;
    let n_methods = head[0] as usize;
    if n_methods == 0 {
        return Err(HandshakeError::SocksAuthRequired);
    }
    let mut methods = vec![0u8; n_methods];
    stream.read_exact(&mut methods).await?;
    let auth_user = if auth.is_enabled() {
        if !methods.contains(&0x02) {
            let _ = stream.write_all(&[0x05, 0xff]).await;
            return Err(HandshakeError::SocksAuthRequired);
        }
        stream.write_all(&[0x05, 0x02]).await?;
        Some(socks5_authenticate(stream, auth).await?)
    } else {
        if !methods.contains(&0x00) {
            // No-auth is the only method this listener offers.
            let _ = stream.write_all(&[0x05, 0xff]).await;
            return Err(HandshakeError::SocksAuthRequired);
        }
        stream.write_all(&[0x05, 0x00]).await?;
        None
    };

    let mut request = [0u8; 4];
    stream.read_exact(&mut request).await?;
    if request[0] != 0x05 {
        return Err(HandshakeError::SocksUnsupported("version"));
    }
    // Read the complete request before returning a refusal. Closing with
    // unread request bytes can reset the socket and discard the reply.
    let host = read_socks_address(stream, request[3]).await?;
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    let command = match request[1] {
        0x01 => Command::Connect,
        0x03 => Command::UdpAssociate,
        _ => {
            // BIND and unknown commands are refused with the SOCKS5 "command
            // not supported" reply instead of a silent close.
            let _ = stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(HandshakeError::SocksUnsupported("command"));
        }
    };
    Ok(Request {
        host,
        port: u16::from_be_bytes(port),
        protocol: Protocol::Socks5,
        command,
        headers: Vec::new(),
        http_forward: None,
        auth_user,
    })
}

/// RFC 1929 username/password sub-negotiation.
async fn socks5_authenticate<S>(stream: &mut S, auth: &InboundAuth) -> Result<String, HandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut version = [0u8; 1];
    stream.read_exact(&mut version).await?;
    if version[0] != 0x01 {
        let _ = stream.write_all(&[0x01, 0x01]).await;
        return Err(HandshakeError::SocksAuthFailed);
    }
    let mut len = [0u8; 1];
    stream.read_exact(&mut len).await?;
    let mut username = vec![0u8; len[0] as usize];
    stream.read_exact(&mut username).await?;
    stream.read_exact(&mut len).await?;
    let mut password = vec![0u8; len[0] as usize];
    stream.read_exact(&mut password).await?;
    let ok = len[0] > 0 && auth.accepts(&username, &password);
    let _ = stream
        .write_all(&[0x01, if ok { 0x00 } else { 0x01 }])
        .await;
    if ok {
        Ok(String::from_utf8_lossy(&username).into_owned())
    } else {
        Err(HandshakeError::SocksAuthFailed)
    }
}

async fn read_socks_address<S>(stream: &mut S, atyp: u8) -> Result<String, HandshakeError>
where
    S: AsyncRead + Unpin,
{
    match atyp {
        0x01 => {
            let mut addr = [0u8; 4];
            stream.read_exact(&mut addr).await?;
            Ok(std::net::Ipv4Addr::from(addr).to_string())
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let len = len[0] as usize;
            if len == 0 || len > MAX_HOST_BYTES {
                return Err(HandshakeError::HostTooLong);
            }
            let mut name = vec![0u8; len];
            stream.read_exact(&mut name).await?;
            let name = std::str::from_utf8(&name)
                .map_err(|_| HandshakeError::BadHttp("non-UTF-8 host"))?;
            Ok(name.to_ascii_lowercase())
        }
        0x04 => {
            let mut addr = [0u8; 16];
            stream.read_exact(&mut addr).await?;
            Ok(std::net::Ipv6Addr::from(addr).to_string())
        }
        _ => Err(HandshakeError::SocksUnsupported("address type")),
    }
}

async fn http_request<S>(stream: &mut S, first: u8) -> Result<Request, HandshakeError>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = vec![first];
    let mut byte = [0u8; 1];
    // Find the end of the header block, bounding both count and size.
    loop {
        if buffer.len() > MAX_HANDSHAKE_BYTES {
            return Err(HandshakeError::TooLarge);
        }
        if buffer.ends_with(b"\r\n\r\n") {
            break;
        }
        if buffer.ends_with(b"\n\n") {
            break;
        }
        if stream.read(&mut byte).await? == 0 {
            return Err(HandshakeError::Closed);
        }
        buffer.push(byte[0]);
    }
    let text =
        std::str::from_utf8(&buffer).map_err(|_| HandshakeError::BadHttp("non-UTF-8 request"))?;
    let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r'));
    let request_line = lines
        .next()
        .ok_or(HandshakeError::BadHttp("empty request"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts
        .next()
        .ok_or(HandshakeError::BadHttp("missing target"))?;
    let version = parts
        .next()
        .ok_or(HandshakeError::BadHttp("missing version"))?;
    if parts.next().is_some() {
        return Err(HandshakeError::BadHttp("extra tokens in request line"));
    }
    if !version.starts_with("HTTP/1.") {
        return Err(HandshakeError::BadHttp("not HTTP/1.x"));
    }
    if !lines.all(|l| !l.contains('\0')) {
        return Err(HandshakeError::BadHttp("NUL byte in header"));
    }
    let headers: Vec<_> = text
        .split('\n')
        .skip(1)
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty())
        .filter_map(|l| l.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_string()))
        .collect();
    let (host, port, protocol, http_forward) = if method == "CONNECT" {
        let (host, port) = parse_authority(target)?;
        (host, port, Protocol::HttpConnect, None)
    } else {
        let (host, port, forward) = parse_http_forward(method, target, &headers)?;
        (host, port, Protocol::HttpForward, Some(forward))
    };
    Ok(Request {
        host,
        port,
        protocol,
        command: Command::Connect,
        headers,
        http_forward,
        auth_user: None,
    })
}

fn parse_http_forward(
    method: &str,
    target: &str,
    headers: &[(String, String)],
) -> Result<(String, u16, HttpForward), HandshakeError> {
    use std::fmt::Write as _;

    let method = http::Method::from_bytes(method.as_bytes())
        .map_err(|_| HandshakeError::BadHttp("invalid method"))?;
    let uri = target.parse::<http::Uri>()
        .map_err(|_| HandshakeError::BadHttp("invalid request target"))?;
    let Some(authority) = uri
        .authority()
        .filter(|_| uri.scheme_str().is_some_and(|scheme| scheme.eq_ignore_ascii_case("http")))
    else {
        return Err(HandshakeError::BadHttp("forward requests need an absolute http:// URI"));
    };
    if authority.as_str().contains('@') {
        return Err(HandshakeError::BadHttp("userinfo in request target"));
    }
    let authority_host = authority.host();
    let host = authority_host.trim_matches(['[', ']']);
    if host.is_empty() || host.len() > MAX_HOST_BYTES {
        return Err(HandshakeError::HostTooLong);
    }
    let port = if authority.as_str().len() == authority_host.len() {
        80
    } else {
        authority.port_u16().filter(|&port| port != 0)
            .ok_or(HandshakeError::BadHttp("port must be 1..=65535"))?
    };
    let connection_fields: Vec<_> = headers.iter()
        .filter(|(name, _)| matches!(name.as_str(), "connection" | "proxy-connection"))
        .flat_map(|(_, value)| value.split(',').map(str::trim))
        .collect();
    let mut body_len = None;
    let mut chunked = false;
    let mut expect_continue = false;
    let path = uri.path_and_query().map_or("/", http::uri::PathAndQuery::as_str);
    let path = if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\n");
    for (name, value) in headers {
        if name == "transfer-encoding" {
            if chunked {
                return Err(HandshakeError::BadHttp("duplicate Transfer-Encoding"));
            }
            if !value.eq_ignore_ascii_case("chunked") {
                return Err(HandshakeError::BadHttp("unsupported Transfer-Encoding"));
            }
            chunked = true;
            continue;
        }
        if name == "content-length" {
            let size = (!value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| value.parse::<u64>().ok()).flatten()
                .ok_or(HandshakeError::BadHttp("invalid Content-Length"))?;
            if body_len.replace(size).is_some() {
                return Err(HandshakeError::BadHttp("duplicate Content-Length"));
            }
            continue;
        }
        if name == "expect" {
            if !value.eq_ignore_ascii_case("100-continue") {
                return Err(HandshakeError::ExpectationFailed);
            }
            expect_continue = true;
            continue;
        }
        if matches!(name.as_str(), "host" | "connection" | "proxy-connection" |
            "proxy-authorization" | "proxy-authenticate" | "keep-alive" | "te" | "trailer" | "upgrade")
            || name.starts_with("proxy-")
            || connection_fields.iter().any(|field| field.eq_ignore_ascii_case(name))
        {
            continue;
        }
        http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| HandshakeError::BadHttp("invalid header name"))?;
        http::HeaderValue::from_str(value)
            .map_err(|_| HandshakeError::BadHttp("invalid header value"))?;
        write!(head, "{name}: {value}\r\n").expect("write to String");
    }
    if chunked && body_len.is_some() {
        return Err(HandshakeError::BadHttp("conflicting Transfer-Encoding and Content-Length"));
    }
    let body = if chunked {
        head.push_str("Transfer-Encoding: chunked\r\n");
        HttpForwardBody::Chunked
    } else {
        if let Some(size) = body_len {
            write!(head, "Content-Length: {size}\r\n").expect("write to String");
        }
        HttpForwardBody::Fixed(body_len.unwrap_or_default())
    };
    head.push_str("Connection: close\r\n\r\n");
    Ok((host.to_ascii_lowercase(), port, HttpForward {
        head,
        body,
        expect_continue,
    }))
}

pub(crate) fn parse_authority(target: &str) -> Result<(String, u16), HandshakeError> {
    let (host, port) = if let Some(rest) = target.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or(HandshakeError::BadHttp("unterminated IPv6 literal"))?;
        let port = tail
            .strip_prefix(':')
            .ok_or(HandshakeError::BadHttp("missing port"))?;
        (host.to_string(), port)
    } else {
        let (host, port) = target
            .rsplit_once(':')
            .ok_or(HandshakeError::BadHttp("authority needs host:port"))?;
        if host.contains(':') {
            return Err(HandshakeError::BadHttp("IPv6 literal must be bracketed"));
        }
        (host.to_string(), port)
    };
    if host.is_empty() || host.len() > MAX_HOST_BYTES {
        return Err(HandshakeError::HostTooLong);
    }
    if host
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '/')
    {
        return Err(HandshakeError::BadHttp("invalid host"));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| HandshakeError::BadHttp("invalid port"))?;
    if port == 0 {
        return Err(HandshakeError::BadHttp("port must be 1..=65535"));
    }
    Ok((host.to_ascii_lowercase(), port))
}

#[cfg(test)]
mod socks4_tests {
    use super::*;

    #[tokio::test]
    async fn reads_bounded_fields_without_consuming_the_next_byte() {
        let mut bytes = vec![b'x'; 256];
        bytes.extend_from_slice(b"\0data");
        let mut stream = &bytes[..];
        assert_eq!(socks4_field(&mut stream).await.unwrap().len(), 256);
        assert_eq!(stream, b"data");
        bytes[256] = b'x';
        assert!(matches!(socks4_field(&mut &bytes[..]).await, Err(HandshakeError::Socks4(_))));
        assert!(matches!(socks4_field(&mut &b"partial"[..]).await, Err(HandshakeError::Closed)));
    }
}

#[cfg(test)]
mod http_forward_tests {
    use super::*;

    #[test]
    fn parses_case_insensitive_scheme_chunked_expect_and_hop_headers() {
        let headers = vec![
            ("host".into(), "ignored.test".into()),
            ("transfer-encoding".into(), "CHUNKED".into()),
            ("expect".into(), "100-Continue".into()),
            ("proxy-agent".into(), "custom".into()),
            ("connection".into(), "X-Custom-Hop".into()),
            ("x-custom-hop".into(), "drop".into()),
            ("x-app".into(), "keep".into()),
        ];
        let (host, port, forward) =
            parse_http_forward("POST", "HTTP://Example.COM:8080/upload?x=1", &headers).unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 8080);
        assert_eq!(forward.body, HttpForwardBody::Chunked);
        assert!(forward.expect_continue);
        assert!(forward.expects_body());
        assert_eq!(
            forward.head,
            "POST /upload?x=1 HTTP/1.1\r\nHost: Example.COM:8080\r\nx-app: keep\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn rejects_conflicting_framing_and_unsupported_expect() {
        let conflicting = vec![
            ("content-length".into(), "5".into()),
            ("transfer-encoding".into(), "chunked".into()),
        ];
        assert!(matches!(
            parse_http_forward("POST", "http://example.com/", &conflicting),
            Err(HandshakeError::BadHttp(_))
        ));

        let bad_te = vec![("transfer-encoding".into(), "gzip".into())];
        assert!(matches!(
            parse_http_forward("POST", "http://example.com/", &bad_te),
            Err(HandshakeError::BadHttp(_))
        ));

        let dup_te = vec![
            ("transfer-encoding".into(), "chunked".into()),
            ("transfer-encoding".into(), "chunked".into()),
        ];
        assert!(matches!(
            parse_http_forward("POST", "http://example.com/", &dup_te),
            Err(HandshakeError::BadHttp(_))
        ));

        let bad_expect = vec![("expect".into(), "200-ok".into())];
        assert!(matches!(
            parse_http_forward("POST", "http://example.com/", &bad_expect),
            Err(HandshakeError::ExpectationFailed)
        ));

        let zero_expect = vec![("expect".into(), "100-continue".into())];
        let (_, _, forward) =
            parse_http_forward("GET", "http://example.com/", &zero_expect).unwrap();
        assert_eq!(forward.body, HttpForwardBody::Fixed(0));
        assert!(forward.expect_continue);
        assert!(!forward.expects_body());
    }
}
