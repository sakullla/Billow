//! DNS-over-HTTPS transport negotiation and exchanges.
use std::io;
use std::sync::Arc;

use crate::outbound::h3;
use bytes::Bytes;
use h2::client::SendRequest;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

use super::{
    doh_request_path, restore_dns_id, ExchangeContext, NameServer, RouteStreamBox, StreamKey, StreamTarget,
    WrapStream, DNS_MAX_MESSAGE,
};

pub(super) type SessionSlot = Arc<Mutex<SessionState>>;
type Http1Stream = BufReader<RouteStreamBox>;

#[derive(Default)]
pub(super) enum SessionState {
    #[default]
    Unknown,
    Http1(Option<Http1Stream>),
    H2(Arc<H2Session>),
    H3(Arc<H3Session>),
}

enum Negotiated {
    Http1(Http1Stream),
    H2(Arc<H2Session>),
    H3(Arc<H3Session>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Http3Mode {
    Disabled,
    Prefer,
    Require,
}

impl NameServer {
    pub(super) fn http3_mode(&self) -> Http3Mode {
        if self.param("h3") == Some("true") {
            Http3Mode::Require
        } else if self.prefer_h3 {
            Http3Mode::Prefer
        } else {
            Http3Mode::Disabled
        }
    }
}

pub(super) struct H3Session(h3::Session);

impl Drop for H3Session {
    fn drop(&mut self) {
        self.0.close(0x100, "DNS session released");
    }
}

pub(super) struct H2Session {
    sender: SendRequest<Bytes>,
    driver: tokio::task::JoinHandle<Result<(), h2::Error>>,
}

impl Drop for H2Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl H2Session {
    async fn open(stream: RouteStreamBox) -> Result<Arc<Self>, String> {
        let (sender, connection) = h2::client::Builder::new()
            .max_header_list_size(64 * 1024)
            .handshake(stream)
            .await
            .map_err(|e| format!("DoH HTTP/2 handshake: {e}"))?;
        Ok(Arc::new(Self {
            sender,
            driver: tokio::spawn(connection),
        }))
    }

    async fn exchange(&self, request: http::Request<()>) -> Result<Vec<u8>, H2Error> {
        let mut sender = self.sender.clone().ready().await?;
        let (response, _) = sender.send_request(request, true)?;
        let response = response.await?;
        if response.status() != http::StatusCode::OK {
            return Err(H2Error::Response(format!(
                "DoH HTTP/2 status {}",
                response.status()
            )));
        }
        let mut stream = response.into_body();
        let mut body = Vec::new();
        while let Some(chunk) = stream.data().await {
            let chunk = chunk?;
            if chunk.len() > DNS_MAX_MESSAGE - body.len() {
                return Err(H2Error::Response("DoH HTTP/2 DNS message too large".into()));
            }
            body.extend_from_slice(&chunk);
            stream.flow_control().release_capacity(chunk.len())?;
        }
        Ok(body)
    }
}

enum H2Error {
    Transport(h2::Error),
    Response(String),
}

impl From<h2::Error> for H2Error {
    fn from(error: h2::Error) -> Self {
        Self::Transport(error)
    }
}

impl ExchangeContext {
    async fn negotiate_tcp(
        &self,
        server: &NameServer,
        target: &StreamTarget<'_>,
    ) -> Result<Negotiated, String> {
        let stream = self.stream_for(server, target).await?;
        if server.plain_http {
            return Ok(Negotiated::Http1(BufReader::new(stream)));
        }
        let settings = crate::proxies::TlsSettings {
            alpn: vec!["h2".into(), "http/1.1".into()],
            ..server.tls_settings()
        };
        let tls = crate::outbound::tls::wrap_stream(
            WrapStream(stream),
            &server.host,
            &settings,
            &self.resolver.tls,
        )
        .await
        .map_err(|e| format!("TLS to {}: {e}", server.address()))?;
        if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
            H2Session::open(Box::new(tls)).await.map(Negotiated::H2)
        } else {
            Ok(Negotiated::Http1(BufReader::new(Box::new(tls))))
        }
    }

    async fn negotiate_h3(&self, server: &NameServer, target: &StreamTarget<'_>) -> Result<Negotiated, String> {
        let (connection, endpoint) = match target {
            StreamTarget::NamedProxy(_) => {
                self.connect_quic(server, self.resolve_server(server).await?, "h3").await
            }
            StreamTarget::Rules(addr) => self.connect_quic(server, *addr, "h3").await,
            StreamTarget::Direct(addrs) | StreamTarget::Interface(_, addrs) => {
                self.connect_quic_candidates(server, addrs, "h3").await
            }
        }?;
        let session = h3::Session::open_with_settings(connection, endpoint, &[])
            .await.map_err(|error| format!("DoH HTTP/3 settings: {error}"))?;
        Ok(Negotiated::H3(Arc::new(H3Session(session))))
    }

    async fn negotiate_doh(&self, server: &NameServer, target: &StreamTarget<'_>) -> Result<Negotiated, String> {
        if server.plain_http {
            return self.negotiate_tcp(server, target).await;
        }
        match server.http3_mode() {
            Http3Mode::Disabled => self.negotiate_tcp(server, target).await,
            Http3Mode::Require => self.negotiate_h3(server, target).await,
            Http3Mode::Prefer => {
                // Only transport setup participates in the race. The winning
                // connection carries the query after the other future drops.
                let tcp = self.negotiate_tcp(server, target);
                let quic = self.negotiate_h3(server, target);
                tokio::pin!(tcp, quic);
                tokio::select! {
                    result = &mut tcp => match result { Ok(conn) => Ok(conn), Err(_) => quic.await },
                    result = &mut quic => match result { Ok(conn) => Ok(conn), Err(_) => tcp.await },
                }
            }
        }
    }

    async fn doh_connection(
        &self,
        slot: &SessionSlot,
        server: &NameServer,
        target: &StreamTarget<'_>,
    ) -> Result<(Negotiated, bool), String> {
        let mut state = slot.lock().await;
        match &mut *state {
            SessionState::H2(session) if !session.driver.is_finished() => {
                return Ok((Negotiated::H2(session.clone()), true));
            }
            SessionState::H3(session) if session.0.connection().close_reason().is_none() => {
                return Ok((Negotiated::H3(session.clone()), true));
            }
            SessionState::Http1(idle) => {
                if let Some(connection) = idle.take() {
                    return Ok((Negotiated::Http1(connection), true));
                }
                // An active HTTP/1 request owns its stream. Other requests
                // may dial concurrently while that stream is checked out.
                drop(state);
                let conn = match self.negotiate_tcp(server, target).await {
                    Err(_) if !server.plain_http && server.http3_mode() == Http3Mode::Prefer => {
                        self.negotiate_h3(server, target).await
                    }
                    result => result,
                };
                let mut state = slot.lock().await;
                if matches!(*state, SessionState::Http1(None)) {
                    match &conn {
                        Ok(Negotiated::H2(session)) => *state = SessionState::H2(session.clone()),
                        Ok(Negotiated::H3(session)) => *state = SessionState::H3(session.clone()),
                        Err(_) => *state = SessionState::Unknown,
                        _ => {}
                    }
                }
                return conn.map(|conn| (conn, false));
            }
            _ => {}
        }
        let conn = self.negotiate_doh(server, target).await?;
        *state = match &conn {
            Negotiated::H2(session) => SessionState::H2(session.clone()),
            Negotiated::H3(session) => SessionState::H3(session.clone()),
            Negotiated::Http1(_) => SessionState::Http1(None),
        };
        Ok((conn, false))
    }

    pub(super) async fn exchange_doh(
        &self,
        server: &NameServer,
        target: &StreamTarget<'_>,
        raw: &[u8],
    ) -> Result<Vec<u8>, String> {
        let authority = if server.host.contains(':') {
            format!("[{}]:{}", server.host, server.port)
        } else {
            format!("{}:{}", server.host, server.port)
        };
        let path = doh_request_path(server, raw);
        // Routed upstreams must consult the current rule/group selection for
        // each exchange. An unpooled slot releases its driver with the query.
        let key = StreamKey::for_doh(server, target);
        let poolable = key.is_some();
        let slot = key.map(|key| self.resolver.doh_sessions.shared(self.doh_generation, key))
            .unwrap_or_default();
        let mut retried = false;
        loop {
            let (conn, reused) = self.doh_connection(&slot, server, target).await?;
            let session = match conn {
                Negotiated::Http1(mut stream) => {
                    match exchange_http1(&mut stream, &authority, &path, raw, poolable).await {
                        Ok((answer, persistent)) => {
                            if poolable && persistent && stream.buffer().is_empty() {
                                let mut state = slot.lock().await;
                                if let SessionState::Http1(idle @ None) = &mut *state {
                                    *idle = Some(stream);
                                }
                            }
                            return Ok(answer);
                        }
                        Err(error) if reused && !retried && matches!(error.kind(),
                            io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset |
                            io::ErrorKind::ConnectionAborted | io::ErrorKind::BrokenPipe
                        ) => {
                            retried = true;
                            continue;
                        }
                        Err(error) => return Err(format!("DoH HTTP/1 exchange: {error}")),
                    }
                }
                Negotiated::H3(session) => {
                    let result = exchange_h3(&session.0, &authority, &path, raw).await;
                    if result.is_err() {
                        let mut state = slot.lock().await;
                        if matches!(&*state, SessionState::H3(old) if Arc::ptr_eq(old, &session)) {
                            *state = SessionState::Unknown;
                        }
                    }
                    return result;
                }
                Negotiated::H2(session) => session,
            };
            let request = http::Request::get(format!("https://{authority}{path}"))
                .version(http::Version::HTTP_2)
                .header(http::header::ACCEPT, "application/dns-message")
                .body(())
                .map_err(|e| format!("DoH HTTP/2 request: {e}"))?;
            let result = match session.exchange(request).await {
                Ok(body) => restore_dns_id(body, raw, "DoH").map_err(H2Error::Response),
                Err(error) => Err(error),
            };
            let failure = match result {
                Ok(body) => return Ok(body),
                Err(failure) => failure,
            };
            let mut state = slot.lock().await;
            if matches!(&*state, SessionState::H2(old) if Arc::ptr_eq(old, &session)) {
                *state = SessionState::Unknown;
            }
            match failure {
                H2Error::Transport(err)
                    if reused
                        && !retried
                        && (err.is_io()
                            || err.is_go_away()
                            || err.reason() == Some(h2::Reason::REFUSED_STREAM)) =>
                {
                    retried = true;
                }
                H2Error::Transport(err) => return Err(format!("DoH HTTP/2 exchange: {err}")),
                H2Error::Response(message) => return Err(message),
            }
        }
    }
}

async fn exchange_h3(session: &h3::Session, authority: &str, path: &str, raw: &[u8]) -> Result<Vec<u8>, String> {
    let (mut send, mut recv) = session
        .open_request(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", authority),
            (":path", path),
            ("accept", "application/dns-message"),
        ])
        .await
        .map_err(|e| format!("DoH HTTP/3 request: {e}"))?;
    send.finish().map_err(|e| format!("DoH HTTP/3 request: {e}"))?;
    let response = h3::read_response(&mut recv)
        .await
        .map_err(|e| format!("DoH HTTP/3 response: {e}"))?;
    if response.status != 200 {
        return Err(format!("DoH HTTP/3 status {}", response.status));
    }

    let mut body = Vec::new();
    let limit = usize::from(u16::MAX);
    while let Some((frame_type, payload)) = h3::read_frame_limited(&mut recv, limit as u64)
        .await
        .map_err(|e| format!("DoH HTTP/3 body: {e}"))?
    {
        if frame_type == 0 {
            if body.len() + payload.len() > limit {
                return Err("DoH HTTP/3 DNS message too large".to_string());
            }
            body.extend(payload);
        }
    }
    restore_dns_id(body, raw, "DoH")
}

async fn exchange_http1(
    stream: &mut Http1Stream,
    authority: &str,
    path: &str,
    raw: &[u8],
    poolable: bool,
) -> io::Result<(Vec<u8>, bool)> {
    let close = if poolable { "" } else { "Connection: close\r\n" };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nAccept: application/dns-message\r\nUser-Agent:\r\n{close}\r\n"
    );
    stream.get_mut().write_all(request.as_bytes()).await?;
    let (body, persistent) = read_http1_body(stream).await?;
    Ok((restore_dns_id(body, raw, "DoH").map_err(invalid_http1)?, persistent))
}

fn invalid_http1(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

async fn http_line(
    reader: &mut (impl AsyncBufRead + Unpin),
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    let len = reader
        .take(limit as u64 + 1)
        .read_until(b'\n', &mut line)
        .await?;
    if len > limit {
        return Err(invalid_http1("DoH HTTP line is too large"));
    }
    if !line.ends_with(b"\r\n") {
        let kind = if line.ends_with(b"\n") { io::ErrorKind::InvalidData } else { io::ErrorKind::UnexpectedEof };
        return Err(io::Error::new(kind, "incomplete DoH HTTP line"));
    }
    line.truncate(len - 2);
    Ok(line)
}

pub(crate) async fn read_http1_body(mut reader: impl AsyncBufRead + Unpin) -> io::Result<(Vec<u8>, bool)> {
    const HEAD_LIMIT: usize = 64 * 1024;
    let status = http_line(&mut reader, HEAD_LIMIT).await?;
    let mut remaining = HEAD_LIMIT - status.len() - 2;
    let status = String::from_utf8_lossy(&status);
    let mut fields = status.split_whitespace();
    let version = fields.next();
    if !matches!(version, Some("HTTP/1.0" | "HTTP/1.1")) || fields.next() != Some("200") {
        return Err(invalid_http1(format!("DoH server answered {status}")));
    }
    let mut length = None;
    let mut chunked = false;
    let mut keep_alive = false;
    let mut close = false;
    loop {
        let line = http_line(&mut reader, remaining).await?;
        if line.is_empty() {
            break;
        }
        remaining -= line.len() + 2;
        let line = String::from_utf8_lossy(&line);
        if let Some((key, value)) = line.split_once(':') {
            if key.eq_ignore_ascii_case("content-length") {
                let parsed = value.trim().parse::<usize>()
                    .map_err(|_| invalid_http1("invalid DoH Content-Length"))?;
                if length.is_some_and(|prior| prior != parsed) {
                    return Err(invalid_http1("conflicting DoH Content-Length"));
                }
                length = Some(parsed);
            } else if key.eq_ignore_ascii_case("transfer-encoding") {
                if chunked || !value.trim().eq_ignore_ascii_case("chunked") {
                    return Err(invalid_http1("unsupported DoH Transfer-Encoding"));
                }
                chunked = true;
            } else if key.eq_ignore_ascii_case("connection") {
                for token in value.split(',').map(str::trim) {
                    close |= token.eq_ignore_ascii_case("close");
                    keep_alive |= token.eq_ignore_ascii_case("keep-alive");
                }
            }
        }
    }
    let persistent = !close && (version == Some("HTTP/1.1") || keep_alive);
    let mut body = Vec::new();
    if chunked {
        if length.is_some() {
            return Err(invalid_http1("DoH response has both Transfer-Encoding and Content-Length"));
        }
        loop {
            let line = http_line(&mut reader, HEAD_LIMIT).await?;
            let line = std::str::from_utf8(&line).map_err(|_| invalid_http1("invalid DoH chunk size"))?;
            let digits = line.split(';').next().unwrap_or("").trim();
            let chunk = usize::from_str_radix(digits, 16).map_err(|_| invalid_http1("bad DoH chunk size"))?;
            if chunk == 0 {
                let mut trailers = HEAD_LIMIT;
                loop {
                    let line = http_line(&mut reader, trailers).await?;
                    if line.is_empty() {
                        return Ok((body, persistent));
                    }
                    trailers -= line.len() + 2;
                }
            }
            if chunk > DNS_MAX_MESSAGE - body.len() {
                return Err(invalid_http1("DoH DNS message too large"));
            }
            let start = body.len();
            body.resize(start + chunk, 0);
            reader.read_exact(&mut body[start..]).await?;
            let mut end = [0; 2];
            reader.read_exact(&mut end).await?;
            if end != *b"\r\n" {
                return Err(invalid_http1("invalid DoH chunk delimiter"));
            }
        }
    }
    if let Some(length) = length {
        if length > DNS_MAX_MESSAGE {
            return Err(invalid_http1("DoH DNS message too large"));
        }
        body.resize(length, 0);
        reader.read_exact(&mut body).await?;
        return Ok((body, persistent));
    }
    reader.take((DNS_MAX_MESSAGE + 1) as u64).read_to_end(&mut body).await?;
    if body.len() > DNS_MAX_MESSAGE {
        return Err(invalid_http1("DoH DNS message too large"));
    }
    Ok((body, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn http1_body_enforces_dns_wire_limit_across_body_encodings() {
        let header = |size| format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n");
        let mut largest = header(DNS_MAX_MESSAGE).into_bytes();
        largest.resize(largest.len() + DNS_MAX_MESSAGE, 0);
        assert_eq!(
            read_http1_body(largest.as_slice()).await.unwrap().0.len(),
            DNS_MAX_MESSAGE
        );

        let mut until_close = b"HTTP/1.0 200 OK\r\n\r\n".to_vec();
        until_close.resize(until_close.len() + DNS_MAX_MESSAGE + 1, 0);
        for response in [
            header(DNS_MAX_MESSAGE + 1).into_bytes(),
            until_close,
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\nffff\r\n".to_vec(),
        ] {
            assert!(read_http1_body(response.as_slice())
                .await
                .unwrap_err()
                .to_string()
                .contains("too large"));
        }
    }
}
