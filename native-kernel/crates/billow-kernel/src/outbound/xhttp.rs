//! VLESS XHTTP over HTTP/1.1, HTTP/2 and HTTP/3.

mod http1;
mod http3;
pub(super) use http1::Redial;

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::{Bytes, BytesMut};
use h2::client::{ResponseFuture, SendRequest};
use http::{HeaderMap, HeaderValue, Method, Request, Uri, header};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::oneshot;

use super::{
    BoxStream, DialError,
    h2_stream::{self, BodyReader, BodyWriter, Driver},
    handshake, tls,
};
use crate::proxies::{
    Proxy, TlsSettings, XhttpSettings,
    xhttp::{DataPlacement, HttpVersion, Mode, PaddingPlacement, Placement},
};

const PROTOCOL: &str = "vless xhttp";

pub(super) async fn open(
    stream: BoxStream,
    settings: Arc<XhttpSettings>,
    server: &str,
    secure: Option<&TlsSettings>,
    tls: &tls::ClientTls,
) -> Result<BoxStream, DialError> {
    let upload =
        Connection::over_tcp(stream, settings.request.version, server, secure, tls).await?;
    open_session(upload, None, settings, None).await
}

pub(super) async fn wrap_tls(
    stream: BoxStream,
    server: &str,
    secure: Option<&TlsSettings>,
    version: HttpVersion,
    tls: &tls::ClientTls,
) -> Result<BoxStream, DialError> {
    let Some(secure) = secure else {
        return Ok(stream);
    };
    let mut secure = secure.clone();
    let alpn = version.alpn();
    secure.alpn = vec![alpn.into()];
    let stream = tls::wrap_stream(stream, server, &secure, tls)
        .await
        .map_err(|error| handshake(PROTOCOL, error))?;
    if stream
        .get_ref()
        .1
        .alpn_protocol()
        .is_some_and(|p| p != alpn.as_bytes())
    {
        return Err(handshake(
            PROTOCOL,
            io::Error::other("unexpected XHTTP ALPN"),
        ));
    }
    Ok(Box::new(stream))
}

pub(super) enum Connection {
    H1(BoxStream),
    H2(SendRequest<Bytes>, Driver),
    H3(Arc<http3::Carrier>),
}

// Keep the carrier alive through a half-close, including after a packet
// uploader has sent its last POST.
enum ConnectionLifetime {
    H2 { _driver: Driver },
    H3 { _carrier: Arc<http3::Carrier> },
}

impl Connection {
    pub(super) async fn over_tcp(
        stream: BoxStream,
        version: HttpVersion,
        server: &str,
        secure: Option<&TlsSettings>,
        tls: &tls::ClientTls,
    ) -> Result<Self, DialError> {
        let stream = wrap_tls(stream, server, secure, version, tls).await?;
        match version {
            HttpVersion::H1 => Ok(Self::H1(stream)),
            HttpVersion::H2 => {
                let (sender, driver) = h2_stream::open(stream)
                    .await
                    .map_err(|error| handshake(PROTOCOL, error))?;
                Ok(Self::H2(sender, driver))
            }
            HttpVersion::H3 => Err(handshake(
                PROTOCOL,
                io::Error::other("HTTP/3 requires a UDP transport"),
            )),
        }
    }

    pub(super) async fn over_quic(
        server: &str,
        port: u16,
        secure: Option<&TlsSettings>,
        tls: &tls::ClientTls,
        hops: &[&Proxy],
        timeout: Duration,
    ) -> Result<(Self, SocketAddr), DialError> {
        let secure =
            secure.ok_or_else(|| handshake(PROTOCOL, io::Error::other("HTTP/3 requires TLS")))?;
        let (carrier, peer) =
            http3::Carrier::connect(server, port, secure, tls, hops, timeout).await?;
        Ok((Self::H3(Arc::new(carrier)), peer))
    }
}

enum Reader {
    H1(http1::StreamReader),
    H2(BodyReader),
    H3(http3::Reader),
}

impl AsyncRead for Reader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::H1(reader) => Pin::new(reader).poll_read(cx, buf),
            Self::H2(reader) => Pin::new(reader).poll_read(cx, buf),
            Self::H3(reader) => Pin::new(reader).poll_read(cx, buf),
        }
    }
}

async fn open_download(
    upload: &mut Connection,
    download: Option<Connection>,
    settings: &XhttpSettings,
    session: &str,
) -> io::Result<(Reader, Option<ConnectionLifetime>)> {
    let request = request(settings, Message::Download(session))?;
    // Queue the GET first. A reverse proxy may hold the response headers
    // until it has forwarded the first bytes from the upload.
    if let Some(Connection::H1(stream)) = download {
        return Ok((Reader::H1(http1::download(stream, request).await?), None));
    }
    let reader = match download.as_ref().unwrap_or(&*upload) {
        Connection::H1(_) => {
            return Err(io::Error::other(
                "missing HTTP/1.1 XHTTP download transport",
            ));
        }
        Connection::H2(sender, _) => {
            let (response, _) = h2_stream::request(sender, request, true).await?;
            Reader::H2(BodyReader::after_headers(response, PROTOCOL))
        }
        Connection::H3(carrier) => {
            let (mut send, reader) = carrier.request(request).await?;
            http3::finish(&mut send)?;
            Reader::H3(reader)
        }
    };
    let lifetime = match download {
        Some(Connection::H2(_, driver)) => Some(ConnectionLifetime::H2 { _driver: driver }),
        Some(Connection::H3(carrier)) => Some(ConnectionLifetime::H3 { _carrier: carrier }),
        _ => None,
    };
    Ok((reader, lifetime))
}

pub(super) async fn open_session(
    upload: Connection,
    download: Option<Connection>,
    settings: Arc<XhttpSettings>,
    redial: Option<Redial>,
) -> Result<BoxStream, DialError> {
    tunnel(upload, download, settings, redial)
        .await
        .map(|tunnel| Box::new(tunnel) as BoxStream)
        .map_err(|error| handshake(PROTOCOL, error))
}

async fn tunnel(
    mut upload: Connection,
    download_connection: Option<Connection>,
    settings: Arc<XhttpSettings>,
    redial: Option<Redial>,
) -> io::Result<Tunnel> {
    let uuid = uuid::Uuid::new_v4();
    let mut session = None;
    let (download, download_driver) = if settings.mode == Mode::StreamOne {
        (None, None)
    } else {
        let id = if settings.session_uuid {
            uuid.to_string()
        } else {
            uuid.simple().to_string()
        };
        let (reader, driver) =
            open_download(&mut upload, download_connection, &settings, &id).await?;
        session = Some(id);
        (Some(reader), driver)
    };

    let (reader, writer, task, driver) = if settings.mode == Mode::PacketUp {
        let (submit, driver) = match upload {
            Connection::H2(sender, driver) => (
                Packets::H2(sender),
                Some(ConnectionLifetime::H2 { _driver: driver }),
            ),
            Connection::H3(carrier) => (
                Packets::H3(carrier.clone()),
                Some(ConnectionLifetime::H3 { _carrier: carrier }),
            ),
            Connection::H1(stream) => {
                let redial = redial
                    .ok_or_else(|| io::Error::other("missing XHTTP HTTP/1.1 upload dialer"))?;
                (Packets::H1(http1::PacketSender::new(stream, redial)), None)
            }
        };
        let (write, read) = tokio::io::duplex(32 * 1024);
        let task = UploadTask::spawn(upload_packets(read, submit, settings, session.unwrap()));
        (
            download.unwrap(),
            Upload::Packets(write),
            Some(task),
            driver,
        )
    } else {
        let request = request(&settings, Message::Stream(session.as_deref()))?;
        match upload {
            Connection::H2(sender, driver) => {
                let (response, send) = h2_stream::request(&sender, request, false).await?;
                let (reader, task) = if let Some(download) = download {
                    (download, Some(UploadTask::spawn(drain_h2(response))))
                } else {
                    (
                        Reader::H2(BodyReader::after_headers(response, PROTOCOL)),
                        None,
                    )
                };
                (
                    reader,
                    Upload::Stream(BodyWriter::new(send, PROTOCOL)),
                    task,
                    Some(ConnectionLifetime::H2 { _driver: driver }),
                )
            }
            Connection::H3(carrier) => {
                let (send, reply) = carrier.request(request).await?;
                let (write, read) = tokio::io::duplex(16 * 1024);
                let pump = http3::pump(read, send);
                let (reader, task) = if let Some(download) = download {
                    let task = UploadTask::spawn(async move {
                        tokio::try_join!(pump, reply.drain())?;
                        Ok(())
                    });
                    (download, task)
                } else {
                    (Reader::H3(reply), UploadTask::spawn(pump))
                };
                (
                    reader,
                    Upload::Buffered(write),
                    Some(task),
                    Some(ConnectionLifetime::H3 { _carrier: carrier }),
                )
            }
            Connection::H1(stream) => {
                let (mut reply, sender) = http1::stream(stream, request).await?;
                let (write, read) = tokio::io::duplex(16 * 1024);
                let pump = http1::send_chunks(read, sender);
                let (reader, task) = if let Some(download) = download {
                    let task = UploadTask::spawn(async move {
                        tokio::try_join!(pump, reply.drain())?;
                        Ok(())
                    });
                    (download, task)
                } else {
                    (Reader::H1(reply), UploadTask::spawn(pump))
                };
                (reader, Upload::Buffered(write), Some(task), None)
            }
        }
    };
    Ok(Tunnel {
        reader,
        writer,
        task,
        _driver: driver,
        _download_driver: download_driver,
    })
}

enum Message<'a> {
    Stream(Option<&'a str>),
    Download(&'a str),
    Packet {
        session: &'a str,
        sequence: u64,
        data: &'a [u8],
    },
}

fn request(settings: &XhttpSettings, message: Message<'_>) -> io::Result<Request<()>> {
    let origin = if matches!(message, Message::Download(_)) {
        settings.download_request()
    } else {
        &settings.request
    };
    let mut path = origin.path.clone();
    let mut query = BTreeMap::new();
    let mut headers = origin.headers.clone();
    // HTTP/2 and HTTP/3 forbid these hop-by-hop headers. The request's authority and
    // framing are supplied by the sender.
    for name in [
        header::HOST,
        header::CONTENT_LENGTH,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
    ] {
        headers.remove(name);
    }
    if origin.version != HttpVersion::H1 {
        headers.remove(header::CONNECTION);
    }
    if origin.version == HttpVersion::H3 {
        headers.remove("keep-alive");
        headers.remove("proxy-connection");
        if headers
            .get(header::TE)
            .is_some_and(|value| value != "trailers")
        {
            headers.remove(header::TE);
        }
    }
    if !headers.contains_key(header::ACCEPT_ENCODING) {
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
    }
    if !headers.contains_key(header::USER_AGENT) {
        headers.insert(
            header::USER_AGENT,
            HeaderValue::from_static(match origin.version {
                HttpVersion::H1 => "Go-http-client/1.1",
                HttpVersion::H2 => "Go-http-client/2.0",
                HttpVersion::H3 => "quic-go HTTP/3",
            }),
        );
    }

    let padding = "X".repeat(settings.padding.sample());
    match &settings.padding_placement {
        PaddingPlacement::Field(placement) => {
            place(placement, &padding, &mut path, &mut query, &mut headers)?
        }
        PaddingPlacement::QueryInHeader(header, key) => {
            let query = form_urlencoded::Serializer::new(String::new())
                .append_pair(key, &padding)
                .finish();
            let referer = format!("https://{}{path}?{query}", origin.authority);
            headers.insert(header, header_value(&referer)?);
        }
    }

    let method = match message {
        Message::Stream(session) => {
            if let Some(session) = session {
                place(
                    &settings.session,
                    session,
                    &mut path,
                    &mut query,
                    &mut headers,
                )?;
            }
            if !settings.no_grpc_header {
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/grpc"),
                );
            }
            settings.method.clone()
        }
        Message::Download(session) => {
            place(
                &settings.session,
                session,
                &mut path,
                &mut query,
                &mut headers,
            )?;
            Method::GET
        }
        Message::Packet {
            session,
            sequence,
            data,
        } => {
            place(
                &settings.session,
                session,
                &mut path,
                &mut query,
                &mut headers,
            )?;
            place(
                &settings.seq,
                &sequence.to_string(),
                &mut path,
                &mut query,
                &mut headers,
            )?;
            match &settings.data {
                DataPlacement::Body => {
                    headers.insert(
                        header::CONTENT_LENGTH,
                        header_value(&data.len().to_string())?,
                    );
                }
                DataPlacement::Header(key) | DataPlacement::Cookie(key) => {
                    let encoded = URL_SAFE_NO_PAD.encode(data);
                    let mut tail = encoded.as_str();
                    for index in 0.. {
                        if tail.is_empty() {
                            break;
                        }
                        let (chunk, rest) = tail.split_at(tail.len().min(settings.chunk.sample()));
                        match &settings.data {
                            DataPlacement::Header(_) => {
                                let name = header::HeaderName::from_bytes(
                                    format!("{key}-{index}").as_bytes(),
                                )
                                .map_err(io::Error::other)?;
                                headers.insert(name, header_value(chunk)?);
                            }
                            DataPlacement::Cookie(_) => {
                                cookie(&mut headers, &format!("{key}_{index}"), chunk)?
                            }
                            DataPlacement::Body => unreachable!(),
                        }
                        tail = rest;
                    }
                }
            }
            settings.method.clone()
        }
    };
    if !query.is_empty() {
        path.push('?');
        path.push_str(
            &form_urlencoded::Serializer::new(String::new())
                .extend_pairs(query)
                .finish(),
        );
    }
    let uri = Uri::builder()
        .scheme("https")
        .authority(origin.authority.clone())
        .path_and_query(path)
        .build()
        .map_err(io::Error::other)?;
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .body(())
        .map_err(io::Error::other)?;
    *request.headers_mut() = headers;
    Ok(request)
}

fn place(
    placement: &Placement,
    value: &str,
    path: &mut String,
    query: &mut BTreeMap<String, String>,
    headers: &mut HeaderMap,
) -> io::Result<()> {
    match placement {
        Placement::Path => {
            if !path.ends_with('/') {
                path.push('/');
            }
            path.push_str(value);
        }
        Placement::Query(key) => {
            query.insert(key.clone(), value.to_owned());
        }
        Placement::Header(key) => {
            headers.insert(key, header_value(value)?);
        }
        Placement::Cookie(key) => cookie(headers, key, value)?,
    }
    Ok(())
}

fn cookie(headers: &mut HeaderMap, name: &str, value: &str) -> io::Result<()> {
    headers.append(header::COOKIE, header_value(&format!("{name}={value}"))?);
    Ok(())
}

fn header_value(value: &str) -> io::Result<HeaderValue> {
    HeaderValue::from_str(value).map_err(io::Error::other)
}

async fn drain_h2(response: ResponseFuture) -> io::Result<()> {
    let response = response.await.map_err(io::Error::other)?;
    if !response.status().is_success() {
        return Err(io::Error::other(format!(
            "{PROTOCOL} upload status {}",
            response.status()
        )));
    }
    let mut body = response.into_body();
    while let Some(data) = body.data().await {
        let data = data.map_err(io::Error::other)?;
        body.flow_control()
            .release_capacity(data.len())
            .map_err(io::Error::other)?;
    }
    Ok(())
}

enum Packets {
    H1(http1::PacketSender),
    H2(SendRequest<Bytes>),
    H3(Arc<http3::Carrier>),
}

impl Packets {
    async fn send(&mut self, request: Request<()>, data: Bytes) -> io::Result<()> {
        match self {
            Self::H1(sender) => sender.send(request, data).await,
            Self::H2(sender) => {
                let (response, send) = h2_stream::request(sender, request, data.is_empty()).await?;
                if !data.is_empty() {
                    BodyWriter::new(send, PROTOCOL).send_body(data).await?;
                }
                drain_h2(response).await
            }
            Self::H3(carrier) => {
                let (mut send, response) = carrier.request(request).await?;
                http3::send_body(&mut send, &data).await?;
                response.drain().await
            }
        }
    }
}

async fn upload_packets(
    mut input: DuplexStream,
    mut sender: Packets,
    settings: Arc<XhttpSettings>,
    session: String,
) -> io::Result<()> {
    let is_body = matches!(settings.data, DataPlacement::Body);
    let limit = if is_body {
        settings.post_bytes.sample()
    } else {
        // Base64 expands metadata. Keep each request within common header limits.
        settings.post_bytes.sample().min(12 * 1024)
    };
    let mut sequence = 0u64;
    let mut data = BytesMut::new();
    loop {
        if (&mut input).take(limit as u64).read_buf(&mut data).await? == 0 {
            return Ok(());
        }
        let interval = Duration::from_millis(settings.post_delay_ms.sample() as u64);
        let timer = tokio::time::sleep(interval);
        tokio::pin!(timer);
        let mut eof = false;
        while data.len() < limit {
            let available = (limit - data.len()) as u64;
            let mut input = (&mut input).take(available);
            if tokio::select! {
                biased;
                _ = &mut timer => break,
                read = input.read_buf(&mut data) => read?,
            } == 0
            {
                eof = true;
                break;
            }
        }
        if !eof {
            // A full batch applies backpressure until its send interval, too.
            timer.await;
        }
        let head = request(
            &settings,
            Message::Packet {
                session: &session,
                sequence,
                data: &data,
            },
        )?;
        sequence += 1;
        let body = if is_body {
            data.split().freeze()
        } else {
            data.clear();
            Bytes::new()
        };
        // Each POST is acknowledged before the next one.
        tokio::time::timeout(Duration::from_secs(30), sender.send(head, body))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "xhttp upload acknowledgement timed out",
                )
            })??;
        if eof {
            return Ok(());
        }
    }
}

struct UploadTask {
    task: tokio::task::JoinHandle<()>,
    error: oneshot::Receiver<io::Error>,
}

impl UploadTask {
    fn spawn(future: impl Future<Output = io::Result<()>> + Send + 'static) -> Self {
        let (send, error) = oneshot::channel();
        let task = tokio::spawn(async move {
            if let Err(error) = future.await {
                let _ = send.send(error);
            }
        });
        Self { task, error }
    }
}

impl Drop for UploadTask {
    fn drop(&mut self) {
        self.task.abort();
    }
}

enum Upload {
    Stream(BodyWriter),
    Buffered(DuplexStream),
    Packets(DuplexStream),
}

struct Tunnel {
    reader: Reader,
    writer: Upload,
    task: Option<UploadTask>,
    _driver: Option<ConnectionLifetime>,
    _download_driver: Option<ConnectionLifetime>,
}

impl AsyncRead for Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(task) = &mut self.task {
            match Pin::new(&mut task.error).poll(cx) {
                Poll::Ready(Ok(error)) => {
                    self.task = None;
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Err(_)) => self.task = None,
                Poll::Pending => {}
            }
        }
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.writer {
            Upload::Stream(write) => Pin::new(write).poll_write(cx, buf),
            Upload::Buffered(write) | Upload::Packets(write) => Pin::new(write).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.writer {
            Upload::Stream(write) => Pin::new(write).poll_shutdown(cx),
            Upload::Buffered(write) => Pin::new(write).poll_shutdown(cx),
            Upload::Packets(write) => {
                ready!(Pin::new(&mut *write).poll_shutdown(cx))?;
                // The upload task drops the other end after sending its last
                // batch. Its write side carries no data.
                Pin::new(write).poll_read(cx, &mut ReadBuf::new(&mut [0]))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::load_config,
        proxies::{Protocol, VlessNetwork},
    };
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn stream_one_uploads_before_the_response_headers_arrive() {
        let yaml = "proxies:\n  - {name: node, type: vless, server: localhost, port: 443, uuid: d902af81-80df-4083-af24-525bf0d02e2f, network: xhttp, xhttp-opts: {mode: stream-one}}\nrules: ['MATCH,node']\n";
        let config = load_config(yaml, "xhttp").unwrap();
        let Protocol::Vless(proxy) = &config.config.proxies[0].protocol else {
            panic!("VLESS required")
        };
        let VlessNetwork::Xhttp(settings) = &proxy.network else {
            panic!("XHTTP required")
        };
        let (client, server) = tokio::io::duplex(8192);
        let driver = tokio::spawn(async move {
            let mut http = h2::server::handshake(server).await.unwrap();
            let (request, mut response) = http.accept().await.unwrap().unwrap();
            let handler = tokio::spawn(async move {
                let mut body = request.into_body();
                let data = body.data().await.unwrap().unwrap();
                assert_eq!(data.as_ref(), b"client-first");
                let mut writer = response
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                writer
                    .send_data(Bytes::from_static(b"server-reply"), true)
                    .unwrap();
            });
            while http.accept().await.is_some() {}
            handler.await.unwrap();
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut tunnel = open(
                Box::new(client),
                settings.clone(),
                "localhost",
                None,
                &tls::ClientTls::new(&[]),
            )
            .await
            .unwrap();
            tunnel.write_all(b"client-first").await.unwrap();
            let mut response = [0u8; 12];
            tunnel.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"server-reply");
        })
        .await
        .expect("upload cannot wait for response headers");
        driver.await.unwrap();

        let mut settings = (**settings).clone();
        settings.request.version = HttpVersion::H1;
        let (client, server) = tokio::io::duplex(128);
        tokio::time::timeout(Duration::from_secs(2), async {
            let server = async {
                let mut server = BufReader::new(server);
                let mut head = String::new();
                while server.read_line(&mut head).await.unwrap() > 0 {
                    if head.ends_with("\r\n\r\n") {
                        break;
                    }
                }
                assert!(head.starts_with("POST / HTTP/1.1\r\n"), "{head}");
                assert!(head.contains("Transfer-Encoding: chunked\r\n"), "{head}");
                let mut bytes = [0; 17];
                server.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"c\r\nclient-first\r\n");
                for fragment in [
                    b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6;fixture=1\r".as_slice(),
                    b"\nserver\r\n6\r\n-reply\r\n0\r\nX-fixture: done\r\n\r\n",
                ] {
                    server.get_mut().write_all(fragment).await.unwrap();
                }
            };
            let client = async {
                let mut tunnel = open(Box::new(client), Arc::new(settings), "localhost", None, &tls::ClientTls::new(&[])).await.unwrap();
                tunnel.write_all(b"client-first").await.unwrap();
                let mut response = Vec::new();
                tunnel.read_to_end(&mut response).await.unwrap();
                assert_eq!(response, b"server-reply");
            };
            tokio::join!(server, client);
        })
        .await
        .expect("HTTP/1.1 uploads before reading response headers");
    }
}
