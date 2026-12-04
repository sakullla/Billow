//! VLESS XHTTP over a flow-controlled HTTP/2 connection.

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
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
    TlsSettings, XhttpSettings,
    xhttp::{DataPlacement, Mode, PaddingPlacement, Placement},
};

const PROTOCOL: &str = "vless xhttp";

pub(super) async fn open(
    stream: BoxStream,
    download: Option<BoxStream>,
    settings: Arc<XhttpSettings>,
    server: &str,
    secure: Option<&TlsSettings>,
    tls: &tls::ClientTls,
) -> Result<BoxStream, DialError> {
    let upload = wrap_h2_tls(stream, server, secure, tls);
    let download = async {
        match (download, &settings.download) {
            (Some(stream), Some(settings)) => {
                wrap_h2_tls(stream, &settings.server, settings.tls.as_ref(), tls)
                    .await
                    .map(Some)
            }
            (None, None) => Ok(None),
            _ => Err(handshake(
                PROTOCOL,
                io::Error::other("missing XHTTP download transport"),
            )),
        }
    };
    let (upload, download) = tokio::try_join!(upload, download)?;
    open_h2(upload, download, settings)
        .await
        .map(|tunnel| Box::new(tunnel) as BoxStream)
        .map_err(|error| handshake(PROTOCOL, error))
}

async fn wrap_h2_tls(
    stream: BoxStream,
    server: &str,
    secure: Option<&TlsSettings>,
    tls: &tls::ClientTls,
) -> Result<BoxStream, DialError> {
    let Some(secure) = secure else {
        return Ok(stream);
    };
    let mut secure = secure.clone();
    secure.alpn = vec!["h2".into()];
    let stream = tls::wrap_stream(stream, server, &secure, tls)
        .await
        .map_err(|error| handshake(PROTOCOL, error))?;
    if stream
        .get_ref()
        .1
        .alpn_protocol()
        .is_some_and(|p| p != b"h2")
    {
        return Err(handshake(
            PROTOCOL,
            io::Error::other("unexpected HTTP/2 ALPN"),
        ));
    }
    Ok(Box::new(stream))
}

async fn open_h2(
    stream: BoxStream,
    download_stream: Option<BoxStream>,
    settings: Arc<XhttpSettings>,
) -> io::Result<Tunnel> {
    let (sender, driver) = h2_stream::open(stream).await?;
    if settings.mode == Mode::StreamOne {
        let (response, send) =
            h2_stream::request(&sender, request(&settings, Message::Stream(None))?, false).await?;
        return Ok(Tunnel {
            reader: BodyReader::after_headers(response, PROTOCOL),
            writer: Upload::Stream(BodyWriter::new(send, PROTOCOL)),
            task: None,
            _driver: driver,
            _download_driver: None,
        });
    }

    let uuid = uuid::Uuid::new_v4();
    let session = if settings.session_uuid {
        uuid.to_string()
    } else {
        uuid.simple().to_string()
    };
    let (download_sender, download_driver) = if let Some(stream) = download_stream {
        let (send, driver) = h2_stream::open(stream).await?;
        (send, Some(driver))
    } else {
        (sender.clone(), None)
    };
    // Queue the GET before uploads, but do not await its headers here. A
    // reverse proxy can buffer headers until upstream application data arrives.
    let (download, _) = h2_stream::request(
        &download_sender,
        request(&settings, Message::Download(&session))?,
        true,
    )
    .await?;
    let (writer, task) = if settings.mode == Mode::StreamUp {
        let (response, send) = h2_stream::request(
            &sender,
            request(&settings, Message::Stream(Some(&session)))?,
            false,
        )
        .await?;
        (
            Upload::Stream(BodyWriter::new(send, PROTOCOL)),
            UploadTask::spawn(drain(response)),
        )
    } else {
        let (write, read) = tokio::io::duplex(32 * 1024);
        let future = upload_packets(read, sender, settings, session);
        (Upload::Packets(write), UploadTask::spawn(future))
    };
    Ok(Tunnel {
        reader: BodyReader::after_headers(download, PROTOCOL),
        writer,
        task: Some(task),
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
        settings
            .download
            .as_ref()
            .map_or(&settings.request, |download| &download.request)
    } else {
        &settings.request
    };
    let mut path = origin.path.clone();
    let mut query = BTreeMap::new();
    let mut headers = origin.headers.clone();
    // HTTP/2 forbids these hop-by-hop headers. The request's authority and
    // framing are supplied by the sender.
    for name in [
        header::HOST,
        header::CONNECTION,
        header::CONTENT_LENGTH,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
    ] {
        headers.remove(name);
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
            HeaderValue::from_static("Go-http-client/2.0"),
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

async fn drain(response: ResponseFuture) -> io::Result<()> {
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

async fn upload_packets(
    mut input: DuplexStream,
    sender: SendRequest<Bytes>,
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
        let body = data.split().freeze();
        // Each POST is acknowledged before the next one. A stuck HTTP exchange
        // must release its bounded queue and fail the tunnel rather than stall it.
        tokio::time::timeout(Duration::from_secs(30), async {
            let (response, send) = h2_stream::request(&sender, head, !is_body).await?;
            if is_body {
                BodyWriter::new(send, PROTOCOL).send_body(body).await?;
            }
            drain(response).await
        })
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
    Packets(DuplexStream),
}

struct Tunnel {
    reader: BodyReader,
    writer: Upload,
    task: Option<UploadTask>,
    _driver: Driver,
    _download_driver: Option<Driver>,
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
            Upload::Packets(write) => Pin::new(write).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.writer {
            Upload::Stream(write) => Pin::new(write).poll_shutdown(cx),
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
    use tokio::io::AsyncWriteExt;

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
            let mut tunnel = open_h2(Box::new(client), None, settings.clone())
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
    }
}
