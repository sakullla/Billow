//! mekya (`transport/mekya`): KCP packets carried in HTTP request/response
//! bundles.
//!
//! Independent upload and receive loops share an HTTP/2 carrier, or use
//! persistent HTTP/1.1 connections when TLS doesn't negotiate h2. Each request
//! POSTs bundles to the URL with `X-Session-ID: base64url(session id)`; the body
//! is a stream of the same bundles until the server's write timer or size
//! limit. KCP carries the VMess stream over those bundles.

use std::borrow::Cow;
use std::io;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use h2::client::SendRequest;
use http::{Request, Uri};
use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc as async_mpsc};
use tokio::task::JoinHandle;
use tokio::time::{self, Instant};
use tokio_util::sync::CancellationToken;

use super::h2_stream::{self, Driver};
use super::mkcp::{self, PacketIo};
use super::tls::{self, ClientTls};
use super::xhttp::http1;
use super::{BoxStream, DialContext, DialError};
use crate::proxies::{MekyaOptions, RealitySettings, TlsSettings};

const BUNDLE_OVERHEAD: usize = 2;
const PACKET_QUEUE_SIZE: usize = 256;
const DEFAULT_REQUEST_SIZE: usize = 96_000;
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(10);
const REDIAL_DELAY: Duration = Duration::from_millis(50);
const RECEIVE_LANES: usize = 2;
const DEFAULT_UPLOAD_LANES: usize = 2;

/// Encode 16 random bytes as unpadded base64url (the pinned `X-Session-ID`).
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let value = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((value >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((value >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((value >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(value & 0x3f) as usize] as char);
        }
    }
    out
}

fn default_url(server: &str, port: u16) -> String {
    let authority = match server.parse::<std::net::IpAddr>() {
        Ok(ip) => std::net::SocketAddr::new(ip, port).to_string(),
        Err(_) => format!("{server}:{port}"),
    };
    format!("https://{authority}/")
}

fn uri_for(url: &str, server: &str, port: u16) -> io::Result<Uri> {
    let url = if url.is_empty() {
        default_url(server, port)
    } else if url.starts_with("//") {
        format!("https:{url}")
    } else {
        url.to_string()
    };
    let uri: Uri = url.parse().map_err(|error| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("mekya url: {error}"))
    })?;
    if uri.scheme_str() != Some("https") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mekya: the url scheme must be https",
        ));
    }
    if uri.authority().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mekya: the url has no host",
        ));
    }
    Ok(uri)
}

/// The packet transport seen by KCP: a non-blocking send queue consumed by the
/// HTTP loops and a blocking receive queue filled from response bodies.
struct MekyaIo {
    outgoing: async_mpsc::Sender<Bytes>,
    incoming: mpsc::Receiver<ReceivedPacket>,
    lanes: Vec<JoinHandle<()>>,
    _driver: Option<Driver>,
}

impl Drop for MekyaIo {
    fn drop(&mut self) {
        // No lane may continue polling after the KCP worker releases its
        // packet transport. The driver drops the HTTP/2 connection as well.
        for lane in &self.lanes {
            lane.abort();
        }
    }
}

impl PacketIo for MekyaIo {
    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        let slot = self.outgoing.try_reserve().map_err(|error| match error {
            async_mpsc::error::TrySendError::Full(_) => io::Error::from(io::ErrorKind::WouldBlock),
            async_mpsc::error::TrySendError::Closed(_) => {
                io::Error::from(io::ErrorKind::BrokenPipe)
            }
        })?;
        slot.send(Bytes::copy_from_slice(packet));
        Ok(())
    }

    fn recv(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.incoming.recv_timeout(Duration::from_millis(50)) {
            Ok(packet) => {
                let take = packet.data.len().min(buffer.len());
                buffer[..take].copy_from_slice(&packet.data[..take]);
                Ok(take)
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
        }
    }
}

fn write_bundle(body: &mut BytesMut, packet: &[u8]) {
    body.extend_from_slice(&(packet.len() as u16).to_be_bytes());
    body.extend_from_slice(packet);
}

struct UploadQueue {
    packets: async_mpsc::Receiver<Bytes>,
    pending: Option<Bytes>,
    delay: Duration,
    limit: usize,
}

impl UploadQueue {
    async fn next_body(&mut self) -> Option<Bytes> {
        let first = match self.pending.take() {
            Some(packet) => packet,
            None => self.packets.recv().await?,
        };
        let mut body = BytesMut::new();
        let deadline = Instant::now() + self.delay;
        write_bundle(&mut body, &first);
        // Start with one indivisible KCP packet. The limit bounds aggregation.
        while body.len() + BUNDLE_OVERHEAD < self.limit {
            let next = match self.packets.try_recv() {
                Ok(packet) => Some(packet),
                Err(async_mpsc::error::TryRecvError::Empty) if !self.delay.is_zero() => {
                    time::timeout_at(deadline, self.packets.recv())
                        .await
                        .ok()
                        .flatten()
                }
                Err(_) => None,
            };
            let Some(packet) = next else { break };
            if body.len() + BUNDLE_OVERHEAD + packet.len() > self.limit {
                self.pending = Some(packet);
                break;
            }
            write_bundle(&mut body, &packet);
        }
        Some(body.freeze())
    }
}

struct ReceivedPacket {
    data: Bytes,
    _slot: OwnedSemaphorePermit,
}

#[derive(Clone)]
struct Requests {
    uri: Uri,
    session: Arc<str>,
    incoming: mpsc::Sender<ReceivedPacket>,
    slots: Arc<Semaphore>,
}

fn h2_error(error: h2::Error) -> io::Error {
    let kind = if error.is_reset() {
        io::ErrorKind::Interrupted
    } else {
        io::ErrorKind::Other
    };
    io::Error::new(kind, error)
}

impl Requests {
    fn post(&self, length: usize) -> io::Result<Request<()>> {
        Request::post(self.uri.clone())
            .header("x-session-id", &*self.session)
            .header("content-length", length)
            .body(())
            .map_err(io::Error::other)
    }

    async fn deliver(&self, data: Bytes) -> io::Result<()> {
        // Bound the queue across the async HTTP and blocking KCP workers.
        let slot = self
            .slots
            .clone()
            .acquire_owned()
            .await
            .map_err(io::Error::other)?;
        self.incoming
            .send(ReceivedPacket { data, _slot: slot })
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    async fn exchange_h2(&self, sender: &SendRequest<Bytes>, body: Bytes) -> io::Result<()> {
        match self.round_trip_h2(sender, body).await {
            // The peer can retire one response stream while keeping the HTTP/2
            // connection open. KCP recovers any data lost with that stream.
            Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(()),
            result => result,
        }
    }

    async fn round_trip_h2(&self, sender: &SendRequest<Bytes>, body: Bytes) -> io::Result<()> {
        let request = self.post(body.len())?;
        let mut sender = sender.clone().ready().await.map_err(h2_error)?;
        let (response, mut upload) = sender
            .send_request(request, body.is_empty())
            .map_err(h2_error)?;
        if !body.is_empty() {
            upload.send_data(body, true).map_err(h2_error)?;
        }
        let response = response.await.map_err(h2_error)?;
        if !response.status().is_success() {
            return Err(io::Error::other(format!(
                "mekya HTTP status {}",
                response.status()
            )));
        }
        let mut response = response.into_body();
        let mut pending = BytesMut::new();
        while let Some(chunk) = response.data().await {
            let chunk = chunk.map_err(h2_error)?;
            pending.extend_from_slice(&chunk);
            while pending.len() >= BUNDLE_OVERHEAD {
                let length = u16::from_be_bytes([pending[0], pending[1]]) as usize;
                if pending.len() < BUNDLE_OVERHEAD + length {
                    break;
                }
                let data = pending
                    .split_to(BUNDLE_OVERHEAD + length)
                    .freeze()
                    .slice(BUNDLE_OVERHEAD..);
                self.deliver(data).await?;
            }
            response
                .flow_control()
                .release_capacity(chunk.len())
                .map_err(h2_error)?;
        }
        Ok(())
    }

    async fn round_trip_h1(
        &self,
        reader: &mut http1::Reader<BoxStream>,
        body: Bytes,
    ) -> io::Result<()> {
        reader.send_fixed(self.post(body.len())?, &body).await?;
        let mut length = [0; BUNDLE_OVERHEAD];
        while reader.read(&mut length[..1]).await? != 0 {
            reader.read_exact(&mut length[1..]).await?;
            let mut packet = vec![0; usize::from(u16::from_be_bytes(length))];
            reader.read_exact(&mut packet).await?;
            self.deliver(packet.into()).await?;
        }
        Ok(())
    }
}

enum Lane {
    Http2(SendRequest<Bytes>),
    Http1 {
        connection: Option<http1::Reader<BoxStream>>,
        connector: Arc<Http1Connector>,
    },
}

impl Lane {
    async fn exchange(&mut self, requests: &Requests, body: Bytes) -> io::Result<()> {
        let (connection, connector) = match self {
            Self::Http2(sender) => return requests.exchange_h2(sender, body).await,
            Self::Http1 {
                connection,
                connector,
            } => (connection, connector),
        };
        let reader = match connection.take() {
            Some(mut reader) => {
                if reader.is_idle().await {
                    Ok(reader)
                } else {
                    connector.open().await
                }
            }
            None => connector.open().await,
        };
        let mut reader = match reader {
            Ok(reader) => reader,
            Err(error) if recoverable_connection_error(&error) => {
                time::sleep(REDIAL_DELAY).await;
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        match requests.round_trip_h1(&mut reader, body).await {
            Ok(()) => {
                if reader.can_reuse() {
                    *connection = Some(reader);
                }
                Ok(())
            }
            // A failed POST may have reached the peer. Drop the socket and
            // let KCP retransmit on a later request.
            Err(error) if recoverable_connection_error(&error) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

fn recoverable_connection_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::TimedOut
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
    )
}

struct Http1Connector {
    server: String,
    port: u16,
    settings: TlsSettings,
    tls: ClientTls,
    reality: Option<RealitySettings>,
    dial_context: DialContext,
    timeout: Duration,
}

impl Http1Connector {
    async fn open(&self) -> io::Result<http1::Reader<BoxStream>> {
        let dial = Box::pin(dial_carrier(
            &self.server,
            self.port,
            &self.settings,
            &self.tls,
            true,
            self.reality.as_ref(),
        ));
        let (stream, h2) = time::timeout(self.timeout, self.dial_context.scope(dial)).await??;
        if h2 {
            return Err(io::Error::other("mekya: HTTP/1.1 redial negotiated h2"));
        }
        Ok(http1::Reader::for_protocol(stream, "mekya"))
    }
}

fn spawn_lane(
    cancel: CancellationToken,
    work: impl std::future::Future<Output = io::Result<()>> + Send + 'static,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let result = tokio::select! {
            _ = cancel.cancelled() => return,
            result = work => result,
        };
        if let Err(error) = result {
            tracing::debug!(%error, "Mekya request lane failed");
        }
        cancel.cancel();
    })
}

async fn dial_carrier(
    server: &str,
    port: u16,
    settings: &TlsSettings,
    tls: &ClientTls,
    use_tls: bool,
    reality: Option<&RealitySettings>,
) -> io::Result<(BoxStream, bool)> {
    let tcp = super::connect_tcp(server, port).await.map_err(|error| {
        let kind = match &error {
            DialError::Resolve { source, .. } | DialError::Connect { source, .. } => source.kind(),
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, error)
    })?;
    if let Some(reality) = reality {
        let stream = super::reality::connect(tcp, server, settings, reality)
            .await
            .map_err(|error| io::Error::new(error.kind(), format!("mekya reality: {error}")))?;
        let h2 = stream.alpn_protocol() == Some(b"h2");
        Ok((Box::new(stream), h2))
    } else if use_tls {
        let stream = tls::wrap_stream(tcp, server, settings, tls)
            .await
            .map_err(|error| io::Error::new(error.kind(), format!("mekya tls: {error}")))?;
        let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
        Ok((Box::new(stream), h2))
    } else {
        Ok((Box::new(tcp), true))
    }
}

/// Dial a mekya session and run KCP over it. `server`/`port` are the address the
/// pinned client dials; the URL only supplies the HTTP authority/path.
pub async fn connect(
    server: &str,
    port: u16,
    settings: &TlsSettings,
    tls: &ClientTls,
    options: &MekyaOptions,
    use_tls: bool,
    reality: Option<&RealitySettings>,
    timeout: Duration,
) -> io::Result<BoxStream> {
    let uri = uri_for(&options.url, server, port)?;
    let settings = if use_tls && settings.alpn.is_empty() {
        let mut settings = settings.clone();
        settings.alpn = vec!["h2".to_owned(), "http/1.1".to_owned()];
        Cow::Owned(settings)
    } else {
        Cow::Borrowed(settings)
    };
    let (stream, h2) = dial_carrier(server, port, &settings, tls, use_tls, reality).await?;
    let (lanes, driver) = if h2 {
        let (sender, driver) = h2_stream::open(stream)
            .await
            .map_err(|error| io::Error::other(format!("mekya h2: {error}")))?;
        let uploads = if options.h2_pool_size == 0 {
            DEFAULT_UPLOAD_LANES
        } else {
            options.h2_pool_size.clamp(1, 8) as usize
        };
        let lanes = (0..RECEIVE_LANES + uploads)
            .map(|_| Lane::Http2(sender.clone()))
            .collect::<Vec<_>>();
        (lanes, Some(driver))
    } else {
        let connector = Arc::new(Http1Connector {
            server: server.to_owned(),
            port,
            settings: settings.into_owned(),
            tls: tls.clone(),
            reality: reality.cloned(),
            dial_context: DialContext::capture(),
            timeout,
        });
        let mut first = Some(http1::Reader::for_protocol(stream, "mekya"));
        let lanes = (0..RECEIVE_LANES + DEFAULT_UPLOAD_LANES)
            .map(|_| Lane::Http1 {
                connection: first.take(),
                connector: connector.clone(),
            })
            .collect();
        (lanes, None)
    };

    let mut session_id = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut session_id);
    let (outgoing_tx, packets) = async_mpsc::channel(PACKET_QUEUE_SIZE);
    let (incoming, incoming_rx) = mpsc::channel();
    let requests = Requests {
        uri,
        session: Arc::from(base64url(&session_id)),
        incoming,
        slots: Arc::new(Semaphore::new(PACKET_QUEUE_SIZE)),
    };
    let upload_queue = Arc::new(Mutex::new(UploadQueue {
        packets,
        pending: None,
        delay: Duration::from_millis(u64::from(options.max_write_delay)),
        limit: if options.max_request_size == 0 {
            DEFAULT_REQUEST_SIZE
        } else {
            options.max_request_size as usize
        },
    }));
    let poll_interval = if options.polling_interval_initial == 0 {
        DEFAULT_POLL_INTERVAL
    } else {
        Duration::from_millis(u64::from(options.polling_interval_initial))
    };
    let cancel = CancellationToken::new();
    let mut workers = Vec::with_capacity(lanes.len());
    let mut lanes = lanes.into_iter();
    // A peer may discard KCP output while no response is being read. Keep
    // staggered receive polls active even while uploads await queue or HTTP/2 capacity.
    for (offset, mut lane) in [Duration::ZERO, poll_interval / 2]
        .into_iter()
        .zip(lanes.by_ref())
    {
        let requests = requests.clone();
        workers.push(spawn_lane(cancel.clone(), async move {
            time::sleep(offset).await;
            loop {
                let next_poll = Instant::now() + poll_interval;
                lane.exchange(&requests, Bytes::new()).await?;
                time::sleep_until(next_poll).await;
            }
        }));
    }
    for mut lane in lanes {
        let requests = requests.clone();
        let queue = upload_queue.clone();
        workers.push(spawn_lane(cancel.clone(), async move {
            loop {
                let body = queue.lock().await.next_body().await;
                let Some(body) = body else { return Ok(()) };
                lane.exchange(&requests, body).await?;
            }
        }));
    }
    mkcp::connect_packet_io(
        Box::new(MekyaIo {
            outgoing: outgoing_tx,
            incoming: incoming_rx,
            lanes: workers,
            _driver: driver,
        }),
        &options.kcp,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_matches_the_unpadded_alphabet() {
        assert_eq!(base64url(b"hello"), "aGVsbG8");
        assert_eq!(base64url(b"a"), "YQ");
        assert_eq!(base64url(b"ab"), "YWI");
        assert_eq!(base64url(&[0xff, 0xfe, 0xfd]), "__79");
    }

    #[tokio::test(start_paused = true)]
    async fn bundle_layout_is_the_pinned_two_byte_length() {
        let (tx, packets) = async_mpsc::channel(4);
        let mut queue = UploadQueue {
            packets,
            pending: None,
            delay: Duration::from_millis(10),
            limit: 8,
        };
        tx.send(Bytes::from_static(b"abc")).await.unwrap();
        let writer = tokio::spawn(async move {
            time::sleep(Duration::from_millis(3)).await;
            tx.send(Bytes::from_static(b"d")).await.unwrap();
            tx.send(Bytes::from_static(b"efgh")).await.unwrap();
        });
        let start = Instant::now();
        assert_eq!(
            queue.next_body().await.unwrap(),
            b"\x00\x03abc\x00\x01d".as_slice()
        );
        assert_eq!(start.elapsed(), Duration::from_millis(3));
        assert_eq!(queue.next_body().await.unwrap(), b"\x00\x04efgh".as_slice());
        assert!(queue.next_body().await.is_none());
        writer.await.unwrap();
    }

    #[test]
    fn default_url_keeps_the_configured_port() {
        assert_eq!(default_url("127.0.0.1", 443), "https://127.0.0.1:443/");
        let ipv6 = uri_for("", "::1", 8443).unwrap();
        assert_eq!(ipv6.authority().unwrap().as_str(), "[::1]:8443");
        assert_eq!(ipv6.path(), "/");
        let custom = uri_for("//peer.example:8443/mekya", "::1", 443).unwrap();
        assert_eq!(custom, "https://peer.example:8443/mekya");
    }
}
