//! Both client implementations use the same controlled HTTP front. Behind
//! the front, the pinned inbound authenticates and handles VLESS/VMess.

use std::io::{self, BufReader as StdBufReader};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::JoinHandle;

use billow_kernel::outbound::BoxStream;
use bytes::Bytes;
use tokio::{
    io::{self as aio, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};

use super::{
    cert_dir, close_gracefully, connect_keep, expect_marker, free_port, listener, mihomo_bin,
    spawn_mihomo, start_kernel, try_datagram, udp_associate, with_peer_rule, Socks5Hop, UdpEcho,
    UUID,
};

#[derive(Debug, PartialEq, Eq)]
struct Request {
    method: String,
    uri: String,
    headers: Vec<(String, String)>,
}

#[derive(Clone)]
enum Transport {
    Http,
    H2(Option<tokio_rustls::TlsAcceptor>),
    RawMekya(tokio_rustls::TlsAcceptor, &'static [u8; 5]),
}

pub(super) struct Front {
    pub(super) port: u16,
    requests: Arc<Mutex<Vec<Request>>>,
    carriers: Arc<AtomicUsize>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Front {
    pub(super) fn mekya_http1(certs: &Path, upstream: SocketAddr) -> Self {
        Self::start(Transport::RawMekya(acceptor(certs, b"http/1.1"), b"POST "), upstream)
    }

    pub(super) fn mekya_http2(certs: &Path, upstream: SocketAddr) -> Self {
        Self::start(Transport::RawMekya(acceptor(certs, b"h2"), b"PRI *"), upstream)
    }

    pub(super) fn opened_carriers(&self) -> usize {
        self.carriers.load(Ordering::Relaxed)
    }

    fn start(transport: Transport, upstream: SocketAddr) -> Front {
        let listener = super::common::bind_loopback();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        let carriers = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&carriers);
        let (stop, mut stopped) = oneshot::channel();
        let task = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let listener = TcpListener::from_std(listener).unwrap();
                    loop {
                        let (incoming, _) = tokio::select! {
                            _ = &mut stopped => break,
                            accepted = listener.accept() => accepted.unwrap(),
                        };
                        let log = Arc::clone(&log);
                        let accepted = Arc::clone(&accepted);
                        let transport = transport.clone();
                        tokio::spawn(async move {
                            let result = match transport {
                                Transport::Http => relay_http(incoming, upstream, &log).await,
                                Transport::RawMekya(acceptor, prefix) => {
                                    relay_raw_mekya(incoming, acceptor, upstream, prefix, &accepted).await
                                }
                                Transport::H2(acceptor) => {
                                    let stream: BoxStream = match acceptor {
                                        Some(acceptor) => match acceptor.accept(incoming).await {
                                            Ok(stream) => Box::new(stream),
                                            Err(err) => {
                                                eprintln!("TLS at HTTP front: {err}");
                                                return;
                                            }
                                        },
                                        None => Box::new(incoming),
                                    };
                                    relay_h2(stream, upstream, log).await
                                }
                            };
                            if let Err(error) = result {
                                eprintln!("controlled HTTP front: {error}");
                            }
                        });
                    }
                });
        });
        Front {
            port,
            requests,
            carriers,
            stop: Some(stop),
            thread: Some(task),
        }
    }
}

async fn relay_raw_mekya(
    incoming: TcpStream,
    acceptor: tokio_rustls::TlsAcceptor,
    upstream: SocketAddr,
    expected: &[u8; 5],
    accepted: &AtomicUsize,
) -> io::Result<()> {
    let mut stream = acceptor.accept(incoming).await?;
    let mut prefix = [0; 5];
    stream.read_exact(&mut prefix).await?;
    if &prefix != expected {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected Mekya HTTP version"));
    }
    let mut upstream = TcpStream::connect(upstream).await?;
    upstream.write_all(&prefix).await?;
    accepted.fetch_add(1, Ordering::Relaxed);
    aio::copy_bidirectional(&mut stream, &mut upstream).await?;
    Ok(())
}

impl Drop for Front {
    fn drop(&mut self) {
        let _ = self.stop.take().unwrap().send(());
        self.thread.take().unwrap().join().unwrap();
    }
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

async fn relay_http(
    incoming: TcpStream,
    upstream: SocketAddr,
    log: &Mutex<Vec<Request>>,
) -> io::Result<()> {
    let mut reader = BufReader::new(incoming);
    let mut head = Vec::new();
    let mut bounded = (&mut reader).take(16 * 1024);
    while !head.ends_with(b"\r\n\r\n") {
        if bounded.read_until(b'\n', &mut head).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    let text = std::str::from_utf8(&head).map_err(io::Error::other)?;
    let mut lines = text.lines();
    let mut first = lines.next().unwrap_or_default().split_ascii_whitespace();
    let request = Request {
        method: first.next().unwrap_or_default().to_owned(),
        uri: first.next().unwrap_or_default().to_owned(),
        headers: lines
            .filter_map(|line| line.split_once(':'))
            .map(|(key, value)| (key.to_ascii_lowercase(), value.trim().to_owned()))
            .collect(),
    };
    let len: usize = request
        .header("content-length")
        .unwrap_or_default()
        .parse()
        .map_err(io::Error::other)?;
    if !(1..=1024).contains(&len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid initial proxy request length",
        ));
    }
    let mut prefix = vec![0; len];
    reader.read_exact(&mut prefix).await?;
    log.lock().unwrap().push(request);
    let mut backend = TcpStream::connect(upstream).await?;
    backend.write_all(&prefix).await?;
    let (mut requests, mut replies) = aio::split(reader);
    let (mut backend_replies, mut backend_requests) = backend.split();
    let uplink = async {
        aio::copy(&mut requests, &mut backend_requests).await?;
        backend_requests.shutdown().await
    };
    let downlink = async {
        let mut reply = b"HTTP/1.1 200 OK\r\nX-Front: fixture\r\n\r\n".to_vec();
        let mut first = [0u8; 128];
        let size = backend_replies.read(&mut first).await?;
        reply.extend_from_slice(&first[..size]);
        // Send the first protocol bytes and the camouflage response together.
        replies.write_all(&reply).await?;
        aio::copy(&mut backend_replies, &mut replies).await?;
        replies.shutdown().await
    };
    tokio::try_join!(uplink, downlink)?;
    Ok(())
}

async fn relay_h2(
    stream: BoxStream,
    upstream: SocketAddr,
    log: Arc<Mutex<Vec<Request>>>,
) -> io::Result<()> {
    let mut connection = h2::server::handshake(stream)
        .await
        .map_err(io::Error::other)?;
    while let Some(request) = connection.accept().await {
        let (request, mut response) = request.map_err(io::Error::other)?;
        let seen = Request {
            method: request.method().to_string(),
            uri: request.uri().to_string(),
            headers: request
                .headers()
                .iter()
                .map(|(key, value)| {
                    (
                        key.as_str().to_owned(),
                        String::from_utf8_lossy(value.as_bytes()).into_owned(),
                    )
                })
                .collect(),
        };
        log.lock().unwrap().push(seen);
        tokio::spawn(async move {
            let result = async {
                let mut backend = TcpStream::connect(upstream).await?;
                let (mut upstream_reply, mut upstream_send) = backend.split();
                let mut incoming = request.into_body();
                let mut outgoing = response
                    .send_response(http::Response::new(()), false)
                    .map_err(io::Error::other)?;
                let uplink = async {
                    while let Some(bytes) = incoming.data().await {
                        let bytes = bytes.map_err(io::Error::other)?;
                        upstream_send.write_all(&bytes).await?;
                        incoming
                            .flow_control()
                            .release_capacity(bytes.len())
                            .map_err(io::Error::other)?;
                    }
                    upstream_send.shutdown().await
                };
                let downlink = async {
                    let mut bytes = [0; 2048];
                    let mut first_data = true;
                    loop {
                        let len = upstream_reply.read(&mut bytes).await?;
                        if len == 0 {
                            return outgoing
                                .send_data(Bytes::new(), true)
                                .map_err(io::Error::other);
                        }
                        if first_data {
                            // Exercise reads after the caller has flushed and yielded.
                            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                            first_data = false;
                        }
                        let mut remaining = &bytes[..len];
                        while !remaining.is_empty() {
                            outgoing.reserve_capacity(remaining.len());
                            let cap = std::future::poll_fn(|cx| outgoing.poll_capacity(cx))
                                .await
                                .ok_or(io::ErrorKind::BrokenPipe)?
                                .map_err(io::Error::other)?;
                            let (part, rest) = remaining.split_at(cap.min(remaining.len()));
                            outgoing
                                .send_data(Bytes::copy_from_slice(part), false)
                                .map_err(io::Error::other)?;
                            remaining = rest;
                        }
                    }
                };
                tokio::try_join!(uplink, downlink)?;
                io::Result::Ok(())
            }
            .await;
            if let Err(err) = result {
                eprintln!("controlled HTTP/2 stream: {err}");
            }
        });
    }
    Ok(())
}

fn acceptor(certs: &Path, alpn: &[u8]) -> tokio_rustls::TlsAcceptor {
    let mut cert = StdBufReader::new(std::fs::File::open(certs.join("cert.pem")).unwrap());
    let mut key = StdBufReader::new(std::fs::File::open(certs.join("key.pem")).unwrap());
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        rustls_pemfile::certs(&mut cert)
            .collect::<Result<_, _>>()
            .unwrap(),
        rustls_pemfile::private_key(&mut key).unwrap().unwrap(),
    )
    .unwrap();
    config.alpn_protocols = vec![alpn.to_vec()];
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn legacy_http_transports_match_mihomo_and_carry_tcp_and_udp() {
    let Some(bin) = mihomo_bin() else {
        super::skip("legacy-http", "set KC_MIHOMO_BIN");
        return;
    };
    let certs = cert_dir().expect("test certificate");
    let vless = free_port();
    let vmess = free_port();
    let listeners = format!(
        "{}{}",
        listener(
            "vless",
            vless,
            &format!(", allow-insecure: true, users: [{{username: user, uuid: {UUID}}}]")
        ),
        listener(
            "vmess",
            vmess,
            &format!(", users: [{{username: user, uuid: {UUID}, alterId: 0}}]")
        ),
    );
    let echo = UdpEcho::start();
    let rule = format!("DST-PORT,{},DIRECT\n  - MATCH,sink-http", echo.port);
    with_peer_rule("legacy-http", &listeners, &rule, |sink, _, _| {
        let variants = [
            ("vless", vless, Transport::Http,
                "network: http, http-opts: {method: POST, path: ['/mask?one=two'], headers: {Host: ['cdn.example'], X-Peer: ['value']}}",
                "POST", "/mask%3Fone=two", Some(("x-peer", "value"))),
            ("vmess", vmess, Transport::Http, "network: http", "GET", "/", None),
            ("vless", vless, Transport::H2(Some(acceptor(&certs, b"h2"))),
                "network: h2, tls: true, servername: localhost, skip-cert-verify: true, h2-opts: {host: ['cdn.example'], path: '/upload'}",
                "PUT", "https://cdn.example/upload", Some(("accept-encoding", "identity"))),
            ("vmess", vmess, Transport::H2(None), "network: h2",
                "PUT", "https://www.example.com/", Some(("accept-encoding", "identity"))),
        ];
        for (kind, upstream, transport, options, method, uri, header) in variants {
            let front = Front::start(transport, ([127, 0, 0, 1], upstream).into());
            let extra = if kind == "vmess" {
                ", alterId: 0, cipher: none"
            } else {
                ""
            };
            let hop = Socks5Hop::start();
            let proxies = format!(
                "  - {{name: p0, type: {kind}, server: 127.0.0.1, port: {}, uuid: {UUID}{extra}, udp: true, {options}, dialer-proxy: hop}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {}}}\n",
                front.port, hop.port,
            );
            let (rust, _) = start_kernel(&proxies);
            let reference = free_port();
            let reference_config =
                format!("mixed-port: {reference}\nproxies:\n{proxies}rules: ['MATCH,p0']\n");
            let reference_client =
                spawn_mihomo(bin.clone(), certs.clone(), reference_config, &[reference])
                    .expect("reference client starts");
            for (label, proxy) in [
                ("mihomo", SocketAddr::from(([127, 0, 0, 1], reference))),
                ("rust", rust.proxy),
            ] {
                let marker = format!("{kind}-{method}-{label}\r\n\r\n");
                let (response, back, stream) = connect_keep(
                    proxy,
                    &format!("127.0.0.1:{}", sink.port),
                    marker.as_bytes(),
                );
                assert!(
                    response.starts_with("HTTP/1.1 200 "),
                    "{marker:?}: {response}"
                );
                assert!(!back.is_empty(), "{marker:?}: empty response");
                expect_marker("legacy-http", sink, marker.trim());
                close_gracefully(stream.unwrap());
                // The reference h2 client can open two PUTs when its first
                // UDP read and write start together. Use its TCP request for
                // the h2 wire comparison and verify UDP on the Rust client.
                if label == "mihomo" && method == "PUT" {
                    continue;
                }
                let (_control, relay) = udp_associate(proxy);
                let reply =
                    try_datagram(relay, ([127, 0, 0, 1], echo.port).into(), marker.as_bytes());
                assert_eq!(
                    reply.as_deref(), Some(marker.as_bytes()),
                    "{kind} {options} {label} UDP, captured requests {:?}, reference client log:\n{}",
                    front.requests.lock().unwrap(), reference_client.log(),
                );
            }
            let seen = front.requests.lock().unwrap();
            let sessions = if method == "PUT" { 3 } else { 4 };
            assert_eq!(seen.len(), sessions, "{kind} {options}: {seen:?}");
            for request in seen.iter() {
                assert_eq!(request.method, method);
                assert_eq!(request.uri, uri, "{kind} {options}");
                if method == "POST" {
                    assert_eq!(request.header("host"), Some("cdn.example"));
                }
                if let Some((name, value)) = header {
                    assert_eq!(request.header(name), Some(value));
                }
            }
            assert_eq!(
                hop.targets(),
                vec![format!("127.0.0.1:{}", front.port); sessions]
            );
        }
    });
}
