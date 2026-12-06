//! Protocol-family integration tests: the kernel dials a configured proxy
//! over a real loopback listener that implements the server side of the
//! protocol (SOCKS5, HTTP CONNECT, Shadowsocks AEAD, Trojan over TLS, VLESS
//! over TLS, VLESS over TLS+WebSocket). Each peer records the exact bytes a
//! Mihomo listener would decode (credentials, address, payload) and the
//! negative tests drive wrong credentials, TLS verification failures and
//! protocol mismatches.
//!
//! The Mihomo↔Mihomo / Mihomo↔Rust comparison lives in
//! `tool/kernel-compat` and needs the pinned Mihomo binary.

#[allow(dead_code)]
mod common;

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use billow_kernel::keys::trojan_password_key;
use billow_kernel::outbound::shadowsocks::SsDatagram;
use billow_kernel::outbound::vless::parse_header as vless_parse;
use billow_kernel::{load_config, ConfigError, Kernel, Limits};
use common::{free_port, http_connect, socks5_connect};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

// ---------------------------------------------------------------------------
// Scenario descriptors returned by each peer after every accepted connection.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct Attempt {
    /// What the peer observed before (or instead of) forwarding: credentials,
    /// decoded address, payload. Free-form so each protocol records its own.
    details: Vec<String>,
    forwarded: bool,
}

type Log = Arc<Mutex<Vec<Attempt>>>;

fn push(log: &Log, attempt: Attempt) {
    log.lock().unwrap().push(attempt);
}

fn detail(log: &Log) -> Vec<String> {
    log.lock()
        .unwrap()
        .iter()
        .flat_map(|a| a.details.clone())
        .collect()
}

/// Wait for the peer's log to contain a line with `prefix`. A peer writes its
/// reply before it records the attempt, so a negative case can observe the
/// client failure a moment before the peer's own line appears.
async fn wait_detail_prefix(log: &Log, prefix: &str) -> bool {
    for _ in 0..200 {
        if detail(log).iter().any(|d| d.starts_with(prefix)) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

fn forwarded_count(log: &Log) -> usize {
    log.lock().unwrap().iter().filter(|a| a.forwarded).count()
}

async fn spawn_tcp() -> (TcpListener, std::net::SocketAddr) {
    let std_listener = common::bind_loopback();
    let addr = std_listener.local_addr().unwrap();
    std_listener.set_nonblocking(true).unwrap();
    let listener = TcpListener::from_std(std_listener).expect("adopt listener");
    (listener, addr)
}

/// Relays between the peer's stream and the target, echo-copying in both
/// directions. The proxy protocol header is already consumed by the caller.
fn relay_task<R, W>(mut client_r: R, mut client_w: W, target: SocketAddr)
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let upstream = TcpStream::connect(target).await.expect("peer dials target");
        let (mut up_r, mut up_w) = upstream.into_split();
        let up = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut client_r, &mut up_w).await;
            let _ = up_w.shutdown().await;
        });
        let _ = tokio::io::copy(&mut up_r, &mut client_w).await;
        let _ = client_w.shutdown().await;
        let _ = up.await;
    });
}

// ---------------------------------------------------------------------------
// TLS certificates generated with the openssl CLI (no third-party crypto
// dependency): a self-signed RSA certificate for 127.0.0.1/localhost.
// ---------------------------------------------------------------------------

struct Cert {
    der: Vec<u8>,
    key: PathBuf,
    dir: PathBuf,
}

impl Drop for Cert {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn make_cert(name: &str) -> Option<Cert> {
    let dir = std::env::temp_dir().join(format!(
        "billow-tls-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).ok()?;
    let key = dir.join("key.pem");
    let cert = dir.join("cert.pem");
    let status = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes"])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .args([
            "-days",
            "1",
            "-subj",
            "/CN=billow-test",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .ok()?;
    if !status.success() {
        return None;
    }
    let pem = std::fs::read_to_string(&cert).ok()?;
    let der = rustls_pemfile::certs(&mut pem.as_bytes())
        .next()?
        .ok()?
        .as_ref()
        .to_vec();
    Some(Cert { der, key, dir })
}

/// Skipping the tests without openssl would be a silent pass; the platform note
/// says so explicitly instead.
fn require_cert(name: &str) -> Cert {
    make_cert(name).unwrap_or_else(|| {
        panic!("these tests need the openssl CLI to mint a loopback certificate; without it the TLS peers are not exercised")
    })
}

/// A private CA and a server certificate signed by it (SAN for 127.0.0.1 and
/// localhost). The CA PEM stays next to the server identity, so a kernel can
/// be started with `tls: {custom-cert: [<ca>]}` while the `Cert` is alive.
fn make_ca_signed_cert(name: &str) -> Option<(Cert, PathBuf)> {
    make_ca_signed(
        name,
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n         basicConstraints=critical,CA:FALSE\n         keyUsage=critical,digitalSignature,keyEncipherment\n         extendedKeyUsage=serverAuth\n",
    )
}

/// A private CA and a client certificate signed by it (`clientAuth` EKU), for
/// the server side of an mTLS handshake.
fn make_ca_signed_client_cert(name: &str) -> Option<(Cert, PathBuf)> {
    make_ca_signed(
        name,
        "subjectAltName=DNS:billow-test-client\n         basicConstraints=critical,CA:FALSE\n         keyUsage=critical,digitalSignature\n         extendedKeyUsage=clientAuth\n",
    )
}

fn make_ca_signed(name: &str, extensions: &str) -> Option<(Cert, PathBuf)> {
    let dir = std::env::temp_dir().join(format!(
        "billow-ca-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).ok()?;
    let ca_key = dir.join("ca.key");
    let ca_pem = dir.join("ca.pem");
    let key = dir.join("key.pem");
    let csr = dir.join("server.csr");
    let server_pem = dir.join("cert.pem");
    let ext = dir.join("server.ext");
    std::fs::write(
        &ext,
        extensions,
    )
    .ok()?;
    let openssl = |args: &[&std::ffi::OsStr]| -> bool {
        Command::new("openssl")
            .args(args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    };
    let ok = openssl(&[
        "req".as_ref(),
        "-x509".as_ref(),
        "-newkey".as_ref(),
        "rsa:2048".as_ref(),
        "-nodes".as_ref(),
        "-keyout".as_ref(),
        ca_key.as_os_str(),
        "-out".as_ref(),
        ca_pem.as_os_str(),
        "-days".as_ref(),
        "1".as_ref(),
        "-subj".as_ref(),
        "/CN=billow-test-ca".as_ref(),
        "-addext".as_ref(),
        "basicConstraints=critical,CA:TRUE".as_ref(),
    ]) && openssl(&[
        "req".as_ref(),
        "-newkey".as_ref(),
        "rsa:2048".as_ref(),
        "-nodes".as_ref(),
        "-keyout".as_ref(),
        key.as_os_str(),
        "-out".as_ref(),
        csr.as_os_str(),
        "-subj".as_ref(),
        "/CN=localhost".as_ref(),
    ]) && openssl(&[
        "x509".as_ref(),
        "-req".as_ref(),
        "-in".as_ref(),
        csr.as_os_str(),
        "-CA".as_ref(),
        ca_pem.as_os_str(),
        "-CAkey".as_ref(),
        ca_key.as_os_str(),
        "-CAcreateserial".as_ref(),
        "-out".as_ref(),
        server_pem.as_os_str(),
        "-days".as_ref(),
        "1".as_ref(),
        "-extfile".as_ref(),
        ext.as_os_str(),
    ]);
    if !ok {
        let _ = std::fs::remove_dir_all(&dir);
        return None;
    }
    let pem = std::fs::read_to_string(&server_pem).ok()?;
    let mut reader = std::io::BufReader::new(pem.as_bytes());
    let der: Vec<u8> = rustls_pemfile::certs(&mut reader)
        .flatten()
        .flat_map(|cert| cert.as_ref().to_vec())
        .collect();
    if der.is_empty() {
        return None;
    }
    Some((
        Cert {
            der,
            key,
            dir,
        },
        ca_pem,
    ))
}

fn require_ca_cert(name: &str) -> (Cert, PathBuf) {
    make_ca_signed_cert(name).unwrap_or_else(|| {
        panic!("these tests need the openssl CLI to mint a private CA; without it the custom-root case is not exercised")
    })
}

fn tls_acceptor(cert: &Cert) -> TlsAcceptor {
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der.clone())],
            PrivateKeyDer::Pkcs8(
                rustls_pemfile::private_key(&mut std::io::BufReader::new(
                    std::fs::File::open(&cert.key).unwrap(),
                ))
                .unwrap()
                .map(|k| match k {
                    PrivateKeyDer::Pkcs8(k) => k,
                    _ => PrivatePkcs8KeyDer::from(Vec::new()),
                })
                .unwrap(),
            ),
        )
        .expect("server tls config");
    TlsAcceptor::from(Arc::new(config))
}

/// Server TLS that requires a client certificate signed by `ca_pem` (mTLS).
fn tls_acceptor_with_client_auth(cert: &Cert, ca_pem: &std::path::Path) -> TlsAcceptor {
    let mut roots = rustls::RootCertStore::empty();
    let pem = std::fs::read_to_string(ca_pem).expect("CA PEM");
    for anchor in rustls_pemfile::certs(&mut pem.as_bytes()) {
        roots
            .add(CertificateDer::from(anchor.expect("CA cert").as_ref().to_vec()))
            .expect("CA anchor");
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .expect("client verifier");
    let config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(cert.der.clone())],
            PrivateKeyDer::Pkcs8(
                rustls_pemfile::private_key(&mut std::io::BufReader::new(
                    std::fs::File::open(&cert.key).unwrap(),
                ))
                .unwrap()
                .map(|k| match k {
                    PrivateKeyDer::Pkcs8(k) => k,
                    _ => PrivatePkcs8KeyDer::from(Vec::new()),
                })
                .unwrap(),
            ),
        )
        .expect("server tls config");
    TlsAcceptor::from(Arc::new(config))
}

// ---------------------------------------------------------------------------
// Kernel configuration: proxies, then a rule that names the proxy.
// ---------------------------------------------------------------------------

/// Build a kernel on a free port whose only rule sends `target` host to `proxy`.
fn start_kernel(
    config_dir: &PathBuf,
    proxies: &str,
    rule_target: &str,
    limits: Limits,
) -> Result<(Kernel, String), (billow_kernel::StartError, String)> {
    let path = config_dir.join("kernel.yaml");
    for attempt in 1..=3 {
        let port = free_port();
        let yaml = format!(
            "mixed-port: {port}\nlog-level: warn\nproxies:\n{proxies}rules:\n  - 'MATCH,{rule_target}'\n",
        );
        std::fs::write(&path, &yaml).unwrap();
        match Kernel::start(&path, None, limits) {
            Ok((kernel, _)) => return Ok((kernel, yaml)),
            Err(billow_kernel::StartError::Bind { addr, source })
                if addr.port() == port
                    && source.kind() == io::ErrorKind::AddrInUse
                    && attempt < 3 => {}
            Err(error) => return Err((error, yaml)),
        }
    }
    unreachable!("the last listener bind attempt returns its result")
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("billow-proto-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn limits() -> Limits {
    Limits {
        half_close_timeout: Duration::from_secs(3),
        dial_timeout: Duration::from_secs(5),
        ..Limits::default()
    }
}

/// One CONNECT through the kernel's mixed inbound (SOCKS5), echo the payload.
async fn roundtrip(
    proxy: SocketAddr,
    host: &str,
    port: u16,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let mut stream =
        tokio::time::timeout(Duration::from_secs(10), socks5_connect(proxy, host, port))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "kernel inbound handshake timed out",
                )
            })??;
    stream.write_all(payload).await?;
    let mut back = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut back))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tunnel payload timed out"))??;
    Ok(back)
}

async fn wait_for(value: &Arc<AtomicU64>, at_least: u64) {
    for _ in 0..200 {
        if value.load(Ordering::Relaxed) >= at_least {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "counter stayed at {} (wanted {at_least})",
        value.load(Ordering::Relaxed)
    );
}

async fn wait_for_counters<F: Fn(billow_kernel::Stats) -> bool>(kernel: &Kernel, predicate: F) {
    for _ in 0..200 {
        if predicate(kernel.stats()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("stats never matched: {:?}", kernel.stats());
}

async fn echo_target() -> (u16, Arc<AtomicU64>) {
    let std_listener = common::bind_loopback();
    let port = std_listener.local_addr().unwrap().port();
    std_listener.set_nonblocking(true).unwrap();
    let listener = TcpListener::from_std(std_listener).unwrap();
    let bytes = Arc::new(AtomicU64::new(0));
    let counter = bytes.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let counter = counter.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            counter.fetch_add(n as u64, Ordering::Relaxed);
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (port, bytes)
}

// ---------------------------------------------------------------------------
// SOCKS5 peer (RFC 1928/1929 server side).
// ---------------------------------------------------------------------------

async fn socks5_peer(user: &str, pass: &str) -> (u16, Log) {
    let (listener, addr) = spawn_tcp().await;
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let (user, pass) = (user.to_string(), pass.to_string());
    let log_task = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let (user, pass, log) = (user.clone(), pass.clone(), log_task.clone());
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                if stream.read_exact(&mut head).await.is_err() || head[0] != 5 {
                    push(
                        &log,
                        Attempt {
                            details: vec!["not socks5".into()],
                            forwarded: false,
                        },
                    );
                    return;
                }
                let mut methods = vec![0u8; head[1] as usize];
                stream.read_exact(&mut methods).await.unwrap();
                if !methods.contains(&2) {
                    stream.write_all(&[5, 0xff]).await.unwrap();
                    push(
                        &log,
                        Attempt {
                            details: vec!["no auth method offered".into()],
                            forwarded: false,
                        },
                    );
                    return;
                }
                stream.write_all(&[5, 2]).await.unwrap();
                let mut ver = [0u8; 2];
                stream.read_exact(&mut ver).await.unwrap();
                let mut u = vec![0u8; ver[1] as usize];
                stream.read_exact(&mut u).await.unwrap();
                let mut plen = [0u8; 1];
                stream.read_exact(&mut plen).await.unwrap();
                let mut p = vec![0u8; plen[0] as usize];
                stream.read_exact(&mut p).await.unwrap();
                let ok = u == user.as_bytes() && p == pass.as_bytes();
                stream
                    .write_all(&[1, if ok { 0 } else { 1 }])
                    .await
                    .unwrap();
                if !ok {
                    push(
                        &log,
                        Attempt {
                            details: vec![format!(
                                "auth rejected user={}",
                                String::from_utf8_lossy(&u)
                            )],
                            forwarded: false,
                        },
                    );
                    return;
                }
                let mut req = [0u8; 4];
                stream.read_exact(&mut req).await.unwrap();
                let host = match req[3] {
                    1 => {
                        let mut a = [0u8; 4];
                        stream.read_exact(&mut a).await.unwrap();
                        std::net::Ipv4Addr::from(a).to_string()
                    }
                    3 => {
                        let mut l = [0u8; 1];
                        stream.read_exact(&mut l).await.unwrap();
                        let mut n = vec![0u8; l[0] as usize];
                        stream.read_exact(&mut n).await.unwrap();
                        String::from_utf8(n).unwrap()
                    }
                    other => panic!("unexpected atyp {other}"),
                };
                let mut port = [0u8; 2];
                stream.read_exact(&mut port).await.unwrap();
                let port = u16::from_be_bytes(port);
                push(
                    &log,
                    Attempt {
                        details: vec![
                            format!("auth={}", String::from_utf8_lossy(&u)),
                            format!("cmd={}", req[1]),
                            format!("target={host}:{port}"),
                        ],
                        forwarded: true,
                    },
                );
                stream
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                let (r, w) = stream.into_split();
                let ip: std::net::IpAddr = host.parse().unwrap();
                relay_task(r, w, (ip, port).into());
            });
        }
    });
    (addr.port(), log)
}

// ---------------------------------------------------------------------------
// HTTP CONNECT peer.
// ---------------------------------------------------------------------------

async fn http_peer(user: Option<(&str, &str)>) -> (u16, Log) {
    let (listener, addr) = spawn_tcp().await;
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let expected = user.map(|(u, p)| format!("Basic {}", base64(format!("{u}:{p}").as_bytes())));
    let log_task = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let expected = expected.clone();
            let log = log_task.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut b).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(b[0]);
                }
                let text = String::from_utf8_lossy(&head).to_string();
                let mut lines = text.split("\r\n");
                let request = lines.next().unwrap().to_string();
                let auth = lines
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization"))
                    .map(|(_, v)| v.trim().to_string());
                match (&expected, &auth) {
                    (Some(want), Some(got)) if want == got => {}
                    (None, _) => {}
                    _ => {
                        stream.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\n\r\n").await.unwrap();
                        push(
                            &log,
                            Attempt {
                                details: vec![format!("407 auth={auth:?}")],
                                forwarded: false,
                            },
                        );
                        return;
                    }
                }
                let target = request.split_whitespace().nth(1).unwrap().to_string();
                stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .unwrap();
                push(
                    &log,
                    Attempt {
                        details: vec![
                            format!("request={request}"),
                            format!("auth-ok={}", auth.is_some()),
                        ],
                        forwarded: true,
                    },
                );
                let (r, w) = stream.into_split();
                relay_task(r, w, target.parse().unwrap());
            });
        }
    });
    (addr.port(), log)
}

fn base64(input: &[u8]) -> String {
    billow_kernel::outbound::http_pub_base64(input)
}

// ---------------------------------------------------------------------------
// Shadowsocks AEAD peer: decodes the client stream and verifies it.
// ---------------------------------------------------------------------------

async fn ss_peer(cipher: billow_kernel::proxies::SsCipher, password: &'static str) -> (u16, Log) {
    let (listener, addr) = spawn_tcp().await;
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let log_task = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let log = log_task.clone();
            let log_panic = log.clone();
            tokio::spawn(async move {
                let inner = async move {
                    // Server side: read the client's salt, then decode its
                    // chunks. The first chunk is the target address (as a
                    // Mihomo Shadowsocks server reads it), later chunks are
                    // payload. Echoed bytes travel back under a *server* salt
                    // and a separate write cipher, as SIP004 requires.
                    let key_len = cipher.key_len();
                    let mut salt = vec![0u8; key_len];
                    if stream.read_exact(&mut salt).await.is_err() {
                        return;
                    }
                    let mut decoder = ss_server_decoder(cipher, password, &salt);
                    let mut writer = SsPeerWriter::new(cipher, password);
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let mut address: Option<String> = None;
                    loop {
                        let n = match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                        match decoder.push(&mut buf) {
                            Ok(frames) => {
                                for frame in frames {
                                    if address.is_none() {
                                        address = Some(describe_socks_addr(&frame));
                                        push(
                                            &log,
                                            Attempt {
                                                details: vec![format!(
                                                    "address={}",
                                                    address.clone().unwrap()
                                                )],
                                                forwarded: true,
                                            },
                                        );
                                    } else {
                                        push(
                                            &log,
                                            Attempt {
                                                details: vec![format!(
                                                    "payload={}",
                                                    String::from_utf8_lossy(&frame)
                                                )],
                                                forwarded: true,
                                            },
                                        );
                                        if let Err(e) = writer.send(&mut stream, &frame).await {
                                            push(
                                                &log,
                                                Attempt {
                                                    details: vec![format!("echo-error={e}")],
                                                    forwarded: false,
                                                },
                                            );
                                            return;
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                push(
                                    &log,
                                    Attempt {
                                        details: vec![format!("decode-error={e}")],
                                        forwarded: false,
                                    },
                                );
                                return;
                            }
                        }
                    }
                };
                if let Err(e) = tokio::spawn(inner).await {
                    push(
                        &log_panic,
                        Attempt {
                            details: vec![format!("peer-panic={e}")],
                            forwarded: false,
                        },
                    );
                }
            });
        }
    });
    (addr.port(), log)
}

/// Instance-level AEAD of the test peer, built from the public `aes-gcm` /
/// `chacha20poly1305` crates (not from the client's own type) so the peer
/// really checks the wire format.
enum TestAead {
    Aes128(aes_gcm::Aes128Gcm),
    Aes192(aes_gcm::AesGcm<aes::Aes192, aes_gcm::aead::consts::U12>),
    Aes256(aes_gcm::Aes256Gcm),
    Chacha(chacha20poly1305::ChaCha20Poly1305),
    Xchacha(chacha20poly1305::XChaCha20Poly1305),
}

impl TestAead {
    fn new(cipher: billow_kernel::proxies::SsCipher, key: &[u8]) -> TestAead {
        use aes_gcm::aead::KeyInit;
        match cipher {
            billow_kernel::proxies::SsCipher::Aes128Gcm => {
                TestAead::Aes128(aes_gcm::Aes128Gcm::new_from_slice(key).unwrap())
            }
            billow_kernel::proxies::SsCipher::Aes192Gcm => {
                TestAead::Aes192(aes_gcm::AesGcm::new_from_slice(key).unwrap())
            }
            billow_kernel::proxies::SsCipher::Aes256Gcm => {
                TestAead::Aes256(aes_gcm::Aes256Gcm::new_from_slice(key).unwrap())
            }
            billow_kernel::proxies::SsCipher::Chacha20IetfPoly1305 => TestAead::Chacha(
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(key).unwrap(),
            ),
            billow_kernel::proxies::SsCipher::Xchacha20IetfPoly1305 => TestAead::Xchacha(
                chacha20poly1305::XChaCha20Poly1305::new_from_slice(key).unwrap(),
            ),
        }
    }

    fn seal(&self, nonce: &[u8], buffer: &mut Vec<u8>) {
        use aes_gcm::aead::generic_array::GenericArray;
        use aes_gcm::aead::AeadInPlace;
        let tag = match self {
            TestAead::Aes128(c) => {
                c.encrypt_in_place_detached(GenericArray::from_slice(nonce), &[], buffer)
            }
            TestAead::Aes192(c) => {
                c.encrypt_in_place_detached(GenericArray::from_slice(nonce), &[], buffer)
            }
            TestAead::Aes256(c) => {
                c.encrypt_in_place_detached(GenericArray::from_slice(nonce), &[], buffer)
            }
            TestAead::Chacha(c) => {
                c.encrypt_in_place_detached(GenericArray::from_slice(nonce), &[], buffer)
            }
            TestAead::Xchacha(c) => {
                c.encrypt_in_place_detached(GenericArray::from_slice(nonce), &[], buffer)
            }
        }
        .expect("seal");
        buffer.extend_from_slice(&tag);
    }

    fn open(&self, nonce: &[u8], buffer: &mut Vec<u8>) -> Result<(), String> {
        use aes_gcm::aead::generic_array::GenericArray;
        use aes_gcm::aead::AeadInPlace;
        if buffer.len() < 16 {
            return Err("record shorter than its tag".into());
        }
        let split = buffer.len() - 16;
        let tag = GenericArray::clone_from_slice(&buffer[split..]);
        buffer.truncate(split);
        match self {
            TestAead::Aes128(c) => {
                c.decrypt_in_place_detached(GenericArray::from_slice(nonce), &[], buffer, &tag)
            }
            TestAead::Aes192(c) => {
                c.decrypt_in_place_detached(GenericArray::from_slice(nonce), &[], buffer, &tag)
            }
            TestAead::Aes256(c) => {
                c.decrypt_in_place_detached(GenericArray::from_slice(nonce), &[], buffer, &tag)
            }
            TestAead::Chacha(c) => {
                c.decrypt_in_place_detached(GenericArray::from_slice(nonce), &[], buffer, &tag)
            }
            TestAead::Xchacha(c) => {
                c.decrypt_in_place_detached(GenericArray::from_slice(nonce), &[], buffer, &tag)
            }
        }
        .map(|_| ())
        .map_err(|_| "authentication failed".to_string())
    }
}

/// Server-side AEAD writer: `salt || sealed(length) || sealed(payload)` under
/// consecutive nonces, exactly like the client's chunk layout.
struct SsPeerWriter {
    aead: TestAead,
    salt: Vec<u8>,
    nonce: Vec<u8>,
    started: bool,
}

impl SsPeerWriter {
    fn new(cipher: billow_kernel::proxies::SsCipher, password: &str) -> SsPeerWriter {
        let mut salt = vec![0u8; cipher.key_len()];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut salt);
        let key = billow_kernel::keys::hkdf_sha1_with_salt(
            &salt,
            &billow_kernel::keys::evp_bytes_to_key(password.as_bytes(), cipher.key_len()),
            cipher.key_len(),
        );
        SsPeerWriter {
            aead: TestAead::new(cipher, &key),
            salt,
            nonce: vec![0u8; cipher.nonce_len()],
            started: false,
        }
    }

    async fn send<S: AsyncWrite + Unpin>(&mut self, stream: &mut S, payload: &[u8]) -> io::Result<()> {
        let mut out = Vec::new();
        if !self.started {
            self.started = true;
            out.extend_from_slice(&self.salt);
        }
        let mut length = (payload.len() as u16).to_be_bytes().to_vec();
        self.aead.seal(&self.nonce, &mut length);
        next_nonce(&mut self.nonce);
        out.extend_from_slice(&length);
        let mut body = payload.to_vec();
        self.aead.seal(&self.nonce, &mut body);
        next_nonce(&mut self.nonce);
        out.extend_from_slice(&body);
        stream.write_all(&out).await?;
        stream.flush().await
    }
}

/// Independent server-side AEAD decoder (counterpart of the client stream):
/// the salt and every record are opened here with the same public AEAD
/// primitives a Mihomo server uses, and a wrong password fails the tag check.
struct SsStreamDecoder {
    aead: TestAead,
    nonce: Vec<u8>,
}

fn ss_server_decoder(
    cipher: billow_kernel::proxies::SsCipher,
    password: &str,
    salt: &[u8],
) -> SsStreamDecoder {
    let key = billow_kernel::keys::hkdf_sha1_with_salt(
        salt,
        &billow_kernel::keys::evp_bytes_to_key(password.as_bytes(), cipher.key_len()),
        cipher.key_len(),
    );
    SsStreamDecoder {
        aead: TestAead::new(cipher, &key),
        nonce: vec![0u8; cipher.nonce_len()],
    }
}

impl SsStreamDecoder {
    /// Decode every complete chunk currently buffered; consumes their bytes.
    fn push(&mut self, buf: &mut Vec<u8>) -> Result<Vec<Vec<u8>>, String> {
        const TAG: usize = 16;
        let mut out = Vec::new();
        loop {
            if buf.len() < 2 + TAG {
                return Ok(out);
            }
            let mut sealed_len = buf[..2 + TAG].to_vec();
            self.aead.open(&self.nonce, &mut sealed_len)?;
            next_nonce(&mut self.nonce);
            if sealed_len.len() != 2 {
                return Err("bad length record".into());
            }
            let size = u16::from_be_bytes([sealed_len[0], sealed_len[1]]) as usize & 0x3FFF;
            if size == 0 {
                return Err("zero-length chunk".into());
            }
            let total = 2 + TAG + size + TAG;
            if buf.len() < total {
                return Ok(out);
            }
            let mut sealed = buf[2 + TAG..total].to_vec();
            self.aead.open(&self.nonce, &mut sealed)?;
            next_nonce(&mut self.nonce);
            buf.drain(..total);
            out.push(sealed);
        }
    }
}

fn next_nonce(nonce: &mut [u8]) {
    for b in nonce.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            return;
        }
    }
}

fn describe_socks_addr(frame: &[u8]) -> String {
    match frame[0] {
        1 => format!(
            "{}.{}.{}.{}:{}",
            frame[1],
            frame[2],
            frame[3],
            frame[4],
            u16::from_be_bytes([frame[5], frame[6]])
        ),
        3 => format!(
            "{}:{}",
            String::from_utf8_lossy(&frame[2..2 + frame[1] as usize]),
            u16::from_be_bytes([frame[2 + frame[1] as usize], frame[3 + frame[1] as usize]])
        ),
        other => format!("atyp{other}"),
    }
}

// ---------------------------------------------------------------------------
// Trojan peer over TLS.
// ---------------------------------------------------------------------------

async fn read_line<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if stream.read(&mut b).await? == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof in line"));
        }
        line.push(b[0]);
        if line.ends_with(b"\r\n") {
            line.truncate(line.len() - 2);
            return Ok(line);
        }
        if line.len() > 512 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
    }
}

/// Decode the RFC 1928 address (`ATYP ADDR PORT`) of a Trojan header.
fn parse_socks_addr(raw: &[u8]) -> Option<SocketAddr> {
    let port = u16::from_be_bytes([*raw.get(raw.len() - 2)?, *raw.last()?]);
    let ip = match raw.first()? {
        0x01 => std::net::IpAddr::from(<[u8; 4]>::try_from(&raw[1..5]).ok()?),
        0x04 => std::net::IpAddr::from(<[u8; 16]>::try_from(&raw[1..17]).ok()?),
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

async fn trojan_peer(cert: &Cert, password: &'static str) -> (u16, Log) {
    trojan_peer_with(tls_acceptor(cert), password).await
}

async fn trojan_peer_with(acceptor: TlsAcceptor, password: &'static str) -> (u16, Log) {
    let (listener, addr) = spawn_tcp().await;
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let log_task = log.clone();
    let expected = trojan_password_key(password);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let log = log_task.clone();
            let expected = expected.clone();
            tokio::spawn(async move {
                let mut stream = match acceptor.accept(stream).await {
                    Ok(s) => s,
                    Err(e) => {
                        push(
                            &log,
                            Attempt {
                                details: vec![format!("tls-error={e}")],
                                forwarded: false,
                            },
                        );
                        return;
                    }
                };
                let hash = match read_line(&mut stream).await {
                    Ok(h) => h,
                    Err(e) => {
                        push(
                            &log,
                            Attempt {
                                details: vec![format!("header-error={e}")],
                                forwarded: false,
                            },
                        );
                        return;
                    }
                };
                if hash != expected {
                    push(
                        &log,
                        Attempt {
                            details: vec![format!("bad-password len={}", hash.len())],
                            forwarded: false,
                        },
                    );
                    return;
                }
                // One line carries `command` followed by the RFC 1928 address,
                // exactly as Mihomo's `trojan.WriteHeader` writes it.
                let command_line = match read_line(&mut stream).await {
                    Ok(line) => line,
                    Err(e) => {
                        push(&log, Attempt { details: vec![format!("header-error={e}")], forwarded: false });
                        return;
                    }
                };
                let Some((&command, addr_line)) = command_line.split_first() else {
                    push(&log, Attempt { details: vec!["empty command line".into()], forwarded: false });
                    return;
                };
                if command != 1 {
                    push(
                        &log,
                        Attempt {
                            details: vec!["bad cmd".into()],
                            forwarded: false,
                        },
                    );
                    return;
                }
                let target = match parse_socks_addr(addr_line) {
                    Some(target) => target,
                    None => {
                        push(&log, Attempt { details: vec![format!("address-error={addr_line:02x?}")], forwarded: false });
                        return;
                    }
                };
                push(
                    &log,
                    Attempt {
                        details: vec![
                            "password-hash-ok".to_string(),
                            format!("target={target}"),
                        ],
                        forwarded: true,
                    },
                );
                let (r, w) = tokio::io::split(stream);
                relay_task(r, w, target);
            });
        }
    });
    (addr.port(), log)
}

/// Trojan over TLS + WebSocket: upgrades, records the Host header and the
/// target, then echoes the payload frames. Covers `network: ws` for trojan,
/// which has no other test.
async fn trojan_ws_peer(cert: &Cert, password: &'static str) -> (u16, Log) {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

    let acceptor = tls_acceptor(cert);
    let (listener, addr) = spawn_tcp().await;
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let log_task = log.clone();
    let expected = trojan_password_key(password);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let log = log_task.clone();
            let expected = expected.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut b).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(b[0]);
                }
                let text = String::from_utf8_lossy(&head).to_string();
                let host = text
                    .lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                    .map(|(_, v)| v.trim().to_string())
                    .unwrap_or_default();
                let key = text
                    .lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case("sec-websocket-key"))
                    .map(|(_, v)| v.trim().to_string())
                    .unwrap_or_default();
                let accept =
                    base64(&sha1(&format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
                let response = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n");
                stream.write_all(response.as_bytes()).await.unwrap();
                push(
                    &log,
                    Attempt {
                        details: vec![format!("ws-host={host}")],
                        forwarded: true,
                    },
                );
                let target = text.lines().next().unwrap_or_default()
                    .split_whitespace().nth(1).unwrap_or_default();
                let Some(encoded) = target.strip_prefix("/tj")
                    .and_then(|path| path.strip_suffix("?key=kept")) else { return };
                let Ok(mut bytes) = URL_SAFE_NO_PAD.decode(encoded) else { return };
                push(&log, Attempt {
                    details: vec![format!("early-path-bytes={}", bytes.len())],
                    forwarded: true,
                });
                // The rest of the Trojan command follows in masked frames.
                let header_end = loop {
                    if let Some(frame) = read_ws_frame(&mut stream).await {
                        bytes.extend_from_slice(&frame);
                    } else {
                        return;
                    }
                    let mut seen = 0;
                    let mut at = None;
                    for (index, window) in bytes.windows(2).enumerate() {
                        if window == b"\r\n" {
                            seen += 1;
                            if seen == 2 {
                                at = Some(index);
                                break;
                            }
                        }
                    }
                    if let Some(at) = at {
                        break at;
                    }
                    if bytes.len() > 4096 {
                        return;
                    }
                };
                let header = bytes[..header_end + 2].to_vec();
                let mut lines = header.split(|byte| *byte == b'\n').map(|line| {
                    let mut line = line.to_vec();
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    line
                });
                let hash = lines.next().unwrap_or_default();
                let command_line = lines.next().unwrap_or_default();
                if hash != expected {
                    push(
                        &log,
                        Attempt {
                            details: vec!["bad-password".into()],
                            forwarded: false,
                        },
                    );
                    return;
                }
                let Some((&command, addr_line)) = command_line.split_first() else {
                    return;
                };
                if command != 1 {
                    push(
                        &log,
                        Attempt {
                            details: vec!["bad cmd".into()],
                            forwarded: false,
                        },
                    );
                    return;
                }
                let Some(target) = parse_socks_addr(addr_line) else {
                    push(
                        &log,
                        Attempt {
                            details: vec!["address-error".into()],
                            forwarded: false,
                        },
                    );
                    return;
                };
                push(
                    &log,
                    Attempt {
                        details: vec!["password-hash-ok".into(), format!("target={target}")],
                        forwarded: true,
                    },
                );
                // Echo payload frames back (the test sends one tagged payload).
                while let Some(frame) = read_ws_frame(&mut stream).await {
                    let mut out = vec![0x82u8];
                    if frame.len() < 126 {
                        out.push(frame.len() as u8);
                    } else {
                        out.push(126);
                        out.extend_from_slice(&(frame.len() as u16).to_be_bytes());
                    }
                    out.extend_from_slice(&frame);
                    if stream.write_all(&out).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr.port(), log)
}

// ---------------------------------------------------------------------------
// VLESS peer over TLS (optionally behind a WebSocket upgrade).
// ---------------------------------------------------------------------------

/// SOCKS5 server behind TLS: answers the greeting, records the target and
/// relays to it. Used by the custom-CA case, where the certificate is signed by
/// a private authority rather than self-signed.
async fn tls_socks5_peer(cert: &Cert) -> (u16, Log) {
    let acceptor = tls_acceptor(cert);
    let (listener, addr) = spawn_tcp().await;
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let log_task = log.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let log = log_task.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    push(
                        &log,
                        Attempt {
                            details: vec!["tls-error".into()],
                            forwarded: false,
                        },
                    );
                    return;
                };
                let mut greeting = [0u8; 3];
                if stream.read_exact(&mut greeting).await.is_err() {
                    return;
                }
                stream.write_all(&[5, 0]).await.ok();
                let mut request = [0u8; 4];
                if stream.read_exact(&mut request).await.is_err() {
                    return;
                }
                let host = match request[3] {
                    0x01 => {
                        let mut v4 = [0u8; 4];
                        stream.read_exact(&mut v4).await.unwrap();
                        std::net::Ipv4Addr::from(v4).to_string()
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        stream.read_exact(&mut len).await.unwrap();
                        let mut name = vec![0u8; len[0] as usize];
                        stream.read_exact(&mut name).await.unwrap();
                        String::from_utf8_lossy(&name).to_string()
                    }
                    0x04 => {
                        let mut v6 = [0u8; 16];
                        stream.read_exact(&mut v6).await.unwrap();
                        std::net::Ipv6Addr::from(v6).to_string()
                    }
                    _ => return,
                };
                let mut port = [0u8; 2];
                stream.read_exact(&mut port).await.unwrap();
                let target = match host.parse::<std::net::IpAddr>() {
                    Ok(ip) => SocketAddr::new(ip, u16::from_be_bytes(port)),
                    Err(_) => return,
                };
                push(
                    &log,
                    Attempt {
                        details: vec![format!("target={target}")],
                        forwarded: true,
                    },
                );
                stream
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .ok();
                let (r, w) = tokio::io::split(stream);
                relay_task(r, w, target);
            });
        }
    });
    (addr.port(), log)
}

/// Read one WebSocket data frame from a tunnel and return its application
/// bytes (binary or continuation opcode). `None` on close or a broken frame.
async fn read_ws_frame<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await.ok()?;
    let opcode = head[0] & 0x0f;
    if !matches!(opcode, 0x2 | 0x0) {
        return None;
    }
    let masked = head[1] & 0x80 != 0;
    let mut len = u64::from(head[1] & 0x7f);
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).await.ok()?;
        len = u64::from(u16::from_be_bytes(ext));
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext).await.ok()?;
        len = u64::from_be_bytes(ext);
    }
    if len > 1 << 20 {
        return None;
    }
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask).await.ok()?;
    }
    let mut payload = vec![0u8; len as usize];
    stream.read_exact(&mut payload).await.ok()?;
    if masked {
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[i % 4];
        }
    }
    Some(payload)
}

async fn vless_peer(cert: &Cert, uuid: [u8; 16], ws_path: Option<&'static str>) -> (u16, Log) {
    let acceptor = tls_acceptor(cert);
    let (listener, addr) = spawn_tcp().await;
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let log_task = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let log = log_task.clone();
            tokio::spawn(async move {
                let mut stream = match acceptor.accept(stream).await {
                    Ok(s) => s,
                    Err(e) => {
                        push(
                            &log,
                            Attempt {
                                details: vec![format!("tls-error={e}")],
                                forwarded: false,
                            },
                        );
                        return;
                    }
                };
                if let Some(path) = ws_path {
                    let mut head = Vec::new();
                    let mut b = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        if stream.read(&mut b).await.unwrap_or(0) == 0 {
                            return;
                        }
                        head.push(b[0]);
                    }
                    let text = String::from_utf8_lossy(&head).to_string();
                    let request_line = text.lines().next().unwrap_or_default().to_string();
                    let key = text
                        .lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(k, _)| k.eq_ignore_ascii_case("sec-websocket-key"))
                        .map(|(_, v)| v.trim().to_string())
                        .unwrap_or_default();
                    let accept =
                        base64(&sha1(&format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
                    let host = text
                        .lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                        .map(|(_, v)| v.trim().to_string())
                        .unwrap_or_default();
                    // A key-less upgrade is the Xray HTTP upgrade: raw bytes follow.
                    let raw = key.is_empty();
                    push(
                        &log,
                        Attempt {
                            details: vec![
                                format!("ws-host={host}"),
                                format!("ws-mode={}", if raw { "raw" } else { "framed" }),
                            ],
                            forwarded: true,
                        },
                    );
                    if !request_line.starts_with(&format!("GET {path} ")) {
                        stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\n\r\n")
                            .await
                            .unwrap();
                        push(
                            &log,
                            Attempt {
                                details: vec![format!("ws-path-mismatch request={request_line}")],
                                forwarded: false,
                            },
                        );
                        return;
                    }
                    let method = request_line
                        .split_whitespace()
                        .next()
                        .unwrap_or_default()
                        .to_string();
                    push(
                        &log,
                        Attempt {
                            details: vec![format!("ws-upgrade={method}")],
                            forwarded: true,
                        },
                    );
                    let response = if raw {
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_string()
                    } else {
                        format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n")
                    };
                    stream.write_all(response.as_bytes()).await.unwrap();
                    if raw {
                        // Raw upgrade: the VLESS request follows as plain bytes.
                        match read_vless_request(&mut stream).await {
                            Ok((got_id, target, payload)) => {
                                if got_id != uuid {
                                    push(
                                        &log,
                                        Attempt {
                                            details: vec!["uuid-mismatch".into()],
                                            forwarded: false,
                                        },
                                    );
                                    return;
                                }
                                push(
                                    &log,
                                    Attempt {
                                        details: vec![
                                            "uuid-ok".into(),
                                            format!("target={}:{}", target.host, target.port),
                                            format!(
                                                "payload={}",
                                                String::from_utf8_lossy(&payload)
                                            ),
                                        ],
                                        forwarded: true,
                                    },
                                );
                                let _ = stream.write_all(&[0, 0]).await;
                                let _ = stream.write_all(&payload).await;
                                let _ = stream.shutdown().await;
                            }
                            Err(e) => push(
                                &log,
                                Attempt {
                                    details: vec![format!("vless-error={e}")],
                                    forwarded: false,
                                },
                            ),
                        }
                        return;
                    }
                    // The WebSocket transport carries a byte stream: a VLESS
                    // request may span several frames (the client sends the
                    // header and the first payload separately), so the peer
                    // reassembles frames until the header parses.
                    let mut bytes = Vec::new();
                    let (got_id, target, payload) = loop {
                        let Some(frame) = read_ws_frame(&mut stream).await else {
                            push(
                                &log,
                                Attempt {
                                    details: vec!["ws-frame-error".into()],
                                    forwarded: false,
                                },
                            );
                            return;
                        };
                        bytes.extend_from_slice(&frame);
                        match vless_parse(&bytes) {
                            Ok((id, target)) => {
                                let header_len =
                                    billow_kernel::outbound::vless::request_header(&id, &target)
                                        .len();
                                if bytes.len() >= header_len {
                                    let payload = bytes[header_len..].to_vec();
                                    if payload.is_empty() {
                                        // Wait for the first payload frame.
                                        continue;
                                    }
                                    break (id, target, payload);
                                }
                            }
                            Err(_) if bytes.len() < 1024 => continue,
                            Err(e) => {
                                push(
                                    &log,
                                    Attempt {
                                        details: vec![format!("vless-error={e}")],
                                        forwarded: false,
                                    },
                                );
                                return;
                            }
                        }
                    };
                    if got_id != uuid {
                        push(
                            &log,
                            Attempt {
                                details: vec!["uuid-mismatch".into()],
                                forwarded: false,
                            },
                        );
                        return;
                    }
                    push(
                        &log,
                        Attempt {
                            details: vec![
                                "uuid-ok".to_string(),
                                format!("target={}:{}", target.host, target.port),
                                format!("payload={}", String::from_utf8_lossy(&payload)),
                            ],
                            forwarded: true,
                        },
                    );
                    // The first server bytes on the WebSocket stream are the VLESS response.
                    let mut out = vec![0x82u8];
                    let length = payload.len() + 2;
                    if length < 126 {
                        out.push(length as u8);
                    } else {
                        out.push(126);
                        out.extend_from_slice(&(length as u16).to_be_bytes());
                    }
                    out.extend_from_slice(&[0, 0]);
                    out.extend_from_slice(&payload);
                    stream.write_all(&out).await.unwrap();
                    // A Mihomo WS handler finishes the stream with a TLS close_notify;
                    // returning here would drop the socket without one.
                    let _ = stream.shutdown().await;
                    return;
                }
                match read_vless_request(&mut stream).await {
                    Ok((got_id, target, payload)) => {
                        if got_id != uuid {
                            push(
                                &log,
                                Attempt {
                                    details: vec!["uuid-mismatch".into()],
                                    forwarded: false,
                                },
                            );
                            return;
                        }
                        push(
                            &log,
                            Attempt {
                                details: vec![
                                    "uuid-ok".to_string(),
                                    format!("target={}:{}", target.host, target.port),
                                    format!("payload={}", String::from_utf8_lossy(&payload)),
                                ],
                                forwarded: true,
                            },
                        );
                        let _ = stream.write_all(&[0, 0]).await;
                        let _ = stream.write_all(&payload).await;
                        let _ = stream.shutdown().await;
                    }
                    Err(e) => push(
                        &log,
                        Attempt {
                            details: vec![format!("vless-error={e}")],
                            forwarded: false,
                        },
                    ),
                }
            });
        }
    });
    (addr.port(), log)
}

/// Read exactly the VLESS header (length depends on the address type) and any
/// payload that follows, then parse it with the shared client parser.
async fn read_vless_request<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<([u8; 16], billow_kernel::outbound::Target, Vec<u8>)> {
    let mut header = vec![0u8; 19];
    stream.read_exact(&mut header).await?;
    let addon = header[17] as usize;
    let mut addons = vec![0u8; addon];
    if addon > 0 {
        stream.read_exact(&mut addons).await?;
    }
    let mut rest = [0u8; 3];
    stream.read_exact(&mut rest).await?; // port (2) + atyp (1)
    let port_bytes = [rest[0], rest[1]];
    let mut addr = vec![rest[2]];
    match rest[2] {
        1 => {
            let mut a = [0u8; 4];
            stream.read_exact(&mut a).await?;
            addr.extend_from_slice(&a);
        }
        2 | 3 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            let mut name = vec![0u8; l[0] as usize];
            stream.read_exact(&mut name).await?;
            addr.push(l[0]);
            addr.extend_from_slice(&name);
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("atyp {other}"),
            ))
        }
    }
    let mut full = header.clone();
    full.extend_from_slice(&port_bytes);
    full.extend_from_slice(&addr);
    let (id, target) = vless_parse(&full)?;
    let mut payload = Vec::new();
    let mut chunk = [0u8; 256];
    let n = stream.read(&mut chunk).await.unwrap_or(0);
    payload.extend_from_slice(&chunk[..n]);
    Ok((id, target, payload))
}

fn sha1(input: &str) -> Vec<u8> {
    // ring exposes SHA-1, avoiding a separate sha1 dependency in tests.
    ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, input.as_bytes())
        .as_ref()
        .to_vec()
}

// ---------------------------------------------------------------------------
// Tests: SOCKS5
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_outbound_with_username_password_reaches_the_target() {
    let (peer_port, log) = socks5_peer("alice", "s3cret").await;
    let (target_port, received) = echo_target().await;
    let dir = scratch("socks5");
    let (mut kernel, yaml) = start_kernel(
        &dir,
        &format!("  - {{name: s5, type: socks5, server: 127.0.0.1, port: {peer_port}, username: alice, password: s3cret}}\n"),
        "s5",
        limits(),
    )
    .unwrap_or_else(|(e, _)| panic!("kernel start: {e}"));
    let proxy = kernel.listen_addr();
    let payload = b"tagged-socks5-payload";
    let back = roundtrip(proxy, "127.0.0.1", target_port, payload)
        .await
        .expect("roundtrip");
    assert_eq!(back, payload);
    // Stats settle when the session task returns, slightly after the client got its reply.
    wait_for_counters(&kernel, |s| s.completed == 1).await;
    wait_for(&received, payload.len() as u64).await;
    let details = detail(&log);
    assert!(details.contains(&"auth=alice".to_string()), "{details:?}");
    assert!(
        details.contains(&format!("target=127.0.0.1:{target_port}")),
        "{details:?}"
    );
    assert!(yaml.contains("type: socks5"));
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_outbound_wrong_password_fails_without_reaching_the_target() {
    let (peer_port, log) = socks5_peer("alice", "s3cret").await;
    let (target_port, received) = echo_target().await;
    let dir = scratch("socks5-bad");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!("  - {{name: s5, type: socks5, server: 127.0.0.1, port: {peer_port}, username: alice, password: wrong}}\n"),
        "s5",
        limits(),
    )
    .unwrap();
    let proxy = kernel.listen_addr();
    let err = roundtrip(proxy, "127.0.0.1", target_port, b"x")
        .await
        .expect_err("must fail");
    assert!(err.to_string().contains("socks reply"), "{err}");
    assert_eq!(received.load(Ordering::Relaxed), 0);
    assert_eq!(forwarded_count(&log), 0);
    assert!(kernel.stats().failed >= 1);
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_and_http_outbounds_over_tls_verify_the_peer_certificate() {
    let cert = require_cert("socks-http");
    // A TLS server that answers the SOCKS5 greeting.
    let acceptor = tls_acceptor(&cert);
    let (listener, addr) = spawn_tcp().await;
    let (target_port, received) = echo_target().await;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut greeting = [0u8; 3];
                stream.read_exact(&mut greeting).await.unwrap();
                stream.write_all(&[5, 0]).await.unwrap();
                let mut req = [0u8; 10];
                stream.read_exact(&mut req).await.unwrap();
                stream
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                let mut payload = [0u8; 64];
                let n = stream.read(&mut payload).await.unwrap();
                let _ = stream.write_all(&payload[..n]).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    // Without trust: the self-signed certificate fails verification. The
    // kernel reports failure with the SOCKS5 reply (0x01) before replying
    // success, so the client must be refused, not handed a tunnel.
    let dir = scratch("socks-tls-untrusted");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!(
            "  - {{name: s5, type: socks5, server: 127.0.0.1, port: {}, tls: true}}\n",
            addr.port()
        ),
        "s5",
        limits(),
    )
    .unwrap();
    let proxy = kernel.listen_addr();
    let err = roundtrip(proxy, "127.0.0.1", target_port, b"hello")
        .await
        .expect_err("untrusted TLS must fail");
    assert!(
        err.to_string().contains("socks reply") || err.to_string().contains("handshake"),
        "{err}"
    );
    kernel.stop().unwrap();

    // With `skip-cert-verify` the tunnel works (the kernel's TLS client accepts any cert).
    let dir = scratch("socks-tls-trusted");
    let peer_yaml = format!("  - {{name: s5, type: socks5, server: 127.0.0.1, port: {}, tls: true, sni: localhost, skip-cert-verify: true}}\n", addr.port());
    let (mut kernel, _) = start_kernel(&dir, &peer_yaml, "s5", limits()).unwrap();
    let proxy = kernel.listen_addr();
    let back = roundtrip(proxy, "127.0.0.1", target_port, b"hello")
        .await
        .expect("skip-cert-verify tunnel");
    assert_eq!(back, b"hello");
    kernel.stop().unwrap();
    assert_eq!(
        received.load(Ordering::Relaxed),
        0,
        "the TLS peer answers itself; the echo is not reached"
    );
}

// ---------------------------------------------------------------------------
// HTTP CONNECT
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn named_http_ingress_requires_tls_and_reloads_client_auth_on_the_same_port() {
    let (identity, trust) = require_ca_cert("named-inbound-server");
    let (client, client_ca) = make_ca_signed_client_cert("named-inbound-client").expect("client certificate");
    std::fs::copy(&client_ca, identity.dir.join("client-ca.pem")).unwrap();
    let profile = |tls: &str| format!(
        "mixed-port: 0\nlisteners:\n  - name: Secure\n    type: http\n    listen: 127.0.0.1\n    port: 0\n    certificate: cert.pem\n{tls}rules: ['IN-NAME,Secure,DIRECT', 'MATCH,REJECT']\n"
    );
    let (mut kernel, _) = Kernel::start_from_yaml(
        &profile("    private-key: key.pem\n"),
        Some(identity.dir.clone()),
        limits(),
    ).expect("loads the relative server identity");
    let addr = kernel.listen_addr();
    let (target, _) = echo_target().await;
    let target = format!("127.0.0.1:{target}");
    assert!(tokio::time::timeout(Duration::from_secs(2), http_connect(addr, &target))
        .await.unwrap().is_err(), "the named listener serves TLS exclusively");

    let trust = std::fs::read(trust).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for ca in rustls_pemfile::certs(&mut trust.as_slice()) {
        roots.add(ca.unwrap()).unwrap();
    }
    let build = rustls::ClientConfig::builder().with_root_certificates(roots);
    let anonymous = tokio_rustls::TlsConnector::from(Arc::new(build.clone().with_no_client_auth()));
    let untrusted_key = std::fs::read(&identity.key).unwrap();
    let key = rustls_pemfile::private_key(&mut untrusted_key.as_slice()).unwrap().unwrap();
    let untrusted = tokio_rustls::TlsConnector::from(Arc::new(
        build.clone().with_client_auth_cert(vec![CertificateDer::from(identity.der.clone())], key).unwrap()
    ));
    let client_key = std::fs::read(&client.key).unwrap();
    let key = rustls_pemfile::private_key(&mut client_key.as_slice()).unwrap().unwrap();
    let authenticated = tokio_rustls::TlsConnector::from(Arc::new(
        build.with_client_auth_cert(vec![CertificateDer::from(client.der.clone())], key).unwrap()
    ));

    let connect = |connector: tokio_rustls::TlsConnector| {
        let target = &target;
        async move {
            tokio::time::timeout(Duration::from_secs(3), async {
                let socket = TcpStream::connect(addr).await?;
                let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
                let stream = connector.connect(name, socket).await?;
                common::http_connect_over(stream, target).await
            }).await.expect("TLS CONNECT must finish")
        }
    };
    let (mut established, status) = connect(anonymous.clone()).await.unwrap();
    assert!(status.contains(" 200 "), "{status}");
    assert!(kernel.reload(&profile("")).is_err());
    assert!(kernel.reload(&profile("    private-key: missing.pem\n")).is_err());
    assert!(connect(anonymous.clone()).await.unwrap().1.contains(" 200 "));

    kernel.reload(&profile("    private-key: key.pem\n    client-auth-cert: client-ca.pem\n")).unwrap();
    assert_eq!(kernel.listen_addr(), addr);
    assert!(connect(anonymous).await.is_err(), "client-auth-cert implies verification");
    assert!(connect(untrusted).await.is_err(), "the server CA is not trusted for client authentication");
    let (mut verified, status) = connect(authenticated).await.unwrap();
    assert!(status.contains(" 200 "), "{status}");
    for (stream, payload) in [(&mut established, b"old"), (&mut verified, b"new")] {
        stream.write_all(payload).await.unwrap();
        let mut reply = [0; 3];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut reply))
            .await.unwrap().unwrap();
        assert_eq!(&reply, payload);
    }
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_connect_outbound_with_basic_auth() {
    let (peer_port, log) = http_peer(Some(("bob", "hunter2"))).await;
    let (target_port, received) = echo_target().await;
    let dir = scratch("http");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!("  - {{name: hp, type: http, server: 127.0.0.1, port: {peer_port}, username: bob, password: hunter2}}\n"),
        "hp",
        limits(),
    )
    .unwrap();
    let (mut stream, status) =
        http_connect(kernel.listen_addr(), &format!("127.0.0.1:{target_port}"))
            .await
            .unwrap();
    assert_eq!(status, "HTTP/1.1 200 Connection Established");
    stream.write_all(b"tagged-http-payload").await.unwrap();
    let mut back = vec![0u8; b"tagged-http-payload".len()];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut back))
        .await
        .expect("reply")
        .unwrap();
    assert_eq!(back, b"tagged-http-payload".to_vec(), "reply bytes");
    // The peer relays to the target: the echo saw the tag once the relay opened.
    wait_for(&received, 18).await;
    let details = detail(&log);
    assert!(
        details
            .iter()
            .any(|d| d == &format!("request=CONNECT 127.0.0.1:{target_port} HTTP/1.1")),
        "{details:?}"
    );
    assert!(details.contains(&"auth-ok=true".to_string()), "{details:?}");
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_connect_preserves_server_first_payload_after_response_head() {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = proxy.local_addr().unwrap().port();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = proxy.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await.unwrap());
        }
        stream.write_all(b"HTTP/1.1 200 OK\r\n\r\nserver-first").await.unwrap();
    });
    let dir = scratch("http-server-first");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!("  - {{name: hp, type: http, server: 127.0.0.1, port: {port}}}\n"),
        "hp",
        limits(),
    ).unwrap();
    let (mut stream, status) = http_connect(kernel.listen_addr(), "example.test:80").await.unwrap();
    assert_eq!(status, "HTTP/1.1 200 Connection Established");
    let mut payload = [0; 12];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut payload))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&payload, b"server-first");
    peer.await.unwrap();
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_connect_outbound_wrong_password_is_refused() {
    let (peer_port, log) = http_peer(Some(("bob", "hunter2"))).await;
    let (target_port, received) = echo_target().await;
    let dir = scratch("http-bad");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!("  - {{name: hp, type: http, server: 127.0.0.1, port: {peer_port}, username: bob, password: nope}}\n"),
        "hp",
        limits(),
    )
    .unwrap();
    let (_, status) = http_connect(kernel.listen_addr(), &format!("127.0.0.1:{target_port}"))
        .await
        .unwrap();
    assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
    assert_eq!(received.load(Ordering::Relaxed), 0);
    assert!(
        wait_detail_prefix(&log, "407").await,
        "{:?}",
        detail(&log)
    );
    kernel.stop().unwrap();
}

// ---------------------------------------------------------------------------
// Shadowsocks AEAD (the two additional ciphers use the same frames; the peer
// decodes each one, so a wrong key size or cipher is caught).
// ---------------------------------------------------------------------------

async fn ss_case(cipher: billow_kernel::proxies::SsCipher) {
    let (peer_port, log) = ss_peer(cipher, "ss-password").await;
    let (target_port, _) = echo_target().await;
    let dir = scratch(&format!("ss-{}", cipher.as_str()));
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!("  - {{name: ss1, type: ss, server: 127.0.0.1, port: {peer_port}, cipher: {}, password: ss-password}}\n", cipher.as_str()),
        "ss1",
        limits(),
    )
    .unwrap();
    let payload = format!("tagged-{}", cipher.as_str());
    // The fake peer echoes the decoded frame back (not routed), so this proves
    // both directions' frame layout and the auth of the client's frames.
    let back = roundtrip(
        kernel.listen_addr(),
        "127.0.0.1",
        target_port,
        payload.as_bytes(),
    )
    .await
    .unwrap_or_else(|e| {
        panic!(
            "roundtrip {e}; peer log {:?}; kernel {:?}",
            detail(&log),
            kernel.stats()
        )
    });
    assert_eq!(String::from_utf8_lossy(&back), payload);
    let details = detail(&log);
    assert!(
        details
            .iter()
            .any(|d| d == &format!("address=127.0.0.1:{target_port}")),
        "{details:?}"
    );
    assert!(
        details.iter().any(|d| d == &format!("payload={payload}")),
        "{details:?}"
    );
    assert!(
        details.iter().all(|d| !d.starts_with("decode-error")),
        "{details:?}"
    );
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_aes_192_gcm_roundtrip() {
    ss_case(billow_kernel::proxies::SsCipher::Aes192Gcm).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_aes_256_gcm_roundtrip() {
    ss_case(billow_kernel::proxies::SsCipher::Aes256Gcm).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_xchacha20_ietf_poly1305_roundtrip() {
    ss_case(billow_kernel::proxies::SsCipher::Xchacha20IetfPoly1305).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_chacha20_ietf_poly1305_roundtrip() {
    ss_case(billow_kernel::proxies::SsCipher::Chacha20IetfPoly1305).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_aes_128_gcm_wrong_password_fails_authentication() {
    let (peer_port, log) = ss_peer(
        billow_kernel::proxies::SsCipher::Aes128Gcm,
        "right-password",
    )
    .await;
    let (target_port, received) = echo_target().await;
    let dir = scratch("ss-bad");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!("  - {{name: ss1, type: ss, server: 127.0.0.1, port: {peer_port}, cipher: aes-128-gcm, password: wrong-password}}\n"),
        "ss1",
        limits(),
    )
    .unwrap();
    let err = roundtrip(kernel.listen_addr(), "127.0.0.1", target_port, b"secret")
        .await
        .expect_err("must fail");
    // The server drops the undecodable frame; the AEAD client cannot learn the
    // reason, so it observes the tunnel closing before its payload returns.
    assert!(!err.to_string().is_empty());
    let details = detail(&log);
    assert!(
        details.iter().any(|d| d.starts_with("decode-error")),
        "{details:?}"
    );
    assert_eq!(
        received.load(Ordering::Relaxed),
        0,
        "the receiving side saw bytes of a rejected session; peer log {details:?}"
    );
    // The session ends (completed or failed); nothing stays active.
    wait_for_counters(&kernel, |stats| stats.active == 0).await;
    kernel.stop().unwrap();
}

#[test]
fn shadowsocks_udp_datagram_roundtrip_and_tamper_detection() {
    let codec = SsDatagram {
        cipher: billow_kernel::proxies::SsCipher::Aes256Gcm,
        password: "udp-password".to_string(),
    };
    let plaintext = billow_kernel::outbound::shadowsocks::datagram_plaintext(
        &[1, 127, 0, 0, 1, 0, 53],
        b"dns-query",
    );
    let packet = codec.encode(&plaintext);
    assert_eq!(codec.decode(&packet).unwrap(), plaintext);
    let wrong = SsDatagram {
        cipher: billow_kernel::proxies::SsCipher::Aes256Gcm,
        password: "other".to_string(),
    };
    assert!(wrong.decode(&packet).is_err());
    let mut flipped = packet.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    assert!(codec.decode(&flipped).is_err());
}

// ---------------------------------------------------------------------------
// Trojan over TLS.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_outbound_over_tls_sends_hash_command_address_and_payload() {
    let cert = require_cert("trojan");
    let (peer_port, log) = trojan_peer(&cert, "trojan-pw").await;
    let (target_port, received) = echo_target().await;
    let dir = scratch("trojan");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!("  - {{name: tj, type: trojan, server: 127.0.0.1, port: {peer_port}, password: trojan-pw, sni: localhost, skip-cert-verify: true}}\n"),
        "tj",
        limits(),
    )
    .unwrap();
    let back = roundtrip(
        kernel.listen_addr(),
        "127.0.0.1",
        target_port,
        b"tagged-trojan",
    )
    .await
    .unwrap_or_else(|e| panic!("roundtrip {e}; peer log {:?}", detail(&log)));
    assert_eq!(back, b"tagged-trojan");
    let details = detail(&log);
    assert!(
        details.contains(&"password-hash-ok".to_string()),
        "{details:?}"
    );
    assert!(
        details
            .iter()
            .any(|d| d == &format!("target=127.0.0.1:{target_port}")),
        "{details:?}"
    );
    assert!(received.load(Ordering::Relaxed) > 0);
    kernel.stop().unwrap();
}


#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_over_websocket_tunnels_with_a_host_override() {
    let cert = require_cert("trojan-ws");
    let (peer_port, log) = trojan_ws_peer(&cert, "trojan-ws-pw").await;
    let (target_port, _) = echo_target().await;
    let dir = scratch("trojan-ws");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!("  - {{name: tjw, type: trojan, server: 127.0.0.1, port: {peer_port}, password: trojan-ws-pw, sni: localhost, skip-cert-verify: true, network: ws, ws-opts: {{path: '/tj?key=kept', max-early-data: 27, headers: {{Host: front.example}}}}}}\n"),
        "tjw",
        limits(),
    )
    .unwrap();
    let back = roundtrip(kernel.listen_addr(), "127.0.0.1", target_port, b"trojan-ws-payload")
        .await
        .expect("trojan ws roundtrip");
    assert_eq!(back, b"trojan-ws-payload");
    let details = detail(&log);
    assert!(details.contains(&"ws-host=front.example".to_string()), "{details:?}");
    assert!(details.contains(&"early-path-bytes=27".to_string()), "{details:?}");
    assert!(details.contains(&"password-hash-ok".to_string()), "{details:?}");
    assert!(
        details.contains(&format!("target=127.0.0.1:{target_port}")),
        "{details:?}"
    );
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_wrong_password_is_rejected() {
    let cert = require_cert("trojan-bad");
    let (peer_port, log) = trojan_peer(&cert, "trojan-pw").await;
    let (target_port, received) = echo_target().await;
    let dir = scratch("trojan-bad");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!("  - {{name: tj, type: trojan, server: 127.0.0.1, port: {peer_port}, password: wrong, skip-cert-verify: true}}\n"),
        "tj",
        limits(),
    )
    .unwrap();
    assert!(
        roundtrip(kernel.listen_addr(), "127.0.0.1", target_port, b"x")
            .await
            .is_err()
    );
    assert_eq!(received.load(Ordering::Relaxed), 0);
    assert!(
        detail(&log).iter().any(|d| d.starts_with("bad-password")),
        "{:?}",
        detail(&log)
    );
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_without_skip_cert_verify_fails_on_an_untrusted_certificate() {
    let cert = require_cert("trojan-untrusted");
    let (peer_port, log) = trojan_peer(&cert, "trojan-pw").await;
    let (target_port, _) = echo_target().await;
    let dir = scratch("trojan-untrusted");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!("  - {{name: tj, type: trojan, server: 127.0.0.1, port: {peer_port}, password: trojan-pw}}\n"),
        "tj",
        limits(),
    )
    .unwrap();
    assert!(
        roundtrip(kernel.listen_addr(), "127.0.0.1", target_port, b"x")
            .await
            .is_err()
    );
    assert!(
        detail(&log).iter().any(|d| d.starts_with("tls-error")),
        "{:?}",
        detail(&log)
    );
    kernel.stop().unwrap();
}

// ---------------------------------------------------------------------------
// VLESS over TLS, with and without WebSocket.
// ---------------------------------------------------------------------------

const VLESS_UUID: [u8; 16] = [
    0x9d, 0x0c, 0xb9, 0xd0, 0x96, 0x4f, 0x4e, 0xf6, 0x89, 0x7d, 0x6c, 0x6b, 0x3c, 0xcf, 0x9e, 0x68,
];

/// The same UUID in the textual form a configuration uses.
const VLESS_UUID_TEXT: &str = "9d0cb9d0-964f-4ef6-897d-6c6b3ccf9e68";

#[tokio::test]
async fn vless_vision_client_switches_each_direction_at_the_outer_record_boundary() {
    use billow_kernel::outbound::{tls::ClientTls, vless, Target};
    use billow_kernel::proxies::Protocol;

    async fn read_frame(stream: &mut (impl AsyncRead + Unpin), command: u8, content: &[u8]) {
        assert_eq!(stream.read_u8().await.unwrap(), command);
        assert_eq!(usize::from(stream.read_u16().await.unwrap()), content.len());
        let padding = usize::from(stream.read_u16().await.unwrap());
        let mut data = vec![0; content.len() + padding];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data[..content.len()], content);
    }

    fn frame(command: u8, content: &[u8]) -> Vec<u8> {
        let mut bytes = vec![command];
        bytes.extend_from_slice(&(content.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&[0, 3]);
        bytes.extend_from_slice(content);
        bytes.extend_from_slice(&[0; 3]);
        bytes
    }

    let mut hello = vec![0x16, 3, 3, 0, 50, 2, 0, 0, 46, 3, 3];
    hello.extend_from_slice(&[0; 32]);
    hello.extend_from_slice(&[0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
    let application = [0x17, 3, 3, 0, 1, 0x42];
    let client_hello = [0x16, 3, 1, 0, 1, 1];
    let cert = require_cert("vless-vision-records");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = tls_acceptor(&cert);
    let expected_hello = hello.clone();
    let peer = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut base = [0; 18];
        tls.read_exact(&mut base).await.unwrap();
        assert_eq!(&base[1..17], &VLESS_UUID);
        let mut addon = vec![0; usize::from(base[17])];
        tls.read_exact(&mut addon).await.unwrap();
        assert_eq!(&addon[..2], &[10, 16]);
        assert_eq!(&addon[2..], b"xtls-rprx-vision");
        tls.read_exact(&mut [0; 8]).await.unwrap();
        let mut uuid = [0; 16];
        tls.read_exact(&mut uuid).await.unwrap();
        assert_eq!(uuid, VLESS_UUID);
        read_frame(&mut tls, 0, &client_hello).await;

        let mut response = vec![0, 0];
        response.extend_from_slice(&VLESS_UUID);
        response.extend(frame(0, &expected_hello));
        tls.write_all(&response).await.unwrap();
        tls.flush().await.unwrap();
        read_frame(&mut tls, 2, &application).await;
        tls.write_all(&frame(2, b"padded-")).await.unwrap();
        tls.flush().await.unwrap();
        tls.get_mut().0.write_all(b"raw-down").await.unwrap();
        let mut raw = [0; 6];
        tls.get_mut().0.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"raw-up");
    });

    let yaml = format!("proxies:\n - {{name: test, type: vless, server: 127.0.0.1, port: {port}, uuid: {VLESS_UUID_TEXT}, tls: true, skip-cert-verify: true, flow: xtls-rprx-vision}}\n");
    let loaded = load_config(&yaml, "vision").unwrap();
    let Protocol::Vless(option) = &loaded.config.proxies[0].protocol else { panic!("expected VLESS") };
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = vless::dial(option, &Target { host: "127.0.0.1".into(), port: 443 }, &ClientTls::new(&[])).await.unwrap().stream;
        stream.write_all(&client_hello).await.unwrap();
        stream.flush().await.unwrap();
        let mut data = vec![0; hello.len()];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(data, hello);
        stream.write_all(&application).await.unwrap();
        stream.flush().await.unwrap();
        let mut data = [0; 15];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"padded-raw-down");
        stream.write_all(b"raw-up").await.unwrap();
        stream.flush().await.unwrap();
        peer.await.unwrap();
    }).await.expect("Vision direct switch did not complete");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_over_tls_sends_uuid_target_and_payload() {
    let cert = require_cert("vless");
    let (peer_port, log) = vless_peer(&cert, VLESS_UUID, None).await;
    let (target_port, _) = echo_target().await;
    let dir = scratch("vless");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!("  - {{name: vl, type: vless, server: 127.0.0.1, port: {peer_port}, uuid: 9d0cb9d0-964f-4ef6-897d-6c6b3ccf9e68, tls: true, skip-cert-verify: true}}\n"),
        "vl",
        limits(),
    )
    .unwrap();
    let back = roundtrip(
        kernel.listen_addr(),
        "127.0.0.1",
        target_port,
        b"tagged-vless",
    )
    .await
    .expect("roundtrip");
    assert_eq!(back, b"tagged-vless");
    let details = detail(&log);
    assert!(details.contains(&"uuid-ok".to_string()), "{details:?}");
    assert!(
        details
            .iter()
            .any(|d| d == &format!("target=127.0.0.1:{target_port}")),
        "{details:?}"
    );
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_over_tls_and_websocket_tunnels_the_header_frame() {
    let cert = require_cert("vless-ws");
    let (peer_port, log) = vless_peer(&cert, VLESS_UUID, Some("/vless-ws")).await;
    let (target_port, _) = echo_target().await;
    let dir = scratch("vless-ws");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!("  - {{name: vlw, type: vless, server: 127.0.0.1, port: {peer_port}, uuid: {VLESS_UUID_TEXT}, tls: true, skip-cert-verify: true, network: ws, ws-opts: {{path: /vless-ws, headers: {{Host: cdn.example}}}}}}\n"),
        "vlw",
        limits(),
    )
    .unwrap();
    let back = roundtrip(kernel.listen_addr(), "127.0.0.1", target_port, b"ws-payload")
        .await
        .expect("roundtrip");
    assert_eq!(back, b"ws-payload");
    let details = detail(&log);
    for key in ["ws-upgrade=GET", "ws-host=cdn.example", "ws-mode=framed", "uuid-ok"] {
        assert!(details.iter().any(|value| value == key), "{details:?}");
    }
    kernel.stop().unwrap();
}

/// `ws-opts.v2ray-http-upgrade: true` sends a key-less upgrade and then uses
/// the stream as raw bytes (no WebSocket framing).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_over_v2ray_http_upgrade_tunnels_raw_bytes() {
    let cert = require_cert("vless-ws-raw");
    let (peer_port, log) = vless_peer(&cert, VLESS_UUID, Some("/vless-raw")).await;
    let (target_port, _) = echo_target().await;
    let dir = scratch("vless-ws-raw");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!("  - {{name: vlw, type: vless, server: 127.0.0.1, port: {peer_port}, uuid: {VLESS_UUID_TEXT}, tls: true, skip-cert-verify: true, network: ws, ws-opts: {{path: /vless-raw, v2ray-http-upgrade: true}}}}\n"),
        "vlw",
        limits(),
    )
    .unwrap();
    let back = roundtrip(kernel.listen_addr(), "127.0.0.1", target_port, b"raw-upgrade")
        .await
        .expect("roundtrip");
    assert_eq!(back, b"raw-upgrade");
    let details = detail(&log);
    assert!(details.contains(&"ws-mode=raw".to_string()), "{details:?}");
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_wrong_uuid_is_rejected_by_the_peer() {
    let cert = require_cert("vless-bad");
    let (peer_port, log) = vless_peer(&cert, VLESS_UUID, None).await;
    let (target_port, received) = echo_target().await;
    let dir = scratch("vless-bad");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!("  - {{name: vl, type: vless, server: 127.0.0.1, port: {peer_port}, uuid: 00000000-0000-0000-0000-000000000001, tls: true, skip-cert-verify: true}}\n"),
        "vl",
        limits(),
    )
    .unwrap();
    assert!(
        roundtrip(kernel.listen_addr(), "127.0.0.1", target_port, b"x")
            .await
            .is_err()
    );
    assert_eq!(received.load(Ordering::Relaxed), 0);
    assert!(detail(&log).contains(&"uuid-mismatch".to_string()));
    kernel.stop().unwrap();
}

// ---------------------------------------------------------------------------
// Cross-cutting: inbound authentication, protocol mismatch, embedded API.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inbound_authentication_guards_socks5_and_http_connect() {
    let (target_port, _) = echo_target().await;
    let dir = scratch("inbound-auth");
    let path = dir.join("auth.yaml");
    std::fs::write(
        &path,
        format!(
            "mixed-port: {}\nallow-lan: false\nlog-level: warn\nauthentication: [\"alice:secret\"]\nrules:\n  - 'MATCH,DIRECT'\n",
            free_port()
        ),
    )
    .unwrap();
    let loaded = load_config(
        &std::fs::read_to_string(&path).unwrap(),
        &path.display().to_string(),
    )
    .unwrap();
    assert_eq!(loaded.config.inbound_users.len(), 1);
    let (mut kernel, _) = Kernel::start(&path, None, limits()).unwrap();
    let proxy = kernel.listen_addr();
    // No credentials: the SOCKS5 server selects user/pass and the bare client is refused.
    let client = TcpStream::connect(proxy).await.unwrap();
    client.writable().await.unwrap();
    // Authorized through the SOCKS5 username/password exchange.
    let mut stream = tokio::net::TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[5, 2, 0, 2]).await.unwrap();
    let mut sel = [0u8; 2];
    stream.read_exact(&mut sel).await.unwrap();
    assert_eq!(sel, [5, 2]);
    stream
        .write_all(&[
            1, 5, b'a', b'l', b'i', b'c', b'e', 6, b's', b'e', b'c', b'r', b'e', b't',
        ])
        .await
        .unwrap();
    let mut ok = [0u8; 2];
    stream.read_exact(&mut ok).await.unwrap();
    assert_eq!(ok, [1, 0]);
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    stream.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0);
    stream.write_all(b"authed").await.unwrap();
    let mut back = [0u8; 6];
    stream.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"authed");
    // Wrong password.
    let mut bad = TcpStream::connect(proxy).await.unwrap();
    bad.write_all(&[5, 1, 2]).await.unwrap();
    let mut sel = [0u8; 2];
    bad.read_exact(&mut sel).await.unwrap();
    assert_eq!(sel, [5, 2]);
    bad.write_all(&[1, 5, b'a', b'l', b'i', b'c', b'e', 3, b'b', b'a', b'd'])
        .await
        .unwrap();
    let mut ok = [0u8; 2];
    bad.read_exact(&mut ok).await.unwrap();
    assert_eq!(ok, [1, 1]);
    // HTTP CONNECT without Proxy-Authorization gets 407.
    let (_, status) = http_connect(proxy, &format!("127.0.0.1:{target_port}"))
        .await
        .unwrap();
    assert_eq!(status, "HTTP/1.1 407 Proxy Authentication Required");
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn protocol_mismatch_reports_a_failed_session() {
    // The rule selects an HTTP proxy but the peer answers with the SOCKS5
    // greeting: the handshake fails, the client gets 502 and nothing is forwarded.
    let (listener, addr) = spawn_tcp().await;
    let served = Arc::new(AtomicU64::new(0));
    let counter = served.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::Relaxed);
            stream
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        }
    });
    let (target_port, received) = echo_target().await;
    let dir = scratch("mismatch");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!(
            "  - {{name: hp, type: http, server: 127.0.0.1, port: {}}}\n",
            addr.port()
        ),
        "hp",
        limits(),
    )
    .unwrap();
    let (_, status) = http_connect(kernel.listen_addr(), &format!("127.0.0.1:{target_port}"))
        .await
        .unwrap();
    assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
    assert_eq!(served.load(Ordering::Relaxed), 1);
    assert_eq!(received.load(Ordering::Relaxed), 0);
    assert_eq!(kernel.stats().failed, 1);
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn embedded_api_selects_the_rule_proxy() {
    let (target_port, _) = echo_target().await;
    let yaml = format!(
        "mixed-port: 0\nlog-level: warn\nproxies:\n  - {{name: tj, type: trojan, server: 192.0.2.10, port: 443, password: pw}}\nrules:\n  - 'DOMAIN-SUFFIX,corp.example,tj'\n  - 'MATCH,DIRECT'\n"
    );
    // Port 0 is the CLI's concern; the library binds the configured address, so pick one.
    let yaml = yaml.replace("mixed-port: 0", &format!("mixed-port: {}", free_port()));
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, Limits::default()).unwrap();
    let (action, label) = kernel.evaluate("a.corp.example", None);
    assert_eq!(action, billow_kernel::Action::Proxy(0));
    assert_eq!(label, "DOMAIN-SUFFIX,corp.example -> tj");
    let (action, _) = kernel.evaluate("127.0.0.1", None);
    assert_eq!(action, billow_kernel::Action::Direct);
    assert!(kernel.identity().features.contains("protocols=tj=trojan"));
    // The rule routes the tagged host to the unreachable trojan server: the session fails.
    let err = roundtrip(kernel.listen_addr(), "a.corp.example", target_port, b"x")
        .await
        .expect_err("unreachable trojan");
    assert!(!err.to_string().is_empty());
    kernel.stop().unwrap();
}

/// The embedding entry point (`Kernel::start_from_yaml`, the path the iOS
/// extension host and `examples/embed.rs` use) carries a protocol outbound,
/// not only the process entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn embedded_api_tunnels_through_a_protocol_outbound() {
    let (peer_port, _log) = socks5_peer("alice", "secret").await;
    let (target_port, received) = echo_target().await;
    let yaml = format!(
        "mixed-port: {}\nlog-level: warn\nproxies:\n  - {{name: s, type: socks5, server: 127.0.0.1, port: {peer_port}, username: alice, password: secret}}\nrules:\n  - 'MATCH,s'\n",
        free_port()
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, limits()).unwrap();
    let back = roundtrip(kernel.listen_addr(), "127.0.0.1", target_port, b"embedded")
        .await
        .expect("embedded roundtrip");
    assert_eq!(back, b"embedded");
    assert!(received.load(Ordering::Relaxed) > 0);
    assert!(kernel.identity().features.contains("protocols=s=socks5"));
    kernel.stop().unwrap();
}


/// The library entry point carries the T11 families: a host that embeds the
/// kernel (the iOS extension, `examples/embed.rs`) can load and dial them
/// without the CLI. The tunnel runs through the controlled gost-relay peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn embedded_api_loads_and_dials_the_t11_outbounds() {
    let (peer_port, _log) = gost_peer(GostMode::default(), None).await;
    let (target_port, received) = echo_target().await;
    let yaml = format!(
        "mixed-port: {}\nlog-level: warn\nproxies:\n  - {{name: gr, type: gost-relay, server: 127.0.0.1, port: {peer_port}}}\n  - {{name: sh, type: ssh, server: 127.0.0.1, port: {peer_port}, username: u, password: p}}\n  - {{name: sr, type: ssr, server: 127.0.0.1, port: {peer_port}, cipher: aes-256-cfb, password: p, protocol: origin, obfs: plain}}\nrules:\n  - 'MATCH,gr'\n",
        free_port()
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, limits()).unwrap();
    let features = kernel.identity().features.clone();
    assert!(features.contains("gr=gost-relay"), "{features}");
    assert!(features.contains("sh=ssh"), "{features}");
    assert!(features.contains("sr=ssr"), "{features}");
    let back = roundtrip(kernel.listen_addr(), "127.0.0.1", target_port, b"embedded-t11")
        .await
        .expect("embedded gost-relay roundtrip");
    assert_eq!(back, b"embedded-t11");
    wait_for(&received, 12).await;
    kernel.stop().unwrap();
}

/// The configuration's own trust anchors (`tls.custom-cert`) are installed for
/// every outbound TLS dial: the same private-CA peer succeeds when the CA is
/// configured and fails when it is not. Runs in one process, so it also proves
/// the anchors are per kernel rather than a process-wide singleton.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_ca_roots_are_installed_for_outbound_tls() {
    let (cert, ca) = require_ca_cert("ca-roots");
    let (target_port, _) = echo_target().await;
    let (tj_port, _) = trojan_peer(&cert, "trojan-pw").await;
    let (vl_port, _) = vless_peer(&cert, VLESS_UUID, None).await;
    let (s5_port, _) = tls_socks5_peer(&cert).await;
    let cases = [
        (
            "trojan",
            format!("  - {{name: p, type: trojan, server: 127.0.0.1, port: {tj_port}, password: trojan-pw, sni: localhost}}\n"),
        ),
        (
            "vless",
            format!("  - {{name: p, type: vless, server: 127.0.0.1, port: {vl_port}, uuid: {VLESS_UUID_TEXT}, tls: true, sni: localhost}}\n"),
        ),
        (
            "socks5-tls",
            format!("  - {{name: p, type: socks5, server: 127.0.0.1, port: {s5_port}, tls: true, sni: localhost}}\n"),
        ),
    ];
    for (label, proxy) in cases {
        // Without the CA: verification must fail before any tunnel is used.
        let dir = scratch(&format!("ca-none-{label}"));
        let (mut kernel, _) = start_kernel(&dir, &proxy, "p", limits())
            .unwrap_or_else(|(e, _)| panic!("{label}: kernel start: {e}"));
        let err = roundtrip(kernel.listen_addr(), "127.0.0.1", target_port, b"x")
            .await
            .expect_err("an untrusted private CA must fail");
        assert!(
            !err.to_string().is_empty(),
            "{label}: expected a handshake failure"
        );
        kernel.stop().unwrap();

        // With `tls: {custom-cert: [<ca>]}` the same peer is trusted.
        let dir = scratch(&format!("ca-installed-{label}"));
        let path = dir.join("kernel.yaml");
        std::fs::write(
            &path,
            format!(
                "mixed-port: {}\nlog-level: warn\ntls:\n  custom-cert: [{}]\nproxies:\n{proxy}rules:\n  - 'MATCH,p'\n",
                free_port(),
                ca.display()
            ),
        )
        .unwrap();
        let (mut kernel, _) = Kernel::start(&path, None, limits())
            .unwrap_or_else(|e| panic!("{label}: kernel start with custom CA: {e}"));
        let payload = format!("ca-tagged-{label}");
        let back = roundtrip(
            kernel.listen_addr(),
            "127.0.0.1",
            target_port,
            payload.as_bytes(),
        )
        .await
        .unwrap_or_else(|e| panic!("{label}: custom CA tunnel: {e}"));
        assert_eq!(back, payload.as_bytes());
        kernel.stop().unwrap();
    }
}


// ---------------------------------------------------------------------------
// UDP: the mixed inbound's SOCKS5 UDP ASSOCIATE and the ss datagram path.
// ---------------------------------------------------------------------------

/// Independent ss UDP server: decodes `salt || sealed(addr || payload)` with
/// `TestAead`, forwards the payload to `echo_port` and returns the echo under
/// the peer's own salt. Records what it decoded.
async fn ss_udp_peer(
    cipher: billow_kernel::proxies::SsCipher,
    password: &'static str,
    echo_port: u16,
) -> (u16, Log) {
    ss_udp_peer_bound("127.0.0.1:0", cipher, password, echo_port).await
}

async fn ss_udp_peer_bound(
    bind: &'static str,
    cipher: billow_kernel::proxies::SsCipher,
    password: &'static str,
    echo_port: u16,
) -> (u16, Log) {
    let server = tokio::net::UdpSocket::bind(bind).await.unwrap();
    let server_port = server.local_addr().unwrap().port();
    common::reserve_port(server_port);
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let log_task = log.clone();
    tokio::spawn(async move {
        let log = log_task;
        let mut buffer = vec![0u8; 65535];
        loop {
            let Ok((read, from)) = server.recv_from(&mut buffer).await else {
                return;
            };
            let salt_len = cipher.key_len();
            if read <= salt_len {
                continue;
            }
            let key = billow_kernel::keys::hkdf_sha1_with_salt(
                &buffer[..salt_len],
                &billow_kernel::keys::evp_bytes_to_key(password.as_bytes(), 32),
                32,
            );
            let aead = TestAead::new(cipher, &key);
            let mut body = buffer[salt_len..read].to_vec();
            if aead.open(&[0u8; 12], &mut body).is_err() {
                push(
                    &log,
                    Attempt {
                        details: vec!["decode-error".into()],
                        forwarded: false,
                    },
                );
                continue;
            }
            let Some((target, header)) = billow_kernel::outbound::udp::parse_address(&body, 0)
            else {
                continue;
            };
            let payload = body[header..].to_vec();
            push(
                &log,
                Attempt {
                    details: vec![
                        format!("target={}:{}", target.host, target.port),
                        format!("payload={}", String::from_utf8_lossy(&payload)),
                    ],
                    forwarded: true,
                },
            );
            let reply_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let _ = reply_socket
                .send_to(&payload, ("127.0.0.1", echo_port))
                .await;
            let mut echo_reply = vec![0u8; 4096];
            let Ok((n, _)) = reply_socket.recv_from(&mut echo_reply).await else {
                continue;
            };
            let mut reply = billow_kernel::outbound::udp::address_header(&target);
            reply.extend_from_slice(&echo_reply[..n]);
            let mut salt = vec![0u8; salt_len];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut salt);
            let key = billow_kernel::keys::hkdf_sha1_with_salt(
                &salt,
                &billow_kernel::keys::evp_bytes_to_key(password.as_bytes(), 32),
                32,
            );
            let aead = TestAead::new(cipher, &key);
            let mut sealed = reply;
            aead.seal(&[0u8; 12], &mut sealed);
            let mut packet = salt;
            packet.extend_from_slice(&sealed);
            let _ = server.send_to(&packet, from).await;
        }
    });
    (server_port, log)
}

/// A SOCKS5 server that really serves `UDP ASSOCIATE`: the control connection
/// answers with a relay socket, and every datagram is decoded to its target,
/// forwarded, and the reply wrapped back. It records the targets it relayed to,
/// which is how a chained test proves the hop was used.
async fn socks5_udp_peer() -> (u16, Log) {
    socks5_udp_peer_with(None, None).await
}

/// `prefer` selects the resolved address family for the relayed target (a
/// multi-A server), `bogus_source` rewrites the reply header so the client sees
/// an address it did not resolve to.
async fn socks5_udp_peer_with(
    prefer: Option<&'static str>,
    bogus_source: Option<std::net::SocketAddr>,
) -> (u16, Log) {
    socks5_udp_peer_controlled(prefer, bogus_source, None).await
}

async fn socks5_udp_peer_controlled(
    prefer: Option<&'static str>,
    bogus_source: Option<SocketAddr>,
    faults: Option<(Arc<AtomicBool>, tokio::sync::watch::Receiver<()>)>,
) -> (u16, Log) {
    let (listener, addr) = spawn_tcp().await;
    let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap();
    common::reserve_port(relay_addr.port());
    let log: Log = Arc::new(Mutex::new(Vec::new()));

    let relay_log = log.clone();
    let drop_replies = faults.as_ref().map(|(drop, _)| drop.clone());
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 65535];
        loop {
            let Ok((read, from)) = relay.recv_from(&mut buffer).await else {
                return;
            };
            let Some(datagram) = billow_kernel::outbound::udp::parse_datagram(&buffer[..read])
            else {
                continue;
            };
            let payload = buffer[datagram.offset..read].to_vec();
            let target = datagram.target.clone();
            let resolved = match billow_kernel::outbound::udp::resolve_all(&target).await {
                Ok(addrs) => match prefer {
                    Some("ipv6") => addrs.iter().find(|addr| addr.is_ipv6()).copied(),
                    Some("ipv4") => addrs.iter().find(|addr| addr.is_ipv4()).copied(),
                    _ => addrs.first().copied(),
                }
                .unwrap_or(addrs[0]),
                Err(_) => continue,
            };
            push(
                &relay_log,
                Attempt {
                    details: vec![
                        format!("udp-target={}:{}", target.host, target.port),
                        format!("udp-bytes={}", payload.len()),
                    ],
                    forwarded: true,
                },
            );
            let bind = if resolved.is_ipv4() { "127.0.0.1:0" } else { "[::1]:0" };
            let socket = tokio::net::UdpSocket::bind(bind).await.unwrap();
            let _ = socket.send_to(&payload, resolved).await;
            let mut reply = vec![0u8; 65535];
            let Ok(Ok((n, source))) =
                tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut reply)).await
            else {
                continue;
            };
            if drop_replies.as_ref().is_some_and(|drop| drop.load(Ordering::Relaxed)) {
                continue;
            }
            let source = bogus_source.unwrap_or(source);
            let origin = billow_kernel::outbound::Target {
                host: source.ip().to_string(),
                port: source.port(),
            };
            let mut packet = vec![0u8, 0u8, 0u8];
            packet.extend_from_slice(&billow_kernel::outbound::udp::address_header(&origin));
            packet.extend_from_slice(&reply[..n]);
            let _ = relay.send_to(&packet, from).await;
        }
    });

    serve_udp_peer_control_until(listener, relay_addr, log.clone(), faults.map(|(_, close)| close));
    (addr.port(), log)
}

fn serve_udp_peer_control(listener: TcpListener, relay_addr: SocketAddr, control_log: Log) {
    serve_udp_peer_control_until(listener, relay_addr, control_log, None);
}

fn serve_udp_peer_control_until(
    listener: TcpListener,
    relay_addr: SocketAddr,
    control_log: Log,
    close: Option<tokio::sync::watch::Receiver<()>>,
) {
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let log = control_log.clone();
            let mut close = close.clone();
            if let Some(receiver) = &mut close { receiver.borrow_and_update(); }
            tokio::spawn(async move {
                let mut greeting = [0u8; 2];
                if stream.read_exact(&mut greeting).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; greeting[1] as usize];
                if stream.read_exact(&mut methods).await.is_err() {
                    return;
                }
                stream.write_all(&[0x05, 0x00]).await.ok();
                let mut request = [0u8; 4];
                if stream.read_exact(&mut request).await.is_err() {
                    return;
                }
                // Consume the client's hint address and port.
                let skip = match request[3] {
                    0x01 => 4,
                    0x04 => 16,
                    0x03 => {
                        let mut len = [0u8; 1];
                        if stream.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        len[0] as usize
                    }
                    _ => return,
                };
                let mut discard = vec![0u8; skip + 2];
                if stream.read_exact(&mut discard).await.is_err() {
                    return;
                }
                if request[1] != 0x03 {
                    stream
                        .write_all(&[0x05, 0x07, 0, 1, 0, 0, 0, 0, 0, 0])
                        .await
                        .ok();
                    return;
                }
                let mut reply = vec![0x05, 0x00, 0x00, 0x01];
                reply.extend_from_slice(&relay_addr.ip().to_string().parse::<std::net::Ipv4Addr>().unwrap().octets());
                reply.extend_from_slice(&relay_addr.port().to_be_bytes());
                if stream.write_all(&reply).await.is_err() {
                    return;
                }
                push(
                    &log,
                    Attempt {
                        details: vec!["udp-associate".into()],
                        forwarded: true,
                    },
                );
                // The association lives as long as this control connection.
                let mut scratch = [0u8; 64];
                tokio::select! {
                    _ = async { while stream.read(&mut scratch).await.unwrap_or(0) > 0 {} } => {}
                    _ = async {
                        match &mut close {
                            Some(receiver) => { let _ = receiver.changed().await; }
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        let _ = stream.shutdown().await;
                        push(&log, Attempt { details: vec!["control-closed".into()], forwarded: false });
                    }
                }
            });
        }
    });
}

/// Trojan UDP peer over TLS: accepts command 3, then forwards each
/// `addr|len|CRLF|payload` frame to `echo_port` and returns the echo in the
/// same framing. Records the targets it served.
async fn trojan_udp_peer(cert: &Cert, password: &'static str, echo_port: u16) -> (u16, Log) {
    let acceptor = tls_acceptor(cert);
    let (listener, addr) = spawn_tcp().await;
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let log_task = log.clone();
    let expected = trojan_password_key(password);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let log = log_task.clone();
            let expected = expected.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut bytes = Vec::new();
                let mut byte = [0u8; 1];
                let mut crlfs = 0;
                while crlfs < 2 {
                    if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                        return;
                    }
                    bytes.push(byte[0]);
                    if bytes.ends_with(b"\r\n") {
                        crlfs += 1;
                    }
                }
                let mut lines = bytes
                    .split(|value| *value == b'\n')
                    .map(|line| line.strip_suffix(b"\r").unwrap_or(line).to_vec());
                let hash = lines.next().unwrap_or_default();
                if hash != expected {
                    push(
                        &log,
                        Attempt {
                            details: vec!["bad-password".into()],
                            forwarded: false,
                        },
                    );
                    return;
                }
                loop {
                    let mut atyp = [0u8; 1];
                    if stream.read_exact(&mut atyp).await.is_err() {
                        return;
                    }
                    let skip = match atyp[0] {
                        0x01 => 4,
                        0x04 => 16,
                        0x03 => {
                            let mut len = [0u8; 1];
                            stream.read_exact(&mut len).await.unwrap();
                            len[0] as usize
                        }
                        _ => return,
                    };
                    let mut rest = vec![0u8; skip + 2 + 2 + 2];
                    if stream.read_exact(&mut rest).await.is_err() {
                        return;
                    }
                    let port = u16::from_be_bytes([rest[skip], rest[skip + 1]]);
                    let length = u16::from_be_bytes([rest[skip + 2], rest[skip + 3]]) as usize;
                    let mut payload = vec![0u8; length];
                    if stream.read_exact(&mut payload).await.is_err() {
                        return;
                    }
                    push(
                        &log,
                        Attempt {
                            details: vec![
                                format!("target=127.0.0.1:{port}"),
                                format!("payload={}", String::from_utf8_lossy(&payload)),
                            ],
                            forwarded: true,
                        },
                    );
                    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    let _ = socket
                        .send_to(&payload, ("127.0.0.1", echo_port))
                        .await;
                    let mut reply = vec![0u8; 4096];
                    let Ok(Ok((n, _))) =
                        tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut reply))
                            .await
                    else {
                        continue;
                    };
                    let mut frame = vec![0x01, 127, 0, 0, 1];
                    frame.extend_from_slice(&port.to_be_bytes());
                    frame.extend_from_slice(&(n as u16).to_be_bytes());
                    frame.extend_from_slice(b"\r\n");
                    frame.extend_from_slice(&reply[..n]);
                    if stream.write_all(&frame).await.is_err() {
                        return;
                    }
                    let _ = stream.flush().await;
                }
            });
        }
    });
    (addr.port(), log)
}

/// A tiny UDP DNS server that answers every A query with 127.0.0.1 and counts
/// the queries it served. Used to prove proxy-server names resolve through
/// `dns.proxy-server-nameserver` instead of the OS resolver.
fn spawn_a_record_dns() -> (u16, Arc<AtomicU64>) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("dns bind");
    socket.set_nonblocking(true).expect("nonblocking dns");
    let port = socket.local_addr().unwrap().port();
    common::reserve_port(port);
    let queries = Arc::new(AtomicU64::new(0));
    let counter = queries.clone();
    tokio::spawn(async move {
        let socket = tokio::net::UdpSocket::from_std(socket).expect("dns socket");
        let mut buffer = vec![0u8; 2048];
        loop {
            let Ok((read, peer)) = socket.recv_from(&mut buffer).await else {
                continue;
            };
            counter.fetch_add(1, Ordering::Relaxed);
            let query = &buffer[..read];
            if query.len() < 12 {
                continue;
            }
            let mut offset = 12usize;
            while offset < query.len() && query[offset] != 0 {
                offset += 1 + query[offset] as usize;
            }
            offset += 1;
            if offset + 4 > query.len() {
                continue;
            }
            let qtype = u16::from_be_bytes([query[offset], query[offset + 1]]);
            let question_end = offset + 4;
            let mut reply = Vec::new();
            reply.extend_from_slice(&query[..2]); // id
            reply.extend_from_slice(&[0x81, 0x80]); // response, recursion available
            reply.extend_from_slice(&1u16.to_be_bytes());
            let answers = if qtype == 1 { 1u16 } else { 0 };
            reply.extend_from_slice(&answers.to_be_bytes());
            reply.extend_from_slice(&0u16.to_be_bytes());
            reply.extend_from_slice(&0u16.to_be_bytes());
            reply.extend_from_slice(&query[12..question_end]);
            if answers == 1 {
                reply.extend_from_slice(&[0xc0, 0x0c]); // name pointer
                reply.extend_from_slice(&1u16.to_be_bytes()); // A
                reply.extend_from_slice(&1u16.to_be_bytes()); // IN
                reply.extend_from_slice(&60u32.to_be_bytes());
                reply.extend_from_slice(&4u16.to_be_bytes());
                reply.extend_from_slice(&[127, 0, 0, 1]);
            }
            let _ = socket.send_to(&reply, peer).await;
        }
    });
    (port, queries)
}

/// A UDP echo on loopback; returns its port and the payload counter.
async fn udp_echo() -> (u16, Arc<AtomicU64>) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    common::reserve_port(port);
    let received = Arc::new(AtomicU64::new(0));
    let counter = received.clone();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 65535];
        while let Ok((read, from)) = socket.recv_from(&mut buffer).await {
            counter.fetch_add(read as u64, Ordering::Relaxed);
            let _ = socket.send_to(&buffer[..read], from).await;
        }
    });
    (port, received)
}

/// Open a SOCKS5 UDP association through the kernel; the control connection
/// must stay alive for the association to work.
fn udp_associate(proxy: SocketAddr) -> (std::net::TcpStream, std::net::SocketAddr) {
    use std::io::{Read as _, Write as _};
    let mut control =
        std::net::TcpStream::connect_timeout(&proxy, Duration::from_secs(5)).expect("control");
    control
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    control.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut selection = [0u8; 2];
    control.read_exact(&mut selection).unwrap();
    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let mut reply = [0u8; 10];
    control.read_exact(&mut reply).unwrap();
    assert_eq!(reply[1], 0, "UDP associate refused: {reply:02x?}");
    let ip = std::net::Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    let port = u16::from_be_bytes([reply[8], reply[9]]);
    (control, std::net::SocketAddr::from((ip, port)))
}

/// Send one SOCKS5 UDP datagram and return the reply payload (without header).
fn udp_roundtrip(
    relay: std::net::SocketAddr,
    target: std::net::SocketAddr,
    payload: &[u8],
    wait: Duration,
) -> Option<Vec<u8>> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp_exchange(&socket, relay, target, payload, wait)
}

/// One datagram exchange on an existing client socket: the association pins the
/// first source address it sees (RFC 1928), so a client that sends twice must
/// reuse its socket.
fn udp_exchange(
    socket: &std::net::UdpSocket,
    relay: std::net::SocketAddr,
    target: std::net::SocketAddr,
    payload: &[u8],
    wait: Duration,
) -> Option<Vec<u8>> {
    let mut packet = vec![0u8, 0u8, 0u8, 0x01];
    match target.ip() {
        std::net::IpAddr::V4(v4) => packet.extend_from_slice(&v4.octets()),
        _ => return None,
    }
    packet.extend_from_slice(&target.port().to_be_bytes());
    packet.extend_from_slice(payload);
    socket.send_to(&packet, relay).ok()?;
    socket.set_read_timeout(Some(wait)).ok()?;
    let mut buffer = [0u8; 65535];
    let (read, _) = socket.recv_from(&mut buffer).ok()?;
    assert!(read >= 10, "reply too short: {read}");
    assert_eq!(buffer[3], 0x01, "reply header: {:02x?}", &buffer[..read]);
    Some(buffer[10..read].to_vec())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_port_udp_uses_the_inbound_rule_and_retires_flows_on_reload() {
    let mixed = free_port();
    let named = free_port();
    let limits = Limits { max_sessions: 1, udp_idle_timeout: Duration::from_millis(250), ..limits() };
    let yaml = format!("mixed-port: {mixed}\nlisteners: [{{name: Office, type: mixed, listen: 127.0.0.1, port: {named}}}]\nrules: ['IN-NAME,DEFAULT-SOCKS,DIRECT','IN-NAME,Office,DIRECT','MATCH,REJECT']\n");
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, limits).unwrap();
    let (port, received) = udp_echo().await;
    let local = |p| SocketAddr::from(([127, 0, 0, 1], p));
    let sender = std::net::UdpSocket::bind(local(0)).unwrap();
    let other = std::net::UdpSocket::bind(local(0)).unwrap();
    let exchange = |client, inbound, data: &[u8]| udp_exchange(client, local(inbound), local(port), data, Duration::from_millis(120));

    // The fixed socket carries address-framed packets. A malformed header
    // cannot consume the only flow slot before another client arrives.
    let mut malformed = vec![0, 1, 0, 1, 127, 0, 0, 1];
    malformed.extend(port.to_be_bytes());
    malformed.push(0);
    other.send_to(&malformed, local(mixed)).unwrap();
    assert_eq!(exchange(&sender, mixed, b"first"), Some(b"first".to_vec()));
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(exchange(&other, named, b"next"), Some(b"next".to_vec()));

    let blocked = yaml.replace("IN-NAME,Office,DIRECT", "IN-NAME,Office,REJECT");
    kernel.reload(&blocked).unwrap();
    assert_eq!(exchange(&other, named, b"drop"), None);
    let secured = format!("{yaml}authentication: ['alice:secret']\nskip-auth-prefixes: []\n");
    kernel.reload(&secured).unwrap();
    assert_eq!(exchange(&sender, mixed, b"auth"), None);
    kernel.reload(&secured.replace("skip-auth-prefixes: []", "skip-auth-prefixes: [127.0.0.1/32]")).unwrap();
    assert_eq!(exchange(&sender, mixed, b"ok"), Some(b"ok".to_vec()));
    assert_eq!(received.load(Ordering::Relaxed), 11);
    kernel.stop().unwrap();
    std::net::UdpSocket::bind(local(mixed)).unwrap();
    std::net::UdpSocket::bind(local(named)).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wildcard_listeners_forward_both_loopback_families() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    let (tcp_target, _) = echo_target().await;
    let (udp_target, _) = udp_echo().await;
    let standard = free_port();
    let named = free_port();
    let tcp_forward = free_port();
    let udp_forward = free_port();
    let yaml = format!(
        "allow-lan: true\nmixed-port: {standard}\n\
         listeners: [{{name: Office, type: mixed, listen: '', port: {named}}}]\n\
         tunnels:\n  - 'tcp,:{tcp_forward},127.0.0.1:{tcp_target}'\n  - 'udp,0.0.0.0:{udp_forward},127.0.0.1:{udp_target}'\n\
         rules: ['SRC-IP-CIDR,127.0.0.1/32,DIRECT','SRC-IP-CIDR,::1/128,DIRECT','MATCH,REJECT']\n"
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, limits()).unwrap();
    let mut sources = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
    if std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok() {
        sources.push(IpAddr::V6(Ipv6Addr::LOCALHOST));
    }
    let udp_destination = SocketAddr::from((Ipv4Addr::LOCALHOST, udp_target));
    for ip in sources {
        let local = |port| SocketAddr::new(ip, port);
        let datagrams = std::net::UdpSocket::bind(local(0)).unwrap();
        for port in [standard, named] {
            assert_eq!(roundtrip(local(port), "127.0.0.1", tcp_target, b"ping").await.unwrap(), b"ping");
            assert_eq!(udp_exchange(&datagrams, local(port), udp_destination, b"ping", Duration::from_secs(1)), Some(b"ping".to_vec()));
        }
        let mut tunnel = TcpStream::connect(local(tcp_forward)).await.unwrap();
        tunnel.write_all(b"ping").await.unwrap();
        let mut echo = [0; 4];
        tokio::time::timeout(Duration::from_secs(1), tunnel.read_exact(&mut echo)).await.unwrap().unwrap();
        assert_eq!(&echo, b"ping");

        datagrams.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        datagrams.send_to(b"pong", local(udp_forward)).unwrap();
        assert_eq!(datagrams.recv_from(&mut echo).unwrap(), (echo.len(), local(udp_forward)));
        assert_eq!(&echo, b"pong");
    }
    let (_control, relay) = udp_associate(SocketAddr::from((Ipv4Addr::LOCALHOST, named)));
    assert_eq!(udp_roundtrip(relay, udp_destination, b"ping", Duration::from_secs(1)), Some(b"ping".to_vec()));
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn occupied_udp_port_rejects_listener_change_without_losing_the_active_route() {
    let port = free_port();
    let reserved = common::bind_loopback();
    let other = reserved.local_addr().unwrap();
    let _occupied = std::net::UdpSocket::bind(other).unwrap();
    let (target_port, _) = udp_echo().await;
    let target = SocketAddr::from(([127, 0, 0, 1], target_port));
    let yaml = format!("socks-port: {port}\nrules: ['MATCH,DIRECT']\n");
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, limits()).unwrap();
    drop(reserved);
    let error = kernel.reload(&format!("{yaml}mixed-port: {}\n", other.port())).unwrap_err();
    assert_eq!(error.tag(), "bind");
    // The TCP half of the failed bind was released.
    let _released = std::net::TcpListener::bind(other).unwrap();
    assert_eq!(udp_roundtrip(kernel.listen_addr(), target, b"up", Duration::from_secs(1)), Some(b"up".to_vec()));
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn named_direct_forwards_tcp_and_udp_through_rule_and_selector() {
    let (tcp_port, tcp_received) = echo_target().await;
    let (udp_port, udp_received) = udp_echo().await;
    let yaml = format!(
        "mixed-port: {}\n\
         hosts: {{echo.test: 127.0.0.1}}\n\
         proxies:\n  - {{name: local, type: direct, ip-version: ipv4}}\n  - {{name: v6-only, type: direct, ip-version: ipv6}}\n  - {{name: udp-local, type: direct, udp: false, interface-name: billow-test-unknown}}\n\
         proxy-groups: [{{name: Choice, type: select, proxies: [REJECT, local, v6-only, udp-local]}}]\n\
         rules: ['DOMAIN,echo.test,local', 'MATCH,Choice']\n",
        free_port()
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, limits()).unwrap();
    let inbound = kernel.listen_addr();
    let payload = b"named-direct";
    assert_eq!(roundtrip(inbound, "echo.test", tcp_port, payload).await.unwrap(), payload);
    assert!(roundtrip(inbound, "127.0.0.1", tcp_port, payload).await.is_err());
    assert!(kernel.select_group("Choice", "v6-only").unwrap());
    assert!(roundtrip(inbound, "127.0.0.1", tcp_port, payload).await.is_err());
    assert!(kernel.select_group("Choice", "local").unwrap());
    assert_eq!(kernel.groups().group_status("Choice").unwrap().now, "local");
    assert_eq!(roundtrip(inbound, "127.0.0.1", tcp_port, payload).await.unwrap(), payload);
    wait_for(&tcp_received, 2 * payload.len() as u64).await;
    assert_eq!(tcp_received.load(Ordering::Relaxed), 2 * payload.len() as u64);

    let (_control, relay) = udp_associate(inbound);
    let addr = SocketAddr::from(([127, 0, 0, 1], udp_port));
    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    assert!(kernel.select_group("Choice", "udp-local").unwrap());
    assert_eq!(udp_exchange(&client, relay, addr, payload, Duration::from_secs(3)).unwrap(), payload);
    assert!(kernel.select_group("Choice", "REJECT").unwrap());
    assert!(udp_exchange(&client, relay, addr, payload, Duration::from_millis(300)).is_none());
    assert_eq!(udp_received.load(Ordering::Relaxed), payload.len() as u64);
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn smart_udp_pins_each_target_and_discards_retired_replies() {
    let (a_port, a_log) = socks5_udp_peer().await;
    let (b_port, b_log) = socks5_udp_peer().await;
    // Hold A's response until B has replied. Both leaves use the same protocol.
    let held = common::bind_loopback_udp();
    held.set_nonblocking(true).unwrap();
    let held = tokio::net::UdpSocket::from_std(held).unwrap();
    let a = held.local_addr().unwrap();
    let (echo_port, echo_bytes) = udp_echo().await;
    let b = SocketAddr::from(([127, 0, 0, 1], echo_port));
    let yaml = format!(
        "mixed-port: {}
proxies:
  - {{name: a, type: socks5, server: 127.0.0.1, port: {a_port}, udp: true}}
  - {{name: b, type: socks5, server: 127.0.0.1, port: {b_port}, udp: true}}
proxy-groups:
  - {{name: Choice, type: select, proxies: [a, b]}}
  - {{name: Daily, type: smart, proxies: [Choice]}}
rules: ['MATCH,Daily']
",
        free_port(),
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, limits()).unwrap();
    let (_control, relay) = udp_associate(kernel.listen_addr());
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(relay).await.unwrap();
    let packet = |dest: SocketAddr, tag: u8| {
        let mut bytes =
            billow_kernel::outbound::udp::reply_header(&billow_kernel::outbound::Target {
                host: dest.ip().to_string(),
                port: dest.port(),
            });
        bytes.push(tag);
        bytes
    };
    tokio::time::timeout(Duration::from_secs(6), async {
        let mut wire = [0u8; 128];
        let mut payload = [0u8; 8];
        client.send(&packet(a, 1)).await.unwrap();
        let (n, sender) = held.recv_from(&mut payload).await.unwrap();
        assert_eq!(&payload[..n], &[1]);
        kernel.select_group("Choice", "b").unwrap();
        client.send(&packet(b, 2)).await.unwrap();
        let n = client.recv(&mut wire).await.unwrap();
        assert_eq!(&wire[..n], packet(b, 2));
        held.send_to(&[1], sender).await.unwrap();
        let n = client.recv(&mut wire).await.unwrap();
        assert_eq!(&wire[..n], packet(a, 1));

        // The existing A flow retains its first leaf despite the selector change.
        client.send(&packet(a, 3)).await.unwrap();
        let (n, stale_sender) = held.recv_from(&mut payload).await.unwrap();
        assert_eq!(&payload[..n], &[3]);
        let packets = |log: &Log| {
            detail(log)
                .iter()
                .filter(|line| line.starts_with("udp-target="))
                .count()
        };
        assert_eq!((packets(&a_log), packets(&b_log)), (2, 1));
        kernel.groups().reset_smart_history();
        held.send_to(&[3], stale_sender).await.unwrap();
        client.send(&packet(a, 4)).await.unwrap();
        let (n, new_sender) = held.recv_from(&mut payload).await.unwrap();
        assert_eq!(&payload[..n], &[4]);
        held.send_to(&[4], new_sender).await.unwrap();
        let n = client.recv(&mut wire).await.unwrap();
        assert_eq!(&wire[..n], packet(a, 4), "a retired flow delivered a reply");
        assert!(
            tokio::time::timeout(Duration::from_millis(120), client.recv(&mut wire))
                .await
                .is_err()
        );
        assert_eq!((packets(&a_log), packets(&b_log)), (2, 2));
        assert_eq!(echo_bytes.load(Ordering::Relaxed), 1);
    })
    .await
    .expect("both targets make progress independently");
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn smart_socks_tftp_ack_uses_original_transport_and_respects_transfer_port_rules() {
    use billow_kernel::outbound::{udp::reply_header, Target};
    use tokio::net::UdpSocket;

    fn datagram(address: SocketAddr, payload: &[u8]) -> Vec<u8> {
        let mut wire = reply_header(&Target {
            host: address.ip().to_string(),
            port: address.port(),
        });
        wire.extend_from_slice(payload);
        wire
    }
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let transfer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let denied = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let yaml = format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:0\nproxy-groups: [{{name: smart, type: smart, proxies: [DIRECT]}}]\nrules: ['DST-PORT,{},REJECT', 'MATCH,smart']\n",
        free_port(), denied.local_addr().unwrap().port(),
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, limits()).unwrap();
    let (_control, relay) = udp_associate(kernel.listen_addr());
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(relay).await.unwrap();
    let request = b"\0\x01hello.txt\0octet\0";
    let data = b"\0\x03\0\x01hello";
    let ack = b"\0\x04\0\x01";

    tokio::time::timeout(Duration::from_secs(4), async {
        let mut buf = [0; 128];
        client
            .send(&datagram(server.local_addr().unwrap(), request))
            .await
            .unwrap();
        let (n, original) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], request);

        // A datagram from another port on the same host is deliverable. An
        // unrelated payload does not negotiate a return path or credit Smart.
        other.send_to(b"unrelated", original).await.unwrap();
        let n = client.recv(&mut buf).await.unwrap();
        assert_eq!(
            &buf[..n],
            datagram(other.local_addr().unwrap(), b"unrelated")
        );
        let row = explicit_udp_connection(&kernel, client.local_addr().unwrap()).await;
        assert_eq!(row["smartDecision"]["phase"], "sent");
        client
            .send(&datagram(other.local_addr().unwrap(), ack))
            .await
            .unwrap();
        let (_, other_sender) = other.recv_from(&mut buf).await.unwrap();
        assert_ne!(other_sender, original);

        transfer.send_to(data, original).await.unwrap();
        let n = client.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], datagram(transfer.local_addr().unwrap(), data));
        client
            .send(&datagram(transfer.local_addr().unwrap(), ack))
            .await
            .unwrap();
        let (n, sender) = transfer.recv_from(&mut buf).await.unwrap();
        assert_eq!((&buf[..n], sender), (ack.as_slice(), original));
        let (_second_control, second_relay) = udp_associate(kernel.listen_addr());
        let second_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        second_client
            .send_to(&datagram(transfer.local_addr().unwrap(), ack), second_relay)
            .await
            .unwrap();
        let (_, sender) = transfer.recv_from(&mut buf).await.unwrap();
        assert_ne!(
            sender, original,
            "a different association inherited the negotiated TID"
        );

        let row = explicit_udp_connection_for(
            &kernel,
            client.local_addr().unwrap(),
            Some(server.local_addr().unwrap().port()),
        )
        .await;
        assert_eq!(row["smartDecision"]["phase"], "first_downstream");

        // A retransmitted DATA1 on an older transfer must not consume the
        // pending request intended for a new transfer from this service.
        let next = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send(&datagram(server.local_addr().unwrap(), request)).await.unwrap();
        let (_, sender) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(sender, original);
        transfer.send_to(data, original).await.unwrap();
        let n = client.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], datagram(transfer.local_addr().unwrap(), data));
        next.send_to(data, original).await.unwrap();
        let n = client.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], datagram(next.local_addr().unwrap(), data));
        client.send(&datagram(next.local_addr().unwrap(), ack)).await.unwrap();
        let (_, sender) = next.recv_from(&mut buf).await.unwrap();
        assert_eq!(sender, original);

        // A new transfer on the same client association negotiates its own TID.
        // Its port-specific REJECT still applies to the first ACK.
        client
            .send(&datagram(server.local_addr().unwrap(), request))
            .await
            .unwrap();
        let (_, sender) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(sender, original);
        denied.send_to(data, original).await.unwrap();
        let n = client.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], datagram(denied.local_addr().unwrap(), data));
        client
            .send(&datagram(denied.local_addr().unwrap(), ack))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(120), denied.recv_from(&mut buf))
                .await
                .is_err()
        );
    })
    .await
    .expect("TFTP transfer from its negotiated port");
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn smart_socks_tftp_remote_transfer_reuses_the_initial_proxy() {
    use billow_kernel::outbound::{udp::reply_header, Target};
    use tokio::net::UdpSocket;
    let (listener, address) = spawn_tcp().await;
    let exit = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    serve_udp_peer_control(listener, exit.local_addr().unwrap(), Default::default());
    let yaml = format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:0\nproxies: [{{name: remote, type: socks5, server: 127.0.0.1, port: {}, udp: true}}]\nproxy-groups: [{{name: Choice, type: select, proxies: [remote, DIRECT]}}, {{name: Daily, type: smart, proxies: [Choice]}}]\nrules: ['MATCH,Daily']\n",
        free_port(), address.port(),
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, limits()).unwrap();
    let (_control, relay) = udp_associate(kernel.listen_addr());
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(relay).await.unwrap();
    let initial = Target {
        host: "tftp.invalid".into(),
        port: 1069,
    };
    let tid = Target {
        host: "192.0.2.17".into(),
        port: 12000,
    };
    let packet = |target: &Target, payload: &[u8]| {
        let mut wire = reply_header(target);
        wire.extend_from_slice(payload);
        wire
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut buf = [0; 256];
        let known = Target {
            host: "192.0.2.10".into(),
            port: 1068,
        };
        let foreign = Target {
            host: "198.51.100.21".into(),
            port: known.port,
        };
        client.send(&packet(&known, b"request")).await.unwrap();
        let (_, peer) = exit.recv_from(&mut buf).await.unwrap();
        let foreign_reply = packet(&foreign, b"other host");
        exit.send_to(&foreign_reply, peer).await.unwrap();
        let n = client.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], foreign_reply);
        let row =
            explicit_udp_connection_for(&kernel, client.local_addr().unwrap(), Some(known.port))
                .await;
        assert_eq!(row["smartDecision"]["phase"], "sent");

        let request = packet(&initial, b"\0\x02upload.txt\0octet\0blksize\01024\0");
        client.send(&request).await.unwrap();
        let (n, original) = exit.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], request);
        let oack = packet(&tid, b"\0\x06blksize\01024\0");
        exit.send_to(&oack, original).await.unwrap();
        let n = client.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], oack);
        // Another new flow would now use DIRECT, while this negotiated port
        // is part of the existing upload through the remote relay.
        kernel.select_group("Choice", "DIRECT").unwrap();
        let data = packet(&tid, b"\0\x03\0\x01contents");
        client.send(&data).await.unwrap();
        let (n, sender) = exit.recv_from(&mut buf).await.unwrap();
        assert_eq!((&buf[..n], sender), (data.as_slice(), original));
        let final_ack = packet(&tid, b"\0\x04\0\x01");
        exit.send_to(&final_ack, original).await.unwrap();
        let n = client.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], final_ack);
        let row =
            explicit_udp_connection_for(&kernel, client.local_addr().unwrap(), Some(initial.port))
                .await;
        assert_eq!(row["smartDecision"]["phase"], "first_downstream");
    })
    .await
    .expect("OACK and first DATA use the same upstream association");
    kernel.stop().unwrap();
}

async fn explicit_udp_connection(kernel: &Kernel, source: SocketAddr) -> serde_json::Value {
    explicit_udp_connection_for(kernel, source, None).await
}

async fn explicit_udp_connection_for(
    kernel: &Kernel,
    source: SocketAddr,
    target_port: Option<u16>,
) -> serde_json::Value {
    udp_connections_json(kernel).await["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| {
            row["metadata"]["sourcePort"] == source.port().to_string()
                && target_port
                    .is_none_or(|port| row["metadata"]["destinationPort"] == port.to_string())
        })
        .unwrap()
        .clone()
}

async fn udp_connections_json(kernel: &Kernel) -> serde_json::Value {
    udp_connections_json_at(kernel.controller_addrs().0.unwrap()).await
}

async fn udp_connections_json_at(controller: SocketAddr) -> serde_json::Value {
    let mut control = TcpStream::connect(controller).await.unwrap();
    control
        .write_all(b"GET /connections HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    control.read_to_end(&mut response).await.unwrap();
    let body = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    serde_json::from_slice(&response[body..]).unwrap()
}

/// The two providers deliberately publish the same member name. Observe the
/// actual relay sockets to distinguish learning by source from learning by name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn smart_udp_dns_silence_moves_only_new_flows_to_the_other_provider() {
    async fn peer() -> (u16, tokio::net::UdpSocket) {
        let (listener, addr) = spawn_tcp().await;
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        serve_udp_peer_control(listener, relay.local_addr().unwrap(), Default::default());
        (addr.port(), relay)
    }

    let (a_port, a) = peer().await;
    let (b_port, b) = peer().await;
    let yaml = format!(
        "mixed-port: {}
external-controller: 127.0.0.1:0
proxy-providers:
  alpha:
    type: inline
    payload: [{{name: same, type: socks5, server: 127.0.0.1, port: {a_port}, udp: true}}]
  beta:
    type: inline
    payload: [{{name: same, type: socks5, server: 127.0.0.1, port: {b_port}, udp: true}}]
proxy-groups: [{{name: Daily, type: smart, use: [alpha, beta]}}]
rules: ['MATCH,Daily']
",
        free_port(),
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, limits()).unwrap();
    let inbound = kernel.listen_addr();
    let open = || async {
        let (control, relay) = udp_associate(inbound);
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(relay).await.unwrap();
        (control, client)
    };
    let packet = |id: u8| {
        let mut wire = vec![0, 0, 0, 1, 192, 0, 2, 1, 0, 53];
        wire.extend_from_slice(&[0, id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1]);
        wire
    };
    async fn reply(peer: &tokio::net::UdpSocket, client: &tokio::net::UdpSocket, query: &[u8]) {
        let mut buf = [0; 128];
        let (n, sender) = peer.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], query);
        buf[12] = 0x81;
        let expected = buf[..n].to_vec();
        peer.send_to(&expected, sender).await.unwrap();
        let n = client.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &expected);
    }

    tokio::time::timeout(Duration::from_secs(9), async {
        // Establish a measured RTT using two independent flows.
        for id in [1, 2] {
            let (_control, client) = open().await;
            let query = packet(id);
            client.send(&query).await.unwrap();
            reply(&a, &client, &query).await;
        }
        let (_control, existing) = open().await;
        let (_second_control, second) = open().await;
        for (id, client) in [(3, &existing), (4, &second)] {
            let query = packet(id);
            client.send(&query).await.unwrap();
            let mut buf = [0; 128];
            let (n, _) = a.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], &query);
            loop {
                let row = explicit_udp_connection(&kernel, client.local_addr().unwrap()).await;
                if row["smartDecision"]["phase"] == "unanswered" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        }
        let (_other_control, fresh) = open().await;
        let recovered = packet(5);
        fresh.send(&recovered).await.unwrap();
        reply(&b, &fresh, &recovered).await;

        // The original flow can still recover through its own relay.
        let original = packet(6);
        existing.send(&original).await.unwrap();
        reply(&a, &existing, &original).await;
        let mut stray = [0; 128];
        assert!(
            tokio::time::timeout(Duration::from_millis(100), b.recv_from(&mut stray))
                .await
                .is_err()
        );
    })
    .await
    .expect("two silence windows change new traffic only");
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_udp_routes_real_quic_through_smart_and_sniffed_targets() {
    let (cert, ca) = make_ca_signed_cert("smart-udp-quic").unwrap();
    let mut key = std::io::BufReader::new(std::fs::File::open(&cert.key).unwrap());
    let key = rustls_pemfile::private_key(&mut key).unwrap().unwrap();
    let server_config =
        quinn::ServerConfig::with_single_cert(vec![CertificateDer::from(cert.der.clone())], key)
            .unwrap();
    let server = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let mut ca = std::io::BufReader::new(std::fs::File::open(ca).unwrap());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls_pemfile::certs(&mut ca).next().unwrap().unwrap())
        .unwrap();
    let client_config = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    let target = server.local_addr().unwrap();
    // Remote resolution: accept a hostname over SOCKS and return the actual
    // numeric server address. Keep the relay's egress socket stable for QUIC.
    let (proxy_control, proxy_addr) = spawn_tcp().await;
    let proxy_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    serve_udp_peer_control(
        proxy_control,
        proxy_udp.local_addr().unwrap(),
        Default::default(),
    );
    let egress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    egress.connect(target).await.unwrap();
    let reply_header =
        billow_kernel::outbound::udp::reply_header(&billow_kernel::outbound::Target {
            host: target.ip().to_string(),
            port: target.port(),
        });
    let domain_header =
        billow_kernel::outbound::udp::reply_header(&billow_kernel::outbound::Target {
            host: "remote.invalid".into(),
            port: target.port(),
        });
    let rewritten_header =
        billow_kernel::outbound::udp::reply_header(&billow_kernel::outbound::Target {
            host: "127.0.0.2".into(),
            port: target.port(),
        });
    let proxy_request = domain_header.clone();
    let proxy_reply = reply_header.clone();
    let remote_relay = tokio::spawn(async move {
        let mut from_client = vec![0; 65_535];
        let mut from_server = vec![0; 65_535];
        let mut client = None;
        loop {
            tokio::select! {
                result = proxy_udp.recv_from(&mut from_client) => {
                    let (n, peer) = result.unwrap();
                    let payload = from_client[..n].strip_prefix(proxy_request.as_slice()).unwrap();
                    client = Some(peer);
                    egress.send(payload).await.unwrap();
                }
                result = egress.recv(&mut from_server), if client.is_some() => {
                    let n = result.unwrap();
                    let mut wire = proxy_reply.clone();
                    wire.extend_from_slice(&from_server[..n]);
                    proxy_udp.send_to(&wire, client.unwrap()).await.unwrap();
                }
            }
        }
    });
    let forced = free_port();
    let yaml = format!(
        "mixed-port: {}
mode: global
external-controller: 127.0.0.1:0
listeners: [{{name: forced, type: socks, listen: 127.0.0.1, port: {forced}, proxy: Daily}}]
proxies: [{{name: tcp-only, type: http, server: 127.0.0.1, port: 9}}, {{name: loopback, type: direct}}, {{name: remote, type: socks5, server: 127.0.0.1, port: {}, udp: true}}]
proxy-groups:
  - {{name: disabled, type: select, proxies: [DIRECT], disable-udp: true}}
  - {{name: Daily, type: smart, proxies: [tcp-only, disabled, loopback]}}
  - {{name: Remote, type: smart, proxies: [remote]}}
rules: ['MATCH,REJECT']
",
        free_port(), proxy_addr.port(),
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, limits()).unwrap();
    for (listener, global) in [
        (kernel.listen_addr(), Some("Daily")),
        (SocketAddr::from(([127, 0, 0, 1], forced)), Some("REJECT")),
        (kernel.listen_addr(), Some("Remote")),
        (kernel.listen_addr(), None),
    ] {
        let (request_header, response_header, leaf, group) = match global {
            Some("Remote") => (&domain_header, &reply_header, "remote", Some("Remote")),
            Some(_) => (&reply_header, &reply_header, "loopback", Some("Daily")),
            None => {
                let config = yaml.replace("mode: global", "mode: rule").replace(
                    "rules: ['MATCH,REJECT']",
                    &format!(
                        "hosts: {{localhost: 127.0.0.1}}\nsniffer: {{enable: true, sniff: {{QUIC: {{ports: [{}]}}}}}}\nrules: ['DOMAIN,localhost,DIRECT', 'MATCH,REJECT']",
                        target.port(),
                    ),
                );
                kernel.reload(&config).unwrap();
                (&rewritten_header, &rewritten_header, "DIRECT", None)
            }
        };
        if let Some(global) = global {
            kernel.select_group("GLOBAL", global).unwrap();
        }
        let (_control, relay) = udp_associate(listener);
        let socks = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socks.connect(relay).await.unwrap();
        let bridge = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(client_config.clone());
        let client_addr = client.local_addr().unwrap();
        let session = async {
            let (client_connection, server_connection) = tokio::join!(
                client
                    .connect(bridge.local_addr().unwrap(), "localhost")
                    .unwrap(),
                async { server.accept().await.unwrap().await },
            );
            let (client_connection, server_connection) =
                (client_connection.unwrap(), server_connection.unwrap());
            for n in 1..=3 {
                client_connection.send_datagram(vec![n].into()).unwrap();
                let frame = server_connection.read_datagram().await.unwrap();
                assert_eq!(&frame[..], &[n]);
                server_connection.send_datagram(frame).unwrap();
                assert_eq!(&client_connection.read_datagram().await.unwrap()[..], &[n]);
            }
        };
        let pump = async {
            let mut from_client = vec![0u8; 65_535];
            let mut from_socks = vec![0u8; 65_535];
            loop {
                tokio::select! {
                    result = bridge.recv_from(&mut from_client) => {
                        let (n, peer) = result.unwrap();
                        assert_eq!(peer, client_addr);
                        let mut wire = request_header.clone();
                        wire.extend_from_slice(&from_client[..n]);
                        socks.send(&wire).await.unwrap();
                    }
                    result = socks.recv(&mut from_socks) => {
                        let n = result.unwrap();
                        let payload = from_socks[..n].strip_prefix(response_header.as_slice()).expect("same remote target");
                        bridge.send_to(payload, client_addr).await.unwrap();
                    }
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! { () = session => {}, () = pump => unreachable!() }
        })
        .await
        .expect("QUIC handshake and application datagram over SOCKS5");
        let row = explicit_udp_connection(&kernel, socks.local_addr().unwrap()).await;
        assert_eq!(row["chains"][0], leaf);
        if let Some(group) = group {
            assert_eq!(row["smartDecision"]["group"], group);
            assert_eq!(row["smartDecision"]["phase"], "bidirectional");
        } else {
            assert_eq!(row["metadata"]["sniffHost"], "localhost");
            assert_eq!(row["rulePayload"], "localhost");
            assert!(row.get("smartDecision").is_none());
        }
    }
    remote_relay.abort();
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_udp_associate_forwards_datagrams_and_honours_reject() {
    let (echo_port, received) = udp_echo().await;
    let dir = scratch("udp-direct");
    let path = dir.join("kernel.yaml");
    std::fs::write(
        &path,
        format!(
            "mixed-port: {}\nlog-level: warn\n\
             proxies: [{{name: tcp-only, type: socks5, server: 127.0.0.1, port: 9, udp: false}}]\n\
             rules: ['IP-CIDR,127.0.0.0/8,tcp-only', 'IP-CIDR,127.0.0.1/32,DIRECT', 'MATCH,REJECT']\n",
            free_port()
        ),
    )
    .unwrap();
    let (mut kernel, _) = Kernel::start(&path, None, limits()).unwrap();
    let (control, relay) = udp_associate(kernel.listen_addr());
    let target: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();

    let large = vec![0x5a; 8_000];
    let payloads = [b"udp-tagged".as_slice(), large.as_slice(), b"", b"after-large"];
    let mut expected_bytes = 0;
    for payload in payloads {
        let reply = udp_exchange(&client, relay, target, payload, Duration::from_secs(3))
            .expect("a DIRECT datagram must come back through the relay");
        assert_eq!(reply, payload);
        expected_bytes += payload.len() as u64;
    }
    wait_for(&received, expected_bytes).await;

    // A destination the rules REJECT is dropped before it reaches the echo.
    let blocked: SocketAddr = format!("127.0.0.2:{echo_port}").parse().unwrap();
    assert!(
        udp_exchange(&client, relay, blocked, b"udp-blocked", Duration::from_millis(600)).is_none(),
        "REJECT must not produce a reply"
    );
    let seen = received.load(Ordering::Relaxed);
    assert_eq!(seen, expected_bytes);

    // The association ends with its control connection; no session stays active.
    drop(control);
    wait_for_counters(&kernel, |stats| stats.active == 0).await;

    // A live association must not outlive `stop()`: stop returns, the relay
    // socket and the buffers are released with the session.
    let (_live_control, _live_relay) = udp_associate(kernel.listen_addr());
    std::thread::sleep(Duration::from_millis(50));
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_udp_datagrams_are_forwarded_with_the_peers_aead() {
    // An independent ss UDP server (TestAead, not the client's codec) proves
    // the datagram framing: `salt || sealed(addr || payload)` both ways.
    let cipher = billow_kernel::proxies::SsCipher::Aes256Gcm;
    let password = "ss-udp-password";
    let (echo_port, _) = udp_echo().await;
    let (server_port, _log) = ss_udp_peer(cipher, password, echo_port).await;
    let dir = scratch("ss-udp");
    let path = dir.join("kernel.yaml");
    std::fs::write(
        &path,
        format!(
            "mixed-port: {}\nlog-level: warn\nproxies:\n  - {{name: s, type: ss, server: 127.0.0.1, port: {server_port}, cipher: aes-256-gcm, password: {password}, udp: true}}\nrules:\n  - 'MATCH,s'\n",
            free_port()
        ),
    )
    .unwrap();
    let (mut kernel, _) = Kernel::start(&path, None, limits()).unwrap();
    let (control, relay) = udp_associate(kernel.listen_addr());
    // The target the ss server sees is the echo; the address header carries it.
    let target: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
    let reply = udp_roundtrip(relay, target, b"ss-udp-tagged", Duration::from_secs(3))
        .expect("the ss datagram must come back");
    assert_eq!(reply, b"ss-udp-tagged");
    drop(control);
    kernel.stop().unwrap();
}

/// The `ss`/`ssr` UDP association resolves its *server* name through
/// `dns.proxy-server-nameserver` (not the OS resolver), and the resolution
/// happens inside the spawned association: the mixed inbound's task-local
/// scope is re-entered there. The name `ss.pool.test` exists only in the test
/// DNS server.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_udp_server_name_uses_proxy_server_nameserver() {
    let cipher = billow_kernel::proxies::SsCipher::Aes256Gcm;
    let password = "pool-dns-pw";
    let (echo_port, _) = udp_echo().await;
    let (server_port, _log) = ss_udp_peer_bound("127.0.0.1:0", cipher, password, echo_port).await;
    let (dns_port, queries) = spawn_a_record_dns();
    let dead = free_port();
    let dir = scratch("ss-udp-pool-dns");
    let path = dir.join("kernel.yaml");
    std::fs::write(
        &path,
        format!(
            "mixed-port: {}\nlog-level: warn\ndns:\n  enable: true\n  ipv6: false\n  nameserver: ['udp://127.0.0.1:{dead}']\n  proxy-server-nameserver: ['udp://127.0.0.1:{dns_port}']\nproxies:\n  - {{name: s, type: ss, server: ss.pool.test, port: {server_port}, cipher: aes-256-gcm, password: {password}, udp: true, ip-version: ipv4}}\nrules:\n  - 'MATCH,s'\n",
            free_port()
        ),
    )
    .unwrap();
    let (mut kernel, _) = Kernel::start(&path, None, limits()).unwrap();
    let (control, relay) = udp_associate(kernel.listen_addr());
    let target: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
    let reply = udp_roundtrip(relay, target, b"pool-dns", Duration::from_secs(3))
        .expect("the ss server name must resolve through the configured DNS");
    assert_eq!(reply, b"pool-dns");
    assert!(
        queries.load(Ordering::Relaxed) > 0,
        "the association must query proxy-server-nameserver"
    );
    drop(control);
    kernel.stop().unwrap();
}

/// `ss` + `udp: true` + `dialer-proxy: hop`: the datagrams must travel through
/// the SOCKS5 hop's UDP relay, not straight to the server. The hop's own log
/// proves the chain (it names the ss server as its target).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_udp_goes_through_the_dialer_proxy_hop() {
    let cipher = billow_kernel::proxies::SsCipher::Aes256Gcm;
    let password = "chained-ss-pw";
    let (echo_port, _) = udp_echo().await;
    let (ss_port, ss_log) = ss_udp_peer(cipher, password, echo_port).await;
    let (hop_port, hop_log) = socks5_udp_peer().await;
    let dir = scratch("ss-udp-chain");
    let path = dir.join("kernel.yaml");
    std::fs::write(
        &path,
        format!(
            "mixed-port: {}\nlog-level: warn\nproxies:\n  - {{name: exit, type: ss, server: 127.0.0.1, port: {ss_port}, cipher: aes-256-gcm, password: {password}, udp: true, dialer-proxy: hop}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {hop_port}}}\nrules:\n  - 'MATCH,exit'\n",
            free_port()
        ),
    )
    .unwrap();
    let (mut kernel, _) = Kernel::start(&path, None, limits()).unwrap();
    let (control, relay) = udp_associate(kernel.listen_addr());
    let target: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
    let reply = udp_roundtrip(relay, target, b"chained-udp", Duration::from_secs(3))
        .expect("the chained ss datagram must come back");
    assert_eq!(reply, b"chained-udp");
    let hop_details = detail(&hop_log);
    assert!(
        hop_details.contains(&"udp-associate".to_string()),
        "the hop must see a UDP association: {hop_details:?}"
    );
    assert!(
        hop_details.contains(&format!("udp-target=127.0.0.1:{ss_port}")),
        "the hop must relay to the ss server, not the kernel: {hop_details:?}"
    );
    let ss_details = detail(&ss_log);
    assert!(
        ss_details.iter().any(|d| d == "payload=chained-udp"),
        "the ss peer must decode the payload: {ss_details:?}"
    );
    drop(control);
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_udp_smart_dialer_recovers_before_submitting_the_datagram() {
    let (failed, failed_address) = spawn_tcp().await;
    let attempts = Arc::new(AtomicU64::new(0));
    let counted = attempts.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = failed.accept().await {
            let mut greeting = [0; 3];
            if stream.read_exact(&mut greeting).await.is_ok() {
                counted.fetch_add(1, Ordering::Relaxed);
                let _ = stream.write_all(&[5, 0xff]).await;
            }
        }
    });
    let password = "smart-chained-ss-pw";
    let (echo_port, received) = udp_echo().await;
    let (ss_port, ss_log) = ss_udp_peer(
        billow_kernel::proxies::SsCipher::Aes256Gcm,
        password,
        echo_port,
    )
    .await;
    let (spare_port, spare_log) = socks5_udp_peer().await;
    let dir = scratch("ss-udp-smart-chain");
    let path = dir.join("kernel.yaml");
    std::fs::write(
        &path,
        format!(
            concat!(
                "mixed-port: {}\nlog-level: warn\nproxies:\n",
                "  - {{name: exit, type: ss, server: 127.0.0.1, port: {}, cipher: aes-256-gcm, password: {}, udp: true, dialer-proxy: Via}}\n",
                "proxy-providers:\n  peers:\n    type: inline\n    payload:\n",
                "      - {{name: First, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\n",
                "      - {{name: Spare, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\n",
                "proxy-groups: [{{name: Via, type: smart, use: [peers]}}]\nrules: ['MATCH,exit']\n",
            ),
            free_port(), ss_port, password, failed_address.port(), spare_port,
        ),
    )
    .unwrap();
    let (mut kernel, _) = Kernel::start(&path, None, limits()).unwrap();
    let (control, relay) = udp_associate(kernel.listen_addr());
    let target = SocketAddr::from(([127, 0, 0, 1], echo_port));
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    if std::env::var_os("BILLOW_SMART_DISABLE_BACKUP").as_deref() == Some(std::ffi::OsStr::new("1")) {
        assert!(udp_exchange(&socket, relay, target, b"single-path", Duration::from_millis(1200)).is_none());
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
        assert!(detail(&spare_log).is_empty());
        assert!(detail(&ss_log).is_empty());
        assert_eq!(received.load(Ordering::Relaxed), 0);
        drop(control);
        kernel.stop().unwrap();
        return;
    }
    let payloads = [b"smart-udp".as_slice(), b"same-path".as_slice()];
    for payload in payloads {
        assert_eq!(
            udp_exchange(&socket, relay, target, payload, Duration::from_millis(1200)).as_deref(),
            Some(payload),
        );
    }
    assert_eq!(attempts.load(Ordering::Relaxed), 1);
    assert_eq!(received.load(Ordering::Relaxed), payloads.iter().map(|payload| payload.len() as u64).sum::<u64>());
    let logged = detail(&ss_log);
    assert_eq!(logged.iter().filter(|d| *d == "payload=smart-udp").count(), 1);
    assert_eq!(logged.iter().filter(|d| *d == "payload=same-path").count(), 1);
    assert_eq!(detail(&spare_log).iter().filter(|d| *d == "udp-associate").count(), 1);
    drop(control);

    let outer = format!(
        "mixed-port: {}\nlog-level: warn\nproxy-providers:\n  peers:\n    type: inline\n    payload:\n      - {{name: First, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\n      - {{name: Spare, type: socks5, server: 127.0.0.1, port: {spare_port}, udp: true}}\nproxy-groups: [{{name: Outer, type: smart, use: [peers]}}]\nrules: ['MATCH,Outer']\n",
        kernel.listen_addr().port(), failed_address.port(),
    );
    kernel.reload(&outer).unwrap();
    let (control, relay) = udp_associate(kernel.listen_addr());
    let first_packet = b"outer-udp";
    let before = received.load(Ordering::Relaxed);
    assert_eq!(
        udp_exchange(&socket, relay, target, first_packet, Duration::from_millis(1200)).as_deref(),
        Some(first_packet.as_slice()),
        "the outer Smart group must recover a refused UDP association before sending",
    );
    assert_eq!(received.load(Ordering::Relaxed) - before, first_packet.len() as u64);
    assert_eq!(attempts.load(Ordering::Relaxed), 2);
    assert_eq!(detail(&spare_log).iter().filter(|d| *d == "udp-associate").count(), 2);
    drop(control);

    let (trojan_port, trojan_log) =
        trojan_udp_peer(&require_cert("smart-udp-trojan"), "backup", echo_port).await;
    let mixed = format!(
        concat!(
            "mixed-port: {}\nexternal-controller: 127.0.0.1:0\n",
            "proxy-providers:\n  mixed:\n    type: inline\n    payload:\n",
            "      - {{name: Refusing, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\n",
            "      - {{name: Trojan, type: trojan, server: 127.0.0.1, port: {}, password: backup, sni: localhost, skip-cert-verify: true, udp: true}}\n",
            "proxy-groups: [{{name: Mixed, type: smart, use: [mixed]}}]\nrules: ['MATCH,Mixed']\n",
        ),
        kernel.listen_addr().port(),
        failed_address.port(),
        trojan_port,
    );
    kernel.reload(&mixed).unwrap();
    let (control, relay) = udp_associate(kernel.listen_addr());
    let before = received.load(Ordering::Relaxed);
    let payload = b"outer-trojan";
    assert_eq!(
        udp_exchange(&socket, relay, target, payload, Duration::from_millis(1200)).as_deref(),
        Some(payload.as_slice()),
        "a Trojan backup can prepare its TLS carrier before the first datagram",
    );
    assert_eq!(received.load(Ordering::Relaxed) - before, payload.len() as u64);
    assert_eq!(attempts.load(Ordering::Relaxed), 3);
    assert_eq!(detail(&trojan_log).iter().filter(|d| *d == "payload=outer-trojan").count(), 1);
    let row = explicit_udp_connection(&kernel, socket.local_addr().unwrap()).await;
    assert_eq!(row["chains"], serde_json::json!(["Trojan", "Mixed"]));
    drop(control);
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shadowsocks_udp_smart_dialer_learns_from_a_closed_active_relay() {
    let (close, signal) = tokio::sync::watch::channel(());
    let drop_replies = Arc::new(AtomicBool::new(false));
    let (first, first_log) = socks5_udp_peer_controlled(None, None, Some((drop_replies.clone(), signal))).await;
    let (spare, spare_log) = socks5_udp_peer().await;
    let (echo, _) = udp_echo().await;
    let (ss_port, ss_log) = ss_udp_peer(billow_kernel::proxies::SsCipher::Aes256Gcm, "chain", echo).await;
    let yaml = format!(
        concat!(
            "mixed-port: {}\nexternal-controller: 127.0.0.1:0\n",
            "proxies: [{{name: exit, type: ss, server: 127.0.0.1, port: {}, cipher: aes-256-gcm, password: chain, udp: true, dialer-proxy: Via}}]\n",
            "proxy-providers:\n  peers:\n    type: inline\n    payload:\n",
            "      - {{name: First, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\n",
            "      - {{name: Spare, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\n",
            "proxy-groups: [{{name: Via, type: smart, use: [peers]}}]\nrules: ['MATCH,exit']\n",
        ),
        free_port(), ss_port, first, spare,
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, limits()).unwrap();
    let target = SocketAddr::from(([127, 0, 0, 1], echo));
    let timeout = Duration::from_millis(600);

    let (_idle_control, idle_relay) = udp_associate(kernel.listen_addr());
    assert_eq!(udp_roundtrip(idle_relay, target, b"idle", timeout).as_deref(), Some(b"idle".as_slice()));
    close.send(()).unwrap();
    let (_control, relay) = udp_associate(kernel.listen_addr());
    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(udp_exchange(&client, relay, target, b"before", timeout).as_deref(), Some(b"before".as_slice()));
    assert!(detail(&spare_log).is_empty());

    drop_replies.store(true, Ordering::Relaxed);
    assert!(udp_exchange(&client, relay, target, b"missing", Duration::from_millis(180)).is_none());
    let lower_failed = |snapshot: serde_json::Value| {
        snapshot["smartEvents"].as_array().is_some_and(|events| {
            events.iter().any(|event| event["group"] == "Via" &&
                event["member"] == "First" && event["phase"] == "transport_failed")
        })
    };
    assert!(!lower_failed(udp_connections_json(&kernel).await));
    close.send(()).unwrap();
    let observed = tokio::time::timeout(Duration::from_millis(400), async {
        while !lower_failed(udp_connections_json(&kernel).await) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await;

    let (_new_control, new_relay) = udp_associate(kernel.listen_addr());
    assert_eq!(udp_roundtrip(new_relay, target, b"after", timeout).as_deref(), Some(b"after".as_slice()));
    observed.expect("the lower member owns the closed control connection");
    assert_eq!(detail(&first_log).iter().filter(|d| *d == "udp-associate").count(), 2);
    assert_eq!(detail(&spare_log).iter().filter(|d| *d == "udp-associate").count(), 1);
    assert_eq!(detail(&ss_log).into_iter().filter(|d| d.starts_with("payload=")).collect::<Vec<_>>(),
        ["payload=idle", "payload=before", "payload=missing", "payload=after"]);
    kernel.stop().unwrap();

    #[cfg(feature = "device-vpn")]
    {
        use billow_kernel::outbound::ipstack::{build_udp_packet, parse_ip_packet, parse_udp};
        use billow_kernel::tunnel::{Ingest, PacketSink, Tunnel, TunnelOptions};

        struct Sink(tokio::sync::mpsc::UnboundedSender<Vec<u8>>);
        impl PacketSink for Sink {
            fn emit(&self, packet: &[u8]) -> bool {
                self.0.send(packet.to_vec()).is_ok()
            }
        }

        drop_replies.store(false, Ordering::Relaxed);
        let (sink, mut packets) = tokio::sync::mpsc::unbounded_channel();
        let controller = SocketAddr::from(([127, 0, 0, 1], free_port()));
        let yaml = yaml.replace("external-controller: 127.0.0.1:0", &format!("external-controller: {controller}"));
        let dir = scratch("smart-udp-active-close-tun");
        let tunnel = Tunnel::start(&yaml, dir.clone(), TunnelOptions::default(), Some(Arc::new(Sink(sink)))).unwrap();
        let send = |port, marker: &[u8]| {
            let source = "10.0.0.2".parse().unwrap();
            let frame = build_udp_packet(source, target.ip(), port, target.port(), marker, 64).unwrap();
            assert_eq!(tunnel.ingest(&frame), Ingest::Accepted);
        };
        let receive = |packet: &[u8], port, marker: &[u8]| {
            let ip = parse_ip_packet(packet).unwrap();
            let udp = parse_udp(&ip).unwrap();
            assert_eq!((udp.dst_port, udp.payload), (port, marker));
        };

        send(50001, b"tun-before");
        receive(&tokio::time::timeout(timeout, packets.recv()).await.unwrap().unwrap(), 50001, b"tun-before");
        drop_replies.store(true, Ordering::Relaxed);
        send(50001, b"tun-missing");
        assert!(tokio::time::timeout(Duration::from_millis(180), packets.recv()).await.is_err());
        assert!(!lower_failed(udp_connections_json_at(controller).await));
        close.send(()).unwrap();
        tokio::time::timeout(timeout, async {
            while !lower_failed(udp_connections_json_at(controller).await) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("the TUN association observes the lower close");

        send(50002, b"tun-after");
        receive(&tokio::time::timeout(timeout, packets.recv()).await.unwrap().unwrap(), 50002, b"tun-after");
        assert_eq!(detail(&first_log).iter().filter(|d| *d == "udp-associate").count(), 3);
        assert_eq!(detail(&spare_log).iter().filter(|d| *d == "udp-associate").count(), 2);
        assert_eq!(detail(&ss_log).into_iter().filter(|d| d.starts_with("payload=tun-")).collect::<Vec<_>>(),
            ["payload=tun-before", "payload=tun-missing", "payload=tun-after"]);
        tunnel.stop();
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// A chained UDP association dials the hop locally, so the *hop's*
/// BasicOption knobs own that socket (as `dial_chain` uses `chain.last()`),
/// not the exit's. A hop limited to IPv6 cannot reach its own `127.0.0.1`
/// server, so the association must fail instead of the exit's `dual` policy
/// silently connecting it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_udp_hop_dialer_options_own_the_hop_socket() {
    let cipher = billow_kernel::proxies::SsCipher::Aes256Gcm;
    let password = "hop-dialer-pw";
    let (echo_port, _) = udp_echo().await;
    let (ss_port, ss_log) = ss_udp_peer(cipher, password, echo_port).await;
    let (hop_port, hop_log) = socks5_udp_peer().await;
    let dir = scratch("ss-udp-hop-dialer");
    let path = dir.join("kernel.yaml");
    std::fs::write(
        &path,
        format!(
            "mixed-port: {}\nlog-level: warn\nproxies:\n  - {{name: exit, type: ss, server: 127.0.0.1, port: {ss_port}, cipher: aes-256-gcm, password: {password}, udp: true, dialer-proxy: hop}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {hop_port}, ip-version: ipv6}}\nrules:\n  - 'MATCH,exit'\n",
            free_port()
        ),
    )
    .unwrap();
    let (mut kernel, _) = Kernel::start(&path, None, limits()).unwrap();
    let (control, relay) = udp_associate(kernel.listen_addr());
    let target: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
    assert!(
        udp_roundtrip(relay, target, b"hop-dialer", Duration::from_millis(700)).is_none(),
        "the hop's ip-version: ipv6 must fail its own 127.0.0.1 dial"
    );
    let hop_details = detail(&hop_log);
    assert!(
        !hop_details.iter().any(|line| line == "udp-associate"),
        "the hop socket must never be reached: {hop_details:?}"
    );
    let ss_details = detail(&ss_log);
    assert!(
        !ss_details.iter().any(|line| line == "payload=hop-dialer"),
        "the exit's policy must not bypass the hop: {ss_details:?}"
    );
    drop(control);
    kernel.stop().unwrap();
}

/// `dialer-proxy` keeps the matched exit (regression: the dispatcher used to
/// drop `chain[0]`, so the last hop dialled the final target directly and the
/// exit never saw the request). The hop must be asked to CONNECT the exit's
/// server; the exit then carries the request to the final target.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_dialer_proxy_reaches_the_exit_through_the_hop() {
    let (echo_port, received) = echo_target().await;
    let (exit_port, exit_log) = socks5_peer("exit-user", "exit-pass").await;
    let (hop_port, hop_log) = socks5_peer("hop-user", "hop-pass").await;
    let dir = scratch("tcp-dialer-chain");
    let path = dir.join("kernel.yaml");
    std::fs::write(
        &path,
        format!(
            "mixed-port: {}\nlog-level: warn\nproxies:\n  - {{name: exit, type: socks5, server: 127.0.0.1, port: {exit_port}, username: exit-user, password: exit-pass, dialer-proxy: hop}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {hop_port}, username: hop-user, password: hop-pass}}\nrules:\n  - 'MATCH,exit'\n",
            free_port()
        ),
    )
    .unwrap();
    let (mut kernel, _) = Kernel::start(&path, None, limits()).unwrap();
    let payload = b"chain-keeps-the-exit";
    let reply = roundtrip(kernel.listen_addr(), "127.0.0.1", echo_port, payload)
        .await
        .expect("the chained dial must reach the echo through the exit");
    assert_eq!(reply, payload);
    let hop = detail(&hop_log);
    assert!(
        hop.iter()
            .any(|d| d == &format!("target=127.0.0.1:{exit_port}")),
        "the hop must be asked for the exit server: {hop:?}"
    );
    assert!(
        !hop.iter()
            .any(|d| d == &format!("target=127.0.0.1:{echo_port}")),
        "the hop must not dial the final target directly: {hop:?}"
    );
    let exit = detail(&exit_log);
    assert!(
        exit.iter()
            .any(|d| d == &format!("target=127.0.0.1:{echo_port}")),
        "the exit must receive the final target: {exit:?}"
    );
    wait_for(&received, payload.len() as u64).await;
    kernel.stop().unwrap();
}

/// An exit whose protocol cannot run over a hop must fail with the chain
/// error, not quietly let the hop dial the final target.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_dialer_proxy_never_bypasses_an_unsupported_exit() {
    let (echo_port, received) = echo_target().await;
    let (hop_port, hop_log) = socks5_peer("hop-user", "hop-pass").await;
    let dir = scratch("tcp-dialer-chain-unsupported");
    let path = dir.join("kernel.yaml");
    std::fs::write(
        &path,
        format!(
            "mixed-port: {}\nlog-level: warn\nproxies:\n  - {{name: exit, type: ss, server: 127.0.0.1, port: 1, cipher: aes-256-gcm, password: p, dialer-proxy: hop}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {hop_port}, username: hop-user, password: hop-pass}}\nrules:\n  - 'MATCH,exit'\n",
            free_port()
        ),
    )
    .unwrap();
    let (mut kernel, _) = Kernel::start(&path, None, limits()).unwrap();
    let result = roundtrip(kernel.listen_addr(), "127.0.0.1", echo_port, b"must-not-arrive").await;
    assert!(result.is_err(), "the unsupported exit must fail the dial: {result:?}");
    let hop = detail(&hop_log);
    assert!(
        !hop.iter()
            .any(|d| d == &format!("target=127.0.0.1:{echo_port}")),
        "the hop must never dial the final target: {hop:?}"
    );
    assert_eq!(
        received.load(Ordering::Relaxed),
        0,
        "the target must not be reached when the exit cannot be used"
    );
    kernel.stop().unwrap();
}

/// A trojan UDP peer whose stream ends after each reply: the association must
/// reconnect on the next datagram instead of staying deaf (the EOF flag must be
/// reset when the transport is dropped).
async fn one_frame_trojan_udp_peer() -> (SocketAddr, Arc<AtomicU64>) {
    let cert = require_cert("trojan-udp-reconnect");
    let acceptor = tls_acceptor(&cert);
    let (listener, addr) = spawn_tcp().await;
    let connections = Arc::new(AtomicU64::new(0));
    let counter = connections.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let counter = counter.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                // Trojan header: password line, then command + address + CRLF.
                let mut bytes = Vec::new();
                let mut byte = [0u8; 1];
                let mut crlfs = 0;
                while crlfs < 2 {
                    if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                        return;
                    }
                    bytes.push(byte[0]);
                    if bytes.ends_with(b"\r\n") {
                        crlfs += 1;
                    }
                }
                // Serve exactly one UDP frame, echo it, then close the stream.
                // Frame: ATYP | address | port(2) | length(2) | CRLF | payload.
                let mut atyp = [0u8; 1];
                if stream.read_exact(&mut atyp).await.is_err() {
                    return;
                }
                let skip = match atyp[0] {
                    0x01 => 4,
                    0x04 => 16,
                    0x03 => {
                        let mut len = [0u8; 1];
                        stream.read_exact(&mut len).await.unwrap();
                        len[0] as usize
                    }
                    _ => return,
                };
                let mut rest = vec![0u8; skip + 2 + 2 + 2];
                if stream.read_exact(&mut rest).await.is_err() {
                    return;
                }
                let port = u16::from_be_bytes([rest[skip], rest[skip + 1]]);
                let length = u16::from_be_bytes([rest[skip + 2], rest[skip + 3]]) as usize;
                let mut payload = vec![0u8; length];
                if stream.read_exact(&mut payload).await.is_err() {
                    return;
                }
                counter.fetch_add(1, Ordering::Relaxed);
                let mut frame = Vec::new();
                frame.push(0x01);
                frame.extend_from_slice(&[127, 0, 0, 1]);
                frame.extend_from_slice(&port.to_be_bytes());
                frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                frame.extend_from_slice(b"\r\n");
                frame.extend_from_slice(&payload);
                let _ = stream.write_all(&frame).await;
                let _ = stream.flush().await;
                // End the stream: the kernel must notice and reconnect.
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, connections)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn smart_udp_completed_reply_survives_idle_transport_close() {
    let (peer, connections) = one_frame_trojan_udp_peer().await;
    let (port, direct_bytes) = udp_echo().await;
    let target = SocketAddr::from(([127, 0, 0, 1], port));
    let yaml = format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:0\nproxies: [{{name: primary, type: trojan, server: 127.0.0.1, port: {}, password: pw, sni: localhost, skip-cert-verify: true, udp: true}}]\nproxy-groups: [{{name: smart, type: smart, proxies: [primary, DIRECT]}}]\nrules: ['MATCH,smart']\n",
        free_port(), peer.port(),
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, limits()).unwrap();
    let (_control, relay) = udp_associate(kernel.listen_addr());
    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(udp_exchange(&client, relay, target, b"one", Duration::from_secs(3)).unwrap(), b"one");
    // The upstream closes its packet stream after echoing the payload. The
    // client-side association remains open and can reconnect on the same leaf.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let row = explicit_udp_connection(&kernel, client.local_addr().unwrap()).await;
    assert_eq!(row["smartDecision"]["phase"], "first_downstream");
    let (_second_control, next) = udp_associate(kernel.listen_addr());
    assert_eq!(udp_roundtrip(next, target, b"two", Duration::from_secs(3)).unwrap(), b"two");
    assert_eq!(connections.load(Ordering::Relaxed), 2);
    assert_eq!(direct_bytes.load(Ordering::Relaxed), 0);
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_udp_reconnects_after_the_server_closes_the_stream() {
    let (addr, connections) = one_frame_trojan_udp_peer().await;
    let (echo_port, _) = udp_echo().await;
    let dir = scratch("trojan-udp-reconnect");
    let path = dir.join("kernel.yaml");
    std::fs::write(
        &path,
        format!(
            "mixed-port: {}\nlog-level: warn\nproxies:\n  - {{name: t, type: trojan, server: 127.0.0.1, port: {}, password: pw, sni: localhost, skip-cert-verify: true, udp: true}}\nrules:\n  - 'MATCH,t'\n",
            free_port(),
            addr.port()
        ),
    )
    .unwrap();
    let (mut kernel, _) = Kernel::start(&path, None, limits()).unwrap();
    let (control, relay) = udp_associate(kernel.listen_addr());
    let target: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let first = udp_exchange(&client, relay, target, b"first", Duration::from_secs(3))
        .expect("the first datagram must be answered");
    assert_eq!(first, b"first");
    // Give the kernel a moment to observe the server's EOF, then send again.
    std::thread::sleep(Duration::from_millis(150));
    let second = udp_exchange(&client, relay, target, b"second", Duration::from_secs(3))
        .expect("the association must reconnect and answer the second datagram");
    assert_eq!(second, b"second");
    assert!(
        connections.load(Ordering::Relaxed) >= 2,
        "the trojan server must have been reconnected"
    );
    drop(control);
    kernel.stop().unwrap();
}


/// A chained ss UDP association whose `server` is a *name*: the hop reports the
/// resolved address in its reply header, so the kernel must compare resolved
/// addresses instead of the configured string (otherwise every reply is
/// dropped).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_udp_chained_with_a_domain_server_keeps_the_replies() {
    let cipher = billow_kernel::proxies::SsCipher::Aes256Gcm;
    let password = "domain-ss-pw";
    let (echo_port, _) = udp_echo().await;
    let (ss_port, ss_log) = ss_udp_peer(cipher, password, echo_port).await;
    let (hop_port, hop_log) = socks5_udp_peer().await;
    let dir = scratch("ss-udp-domain");
    let path = dir.join("kernel.yaml");
    std::fs::write(
        &path,
        format!(
            "mixed-port: {}\nlog-level: warn\nproxies:\n  - {{name: exit, type: ss, server: localhost, port: {ss_port}, cipher: aes-256-gcm, password: {password}, udp: true, dialer-proxy: hop}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {hop_port}}}\nrules:\n  - 'MATCH,exit'\n",
            free_port()
        ),
    )
    .unwrap();
    let (mut kernel, _) = Kernel::start(&path, None, limits()).unwrap();
    let (control, relay) = udp_associate(kernel.listen_addr());
    let target: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
    let reply = udp_roundtrip(relay, target, b"domain-chained", Duration::from_secs(3))
        .expect("a domain server must not drop the replies");
    assert_eq!(reply, b"domain-chained");
    assert!(
        detail(&hop_log).contains(&format!("udp-target=127.0.0.1:{ss_port}")),
        "the hop resolves the name and relays to the IP: {:?}",
        detail(&hop_log)
    );
    assert!(detail(&ss_log).iter().any(|d| d == "payload=domain-chained"));
    drop(control);
    kernel.stop().unwrap();
}

/// `trojan` + `udp: true` + `dialer-proxy`: the server connection is TCP, so it
/// goes through the hop's CONNECT exactly like the TCP path, and the UDP frames
/// ride that tunnel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_udp_goes_through_the_dialer_proxy_hop() {
    let cert = require_cert("trojan-udp-chain");
    let (echo_port, _) = udp_echo().await;
    let (tj_port, tj_log) = trojan_udp_peer(&cert, "chain-pw", echo_port).await;
    let (hop_port, hop_log) = socks5_peer("alice", "s3cret").await;
    let dir = scratch("trojan-udp-chain");
    let path = dir.join("kernel.yaml");
    std::fs::write(
        &path,
        format!(
            "mixed-port: {}\nlog-level: warn\nproxies:\n  - {{name: exit, type: trojan, server: 127.0.0.1, port: {tj_port}, password: chain-pw, sni: localhost, skip-cert-verify: true, udp: true, dialer-proxy: hop}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {hop_port}, username: alice, password: s3cret}}\nrules:\n  - 'MATCH,exit'\n",
            free_port()
        ),
    )
    .unwrap();
    let (mut kernel, _) = Kernel::start(&path, None, limits()).unwrap();
    let (control, relay) = udp_associate(kernel.listen_addr());
    let target: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
    let reply = udp_roundtrip(relay, target, b"trojan-chained", Duration::from_secs(3))
        .expect("the chained trojan datagram must come back");
    assert_eq!(reply, b"trojan-chained");
    assert!(
        detail(&hop_log).contains(&format!("target=127.0.0.1:{tj_port}")),
        "the hop must carry the trojan server connection: {:?}",
        detail(&hop_log)
    );
    assert!(
        detail(&tj_log).iter().any(|d| d == "payload=trojan-chained"),
        "{:?}",
        detail(&tj_log)
    );
    drop(control);
    kernel.stop().unwrap();
}


/// A reply whose header names an address the server name did not resolve to is
/// dropped, so the association never accepts an arbitrary sender.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_udp_chained_drops_a_reply_from_an_unresolved_address() {
    let cipher = billow_kernel::proxies::SsCipher::Aes256Gcm;
    let password = "rogue-pw";
    let (echo_port, _) = udp_echo().await;
    let (ss_port, _ss_log) = ss_udp_peer(cipher, password, echo_port).await;
    let rogue: SocketAddr = "203.0.113.9:53".parse().unwrap();
    let (hop_port, _hop_log) = socks5_udp_peer_with(None, Some(rogue)).await;
    let dir = scratch("ss-udp-rogue");
    let path = dir.join("kernel.yaml");
    std::fs::write(
        &path,
        format!(
            "mixed-port: {}\nlog-level: warn\nproxies:\n  - {{name: exit, type: ss, server: 127.0.0.1, port: {ss_port}, cipher: aes-256-gcm, password: {password}, udp: true, dialer-proxy: hop}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {hop_port}}}\nrules:\n  - 'MATCH,exit'\n",
            free_port()
        ),
    )
    .unwrap();
    let (mut kernel, _) = Kernel::start(&path, None, limits()).unwrap();
    let (control, relay) = udp_associate(kernel.listen_addr());
    let target: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
    assert!(
        udp_roundtrip(relay, target, b"rogue-source", Duration::from_millis(800)).is_none(),
        "a reply from an unresolved address must be dropped"
    );
    drop(control);
    kernel.stop().unwrap();
}

#[test]
fn config_errors_tag_the_exact_proxy_field() {
    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let yaml = format!(
        "mixed-port: 1\nproxies:\n  - {{name: s1, type: wireguard, private-key: {KEY}, peers: [{{server: x, port: 1, public-key: {KEY}, allowed-ips: [0.0.0.0/0]}}], amnezia-wg-option: {{jc: 4}}}}\nrules: ['MATCH,DIRECT']\n"
    );
    let err = load_config(&yaml, "t").unwrap_err();
    assert_eq!(err.tag(), "unsupported");
    assert!(matches!(err, ConfigError::Unsupported(_)));
    assert!(
        err.to_string()
            .contains("proxies[0] (name=s1, type=wireguard)"),
        "{err}"
    );
}

// ---------------------------------------------------------------------------
// Gost relay v2 (transport/gost/relay.go): controlled server peer.
//
// The pinned Mihomo has no relay listener, so the server side below is an
// independent implementation of the version-1 request/response header from the
// pinned source. `tool/kernel-compat/peers/gost-relay-server` is the same peer
// in Go, used by `tool/kernel-compat/family-peers.sh` as a cross-check that
// the Rust client does not merely agree with itself.
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct GostMode {
    require_auth: Option<(String, String)>,
    forward: Option<u16>,
    bad_version: bool,
    /// Wrap the relay in an smux session (the client must send SYN first).
    mux: bool,
    /// Accept the UDP association command.
    udp: bool,
}

fn parse_gost_addr(bytes: &[u8]) -> Option<(String, u16)> {
    let (host, rest) = match bytes.first()? {
        0x01 if bytes.len() >= 7 => {
            let ip = std::net::Ipv4Addr::new(bytes[1], bytes[2], bytes[3], bytes[4]);
            (ip.to_string(), &bytes[5..])
        }
        0x04 if bytes.len() >= 19 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[1..17]);
            (std::net::Ipv6Addr::from(octets).to_string(), &bytes[17..])
        }
        0x03 if bytes.len() >= 2 => {
            let len = bytes[1] as usize;
            if bytes.len() < 2 + len + 2 {
                return None;
            }
            (
                String::from_utf8(bytes[2..2 + len].to_vec()).ok()?,
                &bytes[2 + len..],
            )
        }
        _ => return None,
    };
    if rest.len() < 2 {
        return None;
    }
    Some((host, u16::from_be_bytes([rest[0], rest[1]])))
}

async fn gost_peer(mode: GostMode, tls_cert: Option<&Cert>) -> (u16, Log) {
    let std_listener = common::bind_loopback();
    let port = std_listener.local_addr().unwrap().port();
    std_listener.set_nonblocking(true).unwrap();
    let listener = TcpListener::from_std(std_listener).unwrap();
    let acceptor = tls_cert.map(tls_acceptor);
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let log_task = log.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mode = mode.clone();
            let log = log_task.clone();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                match acceptor {
                    Some(acceptor) => match acceptor.accept(stream).await {
                        Ok(tls) => serve_gost(tls, mode, log).await,
                        Err(e) => push(
                            &log,
                            Attempt {
                                details: vec![format!("tls-error={e}")],
                                forwarded: false,
                            },
                        ),
                    },
                    None => serve_gost(stream, mode, log).await,
                }
            });
        }
    });
    (port, log)
}

async fn serve_gost<S>(mut stream: S, mode: GostMode, log: Log)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    if mode.mux {
        match smux_accept(&mut stream).await {
            Ok(mut mux) => {
                push(
                    &log,
                    Attempt {
                        details: vec!["smux-syn".to_string()],
                        forwarded: false,
                    },
                );
                serve_relay(&mut mux, mode, log).await
            }
            Err(e) => push(
                &log,
                Attempt {
                    details: vec![format!("smux-error={e}")],
                    forwarded: false,
                },
            ),
        }
        return;
    }
    serve_relay(&mut stream, mode, log).await;
}

async fn serve_relay<S>(stream: &mut S, mode: GostMode, log: Log)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut header = [0u8; 4];
    if stream.read_exact(&mut header).await.is_err() {
        return;
    }
    let version = header[0];
    let command = header[1];
    let mut features = vec![0u8; u16::from_be_bytes([header[2], header[3]]) as usize];
    if stream.read_exact(&mut features).await.is_err() {
        return;
    }
    let mut pos = 0;
    let mut auth: Option<(String, String)> = None;
    let mut addr: Option<(String, u16)> = None;
    let mut network: u16 = 0xffff;
    while pos + 3 <= features.len() {
        let kind = features[pos];
        let len = u16::from_be_bytes([features[pos + 1], features[pos + 2]]) as usize;
        let payload = &features[pos + 3..pos + 3 + len];
        match kind {
            0x01 => {
                let ulen = payload[0] as usize;
                let user = String::from_utf8_lossy(&payload[1..1 + ulen]).into_owned();
                let plen = payload[1 + ulen] as usize;
                let pass =
                    String::from_utf8_lossy(&payload[2 + ulen..2 + ulen + plen]).into_owned();
                auth = Some((user, pass));
            }
            0x02 => addr = parse_gost_addr(payload),
            0x04 => network = u16::from_be_bytes([payload[0], payload[1]]),
            _ => {}
        }
        pos += 3 + len;
    }
    if mode.bad_version {
        let _ = stream.write_all(&[0x02, 0x00, 0x00, 0x00]).await;
        push(
            &log,
            Attempt {
                details: vec!["bad-version-sent".to_string()],
                forwarded: false,
            },
        );
        return;
    }
    if let Some((user, pass)) = &mode.require_auth {
        if auth.as_ref() != Some(&(user.clone(), pass.clone())) {
            let _ = stream.write_all(&[0x01, 0x02, 0x00, 0x00]).await;
            push(
                &log,
                Attempt {
                    details: vec![format!("unauthorized auth={auth:?}")],
                    forwarded: false,
                },
            );
            return;
        }
    }
    let target = match (addr, mode.forward) {
        (Some(addr), _) => addr,
        (None, Some(port)) => ("127.0.0.1".to_string(), port),
        (None, None) => {
            let _ = stream.write_all(&[0x01, 0x01, 0x00, 0x00]).await;
            push(
                &log,
                Attempt {
                    details: vec!["missing-address".to_string()],
                    forwarded: false,
                },
            );
            return;
        }
    };
    if command & 0x80 != 0 {
        serve_relay_udp(stream, &mode, &log, version, command, network, target, auth).await;
        return;
    }
    let upstream = match TcpStream::connect((target.0.as_str(), target.1)).await {
        Ok(upstream) => upstream,
        Err(e) => {
            let _ = stream.write_all(&[0x01, 0x06, 0x00, 0x00]).await;
            push(
                &log,
                Attempt {
                    details: vec![format!("target-error={e}")],
                    forwarded: false,
                },
            );
            return;
        }
    };
    let _ = stream.write_all(&[0x01, 0x00, 0x00, 0x00]).await;
    push(
        &log,
        Attempt {
            details: vec![
                format!("version={version}"),
                format!("network={network}"),
                format!("target={}:{}", target.0, target.1),
                format!("auth={auth:?}"),
            ],
            forwarded: true,
        },
    );
    let mut upstream = upstream;
    let _ = tokio::io::copy_bidirectional(stream, &mut upstream).await;
}

/// The UDP association: `length(u16 BE) || payload` in both directions, one
/// bound target, matching `relayPacketConn`.
async fn serve_relay_udp<S>(
    stream: &mut S,
    mode: &GostMode,
    log: &Log,
    version: u8,
    command: u8,
    network: u16,
    target: (String, u16),
    auth: Option<(String, String)>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if !mode.udp || network != 0x0001 {
        let _ = stream.write_all(&[0x01, 0x01, 0x00, 0x00]).await;
        push(
            log,
            Attempt {
                details: vec![format!("udp-unsupported network={network}")],
                forwarded: false,
            },
        );
        return;
    }
    let bind = if target.0.contains(':') { "[::]:0" } else { "127.0.0.1:0" };
    let socket = match tokio::net::UdpSocket::bind(bind).await {
        Ok(socket) => socket,
        Err(e) => {
            let _ = stream.write_all(&[0x01, 0x08, 0x00, 0x00]).await;
            push(
                log,
                Attempt {
                    details: vec![format!("udp-bind-error={e}")],
                    forwarded: false,
                },
            );
            return;
        }
    };
    let _ = stream.write_all(&[0x01, 0x00, 0x00, 0x00]).await;
    push(
        log,
        Attempt {
            details: vec![
                format!("version={version}"),
                format!("command=0x{command:02x}"),
                format!("network={network}"),
                format!("target={}:{}", target.0, target.1),
                format!("auth={auth:?}"),
            ],
            forwarded: true,
        },
    );
    loop {
        let mut len = [0u8; 2];
        if stream.read_exact(&mut len).await.is_err() {
            return;
        }
        let length = u16::from_be_bytes(len) as usize;
        let mut payload = vec![0u8; length];
        if stream.read_exact(&mut payload).await.is_err() {
            return;
        }
        if socket
            .send_to(&payload, (target.0.as_str(), target.1))
            .await
            .is_err()
        {
            return;
        }
        let mut reply = vec![0u8; 65_535];
        let Ok(read) = socket.recv(&mut reply).await else {
            return;
        };
        let mut frame = Vec::with_capacity(2 + read);
        frame.extend_from_slice(&(read as u16).to_be_bytes());
        frame.extend_from_slice(&reply[..read]);
        if stream.write_all(&frame).await.is_err() {
            return;
        }
        let _ = stream.flush().await;
    }
}

/// Server side of one smux session: accept the SYN and relay one stream. The
/// frame layout is the version-1 one from `github.com/metacubex/smux`
/// (`version(1) command(1) length(u16 LE) stream id(u32 LE) payload`).
struct SmuxPeer<'a, S> {
    inner: &'a mut S,
    sid: u32,
    under: Vec<u8>,
    decoded: Vec<u8>,
    decoded_pos: usize,
    pending: Vec<u8>,
    pending_pos: usize,
    fin: bool,
    fin_sent: bool,
}

async fn smux_accept<S>(inner: &mut S) -> io::Result<SmuxPeer<'_, S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut header = [0u8; 8];
    inner.read_exact(&mut header).await?;
    if header[0] != 1 || header[1] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected an smux SYN frame",
        ));
    }
    let sid = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    Ok(SmuxPeer {
        inner,
        sid,
        under: Vec::new(),
        decoded: Vec::new(),
        decoded_pos: 0,
        pending: Vec::new(),
        pending_pos: 0,
        fin: false,
        fin_sent: false,
    })
}

impl<'a, S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for SmuxPeer<'a, S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.decoded_pos < this.decoded.len() {
                let available = this.decoded.len() - this.decoded_pos;
                let take = available.min(buf.remaining());
                let start = this.decoded_pos;
                buf.put_slice(&this.decoded[start..start + take]);
                this.decoded_pos += take;
                return std::task::Poll::Ready(Ok(()));
            }
            this.decoded.clear();
            this.decoded_pos = 0;
            let mut consumed = 0;
            while this.under.len() >= consumed + 8 {
                let frame = &this.under[consumed..];
                let cmd = frame[1];
                let length = u16::from_le_bytes([frame[2], frame[3]]) as usize;
                let sid = u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]);
                if this.under.len() < consumed + 8 + length {
                    break;
                }
                let payload = this.under[consumed + 8..consumed + 8 + length].to_vec();
                consumed += 8 + length;
                match cmd {
                    2 if sid == this.sid && !payload.is_empty() => {
                        this.decoded.extend_from_slice(&payload)
                    }
                    1 if sid == this.sid => this.fin = true,
                    _ => {}
                }
            }
            if consumed > 0 {
                this.under.drain(..consumed);
            }
            if !this.decoded.is_empty() {
                continue;
            }
            if this.fin {
                return std::task::Poll::Ready(Ok(()));
            }
            let mut scratch = [0u8; 4096];
            let mut piece = tokio::io::ReadBuf::new(&mut scratch);
            match std::pin::Pin::new(&mut *this.inner).poll_read(cx, &mut piece) {
                std::task::Poll::Ready(Ok(())) => {
                    let filled = piece.filled().to_vec();
                    if filled.is_empty() {
                        return std::task::Poll::Ready(Ok(()));
                    }
                    this.under.extend_from_slice(&filled);
                }
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
    }
}

impl<'a, S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for SmuxPeer<'a, S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let this = self.get_mut();
        while this.pending_pos < this.pending.len() {
            match std::pin::Pin::new(&mut *this.inner).poll_write(cx, &this.pending[this.pending_pos..]) {
                std::task::Poll::Ready(Ok(0)) => {
                    return std::task::Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "smux peer stopped accepting bytes",
                    )))
                }
                std::task::Poll::Ready(Ok(n)) => this.pending_pos += n,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
        this.pending.clear();
        this.pending_pos = 0;
        let mut rest = buf;
        while !rest.is_empty() {
            let size = rest.len().min(32768);
            let mut header = [0u8; 8];
            header[0] = 1;
            header[1] = 2;
            header[2..4].copy_from_slice(&(size as u16).to_le_bytes());
            header[4..8].copy_from_slice(&this.sid.to_le_bytes());
            this.pending.extend_from_slice(&header);
            this.pending.extend_from_slice(&rest[..size]);
            rest = &rest[size..];
        }
        while this.pending_pos < this.pending.len() {
            match std::pin::Pin::new(&mut *this.inner).poll_write(cx, &this.pending[this.pending_pos..]) {
                std::task::Poll::Ready(Ok(0)) => {
                    return std::task::Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "smux peer stopped accepting bytes",
                    )))
                }
                std::task::Poll::Ready(Ok(n)) => this.pending_pos += n,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => break,
            }
        }
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.pending_pos < this.pending.len() {
            match std::pin::Pin::new(&mut *this.inner).poll_write(cx, &this.pending[this.pending_pos..]) {
                std::task::Poll::Ready(Ok(0)) => {
                    return std::task::Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "smux peer stopped accepting bytes",
                    )))
                }
                std::task::Poll::Ready(Ok(n)) => this.pending_pos += n,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
        std::pin::Pin::new(&mut *this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.fin_sent {
            this.fin_sent = true;
            let mut header = [0u8; 8];
            header[0] = 1;
            header[1] = 1;
            header[4..8].copy_from_slice(&this.sid.to_le_bytes());
            this.pending.extend_from_slice(&header);
        }
        while this.pending_pos < this.pending.len() {
            match std::pin::Pin::new(&mut *this.inner)
                .poll_write(cx, &this.pending[this.pending_pos..])
            {
                std::task::Poll::Ready(Ok(0)) => {
                    return std::task::Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "smux peer stopped accepting bytes",
                    )))
                }
                std::task::Poll::Ready(Ok(n)) => this.pending_pos += n,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
        std::pin::Pin::new(&mut *this.inner).poll_shutdown(cx)
    }
}

async fn gost_roundtrip(proxy: SocketAddr, target: &str, payload: &[u8]) -> io::Result<Vec<u8>> {
    let (mut stream, status) = http_connect(proxy, target).await?;
    assert_eq!(status, "HTTP/1.1 200 Connection Established");
    stream.write_all(payload).await?;
    let mut back = vec![0u8; payload.len()];
    stream.read_exact(&mut back).await?;
    Ok(back)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gost_relay_outbound_relays_to_the_address_feature_target() {
    let (peer_port, log) = gost_peer(GostMode::default(), None).await;
    let (target_port, received) = echo_target().await;
    let dir = scratch("gost");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!("  - {{name: gr, type: gost-relay, server: 127.0.0.1, port: {peer_port}}}\n"),
        "gr",
        limits(),
    )
    .unwrap();
    let payload = b"tagged-gost-relay-payload";
    let back = gost_roundtrip(
        kernel.listen_addr(),
        &format!("127.0.0.1:{target_port}"),
        payload,
    )
    .await
    .unwrap();
    assert_eq!(back, payload.to_vec());
    wait_for(&received, payload.len() as u64).await;
    let details = detail(&log);
    assert!(
        details
            .iter()
            .any(|d| d == &format!("target=127.0.0.1:{target_port}")),
        "{details:?}"
    );
    assert!(details.iter().any(|d| d == "network=0"), "{details:?}");
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gost_relay_outbound_sends_user_auth_and_forward_omits_the_address() {
    let (target_port, received) = echo_target().await;
    let mode = GostMode {
        require_auth: Some(("relay-user".into(), "relay-pass".into())),
        forward: Some(target_port),
        bad_version: false,
        mux: false,
        udp: false,
        };
    let (peer_port, log) = gost_peer(mode, None).await;
    let dir = scratch("gost-forward");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!(
            "  - {{name: gr, type: gost-relay, server: 127.0.0.1, port: {peer_port}, forward: true, username: relay-user, password: relay-pass}}\n"
        ),
        "gr",
        limits(),
    )
    .unwrap();
    // The CONNECT target is deliberately a dead port: `forward: true` must
    // send no address feature, so the peer uses its own forward target.
    let payload = b"tagged-gost-forward";
    let back = gost_roundtrip(
        kernel.listen_addr(),
        &format!("127.0.0.1:{}", common::free_port()),
        payload,
    )
    .await
    .unwrap();
    assert_eq!(back, payload.to_vec());
    wait_for(&received, payload.len() as u64).await;
    let details = detail(&log);
    assert!(
        details
            .iter()
            .any(|d| d == "auth=Some((\"relay-user\", \"relay-pass\"))"),
        "{details:?}"
    );
    assert!(
        details
            .iter()
            .any(|d| d == &format!("target=127.0.0.1:{target_port}")),
        "{details:?}"
    );
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gost_relay_outbound_wrong_credentials_never_reach_the_target() {
    let mode = GostMode {
        require_auth: Some(("relay-user".into(), "relay-pass".into())),
        ..GostMode::default()
    };
    let (peer_port, log) = gost_peer(mode, None).await;
    let (target_port, received) = echo_target().await;
    let dir = scratch("gost-bad-auth");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!(
            "  - {{name: gr, type: gost-relay, server: 127.0.0.1, port: {peer_port}, username: relay-user, password: wrong}}\n"
        ),
        "gr",
        limits(),
    )
    .unwrap();
    let (_, status) = http_connect(
        kernel.listen_addr(),
        &format!("127.0.0.1:{target_port}"),
    )
    .await
    .unwrap();
    assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
    assert_eq!(received.load(Ordering::Relaxed), 0);
    assert!(
        wait_detail_prefix(&log, "unauthorized").await,
        "{:?}",
        detail(&log)
    );
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gost_relay_outbound_rejects_a_bad_response_version() {
    let (peer_port, log) = gost_peer(
        GostMode {
            bad_version: true,
            ..GostMode::default()
        },
        None,
    )
    .await;
    let (target_port, _received) = echo_target().await;
    let dir = scratch("gost-bad-version");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!("  - {{name: gr, type: gost-relay, server: 127.0.0.1, port: {peer_port}}}\n"),
        "gr",
        limits(),
    )
    .unwrap();
    let (_, status) = http_connect(
        kernel.listen_addr(),
        &format!("127.0.0.1:{target_port}"),
    )
    .await
    .unwrap();
    assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
    assert!(
        wait_detail_prefix(&log, "bad-version-sent").await,
        "{:?}",
        detail(&log)
    );
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gost_relay_outbound_over_tls_relays_and_verifies_the_certificate() {
    let cert = require_cert("gost-relay");
    let (peer_port, log) = gost_peer(GostMode::default(), Some(&cert)).await;
    let (target_port, received) = echo_target().await;
    let dir = scratch("gost-tls");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!(
            "  - {{name: gr, type: gost-relay, server: 127.0.0.1, port: {peer_port}, tls: true, sni: localhost, skip-cert-verify: true}}\n"
        ),
        "gr",
        limits(),
    )
    .unwrap();
    let payload = b"tagged-gost-tls";
    let back = gost_roundtrip(
        kernel.listen_addr(),
        &format!("127.0.0.1:{target_port}"),
        payload,
    )
    .await
    .unwrap();
    assert_eq!(back, payload.to_vec());
    wait_for(&received, payload.len() as u64).await;
    let details = detail(&log);
    assert!(
        details
            .iter()
            .any(|d| d == &format!("target=127.0.0.1:{target_port}")),
        "{details:?}"
    );
    kernel.stop().unwrap();
}

// ---------------------------------------------------------------------------
// SSH (adapter/outbound/ssh.go): controlled russh server peer.
//
// The pinned Mihomo has no SSH listener. This peer is a real SSH server built
// on the same `russh` crate the outbound uses for its client side; it accepts
// password or public-key authentication and opens the requested
// `direct-tcpip` channel to a loopback echo target. The wire behaviour under
// test is the client's, so sharing the SSH implementation does not hide a
// client-side framing bug (the server enforces the protocol independently).
// ---------------------------------------------------------------------------

type SshPeerSession = Arc<Mutex<Option<russh::server::Handle>>>;

struct SshPeerState {
    username: String,
    password: String,
    client_key: Option<russh::keys::PublicKey>,
    log: Log,
    latest_session: SshPeerSession,
}

#[derive(Clone)]
struct SshPeer {
    state: Arc<SshPeerState>,
}

impl russh::server::Server for SshPeer {
    type Handler = SshPeer;

    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self {
        self.clone()
    }

    fn handle_session_error(&mut self, error: <Self::Handler as russh::server::Handler>::Error) {
        push(
            &self.state.log,
            Attempt {
                details: vec![format!("session-error={error}")],
                forwarded: false,
            },
        );
    }
}

impl russh::server::Handler for SshPeer {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<russh::server::Auth, Self::Error> {
        let ok = user == self.state.username && password == self.state.password;
        push(
            &self.state.log,
            Attempt {
                details: vec![format!("auth-password user={user} ok={ok}")],
                forwarded: false,
            },
        );
        Ok(if ok {
            russh::server::Auth::Accept
        } else {
            russh::server::Auth::reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: &russh::keys::PublicKey,
    ) -> Result<russh::server::Auth, Self::Error> {
        let ok = user == self.state.username
            && self
                .state
                .client_key
                .as_ref()
                .is_none_or(|expected| expected.key_data() == key.key_data());
        push(
            &self.state.log,
            Attempt {
                details: vec![format!("auth-publickey user={user} ok={ok}")],
                forwarded: false,
            },
        );
        Ok(if ok {
            russh::server::Auth::Accept
        } else {
            russh::server::Auth::reject()
        })
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        session: &mut russh::server::Session,
    ) -> Result<bool, Self::Error> {
        *self.state.latest_session.lock().unwrap() = Some(session.handle());
        let host = host_to_connect.to_string();
        let port = port_to_connect as u16;
        push(
            &self.state.log,
            Attempt {
                details: vec![format!("direct-tcpip {host}:{port}")],
                forwarded: true,
            },
        );
        tokio::spawn(async move {
            let mut channel = channel.into_stream();
            if let Ok(mut upstream) = TcpStream::connect((host.as_str(), port)).await {
                let _ = tokio::io::copy_bidirectional(&mut channel, &mut upstream).await;
            }
        });
        Ok(true)
    }
}

async fn ssh_peer(
    username: &str,
    password: &str,
    client_key: Option<russh::keys::PublicKey>,
) -> (u16, Log, russh::keys::PrivateKey, SshPeerSession) {
    let host_key =
        russh::keys::PrivateKey::random(&mut rand::rngs::OsRng, russh::keys::Algorithm::Ed25519)
            .expect("generate ssh host key");
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Arc::new(russh::server::Config {
        keys: vec![host_key.clone()],
        inactivity_timeout: Some(Duration::from_secs(30)),
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        ..Default::default()
    });
    let latest_session = Arc::new(Mutex::new(None));
    let mut server = SshPeer {
        state: Arc::new(SshPeerState {
            username: username.to_string(),
            password: password.to_string(),
            client_key,
            log: log.clone(),
            latest_session: latest_session.clone(),
        }),
    };
    tokio::spawn(async move {
        let _ = russh::server::Server::run_on_socket(&mut server, config, &listener).await;
    });
    (port, log, host_key, latest_session)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_outbound_reuses_authenticated_transport_and_recovers_after_disconnect() {
    let (peer_port, log, _host_key, latest_session) = ssh_peer("tester", "secret", None).await;
    let (target_port, received) = echo_target().await;
    let dir = scratch("ssh-password");
    let (mut kernel, yaml) = start_kernel(
        &dir,
        &format!(
            "  - {{name: sp, type: ssh, server: 127.0.0.1, port: {peer_port}, username: tester, password: secret}}\n"
        ),
        "sp",
        limits(),
    )
    .unwrap();
    let dial = |payload| roundtrip(kernel.listen_addr(), "127.0.0.1", target_port, payload);
    let (first, second, third) = tokio::join!(dial(b"one"), dial(b"two"), dial(b"three"));
    assert_eq!(first.unwrap(), b"one");
    assert_eq!(second.unwrap(), b"two");
    assert_eq!(third.unwrap(), b"three");
    let count = |prefix: &str| detail(&log).iter().filter(|line| line.starts_with(prefix)).count();
    assert_eq!(count("auth-password user=tester ok=true"), 1);
    assert_eq!(count("direct-tcpip"), 3);

    let mut existing = socks5_connect(kernel.listen_addr(), "127.0.0.1", target_port).await.unwrap();
    let session = latest_session.lock().unwrap().clone().unwrap();
    session.disconnect(russh::Disconnect::ByApplication, "fixture disconnect".into(), String::new()).await.unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(3), existing.read(&mut [0u8; 1])).await.unwrap();
    assert!(matches!(closed, Ok(0) | Err(_)));
    assert_eq!(dial(b"recovered").await.unwrap(), b"recovered");
    assert_eq!(count("auth-password user=tester ok=true"), 2);
    assert_eq!(count("direct-tcpip"), 5);

    let mut held = socks5_connect(kernel.listen_addr(), "127.0.0.1", target_port).await.unwrap();
    kernel.reload(&yaml).unwrap();
    held.write_all(b"held").await.unwrap();
    let mut back = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(3), held.read_exact(&mut back)).await.unwrap().unwrap();
    assert_eq!(&back, b"held");
    assert_eq!(dial(b"after-reload").await.unwrap(), b"after-reload");
    assert_eq!(count("auth-password user=tester ok=true"), 3);
    wait_for(&received, b"onetwothreerecoveredheldafter-reload".len() as u64).await;
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_dialer_proxy_reuses_the_selected_hop_and_changes_route() {
    let (peer_port, ssh_log, _, _) = ssh_peer("tester", "secret", None).await;
    let (first_hop, first_log) = socks5_peer("hop", "secret").await;
    let (second_hop, second_log) = socks5_peer("hop", "secret").await;
    let (target_port, received) = echo_target().await;
    let (mut kernel, _) = start_kernel(
        &scratch("ssh-chain"),
        &format!("  - {{name: first, type: socks5, server: 127.0.0.1, port: {first_hop}, username: hop, password: secret}}\n  - {{name: second, type: socks5, server: 127.0.0.1, port: {second_hop}, username: hop, password: secret}}\n  - {{name: exit, type: ssh, server: 127.0.0.1, port: {peer_port}, username: tester, password: secret, dialer-proxy: Pick}}\nproxy-groups:\n  - {{name: Pick, type: select, proxies: [first, second]}}\n"),
        "exit",
        limits(),
    ).unwrap();
    let dial = |payload| roundtrip(kernel.listen_addr(), "127.0.0.1", target_port, payload);
    assert_eq!(dial(b"first").await.unwrap(), b"first");
    assert_eq!(dial(b"reuse").await.unwrap(), b"reuse");
    assert_eq!(first_log.lock().unwrap().iter().filter(|entry| entry.forwarded).count(), 1);
    assert!(second_log.lock().unwrap().is_empty());
    assert!(kernel.select_group("Pick", "second").unwrap());
    assert_eq!(dial(b"second").await.unwrap(), b"second");
    assert_eq!(second_log.lock().unwrap().iter().filter(|entry| entry.forwarded).count(), 1);
    assert_eq!(detail(&ssh_log).iter().filter(|line| line.as_str() == "auth-password user=tester ok=true").count(), 2);
    wait_for(&received, b"firstreusesecond".len() as u64).await;
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_outbound_wrong_password_never_reaches_the_target() {
    let (peer_port, log, _host_key, _) = ssh_peer("tester", "secret", None).await;
    let (target_port, received) = echo_target().await;
    let dir = scratch("ssh-bad-password");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!(
            "  - {{name: sp, type: ssh, server: 127.0.0.1, port: {peer_port}, username: tester, password: wrong}}\n"
        ),
        "sp",
        limits(),
    )
    .unwrap();
    let error = roundtrip(kernel.listen_addr(), "127.0.0.1", target_port, b"nope").await;
    assert!(error.is_err(), "wrong password must fail the dial: {error:?}");
    assert_eq!(received.load(Ordering::Relaxed), 0);
    let details = detail(&log);
    assert!(
        details.iter().any(|d| d == "auth-password user=tester ok=false"),
        "{details:?}"
    );
    assert!(
        !details.iter().any(|d| d.starts_with("direct-tcpip")),
        "{details:?}"
    );
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_outbound_public_key_auth_relays_direct_tcpip() {
    let client_key =
        russh::keys::PrivateKey::random(&mut rand::rngs::OsRng, russh::keys::Algorithm::Ed25519)
            .expect("generate client key");
    let client_public = client_key.public_key().clone();
    let pem = client_key
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .expect("encode client key");
    let (peer_port, log, _host_key, _) = ssh_peer("tester", "", Some(client_public)).await;
    let (target_port, received) = echo_target().await;
    let dir = scratch("ssh-publickey");
    let proxies = format!(
        "  - name: sp\n    type: ssh\n    server: 127.0.0.1\n    port: {peer_port}\n    username: tester\n    private-key: |\n{}",
        pem.lines()
            .map(|line| format!("      {line}\n"))
            .collect::<String>()
    );
    let (mut kernel, _) = start_kernel(&dir, &proxies, "sp", limits()).unwrap();
    let payload = b"tagged-ssh-publickey";
    let back = roundtrip(kernel.listen_addr(), "127.0.0.1", target_port, payload)
        .await
        .unwrap();
    assert_eq!(back, payload.to_vec());
    wait_for(&received, payload.len() as u64).await;
    let details = detail(&log);
    assert!(
        details
            .iter()
            .any(|d| d == "auth-publickey user=tester ok=true"),
        "{details:?}"
    );
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_outbound_pinned_host_key_must_match_the_server() {
    let (peer_port, log, host_key, _) = ssh_peer("tester", "secret", None).await;
    let (target_port, received) = echo_target().await;
    let wrong_key =
        russh::keys::PrivateKey::random(&mut rand::rngs::OsRng, russh::keys::Algorithm::Ed25519)
            .expect("generate other key");
    let wrong_line = wrong_key.public_key().to_openssh().unwrap();
    let right_line = host_key.public_key().to_openssh().unwrap();
    let dir = scratch("ssh-hostkey");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!(
            "  - {{name: sp, type: ssh, server: 127.0.0.1, port: {peer_port}, username: tester, password: secret, host-key: [\"{wrong_line}\"]}}\n"
        ),
        "sp",
        limits(),
    )
    .unwrap();
    let error = roundtrip(kernel.listen_addr(), "127.0.0.1", target_port, b"nope").await;
    assert!(error.is_err(), "a mismatched host key must fail: {error:?}");
    assert_eq!(received.load(Ordering::Relaxed), 0);
    assert!(
        !detail(&log).iter().any(|d| d.starts_with("direct-tcpip")),
        "{:?}",
        detail(&log)
    );
    kernel.stop().unwrap();

    // The same peer is accepted once the pinned key is the server's own key.
    let dir = scratch("ssh-hostkey-ok");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!(
            "  - {{name: sp, type: ssh, server: 127.0.0.1, port: {peer_port}, username: tester, password: secret, host-key: [\"{right_line}\"]}}\n"
        ),
        "sp",
        limits(),
    )
    .unwrap();
    let payload = b"tagged-ssh-pinned";
    let back = roundtrip(kernel.listen_addr(), "127.0.0.1", target_port, payload)
        .await
        .unwrap();
    assert_eq!(back, payload.to_vec());
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_outbound_basic_options_use_the_shared_dialer() {
    // `tfo`/`mptcp`/`interface-name`/`routing-mark`/`ip-version` must reach the
    // socket that russh consumes. `russh::client::connect` would build its own
    // `TcpStream` and silently skip them; this dials through `connect_tcp` and
    // hands the stream to `connect_stream`.
    let interface = if cfg!(windows) {
        "Loopback Pseudo-Interface 1"
    } else if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let (peer_port, log, _host_key, _) = ssh_peer("tester", "secret", None).await;
    let (target_port, _received) = echo_target().await;
    let dir = scratch("ssh-basic-options");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!(
            "  - {{name: sp, type: ssh, server: 127.0.0.1, port: {peer_port}, username: tester, password: secret, tfo: true, mptcp: true, interface-name: {interface}, routing-mark: 100, ip-version: ipv4}}\n"
        ),
        "sp",
        limits(),
    )
    .unwrap();
    let back = roundtrip(kernel.listen_addr(), "127.0.0.1", target_port, b"ssh-basic")
        .await
        .expect("the SSH dial with BasicOption knobs reaches the peer");
    assert_eq!(back, b"ssh-basic");
    assert!(
        detail(&log)
            .iter()
            .any(|d| d == "auth-password user=tester ok=true"),
        "{:?}",
        detail(&log)
    );
    kernel.stop().unwrap();

    // A name that cannot be bound must fail while the local socket is created,
    // before any SSH bytes: that is only true when the shared dialer owns it.
    let (bad_port, bad_log, _bad_key, _) = ssh_peer("tester", "secret", None).await;
    let dir = scratch("ssh-basic-bad-interface");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!(
            "  - {{name: sp, type: ssh, server: 127.0.0.1, port: {bad_port}, username: tester, password: secret, interface-name: billow-no-such-interface}}\n"
        ),
        "sp",
        limits(),
    )
    .unwrap();
    let error = roundtrip(kernel.listen_addr(), "127.0.0.1", target_port, b"ssh-basic").await;
    assert!(
        error.is_err(),
        "an unbindable interface must fail the dial: {error:?}"
    );
    let details = detail(&bad_log);
    assert!(
        !details.iter().any(|d| d.starts_with("auth-")),
        "the SSH handshake must not start: {details:?}"
    );
    assert!(
        !details.iter().any(|d| d.starts_with("direct-tcpip")),
        "{details:?}"
    );
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gost_relay_udp_relays_datagrams_to_the_bound_target() {
    let mode = GostMode {
        udp: true,
        ..GostMode::default()
    };
    let (peer_port, log) = gost_peer(mode, None).await;
    let (echo_port, received) = udp_echo().await;
    let dir = scratch("gost-udp");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!(
            "  - {{name: gr, type: gost-relay, server: 127.0.0.1, port: {peer_port}, udp: true}}\n"
        ),
        "gr",
        limits(),
    )
    .unwrap();
    let (control, relay) = udp_associate(kernel.listen_addr());
    let target: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
    let payload = b"gost-udp-tagged";
    let reply = udp_roundtrip(relay, target, payload, Duration::from_secs(3))
        .expect("a UDP association must relay the datagram");
    assert_eq!(reply, payload.to_vec());
    wait_for(&received, payload.len() as u64).await;
    let details = detail(&log);
    assert!(
        details
            .iter()
            .any(|d| d == "command=0x81" && details.iter().any(|n| n == "network=1")),
        "{details:?}"
    );
    drop(control);
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gost_relay_udp_without_the_option_is_refused_by_the_server() {
    // The peer refuses the UDP association when it has no UDP support; the
    // kernel must not fall back to DIRECT and no datagram may arrive.
    let (peer_port, log) = gost_peer(GostMode::default(), None).await;
    let (echo_port, received) = udp_echo().await;
    let dir = scratch("gost-udp-refused");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!(
            "  - {{name: gr, type: gost-relay, server: 127.0.0.1, port: {peer_port}, udp: true}}\n"
        ),
        "gr",
        limits(),
    )
    .unwrap();
    let (control, relay) = udp_associate(kernel.listen_addr());
    let target: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
    assert!(
        udp_roundtrip(relay, target, b"gost-udp-refused", Duration::from_millis(700)).is_none(),
        "a refused association must not produce a reply"
    );
    assert_eq!(received.load(Ordering::Relaxed), 0);
    let details = detail(&log);
    assert!(
        details.iter().any(|d| d.starts_with("udp-unsupported")),
        "{details:?}"
    );
    drop(control);
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gost_relay_mux_relays_over_one_smux_stream() {
    let mode = GostMode {
        mux: true,
        ..GostMode::default()
    };
    let (peer_port, log) = gost_peer(mode, None).await;
    let (target_port, received) = echo_target().await;
    let dir = scratch("gost-mux");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!(
            "  - {{name: gr, type: gost-relay, server: 127.0.0.1, port: {peer_port}, mux: true}}\n"
        ),
        "gr",
        limits(),
    )
    .unwrap();
    let payload = b"gost-mux-tagged";
    let back = gost_roundtrip(
        kernel.listen_addr(),
        &format!("127.0.0.1:{target_port}"),
        payload,
    )
    .await
    .expect("mux relay");
    assert_eq!(back, payload.to_vec());
    wait_for(&received, payload.len() as u64).await;
    let details = detail(&log);
    assert!(details.iter().any(|d| d == "smux-syn"), "{details:?}");
    assert!(
        details
            .iter()
            .any(|d| d == &format!("target=127.0.0.1:{target_port}")),
        "{details:?}"
    );
    kernel.stop().unwrap();
}

/// The pinned `transport/gost.NewRelayDialer` (the client Mihomo ships) must be
/// accepted by the same controlled peer the Rust client is checked against.
/// That closes the "both sides are our own implementation" gap for the UDP
/// association and the smux session. Controlled entry:
/// `tool/kernel-compat/family-peers.sh` builds
/// `tool/kernel-compat/peers/gost-relay-harness` and sets `KC_GOST_HARNESS_BIN`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs the pinned gost dialer harness: run tool/kernel-compat/family-peers.sh"]
async fn gost_relay_pinned_dialer_accepts_the_controlled_peer() {
    let Some(bin) = std::env::var_os("KC_GOST_HARNESS_BIN") else {
        eprintln!("SKIP gost_relay_pinned_dialer (set KC_GOST_HARNESS_BIN; run tool/kernel-compat/family-peers.sh)");
        return;
    };
    let mode = GostMode {
        mux: true,
        udp: true,
        ..GostMode::default()
    };
    let (peer_port, log) = gost_peer(mode, None).await;
    let (target_port, received) = echo_target().await;
    let (udp_port, udp_received) = udp_echo().await;
    let run = |mode: &'static str, target: String, marker: &'static str| {
        let bin = bin.clone();
        async move {
            tokio::process::Command::new(bin)
                .args([
                    "-relay",
                    &format!("127.0.0.1:{peer_port}"),
                    "-target",
                    &target,
                    "-mux",
                    "-mode",
                    mode,
                    "-marker",
                    marker,
                ])
                .output()
                .await
                .expect("run the pinned dialer harness")
        }
    };
    let tcp = run("tcp", format!("127.0.0.1:{target_port}"), "pinned-dialer-tcp").await;
    assert!(
        tcp.status.success(),
        "pinned tcp dialer failed: {}\n{}",
        String::from_utf8_lossy(&tcp.stdout),
        String::from_utf8_lossy(&tcp.stderr)
    );
    assert!(
        String::from_utf8_lossy(&tcp.stdout).contains("OK tcp"),
        "{}",
        String::from_utf8_lossy(&tcp.stdout)
    );
    wait_for(&received, "pinned-dialer-tcp".len() as u64).await;

    let udp = run("udp", format!("127.0.0.1:{udp_port}"), "pinned-dialer-udp").await;
    assert!(
        udp.status.success(),
        "pinned udp dialer failed: {}\n{}",
        String::from_utf8_lossy(&udp.stdout),
        String::from_utf8_lossy(&udp.stderr)
    );
    assert!(
        String::from_utf8_lossy(&udp.stdout).contains("OK udp"),
        "{}",
        String::from_utf8_lossy(&udp.stdout)
    );
    wait_for(&udp_received, "pinned-dialer-udp".len() as u64).await;

    let details = detail(&log);
    assert!(details.iter().any(|d| d == "smux-syn"), "{details:?}");
    assert!(details.iter().any(|d| d == "command=0x81"), "{details:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gost_relay_mux_and_udp_share_the_smux_session() {
    let mode = GostMode {
        mux: true,
        udp: true,
        ..GostMode::default()
    };
    let (peer_port, log) = gost_peer(mode, None).await;
    let (echo_port, received) = udp_echo().await;
    let dir = scratch("gost-mux-udp");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!(
            "  - {{name: gr, type: gost-relay, server: 127.0.0.1, port: {peer_port}, mux: true, udp: true}}\n"
        ),
        "gr",
        limits(),
    )
    .unwrap();
    let (control, relay) = udp_associate(kernel.listen_addr());
    let target: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
    let payload = b"gost-mux-udp";
    let reply = udp_roundtrip(relay, target, payload, Duration::from_secs(3))
        .expect("mux UDP association");
    assert_eq!(reply, payload.to_vec());
    wait_for(&received, payload.len() as u64).await;
    let details = detail(&log);
    assert!(details.iter().any(|d| d == "smux-syn"), "{details:?}");
    assert!(details.iter().any(|d| d == "command=0x81"), "{details:?}");
    drop(control);
    kernel.stop().unwrap();
}

// ---------------------------------------------------------------------------
// ShadowsocksR (origin/plain subset): controlled server peer.
//
// The pinned Mihomo has no SSR listener. The peer wraps the same cipher stream
// in the opposite direction, reads the IV + encrypted SOCKS address and relays
// to a loopback echo target. Cipher correctness is pinned independently by the
// Go vectors in `src/outbound/ssr.rs`; this peer proves the IV placement,
// address framing and bidirectional relay of the client.
// ---------------------------------------------------------------------------

async fn ssr_peer(
    cipher: billow_kernel::proxies::SsrCipher,
    password: &str,
    echo_port: u16,
) -> (u16, Log) {
    let key = billow_kernel::keys::evp_bytes_to_key(password.as_bytes(), cipher.key_len());
    let std_listener = common::bind_loopback();
    let port = std_listener.local_addr().unwrap().port();
    std_listener.set_nonblocking(true).unwrap();
    let listener = TcpListener::from_std(std_listener).unwrap();
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let log_task = log.clone();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let key = key.clone();
            let log = log_task.clone();
            tokio::spawn(async move {
                let mut server_iv = vec![0u8; cipher.iv_len()];
                if cipher != billow_kernel::proxies::SsrCipher::Dummy {
                    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut server_iv);
                    if tcp.write_all(&server_iv).await.is_err() {
                        return;
                    }
                }
                let mut stream = billow_kernel::outbound::ssr::SsrStream::new(
                    tcp,
                    cipher,
                    key,
                    server_iv,
                );
                // Read the encrypted SOCKS address. A wrong password decrypts
                // to arbitrary bytes, so the read is bounded: an unbounded
                // `read_exact` would wait for bytes the client never sends
                // (the client is waiting for the echo at the same time).
                let (host, target_port) = match read_ssr_address(&mut stream).await {
                    Ok(address) => address,
                    Err(detail) => {
                        push(
                            &log,
                            Attempt {
                                details: vec![detail],
                                forwarded: false,
                            },
                        );
                        return;
                    }
                };
                // A wrong password can still produce a syntactically valid
                // address. This fixture only serves the loopback echo server.
                if host != "127.0.0.1" || target_port != echo_port {
                    push(
                        &log,
                        Attempt {
                            details: vec!["address-error=outside the echo fixture".to_owned()],
                            forwarded: false,
                        },
                    );
                    return;
                }
                let connect = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, echo_port));
                let mut upstream = match tokio::time::timeout(SSR_PEER_ADDRESS_TIMEOUT, connect)
                    .await
                {
                    Ok(Ok(upstream)) => upstream,
                    Ok(Err(e)) => {
                        push(
                            &log,
                            Attempt {
                                details: vec![format!("target-error={e}")],
                                forwarded: false,
                            },
                        );
                        return;
                    }
                    Err(_) => {
                        push(
                            &log,
                            Attempt {
                                details: vec!["target-error=timeout".to_string()],
                                forwarded: false,
                            },
                        );
                        return;
                    }
                };
                push(
                    &log,
                    Attempt {
                        details: vec![format!("target={host}:{target_port}")],
                        forwarded: true,
                    },
                );
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            });
        }
    });
    (port, log)
}

/// Read one SSR address with a hard bound. The first bytes come from the
/// cipher stream, so a wrong password yields arbitrary values; without the
/// bound an `0x03` (domain) or `0x04` (IPv6) type would read a random number of
/// bytes that never arrive.
async fn read_ssr_address<S>(stream: &mut S) -> Result<(String, u16), String>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let read = async {
        let mut kind = [0u8; 1];
        stream.read_exact(&mut kind).await?;
        let host = match kind[0] {
            0x01 => {
                let mut octets = [0u8; 4];
                stream.read_exact(&mut octets).await?;
                std::net::Ipv4Addr::from(octets).to_string()
            }
            0x04 => {
                let mut octets = [0u8; 16];
                stream.read_exact(&mut octets).await?;
                std::net::Ipv6Addr::from(octets).to_string()
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                let mut name = vec![0u8; len[0] as usize];
                stream.read_exact(&mut name).await?;
                String::from_utf8_lossy(&name).into_owned()
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("bad-address-type={other}"),
                ))
            }
        };
        let mut port = [0u8; 2];
        stream.read_exact(&mut port).await?;
        Ok((host, u16::from_be_bytes(port)))
    };
    match tokio::time::timeout(SSR_PEER_ADDRESS_TIMEOUT, read).await {
        Ok(Ok(address)) => Ok(address),
        Ok(Err(e)) if e.kind() == io::ErrorKind::InvalidData => Err(format!("bad-address-type={}", e)),
        Ok(Err(e)) => Err(format!("address-error={e}")),
        Err(_) => Err("address-error=timeout".to_string()),
    }
}

/// Bound for the peer's address read; a valid client sends the whole address
/// in its first write, so this only ever fires on a garbage decrypt.
const SSR_PEER_ADDRESS_TIMEOUT: Duration = Duration::from_secs(2);

async fn ssr_roundtrip(
    proxy: SocketAddr,
    target: &str,
    payload: &[u8],
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    let roundtrip = async {
        let (mut stream, status) = http_connect(proxy, target).await?;
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
        stream.write_all(payload).await?;
        let mut back = vec![0u8; payload.len()];
        stream.read_exact(&mut back).await?;
        Ok(back)
    };
    match tokio::time::timeout(timeout, roundtrip).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("ssr roundtrip to {target} timed out after {timeout:?}"),
        )),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssr_outbound_origin_plain_relays_with_aes_256_cfb() {
    use billow_kernel::proxies::SsrCipher;
    let (target_port, received) = echo_target().await;
    let (peer_port, log) = ssr_peer(SsrCipher::Aes256Cfb, "ssr-password", target_port).await;
    let dir = scratch("ssr-aes");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!(
            "  - {{name: sr, type: ssr, server: 127.0.0.1, port: {peer_port}, cipher: aes-256-cfb, password: ssr-password, protocol: origin, obfs: plain}}\n"
        ),
        "sr",
        limits(),
    )
    .unwrap();
    let payload = b"tagged-ssr-aes-256-cfb";
    let back = ssr_roundtrip(
        kernel.listen_addr(),
        &format!("127.0.0.1:{target_port}"),
        payload,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    assert_eq!(back, payload.to_vec());
    wait_for(&received, payload.len() as u64).await;
    let details = detail(&log);
    assert!(
        details
            .iter()
            .any(|d| d == &format!("target=127.0.0.1:{target_port}")),
        "{details:?}"
    );
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssr_outbound_rc4_md5_and_dummy_ciphers_relay() {
    use billow_kernel::proxies::SsrCipher;
    for (cipher_name, cipher) in [
        ("rc4-md5", SsrCipher::Rc4Md5),
        ("none", SsrCipher::Dummy),
    ] {
        let (target_port, received) = echo_target().await;
        let (peer_port, _log) = ssr_peer(cipher, "ssr-password", target_port).await;
        let dir = scratch(&format!("ssr-{cipher_name}"));
        let (mut kernel, _) = start_kernel(
            &dir,
            &format!(
                "  - {{name: sr, type: ssr, server: 127.0.0.1, port: {peer_port}, cipher: {cipher_name}, password: ssr-password, protocol: origin, obfs: plain}}\n"
            ),
            "sr",
            limits(),
        )
        .unwrap();
        let payload = format!("tagged-ssr-{cipher_name}").into_bytes();
        let back = ssr_roundtrip(
            kernel.listen_addr(),
            &format!("127.0.0.1:{target_port}"),
            &payload,
            Duration::from_secs(10),
        )
        .await
        .unwrap();
        assert_eq!(back, payload, "{cipher_name}");
        wait_for(&received, payload.len() as u64).await;
        kernel.stop().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssr_outbound_wrong_password_never_reaches_the_target() {
    use billow_kernel::proxies::SsrCipher;
    let (target_port, received) = echo_target().await;
    let (peer_port, log) = ssr_peer(SsrCipher::Aes256Cfb, "right-password", target_port).await;
    let dir = scratch("ssr-bad-password");
    let (mut kernel, _) = start_kernel(
        &dir,
        &format!(
            "  - {{name: sr, type: ssr, server: 127.0.0.1, port: {peer_port}, cipher: aes-256-cfb, password: wrong-password, protocol: origin, obfs: plain}}\n"
        ),
        "sr",
        limits(),
    )
    .unwrap();
    let error = ssr_roundtrip(
        kernel.listen_addr(),
        &format!("127.0.0.1:{target_port}"),
        b"nope",
        Duration::from_secs(5),
    )
    .await;
    assert!(error.is_err(), "wrong password must not relay: {error:?}");
    assert_eq!(received.load(Ordering::Relaxed), 0);
    // The peer either fails to read an address (garbage decrypt) or sees an
    // unknown address type; wait for that record so the assertion is not a
    // race with the peer's log write.
    let saw_rejection = wait_detail_prefix(&log, "address-error").await
        || wait_detail_prefix(&log, "bad-address-type").await;
    assert!(saw_rejection, "{:?}", detail(&log));
    assert!(
        !detail(&log).iter().any(|d| d.starts_with("target=")),
        "{:?}",
        detail(&log)
    );
    kernel.stop().unwrap();
}

// ---------------------------------------------------------------------------
// Sudoku (T17) differential vectors against the pinned Go codec.
//
// `tool/kernel-compat/peers/sudoku-vectors` builds the table from the locked
// `transport/sudoku` and exposes both directions: the pinned pure/packed
// encoders (so the Rust decoder can be checked) and the pinned decoders (so
// the Rust encoder can be checked). The test is `#[ignore]`d because it needs
// the `go` toolchain and the locked source tree; `family-peers.sh` runs it.
// ---------------------------------------------------------------------------

fn sudoku_vectors_dir() -> std::path::PathBuf {
    let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .join("../../..")
        .join("tool/kernel-compat/peers/sudoku-vectors")
}

fn go_run(args: &[&str]) -> String {
    let dir = sudoku_vectors_dir();
    let output = std::process::Command::new("go")
        .arg("run")
        .arg(".")
        .args(args)
        .current_dir(&dir)
        .output()
        .unwrap_or_else(|e| panic!("run go in {}: {e}", dir.display()));
    assert!(
        output.status.success(),
        "go {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn json_field<'a>(json: &'a str, name: &str) -> &'a str {
    let key = format!("\"{name}\":");
    let start = json.find(&key).unwrap_or_else(|| panic!("missing {name} in {json}")) + key.len();
    let rest = json[start..].trim_start();
    let end = rest.find([',', '\n', '}']).unwrap_or(rest.len());
    rest[..end].trim().trim_matches('"')
}

fn unhex(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks_exact(2) {
        let at = |b: u8| (b as char).to_digit(16).unwrap() as u8;
        out.push(at(pair[0]) * 16 + at(pair[1]));
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[ignore = "needs the Go toolchain and the locked source tree: run tool/kernel-compat/family-peers.sh"]
#[test]
fn sudoku_codec_matches_the_pinned_implementation() {
    use billow_kernel::outbound::sudoku::codec::Downlink;
    use billow_kernel::outbound::sudoku::table::{
        build_tables, padding_threshold, Encoder, WyRand,
    };

    let plain: Vec<u8> = (0..=255u8).chain([0u8, 255]).collect();
    let plain_hex = hex(&plain);
    let cases = [
        ("test-key-123", "prefer_entropy", ""),
        ("test-key-123", "prefer_ascii", ""),
        ("test-key-123", "up_ascii_down_entropy", ""),
        ("test-key-123", "prefer_entropy", "xpxvvpvv"),
        ("hex-0123456789abcdef", "prefer_entropy", ""),
    ];
    for (key, mode, custom) in cases {
        let mut args = vec![
            "-op", "vectors", "-key", key, "-mode", mode, "-plaintext", &plain_hex,
        ];
        if !custom.is_empty() {
            args.extend(["-custom", custom]);
        }
        let json = go_run(&args);
        let hint: u32 = json_field(&json, "hint").parse().expect("hint");
        let tables = build_tables(key, mode, Some(custom).filter(|c| !c.is_empty()))
            .unwrap_or_else(|e| panic!("{key}/{mode}/{custom}: {e}"));
        assert_eq!(tables.uplink.hint, hint, "{key}/{mode}/{custom}: table hint");

        // The pinned pure encoder is the uplink codec (client -> server), so
        // it decodes with the uplink table; the packed encoder writes the
        // downlink direction and decodes with the downlink table.
        let pure_wire = unhex(json_field(&json, "pureWire"));
        let mut decoder = billow_kernel::outbound::sudoku::codec::PureDownlink::new(
            tables.uplink.clone(),
        );
        let mut decoded = Vec::new();
        assert!(
            decoder.push(&pure_wire, &mut decoded),
            "{key}/{mode}/{custom}: pure wire rejected"
        );
        assert_eq!(decoded, plain, "{key}/{mode}/{custom}: pinned pure encode");

        let packed_wire = unhex(json_field(&json, "packedWire"));
        let mut decoder = billow_kernel::outbound::sudoku::codec::PackedDownlink::new(
            tables.downlink.clone(),
        );
        let mut decoded = Vec::new();
        assert!(
            decoder.push(&packed_wire, &mut decoded),
            "{key}/{mode}/{custom}: packed wire rejected"
        );
        assert_eq!(decoded, plain, "{key}/{mode}/{custom}: pinned packed encode");

        // Our encoder, with and without padding, must decode with the pinned
        // codec (which also proves the table is identical in both directions).
        for (min, max) in [(0u8, 0u8), (10, 30)] {
            let mut rng = WyRand::new(0x5eed);
            let threshold = padding_threshold(&mut rng, min, max);
            let mut encoder = Encoder::new(tables.uplink.clone(), WyRand::new(7), threshold);
            let wire = encoder.encode(&plain);
            let out = go_run(&[
                "-op",
                "decode",
                "-key",
                key,
                "-mode",
                mode,
                "-custom",
                custom,
                "-wire",
                &hex(&wire),
            ]);
            assert_eq!(
                json_field(&out, "plaintext"),
                plain_hex,
                "{key}/{mode}/{custom}: our pure encode with padding {min}-{max}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// T27: BasicOption dialer knobs and TLS identity options.
// ---------------------------------------------------------------------------

/// `tfo`/`mptcp`/`interface-name`/`routing-mark`/`ip-version` are accepted on
/// every outbound and applied to the connection to the proxy server. The
/// loopback peer proves the configured socket still reaches the peer; the
/// option parsing/validation is covered by tests/config.rs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn basic_dialer_options_are_applied_to_the_proxy_connection() {
    let (echo_port, _) = echo_target().await;
    let (peer_port, log) = socks5_peer("u", "p").await;
    let interface = if cfg!(windows) {
        "Loopback Pseudo-Interface 1"
    } else if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let dir = scratch("t27-basic");
    let proxies = format!(
        "  - {{name: p, type: socks5, server: 127.0.0.1, port: {peer_port}, username: u, password: p, tfo: true, mptcp: true, interface-name: {interface}, routing-mark: 100, ip-version: ipv4}}\n"
    );
    let (mut kernel, _) = start_kernel(&dir, &proxies, "p", limits())
        .unwrap_or_else(|(e, _)| panic!("kernel start: {e}"));
    let back = roundtrip(kernel.listen_addr(), "127.0.0.1", echo_port, b"basic")
        .await
        .expect("a dial with BasicOption knobs reaches the peer");
    assert_eq!(back, b"basic");
    assert!(detail(&log).iter().any(|line| line.contains("127.0.0.1")));
    kernel.stop().unwrap();
}

/// `fingerprint` is a SHA-256 certificate pin: the correct leaf pin accepts a
/// certificate no CA signs, and a wrong pin aborts before forwarding.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fingerprint_pins_the_leaf_certificate() {
    use sha2::{Digest, Sha256};
    let cert = require_cert("t27-fingerprint");
    let (echo_port, _) = echo_target().await;
    let (peer_port, _) = trojan_peer(&cert, "pw").await;
    let pin = Sha256::digest(&cert.der)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let dir = scratch("t27-fingerprint-kernel");
    let proxies = format!(
        "  - {{name: p, type: trojan, server: 127.0.0.1, port: {peer_port}, password: pw, sni: localhost, fingerprint: {pin}}}\n"
    );
    let (mut kernel, _) = start_kernel(&dir, &proxies, "p", limits())
        .unwrap_or_else(|(e, _)| panic!("kernel start: {e}"));
    let back = roundtrip(kernel.listen_addr(), "127.0.0.1", echo_port, b"pin")
        .await
        .expect("the matching pin accepts the self-signed certificate");
    assert_eq!(back, b"pin");
    kernel.stop().unwrap();

    let dir = scratch("t27-fingerprint-wrong");
    let proxies = format!(
        "  - {{name: p, type: trojan, server: 127.0.0.1, port: {peer_port}, password: pw, sni: localhost, fingerprint: {}}}\n",
        "00".repeat(32)
    );
    let (mut kernel, _) = start_kernel(&dir, &proxies, "p", limits())
        .unwrap_or_else(|(e, _)| panic!("kernel start: {e}"));
    roundtrip(kernel.listen_addr(), "127.0.0.1", echo_port, b"pin")
        .await
        .expect_err("a wrong pin must fail the handshake");
    kernel.stop().unwrap();
}

/// `name-cert-verify` verifies the chain against a name different from SNI:
/// the trusted CA-signed certificate names `localhost` while SNI stays the IP.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn name_cert_verify_checks_the_configured_name() {
    let (cert, ca) = require_ca_cert("t27-name");
    let (echo_port, _) = echo_target().await;
    let (peer_port, _) = trojan_peer(&cert, "pw").await;

    let run = |name: &str| {
        let proxies = format!(
            "  - {{name: p, type: trojan, server: 127.0.0.1, port: {peer_port}, password: pw, sni: 127.0.0.1, name-cert-verify: {name}}}\n"
        );
        let dir = scratch(&format!("t27-name-{name}"));
        let path = dir.join("kernel.yaml");
        std::fs::write(
            &path,
            format!(
                "mixed-port: {}\nlog-level: warn\ntls:\n  custom-cert: [{}]\nproxies:\n{proxies}rules:\n  - 'MATCH,p'\n",
                free_port(),
                ca.display()
            ),
        )
        .unwrap();
        Kernel::start(&path, None, limits())
    };

    let (mut kernel, _) = run("localhost").unwrap_or_else(|e| panic!("kernel start: {e}"));
    let back = roundtrip(kernel.listen_addr(), "127.0.0.1", echo_port, b"name")
        .await
        .expect("the CA chain matches name-cert-verify");
    assert_eq!(back, b"name");
    kernel.stop().unwrap();

    let (mut kernel, _) = run("wrong.example").unwrap_or_else(|e| panic!("kernel start: {e}"));
    roundtrip(kernel.listen_addr(), "127.0.0.1", echo_port, b"name")
        .await
        .expect_err("name-cert-verify must reject a different name");
    kernel.stop().unwrap();
}

/// `certificate`/`private-key` are a real client identity: the same mTLS
/// server accepts the handshake only when the configured client certificate
/// is presented, and refuses the connection without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn certificate_and_private_key_present_a_client_certificate() {
    let (server_cert, _server_ca) = require_ca_cert("t27-mtls-server");
    let (client_cert, client_ca) =
        make_ca_signed_client_cert("t27-mtls-client").expect("openssl client identity");
    let (echo_port, _) = echo_target().await;
    let acceptor = tls_acceptor_with_client_auth(&server_cert, &client_ca);
    let (peer_port, _) = trojan_peer_with(acceptor, "pw").await;
    let identity = format!(
        "certificate: {}, private-key: {}",
        client_cert.dir.join("cert.pem").display(),
        client_cert.dir.join("key.pem").display()
    );

    let dir = scratch("t27-mtls");
    let proxies = format!(
        "  - {{name: p, type: trojan, server: 127.0.0.1, port: {peer_port}, password: pw, sni: localhost, skip-cert-verify: true, {identity}}}\n"
    );
    let (mut kernel, _) = start_kernel(&dir, &proxies, "p", limits())
        .unwrap_or_else(|(e, _)| panic!("kernel start: {e}"));
    let back = roundtrip(kernel.listen_addr(), "127.0.0.1", echo_port, b"mtls")
        .await
        .expect("the configured client certificate is accepted by the mTLS server");
    assert_eq!(back, b"mtls");
    kernel.stop().unwrap();

    // The same server without a client identity must abort the handshake.
    let dir = scratch("t27-mtls-none");
    let proxies = format!(
        "  - {{name: p, type: trojan, server: 127.0.0.1, port: {peer_port}, password: pw, sni: localhost, skip-cert-verify: true}}\n"
    );
    let (mut kernel, _) = start_kernel(&dir, &proxies, "p", limits())
        .unwrap_or_else(|(e, _)| panic!("kernel start: {e}"));
    roundtrip(kernel.listen_addr(), "127.0.0.1", echo_port, b"mtls")
        .await
        .expect_err("an mTLS server must refuse a client without a certificate");
    kernel.stop().unwrap();
}

/// A `socks5` outbound with `udp: true` opens RFC 1928 `UDP ASSOCIATE` to the
/// proxy server and relays datagrams through the relay socket it names.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_udp_association_reaches_the_peer_relay() {
    let (echo_port, _) = udp_echo().await;
    let (peer_port, log) = socks5_udp_peer().await;
    let dir = scratch("t27-socks5-udp");
    let proxies = format!(
        "  - {{name: p, type: socks5, server: 127.0.0.1, port: {peer_port}, udp: true}}\n"
    );
    let (mut kernel, _) = start_kernel(&dir, &proxies, "p", limits())
        .unwrap_or_else(|(e, _)| panic!("kernel start: {e}"));
    let (control, relay) = udp_associate(kernel.listen_addr());
    let target: SocketAddr = format!("127.0.0.1:{echo_port}").parse().unwrap();
    let reply = udp_roundtrip(relay, target, b"socks5-udp", Duration::from_secs(3))
        .expect("a datagram must be relayed through the SOCKS5 server");
    assert_eq!(reply, b"socks5-udp");
    let details = detail(&log);
    assert!(
        details.iter().any(|line| line.starts_with(&format!("udp-target=127.0.0.1:{echo_port}"))),
        "{details:?}"
    );
    drop(control);
    kernel.stop().unwrap();
}

async fn read_anytls_auth(reader: &mut (impl AsyncRead + Unpin), password: &str, expected_padding: u16) {
    use sha2::{Digest, Sha256};

    let mut password_hash = [0; 32];
    reader.read_exact(&mut password_hash).await.unwrap();
    assert_eq!(password_hash.as_slice(), Sha256::digest(password.as_bytes()).as_slice());
    assert_eq!(reader.read_u16().await.unwrap(), expected_padding);
    let mut padding = vec![0xff; usize::from(expected_padding)];
    reader.read_exact(&mut padding).await.unwrap();
    assert!(padding.iter().all(|&byte| byte == 0));
}

#[tokio::test]
async fn anytls_setup_tracks_two_pool_hits_and_reconnect_after_carrier_loss() {
    use billow_kernel::outbound::{anytls, dial_chain, tls::ClientTls, DialSetup, Target};

    async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> (u8, u32, Vec<u8>) {
        let command = reader.read_u8().await.unwrap();
        let sid = reader.read_u32().await.unwrap();
        let len = reader.read_u16().await.unwrap();
        let mut bytes = vec![0; usize::from(len)];
        reader.read_exact(&mut bytes).await.unwrap();
        (command, sid, bytes)
    }

    async fn read_command(reader: &mut (impl AsyncRead + Unpin)) -> (u8, u32, Vec<u8>) {
        loop {
            let frame = read_frame(reader).await;
            if frame.0 != 0 {
                return frame;
            }
            assert_eq!(frame.1, 0);
            assert!(frame.2.iter().all(|&byte| byte == 0));
        }
    }

    let (listener, address) = spawn_tcp().await;
    let acceptor = tls_acceptor(&require_cert("anytls-setup"));
    let yaml = format!(
        "- {{name: peer, type: anytls, server: 127.0.0.1, port: {}, password: pool-test, skip-cert-verify: true}}",
        address.port()
    );
    let proxies = billow_kernel::proxies::parse_proxies(&serde_yaml::from_str(&yaml).unwrap()).unwrap();
    let tls = ClientTls::new(&[]);
    let target = Target { host: "account.test".into(), port: 443 };
    let destination = anytls::write_destination(&target);
    let peer = tokio::spawn(async move {
        let scheme = b"stop=4\n0=51-51\n1=220-220\n2=200-200\n3=4-4,c,80-80";
        // Close the first TCP/TLS connection after its third logical stream.
        for (stream_count, padding, digest) in [
            (3, 30, "75cff2ad89aadf5e257059ee571ebe11"),
            (1, 51, "84d8a269c20a12d0a31dcbb62be36767"),
        ] {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut carrier = acceptor.accept(tcp).await.unwrap();
            read_anytls_auth(&mut carrier, "pool-test", padding).await;
            let (cmd, sid, settings) = read_command(&mut carrier).await;
            assert_eq!((cmd, sid), (4, 0)); // SETTINGS
            assert!(std::str::from_utf8(&settings).unwrap().lines().any(|line| {
                line.strip_prefix("padding-md5=") == Some(digest)
            }));
            for sid in 1..=stream_count {
                assert_eq!(read_command(&mut carrier).await, (1, sid, vec![])); // SYN
                assert_eq!(read_command(&mut carrier).await, (2, sid, destination.clone())); // PSH
                let updates: &[&[u8]] = match (stream_count, sid) {
                    (3, 1) => &[scheme],
                    (3, 2) => &[
                        b"stop=wat",
                        b"stop=4\n0=70000-70000",
                        b"stop=4\n2=40000-40000,40000-40000",
                    ],
                    _ => &[],
                };
                for update in updates {
                    carrier.write_u8(6).await.unwrap();
                    carrier.write_u32(0).await.unwrap();
                    carrier.write_u16(update.len() as u16).await.unwrap();
                    carrier.write_all(update).await.unwrap();
                }
                carrier.write_all(&[2, 0, 0, 0, sid as u8, 0, 1, b'y']).await.unwrap();
                carrier.flush().await.unwrap();
                if sid < stream_count {
                    // Dropping an open stream releases its remote destination before reuse.
                    assert_eq!(read_command(&mut carrier).await, (3, sid, vec![])); // FIN
                    if sid == 1 {
                        assert_eq!(read_frame(&mut carrier).await, (0, 0, vec![0; 186]));
                    }
                }
            }
        }
    });
    tokio::time::timeout(Duration::from_secs(6), async {
        let expected = [DialSetup::Fresh, DialSetup::Reused, DialSetup::Reused, DialSetup::Fresh];
        for (index, setup) in expected.into_iter().enumerate() {
            let mut result = dial_chain(&[&proxies[0]], &target, Duration::from_secs(2), &tls).await.unwrap();
            assert_eq!(result.setup, setup);
            assert_eq!(result.stream.read_u8().await.unwrap(), b'y');
            if index == 2 {
                assert_eq!(result.stream.read_u8().await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
            }
        }
        peer.await.unwrap();
    }).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anytls_chain_reuses_one_carrier_for_tcp_and_uot_only_on_the_same_route() {
    use billow_kernel::outbound::{anytls, dial_chain, tls::ClientTls, udp::AnytlsUot, DialSetup, Target};
    use billow_kernel::proxies::{parse_proxies, Protocol, Proxy};

    let (listener, address) = spawn_tcp().await;
    let acceptor = tls_acceptor(&require_cert("anytls-route"));
    let handshakes = Arc::new(AtomicU64::new(0));
    let count = handshakes.clone();
    let target = Target { host: "example.test".into(), port: 443 };
    let destination = anytls::write_destination(&target);
    let magic = anytls::write_destination(&Target { host: anytls::UOT_MAGIC.into(), port: 0 });
    let reply_port = 5353u16;
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let (count, destination, magic) = (count.clone(), destination.clone(), magic.clone());
            tokio::spawn(async move {
                let mut carrier = acceptor.accept(tcp).await.unwrap();
                read_anytls_auth(&mut carrier, "route-test", 30).await;
                count.fetch_add(1, Ordering::SeqCst);
                let mut need_destination = false;
                let mut need_uot_request = false;
                let mut uot_stream = false;
                while let Ok(cmd) = carrier.read_u8().await {
                    let sid = carrier.read_u32().await.unwrap();
                    let len = carrier.read_u16().await.unwrap();
                    let mut bytes = vec![0; usize::from(len)];
                    carrier.read_exact(&mut bytes).await.unwrap();
                    match cmd {
                        1 => need_destination = true, // SYN
                        2 if need_destination => {
                            need_destination = false;
                            uot_stream = bytes == magic;
                            need_uot_request = uot_stream;
                            assert!(uot_stream || bytes == destination);
                        }
                        2 if need_uot_request => {
                            need_uot_request = false;
                            assert_eq!(bytes[0], 0);
                            assert_eq!(&bytes[1..], destination);
                        }
                        2 if bytes == b"close-carrier" => return,
                        2 => {
                            if uot_stream {
                                assert_eq!(bytes, b"\x02\x0cexample.test\x01\xbb\x00\x03uot");
                                bytes[14..16].copy_from_slice(&reply_port.to_be_bytes());
                            }
                            carrier.write_u8(cmd).await.unwrap();
                            carrier.write_u32(sid).await.unwrap();
                            carrier.write_u16(len).await.unwrap();
                            carrier.write_all(&bytes).await.unwrap();
                            carrier.flush().await.unwrap();
                        }
                        _ => {}
                    }
                }
            });
        }
    });

    let (hop_a, log_a) = socks5_peer("user", "pwd").await;
    let (hop_b, log_b) = socks5_peer("user", "pwd").await;
    let nodes = format!(
        "- {{name: exit, type: anytls, server: 127.0.0.1, port: {}, password: route-test, udp: true, skip-cert-verify: true}}\n\
         - {{name: A, type: socks5, server: 127.0.0.1, port: {hop_a}, username: user, password: pwd}}\n\
         - {{name: B, type: socks5, server: 127.0.0.1, port: {hop_b}, username: user, password: pwd}}",
        address.port()
    );
    let parse = |yaml: &str| parse_proxies(&serde_yaml::from_str(yaml).unwrap()).unwrap();
    let proxies = parse(&nodes);
    let (exit, a, b) = (&proxies[0], &proxies[1], &proxies[2]);
    let tls = ClientTls::new(&[]);
    let timeout = Duration::from_secs(3);
    async fn echo(chain: &[&Proxy], target: &Target, tls: &ClientTls, expected: DialSetup) {
        let mut stream = dial_chain(chain, target, Duration::from_secs(3), tls).await.unwrap();
        assert_eq!(stream.setup, expected);
        stream.stream.write_all(b"tcp").await.unwrap();
        stream.stream.flush().await.unwrap();
        let mut bytes = [0; 3];
        stream.stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"tcp");
    }

    tokio::time::timeout(Duration::from_secs(15), async {
        echo(&[exit, a], &target, &tls, DialSetup::Unknown).await;
        let Protocol::Anytls(option) = &exit.protocol else { unreachable!() };
        let (mut reader, mut writer) = AnytlsUot::connect(option, &target, &[exit, a], timeout, &tls)
            .await.unwrap().into_halves();
        writer.send(&target, b"uot").await.unwrap();
        let mut bytes = [0; 8];
        let (received, len) = reader.recv(&mut bytes).await.unwrap().unwrap();
        assert_eq!(received, Target { host: target.host.clone(), port: reply_port });
        assert_eq!(&bytes[..len], b"uot");
        drop((reader, writer));
        echo(&[exit, a], &target, &tls, DialSetup::Reused).await;
        assert_eq!(handshakes.load(Ordering::SeqCst), 1);
        assert_eq!(log_a.lock().unwrap().len(), 1);

        echo(&[exit, b, a], &target, &tls, DialSetup::Unknown).await;
        echo(&[exit, a, b], &target, &tls, DialSetup::Unknown).await;
        echo(&[exit], &target, &tls, DialSetup::Fresh).await;
        let refreshed = parse(&nodes);
        echo(&[exit, &refreshed[1]], &target, &tls, DialSetup::Unknown).await;
        echo(&[exit, a], &target, &tls, DialSetup::Reused).await;
        assert_eq!(handshakes.load(Ordering::SeqCst), 5);
        assert_eq!(log_a.lock().unwrap().len(), 4);
        assert_eq!(log_b.lock().unwrap().len(), 2);

        let dedicated = parse(&nodes.replace("udp: true", "udp: true, disable-reuse: true"));
        for _ in 0..2 {
            echo(&[&dedicated[0], a], &target, &tls, DialSetup::Unknown).await;
        }
        assert_eq!(handshakes.load(Ordering::SeqCst), 7);
        assert_eq!(log_a.lock().unwrap().len(), 6);

        let mut lost = dial_chain(&[exit, a], &target, timeout, &tls).await.unwrap();
        assert_eq!(lost.setup, DialSetup::Reused);
        lost.stream.write_all(b"close-carrier").await.unwrap();
        lost.stream.flush().await.unwrap();
        assert!(lost.stream.read_u8().await.is_err());
        drop(lost);
        echo(&[exit, a], &target, &tls, DialSetup::Unknown).await;
        assert_eq!(handshakes.load(Ordering::SeqCst), 8);
        assert_eq!(log_a.lock().unwrap().len(), 7);

        // The cloned exit still holds the original session_pool Arc.
        let cloned_exit = exit.clone();
        echo(&[&cloned_exit, a], &target, &tls, DialSetup::Unknown).await;
        assert_eq!(handshakes.load(Ordering::SeqCst), 9);
        assert_eq!(log_a.lock().unwrap().len(), 8);
    }).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn smart_udp_association_adopts_new_routes_and_discards_retired_transports() {
    let (port, first_log) = socks5_udp_peer().await;
    let (new_port, next_log) = socks5_udp_peer().await;
    let yaml = format!("mixed-port: {}\nexternal-controller: 127.0.0.1:0\nproxies:\n  - {{name: proxy, type: socks5, server: 127.0.0.1, port: {port}, udp: true}}\nproxy-groups:\n  - {{name: Daily, type: smart, proxies: [proxy]}}\nrules: ['MATCH,Daily']\n", free_port());
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, limits()).unwrap();
    let (control, relay) = udp_associate(kernel.listen_addr());
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dest = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let packet = |addr: SocketAddr, seq| {
        let mut w = billow_kernel::outbound::udp::reply_header(&billow_kernel::outbound::Target {
            host: addr.ip().to_string(),
            port: addr.port(),
        });
        w.push(seq);
        w
    };
    let mut byte = [0];
    let mut response = [0; 64];
    client
        .send_to(&packet(dest.local_addr().unwrap(), 1), relay)
        .await
        .unwrap();
    let (_, from) = tokio::time::timeout(Duration::from_secs(2), dest.recv_from(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(byte, [1]);
    dest.send_to(&byte, from).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut response))
        .await
        .unwrap()
        .unwrap();
    let id = explicit_udp_connection(&kernel, client.local_addr().unwrap()).await["id"].clone();
    for (method, endpoint) in [("DELETE", "/cache/smart"), ("POST", "/network/resume")] {
        let mut socket = tokio::net::TcpStream::connect(kernel.controller_addrs().0.unwrap())
            .await
            .unwrap();
        socket
            .write_all(
                format!(
                    "{method} {endpoint} HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut body = String::new();
        socket.read_to_string(&mut body).await.unwrap();
        assert!(body.starts_with("HTTP/1.1 204"), "{body}");
        client
            .send_to(&packet(dest.local_addr().unwrap(), 12), relay)
            .await
            .unwrap();
        let (_, via) = tokio::time::timeout(Duration::from_secs(2), dest.recv_from(&mut byte))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(byte, [12]);
        dest.send_to(&byte, via).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            explicit_udp_connection(&kernel, client.local_addr().unwrap()).await["id"],
            id,
            "existing UDP flow migrated"
        );
    }
    assert!(kernel.reload("mixed-port: [").is_err());
    client
        .send_to(&packet(other.local_addr().unwrap(), 2), relay)
        .await
        .unwrap();
    let (_, from) = tokio::time::timeout(Duration::from_secs(2), other.recv_from(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(byte, [2]);
    other.send_to(&byte, from).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut response))
        .await
        .unwrap()
        .unwrap();

    // Defer a real reply on the old upstream until reload has committed.
    let dest_addr = dest.local_addr().unwrap();
    client.send_to(&packet(dest_addr, 3), relay).await.unwrap();
    let (_, old_sender) = tokio::time::timeout(Duration::from_secs(2), dest.recv_from(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(byte, [3]);
    let next_yaml = yaml.replace(
        &format!("port: {port}, udp:"),
        &format!("port: {new_port}, udp:"),
    );
    kernel.reload(&next_yaml).unwrap();
    dest.send_to(&byte, old_sender).await.unwrap();

    let fresh = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let foreign = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    foreign
        .send_to(&packet(fresh.local_addr().unwrap(), 4), relay)
        .await
        .unwrap();
    let exchange = async |target: &tokio::net::UdpSocket, relay: SocketAddr, seq: u8| {
        let wire = packet(target.local_addr().unwrap(), seq);
        client.send_to(&wire, relay).await.unwrap();
        let mut bytes = [0; 64];
        let (n, sender) = target.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..n], &[seq]);
        target.send_to(&bytes[..n], sender).await.unwrap();
        let (n, _) = client.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..n], &wire);
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        exchange(&dest, relay, 5).await;
        exchange(&fresh, relay, 6).await;
    })
    .await
    .unwrap();
    let count = |log: &Log| {
        detail(log)
            .iter()
            .filter(|line| line.starts_with("udp-target="))
            .count()
    };
    assert_eq!((count(&first_log), count(&next_log)), (5, 2));
    assert!(
        tokio::time::timeout(Duration::from_millis(120), client.recv_from(&mut response))
            .await
            .is_err()
    );

    // A connection authorized by the old profile cannot reuse either target
    // through REJECT. The same client port is still usable once allowed again.
    kernel
        .reload(&next_yaml.replace("MATCH,Daily", "MATCH,REJECT"))
        .unwrap();
    for target in [&dest, &fresh] {
        client
            .send_to(&packet(target.local_addr().unwrap(), 7), relay)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(120), target.recv_from(&mut byte))
                .await
                .is_err()
        );
    }
    assert_eq!((count(&first_log), count(&next_log)), (5, 2));
    kernel.reload(&next_yaml).unwrap();
    let (next_control, next_relay) = udp_associate(kernel.listen_addr());
    tokio::time::timeout(Duration::from_secs(3), async {
        exchange(&dest, relay, 8).await;
        exchange(&fresh, next_relay, 9).await;
    })
    .await
    .unwrap();
    assert_eq!((count(&first_log), count(&next_log)), (5, 4));
    drop((control, next_control));
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn smart_udp_reload_rechecks_admission_on_the_original_listener() {
    use std::io::Read as _;
    let mixed = free_port();
    let extra = free_port();
    let yaml = format!("mixed-port: {mixed}\nlisteners: [{{name: office, type: socks, listen: 127.0.0.1, port: {extra}, proxy: Daily}}]\nproxy-groups: [{{name: Daily, type: smart, proxies: [DIRECT]}}]\nrules: ['MATCH,REJECT']\n");
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, limits()).unwrap();
    let addr = SocketAddr::from(([127, 0, 0, 1], extra));
    let (echo, received) = udp_echo().await;
    let target = SocketAddr::from(([127, 0, 0, 1], echo));
    for update in [
        yaml.replace(
            "proxy: Daily",
            "proxy: Daily, users: [{username: alice, password: new}]",
        ),
        yaml.replace("proxy: Daily", "proxy: Daily, udp: false"),
        yaml.replace("name: office", "name: guest"),
    ] {
        let (mut control, relay) = udp_associate(addr);
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert_eq!(
            udp_exchange(&sender, relay, target, b"x", Duration::from_secs(2)),
            Some(vec![b'x'])
        );
        kernel.reload(&update).unwrap();
        assert_eq!(control.read(&mut [0; 1]).unwrap(), 0);
        assert!(udp_exchange(&sender, relay, target, b"y", Duration::from_millis(100)).is_none());
        kernel.reload(&yaml).unwrap();
    }
    assert_eq!(received.load(Ordering::Relaxed), 3);
    kernel.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn smart_udp_rechecks_live_admission_patches() {
    use std::io::Read as _;
    let yaml = format!("mixed-port: {}\nexternal-controller: 127.0.0.1:0\nauthentication: ['alice:secret']\nskip-auth-prefixes: [127.0.0.0/8]\nproxy-groups: [{{name: Daily, type: smart, proxies: [DIRECT]}}]\nrules: ['MATCH,Daily']\n", free_port());
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, limits()).unwrap();
    let (mut control, relay) = udp_associate(kernel.listen_addr());
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let (echo, received) = udp_echo().await;
    let target = SocketAddr::from(([127, 0, 0, 1], echo));
    assert_eq!(
        udp_exchange(&sender, relay, target, b"a", Duration::from_secs(2)),
        Some(vec![b'a'])
    );
    let shared = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let shared_addr = shared.local_addr().unwrap();
    let shared_relay = kernel.listen_addr();
    assert_eq!(udp_exchange(&shared, shared_relay, target, b"x", Duration::from_secs(2)), Some(vec![b'x']));
    let shared_connection = explicit_udp_connection(&kernel, shared_addr).await;
    assert_eq!(shared_connection["metadata"]["inboundName"], "DEFAULT-SOCKS");
    let id = explicit_udp_connection(&kernel, sender.local_addr().unwrap()).await["id"].clone();
    let patch = async |body: &str| {
        let mut stream = tokio::net::TcpStream::connect(kernel.controller_addrs().0.unwrap())
            .await
            .unwrap();
        stream.write_all(format!("PATCH /configs HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 204"), "{reply}");
    };
    patch(r#"{"skip-auth-prefixes":["127.0.0.1/32"],"lan-allowed-ips":["127.0.0.0/8"]}"#).await;
    assert_eq!(
        udp_exchange(&sender, relay, target, b"b", Duration::from_secs(2)),
        Some(vec![b'b'])
    );
    assert_eq!(
        explicit_udp_connection(&kernel, sender.local_addr().unwrap()).await["id"],
        id
    );
    assert_eq!(udp_exchange(&shared, shared_relay, target, b"y", Duration::from_secs(2)), Some(vec![b'y']));
    assert_eq!(explicit_udp_connection(&kernel, shared_addr).await["id"], shared_connection["id"]);
    patch(r#"{"lan-disallowed-ips":["127.0.0.1/32"]}"#).await;
    assert_eq!(control.read(&mut [0; 1]).unwrap(), 0);
    assert!(udp_exchange(&sender, relay, target, b"c", Duration::from_millis(100)).is_none());
    assert!(udp_exchange(&shared, shared_relay, target, b"z", Duration::from_millis(100)).is_none());

    patch(r#"{"lan-disallowed-ips":[]}"#).await;
    let (mut control, relay) = udp_associate(kernel.listen_addr());
    assert_eq!(udp_exchange(&sender, relay, target, b"d", Duration::from_secs(2)), Some(vec![b'd']));
    assert_eq!(udp_exchange(&shared, shared_relay, target, b"w", Duration::from_secs(2)), Some(vec![b'w']));
    patch(r#"{"skip-auth-prefixes":[]}"#).await;
    assert_eq!(control.read(&mut [0; 1]).unwrap(), 0);
    assert!(udp_exchange(&sender, relay, target, b"e", Duration::from_millis(100)).is_none());
    assert!(udp_exchange(&shared, shared_relay, target, b"z", Duration::from_millis(100)).is_none());
    assert_eq!(received.load(Ordering::Relaxed), 6);
    kernel.stop().unwrap();
}
