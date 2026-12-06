//! Real-peer interoperability against the pinned Mihomo v1.19.34 binary.
//!
//! The kernel (Rust) is the client: its mixed inbound gets a tagged request,
//! a rule selects one configured proxy, and that proxy *is* a Mihomo listener
//! (`listeners:` socks / http / shadowsocks / trojan / vless / anytls / vmess /
//! snell / trusttunnel / tuic / hysteria2 / mieru) which
//! forwards to a controlled sink. Each test reads what the sink actually
//! received and the negative cases (wrong credentials, untrusted certificate,
//! protocol mismatch) must not reach it.
//!
//! Requirements: the pinned Mihomo executable (`KC_MIHOMO_BIN`) and the openssl
//! CLI (or `KC_CERT_DIR` with `cert.pem`/`key.pem`). The cases are `#[ignore]`d
//! by default so the default suite neither fails nor implies interop it did not
//! run; the controlled command is
//!
//! ```sh
//! KC_MIHOMO_BIN=tool/kernel-compat/.cache/baseline/mihomo-a55a9073f9b7 \
//!   cargo test --manifest-path native-kernel/Cargo.toml --locked \
//!   --test mihomo_peers -- --ignored --test-threads=1
//! ```
//!
//! Without the binary an explicitly requested run prints a SKIP line and
//! returns; a skip is never a pass.

use std::io::{BufRead, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use billow_kernel::{Kernel, Limits};

#[allow(dead_code)]
mod common;
#[path = "mihomo_peers/http_transports.rs"]
mod http_transports;
#[path = "mihomo_peers/xhttp.rs"]
mod xhttp;

/// Set `KC_KERNEL_LOG=1` to see the kernel's own warnings (an outbound dial
/// failure is logged there, which is what a failing case needs).
fn install_kernel_log() {
    let level = match std::env::var("KC_KERNEL_LOG").ok().as_deref() {
        None => return,
        Some("debug") => tracing::Level::DEBUG,
        Some(_) => tracing::Level::WARN,
    };
    struct Printer {
        level: tracing::Level,
    }
    struct Fields(String);
    impl tracing::field::Visit for Fields {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.0, " {}={:?}", field.name(), value);
        }
    }
    impl tracing::Subscriber for Printer {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() <= self.level
        }
        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            if !self.enabled(event.metadata()) {
                return;
            }
            let mut fields = Fields(String::new());
            event.record(&mut fields);
            eprintln!("[kernel {} {}]{}", event.metadata().level(), event.metadata().target(), fields.0);
        }
    }
    let _ = tracing::subscriber::set_global_default(Printer { level });
}

// Credentials shared with the differential fixtures (fixed, local only).
const SS_PASSWORD: &str = "vlmpIPSyHH6f4S8WVPdRIHIlzmB+GIRfoH3aNJ/t9Gg=";
const TROJAN_PASSWORD: &str = "9d0cb9d0-964f-4ef6-897d-6c6b3ccf9e68";
const ANYTLS_PASSWORD: &str = "9d0cb9d0-964f-4ef6-897d-6c6b3ccf9e68";
const UUID: &str = "9d0cb9d0-964f-4ef6-897d-6c6b3ccf9e68";
const WS_REALITY_OPTIONS: &str = "{public-key: BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc, short-id: '1234'}";
const SOCKS_USER: &str = "alice";
const SOCKS_PASSWORD: &str = "vlmpIPSyHH6f4S8WVPdRIHIlzmB+GIRfoH3aNJ/t9Gg=";

fn mihomo_bin() -> Option<PathBuf> {
    std::env::var_os("KC_MIHOMO_BIN").map(PathBuf::from)
}

fn free_port() -> u16 {
    common::free_port()
}

/// `cert.pem`/`key.pem` for the TLS listeners, from `KC_CERT_DIR` or openssl.
/// Serialised because the suite starts its Mihomo instances in parallel and
/// concurrent `openssl` runs into one directory produce a truncated pair.
fn cert_dir() -> Option<PathBuf> {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(dir) = std::env::var_os("KC_CERT_DIR") {
        let dir = PathBuf::from(dir);
        if dir.join("cert.pem").is_file() && dir.join("key.pem").is_file() {
            return Some(dir);
        }
    }
    let dir = std::env::temp_dir().join(format!("billow-peers-cert-{}", std::process::id()));
    if dir.join("cert.pem").is_file() && dir.join("key.pem").is_file() {
        return Some(dir);
    }
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).ok()?;
    let status = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes"])
        .arg("-keyout")
        .arg(dir.join("key.pem"))
        .arg("-out")
        .arg(dir.join("cert.pem"))
        .args(["-days", "1", "-subj", "/CN=billow-peers"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;
    (status.success() && dir.join("cert.pem").is_file() && dir.join("key.pem").is_file())
        .then_some(dir)
}

struct Mihomo {
    child: Child,
    dir: PathBuf,
    config: String,
}

impl Mihomo {
    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("mihomo.log")).unwrap_or_default()
    }
}

impl Drop for Mihomo {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Start Mihomo with `listeners` (YAML lines; `CERT`/`KEY` become the PEM
/// names copied next to the config) forwarding to a sink through a local HTTP
/// proxy, and wait until every listener accepts a connection.
fn start_mihomo(
    bin: PathBuf,
    certs: PathBuf,
    sink_port: u16,
    listeners: &str,
    rule: &str,
    socks_port: Option<u16>,
) -> Option<Mihomo> {
    let listeners = listeners
        .replace("CERT", "cert.pem")
        .replace("KEY", "key.pem");
    let socks_line = socks_port
        .map(|port| format!("socks-port: {port}\n"))
        .unwrap_or_default();
    let config = format!(
        "mixed-port: {}\n{socks_line}log-level: debug\nproxies:\n  - {{name: sink-http, type: http, server: 127.0.0.1, port: {sink_port}}}\n  - {{name: sink-direct, type: direct}}\nrules:\n  - {rule}\nlisteners:\n{listeners}",
        free_port()
    );
    let expected = listener_ports(listeners.as_str());
    spawn_mihomo(bin, certs, config, &expected)
}

fn spawn_mihomo(bin: PathBuf, certs: PathBuf, config: String, expected: &[u16]) -> Option<Mihomo> {
    let dir = std::env::temp_dir().join(format!(
        "billow-peers-{}-{}",
        std::process::id(),
        free_port()
    ));
    std::fs::create_dir_all(&dir).ok()?;
    std::fs::copy(certs.join("cert.pem"), dir.join("cert.pem")).ok()?;
    std::fs::copy(certs.join("key.pem"), dir.join("key.pem")).ok()?;
    std::fs::write(dir.join("config.yaml"), &config).ok()?;
    // The peer's own output is kept next to its config; a failing case prints
    // it, so a mismatch is diagnosed from the peer's view instead of guessing.
    let stdout = std::fs::File::create(dir.join("mihomo.log")).ok()?;
    let stderr = stdout.try_clone().ok()?;
    let child = Command::new(bin)
        .arg("-d")
        .arg(&dir)
        .arg("-f")
        .arg(dir.join("config.yaml"))
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .spawn()
        .ok()?;
    let mut mihomo = Mihomo {
        child,
        dir,
        config,
    };
    for _ in 0..200 {
        if expected
            .iter()
            .all(|port| TcpStream::connect(("127.0.0.1", *port)).is_ok())
        {
            return Some(mihomo);
        }
        if mihomo.child.try_wait().ok().flatten().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    eprintln!("Mihomo failed to open listeners {expected:?}:\n{}", mihomo.log());
    None
}

/// Ports of `listeners:` lines, each line carries exactly one `port: N`.
fn listener_ports(listeners: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    let mut rest = listeners;
    while let Some(at) = rest.find("port: ") {
        let tail = &rest[at + 6..];
        let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(port) = digits.parse() {
            ports.push(port);
        }
        rest = &tail[digits.len()..];
    }
    ports
}

/// What a controlled sink saw on one connection (the sink answers proxies'
/// CONNECT with 200 and keeps reading).
struct Sink {
    port: u16,
    log: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    accepted: Arc<std::sync::atomic::AtomicUsize>,
}

impl Sink {
    fn start() -> Sink {
        let listener = common::bind_loopback();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (log_task, stop_task) = (log.clone(), stop.clone());
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted_task = accepted.clone();
        let port_for_log = port;
        std::thread::spawn(move || {
            while !stop_task.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if std::env::var_os("KC_SINK_LOG").is_some() {
                            eprintln!(
                                "SINK port {} accept from {:?}",
                                port_for_log,
                                stream.peer_addr()
                            );
                        }
                        accepted_task.fetch_add(1, Ordering::Relaxed);
                        let log = log_task.clone();
                        std::thread::spawn(move || {
                            let slot = {
                                let mut log = log.lock().unwrap();
                                log.push(Vec::new());
                                log.len() - 1
                            };
                            let mut stream = stream;
                            stream
                                .set_read_timeout(Some(Duration::from_millis(200)))
                                .ok();
                            let mut collected = Vec::new();
                            let deadline = Instant::now() + Duration::from_secs(4);
                            while Instant::now() < deadline {
                                let mut buffer = vec![0u8; 4096];
                                match stream.read(&mut buffer) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        collected.extend_from_slice(&buffer[..n]);
                                        log.lock().unwrap()[slot] = collected.clone();
                                        if collected.windows(4).any(|w| w == b"\r\n\r\n") {
                                            let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nsink-ack");
                                        }
                                    }
                                    Err(_) => {}
                                }
                            }
                        });
                    }
                    Err(e) => {
                        if std::env::var_os("KC_SINK_LOG").is_some() && e.kind() != std::io::ErrorKind::WouldBlock {
                            eprintln!("SINK accept error: {e}");
                        }
                        std::thread::sleep(Duration::from_millis(5))
                    }
                }
            }
        });
        if std::env::var_os("KC_SINK_LOG").is_some() {
            eprintln!("SINK port {port} listening");
        }
        Sink {
            port,
            log,
            stop,
            accepted,
        }
    }

    /// Concatenation of everything every connection sent.
    fn received(&self) -> String {
        let log = self.log.lock().unwrap();
        log.iter()
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn wait_marker(&self, marker: &str, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.received().contains(marker) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }
}

impl Drop for Sink {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

struct Running {
    kernel: Option<Kernel>,
    proxy: SocketAddr,
}

impl Running {
    fn kernel(&self) -> &Kernel {
        self.kernel.as_ref().unwrap()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(mut kernel) = self.kernel.take() {
            let _ = kernel.stop();
        }
    }
}

/// Kernel with one rule: `MATCH,<proxy name>` (the proxy is the first entry).
fn start_kernel(proxies: &str) -> (Running, String) {
    start_kernel_with_limits(proxies, Limits::default())
}

fn start_kernel_with_limits(proxies: &str, limits: Limits) -> (Running, String) {
    let yaml = format!("log-level: warn\nproxies:\n{proxies}rules:\n  - 'MATCH,p0'\n");
    let mut loaded = billow_kernel::load_profile_config(&yaml, "peer fixture").unwrap();
    // Bind the mixed TCP/UDP port in the kernel instead of handing over a
    // number that other fixtures can claim after the reservation is released.
    loaded.config.override_mixed_port(0);
    let (kernel, _) = Kernel::start_with_yaml(&loaded, None, limits).expect("kernel starts");
    let proxy = kernel.listen_addr();
    (
        Running {
            kernel: Some(kernel),
            proxy,
        },
        format!("mixed-port: {}\n{yaml}", proxy.port()),
    )
}

fn start_kernel_with_subscription(dir: &std::path::Path, body: &str) -> Running {
    let port = free_port();
    let path = format!("subscription-{port}.txt");
    let file = dir.join(&path);
    std::fs::write(&file, body).expect("write subscription fixture");
    let yaml = format!(
        "mixed-port: {port}\nproxy-providers:\n  links: {{type: file, path: {path}}}\nproxy-groups:\n  - {{name: selected, type: select, use: [links]}}\nrules: ['MATCH,selected']\n"
    );
    let loaded = billow_kernel::load_config(&yaml, "subscription.yaml").unwrap();
    let result = Kernel::start_with_dir(&loaded, None, dir.to_owned(), Limits::default());
    std::fs::remove_file(file).expect("remove subscription fixture");
    let (kernel, _) = result.expect("kernel starts with imported node");
    Running { proxy: kernel.listen_addr(), kernel: Some(kernel) }
}

/// HTTP CONNECT through the kernel; returns (status line, bytes read back).
fn connect(proxy: SocketAddr, target: &str, payload: &[u8]) -> (String, Vec<u8>) {
    let (status, back, stream) = connect_keep(proxy, target, payload);
    if let Some(stream) = stream {
        close_gracefully(stream);
    }
    (status, back)
}

/// Like `connect`, but keeps the client socket alive for the whole closure
/// (`hold`) so the tunnel is not half-closed before the sink has replied.
fn connect_while<F: FnOnce()>(proxy: SocketAddr, target: &str, payload: &[u8], hold: F) -> String {
    let (status, _, stream) = connect_keep(proxy, target, payload);
    hold();
    if let Some(stream) = stream {
        close_gracefully(stream);
    }
    status
}

/// Close the client side without leaving unread bytes behind: an abrupt close
/// of a socket with queued receive data sends an RST, which can discard bytes
/// the kernel has not read yet (the tagged payload) and make a positive case
/// look like a failure. Half-close, drain, then drop.
fn close_gracefully(mut stream: TcpStream) {
    let _ = stream.shutdown(std::net::Shutdown::Write);
    stream
        .set_read_timeout(Some(Duration::from_millis(500)))
        .ok();
    let mut scratch = [0u8; 1024];
    loop {
        match stream.read(&mut scratch) {
            Ok(0) | Err(_) => break,
            Ok(_) => continue,
        }
    }
    drop(stream);
}

fn connect_keep(
    proxy: SocketAddr,
    target: &str,
    payload: &[u8],
) -> (String, Vec<u8>, Option<TcpStream>) {
    let mut stream = match TcpStream::connect_timeout(&proxy, Duration::from_secs(5)) {
        Ok(stream) => stream,
        Err(e) => return (format!("connect error: {e}"), Vec::new(), None),
    };
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let _ =
        stream.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes());
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(0) | Err(_) => break,
            Ok(_) => head.push(byte[0]),
        }
    }
    let status = String::from_utf8_lossy(&head)
        .lines()
        .next()
        .unwrap_or_default()
        .to_string();
    if !status.starts_with("HTTP/1.1 200") {
        // A refusal is worth seeing next to a missing marker: the marker can
        // only arrive when the kernel established the tunnel.
        eprintln!("CONNECT {target} -> {status:?}");
    }
    let mut back = Vec::new();
    if status.starts_with("HTTP/1.1 200") {
        let _ = stream.write_all(payload);
        let mut buffer = [0u8; 64];
        stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
        if let Ok(n) = stream.read(&mut buffer) {
            back.extend_from_slice(&buffer[..n]);
        }
    }
    (status, back, Some(stream))
}

fn skip(test: &str, reason: &str) {
    eprintln!(
        "SKIP {test} (not verified): {reason}; a skipped peer case is not a pass"
    );
}

/// Run `body` with a Mihomo instance and the kernel; skips when the peer
/// cannot be provided.
fn with_peer<F>(test: &str, listeners: &str, body: F)
where
    F: FnOnce(&Sink, &Mihomo, &[u16]),
{
    with_peer_rule(test, listeners, "MATCH,sink-http", body);
}

fn with_peer_rule<F>(test: &str, listeners: &str, rule: &str, body: F)
where
    F: FnOnce(&Sink, &Mihomo, &[u16]),
{
    // Each case starts its own kernel and its own Mihomo process. Run one at
    // a time: with several in flight the host starves a just-accepted session
    // for seconds, which shows up as "the sink never saw the marker" and is a
    // scheduling artefact of the test host, not a protocol result.
    static SERIAL: Mutex<()> = Mutex::new(());
    let _serial = SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    install_kernel_log();
    // Without the pinned peer these cases cannot run. They are reported as
    // skipped (never as passed) and the default suite stays green; the T4
    // evidence in tool/kernel-compat/ records the runs that did have it.
    let Some(bin) = mihomo_bin() else {
        skip(test, "set KC_MIHOMO_BIN to the pinned Mihomo binary");
        return;
    };
    let Some(certs) = cert_dir() else {
        skip(
            test,
            "provide the openssl CLI or KC_CERT_DIR with cert.pem/key.pem",
        );
        return;
    };
    let sink = Sink::start();
    let Some(mihomo) = start_mihomo(
        bin,
        certs,
        sink.port,
        listeners,
        rule,
        None,
    ) else {
        panic!("{test}: Mihomo did not start its listeners");
    };
    let ports = listener_ports(
        &listeners
            .replace("CERT", "cert.pem")
            .replace("KEY", "key.pem"),
    );
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        body(&sink, &mihomo, &ports)
    }));
    if let Err(panic) = outcome {
        eprintln!(
            "--- {test}: sink port {} listeners ---\n{listeners}\nconfig ---\n{}\n--- peer log ---\n{}",
            sink.port,
            mihomo.config,
            mihomo.log()
        );
        std::panic::resume_unwind(panic);
    }
}

/// Like [`with_peer`] but the peer's ruleset forwards datagrams DIRECT to the
/// UDP target, because the HTTP sink is a TCP proxy.
fn with_udp_peer<F>(test: &str, listeners: &str, body: F)
where
    F: FnOnce(&Mihomo, &[u16]),
{
    with_udp_peer_on(test, listeners, "MATCH,sink-direct", None, body)
}

/// [`with_udp_peer`] with an explicit ruleset and an optional global
/// `socks-port` (Mihomo starts a UDP relay on it, which is what a chained UDP
/// case needs as its hop).
fn with_udp_peer_on<F>(test: &str, listeners: &str, rule: &str, socks_port: Option<u16>, body: F)
where
    F: FnOnce(&Mihomo, &[u16]),
{
    install_kernel_log();
    static SERIAL: Mutex<()> = Mutex::new(());
    let _serial = SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some(bin) = mihomo_bin() else {
        skip(test, "set KC_MIHOMO_BIN to the pinned Mihomo binary");
        return;
    };
    let Some(certs) = cert_dir() else {
        skip(test, "provide the openssl CLI or KC_CERT_DIR with cert.pem/key.pem");
        return;
    };
    let Some(mihomo) = start_mihomo(bin, certs, free_port(), listeners, rule, socks_port) else {
        panic!("{test}: Mihomo did not start its listeners");
    };
    let ports = listener_ports(
        &listeners
            .replace("CERT", "cert.pem")
            .replace("KEY", "key.pem"),
    );
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(&mihomo, &ports)));
    if let Err(panic) = outcome {
        eprintln!(
            "--- {test}: peer config ---\n{}\n--- peer log ---\n{}",
            mihomo.config,
            mihomo.log()
        );
        std::panic::resume_unwind(panic);
    }
}

fn expect_marker(test: &str, sink: &Sink, marker: &str) {
    assert!(
        sink.wait_marker(marker, Duration::from_secs(10)),
        "{test}: the sink did not receive '{marker}' (accepted {} connections); it received:\n{}",
        sink.accepted.load(Ordering::Relaxed),
        sink.received()
    );
}


fn expect_not_reached(test: &str, sink: &Sink) {
    std::thread::sleep(Duration::from_millis(500));
    let seen = sink.received();
    assert!(
        !seen.contains("CONNECT"),
        "{test}: the sink must not be reached, got:\n{seen}"
    );
}

fn listener(kind: &str, port: u16, extra: &str) -> String {
    format!("  - {{name: in-{kind}, type: {kind}, listen: 127.0.0.1, port: {port}{extra}}}\n")
}


/// A loopback UDP echo: returns its port and the payloads it received.
struct UdpEcho {
    port: u16,
    seen: Arc<Mutex<Vec<(SocketAddr, Vec<u8>)>>>,
    stop: Arc<AtomicBool>,
}

impl UdpEcho {
    fn start() -> UdpEcho {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (log, stop_task) = (seen.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut buffer = [0u8; 65535];
            while !stop_task.load(Ordering::Relaxed) {
                if let Ok((read, from)) = socket.recv_from(&mut buffer) {
                    log.lock().unwrap().push((from, buffer[..read].to_vec()));
                    let _ = socket.send_to(&buffer[..read], from);
                }
            }
        });
        UdpEcho { port, seen, stop }
    }

    fn received(&self) -> Vec<Vec<u8>> {
        self.seen.lock().unwrap().iter().map(|(_, payload)| payload.clone()).collect()
    }

    fn source_of(&self, payload: &[u8]) -> Option<SocketAddr> {
        self.seen.lock().unwrap().iter().find_map(|(from, seen)| (seen == payload).then_some(*from))
    }
}

impl Drop for UdpEcho {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Open a SOCKS5 UDP association through the kernel and return the control
/// connection (kept alive) plus the relay socket address.
fn udp_associate(proxy: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut stream = TcpStream::connect_timeout(&proxy, Duration::from_secs(5)).expect("control");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut selection = [0u8; 2];
    stream.read_exact(&mut selection).unwrap();
    assert_eq!(selection, [0x05, 0x00]);
    // UDP ASSOCIATE with 0.0.0.0:0; the relay address comes back in the reply.
    stream
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(reply[1], 0x00, "UDP associate refused: {reply:02x?}");
    let ip = std::net::Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    let port = u16::from_be_bytes([reply[8], reply[9]]);
    (stream, SocketAddr::from((ip, port)))
}

/// Send several SOCKS5 UDP datagrams from one association socket. The kernel
/// binds the RFC 1928 association to the first source port, so each packet in
/// one case must come from the same socket; the replies are matched as a set.
fn send_datagrams(relay: SocketAddr, target: SocketAddr, payloads: &[&[u8]]) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    for payload in payloads {
        let mut packet = vec![0u8, 0u8, 0u8, 0x01];
        packet.extend_from_slice(
            &target
                .ip()
                .to_string()
                .parse::<std::net::Ipv4Addr>()
                .unwrap()
                .octets(),
        );
        packet.extend_from_slice(&target.port().to_be_bytes());
        packet.extend_from_slice(payload);
        socket.send_to(&packet, relay).unwrap();
    }
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut buffer = [0u8; 65535];
    let mut seen = Vec::new();
    for _ in payloads {
        let (read, _) = socket.recv_from(&mut buffer).expect("no UDP reply through the kernel");
        let (host, offset) = parse_udp_reply(&buffer[..read]);
        assert_eq!(host, target);
        seen.push(buffer[offset..read].to_vec());
    }
    for payload in payloads {
        assert!(
            seen.iter().any(|packet| packet == payload),
            "the kernel did not return a {} byte datagram",
            payload.len()
        );
    }
}

/// Send datagrams to two different destinations from one SOCKS5 association
/// socket and assert both replies arrive on it with their own source address.
fn send_two_targets(
    relay: SocketAddr,
    first: (SocketAddr, &[u8]),
    second: (SocketAddr, &[u8]),
) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut buffer = [0u8; 65535];
    let mut seen: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
    // Hysteria2's QUIC handshake and session start happen on the first
    // datagram; retry on the same socket (the relay pins the first source
    // port) until both destinations answered.
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline && seen.len() < 2 {
        for (target, payload) in [first, second] {
            let mut packet = vec![0u8, 0u8, 0u8, 0x01];
            packet.extend_from_slice(
                &target
                    .ip()
                    .to_string()
                    .parse::<std::net::Ipv4Addr>()
                    .unwrap()
                    .octets(),
            );
            packet.extend_from_slice(&target.port().to_be_bytes());
            packet.extend_from_slice(payload);
            socket.send_to(&packet, relay).unwrap();
        }
        socket
            .set_read_timeout(Some(Duration::from_millis(250)))
            .unwrap();
        while seen.len() < 2 {
            match socket.recv_from(&mut buffer) {
                Ok((read, _)) => {
                    let (host, offset) = parse_udp_reply(&buffer[..read]);
                    seen.push((host, buffer[offset..read].to_vec()));
                }
                Err(_) => break,
            }
        }
    }
    for (target, payload) in [first, second] {
        assert!(
            seen.iter()
                .any(|(host, packet)| *host == target && packet == payload),
            "the kernel did not return the reply from {target} (payload {:?}); got {seen:?}",
            String::from_utf8_lossy(payload)
        );
    }
}

/// One destination, retried on a pinned association socket until the reply
/// arrives (a QUIC association needs a moment for its handshake).
fn udp_exchange_retry(relay: SocketAddr, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut buffer = [0u8; 65535];
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let mut packet = vec![0u8, 0u8, 0u8, 0x01];
        packet.extend_from_slice(
            &target
                .ip()
                .to_string()
                .parse::<std::net::Ipv4Addr>()
                .unwrap()
                .octets(),
        );
        packet.extend_from_slice(&target.port().to_be_bytes());
        packet.extend_from_slice(payload);
        socket.send_to(&packet, relay).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(250)))
            .unwrap();
        match socket.recv_from(&mut buffer) {
            Ok((read, _)) => {
                let (host, offset) = parse_udp_reply(&buffer[..read]);
                assert_eq!(host, target, "reply came from a different destination");
                return buffer[offset..read].to_vec();
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error) => panic!("UDP association error: {error}"),
        }
    }
    panic!(
        "no UDP reply through the kernel after {:?} (target {target})",
        Duration::from_secs(10)
    );
}

/// Send one SOCKS5 UDP datagram (RSV RSV FRAG ATYP ADDR PORT payload).
fn send_datagram(relay: SocketAddr, target: SocketAddr, payload: &[u8]) {    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut packet = vec![0u8, 0u8, 0u8, 0x01];
    packet.extend_from_slice(&target.ip().to_string().parse::<std::net::Ipv4Addr>().unwrap().octets());
    packet.extend_from_slice(&target.port().to_be_bytes());
    packet.extend_from_slice(payload);
    socket.send_to(&packet, relay).unwrap();
    // Wait for the reply on the same socket, then hand it back.
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut buffer = [0u8; 65535];
    match socket.recv_from(&mut buffer) {
        Ok((read, _)) => {
            assert!(read > 10, "reply too short: {read}");
            let (host, offset) = parse_udp_reply(&buffer[..read]);
            assert_eq!(host, target);
            eprintln!(
                "UDP reply from {host}: {}",
                String::from_utf8_lossy(&buffer[offset..read])
            );
        }
        Err(e) => panic!("no UDP reply through the kernel: {e}"),
    }
}

/// Send a datagram and return the reply payload, or `None` on timeout.
fn try_datagram(relay: SocketAddr, target: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    udp_datagram_with_budget(relay, target, payload, Duration::from_millis(1200))
}

fn udp_datagram_with_budget(
    relay: SocketAddr,
    target: SocketAddr,
    payload: &[u8],
    wait: Duration,
) -> Option<Vec<u8>> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut packet = vec![0u8, 0u8, 0u8, 0x01];
    packet.extend_from_slice(&target.ip().to_string().parse::<std::net::Ipv4Addr>().unwrap().octets());
    packet.extend_from_slice(&target.port().to_be_bytes());
    packet.extend_from_slice(payload);
    socket.send_to(&packet, relay).ok()?;
    socket
        .set_read_timeout(Some(wait))
        .ok()?;
    let mut buffer = [0u8; 65535];
    let (read, _) = socket.recv_from(&mut buffer).ok()?;
    let (_, offset) = parse_udp_reply(&buffer[..read]);
    Some(buffer[offset..read].to_vec())
}

fn parse_udp_reply(reply: &[u8]) -> (SocketAddr, usize) {
    assert_eq!(
        reply[3],
        0x01,
        "only IPv4 replies are asserted here; raw reply: {:02x?}",
        reply
    );
    let ip = std::net::Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    let port = u16::from_be_bytes([reply[8], reply[9]]);
    (SocketAddr::from((ip, port)), 10)
}

/// The sink port is only known after the sink starts, so each listener is
/// built inside `with_peer` through this helper value.
const _: () = ();

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn socks5_outbound_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    let listeners = listener(
        "socks",
        port,
        &format!(", users: [{{username: {SOCKS_USER}, password: \"{SOCKS_PASSWORD}\"}}]"),
    );
    with_peer("socks5", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: socks5, server: 127.0.0.1, port: {port}, username: {SOCKS_USER}, password: \"{SOCKS_PASSWORD}\"}}\n"
        ));
        let marker = "marker-socks5-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("socks5", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
        // The session ends when the client (from `connect`) drops its socket;
        // give the relay a moment to observe that before reading stats.
        let mut completed = 0;
        for _ in 0..100 {
            completed = running.kernel().stats().completed;
            if completed >= 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(completed, 1);
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn socks5_wrong_password_never_reaches_the_sink() {
    let port = free_port();
    let listeners = listener(
        "socks",
        port,
        &format!(", users: [{{username: {SOCKS_USER}, password: \"{SOCKS_PASSWORD}\"}}]"),
    );
    with_peer("socks5-wrong-password", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: socks5, server: 127.0.0.1, port: {port}, username: {SOCKS_USER}, password: wrong}}\n"
        ));
        let (status, _) = connect(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            b"must-not-arrive",
        );
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        expect_not_reached("socks5-wrong-password", sink);
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn http_outbound_with_basic_auth_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    let listeners = listener(
        "http",
        port,
        &format!(", users: [{{username: {SOCKS_USER}, password: \"{SOCKS_PASSWORD}\"}}]"),
    );
    with_peer("http", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: http, server: 127.0.0.1, port: {port}, username: {SOCKS_USER}, password: \"{SOCKS_PASSWORD}\"}}\n"
        ));
        let marker = "marker-http-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || {},
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
        expect_marker("http", sink, marker);
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn http_outbound_wrong_password_never_reaches_the_sink() {
    let port = free_port();
    let listeners = listener(
        "http",
        port,
        &format!(", users: [{{username: {SOCKS_USER}, password: \"{SOCKS_PASSWORD}\"}}]"),
    );
    with_peer("http-wrong-password", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: http, server: 127.0.0.1, port: {port}, username: {SOCKS_USER}, password: wrong}}\n"
        ));
        let (status, _) = connect(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            b"must-not-arrive",
        );
        // Mihomo's HTTP inbound answers 407 to a bad credential, which the
        // client sees as a failed handshake, so the kernel reports 502.
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        expect_not_reached("http-wrong-password", sink);
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn dialer_proxy_chain_with_a_closed_first_hop_never_reaches_the_sink() {
    // The exit hop is a Mihomo listener, but the chain starts at a closed port:
    // the dial must fail instead of falling back to a direct connection.
    let exit_port = free_port();
    let dead_port = free_port();
    let listeners = listener(
        "socks",
        exit_port,
        &format!(", users: [{{username: {SOCKS_USER}, password: \"{SOCKS_PASSWORD}\"}}]"),
    );
    with_peer("dialer-proxy-dead-hop", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: socks5, server: 127.0.0.1, port: {exit_port}, username: {SOCKS_USER}, password: \"{SOCKS_PASSWORD}\", dialer-proxy: p1}}\n  - {{name: p1, type: socks5, server: 127.0.0.1, port: {dead_port}}}\n"
        ));
        let (status, _) = connect(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            b"must-not-arrive",
        );
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        expect_not_reached("dialer-proxy-dead-hop", sink);
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn shadowsocks_outbound_reaches_the_receiving_side_through_mihomo() {
    let cover = free_port();
    let port = free_port();
    let mut listeners = anytls_camouflage_listener(cover);
    listeners.push_str(&listener(
        "shadowsocks",
        port,
        &format!(", cipher: aes-256-gcm, password: \"{SS_PASSWORD}\""),
    ));
    let shadow_ports = [free_port(), free_port(), free_port()];
    for (version, shadow_port) in (1..=3).zip(shadow_ports) {
        let credentials = if version == 3 {
            format!("users: [{{name: shadow, password: '{ANYTLS_SHADOW_TLS_PASSWORD}'}}]")
        } else {
            format!("password: '{ANYTLS_SHADOW_TLS_PASSWORD}'")
        };
        listeners.push_str(&listener("shadowsocks", shadow_port, &format!(
            ", cipher: aes-256-gcm, password: '{SS_PASSWORD}', udp: true, shadow-tls: {{enable: true, version: {version}, {credentials}, handshake: {{dest: '127.0.0.1:{cover}', proxy: DIRECT}}}}"
        )).replace("in-shadowsocks", &format!("in-shadow-{version}")));
    }
    let certs = cert_dir().unwrap();
    let legacy_cover = tls12_cover(&certs);
    let restls_port = free_port();
    let legacy_port = free_port();
    let jls_port = free_port();
    let obfs_http_port = free_port();
    let obfs_tls_port = free_port();
    for (mode, port) in [("http", obfs_http_port), ("tls", obfs_tls_port)] {
        listeners.push_str(&listener("shadowsocks", port, &format!(
            ", cipher: aes-256-gcm, password: '{SS_PASSWORD}', udp: true, simple-obfs: {{enable: true, mode: {mode}}}"
        )).replace("in-shadowsocks", &format!("in-ss-obfs-{mode}")));
    }
    let restls_password = "fixture-ss-restls";
    let script = "97<2,113~11,180?14,200";
    for (port, cover, name) in [
        (restls_port, cover, "in-ss-restls-tls13"),
        (legacy_port, legacy_cover.port, "in-ss-restls-tls12"),
    ] {
        listeners.push_str(&listener("shadowsocks", port, &format!(
            ", cipher: aes-256-gcm, password: '{SS_PASSWORD}', udp: true, res-tls: {{enable: true, password: '{restls_password}', dest: '127.0.0.1:{cover}', proxy: DIRECT, restls-script: '{script}'}}"
        )).replace("in-shadowsocks", name));
    }
    listeners.push_str(&listener("shadowsocks", jls_port, &format!(
        ", cipher: aes-256-gcm, password: '{SS_PASSWORD}', udp: true, jls-config: {{enable: true, users: [{{username: '{ANYTLS_JLS_USER}', password: '{ANYTLS_JLS_PASSWORD}'}}], sni: localhost, dest: '127.0.0.1:{cover}', proxy: DIRECT}}"
    )).replace("in-shadowsocks", "in-ss-jls"));
    let fingerprint = certificate_pin(&certs);
    let rules = "NETWORK,udp,DIRECT\n  - MATCH,sink-http";
    with_peer_rule("shadowsocks", &listeners, rules, |sink, _, _| {
        let target = format!("127.0.0.1:{}", sink.port);
        let client = |port, options: &str| format!(
            "  - {{name: p0, type: ss, server: 127.0.0.1, port: {port}, cipher: aes-256-gcm, password: '{SS_PASSWORD}'{options}}}\n"
        );
        let shadow = |version, password: &str| {
            let version = match version {
                2 => String::new(),
                other => format!(", version: {other}"),
            };
            format!(
                ", plugin: shadow-tls, client-fingerprint: chrome, plugin-opts: {{host: localhost, password: '{password}'{version}, fingerprint: '{fingerprint}', alpn: []}}"
            )
        };
        let restls = |password: &str, version| format!(
            ", plugin: restls, client-fingerprint: chrome, plugin-opts: {{host: localhost, password: '{password}', version-hint: {version}, fingerprint: '{fingerprint}', restls-script: '{script}'}}"
        );
        let jls = |password: &str| format!(
            ", plugin: jls, plugin-opts: {{host: localhost, username: '{ANYTLS_JLS_USER}', password: '{password}'}}"
        );
        let (wrong, _) = start_kernel(&client(shadow_ports[2], &shadow(3, "wrong")));
        let (status, _) = connect(wrong.proxy, &target, b"must-not-arrive");
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        assert_eq!(sink.accepted.load(Ordering::Relaxed), 0);
        for (port, version) in [(restls_port, "tls13"), (legacy_port, "tls12")] {
            let (wrong, _) = start_kernel(&client(port, &restls("wrong", version)));
            let (status, _) = connect(wrong.proxy, &target, b"must-not-arrive");
            assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
            assert_eq!(sink.accepted.load(Ordering::Relaxed), 0);
        }
        let (wrong, _) = start_kernel(&client(jls_port, &jls("wrong")));
        let (status, _) = connect(wrong.proxy, &target, b"must-not-arrive");
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        assert_eq!(sink.accepted.load(Ordering::Relaxed), 0);

        for (version, port) in (0..=3).zip(std::iter::once(port).chain(shadow_ports)) {
            let options = if version == 0 {
                String::new()
            } else {
                shadow(version, ANYTLS_SHADOW_TLS_PASSWORD)
            };
            let running = if version == 3 {
                use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
                let auth = URL_SAFE_NO_PAD.encode(format!("aes-256-gcm:{SS_PASSWORD}"));
                let plugin = format!(
                    "shadow-tls%3Bhost%3Dlocalhost%3Bpassword%3D{ANYTLS_SHADOW_TLS_PASSWORD}%3Bversion%3D3%3Bfingerprint%3D{fingerprint}"
                );
                start_kernel_with_subscription(
                    &certs,
                    &format!("ss://{auth}@127.0.0.1:{port}?plugin={plugin}#shadow\n"),
                )
            } else {
                start_kernel(&client(port, &options)).0
            };
            let marker = format!("marker-ss-{version}-through-mihomo");
            let status = connect_while(running.proxy, &target, marker.as_bytes(), || {
                expect_marker("shadowsocks", sink, &marker)
            });
            assert_eq!(status, "HTTP/1.1 200 Connection Established");
        }
        for (port, name, plugin) in [
            // An explicit empty host suppresses SNI. A certificate pin
            // still authenticates the cover without a certificate name.
            (restls_port, "restls", format!(
                "restls;host=;password={restls_password};version-hint=tls13;fingerprint={fingerprint};restls-script={script};force-tls12=false"
            )),
            (jls_port, "jls", format!(
                "jls;host=localhost;username={ANYTLS_JLS_USER};password={ANYTLS_JLS_PASSWORD}"
            )),
            (obfs_http_port, "obfs-http", "obfs-local;obfs=http;obfs-host=cover.test".into()),
            (obfs_tls_port, "obfs-tls", "simple-obfs;obfs=tls".into()),
        ] {
            use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
            let auth = URL_SAFE_NO_PAD.encode(format!("aes-256-gcm:{SS_PASSWORD}"));
            let plugin: String = form_urlencoded::byte_serialize(plugin.as_bytes()).collect();
            let running = start_kernel_with_subscription(
                &certs, &format!("ss://{auth}@127.0.0.1:{port}/?plugin={plugin}#{name}\n"),
            );
            let marker = format!("marker-ss-{name}-subscription");
            let status = connect_while(running.proxy, &target, marker.as_bytes(), || {
                expect_marker("shadowsocks", sink, &marker)
            });
            assert_eq!(status, "HTTP/1.1 200 Connection Established");
        }

        {
            let options = format!(
                "{}, udp: true, udp-over-tcp: true, udp-over-tcp-version: 2",
                restls(restls_password, "tls12"),
            );
            let (running, _) = start_kernel(&client(legacy_port, &options));
            let marker = "marker-ss-restls-tls12";
            let status = connect_while(running.proxy, &target, marker.as_bytes(), || {
                expect_marker("shadowsocks", sink, marker)
            });
            assert_eq!(status, "HTTP/1.1 200 Connection Established");
            let echo = UdpEcho::start();
            let (_control, relay) = udp_associate(running.proxy);
            let target = ([127, 0, 0, 1], echo.port).into();
            send_datagram(relay, target, b"restls-tls12-resumed");
            assert_eq!(echo.received(), vec![b"restls-tls12-resumed".to_vec()]);
            assert_eq!(legacy_cover.resumed.load(Ordering::Relaxed), 1);
        }

        let udp_modes = [
            (b"native".as_slice(), ""),
            (b"uot-v1".as_slice(), ", udp-over-tcp: true"),
            (b"uot-v2".as_slice(), ", udp-over-tcp: true, udp-over-tcp-version: 2"),
        ];
        for (port, plugin) in [
            (shadow_ports[2], shadow(3, ANYTLS_SHADOW_TLS_PASSWORD)),
            (restls_port, restls(restls_password, "tls13")),
            (jls_port, jls(ANYTLS_JLS_PASSWORD)),
            (obfs_http_port, ", plugin: obfs, plugin-opts: {mode: http, host: cover.test}".into()),
            (obfs_tls_port, ", plugin: obfs, plugin-opts: {mode: tls}".into()),
        ] {
            let echo = UdpEcho::start();
            let target = ([127, 0, 0, 1], echo.port).into();
            for (payload, mode) in udp_modes {
                let settings = format!("{plugin}, udp: true{mode}");
                let (running, _) = start_kernel(&client(port, &settings));
                let (_control, relay) = udp_associate(running.proxy);
                send_datagram(relay, target, payload);
            }
            assert_eq!(echo.received(), udp_modes.map(|(payload, _)| payload));
        }
    });
}

struct Tls12Cover {
    port: u16,
    resumed: Arc<std::sync::atomic::AtomicUsize>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Tls12Cover {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn tls12_cover(certs: &std::path::Path) -> Tls12Cover {
    use tokio::io::{copy, sink};

    let listener = common::bind_loopback();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let cert = std::fs::read(certs.join("cert.pem")).unwrap();
    let key = std::fs::read(certs.join("key.pem")).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS12]).unwrap()
        .with_no_client_auth()
        .with_single_cert(
            rustls_pemfile::certs(&mut cert.as_slice()).collect::<Result<_, _>>().unwrap(),
            rustls_pemfile::private_key(&mut key.as_slice()).unwrap().unwrap(),
        ).unwrap();
    config.ticketer = rustls::crypto::ring::Ticketer::new().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let (stop, mut stopped) = tokio::sync::oneshot::channel();
    let resumed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&resumed);
    let worker = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            loop {
                let (incoming, _) = tokio::select! {
                    _ = &mut stopped => break,
                    result = listener.accept() => result.unwrap(),
                };
                let acceptor = acceptor.clone();
                let count = Arc::clone(&count);
                tokio::spawn(async move {
                    if let Ok(mut conn) = acceptor.accept(incoming).await {
                        if conn.get_ref().1.handshake_kind() == Some(rustls::HandshakeKind::Resumed) {
                            count.fetch_add(1, Ordering::Relaxed);
                        }
                        let _ = copy(&mut conn, &mut sink()).await;
                    }
                });
            }
        });
    });
    Tls12Cover { port, resumed, stop: Some(stop), worker: Some(worker) }
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn shadowsocks_wrong_password_never_reaches_the_sink() {
    let port = free_port();
    let listeners = listener(
        "shadowsocks",
        port,
        &format!(", cipher: aes-256-gcm, password: \"{SS_PASSWORD}\""),
    );
    with_peer(
        "shadowsocks-wrong-password",
        &listeners,
        |sink, _mihomo, _| {
            let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: ss, server: 127.0.0.1, port: {port}, cipher: aes-256-gcm, password: wrong}}\n"
        ));
            let (status, _) = connect(
                running.proxy,
                &format!("127.0.0.1:{}", sink.port),
                b"must-not-arrive",
            );
            // The kernel cannot tell the server dropped the wrong-key stream (it
            // replies only after the first client bytes); the server discards it.
            assert!(
                status == "HTTP/1.1 200 Connection Established" || status.contains("502"),
                "{status}"
            );
            expect_not_reached("shadowsocks-wrong-password", sink);
        },
    );
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn trojan_outbound_over_tls_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    let listeners = listener(
        "trojan",
        port,
        &format!(
            ", certificate: CERT, private-key: KEY, users: [{{password: \"{TROJAN_PASSWORD}\"}}]"
        ),
    );
    with_peer("trojan", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: trojan, server: 127.0.0.1, port: {port}, password: \"{TROJAN_PASSWORD}\", sni: localhost, skip-cert-verify: true}}\n"
        ));
        let marker = "marker-trojan-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("trojan", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn trojan_over_jls_reaches_the_receiving_side_through_mihomo() {
    // T33: `jls-opts` reuses the T31 anytls JLS client; the pinned trojan
    // listener's `jls-config` is the peer that authenticates it.
    let port = free_port();
    let camo = free_port();
    let listeners = format!(
        "{}{}",
        anytls_camouflage_listener(camo),
        listener(
            "trojan",
            port,
            &format!(
                ", users: [{{password: \"{TROJAN_PASSWORD}\"}}], jls-config: {{enable: true, users: [{{username: {ANYTLS_JLS_USER}, password: \"{ANYTLS_JLS_PASSWORD}\"}}], sni: localhost, dest: \"127.0.0.1:{camo}\", proxy: DIRECT}}"
            ),
        )
    );
    with_peer("trojan-jls", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: trojan, server: 127.0.0.1, port: {port}, password: \"{TROJAN_PASSWORD}\", sni: localhost, skip-cert-verify: true, jls-opts: {{username: {ANYTLS_JLS_USER}, password: \"{ANYTLS_JLS_PASSWORD}\"}}}}\n"
        ));
        let marker = "marker-trojan-jls-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("trojan-jls", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn trojan_over_shadow_tls_v2_reaches_the_receiving_side_through_mihomo() {
    // T33: `shadow-tls-opts` without `version` selects the pinned default (2).
    let port = free_port();
    let camo = free_port();
    let listeners = format!(
        "{}{}",
        anytls_camouflage_listener(camo),
        listener(
            "trojan",
            port,
            &format!(
                ", users: [{{password: \"{TROJAN_PASSWORD}\"}}], shadow-tls: {{enable: true, version: 2, password: \"{ANYTLS_SHADOW_TLS_PASSWORD}\", handshake: {{dest: \"127.0.0.1:{camo}\", proxy: DIRECT}}}}"
            ),
        )
    );
    with_peer("trojan-shadow-tls-v2", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: trojan, server: 127.0.0.1, port: {port}, password: \"{TROJAN_PASSWORD}\", sni: localhost, skip-cert-verify: true, shadow-tls-opts: {{password: \"{ANYTLS_SHADOW_TLS_PASSWORD}\"}}}}\n"
        ));
        let marker = "marker-trojan-shadow-tls-v2-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("trojan-shadow-tls-v2", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn trojan_wrong_password_and_untrusted_certificate_never_reach_the_sink() {
    // The trojan listener closes on a bad password hash; it needs the client
    // to send the first bytes (it does: the address header and the payload).
    let port = free_port();
    let listeners = listener(
        "trojan",
        port,
        &format!(
            ", certificate: CERT, private-key: KEY, users: [{{password: \"{TROJAN_PASSWORD}\"}}]"
        ),
    );
    with_peer("trojan-negatives", &listeners, |sink, _mihomo, _| {
        let (wrong_password, _) = start_kernel(&format!(
            "  - {{name: p0, type: trojan, server: 127.0.0.1, port: {port}, password: wrong, skip-cert-verify: true}}\n"
        ));
        let (status, _) = connect(
            wrong_password.proxy,
            &format!("127.0.0.1:{}", sink.port),
            b"must-not-arrive",
        );
        assert_eq!(
            status, "HTTP/1.1 200 Connection Established",
            "Mihomo's trojan listener closes silently; the kernel sees EOF on the relay, not a 502"
        );
        expect_not_reached("trojan-wrong-password", sink);
        // Without skip-cert-verify, the self-signed listener certificate fails verification.
        let (untrusted, _) = start_kernel(&format!(
            "  - {{name: p0, type: trojan, server: 127.0.0.1, port: {port}, password: \"{TROJAN_PASSWORD}\"}}\n"
        ));
        let (status, _) = connect(
            untrusted.proxy,
            &format!("127.0.0.1:{}", sink.port),
            b"must-not-arrive",
        );
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        expect_not_reached("trojan-untrusted-certificate", sink);
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vless_outbound_over_tls_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    let listeners = listener(
        "vless",
        port,
        &format!(", certificate: CERT, private-key: KEY, users: [{{username: u1, uuid: {UUID}}}]"),
    );
    with_peer("vless", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: vless, server: 127.0.0.1, port: {port}, uuid: {UUID}, tls: true, skip-cert-verify: true}}\n"
        ));
        let marker = "marker-vless-through-mihomo";
        let (status, back) = connect(running.proxy, &format!("127.0.0.1:{}", sink.port), marker.as_bytes());
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
        expect_marker("vless", sink, marker);
        assert!(back.first().is_some_and(u8::is_ascii_graphic), "unexpected VLESS response prefix: {back:?}");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vless_vision_client_exchanges_payload_with_a_mihomo_peer() {
    let port = free_port();
    let listeners = listener("vless", port,
        &format!(", certificate: CERT, private-key: KEY, users: [{{username: u1, uuid: {UUID}, flow: xtls-rprx-vision}}]"));
    with_peer("vless-vision", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: vless, server: 127.0.0.1, port: {port}, uuid: {UUID}, tls: true, skip-cert-verify: true, flow: xtls-rprx-vision}}\n"
        ));
        let marker = "marker-vision-client";
        let (status, back) = connect(running.proxy, &format!("127.0.0.1:{}", sink.port), marker.as_bytes());
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
        expect_marker("vless-vision", sink, marker);
        assert!(!back.is_empty() && back[0].is_ascii_graphic(), "unframed server response: {back:?}");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vless_reality_authenticates_the_mihomo_peer_and_carries_vision() {
    use base64::{Engine, engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}};
    use x25519_dalek::{PublicKey, StaticSecret};

    if mihomo_bin().is_none() {
        skip(
            "vless-reality",
            "set KC_MIHOMO_BIN to the pinned Mihomo binary",
        );
        return;
    }
    struct Cover(Child);
    impl Drop for Cover {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let certs = cert_dir().expect("test TLS certificate");
    let supports_hybrid = Command::new("openssl")
        .args(["list", "-tls-groups"])
        .output()
        .is_ok_and(|output| String::from_utf8_lossy(&output.stdout).contains("X25519MLKEM768"));
    if !supports_hybrid {
        skip("reality hybrid key exchange", "OpenSSL with X25519MLKEM768 is required");
    }
    let start_cover = |port, hybrid| {
        let address = format!("127.0.0.1:{port}");
        let mut command = Command::new("openssl");
        command.args([
            "s_server", "-accept", &address, "-tls1_3", "-alpn", "h2,http/1.1", "-quiet",
        ]);
        if supports_hybrid {
            command.args(["-groups", if hybrid { "X25519MLKEM768:X25519" } else { "X25519" }]);
        }
        let process = Cover(
            command
                .arg("-cert")
                .arg(certs.join("cert.pem"))
                .arg("-key")
                .arg(certs.join("key.pem"))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("local cover TLS server"),
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        while TcpStream::connect(&address).is_err() {
            assert!(Instant::now() < deadline, "cover TLS server did not start");
            std::thread::sleep(Duration::from_millis(25));
        }
        process
    };
    let cover_port = free_port();
    let _cover = start_cover(cover_port, true);
    // A rejected connection may still be forwarding to its cover. Give
    // XHTTP's rejection case its own OpenSSL listener.
    let xhttp_cover_port = free_port();
    let _xhttp_cover = start_cover(xhttp_cover_port, true);
    let trojan_cover_port = free_port();
    let _trojan_cover = start_cover(trojan_cover_port, false);

    // Fixture key material, used only on loopback.
    let secret = StaticSecret::from([0x29; 32]);
    let private_key = URL_SAFE_NO_PAD.encode(secret.to_bytes());
    let public_key = URL_SAFE_NO_PAD.encode(PublicKey::from(&secret).to_bytes());
    let port = free_port();
    let plain_uuid = "749f7168-c173-43d0-af38-625e6b2a4d90";
    let reality = format!("private-key: '{private_key}', server-names: ['cover.test']");
    let mut listeners = listener(
        "vless",
        port,
        &format!(
            ", users: [{{username: vision, uuid: {UUID}, flow: xtls-rprx-vision}}, {{username: plain, uuid: {plain_uuid}}}], reality-config: {{dest: '127.0.0.1:{cover_port}', {reality}, short-id: ['0123456789abcdef']}}"
        ),
    );
    let trojan_port = free_port();
    listeners.push_str(&listener(
        "trojan",
        trojan_port,
        &format!(
            ", users: [{{password: \"{TROJAN_PASSWORD}\"}}], reality-config: {{dest: '127.0.0.1:{trojan_cover_port}', {reality}, short-id: ['0123456789abcdef']}}"
        ),
    ));
    let transport_peers = [
        ("vmess", "tcp", ""),
        ("vless", "grpc", ", grpc-service-name: Reality"),
        ("vmess", "grpc", ", grpc-service-name: Reality"),
        ("trojan", "grpc", ", grpc-service-name: Reality"),
        ("vmess", "mkcp", ", mkcp-config: {enable: true, seed: lab}"),
        ("vmess", "mekya", ", mekya-config: {enable: true, max-write-duration-ms: 20}"),
    ]
    .map(|(kind, network, inbound)| {
        let port = free_port();
        let users = match kind {
            "trojan" => format!("{{password: '{TROJAN_PASSWORD}'}}"),
            "vmess" => format!("{{username: plain, uuid: {plain_uuid}, alterId: 0}}"),
            _ => format!("{{username: plain, uuid: {plain_uuid}}}"),
        };
        listeners.push_str(&listener(kind, port, &format!(
            ", users: [{users}], reality-config: {{dest: '127.0.0.1:{cover_port}', {reality}, short-id: ['0123456789abcdef']}}{inbound}"
        )).replacen(&format!("name: in-{kind}"), &format!("name: {kind}-{network}"), 1));
        (kind, network, port)
    });
    let xhttp_peers = ["stream-one", "stream-up", "packet-up"].map(|mode| {
        let port = free_port();
        let accepted_ids = if mode == "packet-up" {
            "'0123456789abcdef', 'abcd'"
        } else {
            "'0123456789abcdef'"
        };
        listeners.push_str(&listener("vless", port, &format!(
            ", users: [{{username: plain, uuid: {plain_uuid}}}], reality-config: {{dest: '127.0.0.1:{xhttp_cover_port}', {reality}, short-id: [{accepted_ids}]}}, xhttp-config: {{path: /tls, host: xhttp.local, mode: {mode}}}"
        )).replacen("name: in-vless", &format!("name: xhttp-{mode}"), 1));
        (port, mode)
    });
    let rule = format!(
        "DST-PORT,{cover_port},DIRECT\n  - DST-PORT,{xhttp_cover_port},DIRECT\n  - DST-PORT,{trojan_cover_port},DIRECT\n  - NETWORK,udp,DIRECT\n  - MATCH,sink-http"
    );
    with_quic_peer_rule("vless-reality", &listeners, &rule, |sink, mihomo| {
        let config = |uuid: &str, flow: &str, short: &str, hybrid| {
            format!(
                "  - {{name: p0, type: vless, server: 127.0.0.1, port: {port}, uuid: {uuid}, tls: true, servername: cover.test, {flow}reality-opts: {{public-key: '{public_key}', short-id: '{short}', support-x25519mlkem768: {hybrid}}}}}\n"
            )
        };
        let assert_exchange = |offset: usize, hybrid: bool, case: &str| {
            let log = mihomo.log();
            assert!(log[offset..].contains(&format!("using X25519MLKEM768: {hybrid}")), "{case}");
        };
        let target = format!("127.0.0.1:{}", sink.port);
        for (uuid, flow, marker, hybrid) in [
            (UUID, "&flow=xtls-rprx-vision", "marker-reality-vision", supports_hybrid),
            (plain_uuid, "", "marker-reality-plain", false),
        ] {
            let log_offset = mihomo.log().len();
            let link = format!(
                "vless://{uuid}@127.0.0.1:{port}?security=reality&sni=cover.test&pbk={public_key}&sid=0123456789abcdef&support-x25519mlkem768={hybrid}{flow}#p0\n"
            );
            let running = start_kernel_with_subscription(&certs, &link);
            let (status, back) = connect(running.proxy, &target, marker.as_bytes());
            assert_eq!(status, "HTTP/1.1 200 Connection Established");
            expect_marker("vless-reality", sink, marker);
            assert!(
                !back.is_empty() && back[0].is_ascii_graphic(),
                "unframed REALITY response: {back:?}"
            );
            assert_exchange(log_offset, hybrid, marker);
        }
        let udp = UdpEcho::start();
        let trojan_link = |short: &str| {
            format!(
                "trojan://{TROJAN_PASSWORD}@127.0.0.1:{trojan_port}?security=reality&sni=cover.test&pbk={public_key}&sid={short}&support-x25519mlkem768={supports_hybrid}#p0\n"
            )
        };
        let log_offset = mihomo.log().len();
        let trojan = start_kernel_with_subscription(&certs, &trojan_link("0123456789abcdef"));
        let marker = "marker-trojan-reality-tcp";
        let (status, back) = connect(trojan.proxy, &target, marker.as_bytes());
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
        expect_marker("trojan-reality", sink, marker);
        assert!(!back.is_empty(), "Trojan REALITY reply missing");
        assert_exchange(log_offset, false, marker);
        let (_control, relay) = udp_associate(trojan.proxy);
        let destination = ([127, 0, 0, 1], udp.port).into();
        let marker = b"marker-trojan-reality-udp";
        assert_eq!(
            try_datagram(relay, destination, marker).as_deref(),
            Some(marker.as_slice())
        );
        verify_smart_udp_backup(&format!(
            "{{name: Spare, type: trojan, server: 127.0.0.1, port: {trojan_port}, password: '{TROJAN_PASSWORD}', udp: true, sni: cover.test, reality-opts: {{public-key: '{public_key}', short-id: '0123456789abcdef', support-x25519mlkem768: {supports_hybrid}}}}}"
        ));

        let wrong_trojan = start_kernel_with_subscription(&certs, &trojan_link("00"));
        let wrong_marker = "marker-trojan-reality-bad-short-id";
        let (status, _) = connect(wrong_trojan.proxy, &target, wrong_marker.as_bytes());
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        assert!(!sink.wait_marker(wrong_marker, Duration::from_millis(300)));

        for (kind, network, port) in transport_peers {
            let options = match kind {
                "trojan" => format!("password: '{TROJAN_PASSWORD}'"),
                "vmess" => format!("uuid: {plain_uuid}, alterId: 0, cipher: auto, tls: true"),
                _ => format!("uuid: {plain_uuid}, tls: true"),
            };
            let hop = matches!(network, "grpc" | "mekya").then(Socks5Hop::start);
            let transport = match network {
                "grpc" => ", grpc-opts: {grpc-service-name: Reality}, dialer-proxy: hop",
                "mkcp" => ", mkcp-opts: {seed: lab}",
                "mekya" => ", dialer-proxy: hop",
                _ => "",
            };
            let mut profile = format!(
                "  - {{name: p0, type: {kind}, server: 127.0.0.1, port: {port}, {options}, udp: true, network: {network}, sni: cover.test, reality-opts: {{public-key: '{public_key}', short-id: '0123456789abcdef', support-x25519mlkem768: {supports_hybrid}}}{transport}}}\n"
            );
            if let Some(hop) = &hop {
                profile.push_str(&format!(
                    "  - {{name: hop, type: socks5, server: 127.0.0.1, port: {}}}\n",
                    hop.port
                ));
            }
            let log_offset = mihomo.log().len();
            let running = if (kind, network) == ("vmess", "tcp") {
                let link = format!(
                    "vmess://{plain_uuid}@127.0.0.1:{port}?security=reality&sni=cover.test&pbk={public_key}&sid=0123456789abcdef&support-x25519mlkem768={supports_hybrid}#p0\n"
                );
                start_kernel_with_subscription(&certs, &STANDARD.encode(link))
            } else {
                start_kernel(&profile).0
            };
            let marker = format!("reality-{kind}-{network}");
            let request = format!("{marker}\r\n\r\n");
            let (status, back, tcp) = connect_keep(running.proxy, &target, request.as_bytes());
            assert_eq!(status, "HTTP/1.1 200 Connection Established", "{marker}");
            expect_marker("reality-transport", sink, &marker);
            assert!(!back.is_empty(), "{marker}: missing TCP response");
            assert_exchange(log_offset, supports_hybrid, &marker);
            let (_control, relay) = udp_associate(running.proxy);
            let echoed = try_datagram(relay, destination, marker.as_bytes());
            assert_eq!(echoed.as_deref(), Some(marker.as_bytes()), "{marker}");
            if let Some(hop) = hop {
                let targets = hop.targets();
                let endpoint = format!("127.0.0.1:{port}");
                assert!(!targets.is_empty() && targets.iter().all(|target| target == &endpoint), "{marker}: {targets:?}");
                if network == "grpc" {
                    assert_eq!(targets.len(), 1, "{marker}");
                }
            }
            close_gracefully(tcp.unwrap());
        }

        for (port, mode) in xhttp_peers {
            let hop = (mode == "packet-up").then(Socks5Hop::start);
            let chain = if hop.is_some() {
                ", dialer-proxy: hop"
            } else {
                ""
            };
            let config = |download_id: &str| {
                let (alpn, opts) = match mode {
                    "stream-one" => ("h2", "mode: auto".into()),
                    "stream-up" => (
                        "http/1.1",
                        "mode: auto, download-settings: {alpn: [h2]}".into(),
                    ),
                    "packet-up" => (
                        "http/1.1",
                        format!(
                            "mode: packet-up, headers: {{Connection: close}}, sc-max-each-post-bytes: 16, sc-min-posts-interval-ms: 1, download-settings: {{alpn: [h2], headers: {{}}, reality-opts: {{public-key: '{public_key}', short-id: '{download_id}', support-x25519mlkem768: {supports_hybrid}}}}}"
                        ),
                    ),
                    _ => unreachable!(),
                };
                let mut proxies = format!(
                    "  - {{name: p0, type: vless, server: 127.0.0.1, port: {port}, uuid: {plain_uuid}, tls: true, udp: true, servername: cover.test, alpn: ['{alpn}'], network: xhttp, xhttp-opts: {{path: /tls, host: xhttp.local, {opts}}}, reality-opts: {{public-key: '{public_key}', short-id: '0123456789abcdef', support-x25519mlkem768: {supports_hybrid}}}{chain}}}\n"
                );
                if let Some(hop) = &hop {
                    proxies.push_str(&format!(
                        "  - {{name: hop, type: socks5, server: 127.0.0.1, port: {}}}\n",
                        hop.port
                    ));
                }
                proxies
            };
            let log_offset = mihomo.log().len();
            let (running, _) = start_kernel(&config("abcd"));
            let marker = format!("marker-reality-xhttp-{mode}");
            let (status, back) = connect(running.proxy, &target, marker.as_bytes());
            assert_eq!(status, "HTTP/1.1 200 Connection Established", "{mode}");
            expect_marker("vless-reality", sink, &marker);
            assert!(!back.is_empty(), "XHTTP reply missing for {mode}");
            assert_exchange(log_offset, supports_hybrid, mode);

            let (_control, relay) = udp_associate(running.proxy);
            let destination = ([127, 0, 0, 1], udp.port).into();
            let marker = format!("marker-reality-xhttp-udp-{mode}");
            let echoed = try_datagram(relay, destination, marker.as_bytes());
            assert_eq!(echoed.as_deref(), Some(marker.as_bytes()), "{mode}");

            if let Some(hop) = &hop {
                // Both the VLESS header and the marker span multiple
                // batches. Connection: close forces a REALITY redial.
                let hop_target = format!("127.0.0.1:{port}");
                let targets = hop.targets.lock().unwrap();
                assert!(
                    targets
                        .iter()
                        .filter(|address| *address == &hop_target)
                        .count()
                        >= 4,
                    "{targets:?}"
                );
                drop(targets);

                let wrong_profile = config("00").replace(
                    "servername: cover.test",
                    "servername: cover.test, skip-cert-verify: true",
                );
                let (wrong, _) = start_kernel(&wrong_profile);
                let token = "marker-reality-xhttp-wrong-download";
                let (status, _) = connect(wrong.proxy, &target, token.as_bytes());
                assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
                assert!(!sink.wait_marker(token, Duration::from_millis(300)));
            }
        }

        let (wrong, _) = start_kernel(&config(UUID, "flow: xtls-rprx-vision, ", "00", supports_hybrid));
        let (status, _) = connect(wrong.proxy, &target, b"wrong-reality-authentication");
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        assert!(!sink.wait_marker("wrong-reality-authentication", Duration::from_millis(300)));
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vless_over_websocket_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    let clear_port = free_port();
    let mut listeners = listener(
        "vless",
        port,
        &format!(", ws-path: /vlws, certificate: CERT, private-key: KEY, users: [{{username: u1, uuid: {UUID}}}]"),
    );
    listeners.push_str(&listener(
        "vless",
        clear_port,
        &format!(", ws-path: /vlws, allow-insecure: true, users: [{{username: u1, uuid: {UUID}}}]"),
    ).replacen("name: in-vless", "name: clear-vless", 1));
    with_peer("vless-ws", &listeners, |sink, _mihomo, _| {
        let pin = certificate_pin(&cert_dir().unwrap());
        let target = format!("127.0.0.1:{}", sink.port);
        let node = |port, security: &str| format!(
            "  - {{name: p0, type: vless, server: 127.0.0.1, port: {port}, uuid: {UUID}, {security}, network: ws, ws-opts: {{path: '/vlws?ed=2048', headers: {{Host: cdn.example}}}}}}\n"
        );
        let pinned = format!("tls: true, skip-cert-verify: true, fingerprint: {pin}, reality-opts: {WS_REALITY_OPTIONS}");
        for (port, security, marker) in [
            (port, pinned.as_str(), "marker-vless-wss-certificate-pin"),
            (clear_port, "tls: false", "marker-vless-clear-ws"),
        ] {
            let (running, _) = start_kernel(&node(port, security));
            let status = connect_while(running.proxy, &target, marker.as_bytes(), || {
                expect_marker("vless-ws", sink, marker);
            });
            assert_eq!(status, "HTTP/1.1 200 Connection Established");
        }
        let (running, _) = start_kernel(&node(port, &pinned.replace(&pin, &"11".repeat(32))));
        let marker = "marker-vless-wss-wrong-certificate-pin";
        let (status, _) = connect(running.proxy, &target, marker.as_bytes());
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        assert!(!sink.wait_marker(marker, Duration::from_millis(300)));
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vless_over_v2ray_http_upgrade_reaches_the_receiving_side_through_mihomo() {
    // A key-less `Upgrade: websocket` request is what Mihomo treats as the
    // Xray HTTP upgrade (`IsV2rayHttpUpdate`): the same listener then carries a
    // raw byte stream instead of framed WebSocket messages.
    let port = free_port();
    let listeners = listener(
        "vless",
        port,
        &format!(", ws-path: /vlraw, certificate: CERT, private-key: KEY, users: [{{username: u1, uuid: {UUID}}}]"),
    );
    with_peer("vless-ws-raw", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: vless, server: 127.0.0.1, port: {port}, uuid: {UUID}, tls: true, skip-cert-verify: true, network: ws, ws-opts: {{path: /vlraw, v2ray-http-upgrade: true, v2ray-http-upgrade-fast-open: true}}}}\n"
        ));
        let marker = "marker-vless-raw-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("vless-ws-raw", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vless_wrong_uuid_never_reaches_the_sink() {
    let port = free_port();
    let listeners = listener(
        "vless",
        port,
        &format!(", certificate: CERT, private-key: KEY, users: [{{username: u1, uuid: {UUID}}}]"),
    );
    with_peer("vless-wrong-uuid", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: vless, server: 127.0.0.1, port: {port}, uuid: 00000000-0000-0000-0000-000000000001, tls: true, skip-cert-verify: true}}\n"
        ));
        let (_, _) = connect(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            b"must-not-arrive",
        );
        expect_not_reached("vless-wrong-uuid", sink);
    });
}

fn make_ech_keys(test: &str) -> Option<(String, String)> {
    let Some(mihomo) = mihomo_bin() else {
        skip(test, "set KC_MIHOMO_BIN to the pinned Mihomo binary");
        return None;
    };
    let output = Command::new(mihomo)
        .args(["generate", "ech-keypair", "public-ech.example"])
        .output().expect("generate pinned ECH pair");
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let (config, private) = text.split_once("\nKey: ").expect("ECH key output");
    // Keep the fixture's CERT/KEY path substitution out of the quoted PEM.
    let pem = format!("{}\n", private.trim_end());
    let key = serde_json::to_string(&pem).unwrap().replace("KEY", r"\u004bEY");
    Some((config.strip_prefix("Config: ").unwrap().to_owned(), key))
}

fn serve_ech_query(socket: std::net::UdpSocket, config: String) {
    use base64::{engine::general_purpose::STANDARD, Engine};

    socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut packet = [0u8; 512];
    let (read, source) = socket.recv_from(&mut packet).expect("proxy DNS sees the HTTPS query");
    let question = b"\x0bech-resolve\x07example\0\0\x41\0\x01";
    assert_eq!(&packet[12..read], question);
    let config = STANDARD.decode(config).unwrap();
    let mut answer = packet[..read].to_vec();
    answer[2..4].copy_from_slice(&[0x81, 0x80]);
    answer[6..8].copy_from_slice(&[0, 1]);
    // HTTPS answer for the question name: priority 1, target '.', SvcParam
    // key 5 is the binary ECHConfigList.
    answer.extend_from_slice(&[0xc0, 0x0c, 0, 65, 0, 1, 0, 0, 0, 60]);
    answer.extend_from_slice(&(7 + config.len() as u16).to_be_bytes());
    answer.extend_from_slice(&[0, 1, 0, 0, 5]);
    answer.extend_from_slice(&(config.len() as u16).to_be_bytes());
    answer.extend_from_slice(&config);
    socket.send_to(&answer, source).unwrap();
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn anytls_uses_ech_discovery_and_refuses_an_unaccepted_config() {
    let Some((config, key)) = make_ech_keys("anytls-ech") else { return };
    let (wrong, _) = make_ech_keys("anytls-ech").unwrap();
    let port = free_port();
    let listeners = listener(
        "anytls",
        port,
        &format!(", certificate: CERT, private-key: KEY, ech-key: {key}, users: {{user1: '{ANYTLS_PASSWORD}'}}"),
    );
    with_peer("anytls-ech", &listeners, |sink, _mihomo, _| {
        let base = format!(
            "  - {{name: p0, type: anytls, server: 127.0.0.1, port: {port}, password: '{ANYTLS_PASSWORD}', sni: localhost, skip-cert-verify: true,"
        );
        let (rejected, _) = start_kernel(&format!("{base} ech-opts: {{enable: true, config: '{wrong}'}}}}\n"));
        let target = format!("127.0.0.1:{}", sink.port);
        let (status, _) = connect(rejected.proxy, &target, b"must-not-arrive");
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        expect_not_reached("anytls-ech-rejection", sink);

        let dns = common::bind_loopback_udp();
        let address = dns.local_addr().unwrap();
        let query = std::thread::spawn(move || serve_ech_query(dns, config));
        let (running, _) = start_kernel(&format!(
            "{base} ech-opts: {{enable: true, query-server-name: ech-resolve.example}}}}\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: ['rcode://name_error']\n  proxy-server-nameserver: ['udp://{address}']\n"
        ));
        let marker = "marker-anytls-ech-through-mihomo";
        let status = connect_while(
            running.proxy, &target, marker.as_bytes(),
            || expect_marker("anytls-ech", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
        query.join().unwrap();
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn anytls_http_forward_and_connect_keep_the_stream_open_for_the_response() {
    let port = free_port();
    let socks_port = free_port();
    let http_port = free_port();
    let grpc_port = free_port();
    let listeners = listener(
        "anytls",
        port,
        &format!(", certificate: CERT, private-key: KEY, users: {{user1: \"{ANYTLS_PASSWORD}\"}}, padding-scheme: \"stop=5\\n0=51-51\\n1=160-160\\n2=73-73,c,200-200\\n3=90-90\\n4=100-100\""),
    );
    with_peer_rule("anytls-http-forward", &listeners, "MATCH,DIRECT", |sink, _, _| {
        let certs = cert_dir().expect("test TLS certificate");
        // Each peer can dial the next process's listener. Mihomo rejects a
        // connection to a listener in the same process as a routing loop.
        let middle_listeners = format!(
            "{}{}",
            listener("socks", socks_port, ""),
            listener("vmess", grpc_port, &format!(
                ", grpc-service-name: halfclose, users: [{{username: u, uuid: {UUID}, alterId: 0}}]",
            )),
        );
        let _middle = start_mihomo(
            mihomo_bin().unwrap(), certs.clone(), sink.port, &middle_listeners, "MATCH,DIRECT", None,
        ).expect("SOCKS and gRPC peers");
        let _http = start_mihomo(
            mihomo_bin().unwrap(), certs.clone(), sink.port,
            &listener("http", http_port, ""), "MATCH,DIRECT", None,
        ).expect("HTTP peer");
        let pin = certificate_pin(&certs);
        let link = format!("anytls://user1:{ANYTLS_PASSWORD}@127.0.0.1:{port}?hpkp={pin}#p0\n");
        let running = start_kernel_with_subscription(&certs, &link);
        let anytls = format!(
            "  - {{name: hop, type: anytls, server: 127.0.0.1, port: {port}, password: '{ANYTLS_PASSWORD}', skip-cert-verify: true}}\n",
        );
        let (socks_chain, _) = start_kernel(&format!(
            "  - {{name: p0, type: socks5, server: 127.0.0.1, port: {socks_port}, dialer-proxy: hop}}\n{anytls}",
        ));
        let (http_chain, _) = start_kernel(&format!(
            "  - {{name: p0, type: http, server: 127.0.0.1, port: {http_port}, dialer-proxy: socks}}\n  - {{name: socks, type: socks5, server: 127.0.0.1, port: {socks_port}, dialer-proxy: hop}}\n{anytls}",
        ));
        let (grpc_chain, _) = start_kernel(&format!(
            "  - {{name: p0, type: vmess, server: 127.0.0.1, port: {grpc_port}, uuid: {UUID}, alterId: 0, cipher: auto, network: grpc, grpc-opts: {{grpc-service-name: halfclose}}, dialer-proxy: hop}}\n{anytls}",
        ));
        let origin = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        origin.set_nonblocking(true).unwrap();
        let addr = origin.local_addr().unwrap();
        for (route, proxy, method, body) in [
            ("direct", running.proxy, "GET", ""),
            ("direct", running.proxy, "POST", "hello"),
            ("direct", running.proxy, "CONNECT", "hello"),
            ("socks5", socks_chain.proxy, "CONNECT", "hello"),
            ("http-socks5", http_chain.proxy, "CONNECT", "hello"),
            ("grpc", grpc_chain.proxy, "CONNECT", "hello"),
        ] {
            let mut client = TcpStream::connect(proxy).unwrap();
            client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let length = body.len();
            let expected = if method == "CONNECT" {
                write!(client, "CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n").unwrap();
                let mut reader = std::io::BufReader::new(&mut client);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(line.trim_end(), "HTTP/1.1 200 Connection Established");
                loop {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                client.write_all(body.as_bytes()).unwrap();
                client.shutdown(std::net::Shutdown::Write).unwrap();
                body.to_owned()
            } else {
                write!(client, "{method} http://{addr}/ HTTP/1.1\r\nContent-Length: {length}\r\n\r\n{body}").unwrap();
                format!("{method} / HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}")
            };
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut upstream = loop {
                match origin.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "{route} {method} did not reach the origin");
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("origin accept: {error}"),
                }
            };
            upstream.set_nonblocking(false).unwrap();
            upstream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut received = vec![0; expected.len()];
            upstream.read_exact(&mut received).unwrap();
            assert_eq!(received, expected.as_bytes());
            if route == "grpc" {
                assert_eq!(upstream.read(&mut [0]).unwrap(), 0, "gRPC ends its write side independently");
            }
            std::thread::sleep(Duration::from_millis(100));
            let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            upstream.write_all(response).unwrap();
            upstream.shutdown(std::net::Shutdown::Write).unwrap();
            let mut received = vec![0; response.len()];
            client.read_exact(&mut received).unwrap_or_else(|err| panic!("{route} {method} response: {err}"));
            assert_eq!(received, response);
        }
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn anytls_wrong_password_and_untrusted_certificate_never_reach_the_sink() {
    let port = free_port();
    let listeners = listener(
        "anytls",
        port,
        &format!(", certificate: CERT, private-key: KEY, users: {{user1: \"{ANYTLS_PASSWORD}\"}}"),
    );
    with_peer("anytls-negatives", &listeners, |sink, _mihomo, _| {
        let (wrong, _) = start_kernel(&format!(
            "  - {{name: p0, type: anytls, server: 127.0.0.1, port: {port}, password: wrong, skip-cert-verify: true}}\n"
        ));
        let (status, _) = connect(
            wrong.proxy,
            &format!("127.0.0.1:{}", sink.port),
            b"must-not-arrive",
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established", "the server drops an unknown password without a reply; the kernel sees its session close");
        expect_not_reached("anytls-wrong-password", sink);
        let (untrusted, _) = start_kernel(&format!(
            "  - {{name: p0, type: anytls, server: 127.0.0.1, port: {port}, password: \"{ANYTLS_PASSWORD}\"}}\n"
        ));
        let (status, _) = connect(
            untrusted.proxy,
            &format!("127.0.0.1:{}", sink.port),
            b"must-not-arrive",
        );
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        expect_not_reached("anytls-untrusted-certificate", sink);

        let certs = cert_dir().expect("test TLS certificate");
        let wrong_pin = "00".repeat(32);
        let link = format!("anytls://{ANYTLS_PASSWORD}@127.0.0.1:{port}?hpkp={wrong_pin}&insecure=1#p0\n");
        let running = start_kernel_with_subscription(&certs, &link);
        let (status, _) = connect(running.proxy, &format!("127.0.0.1:{}", sink.port), b"must-not-arrive");
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        expect_not_reached("anytls-wrong-certificate-pin", sink);
    });
}


const ANYTLS_JLS_USER: &str = "jls-user";
const ANYTLS_JLS_PASSWORD: &str = "jls-shadow-secret";
const ANYTLS_SHADOW_TLS_PASSWORD: &str = "shadow-tls-secret";

/// The camouflage TLS endpoint a ShadowTLS/JLS listener relays the handshake to
/// when the client is not authenticated (ShadowTLS) or as a fallback (JLS). A
/// second pinned AnyTLS listener with a certificate and `allow-insecure` is a
/// genuine TLS server the relay can reach.
fn anytls_camouflage_listener(port: u16) -> String {
    listener(
        "anytls",
        port,
        ", certificate: CERT, private-key: KEY, users: {camo: camo-password}, allow-insecure: true",
    )
    .replace("in-anytls", "in-anytls-camo")
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vmess_and_vless_use_shadow_tls_and_jls_for_tcp_and_udp() {
    let camo = free_port();
    let mut listeners = anytls_camouflage_listener(camo);
    let mut clients = Vec::new();
    for (protocol, network, shadow_version) in [
        ("vless", "tcp", Some(1)),
        ("vless", "ws", None),
        ("vless", "grpc", Some(2)),
        ("vmess", "tcp", Some(2)),
        ("vmess", "ws", Some(1)),
        ("vmess", "grpc", None),
        ("vmess", "mekya", Some(1)),
        ("vmess", "mekya", Some(2)),
        ("vmess", "mekya", None),
    ] {
        let security = shadow_version.map_or("jls".to_owned(), |version| format!("shadow{version}"));
        let case = format!("{protocol}-{network}-{security}");
        let port = free_port();
        let (peer_transport, client_transport) = match network {
            "ws" => (", ws-path: /lab", ", ws-opts: {path: /lab}"),
            "grpc" => (", grpc-service-name: Lab", ", grpc-opts: {grpc-service-name: Lab}"),
            "mekya" => (
                ", mekya-config: {enable: true, max-write-duration-ms: 20}",
                if shadow_version.is_none() { ", alpn: [http/1.1]" } else { "" },
            ),
            _ => ("", ""),
        };
        let (peer_security, client_security) = match shadow_version {
            Some(version) => (
                format!("shadow-tls: {{enable: true, version: {version}, password: '{ANYTLS_SHADOW_TLS_PASSWORD}', handshake: {{dest: '127.0.0.1:{camo}', proxy: DIRECT}}}}"),
                format!("shadow-tls-opts: {{version: {version}, password: '{ANYTLS_SHADOW_TLS_PASSWORD}'}}"),
            ),
            None => (
                format!("jls-config: {{enable: true, users: [{{username: {ANYTLS_JLS_USER}, password: '{ANYTLS_JLS_PASSWORD}'}}], sni: localhost, dest: '127.0.0.1:{camo}', proxy: DIRECT}}"),
                format!("jls-opts: {{username: {ANYTLS_JLS_USER}, password: '{ANYTLS_JLS_PASSWORD}'}}"),
            ),
        };
        let (peer_protocol, client_protocol) = if protocol == "vmess" {
            (", alterId: 0", ", alterId: 0, cipher: auto")
        } else {
            ("", "")
        };
        listeners.push_str(&listener(protocol, port, &format!(
            ", users: [{{username: test, uuid: {UUID}{peer_protocol}}}]{peer_transport}, {peer_security}"
        )).replace(&format!("in-{protocol}"), &case));
        let client = format!(
            "  - {{name: p0, type: {protocol}, server: 127.0.0.1, port: {port}, uuid: {UUID}, tls: true, servername: localhost, skip-cert-verify: true, udp: true, network: {network}{client_protocol}{client_transport}, {client_security}}}\n"
        );
        clients.push((case, client));
    }
    with_peer_rule("vmess-vless-security", &listeners, "MATCH,DIRECT", |sink, _, _| {
        let target = format!("127.0.0.1:{}", sink.port);
        for (case, client) in clients {
            if case == "vless-ws-jls" {
                let previous = sink.accepted.load(Ordering::Relaxed);
                let (rejected, _) = start_kernel(&client.replace(ANYTLS_JLS_PASSWORD, "wrong-jls-password"));
                let (status, _) = connect(rejected.proxy, &target, b"must-not-arrive\r\n\r\n");
                assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
                assert_eq!(sink.accepted.load(Ordering::Relaxed), previous);
            }
            let (running, _) = start_kernel(&client);
            let (status, reply, _stream) = connect_keep(
                running.proxy, &target, format!("{case}\r\n\r\n").as_bytes(),
            );
            assert_eq!(status, "HTTP/1.1 200 Connection Established", "{case}");
            expect_marker(&case, sink, &case);
            assert!(reply.starts_with(b"HTTP/1.1 200"), "{case}: {reply:?}");

            let echo = UdpEcho::start();
            let (_control, relay) = udp_associate(running.proxy);
            let destination = SocketAddr::from(([127, 0, 0, 1], echo.port));
            send_datagrams(relay, destination, &[case.as_bytes()]);
            assert_eq!(echo.received(), vec![case.into_bytes()]);
        }
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn anytls_over_jls_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    let camo = free_port();
    let listeners = format!(
        "{}{}",
        anytls_camouflage_listener(camo),
        listener(
            "anytls",
            port,
            &format!(
                ", users: {{user1: \"{ANYTLS_PASSWORD}\"}}, jls-config: {{enable: true, users: [{{username: {ANYTLS_JLS_USER}, password: \"{ANYTLS_JLS_PASSWORD}\"}}], sni: localhost, dest: \"127.0.0.1:{camo}\", proxy: DIRECT}}"
            ),
        )
    );
    with_peer("anytls-jls", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: anytls, server: 127.0.0.1, port: {port}, password: \"{ANYTLS_PASSWORD}\", sni: localhost, skip-cert-verify: true, jls-opts: {{username: {ANYTLS_JLS_USER}, password: \"{ANYTLS_JLS_PASSWORD}\"}}}}\n"
        ));
        let marker = "marker-anytls-jls-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("anytls-jls", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn anytls_over_jls_with_a_wrong_password_never_reaches_the_sink() {
    let port = free_port();
    let camo = free_port();
    let listeners = format!(
        "{}{}",
        anytls_camouflage_listener(camo),
        listener(
            "anytls",
            port,
            &format!(
                ", users: {{user1: \"{ANYTLS_PASSWORD}\"}}, jls-config: {{enable: true, users: [{{username: {ANYTLS_JLS_USER}, password: \"{ANYTLS_JLS_PASSWORD}\"}}], sni: localhost, dest: \"127.0.0.1:{camo}\", proxy: DIRECT}}"
            ),
        )
    );
    with_peer("anytls-jls-wrong", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: anytls, server: 127.0.0.1, port: {port}, password: \"{ANYTLS_PASSWORD}\", sni: localhost, skip-cert-verify: true, jls-opts: {{username: {ANYTLS_JLS_USER}, password: wrong-jls-password}}}}\n"
        ));
        let (_, _) = connect(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            b"must-not-arrive",
        );
        expect_not_reached("anytls-jls-wrong-password", sink);
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn anytls_over_shadow_tls_v1_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    let camo = free_port();
    let listeners = format!(
        "{}{}",
        anytls_camouflage_listener(camo),
        listener(
            "anytls",
            port,
            &format!(
                ", users: {{user1: \"{ANYTLS_PASSWORD}\"}}, shadow-tls: {{enable: true, version: 1, password: \"{ANYTLS_SHADOW_TLS_PASSWORD}\", handshake: {{dest: \"127.0.0.1:{camo}\", proxy: DIRECT}}}}"
            ),
        )
    );
    with_peer("anytls-shadow-tls", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: anytls, server: 127.0.0.1, port: {port}, password: \"{ANYTLS_PASSWORD}\", sni: localhost, skip-cert-verify: true, shadow-tls-opts: {{password: \"{ANYTLS_SHADOW_TLS_PASSWORD}\", version: 1}}}}\n"
        ));
        let marker = "marker-anytls-shadow-tls-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("anytls-shadow-tls", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn anytls_over_shadow_tls_and_restls_reaches_the_receiving_side_through_mihomo() {
    for security in ["shadow-tls-v2", "shadow-tls-v3", "restls-tls13"] {
        let port = free_port();
        let camo = free_port();
        let secret = ANYTLS_SHADOW_TLS_PASSWORD;
        let script = "97<2,113~11,180?14,200";
        let target = format!("dest: '127.0.0.1:{camo}', proxy: DIRECT");
        let (peer_security, client_security) = match security {
            "shadow-tls-v2" => (
                format!("shadow-tls: {{enable: true, version: 2, password: '{secret}', handshake: {{{target}}}}}"),
                "shadow-tls-opts: {password: SECRET}".to_owned(),
            ),
            "shadow-tls-v3" => (
                format!("shadow-tls: {{enable: true, version: 3, users: [{{name: shadow, password: '{secret}'}}], handshake: {{{target}}}}}"),
                "shadow-tls-opts: {password: SECRET, version: 3}".to_owned(),
            ),
            _ => (
                format!("res-tls: {{enable: true, password: '{secret}', {target}, restls-script: '{script}'}}"),
                format!("restls-opts: {{password: SECRET, version-hint: tls13, restls-script: '{script}'}}"),
            ),
        };
        let listeners = format!(
            "{}{}",
            anytls_camouflage_listener(camo),
            listener(
                "anytls",
                port,
                &format!(", users: {{user1: '{ANYTLS_PASSWORD}'}}, {peer_security}"),
            )
        );
        let test = format!("anytls-{security}");
        with_peer(&test, &listeners, |sink, _, _| {
            let client = |password: &str| {
                let security = client_security.replace("SECRET", &format!("'{password}'"));
                format!(
                    "  - {{name: p0, type: anytls, server: 127.0.0.1, port: {port}, password: '{ANYTLS_PASSWORD}', sni: localhost, skip-cert-verify: true, udp: true, {security}}}\n"
                )
            };
            let target = format!("127.0.0.1:{}", sink.port);
            if security != "shadow-tls-v2" {
                let (rejected, _) = start_kernel(&client("wrong-carrier-password"));
                let (status, _) = connect(rejected.proxy, &target, b"must-not-arrive");
                assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
                assert_eq!(sink.accepted.load(Ordering::Relaxed), 0);
            }
            let (running, _) = start_kernel(&client(secret));
            let marker = format!("marker-{test}-through-mihomo");
            let status = connect_while(running.proxy, &target, marker.as_bytes(), || {
                expect_marker(&test, sink, &marker)
            });
            assert_eq!(status, "HTTP/1.1 200 Connection Established");
            let echo = UdpEcho::start();
            let (_control, relay) = udp_associate(running.proxy);
            let destination = SocketAddr::from(([127, 0, 0, 1], echo.port));
            send_datagrams(relay, destination, &[marker.as_bytes()]);
            assert_eq!(echo.received(), vec![marker.into_bytes()]);
        });
    }
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn anytls_over_shadow_tls_v1_with_a_wrong_anytls_password_never_reaches_the_sink() {
    let port = free_port();
    let camo = free_port();
    let listeners = format!(
        "{}{}",
        anytls_camouflage_listener(camo),
        listener(
            "anytls",
            port,
            &format!(
                ", users: {{user1: \"{ANYTLS_PASSWORD}\"}}, shadow-tls: {{enable: true, version: 1, password: \"{ANYTLS_SHADOW_TLS_PASSWORD}\", handshake: {{dest: \"127.0.0.1:{camo}\", proxy: DIRECT}}}}"
            ),
        )
    );
    with_peer("anytls-shadow-tls-wrong", &listeners, |sink, _mihomo, _| {
        // ShadowTLS v1 authenticates nothing itself (the pinned `serverV1`
        // relays the handshake and splices raw traffic); the AnyTLS password is
        // what admits the stream, so a wrong one must still be refused.
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: anytls, server: 127.0.0.1, port: {port}, password: wrong-anytls-password, sni: localhost, skip-cert-verify: true, shadow-tls-opts: {{password: \"{ANYTLS_SHADOW_TLS_PASSWORD}\", version: 1}}}}\n"
        ));
        let (_, _) = connect(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            b"must-not-arrive",
        );
        expect_not_reached("anytls-shadow-tls-wrong-password", sink);
    });
}


#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn shadowsocks_udp_reaches_the_receiving_side_through_mihomo() {
    // The peer's Shadowsocks listener carries AEAD-2017 UDP; the kernel's
    // SOCKS5 UDP ASSOCIATE forwards each datagram through the configured ss
    // outbound (`udp: true`).
    let port = free_port();
    let listeners = listener(
        "shadowsocks",
        port,
        &format!(", cipher: aes-256-gcm, password: \"{SS_PASSWORD}\""),
    );
    with_udp_peer("ss-udp", &listeners, |_mihomo, _| {
        let echo = UdpEcho::start();
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: ss, server: 127.0.0.1, port: {port}, cipher: aes-256-gcm, password: \"{SS_PASSWORD}\", udp: true}}\n"
        ));
        let (_control, relay) = udp_associate(running.proxy);
        let target: SocketAddr = format!("127.0.0.1:{}", echo.port).parse().unwrap();
        let payload = b"marker-ss-udp-through-mihomo";
        send_datagram(relay, target, payload);
        assert_eq!(
            echo.received(),
            vec![payload.to_vec()],
            "the UDP echo must receive the datagram through the ss listener"
        );
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn shadowsocks_udp_wrong_password_never_reaches_the_echo() {
    let port = free_port();
    let listeners = listener(
        "shadowsocks",
        port,
        &format!(", cipher: aes-256-gcm, password: \"{SS_PASSWORD}\""),
    );
    with_udp_peer("ss-udp-wrong-password", &listeners, |_mihomo, _| {
        let echo = UdpEcho::start();
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: ss, server: 127.0.0.1, port: {port}, cipher: aes-256-gcm, password: wrong, udp: true}}\n"
        ));
        let (_control, relay) = udp_associate(running.proxy);
        let target: SocketAddr = format!("127.0.0.1:{}", echo.port).parse().unwrap();
        assert!(
            try_datagram(relay, target, b"must-not-arrive").is_none(),
            "a wrong ss password must not produce a reply"
        );
        assert!(echo.received().is_empty(), "the echo must not be reached");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn trojan_udp_reaches_the_receiving_side_through_mihomo() {
    // The first WS bytes belong to the SS layer. The inner Trojan header
    // carries command 3 and frames each addressed datagram.
    let port = free_port();
    let listeners = listener(
        "trojan",
        port,
        &format!(
            ", ws-path: /tj, ss-option: {{enabled: true, password: layer}}, certificate: CERT, private-key: KEY, users: [{{password: \"{TROJAN_PASSWORD}\"}}]"
        ),
    );
    with_udp_peer("trojan-udp", &listeners, |_mihomo, _| {
        let echo = UdpEcho::start();
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: trojan, server: 127.0.0.1, port: {port}, password: \"{TROJAN_PASSWORD}\", sni: localhost, skip-cert-verify: true, udp: true, network: ws, reality-opts: {WS_REALITY_OPTIONS}, ws-opts: {{path: '/tj?ed=12'}}, ss-opts: {{enabled: true, password: layer}}}}\n"
        ));
        let (_control, relay) = udp_associate(running.proxy);
        let target: SocketAddr = format!("127.0.0.1:{}", echo.port).parse().unwrap();
        let payload = b"marker-trojan-udp-through-mihomo";
        send_datagram(relay, target, payload);
        assert_eq!(echo.received(), vec![payload.to_vec()]);
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn trojan_udp_wrong_password_never_reaches_the_echo() {
    let port = free_port();
    let listeners = listener(
        "trojan",
        port,
        &format!(
            ", certificate: CERT, private-key: KEY, users: [{{password: \"{TROJAN_PASSWORD}\"}}]"
        ),
    );
    with_udp_peer("trojan-udp-wrong-password", &listeners, |_mihomo, _| {
        let echo = UdpEcho::start();
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: trojan, server: 127.0.0.1, port: {port}, password: wrong, sni: localhost, skip-cert-verify: true, udp: true}}\n"
        ));
        let (_control, relay) = udp_associate(running.proxy);
        let target: SocketAddr = format!("127.0.0.1:{}", echo.port).parse().unwrap();
        assert!(
            try_datagram(relay, target, b"must-not-arrive").is_none(),
            "a wrong trojan password must not produce a reply"
        );
        assert!(echo.received().is_empty(), "the echo must not be reached");
    });
}


#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn socks5_udp_uses_an_anytls_dialer_group() {
    let hop_port = free_port();
    let listeners = listener(
        "anytls",
        hop_port,
        &format!(", certificate: CERT, private-key: KEY, users: {{user1: '{ANYTLS_PASSWORD}'}}"),
    );
    with_udp_peer("socks5-udp-via-anytls", &listeners, |_mihomo, _| {
        let (exit, _) = Kernel::start_from_yaml(
            &format!("mixed-port: {}\nrules: ['MATCH,DIRECT']\n", free_port()),
            None,
            Limits::default(),
        )
        .unwrap();
        let exit_port = exit.listen_addr().port();
        let upstream = format!(
            "{{name: p0, type: socks5, server: 127.0.0.1, port: {exit_port}, udp: true, dialer-proxy: hop}}",
        );
        let anytls = format!(
            "{{name: at, type: anytls, server: 127.0.0.1, port: {hop_port}, password: '{ANYTLS_PASSWORD}', sni: localhost, skip-cert-verify: true, udp: true}}",
        );
        let yaml = format!(
            "mixed-port: {}\nlog-level: warn\nproxies:\n  - {upstream}\n  - {anytls}\nproxy-groups:\n  - {{name: hop, type: select, proxies: [at]}}\nrules: ['MATCH,p0']\n",
            free_port(),
        );
        let (mut client, _) = Kernel::start_from_yaml(&yaml, None, Limits::default()).unwrap();
        let echo = UdpEcho::start();
        let target = SocketAddr::from(([127, 0, 0, 1], echo.port));
        let (_control, relay) = udp_associate(client.listen_addr());
        let payload = b"socks5-udp-via-anytls";
        send_datagram(relay, target, payload);
        assert_eq!(echo.received(), vec![payload.to_vec()]);
        client.stop().unwrap();

        #[cfg(feature = "device-vpn")]
        verify_tun_udp_chain(&yaml, target);

        let hop_runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        // The local peer accepts CONNECT for the upper control stream and
        // refuses UDP ASSOCIATE on the second connection.
        let tcp_only = hop_runtime.block_on(async { common::spawn_socks5_node() });
        let smart = format!(
            concat!(
                "mixed-port: {}\nlog-level: warn\nproxies: [{upstream}]\n",
                "proxy-providers:\n  peers:\n    type: inline\n    payload:\n",
                "      - {{name: First, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\n",
                "      - {anytls}\nproxy-groups: [{{name: hop, type: smart, use: [peers]}}]\nrules: ['MATCH,p0']\n",
            ),
            free_port(),
            tcp_only.port,
            upstream = upstream,
            anytls = anytls,
        );
        let smart_echo = UdpEcho::start();
        let smart_target = SocketAddr::from(([127, 0, 0, 1], smart_echo.port));
        let (mut client, _) = Kernel::start_from_yaml(&smart, None, Limits::default()).unwrap();
        let (_control, relay) = udp_associate(client.listen_addr());
        let payload = b"smart-udp-via-anytls";
        send_datagram(relay, smart_target, payload);
        assert_eq!(tcp_only.connections.load(Ordering::Relaxed), 2);
        assert_eq!(smart_echo.received(), vec![payload.to_vec()]);
        client.stop().unwrap();

        #[cfg(feature = "device-vpn")]
        {
            verify_tun_udp_chain(&smart, smart_target);
            assert_eq!(tcp_only.connections.load(Ordering::Relaxed), 4);
            assert_eq!(smart_echo.received(), vec![payload.to_vec(), b"tun-udp-via-chain".to_vec()]);
        }

        let nested = yaml.replace(
            "udp: true}\nproxy-groups:",
            &format!("udp: true, dialer-proxy: outer}}\n  - {{name: outer, type: socks5, server: 127.0.0.1, port: {exit_port}}}\nproxy-groups:"),
        );
        let (mut client, _) = Kernel::start_from_yaml(&nested, None, Limits::default()).unwrap();
        let (_control, relay) = udp_associate(client.listen_addr());
        send_datagrams(relay, target, &[b"socks5-udp-via-anytls-and-socks5", &[0x4a; 1200]]);
        client.stop().unwrap();

        let bad_yaml = yaml.replace(ANYTLS_PASSWORD, "wrong-password");
        let (mut blocked, _) = Kernel::start_from_yaml(&bad_yaml, None, Limits::default()).unwrap();
        let (_control, relay) = udp_associate(blocked.listen_addr());
        assert!(try_datagram(relay, target, b"must-not-bypass-the-hop").is_none());
        assert!(!echo
            .received()
            .iter()
            .any(|packet| packet == b"must-not-bypass-the-hop"));
        blocked.stop().unwrap();
    });
}

#[cfg(feature = "device-vpn")]
fn open_tun_udp(
    yaml: &str,
    base_dir: PathBuf,
    options: billow_kernel::tunnel::TunnelOptions,
) -> (billow_kernel::tunnel::Tunnel, std::sync::mpsc::Receiver<Vec<u8>>) {
    use billow_kernel::tunnel::{PacketSink, Tunnel};

    struct Sink(std::sync::mpsc::Sender<Vec<u8>>);
    impl PacketSink for Sink {
        fn emit(&self, packet: &[u8]) -> bool {
            self.0.send(packet.to_vec()).is_ok()
        }
    }

    let (tx, rx) = std::sync::mpsc::channel();
    let device = Tunnel::start(yaml, base_dir, options, Some(Arc::new(Sink(tx)))).unwrap();
    (device, rx)
}

fn verify_smart_udp_backup(spare: &str) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let refusing = runtime.block_on(async { common::spawn_socks5_node() });
    let yaml = format!(
        concat!(
            "mixed-port: {}\nlog-level: silent\n",
            "proxy-providers:\n  peers:\n    type: inline\n    payload:\n",
            "      - {{name: First, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\n",
            "      - {}\n",
            "proxy-groups: [{{name: Smart, type: smart, use: [peers]}}]\nrules: ['MATCH,Smart']\n",
        ),
        free_port(),
        refusing.port,
        spare,
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, Limits::default()).unwrap();
    let echo = UdpEcho::start();
    let target = SocketAddr::from(([127, 0, 0, 1], echo.port));
    let (_control, relay) = udp_associate(kernel.listen_addr());
    let marker = b"smart-socks-to-backup";
    assert_eq!(
        try_datagram(relay, target, marker).as_deref(),
        Some(marker.as_slice()),
    );
    assert_eq!(echo.received(), [marker.to_vec()]);
    assert_eq!(refusing.connections.load(Ordering::Relaxed), 1);
    kernel.stop().unwrap();

    #[cfg(feature = "device-vpn")]
    {
        verify_tun_udp_chain(&yaml, target);
        assert_eq!(refusing.connections.load(Ordering::Relaxed), 2);
        assert_eq!(echo.received(), [marker.to_vec(), b"tun-udp-via-chain".to_vec()]);
    }
}

#[cfg(feature = "device-vpn")]
fn verify_tun_udp_chain(yaml: &str, target: SocketAddr) {
    use billow_kernel::outbound::ipstack;
    use billow_kernel::tunnel::{Ingest, TunnelOptions};

    let (device, rx) = open_tun_udp(yaml, PathBuf::from("."), TunnelOptions::default());
    let source = "10.0.0.2".parse().unwrap();
    let payload = b"tun-udp-via-chain";
    let packet =
        ipstack::build_udp_packet(source, target.ip(), 50000, target.port(), payload, 64).unwrap();
    assert_eq!(device.ingest(&packet), Ingest::Accepted);
    let reply = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("UDP reply via TUN");
    let ip = ipstack::parse_ip_packet(&reply).unwrap();
    let udp = ipstack::parse_udp(&ip).unwrap();
    assert_eq!((ip.src, udp.src_port), (target.ip(), target.port()));
    assert_eq!((ip.dst, udp.dst_port), (source, 50000));
    assert_eq!(udp.payload, payload);
    device.stop();
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn quic_tcp_and_udp_use_an_anytls_dialer() {
    let hop = free_port();
    let port = free_port();
    let tuic = free_port();
    let shadowquic = free_port();
    let upstream = common::bind_loopback_udp();
    let anytls = listener(
        "anytls",
        hop,
        &format!(", certificate: CERT, private-key: KEY, users: {{user1: '{ANYTLS_PASSWORD}'}}"),
    );
    let mut quic = format!(
        "  - {{name: hy2, type: hysteria2, listen: 127.0.0.1, port: {port}, certificate: CERT, private-key: KEY, users: {{alice: '{HYSTERIA2_PASSWORD}'}}}}\n  - {{name: tuic, type: tuic, listen: 127.0.0.1, port: {tuic}, certificate: CERT, private-key: KEY, users: {{{TUIC_UUID}: '{TUIC_PASSWORD}'}}}}\n"
    );
    quic.push_str(&shadowquic_listener(
        shadowquic,
        upstream.local_addr().unwrap().port(),
    ));
    with_udp_peer("quic-anytls-hop", &anytls, |_mihomo, _| {
        with_udp_quic_peer("quic-anytls-exit", &quic, |_mihomo, ports| {
            for exit in [
                format!(
                    "type: hysteria2, port: {}, password: '{HYSTERIA2_PASSWORD}', skip-cert-verify: true",
                    ports[0]
                ),
                format!(
                    "type: tuic, port: {}, uuid: {TUIC_UUID}, password: '{TUIC_PASSWORD}', skip-cert-verify: true",
                    ports[1]
                ),
                format!(
                    "type: tuic, port: {}, uuid: {TUIC_UUID}, password: '{TUIC_PASSWORD}', udp-over-stream: true, skip-cert-verify: true",
                    ports[1]
                ),
                format!(
                    "type: shadowquic, port: {}, username: '{SHADOWQUIC_USER}', password: '{SHADOWQUIC_PASSWORD}', udp-over-stream: true",
                    ports[2]
                ),
            ] {
                let (running, _) = start_kernel(&format!(
                    "  - {{name: p0, {exit}, server: 127.0.0.1, sni: localhost, dialer-proxy: hop}}\n  - {{name: hop, type: anytls, server: 127.0.0.1, port: {hop}, password: '{ANYTLS_PASSWORD}', sni: localhost, skip-cert-verify: true, udp: true}}\n"
                ));
                let sink = Sink::start();
                let marker = format!("tcp-via-anytls: {exit}");
                let status = connect_while(
                    running.proxy,
                    &format!("127.0.0.1:{}", sink.port),
                    marker.as_bytes(),
                    || expect_marker("quic-anytls-tcp", &sink, &marker),
                );
                assert_eq!(status, "HTTP/1.1 200 Connection Established");
                let echo = UdpEcho::start();
                let target = SocketAddr::from(([127, 0, 0, 1], echo.port));
                let (_control, relay) = udp_associate(running.proxy);
                let payload = vec![0xa5; 2000];
                assert_eq!(
                    udp_exchange_retry(relay, target, &payload),
                    payload,
                    "{exit}"
                );
            }

            // The QUIC protocol can itself carry the TCP and UDP transport
            // of a SOCKS5 exit, with AnyTLS carrying QUIC packets underneath.
            let (mut socks_exit, _) = Kernel::start_from_yaml(
                &format!("mixed-port: {}\nrules: ['MATCH,DIRECT']\n", free_port()),
                None,
                Limits::default(),
            )
            .unwrap();
            let (client, _) = start_kernel(&format!(
                "  - {{name: p0, type: socks5, server: 127.0.0.1, port: {}, udp: true, dialer-proxy: quic}}\n  - {{name: quic, type: hysteria2, server: 127.0.0.1, port: {}, password: '{HYSTERIA2_PASSWORD}', skip-cert-verify: true, dialer-proxy: hop}}\n  - {{name: hop, type: anytls, server: 127.0.0.1, port: {hop}, password: '{ANYTLS_PASSWORD}', sni: localhost, skip-cert-verify: true, udp: true}}\n",
                socks_exit.listen_addr().port(),
                ports[0],
            ));
            let sink = Sink::start();
            let status = connect_while(
                client.proxy,
                &format!("127.0.0.1:{}", sink.port),
                b"nested-quic-tcp",
                || expect_marker("nested-quic-tcp", &sink, "nested-quic-tcp"),
            );
            assert_eq!(status, "HTTP/1.1 200 Connection Established");
            let echo = UdpEcho::start();
            let target = SocketAddr::from(([127, 0, 0, 1], echo.port));
            let (_control, relay) = udp_associate(client.proxy);
            assert_eq!(
                udp_exchange_retry(relay, target, b"nested-quic-udp"),
                b"nested-quic-udp"
            );
            drop(client);
            socks_exit.stop().unwrap();
        });
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn quic_udp_smart_dialer_avoids_a_silent_packet_path_on_the_next_flow() {
    let port = free_port();
    let other_port = free_port();
    let framing = "obfs: gecko, obfs-password: 'silent-relay-test', obfs-min-packet-size: 512, obfs-max-packet-size: 1200";
    let listeners = [("hy2", port), ("other", other_port)].map(|(name, port)| format!(
        "  - {{name: {name}, type: hysteria2, listen: 127.0.0.1, port: {port}, certificate: CERT, private-key: KEY, users: {{alice: '{HYSTERIA2_PASSWORD}'}}, {framing}}}\n",
    )).concat();
    with_udp_quic_peer("quic-smart-lower-silence", &listeners, |_peer, _| {
        let start_relay = |rules: &str| {
            Kernel::start_from_yaml(
                &format!("mixed-port: {}\nlog-level: silent\nrules: [{rules}]\n", free_port()),
                None,
                Limits::default(),
            ).unwrap().0
        };
        let mut first = start_relay(&format!("'DST-PORT,{port},REJECT-DROP','MATCH,DIRECT'"));
        let mut spare = start_relay("'MATCH,DIRECT'");
        let other_echo = UdpEcho::start();
        let yaml = format!(
            concat!(
                "mixed-port: {}\nlog-level: silent\n",
                "proxies:\n",
                "  - {{name: Exit, type: hysteria2, server: 127.0.0.1, port: 1, ports: '{port}', password: '{password}', skip-cert-verify: true, dialer-proxy: Via, {framing}}}\n",
                "  - {{name: Other, type: hysteria2, server: 127.0.0.1, port: 1, ports: '{other_port}', password: '{password}', skip-cert-verify: true, dialer-proxy: Via, {framing}}}\n",
                "proxy-providers:\n  peers:\n    type: inline\n    payload:\n",
                "      - {{name: First, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\n",
                "      - {{name: Spare, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\n",
                "proxy-groups: [{{name: Via, type: smart, use: [peers]}}]\nrules: ['DST-PORT,{},Other','MATCH,Exit']\n",
            ),
            free_port(), first.listen_addr().port(), spare.listen_addr().port(), other_echo.port,
            port = port,
            other_port = other_port,
            password = HYSTERIA2_PASSWORD,
            framing = framing,
        );
        // A 3-second observation followed by the usual 2-second cooldown
        // would both finish before this attempt. Count a completed timeout.
        let limits = Limits { dial_timeout: Duration::from_secs(6), ..Limits::default() };
        let (mut client, _) = Kernel::start_from_yaml(&yaml, None, limits).unwrap();
        let echo = UdpEcho::start();
        let target = SocketAddr::from(([127, 0, 0, 1], echo.port));
        for marker in [b"first-silence".as_slice(), b"second-silence".as_slice()] {
            let (_control, relay) = udp_associate(client.listen_addr());
            assert!(udp_datagram_with_budget(relay, target, marker, Duration::from_millis(6200)).is_none());
        }
        assert!(echo.received().is_empty());
        let (_control, relay) = udp_associate(client.listen_addr());
        let marker = b"new-flow-through-spare";
        assert_eq!(try_datagram(relay, target, marker).as_deref(), Some(marker.as_slice()));
        assert_eq!(echo.received(), vec![marker.to_vec()]);

        let first_down = first.stats().bytes_down;
        let (_control, relay) = udp_associate(client.listen_addr());
        let healthy = SocketAddr::from(([127, 0, 0, 1], other_echo.port));
        let other_marker = b"independent-port-pool";
        assert_eq!(try_datagram(relay, healthy, other_marker).as_deref(), Some(other_marker.as_slice()));
        assert_eq!(other_echo.received(), vec![other_marker.to_vec()]);
        assert!(first.stats().bytes_down > first_down, "the healthy pool should still use First");
        client.stop().unwrap();

        #[cfg(feature = "device-vpn")]
        {
            use billow_kernel::outbound::ipstack::{build_udp_packet, parse_ip_packet, parse_udp};
            use billow_kernel::tunnel::{Ingest, TunnelOptions};

            let temp = std::env::temp_dir().join(format!("billow-quic-silent-tun-{}", free_port()));
            std::fs::create_dir(&temp).unwrap();
            let options = TunnelOptions { limits, ..TunnelOptions::default() };
            let (device, replies) = open_tun_udp(&yaml, temp.clone(), options);
            let send = |port, data: &[u8]| {
                let source = "10.0.0.2".parse().unwrap();
                let packet = build_udp_packet(source, target.ip(), port, target.port(), data, 64).unwrap();
                assert_eq!(device.ingest(&packet), Ingest::Accepted);
            };
            for port in [50011, 50012] {
                send(port, b"tun-silent");
                assert!(matches!(replies.recv_timeout(Duration::from_millis(6200)), Err(std::sync::mpsc::RecvTimeoutError::Timeout)));
            }
            let marker_tun = b"tun-next-flow";
            send(50013, marker_tun);
            let packet = replies.recv_timeout(Duration::from_millis(1200)).expect("new TUN flow uses the spare");
            let ip = parse_ip_packet(&packet).unwrap();
            let udp = parse_udp(&ip).unwrap();
            assert_eq!((ip.src, udp.src_port), (target.ip(), target.port()));
            assert_eq!((udp.dst_port, udp.payload), (50013, marker_tun.as_slice()));
            assert_eq!(echo.received(), vec![marker.to_vec(), marker_tun.to_vec()]);
            device.stop();
            let _ = std::fs::remove_dir_all(temp);
        }

        spare.stop().unwrap();
        first.stop().unwrap();
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn chained_ss_udp_rejected_by_the_hop_never_reaches_the_echo() {
    // The hop's ruleset REJECTs the datagram it is asked to relay. A kernel
    // that dialled the ss server directly (ignoring `dialer-proxy`) would reach
    // the echo, so this is the proof that the UDP association uses the chain.
    // (A positive chained case against this peer is impossible on loopback:
    // Mihomo's own loopback detector refuses to forward a datagram that came
    // from its own socks UDP listener to a local destination. The positive
    // chain is covered by the two controlled hops in tests/protocols.rs.)
    let ss_port = free_port();
    let hop_port = free_port();
    let listeners = listener(
        "shadowsocks",
        ss_port,
        &format!(", cipher: aes-256-gcm, password: \"{SS_PASSWORD}\""),
    );
    with_udp_peer_on(
        "ss-udp-chain-reject",
        &listeners,
        "MATCH,REJECT",
        Some(hop_port),
        |_mihomo, _| {
            let echo = UdpEcho::start();
            let (running, _) = start_kernel(&format!(
                "  - {{name: p0, type: ss, server: 127.0.0.1, port: {ss_port}, cipher: aes-256-gcm, password: \"{SS_PASSWORD}\", udp: true, dialer-proxy: hop}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {hop_port}}}\n"
            ));
            let (_control, relay) = udp_associate(running.proxy);
            let target: SocketAddr = format!("127.0.0.1:{}", echo.port).parse().unwrap();
            assert!(
                try_datagram(relay, target, b"must-be-rejected-at-the-hop").is_none(),
                "the hop rejects the datagram, so no reply may come back"
            );
            assert!(
                echo.received().is_empty(),
                "the echo must not be reached: the datagram went through the hop"
            );
        },
    );
}


#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn chained_trojan_udp_rejected_by_the_hop_never_reaches_the_echo() {
    // trojan UDP rides a TCP stream, so the chain is the hop's CONNECT. The
    // hop's ruleset REJECTs it; a kernel that dialled the trojan server
    // directly (ignoring `dialer-proxy`) would reach the echo.
    let tj_port = free_port();
    let hop_port = free_port();
    let listeners = listener(
        "trojan",
        tj_port,
        &format!(
            ", certificate: CERT, private-key: KEY, users: [{{password: \"{TROJAN_PASSWORD}\"}}]"
        ),
    );
    with_udp_peer_on(
        "trojan-udp-chain-reject",
        &listeners,
        "MATCH,REJECT",
        Some(hop_port),
        |_mihomo, _| {
            let echo = UdpEcho::start();
            let (running, _) = start_kernel(&format!(
                "  - {{name: p0, type: trojan, server: 127.0.0.1, port: {tj_port}, password: \"{TROJAN_PASSWORD}\", sni: localhost, skip-cert-verify: true, udp: true, dialer-proxy: hop}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {hop_port}}}\n"
            ));
            let (_control, relay) = udp_associate(running.proxy);
            let target: SocketAddr = format!("127.0.0.1:{}", echo.port).parse().unwrap();
            assert!(
                try_datagram(relay, target, b"must-be-rejected-at-the-hop").is_none(),
                "the hop rejects the trojan server connection, so no reply may come back"
            );
            assert!(
                echo.received().is_empty(),
                "the echo must not be reached: the trojan stream went through the hop"
            );
        },
    );
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn chained_anytls_udp_with_a_dead_hop_never_reaches_the_echo() {
    // The anytls UoT stream must ride the `dialer-proxy` hop like the TCP
    // path; a kernel that dialled the anytls listener directly would reach the
    // echo despite the dead hop. The hop port is closed, so the association
    // must fail and no reply may come back.
    let anytls_port = free_port();
    let dead_port = free_port();
    let listeners = listener(
        "anytls",
        anytls_port,
        &format!(
            ", certificate: CERT, private-key: KEY, users: {{user1: \"{ANYTLS_PASSWORD}\"}}"
        ),
    );
    with_udp_peer_on(
        "anytls-udp-dead-hop",
        &listeners,
        "MATCH,sink-direct",
        None,
        |_mihomo, _| {
            let echo = UdpEcho::start();
            let (running, _) = start_kernel(&format!(
                "  - {{name: p0, type: anytls, server: 127.0.0.1, port: {anytls_port}, password: \"{ANYTLS_PASSWORD}\", sni: localhost, skip-cert-verify: true, udp: true, dialer-proxy: hop}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {dead_port}}}\n"
            ));
            let (_control, relay) = udp_associate(running.proxy);
            let target: SocketAddr = format!("127.0.0.1:{}", echo.port).parse().unwrap();
            assert!(
                try_datagram(relay, target, b"must-not-bypass-the-dead-hop").is_none(),
                "the dead hop must fail the anytls UoT association, so no reply may come back"
            );
            assert!(
                echo.received().is_empty(),
                "the echo must not be reached: the anytls UoT stream went through the hop"
            );
        },
    );
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn chained_vmess_udp_with_a_dead_hop_never_reaches_the_echo() {
    // Same proof for vmess plain `command 2`: the vmess server connection must
    // go through the hop, never directly.
    let vmess_port = free_port();
    let dead_port = free_port();
    let listeners = vmess_listener(vmess_port, UUID, 0);
    with_udp_peer_on(
        "vmess-udp-dead-hop",
        &listeners,
        "MATCH,sink-direct",
        None,
        |_mihomo, _| {
            let echo = UdpEcho::start();
            let (running, _) = start_kernel(&format!(
                "  - {{name: p0, type: vmess, server: 127.0.0.1, port: {vmess_port}, uuid: {UUID}, alterId: 0, cipher: auto, udp: true, dialer-proxy: hop}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {dead_port}}}\n"
            ));
            let (_control, relay) = udp_associate(running.proxy);
            let target: SocketAddr = format!("127.0.0.1:{}", echo.port).parse().unwrap();
            assert!(
                try_datagram(relay, target, b"must-not-bypass-the-dead-hop").is_none(),
                "the dead hop must fail the vmess UDP association, so no reply may come back"
            );
            assert!(
                echo.received().is_empty(),
                "the echo must not be reached: the vmess connection went through the hop"
            );
        },
    );
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn dialer_proxy_chain_connects_through_both_hops_seen_by_mihomo() {
    // A is the exit: a Mihomo socks listener that requires credentials. B is a
    // recording SOCKS5 hop. The rule selects A with `dialer-proxy: B`, so the
    // kernel must ask B for A's server, authenticate to A through that tunnel,
    // and let A dial the sink. A regression that lets B dial the sink directly
    // would still deliver the marker, so the hop's recorded target is asserted.
    let a_port = free_port();
    let listeners = listener(
        "socks",
        a_port,
        &format!(", users: [{{username: {SOCKS_USER}, password: \"{SOCKS_PASSWORD}\"}}]"),
    );
    with_peer("dialer-proxy-two-hop", &listeners, |sink, _mihomo, _| {
        let hop = Socks5Hop::start();
        let proxies = format!(
            "  - {{name: p0, type: socks5, server: 127.0.0.1, port: {a_port}, username: {SOCKS_USER}, password: \"{SOCKS_PASSWORD}\", dialer-proxy: p1}}\n  - {{name: p1, type: socks5, server: 127.0.0.1, port: {}}}\n",
            hop.port
        );
        let (running, _) = start_kernel(&proxies);
        let marker = "marker-two-hop-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || {
                expect_marker("dialer-proxy-two-hop", sink, marker);
            },
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
        let targets = hop.targets();
        assert_eq!(
            targets,
            vec![format!("127.0.0.1:{a_port}")],
            "the hop must carry the connection to the exit server, not the sink"
        );
    });
}

// --- T9: VMess -----------------------------------------------------------

/// `listeners:` line for a VMess listener with one AEAD user.
fn vmess_listener(port: u16, uuid: &str, alter_id: u32) -> String {
    listener(
        "vmess",
        port,
        &format!(", users: [{{username: u, uuid: {uuid}, alterId: {alter_id}}}]"),
    )
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vmess_outbound_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    let listeners = vmess_listener(port, UUID, 0);
    // The origin waits for application data before responding.
    with_peer_rule("vmess", &listeners, "MATCH,DIRECT", |sink, _mihomo, _| {
        for (case, cipher, options) in [
            ("plain", "auto", ""),
            ("padding", "aes-128-gcm", ", global-padding: true"),
            ("length", "chacha20-poly1305", ", authenticated-length: true"),
            ("both-aes", "aes-128-gcm", ", global-padding: true, authenticated-length: true"),
            ("both-chacha", "chacha20-poly1305", ", global-padding: true, authenticated-length: true"),
        ] {
            let (running, _) = start_kernel(&format!(
                "  - {{name: p0, type: vmess, server: 127.0.0.1, port: {port}, uuid: {UUID}, alterId: 0, cipher: {cipher}{options}}}\n"
            ));
            let marker = format!("marker-vmess-{case}.");
            let (status, reply, _stream) = connect_keep(
                running.proxy,
                &format!("127.0.0.1:{}", sink.port),
                format!("{marker}\r\n\r\n").as_bytes(),
            );
            assert_eq!(status, "HTTP/1.1 200 Connection Established", "{case}");
            expect_marker("vmess", sink, &marker);
            assert!(reply.starts_with(b"HTTP/1.1 200"), "{case}: {reply:?}");
        }
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vmess_chacha20_poly1305_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    let listeners = vmess_listener(port, UUID, 0);
    with_peer("vmess-chacha20", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: vmess, server: 127.0.0.1, port: {port}, uuid: {UUID}, alterId: 0, cipher: chacha20-poly1305}}\n"
        ));
        let marker = "marker-vmess-chacha20-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("vmess-chacha20", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vmess_wrong_uuid_never_reaches_the_sink() {
    let port = free_port();
    let listeners = vmess_listener(port, UUID, 0);
    with_peer("vmess-wrong-uuid", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: vmess, server: 127.0.0.1, port: {port}, uuid: 00000000-0000-0000-0000-000000000000, alterId: 0, cipher: auto}}\n"
        ));
        let (status, _) = connect(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            b"must-not-arrive",
        );
        // The server can reject the request after the inbound handshake.
        assert!(status.contains("502") || status.contains("200"), "{status}");
        expect_not_reached("vmess-wrong-uuid", sink);
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vmess_domain_target_is_resolved_by_the_mihomo_side() {
    let port = free_port();
    let listeners = vmess_listener(port, UUID, 0);
    with_peer("vmess-domain", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: vmess, server: 127.0.0.1, port: {port}, uuid: {UUID}, alterId: 0, cipher: auto}}\n"
        ));
        let marker = "marker-vmess-domain-through-mihomo";
        // `localhost` is sent as a domain address type, so the peer resolves it.
        let status = connect_while(
            running.proxy,
            &format!("localhost:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("vmess-domain", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

// --- T9: Snell -----------------------------------------------------------

fn snell_listener(port: u16, version: u8, psk: &str, obfs: &str) -> String {
    listener(
        "snell",
        port,
        &format!(", psk: \"{psk}\", version: {version}{obfs}"),
    )
}

const SNELL_PSK: &str = "vlmpIPSyHH6f4S8WVPdRIHIlzmB+GIRfoH3aNJ/t9Gg=";

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn snell_v1_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    let listeners = snell_listener(port, 1, SNELL_PSK, "");
    with_peer("snell-v1", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: snell, server: 127.0.0.1, port: {port}, psk: \"{SNELL_PSK}\", version: 1}}\n"
        ));
        let marker = "marker-snell-v1-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("snell-v1", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn snell_v2_reaches_the_receiving_side_through_mihomo() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let port = free_port();
    let listeners = snell_listener(port, 2, SNELL_PSK, "");
    with_peer_rule("snell-v2", &listeners, "MATCH,DIRECT", |_, _, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: snell, server: 127.0.0.1, port: {port}, psk: \"{SNELL_PSK}\", version: 2}}\n"
        ));
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                const REQUEST: &[u8] = b"snell v2 client-first request";
                const TRAILER: &[u8] = b"response after client FIN";
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let target = listener.local_addr().unwrap().to_string();
                let origin = async {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut request = [0; REQUEST.len()];
                    stream.read_exact(&mut request).await.unwrap();
                    assert_eq!(request, REQUEST);
                    stream.write_all(REQUEST).await.unwrap();
                    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
                    stream.write_all(TRAILER).await.unwrap();
                    stream.shutdown().await.unwrap();
                };
                let client = async {
                    let (mut stream, status) = common::http_connect(running.proxy, &target).await.unwrap();
                    assert_eq!(status, "HTTP/1.1 200 Connection Established");
                    stream.write_all(REQUEST).await.unwrap();
                    let mut response = [0; REQUEST.len()];
                    stream.read_exact(&mut response).await.unwrap();
                    assert_eq!(response, REQUEST);
                    stream.shutdown().await.unwrap();
                    let mut trailing = Vec::new();
                    stream.read_to_end(&mut trailing).await.unwrap();
                    assert_eq!(trailing, TRAILER);
                };
                tokio::time::timeout(Duration::from_secs(5), async {
                    tokio::join!(origin, client);
                })
                .await
                .expect("Snell v2 echo and half-close timed out");
            });
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn snell_v3_with_http_obfs_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    let listeners = snell_listener(port, 3, SNELL_PSK, ", obfs-opts: {mode: http, host: bing.com}");
    with_peer("snell-v3-obfs", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: snell, server: 127.0.0.1, port: {port}, psk: \"{SNELL_PSK}\", version: 3, obfs-opts: {{mode: http, host: bing.com}}}}\n"
        ));
        let marker = "marker-snell-v3-obfs-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("snell-v3-obfs", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn snell_wrong_psk_never_reaches_the_sink() {
    let port = free_port();
    let listeners = snell_listener(port, 2, SNELL_PSK, "");
    with_peer("snell-wrong-psk", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: snell, server: 127.0.0.1, port: {port}, psk: wrong-psk, version: 2}}\n"
        ));
        let (status, _) = connect(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            b"must-not-arrive",
        );
        assert!(status.contains("502") || status.contains("200"), "{status}");
        expect_not_reached("snell-wrong-psk", sink);
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vmess_over_websocket_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    let clear_port = free_port();
    let mut listeners = listener(
        "vmess",
        port,
        &format!(
            ", users: [{{username: u, uuid: {UUID}, alterId: 0}}], ws-path: /vm, certificate: CERT, private-key: KEY"
        ),
    );
    listeners.push_str(&listener(
        "vmess",
        clear_port,
        &format!(", users: [{{username: u, uuid: {UUID}, alterId: 0}}], ws-path: /vm"),
    ).replacen("name: in-vmess", "name: clear-vmess", 1));
    with_peer("vmess-ws", &listeners, |sink, _mihomo, _| {
        let tls = format!("tls: true, skip-cert-verify: true, reality-opts: {WS_REALITY_OPTIONS}");
        for (port, security, marker) in [
            (port, tls.as_str(), "marker-vmess-wss"),
            (clear_port, "tls: false", "marker-vmess-clear-ws"),
        ] {
            let (running, _) = start_kernel(&format!(
                "  - {{name: p0, type: vmess, server: 127.0.0.1, port: {port}, uuid: {UUID}, alterId: 0, cipher: auto, {security}, network: ws, ws-opts: {{path: /vm, max-early-data: 21, early-data-header-name: Sec-WebSocket-Protocol}}}}\n"
            ));
            let status = connect_while(
                running.proxy,
                &format!("127.0.0.1:{}", sink.port),
                marker.as_bytes(),
                || expect_marker("vmess-ws", sink, marker),
            );
            assert_eq!(status, "HTTP/1.1 200 Connection Established");
        }
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn grpc_carries_tcp_and_udp_through_mihomo_and_honors_pool_limits() {
    let (trojan, vless, vmess) = (free_port(), free_port(), free_port());
    let listeners = format!(
        "{}{}{}",
        listener("trojan", trojan, &format!(", certificate: CERT, private-key: KEY, grpc-service-name: GunService, users: [{{password: '{TROJAN_PASSWORD}'}}]")),
        listener("vless", vless, &format!(", certificate: CERT, private-key: KEY, grpc-service-name: /custom/path, users: [{{username: u, uuid: {UUID}}}]")),
        listener("vmess", vmess, &format!(", grpc-service-name: vmess, users: [{{username: u, uuid: {UUID}, alterId: 0}}]")),
    );
    // The UDP echo uses a different destination from the TCP sink.
    let echo = UdpEcho::start();
    let rule = format!("DST-PORT,{},DIRECT\n  - MATCH,sink-http", echo.port);
    with_peer_rule("grpc", &listeners, &rule, |sink, _mihomo, _| {
        for (kind, port, credentials, options, carriers) in [
            ("trojan", trojan, format!("password: '{TROJAN_PASSWORD}', sni: localhost, skip-cert-verify: true"), "", 1),
            ("vless", vless, format!("uuid: {UUID}, tls: true, sni: localhost, skip-cert-verify: true"), ", grpc-opts: {grpc-service-name: /custom/path, grpc-user-agent: billow-fixture, max-connections: 2, min-streams: 1}", 2),
            ("vmess", vmess, format!("uuid: {UUID}, alterId: 0, cipher: auto"), ", grpc-opts: {grpc-service-name: vmess, max-streams: 1}", 2),
        ] {
            let hop = Socks5Hop::start();
            let (running, _) = start_kernel(&format!(
                "  - {{name: p0, type: {kind}, server: 127.0.0.1, port: {port}, {credentials}, udp: true, network: grpc, dialer-proxy: hop{options}}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {}}}\n",
                hop.port,
            ));
            let marker = format!("marker-grpc-{kind}\r\n\r\n");
            let (status, back, stream) = connect_keep(running.proxy, &format!("127.0.0.1:{}", sink.port), marker.as_bytes());
            assert_eq!(status, "HTTP/1.1 200 Connection Established", "{kind}");
            expect_marker("grpc", sink, marker.trim());
            assert!(!back.is_empty(), "{kind}: missing TCP response");
            let (_control, relay) = udp_associate(running.proxy);
            let target = SocketAddr::from(([127, 0, 0, 1], echo.port));
            send_datagrams(relay, target, &[marker.as_bytes(), b"second-udp"]);
            assert_eq!(hop.targets(), vec![format!("127.0.0.1:{port}"); carriers], "{kind}");
            close_gracefully(stream.unwrap());
        }
        let (wrong_path, _) = start_kernel(&format!(
            "  - {{name: p0, type: vmess, server: 127.0.0.1, port: {vmess}, uuid: {UUID}, alterId: 0, cipher: auto, network: grpc, grpc-opts: {{grpc-service-name: other}}}}\n"
        ));
        let marker = "wrong-grpc-service";
        let (status, reply, stream) = connect_keep(
            wrong_path.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
        assert!(reply.is_empty(), "{reply:?}");
        let closed = stream.unwrap().read(&mut [0]);
        assert!(
            matches!(closed, Ok(0))
                || closed.as_ref().is_err_and(|err| err.kind() == std::io::ErrorKind::ConnectionReset),
            "the rejected gRPC stream closed after CONNECT: {closed:?}"
        );
        assert!(!sink.wait_marker(marker, Duration::from_millis(200)));
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vmess_over_mkcp_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    let anytls_port = free_port();
    let seed = "vmess-mkcp-seed";
    let listeners = listener(
        "vmess",
        port,
        &format!(
            ", users: [{{username: u, uuid: {UUID}, alterId: 0}}], mkcp-config: {{enable: true, seed: \"{seed}\", header: srtp}}"
        ),
    );
    let echo = UdpEcho::start();
    let destination = SocketAddr::from(([127, 0, 0, 1], echo.port));
    let rule = format!("DST-PORT,{},DIRECT\n  - DST-PORT,{anytls_port},DIRECT\n  - MATCH,sink-http", echo.port);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    with_quic_peer_rule("vmess-mkcp", &listeners, &rule, |sink, _mihomo| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: vmess, server: 127.0.0.1, port: {port}, uuid: {UUID}, alterId: 0, cipher: auto, network: mkcp, mkcp-opts: {{seed: \"{seed}\", header: srtp}}}}\n"
        ));
        let marker = "marker-vmess-mkcp-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("vmess-mkcp", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");

        let hop = runtime.block_on(common::UdpHop::start(SocketAddr::from(([127, 0, 0, 1], port))));
        // The advertised server is an unused port. Only the SOCKS relay can
        // reach Mihomo, so forwarding directly cannot satisfy this case.
        let advertised = hop.advertised.port();
        let config = format!(
            "  - {{name: p0, type: vmess, server: 127.0.0.1, port: {advertised}, uuid: {UUID}, alterId: 0, cipher: auto, udp: true, network: mkcp, mkcp-opts: {{seed: '{seed}', header: srtp}}, dialer-proxy: via}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\nproxy-groups:\n  - {{name: via, type: select, proxies: [hop]}}\n",
            hop.address.port()
        );
        let (running, _yaml) = start_kernel(&config);
        let sink_addr = format!("127.0.0.1:{}", sink.port);
        let marker = "marker-vmess-mkcp-via-udp";
        let (status, back) = connect(running.proxy, &sink_addr, format!("{marker}\r\n\r\n").as_bytes());
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
        expect_marker("vmess-mkcp-via-udp", sink, marker);
        assert!(!back.is_empty());
        let (_control, relay) = udp_associate(running.proxy);
        assert_eq!(try_datagram(relay, destination, marker.as_bytes()).as_deref(), Some(marker.as_bytes()));
        assert_eq!(hop.associations.load(Ordering::Relaxed), 2);
        hop.assert_no_direct_datagrams();

        // Even an application TCP connection requires a UDP-capable group
        // for mKCP's carrier.
        let disabled = config.replace("proxies: [hop]}", "proxies: [hop], disable-udp: true}");
        let (blocked, _) = start_kernel(&disabled);
        let (status, _) = connect(blocked.proxy, &sink_addr, b"mkcp-disabled-must-not-arrive");
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        assert_eq!(hop.associations.load(Ordering::Relaxed), 2);
        assert!(!sink.wait_marker("mkcp-disabled-must-not-arrive", Duration::from_millis(200)));

        hop.refuse_next.store(true, Ordering::Relaxed);
        let (status, _) = connect(running.proxy, &sink_addr, b"mkcp-refused-must-not-arrive");
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        assert_eq!(hop.refusals.load(Ordering::Relaxed), 1);
        assert_eq!(hop.associations.load(Ordering::Relaxed), 2);
        hop.assert_no_direct_datagrams();

        #[cfg(feature = "device-vpn")]
        {
            drop(_control);
            drop(running);
            verify_tun_udp_chain(&_yaml, destination);
            assert_eq!(hop.associations.load(Ordering::Relaxed), 3);
        }

        // A separate peer forwards AnyTLS packets to the mKCP listener so
        // Mihomo's loopback detector sees two independent proxies.
        let anytls = listener(
            "anytls",
            anytls_port,
            &format!(", certificate: CERT, private-key: KEY, users: {{user: '{ANYTLS_PASSWORD}'}}"),
        );
        let _anytls_peer = start_mihomo_quic(
            mihomo_bin().unwrap(),
            cert_dir().unwrap(),
            sink.port,
            &anytls,
            "MATCH,DIRECT",
        )
        .expect("AnyTLS peer");
        let outer = Socks5Hop::start();
        let (nested, _) = start_kernel(&format!(
            "  - {{name: p0, type: vmess, server: 127.0.0.1, port: {port}, uuid: {UUID}, alterId: 0, cipher: auto, udp: true, network: mkcp, mkcp-opts: {{seed: '{seed}', header: srtp}}, dialer-proxy: at}}\n  - {{name: at, type: anytls, server: 127.0.0.1, port: {anytls_port}, password: '{ANYTLS_PASSWORD}', udp: true, skip-cert-verify: true, disable-reuse: true, dialer-proxy: outer}}\n  - {{name: outer, type: socks5, server: 127.0.0.1, port: {}}}\n",
            outer.port
        ));
        let marker = "mkcp-via-anytls-and-socks";
        let (status, back) = connect(nested.proxy, &sink_addr, format!("{marker}\r\n\r\n").as_bytes());
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
        expect_marker("mkcp-via-anytls-and-socks", sink, marker);
        assert!(!back.is_empty());
        let (_control, relay) = udp_associate(nested.proxy);
        assert_eq!(try_datagram(relay, destination, marker.as_bytes()).as_deref(), Some(marker.as_bytes()));
        assert_eq!(outer.targets(), vec![format!("127.0.0.1:{anytls_port}"); 2]);

        // Reverse the two protocols to exercise mKCP as a stream dialer.
        let before = hop.associations.load(Ordering::Relaxed);
        let (reversed, _) = start_kernel(&format!(
            "  - {{name: p0, type: anytls, server: 127.0.0.1, port: {anytls_port}, password: '{ANYTLS_PASSWORD}', udp: true, skip-cert-verify: true, disable-reuse: true, dialer-proxy: vm}}\n  - {{name: vm, type: vmess, server: 127.0.0.1, port: {advertised}, uuid: {UUID}, alterId: 0, cipher: auto, udp: true, network: mkcp, mkcp-opts: {{seed: '{seed}', header: srtp}}, dialer-proxy: hop}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\n",
            hop.address.port()
        ));
        let marker = "anytls-via-mkcp-and-socks";
        let (status, back) = connect(reversed.proxy, &sink_addr, format!("{marker}\r\n\r\n").as_bytes());
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
        expect_marker("anytls-via-mkcp-and-socks", sink, marker);
        assert!(!back.is_empty());
        let (_control, relay) = udp_associate(reversed.proxy);
        assert_eq!(try_datagram(relay, destination, marker.as_bytes()).as_deref(), Some(marker.as_bytes()));
        assert_eq!(hop.associations.load(Ordering::Relaxed), before + 2);
        hop.assert_no_direct_datagrams();
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vmess_over_mekya_reaches_the_receiving_side_through_mihomo() {
    let reserved = std::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)).unwrap();
    let port = reserved.local_addr().unwrap().port();
    let plain_listener = std::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)).unwrap();
    let plain = plain_listener.local_addr().unwrap();
    drop(reserved);
    drop(plain_listener);
    let settings = format!(
        ", users: [{{username: u, uuid: {UUID}, alterId: 0}}], mekya-config: {{enable: true, max-write-duration-ms: 20}}"
    );
    let tls = listener("vmess", port, &format!("{settings}, certificate: CERT, private-key: KEY"));
    let cleartext = listener("vmess", plain.port(), &settings).replace("in-vmess", "mekya-cleartext");
    let listeners = format!("{tls}{cleartext}").replace("listen: 127.0.0.1", "listen: '::1'");
    with_quic_peer_rule("vmess-mekya", &listeners, "MATCH,DIRECT", |_, _| {
        let certs = cert_dir().unwrap();
        let front = http_transports::Front::mekya_http1(&certs, plain);
        let h2_front = http_transports::Front::mekya_http2(&certs, plain);
        let first = Socks5Hop::start();
        let outer = Socks5Hop::start();
        let second = Socks5Hop::start();
        let unavailable = free_port();
        const TRANSFER_SIZE: usize = 96 * 1024 + 1;
        let payload: Vec<u8> = (0..TRANSFER_SIZE).map(|i| (i % 251) as u8).collect();
        let udp = UdpEcho::start();
        for (case, server, port, alpn, pool, repetitions) in [
            ("h2", "::1", port, "[h2]", 0, 1),
            ("explicit-http1", "::1", port, "[http/1.1]", 0, 1),
            ("fallback-http1", "127.0.0.1", front.port, "[]", 0, 1),
            ("h2-pooled", "127.0.0.1", h2_front.port, "[]", 2, 3),
        ] {
            let chain = if case == "h2-pooled" { ", dialer-proxy: hop" } else { "" };
            let mut config = format!(
                "  - {{name: p0, type: vmess, server: '{server}', port: {port}, uuid: {UUID}, alterId: 0, cipher: auto, udp: true, tls: true, skip-cert-verify: true, alpn: {alpn}, network: mekya, mekya-opts: {{h2-pool-size: {pool}}}{chain}}}\n"
            );
            if !chain.is_empty() {
                config.push_str(&format!(
                    "  - {{name: first, type: socks5, server: 127.0.0.1, port: {}, dialer-proxy: outer}}\n  - {{name: outer, type: socks5, server: 127.0.0.1, port: {}}}\n  - {{name: second, type: socks5, server: 127.0.0.1, port: {}}}\n  - {{name: unavailable, type: socks5, server: 127.0.0.1, port: {unavailable}}}\nproxy-groups:\n  - {{name: hop, type: select, proxies: [first, second, unavailable]}}\n",
                    first.port, outer.port, second.port,
                ));
            }
            let (running, _yaml) = start_kernel(&config);
            for round in 0..repetitions {
                if !chain.is_empty() && round > 0 {
                    let member = if round == 1 { "second" } else { "first" };
                    assert!(running.kernel().select_group("hop", member).unwrap());
                }
                let echo = common::bind_loopback();
                let target = echo.local_addr().unwrap().to_string();
                let origin = std::thread::spawn(move || {
                    let (mut stream, _) = echo.accept().unwrap();
                    stream.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
                    stream.set_write_timeout(Some(Duration::from_secs(8))).unwrap();
                    let mut buffer = [0; 16 * 1024];
                    let mut received = 0;
                    while received < TRANSFER_SIZE {
                        let read = stream.read(&mut buffer).unwrap();
                        assert_ne!(read, 0);
                        received += read;
                        stream.write_all(&buffer[..read]).unwrap();
                    }
                    received
                });
                let (status, prefix, stream) = connect_keep(running.proxy, &target, &payload);
                assert_eq!(status, "HTTP/1.1 200 Connection Established", "{case}");
                let mut stream = stream.unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
                let mut response = vec![0; payload.len()];
                response[..prefix.len()].copy_from_slice(&prefix);
                stream.read_exact(&mut response[prefix.len()..]).expect(case);
                assert_eq!(response, payload, "{case}");
                assert_eq!(origin.join().unwrap(), payload.len());
                close_gracefully(stream);

                let (_control, relay) = udp_associate(running.proxy);
                let destination = ([127, 0, 0, 1], udp.port).into();
                assert_eq!(
                    try_datagram(relay, destination, case.as_bytes()).as_deref(),
                    Some(case.as_bytes()),
                    "{case}",
                );
                if !chain.is_empty() {
                    assert_eq!(first.targets().len(), 2);
                    assert_eq!(outer.targets().len(), 2);
                    assert_eq!(second.targets().len(), if round == 0 { 0 } else { 2 });
                }
            }
            if !chain.is_empty() {
                assert!(running.kernel().select_group("hop", "unavailable").unwrap());
                let destination = SocketAddr::from(([127, 0, 0, 1], udp.port));
                let (status, _) = connect(running.proxy, &destination.to_string(), &[]);
                assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
                let (_control, relay) = udp_associate(running.proxy);
                let marker = b"mekya-must-not-bypass-dialer";
                assert!(try_datagram(relay, destination, marker).is_none());
                assert!(!udp.received().iter().any(|packet| packet == marker));

                let exit = format!("127.0.0.1:{}", h2_front.port);
                let first_addr = format!("127.0.0.1:{}", first.port);
                assert_eq!(h2_front.opened_carriers(), 4);
                assert_eq!(first.targets(), vec![exit.clone(); 2]);
                assert_eq!(second.targets(), vec![exit.clone(); 2]);
                assert_eq!(outer.targets(), vec![first_addr.clone(); 2]);
                #[cfg(feature = "device-vpn")]
                {
                    drop(running);
                    verify_tun_udp_chain(&_yaml, destination);
                    let first = first.targets();
                    let outer = outer.targets();
                    assert!((3..=4).contains(&first.len()));
                    assert_eq!(outer.len(), first.len());
                    assert_eq!(first, vec![exit; first.len()]);
                    assert_eq!(outer, vec![first_addr; outer.len()]);
                }
            }
        }
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vmess_over_tlsmirror_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    let camo = free_port();
    // 32 bytes: b"0123456789abcdef0123456789abcdef".
    let primary_key = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    let listeners = format!(
        "{}{}",
        anytls_camouflage_listener(camo),
        listener(
            "vmess",
            port,
            &format!(
                ", users: [{{username: u, uuid: {UUID}, alterId: 0}}], tlsmirror-config: {{primary-key: \"{primary_key}\", dest: \"127.0.0.1:{camo}\", proxy: DIRECT}}"
            ),
        )
    );
    with_peer("vmess-tlsmirror", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: vmess, server: 127.0.0.1, port: {port}, uuid: {UUID}, alterId: 0, cipher: auto, tls: true, skip-cert-verify: true, sni: localhost, tlsmirror-opts: {{primary-key: \"{primary_key}\"}}}}\n"
        ));
        let marker = "marker-vmess-tlsmirror-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("vmess-tlsmirror", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

// --- T9: TrustTunnel -----------------------------------------------------

/// Send one SOCKS5 UDP datagram whose destination is a domain name (ATYP
/// `0x03`) and return the address the reply header named.
fn send_domain_datagram(relay: SocketAddr, host: &str, port: u16, payload: &[u8]) -> SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut packet = vec![0u8, 0u8, 0u8, 0x03, u8::try_from(host.len()).expect("short name")];
    packet.extend_from_slice(host.as_bytes());
    packet.extend_from_slice(&port.to_be_bytes());
    packet.extend_from_slice(payload);
    socket.send_to(&packet, relay).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buffer = [0u8; 65535];
    let (read, _) = socket
        .recv_from(&mut buffer)
        .expect("no UDP reply through the kernel");
    let (from, _) = parse_udp_reply(&buffer[..read]);
    from
}

fn trusttunnel_listener(port: u16) -> String {
    listener(
        "trusttunnel",
        port,
        &format!(
            ", users: [{{username: {SOCKS_USER}, password: \"{SOCKS_PASSWORD}\"}}], certificate: CERT, private-key: KEY, network: [tcp]"
        ),
    )
}

/// T33: the same listener with the `_udp2` packet stream enabled.
fn trusttunnel_udp_listener(port: u16) -> String {
    listener(
        "trusttunnel",
        port,
        &format!(
            ", users: [{{username: {SOCKS_USER}, password: \"{SOCKS_PASSWORD}\"}}], certificate: CERT, private-key: KEY, network: [tcp, udp]"
        ),
    )
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn trusttunnel_outbound_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    let listeners = trusttunnel_listener(port);
    with_peer("trusttunnel", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: trusttunnel, server: 127.0.0.1, port: {port}, username: {SOCKS_USER}, password: \"{SOCKS_PASSWORD}\", skip-cert-verify: true}}\n"
        ));
        let marker = "marker-trusttunnel-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("trusttunnel", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn trusttunnel_udp_reaches_the_echo_through_mihomo() {
    // The pinned listener's `network: [tcp, udp]` serves `_udp2`; the kernel's
    // SOCKS5 UDP ASSOCIATE forwards each datagram through the framed packet
    // stream of the trusttunnel outbound.
    let port = free_port();
    let listeners = trusttunnel_udp_listener(port);
    with_udp_peer("trusttunnel-udp", &listeners, |_mihomo, _| {
        let echo = UdpEcho::start();
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: trusttunnel, server: 127.0.0.1, port: {port}, username: {SOCKS_USER}, password: \"{SOCKS_PASSWORD}\", skip-cert-verify: true, udp: true}}\n"
        ));
        let (_control, relay) = udp_associate(running.proxy);
        let target: SocketAddr = format!("127.0.0.1:{}", echo.port).parse().unwrap();
        let payload = b"marker-trusttunnel-udp-through-mihomo";
        send_datagram(relay, target, payload);
        assert_eq!(
            echo.received(),
            vec![payload.to_vec()],
            "the UDP echo must receive the datagram through the trusttunnel listener"
        );
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn trusttunnel_udp_domain_destination_uses_the_session_resolver() {
    // T33-A2: the `_udp2` record can only carry an IP, so the mixed inbound
    // resolves a SOCKS5 UDP domain destination through the session `hosts`
    // table and the proxy's `ip-version` before the transport frames it. The
    // name exists only in `hosts`, and the v6 address is listed first, so a
    // system-resolver fallback or a missing `ip-version` filter would fail:
    // only `hosts` + `ip-version: ipv4` reaches the IPv4 echo.
    let port = free_port();
    let listeners = trusttunnel_udp_listener(port);
    with_udp_peer("trusttunnel-udp-domain", &listeners, |_mihomo, _| {
        let echo = UdpEcho::start();
        let proxy_port = free_port();
        let yaml = format!(
            "mixed-port: {proxy_port}\nlog-level: warn\nhosts:\n  t33-probe.test: ['::1', '127.0.0.1']\nproxies:\n  - {{name: p0, type: trusttunnel, server: 127.0.0.1, port: {port}, username: {SOCKS_USER}, password: \"{SOCKS_PASSWORD}\", skip-cert-verify: true, udp: true, ip-version: ipv4}}\nrules:\n  - 'MATCH,p0'\n"
        );
        let (kernel, _) = Kernel::start_from_yaml(&yaml, None, Limits::default())
            .expect("kernel starts with hosts");
        let running = Running {
            proxy: kernel.listen_addr(),
            kernel: Some(kernel),
        };
        let (_control, relay) = udp_associate(running.proxy);
        let payload = b"marker-trusttunnel-udp-domain-through-mihomo";
        let from = send_domain_datagram(relay, "t33-probe.test", echo.port, payload);
        assert_eq!(
            from,
            SocketAddr::from(([127, 0, 0, 1], echo.port)),
            "the reply source must be the hosts-resolved IPv4 address"
        );
        assert_eq!(
            echo.received(),
            vec![payload.to_vec()],
            "the UDP echo must receive the datagram for the domain destination"
        );
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn trusttunnel_wrong_password_never_reaches_the_sink() {    let port = free_port();
    let listeners = trusttunnel_listener(port);
    with_peer("trusttunnel-wrong-password", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: trusttunnel, server: 127.0.0.1, port: {port}, username: {SOCKS_USER}, password: wrong, skip-cert-verify: true}}\n"
        ));
        let (status, _) = connect(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            b"must-not-arrive",
        );
        assert!(status.contains("502"), "{status}");
        expect_not_reached("trusttunnel-wrong-password", sink);
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vmess_cipher_none_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    let listeners = vmess_listener(port, UUID, 0);
    with_peer("vmess-none", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: vmess, server: 127.0.0.1, port: {port}, uuid: {UUID}, alterId: 0, cipher: none}}\n"
        ));
        let marker = "marker-vmess-none-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("vmess-none", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn trusttunnel_domain_target_is_resolved_by_the_mihomo_side() {
    let port = free_port();
    let listeners = trusttunnel_listener(port);
    with_peer("trusttunnel-domain", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: trusttunnel, server: 127.0.0.1, port: {port}, username: {SOCKS_USER}, password: \"{SOCKS_PASSWORD}\", skip-cert-verify: true}}\n"
        ));
        let marker = "marker-trusttunnel-domain-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("localhost:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("trusttunnel-domain", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

// ---------------------------------------------------------------------------
// QUIC families: Mihomo's TUIC listener is UDP-only, so the readiness check
// cannot probe it with a TCP connect. The process is given a short start-up
// window instead, and a failure to reach the sink prints the peer log.
// ---------------------------------------------------------------------------

fn start_mihomo_quic(
    bin: PathBuf,
    certs: PathBuf,
    sink_port: u16,
    listeners: &str,
    rule: &str,
) -> Option<Mihomo> {
    let dir = std::env::temp_dir().join(format!(
        "billow-peers-quic-{}-{}",
        std::process::id(),
        free_port()
    ));
    std::fs::create_dir_all(&dir).ok()?;
    std::fs::copy(certs.join("cert.pem"), dir.join("cert.pem")).ok()?;
    std::fs::copy(certs.join("key.pem"), dir.join("key.pem")).ok()?;
    let listeners = listeners
        .replace("CERT", "cert.pem")
        .replace("KEY", "key.pem");
    let config = format!(
        "mixed-port: {}\nlog-level: debug\nproxies:\n  - {{name: sink-http, type: http, server: 127.0.0.1, port: {sink_port}}}\n  - {{name: sink-direct, type: direct}}\nrules:\n  - {rule}\nlisteners:\n{listeners}",
        free_port()
    );
    std::fs::write(dir.join("config.yaml"), &config).ok()?;
    let stdout = std::fs::File::create(dir.join("mihomo.log")).ok()?;
    let stderr = stdout.try_clone().ok()?;
    let mut child = Command::new(bin)
        .arg("-d")
        .arg(&dir)
        .arg("-f")
        .arg(dir.join("config.yaml"))
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .spawn()
        .ok()?;
    for _ in 0..60 {
        if let Ok(Some(status)) = child.try_wait() {
            panic!("Mihomo exited during QUIC start-up: {status}");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Some(Mihomo { child, dir, config })
}

fn with_quic_peer<F>(test: &str, listeners: &str, body: F)
where
    F: FnOnce(&Sink, &Mihomo),
{
    with_quic_peer_rule(test, listeners, "MATCH,sink-http", body)
}

fn with_quic_peer_rule<F>(test: &str, listeners: &str, rule: &str, body: F)
where
    F: FnOnce(&Sink, &Mihomo),
{
    static SERIAL: Mutex<()> = Mutex::new(());
    let _serial = SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    install_kernel_log();
    let Some(bin) = mihomo_bin() else {
        skip(test, "set KC_MIHOMO_BIN to the pinned Mihomo binary");
        return;
    };
    let Some(certs) = cert_dir() else {
        skip(test, "provide the openssl CLI or KC_CERT_DIR with cert.pem/key.pem");
        return;
    };
    let sink = Sink::start();
    let Some(mihomo) = start_mihomo_quic(bin, certs, sink.port, listeners, rule) else {
        panic!("{test}: Mihomo did not start");
    };
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(&sink, &mihomo)));
    if let Err(panic) = outcome {
        eprintln!(
            "--- {test}: sink port {} ---\nconfig ---\n{}\n--- peer log ---\n{}",
            sink.port,
            mihomo.config,
            mihomo.log()
        );
        std::panic::resume_unwind(panic);
    }
}

/// A QUIC listener (hysteria2) is UDP-only, so `start_mihomo`'s TCP readiness
/// probe cannot see it; this waits the fixed QUIC start-up instead and routes
/// datagrams DIRECT to a UDP echo.
fn with_udp_quic_peer<F>(test: &str, listeners: &str, body: F)
where
    F: FnOnce(&Mihomo, &[u16]),
{
    static SERIAL: Mutex<()> = Mutex::new(());
    let _serial = SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    install_kernel_log();
    let Some(bin) = mihomo_bin() else {
        skip(test, "set KC_MIHOMO_BIN to the pinned Mihomo binary");
        return;
    };
    let Some(certs) = cert_dir() else {
        skip(test, "provide the openssl CLI or KC_CERT_DIR with cert.pem/key.pem");
        return;
    };
    let sink = Sink::start();
    let Some(mihomo) = start_mihomo_quic(bin, certs, sink.port, listeners, "MATCH,sink-direct")
    else {
        panic!("{test}: Mihomo did not start");
    };
    let ports = listener_ports(
        &listeners
            .replace("CERT", "cert.pem")
            .replace("KEY", "key.pem"),
    );
    // The QUIC socket binds after the Go listener starts; give it a little
    // longer than the TCP probe used by the other helpers.
    std::thread::sleep(Duration::from_millis(500));
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        body(&mihomo, &ports)
    }));
    if let Err(panic) = outcome {
        eprintln!(
            "--- {test}: peer config ---\n{}\n--- peer log ---\n{}",
            mihomo.config,
            mihomo.log()
        );
        std::panic::resume_unwind(panic);
    }
}

const TUIC_UUID: &str = "9d0cb9d0-964f-4ef6-897d-6c6b3ccf9e68";
const TUIC_PASSWORD: &str = "tuic-listener-secret";

/// Send concurrently before reading either reply, so two associations sharing
/// the carrier must each receive their own source and payload.
fn udp_exchange_associations(target: SocketAddr, cases: &[(&std::net::UdpSocket, SocketAddr, &[u8])]) {
    let SocketAddr::V4(target_v4) = target else { unreachable!() };
    for (socket, relay, payload) in cases {
        let mut frame = vec![0, 0, 0, 1];
        frame.extend_from_slice(&target_v4.ip().octets());
        frame.extend_from_slice(&target.port().to_be_bytes());
        frame.extend_from_slice(payload);
        socket.send_to(&frame, relay).unwrap();
    }
    let mut buffer = [0u8; 65535];
    for (socket, _, payload) in cases {
        socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let (read, _) = socket.recv_from(&mut buffer).expect("UDP association reply");
        let (source, offset) = parse_udp_reply(&buffer[..read]);
        assert_eq!(source, target);
        assert_eq!(&buffer[offset..read], *payload);
    }
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn tuic_tcp_and_udp_modes_reach_mihomo() {
    let v5 = free_port();
    let v4 = free_port();
    let listeners = format!(
        "  - {{name: tuic-v5, type: tuic, listen: 127.0.0.1, port: {v5}, certificate: CERT, private-key: KEY, users: {{{TUIC_UUID}: '{TUIC_PASSWORD}'}}}}
  - {{name: tuic-v4, type: tuic, listen: 127.0.0.1, port: {v4}, certificate: CERT, private-key: KEY, token: ['legacy-tuic-token']}}
"
    );
    with_udp_quic_peer("tuic-tcp-udp", &listeners, |_mihomo, ports| {
        let sink = Sink::start();
        let rejected = Sink::start();
        let echo = UdpEcho::start();
        let target = SocketAddr::from(([127, 0, 0, 1], echo.port));
        let fragmented = (0..3000u32).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let large_stream = vec![0xa5; 8192];
        for (port, auth, wrong_auth) in [
            (
                ports[0],
                format!("uuid: {TUIC_UUID}, password: '{TUIC_PASSWORD}'"),
                format!("uuid: {TUIC_UUID}, password: wrong-password"),
            ),
            (
                ports[1],
                "token: legacy-tuic-token".to_string(),
                "token: wrong-token".to_string(),
            ),
        ] {
            let start = |auth: &str, options: &str| {
                start_kernel(&format!(
                    "  - {{name: p0, type: tuic, server: 127.0.0.1, port: {port}, {auth}, skip-cert-verify: true, {options}}}
"
                )).0
            };
            let tcp_target = format!("127.0.0.1:{}", sink.port);
            let wrong = start(&wrong_auth, "udp-relay-mode: native");
            let _ = connect(wrong.proxy, &format!("127.0.0.1:{}", rejected.port), b"must-not-arrive");
            expect_not_reached("tuic-wrong-credentials", &rejected);
            assert_eq!(rejected.accepted.load(Ordering::Relaxed), 0, "{wrong_auth}");
            drop(wrong);

            for mode in [
                "udp-relay-mode: native, max-datagram-frame-size: 1400",
                "udp-relay-mode: quic",
                "udp-over-stream: true",
                "udp-over-stream: true, udp-over-stream-version: 2",
            ] {
                let running = start(&auth, mode);
                let marker = format!("tuic-{port}-{mode}");
                if mode.contains("native") {
                    let payload = format!("{marker}\r\n\r\n");
                    let status = connect_while(running.proxy, &tcp_target, payload.as_bytes(), || {
                        expect_marker("tuic", &sink, &marker);
                    });
                    assert_eq!(status, "HTTP/1.1 200 Connection Established");
                }
                let (first_control, first_relay) = udp_associate(running.proxy);
                let (_second_control, second_relay) = udp_associate(running.proxy);
                let first = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                let second = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                let payload = if mode.contains("quic") {
                    large_stream.as_slice()
                } else if mode.contains("native") && port == v5 {
                    fragmented.as_slice()
                } else {
                    b"first TUIC association"
                };
                udp_exchange_associations(target, &[
                    (&first, first_relay, payload),
                    (&second, second_relay, b"second TUIC association"),
                ]);
                close_gracefully(first_control);
                udp_exchange_associations(target, &[(&second, second_relay, b"survives closing first")]);

                if mode.contains("udp-over-stream") {
                    let echo = UdpEcho::start();
                    let another = UdpEcho::start();
                    let target = SocketAddr::from(([127, 0, 0, 1], echo.port));
                    let (_control, relay) = udp_associate(running.proxy);
                    let first_payload = b"marker-tuic-uot-one";
                    let second_payload = b"marker-tuic-uot-two";
                    send_two_targets(
                        relay,
                        (target, first_payload),
                        (SocketAddr::from(([127, 0, 0, 1], another.port)), second_payload),
                    );
                    let sender = echo.source_of(first_payload).unwrap();
                    assert_eq!(another.source_of(second_payload), Some(sender), "{auth} {mode}");
                }
            }
        }
    });
}

const HYSTERIA2_PASSWORD: &str = "hysteria2-listener-secret";

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn hysteria2_outbound_reaches_the_receiving_side_through_mihomo() {
    let Some((ech, key)) = make_ech_keys("hysteria2-ech") else { return };
    let port = free_port();
    let listeners = format!(
        "  - {{name: in-hysteria2, type: hysteria2, listen: 127.0.0.1, port: {port}, certificate: CERT, private-key: KEY, ech-key: {key}, users: {{alice: \"{HYSTERIA2_PASSWORD}\"}}}}\n"
    );
    // The direct sink stays silent until the application sends its request.
    with_quic_peer_rule(
        "hysteria2",
        &listeners,
        "MATCH,sink-direct",
        |sink, _mihomo| {
            let (running, _) = start_kernel(&format!(
                "  - {{name: p0, type: hysteria2, server: 127.0.0.1, port: 1, ports: '{port}', password: \"{HYSTERIA2_PASSWORD}\", sni: localhost, skip-cert-verify: true, udp-mtu: 1200, ech-opts: {{enable: true, config: '{ech}'}}}}\n"
            ));
            let marker = "marker-hysteria2-through-mihomo";
            let payload = format!("{marker}\r\n\r\n");
            let (status, mut back, stream) = connect_keep(
                running.proxy,
                &format!("127.0.0.1:{}", sink.port),
                payload.as_bytes(),
            );
            assert_eq!(status, "HTTP/1.1 200 Connection Established");
            let expected = b"HTTP/1.1 200 Connection Established\r\n\r\nsink-ack";
            let mut stream = stream.unwrap();
            if back.len() < expected.len() {
                let received = back.len();
                back.resize(expected.len(), 0);
                stream.read_exact(&mut back[received..]).unwrap();
            }
            assert_eq!(back, expected);
            expect_marker("hysteria2", sink, marker);
            let first_echo = UdpEcho::start();
            let second_echo = UdpEcho::start();
            let target = SocketAddr::from(([127, 0, 0, 1], first_echo.port));
            let another = SocketAddr::from(([127, 0, 0, 1], second_echo.port));
            let (control_a, relay_a) = udp_associate(running.proxy);
            let (_control_b, relay_b) = udp_associate(running.proxy);
            let socket_a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let socket_b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let fragmented: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
            udp_exchange_associations(
                target,
                &[
                    (&socket_a, relay_a, &fragmented),
                    (&socket_b, relay_b, b"independent UDP session"),
                ],
            );
            close_gracefully(control_a);
            udp_exchange_associations(target, &[(&socket_b, relay_b, b"survives closing first")]);

            let (_multi_control, multi_relay) = udp_associate(running.proxy);
            send_two_targets(
                multi_relay,
                (target, b"one target"),
                (another, b"another target"),
            );
            stream.write_all(b"TCP survives closing UDP").unwrap();
            let mut reply = vec![0u8; expected.len()];
            stream.read_exact(&mut reply).unwrap();
            assert_eq!(reply, expected);
            close_gracefully(stream);

            // Hysteria2 reports a destination refusal on the stream after the
            // local CONNECT reply. No upstream application bytes can follow it.
            let (status, back, stream) =
                connect_keep(running.proxy, "127.0.0.1:1", b"must-not-arrive");
            assert_eq!(status, "HTTP/1.1 200 Connection Established");
            assert!(
                back.is_empty(),
                "data from a refused destination: {back:02x?}"
            );
            let mut stream = stream.unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            match stream.read(&mut [0u8; 1]) {
                Ok(0) => {}
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
                other => panic!("the refused Hysteria2 stream did not close: {other:?}"),
            }
        },
    );
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn hysteria2_obfs_and_negotiated_congestion_reach_mihomo() {
    let capped_port = free_port();
    let auto_port = free_port();
    let obfs_password = "hysteria2-obfs-secret";
    let listeners = format!(
        "  - {{name: capped, type: hysteria2, listen: 127.0.0.1, port: {capped_port}, certificate: CERT, private-key: KEY, users: {{alice: '{HYSTERIA2_PASSWORD}'}}, obfs: salamander, obfs-password: '{obfs_password}', down: 8 Mbps}}\n  - {{name: auto, type: hysteria2, listen: 127.0.0.1, port: {auto_port}, certificate: CERT, private-key: KEY, users: {{alice: '{HYSTERIA2_PASSWORD}'}}, ignore-client-bandwidth: true}}\n"
    );
    with_quic_peer("hysteria2-congestion", &listeners, |sink, _mihomo| {
        let obfs = format!("obfs: salamander, obfs-password: '{obfs_password}', udp-mtu: 1200, ");
        for (port, options, profile) in [
            (capped_port, obfs.as_str(), "standard"),
            (auto_port, "", "aggressive"),
        ] {
            let (running, _) = start_kernel(&format!(
                "  - {{name: p0, type: hysteria2, server: 127.0.0.1, port: {port}, password: '{HYSTERIA2_PASSWORD}', skip-cert-verify: true, {options}up: 50 Mbps, down: 50 Mbps, bbr-profile: {profile}}}\n"
            ));
            let marker = format!("marker-hysteria2-congestion-{port}\r\n\r\n");
            let status = connect_while(
                running.proxy,
                &format!("127.0.0.1:{}", sink.port),
                marker.as_bytes(),
                || expect_marker("hysteria2-congestion", sink, marker.trim()),
            );
            assert_eq!(status, "HTTP/1.1 200 Connection Established");
        }
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn hysteria2_wrong_password_blocks_tcp_and_udp() {
    let port = free_port();
    let listeners = format!(
        "  - {{name: in-hysteria2, type: hysteria2, listen: 127.0.0.1, port: {port}, certificate: CERT, private-key: KEY, users: {{alice: \"{HYSTERIA2_PASSWORD}\"}}}}\n"
    );
    with_quic_peer("hysteria2-wrong", &listeners, |sink, _mihomo| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: hysteria2, server: 127.0.0.1, port: {port}, password: \"wrong-password\", skip-cert-verify: true}}\n"
        ));
        let (status, _) = connect(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            b"must-not-arrive",
        );
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        let echo = UdpEcho::start();
        let target = SocketAddr::from(([127, 0, 0, 1], echo.port));
        let (_control, relay) = udp_associate(running.proxy);
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut buffer = [0u8; 65535];
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            let mut packet = vec![0u8, 0u8, 0u8, 0x01];
            packet.extend_from_slice(&[127, 0, 0, 1]);
            packet.extend_from_slice(&target.port().to_be_bytes());
            packet.extend_from_slice(b"must-not-arrive");
            socket.send_to(&packet, relay).unwrap();
            if let Ok((read, _)) = socket.recv_from(&mut buffer) {
                panic!(
                    "a wrong hysteria2 password produced a UDP reply: {:?}",
                    &buffer[..read]
                );
            }
        }
        // The echo would have answered a DIRECT fallback, so this proves the
        // datagram never reached the target through any path.
        assert!(
            echo.received().is_empty(),
            "a wrong hysteria2 password must not deliver the datagram to the echo"
        );
        expect_not_reached("hysteria2-wrong-password", sink);
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn hysteria2_gecko_obfs_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    let obfs_password = "hysteria2-gecko-secret";
    let listeners = format!(
        "  - {{name: in-hysteria2, type: hysteria2, listen: 127.0.0.1, port: {port}, certificate: CERT, private-key: KEY, users: {{alice: \"{HYSTERIA2_PASSWORD}\"}}, obfs: gecko, obfs-password: \"{obfs_password}\", obfs-min-packet-size: 512, obfs-max-packet-size: 1200}}\n"
    );
    with_quic_peer("hysteria2-gecko", &listeners, |sink, _mihomo| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: hysteria2, server: 127.0.0.1, port: {port}, password: \"{HYSTERIA2_PASSWORD}\", skip-cert-verify: true, obfs: gecko, obfs-password: \"{obfs_password}\", obfs-min-packet-size: 512, obfs-max-packet-size: 1200}}\n"
        ));
        let marker = "marker-hysteria2-gecko-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("hysteria2-gecko", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

/// SHA-256 of the peer's leaf certificate DER: the pinned `fingerprint` form
/// (`ca.NewFingerprintVerifier` hashes `cert.Raw`).
fn certificate_pin(certs: &std::path::Path) -> String {
    use sha2::{Digest, Sha256};
    let pem = std::fs::read(certs.join("cert.pem")).expect("read peer certificate");
    let der = rustls_pemfile::certs(&mut pem.as_slice())
        .next()
        .expect("peer certificate is present")
        .expect("peer certificate parses");
    Sha256::digest(der.as_ref())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn wait_realm_registered(mihomo: &Mihomo) {
    for _ in 0..200 {
        let log = mihomo.log();
        if log.contains("re-registered with control") || log.contains("registered realm=") {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("the pinned realm server did not register: {}", mihomo.log());
}

/// Control listener plus the pinned hysteria2 listener that registers to it.
/// `control_extra` is appended to the control listener (for client auth);
/// `realm_extra` is appended inside the actor's `realm-opts` (for its identity).
fn realm_listeners(
    control_port: u16,
    realm_port: u16,
    token: &str,
    realm_id: &str,
    stun: u16,
    control_extra: &str,
    realm_extra: &str,
) -> String {
    format!(
        "  - {{name: realm-control, type: hysteria2-realm, listen: 127.0.0.1, port: {control_port}, certificate: CERT, private-key: KEY, token: \"{token}\"{control_extra}}}\n  - {{name: in-hysteria2, type: hysteria2, listen: 127.0.0.1, port: {realm_port}, certificate: CERT, private-key: KEY, users: {{alice: \"{HYSTERIA2_PASSWORD}\"}}, realm-opts: {{enable: true, server-url: \"https://127.0.0.1:{control_port}\", skip-cert-verify: true, token: \"{token}\", realm-id: \"{realm_id}\", stun-servers: [\"127.0.0.1:{stun}\"]{realm_extra}}}}}\n"
    )
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn hysteria2_realm_enforces_control_pin_and_client_certificate() {
    let Some(certs) = cert_dir() else {
        skip("hysteria2-realm-control-tls", "provide openssl or KC_CERT_DIR");
        return;
    };
    let pin = certificate_pin(&certs);
    let wrong_pin = "00".repeat(32);
    let stun_server = common::stun_server();
    let stun = stun_server.port;
    let control_port = free_port();
    let realm_port = free_port();
    let token = "realm-token";
    let realm_id = "billow";
    let listeners = realm_listeners(
        control_port, realm_port, token, realm_id, stun,
        ", client-auth-type: require-any",
        ", certificate: CERT, private-key: KEY",
    );
    let identity = format!(
        ", certificate: '{}', private-key: '{}'",
        certs.join("cert.pem").display(),
        certs.join("key.pem").display(),
    );
    let rule = format!("DST-PORT,{control_port},DIRECT\n  - MATCH,sink-http");
    with_quic_peer_rule("hysteria2-realm-control-tls", &listeners, &rule, |sink, mihomo| {
        wait_realm_registered(mihomo);
        for (marker, pin, identity, accepted) in [
            ("realm-wrong-pin", wrong_pin.as_str(), identity.as_str(), false),
            ("realm-no-client-cert", pin.as_str(), "", false),
            ("realm-control-verified", pin.as_str(), identity.as_str(), true),
        ] {
            let (running, _) = start_kernel(&format!(
                "  - {{name: p0, type: hysteria2, server: 127.0.0.1, port: {realm_port}, password: '{HYSTERIA2_PASSWORD}', skip-cert-verify: true, realm-opts: {{enable: true, server-url: 'https://127.0.0.1:{control_port}', skip-cert-verify: true, fingerprint: '{pin}', token: '{token}', realm-id: '{realm_id}', stun-servers: ['127.0.0.1:{stun}']{identity}}}}}\n"
            ));
            expect_realm_control_outcome(&running, sink, marker, accepted);
        }
    });
}

fn expect_realm_control_outcome(running: &Running, sink: &Sink, marker: &str, accepted: bool) {
    let target = format!("127.0.0.1:{}", sink.port);
    if accepted {
        let status = connect_while(running.proxy, &target, marker.as_bytes(), || {
            expect_marker(marker, sink, marker);
        });
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    } else {
        let (status, _) = connect(running.proxy, &target, b"must-not-arrive");
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        expect_not_reached(marker, sink);
    }
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn hysteria2_realm_carries_tcp_and_udp_through_a_socks5_hop() {
    let stun_server = common::stun_server();
    let stun = stun_server.port;
    let control_port = free_port();
    let realm_port = free_port();
    let hop_port = free_port();
    let token = "realm-token";
    let realm_id = "billow";
    let listeners = realm_listeners(control_port, realm_port, token, realm_id, stun, "", "");
    let rule = format!("DST-PORT,{control_port},DIRECT\n  - NETWORK,udp,DIRECT\n  - MATCH,sink-http");
    with_quic_peer_rule("hysteria2-realm-hop", &listeners, &rule, |sink, mihomo| {
        wait_realm_registered(mihomo);
        let hop = start_mihomo(
            mihomo_bin().unwrap(),
            cert_dir().unwrap(),
            sink.port,
            &format!("  - {{name: realm-hop, type: mixed, listen: 127.0.0.1, port: {hop_port}}}\n"),
            "MATCH,DIRECT",
            None,
        ).expect("SOCKS5 hop starts");
        let proxies = format!(
            "  - {{name: p0, type: hysteria2, server: 127.0.0.1, port: {realm_port}, password: '{HYSTERIA2_PASSWORD}', skip-cert-verify: true, dialer-proxy: hop, realm-opts: {{enable: true, server-url: 'https://127.0.0.1:{control_port}', skip-cert-verify: true, token: '{token}', realm-id: '{realm_id}', stun-servers: ['127.0.0.1:{stun}']}}}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {hop_port}, udp: true}}\n"
        );
        let (running, _) = start_kernel(&proxies);
        let marker = "hysteria2-realm-hop-tcp";
        let (status, _, stream) = connect_keep(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
        );
        let log = || format!("relay log:\n{}", hop.log());
        assert_eq!(status, "HTTP/1.1 200 Connection Established", "{}", log());
        expect_marker("hysteria2-realm-hop", sink, marker);

        let echo = UdpEcho::start();
        let target = SocketAddr::from(([127, 0, 0, 1], echo.port));
        let (_udp_control, relay) = udp_associate(running.proxy);
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        udp_exchange_associations(target, &[(&udp, relay, b"hysteria2-realm-hop-udp")]);
        close_gracefully(stream.unwrap());

        let logged = hop.log();
        let routed = |network, port| {
            let destination = format!("--> 127.0.0.1:{port} ");
            logged.lines().filter(|line| line.contains(network) && line.contains(&destination)).count()
        };
        assert_eq!(routed("[TCP]", control_port), 1, "{}", log());
        assert!(routed("[UDP]", stun) > 0, "{}", log());
        // The relay logs a UDP flow only for its first destination. Match
        // the peer's QUIC source to the address that the STUN fixture
        // observed, excluding the peer's own STUN request.
        let sources = stun_server.sources.lock().unwrap();
        let from_relay: Vec<_> = sources.iter().filter(|source| source.port() != realm_port).collect();
        assert_eq!(from_relay.len(), 1, "{sources:?}");
        let peer_log = mihomo.log();
        let tcp_from_relay = format!("[TCP] {} --> 127.0.0.1:{} ", from_relay[0], sink.port);
        let udp_from_relay = format!("[UDP] {} --> {target} ", from_relay[0]);
        assert!(peer_log.contains(&tcp_from_relay), "{peer_log}");
        assert!(peer_log.contains(&udp_from_relay), "{peer_log}");
        drop(sources);

        let unavailable = free_port();
        let blocked = proxies.replace(&format!("port: {hop_port},"), &format!("port: {unavailable},"));
        let (blocked, _) = start_kernel(&blocked);
        let accepted = sink.accepted.load(Ordering::Relaxed);
        let (status, _) = connect(
            blocked.proxy,
            &format!("127.0.0.1:{}", sink.port),
            b"must-not-bypass-hop",
        );
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        assert_eq!(sink.accepted.load(Ordering::Relaxed), accepted);
    });
}

// ---------------------------------------------------------------------------
// shadowquic (T15): JLS replaces the TLS random, so the pinned listener needs a
// camouflage upstream (`jls-upstream`) for unauthenticated traffic. The tests
// keep a loopback UDP socket there; only authenticated packets reach the
// listener's tunnel.
// ---------------------------------------------------------------------------

const SHADOWQUIC_USER: &str = "alice";
const SHADOWQUIC_PASSWORD: &str = "shadowquic-listener-secret";

fn shadowquic_listener(port: u16, upstream_port: u16) -> String {
    format!(
        "  - {{name: in-shadowquic, type: shadowquic, listen: 127.0.0.1, port: {port}, users: [{{username: {SHADOWQUIC_USER}, password: \"{SHADOWQUIC_PASSWORD}\"}}], jls-upstream: {{addr: 127.0.0.1:{upstream_port}}}, down: 8 Mbps}}\n"
    )
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn shadowquic_wrong_password_never_reaches_the_sink() {
    let port = free_port();
    let upstream = std::net::UdpSocket::bind("127.0.0.1:0").expect("camouflage upstream");
    let listeners = shadowquic_listener(port, upstream.local_addr().unwrap().port());
    with_quic_peer("shadowquic-wrong", &listeners, |sink, _mihomo| {
        let limits = Limits {
            dial_timeout: Duration::from_secs(2),
            ..Limits::default()
        };
        let (running, _) = start_kernel_with_limits(
            &format!(
                "  - {{name: p0, type: shadowquic, server: 127.0.0.1, port: {port}, username: {SHADOWQUIC_USER}, password: \"wrong-password\", sni: localhost}}\n"
            ),
            limits,
        );
        let (status, _) = connect(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            b"must-not-arrive",
        );
        assert_eq!(
            status, "HTTP/1.1 502 Bad Gateway",
            "the unauthenticated handshake is forwarded to the camouflage upstream and fails before the tunnel reply"
        );
        expect_not_reached("shadowquic-wrong-password", sink);
    });
    drop(upstream);
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn shadowquic_tcp_and_both_udp_modes_roundtrip_through_mihomo() {
    let port = free_port();
    let upstream = std::net::UdpSocket::bind("127.0.0.1:0").expect("camouflage upstream");
    let listeners = shadowquic_listener(port, upstream.local_addr().unwrap().port());
    let echo = UdpEcho::start();
    let target = SocketAddr::from(([127, 0, 0, 1], echo.port));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    with_quic_peer_rule(
        "shadowquic-mixed",
        &listeners,
        "MATCH,sink-direct",
        |sink, _mihomo| {
            let hop = runtime.block_on(common::UdpHop::start(SocketAddr::from((
                [127, 0, 0, 1],
                port,
            ))));
            let proxy = format!(
                "  - {{name: udp-hop, type: socks5, server: 127.0.0.1, port: {}, udp: true, ip-version: ipv4}}\nproxy-groups:\n  - {{name: via, type: select, proxies: [udp-hop]}}\n",
                hop.address.port(),
            );
            for (over_stream, size) in [(false, 1000), (true, 4000)] {
                let (running, _yaml) = start_kernel(&format!(
                    "  - {{name: p0, type: shadowquic, server: 127.0.0.1, port: {}, username: {SHADOWQUIC_USER}, password: \"{SHADOWQUIC_PASSWORD}\", sni: localhost, udp-over-stream: {over_stream}, congestion-controller: bbr, cwnd: 64, bbr-profile: aggressive, up: 50 Mbps, down: 20 Mbps, dialer-proxy: via}}\n{proxy}",
                    hop.advertised.port()
                ));
                let marker = format!("shadowquic-tcp-{over_stream}");
                let (status, _, tcp) = connect_keep(
                    running.proxy,
                    &format!("127.0.0.1:{}", sink.port),
                    marker.as_bytes(),
                );
                assert_eq!(status, "HTTP/1.1 200 Connection Established");
                expect_marker("shadowquic-mixed", sink, &marker);

                let (first_control, first_relay) = udp_associate(running.proxy);
                let (_second_control, second_relay) = udp_associate(running.proxy);
                let first = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                let second = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                let large = vec![0xa5; size];
                udp_exchange_associations(
                    target,
                    &[
                        (&first, first_relay, b"first association"),
                        (&second, second_relay, large.as_slice()),
                    ],
                );
                close_gracefully(first_control);
                udp_exchange_associations(target, &[(&second, second_relay, b"second survives")]);
                close_gracefully(tcp.expect("active TCP session"));
                drop(running);
                #[cfg(feature = "device-vpn")]
                if over_stream {
                    verify_tun_udp_chain(&_yaml, target);
                }
            }
            assert_eq!(
                hop.associations.load(Ordering::Relaxed),
                2 + u64::from(cfg!(feature = "device-vpn")),
                "one per outbound kernel or TUN run"
            );

            // The application sends TCP, but the group is selected for UDP
            // because ShadowQUIC's server connection needs QUIC packets.
            let disabled = proxy.replace(
                "proxies: [udp-hop]",
                "proxies: [udp-hop], disable-udp: true",
            );
            let (blocked, _) = start_kernel(&format!(
                "  - {{name: p0, type: shadowquic, server: 127.0.0.1, port: {}, username: {SHADOWQUIC_USER}, password: '{SHADOWQUIC_PASSWORD}', sni: localhost, dialer-proxy: via}}\n{disabled}",
                hop.advertised.port(),
            ));
            let (status, _) = connect(
                blocked.proxy,
                &format!("127.0.0.1:{}", sink.port),
                b"must-not-bypass",
            );
            assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
            assert_eq!(
                hop.associations.load(Ordering::Relaxed),
                2 + u64::from(cfg!(feature = "device-vpn")),
            );
        },
    );
}

// ---------------------------------------------------------------------------
// mieru (T13): the peer is the pinned `listeners: type: mieru` endpoint, which
// runs the GPL-3.0 mieru v3.39.0 server module. The kernel's mieru client is an
// independent implementation of the published TCP protocol.
// ---------------------------------------------------------------------------

const MIERU_USER: &str = "alice";
const MIERU_PASSWORD: &str = "mieru-secret-123";

fn mieru_listener(port: u16) -> String {
    format!(
        "  - {{name: in-mieru, type: mieru, listen: 127.0.0.1, port: {port}, transport: TCP, users: {{{MIERU_USER}: \"{MIERU_PASSWORD}\"}}}}\n"
    )
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn mieru_tcp_session_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    let listeners = mieru_listener(port);
    let rules = "NETWORK,udp,DIRECT\n  - MATCH,sink-http";
    with_peer_rule("mieru-tcp", &listeners, rules, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: mieru, server: 127.0.0.1, port: {port}, transport: TCP, udp: true, username: {MIERU_USER}, password: \"{MIERU_PASSWORD}\"}}\n"
        ));
        let marker = "marker-mieru-tcp-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("mieru-tcp", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
        let (_control, relay) = udp_associate(running.proxy);
        let first = UdpEcho::start();
        let second = UdpEcho::start();
        let large = vec![0x5c; 2048];
        let marker = b"mieru-udp-first";
        send_two_targets(relay, (([127, 0, 0, 1], first.port).into(), marker),
            (([127, 0, 0, 1], second.port).into(), &large));
        let first_source = first.source_of(marker).expect("first echo received the marker");
        assert_eq!(second.source_of(&large), Some(first_source));
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn mieru_port_range_session_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    // A one-member range exercises the `port-range` path deterministically:
    // neighbouring ephemeral ports may belong to another test's listener, and
    // a range must not depend on which of its members happen to be free.
    let listeners = mieru_listener(port);
    with_peer("mieru-port-range", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: mieru, server: 127.0.0.1, port-range: \"{port}-{port}\", transport: TCP, username: {MIERU_USER}, password: \"{MIERU_PASSWORD}\"}}\n"
        ));
        let marker = "marker-mieru-port-range-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("mieru-port-range", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

/// Read the CONNECT status line with a longer deadline than `connect`, for a
/// peer that answers a failure by staying silent instead of closing.
fn connect_status_with_deadline(proxy: SocketAddr, target: &str, deadline: Duration) -> String {
    let mut stream = TcpStream::connect_timeout(&proxy, Duration::from_secs(5)).expect("connect");
    stream.set_read_timeout(Some(deadline)).ok();
    let _ = stream.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes());
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(0) | Err(_) => break,
            Ok(_) => head.push(byte[0]),
        }
    }
    String::from_utf8_lossy(&head)
        .lines()
        .next()
        .unwrap_or_default()
        .to_string()
}

/// The client sends the `ackClientToServer` heartbeat after five seconds
/// without writing (the pinned client does the same, and it is what keeps a
/// session outside the listener's `tcp-idle-timeout`). An idle tunnel must
/// survive the heartbeat and still carry the tagged bytes afterwards.
#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn mieru_idle_session_survives_the_heartbeat() {
    let port = free_port();
    let listeners = mieru_listener(port);
    with_peer("mieru-heartbeat", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: mieru, server: 127.0.0.1, port: {port}, transport: TCP, username: {MIERU_USER}, password: \"{MIERU_PASSWORD}\"}}\n"
        ));
        let marker = "marker-mieru-heartbeat";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || {
                // Long enough for two heartbeat intervals.
                std::thread::sleep(Duration::from_secs(6));
                expect_marker("mieru-heartbeat", sink, marker)
            },
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn mieru_wrong_password_never_reaches_the_sink() {
    let port = free_port();
    let listeners = mieru_listener(port);
    with_peer("mieru-wrong-password", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: mieru, server: 127.0.0.1, port: {port}, transport: TCP, username: {MIERU_USER}, password: wrong-password}}\n"
        ));
        let status = connect_status_with_deadline(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            Duration::from_secs(15),
        );
        assert_eq!(
            status, "HTTP/1.1 502 Bad Gateway",
            "a wrong password is answered with silence, so the kernel reports the bounded mieru handshake timeout"
        );
        expect_not_reached("mieru-wrong-password", sink);
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn mieru_closed_peer_port_never_reaches_the_sink() {
    // No listener is started on `closed`: the underlay connect fails before
    // any segment is written, so nothing can reach the sink.
    let closed = free_port();
    let sink = Sink::start();
    let (running, _) = start_kernel(&format!(
        "  - {{name: p0, type: mieru, server: 127.0.0.1, port: {closed}, transport: TCP, username: {MIERU_USER}, password: \"{MIERU_PASSWORD}\"}}\n"
    ));
    let (status, _) = connect(
        running.proxy,
        &format!("127.0.0.1:{}", sink.port),
        b"must-not-arrive",
    );
    assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        !sink.received().contains("must-not-arrive"),
        "mieru-closed-peer: the tag must not reach the sink"
    );
}

// ---------------------------------------------------------------------------
// sudoku (T17): the peer is the pinned `listeners: type: sudoku` endpoint
// (`transport/sudoku`: table obfuscation, record layer, KIP handshake). The
// kernel's client is a GPL-3.0-derived translation of that pinned tree; see
// `tool/kernel-compat/evidence/t17-translation.md`.
// ---------------------------------------------------------------------------

const SUDOKU_KEY: &str = "test-key-123";

/// Minimal recording SOCKS5 hop for the `dialer-proxy` cases: it replies to
/// CONNECT, records the requested `host:port`, and relays bytes blindly (the
/// client speaks the exit protocol through the tunnel).
struct Socks5Hop {
    port: u16,
    targets: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
}

impl Socks5Hop {
    fn start() -> Socks5Hop {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind hop");
        let port = listener.local_addr().unwrap().port();
        common::reserve_port(port);
        listener.set_nonblocking(true).unwrap();
        let targets = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (thread_targets, thread_stop) = (targets.clone(), stop.clone());
        std::thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut client, _)) => {
                        let log = thread_targets.clone();
                        std::thread::spawn(move || {
                            let _ = socks5_hop_serve(&mut client, &log);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => return,
                }
            }
        });
        Socks5Hop { port, targets, stop }
    }

    fn targets(&self) -> Vec<String> {
        self.targets.lock().unwrap().clone()
    }
}

impl Drop for Socks5Hop {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn socks5_hop_serve(client: &mut TcpStream, log: &Arc<Mutex<Vec<String>>>) -> std::io::Result<()> {
    // BSD/macOS may hand back an accepted socket that inherits O_NONBLOCK from
    // the listener; the handshake below is blocking.
    client.set_nonblocking(false)?;
    let mut head = [0u8; 2];
    client.read_exact(&mut head)?;
    if head[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods)?;
    client.write_all(&[5, 0])?;
    let mut request = [0u8; 4];
    client.read_exact(&mut request)?;
    let host = match request[3] {
        1 => {
            let mut addr = [0u8; 4];
            client.read_exact(&mut addr)?;
            std::net::Ipv4Addr::from(addr).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len)?;
            let mut name = vec![0u8; len[0] as usize];
            client.read_exact(&mut name)?;
            String::from_utf8_lossy(&name).into_owned()
        }
        4 => {
            let mut addr = [0u8; 16];
            client.read_exact(&mut addr)?;
            std::net::Ipv6Addr::from(addr).to_string()
        }
        _ => return Ok(()),
    };
    let mut port = [0u8; 2];
    client.read_exact(&mut port)?;
    let port = u16::from_be_bytes(port);
    log.lock().unwrap().push(format!("{host}:{port}"));
    client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])?;
    let upstream = TcpStream::connect((host.as_str(), port))?;
    upstream.set_nodelay(true).ok();
    client.set_nodelay(true).ok();
    let mut client_read = client.try_clone()?;
    let mut upstream_write = upstream.try_clone()?;
    let up = std::thread::spawn(move || {
        let _ = std::io::copy(&mut client_read, &mut upstream_write);
        let _ = upstream_write.shutdown(std::net::Shutdown::Write);
    });
    let mut upstream_read = upstream;
    let _ = std::io::copy(&mut upstream_read, client);
    let _ = client.shutdown(std::net::Shutdown::Write);
    let _ = up.join();
    Ok(())
}

fn sudoku_listener(port: u16, extra: &str) -> String {
    listener(
        "sudoku",
        port,
        &format!(", key: \"{SUDOKU_KEY}\"{extra}"),
    )
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn sudoku_tcp_session_reaches_the_receiving_side_through_mihomo() {
    let port = free_port();
    let listeners = sudoku_listener(port, "");
    with_peer("sudoku-tcp", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: sudoku, server: 127.0.0.1, port: {port}, key: \"{SUDOKU_KEY}\"}}\n"
        ));
        let marker = "marker-sudoku-tcp-through-mihomo";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("sudoku-tcp", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn sudoku_udp_reaches_the_echo_through_mihomo() {
    // T33: `udp: true` opens the KIP `StartUoT` session; each datagram is a
    // `u16 addr len | u16 payload len | addr | payload` frame.
    let port = free_port();
    let listeners = sudoku_listener(port, "");
    with_udp_peer("sudoku-udp", &listeners, |_mihomo, _| {
        let echo = UdpEcho::start();
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: sudoku, server: 127.0.0.1, port: {port}, key: \"{SUDOKU_KEY}\", udp: true}}\n"
        ));
        let (_control, relay) = udp_associate(running.proxy);
        let target: SocketAddr = format!("127.0.0.1:{}", echo.port).parse().unwrap();
        let payload = b"marker-sudoku-udp-through-mihomo";
        send_datagram(relay, target, payload);
        assert_eq!(
            echo.received(),
            vec![payload.to_vec()],
            "the UDP echo must receive the datagram through the sudoku listener"
        );
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn sudoku_dialer_proxy_carries_the_exit_through_the_socks5_hop() {
    let port = free_port();
    let listeners = sudoku_listener(port, "");
    with_peer("sudoku-dialer-proxy", &listeners, |sink, _mihomo, _| {
        let hop = Socks5Hop::start();
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: sudoku, server: 127.0.0.1, port: {port}, key: \"{SUDOKU_KEY}\", dialer-proxy: hop}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {}}}\n",
            hop.port
        ));
        let marker = "marker-sudoku-dialer-proxy";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("sudoku-dialer-proxy", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
        let targets = hop.targets();
        assert!(
            targets.iter().any(|target| target == &format!("127.0.0.1:{port}")),
            "the hop must carry the connection to the sudoku exit server: {targets:?}"
        );
        assert!(
            !targets
                .iter()
                .any(|target| target == &format!("127.0.0.1:{}", sink.port)),
            "the hop must not dial the final target directly: {targets:?}"
        );
        assert_eq!(targets.len(), 1, "exactly one hop connection: {targets:?}");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn sudoku_without_the_http_mask_reaches_the_receiving_side() {
    let port = free_port();
    let listeners = sudoku_listener(port, ", disable-http-mask: true");
    with_peer("sudoku-no-mask", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: sudoku, server: 127.0.0.1, port: {port}, key: \"{SUDOKU_KEY}\", http-mask: false}}\n"
        ));
        let marker = "marker-sudoku-no-mask";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("sudoku-no-mask", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn sudoku_ascii_table_with_the_packed_downlink_reaches_the_receiving_side() {
    let port = free_port();
    let listeners = sudoku_listener(
        port,
        ", table-type: prefer_ascii, enable-pure-downlink: false, padding-min: 2, padding-max: 7",
    );
    with_peer("sudoku-ascii-packed", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: sudoku, server: 127.0.0.1, port: {port}, key: \"{SUDOKU_KEY}\", table-type: prefer_ascii, enable-pure-downlink: false, padding-min: 2, padding-max: 7}}\n"
        ));
        let marker = "marker-sudoku-ascii-packed";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("sudoku-ascii-packed", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn sudoku_directional_table_reaches_the_receiving_side() {
    let port = free_port();
    let listeners = sudoku_listener(port, ", table-type: up_ascii_down_entropy");
    with_peer("sudoku-directional", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: sudoku, server: 127.0.0.1, port: {port}, key: \"{SUDOKU_KEY}\", table-type: up_ascii_down_entropy}}\n"
        ));
        let marker = "marker-sudoku-directional";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("sudoku-directional", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn sudoku_custom_table_pattern_reaches_the_receiving_side() {
    let port = free_port();
    let listeners = sudoku_listener(port, ", custom-table: xpxvvpvv");
    with_peer("sudoku-custom-table", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: sudoku, server: 127.0.0.1, port: {port}, key: \"{SUDOKU_KEY}\", custom-table: xpxvvpvv}}\n"
        ));
        let marker = "marker-sudoku-custom-table";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("sudoku-custom-table", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn sudoku_aes_128_gcm_record_layer_reaches_the_receiving_side() {
    let port = free_port();
    let listeners = sudoku_listener(port, ", aead-method: aes-128-gcm");
    with_peer("sudoku-aes-gcm", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: sudoku, server: 127.0.0.1, port: {port}, key: \"{SUDOKU_KEY}\", aead-method: aes-128-gcm}}\n"
        ));
        let marker = "marker-sudoku-aes-gcm";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("sudoku-aes-gcm", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn sudoku_unencrypted_record_layer_reaches_the_receiving_side() {
    let port = free_port();
    let listeners = sudoku_listener(port, ", aead-method: none");
    with_peer("sudoku-none", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: sudoku, server: 127.0.0.1, port: {port}, key: \"{SUDOKU_KEY}\", aead-method: none}}\n"
        ));
        let marker = "marker-sudoku-none";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("sudoku-none", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn sudoku_rotating_custom_tables_reach_the_receiving_side() {
    let port = free_port();
    let listeners = sudoku_listener(port, ", custom-tables: [\"xpxvvpvv\", \"vxpvxvvp\"]");
    with_peer("sudoku-rotation", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: sudoku, server: 127.0.0.1, port: {port}, key: \"{SUDOKU_KEY}\", custom-tables: [\"xpxvvpvv\", \"vxpvxvvp\"]}}\n"
        ));
        let marker = "marker-sudoku-rotation";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("sudoku-rotation", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn sudoku_wrong_key_never_reaches_the_sink() {
    let port = free_port();
    let listeners = sudoku_listener(port, "");
    with_peer("sudoku-wrong-key", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: sudoku, server: 127.0.0.1, port: {port}, key: wrong-key}}\n"
        ));
        let status = connect_status_with_deadline(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            Duration::from_secs(15),
        );
        assert_eq!(
            status, "HTTP/1.1 502 Bad Gateway",
            "the peer rejects the handshake, so the kernel reports a failed dial"
        );
        expect_not_reached("sudoku-wrong-key", sink);
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn sudoku_mismatched_table_type_never_reaches_the_sink() {
    let port = free_port();
    let listeners = sudoku_listener(port, ", table-type: prefer_ascii");
    with_peer("sudoku-wrong-table", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: sudoku, server: 127.0.0.1, port: {port}, key: \"{SUDOKU_KEY}\", table-type: prefer_entropy}}\n"
        ));
        let status = connect_status_with_deadline(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            Duration::from_secs(15),
        );
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        expect_not_reached("sudoku-wrong-table", sink);
    });
}

/// Sudoku's ED25519-style key material: the client configures a split private
/// key, the server the public point, and both canonicalise to the same seed
/// (which also selects the table). The values come from the pinned
/// `sudoku.GenKeyPair` (`tool/kernel-compat/peers/sudoku-vectors -op keypair`).
#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn sudoku_private_key_material_matches_the_public_key_peer() {
    const PRIVATE: &str = "b8b31447340b4075285104902992bee510a56b81d87db697e52fd3184d9f440cae6e44c1c6d9bf4d20a5ed01089f5ec3e3b09a1137fa357a3847cbd7aa6f5e0d";
    const PUBLIC: &str = "32b3e97af0b5d5a31a3b9adc1872ea4944ffe259ec3982d37c535511fdb5f5e2";
    let port = free_port();
    let listeners = listener("sudoku", port, &format!(", key: \"{PUBLIC}\""));
    with_peer("sudoku-keypair", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: sudoku, server: 127.0.0.1, port: {port}, key: \"{PRIVATE}\"}}\n"
        ));
        let marker = "marker-sudoku-keypair";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            marker.as_bytes(),
            || expect_marker("sudoku-keypair", sink, marker),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

/// Sudoku session multiplexing (`multiplex: on`): one underlay carries several
/// logical streams, each opened with its own target. The listener accepts
/// `KIPTypeStartMux` unconditionally, so this exercises our mux client against
/// the pinned server implementation.
#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn sudoku_multiplex_carries_two_streams_over_one_session() {
    let port = free_port();
    let listeners = sudoku_listener(port, "");
    with_peer("sudoku-mux", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: sudoku, server: 127.0.0.1, port: {port}, key: \"{SUDOKU_KEY}\", multiplex: on}}\n"
        ));
        // Both tunnels are opened by the same kernel and therefore share the
        // cached mux session; each carries its own target and marker.
        let first = "marker-sudoku-mux-one";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            first.as_bytes(),
            || expect_marker("sudoku-mux-one", sink, first),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
        let second = "marker-sudoku-mux-two";
        let status = connect_while(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            second.as_bytes(),
            || expect_marker("sudoku-mux-two", sink, second),
        );
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn sudoku_multiplex_over_a_dialer_proxy_reaches_the_receiving_side() {
    // Regression for T17-A4: `multiplex: on` + `dialer-proxy` used to hand the
    // raw hop stream to the mux client without the KIP `StartMux` handshake
    // (pinned listener answered INVALID_SUDOKU_MAP_MISS). Three sequential
    // tunnels must all succeed over one cached session, so the hop sees exactly
    // one CONNECT, addressed to the sudoku server.
    let port = free_port();
    let listeners = sudoku_listener(port, "");
    with_peer("sudoku-mux-chain", &listeners, |sink, _mihomo, _| {
        let hop = Socks5Hop::start();
        let (running, yaml) = start_kernel(&format!(
            "  - {{name: p0, type: sudoku, server: 127.0.0.1, port: {port}, key: \"{SUDOKU_KEY}\", multiplex: on, dialer-proxy: hop}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {}}}\n",
            hop.port
        ));
        for marker in [
            "marker-sudoku-mux-chain-one",
            "marker-sudoku-mux-chain-two",
            "marker-sudoku-mux-chain-three",
        ] {
            let status = connect_while(
                running.proxy,
                &format!("127.0.0.1:{}", sink.port),
                marker.as_bytes(),
                || expect_marker("sudoku-mux-chain", sink, marker),
            );
            assert_eq!(status, "HTTP/1.1 200 Connection Established");
        }
        let exit = format!("127.0.0.1:{port}");
        assert_eq!(
            hop.targets(),
            vec![exit.clone()],
            "one mux session must open one hop connection, addressed to the exit server"
        );
        // Initial startup used a port-zero listener. Reloading an explicit
        // port needs a different socket to avoid rebinding that same address.
        let next_yaml = format!("mixed-port: {}\n{}", free_port(), yaml.split_once('\n').unwrap().1);
        for (update, expected_dials, marker) in [
            ("proxies: [", 1, "marker-sudoku-mux-after-invalid-reload"),
            (next_yaml.as_str(), 2, "marker-sudoku-mux-after-valid-reload"),
        ] {
            let reload = running.kernel().reload(update);
            assert_eq!(reload.is_ok(), expected_dials == 2, "reload result: {reload:?}");
            let status = connect_while(
                running.kernel().listen_addr(),
                &format!("127.0.0.1:{}", sink.port),
                marker.as_bytes(),
                || expect_marker("sudoku-mux-chain-reload", sink, marker),
            );
            assert_eq!(status, "HTTP/1.1 200 Connection Established");
            assert_eq!(hop.targets(), vec![exit.clone(); expected_dials]);
        }
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn sudoku_multiplex_over_a_dialer_proxy_wrong_key_never_reaches_the_sink() {
    let port = free_port();
    let listeners = sudoku_listener(port, "");
    with_peer("sudoku-mux-chain-wrong-key", &listeners, |sink, _mihomo, _| {
        let hop = Socks5Hop::start();
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: sudoku, server: 127.0.0.1, port: {port}, key: \"wrong-chain-key\", multiplex: on, dialer-proxy: hop}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {}}}\n",
            hop.port
        ));
        let status = connect_status_with_deadline(
            running.proxy,
            &format!("127.0.0.1:{}", sink.port),
            Duration::from_secs(15),
        );
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        expect_not_reached("sudoku-mux-chain-wrong-key", sink);
        let targets = hop.targets();
        assert_eq!(
            targets,
            vec![format!("127.0.0.1:{port}")],
            "the hop must carry the connection to the sudoku server"
        );
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn sudoku_multiplex_handles_concurrent_streams() {
    let port = free_port();
    let listeners = sudoku_listener(port, "");
    with_peer("sudoku-mux-concurrent", &listeners, |sink, _mihomo, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: sudoku, server: 127.0.0.1, port: {port}, key: \"{SUDOKU_KEY}\", multiplex: on}}\n"
        ));
        let proxy = running.proxy;
        let target = format!("127.0.0.1:{}", sink.port);
        let handles: Vec<_> = (0..2)
            .map(|i| {
                let target = target.clone();
                std::thread::spawn(move || {
                    let marker = format!("marker-sudoku-mux-concurrent-{i}");
                    let (status, _) =
                        connect(proxy, &target, marker.as_bytes());
                    status
                })
            })
            .collect();
        for handle in handles {
            assert_eq!(
                handle.join().expect("dial thread"),
                "HTTP/1.1 200 Connection Established"
            );
        }
        assert!(sink.wait_marker("marker-sudoku-mux-concurrent-0", Duration::from_secs(10)));
        assert!(sink.wait_marker("marker-sudoku-mux-concurrent-1", Duration::from_secs(10)));
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vless_udp_crosses_a_dialer_chain_in_both_roles() {
    let vless_port = free_port();
    let anytls_port = free_port();
    let anytls = listener(
        "anytls",
        anytls_port,
        &format!(", certificate: CERT, private-key: KEY, users: {{user1: '{ANYTLS_PASSWORD}'}}"),
    );
    let vless = listener(
        "vless",
        vless_port,
        &format!(", certificate: CERT, private-key: KEY, users: [{{username: u1, uuid: {UUID}}}]"),
    );
    with_udp_peer("vless-chain-anytls-peer", &anytls, |_mihomo, _| {
        with_udp_quic_peer("vless-chain-vless-peer", &vless, |_mihomo, _| {
            let (socks, _) = Kernel::start_from_yaml(
                &format!("mixed-port: {}\nrules: ['MATCH,DIRECT']\n", free_port()),
                None,
                Limits::default(),
            )
            .unwrap();
            let vless = format!("type: vless, server: 127.0.0.1, port: {vless_port}, uuid: {UUID}, tls: true, skip-cert-verify: true, udp: true");
            for encoding in ["", ", packet-encoding: packetaddr"] {
                let (exit, _) = start_kernel(&format!(
                    "  - {{name: p0, {vless}{encoding}, dialer-proxy: hop}}\n  - {{name: hop, type: anytls, server: 127.0.0.1, port: {anytls_port}, password: '{ANYTLS_PASSWORD}', sni: localhost, skip-cert-verify: true, udp: true}}\n"
                ));
                let (front, _) = start_kernel(&format!(
                    "  - {{name: p0, type: socks5, server: 127.0.0.1, port: {}, udp: true, dialer-proxy: hop}}\n  - {{name: hop, {vless}{encoding}}}\n",
                    socks.listen_addr().port(),
                ));
                for client in [exit, front] {
                    let echo = UdpEcho::start();
                    let target = SocketAddr::from(([127, 0, 0, 1], echo.port));
                    let (_control, relay) = udp_associate(client.proxy);
                    send_datagrams(relay, target, &[b"first", b"second", b"third"]);
                    assert_eq!(echo.received().len(), 3);
                }
            }
        });
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vless_udp_xudp_reaches_the_echo_through_mihomo() {
    // `udp: true` without packet-encoding is XUDP (pinned `NewVless`), so the
    // kernel must speak the mux/XUDP frames the vless listener's sing handler
    // gives to the UDP target.
    let port = free_port();
    let listeners = listener(
        "vless",
        port,
        &format!(", certificate: CERT, private-key: KEY, users: [{{username: u1, uuid: {UUID}}}]"),
    );
    with_udp_peer("vless-udp-xudp", &listeners, |_mihomo, _| {
        let echo = UdpEcho::start();
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: vless, server: 127.0.0.1, port: {port}, uuid: {UUID}, tls: true, skip-cert-verify: true, udp: true}}\n"
        ));
        let (_control, relay) = udp_associate(running.proxy);
        let target: SocketAddr = format!("127.0.0.1:{}", echo.port).parse().unwrap();
        let payload = b"marker-vless-xudp-through-mihomo";
        send_datagram(relay, target, payload);
        assert_eq!(
            echo.received(),
            vec![payload.to_vec()],
            "the UDP echo must receive the XUDP datagram through the vless listener"
        );
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vless_vision_xudp_reaches_the_echo_through_mihomo() {
    let port = free_port();
    let listeners = listener("vless", port,
        &format!(", certificate: CERT, private-key: KEY, users: [{{username: u1, uuid: {UUID}, flow: xtls-rprx-vision}}]"));
    with_udp_peer("vless-vision-xudp", &listeners, |_mihomo, _| {
        let echo = UdpEcho::start();
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: vless, server: 127.0.0.1, port: {port}, uuid: {UUID}, tls: true, skip-cert-verify: true, udp: true, flow: xtls-rprx-vision}}\n"
        ));
        let (_control, relay) = udp_associate(running.proxy);
        let target = SocketAddr::from(([127, 0, 0, 1], echo.port));
        let payload = b"marker-vision-xudp";
        send_datagram(relay, target, payload);
        assert_eq!(echo.received(), vec![payload.to_vec()]);
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vless_udp_packet_addr_reaches_the_echo_through_mihomo() {
    let port = free_port();
    let listeners = listener(
        "vless",
        port,
        &format!(", certificate: CERT, private-key: KEY, users: [{{username: u1, uuid: {UUID}}}]"),
    );
    with_udp_peer("vless-udp-packetaddr", &listeners, |_mihomo, _| {
        let echo = UdpEcho::start();
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: vless, server: 127.0.0.1, port: {port}, uuid: {UUID}, tls: true, skip-cert-verify: true, udp: true, packet-encoding: packetaddr}}\n"
        ));
        let (_control, relay) = udp_associate(running.proxy);
        let target: SocketAddr = format!("127.0.0.1:{}", echo.port).parse().unwrap();
        let payload = b"marker-vless-packetaddr-through-mihomo";
        send_datagram(relay, target, payload);
        assert_eq!(
            echo.received(),
            vec![payload.to_vec()],
            "the UDP echo must receive the packet-addr datagram through the vless listener"
        );
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vmess_udp_modes_reach_the_echo_through_mihomo() {
    // Plain command-2 UDP, packet-addr and XUDP against the pinned vmess
    // listener. Each mode gets its own kernel so the association is fresh.
    let port = free_port();
    let listeners = vmess_listener(port, UUID, 0);
    with_udp_peer("vmess-udp", &listeners, |_mihomo, _| {
        for (cipher, extra) in [
            ("auto", ""),
            ("auto", ", packet-encoding: packetaddr"),
            ("auto", ", packet-encoding: xudp"),
            ("aes-128-gcm", ", global-padding: true, authenticated-length: true"),
            ("chacha20-poly1305", ", packet-encoding: packetaddr, global-padding: true"),
            ("chacha20-poly1305", ", packet-encoding: xudp, authenticated-length: true"),
            ("none", ", global-padding: true, authenticated-length: true"),
        ] {
            let echo = UdpEcho::start();
            let (running, _) = start_kernel(&format!(
                "  - {{name: p0, type: vmess, server: 127.0.0.1, port: {port}, uuid: {UUID}, alterId: 0, cipher: {cipher}, udp: true{extra}}}\n"
            ));
            let (_control, relay) = udp_associate(running.proxy);
            let target: SocketAddr = format!("127.0.0.1:{}", echo.port).parse().unwrap();
            let payload = format!("marker-vmess-udp{extra}");
            send_datagram(relay, target, payload.as_bytes());
            assert_eq!(
                echo.received(),
                vec![payload.as_bytes().to_vec()],
                "the UDP echo must receive the datagram for vmess{extra}"
            );
        }
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn anytls_uot_shares_one_stream_between_destinations() {
    let port = free_port();
    let listeners = listener(
        "anytls",
        port,
        &format!(", certificate: CERT, private-key: KEY, users: {{user1: \"{ANYTLS_PASSWORD}\"}}"),
    );
    with_udp_peer("anytls-uot-shared-stream", &listeners, |_mihomo, _| {
        let hop = Socks5Hop::start();
        let first = UdpEcho::start();
        let second = UdpEcho::start();
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: anytls, server: 127.0.0.1, port: {port}, password: \"{ANYTLS_PASSWORD}\", sni: localhost, skip-cert-verify: true, udp: true, dialer-proxy: hop}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {}}}\n",
            hop.port,
        ));
        let (_control, relay) = udp_associate(running.proxy);
        let first_target: SocketAddr = format!("127.0.0.1:{}", first.port).parse().unwrap();
        let second_target: SocketAddr = format!("127.0.0.1:{}", second.port).parse().unwrap();
        send_two_targets(
            relay,
            (first_target, b"marker-anytls-target-a"),
            (second_target, b"marker-anytls-target-b"),
        );
        assert_eq!(first.received(), vec![b"marker-anytls-target-a".to_vec()]);
        assert_eq!(second.received(), vec![b"marker-anytls-target-b".to_vec()]);
        assert_eq!(hop.targets(), [format!("127.0.0.1:{port}")]);
        verify_smart_udp_backup(&format!(
            "{{name: Spare, type: anytls, server: 127.0.0.1, port: {port}, password: '{ANYTLS_PASSWORD}', sni: localhost, skip-cert-verify: true, udp: true}}"
        ));
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn shadowsocks_uot_versions_share_one_stream_between_destinations() {
    let port = free_port();
    let listeners = listener(
        "shadowsocks",
        port,
        &format!(", cipher: aes-256-gcm, password: '{SS_PASSWORD}'"),
    );
    with_udp_peer("ss-uot-shared-stream", &listeners, |_mihomo, _| {
        for version in ["", ", udp-over-tcp-version: 2"] {
            let hop = Socks5Hop::start();
            let first = UdpEcho::start();
            let second = UdpEcho::start();
            let (running, _) = start_kernel(&format!(
                "  - {{name: p0, type: ss, server: 127.0.0.1, port: {port}, cipher: aes-256-gcm, password: '{SS_PASSWORD}', udp: true, udp-over-tcp: true{version}, dialer-proxy: hop}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {}}}\n",
                hop.port,
            ));
            let (_control, relay) = udp_associate(running.proxy);
            send_two_targets(
                relay,
                (SocketAddr::from(([127, 0, 0, 1], first.port)), b"marker-ss-uot-target-a"),
                (SocketAddr::from(([127, 0, 0, 1], second.port)), b"marker-ss-uot-target-b"),
            );
            assert_eq!(first.received(), vec![b"marker-ss-uot-target-a".to_vec()]);
            assert_eq!(second.received(), vec![b"marker-ss-uot-target-b".to_vec()]);
            assert_eq!(hop.targets(), [format!("127.0.0.1:{port}")]);
        }
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn vmess_plain_udp_reaches_two_destinations_from_one_association() {
    // Plain `command 2` binds the vmess request to one destination; the pinned
    // outbound opens one packet connection per destination.
    let port = free_port();
    let listeners = vmess_listener(port, UUID, 0);
    with_udp_peer("vmess-plain-two-targets", &listeners, |_mihomo, _| {
        let first = UdpEcho::start();
        let second = UdpEcho::start();
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: vmess, server: 127.0.0.1, port: {port}, uuid: {UUID}, alterId: 0, cipher: auto, udp: true}}\n"
        ));
        let (_control, relay) = udp_associate(running.proxy);
        let first_target: SocketAddr = format!("127.0.0.1:{}", first.port).parse().unwrap();
        let second_target: SocketAddr = format!("127.0.0.1:{}", second.port).parse().unwrap();
        send_two_targets(
            relay,
            (first_target, b"marker-vmess-plain-target-a"),
            (second_target, b"marker-vmess-plain-target-b"),
        );
        assert_eq!(first.received(), vec![b"marker-vmess-plain-target-a".to_vec()]);
        assert_eq!(second.received(), vec![b"marker-vmess-plain-target-b".to_vec()]);
    });
}

const SUBSCRIPTION_TEST_SS_KEY: &str = "ABEiM0RVZneImaq7zN3u/w==";
const SUBSCRIPTION_TEST_SNELL_PSK: &str = "local-snell-v6-test-psk";

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn subscription_transport_ss2022_tcp_through_mihomo() {
    let port = free_port();
    let options = format!("cipher: 2022-blake3-aes-128-gcm, password: '{SUBSCRIPTION_TEST_SS_KEY}'");
    with_peer("ss2022-tcp", &listener("shadowsocks", port, &format!(", {options}")), |sink, _, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: ss, server: 127.0.0.1, port: {port}, {options}}}\n"
        ));
        let marker = "marker-ss2022-tcp";
        let status = connect_while(running.proxy, &format!("127.0.0.1:{}", sink.port), marker.as_bytes(), || {
            expect_marker("ss2022-tcp", sink, marker);
        });
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn subscription_transport_ss2022_udp_through_mihomo() {
    let port = free_port();
    let options = format!("cipher: 2022-blake3-aes-128-gcm, password: '{SUBSCRIPTION_TEST_SS_KEY}'");
    with_udp_peer("ss2022-udp", &listener("shadowsocks", port, &format!(", {options}")), |_, _| {
        let echo = UdpEcho::start();
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: ss, server: 127.0.0.1, port: {port}, {options}, udp: true}}\n"
        ));
        let (_control, relay) = udp_associate(running.proxy);
        let target = SocketAddr::from(([127, 0, 0, 1], echo.port));
        let payload = b"marker-ss2022-udp";
        send_datagram(relay, target, payload);
        assert_eq!(echo.received(), vec![payload.to_vec()]);
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn subscription_transport_snell_v6_tcp_through_mihomo() {
    let port = free_port();
    let options = format!("version: 6, mode: default, psk: '{SUBSCRIPTION_TEST_SNELL_PSK}'");
    with_peer("snell-v6-tcp", &listener("snell", port, &format!(", {options}")), |sink, _, _| {
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: snell, server: 127.0.0.1, port: {port}, {options}, reuse: true}}\n"
        ));
        for marker in ["marker-snell-v6-tcp-a", "marker-snell-v6-tcp-b"] {
            let status = connect_while(running.proxy, &format!("127.0.0.1:{}", sink.port), marker.as_bytes(), || {
                expect_marker("snell-v6-tcp", sink, marker);
            });
            assert_eq!(status, "HTTP/1.1 200 Connection Established");
        }
    });
}

#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn subscription_transport_snell_v6_udp_through_mihomo() {
    let port = free_port();
    let options = format!("version: 6, mode: default, psk: '{SUBSCRIPTION_TEST_SNELL_PSK}'");
    with_udp_peer("snell-v6-udp", &listener("snell", port, &format!(", {options}")), |_, _| {
        let echo = UdpEcho::start();
        let (running, _) = start_kernel(&format!(
            "  - {{name: p0, type: snell, server: 127.0.0.1, port: {port}, {options}, udp: true}}\n"
        ));
        let (_control, relay) = udp_associate(running.proxy);
        let target = SocketAddr::from(([127, 0, 0, 1], echo.port));
        let payload = b"marker-snell-v6-udp";
        send_datagram(relay, target, payload);
        assert_eq!(echo.received(), vec![payload.to_vec()]);
    });
}

#[cfg(feature = "device-vpn")]
#[ignore = "needs the pinned Mihomo peer: set KC_MIHOMO_BIN and run with --ignored"]
#[test]
fn device_tunnel_udp_streams_round_trip_through_mihomo() {
    use billow_kernel::outbound::ipstack;
    use billow_kernel::tunnel::{Ingest, PacketSink, Tunnel, TunnelOptions};

    struct Sink(std::sync::mpsc::SyncSender<Vec<u8>>);
    impl PacketSink for Sink {
        fn emit(&self, packet: &[u8]) -> bool {
            self.0.try_send(packet.to_vec()).is_ok()
        }
    }

    let anytls = free_port();
    let vless = free_port();
    let vmess = free_port();
    let ss = free_port();
    let listeners = format!(
        "{}{}{}{}",
        listener("anytls", anytls, &format!(", certificate: CERT, private-key: KEY, users: {{user1: '{ANYTLS_PASSWORD}'}}")),
        listener("vless", vless, &format!(", certificate: CERT, private-key: KEY, users: [{{username: u1, uuid: {UUID}}}]")),
        vmess_listener(vmess, UUID, 0),
        listener("shadowsocks", ss, &format!(", cipher: aes-256-gcm, password: '{SS_PASSWORD}'")),
    );
    with_udp_peer("device-udp-streams", &listeners, |peer, _| {
        let cases = [
            format!("type: anytls, port: {anytls}, password: '{ANYTLS_PASSWORD}', skip-cert-verify: true, sni: localhost, udp: true"),
            format!("type: vless, port: {vless}, uuid: {UUID}, tls: true, skip-cert-verify: true, udp: true"),
            format!("type: vless, port: {vless}, uuid: {UUID}, tls: true, skip-cert-verify: true, udp: true, packet-encoding: packetaddr"),
            format!("type: vmess, port: {vmess}, uuid: {UUID}, alterId: 0, cipher: auto, udp: true"),
            format!("type: vmess, port: {vmess}, uuid: {UUID}, alterId: 0, cipher: auto, udp: true, packet-encoding: packetaddr"),
            format!("type: vmess, port: {vmess}, uuid: {UUID}, alterId: 0, cipher: auto, udp: true, packet-encoding: xudp"),
            format!("type: ss, port: {ss}, cipher: aes-256-gcm, password: '{SS_PASSWORD}', udp: true, udp-over-tcp: true"),
            format!("type: ss, port: {ss}, cipher: aes-256-gcm, password: '{SS_PASSWORD}', udp: true, udp-over-tcp: true, udp-over-tcp-version: 2"),
        ];
        for (case, proxy) in cases.iter().enumerate() {
            let echo = UdpEcho::start();
            let yaml = format!(
                "mixed-port: {}\nproxies:\n  - {{name: p0, server: 127.0.0.1, {proxy}}}\nrules: ['MATCH,p0']\n",
                free_port(),
            );
            let (send, receive) = std::sync::mpsc::sync_channel(8);
            let tunnel = Tunnel::start(&yaml, peer.dir.clone(), TunnelOptions::default(), Some(Arc::new(Sink(send)))).unwrap();
            let source: SocketAddr = "198.18.0.2:41000".parse().unwrap();
            let target = SocketAddr::from(([127, 0, 0, 1], echo.port));
            let payloads = [format!("device-{case}-first"), format!("device-{case}-second")];
            // Send both before reading the first reply. A reader must be able
            // to finish a partial frame while the writer handles the next datagram.
            for payload in &payloads {
                let packet = ipstack::build_udp_packet(source.ip(), target.ip(), source.port(), target.port(), payload.as_bytes(), 64).unwrap();
                assert_eq!(tunnel.ingest(&packet), Ingest::Accepted, "{proxy}");
            }
            for payload in &payloads {
                let bytes = receive.recv_timeout(Duration::from_secs(8)).unwrap_or_else(|err| panic!("{proxy}: {err}"));
                let ip = ipstack::parse_ip_packet(&bytes).unwrap();
                let udp = ipstack::parse_udp(&ip).unwrap();
                assert_eq!((ip.src, udp.src_port), (target.ip(), target.port()), "{proxy}");
                assert_eq!((ip.dst, udp.dst_port), (source.ip(), source.port()), "{proxy}");
                assert_eq!(udp.payload, payload.as_bytes(), "{proxy}");
            }
            assert_eq!(echo.received(), payloads.map(String::into_bytes), "{proxy}");
            tunnel.stop();
        }
    });
}

#[test]
fn smart_udp_ineligible_members_require_an_explicit_fallback_rule_for_direct() {
    let echo = UdpEcho::start();
    let destination = SocketAddr::from(([127, 0, 0, 1], echo.port));
    for (extra_rule, allowed) in [("", false), ("  - MATCH,DIRECT\n", true)] {
        let yaml = format!(
            "mixed-port: {}\nproxies:\n  - {{name: TCP, type: http, server: 127.0.0.1, port: 9}}\nproxy-groups:\n  - {{name: Smart, type: smart, proxies: [TCP]}}\nrules:\n  - NETWORK,udp,Smart\n{extra_rule}",
            free_port()
        );
        let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, Limits::default()).unwrap();
        let (control, relay) = udp_associate(kernel.listen_addr());
        let reply = try_datagram(relay, destination, b"one payload");
        assert_eq!(reply.is_some(), allowed);
        assert_eq!(echo.received().len(), usize::from(allowed));
        drop(control);
        kernel.stop().unwrap();
    }
}

#[ignore = "set KC_MIHOMO_BIN and KC_SS_WEBSOCKET_PEER and run with --ignored"]
#[test]
fn shadowsocks_websocket_plugins_carry_tcp_and_udp() {
    let Some(front) = std::env::var_os("KC_SS_WEBSOCKET_PEER") else {
        skip(
            "ss-websocket",
            "build tool/kernel-compat/peers/ss-websocket and set KC_SS_WEBSOCKET_PEER",
        );
        return;
    };
    let backend = free_port();
    let listen = listener(
        "shadowsocks",
        backend,
        &format!(", cipher: aes-256-gcm, password: '{SS_PASSWORD}'"),
    );
    with_udp_peer("ss-websocket", &listen, |mihomo, _| {
        struct Peer(Child);
        impl Drop for Peer {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let clear = free_port();
        let secure = free_port();
        let at = |port| format!("127.0.0.1:{port}");
        let logfile = mihomo.dir.join("ss-websocket.log");
        let mut peer = Peer(
            Command::new(front)
                .args([at(clear), at(secure), at(backend)])
                .arg(mihomo.dir.join("cert.pem"))
                .arg(mihomo.dir.join("key.pem"))
                .stderr(std::fs::File::create(&logfile).unwrap())
                .spawn()
                .expect("start WebSocket peer"),
        );
        let log = || std::fs::read_to_string(&logfile).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while [clear, secure]
            .iter()
            .any(|port| TcpStream::connect(at(*port)).is_err())
        {
            assert!(
                peer.0.try_wait().unwrap().is_none() && Instant::now() < deadline,
                "{}",
                log()
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        let pin = certificate_pin(&mihomo.dir);
        let cases = [
            (clear, "v2ray-plugin", "path: '/v2ray?ed=256&q=alpha'", "path=/v2ray host=bing.com marker=fixture query=q=alpha key=true early=true tls=false"),
            (secure, "gost-plugin", "path: /gost, host: ignored.test, tls: true", "path=/gost host=localhost marker=fixture query= key=true early=false tls=true"),
            (secure, "v2ray-plugin", "path: '/plain%20escaped?ed=64&q=x%20y', mux: false, tls: true", "path=/plain%20escaped host=localhost marker=fixture query=q=x+y key=true early=true tls=true"),
            (clear, "gost-plugin", "path: /plain, mux: false", "path=/plain host=localhost marker=fixture query= key=true early=false tls=false"),
            (clear, "v2ray-plugin", "path: /raw, mux: false, v2ray-http-upgrade: true", "path=/raw host=localhost marker=fixture query= key=false early=false tls=false"),
            (secure, "v2ray-plugin", "path: /fast, mux: false, tls: true, v2ray-http-upgrade: true, v2ray-http-upgrade-fast-open: true", "path=/fast host=localhost marker= query= key=false early=false tls=true"),
        ];
        let echo = common::bind_loopback();
        let target = echo.local_addr().unwrap();
        let echo_task = std::thread::spawn(move || {
            for _ in 0..cases.len() {
                let (mut stream, _) = echo.accept().unwrap();
                std::thread::spawn(move || {
                    let mut writer = stream.try_clone().unwrap();
                    let _ = std::io::copy(&mut stream, &mut writer);
                });
            }
        });
        let payload: Vec<u8> = (0..512 * 1024).map(|index| (index % 251) as u8).collect();
        let udp = UdpEcho::start();
        let destination = ([127, 0, 0, 1], udp.port).into();
        let profile = |port, plugin, options: &str, headers: &str, fingerprint: &str, uot: &str| {
            format!("  - {{name: p0, type: ss, server: 127.0.0.1, port: {port}, cipher: aes-256-gcm, password: '{SS_PASSWORD}', udp: true{uot}, plugin: {plugin}, plugin-opts: {{mode: websocket, {options}, headers: {{{headers}}}, fingerprint: '{fingerprint}'}}}}\n")
        };
        for (index, (port, plugin, options, expected)) in cases.into_iter().enumerate() {
            let headers = if index == 0 {
                "X-Test: fixture"
            } else {
                "Host: localhost, X-Test: fixture"
            };
            let uot = format!(
                ", udp-over-tcp: true, udp-over-tcp-version: {}",
                index % 2 + 1
            );
            let running = if index == 5 {
                use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
                let auth = URL_SAFE_NO_PAD.encode(format!("aes-256-gcm:{SS_PASSWORD}"));
                let plugin = format!("v2ray-plugin;mode=websocket;host=localhost;path=/fast;mux=false;tls;fingerprint={pin};v2ray-http-upgrade;v2ray-http-upgrade-fast-open");
                let escaped: String = form_urlencoded::byte_serialize(plugin.as_bytes()).collect();
                start_kernel_with_subscription(&mihomo.dir, &format!("ss://{auth}@127.0.0.1:{port}/?plugin={escaped}&uot=1&udp-over-tcp-version=2#fast\n"))
            } else {
                start_kernel(&profile(port, plugin, options, headers, &pin, &uot)).0
            };
            xhttp::assert_tcp_echo(running.proxy, target, &payload, || {
                format!("{options}\n{}\n{}", log(), mihomo.log())
            });
            let (_control, relay) = udp_associate(running.proxy);
            let tag = format!("websocket-udp-{index}");
            let client = common::bind_loopback_udp();
            udp_exchange_associations(destination, &[(&client, relay, tag.as_bytes())]);
            assert!(udp
                .received()
                .iter()
                .any(|received| received == tag.as_bytes()));
            assert!(log().contains(expected), "{expected}\n{}", log());
        }
        assert!(log().contains("smux stream accepted"));
        assert!(log().contains("v2ray mux stream accepted"));
        assert!(log().contains("tls sni=localhost"));
        assert!(log().contains("raw payload received before upgrade confirmation"));
        echo_task.join().unwrap();

        let (native, _) = start_kernel(&profile(
            backend,
            "gost-plugin",
            "path: /plain",
            "X-Test: native",
            &pin,
            "",
        ));
        let (_control, relay) = udp_associate(native.proxy);
        let client = common::bind_loopback_udp();
        udp_exchange_associations(
            destination,
            &[(&client, relay, b"native UDP bypasses the TCP plugin")],
        );
        assert!(!log().contains("marker=native"));

        let (wrong, _) = start_kernel(&profile(
            secure,
            "v2ray-plugin",
            "path: /plain, mux: false, tls: true",
            "Host: localhost, X-Test: wrong-pin",
            &"a".repeat(64),
            "",
        ));
        let (status, _) = connect(wrong.proxy, &target.to_string(), b"wrong certificate");
        assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
        assert!(!log().contains("marker=wrong-pin"));
    });
}
