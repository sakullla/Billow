//! Drives the real `billow-kernel` process: start, forward via HTTP CONNECT and
//! SOCKS5, reject, stop with SIGINT and start again on the same port.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(feature = "desktop-tun")]
#[path = "cli/desktop.rs"]
mod desktop;
#[path = "cli/family.rs"]
mod family;

fn free_port() -> u16 {
    // Kernel listener ports come from a range the OS does not use for
    // ephemeral binds (macOS and Linux pick `bind(0)` ports above 32,000), so a
    // peer's `bind(0)` cannot grab a just-released port before the kernel
    // binds it. The registry keeps the number unique within this process; a
    // busy slot is skipped.
    static PORTS: std::sync::Mutex<Option<std::collections::BTreeSet<u16>>> =
        std::sync::Mutex::new(None);
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(24_000);
    loop {
        let slot = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let port = 24_000 + slot.wrapping_sub(24_000) % 8_000;
        let mut ports = PORTS.lock().unwrap_or_else(|p| p.into_inner());
        let ports = ports.get_or_insert_with(std::collections::BTreeSet::new);
        if !ports.contains(&port) && TcpListener::bind(("127.0.0.1", port)).is_ok() {
            ports.insert(port);
            return port;
        }
    }
}

/// Loopback echo server in a background thread; returns its port.
fn spawn_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut stream = stream;
                let mut buffer = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buffer) {
                    if n == 0 || stream.write_all(&buffer[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

#[test]
fn fake_ip_journal_recovers_dual_stack_leases_after_forced_exit() {
    use std::net::{IpAddr, UdpSocket};

    let mixed = free_port();
    let dns_port = free_port();
    let echo = spawn_echo();
    let body = format!(
        r#"ipv6: true
profile: {{store-fake-ip: true}}
hosts: {{'new-v4.test': 127.0.0.1, 'new-v6.test': 127.0.0.1}}
dns:
  enable: true
  ipv6: true
  listen: 127.0.0.1:{dns_port}
  use-hosts: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-range6: 'fd00:beef::1/96'
  nameserver: [rcode://name_error]
rules: ['DOMAIN,new-v4.test,DIRECT', 'DOMAIN,new-v6.test,DIRECT', 'MATCH,REJECT']
"#,
    );
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    socket.connect(("127.0.0.1", dns_port)).unwrap();
    let query = |name: &str, qtype: u16| -> IpAddr {
        let mut packet = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&qtype.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        socket.send(&packet).unwrap();
        let mut reply = [0; 512];
        let len = socket.recv(&mut reply).unwrap();
        assert_eq!(&reply[..2], &packet[..2]);
        assert_eq!(reply[3] & 15, 0, "{name}");
        assert_eq!(&reply[6..8], &[0, 1], "{name}");
        if qtype == 1 {
            IpAddr::from(<[u8; 4]>::try_from(&reply[len - 4..len]).unwrap())
        } else {
            IpAddr::from(<[u8; 16]>::try_from(&reply[len - 16..len]).unwrap())
        }
    };
    let mut process = KernelProcess::start_body(&body, mixed);
    let hot_v4 = query("hot.test", 1);
    let cold_v4 = query("cold.test", 1);
    for index in 0..998 {
        query(&format!("lease-{index}.test"), 1);
    }
    assert_eq!(query("hot.test", 1), hot_v4);
    let old_v4 = query("old-v4.test", 1);
    let old_v6 = query("old-v6.test", 28);
    process.child.kill().unwrap();
    process.child.wait().unwrap();
    let cache = process.config.parent().unwrap();
    std::fs::OpenOptions::new().append(true).open(cache.join("fake-ip.journal"))
        .unwrap().write_all(b"{\"ip\":\"").unwrap();

    let mut process = KernelProcess::start_body(&body, mixed);
    let proxy = SocketAddr::from(([127, 0, 0, 1], mixed));
    let status = |ip| http_connect(proxy, &SocketAddr::new(ip, echo).to_string()).unwrap().1;
    assert!(status(cold_v4).contains("502"), "the evicted lease is still missing");
    assert!(status(hot_v4).contains("403"), "the hot lease survived journal replay");
    let fresh_v4 = query("new-v4.test", 1);
    let fresh_v6 = query("new-v6.test", 28);
    assert_ne!(old_v4, fresh_v4);
    assert_ne!(old_v6, fresh_v6);
    for ip in [old_v4, old_v6] {
        assert!(status(ip).contains("403"), "the old rule still applies to {ip}");
    }
    for ip in [fresh_v4, fresh_v6] {
        let (mut stream, reply) = http_connect(proxy, &SocketAddr::new(ip, echo).to_string()).unwrap();
        assert!(reply.contains("200"));
        stream.write_all(b"fresh").unwrap();
        let mut data = [0; 5];
        stream.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"fresh");
    }
    assert!(process.sigint().status.success());
    std::fs::remove_dir_all(cache).unwrap();
}

/// Minimal SOCKS5 server for the CLI test: it dials the requested target and
/// relays bytes, recording the target it accepted. The CLI process is the
/// client here, so a tunnel through it proves the protocol outbound works in
/// the shipped entry point, not just in the library.
fn spawn_socks5_peer() -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::sync::{Arc, Mutex};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let log = log.clone();
            std::thread::spawn(move || {
                let mut stream = stream;
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                let mut head = [0u8; 2];
                if stream.read_exact(&mut head).is_err() || head[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; head[1] as usize];
                if stream.read_exact(&mut methods).is_err() {
                    return;
                }
                if stream.write_all(&[0x05, 0x00]).is_err() {
                    return;
                }
                let mut request = [0u8; 4];
                if stream.read_exact(&mut request).is_err() || request[1] != 0x01 {
                    return;
                }
                let host = match request[3] {
                    0x01 => {
                        let mut addr = [0u8; 4];
                        stream.read_exact(&mut addr).unwrap();
                        std::net::Ipv4Addr::from(addr).to_string()
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        stream.read_exact(&mut len).unwrap();
                        let mut name = vec![0u8; len[0] as usize];
                        stream.read_exact(&mut name).unwrap();
                        String::from_utf8_lossy(&name).to_string()
                    }
                    _ => return,
                };
                let mut port = [0u8; 2];
                stream.read_exact(&mut port).unwrap();
                let port = u16::from_be_bytes(port);
                log.lock().unwrap().push(format!("{host}:{port}"));
                let Ok(mut upstream) = TcpStream::connect((host.as_str(), port)) else {
                    let _ = stream.write_all(&[0x05, 0x05, 0, 1, 0, 0, 0, 0, 0, 0]);
                    return;
                };
                if stream
                    .write_all(&[0x05, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                    .is_err()
                {
                    return;
                }
                let (mut up_r, mut stream_w) =
                    (upstream.try_clone().unwrap(), stream.try_clone().unwrap());
                let back = std::thread::spawn(move || {
                    let _ = std::io::copy(&mut stream, &mut upstream);
                });
                let _ = std::io::copy(&mut up_r, &mut stream_w);
                let _ = back.join();
            });
        }
    });
    (port, seen)
}

struct KernelProcess {
    child: Child,
    config: PathBuf,
}

impl KernelProcess {
    fn start(rules: &[&str], port: u16) -> KernelProcess {
        let body = rules
            .iter()
            .map(|r| format!("  - '{r}'\n"))
            .collect::<String>();
        KernelProcess::start_body(&format!("rules:\n{body}"), port)
    }

    /// Start the process from the part of the YAML below the listener line.
    fn start_body(body: &str, port: u16) -> KernelProcess {
        let dir = std::env::temp_dir().join(format!("billow-cli-{}-{port}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("config.yaml");
        std::fs::write(
            &config,
            format!("mixed-port: {port}\nlog-level: info\n{body}"),
        )
        .unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_billow-kernel"));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            command.creation_flags(CREATE_NEW_PROCESS_GROUP);
        }
        let mut child = command
            .arg(&config)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn billow-kernel");
        wait_for_port(port, &mut child);
        KernelProcess { child, config }
    }

    fn sigint(&mut self) -> std::process::Output {
        #[cfg(unix)]
        {
            unsafe {
                extern "C" {
                    fn kill(pid: i32, sig: i32) -> i32;
                }
                assert_eq!(kill(self.child.id() as i32, 2), 0, "send SIGINT");
            }
        }
        #[cfg(windows)]
        {
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn GenerateConsoleCtrlEvent(event: u32, group: u32) -> i32;
            }
            const CTRL_BREAK_EVENT: u32 = 1;
            let sent = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, self.child.id()) };
            assert_ne!(sent, 0, "send Ctrl+Break: {}", std::io::Error::last_os_error());
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = self.child.kill();
        }
        wait_with_timeout(&mut self.child, Duration::from_secs(10))
    }
}

impl Drop for KernelProcess {
    fn drop(&mut self) {
        if self.child.try_wait().is_ok_and(|status| status.is_none()) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn wait_with_timeout(child: &mut Child, timeout: Duration) -> std::process::Output {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let mut stdout = String::new();
            let mut stderr = String::new();
            if let Some(mut out) = child.stdout.take() {
                let _ = out.read_to_string(&mut stdout);
            }
            if let Some(mut err) = child.stderr.take() {
                let _ = err.read_to_string(&mut stderr);
            }
            return std::process::Output {
                status,
                stdout: stdout.into_bytes(),
                stderr: stderr.into_bytes(),
            };
        }
        assert!(
            Instant::now() < deadline,
            "kernel did not exit within {timeout:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_port(port: u16, child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().expect("wait for billow-kernel") {
            // The process has exited, so draining the pipes cannot block.
            let mut stdout = String::new();
            let mut stderr = String::new();
            if let Some(mut out) = child.stdout.take() {
                let _ = out.read_to_string(&mut stdout);
            }
            if let Some(mut err) = child.stderr.take() {
                let _ = err.read_to_string(&mut stderr);
            }
            panic!(
                "kernel exited with {status} before listening on {port}: {stdout}
{stderr}"
            );
        }
        if kernel_ready(port) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("kernel never listened on {port}");
}

/// A bare TCP connect only proves *some* listener owns the port; the mixed
/// inbound's SOCKS5 method negotiation proves the kernel itself is serving.
/// The read timeout keeps a foreign listener from stalling the probe.
fn kernel_ready(port: u16) -> bool {
    let address: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let Ok(mut stream) = TcpStream::connect_timeout(&address, Duration::from_millis(250)) else {
        return false;
    };
    if stream
        .set_read_timeout(Some(Duration::from_millis(500)))
        .is_err()
    {
        return false;
    }
    if stream.write_all(&[0x05, 0x01, 0x00]).is_err() {
        return false;
    }
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).is_ok() && reply == [0x05, 0x00]
}

/// Connect to the kernel's listener, retrying a refused connection for a short
/// while (the listener can be up a moment after the readiness probe under load;
/// a kernel that is gone still fails within the deadline).
fn connect_retry(proxy: SocketAddr) -> std::io::Result<TcpStream> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match TcpStream::connect_timeout(&proxy, Duration::from_secs(1)) {
            Ok(stream) => return Ok(stream),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                if Instant::now() >= deadline {
                    return Err(error);
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => return Err(error),
        }
    }
}

fn http_connect(proxy: SocketAddr, authority: &str) -> std::io::Result<(TcpStream, String)> {
    let mut stream = connect_retry(proxy)?;
    stream.write_all(
        format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes(),
    )?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte)? == 0 {
            break;
        }
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head).to_string();
    let status = text.lines().next().unwrap_or_default().to_string();
    Ok((stream, status))
}

fn socks5_connect(proxy: SocketAddr, host: &str, port: u16) -> std::io::Result<TcpStream> {
    let mut stream = connect_retry(proxy)?;
    stream.write_all(&[0x05, 0x01, 0x00])?;
    let mut selection = [0u8; 2];
    stream.read_exact(&mut selection)?;
    let mut request = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request)?;
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply)?;
    if reply[1] != 0 {
        return Err(std::io::Error::other(format!(
            "socks reply 0x{:02x}",
            reply[1]
        )));
    }
    let mut rest = [0u8; 6];
    stream.read_exact(&mut rest)?;
    Ok(stream)
}

fn roundtrip(stream: &mut TcpStream, payload: &[u8]) -> Vec<u8> {
    stream.write_all(payload).unwrap();
    let mut got = vec![0u8; payload.len()];
    stream.read_exact(&mut got).unwrap();
    got
}

fn identity_line(stdout: &[u8]) -> String {
    String::from_utf8_lossy(stdout)
        .lines()
        .find(|line| line.starts_with("instance="))
        .unwrap_or_default()
        .to_string()
}

#[test]
fn process_forwards_both_protocols_rejects_and_restarts() {
    let echo_port = spawn_echo();
    let port = free_port();
    let rules = ["DOMAIN-SUFFIX,blocked.test,REJECT", "MATCH,DIRECT"];

    for round in 0..2 {
        let mut kernel = KernelProcess::start(&rules, port);
        let proxy: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

        // HTTP CONNECT to the echo endpoint.
        let (mut tunnel, status) = http_connect(proxy, &format!("127.0.0.1:{echo_port}")).unwrap();
        assert_eq!(
            status, "HTTP/1.1 200 Connection Established",
            "round {round}"
        );
        assert_eq!(roundtrip(&mut tunnel, b"http-payload"), b"http-payload");
        drop(tunnel);

        // SOCKS5 to the same endpoint on the same port.
        let mut tunnel = socks5_connect(proxy, "127.0.0.1", echo_port).unwrap();
        assert_eq!(roundtrip(&mut tunnel, b"socks-payload"), b"socks-payload");
        drop(tunnel);

        // A REJECT rule blocks the request.
        let (_tunnel, status) = http_connect(proxy, &format!("blocked.test:{echo_port}")).unwrap();
        assert_eq!(status, "HTTP/1.1 403 Forbidden");

        let output = kernel.sigint();
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert!(
            output.status.success(),
            "round {round} exit: {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let identity = identity_line(&output.stdout);
        assert!(
            identity.contains(&format!("listen=127.0.0.1:{port}")),
            "{identity}"
        );
        assert!(identity.contains("version="), "{identity}");
        assert!(identity.contains("pid="), "{identity}");
        assert!(stdout.contains("completed="), "{stdout}");
        // The port is free again, so the next round can bind it.
        assert!(
            TcpListener::bind(("127.0.0.1", port)).is_ok(),
            "round {round}: port released after SIGINT"
        );
        let _ = std::fs::remove_file(&kernel.config);
    }
}

#[test]
fn process_rejects_unimplemented_config_and_exits_non_zero() {
    let dir = std::env::temp_dir().join(format!("billow-cli-bad-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("bad.yaml");
    std::fs::write(&config, "rules:\n  - 'UNSUPPORTED-RULE,example.com,DIRECT'\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_billow-kernel"))
        .arg(&config)
        .args(["--check", "--port", "0"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("[unsupported]"), "{stderr}");
    assert!(stderr.contains("rule type 'UNSUPPORTED-RULE'"), "{stderr}");

    let profile = "proxies: [{name: p, type: ss, server: 127.0.0.1, port: 1, cipher: aes-256-gcm, password: p, plugin: obfs, plugin-opts: {mode: tls}}]\nrules: ['MATCH,p']\n";
    for (yaml, strict, reject) in [
        (profile.replace("mode: tls", "mode: invalid"), false, false),
        (profile.replace("mode: tls", "mode: invalid"), true, true),
        (profile.to_string(), true, false),
    ] {
        std::fs::write(&config, yaml).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_billow-kernel"));
        command.arg(&config).args(["--check", "--port", "0"]);
        if strict {
            command.arg("--strict");
        }
        let output = command.output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(!output.status.success(), reject, "{stderr}");
        if reject {
            assert!(stderr.contains("'plugin-opts.mode'"), "{stderr}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn check_rejects_a_provider_path_outside_the_configuration_root() {
    let dir = std::env::temp_dir().join(format!("billow-cli-paths-{}", std::process::id()));
    let config_dir = dir.join("config");
    std::fs::create_dir_all(config_dir.join("providers")).unwrap();
    std::fs::write(config_dir.join("providers/domain.txt"), "+.inside.example\n").unwrap();
    std::fs::write(dir.join("outside.txt"), "+.outside.example\n").unwrap();
    let config = config_dir.join("config.yaml");
    let port = free_port();
    std::fs::write(
        &config,
        format!(
            "mixed-port: {port}\nrule-providers:\n  r:\n    type: file\n    behavior: domain\n    format: text\n    path: ../outside.txt\nrules: ['RULE-SET,r,REJECT', 'MATCH,DIRECT']\n"
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_billow-kernel"))
        .arg(&config)
        .args(["--check", "--port", "0"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("not a subpath"), "{stderr}");

    // The legal relative path resolves against the config directory and
    // passes --check.
    std::fs::write(
        &config,
        format!(
            "mixed-port: {port}\nrule-providers:\n  r:\n    type: file\n    behavior: domain\n    format: text\n    path: providers/domain.txt\nrules: ['RULE-SET,r,REJECT', 'MATCH,DIRECT']\n"
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_billow-kernel"))
        .arg(&config)
        .args(["--check", "--port", "0"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("configuration accepted"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn check_accepts_live_ports_without_contacting_providers_or_writing_state() {
    let dir = std::env::temp_dir().join(format!("billow-cli-preflight-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("profile.yaml");
    let primary = TcpListener::bind("127.0.0.1:0").unwrap();
    let extra = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    upstream.set_nonblocking(true).unwrap();
    let addr = upstream.local_addr().unwrap();
    let yaml = format!(
        "mixed-port: {}\nlisteners: [{{name: other, type: socks, listen: 127.0.0.1, port: {}}}]\n\
         profile: {{store-selected: true, store-fake-ip: true}}\n\
         dns: {{enable: true, enhanced-mode: fake-ip, nameserver: [1.1.1.1]}}\n\
         rule-providers: {{rp: {{type: http, behavior: domain, url: 'http://{addr}/rp', path: rules.yaml}}}}\n\
         proxy-providers: {{pp: {{type: http, url: 'http://{addr}/pp', path: proxies.yaml}}}}\n\
         proxy-groups: [{{name: Selection, type: select, use: [pp]}}]\n\
         rules: ['RULE-SET,rp,Selection','MATCH,DIRECT']\n",
        primary.local_addr().unwrap().port(),
        extra.local_addr().unwrap().port(),
    );
    std::fs::write(&config, yaml).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_billow-kernel"))
        .arg(&config)
        .arg("--check")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "configuration accepted");
    assert_eq!(upstream.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn check_preserves_an_existing_unix_controller() {
    use std::os::unix::net::{UnixListener, UnixStream};

    // Keep the socket pathname within sockaddr_un even when TMPDIR is long.
    let dir = PathBuf::from("/tmp").join(format!("billow-cli-check-unix-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let socket = dir.join("control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let config = dir.join("profile.yaml");
    std::fs::write(&config, format!("external-controller-unix: '{}'\n", socket.display())).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_billow-kernel"))
        .arg(&config)
        .args(["--check", "--port", "0"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let _connection = UnixStream::connect(&socket).unwrap();
    listener.accept().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn check_compiles_http_fallback_and_local_rule_payloads() {
    let dir = std::env::temp_dir().join(format!("billow-cli-check-payload-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("profile.yaml");
    std::fs::write(dir.join("rules.yaml"), "payload: ['INVALID-RULE,host']\n").unwrap();
    for vehicle in ["type: file, path: rules.yaml", "type: http, url: 'http://127.0.0.1:1/r', payload: ['INVALID-RULE,host']"] {
        std::fs::write(&config, format!(
            "rule-providers: {{local: {{behavior: classical, {vehicle}}}}}\nrules: ['RULE-SET,local,REJECT']\n"
        )).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_billow-kernel"))
            .arg(&config)
            .arg("--check")
            .output()
            .unwrap();
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("INVALID-RULE"), "{error}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn process_forwards_through_a_protocol_outbound() {
    let (peer_port, seen) = spawn_socks5_peer();
    let echo_port = spawn_echo();
    let port = free_port();
    let kernel = KernelProcess::start_body(
        &format!(
            "proxies:\n  - {{name: p0, type: socks5, server: 127.0.0.1, port: {peer_port}}}\nrules:\n  - 'MATCH,p0'\n"
        ),
        port,
    );
    let proxy: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let (mut tunnel, status) = http_connect(proxy, &format!("127.0.0.1:{echo_port}")).unwrap();
    assert_eq!(status, "HTTP/1.1 200 Connection Established");
    assert_eq!(
        roundtrip(&mut tunnel, b"cli-through-socks5"),
        b"cli-through-socks5"
    );
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        [format!("127.0.0.1:{echo_port}")]
    );
    drop(tunnel);
    let mut kernel = kernel;
    let output = kernel.sigint();
    assert!(output.status.success());
}

/// One process checks the shared configuration path for the outbounds whose
/// protocol behavior is exercised separately against controlled peers.
#[test]
fn process_loads_outbounds_and_reports_a_failed_dial() {
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let warp_key = "MHcCAQEEIDKh56LbUI7PTfKO5ojiPkNrK2H8jcLrmfdlhv3TsqRzoAoGCCqGSM49AwEHoUQDQgAEMAUkhPqJXQGTsDj6a3yC7F2zxIWXs6UJCc/Mwr6wL3GWgqbrP6tvB52ZUbnalrJXSxMwUFXDTHNqxPhpzzUawA==";
    let endpoint_key = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEMAUkhPqJXQGTsDj6a3yC7F2zxIWXs6UJCc/Mwr6wL3GWgqbrP6tvB52ZUbnalrJXSxMwUFXDTHNqxPhpzzUawA==";
    let ca = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
    let port = free_port();
    let closed = free_port();
    let echo = spawn_echo();
    let mut kernel = KernelProcess::start_body(
        &format!(
            r#"proxies:
  - {{name: vm, type: vmess, server: 127.0.0.1, port: {closed}, uuid: 9d0cb9d0-964f-4ef6-897d-6c6b3ccf9e68, alterId: 0, cipher: auto}}
  - {{name: sn, type: snell, server: 127.0.0.1, port: {closed}, psk: p, version: 2}}
  - {{name: tt, type: trusttunnel, server: 127.0.0.1, port: {closed}, username: u, password: p}}
  - {{name: gr, type: gost-relay, server: 127.0.0.1, port: {closed}, forward: true, username: u, password: p}}
  - {{name: sh, type: ssh, server: 127.0.0.1, port: {closed}, username: u, password: p}}
  - {{name: sr, type: ssr, server: 127.0.0.1, port: {closed}, cipher: aes-256-cfb, password: p, protocol: origin, obfs: plain}}
  - {{name: mi, type: mieru, server: 127.0.0.1, port: {closed}, transport: TCP, username: u, password: p}}
  - {{name: su, type: sudoku, server: 127.0.0.1, port: {closed}, key: cli-key}}
  - {{name: sq, type: shadowquic, server: 127.0.0.1, port: {closed}, username: alice, password: secret, sni: localhost, udp-over-stream: false}}
  - {{name: mq-ip, type: masque, server: 127.0.0.1, port: {closed}, udp: true, private-key: '{warp_key}', public-key: '{endpoint_key}', ip: 172.16.0.2, ipv6: fd00::2, uri: https://cloudflareaccess.com, mtu: 1280, ip-stack: {{mode: auto}}, remote-dns-resolve: true, dns: [1.1.1.1]}}
  - {{name: mq-udp, type: masque, server: 127.0.0.1, port: {closed}, udp: true, skip-cert-verify: true}}
  - {{name: wg, type: wireguard, private-key: {key}, ip: 10.13.13.2, peers: [{{server: 127.0.0.1, port: 51820, public-key: {key}, allowed-ips: [0.0.0.0/0]}}]}}
  - {{name: ov, type: openvpn, server: 127.0.0.1, port: 1194, ca: "{ca}"}}
  - {{name: ts, type: tailscale, server: 127.0.0.1, port: 1}}
  - {{name: zt, type: zerotier, network: 8056c2e21c000001}}
  - {{name: et, type: easytier, network-name: billow-test, network-secret: s, peers: ['udp://127.0.0.1:11010']}}
rules: ['MATCH,vm']
"#
        ),
        port,
    );
    let proxy = SocketAddr::from(([127, 0, 0, 1], port));
    let (_, status) = http_connect(proxy, &format!("127.0.0.1:{echo}")).unwrap();
    assert_eq!(status, "HTTP/1.1 502 Bad Gateway");
    let output = kernel.sigint();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    for entry in [
        "vm=vmess", "sn=snell", "tt=trusttunnel", "gr=gost-relay", "sh=ssh",
        "sr=ssr", "mi=mieru", "su=sudoku", "sq=shadowquic", "mq-ip=masque",
        "mq-udp=masque", "wg=wireguard", "ov=openvpn", "ts=tailscale",
        "zt=zerotier", "et=easytier",
    ] {
        assert!(stdout.contains(entry), "missing {entry}: {stdout}");
    }
}

/// T23 group entry: `--select` fixes a group, `--print-groups` exposes the
/// status line, and `--cache-dir` persists the choice for the next process.
#[test]
fn process_prints_groups_and_persists_a_selection() {
    let dir = std::env::temp_dir().join(format!("billow-cli-groups-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port = free_port();
    let config = dir.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "mixed-port: {port}\nprofile: {{store-selected: true}}\nproxies:\n  - {{name: A, type: socks5, server: 127.0.0.1, port: 9}}\n  - {{name: B, type: socks5, server: 127.0.0.1, port: 9}}\nproxy-groups:\n  - {{name: G, type: select, proxies: [A, B]}}\nrules:\n  - 'MATCH,G'\n"
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_billow-kernel"))
        .arg(&config)
        .arg("--cache-dir")
        .arg(&dir)
        .args(["--select", "G=B", "--print-groups", "--wait-ms", "0"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("GROUPS "), "{stdout}");
    assert!(stdout.contains("\"now\":\"B\""), "{stdout}");
    assert!(dir.join("cache.yaml").exists(), "selection cache written");

    let output = Command::new(env!("CARGO_BIN_EXE_billow-kernel"))
        .arg(&config)
        .arg("--cache-dir")
        .arg(&dir)
        .args(["--print-groups", "--wait-ms", "0"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("\"now\":\"B\""),
        "the next process restores the cached selection: {stdout}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
