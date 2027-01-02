use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;

struct ServerChild(Child);

impl Drop for ServerChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Start the server on a port it picks itself and read the address from its own
/// output. Picking a port here and releasing it is not safe: a server that
/// another test spawns at that moment inherits the listener and keeps the port,
/// which then accepts connections that nobody serves.
fn spawn_server(command: &mut Command) -> (ServerChild, SocketAddr) {
    command.args(["--listen", "127.0.0.1:0"]).stderr(Stdio::piped());
    let mut attempts = 0;
    let child = loop {
        match command.spawn() {
            Ok(child) => break child,
            Err(err) if err.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 10 => {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => panic!("spawn billow-server: {err:?}"),
        }
    };
    let mut guard = ServerChild(child);
    let output = BufReader::new(guard.0.stderr.take().unwrap());
    let (lines, printed) = std::sync::mpsc::channel();
    // Reads to the end, so that the server can always write.
    std::thread::spawn(move || {
        for line in output.lines().map_while(Result::ok) {
            let _ = lines.send(line);
        }
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut seen = Vec::new();
    while let Ok(line) = printed.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        if let Some((_, addr)) = line.split_once("Listen   : http://") {
            return (guard, addr.trim().parse().expect("listen address"));
        }
        seen.push(line);
    }
    panic!("billow-server did not report its address: {seen:?}");
}

fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String, String) {
    let (status, head, body) = http_bytes(addr, method, path, headers, body);
    (status, head, String::from_utf8(body).unwrap())
}

fn http_bytes(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect to billow-server");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set timeout");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).expect("write request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");
    let split = raw
        .windows(4)
        .position(|p| p == b"\r\n\r\n")
        .expect("split http response");
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("parse status code");
    (status, head.to_string(), raw[split + 4..].to_vec())
}

#[test]
fn real_binary_serves_embedded_spa_enforces_auth_and_runs_rpc() {
    let dir = std::env::temp_dir().join(format!(
        "billow-server-bin-e2e-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let bin = env!("CARGO_BIN_EXE_billow-server");
    let (_guard, addr) = spawn_server(
        Command::new(bin)
            .args([
                "--data-dir",
                dir.to_str().unwrap(),
                "--secret",
                "router-pass-2026",
            ])
            .stdout(Stdio::null()),
    );

    // 1. Embedded frontend dist/index.html is served at `/` and SPA fallback paths.
    let (status, head, body) = http_request(addr, "GET", "/", &[], "");
    assert_eq!(status, 200);
    assert!(head.to_ascii_lowercase().contains("text/html"));
    assert!(body.contains(r#"name="billow-server""#));
    assert!(
        body.contains("<div id=\"app\">") || body.contains("Billow"),
        "expected embedded SPA HTML, got: {}",
        &body[..body.len().min(200)]
    );

    let (status, _, fallback_body) = http_request(addr, "GET", "/proxies", &[], "");
    assert_eq!(status, 200);
    assert_eq!(fallback_body, body);

    // A checkout without dist/ serves the build instructions instead.
    if let Some(script) = body
        .split("src=\"")
        .filter_map(|part| part.split('"').next())
        .find(|path| path.starts_with("/assets/") && path.ends_with(".js"))
    {
        let (status, head, compressed) =
            http_bytes(addr, "GET", script, &[("Accept-Encoding", "gzip, br")], "");
        assert_eq!(status, 200);
        assert!(head.to_lowercase().contains("content-encoding: gzip"));
        assert!(head.to_lowercase().contains("vary: accept-encoding"));
        let (_, head, plain) =
            http_bytes(addr, "GET", script, &[("Accept-Encoding", "gzip;q=0")], "");
        assert!(!head.to_lowercase().contains("content-encoding"));
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(&compressed[..])
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, plain);
        assert!(compressed.len() < plain.len());
    }

    // 2. Auth status reports server mode + auth required + not authenticated yet.
    let (status, _, body) = http_request(addr, "GET", "/api/auth/status", &[], "");
    assert_eq!(status, 200);
    let status_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(status_json["mode"], "server");
    assert_eq!(status_json["auth_required"], true);
    assert_eq!(status_json["authenticated"], false);

    // 3. Unauthenticated RPC and SSE are rejected with 401.
    let (status, _, _) = http_request(
        addr,
        "POST",
        "/api/rpc/profile_state",
        &[("Content-Type", "application/json")],
        "{}",
    );
    assert_eq!(status, 401);

    let (status, _, _) = http_request(addr, "GET", "/api/events", &[], "");
    assert_eq!(status, 401);

    // 4. Wrong password is rejected with 401.
    let (status, _, _) = http_request(
        addr,
        "POST",
        "/api/auth/login",
        &[("Content-Type", "application/json")],
        r#"{"secret":"wrong-pass"}"#,
    );
    assert_eq!(status, 401);

    // 5. Correct password returns 200 + HttpOnly cookie.
    let (status, head, body) = http_request(
        addr,
        "POST",
        "/api/auth/login",
        &[("Content-Type", "application/json")],
        r#"{"secret":"router-pass-2026"}"#,
    );
    assert_eq!(status, 200);
    assert!(body.contains("\"authenticated\":true"));
    let cookie_line = head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .expect("Set-Cookie header");
    assert!(cookie_line.contains("HttpOnly"));
    let cookie_pair = cookie_line
        .split_once(':')
        .unwrap()
        .1
        .trim()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // 6. Cookie-authenticated auth status reports authenticated=true.
    let (status, _, body) = http_request(
        addr,
        "GET",
        "/api/auth/status",
        &[("Cookie", &cookie_pair)],
        "",
    );
    assert_eq!(status, 200);
    let status_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(status_json["authenticated"], true);

    // Tailscale RPCs are authenticated and non-cacheable even when the kernel is down.
    for (path, args) in [
        ("/api/rpc/tailscale_login", r#"{"node":"Office","check":false}"#),
        ("/api/rpc/tailscale_status", r#"{"node":"Office"}"#),
        ("/api/rpc/tailscale_ping", r#"{"node":"Office","target":"100.64.0.2"}"#),
        ("/api/rpc/tailscale_logout", r#"{"node":"Office"}"#),
    ] {
        assert_eq!(http_request(addr, "POST", path, &[], args).0, 401, "{path}");
        let (status, headers, response) = http_request(addr, "POST", path, &[("Cookie", &cookie_pair)], args);
        assert_eq!(status, 400, "{path}");
        assert!(headers.to_ascii_lowercase().contains("cache-control: no-store"), "{path}: {headers}");
        assert_eq!(serde_json::from_str::<Value>(&response).unwrap()["error"], "kernel_unavailable", "{path}");
    }

    // 7. Cookie-authenticated RPCs return expected payloads with server_mode=true.
    let (status, _, body) = http_request(
        addr,
        "POST",
        "/api/rpc/shell_state",
        &[
            ("Content-Type", "application/json"),
            ("Cookie", &cookie_pair),
        ],
        "{}",
    );
    assert_eq!(status, 200);
    let shell_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(shell_json["server_mode"], true);
    assert!(shell_json["locale"].as_str().is_some());

    let (status, _, body) = http_request(
        addr,
        "POST",
        "/api/rpc/app_info",
        &[
            ("Content-Type", "application/json"),
            ("Cookie", &cookie_pair),
        ],
        "{}",
    );
    assert_eq!(status, 200);
    let app_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(app_json["server_mode"], true);
    assert!(app_json["data_dir"].as_str().is_some());

    // 8. Bearer token auth works for scripting / automation & mutating RPCs persist state.
    let (status, _, body) = http_request(
        addr,
        "POST",
        "/api/rpc/add_local_profile",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer router-pass-2026"),
        ],
        r#"{"name":"SoftRouter LAN","content":"proxies:\n  - name: demo-ss\n    type: ss\n    server: 1.2.3.4\n    port: 443\n    cipher: aes-128-gcm\n    password: demo\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - demo-ss\nrules:\n  - MATCH,Proxy\n"}"#,
    );
    assert_eq!(status, 200);
    let snap: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(snap["profiles"].as_array().unwrap().len(), 1);
    assert_eq!(snap["profiles"][0]["name"], "SoftRouter LAN");

    // 9. Logout clears the cookie.
    let (status, head, _) = http_request(addr, "POST", "/api/auth/logout", &[], "");
    assert_eq!(status, 200);
    assert!(head.to_ascii_lowercase().contains("max-age=0"));

    drop(_guard);
    let _ = std::fs::remove_dir_all(&dir);
}

fn start_panel(dir: &std::path::Path, args: &[&str]) -> (ServerChild, SocketAddr) {
    start_panel_with_binary(std::path::Path::new(env!("CARGO_BIN_EXE_billow-server")), dir, args)
}

fn start_panel_with_binary(
    binary: &std::path::Path,
    dir: &std::path::Path,
    args: &[&str],
) -> (ServerChild, SocketAddr) {
    spawn_server(
        Command::new(binary)
            .env_remove("BILLOW_ALLOW_LAN")
            .env_remove("BILLOW_ENGINE")
            .env_remove("BILLOW_TUN")
            .env_remove("BILLOW_GEO_DIR")
            // Not the kernel home of whoever runs the tests, with the GEO data in it.
            .env("CLASH_HOME_DIR", dir.join("kernel-home"))
            .args(["--no-auth", "--data-dir"])
            .arg(dir)
            .args(args),
    )
}

fn rpc(addr: SocketAddr, command: &str, args: Value) -> Value {
    let (code, _, body) = http_request(
        addr,
        "POST",
        &format!("/api/rpc/{command}"),
        &[],
        &args.to_string(),
    );
    assert_eq!(code, 200, "{command}: {body}");
    serde_json::from_str(&body).unwrap()
}

#[test]
fn web_panel_requires_a_running_kernel_for_node_tests() {
    let dir = tempfile::tempdir().unwrap();
    let (_guard, addr) = start_panel(dir.path(), &[]);
    let state = rpc(addr, "profile_state", Value::Null);
    assert_eq!(state["offline_node_test"], false);
}

#[test]
fn lan_preferences_survive_restart_and_explicit_flags_override_them() {
    let dir = tempfile::tempdir().unwrap();
    let (guard, addr) = start_panel(dir.path(), &[]);
    let mut settings = rpc(addr, "profile_state", Value::Null)["settings"].take();
    assert_eq!(settings["allow_lan"], true);
    settings["allow_lan"] = false.into();
    let saved = rpc(
        addr,
        "save_kernel_settings",
        serde_json::json!({"settings":settings}),
    );
    assert_eq!(saved["settings"]["allow_lan"], false);
    drop(guard);

    let (guard, addr) = start_panel(dir.path(), &[]);
    assert_eq!(
        rpc(addr, "profile_state", Value::Null)["settings"]["allow_lan"],
        false
    );
    drop(guard);

    let (guard, addr) = start_panel(dir.path(), &["--allow-lan"]);
    let settings = rpc(addr, "profile_state", Value::Null)["settings"].take();
    assert_eq!(settings["allow_lan"], true);
    rpc(
        addr,
        "add_local_profile",
        serde_json::json!({"name":"router","content":"mixed-port: 7890"}),
    );
    drop(guard);

    let (_guard, addr) = start_panel(dir.path(), &["--no-lan"]);
    assert_eq!(
        rpc(addr, "profile_state", Value::Null)["settings"]["allow_lan"],
        false
    );
    let (status, _, _) = http_request(
        addr,
        "POST",
        "/api/rpc/set_system_proxy",
        &[],
        r#"{"enabled":true}"#,
    );
    assert_eq!(status, 400);
}

#[test]
fn explicit_binaries_are_visible_and_engine_switches_update_state() {
    let dir = tempfile::tempdir().unwrap();
    let binary = env!("CARGO_BIN_EXE_billow-server");
    let (_guard, addr) = start_panel(
        dir.path(),
        &[
            "--mihomo-path",
            binary,
            "--rust-kernel-path",
            binary,
            "--engine",
            "mihomo",
        ],
    );
    let engines = rpc(addr, "kernel_engines", Value::Null);
    assert_eq!(engines["mihomo"]["available"], true);
    assert_eq!(engines["rust"]["available"], true);
    assert_eq!(rpc(addr, "kernel_state", Value::Null)["ready"], true);
    assert_eq!(
        rpc(
            addr,
            "set_kernel_engine",
            serde_json::json!({"engine":"rust"})
        )["engine"],
        "rust"
    );
    assert_eq!(rpc(addr, "kernel_engines", Value::Null)["selected"], "rust");
    // Without a connection a speed test is refused, for the exit and for a node.
    for args in [
        serde_json::json!({"downloadOnly":true}),
        serde_json::json!({"node":"JP-01"}),
    ] {
        let (code, _, body) =
            http_request(addr, "POST", "/api/rpc/bandwidth_test", &[], &args.to_string());
        assert_ne!(code, 200, "{body}");
    }
    let big = serde_json::json!({"padding":"x".repeat(2 * 1024 * 1024)});
    assert_eq!(rpc(addr, "app_info", big)["server_mode"], true);
}

#[cfg(unix)]
#[test]
fn shutdown_completes_with_browser_event_stream_open() {
    let dir = tempfile::tempdir().unwrap();
    let (mut guard, addr) = start_panel(dir.path(), &[]);
    let mut events = TcpStream::connect(addr).unwrap();
    events
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    events
        .write_all(b"GET /api/events HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut response = [0; 1024];
    let n = events.read(&mut response).unwrap();
    assert!(String::from_utf8_lossy(&response[..n]).starts_with("HTTP/1.1 200"));
    assert!(
        Command::new("kill")
            .args(["-TERM", &guard.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        if let Some(status) = guard.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < deadline, "SSE blocked shutdown");
        std::thread::sleep(Duration::from_millis(30));
    }
}

fn read_http_request(stream: &TcpStream) -> (String, Vec<u8>) {
    let mut reader = BufReader::new(stream);
    let (mut line, mut length) = (String::new(), 0);
    reader.read_line(&mut line).unwrap();
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).unwrap() == 0 || header == "\r\n" {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().unwrap();
            }
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    (line, body)
}

/// A WebDAV folder in memory, enough for one sync cycle.
fn start_dav() -> (SocketAddr, Arc<Mutex<BTreeMap<String, String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let files = Arc::new(Mutex::new(BTreeMap::new()));
    let shared = files.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let (line, body) = read_http_request(&stream);
            let mut parts = line.split_whitespace();
            let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or("").to_string());
            let mut files = shared.lock().unwrap();
            let (status, reply) = match method {
                "PUT" => {
                    files.insert(path, String::from_utf8(body).unwrap());
                    ("201 Created", String::new())
                }
                "GET" => match files.get(&path) {
                    Some(text) => ("200 OK", text.clone()),
                    None => ("404 Not Found", String::new()),
                },
                "PROPFIND" => ("207 Multi-Status", r#"<d:multistatus xmlns:d="DAV:"/>"#.to_string()),
                _ => ("201 Created", String::new()),
            };
            let head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", reply.len());
            let _ = stream.write_all(format!("{head}{reply}").as_bytes());
        }
    });
    (addr, files)
}

#[test]
fn traffic_rpcs_share_the_app_contract_and_restores_apply_the_switches() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: String| std::fs::write(dir.path().join(name), text).unwrap();
    let (_guard, addr) = start_panel(dir.path(), &[]);
    let today = rpc(addr, "traffic_history", Value::Null)["today"].as_str().unwrap().to_string();
    // Fresh installs default traffic switches on; toggle them off before seeding disk files so
    // enabling them below reloads the seeded stores.
    rpc(addr, "set_traffic_insights", serde_json::json!({"enabled":false}));
    rpc(addr, "set_traffic_history", serde_json::json!({"enabled":false}));
    write("traffic-history.json", format!(
        r#"{{"version":2,"days":{{"{today}":[{{"profile":"A","group":"G","node":"HK","upload":3,"download":4}}]}},"hourly":{{"{today} 00":{{"upload":3,"download":4}}}}}}"#
    ));
    write("traffic-insights.json", format!(
        r#"{{"version":1,"days":{{"{today}":{{"apps":{{"secret-app":{{"upload":3,"download":4,"proxy":7,"direct":0}}}},"domains":{{}}}}}}}}"#
    ));
    write("traffic-links.json", format!(
        r#"{{"version":1,"days":{{"{today}":{{"secret-app":{{"secret.example":{{"nodes":{{"HK":[3,4]}}}}}}}}}}}}"#
    ));
    let detail_args = serde_json::json!({"kind":"app","name":"secret-app","from":today,"to":today});
    let detail = || rpc(addr, "traffic_detail", detail_args.clone());

    rpc(addr, "set_traffic_history", serde_json::json!({"enabled":true}));
    rpc(addr, "set_traffic_insights", serde_json::json!({"enabled":true}));
    let view = rpc(addr, "traffic_history", serde_json::json!({"range":"custom","from":today,"to":today}));
    assert_eq!(view["hourly_available"], true);
    assert_eq!(view["hourly"].as_array().unwrap().len(), 24);
    assert_eq!(view["hourly_today"][0]["download"], 4);
    assert_eq!(view["recorded_since"], today);
    let found = detail();
    assert_eq!(found["enabled"], true);
    assert_eq!(found["links_since"], today);
    assert_eq!(found["folded_kinds"], serde_json::json!([]));
    assert_eq!(found["domains"][0]["name"], "secret.example");
    assert_eq!(found["nodes"][0]["proxy"], 7);
    let (status, _, _) = http_request(addr, "POST", "/api/rpc/traffic_detail", &[], r#"{"kind":"nope","name":"x"}"#);
    assert_eq!(status, 400);

    // The backup and the synced revision carry the switches, never the rows.
    let exported = rpc(addr, "export_backup", Value::Null);
    let backup = std::fs::read_to_string(exported.as_str().unwrap()).unwrap();
    let (dav, files) = start_dav();
    let account = serde_json::json!({"url":format!("http://{dav}"),"username":"u","password":"p"});
    rpc(addr, "set_webdav_settings", account.clone());
    let synced = rpc(addr, "trigger_webdav_sync", Value::Null);
    assert_eq!(synced["last_error"], Value::Null, "{synced}");
    let uploaded: Vec<String> = files.lock().unwrap().values().cloned().collect();
    assert_eq!(uploaded.len(), 2, "one revision and its pointer");
    for text in uploaded.iter().chain([&backup]) {
        assert!(!text.contains("secret") && !text.contains("traffic-links"), "{text}");
    }

    // Restoring a backup resumes recording without a restart.
    rpc(addr, "set_traffic_insights", serde_json::json!({"enabled":false}));
    rpc(addr, "set_traffic_history", serde_json::json!({"enabled":false}));
    assert_eq!(detail()["enabled"], false);
    rpc(addr, "restore_backup_text", serde_json::json!({"text":backup}));
    assert_eq!(rpc(addr, "traffic_history", Value::Null)["enabled"], true);
    assert_eq!(detail()["enabled"], true);

    // So does a pulled revision on another machine.
    let other = tempfile::tempdir().unwrap();
    let (_other_guard, other_addr) = start_panel(other.path(), &[]);
    rpc(other_addr, "set_traffic_insights", serde_json::json!({"enabled":false}));
    rpc(other_addr, "set_traffic_history", serde_json::json!({"enabled":false}));
    rpc(other_addr, "set_webdav_settings", account);
    assert_eq!(rpc(other_addr, "traffic_detail", detail_args.clone())["enabled"], false);
    let pulled = rpc(other_addr, "trigger_webdav_sync", Value::Null);
    assert_eq!(pulled["last_error"], Value::Null, "{pulled}");
    let pulled = rpc(other_addr, "traffic_detail", detail_args.clone());
    assert_eq!(pulled["enabled"], true);
    assert_eq!(pulled["links_since"], Value::Null);

    // Clearing the insights drops the links; clearing the history drops all three.
    rpc(addr, "clear_traffic_insights", Value::Null);
    assert_eq!(detail()["links_since"], Value::Null);
    assert_eq!(rpc(addr, "traffic_history", Value::Null)["entries"].as_array().unwrap().len(), 1);
    rpc(addr, "clear_traffic_history", Value::Null);
    for name in ["traffic-history.json", "traffic-insights.json", "traffic-links.json"] {
        let text = std::fs::read_to_string(dir.path().join(name)).unwrap();
        assert!(!text.contains(&today), "{name}: {text}");
    }
}

#[test]
fn resolving_a_sync_conflict_applies_the_traffic_switches_at_once() {
    let switches = |addr: SocketAddr| {
        let history = rpc(addr, "traffic_history", Value::Null)["enabled"].clone();
        let insights = rpc(addr, "traffic_detail", serde_json::json!({"kind":"app","name":"x"}))["enabled"].clone();
        (history, insights)
    };
    let (dav, _files) = start_dav();
    let account = serde_json::json!({"url":format!("http://{dav}"),"username":"u","password":"p"});
    let source = tempfile::tempdir().unwrap();
    let (_source_guard, source_addr) = start_panel(source.path(), &[]);
    rpc(source_addr, "set_traffic_history", serde_json::json!({"enabled":true}));
    rpc(source_addr, "set_traffic_insights", serde_json::json!({"enabled":true}));
    rpc(source_addr, "set_webdav_settings", account.clone());
    let synced = rpc(source_addr, "trigger_webdav_sync", Value::Null);
    assert_eq!(synced["last_error"], Value::Null, "{synced}");

    let merge = serde_json::json!({"merge_by_category":{"categories":{"app_settings":"remote"}}});
    for resolution in [serde_json::json!("use_remote"), merge] {
        // Local data that was never synced makes the first cycle stop at a conflict.
        let dir = tempfile::tempdir().unwrap();
        let (_guard, addr) = start_panel(dir.path(), &[]);
        rpc(addr, "set_traffic_insights", serde_json::json!({"enabled":false}));
        rpc(addr, "set_traffic_history", serde_json::json!({"enabled":false}));
        rpc(addr, "import_custom_nodes", serde_json::json!({"raw":"trojan://secret@example.com:443#Local"}));
        rpc(addr, "set_webdav_settings", account.clone());
        let paused = rpc(addr, "trigger_webdav_sync", Value::Null);
        assert_eq!(paused["phase"], "conflict", "{paused}");
        assert_eq!(switches(addr), (Value::Bool(false), Value::Bool(false)), "a paused sync changes nothing");

        let resolved = rpc(addr, "resolve_webdav_sync_conflict", serde_json::json!({"resolution":resolution}));
        assert_eq!(resolved["conflict"], Value::Null, "{resolved}");
        assert_eq!(switches(addr), (Value::Bool(true), Value::Bool(true)), "{resolution}");
    }
}

/// A server that counts as connected: a stub stands in for the kernel, and the
/// proxy port takes connections without ever answering. So a speed test sends
/// nothing to the internet and lasts until it is cancelled.
#[cfg(unix)]
fn start_connected_panel(dir: &std::path::Path) -> (ServerChild, SocketAddr, TcpListener) {
    start_connected_panel_with(dir, "proxies: []\nrules: [\"MATCH,DIRECT\"]\n")
}

/// Like [`start_connected_panel`] with a profile of its own. The stub leaves
/// the config it was started with in `kernel.yaml`.
#[cfg(unix)]
fn start_connected_panel_with(dir: &std::path::Path, profile: &str) -> (ServerChild, SocketAddr, TcpListener) {
    use std::os::unix::fs::PermissionsExt;

    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = proxy.local_addr().unwrap().port();
    // Reports the port like the native kernel, and ends with the server, also when that is killed.
    let kernel = dir.join("stub-kernel.sh");
    let script = format!("#!/bin/sh\ncase \"$*\" in *--check*) exit 0;; esac\necho $$ >> '{0}/launches'\ncp \"$1\" '{0}/kernel.yaml'\necho 'instance=stub listen=127.0.0.1:{port}'\nwhile kill -0 $PPID 2>/dev/null; do sleep 0.2; done\n", dir.display());
    std::fs::write(&kernel, script).unwrap();
    std::fs::set_permissions(&kernel, std::fs::Permissions::from_mode(0o755)).unwrap();

    // The server discovers GEO beside its executable. A shared Cargo target
    // can contain desktop assets whose extraction delays the stub connection.
    let binary = dir.join("billow-server");
    std::fs::copy(env!("CARGO_BIN_EXE_billow-server"), &binary).unwrap();
    let (guard, addr) = start_panel_with_binary(
        &binary, dir, &["--engine", "rust", "--rust-kernel-path", kernel.to_str().unwrap()],
    );
    let content = format!("mixed-port: {port}\n{profile}");
    let added = rpc(addr, "add_local_profile", serde_json::json!({"name":"stub","content":content}));
    let mut settings = added["settings"].clone();
    settings["mixed_port"] = port.into();
    rpc(addr, "save_kernel_settings", serde_json::json!({"settings":settings}));
    rpc(addr, "enable_profile", serde_json::json!({"id":added["profiles"][0]["id"]}));
    let state = rpc(addr, "connect_session", Value::Null);
    assert_eq!((&state["connected"], &state["mixed_port"]), (&Value::Bool(true), &Value::from(port)), "{state}");
    (guard, addr, proxy)
}

#[cfg(unix)]
#[test]
fn cancelling_a_speed_test_reaches_only_the_test_it_names() {
    let dir = tempfile::tempdir().unwrap();
    let (_guard, addr, _proxy) = start_connected_panel(dir.path());

    let mut events = TcpStream::connect(addr).unwrap();
    events.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    events.write_all(b"GET /api/events HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
    let mut lines = BufReader::new(events).lines();
    assert!(lines.next().unwrap().unwrap().starts_with("HTTP/1.1 200"));
    // Everybody gets all progress events; the id tells whose they are.
    let mut progress_of = |id: &str| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let line = lines.next().expect("event stream open").expect("progress event");
            let Some(data) = line.strip_prefix("data:") else { continue };
            match serde_json::from_str::<Value>(data.trim()) {
                Ok(event) if event["test_id"] == id => return event,
                _ => {}
            }
        }
        panic!("no progress event of {id}");
    };
    let start = |id: &str| {
        let args = serde_json::json!({"testId":id,"runId":1,"maxDurationMs":4000});
        std::thread::spawn(move || rpc(addr, "bandwidth_test", args))
    };
    let cancel = |id: &str| rpc(addr, "cancel_bandwidth_test", serde_json::json!({"testId":id}));

    let running = start("tab-b");
    assert_eq!(progress_of("tab-b")["run_id"], 1);

    // The cancel of another tab overtakes the start of its test.
    assert_eq!(cancel("tab-a"), false);
    assert_eq!(start("tab-a").join().unwrap()["stop_reason"], "cancelled");
    assert_eq!(progress_of("tab-a")["done"], true);
    assert!(!running.is_finished(), "the test of tab-b goes on");

    assert_eq!(cancel("tab-b"), true);
    assert_eq!(running.join().unwrap()["stop_reason"], "cancelled");
    assert_eq!(rpc(addr, "cancel_bandwidth_test", Value::Null), false);
}

#[cfg(unix)]
#[test]
fn cancelling_a_leak_test_stops_it_during_the_exit_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let (_guard, addr, proxy) = start_connected_panel(dir.path());

    let mut events = TcpStream::connect(addr).unwrap();
    events.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    events.write_all(b"GET /api/events HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
    let mut lines = BufReader::new(events).lines();
    assert!(lines.next().unwrap().unwrap().starts_with("HTTP/1.1 200"));

    let running = std::thread::spawn(move || rpc(addr, "leak_test", serde_json::json!({"runId":7})));
    // Wait until the lookup has sent its request, which the proxy never answers. The connections
    // that only probed the port while the session started carry no data.
    let _lookup = loop {
        let (mut stream, _) = proxy.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        if matches!(stream.read(&mut [0; 16]), Ok(read) if read > 0) {
            break stream;
        }
    };
    assert!(!running.is_finished());
    let cancelled_at = Instant::now();
    assert_eq!(rpc(addr, "cancel_service_probe", Value::Null), true);
    let report = running.join().unwrap();
    // Uncancelled, the lookup alone waits for eight seconds.
    assert!(cancelled_at.elapsed() < Duration::from_secs(3), "{:?}", cancelled_at.elapsed());
    for check in ["dns", "ipv6", "webrtc"] {
        assert_eq!((&report[check]["status"], &report[check]["reason"]), (&Value::from("incomplete"), &Value::from("cancelled")), "{report}");
    }

    // The page gets the three cancelled checks and no exit IP.
    let mut phases = Vec::new();
    while phases.len() < 3 {
        let line = lines.next().expect("event stream open").expect("leak test event");
        let Some(data) = line.strip_prefix("data:") else { continue };
        match serde_json::from_str::<Value>(data.trim()) {
            Ok(event) if event["run_id"] == 7 => {
                assert_eq!(event["check"]["reason"], "cancelled", "{event}");
                phases.push(event["phase"].as_str().unwrap().to_string());
            }
            _ => {}
        }
    }
    assert_eq!(phases, ["dns", "ipv6", "webrtc"]);
}

/// Handles config reloads, `/proxies` and delay probes. `reply` gets the node and
/// how often it was asked; the names of all probed nodes are kept.
#[cfg(unix)]
fn start_controller(
    dir: &std::path::Path,
    groups: Value,
    reply: impl Fn(&str, usize) -> bool + Send + Sync + 'static,
) -> Arc<Mutex<Vec<String>>> {
    let config = std::fs::read_to_string(dir.join("kernel.yaml")).unwrap();
    let address = config
        .lines()
        .find_map(|line| line.strip_prefix("external-controller:"))
        .expect("controller address")
        .trim()
        .trim_matches(['\'', '"'])
        .to_string();
    let listener = TcpListener::bind(&address).unwrap();
    let reload_path = dir.join("reloaded.yaml");
    let probes = Arc::new(Mutex::new(Vec::<String>::new()));
    let (log, reply) = (Arc::clone(&probes), Arc::new(reply));
    let groups = serde_json::json!({ "proxies": groups }).to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let (log, reply, groups) = (Arc::clone(&log), Arc::clone(&reply), groups.clone());
            let reload_path = reload_path.clone();
            std::thread::spawn(move || {
                let (head, payload) = read_http_request(&stream);
                let path = head.split_whitespace().nth(1).unwrap_or_default();
                let (status, body) = if path.contains("/delay?") {
                    let node = path.split('/').nth(2).unwrap_or_default().to_string();
                    let attempt = {
                        let mut log = log.lock().unwrap();
                        log.push(node.clone());
                        log.iter().filter(|name| **name == node).count()
                    };
                    if reply(&node, attempt) {
                        ("200 OK", r#"{"delay":42}"#)
                    } else {
                        ("504 Gateway Timeout", "{}")
                    }
                } else if head.starts_with("PUT /configs?force=true ") {
                    let config: Value = serde_json::from_slice(&payload).unwrap();
                    let yaml = config["payload"].as_str().unwrap();
                    if yaml.contains("DOMAIN-SUFFIX,rejected.example,") {
                        ("400 Bad Request", r#"{"message":"rule rejected"}"#)
                    } else {
                        std::fs::write(reload_path, yaml).unwrap();
                        ("204 No Content", "")
                    }
                } else if path == "/proxies" {
                    ("200 OK", groups.as_str())
                } else {
                    ("404 Not Found", "{}")
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    probes
}

/// A profile whose controller port is free and not shared between tests.
#[cfg(unix)]
fn profile_with_nodes(names: &[String], rest: &str) -> String {
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let proxies: String = names
        .iter()
        .map(|name| format!("  - {{ name: {name}, type: ss, server: 192.0.2.1, port: 443, cipher: aes-128-gcm, password: p }}\n"))
        .collect();
    format!("external-controller: 127.0.0.1:{port}\nproxies:\n{proxies}{rest}")
}

#[cfg(unix)]
fn delays(snapshot: &Value, group: &str) -> Vec<Option<u64>> {
    let groups = snapshot["node_catalog"].as_array().unwrap();
    let group = groups.iter().find(|item| item["name"] == group).unwrap_or_else(|| panic!("{groups:?}"));
    group["nodes"].as_array().unwrap().iter().map(|node| node["delay_ms"].as_u64()).collect()
}

#[cfg(unix)]
#[test]
fn rejected_rule_keeps_the_kernel_and_accepts_the_next_edit_without_reconnecting() {
    let dir = tempfile::tempdir().unwrap();
    let profile = profile_with_nodes(&["edge".into()], "rules: ['MATCH,DIRECT']\n");
    let (_guard, addr, _proxy) = start_connected_panel_with(dir.path(), &profile);
    start_controller(dir.path(), serde_json::json!({}), |_, _| true);
    let edit = |domain: &str| serde_json::json!({"prepend":true, "rule":{
        "id":"", "enabled":true, "scope":{"kind":"global"}, "rule_type":"DOMAIN-SUFFIX",
        "value":domain, "policy":"edge", "no_resolve":false, "note":""
    }});
    let (status, _, _) = http_request(
        addr, "POST", "/api/rpc/add_visual_rule", &[], &edit("rejected.example").to_string(),
    );
    assert_eq!(status, 400);
    let state = rpc(addr, "profile_state", Value::Null);
    assert_eq!(state["connected"], true);
    assert_eq!(state["visual_rules"]["rules"], serde_json::json!([]));

    let saved = rpc(addr, "add_visual_rule", edit("accepted.example"));
    assert_eq!(saved["connected"], true);
    let yaml = std::fs::read_to_string(dir.path().join("reloaded.yaml")).unwrap();
    assert!(yaml.contains("DOMAIN-SUFFIX,accepted.example,edge"));
    assert!(!yaml.contains("rejected.example"));
    let launches = std::fs::read_to_string(dir.path().join("launches")).unwrap();
    assert_eq!(launches.lines().count(), 1);
}

#[cfg(unix)]
#[test]
fn node_tests_retest_failures_once_and_stream_every_result() {
    let dir = tempfile::tempdir().unwrap();
    let names = ["ok", "flaky", "dead"].map(String::from);
    let rest = "proxy-groups:\n  - { name: Proxy, type: select, proxies: [ok, flaky, dead] }\n  - { name: Idle, type: select, proxies: [ok] }\nrules: ['MATCH,Proxy']\n";
    let (_guard, addr, _proxy) = start_connected_panel_with(dir.path(), &profile_with_nodes(&names, rest));
    let groups = serde_json::json!({
        "Proxy": { "type": "Selector", "all": names, "now": "ok" },
        "Idle": { "type": "Selector", "all": ["ok"], "now": "ok" },
    });
    let probes = start_controller(dir.path(), groups, |node, attempt| node == "ok" || (node == "flaky" && attempt == 2));

    let mut events = TcpStream::connect(addr).unwrap();
    events.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    events.write_all(b"GET /api/events HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
    let mut lines = BufReader::new(events).lines();
    assert!(lines.next().unwrap().unwrap().starts_with("HTTP/1.1 200"));

    let snapshot = rpc(addr, "test_profile_group", serde_json::json!({"group":"Proxy"}));
    assert_eq!(delays(&snapshot, "Proxy"), [Some(42), Some(42), None]);
    let count = |name: &str| probes.lock().unwrap().iter().filter(|probe| *probe == name).count();
    assert_eq!(["ok", "flaky", "dead"].map(count), [1, 2, 2]);

    let mut seen = Vec::new();
    while seen.len() < 3 {
        let line = lines.next().expect("event stream open").expect("node test event");
        let Some(data) = line.strip_prefix("data:") else { continue };
        match serde_json::from_str::<Value>(data.trim()) {
            Ok(event) if event["tested"].is_u64() => {
                assert_eq!(event["total"], 3, "{event}");
                seen.push((event["node"].as_str().unwrap().to_string(), event["tested"].as_u64().unwrap()));
            }
            _ => {}
        }
    }
    assert_eq!(seen[0], ("ok".to_string(), 1), "failures wait for their retest");
    assert_eq!(seen.iter().map(|event| event.1).collect::<Vec<_>>(), [1, 2, 3]);

    // Only the node that failed is tested again.
    probes.lock().unwrap().clear();
    rpc(addr, "test_failed_nodes", serde_json::json!({"group":null}));
    assert_eq!((count("ok"), count("flaky"), count("dead")), (0, 0, 2));

    let usage = |group: &str| rpc(addr, "group_usage", serde_json::json!({"group":group}));
    assert_eq!((usage("Proxy"), usage("Idle"), usage("Gone")), ("used".into(), "unused".into(), "unknown".into()));

    let rule = serde_json::json!({
        "id": "", "enabled": true, "scope": {"kind":"global"}, "rule_type": "DOMAIN-SUFFIX",
        "value": "a.example", "policy": "Proxy", "no_resolve": false, "note": "",
    });
    let id = rpc(addr, "add_visual_rule", serde_json::json!({"rule":rule,"prepend":true}))["visual_rules"]["rules"][0]["id"].clone();
    // The live controller must receive the edit; restarting the stub is not a reload.
    let reloaded = std::fs::read_to_string(dir.path().join("reloaded.yaml")).unwrap();
    assert!(reloaded.contains("DOMAIN-SUFFIX,a.example,Proxy"));
    let trace = |payload: &str, policy: &str| {
        rpc(addr, "match_custom_rule", serde_json::json!({"rule":"DomainSuffix","rulePayload":payload,"policy":policy}))
    };
    assert_eq!(trace("a.example", "Proxy"), id);
    assert_eq!((trace("b.example", "Proxy"), trace("a.example", "DIRECT")), (Value::Null, Value::Null));
}

#[cfg(unix)]
#[test]
fn cancelling_a_node_test_answers_at_once_and_stops_the_queue() {
    let dir = tempfile::tempdir().unwrap();
    let names: Vec<String> = (0..60).map(|index| format!("n{index}")).collect();
    let rest = format!("proxy-groups:\n  - {{ name: Proxy, type: select, proxies: [{}] }}\nrules: ['MATCH,Proxy']\n", names.join(", "));
    let (_guard, addr, _proxy) = start_connected_panel_with(dir.path(), &profile_with_nodes(&names, &rest));
    let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let hold = Arc::clone(&gate);
    let groups = serde_json::json!({ "Proxy": { "type": "Selector", "all": names, "now": "n0" } });
    let probes = start_controller(dir.path(), groups, move |_, _| {
        let open = hold.0.lock().unwrap();
        drop(hold.1.wait_timeout_while(open, Duration::from_secs(4), |open| !*open).unwrap());
        true
    });
    assert_eq!(rpc(addr, "cancel_node_test", Value::Null), false);

    let running = std::thread::spawn(move || rpc(addr, "test_all_nodes", Value::Null));
    let deadline = Instant::now() + Duration::from_secs(5);
    while probes.lock().unwrap().is_empty() {
        assert!(Instant::now() < deadline, "no probe arrived");
        std::thread::sleep(Duration::from_millis(5));
    }
    // The panel stays usable during the test, and the cancel does not wait for it.
    let started = Instant::now();
    assert_eq!(rpc(addr, "profile_state", Value::Null)["connected"], true);
    assert_eq!(rpc(addr, "cancel_node_test", Value::Null), true);
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();

    let snapshot = running.join().unwrap();
    assert!(delays(&snapshot, "Proxy").iter().all(Option::is_none), "a cancelled test commits nothing");
    assert!(probes.lock().unwrap().len() < 60, "queued nodes are not probed");
    assert_eq!(rpc(addr, "cancel_node_test", Value::Null), false);
}

#[test]
fn bundled_geo_seeds_into_data_dir_runtime_and_explicit_geo_dir() {
    let bin = env!("CARGO_BIN_EXE_billow-server");
    let seed_geo_fixture = |geo_dir: &std::path::Path| {
        std::fs::create_dir_all(geo_dir).unwrap();
        for name in ["ASN.mmdb", "Country.mmdb", "GeoIP.dat", "GeoSite.dat"] {
            let mut content = name.as_bytes().to_vec();
            if name.ends_with(".mmdb") {
                content.extend_from_slice(b"\xab\xcd\xefMaxMind.commetadata");
            }
            std::fs::write(geo_dir.join(name), content).unwrap();
        }
    };
    let profile_yaml = "mixed-port: 7890\nmode: rule\nproxies:\n  - { name: p1, type: socks5, server: 127.0.0.1, port: 1 }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: [p1] }\nrules:\n  - MATCH,Proxy\n";

    // Case 1: default home -> <data-dir>/runtime receives bundled <data-dir>/geo files.
    let dir = tempfile::tempdir().unwrap();
    seed_geo_fixture(&dir.path().join("geo"));
    let fake_kernel = dir.path().join("fake-kernel");
    std::fs::write(&fake_kernel, b"").unwrap();
    let (_guard, addr) = spawn_server(Command::new(bin).args([
        "--data-dir",
        dir.path().to_str().unwrap(),
        "--no-auth",
        "--engine",
        "rust",
        "--rust-kernel-path",
        fake_kernel.to_str().unwrap(),
    ]));
    let import_body = serde_json::json!({ "name": "geo-test", "content": profile_yaml }).to_string();
    let (status, _, body) = http_request(
        addr,
        "POST",
        "/api/rpc/add_local_profile",
        &[("Content-Type", "application/json")],
        &import_body,
    );
    assert_eq!(status, 200, "add_local_profile failed: {body}");
    let added: Value = serde_json::from_str(&body).unwrap();
    let enable_body = serde_json::json!({ "id": added["profiles"][0]["id"] }).to_string();
    let (status, _, body) = http_request(
        addr,
        "POST",
        "/api/rpc/enable_profile",
        &[("Content-Type", "application/json")],
        &enable_body,
    );
    assert_eq!(status, 200, "enable_profile failed: {body}");
    // Connecting triggers seed_geodata before spawning the dummy kernel.
    let _ = http_request(
        addr,
        "POST",
        "/api/rpc/connect_session",
        &[("Content-Type", "application/json")],
        "{}",
    );
    let (status, _, body) = http_request(
        addr,
        "POST",
        "/api/rpc/geo_files",
        &[("Content-Type", "application/json")],
        "{}",
    );
    assert_eq!(status, 200, "geo_files failed: {body}");
    let files: Vec<Value> = serde_json::from_str(&body).unwrap();
    assert_eq!(files.len(), 4);
    assert!(
        files.iter().all(|item| item["exists"] == true),
        "all 4 GEO files must be seeded into <data-dir>/runtime: {files:?}"
    );
    for name in ["ASN.mmdb", "Country.mmdb", "GeoIP.dat", "GeoSite.dat"] {
        assert!(dir.path().join("runtime").join(name).is_file(), "missing {name}");
    }

    // Case 2: explicit --geo-dir receives bundled <data-dir>/geo files.
    let dir2 = tempfile::tempdir().unwrap();
    let custom_geo = dir2.path().join("custom-geo");
    std::fs::create_dir_all(&custom_geo).unwrap();
    seed_geo_fixture(&dir2.path().join("geo"));
    let fake_kernel2 = dir2.path().join("fake-kernel");
    std::fs::write(&fake_kernel2, b"").unwrap();
    let (_guard2, addr2) = spawn_server(Command::new(bin).args([
        "--data-dir",
        dir2.path().to_str().unwrap(),
        "--geo-dir",
        custom_geo.to_str().unwrap(),
        "--no-auth",
        "--engine",
        "rust",
        "--rust-kernel-path",
        fake_kernel2.to_str().unwrap(),
    ]));
    let (status, _, body) = http_request(
        addr2,
        "POST",
        "/api/rpc/add_local_profile",
        &[("Content-Type", "application/json")],
        &import_body,
    );
    assert_eq!(status, 200, "add_local_profile failed: {body}");
    let added2: Value = serde_json::from_str(&body).unwrap();
    let enable_body2 = serde_json::json!({ "id": added2["profiles"][0]["id"] }).to_string();
    let (status, _, body) = http_request(
        addr2,
        "POST",
        "/api/rpc/enable_profile",
        &[("Content-Type", "application/json")],
        &enable_body2,
    );
    assert_eq!(status, 200, "enable_profile failed: {body}");
    let _ = http_request(
        addr2,
        "POST",
        "/api/rpc/connect_session",
        &[("Content-Type", "application/json")],
        "{}",
    );
    for name in ["ASN.mmdb", "Country.mmdb", "GeoIP.dat", "GeoSite.dat"] {
        assert!(custom_geo.join(name).is_file(), "missing {name} in --geo-dir");
    }
}
