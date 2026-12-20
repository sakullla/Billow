use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

struct ServerChild(Child);

impl Drop for ServerChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr")
}

fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String, String) {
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
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read response");
    let (head, resp_body) = raw.split_once("\r\n\r\n").expect("split http response");
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("parse status code");
    (status, head.to_string(), resp_body.to_string())
}

fn wait_ready(addr: SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("billow-server did not start listening on {addr} in time");
}

#[test]
fn real_binary_serves_embedded_spa_enforces_auth_and_runs_rpc() {
    let addr = free_addr();
    let dir = std::env::temp_dir().join(format!(
        "billow-server-bin-e2e-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let bin = env!("CARGO_BIN_EXE_billow-server");
    let child = Command::new(bin)
        .args([
            "--listen",
            &addr.to_string(),
            "--data-dir",
            dir.to_str().unwrap(),
            "--secret",
            "router-pass-2026",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn billow-server");
    let _guard = ServerChild(child);

    wait_ready(addr);

    // 1. Embedded frontend dist/index.html is served at `/` and SPA fallback paths.
    let (status, head, body) = http_request(addr, "GET", "/", &[], "");
    assert_eq!(status, 200);
    assert!(head.to_ascii_lowercase().contains("text/html"));
    assert!(
        body.contains("<div id=\"app\">") || body.contains("Billow"),
        "expected embedded SPA HTML, got: {}",
        &body[..body.len().min(200)]
    );

    let (status, _, fallback_body) = http_request(addr, "GET", "/proxies", &[], "");
    assert_eq!(status, 200);
    assert_eq!(fallback_body, body);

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
    let (status, _, body) =
        http_request(addr, "GET", "/api/auth/status", &[("Cookie", &cookie_pair)], "");
    assert_eq!(status, 200);
    let status_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(status_json["authenticated"], true);

    // 7. Cookie-authenticated RPCs return expected payloads with server_mode=true.
    let (status, _, body) = http_request(
        addr,
        "POST",
        "/api/rpc/shell_state",
        &[("Content-Type", "application/json"), ("Cookie", &cookie_pair)],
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
        &[("Content-Type", "application/json"), ("Cookie", &cookie_pair)],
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
