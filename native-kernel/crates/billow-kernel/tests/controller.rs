//! T25 control API integration tests: auth, route/status shapes, selection,
//! delay, reload, provider update failure, connection close and streams.
//!
//! Everything runs against the real controller listener with a hand-written
//! HTTP/1.1 client so the exact bytes (status, headers, NDJSON/chunked stream)
//! are what the pinned API returns.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use billow_kernel::{Kernel, KernelOptions, Limits};

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn bind_tcp_udp() -> (TcpListener, UdpSocket, SocketAddr) {
    for _ in 0..50 {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = udp.local_addr().unwrap();
        match TcpListener::bind(address) {
            Ok(tcp) => return (tcp, udp, address),
            Err(error) if matches!(error.kind(), std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AddrInUse) => continue,
            Err(error) => panic!("cannot bind TCP at {address}: {error}"),
        }
    }
    panic!("cannot allocate a shared TCP and UDP port");
}

struct Harness {
    kernel: Kernel,
    addr: SocketAddr,
    _dir: Option<PathBuf>,
}

impl Harness {
    fn start(yaml: &str) -> Harness {
        let (kernel, warnings) =
            Kernel::start_from_yaml(yaml, None, Limits::default()).expect("kernel starts");
        assert!(warnings.iter().all(|warning| !warning.contains("external-controller")), "{warnings:?}");
        let (tcp, _, _) = kernel.controller_addrs();
        Harness {
            kernel,
            addr: tcp.expect("controller TCP listener"),
            _dir: None,
        }
    }

    fn start_file(path: PathBuf) -> Harness {
        let (kernel, _) = Kernel::start(&path, None, Limits::default()).expect("kernel starts");
        let (tcp, _, _) = kernel.controller_addrs();
        Harness {
            kernel,
            addr: tcp.expect("controller TCP listener"),
            _dir: path.parent().map(|dir| dir.to_path_buf()),
        }
    }

    fn request(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> HttpResponse {
        request(self.addr, method, path, headers, body)
    }

    fn authed(&self, method: &str, path: &str, body: &str, secret: &str) -> HttpResponse {
        let bearer = format!("Bearer {secret}");
        self.request(method, path, &[("Authorization", &bearer)], body)
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = self.kernel.stop();
    }
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_str(self.body.trim()).unwrap_or_else(|error| {
            panic!("body is not JSON ({error}): {:?}", self.body)
        })
    }
}

#[test]
fn dns_query_preserves_header_flags_and_record_sections() {
    let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
    upstream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let addr = upstream.local_addr().unwrap();
    let harness = Harness::start(&format!(
        "mixed-port: 0\nexternal-controller: 127.0.0.1:{}\nsecret: fixture\n\
         dns: {{enable: true, nameserver: ['udp://{addr}']}}",
        free_port()
    ));
    let peer = std::thread::spawn(move || {
        let mut query = [0u8; 512];
        let (len, client) = upstream.recv_from(&mut query).unwrap();
        assert_eq!(&query[len - 4..len], &[0, 43, 0, 1]);
        let mut reply = query[..len].to_vec();
        reply[2..4].copy_from_slice(&0x81b0u16.to_be_bytes());
        reply[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 1]);
        for (kind, data) in [(43u16, &[0x12, 0x34, 13, 2, 0xab, 0xcd][..]), (65280, &[0xab, 0xcd][..])] {
            reply.extend_from_slice(&[0xc0, 12]);
            reply.extend_from_slice(&kind.to_be_bytes());
            reply.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            reply.extend_from_slice(&(data.len() as u16).to_be_bytes());
            reply.extend_from_slice(data);
        }
        upstream.send_to(&reply, client).unwrap();

        let (len, client) = upstream.recv_from(&mut query).unwrap();
        assert_eq!(&query[12..len], &[0, 0, 1, 0, 1]);
        query[2..4].copy_from_slice(&0x8403u16.to_be_bytes());
        upstream.send_to(&query[..len], client).unwrap();
    });

    let path = "/dns/query?name=example.test&type=DS";
    assert_eq!(harness.request("GET", path, &[], "").status, 401);
    assert_eq!(harness.authed("GET", "/dns/query?name=example.test&type=ds", "", "fixture").status, 400);
    let reply = harness.authed("GET", path, "", "fixture");
    assert_eq!(reply.status, 200);
    assert_eq!(reply.json(), serde_json::json!({
        "Status": 0, "TC": false, "RD": true, "RA": true, "AD": true, "CD": true,
        "Question": [{"Name": "example.test.", "Qtype": 43, "Qclass": 1}],
        "Answer": [{"name": "example.test.", "type": 43, "TTL": 60, "data": "4660 13 2 ABCD"}],
        "Additional": [{"name": "example.test.", "type": 65280, "TTL": 60, "data": "\\# 2 abcd"}],
    }));
    let root = harness.authed("GET", "/dns/query?name=.&type=", "", "fixture");
    assert_eq!(root.status, 200);
    assert_eq!(root.json(), serde_json::json!({
        "Status": 3, "TC": false, "RD": false, "RA": false, "AD": false, "CD": false,
        "Question": [{"Name": ".", "Qtype": 1, "Qclass": 1}],
    }));
    peer.join().unwrap();
}

fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).expect("connect controller");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");
    parse_response(&raw)
}

fn parse_response(raw: &[u8]) -> HttpResponse {
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response head");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .expect("status line");
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    let mut body = raw[split + 4..].to_vec();
    if headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding") && value.to_ascii_lowercase().contains("chunked")
    }) {
        body = decode_chunked(&body);
    }
    HttpResponse {
        status,
        headers,
        body: String::from_utf8_lossy(&body).to_string(),
    }
}

fn decode_chunked(mut raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(line_end) = raw.windows(2).position(|window| window == b"\r\n") else {
            break;
        };
        let size_text = String::from_utf8_lossy(&raw[..line_end]).to_string();
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("0").trim(), 16)
            .unwrap_or(0);
        raw = &raw[line_end + 2..];
        if size == 0 {
            break;
        }
        let take = size.min(raw.len());
        out.extend_from_slice(&raw[..take]);
        raw = raw.get(take + 2..).unwrap_or_default();
    }
    out
}

/// Reads the response head and returns the stream positioned at the body
/// (chunked frames included); used for `/traffic` and `/logs`.
fn open_stream(addr: SocketAddr, path: &str, headers: &[(&str, &str)]) -> (TcpStream, HttpResponse) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    let mut head = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let read = stream.read(&mut chunk).unwrap();
        assert!(read > 0, "stream closed before the head");
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = parse_response(&buffer[..position + 4]);
            let rest = buffer[position + 4..].to_vec();
            // Push already-read body bytes back through a cursor is not
            // possible on a socket; instead read the first frame from the
            // caller-visible body when the server sent it with the head.
            return (stream, HttpResponse { body: String::from_utf8_lossy(&rest).to_string(), ..head });
        }
    }
}

fn read_frame(stream: &mut impl Read) -> String {
    let mut line = Vec::new();
    let mut chunk = [0u8; 1];
    loop {
        let read = stream.read(&mut chunk).unwrap();
        assert!(read > 0, "stream ended before a frame");
        line.push(chunk[0]);
        if line.ends_with(b"\r\n") {
            break;
        }
    }
    let size_text = String::from_utf8_lossy(&line).trim().to_string();
    let size = usize::from_str_radix(&size_text, 16).unwrap_or(0);
    assert!(size > 0, "empty chunk");
    let mut body = vec![0u8; size];
    stream.read_exact(&mut body).unwrap();
    let mut trailer = [0u8; 2];
    stream.read_exact(&mut trailer).unwrap();
    String::from_utf8_lossy(&body).to_string()
}

const SECRET: &str = "t25-secret";

fn sample_yaml(mixed: u16, controller: u16) -> String {
    format!(
        "mixed-port: {mixed}\nmode: rule\nlog-level: info\nexternal-controller: 127.0.0.1:{controller}\nsecret: {SECRET}\nproxies:\n  - {{name: n1, type: socks5, server: 127.0.0.1, port: 1}}\n  - {{name: n2, type: http, server: 127.0.0.1, port: 2}}\nproxy-groups:\n  - {{name: Sel, type: select, proxies: [n1, n2, DIRECT]}}\n  - {{name: Fast, type: url-test, proxies: [n1, n2], url: \"http://127.0.0.1:9/\", interval: 3600, lazy: true}}\nrule-providers:\n  rp:\n    type: inline\n    behavior: classical\n    payload: [\"DOMAIN,example.com\"]\nproxy-providers:\n  pp:\n    type: inline\n    payload:\n      - {{name: pn1, type: socks5, server: 127.0.0.1, port: 3}}\nrules:\n  - RULE-SET,rp,DIRECT\n  - MATCH,Sel\n"
    )
}

#[test]
fn auth_routes_and_config_shapes_match_the_pinned_api() {
    let harness = Harness::start(&sample_yaml(free_port(), 0));
    let skill = SECRET;

    // No credentials -> 401 with the pinned JSON error.
    let response = harness.request("GET", "/version", &[], "");
    assert_eq!(response.status, 401);
    assert_eq!(response.header("content-type"), Some("application/json"));
    assert_eq!(response.json()["message"], "Unauthorized");

    // Query tokens only authenticate WebSocket upgrades in pinned.
    let response = harness.request("GET", &format!("/version?token={skill}"), &[], "");
    assert_eq!(response.status, 401);

    // Wrong header forms are rejected like the pinned constant-time compare.
    let response = harness.request("GET", "/version", &[("Authorization", "bearer t25-secret")], "");
    assert_eq!(response.status, 401);
    let response = harness.request(
        "GET",
        "/version",
        &[("Authorization", "Bearer  t25-secret")],
        "",
    );
    assert_eq!(response.status, 401);

    // Authorized version: shape only (this kernel reports its own version).
    let response = harness.authed("GET", "/version", "", skill);
    assert_eq!(response.status, 200);
    let version = response.json();
    assert!(version.get("meta").unwrap().is_boolean());
    assert!(version.get("version").unwrap().is_string());

    // Unknown route without credentials is still 404 (pinned routing happens
    // before the auth middleware).
    let response = harness.request("GET", "/nope", &[], "");
    assert_eq!(response.status, 404);
    assert_eq!(response.body, "404 page not found");
    assert_eq!(
        response.header("content-type"),
        Some("text/plain; charset=utf-8")
    );

    // Known route, wrong method: 405 before auth, with Allow.
    let response = harness.request("POST", "/version", &[], "");
    assert_eq!(response.status, 405);
    assert_eq!(response.header("allow"), Some("GET"));

    // CORS preflight is unauthenticated and follows the pinned headers.
    let response = harness.request(
        "OPTIONS",
        "/version",
        &[
            ("Origin", "http://127.0.0.1:1420"),
            ("Access-Control-Request-Method", "GET"),
            ("Access-Control-Request-Headers", "authorization"),
        ],
        "",
    );
    assert_eq!(response.status, 200);
    assert_eq!(response.header("access-control-allow-origin"), Some("*"));
    assert_eq!(response.header("access-control-allow-methods"), Some("GET"));
    assert_eq!(response.header("access-control-allow-headers"), Some("authorization"));
    assert_eq!(response.header("access-control-max-age"), Some("300"));

    // /configs carries the mixed-port and TUN state Billow reads.
    let response = harness.authed("GET", "/configs", "", skill);
    assert_eq!(response.status, 200);
    let configs = response.json();
    assert_eq!(configs["mixed-port"], harness.kernel.listen_addr().port());
    assert_eq!(configs["tun"]["enable"], false);
    assert_eq!(configs["mode"], "rule");
    assert_eq!(configs["ipv6"], true);

    // /rules maps the matcher name and payload like pinned `Rule.RuleType()`.
    let response = harness.authed("GET", "/rules", "", skill);
    let rules = response.json();
    assert_eq!(rules["rules"][0]["type"], "RuleSet");
    assert_eq!(rules["rules"][0]["payload"], "rp");
    assert_eq!(rules["rules"][0]["proxy"], "DIRECT");
    assert_eq!(rules["rules"][1]["type"], "Match");
    assert_eq!(rules["rules"][1]["size"], -1);

    // /proxies: DIRECT/REJECT builtins, groups, inline and provider nodes.
    let response = harness.authed("GET", "/proxies", "", skill);
    let proxies = &response.json()["proxies"];
    assert_eq!(proxies["DIRECT"]["type"], "Direct");
    assert_eq!(proxies["REJECT"]["type"], "Reject");
    assert_eq!(proxies["Sel"]["type"], "Selector");
    assert_eq!(proxies["Sel"]["now"], "n1");
    assert_eq!(proxies["Sel"]["all"][0], "n1");
    assert_eq!(proxies["Fast"]["type"], "URLTest");
    assert_eq!(proxies["Fast"]["expectedStatus"], "*");
    assert_eq!(proxies["n1"]["type"], "Socks5");
    assert_eq!(proxies["n2"]["type"], "Http");
    // Provider nodes stay under /providers/proxies, like pinned `tunnel.Proxies`.
    assert!(proxies.get("pn1").is_none());
    assert_eq!(proxies["COMPATIBLE"]["type"], "Compatible");
    assert_eq!(proxies["COMPATIBLE"]["name"], "COMPATIBLE");
    assert!(proxies["Sel"].get("id").is_none());
    assert!(proxies["n1"].get("id").is_some());

    // Provider maps: real providers plus the Compatible group/default entries.
    let response = harness.authed("GET", "/providers/proxies", "", skill);
    let providers = &response.json()["providers"];
    assert_eq!(providers["pp"]["vehicleType"], "Inline");
    assert_eq!(providers["pp"]["type"], "Proxy");
    assert_eq!(providers["pp"]["proxies"][0]["name"], "pn1");
    assert_eq!(providers["Sel"]["vehicleType"], "Compatible");
    assert_eq!(providers["default"]["vehicleType"], "Compatible");
    assert!(providers.get("GLOBAL").is_none());
    let ordered = |value: &serde_json::Value| value["proxies"].as_array().unwrap()
        .iter().map(|node| node["name"].as_str().unwrap().to_owned()).collect::<Vec<_>>();
    let default_nodes = ordered(&providers["default"]);
    assert_eq!(default_nodes, ["DIRECT", "REJECT", "n1", "n2", "Sel", "Fast"]);
    assert_eq!(proxies["GLOBAL"]["all"], serde_json::json!(default_nodes));
    for name in ["pp", "Sel", "default"] {
        let detail = harness.authed("GET", &format!("/providers/proxies/{name}"), "", skill);
        assert_eq!(detail.status, 200, "{name}");
        assert_eq!(detail.json(), providers[name], "{name}");
    }
    for path in ["/providers/proxies/GLOBAL", "/providers/proxies/default/GLOBAL", "/providers/proxies/default/COMPATIBLE", "/providers/proxies/default/REJECT-DROP"] {
        assert_eq!(harness.authed("GET", path, "", skill).status, 404, "{path}");
    }
    let response = harness.authed("GET", "/providers/rules", "", skill);
    let rules = &response.json()["providers"];
    assert_eq!(rules["rp"]["behavior"], "Classical");
    assert_eq!(rules["rp"]["format"], "");
    assert_eq!(rules["rp"]["ruleCount"], 1);
    assert_eq!(rules["rp"]["vehicleType"], "Inline");

    // Missing resources are explicit JSON 404s.
    let response = harness.authed("GET", "/proxies/missing", "", skill);
    assert_eq!(response.status, 404);
    assert_eq!(response.json()["message"], "Resource not found");
    let response = harness.authed("GET", "/providers/proxies/missing", "", skill);
    assert_eq!(response.status, 404);
}

#[test]
fn selection_delay_and_patch() {
    let rejected_proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = rejected_proxy.local_addr().unwrap().port();
    let yaml = sample_yaml(free_port(), 0)
        .replace(
            "server: 127.0.0.1, port: 1}",
            &format!("server: 127.0.0.1, port: {proxy_port}}}"),
        )
        // Keep the group's initial health check away from the one-shot peer.
        .replace("proxies: [n1, n2], url:", "proxies: [n2], url:")
        .replace("\nproxy-groups:", "\n  - {name: Closed, type: reject}\nproxy-groups:")
        .replace("proxies: [n1, n2, DIRECT]", "proxies: [n1, n2, DIRECT, PASS, PASS-RULE, Closed]");
    let harness = Harness::start(&yaml);
    let skill = SECRET;

    let all = harness.authed("GET", "/proxies", "", skill).json();
    for (name, kind) in [("PASS", "Pass"), ("PASS-RULE", "PassRule"), ("Closed", "Reject")] {
        let selected = serde_json::json!({ "name": name }).to_string();
        let response = harness.authed("PUT", "/proxies/Sel", &selected, skill);
        assert_eq!(response.status, 204);
        assert_eq!(harness.authed("GET", "/proxies/Sel", "", skill).json()["now"], name);
        let adapter = harness.authed("GET", &format!("/proxies/{name}"), "", skill).json();
        assert_eq!(adapter["name"], name);
        assert_eq!(adapter["type"], kind);
        assert_eq!(adapter["udp"], true);
        assert_eq!(adapter, all["proxies"][name]);
    }

    let response = harness.authed("PUT", "/proxies/Sel", r#"{"name":"n2"}"#, skill);
    assert_eq!(response.status, 204);
    let response = harness.authed("GET", "/proxies/Sel", "", skill);
    assert_eq!(response.json()["now"], "n2");

    let response = harness.authed("PUT", "/proxies/Sel", r#"{"name":"missing"}"#, skill);
    assert_eq!(response.status, 400);
    assert_eq!(
        response.json()["message"],
        "Selector update error: proxy not exist"
    );

    // A Selector has no `fixed` state; DELETE is the pinned 400.
    let response = harness.authed("DELETE", "/proxies/Sel", "", skill);
    assert_eq!(response.status, 400);
    assert_eq!(response.json()["message"], "Body invalid");

    // PATCH: the TUN-disable request Billow sends before stopping is a no-op.
    let response = harness.authed("PATCH", "/configs", r#"{"tun":{"enable":false}}"#, skill);
    assert_eq!(response.status, 204);
    let response = harness.authed("PATCH", "/configs", r#"{"tun":{"enable":true}}"#, skill);
    assert_eq!(response.status, 400);
    let port = free_port();
    let payload = serde_json::json!({"mixed-port": port}).to_string();
    let response = harness.authed("PATCH", "/configs", &payload, skill);
    assert_eq!(response.status, 204, "{}", response.body);
    assert_eq!(harness.kernel.listen_addr().port(), port);
    assert!(TcpStream::connect(("127.0.0.1", port)).is_ok());
    let response = harness.authed("PATCH", "/configs", r#"{"unknown":1}"#, skill);
    assert_eq!(response.status, 400);

    // Delay: timeout is mandatory in pinned.
    let response = harness.authed("GET", "/proxies/DIRECT/delay?url=http://127.0.0.1:9/", "", skill);
    assert_eq!(response.status, 400);
    assert_eq!(response.json()["message"], "Body invalid");
    let response = harness.authed("GET", "/proxies/missing/delay?timeout=500&url=http://127.0.0.1:9/", "", skill);
    assert_eq!(response.status, 404);
    let response = harness.authed("GET", "/proxies/DIRECT/delay?timeout=500&expected=bad&url=http://127.0.0.1:9/", "", skill);
    assert_eq!(response.status, 400);

    // A live local target measures a delay.
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_addr = target.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = target.accept() {
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer);
            let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
        }
    });
    let response = harness.authed(
        "GET",
        &format!("/proxies/DIRECT/delay?timeout=2000&url=http://{target_addr}/"),
        "",
        skill,
    );
    assert_eq!(response.status, 200, "{}", response.body);
    assert!(response.json()["delay"].as_u64().unwrap() >= 1);
    server.join().unwrap();
    // `expected` is parsed but does not turn a successful HEAD into an error.
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_addr = target.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = target.accept() {
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    });
    let response = harness.authed(
        "GET",
        &format!("/proxies/DIRECT/delay?timeout=2000&expected=204&url=http://{target_addr}/"),
        "",
        skill,
    );
    assert_eq!(response.status, 200, "{}", response.body);
    server.join().unwrap();
    // A SOCKS peer rejecting authentication fails immediately on any host.
    let server = std::thread::spawn(move || {
        let (mut stream, _) = rejected_proxy.accept().unwrap();
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        stream.write_all(&[5, 0xff]).unwrap();
    });
    let response = harness.authed(
        "GET",
        "/proxies/n1/delay?timeout=2000&url=http://127.0.0.1:9/",
        "",
        skill,
    );
    assert_eq!(response.status, 503);
    assert_eq!(
        response.json()["message"],
        "An error occurred in the delay test"
    );
    server.join().unwrap();
}

#[test]
fn group_routes_list_groups_and_measure_all_reachable_members() {
    let harness = Harness::start(&sample_yaml(free_port(), 0));
    assert_eq!(harness.request("GET", "/group", &[], "").status, 401);
    let response = harness.authed("GET", "/group", "", SECRET);
    assert_eq!(response.status, 200);
    let json = response.json();
    let groups = json["proxies"].as_array().unwrap();
    assert!(groups.iter().any(|group| group["name"] == "Sel"));
    assert!(groups.iter().all(|group| group["name"] != "DIRECT"));
    let response = harness.authed("GET", "/group/Sel", "", SECRET);
    assert_eq!(response.json()["all"], serde_json::json!(["n1", "n2", "DIRECT"]));
    assert_eq!(harness.authed("GET", "/group/n1", "", SECRET).status, 404);
    assert_eq!(harness.authed("GET", "/group/Sel/delay", "", SECRET).status, 400);
    assert_eq!(
        harness.authed("GET", "/group/Sel/delay?timeout=0&url=http://127.0.0.1:9/", "", SECRET).status,
        504,
    );

    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = target.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = target.accept().unwrap();
        let mut buffer = [0u8; 1024];
        stream.read(&mut buffer).unwrap();
        stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").unwrap();
    });
    let response = harness.authed(
        "GET",
        &format!("/group/Sel/delay?timeout=2000&expected=204&url=http://{addr}/"),
        "",
        SECRET,
    );
    assert_eq!(response.status, 200, "{}", response.body);
    let json = response.json();
    assert!(json["DIRECT"].as_u64().unwrap() >= 1);
    assert_eq!(json.as_object().unwrap().len(), 1);
    server.join().unwrap();
}

#[test]
fn automatic_group_pins_clear_on_batch_delay_and_delete_and_stay_cleared() {
    let dir = std::env::temp_dir().join(format!(
        "billow-t25-group-pins-{}-{}",
        std::process::id(),
        free_port()
    ));
    std::fs::create_dir(&dir).unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_addr = origin.local_addr().unwrap();
    origin.set_nonblocking(true).unwrap();
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut batch_requests = 0;
        while batch_requests < 2 && Instant::now() < deadline {
            let (mut stream, _) = match origin.accept() {
                Ok(peer) => peer,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(error) => panic!("{error}"),
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut request_line = String::new();
            let mut reader = BufReader::new(&stream);
            reader.read_line(&mut request_line).unwrap();
            match request_line.trim_end() {
                "HEAD /batch HTTP/1.1" => batch_requests += 1,
                "HEAD /scheduled HTTP/1.1" => {}
                other => panic!("unexpected probe request: {other}"),
            }
            let mut header = String::new();
            loop {
                if reader.read_line(&mut header).unwrap() == 0 || header == "\r\n" {
                    break;
                }
                header.clear();
            }
            stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").unwrap();
        }
        assert_eq!(batch_requests, 2);
    });
    let yaml = format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:0\nsecret: {SECRET}\n\
         profile: {{store-selected: true}}\n\
         proxy-groups:\n\
         - {{name: Fast, type: url-test, proxies: [DIRECT, REJECT], url: 'http://{origin_addr}/scheduled'}}\n\
         - {{name: Backup, type: fallback, proxies: [DIRECT, REJECT], url: 'http://{origin_addr}/scheduled'}}\n\
         - {{name: Manual, type: select, proxies: [DIRECT, REJECT]}}\n\
         rules: ['MATCH,DIRECT']\n",
        free_port()
    );
    let start = || {
        let config = billow_kernel::config::load_profile_config(&yaml, "<test>").unwrap();
        let options = KernelOptions { cache_dir: Some(dir.clone()), ..Default::default() };
        let (kernel, _) = Kernel::start_with_options(
            &config, None, dir.clone(), Limits::default(), &options,
        ).unwrap();
        let addr = kernel.controller_addrs().0.unwrap();
        Harness { kernel, addr, _dir: None }
    };
    let harness = start();
    let group = |name| harness.authed("GET", &format!("/group/{name}"), "", SECRET).json();
    let pin = |name, member| {
        let body = serde_json::json!({ "name": member }).to_string();
        assert_eq!(harness.authed("PUT", &format!("/proxies/{name}"), &body, SECRET).status, 204);
    };
    for name in ["Fast", "Backup"] {
        pin(name, "DIRECT");
        assert_eq!(group(name)["fixed"], "DIRECT");
        assert_eq!(
            harness.authed("GET", &format!("/group/{name}/delay?timeout=invalid"), "", SECRET).status,
            400,
        );
        assert_eq!(group(name)["fixed"], "");

        pin(name, "DIRECT");
        let path = format!("/proxies/{name}");
        assert_eq!(harness.authed("DELETE", &path, "", SECRET).status, 204);
        assert_eq!(harness.authed("DELETE", &path, "", SECRET).status, 204);
        assert_eq!(group(name)["fixed"], "");
    }
    pin("Fast", "DIRECT");
    pin("Manual", "REJECT");
    let url = format!("http://{origin_addr}/batch");
    for name in ["Fast", "Manual"] {
        let path = format!("/group/{name}/delay?timeout=2000&expected=204&url={url}");
        let response = harness.authed("GET", &path, "", SECRET);
        assert_eq!(response.status, 200, "{response:?}");
        assert!(response.json()["DIRECT"].as_u64().is_some_and(|delay| delay > 0));
    }
    server.join().unwrap();
    assert_eq!(group("Fast")["fixed"], "");
    assert_eq!(group("Manual")["now"], "REJECT");

    let body = serde_json::json!({ "payload": yaml }).to_string();
    assert_eq!(harness.authed("PUT", "/configs", &body, SECRET).status, 204);
    assert_eq!(group("Fast")["fixed"], "");
    assert_eq!(group("Backup")["fixed"], "");
    assert_eq!(group("Manual")["now"], "REJECT");
    drop(harness);

    let restarted = start();
    for name in ["Fast", "Backup"] {
        let group = restarted.authed("GET", &format!("/group/{name}"), "", SECRET).json();
        assert_eq!(group["fixed"], "");
    }
    assert_eq!(restarted.authed("GET", "/group/Manual", "", SECRET).json()["now"], "REJECT");
    drop(restarted);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn controller_storage_preserves_raw_json_and_requires_authentication() {
    let harness = Harness::start(&sample_yaml(free_port(), 0));
    let key = "/storage/dashboard%2Fsettings+theme";
    assert_eq!(harness.request("PUT", key, &[], "null").status, 401);
    assert_eq!(harness.authed("GET", key, "", SECRET).body, "null");
    let raw = "{ \"theme\": \"dark\" }\n";
    assert_eq!(harness.authed("PUT", key, raw, SECRET).status, 204);
    assert_eq!(harness.authed("PUT", key, "{", SECRET).status, 400);
    let response = harness.authed("GET", key, "", SECRET);
    assert_eq!(response.status, 200);
    assert_eq!(response.header("content-type"), Some("application/json"));
    assert_eq!(response.body, raw);
    assert_eq!(harness.authed("GET", "/storage/dashboard%2Fsettings%20theme", "", SECRET).body, "null");
    assert_eq!(harness.authed("DELETE", key, "", SECRET).status, 204);
    assert_eq!(harness.authed("GET", key, "", SECRET).body, "null");
}

#[test]
fn external_doh_server_accepts_wire_queries_on_its_configured_path() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let mut yaml = sample_yaml(free_port(), 0);
    yaml.push_str(concat!(
        "external-doh-server: /dns-query\n",
        "hosts: {example.test: 1.2.3.4}\n",
        "dns: {enable: true, use-hosts: true, nameserver: ['127.0.0.1:9']}\n",
    ));
    let harness = Harness::start(&yaml);
    let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x04test\x00\x00\x01\x00\x01";
    let get_path = format!("/dns-query?dns={}", URL_SAFE_NO_PAD.encode(query));
    let get = harness.request("GET", &get_path, &[], "");
    let post = harness.request(
        "POST",
        "/dns-query",
        &[("Content-Type", "application/dns-message")],
        std::str::from_utf8(query).unwrap(),
    );
    for response in [get, post] {
        assert_eq!(response.status, 200, "{}", response.body);
        assert_eq!(response.header("content-type"), Some("application/dns-message"));
        assert!(response.body.as_bytes().ends_with(&[1, 2, 3, 4]));
    }
    assert_eq!(harness.request("POST", "/dns-query", &[], "").status, 500);
    assert_eq!(harness.request("GET", "/dns-query?dns=!bad", &[], "").status, 500);
    assert_eq!(harness.request("PUT", "/dns-query", &[], "").status, 405);
    assert_eq!(harness.request("GET", "/version", &[], "").status, 401);
}

#[test]
fn tun_and_inbound_policy_patches_preserve_admitted_socks_udp() {
    let yaml = format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:0\nsecret: {SECRET}\nrules: ['MATCH,DIRECT']\n",
        free_port(),
    );
    let harness = Harness::start(&yaml);
    let patch = |body| harness.authed("PATCH", "/configs", body, SECRET);
    let tun = || harness.authed("GET", "/configs", "", SECRET).json()["tun"].clone();

    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    for socket in [&udp, &peer] {
        socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    }
    let associate = |password: Option<&[u8]>| {
        let mut control = TcpStream::connect(harness.kernel.listen_addr()).unwrap();
        control.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let expected = if password.is_some() { 2 } else { 0 };
        control.write_all(&[5, 1, expected]).unwrap();
        let mut method = [0; 2];
        control.read_exact(&mut method).unwrap();
        assert_eq!(method, [5, expected]);
        if let Some(password) = password {
            let mut login = vec![1, 1, b'u', password.len() as u8];
            login.extend_from_slice(password);
            control.write_all(&login).unwrap();
            control.read_exact(&mut method).unwrap();
            assert_eq!(method, [1, 0]);
        }
        control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        let mut reply = [0; 10];
        control.read_exact(&mut reply).unwrap();
        assert_eq!(reply[..4], [5, 0, 0, 1]);
        (control, ("127.0.0.1", u16::from_be_bytes([reply[8], reply[9]])))
    };
    let (mut control, relay) = associate(None);
    let exchange = |relay, payload| {
        let mut request = vec![0, 0, 0, 1, 127, 0, 0, 1];
        request.extend_from_slice(&peer.local_addr().unwrap().port().to_be_bytes());
        request.push(payload);
        udp.send_to(&request, relay).unwrap();
        let mut buf = [0; 64];
        let (n, source) = peer.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], &[payload]);
        peer.send_to(&buf[..n], source).unwrap();
        let (n, _) = udp.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], request);
        source
    };
    let source = exchange(relay, 1);

    let response = patch(r#"{"tun":{"mtu":1450,"strict-route":true,"dns-hijack":["tcp://any:53","any:53"],"inet6-address":["fd00::1/126"],"stack":"system"}}"#);
    assert_eq!(response.status, 204, "{}", response.body);
    assert_eq!(exchange(relay, 2), source, "a TUN-only update must preserve the UDP flow");
    assert_eq!(tun()["stack"], "System");
    assert_eq!(tun()["dns-hijack"], serde_json::json!(["any:53", "tcp://any:53"]));
    assert_eq!(tun()["inet6-address"], serde_json::json!(["fd00::1/126"]));
    assert_eq!(tun()["enable"], false);

    std::thread::scope(|scope| {
        let mtu = scope.spawn(|| patch(r#"{"tun":{"mtu":1480,"strict-route":null}}"#));
        let dns = scope.spawn(|| patch(r#"{"tun":{"dns-hijack":[]}}"#));
        assert_eq!(mtu.join().unwrap().status, 204);
        assert_eq!(dns.join().unwrap().status, 204);
    });
    let merged = tun();
    assert_eq!(merged["mtu"], 1480);
    assert_eq!(merged["strict-route"], true);
    assert_eq!(merged["dns-hijack"], serde_json::json!([]));
    assert_eq!(patch(r#"{"tun":null}"#).status, 204);
    assert_eq!(patch(r#"{"tun":{"mtu":"1500"}}"#).status, 400);
    assert_eq!(patch(r#"{"tun":{"mtu":1500,"route-address":["192.0.2.1/33"]}}"#).status, 400);
    assert_eq!(tun(), merged);
    assert_eq!(exchange(relay, 3), source);

    assert_eq!(patch(r#"{"authentication":["u:old"],"skip-auth-prefixes":["127.0.0.0/8"]}"#).status, 204);
    assert_eq!(exchange(relay, 4), source, "exempt clients keep their UDP flow");
    let assert_closed = |control: &mut TcpStream| match control.read(&mut [0]) {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        result => panic!("old SOCKS5 control connection stayed active: {result:?}"),
    };
    assert_eq!(patch(r#"{"skip-auth-prefixes":[]}"#).status, 204);
    assert_closed(&mut control);
    let (mut authenticated, relay) = associate(Some(b"old"));
    let source = exchange(relay, 5);
    assert_eq!(patch(r#"{"authentication":["u:old","v:added"]}"#).status, 204);
    assert_eq!(exchange(relay, 6), source, "an unchanged user keeps their UDP flow");
    assert_eq!(patch(r#"{"authentication":["u:new","v:added"]}"#).status, 204);
    assert_closed(&mut authenticated);
    let (_new_control, relay) = associate(Some(b"new"));
    exchange(relay, 7);
}

#[test]
fn tun_and_listener_patch_roll_back_together() {
    let mixed = free_port();
    let harness = Harness::start(&sample_yaml(mixed, 0));
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let patch = |body: serde_json::Value| harness.authed("PATCH", "/configs", &body.to_string(), SECRET);
    let snapshot = || harness.authed("GET", "/configs", "", SECRET).json();
    let before = snapshot();
    let response = patch(serde_json::json!({
        "mixed-port": occupied.local_addr().unwrap().port(), "tun": {"mtu": 1400},
        "authentication": ["u:secret"], "lan-allowed-ips": ["192.168.0.0/16"],
    }));
    assert_eq!(response.status, 400, "{}", response.body);
    assert_eq!(snapshot(), before);

    let replacement = free_port();
    let response = patch(serde_json::json!({
        "mixed-port": replacement, "tun": {"enable": true, "mtu": 1400},
    }));
    assert_eq!(response.status, 400, "{}", response.body);
    assert!(response.body.contains("changing tun.enable"), "{}", response.body);
    assert_eq!(snapshot(), before);
    assert!(TcpListener::bind(("127.0.0.1", replacement)).is_ok());

    let response = patch(serde_json::json!({
        "mixed-port": replacement, "tun": {"mtu": 1400},
        "authentication": ["u:secret"], "lan-allowed-ips": ["127.0.0.0/8"],
    }));
    assert_eq!(response.status, 204, "{}", response.body);
    assert_eq!(harness.kernel.listen_addr().port(), replacement);
    assert_eq!(snapshot()["tun"]["mtu"], 1400);
    assert_eq!(snapshot()["authentication"], serde_json::json!(["u:secret"]));
    assert_eq!(snapshot()["lan-allowed-ips"], serde_json::json!(["127.0.0.0/8"]));
}

#[test]
fn active_embedded_tun_options_require_the_device_owner() {
    let harness = Harness::start(&format!("{}tun: {{enable: true, mtu: 1400}}\n", sample_yaml(free_port(), 0)));
    let patch = |body| harness.authed("PATCH", "/configs", body, SECRET);
    assert_eq!(patch(r#"{"tun":{"enable":true,"mtu":1400}}"#).status, 204);
    let response = patch(r#"{"tun":{"enable":true,"mtu":1440}}"#);
    assert_eq!(response.status, 400, "{}", response.body);
    assert!(response.body.contains("active TUN device"), "{}", response.body);
    assert_eq!(harness.kernel.config().tun.mtu, 1400);
}

#[test]
fn lan_admission_lists_and_auth_exemptions_apply_to_live_listeners() {
    let mut yaml = sample_yaml(free_port(), 0);
    let named_port = free_port();
    yaml.push_str(&format!(r#"
authentication: ['user:secret']
skip-auth-prefixes: [127.0.0.0/8]
listeners:
  - {{name: separate, type: socks, listen: 127.0.0.1, port: {named_port}, users: []}}
"#));
    let harness = Harness::start(&yaml);
    let mixed = harness.kernel.listen_addr();
    let named = std::net::SocketAddr::from(([127, 0, 0, 1], named_port));
    let socks_method = |addr: std::net::SocketAddr| {
        use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, UnexpectedEof};
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut reply = [0; 2];
        match stream.write_all(&[5, 1, 0]).and_then(|_| stream.read_exact(&mut reply)) {
            Ok(()) => Some(reply),
            Err(error) if matches!(error.kind(), BrokenPipe | ConnectionAborted | ConnectionReset | UnexpectedEof) => None,
            Err(error) => panic!("SOCKS method: {error}"),
        }
    };
    let patch = |body| harness.authed("PATCH", "/configs", body, SECRET).status;
    let config = || harness.authed("GET", "/configs", "", SECRET).json();
    assert_eq!(socks_method(mixed), Some([5, 0]));
    assert_eq!(config()["skip-auth-prefixes"], serde_json::json!(["127.0.0.0/8"]));
    assert_eq!(config()["lan-allowed-ips"], serde_json::json!(["0.0.0.0/0", "::/0"]));

    assert_eq!(patch(r#"{"lan-allowed-ips":["127.0.0.0/8"],"lan-disallowed-ips":["127.0.0.1/32"]}"#), 204);
    assert_eq!(config()["lan-disallowed-ips"], serde_json::json!(["127.0.0.1/32"]));
    assert_eq!(socks_method(mixed), None);
    assert_eq!(socks_method(named), Some([5, 0]));

    let before = config();
    assert_eq!(patch(r#"{"lan-disallowed-ips":[],"skip-auth-prefixes":["127.0.0.1/99"]}"#), 400);
    assert_eq!(patch(r#"{"lan-disallowed-ips":[],"authentication":["missing-colon"]}"#), 400);
    assert_eq!(patch(r#"{"lan-disallowed-ips":null}"#), 204);
    assert_eq!(config(), before);
    assert_eq!(socks_method(mixed), None);

    assert_eq!(patch(r#"{"lan-disallowed-ips":[],"skip-auth-prefixes":[],"tun":{"mtu":1400}}"#), 204);
    assert_eq!(socks_method(mixed), Some([5, 255]));
    assert_eq!(patch(r#"{"authentication":[]}"#), 204);
    assert_eq!(socks_method(mixed), Some([5, 0]));
    assert_eq!(patch(r#"{"lan-allowed-ips":[]}"#), 204);
    assert_eq!(socks_method(mixed), None);
}

#[test]
fn reload_swaps_generation_and_keeps_the_old_one_on_failure() {
    let mixed = bind_tcp_udp().2.port();
    let harness = Harness::start(&sample_yaml(mixed, 0));
    let skill = SECRET;
    let configs = harness.authed("GET", "/configs", "", skill).json();
    assert_eq!(configs["mixed-port"], mixed);

    let reload = |harness: &Harness, yaml: &str| {
        let body = serde_json::json!({ "path": "", "payload": yaml }).to_string();
        harness.authed("PUT", "/configs?force=true", &body, skill)
    };

    // Successful reload: the rule list and runtime selection change.
    let mut next = sample_yaml(mixed, 0);
    next = next.replace("  - MATCH,Sel\n", "  - MATCH,DIRECT\n");
    next.push_str("\nprofile: {x-billow-profile-id: a, x-billow-profile-name: 配置甲}\n");
    let response = reload(&harness, &next);
    assert_eq!(response.status, 204, "{}", response.body);
    let rules = harness.authed("GET", "/rules", "", skill).json();
    assert_eq!(rules["rules"][1]["proxy"], "DIRECT");
    let (action, _) = harness.kernel.evaluate("anything.example", None);
    assert_eq!(action, billow_kernel::Action::Direct);
    let target = ReloadHttpFixture::start(|path| path.to_owned());
    let send = |path: &str| {
        let reply = request(harness.kernel.listen_addr(), "GET", &format!("http://{}{path}", target.addr), &[], "");
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, path);
    };
    send("/a");
    let traffic = || harness.authed(
        "GET", "/connections?traffic=true&byChain=true&independent=true", "", skill,
    ).json();
    let first = traffic()["connections"][0].clone();
    assert_eq!(first["profile"], serde_json::json!({"id": "a", "name": "配置甲"}));
    let second_profile = next.replace("id: a, x-billow-profile-name: 配置甲", "id: b, x-billow-profile-name: 配置乙");
    assert_eq!(reload(&harness, &second_profile).status, 204);

    // Invalid YAML is 400 and keeps the previous generation.
    let response = reload(&harness, "mixed-port: 1\nmode: nope\nprofile: {x-billow-profile-id: rejected}\n");
    assert_eq!(response.status, 400);
    assert!(!response.json()["message"].as_str().unwrap().is_empty());
    let rules = harness.authed("GET", "/rules", "", skill).json();
    assert_eq!(rules["rules"][1]["proxy"], "DIRECT");
    send("/longer-b");
    let after = traffic();
    assert_eq!(after["unattributed"], serde_json::json!({"upload": 0, "download": 0}));
    let rows = after["connections"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0], first);
    assert_eq!(rows[1]["profile"], serde_json::json!({"id": "b", "name": "配置乙"}));
    assert_eq!(rows[0]["chains"], rows[1]["chains"]);
    assert_ne!(rows[0]["id"], rows[1]["id"]);
    for direction in ["upload", "download"] {
        let sum = rows.iter().map(|row| row[direction].as_u64().unwrap()).sum::<u64>();
        assert_eq!(after[format!("{direction}Total")], sum);
    }
    assert_eq!(traffic(), after);

    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let response = reload(&harness, &sample_yaml(occupied.local_addr().unwrap().port(), 0));
    assert_eq!(response.status, 400);
    assert_eq!(harness.kernel.listen_addr().port(), mixed);
    let moved = bind_tcp_udp().2.port();
    let response = reload(&harness, &sample_yaml(moved, 0));
    assert_eq!(response.status, 204, "{}", response.body);
    let mut socket = TcpStream::connect(("127.0.0.1", moved)).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut greeting = [0; 2];
    socket.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [5, 0]);
    let deadline = Instant::now() + Duration::from_secs(3);
    while TcpStream::connect(("127.0.0.1", mixed)).is_ok() {
        assert!(Instant::now() < deadline, "old mixed listener remains open");
        std::thread::sleep(Duration::from_millis(10));
    }

    // A controller can move and rotate its secret in the same reload.
    let next_ctl = free_port();
    let other = sample_yaml(moved, next_ctl)
        .replace(&format!("secret: {SECRET}"), "secret: different");
    let response = reload(&harness, &other);
    assert_eq!(response.status, 204, "{}", response.body);
    let addr = SocketAddr::from(([127, 0, 0, 1], next_ctl));
    assert_eq!(request(addr, "GET", "/configs", &[("Authorization", "Bearer different")], "").status, 200);
    assert_eq!(request(addr, "GET", "/configs", &[("Authorization", &format!("Bearer {SECRET}"))], "").status, 401);
    let deadline = Instant::now() + Duration::from_secs(3);
    while TcpStream::connect(harness.addr).is_ok() {
        assert!(Instant::now() < deadline, "old control listener remains open");
        std::thread::sleep(Duration::from_millis(10));
    }
}

struct ReloadHttpFixture {
    addr: SocketAddr,
    stop: std::sync::mpsc::Sender<()>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl ReloadHttpFixture {
    fn start(mut reply: impl FnMut(&str) -> String + Send + 'static) -> Self {
        Self::start_bytes(move |path| reply(path).into_bytes())
    }

    fn start_bytes(mut reply: impl FnMut(&str) -> Vec<u8> + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let (stop, stopped) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || loop {
            let (mut stream, _) = match listener.accept() {
                Ok(connection) => connection,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    match stopped.recv_timeout(Duration::from_millis(5)) {
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                        _ => break,
                    }
                }
                Err(error) => panic!("accept reload fixture: {error}"),
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
                assert!(head.len() < 8192, "oversized fixture request");
            }
            let head = std::str::from_utf8(&head).unwrap();
            let path = head.split_whitespace().nth(1).unwrap();
            let body = reply(path);
            let result = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len(),
            ).and_then(|()| stream.write_all(&body));
            if let Err(error) = result {
                use std::io::ErrorKind::{BrokenPipe, ConnectionReset};
                // Reload cancellation can close the socket while the fixture
                // releases an old response.
                assert!(matches!(error.kind(), BrokenPipe | ConnectionReset), "{error}");
            }
        });
        Self { addr, stop, worker: Some(worker) }
    }
}

impl Drop for ReloadHttpFixture {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        let result = self.worker.take().unwrap().join();
        if !std::thread::panicking() {
            result.unwrap();
        }
    }
}

fn reload_resource_config(
    mixed: u16,
    controller: u16,
    rules: SocketAddr,
    nodes: SocketAddr,
) -> String {
    format!(r#"mixed-port: {mixed}
external-controller: 127.0.0.1:{controller}
secret: {SECRET}
hosts:
  old.probe.invalid: 127.0.0.1
  next.probe.invalid: 127.0.0.1
rule-providers:
  sample:
    type: http
    behavior: classical
    format: yaml
    url: http://{rules}/rules
    path: cache/rules.yaml
proxy-providers:
  sample:
    type: http
    url: http://{nodes}/nodes
    path: cache/nodes.yaml
    interval: 0
rules: [ 'IN-TYPE,INNER,DIRECT', 'RULE-SET,sample,DIRECT', 'MATCH,REJECT' ]
"#)
}

fn reload_resource_reply(path: &str, generation: &str) -> String {
    match path {
        "/rules" if generation == "invalid" => "payload:\n  - MATCH\n".into(),
        "/rules" => format!("payload:\n  - DOMAIN,{generation}.probe.invalid\n"),
        "/nodes" => format!(
            "proxies:\n  - {{name: {generation}-node, type: socks5, server: 127.0.0.1, port: 1}}\n"
        ),
        _ => panic!("unexpected provider request {path}"),
    }
}

fn put_reload_resources(harness: &Harness, yaml: &str) -> HttpResponse {
    let body = serde_json::json!({ "payload": yaml }).to_string();
    harness.authed("PUT", "/configs?force=true", &body, SECRET)
}

fn assert_resource_route(harness: &Harness, target: SocketAddr, accepted: &str, blocked: &str) {
    let mixed = harness.kernel.listen_addr();
    let send = |name| request(
        mixed,
        "GET",
        &format!("http://{name}.probe.invalid:{}/marker", target.port()),
        &[],
        "",
    );
    let response = send(accepted);
    assert_eq!(response.status, 200, "{}: {}", accepted, response.body);
    assert_eq!(response.body, "reload-route-marker");
    let response = send(blocked);
    assert_eq!(response.status, 502, "{}: {}", blocked, response.body);
    let response = harness.authed("GET", "/providers/proxies/sample", "", SECRET);
    assert_eq!(response.json()["proxies"][0]["name"], format!("{accepted}-node"));
}

fn assert_resource_caches(base: &std::path::Path, generation: &str) {
    for (cache, endpoint) in [("rules", "/rules"), ("nodes", "/nodes")] {
        let actual = std::fs::read(base.join("cache").join(format!("{cache}.yaml"))).unwrap();
        assert_eq!(actual, reload_resource_reply(endpoint, generation).as_bytes(), "{cache}");
    }
}

#[test]
fn rejected_config_reload_preserves_provider_caches_and_offline_routing() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let phase = Arc::new(AtomicUsize::new(0));
    let hits = Arc::new(AtomicUsize::new(0));
    let provider = ReloadHttpFixture::start({
        let phase = phase.clone();
        let hits = hits.clone();
        move |path| {
            hits.fetch_add(1, Ordering::SeqCst);
            reload_resource_reply(path, ["old", "invalid", "next"][phase.load(Ordering::SeqCst)])
        }
    });
    let target = ReloadHttpFixture::start(|path| {
        assert_eq!(path, "/marker");
        "reload-route-marker".into()
    });
    let dir = std::env::temp_dir().join(format!("billow-reload-cache-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("config.yaml");
    let mixed = free_port();
    let controller = free_port();
    let original = reload_resource_config(mixed, controller, provider.addr, provider.addr);
    std::fs::write(&file, &original).unwrap();
    let harness = Harness::start_file(file.clone());
    assert_resource_caches(&dir, "old");
    assert_resource_route(&harness, target.addr, "old", "next");
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    phase.store(1, Ordering::SeqCst);
    let response = put_reload_resources(&harness, &original);
    assert_eq!(response.status, 400, "{}", response.body);
    assert!(response.body.contains("MATCH"), "{}", response.body);
    assert_resource_caches(&dir, "old");
    assert_resource_route(&harness, target.addr, "old", "next");
    assert_eq!(hits.load(Ordering::SeqCst), 4);

    phase.store(2, Ordering::SeqCst);
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let moved = occupied.local_addr().unwrap().port();
    let candidate = reload_resource_config(moved, controller, provider.addr, provider.addr);
    let response = put_reload_resources(&harness, &candidate);
    assert_eq!(response.status, 400, "{}", response.body);
    assert!(response.body.contains("bind"), "{}", response.body);
    assert_resource_caches(&dir, "old");
    assert_resource_route(&harness, target.addr, "old", "next");
    assert_eq!(hits.load(Ordering::SeqCst), 6);

    let candidate = format!("{original}tun: {{enable: true, stack: gvisor}}\n");
    let response = put_reload_resources(&harness, &candidate);
    assert_eq!(response.status, 400, "{}", response.body);
    assert!(response.body.contains("changing tun.enable"), "{}", response.body);
    assert_resource_caches(&dir, "old");
    assert_resource_route(&harness, target.addr, "old", "next");
    assert_eq!(hits.load(Ordering::SeqCst), 8);

    let candidate = original.replace("cache/nodes.yaml", "cache/rules.yaml");
    let response = put_reload_resources(&harness, &candidate);
    assert_eq!(response.status, 400, "{}", response.body);
    assert!(response.body.contains("same cache path"), "{}", response.body);
    assert_resource_caches(&dir, "old");
    assert_resource_route(&harness, target.addr, "old", "next");
    assert_eq!(hits.load(Ordering::SeqCst), 10);

    // Cache replacement fails after an earlier resource is ready to publish.
    std::fs::create_dir(dir.join("cache/blocked.yaml")).unwrap();
    let candidate = original.replace("cache/nodes.yaml", "cache/blocked.yaml");
    let response = put_reload_resources(&harness, &candidate);
    assert_eq!(response.status, 400, "{}", response.body);
    assert!(response.body.contains("blocked.yaml"), "{}", response.body);
    assert_resource_caches(&dir, "old");
    assert_resource_route(&harness, target.addr, "old", "next");
    assert_eq!(hits.load(Ordering::SeqCst), 12);
    let cache_files: Vec<_> = std::fs::read_dir(dir.join("cache"))
        .unwrap().map(|entry| entry.unwrap().file_name()).collect();
    assert_eq!(cache_files.len(), 3, "leaked staged or backup files: {cache_files:?}");

    drop(harness);
    let cold = original.replace("cache/", "cold-cache/");
    let cold_error = |yaml: &str| {
        let loaded = billow_kernel::load_config(yaml, "cold.yaml").unwrap();
        let error = Kernel::start_with_dir(&loaded, None, dir.clone(), Limits::default())
            .err()
            .expect("cold start should fail");
        let cache = dir.join("cold-cache");
        if cache.exists() {
            assert!(std::fs::read_dir(cache).unwrap().next().is_none());
        }
        error.to_string()
    };
    phase.store(1, Ordering::SeqCst);
    assert!(cold_error(&cold).contains("MATCH"));
    phase.store(2, Ordering::SeqCst);
    let blocked_start = cold.replace(
        &format!("mixed-port: {mixed}"),
        &format!("mixed-port: {moved}"),
    );
    assert!(cold_error(&blocked_start).contains("bind"));

    let previous_hits = hits.load(Ordering::SeqCst);
    let cached = Harness::start_file(file.clone());
    assert_resource_caches(&dir, "old");
    assert_resource_route(&cached, target.addr, "old", "next");
    assert_eq!(hits.load(Ordering::SeqCst), previous_hits);
    drop(cached);
    drop(provider);
    let offline = Harness::start_file(file.clone());
    assert_resource_caches(&dir, "old");
    assert_resource_route(&offline, target.addr, "old", "next");

    let provider = ReloadHttpFixture::start(|path| reload_resource_reply(path, "next"));
    let replacement = reload_resource_config(moved, controller, provider.addr, provider.addr);
    drop(occupied);
    let response = put_reload_resources(&offline, &replacement);
    assert_eq!(response.status, 204, "{}", response.body);
    assert_eq!(offline.kernel.listen_addr().port(), moved);
    assert_resource_caches(&dir, "next");
    assert_resource_route(&offline, target.addr, "next", "old");
    drop(offline);
    drop(provider);

    std::fs::write(&file, replacement).unwrap();
    let restarted = Harness::start_file(file);
    assert_resource_caches(&dir, "next");
    assert_resource_route(&restarted, target.addr, "next", "old");
    drop(restarted);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn late_provider_updates_cannot_overwrite_reloaded_caches() {
    let slow = |endpoint: &'static str| {
        let (started, waiting) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        let mut loaded = false;
        let fixture = ReloadHttpFixture::start(move |path| {
            assert_eq!(path, endpoint);
            let generation = if std::mem::replace(&mut loaded, true) {
                started.send(()).unwrap();
                released.recv_timeout(Duration::from_secs(5)).unwrap();
                "stale"
            } else {
                "old"
            };
            reload_resource_reply(path, generation)
        });
        (fixture, waiting, release)
    };
    let (rules, waiting_rules, release_rules) = slow("/rules");
    let (nodes, waiting_nodes, release_nodes) = slow("/nodes");
    let replacement = ReloadHttpFixture::start(|path| reload_resource_reply(path, "next"));
    let target = ReloadHttpFixture::start(|path| {
        assert_eq!(path, "/marker");
        "reload-route-marker".into()
    });
    let dir = std::env::temp_dir().join(format!("billow-late-provider-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("config.yaml");
    let mixed = free_port();
    let controller = free_port();
    let original = reload_resource_config(mixed, controller, rules.addr, nodes.addr);
    std::fs::write(&file, &original).unwrap();
    let harness = Harness::start_file(file);
    assert_resource_caches(&dir, "old");
    std::thread::scope(|scope| {
        let addr = harness.addr;
        let update = move |path: &str| {
            request(
                addr,
                "PUT",
                path,
                &[("Authorization", &format!("Bearer {SECRET}"))],
                "",
            )
        };
        let rule_update = scope.spawn(move || update("/providers/rules/sample"));
        let proxy_update = scope.spawn(move || update("/providers/proxies/sample"));
        waiting_rules.recv_timeout(Duration::from_secs(4)).unwrap();
        waiting_nodes.recv_timeout(Duration::from_secs(4)).unwrap();
        let candidate = reload_resource_config(mixed, controller, replacement.addr, replacement.addr);
        let response = put_reload_resources(&harness, &candidate);
        assert_eq!(response.status, 204, "{}", response.body);
        release_rules.send(()).unwrap();
        release_nodes.send(()).unwrap();
        for response in [rule_update.join().unwrap(), proxy_update.join().unwrap()] {
            assert_eq!(response.status, 503, "{}", response.body);
            assert!(response.body.contains("provider route stopped"), "{}", response.body);
        }
    });
    assert_resource_caches(&dir, "next");
    assert_resource_route(&harness, target.addr, "next", "old");
    drop(harness);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn reload_rejects_automatic_and_explicit_cache_aliases_from_relative_config() {
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicBool, Ordering};

    let switched = Arc::new(AtomicBool::new(false));
    let provider = ReloadHttpFixture::start({
        let switched = switched.clone();
        move |path| {
            let generation = if switched.load(Ordering::SeqCst) { "next" } else { "old" };
            reload_resource_reply(path, generation)
        }
    });
    let target = ReloadHttpFixture::start(|path| {
        assert_eq!(path, "/marker");
        "reload-route-marker".into()
    });

    // The CLI accepts relative configuration paths. Use one here without
    // changing the process working directory used by the other tests.
    let dir = PathBuf::from(".billow-provider-cache")
        .join(format!("billow-relative-autocache-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("config.yaml");
    let original = reload_resource_config(free_port(), free_port(), provider.addr, provider.addr)
        .replace("    path: cache/rules.yaml\n", "");
    std::fs::write(&file, &original).unwrap();
    let harness = Harness::start_file(file);
    let url = format!("http://{}/rules", provider.addr);
    let hash = format!("{:x}", Sha256::digest(url.as_bytes()));
    let automatic = format!(".billow-provider-cache/{hash}");
    let check_unchanged = || {
        assert_eq!(std::fs::read(dir.join(&automatic)).unwrap(), reload_resource_reply("/rules", "old").as_bytes());
        assert_eq!(std::fs::read(dir.join("cache/nodes.yaml")).unwrap(), reload_resource_reply("/nodes", "old").as_bytes());
        assert_resource_route(&harness, target.addr, "old", "next");
    };
    check_unchanged();
    switched.store(true, Ordering::SeqCst);
    let reject_conflict = |destination: &str| {
        let candidate = original.replace("cache/nodes.yaml", destination);
        let response = put_reload_resources(&harness, &candidate);
        assert_eq!(response.status, 400, "{}", response.body);
        assert!(response.body.contains("same cache path"), "{}", response.body);
        check_unchanged();
    };
    reject_conflict(&automatic);

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(".billow-provider-cache", dir.join("provider-cache-alias")).unwrap();
        reject_conflict(&format!("provider-cache-alias/{hash}"));
    }

    assert_eq!(std::fs::read_dir(dir.join(".billow-provider-cache")).unwrap().count(), 1);
    drop(harness);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(windows)]
#[test]
fn reload_rejects_a_locked_existing_automatic_provider_cache() {
    use sha2::{Digest, Sha256};
    use std::os::windows::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    let switched = Arc::new(AtomicBool::new(false));
    let provider = ReloadHttpFixture::start({
        let switched = switched.clone();
        move |path| {
            let generation = if switched.load(Ordering::SeqCst) { "next" } else { "old" };
            reload_resource_reply(path, generation)
        }
    });
    let target = ReloadHttpFixture::start(|path| {
        assert_eq!(path, "/marker");
        "reload-route-marker".into()
    });
    let dir = std::env::temp_dir().join(format!("billow-locked-autocache-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("config.yaml");
    let original = reload_resource_config(free_port(), free_port(), provider.addr, provider.addr)
        .replace("    path: cache/rules.yaml\n", "")
        .replace("    path: cache/nodes.yaml\n", "");
    std::fs::write(&file, &original).unwrap();
    let harness = Harness::start_file(file);
    let cache_dir = dir.join(".billow-provider-cache");
    let path_for = |endpoint| {
        let url = format!("http://{}{endpoint}", provider.addr);
        cache_dir.join(format!("{:x}", Sha256::digest(url.as_bytes())))
    };
    let rule_cache = path_for("/rules");
    let proxy_cache = path_for("/nodes");
    let check_caches = |generation| {
        for (cache, endpoint) in [(&rule_cache, "/rules"), (&proxy_cache, "/nodes")] {
            assert_eq!(std::fs::read(cache).unwrap(), reload_resource_reply(endpoint, generation).as_bytes());
        }
        assert_eq!(std::fs::read_dir(&cache_dir).unwrap().count(), 2);
    };
    check_caches("old");
    let locked = std::fs::OpenOptions::new().read(true).share_mode(1).open(&proxy_cache).unwrap();
    switched.store(true, Ordering::SeqCst);
    let response = put_reload_resources(&harness, &original);
    assert_eq!(response.status, 400, "{}", response.body);
    assert!(response.body.contains("cannot write provider cache"), "{}", response.body);
    check_caches("old");
    assert_resource_route(&harness, target.addr, "old", "next");

    drop(locked);
    let response = put_reload_resources(&harness, &original);
    assert_eq!(response.status, 204, "{}", response.body);
    check_caches("next");
    assert_resource_route(&harness, target.addr, "next", "old");
    drop(harness);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn local_external_ui_serves_static_assets_and_blocks_traversal() {
    let dir = std::env::temp_dir().join(format!("billow-ui-{}", uuid::Uuid::new_v4()));
    let ui = dir.join("ui/dashboard");
    std::fs::create_dir_all(&ui).unwrap();
    std::fs::write(ui.join("index.html"), "<main>dashboard</main>").unwrap();
    let path = dir.join("config.yaml");
    std::fs::write(&path, format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:0\nexternal-ui: ui\nexternal-ui-name: dashboard\nsecret: {SECRET}\n",
        free_port()
    )).unwrap();
    let harness = Harness::start_file(path);
    assert_eq!(harness.request("GET", "/ui", &[], "").header("location"), Some("/ui/"));
    assert_eq!(harness.request("GET", "/ui/", &[], "").body, "<main>dashboard</main>");
    assert_eq!(harness.request("GET", "/ui/%2e%2e/%2e%2e/config.yaml", &[], "").status, 404);
    assert_eq!(harness.request("GET", "/ui/%2e%2e%5cconfig.yaml", &[], "").status, 404);
    drop(harness);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn dashboard_reload_cancels_retired_download_and_preserves_the_installed_archive() {
    use std::io::Cursor;
    use std::sync::mpsc;

    let archive = |text: &str| {
        let mut file = zip::ZipWriter::new(Cursor::new(Vec::new()));
        file.start_file("site/index.html", zip::write::SimpleFileOptions::default()).unwrap();
        file.write_all(text.as_bytes()).unwrap();
        file.finish().unwrap().into_inner()
    };
    let (started, old_request) = mpsc::channel();
    let (release_old, released) = mpsc::channel();
    let peer = ReloadHttpFixture::start_bytes(move |path| match path {
        "/old" => {
            started.send(()).unwrap();
            released.recv_timeout(Duration::from_secs(5)).unwrap();
            archive("retired dashboard")
        }
        "/current" => archive("current dashboard"),
        "/invalid" => b"broken download".to_vec(),
        _ => panic!("unexpected dashboard request {path}"),
    });
    let dir = std::env::temp_dir().join(format!("billow-dashboard-reload-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let mixed = free_port();
    let cfg = |url: &str| format!(
        "mixed-port: {mixed}\nexternal-controller: 127.0.0.1:0\nexternal-ui-name: dashboard\nexternal-ui-url: '{url}'\nsecret: {SECRET}\nhosts: {{dashboard.invalid: 127.0.0.1}}\nrules: ['DOMAIN,dashboard.invalid,DIRECT', 'MATCH,REJECT']\n",
    );
    let path = dir.join("config.yaml");
    std::fs::write(&path, cfg("")).unwrap();
    let harness = Harness::start_file(path);
    assert_eq!(harness.authed("POST", "/upgrade/ui", "", SECRET).status, 500);

    let reload = |name| put_reload_resources(&harness,
        &cfg(&format!("http://dashboard.invalid:{}/{name}", peer.addr.port())));
    assert_eq!(reload("old").status, 204);
    old_request.recv_timeout(Duration::from_secs(4)).unwrap();
    assert_eq!(harness.authed("GET", "/version", "", SECRET).status, 200);
    assert_eq!(reload("current").status, 204);
    release_old.send(()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let ui = harness.request("GET", "/ui/", &[], "");
        if ui.status == 200 {
            assert_eq!(ui.body, "current dashboard");
            break;
        }
        assert!(Instant::now() < deadline, "dashboard did not install: {ui:?}");
        std::thread::sleep(Duration::from_millis(10));
    }

    assert_eq!(reload("invalid").status, 204);
    assert_eq!(harness.authed("POST", "/upgrade/ui", "", SECRET).status, 500);
    assert_eq!(harness.request("GET", "/ui/", &[], "").body, "current dashboard");
    drop(harness);
    assert_eq!(std::fs::read_dir(dir.join("ui")).unwrap().count(), 1);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn network_event_for_a_previous_kernel_leaves_the_current_smart_route_available() {
    use billow_kernel::{rules::Target, Action};

    let harness = Harness::start(&format!(
        "mixed-port: 0\nexternal-controller: 127.0.0.1:0\nsecret: {SECRET}\nproxy-groups: [{{name: Smart, type: smart, proxies: [DIRECT]}}]\nrules: ['MATCH,Smart']\n",
    ));
    let groups = harness.kernel.groups();
    let action = Action::Group(groups.group_index("Smart").unwrap());
    let check_route = || groups.resolve_dial_plan(action, &Target::new("local.test", None), true, false);
    let bearer = format!("Bearer {SECRET}");
    let current = harness.kernel.identity().uuid;
    let event = |path, instance, sequence| harness.request("POST", path, &[
        ("Authorization", &bearer),
        ("X-Billow-Instance", instance),
        ("X-Billow-Network-Event", sequence),
    ], "");

    assert!(check_route().is_ok());
    assert_eq!(event("/network/offline", "retired-instance", "90").status, 409);
    assert!(check_route().is_ok());
    assert_eq!(event("/network/offline", &current, "1").status, 204);
    assert!(matches!(check_route(), Err(billow_kernel::groups::GroupError::SmartOffline(_))));
    assert_eq!(event("/network/changed", &current, "2").status, 204);
    assert!(check_route().is_ok());
}

#[test]
fn network_change_cancels_a_dial_before_it_appears_in_connections() {
    let (ready, pending) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    let peer = ReloadHttpFixture::start(move |target| {
        assert_eq!(target, "192.0.2.42:443");
        ready.send(()).unwrap();
        let _ = released.recv_timeout(Duration::from_secs(4));
        String::new()
    });
    let harness = Harness::start(&format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:0\nsecret: {SECRET}\n\
         proxies: [{{name: pending, type: http, server: 127.0.0.1, port: {}}}]\n\
         rules: ['MATCH,pending']\n",
        free_port(), peer.addr.port(),
    ));
    let mut stream = TcpStream::connect(harness.kernel.listen_addr()).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    stream.write_all(b"CONNECT 192.0.2.42:443 HTTP/1.1\r\nHost: 192.0.2.42:443\r\n\r\n").unwrap();
    pending.recv_timeout(Duration::from_secs(2)).unwrap();
    let connections = harness.authed("GET", "/connections?summary=true", "", SECRET);
    assert_eq!(connections.json()["connectionCount"], 0);
    assert_eq!(harness.authed("POST", "/network/changed", "", SECRET).status, 204);
    let closure = stream.read(&mut [0]);
    release.send(()).unwrap();
    assert!(matches!(&closure, Ok(0)) || closure.as_ref().is_err_and(|err| {
        err.kind() == std::io::ErrorKind::ConnectionReset
    }), "the pending inbound remained open: {closure:?}");
}

#[cfg(windows)]
#[tokio::test]
async fn windows_pipe_serves_local_http_and_closes_on_stop() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::ClientOptions;

    let name = format!(r"\\.\pipe\billow-controller-{}", uuid::Uuid::new_v4());
    let yaml = format!(
        "mixed-port: {}\nexternal-controller-pipe: '{name}'\nsecret: {SECRET}\n",
        free_port()
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, Limits::default()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut pipe = loop {
            match ClientOptions::new().open(&name) {
                Ok(pipe) => break pipe,
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        };
        pipe.write_all(b"GET /version HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();
        let mut raw = Vec::new();
        match pipe.read_to_end(&mut raw).await {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(error) => panic!("{error}"),
        }
        assert_eq!(parse_response(&raw).status, 200);
    }).await.unwrap();
    kernel.stop().unwrap();
    assert!(ClientOptions::new().open(&name).is_err());
}

#[test]
fn provider_update_failure_keeps_the_old_snapshot() {
    let dir = std::env::temp_dir().join(format!(
        "billow-t25-provider-{}-{}",
        std::process::id(),
        free_port()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("rules.yaml"),
        "payload:\n  - DOMAIN,example.com\n",
    )
    .unwrap();
    let yaml = format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:0\nsecret: {SECRET}\nrule-providers:\n  rp:\n    type: file\n    behavior: classical\n    path: rules.yaml\nproxy-providers:\n  pp:\n    type: file\n    path: proxies.yaml\nrules:\n  - RULE-SET,rp,DIRECT\n  - MATCH,DIRECT\n",
        free_port()
    );
    std::fs::write(
        dir.join("proxies.yaml"),
        "proxies:\n  - {name: pn1, type: socks5, server: 127.0.0.1, port: 1}\n",
    )
    .unwrap();
    std::fs::write(dir.join("config.yaml"), &yaml).unwrap();
    let harness = Harness::start_file(dir.join("config.yaml"));
    let skill = SECRET;

    let before = harness.authed("GET", "/providers/rules", "", skill).json();
    assert_eq!(before["providers"]["rp"]["ruleCount"], 1);
    assert_eq!(before["providers"]["rp"]["vehicleType"], "File");
    assert_eq!(before["providers"]["rp"]["format"], "YamlRule");

    // Break the payload, then update: 503 and the old entries stay.
    std::fs::write(dir.join("rules.yaml"), "payload: [not-a-rule]\n").unwrap();
    let response = harness.authed("PUT", "/providers/rules/rp", "", skill);
    assert_eq!(response.status, 503);
    assert!(!response.json()["message"].as_str().unwrap().is_empty());
    let after = harness.authed("GET", "/providers/rules", "", skill).json();
    assert_eq!(after["providers"]["rp"]["ruleCount"], 1);

    // A missing proxy-provider file is a 503 too; the snapshot stays.
    let before = harness.authed("GET", "/providers/proxies/pp", "", skill).json();
    std::fs::remove_file(dir.join("proxies.yaml")).unwrap();
    let response = harness.authed("PUT", "/providers/proxies/pp", "", skill);
    assert_eq!(response.status, 503);
    let after = harness.authed("GET", "/providers/proxies/pp", "", skill).json();
    assert_eq!(after["proxies"], before["proxies"]);

    // Restoring the file makes the update succeed (204).
    std::fs::write(
        dir.join("proxies.yaml"),
        "proxies:\n  - {name: pn1, type: socks5, server: 127.0.0.1, port: 1}\n",
    )
    .unwrap();
    let response = harness.authed("PUT", "/providers/proxies/pp", "", skill);
    assert_eq!(response.status, 204);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rule_bundle_seeds_missing_and_invalid_caches_without_overriding_valid_files() {
    let home = std::env::temp_dir().join(format!("billow-rule-bundle-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&home).unwrap();
    let bundle = include_bytes!("data/rule-provider-bundle.7z");
    std::fs::write(home.join("bundlemrs.7z"), bundle).unwrap();
    std::fs::write(home.join("keep.txt"), b"keep.invalid\nextra.invalid\n").unwrap();
    std::fs::write(home.join("broken.txt"), b"\xff").unwrap();
    let config = home.join("config.yaml");
    std::fs::write(&config, format!(r#"
mixed-port: 0
external-controller: 127.0.0.1:0
secret: {SECRET}
rule-providers:
  local: {{type: file, path: rules/new.txt, path-in-bundle: nested/seed.txt, behavior: domain, format: text}}
  kept: {{type: file, path: keep.txt, path-in-bundle: nested/seed.txt, behavior: domain, format: text}}
  remote: {{type: http, url: 'http://127.0.0.1:1/rules', path: broken.txt, path-in-bundle: nested/second.txt, behavior: domain, format: text, payload: [fallback.invalid, alternate.invalid]}}
rules: ['RULE-SET,local,REJECT', 'RULE-SET,kept,REJECT', 'RULE-SET,remote,REJECT', 'MATCH,DIRECT']
"#)).unwrap();
    let harness = Harness::start_file(config.clone());
    assert_eq!(std::fs::read(home.join("rules/new.txt")).unwrap(), b"bundle.invalid\n");
    assert_eq!(std::fs::read(home.join("keep.txt")).unwrap(), b"keep.invalid\nextra.invalid\n");
    assert_eq!(std::fs::read(home.join("broken.txt")).unwrap(), b"second.invalid\n");
    let rules = || harness.authed("GET", "/providers/rules", "", SECRET).json();
    assert_eq!(rules()["providers"]["local"]["ruleCount"], 1);
    assert_eq!(rules()["providers"]["kept"]["ruleCount"], 2);
    assert_eq!(harness.authed("PUT", "/providers/rules/remote", "", SECRET).status, 503);
    assert_eq!(rules()["providers"]["remote"]["ruleCount"], 1);
    assert_eq!(std::fs::read(home.join("broken.txt")).unwrap(), b"second.invalid\n");
    drop(harness);

    std::fs::write(home.join("bundlemrs.7z"), &bundle[..32]).unwrap();
    std::fs::remove_file(home.join("broken.txt")).unwrap();
    let harness = Harness::start_file(config);
    let state = harness.authed("GET", "/providers/rules", "", SECRET).json();
    assert_eq!(state["providers"]["remote"]["ruleCount"], 2);
    assert!(!home.join("broken.txt").exists());
    drop(harness);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn unavailable_http_providers_remain_registered_and_can_recover() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let phase = Arc::new(AtomicUsize::new(0));
    let response_phase = phase.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(15);
        while !stopped.load(Ordering::Relaxed) && Instant::now() < deadline {
            let (mut stream, _) = match listener.accept() {
                Ok(connection) => connection,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(error) => panic!("fixture accept: {error}"),
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut request = String::new();
            let mut reader = BufReader::new(&mut stream);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
                request.push_str(&line);
            }
            const NODES: &str = "proxies: [{name: recovered, type: http, server: 127.0.0.1, port: 9}]\n";
            let (status, headers, body) = match response_phase.load(Ordering::Relaxed) {
                0 => ("404 Not Found", "", ""),
                _ if request.starts_with("GET /rules ") => ("200 OK", "", "payload: ['example.test']\n"),
                1 => ("200 OK", "ETag: \"nodes-1\"\r\nSubscription-Userinfo: Upload=2.5; download=3e1; total=1000; expire=1893456000\r\n", NODES),
                2 => {
                    assert!(request.contains("If-None-Match: \"nodes-1\""), "{request}");
                    ("304 Not Modified", "Subscription-Userinfo: upload=5;download=60;total=1000;expire=1893456000\r\n", "")
                }
                3 => ("200 OK", "", NODES),
                4 => ("200 OK", "Subscription-Userinfo: upload=999\r\n", "proxies: ["),
                _ => ("200 OK", "Subscription-Userinfo: upload=999\r\n", NODES),
            };
            write!(
                stream,
                "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ).unwrap();
        }
    });
    let yaml = format!(concat!(
        "mixed-port: {}\n",
        "external-controller: 127.0.0.1:0\nsecret: {}\n",
        "rule-providers:\n  ruleset: {{type: http, behavior: domain, url: 'http://{}/rules'}}\n",
        "proxy-providers:\n  nodeset: {{type: http, url: 'http://{}/proxies', path: nodes.yaml}}\n",
        "proxy-groups:\n  - {{name: Pick, type: select, use: [nodeset]}}\n",
        "rules: ['RULE-SET,ruleset,REJECT', 'MATCH,DIRECT']\n",
    ), free_port(), SECRET, addr, addr);
    let dir = std::env::temp_dir().join(format!("billow-provider-quota-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("config.yaml");
    std::fs::write(&file, &yaml).unwrap();
    let harness = Harness::start_file(file.clone());
    let rules = || harness.authed("GET", "/providers/rules", "", SECRET).json();
    let nodes = || harness.authed("GET", "/providers/proxies/nodeset", "", SECRET).json();
    assert_eq!(rules()["providers"]["ruleset"]["ruleCount"], 0);
    assert_eq!(nodes()["proxies"], serde_json::json!([]));
    assert_eq!(harness.authed("PUT", "/providers/rules/ruleset", "", SECRET).status, 503);
    assert!(nodes().get("subscriptionInfo").is_none());
    phase.store(1, Ordering::Relaxed);
    assert_eq!(harness.authed("PUT", "/providers/rules/ruleset", "", SECRET).status, 204);
    assert_eq!(harness.authed("PUT", "/providers/proxies/nodeset", "", SECRET).status, 204);
    assert_eq!(rules()["providers"]["ruleset"]["ruleCount"], 1);
    assert_eq!(nodes()["proxies"][0]["name"], "recovered");
    assert_eq!(nodes()["subscriptionInfo"], serde_json::json!({
        "Upload": 2, "Download": 30, "Total": 1000, "Expire": 1893456000_u64,
    }));
    phase.store(2, Ordering::Relaxed);
    let refresh = || harness.authed("PUT", "/providers/proxies/nodeset", "", SECRET).status;
    assert_eq!(refresh(), 204);
    let updated = nodes()["subscriptionInfo"].clone();
    assert_eq!(updated["Upload"], 5);
    assert_eq!(updated["Download"], 60);

    phase.store(3, Ordering::Relaxed);
    assert_eq!(refresh(), 204);
    assert_eq!(nodes()["subscriptionInfo"], updated);
    phase.store(4, Ordering::Relaxed);
    assert_eq!(refresh(), 503);
    assert_eq!(nodes()["subscriptionInfo"], updated);
    assert_eq!(nodes()["proxies"][0]["name"], "recovered");

    // A rejected candidate must preserve both the live quota and the quota
    // restored alongside the cached provider after an offline restart.
    phase.store(5, Ordering::Relaxed);
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let new_port = occupied.local_addr().unwrap().port();
    let old_port = harness.kernel.listen_addr().port();
    let candidate = yaml.replacen(&format!("mixed-port: {old_port}"), &format!("mixed-port: {new_port}"), 1);
    assert_eq!(put_reload_resources(&harness, &candidate).status, 400);
    assert_eq!(nodes()["subscriptionInfo"], updated);
    stop.store(true, Ordering::Relaxed);
    server.join().unwrap();
    drop(harness);
    drop(occupied);

    let offline = Harness::start_file(file.clone());
    let restored = offline.authed("GET", "/providers/proxies/nodeset", "", SECRET).json();
    assert_eq!(restored["proxies"][0]["name"], "recovered");
    assert_eq!(restored["subscriptionInfo"], updated);
    drop(offline);
    // A different account with the same explicit cache path gets no old quota.
    let other = yaml.replace("/proxies'", "/other-account'");
    std::fs::write(&file, other).unwrap();
    let isolated = Harness::start_file(file);
    let provider = isolated.authed("GET", "/providers/proxies/nodeset", "", SECRET).json();
    assert!(provider.get("subscriptionInfo").is_none());
    drop(isolated);
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn connections_identify_an_external_macos_application() {
    let yaml = format!("mixed-port: {}\nexternal-controller: 127.0.0.1:0\nsecret: {SECRET}\nfind-process-mode: always\nrules: ['MATCH,DIRECT']\n", free_port());
    let harness = Harness::start(&yaml);
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut curl = std::process::Command::new("/usr/bin/curl")
        .args(["--silent", "--max-time", "8", "--noproxy", "", "--proxytunnel", "--proxy"])
        .arg(format!("http://{}", harness.kernel.listen_addr()))
        .arg(format!("http://{}/", target.local_addr().unwrap()))
        .spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(6);
    let found = loop {
        let current = harness.authed("GET", "/connections", "", SECRET).json();
        if current["connections"].as_array().is_some_and(|rows| rows.iter().any(|row| {
            row["metadata"]["process"] == "curl" && row["metadata"]["processPath"] == "/usr/bin/curl"
        })) { break true; }
        if Instant::now() >= deadline || curl.try_wait().unwrap().is_some() { break false; }
        std::thread::sleep(Duration::from_millis(25));
    };
    let _ = curl.kill();
    let _ = curl.wait();
    assert!(found, "the controller did not identify the external curl process");
}

#[test]
fn connections_are_listed_with_metadata_and_can_be_closed() {
    let image = std::env::current_exe().unwrap();
    let image_name = image.file_name().unwrap().to_str().unwrap();
    let rules = if cfg!(any(windows, target_os = "macos", target_os = "linux")) {
        format!("    - PROCESS-NAME,{image_name},DIRECT\n    - MATCH,REJECT\n")
    } else {
        "    - MATCH,DIRECT\n".into()
    };
    let harness = Harness::start(&format!(
        r#"mixed-port: {}
external-controller: 127.0.0.1:0
secret: {SECRET}
find-process-mode: strict
proxies:
  - {{name: mark, type: rematch, target-rematch-name: tracked, target-sub-rule: first, routing-mark: -1}}
  - {{name: next, type: rematch, target-sub-rule: final}}
proxy-groups:
  - {{name: mark-group, type: select, proxies: [mark]}}
sub-rules:
  first:
    - REMATCH-NAME,Tracked/tracked,next
    - MATCH,REJECT
  final:
{rules}rules: ['MATCH,mark-group']
"#,
        free_port()
    ));
    let skill = SECRET;
    // A target that holds the tunnel open.
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_addr = target.local_addr().unwrap();
    let held = std::thread::spawn(move || {
        let Ok((mut stream, _)) = target.accept() else {
            return;
        };
        let mut buffer = [0u8; 1024];
        let _ = stream.read(&mut buffer);
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        std::thread::sleep(Duration::from_secs(3));
    });

    let mut client = TcpStream::connect(harness.kernel.listen_addr()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    client
        .write_all(
            format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n").as_bytes(),
        )
        .unwrap();
    let mut head = [0u8; 128];
    let read = client.read(&mut head).unwrap();
    assert!(String::from_utf8_lossy(&head[..read]).starts_with("HTTP/1.1 200"));
    client
        .write_all(b"GET /held HTTP/1.1\r\nHost: held\r\n\r\n")
        .unwrap();
    let mut reply = [0u8; b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".len()];
    client.read_exact(&mut reply).unwrap();

    // Wait until the tracker is registered (the reply is written before the
    // relay loop registers it).
    let mut connections = harness.authed("GET", "/connections", "", skill).json();
    let deadline = Instant::now() + Duration::from_secs(2);
    while connections["connections"].is_null() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
        connections = harness.authed("GET", "/connections", "", skill).json();
    }
    let row = &connections["connections"][0];
    let summary = harness.authed("GET", "/connections?summary=true", "", skill).json();
    assert_eq!(summary["connectionCount"], connections["connections"].as_array().unwrap().len());
    assert_eq!(summary["uploadTotal"], connections["uploadTotal"]);
    assert_eq!(summary["downloadTotal"], connections["downloadTotal"]);
    assert!(summary.get("connections").is_none());
    assert!(summary.get("smartEvents").is_none());
    let bearer = format!("Bearer {skill}");
    let (stream, head) = open_stream(harness.addr, "/traffic?summary=true", &[("Authorization", &bearer)]);
    assert_eq!(head.status, 200);
    let mut body = std::io::Cursor::new(head.body.as_bytes()).chain(stream);
    let sample: serde_json::Value = serde_json::from_str(&read_frame(&mut body)).unwrap();
    assert_eq!(sample["connectionCount"], summary["connectionCount"]);
    assert_eq!(sample["upTotal"], summary["uploadTotal"]);
    assert_eq!(sample["downTotal"], summary["downloadTotal"]);
    let traffic = harness.authed("GET", "/connections?traffic=true", "", skill).json();
    assert_eq!(traffic, serde_json::json!({
        "uploadTotal": connections["uploadTotal"],
        "downloadTotal": connections["downloadTotal"],
        "connections": [{
            "id": row["id"],
            "chains": row["chains"],
            "upload": row["upload"],
            "download": row["download"],
        }],
    }));
    let chain_query = "/connections?traffic=true&byChain=true";
    let independent_query = "/connections?traffic=true&byChain=true&independent=true";
    let chain_traffic = harness.authed("GET", chain_query, "", skill).json();
    let conditional_chain_traffic = |query, totals: &str| {
        let auth = format!("Bearer {skill}");
        request(harness.addr, "GET", query, &[("Authorization", &auth), ("X-Billow-Traffic-After", totals)], "")
    };
    let settled_totals = format!("{},{}", traffic["uploadTotal"], traffic["downloadTotal"]);
    let unchanged = conditional_chain_traffic(chain_query, &settled_totals);
    assert_eq!(unchanged.status, 204);
    assert!(unchanged.body.is_empty());
    let names = row["chains"].as_array().unwrap();
    let mut chain_row = serde_json::json!({
        "id": "chain-0",
        "chains": [names.first().unwrap(), names.last().unwrap()],
        "upload": row["upload"],
        "download": row["download"],
    });
    // Route rows carry the flow's host and process for traffic insights.
    let chain_meta = serde_json::json!({
        "host": row["metadata"]["host"],
        "sniffHost": row["metadata"]["sniffHost"],
        "process": row["metadata"]["process"],
        "processPath": row["metadata"]["processPath"],
    });
    if chain_meta.as_object().unwrap().values().any(|value| value != "") {
        chain_row["metadata"] = chain_meta;
    }
    assert_eq!(chain_traffic, serde_json::json!({
        "uploadTotal": traffic["uploadTotal"],
        "downloadTotal": traffic["downloadTotal"],
        "byChain": true,
        "connections": [chain_row],
    }));
    if cfg!(any(windows, target_os = "macos", target_os = "linux")) {
        assert_eq!(chain_traffic["connections"][0]["metadata"]["process"], image_name);
    }
    assert_eq!(row["metadata"]["network"], "tcp");
    assert_eq!(row["metadata"]["type"], "HTTPS");
    assert_eq!(row["metadata"]["destinationIP"], "127.0.0.1");
    assert_eq!(
        row["metadata"]["destinationPort"],
        target_addr.port().to_string()
    );
    assert_eq!(row["metadata"]["inboundName"], "DEFAULT-MIXED");
    assert_eq!(row["metadata"]["rematchName"], "tracked");
    assert_eq!(row["metadata"]["specialRules"], "final");
    assert_eq!(row["chains"][0], "DIRECT");
    if cfg!(any(windows, target_os = "macos", target_os = "linux")) {
        assert_eq!(row["rule"], "ProcessName");
        assert_eq!(row["rulePayload"], image_name);
        assert_eq!(row["metadata"]["process"], image_name);
        assert_eq!(row["metadata"]["processPath"], image.to_str().unwrap());
    } else {
        assert_eq!(row["rule"], "Match");
        assert_eq!(row["rulePayload"], "");
    }
    assert!(row["id"].as_str().unwrap().len() >= 32);
    let id = row["id"].as_str().unwrap().to_string();

    let response = harness.authed("DELETE", &format!("/connections/{id}"), "", skill);
    assert_eq!(response.status, 204);
    // The client sees the tunnel close.
    let mut buffer = [0u8; 64];
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let closed = loop {
        match client.read(&mut buffer) {
            Ok(0) | Err(_) => break true,
            Ok(_) => continue,
        }
    };
    assert!(closed);
    std::thread::sleep(Duration::from_millis(100));
    let after = harness.authed("GET", "/connections", "", skill).json();
    assert!(after["connections"].is_null());
    assert_eq!(harness.authed("GET", "/connections?summary=true", "", skill).json()["connectionCount"], 0);
    let traffic_after = harness.authed("GET", "/connections?traffic=true", "", skill).json();
    assert_eq!(traffic_after["connections"], serde_json::json!([]));
    assert_eq!(traffic_after["uploadTotal"], traffic["uploadTotal"]);
    assert_eq!(traffic_after["downloadTotal"], traffic["downloadTotal"]);
    assert_eq!(harness.authed("GET", chain_query, "", skill).json(), chain_traffic);
    let unchanged = conditional_chain_traffic(independent_query, &settled_totals);
    assert_eq!(unchanged.status, 204);
    assert!(unchanged.body.is_empty());
    let mut independent_traffic = chain_traffic.clone();
    independent_traffic["unattributed"] = serde_json::json!({"upload": 0, "download": 0});
    assert_eq!(conditional_chain_traffic(independent_query, "0,0").json(), independent_traffic);
    assert_eq!(conditional_chain_traffic(chain_query, "bad").json(), chain_traffic);

    // DELETE of an unknown id is still 204 (pinned ignores it).
    let response = harness.authed("DELETE", "/connections/not-a-real-id", "", skill);
    assert_eq!(response.status, 204);
    let _ = held.join();
}

#[test]
fn log_level_patch_is_per_kernel_and_only_committed_with_a_valid_patch() {
    let yaml = sample_yaml(free_port(), 0);
    let first = Harness::start(&yaml.replace("log-level: info", "log-level: WARN"));
    let second = Harness::start(&sample_yaml(free_port(), 0));
    let level = |h: &Harness| h.authed("GET", "/configs", "", SECRET).json()["log-level"].clone();
    let patch = |body: &str| first.authed("PATCH", "/configs", body, SECRET).status;
    assert_eq!(level(&first), "warning");
    assert_eq!(patch(r#"{"log-level":"DEBUG"}"#), 204);
    assert_eq!(level(&first), "debug");
    assert_eq!(level(&second), "info");
    // Upstream uses the full profile's debug flag when constructing routes.
    // Raising verbosity at runtime must not also enable diagnostic endpoints.
    assert_eq!(first.authed("PUT", "/debug/gc", "", SECRET).status, 404);
    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = busy.local_addr().unwrap().port();
    assert_eq!(patch(&format!(r#"{{"port":{port},"log-level":"silent"}}"#)), 400);
    assert_eq!(patch(r#"{"log-level":"warn"}"#), 400);
    assert_eq!(patch(r#"{"log-level":3}"#), 400);
    assert_eq!(patch(r#"{"log-level":null}"#), 204);
    assert_eq!(level(&first), "debug");
    assert_eq!(put_reload_resources(&first, "log-level: bogus").status, 400);
    assert_eq!(level(&first), "debug");
    assert_eq!(put_reload_resources(&first, &yaml).status, 204);
    assert_eq!(level(&first), "info");

    let debug = yaml.replace("log-level: info", "log-level: debug");
    assert_eq!(put_reload_resources(&first, &debug).status, 204);
    assert_eq!(first.authed("PUT", "/debug/gc", "", "wrong").status, 401);
    assert_eq!(first.authed("PUT", "/debug/gc", "", SECRET).status, 204);
    assert_eq!(level(&first), "debug");
}

#[test]
fn ipv6_patch_applies_only_to_its_kernel_after_the_entire_request_succeeds() {
    let yaml = sample_yaml(free_port(), 0);
    let first = Harness::start(&yaml);
    let second = Harness::start(&sample_yaml(free_port(), 0));
    let ipv6 = |h: &Harness| h.authed("GET", "/configs", "", SECRET).json()["ipv6"].as_bool().unwrap();
    let patch = |body: &str| first.authed("PATCH", "/configs", body, SECRET).status;

    assert_eq!(patch(r#"{"ipv6":false}"#), 204);
    assert!(!ipv6(&first));
    assert!(ipv6(&second));
    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = busy.local_addr().unwrap().port();
    assert_eq!(patch(&format!(r#"{{"port":{port},"ipv6":true}}"#)), 400);
    assert_eq!(patch(r#"{"ipv6":"false"}"#), 400);
    assert_eq!(patch(r#"{"ipv6":null}"#), 204);
    assert!(!ipv6(&first));
    assert_eq!(put_reload_resources(&first, &yaml).status, 204);
    assert!(ipv6(&first));
}

#[test]
fn quiet_websocket_logs_reply_to_ping_and_close_between_log_records() {
    let harness = Harness::start(&sample_yaml(free_port(), 0));
    let auth = format!("Bearer {SECRET}");
    let (mut stream, response) = open_stream(harness.addr, "/logs?level=error", &[
        ("Authorization", &auth), ("Upgrade", "websocket"), ("Connection", "Upgrade"),
        ("Sec-WebSocket-Version", "13"), ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
    ]);
    assert_eq!(response.status, 101);
    // Split a masked ping around a log record. Reading that record must not
    // cancel and restart the half-consumed control frame.
    stream.write_all(&[0x89, 0x81, 1, 2]).unwrap();
    harness.kernel.log_bus().publish("error", "between");
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).unwrap();
    assert_eq!(header[0], 0x81);
    let mut data = vec![0; usize::from(header[1])];
    stream.read_exact(&mut data).unwrap();
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&data).unwrap()["payload"], "between");
    stream.write_all(&[3, 4, b'x' ^ 1]).unwrap();
    let mut pong = [0; 3];
    stream.read_exact(&mut pong).unwrap();
    assert_eq!(pong, [0x8a, 1, b'x']);
    stream.write_all(&[0x88, 0x80, 1, 2, 3, 4]).unwrap();
    stream.read_exact(&mut header).unwrap();
    assert_eq!(header, [0x88, 0]);
    assert_eq!(stream.read(&mut header).unwrap(), 0);
}

#[test]
fn log_reader_can_half_close_its_request_and_still_receive_later_events() {
    let yaml = sample_yaml(free_port(), 0);
    let harness = Harness::start(&yaml);
    let auth = format!("Bearer {SECRET}");
    let (mut stream, response) = open_stream(harness.addr, "/logs?level=warning", &[("Authorization", &auth)]);
    assert_eq!(response.status, 200);
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let next = yaml.replacen(
        "proxies:\n",
        "proxies:\n  - {name: edge, type: trojan, server: 127.0.0.1, port: 443, password: fixture, network: ws, reality-opts: {public-key: BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc}}\n",
        1,
    );
    assert_eq!(put_reload_resources(&harness, &next).status, 204);
    loop {
        let frame = read_frame(&mut stream);
        if frame.trim().is_empty() { continue }
        let entry: serde_json::Value = serde_json::from_str(&frame).unwrap();
        assert_eq!(entry["type"], "warning");
        assert!(entry["payload"].as_str().unwrap().contains(
            "(name=edge, type=trojan): WebSocket uses configured TLS and leaves reality-opts inactive"
        ));
        break;
    }
}

#[test]
fn traffic_and_logs_stream_frames() {
    let harness = Harness::start(&sample_yaml(free_port(), 0));
    let bearer = format!("Bearer {SECRET}");
    let (mut stream, head) = open_stream(harness.addr, "/traffic", &[("Authorization", &bearer)]);
    assert_eq!(head.status, 200);
    assert_eq!(head.header("content-type"), Some("application/json"));
    // The first chunk may already share the head read; otherwise read it.
    let first = if head.body.is_empty() {
        read_frame(&mut stream)
    } else {
        decode_chunked(head.body.as_bytes())
            .split(|byte| *byte == b'\n')
            .next()
            .map(|line| String::from_utf8_lossy(line).to_string())
            .unwrap_or_default()
    };
    let frame: serde_json::Value = serde_json::from_str(first.trim()).expect("traffic frame JSON");
    assert!(frame.get("up").unwrap().is_u64());
    assert!(frame.get("down").unwrap().is_u64());
    assert!(frame.get("upTotal").unwrap().is_u64());
    assert!(frame.get("downTotal").unwrap().is_u64());
    assert!(frame.get("connectionCount").is_none());
    assert!(frame.get("elapsedMicros").is_none());
    assert!(frame.get("sampledMicros").is_none());
    drop(stream);

    let (stream, head) = open_stream(harness.addr, "/traffic?summary=true&interval=2000", &[("Authorization", &bearer)]);
    assert_eq!(head.status, 200);
    let mut body = std::io::Cursor::new(head.body.as_bytes()).chain(stream);
    let first: serde_json::Value = serde_json::from_str(&read_frame(&mut body)).unwrap();
    assert_eq!(first["connectionCount"], 0);
    assert_eq!(first["elapsedMicros"], 0);
    let first_sample = first["sampledMicros"].as_u64().expect("controller clock");
    drop(body);

    let (stream, head) = open_stream(harness.addr, "/traffic?summary=true", &[("Authorization", &bearer)]);
    assert_eq!(head.status, 200);
    let mut body = std::io::Cursor::new(head.body.as_bytes()).chain(stream);
    let next: serde_json::Value = serde_json::from_str(&read_frame(&mut body)).unwrap();
    assert_eq!(next["elapsedMicros"], 0);
    assert!(next["sampledMicros"].as_u64().unwrap() >= first_sample);
    drop(body);

    // A log frame arrives after a kernel event. The invalid reload publishes
    // a warning through the same bus.
    let (mut logs, head) = open_stream(harness.addr, "/logs?level=info", &[("Authorization", &bearer)]);
    assert_eq!(head.status, 200);
    let response = harness.authed(
        "PUT",
        "/configs?force=true",
        r#"{"path":"","payload":"mode: nope\n"}"#,
        SECRET,
    );
    assert_eq!(response.status, 400);
    let line = if head.body.is_empty() {
        read_frame(&mut logs)
    } else {
        String::from_utf8_lossy(&decode_chunked(head.body.as_bytes()))
            .lines()
            .next()
            .unwrap_or_default()
            .to_string()
    };
    let frame: serde_json::Value = serde_json::from_str(line.trim()).expect("log frame JSON");
    assert!(frame.get("type").unwrap().is_string());
    assert!(frame.get("payload").unwrap().is_string());
    drop(logs);

    let read_websocket = |reader: &mut BufReader<TcpStream>| {
        let mut header = [0; 2];
        reader.read_exact(&mut header).expect("WebSocket server frame");
        assert_eq!(header[1] & 0x80, 0);
        let size = match header[1] {
            126 => {
                let mut length = [0; 2];
                reader.read_exact(&mut length).unwrap();
                usize::from(u16::from_be_bytes(length))
            }
            short @ 0..=125 => usize::from(short),
            _ => panic!("unexpected large frame from the idle dashboard"),
        };
        let mut payload = vec![0; size];
        reader.read_exact(&mut payload).unwrap();
        (header[0], payload)
    };
    for (path, field) in [
        ("/traffic", "upTotal"),
        ("/memory", "inuse"),
        ("/connections?interval=20", "connections"),
    ] {
        let socket = TcpStream::connect(harness.addr).unwrap();
        socket.set_read_timeout(Some(Duration::from_millis(750))).unwrap();
        let mut stream = BufReader::new(socket);
        write!(
            stream.get_mut(),
            "GET {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: {bearer}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            harness.addr,
        ).unwrap();
        let mut line = String::new();
        stream.read_line(&mut line).unwrap();
        assert!(line.starts_with("HTTP/1.1 101 "), "{path}: {line}");
        loop {
            line.clear();
            assert_ne!(stream.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" { break }
        }
        let (opcode, payload) = read_websocket(&mut stream);
        assert_eq!(opcode, 0x81, "{path}");
        let snapshot: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert!(snapshot.get(field).is_some(), "{path}: {snapshot}");

        stream.get_mut().write_all(&[0x89, 0x81, 1, 2]).unwrap();
        if path.starts_with("/connections") {
            // A snapshot may be sent while the client control frame is incomplete.
            assert_eq!(read_websocket(&mut stream).0, 0x81);
        }
        stream.get_mut().write_all(&[3, 4, b'x' ^ 1]).unwrap();
        let pong = (0..20).map(|_| read_websocket(&mut stream)).find(|frame| frame.0 != 0x81);
        assert_eq!(pong, Some((0x8a, vec![b'x'])), "{path}");

        // Echo the client's normal-close code and release the stream.
        stream.get_mut().write_all(&[0x88, 0x82, 1, 2, 3, 4, 0x03 ^ 1, 0xe8 ^ 2]).unwrap();
        let close = (0..20).map(|_| read_websocket(&mut stream)).find(|frame| frame.0 != 0x81);
        assert_eq!(close, Some((0x88, vec![0x03, 0xe8])), "{path}");
        assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0, "{path}");
    }
}

#[test]
fn kernel_failure_diagnostics_reach_the_controller_and_allow_later_traffic() {
    let dns = UdpSocket::bind("127.0.0.1:0").unwrap();
    dns.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let dns_port = dns.local_addr().unwrap().port();
    let mixed = free_port();
    let config = format!(
        "mixed-port: {mixed}
external-controller: 127.0.0.1:0
secret: {SECRET}
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.19.0.1/16
  nameserver: ['udp://127.0.0.1:{dns_port}']
proxies:
  - {{name: named-direct, type: direct}}
  - {{name: named-direct-tfo, type: direct, tfo: true}}
rules:
  - DOMAIN,builtin-direct-timeout.test,DIRECT
  - DOMAIN,resolved-builtin.test,DIRECT
  - IP-CIDR,127.0.0.1/32,named-direct-tfo,no-resolve
  - MATCH,named-direct
"
    );
    let loaded = billow_kernel::load_config(&config, "diagnostics").unwrap();
    let bus = billow_kernel::LogBus::new();
    billow_kernel::install_line_logger(tracing::Level::DEBUG, bus.clone(), false);
    struct UnobservedField;
    impl std::fmt::Debug for UnobservedField {
        fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            panic!("formatted a log field with no active log consumer");
        }
    }
    tracing::debug!(probe = ?UnobservedField);
    let (kernel, _) = Kernel::start_with_options(
        &loaded,
        None,
        PathBuf::from("."),
        Limits { dial_timeout: Duration::from_millis(400), ..Limits::default() },
        &billow_kernel::KernelOptions { log_bus: Some(bus.clone()), ..Default::default() },
    ).unwrap();
    let harness = Harness {
        addr: kernel.controller_addrs().0.unwrap(),
        kernel,
        _dir: None,
    };
    let mixed = harness.kernel.listen_addr();
    let bearer = format!("Bearer {SECRET}");
    let (mut logs, head) = open_stream(harness.addr, "/logs?level=debug", &[("Authorization", &bearer)]);
    assert_eq!(head.status, 200);
    let mut logs = head.body.as_bytes().chain(&mut logs);
    let mut expect_log = |level: &str, needles: &[&str]| {
        for _ in 0..512 {
            let line = read_frame(&mut logs);
            let frame: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
            let payload = frame["payload"].as_str().unwrap();
            if needles.iter().all(|needle| payload.contains(needle)) {
                assert_eq!(frame["type"], level);
                return;
            }
        }
        panic!("diagnostic missing from /logs: {needles:?}");
    };

    // The stream head is written before the bus subscription. Wait for a
    // marker before causing any of the engine events under test.
    std::thread::scope(|scope| {
        let (ready, stop) = std::sync::mpsc::channel();
        scope.spawn(move || {
            while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
                stop.recv_timeout(Duration::from_millis(10))
            {
                bus.publish("warning", "diagnostics stream subscribed");
            }
        });
        expect_log("warning", &["diagnostics stream subscribed"]);
        ready.send(()).unwrap();
    });

    assert_eq!(request(mixed, "CONNECT", "198.19.0.16:443", &[], "").status, 502);
    expect_log("warning", &["destination mapping failed", "fake DNS record 198.19.0.16 missing"]);

    for host in ["builtin-direct-timeout.test", "named-direct-timeout.test"] {
        let target = format!("{host}:443");
        assert_eq!(request(mixed, "CONNECT", &target, &[], "").status, 502);
        receive_direct_dns_query(&dns, host, &mut [0; 512]);
        expect_log("warning", &[host, "DIRECT DNS resolution timed out"]);
    }

    #[cfg(windows)]
    direct_connect_timeout_after_dns_answer(mixed, &dns, &mut |needles| expect_log("warning", needles));

    #[cfg(feature = "device-vpn")]
    tunnel_mapping_and_sniff_diagnostics(&mut |needles| expect_log("warning", needles));

    let socks_handshake = || {
        let mut client = TcpStream::connect(mixed).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        client.write_all(&[5, 1, 0]).unwrap();
        let mut method = [0; 2];
        client.read_exact(&mut method).unwrap();
        assert_eq!(method, [5, 0]);
        client
    };
    let client = socks_handshake();
    let peer = client.local_addr().unwrap().to_string();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    drop(client);
    expect_log("debug", &["local client closed before the proxy handshake", &peer]);

    let client = socks_handshake();
    let peer = client.local_addr().unwrap().to_string();
    socket2::SockRef::from(&client).set_linger(Some(Duration::ZERO)).unwrap();
    drop(client);
    expect_log("warning", &["handshake failed", &peer, "code=\"io\""]);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    std::thread::scope(|scope| {
        let mut client = socks_handshake();
        let [port_hi, port_lo] = target.port().to_be_bytes();
        client.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, port_hi, port_lo]).unwrap();
        let mut reply = [0; 10];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply[..4], &[5, 0, 0, 1]);

        scope.spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut ping = [0; 4];
            peer.read_exact(&mut ping).unwrap();
            assert_eq!(&ping, b"ping");
            peer.write_all(b"pong").unwrap();
        });
        client.write_all(b"ping").unwrap();
        let mut pong = [0; 4];
        client.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"pong");
    });
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    expect_log("warning", &["TCP Fast Open", "regular TCP connection"]);
}

fn receive_direct_dns_query(dns: &UdpSocket, host: &str, query: &mut [u8]) -> (usize, SocketAddr) {
    let label = host.split('.').next().unwrap().as_bytes();
    loop {
        let (size, peer) = dns.recv_from(query).expect("actual DIRECT DNS query");
        if query[..size].windows(label.len()).any(|part| part.eq_ignore_ascii_case(label)) {
            return (size, peer);
        }
    }
}

#[cfg(windows)]
fn direct_connect_timeout_after_dns_answer(
    mixed: SocketAddr,
    dns: &UdpSocket,
    expect_warning: &mut impl FnMut(&[&str]),
) {
    let (listener, _queued) = saturated_loopback_listener();
    let address = listener.local_addr().unwrap().as_socket().unwrap();
    for host in ["resolved-builtin.test", "resolved-named.test"] {
        let target = format!("{host}:{}", address.port());
        std::thread::scope(|scope| {
            scope.spawn(move || answer_direct_a_query(dns, host));
            assert_eq!(request(mixed, "CONNECT", &target, &[], "").status, 502);
        });
        expect_warning(&[host, "DIRECT TCP connect timed out"]);
    }

    #[cfg(feature = "device-vpn")]
    tunnel_direct_timeout_diagnostics(dns, address.port(), expect_warning);
}

#[cfg(windows)]
fn saturated_loopback_listener() -> (socket2::Socket, Vec<TcpStream>) {
    let listener = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    ).unwrap();
    listener.bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into()).unwrap();
    listener.listen(1).unwrap();
    let address = listener.local_addr().unwrap().as_socket().unwrap();
    // Keep the accept queue full, then confirm subsequent loopback SYNs
    // get no response from this listener before using it as a dial target.
    let probe_timeout = Duration::from_millis(100);
    let mut queued = vec![TcpStream::connect_timeout(&address, probe_timeout).unwrap()];
    for _ in 0..8 {
        match TcpStream::connect_timeout(&address, probe_timeout) {
            Ok(stream) => queued.push(stream),
            Err(error) => {
                assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
                return (listener, queued);
            }
        }
    }
    panic!("loopback listener never stopped accepting SYNs");
}

#[cfg(windows)]
fn answer_direct_a_query(dns: &UdpSocket, host: &str) {
    let mut query = [0u8; 512];
    let (size, peer) = receive_direct_dns_query(dns, host, &mut query);
    let question_end = 12 + query[12..size].iter().position(|&byte| byte == 0).unwrap() + 5;
    assert_eq!(&query[question_end - 4..question_end], &[0, 1, 0, 1]);
    let mut reply = query[..2].to_vec();
    reply.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    reply.extend_from_slice(&query[12..question_end]);
    reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
    dns.send_to(&reply, peer).unwrap();
}

#[cfg(feature = "device-vpn")]
fn tunnel_mapping_and_sniff_diagnostics(expect_warning: &mut impl FnMut(&[&str])) {
    use billow_kernel::outbound::ipstack;
    use billow_kernel::tunnel::Ingest;

    let config = format!(
        "mixed-port: {}
ipv6: true
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.19.0.1/16
  fake-ip-range6: 'fd00:beef::1/96'
  nameserver: ['rcode://name_error']
sniffer:
  enable: true
  parse-pure-ip: true
  sniff: {{HTTP: {{ports: [443]}}}}
rules: ['MATCH,DIRECT']
",
        free_port(),
    );
    let (tunnel, replies) = start_diagnostics_tunnel(&config, Limits::default());

    for (src, dst) in [("198.18.0.2", "198.19.0.17"), ("fd00:beef::2", "fd00:beef::17")] {
        let (src, dst): (IpAddr, IpAddr) = (src.parse().unwrap(), dst.parse().unwrap());
        let source_port = 50_000u16;
        let source = SocketAddr::new(src, source_port);
        let destination = SocketAddr::new(dst, 443);
        assert_tunnel_tcp_reset(&tunnel, &replies, source, destination, b"not an HTTP request");
        let destination = destination.to_string();
        let missing = format!("fake DNS record {dst} missing");
        expect_warning(&["tunnel destination mapping failed", &destination, &missing, "no usable sniffed hostname"]);

        let udp = ipstack::build_udp_packet(src, dst, source_port, 443, b"UDP payload", 64).unwrap();
        assert_eq!(tunnel.ingest(&udp), Ingest::Accepted);
        expect_warning(&["tunnel UDP destination mapping failed", &destination, &missing]);
    }
    assert!(matches!(
        replies.recv_timeout(Duration::from_millis(100)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ));
    assert_eq!(tunnel.stats().dropped_inbound, 2);
    assert_eq!(tunnel.stats().tcp_rejected, 2);
    tunnel.stop();
}

#[cfg(all(windows, feature = "device-vpn"))]
fn tunnel_direct_timeout_diagnostics(
    dns: &UdpSocket,
    port: u16,
    expect_warning: &mut impl FnMut(&[&str]),
) {
    let mixed = free_port();
    let dns_port = dns.local_addr().unwrap().port();
    let config = format!(
        "mixed-port: {mixed}
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.19.0.1/16
  nameserver: ['udp://127.0.0.1:{dns_port}']
sniffer:
  enable: true
  parse-pure-ip: true
  sniff: {{HTTP: {{ports: [{port}]}}}}
rules: ['MATCH,DIRECT']
"
    );
    let limits = Limits { dial_timeout: Duration::from_secs(1), ..Limits::default() };
    let (tunnel, replies) = start_diagnostics_tunnel(&config, limits);
    let destination = SocketAddr::new("198.19.0.18".parse().unwrap(), port);
    let authority = destination.to_string();
    let run_flow = |host, source_port| {
        let source = SocketAddr::new("198.18.0.2".parse().unwrap(), source_port);
        let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
        assert_tunnel_tcp_reset(&tunnel, &replies, source, destination, request.as_bytes());
    };

    let unresolved = "tunnel-dns-timeout.test";
    run_flow(unresolved, 50_000);
    receive_direct_dns_query(dns, unresolved, &mut [0; 512]);
    expect_warning(&[
        "tunnel TCP dial failed", &authority, unresolved, "DIRECT DNS resolution timed out",
    ]);

    let resolved = "tunnel-connect-timeout.test";
    std::thread::scope(|scope| {
        scope.spawn(move || answer_direct_a_query(dns, resolved));
        run_flow(resolved, 50_001);
    });
    expect_warning(&[
        "tunnel TCP dial failed", &authority, resolved, "DIRECT TCP connect timed out",
    ]);
    tunnel.stop();
}

#[cfg(feature = "device-vpn")]
fn start_diagnostics_tunnel(
    config: &str,
    limits: Limits,
) -> (billow_kernel::tunnel::Tunnel, std::sync::mpsc::Receiver<Vec<u8>>) {
    use billow_kernel::tunnel::{PacketSink, Tunnel, TunnelOptions};
    use std::sync::mpsc;

    struct PacketCapture(mpsc::Sender<Vec<u8>>);
    impl PacketSink for PacketCapture {
        fn emit(&self, packet: &[u8]) -> bool {
            self.0.send(packet.to_vec()).is_ok()
        }
    }
    let (sink, replies) = mpsc::channel();
    let tunnel = Tunnel::start(
        config,
        PathBuf::from("."),
        TunnelOptions { limits, ..TunnelOptions::default() },
        Some(Arc::new(PacketCapture(sink))),
    ).unwrap();
    (tunnel, replies)
}

#[cfg(feature = "device-vpn")]
fn assert_tunnel_tcp_reset(
    tunnel: &billow_kernel::tunnel::Tunnel,
    replies: &std::sync::mpsc::Receiver<Vec<u8>>,
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
) {
    use billow_kernel::outbound::ipstack;
    use billow_kernel::outbound::tcp::{parse_segment, FLAG_ACK, FLAG_PSH, FLAG_RST, FLAG_SYN};
    use billow_kernel::tunnel::Ingest;

    let send_tcp = |seq: u32, ack: u32, flags, payload: &[u8]| {
        let mut segment = [0u8; 20].to_vec();
        segment[0..2].copy_from_slice(&source.port().to_be_bytes());
        segment[2..4].copy_from_slice(&destination.port().to_be_bytes());
        segment[4..8].copy_from_slice(&seq.to_be_bytes());
        segment[8..12].copy_from_slice(&ack.to_be_bytes());
        segment[12] = 5 << 4;
        segment[13] = flags;
        segment[14..16].copy_from_slice(&u16::MAX.to_be_bytes());
        segment.extend_from_slice(payload);
        let src = source.ip();
        let dst = destination.ip();
        let checksum = ipstack::transport_checksum(src, dst, ipstack::IPPROTO_TCP, &segment);
        segment[16..18].copy_from_slice(&checksum.to_be_bytes());
        let packet = ipstack::build_packet(src, dst, ipstack::IPPROTO_TCP, &segment, 64).unwrap();
        assert_eq!(tunnel.ingest(&packet), Ingest::Accepted);
    };
    let wait_tcp = |flags| {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let reply = replies.recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|error| panic!("TCP flags {flags:#x} for {destination}: {error}"));
            let segment = parse_segment(&reply).unwrap();
            if segment.src == destination.ip()
                && segment.src_port == destination.port()
                && segment.dst == source.ip()
                && segment.dst_port == source.port()
                && segment.flags & flags == flags
            {
                return segment.seq;
            }
        }
    };
    send_tcp(100, 0, FLAG_SYN, &[]);
    let seq = wait_tcp(FLAG_SYN | FLAG_ACK);
    send_tcp(101, seq.wrapping_add(1), FLAG_ACK | FLAG_PSH, payload);
    wait_tcp(FLAG_RST);
}

#[cfg(windows)]
#[test]
fn windows_memory_stream_reports_the_kernel_working_set() {
    let harness = Harness::start(&sample_yaml(free_port(), 0));
    let bearer = format!("Bearer {SECRET}");
    let (mut stream, head) = open_stream(harness.addr, "/memory", &[("Authorization", &bearer)]);
    assert_eq!(head.status, 200);
    let frame = if head.body.is_empty() {
        read_frame(&mut stream)
    } else {
        String::from_utf8(decode_chunked(head.body.as_bytes())).unwrap()
    };
    let memory: serde_json::Value = serde_json::from_str(frame.lines().next().unwrap()).unwrap();
    assert!(memory["inuse"].as_u64().unwrap() > 0);
}

#[cfg(unix)]
#[test]
fn unix_socket_serves_without_bearer() {
    use std::os::unix::net::UnixStream;
    let socket = std::env::temp_dir().join(format!(
        "billow-t25-{}-{}.sock",
        std::process::id(),
        free_port()
    ));
    let yaml = format!(
        "external-controller-unix: {}\nsecret: {SECRET}\n",
        socket.display()
    );
    let (kernel, _) = Kernel::start_from_yaml(&yaml, None, Limits::default()).unwrap();
    let (_, _, unix_path) = kernel.controller_addrs();
    assert_eq!(unix_path.as_deref(), Some(socket.as_path()));

    let mut stream = UnixStream::connect(&socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .write_all(b"GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let response = parse_response(&raw);
    assert_eq!(response.status, 200, "{}", response.body);
    let mut kernel = kernel;
    kernel.stop().unwrap();
    let _ = std::fs::remove_file(&socket);
}

#[test]
fn cors_allow_origins_is_enforced_when_configured() {
    let yaml = format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:0\nsecret: {SECRET}\nexternal-controller-cors: {{allow-origins: [http://allowed.example], allow-private-network: true}}\nrules:\n  - MATCH,DIRECT\n",
        free_port()
    );
    let harness = Harness::start(&yaml);
    let response = harness.request(
        "GET",
        "/version",
        &[("Origin", "http://allowed.example"), ("Authorization", &format!("Bearer {SECRET}"))],
        "",
    );
    assert_eq!(response.status, 200);
    assert_eq!(
        response.header("access-control-allow-origin"),
        Some("http://allowed.example")
    );
    let response = harness.request(
        "GET",
        "/version",
        &[("Origin", "http://denied.example"), ("Authorization", &format!("Bearer {SECRET}"))],
        "",
    );
    assert_eq!(response.status, 200);
    assert!(response.header("access-control-allow-origin").is_none());
    let response = harness.request(
        "OPTIONS",
        "/version",
        &[
            ("Origin", "http://allowed.example"),
            ("Access-Control-Request-Method", "GET"),
            ("Access-Control-Request-Private-Network", "true"),
        ],
        "",
    );
    assert_eq!(response.status, 200);
    assert_eq!(
        response.header("access-control-allow-private-network"),
        Some("true")
    );
}

// ---------------------------------------------------------------------------
// T25-A2 regressions
// ---------------------------------------------------------------------------

/// Self-signed controller certificate (CN=billow-controller-test, SAN
/// localhost/127.0.0.1) and its P-256 key. Test fixture only; the client in
/// the tests trusts this certificate as its root.
const TLS_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBkTCCATigAwIBAgIUev1mUgnlaLCsrNYpIgHkANSlvrAwCgYIKoZIzj0EAwIw
ITEfMB0GA1UEAwwWYmlsbG93LWNvbnRyb2xsZXItdGVzdDAeFw0yNjExMjIxODEz
MTlaFw00NjExMTcxODEzMTlaMCExHzAdBgNVBAMMFmJpbGxvdy1jb250cm9sbGVy
LXRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATKHK13nDIil2xXNB1f5F8t
cVSqnXeEOl29ngSSTVHg0gPWH0tFo6h6R4UhDI0n/+KEpEZAZYiztL6q4qSkFAI+
o04wTDAdBgNVHQ4EFgQUK0Oe6HViE6YpW618ddH+mhR63ZkwDwYDVR0TAQH/BAUw
AwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwCgYIKoZIzj0EAwIDRwAw
RAIgcXVPy05sGTWUPELZYpxhk2amdKVYkOyW5tBP5N+SSYQCIH7kvRx5CDQG3bu8
98BglR4KvR4VLW5dtblQ1hslKQGo
-----END CERTIFICATE-----";

const TLS_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQggtX2azzclaLuRUnB
uxb0WCzSkB4MNUwodV1l2qBaj8+hRANCAATKHK13nDIil2xXNB1f5F8tcVSqnXeE
Ol29ngSSTVHg0gPWH0tFo6h6R4UhDI0n/+KEpEZAZYiztL6q4qSkFAI+
-----END PRIVATE KEY-----";

fn pem_block(pem: &str) -> String {
    pem.lines()
        .map(|line| format!("    {line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn tls_controller_negotiates_both_protocols_and_reloads_client_auth() {
    #[derive(Debug)]
    struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

    impl rustls::client::danger::ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    let profile = |client_auth: &str| format!(
        "external-controller-tls: 127.0.0.1:0\nsecret: {SECRET}\nexternal-ui: ui\ntls:\n  certificate: |\n{}\n  private-key: |\n{}\n{client_auth}",
        pem_block(TLS_CERT_PEM), pem_block(TLS_KEY_PEM)
    );
    let base = std::env::temp_dir().join(format!("billow-controller-tls-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(base.join("ui")).unwrap();
    let asset = vec![b'x'; 96 * 1024];
    std::fs::write(base.join("ui").join("large.js"), &asset).unwrap();
    let ca_pem = include_str!("data/controller-client-ca.pem");
    std::fs::write(base.join("client-ca.pem"), ca_pem).unwrap();
    let (mut kernel, _) =
        Kernel::start_from_yaml(&profile(""), Some(base.clone()), Limits::default())
            .expect("kernel starts with an inline TLS certificate");
    let (_, tls, _) = kernel.controller_addrs();
    let addr = tls.expect("TLS controller listener");

    let client_config = |certificate: Option<&str>| {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions().unwrap().dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)));
        if let Some(pem) = certificate {
            let certs = rustls_pemfile::certs(&mut pem.as_bytes()).collect::<Result<_, _>>().unwrap();
            let key = rustls_pemfile::private_key(&mut TLS_KEY_PEM.as_bytes()).unwrap().unwrap();
            builder.with_client_auth_cert(certs, key).unwrap()
        } else {
            builder.with_no_client_auth()
        }
    };
    let connect = |certificate: Option<&str>, secret: &str| -> std::io::Result<u16> {
        let mut config = client_config(certificate);
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        let tcp = TcpStream::connect(addr)?;
        tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        let head = format!(
            "GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {secret}\r\n\r\n"
        );
        stream.write_all(head.as_bytes())?;
        stream.flush()?;
        let mut raw = Vec::new();
        if let Err(error) = stream.read_to_end(&mut raw) {
            // The HTTP server may drop the TLS session without close_notify.
            if raw.is_empty() || error.kind() != std::io::ErrorKind::UnexpectedEof {
                return Err(error);
            }
        }
        assert!(!raw.is_empty(), "TLS accepted without an HTTP response");
        assert_eq!(stream.conn.alpn_protocol(), Some(b"http/1.1".as_slice()));
        Ok(parse_response(&raw).status)
    };

    assert_eq!(connect(None, SECRET).unwrap(), 200);
    let root = pem_block(ca_pem);
    let trusted = include_str!("data/controller-client.pem");
    let ca = format!("  client-auth-cert: |\n{root}\n");
    let cases = [
        ("  client-auth-type: request\n".to_string(), [true, true, true]),
        ("  client-auth-type: require-any\n".to_string(), [false, true, true]),
        (format!("  client-auth-type: verify-if-given\n{ca}"), [true, true, false]),
        (format!("  client-auth-type: require-and-verify\n{ca}"), [false, true, false]),
        ("  client-auth-cert: client-ca.pem\n".to_string(), [false, true, false]),
    ];
    for (settings, expected) in cases {
        kernel.reload(&profile(&settings)).unwrap();
        assert_eq!(kernel.controller_addrs().1, Some(addr));
        for (cert, accepted) in [None, Some(trusted), Some(TLS_CERT_PEM)].into_iter().zip(expected) {
            let result = connect(cert, SECRET);
            if accepted {
                assert_eq!(result.unwrap(), 200, "{settings}");
            } else {
                assert!(result.is_err(), "unexpected HTTP result {result:?} for {settings}");
            }
        }
    }
    assert_eq!(connect(Some(trusted), "wrong-token").unwrap(), 401);
    assert!(kernel.reload(&profile("  client-auth-type: require-and-verify\n")).is_err());
    assert!(connect(None, SECRET).is_err());
    assert_eq!(connect(Some(trusted), SECRET).unwrap(), 200);

    let mut config = client_config(Some(trusted));
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(10), async {
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let socket = tokio::net::TcpStream::connect(addr).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let tls = connector.connect(name, socket).await.unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
            let (mut client, connection) = h2::client::handshake(tls).await.unwrap();
            let driver = tokio::spawn(connection);
            let request = |path: &str| http::Request::builder().uri(format!("https://localhost{path}"));
            let auth = format!("Bearer {SECRET}");
            let logs = request("/logs?level=error").header("authorization", &auth).body(()).unwrap();
            let (logs, mut log_sender) = client.send_request(logs, true).unwrap();
            let mut logs = logs.await.unwrap().into_body();

            let request_ui = request("/ui/large.js").body(()).unwrap();
            let (response, _) = client.send_request(request_ui, true).unwrap();
            let unauthorized = request("/version").body(()).unwrap();
            let (unauthorized, _) = client.send_request(unauthorized, true).unwrap();
            let mut response = response.await.unwrap();
            assert_eq!(response.version(), http::Version::HTTP_2);
            assert_eq!(response.headers()["vary"], "Origin");
            assert_eq!(unauthorized.await.unwrap().status(), 401);
            let mut actual = Vec::new();
            while let Some(chunk) = response.body_mut().data().await {
                let chunk = chunk.unwrap();
                actual.extend_from_slice(&chunk);
                response.body_mut().flow_control().release_capacity(chunk.len()).unwrap();
            }
            assert_eq!(actual, asset);

            kernel.log_bus().publish("error", "packet tunnel disconnected");
            let record = logs.data().await.unwrap().unwrap();
            assert_eq!(serde_json::from_slice::<serde_json::Value>(&record).unwrap()["payload"], "packet tunnel disconnected");
            log_sender.send_reset(h2::Reason::CANCEL);
            drop(logs);
            let traffic = request("/traffic?summary=true&interval=2000").header("authorization", &auth).body(()).unwrap();
            let (traffic, mut traffic_sender) = client.send_request(traffic, true).unwrap();
            let mut traffic = traffic.await.unwrap().into_body();
            let frame = traffic.data().await.unwrap().unwrap();
            let sample: serde_json::Value = serde_json::from_slice(&frame).unwrap();
            assert_eq!(sample["connectionCount"], 0);
            assert_eq!(sample["elapsedMicros"], 0);
            traffic_sender.send_reset(h2::Reason::CANCEL);
            let patch = request("/configs").method("PATCH").header("authorization", &auth).body(()).unwrap();
            let (updated, mut request_body) = client.send_request(patch, false).unwrap();
            request_body.send_data(bytes::Bytes::from_static(b"{\"log-level\":"), false).unwrap();
            request_body.send_data(bytes::Bytes::from_static(b"\"warning\"}"), true).unwrap();
            assert_eq!(updated.await.unwrap().status(), 204);
            driver.abort();
        }).await.expect("HTTP/2 controller request stalled");
    });
    kernel.stop().unwrap();
    std::fs::remove_dir_all(base).unwrap();
}

/// Provider http(s) reads use blocking sockets. A `PUT /providers/...` must
/// hand the read to a blocking thread so the current_thread control runtime
/// keeps accepting and answering (`/version`) while the fetch stalls.
#[test]
fn provider_update_stall_does_not_freeze_the_control_plane() {
    use std::sync::mpsc;

    let provider = TcpListener::bind("127.0.0.1:0").unwrap();
    let provider_addr = provider.local_addr().unwrap();
    let (stalled_tx, stalled_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let server = std::thread::spawn(move || {
        // Initial load: answer with a valid provider payload.
        if let Ok((mut stream, _)) = provider.accept() {
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer);
            let body = b"proxies:\n  - {name: hp1, type: socks5, server: 127.0.0.1, port: 1}\n";
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/yaml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body);
        }
        // Keep the update in flight until the controller checks finish.
        if let Ok((mut stream, _)) = provider.accept() {
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer);
            let _ = stalled_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        }
    });

    // Reusing a loopback port must not load a disk cache from a previous run.
    let dir = std::env::temp_dir().join(format!("billow-stalled-provider-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("config.yaml");
    std::fs::write(&file, format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:0\nsecret: {SECRET}\nproxy-providers:\n  pp:\n    type: http\n    url: http://{provider_addr}/proxies.yaml\n    interval: 3600\nrules:\n  - MATCH,DIRECT\n",
        free_port()
    )).unwrap();
    let harness = Harness::start_file(file);
    let bearer = format!("Bearer {SECRET}");
    let put_addr = harness.addr;
    let put = std::thread::spawn(move || request(put_addr, "PUT", "/providers/proxies/pp", &[("Authorization", &bearer)], ""));

    // Wait until the update is actually inside the blocking provider read.
    stalled_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("provider update reached the stalled read");
    let started = Instant::now();
    let version = harness.authed("GET", "/version", "", SECRET);
    let elapsed = started.elapsed();
    assert_eq!(version.status, 200, "{}", version.body);
    assert!(
        elapsed < Duration::from_secs(1),
        "control plane blocked for {elapsed:?} during the provider read"
    );
    for path in ["/proxies", "/connections"] {
        let started = Instant::now();
        let response = harness.authed("GET", path, "", SECRET);
        let elapsed = started.elapsed();
        assert_eq!(response.status, 200, "{path}: {}", response.body);
        assert!(
            elapsed < Duration::from_secs(1),
            "{path} blocked for {elapsed:?} during the provider read"
        );
    }
    release_tx.send(()).unwrap();
    let response = put.join().unwrap();
    assert_eq!(response.status, 503, "{}", response.body);
    server.join().unwrap();
    drop(harness);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Same blocking-I/O guarantee for `PUT /configs`: the replacement generation
/// fetches providers while building, and the control loop must stay live.
#[test]
fn config_reload_stall_does_not_freeze_the_control_plane() {
    use std::sync::mpsc;

    let provider = TcpListener::bind("127.0.0.1:0").unwrap();
    let provider_addr = provider.local_addr().unwrap();
    let (stalled_tx, stalled_rx) = mpsc::channel();
    let server = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = provider.accept() {
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer);
            let _ = stalled_tx.send(());
            std::thread::sleep(Duration::from_secs(3));
        }
    });

    let controller = free_port();
    let mixed = free_port();
    let harness = Harness::start(&format!(
        "mixed-port: {mixed}\nexternal-controller: 127.0.0.1:{controller}\nsecret: {SECRET}\nrules:\n  - MATCH,DIRECT\n"
    ));
    let payload = format!(
        "mixed-port: {mixed}\nexternal-controller: 127.0.0.1:{controller}\nsecret: {SECRET}\nproxy-providers:\n  hp:\n    type: http\n    url: http://{provider_addr}/p.yaml\n    interval: 3600\nrules:\n  - MATCH,DIRECT\n"
    );
    let body = serde_json::json!({ "payload": payload }).to_string();
    let bearer = format!("Bearer {SECRET}");
    let put_addr = harness.addr;
    let reload = std::thread::spawn(move || {
        request(
            put_addr,
            "PUT",
            "/configs?force=true",
            &[("Authorization", &bearer)],
            &body,
        )
    });

    stalled_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("reload reached the stalled provider read");
    let started = Instant::now();
    let version = harness.authed("GET", "/version", "", SECRET);
    let elapsed = started.elapsed();
    assert_eq!(version.status, 200, "{}", version.body);
    assert!(
        elapsed < Duration::from_secs(1),
        "control plane blocked for {elapsed:?} during the reload provider read"
    );
    let response = reload.join().unwrap();
    assert_eq!(response.status, 204, "{}", response.body);
    let provider = harness.authed("GET", "/providers/proxies/hp", "", SECRET);
    assert_eq!(provider.status, 200, "{}", provider.body);
    assert_eq!(provider.json()["proxies"], serde_json::json!([]));
    server.join().unwrap();
}

/// Pinned `getLogs` validates `level` against `log.LogLevelMapping` before it
/// switches to streaming, so a bogus level is a 400 JSON body, not a 200
/// empty stream.
#[test]
fn logs_level_is_validated_before_streaming() {
    let harness = Harness::start(&format!(
        "mixed-port: 0\nexternal-controller: 127.0.0.1:0\nsecret: {SECRET}\nrules:\n  - MATCH,DIRECT\n",
    ));
    for level in ["bogus", "warn", "INFO"] {
        let response = harness.authed("GET", &format!("/logs?level={level}"), "", SECRET);
        assert_eq!(response.status, 400, "level {level}");
        assert_eq!(response.json()["message"], "Body invalid");
    }
}

/// Compatible providers (groups and the reserved `default`) expose their
/// members under `/providers/proxies/:provider/:node`, including healthcheck;
/// a group member must resolve instead of 404.
#[test]
fn compatible_provider_nodes_and_healthchecks_resolve_members() {
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_addr = target.local_addr().unwrap();
    let responder = std::thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut stream, _)) = target.accept() else {
                return;
            };
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer);
            let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
        }
    });
    let harness = Harness::start(&format!(
        r#"mixed-port: {}
external-controller: 127.0.0.1:0
secret: {SECRET}
mode: global
proxies:
  - {{name: n1, type: socks5, server: 127.0.0.1, port: 1}}
proxy-providers:
  Sub:
    type: inline
    payload: [{{name: FromSub, type: direct}}]
proxy-groups:
  - {{name: GLOBAL, type: select, proxies: [COMPATIBLE, REJECT, Sel], use: [Sub], default-selected: REJECT}}
  - {{name: Sel, type: select, proxies: [n1, DIRECT]}}
  - {{name: OnlySub, type: select, use: [Sub]}}
rules: ['MATCH,COMPATIBLE']
"#,
        free_port()
    ));

    // Node detail falls back to the group member.
    let response = harness.authed("GET", "/providers/proxies/Sel/n1", "", SECRET);
    assert_eq!(response.status, 200, "{}", response.body);
    assert_eq!(response.json()["name"], "n1");

    // A dead member is resolved (503 from the delay), not a 404.
    let response = harness.authed(
        "GET",
        "/providers/proxies/Sel/n1/healthcheck?timeout=500&url=http%3A%2F%2F127.0.0.1%3A9%2F",
        "",
        SECRET,
    );
    assert_ne!(response.status, 404, "{}", response.body);

    // DIRECT is a member of the group and of the reserved default provider.
    for provider in ["Sel", "default"] {
        let response = harness.authed(
            "GET",
            &format!("/providers/proxies/{provider}/DIRECT/healthcheck?timeout=2000&url=http%3A%2F%2F{target_addr}%2F"),
            "",
            SECRET,
        );
        assert_eq!(response.status, 200, "{provider}: {}", response.body);
        assert!(response.json()["delay"].is_u64());
    }
    responder.join().unwrap();

    let global = harness.authed("GET", "/proxies/GLOBAL", "", SECRET).json();
    assert_eq!(global["all"], serde_json::json!(["COMPATIBLE", "REJECT", "Sel", "FromSub"]));
    assert_eq!(global["now"], "REJECT");
    let providers = harness.authed("GET", "/providers/proxies", "", SECRET).json();
    let names = |provider: &str| providers["providers"][provider]["proxies"].as_array().unwrap()
        .iter().map(|node| node["name"].as_str().unwrap()).collect::<Vec<_>>();
    assert_eq!(names("GLOBAL"), ["COMPATIBLE", "REJECT", "Sel"]);
    assert_eq!(names("default"), ["DIRECT", "REJECT", "n1", "GLOBAL", "Sel", "OnlySub"]);
    assert!(providers["providers"].get("OnlySub").is_none());
    assert_eq!(harness.authed("GET", "/providers/proxies/GLOBAL/FromSub", "", SECRET).status, 404);

    use std::sync::atomic::{AtomicUsize, Ordering};
    let receipts = Arc::new(AtomicUsize::new(0));
    let origin_receipts = receipts.clone();
    let origin = ReloadHttpFixture::start(move |_| {
        origin_receipts.fetch_add(1, Ordering::Relaxed);
        "global-route".to_owned()
    });
    let send = || request(
        harness.kernel.listen_addr(), "GET", &format!("http://{}/marker", origin.addr), &[], "",
    );
    assert_eq!(send().status, 502);
    assert_eq!(receipts.load(Ordering::Relaxed), 0);
    let choose = |node: &str| {
        let body = serde_json::json!({ "name": node }).to_string();
        assert_eq!(harness.authed("PUT", "/proxies/GLOBAL", &body, SECRET).status, 204);
    };
    choose("COMPATIBLE");
    assert_eq!(send().body, "global-route");
    choose("REJECT");
    assert_eq!(harness.authed("PATCH", "/configs", r#"{ "mode": "rule" }"#, SECRET).status, 204);
    assert_eq!(send().body, "global-route");
    assert_eq!(receipts.load(Ordering::Relaxed), 2);
}

/// `external-controller: ":PORT"` is a hostless listen (pinned
/// `net.Listen("tcp", ":PORT")` → `[::]:PORT`), not a configuration error.
#[test]
fn hostless_controller_address_binds_all_interfaces() {
    let port = free_port();
    let harness = Harness::start(&format!(
        "mixed-port: {}\nexternal-controller: \":{port}\"\nsecret: {SECRET}\nrules:\n  - MATCH,DIRECT\n",
        free_port()
    ));
    assert!(harness.addr.ip().is_unspecified(), "{}", harness.addr);
    assert_eq!(harness.addr.port(), port);
    let response = request(
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
        "GET",
        "/version",
        &[("Authorization", &format!("Bearer {SECRET}"))],
        "",
    );
    assert_eq!(response.status, 200, "{}", response.body);
}

#[test]
fn lan_toggle_rebinds_the_same_port_and_restores_it_after_a_conflict() {
    let (origin, echo, target) = bind_tcp_udp();
    echo.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (tcp_lease, udp_lease, address) = bind_tcp_udp();
    let port = address.port();
    let ipv6 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port);
    let yaml = |allow| format!(
        "mixed-port: {port}\nallow-lan: {allow}\nexternal-controller: 127.0.0.1:0\nrules: ['MATCH,DIRECT']\n"
    );
    drop((tcp_lease, udp_lease));
    let harness = Harness::start(&yaml(false));
    let mut client = TcpStream::connect(address).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    write!(client, "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").unwrap();
    let mut headers = BufReader::new(&mut client);
    let mut line = String::new();
    headers.read_line(&mut line).unwrap();
    assert!(line.contains(" 200 "), "{line:?}");
    while line != "\r\n" {
        line.clear();
        assert_ne!(headers.read_line(&mut line).unwrap(), 0);
    }
    let (mut established, _) = origin.accept().unwrap();
    established.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let survives = |client: &mut TcpStream, remote: &mut TcpStream| {
        client.write_all(b"ping").unwrap();
        let mut data = [0; 4];
        remote.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"ping");
        remote.write_all(b"pong").unwrap();
        client.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"pong");
    };
    let udp_roundtrip = |listener: SocketAddr| {
        let sender = UdpSocket::bind(SocketAddr::new(listener.ip(), 0)).unwrap();
        sender.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
        packet.extend(target.port().to_be_bytes());
        packet.extend(b"ping");
        sender.send_to(&packet, listener).unwrap();
        let mut buffer = [0; 64];
        let (len, peer) = echo.recv_from(&mut buffer).unwrap();
        assert_eq!(&buffer[..len], b"ping");
        echo.send_to(b"pong", peer).unwrap();
        let (len, source) = sender.recv_from(&mut buffer).unwrap();
        assert_eq!(source, listener);
        assert_eq!(&buffer[10..len], b"pong");
    };
    let enable = || harness.request("PATCH", "/configs", &[], r#"{"allow-lan":true}"#);
    let blocker = UdpSocket::bind(ipv6).ok();
    let has_ipv6 = blocker.is_some();
    if let Some(blocker) = blocker {
        let failed = enable();
        assert_eq!(failed.status, 400, "{}", failed.body);
        assert_eq!(harness.request("GET", "/configs", &[], "").json()["allow-lan"], false);
        assert!(TcpStream::connect(address).is_ok());
        udp_roundtrip(address);
        survives(&mut client, &mut established);
        drop(blocker);
    }

    let enabled = enable();
    assert_eq!(enabled.status, 204, "{}", enabled.body);
    assert_eq!(harness.request("GET", "/configs", &[], "").json()["allow-lan"], true);
    if has_ipv6 {
        assert!(TcpStream::connect(ipv6).is_ok());
        udp_roundtrip(ipv6);
    }
    udp_roundtrip(address);
    survives(&mut client, &mut established);

    let payload = serde_json::json!({"payload": yaml(false)}).to_string();
    let disabled = harness.request("PUT", "/configs?force=true", &[], &payload);
    assert_eq!(disabled.status, 204, "{}", disabled.body);
    assert_eq!(harness.request("GET", "/configs", &[], "").json()["allow-lan"], false);
    assert!(TcpStream::connect(ipv6).is_err());
    udp_roundtrip(address);
    survives(&mut client, &mut established);
}

#[test]
fn live_settings_survive_listener_replacement_and_failed_patches() {
    let harness = Harness::start(concat!(
        "external-controller: 127.0.0.1:0\nfind-process-mode: OfF\ninterface-name: initial\n",
        "routing-mark: 0x80000202\nsniffer: {enable: true, sniff: {HTTP: {}}}\n",
    ));
    let settings = || harness.request("GET", "/configs", &[], "").json();
    let patch = |body: serde_json::Value| harness.request("PATCH", "/configs", &[], &body.to_string()).status;

    assert_eq!(settings()["find-process-mode"], "off");
    assert_eq!(settings()["interface-name"], "initial");
    assert_eq!(settings()["routing-mark"], -2147483134i64);
    assert_eq!(settings()["sniffing"], true);
    assert_eq!(settings()["tcp-concurrent"], false);
    assert_eq!(patch(serde_json::json!({"find-process-mode": "AlWaYs", "interface-name": "other", "sniffing": false, "tcp-concurrent": true})), 204);
    assert_eq!(patch(serde_json::json!({"port": free_port()})), 204);
    assert_eq!(settings()["find-process-mode"], "always");
    assert_eq!(settings()["interface-name"], "other");
    assert_eq!(settings()["sniffing"], false);
    assert_eq!(settings()["tcp-concurrent"], true);

    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    let busy_port = busy.local_addr().unwrap().port();
    assert_eq!(patch(serde_json::json!({"find-process-mode": "off", "interface-name": "bad", "sniffing": true, "tcp-concurrent": false, "port": busy_port})), 400);
    assert_eq!(patch(serde_json::json!({"find-process-mode": false})), 400);
    assert_eq!(patch(serde_json::json!({"interface-name": false})), 400);
    assert_eq!(patch(serde_json::json!({"sniffing": "on"})), 400);
    assert_eq!(patch(serde_json::json!({"tcp-concurrent": "on"})), 400);
    assert_eq!(patch(serde_json::json!({"find-process-mode": null, "interface-name": null, "tcp-concurrent": null})), 204);
    assert_eq!(settings()["find-process-mode"], "always");
    assert_eq!(settings()["interface-name"], "other");
    assert_eq!(settings()["sniffing"], false);
    assert_eq!(settings()["tcp-concurrent"], true);

    assert_eq!(patch(serde_json::json!({"port": 0, "find-process-mode": "Strict", "interface-name": "", "sniffing": true, "tcp-concurrent": false})), 204);
    assert_eq!(settings()["find-process-mode"], "strict");
    assert_eq!(settings()["interface-name"], "");
    assert_eq!(settings()["sniffing"], true);
    assert_eq!(settings()["tcp-concurrent"], false);
}

#[test]
fn standard_ports_can_be_enabled_and_disabled_without_losing_the_controller() {
    let fast_open = cfg!(any(target_os = "linux", target_os = "macos"));
    let harness = Harness::start(&format!(
        "external-controller: 127.0.0.1:0\ninbound-tfo: {fast_open}\ninbound-mptcp: true\n"
    ));
    assert_eq!(harness.kernel.listen_addr().port(), 0);
    let patch = |body: serde_json::Value| harness.request("PATCH", "/configs", &[], &body.to_string());
    let response = patch(serde_json::json!({"inbound-tfo": false, "inbound-mptcp": false}));
    assert_eq!(response.status, 204, "{}", response.body);
    let config = harness.request("GET", "/configs", &[], "").json();
    assert_eq!(config["inbound-tfo"], fast_open);
    assert_eq!(config["inbound-mptcp"], true);
    let port_state = || {
        let body = harness.request("GET", "/configs", &[], "").json();
        [body["mixed-port"].as_u64().unwrap(), body["port"].as_u64().unwrap(), body["socks-port"].as_u64().unwrap()]
    };
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    let socks = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = http.local_addr().unwrap().port();
    let socks_port = socks.local_addr().unwrap().port();
    drop(http);
    drop(socks);
    let response = patch(serde_json::json!({"port": http_port, "socks-port": socks_port}));
    assert_eq!(response.status, 204, "{}", response.body);
    assert_eq!(port_state(), [0, u64::from(http_port), u64::from(socks_port)]);
    let check_socks = |port| {
        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        client.write_all(&[5, 1, 0]).unwrap();
        let mut reply = [0; 2];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [5, 0]);
    };
    check_socks(socks_port);
    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    let failed = patch(serde_json::json!({"port": 0, "socks-port": busy.local_addr().unwrap().port()}));
    assert_eq!(failed.status, 400);
    assert_eq!(port_state(), [0, u64::from(http_port), u64::from(socks_port)]);
    check_socks(socks_port);
    let response = patch(serde_json::json!({"port": socks_port, "socks-port": http_port}));
    assert_eq!(response.status, 204, "{}", response.body);
    check_socks(http_port);

    let origin = UdpSocket::bind("127.0.0.1:0").unwrap();
    origin.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let [high, low] = origin.local_addr().unwrap().port().to_be_bytes();
    let packet = [0, 0, 0, 1, 127, 0, 0, 1, high, low, b'x'];
    let clients: Vec<_> = (0..64).map(|_| {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        socket.connect(("127.0.0.1", http_port)).unwrap();
        socket
    }).collect();
    let mut buffer = [0; 32];
    for cycle in 0..4 {
        for client in &clients {
            client.send(&packet).unwrap();
        }
        for _ in &clients {
            let (size, peer) = origin.recv_from(&mut buffer).unwrap();
            assert_eq!(&buffer[..size], b"x");
            origin.send_to(b"x", peer).unwrap();
        }
        for client in &clients {
            let size = client.recv(&mut buffer).unwrap();
            assert_eq!(&buffer[..size], &packet);
        }
        let response = patch(serde_json::json!({"port": 0, "socks-port": 0}));
        assert_eq!(response.status, 204, "{}", response.body);
        // PATCH completion means the listening socket is free immediately,
        // even while many previously routed UDP flows are being retired.
        drop(UdpSocket::bind(("127.0.0.1", http_port)).expect("retired UDP port is free"));
        if cycle < 3 {
            let response = patch(serde_json::json!({"port": socks_port, "socks-port": http_port}));
            assert_eq!(response.status, 204, "{}", response.body);
        }
    }
    assert_eq!(port_state(), [0; 3]);
    assert_eq!(harness.kernel.listen_addr().port(), 0);
    assert_eq!(harness.request("GET", "/version", &[], "").status, 200);
}

/// A busy control port logs and skips that listener (pinned `start` returns
/// after `External controller listen error`); the mixed inbound still starts.
#[test]
fn busy_controller_port_does_not_fail_kernel_start() {
    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    let busy_port = busy.local_addr().unwrap().port();
    let mixed = free_port();
    let yaml = format!(
        "mixed-port: {mixed}\nexternal-controller: 127.0.0.1:{busy_port}\nrules:\n  - MATCH,DIRECT\n"
    );
    let (mut kernel, _) = Kernel::start_from_yaml(&yaml, None, Limits::default())
        .expect("kernel starts even when the controller port is busy");
    assert_eq!(kernel.listen_addr().port(), mixed);
    let controller = kernel.controller_addrs().0;
    if cfg!(any(target_os = "ios", all(target_os = "macos", feature = "ios-vpn"))) {
        let controller = controller.expect("the Apple Packet Tunnel chooses a free control port");
        assert!(controller.ip().is_loopback());
        assert_ne!(controller.port(), busy_port);
        assert!(TcpStream::connect(controller).is_ok());
    } else {
        assert!(controller.is_none());
    }
    let _ = TcpStream::connect(kernel.listen_addr()).unwrap();
    kernel.stop().unwrap();
    drop(busy);
}


#[test]
fn named_socks_and_tcp_udp_tunnels_rebind_without_interrupting_tcp() {
    let (echo, udp_echo, _) = bind_tcp_udp();
    let destination = echo.local_addr().unwrap();
    udp_echo.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    let udp_worker = std::thread::spawn(move || {
        let mut buffer = [0; 32];
        for _ in 0..3 {
            let (len, peer) = udp_echo.recv_from(&mut buffer).unwrap();
            udp_echo.send_to(&buffer[..len], peer).unwrap();
        }
    });
    let tcp_worker = std::thread::spawn(move || {
        for stream in echo.incoming().take(3) {
            let mut stream = stream.unwrap();
            std::thread::spawn(move || {
                let mut reader = stream.try_clone().unwrap();
                let _ = std::io::copy(&mut reader, &mut stream);
            });
        }
    });
    let (old_tcp, old_udp, old) = bind_tcp_udp();
    let (moved_tcp, moved_udp, moved) = bind_tcp_udp();
    let (old, moved) = (old.port(), moved.port());
    let socks = bind_tcp_udp().2.port();
    let mixed = bind_tcp_udp().2.port();
    let mark = if cfg!(any(target_os = "linux", target_os = "android")) { 0 } else { 513 };
    let common = format!(
        "external-controller: 127.0.0.1:0
secret: {SECRET}
mixed-port: {mixed}
sub-rules:
  office: ['AND,((IN-NAME,auth),(IN-USER,test)),DIRECT', 'MATCH,REJECT']
  forward: ['IN-NAME,forward,DIRECT', 'MATCH,REJECT']
listeners:
  - {{name: auth, type: socks, listen: 127.0.0.1, port: '{socks}', rule: office, routing-mark: {mark}, users: [{{username: test, password: demo}}]}}
"
    );
    let initial = format!(
        "{common}tunnels:
  - tcp/udp,localhost:{old},{destination}
proxies:
  - {{name: mark, type: rematch, target-rematch-name: forward, target-sub-rule: missing}}
proxy-groups:
  - {{name: marked, type: select, proxies: [mark], disable-udp: true}}
rules: ['REMATCH-NAME,forward,DIRECT', 'IN-TYPE,TUNNEL,marked', 'MATCH,REJECT']
"
    );
    drop((old_tcp, old_udp));
    let harness = Harness::start(&initial);
    let mut named = TcpStream::connect(("127.0.0.1", socks)).unwrap();
    named.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    named.write_all(&[5, 2, 0, 2]).unwrap();
    let mut response = [0; 2];
    named.read_exact(&mut response).unwrap();
    assert_eq!(response, [5, 2]);
    named.write_all(b"\x01\x04test\x04demo").unwrap();
    named.read_exact(&mut response).unwrap();
    assert_eq!(response, [1, 0]);
    let [high, low] = destination.port().to_be_bytes();
    named.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, high, low]).unwrap();
    let mut reply = [0; 10];
    named.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..2], &[5, 0]);

    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    let probe = |port| {
        udp.send_to(b"udp", ("127.0.0.1", port)).unwrap();
        let mut buf = [0; 16];
        let (len, addr) = udp.recv_from(&mut buf).unwrap();
        assert_eq!(addr.port(), port);
        assert_eq!(&buf[..len], b"udp");
    };
    let round_trip = |stream: &mut TcpStream| {
        stream.write_all(b"tcp").unwrap();
        let mut received = [0; 3];
        stream.read_exact(&mut received).unwrap();
        assert_eq!(&received, b"tcp");
    };
    round_trip(&mut named);
    let connections = harness.authed("GET", "/connections", "", SECRET).json();
    let connection = connections["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["metadata"]["inboundName"] == "auth")
        .unwrap();
    assert_eq!(connection["metadata"]["specialRules"], "office");
    drop(named);

    let mut existing = TcpStream::connect(("127.0.0.1", old)).unwrap();
    existing.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    round_trip(&mut existing);
    probe(old);
    let reload = |yaml: &str| {
        let payload = serde_json::json!({"payload": yaml}).to_string();
        harness.authed("PUT", "/configs?force=true", &payload, SECRET)
    };
    let mapped = initial.replace(
        &format!("tcp/udp,localhost:{old},{destination}"),
        &format!("{{network: [tcp, udp], address: 'localhost:{old}', target: '{destination}'}}"),
    );
    let failed = reload(&mapped.replace(&format!("localhost:{old}"), &format!("localhost:{moved}")));
    assert_eq!(failed.status, 400, "{}", failed.body);
    assert!(failed.body.contains("bind"), "{}", failed.body);
    round_trip(&mut existing);
    let updated = reload(&mapped);
    assert_eq!(updated.status, 204, "{}", updated.body);
    probe(old);

    let replacement = format!(
        "{common}  - {{name: forward, type: tunnel, listen: 127.0.0.1, port: {moved}, target: '{destination}', network: [tcp, udp], rule: forward, routing-mark: {mark}}}
rules: ['MATCH,REJECT']
"
    );
    drop((moved_tcp, moved_udp));
    let response = reload(&replacement);
    assert_eq!(response.status, 204, "{}", response.body);
    round_trip(&mut existing);
    let mut new = TcpStream::connect(("127.0.0.1", moved)).unwrap();
    new.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    round_trip(&mut new);
    probe(moved);
    udp_worker.join().unwrap();
    tcp_worker.join().unwrap();
}

#[test]
fn smart_failures_survive_without_open_connections_and_clear_requires_auth() {
    let yaml = format!("mixed-port: {}\nexternal-controller: 127.0.0.1:0\nsecret: {SECRET}\nprofile: {{x-billow-profile-id: local}}\nproxy-groups:\n  - {{name: Empty, type: smart, proxies: []}}\n  - {{name: Denied, type: smart, proxies: [REJECT]}}\nrules: ['DOMAIN,private.example,Denied', 'MATCH,Empty']\n", free_port());
    let harness = Harness::start(&yaml);
    for host in ["private.example", "other.example", "other.example"] {
        let mut client = TcpStream::connect(harness.kernel.listen_addr()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        write!(
            client,
            "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}\r\n\r\n"
        )
        .unwrap();
        assert!(client.read(&mut [0; 512]).unwrap() > 0);
    }
    let get = || harness.authed("GET", "/connections", "", SECRET).json();
    let before = get();
    assert!(before["connections"].is_null());
    assert_eq!(before["smartEvents"][0]["reason"], "exhausted");
    assert_eq!(before["smartEvents"][0]["count"], 2);
    assert_eq!(before["smartEvents"][1]["member"], "REJECT");
    assert_eq!(before["smartEvents"][1]["reason"], "rejected");
    assert!(!before["smartEvents"]
        .to_string()
        .contains("private.example"));
    assert_eq!(
        harness.request("DELETE", "/cache/smart", &[], "").status,
        401
    );
    assert_eq!(get()["smartEvents"], before["smartEvents"]);
    // The app may have displayed another profile before its privileged action
    // reached the controller. Compare the identity in the same lock as reload.
    assert_eq!(
        harness
            .request(
                "DELETE",
                "/cache/smart",
                &[
                    ("Authorization", &format!("Bearer {SECRET}")),
                    ("X-Billow-Smart-Profile", "b2xk")
                ],
                ""
            )
            .status,
        409
    );
    assert_eq!(get()["smartEvents"], before["smartEvents"]);

    assert_eq!(
        harness.authed("DELETE", "/cache/smart", "", SECRET).status,
        204
    );
    assert!(get().get("smartEvents").is_none());
}

#[test]
fn smart_current_leaf_matches_each_server_and_clear_keeps_open_tcp_alive() {
    use billow_kernel::{
        groups::SmartObservation::FirstResponse, rules::Target, Action, NetworkKind,
    };
    use std::io::{BufRead, BufReader};

    // Each origin accepts only its planned hostname. Its response proves which
    // proxy actually received the bytes; the controller has no access to it.
    fn endpoint(label: &'static str, host: &'static str) -> (u16, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = std::thread::spawn(move || {
            for conn in listener.incoming() {
                let mut stream = conn.unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut head = String::new();
                {
                    let mut r = BufReader::new(&stream);
                    loop {
                        let mut line = String::new();
                        if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                            break;
                        }
                        head.push_str(&line);
                    }
                }
                if !head.starts_with(&format!("CONNECT {host}:443 ")) {
                    continue;
                }
                stream
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .unwrap();
                for wanted in [1, 2] {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    assert_eq!(byte, [wanted]);
                    stream.write_all(label.as_bytes()).unwrap();
                }
                break;
            }
        });
        (port, task)
    }
    let (a, ta) = endpoint("A", "alpha.example");
    let (b, tb) = endpoint("B", "beta.test");
    let yaml = format!("mixed-port: {}\nexternal-controller: 127.0.0.1:0\nsecret: {SECRET}\nproxies:\n  - {{name: A, type: http, server: 127.0.0.1, port: {a}}}\n  - {{name: B, type: http, server: 127.0.0.1, port: {b}}}\nproxy-groups:\n  - {{name: Both, type: smart, proxies: [A,B]}}\nrules: ['MATCH,Both']\n", free_port());
    let harness = Harness::start(&yaml);
    let groups = harness.kernel.groups();
    let choose = |host| {
        groups
            .resolve_dial_plan(
                Action::Group(groups.group_index("Both").unwrap()),
                &Target::new(host, None)
                    .with_port(443)
                    .with_network(NetworkKind::Tcp),
                true,
                false,
            )
            .unwrap()
            .primary
    };
    for (host, target_exit) in [("alpha.example", "A"), ("beta.test", "B")] {
        for _ in 0..5 {
            let c = choose(host);
            let ms = if c.leaf == target_exit { 12 } else { 750 };
            for _ in 0..2 {
                groups.observe_smart(&c, FirstResponse(Duration::from_millis(ms)));
            }
            if c.leaf == target_exit {
                break;
            }
        }
    }
    let mut clients = Vec::new();
    for (host, exit) in [("alpha.example", b'A'), ("beta.test", b'B')] {
        let mut s = TcpStream::connect(harness.kernel.listen_addr()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        write!(s, "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            s.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        assert!(head.starts_with(b"HTTP/1.1 200"));
        s.write_all(&[1]).unwrap();
        let mut reply = [0];
        s.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [exit]);
        clients.push((s, exit));
    }
    let snapshot = harness.authed("GET", "/connections", "", SECRET).json();
    let rows = snapshot["connections"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for (host, exit) in [("alpha.example", "A"), ("beta.test", "B")] {
        let row = rows
            .iter()
            .find(|row| row["metadata"]["host"] == host)
            .unwrap();
        assert_eq!(row["chains"], serde_json::json!([exit, "Both"]));
        assert_eq!(row["smartDecision"]["member"], exit);
        assert_eq!(row["smartDecision"]["phase"], "first_downstream");
    }
    let stale = choose("alpha.example");
    assert_eq!(
        harness.authed("DELETE", "/cache/smart", "", SECRET).status,
        204
    );
    for (mut s, exit) in clients {
        s.write_all(&[2]).unwrap();
        let mut byte = [0];
        s.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [exit]);
    }
    groups.observe_smart(&stale, FirstResponse(Duration::from_millis(999)));
    assert!(groups.group_status("Both").unwrap().now.is_empty());
    ta.join().unwrap();
    tb.join().unwrap();
}

#[test]
fn smart_cancelled_dial_is_distinct_from_exhaustion_and_events_are_bounded() {
    use std::io::{BufRead, BufReader};
    use std::sync::mpsc;
    let stalled = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = stalled.local_addr().unwrap().port();
    let refused = free_port();
    let yaml = format!("mixed-port: {}\nexternal-controller: 127.0.0.1:0\nsecret: {SECRET}\nproxies:\n  - {{name: Waiting, type: http, server: 127.0.0.1, port: {port}}}\n  - {{name: Down, type: http, server: 127.0.0.1, port: {refused}}}\nproxy-groups:\n  - {{name: Hold, type: smart, proxies: [Waiting]}}\n  - {{name: Dead, type: smart, proxies: [Down]}}\n  - {{name: Deny, type: smart, proxies: [REJECT]}}\nrules: ['DOMAIN,cancel.test,Hold','DOMAIN,refused.test,Dead','MATCH,Deny']\n", free_port());
    let (started, held) = mpsc::channel();
    let peer = std::thread::spawn(move || {
        for conn in stalled.incoming() {
            let conn = conn.unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut reader = BufReader::new(conn);
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) != 0
                && line.starts_with("CONNECT cancel.test:443 ")
            {
                started.send(()).unwrap();
                let mut tail = Vec::new();
                reader.read_to_end(&mut tail).unwrap_or(0);
                break;
            }
        }
    });
    let harness = Harness::start(&yaml);
    let connect = |host: &str| {
        let mut s = TcpStream::connect(harness.kernel.listen_addr()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        write!(s, "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
        s
    };
    let client = connect("cancel.test");
    held.recv_timeout(Duration::from_secs(3)).unwrap();
    // A FIN can be a legitimate half-close before the response. RST is an explicit abort.
    socket2::SockRef::from(&client).set_linger(Some(Duration::ZERO)).unwrap();
    drop(client);
    peer.join().unwrap();
    assert!(connect("refused.test").read(&mut [0; 128]).unwrap() > 0);
    let get = || harness.authed("GET", "/connections", "", SECRET).json();
    let snapshot = get();
    let events = snapshot["smartEvents"].as_array().unwrap();
    assert!(events
        .iter()
        .any(|e| e["reason"] == "cancelled" && e["member"] == "Waiting"));
    assert!(events.iter().any(|e| e["reason"] == "exhausted"
        && e["phase"] == "transport_failed"
        && e["member"] == "Down"));
    for i in 0..54 {
        let host = if i % 2 == 0 {
            "refused.test"
        } else {
            "deny.test"
        };
        assert!(connect(host).read(&mut [0; 128]).unwrap() > 0);
    }
    let snapshot = get();
    assert_eq!(snapshot["smartEvents"].as_array().unwrap().len(), 48);
    assert!(snapshot["connections"].is_null());
}

#[test]
fn smart_exhaustion_names_the_candidate_that_produced_the_final_error() {
    use billow_kernel::{
        groups::SmartObservation::FirstResponse, rules::Target, Action, NetworkKind,
    };
    use std::io::{BufRead, BufReader};
    use std::sync::mpsc;

    let primary = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = primary.local_addr().unwrap().port();
    let addr = SocketAddr::from(([127, 0, 0, 1], free_port()));
    let (attempt, receipt) = mpsc::channel();
    let peer = std::thread::spawn(move || {
        for connection in primary.incoming() {
            let mut stream = connection.unwrap();
            stream
                .set_read_timeout(Some(Duration::from_millis(350)))
                .unwrap();
            let mut head = String::new();
            let mut reader = BufReader::new(&stream);
            while !head.ends_with("\r\n\r\n") && reader.read_line(&mut head).unwrap_or(0) > 0 {}
            if head.starts_with(&format!("CONNECT {addr} ")) {
                attempt.send(()).unwrap();
                stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .unwrap();
                return;
            }
        }
    });
    let yaml = format!("mixed-port: {}\nexternal-controller: 127.0.0.1:0\nproxies: [{{name: A, type: http, server: 127.0.0.1, port: {port}}}]\nproxy-groups: [{{name: Daily, type: smart, proxies: [A,DIRECT]}}]\nrules: ['MATCH,Daily']\n", free_port());
    let harness = Harness::start(&yaml);
    let groups = harness.kernel.groups();
    let group = Action::Group(groups.group_index("Daily").unwrap());
    let target = Target::new("", Some(addr.ip()))
        .with_port(addr.port())
        .with_network(NetworkKind::Tcp);
    let plan = groups
        .resolve_dial_plan(group, &target, true, false)
        .unwrap();
    let route = [&plan.primary, plan.backup.as_ref().unwrap()]
        .into_iter()
        .find(|c| c.leaf == "A")
        .unwrap();
    for _ in 0..2 {
        groups.observe_smart(route, FirstResponse(Duration::from_millis(5)));
    }
    assert_eq!(
        groups
            .resolve_dial_plan(group, &target, true, false)
            .unwrap()
            .primary
            .leaf,
        "A"
    );
    let mut client = TcpStream::connect(harness.kernel.listen_addr()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    write!(client, "CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n").unwrap();
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");
    receipt.recv_timeout(Duration::from_secs(2)).unwrap();
    peer.join().unwrap();
    let event = &harness.request("GET", "/connections", &[], "").json()["smartEvents"][0];
    assert_eq!(event["reason"], "exhausted");
    let (member, phase) = if std::env::var_os("BILLOW_SMART_DISABLE_BACKUP").as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        ("A", "handshake_failed")
    } else {
        ("DIRECT", "transport_failed")
    };
    assert_eq!(event["member"], member);
    assert_eq!(event["phase"], phase);
}

#[test]
fn smart_stop_checkpoint_requires_the_local_managed_instance_and_current_profile() {
    let yaml = format!("mixed-port: {}\nexternal-controller: 127.0.0.1:0\nsecret: {SECRET}\nprofile: {{x-billow-profile-id: a}}\nproxy-groups: [{{name: S, type: smart, proxies: [DIRECT]}}]\nrules: ['MATCH,S']\n", free_port());
    let harness = Harness::start(&yaml);
    let instance = harness.kernel.identity().uuid;
    let call = |token: &str, profile: &str, id: &str| {
        harness
            .request(
                "POST",
                "/cache/smart/checkpoint",
                &[
                    ("Authorization", token),
                    ("X-Billow-Smart-Profile", profile),
                    ("X-Billow-Instance", id),
                ],
                "",
            )
            .status
    };
    let auth = format!("Bearer {SECRET}");
    assert_eq!(call("Bearer other", "YQ", &instance), 401);
    assert_eq!(call(&auth, "Yg", &instance), 409);
    assert_eq!(call(&auth, "YQ", "previous-instance"), 409);
    assert_eq!(
        harness
            .authed("POST", "/cache/smart/checkpoint", "", SECRET)
            .status,
        400
    );
    assert_eq!(call(&auth, "YQ", &instance), 204);
    assert_eq!(harness.authed("GET", "/version", "", SECRET).status, 200);
}
