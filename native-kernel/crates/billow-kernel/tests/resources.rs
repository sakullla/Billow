//! T24 resource coverage: every implemented rule type, the three rule-provider
//! vehicles and formats, proxy-provider filters, GEO/MRS reads, atomic updates
//! and the shape of Billow's effective (override-merged) configuration.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use billow_kernel::{Action, InType, Kernel, KernelOptions, Limits, NetworkKind, Target};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "billow-t24-{}-{label}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    listener.local_addr().expect("addr").port()
}

fn start(yaml: &str, geodata: Option<PathBuf>) -> Kernel {
    let (kernel, warnings) =
        Kernel::start_from_yaml(yaml, geodata, Limits::default()).expect("kernel starts");
    for warning in warnings {
        eprintln!("warning: {warning}");
    }
    kernel
}

fn start_with_base(yaml: &str, geodata: Option<PathBuf>, base: PathBuf) -> Kernel {
    let loaded = billow_kernel::load_config(yaml, "test.yaml").expect("config parses");
    let (kernel, warnings) =
        Kernel::start_with_dir(&loaded, geodata, base, Limits::default()).expect("kernel starts");
    for warning in warnings {
        eprintln!("warning: {warning}");
    }
    kernel
}

fn start_error(yaml: &str, base: PathBuf) -> String {
    let loaded = billow_kernel::load_config(yaml, "test.yaml").expect("config parses");
    Kernel::start_with_dir(&loaded, None, base, Limits::default())
        .err()
        .expect("start must fail")
        .to_string()
}

fn eval(kernel: &Kernel, target: &Target) -> Action {
    kernel.evaluate_target(target).0
}

fn domain_eval(kernel: &Kernel, host: &str) -> Action {
    eval(kernel, &Target::new(host, None))
}

fn ip_eval(kernel: &Kernel, ip: &str) -> Action {
    eval(kernel, &Target::new(ip, Some(ip.parse().unwrap())))
}

fn one_rule(rule: &str) -> String {
    format!("mixed-port: {}\nrules:\n  - {rule}\n  - MATCH,DIRECT\n", free_port())
}

#[test]
fn every_rule_type_matches_with_the_pinned_metadata() {
    // Domain family.
    assert_eq!(domain_eval(&start(&one_rule("DOMAIN,a.example,REJECT"), None), "a.example"), Action::Reject);
    assert_eq!(domain_eval(&start(&one_rule("DOMAIN-SUFFIX,example.com,REJECT"), None), "x.example.com"), Action::Reject);
    assert_eq!(domain_eval(&start(&one_rule("DOMAIN-KEYWORD,adserver,REJECT"), None), "cdn.adserver.example"), Action::Reject);
    assert_eq!(domain_eval(&start(&one_rule("DOMAIN-WILDCARD,*.wild.example,REJECT"), None), "a.wild.example"), Action::Reject);
    assert_eq!(domain_eval(&start(&one_rule("DOMAIN-WILDCARD,*.wild.example,REJECT"), None), "a.b.wild.example"), Action::Reject);
    assert_eq!(domain_eval(&start(&one_rule("DOMAIN-REGEX,^ads?[0-9]+\\.example$,REJECT"), None), "ads12.example"), Action::Reject);
    let kernel = start(&one_rule(r"DOMAIN-REGEX,^([a-z]{2,8})\.\1(?=\.example$),REJECT"), None);
    assert_eq!(domain_eval(&kernel, "foo.foo.example"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "foo.bar.example"), Action::Direct);

    // Destination/source ports, networks and inbound metadata.
    let kernel = start(&one_rule("DST-PORT,443-444,REJECT"), None);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_port(443)), Action::Reject);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_port(445)), Action::Direct);
    let kernel = start(&one_rule("SRC-PORT,5000-6000,REJECT"), None);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_source("127.0.0.2".parse().unwrap(), 5500)), Action::Reject);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_source("127.0.0.2".parse().unwrap(), 6001)), Action::Direct);
    let kernel = start(&one_rule("NETWORK,UDP,REJECT"), None);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_network(NetworkKind::Udp)), Action::Reject);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_network(NetworkKind::Tcp)), Action::Direct);
    let kernel = start(&one_rule("IN-TYPE,SOCKS,REJECT"), None);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_inbound(7890, InType::Socks5)), Action::Reject);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_inbound(7890, InType::Https)), Action::Direct);
    let kernel = start(&one_rule("IN-TYPE,HTTPS,REJECT"), None);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_inbound(7890, InType::Https)), Action::Reject);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_inbound(7890, InType::Http)), Action::Direct);
    let kernel = start(&one_rule("IN-PORT,7890,REJECT"), None);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_inbound(7890, InType::Http)), Action::Reject);

    // Source address and process metadata.
    assert_eq!(ip_eval(&start(&one_rule("SRC-IP-CIDR,10.0.0.0/8,REJECT"), None), "10.1.2.3"), Action::Direct);
    let kernel = start(&one_rule("SRC-IP-CIDR,10.0.0.0/8,REJECT"), None);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_source("10.1.2.3".parse().unwrap(), 1234)), Action::Reject);
    let kernel = start(&one_rule("PROCESS-NAME,curl,REJECT"), None);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_process(Some("CURL"), None)), Action::Reject);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_process(Some("wget"), None)), Action::Direct);
    let kernel = start(&one_rule("PROCESS-NAME-REGEX,^(?!curler$)cur.*$,REJECT"), None);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_process(Some("CuRL"), None)), Action::Reject);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_process(Some("curler"), None)), Action::Direct);
    let kernel = start(&one_rule("PROCESS-PATH-REGEX,(?<=/bin/)curl$,REJECT"), None);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_process(None, Some("/usr/bin/CuRL"))), Action::Reject);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_process(None, Some("/usr/share/curl"))), Action::Direct);
    let kernel = start(&one_rule("PROCESS-NAME-WILDCARD,cu*?l,REJECT"), None);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_process(Some("CURL"), None)), Action::Reject);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_process(Some("wget"), None)), Action::Direct);
    let kernel = start(&one_rule("PROCESS-PATH-WILDCARD,/usr/*/curl,REJECT"), None);
    assert_eq!(eval(&kernel, &Target::new("a.example", None).with_process(None, Some("/usr/bin/curl"))), Action::Reject);
    let kernel = start(&one_rule("IP-SUFFIX,0.0.0.7/8,REJECT"), None);
    assert_eq!(ip_eval(&kernel, "10.0.0.7"), Action::Reject);
    assert_eq!(ip_eval(&kernel, "10.0.0.8"), Action::Direct);
}

#[test]
fn sub_rule_lists_choose_the_outbound() {
    let yaml = format!(
        r#"
mixed-port: {}
sub-rules:
  branch:
    - DOMAIN,inside.example,DIRECT
    - MATCH,REJECT
rules:
  - SUB-RULE,(NETWORK,TCP),branch
  - MATCH,DIRECT
"#,
        free_port()
    );
    let kernel = start(&yaml, None);
    assert_eq!(eval(&kernel, &Target::new("inside.example", None).with_network(NetworkKind::Tcp)), Action::Direct);
    assert_eq!(eval(&kernel, &Target::new("other.example", None).with_network(NetworkKind::Tcp)), Action::Reject);
    assert_eq!(eval(&kernel, &Target::new("inside.example", None).with_network(NetworkKind::Udp)), Action::Direct);
}

#[test]
fn rule_providers_cover_every_vehicle_and_format() {
    let dir = temp_dir("providers");
    let providers = dir.join("providers");
    std::fs::create_dir_all(&providers).unwrap();
    std::fs::write(providers.join("domain.txt"), "+.blocked.example\n*.wild.example\nplain.example\nsub.*.middle.example\n").unwrap();
    std::fs::write(providers.join("ip.txt"), "10.0.0.0/8\n2001:db8::/32\n").unwrap();
    std::fs::write(
        providers.join("classical.yaml"),
        "payload:\n  - DOMAIN-SUFFIX,classical.example\n  - DST-PORT,8080\n  - PROCESS-NAME-WILDCARD,cur*\n",
    )
    .unwrap();
    std::fs::write(providers.join("domain.mrs"), include_bytes!("../../../../src-tauri/testdata/domain.mrs")).unwrap();
    let yaml = format!(
        r#"
mixed-port: {}
rule-providers:
  inline-domain:
    type: inline
    behavior: domain
    payload: ['+.inline.example']
  file-domain:
    type: file
    behavior: domain
    format: text
    path: providers/domain.txt
  file-ip:
    type: file
    behavior: ipcidr
    format: text
    path: providers/ip.txt
  classical:
    type: file
    behavior: classical
    format: yaml
    path: providers/classical.yaml
  mrs:
    type: file
    behavior: domain
    format: mrs
    path: providers/domain.mrs
rules:
  - RULE-SET,inline-domain,REJECT
  - RULE-SET,file-domain,REJECT
  - RULE-SET,file-ip,REJECT
  - RULE-SET,classical,REJECT
  - RULE-SET,mrs,REJECT
  - MATCH,DIRECT
"#,
        free_port(),
    );
    let kernel = start_with_base(&yaml, None, dir.clone());
    assert_eq!(domain_eval(&kernel, "a.inline.example"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "plain.example"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "x.wild.example"), Action::Reject);
    assert_eq!(ip_eval(&kernel, "10.1.2.3"), Action::Reject);
    assert_eq!(ip_eval(&kernel, "2001:db8::1"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "sub.a.middle.example"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "sub.a.b.middle.example"), Action::Direct);
    assert_eq!(domain_eval(&kernel, "a.classical.example"), Action::Reject);
    assert_eq!(eval(&kernel, &Target::new("unmatched.example", None).with_port(8080)), Action::Reject);
    assert_eq!(
        eval(&kernel, &Target::new("unmatched.example", None).with_process(Some("CURL"), None)),
        Action::Reject
    );
    // The MRS fixture contains +.google.com and example.org.
    assert_eq!(domain_eval(&kernel, "www.google.com"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "example.org"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "unmatched.example"), Action::Direct);
    let info = kernel.providers().rule_provider("mrs").unwrap().snapshot();
    assert_eq!(info.compiled.count, 5);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn provider_paths_are_confined_to_the_configuration_root() {
    let dir = temp_dir("provider-paths");
    let outside = temp_dir("provider-paths-outside");
    std::fs::create_dir_all(dir.join("providers")).unwrap();
    std::fs::write(dir.join("providers/domain.txt"), "+.inside.example\n").unwrap();
    std::fs::write(outside.join("outside.txt"), "+.outside.example\n").unwrap();

    let legal = format!(
        "mixed-port: {}\nrule-providers:\n  r:\n    type: file\n    behavior: domain\n    format: text\n    path: providers/domain.txt\nrules: ['RULE-SET,r,REJECT', 'MATCH,DIRECT']\n",
        free_port()
    );
    let kernel = start_with_base(&legal, None, dir.clone());
    assert_eq!(domain_eval(&kernel, "a.inside.example"), Action::Reject);

    // An absolute path inside the root is allowed, as `IsSafePath` allows it.
    let absolute_inside = format!(
        "mixed-port: {}\nrule-providers:\n  r:\n    type: file\n    behavior: domain\n    format: text\n    path: {}\nrules: ['RULE-SET,r,REJECT', 'MATCH,DIRECT']\n",
        free_port(),
        dir.join("providers/domain.txt").display()
    );
    let kernel = start_with_base(&absolute_inside, None, dir.clone());
    assert_eq!(domain_eval(&kernel, "a.inside.example"), Action::Reject);

    // Both `..` and an absolute path outside the root are named rejections.
    for path in [
        "../outside.txt".to_string(),
        outside.join("outside.txt").display().to_string(),
    ] {
        let yaml = format!(
            "mixed-port: {}\nrule-providers:\n  r:\n    type: file\n    behavior: domain\n    format: text\n    path: {path}\nrules: ['RULE-SET,r,REJECT']\n",
            free_port()
        );
        let error = start_error(&yaml, dir.clone());
        assert!(error.contains("not a subpath"), "{path}: {error}");
    }

    // The HTTP cache `path` is validated before the fetch/write.
    let server = TestServer::start("payload:\n  - +.remote.example\n");
    let yaml = format!(
        "mixed-port: {}\nrule-providers:\n  r:\n    type: http\n    behavior: domain\n    format: yaml\n    url: http://127.0.0.1:{}/rules.yaml\n    path: ../escape.yaml\nrules: ['RULE-SET,r,REJECT']\n",
        free_port(),
        server.port
    );
    let error = start_error(&yaml, dir.clone());
    assert!(error.contains("not a subpath"), "{error}");
    assert!(!dir.parent().unwrap().join("escape.yaml").exists());

    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::remove_dir_all(&outside).unwrap();
}

#[test]
fn indexed_top_level_domains_keep_rule_and_resolution_order() {
    use billow_kernel::rules::{MatchInput, MatchStep, RuleSet};

    let mut yaml = String::from("mixed-port: 7890\nrules:\n");
    for index in 0..100 {
        yaml.push_str(&format!("  - DOMAIN,miss-{index}.test,DIRECT\n"));
    }
    yaml.push_str(concat!(
        "  - DOMAIN-SUFFIX,early.test,REJECT\n",
        "  - IP-CIDR,192.0.2.0/24,DIRECT\n",
        "  - DOMAIN,child.early.test,DIRECT\n",
        "  - DOMAIN-SUFFIX,late.test,REJECT\n",
        "  - DOMAIN-SUFFIX,late.test,DIRECT\n",
        "  - MATCH,DIRECT\n",
    ));
    let loaded = billow_kernel::load_config(&yaml, "indexed-top-level.yaml").unwrap();
    let dir = temp_dir("indexed-top-level");
    let tls = Arc::new(billow_kernel::outbound::tls::ClientTls::new(&[]));
    let prepared = billow_kernel::provider::prepare(&loaded.config, &dir, &tls).unwrap();
    let providers = billow_kernel::provider::finish(
        &loaded.config, prepared, Arc::new(billow_kernel::geodata::Geodata::default()), &dir, tls,
    )
    .unwrap();
    let set = RuleSet::compile(&loaded.config, providers).unwrap();
    let unresolved = MatchInput { ip: None, resolved: false };
    let resolved = MatchInput { ip: None, resolved: true };
    let early = Target::new("child.early.test", None);
    let late = Target::new("child.late.test", None);
    assert!(matches!(set.evaluate_step(&early, unresolved, 0), MatchStep::Matched(rule) if rule.index == 100));
    assert_eq!(set.evaluate_step(&late, unresolved, 0), MatchStep::NeedResolve);
    assert_eq!(set.evaluate(&late).index, 103);
    assert!(matches!(set.evaluate_step(&late, resolved, 104), MatchStep::Matched(rule) if rule.index == 104));
    assert_eq!(set.evaluate(&Target::new("notlate.test", None)).index, 105);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn indexed_classical_provider_keeps_resolve_order_and_switches_snapshots() {
    use billow_kernel::geodata::Geodata;
    use billow_kernel::outbound::tls::ClientTls;
    use billow_kernel::rules::{MatchInput, MatchStep, RuleSet};

    let dir = temp_dir("indexed-classical");
    let path = dir.join("large.yaml");
    // Pad with comments to exercise the large-file path with three rules.
    let comment = format!("#{}\n", " ".repeat(32 * 1024));
    let mut data = comment.repeat(32);
    data.push_str(
        "payload:\n  - DOMAIN,early.test\n  - IP-CIDR,192.0.2.0/24\n  - DOMAIN-SUFFIX,late.test\n",
    );
    std::fs::write(&path, data).unwrap();
    let loaded = billow_kernel::load_config(
        "mixed-port: 7890\nrule-providers:\n  p: {type: file, path: large.yaml, behavior: classical, format: yaml}\nrules: ['RULE-SET,p,REJECT', 'MATCH,DIRECT']\n",
        "indexed.yaml",
    )
    .unwrap();
    let tls = Arc::new(ClientTls::new(&[]));
    let prepared = billow_kernel::provider::prepare(&loaded.config, &dir, &tls).unwrap();
    let providers = billow_kernel::provider::finish(
        &loaded.config,
        prepared,
        Arc::new(Geodata::default()),
        &dir,
        tls,
    )
    .unwrap();
    let set = RuleSet::compile(&loaded.config, providers.clone()).unwrap();
    let snapshot = providers.rule_provider("p").unwrap().snapshot();
    assert_eq!(snapshot.compiled.count, 3);
    assert_eq!(snapshot.compiled.classical.len(), 1);

    let unresolved = MatchInput { ip: None, resolved: false };
    let early = Target::new("early.test", None);
    let late = Target::new("child.late.test", None);
    assert!(matches!(set.evaluate_step(&early, unresolved, 0), MatchStep::Matched(rule) if rule.action == Action::Reject));
    assert_eq!(set.evaluate_step(&late, unresolved, 0), MatchStep::NeedResolve);
    assert_eq!(set.evaluate(&late).action, Action::Reject);
    assert_eq!(set.evaluate(&Target::new("notlate.test", None)).action, Action::Direct);

    std::fs::write(&path, "payload: ['DOMAIN,replacement.test']\n").unwrap();
    assert_eq!(set.evaluate(&late).action, Action::Reject);
    assert_eq!(providers.update_rule_provider("p").unwrap().entries, 1);
    assert_eq!(set.evaluate(&late).action, Action::Direct);
    assert_eq!(set.evaluate(&Target::new("replacement.test", None)).action, Action::Reject);
    drop((snapshot, set, providers));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn classical_provider_names_invalid_rules_instead_of_dropping_them() {
    let dir = temp_dir("classical-reject");
    std::fs::create_dir_all(dir.join("providers")).unwrap();
    std::fs::write(
        dir.join("providers/classical.yaml"),
        "payload:\n  - DOMAIN-SUFFIX,dropped.example\n  - REMATCH-NAME,work//private\n",
    )
    .unwrap();
    let yaml = format!(
        "mixed-port: {}\nrule-providers:\n  classical:\n    type: file\n    behavior: classical\n    format: yaml\n    path: providers/classical.yaml\nrules: ['RULE-SET,classical,REJECT', 'MATCH,DIRECT']\n",
        free_port()
    );
    let error = start_error(&yaml, dir.clone());
    assert!(error.contains("classical") && error.contains("REMATCH-NAME"), "{error}");
    std::fs::remove_dir_all(&dir).unwrap();
}

// ---------------------------------------------------------------------------
// Local HTTP provider server
// ---------------------------------------------------------------------------

struct ServerState {
    requests: usize,
    status: u16,
    body: Vec<u8>,
    next_bodies: std::collections::VecDeque<Vec<u8>>,
    encoding: Option<&'static str>,
    tag: Option<&'static str>,
    conditional_requests: Vec<(String, Option<String>, u16)>,
}

struct TestServer {
    port: u16,
    state: Arc<Mutex<ServerState>>,
}

impl TestServer {
    fn start(body: &str) -> TestServer {
        let listener = TcpListener::bind("127.0.0.1:0").expect("server bind");
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(ServerState {
            requests: 0,
            status: 200,
            body: body.as_bytes().to_vec(),
            next_bodies: Default::default(),
            encoding: None,
            tag: None,
            conditional_requests: Vec::new(),
        }));
        let shared = state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let state = shared.clone();
                std::thread::spawn(move || {
                    let mut request = Vec::new();
                    let mut reader = BufReader::new(&mut stream).take(64 * 1024);
                    let mut line = Vec::new();
                    loop {
                        line.clear();
                        if reader.read_until(b'\n', &mut line).unwrap_or_default() == 0 || line == b"\r\n" { break; }
                        request.extend_from_slice(&line);
                    }
                    let request = String::from_utf8_lossy(&request);
                    let header = |name: &str| request.lines().filter_map(|line| line.split_once(':'))
                        .find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.trim());
                    let (status, body, encoding, tag) = {
                        let mut state = state.lock().unwrap();
                        state.requests += 1;
                        if let Some(body) = state.next_bodies.pop_front() {
                            state.body = body;
                        }
                        let validator = header("if-none-match");
                        let status = if state.status == 200 && state.tag.is_some() && state.tag == validator {
                            304
                        } else { state.status };
                        if state.tag.is_some() {
                            state.conditional_requests.push((header("user-agent").unwrap_or_default().to_owned(), validator.map(str::to_owned), status));
                        }
                        let body = if status == 304 { Vec::new() } else { state.body.clone() };
                        (status, body, state.encoding, state.tag)
                    };
                    let reason = if status == 200 { "OK" } else { "FAIL" };
                    let encoded = encoding.map_or_else(String::new, |value| format!("Content-Encoding: {value}\r\n"));
                    let tag = tag.map_or_else(String::new, |tag| format!("ETag: {tag}\r\n"));
                    let head = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\n{encoded}{tag}Connection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(&body);
                });
            }
        });
        TestServer { port, state }
    }

    fn set(&self, status: u16, body: &str) {
        let mut state = self.state.lock().unwrap();
        state.status = status;
        state.body = body.as_bytes().to_vec();
        state.encoding = None;
        state.tag = None;
    }

    fn set_gzip(&self, compressed: Vec<u8>) {
        let mut state = self.state.lock().unwrap();
        state.status = 200;
        state.body = compressed;
        state.encoding = Some("gzip");
        state.tag = None;
    }

    fn set_etag(&self, body: &str, tag: &'static str) {
        let mut state = self.state.lock().unwrap();
        state.status = 200;
        state.body = body.as_bytes().to_vec();
        state.encoding = None;
        state.tag = Some(tag);
    }

    fn take_conditional_requests(&self) -> Vec<(String, Option<String>, u16)> {
        std::mem::take(&mut self.state.lock().unwrap().conditional_requests)
    }
}

fn gzip_bytes(body: &[u8]) -> Vec<u8> {
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(body).unwrap();
    gzip.finish().unwrap()
}

#[test]
fn unavailable_or_corrupt_provider_uses_the_configured_startup_payload() {
    let server = TestServer::start("");
    for (file, unavailable, cache) in [(true, false, true), (false, true, true), (false, false, false)] {
        if unavailable {
            server.set(503, "");
        } else {
            server.set_gzip(gzip_bytes(b"\xff"));
        }
        let directory = temp_dir("provider-startup-payload");
        let source = |path| {
            if cache {
                std::fs::write(directory.join(path), b"\xff").unwrap();
            }
            if file {
                format!("type: file, path: {path}")
            } else {
                format!("type: http, url: http://127.0.0.1:{}/{path}, path: {path}, interval: 3600", server.port)
            }
        };
        let rules = source("rules.yaml");
        let nodes = source("nodes.yaml");
        let yaml = format!(r#"
mixed-port: 0
rule-providers:
  remote: {{{rules}, behavior: domain, payload: [fallback.example]}}
proxy-providers:
  sub: {{{nodes}, payload: [{{name: fallback, type: socks5, server: 127.0.0.1, port: 1080}}]}}
rules: ['RULE-SET,remote,REJECT', 'MATCH,DIRECT']
"#);
        let loaded = billow_kernel::load_config(&yaml, "test.yaml").unwrap();
        Kernel::check_config(&loaded, None, directory.clone(), Limits::default()).unwrap();
        let kernel = start_with_base(&yaml, None, directory.clone());
        assert!(kernel.reload(&yaml).is_err());
        assert_eq!(domain_eval(&kernel, "fallback.example"), Action::Reject);
        assert_eq!(kernel.providers().proxy_provider("sub").unwrap().snapshot().proxies[0].name, "fallback");
        drop(kernel);
        for path in ["rules.yaml", "nodes.yaml"] {
            assert_eq!(std::fs::read(directory.join(path)).ok().as_deref(), cache.then_some(b"\xff".as_slice()));
        }
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[test]
fn http_gzip_rule_provider_update_preserves_cache_on_invalid_or_oversized_body() {
    let server = TestServer::start("");
    let first = b"payload:\n  - +.first.example\n";
    let second = b"payload:\n  - +.second.example\n";
    let limit = second.len();
    let compressed_first = gzip_bytes(first);
    assert!(compressed_first.len() > limit);
    server.set_gzip(compressed_first);
    let directory = temp_dir("gzip-rule-provider");
    let yaml = format!(
        "mixed-port: {}\nrule-providers:\n  remote:\n    type: http\n    behavior: domain\n    format: yaml\n    url: http://127.0.0.1:{}/rules.yaml\n    path: rules.yaml\n    header: {{Accept-Encoding: [gzip]}}\n    size-limit: {limit}\nrules: ['RULE-SET,remote,REJECT', 'MATCH,DIRECT']\n",
        free_port(), server.port,
    );
    let kernel = start_with_base(&yaml, None, directory.clone());
    assert_eq!(domain_eval(&kernel, "a.first.example"), Action::Reject);
    assert_eq!(std::fs::read(directory.join("rules.yaml")).unwrap(), first);

    let compressed = gzip_bytes(second);
    assert!(compressed.len() > limit);
    server.set_gzip(compressed.clone());
    let updated = kernel.update_rule_provider("remote").expect("gzip rule update");
    assert_eq!(domain_eval(&kernel, "a.second.example"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "a.first.example"), Action::Direct);
    let oversized = [b"# an extra comment\n".as_slice(), second.as_slice()].concat();
    let oversized_decoded = gzip_bytes(&oversized);
    let mut corrupt = compressed.clone();
    corrupt[compressed.len() - 8] ^= 0xff;
    let truncated = compressed[..compressed.len() - 1].to_vec();
    let exceeds_limit = format!("above size-limit {limit}");
    for (body, reason) in [
        (corrupt, "decode provider gzip body"),
        (truncated, "decode provider gzip body"),
        (oversized_decoded, exceeds_limit.as_str()),
    ] {
        server.set_gzip(body);
        let error = kernel.update_rule_provider("remote").expect_err("gzip update must fail");
        assert!(error.to_string().contains(reason), "{error}");
        assert_eq!(kernel.providers().rule_provider("remote").unwrap().snapshot().generation, updated.generation);
        assert_eq!(domain_eval(&kernel, "a.second.example"), Action::Reject);
        assert_eq!(std::fs::read(directory.join("rules.yaml")).unwrap(), second);
    }
    drop(kernel);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn http_gzip_proxy_provider_load_and_update_keep_the_last_valid_snapshot() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use billow_kernel::proxies::Protocol;

    let server = TestServer::start("");
    let body = |name| format!("proxies:\n  - {{name: {name}, type: socks5, server: 127.0.0.1, port: 1080}}\n");
    server.set_gzip(gzip_bytes(body("first").as_bytes()));
    let directory = temp_dir("gzip-proxy-provider");
    let yaml = format!(
        "mixed-port: 0\nproxy-providers:\n  sub:\n    type: http\n    url: http://127.0.0.1:{}/nodes.yaml\n    path: nodes.yaml\nrules: ['MATCH,DIRECT']\n",
        server.port,
    );
    let kernel = start_with_base(&yaml, None, directory.clone());
    let providers = kernel.providers();
    let slot = providers.proxy_provider("sub").unwrap();
    assert_eq!(slot.snapshot().proxies[0].name, "first");
    let plain = "\u{feff}# Provider export\r\nss://aes-256-gcm:fixture@127.0.0.1:8388/?uot=1#second\r\n";
    server.set_gzip(gzip_bytes(plain.as_bytes()));
    kernel.update_proxy_provider("sub").expect("plain link update");
    let snapshot = slot.snapshot();
    let Protocol::Shadowsocks(second) = &snapshot.proxies[0].protocol else {
        panic!("expected Shadowsocks link");
    };
    assert_eq!(snapshot.proxies[0].name, "second");
    assert!(second.udp_over_tcp);

    let encoded = STANDARD.encode(concat!(
        "socks5h://127.0.0.1:1080#third\n",
        "ss://malformed\n",
        "socks5://127.0.0.1:1081#third\n",
        "tuic://fixture@127.0.0.1:443#token\n",
        "hysteria://127.0.0.1:443?auth=fixture&up=30&down=80#legacy\n",
        "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:443?security=reality&sni=cover.test&pbk=BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc&support-x25519mlkem768=TRUE#reality\n",
        "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:443?security=reality&sni=cover.test&pbk=BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc&pqv=verify-key#unsupported\n",
        "anytls://fixture@127.0.0.1:443?disable-reuse=1&client-metadata=Fixture%20Client#anytls\n",
    ));
    server.set_gzip(gzip_bytes(encoded.as_bytes()));
    let updated = kernel.update_proxy_provider("sub").expect("Base64 link update");
    let snapshot = slot.snapshot();
    let names: Vec<_> = snapshot.proxies.iter().map(|proxy| proxy.name.as_str()).collect();
    assert_eq!(names, ["third", "third-01", "token", "legacy", "reality", "anytls"]);
    assert!(matches!(snapshot.proxies[2].protocol, Protocol::Tuic(_)));
    assert!(matches!(snapshot.proxies[3].protocol, Protocol::Hysteria(_)));
    let Protocol::Vless(reality) = &snapshot.proxies[4].protocol else {
        panic!("expected VLESS Reality link");
    };
    assert!(reality.reality.as_ref().unwrap().support_x25519mlkem768);
    let Protocol::Anytls(anytls) = &snapshot.proxies[5].protocol else {
        panic!("expected AnyTLS link");
    };
    assert!(anytls.disable_reuse);
    assert_eq!(anytls.client_metadata.as_deref(), Some("Fixture Client"));
    // A manual HTTP refresh with an identical 200 body reuses the snapshot,
    // including when it needs to repair a missing cache file.
    let cache = directory.join("nodes.yaml");
    assert_eq!(kernel.update_proxy_provider("sub").unwrap().generation, updated.generation);
    std::fs::remove_file(&cache).unwrap();
    assert_eq!(kernel.update_proxy_provider("sub").unwrap().generation, updated.generation);
    assert!(Arc::ptr_eq(&slot.snapshot(), &snapshot));
    assert_eq!(std::fs::read(&cache).unwrap(), encoded.as_bytes());
    for invalid in [
        gzip_bytes(b"ss://invalid\n"),
        gzip_bytes(b"vless://invalid-uuid@127.0.0.1:443#bad\n"),
        b"invalid gzip".to_vec(),
    ] {
        server.set_gzip(invalid);
        assert!(kernel.update_proxy_provider("sub").is_err());
    }
    assert_eq!(slot.snapshot().generation, updated.generation);
    assert_eq!(slot.snapshot().proxies[0].name, "third");
    assert_eq!(std::fs::read(directory.join("nodes.yaml")).unwrap(), encoded.as_bytes());
    drop(kernel);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn provider_download_uses_the_live_group_for_startup_and_updates() {
    verify_provider_download_route(false);
    verify_provider_download_route(true);
}

fn verify_provider_download_route(named: bool) {
    fn read_head(stream: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut byte = [0; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).unwrap();
            buf.push(byte[0]);
        }
        String::from_utf8(buf).unwrap()
    }

    let dir = temp_dir("provider-route");
    let (tx, requests) = std::sync::mpsc::channel();
    let (closed, stalled) = std::sync::mpsc::channel();
    let listeners = ["a", "b"].map(|name| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let tx = tx.clone();
        let closed = closed.clone();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().map_while(Result::ok) {
                stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let tunnel = read_head(&mut stream);
                assert!(tunnel.starts_with("CONNECT subscription.invalid:80 HTTP/1.1\r\n"), "{tunnel}");
                stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").unwrap();
                let request = read_head(&mut stream);
                let line = request.lines().next().unwrap();
                let agent = request.lines().filter_map(|line| line.split_once(':'))
                    .filter(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
                    .map(|(_, value)| value.trim()).collect::<Vec<_>>();
                let validator = request.lines().filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("if-none-match"))
                    .map(|(_, value)| value.trim());
                if line == "GET /nodes HTTP/1.1" {
                    assert_eq!(agent, ["node-client"], "{request}");
                    assert!(validator.is_none(), "a validator belongs to the final URL");
                    stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: /node-list\r\nContent-Length: 0\r\n\r\n").unwrap();
                    continue;
                }
                if line == "GET /stall HTTP/1.1" {
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\npartial").unwrap();
                    tx.send((name, line.to_owned())).unwrap();
                    let ended = match stream.read(&mut [0]) {
                        Ok(0) => true,
                        Err(error) => error.kind() == std::io::ErrorKind::ConnectionReset,
                        _ => false,
                    };
                    closed.send(ended).unwrap();
                    continue;
                }
                let response = match line {
                    "GET /rules HTTP/1.1" => {
                        assert_eq!(agent, ["route-agent"], "{request}");
                        format!("payload: ['{name}.example']\n")
                    }
                    "GET /node-list HTTP/1.1" => {
                        assert_eq!(agent, ["node-client"], "{request}");
                        format!("socks5://127.0.0.1:1080#{name}\n")
                    }
                    _ => panic!("unexpected provider request {line}"),
                };
                let tag = format!("\"{name}\"");
                if validator == Some(tag.as_str()) {
                    write!(stream, "HTTP/1.1 304 Not Modified\r\nETag: {tag}\r\n\r\n").unwrap();
                } else {
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {tag}\r\n\r\n{response}", response.len()).unwrap();
                }
                if tx.send((name, line.to_owned())).is_err() { break; }
            }
        });
        port
    });
    let [a, b] = listeners;
    let route = if named { ", proxy: Download" } else { "" };
    let inner = if named { "REJECT" } else { "Download" };
    let yaml = format!(r#"
mixed-port: 0
global-ua: route-agent
proxies:
  - {{name: RouteA, type: http, server: 127.0.0.1, port: {a}}}
  - {{name: RouteB, type: http, server: 127.0.0.1, port: {b}}}
proxy-groups:
  - {{name: Download, type: select, proxies: [RouteA, RouteB, REJECT]}}
rule-providers:
  remote: {{type: http, url: 'http://subscription.invalid/rules', path: rules.yaml{route}, interval: 1, behavior: domain}}
proxy-providers:
  sub: {{type: http, url: 'http://subscription.invalid/nodes', path: nodes.yaml{route}, header: {{'user-agent': [node-client]}}}}
rules: ['IN-TYPE,INNER,{inner}', 'RULE-SET,remote,REJECT', 'MATCH,DIRECT']
"#);
    let loaded = billow_kernel::load_config(&yaml, "routed.yaml").unwrap();
    Kernel::check_config(&loaded, None, dir.clone(), Limits::default()).unwrap();
    assert!(requests.try_recv().is_err(), "preflight must stay offline");
    assert!(!dir.join("nodes.yaml").exists());

    let options = KernelOptions { cache_dir: Some(dir.clone()), ..KernelOptions::default() };
    let (kernel, _) = Kernel::start_with_options(&loaded, None, dir.clone(), Limits::default(), &options).unwrap();
    let mut initial = [requests.recv_timeout(Duration::from_secs(5)).unwrap(), requests.recv_timeout(Duration::from_secs(5)).unwrap()];
    initial.sort();
    assert_eq!(initial, [("a", "GET /node-list HTTP/1.1".into()), ("a", "GET /rules HTTP/1.1".into())]);
    let providers = kernel.providers();
    let nodes = providers.proxy_provider("sub").unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(4);
    while nodes.snapshot().proxies.first().is_none_or(|node| node.name != "a")
        || domain_eval(&kernel, "a.example") != Action::Reject
    {
        assert!(std::time::Instant::now() < until, "initial provider data not published");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(nodes.snapshot().proxies[0].name, "a");
    let local = nodes.snapshot();
    assert_eq!(kernel.update_proxy_provider("sub").unwrap().generation, local.generation);
    assert!(Arc::ptr_eq(&local, &nodes.snapshot()));

    kernel.select_group("Download", "RouteB").unwrap();
    kernel.update_proxy_provider("sub").unwrap();
    assert_eq!(nodes.snapshot().proxies[0].name, "b");
    let mut routed = vec![requests.recv_timeout(Duration::from_secs(5)).unwrap()];
    while !routed.iter().any(|request| request.0 == "b" && request.1 == "GET /rules HTTP/1.1") {
        routed.push(requests.recv_timeout(Duration::from_secs(5)).unwrap());
        assert!(routed.len() < 8, "{routed:?}");
    }
    let until = std::time::Instant::now() + Duration::from_secs(4);
    while domain_eval(&kernel, "b.example") != Action::Reject {
        assert!(std::time::Instant::now() < until, "scheduled rule provider update not published");
        std::thread::sleep(Duration::from_millis(10));
    }
    kernel.select_group("Download", "REJECT").unwrap();
    let generation = nodes.snapshot().generation;
    let rejected = kernel.update_proxy_provider("sub").unwrap_err().to_string();
    assert!(rejected.contains("rejected by policy"), "{rejected}");
    assert_eq!(nodes.snapshot().generation, generation);
    assert_eq!(std::fs::read(dir.join("nodes.yaml")).unwrap(), b"socks5://127.0.0.1:1080#b\n");

    if !named {
        kernel.select_group("Download", "RouteB").unwrap();
        let reloaded = yaml.replace("path: nodes.yaml", "path: reloaded-nodes.yaml");
        kernel.reload(&reloaded).unwrap();
        assert_eq!(std::fs::read(dir.join("reloaded-nodes.yaml")).unwrap(), b"socks5://127.0.0.1:1080#b\n");
        drop(kernel);
        std::fs::remove_dir_all(dir).unwrap();
        return;
    }

    let with_stalled_provider = yaml.replace("rules: ['IN-TYPE", concat!(
        "  stalled: {type: http, url: 'http://subscription.invalid/stall', path: stall.yaml, proxy: RouteB}\n",
        "rules: ['IN-TYPE",
    ));
    let wait_for_stall = || loop {
        let (_, request) = requests.recv_timeout(Duration::from_secs(3)).unwrap();
        if request == "GET /stall HTTP/1.1" { break; }
    };
    kernel.reload(&with_stalled_provider).unwrap();
    wait_for_stall();
    kernel.reload(&yaml).unwrap();
    assert!(stalled.recv_timeout(Duration::from_secs(2)).unwrap());
    assert!(!dir.join("stall.yaml").exists());
    assert_eq!(kernel.providers().proxy_provider("sub").unwrap().snapshot().proxies[0].name, "b");
    kernel.reload(&with_stalled_provider).unwrap();
    wait_for_stall();
    drop(kernel);
    assert!(stalled.recv_timeout(Duration::from_secs(2)).unwrap());
    assert!(!dir.join("stall.yaml").exists());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn http_provider_update_replaces_and_failure_keeps_the_old_generation() {
    let server = TestServer::start("payload:\n  - +.first.example\n");
    let yaml = format!(
        r#"
mixed-port: {}
rule-providers:
  remote:
    type: http
    behavior: domain
    format: yaml
    url: http://127.0.0.1:{}/rules.yaml
    interval: 60
rules:
  - RULE-SET,remote,REJECT
  - MATCH,DIRECT
"#,
        free_port(),
        server.port
    );
    let kernel = start(&yaml, None);
    assert_eq!(domain_eval(&kernel, "a.first.example"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "a.second.example"), Action::Direct);
    let first = kernel.providers().rule_provider("remote").unwrap().snapshot().generation;
    assert_eq!(first, 1);

    server.set(200, "payload:\n  - +.second.example\n");
    let update = kernel.update_rule_provider("remote").expect("update succeeds");
    assert_eq!(update.generation, 2);
    assert_eq!(update.entries, 1);
    assert_eq!(domain_eval(&kernel, "a.second.example"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "a.first.example"), Action::Direct);

    // A failing update returns the reason and leaves generation 2 in place.
    server.set(500, "payload:\n  - +.third.example\n");
    let error = kernel.update_rule_provider("remote").expect_err("update must fail");
    assert!(error.to_string().contains("HTTP 500"), "{error}");
    assert_eq!(kernel.providers().rule_provider("remote").unwrap().snapshot().generation, 2);
    assert_eq!(domain_eval(&kernel, "a.second.example"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "a.third.example"), Action::Direct);
}

fn classical_provider_responses(responses: Vec<String>) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        for body in responses {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut request = BufReader::new(&mut stream);
            loop {
                let mut line = String::new();
                assert!(request.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
            }
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    (addr, worker)
}

fn cached_classical_provider(addr: SocketAddr, extra: &str, cache: Option<&str>) -> String {
    let path = cache.map_or_else(String::new, |path| format!("    path: {path}\n"));
    format!(
        "mixed-port: {}\n{extra}rule-providers:\n  remote:\n    type: http\n    behavior: classical\n    format: yaml\n    url: http://{addr}/rules.yaml\n{path}    interval: 3600\nrules: ['IN-TYPE,INNER,DIRECT', 'RULE-SET,remote,DIRECT', 'MATCH,REJECT']\n",
        free_port()
    )
}

fn update_classical_provider(kernel: &Kernel) -> String {
    let addr = kernel.controller_addrs().0.expect("controller listener");
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(
        stream,
        "PUT /providers/rules/remote HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

fn verify_classical_route(kernel: &Kernel, echo: &TcpListener, host: &str, permitted: bool) {
    let port = echo.local_addr().unwrap().port();
    let mut stream = TcpStream::connect(kernel.listen_addr()).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(stream, "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n").unwrap();
    let mut reader = BufReader::new(stream);
    let mut status = String::new();
    assert!(reader.read_line(&mut status).unwrap() > 0);
    if !permitted {
        assert!(status.starts_with("HTTP/1.1 403 "), "{status}");
        return;
    }
    assert!(status.starts_with("HTTP/1.1 200 "), "{status}");
    loop {
        let mut line = String::new();
        assert!(reader.read_line(&mut line).unwrap() > 0);
        if line == "\r\n" {
            break;
        }
    }

    let (mut peer, _) = echo.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    reader.get_mut().write_all(b"ping").unwrap();
    let mut payload = [0; 4];
    peer.read_exact(&mut payload).unwrap();
    assert_eq!(&payload, b"ping");
    peer.write_all(b"pong").unwrap();
    reader.read_exact(&mut payload).unwrap();
    assert_eq!(&payload, b"pong");
}

#[test]
fn http_classical_provider_rejects_bad_update_without_losing_the_offline_route() {
    const FIRST: &str = "payload:\n  - DOMAIN,first.probe.invalid\n";
    const SECOND: &str = "payload:\n  - 'DOMAIN-REGEX,^second(?=\\.probe\\.invalid$)'\n";
    const INVALID: &str = "payload:\n  - MATCH\n";
    let (upstream, upstream_thread) = classical_provider_responses(
        [FIRST, INVALID, SECOND, INVALID].map(str::to_owned).to_vec(),
    );
    let dir = temp_dir("classical-update");
    let cache = dir.join("rules.yaml");
    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let extra = "hosts: {first.probe.invalid: 127.0.0.1, second.probe.invalid: 127.0.0.1}\n";
    let with_controller = format!("{extra}external-controller: 127.0.0.1:{}\n", free_port());
    let mut kernel = start_with_base(
        &cached_classical_provider(upstream, &with_controller, Some("rules.yaml")),
        None,
        dir.clone(),
    );

    assert_eq!(std::fs::read_to_string(&cache).unwrap(), FIRST);
    verify_classical_route(&kernel, &echo, "first.probe.invalid", true);
    verify_classical_route(&kernel, &echo, "second.probe.invalid", false);

    let failed = update_classical_provider(&kernel);
    assert!(failed.starts_with("HTTP/1.1 503 "), "{failed}");
    assert!(failed.contains("MATCH"), "{failed}");
    assert_eq!(std::fs::read_to_string(&cache).unwrap(), FIRST);
    verify_classical_route(&kernel, &echo, "first.probe.invalid", true);

    let succeeded = update_classical_provider(&kernel);
    assert!(succeeded.starts_with("HTTP/1.1 204 "), "{succeeded}");
    assert_eq!(std::fs::read_to_string(&cache).unwrap(), SECOND);
    verify_classical_route(&kernel, &echo, "first.probe.invalid", false);
    verify_classical_route(&kernel, &echo, "second.probe.invalid", true);

    let failed_again = update_classical_provider(&kernel);
    assert!(failed_again.starts_with("HTTP/1.1 503 "), "{failed_again}");
    assert_eq!(std::fs::read_to_string(&cache).unwrap(), SECOND);
    kernel.stop().unwrap();
    upstream_thread.join().unwrap();
    let mut restarted = start_with_base(
        &cached_classical_provider(upstream, extra, Some("rules.yaml")),
        None,
        dir.clone(),
    );
    verify_classical_route(&restarted, &echo, "first.probe.invalid", false);
    verify_classical_route(&restarted, &echo, "second.probe.invalid", true);
    restarted.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(windows)]
#[test]
fn http_classical_provider_rejects_an_unwritable_generated_cache_during_update() {
    use std::os::windows::fs::OpenOptionsExt;

    const FIRST: &str = "payload:\n  - DOMAIN,first.probe.invalid\n";
    const SECOND: &str = "payload:\n  - DOMAIN,second.probe.invalid\n";
    let (upstream, upstream_thread) =
        classical_provider_responses([FIRST, FIRST, SECOND, SECOND].map(str::to_owned).to_vec());
    let dir = temp_dir("classical-generated-cache");
    let cache_dir = dir.join(".billow-provider-cache");
    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let hosts = "hosts: {first.probe.invalid: 127.0.0.1, second.probe.invalid: 127.0.0.1}\n";

    // A file in place of the automatic cache directory prevents creating it.
    // Startup can still use the downloaded rules.
    std::fs::write(&cache_dir, b"fixture blocks cache directory").unwrap();
    let mut startup = start_with_base(&cached_classical_provider(upstream, hosts, None), None, dir.clone());
    verify_classical_route(&startup, &echo, "first.probe.invalid", true);
    startup.stop().unwrap();
    std::fs::remove_file(&cache_dir).unwrap();

    let with_controller = format!("{hosts}external-controller: 127.0.0.1:{}\n", free_port());
    let mut kernel = start_with_base(
        &cached_classical_provider(upstream, &with_controller, None),
        None,
        dir.clone(),
    );
    let mut files = std::fs::read_dir(cache_dir).unwrap();
    let cache = files.next().unwrap().unwrap().path();
    assert!(files.next().is_none());
    assert_eq!(std::fs::read(&cache).unwrap(), FIRST.as_bytes());

    // Deny rename/delete while letting readers verify the original bytes.
    const FILE_SHARE_READ: u32 = 0x1;
    let cache_reader = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&cache)
        .unwrap();
    let failed = update_classical_provider(&kernel);
    assert!(failed.starts_with("HTTP/1.1 503 "), "{failed}");
    assert!(failed.contains("cannot write provider cache"), "{failed}");
    assert_eq!(std::fs::read(&cache).unwrap(), FIRST.as_bytes());
    verify_classical_route(&kernel, &echo, "second.probe.invalid", false);
    verify_classical_route(&kernel, &echo, "first.probe.invalid", true);
    drop(cache_reader);

    let succeeded = update_classical_provider(&kernel);
    assert!(succeeded.starts_with("HTTP/1.1 204 "), "{succeeded}");
    assert_eq!(std::fs::read(&cache).unwrap(), SECOND.as_bytes());
    verify_classical_route(&kernel, &echo, "first.probe.invalid", false);
    verify_classical_route(&kernel, &echo, "second.probe.invalid", true);
    kernel.stop().unwrap();
    upstream_thread.join().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn http_classical_provider_concurrent_updates_publish_the_same_cache_and_route() {
    let responses = (0..=8)
        .map(|index| format!("payload:\n  - DOMAIN,rule-{index}.probe.invalid\n"))
        .collect();
    let (upstream, upstream_thread) = classical_provider_responses(responses);
    let dir = temp_dir("classical-update-race");
    let cache = dir.join("rules.yaml");
    let mut kernel = start_with_base(
        &cached_classical_provider(upstream, "", Some("rules.yaml")),
        None,
        dir.clone(),
    );
    let mut generations = std::thread::scope(|scope| {
        let kernel = &kernel;
        let updates = (0..8)
            .map(|_| scope.spawn(|| kernel.update_rule_provider("remote").unwrap().generation))
            .collect::<Vec<_>>();
        updates.into_iter().map(|update| update.join().unwrap()).collect::<Vec<_>>()
    });
    generations.sort_unstable();
    assert_eq!(generations, (2..=9).collect::<Vec<_>>());
    upstream_thread.join().unwrap();

    let providers = kernel.providers();
    let snapshot = providers.rule_provider("remote").unwrap().snapshot();
    assert_eq!(snapshot.generation, 9);
    let entry = snapshot.payload.entries.first().unwrap();
    assert_eq!(std::fs::read_to_string(&cache).unwrap(), format!("payload:\n  - {entry}\n"));
    let (_, host) = entry.split_once(',').unwrap();
    for index in 0..=8 {
        let candidate = format!("rule-{index}.probe.invalid");
        let expected = if candidate == host { Action::Direct } else { Action::Reject };
        assert_eq!(domain_eval(&kernel, &candidate), expected);
    }
    kernel.stop().unwrap();
    let mut restarted = start_with_base(
        &cached_classical_provider(upstream, "", Some("rules.yaml")),
        None,
        dir.clone(),
    );
    assert_eq!(domain_eval(&restarted, host), Action::Direct);
    restarted.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn concurrent_provider_updates_stamp_unique_generations() {
    // T25 moved provider updates off the single control runtime, so two
    // updates of the same provider can overlap. The generation `+1` must be
    // derived under the write lock; reading the old generation outside it lets
    // both updates claim N+1 and the later swap look unchanged to the group
    // health scheduler that keys off generation changes.
    let server = TestServer::start("payload:\n  - +.first.example\n");
    let dir = temp_dir("provider-generation-race");
    let proxy_payload = |port| format!(
        "proxies:\n  - {{name: only, type: ss, server: 127.0.0.1, port: {port}, cipher: aes-256-gcm, password: p}}\n"
    );
    let proxy_server = TestServer::start(&proxy_payload(8388));
    let yaml = format!(
        r#"
mixed-port: {}
rule-providers:
  remote:
    type: http
    behavior: domain
    format: yaml
    url: http://127.0.0.1:{}/rules.yaml
    interval: 60
proxy-providers:
  sub:
    type: http
    path: proxies.yaml
    url: http://127.0.0.1:{}/proxies.yaml
rules:
  - RULE-SET,remote,REJECT
  - MATCH,DIRECT
"#,
        free_port(),
        server.port,
        proxy_server.port,
    );
    let mut kernel = start_with_base(&yaml, None, dir.clone());
    // Distinct payloads must each publish exactly once. Concurrent identical
    // refreshes now share the existing publication.
    proxy_server.state.lock().unwrap().next_bodies =
        (8389..=8396).map(|port| proxy_payload(port).into_bytes()).collect();
    let (mut rules, mut proxies) = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..8 {
            let kernel = &kernel;
            handles.push((
                true,
                scope.spawn(move || kernel.update_rule_provider("remote").unwrap().generation),
            ));
            handles.push((
                false,
                scope.spawn(move || kernel.update_proxy_provider("sub").unwrap().generation),
            ));
        }
        let mut rules = Vec::new();
        let mut proxies = Vec::new();
        for (is_rule, handle) in handles {
            let generation = handle.join().expect("update thread");
            if is_rule {
                rules.push(generation);
            } else {
                proxies.push(generation);
            }
        }
        (rules, proxies)
    });
    rules.sort_unstable();
    proxies.sort_unstable();
    kernel.stop().expect("stop");
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(
        rules,
        (2..=9).collect::<Vec<_>>(),
        "concurrent rule-provider updates must not repeat a generation"
    );
    assert_eq!(
        proxies,
        (2..=9).collect::<Vec<_>>(),
        "concurrent proxy-provider updates must not repeat a generation"
    );
}

#[test]
fn inline_provider_update_is_a_noop_like_mihomo() {
    let yaml = format!(
        r#"
mixed-port: {}
rule-providers:
  inline:
    type: inline
    behavior: domain
    payload: ['+.inline.example']
rules:
  - RULE-SET,inline,REJECT
  - MATCH,DIRECT
"#,
        free_port()
    );
    let kernel = start(&yaml, None);
    let update = kernel.update_rule_provider("inline").unwrap();
    assert_eq!(update.generation, 1);
    assert!(kernel.update_rule_provider("missing").is_err());
}

#[test]
fn proxy_provider_file_applies_filter_exclude_and_dialer() {
    let dir = temp_dir("proxy-provider");
    std::fs::write(
        dir.join("proxies.yaml"),
        "proxies:\n  - {name: HK-1, type: ss, server: 127.0.0.1, port: 8388, cipher: aes-256-gcm, password: p}\n  - {name: JP-1, type: ss, server: 127.0.0.1, port: 8389, cipher: aes-256-gcm, password: p}\n  - {name: HK-2, type: ssr, server: 127.0.0.1, port: 8390, cipher: aes-256-cfb, password: p, protocol: origin, obfs: plain}\n",
    )
    .unwrap();
    let yaml = format!(
        r#"
mixed-port: {}
proxy-providers:
  sub:
    type: file
    path: proxies.yaml
    filter: '^HK'
    exclude-type: ssr
    dialer-proxy: hop
proxies:
  - {{name: hop, type: socks5, server: 127.0.0.1, port: 1080}}
rules: ['MATCH,DIRECT']
"#,
        free_port(),
    );
    let kernel = start_with_base(&yaml, None, dir.clone());
    let snapshot = kernel.providers().proxy_provider("sub").unwrap().snapshot();
    assert_eq!(snapshot.proxies.len(), 1);
    assert_eq!(snapshot.proxies[0].name, "HK-1");
    assert_eq!(snapshot.proxies[0].dialer_proxy(), Some("hop"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn proxy_provider_override_and_filter_lists_follow_pinned_semantics() {
    use billow_kernel::proxies::{IpVersion, Protocol};

    let dir = temp_dir("proxy-provider-override");
    std::fs::write(
        dir.join("proxies.yaml"),
        r#"proxies:
  - {name: HK-1, type: ss, server: 127.0.0.1, port: 8388, cipher: aes-256-gcm, password: p, dialer-proxy: hop}
  - {name: JP-1, type: ss, server: 127.0.0.1, port: 8389, cipher: aes-256-gcm, password: p}
  - {name: HK-2, type: ssr, server: 127.0.0.1, port: 8390, cipher: aes-256-cfb, password: p, protocol: origin, obfs: plain}
  - {name: HK-3, type: trojan, server: 127.0.0.1, port: 8391, password: p, tfo: false, mptcp: true}
  - {name: US-1, type: hysteria2, server: 127.0.0.1, port: 443, password: p, up: 5, down: 10}
"#,
    )
    .unwrap();
    let yaml = format!(
        r#"
mixed-port: {}
proxy-providers:
  sub:
    type: file
    path: proxies.yaml
    filter: '^HK`^JP'
    exclude-filter: 'JP'
    exclude-type: ss|ssr
    dialer-proxy: hop
    override:
      tfo: true
      mptcp: false
      udp: true
      skip-cert-verify: true
      name-cert-verify: cert.example
      interface-name: fixture
      routing-mark: 16
      ip-version: ipv4
      dialer-proxy: hop
      additional-prefix: '[p] '
      additional-suffix: ' +'
      proxy-name:
        - pattern: '^HK(?=-)'
          target: 'HongKong'
  ss-only:
    type: file
    path: proxies.yaml
    filter: '^JP`^HK-1$`-1$'
    exclude-type: hysteria2
    dialer-proxy: hop
    override:
      udp: true
      udp-over-tcp: true
      dialer-proxy: ''
  rates:
    type: file
    path: proxies.yaml
    filter: '^US'
    override: {{up: '2 Mbps', down: '4 Mbps'}}
proxy-groups:
  - {{name: Best, type: select, use: [ss-only]}}
proxies:
  - {{name: hop, type: socks5, server: 127.0.0.1, port: 1080}}
rules: ['MATCH,DIRECT']
"#,
        free_port()
    );
    let kernel = start_with_base(&yaml, None, dir.clone());
    // `exclude-type: ss|ssr` drops both ss entries; the trojan remains and
    // receives the name/udp/TLS/dialer overrides.
    let snapshot = kernel.providers().proxy_provider("sub").unwrap().snapshot();
    assert_eq!(snapshot.proxies.len(), 1);
    let trojan = &snapshot.proxies[0];
    assert_eq!(trojan.name, "[p] HongKong-3 +");
    assert_eq!(trojan.dialer_proxy(), Some("hop"));
    assert!(trojan.dialer.tfo);
    assert!(!trojan.dialer.mptcp);
    assert_eq!(trojan.dialer.interface_name.as_deref(), Some("fixture"));
    assert_eq!(trojan.dialer.routing_mark, 16);
    assert_eq!(trojan.dialer.ip_version, IpVersion::V4Only);
    let Protocol::Trojan(trojan_out) = &trojan.protocol else {
        panic!("expected trojan");
    };
    assert!(trojan_out.udp);
    assert!(trojan_out.tls_settings.skip_cert_verify);
    assert_eq!(trojan_out.tls_settings.name_cert_verify.as_deref(), Some("cert.example"));

    let ss = kernel.providers().proxy_provider("ss-only").unwrap().snapshot();
    assert_eq!(ss.proxies.iter().map(|proxy| proxy.name.as_str()).collect::<Vec<_>>(), ["JP-1", "HK-1"]);
    assert_eq!(kernel.group_statuses().into_iter().find(|group| group.name == "Best").unwrap().now, "JP-1");
    for proxy in &ss.proxies {
        assert_eq!(proxy.dialer_proxy(), None);
        let Protocol::Shadowsocks(ss_out) = &proxy.protocol else { panic!("expected ss") };
        assert!(ss_out.udp && ss_out.udp_over_tcp);
    }
    let rates = kernel.providers().proxy_provider("rates").unwrap().snapshot();
    let Protocol::Hysteria2(outbound) = &rates.proxies[0].protocol else { panic!("expected hysteria2") };
    assert_eq!((outbound.send_bps, outbound.receive_bps), (250_000, 500_000));

    std::fs::remove_dir_all(&dir).unwrap();
}

// ---------------------------------------------------------------------------
// GEO data fixtures (protobuf .dat)
// ---------------------------------------------------------------------------

fn varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

fn field_bytes(field: u64, bytes: &[u8]) -> Vec<u8> {
    let mut out = varint((field << 3) | 2);
    out.extend(varint(bytes.len() as u64));
    out.extend(bytes);
    out
}

fn field_varint(field: u64, value: u64) -> Vec<u8> {
    let mut out = varint(field << 3);
    out.extend(varint(value));
    out
}

fn geosite_dat() -> Vec<u8> {
    // GeoSiteList { entry: GeoSite { country_code: "test", domain: [
    //   {type: Domain(2), value: "example.test"},
    //   {type: Full(3), value: "only.test"},
    //   {type: Plain(0), value: "keyword"},
    //   {type: Full(3), value: "attr.test", attribute: [{key: "ads"}]},
    // ] } }
    let mut attr = Vec::new();
    attr.extend(field_bytes(1, b"ads"));
    let mut domains = Vec::new();
    let mut domain = field_varint(1, 2);
    domain.extend(field_bytes(2, b"example.test"));
    domains.extend(field_bytes(2, &domain));
    let mut domain = field_varint(1, 3);
    domain.extend(field_bytes(2, b"only.test"));
    domains.extend(field_bytes(2, &domain));
    let mut domain = field_varint(1, 0);
    domain.extend(field_bytes(2, b"keyword"));
    domains.extend(field_bytes(2, &domain));
    let mut domain = field_varint(1, 3);
    domain.extend(field_bytes(2, b"attr.test"));
    domain.extend(field_bytes(3, &attr));
    domains.extend(field_bytes(2, &domain));
    let mut site = field_bytes(1, b"test");
    site.extend(domains);
    let mut list = field_bytes(1, &site);
    list.shrink_to_fit();
    list
}

fn geoip_dat() -> Vec<u8> {
    // GeoIPList { entry: GeoIP { country_code: "zz", cidr: [
    //   {ip: 10.0.0.0, prefix: 8}, {ip: 2001:db8::, prefix: 32} ] } }
    let mut cidrs = Vec::new();
    let mut cidr = field_bytes(1, &[10, 0, 0, 0]);
    cidr.extend(field_varint(2, 8));
    cidrs.extend(field_bytes(2, &cidr));
    let mut cidr = field_bytes(1, &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    cidr.extend(field_varint(2, 32));
    cidrs.extend(field_bytes(2, &cidr));
    let mut cidr = field_bytes(1, &[127, 0, 0, 1]);
    cidr.extend(field_varint(2, 32));
    cidrs.extend(field_bytes(2, &cidr));
    let mut entry = field_bytes(1, b"zz");
    entry.extend(cidrs);
    field_bytes(1, &entry)
}

#[test]
fn geosite_and_geoip_dat_rules_match_the_pinned_forms() {
    let dir = temp_dir("geodata");
    std::fs::write(dir.join("GeoSite.dat"), geosite_dat()).unwrap();
    std::fs::write(dir.join("GeoIP.dat"), geoip_dat()).unwrap();
    let yaml = format!(
        r#"
mixed-port: {}
geodata-mode: true
rules:
  - GEOSITE,test@ads,DIRECT
  - GEOSITE,test,REJECT
  - GEOIP,zz,REJECT
  - GEOIP,lan,DIRECT
  - MATCH,DIRECT
"#,
        free_port()
    );
    let kernel = start(&yaml, Some(dir.clone()));
    assert_eq!(domain_eval(&kernel, "a.example.test"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "example.test"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "only.test"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "child.only.test"), Action::Direct);
    assert_eq!(domain_eval(&kernel, "attr.test"), Action::Direct);
    assert_eq!(domain_eval(&kernel, "notexample.test"), Action::Direct);
    assert_eq!(domain_eval(&kernel, "keyword.example"), Action::Reject);
    assert_eq!(ip_eval(&kernel, "10.9.8.7"), Action::Reject);
    assert_eq!(ip_eval(&kernel, "2001:db8::1"), Action::Reject);
    assert_eq!(ip_eval(&kernel, "192.168.1.1"), Action::Direct);

    // Source variants inspect the client address, not the destination.
    let source_yaml = format!(
        r#"
mixed-port: {}
geodata-mode: true
rule-providers:
  loopback:
    type: inline
    behavior: ipcidr
    payload: ['127.0.0.1/32']
rules:
  - SRC-GEOIP,zz,REJECT
  - RULE-SET,loopback,REJECT,src
  - MATCH,DIRECT
"#,
        free_port()
    );
    let source_kernel = start(&source_yaml, Some(dir.clone()));
    let from_loopback = Target::new("a.example", None).with_source("127.0.0.1".parse().unwrap(), 1000);
    let from_private = Target::new("a.example", None).with_source("172.16.0.1".parse().unwrap(), 1000);
    assert_eq!(eval(&source_kernel, &from_loopback), Action::Reject);
    assert_eq!(eval(&source_kernel, &from_private), Action::Direct);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn geo_repair_commits_validated_files_only_after_successful_start_or_reload() {
    let dir = temp_dir("geo-repair");
    let site = dir.join("geosite.dat");
    std::fs::write(&site, b"damaged").unwrap();
    let sites = TestServer::start("");
    sites.set_gzip(gzip_bytes(&geosite_dat()));
    let countries = TestServer::start("invalid");
    let yaml = format!("mixed-port: {}\ngeodata-mode: true\ngeox-url: {{geosite: http://127.0.0.1:{}/sites, geoip: http://127.0.0.1:{}/ip}}\nrules: ['GEOSITE,test,REJECT','GEOIP,zz,REJECT','MATCH,DIRECT']\n",
        free_port(), sites.port, countries.port);
    let loaded = billow_kernel::load_config(&yaml, "test").unwrap();
    let start = || Kernel::start_with_dir(&loaded, Some(dir.clone()), dir.clone(), Limits::default());
    assert!(start().is_err());
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    assert_eq!(std::fs::read(&site).unwrap(), b"damaged");

    countries.set_gzip(gzip_bytes(&geoip_dat()));
    let requests = || (sites.state.lock().unwrap().requests, countries.state.lock().unwrap().requests);
    let before = requests();
    assert!(Kernel::check_config(&loaded, Some(dir.clone()), dir.clone(), Limits::default()).is_err());
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    assert_eq!(requests(), before);
    let (mut kernel, _) = start().unwrap();
    assert_eq!(domain_eval(&kernel, "only.test"), Action::Reject);
    assert_eq!(ip_eval(&kernel, "10.1.2.3"), Action::Reject);
    assert_eq!(std::fs::read(&site).unwrap(), geosite_dat());
    let geoip = dir.join("GeoIP.dat");
    assert_eq!(std::fs::read(&geoip).unwrap(), geoip_dat());

    std::fs::remove_file(&geoip).unwrap();
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let blocked = format!("{yaml}port: {}\n", occupied.local_addr().unwrap().port());
    assert!(kernel.reload(&blocked).is_err());
    assert!(!geoip.exists());
    assert_eq!(domain_eval(&kernel, "only.test"), Action::Reject);
    kernel.reload(&yaml).unwrap();
    assert_eq!(std::fs::read(&geoip).unwrap(), geoip_dat());
    let mut updated_site = geosite_dat();
    let name = updated_site.windows(b"only.test".len()).position(|field| field == b"only.test").unwrap();
    updated_site[name..name + b"only.test".len()].copy_from_slice(b"next.test");
    std::fs::write(&site, &updated_site).unwrap();
    let mut updated_country = geoip_dat();
    let address = updated_country.windows(4).position(|field| field == [10, 0, 0, 0]).unwrap();
    updated_country[address] = 11;
    std::fs::write(&geoip, &updated_country).unwrap();
    let before = requests();
    kernel.reload(&yaml).unwrap();
    assert_eq!(requests(), before, "valid local replacements require no network");
    assert_eq!(domain_eval(&kernel, "next.test"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "only.test"), Action::Direct);
    assert_eq!(ip_eval(&kernel, "11.1.2.3"), Action::Reject);
    assert_eq!(ip_eval(&kernel, "10.1.2.3"), Action::Direct);
    sites.set(503, "");
    updated_site[0] = 0x0f; // Invalid protobuf wire type, with unchanged file length.
    std::fs::write(&site, &updated_site).unwrap();
    assert!(kernel.reload(&yaml).is_err());
    assert_eq!(domain_eval(&kernel, "next.test"), Action::Reject);
    assert_eq!(ip_eval(&kernel, "11.1.2.3"), Action::Reject);
    std::fs::write(&site, geosite_dat()).unwrap();
    drop(kernel);
    // An offline restart reuses both validated files.
    countries.set(503, "");
    sites.set(503, "");
    let before = requests();
    drop(start().unwrap());
    assert_eq!(requests(), before);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn provider_publishes_new_geo_dependencies_with_the_rules_and_cache() {
    let dir = temp_dir("provider-geo-dependencies");
    let old_site = "key: pinned\ntags:\n  - name: all\n    rules:\n      - domain: [pinned.example]\n";
    let old_payload = "payload: ['DOMAIN,old.example']\n";
    let new_payload = "payload: ['GEOSITE,test', 'AND,((NETWORK,TCP),(GEOIP,zz,no-resolve))']\n";
    std::fs::write(dir.join("pinned.yaml"), old_site).unwrap();
    std::fs::write(dir.join("rules.yaml"), old_payload).unwrap();
    let rules = TestServer::start(new_payload);
    let site = TestServer::start("");
    let country = TestServer::start("damaged database");
    let mut site_database = geosite_dat();
    let mut later = field_bytes(1, b"later");
    let mut domain = field_varint(1, 3);
    domain.extend(field_bytes(2, b"later.example"));
    later.extend(field_bytes(2, &domain));
    site_database.extend(field_bytes(1, &later));
    site.set_gzip(gzip_bytes(&site_database));
    let mut country_database = geoip_dat();
    let mut later_country = field_bytes(1, b"later");
    let mut cidr = field_bytes(1, &[203, 0, 113, 0]);
    cidr.extend(field_varint(2, 24));
    later_country.extend(field_bytes(2, &cidr));
    country_database.extend(field_bytes(1, &later_country));
    let yaml = format!(r#"
mixed-port: 0
geodata-mode: true
geox-url:
  geosite: http://127.0.0.1:{}/site
  geoip: http://127.0.0.1:{}/country
rule-providers:
  remote:
    type: http
    url: http://127.0.0.1:{}/rules
    path: rules.yaml
    proxy: DIRECT
    behavior: classical
rules: ['GEOSITE,pinned,REJECT', 'RULE-SET,remote,REJECT', 'MATCH,DIRECT']
"#, site.port, country.port, rules.port);
    let kernel = start_with_base(&yaml, Some(dir.clone()), dir.clone());
    assert_eq!(domain_eval(&kernel, "pinned.example"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "old.example"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "child.example.test"), Action::Direct);

    let slot = kernel.providers().rule_provider("remote").unwrap().clone();
    let before = slot.snapshot();
    let unchanged = || {
        assert!(Arc::ptr_eq(&slot.snapshot(), &before));
        assert_eq!(std::fs::read_to_string(dir.join("rules.yaml")).unwrap(), old_payload);
        assert!(!dir.join("GeoSite.dat").exists());
        assert!(!dir.join("GeoIP.dat").exists());
        assert_eq!(domain_eval(&kernel, "old.example"), Action::Reject);
    };
    let error = kernel.update_rule_provider("remote").unwrap_err().to_string();
    assert!(error.contains("invalid replacement") && error.contains("GeoIP.dat"), "{error}");
    unchanged();

    country.set_gzip(gzip_bytes(&country_database));
    rules.set(200, "payload: ['GEOSITE,test', 'GEOIP,zz', 'RULE-SET,remote']\n");
    let error = kernel.update_rule_provider("remote").unwrap_err().to_string();
    assert!(error.contains("circular reference"), "{error}");
    unchanged();

    std::fs::remove_file(dir.join("pinned.yaml")).unwrap();
    rules.set(200, new_payload);
    let error = kernel.update_rule_provider("remote").unwrap_err().to_string();
    assert!(error.contains("invalid replacement") && error.contains("pinned"), "{error}");
    unchanged();

    // Adding a new database must not replace an already bound selector.
    let updated_site = old_site.replace("pinned.example", "changed.example");
    std::fs::write(dir.join("pinned.yaml"), updated_site).unwrap();
    rules.set(200, new_payload);
    let updated = kernel.update_rule_provider("remote").unwrap();
    assert_eq!(updated.generation, before.generation + 1);
    assert_eq!(domain_eval(&kernel, "pinned.example"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "changed.example"), Action::Direct);
    assert_eq!(domain_eval(&kernel, "child.example.test"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "old.example"), Action::Direct);
    let tcp_v4 = Target::new("10.1.2.3", None).with_network(NetworkKind::Tcp);
    let tcp_v6 = Target::new("2001:db8::1", None).with_network(NetworkKind::Tcp);
    assert_eq!(eval(&kernel, &tcp_v4), Action::Reject);
    assert_eq!(eval(&kernel, &tcp_v6), Action::Reject);
    assert_eq!(eval(&kernel, &tcp_v4.with_network(NetworkKind::Udp)), Action::Direct);
    assert_eq!(std::fs::read(dir.join("GeoSite.dat")).unwrap(), site_database);
    assert_eq!(std::fs::read(dir.join("GeoIP.dat")).unwrap(), country_database);
    assert_eq!(std::fs::read_to_string(dir.join("rules.yaml")).unwrap(), new_payload);
    drop(kernel);
    std::fs::write(dir.join("pinned.yaml"), old_site).unwrap();
    let restarted = start_with_base(&yaml, Some(dir.clone()), dir.clone());
    assert_eq!(domain_eval(&restarted, "pinned.example"), Action::Reject);
    assert_eq!(domain_eval(&restarted, "child.example.test"), Action::Reject);
    assert_eq!(eval(&restarted, &tcp_v6), Action::Reject);
    assert_eq!(domain_eval(&restarted, "later.example"), Action::Direct);
    let later_ip = Target::new("203.0.113.1", None).with_network(NetworkKind::Tcp);
    assert_eq!(eval(&restarted, &later_ip), Action::Direct);
    site.set(503, "no replacement needed");
    country.set(503, "no replacement needed");
    rules.set(200, "payload: ['GEOSITE,test', 'GEOSITE,later', 'GEOIP,zz,no-resolve', 'GEOIP,later,no-resolve']\n");
    restarted.update_rule_provider("remote").unwrap();
    assert_eq!(domain_eval(&restarted, "later.example"), Action::Reject);
    assert_eq!(domain_eval(&restarted, "pinned.example"), Action::Reject);
    assert_eq!(domain_eval(&restarted, "child.example.test"), Action::Reject);
    assert_eq!(eval(&restarted, &tcp_v6), Action::Reject);
    assert_eq!(eval(&restarted, &later_ip), Action::Reject);
    drop(restarted);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
#[ignore = "requires unpacked Country.mmdb and ASN.mmdb in BILLOW_MMDB_DIR"]
fn downloaded_country_and_asn_route_from_committed_files() {
    let packaged = PathBuf::from(std::env::var_os("BILLOW_MMDB_DIR").unwrap());
    let directory = temp_dir("geo-mmdb-repair");
    let country_bytes = std::fs::read(packaged.join("Country.mmdb")).unwrap();
    let asn_bytes = std::fs::read(packaged.join("ASN.mmdb")).unwrap();
    let country = TestServer::start("");
    let asn = TestServer::start("");
    country.set_gzip(gzip_bytes(&country_bytes));
    asn.set_gzip(gzip_bytes(&asn_bytes));
    let alias = directory.join("geoip.metadb");
    std::fs::write(&alias, b"broken").unwrap();
    let yaml = format!("mixed-port: {}\ngeox-url: {{mmdb: http://127.0.0.1:{}/country, asn: http://127.0.0.1:{}/asn}}\nrules: ['IP-ASN,13335,REJECT,no-resolve','GEOIP,CN,REJECT,no-resolve','MATCH,DIRECT']",
        free_port(), country.port, asn.port);
    let kernel = start(&yaml, Some(directory.clone()));
    for ip in ["1.1.1.1", "223.5.5.5"] {
        assert_eq!(ip_eval(&kernel, ip), Action::Reject);
    }
    assert_eq!(ip_eval(&kernel, "127.0.0.1"), Action::Direct);
    assert_eq!(std::fs::read(&alias).unwrap(), country_bytes);
    assert!(!directory.join("Country.mmdb").exists());
    assert_eq!(std::fs::read(directory.join("ASN.mmdb")).unwrap(), asn_bytes);
    drop(kernel);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn geosite_requires_a_database_directory_and_missing_keys_fail() {
    let error = Kernel::start_from_yaml(&one_rule("GEOSITE,test,REJECT"), None, Limits::default())
        .err()
        .expect("must fail");
    assert!(error.to_string().contains("geosite-dir"), "{error}");

    let dir = temp_dir("geodata-missing");
    std::fs::write(dir.join("GeoSite.dat"), geosite_dat()).unwrap();
    let error = Kernel::start_from_yaml(&one_rule("GEOSITE,absent,REJECT"), Some(dir.clone()), Limits::default())
        .err()
        .expect("must fail");
    assert!(error.to_string().contains("absent"), "{error}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
#[ignore = "needs decompressed Country.mmdb and ASN.mmdb; run with BILLOW_MMDB_DIR"]
fn real_mmdb_reads_the_bundled_geodata() {
    let dir = std::env::var("BILLOW_MMDB_DIR").expect("BILLOW_MMDB_DIR");
    let country = billow_kernel::geodata::Mmdb::open(&PathBuf::from(&dir).join("Country.mmdb"))
        .expect("Country.mmdb");
    let codes = country.country_codes("1.1.1.1".parse().unwrap());
    assert!(codes.iter().any(|code| code == "au"), "{codes:?}");
    assert!(country.country_codes("223.5.5.5".parse().unwrap()).iter().any(|code| code == "cn"));
    let asn = billow_kernel::geodata::Mmdb::open(&PathBuf::from(&dir).join("ASN.mmdb"))
        .expect("ASN.mmdb");
    assert_eq!(asn.asn("1.1.1.1".parse().unwrap()).0, "13335");
}

#[test]
fn provider_reference_cycles_are_rejected_before_listening() {
    let yaml = format!(
        r#"
mixed-port: {}
rule-providers:
  a:
    type: inline
    behavior: classical
    payload: ['RULE-SET,b']
  b:
    type: inline
    behavior: classical
    payload: ['RULE-SET,a']
rules:
  - RULE-SET,a,REJECT
  - MATCH,DIRECT
"#,
        free_port()
    );
    let error = Kernel::start_from_yaml(&yaml, None, Limits::default())
        .err()
        .expect("cycle must fail");
    assert!(error.to_string().contains("circular"), "{error}");
}

/// The shape Billow's `profile.rs` hands the Rust engine with
/// `tun_enable: false`, replayed from `kernel_yaml_for`: `prepare_named` (the
/// override merge), `apply_settings`, `strip_launcher_tun`,
/// `ensure_tun_dns`, `force_mode` and `finish_yaml_for` (selection order).
/// Nuances that matter to this fixture:
/// - desktop `apply_settings` materializes a launcher `tun` block even when the
///   user wrote none, and `strip_launcher_tun` removes it again because the
///   kernel has no TUN path (the `tun` key below therefore represents Android's
///   disabled block, which Android's `apply_settings` inserts explicitly);
/// - `port: 0` / `socks-port: 0` / `external-controller` are Android-only
///   additions in `apply_settings`;
/// - settings may add `dns`, `sniffer` and `geox-url`, and profiles carry
///   `proxy-groups` whose rules normally target a group name.
/// This is a replica of that output, not a hand-written "Mihomo config".
fn billow_effective_yaml(port: u16) -> String {
    format!(
        r#"mixed-port: {port}
port: 0
socks-port: 0
allow-lan: false
mode: rule
log-level: info
external-controller: 127.0.0.1:49152
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver: ['223.5.5.5']
tun:
  enable: false
  auto-route: false
  auto-detect-interface: false
  dns-hijack: ['any:53']
sniffer:
  enable: true
  sniff:
    TLS:
      ports: [443]
geox-url:
  geoip: 'https://example.invalid/GeoIP.dat'
  geosite: 'https://example.invalid/GeoSite.dat'
proxies:
  - {{name: node-a, type: socks5, server: 127.0.0.1, port: 1080}}
proxy-groups:
  - {{name: PROXY, type: select, proxies: [node-a]}}
rule-providers:
  override-extra:
    type: inline
    behavior: domain
    payload: ['+.override.example', 'corp.example']
rules:
  - RULE-SET,override-extra,REJECT
  - DOMAIN-SUFFIX,corp.com,DIRECT
  - DOMAIN-SUFFIX,profile.example,PROXY
  - MATCH,DIRECT
"#
    )
}

#[test]
fn billow_effective_configuration_registers_cross_task_keys_explicitly() {
    let yaml = billow_effective_yaml(free_port());

    billow_kernel::load_config(&yaml, "effective.yaml")
        .expect("Billow's effective configuration loads with sniffing enabled");
    // The controller listener is accepted and recorded.
    let yaml = format!(
        "mixed-port: {}\nexternal-controller: 127.0.0.1:49152\nsecret: local\n",
        free_port()
    );
    let loaded = billow_kernel::load_config(&yaml, "effective.yaml")
        .expect("the control API loads");
    assert_eq!(
        loaded.config.controller.external_controller.as_deref(),
        Some("127.0.0.1:49152")
    );
    assert_eq!(loaded.config.controller.secret, "local");
    // `proxy-groups` is implemented by T23: a group subset loads and a rule
    // target resolves to it.
    // T22: a DNS block with a nameserver loads; only an unimplemented shape is
    // a named rejection.
    let yaml = format!(
        "mixed-port: {}\ndns:\n  enable: true\n  nameserver: ['223.5.5.5']\n",
        free_port()
    );
    let loaded = billow_kernel::load_config(&yaml, "effective.yaml")
        .expect("a pinned DNS block loads");
    assert!(loaded.config.dns.enable);
    let yaml = format!(
        "mixed-port: {}\ndns:\n  enable: true\n  nameserver: ['quic://dns.example']\n",
        free_port()
    );
    let loaded = billow_kernel::load_config(&yaml, "effective.yaml").expect("DoQ loads");
    assert_eq!(loaded.config.dns.nameserver[0].port, 853);
    let yaml = format!("mixed-port: {}\ntun: {{enable: true}}\n", free_port());
    let loaded = billow_kernel::load_config(&yaml, "effective.yaml")
        .expect("an enabled tun block now loads (desktop runner owns the device)");
    assert!(loaded.config.tun.enable);

    let groups_only = format!(
        "mixed-port: {}\nproxies:\n  - {{name: node-a, type: socks5, server: 127.0.0.1, port: 1080}}\nproxy-groups:\n  - {{name: PROXY, type: select, proxies: [node-a]}}\nrules:\n  - MATCH,PROXY\n",
        free_port()
    );
    let loaded = billow_kernel::load_config(&groups_only, "effective.yaml")
        .expect("proxy-groups subset loads");
    assert_eq!(loaded.config.proxy_groups.len(), 2);
    assert_eq!(loaded.config.proxy_groups[1].name, "GLOBAL");
    assert_eq!(
        loaded.config.rules[0].action,
        Action::Group(0),
        "a rule target must resolve to the group"
    );

    // Disabling HTTP and SOCKS leaves the mixed listener available.
    let loaded = billow_kernel::load_config(
        &format!("mixed-port: {}\nport: 0\nsocks-port: 0\n", free_port()),
        "effective.yaml",
    )
    .expect("zero aliases are inert");
    assert_ne!(loaded.config.listen.port(), 0);
    let disabled = billow_kernel::load_config("mixed-port: 0\n", "effective.yaml").unwrap();
    assert_eq!(disabled.config.listen.port(), 0);
}

#[test]
fn billow_effective_configuration_rule_subset_keeps_override_order() {
    // Take the real launcher artifact, remove only the keys registered as
    // cross-task rejections above, and verify the override engine's rule order
    // (prepended provider rule, profile rules, MATCH) survives.
    let mixed_port = free_port();
    let yaml = billow_effective_yaml(mixed_port);
    let mut value: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
    let mapping = value.as_mapping_mut().unwrap();
    for key in [
        "external-controller",
        "dns",
        "tun",
        "sniffer",
        "geox-url",
    ] {
        mapping.remove(serde_yaml::Value::String(key.to_string()));
    }
    let subset = serde_yaml::to_string(&value).unwrap();
    let loaded = billow_kernel::load_config(&subset, "effective-rust.yaml")
        .expect("rule/provider/proxy subset loads");
    assert_eq!(loaded.config.rules.len(), 4);
    assert_eq!(loaded.config.rule_providers.len(), 1);
    assert_eq!(loaded.config.proxies.len(), 1);
    assert_eq!(loaded.config.proxy_groups.len(), 2);
    assert_eq!(loaded.config.proxy_groups[1].name, "GLOBAL");
    assert_eq!(loaded.config.listen.port(), mixed_port);
    let kernel = start(&subset, None);
    assert_eq!(domain_eval(&kernel, "x.override.example"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "corp.com"), Action::Direct);
    // A real profile's rules normally name a group. The target resolves to the
    // group, not to a bare proxy: the boundary T23 owns is group membership
    // and selection, which this subset does not evaluate past.
    assert_eq!(domain_eval(&kernel, "profile.example"), Action::Group(0));
}

#[test]
fn overdue_http_cache_serves_while_refreshing_and_cancels_on_reload_or_stop() {
    use std::time::{Instant, SystemTime};
    for reload in [false, true] {
        let dir = temp_dir("periodic-cancel");
        let cache = dir.join("rules.yaml");
        let cached = b"payload:\n  - keep.example\n";
        std::fs::write(&cache, cached).unwrap();
        std::fs::OpenOptions::new().write(true).open(&cache).unwrap()
            .set_modified(SystemTime::UNIX_EPOCH).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (began, request) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut reader = BufReader::new(tcp.try_clone().unwrap());
            let mut line = String::new();
            loop {
                line.clear();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" { break; }
            }
            tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 200\r\n\r\npayload:\n").unwrap();
            began.send(()).unwrap();
            let mut byte = [0];
            match tcp.read(&mut byte) {
                Ok(0) => {}
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
                result => panic!("retired provider kept its connection: {result:?}"),
            }
        });
        let port = free_port();
        let yaml = format!("mixed-port: {port}\nrule-providers:\n  p: {{type: http, behavior: domain, path: rules.yaml, interval: 600, url: 'http://{addr}/rules'}}\nrules: ['RULE-SET,p,REJECT', 'MATCH,DIRECT']\n");
        let mut kernel = start_with_base(&yaml, None, dir.clone());
        let retired = Arc::downgrade(&kernel.providers());
        assert_eq!(domain_eval(&kernel, "keep.example"), Action::Reject);
        request.recv_timeout(Duration::from_secs(3)).expect("overdue refresh");
        let started = Instant::now();
        if reload {
            kernel.reload(&format!("mixed-port: {port}\nrules: ['MATCH,DIRECT']\n")).unwrap();
            assert_eq!(domain_eval(&kernel, "keep.example"), Action::Direct);
        } else {
            kernel.stop().unwrap();
        }
        server.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(std::fs::read(&cache).unwrap(), cached);
        kernel.stop().unwrap();
        drop(kernel);
        // The timer and blocking worker must release their Arc to the old
        // provider registry (including its rule data and TLS trust store).
        let deadline = Instant::now() + Duration::from_secs(3);
        while retired.strong_count() != 0 {
            assert!(Instant::now() < deadline, "retired provider registry is still retained");
            std::thread::sleep(Duration::from_millis(10));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn periodic_refresh_recovers_from_empty_start_and_preserves_unchanged_generation() {
    use std::time::Instant;
    let wait_for = |predicate: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !predicate() {
            assert!(Instant::now() < deadline, "provider did not reach the expected state");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let server = TestServer::start("");
    server.set(503, "");
    let dir = temp_dir("initial-periodic-recovery");
    let cache = dir.join("rules.yaml");
    let yaml = format!("mixed-port: {}\nrule-providers:\n  p: {{type: http, behavior: classical, path: rules.yaml, interval: 1, url: 'http://127.0.0.1:{}/rules'}}\nrules: ['RULE-SET,p,REJECT', 'MATCH,DIRECT']\n", free_port(), server.port);
    let mut kernel = start_with_base(&yaml, None, dir.clone());
    let providers = kernel.providers();
    let slot = providers.rule_provider("p").unwrap();
    assert_eq!(domain_eval(&kernel, "one.example"), Action::Direct);
    let valid = "payload:\n  - DOMAIN,one.example\n";
    server.set_etag(valid, "\"rev1\"");
    wait_for(&|| domain_eval(&kernel, "one.example") == Action::Reject);
    let snapshot = slot.snapshot();
    let first_write = cache.metadata().unwrap().modified().unwrap();
    wait_for(&|| cache.metadata().unwrap().modified().unwrap() > first_write);
    assert!(Arc::ptr_eq(&slot.snapshot(), &snapshot));
    let requests = server.take_conditional_requests();
    assert!(requests.iter().any(|(agent, validator, status)| agent == "clash.meta/v1.19.34"
        && validator.as_deref() == Some("\"rev1\"") && *status == 304), "{requests:?}");
    server.set_etag("payload: invalid", "\"invalid\"");
    wait_for(&|| server.take_conditional_requests().iter().any(|(_, validator, status)| {
        validator.as_deref() == Some("\"rev1\"") && *status == 200
    }));
    assert!(kernel.update_rule_provider("p").is_err());
    assert!(Arc::ptr_eq(&slot.snapshot(), &snapshot));
    assert_eq!(std::fs::read_to_string(&cache).unwrap(), valid);

    server.set_etag(valid, "\"rev1\"");
    let accepted = kernel.update_rule_provider("p").unwrap();
    assert_eq!(accepted.generation, snapshot.generation);
    assert!(Arc::ptr_eq(&slot.snapshot(), &snapshot));
    let modified = cache.metadata().unwrap().modified().unwrap();
    std::fs::write(&cache, valid.replace("one", "bad")).unwrap();
    std::fs::OpenOptions::new().write(true).open(&cache).unwrap().set_modified(modified).unwrap();
    server.take_conditional_requests();
    kernel.update_rule_provider("p").unwrap();
    let requests = server.take_conditional_requests();
    assert!(requests.windows(2).any(|pair| pair[0].1.as_deref() == Some("\"rev1\"") && pair[0].2 == 304
        && pair[1].1.is_none() && pair[1].2 == 200), "{requests:?}");
    assert_eq!(std::fs::read_to_string(&cache).unwrap(), valid);
    assert_eq!(domain_eval(&kernel, "bad.example"), Action::Direct);
    std::fs::remove_file(&cache).unwrap();
    kernel.update_rule_provider("p").unwrap();
    assert_eq!(std::fs::read_to_string(&cache).unwrap(), valid);
    let previous = slot.snapshot().generation;

    server.set_etag("payload:\n  - DOMAIN,two.example\n", "W/\"rev2\"");
    wait_for(&|| domain_eval(&kernel, "two.example") == Action::Reject);
    assert_eq!(slot.snapshot().generation, previous + 1);
    kernel.stop().unwrap();
    drop(kernel);

    let mut kernel = start_with_base(&yaml, None, dir.clone());
    server.take_conditional_requests();
    let slots = kernel.providers();
    let generation = slots.rule_provider("p").unwrap().snapshot().generation;
    assert_eq!(kernel.update_rule_provider("p").unwrap().generation, generation);
    assert!(server.take_conditional_requests().iter().any(|(_, validator, status)| {
        validator.as_deref() == Some("W/\"rev2\"") && *status == 304
    }));
    let disabled = format!("global-ua: local-test-agent\netag-support: false\n{yaml}");
    kernel.reload(&disabled).unwrap();
    kernel.update_rule_provider("p").unwrap();
    let requests = server.take_conditional_requests();
    assert!(requests.iter().any(|(agent, validator, status)| agent == "local-test-agent"
        && validator.is_none() && *status == 200), "{requests:?}");
    server.set(304, "");
    let error = kernel.update_rule_provider("p").unwrap_err().to_string();
    assert!(error.contains("304 without a matching validator"), "{error}");
    assert_eq!(domain_eval(&kernel, "two.example"), Action::Reject);
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn file_writes_refresh_shared_rules_once_and_retire_with_the_config() {
    use std::time::Instant;
    let dir = temp_dir("watched-files");
    let path = dir.join("policy.yaml");
    let first = "payload:\n  - first.example\n";
    let second = "payload:\n  - second.example\n";
    std::fs::write(&path, first).unwrap();
    let port = free_port();
    let yaml = format!("mixed-port: {port}\nrule-providers:\n  a: {{type: file, behavior: domain, path: policy.yaml}}\n  b: {{type: file, behavior: domain, path: policy.yaml, interval: 3600}}\nrules: ['RULE-SET,a,REJECT', 'MATCH,DIRECT']\n");
    let mut kernel = start_with_base(&yaml, None, dir.clone());
    let providers = kernel.providers();
    let a = providers.rule_provider("a").unwrap().clone();
    let b = providers.rule_provider("b").unwrap().clone();
    assert_eq!(domain_eval(&kernel, "first.example"), Action::Reject);
    // Both names subscribe to the same path. Repeated editor writes within
    // the debounce window should publish the final file once to each slot.
    let tmp = dir.join("replacement.yaml");
    std::fs::write(&tmp, second).unwrap();
    std::fs::rename(&tmp, &path).unwrap();
    for _ in 0..3 {
        std::fs::write(&path, second).unwrap();
        std::thread::sleep(Duration::from_millis(12));
    }
    let wait = |predicate: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(4);
        while !predicate() {
            assert!(Instant::now() < deadline, "file update did not finish");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    wait(&|| a.snapshot().generation == 2 && b.snapshot().generation == 2);
    assert_eq!(domain_eval(&kernel, "second.example"), Action::Reject);
    assert_eq!(domain_eval(&kernel, "first.example"), Action::Direct);
    let active = b.snapshot();
    std::fs::write(&path, second).unwrap();
    let manual = kernel.update_rule_provider("a").unwrap();
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(a.snapshot().generation, manual.generation);
    assert!(Arc::ptr_eq(&active, &b.snapshot()));

    std::fs::remove_file(&path).unwrap();
    assert!(kernel.reload(&yaml).is_err());
    assert_eq!(domain_eval(&kernel, "second.example"), Action::Reject);
    let retired = Arc::downgrade(&providers);
    kernel.reload(&format!("mixed-port: {port}\nrules: ['MATCH,DIRECT']\n")).unwrap();
    drop(providers);
    wait(&|| retired.strong_count() == 0);
    std::fs::write(&path, first).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(Arc::ptr_eq(&active, &b.snapshot()));
    assert_eq!(domain_eval(&kernel, "first.example"), Action::Direct);
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn missing_file_subscription_joins_the_group_after_sync_and_keeps_unchanged_nodes() {
    use std::time::Instant;
    let dir = temp_dir("synced-proxy-file");
    let path = dir.join("nodes.yaml");
    let yaml = format!("mixed-port: {}\nproxy-providers:\n  subscription: {{type: file, path: nodes.yaml, interval: 0}}\nproxy-groups:\n  - {{name: selected, type: select, use: [subscription]}}\nrules: ['MATCH,selected']\n", free_port());
    let mut kernel = start_with_base(&yaml, None, dir.clone());
    let providers = kernel.providers();
    let slot = providers.proxy_provider("subscription").unwrap();
    assert!(slot.snapshot().proxies.is_empty());
    let groups = kernel.groups();
    assert_eq!(groups.group_status("selected").unwrap().all, ["COMPATIBLE"]);
    let valid = b"proxies:\n  - {name: synced, type: socks5, server: 127.0.0.1, port: 9}\n";
    std::fs::write(&path, valid).unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    while slot.snapshot().proxies.is_empty() {
        assert!(Instant::now() < deadline, "first synced file was not published");
        std::thread::sleep(Duration::from_millis(20));
    }
    let snapshot = slot.snapshot();
    assert_eq!(snapshot.proxies[0].name, "synced");
    assert_eq!(groups.group_status("selected").unwrap().all, ["synced"]);
    let position = groups.group_index("selected").unwrap();
    let group_proxy = || match groups.members(position).remove(0).reference {
        billow_kernel::groups::MemberRef::Proxy(proxy) => proxy,
        _ => panic!("expected subscribed proxy"),
    };
    let selected = group_proxy();
    std::fs::write(&path, valid).unwrap();
    std::thread::sleep(Duration::from_millis(350));
    let refreshed = kernel.update_proxy_provider("subscription").unwrap();
    assert_eq!(refreshed.generation, snapshot.generation);
    assert!(refreshed.updated_at >= snapshot.updated_at);
    assert!(Arc::ptr_eq(&snapshot, &slot.snapshot()));
    let mut reformatted = b"# changed file header\n".to_vec();
    reformatted.extend_from_slice(valid);
    std::fs::write(&path, reformatted).unwrap();
    let refreshed = kernel.update_proxy_provider("subscription").unwrap();
    assert_eq!(refreshed.generation, snapshot.generation + 1);
    assert!(Arc::ptr_eq(&selected, &group_proxy()));

    let snapshot = slot.snapshot();
    std::fs::write(&path, "proxies: [").unwrap();
    std::thread::sleep(Duration::from_millis(350));
    assert!(Arc::ptr_eq(&snapshot, &slot.snapshot()));
    assert_eq!(groups.group_status("selected").unwrap().now, "synced");
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}
