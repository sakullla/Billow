//! T23 proxy-group tests: parsing, member expansion, selection, health checks,
//! persistence and rule targets naming a group.
//!
//! Runtime cases use loopback HTTP CONNECT nodes; a health node answers the
//! probe `HEAD` itself with a configured delay/status, a forwarding node
//! tunnels to the echo endpoint.

#[allow(dead_code)]
mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

use billow_kernel::config::{Action, EmptyFallback, GroupKind, LoadBalanceStrategy};
use billow_kernel::{Kernel, KernelOptions, Limits};
use common::*;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "billow-groups-{name}-{}-{}",
        std::process::id(),
        free_port()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

/// Start like the pinned engine, but with the url-test computation cache off by
/// default: most tests poll `now` immediately after start, before the startup
/// probes land, and the pinned 10 s `fastSingle` window would freeze that
/// pre-probe choice. `start_with_fast_cache` keeps a real window.
fn start(yaml: &str, base: &std::path::Path, cache: Option<PathBuf>) -> (Kernel, Vec<String>) {
    start_with_fast_cache(yaml, base, cache, Duration::ZERO)
}

fn start_with_fast_cache(
    yaml: &str,
    base: &std::path::Path,
    cache: Option<PathBuf>,
    window: Duration,
) -> (Kernel, Vec<String>) {
    let loaded = billow_kernel::load_config(yaml, "groups.yaml").expect("configuration loads");
    let started = Kernel::start_with_options(
        &loaded,
        None,
        base.to_path_buf(),
        Limits::default(),
        &KernelOptions { cache_dir: cache, ..Default::default() },
    )
    .expect("kernel starts");
    started.0.groups().set_fast_cache_window(window);
    started
}

fn config_with(port: u16, proxies: &str, groups: &str, rules: &str) -> String {
    format!(
        "mixed-port: {port}\nlog-level: silent\nproxies:\n{proxies}\nproxy-groups:\n{groups}\nrules:\n{rules}\n"
    )
}

fn http_proxy_line(name: &str, port: u16) -> String {
    format!("  - {{name: {name}, type: http, server: 127.0.0.1, port: {port}}}\n")
}

async fn connect_through(kernel: &Kernel, target: SocketAddr) -> String {
    let authority = target.to_string();
    let (mut stream, _status) = http_connect(kernel.listen_addr(), &authority)
        .await
        .expect("CONNECT through the mixed listener");
    stream
        .write_all(b"ping")
        .await
        .expect("write payload through the tunnel");
    let mut reply = vec![0u8; 8];
    let read = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut reply))
        .await
        .ok()
        .and_then(|result| result.ok())
        .unwrap_or(0);
    let text = String::from_utf8_lossy(&reply[..read]).to_string();
    let _ = stream.shutdown().await;
    text
}

async fn network_event(address: SocketAddr, kind: &str) {
    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
    client.write_all(format!("POST /network/{kind} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 204"), "{response}");
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

#[test]
fn every_group_type_parses_with_the_pinned_fields() {
    let yaml = r#"mixed-port: 1
proxies:
  - {name: a, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: b, type: socks5, server: 127.0.0.1, port: 1081}
proxy-groups:
  - {name: sel, type: select, proxies: [a, b], default-selected: b, url: 'http://127.0.0.1:9/p', interval: 5, timeout: 100, lazy: false, max-failed-times: 3, expected-status: '200-204/301', hidden: true, icon: 'https://x/i.png', disable-udp: true}
  - {name: auto, type: url-test, proxies: [a, b], tolerance: 50}
  - {name: fb, type: fallback, proxies: [a, b], expected-status: 204}
  - {name: lb, type: load-balance, proxies: [a, b], strategy: round-robin}
  - {name: outer, type: select, proxies: [auto]}
rules:
  - MATCH,outer
"#;
    let loaded = billow_kernel::load_config(yaml, "g.yaml").expect("valid groups load");
    let groups = &loaded.config.proxy_groups;
    assert_eq!(groups.len(), 6);
    assert_eq!(groups.last().unwrap().name, "GLOBAL");
    assert_eq!(groups[0].kind, GroupKind::Select);
    assert_eq!(groups[0].proxies, ["a", "b"]);
    assert_eq!(groups[0].default_selected.as_deref(), Some("b"));
    assert_eq!(groups[0].interval, 5);
    // Pinned `addTestUrlToProviders` reads the interval before the 300 s
    // default is applied, so registration keeps the written value (0 here).
    assert_eq!(groups[0].registration_interval, 5);
    assert_eq!(groups[0].timeout, 100);
    assert!(!groups[0].lazy);
    assert_eq!(groups[0].max_failed_times, 3);
    assert_eq!(groups[0].expected_status.as_spec(), "200-204/301");
    assert!(groups[0].expected_status.check(202));
    assert!(!groups[0].expected_status.check(302));
    assert!(groups[0].hidden);
    assert_eq!(groups[0].icon, "https://x/i.png");
    assert!(groups[0].disable_udp);
    assert_eq!(groups[1].kind, GroupKind::UrlTest);
    assert_eq!(groups[1].tolerance, 50);
    // Pinned default interval for automatic groups with inline members.
    assert_eq!(groups[1].interval, 300);
    assert_eq!(groups[1].registration_interval, 0);
    assert_eq!(groups[2].kind, GroupKind::Fallback);
    assert_eq!(groups[2].expected_status.as_spec(), "204");
    assert_eq!(groups[3].strategy, LoadBalanceStrategy::RoundRobin);
    // Forward nested reference; the rule target names the outer group.
    assert_eq!(groups[4].proxies, ["auto"]);
    assert_eq!(loaded.config.rules[0].action, Action::Group(4));
    assert_eq!(loaded.config.action_name(Action::Group(4)), "outer");
    // Defaults recorded as zero; the runtime substitutes 5000 ms / 5 tries.
    assert_eq!(groups[1].timeout, 0);
    assert_eq!(groups[1].max_failed_times, 0);
    assert!(groups[1].lazy);
}

#[test]
fn relay_is_rejected_with_the_pinned_removal_message() {
    let yaml = "mixed-port: 1\nproxy-groups:\n  - {name: old, type: relay, proxies: [DIRECT]}\nrules: ['MATCH,DIRECT']\n";
    let error = billow_kernel::load_config(yaml, "g.yaml").expect_err("relay is gone");
    let text = error.to_string();
    assert!(text.contains("relay"), "{text}");
    assert!(text.contains("dialer-proxy"), "{text}");
}

#[test]
fn load_balance_options_only_apply_to_load_balance_groups() {
    for kind in ["select", "fallback", "url-test"] {
        let yaml = format!("mixed-port: 1\nproxy-groups:\n  - {{name: G, type: {kind}, proxies: [DIRECT], strategy: unused, hash-key: unused}}\nrules: ['MATCH,G']\n");
        billow_kernel::load_config(&yaml, "group.yaml").unwrap();
    }
}

#[test]
fn unknown_types_missing_members_and_duplicates_fail_by_name() {
    for (yaml, needle) in [
        (
            "mixed-port: 1\nproxy-groups:\n  - {name: g, type: unknown-policy, proxies: [DIRECT]}\nrules: ['MATCH,DIRECT']\n",
            "unsupported type: unknown-policy",
        ),
        (
            "mixed-port: 1\nproxy-groups:\n  - {name: g, type: select}\nrules: ['MATCH,DIRECT']\n",
            "`use` or `proxies` missing",
        ),
        (
            "mixed-port: 1\nproxy-groups:\n  - {name: g, type: select, proxies: [nope]}\nrules: ['MATCH,DIRECT']\n",
            "'nope' not found",
        ),
        (
            "mixed-port: 1\nproxies:\n  - {name: g, type: socks5, server: 127.0.0.1, port: 1}\nproxy-groups:\n  - {name: g, type: select, proxies: [DIRECT]}\nrules: ['MATCH,DIRECT']\n",
            "duplicate name",
        ),
        (
            "mixed-port: 1\nproxy-groups:\n  - {name: g, type: select, proxies: [h]}\n  - {name: h, type: select, proxies: [g]}\nrules: ['MATCH,DIRECT']\n",
            "loop detected",
        ),
        (
            "mixed-port: 1\nproxy-groups:\n  - {name: g, type: select, proxies: [DIRECT], use: [missing]}\nrules: ['MATCH,DIRECT']\n",
            "'missing' not found",
        ),
        (
            "mixed-port: 1\nproxy-groups:\n  - {name: g, type: load-balance, proxies: [DIRECT], strategy: nope}\nrules: ['MATCH,DIRECT']\n",
            "unsupported strategy",
        ),
        (
            "mixed-port: 1\nproxy-groups:\n  - {name: g, type: load-balance, proxies: [DIRECT], hash-key: unknown}\nrules: ['MATCH,DIRECT']\n",
            "unsupported hash-key: unknown",
        ),
        (
            "mixed-port: 1\nproxy-groups:\n  - {name: g, type: load-balance, proxies: [DIRECT], strategy: round-robin, hash-key: in-user}\nrules: ['MATCH,DIRECT']\n",
            "round-robin does not hash",
        ),
        (
            "mixed-port: 1\nproxy-groups:\n  - {name: g, type: select, proxies: [DIRECT], expected-status: '2xx'}\nrules: ['MATCH,DIRECT']\n",
            "invalid range",
        ),
        (
            "mixed-port: 1\nproxy-groups:\n  - {name: g, type: select, proxies: [DIRECT], empty-fallback: other}\nrules: ['MATCH,DIRECT']\n",
            "empty fallback proxy 'other' not found",
        ),
    ] {
        let error = billow_kernel::load_config(yaml, "g.yaml")
            .map(|_| String::new())
            .unwrap_or_else(|error| error.to_string());
        assert!(error.contains(needle), "expected {needle:?} in {error:?}");
    }
}

#[test]
fn filters_split_on_backticks_and_types_on_pipe() {
    let yaml = r#"mixed-port: 1
proxy-groups:
  - name: g
    type: select
    proxies: [DIRECT]
    filter: '^HK`^JP'
    exclude-filter: 'expired`test'
    exclude-type: 'ss|SSR'
rules: ['MATCH,DIRECT']
"#;
    let loaded = billow_kernel::load_config(yaml, "g.yaml").expect("filters load");
    let group = &loaded.config.proxy_groups[0];
    assert_eq!(group.filter, ["^HK", "^JP"]);
    assert_eq!(group.exclude_filter, ["expired", "test"]);
    assert_eq!(group.exclude_type, ["ss", "ssr"]);
}

#[test]
fn include_all_expands_sorted_proxy_and_provider_names() {
    let yaml = r#"mixed-port: 1
proxies:
  - {name: Zebra, type: socks5, server: 127.0.0.1, port: 1}
  - {name: Alpha, type: socks5, server: 127.0.0.1, port: 2}
proxy-groups:
  - {name: all, type: select, include-all: true, filter: '^A'}
  - {name: all-no-filter, type: select, include-all-proxies: true}
  - {name: all-filtered, type: select, include-all-proxies: true, filter: '^Z`^A`^Al'}
rules: ['MATCH,DIRECT']
"#;
    let loaded = billow_kernel::load_config(yaml, "g.yaml").expect("include-all loads");
    assert_eq!(loaded.config.proxy_groups[0].proxies, ["Alpha"]);
    // Sorted inline names, matching pinned `slices.Sort(AllProxies)`.
    assert_eq!(
        loaded.config.proxy_groups[1].proxies,
        ["Alpha", "Zebra"]
    );
    assert_eq!(loaded.config.proxy_groups[2].proxies, ["Alpha", "Alpha", "Zebra"]);
}

#[test]
fn include_all_proxies_empty_expansion_uses_the_configured_fallback() {
    // Pinned `parser.go` appends `groupOption.EmptyFallback`, not a hard-coded
    // COMPATIBLE. With `empty-fallback: REJECT` the group must block instead
    // of falling back to a direct route.
    let yaml = r#"mixed-port: 1
proxy-groups:
  - {name: blocked, type: select, include-all-proxies: true, empty-fallback: REJECT}
  - {name: plain, type: select, include-all-proxies: true}
  - {name: direct, type: select, include-all-proxies: true, empty-fallback: DIRECT}
rules: ['MATCH,DIRECT']
"#;
    let loaded = billow_kernel::load_config(yaml, "g.yaml").expect("empty expansion loads");
    assert_eq!(loaded.config.proxy_groups[0].proxies, ["REJECT"]);
    assert_eq!(loaded.config.proxy_groups[0].empty_fallback, EmptyFallback::Reject);
    assert_eq!(loaded.config.proxy_groups[1].proxies, ["COMPATIBLE"]);
    assert_eq!(loaded.config.proxy_groups[1].empty_fallback, EmptyFallback::Compatible);
    assert_eq!(loaded.config.proxy_groups[2].proxies, ["DIRECT"]);
    assert_eq!(loaded.config.proxy_groups[2].empty_fallback, EmptyFallback::Direct);
}

#[test]
fn empty_fallback_and_profile_are_parsed() {
    let yaml = r#"mixed-port: 1
proxies:
  - {name: a, type: socks5, server: 127.0.0.1, port: 1}
profile:
  store-selected: true
  store-fake-ip: true
proxy-groups:
  - {name: g, type: select, proxies: [a]}
  - {name: h, type: select, proxies: [a], empty-fallback: a}
rules: ['MATCH,g']
"#;
    let loaded = billow_kernel::load_config(yaml, "g.yaml").expect("profile loads");
    assert!(loaded.config.profile.store_selected);
    assert!(loaded.config.profile.store_fake_ip);
    assert_eq!(loaded.config.proxy_groups[0].empty_fallback, EmptyFallback::Compatible);
    assert_eq!(loaded.config.proxy_groups[1].empty_fallback, EmptyFallback::Proxy(0));
    assert_eq!(loaded.config.rules[0].action, Action::Group(0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn filtered_empty_members_use_the_configured_fallback_name() {
    // Pinned `GroupBase.GetProxies` returns `gb.EmptyFallback()`, whose name
    // follows the configured builtin: COMPATIBLE by default, DIRECT when the
    // configuration names it.
    let port = free_port();
    let yaml = config_with(
        port,
        &http_proxy_line("a", 9),
        "  - {name: compat, type: select, proxies: [a], exclude-filter: '^a'}\n  - {name: direct, type: select, proxies: [a], exclude-filter: '^a', empty-fallback: DIRECT}\n",
        "  - MATCH,compat\n",
    );
    let dir = temp_dir("empty-fallback-name");
    let (mut kernel, _) = start(&yaml, &dir, None);
    assert_eq!(
        kernel.groups().group_status("compat").expect("compat").all,
        ["COMPATIBLE"]
    );
    assert_eq!(
        kernel.groups().group_status("direct").expect("direct").all,
        ["DIRECT"]
    );
    assert_eq!(
        kernel.groups().group_status("direct").expect("direct").empty_fallback,
        "DIRECT"
    );
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unknown_rule_outbound_mentions_groups() {
    let yaml = "mixed-port: 1\nrules: ['MATCH,NOT-THERE']\n";
    let error = billow_kernel::load_config(yaml, "g.yaml").expect_err("unknown target");
    let text = error.to_string();
    assert!(text.contains("proxy or proxy group"), "{text}");
}

#[test]
fn provider_dialer_proxy_cannot_name_a_provider_only_peer() {
    let dir = temp_dir("provider-dialer");
    let port = free_port();
    let yaml = format!(
        "mixed-port: {port}\nlog-level: silent\nproxy-providers:\n  remote:\n    type: inline\n    payload:\n      - {{name: p1, type: http, server: 127.0.0.1, port: 9, dialer-proxy: p2}}\n      - {{name: p2, type: http, server: 127.0.0.1, port: 9}}\nproxy-groups:\n  - {{name: G, type: select, use: [remote]}}\nrules:\n  - MATCH,G\n"
    );
    let loaded = billow_kernel::load_config(&yaml, "groups.yaml").expect("provider payload loads");
    let error = Kernel::start_with_options(
        &loaded,
        None,
        dir.clone(),
        Limits::default(),
        &KernelOptions::default(),
    )
    .err()
    .expect("a provider-internal dialer target must not silently dial directly");
    let text = error.to_string();
    assert!(text.contains("dialer-proxy 'p2'"), "{text}");
    assert!(text.contains("not found"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Runtime: selection, rule targets, persistence
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rule_targeting_a_group_dials_the_selected_member_and_persists() {
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let node_a = spawn_http_proxy_node(ProxyNodeMode::Forward);
    let node_b = spawn_http_proxy_node(ProxyNodeMode::Forward);
    let port = free_port();
    let yaml = config_with(
        port,
        &format!(
            "{}{}",
            http_proxy_line("node-a", node_a.port),
            http_proxy_line("node-b", node_b.port)
        ),
        &format!(
            "  - {{name: PROXY, type: select, proxies: [node-a, node-b], default-selected: node-a}}\n"
        ),
        "  - MATCH,PROXY\n",
    );
    let dir = temp_dir("select");
    let (mut kernel, _) = start(&yaml, &dir, Some(dir.clone()));
    assert_eq!(
        kernel
            .groups()
            .group_status("PROXY")
            .expect("group status")
            .now,
        "node-a"
    );
    assert_eq!(connect_through(&kernel, format!("127.0.0.1:{}", echo.port).parse().unwrap()).await, "ping");
    assert_eq!(node_a.connections.load(Ordering::Relaxed), 1);
    assert_eq!(node_b.connections.load(Ordering::Relaxed), 0);

    assert!(kernel.select_group("PROXY", "node-b").expect("selection"));
    assert_eq!(connect_through(&kernel, format!("127.0.0.1:{}", echo.port).parse().unwrap()).await, "ping");
    assert_eq!(node_b.connections.load(Ordering::Relaxed), 1);
    let cache = dir.join("cache.yaml");
    assert!(cache.exists(), "the selection cache is written");
    kernel.stop().expect("stop");

    // A new kernel with the same cache directory restores the selection
    // before any traffic (pinned `patchSelectGroup`).
    let (mut kernel, _) = start(&yaml, &dir, Some(dir.clone()));
    assert_eq!(
        kernel
            .groups()
            .group_status("PROXY")
            .expect("group status")
            .now,
        "node-b"
    );
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
    let _ = echo;
}

// ---------------------------------------------------------------------------
// Runtime: health checks and failover
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dialer_group_honors_selection_and_rejects_cycles() {
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let exit = spawn_http_proxy_node(ProxyNodeMode::Forward);
    let first = spawn_http_proxy_node(ProxyNodeMode::Forward);
    let second = spawn_http_proxy_node(ProxyNodeMode::Forward);
    let yaml = config_with(
        free_port(),
        &format!(
            "  - {{name: exit, type: http, server: 127.0.0.1, port: {}, dialer-proxy: Dialer}}\n{}{}",
            exit.port,
            http_proxy_line("first", first.port),
            http_proxy_line("second", second.port),
        ),
        "  - {name: Dialer, type: select, proxies: [first, second, exit, REJECT, DIRECT]}\n",
        "  - MATCH,exit\n",
    );
    let dir = temp_dir("dialer-group");
    let (mut kernel, _) = start(&yaml, &dir, None);
    let target = SocketAddr::from(([127, 0, 0, 1], echo.port));
    assert_eq!(connect_through(&kernel, target).await, "ping");
    assert_eq!(first.connections.load(Ordering::Relaxed), 1);
    assert_eq!(exit.connections.load(Ordering::Relaxed), 1);

    assert!(kernel.select_group("Dialer", "second").unwrap());
    assert_eq!(connect_through(&kernel, target).await, "ping");
    assert_eq!(second.connections.load(Ordering::Relaxed), 1);
    assert_eq!(exit.connections.load(Ordering::Relaxed), 2);

    for member in ["exit", "REJECT"] {
        assert!(kernel.select_group("Dialer", member).unwrap());
        let (_, response) = http_connect(kernel.listen_addr(), &target.to_string()).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 502"), "{response}");
        assert_eq!(exit.connections.load(Ordering::Relaxed), 2);
    }
    assert!(kernel.select_group("Dialer", "DIRECT").unwrap());
    assert_eq!(connect_through(&kernel, target).await, "ping");
    assert_eq!(exit.connections.load(Ordering::Relaxed), 3);
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn url_test_picks_the_lowest_delay_and_falls_back() {
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let slow = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::from_millis(200),
        status: 204,
    });
    let fast = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::from_millis(5),
        status: 204,
    });
    let port = free_port();
    let url = format!("http://127.0.0.1:{}/generate_204", echo.port);
    let yaml = config_with(
        port,
        &format!(
            "{}{}",
            http_proxy_line("slow", slow.port),
            http_proxy_line("fast", fast.port)
        ),
        &format!(
            "  - {{name: AUTO, type: url-test, proxies: [slow, fast], url: '{url}', interval: 1, lazy: false, timeout: 1000}}\n"
        ),
        "  - MATCH,AUTO\n",
    );
    let dir = temp_dir("urltest");
    let (mut kernel, _) = start(&yaml, &dir, None);
    let groups = kernel.groups().clone();
    let picked = wait_until(Duration::from_secs(10), || {
        groups
            .group_status("AUTO")
            .map(|status| {
                status.now == "fast"
                    && status
                        .members
                        .iter()
                        .all(|member| member.delay.is_some())
            })
            .unwrap_or(false)
    })
    .await;
    let status = groups.group_status("AUTO").expect("status");
    assert!(picked, "url-test must pick the fast node, got {status:?}");
    let slow_health = status
        .members
        .iter()
        .find(|member| member.name == "slow")
        .expect("slow member");
    let fast_health = status
        .members
        .iter()
        .find(|member| member.name == "fast")
        .expect("fast member");
    assert!(slow_health.alive && fast_health.alive, "{status:?}");
    assert!(
        slow_health.delay.unwrap_or(0) > fast_health.delay.unwrap_or(0),
        "{status:?}"
    );
    assert_eq!(
        connect_through(&kernel, format!("127.0.0.1:{}", echo.port).parse().unwrap()).await,
        "ping"
    );
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn url_test_probes_at_startup_with_default_lazy() {
    // Pinned `NewHealthCheck`/`HealthCheck.process` runs `go hc.check()`
    // before the first interval tick even when `lazy` defaults to true (the
    // differential's default configuration omits both `lazy` and `interval`).
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let slow = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::from_millis(300),
        status: 204,
    });
    let fast = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::from_millis(10),
        status: 204,
    });
    let port = free_port();
    let url = format!("http://127.0.0.1:{}/generate_204", echo.port);
    let yaml = config_with(
        port,
        &format!(
            "{}{}",
            http_proxy_line("slow", slow.port),
            http_proxy_line("fast", fast.port)
        ),
        &format!("  - {{name: AUTO, type: url-test, proxies: [slow, fast], url: '{url}'}}\n"),
        "  - MATCH,AUTO\n",
    );
    let dir = temp_dir("urltest-default-lazy");
    let (mut kernel, _) = start(&yaml, &dir, None);
    let groups = kernel.groups().clone();
    let picked = wait_until(Duration::from_secs(5), || {
        groups
            .group_status("AUTO")
            .map(|status| {
                status.now == "fast"
                    && status
                        .members
                        .iter()
                        .any(|member| member.name == "fast" && member.delay.is_some())
            })
            .unwrap_or(false)
    })
    .await;
    let status = groups.group_status("AUTO").expect("status");
    assert!(
        picked,
        "the startup probe must run despite the default lazy flag: {status:?}"
    );
    assert!(
        status
            .members
            .iter()
            .find(|member| member.name == "slow")
            .and_then(|member| member.delay)
            .is_none_or(|delay| delay > 100),
        "the 300 ms member must not win: {status:?}"
    );
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nested_auto_group_probes_at_startup_and_serves_outer_traffic() {
    // A nested url-test group has its own `HealthCheck`; its startup probe
    // runs independently of the outer selector, and outer dials follow the
    // nested selection.
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let slow = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::from_millis(250),
        status: 204,
    });
    let fast = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::from_millis(10),
        status: 204,
    });
    let port = free_port();
    let url = format!("http://127.0.0.1:{}/generate_204", echo.port);
    let yaml = config_with(
        port,
        &format!(
            "{}{}",
            http_proxy_line("slow", slow.port),
            http_proxy_line("fast", fast.port)
        ),
        &format!(
            "  - {{name: INNER, type: url-test, proxies: [slow, fast], url: '{url}'}}\n  - {{name: OUTER, type: select, proxies: [INNER]}}\n"
        ),
        "  - MATCH,OUTER\n",
    );
    let dir = temp_dir("nested-default-lazy");
    let (mut kernel, _) = start(&yaml, &dir, None);
    let groups = kernel.groups().clone();
    assert!(wait_until(Duration::from_secs(5), || {
        groups
            .group_status("INNER")
            .map(|status| status.now == "fast")
            .unwrap_or(false)
    })
    .await);
    let before_fast = fast.connections.load(Ordering::Relaxed);
    let before_slow = slow.connections.load(Ordering::Relaxed);
    assert_eq!(
        connect_through(&kernel, format!("127.0.0.1:{}", echo.port).parse().unwrap()).await,
        "ping"
    );
    assert_eq!(fast.connections.load(Ordering::Relaxed), before_fast + 1);
    assert_eq!(slow.connections.load(Ordering::Relaxed), before_slow);
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tolerance_keeps_or_switches_the_previous_fast_node() {
    // Pinned `URLTest.fast`: the first computation sets the fastest member;
    // a later computation keeps it while `previous.delay <= fast.delay +
    // tolerance` (and switches to it when it is the first member, which the
    // pinned `fastNotExist` quirk deliberately treats as "not seen").
    async fn observe(tolerance: u16) -> String {
        let echo = spawn_endpoint(EchoMode::Echo).await;
        // First member: slow on its first probe, then within tolerance of the
        // second member. Keep enough separation for the Windows timer tick.
        let changing = spawn_http_proxy_node(ProxyNodeMode::HealthSequence {
            delays: vec![Duration::from_millis(260), Duration::from_millis(40)],
            status: 204,
        });
        let steady = spawn_http_proxy_node(ProxyNodeMode::Health {
            delay: Duration::from_millis(110),
            status: 204,
        });
        let port = free_port();
        let url = format!("http://127.0.0.1:{}/generate_204", echo.port);
        let yaml = config_with(
            port,
            &format!(
                "{}{}",
                http_proxy_line("changing", changing.port),
                http_proxy_line("steady", steady.port)
            ),
            &format!(
                "  - {{name: AUTO, type: url-test, proxies: [changing, steady], url: '{url}', interval: 3, lazy: false, timeout: 1000, tolerance: {tolerance}}}\n"
            ),
            "  - MATCH,AUTO\n",
        );
        let dir = temp_dir(&format!("tolerance-{tolerance}"));
        let (mut kernel, _) = start(&yaml, &dir, None);
        let groups = kernel.groups().clone();
        assert!(wait_until(Duration::from_secs(5), || {
            groups
                .group_status("AUTO")
                .map(|status| {
                    status.now == "steady"
                        && status
                            .members
                            .iter()
                            .all(|member| member.delay.is_some())
                })
                .unwrap_or(false)
        })
        .await, "the first resolution must pick the steady member");
        // The second health round changes the first member to 40 ms; wait for
        // that record instead of racing a fixed sleep against the tick.
        assert!(
            wait_until(Duration::from_secs(6), || {
                groups
                    .group_status("AUTO")
                    .map(|status| {
                        status
                            .members
                            .iter()
                            .find(|member| member.name == "changing")
                            .and_then(|member| member.delay)
                            .is_some_and(|delay| delay < 90)
                    })
                    .unwrap_or(false)
            })
            .await,
            "the second health round must record the faster member"
        );
        let now = groups
            .group_status("AUTO")
            .map(|status| status.now)
            .unwrap_or_default();
        kernel.stop().expect("stop");
        let _ = std::fs::remove_dir_all(&dir);
        now
    }
    assert_eq!(observe(140).await, "steady", "tolerance 140 keeps the previous node");
    assert_eq!(observe(0).await, "changing", "tolerance 0 switches to the faster node");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn url_test_fast_cache_holds_the_computed_member_for_the_window() {
    // Pinned `URLTest.fastSingle` (`singledo.NewSingle(10s)`): `now`/dial
    // resolutions inside the window return the previous computation even after
    // the health data changed. The clock is replaced so the test crosses the
    // pinned 10 s window without sleeping.
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let traffic = spawn_endpoint(EchoMode::Echo).await;
    let target = format!("127.0.0.1:{}", traffic.port).parse::<SocketAddr>().unwrap();
    // Fast for its first probe, then 400 ms: the second health round would
    // recompute to the other member without the cache.
    let changing = spawn_http_proxy_node(ProxyNodeMode::HealthSequence {
        delays: vec![Duration::from_millis(5), Duration::from_millis(400)],
        status: 204,
    });
    let steady = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::from_millis(100),
        status: 204,
    });
    let dormant = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::from_millis(5),
        status: 204,
    });
    let port = free_port();
    let url = format!("http://127.0.0.1:{}/generate_204", echo.port);
    let yaml = config_with(
        port,
        &format!(
            "{}{}{}{}",
            http_proxy_line("changing", changing.port),
            http_proxy_line("steady", steady.port),
            http_proxy_line("dormant", dormant.port),
            http_proxy_line("dormant-alternate", dormant.port),
        ),
        &format!(
            "  - {{name: AUTO, type: url-test, proxies: [changing, steady], url: '{url}', interval: 600, lazy: false, timeout: 1000}}\n  - {{name: DORMANT, type: url-test, proxies: [dormant, dormant-alternate], url: '{url}', interval: 600, lazy: false}}\n  - {{name: MONITOR, type: select, proxies: [DORMANT], url: '{url}', interval: 600, lazy: false}}\n"
        ),
        "  - MATCH,AUTO\n",
    ) + "external-controller: 127.0.0.1:0\n";
    let dir = temp_dir("fast-cache");
    let (mut kernel, _) =
        start_with_fast_cache(&yaml, &dir, None, billow_kernel::groups::FAST_CACHE_WINDOW);
    let groups = kernel.groups().clone();
    let shift = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let offset = shift.clone();
    groups.set_clock(std::sync::Arc::new(move || {
        std::time::Instant::now() + Duration::from_secs(offset.load(Ordering::Relaxed))
    }));
    assert!(
        wait_until(Duration::from_secs(5), || {
            groups
                .group_status("AUTO")
                .map(|status| {
                    status.now == "changing"
                        && status.members.iter().all(|member| member.delay.is_some())
                })
                .unwrap_or(false)
        })
        .await,
        "the startup probe must rank the 5 ms member: {:?}",
        groups.group_status("AUTO")
    );
    // A second health round makes `changing` 400 ms; the cache still serves
    // the previous calculation.
    let _ = groups.probe_group_named("AUTO").await;
    let changed = groups.group_status("AUTO").expect("status");
    assert!(
        changed
            .members
            .iter()
            .find(|member| member.name == "changing")
            .and_then(|member| member.delay)
            .is_some_and(|delay| delay > 300),
        "the second probe must record 400 ms: {changed:?}"
    );
    assert_eq!(
        changed.now, "changing",
        "inside the fastSingle window the previous computation stays: {changed:?}"
    );
    // Past the pinned window the next resolution recomputes.
    shift.store(11, Ordering::Relaxed);
    assert_eq!(
        groups.group_status("AUTO").expect("status").now,
        "steady",
        "after the window a resolution must use the 400 ms health data"
    );
    // And that recomputation is itself cached.
    assert_eq!(groups.group_status("AUTO").expect("status").now, "steady");
    assert_eq!(connect_through(&kernel, target).await, "ping");
    let business_dials = |node: &ProxyNode| {
        let target = target.to_string();
        node.heads.lock().unwrap().iter().filter(|head| head.contains(&target)).count()
    };
    assert_eq!(business_dials(&steady), 1);

    let controller = kernel.controller_addrs().0.unwrap();
    assert!(wait_until(Duration::from_secs(2), || {
        dormant.connections.load(Ordering::Relaxed) == 3
    }).await, "the dormant route gets its own startup probe and the enclosing group's probe");
    network_event(controller, "resume").await;
    assert_eq!(groups.group_status("AUTO").unwrap().now, "steady");

    network_event(controller, "changed").await;
    let provisional = groups.group_status("AUTO").unwrap();
    assert!(provisional.members.iter().all(|member| member.delay.is_none()));
    assert_eq!(provisional.now, "changing", "the winner from the old path was retained");
    assert!(
        wait_until(Duration::from_secs(2), || {
            groups.group_status("AUTO").is_some_and(|status| {
                status.now == "steady" && status.members.iter().all(|member| member.delay.is_some())
            })
        }).await,
        "the recently used group must renew its health results without waiting 600 seconds"
    );
    assert_eq!(connect_through(&kernel, target).await, "ping");
    assert_eq!(business_dials(&steady), 2, "a provisional choice masked the new healthy result");
    assert_eq!(business_dials(&changing), 0, "the new dial ignored the fresh probe round");
    assert_eq!(dormant.connections.load(Ordering::Relaxed), 3, "probe traffic is not recent business");

    assert!(groups.select("AUTO", "steady").unwrap());
    network_event(controller, "changed").await;
    assert_eq!(groups.group_status("AUTO").unwrap().now, "steady");
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probing_a_nested_group_touches_it_so_its_lazy_tick_reprobes() {
    // Pinned `Proxy.URLTest` on a nested member dials it, and the nested
    // group's own `DialContext` calls `GetProxies(true)`; a probe therefore
    // touches the nested group and its lazy interval keeps running.
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let leaf = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::ZERO,
        status: 204,
    });
    // 5 ms for the first two HEADs, then 500 ms: only a later health round
    // makes it slower than the 80 ms sibling.
    let n1 = spawn_http_proxy_node(ProxyNodeMode::HealthSequence {
        delays: vec![
            Duration::from_millis(5),
            Duration::from_millis(5),
            Duration::from_millis(500),
        ],
        status: 204,
    });
    let n2 = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::from_millis(80),
        status: 204,
    });
    let port = free_port();
    let url = format!("http://127.0.0.1:{}/generate_204", echo.port);
    let yaml = config_with(
        port,
        &format!(
            "{}{}{}",
            http_proxy_line("leaf", leaf.port),
            http_proxy_line("n1", n1.port),
            http_proxy_line("n2", n2.port)
        ),
        &format!(
            // B's interval is wide enough that the touch from A's 2 s probe is
            // comfortably inside the lazy window at B's 5 s boundary.
            "  - {{name: A, type: url-test, proxies: [leaf, B], url: '{url}', interval: 2, lazy: false}}\n  - {{name: B, type: url-test, proxies: [n1, n2], url: '{url}', interval: 5}}\n"
        ),
        "  - MATCH,A\n",
    );
    let dir = temp_dir("nested-touch");
    let (mut kernel, _) = start(&yaml, &dir, None);
    let groups = kernel.groups().clone();
    let reprobed = wait_until(Duration::from_secs(10), || {
        groups
            .group_status("B")
            .map(|status| {
                status
                    .members
                    .iter()
                    .find(|member| member.name == "n1")
                    .and_then(|member| member.delay)
                    .is_some_and(|delay| delay > 300)
            })
            .unwrap_or(false)
    })
    .await;
    let status = groups.group_status("B").expect("status");
    assert!(
        reprobed,
        "the touched nested group's lazy tick must re-probe: {status:?}"
    );
    assert_eq!(status.now, "n2", "the 500 ms member loses to the 80 ms one");
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Runtime: provider health checks and dialer-proxy chains
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provider_health_check_probes_at_startup_with_default_lazy() {
    let dir = temp_dir("provider-default-lazy");
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let slow = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::from_millis(300),
        status: 204,
    });
    let fast = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::from_millis(10),
        status: 204,
    });
    // A file provider with an enabled health check: pinned `baseProvider.Initial`
    // starts `process()`, which checks once immediately even with the default
    // `lazy: true`.
    std::fs::write(
        dir.join("nodes.yaml"),
        format!(
            "proxies:\n  - {{name: slow, type: http, server: 127.0.0.1, port: {}}}\n  - {{name: fast, type: http, server: 127.0.0.1, port: {}}}\n",
            slow.port, fast.port
        ),
    )
    .expect("provider file");
    let port = free_port();
    let url = format!("http://127.0.0.1:{}/generate_204", echo.port);
    let yaml = format!(
        "mixed-port: {port}\nlog-level: silent\nproxy-providers:\n  remote:\n    type: file\n    path: nodes.yaml\n    health-check:\n      enable: true\n      url: '{url}'\nproxy-groups:\n  - {{name: AUTO, type: url-test, use: [remote]}}\nrules:\n  - MATCH,AUTO\n"
    );
    let (mut kernel, _) = start(&yaml, &dir, None);
    let groups = kernel.groups().clone();
    let picked = wait_until(Duration::from_secs(5), || {
        groups
            .group_status("AUTO")
            .map(|status| {
                status.now == "fast"
                    && status
                        .members
                        .iter()
                        .any(|member| member.name == "fast" && member.delay.is_some())
            })
            .unwrap_or(false)
    })
    .await;
    assert!(
        picked,
        "the provider startup check must populate the group's health: {:?}",
        groups.group_status("AUTO")
    );
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provider_snapshot_update_triggers_a_health_check() {
    check_provider_update(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_provider_update_wakes_a_sleeping_health_scheduler() {
    check_provider_update(false).await;
}

async fn check_provider_update(through_kernel: bool) {
    let dir = temp_dir(if through_kernel { "provider-update-health" } else { "provider-update-direct" });
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let traffic = spawn_endpoint(EchoMode::Echo).await;
    let authority = format!("127.0.0.1:{}", traffic.port);
    let slow = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::from_millis(200),
        status: 204,
    });
    let fast = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::from_millis(10),
        status: 204,
    });
    std::fs::write(
        dir.join("nodes.yaml"),
        format!(
            "proxies:\n  - {{name: slow, type: http, server: 127.0.0.1, port: {}}}\n",
            slow.port
        ),
    )
    .expect("provider file");
    let port = free_port();
    let url = format!("http://127.0.0.1:{}/generate_204", echo.port);
    let yaml = format!(
        "mixed-port: {port}\nlog-level: silent\nproxy-providers:\n  remote:\n    type: file\n    path: nodes.yaml\n    health-check:\n      enable: true\n      url: '{url}'\nproxy-groups:\n  - {{name: AUTO, type: url-test, use: [remote]}}\nrules:\n  - MATCH,AUTO\n",
    );
    let (mut kernel, _) =
        start_with_fast_cache(&yaml, &dir, None, billow_kernel::groups::FAST_CACHE_WINDOW);
    let groups = kernel.groups().clone();
    assert!(wait_until(Duration::from_secs(5), || {
        groups
            .group_status("AUTO")
            .map(|status| status.now == "slow")
            .unwrap_or(false)
    })
    .await);
    let (mut existing, status) = http_connect(kernel.listen_addr(), &authority).await.unwrap();
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
    let mut receipt = [0; 6];
    existing.write_all(b"before").await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), existing.read_exact(&mut receipt))
        .await.unwrap().unwrap();
    assert_eq!(&receipt, b"before");

    std::fs::write(
        dir.join("nodes.yaml"),
        format!(
            "proxies:\n  - {{name: slow, type: http, server: 127.0.0.1, port: {}}}\n",
            fast.port
        ),
    )
    .expect("provider file update");
    if through_kernel {
        kernel.update_proxy_provider("remote")
    } else {
        kernel.providers().update_proxy_provider("remote")
    }.expect("provider update");
    assert_eq!(connect_through(&kernel, authority.parse().unwrap()).await, "ping");
    let business_dials = |node: &ProxyNode| {
        node.heads.lock().unwrap().iter().filter(|head| head.contains(&authority)).count()
    };
    assert_eq!(business_dials(&slow), 1, "the cached dial reached the retired endpoint");
    assert_eq!(business_dials(&fast), 1, "the same-name replacement must receive the next dial");
    existing.write_all(b"active").await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), existing.read_exact(&mut receipt))
        .await.unwrap().unwrap();
    assert_eq!(&receipt, b"active");
    drop(existing);

    let picked = wait_until(Duration::from_secs(5), || {
        groups.group_status("AUTO").is_some_and(|status| {
            status.members.iter().any(|member| member.name == "slow" && member.delay.is_some())
        })
    }).await;
    assert!(
        picked,
        "a provider snapshot swap must probe the new member before url-test ranks it: {:?}",
        groups.group_status("AUTO")
    );
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explicit_group_url_uses_the_provider_health_check_timeout() {
    // Pinned `registerHealthCheckTask` stores the URL inside the provider's
    // `HealthCheck`, so `HealthCheck.execute` applies the provider's
    // `health-check.timeout`; the group's own `timeout` is irrelevant here.
    let dir = temp_dir("group-url-provider-timeout");
    let echo = spawn_endpoint(EchoMode::Echo).await;
    // 150 ms HEAD: alive under the provider's 500 ms timeout, a timeout under
    // the group's 40 ms one.
    let node = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::from_millis(150),
        status: 204,
    });
    std::fs::write(
        dir.join("nodes.yaml"),
        format!(
            "proxies:\n  - {{name: slow, type: http, server: 127.0.0.1, port: {}}}\n",
            node.port
        ),
    )
    .expect("provider file");
    let port = free_port();
    let provider_url = format!("http://127.0.0.1:{}/provider", echo.port);
    let group_url = format!("http://127.0.0.1:{}/group", echo.port);
    let yaml = format!(
        "mixed-port: {port}\nlog-level: silent\nproxy-providers:\n  remote:\n    type: file\n    path: nodes.yaml\n    health-check:\n      enable: true\n      url: '{provider_url}'\n      timeout: 500\n      interval: 600\n      lazy: false\nproxy-groups:\n  - {{name: AUTO, type: url-test, use: [remote], url: '{group_url}', timeout: 40, interval: 600, lazy: false}}\nrules:\n  - MATCH,AUTO\n"
    );
    let (mut kernel, _) = start(&yaml, &dir, None);
    let groups = kernel.groups().clone();
    let alive = wait_until(Duration::from_secs(5), || {
        groups
            .group_status("AUTO")
            .map(|status| {
                status
                    .members
                    .iter()
                    .find(|member| member.name == "slow")
                    .is_some_and(|member| member.alive && member.delay.is_some())
            })
            .unwrap_or(false)
    })
    .await;
    assert!(
        alive,
        "the extra group-URL probe must use the provider's 500 ms timeout: {:?}",
        groups.group_status("AUTO")
    );
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explicit_group_url_equal_to_the_provider_url_registers_no_probe() {
    // Pinned `registerHealthCheckTask` ignores a URL equal to `hc.url`. With
    // `health-check.enable: false` the provider interval stays 0, so nothing
    // probes at all; a duplicate registration would set the interval from the
    // group and populate the delay.
    let dir = temp_dir("group-url-dedupe");
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let node = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::ZERO,
        status: 204,
    });
    std::fs::write(
        dir.join("nodes.yaml"),
        format!(
            "proxies:\n  - {{name: only, type: http, server: 127.0.0.1, port: {}}}\n",
            node.port
        ),
    )
    .expect("provider file");
    let port = free_port();
    let url = format!("http://127.0.0.1:{}/generate_204", echo.port);
    let yaml = format!(
        "mixed-port: {port}\nlog-level: silent\nproxy-providers:\n  remote:\n    type: file\n    path: nodes.yaml\n    health-check:\n      enable: false\n      url: '{url}'\nproxy-groups:\n  - {{name: AUTO, type: url-test, use: [remote], url: '{url}', interval: 1}}\nrules:\n  - MATCH,AUTO\n"
    );
    let (mut kernel, _) = start(&yaml, &dir, None);
    let groups = kernel.groups().clone();
    tokio::time::sleep(Duration::from_millis(2000)).await;
    let status = groups.group_status("AUTO").expect("status");
    let probes = node.connections.load(Ordering::Relaxed);
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        status
            .members
            .iter()
            .all(|member| member.delay.is_none()),
        "the equal provider URL must not register a second probe: {status:?}"
    );
    assert_eq!(probes, 0, "pinned checks nothing here (got {probes} HEADs)");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disabled_provider_registration_probes_its_own_url_too() {
    // Pinned `registerHealthCheckTask` sets `hc.interval` on a provider whose
    // `health-check.enable` is false; `Initial()` then starts `process()`,
    // whose `check()` runs the provider's own `hc.url` *and* every extra URL.
    // A url-test group without its own `url` tests the provider URL, so it must
    // see the fast member even though only the other group registered a URL.
    let dir = temp_dir("provider-registration-own-url");
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let dead = free_port();
    let fast = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::from_millis(10),
        status: 204,
    });
    std::fs::write(
        dir.join("nodes.yaml"),
        format!(
            "proxies:\n  - {{name: dead, type: http, server: 127.0.0.1, port: {dead}}}\n  - {{name: fast, type: http, server: 127.0.0.1, port: {}}}\n",
            fast.port
        ),
    )
    .expect("provider file");
    let port = free_port();
    let provider_url = format!("http://127.0.0.1:{}/provider", echo.port);
    let group_url = format!("http://127.0.0.1:{}/groupA", echo.port);
    let yaml = format!(
        "mixed-port: {port}\nlog-level: silent\nproxy-providers:\n  remote:\n    type: file\n    path: nodes.yaml\n    health-check:\n      enable: false\n      url: '{provider_url}'\nproxy-groups:\n  - {{name: A, type: url-test, use: [remote], url: '{group_url}', interval: 1, lazy: false}}\n  - {{name: B, type: url-test, use: [remote], interval: 1, lazy: false}}\nrules:\n  - MATCH,B\n"
    );
    let (mut kernel, _) = start(&yaml, &dir, None);
    let groups = kernel.groups().clone();
    let picked = wait_until(Duration::from_secs(3), || {
        groups
            .group_status("B")
            .map(|status| status.now == "fast")
            .unwrap_or(false)
    })
    .await;
    let status = groups.group_status("B").expect("B status");
    let probes = fast.connections.load(Ordering::Relaxed);
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        picked,
        "the provider's own URL must be probed once a group registers: {status:?}"
    );
    assert!(
        status
            .members
            .iter()
            .find(|member| member.name == "fast")
            .is_some_and(|member| member.alive && member.delay.is_some()),
        "the fast member needs a delay record at the provider URL: {status:?}"
    );
    assert!(
        probes >= 2,
        "the initial provider check must probe /provider and /groupA (got {probes} CONNECTs)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provider_registration_dedupes_urls_across_groups() {
    // Both groups register on the same provider `HealthCheck`: pinned keeps one
    // interval/ticker and one `extra` entry per URL, so the initial check runs
    // the provider URL plus each distinct group URL exactly once.
    let dir = temp_dir("provider-registration-dedupe");
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let fast = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::from_millis(5),
        status: 204,
    });
    std::fs::write(
        dir.join("nodes.yaml"),
        format!(
            "proxies:\n  - {{name: only, type: http, server: 127.0.0.1, port: {}}}\n",
            fast.port
        ),
    )
    .expect("provider file");
    let port = free_port();
    let provider_url = format!("http://127.0.0.1:{}/provider", echo.port);
    let first_url = format!("http://127.0.0.1:{}/first", echo.port);
    let second_url = format!("http://127.0.0.1:{}/second", echo.port);
    let yaml = format!(
        "mixed-port: {port}\nlog-level: silent\nproxy-providers:\n  remote:\n    type: file\n    path: nodes.yaml\n    health-check:\n      enable: false\n      url: '{provider_url}'\nproxy-groups:\n  - {{name: A, type: url-test, use: [remote], url: '{first_url}', interval: 1}}\n  - {{name: C, type: url-test, use: [remote], url: '{second_url}', interval: 1}}\nrules:\n  - MATCH,A\n"
    );
    let (mut kernel, _) = start(&yaml, &dir, None);
    let groups = kernel.groups().clone();
    let probed = wait_until(Duration::from_secs(3), || {
        fast.connections.load(Ordering::Relaxed) >= 3
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let probes = fast.connections.load(Ordering::Relaxed);
    let status = groups.group_status("A").expect("A status");
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(probed, "the provider check must probe all three URLs (got {probes})");
    assert_eq!(
        probes, 3,
        "one provider ticker probes /provider, /first and /second once; the lazy provider check does not re-run: {status:?}"
    );
    assert!(
        status
            .members
            .iter()
            .find(|member| member.name == "only")
            .is_some_and(|member| member.alive && member.delay.is_some()),
        "the registered URL must record a delay: {status:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provider_registration_keeps_the_first_expected_status_for_a_shared_url() {
    // Pinned dedupes the `extra` probe list by URL, and the entry kept is the
    // one the first group registered (`addTestUrlToProviders` appends; a later
    // group's filter is merged but its expected-status is not written back).
    // Group A therefore pins 500 (the 204 answer is not the expected status)
    // and group B's 204 must not override it. The filters merge, which is what
    // makes the probe apply to `only` at all; without the merge group A's
    // `^nope$` would exclude every member and the node would stay unprobed.
    let dir = temp_dir("provider-shared-url-expected-status");
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let node = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::from_millis(5),
        status: 204,
    });
    std::fs::write(
        dir.join("nodes.yaml"),
        format!(
            "proxies:\n  - {{name: only, type: http, server: 127.0.0.1, port: {}}}\n",
            node.port
        ),
    )
    .expect("provider file");
    let port = free_port();
    let provider_url = format!("http://127.0.0.1:{}/provider", echo.port);
    let shared_url = format!("http://127.0.0.1:{}/shared", echo.port);
    let yaml = format!(
        "mixed-port: {port}\nlog-level: silent\nproxy-providers:\n  remote:\n    type: file\n    path: nodes.yaml\n    health-check:\n      enable: false\n      url: '{provider_url}'\nproxy-groups:\n  - {{name: A, type: url-test, use: [remote], url: '{shared_url}', expected-status: 500, filter: '^nope$', interval: 1, lazy: false, timeout: 500}}\n  - {{name: B, type: url-test, use: [remote], url: '{shared_url}', expected-status: 204, filter: '^only$', interval: 1, lazy: false, timeout: 500}}\nrules:\n  - MATCH,A\n"
    );
    let (mut kernel, _) = start(&yaml, &dir, None);
    let groups = kernel.groups().clone();
    // `node.connections` counts the accepted CONNECT before the response is
    // read and `record_health` runs, so waiting on it can observe the group
    // while the shared URL has no record yet (pinned `AliveForTestUrl` falls
    // back to the proxy's global `alive = true` until then). Wait for the
    // recorded `/shared` outcome instead: a merged filter reaches `only`, and
    // the kept expected-status 500 records it dead. If the later 204 won, the
    // record would be alive and this wait would time out.
    let recorded = wait_until(Duration::from_secs(10), || {
        let recorded = groups
            .group_status("B")
            .and_then(|status| status.members.into_iter().find(|member| member.name == "only"))
            .is_some_and(|member| !member.alive);
        recorded && node.connections.load(Ordering::Relaxed) >= 2
    })
    .await;
    let status = groups.group_status("B").expect("B status");
    let probes = node.connections.load(Ordering::Relaxed);
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        recorded,
        "the merged filter must let the shared URL probe reach `only` and record expected-status 500 (provider URL + shared URL): {status:?} ({probes} CONNECTs)"
    );
    let member = status
        .members
        .iter()
        .find(|member| member.name == "only")
        .expect("only member");
    assert!(
        !member.alive && member.delay.is_none(),
        "the first group's expected-status 500 must win over the later 204: {member:?} ({probes} CONNECTs)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn force_set_keeps_the_url_test_tolerance_baseline() {
    // Pinned `URLTest.ForceSet` resets `fastSingle` but leaves `fastNode`
    // (`urltest.go`): when the new selection is alive, `fast()` returns it
    // without recomputing, so the old baseline still applies once that
    // selection is unavailable. A reset baseline would switch to the 90 ms
    // member; the pinned baseline (100 ms, tolerance 50) keeps it.
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let changing = spawn_http_proxy_node(ProxyNodeMode::HealthSequence {
        delays: vec![Duration::from_millis(200), Duration::from_millis(90)],
        status: 204,
    });
    let steady = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::from_millis(100),
        status: 204,
    });
    let dead = free_port();
    let port = free_port();
    let url = format!("http://127.0.0.1:{}/generate_204", echo.port);
    let yaml = config_with(
        port,
        &format!(
            "{}{}{}",
            http_proxy_line("changing", changing.port),
            http_proxy_line("steady", steady.port),
            http_proxy_line("dead", dead)
        ),
        &format!(
            "  - {{name: AUTO, type: url-test, proxies: [changing, steady, dead], url: '{url}', interval: 1, lazy: false, timeout: 500, tolerance: 50}}\n"
        ),
        "  - MATCH,AUTO\n",
    );
    let dir = temp_dir("force-set-baseline");
    let (mut kernel, _) = start(&yaml, &dir, None);
    let groups = kernel.groups().clone();
    // First round: 200 ms / 100 ms / dead; the status read establishes the
    // `fastNode = steady` baseline before `changing` becomes faster.
    assert!(
        wait_until(Duration::from_secs(3), || {
            groups
                .group_status("AUTO")
                .map(|status| {
                    status.now == "steady"
                        && status.members.iter().all(|member| member.delay.is_some() || member.name == "dead")
                })
                .unwrap_or(false)
        })
        .await,
        "the first resolution must pick the 100 ms member"
    );
    // Second round: `changing` is now 90 ms, inside tolerance 50.
    assert!(
        wait_until(Duration::from_secs(4), || {
            groups
                .group_status("AUTO")
                .map(|status| {
                    status
                        .members
                        .iter()
                        .find(|member| member.name == "changing")
                        .and_then(|member| member.delay)
                        .is_some_and(|delay| delay < 150)
                })
                .unwrap_or(false)
        })
        .await,
        "the second health round must record 90 ms"
    );
    groups.select("AUTO", "dead").expect("dead is a member");
    let now = groups
        .group_status("AUTO")
        .map(|status| status.now)
        .unwrap_or_default();
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        now, "steady",
        "pinned ForceSet keeps fastNode as the tolerance baseline"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn health_probe_uses_the_dialer_proxy_chain() {
    // A probe must dial through the member's full chain; a single-hop dial
    // would bypass the SOCKS5 hop and never connect it.
    let health = spawn_endpoint(EchoMode::Health {
        delay: Duration::ZERO,
        status: 204,
    })
    .await;
    let exit = spawn_socks5_node();
    let hop = spawn_socks5_node();
    let port = free_port();
    let url = format!("http://127.0.0.1:{}/generate_204", health.port);
    let yaml = config_with(
        port,
        &format!(
            "  - {{name: exit, type: socks5, server: 127.0.0.1, port: {}, dialer-proxy: hop}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {}}}\n",
            exit.port, hop.port
        ),
        &format!(
            "  - {{name: AUTO, type: url-test, proxies: [exit], url: '{url}', interval: 1, lazy: false, timeout: 1000}}\n"
        ),
        "  - MATCH,AUTO\n",
    );
    let dir = temp_dir("probe-chain");
    let (mut kernel, _) = start(&yaml, &dir, None);
    let groups = kernel.groups().clone();
    let probed = wait_until(Duration::from_secs(5), || {
        groups
            .group_status("AUTO")
            .and_then(|status| {
                status
                    .members
                    .iter()
                    .find(|member| member.name == "exit")
                    .and_then(|member| member.delay)
            })
            .is_some()
    })
    .await;
    assert!(probed, "the chained probe must succeed");
    assert!(
        hop.connections.load(Ordering::Relaxed) > 0,
        "the probe must enter the dialer-proxy hop"
    );
    assert!(
        exit.connections.load(Ordering::Relaxed) > 0,
        "the exit is reached through the hop"
    );
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fallback_moves_off_a_dead_node() {
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let dead_port = free_port();
    let backup = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::ZERO,
        status: 204,
    });
    let port = free_port();
    let url = format!("http://127.0.0.1:{}/generate_204", echo.port);
    let yaml = config_with(
        port,
        &format!(
            "{}{}",
            http_proxy_line("dead", dead_port),
            http_proxy_line("backup", backup.port)
        ),
        &format!(
            "  - {{name: FB, type: fallback, proxies: [dead, backup], url: '{url}', interval: 1, lazy: false, timeout: 500}}\n"
        ),
        "  - MATCH,FB\n",
    );
    let dir = temp_dir("fallback");
    let (mut kernel, _) = start(&yaml, &dir, None);
    let groups = kernel.groups().clone();
    let moved = wait_until(Duration::from_secs(10), || {
        groups
            .group_status("FB")
            .map(|status| {
                status.now == "backup"
                    && status
                        .members
                        .iter()
                        .any(|member| member.name == "dead" && !member.alive)
            })
            .unwrap_or(false)
    })
    .await;
    assert!(moved, "fallback must move to the alive member: {:?}", groups.group_status("FB"));
    assert_eq!(
        connect_through(&kernel, format!("127.0.0.1:{}", echo.port).parse().unwrap()).await,
        "ping"
    );
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nested_group_resolves_to_the_inner_selection() {
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let dead_port = free_port();
    let backup = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::ZERO,
        status: 204,
    });
    let port = free_port();
    let url = format!("http://127.0.0.1:{}/generate_204", echo.port);
    let yaml = config_with(
        port,
        &format!(
            "{}{}",
            http_proxy_line("dead", dead_port),
            http_proxy_line("backup", backup.port)
        ),
        &format!(
            "  - {{name: INNER, type: fallback, proxies: [dead, backup], url: '{url}', interval: 1, lazy: false, timeout: 500}}\n  - {{name: OUTER, type: select, proxies: [INNER]}}\n"
        ),
        "  - MATCH,OUTER\n",
    );
    let dir = temp_dir("nested");
    let (mut kernel, _) = start(&yaml, &dir, None);
    let groups = kernel.groups().clone();
    assert_eq!(
        groups.group_status("OUTER").expect("outer").now,
        "INNER",
        "a nested group reports the group name as its current member"
    );
    assert!(wait_until(Duration::from_secs(10), || {
        groups
            .group_status("INNER")
            .map(|status| status.now == "backup")
            .unwrap_or(false)
    })
    .await);
    assert_eq!(
        connect_through(&kernel, format!("127.0.0.1:{}", echo.port).parse().unwrap()).await,
        "ping"
    );
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn load_balance_round_robin_cycles_the_alive_members() {
    let echo = spawn_endpoint(EchoMode::Echo).await;
    // Automatic group types get the pinned default 300 s startup probe; the
    // nodes must answer its HEAD (and still forward ordinary tunnels).
    let node_a = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::ZERO,
        status: 204,
    });
    let node_b = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::ZERO,
        status: 204,
    });
    let port = free_port();
    let url = format!("http://127.0.0.1:{}/generate_204", echo.port);
    let yaml = config_with(
        port,
        &format!(
            "{}{}",
            http_proxy_line("node-a", node_a.port),
            http_proxy_line("node-b", node_b.port)
        ),
        &format!(
            "  - {{name: LB, type: load-balance, proxies: [node-a, node-b], strategy: round-robin, url: '{url}'}}\n"
        ),
        "  - MATCH,LB\n",
    );
    let dir = temp_dir("lb");
    let (mut kernel, _) = start(&yaml, &dir, None);
    let groups = kernel.groups().clone();
    assert!(wait_until(Duration::from_secs(5), || {
        groups
            .group_status("LB")
            .map(|status| status.members.iter().all(|member| member.delay.is_some()))
            .unwrap_or(false)
    })
    .await);
    let target: SocketAddr = format!("127.0.0.1:{}", echo.port).parse().unwrap();
    for expected in ["a", "b", "a", "b"] {
        let before_a = node_a.connections.load(Ordering::Relaxed);
        let before_b = node_b.connections.load(Ordering::Relaxed);
        connect_through(&kernel, target).await;
        let after_a = node_a.connections.load(Ordering::Relaxed);
        let after_b = node_b.connections.load(Ordering::Relaxed);
        let served = if after_a > before_a {
            "a"
        } else if after_b > before_b {
            "b"
        } else {
            "none"
        };
        assert_eq!(served, expected, "round-robin order");
    }
    // Pinned `LoadBalance.Now()` is empty for the strategy groups.
    assert_eq!(kernel.groups().group_status("LB").expect("status").now, "");
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn load_balance_consistent_hashing_pins_one_destination() {
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let node_a = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::ZERO,
        status: 204,
    });
    let node_b = spawn_http_proxy_node(ProxyNodeMode::Health {
        delay: Duration::ZERO,
        status: 204,
    });
    let port = free_port();
    let url = format!("http://127.0.0.1:{}/generate_204", echo.port);
    let yaml = config_with(
        port,
        &format!(
            "{}{}",
            http_proxy_line("node-a", node_a.port),
            http_proxy_line("node-b", node_b.port)
        ),
        &format!("  - {{name: LB, type: load-balance, proxies: [node-a, node-b], url: '{url}'}}\n"),
        "  - MATCH,LB\n",
    );
    let dir = temp_dir("lb-hash");
    let (mut kernel, _) = start(&yaml, &dir, None);
    let groups = kernel.groups().clone();
    assert!(wait_until(Duration::from_secs(5), || {
        groups
            .group_status("LB")
            .map(|status| status.members.iter().all(|member| member.delay.is_some()))
            .unwrap_or(false)
    })
    .await);
    let target: SocketAddr = format!("127.0.0.1:{}", echo.port).parse().unwrap();
    let mut served = Vec::new();
    for _ in 0..4 {
        let before_a = node_a.connections.load(Ordering::Relaxed);
        let before_b = node_b.connections.load(Ordering::Relaxed);
        connect_through(&kernel, target).await;
        if node_a.connections.load(Ordering::Relaxed) > before_a {
            served.push('a');
        } else if node_b.connections.load(Ordering::Relaxed) > before_b {
            served.push('b');
        } else {
            served.push('?');
        }
    }
    assert!(
        served.windows(2).all(|pair| pair[0] == pair[1]),
        "consistent hashing must pin one destination to one member: {served:?}"
    );
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Runtime: providers and filters
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn use_provider_members_are_filtered_by_the_group() {
    let dir = temp_dir("provider");
    std::fs::write(
        dir.join("nodes.yaml"),
        "proxies:\n  - {name: Node-A, type: http, server: 127.0.0.1, port: 1}\n  - {name: Node-B, type: http, server: 127.0.0.1, port: 2}\n",
    )
    .expect("provider file");
    let port = free_port();
    let yaml = format!(
        "mixed-port: {port}\nlog-level: silent\nproxy-providers:\n  remote:\n    type: file\n    path: nodes.yaml\nproxy-groups:\n  - {{name: USED, type: select, use: [remote], filter: '^Node-B'}}\nrules:\n  - MATCH,USED\n"
    );
    let (mut kernel, _) = start(&yaml, &dir, None);
    let status = kernel.groups().group_status("USED").expect("status");
    assert_eq!(status.all, ["Node-B"]);
    assert_eq!(status.now, "Node-B");
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exclude_type_compares_the_pinned_adapter_name() {
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let node = spawn_http_proxy_node(ProxyNodeMode::Forward);
    let port = free_port();
    let yaml = config_with(
        port,
        &format!(
            "{}{}",
            http_proxy_line("node-a", node.port),
            format!("  - {{name: socks-a, type: socks5, server: 127.0.0.1, port: {}}}\n", free_port())
        ),
        "  - {name: SEL, type: select, proxies: [node-a, socks-a, DIRECT, COMPATIBLE], exclude-type: 'Http|Compatible'}\n",
        "  - MATCH,SEL\n",
    );
    let dir = temp_dir("exclude-type");
    let (mut kernel, _) = start(&yaml, &dir, None);
    let status = kernel.groups().group_status("SEL").expect("status");
    assert_eq!(status.all, ["socks-a", "DIRECT"]);
    // Selection is now the socks member; the rule still resolves.
    let _ = connect_through(&kernel, format!("127.0.0.1:{}", echo.port).parse().unwrap()).await;
    assert_eq!(node.connections.load(Ordering::Relaxed), 0);
    kernel.stop().expect("stop");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn smart_options_validate_effects_and_default_to_a_closed_empty_group() {
    for (option, field) in [
        ("uselightgbm: true", "uselightgbm"),
        ("collectdata: true", "collectdata"),
        ("prefer-asn: true", "prefer-asn"),
        ("policy-priority: 'a:1.3'", "policy-priority"),
    ] {
        let yaml = format!("mixed-port: 1\nproxy-groups: [{{name: Daily, type: smart, {option}}}]\nrules: ['MATCH,Daily']\n");
        let error = billow_kernel::load_config(&yaml, "test.yaml")
            .unwrap_err()
            .to_string();
        assert!(error.contains("Daily") && error.contains(field), "{error}");
    }
    let yaml = "mixed-port: 1\nproxy-groups:\n  - {name: Daily, type: smart, proxies: [], uselightgbm: false, collectdata: false, policy-priority: 'a:1'}\n  - {name: Block, type: smart, proxies: [], empty-fallback: REJECT}\n  - {name: Direct, type: smart, proxies: [], empty-fallback: DIRECT}\nrules: ['MATCH,Daily']\n";
    let loaded = billow_kernel::load_config(yaml, "options").unwrap();
    assert_eq!(
        loaded.config.proxy_groups[0].empty_fallback,
        EmptyFallback::Fail
    );
    assert_eq!(
        loaded.config.proxy_groups[1].empty_fallback,
        EmptyFallback::Reject
    );
    assert_eq!(
        loaded.config.proxy_groups[2].empty_fallback,
        EmptyFallback::Direct
    );
}

fn smart_fixture(dir: &std::path::Path) -> Kernel {
    let file = "proxies:\n  - {name: A, type: socks5, server: 127.0.0.1, port: 12345, udp: true}\n  - {name: B, type: socks5, server: 127.0.0.1, port: 12346, udp: true}\n";
    std::fs::write(dir.join("nodes.yaml"), file).unwrap();
    let yaml = format!("mixed-port: {}\nlog-level: silent\nproxy-providers:\n  Sub: {{type: file, path: nodes.yaml}}\nproxy-groups:\n  - {{name: Daily, type: smart, use: [Sub]}}\n  - {{name: Parent, type: select, proxies: [Daily]}}\n  - {{name: Outer, type: smart, proxies: [Daily]}}\n  - {{name: Empty, type: smart, use: [Sub], filter: '^absent$'}}\n  - {{name: Explicit, type: smart, include-all-proxies: true, empty-fallback: DIRECT}}\n  - {{name: Block, type: smart, proxies: [REJECT]}}\n  - {{name: Disabled, type: smart, disable-udp: true, use: [Sub]}}\nrules: ['MATCH,Parent']\n", free_port());
    start(&yaml, dir, None).0
}

fn smart_plan(
    registry: &billow_kernel::GroupRegistry,
    group: &str,
    host: &str,
    udp: bool,
) -> billow_kernel::groups::DialPlan {
    use billow_kernel::{rules::Target, NetworkKind};
    let target = Target::new(host, None).with_network(if udp {
        NetworkKind::Udp
    } else {
        NetworkKind::Tcp
    });
    registry
        .resolve_dial_plan(
            Action::Group(registry.group_index(group).unwrap()),
            &target,
            true,
            udp,
        )
        .unwrap()
}

#[test]
fn smart_routes_preserve_group_constraints_and_do_not_invent_direct() {
    use billow_kernel::{
        groups::{GroupError, Selected},
        rules::Target,
    };
    let dir = temp_dir("smart-constraints");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    let result = |g: &str, udp| {
        groups.resolve_dial_plan(
            Action::Group(groups.group_index(g).unwrap()),
            &Target::new("a.example.com", None),
            true,
            udp,
        )
    };
    assert!(matches!(result("Empty", false), Err(GroupError::Empty(_))));
    assert!(matches!(
        result("Disabled", true),
        Err(GroupError::SmartUdpDisabled(_))
    ));
    let blocked = result("Block", false).unwrap();
    assert!(matches!(blocked.primary.selected, Selected::Reject));
    assert!(blocked.backup.is_none());
    assert_eq!(blocked.primary.path, ["Block"]);
    assert!(matches!(
        result("Explicit", false).unwrap().primary.selected,
        Selected::Direct
    ));
    let routed = result("Parent", false).unwrap();
    assert_eq!(routed.primary.path, ["Parent", "Daily"]);
    assert_eq!(routed.backup.unwrap().path, ["Parent", "Daily"]);
    assert!(groups.select("Daily", "B").is_err());
    assert!(groups.group_status("Daily").unwrap().now.is_empty());
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_real_site_feedback_changes_future_routes_without_cross_site_or_udp_poisoning() {
    use billow_kernel::groups::{SmartObservation::*, SmartReason};
    let dir = temp_dir("smart-routing");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    let start = std::time::Instant::now();
    let elapsed = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let time = elapsed.clone();
    groups.set_clock(std::sync::Arc::new(move || {
        start + Duration::from_secs(time.load(Ordering::Relaxed))
    }));

    let alpha = smart_plan(&groups, "Daily", "alpha.example.com", false);
    for _ in 0..2 {
        groups.observe_smart(&alpha.primary, DialReady(Duration::from_millis(10)));
        groups.observe_smart(&alpha.primary, FirstResponse(Duration::from_millis(12)));
    }
    let bravo = smart_plan(&groups, "Daily", "bravo.example.net", false);
    for _ in 0..2 {
        groups.observe_smart(&bravo.primary, FirstResponse(Duration::from_millis(750)));
    }
    let explore = smart_plan(&groups, "Daily", "bravo.example.net", false);
    assert_eq!(explore.primary.leaf, "B");
    assert_eq!(explore.primary.smart[0].reason, SmartReason::Explore);
    for _ in 0..2 {
        groups.observe_smart(&explore.primary, FirstResponse(Duration::from_millis(14)));
    }
    assert_eq!(
        smart_plan(&groups, "Daily", "bravo.example.net", false)
            .primary
            .leaf,
        "B"
    );
    assert_eq!(
        smart_plan(&groups, "Daily", "alpha.example.com", false)
            .primary
            .leaf,
        "A"
    );
    assert_eq!(
        smart_plan(&groups, "Daily", "bravo.example.net", true)
            .primary
            .leaf,
        "A"
    );

    let slow = smart_plan(&groups, "Daily", "alpha.example.com", false);
    let alt = slow.backup.unwrap();
    groups.observe_smart(&slow.primary, TargetFailure);
    groups.observe_smart(&alt, BackupWon);
    groups.observe_smart(&slow.primary, ProxyFailure); // late loser
    for _ in 0..2 {
        groups.observe_smart(&alt, FirstResponse(Duration::from_millis(12)));
    }
    assert_eq!(
        smart_plan(&groups, "Daily", "alpha.example.com", false)
            .primary
            .leaf,
        "B"
    );
    elapsed.store(35, Ordering::Relaxed);
    let recheck = smart_plan(&groups, "Daily", "alpha.example.com", false);
    assert_eq!(recheck.primary.leaf, "A");
    assert_eq!(recheck.primary.smart[0].reason, SmartReason::Recovery);
    groups.reset_smart_history();
    groups.observe_smart(&alt, FirstResponse(Duration::from_secs(5)));
    assert!(groups.group_status("Daily").unwrap().now.is_empty());
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_affinity_is_atomic_and_respects_registrable_and_private_suffixes() {
    use billow_kernel::groups::{SmartObservation::BackupWon, SmartReason};
    let dir = temp_dir("smart-psl");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    std::thread::scope(|scope| {
        let tasks = (0..12)
            .map(|i| {
                let r = groups.clone();
                scope.spawn(move || {
                    smart_plan(&r, "Daily", &format!("s{i}.example.co.uk"), false).primary
                })
            })
            .collect::<Vec<_>>();
        let selected = tasks
            .into_iter()
            .map(|task| task.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            selected
                .iter()
                .filter(|c| c.smart[0].reason == SmartReason::ColdStart)
                .count(),
            1
        );
        assert!(selected.iter().all(|c| c.leaf == "A"));
    });
    let plan = smart_plan(&groups, "Daily", "s1.example.co.uk", false);
    groups.observe_smart(&plan.backup.unwrap(), BackupWon);
    assert_eq!(
        smart_plan(&groups, "Daily", "S2.EXAMPLE.CO.UK.", false)
            .primary
            .leaf,
        "B"
    );
    assert_eq!(
        smart_plan(&groups, "Daily", "s2.unrelated.co.uk", false)
            .primary
            .leaf,
        "A"
    );
    let tenant = smart_plan(&groups, "Daily", "foo.alice.github.io", false);
    groups.observe_smart(&tenant.backup.unwrap(), BackupWon);
    assert_eq!(
        smart_plan(&groups, "Daily", "bar.alice.github.io", false)
            .primary
            .leaf,
        "B"
    );
    assert_eq!(
        smart_plan(&groups, "Daily", "bar.bob.github.io", false)
            .primary
            .leaf,
        "A"
    );
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_limits_exploration_when_all_exits_share_a_slow_target() {
    use billow_kernel::groups::{SmartObservation::*, SmartReason};
    let dir = temp_dir("smart-transfer");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    for _ in 0..2 {
        let a = smart_plan(&groups, "Daily", "download.example.org", false).primary;
        groups.observe_smart(&a, FirstResponse(Duration::from_millis(10)));
        groups.observe_smart(
            &a,
            Transfer {
                bytes: 1024 * 1024,
                elapsed: Duration::from_secs(2),
            },
        );
    }
    for _ in 0..2 {
        let b = smart_plan(&groups, "Daily", "download.example.org", false).primary;
        assert_eq!(b.leaf, "B");
        let concurrent = smart_plan(&groups, "Daily", "download.example.org", false).primary;
        assert_eq!(
            concurrent.leaf, "A",
            "only one recovery/exploration trial in flight"
        );
        groups.observe_smart(&b, FirstResponse(Duration::from_millis(10)));
        groups.observe_smart(
            &b,
            Transfer {
                bytes: 1024 * 1024,
                elapsed: Duration::from_secs(2),
            },
        );
    }
    for _ in 0..20 {
        let settled = smart_plan(&groups, "Daily", "download.example.org", false).primary;
        assert_eq!(settled.smart[0].reason, SmartReason::Affinity);
        assert_eq!(settled.smart[0].decision_reason(), "shared_slow");
        assert_eq!(settled.leaf, "A");
    }
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_replacement_with_same_name_discards_late_feedback_and_old_quality() {
    use billow_kernel::groups::{SmartObservation::*, SmartReason};
    let dir = temp_dir("smart-replaced");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    let current = smart_plan(&groups, "Daily", "a.example.com", false).primary;
    groups.observe_smart(&current, FirstResponse(Duration::from_millis(15)));
    std::fs::write(dir.join("nodes.yaml"), "proxies:\n  - {name: A, type: socks5, server: 127.0.0.1, port: 22345, udp: true}\n  - {name: B, type: socks5, server: 127.0.0.1, port: 12346, udp: true}\n").unwrap();
    kernel.update_proxy_provider("Sub").unwrap();
    let updated = smart_plan(&groups, "Daily", "a.example.com", false).primary;
    assert_eq!(updated.leaf, "A");
    assert_eq!(updated.smart[0].reason, SmartReason::ColdStart);
    groups.observe_smart(&current, ProxyFailure);
    assert_eq!(
        smart_plan(&groups, "Daily", "a.example.com", false)
            .primary
            .leaf,
        "A"
    );
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_nested_backup_updates_the_actual_leaf_on_every_smart_group() {
    use billow_kernel::groups::SmartObservation::*;
    let dir = temp_dir("smart-nested");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    let plan = smart_plan(&groups, "Outer", "login.example.com", false);
    assert_eq!(plan.primary.leaf, "A");
    let backup = plan.backup.unwrap();
    assert_eq!(backup.path, ["Outer", "Daily"]);
    groups.observe_smart(&backup, BackupWon);
    groups.observe_smart(&plan.primary, ProxyFailure);
    assert_eq!(smart_plan(&groups, "Outer", "pay.example.com", false).primary.leaf, "B");
    assert_eq!(smart_plan(&groups, "Daily", "pay.example.com", false).primary.leaf, "B");
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_nested_empty_group_requires_an_explicit_direct_route() {
    use billow_kernel::{
        groups::{GroupError, Selected},
        rules::Target,
    };

    let dir = temp_dir("smart-implicit-direct");
    let yaml = format!(
        r#"mixed-port: {}
proxies:
  - {{name: A, type: socks5, server: 127.0.0.1, port: 12345}}
proxy-groups:
  - {{name: EmptyChild, type: select, proxies: [A], exclude-filter: "^A$"}}
  - {{name: Expanded, type: select, include-all-proxies: true, filter: "^absent$"}}
  - {{name: Explicit, type: select, proxies: [A], exclude-filter: "^A$", empty-fallback: DIRECT}}
  - {{name: Compat, type: select, proxies: [COMPATIBLE]}}
  - {{name: ExplicitCompat, type: select, proxies: [A], exclude-filter: "^A$", empty-fallback: COMPATIBLE}}
  - {{name: Middle, type: fallback, proxies: [EmptyChild]}}
  - {{name: Outer, type: smart, proxies: [Middle]}}
  - {{name: OuterExpanded, type: smart, proxies: [Expanded]}}
  - {{name: OuterExplicit, type: smart, proxies: [Explicit]}}
  - {{name: OuterCompat, type: smart, proxies: [Compat]}}
  - {{name: OuterExplicitCompat, type: smart, proxies: [ExplicitCompat]}}
  - {{name: WithProxy, type: smart, proxies: [EmptyChild, A]}}
rules: ['MATCH,Outer']
"#,
        free_port()
    );
    let (mut kernel, _) = start(&yaml, &dir, None);
    let groups = kernel.groups();
    let pick = |name: &str| {
        groups.resolve_dial_plan(
            Action::Group(groups.group_index(name).unwrap()),
            &Target::new("nested.example.net", None),
            true,
            false,
        )
    };
    for name in ["Outer", "OuterExpanded"] {
        assert!(matches!(pick(name), Err(GroupError::Empty(_))), "{name}");
    }
    for name in [
        "EmptyChild",
        "Expanded",
        "OuterExplicit",
        "OuterCompat",
        "OuterExplicitCompat",
    ] {
        assert!(
            matches!(pick(name).unwrap().primary.selected, Selected::Direct),
            "{name}"
        );
    }
    let routed = pick("WithProxy").unwrap();
    assert_eq!(routed.primary.leaf, "A");
    assert!(routed.backup.is_none());
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_learns_cross_site_choices_from_moderate_delays_on_selected_flows() {
    use billow_kernel::groups::{SmartObservation::FirstResponse, SmartReason};
    let dir = temp_dir("smart-warmup");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    let mut trials = [0; 2];
    for round in 0..64 {
        for (i, (host, a_ms, b_ms, preferred)) in [
            ("first.example.com", 100, 300, "A"),
            ("second.example.net", 150, 10, "B"),
        ]
        .into_iter()
        .enumerate()
        {
            let selected = smart_plan(&groups, "Daily", host, false).primary;
            if selected.smart[0].reason == SmartReason::Explore {
                trials[i] += 1;
            }
            if round >= 24 {
                assert_eq!(selected.leaf, preferred, "{host} at round {round}");
                assert_eq!(selected.smart[0].reason, SmartReason::Affinity);
            }
            let ms = if selected.leaf == "A" { a_ms } else { b_ms };
            groups.observe_smart(&selected, FirstResponse(Duration::from_millis(ms)));
        }
    }
    assert!(trials.iter().all(|n| (1..=4).contains(n)), "{trials:?}");
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_completed_comparison_preserves_affinity_until_the_incumbent_slows() {
    use billow_kernel::groups::{SmartObservation::FirstResponse, SmartReason};
    let dir = temp_dir("smart-comparable-routes");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    let pick = || smart_plan(&groups, "Daily", "login.example.org", false).primary;
    let mut sampled_alternative = false;
    // The two healthy routes share a fluctuating access link. Both must be
    // sampled, but a completed, unpromising sample should end that comparison.
    for ms in [140, 115, 135, 130, 145, 150, 120]
        .into_iter()
        .cycle()
        .take(40)
    {
        let flow = pick();
        if flow.leaf == "B" {
            assert!(
                !sampled_alternative,
                "repeated a completed, unpromising trial"
            );
            sampled_alternative = true;
            assert_eq!(flow.smart[0].reason, SmartReason::Explore);
        }
        groups.observe_smart(&flow, FirstResponse(Duration::from_millis(ms)));
    }
    assert!(sampled_alternative);
    // A has since slowed. B's old sample justifies a new comparison; only
    // confirmed evidence can promote it. No reset, synthetic probe or failure.
    let mut confirmed = false;
    for _ in 0..24 {
        let flow = pick();
        if flow.leaf == "B" {
            confirmed |= flow.smart[0].reason == SmartReason::Explore;
        }
        let ms = if flow.leaf == "A" { 300 } else { 125 };
        groups.observe_smart(&flow, FirstResponse(Duration::from_millis(ms)));
    }
    assert!(confirmed);
    let steady = pick();
    assert_eq!(steady.leaf, "B");
    assert_eq!(steady.smart[0].reason, SmartReason::Affinity);
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_requires_confirmation_of_an_apparently_faster_trial() {
    use billow_kernel::groups::{SmartObservation::FirstResponse, SmartReason};
    let dir = temp_dir("smart-trial-outlier");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    let mut b_samples = 0;
    for _ in 0..40 {
        let flow = smart_plan(&groups, "Daily", "pay.example.org", false).primary;
        let ms = if flow.leaf == "B" {
            assert_eq!(flow.smart[0].reason, SmartReason::Explore);
            b_samples += 1;
            if b_samples == 1 {
                30
            } else {
                160
            }
        } else {
            130
        };
        groups.observe_smart(&flow, FirstResponse(Duration::from_millis(ms)));
    }
    assert_eq!(b_samples, 2);
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_shared_slow_response_keeps_the_incumbent_after_both_routes_slow() {
    use billow_kernel::groups::SmartObservation::FirstResponse;
    let dir = temp_dir("smart-slow-comparison");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    let pick = || smart_plan(&groups, "Daily", "login.example.org", false).primary;
    for _ in 0..24 {
        let flow = pick();
        assert_eq!(flow.leaf, "A");
        groups.observe_smart(&flow, FirstResponse(Duration::from_millis(8)));
    }
    // A slows first. Switch to the demonstrably faster B.
    for _ in 0..12 {
        let flow = pick();
        let ms = if flow.leaf == "A" { 100 } else { 8 };
        groups.observe_smart(&flow, FirstResponse(Duration::from_millis(ms)));
    }
    // The site now slows for B too. A's long fast history must not present it
    // as a faster alternative when its last comparable samples were slow.
    let mut rechecks = 0;
    for _ in 0..24 {
        let flow = pick();
        if flow.leaf == "A" {
            assert_eq!(
                flow.smart[0].reason,
                billow_kernel::groups::SmartReason::Explore
            );
            rechecks += 1;
        }
        groups.observe_smart(&flow, FirstResponse(Duration::from_millis(95)));
    }
    assert!(rechecks <= 1, "repeated a completed slow-path comparison");
    assert_eq!(pick().leaf, "B");
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_rechecks_a_known_slow_alternative_when_the_incumbent_later_degrades() {
    use billow_kernel::groups::SmartObservation::FirstResponse;
    let dir = temp_dir("smart-changed-alternative");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    let pick = || smart_plan(&groups, "Daily", "assets.example.org", false).primary;
    // Seed a genuinely measured slow history for A and a fast one for B.
    for _ in 0..24 {
        let flow = pick();
        groups.observe_smart(
            &flow,
            FirstResponse(Duration::from_millis(if flow.leaf == "A" {
                110
            } else {
                8
            })),
        );
    }
    assert_eq!(pick().leaf, "B");
    // The formerly poor A recovered while B was serving this site. A healthy
    // incumbent would stay pinned; sustained deterioration warrants a recheck.
    for round in 0..16 {
        let flow = pick();
        if round >= 6 {
            assert_eq!(flow.leaf, "A", "failed to find the recovered alternative");
        }
        groups.observe_smart(
            &flow,
            FirstResponse(Duration::from_millis(if flow.leaf == "B" {
                105
            } else {
                8
            })),
        );
    }
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_rechecks_an_old_slow_trial_after_sustained_first_response_degradation() {
    use billow_kernel::groups::SmartObservation::FirstResponse;
    let dir = temp_dir("smart-stale-first-trial");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    let pick = || smart_plan(&groups, "Daily", "pay.example.org", false).primary;
    let mut trials = 0;
    for _ in 0..32 {
        let flow = pick();
        let ms = if flow.leaf == "A" {
            50
        } else {
            trials += 1;
            230
        };
        groups.observe_smart(&flow, FirstResponse(Duration::from_millis(ms)));
    }
    assert_eq!(trials, 1);
    for _ in 0..32 {
        let flow = pick();
        let ms = if flow.leaf == "A" { 160 } else { 5 };
        groups.observe_smart(&flow, FirstResponse(Duration::from_millis(ms)));
    }
    assert_eq!(pick().leaf, "B");
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_rechecks_mature_bulk_history_when_limits_reverse() {
    use billow_kernel::groups::SmartObservation::{FirstResponse, Transfer};
    let dir = temp_dir("smart-bulk-reversal");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    let pick = || smart_plan(&groups, "Daily", "media.example.org", false).primary;
    for (a, b, expected) in [(130, 10, "B"), (6, 128, "A")] {
        for _ in 0..32 {
            let flow = pick();
            groups.observe_smart(&flow, FirstResponse(Duration::from_millis(2)));
            let ms = if flow.leaf == "A" { a } else { b };
            groups.observe_smart(
                &flow,
                Transfer {
                    bytes: 1024 * 1024,
                    elapsed: Duration::from_millis(ms),
                },
            );
        }
        assert_eq!(pick().leaf, expected);
    }
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_adopts_confirmed_deep_reversals_and_keeps_the_winner_in_both_directions() {
    use billow_kernel::groups::{
        SmartObservation::{FirstResponse, Transfer},
        SmartReason,
    };
    let dir = temp_dir("smart-deep-reversal");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    for (host, bulk) in [("pay.example.org", false), ("downloads.example.net", true)] {
        for (ms_a, ms_b, winner) in [(540, 8, "B"), (8, 130, "A"), (550, 8, "B")] {
            for i in 0..32 {
                let flow = smart_plan(&groups, "Daily", host, false).primary;
                if i >= 8 {
                    assert_eq!(flow.leaf, winner, "{host} round {i}");
                    assert_eq!(flow.smart[0].reason, SmartReason::Affinity);
                }
                let cost = Duration::from_millis(if flow.leaf == "A" { ms_a } else { ms_b });
                groups.observe_smart(
                    &flow,
                    FirstResponse(if bulk { Duration::from_millis(3) } else { cost }),
                );
                if bulk {
                    groups.observe_smart(
                        &flow,
                        Transfer {
                            bytes: 1024 * 1024,
                            elapsed: cost,
                        },
                    );
                }
            }
        }
        groups.reset_smart_history();
    }
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_bulk_improvement_respects_confirmed_first_response_regression() {
    use billow_kernel::groups::{
        SmartObservation::{FirstResponse, Transfer},
        SmartReason,
    };
    let dir = temp_dir("smart-competing-stages");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    let pick = || smart_plan(&groups, "Daily", "media.example.org", false).primary;
    for ms_a in [120, 550] {
        let mut tried_b = false;
        for i in 0..32 {
            let flow = pick();
            let (first, transfer) = if flow.leaf == "A" {
                (4, ms_a)
            } else {
                assert_eq!(flow.smart[0].reason, SmartReason::Explore);
                tried_b = true;
                (200, 6)
            };
            if i >= 12 {
                assert_eq!(flow.leaf, "A");
            }
            groups.observe_smart(&flow, FirstResponse(Duration::from_millis(first)));
            groups.observe_smart(
                &flow,
                Transfer {
                    bytes: 1024 * 1024,
                    elapsed: Duration::from_millis(transfer),
                },
            );
        }
        assert!(tried_b);
    }
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_small_responses_do_not_renew_an_unfinished_bulk_comparison() {
    use billow_kernel::groups::SmartObservation::{FirstResponse, Transfer};
    let dir = temp_dir("smart-unmeasured-trial");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    let pick = || smart_plan(&groups, "Daily", "pay.example.org", false).primary;
    for ms in [5; 12].into_iter().chain([160, 160]) {
        let flow = pick();
        assert_eq!(flow.leaf, "A");
        groups.observe_smart(&flow, FirstResponse(Duration::from_millis(2)));
        groups.observe_smart(
            &flow,
            Transfer {
                bytes: 1024 * 1024,
                elapsed: Duration::from_millis(ms),
            },
        );
    }
    let mut bulk_trials = 0;
    for _ in 0..36 {
        let flow = pick();
        if flow.leaf == "B" {
            bulk_trials += 1;
        }
        groups.observe_smart(&flow, FirstResponse(Duration::from_millis(2)));
        groups.observe_smart(
            &flow,
            Transfer {
                bytes: 1,
                elapsed: Duration::from_millis(2),
            },
        );
    }
    assert_eq!(bulk_trials, 1);
    for _ in 0..16 {
        let flow = pick();
        let ms = if flow.leaf == "A" { 160 } else { 5 };
        groups.observe_smart(&flow, FirstResponse(Duration::from_millis(2)));
        groups.observe_smart(
            &flow,
            Transfer {
                bytes: 1024 * 1024,
                elapsed: Duration::from_millis(ms),
            },
        );
    }
    assert_eq!(pick().leaf, "B");
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_near_instant_login_burst_preserves_the_incumbent_for_the_following_request() {
    use billow_kernel::groups::{SmartObservation::FirstResponse, SmartReason};
    let dir = temp_dir("smart-fast-login");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    let pick = || smart_plan(&groups, "Daily", "login.example.org", false).primary;
    for _ in 0..6 {
        groups.observe_smart(&pick(), FirstResponse(Duration::from_millis(2)));
    }
    let concurrent = (0..8).map(|_| pick()).collect::<Vec<_>>();
    for flow in concurrent {
        assert_eq!(flow.leaf, "A");
        groups.observe_smart(&flow, FirstResponse(Duration::from_millis(2)));
    }
    let after = pick();
    assert_eq!(after.leaf, "A");
    assert_eq!(after.smart[0].reason, SmartReason::Affinity);
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_mature_small_requests_do_not_hide_repeated_slow_bulk_downloads() {
    use billow_kernel::groups::SmartObservation::{FirstResponse, Transfer};
    let dir = temp_dir("smart-mature-bulk");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    let pick = || smart_plan(&groups, "Daily", "assets.example.org", false).primary;
    for _ in 0..32 {
        groups.observe_smart(&pick(), FirstResponse(Duration::from_millis(2)));
    }
    for round in 0..12 {
        let flow = pick();
        if round >= 6 {
            assert_eq!(flow.leaf, "B", "a fast first byte did not mask a slow body");
        }
        groups.observe_smart(&flow, FirstResponse(Duration::from_millis(2)));
        let elapsed = Duration::from_millis(if flow.leaf == "A" { 250 } else { 8 });
        groups.observe_smart(&flow, Transfer { bytes: 1024 * 1024, elapsed });
    }
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_stable_site_requires_repeated_slow_responses_to_switch() {
    use billow_kernel::groups::{SmartObservation::FirstResponse, SmartReason};
    let dir = temp_dir("smart-payment");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    let pick = || smart_plan(&groups, "Daily", "pay.example.org", false).primary;
    for _ in 0..32 {
        groups.observe_smart(&pick(), FirstResponse(Duration::from_millis(15)));
    }
    let incumbent = pick();
    assert_eq!(incumbent.smart[0].reason, SmartReason::Affinity);
    groups.observe_smart(&incumbent, FirstResponse(Duration::from_secs(1)));
    let next = pick();
    assert_eq!(next.leaf, incumbent.leaf);
    assert_eq!(next.smart[0].reason, SmartReason::Affinity);
    groups.observe_smart(&next, FirstResponse(Duration::from_millis(15)));
    groups.observe_smart(&pick(), FirstResponse(Duration::from_millis(15)));
    for _ in 0..2 {
        let candidate = pick();
        assert_eq!(candidate.leaf, incumbent.leaf);
        groups.observe_smart(&candidate, FirstResponse(Duration::from_secs(1)));
    }
    let confirmation = pick();
    assert_ne!(confirmation.leaf, incumbent.leaf);
    assert_eq!(confirmation.smart[0].reason, SmartReason::Explore);
    groups.observe_smart(&confirmation, FirstResponse(Duration::from_millis(15)));
    let promoted = pick();
    assert_ne!(promoted.leaf, incumbent.leaf);
    assert_eq!(promoted.smart[0].reason, SmartReason::Degraded);
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn smart_nested_warmup_allows_one_trial_across_concurrent_resolutions() {
    use billow_kernel::groups::{SmartObservation::FirstResponse, SmartReason};
    let dir = temp_dir("smart-nested-exploration");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    let pick = || smart_plan(&groups, "Outer", "login.example.com", false).primary;
    for _ in 0..4 {
        groups.observe_smart(&pick(), FirstResponse(Duration::from_millis(100)));
    }
    let barrier = std::sync::Barrier::new(13);
    std::thread::scope(|workers| {
        let handles: Vec<_> = (0..12)
            .map(|_| {
                workers.spawn(|| {
                    barrier.wait();
                    pick()
                })
            })
            .collect();
        barrier.wait();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|c| c.leaf == "B").count(), 1);
        let trial = results.iter().find(|c| c.leaf == "B").unwrap();
        assert_eq!(trial.smart[1].reason, SmartReason::Explore);
    });
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn smart_delayed_vless_response_failure_changes_only_the_next_request() {
    let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup = spawn_socks5_node();
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let target = format!("127.0.0.1:{}", echo.port).parse().unwrap();
    let dir = temp_dir("smart-vless-delayed");
    let yaml = format!("mixed-port: {}\nproxy-providers:\n  peers:\n    type: inline\n    payload:\n      - {{name: A, type: vless, server: 127.0.0.1, port: {}, uuid: 00112233-4455-6677-8899-aabbccddeeff}}\n      - {{name: B, type: socks5, server: 127.0.0.1, port: {}}}\nproxy-groups:\n  - {{name: Daily, type: smart, use: [peers]}}\nrules: ['MATCH,Daily']\n",
        free_port(), primary.local_addr().unwrap().port(), backup.port);
    let (mut kernel, _) = start(&yaml, &dir, None);
    tokio::time::timeout(Duration::from_secs(4), async {
        let (received, _) = tokio::join!(connect_through(&kernel, target), async {
            let (mut client, _) = primary.accept().await.unwrap();
            let mut header = [0; 26];
            client.read_exact(&mut header).await.unwrap();
            let mut payload = [0; 4];
            client.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"ping");
            // EOF before the two-byte VLESS response prefix is a protocol failure.
        });
        assert!(received.is_empty());
        assert_eq!(backup.connections.load(Ordering::Relaxed), 0);
        assert_eq!(connect_through(&kernel, target).await, "ping");
        assert_eq!(backup.connections.load(Ordering::Relaxed), 1);
    }).await.expect("the next request reached the healthy alternative");
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smart_host_network_events_stop_probes_and_resume_the_first_real_request() {
    let node = spawn_http_proxy_node(ProxyNodeMode::Forward);
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let dir = temp_dir("smart-host-network");
    let yaml = format!(
        "{}external-controller: 127.0.0.1:0\n",
        config_with(free_port(), &http_proxy_line("A", node.port),
            "  - {name: S, type: smart, proxies: [A], url: 'http://127.0.0.1:1/health', interval: 1, lazy: false}",
            "  - MATCH,S"),
    );
    let (mut kernel, _) = start(&yaml, &dir, None);
    let controller = kernel.controller_addrs().0.unwrap();
    let groups = kernel.groups();
    assert!(wait_until(Duration::from_secs(2), || node.connections.load(Ordering::SeqCst) > 0).await);
    let target = format!("127.0.0.1:{}", echo.port);
    let (mut flow, _) = http_connect(kernel.listen_addr(), &target).await.unwrap();
    for kind in ["dns", "sleep", "resume"] {
        network_event(controller, kind).await;
        if kind == "sleep" { assert_eq!(groups.probe_all().await, 0); }
        flow.write_all(b"call").await.unwrap();
        let mut got = [0; 4];
        tokio::time::timeout(Duration::from_secs(2), flow.read_exact(&mut got)).await.unwrap().unwrap();
        assert_eq!(&got, b"call", "{kind} must preserve an existing healthy socket");
    }
    network_event(controller, "offline").await;
    let mut byte = [0];
    let read = tokio::time::timeout(Duration::from_secs(2), flow.read(&mut byte)).await.unwrap();
    assert!(matches!(read, Ok(0) | Err(_)));
    assert_eq!(groups.probe_all().await, 0);
    let stopped = node.connections.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1150)).await;
    assert_eq!(node.connections.load(Ordering::SeqCst), stopped);
    network_event(controller, "changed").await;
    assert_eq!(connect_through(&kernel, target.parse().unwrap()).await, "ping");

    // A valid reload retires both scheduled and manual checks using the old
    // profile. Keep the upstream silent to distinguish cancellation from timeout.
    let stalled = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let health_url = format!("http://{}/health", stalled.local_addr().unwrap());
    let stalled_yaml = yaml
        .replace("http://127.0.0.1:1/health", &health_url)
        .replace("interval: 1, lazy:", "interval: 3600, timeout: 30000, lazy:");
    kernel.reload(&stalled_yaml).unwrap();
    let retired = kernel.groups();
    let controller = kernel.controller_addrs().0.unwrap();
    let (mut live, _) = http_connect(kernel.listen_addr(), &target).await.unwrap();
    let mut manual = tokio::net::TcpStream::connect(controller).await.unwrap();
    manual.write_all(format!(
        "GET /proxies/A/delay?timeout=30000&url={health_url} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    ).as_bytes()).await.unwrap();
    let mut checks = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        for _ in 0..2 {
            let (socket, _) = stalled.accept().await.unwrap();
            let mut socket = tokio::io::BufReader::new(socket);
            let mut request = String::new();
            socket.read_line(&mut request).await.unwrap();
            assert!(request.starts_with("HEAD /health "), "{request}");
            while !request.ends_with("\r\n\r\n") {
                assert_ne!(socket.read_line(&mut request).await.unwrap(), 0);
            }
            checks.push(socket);
        }
    }).await.expect("both checks reached the health endpoint");
    kernel.reload(&yaml).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        for mut check in checks {
            assert!(matches!(check.read(&mut byte).await, Ok(0) | Err(_)));
        }
        let mut response = String::new();
        manual.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 503"), "{response}");
    }).await.expect("reload cancelled the old health checks");
    assert_eq!(retired.probe_all().await, 0);
    live.write_all(b"call").await.unwrap();
    let mut echoed = [0; 4];
    tokio::time::timeout(Duration::from_secs(2), live.read_exact(&mut echoed)).await.unwrap().unwrap();
    assert_eq!(&echoed, b"call");
    kernel.stop().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn smart_profile_restart_reload_and_removed_members_have_separate_histories() {
    use billow_kernel::groups::{SmartObservation::FirstResponse, SmartReason};

    let dir = temp_dir("smart-profile-lifecycle");
    let port = free_port();
    let config = |id: &str, members: &str| {
        format!("mixed-port: {port}\nprofile: {{x-billow-profile-id: {id}}}\nproxies:\n  - {{name: A, type: socks5, server: 127.0.0.1, port: 1}}\n  - {{name: B, type: socks5, server: 127.0.0.1, port: 2}}\nproxy-groups:\n  - {{name: Daily, type: smart, proxies: [{members}]}}\nrules: ['MATCH,Daily']\n")
    };
    let first = config("profile-one", "A");
    let (mut kernel, _) = start(&first, &dir, Some(dir.clone()));
    let old = kernel.groups();
    let token = smart_plan(&old, "Daily", "accounts.example", false).primary;
    for _ in 0..2 {
        old.observe_smart(&token, FirstResponse(Duration::from_millis(10)));
    }
    assert_eq!(old.group_status("Daily").unwrap().now, "A");
    assert!(kernel.reload("mixed-port: [").is_err());
    assert_eq!(kernel.groups().group_status("Daily").unwrap().now, "A");
    let expanded = config("profile-one", "A,B");
    kernel.reload(&expanded).unwrap();
    assert_eq!(
        kernel.groups().group_status("Daily").unwrap().now,
        "A",
        "adding a candidate preserves the established site"
    );
    assert!(old
        .resolve_dial_plan(
            Action::Group(old.group_index("Daily").unwrap()),
            &billow_kernel::rules::Target::new("new.test", None),
            true,
            false
        )
        .is_err());
    old.observe_smart(&token, FirstResponse(Duration::from_secs(2)));

    kernel.reload(&config("profile-two", "A,B")).unwrap();
    assert!(kernel
        .groups()
        .group_status("Daily")
        .unwrap()
        .now
        .is_empty());
    kernel.reload(&expanded).unwrap();
    assert_eq!(kernel.groups().group_status("Daily").unwrap().now, "A");
    kernel.stop().unwrap();
    let (mut restarted, _) = start(&expanded, &dir, Some(dir.clone()));
    let restored = smart_plan(&restarted.groups(), "Daily", "accounts.example", false).primary;
    assert_eq!(restored.smart[0].reason, SmartReason::Affinity);
    assert_eq!(restored.leaf, "A");
    restarted.reload(&config("profile-one", "B")).unwrap();
    assert!(restarted
        .groups()
        .group_status("Daily")
        .unwrap()
        .now
        .is_empty());
    restarted.reload(&expanded).unwrap();
    assert_eq!(
        smart_plan(&restarted.groups(), "Daily", "accounts.example", false)
            .primary
            .smart[0]
            .reason,
        SmartReason::ColdStart
    );
    restarted.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smart_dialer_group_recovers_the_same_chained_tcp_request() {
    let hop = spawn_socks5_node();
    let exit = spawn_socks5_node();
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let dir = temp_dir("smart-dialer-recovery");
    let yaml = format!(
        concat!(
            "mixed-port: {}\nlog-level: silent\n",
            "proxies:\n  - {{name: Exit, type: socks5, server: 127.0.0.1, port: {}, dialer-proxy: Via}}\n",
            "proxy-providers:\n  peers:\n    type: inline\n    payload:\n",
            "      - {{name: Six, type: socks5, server: '::1', port: {2}}}\n",
            "      - {{name: Four, type: socks5, server: 127.0.0.1, port: {2}}}\n",
            "proxy-groups: [{{name: Via, type: smart, use: [peers]}}]\nrules: ['MATCH,Exit']\n",
        ),
        free_port(), exit.port, hop.port,
    );
    let (mut kernel, _) = start(&yaml, &dir, None);
    let target = format!("127.0.0.1:{}", echo.port);
    for expected in 1..=2 {
        let (mut stream, status) = http_connect(kernel.listen_addr(), &target).await.unwrap();
        assert!(status.contains("200"), "{status}");
        stream.write_all(b"ping").await.unwrap();
        let mut reply = [0; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
        assert_eq!(hop.connections.load(Ordering::Relaxed), expected);
        assert_eq!(exit.connections.load(Ordering::Relaxed), expected);
        assert_eq!(echo.connections.load(Ordering::Relaxed), expected);
        if expected == 1 {
            let next = smart_plan(&kernel.groups(), "Via", "127.0.0.1", false).primary;
            assert_eq!(next.leaf, "Four");
            assert_eq!(next.smart[0].reason, billow_kernel::groups::SmartReason::Affinity);
        }
    }
    kernel.stop().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smart_dialer_attributes_handshake_rejection_to_the_hop_that_failed() {
    let rejected = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rejected_port = rejected.local_addr().unwrap().port();
    let reject_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = rejected.accept().await {
            let mut greeting = [0; 3];
            if stream.read_exact(&mut greeting).await.is_ok() {
                assert_eq!(greeting, [5, 1, 0]);
                let _ = stream.write_all(&[5, 0xff]).await;
            }
        }
    });
    let healthy_hop = spawn_socks5_node();
    let healthy_exit = spawn_socks5_node();
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let target: SocketAddr = format!("127.0.0.1:{}", echo.port).parse().unwrap();
    let dir = temp_dir("smart-dialer-handshake");
    let configuration = |exit, primary, spare| format!(
        concat!(
            "mixed-port: {}\nlog-level: silent\n",
            "proxies: [{{name: Exit, type: socks5, server: 127.0.0.1, port: {}, dialer-proxy: Via}}]\n",
            "proxy-providers:\n  peers:\n    type: inline\n    payload:\n",
            "      - {{name: First, type: socks5, server: 127.0.0.1, port: {}}}\n",
            "      - {{name: Spare, type: socks5, server: 127.0.0.1, port: {}}}\n",
            "proxy-groups: [{{name: Via, type: smart, use: [peers]}}]\nrules: ['MATCH,Exit']\n",
        ),
        free_port(), exit, primary, spare,
    );
    let good = configuration(healthy_exit.port, rejected_port, healthy_hop.port);
    let (mut kernel, _) = start(&good, &dir, None);
    assert_eq!(connect_through(&kernel, target).await, "ping");
    kernel.stop().unwrap();
    let never_dialed = spawn_socks5_node();
    let bad = configuration(rejected_port, healthy_hop.port, never_dialed.port);
    let (mut kernel, _) = start(&bad, &dir, None);
    let (_, status) = http_connect(kernel.listen_addr(), &target.to_string()).await.unwrap();
    assert!(status.contains("502"), "{status}");
    assert_eq!(never_dialed.connections.load(Ordering::Relaxed), 0);
    assert_eq!(echo.connections.load(Ordering::Relaxed), 1);
    kernel.stop().unwrap();
    reject_task.abort();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smart_dialer_hedges_a_learned_stall_only_while_the_lower_hop_is_pending() {
    use std::sync::{atomic::AtomicU64, Arc};

    let lower_delay = Arc::new(AtomicU64::new(0));
    let exit_delay = Arc::new(AtomicU64::new(0));
    let primary = spawn_socks5_node_with_handshake_delay(lower_delay.clone());
    let spare = spawn_socks5_node();
    let exit = spawn_socks5_node_with_handshake_delay(exit_delay.clone());
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let target = SocketAddr::from(([127, 0, 0, 1], echo.port));
    let dir = temp_dir("smart-dialer-stall");
    let yaml = format!(
        concat!(
            "mixed-port: {}\nlog-level: silent\n",
            "proxies: [{{name: Exit, type: socks5, server: 127.0.0.1, port: {}, dialer-proxy: Via}}]\n",
            "proxy-providers:\n  peers:\n    type: inline\n    payload:\n",
            "      - {{name: First, type: socks5, server: 127.0.0.1, port: {}}}\n",
            "      - {{name: Spare, type: socks5, server: 127.0.0.1, port: {}}}\n",
            "proxy-groups: [{{name: Via, type: smart, use: [peers]}}]\nrules: ['MATCH,Exit']\n",
        ),
        free_port(), exit.port, primary.port, spare.port,
    );
    let (mut kernel, _) = start(&yaml, &dir, None);
    for _ in 0..3 {
        assert_eq!(connect_through(&kernel, target).await, "ping");
    }
    exit_delay.store(2000, Ordering::Relaxed);
    assert!(tokio::time::timeout(Duration::from_millis(350), connect_through(&kernel, target)).await.is_err());
    assert_eq!(spare.connections.load(Ordering::Relaxed), 0);

    exit_delay.store(0, Ordering::Relaxed);
    lower_delay.store(2000, Ordering::Relaxed);
    assert_eq!(
        tokio::time::timeout(Duration::from_millis(1200), connect_through(&kernel, target)).await.unwrap(),
        "ping",
    );
    assert_eq!(primary.connections.load(Ordering::Relaxed), 5);
    assert_eq!(spare.connections.load(Ordering::Relaxed), 1);
    assert_eq!(echo.connections.load(Ordering::Relaxed), 4);
    kernel.stop().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smart_unreachable_ipv6_leaf_recovers_using_ipv4_in_the_same_client_request() {
    let node = spawn_http_proxy_node(ProxyNodeMode::Forward);
    let echo = spawn_endpoint(EchoMode::Echo).await;
    // The proxy listens only on IPv4. The provider keeps startup probes out
    // of this test so the real client request starts with the IPv6 leaf.
    let yaml = format!(
        concat!(
            "mixed-port: {0}\nlog-level: silent\n",
            "proxy-providers:\n  peers:\n    type: inline\n    payload:\n",
            "      - {{name: Six, type: http, server: '::1', port: {1}}}\n",
            "      - {{name: Four, type: http, server: 127.0.0.1, port: {1}}}\n",
            "proxy-groups: [{{name: S, type: smart, use: [peers]}}]\nrules: ['MATCH,S']\n",
        ),
        free_port(), node.port,
    );
    let dir = temp_dir("smart-v4-fallback");
    let (mut kernel, _) = start(&yaml, &dir, None);
    let initial = smart_plan(&kernel.groups(), "S", "127.0.0.1", false);
    assert_eq!(initial.primary.leaf, "Six");
    assert_eq!(initial.backup.unwrap().leaf, "Four");
    let dest = format!("127.0.0.1:{}", echo.port);
    let (mut s, status) = tokio::time::timeout(Duration::from_secs(2), http_connect(kernel.listen_addr(), &dest)).await.unwrap().unwrap();
    assert!(status.contains("200"), "{status}");
    s.write_all(b"one").await.unwrap();
    let mut reply = [0; 3];
    s.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"one");
    let connects = node.heads.lock().unwrap().iter().filter(|line| line.contains(&dest)).count();
    assert_eq!(connects, 1);
    assert_eq!(echo.connections.load(Ordering::Relaxed), 1);
    drop(s);

    let health = spawn_endpoint(EchoMode::Health { delay: Duration::ZERO, status: 204 }).await;
    let nested = yaml
        .replace("    payload:", &format!(
            "    health-check: {{enable: true, url: 'http://127.0.0.1:{}/health', interval: 600}}\n    payload:",
            health.port
        ))
        .replace(
            "proxy-groups: [{name: S, type: smart, use: [peers]}]",
            "proxy-groups: [{name: AUTO, type: url-test, use: [peers]}, {name: S, type: smart, proxies: [AUTO]}]",
        ) + "external-controller: 127.0.0.1:0\n";
    kernel.reload(&nested).unwrap();
    let groups = kernel.groups();
    assert!(wait_until(Duration::from_secs(3), || {
        groups.group_status("AUTO").is_some_and(|status| {
            status.members.iter().any(|member| member.name == "Four" && member.delay.is_some())
        })
    }).await);
    let controller = kernel.controller_addrs().0.unwrap();
    for event in ["sleep", "changed", "resume"] {
        network_event(controller, event).await;
    }
    assert_eq!(groups.group_status("AUTO").unwrap().now, "Six");
    let (mut s, status) = tokio::time::timeout(Duration::from_secs(2), http_connect(kernel.listen_addr(), &dest)).await.unwrap().unwrap();
    assert!(status.contains("200"), "the first request after wake must recover through the same nested group: {status}");
    s.write_all(b"two").await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut reply)).await.unwrap().unwrap();
    assert_eq!(&reply, b"two");
    let connects = node.heads.lock().unwrap().iter().filter(|line| line.contains(&dest)).count();
    assert_eq!(connects, 2);
    assert_eq!(echo.connections.load(Ordering::Relaxed), 2);
    drop(s);
    kernel.stop().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smart_waits_to_hedge_a_cooling_node_and_rechecks_it_afterward() {
    use billow_kernel::{groups::SmartObservation, rules::Target, NetworkKind};

    let recovering = spawn_http_proxy_node(ProxyNodeMode::Forward);
    let incumbent = spawn_http_proxy_node(ProxyNodeMode::ForwardWithHandshakeDelay(
        Duration::from_millis(160),
    ));
    let echo = spawn_endpoint(EchoMode::Echo).await;
    let target: SocketAddr = format!("127.0.0.1:{}", echo.port).parse().unwrap();
    let dir = temp_dir("smart-hedge-cooling");
    let yaml = format!(
        concat!(
            "mixed-port: {}\nlog-level: silent\n",
            "proxy-providers:\n  peers:\n    type: inline\n    payload:\n",
            "      - {{name: A, type: http, server: 127.0.0.1, port: {}}}\n",
            "      - {{name: B, type: http, server: 127.0.0.1, port: {}}}\n",
            "proxy-groups: [{{name: S, type: smart, use: [peers]}}]\nrules: ['MATCH,S']\n",
        ),
        free_port(), recovering.port, incumbent.port,
    );
    let (mut kernel, _) = start(&yaml, &dir, None);
    let groups = kernel.groups();
    let action = Action::Group(groups.group_index("S").unwrap());
    let destination = Target::new("", Some(target.ip()))
        .with_port(target.port())
        .with_network(NetworkKind::Tcp);
    let plan = || groups.resolve_dial_plan(action, &destination, true, false).unwrap();
    let now = std::time::Instant::now();
    groups.set_clock(std::sync::Arc::new(move || now));
    let failed = plan().primary;
    assert_eq!(failed.leaf, "A");
    groups.observe_smart(&failed, SmartObservation::TargetFailure);
    let healthy = plan().primary;
    assert_eq!(healthy.leaf, "B");
    for _ in 0..3 {
        groups.observe_smart(&healthy, SmartObservation::DialReady(Duration::from_millis(5)));
    }

    assert_eq!(connect_through(&kernel, target).await, "ping");
    assert_eq!(recovering.connections.load(Ordering::Relaxed), 0);
    assert_eq!(incumbent.connections.load(Ordering::Relaxed), 1);

    groups.set_clock(std::sync::Arc::new(move || now + Duration::from_secs(3)));
    assert_eq!(connect_through(&kernel, target).await, "ping");
    assert_eq!(recovering.connections.load(Ordering::Relaxed), 1);
    assert_eq!(echo.connections.load(Ordering::Relaxed), 2);
    kernel.stop().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn smart_provider_refresh_keeps_unchanged_flow_identity_and_readding_a_leaf_retires_it() {
    use billow_kernel::groups::SmartObservation::FirstResponse;
    let dir = temp_dir("smart-provider-incarnation");
    let mut kernel = smart_fixture(&dir);
    let groups = kernel.groups();
    let saved = smart_plan(&groups, "Daily", "voip.example", true).primary;
    assert_eq!(saved.leaf, "A");
    let path = dir.join("nodes.yaml");
    let original = std::fs::read_to_string(&path).unwrap();
    for bytes in [original.clone(), format!("{original}  - {{name: Extra, type: socks5, server: 127.0.0.1, port: 32199, udp: true}}\n")] {
        std::fs::write(&path, bytes).unwrap();
        kernel.update_proxy_provider("Sub").unwrap();
        groups.observe_smart(&saved, FirstResponse(Duration::from_millis(16)));
        assert_eq!(groups.group_status("Daily").unwrap().now, "A");
    }
    std::fs::write(
        &path,
        "proxies:\n  - {name: B, type: socks5, server: 127.0.0.1, port: 12346, udp: true}\n",
    )
    .unwrap();
    kernel.update_proxy_provider("Sub").unwrap();
    std::fs::write(&path, original).unwrap();
    kernel.update_proxy_provider("Sub").unwrap();
    groups.observe_smart(&saved, FirstResponse(Duration::from_millis(16)));
    assert!(groups.group_status("Daily").unwrap().now.is_empty());
    kernel.stop().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}
