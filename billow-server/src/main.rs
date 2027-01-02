#![allow(dead_code)]

#[path = "../../src-tauri/src/age_key.rs"]
mod age_key;
#[path = "../../src-tauri/src/backup.rs"]
mod backup;
#[path = "../../src-tauri/src/bundled_geo.rs"]
mod bundled_geo;
#[path = "../../src-tauri/src/custom_nodes.rs"]
mod custom_nodes;
#[path = "../../src-tauri/src/diagnostics.rs"]
mod diagnostics;
#[path = "../../src-tauri/src/engine.rs"]
mod engine;
#[path = "../../native-kernel/crates/billow-kernel/src/http_url.rs"]
mod http_url;
#[path = "../../src-tauri/src/i18n.rs"]
mod i18n;
#[path = "../../src-tauri/src/kernel.rs"]
mod kernel;
#[path = "../../src-tauri/src/lan_guard.rs"]
mod lan_guard;
#[path = "../../src-tauri/src/mcp.rs"]
mod mcp_core;
#[path = "../../src-tauri/src/mrs.rs"]
mod mrs;
#[path = "../../src-tauri/src/nodes.rs"]
mod nodes;
#[path = "../../src-tauri/src/override_engine.rs"]
mod override_engine;
#[path = "../../src-tauri/src/override_library.rs"]
mod override_library;
#[path = "../../src-tauri/src/packed.rs"]
mod packed;
#[path = "../../src-tauri/src/probe.rs"]
mod probe;
#[path = "../../src-tauri/src/profile.rs"]
mod profile;
#[path = "../../src-tauri/src/resources.rs"]
mod resources;
#[path = "../../src-tauri/src/secret_store.rs"]
mod secret_store;
#[path = "../../src-tauri/src/shell.rs"]
mod shell;
#[path = "../../src-tauri/src/snapshots.rs"]
mod snapshots;
#[path = "../../src-tauri/src/sync.rs"]
mod sync;
#[path = "../../src-tauri/src/takeover.rs"]
mod takeover;
#[path = "../../src-tauri/src/traffic_history.rs"]
mod traffic_history;
#[path = "../../src-tauri/src/traffic_insights.rs"]
mod traffic_insights;
#[path = "../../src-tauri/src/traffic_links.rs"]
mod traffic_links;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "../../src-tauri/src/unix_probe.rs"]
mod unix_probe;
#[path = "../../src-tauri/src/visual_providers.rs"]
mod visual_providers;
#[path = "../../src-tauri/src/visual_rules.rs"]
mod visual_rules;
#[path = "../../src-tauri/src/wifi_scene.rs"]
mod wifi_scene;
#[path = "../../src-tauri/src/win_firewall.rs"]
mod win_firewall;
#[path = "../../src-tauri/src/wsl.rs"]
mod wsl;

#[allow(unused_imports)]
pub(crate) use profile::app_rules;
#[allow(unused_imports)]
pub(crate) use profile::inbounds;

mod auth;
mod mcp;
mod rpc;
mod shims;
mod web;

#[allow(unused_imports)]
pub(crate) use shims::{
    BgTask, PacketStaging, android_metric_demand, android_traffic_available,
    controller_metrics_requested, hotkeys, ios_vpn, lan_ipv4, macos_tray_speed_sample, shutdown,
    spawn_bg, tray, wake_android_status, win_service,
};
#[cfg(target_os = "windows")]
#[allow(unused_imports)]
pub(crate) use shims::{elevation, win_process, win_proxy};

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;

use crate::auth::AuthState;
use crate::engine::Engine;
use crate::rpc::ServerState;

// Both editions share this crate. Report the version of the distributed archive.
const SERVER_VERSION: &str = match option_env!("BILLOW_SERVER_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};

#[derive(Debug, Clone)]
struct CliConfig {
    listen: String,
    data_dir: PathBuf,
    secret: Option<String>,
    no_auth: bool,
    engine: Option<Engine>,
    mihomo_path: Option<PathBuf>,
    rust_kernel_path: Option<PathBuf>,
    geo_dir: Option<PathBuf>,
    web_dir: Option<PathBuf>,
    auto_connect: bool,
    enable_tun: Option<bool>,
    allow_lan: Option<bool>,
    mcp_http: Option<bool>,
    mcp_port: Option<u16>,
}

impl CliConfig {
    fn parse() -> Result<Self, String> {
        let mut listen = env_non_empty("BILLOW_WEB_LISTEN")
            .unwrap_or_else(|| "0.0.0.0:9090".to_string());
        let mut data_dir = shims::default_server_data_dir();
        let mut secret = env_non_empty("BILLOW_WEB_SECRET");
        let mut no_auth = env_truthy("BILLOW_WEB_NO_AUTH");
        let mut engine = env_non_empty("BILLOW_ENGINE").and_then(|s| parse_engine_flag(&s));
        let mut mihomo_path = env_non_empty("BILLOW_MIHOMO_PATH")
            .or_else(|| env_non_empty("BILLOW_KERNEL_PATH"))
            .map(PathBuf::from);
        let mut rust_kernel_path = env_non_empty("BILLOW_RUST_KERNEL_PATH").map(PathBuf::from);
        let mut geo_dir = env_non_empty("BILLOW_GEO_DIR").map(PathBuf::from);
        let mut web_dir = env_non_empty("BILLOW_WEB_DIR").map(PathBuf::from);
        let mut auto_connect = env_truthy("BILLOW_AUTO_CONNECT");
        let mut enable_tun = env_flag("BILLOW_TUN")?;
        let mut allow_lan = env_flag("BILLOW_ALLOW_LAN")?;
        let mut mcp_http = env_flag("BILLOW_MCP_HTTP")?;
        let mut mcp_port = env_non_empty("BILLOW_MCP_PORT")
            .map(|p| {
                p.parse::<u16>()
                    .map_err(|_| format!("invalid BILLOW_MCP_PORT '{p}'"))
            })
            .transpose()?;

        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-h" | "--help" => {
                    print_usage();
                    std::process::exit(0);
                }
                "-V" | "--version" => {
                    println!("billow-server {}", SERVER_VERSION);
                    std::process::exit(0);
                }
                "-l" | "--listen" => {
                    listen = next_arg(&mut args, "--listen")?;
                }
                "-d" | "--data-dir" => {
                    data_dir = PathBuf::from(next_arg(&mut args, "--data-dir")?);
                }
                "-s" | "--secret" => {
                    secret = Some(next_arg(&mut args, "--secret")?);
                }
                "--no-auth" => {
                    no_auth = true;
                }
                "-e" | "--engine" => {
                    let raw = next_arg(&mut args, "--engine")?;
                    engine = Some(
                        parse_engine_flag(&raw)
                            .ok_or_else(|| format!("invalid --engine '{raw}', expected mihomo or rust"))?,
                    );
                }
                "--kernel-path" | "--mihomo-path" => {
                    mihomo_path = Some(PathBuf::from(next_arg(&mut args, &arg)?));
                }
                "--rust-kernel-path" => {
                    rust_kernel_path = Some(PathBuf::from(next_arg(&mut args, "--rust-kernel-path")?));
                }
                "--geo-dir" => {
                    geo_dir = Some(PathBuf::from(next_arg(&mut args, "--geo-dir")?));
                }
                "--web-dir" => {
                    web_dir = Some(PathBuf::from(next_arg(&mut args, "--web-dir")?));
                }
                "--auto-connect" => {
                    auto_connect = true;
                }
                "--tun" => {
                    enable_tun = Some(true);
                }
                "--lan" | "--allow-lan" => {
                    allow_lan = Some(true);
                }
                "--no-lan" => {
                    allow_lan = Some(false);
                }
                "--mcp-http" => {
                    mcp_http = Some(true);
                }
                "--mcp-port" => {
                    let raw = next_arg(&mut args, "--mcp-port")?;
                    let parsed = raw
                        .parse::<u16>()
                        .map_err(|_| format!("invalid --mcp-port '{raw}'"))?;
                    mcp_port = Some(parsed);
                    mcp_http = Some(true);
                }
                other => {
                    return Err(format!("unknown argument: {other} (run with --help)"));
                }
            }
        }

        Ok(Self {
            listen,
            data_dir,
            secret,
            no_auth,
            engine,
            mihomo_path,
            rust_kernel_path,
            geo_dir,
            web_dir,
            auto_connect,
            enable_tun,
            allow_lan,
            mcp_http,
            mcp_port,
        })
    }
}

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn env_flag(name: &str) -> Result<Option<bool>, String> {
    match env_non_empty(name).map(|v| v.to_ascii_lowercase()).as_deref() {
        None => Ok(None),
        Some("1" | "true" | "yes" | "on") => Ok(Some(true)),
        Some("0" | "false" | "no" | "off") => Ok(Some(false)),
        _ => Err(format!("{name} must be 1 or 0")),
    }
}

fn env_truthy(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

fn next_arg(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn parse_engine_flag(raw: &str) -> Option<Engine> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mihomo" | "clash" => Some(Engine::Mihomo),
        "rust" | "billow-rust" | "billow_rust" | "native" => Some(Engine::Rust),
        _ => None,
    }
}

fn print_usage() {
    println!(
        "billow-server {} — Headless Billow Web Panel & Soft-Router Daemon

USAGE:
  billow-server [OPTIONS]

OPTIONS:
  -l, --listen <ADDR:PORT>        HTTP bind address (default: 0.0.0.0:9090, env: BILLOW_WEB_LISTEN)
  -d, --data-dir <PATH>           Persistent data directory (env: BILLOW_DATA_DIR)
  -s, --secret <PASSWORD>         Access password / Bearer token (env: BILLOW_WEB_SECRET)
      --no-auth                   Disable Web UI authentication (env: BILLOW_WEB_NO_AUTH=1)
  -e, --engine <mihomo|rust>      Preferred proxy kernel engine (env: BILLOW_ENGINE)
      --mihomo-path <PATH>        Explicit Mihomo binary path (env: BILLOW_MIHOMO_PATH)
      --rust-kernel-path <PATH>   Explicit billow-kernel binary path (env: BILLOW_RUST_KERNEL_PATH)
      --geo-dir <PATH>            GEO database directory (env: BILLOW_GEO_DIR)
      --web-dir <PATH>            External frontend dist/ override (env: BILLOW_WEB_DIR)
      --auto-connect              Connect active profile automatically on boot (env: BILLOW_AUTO_CONNECT=1)
      --tun                       Enable TUN mode on boot (env: BILLOW_TUN=1)
      --allow-lan / --no-lan      Enable/disable LAN proxy sharing (default: enabled)
  -h, --help                      Show this help message
  -V, --version                   Show version",
        SERVER_VERSION
    );
}

struct AppCtx {
    state: Arc<ServerState>,
    auth: Arc<AuthState>,
    web_dir: Option<PathBuf>,
    listen: String,
    stopping: tokio::sync::watch::Receiver<bool>,
}

#[derive(Serialize)]
struct AuthStatusResponse {
    mode: &'static str,
    auth_required: bool,
    authenticated: bool,
    version: &'static str,
    edition: String,
    listen: String,
    host_os: &'static str,
    host_arch: &'static str,
}

#[derive(Deserialize)]
struct LoginRequest {
    secret: String,
}

async fn handle_auth_status(
    State(ctx): State<Arc<AppCtx>>,
    headers: HeaderMap,
) -> Json<AuthStatusResponse> {
    let authenticated = ctx.auth.is_request_authenticated(&headers);
    let state = Arc::clone(&ctx.state);
    let edition = tokio::task::spawn_blocking(move || state.active_engine_label()).await.unwrap_or_default();
    Json(AuthStatusResponse {
        mode: "server",
        auth_required: ctx.auth.auth_required,
        authenticated,
        version: SERVER_VERSION,
        edition,
        listen: ctx.listen.clone(),
        host_os: std::env::consts::OS,
        host_arch: std::env::consts::ARCH,
    })
}

async fn handle_auth_login(
    State(ctx): State<Arc<AppCtx>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(req): Json<LoginRequest>,
) -> Response {
    if !ctx.auth.auth_required {
        return (StatusCode::OK, Json(json!({ "authenticated": true }))).into_response();
    }
    let ip = peer.ip();
    if !ctx.auth.check_rate_limit(ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "登录尝试过于频繁，请稍后再试" })),
        )
            .into_response();
    }
    if !ctx.auth.verify_secret(&req.secret) {
        ctx.auth.record_failure(ip);
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "访问密码不正确" })),
        )
            .into_response();
    }
    ctx.auth.clear_failures(ip);
    let token = ctx.auth.issue_session_token();
    let cookie = ctx.auth.build_set_cookie_header(&token);
    let mut resp = (StatusCode::OK, Json(json!({ "authenticated": true }))).into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

async fn handle_auth_logout() -> Response {
    let mut resp = (StatusCode::OK, Json(json!({ "authenticated": false }))).into_response();
    if let Ok(val) = HeaderValue::from_str(&AuthState::build_clear_cookie_header()) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

async fn handle_rpc(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(ctx): State<Arc<AppCtx>>,
    headers: HeaderMap,
    AxumPath(cmd): AxumPath<String>,
    body: axum::body::Body,
) -> Response {
    if !ctx.auth.is_request_authenticated(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }
    // Read large imports only after authentication and keep their memory use bounded.
    let Ok(body) = axum::body::to_bytes(body, 16 * 1024 * 1024).await else {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({ "error": "请求读取失败或超过 16 MiB 限制" })),
        ).into_response();
    };
    let args: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("invalid JSON request body: {err}") })),
                )
                    .into_response();
            }
        }
    };

    // On a router the default route often points to WAN. Prefer the interface
    // used to reach the panel client for the LAN address and QR code.
    if cmd == "lan_address"
        && let std::net::IpAddr::V4(ip) = peer.ip().to_canonical()
        && ip.is_private()
        && let Some(host) = shims::ipv4_towards(ip)
    {
        return Json(host).into_response();
    }
    let state = Arc::clone(&ctx.state);
    let sensitive = matches!(
        cmd.as_str(),
        "tailscale_login" | "tailscale_status" | "tailscale_ping" | "tailscale_logout"
    );
    let result = tokio::task::spawn_blocking(move || state.dispatch(&cmd, args)).await;
    let mut response = match result {
        Ok(Ok(value)) => (StatusCode::OK, Json(value)).into_response(),
        Ok(Err(err)) => (StatusCode::BAD_REQUEST, Json(json!({ "error": err }))).into_response(),
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("internal worker error: {join_err}") })),
        )
            .into_response(),
    };
    if sensitive {
        response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

async fn handle_events(
    State(ctx): State<Arc<AppCtx>>,
    headers: HeaderMap,
) -> Response {
    if !ctx.auth.is_request_authenticated(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }
    let rx = ctx.state.subscribe_events();
    let stream = BroadcastStream::new(rx).filter_map(|item| match item {
        Ok(ev) => {
            let data = serde_json::to_string(&ev.payload).unwrap_or_else(|_| "null".to_string());
            Some(Ok::<Event, std::convert::Infallible>(
                Event::default().event(ev.name).data(data),
            ))
        }
        Err(_) => None,
    });
    let mut stopping = ctx.stopping.clone();
    let stream = futures_util::StreamExt::take_until(stream, async move {
        let _ = stopping.wait_for(|stop| *stop).await;
    });
    let mut response = Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("ping"))
        .into_response();
    response.headers_mut().insert("x-accel-buffering", HeaderValue::from_static("no"));
    response
}

async fn handle_web_root(State(ctx): State<Arc<AppCtx>>) -> Response {
    web::serve_web_asset(ctx.web_dir.as_deref(), "", false)
}

async fn handle_web_path(
    State(ctx): State<Arc<AppCtx>>,
    AxumPath(path): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let gzip = headers.get_all(header::ACCEPT_ENCODING).iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("gzip"));
    web::serve_web_asset(ctx.web_dir.as_deref(), &path, gzip)
}

fn build_router(ctx: Arc<AppCtx>) -> Router {
    Router::new()
        .route("/api/auth/status", get(handle_auth_status))
        .route("/api/auth/login", post(handle_auth_login))
        .route("/api/auth/logout", post(handle_auth_logout))
        .route("/api/rpc/{cmd}", post(handle_rpc))
        .route("/api/events", get(handle_events))
        .route("/", get(handle_web_root))
        .route("/{*path}", get(handle_web_path))
        .with_state(ctx)
}

#[tokio::main]
async fn main() {
    shims::init_bg_runtime(tokio::runtime::Handle::current());

    let cfg = match CliConfig::parse() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("Error: {err}");
            std::process::exit(2);
        }
    };

    let auth = match AuthState::load_or_init(&cfg.data_dir, cfg.secret.clone(), cfg.no_auth) {
        Ok(a) => Arc::new(a),
        Err(err) => {
            eprintln!("Error initializing auth: {err}");
            std::process::exit(1);
        }
    };

    let addr: SocketAddr = match cfg.listen.parse() {
        Ok(a) => a,
        Err(err) => {
            eprintln!("Invalid --listen address '{}': {err}", cfg.listen);
            std::process::exit(2);
        }
    };

    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("Failed to bind {addr}: {err}");
            std::process::exit(1);
        }
    };

    let addr = listener.local_addr().expect("bound TCP listener");
    let state = Arc::new(ServerState::open(rpc::ServerInit {
        data_dir: cfg.data_dir.clone(),
        preferred_engine: cfg.engine,
        mihomo_path: cfg.mihomo_path.clone(),
        rust_kernel_path: cfg.rust_kernel_path.clone(),
        geo_dir: cfg.geo_dir.clone(),
        auto_connect: cfg.auto_connect,
        enable_tun: cfg.enable_tun,
        allow_lan: cfg.allow_lan,
    }));

    let (stop, stopping) = tokio::sync::watch::channel(false);
    let mcp_host = Arc::new(mcp::ServerMcpHost::open(
        &cfg.data_dir,
        Arc::clone(&state),
        cfg.mcp_http,
        cfg.mcp_port,
    ));
    state.attach_mcp(Arc::clone(&mcp_host));
    let ctx = Arc::new(AppCtx {
        stopping,
        state: Arc::clone(&state),
        auth: Arc::clone(&auth),
        web_dir: cfg.web_dir.clone(),
        listen: addr.to_string(),
    });

    let app = build_router(ctx);

    eprintln!("============================================================");
    eprintln!("  Billow Web Panel Server v{}", SERVER_VERSION);
    eprintln!("  Listen   : http://{addr}");
    if let Some(mcp_addr) = mcp_host.bound_addr() {
        eprintln!("  MCP HTTP : http://{mcp_addr}/mcp");
    }
    if addr.ip().is_unspecified() && addr.is_ipv4() {
        if let Some(ip) = lan_ipv4() {
            eprintln!("  LAN URL  : http://{ip}:{}", addr.port());
        }
    }
    eprintln!("  Data Dir : {}", cfg.data_dir.display());
    eprintln!("  Engine   : {}", state.active_engine_label());
    if auth.auth_required {
        if auth.auto_generated {
            eprintln!("  Password : generated in {}", cfg.data_dir.join("server.json").display());
        } else {
            eprintln!("  Auth     : enabled (password / Bearer token required)");
        }
    } else {
        eprintln!("  Auth     : DISABLED (--no-auth)");
    }
    eprintln!("============================================================");

    // Monitor the kernel and record traffic even when no browser is open.
    let poll_state = Arc::clone(&state);
    let monitor = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let s = Arc::clone(&poll_state);
            let _ = tokio::task::spawn_blocking(move || s.background_tick()).await;
        }
    });

    let shutdown_state = Arc::clone(&state);
    let shutdown_mcp = Arc::clone(&mcp_host);
    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        wait_for_shutdown_signal().await;
        let _ = stop.send(true);
        monitor.abort();
        shutdown_mcp.stop();
        eprintln!("Billow server shutting down: stopping proxy kernel...");
        let _ = tokio::task::spawn_blocking(move || shutdown_state.shutdown()).await;
    });

    if let Err(err) = server.await {
        eprintln!("Server error: {err}");
        std::process::exit(1);
    }
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
