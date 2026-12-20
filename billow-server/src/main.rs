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
#[path = "../../src-tauri/src/i18n.rs"]
mod i18n;
#[path = "../../src-tauri/src/kernel.rs"]
mod kernel;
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
#[path = "../../src-tauri/src/visual_rules.rs"]
mod visual_rules;

mod auth;
mod rpc;
mod shims;
mod web;

#[allow(unused_imports)]
pub(crate) use shims::{
    BgTask, PacketStaging, android_metric_demand, android_traffic_available,
    controller_metrics_requested, hotkeys, ios_vpn, lan_ipv4, macos_tray_speed_sample, shutdown,
    spawn_bg, tray, wake_android_status, win_service,
};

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
    enable_tun: bool,
    allow_lan: bool,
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
        let mut enable_tun = env_truthy("BILLOW_TUN");
        let mut allow_lan = std::env::var("BILLOW_ALLOW_LAN")
            .ok()
            .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"))
            .unwrap_or(true);

        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-h" | "--help" => {
                    print_usage();
                    std::process::exit(0);
                }
                "-V" | "--version" => {
                    println!("billow-server {}", env!("CARGO_PKG_VERSION"));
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
                    enable_tun = true;
                }
                "--lan" | "--allow-lan" => {
                    allow_lan = true;
                }
                "--no-lan" => {
                    allow_lan = false;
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
        })
    }
}

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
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
        env!("CARGO_PKG_VERSION")
    );
}

struct AppCtx {
    state: Arc<ServerState>,
    auth: Arc<AuthState>,
    web_dir: Option<PathBuf>,
    listen: String,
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
    let edition = ctx.state.active_engine_label();
    Json(AuthStatusResponse {
        mode: "server",
        auth_required: ctx.auth.auth_required,
        authenticated,
        version: env!("CARGO_PKG_VERSION"),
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
    State(ctx): State<Arc<AppCtx>>,
    headers: HeaderMap,
    AxumPath(cmd): AxumPath<String>,
    body: axum::body::Bytes,
) -> Response {
    if !ctx.auth.is_request_authenticated(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }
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

    let state = Arc::clone(&ctx.state);
    let result = tokio::task::spawn_blocking(move || state.dispatch(&cmd, args)).await;
    match result {
        Ok(Ok(value)) => (StatusCode::OK, Json(value)).into_response(),
        Ok(Err(err)) => (StatusCode::BAD_REQUEST, Json(json!({ "error": err }))).into_response(),
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("internal worker error: {join_err}") })),
        )
            .into_response(),
    }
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
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("ping"))
        .into_response()
}

async fn handle_web_root(State(ctx): State<Arc<AppCtx>>) -> Response {
    web::serve_web_asset(ctx.web_dir.as_deref(), "")
}

async fn handle_web_path(
    State(ctx): State<Arc<AppCtx>>,
    AxumPath(path): AxumPath<String>,
) -> Response {
    web::serve_web_asset(ctx.web_dir.as_deref(), &path)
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

    let ctx = Arc::new(AppCtx {
        state: Arc::clone(&state),
        auth: Arc::clone(&auth),
        web_dir: cfg.web_dir.clone(),
        listen: cfg.listen.clone(),
    });

    let app = build_router(ctx);

    let lan_ip = lan_ipv4().unwrap_or_else(|| "127.0.0.1".to_string());
    eprintln!("============================================================");
    eprintln!("  Billow Web Panel Server v{}", env!("CARGO_PKG_VERSION"));
    eprintln!("  Listen   : http://{addr}");
    eprintln!("  LAN URL  : http://{lan_ip}:{}", addr.port());
    eprintln!("  Data Dir : {}", cfg.data_dir.display());
    eprintln!("  Engine   : {}", state.active_engine_label());
    if auth.auth_required {
        if auth.auto_generated {
            eprintln!("  Secret   : {}  (auto-generated, saved to server.json)", auth.secret);
        } else {
            eprintln!("  Auth     : enabled (password / Bearer token required)");
        }
    } else {
        eprintln!("  Auth     : DISABLED (--no-auth)");
    }
    eprintln!("============================================================");

    // Background periodic runtime poll to keep Web UI clients updated via SSE.
    let poll_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tick.tick().await;
            let s = Arc::clone(&poll_state);
            let _ = tokio::task::spawn_blocking(move || s.background_tick()).await;
        }
    });

    let shutdown_state = Arc::clone(&state);
    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        wait_for_shutdown_signal().await;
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
