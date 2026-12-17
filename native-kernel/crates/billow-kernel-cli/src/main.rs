//! Standalone process entry for the Billow native Rust kernel.
//!
//! This crate only wires process arguments, logging, SIGINT/SIGTERM and the
//! identity banner around the public `billow_kernel` API; T6 reuses that API
//! for the desktop/Android process lifecycle.

use std::path::PathBuf;
use std::process::ExitCode;

use billow_kernel::{Kernel, Limits};

const DEFAULT_MAX_SESSIONS: usize = if cfg!(target_os = "android") { 256 } else { 4096 };
use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "billow-kernel",
    version,
    about = "Billow native Rust kernel (first slice: mixed HTTP CONNECT + SOCKS5, DIRECT/REJECT)"
)]
struct Args {
    /// Clash-style YAML profile.
    config: PathBuf,
    /// Override the mixed listener port (diagnostic; recorded in the identity).
    #[arg(long)]
    port: Option<u16>,
    /// Directory with GeoSite.dat, GeoIP.dat or Country.mmdb, and ASN.mmdb. Defaults to the configuration directory.
    #[arg(long, alias = "geodata-dir")]
    geosite_dir: Option<PathBuf>,
    /// Per-direction copy buffer in bytes.
    #[arg(long, default_value_t = 16 * 1024)]
    buffer_bytes: usize,
    /// Concurrent session cap.
    #[arg(long, default_value_t = DEFAULT_MAX_SESSIONS)]
    max_sessions: usize,
    /// Directory for the selection cache (`profile.store-selected`).
    #[arg(long)]
    cache_dir: Option<PathBuf>,
    /// Fix a group selection before traffic, e.g. `--select PROXY=node-b`
    /// (repeatable). Persisted when the configuration enables
    /// `profile.store-selected` and a cache directory is set.
    #[arg(long = "select", value_name = "GROUP=MEMBER")]
    selections: Vec<String>,
    /// Run every group/provider health check once after start.
    #[arg(long)]
    probe_groups: bool,
    /// Wait this many milliseconds after start, then print group state.
    #[arg(long, default_value_t = 0)]
    wait_ms: u64,
    /// Print one machine-readable `GROUPS {...}` line with the group list,
    /// current selections and per-member health.
    #[arg(long)]
    print_groups: bool,
    /// Validate the configuration and rule set, then exit without listening.
    #[arg(long)]
    check: bool,
    /// With --check, reject unsupported inline proxy definitions.
    #[arg(long, requires = "check")]
    strict: bool,
    /// Run the Android VpnService data plane on an inherited TUN fd: read
    /// device IP packets from it and write emitted packets back instead of
    /// only serving the mixed listener. The host passes the fd number after
    /// clearing FD_CLOEXEC (`BillowVpnService.establishTun`).
    #[cfg(feature = "android-vpn")]
    #[arg(long, value_name = "FD")]
    tun_fd: Option<i32>,
    /// Create and carry a desktop TUN device (macOS utun / Linux /dev/net/tun /
    /// Windows Wintun) instead of only serving the mixed listener. Requires the
    /// `desktop-tun` build and the host's TUN authorization; `--check` still
    /// only validates the configuration and never creates a device.
    #[cfg(feature = "desktop-tun")]
    #[arg(long)]
    tun: bool,
}

/// `billow-kernel cleanup-kill-switch [--config FILE] [--rule-index N] [--table-index N]`
///
/// Removes leftover Linux `tun.kill-switch` policy rules (and the TUN policy
/// block of a kill-switch session that ended without its teardown). Uses the
/// same capability-granted binary as the TUN itself, so no pkexec/sudo is
/// involved. Idempotent: nothing to remove still exits successfully. Run it
/// with the kernel stopped.
#[derive(Debug, Parser)]
#[command(name = "billow-kernel cleanup-kill-switch")]
struct CleanupKillSwitchArgs {
    /// Profile whose `tun.iproute2-rule-index`/`iproute2-table-index` the
    /// kill switch used. Defaults to the pinned 9000/2022.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Override `tun.iproute2-rule-index`.
    #[arg(long)]
    rule_index: Option<u32>,
    /// Override `tun.iproute2-table-index`.
    #[arg(long)]
    table_index: Option<u32>,
}

const CLEANUP_KILL_SWITCH: &str = "cleanup-kill-switch";

fn main() -> ExitCode {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new(CLEANUP_KILL_SWITCH)) {
        // The subcommand name takes the program-name slot so the positional
        // profile argument of the kernel run stays unchanged.
        let args = CleanupKillSwitchArgs::parse_from(std::env::args_os().skip(1));
        return match cleanup_kill_switch(&args) {
            Ok(removed) => {
                println!("kill-switch cleanup: removed {removed} rule(s)");
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("error: {message}");
                ExitCode::FAILURE
            }
        };
    }
    let args = Args::parse();
    match real_main(args) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn real_main(mut args: Args) -> Result<ExitCode, String> {
    let yaml = std::fs::read_to_string(&args.config)
        .map_err(|e| format!("[invalid_yaml] {}: {e}", args.config.display()))?;
    // Relative provider paths resolve against the configuration file's
    // directory and must stay under it (or `SAFE_PATHS`), matching the pinned
    // `C.Path` home root rather than whatever directory launched the process.
    let base_dir = args
        .config
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    args.geosite_dir.get_or_insert_with(|| base_dir.clone());
    #[cfg(unix)]
    if !args.check {
        raise_open_file_limit(args.max_sessions);
    }
    #[cfg(feature = "android-vpn")]
    if let Some(fd) = args.tun_fd {
        // The Android host hands the VpnService TUN fd to this process instead
        // of writing `tun.file-descriptor` into the YAML. Stage the shared file
        // first (the staging removes the launcher `tun`/`sniffer` blocks) and
        // start the fd pump; `--check` keeps its single meaning below.
        if args.check {
            return Err("--tun-fd and --check cannot be combined".to_string());
        }
        #[cfg(feature = "desktop-tun")]
        if args.tun {
            return Err("--tun-fd and --tun cannot be combined".to_string());
        }
        return run_android_tunnel(&args, &yaml, &base_dir, fd);
    }
    // Validate before starting threads so a rejected configuration exits non-zero with its explicit reason.
    let load = if args.strict {
        billow_kernel::load_config
    } else {
        billow_kernel::load_profile_config
    };
    let mut loaded = load(&yaml, &args.config.display().to_string())
        .map_err(|e| format!("[{}] {e}", e.tag()))?;
    drop(yaml);
    let log_bus = billow_kernel::LogBus::new();
    log_bus.install_config_logger(&loaded.config, true);
    for warning in &loaded.warnings {
        tracing::warn!("{warning}");
    }
    #[cfg(feature = "desktop-tun")]
    if loaded.config.tun.enable && !args.tun && !args.check {
        tracing::info!("TUN is configured. This invocation has no --tun, so only the proxy listener starts.");
    }

    if let Some(port) = args.port {
        loaded.config.override_mixed_port(port);
    }
    let limits = Limits {
        buffer_size: args.buffer_bytes,
        max_sessions: args.max_sessions,
        ..Limits::default()
    };
    if args.check {
        Kernel::check_config(&loaded, args.geosite_dir, base_dir, limits)
            .map_err(|e| format!("[{}] {e}", e.tag()))?;
        println!("configuration accepted");
        return Ok(ExitCode::SUCCESS);
    }
    let options = billow_kernel::KernelOptions {
        smart_profile_id: standalone_profile_id(&args),
        cache_dir: args
            .cache_dir
            .clone()
            .or_else(|| Some(base_dir.clone())),
        log_bus: Some(log_bus.clone()),
    };
    #[cfg(feature = "desktop-tun")]
    if args.tun && !loaded.config.tun.enable {
        return Err("desktop-tun: tun.enable is false; no device is created".to_string());
    }
    #[cfg(feature = "desktop-tun")]
    let desktop_tun_requested = args.tun;
    #[cfg(not(feature = "desktop-tun"))]
    let desktop_tun_requested = false;
    if loaded.config.tun.enable && !desktop_tun_requested {
        return Err(
            "[unsupported] tun.enable is true but this launch does not create a desktop TUN              (pass --tun on a desktop-tun build; Android uses --tun-fd and iOS uses the Packet Tunnel)"
                .to_string(),
        );
    }

    // Register the stop handlers before the kernel binds anything, so a signal
    // that arrives during startup is still observed instead of killing the
    // process through the default disposition.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let mut stop = runtime.block_on(StopSignals::install())?;

    let (mut kernel, _) = start(loaded, &args, &base_dir, &options, limits)?;
    #[cfg(feature = "desktop-tun")]
    kernel.configure_desktop_tun(billow_kernel::desktop_tun::DesktopTunOptions {
        tunnel: billow_kernel::tunnel::TunnelOptions {
            max_tcp_flows: args.max_sessions,
            ..billow_kernel::desktop_tun::DesktopTunOptions::default().tunnel
        },
        ..billow_kernel::desktop_tun::DesktopTunOptions::default()
    }).map_err(|error| error.to_string())?;
    let identity = kernel.identity().clone();
    println!("{}", identity.to_line());
    println!("features: {}", identity.features);

    if args.print_groups || args.probe_groups || args.wait_ms > 0 || !args.selections.is_empty() {
        run_diagnostics(&kernel, &args)?;
        // A scripted diagnostic session: report, stop, and exit instead of
        // waiting for a signal. (Selection-only invocations without
        // `--print-groups`/`--wait-ms` keep running below.)
        if args.print_groups || args.probe_groups || args.wait_ms > 0 {
            kernel.stop().map_err(|e| e.to_string())?;
            return Ok(ExitCode::SUCCESS);
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    let reason = runtime.block_on(async {
        tokio::select! {
            reason = stop.wait() => reason,
            _ = async {
                #[cfg(feature = "desktop-tun")]
                kernel.wait_for_desktop_tun_loss().await;
                #[cfg(not(feature = "desktop-tun"))]
                std::future::pending::<()>().await;
            } => "tun device lost",
            _ = kernel.monitor_desktop_smart_network() => unreachable!(),
        }
    });
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    let reason = runtime.block_on(stop.wait());
    tracing::info!(reason, "stop requested");
    kernel.stop().map_err(|e| e.to_string())?;
    let stats = kernel.stats();
    println!(
        "stopped instance={} accepted={} active={} completed={} rejected={} failed={} bytes_up={} bytes_down={}",
        identity.uuid, stats.accepted, stats.active, stats.completed, stats.rejected, stats.failed, stats.bytes_up, stats.bytes_down
    );
    Ok(if reason == "tun device lost" { ExitCode::FAILURE } else { ExitCode::SUCCESS })
}

#[cfg(feature = "desktop-tun")]
fn cleanup_kill_switch(args: &CleanupKillSwitchArgs) -> Result<usize, String> {
    let defaults = match &args.config {
        Some(path) => {
            let yaml = std::fs::read_to_string(path).map_err(|e| format!("[invalid_yaml] {}: {e}", path.display()))?;
            billow_kernel::desktop_tun::validate_only(&yaml, &path.display().to_string())?
        }
        None => billow_kernel::TunConfig::default(),
    };
    billow_kernel::desktop_tun::cleanup_kill_switch(
        args.rule_index.unwrap_or(defaults.iproute2_rule_index),
        args.table_index.unwrap_or(defaults.iproute2_table_index),
    )
}

#[cfg(not(feature = "desktop-tun"))]
fn cleanup_kill_switch(_args: &CleanupKillSwitchArgs) -> Result<usize, String> {
    // Without the desktop TUN no kill-switch rule can have been installed.
    Ok(0)
}

fn standalone_profile_id(args: &Args) -> Option<String> {
    if std::env::var_os("BILLOW_MANAGED_PROFILE").as_deref() == Some(std::ffi::OsStr::new("1")) {
        return None;
    }
    std::fs::canonicalize(&args.config).ok().map(|p| p.to_string_lossy().into_owned())
}

#[cfg(unix)]
fn raise_open_file_limit(max_sessions: usize) {
    // A mixed session uses two sockets and a TUN flow can use another.
    let needed = max_sessions.saturating_mul(3).saturating_add(128) as libc::rlim_t;
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return;
    }
    if limit.rlim_cur >= needed {
        return;
    }
    let available = limit.rlim_max.min(needed);
    if available > limit.rlim_cur {
        limit.rlim_cur = available;
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } != 0 {
            eprintln!("Could not raise the open-file limit: {}", std::io::Error::last_os_error());
            return;
        }
    }
    if available < needed {
        eprintln!("The open-file hard limit is {available}, below the {needed} needed for the configured session limit");
    }
}

/// Runs the Android VpnService data plane on an inherited TUN fd.
#[cfg(feature = "android-vpn")]
fn run_android_tunnel(
    args: &Args,
    yaml: &str,
    base_dir: &std::path::Path,
    fd: i32,
) -> Result<ExitCode, String> {
    use billow_kernel::android_vpn::{AndroidVpn, AndroidVpnOptions};
    use billow_kernel::tunnel::TunnelOptions;

    let log_bus = billow_kernel::LogBus::new();
    billow_kernel::install_line_logger(tracing::Level::INFO, log_bus.clone(), true);
    let defaults = AndroidVpnOptions::default();
    let options = AndroidVpnOptions {
        tunnel: TunnelOptions {
            log_bus: Some(log_bus),
            smart_profile_id: standalone_profile_id(args),
            cache_dir: args.cache_dir.clone(),
            geodata_dir: args.geosite_dir.clone(),
            max_tcp_flows: args.max_sessions,
            limits: Limits {
                buffer_size: args.buffer_bytes,
                max_sessions: args.max_sessions,
                ..Limits::default()
            },
            ..defaults.tunnel
        },
        ..defaults
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    // Same startup-race guard as the plain runner: install the handlers before
    // the engine starts.
    let mut stop = runtime.block_on(StopSignals::install())?;
    let vpn = AndroidVpn::start(fd, yaml, base_dir.to_path_buf(), options)
        .map_err(|error| format!("android-vpn: {error}"))?;
    let identity = vpn
        .identity()
        .ok_or_else(|| "android-vpn: the engine did not start".to_string())?;
    println!("{}", identity.to_line());
    println!("features: {}", identity.features);
    println!("tun_fd: {fd}");

    let reason = runtime.block_on(async {
        tokio::select! {
            biased;
            reason = stop.wait() => reason,
            _ = vpn.wait_for_pump_stop() => FD_LOST,
        }
    });
    let fd_lost = reason == FD_LOST;
    tracing::info!(reason, "stop requested");
    vpn.stop();
    // Staged by `AndroidVpn::start`; the next launch rewrites it.
    let _ = std::fs::remove_file(base_dir.join("config.rust.yaml"));
    let stats = vpn.stats();
    println!(
        "stopped instance={} accepted={} active={} rejected={} failed={} inPackets={} outPackets={} fdReads={} fdWritten={}",
        identity.uuid,
        stats.tunnel.tcp_opened,
        stats.tunnel.tcp_flows,
        stats.tunnel.tcp_rejected,
        stats.tunnel.invalid_packets,
        stats.tunnel.in_packets,
        stats.tunnel.out_packets,
        stats.fd.reads,
        stats.fd.written
    );
    if fd_lost {
        // The host only samples process liveness for the Rust engine, so an
        // exited child (non-zero) is the signal that the data plane is gone.
        eprintln!(
            "error: android-vpn: the inherited TUN fd stopped carrying packets; \
             exiting so the host can release the VPN"
        );
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

/// The fd pump ending on its own (a revoked VPN, the VpnService side closing
/// the descriptor, or a hard read/write error) is a data-plane failure, not a
/// stop request. The host can only observe process liveness for the Rust
/// engine, so this returns and the process exits non-zero instead of waiting
/// for a signal with a dead data plane.
#[cfg(feature = "android-vpn")]
const FD_LOST: &str = "tun-fd closed";

/// Runs the desktop TUN data plane (`--tun`).
/// Apply scripted selections, wait for health checks, then print the group
/// state. Used by hosts/tests and the T23 differential probe.
fn run_diagnostics(kernel: &Kernel, args: &Args) -> Result<(), String> {
    for selection in &args.selections {
        let (group, member) = selection.split_once('=').ok_or_else(|| {
            format!("--select expects GROUP=MEMBER, got '{selection}'")
        })?;
        kernel
            .select_group(group, member)
            .map_err(|error| format!("--select {group}={member}: {error}"))?;
    }
    if args.wait_ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(args.wait_ms));
    }
    if args.probe_groups {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let probed = runtime.block_on(kernel.groups().probe_all());
        tracing::info!(probed, "explicit health check finished");
    }
    if args.print_groups {
        println!("GROUPS {}", groups_json(kernel));
    }
    Ok(())
}

fn groups_json(kernel: &Kernel) -> String {
    let mut out = String::from("{\"groups\":[");
    for (index, status) in kernel.group_statuses().iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"name\":{},\"type\":{},\"now\":{},\"all\":[{}],\"testUrl\":{},\"expectedStatus\":{},\"hidden\":{},\"members\":[{}]}}",
            json_string(&status.name),
            json_string(status.kind),
            json_string(&status.now),
            status
                .all
                .iter()
                .map(|name| json_string(name))
                .collect::<Vec<_>>()
                .join(","),
            json_string(&status.test_url),
            json_string(&status.expected_status),
            status.hidden,
            status
                .members
                .iter()
                .map(|member| format!(
                    "{{\"name\":{},\"alive\":{},\"delay\":{}}}",
                    json_string(&member.name),
                    member.alive,
                    member
                        .delay
                        .map(|delay| delay.to_string())
                        .unwrap_or_else(|| "null".to_string())
                ))
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    out.push_str("]}");
    out
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if (other as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", other as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn start(
    loaded: billow_kernel::LoadedConfig,
    args: &Args,
    base_dir: &std::path::Path,
    options: &billow_kernel::KernelOptions,
    limits: Limits,
) -> Result<(Kernel, Vec<String>), String> {
    let (mut kernel, warnings) = Kernel::start_loaded(
        loaded,
        args.geosite_dir.clone(),
        base_dir.to_path_buf(),
        limits,
        options,
    )
    .map_err(|e| format!("[{}] {e}", e.tag()))?;
    let identity = kernel.identity().clone().with_port_override(args.port);
    kernel.set_identity(identity);
    Ok((kernel, warnings))
}

/// Stop signals, installed before the kernel starts so a signal that arrives
/// during startup is not handled by the default (process-killing) disposition.
struct StopSignals {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(windows)]
    interrupt: tokio::signal::windows::CtrlC,
    #[cfg(windows)]
    ctrl_break: tokio::signal::windows::CtrlBreak,
}

impl StopSignals {
    async fn install() -> Result<Self, String> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            Ok(Self {
                interrupt: signal(SignalKind::interrupt())
                    .map_err(|e| format!("SIGINT handler: {e}"))?,
                terminate: signal(SignalKind::terminate())
                    .map_err(|e| format!("SIGTERM handler: {e}"))?,
            })
        }
        #[cfg(windows)]
        {
            Ok(Self {
                interrupt: tokio::signal::windows::ctrl_c()
                    .map_err(|e| format!("Ctrl+C handler: {e}"))?,
                ctrl_break: tokio::signal::windows::ctrl_break()
                    .map_err(|e| format!("Ctrl+Break handler: {e}"))?,
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            Ok(Self {})
        }
    }

    async fn wait(&mut self) -> &'static str {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = self.interrupt.recv() => "SIGINT",
                _ = self.terminate.recv() => "SIGTERM",
            }
        }
        #[cfg(windows)]
        {
            tokio::select! {
                _ = self.interrupt.recv() => "ctrl_c",
                _ = self.ctrl_break.recv() => "ctrl_break",
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = tokio::signal::ctrl_c().await;
            "ctrl_c"
        }
    }
}
