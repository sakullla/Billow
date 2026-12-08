//! Desktop TUN data plane (feature `desktop-tun`).
//!
//! [`DesktopTun::start`] creates the platform device (macOS `utun`, Linux
//! `/dev/net/tun`, Windows Wintun), assigns the device addresses and the split
//! default routes, starts the engine through [`Tunnel`] (the same T7 userspace
//! IP stack used by the iOS/Android entries) and pumps whole IP packets in
//! both directions through [`pump`].
//!
//! Ownership rules:
//! * a successful start owns the device, the routes and the process-global
//!   physical-interface binding; [`DesktopTun::stop`] (also `Drop`) removes
//!   exactly what this process added, clears the binding and closes the device;
//! * a failure while assigning addresses/routes rolls back every command that
//!   already ran before returning the named error;
//! * `--check` never calls this module; it only loads the configuration.

pub mod device;
pub mod framing;
pub mod pump;
pub mod route_plan;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command as ProcessCommand;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::config::{load_profile_config, Config, TunConfig};
use crate::engine::ControlCore;
use crate::identity::Identity;
use crate::tunnel::{Tunnel, TunnelOptions, TunnelStats};

pub use device::{Framing, TunDevice};
pub use pump::{Pump, PumpStats};
pub use route_plan::{Command, DefaultRoute, Platform, RoutePlan};

/// Tunables of the desktop data plane.
#[derive(Debug, Clone)]
pub struct DesktopTunOptions {
    /// Shared T7 data-plane options (MTU/DNS hijack are taken from `tun`).
    pub tunnel: TunnelOptions,
    /// Emitted packets held before the device writer drops them.
    pub egress_queue: usize,
}

impl Default for DesktopTunOptions {
    fn default() -> Self {
        DesktopTunOptions {
            tunnel: TunnelOptions {
                // An unscaled receive window can hold 45 full-size TCP
                // segments on a 1500-byte MTU.
                inbound_queue: 64,
                max_tcp_flows: 4096,
                // Desktop hosts are not memory-capped like the mobile
                // extensions; match the TCP flow budget.
                max_udp_flows: 4096,
                datagram_queue: 2048,
                // Window scaling lets one flow keep more than 64 KiB in
                // flight; the buffers only grow while data is queued.
                tcp_window: 1024 * 1024,
                buffer_size: 64 * 1024,
                ..TunnelOptions::default()
            },
            // Absorbs a burst of full-size replies while the writer thread
            // is inside a device write.
            egress_queue: 4096,
        }
    }
}

/// A running desktop TUN.
pub struct DesktopTun {
    tunnel: Arc<Tunnel>,
    device: Arc<dyn TunDevice>,
    pump: Mutex<Option<Pump>>,
    teardown: Vec<Command>,
    strict_ipv6: Mutex<Option<Arc<LinuxStrictIpv6Rule>>>,
    /// Physical interface this process bound kernel-originated sockets to.
    bound_interface: Option<String>,
    /// Set when the device/pump ended on its own (revoked permission, driver
    /// failure) rather than through [`DesktopTun::stop`].
    lost: AtomicBool,
    stopped: AtomicBool,
}

impl DesktopTun {
    /// Start from `config_yaml`; `base_dir` is the profile home the engine
    /// resolves providers under.
    pub fn start(
        config_yaml: &str,
        base_dir: PathBuf,
        options: DesktopTunOptions,
    ) -> Result<DesktopTun, String> {
        let config_path = base_dir.join("config.yaml");
        Self::start_at(config_yaml, config_path, base_dir, options)
    }

    /// [`DesktopTun::start`] with an explicit configuration file (the host may
    /// write `runtime-<nanos>.yaml` beside the profile).
    pub fn start_at(
        config_yaml: &str,
        config_path: PathBuf,
        base_dir: PathBuf,
        options: DesktopTunOptions,
    ) -> Result<DesktopTun, String> {
        let loaded = load_profile_config(config_yaml, &config_path.display().to_string())
            .map_err(|error| format!("desktop-tun: configuration: {error}"))?;
        Self::start_device(&loaded.config, options, None, None, |tunnel_options| {
            Tunnel::start_at(config_yaml, config_path, base_dir, tunnel_options, None)
        })
    }

    pub(crate) fn start_attached(
        config: &Config,
        core: &Arc<ControlCore>,
        options: DesktopTunOptions,
        retained_rule: Option<&Arc<LinuxStrictIpv6Rule>>,
    ) -> Result<Self, String> {
        Self::start_device(config, options, Some(core.tun_failure.clone()), retained_rule, |tunnel_options| {
            Tunnel::start_attached(core, tunnel_options)
        })
    }

    fn start_device(
        config: &Config,
        options: DesktopTunOptions,
        on_failure: Option<Arc<tokio::sync::Notify>>,
        retained_rule: Option<&Arc<LinuxStrictIpv6Rule>>,
        start_tunnel: impl FnOnce(TunnelOptions) -> Result<Tunnel, String>,
    ) -> Result<Self, String> {
        let tun = &config.tun;
        if !tun.enable {
            return Err("desktop-tun: tun.enable is false; no device is created".to_string());
        }
        let platform = Platform::current().ok_or_else(|| {
            "desktop-tun: this host has no implemented TUN backend (macOS, Linux and Windows only)"
                .to_string()
        })?;
        let physical = if tun.auto_detect_interface {
            detect_default_route_for_device(platform, &tun.device)
        } else {
            None
        };
        if tun.auto_detect_interface && physical.is_none() {
            if tun.auto_route {
                return Err("desktop-tun: auto-detect-interface could not find the outbound interface for auto-route".to_string());
            }
            tracing::warn!(
                "desktop-tun: auto-detect-interface did not find a physical default route; kernel-originated sockets are not interface-bound"
            );
        }
        let addresses = route_plan::DeviceAddresses::from_config(config);
        let mut strict_ipv6 = None;
        if platform == Platform::Linux && tun.auto_route {
            check_linux_precheck(tun, !addresses.v6.is_empty(), retained_rule)?;
            if let Some(priority) = addresses.linux_ipv6_guard(tun) {
                strict_ipv6 = LinuxStrictIpv6Rule::acquire(priority, retained_rule)?;
            }
        }
        let device = device::create(tun)?;
        let routes = route_plan::plan(
            platform,
            device.name(),
            tun,
            &addresses,
            physical.as_ref(),
            tun.effective_mtu(),
        )?;
        let dns = plan_dns(platform, device.name(), config, &addresses)?;
        let mut plan = routes;
        plan.up.extend(dns.up);
        let mut down = dns.down;
        down.extend(plan.down);
        plan.down = down;
        let bound_interface = physical.as_ref().map(|route| route.interface.clone());
        if let Some(interface) = &bound_interface {
            // Anti-loop: every kernel-originated socket (proxy server, DIRECT
            // TCP/UDP, DNS queries) leaves through the physical interface
            // before the TUN captures the default route.
            crate::outbound::set_default_interface(Some(interface.clone()));
        }

        let tunnel_options = TunnelOptions {
            mtu: tun.effective_mtu(),
            dns_hijack: effective_dns_hijack(tun, &addresses),
            ipv4_broadcast: addresses.ipv4_broadcast(),
            ..options.tunnel
        };
        let tunnel = match start_tunnel(tunnel_options) {
            Ok(tunnel) => Arc::new(tunnel),
            Err(error) => {
                crate::outbound::set_default_interface(None);
                return Err(format!("desktop-tun: engine: {error}"));
            }
        };
        let mut pump = match Pump::start_with_notification(tunnel.clone(), device.clone(), options.egress_queue, on_failure) {
            Ok(pump) => pump,
            Err(error) => {
                tunnel.stop();
                crate::outbound::set_default_interface(None);
                return Err(error);
            }
        };
        if let Err(error) = apply_plan(&plan, &mut |command| run_command(command)) {
            pump.stop();
            tunnel.stop();
            crate::outbound::set_default_interface(None);
            return Err(error);
        }
        tracing::info!(
            device = device.name(),
            mtu = tun.effective_mtu(),
            interface = bound_interface.as_deref().unwrap_or("-"),
            "desktop TUN started"
        );
        Ok(DesktopTun {
            tunnel,
            device,
            pump: Mutex::new(Some(pump)),
            teardown: plan.down,
            strict_ipv6: Mutex::new(strict_ipv6),
            bound_interface,
            lost: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        })
    }

    pub(crate) fn retain_strict_ipv6(&self) -> Option<Arc<LinuxStrictIpv6Rule>> {
        self.strict_ipv6.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Interface name the platform assigned (`utunN`, `billow0`, `Billow`).
    pub fn device_name(&self) -> &str {
        self.device.name()
    }

    /// Physical interface kernel-originated sockets are bound to, when
    /// `auto-detect-interface` found one.
    pub fn bound_interface(&self) -> Option<&str> {
        self.bound_interface.as_deref()
    }

    pub(crate) fn refresh_auto_interface(&mut self, interface: &str) {
        self.bound_interface = Some(interface.to_owned());
        crate::outbound::set_default_interface(self.bound_interface.clone());
    }

    pub fn identity(&self) -> Option<Identity> {
        self.tunnel.identity()
    }

    /// Tunnel counters plus the device-side counters.
    pub fn stats(&self) -> (TunnelStats, PumpStats) {
        let pump = self
            .pump
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(Pump::stats)
            .unwrap_or(PumpStats {
                reads: 0,
                written: 0,
                dropped: 0,
                read_errors: 0,
                write_errors: 0,
            });
        (self.tunnel.stats(), pump)
    }

    /// True while the device and both pump threads are alive.
    pub fn running(&self) -> bool {
        if self.stopped.load(Ordering::SeqCst) {
            return false;
        }
        let running = self
            .pump
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(Pump::running)
            .unwrap_or(false);
        if !running {
            self.lost.store(true, Ordering::SeqCst);
        }
        running
    }

    /// True when the pump ended on its own (revoked device/permission).
    pub fn lost(&self) -> bool {
        self.lost.load(Ordering::SeqCst)
    }

    /// Reload the same configuration file. The TUN shape (device, addresses,
    /// routes) is fixed for this device lifetime; a changed `tun` block is a
    /// restart, which the host performs for the Rust engine.
    pub fn reload(&self) -> Result<Vec<String>, String> {
        self.tunnel.reload()
    }

    /// Stop the pump, the engine, remove this process's routes and close the
    /// device. Idempotent.
    pub fn stop(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        for command in &self.teardown {
            if let Err(error) = run_command(command) {
                tracing::debug!(command = %command.render(), %error, "desktop TUN teardown command failed");
            }
        }
        if let Some(pump) = self
            .pump
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_mut()
        {
            pump.stop();
        }
        self.tunnel.stop();
        if self.bound_interface.is_some() {
            crate::outbound::set_default_interface(None);
        }
        self.strict_ipv6.lock().unwrap_or_else(|e| e.into_inner()).take();
        tracing::info!(device = self.device.name(), "desktop TUN stopped");
    }
}

impl Drop for DesktopTun {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Run a plan's address and route commands; on any failure run the plan's
/// teardown before returning the named error.
pub fn apply_plan(
    plan: &RoutePlan,
    runner: &mut dyn FnMut(&Command) -> Result<(), String>,
) -> Result<(), String> {
    for command in plan.address.iter().chain(plan.up.iter()) {
        if let Err(error) = runner(command) {
            rollback_with(plan, runner);
            return Err(format!("desktop-tun: {}: {error}", command.render()));
        }
    }
    Ok(())
}

fn rollback_with(plan: &RoutePlan, runner: &mut dyn FnMut(&Command) -> Result<(), String>) {
    for command in &plan.down {
        if let Err(error) = runner(command) {
            tracing::debug!(command = %command.render(), %error, "desktop TUN rollback command failed");
        }
    }
}

fn run_command(command: &Command) -> Result<(), String> {
    run_capture(command).map(|_| ())
}

fn run_capture(command: &Command) -> Result<String, String> {
    let mut process = ProcessCommand::new(&command.program);
    #[cfg(target_os = "linux")]
    if command.program == "ip" {
        process.env("LC_ALL", "C");
    }
    let output = process.args(&command.args)
        .output()
        .map_err(|error| error.to_string())?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let detail = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    Err(if detail.is_empty() {
        format!("exit status {}", output.status)
    } else {
        detail.to_string()
    })
}

/// The pinned hijack set: configured `dns-hijack` plus the device DNS
/// addresses (`tun4+1:53`, `tun6+1:53`).
pub fn effective_dns_hijack(tun: &TunConfig, addresses: &route_plan::DeviceAddresses) -> Vec<SocketAddr> {
    let mut targets = tun.dns_hijack.clone();
    let (v4, v6) = addresses.dns_servers();
    for ip in [v4, v6].into_iter().flatten() {
        let target = SocketAddr::new(ip, 53);
        if !targets.contains(&target) {
            targets.push(target);
        }
    }
    targets
}

/// Refuse to overwrite an existing policy table/rule. Runs before the device
/// is created so a conflict cannot leave a half-installed TUN.
fn check_linux_precheck(
    tun: &TunConfig,
    ipv6: bool,
    retained_rule: Option<&Arc<LinuxStrictIpv6Rule>>,
) -> Result<(), String> {
    let commands = route_plan::linux_precheck_commands(tun, ipv6);
    let rules = run_precheck_capture(&commands[0])?;
    let routes = run_precheck_capture(&commands[1])?;
    let rules = route_plan::linux_precheck_rule_result(rules.success, &rules.stdout, &rules.stderr)?;
    let routes = route_plan::linux_precheck_route_result(
        routes.success,
        &routes.stdout,
        &routes.stderr,
        tun.iproute2_table_index,
    )?;
    if let Some(conflict) = route_plan::linux_conflict(
        &rules,
        &routes,
        tun.iproute2_table_index,
        tun.iproute2_rule_index,
    ) {
        return Err(conflict);
    }
    if ipv6 {
        let rules6 = run_precheck_capture(&commands[2])?;
        let routes6 = run_precheck_capture(&commands[3])?;
        let rules6 = route_plan::linux_precheck_rule_result(rules6.success, &rules6.stdout, &rules6.stderr)?;
        // An IPv4-only predecessor can still own its guard during setup of
        // a dual-stack replacement. Exclude only that specific owned rule.
        let mut owned = retained_rule.map(|rule| format!("{}:", rule.0));
        let rules6 = rules6.lines().filter(|line| {
            let Some(entry) = owned.as_ref().and_then(|priority| line.trim_start().strip_prefix(priority.as_str())) else {
                return true;
            };
            if entry.split_whitespace().eq(["from", "all", "unreachable"]) {
                owned = None;
                return false;
            }
            true
        }).collect::<Vec<_>>().join("\n");
        let routes6 = route_plan::linux_precheck_route_result(
            routes6.success,
            &routes6.stdout,
            &routes6.stderr,
            tun.iproute2_table_index,
        )?;
        if let Some(conflict) = route_plan::linux_conflict(
            &rules6,
            &routes6,
            tun.iproute2_table_index,
            tun.iproute2_rule_index,
        ) {
            return Err(conflict);
        }
    }
    Ok(())
}

/// Unlike interface routes this rule applies to the host, and must survive a
/// device replacement and any rollback. Its last owner
/// removes it after the replacement is ready or the user stops the tunnel.
pub(crate) struct LinuxStrictIpv6Rule(u32);

impl LinuxStrictIpv6Rule {
    fn command(priority: u32, action: &str) -> Command {
        Command::new("ip", ["-6", "rule", action, "priority", &priority.to_string(), "unreachable"])
    }

    fn acquire(priority: u32, retained: Option<&Arc<Self>>) -> Result<Option<Arc<Self>>, String> {
        let retained = retained.filter(|rule| rule.0 == priority);
        let rules = run_precheck_capture(&Command::new("ip", ["-6", "rule", "show"]))?;
        let rules = match route_plan::linux_precheck_rule_result(rules.success, &rules.stdout, &rules.stderr) {
            Ok(rules) => rules,
            Err(error) if Self::family_unavailable(&error) => String::new(),
            Err(error) => return Err(error),
        };
        let prefix = format!("{priority}:");
        let mut entries = rules.lines().filter_map(|line| line.trim_start().strip_prefix(&prefix));
        if let Some(entry) = entries.next() {
            if retained.is_some() && entry.split_whitespace().eq(["from", "all", "unreachable"]) && entries.next().is_none() {
                return Ok(retained.cloned());
            }
            return Err(format!("desktop-tun: Linux strict-route IPv6 policy priority {priority} is already in use; refusing to overwrite it"));
        }

        let add = Self::command(priority, "add");
        match run_command(&add) {
            Ok(()) => Ok(Some(retained.cloned().unwrap_or_else(|| Arc::new(Self(priority))))),
            Err(error) if Self::family_unavailable(&error) => Ok(None),
            Err(error) => Err(format!("desktop-tun: {}: {error}", add.render())),
        }
    }

    // An IPv4-only process can run on a dual-stack host. Skip the rule only
    // if both the routing operation and the socket family report EAFNOSUPPORT.
    fn family_unavailable(_error: &str) -> bool {
        #[cfg(target_os = "linux")]
        {
            _error.contains("Address family not supported")
                && matches!(socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None),
                    Err(error) if error.raw_os_error() == Some(libc::EAFNOSUPPORT))
        }
        #[cfg(not(target_os = "linux"))]
        { false }
    }
}

impl Drop for LinuxStrictIpv6Rule {
    fn drop(&mut self) {
        let remove = Self::command(self.0, "del");
        if let Err(error) = run_command(&remove) {
            tracing::warn!(command = %remove.render(), %error, "could not remove strict IPv6 rule");
        }
    }
}

struct PrecheckCapture {
    success: bool,
    stdout: String,
    stderr: String,
}

/// Read-only precheck command: a spawn failure is wrapped, never a bare OS
/// error, so the host reports a named Linux precheck failure.
fn run_precheck_capture(command: &Command) -> Result<PrecheckCapture, String> {
    let output = ProcessCommand::new(&command.program)
        .env("LC_ALL", "C")
        .args(&command.args)
        .output()
        .map_err(|error| {
            format!(
                "desktop-tun: Linux route precheck failed: {}: {error}",
                command.render()
            )
        })?;
    Ok(PrecheckCapture {
        success: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

/// Build the system-DNS command set for `dns-mode`. Capture commands (macOS
/// service lookup / saved servers, Windows saved servers) run here so the
/// generated teardown can restore the previous resolver configuration.
fn plan_dns(
    platform: Platform,
    device: &str,
    config: &Config,
    addresses: &route_plan::DeviceAddresses,
) -> Result<RoutePlan, String> {
    let tun = &config.tun;
    let windows_default = platform == Platform::Windows && tun.auto_route && config.dns.enable
        && tun.dns_mode == crate::config::TunDnsMode::Auto;
    if !windows_default && !tun.dns_mode.touches_system_resolver() {
        return Ok(RoutePlan::default());
    }
    let (v4, v6) = addresses.dns_servers();
    if v4.is_none() && v6.is_none() {
        return Err("desktop-tun: dns-mode needs a usable TUN address + 1".to_string());
    }
    match platform {
        Platform::Linux => Ok(route_plan::plan_dns_linux(device, v4, v6)),
        Platform::Macos => {
            let Some(order) = command_output(
                "/usr/sbin/networksetup",
                &["-listnetworkserviceorder"],
            )
            .or_else(|| command_output("networksetup", &["-listnetworkserviceorder"]))
            else {
                tracing::warn!(
                    "desktop-tun: dns-mode cannot run `networksetup -listnetworkserviceorder`; the system resolver is left unchanged"
                );
                return Ok(RoutePlan::default());
            };
            let Some(service) = route_plan::parse_macos_service_order(&order, device) else {
                tracing::warn!(
                    device,
                    "desktop-tun: dns-mode found no networksetup service for this interface (utun interfaces have none); the system resolver is left unchanged"
                );
                return Ok(RoutePlan::default());
            };
            let saved = command_output("networksetup", &["-getdnsservers", service.as_str()])
                .map(|text| route_plan::parse_macos_dns_servers(&text))
                .unwrap_or_default();
            Ok(route_plan::plan_dns_macos(&service, &saved, v4, v6))
        }
        Platform::Windows => {
            let name = format!("name={device}");
            let saved4 = command_output(
                "netsh",
                &["interface", "ipv4", "show", "dnsservers", name.as_str()],
            )
            .map(|text| route_plan::parse_windows_dns_servers(&text))
            .unwrap_or_else(|| {
                tracing::warn!(
                    device,
                    "desktop-tun: dns-mode could not capture the previous Windows IPv4 DNS servers; restore falls back to DHCP"
                );
                Vec::new()
            });
            let saved6 = command_output(
                "netsh",
                &["interface", "ipv6", "show", "dnsservers", name.as_str()],
            )
            .map(|text| route_plan::parse_windows_dns_servers(&text))
            .unwrap_or_else(|| {
                tracing::warn!(
                    device,
                    "desktop-tun: dns-mode could not capture the previous Windows IPv6 DNS servers; restore falls back to DHCP"
                );
                Vec::new()
            });
            Ok(route_plan::plan_dns_windows(device, &saved4, &saved6, v4, v6))
        }
    }
}

/// Detect the physical default interface/gateway for `auto-detect-interface`.
pub fn detect_default_route(platform: Platform) -> Option<DefaultRoute> {
    detect_default_route_for_device(platform, "")
}

pub(crate) fn detect_default_route_for_device(platform: Platform, device: &str) -> Option<DefaultRoute> {
    match platform {
        Platform::Macos => route_output("/sbin/route", &["-n", "get", "default"])
            .and_then(|text| route_plan::parse_macos_default(&text)),
        Platform::Linux => ["ip", "/sbin/ip", "/usr/sbin/ip"]
            .iter()
            .find_map(|program| {
                route_output(program, &["route", "show", "default"])
                    .and_then(|text| route_plan::parse_linux_default(&text))
            }),
        Platform::Windows => {
            let script = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; \
                          $routes=Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' -PolicyStore ActiveStore -ErrorAction SilentlyContinue; \
                          $routes | Where-Object { $_.State -ne 'Dead' } | Sort-Object @{Expression={ $_.AddressFamily -ne 'IPv4' }}, \
                              @{Expression={ [int]$_.RouteMetric + [int]$_.InterfaceMetric }} | \
                              ForEach-Object { Write-Output ($_.InterfaceAlias + '|' + $_.NextHop) }";
            route_output(
                "powershell",
                &["-NoProfile", "-NonInteractive", "-Command", script],
            )
            .and_then(|text| route_plan::windows_outbound_route(&text, device))
        }
    }
}

// Route probes are optional. An unresponsive OS management utility must not
// keep a roaming monitor or the CLI runtime alive indefinitely at shutdown.
fn route_output(program: &str, args: &[&str]) -> Option<String> {
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    let mut command = ProcessCommand::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    let mut child = command.args(args).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let out = child.wait_with_output().ok()?;
                return out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned());
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

fn command_output(program: &str, args: &[&str]) -> Option<String> {
    let output = ProcessCommand::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Validate the `tun` block without creating anything. `--check` uses this so a
/// configuration can be accepted on a host without root/administrator rights.
pub fn validate_only(config_yaml: &str, path: &str) -> Result<TunConfig, String> {
    let loaded = load_profile_config(config_yaml, path).map_err(|error| error.to_string())?;
    Ok(loaded.config.tun)
}
