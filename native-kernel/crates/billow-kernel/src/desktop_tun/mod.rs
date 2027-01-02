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
#[cfg(windows)]
mod windows_route;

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
    /// Automatically detect and exclude active VPN virtual adapters and their
    /// subnets from desktop TUN routes (R2).
    pub auto_exclude_vpns: bool,
    /// Additional custom CIDR prefixes to exclude from desktop TUN routes.
    pub extra_route_excludes: Vec<String>,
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
                // Desktop TUN intercepts 853 (DoT/DoQ) bypass and enforces
                // never-direct on DNS ports 53/853 (R2).
                block_dot_doq_853: true,
                never_direct_dns_ports: true,
                ..TunnelOptions::default()
            },
            // Absorbs a burst of full-size replies while the writer thread
            // is inside a device write.
            egress_queue: 4096,
            auto_exclude_vpns: true,
            extra_route_excludes: Vec::new(),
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
    /// Linux `tun.kill-switch` rules owned by this device lifetime.
    kill_switch: Mutex<Option<LinuxKillSwitch>>,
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
        Self::start_device(&loaded.config, options, None, None, &mut None, |tunnel_options| {
            Tunnel::start_at(config_yaml, config_path, base_dir, tunnel_options, None)
        })
    }

    pub(crate) fn start_attached(
        config: &Config,
        core: &Arc<ControlCore>,
        options: DesktopTunOptions,
        retained_rule: Option<&Arc<LinuxStrictIpv6Rule>>,
        retained_kill_switch: &mut Option<LinuxKillSwitch>,
    ) -> Result<Self, String> {
        Self::start_device(config, options, Some(core.tun_failure.clone()), retained_rule, retained_kill_switch, |tunnel_options| {
            Tunnel::start_attached(core, tunnel_options)
        })
    }

    fn start_device(
        config: &Config,
        options: DesktopTunOptions,
        on_failure: Option<Arc<tokio::sync::Notify>>,
        retained_rule: Option<&Arc<LinuxStrictIpv6Rule>>,
        retained_kill_switch: &mut Option<LinuxKillSwitch>,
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
            wait_default_route(platform, &tun.device)
        } else {
            None
        };
        if tun.auto_detect_interface && physical.is_none() {
            if tun.auto_route {
                return Err("desktop-tun: auto-detect-interface could not find the outbound interface for auto-route (no connected network with a default route)".to_string());
            }
            tracing::warn!(
                "desktop-tun: auto-detect-interface did not find a physical default route; kernel-originated sockets are not interface-bound"
            );
        }
        let addresses = route_plan::DeviceAddresses::from_config(config);
        let mut strict_ipv6 = None;
        let kill_switch_on = platform == Platform::Linux && tun.kill_switch_active();
        if tun.kill_switch && !kill_switch_on {
            tracing::warn!(
                status = tun.kill_switch_status().unwrap_or("unsupported"),
                "desktop-tun: tun.kill-switch is not enforced on this host/configuration"
            );
        }
        if platform == Platform::Linux && tun.auto_route {
            // An in-process replacement hands the predecessor's kill switch
            // over (it keeps blocking); its rules are not leftovers.
            let handing_off = retained_kill_switch
                .as_ref()
                .is_some_and(|previous| previous.rule_index == tun.iproute2_rule_index);
            if kill_switch_on && !handing_off {
                // A kill-switch session that ended without its teardown left
                // its TUN block and allowances behind (the allowances may
                // belong to a different plan); drop them while the catch-all
                // keeps blocking, so this start installs exactly its plan.
                let removed = cleanup_linux_rules(
                    tun.iproute2_rule_index,
                    tun.iproute2_table_index,
                    route_plan::KillSwitchCleanup::Start,
                    &mut |command| run_capture(command),
                )?;
                if removed > 0 {
                    tracing::warn!(removed, "desktop-tun: removed policy rules left by a previous kill-switch session");
                }
            }
            check_linux_precheck(tun, !addresses.v6.is_empty(), retained_rule)?;
            if let Some(priority) = addresses.linux_ipv6_guard(tun) {
                strict_ipv6 = LinuxStrictIpv6Rule::acquire(priority, retained_rule)?;
            }
        }
        let device = device::create(tun)?;
        let mut extra_excludes = options.extra_route_excludes.clone();
        let auto_exclude_vpns = tun.auto_exclude_vpn.unwrap_or(options.auto_exclude_vpns);
        if auto_exclude_vpns && tun.auto_route {
            extra_excludes.extend(detect_active_vpn_exclusions(platform, device.name()));
        }
        let routes = route_plan::plan_with_extra_excludes(
            platform,
            device.name(),
            tun,
            &addresses,
            physical.as_ref(),
            tun.effective_mtu(),
            &extra_excludes,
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
            block_dot_doq_853: tun.block_dot_doq_853 || options.tunnel.block_dot_doq_853,
            ipv4_broadcast: addresses.ipv4_broadcast(),
            ..options.tunnel
        };
        let kill_switch_plan = if kill_switch_on {
            let mark = u32::try_from(config.routing_mark).unwrap_or(0);
            Some(route_plan::plan_linux_kill_switch(tun, device.name(), bound_interface.as_deref(), mark)?)
        } else {
            None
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
        // The kill switch goes in before the TUN routes: during start-up
        // unrouted traffic is blocked rather than leaked.
        let kill_switch = match kill_switch_plan {
            Some(plan) => match LinuxKillSwitch::install(tun, plan, bound_interface.clone(), &mut |command| run_capture(command)) {
                Ok(kill_switch) => Some(kill_switch),
                Err(error) => {
                    pump.stop();
                    tunnel.stop();
                    crate::outbound::set_default_interface(None);
                    return Err(error);
                }
            },
            None => None,
        };
        if let Err(error) = apply_plan(&plan, &mut |command| run_command(command)) {
            if let Some(kill_switch) = &kill_switch {
                kill_switch.rollback_added(&mut |command| run_capture(command));
            }
            pump.stop();
            tunnel.stop();
            crate::outbound::set_default_interface(None);
            return Err(error);
        }
        if platform == Platform::Windows {
            let _ = crate::dns::nrpt::flush_system_dns_cache();
        }
        if let Some(previous) = retained_kill_switch.take() {
            previous.release(kill_switch.as_ref(), &mut |command| run_capture(command), &LinuxStrictIpv6Rule::family_unavailable);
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
            kill_switch: Mutex::new(kill_switch),
            bound_interface,
            lost: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        })
    }

    /// Take this device's kill switch for an in-process replacement: the
    /// following [`DesktopTun::stop`] leaves its rules blocking and the
    /// successor's start adopts or releases them.
    pub(crate) fn take_kill_switch(&self) -> Option<LinuxKillSwitch> {
        self.kill_switch.lock().unwrap_or_else(|e| e.into_inner()).take()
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
        if let Some(kill_switch) = self.kill_switch.get_mut().unwrap_or_else(|e| e.into_inner()).as_mut() {
            kill_switch.retarget(interface);
        }
    }

    /// True while this device holds Linux kill-switch rules.
    pub fn kill_switch_armed(&self) -> bool {
        self.kill_switch.lock().unwrap_or_else(|e| e.into_inner()).is_some()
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
        // Decide before the teardown: a device/pump that already ended on its
        // own is a loss, not a user stop, and keeps the kill switch blocking.
        let lost = self.lost.load(Ordering::SeqCst)
            || self
                .pump
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_ref()
                .is_some_and(|pump| !pump.running());
        for command in &self.teardown {
            if let Err(error) = run_command(command) {
                tracing::debug!(command = %command.render(), %error, "desktop TUN teardown command failed");
            }
        }
        if Platform::current() == Some(Platform::Windows) {
            let _ = crate::dns::nrpt::flush_system_dns_cache();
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
        if let Some(kill_switch) = self.kill_switch.lock().unwrap_or_else(|e| e.into_inner()).take() {
            if lost {
                tracing::warn!(
                    device = self.device.name(),
                    "desktop TUN lost with the kill switch on; traffic stays blocked until the kernel restarts or `billow-kernel cleanup-kill-switch` runs"
                );
            } else {
                kill_switch.remove(&mut |command| run_capture(command), &LinuxStrictIpv6Rule::family_unavailable);
            }
        }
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

/// Linux kill-switch rules held by one device lifetime
/// ([`route_plan::plan_linux_kill_switch`]). Dropping it does nothing: a hard
/// crash must leave the rules in place, so removal is always explicit.
pub(crate) struct LinuxKillSwitch {
    rule_index: u32,
    /// Removal commands for every rule this lifetime relies on.
    down: Vec<Command>,
    /// Rules this start added (adopted leftovers are not rolled back).
    added: Vec<Command>,
    ipv6_skipped: bool,
    physical: Option<String>,
}

impl LinuxKillSwitch {
    fn install(
        tun: &TunConfig,
        plan: RoutePlan,
        physical: Option<String>,
        runner: &mut dyn FnMut(&Command) -> Result<String, String>,
    ) -> Result<Self, String> {
        Self::install_with(tun, plan, physical, runner, &LinuxStrictIpv6Rule::family_unavailable)
    }

    fn install_with(
        tun: &TunConfig,
        plan: RoutePlan,
        physical: Option<String>,
        runner: &mut dyn FnMut(&Command) -> Result<String, String>,
        family_unavailable: &dyn Fn(&str) -> bool,
    ) -> Result<Self, String> {
        let installed = route_plan::install_linux_kill_switch(
            &plan,
            &mut |command| runner(command).map(|_| ()),
            family_unavailable,
        )?;
        let down = plan
            .down
            .into_iter()
            .filter(|command| !(installed.ipv6_skipped && command.args.first().is_some_and(|arg| arg == "-6")))
            .collect();
        tracing::info!(
            added = installed.added.len(),
            ipv6 = !installed.ipv6_skipped,
            "desktop-tun: Linux kill switch armed"
        );
        Ok(LinuxKillSwitch {
            rule_index: tun.iproute2_rule_index,
            down,
            added: installed.added,
            ipv6_skipped: installed.ipv6_skipped,
            physical,
        })
    }

    /// Undo a failed start: remove only the rules this start added. Rules
    /// adopted from a leftover or a handed-over predecessor keep blocking.
    fn rollback_added(&self, runner: &mut dyn FnMut(&Command) -> Result<String, String>) {
        for command in self.added.iter().rev() {
            let inverse = route_plan::inverse_rule(command);
            if let Err(error) = runner(&inverse) {
                tracing::debug!(command = %inverse.render(), %error, "kill switch rollback command failed");
            }
        }
    }

    /// Finish an in-process replacement after the successor is fully up.
    /// With a successor at the same rule index only the allowances it no
    /// longer uses are removed (its catch-all never left); otherwise the
    /// predecessor is removed as on a user stop.
    pub(crate) fn release(
        self,
        successor: Option<&LinuxKillSwitch>,
        runner: &mut dyn FnMut(&Command) -> Result<String, String>,
        family_unavailable: &dyn Fn(&str) -> bool,
    ) {
        match successor.filter(|next| next.rule_index == self.rule_index) {
            Some(next) => {
                for command in self.down.iter().filter(|command| !next.down.contains(command)) {
                    if let Err(error) = runner(command) {
                        tracing::debug!(command = %command.render(), %error, "kill switch stale allowance removal failed");
                    }
                }
                tracing::info!("desktop-tun: Linux kill switch handed over to the replacement device");
            }
            None => self.remove(runner, family_unavailable),
        }
    }

    /// Follow a roaming physical interface: allow the new `oif` before the
    /// old one is removed.
    fn retarget(&mut self, interface: &str) {
        let tun = TunConfig { iproute2_rule_index: self.rule_index, ..TunConfig::default() };
        let Some((add, del)) = route_plan::plan_linux_kill_switch_oif(&tun, self.physical.as_deref(), interface) else {
            return;
        };
        let ipv6_skipped = self.ipv6_skipped;
        let keep = |command: &Command| !(ipv6_skipped && command.args.first().is_some_and(|arg| arg == "-6"));
        let mut new_down = Vec::new();
        for command in add.iter().filter(|command| keep(command)) {
            match run_command(command) {
                Ok(()) => {}
                Err(error) if route_plan::linux_rule_exists(&error) => {}
                Err(error) => {
                    tracing::warn!(command = %command.render(), %error, "desktop-tun: kill switch could not allow the new interface");
                    return;
                }
            }
            new_down.push(route_plan::inverse_rule(command));
        }
        for command in del.iter().filter(|command| keep(command)) {
            if let Err(error) = run_command(command) {
                tracing::debug!(command = %command.render(), %error, "kill switch old interface rule removal failed");
            }
            self.down.retain(|existing| existing != command);
        }
        self.down.extend(new_down);
        self.physical = Some(interface.to_owned());
    }

    /// [`LinuxKillSwitch::remove`] against the host's `ip`.
    pub(crate) fn remove_now(self) {
        self.remove(&mut |command| run_capture(command), &LinuxStrictIpv6Rule::family_unavailable);
    }

    /// User stop: remove every rule at the kill-switch priorities, including
    /// any an earlier plan left there; falls back to this plan's exact
    /// inverse commands when the rule table cannot be read.
    pub(crate) fn remove(
        self,
        runner: &mut dyn FnMut(&Command) -> Result<String, String>,
        family_unavailable: &dyn Fn(&str) -> bool,
    ) {
        if let Err(error) = cleanup_linux_rules_with(
            self.rule_index,
            0,
            route_plan::KillSwitchCleanup::Stop,
            runner,
            family_unavailable,
        ) {
            tracing::warn!(%error, "desktop-tun: kill switch removal by priority failed; removing this plan's rules");
            for command in &self.down {
                if let Err(error) = runner(command) {
                    tracing::debug!(command = %command.render(), %error, "kill switch teardown command failed");
                }
            }
        }
        tracing::info!("desktop-tun: Linux kill switch disarmed");
    }
}

/// Delete leftover Billow policy rules (see
/// [`route_plan::plan_linux_kill_switch_cleanup`]). In
/// [`route_plan::KillSwitchCleanup::Start`] the catch-all stays and a foreign
/// rule at the kill-switch priorities is a named conflict. Returns the number
/// of rules removed.
fn cleanup_linux_rules(
    rule_index: u32,
    table_index: u32,
    mode: route_plan::KillSwitchCleanup,
    runner: &mut dyn FnMut(&Command) -> Result<String, String>,
) -> Result<usize, String> {
    cleanup_linux_rules_with(rule_index, table_index, mode, runner, &LinuxStrictIpv6Rule::family_unavailable)
}

fn cleanup_linux_rules_with(
    rule_index: u32,
    table_index: u32,
    mode: route_plan::KillSwitchCleanup,
    runner: &mut dyn FnMut(&Command) -> Result<String, String>,
    family_unavailable: &dyn Fn(&str) -> bool,
) -> Result<usize, String> {
    let named = |command: &Command, error: String| format!("desktop-tun: kill switch cleanup: {}: {error}", command.render());
    let show4 = Command::new("ip", ["rule", "show"]);
    let rules_v4 = runner(&show4).map_err(|error| named(&show4, error))?;
    let show6 = Command::new("ip", ["-6", "rule", "show"]);
    let rules_v6 = match runner(&show6) {
        Ok(rules) => Some(rules),
        Err(error) if family_unavailable(&error) => None,
        Err(error) => return Err(named(&show6, error)),
    };
    if mode == route_plan::KillSwitchCleanup::Start {
        for rules in [Some(rules_v4.as_str()), rules_v6.as_deref()].into_iter().flatten() {
            if let Some(conflict) = route_plan::linux_kill_switch_conflict(rules, rule_index) {
                return Err(conflict);
            }
        }
    }
    let table = table_index.to_string();
    let mut table_empty = |ipv6: bool| {
        let family = ipv6.then_some("-6");
        let command = Command::new("ip", family.into_iter().chain(["route", "show", "table", table.as_str()]));
        match runner(&command) {
            Ok(routes) => routes.trim().is_empty(),
            Err(error) => route_plan::linux_missing_table("", &error) || (ipv6 && family_unavailable(&error)),
        }
    };
    // A user stop never touches the TUN block, so it needs no table probe.
    let tables_empty = mode != route_plan::KillSwitchCleanup::Stop
        && table_empty(false)
        && (rules_v6.is_none() || table_empty(true));
    let commands = route_plan::plan_linux_kill_switch_cleanup(
        rule_index,
        Some(&rules_v4),
        rules_v6.as_deref(),
        tables_empty,
        mode,
    );
    let mut removed = 0;
    let mut failure = None;
    for command in &commands {
        match runner(command) {
            Ok(_) => removed += 1,
            // Already gone (a concurrent cleanup): the goal is met.
            Err(error) if error.contains("No such file or directory") => {}
            Err(error) => {
                failure.get_or_insert_with(|| named(command, error));
            }
        }
    }
    match failure {
        Some(error) => Err(error),
        None => Ok(removed),
    }
}

/// `billow-kernel cleanup-kill-switch`: remove every Linux kill-switch rule
/// for `rule_index` and, when they prove a kill-switch session ended without
/// teardown and no TUN routes are left in `table_index`, that session's TUN
/// policy rules. Idempotent: nothing to remove returns `Ok(0)`. Other
/// platforms have no kill-switch rules and also return `Ok(0)`.
pub fn cleanup_kill_switch(rule_index: u32, table_index: u32) -> Result<usize, String> {
    if Platform::current() != Some(Platform::Linux) {
        return Ok(0);
    }
    raise_ambient_net_admin();
    cleanup_linux_rules(rule_index, table_index, route_plan::KillSwitchCleanup::Full, &mut |command| run_capture(command))
}

/// The cleanup runs `ip` as a child. A kernel binary granted `cap_net_admin`
/// through file capabilities (no root, no pkexec) passes it on only as an
/// ambient capability; best effort, a failure leaves the `ip` error visible.
#[cfg(target_os = "linux")]
fn raise_ambient_net_admin() {
    const CAP_NET_ADMIN: u32 = 12;
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let mut header = Header { version: LINUX_CAPABILITY_VERSION_3, pid: 0 };
    let mut data = [Data::default(); 2];
    let bit = 1u32 << CAP_NET_ADMIN;
    // SAFETY: capget/capset read/write exactly the v3 header and two data
    // words declared above; prctl takes plain integers.
    unsafe {
        if libc::syscall(libc::SYS_capget, &mut header as *mut Header, data.as_mut_ptr()) != 0 {
            return;
        }
        if data[0].permitted & bit == 0 {
            return;
        }
        if data[0].inheritable & bit == 0 {
            data[0].inheritable |= bit;
            if libc::syscall(libc::SYS_capset, &mut header as *mut Header, data.as_ptr()) != 0 {
                return;
            }
        }
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_RAISE as libc::c_ulong,
            CAP_NET_ADMIN as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        );
    }
}

#[cfg(not(target_os = "linux"))]
fn raise_ambient_net_admin() {}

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

/// Detect active VPN virtual adapters and return CIDR prefixes to exclude
/// from desktop TUN routing (R2).
pub fn detect_active_vpn_exclusions(platform: Platform, own_device: &str) -> Vec<String> {
    match platform {
        Platform::Windows => {
            #[cfg(windows)]
            {
                let adapters = windows_route::active_vpn_adapters(own_device);
                route_plan::collect_vpn_exclude_prefixes(&adapters, own_device)
            }
            #[cfg(not(windows))]
            {
                let _ = own_device;
                Vec::new()
            }
        }
        Platform::Linux => {
            let mut prefixes = Vec::new();
            if let Some(text) = route_output("ip", ["-o", "addr", "show", "up"].as_slice()) {
                let adapters = parse_linux_vpn_addrs(&text);
                prefixes.extend(route_plan::collect_vpn_exclude_prefixes(&adapters, own_device));
            }
            prefixes
        }
        Platform::Macos => {
            let mut prefixes = Vec::new();
            if let Some(text) = route_output("/sbin/ifconfig", &["-a"]) {
                let adapters = parse_macos_vpn_addrs(&text);
                prefixes.extend(route_plan::collect_vpn_exclude_prefixes(&adapters, own_device));
            }
            prefixes
        }
    }
}

fn parse_linux_vpn_addrs(text: &str) -> Vec<route_plan::VpnAdapterInfo> {
    let mut by_iface: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let iface = fields[1].trim_end_matches(':');
        if fields[2] == "inet" || fields[2] == "inet6" {
            by_iface
                .entry(iface.to_string())
                .or_default()
                .push(fields[3].to_string());
        }
    }
    by_iface
        .into_iter()
        .map(|(name, prefixes)| route_plan::VpnAdapterInfo {
            name,
            description: String::new(),
            is_virtual_tunnel: false,
            prefixes,
        })
        .collect()
}

fn parse_macos_vpn_addrs(text: &str) -> Vec<route_plan::VpnAdapterInfo> {
    let mut by_iface: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    let mut current: Option<String> = None;
    let mut is_up = false;
    for line in text.lines() {
        if !line.starts_with([' ', '\t']) {
            current = line.split(':').next().map(|s| s.trim().to_string());
            is_up = line.contains("<UP,") || line.contains(",UP,") || line.contains(",UP>");
            continue;
        }
        if !is_up {
            continue;
        }
        let Some(iface) = current.as_ref() else { continue };
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.first() == Some(&"inet") && parts.len() >= 2 {
            let ip = parts[1];
            let prefix_len = parts
                .windows(2)
                .find(|w| w[0] == "netmask")
                .and_then(|w| u32::from_str_radix(w[1].trim_start_matches("0x"), 16).ok())
                .map(|mask| mask.count_ones())
                .unwrap_or(32);
            by_iface
                .entry(iface.clone())
                .or_default()
                .push(format!("{ip}/{prefix_len}"));
        } else if parts.first() == Some(&"inet6") && parts.len() >= 2 {
            let ip = parts[1].split('%').next().unwrap_or(parts[1]);
            let prefix_len = parts
                .windows(2)
                .find(|w| w[0] == "prefixlen")
                .and_then(|w| w[1].parse::<u8>().ok())
                .unwrap_or(128);
            by_iface
                .entry(iface.clone())
                .or_default()
                .push(format!("{ip}/{prefix_len}"));
        }
    }
    by_iface
        .into_iter()
        .map(|(name, prefixes)| route_plan::VpnAdapterInfo {
            name,
            description: String::new(),
            is_virtual_tunnel: false,
            prefixes,
        })
        .collect()
}

/// Detect the physical default interface/gateway for `auto-detect-interface`.
pub fn detect_default_route(platform: Platform) -> Option<DefaultRoute> {
    detect_default_route_for_device(platform, "")
}

/// Start-up probe. On Windows the uplink may still be connecting right after
/// logon or resume, so give it a few seconds before giving up.
fn wait_default_route(platform: Platform, device: &str) -> Option<DefaultRoute> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let route = detect_default_route_for_device(platform, device);
        if route.is_some() || platform != Platform::Windows || std::time::Instant::now() >= deadline {
            return route;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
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
            #[cfg(windows)]
            match windows_route::default_routes() {
                Ok(routes) => return route_plan::first_outbound_route(routes, device),
                Err(error) => tracing::warn!(%error, "desktop-tun: native default-route query failed; falling back to PowerShell"),
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    const CRASHED: &str = "0:\tfrom all lookup local\n9000:\tfrom all to 198.18.0.0/30 lookup 2022\n9010:\tfrom all nop\n9011:\tfrom all oif eth0 lookup main\n9012:\tfrom all unreachable\n32766:\tfrom all lookup main\n";

    /// A fake `ip` whose rule table shrinks as `rule del priority P` runs.
    fn fake_ip(v4: &str, v6: Option<&str>, routes: &str) -> impl FnMut(&Command) -> Result<String, String> {
        let mut v4: Vec<String> = v4.lines().map(str::to_owned).collect();
        let mut v6: Option<Vec<String>> = v6.map(|rules| rules.lines().map(str::to_owned).collect());
        let routes = routes.to_owned();
        move |command| {
            let args: Vec<&str> = command.args.iter().map(String::as_str).collect();
            let (rules, rest) = match args.as_slice() {
                ["-6", rest @ ..] => (v6.as_mut().ok_or("RTNETLINK answers: Address family not supported by protocol")?, rest),
                rest => (&mut v4, rest),
            };
            match rest {
                ["rule", "show"] => Ok(rules.join("\n")),
                ["route", "show", "table", _] => Ok(routes.clone()),
                ["rule", "del", "priority", priority] => {
                    let prefix = format!("{priority}:");
                    let index = rules.iter().position(|line| line.starts_with(&prefix))
                        .ok_or("RTNETLINK answers: No such file or directory")?;
                    rules.remove(index);
                    Ok(String::new())
                }
                other => Err(format!("unexpected {other:?}")),
            }
        }
    }

    #[test]
    fn cleanup_removes_the_kill_switch_and_a_crashed_tun_block_idempotently() {
        let unavailable = |error: &str| error.contains("Address family");
        let mut ip = fake_ip(CRASHED, Some("9012:\tfrom all unreachable"), "");
        assert_eq!(cleanup_linux_rules_with(9000, 2022, route_plan::KillSwitchCleanup::Full, &mut ip, &unavailable), Ok(5));
        assert_eq!(cleanup_linux_rules_with(9000, 2022, route_plan::KillSwitchCleanup::Full, &mut ip, &unavailable), Ok(0));
        // No IPv6 family and no leftovers: still a success.
        let mut clean = fake_ip("0:\tfrom all lookup local", None, "");
        assert_eq!(cleanup_linux_rules_with(9000, 2022, route_plan::KillSwitchCleanup::Full, &mut clean, &unavailable), Ok(0));
    }

    #[test]
    fn tun_start_keeps_the_kill_switch_and_refuses_foreign_rules() {
        let unavailable = |_: &str| false;
        let mut ip = fake_ip(CRASHED, Some(""), "");
        // Crashed TUN block (9000, 9010) and the stale allowance (9011) go;
        // the catch-all keeps blocking.
        assert_eq!(cleanup_linux_rules_with(9000, 2022, route_plan::KillSwitchCleanup::Start, &mut ip, &unavailable), Ok(3));
        let left = ip(&Command::new("ip", ["rule", "show"])).unwrap();
        assert!(!left.contains("9011:") && left.contains("9012:") && !left.contains("9000:"), "{left}");
        // Live TUN routes: the TUN block is not touched (stale allowances are).
        let mut live = fake_ip(CRASHED, Some(""), "default dev billow0 scope link");
        assert_eq!(cleanup_linux_rules_with(9000, 2022, route_plan::KillSwitchCleanup::Start, &mut live, &unavailable), Ok(1));
        let mut foreign = fake_ip("9012:\tfrom 10.0.0.0/8 lookup 7", Some(""), "");
        let error = cleanup_linux_rules_with(9000, 2022, route_plan::KillSwitchCleanup::Start, &mut foreign, &unavailable).unwrap_err();
        assert!(error.contains("kill-switch priorities"), "{error}");
        let mut denied = |command: &Command| -> Result<String, String> {
            if command.args.iter().any(|arg| arg == "del") { Err("RTNETLINK answers: Operation not permitted".into()) } else { fake_ip(CRASHED, Some(""), "")(command) }
        };
        let error = cleanup_linux_rules_with(9000, 2022, route_plan::KillSwitchCleanup::Full, &mut denied, &unavailable).unwrap_err();
        assert!(error.contains("Operation not permitted"), "{error}");
    }

    /// A fake `ip` with real `rule add` (EEXIST on an identical rule),
    /// `rule del priority P [selectors]` and `rule show` semantics. It
    /// records whether any command ever left a family without the
    /// kill-switch catch-all once it had been installed.
    struct RuleTable {
        rules: [Vec<(u32, String)>; 2],
        armed: [bool; 2],
        unblocked: bool,
        log: Vec<String>,
    }

    impl RuleTable {
        fn new() -> Self {
            RuleTable { rules: [Vec::new(), Vec::new()], armed: [false; 2], unblocked: false, log: Vec::new() }
        }

        fn run(&mut self, command: &Command) -> Result<String, String> {
            self.log.push(command.render());
            let args: Vec<&str> = command.args.iter().map(String::as_str).collect();
            let (family, rest) = match args.as_slice() {
                ["-6", rest @ ..] => (1, rest),
                rest => (0, rest),
            };
            let result = match rest {
                ["rule", "show"] => Ok(self.rules[family]
                    .iter()
                    .map(|(priority, selector)| format!("{priority}:\tfrom all {selector}"))
                    .collect::<Vec<_>>()
                    .join("\n")),
                ["route", "show", "table", _] => Ok(String::new()),
                ["rule", "add", "priority", priority, selector @ ..] => {
                    let rule = (priority.parse().unwrap(), selector.join(" "));
                    if self.rules[family].contains(&rule) {
                        Err("RTNETLINK answers: File exists".to_string())
                    } else {
                        self.rules[family].push(rule);
                        Ok(String::new())
                    }
                }
                ["rule", "del", "priority", priority, selector @ ..] => {
                    let priority: u32 = priority.parse().unwrap();
                    let selector = selector.join(" ");
                    match self.rules[family]
                        .iter()
                        .position(|(p, s)| *p == priority && (selector.is_empty() || *s == selector))
                    {
                        Some(index) => {
                            self.rules[family].remove(index);
                            Ok(String::new())
                        }
                        None => Err("RTNETLINK answers: No such file or directory".to_string()),
                    }
                }
                other => Err(format!("unexpected {other:?}")),
            };
            for family in 0..2 {
                let blocking = self.rules[family].iter().any(|(p, s)| *p == 9012 && s == "unreachable");
                if blocking {
                    self.armed[family] = true;
                } else if self.armed[family] {
                    self.unblocked = true;
                }
            }
            result
        }

        fn at(&self, family: usize, priority: u32) -> Vec<String> {
            let mut rules: Vec<String> = self.rules[family]
                .iter()
                .filter(|(p, _)| *p == priority)
                .map(|(_, s)| s.clone())
                .collect();
            rules.sort();
            rules
        }

        /// The allowances a plan installs, per family, sorted.
        fn planned(plan: &RoutePlan, family: usize) -> Vec<String> {
            let mut rules: Vec<String> = plan
                .up
                .iter()
                .filter(|command| (command.args[0] == "-6") == (family == 1))
                .filter_map(|command| {
                    let args = &command.args[if family == 1 { 4 } else { 3 }..];
                    (args[0] == "9011").then(|| args[1..].join(" "))
                })
                .collect();
            rules.sort();
            rules
        }

        fn kill_switch_empty(&self) -> bool {
            (0..2).all(|family| self.at(family, 9011).is_empty() && self.at(family, 9012).is_empty())
        }
    }

    fn lan_plan() -> (TunConfig, RoutePlan) {
        let tun = TunConfig {
            kill_switch: true,
            kill_switch_allow_lan: true,
            iproute2_rule_index: 9000,
            route_exclude_address: vec!["203.0.113.0/24".into()],
            ..TunConfig::default()
        };
        let plan = route_plan::plan_linux_kill_switch(&tun, "billow0", Some("eth0"), 6666).unwrap();
        (tun, plan)
    }

    fn strict_plan(device: &str) -> (TunConfig, RoutePlan) {
        let tun = TunConfig { kill_switch: true, iproute2_rule_index: 9000, ..TunConfig::default() };
        let plan = route_plan::plan_linux_kill_switch(&tun, device, Some("wlan0"), 0).unwrap();
        (tun, plan)
    }

    #[test]
    fn a_restart_after_a_crash_with_a_different_plan_keeps_no_stale_allowance() {
        let unavailable = |_: &str| false;
        let mut ip = RuleTable::new();
        let (tun_a, plan_a) = lan_plan();
        let crashed = LinuxKillSwitch::install_with(&tun_a, plan_a, Some("eth0".into()), &mut |c| ip.run(c), &unavailable).unwrap();
        // Hard crash: nothing is removed. The crashed TUN block stays too.
        drop(crashed);
        ip.rules[0].push((9000, "to 198.18.0.0/30 lookup 2022".into()));
        ip.rules[0].push((9010, "nop".into()));
        assert!(ip.at(0, 9011).iter().any(|rule| rule.contains("10.0.0.0/8")));

        // The next start (different interface, device, mark, LAN off).
        let (tun_b, plan_b) = strict_plan("billow1");
        assert!(cleanup_linux_rules_with(9000, 2022, route_plan::KillSwitchCleanup::Start, &mut |c| ip.run(c), &unavailable).unwrap() > 0);
        assert!(!ip.unblocked, "the catch-all kept blocking through the start cleanup: {:?}", ip.log);
        assert!(ip.at(0, 9000).is_empty() && ip.at(0, 9010).is_empty());
        let next = LinuxKillSwitch::install_with(&tun_b, plan_b.clone(), Some("wlan0".into()), &mut |c| ip.run(c), &unavailable).unwrap();
        for family in 0..2 {
            assert_eq!(ip.at(family, 9011), RuleTable::planned(&plan_b, family), "family {family}");
            assert_eq!(ip.at(family, 9012), ["unreachable"]);
        }
        assert!(!ip.unblocked);

        // A stray allowance of yet another plan is removed by the user stop too.
        ip.rules[1].push((9011, "oif eth9 lookup main".into()));
        next.remove(&mut |c| ip.run(c), &unavailable);
        assert!(ip.kill_switch_empty(), "{:?}", ip.rules);
        // Idempotent: a second stop-style cleanup finds nothing.
        assert_eq!(cleanup_linux_rules_with(9000, 2022, route_plan::KillSwitchCleanup::Stop, &mut |c| ip.run(c), &unavailable), Ok(0));
    }

    #[test]
    fn a_device_replacement_hands_the_kill_switch_over_without_a_gap() {
        let unavailable = |_: &str| false;
        let mut ip = RuleTable::new();
        let (tun_a, plan_a) = lan_plan();
        let old = LinuxKillSwitch::install_with(&tun_a, plan_a, Some("eth0".into()), &mut |c| ip.run(c), &unavailable).unwrap();
        // The old device stops without removing (taken for the handoff); the
        // successor adopts identical rules and adds its own.
        let (tun_b, plan_b) = strict_plan("billow1");
        let next = LinuxKillSwitch::install_with(&tun_b, plan_b.clone(), Some("wlan0".into()), &mut |c| ip.run(c), &unavailable).unwrap();
        assert!(next.added.iter().all(|command| !command.render().contains("unreachable")), "the catch-all is adopted");
        old.release(Some(&next), &mut |c| ip.run(c), &unavailable);
        for family in 0..2 {
            assert_eq!(ip.at(family, 9011), RuleTable::planned(&plan_b, family), "family {family}");
            assert_eq!(ip.at(family, 9012), ["unreachable"]);
        }
        assert!(!ip.unblocked, "blocking never stopped during the replacement: {:?}", ip.log);
        next.remove(&mut |c| ip.run(c), &unavailable);
        assert!(ip.kill_switch_empty());

        // A successor at another rule index: the predecessor is removed.
        let mut ip = RuleTable::new();
        let (tun_a, plan_a) = lan_plan();
        let old = LinuxKillSwitch::install_with(&tun_a, plan_a, None, &mut |c| ip.run(c), &unavailable).unwrap();
        old.release(None, &mut |c| ip.run(c), &unavailable);
        assert!(ip.kill_switch_empty());
    }

    #[test]
    fn a_failed_replacement_and_restore_stay_fail_closed() {
        let unavailable = |_: &str| false;
        let mut ip = RuleTable::new();
        let (tun_a, plan_a) = lan_plan();
        let old = LinuxKillSwitch::install_with(&tun_a, plan_a.clone(), Some("eth0".into()), &mut |c| ip.run(c), &unavailable).unwrap();
        let mut held = Some(old);

        // The replacement arms its plan, then its routes fail: only its own
        // additions are rolled back.
        let (tun_b, plan_b) = strict_plan("billow1");
        let failed = LinuxKillSwitch::install_with(&tun_b, plan_b.clone(), Some("wlan0".into()), &mut |c| ip.run(c), &unavailable).unwrap();
        failed.rollback_added(&mut |c| ip.run(c));
        // The restore of the old configuration fails the same way.
        let restore = LinuxKillSwitch::install_with(&tun_a, plan_a.clone(), Some("eth0".into()), &mut |c| ip.run(c), &unavailable).unwrap();
        assert!(restore.added.is_empty(), "every rule of the old plan is adopted");
        restore.rollback_added(&mut |c| ip.run(c));
        for family in 0..2 {
            assert_eq!(ip.at(family, 9011), RuleTable::planned(&plan_a, family), "family {family}");
            assert_eq!(ip.at(family, 9012), ["unreachable"]);
        }
        assert!(!ip.unblocked, "fail-closed: {:?}", ip.log);
        assert!(held.is_some());

        // A later successful start adopts the held kill switch ...
        let next = LinuxKillSwitch::install_with(&tun_b, plan_b.clone(), Some("wlan0".into()), &mut |c| ip.run(c), &unavailable).unwrap();
        held.take().unwrap().release(Some(&next), &mut |c| ip.run(c), &unavailable);
        for family in 0..2 {
            assert_eq!(ip.at(family, 9011), RuleTable::planned(&plan_b, family));
        }
        assert!(!ip.unblocked);
        // ... and the user stop leaves nothing behind.
        next.remove(&mut |c| ip.run(c), &unavailable);
        assert!(ip.kill_switch_empty());
    }

    #[test]
    fn cleanup_is_a_no_op_off_linux() {
        if Platform::current() != Some(Platform::Linux) {
            assert_eq!(cleanup_kill_switch(9000, 2022), Ok(0));
        }
    }
}
