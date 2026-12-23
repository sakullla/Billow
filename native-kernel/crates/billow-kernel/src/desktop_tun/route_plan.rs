//! Desktop TUN route/interface command planning.
//!
//! Everything here is a pure function over the parsed [`TunConfig`], the device
//! addresses and the detected physical default route, so the command set a
//! platform would run is inspectable in tests without touching the host
//! network. Execution lives in [`super`]; a failed command rolls the
//! already-applied set back through [`RoutePlan::down`].
//!
//! Route ranges follow pinned `sing-tun` `BuildAutoRouteRanges`:
//! * a non-empty `route-address` installs **only** those prefixes (macOS also
//!   adds the device prefix itself);
//! * otherwise the platform auto range is installed (macOS uses the sub-ranges
//!   that leave `0.0.0.0/8`/`::/8` local; Linux/Windows use the full default);
//! * `route-exclude-address` is a set difference over those ranges, not a
//!   separate route via the physical gateway.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::config::ipnet_like::IpNet;
use crate::config::{Config, TunConfig};

/// Physical default route detected for anti-loop binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRoute {
    pub interface: String,
    pub gateway: Option<IpAddr>,
}

/// Device addresses assigned to the TUN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAddresses {
    pub v4: IpNet,
    pub v6: Vec<IpNet>,
}

impl DeviceAddresses {
    /// The pinned TUN address: the `dns.fake-ip-range` address narrowed to /30.
    pub fn from_config(config: &Config) -> DeviceAddresses {
        let range = config
            .dns
            .fake_ip_range
            .unwrap_or_else(|| "198.18.0.1/16".parse().expect("pinned default fake-ip range"));
        let v4 = IpNet::new(range.network(), 30)
            .unwrap_or_else(|_| "198.18.0.1/30".parse().expect("pinned default tun address"));
        let v6 = if config.ipv6 {
            config
                .tun
                .inet6_address
                .iter()
                .filter_map(|prefix| prefix.parse::<IpNet>().ok())
                .collect()
        } else {
            Vec::new()
        };
        DeviceAddresses { v4, v6 }
    }

    /// Linux strict routing guards an unassigned family independently of
    /// per-device routes, even when the device is replaced during reload.
    pub(crate) fn linux_ipv6_guard(&self, tun: &TunConfig) -> Option<u32> {
        (tun.enable && tun.auto_route && tun.strict_route && self.v6.is_empty())
            .then_some(tun.iproute2_rule_index)
    }

    /// Directed broadcast of the IPv4 subnet assigned to the TUN device.
    pub(super) fn ipv4_broadcast(&self) -> Option<Ipv4Addr> {
        let IpAddr::V4(address) = self.v4.network() else {
            return None;
        };
        let host_bits = u32::MAX
            .checked_shr(u32::from(self.v4.prefix()))
            .unwrap_or(0);
        Some(Ipv4Addr::from(u32::from(address) | host_bits))
    }

    /// `tun4+1` and `tun6+1`, the addresses pinned `DNSServerAddress` hands to
    /// the system resolver.
    pub fn dns_servers(&self) -> (Option<IpAddr>, Option<IpAddr>) {
        let v4 = next_address(self.v4.network());
        let v6 = self.v6.first().and_then(|prefix| next_address(prefix.network()));
        (v4, v6)
    }
}

pub fn next_address(address: IpAddr) -> Option<IpAddr> {
    match address {
        IpAddr::V4(addr) => Some(IpAddr::V4(Ipv4Addr::from(u32::from(addr).checked_add(1)?))),
        IpAddr::V6(addr) => Some(IpAddr::V6(Ipv6Addr::from(u128::from(addr).checked_add(1)?))),
    }
}

/// Host family the runner is executing on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Macos,
    Linux,
    Windows,
}

impl Platform {
    pub fn current() -> Option<Platform> {
        #[cfg(target_os = "macos")]
        {
            Some(Platform::Macos)
        }
        #[cfg(target_os = "linux")]
        {
            Some(Platform::Linux)
        }
        #[cfg(target_os = "windows")]
        {
            Some(Platform::Windows)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            None
        }
    }
}

/// One external command. Arguments are always a vector so no shell quoting or
/// interpolation is involved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub program: String,
    pub args: Vec<String>,
}

impl Command {
    pub fn new(program: impl Into<String>, args: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Command {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
        }
    }

    /// Stable text for logs and failure messages.
    pub fn render(&self) -> String {
        let mut out = self.program.clone();
        for arg in &self.args {
            out.push(' ');
            if arg.contains(' ') {
                out.push('"');
                out.push_str(arg);
                out.push('"');
            } else {
                out.push_str(arg);
            }
        }
        out
    }
}

/// The address, route and DNS commands for one TUN lifetime.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutePlan {
    /// Assign the device addresses (and MTU).
    pub address: Vec<Command>,
    /// Install the split routes and any DNS settings.
    pub up: Vec<Command>,
    /// Remove everything in reverse order. Safe to run after a partial apply.
    pub down: Vec<Command>,
}

pub fn plan(
    platform: Platform,
    device: &str,
    tun: &TunConfig,
    addresses: &DeviceAddresses,
    default: Option<&DefaultRoute>,
    mtu: usize,
) -> Result<RoutePlan, String> {
    if device.trim().is_empty() {
        return Err("desktop-tun: the device has no interface name".to_string());
    }
    if platform != Platform::Linux && tun.strict_route && default.is_none() {
        return Err(
            "desktop-tun: tun.strict-route requires a detected physical default interface; \
             enable auto-detect-interface or provide a reachable default route"
                .to_string(),
        );
    }
    let mut plan = RoutePlan::default();
    let mut down = Vec::new();
    match platform {
        Platform::Macos => plan_addresses_macos(&mut plan, &mut down, device, tun, addresses, mtu),
        Platform::Linux => plan_addresses_linux(&mut plan, &mut down, device, tun, addresses, mtu),
        Platform::Windows => plan_addresses_windows(&mut plan, &mut down, device, tun, addresses, mtu),
    }
    if tun.auto_route {
        let includes: [&[String]; 3] = [&tun.route_address, &tun.inet4_route_address, &tun.inet6_route_address];
        let mut v4 = route_ranges(includes, false);
        let mut v6 = if addresses.v6.is_empty() {
            Vec::new()
        } else {
            route_ranges(includes, true)
        };
        let v4_route_nonnempty = !v4.is_empty();
        let v6_route_nonempty = !v6.is_empty();
        if v4.is_empty() {
            v4 = auto_ranges(platform, false);
        } else if platform == Platform::Macos && v4_route_nonnempty {
            // Pinned darwin adds the TUN subnet itself so the interface address
            // is reachable through the device.
            push_unique(&mut v4, addresses.v4.masked().to_string());
        }
        if !addresses.v6.is_empty() {
            if v6.is_empty() {
                v6 = auto_ranges(platform, true);
            } else if platform == Platform::Macos && v6_route_nonempty {
                for prefix in &addresses.v6 {
                    push_unique(&mut v6, prefix.masked().to_string());
                }
            }
        }
        let excludes: [&[String]; 3] = [
            &tun.route_exclude_address, &tun.inet4_route_exclude_address, &tun.inet6_route_exclude_address,
        ];
        let v4_excludes = route_ranges(excludes, false);
        let v6_excludes = route_ranges(excludes, true);
        v4 = subtract_prefixes(&v4, &v4_excludes);
        v6 = subtract_prefixes(&v6, &v6_excludes);
        match platform {
            Platform::Macos => plan_routes_macos(&mut plan, &mut down, device, &v4, &v6),
            Platform::Linux => plan_routes_linux(
                &mut plan,
                &mut down,
                device,
                &v4,
                &v6,
                addresses,
                tun,
            )?,
            Platform::Windows => plan_routes_windows(&mut plan, &mut down, device, addresses, &v4, &v6),
        }
    }
    down.reverse();
    plan.down = down;
    Ok(plan)
}

fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.contains(&value) {
        list.push(value);
    }
}

// Mihomo combines the three lists before filtering by address family. A
// valid IPv6 prefix in the legacy inet4 list still goes into the IPv6 table.
fn route_ranges(lists: [&[String]; 3], ipv6: bool) -> Vec<String> {
    lists.into_iter()
        .flatten()
        .filter(|prefix| prefix.contains(':') == ipv6)
        .cloned()
        .collect()
}

/// Pinned `BuildAutoRouteRanges` per platform.
pub fn auto_ranges(platform: Platform, ipv6: bool) -> Vec<String> {
    match (platform, ipv6) {
        (Platform::Macos, false) => vec![
            "1.0.0.0/8".to_string(),
            "2.0.0.0/7".to_string(),
            "4.0.0.0/6".to_string(),
            "8.0.0.0/5".to_string(),
            "16.0.0.0/4".to_string(),
            "32.0.0.0/3".to_string(),
            "64.0.0.0/2".to_string(),
            "128.0.0.0/1".to_string(),
        ],
        (Platform::Macos, true) => vec![
            "100::/8".to_string(),
            "200::/7".to_string(),
            "400::/6".to_string(),
            "800::/5".to_string(),
            "1000::/4".to_string(),
            "2000::/3".to_string(),
            "4000::/2".to_string(),
            "8000::/1".to_string(),
        ],
        (_, false) => vec!["0.0.0.0/0".to_string()],
        (_, true) => vec!["::/0".to_string()],
    }
}

fn plan_addresses_macos(
    plan: &mut RoutePlan,
    down: &mut Vec<Command>,
    device: &str,
    _tun: &TunConfig,
    addresses: &DeviceAddresses,
    mtu: usize,
) {
    const IFCONFIG: &str = "/sbin/ifconfig";
    let v4 = &addresses.v4;
    let v4_addr = v4.network().to_string();
    let v4_mask = mask_string(v4);
    plan.address.push(Command::new(
        IFCONFIG,
        [
            device,
            "inet",
            v4_addr.as_str(),
            v4_addr.as_str(),
            "netmask",
            v4_mask.as_str(),
            "up",
        ],
    ));
    for v6 in &addresses.v6 {
        let prefix = v6.to_string();
        plan.address
            .push(Command::new(IFCONFIG, [device, "inet6", prefix.as_str(), "up"]));
    }
    plan.address
        .push(Command::new(IFCONFIG, [device, "mtu", &mtu.to_string()]));
    down.push(Command::new(IFCONFIG, [device, "down"]));
}

fn plan_addresses_linux(
    plan: &mut RoutePlan,
    down: &mut Vec<Command>,
    device: &str,
    _tun: &TunConfig,
    addresses: &DeviceAddresses,
    mtu: usize,
) {
    const IP: &str = "ip";
    plan.address.push(Command::new(
        IP,
        ["addr", "add", &addresses.v4.to_string(), "dev", device],
    ));
    for v6 in &addresses.v6 {
        let prefix = v6.to_string();
        plan.address
            .push(Command::new(IP, ["-6", "addr", "add", prefix.as_str(), "dev", device]));
    }
    plan.address.push(Command::new(
        IP,
        ["link", "set", "dev", device, "mtu", &mtu.to_string(), "up"],
    ));
    down.push(Command::new(
        IP,
        ["addr", "del", &addresses.v4.to_string(), "dev", device],
    ));
    for v6 in &addresses.v6 {
        let prefix = v6.to_string();
        down.push(Command::new(
            IP,
            ["-6", "addr", "del", prefix.as_str(), "dev", device],
        ));
    }
    down.push(Command::new(IP, ["link", "set", "dev", device, "down"]));
}

fn plan_addresses_windows(
    plan: &mut RoutePlan,
    down: &mut Vec<Command>,
    device: &str,
    _tun: &TunConfig,
    addresses: &DeviceAddresses,
    mtu: usize,
) {
    const NETSH: &str = "netsh";
    let name_arg = format!("name={device}");
    let mtu_arg = format!("mtu={mtu}");
    let v4 = &addresses.v4;
    let v4_addr = v4.network().to_string();
    let v4_mask = mask_string(v4);
    plan.address.push(Command::new(
        NETSH,
        [
            "interface",
            "ipv4",
            "set",
            "address",
            name_arg.as_str(),
            "static",
            v4_addr.as_str(),
            v4_mask.as_str(),
            "store=active",
        ],
    ));
    for v6 in &addresses.v6 {
        let prefix = v6.to_string();
        plan.address.push(Command::new(
            NETSH,
            ["interface", "ipv6", "add", "address", device, prefix.as_str(), "store=active"],
        ));
    }
    plan.address.push(Command::new(
        NETSH,
        [
            "interface",
            "ipv4",
            "set",
            "subinterface",
            device,
            mtu_arg.as_str(),
            "store=active",
        ],
    ));
    plan.address.push(Command::new(
        NETSH,
        ["interface", "ipv4", "set", "interface", device, "metric=0"],
    ));
    plan.address.push(Command::new(
        NETSH,
        ["interface", "ipv6", "set", "interface", device, "metric=0"],
    ));
    down.push(Command::new(
        NETSH,
        ["interface", "ipv6", "set", "interface", device, "metric=automatic"],
    ));
    down.push(Command::new(
        NETSH,
        ["interface", "ipv4", "set", "interface", device, "metric=automatic"],
    ));
    for v6 in &addresses.v6 {
        let prefix = v6.to_string();
        down.push(Command::new(
            NETSH,
            ["interface", "ipv6", "delete", "address", device, prefix.as_str(), "store=active"],
        ));
    }
    let delete_addr = format!("addr={v4_addr}");
    down.push(Command::new(
        NETSH,
        [
            "interface",
            "ipv4",
            "delete",
            "address",
            name_arg.as_str(),
            delete_addr.as_str(),
            "store=active",
        ],
    ));
}

fn plan_routes_macos(
    plan: &mut RoutePlan,
    down: &mut Vec<Command>,
    device: &str,
    v4: &[String],
    v6: &[String],
) {
    const ROUTE: &str = "/sbin/route";
    for prefix in v4 {
        plan.up.push(Command::new(
            ROUTE,
            ["-n", "add", "-inet", prefix, "-interface", device],
        ));
        down.push(Command::new(
            ROUTE,
            ["-n", "delete", "-inet", prefix, "-interface", device],
        ));
    }
    for prefix in v6 {
        plan.up.push(Command::new(
            ROUTE,
            ["-n", "add", "-inet6", prefix, "-interface", device],
        ));
        down.push(Command::new(
            ROUTE,
            ["-n", "delete", "-inet6", prefix, "-interface", device],
        ));
    }
}

fn plan_routes_linux(
    plan: &mut RoutePlan,
    down: &mut Vec<Command>,
    device: &str,
    v4: &[String],
    v6: &[String],
    addresses: &DeviceAddresses,
    tun: &TunConfig,
) -> Result<(), String> {
    const IP: &str = "ip";
    let table = tun.iproute2_table_index.to_string();
    let base = tun.iproute2_rule_index;
    let end = base
        .checked_add(LINUX_RULE_END)
        .ok_or_else(|| format!("desktop-tun: iproute2-rule-index {base} leaves no space for the Linux policy rules"))?
        .to_string();
    for prefix in v4 {
        plan.up.push(Command::new(
            IP,
            ["route", "add", prefix, "dev", device, "table", table.as_str()],
        ));
        down.push(Command::new(
            IP,
            ["route", "del", prefix, "dev", device, "table", table.as_str()],
        ));
    }
    for prefix in v6 {
        plan.up.push(Command::new(
            IP,
            ["-6", "route", "add", prefix, "dev", device, "table", table.as_str()],
        ));
        down.push(Command::new(
            IP,
            ["-6", "route", "del", prefix, "dev", device, "table", table.as_str()],
        ));
    }
    // Match sing-tun's Linux auto-route policy. An unbound local socket
    // takes the tunnel, but an explicitly chosen physical source and packets
    // already arriving from the TUN must not be sent through it again.
    let mut policy = |ipv6: bool, offset: u32, selectors: &[&str]| {
        let priority = (base + offset).to_string();
        let command = |action: &str| {
            let family = ipv6.then_some("-6");
            let args = family.into_iter()
                .chain(["rule", action, "priority", &priority])
                .chain(selectors.iter().copied());
            Command::new(IP, args)
        };
        plan.up.push(command("add"));
        down.push(command("del"));
    };
    let prefer_main = ["not", "dport", "53", "lookup", "main", "suppress_prefixlength", "0"];
    let skip_tunnel = ["iif", device, "goto", &end];
    if !v4.is_empty() {
        let v4_subnet = addresses.v4.masked().to_string();
        policy(false, 0, &["to", &v4_subnet, "lookup", &table]);
        policy(false, 1, &prefer_main);
        policy(false, 1, &skip_tunnel);
        policy(false, 2, &["not", "iif", "lo", "lookup", &table]);
        policy(false, 2, &["from", "0.0.0.0/32", "iif", "lo", "lookup", &table]);
        policy(false, 2, &["from", &v4_subnet, "iif", "lo", "lookup", &table]);
        policy(false, LINUX_RULE_END, &["nop"]);
    }
    if !v6.is_empty() {
        policy(true, 0, &prefer_main);
        for address in &addresses.v6 {
            policy(true, 0, &["from", &address.masked().to_string(), "iif", "lo", "lookup", &table]);
        }
        policy(true, 1, &skip_tunnel);
        for subnet in ["::/1", "8000::/1"] {
            policy(true, 1, &["from", subnet, "iif", "lo", "goto", &end]);
        }
        policy(true, 2, &["lookup", &table]);
        policy(true, LINUX_RULE_END, &["nop"]);
    }
    Ok(())
}

const LINUX_RULE_END: u32 = 10;

/// Priority offsets (from `iproute2-rule-index`) of the TUN policy block.
pub const LINUX_TUN_RULE_OFFSETS: [u32; 4] = [0, 1, 2, LINUX_RULE_END];
/// Kill-switch allowances, evaluated after the whole TUN block.
pub const LINUX_KILL_SWITCH_ALLOW: u32 = LINUX_RULE_END + 1;
/// Kill-switch catch-all `unreachable` rule; also the crash sentinel.
pub const LINUX_KILL_SWITCH_BLOCK: u32 = LINUX_RULE_END + 2;

const LAN_V4: [&str; 6] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
];
const LAN_V6: [&str; 3] = ["fc00::/7", "fe80::/10", "ff00::/8"];

/// Linux kill switch (`tun.kill-switch`): policy rules placed after the TUN
/// block (`iproute2-rule-index + 11/12`), for IPv4 and IPv6.
///
/// While the TUN is alive every packet it routes has already matched the
/// TUN block, so the kill switch only sees what would otherwise fall through
/// to `main`: kernel-originated sockets (bound to the physical `oif`, or
/// carrying the configured `routing-mark`), packets leaving the TUN, loopback,
/// the configured `route-exclude-address` prefixes and, with
/// `kill-switch-allow-lan`, private/link-local/multicast ranges. Everything
/// else becomes `unreachable`. After a hard crash the device and its routes
/// vanish but these rules stay, so the host is blocked until the kernel
/// restarts or `billow-kernel cleanup-kill-switch` removes them.
///
/// The sing-tun `prefer main` rule (non-DNS traffic to more specific `main`
/// routes such as directly connected subnets) precedes this block and is not
/// changed, so `kill-switch-allow-lan: false` blocks LAN DNS and LAN
/// destinations reached through the default gateway only.
///
/// `down` is the exact inverse of `up` in reverse order.
pub fn plan_linux_kill_switch(
    tun: &TunConfig,
    device: &str,
    physical: Option<&str>,
    routing_mark: u32,
) -> Result<RoutePlan, String> {
    const IP: &str = "ip";
    if device.trim().is_empty() {
        return Err("desktop-tun: the device has no interface name".to_string());
    }
    let base = tun.iproute2_rule_index;
    let allow = base
        .checked_add(LINUX_KILL_SWITCH_ALLOW)
        .ok_or_else(|| format!("desktop-tun: iproute2-rule-index {base} leaves no space for the Linux kill switch"))?
        .to_string();
    let block = base
        .checked_add(LINUX_KILL_SWITCH_BLOCK)
        .ok_or_else(|| format!("desktop-tun: iproute2-rule-index {base} leaves no space for the Linux kill switch"))?
        .to_string();
    let mut plan = RoutePlan::default();
    let mut down = Vec::new();
    let excludes: [&[String]; 3] = [
        &tun.route_exclude_address, &tun.inet4_route_exclude_address, &tun.inet6_route_exclude_address,
    ];
    let mark = routing_mark.to_string();
    for ipv6 in [false, true] {
        let mut selectors: Vec<Vec<String>> = Vec::new();
        if let Some(interface) = physical.filter(|name| !name.trim().is_empty() && *name != device) {
            selectors.push(vec!["oif".into(), interface.into()]);
        }
        if routing_mark != 0 {
            selectors.push(vec!["fwmark".into(), mark.clone()]);
        }
        selectors.push(vec!["iif".into(), device.into()]);
        selectors.push(vec!["to".into(), if ipv6 { "::1/128" } else { "127.0.0.0/8" }.into()]);
        let mut targets: Vec<String> = Vec::new();
        for prefix in route_ranges(excludes, ipv6) {
            push_unique(&mut targets, prefix);
        }
        if tun.kill_switch_allow_lan {
            let lan: &[&str] = if ipv6 { &LAN_V6 } else { &LAN_V4 };
            for prefix in lan {
                push_unique(&mut targets, (*prefix).to_string());
            }
        }
        selectors.extend(targets.into_iter().map(|prefix| vec!["to".into(), prefix]));
        let rule = |action: &str, priority: &str, tail: &[String]| {
            let family = ipv6.then_some("-6");
            let args: Vec<String> = family.into_iter()
                .chain(["rule", action, "priority", priority])
                .map(str::to_string)
                .chain(tail.iter().cloned())
                .collect();
            Command::new(IP, args)
        };
        for selector in &selectors {
            let mut tail = selector.clone();
            tail.extend(["lookup".to_string(), "main".to_string()]);
            plan.up.push(rule("add", &allow, &tail));
            down.push(rule("del", &allow, &tail));
        }
        let unreachable = ["unreachable".to_string()];
        plan.up.push(rule("add", &block, &unreachable));
        down.push(rule("del", &block, &unreachable));
    }
    down.reverse();
    plan.down = down;
    Ok(plan)
}

/// Replace the `oif` allowance after the physical interface changed: add the
/// new rule first so kernel-originated sockets are never blocked.
pub fn plan_linux_kill_switch_oif(
    tun: &TunConfig,
    old: Option<&str>,
    new: &str,
) -> Option<(Vec<Command>, Vec<Command>)> {
    if old == Some(new) || new.trim().is_empty() {
        return None;
    }
    let allow = tun.iproute2_rule_index.checked_add(LINUX_KILL_SWITCH_ALLOW)?.to_string();
    let command = |ipv6: bool, action: &str, interface: &str| {
        let family = ipv6.then_some("-6");
        Command::new(
            "ip",
            family.into_iter().chain(["rule", action, "priority", allow.as_str(), "oif", interface, "lookup", "main"]),
        )
    };
    let add = vec![command(false, "add", new), command(true, "add", new)];
    let del = old
        .map(|old| vec![command(false, "del", old), command(true, "del", old)])
        .unwrap_or_default();
    Some((add, del))
}

fn linux_rule_priority(line: &str) -> Option<(u32, &str)> {
    let (priority, rest) = line.trim_start().split_once(':')?;
    Some((priority.trim().parse().ok()?, rest.trim()))
}

/// True when `ip [-6] rule show` holds the kill-switch catch-all rule for
/// this rule index (left behind by a crashed or lost kill-switch session).
pub fn linux_kill_switch_present(rules: &str, rule_index: u32) -> bool {
    let Some(block) = rule_index.checked_add(LINUX_KILL_SWITCH_BLOCK) else {
        return false;
    };
    rules.lines().filter_map(linux_rule_priority).any(|(priority, rest)| {
        priority == block && rest.split_whitespace().eq(["from", "all", "unreachable"])
    })
}

/// Name a foreign rule at the kill-switch priorities instead of mixing with it.
/// Allowances are always `... lookup main`; the catch-all is `from all unreachable`.
pub fn linux_kill_switch_conflict(rules: &str, rule_index: u32) -> Option<String> {
    let allow = rule_index.checked_add(LINUX_KILL_SWITCH_ALLOW)?;
    let block = rule_index.checked_add(LINUX_KILL_SWITCH_BLOCK)?;
    for (priority, rest) in rules.lines().filter_map(linux_rule_priority) {
        let fields: Vec<&str> = rest.split_whitespace().collect();
        let foreign = if priority == allow {
            !fields.ends_with(&["lookup", "main"])
        } else if priority == block {
            fields != ["from", "all", "unreachable"]
        } else {
            false
        };
        if foreign {
            return Some(format!(
                "desktop-tun: Linux policy rule conflicts with the kill-switch priorities {allow}-{block}: {priority}: {rest}; refusing to overwrite it"
            ));
        }
    }
    None
}

/// Which leftover Billow policy rules [`plan_linux_kill_switch_cleanup`]
/// deletes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillSwitchCleanup {
    /// Fresh kill-switch TUN start: the crashed TUN block and every allowance
    /// of an earlier session (its plan may differ from the new one); the
    /// catch-all stays, so the host keeps blocking until the new plan is in.
    Start,
    /// User stop: every allowance and the catch-all, whatever plan added them.
    Stop,
    /// `cleanup-kill-switch`: the crashed TUN block, allowances and catch-all.
    Full,
}

/// Commands that delete leftover Billow policy rules, derived from the
/// current `ip rule show` / `ip -6 rule show` output (`None` = family not
/// available). One `ip [-6] rule del priority P` per existing rule:
/// * every rule at the kill-switch allowance priority (all modes) and at the
///   catch-all priority (`Stop`, `Full`);
/// * every rule at the TUN block priorities (`Start`, `Full`) only when a
///   kill-switch sentinel proves a Billow kill-switch session ended without
///   its teardown **and** `tun_tables_empty` (the TUN table has no routes, so
///   no device is alive).
///
/// An empty result means there is nothing to clean.
pub fn plan_linux_kill_switch_cleanup(
    rule_index: u32,
    rules_v4: Option<&str>,
    rules_v6: Option<&str>,
    tun_tables_empty: bool,
    mode: KillSwitchCleanup,
) -> Vec<Command> {
    let crashed = [rules_v4, rules_v6]
        .into_iter()
        .flatten()
        .any(|rules| linux_kill_switch_present(rules, rule_index));
    let mut priorities = Vec::new();
    if mode != KillSwitchCleanup::Stop && crashed && tun_tables_empty {
        priorities.extend(LINUX_TUN_RULE_OFFSETS.iter().filter_map(|offset| rule_index.checked_add(*offset)));
    }
    priorities.extend(rule_index.checked_add(LINUX_KILL_SWITCH_ALLOW));
    if mode != KillSwitchCleanup::Start {
        priorities.extend(rule_index.checked_add(LINUX_KILL_SWITCH_BLOCK));
    }
    let mut commands = Vec::new();
    for (ipv6, rules) in [(false, rules_v4), (true, rules_v6)] {
        let Some(rules) = rules else { continue };
        for (priority, _) in rules.lines().filter_map(linux_rule_priority) {
            if priorities.contains(&priority) {
                let family = ipv6.then_some("-6");
                let priority = priority.to_string();
                commands.push(Command::new(
                    "ip",
                    family.into_iter().chain(["rule", "del", "priority", priority.as_str()]),
                ));
            }
        }
    }
    commands
}

/// `ip rule add` of an identical existing rule; the rule is adopted.
pub fn linux_rule_exists(error: &str) -> bool {
    error.contains("File exists")
}

/// Outcome of installing a kill-switch plan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KillSwitchInstall {
    /// `up` commands this call added (the rest were already present).
    pub added: Vec<Command>,
    /// True when the IPv6 family is unavailable and its rules were skipped.
    pub ipv6_skipped: bool,
}

/// Run a kill-switch plan. Identical existing rules are adopted (a restart
/// after a crash keeps blocking); an unavailable IPv6 family is skipped; any
/// other failure removes only the rules this call added and returns the error.
pub fn install_linux_kill_switch(
    plan: &RoutePlan,
    runner: &mut dyn FnMut(&Command) -> Result<(), String>,
    family_unavailable: &dyn Fn(&str) -> bool,
) -> Result<KillSwitchInstall, String> {
    let mut result = KillSwitchInstall::default();
    for command in &plan.up {
        let ipv6 = command.args.first().is_some_and(|arg| arg == "-6");
        if ipv6 && result.ipv6_skipped {
            continue;
        }
        match runner(command) {
            Ok(()) => result.added.push(command.clone()),
            Err(error) if linux_rule_exists(&error) => {}
            Err(error) if ipv6 && family_unavailable(&error) => result.ipv6_skipped = true,
            Err(error) => {
                for added in result.added.iter().rev() {
                    let inverse = inverse_rule(added);
                    if let Err(error) = runner(&inverse) {
                        tracing::debug!(command = %inverse.render(), %error, "kill switch rollback command failed");
                    }
                }
                return Err(format!("desktop-tun: kill switch: {}: {error}", command.render()));
            }
        }
    }
    Ok(result)
}

/// `ip [-6] rule add ...` -> `ip [-6] rule del ...` with the same selectors.
pub(crate) fn inverse_rule(command: &Command) -> Command {
    let mut args = command.args.clone();
    if let Some(action) = args.iter().position(|arg| arg == "rule").map(|index| index + 1) {
        if args.get(action).is_some_and(|arg| arg == "add") {
            args[action] = "del".to_string();
        }
    }
    Command::new(command.program.clone(), args)
}

fn plan_routes_windows(
    plan: &mut RoutePlan,
    down: &mut Vec<Command>,
    device: &str,
    addresses: &DeviceAddresses,
    v4: &[String],
    v6: &[String],
) {
    const NETSH: &str = "netsh";
    let (peer4, peer6) = addresses.dns_servers();
    let gateway4 = format!("nexthop={}", peer4.unwrap_or_else(|| addresses.v4.network()));
    let gateway6 = format!("nexthop={}", peer6.unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    for prefix in v4 {
        let prefix_arg = format!("prefix={prefix}");
        let interface_arg = format!("interface={device}");
        plan.up.push(Command::new(
            NETSH,
            [
                "interface",
                "ipv4",
                "add",
                "route",
                prefix_arg.as_str(),
                interface_arg.as_str(),
                gateway4.as_str(),
                "metric=0",
                "store=active",
            ],
        ));
        down.push(Command::new(
            NETSH,
            [
                "interface",
                "ipv4",
                "delete",
                "route",
                prefix_arg.as_str(),
                interface_arg.as_str(),
                gateway4.as_str(),
                "store=active",
            ],
        ));
    }
    for prefix in v6 {
        let prefix_arg = format!("prefix={prefix}");
        let interface_arg = format!("interface={device}");
        plan.up.push(Command::new(
            NETSH,
            [
                "interface",
                "ipv6",
                "add",
                "route",
                prefix_arg.as_str(),
                interface_arg.as_str(),
                gateway6.as_str(),
                "metric=0",
                "store=active",
            ],
        ));
        down.push(Command::new(
            NETSH,
            [
                "interface",
                "ipv6",
                "delete",
                "route",
                prefix_arg.as_str(),
                interface_arg.as_str(),
                gateway6.as_str(),
                "store=active",
            ],
        ));
    }
}

fn mask_string(prefix: &IpNet) -> String {
    match prefix.network() {
        IpAddr::V4(_) => {
            let bits = prefix.prefix();
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            Ipv4Addr::from(mask).to_string()
        }
        IpAddr::V6(_) => format!("/{}", prefix.prefix()),
    }
}

/// Subtract every exclude prefix from every range and return minimal CIDRs.
pub fn subtract_prefixes(ranges: &[String], excludes: &[String]) -> Vec<String> {
    let mut pieces: Vec<_> = ranges.iter().filter_map(|r| r.parse::<IpNet>().ok())
        .map(|net| prefix_range(&net)).collect();
    if !excludes.is_empty() {
        // sing-tun subtracts from the union, including overlaps between
        // modern and legacy keys. Otherwise Linux may add the same route twice.
        pieces.sort_unstable();
        let mut merged = Vec::with_capacity(pieces.len());
        for piece in pieces {
            match (merged.last_mut(), piece) {
                (Some(IntRange::V4(_, end)), IntRange::V4(lo, hi)) if lo <= end.saturating_add(1) => {
                    *end = (*end).max(hi);
                }
                (Some(IntRange::V6(_, end)), IntRange::V6(lo, hi)) if lo <= end.saturating_add(1) => {
                    *end = (*end).max(hi);
                }
                _ => merged.push(piece),
            }
        }
        pieces = merged;
        for exclude in excludes.iter().filter_map(|r| r.parse::<IpNet>().ok()) {
            let mut next = Vec::new();
            let excluded = prefix_range(&exclude);
            for piece in pieces {
                subtract_range(piece, excluded, &mut next);
            }
            pieces = next;
        }
    }
    pieces.into_iter().flat_map(range_to_prefixes).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum IntRange {
    V4(u32, u32),
    V6(u128, u128),
}

fn prefix_range(prefix: &IpNet) -> IntRange {
    match prefix.network() {
        IpAddr::V4(addr) => {
            let bits = prefix.prefix();
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            let start = u32::from(addr) & mask;
            let end = start | !mask;
            IntRange::V4(start, end)
        }
        IpAddr::V6(addr) => {
            let bits = prefix.prefix();
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            let start = u128::from(addr) & mask;
            let end = start | !mask;
            IntRange::V6(start, end)
        }
    }
}

fn subtract_range(range: IntRange, exclude: IntRange, out: &mut Vec<IntRange>) {
    match (range, exclude) {
        (IntRange::V4(start, end), IntRange::V4(x_start, x_end)) => {
            if x_end < start || x_start > end {
                out.push(range);
            } else {
                if start < x_start {
                    out.push(IntRange::V4(start, x_start - 1));
                }
                if x_end < end {
                    out.push(IntRange::V4(x_end + 1, end));
                }
            }
        }
        (IntRange::V6(start, end), IntRange::V6(x_start, x_end)) => {
            if x_end < start || x_start > end {
                out.push(range);
            } else {
                if start < x_start {
                    out.push(IntRange::V6(start, x_start - 1));
                }
                if x_end < end {
                    out.push(IntRange::V6(x_end + 1, end));
                }
            }
        }
        _ => out.push(range),
    }
}

fn range_to_prefixes(range: IntRange) -> Vec<String> {
    match range {
        IntRange::V4(start, end) => prefixes_v4(start, end),
        IntRange::V6(start, end) => prefixes_v6(start, end),
    }
}

fn prefixes_v4(mut start: u32, end: u32) -> Vec<String> {
    let mut out = Vec::new();
    while start <= end {
        let block_bits = if start == 0 {
            32
        } else {
            start.trailing_zeros().min(32)
        };
        let remaining = u64::from(end - start) + 1;
        let mut size = block_bits;
        while size > 0 && (1u64 << size) > remaining {
            size -= 1;
        }
        let prefix = 32 - size;
        out.push(format!("{}/{}", Ipv4Addr::from(start), prefix));
        let step = 1u64 << size;
        match u64::from(start).checked_add(step) {
            Some(next) if next <= u64::from(u32::MAX) => start = next as u32,
            _ => break,
        }
    }
    out
}

fn prefixes_v6(mut start: u128, end: u128) -> Vec<String> {
    let mut out = Vec::new();
    if start == 0 && end == u128::MAX {
        out.push("::/0".to_string());
        return out;
    }
    while start <= end {
        let block_bits = if start == 0 {
            128
        } else {
            start.trailing_zeros().min(128)
        };
        let remaining = end.saturating_sub(start).saturating_add(1);
        let max_bits = if remaining == 0 {
            0
        } else {
            127 - remaining.leading_zeros()
        };
        let size = block_bits.min(max_bits);
        let prefix = 128 - size;
        out.push(format!("{}/{}", Ipv6Addr::from(start), prefix));
        if size == 128 {
            break;
        }
        let step = 1u128 << size;
        match start.checked_add(step) {
            Some(next) => start = next,
            None => break,
        }
    }
    out
}

/// Read-only precheck commands for the Linux policy-routing table/rule.
pub fn linux_precheck_commands(tun: &TunConfig, ipv6: bool) -> Vec<Command> {
    let table = tun.iproute2_table_index.to_string();
    let mut commands = vec![
        Command::new("ip", ["rule", "show"]),
        Command::new("ip", ["route", "show", "table", table.as_str()]),
    ];
    if ipv6 {
        commands.push(Command::new("ip", ["-6", "rule", "show"]));
        commands.push(Command::new("ip", ["-6", "route", "show", "table", table.as_str()]));
    }
    commands
}

/// `iproute2` reports a missing table as a non-zero exit with this stderr;
/// that means the table is empty, not that the precheck failed.
pub fn linux_missing_table(stdout: &str, stderr: &str) -> bool {
    let combined = format!("{stderr}\n{stdout}");
    combined.contains("FIB table does not exist") || combined.contains("Dump terminated")
}

/// Normalise `ip route show table <t>` output. Missing tables are an empty
/// result; every other failure is wrapped with the command name.
pub fn linux_precheck_route_result(
    success: bool,
    stdout: &str,
    stderr: &str,
    table: u32,
) -> Result<String, String> {
    if success {
        return Ok(stdout.to_string());
    }
    if linux_missing_table(stdout, stderr) {
        return Ok(String::new());
    }
    let detail = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    Err(format!(
        "desktop-tun: Linux route precheck failed: ip route show table {table}: {detail}"
    ))
}

/// Normalise `ip [-6] rule show` output; a non-zero exit is always an error.
pub fn linux_precheck_rule_result(
    success: bool,
    stdout: &str,
    stderr: &str,
) -> Result<String, String> {
    if success {
        return Ok(stdout.to_string());
    }
    let detail = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    Err(format!(
        "desktop-tun: Linux route precheck failed: ip rule show: {detail}"
    ))
}

/// Name a pre-existing table/priority conflict instead of overwriting it.
pub fn linux_conflict(
    rules: &str,
    routes: &str,
    table: u32,
    rule: u32,
) -> Option<String> {
    let table_text = table.to_string();
    for line in rules.lines() {
        let mut fields = line.split_whitespace();
        let priority = fields.next().and_then(|head| head.strip_suffix(':')?.parse::<u32>().ok());
        let conflict = priority.and_then(|p| p.checked_sub(rule))
            .is_some_and(|offset| matches!(offset, 0 | 1 | 2 | LINUX_RULE_END));
        let uses_table = fields.clone().zip(fields.skip(1))
            .any(|(key, value)| key == "lookup" && value == table_text);
        if conflict || uses_table {
            return Some(format!(
                "desktop-tun: Linux policy rule conflicts with priorities starting at {rule} or lookup table {table}: {}; refusing to overwrite it",
                line.trim()
            ));
        }
    }
    if !routes.trim().is_empty() {
        return Some(format!(
            "desktop-tun: Linux routing table {table} already has routes; refusing to overwrite it"
        ));
    }
    None
}

/// Linux systemd-resolved DNS commands.
pub fn plan_dns_linux(device: &str, v4: Option<IpAddr>, v6: Option<IpAddr>) -> RoutePlan {
    let mut servers = Vec::new();
    if let Some(v4) = v4 {
        servers.push(v4.to_string());
    }
    if let Some(v6) = v6 {
        servers.push(v6.to_string());
    }
    if servers.is_empty() {
        return RoutePlan::default();
    }
    let mut plan = RoutePlan::default();
    let mut args = vec!["dns".to_string(), device.to_string()];
    args.extend(servers);
    plan.up.push(Command::new("resolvectl", args));
    plan.up.push(Command::new(
        "resolvectl",
        ["domain", device, "~."],
    ));
    plan.up.push(Command::new(
        "resolvectl",
        ["default-route", device, "true"],
    ));
    plan.down
        .push(Command::new("resolvectl", ["revert", device]));
    plan
}

/// macOS `networksetup` DNS commands. `saved` is the `-getdnsservers` output
/// parsed before the change (empty means "no explicit servers").
pub fn plan_dns_macos(
    service: &str,
    saved: &[String],
    v4: Option<IpAddr>,
    v6: Option<IpAddr>,
) -> RoutePlan {
    let mut plan = RoutePlan::default();
    let mut servers = Vec::new();
    if let Some(v4) = v4 {
        servers.push(v4.to_string());
    }
    if let Some(v6) = v6 {
        servers.push(v6.to_string());
    }
    if servers.is_empty() {
        return plan;
    }
    let mut args = vec!["-setdnsservers".to_string(), service.to_string()];
    args.extend(servers);
    plan.up.push(Command::new("networksetup", args));
    let mut restore = vec!["-setdnsservers".to_string(), service.to_string()];
    if saved.is_empty() {
        restore.push("Empty".to_string());
    } else {
        restore.extend(saved.iter().cloned());
    }
    plan.down.push(Command::new("networksetup", restore));
    plan
}

/// Windows `netsh` DNS commands; `saved4`/`saved6` are the previously
/// configured static servers (empty means DHCP).
pub fn plan_dns_windows(
    device: &str,
    saved4: &[String],
    saved6: &[String],
    v4: Option<IpAddr>,
    v6: Option<IpAddr>,
) -> RoutePlan {
    let mut plan = RoutePlan::default();
    if let Some(v4) = v4 {
        plan.up.push(Command::new(
            "netsh",
            [
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                &format!("name={device}"),
                "static",
                &v4.to_string(),
                "register=none",
                "validate=no",
            ],
        ));
        plan.down.push(restore_windows_dns(device, "ipv4", saved4));
    }
    if let Some(v6) = v6 {
        plan.up.push(Command::new(
            "netsh",
            [
                "interface",
                "ipv6",
                "set",
                "dnsservers",
                &format!("name={device}"),
                "static",
                &v6.to_string(),
                "register=none",
                "validate=no",
            ],
        ));
        plan.down.push(restore_windows_dns(device, "ipv6", saved6));
    }
    plan
}

fn restore_windows_dns(device: &str, family: &str, saved: &[String]) -> Command {
    let name = format!("name={device}");
    match saved.first() {
        Some(server) => Command::new(
            "netsh",
            [
                "interface",
                family,
                "set",
                "dnsservers",
                name.as_str(),
                "static",
                server,
                "primary",
            ],
        ),
        None => Command::new(
            "netsh",
            [
                "interface",
                family,
                "set",
                "dnsservers",
                name.as_str(),
                "dhcp",
            ],
        ),
    }
}

/// Parse `networksetup -listnetworkserviceorder` for the service owning
/// `device`.
pub fn parse_macos_service_order(output: &str, device: &str) -> Option<String> {
    let mut current: Option<String> = None;
    for line in output.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix('(') {
            if let Some((_index, name)) = rest.split_once(") ") {
                current = Some(name.trim().to_string());
            }
        }
        if let Some(rest) = line.strip_prefix("(Hardware Port:") {
            if let Some((_port, tail)) = rest.split_once("Device: ") {
                if tail.trim().trim_end_matches(')').trim() == device {
                    return current;
                }
            }
        }
    }
    None
}

/// Parse `networksetup -getdnsservers`; the "There aren't any" line is empty.
pub fn parse_macos_dns_servers(output: &str) -> Vec<String> {
    let mut servers = Vec::new();
    for line in output.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if line.starts_with("There aren") {
            continue;
        }
        servers.push(line.to_string());
    }
    servers
}

/// Parse the `netsh interface ipvX show dnsservers` static list.
pub fn parse_windows_dns_servers(output: &str) -> Vec<String> {
    let mut servers = Vec::new();
    let mut in_static = false;
    for line in output.lines() {
        let line = line.trim();
        if line.starts_with("Statically Configured DNS Servers") {
            in_static = true;
            if let Some((_, rest)) = line.split_once(':') {
                let rest = rest.trim();
                if let Ok(addr) = rest.parse::<IpAddr>() {
                    servers.push(addr.to_string());
                }
            }
            continue;
        }
        if in_static {
            if line.is_empty() || line.contains(':') {
                in_static = false;
                continue;
            }
            if let Ok(addr) = line.parse::<IpAddr>() {
                servers.push(addr.to_string());
            }
        }
    }
    servers
}

/// Parse `route -n get default` on macOS.
pub fn parse_macos_default(output: &str) -> Option<DefaultRoute> {
    let mut interface = None;
    let mut gateway = None;
    for line in output.lines() {
        let Some((key, value)) = line.split_once(':') else { continue };
        match key.trim() {
            "interface" => interface = Some(value.trim().to_string()),
            "gateway" => gateway = value.trim().parse::<IpAddr>().ok(),
            _ => {}
        }
    }
    let interface = interface.filter(|name| !name.is_empty())?;
    Some(DefaultRoute { interface, gateway })
}

/// Parse `ip route show default` on Linux.
pub fn parse_linux_default(output: &str) -> Option<DefaultRoute> {
    let line = output
        .lines()
        .find(|line| line.trim_start().starts_with("default"))?;
    let mut words = line.split_whitespace();
    let mut gateway = None;
    let mut interface = None;
    while let Some(word) = words.next() {
        match word {
            "via" => gateway = words.next().and_then(|value| value.parse::<IpAddr>().ok()),
            "dev" => interface = words.next().map(str::to_string),
            _ => {}
        }
    }
    let interface = interface.filter(|name| !name.is_empty())?;
    Some(DefaultRoute { interface, gateway })
}

/// During restart, the previous Wintun default may still outrank the uplink.
pub(super) fn windows_outbound_route(output: &str, device: &str) -> Option<DefaultRoute> {
    first_outbound_route(
        output.lines().filter(|line| line.contains('|')).filter_map(parse_windows_default),
        device,
    )
}

/// The best-ranked route that does not leave through the TUN device itself.
pub(super) fn first_outbound_route(
    routes: impl IntoIterator<Item = DefaultRoute>,
    device: &str,
) -> Option<DefaultRoute> {
    let device = if device.is_empty() { "Billow" } else { device }.to_lowercase();
    routes
        .into_iter()
        .find(|route| route.interface.to_lowercase() != device)
}

/// Parse the PowerShell default-route probe on Windows. The probe emits
/// `alias|gateway`; a two-line `route print` style answer is accepted too.
pub fn parse_windows_default(output: &str) -> Option<DefaultRoute> {
    let mut lines = output.lines().map(str::trim).filter(|line| !line.is_empty());
    let first = lines.next()?;
    let (interface, gateway) = match first.rsplit_once('|') {
        Some((interface, gateway)) => (interface.trim(), gateway.trim()),
        None => (first, lines.next().unwrap_or("")),
    };
    if interface.is_empty() || interface.eq_ignore_ascii_case("alias") {
        return None;
    }
    Some(DefaultRoute {
        interface: interface.to_string(),
        gateway: gateway.parse::<IpAddr>().ok(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_skips_its_own_default_on_restart() {
        let routes = "Billow|198.18.0.2\r\n以太网 2|192.168.1.1\r\n";
        assert_eq!(windows_outbound_route(routes, "").unwrap().interface, "以太网 2");
        assert_eq!(windows_outbound_route("BÍLLOW|fd00::2", "Bíllow"), None);
        let native = ["Billow", "WLAN"].map(|name| DefaultRoute { interface: name.into(), gateway: None });
        assert_eq!(first_outbound_route(native, "").unwrap().interface, "WLAN");
        assert_eq!(windows_outbound_route("Custom|198.18.0.2\nLTE|fe80::1", "custom").unwrap().interface, "LTE");
    }

    fn base() -> TunConfig {
        TunConfig {
            enable: true,
            auto_detect_interface: true,
            ..TunConfig::default()
        }
    }

    fn addresses() -> DeviceAddresses {
        DeviceAddresses {
            v4: "198.18.0.1/30".parse().unwrap(),
            v6: vec!["fdfe:dcba:9876::1/126".parse().unwrap()],
        }
    }

    fn route() -> DefaultRoute {
        DefaultRoute {
            interface: "en0".to_string(),
            gateway: Some("192.168.1.1".parse().unwrap()),
        }
    }

    fn rendered(commands: &[Command]) -> Vec<String> {
        commands.iter().map(Command::render).collect()
    }

    #[test]
    fn directed_broadcast_uses_the_assigned_subnet() {
        assert_eq!(
            addresses().ipv4_broadcast(),
            Some(Ipv4Addr::new(198, 18, 0, 3))
        );
        let mut addresses = addresses();
        addresses.v4 = "198.19.16.9/30".parse().unwrap();
        assert_eq!(
            addresses.ipv4_broadcast(),
            Some(Ipv4Addr::new(198, 19, 16, 11))
        );
    }

    #[test]
    fn macos_auto_ranges_use_pinned_subranges() {
        let plan = plan(Platform::Macos, "utun7", &base(), &addresses(), Some(&route()), 1400).unwrap();
        let up = rendered(&plan.up);
        assert!(up.contains(&"/sbin/route -n add -inet 1.0.0.0/8 -interface utun7".to_string()), "{up:?}");
        assert!(up.contains(&"/sbin/route -n add -inet 128.0.0.0/1 -interface utun7".to_string()));
        assert!(up.contains(&"/sbin/route -n add -inet6 8000::/1 -interface utun7".to_string()));
        assert!(!up.iter().any(|line| line.contains("0.0.0.0/8 ")), "{up:?}");
        assert!(!up.iter().any(|line| line.contains("0.0.0.0/1 ")), "{up:?}");
        assert!(rendered(&plan.address)
            .contains(&"/sbin/ifconfig utun7 inet6 fdfe:dcba:9876::1/126 up".to_string()));
        assert!(rendered(&plan.address)
            .contains(&"/sbin/ifconfig utun7 inet 198.18.0.1 198.18.0.1 netmask 255.255.255.252 up".to_string()));
    }

    #[test]
    fn route_address_replaces_auto_ranges() {
        let mut tun = base();
        tun.route_address = vec!["10.0.0.0/8".to_string()];
        let mac = plan(Platform::Macos, "utun7", &tun, &addresses(), Some(&route()), 1500).unwrap();
        let up = rendered(&mac.up);
        assert!(up.contains(&"/sbin/route -n add -inet 10.0.0.0/8 -interface utun7".to_string()), "{up:?}");
        assert!(up.contains(&"/sbin/route -n add -inet 198.18.0.0/30 -interface utun7".to_string()), "{up:?}");
        assert!(!up.iter().any(|line| line.contains("1.0.0.0/8")), "{up:?}");
        let linux = plan(Platform::Linux, "billow0", &tun, &addresses(), Some(&route()), 1500).unwrap();
        let up = rendered(&linux.up);
        assert_eq!(
            up.iter().filter(|line| line.contains("route add ")).collect::<Vec<_>>(),
            ["ip route add 10.0.0.0/8 dev billow0 table 2022", "ip -6 route add ::/0 dev billow0 table 2022"]
        );
    }

    #[test]
    fn linux_policy_rules_use_the_configured_range_and_have_exact_inverses() {
        let tun = TunConfig { iproute2_table_index: 3001, iproute2_rule_index: 9700, ..base() };
        let result = plan(Platform::Linux, "tun7", &tun, &addresses(), Some(&route()), 1500).unwrap();
        let adds: Vec<_> = rendered(&result.up).into_iter().filter(|line| line.contains(" rule add ")).collect();
        let removes: Vec<_> = rendered(&result.down).into_iter().filter(|line| line.contains(" rule del ")).collect();
        assert_eq!(adds.iter().rev().map(|line| line.replace(" rule add ", " rule del ")).collect::<Vec<_>>(), removes);
        assert!(adds.contains(&"ip rule add priority 9700 to 198.18.0.0/30 lookup 3001".to_owned()));
        assert!(adds.contains(&"ip -6 rule add priority 9701 iif tun7 goto 9710".to_owned()));
        assert!(adds.contains(&"ip rule add priority 9701 not dport 53 lookup main suppress_prefixlength 0".to_owned()));
        for offset in [0, 1, 2, 10] {
            let existing = format!("{}: from all lookup 99", 9700 + offset);
            assert!(linux_conflict(&existing, "", 3001, 9700).is_some());
        }
        assert!(linux_conflict("100: from all lookup 30011", "", 3001, 9700).is_none());
        let overflow = TunConfig { iproute2_rule_index: u32::MAX - 9, ..tun };
        assert!(plan(Platform::Linux, "tun7", &overflow, &addresses(), Some(&route()), 1500).is_err());
    }

    #[test]
    fn exclude_addresses_are_subtracted_from_the_ranges() {
        let mut tun = base();
        tun.route_exclude_address = vec!["192.168.0.0/16".to_string()];
        let plan = plan(Platform::Linux, "billow0", &tun, &addresses(), Some(&route()), 1500).unwrap();
        let up = rendered(&plan.up);
        assert!(!up.iter().any(|line| line.contains("192.168.0.0/16 ")), "{up:?}");
        assert!(!up.iter().any(|line| line.contains("via ")), "{up:?}");
        assert!(up.iter().any(|line| line.contains("0.0.0.0/1 ")), "{up:?}");
    }

    #[test]
    fn ipv6_false_omits_addresses_and_routes() {
        let tun = base();
        let mut addresses = addresses();
        addresses.v6.clear();
        let plan = plan(Platform::Linux, "billow0", &tun, &addresses, Some(&route()), 1500).unwrap();
        assert!(rendered(&plan.address).iter().all(|line| !line.contains("-6")));
        assert!(rendered(&plan.up).iter().all(|line| !line.contains("::/0")));
    }

    #[test]
    fn linux_strict_route_blocks_only_the_unassigned_ipv6_family() {
        let mut tun = TunConfig { strict_route: true, iproute2_rule_index: 9234, ..base() };
        let mut assigned = addresses();
        tun.route_exclude_address = vec!["::/0".to_owned()];
        assert_eq!(assigned.linux_ipv6_guard(&tun), None);
        assigned.v6.clear();
        assert_eq!(assigned.linux_ipv6_guard(&tun), Some(9234));
        tun.auto_route = false;
        assert_eq!(assigned.linux_ipv6_guard(&tun), None);
        tun.auto_route = true;
        tun.strict_route = false;
        assert_eq!(assigned.linux_ipv6_guard(&tun), None);
    }

    #[test]
    fn subtract_prefixes_splits_a_cidr() {
        let result = subtract_prefixes(&["0.0.0.0/0".to_string()], &["192.168.0.0/16".to_string()]);
        assert!(!result.contains(&"0.0.0.0/0".to_string()));
        assert!(!result.contains(&"192.168.0.0/16".to_string()));
        let joined = result.join(" ");
        assert!(joined.contains("0.0.0.0/1"), "{joined}");
        assert!(joined.contains("128.0.0.0/2"), "{joined}");
        assert_eq!(
            subtract_prefixes(&["::/0".to_string()], &["8000::/1".to_string()]),
            vec!["::/1".to_string()]
        );
    }

    #[test]
    fn strict_route_without_a_detected_gateway_is_platform_specific() {
        let mut tun = base();
        tun.strict_route = true;
        for platform in [Platform::Macos, Platform::Windows] {
            let error = plan(platform, "tun0", &tun, &addresses(), None, 1500).unwrap_err();
            assert!(error.contains("strict-route"), "{error}");
        }
        assert!(plan(Platform::Linux, "billow0", &tun, &addresses(), None, 1500).is_ok());
        let mut tun = base();
        tun.route_exclude_address = vec!["192.168.0.0/16".to_string()];
        let no_gateway = DefaultRoute {
            interface: "en0".to_string(),
            gateway: None,
        };
        // Exclusions are a set difference and no longer need a gateway.
        assert!(plan(Platform::Linux, "billow0", &tun, &addresses(), Some(&no_gateway), 1500).is_ok());
    }

    #[test]
    fn linux_policy_precheck_and_windows_metrics_are_explicit() {
        let tun = base();
        let commands = linux_precheck_commands(&tun, true);
        let rendered: Vec<String> = commands.iter().map(Command::render).collect();
        assert_eq!(
            rendered,
            vec![
                "ip rule show",
                "ip route show table 2022",
                "ip -6 rule show",
                "ip -6 route show table 2022",
            ]
        );
        assert!(linux_conflict("", "", 2022, 9000).is_none());
        assert!(linux_conflict(
            "9000: from all lookup 2022",
            "",
            2022,
            9000
        )
        .unwrap()
        .contains("9000"));
        assert!(linux_conflict("", "default dev eth0", 2022, 9000)
            .unwrap()
            .contains("2022"));
        // A not-yet-created table is an empty result, not a precheck failure.
        assert_eq!(
            linux_precheck_route_result(
                false,
                "",
                "Error: ipv4: FIB table does not exist.\nDump terminated\n",
                2022
            )
            .unwrap(),
            ""
        );
        assert_eq!(
            linux_precheck_route_result(
                false,
                "",
                "Error: ipv6: FIB table does not exist.\nDump terminated\n",
                2022
            )
            .unwrap(),
            ""
        );
        let error = linux_precheck_route_result(
            false,
            "",
            "RTNETLINK answers: Operation not permitted",
            2022,
        )
        .unwrap_err();
        assert!(error.starts_with("desktop-tun: Linux route precheck failed:"), "{error}");
        assert!(error.contains("ip route show table 2022"), "{error}");
        let error = linux_precheck_rule_result(false, "", "Operation not permitted").unwrap_err();
        assert!(error.starts_with("desktop-tun: Linux route precheck failed:"), "{error}");
        assert!(error.contains("ip rule show"), "{error}");

        let plan = plan(Platform::Windows, "Billow", &tun, &addresses(), Some(&route()), 1500)
            .unwrap();
        let address: Vec<String> = plan.address.iter().map(Command::render).collect();
        assert!(address.contains(&"netsh interface ipv4 set interface Billow metric=0".to_string()), "{address:?}");
        let up: Vec<String> = plan.up.iter().map(Command::render).collect();
        assert!(up.contains(
            &"netsh interface ipv4 add route prefix=0.0.0.0/0 interface=Billow nexthop=198.18.0.2 metric=0 store=active"
                .to_string()
        ), "{up:?}");
        let down: Vec<String> = plan.down.iter().map(Command::render).collect();
        assert!(down.contains(
            &"netsh interface ipv4 set interface Billow metric=automatic".to_string()
        ), "{down:?}");
    }

    #[test]
    fn dns_plans_construct_and_restore() {
        let v4 = Some("198.18.0.2".parse().unwrap());
        let v6 = Some("fdfe:dcba:9876::2".parse().unwrap());
        let linux = plan_dns_linux("billow0", v4, v6);
        assert_eq!(
            rendered(&linux.up),
            vec![
                "resolvectl dns billow0 198.18.0.2 fdfe:dcba:9876::2",
                "resolvectl domain billow0 ~.",
                "resolvectl default-route billow0 true",
            ]
        );
        assert_eq!(rendered(&linux.down), vec!["resolvectl revert billow0"]);
        let mac = plan_dns_macos("Wi-Fi", &[], v4, v6);
        assert_eq!(
            rendered(&mac.up),
            vec!["networksetup -setdnsservers Wi-Fi 198.18.0.2 fdfe:dcba:9876::2"]
        );
        assert_eq!(
            rendered(&mac.down),
            vec!["networksetup -setdnsservers Wi-Fi Empty"]
        );
        let restored = plan_dns_macos("Wi-Fi", &["1.1.1.1".to_string()], v4, None);
        assert_eq!(
            rendered(&restored.down),
            vec!["networksetup -setdnsservers Wi-Fi 1.1.1.1"]
        );
        let windows = plan_dns_windows("Billow", &[], &[], v4, v6);
        assert!(rendered(&windows.up)[0].contains("name=Billow static 198.18.0.2 register=none validate=no"));
        assert!(rendered(&windows.down).iter().any(|line| line.contains("dhcp")));
    }

    #[test]
    fn macos_and_windows_dns_parsers() {
        let order = "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n\n(2) USB\n(Hardware Port: USB, Device: en5)\n";
        assert_eq!(parse_macos_service_order(order, "en5").as_deref(), Some("USB"));
        assert_eq!(parse_macos_service_order(order, "en9"), None);
        assert_eq!(
            parse_macos_dns_servers("There aren't any DNS Servers set on Wi-Fi.\n"),
            Vec::<String>::new()
        );
        assert_eq!(
            parse_macos_dns_servers("8.8.8.8\n1.1.1.1\n"),
            vec!["8.8.8.8".to_string(), "1.1.1.1".to_string()]
        );
        let netsh = "Configuration for interface \"Billow\"\n    Statically Configured DNS Servers: 1.1.1.1\n                                          8.8.8.8\n    Register with which suffix: Primary only\n";
        assert_eq!(
            parse_windows_dns_servers(netsh),
            vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()]
        );
    }

    #[test]
    fn default_route_parsers() {
        let mac = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.1.1\n  interface: en0\n";
        assert_eq!(
            parse_macos_default(mac),
            Some(DefaultRoute {
                interface: "en0".to_string(),
                gateway: Some("192.168.1.1".parse().unwrap())
            })
        );
        let linux = "default via 192.168.1.1 dev en0 proto dhcp src 192.168.1.2 metric 100\n";
        assert_eq!(
            parse_linux_default(linux),
            Some(DefaultRoute {
                interface: "en0".to_string(),
                gateway: Some("192.168.1.1".parse().unwrap())
            })
        );
        assert_eq!(
            parse_windows_default("Wi-Fi\r\n192.168.1.1\r\n"),
            Some(DefaultRoute {
                interface: "Wi-Fi".to_string(),
                gateway: Some("192.168.1.1".parse().unwrap())
            })
        );
        assert_eq!(parse_macos_default("garbage"), None);
    }

    fn kill_switch_tun() -> TunConfig {
        TunConfig { kill_switch: true, iproute2_rule_index: 9000, ..base() }
    }

    #[test]
    fn kill_switch_defaults_off_and_leaves_the_tun_plan_unchanged() {
        let tun = TunConfig::default();
        assert!(!tun.kill_switch && !tun.kill_switch_allow_lan);
        assert_eq!(tun.kill_switch_status(), None);
        let off = plan(Platform::Linux, "billow0", &base(), &addresses(), Some(&route()), 1500).unwrap();
        let on = plan(Platform::Linux, "billow0", &kill_switch_tun(), &addresses(), Some(&route()), 1500).unwrap();
        assert_eq!(off, on, "the kill switch is a separate plan; the TUN block is identical");
    }

    #[test]
    fn linux_kill_switch_allows_marked_tun_loopback_and_blocks_the_rest() {
        let tun = kill_switch_tun();
        let ks = plan_linux_kill_switch(&tun, "billow0", Some("eth0"), 6666).unwrap();
        let up = rendered(&ks.up);
        assert_eq!(
            up,
            [
                "ip rule add priority 9011 oif eth0 lookup main",
                "ip rule add priority 9011 fwmark 6666 lookup main",
                "ip rule add priority 9011 iif billow0 lookup main",
                "ip rule add priority 9011 to 127.0.0.0/8 lookup main",
                "ip rule add priority 9012 unreachable",
                "ip -6 rule add priority 9011 oif eth0 lookup main",
                "ip -6 rule add priority 9011 fwmark 6666 lookup main",
                "ip -6 rule add priority 9011 iif billow0 lookup main",
                "ip -6 rule add priority 9011 to ::1/128 lookup main",
                "ip -6 rule add priority 9012 unreachable",
            ]
        );
        assert!(ks.address.is_empty());
        // The teardown is the exact inverse, in reverse order.
        let down = rendered(&ks.down);
        assert_eq!(up.iter().rev().map(|line| line.replace(" rule add ", " rule del ")).collect::<Vec<_>>(), down);
        // It sits after the TUN block, outside the TUN conflict offsets.
        assert!(LINUX_KILL_SWITCH_ALLOW > LINUX_RULE_END && LINUX_KILL_SWITCH_BLOCK > LINUX_KILL_SWITCH_ALLOW);
        let tun_plan = plan(Platform::Linux, "billow0", &tun, &addresses(), Some(&route()), 1500).unwrap();
        let tun_rules = rendered(&tun_plan.up);
        assert!(tun_rules.iter().all(|line| !line.contains("priority 9011") && !line.contains("priority 9012")));
    }

    #[test]
    fn linux_kill_switch_optional_lan_excludes_and_no_mark() {
        let mut tun = kill_switch_tun();
        tun.kill_switch_allow_lan = true;
        tun.route_exclude_address = vec!["203.0.113.0/24".into(), "2001:db8::/32".into()];
        tun.inet4_route_exclude_address = vec!["192.168.0.0/16".into()];
        let ks = plan_linux_kill_switch(&tun, "tun7", None, 0).unwrap();
        let up = rendered(&ks.up);
        assert!(!up.iter().any(|line| line.contains("fwmark") || line.contains(" oif ")), "{up:?}");
        for expected in [
            "ip rule add priority 9011 to 203.0.113.0/24 lookup main",
            "ip rule add priority 9011 to 10.0.0.0/8 lookup main",
            "ip rule add priority 9011 to 172.16.0.0/12 lookup main",
            "ip rule add priority 9011 to 169.254.0.0/16 lookup main",
            "ip -6 rule add priority 9011 to 2001:db8::/32 lookup main",
            "ip -6 rule add priority 9011 to fc00::/7 lookup main",
            "ip -6 rule add priority 9011 to fe80::/10 lookup main",
        ] {
            assert!(up.contains(&expected.to_string()), "{expected} missing: {up:?}");
        }
        // An exclusion that is also a LAN range is listed once.
        assert_eq!(up.iter().filter(|line| line.contains("to 192.168.0.0/16 ")).count(), 1);
        assert!(!up.iter().any(|line| line.starts_with("ip rule") && line.contains("2001:db8")));
        tun.kill_switch_allow_lan = false;
        let strict = rendered(&plan_linux_kill_switch(&tun, "tun7", None, 0).unwrap().up);
        assert!(!strict.iter().any(|line| line.contains("10.0.0.0/8") || line.contains("fc00::/7")), "{strict:?}");
        let overflow = TunConfig { iproute2_rule_index: u32::MAX - 11, ..tun };
        assert!(plan_linux_kill_switch(&overflow, "tun7", None, 0).is_err());
        assert!(plan_linux_kill_switch(&kill_switch_tun(), " ", None, 0).is_err());
    }

    #[test]
    fn linux_kill_switch_follows_a_roaming_interface() {
        let tun = kill_switch_tun();
        let (add, del) = plan_linux_kill_switch_oif(&tun, Some("eth0"), "wlan0").unwrap();
        assert_eq!(
            rendered(&add),
            ["ip rule add priority 9011 oif wlan0 lookup main", "ip -6 rule add priority 9011 oif wlan0 lookup main"]
        );
        let original = plan_linux_kill_switch(&tun, "billow0", Some("eth0"), 0).unwrap();
        assert!(del.iter().all(|command| original.down.contains(command)), "the old removal matches the armed rule");
        assert!(plan_linux_kill_switch_oif(&tun, Some("wlan0"), "wlan0").is_none());
        let (_, none) = plan_linux_kill_switch_oif(&tun, None, "wlan0").unwrap();
        assert!(none.is_empty());
    }

    const CRASHED_V4: &str = "0:\tfrom all lookup local\n9000:\tfrom all to 198.18.0.0/30 lookup 2022\n9001:\tnot from all dport 53 lookup main suppress_prefixlength 0\n9001:\tfrom all iif billow0 goto 9010\n9002:\tnot from all iif lo lookup 2022\n9010:\tfrom all nop\n9011:\tfrom all oif eth0 lookup main\n9011:\tfrom all to 127.0.0.0/8 lookup main\n9012:\tfrom all unreachable\n32766:\tfrom all lookup main\n";

    #[test]
    fn linux_kill_switch_cleanup_plans() {
        let del = |commands: Vec<Command>| rendered(&commands);
        // Recover network: kill-switch rules plus the crashed TUN block.
        let all = del(plan_linux_kill_switch_cleanup(9000, Some(CRASHED_V4), Some("9012:\tfrom all unreachable\n"), true, KillSwitchCleanup::Full));
        assert_eq!(all.iter().filter(|line| line.starts_with("ip rule del priority 9000")).count(), 1);
        assert_eq!(all.iter().filter(|line| line.starts_with("ip rule del priority 9001")).count(), 2);
        assert_eq!(all.iter().filter(|line| line.starts_with("ip rule del priority 9011")).count(), 2);
        assert!(all.contains(&"ip rule del priority 9012".to_string()));
        assert!(all.contains(&"ip -6 rule del priority 9012".to_string()));
        assert!(!all.iter().any(|line| line.contains("priority 0") || line.contains("32766")));
        assert_eq!(all.len(), 9);
        // TUN start: keep the catch-all blocking, drop the stale TUN block and
        // every stale allowance (the new plan is installed afresh).
        let start = del(plan_linux_kill_switch_cleanup(9000, Some(CRASHED_V4), None, true, KillSwitchCleanup::Start));
        assert_eq!(start.len(), 7);
        assert_eq!(start.iter().filter(|line| line.contains("9011")).count(), 2);
        assert!(start.iter().all(|line| !line.contains("9012")));
        // A live TUN (routes in its table) keeps its block.
        let live = del(plan_linux_kill_switch_cleanup(9000, Some(CRASHED_V4), None, false, KillSwitchCleanup::Full));
        assert_eq!(live, ["ip rule del priority 9011", "ip rule del priority 9011", "ip rule del priority 9012"]);
        // User stop: kill-switch priorities only, whatever the TUN tables hold.
        let stop = del(plan_linux_kill_switch_cleanup(9000, Some(CRASHED_V4), None, true, KillSwitchCleanup::Stop));
        assert_eq!(stop, ["ip rule del priority 9011", "ip rule del priority 9011", "ip rule del priority 9012"]);
        // Without the kill-switch sentinel the TUN block is never touched.
        let plain = "9000:\tfrom all to 198.18.0.0/30 lookup 2022\n9010:\tfrom all nop\n";
        assert!(plan_linux_kill_switch_cleanup(9000, Some(plain), None, true, KillSwitchCleanup::Full).is_empty());
        // Nothing left: nothing to do (idempotent).
        assert!(plan_linux_kill_switch_cleanup(9000, Some("0:\tfrom all lookup local\n"), Some(""), true, KillSwitchCleanup::Full).is_empty());
        assert!(linux_kill_switch_present(CRASHED_V4, 9000));
        assert!(!linux_kill_switch_present(CRASHED_V4, 9100));
    }

    #[test]
    fn linux_kill_switch_conflicts_are_named() {
        assert!(linux_kill_switch_conflict(CRASHED_V4, 9000).is_none());
        assert!(linux_kill_switch_conflict("9011:\tfrom all lookup 100\n", 9000).is_some());
        assert!(linux_kill_switch_conflict("9012:\tfrom 10.0.0.0/8 unreachable\n", 9000).is_some());
        assert!(linux_kill_switch_conflict("9013:\tfrom all lookup 100\n", 9000).is_none());
    }

    #[test]
    fn linux_kill_switch_install_adopts_skips_and_rolls_back() {
        let tun = kill_switch_tun();
        let ks = plan_linux_kill_switch(&tun, "billow0", Some("eth0"), 0).unwrap();
        // A restart after a crash: identical rules exist and are adopted.
        let mut ran = Vec::new();
        let result = install_linux_kill_switch(
            &ks,
            &mut |command| {
                ran.push(command.render());
                if command.render().contains("unreachable") { Err("RTNETLINK answers: File exists".into()) } else { Ok(()) }
            },
            &|_| false,
        )
        .unwrap();
        assert_eq!(ran.len(), ks.up.len());
        assert_eq!(result.added.len(), ks.up.len() - 2);
        assert!(!result.ipv6_skipped);
        // An IPv4-only host: the IPv6 family is skipped after the first error.
        let mut ran = Vec::new();
        let result = install_linux_kill_switch(
            &ks,
            &mut |command| {
                ran.push(command.render());
                if command.args[0] == "-6" { Err("RTNETLINK answers: Address family not supported by protocol".into()) } else { Ok(()) }
            },
            &|error| error.contains("Address family"),
        )
        .unwrap();
        assert!(result.ipv6_skipped);
        assert_eq!(ran.iter().filter(|line| line.contains(" -6 ")).count(), 1);
        // Any other failure removes only what this call added.
        let mut ran = Vec::new();
        let error = install_linux_kill_switch(
            &ks,
            &mut |command| {
                ran.push(command.render());
                if command.render() == "ip rule add priority 9011 to 127.0.0.0/8 lookup main" {
                    Err("RTNETLINK answers: Operation not permitted".into())
                } else {
                    Ok(())
                }
            },
            &|_| false,
        )
        .unwrap_err();
        assert!(error.contains("kill switch") && error.contains("Operation not permitted"), "{error}");
        assert_eq!(
            ran[ran.len() - 2..],
            ["ip rule del priority 9011 iif billow0 lookup main", "ip rule del priority 9011 oif eth0 lookup main"]
        );
    }
}
