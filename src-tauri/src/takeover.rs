use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};

use serde::{Deserialize, Serialize};

#[path = "desktop_process.rs"]
pub mod desktop_process;

pub const TUN_DENIED: &str = "系统授权被拒绝";
/// Machine sentinel for a cancelled TUN authorization prompt. ASCII on purpose:
/// it is matched as a protocol token, never as user-visible text (T8).
pub const TUN_AUTHORIZATION_FAILED: &str = "tun-authorization-failed";
pub const VPN_DENIED: &str = "VPN 授权被拒绝";
pub const NO_PROFILE: &str = "没有生效配置";
pub const DEFAULT_PROXY_HOST: &str = "127.0.0.1";
pub const DEFAULT_PAC_SCRIPT: &str = "function FindProxyForURL(url, host) {\n  if (isPlainHostName(host) || shExpMatch(host, '*.local') || host === 'localhost' || host === '127.0.0.1' || host === '::1') {\n    return 'DIRECT';\n  }\n  return 'PROXY %proxy-host%:%mixed-port%; SOCKS5 %proxy-host%:%mixed-port%; DIRECT';\n}\n";
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
const EXCLUDE_FILE: &str = "vpn-excluded.txt";

pub fn default_proxy_bypass() -> Vec<String> {
    [
        "localhost",
        "127.*",
        "192.168.*",
        "10.*",
        "172.16.*",
        "172.17.*",
        "172.18.*",
        "172.19.*",
        "172.20.*",
        "172.21.*",
        "172.22.*",
        "172.23.*",
        "172.24.*",
        "172.25.*",
        "172.26.*",
        "172.27.*",
        "172.28.*",
        "172.29.*",
        "172.30.*",
        "172.31.*",
        "*.local",
        "<local>",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

pub fn normalize_proxy_host(raw: &str) -> String {
    let trimmed: String = raw
        .trim()
        .chars()
        .filter(|ch| !ch.is_control() && !ch.is_whitespace())
        .take(128)
        .collect();
    if trimmed.is_empty() {
        DEFAULT_PROXY_HOST.to_string()
    } else {
        trimmed
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemProxySettings {
    /// Custom proxy host; empty means `127.0.0.1`.
    pub host: String,
    /// `"manual"` or `"pac"`.
    pub mode: String,
    /// Custom PAC script template (`%proxy-host%` and `%mixed-port%` are expanded).
    pub pac_script: String,
    /// Domains/IP ranges that bypass system proxy in manual mode.
    pub bypass: Vec<String>,
    /// Empty, "network", or one tailnet IPv4. Applied to manual proxy and desktop TUN at runtime only.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tailscale_bypass: String,
    /// Periodically verify and restore OS system proxy when externally modified (R4).
    pub guard: bool,
}

impl Default for SystemProxySettings {
    fn default() -> Self {
        Self {
            host: String::new(),
            mode: "manual".to_string(),
            pac_script: DEFAULT_PAC_SCRIPT.to_string(),
            bypass: default_proxy_bypass(),
            tailscale_bypass: String::new(),
            guard: false,
        }
    }
}

impl SystemProxySettings {
    fn tailscale_peer(&self) -> Option<std::net::Ipv4Addr> {
        let ip = self.tailscale_bypass.parse::<std::net::Ipv4Addr>().ok()?;
        let [a, b, _, _] = ip.octets();
        (a == 100 && (64..=127).contains(&b)).then_some(ip)
    }

    pub fn tailscale_routes(&self) -> Vec<String> {
        if self.tailscale_bypass == "network" {
            vec!["100.64.0.0/10".into(), "fd7a:115c:a1e0::/48".into()]
        } else if let Some(ip) = self.tailscale_peer() {
            vec![format!("{ip}/32")]
        } else {
            Vec::new()
        }
    }

    pub fn has_tailscale_bypass(&self) -> bool {
        !self.tailscale_routes().is_empty()
    }

    /// Returns whether the configured official-client coexistence bypass overlaps
    /// with a managed Tailscale routing configuration (`scope`, `routes`, `magic_dns`).
    pub fn tailscale_bypass_overlaps(&self, scope: &str, routes: &[String], magic_dns: bool) -> bool {
        let is_network_scope = !scope.trim().eq_ignore_ascii_case("custom");
        if self.tailscale_bypass == "network" {
            if is_network_scope || magic_dns {
                return true;
            }
            let cgnat_v4 = u32::from(std::net::Ipv4Addr::new(100, 64, 0, 0));
            let ula_v6 = u128::from(std::net::Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0));
            return routes.iter().any(|entry| match parse_cidr_bits(entry) {
                Some(CidrBits::V4(addr, prefix)) => cidr_overlaps_v4(addr, prefix, cgnat_v4, 10),
                Some(CidrBits::V6(addr, prefix)) => cidr_overlaps_v6(addr, prefix, ula_v6, 48),
                None => false,
            });
        }
        if let Some(peer_ip) = self.tailscale_peer() {
            if is_network_scope {
                return true;
            }
            let peer_bits = u32::from(peer_ip);
            return routes.iter().any(|entry| match parse_cidr_bits(entry) {
                Some(CidrBits::V4(addr, prefix)) => cidr_overlaps_v4(addr, prefix, peer_bits, 32),
                _ => false,
            });
        }
        false
    }

    // Expand after normalizing the user's list so the 256-entry cap cannot drop a user rule.
    fn with_tailscale(mut self, windows: bool) -> Self {
        if self.mode == "pac" || self.tailscale_bypass.is_empty() {
            return self;
        }
        let peer = self.tailscale_peer();
        let routes = self.tailscale_routes();
        let mut add = |item: String| {
            if !self.bypass.iter().any(|old| old.eq_ignore_ascii_case(&item)) {
                self.bypass.push(item);
            }
        };
        if let Some(ip) = peer {
            add(ip.to_string());
        } else if self.tailscale_bypass == "network" {
            add("*.ts.net".into());
            if windows {
                // WinINet ProxyOverride uses host patterns instead of CIDR.
                for second in 64..=127 {
                    add(format!("100.{second}.*"));
                }
            } else {
                for route in routes {
                    add(route);
                }
            }
        }
        self
    }

    pub fn normalized(mut self) -> Self {
        let host: String = self
            .host
            .trim()
            .chars()
            .filter(|ch| !ch.is_control() && !ch.is_whitespace())
            .take(128)
            .collect();
        self.host = if host == DEFAULT_PROXY_HOST { String::new() } else { host };
        self.mode = if self.mode.trim().eq_ignore_ascii_case("pac") {
            "pac".to_string()
        } else {
            "manual".to_string()
        };
        let script = self.pac_script.trim();
        if script.is_empty() {
            self.pac_script = DEFAULT_PAC_SCRIPT.to_string();
        } else {
            self.pac_script = self.pac_script.chars().take(32_768).collect();
        }
        let mut bypass = Vec::new();
        for item in self.bypass {
            let clean: String = item
                .trim()
                .chars()
                .filter(|ch| !ch.is_control() && !ch.is_whitespace() && *ch != ';')
                .take(200)
                .collect();
            if !clean.is_empty() && !bypass.contains(&clean) {
                bypass.push(clean);
            }
            if bypass.len() >= 256 {
                break;
            }
        }
        self.bypass = bypass;
        if self.tailscale_bypass != "network" && self.tailscale_peer().is_none() {
            self.tailscale_bypass.clear();
        }
        self
    }

    pub fn effective_host(&self) -> String {
        normalize_proxy_host(&self.host)
    }
}

enum CidrBits {
    V4(u32, u8),
    V6(u128, u8),
}

fn parse_cidr_bits(raw: &str) -> Option<CidrBits> {
    let text = raw.trim();
    if let Some((ip_part, prefix_part)) = text.split_once('/') {
        let prefix: u8 = prefix_part.parse().ok()?;
        match ip_part.parse::<std::net::IpAddr>().ok()? {
            std::net::IpAddr::V4(v4) if prefix <= 32 => Some(CidrBits::V4(u32::from(v4), prefix)),
            std::net::IpAddr::V6(v6) if prefix <= 128 => Some(CidrBits::V6(u128::from(v6), prefix)),
            _ => None,
        }
    } else {
        match text.parse::<std::net::IpAddr>().ok()? {
            std::net::IpAddr::V4(v4) => Some(CidrBits::V4(u32::from(v4), 32)),
            std::net::IpAddr::V6(v6) => Some(CidrBits::V6(u128::from(v6), 128)),
        }
    }
}

fn cidr_overlaps_v4(a: u32, p: u8, b: u32, q: u8) -> bool {
    let min_p = p.min(q);
    if min_p == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - min_p);
    (a & mask) == (b & mask)
}

fn cidr_overlaps_v6(a: u128, p: u8, b: u128, q: u8) -> bool {
    let min_p = p.min(q);
    if min_p == 0 {
        return true;
    }
    let mask = u128::MAX << (128 - min_p);
    (a & mask) == (b & mask)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientPlatform {
    Desktop,
    MacPacketTunnel,
    Android,
    Ios,
}

impl ClientPlatform {
    pub fn current() -> Self {
        #[cfg(target_os = "android")]
        {
            Self::Android
        }
        #[cfg(target_os = "ios")]
        {
            Self::Ios
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            if crate::ios_vpn::mac_packet_tunnel() { Self::MacPacketTunnel } else { Self::Desktop }
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Desktop | Self::MacPacketTunnel => "desktop",
            Self::Android => "android",
            Self::Ios => "ios",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyEndpoint {
    pub host: String,
    pub port: u16,
}

/// HTTP and HTTPS system proxy. Tests inject [`MemoryProxy`]; the host
/// implementation is not used by unit tests.
pub trait SystemProxy: Send {
    fn configure(&mut self, _settings: &SystemProxySettings) {}
    fn set_http_https(&mut self, endpoint: &ProxyEndpoint) -> Result<(), String>;
    /// Clear a protocol only when it still points at `endpoint`.
    fn clear_if_pointing_at(&mut self, endpoint: &ProxyEndpoint) -> Result<(), String>;
    /// Check whether the host system proxy still matches `endpoint` and `settings`.
    fn matches(
        &self,
        _endpoint: &ProxyEndpoint,
        _settings: &SystemProxySettings,
    ) -> Result<bool, String> {
        Ok(true)
    }
}

/// Desktop TUN authorization. A denial must not be treated as success.
pub trait TunGrant: Send {
    fn authorize(&mut self) -> Result<bool, String>;
    fn set_enabled(&mut self, enabled: bool) -> Result<(), String>;
    /// Authorize this binary. macOS grants setuid root, so the path must be the
    /// binary the selected engine actually launches.
    fn set_kernel_path(&mut self, _path: Option<std::path::PathBuf>) {}
    /// Kill Switch (R5): the kernel died while TUN was on. `true` means the
    /// platform keeps blocking traffic (Windows WFP armed, Linux policy rules
    /// left in place); `false` falls back to releasing the takeover.
    fn hold_kill_switch(&mut self) -> bool {
        false
    }
    /// Lift a block left behind by a crashed kernel (恢复网络 / disconnect /
    /// switch off). Must not fail loudly: the caller is already releasing.
    fn release_kill_switch(&mut self) {}
    /// The adapter the kernel about to carry TUN creates (configured name or
    /// the engine default), so the Windows block permits exactly that one.
    fn set_kill_switch_device(&mut self, _device: Option<String>) {}
    /// A TUN kernel was respawned while armed: arm again for the adapter it
    /// created. The new block replaces the old one only once installed.
    fn rearm_kill_switch(&mut self) {}
}

/// Android VPN. `authorize` asks the system. `establish` starts the service and returns the TUN fd.
pub trait VpnGrant: Send {
    fn authorize(&mut self) -> Result<bool, String>;
    fn establish(&mut self, filter: &AppFilter, capture_ipv6: bool) -> Result<i32, String>;
    fn close(&mut self) -> Result<(), String>;
    /// Kill Switch (R5): keep the VPN fd open while the kernel is down.
    /// `false` means nothing is held and the caller closes as before.
    fn hold_kill_switch(&mut self) -> bool {
        false
    }
    /// A restarted kernel adopted the held tunnel.
    fn resume_kill_switch(&mut self) {}
}

/// Which apps the Android VPN carries. `only` lists the apps that use the VPN
/// (allowlist); otherwise `packages` bypass it. An allowlist with nothing in it
/// would route every app on Android, so it degrades to "bypass nothing".
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AppFilter {
    pub only: bool,
    pub packages: Vec<String>,
}

impl AppFilter {
    pub fn bypassed(&self) -> &[String] {
        if self.only { &[] } else { &self.packages }
    }
}

pub const APP_MODE_EXCLUDE: &str = "exclude";
pub const APP_MODE_INCLUDE: &str = "include";

pub fn normalize_app_mode(mode: &str) -> &'static str {
    if mode == APP_MODE_INCLUDE { APP_MODE_INCLUDE } else { APP_MODE_EXCLUDE }
}

/// Trimmed, de-duplicated package names in first-seen order.
pub fn clean_packages(packages: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for package in packages {
        if let Some(clean) = clean_package(package) {
            if !out.contains(&clean) {
                out.push(clean);
            }
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstalledApp {
    pub name: String,
    pub package_name: String,
    /// Preinstalled system app; the list hides these by default.
    #[serde(default)]
    pub system: bool,
}

/// Search keeps installed apps whose names match. The query itself is not an app.
pub fn filter_installed<'a>(apps: &'a [InstalledApp], query: &str) -> Vec<&'a InstalledApp> {
    let query = query.trim();
    if query.is_empty() {
        return apps.iter().collect();
    }
    apps.iter().filter(|app| app.name.contains(query)).collect()
}

/// Keeps display names, including internal spaces. Empty packages and duplicates are dropped.
pub fn normalize_installed(apps: Vec<InstalledApp>) -> Vec<InstalledApp> {
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for app in apps {
        let package_name = app.package_name.trim().to_string();
        if package_name.is_empty() || seen.iter().any(|item: &String| item == &package_name) {
            continue;
        }
        let name = if app.name.trim().is_empty() {
            package_name.clone()
        } else {
            app.name
        };
        seen.push(package_name.clone());
        out.push(InstalledApp { name, package_name, system: app.system });
    }
    out.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then(left.package_name.cmp(&right.package_name))
    });
    out
}

pub trait InstalledApps: Send {
    fn list(&mut self) -> Result<Vec<InstalledApp>, String>;
}

pub struct HostInstalledApps;

impl InstalledApps for HostInstalledApps {
    fn list(&mut self) -> Result<Vec<InstalledApp>, String> {
        host_installed_apps()
    }
}

pub fn host_installed_apps() -> Result<Vec<InstalledApp>, String> {
    #[cfg(target_os = "android")]
    {
        android_installed_apps()
    }
    #[cfg(not(target_os = "android"))]
    {
        Ok(Vec::new())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkModel {
    pub platform: ClientPlatform,
    pub capture_ipv6: bool,
    pub tun_wanted: bool,
    pub excluded: Vec<String>,
    /// Allowlist used when `app_mode` is include.
    pub included: Vec<String>,
    pub app_mode: String,
    pub system_proxy: bool,
    pub tun: bool,
    pub vpn: bool,
    pub connected: bool,
    pub failure: Option<String>,
    pub endpoint: Option<ProxyEndpoint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformRelease {
    pub endpoint: Option<ProxyEndpoint>,
    pub close_tun: bool,
    pub close_vpn: bool,
}

/// Clears the owned proxy when `release.endpoint` is set.
/// `false` means the proxy is still pointing at us, so the caller must keep the flag and port.
pub fn release_platform(
    proxy: &mut dyn SystemProxy,
    tun: &mut dyn TunGrant,
    vpn: &mut dyn VpnGrant,
    release: &PlatformRelease,
) -> bool {
    let cleared = match &release.endpoint {
        Some(endpoint) => proxy.clear_if_pointing_at(endpoint).is_ok(),
        None => true,
    };
    if release.close_tun {
        let _ = tun.set_enabled(false);
    }
    if release.close_vpn {
        let _ = vpn.close();
    }
    cleared
}

/// Kernel start failed. TUN and VPN close. The system proxy is marked off only after a successful clear.
pub fn fail_kernel(
    model: &mut LinkModel,
    proxy: &mut dyn SystemProxy,
    tun: &mut dyn TunGrant,
    vpn: &mut dyn VpnGrant,
    message: String,
) {
    let cleared = release_platform(
        proxy,
        tun,
        vpn,
        &PlatformRelease {
            endpoint: model.endpoint.clone(),
            close_tun: model.tun,
            close_vpn: model.vpn,
        },
    );
    if cleared {
        model.system_proxy = false;
        model.endpoint = None;
    }
    model.tun = false;
    model.vpn = false;
    model.connected = false;
    model.failure = Some(if message.is_empty() {
        "内核没有启动".to_string()
    } else {
        message
    });
}

pub fn disconnect(
    model: &mut LinkModel,
    proxy: &mut dyn SystemProxy,
    tun: &mut dyn TunGrant,
    vpn: &mut dyn VpnGrant,
) {
    let _ = tun.set_enabled(false);
    let _ = vpn.close();
    model.tun = false;
    model.vpn = false;
    if !clear_owned(model, proxy) {
        model.connected = model.system_proxy;
        return;
    }
    model.system_proxy = false;
    model.connected = false;
}

fn clear_owned(model: &mut LinkModel, proxy: &mut dyn SystemProxy) -> bool {
    let Some(endpoint) = model.endpoint.clone() else {
        return true;
    };
    match proxy.clear_if_pointing_at(&endpoint) {
        Ok(()) => true,
        Err(message) => {
            model.failure = Some(if message.is_empty() {
                "系统代理没有关闭".to_string()
            } else {
                message
            });
            false
        }
    }
}

pub fn set_system_proxy(
    model: &mut LinkModel,
    enabled: bool,
    port: Option<u16>,
    proxy: &mut dyn SystemProxy,
) {
    set_system_proxy_with_settings(
        model,
        enabled,
        port,
        &SystemProxySettings::default(),
        proxy,
    );
}

pub fn set_system_proxy_with_settings(
    model: &mut LinkModel,
    enabled: bool,
    port: Option<u16>,
    settings: &SystemProxySettings,
    proxy: &mut dyn SystemProxy,
) {
    if model.platform != ClientPlatform::Desktop {
        return;
    }
    if !enabled {
        if !clear_owned(model, proxy) {
            model.connected = model.system_proxy || model.tun;
            return;
        }
        model.system_proxy = false;
        model.connected = model.tun;
        return;
    }
    let Some(port) = port else {
        model.system_proxy = false;
        model.connected = model.tun;
        model.failure = Some("没有本地端口".to_string());
        return;
    };
    proxy.configure(settings);
    let host = settings.effective_host();
    let moving = model.system_proxy && model.endpoint.as_ref().is_some_and(|old| old.port != port);
    let previous_failure = model.failure.clone();
    if open_proxy(model, &host, port, proxy) {
        model.system_proxy = true;
        model.connected = true;
    } else if moving {
        // The old listener has moved. Retry the OS write once, then release
        // only our old endpoint instead of leaving it pointed at a dead port.
        if open_proxy(model, &host, port, proxy) {
            model.failure = previous_failure;
            model.connected = true;
        } else {
            if clear_owned(model, proxy) {
                model.system_proxy = false;
                model.endpoint = None;
            }
            model.connected = model.tun;
        }
    }
}

pub fn set_tun(model: &mut LinkModel, enabled: bool, tun: &mut dyn TunGrant) {
    if model.platform != ClientPlatform::Desktop {
        return;
    }
    if !enabled {
        let _ = tun.set_enabled(false);
        model.tun = false;
        model.tun_wanted = false;
        if model.failure.as_deref() == Some(crate::i18n::tr(crate::i18n::Key::TunDenied)) {
            model.failure = None;
        }
        model.connected = model.system_proxy;
        return;
    }
    // Denial leaves the previous system-proxy switch untouched.
    let previous_proxy = model.system_proxy;
    if !granted(tun.authorize()) || tun.set_enabled(true).is_err() {
        let _ = tun.set_enabled(false);
        model.tun = false;
        model.system_proxy = previous_proxy;
        model.connected = false;
        model.failure = Some(crate::i18n::tr(crate::i18n::Key::TunDenied).to_string());
        return;
    }
    model.tun = true;
    model.tun_wanted = true;
    model.connected = true;
}

impl LinkModel {
    pub fn app_filter(&self) -> AppFilter {
        if self.app_mode == APP_MODE_INCLUDE && !self.included.is_empty() {
            AppFilter { only: true, packages: self.included.clone() }
        } else {
            AppFilter { only: false, packages: self.excluded.clone() }
        }
    }
}

/// Replace the app list of one mode and make that mode current; re-establishes a live VPN.
///
/// `before_replace` runs only when a live tunnel is about to be re-established,
/// i.e. exactly when the fd returned by `vpn.establish` replaces the previous
/// one. Callers that must stop an Android Rust child holding the old descriptor
/// do it there. All three list operations are idempotent: an unchanged
/// effective filter (including a package already present/absent) returns `None`
/// without stopping the child or rebuilding the descriptor.
pub fn set_app_rules(
    model: &mut LinkModel,
    mode: &str,
    packages: &[String],
    vpn: &mut dyn VpnGrant,
    before_replace: &mut dyn FnMut(),
) -> Option<i32> {
    if model.platform != ClientPlatform::Android {
        return None;
    }
    let mode = normalize_app_mode(mode);
    let before = model.app_filter();
    let clean = clean_packages(packages);
    model.app_mode = mode.to_string();
    if mode == APP_MODE_INCLUDE {
        model.included = clean;
    } else {
        model.excluded = clean;
    }
    if model.app_filter() == before {
        return None;
    }
    refresh_vpn(model, vpn, before_replace)
}

pub fn exclude_package(
    model: &mut LinkModel,
    package_name: &str,
    vpn: &mut dyn VpnGrant,
    before_replace: &mut dyn FnMut(),
) -> Option<i32> {
    if model.platform != ClientPlatform::Android {
        return None;
    }
    let Some(package_name) = clean_package(package_name) else {
        return None;
    };
    // Same idempotency rule as `set_app_rules`: a package already bypassed (or
    // hidden by a non-empty allowlist) changes nothing, so the live tunnel and
    // the Android Rust child must not be rebuilt for a no-op save.
    let before = model.app_filter();
    if !model.excluded.iter().any(|item| item == &package_name) {
        model.excluded.push(package_name);
    }
    if model.app_filter() == before {
        return None;
    }
    refresh_vpn(model, vpn, before_replace)
}

pub fn include_package(
    model: &mut LinkModel,
    package_name: &str,
    vpn: &mut dyn VpnGrant,
    before_replace: &mut dyn FnMut(),
) -> Option<i32> {
    if model.platform != ClientPlatform::Android {
        return None;
    }
    let Some(package_name) = clean_package(package_name) else {
        return None;
    };
    let before = model.app_filter();
    model.excluded.retain(|item| item != &package_name);
    if model.app_filter() == before {
        return None;
    }
    refresh_vpn(model, vpn, before_replace)
}

/// `None` means the list was saved and VPN stayed down, or establish failed.
/// `Some` is the replacement TUN fd. The previous fd no longer reads traffic.
fn refresh_vpn(
    model: &mut LinkModel,
    vpn: &mut dyn VpnGrant,
    before_replace: &mut dyn FnMut(),
) -> Option<i32> {
    if !model.vpn {
        return None;
    }
    // The host descriptor is about to be replaced (or the connect attempt will
    // fail): release anyone still reading the previous one first.
    before_replace();
    match vpn.establish(&model.app_filter(), model.capture_ipv6) {
        Ok(fd) => Some(fd),
        Err(_) => {
            let _ = vpn.close();
            model.vpn = false;
            model.connected = false;
            model.failure = Some("VPN 没有建立".to_string());
            None
        }
    }
}

fn open_proxy(model: &mut LinkModel, host: &str, port: u16, proxy: &mut dyn SystemProxy) -> bool {
    let endpoint = ProxyEndpoint {
        host: normalize_proxy_host(host),
        port,
    };
    if let Err(message) = proxy.set_http_https(&endpoint) {
        let trimmed = message.trim();
        model.failure = Some(if trimmed.is_empty() {
            "系统代理没有打开".to_string()
        } else {
            trimmed.to_string()
        });
        return false;
    }
    model.endpoint = Some(endpoint);
    true
}

fn granted(result: Result<bool, String>) -> bool {
    matches!(result, Ok(true))
}

fn clean_package(package_name: &str) -> Option<String> {
    let package_name = package_name.trim();
    if package_name.is_empty() {
        None
    } else {
        Some(package_name.to_string())
    }
}

#[derive(Debug, Default)]
#[cfg_attr(not(test), allow(dead_code))]
pub struct MemoryProxy {
    pub http: Option<ProxyEndpoint>,
    pub https: Option<ProxyEndpoint>,
    pub settings: Option<SystemProxySettings>,
    pub sets: u32,
}

impl SystemProxy for MemoryProxy {
    fn configure(&mut self, settings: &SystemProxySettings) {
        self.settings = Some(settings.clone());
    }

    fn set_http_https(&mut self, endpoint: &ProxyEndpoint) -> Result<(), String> {
        self.sets += 1;
        self.http = Some(endpoint.clone());
        self.https = Some(endpoint.clone());
        Ok(())
    }

    fn clear_if_pointing_at(&mut self, endpoint: &ProxyEndpoint) -> Result<(), String> {
        if self.http.as_ref() == Some(endpoint) {
            self.http = None;
        }
        if self.https.as_ref() == Some(endpoint) {
            self.https = None;
        }
        Ok(())
    }

    fn matches(
        &self,
        endpoint: &ProxyEndpoint,
        settings: &SystemProxySettings,
    ) -> Result<bool, String> {
        let mode_ok = self
            .settings
            .as_ref()
            .is_none_or(|saved| saved.mode == settings.mode);
        Ok(mode_ok
            && self.http.as_ref() == Some(endpoint)
            && self.https.as_ref() == Some(endpoint))
    }
}

#[derive(Debug)]
#[cfg_attr(not(test), allow(dead_code))]
pub struct MemoryTun {
    pub grant: bool,
    pub enabled: bool,
    pub authorize_calls: u32,
}

impl Default for MemoryTun {
    fn default() -> Self {
        Self {
            grant: true,
            enabled: false,
            authorize_calls: 0,
        }
    }
}

impl TunGrant for MemoryTun {
    fn authorize(&mut self) -> Result<bool, String> {
        self.authorize_calls += 1;
        Ok(self.grant)
    }

    fn set_enabled(&mut self, enabled: bool) -> Result<(), String> {
        self.enabled = enabled;
        Ok(())
    }
}

#[derive(Debug, Default)]
#[cfg_attr(not(test), allow(dead_code))]
pub struct MemoryVpn {
    pub grant: bool,
    pub open: bool,
    pub last_excluded: Vec<String>,
    pub last_filter: AppFilter,
    pub last_capture_ipv6: bool,
    pub establish_calls: u32,
}

impl VpnGrant for MemoryVpn {
    fn authorize(&mut self) -> Result<bool, String> {
        Ok(self.grant)
    }

    fn establish(&mut self, filter: &AppFilter, capture_ipv6: bool) -> Result<i32, String> {
        self.establish_calls += 1;
        self.last_excluded = filter.bypassed().to_vec();
        self.last_filter = filter.clone();
        self.last_capture_ipv6 = capture_ipv6;
        self.open = true;
        Ok(1)
    }

    fn close(&mut self) -> Result<(), String> {
        self.open = false;
        Ok(())
    }
}

/// Which desktop TUN device the grant refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunHost {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Linux,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Macos,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    Windows,
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    Other,
}

impl TunHost {
    pub fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(target_os = "macos")]
        {
            Self::Macos
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            Self::Other
        }
    }
}

/// Results of the platform probes. macOS and Windows do not consult `linux_node`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunEvidence {
    pub linux_node: bool,
    pub utun: bool,
    pub windows: bool,
}

/// Linux allows TUN when `/dev/net/tun` or `/dev/tun` opens.
/// macOS allows it when utun opens. Windows allows it when WinTUN can be created or opened.
/// A missing Linux device node is not a denial on macOS or Windows.
pub fn tun_allowed(host: TunHost, evidence: TunEvidence) -> bool {
    match host {
        TunHost::Linux => evidence.linux_node,
        TunHost::Macos => evidence.utun,
        TunHost::Windows => evidence.windows,
        TunHost::Other => false,
    }
}

/// Desktop TUN authorization. Windows defers consent to the managed kernel
/// supervisor; macOS authorizes the core binary. Other hosts use their own probe.
pub struct HostTun {
    evidence: fn() -> TunEvidence,
    enabled: bool,
    kernel_path: Option<PathBuf>,
    /// Device Kill Switch policy (R5): `Some(allow_lan)` while it is on.
    kill_switch: Option<bool>,
    /// Wintun adapter name handed to the Windows service.
    tun_device: Option<String>,
    /// The platform currently blocks outside the tunnel.
    kill_switch_armed: bool,
}

impl HostTun {
    pub fn host() -> Self {
        Self::with_evidence(live_tun_evidence)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn with_evidence(evidence: fn() -> TunEvidence) -> Self {
        Self {
            evidence,
            enabled: false,
            kernel_path: None,
            kill_switch: None,
            tun_device: None,
            kill_switch_armed: false,
        }
    }

    pub fn set_kernel_path(&mut self, path: Option<PathBuf>) {
        self.kernel_path = path;
    }

    /// Mirror the device Kill Switch setting (R5). Turning it off while the
    /// Windows block is armed lifts it at once; on Linux the kernel removes its
    /// own rules when the settings reload restarts it without `kill-switch`.
    pub fn set_kill_switch(&mut self, enabled: bool, allow_lan: bool, device: Option<String>) {
        let changed = self.kill_switch != enabled.then_some(allow_lan);
        self.kill_switch = enabled.then_some(allow_lan);
        self.tun_device = device.filter(|name| !name.trim().is_empty());
        if !enabled && self.kill_switch_armed {
            self.disarm();
        } else if changed && enabled && self.enabled {
            self.arm();
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn kill_switch_armed(&self) -> bool {
        self.kill_switch_armed
    }

    fn arm(&mut self) {
        let Some(allow_lan) = self.kill_switch else { return };
        let armed = arm_platform_kill_switch(self.kernel_path.as_deref(), allow_lan, self.tun_device.as_deref());
        // A failed Windows re-arm leaves the previous WFP session installed,
        // so it still blocks and must still be disarmed later.
        self.kill_switch_armed = armed || (cfg!(target_os = "windows") && self.kill_switch_armed);
    }

    /// Re-arm while TUN carries traffic with the switch on (R5).
    fn rearm(&mut self) {
        if self.enabled && self.kill_switch.is_some() {
            self.arm();
        }
    }

    fn disarm(&mut self) {
        #[cfg(target_os = "windows")]
        if self.kill_switch_armed {
            let _ = crate::win_service::kill_switch_disarm();
        }
        self.kill_switch_armed = false;
    }
}

/// Whether TUN with the Kill Switch on keeps blocking after a kernel crash.
/// Windows asks the background service for its WFP block; Linux relies on the
/// Billow Rust kernel's policy rules (`tun.kill-switch`), which a hard crash
/// leaves behind. Everything else does not block.
fn arm_platform_kill_switch(kernel: Option<&Path>, allow_lan: bool, device: Option<&str>) -> bool {
    #[cfg(target_os = "windows")]
    {
        let _ = kernel;
        return crate::win_service::kill_switch_arm(allow_lan, device).is_ok();
    }
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        let _ = (allow_lan, device);
        return kernel.is_some_and(is_rust_kernel_binary);
    }
    #[cfg(not(any(target_os = "windows", all(target_os = "linux", not(target_os = "android")))))]
    {
        let _ = (kernel, allow_lan, device);
        false
    }
}

#[cfg_attr(not(any(test, target_os = "linux")), allow(dead_code))]
fn is_rust_kernel_binary(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("billow-kernel"))
}

/// `billow-kernel cleanup-kill-switch` (R5): removes Kill Switch rules a
/// crashed Linux kernel left behind. Idempotent; run only while no kernel runs.
#[cfg_attr(not(all(target_os = "linux", not(target_os = "android"))), allow(dead_code))]
pub fn cleanup_linux_kill_switch(kernel: &Path) -> Result<(), String> {
    if !cfg!(all(target_os = "linux", not(target_os = "android"))) || !is_rust_kernel_binary(kernel) || !kernel.is_file() {
        return Ok(());
    }
    let mut child = std::process::Command::new(kernel)
        .arg("cleanup-kill-switch")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|error| error.to_string())?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => return Err(format!("cleanup-kill-switch: {status}")),
            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(std::time::Duration::from_millis(50)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("cleanup-kill-switch timed out".to_string());
            }
            Err(error) => return Err(error.to_string()),
        }
    }
}

impl Default for HostTun {
    fn default() -> Self {
        Self::host()
    }
}

pub fn unix_mode_has_setuid_root(uid: u32, mode: u32) -> bool {
    uid == 0 && (mode & 0o4000) != 0 && (mode & 0o0111) != 0
}

pub fn build_macos_tun_grant_applescript(kernel_path: &Path) -> Result<String, String> {
    let raw = kernel_path
        .to_str()
        .filter(|text| !text.is_empty() && !text.contains('\0') && !text.contains('\n') && !text.contains('\r'))
        .ok_or_else(|| "内核路径包含无效字符，无法请求系统授权".to_string())?;
    let shell_quoted = format!("'{}'", raw.replace('\'', "'\\''"));
    let shell_cmd = format!(
        "xattr -d com.apple.quarantine {shell_quoted} >/dev/null 2>&1 || true; chown root:admin {shell_quoted} && chmod u+s,g+s,a+rx {shell_quoted}"
    );
    let apple_escaped = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
    Ok(format!(
        "do shell script \"{apple_escaped}\" with administrator privileges"
    ))
}

#[cfg(target_os = "macos")]
pub fn macos_kernel_has_setuid_root(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path)
        .ok()
        .filter(|meta| meta.is_file())
        .is_some_and(|meta| unix_mode_has_setuid_root(meta.uid(), meta.mode()))
}

#[cfg(target_os = "macos")]
fn macos_authorize_kernel(path: &Path) -> Result<bool, String> {
    if !path.is_file() {
        return Err("还没有可用内核，请先等待内核准备完成".to_string());
    }
    if macos_kernel_has_setuid_root(path) {
        return Ok(true);
    }
    let script = build_macos_tun_grant_applescript(path)?;
    let output = std::process::Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .output()
        .map_err(|error| format!("无法拉起 macOS 系统授权弹窗：{error}"))?;
    if output.status.success() {
        if macos_kernel_has_setuid_root(path) {
            return Ok(true);
        }
        return Err("macOS TUN 授权未生效，请检查系统安全设置".to_string());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let combined = format!("{stderr} {stdout}");
    let lower = combined.to_ascii_lowercase();
    if lower.contains("-128")
        || lower.contains("user canceled")
        || lower.contains("user cancelled")
        || combined.contains("取消")
    {
        return Ok(false);
    }
    let detail = stderr.trim();
    if detail.is_empty() {
        Ok(false)
    } else {
        Err(format!("macOS TUN 授权失败：{detail}"))
    }
}

impl TunGrant for HostTun {
    fn authorize(&mut self) -> Result<bool, String> {
        // Windows elevates only the kernel supervisor at launch. Creating and
        // immediately deleting a probe adapter here duplicates expensive driver
        // setup; the actual kernel's listener check verifies the resulting TUN.
        #[cfg(target_os = "windows")]
        if let Some(path) = &self.kernel_path {
            return if path.is_file() { Ok(true) } else {
                Err("还没有可用内核，请先等待内核准备完成".to_string())
            };
        }
        // Opening a utun in the app does not grant the separately launched kernel
        // permission to configure its interface and routes.
        #[cfg(target_os = "macos")]
        if let Some(path) = self.kernel_path.clone() {
            return macos_authorize_kernel(&path);
        }
        #[cfg(all(target_os = "linux", not(target_os = "android")))]
        if let Some(path) = self.kernel_path.clone() {
            return linux_authorize_kernel_for_grant(&path);
        }
        Ok(tun_allowed(TunHost::current(), (self.evidence)()))
    }

    fn set_enabled(&mut self, enabled: bool) -> Result<(), String> {
        self.enabled = enabled;
        if enabled {
            self.arm();
        } else {
            self.disarm();
        }
        Ok(())
    }

    fn set_kernel_path(&mut self, path: Option<std::path::PathBuf>) {
        self.kernel_path = path;
    }

    fn hold_kill_switch(&mut self) -> bool {
        self.kill_switch.is_some() && self.kill_switch_armed
    }

    fn set_kill_switch_device(&mut self, device: Option<String>) {
        self.tun_device = device.filter(|name| !name.trim().is_empty());
    }

    fn rearm_kill_switch(&mut self) {
        self.rearm();
    }

    fn release_kill_switch(&mut self) {
        #[cfg(all(target_os = "linux", not(target_os = "android")))]
        if let Some(kernel) = self.kernel_path.as_deref() {
            let _ = cleanup_linux_kill_switch(kernel);
        }
        self.disarm();
    }
}

fn live_tun_evidence() -> TunEvidence {
    match TunHost::current() {
        TunHost::Linux => TunEvidence {
            linux_node: linux_tun_node_open(),
            utun: false,
            windows: false,
        },
        TunHost::Macos => TunEvidence {
            linux_node: false,
            utun: macos_utun_open(),
            windows: false,
        },
        TunHost::Windows => TunEvidence {
            linux_node: false,
            utun: false,
            windows: windows_tun_open(),
        },
        TunHost::Other => TunEvidence {
            linux_node: false,
            utun: false,
            windows: false,
        },
    }
}

fn linux_tun_node_open() -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .is_ok()
        || std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tun")
            .is_ok()
}

/// Snapshot of Linux desktop TUN readiness and elevation options (R4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxTunStatus {
    pub supported: bool,
    pub tun_device_accessible: bool,
    pub kernel_path: Option<String>,
    pub has_capabilities: bool,
    pub ready: bool,
    pub pkexec_available: bool,
    pub sudo_command: Option<String>,
    pub message: Option<String>,
}

/// Builds a copyable `sudo setcap` command for granting Linux TUN capabilities
/// (`cap_net_admin` and `cap_net_bind_service`) to the active kernel binary.
pub fn build_linux_setcap_command(kernel_path: &Path) -> Result<String, String> {
    let raw = kernel_path
        .to_str()
        .filter(|text| {
            !text.is_empty()
                && !text.contains('\0')
                && !text.contains('\n')
                && !text.contains('\r')
        })
        .ok_or_else(|| "内核路径包含无效字符，无法构造授权命令".to_string())?;
    let quoted = format!("'{}'", raw.replace('\'', "'\\''"));
    Ok(format!(
        "sudo setcap cap_net_admin,cap_net_bind_service=+ep {quoted}"
    ))
}

/// Parses `getcap` output (both old `= cap...+ep` and modern `cap...=ep` formats)
/// and returns `true` when both `cap_net_admin` and `cap_net_bind_service` are
/// effective and permitted.
pub fn parse_getcap_has_tun_caps(output: &str) -> bool {
    let mut has_net_admin = false;
    let mut has_net_bind_service = false;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let clauses_slice = if let Some((_, rhs)) = trimmed.split_once(" = ") {
            rhs
        } else {
            trimmed
        };
        for token in clauses_slice.split(|ch: char| ch.is_whitespace() || ch == ';') {
            if token.is_empty() || token == "=" {
                continue;
            }
            let Some(op_idx) = token.find(['=', '+']) else {
                continue;
            };
            let (names, ops) = token.split_at(op_idx);
            if ops.len() < 2
                || !ops
                    .bytes()
                    .all(|b| matches!(b, b'=' | b'+' | b'-' | b'e' | b'i' | b'p'))
            {
                continue;
            }
            let mut eff = false;
            let mut perm = false;
            let mut mode = b'=';
            for b in ops.bytes() {
                match b {
                    b'=' => {
                        mode = b'=';
                        eff = false;
                        perm = false;
                    }
                    b'+' | b'-' => mode = b,
                    b'e' => eff = mode != b'-',
                    b'p' => perm = mode != b'-',
                    b'i' => {}
                    _ => {}
                }
            }
            if !(eff && perm) {
                continue;
            }
            if names.is_empty() || names.eq_ignore_ascii_case("all") {
                has_net_admin = true;
                has_net_bind_service = true;
                continue;
            }
            for cap in names.split(',') {
                let cap = cap.trim();
                if cap.eq_ignore_ascii_case("cap_net_admin") {
                    has_net_admin = true;
                } else if cap.eq_ignore_ascii_case("cap_net_bind_service") {
                    has_net_bind_service = true;
                }
            }
        }
    }

    has_net_admin && has_net_bind_service
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
fn find_executable(names: &[&str]) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).collect())
        .unwrap_or_default();
    for extra in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
        let p = PathBuf::from(extra);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    for name in names {
        for dir in &dirs {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
fn linux_is_root() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            // Fields: real, effective, saved, fs
            if let Some(effective) = rest.split_whitespace().nth(1) {
                return effective == "0";
            }
        }
    }
    false
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
pub fn linux_kernel_has_tun_caps(kernel_path: &Path) -> bool {
    if !kernel_path.is_file() {
        return false;
    }
    let Some(getcap) = find_executable(&["getcap"]) else {
        return false;
    };
    let Ok(output) = std::process::Command::new(getcap).arg(kernel_path).output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    parse_getcap_has_tun_caps(&String::from_utf8_lossy(&output.stdout))
}

/// Checks Linux TUN device accessibility, kernel `getcap` capabilities, `pkexec`
/// availability, and generates a copyable `sudo setcap` command.
pub fn linux_tun_status(kernel_path: Option<&Path>) -> LinuxTunStatus {
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        let tun_device_accessible = linux_tun_node_open();
        let pkexec_available = find_executable(&["pkexec"]).is_some();
        let path_string = kernel_path.map(|path| path.display().to_string());
        let sudo_command = kernel_path.and_then(|path| build_linux_setcap_command(path).ok());
        let is_root = linux_is_root();
        let (has_capabilities, mut message) = match kernel_path {
            Some(path) if path.is_file() => {
                let caps = is_root || linux_kernel_has_tun_caps(path);
                let msg = if !caps {
                    Some("内核尚未获得 CAP_NET_ADMIN / CAP_NET_BIND_SERVICE 权限".to_string())
                } else {
                    None
                };
                (caps, msg)
            }
            _ => (
                false,
                Some("还没有可用内核，请先等待内核准备完成".to_string()),
            ),
        };
        if !tun_device_accessible && message.is_none() {
            message = Some("无法访问 /dev/net/tun，请确认已加载 tun 内核模块".to_string());
        }
        let ready = tun_device_accessible && has_capabilities;
        LinuxTunStatus {
            supported: true,
            tun_device_accessible,
            kernel_path: path_string,
            has_capabilities,
            ready,
            pkexec_available,
            sudo_command,
            message: if ready { None } else { message },
        }
    }
    #[cfg(not(all(target_os = "linux", not(target_os = "android"))))]
    {
        LinuxTunStatus {
            supported: false,
            tun_device_accessible: false,
            kernel_path: kernel_path.map(|path| path.display().to_string()),
            has_capabilities: false,
            ready: false,
            pkexec_available: false,
            sudo_command: None,
            message: None,
        }
    }
}

/// Grants `cap_net_admin,cap_net_bind_service=+ep` on `kernel_path` via `pkexec setcap`
/// and re-verifies the resulting status.
pub fn authorize_linux_tun(kernel_path: &Path) -> Result<LinuxTunStatus, String> {
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        if !kernel_path.is_file() {
            return Err("还没有可用内核，请先等待内核准备完成".to_string());
        }
        let sudo_cmd = build_linux_setcap_command(kernel_path)?;
        let before = linux_tun_status(Some(kernel_path));
        if before.ready {
            return Ok(before);
        }
        if !before.tun_device_accessible {
            return Err("无法访问 /dev/net/tun，请确认系统已加载 tun 模块且允许当前用户访问".to_string());
        }
        let Some(pkexec) = find_executable(&["pkexec"]) else {
            return Err(format!("未找到 pkexec 图形提权工具，请在终端手动运行：{sudo_cmd}"));
        };
        let Some(setcap) = find_executable(&["setcap"]) else {
            return Err(format!("未找到 setcap 工具（libcap），请在终端手动运行：{sudo_cmd}"));
        };
        let output = std::process::Command::new(pkexec)
            .arg(setcap)
            .arg("cap_net_admin,cap_net_bind_service=+ep")
            .arg(kernel_path)
            .output()
            .map_err(|error| format!("无法拉起系统授权窗口：{error}"))?;
        if !output.status.success() {
            let code = output.status.code();
            let stderr = String::from_utf8_lossy(&output.stderr);
            let lower = stderr.to_ascii_lowercase();
            if matches!(code, Some(126 | 127))
                || lower.contains("dismissed")
                || lower.contains("canceled")
                || lower.contains("cancelled")
                || stderr.contains("取消")
            {
                return Err(TUN_AUTHORIZATION_FAILED.to_string());
            }
            let detail = stderr.trim();
            return if detail.is_empty() {
                Err(format!("Linux TUN 授权失败，请在终端手动运行：{sudo_cmd}"))
            } else {
                Err(format!("Linux TUN 授权失败：{detail}"))
            };
        }
        let after = linux_tun_status(Some(kernel_path));
        if after.has_capabilities {
            Ok(after)
        } else {
            Err(format!(
                "Linux TUN 授权未生效，请在终端手动运行：{sudo_cmd}"
            ))
        }
    }
    #[cfg(not(all(target_os = "linux", not(target_os = "android"))))]
    {
        let _ = kernel_path;
        Err("Linux TUN 授权仅适用于 Linux 系统".to_string())
    }
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
fn linux_authorize_kernel_for_grant(kernel_path: &Path) -> Result<bool, String> {
    if !kernel_path.is_file() {
        return Err("还没有可用内核，请先等待内核准备完成".to_string());
    }
    if !linux_tun_node_open() {
        return Ok(false);
    }
    if linux_is_root() || linux_kernel_has_tun_caps(kernel_path) {
        return Ok(true);
    }
    let has_gui = std::env::var_os("DISPLAY").is_some()
        || std::env::var_os("WAYLAND_DISPLAY").is_some();
    if !has_gui || find_executable(&["pkexec"]).is_none() || find_executable(&["setcap"]).is_none() {
        return Ok(false);
    }
    match authorize_linux_tun(kernel_path) {
        Ok(status) => Ok(status.ready),
        Err(err) if err == TUN_AUTHORIZATION_FAILED => Ok(false),
        Err(err) => Err(err),
    }
}

#[cfg(target_os = "macos")]
fn macos_utun_open() -> bool {
    const PF_SYSTEM: i32 = 32;
    const AF_SYS_CONTROL: u16 = 2;
    const SYSPROTO_CONTROL: i32 = 2;
    const SOCK_DGRAM: i32 = 2;
    const CTLIOCGINFO: u64 = 0xc0644e03;
    const NAME: &[u8] = b"com.apple.net.utun_control";

    #[repr(C)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [u8; 96],
    }

    #[repr(C)]
    struct SockaddrCtl {
        sc_len: u8,
        sc_family: u8,
        ss_sysaddr: u16,
        sc_id: u32,
        sc_unit: u32,
        sc_reserved: [u32; 5],
    }

    unsafe extern "C" {
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn ioctl(fd: i32, request: u64, argp: *mut CtlInfo) -> i32;
        fn connect(fd: i32, addr: *const SockaddrCtl, len: u32) -> i32;
        fn close(fd: i32) -> i32;
    }

    unsafe {
        let fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
        if fd < 0 {
            return false;
        }
        let mut info = CtlInfo {
            ctl_id: 0,
            ctl_name: [0; 96],
        };
        let name_len = NAME.len().min(info.ctl_name.len() - 1);
        info.ctl_name[..name_len].copy_from_slice(&NAME[..name_len]);
        if ioctl(fd, CTLIOCGINFO, &mut info) < 0 {
            close(fd);
            return false;
        }
        let mut addr = SockaddrCtl {
            sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
            sc_family: PF_SYSTEM as u8,
            ss_sysaddr: AF_SYS_CONTROL,
            sc_id: info.ctl_id,
            sc_unit: 0,
            sc_reserved: [0; 5],
        };
        let mut opened = false;
        for unit in 0..16u32 {
            addr.sc_unit = unit;
            if connect(fd, &addr, std::mem::size_of::<SockaddrCtl>() as u32) == 0 {
                opened = true;
                break;
            }
            let err = std::io::Error::last_os_error().raw_os_error();
            if err == Some(1) || err == Some(13) {
                break;
            }
        }
        close(fd);
        opened
    }
}

#[cfg(not(target_os = "macos"))]
fn macos_utun_open() -> bool {
    false
}

/// Injected WinTUN probe. `elevated` is not a grant; only create or open is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WindowsTunProbe {
    elevated: bool,
    created_or_opened: bool,
}

/// Token elevation is not WinTUN's answer.
fn windows_tun_granted(probe: WindowsTunProbe) -> bool {
    let _ = probe.elevated;
    probe.created_or_opened
}

/// Load WinTUN and create or open an adapter. A missing DLL or a failed call is a denial.
#[cfg(target_os = "windows")]
fn wintun_create_or_open() -> bool {
    use core::ffi::c_void;
    use std::sync::OnceLock;

    if crate::shutdown::suppress_background_work() {
        return false;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(name: *const u16) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
        fn FreeLibrary(module: *mut c_void) -> i32;
    }

    type Create = unsafe extern "system" fn(*const u16, *const u16, *const c_void) -> *mut c_void;
    type Open = unsafe extern "system" fn(*const u16) -> *mut c_void;
    type Close = unsafe extern "system" fn(*mut c_void);

    struct WintunApi {
        create: Create,
        open: Open,
        close: Close,
    }

    fn utf16z(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    // Keep wintun.dll pinned once resolved so background driver/ETW callbacks
    // never race an immediate FreeLibrary unload.
    static WINTUN: OnceLock<Option<WintunApi>> = OnceLock::new();
    let Some(api) = WINTUN.get_or_init(|| unsafe {
        // Never search the working directory for a privileged DLL.
        let exe = std::env::current_exe().ok()?;
        let directory = exe.parent()?;
        use std::os::windows::ffi::OsStrExt;
        let dll: Vec<u16> = directory
            .join("wintun.dll")
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let module = LoadLibraryW(dll.as_ptr());
        if module.is_null() {
            return None;
        }
        let create = GetProcAddress(module, b"WintunCreateAdapter\0".as_ptr());
        let open = GetProcAddress(module, b"WintunOpenAdapter\0".as_ptr());
        let close = GetProcAddress(module, b"WintunCloseAdapter\0".as_ptr());
        if create.is_null() || open.is_null() || close.is_null() {
            FreeLibrary(module);
            return None;
        }
        Some(WintunApi {
            create: std::mem::transmute::<*mut c_void, Create>(create),
            open: std::mem::transmute::<*mut c_void, Open>(open),
            close: std::mem::transmute::<*mut c_void, Close>(close),
        })
    }) else {
        return false;
    };

    unsafe {
        let name = utf16z("Billow");
        let mut adapter = (api.open)(name.as_ptr());
        if adapter.is_null() {
            let tunnel = utf16z("Billow");
            adapter = (api.create)(name.as_ptr(), tunnel.as_ptr(), std::ptr::null());
        }
        let opened = !adapter.is_null();
        if opened {
            (api.close)(adapter);
        }
        opened
    }
}

#[cfg(not(target_os = "windows"))]
fn wintun_create_or_open() -> bool {
    false
}

fn windows_tun_open() -> bool {
    windows_tun_granted(WindowsTunProbe {
        elevated: false,
        created_or_opened: wintun_create_or_open(),
    })
}

/// Calls `prepare` and then `start`. Tests inject [`VpnBridge`]; the OS bridge does not run in unit tests.
pub struct HostVpn {
    bridge: Box<dyn VpnBridge>,
    fd: Option<i32>,
    calls: Vec<String>,
    last_excluded: Vec<String>,
}

pub trait VpnBridge: Send {
    fn prepare(&mut self) -> Result<bool, String>;
    fn start(&mut self, filter: &AppFilter, capture_ipv6: bool) -> Result<i32, String>;
    fn stop(&mut self) -> Result<(), String>;
    /// `BillowVpnBridge.setKillSwitch` (R5). Kotlin keeps the flag in memory,
    /// so Rust pushes it after every process start and on every change.
    fn set_kill_switch(&mut self, _enabled: bool) {}
    /// `BillowVpnBridge.hold`: keep the tunnel fd while the kernel is down.
    fn hold(&mut self) -> bool {
        false
    }
    /// `BillowVpnBridge.resume`: a restarted kernel adopted the held fd.
    fn resume(&mut self) {}
}

impl HostVpn {
    pub fn new(bridge: Box<dyn VpnBridge>) -> Self {
        Self {
            bridge,
            fd: None,
            calls: Vec::new(),
            last_excluded: Vec::new(),
        }
    }

    pub fn host() -> Self {
        Self::new(Box::new(OsVpnBridge))
    }

    pub fn calls(&self) -> &[String] {
        &self.calls
    }

    pub fn last_excluded(&self) -> &[String] {
        &self.last_excluded
    }

    /// Mirror the device Kill Switch setting into the VPN service (R5).
    pub fn set_kill_switch(&mut self, enabled: bool) {
        self.calls.push(format!("kill_switch:{enabled}"));
        self.bridge.set_kill_switch(enabled);
    }
}

impl VpnGrant for HostVpn {
    fn authorize(&mut self) -> Result<bool, String> {
        self.calls.push("prepare".to_string());
        self.bridge.prepare()
    }

    fn establish(&mut self, filter: &AppFilter, capture_ipv6: bool) -> Result<i32, String> {
        self.calls.push("start".to_string());
        self.last_excluded = filter.bypassed().to_vec();
        let fd = self.bridge.start(filter, capture_ipv6)?;
        if fd < 0 {
            return Err("VPN 没有建立".to_string());
        }
        self.fd = Some(fd);
        Ok(fd)
    }

    fn close(&mut self) -> Result<(), String> {
        self.fd = None;
        self.bridge.stop()
    }

    fn hold_kill_switch(&mut self) -> bool {
        self.calls.push("hold".to_string());
        self.bridge.hold()
    }

    fn resume_kill_switch(&mut self) {
        self.calls.push("resume".to_string());
        self.bridge.resume();
    }
}

/// Records prepare/start so tests can see the host adapter's calls.
#[derive(Debug, Default)]
pub struct RecordingVpn {
    pub grant: bool,
    pub calls: Vec<String>,
    pub excluded: Vec<String>,
    pub fd: i32,
    pub fail_start: bool,
}

impl RecordingVpn {
    pub fn granted() -> Self {
        Self {
            grant: true,
            fd: 42,
            ..Self::default()
        }
    }
}

impl VpnBridge for RecordingVpn {
    fn prepare(&mut self) -> Result<bool, String> {
        self.calls.push("prepare".to_string());
        Ok(self.grant)
    }

    fn start(&mut self, filter: &AppFilter, _capture_ipv6: bool) -> Result<i32, String> {
        self.calls.push("start".to_string());
        self.excluded = filter.bypassed().to_vec();
        if self.fail_start {
            return Err("VPN 没有建立".to_string());
        }
        Ok(self.fd)
    }

    fn stop(&mut self) -> Result<(), String> {
        self.calls.push("stop".to_string());
        Ok(())
    }
}

struct OsVpnBridge;

impl VpnBridge for OsVpnBridge {
    fn prepare(&mut self) -> Result<bool, String> {
        #[cfg(target_os = "android")]
        {
            return android_prepare();
        }
        #[cfg(not(target_os = "android"))]
        {
            Err("VPN 不可用".to_string())
        }
    }

    fn start(&mut self, filter: &AppFilter, capture_ipv6: bool) -> Result<i32, String> {
        #[cfg(target_os = "android")]
        {
            return android_start(filter, capture_ipv6);
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = (filter, capture_ipv6);
            Err("VPN 没有建立".to_string())
        }
    }

    fn stop(&mut self) -> Result<(), String> {
        #[cfg(target_os = "android")]
        {
            android_stop();
        }
        Ok(())
    }

    fn set_kill_switch(&mut self, enabled: bool) {
        #[cfg(target_os = "android")]
        android_bridge_call("setKillSwitch", "(Landroid/content/Context;Z)V", Some(enabled));
        #[cfg(not(target_os = "android"))]
        let _ = enabled;
    }

    fn hold(&mut self) -> bool {
        #[cfg(target_os = "android")]
        {
            return android_bridge_call("hold", "(Landroid/content/Context;)Z", None).unwrap_or(false);
        }
        #[cfg(not(target_os = "android"))]
        false
    }

    fn resume(&mut self) {
        #[cfg(target_os = "android")]
        {
            let _ = android_bridge_resume();
        }
    }
}

/// `BillowVpnBridge.setKillSwitch(Context, Z)V` / `hold(Context)Z` (R5). Never
/// called while `VPN_FD_TRANSFER` is locked: Kotlin may stop the service, which
/// reports `nativeTunClosed` back into that lock.
#[cfg(target_os = "android")]
fn android_bridge_call(method: &str, signature: &str, flag: Option<bool>) -> Option<bool> {
    let (vm, context) = crate::android_tile::context();
    let mut env = vm.attach_current_thread().ok()?;
    let bridge = vpn_bridge_class(&mut env, context).ok()?;
    let mut args = vec![jni::objects::JValue::Object(context)];
    if let Some(flag) = flag {
        args.push(jni::objects::JValue::Bool(u8::from(flag)));
    }
    let result = env.call_static_method(bridge, method, signature, &args);
    match result {
        Ok(value) => Some(value.z().unwrap_or(false)),
        Err(_) => {
            let _ = env.exception_clear();
            None
        }
    }
}

#[cfg(target_os = "android")]
pub(crate) fn android_allow_startup_connect() -> Result<bool, String> {
    let (vm, context) = crate::android_tile::context();
    let mut env = vm.attach_current_thread().map_err(|err| err.to_string())?;
    let bridge = vpn_bridge_class(&mut env, context)?;
    env.call_static_method(bridge, "allowStartupConnect", "()Z", &[])
        .and_then(|value| value.z())
        .map_err(|err| {
            let _ = env.exception_clear();
            err.to_string()
        })
}

#[cfg(target_os = "android")]
fn android_bridge_resume() -> Option<()> {
    let (vm, context) = crate::android_tile::context();
    let mut env = vm.attach_current_thread().ok()?;
    let bridge = vpn_bridge_class(&mut env, context).ok()?;
    if env.call_static_method(bridge, "resume", "()V", &[]).is_err() {
        let _ = env.exception_clear();
        return None;
    }
    Some(())
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
static VPN_CONSENT: AtomicBool = AtomicBool::new(false);
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
static VPN_CONSENT_READY: AtomicBool = AtomicBool::new(false);
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
static VPN_READY: Condvar = Condvar::new();
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
static VPN_LOCK: Mutex<()> = Mutex::new(());

#[cfg(any(target_os = "android", test))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum VpnFdStatus {
    Idle,
    Starting,
    Open(i32),
    Failed,
    Closed,
}

#[cfg(any(target_os = "android", test))]
struct VpnFdTransfer {
    state: Mutex<(i64, VpnFdStatus)>,
    ready: Condvar,
}

#[cfg(any(target_os = "android", test))]
impl VpnFdTransfer {
    const fn new() -> Self {
        Self { state: Mutex::new((0, VpnFdStatus::Idle)), ready: Condvar::new() }
    }

    fn begin(&self) -> i64 {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.0 = state.0.checked_add(1).unwrap_or(1);
        state.1 = VpnFdStatus::Starting;
        self.ready.notify_all();
        state.0
    }

    fn is(&self, request: i64, status: VpnFdStatus) -> bool {
        *self.state.lock().unwrap_or_else(|error| error.into_inner()) == (request, status)
    }

    fn request(&self) -> i64 {
        self.state.lock().unwrap_or_else(|error| error.into_inner()).0
    }

    fn report(&self, request: i64, fd: i32) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if *state != (request, VpnFdStatus::Starting) {
            return false;
        }
        state.1 = if fd >= 0 { VpnFdStatus::Open(fd) } else { VpnFdStatus::Failed };
        self.ready.notify_all();
        true
    }

    fn closed(&self, request: i64) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.0 == request && matches!(state.1, VpnFdStatus::Open(_)) {
            state.1 = VpnFdStatus::Closed;
            self.ready.notify_all();
        }
    }

    fn cancel(&self, request: Option<i64>) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if request.is_none_or(|request| request == state.0) {
            state.1 = VpnFdStatus::Idle;
            self.ready.notify_all();
        }
    }

    fn fd(&self) -> Option<i32> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if let VpnFdStatus::Open(fd) = state.1 { Some(fd) } else { None }
    }

    fn wait(&self, request: i64, timeout: std::time::Duration) -> Result<i32, String> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let (mut state, _) = self.ready
            .wait_timeout_while(state, timeout, |state| *state == (request, VpnFdStatus::Starting))
            .unwrap_or_else(|error| error.into_inner());
        if state.0 == request {
            if let VpnFdStatus::Open(fd) = state.1 {
                return Ok(fd);
            }
            // An Intent may arrive after the waiter times out. Retire it before
            // Kotlin can publish a descriptor for the timed-out launch.
            state.1 = VpnFdStatus::Idle;
        }
        Err("VPN 没有建立".to_string())
    }
}

#[cfg(target_os = "android")]
static VPN_FD_TRANSFER: VpnFdTransfer = VpnFdTransfer::new();

#[cfg(target_os = "android")]
pub(crate) fn android_vpn_request() -> i64 {
    VPN_FD_TRANSFER.request()
}

#[cfg(target_os = "android")]
pub(crate) fn android_vpn_was_closed(request: i64) -> bool {
    VPN_FD_TRANSFER.is(request, VpnFdStatus::Closed)
}

#[cfg(target_os = "android")]
pub fn inherit_vpn_tunnel(command: &mut std::process::Command, configured_fd: Option<i64>) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    let fd = VPN_FD_TRANSFER.fd().filter(|fd| configured_fd == Some(i64::from(*fd)))
        .ok_or_else(|| "VPN 没有建立".to_string())?;
    // Only the kernel that uses this tunnel may inherit it. An idle kernel started
    // during disconnect would otherwise keep Android's VPN and its service bound.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

// Rust worker threads attach with the system class loader. Resolve our bridge through
// the Activity's loader, otherwise FindClass throws and terminates the app on connect.
#[cfg(target_os = "android")]
fn android_class<'local>(
    env: &mut jni::JNIEnv<'local>,
    activity: &jni::objects::JObject<'_>,
    name: &str,
) -> Result<jni::objects::JClass<'local>, String> {
    let result = (|| -> jni::errors::Result<jni::objects::JClass<'local>> {
        let loader = env.call_method(activity, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?.l()?;
        let class_name = env.new_string(name)?;
        let class = env.call_method(&loader, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;", &[jni::objects::JValue::Object(&class_name)])?.l()?;
        Ok(jni::objects::JClass::from(class))
    })();
    result.map_err(|error| {
        let _ = env.exception_clear();
        format!("Android 桥接不可用：{error}")
    })
}

#[cfg(target_os = "android")]
fn vpn_bridge_class<'local>(env: &mut jni::JNIEnv<'local>, activity: &jni::objects::JObject<'_>) -> Result<jni::objects::JClass<'local>, String> {
    android_class(env, activity, "app.billow.client.BillowVpnBridge")
}

#[cfg(target_os = "android")]
pub fn process_lookup_socket() -> Option<String> {
    let (vm, context) = crate::android_tile::context();
    let mut env = vm.attach_current_thread().ok()?;
    let answer = env.with_local_frame(8, |env| -> jni::errors::Result<_> {
        let Ok(class) = vpn_bridge_class(env, context) else { return Ok(None); };
        let value = env.call_static_method(class, "processLookupSocket", "()Ljava/lang/String;", &[])?.l()?;
        if value.is_null() { return Ok(None); }
        let value = jni::objects::JString::from(value);
        let value: String = env.get_string(&value)?.into();
        Ok(Some(value))
    });
    if answer.is_err() { let _ = env.exception_clear(); }
    answer.ok().flatten()
}

#[cfg(target_os = "android")]
fn android_prepare() -> Result<bool, String> {
    if crate::android_tile::TILE_TAP.get() {
        return Ok(android_has_consent());
    }
    VPN_CONSENT.store(false, Ordering::SeqCst);
    VPN_CONSENT_READY.store(false, Ordering::SeqCst);
    // BillowVpnBridge.prepare shows the system dialog and reports back through nativeConsent.
    let (vm, context) = crate::android_tile::context();
    let mut env = vm
        .attach_current_thread()
        .map_err(|_| "VPN 不可用".to_string())?;
    let bridge = vpn_bridge_class(&mut env, context)?;
    let already = env
        .call_static_method(
            bridge,
            "prepare",
            "(Landroid/content/Context;)Z",
            &[jni::objects::JValue::Object(context)],
        )
        .map_err(|_| { let _ = env.exception_clear(); "VPN 不可用".to_string() })?
        .z()
        .map_err(|_| "VPN 不可用".to_string())?;
    if already {
        return Ok(true);
    }
    let guard = VPN_LOCK.lock().map_err(|_| "VPN 不可用".to_string())?;
    let _guard = VPN_READY
        .wait_timeout_while(guard, std::time::Duration::from_secs(120), |_| !VPN_CONSENT_READY.load(Ordering::SeqCst))
        .map_err(|_| "VPN 授权被拒绝".to_string())?;
    Ok(VPN_CONSENT.load(Ordering::SeqCst))
}

#[cfg(target_os = "android")]
fn android_start(filter: &AppFilter, capture_ipv6: bool) -> Result<i32, String> {
    let (vm, context) = crate::android_tile::context();
    let mut env = vm
        .attach_current_thread()
        .map_err(|_| "VPN 没有建立".to_string())?;
    let list = env
        .new_object("java/util/ArrayList", "()V", &[])
        .map_err(|_| "VPN 没有建立".to_string())?;
    for package_name in &filter.packages {
        let value = env
            .new_string(package_name)
            .map_err(|_| "VPN 没有建立".to_string())?;
        env.call_method(
            &list,
            "add",
            "(Ljava/lang/Object;)Z",
            &[jni::objects::JValue::Object(&value)],
        )
        .map_err(|_| "VPN 没有建立".to_string())?;
    }
    let bridge = vpn_bridge_class(&mut env, context)?;
    let request = VPN_FD_TRANSFER.begin();
    if env.call_static_method(
        bridge,
        "start",
        "(Landroid/content/Context;Ljava/util/List;ZZJ)V",
        &[
            jni::objects::JValue::Object(context),
            jni::objects::JValue::Object(&list),
            jni::objects::JValue::Bool(u8::from(filter.only)),
            jni::objects::JValue::Bool(u8::from(capture_ipv6)),
            jni::objects::JValue::Long(request),
        ],
    ).is_err() {
        let _ = env.exception_clear();
        VPN_FD_TRANSFER.cancel(Some(request));
        return Err("VPN 没有建立".to_string());
    }
    VPN_FD_TRANSFER.wait(request, std::time::Duration::from_secs(15))
}

#[cfg(target_os = "android")]
fn android_stop() {
    VPN_FD_TRANSFER.cancel(None);
    let _ = (|| -> Result<(), ()> {
        let (vm, context) = crate::android_tile::context();
        let mut env = vm.attach_current_thread().map_err(|_| ())?;
        let bridge = vpn_bridge_class(&mut env, context).map_err(|_| ())?;
        env.call_static_method(
            bridge,
            "stop",
            "(Landroid/content/Context;)V",
            &[jni::objects::JValue::Object(context)],
        )
        .map_err(|_| ())?;
        Ok(())
    })();
}

#[cfg(target_os = "android")]
fn signal_vpn() {
    if let Ok(guard) = VPN_LOCK.lock() {
        VPN_READY.notify_all();
        drop(guard);
    }
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn report_vpn_consent(granted: bool) {
    VPN_CONSENT.store(granted, Ordering::SeqCst);
    VPN_CONSENT_READY.store(true, Ordering::SeqCst);
    #[cfg(target_os = "android")]
    signal_vpn();
}

/// Kotlin `BillowVpnBridge.nativeConsent` reports the system dialog here.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_billow_client_BillowVpnBridge_nativeConsent(
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
    granted: i32,
) {
    report_vpn_consent(granted != 0);
}

#[cfg(target_os = "android")]
fn android_installed_apps() -> Result<Vec<InstalledApp>, String> {
    let (vm, context) = crate::android_tile::context();
    let mut guard = vm
        .attach_current_thread()
        .map_err(|_| "已安装应用没有读取".to_string())?;
    let env = &mut *guard;
    let pm = env
        .call_method(
            context,
            "getPackageManager",
            "()Landroid/content/pm/PackageManager;",
            &[],
        )
        .and_then(|value| value.l())
        .map_err(|_| "已安装应用没有读取".to_string())?;
    let list = env
        .call_method(
            &pm,
            "getInstalledApplications",
            "(I)Ljava/util/List;",
            &[jni::objects::JValue::Int(0)],
        )
        .and_then(|value| value.l())
        .map_err(|_| {
            let _ = env.exception_clear();
            "已安装应用没有读取".to_string()
        })?;
    let size = env
        .call_method(&list, "size", "()I", &[])
        .and_then(|value| value.i())
        .map_err(|_| {
            let _ = env.exception_clear();
            "已安装应用没有读取".to_string()
        })?;
    let mut apps = Vec::new();
    for index in 0..size {
        let read = env.with_local_frame(
            16,
            |env| -> Result<Option<InstalledApp>, jni::errors::Error> {
                let info = env
                    .call_method(
                        &list,
                        "get",
                        "(I)Ljava/lang/Object;",
                        &[jni::objects::JValue::Int(index)],
                    )?
                    .l()?;
                let package_obj = env
                    .get_field(&info, "packageName", "Ljava/lang/String;")?
                    .l()?;
                let package_name = java_string(env, &package_obj)?;
                if package_name.is_empty() {
                    return Ok(None);
                }
                let label = env
                    .call_method(
                        &info,
                        "loadLabel",
                        "(Landroid/content/pm/PackageManager;)Ljava/lang/CharSequence;",
                        &[jni::objects::JValue::Object(&pm)],
                    )?
                    .l()?;
                let label_obj = env
                    .call_method(label, "toString", "()Ljava/lang/String;", &[])?
                    .l()?;
                let mut name = java_string(env, &label_obj)?;
                if name.trim().is_empty() {
                    name = package_name.clone();
                }
                // FLAG_SYSTEM without FLAG_UPDATED_SYSTEM_APP: preinstalled and never updated
                // from the store. Updated system apps (Chrome, Gmail) are user-facing.
                let flags = env.get_field(&info, "flags", "I")?.i()?;
                let system = flags & 1 != 0 && flags & 0x80 == 0;
                Ok(Some(InstalledApp { name, package_name, system }))
            },
        );
        match read {
            Ok(Some(app)) => apps.push(app),
            Ok(None) => {}
            Err(_) => {
                let _ = env.exception_clear();
            }
        }
    }
    Ok(normalize_installed(apps))
}

#[cfg(target_os = "android")]
fn java_string(
    env: &mut jni::JNIEnv,
    object: &jni::objects::JObject,
) -> Result<String, jni::errors::Error> {
    let text = env.get_string(<&jni::objects::JString>::from(object))?;
    Ok(std::borrow::Cow::<str>::from(&*text).into_owned())
}

/// Kotlin reports the TUN fd after `VpnService.Builder.establish`.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_billow_client_BillowVpnBridge_nativeTunFd(
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
    request: i64,
    fd: i32,
) -> jni::sys::jboolean {
    u8::from(VPN_FD_TRANSFER.report(request, fd))
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_billow_client_BillowVpnBridge_nativeExpectsTun(
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
    request: i64,
) -> jni::sys::jboolean {
    u8::from(VPN_FD_TRANSFER.is(request, VpnFdStatus::Starting))
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_billow_client_BillowVpnBridge_nativeTunClosed(
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
    request: i64,
) {
    VPN_FD_TRANSFER.closed(request);
}

// ---------------------------------------------------------------------------
// Android tile, widget and notification (R41)
//
// Rust owns the connection, so it is the one source of truth these surfaces
// render: it publishes the state, the running profile's name, the two rates and
// the UI language to Kotlin, and a tap on the tile or the widget switch runs the
// same connection toggle as the tray.
// ---------------------------------------------------------------------------

/// The three states the Quick Settings tile shows.
#[cfg(any(target_os = "android", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    Disconnected,
    Connecting,
    Connected,
}

#[cfg(any(target_os = "android", test))]
impl LinkState {
    /// The key `BillowStatus` in Kotlin understands.
    pub fn key(self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::Connected => "connected",
        }
    }
}

/// One snapshot of what the tile, the widget and the notification show (R41).
///
/// `language` carries the effective UI language from T1, so all three render
/// their own text in the language the app is set to instead of the system one.
#[cfg(any(target_os = "android", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidStatus {
    pub state: LinkState,
    pub profile: Option<String>,
    /// Bytes per second; the widget shows no speed while disconnected (R41).
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub language: &'static str,
    /// Why a connection attempt failed; the notification explains it (R41).
    pub reason: Option<String>,
    /// Current exit node, same source as the home hero card (R8).
    pub node: Option<String>,
    /// Cached delay of that node; never measured for the widget (R8).
    pub delay_ms: Option<u64>,
    /// `rule` / `global` / `direct` (R8).
    pub mode: Option<String>,
}

#[cfg(any(target_os = "android", test))]
impl AndroidStatus {
    pub fn of(link: &crate::profile::LinkStatus, connecting: bool, locale: crate::i18n::Locale) -> Self {
        let state = if connecting {
            LinkState::Connecting
        } else if link.connected {
            LinkState::Connected
        } else {
            LinkState::Disconnected
        };
        let moving = state == LinkState::Connected;
        Self {
            state,
            profile: link.profile.clone(),
            upload: if moving { link.upload } else { None },
            download: if moving { link.download } else { None },
            language: locale.tag(),
            // A stale banner from an earlier attempt must not become a new
            // notification while the tile reads "connected" (R41).
            reason: if state == LinkState::Disconnected {
                link.failure.clone()
            } else {
                None
            },
            node: if moving { link.node.clone() } else { None },
            delay_ms: if moving { link.delay_ms } else { None },
            mode: link.mode.clone(),
        }
    }
}

/// Remembers the last published status so an unchanged one stays in Rust.
#[cfg(any(target_os = "android", test))]
#[derive(Default)]
pub struct StatusPublisher {
    last: Option<AndroidStatus>,
    generation: (i64, Option<crate::profile::KernelSession>),
}

#[cfg(any(target_os = "android", test))]
impl StatusPublisher {
    // Kotlin can reconcile a missing service to disconnected between two
    // identical Rust snapshots. The new tunnel needs its own first publish.
    fn observe(&mut self, request: i64, launch: Option<crate::profile::KernelSession>) {
        if self.generation != (request, launch) {
            self.generation = (request, launch);
            self.last = None;
        }
    }

    /// `Some` means the tile, widget or notification must be told; `None` means
    /// nothing they render has changed.
    pub fn changed(&mut self, next: AndroidStatus) -> Option<AndroidStatus> {
        if self.last.as_ref() == Some(&next) {
            return None;
        }
        self.last = Some(next.clone());
        Some(next)
    }
}

#[cfg(target_os = "android")]
static STATUS: Mutex<StatusPublisher> = Mutex::new(StatusPublisher { last: None, generation: (0, None) });

/// Push a status to Kotlin when it changed. Returns whether it was sent.
#[cfg(target_os = "android")]
pub fn publish_status(next: AndroidStatus, request: i64, launch: Option<crate::profile::KernelSession>) -> bool {
    let mut publisher = STATUS.lock().unwrap_or_else(|error| error.into_inner());
    publisher.observe(request, launch);
    let Some(status) = publisher.changed(next) else {
        return false;
    };
    if let Err(error) = android_push_status(&status) {
        publisher.last = None;
        eprintln!("Billow status was not published: {error}");
        return false;
    }
    true
}

/// What a tap on the tile or the widget switch does (R41).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TapPlan {
    /// Run the shared connection toggle.
    Toggle,
    /// Bring Billow to the front on the profiles page: there is nothing to run.
    OpenProfiles,
    /// Bring Billow to the front so the activity can ask for VPN permission.
    OpenForConsent,
}

/// A tap needs the app only when it cannot do the work itself (R41): without a
/// profile the profiles page is the useful answer, and without VPN permission the
/// activity has to run the system dialog. A tap that happens inside the app skips
/// the permission branch, because the activity is already there to show it.
#[cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]
pub fn plan_tap(connected: bool, has_profile: bool, consent: impl FnOnce() -> bool, in_app: bool) -> TapPlan {
    if connected {
        return TapPlan::Toggle;
    }
    if !has_profile {
        return TapPlan::OpenProfiles;
    }
    // VpnService.prepare can take VPN ownership even without a dialog.
    if !in_app && !consent() {
        return TapPlan::OpenForConsent;
    }
    TapPlan::Toggle
}

/// `BillowVpnBridge.hasConsent` asks the system without showing a dialog, so a
/// tap knows whether it can connect on its own (R41).
#[cfg(target_os = "android")]
pub fn android_has_consent() -> bool {
    let ask = || -> Result<bool, String> {
        let (vm, context) = crate::android_tile::context();
        let mut env = vm
            .attach_current_thread()
            .map_err(|_| "Android 桥接不可用".to_string())?;
        let bridge = android_class(&mut env, context, "app.billow.client.BillowVpnBridge")?;
        env.call_static_method(
            bridge,
            "hasConsent",
            "(Landroid/content/Context;)Z",
            &[jni::objects::JValue::Object(context)],
        )
        .map_err(|_| {
            let _ = env.exception_clear();
            "Android 桥接不可用".to_string()
        })?
        .z()
        .map_err(|_| "Android 桥接不可用".to_string())
    };
    ask().unwrap_or(false)
}

#[cfg(not(target_os = "android"))]
#[allow(dead_code)]
pub fn android_has_consent() -> bool {
    false
}

/// `BillowStatus.publish(context, state, profile, up, down, language, reason,
/// node, delay_ms, mode)`; a negative delay means unknown (R8).
#[cfg(target_os = "android")]
fn android_push_status(status: &AndroidStatus) -> Result<(), String> {
    let (vm, context) = crate::android_tile::context();
    let mut env = vm
        .attach_current_thread()
        .map_err(|_| "Android 桥接不可用".to_string())?;
    // A caller can already be attached to the JVM. Bound local references to
    // this publish even when dropping the attach guard will not detach it.
    env.with_local_frame(16, |env| -> jni::errors::Result<Result<(), String>> {
        let status_class = match android_class(env, context, "app.billow.client.BillowStatus") {
            Ok(class) => class,
            Err(error) => return Ok(Err(error)),
        };
        let state = env.new_string(status.state.key())?;
        let profile = env.new_string(status.profile.as_deref().unwrap_or_default())?;
        let language = env.new_string(status.language)?;
        let reason = env.new_string(status.reason.as_deref().unwrap_or_default())?;
        let node = env.new_string(status.node.as_deref().unwrap_or_default())?;
        let mode = env.new_string(status.mode.as_deref().unwrap_or_default())?;
        // Kotlin renders the negative sentinel as a missing reading.
        let rate = |value: Option<u64>| value.map_or(-1, |bytes| i64::try_from(bytes).unwrap_or(i64::MAX));
        env.call_static_method(
            status_class,
            "publish",
            "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;JJLjava/lang/String;Ljava/lang/String;Ljava/lang/String;JLjava/lang/String;)V",
            &[
                jni::objects::JValue::Object(context),
                jni::objects::JValue::Object(&state),
                jni::objects::JValue::Object(&profile),
                jni::objects::JValue::Long(rate(status.upload)),
                jni::objects::JValue::Long(rate(status.download)),
                jni::objects::JValue::Object(&language),
                jni::objects::JValue::Object(&reason),
                jni::objects::JValue::Object(&node),
                jni::objects::JValue::Long(rate(status.delay_ms)),
                jni::objects::JValue::Object(&mode),
            ],
        )?;
        Ok(Ok(()))
    })
    .map_err(|error| {
        let _ = env.exception_clear();
        error.to_string()
    })?
}

// ---------------------------------------------------------------------------
// Kill Switch capability (R5, R10)
// ---------------------------------------------------------------------------

/// Where Billow runs, as far as the Kill Switch is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillSwitchHost {
    Android,
    Ios,
    /// macOS through the Packet Tunnel extension (`includeAllNetworks`).
    MacPacketTunnel,
    /// macOS through the setuid kernel: no system-level block exists.
    MacSetuid,
    Windows { service_ready: bool },
    Linux { rust_engine: bool },
    Other,
}

/// `Ok(())` when the Kill Switch can be offered; otherwise a stable reason
/// code the settings page explains (R10: degrade, never fake it).
pub fn kill_switch_support(host: KillSwitchHost) -> Result<(), &'static str> {
    match host {
        KillSwitchHost::Android | KillSwitchHost::Ios | KillSwitchHost::MacPacketTunnel => Ok(()),
        KillSwitchHost::Windows { service_ready: true } => Ok(()),
        KillSwitchHost::Windows { service_ready: false } => Err("service_required"),
        KillSwitchHost::Linux { rust_engine: true } => Ok(()),
        KillSwitchHost::Linux { rust_engine: false } => Err("mihomo_linux"),
        KillSwitchHost::MacSetuid => Err("macos_setuid"),
        KillSwitchHost::Other => Err("platform"),
    }
}

/// Desktop hosts only block while TUN carries the traffic; system-proxy mode
/// cannot stop apps that ignore the proxy.
pub fn kill_switch_needs_tun(host: KillSwitchHost) -> bool {
    matches!(host, KillSwitchHost::Windows { .. } | KillSwitchHost::Linux { .. } | KillSwitchHost::MacSetuid)
}

/// Real HTTP/HTTPS/PAC system proxy. Unit tests use [`MemoryProxy`] instead.
#[derive(Debug, Default)]
pub struct HostSystemProxy {
    settings: SystemProxySettings,
}

impl SystemProxy for HostSystemProxy {
    fn configure(&mut self, settings: &SystemProxySettings) {
        self.settings = settings.clone().normalized().with_tailscale(cfg!(windows));
    }

    fn set_http_https(&mut self, endpoint: &ProxyEndpoint) -> Result<(), String> {
        host_proxy::set(endpoint, &self.settings)
    }

    fn clear_if_pointing_at(&mut self, endpoint: &ProxyEndpoint) -> Result<(), String> {
        host_proxy::clear_if_matches(endpoint)
    }

    fn matches(
        &self,
        endpoint: &ProxyEndpoint,
        settings: &SystemProxySettings,
    ) -> Result<bool, String> {
        host_proxy::matches(endpoint, &settings.clone().normalized().with_tailscale(cfg!(windows)))
    }
}

pub fn host_proxy() -> HostSystemProxy {
    HostSystemProxy::default()
}

pub fn host_tun() -> HostTun {
    HostTun::host()
}

/// Windows bridge consuming T2's `win_service`, `win_firewall`, `lan_guard`, and
/// `wsl` modules from desktop `KernelSettings` and runtime state (R4, R5, R7, R8).
#[cfg(target_os = "windows")]
pub mod windows_runtime {
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use crate::engine::Engine;
    use crate::lan_guard;
    use crate::profile::{KernelSettings, app_rules, inbounds};
    use crate::win_firewall::{self, DesiredFirewallRule, FirewallDriftReport, FirewallSyncInput, FirewallSyncResult};
    use crate::win_service::{
        self, LanWhitelistEntry, PersistentAppAction, PersistentAppLockRule, PersistentAppTarget,
        PersistentKillSwitchConfig, PersistentKillSwitchStatus,
    };
    use crate::wsl::{self, WslDetection, WslProxyConfig};

    /// Converts [`inbounds::WslInboundConfig`] to [`wsl::WslProxyConfig`].
    pub fn to_wsl_proxy_config(cfg: &inbounds::WslInboundConfig) -> WslProxyConfig {
        WslProxyConfig {
            enabled: cfg.enabled,
            port: cfg.port,
            target_type: cfg.target_type.clone(),
            target: cfg.target.clone(),
            bypass_lan: cfg.bypass_lan,
            udp: cfg.udp,
            fail_closed: cfg.fail_closed,
        }
        .normalized()
    }

    /// Plans all Windows inbound firewall rules for the current runtime state:
    /// - Main mixed port LAN rule (suppressed when `lan_narrowed` is active);
    /// - Custom local inbounds with `allow_lan == true` (suppressed when `lan_narrowed` is active);
    /// - WSL 2 NAT subnet-scoped rules (independent of LAN sharing, empty in Mirrored mode or when disabled).
    pub fn plan_all_inbound_firewall_rules(
        edition: Engine,
        settings: &KernelSettings,
        effective_mixed_port: u16,
        lan_narrowed: bool,
        wsl_detection: &WslDetection,
        program: Option<PathBuf>,
    ) -> Vec<DesiredFirewallRule> {
        let mut rules = Vec::new();
        let clear_lan = lan_guard::should_clear_lan_firewall(lan_narrowed);
        let saved_main_lan = settings.allow_lan.unwrap_or(false);
        let effective_main_lan = lan_guard::effective_main_allow_lan(saved_main_lan, lan_narrowed);

        if !clear_lan && effective_main_lan && effective_mixed_port > 0 {
            rules.extend(win_firewall::plan_main_lan_inbound_rules(
                edition,
                effective_mixed_port,
                true,
                true,
                &settings.lan_allowed_ips,
                program.clone(),
            ));
        }

        if !clear_lan {
            for inbound in &settings.custom_inbounds {
                if !inbound.enabled || inbound.port == 0 {
                    continue;
                }
                let eff_listen =
                    lan_guard::effective_inbound_listen(inbound.allow_lan, &inbound.listen, lan_narrowed);
                let exposes_lan = inbound.allow_lan && eff_listen != "127.0.0.1" && eff_listen != "::1";
                if exposes_lan {
                    rules.extend(win_firewall::plan_custom_inbound_rules(
                        edition,
                        &inbound.id,
                        inbound.port,
                        true,
                        inbound.udp,
                        &settings.lan_allowed_ips,
                        program.clone(),
                    ));
                }
            }
        }

        let wsl_cfg = to_wsl_proxy_config(&settings.wsl_proxy);
        rules.extend(wsl::plan_wsl_firewall_rules(
            edition,
            &wsl_cfg,
            wsl_detection,
            program,
        ));

        rules
    }

    /// Synchronizes Windows inbound firewall rules (preferring privileged service IPC,
    /// falling back to direct `win_firewall::sync_rules`).
    pub fn sync_inbound_firewall(
        edition: Engine,
        settings: &KernelSettings,
        effective_mixed_port: u16,
        lan_narrowed: bool,
        wsl_detection: &WslDetection,
        program: Option<PathBuf>,
    ) -> Result<FirewallSyncResult, String> {
        let rules = plan_all_inbound_firewall_rules(
            edition,
            settings,
            effective_mixed_port,
            lan_narrowed,
            wsl_detection,
            program.clone(),
        );
        let input = FirewallSyncInput::for_edition(edition, program, rules);
        win_service::sync_firewall_rules(&input).or_else(|_| win_firewall::sync_rules(&input))
    }

    /// Detects drift between desired inbound firewall rules and Windows Firewall.
    pub fn detect_inbound_firewall_drift(
        edition: Engine,
        settings: &KernelSettings,
        effective_mixed_port: u16,
        lan_narrowed: bool,
        wsl_detection: &WslDetection,
        program: Option<PathBuf>,
    ) -> Result<FirewallDriftReport, String> {
        let rules = plan_all_inbound_firewall_rules(
            edition,
            settings,
            effective_mixed_port,
            lan_narrowed,
            wsl_detection,
            program,
        );
        win_firewall::detect_drift(edition, &rules)
    }

    /// Builds the 6-tier persistent WFP Kill Switch input from `KernelSettings` and runtime state (R8).
    #[allow(clippy::too_many_arguments)]
    pub fn build_persistent_wfp_config(
        settings: &KernelSettings,
        available_targets: Option<&BTreeSet<String>>,
        online_kernel_running: bool,
        kernel_exe: Option<PathBuf>,
        service_exe: Option<PathBuf>,
        tun_interface: Option<String>,
        default_gateway_v4: Option<String>,
    ) -> PersistentKillSwitchConfig {
        let app_specs = app_rules::to_persistent_wfp_app_rules(&settings.app_routing, available_targets);
        let app_rules = app_specs
            .into_iter()
            .map(|spec| {
                let target = if let Some(path) = spec.image_path {
                    Some(PersistentAppTarget::ImagePath(path))
                } else {
                    spec.msix_package_family
                        .map(PersistentAppTarget::MsixPackageFamily)
                };
                PersistentAppLockRule {
                    id: spec.id,
                    target,
                    action: if spec.is_block {
                        PersistentAppAction::Block
                    } else {
                        PersistentAppAction::KillSwitch
                    },
                    has_cmdline_or_cwd_filter: spec.has_cmdline_or_cwd_filter,
                    targets_direct: spec.targets_direct,
                    target_available: spec.target_available,
                    allow_lan_whitelist: spec.allow_lan_whitelist,
                }
            })
            .collect();

        let mut lan_whitelist = Vec::new();
        for entry in &settings.app_routing.lan_bypass_whitelist {
            if entry.ports.is_empty() {
                lan_whitelist.push(LanWhitelistEntry {
                    cidr: entry.cidr.clone(),
                    port: None,
                });
            } else {
                for &port in &entry.ports {
                    lan_whitelist.push(LanWhitelistEntry {
                        cidr: entry.cidr.clone(),
                        port: Some(port),
                    });
                }
            }
        }

        PersistentKillSwitchConfig {
            global_enabled: settings.persistent_kill_switch,
            block_ipv6: settings.dns.block_ipv6,
            block_dns_bypass: true,
            allow_offline_lan_whitelist: settings.kill_switch_offline_lan_whitelist,
            lan_whitelist,
            default_gateway_v4,
            app_rules,
            online_kernel_running,
            kernel_exe,
            service_exe,
            tun_interface,
            tun_luid: None,
            online_allow_lan: settings.kill_switch_allow_lan,
        }
    }

    /// Synchronizes the 6-tier persistent WFP Kill Switch via the Windows service (R8).
    #[allow(clippy::too_many_arguments)]
    pub fn sync_persistent_kill_switch(
        settings: &KernelSettings,
        available_targets: Option<&BTreeSet<String>>,
        online_kernel_running: bool,
        kernel_exe: Option<PathBuf>,
        service_exe: Option<PathBuf>,
        tun_interface: Option<String>,
        default_gateway_v4: Option<String>,
    ) -> Result<PersistentKillSwitchStatus, String> {
        let cfg = build_persistent_wfp_config(
            settings,
            available_targets,
            online_kernel_running,
            kernel_exe,
            service_exe,
            tun_interface,
            default_gateway_v4,
        );
        win_service::persistent_kill_switch_sync(&cfg)
    }
}

pub fn host_vpn() -> HostVpn {
    HostVpn::host()
}

pub fn render_pac_script(template: &str, host: &str, port: u16) -> String {
    let base = if template.trim().is_empty() {
        DEFAULT_PAC_SCRIPT
    } else {
        template
    };
    base.replace("%proxy-host%", host)
        .replace("%mixed-port%", &port.to_string())
}

pub fn is_billow_pac_url(url: &str) -> bool {
    let trimmed = url.trim().trim_matches('\'').trim_matches('"');
    trimmed.starts_with("http://127.0.0.1:") && trimmed.ends_with("/billow.pac")
}

struct PacServerState {
    port: u16,
    script: std::sync::Arc<Mutex<String>>,
}

static PAC_SERVER: Mutex<Option<PacServerState>> = Mutex::new(None);

pub fn ensure_pac_server(host: &str, port: u16, template: &str) -> Result<String, String> {
    let rendered = render_pac_script(template, host, port);
    let mut guard = PAC_SERVER
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(state) = guard.as_ref() {
        let mut slot = state
            .script
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *slot = rendered;
        return Ok(format!("http://127.0.0.1:{}/billow.pac", state.port));
    }
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
        .map_err(|_| "无法启动本地 PAC 服务".to_string())?;
    let listen_port = listener
        .local_addr()
        .map_err(|_| "无法启动本地 PAC 服务".to_string())?
        .port();
    let script = std::sync::Arc::new(Mutex::new(rendered));
    let shared = std::sync::Arc::clone(&script);
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(1)));
            let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            while let Ok(n) = stream.read(&mut tmp) {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= 8192 {
                    break;
                }
            }
            let body = shared
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(body.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });
    *guard = Some(PacServerState {
        port: listen_port,
        script,
    });
    Ok(format!("http://127.0.0.1:{listen_port}/billow.pac"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UwpApp {
    pub name: String,
    pub display_name: String,
    pub family_name: String,
    pub sid: String,
    pub exempted: bool,
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
#[derive(Debug, Deserialize)]
struct RawUwpApp {
    #[serde(default)]
    name: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    family_name: String,
    #[serde(default)]
    sid: String,
}

pub fn is_valid_uwp_family_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 256
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Parses `CheckNetIsolation LoopbackExempt -s` output (English and localized Windows builds)
/// into a lowercased set of exempted SIDs and PackageFamilyNames.
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub fn parse_loopback_exempt_output(output: &str) -> std::collections::HashSet<String> {
    let mut set = std::collections::HashSet::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Extract any AppContainer SID token (`S-1-15-2-...`) regardless of OS language.
        for token in trimmed.split(|c: char| c.is_whitespace() || matches!(c, ':' | '：' | '[' | ']' | '(' | ')')) {
            let clean = token.trim();
            if clean.len() > 8 && clean.to_ascii_uppercase().starts_with("S-1-15-2-") {
                set.insert(clean.to_ascii_lowercase());
            }
        }
        // Extract package family name after `Name:` / `名称:` / `名称：`
        if let Some((_, rest)) = trimmed.split_once(':').or_else(|| trimmed.split_once('：')) {
            let value = rest.trim();
            if is_valid_uwp_family_name(value) && value.contains('_') {
                set.insert(value.to_ascii_lowercase());
            }
        }
    }
    set
}

/// Parses the JSON emitted by the PowerShell AppContainer/Appx enumeration script and merges
/// the current loopback exemption state.
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub fn parse_uwp_apps_json(
    json: &str,
    exempt: &std::collections::HashSet<String>,
) -> Result<Vec<UwpApp>, String> {
    let trimmed = json.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    let raw_list: Vec<RawUwpApp> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|e| format!("无法解析 UWP 应用列表：{e}"))?
    } else {
        let single: RawUwpApp =
            serde_json::from_str(trimmed).map_err(|e| format!("无法解析 UWP 应用列表：{e}"))?;
        vec![single]
    };

    let mut seen = std::collections::HashSet::new();
    let mut apps = Vec::with_capacity(raw_list.len());
    for item in raw_list {
        let family = item.family_name.trim().to_string();
        if !is_valid_uwp_family_name(&family) {
            continue;
        }
        let family_lower = family.to_ascii_lowercase();
        if !seen.insert(family_lower.clone()) {
            continue;
        }
        let sid = item.sid.trim().to_string();
        let name = if item.name.trim().is_empty() {
            family.split('_').next().unwrap_or(&family).to_string()
        } else {
            item.name.trim().to_string()
        };
        let raw_display = item.display_name.trim();
        let display_name = if raw_display.is_empty() || raw_display.starts_with("@{") || raw_display.starts_with("ms-resource:") {
            name.clone()
        } else {
            raw_display.to_string()
        };
        let exempted = exempt.contains(&family_lower)
            || (!sid.is_empty() && exempt.contains(&sid.to_ascii_lowercase()));
        apps.push(UwpApp {
            name,
            display_name,
            family_name: family,
            sid,
            exempted,
        });
    }
    apps.sort_by(|a, b| {
        b.exempted
            .cmp(&a.exempted)
            .then_with(|| a.display_name.to_ascii_lowercase().cmp(&b.display_name.to_ascii_lowercase()))
            .then_with(|| a.family_name.cmp(&b.family_name))
    });
    Ok(apps)
}

/// Computes `(to_add, to_remove)` family names between the current UWP list and desired exempted families.
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub fn diff_uwp_exemptions(current: &[UwpApp], desired_families: &[String]) -> (Vec<String>, Vec<String>) {
    let desired: std::collections::HashSet<String> = desired_families
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| is_valid_uwp_family_name(s))
        .collect();
    let mut to_add = Vec::new();
    let mut to_remove = Vec::new();
    for app in current {
        let want = desired.contains(&app.family_name.to_ascii_lowercase());
        if want && !app.exempted {
            to_add.push(app.family_name.clone());
        } else if !want && app.exempted {
            to_remove.push(app.family_name.clone());
        }
    }
    (to_add, to_remove)
}

#[cfg(target_os = "windows")]
const UWP_APP_ENUMERATION_SCRIPT: &str = concat!(
    "$ErrorActionPreference='Stop'; ",
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; ",
    "$map = @{}; ",
    "Get-ChildItem 'HKCU:\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppContainer\\Mappings' -ErrorAction SilentlyContinue | ForEach-Object { ",
    "  $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue; ",
    "  if ($p.Moniker) { $map[$p.Moniker.ToLowerInvariant()] = @{ sid = $_.PSChildName; display = [string]$p.DisplayName; moniker = [string]$p.Moniker } } ",
    "}; ",
    "$out = New-Object System.Collections.Generic.List[object]; ",
    "$seen = @{}; ",
    "Get-AppxPackage | ForEach-Object { ",
    "  $fam = [string]$_.PackageFamilyName; ",
    "  if (-not $fam) { return }; ",
    "  $key = $fam.ToLowerInvariant(); ",
    "  if ($seen.ContainsKey($key)) { return }; ",
    "  $seen[$key] = $true; ",
    "  $entry = $map[$key]; ",
    "  $disp = if ($entry -and $entry.display) { $entry.display } else { [string]$_.Name }; ",
    "  $sid = if ($entry -and $entry.sid) { $entry.sid } else { '' }; ",
    "  $out.Add([PSCustomObject]@{ name = [string]$_.Name; display_name = $disp; family_name = $fam; sid = $sid }) ",
    "}; ",
    "foreach ($kv in $map.GetEnumerator()) { ",
    "  if (-not $seen.ContainsKey($kv.Key)) { ",
    "    $fam = $kv.Value.moniker; ",
    "    $short = ($fam -split '_')[0]; ",
    "    $out.Add([PSCustomObject]@{ name = $short; display_name = if ($kv.Value.display) { $kv.Value.display } else { $short }; family_name = $fam; sid = $kv.Value.sid }) ",
    "  } ",
    "}; ",
    // Windows PowerShell can fail when @() wraps a list created by New-Object.
    "ConvertTo-Json -InputObject ($out.ToArray()) -Depth 3 -Compress"
);

#[cfg(target_os = "windows")]
fn read_uwp_apps_json(script: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;

    let output = std::process::Command::new("powershell")
        .creation_flags(0x08000000)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .map_err(|error| format!("无法枚举 UWP 应用：{error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        return if detail.is_empty() {
            Err(format!("无法枚举 UWP 应用：PowerShell {}", output.status))
        } else {
            Err(format!("无法枚举 UWP 应用：{detail}"))
        };
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Lists installed Windows UWP / AppContainer applications together with their loopback exemption state.
pub fn list_uwp_apps() -> Result<Vec<UwpApp>, String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let exempt_out = std::process::Command::new("CheckNetIsolation")
            .creation_flags(0x08000000)
            .args(["LoopbackExempt", "-s"])
            .output()
            .map_err(|error| format!("无法读取 UWP 回环豁免列表：{error}"))?;
        let exempt_text = String::from_utf8_lossy(&exempt_out.stdout);
        let exempt = parse_loopback_exempt_output(&exempt_text);

        let json = read_uwp_apps_json(UWP_APP_ENUMERATION_SCRIPT)?;
        return parse_uwp_apps_json(&json, &exempt);
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("UWP 回环工具仅适用于 Windows 系统".to_string())
    }
}

/// Applies the desired set of exempted UWP PackageFamilyNames via `CheckNetIsolation`,
/// elevating once via UAC only if the process is not already elevated and changes are needed.
pub fn save_uwp_exemptions(family_names: Vec<String>) -> Result<Vec<UwpApp>, String> {
    for name in &family_names {
        if !is_valid_uwp_family_name(name) {
            return Err(format!("无效的 UWP 包名：{name}"));
        }
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let current = list_uwp_apps()?;
        let (to_add, to_remove) = diff_uwp_exemptions(&current, &family_names);
        if to_add.is_empty() && to_remove.is_empty() {
            return Ok(current);
        }
        let mut lines = Vec::with_capacity(to_add.len() + to_remove.len() + 1);
        lines.push("$ErrorActionPreference='Continue'".to_string());
        for fam in &to_add {
            lines.push(format!("CheckNetIsolation LoopbackExempt -a -n=\"{fam}\" | Out-Null"));
        }
        for fam in &to_remove {
            lines.push(format!("CheckNetIsolation LoopbackExempt -d -n=\"{fam}\" | Out-Null"));
        }
        let script = lines.join("\r\n");
        let temp_path = std::env::temp_dir().join(format!(
            "billow-uwp-{}-{}.ps1",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0)
        ));
        std::fs::write(&temp_path, script.as_bytes())
            .map_err(|error| format!("无法准备 UWP 豁免脚本：{error}"))?;
        let run_result = if crate::elevation::is_admin() {
            std::process::Command::new("powershell")
                .creation_flags(0x08000000)
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                ])
                .arg(&temp_path)
                .status()
                .map_err(|error| format!("执行 UWP 回环豁免失败：{error}"))
        } else {
            let escaped = temp_path.to_string_lossy().replace('\'', "''");
            let elevate_cmd = format!(
                "$p = Start-Process powershell -Verb RunAs -PassThru -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','{escaped}'; exit $p.ExitCode"
            );
            std::process::Command::new("powershell")
                .creation_flags(0x08000000)
                .args(["-NoProfile", "-NonInteractive", "-Command", &elevate_cmd])
                .status()
                .map_err(|error| format!("请求管理员权限失败：{error}"))
        };
        let _ = std::fs::remove_file(&temp_path);
        let status = run_result?;
        if !status.success() {
            return Err("未获得管理员权限或 UWP 豁免未能保存".to_string());
        }
        return list_uwp_apps();
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = family_names;
        Err("UWP 回环工具仅适用于 Windows 系统".to_string())
    }
}

/// Launch the Windows UWP loopback exemption utility so Microsoft Store / UWP apps can
/// connect to the local `127.0.0.1` system proxy.
pub fn open_uwp_loopback_tool() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        // Native Windows PowerShell GUI picker (`Out-GridView`) backed by `CheckNetIsolation`.
        let ps_script = concat!(
            "$ErrorActionPreference='SilentlyContinue'; ",
            "$exempt = (CheckNetIsolation LoopbackExempt -s) -join \"`n\"; ",
            "$apps = Get-AppxPackage | Sort-Object Name | ForEach-Object { ",
            "[PSCustomObject]@{ ",
            "Status = if ($exempt -match [regex]::Escape($_.PackageFamilyName)) { '已豁免' } else { '未豁免' }; ",
            "Name = $_.Name; ",
            "PackageFamilyName = $_.PackageFamilyName ",
            "} }; ",
            "$picked = $apps | Out-GridView -Title 'Billow UWP 回环豁免工具（按住 Ctrl 多选后点击确定添加本地代理豁免）' -PassThru; ",
            "if ($picked) { ",
            "$cmds = ($picked | ForEach-Object { \"CheckNetIsolation LoopbackExempt -a -n=`\"$($_.PackageFamilyName)`\"\" }) -join '; '; ",
            "Start-Process powershell -Verb RunAs -WindowStyle Hidden -ArgumentList '-NoProfile','-Command',$cmds ",
            "}"
        );
        std::process::Command::new("powershell")
            .creation_flags(0x08000000)
            .args(["-NoProfile", "-STA", "-Command", ps_script])
            .spawn()
            .map_err(|error| format!("无法打开 UWP 回环工具：{error}"))?;
        return Ok(());
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("UWP 回环工具仅适用于 Windows 系统".to_string())
    }
}

/// `networksetup -getwebproxy` text. Enabled must be Yes.
pub fn parse_macos_proxy(text: &str) -> Option<ProxyEndpoint> {
    let mut enabled = false;
    let mut server = None;
    let mut port = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("Enabled:") {
            enabled = value.trim().eq_ignore_ascii_case("yes");
        } else if let Some(value) = line.strip_prefix("Server:") {
            let host = value.trim();
            if !host.is_empty() {
                server = Some(host.to_string());
            }
        } else if let Some(value) = line.strip_prefix("Port:") {
            port = value.trim().parse::<u16>().ok().filter(|port| *port > 0);
        }
    }
    if !enabled {
        return None;
    }
    Some(ProxyEndpoint {
        host: server?,
        port: port?,
    })
}

/// `networksetup -getautoproxyurl` text. Enabled must be Yes.
pub fn parse_macos_autoproxy(text: &str) -> Option<String> {
    let mut enabled = false;
    let mut url = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("Enabled:") {
            enabled = value.trim().eq_ignore_ascii_case("yes");
        } else if let Some(value) = line.strip_prefix("URL:") {
            let raw = value.trim();
            if !raw.is_empty() && !raw.eq_ignore_ascii_case("(null)") {
                url = Some(raw.to_string());
            }
        }
    }
    if enabled { url } else { None }
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn parse_network_services(text: &str) -> Vec<String> {
    text.lines()
        .skip(1)
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('*'))
        .map(str::to_string)
        .collect()
}

/// Desktop environment detected on Linux for system proxy backend selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinuxDesktop {
    Kde,
    Gnome,
    Cinnamon,
    Mate,
    Xfce,
    UnsupportedWm(String),
}

impl LinuxDesktop {
    pub fn id(&self) -> &'static str {
        match self {
            Self::Kde => "kde",
            Self::Gnome => "gnome",
            Self::Cinnamon => "cinnamon",
            Self::Mate => "mate",
            Self::Xfce => "xfce",
            Self::UnsupportedWm(_) => "unsupported_wm",
        }
    }
}

/// Available Linux CLI tools and schemas detected on the host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinuxProxyTools {
    pub kde: bool,
    pub gsettings: bool,
    pub gnome_schema: bool,
    pub mate_schema: bool,
    pub xfconf: bool,
}

/// Parses `gsettings list-schemas` output and reports availability of
/// `org.gnome.system.proxy` and `org.mate.system.proxy`.
pub fn parse_gsettings_proxy_schemas(list_schemas_output: &str) -> (bool, bool) {
    let mut has_gnome = false;
    let mut has_mate = false;
    for line in list_schemas_output.lines() {
        match line.trim() {
            "org.gnome.system.proxy" => has_gnome = true,
            "org.mate.system.proxy" => has_mate = true,
            _ => {}
        }
    }
    (has_gnome, has_mate)
}

/// Resolved Linux system proxy backend choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxBackendKind {
    Kde,
    Gnome,
    Cinnamon,
    MateGsettings,
    MateGnomeFallback,
    XfceXfconf,
    XfceGsettings,
}

impl LinuxBackendKind {
    pub fn id(self) -> &'static str {
        match self {
            Self::Kde => "kde",
            Self::Gnome => "gnome",
            Self::Cinnamon => "cinnamon",
            Self::MateGsettings => "mate_gsettings",
            Self::MateGnomeFallback => "mate_gnome_fallback",
            Self::XfceXfconf => "xfce_xfconf",
            Self::XfceGsettings => "xfce_gsettings",
        }
    }

    pub fn gsettings_schema_prefix(self) -> Option<&'static str> {
        match self {
            Self::Gnome | Self::Cinnamon | Self::MateGnomeFallback | Self::XfceGsettings => {
                Some("org.gnome.system.proxy")
            }
            Self::MateGsettings => Some("org.mate.system.proxy"),
            Self::Kde | Self::XfceXfconf => None,
        }
    }
}

/// Structured Linux system proxy environment capability and WM guidance (R6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxSystemProxyStatus {
    /// Detected desktop id (`"kde"`, `"gnome"`, `"cinnamon"`, `"mate"`, `"xfce"`, `"unsupported_wm"`).
    pub desktop: String,
    /// Raw window manager / session token when `desktop == "unsupported_wm"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wm_name: Option<String>,
    /// Whether automatic OS system proxy management is available here.
    pub supported: bool,
    /// Active backend identifier when `supported == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    /// Actionable guidance or missing-tool error when `supported == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// POSIX shell command to export proxy environment variables for terminals/WM sessions.
    pub env_command: String,
}

/// Strictly dispatches each detected Linux desktop to its native system proxy backend.
/// Unsupported window managers return an explicit actionable message with TUN and env-var guidance.
pub fn resolve_linux_backend_with_tools(
    desktop: &LinuxDesktop,
    tools: LinuxProxyTools,
) -> Result<LinuxBackendKind, String> {
    match desktop {
        LinuxDesktop::Kde => {
            if tools.kde {
                Ok(LinuxBackendKind::Kde)
            } else {
                Err("当前 KDE Plasma 桌面环境缺少 kwriteconfig6/5 或 kreadconfig6/5，无法设置系统代理".to_string())
            }
        }
        LinuxDesktop::Gnome => {
            if tools.gsettings && tools.gnome_schema {
                Ok(LinuxBackendKind::Gnome)
            } else if tools.gsettings {
                Err("当前 GNOME 桌面环境缺少 org.gnome.system.proxy schema（gsettings-desktop-schemas），无法设置系统代理".to_string())
            } else {
                Err("当前 GNOME 桌面环境缺少 gsettings，无法设置系统代理".to_string())
            }
        }
        LinuxDesktop::Cinnamon => {
            if tools.gsettings && tools.gnome_schema {
                Ok(LinuxBackendKind::Cinnamon)
            } else if tools.gsettings {
                Err("当前 Cinnamon 桌面环境缺少 org.gnome.system.proxy schema（gsettings-desktop-schemas），无法设置系统代理".to_string())
            } else {
                Err("当前 Cinnamon 桌面环境缺少 gsettings，无法设置系统代理".to_string())
            }
        }
        LinuxDesktop::Mate => {
            if tools.gsettings && tools.mate_schema {
                Ok(LinuxBackendKind::MateGsettings)
            } else if tools.gsettings && tools.gnome_schema {
                Ok(LinuxBackendKind::MateGnomeFallback)
            } else if tools.gsettings {
                Err("当前 MATE 桌面环境缺少 org.mate.system.proxy 与 org.gnome.system.proxy schema，无法设置系统代理".to_string())
            } else {
                Err("当前 MATE 桌面环境缺少 gsettings，无法设置系统代理".to_string())
            }
        }
        LinuxDesktop::Xfce => {
            if tools.gsettings && tools.gnome_schema {
                Ok(LinuxBackendKind::XfceGsettings)
            } else if tools.xfconf {
                Ok(LinuxBackendKind::XfceXfconf)
            } else if tools.gsettings {
                Err("当前 XFCE 桌面环境缺少 org.gnome.system.proxy schema 且未安装 xfconf-query，无法设置系统代理".to_string())
            } else {
                Err("当前 XFCE 桌面环境缺少 gsettings 或 xfconf-query，无法设置系统代理".to_string())
            }
        }
        LinuxDesktop::UnsupportedWm(wm) => {
            let label = wm.trim();
            if label.is_empty() || label.eq_ignore_ascii_case("unknown") {
                Err(
                    "当前 Linux 桌面环境暂不支持自动设置系统代理（支持 GNOME / KDE Plasma / Cinnamon / MATE / XFCE），请改用 TUN 模式或复制终端代理命令"
                        .to_string(),
                )
            } else {
                Err(format!(
                    "当前窗口管理器（{label}）没有统一的系统代理协议（支持 GNOME / KDE Plasma / Cinnamon / MATE / XFCE），请改用 TUN 模式或复制终端代理命令"
                ))
            }
        }
    }
}

/// Backward-compatible dispatcher for callers passing KDE/gsettings availability booleans.
pub fn resolve_linux_backend_kind(
    desktop: LinuxDesktop,
    has_kde_tools: bool,
    has_gsettings: bool,
) -> Result<LinuxBackendKind, String> {
    resolve_linux_backend_with_tools(
        &desktop,
        LinuxProxyTools {
            kde: has_kde_tools,
            gsettings: has_gsettings,
            gnome_schema: has_gsettings,
            mate_schema: false,
            xfconf: false,
        },
    )
}

/// Builds a structured Linux system proxy status and terminal env guidance from
/// explicit detection inputs (pure and testable across platforms).
pub fn linux_system_proxy_status_from(
    desktop: &LinuxDesktop,
    tools: LinuxProxyTools,
    host: &str,
    port: u16,
) -> LinuxSystemProxyStatus {
    let env_command = crate::tray::proxy_env_command(host, port, false);
    let wm_name = match desktop {
        LinuxDesktop::UnsupportedWm(wm) => {
            let trimmed = wm.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        _ => None,
    };
    match resolve_linux_backend_with_tools(desktop, tools) {
        Ok(kind) => LinuxSystemProxyStatus {
            desktop: desktop.id().to_string(),
            wm_name,
            supported: true,
            backend: Some(kind.id().to_string()),
            reason: None,
            env_command,
        },
        Err(reason) => LinuxSystemProxyStatus {
            desktop: desktop.id().to_string(),
            wm_name,
            supported: false,
            backend: None,
            reason: Some(reason),
            env_command,
        },
    }
}

/// Probes the current Linux desktop session's system proxy capability.
/// Returns `None` on non-Linux platforms.
#[allow(dead_code)]
pub fn current_linux_system_proxy_status(host: &str, port: u16) -> Option<LinuxSystemProxyStatus> {
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        let desktop = detect_linux_desktop_from(
            std::env::var("XDG_CURRENT_DESKTOP").ok().as_deref(),
            std::env::var("DESKTOP_SESSION").ok().as_deref(),
            std::env::var("KDE_FULL_SESSION").ok().as_deref(),
        );
        let tools = host_proxy::linux_probe_tools();
        Some(linux_system_proxy_status_from(&desktop, tools, host, port))
    }
    #[cfg(not(all(target_os = "linux", not(target_os = "android"))))]
    {
        let _ = (host, port);
        None
    }
}

/// Detects KDE Plasma, GNOME, Cinnamon, MATE, XFCE, or an unsupported WM from
/// standard freedesktop session environment values.
pub fn detect_linux_desktop_from(
    xdg_current_desktop: Option<&str>,
    desktop_session: Option<&str>,
    kde_full_session: Option<&str>,
) -> LinuxDesktop {
    if kde_full_session.is_some_and(|val| {
        let trimmed = val.trim();
        trimmed.eq_ignore_ascii_case("true") || trimmed == "1"
    }) {
        return LinuxDesktop::Kde;
    }
    let mut first_token: Option<String> = None;
    for raw in [xdg_current_desktop, desktop_session].into_iter().flatten() {
        for token in raw.split([':', ';', ',', '/']) {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            if first_token.is_none() {
                first_token = Some(trimmed.to_string());
            }
            let lower = trimmed.to_ascii_lowercase();
            if lower.contains("kde") || lower.contains("plasma") {
                return LinuxDesktop::Kde;
            }
            if lower.contains("cinnamon") {
                return LinuxDesktop::Cinnamon;
            }
            if lower == "mate"
                || lower == "x-mate"
                || lower.ends_with("-mate")
                || lower.starts_with("mate-")
            {
                return LinuxDesktop::Mate;
            }
            if lower.contains("xfce") {
                return LinuxDesktop::Xfce;
            }
            if lower.contains("gnome")
                || lower.contains("ubuntu")
                || lower.contains("pantheon")
                || lower.contains("budgie")
                || lower.contains("unity")
                || lower == "pop"
            {
                return LinuxDesktop::Gnome;
            }
        }
    }
    LinuxDesktop::UnsupportedWm(first_token.unwrap_or_else(|| "unknown".to_string()))
}

/// Formats a KDE KIO proxy endpoint string (`http://host:port` or `socks://host:port`).
pub fn format_kde_proxy_url(scheme: &str, endpoint: &ProxyEndpoint) -> String {
    if endpoint.host.contains(':') && !endpoint.host.starts_with('[') {
        format!("{scheme}://[{}]:{}", endpoint.host, endpoint.port)
    } else {
        format!("{scheme}://{}:{}", endpoint.host, endpoint.port)
    }
}

/// Parses KDE KIO `kioslaverc` proxy values, accepting both Plasma 6 (`http://127.0.0.1:7890`)
/// and Plasma 5 (`http://127.0.0.1 7890`) representations.
pub fn parse_kde_proxy_endpoint(raw: &str) -> Option<ProxyEndpoint> {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    // Plasma 5 space-separated format: `127.0.0.1 7890` or `[::1] 7890`
    if let Some((host_raw, port_raw)) = without_scheme.rsplit_once(char::is_whitespace) {
        let host = host_raw.trim().trim_start_matches('[').trim_end_matches(']');
        let port = port_raw.trim().parse::<u16>().ok().filter(|port| *port > 0)?;
        if !host.is_empty() {
            return Some(ProxyEndpoint {
                host: host.to_string(),
                port,
            });
        }
    }
    // Bracketed IPv6 `host:port`: `[::1]:7890`
    if let Some(rest) = without_scheme.strip_prefix('[') {
        let (host, port_part) = rest.split_once("]:")?;
        let port = port_part.trim().parse::<u16>().ok().filter(|port| *port > 0)?;
        if !host.is_empty() {
            return Some(ProxyEndpoint {
                host: host.to_string(),
                port,
            });
        }
        return None;
    }
    // Standard `host:port`: `127.0.0.1:7890`
    let (host, port_raw) = without_scheme.rsplit_once(':')?;
    let host = host.trim();
    let port = port_raw.trim().parse::<u16>().ok().filter(|port| *port > 0)?;
    if host.is_empty() {
        return None;
    }
    Some(ProxyEndpoint {
        host: host.to_string(),
        port,
    })
}

fn is_reg_dword_one(raw: Option<&str>) -> bool {
    let Some(val) = raw.map(str::trim) else {
        return false;
    };
    if let Some(hex) = val.strip_prefix("0x").or_else(|| val.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok() == Some(1)
    } else {
        val.parse::<u32>().ok() == Some(1)
    }
}

/// Pure Windows registry match verifier for [`SystemProxy::matches`].
pub fn windows_proxy_matches(
    proxy_enable: Option<&str>,
    proxy_server: Option<&str>,
    auto_config_url: Option<&str>,
    endpoint: &ProxyEndpoint,
    settings: &SystemProxySettings,
) -> bool {
    if settings.mode == "pac" {
        return !is_reg_dword_one(proxy_enable)
            && auto_config_url.is_some_and(is_billow_pac_url);
    }
    let expected = format!("{}:{}", endpoint.host, endpoint.port);
    is_reg_dword_one(proxy_enable)
        && proxy_server.map(str::trim) == Some(expected.as_str())
        && auto_config_url.is_none_or(|url| url.trim().is_empty())
}

/// Pure GNOME `gsettings` match verifier for [`SystemProxy::matches`].
pub fn gnome_proxy_matches(
    mode: Option<&str>,
    http_host: Option<&str>,
    http_port: Option<&str>,
    https_host: Option<&str>,
    https_port: Option<&str>,
    autoconfig_url: Option<&str>,
    endpoint: &ProxyEndpoint,
    settings: &SystemProxySettings,
) -> bool {
    fn strip(raw: Option<&str>) -> Option<&str> {
        raw.map(|s| s.trim().trim_matches('\'').trim_matches('"'))
    }
    if settings.mode == "pac" {
        return strip(mode) == Some("auto")
            && autoconfig_url.is_some_and(is_billow_pac_url);
    }
    let port = endpoint.port.to_string();
    strip(mode) == Some("manual")
        && strip(http_host) == Some(endpoint.host.as_str())
        && http_port.map(str::trim) == Some(port.as_str())
        && strip(https_host) == Some(endpoint.host.as_str())
        && https_port.map(str::trim) == Some(port.as_str())
}

/// Pure KDE `kioslaverc` match verifier for [`SystemProxy::matches`].
pub fn kde_proxy_matches(
    proxy_type: Option<&str>,
    http_proxy: Option<&str>,
    https_proxy: Option<&str>,
    pac_script_url: Option<&str>,
    endpoint: &ProxyEndpoint,
    settings: &SystemProxySettings,
) -> bool {
    let kind = proxy_type.map(str::trim);
    if settings.mode == "pac" {
        return kind == Some("2") && pac_script_url.is_some_and(is_billow_pac_url);
    }
    kind == Some("1")
        && http_proxy
            .and_then(parse_kde_proxy_endpoint)
            .as_ref()
            == Some(endpoint)
        && https_proxy
            .and_then(parse_kde_proxy_endpoint)
            .as_ref()
            == Some(endpoint)
}

/// Pure XFCE `xfconf-query` match verifier for [`SystemProxy::matches`].
pub fn xfconf_proxy_matches(
    mode: Option<&str>,
    http_host: Option<&str>,
    http_port: Option<&str>,
    https_host: Option<&str>,
    https_port: Option<&str>,
    autoconfig_url: Option<&str>,
    endpoint: &ProxyEndpoint,
    settings: &SystemProxySettings,
) -> bool {
    gnome_proxy_matches(
        mode,
        http_host,
        http_port,
        https_host,
        https_port,
        autoconfig_url,
        endpoint,
        settings,
    )
}

fn unquote_gsettings_string(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('\'') && trimmed.ends_with('\''))
            || (trimmed.starts_with('"') && trimmed.ends_with('"')))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

fn normalize_gsettings_port(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("int32 ")
        .or_else(|| trimmed.strip_prefix("uint32 "))
        .unwrap_or(trimmed)
        .trim();
    stripped
        .parse::<u16>()
        .map(|p| p.to_string())
        .unwrap_or_else(|_| "0".to_string())
}

/// Snapshot of pre-existing GNOME / Cinnamon / MATE / XFCE `gsettings` proxy state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GsettingsProxySnapshot {
    pub schema_prefix: String,
    pub mode: Option<String>,
    pub autoconfig_url: Option<String>,
    pub ignore_hosts: Option<String>,
    pub http_host: Option<String>,
    pub http_port: Option<String>,
    pub https_host: Option<String>,
    pub https_port: Option<String>,
    pub socks_host: Option<String>,
    pub socks_port: Option<String>,
}

/// Snapshot of pre-existing KDE Plasma `kioslaverc` proxy state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdeProxySnapshot {
    pub proxy_type: Option<String>,
    pub http_proxy: Option<String>,
    pub https_proxy: Option<String>,
    pub socks_proxy: Option<String>,
    pub no_proxy_for: Option<String>,
    pub reversed_exception: Option<String>,
    pub pac_script: Option<String>,
}

/// Snapshot of pre-existing XFCE `xfconf-query` proxy state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XfconfProxySnapshot {
    pub mode: Option<String>,
    pub autoconfig_url: Option<String>,
    pub ignore_hosts: Option<String>,
    pub http_host: Option<String>,
    pub http_port: Option<String>,
    pub https_host: Option<String>,
    pub https_port: Option<String>,
    pub socks_host: Option<String>,
    pub socks_port: Option<String>,
}

/// Saved original Linux system proxy configuration captured before Billow enables
/// takeover so disabling restores the user's prior setup faithfully (R6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinuxProxySnapshot {
    Gsettings(GsettingsProxySnapshot),
    Kde(KdeProxySnapshot),
    Xfconf(XfconfProxySnapshot),
}

/// Low-level command seam for Linux proxy backends, enabling deterministic unit
/// tests across GNOME, Cinnamon, MATE, XFCE, and KDE on every OS.
#[allow(dead_code)]
pub(crate) trait LinuxProxyDriver {
    fn gsettings_get(&self, schema: &str, key: &str) -> Option<String>;
    fn gsettings_set(&self, schema: &str, key: &str, value: &str) -> Result<(), String>;
    fn kde_read(&self, key: &str) -> Option<String>;
    fn kde_write(&self, key: &str, value: &str) -> Result<(), String>;
    fn kde_notify(&self);
    fn xfconf_get(&self, property: &str) -> Option<String>;
    fn xfconf_set_string(&self, property: &str, value: &str) -> Result<(), String>;
    fn xfconf_set_int(&self, property: &str, value: &str) -> Result<(), String>;
    fn xfconf_reset(&self, property: &str) -> Result<(), String>;
}

const XFCONF_PROXY_PROPS: [&str; 9] = [
    "/proxy/mode",
    "/proxy/autoconfig-url",
    "/proxy/ignore-hosts",
    "/proxy/http-host",
    "/proxy/http-port",
    "/proxy/https-host",
    "/proxy/https-port",
    "/proxy/socks-host",
    "/proxy/socks-port",
];

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinuxProxyOwnership {
    /// OS proxy does not point at Billow at all.
    None,
    /// All non-empty configured protocols (or active PAC URL) point at Billow.
    Full,
    /// At least one protocol still points at Billow, while at least one other
    /// protocol was externally overwritten to a different non-empty endpoint.
    Partial,
}

#[allow(dead_code)]
struct ProtocolOwnership {
    http_ours: bool,
    https_ours: bool,
    socks_ours: bool,
    any_other: bool,
}

#[allow(dead_code)]
fn inspect_gsettings_manual(
    driver: &dyn LinuxProxyDriver,
    schema_prefix: &str,
    endpoint: &ProxyEndpoint,
) -> ProtocolOwnership {
    let port_str = endpoint.port.to_string();
    let inspect_proto = |proto: &str| -> (bool, bool) {
        let schema = format!("{schema_prefix}.{proto}");
        let host = driver
            .gsettings_get(&schema, "host")
            .map(|s| unquote_gsettings_string(&s))
            .unwrap_or_default();
        let port = driver
            .gsettings_get(&schema, "port")
            .map(|s| normalize_gsettings_port(&s))
            .unwrap_or_default();
        let is_ours = host == endpoint.host && port == port_str;
        let is_other = !is_ours && !host.is_empty() && port != "0";
        (is_ours, is_other)
    };
    let (http_ours, http_other) = inspect_proto("http");
    let (https_ours, https_other) = inspect_proto("https");
    let (socks_ours, socks_other) = inspect_proto("socks");
    ProtocolOwnership {
        http_ours,
        https_ours,
        socks_ours,
        any_other: http_other || https_other || socks_other,
    }
}

#[allow(dead_code)]
fn gsettings_ownership(
    driver: &dyn LinuxProxyDriver,
    schema_prefix: &str,
    endpoint: &ProxyEndpoint,
) -> LinuxProxyOwnership {
    let mode = driver
        .gsettings_get(schema_prefix, "mode")
        .map(|s| unquote_gsettings_string(&s));
    if mode.as_deref() == Some("auto") {
        return if driver
            .gsettings_get(schema_prefix, "autoconfig-url")
            .is_some_and(|url| is_billow_pac_url(&unquote_gsettings_string(&url)))
        {
            LinuxProxyOwnership::Full
        } else {
            LinuxProxyOwnership::None
        };
    }
    if mode.as_deref() != Some("manual") {
        return LinuxProxyOwnership::None;
    }
    let info = inspect_gsettings_manual(driver, schema_prefix, endpoint);
    let any_ours = info.http_ours || info.https_ours || info.socks_ours;
    if !any_ours {
        LinuxProxyOwnership::None
    } else if info.any_other {
        LinuxProxyOwnership::Partial
    } else {
        LinuxProxyOwnership::Full
    }
}

#[allow(dead_code)]
fn capture_gsettings_snapshot(
    driver: &dyn LinuxProxyDriver,
    schema_prefix: &str,
    endpoint: &ProxyEndpoint,
) -> Option<GsettingsProxySnapshot> {
    if gsettings_points_at_billow(driver, schema_prefix, endpoint) {
        return None;
    }
    let mode = driver.gsettings_get(schema_prefix, "mode");
    let autoconfig_url = driver.gsettings_get(schema_prefix, "autoconfig-url");
    if autoconfig_url
        .as_deref()
        .is_some_and(|url| is_billow_pac_url(&unquote_gsettings_string(url)))
    {
        return None;
    }
    let http = format!("{schema_prefix}.http");
    let https = format!("{schema_prefix}.https");
    let socks = format!("{schema_prefix}.socks");
    Some(GsettingsProxySnapshot {
        schema_prefix: schema_prefix.to_string(),
        mode,
        autoconfig_url,
        ignore_hosts: driver.gsettings_get(schema_prefix, "ignore-hosts"),
        http_host: driver.gsettings_get(&http, "host"),
        http_port: driver.gsettings_get(&http, "port"),
        https_host: driver.gsettings_get(&https, "host"),
        https_port: driver.gsettings_get(&https, "port"),
        socks_host: driver.gsettings_get(&socks, "host"),
        socks_port: driver.gsettings_get(&socks, "port"),
    })
}

#[allow(dead_code)]
fn restore_gsettings_snapshot(
    driver: &dyn LinuxProxyDriver,
    snap: &GsettingsProxySnapshot,
) -> Result<(), String> {
    let root = snap.schema_prefix.as_str();
    let http = format!("{root}.http");
    let https = format!("{root}.https");
    let socks = format!("{root}.socks");

    let mode = snap
        .mode
        .as_deref()
        .map(unquote_gsettings_string)
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| "none".to_string());
    driver.gsettings_set(root, "mode", &mode)?;
    if let Some(ref url) = snap.autoconfig_url {
        let _ = driver.gsettings_set(root, "autoconfig-url", &unquote_gsettings_string(url));
    }
    if let Some(ref ignore) = snap.ignore_hosts {
        let _ = driver.gsettings_set(root, "ignore-hosts", ignore.trim());
    }
    for (schema, host, port) in [
        (&http, &snap.http_host, &snap.http_port),
        (&https, &snap.https_host, &snap.https_port),
        (&socks, &snap.socks_host, &snap.socks_port),
    ] {
        if let Some(h) = host {
            let _ = driver.gsettings_set(schema, "host", &unquote_gsettings_string(h));
        }
        if let Some(p) = port {
            let _ = driver.gsettings_set(schema, "port", &normalize_gsettings_port(p));
        }
    }
    Ok(())
}

#[allow(dead_code)]
fn gsettings_points_at_billow(
    driver: &dyn LinuxProxyDriver,
    schema_prefix: &str,
    endpoint: &ProxyEndpoint,
) -> bool {
    gsettings_ownership(driver, schema_prefix, endpoint) != LinuxProxyOwnership::None
}

#[allow(dead_code)]
fn inspect_kde_manual(
    driver: &dyn LinuxProxyDriver,
    endpoint: &ProxyEndpoint,
) -> ProtocolOwnership {
    let inspect_key = |key: &str| -> (bool, bool) {
        let raw = driver.kde_read(key);
        let parsed = raw.as_deref().and_then(parse_kde_proxy_endpoint);
        let is_ours = parsed.as_ref() == Some(endpoint);
        let is_other =
            !is_ours && (parsed.is_some() || raw.as_deref().is_some_and(|v| !v.trim().is_empty()));
        (is_ours, is_other)
    };
    let (http_ours, http_other) = inspect_key("httpProxy");
    let (https_ours, https_other) = inspect_key("httpsProxy");
    let (socks_ours, socks_other) = inspect_key("socksProxy");
    ProtocolOwnership {
        http_ours,
        https_ours,
        socks_ours,
        any_other: http_other || https_other || socks_other,
    }
}

#[allow(dead_code)]
fn kde_ownership(
    driver: &dyn LinuxProxyDriver,
    endpoint: &ProxyEndpoint,
) -> LinuxProxyOwnership {
    match driver.kde_read("ProxyType").as_deref().map(str::trim) {
        Some("1") => {
            let info = inspect_kde_manual(driver, endpoint);
            let any_ours = info.http_ours || info.https_ours || info.socks_ours;
            if !any_ours {
                LinuxProxyOwnership::None
            } else if info.any_other {
                LinuxProxyOwnership::Partial
            } else {
                LinuxProxyOwnership::Full
            }
        }
        Some("2") => {
            if driver
                .kde_read("Proxy Config Script")
                .is_some_and(|url| is_billow_pac_url(&url))
            {
                LinuxProxyOwnership::Full
            } else {
                LinuxProxyOwnership::None
            }
        }
        _ => LinuxProxyOwnership::None,
    }
}

#[allow(dead_code)]
fn capture_kde_snapshot(
    driver: &dyn LinuxProxyDriver,
    endpoint: &ProxyEndpoint,
) -> Option<KdeProxySnapshot> {
    if kde_points_at_billow(driver, endpoint) {
        return None;
    }
    let pac_script = driver.kde_read("Proxy Config Script");
    if pac_script.as_deref().is_some_and(is_billow_pac_url) {
        return None;
    }
    Some(KdeProxySnapshot {
        proxy_type: driver.kde_read("ProxyType"),
        http_proxy: driver.kde_read("httpProxy"),
        https_proxy: driver.kde_read("httpsProxy"),
        socks_proxy: driver.kde_read("socksProxy"),
        no_proxy_for: driver.kde_read("NoProxyFor"),
        reversed_exception: driver.kde_read("ReversedException"),
        pac_script,
    })
}

#[allow(dead_code)]
fn restore_kde_snapshot(
    driver: &dyn LinuxProxyDriver,
    snap: &KdeProxySnapshot,
) -> Result<(), String> {
    let proxy_type = snap
        .proxy_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("0");
    driver.kde_write("ProxyType", proxy_type)?;
    driver.kde_write("httpProxy", snap.http_proxy.as_deref().unwrap_or(""))?;
    driver.kde_write("httpsProxy", snap.https_proxy.as_deref().unwrap_or(""))?;
    let _ = driver.kde_write("socksProxy", snap.socks_proxy.as_deref().unwrap_or(""));
    let _ = driver.kde_write("NoProxyFor", snap.no_proxy_for.as_deref().unwrap_or(""));
    let _ = driver.kde_write(
        "ReversedException",
        snap.reversed_exception.as_deref().unwrap_or("false"),
    );
    let _ = driver.kde_write(
        "Proxy Config Script",
        snap.pac_script.as_deref().unwrap_or(""),
    );
    driver.kde_notify();
    Ok(())
}

#[allow(dead_code)]
fn kde_points_at_billow(driver: &dyn LinuxProxyDriver, endpoint: &ProxyEndpoint) -> bool {
    kde_ownership(driver, endpoint) != LinuxProxyOwnership::None
}

#[allow(dead_code)]
fn inspect_xfconf_manual(
    driver: &dyn LinuxProxyDriver,
    endpoint: &ProxyEndpoint,
) -> ProtocolOwnership {
    let port_str = endpoint.port.to_string();
    let inspect_proto = |host_key: &str, port_key: &str| -> (bool, bool) {
        let host = driver
            .xfconf_get(host_key)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let port = driver
            .xfconf_get(port_key)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let is_ours = host == endpoint.host && port == port_str;
        let is_other = !is_ours && !host.is_empty() && port != "0";
        (is_ours, is_other)
    };
    let (http_ours, http_other) = inspect_proto("/proxy/http-host", "/proxy/http-port");
    let (https_ours, https_other) = inspect_proto("/proxy/https-host", "/proxy/https-port");
    let (socks_ours, socks_other) = inspect_proto("/proxy/socks-host", "/proxy/socks-port");
    ProtocolOwnership {
        http_ours,
        https_ours,
        socks_ours,
        any_other: http_other || https_other || socks_other,
    }
}

#[allow(dead_code)]
fn xfconf_ownership(
    driver: &dyn LinuxProxyDriver,
    endpoint: &ProxyEndpoint,
) -> LinuxProxyOwnership {
    let mode = driver.xfconf_get("/proxy/mode");
    if mode.as_deref().map(str::trim) == Some("auto") {
        return if driver
            .xfconf_get("/proxy/autoconfig-url")
            .is_some_and(|url| is_billow_pac_url(&url))
        {
            LinuxProxyOwnership::Full
        } else {
            LinuxProxyOwnership::None
        };
    }
    if mode.as_deref().map(str::trim) != Some("manual") {
        return LinuxProxyOwnership::None;
    }
    let info = inspect_xfconf_manual(driver, endpoint);
    let any_ours = info.http_ours || info.https_ours || info.socks_ours;
    if !any_ours {
        LinuxProxyOwnership::None
    } else if info.any_other {
        LinuxProxyOwnership::Partial
    } else {
        LinuxProxyOwnership::Full
    }
}

#[allow(dead_code)]
fn capture_xfconf_snapshot(
    driver: &dyn LinuxProxyDriver,
    endpoint: &ProxyEndpoint,
) -> Option<XfconfProxySnapshot> {
    if xfconf_points_at_billow(driver, endpoint) {
        return None;
    }
    let autoconfig_url = driver.xfconf_get("/proxy/autoconfig-url");
    if autoconfig_url.as_deref().is_some_and(is_billow_pac_url) {
        return None;
    }
    Some(XfconfProxySnapshot {
        mode: driver.xfconf_get("/proxy/mode"),
        autoconfig_url,
        ignore_hosts: driver.xfconf_get("/proxy/ignore-hosts"),
        http_host: driver.xfconf_get("/proxy/http-host"),
        http_port: driver.xfconf_get("/proxy/http-port"),
        https_host: driver.xfconf_get("/proxy/https-host"),
        https_port: driver.xfconf_get("/proxy/https-port"),
        socks_host: driver.xfconf_get("/proxy/socks-host"),
        socks_port: driver.xfconf_get("/proxy/socks-port"),
    })
}

#[allow(dead_code)]
fn restore_xfconf_snapshot(
    driver: &dyn LinuxProxyDriver,
    snap: &XfconfProxySnapshot,
) -> Result<(), String> {
    let str_props = [
        ("/proxy/mode", &snap.mode),
        ("/proxy/autoconfig-url", &snap.autoconfig_url),
        ("/proxy/ignore-hosts", &snap.ignore_hosts),
        ("/proxy/http-host", &snap.http_host),
        ("/proxy/https-host", &snap.https_host),
        ("/proxy/socks-host", &snap.socks_host),
    ];
    for (prop, val) in str_props {
        match val {
            Some(v) => driver.xfconf_set_string(prop, v)?,
            None => {
                let _ = driver.xfconf_reset(prop);
            }
        }
    }
    let int_props = [
        ("/proxy/http-port", &snap.http_port),
        ("/proxy/https-port", &snap.https_port),
        ("/proxy/socks-port", &snap.socks_port),
    ];
    for (prop, val) in int_props {
        match val {
            Some(v) => driver.xfconf_set_int(prop, v)?,
            None => {
                let _ = driver.xfconf_reset(prop);
            }
        }
    }
    Ok(())
}

#[allow(dead_code)]
fn xfconf_points_at_billow(driver: &dyn LinuxProxyDriver, endpoint: &ProxyEndpoint) -> bool {
    xfconf_ownership(driver, endpoint) != LinuxProxyOwnership::None
}

/// Applies Linux system proxy settings using `kind` and `driver`, saving the
/// pre-enable proxy snapshot once into `snapshot` so `linux_clear_with_driver`
/// can restore the original proxy accurately.
#[allow(dead_code)]
pub(crate) fn linux_set_with_driver(
    kind: LinuxBackendKind,
    driver: &dyn LinuxProxyDriver,
    snapshot: &mut Option<LinuxProxySnapshot>,
    endpoint: &ProxyEndpoint,
    settings: &SystemProxySettings,
    pac_url: Option<&str>,
) -> Result<(), String> {
    if let Some(schema_prefix) = kind.gsettings_schema_prefix() {
        let captured_now = if snapshot.is_none() {
            if let Some(snap) = capture_gsettings_snapshot(driver, schema_prefix, endpoint) {
                *snapshot = Some(LinuxProxySnapshot::Gsettings(snap));
                true
            } else {
                false
            }
        } else {
            false
        };

        let result = if settings.mode == "pac" {
            let pac = pac_url.ok_or_else(|| "缺少 PAC 地址".to_string())?;
            driver
                .gsettings_set(schema_prefix, "autoconfig-url", pac)
                .and_then(|_| driver.gsettings_set(schema_prefix, "mode", "auto"))
        } else {
            let port = endpoint.port.to_string();
            let http_schema = format!("{schema_prefix}.http");
            let https_schema = format!("{schema_prefix}.https");
            let socks_schema = format!("{schema_prefix}.socks");
            let bypass_items: Vec<String> = settings
                .bypass
                .iter()
                .filter(|item| item.as_str() != "<local>")
                .map(|item| format!("'{}'", item.replace('\'', "")))
                .collect();
            let variant = format!("[{}]", bypass_items.join(", "));
            driver
                .gsettings_set(schema_prefix, "mode", "manual")
                .and_then(|_| driver.gsettings_set(&http_schema, "host", &endpoint.host))
                .and_then(|_| driver.gsettings_set(&http_schema, "port", &port))
                .and_then(|_| driver.gsettings_set(&https_schema, "host", &endpoint.host))
                .and_then(|_| driver.gsettings_set(&https_schema, "port", &port))
                .map(|_| {
                    let _ = driver.gsettings_set(&socks_schema, "host", &endpoint.host);
                    let _ = driver.gsettings_set(&socks_schema, "port", &port);
                    let _ = driver.gsettings_set(schema_prefix, "ignore-hosts", &variant);
                })
        };

        if result.is_err() && captured_now {
            if let Some(LinuxProxySnapshot::Gsettings(snap)) = snapshot.take() {
                let _ = restore_gsettings_snapshot(driver, &snap);
            }
        }
        return result;
    }

    match kind {
        LinuxBackendKind::Kde => {
            let captured_now = if snapshot.is_none() {
                if let Some(snap) = capture_kde_snapshot(driver, endpoint) {
                    *snapshot = Some(LinuxProxySnapshot::Kde(snap));
                    true
                } else {
                    false
                }
            } else {
                false
            };

            let result = if settings.mode == "pac" {
                let pac = pac_url.ok_or_else(|| "缺少 PAC 地址".to_string())?;
                driver
                    .kde_write("ProxyType", "2")
                    .and_then(|_| driver.kde_write("Proxy Config Script", pac))
            } else {
                let http = format_kde_proxy_url("http", endpoint);
                let socks = format_kde_proxy_url("socks", endpoint);
                let bypass: Vec<&str> = settings
                    .bypass
                    .iter()
                    .map(String::as_str)
                    .filter(|item| *item != "<local>")
                    .collect();
                driver
                    .kde_write("ProxyType", "1")
                    .and_then(|_| driver.kde_write("httpProxy", &http))
                    .and_then(|_| driver.kde_write("httpsProxy", &http))
                    .map(|_| {
                        let _ = driver.kde_write("socksProxy", &socks);
                        let _ = driver.kde_write("NoProxyFor", &bypass.join(","));
                        let _ = driver.kde_write("ReversedException", "false");
                    })
            };

            if result.is_ok() {
                driver.kde_notify();
            } else if captured_now {
                if let Some(LinuxProxySnapshot::Kde(snap)) = snapshot.take() {
                    let _ = restore_kde_snapshot(driver, &snap);
                }
            }
            result
        }
        LinuxBackendKind::XfceXfconf => {
            let captured_now = if snapshot.is_none() {
                if let Some(snap) = capture_xfconf_snapshot(driver, endpoint) {
                    *snapshot = Some(LinuxProxySnapshot::Xfconf(snap));
                    true
                } else {
                    false
                }
            } else {
                false
            };

            let result = if settings.mode == "pac" {
                let pac = pac_url.ok_or_else(|| "缺少 PAC 地址".to_string())?;
                driver
                    .xfconf_set_string("/proxy/autoconfig-url", pac)
                    .and_then(|_| driver.xfconf_set_string("/proxy/mode", "auto"))
            } else {
                let port = endpoint.port.to_string();
                let bypass: Vec<&str> = settings
                    .bypass
                    .iter()
                    .map(String::as_str)
                    .filter(|item| *item != "<local>")
                    .collect();
                driver
                    .xfconf_set_string("/proxy/mode", "manual")
                    .and_then(|_| driver.xfconf_set_string("/proxy/http-host", &endpoint.host))
                    .and_then(|_| driver.xfconf_set_int("/proxy/http-port", &port))
                    .and_then(|_| driver.xfconf_set_string("/proxy/https-host", &endpoint.host))
                    .and_then(|_| driver.xfconf_set_int("/proxy/https-port", &port))
                    .map(|_| {
                        let _ = driver.xfconf_set_string("/proxy/socks-host", &endpoint.host);
                        let _ = driver.xfconf_set_int("/proxy/socks-port", &port);
                        let _ = driver.xfconf_set_string("/proxy/ignore-hosts", &bypass.join(","));
                    })
            };

            if result.is_err() && captured_now {
                if let Some(LinuxProxySnapshot::Xfconf(snap)) = snapshot.take() {
                    let _ = restore_xfconf_snapshot(driver, &snap);
                }
            }
            result
        }
        _ => unreachable!("handled by gsettings_schema_prefix"),
    }
}

/// Restores the saved pre-enable snapshot when all non-empty OS proxy protocols
/// still point at Billow; clears only Billow's keys when external tools overwrote
/// other protocols; falls back to resetting Billow's keys when no snapshot was
/// recorded; leaves unrelated proxies untouched.
#[allow(dead_code)]
pub(crate) fn linux_clear_with_driver(
    kind: LinuxBackendKind,
    driver: &dyn LinuxProxyDriver,
    snapshot: &mut Option<LinuxProxySnapshot>,
    endpoint: &ProxyEndpoint,
) -> Result<(), String> {
    if let Some(schema_prefix) = kind.gsettings_schema_prefix() {
        match gsettings_ownership(driver, schema_prefix, endpoint) {
            LinuxProxyOwnership::None => {
                *snapshot = None;
                return Ok(());
            }
            LinuxProxyOwnership::Full => {
                if let Some(LinuxProxySnapshot::Gsettings(snap)) = snapshot.take() {
                    if snap.schema_prefix == schema_prefix {
                        return restore_gsettings_snapshot(driver, &snap);
                    }
                }
                let mode = driver
                    .gsettings_get(schema_prefix, "mode")
                    .map(|s| unquote_gsettings_string(&s));
                if mode.as_deref() == Some("auto") {
                    let _ = driver.gsettings_set(schema_prefix, "autoconfig-url", "");
                    driver.gsettings_set(schema_prefix, "mode", "none")?;
                    return Ok(());
                }
                let info = inspect_gsettings_manual(driver, schema_prefix, endpoint);
                if info.http_ours {
                    driver.gsettings_set(&format!("{schema_prefix}.http"), "host", "")?;
                }
                if info.https_ours {
                    driver.gsettings_set(&format!("{schema_prefix}.https"), "host", "")?;
                }
                if info.socks_ours {
                    let _ = driver.gsettings_set(&format!("{schema_prefix}.socks"), "host", "");
                }
                driver.gsettings_set(schema_prefix, "mode", "none")?;
                return Ok(());
            }
            LinuxProxyOwnership::Partial => {
                *snapshot = None;
                let info = inspect_gsettings_manual(driver, schema_prefix, endpoint);
                if info.http_ours {
                    driver.gsettings_set(&format!("{schema_prefix}.http"), "host", "")?;
                }
                if info.https_ours {
                    driver.gsettings_set(&format!("{schema_prefix}.https"), "host", "")?;
                }
                if info.socks_ours {
                    let _ = driver.gsettings_set(&format!("{schema_prefix}.socks"), "host", "");
                }
                return Ok(());
            }
        }
    }

    match kind {
        LinuxBackendKind::Kde => {
            match kde_ownership(driver, endpoint) {
                LinuxProxyOwnership::None => {
                    *snapshot = None;
                    return Ok(());
                }
                LinuxProxyOwnership::Full => {
                    if let Some(LinuxProxySnapshot::Kde(snap)) = snapshot.take() {
                        return restore_kde_snapshot(driver, &snap);
                    }
                    let proxy_type = driver.kde_read("ProxyType");
                    if proxy_type.as_deref().map(str::trim) == Some("2") {
                        let _ = driver.kde_write("Proxy Config Script", "");
                        driver.kde_write("ProxyType", "0")?;
                        driver.kde_notify();
                        return Ok(());
                    }
                    let info = inspect_kde_manual(driver, endpoint);
                    if info.http_ours {
                        driver.kde_write("httpProxy", "")?;
                    }
                    if info.https_ours {
                        driver.kde_write("httpsProxy", "")?;
                    }
                    if info.socks_ours {
                        let _ = driver.kde_write("socksProxy", "");
                    }
                    driver.kde_write("ProxyType", "0")?;
                    driver.kde_notify();
                    Ok(())
                }
                LinuxProxyOwnership::Partial => {
                    *snapshot = None;
                    let info = inspect_kde_manual(driver, endpoint);
                    let mut changed = false;
                    if info.http_ours {
                        driver.kde_write("httpProxy", "")?;
                        changed = true;
                    }
                    if info.https_ours {
                        driver.kde_write("httpsProxy", "")?;
                        changed = true;
                    }
                    if info.socks_ours {
                        let _ = driver.kde_write("socksProxy", "");
                        changed = true;
                    }
                    if changed {
                        driver.kde_notify();
                    }
                    Ok(())
                }
            }
        }
        LinuxBackendKind::XfceXfconf => {
            match xfconf_ownership(driver, endpoint) {
                LinuxProxyOwnership::None => {
                    *snapshot = None;
                    Ok(())
                }
                LinuxProxyOwnership::Full => {
                    if let Some(LinuxProxySnapshot::Xfconf(snap)) = snapshot.take() {
                        return restore_xfconf_snapshot(driver, &snap);
                    }
                    for prop in XFCONF_PROXY_PROPS {
                        let _ = driver.xfconf_reset(prop);
                    }
                    let _ = driver.xfconf_set_string("/proxy/mode", "none");
                    Ok(())
                }
                LinuxProxyOwnership::Partial => {
                    *snapshot = None;
                    let info = inspect_xfconf_manual(driver, endpoint);
                    if info.http_ours {
                        let _ = driver.xfconf_reset("/proxy/http-host");
                        let _ = driver.xfconf_reset("/proxy/http-port");
                    }
                    if info.https_ours {
                        let _ = driver.xfconf_reset("/proxy/https-host");
                        let _ = driver.xfconf_reset("/proxy/https-port");
                    }
                    if info.socks_ours {
                        let _ = driver.xfconf_reset("/proxy/socks-host");
                        let _ = driver.xfconf_reset("/proxy/socks-port");
                    }
                    Ok(())
                }
            }
        }
        _ => unreachable!("handled by gsettings_schema_prefix"),
    }
}

#[allow(dead_code)]
pub(crate) fn linux_matches_with_driver(
    kind: LinuxBackendKind,
    driver: &dyn LinuxProxyDriver,
    endpoint: &ProxyEndpoint,
    settings: &SystemProxySettings,
) -> bool {
    if let Some(schema_prefix) = kind.gsettings_schema_prefix() {
        let mode = driver.gsettings_get(schema_prefix, "mode");
        let http_host = driver.gsettings_get(&format!("{schema_prefix}.http"), "host");
        let http_port = driver.gsettings_get(&format!("{schema_prefix}.http"), "port");
        let https_host = driver.gsettings_get(&format!("{schema_prefix}.https"), "host");
        let https_port = driver.gsettings_get(&format!("{schema_prefix}.https"), "port");
        let auto_url = driver.gsettings_get(schema_prefix, "autoconfig-url");
        return gnome_proxy_matches(
            mode.as_deref(),
            http_host.as_deref(),
            http_port.as_deref(),
            https_host.as_deref(),
            https_port.as_deref(),
            auto_url.as_deref(),
            endpoint,
            settings,
        );
    }
    match kind {
        LinuxBackendKind::Kde => {
            let proxy_type = driver.kde_read("ProxyType");
            let http = driver.kde_read("httpProxy");
            let https = driver.kde_read("httpsProxy");
            let pac = driver.kde_read("Proxy Config Script");
            kde_proxy_matches(
                proxy_type.as_deref(),
                http.as_deref(),
                https.as_deref(),
                pac.as_deref(),
                endpoint,
                settings,
            )
        }
        LinuxBackendKind::XfceXfconf => {
            let mode = driver.xfconf_get("/proxy/mode");
            let http_host = driver.xfconf_get("/proxy/http-host");
            let http_port = driver.xfconf_get("/proxy/http-port");
            let https_host = driver.xfconf_get("/proxy/https-host");
            let https_port = driver.xfconf_get("/proxy/https-port");
            let auto_url = driver.xfconf_get("/proxy/autoconfig-url");
            xfconf_proxy_matches(
                mode.as_deref(),
                http_host.as_deref(),
                http_port.as_deref(),
                https_host.as_deref(),
                https_port.as_deref(),
                auto_url.as_deref(),
                endpoint,
                settings,
            )
        }
        _ => unreachable!("handled by gsettings_schema_prefix"),
    }
}

mod host_proxy {
    use super::{ProxyEndpoint, SystemProxySettings};

    pub fn set(endpoint: &ProxyEndpoint, settings: &SystemProxySettings) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            return macos::set(endpoint, settings);
        }
        #[cfg(target_os = "windows")]
        {
            return windows::set(endpoint, settings);
        }
        #[cfg(all(target_os = "linux", not(target_os = "android")))]
        {
            return linux::set(endpoint, settings);
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "windows",
            all(target_os = "linux", not(target_os = "android"))
        )))]
        {
            let _ = (endpoint, settings);
            Err("系统代理不可用".to_string())
        }
    }

    pub fn clear_if_matches(endpoint: &ProxyEndpoint) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            return macos::clear_if_matches(endpoint);
        }
        #[cfg(target_os = "windows")]
        {
            return windows::clear_if_matches(endpoint);
        }
        #[cfg(all(target_os = "linux", not(target_os = "android")))]
        {
            return linux::clear_if_matches(endpoint);
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "windows",
            all(target_os = "linux", not(target_os = "android"))
        )))]
        {
            let _ = endpoint;
            Ok(())
        }
    }

    pub fn matches(
        endpoint: &ProxyEndpoint,
        settings: &SystemProxySettings,
    ) -> Result<bool, String> {
        #[cfg(target_os = "macos")]
        {
            return macos::matches(endpoint, settings);
        }
        #[cfg(target_os = "windows")]
        {
            return windows::matches(endpoint, settings);
        }
        #[cfg(all(target_os = "linux", not(target_os = "android")))]
        {
            return linux::matches(endpoint, settings);
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "windows",
            all(target_os = "linux", not(target_os = "android"))
        )))]
        {
            let _ = (endpoint, settings);
            Ok(true)
        }
    }

    #[cfg(target_os = "macos")]
    mod macos {
        use std::process::Command;

        use super::super::{
            ProxyEndpoint, SystemProxySettings, ensure_pac_server, is_billow_pac_url,
            parse_macos_autoproxy, parse_macos_proxy, parse_network_services,
        };

        pub fn set(endpoint: &ProxyEndpoint, settings: &SystemProxySettings) -> Result<(), String> {
            let services = services()?;
            if settings.mode == "pac" {
                let pac_url = ensure_pac_server(&endpoint.host, endpoint.port, &settings.pac_script)?;
                for service in &services {
                    let _ = run(&["-setwebproxystate", service, "off"]);
                    let _ = run(&["-setsecurewebproxystate", service, "off"]);
                    let _ = run(&["-setsocksfirewallproxystate", service, "off"]);
                    run(&["-setautoproxyurl", service, &pac_url])?;
                    run(&["-setautoproxystate", service, "on"])?;
                    if parse_macos_autoproxy(&run_text(&["-getautoproxyurl", service])?).as_deref() != Some(&pac_url) {
                        return Err(format!("系统代理没有生效：{service} 的 PAC 设置与预期不符"));
                    }
                }
                return Ok(());
            }
            let bypass: Vec<&str> = settings
                .bypass
                .iter()
                .map(String::as_str)
                .filter(|entry| *entry != "<local>")
                .collect();
            for service in &services {
                let _ = run(&["-setautoproxystate", service, "off"]);
                enable_manual_proxy(service, endpoint, &mut run_text)?;
                if bypass.is_empty() {
                    let _ = run(&["-setproxybypassdomains", service, "Empty"]);
                } else {
                    let mut args = vec!["-setproxybypassdomains", service.as_str()];
                    args.extend_from_slice(&bypass);
                    let _ = run(&args);
                }
            }
            Ok(())
        }

        fn enable_manual_proxy(
            service: &str,
            endpoint: &ProxyEndpoint,
            run: &mut impl FnMut(&[&str]) -> Result<String, String>,
        ) -> Result<(), String> {
            let port = endpoint.port.to_string();
            for (set, state, get) in [
                ("-setwebproxy", "-setwebproxystate", "-getwebproxy"),
                ("-setsecurewebproxy", "-setsecurewebproxystate", "-getsecurewebproxy"),
                ("-setsocksfirewallproxy", "-setsocksfirewallproxystate", "-getsocksfirewallproxy"),
            ] {
                // The final `off` disables proxy authentication, not the proxy itself.
                run(&[set, service, &endpoint.host, &port, "off"])?;
                run(&[state, service, "on"])?;
                if parse_macos_proxy(&run(&[get, service])?).as_ref() != Some(endpoint) {
                    return Err(format!("系统代理没有生效：{service} 的 {get} 设置与预期不符"));
                }
            }
            Ok(())
        }

        #[cfg(test)]
        mod tests {
            use super::*;

            #[test]
            #[ignore = "requires BILLOW_TEST_PROXY_SERVICE; temporarily changes that macOS service's proxy"]
            fn macos_real_system_proxy_roundtrip() {
                let service = std::env::var("BILLOW_TEST_PROXY_SERVICE").expect("BILLOW_TEST_PROXY_SERVICE");
                struct Restore(Vec<Vec<String>>);
                impl Drop for Restore {
                    fn drop(&mut self) {
                        for args in &self.0 {
                            let _ = run(&args.iter().map(String::as_str).collect::<Vec<_>>());
                        }
                    }
                }
                let mut restore = Restore(Vec::new());
                for (set, state, get) in [
                    ("-setwebproxy", "-setwebproxystate", "-getwebproxy"),
                    ("-setsecurewebproxy", "-setsecurewebproxystate", "-getsecurewebproxy"),
                    ("-setsocksfirewallproxy", "-setsocksfirewallproxystate", "-getsocksfirewallproxy"),
                ] {
                    let text = run_text(&[get, &service]).unwrap();
                    let field = |key: &str| text.lines().find_map(|line| line.strip_prefix(key)).unwrap_or("").trim().to_string();
                    assert_eq!(field("Authenticated Proxy Enabled:"), "0", "do not overwrite authenticated proxy settings");
                    let host = field("Server:");
                    let port = field("Port:");
                    assert!(!host.is_empty() && host != "(null)" && port.parse::<u16>().is_ok_and(|p| p > 0), "smoke test requires a restorable endpoint");
                    restore.0.push(vec![set.into(), service.clone(), host, port, "off".into()]);
                    restore.0.push(vec![state.into(), service.clone(), if field("Enabled:") == "Yes" { "on" } else { "off" }.into()]);
                }
                let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
                let endpoint = ProxyEndpoint { host: "127.0.0.1".into(), port: listener.local_addr().unwrap().port() };
                enable_manual_proxy(&service, &endpoint, &mut run_text).unwrap();
                for get in ["-getwebproxy", "-getsecurewebproxy", "-getsocksfirewallproxy"] {
                    assert_eq!(read_service(&service, get).unwrap(), Some(endpoint.clone()));
                }
                drop(restore);
            }

            #[test]
            fn proxy_enable_checks_the_observed_endpoint_and_enabled_state() {
                let endpoint = ProxyEndpoint { host: "127.0.0.1".into(), port: 7890 };
                for observed in [
                    "Enabled: No\nServer: 127.0.0.1\nPort: 7890\n",
                    "Enabled: Yes\nServer: 127.0.0.1\nPort: 7891\n",
                ] {
                    assert!(enable_manual_proxy("Wi-Fi", &endpoint, &mut |_| Ok(observed.into())).is_err());
                }
                let mut enabled = Vec::new();
                enable_manual_proxy("Wi-Fi", &endpoint, &mut |args| {
                    if args.last() == Some(&"on") { enabled.push(args[0].to_string()); }
                    Ok("Enabled: Yes\nServer: 127.0.0.1\nPort: 7890\n".into())
                }).unwrap();
                assert_eq!(enabled, ["-setwebproxystate", "-setsecurewebproxystate", "-setsocksfirewallproxystate"]);
                assert!(enable_manual_proxy("Wi-Fi", &endpoint, &mut |_| Err("permission denied".into())).is_err());
            }
        }

        pub fn clear_if_matches(endpoint: &ProxyEndpoint) -> Result<(), String> {
            for service in services()? {
                if read_service(&service, "-getwebproxy")?.as_ref() == Some(endpoint) {
                    run(&["-setwebproxystate", &service, "off"])?;
                }
                if read_service(&service, "-getsecurewebproxy")?.as_ref() == Some(endpoint) {
                    run(&["-setsecurewebproxystate", &service, "off"])?;
                }
                if let Ok(Some(socks)) = read_service(&service, "-getsocksfirewallproxy") {
                    if &socks == endpoint {
                        let _ = run(&["-setsocksfirewallproxystate", &service, "off"]);
                    }
                }
                if let Ok(auto_text) = run_text(&["-getautoproxyurl", &service]) {
                    if parse_macos_autoproxy(&auto_text).is_some_and(|url| is_billow_pac_url(&url)) {
                        run(&["-setautoproxystate", &service, "off"])?;
                    }
                }
            }
            Ok(())
        }

        pub fn matches(
            endpoint: &ProxyEndpoint,
            settings: &SystemProxySettings,
        ) -> Result<bool, String> {
            let services = services()?;
            if settings.mode == "pac" {
                for service in &services {
                    let auto_text = run_text(&["-getautoproxyurl", service])?;
                    if !parse_macos_autoproxy(&auto_text)
                        .is_some_and(|url| is_billow_pac_url(&url))
                    {
                        return Ok(false);
                    }
                }
                return Ok(true);
            }
            for service in &services {
                if read_service(service, "-getwebproxy")?.as_ref() != Some(endpoint)
                    || read_service(service, "-getsecurewebproxy")?.as_ref() != Some(endpoint)
                {
                    return Ok(false);
                }
            }
            Ok(true)
        }

        fn services() -> Result<Vec<String>, String> {
            let text = run_text(&["-listallnetworkservices"])?;
            let services = parse_network_services(&text);
            if services.is_empty() {
                Err("系统代理没有打开".to_string())
            } else {
                Ok(services)
            }
        }

        fn read_service(service: &str, flag: &str) -> Result<Option<ProxyEndpoint>, String> {
            let text = run_text(&[flag, service])?;
            Ok(parse_macos_proxy(&text))
        }

        fn run(args: &[&str]) -> Result<(), String> {
            let _ = run_text(args)?;
            Ok(())
        }

        fn run_text(args: &[&str]) -> Result<String, String> {
            let output = Command::new("/usr/sbin/networksetup")
                .args(args)
                .output()
                .map_err(|error| format!("无法设置系统代理：{error}"))?;
            if !output.status.success() {
                let detail = format!("{} {}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
                return Err(format!("无法设置系统代理：{}", detail.trim()));
            }
            String::from_utf8(output.stdout).map_err(|_| "系统代理没有打开".to_string())
        }
    }

    #[cfg(target_os = "windows")]
    mod windows {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        use super::super::{
            ProxyEndpoint, SystemProxySettings, ensure_pac_server, is_billow_pac_url,
        };

        const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

        pub fn set(endpoint: &ProxyEndpoint, settings: &SystemProxySettings) -> Result<(), String> {
            if settings.mode == "pac" {
                let pac_url = ensure_pac_server(&endpoint.host, endpoint.port, &settings.pac_script)?;
                reg(&[
                    "add",
                    KEY,
                    "/v",
                    "ProxyEnable",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "0",
                    "/f",
                ])?;
                reg(&[
                    "add",
                    KEY,
                    "/v",
                    "AutoConfigURL",
                    "/t",
                    "REG_SZ",
                    "/d",
                    &pac_url,
                    "/f",
                ])?;
                notify_wininet();
                return Ok(());
            }
            let _ = reg(&["delete", KEY, "/v", "AutoConfigURL", "/f"]);
            let server = format!("{}:{}", endpoint.host, endpoint.port);
            reg(&[
                "add",
                KEY,
                "/v",
                "ProxyServer",
                "/t",
                "REG_SZ",
                "/d",
                &server,
                "/f",
            ])?;
            let override_val = settings.bypass.join(";");
            reg(&[
                "add",
                KEY,
                "/v",
                "ProxyOverride",
                "/t",
                "REG_SZ",
                "/d",
                &override_val,
                "/f",
            ])?;
            reg(&[
                "add",
                KEY,
                "/v",
                "ProxyEnable",
                "/t",
                "REG_DWORD",
                "/d",
                "1",
                "/f",
            ])?;
            notify_wininet();
            Ok(())
        }

        pub fn clear_if_matches(endpoint: &ProxyEndpoint) -> Result<(), String> {
            let server = format!("{}:{}", endpoint.host, endpoint.port);
            let current = reg_query("ProxyServer");
            let mut changed = false;
            if current.as_deref() == Some(server.as_str()) {
                reg(&[
                    "add",
                    KEY,
                    "/v",
                    "ProxyEnable",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "0",
                    "/f",
                ])?;
                changed = true;
            }
            if reg_query("AutoConfigURL").is_some_and(|url| is_billow_pac_url(&url)) {
                let _ = reg(&["delete", KEY, "/v", "AutoConfigURL", "/f"]);
                changed = true;
            }
            if changed {
                notify_wininet();
            }
            Ok(())
        }

        pub fn matches(
            endpoint: &ProxyEndpoint,
            settings: &SystemProxySettings,
        ) -> Result<bool, String> {
            let enable = reg_query("ProxyEnable");
            let server = reg_query("ProxyServer");
            let auto_url = reg_query("AutoConfigURL");
            Ok(super::super::windows_proxy_matches(
                enable.as_deref(),
                server.as_deref(),
                auto_url.as_deref(),
                endpoint,
                settings,
            ))
        }

        fn notify_wininet() {
            use core::ffi::c_void;
            #[link(name = "wininet")]
            unsafe extern "system" {
                fn InternetSetOptionW(
                    hInternet: *mut c_void,
                    dwOption: u32,
                    lpBuffer: *mut c_void,
                    dwBufferLength: u32,
                ) -> i32;
            }
            const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
            const INTERNET_OPTION_REFRESH: u32 = 37;
            unsafe {
                let _ = InternetSetOptionW(
                    std::ptr::null_mut(),
                    INTERNET_OPTION_SETTINGS_CHANGED,
                    std::ptr::null_mut(),
                    0,
                );
                let _ = InternetSetOptionW(
                    std::ptr::null_mut(),
                    INTERNET_OPTION_REFRESH,
                    std::ptr::null_mut(),
                    0,
                );
            }
        }

        fn reg(args: &[&str]) -> Result<(), String> {
            let status = Command::new("reg")
                .creation_flags(0x08000000)
                .args(args)
                .status()
                .map_err(|_| "系统代理没有打开".to_string())?;
            if status.success() {
                Ok(())
            } else {
                Err("系统代理没有打开".to_string())
            }
        }

        fn reg_query(name: &str) -> Option<String> {
            let output = Command::new("reg")
                .creation_flags(0x08000000)
                .args(["query", KEY, "/v", name])
                .output()
                .ok()?;
            let text = String::from_utf8(output.stdout).ok()?;
            for line in text.lines() {
                let mut parts = line.split_whitespace();
                if parts.next() == Some(name) {
                    return parts.nth(1).map(str::to_string);
                }
            }
            None
        }
    }

    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    pub(super) fn linux_probe_tools() -> super::LinuxProxyTools {
        linux::probe_tools()
    }

    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    mod linux {
        use std::path::PathBuf;
        use std::process::Command;
        use std::sync::Mutex;

        use super::super::{
            LinuxBackendKind, LinuxProxyDriver, LinuxProxySnapshot, LinuxProxyTools,
            ProxyEndpoint, SystemProxySettings, detect_linux_desktop_from, ensure_pac_server,
            find_executable, linux_clear_with_driver, linux_matches_with_driver,
            linux_set_with_driver, parse_gsettings_proxy_schemas, resolve_linux_backend_with_tools,
        };

        const XFCONF_CHANNEL: &str = "xfce4-session";

        static LINUX_PROXY_SNAPSHOT: Mutex<Option<LinuxProxySnapshot>> = Mutex::new(None);

        struct OsLinuxProxyDriver {
            gsettings: Option<PathBuf>,
            kde_write: Option<PathBuf>,
            kde_read: Option<PathBuf>,
            xfconf: Option<PathBuf>,
        }

        fn kde_tools() -> Option<(PathBuf, PathBuf)> {
            if let (Some(write), Some(read)) = (
                find_executable(&["kwriteconfig6"]),
                find_executable(&["kreadconfig6"]),
            ) {
                return Some((write, read));
            }
            if let (Some(write), Some(read)) = (
                find_executable(&["kwriteconfig5"]),
                find_executable(&["kreadconfig5"]),
            ) {
                return Some((write, read));
            }
            None
        }

        fn probe_gsettings_schemas(bin: &PathBuf) -> (bool, bool) {
            let Ok(output) = Command::new(bin).args(["list-schemas"]).output() else {
                return (false, false);
            };
            if !output.status.success() {
                return (false, false);
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            parse_gsettings_proxy_schemas(&stdout)
        }

        pub(super) fn probe_tools() -> LinuxProxyTools {
            let kde = kde_tools().is_some();
            let gs = find_executable(&["gsettings"]);
            let (gnome_schema, mate_schema) = gs
                .as_ref()
                .map(probe_gsettings_schemas)
                .unwrap_or((false, false));
            let xfconf = find_executable(&["xfconf-query"]).is_some();
            LinuxProxyTools {
                kde,
                gsettings: gs.is_some(),
                gnome_schema,
                mate_schema,
                xfconf,
            }
        }

        fn resolve_backend() -> Result<(LinuxBackendKind, OsLinuxProxyDriver), String> {
            let desktop = detect_linux_desktop_from(
                std::env::var("XDG_CURRENT_DESKTOP").ok().as_deref(),
                std::env::var("DESKTOP_SESSION").ok().as_deref(),
                std::env::var("KDE_FULL_SESSION").ok().as_deref(),
            );
            let kde = kde_tools();
            let gs = find_executable(&["gsettings"]);
            let (gnome_schema, mate_schema) = gs
                .as_ref()
                .map(probe_gsettings_schemas)
                .unwrap_or((false, false));
            let xfconf = find_executable(&["xfconf-query"]);
            let tools = LinuxProxyTools {
                kde: kde.is_some(),
                gsettings: gs.is_some(),
                gnome_schema,
                mate_schema,
                xfconf: xfconf.is_some(),
            };
            let kind = resolve_linux_backend_with_tools(&desktop, tools)?;
            let (kde_write, kde_read) = match kde {
                Some((w, r)) => (Some(w), Some(r)),
                None => (None, None),
            };
            Ok((
                kind,
                OsLinuxProxyDriver {
                    gsettings: gs,
                    kde_write,
                    kde_read,
                    xfconf,
                },
            ))
        }

        impl LinuxProxyDriver for OsLinuxProxyDriver {
            fn gsettings_get(&self, schema: &str, key: &str) -> Option<String> {
                let bin = self.gsettings.as_ref()?;
                let output = Command::new(bin).args(["get", schema, key]).output().ok()?;
                if !output.status.success() {
                    return None;
                }
                Some(String::from_utf8(output.stdout).ok()?.trim().to_string())
            }

            fn gsettings_set(&self, schema: &str, key: &str, value: &str) -> Result<(), String> {
                let bin = self
                    .gsettings
                    .as_ref()
                    .ok_or_else(|| "缺少 gsettings，无法设置系统代理".to_string())?;
                let output = Command::new(bin)
                    .args(["set", schema, key, value])
                    .output()
                    .map_err(|error| format!("无法执行 gsettings 设置系统代理：{error}"))?;
                if output.status.success() {
                    Ok(())
                } else {
                    let detail = String::from_utf8_lossy(&output.stderr);
                    let detail = detail.trim();
                    if detail.is_empty() {
                        Err("系统代理设置失败（gsettings 返回错误）".to_string())
                    } else {
                        Err(format!("系统代理设置失败：{detail}"))
                    }
                }
            }

            fn kde_read(&self, key: &str) -> Option<String> {
                let bin = self.kde_read.as_ref()?;
                let output = Command::new(bin)
                    .args([
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        key,
                    ])
                    .output()
                    .ok()?;
                if !output.status.success() {
                    return None;
                }
                Some(String::from_utf8(output.stdout).ok()?.trim().to_string())
            }

            fn kde_write(&self, key: &str, value: &str) -> Result<(), String> {
                let bin = self
                    .kde_write
                    .as_ref()
                    .ok_or_else(|| "缺少 kwriteconfig 工具，无法设置 KDE 系统代理".to_string())?;
                let output = Command::new(bin)
                    .args([
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        key,
                        value,
                    ])
                    .output()
                    .map_err(|error| format!("无法执行 KDE 系统代理工具：{error}"))?;
                if output.status.success() {
                    Ok(())
                } else {
                    let detail = String::from_utf8_lossy(&output.stderr);
                    let detail = detail.trim();
                    if detail.is_empty() {
                        Err("KDE Plasma 系统代理设置失败".to_string())
                    } else {
                        Err(format!("KDE Plasma 系统代理设置失败：{detail}"))
                    }
                }
            }

            fn kde_notify(&self) {
                const SIGNALS: [&str; 2] = [
                    "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                    "org.kde.KIO.Scheduler.reparseWorkerConfiguration",
                ];
                if let Some(dbus_send) = find_executable(&["dbus-send"]) {
                    for signal in SIGNALS {
                        let _ = Command::new(&dbus_send)
                            .args(["--type=signal", "/KIO/Scheduler", signal, "string:"])
                            .status();
                    }
                    return;
                }
                if let Some(qdbus) = find_executable(&["qdbus6", "qdbus-qt6", "qdbus"]) {
                    for signal in SIGNALS {
                        let _ = Command::new(&qdbus)
                            .args(["org.kde.kded6", "/KIO/Scheduler", signal, ""])
                            .status();
                    }
                }
            }

            fn xfconf_get(&self, property: &str) -> Option<String> {
                let bin = self.xfconf.as_ref()?;
                let output = Command::new(bin)
                    .args(["-c", XFCONF_CHANNEL, "-p", property])
                    .output()
                    .ok()?;
                if !output.status.success() {
                    return None;
                }
                Some(String::from_utf8(output.stdout).ok()?.trim().to_string())
            }

            fn xfconf_set_string(&self, property: &str, value: &str) -> Result<(), String> {
                let bin = self
                    .xfconf
                    .as_ref()
                    .ok_or_else(|| "缺少 xfconf-query，无法设置 XFCE 系统代理".to_string())?;
                let output = Command::new(bin)
                    .args([
                        "-c",
                        XFCONF_CHANNEL,
                        "-p",
                        property,
                        "-n",
                        "-t",
                        "string",
                        "-s",
                        value,
                    ])
                    .output()
                    .map_err(|error| format!("无法执行 xfconf-query 设置 XFCE 系统代理：{error}"))?;
                if output.status.success() {
                    Ok(())
                } else {
                    let detail = String::from_utf8_lossy(&output.stderr);
                    let detail = detail.trim();
                    if detail.is_empty() {
                        Err("XFCE 系统代理设置失败（xfconf-query 返回错误）".to_string())
                    } else {
                        Err(format!("XFCE 系统代理设置失败：{detail}"))
                    }
                }
            }

            fn xfconf_set_int(&self, property: &str, value: &str) -> Result<(), String> {
                let bin = self
                    .xfconf
                    .as_ref()
                    .ok_or_else(|| "缺少 xfconf-query，无法设置 XFCE 系统代理".to_string())?;
                let output = Command::new(bin)
                    .args([
                        "-c",
                        XFCONF_CHANNEL,
                        "-p",
                        property,
                        "-n",
                        "-t",
                        "int",
                        "-s",
                        value,
                    ])
                    .output()
                    .map_err(|error| format!("无法执行 xfconf-query 设置 XFCE 系统代理：{error}"))?;
                if output.status.success() {
                    Ok(())
                } else {
                    let detail = String::from_utf8_lossy(&output.stderr);
                    let detail = detail.trim();
                    if detail.is_empty() {
                        Err("XFCE 系统代理设置失败（xfconf-query 返回错误）".to_string())
                    } else {
                        Err(format!("XFCE 系统代理设置失败：{detail}"))
                    }
                }
            }

            fn xfconf_reset(&self, property: &str) -> Result<(), String> {
                let bin = self
                    .xfconf
                    .as_ref()
                    .ok_or_else(|| "缺少 xfconf-query".to_string())?;
                let _ = Command::new(bin)
                    .args(["-c", XFCONF_CHANNEL, "-p", property, "-r"])
                    .output();
                Ok(())
            }
        }

        pub fn set(endpoint: &ProxyEndpoint, settings: &SystemProxySettings) -> Result<(), String> {
            let (kind, driver) = resolve_backend()?;
            let pac_url = if settings.mode == "pac" {
                Some(ensure_pac_server(&endpoint.host, endpoint.port, &settings.pac_script)?)
            } else {
                None
            };
            let mut snap = LINUX_PROXY_SNAPSHOT
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            linux_set_with_driver(
                kind,
                &driver,
                &mut snap,
                endpoint,
                settings,
                pac_url.as_deref(),
            )
        }

        pub fn clear_if_matches(endpoint: &ProxyEndpoint) -> Result<(), String> {
            let (kind, driver) = resolve_backend()?;
            let mut snap = LINUX_PROXY_SNAPSHOT
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            linux_clear_with_driver(kind, &driver, &mut snap, endpoint)
        }

        pub fn matches(
            endpoint: &ProxyEndpoint,
            settings: &SystemProxySettings,
        ) -> Result<bool, String> {
            let (kind, driver) = resolve_backend()?;
            Ok(linux_matches_with_driver(kind, &driver, endpoint, settings))
        }
    }
}

/// The exclude file lives in the application data directory. On Android that is the files dir.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn excluded_file(directory: &Path) -> PathBuf {
    directory.join(EXCLUDE_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{KernelLaunch, LinkStatus, ProfileBook, SubscriptionSource};
    use std::fs;

    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn temp_dir(name: &str) -> TempDir {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "billow-takeover-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    struct UnusedSource;

    impl SubscriptionSource for UnusedSource {
        fn fetch(&self, _url: &str) -> Result<crate::profile::FetchedSubscription, String> {
            Err("订阅没有取回".to_string())
        }
    }

    struct TestKernel {
        fail: bool,
        calls: u32,
        last: String,
        alive: bool,
    }

    impl KernelLaunch for TestKernel {
        fn start_or_reload(&mut self, config_yaml: &str) -> Result<(), String> {
            self.calls += 1;
            if self.fail {
                self.alive = false;
                return Err("内核没有启动".to_string());
            }
            self.last = config_yaml.to_string();
            self.alive = true;
            Ok(())
        }

        fn running(&mut self) -> bool {
            self.alive
        }
    }

    fn tun_enable(yaml: &str) -> Option<bool> {
        let value: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        value
            .get("tun")
            .and_then(|item| item.get("enable"))
            .and_then(|item| item.as_bool())
    }

    fn tun_fd(yaml: &str) -> Option<i64> {
        let value: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        value
            .get("tun")
            .and_then(|item| item.get("file-descriptor"))
            .and_then(|item| item.as_i64())
    }

    fn ready_book(dir: &Path, platform: ClientPlatform) -> (ProfileBook, TestKernel) {
        let mut book = ProfileBook::open(dir);
        book.set_platform(platform);
        book.add_local("a.yaml", "mixed-port: 7890\nmode: rule\n");
        let mut kernel = TestKernel {
            fail: false,
            calls: 0,
            last: String::new(),
            alive: false,
        };
        book.enable("p1", &UnusedSource, &mut kernel);
        (book, kernel)
    }

    fn endpoint() -> ProxyEndpoint {
        ProxyEndpoint {
            host: "127.0.0.1".to_string(),
            port: 7890,
        }
    }

    #[test]
    fn desktop_connect_opens_system_proxy_and_leaves_tun_off_until_the_user_enables_it() {
        let dir = temp_dir("connect");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Desktop);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let snapshot = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(snapshot.system_proxy);
        assert!(!snapshot.tun);
        assert!(!snapshot.tun_wanted);
        assert!(snapshot.connected);
        assert!(!snapshot.vpn);
        assert!(snapshot.failure.is_none());
        assert_eq!(proxy.http.as_ref(), Some(&endpoint()));
        assert_eq!(proxy.https.as_ref(), Some(&endpoint()));
        assert!(!tun.enabled);
        assert_eq!(tun.authorize_calls, 0);
        assert_eq!(tun_enable(&kernel.last), Some(false));
        assert!(!vpn.open);

        tun.grant = true;
        let enabled = book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(tun_enable(&kernel.last), Some(true));
        assert!(enabled.tun);
        assert!(enabled.tun_wanted);
        assert!(enabled.system_proxy);
        assert!(enabled.connected);
        assert!(tun.enabled);
        assert_eq!(proxy.sets, 1);
    }

    #[test]
    fn tun_alone_is_connected_and_survives_disabling_system_proxy() {
        let dir = temp_dir("tun-only");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Desktop);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let enabled = book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(enabled.tun && enabled.connected && enabled.kernel_running);
        assert!(!enabled.system_proxy);
        assert_eq!(proxy.sets, 0, "TUN enable must not change OS proxy settings");
        assert_eq!(tun_enable(&kernel.last), Some(true));
        let both = book.set_system_proxy(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(both.tun && both.system_proxy && both.connected);
        let tun_only = book.set_system_proxy(false, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(tun_only.tun && tun_only.connected && !tun_only.system_proxy);
        assert!(proxy.http.is_none());
        assert_eq!(tun_enable(&kernel.last), Some(true));
        let stopped = book.set_tun(false, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!stopped.tun && !stopped.system_proxy && !stopped.connected);
    }

    #[test]
    fn tun_expectation_survives_disconnect_and_stays_off_after_the_user_closes_it() {
        let dir = temp_dir("remember");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Desktop);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        let disconnected = book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!disconnected.system_proxy && !disconnected.tun && !disconnected.vpn);
        assert!(!disconnected.connected);
        assert!(disconnected.tun_wanted);
        assert!(proxy.http.is_none() && proxy.https.is_none());
        assert!(!tun.enabled);

        let again = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(again.system_proxy && again.tun && again.connected);
        assert!(tun.enabled);
        assert_eq!(proxy.http.as_ref(), Some(&endpoint()));

        book.set_tun(false, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        let closed = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(closed.system_proxy && closed.connected);
        assert!(!closed.tun && !closed.tun_wanted);
        assert!(!tun.enabled);

        let mut reopened = ProfileBook::open(&dir.0);
        reopened.set_platform(ClientPlatform::Desktop);
        assert!(!reopened.snapshot().tun_wanted);
    }

    #[test]
    fn wanted_tun_is_still_wanted_after_reopen() {
        let dir = temp_dir("reopen");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Desktop);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        let mut reopened = ProfileBook::open(&dir.0);
        reopened.set_platform(ClientPlatform::Desktop);
        assert!(reopened.snapshot().tun_wanted);
        assert!(!reopened.snapshot().system_proxy && !reopened.snapshot().tun);
        let mut kernel = TestKernel {
            fail: false,
            calls: 0,
            last: String::new(),
            alive: false,
        };
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let snapshot = reopened.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(snapshot.tun && snapshot.system_proxy && snapshot.connected);
    }

    #[test]
    fn denied_tun_fails_without_changing_the_previous_system_proxy() {
        let dir = temp_dir("deny-tun");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Desktop);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun {
            grant: false,
            ..MemoryTun::default()
        };
        let mut vpn = MemoryVpn::default();

        let denied = book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!denied.connected);
        assert!(!denied.tun && !denied.tun_wanted);
        assert!(!denied.system_proxy);
        assert_eq!(denied.failure.as_deref(), Some(TUN_DENIED));
        assert!(proxy.http.is_none() && proxy.https.is_none());
        assert_eq!(proxy.sets, 0);
        assert!(!tun.enabled);

        tun.grant = true;
        book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        let sets = proxy.sets;
        tun.grant = false;
        let again = book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(again.system_proxy);
        assert!(!again.tun);
        assert!(again.connected, "denying TUN keeps the working system proxy connected");
        assert_eq!(again.failure.as_deref(), Some(TUN_DENIED));
        assert_eq!(proxy.sets, sets);
        assert_eq!(proxy.http.as_ref(), Some(&endpoint()));
        assert_eq!(proxy.https.as_ref(), Some(&endpoint()));

        book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!book.snapshot().tun_wanted);
        tun.grant = true;
        book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        tun.grant = false;
        let sets = proxy.sets;
        let reconnect = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!reconnect.system_proxy && !reconnect.tun && !reconnect.connected);
        assert!(reconnect.tun_wanted);
        assert_eq!(reconnect.failure.as_deref(), Some(TUN_DENIED));
        assert_eq!(proxy.sets, sets);
        assert!(proxy.http.is_none() && proxy.https.is_none());
    }

    #[test]
    fn clear_leaves_a_system_proxy_that_no_longer_points_at_us() {
        let dir = temp_dir("clear");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Desktop);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        proxy.https = Some(ProxyEndpoint {
            host: "127.0.0.1".to_string(),
            port: 1,
        });
        book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(proxy.http.is_none());
        assert_eq!(proxy.https.as_ref().map(|item| item.port), Some(1));
    }

    #[test]
    fn app_rules_switch_between_bypass_and_allowlist_and_persist() {
        let dir = temp_dir("app-rules");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Android);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn { grant: true, ..MemoryVpn::default() };
        book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        let calls = vpn.establish_calls;

        // Allowlist: only the listed apps use the VPN; duplicates and blanks are dropped.
        let only = vec![" com.a ".to_string(), "com.b".to_string(), "com.a".to_string(), "".to_string()];
        let snap = book.set_app_rules("include", &only, &mut kernel, &mut vpn);
        assert_eq!(snap.app_mode, "include");
        assert_eq!(snap.included, ["com.a", "com.b"]);
        assert_eq!(vpn.last_filter, AppFilter { only: true, packages: vec!["com.a".into(), "com.b".into()] });
        assert_eq!(vpn.establish_calls, calls + 1);

        // Saving the same list again does not rebuild the tunnel.
        book.set_app_rules("include", &["com.a".to_string(), "com.b".to_string()], &mut kernel, &mut vpn);
        assert_eq!(vpn.establish_calls, calls + 1);

        // An empty allowlist would route every app on Android; it means "bypass nothing".
        book.set_app_rules("include", &[], &mut kernel, &mut vpn);
        assert_eq!(vpn.last_filter, AppFilter { only: false, packages: Vec::new() });

        // Switching back keeps each mode's own list.
        book.set_app_rules("include", &["com.a".to_string()], &mut kernel, &mut vpn);
        let snap = book.set_app_rules("exclude", &["com.bank".to_string()], &mut kernel, &mut vpn);
        assert_eq!((snap.app_mode.as_str(), snap.included.clone(), snap.excluded.clone()), ("exclude", vec!["com.a".to_string()], vec!["com.bank".to_string()]));
        assert_eq!(vpn.last_filter, AppFilter { only: false, packages: vec!["com.bank".into()] });

        let reopened = ProfileBook::open(&dir.0);
        let snap = reopened.snapshot();
        assert_eq!((snap.app_mode.as_str(), snap.included, snap.excluded), ("exclude", vec!["com.a".to_string()], vec!["com.bank".to_string()]));
    }

    #[test]
    fn android_starts_with_no_exclusions_and_keeps_an_excluded_package_out_of_vpn() {
        let dir = temp_dir("exclude");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Android);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn {
            grant: true,
            ..MemoryVpn::default()
        };
        assert!(book.snapshot().excluded.is_empty());
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.vpn && connected.connected);
        assert!(!connected.system_proxy && !connected.tun);
        assert!(vpn.last_excluded.is_empty());
        assert_eq!(proxy.sets, 0);
        assert_eq!(tun.authorize_calls, 0);

        let excluded = book.exclude_package("com.example.mail", &mut kernel, &mut vpn);
        assert_eq!(excluded.excluded, vec!["com.example.mail".to_string()]);
        assert_eq!(vpn.last_excluded, vec!["com.example.mail".to_string()]);
        assert!(
            !vpn.last_excluded
                .iter()
                .any(|item| item == "com.example.browser")
        );

        book.exclude_package("com.example.mail", &mut kernel, &mut vpn);
        assert_eq!(book.snapshot().excluded.len(), 1);
        book.exclude_package("  ", &mut kernel, &mut vpn);
        assert_eq!(book.snapshot().excluded.len(), 1);

        let desktop_dir = temp_dir("desktop-exclude");
        let mut desktop = ProfileBook::open(&desktop_dir.0);
        desktop.set_platform(ClientPlatform::Desktop);
        let mut idle_kernel = TestKernel {
            fail: false,
            calls: 0,
            last: String::new(),
            alive: false,
        };
        desktop.exclude_package("com.example.mail", &mut idle_kernel, &mut vpn);
        assert!(desktop.snapshot().excluded.is_empty());

        let mut reopened = ProfileBook::open(&dir.0);
        reopened.set_platform(ClientPlatform::Android);
        assert_eq!(
            reopened.snapshot().excluded,
            vec!["com.example.mail".to_string()]
        );
    }

    struct SequenceVpn {
        fds: Vec<i32>,
        cursor: usize,
        open: bool,
        establish_calls: u32,
        last_excluded: Vec<String>,
    }

    impl SequenceVpn {
        fn new(fds: Vec<i32>) -> Self {
            Self {
                fds,
                cursor: 0,
                open: false,
                establish_calls: 0,
                last_excluded: Vec::new(),
            }
        }
    }

    impl VpnGrant for SequenceVpn {
        fn authorize(&mut self) -> Result<bool, String> {
            Ok(true)
        }

        fn establish(&mut self, filter: &AppFilter, _capture_ipv6: bool) -> Result<i32, String> {
            self.establish_calls += 1;
            self.last_excluded = filter.bypassed().to_vec();
            let fd = self.fds[self.cursor];
            self.cursor += 1;
            self.open = true;
            Ok(fd)
        }

        fn close(&mut self) -> Result<(), String> {
            self.open = false;
            Ok(())
        }
    }

    struct RejectingKernel {
        last: String,
    }

    impl KernelLaunch for RejectingKernel {
        fn start_or_reload(&mut self, config_yaml: &str) -> Result<(), String> {
            self.last = config_yaml.to_string();
            Err("内核没有启动".to_string())
        }

        fn running(&mut self) -> bool {
            false
        }
    }

    #[test]
    fn connected_exclude_reloads_kernel_with_the_new_fd_and_the_saved_list() {
        let dir = temp_dir("exclude-fd");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Android);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = SequenceVpn::new(vec![7, 11, 13]);
        let calls = kernel.calls;

        let saved = book.exclude_package("com.example.mail", &mut kernel, &mut vpn);
        assert_eq!(saved.excluded, vec!["com.example.mail".to_string()]);
        assert!(!saved.vpn && !saved.connected);
        assert!(saved.failure.is_none());
        assert_eq!(vpn.establish_calls, 0);
        assert!(!vpn.open);
        assert_eq!(kernel.calls, calls);
        assert_eq!(proxy.sets, 0);

        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.vpn && connected.connected);
        assert_eq!(tun_fd(&kernel.last), Some(7));
        assert_eq!(vpn.last_excluded, vec!["com.example.mail".to_string()]);
        assert_eq!(proxy.sets, 0);

        let excluded = book.exclude_package("com.example.browser", &mut kernel, &mut vpn);
        assert!(excluded.vpn && excluded.connected);
        assert!(excluded.failure.is_none());
        assert_eq!(tun_fd(&kernel.last), Some(11));
        assert_eq!(
            excluded.excluded,
            vec![
                "com.example.mail".to_string(),
                "com.example.browser".to_string()
            ]
        );
        assert_eq!(vpn.last_excluded, excluded.excluded);
        assert!(vpn.open);

        let mut reopened = ProfileBook::open(&dir.0);
        reopened.set_platform(ClientPlatform::Android);
        assert_eq!(reopened.snapshot().excluded, excluded.excluded);

        let restored = book.include_package("com.example.browser", &mut kernel, &mut vpn);
        assert!(restored.vpn && restored.connected);
        assert!(restored.failure.is_none());
        assert_eq!(tun_fd(&kernel.last), Some(13));
        assert_eq!(restored.excluded, vec!["com.example.mail".to_string()]);
        assert_eq!(vpn.last_excluded, vec!["com.example.mail".to_string()]);
        assert!(vpn.open);
        assert_eq!(proxy.sets, 0);
    }

    #[test]
    fn excluding_while_connected_keeps_the_home_failure_and_hands_over_the_new_fd() {
        let dir = temp_dir("exclude-keeps-failure");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Android);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = SequenceVpn::new(vec![7, 11, 13, 15]);
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.vpn && connected.connected);
        assert!(connected.failure.is_none());
        assert_eq!(tun_fd(&kernel.last), Some(7));

        let marked = book.set_outbound_mode("nope", &mut kernel);
        assert_eq!(marked.failure.as_deref(), Some("模式没有切换"));
        assert!(marked.vpn && marked.connected);

        let excluded = book.exclude_package("com.example.mail", &mut kernel, &mut vpn);
        assert_eq!(tun_fd(&kernel.last), Some(11));
        assert_eq!(excluded.excluded, vec!["com.example.mail".to_string()]);
        assert_eq!(excluded.failure.as_deref(), Some("模式没有切换"));
        assert!(excluded.connected && excluded.vpn);
        assert_eq!(vpn.last_excluded, excluded.excluded);
        assert_eq!(proxy.sets, 0);

        let restored = book.include_package("com.example.mail", &mut kernel, &mut vpn);
        assert_eq!(tun_fd(&kernel.last), Some(13));
        assert!(restored.excluded.is_empty());
        assert_eq!(restored.failure.as_deref(), Some("模式没有切换"));
        assert!(restored.connected && restored.vpn);

        let again = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(again.connected && again.vpn);
        assert!(again.failure.is_none());
        assert_eq!(proxy.sets, 0);
    }

    #[test]
    fn failed_exclusion_reload_closes_vpn_and_is_not_connected() {
        let dir = temp_dir("exclude-reload-fail");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Android);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = SequenceVpn::new(vec![4, 8, 15, 16]);
        let connected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(connected.vpn && connected.connected);
        assert_eq!(tun_fd(&kernel.last), Some(4));

        let mut rejecting = RejectingKernel {
            last: String::new(),
        };
        let failed = book.exclude_package("com.example.mail", &mut rejecting, &mut vpn);
        assert_eq!(tun_fd(&rejecting.last), Some(8));
        assert!(!failed.vpn && !failed.connected);
        assert_eq!(failed.failure.as_deref(), Some("内核没有启动"));
        assert!(!vpn.open);
        assert_eq!(failed.excluded, vec!["com.example.mail".to_string()]);
        assert_eq!(vpn.last_excluded, failed.excluded);
        assert_eq!(proxy.sets, 0);

        let again = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(again.vpn && again.connected);
        assert_eq!(tun_fd(&kernel.last), Some(15));
        assert_eq!(again.excluded, vec!["com.example.mail".to_string()]);
        assert_eq!(vpn.last_excluded, again.excluded);

        let mut rejecting = RejectingKernel {
            last: String::new(),
        };
        let restored = book.include_package("com.example.mail", &mut rejecting, &mut vpn);
        assert_eq!(tun_fd(&rejecting.last), Some(16));
        assert!(!restored.vpn && !restored.connected);
        assert_eq!(restored.failure.as_deref(), Some("内核没有启动"));
        assert!(!vpn.open);
        assert!(restored.excluded.is_empty());
        assert_eq!(proxy.sets, 0);
    }

    #[test]
    fn vpn_denial_or_a_missing_kernel_closes_vpn_and_is_not_connected() {
        let dir = temp_dir("vpn-deny");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Android);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn {
            grant: false,
            open: true,
            ..MemoryVpn::default()
        };
        let denied = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!denied.vpn && !denied.connected);
        assert_eq!(denied.failure.as_deref(), Some(VPN_DENIED));
        assert!(!vpn.open);
        assert_eq!(vpn.establish_calls, 0);

        vpn.grant = true;
        kernel.fail = true;
        let failed = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!failed.vpn && !failed.connected);
        assert!(!failed.system_proxy && !failed.tun);
        assert_eq!(failed.failure.as_deref(), Some("内核没有启动"));
        assert_eq!(vpn.establish_calls, 1);
        assert!(!vpn.open);
    }

    #[test]
    fn failed_vpn_establish_closes_and_does_not_show_connected() {
        let dir = temp_dir("vpn-start-fail");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Android);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = HostVpn::new(Box::new(RecordingVpn {
            grant: true,
            fail_start: true,
            ..RecordingVpn::default()
        }));
        let failed = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!failed.vpn && !failed.connected);
        assert!(!failed.system_proxy && !failed.tun);
        assert_eq!(failed.failure.as_deref(), Some("VPN 没有建立"));
        assert_eq!(vpn.calls(), ["prepare", "start"]);
    }

    #[test]
    fn vpn_fd_transfer_ignores_callbacks_from_earlier_launches() {
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let transfer = Arc::new(VpnFdTransfer::new());
        let expired = transfer.begin();
        let started = std::time::Instant::now();
        let missing = transfer.wait(expired, Duration::from_millis(40));
        assert_eq!(missing.unwrap_err(), "VPN 没有建立");
        assert!(started.elapsed() >= Duration::from_millis(40));
        assert!(!transfer.report(expired, 6));

        let failed = transfer.begin();
        assert!(transfer.report(failed, -1));
        let started = Instant::now();
        assert_eq!(
            transfer.wait(failed, Duration::from_secs(2)).unwrap_err(),
            "VPN 没有建立"
        );
        assert!(started.elapsed() < Duration::from_millis(500));

        let old = transfer.begin();
        assert!(transfer.report(old, 6));
        assert_eq!(transfer.wait(old, Duration::ZERO).unwrap(), 6);
        let current = transfer.begin();
        let waiter = Arc::clone(&transfer);
        let waiting = std::thread::spawn(move || waiter.wait(current, Duration::from_secs(2)));
        transfer.closed(old);
        transfer.cancel(Some(old));
        assert!(!transfer.report(old, -1));
        assert!(!transfer.report(expired, 7));
        assert!(transfer.is(current, VpnFdStatus::Starting));
        assert!(transfer.report(current, 9));
        assert_eq!(waiting.join().unwrap().unwrap(), 9);
        transfer.closed(old);
        assert_eq!(transfer.fd(), Some(9));
        assert!(!transfer.is(old, VpnFdStatus::Closed));

        transfer.closed(current);
        assert_eq!(transfer.fd(), None);
        assert!(transfer.is(current, VpnFdStatus::Closed));
        transfer.cancel(None);
        assert!(!transfer.is(current, VpnFdStatus::Closed));
    }

    #[test]
    fn desktop_kernel_failure_closes_system_proxy_and_tun() {
        let dir = temp_dir("kernel");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Desktop);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        kernel.fail = true;
        let failed = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(!failed.system_proxy && !failed.tun && !failed.vpn);
        assert!(!failed.connected);
        assert!(proxy.http.is_none() && proxy.https.is_none());
        assert!(!tun.enabled);
        assert!(failed.tun_wanted);
    }

    #[test]
    fn macos_proxy_text_requires_an_enabled_server_and_port() {
        assert_eq!(
            parse_macos_proxy("Enabled: Yes\nServer: 127.0.0.1\nPort: 7890\n"),
            Some(endpoint())
        );
        assert!(parse_macos_proxy("Enabled: No\nServer: 127.0.0.1\nPort: 7890\n").is_none());
        assert!(parse_macos_proxy("Enabled: Yes\nServer: 127.0.0.1\nPort: 0\n").is_none());
        assert_eq!(
            parse_network_services(
                "An asterisk (*) denotes that a network service is disabled.\n*Disabled\nWi-Fi\n"
            ),
            vec!["Wi-Fi".to_string()]
        );
    }

    fn open_without_linux_node() -> TunEvidence {
        match TunHost::current() {
            TunHost::Linux => TunEvidence {
                linux_node: true,
                utun: false,
                windows: false,
            },
            TunHost::Macos => TunEvidence {
                linux_node: false,
                utun: true,
                windows: false,
            },
            TunHost::Windows => TunEvidence {
                linux_node: false,
                utun: false,
                windows: true,
            },
            TunHost::Other => TunEvidence {
                linux_node: false,
                utun: false,
                windows: false,
            },
        }
    }

    fn native_denial() -> TunEvidence {
        TunEvidence {
            linux_node: true,
            utun: false,
            windows: false,
        }
    }

    #[test]
    fn macos_and_windows_do_not_deny_tun_for_a_missing_linux_node() {
        let missing = TunEvidence {
            linux_node: false,
            utun: true,
            windows: true,
        };
        assert!(tun_allowed(TunHost::Macos, missing));
        assert!(tun_allowed(TunHost::Windows, missing));
        assert!(!tun_allowed(TunHost::Linux, missing));
        assert!(!tun_allowed(TunHost::Macos, native_denial()));
        assert!(!tun_allowed(TunHost::Windows, native_denial()));
        assert!(tun_allowed(TunHost::Linux, native_denial()));
        assert!(!linux_tun_node_open() || cfg!(target_os = "linux"));

        let evidence = open_without_linux_node();
        if matches!(TunHost::current(), TunHost::Macos | TunHost::Windows) {
            assert!(!evidence.linux_node);
        }
        let mut tun = HostTun::with_evidence(open_without_linux_node);
        assert!(tun.authorize().unwrap());
        let mut denied = HostTun::with_evidence(native_denial);
        assert_eq!(
            denied.authorize().unwrap(),
            matches!(TunHost::current(), TunHost::Linux)
        );
        let mut all_closed = HostTun::with_evidence(|| TunEvidence {
            linux_node: false,
            utun: false,
            windows: false,
        });
        assert!(!all_closed.authorize().unwrap());
        assert_eq!(
            HostTun::host().authorize().unwrap(),
            tun_allowed(TunHost::current(), live_tun_evidence())
        );
    }

    #[test]
    fn windows_grant_follows_wintun_open_and_not_token_elevation() {
        let closed = WindowsTunProbe {
            elevated: true,
            created_or_opened: false,
        };
        let opened = WindowsTunProbe {
            elevated: false,
            created_or_opened: true,
        };
        assert!(!windows_tun_granted(closed));
        assert!(windows_tun_granted(opened));
        assert_eq!(
            windows_tun_granted(WindowsTunProbe {
                elevated: true,
                created_or_opened: true,
            }),
            windows_tun_granted(opened)
        );
        assert_eq!(
            windows_tun_granted(WindowsTunProbe {
                elevated: false,
                created_or_opened: false,
            }),
            windows_tun_granted(closed)
        );
        assert!(!tun_allowed(
            TunHost::Windows,
            TunEvidence {
                linux_node: false,
                utun: false,
                windows: windows_tun_granted(closed),
            }
        ));
        assert!(tun_allowed(
            TunHost::Windows,
            TunEvidence {
                linux_node: false,
                utun: false,
                windows: windows_tun_granted(opened),
            }
        ));
        #[cfg(not(target_os = "windows"))]
        assert!(!wintun_create_or_open());

        let source = include_str!("takeover.rs");
        assert!(!source.contains(&["TOKEN_", "ELEVATION"].concat()));
        assert!(!source.contains(&["Open", "Process", "Token"].concat()));
        assert!(source.contains("WintunCreateAdapter"));
        assert!(source.contains("WintunOpenAdapter"));
        assert!(source.contains("com.apple.net.utun_control"));

        let dir = temp_dir("wintun-grant");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Desktop);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun {
            grant: windows_tun_granted(closed),
            ..MemoryTun::default()
        };
        let mut vpn = MemoryVpn::default();
        book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        let denied = book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(denied.connected && !denied.tun);
        assert!(denied.system_proxy);
        assert_eq!(denied.failure.as_deref(), Some(TUN_DENIED));
        assert_eq!(proxy.http.as_ref(), Some(&endpoint()));

        tun.grant = windows_tun_granted(opened);
        let allowed = book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(allowed.tun && allowed.connected && allowed.system_proxy);
        // A successful TUN start clears the TUN failure it was shown for (T8).
        assert_eq!(allowed.failure, None);
        assert_eq!(proxy.http.as_ref(), Some(&endpoint()));
    }

    #[test]
    fn host_adapter_reloads_tun_and_can_deny_authorization() {
        let dir = temp_dir("host-tun");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Desktop);
        book.add_local(
            "a.yaml",
            "mixed-port: 7890\nmode: rule\ntun:\n  enable: true\n",
        );
        let mut kernel = TestKernel {
            fail: false,
            calls: 0,
            last: String::new(),
            alive: false,
        };
        book.enable("p1", &UnusedSource, &mut kernel);
        let mut proxy = MemoryProxy::default();
        let mut tun = HostTun::with_evidence(open_without_linux_node);
        let mut vpn = MemoryVpn::default();
        let first = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(first.system_proxy && first.connected);
        assert!(!first.tun);
        assert_eq!(tun_enable(&kernel.last), Some(false));
        assert_eq!(proxy.http.as_ref(), Some(&endpoint()));

        book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert_eq!(tun_enable(&kernel.last), Some(true));
        assert!(tun.authorize().unwrap());
        let mut denied = HostTun::with_evidence(native_denial);
        let previous = proxy.sets;
        let rejected = book.set_tun(true, &mut kernel, &mut proxy, &mut denied, &mut vpn);
        assert!(rejected.connected && rejected.tun, "denied redundant enable preserves the existing TUN");
        assert!(rejected.system_proxy);
        assert_eq!(proxy.sets, previous);
        assert_eq!(tun_enable(&kernel.last), Some(true));
    }

    #[test]
    fn host_vpn_prepares_then_starts_and_hands_the_fd_to_the_kernel() {
        let dir = temp_dir("host-vpn");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Android);
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = HostVpn::new(Box::new(RecordingVpn::granted()));
        let snapshot = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(snapshot.vpn && snapshot.connected);
        assert_eq!(vpn.calls(), ["prepare", "start"]);
        assert_eq!(tun_fd(&kernel.last), Some(42));
        assert!(vpn.last_excluded().is_empty());

        let mut denied = HostVpn::new(Box::new(RecordingVpn::default()));
        let rejected = book.connect(&mut kernel, &mut proxy, &mut tun, &mut denied);
        assert!(!rejected.vpn && !rejected.connected);
        assert_eq!(denied.calls(), ["prepare"]);
    }

    #[test]
    fn installed_app_search_keeps_spaced_names_and_ignores_the_query_text() {
        let apps = vec![
            InstalledApp {
                name: "电子 邮箱".to_string(),
                package_name: "com.example.mail".to_string(),
                system: false,
            },
            InstalledApp {
                name: "浏览器".to_string(),
                package_name: "com.example.browser".to_string(),
                system: false,
            },
        ];
        let matched = filter_installed(&apps, "浏览器");
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].package_name, "com.example.browser");
        assert!(filter_installed(&apps, "不存在的原文").is_empty());
        let spaced = filter_installed(&apps, "电子");
        assert_eq!(spaced.len(), 1);
        assert_eq!(spaced[0].name, "电子 邮箱");
        assert!(spaced[0].name.contains(' '));

        let dir = temp_dir("apps");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Android);
        book.set_installed(apps);
        let mut vpn = MemoryVpn {
            grant: true,
            ..MemoryVpn::default()
        };
        book.exclude_package("com.example.mail", &mut kernel, &mut vpn);
        assert_eq!(
            book.snapshot().excluded,
            vec!["com.example.mail".to_string()]
        );
        assert!(
            book.matching_installed("电子")
                .iter()
                .any(|app| app.name == "电子 邮箱")
        );
        book.connect(
            &mut kernel,
            &mut MemoryProxy::default(),
            &mut MemoryTun::default(),
            &mut vpn,
        );
        assert_eq!(vpn.last_excluded, vec!["com.example.mail".to_string()]);
    }

    struct StickyProxy {
        inner: MemoryProxy,
        fail_clear: bool,
    }

    impl SystemProxy for StickyProxy {
        fn set_http_https(&mut self, endpoint: &ProxyEndpoint) -> Result<(), String> {
            self.inner.set_http_https(endpoint)
        }

        fn clear_if_pointing_at(&mut self, endpoint: &ProxyEndpoint) -> Result<(), String> {
            if self.fail_clear {
                return Err("系统代理没有关闭".to_string());
            }
            self.inner.clear_if_pointing_at(endpoint)
        }

        fn matches(
            &self,
            endpoint: &ProxyEndpoint,
            settings: &SystemProxySettings,
        ) -> Result<bool, String> {
            self.inner.matches(endpoint, settings)
        }
    }

    #[test]
    fn failed_proxy_clear_keeps_the_switch_and_startup_retries() {
        let dir = temp_dir("sticky");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Desktop);
        let mut proxy = StickyProxy {
            inner: MemoryProxy::default(),
            fail_clear: false,
        };
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let opened = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(opened.system_proxy);
        assert_eq!(proxy.inner.http.as_ref(), Some(&endpoint()));
        proxy.fail_clear = true;
        let stuck = book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(stuck.system_proxy);
        assert!(!stuck.tun);
        assert_eq!(stuck.failure.as_deref(), Some("系统代理没有关闭"));
        assert_eq!(proxy.inner.http.as_ref(), Some(&endpoint()));
        assert_eq!(tun_enable(&kernel.last), Some(false));

        let mut reopened = ProfileBook::open(&dir.0);
        reopened.release_lingering_proxy(&mut proxy);
        assert!(reopened.snapshot().system_proxy);
        assert_eq!(
            reopened.snapshot().failure.as_deref(),
            Some("系统代理没有关闭")
        );
        proxy.fail_clear = false;
        reopened.release_lingering_proxy(&mut proxy);
        assert!(!reopened.snapshot().system_proxy);
        assert!(proxy.inner.http.is_none());
    }

    #[test]
    fn android_vpn_service_establishes_tun_and_reports_consent() {
        let source =
            include_str!("../gen/android/app/src/main/java/app/billow/client/BillowVpnService.kt");
        assert!(source.contains("VpnService"));
        assert!(source.contains("addDisallowedApplication"));
        assert!(source.contains("nativeConsent"));
        assert!(source.contains("nativeTunFd"));
        assert!(source.contains("prepare"));
        assert!(source.contains("start"));
        assert!(source.contains("BillowVpnBridge"));
        assert!(source.contains("NET_CAPABILITY_NOT_VPN"));
        assert!(source.contains("registerBestMatchingNetworkCallback"));
        assert!(source.contains("cm.requestNetwork(request, callback)"));
        assert!(source.contains("ACTION_DEVICE_IDLE_MODE_CHANGED"));
        assert!(source.contains("nativeNetworkChanged"));
        assert!(source.contains("nativeResumeCheck"));
        assert!(source.contains("nativeScreenInteractive"));
        assert!(source.contains("nativeServiceDestroyed"));
        assert!(source.contains("FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED"));
        assert!(source.contains("VpnService.SERVICE_INTERFACE"));
        assert!(source.contains("ACTION_SCREEN_OFF"));
        assert!(!source.to_ascii_lowercase().contains("mihomo"));
        let manifest = include_str!("../gen/android/app/src/main/AndroidManifest.xml");
        assert!(manifest.contains("android.net.VpnService"));
        assert!(manifest.contains("BIND_VPN_SERVICE"));
        assert!(manifest.contains("ACCESS_NETWORK_STATE"));
        assert!(manifest.contains("BillowVpnService"));
        assert!(manifest.contains("QUERY_ALL_PACKAGES"));
        let activity =
            include_str!("../gen/android/app/src/main/java/app/billow/client/MainActivity.kt");
        assert!(activity.contains("BillowVpnBridge.onActivityResult"));
        assert!(activity.contains("BillowVpnBridge.checkHealthOnResume"));
        let lib_rs = include_str!("lib.rs");
        assert!(lib_rs.contains("Java_app_billow_client_BillowVpnBridge_nativeNetworkChanged"));
        assert!(lib_rs.contains("Java_app_billow_client_BillowVpnBridge_nativeResumeCheck"));
        assert!(lib_rs.contains("Java_app_billow_client_BillowVpnBridge_nativeServiceDestroyed"));
    }

    #[test]
    fn jni_consent_symbol_is_billow_vpn_bridge() {
        let rust = include_str!("takeover.rs");
        let bridge = [
            "fn Java_app_billow_client_",
            "BillowVpnBridge_nativeConsent",
        ]
        .concat();
        let service = [
            "fn Java_app_billow_client_",
            "BillowVpnService_nativeConsent",
        ]
        .concat();
        assert!(rust.contains(&bridge));
        assert!(!rust.contains(&service));
        let kotlin =
            include_str!("../gen/android/app/src/main/java/app/billow/client/BillowVpnService.kt");
        assert!(kotlin.contains("class BillowVpnBridge"));
        assert!(kotlin.contains("external fun nativeConsent"));
        assert!(kotlin.contains("fun onActivityResult"));
    }

    struct FixedInstalled(Vec<InstalledApp>);

    impl InstalledApps for FixedInstalled {
        fn list(&mut self) -> Result<Vec<InstalledApp>, String> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn installed_apps_enter_the_android_snapshot() {
        let apps = vec![
            InstalledApp {
                name: "电子 邮箱".to_string(),
                package_name: "com.example.mail".to_string(),
                system: false,
            },
            InstalledApp {
                name: "浏览器".to_string(),
                package_name: "com.example.browser".to_string(),
                system: false,
            },
        ];
        let normalized = normalize_installed(apps.clone());
        assert_eq!(
            normalized
                .iter()
                .find(|app| app.package_name == "com.example.mail")
                .unwrap()
                .name,
            "电子 邮箱"
        );
        let dir = temp_dir("installed-snapshot");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        let mut source = FixedInstalled(apps);
        book.refresh_installed(&mut source);
        let snapshot = book.snapshot();
        assert_eq!(snapshot.installed.len(), 2);
        assert!(
            snapshot
                .installed
                .iter()
                .any(|app| app.name == "电子 邮箱" && app.package_name == "com.example.mail")
        );
        assert!(
            book.matching_installed("浏览器")
                .iter()
                .all(|app| app.package_name == "com.example.browser")
        );
        assert!(book.matching_installed("不存在的原文").is_empty());
        assert!(
            book.matching_installed("电子")
                .iter()
                .any(|app| app.name == "电子 邮箱")
        );

        book.set_platform(ClientPlatform::Desktop);
        book.refresh_installed(&mut source);
        assert!(book.snapshot().installed.is_empty());
        let wiring = include_str!("lib.rs");
        assert!(wiring.contains("refresh_installed"));
        assert!(wiring.contains("HostInstalledApps"));
    }

    #[test]
    fn fail_kernel_keeps_system_proxy_and_endpoint_when_clear_fails() {
        let mut model = LinkModel {
            platform: ClientPlatform::Desktop,
            capture_ipv6: false,
            tun_wanted: true,
            excluded: Vec::new(),
            included: Vec::new(),
            app_mode: APP_MODE_EXCLUDE.to_string(),
            system_proxy: true,
            tun: true,
            vpn: false,
            connected: true,
            failure: None,
            endpoint: Some(endpoint()),
        };
        let mut proxy = StickyProxy {
            inner: MemoryProxy {
                http: Some(endpoint()),
                https: Some(endpoint()),
                settings: Default::default(),
                sets: 1,
            },
            fail_clear: true,
        };
        let mut tun = MemoryTun {
            grant: true,
            enabled: true,
            authorize_calls: 0,
        };
        let mut vpn = MemoryVpn::default();
        let cleared = release_platform(
            &mut proxy,
            &mut tun,
            &mut vpn,
            &PlatformRelease {
                endpoint: Some(endpoint()),
                close_tun: true,
                close_vpn: false,
            },
        );
        assert!(!cleared);
        assert!(proxy.inner.http.as_ref() == Some(&endpoint()));
        assert!(!tun.enabled);

        tun.enabled = true;
        fail_kernel(
            &mut model,
            &mut proxy,
            &mut tun,
            &mut vpn,
            "内核没有启动".to_string(),
        );
        assert!(model.system_proxy);
        assert_eq!(model.endpoint.as_ref(), Some(&endpoint()));
        assert!(!model.connected);
        assert!(!model.tun && !model.vpn);
        assert_eq!(model.failure.as_deref(), Some("内核没有启动"));
        assert_eq!(proxy.inner.http.as_ref(), Some(&endpoint()));

        proxy.fail_clear = false;
        fail_kernel(
            &mut model,
            &mut proxy,
            &mut tun,
            &mut vpn,
            "内核没有启动".to_string(),
        );
        assert!(!model.system_proxy);
        assert!(model.endpoint.is_none());
        assert!(proxy.inner.http.is_none() && proxy.inner.https.is_none());

        let dir = temp_dir("fail-kernel-sticky");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Desktop);
        let mut proxy = StickyProxy {
            inner: MemoryProxy::default(),
            fail_clear: false,
        };
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        proxy.fail_clear = true;
        kernel.fail = true;
        let failed = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(failed.system_proxy);
        assert!(!failed.connected);
        assert!(!failed.tun);
        assert_eq!(failed.failure.as_deref(), Some("内核没有启动"));
        assert_eq!(proxy.inner.http.as_ref(), Some(&endpoint()));
        let mut reopened = ProfileBook::open(&dir.0);
        reopened.release_lingering_proxy(&mut proxy);
        assert!(reopened.snapshot().system_proxy);
        proxy.fail_clear = false;
        reopened.release_lingering_proxy(&mut proxy);
        assert!(!reopened.snapshot().system_proxy);
        assert!(proxy.inner.http.is_none());
    }

    #[test]
    fn set_tun_kernel_failure_keeps_proxy_when_clear_fails() {
        let dir = temp_dir("set-tun-sticky");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Desktop);
        let mut proxy = StickyProxy {
            inner: MemoryProxy::default(),
            fail_clear: false,
        };
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        proxy.fail_clear = true;
        kernel.fail = true;
        let failed = book.set_tun(true, &mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(failed.system_proxy);
        assert!(!failed.connected);
        assert!(!failed.tun);
        assert_eq!(proxy.inner.http.as_ref(), Some(&endpoint()));
        let mut reopened = ProfileBook::open(&dir.0);
        reopened.release_lingering_proxy(&mut proxy);
        assert!(reopened.snapshot().system_proxy);
    }

    #[test]
    fn fail_activation_keeps_proxy_and_endpoint_when_clear_fails() {
        let dir = temp_dir("activation-sticky");
        let (mut book, mut kernel) = ready_book(&dir.0, ClientPlatform::Desktop);
        let mut proxy = StickyProxy {
            inner: MemoryProxy::default(),
            fail_clear: false,
        };
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn::default();
        let opened = book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        assert!(opened.system_proxy);
        proxy.fail_clear = true;
        kernel.fail = true;
        book.add_local("other.yaml", "mixed-port: 7891\nmode: rule\n");
        let mid = book.enable("p2", &UnusedSource, &mut kernel);
        assert!(mid.system_proxy);
        assert!(!mid.connected);
        book.apply_release(&mut proxy, &mut tun, &mut vpn);
        let failed = book.snapshot();
        assert!(failed.system_proxy);
        assert!(!failed.tun && !failed.vpn && !failed.connected);
        assert_eq!(proxy.inner.http.as_ref(), Some(&endpoint()));
        let mut reopened = ProfileBook::open(&dir.0);
        reopened.release_lingering_proxy(&mut proxy);
        assert!(reopened.snapshot().system_proxy);
        proxy.fail_clear = false;
        reopened.release_lingering_proxy(&mut proxy);
        assert!(!reopened.snapshot().system_proxy);
        assert!(proxy.inner.http.is_none());
    }

    #[test]
    fn session_commands_are_exposed() {
        let capability: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/default.json")).unwrap();
        let permissions = capability["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item.as_str())
            .collect::<Vec<_>>();
        for permission in [
            "allow-connect-session",
            "allow-disconnect-session",
            "allow-set-system-proxy",
            "allow-set-tun-enabled",
            "allow-exclude-package",
            "allow-include-package",
            "allow-open-uwp-tool",
            "allow-list-uwp-apps",
            "allow-save-uwp-exemptions",
        ] {
            assert!(permissions.contains(&permission), "{permission}");
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn uwp_enumeration_serializes_packages_as_a_json_array() {
        let empty_packages = "function Get-ChildItem {}; function Get-AppxPackage {}; ";
        let json =
            read_uwp_apps_json(&format!("{empty_packages}{UWP_APP_ENUMERATION_SCRIPT}")).unwrap();
        assert_eq!(json.trim(), "[]");

        let one_package = concat!(
            "function Get-ChildItem {}; ",
            "function Get-AppxPackage { ",
            "  [PSCustomObject]@{ Name = 'Billow.Test'; PackageFamilyName = 'Billow.Test_example' } ",
            "}; "
        );
        let json =
            read_uwp_apps_json(&format!("{one_package}{UWP_APP_ENUMERATION_SCRIPT}")).unwrap();
        let packages: Vec<RawUwpApp> = serde_json::from_str(&json).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].family_name, "Billow.Test_example");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn uwp_enumeration_reports_powershell_errors() {
        let mock_commands = concat!(
            "function Get-ChildItem {}; ",
            "function Get-AppxPackage { Write-Error 'Appx enumeration failed' }; "
        );
        let error = read_uwp_apps_json(&format!("{mock_commands}{UWP_APP_ENUMERATION_SCRIPT}"))
            .unwrap_err();
        assert!(error.contains("Appx enumeration failed"), "{error}");

        let error = read_uwp_apps_json("exit 7").unwrap_err();
        assert!(error.contains("PowerShell") && error.contains('7'), "{error}");
    }

    #[test]
    fn uwp_loopback_parsers_and_diff_handle_english_chinese_and_validation() {
        let exempt_output = "
[1] -----------------------------------------------------------------
    Name: Microsoft.WindowsStore_8wekyb3d8bbwe
    SID:  S-1-15-2-1609473798-1231923017-684268153-4268514328-882773646-2760585773-1760938157
[2] -----------------------------------------------------------------
    名称：Microsoft.WindowsTerminal_8wekyb3d8bbwe
    SID:  S-1-15-2-9999-8888
";
        let exempt = parse_loopback_exempt_output(exempt_output);
        assert!(exempt.contains("microsoft.windowsstore_8wekyb3d8bbwe"));
        assert!(exempt.contains("microsoft.windowsterminal_8wekyb3d8bbwe"));
        assert!(exempt.contains("s-1-15-2-9999-8888"));

        let json = r#"[
            {"name":"Microsoft.WindowsStore","display_name":"Microsoft Store","family_name":"Microsoft.WindowsStore_8wekyb3d8bbwe","sid":"S-1-15-2-1"},
            {"name":"Microsoft.XboxApp","display_name":"@{Microsoft.XboxApp?ms-resource://title}","family_name":"Microsoft.XboxApp_8wekyb3d8bbwe","sid":"S-1-15-2-2"},
            {"name":"Bad","display_name":"Bad","family_name":"bad;rm -rf","sid":""}
        ]"#;
        let apps = parse_uwp_apps_json(json, &exempt).unwrap();
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].family_name, "Microsoft.WindowsStore_8wekyb3d8bbwe");
        assert!(apps[0].exempted);
        assert_eq!(apps[1].family_name, "Microsoft.XboxApp_8wekyb3d8bbwe");
        assert_eq!(apps[1].display_name, "Microsoft.XboxApp");
        assert!(!apps[1].exempted);

        let (to_add, to_remove) = diff_uwp_exemptions(
            &apps,
            &["Microsoft.XboxApp_8wekyb3d8bbwe".to_string()],
        );
        assert_eq!(to_add, vec!["Microsoft.XboxApp_8wekyb3d8bbwe"]);
        assert_eq!(to_remove, vec!["Microsoft.WindowsStore_8wekyb3d8bbwe"]);
    }

    #[test]
    fn tailscale_proxy_is_bounded_reversible_and_leaves_pac_alone() {
        let mut settings = SystemProxySettings {
            bypass: vec!["*.TS.NET".into(), "localhost".into()],
            tailscale_bypass: "network".into(),
            ..Default::default()
        };
        let expanded = settings.clone().with_tailscale(false);
        assert_eq!(expanded.bypass, ["*.TS.NET", "localhost", "100.64.0.0/10", "fd7a:115c:a1e0::/48"]);
        let win = settings.clone().with_tailscale(true);
        assert_eq!(win.bypass.len(), 66);
        assert_eq!(win.bypass[2], "100.64.*");
        assert_eq!(win.bypass[65], "100.127.*");
        settings.mode = "pac".into();
        assert_eq!(settings.clone().with_tailscale(false), settings);
        settings.mode = "manual".into();
        settings.tailscale_bypass = "100.80.0.1".into();
        assert_eq!(settings.clone().with_tailscale(true).bypass, ["*.TS.NET", "localhost", "100.80.0.1"]);
        for bad in ["*", "100.63.0.1", "100.128.0.1", "100.64.0.1/8", "100.64.0.1;*"] {
            settings.tailscale_bypass = bad.into();
            assert_eq!(settings.clone().with_tailscale(false), settings);
            assert!(settings.clone().normalized().tailscale_bypass.is_empty());
        }
    }

    #[test]
    fn tailscale_bypass_overlap_detects_exact_and_subnet_conflicts() {
        let none = SystemProxySettings::default();
        assert!(!none.has_tailscale_bypass());
        assert!(!none.tailscale_bypass_overlaps("network", &[], true));

        let network = SystemProxySettings {
            tailscale_bypass: "network".into(),
            ..Default::default()
        };
        assert!(network.has_tailscale_bypass());
        assert!(network.tailscale_bypass_overlaps("network", &[], false));
        assert!(network.tailscale_bypass_overlaps("custom", &[], true));
        assert!(network.tailscale_bypass_overlaps("custom", &["100.80.1.2".into()], false));
        assert!(network.tailscale_bypass_overlaps("custom", &["fd7a:115c:a1e0::1".into()], false));
        assert!(!network.tailscale_bypass_overlaps("custom", &["10.0.0.0/24".into()], false));

        let single = SystemProxySettings {
            tailscale_bypass: "100.80.0.5".into(),
            ..Default::default()
        };
        assert!(single.has_tailscale_bypass());
        assert!(single.tailscale_bypass_overlaps("network", &[], false));
        assert!(single.tailscale_bypass_overlaps("custom", &["100.80.0.5".into()], false));
        assert!(single.tailscale_bypass_overlaps("custom", &["100.80.0.0/24".into()], false));
        assert!(!single.tailscale_bypass_overlaps("custom", &["100.80.0.6".into()], false));
        assert!(!single.tailscale_bypass_overlaps("custom", &["10.0.0.0/24".into()], true));
    }

    #[test]
    fn pac_server_and_system_proxy_settings_render_and_normalize_cleanly() {
        let settings = SystemProxySettings {
            host: " 127.0.0.1 ".to_string(),
            mode: "PAC".to_string(),
            pac_script: String::new(),
            bypass: vec![" localhost ".to_string(), "127.*".to_string(), "localhost".to_string(), "bad;item".to_string()],
            guard: true,
            tailscale_bypass: String::new(),
        }
        .normalized();
        assert_eq!(settings.host, "");
        assert_eq!(settings.effective_host(), "127.0.0.1");
        assert_eq!(settings.mode, "pac");
        assert!(settings.guard);
        assert_eq!(settings.bypass, vec!["localhost", "127.*", "baditem"]);

        // Legacy settings JSON without `guard` defaults cleanly to false.
        let legacy: SystemProxySettings = serde_json::from_str(r#"{"mode":"manual"}"#).unwrap();
        assert!(!legacy.guard);
        assert!(!SystemProxySettings::default().guard);

        let url = ensure_pac_server("127.0.0.1", 7891, &settings.pac_script).unwrap();
        assert!(is_billow_pac_url(&url));
        let body = ureq::get(&url).call().unwrap().into_string().unwrap();
        assert!(body.contains("PROXY 127.0.0.1:7891; SOCKS5 127.0.0.1:7891; DIRECT"));

        let url2 = ensure_pac_server("192.168.1.5", 7899, "return 'PROXY %proxy-host%:%mixed-port%';").unwrap();
        assert_eq!(url, url2, "PAC server reuses the same loopback listener port");
        let body2 = ureq::get(&url2).call().unwrap().into_string().unwrap();
        assert_eq!(body2, "return 'PROXY 192.168.1.5:7899';");
        assert_eq!(
            parse_macos_autoproxy("URL: http://127.0.0.1:12345/billow.pac\nEnabled: Yes\n").as_deref(),
            Some("http://127.0.0.1:12345/billow.pac")
        );
        assert!(parse_macos_autoproxy("URL: http://127.0.0.1:12345/billow.pac\nEnabled: No\n").is_none());
    }

    #[test]
    fn macos_setuid_probe_and_applescript_escape_paths_safely() {
        assert!(unix_mode_has_setuid_root(0, 0o104755));
        assert!(!unix_mode_has_setuid_root(501, 0o104755));
        assert!(!unix_mode_has_setuid_root(0, 0o100755));

        let script = build_macos_tun_grant_applescript(Path::new("/Users/a'b/Library/Application Support/Billow/core")).unwrap();
        assert!(script.contains("with administrator privileges"));
        assert!(script.contains("chown root:admin"));
        assert!(script.contains("chmod u+s,g+s,a+rx"));
        assert!(script.contains("'\\\\''"));
        assert!(build_macos_tun_grant_applescript(Path::new("bad\npath")).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_utun_probe_does_not_authorize_an_unavailable_kernel() {
        let dir = temp_dir("missing-tun-kernel");
        let mut tun = HostTun::with_evidence(open_without_linux_node);
        tun.set_kernel_path(Some(dir.0.join("missing-core")));
        assert!(tun.authorize().is_err());
    }

    #[test]
    fn a_tap_only_opens_the_app_when_it_cannot_run_the_toggle_itself() {
        // Connected: a tap disconnects, whatever else is missing.
        let never = || panic!("must not prepare a VPN without a new connection");
        assert_eq!(plan_tap(true, true, never, false), TapPlan::Toggle);
        assert_eq!(plan_tap(true, false, never, false), TapPlan::Toggle);
        // Nothing to run: the profiles page is the useful answer, permission or not.
        assert_eq!(plan_tap(false, false, never, false), TapPlan::OpenProfiles);
        // A profile but no VPN permission: only the activity can show the dialog.
        assert_eq!(plan_tap(false, true, || false, false), TapPlan::OpenForConsent);
        // A tap already inside the app has the activity it needs.
        assert_eq!(plan_tap(false, true, never, true), TapPlan::Toggle);
        assert_eq!(plan_tap(false, true, || true, false), TapPlan::Toggle);
    }

    #[test]
    fn service_gap_read_then_identical_recovery_republishes_once_per_tunnel_or_kernel() {
        let transfer = VpnFdTransfer::new();
        let mut publisher = StatusPublisher::default();
        let link = LinkStatus { connected: true, ..Default::default() };
        let status = AndroidStatus::of(&link, false, crate::i18n::Locale::En);
        let first = transfer.begin();
        assert!(transfer.report(first, 12));
        publisher.observe(transfer.request(), None);
        assert_eq!(publisher.changed(status.clone()).unwrap().state, LinkState::Connected);
        transfer.closed(first);
        assert!(transfer.is(first, VpnFdStatus::Closed));
        // Model the intervening Kotlin reconciled() read, invisible to Rust.
        let mut surface = LinkState::Disconnected;
        let second = transfer.begin();
        assert!(transfer.report(second, 12));
        publisher.observe(transfer.request(), None);
        if let Some(update) = publisher.changed(status.clone()) {
            surface = update.state;
        }
        assert_eq!(surface, LinkState::Connected);
        publisher.observe(transfer.request(), None);
        assert!(publisher.changed(status.clone()).is_none());
        publisher.observe(second, Some(crate::profile::KernelSession::Process(std::time::Instant::now())));
        assert!(publisher.changed(status).is_some());
    }

    #[test]
    fn the_tile_and_widget_are_told_about_every_visible_change() {
        let mut publisher = StatusPublisher::default();
        let idle = LinkStatus::default();
        let first = publisher
            .changed(AndroidStatus::of(&idle, false, crate::i18n::Locale::ZhCn))
            .expect("the first status is always published");
        assert_eq!(first.state, LinkState::Disconnected);
        assert_eq!(first.state.key(), "disconnected");
        assert_eq!(first.language, "zh-CN");
        assert!(first.profile.is_none() && first.upload.is_none() && first.download.is_none());
        // Nothing the surfaces show has changed: no second push.
        assert!(publisher
            .changed(AndroidStatus::of(&idle, false, crate::i18n::Locale::ZhCn))
            .is_none());

        // Connecting replaces the state without showing the previous rates.
        let mut running = LinkStatus {
            connected: true,
            profile: Some("星河云".to_string()),
            upload: Some(1200),
            download: Some(3400),
            failure: Some("旧的失败原因".to_string()),
            failure_hint: None,
            ..LinkStatus::default()
        };
        let connecting = publisher
            .changed(AndroidStatus::of(&running, true, crate::i18n::Locale::ZhCn))
            .expect("连接中 is a new state");
        assert_eq!(connecting.state.key(), "connecting");
        assert_eq!(connecting.profile.as_deref(), Some("星河云"));
        assert!(connecting.upload.is_none() && connecting.download.is_none());
        assert!(connecting.reason.is_none(), "a stale banner is not a new failure");

        let connected = publisher
            .changed(AndroidStatus::of(&running, false, crate::i18n::Locale::ZhCn))
            .expect("connected carries the rates");
        assert_eq!(connected.state, LinkState::Connected);
        assert_eq!((connected.upload, connected.download), (Some(1200), Some(3400)));
        assert!(connected.reason.is_none());

        // The two rates move every sample, so the widget follows them.
        running.upload = Some(2400);
        running.download = Some(6800);
        let moved = publisher
            .changed(AndroidStatus::of(&running, false, crate::i18n::Locale::ZhCn))
            .expect("a rate change is published");
        assert_eq!((moved.upload, moved.download), (Some(2400), Some(6800)));

        // A language switch re-renders the same state in the other language (T1).
        let translated = publisher
            .changed(AndroidStatus::of(&running, false, crate::i18n::Locale::En))
            .expect("the language is part of what the surfaces render");
        assert_eq!(translated.language, "en");

        // A failed attempt returns the tile to 未连接 with the reason and no speed.
        let failed = LinkStatus {
            connected: false,
            profile: Some("星河云".to_string()),
            upload: Some(2400),
            download: Some(6800),
            failure: Some(VPN_DENIED.to_string()),
            failure_hint: None,
            ..LinkStatus::default()
        };
        let failure = publisher
            .changed(AndroidStatus::of(&failed, false, crate::i18n::Locale::En))
            .expect("a failure is published");
        assert_eq!(failure.state, LinkState::Disconnected);
        assert!(failure.upload.is_none() && failure.download.is_none());
        assert_eq!(failure.reason.as_deref(), Some(VPN_DENIED));

        // Disconnecting clears both the rates and the reason.
        let idle_again = publisher
            .changed(AndroidStatus::of(
                &LinkStatus {
                    connected: false,
                    profile: Some("星河云".to_string()),
                    ..LinkStatus::default()
                },
                false,
                crate::i18n::Locale::En,
            ))
            .expect("disconnecting is a new state");
        assert_eq!(idle_again.state, LinkState::Disconnected);
        assert!(idle_again.reason.is_none() && idle_again.upload.is_none());
    }

    /// Returns a traffic sample, so a connected book reports the two rates.
    struct RateKernel {
        alive: bool,
        rate: (u64, u64),
    }

    impl KernelLaunch for RateKernel {
        fn start_or_reload(&mut self, _config_yaml: &str) -> Result<(), String> {
            self.alive = true;
            Ok(())
        }

        fn running(&mut self) -> bool {
            self.alive
        }

        fn traffic(&mut self) -> Option<(u64, u64)> {
            if self.alive { Some(self.rate) } else { None }
        }
    }

    #[test]
    fn the_published_state_follows_the_android_connection() {
        let dir = temp_dir("android-status");
        let mut book = ProfileBook::open(&dir.0);
        book.set_platform(ClientPlatform::Android);
        book.add_local("home.yaml", "mixed-port: 7890\nmode: rule\n");
        let mut kernel = RateKernel { alive: false, rate: (900, 1800) };
        let mut proxy = MemoryProxy::default();
        let mut tun = MemoryTun::default();
        let mut vpn = MemoryVpn { grant: true, ..MemoryVpn::default() };
        book.enable("p1", &UnusedSource, &mut kernel);
        let mut publisher = StatusPublisher::default();

        let idle = publisher
            .changed(AndroidStatus::of(&book.link_status(), false, crate::i18n::Locale::En))
            .expect("the first status is published");
        assert_eq!(idle.state, LinkState::Disconnected);
        assert_eq!(idle.profile.as_deref(), Some("home.yaml"));

        // The tap shows 连接中 while the VPN and the kernel come up.
        assert_eq!(
            publisher
                .changed(AndroidStatus::of(&book.link_status(), true, crate::i18n::Locale::En))
                .expect("连接中 is a new state")
                .state,
            LinkState::Connecting
        );

        book.connect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        book.sync_runtime(&mut kernel);
        let connected = publisher
            .changed(AndroidStatus::of(&book.link_status(), false, crate::i18n::Locale::En))
            .expect("a finished connect is published");
        assert_eq!(connected.state, LinkState::Connected);
        assert_eq!(connected.profile.as_deref(), Some("home.yaml"));
        assert_eq!((connected.upload, connected.download), (Some(900), Some(1800)));

        // A refused permission returns the tile to 未连接 and names the reason.
        book.disconnect(&mut kernel, &mut proxy, &mut tun, &mut vpn);
        let mut denied = MemoryVpn { grant: false, ..MemoryVpn::default() };
        book.connect(&mut kernel, &mut proxy, &mut tun, &mut denied);
        let failed = publisher
            .changed(AndroidStatus::of(&book.link_status(), false, crate::i18n::Locale::En))
            .expect("a failed connect is published");
        assert_eq!(failed.state, LinkState::Disconnected);
        assert_eq!(failed.reason.as_deref(), Some(VPN_DENIED));
        assert!(failed.upload.is_none() && failed.download.is_none(), "未连接 shows no speed");
    }

    #[test]
    fn system_proxy_matches_verifies_memory_windows_gnome_and_kde() {
        let ep = ProxyEndpoint {
            host: "127.0.0.1".to_string(),
            port: 7890,
        };
        let other = ProxyEndpoint {
            host: "127.0.0.1".to_string(),
            port: 9999,
        };
        let manual = SystemProxySettings::default();
        let pac = SystemProxySettings {
            mode: "pac".to_string(),
            ..SystemProxySettings::default()
        };

        // MemoryProxy matches when pointing at endpoint and fails when overwritten.
        let mut mem = MemoryProxy::default();
        assert!(!mem.matches(&ep, &manual).unwrap());
        mem.configure(&manual);
        mem.set_http_https(&ep).unwrap();
        assert!(mem.matches(&ep, &manual).unwrap());
        assert!(!mem.matches(&other, &manual).unwrap());
        mem.https = Some(other.clone());
        assert!(!mem.matches(&ep, &manual).unwrap());

        // Windows registry verifier (manual & PAC).
        assert!(windows_proxy_matches(Some("0x1"), Some("127.0.0.1:7890"), None, &ep, &manual));
        assert!(!windows_proxy_matches(Some("0x0"), Some("127.0.0.1:7890"), None, &ep, &manual));
        assert!(!windows_proxy_matches(Some("0x1"), Some("127.0.0.1:9999"), None, &ep, &manual));
        assert!(windows_proxy_matches(
            Some("0x0"),
            None,
            Some("http://127.0.0.1:45678/billow.pac"),
            &ep,
            &pac
        ));
        assert!(!windows_proxy_matches(
            Some("0x1"),
            Some("127.0.0.1:7890"),
            Some("http://127.0.0.1:45678/billow.pac"),
            &ep,
            &pac
        ));

        // GNOME gsettings verifier (manual & PAC).
        assert!(gnome_proxy_matches(
            Some("'manual'"),
            Some("'127.0.0.1'"),
            Some("7890"),
            Some("'127.0.0.1'"),
            Some("7890"),
            None,
            &ep,
            &manual
        ));
        assert!(!gnome_proxy_matches(
            Some("'none'"),
            Some("'127.0.0.1'"),
            Some("7890"),
            Some("'127.0.0.1'"),
            Some("7890"),
            None,
            &ep,
            &manual
        ));
        assert!(gnome_proxy_matches(
            Some("'auto'"),
            None,
            None,
            None,
            None,
            Some("'http://127.0.0.1:41234/billow.pac'"),
            &ep,
            &pac
        ));

        // KDE kioslaverc verifier (Plasma 5 space format & Plasma 6 colon format, manual & PAC).
        assert_eq!(
            parse_kde_proxy_endpoint("http://127.0.0.1:7890"),
            Some(ep.clone())
        );
        assert_eq!(
            parse_kde_proxy_endpoint("http://127.0.0.1 7890"),
            Some(ep.clone())
        );
        assert_eq!(
            parse_kde_proxy_endpoint("socks://[::1]:7890"),
            Some(ProxyEndpoint {
                host: "::1".to_string(),
                port: 7890
            })
        );
        assert_eq!(format_kde_proxy_url("http", &ep), "http://127.0.0.1:7890");
        assert!(kde_proxy_matches(
            Some("1"),
            Some("http://127.0.0.1:7890"),
            Some("http://127.0.0.1 7890"),
            None,
            &ep,
            &manual
        ));
        assert!(!kde_proxy_matches(
            Some("0"),
            Some("http://127.0.0.1:7890"),
            Some("http://127.0.0.1:7890"),
            None,
            &ep,
            &manual
        ));
        assert!(kde_proxy_matches(
            Some("2"),
            None,
            None,
            Some("http://127.0.0.1:41234/billow.pac"),
            &ep,
            &pac
        ));
    }

    #[test]
    fn linux_desktop_detection_identifies_all_supported_des_and_unsupported_wms() {
        assert_eq!(
            detect_linux_desktop_from(Some("KDE"), None, None),
            LinuxDesktop::Kde
        );
        assert_eq!(
            detect_linux_desktop_from(Some("ubuntu:GNOME"), None, None),
            LinuxDesktop::Gnome
        );
        assert_eq!(
            detect_linux_desktop_from(Some("X-Cinnamon"), None, None),
            LinuxDesktop::Cinnamon
        );
        assert_eq!(
            detect_linux_desktop_from(Some("MATE"), None, None),
            LinuxDesktop::Mate
        );
        assert_eq!(
            detect_linux_desktop_from(Some("XFCE"), None, None),
            LinuxDesktop::Xfce
        );
        assert_eq!(
            detect_linux_desktop_from(None, Some("plasma"), None),
            LinuxDesktop::Kde
        );
        assert_eq!(
            detect_linux_desktop_from(None, None, Some("true")),
            LinuxDesktop::Kde
        );
        assert_eq!(
            detect_linux_desktop_from(Some("sway"), Some("wayland"), None),
            LinuxDesktop::UnsupportedWm("sway".to_string())
        );
        assert_eq!(
            detect_linux_desktop_from(Some("Hyprland"), None, None),
            LinuxDesktop::UnsupportedWm("Hyprland".to_string())
        );
        assert_eq!(
            detect_linux_desktop_from(None, Some("i3"), None),
            LinuxDesktop::UnsupportedWm("i3".to_string())
        );
        assert_eq!(
            detect_linux_desktop_from(None, None, None),
            LinuxDesktop::UnsupportedWm("unknown".to_string())
        );

        let all_tools = LinuxProxyTools {
            kde: true,
            gsettings: true,
            gnome_schema: true,
            mate_schema: true,
            xfconf: true,
        };

        assert_eq!(
            parse_gsettings_proxy_schemas(
                "org.freedesktop.something\norg.gnome.system.proxy\norg.mate.system.proxy\n"
            ),
            (true, true)
        );
        assert_eq!(
            parse_gsettings_proxy_schemas("org.freedesktop.something\n"),
            (false, false)
        );

        // Strict dispatch across every supported DE.
        assert_eq!(
            resolve_linux_backend_kind(LinuxDesktop::Kde, true, true),
            Ok(LinuxBackendKind::Kde)
        );
        let kde_missing = resolve_linux_backend_kind(LinuxDesktop::Kde, false, true).unwrap_err();
        assert!(kde_missing.contains("KDE Plasma") && kde_missing.contains("kwriteconfig"));

        assert_eq!(
            resolve_linux_backend_kind(LinuxDesktop::Gnome, true, true),
            Ok(LinuxBackendKind::Gnome)
        );
        let gnome_missing =
            resolve_linux_backend_kind(LinuxDesktop::Gnome, true, false).unwrap_err();
        assert!(gnome_missing.contains("GNOME") && gnome_missing.contains("gsettings"));
        let gnome_no_schema = resolve_linux_backend_with_tools(
            &LinuxDesktop::Gnome,
            LinuxProxyTools {
                gsettings: true,
                gnome_schema: false,
                ..LinuxProxyTools::default()
            },
        )
        .unwrap_err();
        assert!(gnome_no_schema.contains("org.gnome.system.proxy"));
        assert!(
            !linux_system_proxy_status_from(
                &LinuxDesktop::Gnome,
                LinuxProxyTools {
                    gsettings: true,
                    gnome_schema: false,
                    ..LinuxProxyTools::default()
                },
                "127.0.0.1",
                7890
            )
            .supported
        );

        assert_eq!(
            resolve_linux_backend_with_tools(&LinuxDesktop::Cinnamon, all_tools),
            Ok(LinuxBackendKind::Cinnamon)
        );
        assert!(
            resolve_linux_backend_with_tools(
                &LinuxDesktop::Cinnamon,
                LinuxProxyTools {
                    gsettings: true,
                    gnome_schema: false,
                    ..LinuxProxyTools::default()
                }
            )
            .unwrap_err()
            .contains("org.gnome.system.proxy")
        );

        // MATE uses org.mate.system.proxy when present, falls back to org.gnome.system.proxy
        // when installed, and errors explicitly if neither schema exists.
        assert_eq!(
            resolve_linux_backend_with_tools(&LinuxDesktop::Mate, all_tools),
            Ok(LinuxBackendKind::MateGsettings)
        );
        assert_eq!(
            LinuxBackendKind::MateGsettings.gsettings_schema_prefix(),
            Some("org.mate.system.proxy")
        );
        assert_eq!(
            resolve_linux_backend_with_tools(
                &LinuxDesktop::Mate,
                LinuxProxyTools {
                    mate_schema: false,
                    ..all_tools
                }
            ),
            Ok(LinuxBackendKind::MateGnomeFallback)
        );
        assert_eq!(
            LinuxBackendKind::MateGnomeFallback.gsettings_schema_prefix(),
            Some("org.gnome.system.proxy")
        );
        assert!(
            resolve_linux_backend_with_tools(
                &LinuxDesktop::Mate,
                LinuxProxyTools {
                    gsettings: true,
                    gnome_schema: false,
                    mate_schema: false,
                    ..LinuxProxyTools::default()
                }
            )
            .unwrap_err()
            .contains("org.mate.system.proxy")
        );

        // XFCE uses gsettings only when org.gnome.system.proxy schema is present;
        // otherwise it falls back to xfconf-query even when the gsettings binary exists.
        assert_eq!(
            resolve_linux_backend_with_tools(&LinuxDesktop::Xfce, all_tools),
            Ok(LinuxBackendKind::XfceGsettings)
        );
        assert_eq!(
            resolve_linux_backend_with_tools(
                &LinuxDesktop::Xfce,
                LinuxProxyTools {
                    gsettings: true,
                    gnome_schema: false,
                    xfconf: true,
                    ..LinuxProxyTools::default()
                }
            ),
            Ok(LinuxBackendKind::XfceXfconf)
        );
        assert_eq!(
            resolve_linux_backend_with_tools(
                &LinuxDesktop::Xfce,
                LinuxProxyTools {
                    gsettings: false,
                    gnome_schema: false,
                    xfconf: true,
                    ..LinuxProxyTools::default()
                }
            ),
            Ok(LinuxBackendKind::XfceXfconf)
        );
        assert!(
            resolve_linux_backend_with_tools(
                &LinuxDesktop::Xfce,
                LinuxProxyTools {
                    gsettings: true,
                    gnome_schema: false,
                    xfconf: false,
                    ..LinuxProxyTools::default()
                }
            )
            .unwrap_err()
            .contains("org.gnome.system.proxy")
        );
        assert!(
            resolve_linux_backend_with_tools(&LinuxDesktop::Xfce, LinuxProxyTools::default())
                .unwrap_err()
                .contains("xfconf-query")
        );

        // Unsupported WM returns actionable guidance + terminal env command.
        let wm = LinuxDesktop::UnsupportedWm("Hyprland".to_string());
        let unknown_err = resolve_linux_backend_with_tools(&wm, all_tools).unwrap_err();
        assert!(unknown_err.contains("Hyprland"));
        assert!(unknown_err.contains("TUN") && unknown_err.contains("终端代理命令"));

        let status = linux_system_proxy_status_from(&wm, all_tools, "127.0.0.1", 7890);
        assert_eq!(status.desktop, "unsupported_wm");
        assert_eq!(status.wm_name.as_deref(), Some("Hyprland"));
        assert!(!status.supported);
        assert!(status.backend.is_none());
        assert!(status.reason.as_deref().is_some_and(|r| r.contains("Hyprland")));
        assert!(status.env_command.contains("http://127.0.0.1:7890"));
        assert!(status.env_command.contains("socks5://127.0.0.1:7890"));
    }

    #[derive(Default)]
    struct MockLinuxDriver {
        gsettings: Mutex<std::collections::BTreeMap<(String, String), String>>,
        fail_gsettings_key: Mutex<Option<(String, String)>>,
        kde: Mutex<std::collections::BTreeMap<String, String>>,
        kde_notifies: Mutex<usize>,
        xfconf: Mutex<std::collections::BTreeMap<String, String>>,
    }

    impl MockLinuxDriver {
        fn set_gs(&self, schema: &str, key: &str, value: &str) {
            self.gsettings
                .lock()
                .unwrap()
                .insert((schema.to_string(), key.to_string()), value.to_string());
        }

        fn get_gs(&self, schema: &str, key: &str) -> Option<String> {
            self.gsettings
                .lock()
                .unwrap()
                .get(&(schema.to_string(), key.to_string()))
                .cloned()
        }

        fn fail_gs_once(&self, schema: &str, key: &str) {
            *self.fail_gsettings_key.lock().unwrap() = Some((schema.to_string(), key.to_string()));
        }
    }

    impl LinuxProxyDriver for MockLinuxDriver {
        fn gsettings_get(&self, schema: &str, key: &str) -> Option<String> {
            self.get_gs(schema, key)
        }

        fn gsettings_set(&self, schema: &str, key: &str, value: &str) -> Result<(), String> {
            let should_fail = {
                let mut guard = self.fail_gsettings_key.lock().unwrap();
                if guard
                    .as_ref()
                    .is_some_and(|(s, k)| s == schema && k == key)
                {
                    *guard = None;
                    true
                } else {
                    false
                }
            };
            if should_fail {
                return Err(format!("locked key {schema}.{key}"));
            }
            let formatted = if key == "port" || key == "ignore-hosts" {
                value.to_string()
            } else {
                format!("'{value}'")
            };
            self.set_gs(schema, key, &formatted);
            Ok(())
        }

        fn kde_read(&self, key: &str) -> Option<String> {
            self.kde.lock().unwrap().get(key).cloned()
        }

        fn kde_write(&self, key: &str, value: &str) -> Result<(), String> {
            self.kde
                .lock()
                .unwrap()
                .insert(key.to_string(), value.to_string());
            Ok(())
        }

        fn kde_notify(&self) {
            *self.kde_notifies.lock().unwrap() += 1;
        }

        fn xfconf_get(&self, property: &str) -> Option<String> {
            self.xfconf.lock().unwrap().get(property).cloned()
        }

        fn xfconf_set_string(&self, property: &str, value: &str) -> Result<(), String> {
            self.xfconf
                .lock()
                .unwrap()
                .insert(property.to_string(), value.to_string());
            Ok(())
        }

        fn xfconf_set_int(&self, property: &str, value: &str) -> Result<(), String> {
            self.xfconf
                .lock()
                .unwrap()
                .insert(property.to_string(), value.to_string());
            Ok(())
        }

        fn xfconf_reset(&self, property: &str) -> Result<(), String> {
            self.xfconf.lock().unwrap().remove(property);
            Ok(())
        }
    }

    #[test]
    fn linux_proxy_snapshots_and_restores_original_mate_xfce_and_kde_settings() {
        let ep = ProxyEndpoint {
            host: "127.0.0.1".to_string(),
            port: 7890,
        };
        let ep2 = ProxyEndpoint {
            host: "127.0.0.1".to_string(),
            port: 7891,
        };
        let settings = SystemProxySettings::default();

        // 1) MATE native schema: pre-existing corporate proxy is saved and restored exactly,
        //    and re-applying Billow on a new port does not clobber the original snapshot.
        let driver = MockLinuxDriver::default();
        driver.set_gs("org.mate.system.proxy", "mode", "'manual'");
        driver.set_gs("org.mate.system.proxy", "ignore-hosts", "['corp.local']");
        driver.set_gs("org.mate.system.proxy.http", "host", "'10.0.0.5'");
        driver.set_gs("org.mate.system.proxy.http", "port", "8080");
        driver.set_gs("org.mate.system.proxy.https", "host", "'10.0.0.5'");
        driver.set_gs("org.mate.system.proxy.https", "port", "8443");

        let mut snap = None;
        linux_set_with_driver(
            LinuxBackendKind::MateGsettings,
            &driver,
            &mut snap,
            &ep,
            &settings,
            None,
        )
        .unwrap();
        assert!(linux_matches_with_driver(
            LinuxBackendKind::MateGsettings,
            &driver,
            &ep,
            &settings
        ));
        assert_eq!(driver.get_gs("org.mate.system.proxy.http", "host").as_deref(), Some("'127.0.0.1'"));
        assert_eq!(driver.get_gs("org.mate.system.proxy.http", "port").as_deref(), Some("7890"));

        // Re-apply with port 7891: original 10.0.0.5:8080 snapshot must remain intact.
        linux_set_with_driver(
            LinuxBackendKind::MateGsettings,
            &driver,
            &mut snap,
            &ep2,
            &settings,
            None,
        )
        .unwrap();
        linux_clear_with_driver(LinuxBackendKind::MateGsettings, &driver, &mut snap, &ep2).unwrap();
        assert!(snap.is_none());
        assert_eq!(driver.get_gs("org.mate.system.proxy", "mode").as_deref(), Some("'manual'"));
        assert_eq!(
            driver.get_gs("org.mate.system.proxy", "ignore-hosts").as_deref(),
            Some("['corp.local']")
        );
        assert_eq!(driver.get_gs("org.mate.system.proxy.http", "host").as_deref(), Some("'10.0.0.5'"));
        assert_eq!(driver.get_gs("org.mate.system.proxy.http", "port").as_deref(), Some("8080"));
        assert_eq!(driver.get_gs("org.mate.system.proxy.https", "port").as_deref(), Some("8443"));

        // 2) XFCE xfconf-query backend: no prior keys -> cleanly removed on disable.
        let xfce_driver = MockLinuxDriver::default();
        let mut xfce_snap = None;
        linux_set_with_driver(
            LinuxBackendKind::XfceXfconf,
            &xfce_driver,
            &mut xfce_snap,
            &ep,
            &settings,
            None,
        )
        .unwrap();
        assert!(linux_matches_with_driver(
            LinuxBackendKind::XfceXfconf,
            &xfce_driver,
            &ep,
            &settings
        ));
        linux_clear_with_driver(LinuxBackendKind::XfceXfconf, &xfce_driver, &mut xfce_snap, &ep)
            .unwrap();
        assert!(xfce_driver.xfconf.lock().unwrap().is_empty());

        // 3) KDE backend: pre-existing PAC script is preserved on disable; external overwrite is never clobbered.
        let kde_driver = MockLinuxDriver::default();
        kde_driver.kde_write("ProxyType", "2").unwrap();
        kde_driver
            .kde_write("Proxy Config Script", "http://corp.local/proxy.pac")
            .unwrap();
        let mut kde_snap = None;
        linux_set_with_driver(
            LinuxBackendKind::Kde,
            &kde_driver,
            &mut kde_snap,
            &ep,
            &settings,
            None,
        )
        .unwrap();
        assert!(linux_matches_with_driver(
            LinuxBackendKind::Kde,
            &kde_driver,
            &ep,
            &settings
        ));
        linux_clear_with_driver(LinuxBackendKind::Kde, &kde_driver, &mut kde_snap, &ep).unwrap();
        assert_eq!(kde_driver.kde_read("ProxyType").as_deref(), Some("2"));
        assert_eq!(
            kde_driver.kde_read("Proxy Config Script").as_deref(),
            Some("http://corp.local/proxy.pac")
        );

        // External app overwrites KDE proxy while Billow is active -> clear must leave it alone.
        linux_set_with_driver(
            LinuxBackendKind::Kde,
            &kde_driver,
            &mut kde_snap,
            &ep,
            &settings,
            None,
        )
        .unwrap();
        kde_driver
            .kde_write("httpProxy", "http://10.9.9.9:3128")
            .unwrap();
        kde_driver
            .kde_write("httpsProxy", "http://10.9.9.9:3128")
            .unwrap();
        kde_driver
            .kde_write("socksProxy", "socks://10.9.9.9:3128")
            .unwrap();
        linux_clear_with_driver(LinuxBackendKind::Kde, &kde_driver, &mut kde_snap, &ep).unwrap();
        assert_eq!(
            kde_driver.kde_read("httpProxy").as_deref(),
            Some("http://10.9.9.9:3128")
        );
        assert!(kde_snap.is_none());
    }

    #[test]
    fn linux_proxy_stale_manual_endpoint_on_restart_is_not_captured_and_clears_to_none() {
        let ep = ProxyEndpoint {
            host: "127.0.0.1".to_string(),
            port: 7890,
        };
        let settings = SystemProxySettings::default();

        // 1) gsettings (GNOME/MATE): stale Billow manual proxy survives crash -> new process
        //    starts with snap = None, re-enables, then disables -> must reset to mode = 'none'.
        let gs = MockLinuxDriver::default();
        let mut old_snap = None;
        linux_set_with_driver(LinuxBackendKind::Gnome, &gs, &mut old_snap, &ep, &settings, None)
            .unwrap();
        // Simulate process crash/restart: in-memory snapshot lost.
        let mut restarted_snap = None;
        linux_set_with_driver(
            LinuxBackendKind::Gnome,
            &gs,
            &mut restarted_snap,
            &ep,
            &settings,
            None,
        )
        .unwrap();
        assert!(
            restarted_snap.is_none(),
            "stale Billow manual proxy must not be captured as original snapshot"
        );
        linux_clear_with_driver(LinuxBackendKind::Gnome, &gs, &mut restarted_snap, &ep).unwrap();
        assert_eq!(
            gs.get_gs("org.gnome.system.proxy", "mode").as_deref(),
            Some("'none'")
        );
        assert_eq!(
            gs.get_gs("org.gnome.system.proxy.http", "host").as_deref(),
            Some("''")
        );

        // 2) KDE: stale Billow manual proxy after restart clears cleanly to ProxyType = 0.
        let kde = MockLinuxDriver::default();
        let mut old_kde_snap = None;
        linux_set_with_driver(LinuxBackendKind::Kde, &kde, &mut old_kde_snap, &ep, &settings, None)
            .unwrap();
        let mut restarted_kde_snap = None;
        linux_set_with_driver(
            LinuxBackendKind::Kde,
            &kde,
            &mut restarted_kde_snap,
            &ep,
            &settings,
            None,
        )
        .unwrap();
        assert!(restarted_kde_snap.is_none());
        linux_clear_with_driver(LinuxBackendKind::Kde, &kde, &mut restarted_kde_snap, &ep).unwrap();
        assert_eq!(kde.kde_read("ProxyType").as_deref(), Some("0"));
        assert_eq!(kde.kde_read("httpProxy").as_deref(), Some(""));
        assert_eq!(kde.kde_read("httpsProxy").as_deref(), Some(""));

        // 3) XFCE xfconf: stale Billow manual proxy after restart clears cleanly to mode = none.
        let xfce = MockLinuxDriver::default();
        let mut old_xfce_snap = None;
        linux_set_with_driver(
            LinuxBackendKind::XfceXfconf,
            &xfce,
            &mut old_xfce_snap,
            &ep,
            &settings,
            None,
        )
        .unwrap();
        let mut restarted_xfce_snap = None;
        linux_set_with_driver(
            LinuxBackendKind::XfceXfconf,
            &xfce,
            &mut restarted_xfce_snap,
            &ep,
            &settings,
            None,
        )
        .unwrap();
        assert!(restarted_xfce_snap.is_none());
        linux_clear_with_driver(
            LinuxBackendKind::XfceXfconf,
            &xfce,
            &mut restarted_xfce_snap,
            &ep,
        )
        .unwrap();
        assert_eq!(xfce.xfconf_get("/proxy/mode").as_deref(), Some("none"));
        assert!(xfce.xfconf_get("/proxy/http-host").is_none());
    }

    #[test]
    fn linux_proxy_partial_external_overwrite_preserves_external_http_proxy_and_mode() {
        let ep = ProxyEndpoint {
            host: "127.0.0.1".to_string(),
            port: 7890,
        };
        let settings = SystemProxySettings::default();

        // 1) gsettings: Billow enabled (with a pre-existing 'none' snapshot), then external tool
        //    overwrites http & https while leaving socks pointing at Billow.
        let gs = MockLinuxDriver::default();
        gs.set_gs("org.gnome.system.proxy", "mode", "'none'");
        let mut gs_snap = None;
        linux_set_with_driver(LinuxBackendKind::Gnome, &gs, &mut gs_snap, &ep, &settings, None)
            .unwrap();
        assert!(gs_snap.is_some());
        gs.set_gs("org.gnome.system.proxy.http", "host", "'10.9.9.9'");
        gs.set_gs("org.gnome.system.proxy.http", "port", "3128");
        gs.set_gs("org.gnome.system.proxy.https", "host", "'10.9.9.9'");
        gs.set_gs("org.gnome.system.proxy.https", "port", "3128");

        linux_clear_with_driver(LinuxBackendKind::Gnome, &gs, &mut gs_snap, &ep).unwrap();
        assert!(gs_snap.is_none());
        assert_eq!(
            gs.get_gs("org.gnome.system.proxy", "mode").as_deref(),
            Some("'manual'"),
            "external manual proxy mode must not be reset to none"
        );
        assert_eq!(
            gs.get_gs("org.gnome.system.proxy.http", "host").as_deref(),
            Some("'10.9.9.9'")
        );
        assert_eq!(
            gs.get_gs("org.gnome.system.proxy.http", "port").as_deref(),
            Some("3128")
        );
        assert_eq!(
            gs.get_gs("org.gnome.system.proxy.https", "host").as_deref(),
            Some("'10.9.9.9'")
        );
        assert_eq!(
            gs.get_gs("org.gnome.system.proxy.socks", "host").as_deref(),
            Some("''"),
            "Billow's own leftover socks key should still be cleared"
        );

        // 2) KDE: external tool overwrites httpProxy & httpsProxy while socksProxy remains Billow.
        let kde = MockLinuxDriver::default();
        kde.kde_write("ProxyType", "0").unwrap();
        let mut kde_snap = None;
        linux_set_with_driver(LinuxBackendKind::Kde, &kde, &mut kde_snap, &ep, &settings, None)
            .unwrap();
        assert!(kde_snap.is_some());
        kde.kde_write("httpProxy", "http://10.9.9.9:3128").unwrap();
        kde.kde_write("httpsProxy", "http://10.9.9.9:3128").unwrap();

        linux_clear_with_driver(LinuxBackendKind::Kde, &kde, &mut kde_snap, &ep).unwrap();
        assert!(kde_snap.is_none());
        assert_eq!(kde.kde_read("ProxyType").as_deref(), Some("1"));
        assert_eq!(
            kde.kde_read("httpProxy").as_deref(),
            Some("http://10.9.9.9:3128")
        );
        assert_eq!(
            kde.kde_read("httpsProxy").as_deref(),
            Some("http://10.9.9.9:3128")
        );
        assert_eq!(kde.kde_read("socksProxy").as_deref(), Some(""));

        // 3) XFCE xfconf: external tool overwrites http & https while socks remains Billow.
        let xfce = MockLinuxDriver::default();
        let mut xfce_snap = None;
        linux_set_with_driver(
            LinuxBackendKind::XfceXfconf,
            &xfce,
            &mut xfce_snap,
            &ep,
            &settings,
            None,
        )
        .unwrap();
        assert!(xfce_snap.is_some());
        xfce.xfconf_set_string("/proxy/http-host", "10.9.9.9").unwrap();
        xfce.xfconf_set_int("/proxy/http-port", "3128").unwrap();
        xfce.xfconf_set_string("/proxy/https-host", "10.9.9.9").unwrap();
        xfce.xfconf_set_int("/proxy/https-port", "3128").unwrap();

        linux_clear_with_driver(LinuxBackendKind::XfceXfconf, &xfce, &mut xfce_snap, &ep).unwrap();
        assert!(xfce_snap.is_none());
        assert_eq!(xfce.xfconf_get("/proxy/mode").as_deref(), Some("manual"));
        assert_eq!(xfce.xfconf_get("/proxy/http-host").as_deref(), Some("10.9.9.9"));
        assert_eq!(xfce.xfconf_get("/proxy/http-port").as_deref(), Some("3128"));
        assert_eq!(xfce.xfconf_get("/proxy/https-host").as_deref(), Some("10.9.9.9"));
        assert!(xfce.xfconf_get("/proxy/socks-host").is_none());
        assert!(xfce.xfconf_get("/proxy/socks-port").is_none());
    }

    #[test]
    fn linux_gsettings_manual_write_failure_propagates_error_and_rolls_back_snapshot() {
        let ep = ProxyEndpoint {
            host: "127.0.0.1".to_string(),
            port: 7890,
        };
        let settings = SystemProxySettings::default();
        let driver = MockLinuxDriver::default();
        driver.set_gs("org.gnome.system.proxy", "mode", "'none'");
        driver.set_gs("org.gnome.system.proxy.http", "host", "'10.0.0.2'");
        driver.set_gs("org.gnome.system.proxy.http", "port", "8080");
        driver.fail_gs_once("org.gnome.system.proxy.https", "port");

        let mut snap = None;
        let err = linux_set_with_driver(
            LinuxBackendKind::Gnome,
            &driver,
            &mut snap,
            &ep,
            &settings,
            None,
        )
        .unwrap_err();
        assert!(err.contains("org.gnome.system.proxy.https.port"));
        assert!(snap.is_none(), "rolled-back snapshot should be cleared");
        assert_eq!(
            driver.get_gs("org.gnome.system.proxy", "mode").as_deref(),
            Some("'none'")
        );
        assert_eq!(
            driver.get_gs("org.gnome.system.proxy.http", "host").as_deref(),
            Some("'10.0.0.2'")
        );
        assert_eq!(
            driver.get_gs("org.gnome.system.proxy.http", "port").as_deref(),
            Some("8080")
        );
    }

    struct FailingProxy(String);

    impl SystemProxy for FailingProxy {
        fn set_http_https(&mut self, _endpoint: &ProxyEndpoint) -> Result<(), String> {
            Err(self.0.clone())
        }

        fn clear_if_pointing_at(&mut self, _endpoint: &ProxyEndpoint) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn open_proxy_preserves_specific_backend_error_and_falls_back_when_empty() {
        let mut model = LinkModel {
            platform: ClientPlatform::Desktop,
            capture_ipv6: false,
            tun_wanted: false,
            excluded: Vec::new(),
            included: Vec::new(),
            app_mode: APP_MODE_EXCLUDE.to_string(),
            system_proxy: false,
            tun: false,
            vpn: false,
            connected: false,
            failure: None,
            endpoint: None,
        };
        let specific = "当前 Linux 桌面环境暂不支持自动设置系统代理（仅支持 GNOME 与 KDE Plasma），请改用 TUN 模式或复制终端代理命令";
        let mut failing = FailingProxy(specific.to_string());
        set_system_proxy(&mut model, true, Some(7890), &mut failing);
        assert!(!model.system_proxy);
        assert_eq!(model.failure.as_deref(), Some(specific));

        let mut empty_err = FailingProxy("   ".to_string());
        set_system_proxy(&mut model, true, Some(7890), &mut empty_err);
        assert!(!model.system_proxy);
        assert_eq!(model.failure.as_deref(), Some("系统代理没有打开"));

        model.system_proxy = true;
        model.connected = true;
        model.endpoint = Some(endpoint());
        set_system_proxy(&mut model, true, Some(7891), &mut failing);
        assert!(!model.system_proxy && !model.connected);
        assert!(model.endpoint.is_none(), "do not leave the old 7890 listener selected");
        assert_eq!(model.failure.as_deref(), Some(specific));
    }

    #[test]
    fn linux_tun_getcap_parser_and_sudo_command_builder_handle_all_formats() {
        // Modern libcap format
        assert!(parse_getcap_has_tun_caps(
            "/home/user/.local/share/billow/mihomo cap_net_bind_service,cap_net_admin=ep\n"
        ));
        // Older libcap format
        assert!(parse_getcap_has_tun_caps(
            "/usr/local/bin/billow core = cap_net_admin,cap_net_bind_service+eip\n"
        ));
        // Split clauses
        assert!(parse_getcap_has_tun_caps(
            "/opt/billow/core cap_net_admin=ep cap_net_bind_service=eip\n"
        ));
        // Missing one capability or missing effective bit
        assert!(!parse_getcap_has_tun_caps("/opt/billow/core cap_net_admin=ep\n"));
        assert!(!parse_getcap_has_tun_caps(
            "/opt/billow/core cap_net_admin,cap_net_bind_service=p\n"
        ));
        assert!(!parse_getcap_has_tun_caps(
            "/opt/billow/core cap_net_admin,cap_net_bind_service=ep-e\n"
        ));
        assert!(!parse_getcap_has_tun_caps(""));

        let cmd = build_linux_setcap_command(Path::new("/home/a'b/billow kernel")).unwrap();
        assert_eq!(
            cmd,
            "sudo setcap cap_net_admin,cap_net_bind_service=+ep '/home/a'\\''b/billow kernel'"
        );
        assert!(build_linux_setcap_command(Path::new("")).is_err());
        assert!(build_linux_setcap_command(Path::new("/bad\npath")).is_err());

        let status = linux_tun_status(Some(Path::new("/nonexistent/billow-core")));
        assert_eq!(status.supported, cfg!(all(target_os = "linux", not(target_os = "android"))));
        assert!(!status.ready);
        if status.supported {
            assert!(status.sudo_command.as_deref().is_some_and(|c| c.contains("setcap")));
        }
    }


    #[test]
    fn kill_switch_support_degrades_with_a_reason_instead_of_faking_it() {
        assert_eq!(kill_switch_support(KillSwitchHost::Android), Ok(()));
        assert_eq!(kill_switch_support(KillSwitchHost::Ios), Ok(()));
        assert_eq!(kill_switch_support(KillSwitchHost::MacPacketTunnel), Ok(()));
        assert_eq!(kill_switch_support(KillSwitchHost::Windows { service_ready: true }), Ok(()));
        assert_eq!(kill_switch_support(KillSwitchHost::Windows { service_ready: false }), Err("service_required"));
        assert_eq!(kill_switch_support(KillSwitchHost::Linux { rust_engine: true }), Ok(()));
        assert_eq!(kill_switch_support(KillSwitchHost::Linux { rust_engine: false }), Err("mihomo_linux"));
        assert_eq!(kill_switch_support(KillSwitchHost::MacSetuid), Err("macos_setuid"));
        assert_eq!(kill_switch_support(KillSwitchHost::Other), Err("platform"));
        assert!(kill_switch_needs_tun(KillSwitchHost::Windows { service_ready: true }));
        assert!(kill_switch_needs_tun(KillSwitchHost::Linux { rust_engine: true }));
        assert!(!kill_switch_needs_tun(KillSwitchHost::Android));
        assert!(!kill_switch_needs_tun(KillSwitchHost::MacPacketTunnel));
    }

    #[test]
    fn linux_cleanup_only_targets_the_billow_rust_kernel() {
        assert!(is_rust_kernel_binary(Path::new("/opt/billow/runtime/billow-kernel")));
        assert!(is_rust_kernel_binary(Path::new("billow-kernel.exe")));
        assert!(!is_rust_kernel_binary(Path::new("/opt/billow/mihomo")));
        // A Mihomo binary or a missing file is a no-op success.
        assert_eq!(cleanup_linux_kill_switch(Path::new("/nonexistent/billow-kernel")), Ok(()));
        assert_eq!(cleanup_linux_kill_switch(Path::new("/nonexistent/mihomo")), Ok(()));
    }

    #[test]
    fn host_tun_takes_the_effective_adapter_name_for_the_block() {
        let mut tun = HostTun::with_evidence(|| TunEvidence { linux_node: true, utun: true, windows: true });
        tun.set_kill_switch(true, false, None);
        assert!(tun.tun_device.is_none());
        TunGrant::set_kill_switch_device(&mut tun, Some("Billow".into()));
        assert_eq!(tun.tun_device.as_deref(), Some("Billow"));
        TunGrant::set_kill_switch_device(&mut tun, Some("  ".into()));
        assert!(tun.tun_device.is_none());
    }

    #[test]
    fn host_tun_holds_only_when_the_switch_is_on_and_the_platform_armed() {
        let mut tun = HostTun::with_evidence(|| TunEvidence { linux_node: true, utun: true, windows: true });
        assert!(!tun.hold_kill_switch());
        tun.set_kill_switch(true, false, Some("Meta".into()));
        tun.set_enabled(true).unwrap();
        // Only Windows (service) and Linux (Rust kernel) arm; elsewhere nothing holds.
        let armed = tun.kill_switch_armed();
        assert_eq!(tun.hold_kill_switch(), armed);
        if !cfg!(any(target_os = "windows", target_os = "linux")) {
            assert!(!armed);
        }
        tun.set_enabled(false).unwrap();
        assert!(!tun.kill_switch_armed() && !tun.hold_kill_switch());
        tun.set_kill_switch(false, false, None);
        tun.release_kill_switch();
        assert!(!tun.hold_kill_switch());
    }

    #[test]
    fn host_vpn_forwards_kill_switch_hold_resume_and_flag_to_the_bridge() {
        #[derive(Default)]
        struct Shared {
            flag: Option<bool>,
            holds: usize,
            resumes: usize,
        }
        struct HoldBridge(std::sync::Arc<Mutex<Shared>>);
        impl VpnBridge for HoldBridge {
            fn prepare(&mut self) -> Result<bool, String> {
                Ok(true)
            }
            fn start(&mut self, _filter: &AppFilter, _capture_ipv6: bool) -> Result<i32, String> {
                Ok(3)
            }
            fn stop(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn set_kill_switch(&mut self, enabled: bool) {
                self.0.lock().unwrap().flag = Some(enabled);
            }
            fn hold(&mut self) -> bool {
                let mut shared = self.0.lock().unwrap();
                shared.holds += 1;
                shared.flag == Some(true)
            }
            fn resume(&mut self) {
                self.0.lock().unwrap().resumes += 1;
            }
        }
        let shared = std::sync::Arc::new(Mutex::new(Shared::default()));
        let mut vpn = HostVpn::new(Box::new(HoldBridge(std::sync::Arc::clone(&shared))));
        assert!(!vpn.hold_kill_switch(), "Kotlin defaults to off");
        vpn.set_kill_switch(true);
        assert!(vpn.hold_kill_switch());
        vpn.resume_kill_switch();
        let shared = shared.lock().unwrap();
        assert_eq!((shared.flag, shared.holds, shared.resumes), (Some(true), 2, 1));
        assert!(vpn.calls().iter().any(|call| call == "kill_switch:true"));
        // The default bridge holds nothing, so Rust closes as before.
        let mut plain = HostVpn::new(Box::new(RecordingVpn::granted()));
        assert!(!plain.hold_kill_switch());
    }

    #[test]
    fn android_status_publishes_node_delay_and_mode_only_while_connected() {
        let mut publisher = StatusPublisher::default();
        let link = LinkStatus {
            connected: true,
            profile: Some("p".into()),
            node: Some("HK 01".into()),
            delay_ms: Some(120),
            mode: Some("rule".into()),
            ..LinkStatus::default()
        };
        let connected = publisher.changed(AndroidStatus::of(&link, false, crate::i18n::Locale::En)).unwrap();
        assert_eq!(connected.node.as_deref(), Some("HK 01"));
        assert_eq!(connected.delay_ms, Some(120));
        assert_eq!(connected.mode.as_deref(), Some("rule"));
        // The mode button state alone is a change the widget renders.
        let global = LinkStatus { mode: Some("global".into()), ..link.clone() };
        assert!(publisher.changed(AndroidStatus::of(&global, false, crate::i18n::Locale::En)).is_some());
        let idle = LinkStatus { connected: false, ..link };
        let idle = AndroidStatus::of(&idle, false, crate::i18n::Locale::En);
        assert!(idle.node.is_none() && idle.delay_ms.is_none());
        assert_eq!(idle.mode.as_deref(), Some("rule"), "the mode buttons still show the mode");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_runtime_bridge_plans_firewall_with_lan_guard_and_persistent_wfp_rules() {
        use std::collections::BTreeSet;
        use crate::engine::Engine;
        use crate::profile::{KernelSettings, app_rules, inbounds};
        use crate::wsl::{WslAdapterInfo, WslNetworkMode, resolve_detection};

        let mut settings = KernelSettings::default();
        settings.allow_lan = Some(true);
        settings.custom_inbounds = vec![inbounds::CustomInbound {
            id: "jp".into(),
            name: "Japan".into(),
            enabled: true,
            protocol: inbounds::CustomInboundProtocol::Mixed,
            port: 7891,
            allow_lan: true,
            udp: true,
            ..Default::default()
        }];
        settings.wsl_proxy = inbounds::WslInboundConfig {
            enabled: true,
            port: 7898,
            udp: true,
            ..Default::default()
        };
        let wsl_det = resolve_detection(
            true,
            true,
            Some(WslNetworkMode::Nat),
            None,
            Some(WslAdapterInfo {
                name: "vEthernet (WSL)".into(),
                ipv4: "172.24.16.1".into(),
                prefix_len: 20,
                subnet_cidr: "172.24.16.0/20".into(),
            }),
        );

        // When NOT narrowed: main (TCP+UDP) + custom jp (TCP+UDP) + WSL (TCP+UDP) = 6 rules.
        let unnarrowed = windows_runtime::plan_all_inbound_firewall_rules(
            Engine::Rust,
            &settings,
            7890,
            false,
            &wsl_det,
            None,
        );
        assert_eq!(unnarrowed.len(), 6);

        // When narrowed by LAN Exposure Guard: main & custom LAN rules are cleared; only scoped WSL subnet rules remain!
        let narrowed = windows_runtime::plan_all_inbound_firewall_rules(
            Engine::Rust,
            &settings,
            7890,
            true,
            &wsl_det,
            None,
        );
        assert_eq!(narrowed.len(), 2);
        assert!(narrowed.iter().all(|r| r.inbound_id == "wsl"));

        // Persistent WFP bridge translates app_routing & passes T2's planner cleanly.
        settings.persistent_kill_switch = true;
        settings.dns.block_ipv6 = true;
        settings.app_routing = app_rules::AppRoutingConfig {
            enabled: true,
            rules: vec![
                app_rules::AppRule {
                    id: "cursor".into(),
                    name: "Cursor".into(),
                    action: app_rules::AppRuleAction::Proxy,
                    target_type: app_rules::AppRuleTargetType::Group,
                    target: Some("AI".into()),
                    process_paths: vec![r"C:\Apps\Cursor\Cursor.exe".into()],
                    kill_switch: true,
                    ..Default::default()
                },
                app_rules::AppRule {
                    id: "node-filtered".into(),
                    name: "Node".into(),
                    action: app_rules::AppRuleAction::Proxy,
                    process_paths: vec![r"C:\Program Files\nodejs\node.exe".into()],
                    cwd_prefixes: vec![r"C:\Work".into()],
                    kill_switch: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let mut avail = BTreeSet::new();
        avail.insert("AI".to_string());
        let wfp_cfg = windows_runtime::build_persistent_wfp_config(
            &settings,
            Some(&avail),
            true,
            Some(PathBuf::from(r"C:\Billow\billow-kernel.exe")),
            Some(PathBuf::from(r"C:\Billow\billow-service.exe")),
            Some("Billow".into()),
            Some("192.168.1.1".into()),
        );
        let plan = crate::win_service::plan_persistent_kill_switch_filters(&wfp_cfg).unwrap();
        assert!(!plan.persistent_filters.is_empty());
        // Shared-runtime rule with CWD filter must be skipped by WFP planner!
        assert!(
            plan.skipped_rules
                .iter()
                .any(|s| s.rule_id == "node-filtered"),
            "shared runtime cmdline/CWD rule must never get image-level WFP lock"
        );

        // Empty available_targets set (e.g. empty/failed profile) must Fail-Closed and emit
        // weight-13 target-unavailable dynamic block instead of Fail-Open Wintun permit!
        let empty_avail = BTreeSet::new();
        let empty_wfp_cfg = windows_runtime::build_persistent_wfp_config(
            &settings,
            Some(&empty_avail),
            true,
            Some(PathBuf::from(r"C:\Billow\billow-kernel.exe")),
            Some(PathBuf::from(r"C:\Billow\billow-service.exe")),
            Some("Billow".into()),
            Some("192.168.1.1".into()),
        );
        let empty_plan =
            crate::win_service::plan_persistent_kill_switch_filters(&empty_wfp_cfg).unwrap();
        assert!(
            empty_plan
                .dynamic_filters
                .iter()
                .any(|f| f.name.contains("billow-dks-app-target-unavailable") && f.weight == 13),
            "empty available_targets must trigger weight-13 target-unavailable block: {:?}",
            empty_plan.dynamic_filters
        );
    }
}
