use std::net::UdpSocket;
use std::path::PathBuf;
use std::sync::OnceLock;

static BG_HANDLE: OnceLock<tokio::runtime::Handle> = OnceLock::new();

pub(crate) fn init_bg_runtime(handle: tokio::runtime::Handle) {
    let _ = BG_HANDLE.set(handle);
}

pub(crate) struct BgTask(Option<tokio::task::JoinHandle<()>>);

impl BgTask {
    pub(crate) fn abort(&self) {
        if let Some(handle) = &self.0 {
            handle.abort();
        }
    }
}

pub(crate) fn spawn_bg<F: std::future::Future<Output = ()> + Send + 'static>(fut: F) -> BgTask {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        return BgTask(Some(handle.spawn(fut)));
    }
    if let Some(handle) = BG_HANDLE.get() {
        return BgTask(Some(handle.spawn(fut)));
    }
    BgTask(None)
}

pub(crate) struct PacketStaging {
    pub home: PathBuf,
    pub geo: PathBuf,
    pub cache: PathBuf,
}

impl PacketStaging {
    pub fn with_staged_rust_resources<T>(
        &self,
        _yaml: &str,
        _f: impl FnOnce(&str, &std::path::Path) -> Result<T, crate::ios_vpn::IosVpnError>,
    ) -> Result<T, crate::ios_vpn::IosVpnError> {
        Err(crate::ios_vpn::IosVpnError::host(
            "Apple Packet Tunnel is unavailable on headless server",
        ))
    }
}

pub(crate) fn macos_tray_speed_sample(_up: u64, _down: u64) {}

pub(crate) fn controller_metrics_requested() -> (Option<crate::diagnostics::TrafficCadence>, bool) {
    (Some(crate::diagnostics::TrafficCadence::Live), true)
}

pub(crate) fn android_traffic_available() -> bool {
    false
}

pub(crate) fn android_metric_demand() -> bool {
    false
}

pub(crate) fn wake_android_status() {}

pub(crate) fn lan_ipv4() -> Option<String> {
    ipv4_towards(std::net::Ipv4Addr::new(8, 8, 8, 8))
}

pub(crate) fn ipv4_towards(peer: std::net::Ipv4Addr) -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect((peer, 80)).ok()?;
    let addr = sock.local_addr().ok()?;
    match addr.ip() {
        std::net::IpAddr::V4(ip) if !ip.is_loopback() => Some(ip.to_string()),
        _ => None,
    }
}

pub mod hotkeys {
    use std::collections::BTreeMap;

    pub fn clean_bindings(raw: &BTreeMap<String, String>) -> BTreeMap<String, String> {
        raw.iter()
            .filter(|(k, v)| !k.trim().is_empty() && !v.trim().is_empty())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

pub mod shutdown {
    use std::process::Command;

    pub fn configure_helper_process(_cmd: &mut Command) {}

    pub fn suppress_background_work() -> bool {
        false
    }

    pub fn terminate_current_process_if_shutting_down() {}
}

pub mod tray {
    pub fn proxy_env_command(host: &str, port: u16, windows: bool) -> String {
        if windows {
            format!(
                "$env:http_proxy=\"http://{host}:{port}\"; $env:https_proxy=\"http://{host}:{port}\"; $env:all_proxy=\"socks5://{host}:{port}\""
            )
        } else {
            format!(
                "export http_proxy=http://{host}:{port} https_proxy=http://{host}:{port} all_proxy=socks5://{host}:{port}"
            )
        }
    }
}

pub mod win_service {
    use serde::Serialize;

    #[derive(Debug, Clone, Serialize)]
    pub struct WinServiceStatus {
        pub supported: bool,
        pub installed: bool,
        pub running: bool,
        pub version: Option<String>,
        pub expected_version: Option<String>,
        pub state: String,
        pub message: Option<String>,
    }

    impl WinServiceStatus {
        pub fn unsupported() -> Self {
            Self {
                supported: false,
                installed: false,
                running: false,
                version: None,
                expected_version: None,
                state: "unsupported".to_string(),
                message: None,
            }
        }
    }

    pub struct WinServiceSession;

    impl WinServiceSession {
        pub fn try_connect(
            _config: &std::path::Path,
            _home: &std::path::Path,
            _kernel_path: &std::path::Path,
            _engine: crate::engine::Engine,
            _tun: bool,
        ) -> Result<Option<Self>, String> {
            Ok(None)
        }

        pub fn stop(&mut self) {}
    }

    pub fn kill_switch_arm(_allow_lan: bool) -> Result<(), String> {
        Err("Windows service is unavailable on headless server".to_string())
    }

    pub fn kill_switch_disarm() -> Result<(), String> {
        Ok(())
    }
}

pub mod ios_vpn {
    use serde::{Deserialize, Serialize};
    use std::path::{Path, PathBuf};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct IosEngineState {
        pub engine: String,
        pub installed: bool,
        pub connected: bool,
        pub details_available: bool,
        pub version: Option<String>,
        pub engine_version: Option<String>,
        pub resource_dir: Option<PathBuf>,
        pub started_at_ms: Option<u64>,
        pub resident_bytes: Option<u64>,
        pub footprint_bytes: Option<u64>,
        pub controller_port: Option<u16>,
        pub in_bytes: Option<u64>,
        pub out_bytes: Option<u64>,
        pub upload_total: Option<u64>,
        pub download_total: Option<u64>,
        pub error: Option<String>,
        pub selected: bool,
    }

    #[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
    pub struct IosTunnelTuning {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub route_exclude_address: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mtu: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dns_hijack: Option<Vec<String>>,
    }

    impl IosTunnelTuning {
        pub fn from_tun_settings(
            _excludes: Option<&[String]>,
            _mtu: u32,
            _dns_hijack: Option<&[String]>,
        ) -> Self {
            Self::default()
        }
    }

    #[derive(Debug, Clone)]
    pub struct IosVpnError {
        pub message: String,
    }

    impl IosVpnError {
        pub fn host(msg: impl Into<String>) -> Self {
            Self {
                message: msg.into(),
            }
        }
    }

    impl std::fmt::Display for IosVpnError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.message)
        }
    }

    pub struct PlatformTransport;

    pub fn mac_packet_tunnel() -> bool {
        false
    }

    pub fn engine_states() -> Result<Vec<IosEngineState>, IosVpnError> {
        Ok(Vec::new())
    }

    pub fn disconnect_tunnel(_transport: &PlatformTransport) -> Result<(), IosVpnError> {
        Ok(())
    }

    pub fn set_mac_recovery(_enabled: bool) -> Result<(), IosVpnError> {
        Ok(())
    }

    pub fn set_on_demand(_enabled: bool, _ssids: &[String]) -> Result<(), IosVpnError> {
        Ok(())
    }

    pub fn prepare_rust_resources(
        _transport: &PlatformTransport,
        _version: &str,
        _directory: &Path,
    ) -> Result<(), IosVpnError> {
        Err(IosVpnError::host("iOS VPN is unavailable on headless server"))
    }

    pub fn prepare_rust_inbound_resources(
        _transport: &PlatformTransport,
        _version: &str,
        _directory: &Path,
        _running: &str,
        _started_at_ms: Option<u64>,
    ) -> Result<(), IosVpnError> {
        Err(IosVpnError::host("iOS VPN is unavailable on headless server"))
    }

    pub fn apply_rust_tunnel_with_tuning(
        _transport: &PlatformTransport,
        _version: &str,
        _directory: &Path,
        _active_version: Option<&str>,
        _restart: bool,
        _tuning: Option<&IosTunnelTuning>,
    ) -> Result<(), IosVpnError> {
        Err(IosVpnError::host("iOS VPN is unavailable on headless server"))
    }

    pub fn secret_get(_account: &str) -> Result<Option<String>, IosVpnError> {
        Ok(None)
    }

    pub fn secret_set(_account: &str, _value: &str) -> Result<(), IosVpnError> {
        Err(IosVpnError::host("Keychain unavailable on headless server"))
    }

    pub fn secret_delete(_account: &str) -> Result<(), IosVpnError> {
        Ok(())
    }
}

pub fn default_server_data_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var("BILLOW_DATA_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc_geteuid() } == 0 {
            return PathBuf::from("/var/lib/billow");
        }
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("billow-server");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".local/share/billow-server");
    }
    PathBuf::from("./billow-data")
}

#[cfg(target_os = "linux")]
unsafe fn libc_geteuid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}
