//! Optional Windows UAC-free background service mode (R4).
//!
//! Single-binary SCM service host:
//! - `--billow-service-run` runs the Windows Service Control Manager loop and
//!   serves a restricted local Named Pipe (`FILE_FLAG_OVERLAPPED`,
//!   `PIPE_REJECT_REMOTE_CLIENTS`, SDDL limited to SYSTEM, Administrators, and
//!   Interactive Users, plus mandatory `QueryFullProcessImageNameW` verification
//!   against the admin-ACL pinned `policy.json`).
//! - `--billow-service-install` / `--billow-service-repair` /
//!   `--billow-service-uninstall` / `--billow-service-restart` are invoked once
//!   under UAC (`ShellExecuteExW("runas")`) when the user explicitly manages
//!   the service from Settings -> TUN Mode.
//! - Dual-edition isolation: Mihomo and Billow Rust use distinct SCM service
//!   names, pipe names, and `%ProgramData%` directories.
//! - Anti-update-lock copy: install copies the executable (and for Rust
//!   edition, `runtime/billow-kernel.exe` + `runtime/wintun.dll`) into an
//!   admin-ACL directory under `%ProgramData%\Billow[\-Rust]\service\` and
//!   writes `policy.json` + `version.txt`.
//! - Strict anchored whitelist validation: every path is checked across all
//!   ancestors for symlinks/reparse points and anchored to trusted roots in
//!   `policy.json`.

#![allow(dead_code)]

use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::engine::Engine;
#[cfg(not(target_os = "windows"))]
use crate::i18n::{self, Key};

pub const FLAG_RUN: &str = "--billow-service-run";
pub const FLAG_INSTALL: &str = "--billow-service-install";
pub const FLAG_UNINSTALL: &str = "--billow-service-uninstall";
pub const FLAG_REPAIR: &str = "--billow-service-repair";
pub const FLAG_RESTART: &str = "--billow-service-restart";
pub const FLAG_UNLOCK_ALL: &str = "--billow-service-unlock-all";
pub const SUBCMD_UNLOCK_ALL: &str = "unlock-all";
pub const FLAG_POLICY_SOURCE: &str = "--policy-source";
pub const FLAG_REPORT_OUT: &str = "--report-out";

pub const MAX_IPC_LINE_BYTES: usize = 128 * 1024;
pub const MAX_OFFLINE_LAN_WHITELIST: usize = 32;

/// Atomic WFP weight hierarchy (`FWP_UINT8`, 0..=15) within Billow's
/// edition-isolated SubLayer (R8):
/// - 15 (dynamic, permit):  loopback, kernel & service self-exemption
/// - 14 (persistent, block): absolute IPv6 leak block (when enabled)
/// - 13 (persistent/dynamic, block): explicit `Block` apps & online unavailable-target Fail-Closed
/// - 12 (dynamic, permit):  Wintun adapter permit for authorized ready targets
/// - 11 (persistent, block): direct DNS 53/853 bypass block (outranks online & offline LAN)
/// - 10 (dynamic, permit):  online DHCP & optional online LAN permit
/// -  9 (persistent, block): default-gateway exclusion (only when covered by offline LAN whitelist)
/// -  8 (persistent, permit): optional offline LAN/NAS whitelist (default OFF)
/// -  5 (persistent, block): per-app Fail-Closed Kill Switch catch-all block
/// -  1 (persistent, block): global Fail-Closed Kill Switch catch-all block
pub const WFP_WEIGHT_DYNAMIC_PERMIT: u8 = 15;
pub const WFP_WEIGHT_PERSISTENT_IPV6_BLOCK: u8 = 14;
pub const WFP_WEIGHT_PERSISTENT_APP_BLOCK: u8 = 13;
pub const WFP_WEIGHT_DYNAMIC_APP_UNAVAILABLE_BLOCK: u8 = 13;
pub const WFP_WEIGHT_DYNAMIC_TUN_PERMIT: u8 = 12;
pub const WFP_WEIGHT_PERSISTENT_SECURITY_BLOCK: u8 = 11;
pub const WFP_WEIGHT_DYNAMIC_LAN_PERMIT: u8 = 10;
pub const WFP_WEIGHT_PERSISTENT_GW_EXCLUDE: u8 = 9;
pub const WFP_WEIGHT_PERSISTENT_OFFLINE_LAN: u8 = 8;
pub const WFP_WEIGHT_PERSISTENT_APP_LOCK: u8 = 5;
pub const WFP_WEIGHT_PERSISTENT_GLOBAL_LOCK: u8 = 1;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl WfpGuid {
    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        Self {
            data1,
            data2,
            data3,
            data4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EditionConfig {
    pub edition: Engine,
    pub service_name: &'static str,
    pub display_name: &'static str,
    pub description: &'static str,
    pub pipe_name: &'static str,
    pub program_data_subdir: &'static str,
    pub service_exe_name: &'static str,
    pub wfp_provider_guid: WfpGuid,
    pub wfp_sublayer_guid: WfpGuid,
    pub wfp_provider_name: &'static str,
    pub wfp_sublayer_name: &'static str,
}

impl EditionConfig {
    pub fn for_engine(engine: Engine) -> Self {
        match engine {
            Engine::Mihomo => Self {
                edition: Engine::Mihomo,
                service_name: "BillowKernelService",
                display_name: "Billow Kernel Service",
                description: "Hosts the privileged Billow Mihomo TUN kernel for local Billow sessions.",
                pipe_name: r"\\.\pipe\billow-kernel-service",
                program_data_subdir: "Billow",
                service_exe_name: "billow-service.exe",
                wfp_provider_guid: WfpGuid::new(
                    0x8B3F_6C10,
                    0x5A2E,
                    0x4D1F,
                    [0x9B, 0x01, 0x42, 0x11, 0x00, 0x00, 0x00, 0x01],
                ),
                wfp_sublayer_guid: WfpGuid::new(
                    0x8B3F_6C10,
                    0x5A2E,
                    0x4D1F,
                    [0x9B, 0x01, 0x42, 0x11, 0x00, 0x00, 0x00, 0x02],
                ),
                wfp_provider_name: "Billow Kernel Service",
                wfp_sublayer_name: "Billow Kill Switch SubLayer",
            },
            Engine::Rust => Self {
                edition: Engine::Rust,
                service_name: "BillowRustKernelService",
                display_name: "Billow Rust Kernel Service",
                description: "Hosts the privileged Billow Rust TUN kernel for local Billow sessions.",
                pipe_name: r"\\.\pipe\billow-rust-kernel-service",
                program_data_subdir: "Billow-Rust",
                service_exe_name: "billow-service.exe",
                wfp_provider_guid: WfpGuid::new(
                    0x8B3F_6C10,
                    0x5A2E,
                    0x4D1F,
                    [0x9B, 0x01, 0x42, 0x11, 0x00, 0x01, 0x00, 0x01],
                ),
                wfp_sublayer_guid: WfpGuid::new(
                    0x8B3F_6C10,
                    0x5A2E,
                    0x4D1F,
                    [0x9B, 0x01, 0x42, 0x11, 0x00, 0x01, 0x00, 0x02],
                ),
                wfp_provider_name: "Billow Rust Kernel Service",
                wfp_sublayer_name: "Billow Rust Kill Switch SubLayer",
            },
        }
    }

    pub fn current() -> Self {
        Self::for_engine(Engine::packaged().unwrap_or(Engine::Mihomo))
    }

    pub fn install_dir(&self, program_data: &Path) -> PathBuf {
        program_data.join(self.program_data_subdir).join("service")
    }

    pub fn service_exe_path(&self, program_data: &Path) -> PathBuf {
        self.install_dir(program_data).join(self.service_exe_name)
    }

    pub fn version_marker_path(&self, program_data: &Path) -> PathBuf {
        self.install_dir(program_data).join("version.txt")
    }

    pub fn policy_path(&self, program_data: &Path) -> PathBuf {
        self.install_dir(program_data).join("policy.json")
    }

    pub fn pinned_rust_kernel_path(&self, program_data: &Path) -> PathBuf {
        self.install_dir(program_data)
            .join("runtime")
            .join("billow-kernel.exe")
    }

    pub fn pinned_rust_wintun_path(&self, program_data: &Path) -> PathBuf {
        self.install_dir(program_data)
            .join("runtime")
            .join("wintun.dll")
    }
}

/// Admin-ACL policy written under `%ProgramData%\Billow[\-Rust]\service\policy.json`
/// during elevated install/repair. The LocalSystem service refuses to trust any
/// connecting client or launch path that falls outside this policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedServicePolicy {
    pub edition: String,
    pub allowed_client_exe: PathBuf,
    #[serde(default)]
    pub mihomo_kernels_root: Option<PathBuf>,
    #[serde(default)]
    pub rust_kernel_exe: Option<PathBuf>,
    #[serde(default)]
    pub rust_kernel_source: Option<PathBuf>,
    #[serde(default)]
    pub allowed_config_roots: Vec<PathBuf>,
    #[serde(default)]
    pub allowed_home_roots: Vec<PathBuf>,
}

/// Inputs passed from the desktop app to the elevated installer when writing
/// `policy.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInstallContext {
    pub client_exe: PathBuf,
    #[serde(default)]
    pub mihomo_kernels_root: Option<PathBuf>,
    #[serde(default)]
    pub rust_kernel_source: Option<PathBuf>,
    #[serde(default)]
    pub allowed_config_roots: Vec<PathBuf>,
    #[serde(default)]
    pub allowed_home_roots: Vec<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    NotInstalled,
    Running,
    Stopped,
    NeedsRepair,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinServiceStatus {
    pub supported: bool,
    pub state: ServiceState,
    pub service_name: String,
    #[serde(default)]
    pub installed_version: Option<String>,
    pub expected_version: String,
    #[serde(default)]
    pub active_kernel_pid: Option<u32>,
    #[serde(default)]
    pub detail: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum PersistentAppTarget {
    ImagePath(PathBuf),
    MsixPackageFamily(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistentAppAction {
    KillSwitch,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistentAppLockRule {
    pub id: String,
    pub target: Option<PersistentAppTarget>,
    pub action: PersistentAppAction,
    /// Shared-runtime rules with cmdline or CWD filters MUST NOT receive
    /// image-level persistent WFP locks (R3 / R8).
    pub has_cmdline_or_cwd_filter: bool,
    /// Rules targeting `DIRECT` MUST NOT enable Kill Switch (R8).
    pub targets_direct: bool,
    /// When `false` (target missing or resolved to DIRECT), dynamic permit is
    /// withheld so the persistent Fail-Closed block activates.
    pub target_available: bool,
    pub allow_lan_whitelist: bool,
}

impl Default for PersistentAppLockRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            target: None,
            action: PersistentAppAction::KillSwitch,
            has_cmdline_or_cwd_filter: false,
            targets_direct: false,
            target_available: true,
            allow_lan_whitelist: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LanWhitelistEntry {
    pub cidr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

impl Default for LanWhitelistEntry {
    fn default() -> Self {
        Self {
            cidr: String::new(),
            port: None,
        }
    }
}

/// Full input to the 6-tier persistent WFP Kill Switch planner (R8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistentKillSwitchConfig {
    /// Global persistent Fail-Closed lock (default OFF).
    pub global_enabled: bool,
    /// Enable Tier 5 IPv6 block (strictly outranks IPv6 direct whitelists).
    pub block_ipv6: bool,
    /// Block direct remote ports 53/853 on Tier 5 whenever any persistent lock is active.
    #[serde(default = "default_true")]
    pub block_dns_bypass: bool,
    /// Default OFF: allow intersecting LAN whitelist CIDRs while offline (Tier 3).
    pub allow_offline_lan_whitelist: bool,
    #[serde(default)]
    pub lan_whitelist: Vec<LanWhitelistEntry>,
    /// Current host default IPv4 gateway; always excluded from LAN whitelist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_gateway_v4: Option<String>,
    #[serde(default)]
    pub app_rules: Vec<PersistentAppLockRule>,
    /// True only while the kernel is actively running and healthy.
    pub online_kernel_running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_exe: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_exe: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun_luid: Option<u64>,
    pub online_allow_lan: bool,
}

impl Default for PersistentKillSwitchConfig {
    fn default() -> Self {
        Self {
            global_enabled: false,
            block_ipv6: false,
            block_dns_bypass: true,
            allow_offline_lan_whitelist: false,
            lan_whitelist: Vec::new(),
            default_gateway_v4: None,
            app_rules: Vec::new(),
            online_kernel_running: false,
            kernel_exe: None,
            service_exe: None,
            tun_interface: None,
            tun_luid: None,
            online_allow_lan: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedPersistentRule {
    pub rule_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PersistentKillSwitchStatus {
    pub supported: bool,
    pub active: bool,
    pub persistent_filter_count: usize,
    pub dynamic_permit_active: bool,
    #[serde(default)]
    pub skipped_rules: Vec<SkippedPersistentRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SessionJobStatus {
    pub session_id: String,
    pub active: bool,
    pub assigned_pids: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct UnlockAllReport {
    pub wfp_filters_removed: usize,
    pub dynamic_session_disarmed: bool,
    pub global_kill_switch_disabled: bool,
    pub disabled_app_kill_switches: usize,
    pub disabled_block_rules: usize,
    pub default_policy_reset_to_direct: bool,
    pub wifi_scene_disabled: bool,
    /// LAN Exposure Guard is explicitly preserved by `unlock-all` (R8).
    pub lan_guard_preserved: bool,
    #[serde(default)]
    pub changed_files: Vec<PathBuf>,
    pub summary: String,
    pub recovery_hint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ServiceRequest {
    Ping,
    Status,
    Launch {
        kernel: PathBuf,
        home: PathBuf,
        config: PathBuf,
        engine: String,
        #[serde(default)]
        tun: bool,
    },
    Stop,
    /// Kill Switch (R5): install the WFP block in a dynamic session owned by
    /// the calling client process. `tun_interface` names the Wintun adapter.
    KillSwitchArm {
        #[serde(default)]
        allow_lan: bool,
        #[serde(default)]
        tun_interface: Option<String>,
    },
    KillSwitchDisarm,
    KillSwitchStatus,
    /// 6-tier persistent WFP Kill Switch sync (R8).
    PersistentKillSwitchSync {
        config: PersistentKillSwitchConfig,
    },
    PersistentKillSwitchStatus,
    /// Emergency unlock-all (R8): clears persistent WFP filters & resets persisted locks.
    UnlockAll {
        #[serde(default)]
        app_data_dirs: Vec<PathBuf>,
    },
    /// Synchronize Windows inbound firewall rules for custom LAN & WSL inbounds (R4, R5, R7).
    SyncFirewallRules {
        input: crate::win_firewall::FirewallSyncInput,
    },
    CleanupFirewallRules,
    /// Service-level `KILL_ON_JOB_CLOSE` session Job Object for strict CLI runs (R6).
    CreateSessionJob {
        session_id: String,
        pid: u32,
        #[serde(default = "default_true")]
        kill_on_close: bool,
    },
    AssignSessionJobPid {
        session_id: String,
        pid: u32,
    },
    ReleaseSessionJob {
        session_id: String,
        #[serde(default)]
        terminate: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServiceResponse {
    Pong {
        version: String,
        edition: String,
        running: bool,
        #[serde(default)]
        pid: Option<u32>,
    },
    Status {
        running: bool,
        #[serde(default)]
        pid: Option<u32>,
        #[serde(default)]
        engine: Option<String>,
    },
    Started {
        pid: u32,
    },
    Stopped,
    Log {
        stream: String,
        line: String,
    },
    Exited {
        #[serde(default)]
        code: Option<i32>,
    },
    Error {
        message: String,
    },
    KillSwitch {
        armed: bool,
    },
    PersistentKillSwitch {
        status: PersistentKillSwitchStatus,
    },
    UnlockAll {
        report: UnlockAllReport,
    },
    FirewallSynced {
        result: crate::win_firewall::FirewallSyncResult,
    },
    SessionJob {
        status: SessionJobStatus,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedLaunch {
    pub kernel: PathBuf,
    pub home: PathBuf,
    pub config: PathBuf,
    pub engine: Engine,
    pub tun: bool,
}

pub fn expected_version_for_edition(edition: Engine) -> &'static str {
    match edition {
        Engine::Mihomo => env!("CARGO_PKG_VERSION"),
        Engine::Rust => {
            static RUST_VERSION: OnceLock<String> = OnceLock::new();
            RUST_VERSION
                .get_or_init(|| {
                    serde_json::from_str::<serde_json::Value>(include_str!(
                        "../tauri.rust.mobile.conf.json"
                    ))
                    .ok()
                    .and_then(|value| {
                        value
                            .get("version")
                            .and_then(|ver| ver.as_str())
                            .map(str::trim)
                            .filter(|ver| !ver.is_empty())
                            .map(str::to_string)
                    })
                    .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string())
                })
                .as_str()
        }
    }
}

pub fn expected_version() -> &'static str {
    expected_version_for_edition(EditionConfig::current().edition)
}

/// Pure status classifier shared by production status queries and unit tests.
pub fn classify_service_state(
    installed: bool,
    scm_running: bool,
    registered_bin_matches: bool,
    policy_valid: bool,
    installed_version: Option<&str>,
    expected_version: &str,
) -> ServiceState {
    if !installed {
        return ServiceState::NotInstalled;
    }
    if !registered_bin_matches || !policy_valid {
        return ServiceState::NeedsRepair;
    }
    if installed_version.map(str::trim) != Some(expected_version.trim()) {
        return ServiceState::NeedsRepair;
    }
    if scm_running {
        ServiceState::Running
    } else {
        ServiceState::Stopped
    }
}

fn has_parent_traversal(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

fn is_valid_mihomo_hash_dir(segment: &str) -> bool {
    // `kernel.rs` uses `files/<64hex>/core.exe` or `files/<64hex>-<pid>-<nonce>/core.exe`.
    if segment.len() < 64 {
        return false;
    }
    let prefix = &segment[..64];
    if !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    if segment.len() == 64 {
        return true;
    }
    let rest = &segment[64..];
    rest.starts_with('-')
        && rest[1..]
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-')
}

fn normalize_for_compare(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    if cfg!(target_os = "windows") {
        stripped
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    } else {
        stripped.trim_end_matches('/').to_string()
    }
}

pub fn paths_equal(a: &Path, b: &Path) -> bool {
    normalize_for_compare(a) == normalize_for_compare(b)
}

pub fn path_within_root(path: &Path, root: &Path) -> bool {
    let p = normalize_for_compare(path);
    let r = normalize_for_compare(root);
    if r.is_empty() {
        return false;
    }
    if p == r {
        return true;
    }
    let sep = if cfg!(target_os = "windows") { '\\' } else { '/' };
    p.starts_with(&r) && p.as_bytes().get(r.len()) == Some(&(sep as u8))
}

/// Checks every ancestor from `path` up to the filesystem root for symlinks
/// (and Windows reparse points) so no attacker can redirect any path segment.
pub fn has_reparse_or_symlink(path: &Path) -> Result<bool, String> {
    let mut current = Some(path);
    while let Some(candidate) = current {
        if candidate.as_os_str().is_empty() {
            break;
        }
        if candidate.parent().is_none() {
            // Reached filesystem root (e.g. `/` or `C:\`).
            break;
        }
        let meta = match std::fs::symlink_metadata(candidate) {
            Ok(meta) => meta,
            Err(_) => {
                current = candidate.parent();
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            return Ok(true);
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Ok(true);
            }
        }
        current = candidate.parent();
    }
    Ok(false)
}

fn rust_runtime_sources(
    source_kernel: &Path,
    client_exe: &Path,
) -> std::io::Result<(PathBuf, PathBuf)> {
    if has_reparse_or_symlink(source_kernel).map_err(std::io::Error::other)? {
        return Err(std::io::Error::other("Billow Rust 内核路径包含非法重解析点"));
    }
    let canonical_src = source_kernel.canonicalize()?;
    let wintun_src = canonical_src
        .parent()
        .map(|dir| dir.join("wintun.dll"))
        .filter(|path| path.is_file())
        .or_else(|| {
            client_exe
                .parent()
                .map(|dir| dir.join("wintun.dll"))
                .filter(|path| path.is_file())
        })
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "未找到 wintun.dll，无法安装 Billow Rust 后台服务",
            )
        })?;
    if has_reparse_or_symlink(&wintun_src).map_err(std::io::Error::other)? {
        return Err(std::io::Error::other("wintun.dll 路径包含非法重解析点"));
    }
    Ok((canonical_src, wintun_src.canonicalize()?))
}

/// Copies `billow-kernel.exe` and its companion `wintun.dll` into the admin-ACL
/// `%ProgramData%\Billow-Rust\service\runtime\` directory so the kernel can load
/// `wintun.dll` from its own directory after reboots and independent of the
/// user's installation folder.
pub fn stage_rust_runtime(
    source_kernel: &Path,
    client_exe: &Path,
    pinned_kernel: &Path,
) -> std::io::Result<(PathBuf, PathBuf)> {
    stage_runtime_checked(source_kernel, client_exe, pinned_kernel, || Ok(()))
}

fn stage_runtime_checked(
    source_kernel: &Path,
    client_exe: &Path,
    pinned_kernel: &Path,
    check: impl Fn() -> std::io::Result<()>,
) -> std::io::Result<(PathBuf, PathBuf)> {
    let (canonical_src, canonical_wintun_src) = rust_runtime_sources(source_kernel, client_exe)?;

    let runtime_dir = pinned_kernel
        .parent()
        .ok_or_else(|| std::io::Error::other("受信任 Billow Rust 运行时目录无效"))?;
    check()?;
    std::fs::create_dir_all(runtime_dir)?;
    if has_reparse_or_symlink(pinned_kernel).map_err(std::io::Error::other)? {
        return Err(std::io::Error::other(
            "受信任 Billow Rust 内核副本路径包含非法重解析点",
        ));
    }
    if !pinned_kernel.exists()
        || !paths_equal(
            &canonical_src,
            &pinned_kernel.canonicalize().unwrap_or_default(),
        )
    {
        check()?;
        std::fs::copy(&canonical_src, pinned_kernel)?;
    }

    let pinned_wintun = runtime_dir.join("wintun.dll");
    if has_reparse_or_symlink(&pinned_wintun).map_err(std::io::Error::other)? {
        return Err(std::io::Error::other(
            "受信任 wintun.dll 副本路径包含非法重解析点",
        ));
    }
    if !pinned_wintun.exists()
        || !paths_equal(
            &canonical_wintun_src,
            &pinned_wintun.canonicalize().unwrap_or_default(),
        )
    {
        check()?;
        std::fs::copy(&canonical_wintun_src, &pinned_wintun)?;
    }

    let pinned_canonical = pinned_kernel
        .canonicalize()
        .unwrap_or_else(|_| pinned_kernel.to_path_buf());
    Ok((pinned_canonical, canonical_src))
}

/// Verifies that the admin-ACL pinned Rust runtime directory contains both
/// `billow-kernel.exe` and its companion `wintun.dll` without symlinks or
/// Windows reparse points.
pub fn validate_pinned_rust_runtime(policy: &TrustedServicePolicy) -> Result<(), String> {
    check_pinned_runtime(policy).map_err(|error| {
        if error.raw_os_error().is_some() {
            "后台服务运行时不可用，请修复后台服务".to_string()
        } else {
            error.to_string()
        }
    })
}

fn check_pinned_runtime(policy: &TrustedServicePolicy) -> std::io::Result<()> {
    use std::io::Error;
    if policy.edition != Engine::Rust.as_str() {
        return Ok(());
    }
    let pinned = policy
        .rust_kernel_exe
        .as_deref()
        .ok_or_else(|| Error::other("后台服务未配置受信任 Billow Rust 内核副本，请修复后台服务"))?;
    let wintun = pinned
        .parent()
        .ok_or_else(|| Error::other("受信任 Billow Rust 运行时目录无效，请修复后台服务"))?
        .join("wintun.dll");
    for path in [pinned, &wintun] {
        if has_reparse_or_symlink(path).map_err(Error::other)?
            || !std::fs::symlink_metadata(path)?.file_type().is_file()
        {
            return Err(Error::other(
                "受信任 Billow Rust 运行时无效，请修复后台服务",
            ));
        }
        std::fs::File::open(path)?;
    }
    Ok(())
}

/// Verifies that the connecting IPC client process executable matches the
/// admin-ACL pinned `allowed_client_exe` in `policy.json`.
pub fn verify_client_image_path(
    actual_client_exe: &Path,
    policy: &TrustedServicePolicy,
) -> Result<(), String> {
    if !actual_client_exe.is_absolute() || has_parent_traversal(actual_client_exe) {
        return Err("IPC 客户端可执行路径无效".to_string());
    }
    if has_reparse_or_symlink(actual_client_exe)? {
        return Err("拒绝来自符号链接或重解析点路径的 IPC 客户端".to_string());
    }
    let actual = actual_client_exe
        .canonicalize()
        .map_err(|_| "无法规范化 IPC 客户端路径".to_string())?;
    let expected = policy
        .allowed_client_exe
        .canonicalize()
        .unwrap_or_else(|_| policy.allowed_client_exe.clone());
    if !paths_equal(&actual, &expected) {
        return Err("拒绝未授权客户端进程访问 Billow 后台服务".to_string());
    }
    Ok(())
}

/// Validates a kernel launch request against the admin-ACL [`TrustedServicePolicy`],
/// enforcing anchored trusted roots, exact binary structure, `.yaml` extension,
/// and full-ancestor symlink/reparse-point checks.
pub fn validate_launch_paths_with_policy(
    kernel: &Path,
    home: &Path,
    config: &Path,
    engine_raw: &str,
    tun: bool,
    policy: &TrustedServicePolicy,
) -> Result<ValidatedLaunch, String> {
    let engine = Engine::parse(engine_raw)?;
    if engine.as_str() != policy.edition {
        return Err("请求启动的内核发行版与当前后台服务不匹配".to_string());
    }
    if !kernel.is_absolute() || !home.is_absolute() || !config.is_absolute() {
        return Err("内核启动路径必须为绝对路径".to_string());
    }
    if has_parent_traversal(kernel) || has_parent_traversal(home) || has_parent_traversal(config) {
        return Err("内核启动路径包含非法相对跳转".to_string());
    }
    if has_reparse_or_symlink(kernel)?
        || has_reparse_or_symlink(config)?
        || has_reparse_or_symlink(home)?
    {
        return Err("拒绝启动包含符号链接或重解析点的内核或配置路径".to_string());
    }

    let kernel_meta =
        std::fs::symlink_metadata(kernel).map_err(|_| "目标内核文件不存在".to_string())?;
    if !kernel_meta.file_type().is_file() {
        return Err("目标内核路径不是普通文件".to_string());
    }
    let config_meta =
        std::fs::symlink_metadata(config).map_err(|_| "目标配置文件不存在".to_string())?;
    if !config_meta.file_type().is_file() {
        return Err("目标配置路径不是普通文件".to_string());
    }
    let home_meta = std::fs::metadata(home).map_err(|_| "目标工作目录不存在".to_string())?;
    if !home_meta.is_dir() {
        return Err("目标工作目录无效".to_string());
    }

    let canonical_kernel = kernel
        .canonicalize()
        .map_err(|_| "无法规范化目标内核路径".to_string())?;
    let canonical_config = config
        .canonicalize()
        .map_err(|_| "无法规范化目标配置路径".to_string())?;
    let canonical_home = home
        .canonicalize()
        .map_err(|_| "无法规范化目标工作目录".to_string())?;

    let ext = canonical_config
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if ext != "yaml" {
        return Err("后台服务仅接受 .yaml 配置文件".to_string());
    }

    let config_allowed = policy
        .allowed_config_roots
        .iter()
        .any(|root| path_within_root(&canonical_config, root));
    if !config_allowed {
        return Err("拒绝加载非受控目录中的配置文件".to_string());
    }

    let home_allowed = policy
        .allowed_home_roots
        .iter()
        .any(|root| path_within_root(&canonical_home, root));
    if !home_allowed {
        return Err("拒绝使用非受控内核工作目录".to_string());
    }

    let resolved_kernel = match engine {
        Engine::Mihomo => {
            let Some(ref kernels_root) = policy.mihomo_kernels_root else {
                return Err("后台服务未配置受信任 Mihomo 内核目录".to_string());
            };
            let files_root = kernels_root.join("files");
            if !path_within_root(&canonical_kernel, &files_root) {
                return Err("拒绝启动受信任内核目录之外的 Mihomo 内核".to_string());
            }
            let file_name = canonical_kernel
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            let hash_dir = canonical_kernel
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            let parent_files = canonical_kernel
                .parent()
                .and_then(|p| p.parent())
                .ok_or_else(|| "Mihomo 内核目录结构无效".to_string())?;
            if file_name != "core.exe"
                || !is_valid_mihomo_hash_dir(hash_dir)
                || !paths_equal(parent_files, &files_root)
            {
                return Err("拒绝启动非白名单 Mihomo 内核文件".to_string());
            }
            canonical_kernel
        }
        Engine::Rust => {
            let Some(ref pinned_exe) = policy.rust_kernel_exe else {
                return Err("后台服务未配置受信任 Billow Rust 内核副本".to_string());
            };
            if has_reparse_or_symlink(pinned_exe)? {
                return Err("受信任 Billow Rust 内核副本包含非法重解析点".to_string());
            }
            let pinned_canonical = pinned_exe
                .canonicalize()
                .map_err(|_| "受信任 Billow Rust 内核副本不存在，请修复后台服务".to_string())?;
            let matches_pinned = paths_equal(&canonical_kernel, &pinned_canonical);
            let matches_source = policy
                .rust_kernel_source
                .as_ref()
                .is_some_and(|src| paths_equal(&canonical_kernel, src));
            if !matches_pinned && !matches_source {
                return Err("拒绝启动非白名单 Billow Rust 内核文件".to_string());
            }
            if tun {
                validate_pinned_rust_runtime(policy)?;
            }
            // Always launch the admin-ACL pinned copy in %ProgramData% so an unprivileged
            // user cannot swap the binary inside a per-user install folder.
            pinned_canonical
        }
    };

    Ok(ValidatedLaunch {
        kernel: resolved_kernel,
        home: canonical_home,
        config: canonical_config,
        engine,
        tun,
    })
}

pub fn decode_request_line(line: &str) -> Result<ServiceRequest, String> {
    if line.len() > MAX_IPC_LINE_BYTES {
        return Err("服务 IPC 请求超过长度上限".to_string());
    }
    serde_json::from_str(line.trim()).map_err(|err| format!("服务 IPC 请求格式无效: {err}"))
}

pub fn encode_response_line(response: &ServiceResponse) -> Result<String, String> {
    let mut text = serde_json::to_string(response).map_err(|err| err.to_string())?;
    text.push('\n');
    Ok(text)
}

// ─────────────────────────── Kill Switch WFP plan (R5) ───────────────────────────

/// WFP layers the Kill Switch filters live in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpLayer {
    ConnectV4,
    ConnectV6,
    RecvAcceptV4,
    RecvAcceptV6,
}

impl WfpLayer {
    pub const ALL: [WfpLayer; 4] = [Self::ConnectV4, Self::ConnectV6, Self::RecvAcceptV4, Self::RecvAcceptV6];

    pub fn is_v6(self) -> bool {
        matches!(self, Self::ConnectV6 | Self::RecvAcceptV6)
    }
}

/// One filter condition; all conditions of a filter must match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WfpCondition {
    /// The policy-validated image path (`FWPM_CONDITION_ALE_APP_ID`).
    AppPath(PathBuf),
    /// Windows MSIX package family name (`FWPM_CONDITION_ALE_PACKAGE_ID`).
    PackageFamily(String),
    /// `FWP_CONDITION_FLAG_IS_LOOPBACK`.
    Loopback,
    /// The Wintun adapter by LUID (`FWPM_CONDITION_IP_LOCAL_INTERFACE`).
    InterfaceLuid(u64),
    /// Fallback when the adapter alias is unknown: `IF_TYPE_PROP_VIRTUAL`.
    InterfaceTypeVirtual,
    /// UDP to a remote port (DHCP / DHCPv6 / DNS 53 / DoQ 853).
    UdpRemotePort(u16),
    /// TCP to a remote port (DNS 53 / DoT 853).
    TcpRemotePort(u16),
    /// Protocol-agnostic remote port match (optional LAN whitelist port).
    RemotePort(u16),
    RemoteV4 { addr: u32, mask: u32 },
    RemoteV6 { addr: [u8; 16], prefix: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpFilterPlan {
    pub name: &'static str,
    pub layer: WfpLayer,
    pub permit: bool,
    /// `FWP_UINT8` weight (0–15): permits outrank lower-weight blocks within the same SubLayer.
    pub weight: u8,
    pub conditions: Vec<WfpCondition>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PersistentWfpPlan {
    pub dynamic_filters: Vec<WfpFilterPlan>,
    pub persistent_filters: Vec<WfpFilterPlan>,
    pub skipped_rules: Vec<SkippedPersistentRule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillSwitchPlanInput {
    pub kernel: PathBuf,
    pub tun_luid: Option<u64>,
    pub allow_lan: bool,
}

const fn v4(a: u8, b: u8, c: u8, d: u8) -> u32 {
    u32::from_be_bytes([a, b, c, d])
}

fn v4_prefix(bits: u8) -> u32 {
    if bits == 0 { 0 } else { u32::MAX << (32 - u32::from(bits)) }
}

/// Private and link-local ranges reachable while `allow_lan` is on.
pub const LAN_V4: [(u32, u8); 5] = [
    (v4(10, 0, 0, 0), 8),
    (v4(172, 16, 0, 0), 12),
    (v4(192, 168, 0, 0), 16),
    (v4(169, 254, 0, 0), 16),
    (v4(224, 0, 0, 0), 4),
];
pub const LAN_V6: [([u8; 16], u8); 3] = [
    ([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 10),
    ([0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 7),
    ([0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 8),
];

/// The filters the service installs for an armed Kill Switch: on every
/// ALE connect / accept layer (v4 and v6) loopback, the kernel image, the
/// Wintun adapter, DHCP and (optionally) private ranges are permitted, and a
/// condition-less block catches everything else. Pure, so it is unit tested;
/// the service turns it into `FwpmFilterAdd0` calls.
pub fn plan_kill_switch_filters(input: &KillSwitchPlanInput) -> Vec<WfpFilterPlan> {
    let mut plan = Vec::new();
    for layer in WfpLayer::ALL {
        let mut permit = |name: &'static str, conditions: Vec<WfpCondition>| {
            plan.push(WfpFilterPlan { name, layer, permit: true, weight: 15, conditions });
        };
        permit("billow-ks-loopback", vec![WfpCondition::Loopback]);
        permit("billow-ks-kernel", vec![WfpCondition::AppPath(input.kernel.clone())]);
        permit(
            "billow-ks-tun",
            vec![match input.tun_luid {
                Some(luid) => WfpCondition::InterfaceLuid(luid),
                None => WfpCondition::InterfaceTypeVirtual,
            }],
        );
        if matches!(layer, WfpLayer::ConnectV4 | WfpLayer::ConnectV6) {
            let dhcp = if layer.is_v6() { 547 } else { 67 };
            permit("billow-ks-dhcp", vec![WfpCondition::UdpRemotePort(dhcp)]);
        }
        if input.allow_lan {
            if layer.is_v6() {
                for (addr, prefix) in LAN_V6 {
                    permit("billow-ks-lan", vec![WfpCondition::RemoteV6 { addr, prefix }]);
                }
            } else {
                for (addr, bits) in LAN_V4 {
                    permit("billow-ks-lan", vec![WfpCondition::RemoteV4 { addr, mask: v4_prefix(bits) }]);
                }
            }
        }
        plan.push(WfpFilterPlan { name: "billow-ks-block", layer, permit: false, weight: 0, conditions: Vec::new() });
    }
    plan
}

fn is_private_v4_cidr(addr: std::net::Ipv4Addr, prefix: u8) -> bool {
    let octets = addr.octets();
    (octets[0] == 10 && prefix >= 8)
        || (octets[0] == 172 && (16..=31).contains(&octets[1]) && prefix >= 12)
        || (octets[0] == 192 && octets[1] == 168 && prefix >= 16)
        || (octets[0] == 100 && (64..=127).contains(&octets[1]) && prefix >= 10) // Tailscale CGNAT
        || (octets[0] == 169 && octets[1] == 254 && prefix >= 16)
}

fn is_private_v6_cidr(addr: std::net::Ipv6Addr, prefix: u8) -> bool {
    let seg0 = addr.segments()[0];
    ((seg0 & 0xfe00) == 0xfc00 && prefix >= 7) || ((seg0 & 0xffc0) == 0xfe80 && prefix >= 10)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedPrivateRange {
    V4 { addr: u32, mask: u32, prefix: u8 },
    V6 { addr: [u8; 16], prefix: u8 },
}

fn parse_private_lan_entry(
    entry: &LanWhitelistEntry,
    default_gw_v4: Option<std::net::Ipv4Addr>,
) -> Option<(ParsedPrivateRange, Option<u16>)> {
    // Absolute security red line (R2 / R3 / R8): ports 53 and 853 are NEVER allowed direct.
    if matches!(entry.port, Some(53 | 853)) {
        return None;
    }
    let trimmed = entry.cidr.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (ip_str, prefix_opt) = match trimmed.split_once('/') {
        Some((a, b)) => (a.trim(), Some(b.trim().parse::<u8>().ok()?)),
        None => (trimmed, None),
    };
    let ip: std::net::IpAddr = ip_str.parse().ok()?;
    match ip {
        std::net::IpAddr::V4(v4_ip) => {
            let prefix = prefix_opt.unwrap_or(32);
            if prefix == 0 || prefix > 32 || !is_private_v4_cidr(v4_ip, prefix) {
                return None;
            }
            let mask = v4_prefix(prefix);
            let net = u32::from(v4_ip) & mask;
            // Exclude host default gateway from direct LAN whitelist (R3 / R8).
            if let Some(gw) = default_gw_v4 {
                if (u32::from(gw) & mask) == net && prefix == 32 {
                    return None;
                }
            }
            Some((ParsedPrivateRange::V4 { addr: net, mask, prefix }, entry.port))
        }
        std::net::IpAddr::V6(v6_ip) => {
            let prefix = prefix_opt.unwrap_or(128);
            if prefix == 0 || prefix > 128 || !is_private_v6_cidr(v6_ip, prefix) {
                return None;
            }
            let mask = u128::MAX << (128 - u32::from(prefix));
            let net = (u128::from(v6_ip) & mask).to_be_bytes();
            Some((ParsedPrivateRange::V6 { addr: net, prefix }, entry.port))
        }
    }
}

fn is_windows_or_native_absolute_path(path: &Path) -> bool {
    if path.is_absolute() {
        return true;
    }
    let Some(s) = path.to_str() else {
        return false;
    };
    let b = s.as_bytes();
    (b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b[2] == b'\\' || b[2] == b'/'))
        || s.starts_with(r"\\")
}

fn app_target_condition(target: &PersistentAppTarget) -> Option<WfpCondition> {
    match target {
        PersistentAppTarget::ImagePath(path) => {
            if path.as_os_str().is_empty()
                || !is_windows_or_native_absolute_path(path)
                || has_parent_traversal(path)
                || path
                    .to_str()
                    .map(|s| s.split(['\\', '/']).any(|seg| seg == ".."))
                    .unwrap_or(false)
            {
                None
            } else {
                Some(WfpCondition::AppPath(path.clone()))
            }
        }
        PersistentAppTarget::MsixPackageFamily(family) => {
            let clean = family.trim();
            if clean.is_empty()
                || clean.len() > 128
                || !clean
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
            {
                None
            } else {
                Some(WfpCondition::PackageFamily(clean.to_string()))
            }
        }
    }
}

/// Plans the atomic WFP filter set for Persistent Kill Switch (R8):
/// - Weight 15 (dynamic, permit):  loopback, kernel & service self-exemption;
/// - Weight 14 (persistent, block): absolute IPv6 leak block (when enabled);
/// - Weight 13 (persistent/dynamic, block): explicit `Block` app rules + online
///   unavailable-target (`!target_available`) Fail-Closed blocks;
/// - Weight 12 (dynamic, permit):  Wintun adapter permit for authorized ready targets
///   (above direct DNS block so TUN transparent DNS 53 reaches the kernel, while
///   below `Block` and `!target_available` Fail-Closed);
/// - Weight 11 (persistent, block): direct DNS 53/853 bypass block (global when
///   `global_enabled`, strictly per-app when per-app only; outranks online & offline LAN);
/// - Weight 10 (dynamic, permit):  online DHCP & optional online LAN permit;
/// - Weight  9 (persistent, block): exact default-gateway exclusion (deduplicated,
///   emitted only when covered by an active offline LAN whitelist entry, and strictly
///   per-app when `global_enabled == false`);
/// - Weight  8 (persistent, permit): optional offline LAN/NAS whitelist (default OFF);
/// - Weight  5 (persistent, block): per-app Fail-Closed Kill Switch catch-all block;
/// - Weight  1 (persistent, block): global Fail-Closed Kill Switch catch-all block.
///
/// Rejects (`Err`) any Kill Switch app rule bound to `DIRECT`, and skips (recording
/// in `skipped_rules`) shared-runtime rules carrying cmdline or CWD filters.
pub fn plan_persistent_kill_switch_filters(
    cfg: &PersistentKillSwitchConfig,
) -> Result<PersistentWfpPlan, String> {
    let mut skipped_rules = Vec::new();
    let mut eligible_block_apps: Vec<(String, WfpCondition)> = Vec::new();
    let mut eligible_ks_apps: Vec<(String, WfpCondition, bool, bool)> = Vec::new();

    for rule in &cfg.app_rules {
        if rule.action == PersistentAppAction::KillSwitch && rule.targets_direct {
            return Err(format!(
                "规则「{}」绑定目标为 DIRECT，禁止启用持久化 WFP Kill Switch（R8）",
                rule.id
            ));
        }
        if rule.has_cmdline_or_cwd_filter {
            skipped_rules.push(SkippedPersistentRule {
                rule_id: rule.id.clone(),
                reason: "shared_runtime_filter".to_string(),
            });
            continue;
        }
        let Some(target) = rule.target.as_ref() else {
            skipped_rules.push(SkippedPersistentRule {
                rule_id: rule.id.clone(),
                reason: "missing_target".to_string(),
            });
            continue;
        };
        let Some(cond) = app_target_condition(target) else {
            skipped_rules.push(SkippedPersistentRule {
                rule_id: rule.id.clone(),
                reason: "invalid_target".to_string(),
            });
            continue;
        };
        match rule.action {
            PersistentAppAction::Block => eligible_block_apps.push((rule.id.clone(), cond)),
            PersistentAppAction::KillSwitch => eligible_ks_apps.push((
                rule.id.clone(),
                cond,
                rule.allow_lan_whitelist,
                rule.target_available,
            )),
        }
    }

    let push_unique_cond = |list: &mut Vec<WfpCondition>, cond: &WfpCondition| {
        if !list.contains(cond) {
            list.push(cond.clone());
        }
    };

    let mut unique_block_conds: Vec<WfpCondition> = Vec::new();
    for (_, cond) in &eligible_block_apps {
        push_unique_cond(&mut unique_block_conds, cond);
    }

    let mut unique_ks_conds: Vec<WfpCondition> = Vec::new();
    let mut unique_ready_ks_conds: Vec<WfpCondition> = Vec::new();
    let mut unique_unavailable_ks_conds: Vec<WfpCondition> = Vec::new();
    let mut unique_lan_whitelist_ks_conds: Vec<WfpCondition> = Vec::new();
    for (_, cond, allow_lan, target_available) in &eligible_ks_apps {
        push_unique_cond(&mut unique_ks_conds, cond);
        if *target_available {
            push_unique_cond(&mut unique_ready_ks_conds, cond);
        } else {
            push_unique_cond(&mut unique_unavailable_ks_conds, cond);
        }
        if *allow_lan {
            push_unique_cond(&mut unique_lan_whitelist_ks_conds, cond);
        }
    }
    // If a single app condition appears in multiple rules where any one is unavailable,
    // Fail-Closed takes precedence: remove it from ready permits.
    unique_ready_ks_conds.retain(|c| !unique_unavailable_ks_conds.contains(c));

    let mut unique_controlled_conds: Vec<WfpCondition> = Vec::new();
    for cond in &unique_ks_conds {
        push_unique_cond(&mut unique_controlled_conds, cond);
    }
    for cond in &unique_block_conds {
        push_unique_cond(&mut unique_controlled_conds, cond);
    }

    let has_any_persistent_lock =
        cfg.global_enabled || !unique_ks_conds.is_empty() || !unique_block_conds.is_empty();

    let mut persistent_filters = Vec::new();
    let mut dynamic_filters = Vec::new();

    // Weight 14 (block): absolute IPv6 leak block (outranks Wintun, online LAN, offline LAN).
    // Strictly mirrors global vs. per-app isolation semantics (R8/R13):
    // - When `global_enabled == true`, install host-wide PERSISTENT `billow-pks-ipv6-block`.
    // - When `global_enabled == false`, NEVER install host-wide persistent IPv6 blocks: only scope
    //   persistent `billow-pks-ipv6-block` to `unique_controlled_conds` (per-app Kill Switch / Block),
    //   while online host-wide IPv6 protection is enforced by DYNAMIC `billow-dks-ipv6-block` below
    //   so disconnecting, exiting, crashing, or rebooting never leaves unrelated apps without IPv6.
    if cfg.block_ipv6 {
        if cfg.global_enabled {
            for layer in [WfpLayer::ConnectV6, WfpLayer::RecvAcceptV6] {
                persistent_filters.push(WfpFilterPlan {
                    name: "billow-pks-ipv6-block",
                    layer,
                    permit: false,
                    weight: WFP_WEIGHT_PERSISTENT_IPV6_BLOCK,
                    conditions: Vec::new(),
                });
            }
        } else {
            for app_cond in &unique_controlled_conds {
                for layer in [WfpLayer::ConnectV6, WfpLayer::RecvAcceptV6] {
                    persistent_filters.push(WfpFilterPlan {
                        name: "billow-pks-ipv6-block",
                        layer,
                        permit: false,
                        weight: WFP_WEIGHT_PERSISTENT_IPV6_BLOCK,
                        conditions: vec![app_cond.clone()],
                    });
                }
            }
        }
    }

    // Weight 13 (persistent, block): explicit `Block` app rules (outrank Wintun, online LAN, offline LAN).
    for app_cond in &unique_block_conds {
        for layer in WfpLayer::ALL {
            persistent_filters.push(WfpFilterPlan {
                name: "billow-pks-app-block",
                layer,
                permit: false,
                weight: WFP_WEIGHT_PERSISTENT_APP_BLOCK,
                conditions: vec![app_cond.clone()],
            });
        }
    }

    // Weight 11 (persistent, block): direct DNS 53/853 bypass block.
    // - Below Wintun permit (12) so authorized TUN DNS 53 reaches the kernel transparently;
    // - Above online LAN permit (10) and offline LAN whitelist (8) so direct 53/853 is NEVER bypassed;
    // - Scoped per controlled/blocked app when `global_enabled == false` so unrelated apps &
    //   system DNS client are never blocked offline or after reboot.
    if has_any_persistent_lock && cfg.block_dns_bypass {
        let push_dns_block = |filters: &mut Vec<WfpFilterPlan>, app_cond: Option<&WfpCondition>| {
            for layer in [WfpLayer::ConnectV4, WfpLayer::ConnectV6] {
                for port in [53u16, 853u16] {
                    let mut udp_conds = Vec::new();
                    let mut tcp_conds = Vec::new();
                    if let Some(app) = app_cond {
                        udp_conds.push(app.clone());
                        tcp_conds.push(app.clone());
                    }
                    udp_conds.push(WfpCondition::UdpRemotePort(port));
                    tcp_conds.push(WfpCondition::TcpRemotePort(port));
                    filters.push(WfpFilterPlan {
                        name: "billow-pks-dns-udp-block",
                        layer,
                        permit: false,
                        weight: WFP_WEIGHT_PERSISTENT_SECURITY_BLOCK,
                        conditions: udp_conds,
                    });
                    filters.push(WfpFilterPlan {
                        name: "billow-pks-dns-tcp-block",
                        layer,
                        permit: false,
                        weight: WFP_WEIGHT_PERSISTENT_SECURITY_BLOCK,
                        conditions: tcp_conds,
                    });
                }
            }
        };
        if cfg.global_enabled {
            push_dns_block(&mut persistent_filters, None);
        } else {
            for app_cond in &unique_controlled_conds {
                push_dns_block(&mut persistent_filters, Some(app_cond));
            }
        }
    }

    // Weight 8 (persistent, permit) & Weight 9 (persistent, block): optional offline LAN/NAS whitelist
    // (default OFF) and exact default-gateway exclusion.
    let default_gw_v4 = cfg
        .default_gateway_v4
        .as_deref()
        .and_then(|s| s.trim().parse::<std::net::Ipv4Addr>().ok());
    if cfg.allow_offline_lan_whitelist
        && (cfg.global_enabled || !unique_lan_whitelist_ks_conds.is_empty())
    {
        let mut parsed_entries = Vec::new();
        let mut gw_covered_by_whitelist = false;
        for entry in cfg.lan_whitelist.iter().take(MAX_OFFLINE_LAN_WHITELIST) {
            if let Some((range, port)) = parse_private_lan_entry(entry, default_gw_v4) {
                // If IPv6 block is enabled, IPv6 block (weight 14) strictly outranks IPv6 whitelist,
                // so omit IPv6 whitelist permits cleanly.
                if matches!(range, ParsedPrivateRange::V6 { .. }) && cfg.block_ipv6 {
                    continue;
                }
                if let (ParsedPrivateRange::V4 { addr, mask, .. }, Some(gw)) =
                    (range, default_gw_v4)
                {
                    if (u32::from(gw) & mask) == addr {
                        gw_covered_by_whitelist = true;
                    }
                }
                parsed_entries.push((range, port));
            }
        }

        let push_gw_exclude = |filters: &mut Vec<WfpFilterPlan>,
                               app_cond: Option<&WfpCondition>,
                               gw: std::net::Ipv4Addr| {
            for layer in [WfpLayer::ConnectV4, WfpLayer::RecvAcceptV4] {
                let mut conds = Vec::new();
                if let Some(app) = app_cond {
                    conds.push(app.clone());
                }
                conds.push(WfpCondition::RemoteV4 {
                    addr: u32::from(gw),
                    mask: u32::MAX,
                });
                filters.push(WfpFilterPlan {
                    name: "billow-pks-gw-exclude",
                    layer,
                    permit: false,
                    weight: WFP_WEIGHT_PERSISTENT_GW_EXCLUDE,
                    conditions: conds,
                });
            }
        };

        let push_range_filters = |filters: &mut Vec<WfpFilterPlan>,
                                  app_cond: Option<&WfpCondition>,
                                  range: ParsedPrivateRange,
                                  port: Option<u16>| {
            let layers: &[WfpLayer] = match range {
                ParsedPrivateRange::V4 { .. } => &[WfpLayer::ConnectV4, WfpLayer::RecvAcceptV4],
                ParsedPrivateRange::V6 { .. } => &[WfpLayer::ConnectV6, WfpLayer::RecvAcceptV6],
            };
            for &layer in layers {
                let mut conds = Vec::new();
                if let Some(app) = app_cond {
                    conds.push(app.clone());
                }
                match range {
                    ParsedPrivateRange::V4 { addr, mask, .. } => {
                        conds.push(WfpCondition::RemoteV4 { addr, mask });
                    }
                    ParsedPrivateRange::V6 { addr, prefix } => {
                        conds.push(WfpCondition::RemoteV6 { addr, prefix });
                    }
                }
                if let Some(p) = port {
                    if matches!(layer, WfpLayer::ConnectV4 | WfpLayer::ConnectV6) {
                        conds.push(WfpCondition::RemotePort(p));
                    }
                }
                filters.push(WfpFilterPlan {
                    name: "billow-pks-offline-lan",
                    layer,
                    permit: true,
                    weight: WFP_WEIGHT_PERSISTENT_OFFLINE_LAN,
                    conditions: conds,
                });
            }
        };

        if !parsed_entries.is_empty() {
            if cfg.global_enabled {
                if let Some(gw) = default_gw_v4.filter(|_| gw_covered_by_whitelist) {
                    push_gw_exclude(&mut persistent_filters, None, gw);
                }
                for &(range, port) in &parsed_entries {
                    push_range_filters(&mut persistent_filters, None, range, port);
                }
            } else {
                for app_cond in &unique_lan_whitelist_ks_conds {
                    if let Some(gw) = default_gw_v4.filter(|_| gw_covered_by_whitelist) {
                        push_gw_exclude(&mut persistent_filters, Some(app_cond), gw);
                    }
                    for &(range, port) in &parsed_entries {
                        push_range_filters(&mut persistent_filters, Some(app_cond), range, port);
                    }
                }
            }
        }
    }

    // Weight 5 (persistent, block): per-app Fail-Closed Kill Switch catch-all block.
    for app_cond in &unique_ks_conds {
        for layer in WfpLayer::ALL {
            persistent_filters.push(WfpFilterPlan {
                name: "billow-pks-app-lock",
                layer,
                permit: false,
                weight: WFP_WEIGHT_PERSISTENT_APP_LOCK,
                conditions: vec![app_cond.clone()],
            });
        }
    }

    // Weight 1 (persistent, block): global Fail-Closed Kill Switch catch-all block.
    if cfg.global_enabled {
        for layer in WfpLayer::ALL {
            persistent_filters.push(WfpFilterPlan {
                name: "billow-pks-global-lock",
                layer,
                permit: false,
                weight: WFP_WEIGHT_PERSISTENT_GLOBAL_LOCK,
                conditions: Vec::new(),
            });
        }
    }

    // Dynamic online layer: installed ONLY while the kernel is running and healthy.
    // Closing the dynamic session (service crash, stop, kernel exit, reboot) immediately
    // removes all dynamic permits and activates Fail-Closed persistent blocks.
    if cfg.online_kernel_running && (has_any_persistent_lock || cfg.block_ipv6) {
        if let Some(kernel) = cfg.kernel_exe.as_ref() {
            let tun_cond = match cfg.tun_luid {
                Some(luid) => WfpCondition::InterfaceLuid(luid),
                None => WfpCondition::InterfaceTypeVirtual,
            };

            // Weight 14 (dynamic, block): online-only host-wide IPv6 leak block whenever
            // `block_ipv6` is enabled without global persistent Kill Switch. Automatically revoked
            // on disconnect, exit, crash, or reboot so unrelated apps never lose IPv6 offline.
            if cfg.block_ipv6 && !cfg.global_enabled {
                for layer in [WfpLayer::ConnectV6, WfpLayer::RecvAcceptV6] {
                    dynamic_filters.push(WfpFilterPlan {
                        name: "billow-dks-ipv6-block",
                        layer,
                        permit: false,
                        weight: WFP_WEIGHT_PERSISTENT_IPV6_BLOCK,
                        conditions: Vec::new(),
                    });
                }
            }

            // Weight 13 (dynamic, block): online Fail-Closed for Kill Switch apps whose bound
            // proxy target is currently missing/unavailable (outranks Wintun 12 & online LAN 10).
            for app_cond in &unique_unavailable_ks_conds {
                for layer in WfpLayer::ALL {
                    dynamic_filters.push(WfpFilterPlan {
                        name: "billow-dks-app-target-unavailable",
                        layer,
                        permit: false,
                        weight: WFP_WEIGHT_DYNAMIC_APP_UNAVAILABLE_BLOCK,
                        conditions: vec![app_cond.clone()],
                    });
                }
            }

            for layer in WfpLayer::ALL {
                // Weight 15 (dynamic, permit): loopback, kernel & service self-exemption ONLY.
                dynamic_filters.push(WfpFilterPlan {
                    name: "billow-dks-loopback",
                    layer,
                    permit: true,
                    weight: WFP_WEIGHT_DYNAMIC_PERMIT,
                    conditions: vec![WfpCondition::Loopback],
                });
                dynamic_filters.push(WfpFilterPlan {
                    name: "billow-dks-kernel",
                    layer,
                    permit: true,
                    weight: WFP_WEIGHT_DYNAMIC_PERMIT,
                    conditions: vec![WfpCondition::AppPath(kernel.clone())],
                });
                if let Some(service) = cfg.service_exe.as_ref() {
                    dynamic_filters.push(WfpFilterPlan {
                        name: "billow-dks-service",
                        layer,
                        permit: true,
                        weight: WFP_WEIGHT_DYNAMIC_PERMIT,
                        conditions: vec![WfpCondition::AppPath(service.clone())],
                    });
                }

                // Weight 12 (dynamic, permit): Wintun adapter permit for authorized ready targets.
                // Strictly below IPv6 block (14), explicit Block apps (13), and unavailable-target
                // Fail-Closed (13), while above direct DNS block (11) so TUN DNS reaches the kernel.
                if !(cfg.block_ipv6 && layer.is_v6()) {
                    if cfg.global_enabled {
                        dynamic_filters.push(WfpFilterPlan {
                            name: "billow-dks-tun",
                            layer,
                            permit: true,
                            weight: WFP_WEIGHT_DYNAMIC_TUN_PERMIT,
                            conditions: vec![tun_cond.clone()],
                        });
                    } else {
                        for app_cond in &unique_ready_ks_conds {
                            dynamic_filters.push(WfpFilterPlan {
                                name: "billow-dks-tun",
                                layer,
                                permit: true,
                                weight: WFP_WEIGHT_DYNAMIC_TUN_PERMIT,
                                conditions: vec![app_cond.clone(), tun_cond.clone()],
                            });
                        }
                    }
                }

                // Weight 10 (dynamic, permit): online DHCP & optional online LAN permit.
                // Strictly below IPv6 block (14), Block apps (13), unavailable-target Fail-Closed
                // (13), and direct DNS 53/853 block (11).
                if matches!(layer, WfpLayer::ConnectV4 | WfpLayer::ConnectV6)
                    && !(cfg.block_ipv6 && layer.is_v6())
                {
                    let dhcp = if layer.is_v6() { 547 } else { 67 };
                    dynamic_filters.push(WfpFilterPlan {
                        name: "billow-dks-dhcp",
                        layer,
                        permit: true,
                        weight: WFP_WEIGHT_DYNAMIC_LAN_PERMIT,
                        conditions: vec![WfpCondition::UdpRemotePort(dhcp)],
                    });
                }
                if cfg.online_allow_lan && !(cfg.block_ipv6 && layer.is_v6()) {
                    let push_online_lan = |filters: &mut Vec<WfpFilterPlan>,
                                           app_cond: Option<&WfpCondition>| {
                        if layer.is_v6() {
                            for (addr, prefix) in LAN_V6 {
                                let mut conds = Vec::new();
                                if let Some(app) = app_cond {
                                    conds.push(app.clone());
                                }
                                conds.push(WfpCondition::RemoteV6 { addr, prefix });
                                filters.push(WfpFilterPlan {
                                    name: "billow-dks-lan",
                                    layer,
                                    permit: true,
                                    weight: WFP_WEIGHT_DYNAMIC_LAN_PERMIT,
                                    conditions: conds,
                                });
                            }
                        } else {
                            for (addr, bits) in LAN_V4 {
                                let mut conds = Vec::new();
                                if let Some(app) = app_cond {
                                    conds.push(app.clone());
                                }
                                conds.push(WfpCondition::RemoteV4 {
                                    addr,
                                    mask: v4_prefix(bits),
                                });
                                filters.push(WfpFilterPlan {
                                    name: "billow-dks-lan",
                                    layer,
                                    permit: true,
                                    weight: WFP_WEIGHT_DYNAMIC_LAN_PERMIT,
                                    conditions: conds,
                                });
                            }
                        }
                    };
                    if cfg.global_enabled {
                        push_online_lan(&mut dynamic_filters, None);
                    } else {
                        for app_cond in &unique_ready_ks_conds {
                            push_online_lan(&mut dynamic_filters, Some(app_cond));
                        }
                    }
                }
            }
        }
    }

    Ok(PersistentWfpPlan {
        dynamic_filters,
        persistent_filters,
        skipped_rules,
    })
}

/// Validates that `app_data_dirs` requested over LocalSystem IPC belong strictly
/// to the trusted policy config roots (or their immediate app-data parent) and
/// contain no symlinks or reparse points at any ancestor.
pub fn validate_unlock_all_dirs_with_policy(
    app_data_dirs: &[PathBuf],
    policy: &TrustedServicePolicy,
) -> Result<Vec<PathBuf>, String> {
    let mut trusted_dirs: Vec<PathBuf> = Vec::new();
    let mut push_trusted = |p: PathBuf| {
        let resolved = p.canonicalize().unwrap_or(p);
        if !trusted_dirs.iter().any(|existing| paths_equal(existing, &resolved)) {
            trusted_dirs.push(resolved);
        }
    };
    for root in &policy.allowed_config_roots {
        if has_reparse_or_symlink(root)? {
            continue;
        }
        if let Some(parent) = root.parent() {
            if !has_reparse_or_symlink(parent)? {
                push_trusted(parent.to_path_buf());
            }
        }
        push_trusted(root.clone());
    }
    if trusted_dirs.is_empty() {
        return Err("后台服务策略缺少受信任的数据目录白名单".to_string());
    }

    let mut validated: Vec<PathBuf> = Vec::new();
    for dir in app_data_dirs {
        if dir.as_os_str().is_empty() || !dir.is_absolute() || has_parent_traversal(dir) {
            return Err(format!("拒绝操作非法数据目录路径: {}", dir.display()));
        }
        if has_reparse_or_symlink(dir)? {
            return Err(format!(
                "拒绝操作包含符号链接或重解析点的数据目录: {}",
                dir.display()
            ));
        }
        let check_path = if dir.exists() {
            dir.canonicalize()
                .map_err(|e| format!("无法规范化数据目录 {}: {e}", dir.display()))?
        } else {
            dir.clone()
        };
        if !trusted_dirs
            .iter()
            .any(|allowed| paths_equal(&check_path, allowed))
        {
            return Err(format!(
                "拒绝在策略白名单外的数据目录执行紧急解锁: {}",
                dir.display()
            ));
        }
        if !validated.iter().any(|existing| paths_equal(existing, &check_path)) {
            validated.push(check_path);
        }
    }
    Ok(validated)
}

/// Validates that a firewall synchronization request matches the running service edition.
pub fn validate_firewall_sync_for_edition(
    input: &crate::win_firewall::FirewallSyncInput,
    expected_edition: Engine,
) -> Result<(), String> {
    let requested = input.parsed_edition()?;
    if requested != expected_edition {
        return Err(format!(
            "防火墙同步请求的发行版（{}）与当前后台服务（{}）不匹配",
            requested.as_str(),
            expected_edition.as_str()
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "payload", rename_all = "snake_case")]
enum UnlockAllCliOutput {
    Ok(UnlockAllReport),
    Err(String),
}

fn write_json_atomic(path: &Path, value: &serde_json::Value) -> Result<(), String> {
    if has_reparse_or_symlink(path)? {
        return Err(format!("拒绝写入包含重解析点的目标文件: {}", path.display()));
    }
    let tmp = path.with_extension("json.tmp");
    if has_reparse_or_symlink(&tmp)? {
        return Err(format!("拒绝写入包含重解析点的临时文件: {}", tmp.display()));
    }
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(())
}

fn patch_app_routing_value(
    obj: &mut serde_json::Map<String, serde_json::Value>,
    report: &mut UnlockAllReport,
) -> bool {
    let mut dirty = false;
    if let Some(dp) = obj.get("default_policy").and_then(|v| v.as_str()) {
        if dp.eq_ignore_ascii_case("block") {
            obj.insert(
                "default_policy".to_string(),
                serde_json::Value::String("direct".to_string()),
            );
            report.default_policy_reset_to_direct = true;
            dirty = true;
        }
    }
    if let Some(rules) = obj.get_mut("rules").and_then(|v| v.as_array_mut()) {
        for rule in rules {
            let Some(map) = rule.as_object_mut() else {
                continue;
            };
            for ks_key in ["kill_switch", "persistent_kill_switch"] {
                if map.get(ks_key).and_then(|v| v.as_bool()) == Some(true) {
                    map.insert(ks_key.to_string(), serde_json::Value::Bool(false));
                    report.disabled_app_kill_switches += 1;
                    dirty = true;
                }
            }
            let is_block = map
                .get("action")
                .and_then(|v| v.as_str())
                .is_some_and(|a| a.eq_ignore_ascii_case("block"));
            let is_enabled = map
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            if is_block && is_enabled {
                map.insert("enabled".to_string(), serde_json::Value::Bool(false));
                report.disabled_block_rules += 1;
                dirty = true;
            }
        }
    }
    dirty
}

/// Resets persisted Billow lock states during emergency `unlock-all` (R8):
/// - Disables global & persistent Kill Switch switches;
/// - Disables per-app Kill Switch switches and active `Block` rules;
/// - Resets `default_policy == "block"` to `"direct"`;
/// - Disables network scene automation (`wifi_scene.enabled = false`);
/// - Explicitly PRESERVES `lan_guard` untouched!
pub fn reset_persisted_state_for_unlock_all(app_data_dirs: &[PathBuf]) -> UnlockAllReport {
    let mut report = UnlockAllReport {
        lan_guard_preserved: true,
        ..Default::default()
    };

    for dir in app_data_dirs {
        if has_reparse_or_symlink(dir).unwrap_or(true) {
            continue;
        }
        // 1) shell-state.json: disable wifi_scene, explicitly preserve lan_guard.
        let shell_path = dir.join("shell-state.json");
        if shell_path.is_file() && !has_reparse_or_symlink(&shell_path).unwrap_or(true) {
            if let Ok(bytes) = std::fs::read(&shell_path) {
                if let Ok(mut json) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                    let mut dirty = false;
                    if let Some(ws) = json.get_mut("wifi_scene").and_then(|v| v.as_object_mut()) {
                        if ws.get("enabled").and_then(|v| v.as_bool()) == Some(true) {
                            ws.insert("enabled".to_string(), serde_json::Value::Bool(false));
                            report.wifi_scene_disabled = true;
                            dirty = true;
                        }
                    }
                    if dirty && write_json_atomic(&shell_path, &json).is_ok() {
                        report.changed_files.push(shell_path);
                    }
                }
            }
        }

        // 2) profiles/profiles.json & profiles.json: disable kill switches, Block rules, default block.
        for candidate in [
            dir.join("profiles").join("profiles.json"),
            dir.join("profiles.json"),
        ] {
            if !candidate.is_file() || has_reparse_or_symlink(&candidate).unwrap_or(true) {
                continue;
            }
            if let Ok(bytes) = std::fs::read(&candidate) {
                if let Ok(mut json) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                    let mut dirty = false;
                    if let Some(settings) =
                        json.get_mut("settings").and_then(|v| v.as_object_mut())
                    {
                        for ks_key in [
                            "kill_switch",
                            "persistent_kill_switch",
                            "kill_switch_persistent",
                            "kill_switch_offline_lan_whitelist",
                        ] {
                            if settings.get(ks_key).and_then(|v| v.as_bool()) == Some(true) {
                                settings
                                    .insert(ks_key.to_string(), serde_json::Value::Bool(false));
                                report.global_kill_switch_disabled = true;
                                dirty = true;
                            }
                        }
                        for routing_key in ["app_routing", "app_rules"] {
                            if let Some(ar) = settings
                                .get_mut(routing_key)
                                .and_then(|v| v.as_object_mut())
                            {
                                if patch_app_routing_value(ar, &mut report) {
                                    dirty = true;
                                }
                            }
                        }
                    }
                    if dirty && write_json_atomic(&candidate, &json).is_ok() {
                        report.changed_files.push(candidate);
                    }
                }
            }
        }

        // 3) Optional standalone app-rules.json if stored separately.
        let app_rules_path = dir.join("app-rules.json");
        if app_rules_path.is_file() && !has_reparse_or_symlink(&app_rules_path).unwrap_or(true) {
            if let Ok(bytes) = std::fs::read(&app_rules_path) {
                if let Ok(mut json) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                    if let Some(obj) = json.as_object_mut() {
                        if patch_app_routing_value(obj, &mut report)
                            && write_json_atomic(&app_rules_path, &json).is_ok()
                        {
                            report.changed_files.push(app_rules_path);
                        }
                    }
                }
            }
        }
    }

    finalize_unlock_all_messages(&mut report);
    report
}

pub fn finalize_unlock_all_messages(report: &mut UnlockAllReport) {
    report.lan_guard_preserved = true;
    report.summary = format!(
        "已清理 {} 条持久化 WFP 拦截规则；全局 Kill Switch 关闭={}，停用 {} 条分应用网络锁与 {} 条 Block 规则，默认策略重置直连={}，停用网络场景自动化={}（已保留局域网暴露防护）。",
        report.wfp_filters_removed,
        report.global_kill_switch_disabled,
        report.disabled_app_kill_switches,
        report.disabled_block_rules,
        report.default_policy_reset_to_direct,
        report.wifi_scene_disabled,
    );
    report.recovery_hint = "如需恢复防护，请在 Billow「设置 › TUN 与接管」「规则 › 应用」及「设置 › 网络 › 网络场景自动化」中重新确认并手动开启对应选项。".to_string();
}

/// Client processes that already have an exit watcher lifting the Kill
/// Switch block (R5). Every arm arrives on a new pipe session, so without
/// this each TUN reconnect would add one more thread waiting on the client.
#[derive(Debug, Default)]
#[cfg_attr(not(any(test, target_os = "windows")), allow(dead_code))]
pub struct KillSwitchWatchers {
    watched: std::collections::BTreeSet<u32>,
}

#[cfg_attr(not(any(test, target_os = "windows")), allow(dead_code))]
impl KillSwitchWatchers {
    /// `true` when `pid` has no watcher yet and the caller must start one.
    pub fn claim(&mut self, pid: u32) -> bool {
        self.watched.insert(pid)
    }

    /// The watcher of `pid` finished (process exit or service stop).
    pub fn release(&mut self, pid: u32) {
        self.watched.remove(&pid);
    }

    pub fn len(&self) -> usize {
        self.watched.len()
    }
}

/// Kill Switch client calls (one short pipe connection each). The block is
/// owned by this client process: the service lifts it when the process exits,
/// and the dynamic WFP session disappears with the service.
#[cfg(not(target_os = "windows"))]
pub fn kill_switch_arm(_allow_lan: bool, _tun_interface: Option<&str>) -> Result<(), String> {
    Err(i18n::tr(Key::WinServiceUnsupported).to_string())
}

#[cfg(not(target_os = "windows"))]
pub fn kill_switch_disarm() -> Result<(), String> {
    Err(i18n::tr(Key::WinServiceUnsupported).to_string())
}

#[cfg(not(target_os = "windows"))]
pub fn kill_switch_status() -> Result<bool, String> {
    Err(i18n::tr(Key::WinServiceUnsupported).to_string())
}

#[cfg(not(target_os = "windows"))]
pub fn persistent_kill_switch_sync(
    _config: &PersistentKillSwitchConfig,
) -> Result<PersistentKillSwitchStatus, String> {
    Err(i18n::tr(Key::WinServiceUnsupported).to_string())
}

#[cfg(not(target_os = "windows"))]
pub fn persistent_kill_switch_status() -> Result<PersistentKillSwitchStatus, String> {
    Ok(PersistentKillSwitchStatus::default())
}

#[cfg(not(target_os = "windows"))]
pub fn unlock_all(_app_data_dirs: &[PathBuf]) -> Result<UnlockAllReport, String> {
    Err(i18n::tr(Key::WinServiceUnsupported).to_string())
}

#[cfg(not(target_os = "windows"))]
pub fn sync_firewall_rules(
    _input: &crate::win_firewall::FirewallSyncInput,
) -> Result<crate::win_firewall::FirewallSyncResult, String> {
    Err(i18n::tr(Key::WinServiceUnsupported).to_string())
}

#[cfg(not(target_os = "windows"))]
pub fn cleanup_firewall_rules() -> Result<crate::win_firewall::FirewallSyncResult, String> {
    Err(i18n::tr(Key::WinServiceUnsupported).to_string())
}

#[cfg(not(target_os = "windows"))]
pub fn create_session_job(
    _session_id: &str,
    _pid: u32,
    _kill_on_close: bool,
) -> Result<SessionJobStatus, String> {
    Err(i18n::tr(Key::WinServiceUnsupported).to_string())
}

#[cfg(not(target_os = "windows"))]
pub fn assign_session_job_pid(
    _session_id: &str,
    _pid: u32,
) -> Result<SessionJobStatus, String> {
    Err(i18n::tr(Key::WinServiceUnsupported).to_string())
}

#[cfg(not(target_os = "windows"))]
pub fn release_session_job(
    _session_id: &str,
    _terminate: bool,
) -> Result<SessionJobStatus, String> {
    Err(i18n::tr(Key::WinServiceUnsupported).to_string())
}

// ─────────────────────────── Non-Windows Stubs ───────────────────────────

#[cfg(not(target_os = "windows"))]
pub fn status() -> WinServiceStatus {
    let cfg = EditionConfig::current();
    WinServiceStatus {
        supported: false,
        state: ServiceState::Unsupported,
        service_name: cfg.service_name.to_string(),
        installed_version: None,
        expected_version: expected_version().to_string(),
        active_kernel_pid: None,
        detail: Some(i18n::tr(Key::WinServiceUnsupported).to_string()),
    }
}

#[cfg(not(target_os = "windows"))]
pub fn install() -> Result<WinServiceStatus, String> {
    Err(i18n::tr(Key::WinServiceUnsupported).to_string())
}

#[cfg(not(target_os = "windows"))]
pub fn install_with_context(_context: &ServiceInstallContext) -> Result<WinServiceStatus, String> {
    Err(i18n::tr(Key::WinServiceUnsupported).to_string())
}

#[cfg(not(target_os = "windows"))]
pub fn repair() -> Result<WinServiceStatus, String> {
    Err(i18n::tr(Key::WinServiceUnsupported).to_string())
}

#[cfg(not(target_os = "windows"))]
pub fn repair_with_context(_context: &ServiceInstallContext) -> Result<WinServiceStatus, String> {
    Err(i18n::tr(Key::WinServiceUnsupported).to_string())
}

#[cfg(not(target_os = "windows"))]
pub fn restart() -> Result<WinServiceStatus, String> {
    Err(i18n::tr(Key::WinServiceUnsupported).to_string())
}

#[cfg(not(target_os = "windows"))]
pub fn uninstall() -> Result<WinServiceStatus, String> {
    Err(i18n::tr(Key::WinServiceUnsupported).to_string())
}

// ─────────────────────────── Windows Implementation ───────────────────────────

#[cfg(target_os = "windows")]
mod platform {
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::c_void;
    use std::fs::File;
    use std::io::{self, BufRead, BufReader, Write};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
    use std::sync::{Arc, Condvar, Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use super::{
        EditionConfig, FLAG_INSTALL, FLAG_POLICY_SOURCE, FLAG_REPAIR, FLAG_REPORT_OUT,
        FLAG_RESTART, FLAG_RUN, FLAG_UNINSTALL, FLAG_UNLOCK_ALL, MAX_IPC_LINE_BYTES,
        PersistentKillSwitchConfig, PersistentKillSwitchStatus, SUBCMD_UNLOCK_ALL,
        ServiceInstallContext, ServiceRequest, ServiceResponse, ServiceState, SessionJobStatus,
        SkippedPersistentRule, TrustedServicePolicy, UnlockAllCliOutput, UnlockAllReport,
        ValidatedLaunch, WinServiceStatus, KillSwitchPlanInput, KillSwitchWatchers, WfpCondition,
        WfpGuid, WfpLayer, classify_service_state, decode_request_line, encode_response_line,
        expected_version, finalize_unlock_all_messages, has_reparse_or_symlink, paths_equal,
        plan_kill_switch_filters, plan_persistent_kill_switch_filters,
        reset_persisted_state_for_unlock_all, stage_runtime_checked,
        validate_firewall_sync_for_edition, validate_launch_paths_with_policy,
        validate_pinned_rust_runtime, validate_unlock_all_dirs_with_policy,
        verify_client_image_path,
    };
    use crate::engine::Engine;

    type Handle = *mut c_void;
    type ScHandle = *mut c_void;
    type ServiceStatusHandle = *mut c_void;
    type PSecurityDescriptor = *mut c_void;

    const INVALID_HANDLE_VALUE: isize = -1;
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    const FLAG_PROGRESS: &str = "--service-progress";
    const ERROR_PIPE_CONNECTED: i32 = 535;
    const ERROR_IO_PENDING: i32 = 997;
    const ERROR_BROKEN_PIPE: i32 = 109;
    const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;
    const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;
    const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
    const ERROR_TIMEOUT: i32 = 1460;
    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;

    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SC_MANAGER_ALL_ACCESS: u32 = 0xF003F;
    const SERVICE_QUERY_CONFIG: u32 = 0x0001;
    const SERVICE_QUERY_STATUS: u32 = 0x0004;
    const SERVICE_START: u32 = 0x0010;
    const SERVICE_STOP: u32 = 0x0020;
    const SERVICE_ALL_ACCESS: u32 = 0xF01FF;

    const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
    const SERVICE_AUTO_START: u32 = 0x0000_0002;
    const SERVICE_ERROR_NORMAL: u32 = 0x0000_0001;

    const SERVICE_STOPPED: u32 = 0x0000_0001;
    const SERVICE_START_PENDING: u32 = 0x0000_0002;
    const SERVICE_STOP_PENDING: u32 = 0x0000_0003;
    const SERVICE_RUNNING: u32 = 0x0000_0004;

    const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
    const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
    const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
    const SERVICE_CONTROL_INTERROGATE: u32 = 0x0000_0004;
    const SERVICE_CONTROL_SHUTDOWN: u32 = 0x0000_0005;
    const SERVICE_CONFIG_DESCRIPTION: u32 = 1;

    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;

    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_SET_QUOTA: u32 = 0x0100;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 258;

    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;

    // Pipe DACL: SYSTEM full, Builtin Administrators full, Interactive Users read/write
    // (always paired with mandatory QueryFullProcessImageNameW verification against policy.json).
    const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
    // Service directory DACL: SYSTEM + Administrators full; Users read/execute only.
    const SERVICE_DIR_SDDL: &str = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GXGR;;;BU)";

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: Handle,
    }

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        security_descriptor: PSecurityDescriptor,
        inherit_handle: i32,
    }

    #[repr(C)]
    struct ServiceStatusRaw {
        service_type: u32,
        current_state: u32,
        controls_accepted: u32,
        win32_exit_code: u32,
        service_specific_exit_code: u32,
        check_point: u32,
        wait_hint: u32,
    }

    #[repr(C)]
    struct ServiceStatusProcess {
        status: ServiceStatusRaw,
        process_id: u32,
        flags: u32,
    }

    #[repr(C)]
    struct ServiceTableEntryW {
        service_name: *const u16,
        service_proc: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
    }

    #[repr(C)]
    struct ServiceDescriptionW {
        description: *mut u16,
    }

    #[repr(C)]
    struct QueryServiceConfigWHeader {
        service_type: u32,
        start_type: u32,
        error_control: u32,
        binary_path_name: *mut u16,
        load_order_group: *mut u16,
        tag_id: u32,
        dependencies: *mut u16,
        service_start_name: *mut u16,
        display_name: *mut u16,
    }

    #[repr(C)]
    struct ShellExecuteInfoW {
        size: u32,
        mask: u32,
        window: Handle,
        verb: *const u16,
        file: *const u16,
        args: *const u16,
        directory: *const u16,
        show: i32,
        instance: Handle,
        id_list: Handle,
        class: *const u16,
        class_key: Handle,
        hot_key: u32,
        icon: Handle,
        process: Handle,
    }

    #[repr(C)]
    #[derive(Default)]
    struct BasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ExtendedLimitInformation {
        basic: BasicLimitInformation,
        io: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenSCManagerW(
            machine_name: *const u16,
            database_name: *const u16,
            desired_access: u32,
        ) -> ScHandle;
        fn OpenServiceW(
            sc_manager: ScHandle,
            service_name: *const u16,
            desired_access: u32,
        ) -> ScHandle;
        fn CreateServiceW(
            sc_manager: ScHandle,
            service_name: *const u16,
            display_name: *const u16,
            desired_access: u32,
            service_type: u32,
            start_type: u32,
            error_control: u32,
            binary_path_name: *const u16,
            load_order_group: *const u16,
            tag_id: *mut u32,
            dependencies: *const u16,
            service_start_name: *const u16,
            password: *const u16,
        ) -> ScHandle;
        fn ChangeServiceConfigW(
            service: ScHandle,
            service_type: u32,
            start_type: u32,
            error_control: u32,
            binary_path_name: *const u16,
            load_order_group: *const u16,
            tag_id: *mut u32,
            dependencies: *const u16,
            service_start_name: *const u16,
            password: *const u16,
            display_name: *const u16,
        ) -> i32;
        fn ChangeServiceConfig2W(service: ScHandle, info_level: u32, info: *mut c_void) -> i32;
        fn QueryServiceConfigW(
            service: ScHandle,
            config: *mut u8,
            buf_size: u32,
            bytes_needed: *mut u32,
        ) -> i32;
        fn QueryServiceStatus(service: ScHandle, status: *mut ServiceStatusRaw) -> i32;
        fn QueryServiceStatusEx(
            service: ScHandle,
            level: u32,
            buffer: *mut u8,
            size: u32,
            needed: *mut u32,
        ) -> i32;
        fn StartServiceW(service: ScHandle, num_args: u32, args: *const *const u16) -> i32;
        fn ControlService(
            service: ScHandle,
            control: u32,
            status: *mut ServiceStatusRaw,
        ) -> i32;
        fn DeleteService(service: ScHandle) -> i32;
        fn CloseServiceHandle(handle: ScHandle) -> i32;
        fn StartServiceCtrlDispatcherW(table: *const ServiceTableEntryW) -> i32;
        fn RegisterServiceCtrlHandlerExW(
            service_name: *const u16,
            handler: unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32,
            context: *mut c_void,
        ) -> ServiceStatusHandle;
        fn SetServiceStatus(handle: ServiceStatusHandle, status: *mut ServiceStatusRaw) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_sd: *const u16,
            revision: u32,
            security_descriptor: *mut PSecurityDescriptor,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            sd: PSecurityDescriptor,
            dacl_present: *mut i32,
            dacl: *mut *mut c_void,
            dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetNamedSecurityInfoW(
            object_name: *mut u16,
            object_type: u32,
            security_info: u32,
            owner: *mut c_void,
            group: *mut c_void,
            dacl: *mut c_void,
            sacl: *mut c_void,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateNamedPipeW(
            name: *const u16,
            open_mode: u32,
            pipe_mode: u32,
            max_instances: u32,
            out_buf_size: u32,
            in_buf_size: u32,
            default_timeout: u32,
            security_attributes: *mut SecurityAttributes,
        ) -> Handle;
        fn ConnectNamedPipe(pipe: Handle, overlapped: *mut Overlapped) -> i32;
        fn DisconnectNamedPipe(pipe: Handle) -> i32;
        fn WaitNamedPipeW(name: *const u16, timeout_ms: u32) -> i32;
        fn GetNamedPipeClientProcessId(pipe: Handle, client_pid: *mut u32) -> i32;
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *mut c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: Handle,
        ) -> Handle;
        fn ReadFile(
            file: Handle,
            buffer: *mut u8,
            bytes_to_read: u32,
            bytes_read: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn WriteFile(
            file: Handle,
            buffer: *const u8,
            bytes_to_write: u32,
            bytes_written: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn GetOverlappedResult(
            file: Handle,
            overlapped: *mut Overlapped,
            bytes_transferred: *mut u32,
            wait: i32,
        ) -> i32;
        fn CancelIoEx(file: Handle, overlapped: *mut Overlapped) -> i32;
        fn CreateEventW(
            attributes: *mut c_void,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> Handle;
        fn SetEvent(event: Handle) -> i32;
        fn OpenEventW(access: u32, inherit: i32, name: *const u16) -> Handle;
        fn CreatePipe(
            read: *mut Handle,
            write: *mut Handle,
            attributes: *mut c_void,
            size: u32,
        ) -> i32;
        fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(
            job: Handle,
            class: i32,
            info: *mut c_void,
            length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn AttachConsole(dw_process_id: u32) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn QueryFullProcessImageNameW(
            process: Handle,
            flags: u32,
            name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
        fn WaitForMultipleObjects(
            count: u32,
            handles: *const Handle,
            wait_all: i32,
            milliseconds: u32,
        ) -> u32;
        fn GetExitCodeProcess(process: Handle, exit_code: *mut u32) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteExW(info: *mut ShellExecuteInfoW) -> i32;
    }

    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoInitializeEx(reserved: Handle, flags: u32) -> i32;
        fn CoUninitialize();
    }

    struct ScGuard(ScHandle);
    impl Drop for ScGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseServiceHandle(self.0) };
            }
        }
    }

    struct LocalMemGuard(*mut c_void);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    fn wide_path(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    fn create_manual_event() -> io::Result<OwnedHandle> {
        let raw = unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
    }

    fn signal_event(event: &OwnedHandle) {
        unsafe { SetEvent(event.as_raw_handle()) };
    }

    fn query_process_image(process: &OwnedHandle) -> io::Result<PathBuf> {
        let mut buf = vec![0u16; 32_768];
        let mut size = buf.len() as u32;
        if unsafe {
            QueryFullProcessImageNameW(process.as_raw_handle(), 0, buf.as_mut_ptr(), &mut size)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(PathBuf::from(std::ffi::OsString::from_wide(
            &buf[..size as usize],
        )))
    }

    // ─────────────── Overlapped Duplex Pipe (Zero Read/Write Deadlock) ───────────────

    struct OverlappedPipe {
        handle: OwnedHandle,
        write_lock: Mutex<()>,
        deadline: Option<Instant>,
    }

    impl OverlappedPipe {
        fn new(handle: OwnedHandle) -> Self {
            Self {
                handle,
                write_lock: Mutex::new(()),
                deadline: None,
            }
        }

        fn raw(&self) -> Handle {
            self.handle.as_raw_handle()
        }

        // Status probes have a single deadline across partial reads and writes.
        // Drain cancelled operations before dropping their stack buffers.
        fn wait_for_io(&self, ov: &mut Overlapped, cancel: Option<Handle>) -> io::Result<()> {
            let timeout = self.deadline.map_or(u32::MAX, |at| {
                at.saturating_duration_since(Instant::now()).as_millis() as u32
            });
            let wait = if let Some(cancel) = cancel {
                let handles = [ov.h_event, cancel];
                unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout) }
            } else {
                unsafe { WaitForSingleObject(ov.h_event, timeout) }
            };
            if wait == WAIT_OBJECT_0 {
                return Ok(());
            }
            let error = match wait {
                WAIT_TIMEOUT => io::Error::from_raw_os_error(ERROR_TIMEOUT),
                1 => io::Error::new(io::ErrorKind::Interrupted, "pipe operation cancelled"),
                _ => io::Error::last_os_error(),
            };
            let mut dummy = 0;
            unsafe {
                CancelIoEx(self.raw(), ov);
                GetOverlappedResult(self.raw(), ov, &mut dummy, 1);
            }
            Err(error)
        }

        fn read_chunk(&self, buf: &mut [u8], cancel: Option<Handle>) -> io::Result<usize> {
            let io_event = create_manual_event()?;
            let mut ov = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: io_event.as_raw_handle(),
            };
            let mut read: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    self.raw(),
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut read,
                    &mut ov,
                )
            };
            if ok != 0 {
                return Ok(read as usize);
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_BROKEN_PIPE) {
                return Ok(0);
            }
            if err.raw_os_error() != Some(ERROR_IO_PENDING) {
                return Err(err);
            }
            self.wait_for_io(&mut ov, cancel)?;
            let mut transferred: u32 = 0;
            if unsafe { GetOverlappedResult(self.raw(), &mut ov, &mut transferred, 1) } == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(ERROR_BROKEN_PIPE) {
                    return Ok(0);
                }
                return Err(err);
            }
            Ok(transferred as usize)
        }

        fn write_all(&self, mut data: &[u8]) -> io::Result<()> {
            let _guard = self
                .write_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let io_event = create_manual_event()?;
            while !data.is_empty() {
                let mut ov = Overlapped {
                    internal: 0,
                    internal_high: 0,
                    offset: 0,
                    offset_high: 0,
                    h_event: io_event.as_raw_handle(),
                };
                let mut written: u32 = 0;
                let ok = unsafe {
                    WriteFile(
                        self.raw(),
                        data.as_ptr(),
                        data.len().min(64 * 1024) as u32,
                        &mut written,
                        &mut ov,
                    )
                };
                let n = if ok != 0 {
                    written as usize
                } else {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(ERROR_IO_PENDING) {
                        return Err(err);
                    }
                    self.wait_for_io(&mut ov, None)?;
                    let mut transferred: u32 = 0;
                    if unsafe { GetOverlappedResult(self.raw(), &mut ov, &mut transferred, 1) } == 0 {
                        return Err(io::Error::last_os_error());
                    }
                    transferred as usize
                };
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "pipe write zero"));
                }
                data = &data[n..];
            }
            Ok(())
        }
    }

    struct OverlappedLineReader {
        pipe: Arc<OverlappedPipe>,
        pending: Vec<u8>,
    }

    impl OverlappedLineReader {
        fn new(pipe: Arc<OverlappedPipe>) -> Self {
            Self {
                pipe,
                pending: Vec::with_capacity(4096),
            }
        }

        fn read_line(&mut self, cancel: Option<Handle>) -> io::Result<Option<String>> {
            loop {
                if let Some(pos) = self.pending.iter().position(|&b| b == b'\n') {
                    let line_bytes: Vec<u8> = self.pending.drain(..=pos).collect();
                    let text = String::from_utf8(line_bytes)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8"))?;
                    return Ok(Some(text));
                }
                if self.pending.len() > MAX_IPC_LINE_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "IPC line exceeded max size",
                    ));
                }
                let mut chunk = [0u8; 4096];
                let n = self.pipe.read_chunk(&mut chunk, cancel)?;
                if n == 0 {
                    if self.pending.is_empty() {
                        return Ok(None);
                    }
                    let tail = std::mem::take(&mut self.pending);
                    let text = String::from_utf8(tail)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8"))?;
                    return Ok(Some(text));
                }
                self.pending.extend_from_slice(&chunk[..n]);
            }
        }
    }

    // ─────────────── Paths & Policy Persistence ───────────────

    fn program_data_root() -> PathBuf {
        std::env::var_os("ProgramData")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
    }

    fn expected_bin_command(cfg: &EditionConfig, program_data: &Path) -> String {
        format!("\"{}\" {}", cfg.service_exe_path(program_data).display(), FLAG_RUN)
    }

    fn read_wide_z(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        unsafe {
            while *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            std::ffi::OsString::from_wide(slice)
                .to_string_lossy()
                .into_owned()
        }
    }

    fn read_policy(cfg: &EditionConfig, root: &Path) -> io::Result<TrustedServicePolicy> {
        let path = cfg.policy_path(root);
        if has_reparse_or_symlink(&path).map_err(io::Error::other)? {
            return Err(io::Error::other("后台服务策略文件包含非法重解析点"));
        }
        let bytes = std::fs::read(path)?;
        let policy: TrustedServicePolicy = serde_json::from_slice(&bytes)
            .map_err(|_| io::Error::other("后台服务策略文件已损坏，请修复服务"))?;
        if policy.edition != cfg.edition.as_str() {
            return Err(io::Error::other("后台服务策略发行版不匹配"));
        }
        Ok(policy)
    }

    fn load_policy(cfg: &EditionConfig) -> Result<TrustedServicePolicy, String> {
        read_policy(cfg, &program_data_root()).map_err(|error| {
            if error.raw_os_error().is_some() {
                "后台服务策略文件不可用，请修复服务".to_string()
            } else {
                error.to_string()
            }
        })
    }

    fn discover_default_install_context(cfg: &EditionConfig) -> Result<ServiceInstallContext, String> {
        let client_exe = std::env::current_exe()
            .and_then(|p| p.canonicalize())
            .map_err(|e| format!("无法定位当前程序路径: {e}"))?;
        let identifier = if cfg.edition == Engine::Rust {
            "app.billow.client.rust"
        } else {
            "app.billow.client"
        };
        let mut config_roots = Vec::new();
        let mut home_roots = Vec::new();
        let mut mihomo_kernels_root = None;

        if let Some(roaming) = std::env::var_os("APPDATA").map(PathBuf::from) {
            let app_dir = roaming.join(identifier);
            let profiles = app_dir.join("profiles");
            let kernels = app_dir.join("kernels");
            config_roots.push(profiles.canonicalize().unwrap_or(profiles.clone()));
            home_roots.push(profiles.canonicalize().unwrap_or(profiles));
            if cfg.edition == Engine::Mihomo {
                mihomo_kernels_root = Some(kernels.canonicalize().unwrap_or(kernels));
            }
        }
        if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            let app_dir = local.join(identifier);
            let profiles = app_dir.join("profiles");
            config_roots.push(profiles.canonicalize().unwrap_or(profiles));
            if cfg.edition == Engine::Mihomo && mihomo_kernels_root.is_none() {
                let kernels = app_dir.join("kernels");
                mihomo_kernels_root = Some(kernels.canonicalize().unwrap_or(kernels));
            }
        }
        if let Some(kh) = crate::resources::kernel_home() {
            home_roots.push(kh.canonicalize().unwrap_or(kh));
        }

        let rust_kernel_source = if cfg.edition == Engine::Rust {
            client_exe
                .parent()
                .map(|dir| dir.join("runtime").join("billow-kernel.exe"))
                .filter(|p| p.is_file())
                .and_then(|p| p.canonicalize().ok())
        } else {
            None
        };

        Ok(ServiceInstallContext {
            client_exe,
            mihomo_kernels_root,
            rust_kernel_source,
            allowed_config_roots: config_roots,
            allowed_home_roots: home_roots,
        })
    }

    fn apply_restricted_dir_acl(dir: &Path) -> io::Result<()> {
        let sddl = wide(SERVICE_DIR_SDDL);
        let mut sd: PSecurityDescriptor = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let _sd_guard = LocalMemGuard(sd);
        let mut present: i32 = 0;
        let mut dacl: *mut c_void = std::ptr::null_mut();
        let mut defaulted: i32 = 0;
        if unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) } == 0
            || present == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut path_w = wide_path(dir);
        let code = unsafe {
            SetNamedSecurityInfoW(
                path_w.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            )
        };
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        Ok(())
    }

    fn create_kill_on_close_job() -> io::Result<OwnedHandle> {
        let raw = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut info = ExtendedLimitInformation::default();
        info.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if unsafe {
            SetInformationJobObject(
                handle.as_raw_handle(),
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                (&mut info as *mut ExtendedLimitInformation).cast(),
                std::mem::size_of::<ExtendedLimitInformation>() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(handle)
    }

    // ─────────────── Global Single-Kernel SCM Runtime State ───────────────

    struct ManagedKernel {
        child: Child,
        controller: Option<crate::nodes::ControllerEndpoint>,
        job: Option<OwnedHandle>,
        session_id: u64,
        pid: u32,
    }

    impl ManagedKernel {
        fn stop_and_wait(&mut self) {
            crate::win_process::detach_tun(&mut self.child, self.controller.as_ref());
            // Closing the kill-on-close Job Object terminates the kernel and any
            // child processes immediately; `wait()` guarantees ports are released
            // before Launch/Stop returns.
            self.job.take();
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    struct ManagedSessionJob {
        job: OwnedHandle,
        owner_client_pid: u32,
        assigned_pids: BTreeSet<u32>,
        kill_on_close: bool,
    }

    impl ManagedSessionJob {
        fn clear_kill_on_close(&self) {
            let mut info = ExtendedLimitInformation::default();
            info.basic.limit_flags = 0;
            unsafe {
                SetInformationJobObject(
                    self.job.as_raw_handle(),
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&mut info as *mut ExtendedLimitInformation).cast(),
                    std::mem::size_of::<ExtendedLimitInformation>() as u32,
                );
            }
        }
    }

    fn create_session_job_object(kill_on_close: bool) -> io::Result<OwnedHandle> {
        let raw = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        if kill_on_close {
            let mut info = ExtendedLimitInformation::default();
            info.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if unsafe {
                SetInformationJobObject(
                    handle.as_raw_handle(),
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&mut info as *mut ExtendedLimitInformation).cast(),
                    std::mem::size_of::<ExtendedLimitInformation>() as u32,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(handle)
    }

    fn assign_pid_to_job(job: &OwnedHandle, pid: u32) -> io::Result<()> {
        if pid == 0 || pid == std::process::id() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "非法会话进程 PID"));
        }
        let proc_raw = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
        if proc_raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let proc_handle = unsafe { OwnedHandle::from_raw_handle(proc_raw) };
        if unsafe { AssignProcessToJobObject(job.as_raw_handle(), proc_handle.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    struct ServiceRuntimeState {
        stop_requested: AtomicBool,
        stop_event: OwnedHandle,
        next_session_id: AtomicU64,
        active_pid: AtomicU32,
        status_handle: Mutex<usize>,
        active_kernel: Mutex<Option<ManagedKernel>>,
        /// Image of the last policy-validated kernel launch; the Kill Switch
        /// permits exactly this AppID.
        last_kernel: Mutex<Option<PathBuf>>,
        /// Armed Kill Switch (R5): closing the dynamic WFP session removes
        /// every filter, so dropping it is the disarm.
        kill_switch: Mutex<Option<(u64, wfp::DynamicSession)>>,
        /// Tier 6 dynamic permit session backing Persistent WFP Kill Switch (R8).
        /// Dropped automatically when kernel stops, service stops, or crashes.
        persistent_dynamic: Mutex<Option<wfp::DynamicSession>>,
        last_skipped_rules: Mutex<Vec<SkippedPersistentRule>>,
        /// Client process whose exit lifts the block; one watcher thread
        /// per client process, however often it re-arms.
        kill_switch_watchers: Mutex<KillSwitchWatchers>,
        /// Client processes whose exit releases their managed CLI session jobs
        /// even after the short IPC pipe connection closes (R6).
        session_job_watchers: Mutex<KillSwitchWatchers>,
        /// Service-level `KILL_ON_JOB_CLOSE` session jobs for strict CLI runs (R6).
        session_jobs: Mutex<BTreeMap<String, ManagedSessionJob>>,
    }

    impl ServiceRuntimeState {
        fn new() -> Self {
            let stop_event = create_manual_event().expect("CreateEventW failed");
            Self {
                stop_requested: AtomicBool::new(false),
                stop_event,
                next_session_id: AtomicU64::new(1),
                active_pid: AtomicU32::new(0),
                status_handle: Mutex::new(0),
                active_kernel: Mutex::new(None),
                last_kernel: Mutex::new(None),
                kill_switch: Mutex::new(None),
                persistent_dynamic: Mutex::new(None),
                last_skipped_rules: Mutex::new(Vec::new()),
                kill_switch_watchers: Mutex::new(KillSwitchWatchers::default()),
                session_job_watchers: Mutex::new(KillSwitchWatchers::default()),
                session_jobs: Mutex::new(BTreeMap::new()),
            }
        }

        fn kill_switch_armed(&self) -> bool {
            self.kill_switch.lock().unwrap_or_else(|p| p.into_inner()).is_some()
        }

        fn disarm_kill_switch(&self) {
            let taken = self.kill_switch.lock().unwrap_or_else(|p| p.into_inner()).take();
            drop(taken);
        }

        fn drop_persistent_dynamic_permits(&self) {
            let taken = self
                .persistent_dynamic
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take();
            drop(taken);
        }

        /// Disarm only while `owner` still holds the block.
        fn disarm_kill_switch_owned_by(&self, owner: u64) {
            let mut guard = self.kill_switch.lock().unwrap_or_else(|p| p.into_inner());
            if guard.as_ref().is_some_and(|(current, _)| *current == owner) {
                let taken = guard.take();
                drop(guard);
                drop(taken);
            }
        }

        /// Arm for `owner`; a new arm replaces the previous session.
        fn arm_kill_switch(&self, owner: u64, allow_lan: bool, tun_interface: Option<&str>) -> Result<(), String> {
            let kernel = self
                .last_kernel
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
                .ok_or_else(|| "内核没有经后台服务启动，无法启用 Kill Switch".to_string())?;
            let tun_luid = tun_interface.and_then(wfp::interface_luid);
            let plan = plan_kill_switch_filters(&KillSwitchPlanInput { kernel, tun_luid, allow_lan });
            let session = wfp::DynamicSession::install(&plan)?;
            let mut guard = self.kill_switch.lock().unwrap_or_else(|p| p.into_inner());
            *guard = Some((owner, session));
            Ok(())
        }

        fn sync_persistent_kill_switch(
            &self,
            edition_cfg: &EditionConfig,
            mut config: PersistentKillSwitchConfig,
        ) -> Result<PersistentKillSwitchStatus, String> {
            if config.kernel_exe.is_none() {
                config.kernel_exe = self
                    .last_kernel
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
            }
            if config.service_exe.is_none() {
                config.service_exe = std::env::current_exe().ok();
            }
            if config.tun_luid.is_none() {
                config.tun_luid = config
                    .tun_interface
                    .as_deref()
                    .and_then(wfp::interface_luid);
            }
            let kernel_running = self.active_pid.load(Ordering::Acquire) != 0;
            config.online_kernel_running = config.online_kernel_running && kernel_running;

            let plan = plan_persistent_kill_switch_filters(&config)?;

            // When enabling online dynamic permits, establish the dynamic session FIRST
            // (after ensuring the persistent Provider/SubLayer on a non-dynamic engine handle).
            // That guarantees zero transient block gap and ensures a dynamic-session failure
            // never strands newly committed persistent blocks in WFP.
            let (persistent_count, dynamic_active) = if !plan.dynamic_filters.is_empty() {
                let dyn_session =
                    wfp::DynamicSession::install_in_sublayer(edition_cfg, &plan.dynamic_filters)?;
                let persistent_count =
                    wfp::sync_persistent_filters(edition_cfg, &plan.persistent_filters)?;
                let mut guard = self
                    .persistent_dynamic
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                *guard = Some(dyn_session);
                (persistent_count, true)
            } else {
                let persistent_count =
                    wfp::sync_persistent_filters(edition_cfg, &plan.persistent_filters)?;
                self.drop_persistent_dynamic_permits();
                (persistent_count, false)
            };

            *self
                .last_skipped_rules
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = plan.skipped_rules.clone();

            Ok(PersistentKillSwitchStatus {
                supported: true,
                active: persistent_count > 0,
                persistent_filter_count: persistent_count,
                dynamic_permit_active: dynamic_active,
                skipped_rules: plan.skipped_rules,
            })
        }

        fn persistent_kill_switch_status(
            &self,
            edition_cfg: &EditionConfig,
        ) -> Result<PersistentKillSwitchStatus, String> {
            let count = wfp::count_persistent_filters(edition_cfg)?;
            let dyn_active = self
                .persistent_dynamic
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_some();
            let skipped_rules = self
                .last_skipped_rules
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            Ok(PersistentKillSwitchStatus {
                supported: true,
                active: count > 0,
                persistent_filter_count: count,
                dynamic_permit_active: dyn_active,
                skipped_rules,
            })
        }

        fn unlock_all(
            &self,
            edition_cfg: &EditionConfig,
            app_data_dirs: &[PathBuf],
        ) -> Result<UnlockAllReport, String> {
            let had_dynamic = self.kill_switch_armed()
                || self
                    .persistent_dynamic
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_some();
            self.disarm_kill_switch();
            self.drop_persistent_dynamic_permits();
            let removed = wfp::unlock_all_wfp(edition_cfg)?;
            let mut report = reset_persisted_state_for_unlock_all(app_data_dirs);
            report.wfp_filters_removed = removed;
            report.dynamic_session_disarmed = had_dynamic;
            finalize_unlock_all_messages(&mut report);
            Ok(report)
        }

        fn create_session_job(
            &self,
            owner_client_pid: u32,
            session_id: String,
            pid: u32,
            kill_on_close: bool,
        ) -> Result<SessionJobStatus, String> {
            if session_id.trim().is_empty() || session_id.len() > 128 {
                return Err("会话 ID 无效".to_string());
            }
            let job = create_session_job_object(kill_on_close)
                .map_err(|e| format!("创建会话 Job Object 失败: {e}"))?;
            assign_pid_to_job(&job, pid)
                .map_err(|e| format!("绑定进程 {pid} 到会话 Job 失败: {e}"))?;
            let mut assigned = BTreeSet::new();
            assigned.insert(pid);
            let mut jobs = self
                .session_jobs
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            jobs.insert(
                session_id.clone(),
                ManagedSessionJob {
                    job,
                    owner_client_pid,
                    assigned_pids: assigned,
                    kill_on_close,
                },
            );
            Ok(SessionJobStatus {
                session_id,
                active: true,
                assigned_pids: 1,
            })
        }

        fn assign_session_job_pid(
            &self,
            owner_client_pid: u32,
            session_id: &str,
            pid: u32,
        ) -> Result<SessionJobStatus, String> {
            let mut jobs = self
                .session_jobs
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let entry = jobs
                .get_mut(session_id)
                .ok_or_else(|| format!("未找到会话 Job: {session_id}"))?;
            if entry.owner_client_pid != owner_client_pid {
                return Err("无权操作其他客户端创建的会话 Job".to_string());
            }
            assign_pid_to_job(&entry.job, pid)
                .map_err(|e| format!("绑定进程 {pid} 到会话 Job 失败: {e}"))?;
            entry.assigned_pids.insert(pid);
            Ok(SessionJobStatus {
                session_id: session_id.to_string(),
                active: true,
                assigned_pids: entry.assigned_pids.len(),
            })
        }

        fn release_session_job(
            &self,
            owner_client_pid: u32,
            session_id: &str,
            terminate: bool,
        ) -> Result<SessionJobStatus, String> {
            let mut jobs = self
                .session_jobs
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(existing) = jobs.get(session_id) {
                if existing.owner_client_pid != owner_client_pid {
                    return Err("无权释放其他客户端创建的会话 Job".to_string());
                }
            }
            if let Some(managed) = jobs.remove(session_id) {
                if !terminate && managed.kill_on_close {
                    managed.clear_kill_on_close();
                }
                drop(managed);
            }
            Ok(SessionJobStatus {
                session_id: session_id.to_string(),
                active: false,
                assigned_pids: 0,
            })
        }

        fn release_session_jobs_owned_by(&self, owner_client_pid: u32) {
            let mut jobs = self
                .session_jobs
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let owned: Vec<String> = jobs
                .iter()
                .filter(|(_, j)| j.owner_client_pid == owner_client_pid)
                .map(|(id, _)| id.clone())
                .collect();
            for id in owned {
                // Dropping with KILL_ON_JOB_CLOSE intact terminates strict child trees on client crash.
                let _ = jobs.remove(&id);
            }
        }

        fn stop_active_kernel(&self) {
            self.drop_persistent_dynamic_permits();
            let taken = self
                .active_kernel
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take();
            if let Some(mut kernel) = taken {
                kernel.stop_and_wait();
            }
            self.active_pid.store(0, Ordering::Release);
        }

        fn stop_if_owned(&self, session_id: u64) {
            let taken = {
                let mut guard = self
                    .active_kernel
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                if guard.as_ref().is_some_and(|k| k.session_id == session_id) {
                    guard.take()
                } else {
                    None
                }
            };
            if let Some(mut kernel) = taken {
                self.drop_persistent_dynamic_permits();
                kernel.stop_and_wait();
                if self.active_pid.load(Ordering::Acquire) == kernel.pid {
                    self.active_pid.store(0, Ordering::Release);
                }
            }
        }

        fn report_status(&self, state: u32, exit_code: u32, wait_hint: u32) {
            let raw = self.status_handle.lock().map(|g| *g).unwrap_or(0);
            if raw == 0 {
                return;
            }
            let mut status = ServiceStatusRaw {
                service_type: SERVICE_WIN32_OWN_PROCESS,
                current_state: state,
                controls_accepted: if state == SERVICE_RUNNING {
                    SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
                } else {
                    0
                },
                win32_exit_code: exit_code,
                service_specific_exit_code: 0,
                check_point: 0,
                wait_hint,
            };
            unsafe { SetServiceStatus(raw as ServiceStatusHandle, &mut status) };
        }
    }

    static SERVICE_STATE: OnceLock<ServiceRuntimeState> = OnceLock::new();

    fn runtime_state() -> &'static ServiceRuntimeState {
        SERVICE_STATE.get_or_init(ServiceRuntimeState::new)
    }

    unsafe extern "system" fn service_ctrl_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        let state = runtime_state();
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                state.stop_requested.store(true, Ordering::SeqCst);
                state.report_status(SERVICE_STOP_PENDING, 0, 5_000);
                signal_event(&state.stop_event);
                state.stop_active_kernel();
                0
            }
            SERVICE_CONTROL_INTERROGATE => 0,
            _ => 120,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let cfg = EditionConfig::current();
        let name_w = wide(cfg.service_name);
        let handle = unsafe {
            RegisterServiceCtrlHandlerExW(
                name_w.as_ptr(),
                service_ctrl_handler,
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() {
            return;
        }
        let state = runtime_state();
        if let Ok(mut slot) = state.status_handle.lock() {
            *slot = handle as usize;
        }
        state.report_status(SERVICE_START_PENDING, 0, 3_000);
        state.report_status(SERVICE_RUNNING, 0, 0);

        run_pipe_server(cfg, state);

        state.stop_active_kernel();
        state.report_status(SERVICE_STOPPED, 0, 0);
    }

    fn create_restricted_pipe(pipe_name: &str) -> io::Result<OwnedHandle> {
        let sddl = wide(PIPE_SDDL);
        let mut sd: PSecurityDescriptor = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let _sd_guard = LocalMemGuard(sd);
        let mut sa = SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as u32,
            security_descriptor: sd,
            inherit_handle: 0,
        };
        let pipe_w = wide(pipe_name);
        let raw = unsafe {
            CreateNamedPipeW(
                pipe_w.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                8,
                64 * 1024,
                64 * 1024,
                0,
                &mut sa,
            )
        };
        if raw.is_null() || raw as isize == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
    }

    fn connect_named_pipe_overlapped(pipe: &OwnedHandle, stop_event: &OwnedHandle) -> io::Result<bool> {
        let connect_event = create_manual_event()?;
        let mut ov = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: connect_event.as_raw_handle(),
        };
        let ok = unsafe { ConnectNamedPipe(pipe.as_raw_handle(), &mut ov) };
        if ok != 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_PIPE_CONNECTED) {
            return Ok(true);
        }
        if err.raw_os_error() != Some(ERROR_IO_PENDING) {
            return Err(err);
        }
        let handles = [connect_event.as_raw_handle(), stop_event.as_raw_handle()];
        let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, u32::MAX) };
        if wait != WAIT_OBJECT_0 {
            unsafe { CancelIoEx(pipe.as_raw_handle(), &mut ov) };
            let mut dummy: u32 = 0;
            unsafe { GetOverlappedResult(pipe.as_raw_handle(), &mut ov, &mut dummy, 1) };
            return Ok(false);
        }
        let mut dummy: u32 = 0;
        if unsafe { GetOverlappedResult(pipe.as_raw_handle(), &mut ov, &mut dummy, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(true)
    }

    fn run_pipe_server(cfg: EditionConfig, state: &'static ServiceRuntimeState) {
        while !state.stop_requested.load(Ordering::Acquire) {
            let pipe = match create_restricted_pipe(cfg.pipe_name) {
                Ok(pipe) => pipe,
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(500));
                    continue;
                }
            };
            match connect_named_pipe_overlapped(&pipe, &state.stop_event) {
                Ok(true) => {}
                Ok(false) => break,
                Err(_) => continue,
            }
            if state.stop_requested.load(Ordering::Acquire) {
                unsafe { DisconnectNamedPipe(pipe.as_raw_handle()) };
                break;
            }
            let Ok(policy) = load_policy(&cfg) else {
                unsafe { DisconnectNamedPipe(pipe.as_raw_handle()) };
                continue;
            };
            let mut client_pid: u32 = 0;
            let pid_ok =
                unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut client_pid) };
            if pid_ok == 0 || client_pid == 0 || client_pid == std::process::id() {
                unsafe { DisconnectNamedPipe(pipe.as_raw_handle()) };
                continue;
            }
            let client_proc_raw = unsafe {
                OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, client_pid)
            };
            if client_proc_raw.is_null() {
                unsafe { DisconnectNamedPipe(pipe.as_raw_handle()) };
                continue;
            }
            let client_proc = unsafe { OwnedHandle::from_raw_handle(client_proc_raw) };
            let client_image = match query_process_image(&client_proc) {
                Ok(path) => path,
                Err(_) => {
                    unsafe { DisconnectNamedPipe(pipe.as_raw_handle()) };
                    continue;
                }
            };
            if verify_client_image_path(&client_image, &policy).is_err() {
                unsafe { DisconnectNamedPipe(pipe.as_raw_handle()) };
                continue;
            }
            let session_id = state.next_session_id.fetch_add(1, Ordering::Relaxed);
            std::thread::spawn(move || {
                handle_client_connection(cfg, policy, state, session_id, client_pid, pipe, client_proc);
            });
        }
    }

    fn write_response(pipe: &OverlappedPipe, response: &ServiceResponse) -> io::Result<()> {
        let line = encode_response_line(response).map_err(io::Error::other)?;
        pipe.write_all(line.as_bytes())
    }

    pub(super) fn kernel_command(launch: &ValidatedLaunch) -> Command {
        let mut command = Command::new(&launch.kernel);
        match launch.engine {
            Engine::Rust => {
                command.env("BILLOW_MANAGED_PROFILE", "1");
                command
                    .arg(&launch.config)
                    .arg("--geosite-dir")
                    .arg(&launch.home);
                if launch.tun {
                    command.arg("--tun");
                }
            }
            Engine::Mihomo => {
                crate::engine::add_mihomo_args(&mut command, &launch.home, &launch.config);
            }
        }
        command
    }

    fn spawn_validated_kernel(
        launch: &ValidatedLaunch,
        pipe: Arc<OverlappedPipe>,
        state: &'static ServiceRuntimeState,
        session_id: u64,
    ) -> io::Result<(ManagedKernel, u32)> {
        let controller = crate::win_process::tun_controller(&launch.config)?;
        let job = create_kill_on_close_job()?;
        let mut child = kernel_command(launch)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .spawn()?;
        if unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle() as Handle) }
            == 0
        {
            let err = io::Error::last_os_error();
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
        let pid = child.id();
        state.active_pid.store(pid, Ordering::Release);
        if let Some(stdout) = child.stdout.take() {
            let p = Arc::clone(&pipe);
            std::thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    if write_response(
                        &p,
                        &ServiceResponse::Log {
                            stream: "stdout".to_string(),
                            line,
                        },
                    )
                    .is_err()
                    {
                        break;
                    }
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let p = Arc::clone(&pipe);
            std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    if write_response(
                        &p,
                        &ServiceResponse::Log {
                            stream: "stderr".to_string(),
                            line,
                        },
                    )
                    .is_err()
                    {
                        break;
                    }
                }
            });
        }
        Ok((
            ManagedKernel {
                child,
                controller,
                job: Some(job),
                session_id,
                pid,
            },
            pid,
        ))
    }

    fn handle_client_connection(
        cfg: EditionConfig,
        policy: TrustedServicePolicy,
        state: &'static ServiceRuntimeState,
        session_id: u64,
        client_pid: u32,
        pipe_handle: OwnedHandle,
        client_proc: OwnedHandle,
    ) {
        let pipe = Arc::new(OverlappedPipe::new(pipe_handle));
        let Ok(cancel_event) = create_manual_event() else {
            return;
        };
        let cancel_event = Arc::new(cancel_event);
        let session_done = Arc::new(AtomicBool::new(false));
        let owner_proc = client_proc.try_clone().ok().map(Arc::new);

        // Watch client process exit and service stop so a crashed UI never leaves an elevated kernel.
        let watch_done = Arc::clone(&session_done);
        let watch_cancel = Arc::clone(&cancel_event);
        std::thread::spawn(move || {
            let handles = [
                client_proc.as_raw_handle(),
                watch_cancel.as_raw_handle(),
                state.stop_event.as_raw_handle(),
            ];
            let wait = unsafe { WaitForMultipleObjects(3, handles.as_ptr(), 0, u32::MAX) };
            if wait == WAIT_OBJECT_0 && !watch_done.load(Ordering::Acquire) {
                signal_event(&watch_cancel);
                state.stop_if_owned(session_id);
                state.release_session_jobs_owned_by(client_pid);
            } else if wait == WAIT_OBJECT_0 + 2 {
                signal_event(&watch_cancel);
            }
        });

        let mut reader = OverlappedLineReader::new(Arc::clone(&pipe));
        loop {
            let line = match reader.read_line(Some(cancel_event.as_raw_handle())) {
                Ok(Some(line)) => line,
                Ok(None) | Err(_) => break,
            };
            if state.stop_requested.load(Ordering::Acquire) {
                break;
            }
            let req = match decode_request_line(&line) {
                Ok(req) => req,
                Err(message) => {
                    let _ = write_response(&pipe, &ServiceResponse::Error { message });
                    continue;
                }
            };
            match req {
                ServiceRequest::Ping => {
                    let pid = state.active_pid.load(Ordering::Acquire);
                    let _ = write_response(
                        &pipe,
                        &ServiceResponse::Pong {
                            version: expected_version().to_string(),
                            edition: cfg.edition.as_str().to_string(),
                            running: pid != 0,
                            pid: (pid != 0).then_some(pid),
                        },
                    );
                }
                ServiceRequest::Status => {
                    let pid = state.active_pid.load(Ordering::Acquire);
                    let _ = write_response(
                        &pipe,
                        &ServiceResponse::Status {
                            running: pid != 0,
                            pid: (pid != 0).then_some(pid),
                            engine: Some(cfg.edition.as_str().to_string()),
                        },
                    );
                }
                ServiceRequest::Stop => {
                    state.stop_if_owned(session_id);
                    let _ = write_response(&pipe, &ServiceResponse::Stopped);
                }
                ServiceRequest::KillSwitchArm { allow_lan, tun_interface } => {
                    let Some(owner_proc) = owner_proc.clone() else {
                        let _ = write_response(&pipe, &ServiceResponse::Error { message: "客户端进程不可用".to_string() });
                        continue;
                    };
                    // The block belongs to the client process, not this pipe
                    // session: every arm request arrives on a fresh pipe.
                    let owner = u64::from(client_pid);
                    match state.arm_kill_switch(owner, allow_lan, tun_interface.as_deref()) {
                        Ok(()) => {
                            // Lift it when that process exits (crash, quit) so a
                            // dead UI never leaves the machine offline. One
                            // watcher per client process, reused across re-arms.
                            let claimed = state
                                .kill_switch_watchers
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .claim(client_pid);
                            if claimed {
                                std::thread::spawn(move || {
                                    let handles = [owner_proc.as_raw_handle(), state.stop_event.as_raw_handle()];
                                    unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, u32::MAX) };
                                    state
                                        .kill_switch_watchers
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner())
                                        .release(client_pid);
                                    state.disarm_kill_switch_owned_by(owner);
                                });
                            }
                            let _ = write_response(&pipe, &ServiceResponse::KillSwitch { armed: true });
                        }
                        Err(message) => {
                            let _ = write_response(&pipe, &ServiceResponse::Error { message });
                        }
                    }
                }
                ServiceRequest::KillSwitchDisarm => {
                    state.disarm_kill_switch();
                    let _ = write_response(&pipe, &ServiceResponse::KillSwitch { armed: false });
                }
                ServiceRequest::KillSwitchStatus => {
                    let _ = write_response(&pipe, &ServiceResponse::KillSwitch { armed: state.kill_switch_armed() });
                }
                ServiceRequest::PersistentKillSwitchSync { config } => {
                    match state.sync_persistent_kill_switch(&cfg, config) {
                        Ok(status) => {
                            let _ = write_response(
                                &pipe,
                                &ServiceResponse::PersistentKillSwitch { status },
                            );
                        }
                        Err(message) => {
                            let _ = write_response(&pipe, &ServiceResponse::Error { message });
                        }
                    }
                }
                ServiceRequest::PersistentKillSwitchStatus => {
                    match state.persistent_kill_switch_status(&cfg) {
                        Ok(status) => {
                            let _ = write_response(
                                &pipe,
                                &ServiceResponse::PersistentKillSwitch { status },
                            );
                        }
                        Err(message) => {
                            let _ = write_response(&pipe, &ServiceResponse::Error { message });
                        }
                    }
                }
                ServiceRequest::UnlockAll { app_data_dirs } => {
                    let dirs = if app_data_dirs.is_empty() {
                        discover_edition_app_data_dirs(&cfg, Some(&policy))
                            .into_iter()
                            .filter(|d| {
                                validate_unlock_all_dirs_with_policy(
                                    std::slice::from_ref(d),
                                    &policy,
                                )
                                .is_ok()
                            })
                            .collect()
                    } else {
                        match validate_unlock_all_dirs_with_policy(&app_data_dirs, &policy) {
                            Ok(valid) => valid,
                            Err(message) => {
                                let _ = write_response(&pipe, &ServiceResponse::Error { message });
                                continue;
                            }
                        }
                    };
                    match state.unlock_all(&cfg, &dirs) {
                        Ok(report) => {
                            let _ = write_response(&pipe, &ServiceResponse::UnlockAll { report });
                        }
                        Err(message) => {
                            let _ = write_response(&pipe, &ServiceResponse::Error { message });
                        }
                    }
                }
                ServiceRequest::SyncFirewallRules { input } => {
                    match validate_firewall_sync_for_edition(&input, cfg.edition)
                        .and_then(|()| crate::win_firewall::sync_rules(&input))
                    {
                        Ok(result) => {
                            let _ =
                                write_response(&pipe, &ServiceResponse::FirewallSynced { result });
                        }
                        Err(message) => {
                            let _ = write_response(&pipe, &ServiceResponse::Error { message });
                        }
                    }
                }
                ServiceRequest::CleanupFirewallRules => {
                    match crate::win_firewall::cleanup_all(cfg.edition) {
                        Ok(result) => {
                            let _ =
                                write_response(&pipe, &ServiceResponse::FirewallSynced { result });
                        }
                        Err(message) => {
                            let _ = write_response(&pipe, &ServiceResponse::Error { message });
                        }
                    }
                }
                ServiceRequest::CreateSessionJob {
                    session_id: cli_sid,
                    pid,
                    kill_on_close,
                } => {
                    let Some(owner_proc) = owner_proc.clone() else {
                        let _ = write_response(
                            &pipe,
                            &ServiceResponse::Error {
                                message: "客户端进程不可用".to_string(),
                            },
                        );
                        continue;
                    };
                    match state.create_session_job(client_pid, cli_sid, pid, kill_on_close) {
                        Ok(status) => {
                            // Independent per-client-PID exit watcher so short-lived IPC pipe
                            // disconnects never leave orphaned session jobs when the client crashes.
                            let claimed = state
                                .session_job_watchers
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .claim(client_pid);
                            if claimed {
                                std::thread::spawn(move || {
                                    let handles = [
                                        owner_proc.as_raw_handle(),
                                        state.stop_event.as_raw_handle(),
                                    ];
                                    unsafe {
                                        WaitForMultipleObjects(2, handles.as_ptr(), 0, u32::MAX);
                                    }
                                    state
                                        .session_job_watchers
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner())
                                        .release(client_pid);
                                    state.release_session_jobs_owned_by(client_pid);
                                });
                            }
                            let _ = write_response(&pipe, &ServiceResponse::SessionJob { status });
                        }
                        Err(message) => {
                            let _ = write_response(&pipe, &ServiceResponse::Error { message });
                        }
                    }
                }
                ServiceRequest::AssignSessionJobPid {
                    session_id: cli_sid,
                    pid,
                } => match state.assign_session_job_pid(client_pid, &cli_sid, pid) {
                    Ok(status) => {
                        let _ = write_response(&pipe, &ServiceResponse::SessionJob { status });
                    }
                    Err(message) => {
                        let _ = write_response(&pipe, &ServiceResponse::Error { message });
                    }
                },
                ServiceRequest::ReleaseSessionJob {
                    session_id: cli_sid,
                    terminate,
                } => match state.release_session_job(client_pid, &cli_sid, terminate) {
                    Ok(status) => {
                        let _ = write_response(&pipe, &ServiceResponse::SessionJob { status });
                    }
                    Err(message) => {
                        let _ = write_response(&pipe, &ServiceResponse::Error { message });
                    }
                },
                ServiceRequest::Launch {
                    kernel,
                    home,
                    config,
                    engine,
                    tun,
                } => {
                    let validated = match validate_launch_paths_with_policy(
                        &kernel, &home, &config, &engine, tun, &policy,
                    ) {
                        Ok(v) => v,
                        Err(message) => {
                            let _ = write_response(&pipe, &ServiceResponse::Error { message });
                            continue;
                        }
                    };
                    // Atomically stop & await any previous service-hosted kernel before spawning.
                    state.stop_active_kernel();
                    match spawn_validated_kernel(&validated, Arc::clone(&pipe), state, session_id) {
                        Ok((managed, pid)) => {
                            *state.last_kernel.lock().unwrap_or_else(|p| p.into_inner()) =
                                Some(validated.kernel.clone());
                            {
                                let mut guard = state
                                    .active_kernel
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner());
                                *guard = Some(managed);
                            }
                            let _ = write_response(&pipe, &ServiceResponse::Started { pid });
                            let exit_pipe = Arc::clone(&pipe);
                            let exit_done = Arc::clone(&session_done);
                            std::thread::spawn(move || {
                                loop {
                                    if exit_done.load(Ordering::Acquire) {
                                        break;
                                    }
                                    let exited = {
                                        let mut guard = state
                                            .active_kernel
                                            .lock()
                                            .unwrap_or_else(|p| p.into_inner());
                                        match guard.as_mut() {
                                            Some(k) if k.session_id == session_id && k.pid == pid => {
                                                match k.child.try_wait() {
                                                    Ok(Some(st)) => {
                                                        guard.take();
                                                        Some(st.code())
                                                    }
                                                    Ok(None) => None,
                                                    Err(_) => {
                                                        guard.take();
                                                        Some(None)
                                                    }
                                                }
                                            }
                                            _ => break,
                                        }
                                    };
                                    if let Some(code) = exited {
                                        // Kernel died or stopped: immediately drop Tier 6 dynamic permits
                                        // so any active persistent Fail-Closed WFP locks take over (R8).
                                        state.drop_persistent_dynamic_permits();
                                        if state.active_pid.load(Ordering::Acquire) == pid {
                                            state.active_pid.store(0, Ordering::Release);
                                        }
                                        let _ = write_response(
                                            &exit_pipe,
                                            &ServiceResponse::Exited { code },
                                        );
                                        break;
                                    }
                                    std::thread::sleep(Duration::from_millis(100));
                                }
                            });
                        }
                        Err(error) => {
                            let _ = write_response(
                                &pipe,
                                &ServiceResponse::Error {
                                    message: format!("启动内核失败: {error}"),
                                },
                            );
                        }
                    }
                }
            }
        }

        session_done.store(true, Ordering::Release);
        signal_event(&cancel_event);
        state.stop_if_owned(session_id);
        unsafe { DisconnectNamedPipe(pipe.raw()) };
    }

    // ─────────────── SCM Management (Install / Repair / Uninstall / Restart) ───────────────

    // Only the stage and a Win32 code cross the elevation boundary. Progress
    // events carry no data and never influence the final verification.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[repr(u32)]
    enum Stage {
        Authorize = 1,
        Stop,
        Files,
        Runtime,
        Register,
        Start,
        Verify,
        Pipe,
        Policy,
        Version,
        Busy,
        Cancelling,
    }

    impl Stage {
        const ELEVATED: [Self; 6] = [
            Self::Policy,
            Self::Stop,
            Self::Files,
            Self::Runtime,
            Self::Register,
            Self::Start,
        ];

        fn diagnostic(self, code: i32) -> String {
            format!("service:{self:?}:{code}")
        }

        fn failure(self, error: io::Error) -> String {
            self.diagnostic(error.raw_os_error().unwrap_or(0))
        }

        fn exit_code(self, error: io::Error) -> i32 {
            let code = error.raw_os_error().unwrap_or_else(|| match error.kind() {
                io::ErrorKind::NotFound => 2,
                io::ErrorKind::PermissionDenied => 5,
                _ => 0,
            });
            0x42000000 | ((self as i32) << 16) | (code & 0xffff)
        }

        fn decode(exit: u32) -> String {
            for stage in Self::ELEVATED {
                if exit >> 16 == (0x4200 | stage as u32) {
                    return stage.diagnostic((exit & 0xffff) as i32);
                }
            }
            Self::Authorize.diagnostic(0)
        }

        fn event_name(self, token: u64) -> Vec<u16> {
            wide(&format!(r"Local\Billow-Service-{token:016x}-{self:?}"))
        }
    }

    static ACTION: Mutex<Option<Stage>> = Mutex::new(None);
    static REPORT_TO: OnceLock<u64> = OnceLock::new();

    fn report(stage: Stage) {
        *ACTION.lock().unwrap() = Some(stage);
        if let Some(&token) = REPORT_TO.get() {
            const EVENT_MODIFY_STATE: u32 = 2;
            let handle =
                unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, stage.event_name(token).as_ptr()) };
            if !handle.is_null() {
                signal_event(&unsafe { OwnedHandle::from_raw_handle(handle) });
            }
        }
    }

    fn current_stage() -> Stage {
        ACTION.lock().unwrap().unwrap_or(Stage::Authorize)
    }

    const ACTION_TIMEOUT: Duration = Duration::from_secs(75);

    struct ActionLimit {
        deadline: Instant,
        cancel: Option<OwnedHandle>,
    }

    impl ActionLimit {
        fn new(token: Option<u64>) -> io::Result<Self> {
            let cancel = if let Some(token) = token {
                let name = Stage::Cancelling.event_name(token);
                let raw = unsafe { OpenEventW(SYNCHRONIZE, 0, name.as_ptr()) };
                if raw.is_null() {
                    return Err(io::Error::last_os_error());
                }
                Some(unsafe { OwnedHandle::from_raw_handle(raw) })
            } else {
                None
            };
            Ok(Self {
                deadline: Instant::now() + ACTION_TIMEOUT,
                cancel,
            })
        }

        fn check(&self) -> io::Result<()> {
            if Instant::now() >= self.deadline
                || self.cancel.as_ref().is_some_and(|event| unsafe {
                    WaitForSingleObject(event.as_raw_handle(), 0) != WAIT_TIMEOUT
                })
            {
                return Err(io::Error::from_raw_os_error(ERROR_TIMEOUT));
            }
            Ok(())
        }

        fn enter(&self, stage: Stage) -> io::Result<()> {
            self.check()?;
            report(stage);
            Ok(())
        }
    }

    fn create_cancel_event(token: u64) -> io::Result<OwnedHandle> {
        let name = Stage::Cancelling.event_name(token);
        let event = unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, name.as_ptr()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedHandle::from_raw_handle(event) })
    }

    // A synchronous file or SCM call already in progress may still be returning.
    // Hold ACTION and the IPC request until the helper really exits. It checks
    // the cancellation event before every further mutation.
    fn cancel_and_join(
        cancel: &OwnedHandle,
        process: &OwnedHandle,
        reason: String,
    ) -> Result<(), String> {
        signal_event(cancel);
        report(Stage::Cancelling);
        loop {
            if unsafe { WaitForSingleObject(process.as_raw_handle(), u32::MAX) } == WAIT_OBJECT_0 {
                return Err(reason);
            }
            // A failed wait is not evidence that the process has terminated.
            let mut code = 0;
            if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) } != 0 && code != 259
            {
                return Err(reason);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn query_state(service: ScHandle) -> io::Result<ServiceStatusRaw> {
        let mut st = unsafe { std::mem::zeroed() };
        if unsafe { QueryServiceStatus(service, &mut st) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(st)
    }

    fn wait_service_state(
        mut query: impl FnMut() -> io::Result<ServiceStatusRaw>,
        wanted: u32,
        timeout: Duration,
    ) -> io::Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            let st = query()?;
            if st.current_state == wanted {
                return Ok(());
            }
            if wanted == SERVICE_RUNNING
                && st.current_state == SERVICE_STOPPED
                && st.win32_exit_code != 0
            {
                return Err(io::Error::from_raw_os_error(st.win32_exit_code as i32));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::from_raw_os_error(ERROR_TIMEOUT));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn stop_and_wait(
        mut query: impl FnMut() -> io::Result<ServiceStatusRaw>,
        stop: impl FnOnce() -> io::Result<()>,
        timeout: Duration,
    ) -> io::Result<()> {
        match query()?.current_state {
            SERVICE_STOPPED => return Ok(()),
            SERVICE_STOP_PENDING => {}
            _ => {
                if let Err(error) = stop() {
                    // The service may have begun stopping between query and control.
                    if error.raw_os_error() != Some(ERROR_SERVICE_NOT_ACTIVE)
                        && !matches!(
                            query()?.current_state,
                            SERVICE_STOP_PENDING | SERVICE_STOPPED
                        )
                    {
                        return Err(error);
                    }
                }
            }
        }
        wait_service_state(query, SERVICE_STOPPED, timeout)
    }

    // Hold the original process handle across the stop request. A service
    // can report STOPPED before its last thread releases the executable.
    fn running_process(service: ScHandle) -> Option<OwnedHandle> {
        let mut info: ServiceStatusProcess = unsafe { std::mem::zeroed() };
        let mut needed = 0;
        let ok = unsafe {
            QueryServiceStatusEx(
                service,
                0,
                (&mut info as *mut ServiceStatusProcess).cast(),
                std::mem::size_of::<ServiceStatusProcess>() as u32,
                &mut needed,
            )
        };
        if ok == 0
            || info.process_id == 0
            || info.status.current_state != SERVICE_RUNNING
            || info.status.service_type != SERVICE_WIN32_OWN_PROCESS
        {
            return None;
        }
        let raw = unsafe { OpenProcess(SYNCHRONIZE, 0, info.process_id) };
        (!raw.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(raw) })
    }

    fn stop_service_if_running(service: ScHandle, limit: &ActionLimit) -> io::Result<()> {
        let process = running_process(service);
        let timeout = Duration::from_secs(12);
        let started = Instant::now();
        stop_and_wait(
            || {
                limit.check()?;
                query_state(service)
            },
            || {
                limit.check()?;
                let mut st = unsafe { std::mem::zeroed() };
                if unsafe { ControlService(service, SERVICE_CONTROL_STOP, &mut st) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            },
            timeout,
        )?;
        if let Some(process) = process {
            let remaining = timeout.saturating_sub(started.elapsed()).as_millis() as u32;
            match unsafe { WaitForSingleObject(process.as_raw_handle(), remaining) } {
                WAIT_OBJECT_0 => {}
                WAIT_TIMEOUT => return Err(io::Error::from_raw_os_error(ERROR_TIMEOUT)),
                _ => return Err(io::Error::last_os_error()),
            }
        }
        Ok(())
    }

    fn start_service(service: ScHandle, limit: &ActionLimit) -> io::Result<()> {
        limit.enter(Stage::Start)?;
        if unsafe { StartServiceW(service, 0, std::ptr::null()) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING) {
                return Err(err);
            }
        }
        wait_service_state(
            || {
                limit.check()?;
                query_state(service)
            },
            SERVICE_RUNNING,
            Duration::from_secs(12),
        )
    }

    // SCM reports STOPPED slightly before Windows can release the executable,
    // DLL or kernel file. A mapped executable may also return ACCESS_DENIED.
    fn retry_file<T>(
        limit: &ActionLimit,
        deadline: Instant,
        mut write: impl FnMut() -> io::Result<T>,
    ) -> io::Result<T> {
        loop {
            limit.check()?;
            match write() {
                Err(e)
                    if matches!(e.raw_os_error(), Some(5 | 32 | 33 | 1224))
                        && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(125));
                }
                result => return result,
            }
        }
    }

    fn install_or_repair_elevated(
        cfg: EditionConfig,
        install_ctx: Option<ServiceInstallContext>,
        limit: &ActionLimit,
    ) -> io::Result<()> {
        limit.enter(Stage::Policy)?;
        let program_data = program_data_root();
        let install_dir = cfg.install_dir(&program_data);
        let target_exe = cfg.service_exe_path(&program_data);
        let version_file = cfg.version_marker_path(&program_data);
        let policy_file = cfg.policy_path(&program_data);
        let current_exe = std::env::current_exe()?.canonicalize()?;

        let ctx = match install_ctx {
            Some(c) => c,
            None => discover_default_install_context(&cfg).map_err(io::Error::other)?,
        };
        let allowed_client_exe = ctx.client_exe.canonicalize()?;
        if !paths_equal(&allowed_client_exe, &current_exe)
            || ctx.allowed_config_roots.is_empty()
            || ctx.allowed_home_roots.is_empty()
            || (cfg.edition == Engine::Mihomo && ctx.mihomo_kernels_root.is_none())
            || [
                &allowed_client_exe,
                &target_exe,
                &version_file,
                &policy_file,
            ]
            .iter()
            .any(|path| has_reparse_or_symlink(path).unwrap_or(true))
        {
            return Err(io::Error::other("服务安装路径无效"));
        }
        // Check the bundled runtime before stopping a working previous version.
        // The copy step rechecks both paths after the service has stopped.
        let runtime_source = if cfg.edition == Engine::Rust {
            let src = ctx.rust_kernel_source.or_else(|| {
                allowed_client_exe
                    .parent()
                    .map(|p| p.join("runtime").join("billow-kernel.exe"))
                    .filter(|p| p.is_file())
            });
            let Some(source) = src else {
                limit.enter(Stage::Runtime)?;
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "未找到 Billow Rust 内核文件，无法安装后台服务",
                ));
            };
            if let Err(error) = super::rust_runtime_sources(&source, &allowed_client_exe) {
                limit.enter(Stage::Runtime)?;
                return Err(error);
            }
            Some(source)
        } else {
            None
        };

        limit.enter(Stage::Stop)?;
        let scm_raw =
            unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
        if scm_raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let scm = ScGuard(scm_raw);
        let name_w = wide(cfg.service_name);
        let existing_raw = unsafe { OpenServiceW(scm.0, name_w.as_ptr(), SERVICE_ALL_ACCESS) };
        let existing = if existing_raw.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_SERVICE_DOES_NOT_EXIST) {
                return Err(error);
            }
            None
        } else {
            Some(ScGuard(existing_raw))
        };
        if let Some(svc) = existing.as_ref() {
            stop_service_if_running(svc.0, limit)?;
        }

        limit.enter(Stage::Files)?;
        let deadline = Instant::now() + Duration::from_secs(8);
        std::fs::create_dir_all(&install_dir)?;
        retry_file(limit, deadline, || apply_restricted_dir_acl(&install_dir))?;
        if target_exe.canonicalize().as_ref().ok() != Some(&current_exe) {
            retry_file(limit, deadline, || std::fs::copy(&current_exe, &target_exe))?;
        }

        // For Rust edition, copy billow-kernel.exe and wintun.dll into the admin-ACL service directory.
        let (rust_kernel_exe, rust_kernel_source) = if let Some(source) = runtime_source {
            limit.enter(Stage::Runtime)?;
            let pinned = cfg.pinned_rust_kernel_path(&program_data);
            let (pinned_exe, canonical_src) = retry_file(limit, deadline, || {
                stage_runtime_checked(&source, &allowed_client_exe, &pinned, || limit.check())
            })?;
            (Some(pinned_exe), Some(canonical_src))
        } else {
            (None, None)
        };

        limit.enter(Stage::Register)?;
        let policy = TrustedServicePolicy {
            edition: cfg.edition.as_str().to_string(),
            allowed_client_exe,
            mihomo_kernels_root: ctx
                .mihomo_kernels_root
                .map(|p| p.canonicalize().unwrap_or(p)),
            rust_kernel_exe,
            rust_kernel_source,
            allowed_config_roots: ctx
                .allowed_config_roots
                .into_iter()
                .map(|p| p.canonicalize().unwrap_or(p))
                .collect(),
            allowed_home_roots: ctx
                .allowed_home_roots
                .into_iter()
                .map(|p| p.canonicalize().unwrap_or(p))
                .collect(),
        };
        let policy_json = serde_json::to_vec_pretty(&policy).map_err(io::Error::other)?;
        retry_file(limit, deadline, || {
            std::fs::write(&policy_file, &policy_json)
        })?;
        retry_file(limit, deadline, || {
            std::fs::write(&version_file, expected_version())
        })?;
        retry_file(limit, deadline, || apply_restricted_dir_acl(&install_dir))?;

        let bin_cmd_w = wide(&expected_bin_command(&cfg, &program_data));
        let display_w = wide(cfg.display_name);
        limit.check()?;
        let service = if let Some(svc) = existing {
            if unsafe {
                ChangeServiceConfigW(
                    svc.0,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    bin_cmd_w.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    display_w.as_ptr(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            svc
        } else {
            let created = unsafe {
                CreateServiceW(
                    scm.0,
                    name_w.as_ptr(),
                    display_w.as_ptr(),
                    SERVICE_ALL_ACCESS,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    bin_cmd_w.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            };
            if created.is_null() {
                return Err(io::Error::last_os_error());
            }
            ScGuard(created)
        };

        limit.check()?;
        let mut desc_w = wide(cfg.description);
        let mut desc = ServiceDescriptionW {
            description: desc_w.as_mut_ptr(),
        };
        unsafe {
            ChangeServiceConfig2W(
                service.0,
                SERVICE_CONFIG_DESCRIPTION,
                (&mut desc as *mut ServiceDescriptionW).cast(),
            );
        }

        start_service(service.0, limit)
    }

    fn uninstall_elevated(cfg: EditionConfig, limit: &ActionLimit) -> io::Result<()> {
        let program_data = program_data_root();
        let install_dir = cfg.install_dir(&program_data);
        let scm_raw =
            unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
        if scm_raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let scm = ScGuard(scm_raw);
        let name_w = wide(cfg.service_name);
        let svc_raw = unsafe { OpenServiceW(scm.0, name_w.as_ptr(), SERVICE_ALL_ACCESS) };
        if svc_raw.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_SERVICE_DOES_NOT_EXIST) {
                return Err(error);
            }
        } else {
            let svc = ScGuard(svc_raw);
            stop_service_if_running(svc.0, limit)?;
            limit.check()?;
            if unsafe { DeleteService(svc.0) } == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if install_dir.exists() {
            limit.check()?;
            let _ = std::fs::remove_dir_all(&install_dir);
        }
        // Clean up any persistent WFP Kill Switch filters and Windows Firewall inbound rules on uninstall (R4, R8).
        let _ = wfp::unlock_all_wfp(&cfg);
        let _ = crate::win_firewall::cleanup_all(cfg.edition);
        Ok(())
    }

    fn discover_edition_app_data_dirs(
        cfg: &EditionConfig,
        policy: Option<&TrustedServicePolicy>,
    ) -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> = Vec::new();
        let mut push_unique = |path: PathBuf| {
            if !dirs.iter().any(|p| paths_equal(p, &path)) {
                dirs.push(path);
            }
        };
        if let Some(p) = policy {
            for root in &p.allowed_config_roots {
                if let Some(parent) = root.parent() {
                    push_unique(parent.to_path_buf());
                }
                push_unique(root.clone());
            }
        }
        let identifier = if cfg.edition == Engine::Rust {
            "app.billow.client.rust"
        } else {
            "app.billow.client"
        };
        for env_key in ["APPDATA", "LOCALAPPDATA"] {
            if let Some(base) = std::env::var_os(env_key).map(PathBuf::from) {
                push_unique(base.join(identifier));
            }
        }
        dirs
    }

    fn unlock_all_elevated(cfg: EditionConfig, app_data_dirs: &[PathBuf]) -> io::Result<UnlockAllReport> {
        let policy = load_policy(&cfg).ok();
        let dirs = if app_data_dirs.is_empty() {
            discover_edition_app_data_dirs(&cfg, policy.as_ref())
        } else {
            app_data_dirs.to_vec()
        };
        let removed = wfp::unlock_all_wfp(&cfg).map_err(io::Error::other)?;
        let mut report = reset_persisted_state_for_unlock_all(&dirs);
        report.wfp_filters_removed = removed;
        finalize_unlock_all_messages(&mut report);
        Ok(report)
    }

    fn restart_elevated(cfg: EditionConfig, limit: &ActionLimit) -> io::Result<()> {
        let scm_raw =
            unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
        if scm_raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let scm = ScGuard(scm_raw);
        let name_w = wide(cfg.service_name);
        let svc_raw = unsafe {
            OpenServiceW(
                scm.0,
                name_w.as_ptr(),
                SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS,
            )
        };
        if svc_raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let svc = ScGuard(svc_raw);
        stop_service_if_running(svc.0, limit)?;
        start_service(svc.0, limit)
    }

    fn run_elevated(
        flag: &str,
        install_ctx: Option<ServiceInstallContext>,
        limit: &ActionLimit,
    ) -> io::Result<()> {
        let cfg = EditionConfig::current();
        if matches!(flag, FLAG_UNINSTALL | FLAG_RESTART) {
            limit.enter(Stage::Stop)?;
        }
        match flag {
            FLAG_INSTALL | FLAG_REPAIR => install_or_repair_elevated(cfg, install_ctx, limit),
            FLAG_UNINSTALL => uninstall_elevated(cfg, limit),
            FLAG_RESTART => restart_elevated(cfg, limit),
            FLAG_UNLOCK_ALL | SUBCMD_UNLOCK_ALL => unlock_all_elevated(cfg, &[]).map(|_| ()),
            _ => Err(io::Error::other("未知的服务操作")),
        }?;
        limit.check()
    }

    fn authorization_error(error: io::Error) -> String {
        Stage::Authorize.diagnostic(error.raw_os_error().unwrap_or(0))
    }

    fn run_uac_action(
        flag: &str,
        install_ctx: Option<&ServiceInstallContext>,
    ) -> Result<(), String> {
        if crate::elevation::is_admin() {
            let limit = ActionLimit::new(None).map_err(authorization_error)?;
            return run_elevated(flag, install_ctx.cloned(), &limit)
                .map_err(|err| Stage::decode(current_stage().exit_code(err) as u32));
        }
        use std::hash::BuildHasher;
        let token = std::hash::RandomState::new().hash_one(());
        let cancel = create_cancel_event(token).map_err(authorization_error)?;
        let mut events = Vec::new();
        for stage in Stage::ELEVATED {
            let name = stage.event_name(token);
            let event = unsafe { CreateEventW(std::ptr::null_mut(), 0, 0, name.as_ptr()) };
            if !event.is_null() {
                events.push((stage, unsafe { OwnedHandle::from_raw_handle(event) }));
            }
        }
        let exe = std::env::current_exe().map_err(authorization_error)?;
        let mut temp_policy_file = None;
        let mut arg_string = format!("{flag} {FLAG_PROGRESS} {token}");
        if let Some(ctx) = install_ctx {
            let mut tf = tempfile::NamedTempFile::new().map_err(authorization_error)?;
            let bytes = serde_json::to_vec(ctx).map_err(|_| Stage::Policy.diagnostic(0))?;
            tf.write_all(&bytes).map_err(authorization_error)?;
            tf.flush().map_err(authorization_error)?;
            arg_string.push_str(&format!(
                " {FLAG_POLICY_SOURCE} \"{}\"",
                tf.path().display()
            ));
            temp_policy_file = Some(tf);
        }

        let file = wide_path(&exe);
        let args = wide(&arg_string);
        let verb = wide("runas");
        let mut info: ShellExecuteInfoW = unsafe { std::mem::zeroed() };
        info.size = std::mem::size_of::<ShellExecuteInfoW>() as u32;
        info.mask = 0x0000_0040 | 0x0000_0100 | 0x0000_0400; // NOCLOSEPROCESS | NOASYNC | FLAG_NO_UI
        info.file = file.as_ptr();
        info.verb = verb.as_ptr();
        info.args = args.as_ptr();
        let err = unsafe {
            let init = CoInitializeEx(std::ptr::null_mut(), 2) >= 0;
            let ok = ShellExecuteExW(&mut info);
            let error = (ok == 0).then(io::Error::last_os_error);
            if init {
                CoUninitialize();
            }
            error
        };
        if let Some(error) = err {
            return Err(authorization_error(error));
        }
        if info.process.is_null() {
            signal_event(&cancel);
            return Err(Stage::Authorize.diagnostic(0));
        }
        let process = unsafe { OwnedHandle::from_raw_handle(info.process) };
        let mut handles = vec![process.as_raw_handle()];
        handles.extend(events.iter().map(|(_, event)| event.as_raw_handle()));
        let deadline = Instant::now() + ACTION_TIMEOUT;
        loop {
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u32;
            let wait = unsafe {
                WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, remaining)
            };
            if wait == WAIT_OBJECT_0 {
                break;
            }
            if wait == WAIT_TIMEOUT || remaining == 0 {
                return cancel_and_join(
                    &cancel,
                    &process,
                    current_stage().diagnostic(ERROR_TIMEOUT),
                );
            }
            let Some((stage, _)) = events.get((wait - WAIT_OBJECT_0 - 1) as usize) else {
                return cancel_and_join(
                    &cancel,
                    &process,
                    authorization_error(io::Error::last_os_error()),
                );
            };
            report(*stage);
        }
        drop(temp_policy_file);
        let mut exit_code = 1;
        if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut exit_code) } == 0 {
            return Err(authorization_error(io::Error::last_os_error()));
        }
        if exit_code != 0 {
            return Err(Stage::decode(exit_code));
        }
        Ok(())
    }

    fn connect_pipe_overlapped(pipe_name: &str, timeout_ms: u32) -> io::Result<OverlappedPipe> {
        let pipe_w = wide(pipe_name);
        let _ = unsafe { WaitNamedPipeW(pipe_w.as_ptr(), timeout_ms) };
        let raw = unsafe {
            CreateFileW(
                pipe_w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if raw.is_null() || raw as isize == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(OverlappedPipe::new(unsafe {
            OwnedHandle::from_raw_handle(raw)
        }))
    }

    fn ping_service(cfg: &EditionConfig) -> io::Result<(String, Option<u32>)> {
        let mut pipe = connect_pipe_overlapped(cfg.pipe_name, 250)?;
        pipe.deadline = Some(Instant::now() + Duration::from_millis(750));
        let req = serde_json::to_string(&ServiceRequest::Ping).map_err(io::Error::other)? + "\n";
        pipe.write_all(req.as_bytes())?;
        let mut reader = OverlappedLineReader::new(Arc::new(pipe));
        let line = reader
            .read_line(None)?
            .ok_or_else(|| io::Error::from_raw_os_error(ERROR_BROKEN_PIPE))?;
        validate_pong(cfg, &line)
    }

    fn validate_pong(cfg: &EditionConfig, line: &str) -> io::Result<(String, Option<u32>)> {
        match serde_json::from_str::<ServiceResponse>(line.trim()).map_err(io::Error::other)? {
            ServiceResponse::Pong {
                version,
                edition,
                pid,
                ..
            } if edition == cfg.edition.as_str() => Ok((version, pid)),
            _ => Err(io::Error::other("服务握手响应异常")),
        }
    }

    fn query_scm_info(cfg: &EditionConfig) -> io::Result<(u32, String)> {
        let scm_raw =
            unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
        if scm_raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let scm = ScGuard(scm_raw);
        let name_w = wide(cfg.service_name);
        let svc_raw = unsafe {
            OpenServiceW(
                scm.0,
                name_w.as_ptr(),
                SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
            )
        };
        if svc_raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let svc = ScGuard(svc_raw);
        let state = query_state(svc.0)?.current_state;
        let mut needed: u32 = 0;
        unsafe { QueryServiceConfigW(svc.0, std::ptr::null_mut(), 0, &mut needed) };
        let err = io::Error::last_os_error();
        if needed == 0 || err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER) {
            return Err(err);
        }
        let mut buf = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
        if unsafe { QueryServiceConfigW(svc.0, buf.as_mut_ptr().cast(), needed, &mut needed) } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let header = unsafe { &*buf.as_ptr().cast::<QueryServiceConfigWHeader>() };
        Ok((state, read_wide_z(header.binary_path_name)))
    }

    fn scm_running(state: u32) -> Result<bool, String> {
        match state {
            SERVICE_RUNNING => Ok(true),
            SERVICE_STOPPED => Ok(false),
            SERVICE_START_PENDING => Err(Stage::Start.diagnostic(0)),
            SERVICE_STOP_PENDING => Err(Stage::Stop.diagnostic(0)),
            _ => Err(Stage::Verify.diagnostic(0)),
        }
    }

    fn validate_policy_context(
        cfg: &EditionConfig,
        root: &Path,
        policy: &TrustedServicePolicy,
        ctx: &ServiceInstallContext,
    ) -> Result<(), String> {
        let matches_roots = |actual: &[PathBuf], required: &[PathBuf]| {
            let covers = |a: &[PathBuf], b: &[PathBuf]| {
                a.iter().all(|p| b.iter().any(|q| paths_equal(p, q)))
            };
            !required.is_empty() && covers(actual, required) && covers(required, actual)
        };
        let mismatch = || Stage::Policy.diagnostic(0);
        if policy.edition != cfg.edition.as_str()
            || !paths_equal(&ctx.client_exe, &policy.allowed_client_exe)
            || !matches_roots(&policy.allowed_config_roots, &ctx.allowed_config_roots)
            || !matches_roots(&policy.allowed_home_roots, &ctx.allowed_home_roots)
        {
            return Err(mismatch());
        }
        match cfg.edition {
            Engine::Mihomo => {
                let expected = ctx.mihomo_kernels_root.as_deref().ok_or_else(mismatch)?;
                let actual = policy.mihomo_kernels_root.as_deref().ok_or_else(mismatch)?;
                if !paths_equal(expected, actual) {
                    return Err(mismatch());
                }
            }
            Engine::Rust => {
                let source = policy.rust_kernel_source.as_deref().ok_or_else(mismatch)?;
                let expected = ctx
                    .rust_kernel_source
                    .clone()
                    .or_else(|| {
                        ctx.client_exe
                            .parent()
                            .map(|dir| dir.join("runtime/billow-kernel.exe"))
                    })
                    .ok_or_else(mismatch)?;
                let pinned = policy.rust_kernel_exe.as_deref().ok_or_else(mismatch)?;
                if !paths_equal(&expected, source)
                    || !paths_equal(pinned, &cfg.pinned_rust_kernel_path(root))
                {
                    return Err(mismatch());
                }
                if has_reparse_or_symlink(source).unwrap_or(true) {
                    return Err(mismatch());
                }
                File::open(source).map_err(|e| Stage::Runtime.failure(e))?;
                super::check_pinned_runtime(policy).map_err(|e| Stage::Runtime.failure(e))?;
            }
        }
        Ok(())
    }

    // Keep the caller's precise roots for status refreshes after repair, including
    // the first refresh following a failed policy check.
    static CLIENT_CONTEXT: Mutex<Option<ServiceInstallContext>> = Mutex::new(None);

    fn check_policy(
        cfg: &EditionConfig,
        root: &Path,
        context: Option<&ServiceInstallContext>,
    ) -> Result<(), String> {
        let policy = read_policy(cfg, root).map_err(|e| Stage::Policy.failure(e))?;
        if let Some(ctx) = context {
            return validate_policy_context(cfg, root, &policy, ctx);
        }
        let mut ctx =
            discover_default_install_context(cfg).map_err(|_| Stage::Policy.diagnostic(0))?;
        // The fallback installer allows a legacy local profiles directory too.
        // Only the current roaming profile root is required by the app.
        if policy.allowed_config_roots.len() == 1 {
            ctx.allowed_config_roots.truncate(1);
        }
        #[cfg(debug_assertions)]
        if cfg.edition == Engine::Rust && ctx.rust_kernel_source.is_none() {
            let dev = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("resources/runtime/billow-kernel.exe");
            ctx.rust_kernel_source = dev.canonicalize().ok();
        }
        validate_policy_context(cfg, root, &policy, &ctx)
    }

    fn read_version(path: &Path) -> Result<String, String> {
        std::fs::read_to_string(path)
            .map(|s| s.trim().to_string())
            .map_err(|error| Stage::Version.failure(error))
    }

    fn check_status(context: Option<&ServiceInstallContext>) -> WinServiceStatus {
        let cfg = EditionConfig::current();
        let program_data = program_data_root();
        let mut result = WinServiceStatus {
            supported: true,
            state: ServiceState::NeedsRepair,
            service_name: cfg.service_name.to_string(),
            installed_version: None,
            expected_version: expected_version().to_string(),
            active_kernel_pid: None,
            detail: None,
        };
        let (state, bin_path) = match query_scm_info(&cfg) {
            Ok(info) => info,
            Err(error) => {
                if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) {
                    result.state = ServiceState::NotInstalled;
                } else {
                    result.detail =
                        Some(Stage::Register.diagnostic(error.raw_os_error().unwrap_or(0)));
                }
                return result;
            }
        };
        let expected_cmd = expected_bin_command(&cfg, &program_data);
        let bin_matches = bin_path.trim().eq_ignore_ascii_case(expected_cmd.trim());
        let running = match scm_running(state) {
            Ok(running) => running,
            Err(reason) => {
                result.detail = Some(reason);
                return result;
            }
        };
        let policy = check_policy(&cfg, &program_data, context);
        let version = read_version(&cfg.version_marker_path(&program_data));
        if let Ok(value) = &version {
            if !value.is_empty() {
                result.installed_version = Some(value.clone());
            }
        }
        result.state = classify_service_state(
            true,
            running,
            bin_matches,
            policy.is_ok(),
            result.installed_version.as_deref(),
            expected_version(),
        );
        if !bin_matches {
            result.detail = Some(Stage::Register.diagnostic(0));
        } else if let Err(reason) = policy {
            result.detail = Some(reason);
        } else if let Err(reason) = version {
            result.detail = Some(reason);
        } else if result.state == ServiceState::NeedsRepair {
            result.detail = Some(Stage::Version.diagnostic(0));
        } else if running {
            match ping_service(&cfg) {
                Ok((version, pid)) if version == expected_version() => {
                    result.active_kernel_pid = pid;
                }
                Ok((version, _)) => {
                    result.installed_version = Some(version);
                    result.state = ServiceState::NeedsRepair;
                    result.detail = Some(Stage::Version.diagnostic(0));
                }
                Err(error) => {
                    result.state = ServiceState::NeedsRepair;
                    result.detail = Some(Stage::Pipe.diagnostic(error.raw_os_error().unwrap_or(0)));
                }
            }
        }
        result
    }

    pub fn status() -> WinServiceStatus {
        if let Some(stage) = *ACTION.lock().unwrap() {
            // The sync status command is also polled by the UI. Never block
            // that thread on an in-flight handshake or claim readiness early.
            return WinServiceStatus {
                supported: true,
                state: ServiceState::NeedsRepair,
                service_name: EditionConfig::current().service_name.to_string(),
                installed_version: None,
                expected_version: expected_version().to_string(),
                active_kernel_pid: None,
                detail: Some(format!("progress:{stage:?}")),
            };
        }
        let context = CLIENT_CONTEXT.lock().unwrap().clone();
        check_status(context.as_ref())
    }

    fn wait_ready(
        mut check: impl FnMut() -> WinServiceStatus,
        timeout: Duration,
    ) -> Result<WinServiceStatus, String> {
        let deadline = Instant::now() + timeout;
        loop {
            let status = check();
            if status.state == ServiceState::Running && status.detail.is_none() {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                return Err(status
                    .detail
                    .unwrap_or_else(|| Stage::Verify.diagnostic(ERROR_TIMEOUT)));
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    struct ActionGuard;

    impl ActionGuard {
        fn acquire() -> Result<Self, String> {
            let mut active = ACTION.lock().unwrap();
            if active.is_some() {
                return Err(Stage::Busy.diagnostic(0));
            }
            *active = Some(Stage::Authorize);
            Ok(Self)
        }
    }

    impl Drop for ActionGuard {
        fn drop(&mut self) {
            *ACTION.lock().unwrap() = None;
        }
    }

    fn perform_action(
        flag: &str,
        context: Option<&ServiceInstallContext>,
    ) -> Result<WinServiceStatus, String> {
        let _guard = ActionGuard::acquire()?;
        if let Some(ctx) = context {
            *CLIENT_CONTEXT.lock().unwrap() = Some(ctx.clone());
        }
        let expected = CLIENT_CONTEXT.lock().unwrap().clone();
        run_uac_action(flag, context)?;
        report(Stage::Verify);
        if flag == FLAG_UNINSTALL {
            Ok(check_status(expected.as_ref()))
        } else {
            wait_ready(|| check_status(expected.as_ref()), Duration::from_secs(8))
        }
    }

    pub fn install() -> Result<WinServiceStatus, String> {
        let cfg = EditionConfig::current();
        let ctx = discover_default_install_context(&cfg)?;
        install_with_context(&ctx)
    }

    pub fn install_with_context(
        context: &ServiceInstallContext,
    ) -> Result<WinServiceStatus, String> {
        perform_action(FLAG_INSTALL, Some(context))
    }

    pub fn repair() -> Result<WinServiceStatus, String> {
        let cfg = EditionConfig::current();
        let ctx = discover_default_install_context(&cfg)?;
        repair_with_context(&ctx)
    }

    pub fn repair_with_context(
        context: &ServiceInstallContext,
    ) -> Result<WinServiceStatus, String> {
        perform_action(FLAG_REPAIR, Some(context))
    }

    pub fn restart() -> Result<WinServiceStatus, String> {
        perform_action(FLAG_RESTART, None)
    }

    pub fn uninstall() -> Result<WinServiceStatus, String> {
        perform_action(FLAG_UNINSTALL, None)
    }

    #[cfg(test)]
    mod repair_tests {
        use super::*;

        fn state(current_state: u32) -> io::Result<ServiceStatusRaw> {
            let mut status: ServiceStatusRaw = unsafe { std::mem::zeroed() };
            status.current_state = current_state;
            Ok(status)
        }

        #[test]
        fn timeout_blocks_late_changes_and_keeps_exclusion_until_helper_exits() {
            use std::hash::BuildHasher;
            let token = std::hash::RandomState::new().hash_one(());
            let cancel = create_cancel_event(token).unwrap();
            let helper = ActionLimit::new(Some(token)).unwrap();
            let exited = create_manual_event().unwrap();
            let timeout = Stage::Files.diagnostic(ERROR_TIMEOUT);
            std::thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    let _guard = ActionGuard::acquire().unwrap();
                    cancel_and_join(&cancel, &exited, timeout.clone())
                });
                let signalled = unsafe { WaitForSingleObject(cancel.as_raw_handle(), 5000) };
                let blocked = ActionGuard::acquire().err();
                let late_write = retry_file(&helper, Instant::now(), || Ok(()));
                let still_waiting = !worker.is_finished();
                signal_event(&exited);
                assert_eq!(worker.join().unwrap(), Err(timeout.clone()));
                assert_eq!(signalled, WAIT_OBJECT_0);
                assert!(still_waiting);
                assert_eq!(blocked, Some("service:Busy:0".into()));
                assert_eq!(late_write.unwrap_err().raw_os_error(), Some(ERROR_TIMEOUT));
                assert!(helper.enter(Stage::Register).is_err());
                assert!(helper.enter(Stage::Start).is_err());
            });
            assert!(ActionGuard::acquire().is_ok());
            let expired = ActionLimit {
                deadline: Instant::now(),
                cancel: None,
            };
            assert!(expired.enter(Stage::Files).is_err());
        }

        #[test]
        fn pending_scm_states_never_report_stopped() {
            assert_eq!(
                scm_running(SERVICE_START_PENDING).unwrap_err(),
                "service:Start:0"
            );
            assert_eq!(
                scm_running(SERVICE_STOP_PENDING).unwrap_err(),
                "service:Stop:0"
            );
            assert_eq!(scm_running(SERVICE_STOPPED), Ok(false));
            assert_eq!(scm_running(SERVICE_RUNNING), Ok(true));
        }

        #[test]
        fn final_policy_must_match_each_launch_root_and_the_kernel_source() {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let source = root.join("app-kernel.exe");
            std::fs::write(&source, b"kernel").unwrap();
            for edition in [Engine::Mihomo, Engine::Rust] {
                let cfg = EditionConfig::for_engine(edition);
                let ctx = ServiceInstallContext {
                    client_exe: root.join("app.exe"),
                    mihomo_kernels_root: (edition == Engine::Mihomo).then(|| root.join("kernels")),
                    rust_kernel_source: (edition == Engine::Rust).then(|| source.clone()),
                    allowed_config_roots: vec![root.join("profiles")],
                    allowed_home_roots: vec![root.join("profiles"), root.join("home")],
                };
                let policy = TrustedServicePolicy {
                    edition: edition.as_str().to_string(),
                    allowed_client_exe: ctx.client_exe.clone(),
                    mihomo_kernels_root: ctx.mihomo_kernels_root.clone(),
                    rust_kernel_source: ctx.rust_kernel_source.clone(),
                    rust_kernel_exe: (edition == Engine::Rust)
                        .then(|| cfg.pinned_rust_kernel_path(root)),
                    allowed_config_roots: ctx.allowed_config_roots.clone(),
                    allowed_home_roots: ctx.allowed_home_roots.clone(),
                };
                let verify =
                    |p: &TrustedServicePolicy| validate_policy_context(&cfg, root, p, &ctx);
                if edition == Engine::Rust {
                    let pinned = cfg.pinned_rust_kernel_path(root);
                    std::fs::create_dir_all(pinned.parent().unwrap()).unwrap();
                    std::fs::write(&pinned, b"kernel").unwrap();
                    assert_eq!(verify(&policy).unwrap_err(), "service:Runtime:2");
                    std::fs::write(cfg.pinned_rust_wintun_path(root), b"dll").unwrap();
                    let mut wrong = policy.clone();
                    wrong.rust_kernel_source = None;
                    assert_eq!(verify(&wrong).unwrap_err(), "service:Policy:0");
                } else {
                    let mut wrong = policy.clone();
                    wrong.mihomo_kernels_root = Some(root.join("old-kernels"));
                    assert_eq!(verify(&wrong).unwrap_err(), "service:Policy:0");
                }
                assert_eq!(verify(&policy), Ok(()));
                let mut wrong = policy.clone();
                wrong.allowed_config_roots = vec![root.join("other-user")];
                assert_eq!(verify(&wrong).unwrap_err(), "service:Policy:0");
                let mut wrong = policy.clone();
                wrong.allowed_home_roots.pop();
                assert_eq!(verify(&wrong).unwrap_err(), "service:Policy:0");
                let mut wrong = policy.clone();
                wrong.allowed_home_roots.push(root.join("old-home"));
                assert_eq!(verify(&wrong).unwrap_err(), "service:Policy:0");
            }
        }

        #[test]
        fn locked_version_and_policy_keep_the_stage_and_win32_code_only() {
            use std::os::windows::fs::OpenOptionsExt;
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let cfg = EditionConfig::for_engine(Engine::Mihomo);
            std::fs::create_dir_all(cfg.install_dir(root)).unwrap();
            let locked = |path: PathBuf| {
                std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .share_mode(0)
                    .open(path)
                    .unwrap()
            };
            let _policy = locked(cfg.policy_path(root));
            let _version = locked(cfg.version_marker_path(root));
            assert_eq!(
                check_policy(&cfg, root, None).unwrap_err(),
                "service:Policy:32"
            );
            assert_eq!(
                read_version(&cfg.version_marker_path(root)).unwrap_err(),
                "service:Version:32"
            );
            assert_eq!(
                Stage::Version.failure(io::Error::from_raw_os_error(5)),
                "service:Version:5"
            );
        }

        #[test]
        fn stops_only_a_running_service_and_waits_for_pending_stop() {
            for initial in [SERVICE_RUNNING, SERVICE_STOP_PENDING, SERVICE_STOPPED] {
                let mut sequence = [initial, SERVICE_STOPPED].into_iter();
                let mut stops = 0;
                stop_and_wait(
                    || state(sequence.next().unwrap()),
                    || {
                        stops += 1;
                        Ok(())
                    },
                    Duration::ZERO,
                )
                .unwrap();
                assert_eq!(stops, usize::from(initial == SERVICE_RUNNING));
                assert_eq!(sequence.len(), usize::from(initial == SERVICE_STOPPED));
            }
        }

        #[test]
        fn wait_errors_stop_the_operation_with_the_correct_stage_and_code() {
            let error = stop_and_wait(
                || state(SERVICE_RUNNING),
                || Err(io::Error::from_raw_os_error(5)),
                Duration::ZERO,
            )
            .unwrap_err();
            assert_eq!(
                Stage::decode(Stage::Stop.exit_code(error) as u32),
                "service:Stop:5"
            );
            for (pending, target) in [
                (SERVICE_STOP_PENDING, SERVICE_STOPPED),
                (SERVICE_START_PENDING, SERVICE_RUNNING),
            ] {
                let error =
                    wait_service_state(|| state(pending), target, Duration::ZERO).unwrap_err();
                assert_eq!(error.raw_os_error(), Some(ERROR_TIMEOUT));
            }
            assert_eq!(
                authorization_error(io::Error::from_raw_os_error(1223)),
                "service:Authorize:1223"
            );
            let error = io::Error::new(io::ErrorKind::NotFound, "C:/Users/user/private");
            assert_eq!(
                Stage::decode(Stage::Runtime.exit_code(error) as u32),
                "service:Runtime:2"
            );
        }

        #[test]
        fn transient_file_locks_recover_but_permanent_locks_remain_errors() {
            let mut attempts = 0;
            let limit = ActionLimit::new(None).unwrap();
            retry_file(&limit, Instant::now() + Duration::from_secs(2), || {
                attempts += 1;
                if attempts == 1 {
                    Err(io::Error::from_raw_os_error(32))
                } else {
                    Ok(())
                }
            })
            .unwrap();
            assert_eq!(attempts, 2);
            let error = retry_file::<()>(&limit, Instant::now(), || {
                Err(io::Error::from_raw_os_error(32))
            })
            .unwrap_err();
            assert_eq!(
                Stage::decode(Stage::Files.exit_code(error) as u32),
                "service:Files:32"
            );
        }

        #[test]
        fn only_accepts_a_pong_from_the_requested_edition() {
            let pong = encode_response_line(&ServiceResponse::Pong {
                version: expected_version().to_string(),
                edition: Engine::Rust.as_str().to_string(),
                running: false,
                pid: None,
            })
            .unwrap();
            assert!(validate_pong(&EditionConfig::for_engine(Engine::Rust), &pong).is_ok());
            assert!(validate_pong(&EditionConfig::for_engine(Engine::Mihomo), &pong).is_err());
            assert!(validate_pong(&EditionConfig::current(), "{}").is_err());
        }

        #[test]
        fn a_delayed_pipe_must_verify_before_either_edition_is_ready() {
            for edition in [Engine::Mihomo, Engine::Rust] {
                let cfg = EditionConfig::for_engine(edition);
                let mut status = WinServiceStatus {
                    supported: true,
                    state: ServiceState::NeedsRepair,
                    service_name: cfg.service_name.to_string(),
                    installed_version: Some(expected_version().into()),
                    expected_version: expected_version().into(),
                    active_kernel_pid: None,
                    detail: Some(Stage::Pipe.diagnostic(109)),
                };
                assert_eq!(
                    wait_ready(|| status.clone(), Duration::ZERO).unwrap_err(),
                    "service:Pipe:109"
                );
                let delayed = status.clone();
                status.state = ServiceState::Running;
                status.detail = None;
                let mut checks = [delayed, status.clone()].into_iter();
                let result = wait_ready(|| checks.next().unwrap(), Duration::from_secs(2)).unwrap();
                assert_eq!(result, status);
            }
        }
    }

    fn parse_policy_source_arg(args: &[String]) -> io::Result<Option<ServiceInstallContext>> {
        let Some(idx) = args.iter().position(|a| a == FLAG_POLICY_SOURCE) else {
            return Ok(None);
        };
        let path = args
            .get(idx + 1)
            .ok_or_else(|| io::Error::other("策略参数无效"))?;
        let bytes = std::fs::read(path)?;
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| io::Error::other("策略无效"))
    }

    /// Dispatches Windows service CLI flags before Tauri initializes.
    pub fn run_service_if_requested() -> bool {
        let args: Vec<String> = std::env::args().collect();
        let Some(flag) = args.get(1).map(String::as_str) else {
            return false;
        };
        let cfg = EditionConfig::current();
        match flag {
            FLAG_RUN => {
                crate::shutdown::configure_helper_process();
                let name_w = wide(cfg.service_name);
                let table = [
                    ServiceTableEntryW {
                        service_name: name_w.as_ptr(),
                        service_proc: Some(service_main),
                    },
                    ServiceTableEntryW {
                        service_name: std::ptr::null(),
                        service_proc: None,
                    },
                ];
                unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
                true
            }
            FLAG_UNLOCK_ALL | SUBCMD_UNLOCK_ALL => {
                crate::shutdown::configure_helper_process();
                // Release builds use `windows_subsystem = "windows"`; attach to the
                // parent admin console so `billow-service unlock-all` prints its receipt.
                unsafe {
                    AttachConsole(ATTACH_PARENT_PROCESS);
                }
                let mut explicit_dirs = Vec::new();
                let mut report_out: Option<PathBuf> = None;
                let mut i = 2usize;
                while i < args.len() {
                    if args[i] == "--app-data-dir" {
                        if let Some(dir) = args.get(i + 1) {
                            explicit_dirs.push(PathBuf::from(dir));
                            i += 2;
                            continue;
                        }
                    } else if args[i] == FLAG_REPORT_OUT {
                        if let Some(out) = args.get(i + 1) {
                            report_out = Some(PathBuf::from(out));
                            i += 2;
                            continue;
                        }
                    }
                    i += 1;
                }
                let write_cli_report = |out_path: &Path, payload: &UnlockAllCliOutput| {
                    if has_reparse_or_symlink(out_path).unwrap_or(true) {
                        return;
                    }
                    if let Ok(bytes) = serde_json::to_vec(payload) {
                        let _ = std::fs::write(out_path, bytes);
                    }
                };
                let exit_code = match unlock_all_elevated(cfg, &explicit_dirs) {
                    Ok(report) => {
                        if let Some(out_path) = report_out.as_deref() {
                            write_cli_report(out_path, &UnlockAllCliOutput::Ok(report.clone()));
                        }
                        eprintln!("{}", report.summary);
                        eprintln!("{}", report.recovery_hint);
                        0
                    }
                    Err(error) => {
                        let msg = error.to_string();
                        if let Some(out_path) = report_out.as_deref() {
                            write_cli_report(out_path, &UnlockAllCliOutput::Err(msg.clone()));
                        }
                        eprintln!("紧急解除 Billow 网络锁失败: {msg}");
                        1
                    }
                };
                std::process::exit(exit_code);
            }
            FLAG_INSTALL | FLAG_REPAIR | FLAG_RESTART | FLAG_UNINSTALL => {
                crate::shutdown::configure_helper_process();
                let token = args
                    .windows(2)
                    .find(|pair| pair[0] == FLAG_PROGRESS)
                    .and_then(|pair| pair[1].parse().ok());
                if let Some(token) = token {
                    let _ = REPORT_TO.set(token);
                }
                let limit = ActionLimit::new(token)
                    .unwrap_or_else(|error| std::process::exit(Stage::Policy.exit_code(error)));
                let ctx = parse_policy_source_arg(&args)
                    .unwrap_or_else(|error| std::process::exit(Stage::Policy.exit_code(error)));
                let code = match run_elevated(flag, ctx, &limit) {
                    Ok(()) => 0,
                    Err(error) => current_stage().exit_code(error),
                };
                std::process::exit(code);
            }
            _ => false,
        }
    }

    fn send_service_request(request: &ServiceRequest) -> Result<ServiceResponse, String> {
        let cfg = EditionConfig::current();
        let pipe = Arc::new(connect_pipe_overlapped(cfg.pipe_name, 800).map_err(|err| err.to_string())?);
        let line = serde_json::to_string(request).map_err(|e| e.to_string())? + "\n";
        pipe.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
        let mut reader = OverlappedLineReader::new(Arc::clone(&pipe));
        loop {
            let Some(line) = reader.read_line(None).map_err(|e| e.to_string())? else {
                return Err("后台服务连接意外关闭".to_string());
            };
            match serde_json::from_str::<ServiceResponse>(line.trim())
                .map_err(|e| format!("服务响应无效: {e}"))?
            {
                ServiceResponse::Error { message } => return Err(message),
                ServiceResponse::Log { .. } => continue,
                other => return Ok(other),
            }
        }
    }

    fn kill_switch_request(request: &ServiceRequest) -> Result<bool, String> {
        match send_service_request(request)? {
            ServiceResponse::KillSwitch { armed } => Ok(armed),
            _ => Err("后台服务返回了意外的 Kill Switch 响应".to_string()),
        }
    }

    pub fn kill_switch_arm(allow_lan: bool, tun_interface: Option<&str>) -> Result<(), String> {
        kill_switch_request(&ServiceRequest::KillSwitchArm {
            allow_lan,
            tun_interface: tun_interface.map(str::to_string),
        })
        .map(|_| ())
    }

    pub fn kill_switch_disarm() -> Result<(), String> {
        kill_switch_request(&ServiceRequest::KillSwitchDisarm).map(|_| ())
    }

    pub fn kill_switch_status() -> Result<bool, String> {
        kill_switch_request(&ServiceRequest::KillSwitchStatus)
    }

    pub fn persistent_kill_switch_sync(
        config: &PersistentKillSwitchConfig,
    ) -> Result<PersistentKillSwitchStatus, String> {
        match send_service_request(&ServiceRequest::PersistentKillSwitchSync {
            config: config.clone(),
        })? {
            ServiceResponse::PersistentKillSwitch { status } => Ok(status),
            _ => Err("后台服务返回了意外的持久化 Kill Switch 响应".to_string()),
        }
    }

    pub fn persistent_kill_switch_status() -> Result<PersistentKillSwitchStatus, String> {
        match send_service_request(&ServiceRequest::PersistentKillSwitchStatus) {
            Ok(ServiceResponse::PersistentKillSwitch { status }) => Ok(status),
            Err(_) => {
                // Service may be offline: still attempt read-only count when elevated.
                let cfg = EditionConfig::current();
                let count = wfp::count_persistent_filters(&cfg).unwrap_or(0);
                Ok(PersistentKillSwitchStatus {
                    supported: true,
                    active: count > 0,
                    persistent_filter_count: count,
                    dynamic_permit_active: false,
                    skipped_rules: Vec::new(),
                })
            }
            Ok(_) => Err("后台服务返回了意外的持久化 Kill Switch 状态响应".to_string()),
        }
    }

    fn run_uac_unlock_all(app_data_dirs: &[PathBuf]) -> Result<UnlockAllReport, String> {
        let exe = std::env::current_exe().map_err(authorization_error)?;
        let temp_dir = tempfile::tempdir().map_err(authorization_error)?;
        let report_path = temp_dir.path().join("unlock-all-report.json");

        let mut arg_string = format!("{FLAG_UNLOCK_ALL} {FLAG_REPORT_OUT} \"{}\"", report_path.display());
        for dir in app_data_dirs {
            let escaped = dir.to_string_lossy().replace('"', "");
            if !escaped.is_empty() {
                arg_string.push_str(&format!(" --app-data-dir \"{escaped}\""));
            }
        }

        let file = wide_path(&exe);
        let args = wide(&arg_string);
        let verb = wide("runas");
        let mut info: ShellExecuteInfoW = unsafe { std::mem::zeroed() };
        info.size = std::mem::size_of::<ShellExecuteInfoW>() as u32;
        info.mask = 0x0000_0040 | 0x0000_0100 | 0x0000_0400; // NOCLOSEPROCESS | NOASYNC | FLAG_NO_UI
        info.file = file.as_ptr();
        info.verb = verb.as_ptr();
        info.args = args.as_ptr();
        let err = unsafe {
            let init = CoInitializeEx(std::ptr::null_mut(), 2) >= 0;
            let ok = ShellExecuteExW(&mut info);
            let error = (ok == 0).then(io::Error::last_os_error);
            if init {
                CoUninitialize();
            }
            error
        };
        if let Some(error) = err {
            return Err(authorization_error(error));
        }
        if info.process.is_null() {
            return Err(Stage::Authorize.diagnostic(0));
        }
        let process = unsafe { OwnedHandle::from_raw_handle(info.process) };
        let wait = unsafe {
            WaitForMultipleObjects(
                1,
                &process.as_raw_handle(),
                0,
                ACTION_TIMEOUT.as_millis() as u32,
            )
        };
        if wait != WAIT_OBJECT_0 {
            return Err("紧急解除 Billow 网络锁超时，请以管理员身份运行 billow-service unlock-all".to_string());
        }

        let mut exit_code: u32 = 1;
        if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut exit_code) } == 0 {
            return Err(authorization_error(io::Error::last_os_error()));
        }

        let cli_out = std::fs::read(&report_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<UnlockAllCliOutput>(&bytes).ok());

        if exit_code == 0 {
            if let Some(UnlockAllCliOutput::Ok(report)) = cli_out {
                return Ok(report);
            }
            let cfg = EditionConfig::current();
            let dirs = if app_data_dirs.is_empty() {
                discover_edition_app_data_dirs(&cfg, None)
            } else {
                app_data_dirs.to_vec()
            };
            let mut report = reset_persisted_state_for_unlock_all(&dirs);
            finalize_unlock_all_messages(&mut report);
            return Ok(report);
        }

        if let Some(UnlockAllCliOutput::Err(msg)) = cli_out {
            return Err(format!("紧急解除 Billow 网络锁失败: {msg}"));
        }
        Err(format!(
            "紧急解除 Billow 网络锁失败（退出码 {exit_code}），请以管理员身份运行 billow-service unlock-all"
        ))
    }

    /// Emergency unlock-all (R8): prefers the running privileged service; if the
    /// service is offline, falls back to direct elevated execution (or UAC prompt)
    /// and resets persisted lock files while preserving LAN Exposure Guard.
    pub fn unlock_all(app_data_dirs: &[PathBuf]) -> Result<UnlockAllReport, String> {
        if let Ok(ServiceResponse::UnlockAll { report }) = send_service_request(&ServiceRequest::UnlockAll {
            app_data_dirs: app_data_dirs.to_vec(),
        }) {
            return Ok(report);
        }
        let cfg = EditionConfig::current();
        if crate::elevation::is_admin() {
            return unlock_all_elevated(cfg, app_data_dirs).map_err(|e| e.to_string());
        }
        run_uac_unlock_all(app_data_dirs)
    }

    pub fn sync_firewall_rules(
        input: &crate::win_firewall::FirewallSyncInput,
    ) -> Result<crate::win_firewall::FirewallSyncResult, String> {
        match send_service_request(&ServiceRequest::SyncFirewallRules {
            input: input.clone(),
        }) {
            Ok(ServiceResponse::FirewallSynced { result }) => Ok(result),
            Err(_) if crate::elevation::is_admin() => crate::win_firewall::sync_rules(input),
            Err(err) => Err(err),
            Ok(_) => Err("后台服务返回了意外的防火墙同步响应".to_string()),
        }
    }

    pub fn cleanup_firewall_rules() -> Result<crate::win_firewall::FirewallSyncResult, String> {
        let cfg = EditionConfig::current();
        match send_service_request(&ServiceRequest::CleanupFirewallRules) {
            Ok(ServiceResponse::FirewallSynced { result }) => Ok(result),
            Err(_) if crate::elevation::is_admin() => crate::win_firewall::cleanup_all(cfg.edition),
            Err(err) => Err(err),
            Ok(_) => Err("后台服务返回了意外的防火墙清理响应".to_string()),
        }
    }

    pub fn create_session_job(
        session_id: &str,
        pid: u32,
        kill_on_close: bool,
    ) -> Result<SessionJobStatus, String> {
        match send_service_request(&ServiceRequest::CreateSessionJob {
            session_id: session_id.to_string(),
            pid,
            kill_on_close,
        })? {
            ServiceResponse::SessionJob { status } => Ok(status),
            _ => Err("后台服务返回了意外的会话 Job 响应".to_string()),
        }
    }

    pub fn assign_session_job_pid(
        session_id: &str,
        pid: u32,
    ) -> Result<SessionJobStatus, String> {
        match send_service_request(&ServiceRequest::AssignSessionJobPid {
            session_id: session_id.to_string(),
            pid,
        })? {
            ServiceResponse::SessionJob { status } => Ok(status),
            _ => Err("后台服务返回了意外的会话 Job 绑定响应".to_string()),
        }
    }

    pub fn release_session_job(
        session_id: &str,
        terminate: bool,
    ) -> Result<SessionJobStatus, String> {
        match send_service_request(&ServiceRequest::ReleaseSessionJob {
            session_id: session_id.to_string(),
            terminate,
        })? {
            ServiceResponse::SessionJob { status } => Ok(status),
            _ => Err("后台服务返回了意外的会话 Job 释放响应".to_string()),
        }
    }

    /// Windows Filtering Platform calls for Dynamic (R5) and Persistent (R8) Kill Switch.
    /// Both dynamic Tier 6 permits and persistent Tiers 1–5 blocks share the edition-isolated
    /// Provider and SubLayer so WFP evaluates all 6 weight tiers atomically in one SubLayer.
    mod wfp {
        use std::ffi::c_void;
        use super::{EditionConfig, WfpCondition, WfpGuid, WfpLayer, wide};
        use crate::win_service::WfpFilterPlan;

        type Guid = WfpGuid;

        const fn guid(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Guid {
            Guid { data1, data2, data3, data4 }
        }

        const ZERO_GUID: Guid = guid(0, 0, 0, [0; 8]);
        const LAYER_ALE_AUTH_CONNECT_V4: Guid = guid(0xc38d57d1, 0x05a7, 0x4c33, [0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82]);
        const LAYER_ALE_AUTH_CONNECT_V6: Guid = guid(0x4a72393b, 0x319f, 0x44bc, [0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4]);
        const LAYER_ALE_AUTH_RECV_ACCEPT_V4: Guid = guid(0xe1cd9fe7, 0xf4b5, 0x4273, [0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50]);
        const LAYER_ALE_AUTH_RECV_ACCEPT_V6: Guid = guid(0xa3b42c97, 0x9f04, 0x4672, [0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f]);
        const CONDITION_ALE_APP_ID: Guid = guid(0xd78e1e87, 0x8644, 0x4ea5, [0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71]);
        const CONDITION_ALE_PACKAGE_ID: Guid = guid(0x71bc78fa, 0xf17c, 0x4997, [0xa6, 0x02, 0x6a, 0xbb, 0x26, 0x1f, 0x35, 0x1c]);
        const CONDITION_FLAGS: Guid = guid(0x632ce23b, 0x5167, 0x435c, [0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c]);
        const CONDITION_IP_LOCAL_INTERFACE: Guid = guid(0x4cd62a49, 0x59c3, 0x4969, [0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4]);
        const CONDITION_INTERFACE_TYPE: Guid = guid(0xdaf8cd14, 0xe09e, 0x4c93, [0xa5, 0xae, 0xc5, 0xc1, 0x3b, 0x73, 0xff, 0xca]);
        const CONDITION_IP_REMOTE_ADDRESS: Guid = guid(0xb235ae9a, 0x1d64, 0x49b8, [0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45]);
        const CONDITION_IP_REMOTE_PORT: Guid = guid(0xc35a604d, 0xd22b, 0x4e1a, [0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b]);
        const CONDITION_IP_PROTOCOL: Guid = guid(0x3971ef2b, 0x623e, 0x4f9a, [0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7]);

        const FWP_EMPTY: u32 = 0;
        const FWP_UINT8: u32 = 1;
        const FWP_UINT16: u32 = 2;
        const FWP_UINT32: u32 = 3;
        const FWP_UINT64: u32 = 4;
        const FWP_BYTE_BLOB_TYPE: u32 = 12;
        const FWP_SID: u32 = 13;
        const FWP_V4_ADDR_MASK: u32 = 0x100;
        const FWP_V6_ADDR_MASK: u32 = 0x101;
        const FWP_MATCH_EQUAL: u32 = 0;
        const FWP_MATCH_FLAGS_ALL_SET: u32 = 6;
        const FWP_ACTION_BLOCK: u32 = 0x0000_1001;
        const FWP_ACTION_PERMIT: u32 = 0x0000_1002;
        const FWP_CONDITION_FLAG_IS_LOOPBACK: u32 = 0x0000_0001;
        const FWPM_SESSION_FLAG_DYNAMIC: u32 = 0x0000_0001;
        const FWPM_PROVIDER_FLAG_PERSISTENT: u32 = 0x0000_0001;
        const FWPM_SUBLAYER_FLAG_PERSISTENT: u32 = 0x0000_0001;
        const FWPM_FILTER_FLAG_PERSISTENT: u32 = 0x0000_0001;
        const FWP_FILTER_ENUM_OVERLAPPING: u32 = 1;
        const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
        const RPC_C_AUTHN_WINNT: u32 = 10;
        const IPPROTO_TCP: u8 = 6;
        const IPPROTO_UDP: u8 = 17;
        const IF_TYPE_PROP_VIRTUAL: u32 = 53;

        #[repr(C)]
        struct DisplayData {
            name: *mut u16,
            description: *mut u16,
        }

        #[repr(C)]
        struct ByteBlob {
            size: u32,
            data: *mut u8,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        union ValueData {
            uint8: u8,
            uint16: u16,
            uint32: u32,
            pointer: *const c_void,
        }

        #[repr(C)]
        struct Value {
            kind: u32,
            data: ValueData,
        }

        #[repr(C)]
        struct Condition {
            field_key: Guid,
            match_type: u32,
            value: Value,
        }

        #[repr(C)]
        struct Action {
            kind: u32,
            filter_type: Guid,
        }

        #[repr(C)]
        union ProviderContext {
            raw_context: u64,
            provider_context_key: Guid,
        }

        #[repr(C)]
        struct Provider {
            provider_key: Guid,
            display_data: DisplayData,
            flags: u32,
            provider_data: ByteBlob,
            service_name: *mut u16,
        }

        #[repr(C)]
        struct SubLayer {
            sub_layer_key: Guid,
            display_data: DisplayData,
            flags: u32,
            provider_key: *mut Guid,
            provider_data: ByteBlob,
            weight: u16,
        }

        #[repr(C)]
        struct FilterEnumTemplate {
            provider_key: *mut Guid,
            layer_key: Guid,
            enum_type: u32,
            flags: u32,
            provider_context_template: *mut c_void,
            num_filter_conditions: u32,
            filter_condition: *mut Condition,
            action_mask: u32,
            callout_key: *mut Guid,
        }

        #[repr(C)]
        struct Filter {
            filter_key: Guid,
            display_data: DisplayData,
            flags: u32,
            provider_key: *mut Guid,
            provider_data: ByteBlob,
            layer_key: Guid,
            sub_layer_key: Guid,
            weight: Value,
            num_filter_conditions: u32,
            filter_condition: *mut Condition,
            action: Action,
            provider_context: ProviderContext,
            reserved: *mut Guid,
            filter_id: u64,
            effective_weight: Value,
        }

        #[repr(C)]
        struct Session {
            session_key: Guid,
            display_data: DisplayData,
            flags: u32,
            txn_wait_timeout_in_msec: u32,
            process_id: u32,
            sid: *mut c_void,
            username: *mut u16,
            kernel_mode: i32,
        }

        #[repr(C)]
        struct V4AddrMask {
            addr: u32,
            mask: u32,
        }

        #[repr(C)]
        struct V6AddrMask {
            addr: [u8; 16],
            prefix_length: u8,
        }

        #[link(name = "fwpuclnt")]
        unsafe extern "system" {
            fn FwpmEngineOpen0(
                server_name: *const u16,
                authn_service: u32,
                auth_identity: *mut c_void,
                session: *const Session,
                engine_handle: *mut *mut c_void,
            ) -> u32;
            fn FwpmEngineClose0(engine_handle: *mut c_void) -> u32;
            fn FwpmTransactionBegin0(engine_handle: *mut c_void, flags: u32) -> u32;
            fn FwpmTransactionCommit0(engine_handle: *mut c_void) -> u32;
            fn FwpmTransactionAbort0(engine_handle: *mut c_void) -> u32;
            fn FwpmProviderAdd0(
                engine_handle: *mut c_void,
                provider: *const Provider,
                sd: *mut c_void,
            ) -> u32;
            fn FwpmSubLayerAdd0(
                engine_handle: *mut c_void,
                sub_layer: *const SubLayer,
                sd: *mut c_void,
            ) -> u32;
            fn FwpmFilterAdd0(
                engine_handle: *mut c_void,
                filter: *const Filter,
                sd: *mut c_void,
                id: *mut u64,
            ) -> u32;
            fn FwpmFilterDeleteById0(engine_handle: *mut c_void, id: u64) -> u32;
            fn FwpmFilterCreateEnumHandle0(
                engine_handle: *mut c_void,
                enum_template: *const FilterEnumTemplate,
                enum_handle: *mut *mut c_void,
            ) -> u32;
            fn FwpmFilterEnum0(
                engine_handle: *mut c_void,
                enum_handle: *mut c_void,
                num_entries_requested: u32,
                entries: *mut *mut *mut Filter,
                num_entries_returned: *mut u32,
            ) -> u32;
            fn FwpmFilterDestroyEnumHandle0(
                engine_handle: *mut c_void,
                enum_handle: *mut c_void,
            ) -> u32;
            fn FwpmGetAppIdFromFileName0(file_name: *const u16, app_id: *mut *mut ByteBlob) -> u32;
            fn FwpmFreeMemory0(p: *mut *mut c_void);
        }

        #[link(name = "userenv")]
        unsafe extern "system" {
            fn DeriveAppContainerSidFromAppContainerName(
                app_container_name: *const u16,
                sid_out: *mut *mut c_void,
            ) -> i32;
        }

        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn FreeSid(sid: *mut c_void) -> *mut c_void;
        }

        #[link(name = "iphlpapi")]
        unsafe extern "system" {
            fn ConvertInterfaceAliasToLuid(alias: *const u16, luid: *mut u64) -> u32;
        }

        /// LUID of the Wintun adapter named `alias`, if it exists.
        pub fn interface_luid(alias: &str) -> Option<u64> {
            let alias = alias.trim();
            if alias.is_empty() {
                return None;
            }
            let name = wide(alias);
            let mut luid = 0u64;
            (unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) } == 0 && luid != 0).then_some(luid)
        }

        struct EngineGuard(*mut c_void);
        impl Drop for EngineGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe { FwpmEngineClose0(self.0) };
                }
            }
        }

        /// Owner of the dynamic WFP engine handle.
        pub struct DynamicSession {
            engine: *mut c_void,
        }

        // The handle is only closed once, from whichever thread drops it.
        unsafe impl Send for DynamicSession {}

        impl Drop for DynamicSession {
            fn drop(&mut self) {
                if !self.engine.is_null() {
                    unsafe { FwpmEngineClose0(self.engine) };
                }
            }
        }

        fn layer_key(layer: WfpLayer) -> Guid {
            match layer {
                WfpLayer::ConnectV4 => LAYER_ALE_AUTH_CONNECT_V4,
                WfpLayer::ConnectV6 => LAYER_ALE_AUTH_CONNECT_V6,
                WfpLayer::RecvAcceptV4 => LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                WfpLayer::RecvAcceptV6 => LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            }
        }

        /// Storage that keeps every pointer handed to `FwpmFilterAdd0` alive
        /// for the duration of the call.
        struct AppIds(Vec<*mut ByteBlob>);
        impl Drop for AppIds {
            fn drop(&mut self) {
                for blob in self.0.drain(..) {
                    let mut pointer = blob.cast::<c_void>();
                    unsafe { FwpmFreeMemory0(&mut pointer) };
                }
            }
        }

        struct DerivedSids(Vec<*mut c_void>);
        impl Drop for DerivedSids {
            fn drop(&mut self) {
                for sid in self.0.drain(..) {
                    if !sid.is_null() {
                        unsafe { FreeSid(sid) };
                    }
                }
            }
        }

        fn status(code: u32, what: &str) -> Result<(), String> {
            if code == 0 { Ok(()) } else { Err(format!("{what} 失败（0x{code:08x}）")) }
        }

        fn open_persistent_engine(name: &str) -> Result<EngineGuard, String> {
            let mut wname = wide(name);
            let session = Session {
                session_key: ZERO_GUID,
                display_data: DisplayData {
                    name: wname.as_mut_ptr(),
                    description: std::ptr::null_mut(),
                },
                flags: 0,
                txn_wait_timeout_in_msec: 0,
                process_id: 0,
                sid: std::ptr::null_mut(),
                username: std::ptr::null_mut(),
                kernel_mode: 0,
            };
            let mut engine: *mut c_void = std::ptr::null_mut();
            status(
                unsafe {
                    FwpmEngineOpen0(
                        std::ptr::null(),
                        RPC_C_AUTHN_WINNT,
                        std::ptr::null_mut(),
                        &session,
                        &mut engine,
                    )
                },
                "FwpmEngineOpen0(persistent)",
            )?;
            Ok(EngineGuard(engine))
        }

        fn ensure_provider_and_sublayer(
            engine: *mut c_void,
            cfg: &EditionConfig,
        ) -> Result<(), String> {
            let mut prov_name = wide(cfg.wfp_provider_name);
            let mut svc_name = wide(cfg.service_name);
            let provider = Provider {
                provider_key: cfg.wfp_provider_guid,
                display_data: DisplayData {
                    name: prov_name.as_mut_ptr(),
                    description: std::ptr::null_mut(),
                },
                flags: FWPM_PROVIDER_FLAG_PERSISTENT,
                provider_data: ByteBlob {
                    size: 0,
                    data: std::ptr::null_mut(),
                },
                service_name: svc_name.as_mut_ptr(),
            };
            let code = unsafe { FwpmProviderAdd0(engine, &provider, std::ptr::null_mut()) };
            if code != 0 && code != FWP_E_ALREADY_EXISTS {
                return status(code, "FwpmProviderAdd0");
            }

            let mut sub_name = wide(cfg.wfp_sublayer_name);
            let mut prov_key = cfg.wfp_provider_guid;
            let sublayer = SubLayer {
                sub_layer_key: cfg.wfp_sublayer_guid,
                display_data: DisplayData {
                    name: sub_name.as_mut_ptr(),
                    description: std::ptr::null_mut(),
                },
                flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
                provider_key: &mut prov_key,
                provider_data: ByteBlob {
                    size: 0,
                    data: std::ptr::null_mut(),
                },
                weight: 0xFFFF,
            };
            let code = unsafe { FwpmSubLayerAdd0(engine, &sublayer, std::ptr::null_mut()) };
            if code != 0 && code != FWP_E_ALREADY_EXISTS {
                return status(code, "FwpmSubLayerAdd0");
            }
            Ok(())
        }

        fn enum_provider_filter_ids(
            engine: *mut c_void,
            mut provider_key: Guid,
            persistent_only: bool,
        ) -> Result<Vec<u64>, String> {
            let mut ids = Vec::new();
            for layer in WfpLayer::ALL {
                let template = FilterEnumTemplate {
                    provider_key: &mut provider_key,
                    layer_key: layer_key(layer),
                    enum_type: FWP_FILTER_ENUM_OVERLAPPING,
                    flags: 0,
                    provider_context_template: std::ptr::null_mut(),
                    num_filter_conditions: 0,
                    filter_condition: std::ptr::null_mut(),
                    action_mask: 0xFFFF_FFFF,
                    callout_key: std::ptr::null_mut(),
                };
                let mut enum_handle: *mut c_void = std::ptr::null_mut();
                status(
                    unsafe { FwpmFilterCreateEnumHandle0(engine, &template, &mut enum_handle) },
                    "FwpmFilterCreateEnumHandle0",
                )?;
                loop {
                    let mut entries: *mut *mut Filter = std::ptr::null_mut();
                    let mut returned: u32 = 0;
                    let code = unsafe {
                        FwpmFilterEnum0(engine, enum_handle, 128, &mut entries, &mut returned)
                    };
                    if code != 0 {
                        unsafe { FwpmFilterDestroyEnumHandle0(engine, enum_handle) };
                        return status(code, "FwpmFilterEnum0").map(|()| Vec::new());
                    }
                    if returned == 0 || entries.is_null() {
                        break;
                    }
                    let slice = unsafe { std::slice::from_raw_parts(entries, returned as usize) };
                    for &ptr in slice {
                        if !ptr.is_null() {
                            let f = unsafe { &*ptr };
                            if !persistent_only || (f.flags & FWPM_FILTER_FLAG_PERSISTENT) != 0 {
                                ids.push(f.filter_id);
                            }
                        }
                    }
                    let mut raw = entries.cast::<c_void>();
                    unsafe { FwpmFreeMemory0(&mut raw) };
                }
                unsafe { FwpmFilterDestroyEnumHandle0(engine, enum_handle) };
            }
            Ok(ids)
        }

        fn add_filters(
            engine: *mut c_void,
            plan: &[WfpFilterPlan],
            provider_key: Option<Guid>,
            sub_layer_key: Guid,
            flags: u32,
        ) -> Result<(), String> {
            let mut app_ids = AppIds(Vec::new());
            let mut sids = DerivedSids(Vec::new());
            let mut prov_storage = provider_key;
            for item in plan {
                // Values referenced by pointer must outlive FwpmFilterAdd0.
                let mut u64_values: Vec<Box<u64>> = Vec::new();
                let mut v4_values: Vec<Box<V4AddrMask>> = Vec::new();
                let mut v6_values: Vec<Box<V6AddrMask>> = Vec::new();
                let mut conditions: Vec<Condition> = Vec::new();
                for condition in &item.conditions {
                    match condition {
                        WfpCondition::AppPath(path) => {
                            let file = wide(&path.to_string_lossy());
                            let mut blob: *mut ByteBlob = std::ptr::null_mut();
                            status(
                                unsafe { FwpmGetAppIdFromFileName0(file.as_ptr(), &mut blob) },
                                "FwpmGetAppIdFromFileName0",
                            )?;
                            app_ids.0.push(blob);
                            conditions.push(Condition {
                                field_key: CONDITION_ALE_APP_ID,
                                match_type: FWP_MATCH_EQUAL,
                                value: Value {
                                    kind: FWP_BYTE_BLOB_TYPE,
                                    data: ValueData { pointer: blob.cast() },
                                },
                            });
                        }
                        WfpCondition::PackageFamily(family) => {
                            let wfamily = wide(family);
                            let mut sid: *mut c_void = std::ptr::null_mut();
                            let hr = unsafe {
                                DeriveAppContainerSidFromAppContainerName(
                                    wfamily.as_ptr(),
                                    &mut sid,
                                )
                            };
                            if hr < 0 || sid.is_null() {
                                return Err(format!(
                                    "DeriveAppContainerSidFromAppContainerName({family}) 失败（0x{:08x}）",
                                    hr as u32
                                ));
                            }
                            sids.0.push(sid);
                            conditions.push(Condition {
                                field_key: CONDITION_ALE_PACKAGE_ID,
                                match_type: FWP_MATCH_EQUAL,
                                value: Value {
                                    kind: FWP_SID,
                                    data: ValueData { pointer: sid },
                                },
                            });
                        }
                        WfpCondition::Loopback => conditions.push(Condition {
                            field_key: CONDITION_FLAGS,
                            match_type: FWP_MATCH_FLAGS_ALL_SET,
                            value: Value {
                                kind: FWP_UINT32,
                                data: ValueData {
                                    uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                                },
                            },
                        }),
                        WfpCondition::InterfaceLuid(luid) => {
                            let boxed = Box::new(*luid);
                            let pointer: *const u64 = &*boxed;
                            u64_values.push(boxed);
                            conditions.push(Condition {
                                field_key: CONDITION_IP_LOCAL_INTERFACE,
                                match_type: FWP_MATCH_EQUAL,
                                value: Value {
                                    kind: FWP_UINT64,
                                    data: ValueData {
                                        pointer: pointer.cast(),
                                    },
                                },
                            });
                        }
                        WfpCondition::InterfaceTypeVirtual => conditions.push(Condition {
                            field_key: CONDITION_INTERFACE_TYPE,
                            match_type: FWP_MATCH_EQUAL,
                            value: Value {
                                kind: FWP_UINT32,
                                data: ValueData {
                                    uint32: IF_TYPE_PROP_VIRTUAL,
                                },
                            },
                        }),
                        WfpCondition::UdpRemotePort(port) => {
                            conditions.push(Condition {
                                field_key: CONDITION_IP_PROTOCOL,
                                match_type: FWP_MATCH_EQUAL,
                                value: Value {
                                    kind: FWP_UINT8,
                                    data: ValueData { uint8: IPPROTO_UDP },
                                },
                            });
                            conditions.push(Condition {
                                field_key: CONDITION_IP_REMOTE_PORT,
                                match_type: FWP_MATCH_EQUAL,
                                value: Value {
                                    kind: FWP_UINT16,
                                    data: ValueData { uint16: *port },
                                },
                            });
                        }
                        WfpCondition::TcpRemotePort(port) => {
                            conditions.push(Condition {
                                field_key: CONDITION_IP_PROTOCOL,
                                match_type: FWP_MATCH_EQUAL,
                                value: Value {
                                    kind: FWP_UINT8,
                                    data: ValueData { uint8: IPPROTO_TCP },
                                },
                            });
                            conditions.push(Condition {
                                field_key: CONDITION_IP_REMOTE_PORT,
                                match_type: FWP_MATCH_EQUAL,
                                value: Value {
                                    kind: FWP_UINT16,
                                    data: ValueData { uint16: *port },
                                },
                            });
                        }
                        WfpCondition::RemotePort(port) => {
                            conditions.push(Condition {
                                field_key: CONDITION_IP_REMOTE_PORT,
                                match_type: FWP_MATCH_EQUAL,
                                value: Value {
                                    kind: FWP_UINT16,
                                    data: ValueData { uint16: *port },
                                },
                            });
                        }
                        WfpCondition::RemoteV4 { addr, mask } => {
                            let boxed = Box::new(V4AddrMask {
                                addr: *addr,
                                mask: *mask,
                            });
                            let pointer: *const V4AddrMask = &*boxed;
                            v4_values.push(boxed);
                            conditions.push(Condition {
                                field_key: CONDITION_IP_REMOTE_ADDRESS,
                                match_type: FWP_MATCH_EQUAL,
                                value: Value {
                                    kind: FWP_V4_ADDR_MASK,
                                    data: ValueData {
                                        pointer: pointer.cast(),
                                    },
                                },
                            });
                        }
                        WfpCondition::RemoteV6 { addr, prefix } => {
                            let boxed = Box::new(V6AddrMask {
                                addr: *addr,
                                prefix_length: *prefix,
                            });
                            let pointer: *const V6AddrMask = &*boxed;
                            v6_values.push(boxed);
                            conditions.push(Condition {
                                field_key: CONDITION_IP_REMOTE_ADDRESS,
                                match_type: FWP_MATCH_EQUAL,
                                value: Value {
                                    kind: FWP_V6_ADDR_MASK,
                                    data: ValueData {
                                        pointer: pointer.cast(),
                                    },
                                },
                            });
                        }
                    }
                }
                let mut name = wide(item.name);
                let filter = Filter {
                    filter_key: ZERO_GUID,
                    display_data: DisplayData {
                        name: name.as_mut_ptr(),
                        description: std::ptr::null_mut(),
                    },
                    flags,
                    provider_key: prov_storage
                        .as_mut()
                        .map_or(std::ptr::null_mut(), |g| g as *mut Guid),
                    provider_data: ByteBlob {
                        size: 0,
                        data: std::ptr::null_mut(),
                    },
                    layer_key: layer_key(item.layer),
                    sub_layer_key,
                    weight: Value {
                        kind: FWP_UINT8,
                        data: ValueData {
                            uint8: item.weight.min(15),
                        },
                    },
                    num_filter_conditions: conditions.len() as u32,
                    filter_condition: if conditions.is_empty() {
                        std::ptr::null_mut()
                    } else {
                        conditions.as_mut_ptr()
                    },
                    action: Action {
                        kind: if item.permit {
                            FWP_ACTION_PERMIT
                        } else {
                            FWP_ACTION_BLOCK
                        },
                        filter_type: ZERO_GUID,
                    },
                    provider_context: ProviderContext { raw_context: 0 },
                    reserved: std::ptr::null_mut(),
                    filter_id: 0,
                    effective_weight: Value {
                        kind: FWP_EMPTY,
                        data: ValueData { uint32: 0 },
                    },
                };
                let mut id = 0u64;
                status(
                    unsafe { FwpmFilterAdd0(engine, &filter, std::ptr::null_mut(), &mut id) },
                    "FwpmFilterAdd0",
                )?;
                drop((u64_values, v4_values, v6_values));
            }
            Ok(())
        }

        pub fn sync_persistent_filters(
            cfg: &EditionConfig,
            persistent_plan: &[WfpFilterPlan],
        ) -> Result<usize, String> {
            let guard = open_persistent_engine(cfg.wfp_provider_name)?;
            status(
                unsafe { FwpmTransactionBegin0(guard.0, 0) },
                "FwpmTransactionBegin0(persistent)",
            )?;
            let result = (|| -> Result<usize, String> {
                ensure_provider_and_sublayer(guard.0, cfg)?;
                let existing = enum_provider_filter_ids(guard.0, cfg.wfp_provider_guid, true)?;
                for id in existing {
                    let _ = unsafe { FwpmFilterDeleteById0(guard.0, id) };
                }
                if !persistent_plan.is_empty() {
                    add_filters(
                        guard.0,
                        persistent_plan,
                        Some(cfg.wfp_provider_guid),
                        cfg.wfp_sublayer_guid,
                        FWPM_FILTER_FLAG_PERSISTENT,
                    )?;
                }
                Ok(persistent_plan.len())
            })();
            match result {
                Ok(count) => {
                    status(
                        unsafe { FwpmTransactionCommit0(guard.0) },
                        "FwpmTransactionCommit0(persistent)",
                    )?;
                    Ok(count)
                }
                Err(error) => {
                    unsafe { FwpmTransactionAbort0(guard.0) };
                    Err(error)
                }
            }
        }

        pub fn unlock_all_wfp(cfg: &EditionConfig) -> Result<usize, String> {
            let guard = open_persistent_engine(cfg.wfp_provider_name)?;
            status(
                unsafe { FwpmTransactionBegin0(guard.0, 0) },
                "FwpmTransactionBegin0(unlock_all)",
            )?;
            let result = (|| -> Result<usize, String> {
                let ids = enum_provider_filter_ids(guard.0, cfg.wfp_provider_guid, true)?;
                let mut removed = 0usize;
                for id in ids {
                    if unsafe { FwpmFilterDeleteById0(guard.0, id) } == 0 {
                        removed += 1;
                    }
                }
                Ok(removed)
            })();
            match result {
                Ok(removed) => {
                    status(
                        unsafe { FwpmTransactionCommit0(guard.0) },
                        "FwpmTransactionCommit0(unlock_all)",
                    )?;
                    Ok(removed)
                }
                Err(error) => {
                    unsafe { FwpmTransactionAbort0(guard.0) };
                    Err(error)
                }
            }
        }

        pub fn ensure_edition_provider_and_sublayer(cfg: &EditionConfig) -> Result<(), String> {
            let guard = open_persistent_engine(cfg.wfp_provider_name)?;
            status(
                unsafe { FwpmTransactionBegin0(guard.0, 0) },
                "FwpmTransactionBegin0(ensure_provider_sublayer)",
            )?;
            let result = ensure_provider_and_sublayer(guard.0, cfg);
            match result {
                Ok(()) => {
                    status(
                        unsafe { FwpmTransactionCommit0(guard.0) },
                        "FwpmTransactionCommit0(ensure_provider_sublayer)",
                    )?;
                    Ok(())
                }
                Err(error) => {
                    unsafe { FwpmTransactionAbort0(guard.0) };
                    Err(error)
                }
            }
        }

        pub fn count_persistent_filters(cfg: &EditionConfig) -> Result<usize, String> {
            let guard = open_persistent_engine(cfg.wfp_provider_name)?;
            Ok(enum_provider_filter_ids(guard.0, cfg.wfp_provider_guid, true)?.len())
        }

        impl DynamicSession {
            pub fn install(plan: &[WfpFilterPlan]) -> Result<Self, String> {
                Self::install_scoped(None, ZERO_GUID, plan)
            }

            pub fn install_in_sublayer(
                cfg: &EditionConfig,
                plan: &[WfpFilterPlan],
            ) -> Result<Self, String> {
                // Ensure persistent Provider & SubLayer via a NON-dynamic WFP handle first:
                // Windows rejects persistent object creation on a `FWPM_SESSION_FLAG_DYNAMIC`
                // handle with `FWP_E_DYNAMIC_SESSION_IN_PROGRESS (0x8032000B)`.
                ensure_edition_provider_and_sublayer(cfg)?;
                Self::install_scoped(Some(cfg), cfg.wfp_sublayer_guid, plan)
            }

            fn install_scoped(
                edition_cfg: Option<&EditionConfig>,
                sub_layer_key: Guid,
                plan: &[WfpFilterPlan],
            ) -> Result<Self, String> {
                let mut name = wide("Billow Kill Switch");
                let session = Session {
                    session_key: ZERO_GUID,
                    display_data: DisplayData {
                        name: name.as_mut_ptr(),
                        description: std::ptr::null_mut(),
                    },
                    flags: FWPM_SESSION_FLAG_DYNAMIC,
                    txn_wait_timeout_in_msec: 0,
                    process_id: 0,
                    sid: std::ptr::null_mut(),
                    username: std::ptr::null_mut(),
                    kernel_mode: 0,
                };
                let mut engine: *mut c_void = std::ptr::null_mut();
                status(
                    unsafe {
                        FwpmEngineOpen0(
                            std::ptr::null(),
                            RPC_C_AUTHN_WINNT,
                            std::ptr::null_mut(),
                            &session,
                            &mut engine,
                        )
                    },
                    "FwpmEngineOpen0",
                )?;
                let owned = Self { engine };
                status(
                    unsafe { FwpmTransactionBegin0(engine, 0) },
                    "FwpmTransactionBegin0",
                )?;
                let res = add_filters(
                    engine,
                    plan,
                    edition_cfg.map(|c| c.wfp_provider_guid),
                    sub_layer_key,
                    0,
                );
                match res {
                    Ok(()) => {
                        status(
                            unsafe { FwpmTransactionCommit0(engine) },
                            "FwpmTransactionCommit0",
                        )?;
                        Ok(owned)
                    }
                    Err(error) => {
                        unsafe { FwpmTransactionAbort0(engine) };
                        Err(error)
                    }
                }
            }
        }
    }

    // ─────────────── Client Session for ProcessRuntime::launch ───────────────

    pub struct WinServiceSession {
        pipe: Option<Arc<OverlappedPipe>>,
        reader: Option<OverlappedLineReader>,
        log_read: Option<File>,
        running: Arc<AtomicBool>,
        cancel_event: Arc<OwnedHandle>,
        stopped_signal: Arc<(Mutex<bool>, Condvar)>,
    }

    impl WinServiceSession {
        pub fn try_connect() -> Result<Self, String> {
            let cfg = EditionConfig::current();
            let pipe = Arc::new(connect_pipe_overlapped(cfg.pipe_name, 800).map_err(|err| err.to_string())?);
            let req =
                serde_json::to_string(&ServiceRequest::Ping).map_err(|e| e.to_string())? + "\n";
            pipe.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
            let mut reader = OverlappedLineReader::new(Arc::clone(&pipe));
            let Some(line) = reader.read_line(None).map_err(|e| e.to_string())? else {
                return Err("后台服务连接意外关闭".to_string());
            };
            match serde_json::from_str::<ServiceResponse>(line.trim())
                .map_err(|e| format!("服务响应无效: {e}"))?
            {
                ServiceResponse::Pong { version, .. } => {
                    if version.trim() != expected_version().trim() {
                        return Err(format!(
                            "后台服务版本不匹配（当前 {version}，需要 {}）",
                            expected_version()
                        ));
                    }
                    let policy = load_policy(&cfg)?;
                    validate_pinned_rust_runtime(&policy)?;
                    let cancel_event = create_manual_event().map_err(|e| e.to_string())?;
                    Ok(Self {
                        pipe: Some(pipe),
                        reader: Some(reader),
                        log_read: None,
                        running: Arc::new(AtomicBool::new(false)),
                        cancel_event: Arc::new(cancel_event),
                        stopped_signal: Arc::new((Mutex::new(false), Condvar::new())),
                    })
                }
                ServiceResponse::Error { message } => Err(message),
                _ => Err("后台服务握手失败".to_string()),
            }
        }

        pub fn start(
            &mut self,
            kernel: &Path,
            home: &Path,
            config: &Path,
            engine: &str,
            tun: bool,
        ) -> io::Result<()> {
            let req = ServiceRequest::Launch {
                kernel: kernel.to_path_buf(),
                home: home.to_path_buf(),
                config: config.to_path_buf(),
                engine: engine.to_string(),
                tun,
            };
            let encoded = serde_json::to_string(&req).map_err(io::Error::other)? + "\n";
            let pipe = self
                .pipe
                .as_ref()
                .ok_or_else(|| io::Error::other("后台服务通道已关闭"))?;
            pipe.write_all(encoded.as_bytes())?;

            let mut reader = self
                .reader
                .take()
                .ok_or_else(|| io::Error::other("后台服务读端不可用"))?;
            loop {
                let Some(line) = reader.read_line(None)? else {
                    return Err(io::Error::other("后台服务连接意外中断"));
                };
                match serde_json::from_str::<ServiceResponse>(line.trim())
                    .map_err(|e| io::Error::other(format!("后台服务响应异常: {e}")))?
                {
                    ServiceResponse::Started { .. } => break,
                    ServiceResponse::Error { message } => return Err(io::Error::other(message)),
                    _ => continue,
                }
            }

            let mut read_h = std::ptr::null_mut();
            let mut write_h = std::ptr::null_mut();
            if unsafe { CreatePipe(&mut read_h, &mut write_h, std::ptr::null_mut(), 0) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let log_read = unsafe { File::from_raw_handle(read_h) };
            let mut log_write = unsafe { File::from_raw_handle(write_h) };
            self.log_read = Some(log_read);
            self.running.store(true, Ordering::Release);

            let running_flag = Arc::clone(&self.running);
            let cancel_h = Arc::clone(&self.cancel_event);
            let stopped_sig = Arc::clone(&self.stopped_signal);
            std::thread::spawn(move || {
                loop {
                    match reader.read_line(Some(cancel_h.as_raw_handle())) {
                        Ok(Some(line)) => {
                            match serde_json::from_str::<ServiceResponse>(line.trim()) {
                                Ok(ServiceResponse::Log { line: text, .. }) => {
                                    if writeln!(log_write, "{text}").is_err() {
                                        break;
                                    }
                                }
                                Ok(ServiceResponse::Exited { .. })
                                | Ok(ServiceResponse::Stopped) => {
                                    break;
                                }
                                Ok(ServiceResponse::Error { message }) => {
                                    let _ = writeln!(
                                        log_write,
                                        "{}",
                                        serde_json::json!({"type": "error", "payload": message})
                                    );
                                    break;
                                }
                                _ => {}
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
                running_flag.store(false, Ordering::Release);
                let (lock, cv) = &*stopped_sig;
                let mut done = lock.lock().unwrap_or_else(|p| p.into_inner());
                *done = true;
                cv.notify_all();
            });
            Ok(())
        }

        pub fn take_stdout(&mut self) -> Option<File> {
            self.log_read.take()
        }

        pub fn running(&self) -> bool {
            self.running.load(Ordering::Acquire)
        }

        pub fn stop(&mut self) {
            let was_running = self.running.load(Ordering::Acquire);
            if let Some(pipe) = self.pipe.as_ref() {
                if let Ok(encoded) = serde_json::to_string(&ServiceRequest::Stop) {
                    let msg = format!("{encoded}\n");
                    let _ = pipe.write_all(msg.as_bytes());
                }
            }
            if was_running {
                let (lock, cv) = &*self.stopped_signal;
                let guard = lock.lock().unwrap_or_else(|p| p.into_inner());
                if !*guard {
                    let _ = cv.wait_timeout(guard, Duration::from_secs(5));
                }
            }
            signal_event(&self.cancel_event);
            self.pipe.take();
            self.running.store(false, Ordering::Release);
        }
    }

    impl Drop for WinServiceSession {
        fn drop(&mut self) {
            self.stop();
        }
    }
}

#[cfg(target_os = "windows")]
#[allow(unused_imports)]
pub use platform::{
    WinServiceSession, assign_session_job_pid, cleanup_firewall_rules, create_session_job,
    install, install_with_context, kill_switch_arm, kill_switch_disarm, kill_switch_status,
    persistent_kill_switch_status, persistent_kill_switch_sync, release_session_job, repair,
    repair_with_context, restart, run_service_if_requested, status, sync_firewall_rules,
    uninstall, unlock_all,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_editions_use_isolated_service_pipe_and_program_data_paths() {
        let mihomo = EditionConfig::for_engine(Engine::Mihomo);
        let rust = EditionConfig::for_engine(Engine::Rust);

        assert_eq!(mihomo.service_name, "BillowKernelService");
        assert_eq!(rust.service_name, "BillowRustKernelService");
        assert_ne!(mihomo.service_name, rust.service_name);
        assert_ne!(mihomo.pipe_name, rust.pipe_name);
        assert_ne!(mihomo.program_data_subdir, rust.program_data_subdir);

        let root = Path::new("/ProgramData");
        assert_eq!(
            mihomo.service_exe_path(root),
            PathBuf::from("/ProgramData/Billow/service/billow-service.exe")
        );
        assert_eq!(
            rust.service_exe_path(root),
            PathBuf::from("/ProgramData/Billow-Rust/service/billow-service.exe")
        );
        assert_eq!(
            rust.pinned_rust_kernel_path(root),
            PathBuf::from("/ProgramData/Billow-Rust/service/runtime/billow-kernel.exe")
        );
        assert_eq!(
            rust.pinned_rust_wintun_path(root),
            PathBuf::from("/ProgramData/Billow-Rust/service/runtime/wintun.dll")
        );
    }

    #[test]
    fn expected_version_tracks_each_edition() {
        assert_eq!(
            expected_version_for_edition(Engine::Mihomo),
            env!("CARGO_PKG_VERSION")
        );
        let rust_manifest: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.rust.mobile.conf.json")).unwrap();
        assert_eq!(
            expected_version_for_edition(Engine::Rust),
            rust_manifest["version"].as_str().unwrap()
        );
    }

    #[test]
    fn stage_rust_runtime_copies_kernel_and_wintun_dll() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let app_dir = root.join("app");
        let app_runtime = app_dir.join("runtime");
        std::fs::create_dir_all(&app_runtime).unwrap();

        let client_exe = app_dir.join("billow-rust.exe");
        let source_kernel = app_runtime.join("billow-kernel.exe");
        let runtime_wintun = app_runtime.join("wintun.dll");
        let app_wintun = app_dir.join("wintun.dll");
        std::fs::write(&client_exe, b"client").unwrap();
        std::fs::write(&source_kernel, b"kernel-bin").unwrap();
        std::fs::write(&runtime_wintun, b"wintun-from-runtime").unwrap();
        std::fs::write(&app_wintun, b"wintun-from-app").unwrap();

        let cfg = EditionConfig::for_engine(Engine::Rust);
        let program_data = root.join("programdata");
        let pinned_kernel = cfg.pinned_rust_kernel_path(&program_data);
        let pinned_wintun = cfg.pinned_rust_wintun_path(&program_data);

        // Primary path: uses wintun.dll next to billow-kernel.exe.
        let (staged_kernel, staged_source) =
            stage_rust_runtime(&source_kernel, &client_exe, &pinned_kernel).unwrap();
        assert_eq!(staged_kernel, pinned_kernel.canonicalize().unwrap());
        assert_eq!(staged_source, source_kernel.canonicalize().unwrap());
        assert_eq!(std::fs::read(&pinned_kernel).unwrap(), b"kernel-bin");
        assert_eq!(
            std::fs::read(&pinned_wintun).unwrap(),
            b"wintun-from-runtime"
        );

        // Fallback path: uses wintun.dll next to the client executable when runtime/wintun.dll is absent.
        std::fs::remove_file(&runtime_wintun).unwrap();
        stage_rust_runtime(&source_kernel, &client_exe, &pinned_kernel).unwrap();
        assert_eq!(std::fs::read(&pinned_wintun).unwrap(), b"wintun-from-app");

        // Error path: fails explicitly if wintun.dll is missing in both locations.
        std::fs::remove_file(&app_wintun).unwrap();
        let err = stage_rust_runtime(&source_kernel, &client_exe, &pinned_kernel).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn service_state_classification_detects_version_policy_and_binary_drift() {
        assert_eq!(
            classify_service_state(false, false, false, false, None, "0.1.72"),
            ServiceState::NotInstalled
        );
        assert_eq!(
            classify_service_state(true, true, true, true, Some("0.1.72"), "0.1.72"),
            ServiceState::Running
        );
        assert_eq!(
            classify_service_state(true, false, true, true, Some("0.1.72"), "0.1.72"),
            ServiceState::Stopped
        );
        assert_eq!(
            classify_service_state(true, true, true, false, Some("0.1.72"), "0.1.72"),
            ServiceState::NeedsRepair
        );
        assert_eq!(
            classify_service_state(true, true, true, true, Some("0.1.71"), "0.1.72"),
            ServiceState::NeedsRepair
        );
        assert_eq!(
            classify_service_state(true, true, false, true, Some("0.1.72"), "0.1.72"),
            ServiceState::NeedsRepair
        );
    }

    #[test]
    fn ipc_protocol_encodes_and_rejects_oversized_or_unknown_commands() {
        let ping: ServiceRequest = decode_request_line(r#"{"cmd":"ping"}"#).unwrap();
        assert_eq!(ping, ServiceRequest::Ping);

        let launch_json = serde_json::to_string(&ServiceRequest::Launch {
            kernel: PathBuf::from("/a/core.exe"),
            home: PathBuf::from("/a"),
            config: PathBuf::from("/a/runtime.yaml"),
            engine: "mihomo".into(),
            tun: true,
        })
        .unwrap();
        let decoded = decode_request_line(&launch_json).unwrap();
        assert!(matches!(decoded, ServiceRequest::Launch { tun: true, .. }));

        assert!(decode_request_line(r#"{"cmd":"exec","argv":["cmd.exe"]}"#).is_err());
        let huge = "a".repeat(MAX_IPC_LINE_BYTES + 16);
        assert!(decode_request_line(&huge).is_err());

        let resp_line = encode_response_line(&ServiceResponse::Pong {
            version: "0.1.72".into(),
            edition: "mihomo".into(),
            running: false,
            pid: None,
        })
        .unwrap();
        assert!(resp_line.ends_with('\n'));
        assert!(resp_line.contains("\"type\":\"pong\""));
    }

    #[test]
    fn anchored_policy_blocks_untrusted_roots_spoofed_clients_and_ancestor_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        // Canonicalize the OS temp root (macOS `/var` -> `/private/var`) so full-ancestor
        // symlink checking operates on clean physical paths just like Windows `%ProgramData%`.
        let root = dir.path().canonicalize().unwrap();
        let hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let client_exe = root.join("app").join("Billow.exe");
        let attacker_exe = root.join("evil").join("attacker.exe");
        let trusted_kernels = root.join("appdata").join("kernels");
        let mihomo_dir = trusted_kernels.join("files").join(hash);
        let untrusted_mihomo = root.join("temp").join("kernels").join("files").join(hash);
        let pinned_rust_dir = root.join("programdata").join("service").join("runtime");
        let app_rust_dir = root.join("app").join("runtime");
        let untrusted_rust_dir = root.join("temp").join("runtime");
        let profiles_dir = root.join("appdata").join("profiles");
        let home_dir = root.join("home");
        let untrusted_dir = root.join("temp");

        for p in [
            client_exe.parent().unwrap(),
            attacker_exe.parent().unwrap(),
            &mihomo_dir,
            &untrusted_mihomo,
            &pinned_rust_dir,
            &app_rust_dir,
            &untrusted_rust_dir,
            &profiles_dir,
            &home_dir,
        ] {
            std::fs::create_dir_all(p).unwrap();
        }

        let mihomo_exe = mihomo_dir.join("core.exe");
        let fake_mihomo_exe = untrusted_mihomo.join("core.exe");
        let pinned_rust_exe = pinned_rust_dir.join("billow-kernel.exe");
        let pinned_rust_wintun = pinned_rust_dir.join("wintun.dll");
        let app_rust_exe = app_rust_dir.join("billow-kernel.exe");
        let fake_rust_exe = untrusted_rust_dir.join("billow-kernel.exe");
        let cfg_yaml = profiles_dir.join("runtime-1.yaml");
        let untrusted_yaml = untrusted_dir.join("evil.yaml");
        let cfg_bad = profiles_dir.join("runtime-1.txt");

        for f in [
            &client_exe,
            &attacker_exe,
            &mihomo_exe,
            &fake_mihomo_exe,
            &pinned_rust_exe,
            &pinned_rust_wintun,
            &app_rust_exe,
            &fake_rust_exe,
            &cfg_yaml,
            &untrusted_yaml,
            &cfg_bad,
        ] {
            std::fs::write(f, b"data").unwrap();
        }

        let mihomo_policy = TrustedServicePolicy {
            edition: "mihomo".into(),
            allowed_client_exe: client_exe.clone(),
            mihomo_kernels_root: Some(trusted_kernels.clone()),
            rust_kernel_exe: None,
            rust_kernel_source: None,
            allowed_config_roots: vec![profiles_dir.clone()],
            allowed_home_roots: vec![home_dir.clone()],
        };
        let rust_policy = TrustedServicePolicy {
            edition: "rust".into(),
            allowed_client_exe: client_exe.clone(),
            mihomo_kernels_root: None,
            rust_kernel_exe: Some(pinned_rust_exe.clone()),
            rust_kernel_source: Some(app_rust_exe.clone()),
            allowed_config_roots: vec![profiles_dir.clone()],
            allowed_home_roots: vec![home_dir.clone()],
        };

        // Client process identity verification.
        assert!(verify_client_image_path(&client_exe, &mihomo_policy).is_ok());
        assert!(verify_client_image_path(&attacker_exe, &mihomo_policy).is_err());

        // Legitimate anchored Mihomo launch passes.
        let ok_m = validate_launch_paths_with_policy(
            &mihomo_exe,
            &home_dir,
            &cfg_yaml,
            "mihomo",
            true,
            &mihomo_policy,
        )
        .unwrap();
        assert_eq!(ok_m.kernel, mihomo_exe);
        assert_eq!(ok_m.home, home_dir);
        #[cfg(windows)]
        {
            let command = platform::kernel_command(&ok_m);
            let args: Vec<_> = command.get_args().collect();
            assert_eq!(command.get_program(), mihomo_exe.as_os_str());
            assert_eq!(args.len(), 4);
            assert_eq!(args[0], "-d");
            let home_arg = Path::new(args[1]);
            assert!(home_arg.is_absolute());
            assert!(!home_arg.as_os_str().to_string_lossy().starts_with(r"\\?\"));
            assert_eq!(home_arg.canonicalize().unwrap(), ok_m.home);
            assert_eq!(args[2], "-f");
            assert_eq!(args[3], cfg_yaml.as_os_str());
        }

        // Spoofed %TEMP%/kernels/files/<64hex>/core.exe is REJECTED.
        assert!(
            validate_launch_paths_with_policy(
                &fake_mihomo_exe,
                &home_dir,
                &cfg_yaml,
                "mihomo",
                true,
                &mihomo_policy,
            )
            .is_err()
        );

        // Legitimate Rust launch resolves to the admin-ACL pinned copy in ProgramData.
        assert!(validate_pinned_rust_runtime(&rust_policy).is_ok());
        let ok_r = validate_launch_paths_with_policy(
            &app_rust_exe,
            &home_dir,
            &cfg_yaml,
            "rust",
            true,
            &rust_policy,
        )
        .unwrap();
        assert_eq!(ok_r.kernel, pinned_rust_exe);
        #[cfg(windows)]
        {
            let command = platform::kernel_command(&ok_r);
            assert_eq!(command.get_args().nth(2), Some(home_dir.as_os_str()));
        }

        // Missing wintun.dll next to the pinned Rust kernel fails runtime validation and TUN launch.
        std::fs::remove_file(&pinned_rust_wintun).unwrap();
        assert!(validate_pinned_rust_runtime(&rust_policy).is_err());
        assert!(
            validate_launch_paths_with_policy(
                &app_rust_exe,
                &home_dir,
                &cfg_yaml,
                "rust",
                true,
                &rust_policy,
            )
            .is_err()
        );
        std::fs::write(&pinned_rust_wintun, b"data").unwrap();
        assert!(validate_pinned_rust_runtime(&rust_policy).is_ok());

        // Spoofed %TEMP%/runtime/billow-kernel.exe is REJECTED.
        assert!(
            validate_launch_paths_with_policy(
                &fake_rust_exe,
                &home_dir,
                &cfg_yaml,
                "rust",
                true,
                &rust_policy,
            )
            .is_err()
        );

        // Untrusted config directory, non-yaml extension, and untrusted home dir are REJECTED.
        assert!(
            validate_launch_paths_with_policy(
                &mihomo_exe,
                &home_dir,
                &untrusted_yaml,
                "mihomo",
                true,
                &mihomo_policy,
            )
            .is_err()
        );
        assert!(
            validate_launch_paths_with_policy(
                &mihomo_exe,
                &home_dir,
                &cfg_bad,
                "mihomo",
                true,
                &mihomo_policy,
            )
            .is_err()
        );
        assert!(
            validate_launch_paths_with_policy(
                &mihomo_exe,
                &untrusted_dir,
                &cfg_yaml,
                "mihomo",
                true,
                &mihomo_policy,
            )
            .is_err()
        );

        // Edition mismatch is REJECTED.
        assert!(
            validate_launch_paths_with_policy(
                &app_rust_exe,
                &home_dir,
                &cfg_yaml,
                "rust",
                true,
                &mihomo_policy,
            )
            .is_err()
        );

        // Full-ancestor symlink check rejects symlinked ancestors at any depth.
        #[cfg(unix)]
        {
            let sym_root = root.join("sym_appdata");
            std::os::unix::fs::symlink(root.join("appdata"), &sym_root).unwrap();
            let via_symlink = sym_root.join("kernels").join("files").join(hash).join("core.exe");
            assert!(
                validate_launch_paths_with_policy(
                    &via_symlink,
                    &home_dir,
                    &cfg_yaml,
                    "mihomo",
                    true,
                    &mihomo_policy,
                )
                .is_err()
            );
        }
    }


    #[test]
    fn kill_switch_plan_permits_kernel_loopback_tun_and_dhcp_then_blocks_the_rest() {
        let kernel = PathBuf::from(r"C:\ProgramData\Billow-Rust\service\runtime\billow-kernel.exe");
        let plan = plan_kill_switch_filters(&KillSwitchPlanInput { kernel: kernel.clone(), tun_luid: Some(42), allow_lan: false });
        for layer in WfpLayer::ALL {
            let filters: Vec<&WfpFilterPlan> = plan.iter().filter(|item| item.layer == layer).collect();
            let blocks: Vec<&&WfpFilterPlan> = filters.iter().filter(|item| !item.permit).collect();
            assert_eq!(blocks.len(), 1, "{layer:?}: one catch-all block");
            assert!(blocks[0].conditions.is_empty() && blocks[0].weight == 0);
            assert!(filters.iter().filter(|item| item.permit).all(|item| item.weight > blocks[0].weight));
            let has = |condition: &WfpCondition| filters.iter().any(|item| item.permit && item.conditions.contains(condition));
            assert!(has(&WfpCondition::Loopback));
            assert!(has(&WfpCondition::AppPath(kernel.clone())));
            assert!(has(&WfpCondition::InterfaceLuid(42)));
            assert!(!filters.iter().any(|item| item.name == "billow-ks-lan"), "LAN blocked by default");
        }
        let dhcp: Vec<(WfpLayer, &WfpCondition)> = plan
            .iter()
            .filter(|item| item.name == "billow-ks-dhcp")
            .map(|item| (item.layer, &item.conditions[0]))
            .collect();
        assert_eq!(dhcp, [(WfpLayer::ConnectV4, &WfpCondition::UdpRemotePort(67)), (WfpLayer::ConnectV6, &WfpCondition::UdpRemotePort(547))]);
    }

    #[test]
    fn kill_switch_plan_opens_private_ranges_only_with_allow_lan_and_falls_back_to_virtual_adapters() {
        let plan = plan_kill_switch_filters(&KillSwitchPlanInput { kernel: PathBuf::from("k.exe"), tun_luid: None, allow_lan: true });
        assert!(plan.iter().any(|item| item.conditions == [WfpCondition::InterfaceTypeVirtual]));
        let lan_v4: Vec<&WfpCondition> = plan
            .iter()
            .filter(|item| item.layer == WfpLayer::ConnectV4 && item.name == "billow-ks-lan")
            .map(|item| &item.conditions[0])
            .collect();
        assert!(lan_v4.contains(&&WfpCondition::RemoteV4 { addr: 0x0a00_0000, mask: 0xff00_0000 }));
        assert!(lan_v4.contains(&&WfpCondition::RemoteV4 { addr: 0xac10_0000, mask: 0xfff0_0000 }));
        assert!(lan_v4.contains(&&WfpCondition::RemoteV4 { addr: 0xc0a8_0000, mask: 0xffff_0000 }));
        let lan_v6 = plan.iter().filter(|item| item.layer == WfpLayer::ConnectV6 && item.name == "billow-ks-lan").count();
        assert_eq!(lan_v6, LAN_V6.len());
        assert!(plan
            .iter()
            .filter(|item| item.layer.is_v6())
            .all(|item| !item.conditions.iter().any(|c| matches!(c, WfpCondition::RemoteV4 { .. }))));
    }

    #[test]
    fn one_exit_watcher_per_client_process_however_often_it_rearms() {
        let mut watchers = KillSwitchWatchers::default();
        assert!(watchers.claim(4242), "first arm starts the watcher");
        for _ in 0..10 {
            assert!(!watchers.claim(4242), "TUN reconnects reuse it");
        }
        assert!(watchers.claim(5151), "another client gets its own");
        assert_eq!(watchers.len(), 2);
        watchers.release(4242);
        assert_eq!(watchers.len(), 1);
        assert!(watchers.claim(4242), "after the watcher ended a new arm watches again");
    }

    #[test]
    fn kill_switch_requests_are_on_the_ipc_allow_list() {
        for (line, expected) in [
            (r#"{"cmd":"kill_switch_arm","allow_lan":true,"tun_interface":"Meta"}"#, ServiceRequest::KillSwitchArm { allow_lan: true, tun_interface: Some("Meta".into()) }),
            (r#"{"cmd":"kill_switch_arm"}"#, ServiceRequest::KillSwitchArm { allow_lan: false, tun_interface: None }),
            (r#"{"cmd":"kill_switch_disarm"}"#, ServiceRequest::KillSwitchDisarm),
            (r#"{"cmd":"kill_switch_status"}"#, ServiceRequest::KillSwitchStatus),
        ] {
            assert_eq!(decode_request_line(line).unwrap(), expected);
        }
        assert!(decode_request_line(r#"{"cmd":"kill_switch_everything"}"#).is_err());
        let armed = encode_response_line(&ServiceResponse::KillSwitch { armed: true }).unwrap();
        assert_eq!(armed.trim(), r#"{"type":"kill_switch","armed":true}"#);
        #[cfg(not(target_os = "windows"))]
        {
            assert!(kill_switch_arm(false, None).is_err());
            assert!(kill_switch_status().is_err());
        }
    }

    #[test]
    fn dual_editions_have_isolated_wfp_provider_and_sublayer_guids() {
        let mihomo = EditionConfig::for_engine(Engine::Mihomo);
        let rust = EditionConfig::for_engine(Engine::Rust);
        assert_ne!(mihomo.wfp_provider_guid, rust.wfp_provider_guid);
        assert_ne!(mihomo.wfp_sublayer_guid, rust.wfp_sublayer_guid);
        assert_ne!(mihomo.wfp_provider_guid, mihomo.wfp_sublayer_guid);
        assert_ne!(rust.wfp_provider_guid, rust.wfp_sublayer_guid);
    }

    #[test]
    fn persistent_wfp_6_tier_plan_enforces_weights_msix_shared_runtime_skip_and_direct_rejection() {
        // 1) Kill Switch rule targeting DIRECT must be hard-rejected (R8).
        let direct_err = plan_persistent_kill_switch_filters(&PersistentKillSwitchConfig {
            app_rules: vec![PersistentAppLockRule {
                id: "bad-direct".into(),
                target: Some(PersistentAppTarget::ImagePath(PathBuf::from(r"C:\Apps\tool.exe"))),
                action: PersistentAppAction::KillSwitch,
                targets_direct: true,
                ..Default::default()
            }],
            ..Default::default()
        });
        assert!(direct_err.is_err(), "Kill Switch must reject DIRECT target");

        // 2) Full 6-tier plan with global lock, image-path & MSIX locks, Block app,
        //    shared-runtime cmdline/CWD skip, IPv6 block, and offline LAN whitelist.
        let cfg = PersistentKillSwitchConfig {
            global_enabled: true,
            block_ipv6: true,
            block_dns_bypass: true,
            allow_offline_lan_whitelist: true,
            default_gateway_v4: Some("192.168.1.1".into()),
            lan_whitelist: vec![
                LanWhitelistEntry { cidr: "192.168.1.1/32".into(), port: None },       // exact gateway -> excluded
                LanWhitelistEntry { cidr: "192.168.1.0/24".into(), port: Some(445) },  // valid NAS + gateway block added
                LanWhitelistEntry { cidr: "10.0.0.5/32".into(), port: Some(53) },      // port 53 -> rejected!
                LanWhitelistEntry { cidr: "10.0.0.5/32".into(), port: Some(853) },     // port 853 -> rejected!
                LanWhitelistEntry { cidr: "8.8.8.8/32".into(), port: None },           // public IP -> rejected!
                LanWhitelistEntry { cidr: "fd7a:115c:a1e0::/48".into(), port: None },  // IPv6 skipped while block_ipv6=true
            ],
            app_rules: vec![
                PersistentAppLockRule {
                    id: "node-cwd".into(),
                    target: Some(PersistentAppTarget::ImagePath(PathBuf::from(r"C:\Program Files\nodejs\node.exe"))),
                    action: PersistentAppAction::KillSwitch,
                    has_cmdline_or_cwd_filter: true,
                    ..Default::default()
                },
                PersistentAppLockRule {
                    id: "msix-app".into(),
                    target: Some(PersistentAppTarget::MsixPackageFamily("Microsoft.WindowsTerminal_8wekyb3d8bbwe".into())),
                    action: PersistentAppAction::KillSwitch,
                    allow_lan_whitelist: true,
                    ..Default::default()
                },
                PersistentAppLockRule {
                    id: "blocked-app".into(),
                    target: Some(PersistentAppTarget::ImagePath(PathBuf::from(r"C:\Apps\telemetry.exe"))),
                    action: PersistentAppAction::Block,
                    ..Default::default()
                },
            ],
            online_kernel_running: true,
            kernel_exe: Some(PathBuf::from(r"C:\ProgramData\Billow-Rust\service\runtime\billow-kernel.exe")),
            service_exe: Some(PathBuf::from(r"C:\ProgramData\Billow-Rust\service\billow-service.exe")),
            tun_luid: Some(99),
            online_allow_lan: false,
            ..Default::default()
        };

        let plan = plan_persistent_kill_switch_filters(&cfg).unwrap();
        // Shared-runtime rule was skipped and NEVER received an image-level persistent WFP lock!
        assert_eq!(plan.skipped_rules.len(), 1);
        assert_eq!(plan.skipped_rules[0].rule_id, "node-cwd");
        assert_eq!(plan.skipped_rules[0].reason, "shared_runtime_filter");
        assert!(!plan.persistent_filters.iter().any(|f| {
            f.conditions.iter().any(|c| matches!(c, WfpCondition::AppPath(p) if p.to_string_lossy().contains("node.exe")))
        }));

        // Verify strict weight monotonicity:
        // self-exempt (15) > ipv6-block (14) > app-block (13) > tun (12) > dns-block (11)
        // > online-lan/dhcp (10) > gw-exclude (9) > offline-lan (8) > app-lock (5) > global-lock (1).
        assert!(plan.dynamic_filters.iter().any(|f| f.permit && f.name == "billow-dks-kernel" && f.weight == WFP_WEIGHT_DYNAMIC_PERMIT));
        assert!(plan.dynamic_filters.iter().any(|f| f.permit && f.name == "billow-dks-tun" && f.weight == WFP_WEIGHT_DYNAMIC_TUN_PERMIT));
        assert!(plan.dynamic_filters.iter().any(|f| f.permit && f.name == "billow-dks-dhcp" && f.weight == WFP_WEIGHT_DYNAMIC_LAN_PERMIT));
        assert!(plan.persistent_filters.iter().any(|f| !f.permit && f.name == "billow-pks-ipv6-block" && f.weight == WFP_WEIGHT_PERSISTENT_IPV6_BLOCK));
        assert!(plan.persistent_filters.iter().any(|f| !f.permit && f.name == "billow-pks-dns-udp-block" && f.weight == WFP_WEIGHT_PERSISTENT_SECURITY_BLOCK));
        assert!(plan.persistent_filters.iter().any(|f| !f.permit && f.name == "billow-pks-app-block" && f.weight == WFP_WEIGHT_PERSISTENT_APP_BLOCK));
        assert!(plan.persistent_filters.iter().any(|f| f.permit && f.name == "billow-pks-offline-lan" && f.weight == WFP_WEIGHT_PERSISTENT_OFFLINE_LAN));
        assert!(plan.persistent_filters.iter().any(|f| !f.permit && f.name == "billow-pks-app-lock" && f.weight == WFP_WEIGHT_PERSISTENT_APP_LOCK && f.conditions.contains(&WfpCondition::PackageFamily("Microsoft.WindowsTerminal_8wekyb3d8bbwe".into()))));
        assert!(plan.persistent_filters.iter().any(|f| !f.permit && f.name == "billow-pks-global-lock" && f.weight == WFP_WEIGHT_PERSISTENT_GLOBAL_LOCK));

        // Verify exact weight ordering guarantees.
        assert!(WFP_WEIGHT_DYNAMIC_PERMIT > WFP_WEIGHT_PERSISTENT_IPV6_BLOCK);
        assert!(WFP_WEIGHT_PERSISTENT_IPV6_BLOCK > WFP_WEIGHT_PERSISTENT_APP_BLOCK);
        assert!(WFP_WEIGHT_PERSISTENT_APP_BLOCK > WFP_WEIGHT_DYNAMIC_TUN_PERMIT);
        assert!(WFP_WEIGHT_DYNAMIC_TUN_PERMIT > WFP_WEIGHT_PERSISTENT_SECURITY_BLOCK);
        assert!(WFP_WEIGHT_PERSISTENT_SECURITY_BLOCK > WFP_WEIGHT_DYNAMIC_LAN_PERMIT);
        assert!(WFP_WEIGHT_DYNAMIC_LAN_PERMIT > WFP_WEIGHT_PERSISTENT_GW_EXCLUDE);
        assert!(WFP_WEIGHT_PERSISTENT_GW_EXCLUDE > WFP_WEIGHT_PERSISTENT_OFFLINE_LAN);
        assert!(WFP_WEIGHT_PERSISTENT_OFFLINE_LAN > WFP_WEIGHT_PERSISTENT_APP_LOCK);
        assert!(WFP_WEIGHT_PERSISTENT_APP_LOCK > WFP_WEIGHT_PERSISTENT_GLOBAL_LOCK);

        // Verify offline LAN whitelist red lines:
        // - no port 53/853 permit
        // - no public IP permit
        // - no IPv6 permit when block_ipv6=true
        // - default gateway excluded via explicit higher-weight block
        let offline_lan: Vec<&WfpFilterPlan> = plan
            .persistent_filters
            .iter()
            .filter(|f| f.name == "billow-pks-offline-lan")
            .collect();
        assert!(!offline_lan.is_empty());
        assert!(offline_lan.iter().all(|f| !f.layer.is_v6()));
        assert!(offline_lan.iter().all(|f| !f.conditions.contains(&WfpCondition::RemotePort(53)) && !f.conditions.contains(&WfpCondition::RemotePort(853))));
        assert!(plan.persistent_filters.iter().any(|f| {
            f.name == "billow-pks-gw-exclude"
                && !f.permit
                && f.weight == WFP_WEIGHT_PERSISTENT_GW_EXCLUDE
                && f.weight > WFP_WEIGHT_PERSISTENT_OFFLINE_LAN
                && f.conditions.contains(&WfpCondition::RemoteV4 {
                    addr: u32::from(std::net::Ipv4Addr::new(192, 168, 1, 1)),
                    mask: u32::MAX,
                })
        }));

        // Offline mode: dynamic permits vanish completely, Fail-Closed persistent filters remain!
        let mut offline_cfg = cfg.clone();
        offline_cfg.online_kernel_running = false;
        let offline_plan = plan_persistent_kill_switch_filters(&offline_cfg).unwrap();
        assert!(offline_plan.dynamic_filters.is_empty());
        assert!(!offline_plan.persistent_filters.is_empty());
    }

    #[test]
    fn persistent_wfp_per_app_isolation_blocks_unavailable_targets_and_never_leaks_global_dns_or_gw() {
        let ready_app = PathBuf::from(r"C:\Apps\ready.exe");
        let broken_app = PathBuf::from(r"C:\Apps\broken.exe");
        let blocked_app = PathBuf::from(r"C:\Apps\blocked.exe");

        // Per-app mode ONLY (`global_enabled = false`), `online_allow_lan = true`,
        // `allow_offline_lan_whitelist = true` with overlapping CIDRs covering the default gateway,
        // and ONLY `ready_app` opted into `allow_lan_whitelist`.
        let cfg = PersistentKillSwitchConfig {
            global_enabled: false,
            block_ipv6: false,
            block_dns_bypass: true,
            allow_offline_lan_whitelist: true,
            default_gateway_v4: Some("192.168.1.1".into()),
            lan_whitelist: vec![
                LanWhitelistEntry { cidr: "192.168.0.0/16".into(), port: None },
                LanWhitelistEntry { cidr: "192.168.1.0/24".into(), port: Some(445) },
            ],
            app_rules: vec![
                PersistentAppLockRule {
                    id: "ready".into(),
                    target: Some(PersistentAppTarget::ImagePath(ready_app.clone())),
                    action: PersistentAppAction::KillSwitch,
                    allow_lan_whitelist: true,
                    target_available: true,
                    ..Default::default()
                },
                PersistentAppLockRule {
                    id: "broken".into(),
                    target: Some(PersistentAppTarget::ImagePath(broken_app.clone())),
                    action: PersistentAppAction::KillSwitch,
                    allow_lan_whitelist: false,
                    target_available: false,
                    ..Default::default()
                },
                PersistentAppLockRule {
                    id: "blocked".into(),
                    target: Some(PersistentAppTarget::ImagePath(blocked_app.clone())),
                    action: PersistentAppAction::Block,
                    ..Default::default()
                },
            ],
            online_kernel_running: true,
            kernel_exe: Some(PathBuf::from(r"C:\ProgramData\Billow-Rust\service\runtime\billow-kernel.exe")),
            service_exe: Some(PathBuf::from(r"C:\ProgramData\Billow-Rust\service\billow-service.exe")),
            tun_luid: Some(77),
            online_allow_lan: true,
            ..Default::default()
        };

        let plan = plan_persistent_kill_switch_filters(&cfg).unwrap();

        // 1) Online `billow-dks-lan` (weight 10) MUST be strictly below DNS 53/853 block (11),
        //    explicit Block apps (13), and unavailable-target Fail-Closed block (13).
        let online_lan: Vec<&WfpFilterPlan> = plan
            .dynamic_filters
            .iter()
            .filter(|f| f.name == "billow-dks-lan")
            .collect();
        assert!(!online_lan.is_empty());
        assert!(online_lan.iter().all(|f| {
            f.weight < WFP_WEIGHT_PERSISTENT_SECURITY_BLOCK
                && f.weight < WFP_WEIGHT_PERSISTENT_APP_BLOCK
                && f.conditions.contains(&WfpCondition::AppPath(ready_app.clone()))
        }));

        // 2) `billow-dks-tun` (weight 12) MUST be below `billow-pks-app-block` (13) and
        //    `billow-dks-app-target-unavailable` (13), and in per-app mode MUST ONLY be
        //    issued for `ready_app` (NEVER for `broken_app` or `blocked_app`).
        let tun_permits: Vec<&WfpFilterPlan> = plan
            .dynamic_filters
            .iter()
            .filter(|f| f.name == "billow-dks-tun")
            .collect();
        assert!(!tun_permits.is_empty());
        assert!(tun_permits.iter().all(|f| {
            f.weight == WFP_WEIGHT_DYNAMIC_TUN_PERMIT
                && f.weight < WFP_WEIGHT_PERSISTENT_APP_BLOCK
                && f.weight > WFP_WEIGHT_PERSISTENT_SECURITY_BLOCK
                && f.conditions.contains(&WfpCondition::AppPath(ready_app.clone()))
                && !f.conditions.contains(&WfpCondition::AppPath(broken_app.clone()))
                && !f.conditions.contains(&WfpCondition::AppPath(blocked_app.clone()))
        }));
        assert!(plan.dynamic_filters.iter().any(|f| {
            f.name == "billow-dks-app-target-unavailable"
                && !f.permit
                && f.weight == WFP_WEIGHT_DYNAMIC_APP_UNAVAILABLE_BLOCK
                && f.conditions.contains(&WfpCondition::AppPath(broken_app.clone()))
        }));

        // 3) Per-app mode MUST scope every `billow-pks-dns-*-block` to a specific controlled/blocked app
        //    (never global!) so unrelated apps & Windows DNS client are never blocked offline.
        let dns_blocks: Vec<&WfpFilterPlan> = plan
            .persistent_filters
            .iter()
            .filter(|f| f.name == "billow-pks-dns-udp-block" || f.name == "billow-pks-dns-tcp-block")
            .collect();
        assert!(!dns_blocks.is_empty());
        assert!(dns_blocks.iter().all(|f| {
            f.conditions.iter().any(|c| matches!(c, WfpCondition::AppPath(_) | WfpCondition::PackageFamily(_)))
        }));

        // 4) Per-app `billow-pks-gw-exclude` MUST be scoped ONLY to `ready_app` (which enabled
        //    `allow_lan_whitelist`) and deduplicated across overlapping CIDRs (exact 2 layers: ConnectV4 + RecvAcceptV4).
        let gw_blocks: Vec<&WfpFilterPlan> = plan
            .persistent_filters
            .iter()
            .filter(|f| f.name == "billow-pks-gw-exclude")
            .collect();
        assert_eq!(gw_blocks.len(), 2, "must deduplicate gw-exclude per app across overlapping CIDRs");
        assert!(gw_blocks.iter().all(|f| f.conditions.contains(&WfpCondition::AppPath(ready_app.clone()))));

        // 5) When NO app enables `allow_lan_whitelist` in per-app mode, ZERO `billow-pks-gw-exclude`
        //    and ZERO `billow-pks-offline-lan` filters are emitted.
        let mut no_lan_cfg = cfg.clone();
        no_lan_cfg.app_rules[0].allow_lan_whitelist = false;
        let no_lan_plan = plan_persistent_kill_switch_filters(&no_lan_cfg).unwrap();
        assert!(!no_lan_plan.persistent_filters.iter().any(|f| f.name == "billow-pks-gw-exclude"));
        assert!(!no_lan_plan.persistent_filters.iter().any(|f| f.name == "billow-pks-offline-lan"));
    }

    #[test]
    fn block_ipv6_without_persistent_kill_switch_never_installs_persistent_wfp_filters() {
        let base_cfg = PersistentKillSwitchConfig {
            global_enabled: false,
            block_ipv6: true,
            block_dns_bypass: true,
            allow_offline_lan_whitelist: false,
            app_rules: Vec::new(),
            online_kernel_running: true,
            kernel_exe: Some(PathBuf::from(r"C:\ProgramData\Billow-Rust\service\runtime\billow-kernel.exe")),
            service_exe: Some(PathBuf::from(r"C:\ProgramData\Billow-Rust\service\billow-service.exe")),
            tun_luid: Some(42),
            ..Default::default()
        };

        // Online with block_ipv6=true and NO persistent Kill Switch:
        // ZERO persistent filters, dynamic weight-14 IPv6 block + self-exempt permits active.
        let online_plan = plan_persistent_kill_switch_filters(&base_cfg).unwrap();
        assert!(
            online_plan.persistent_filters.is_empty(),
            "must never install persistent WFP filters when no persistent kill switch is enabled"
        );
        let dyn_v6_blocks: Vec<&WfpFilterPlan> = online_plan
            .dynamic_filters
            .iter()
            .filter(|f| !f.permit && f.name == "billow-dks-ipv6-block" && f.weight == WFP_WEIGHT_PERSISTENT_IPV6_BLOCK)
            .collect();
        assert_eq!(dyn_v6_blocks.len(), 2, "online dynamic IPv6 block must cover ConnectV6 and RecvAcceptV6");

        // Offline / disconnected / exited: BOTH persistent and dynamic filters are completely empty!
        let mut offline_cfg = base_cfg.clone();
        offline_cfg.online_kernel_running = false;
        let offline_plan = plan_persistent_kill_switch_filters(&offline_cfg).unwrap();
        assert!(offline_plan.persistent_filters.is_empty());
        assert!(offline_plan.dynamic_filters.is_empty());

        // Counterexample A: global_enabled=false, NO Kill Switch at all, only a single per-app Block
        // rule + block_ipv6=true -> NEVER emit host-wide persistent IPv6 block; scope persistent
        // IPv6 block strictly to the blocked app, and emit dynamic host-wide IPv6 block only online.
        let mut app_block_cfg = base_cfg.clone();
        app_block_cfg.app_rules = vec![PersistentAppLockRule {
            id: "blk-telemetry".into(),
            target: Some(PersistentAppTarget::ImagePath(
                r"C:\Program Files\Vendor\telemetry.exe".into(),
            )),
            action: PersistentAppAction::Block,
            ..Default::default()
        }];
        let app_block_online = plan_persistent_kill_switch_filters(&app_block_cfg).unwrap();
        let app_block_pks_v6: Vec<&WfpFilterPlan> = app_block_online
            .persistent_filters
            .iter()
            .filter(|f| f.name == "billow-pks-ipv6-block")
            .collect();
        assert_eq!(app_block_pks_v6.len(), 2);
        assert!(
            app_block_pks_v6.iter().all(|f| !f.conditions.is_empty()),
            "per-app Block + block_ipv6 must never emit host-wide persistent IPv6 block"
        );
        assert_eq!(
            app_block_online
                .dynamic_filters
                .iter()
                .filter(|f| !f.permit && f.name == "billow-dks-ipv6-block" && f.conditions.is_empty())
                .count(),
            2,
            "online dynamic host-wide IPv6 block must remain active when global_enabled=false"
        );
        let mut app_block_offline_cfg = app_block_cfg;
        app_block_offline_cfg.online_kernel_running = false;
        let app_block_offline = plan_persistent_kill_switch_filters(&app_block_offline_cfg).unwrap();
        assert!(app_block_offline.dynamic_filters.is_empty());
        assert!(
            app_block_offline
                .persistent_filters
                .iter()
                .filter(|f| f.name == "billow-pks-ipv6-block")
                .all(|f| !f.conditions.is_empty()),
            "offline persistent IPv6 filters must remain strictly app-scoped"
        );

        // Counterexample B: global_enabled=false, single per-app Kill Switch + block_ipv6=true ->
        // persistent IPv6 block strictly scoped to the kill-switched app; dynamic host-wide online.
        let mut app_ks_cfg = base_cfg.clone();
        app_ks_cfg.app_rules = vec![PersistentAppLockRule {
            id: "ks-cursor".into(),
            target: Some(PersistentAppTarget::ImagePath(
                r"C:\Users\dev\AppData\Local\Programs\cursor\Cursor.exe".into(),
            )),
            action: PersistentAppAction::KillSwitch,
            ..Default::default()
        }];
        let app_ks_online = plan_persistent_kill_switch_filters(&app_ks_cfg).unwrap();
        let app_ks_pks_v6: Vec<&WfpFilterPlan> = app_ks_online
            .persistent_filters
            .iter()
            .filter(|f| f.name == "billow-pks-ipv6-block")
            .collect();
        assert_eq!(app_ks_pks_v6.len(), 2);
        assert!(
            app_ks_pks_v6.iter().all(|f| !f.conditions.is_empty()),
            "per-app Kill Switch + block_ipv6 must never emit host-wide persistent IPv6 block"
        );
        assert_eq!(
            app_ks_online
                .dynamic_filters
                .iter()
                .filter(|f| !f.permit && f.name == "billow-dks-ipv6-block" && f.conditions.is_empty())
                .count(),
            2
        );

        // Global persistent Kill Switch + block_ipv6=true -> host-wide persistent IPv6 block,
        // no duplicate dynamic billow-dks-ipv6-block.
        let mut global_cfg = base_cfg;
        global_cfg.global_enabled = true;
        let global_plan = plan_persistent_kill_switch_filters(&global_cfg).unwrap();
        let global_pks_v6: Vec<&WfpFilterPlan> = global_plan
            .persistent_filters
            .iter()
            .filter(|f| f.name == "billow-pks-ipv6-block")
            .collect();
        assert_eq!(global_pks_v6.len(), 2);
        assert!(global_pks_v6.iter().all(|f| f.conditions.is_empty()));
        assert!(
            !global_plan
                .dynamic_filters
                .iter()
                .any(|f| f.name == "billow-dks-ipv6-block")
        );
    }

    #[test]
    fn unlock_all_dir_policy_and_firewall_edition_validators_enforce_boundaries() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let app_dir = root.join("app.billow.client.rust");
        let profiles_dir = app_dir.join("profiles");
        let evil_dir = root.join("evil");
        std::fs::create_dir_all(&profiles_dir).unwrap();
        std::fs::create_dir_all(&evil_dir).unwrap();

        let policy = TrustedServicePolicy {
            edition: "rust".into(),
            allowed_client_exe: root.join("Billow.exe"),
            mihomo_kernels_root: None,
            rust_kernel_exe: None,
            rust_kernel_source: None,
            allowed_config_roots: vec![profiles_dir.clone()],
            allowed_home_roots: vec![profiles_dir.clone()],
        };

        // Allowed: exact config root and its immediate app-data parent.
        let ok = validate_unlock_all_dirs_with_policy(
            &[app_dir.clone(), profiles_dir.clone()],
            &policy,
        )
        .unwrap();
        assert_eq!(ok.len(), 2);

        // Rejected: untrusted directory, parent-of-app-data, relative path, and traversal.
        assert!(validate_unlock_all_dirs_with_policy(&[evil_dir], &policy).is_err());
        assert!(validate_unlock_all_dirs_with_policy(&[root.clone()], &policy).is_err());
        assert!(validate_unlock_all_dirs_with_policy(&[PathBuf::from("relative/path")], &policy).is_err());
        assert!(validate_unlock_all_dirs_with_policy(&[profiles_dir.join("..").join("evil")], &policy).is_err());

        // Cross-edition firewall sync must be rejected.
        let mihomo_fw = crate::win_firewall::FirewallSyncInput::for_edition(Engine::Mihomo, None, vec![]);
        let rust_fw = crate::win_firewall::FirewallSyncInput::for_edition(Engine::Rust, None, vec![]);
        assert!(validate_firewall_sync_for_edition(&rust_fw, Engine::Rust).is_ok());
        assert!(validate_firewall_sync_for_edition(&mihomo_fw, Engine::Rust).is_err());
        assert!(validate_firewall_sync_for_edition(&rust_fw, Engine::Mihomo).is_err());

        // UnlockAllCliOutput round-trips both Ok(report) and Err(msg).
        let ok_payload = UnlockAllCliOutput::Ok(UnlockAllReport {
            wfp_filters_removed: 14,
            lan_guard_preserved: true,
            ..Default::default()
        });
        let parsed_ok: UnlockAllCliOutput =
            serde_json::from_slice(&serde_json::to_vec(&ok_payload).unwrap()).unwrap();
        assert_eq!(parsed_ok, ok_payload);

        let err_payload = UnlockAllCliOutput::Err("WFP access denied".into());
        let parsed_err: UnlockAllCliOutput =
            serde_json::from_slice(&serde_json::to_vec(&err_payload).unwrap()).unwrap();
        assert_eq!(parsed_err, err_payload);
    }

    #[test]
    fn unlock_all_persisted_state_reset_clears_locks_blocks_scenes_and_preserves_lan_guard() {
        let dir = tempfile::tempdir().unwrap();
        let app_dir = dir.path().canonicalize().unwrap();
        let profiles_dir = app_dir.join("profiles");
        std::fs::create_dir_all(&profiles_dir).unwrap();

        let shell_path = app_dir.join("shell-state.json");
        std::fs::write(
            &shell_path,
            serde_json::to_vec_pretty(&serde_json::json!({
                "theme": "dark",
                "wifi_scene": { "enabled": true, "rules": [] },
                "lan_guard": { "enabled": true, "policy": "trusted_only", "trusted_ssids": ["Home"] }
            }))
            .unwrap(),
        )
        .unwrap();

        let profiles_path = profiles_dir.join("profiles.json");
        std::fs::write(
            &profiles_path,
            serde_json::to_vec_pretty(&serde_json::json!({
                "settings": {
                    "kill_switch": true,
                    "persistent_kill_switch": true,
                    "kill_switch_offline_lan_whitelist": true,
                    "app_routing": {
                        "default_policy": "block",
                        "rules": [
                            { "id": "r1", "enabled": true, "action": "proxy", "kill_switch": true },
                            { "id": "r2", "enabled": true, "action": "block", "kill_switch": false },
                            { "id": "r3", "enabled": true, "action": "direct", "kill_switch": false }
                        ]
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let report = reset_persisted_state_for_unlock_all(&[app_dir.clone()]);
        assert!(report.global_kill_switch_disabled);
        assert_eq!(report.disabled_app_kill_switches, 1);
        assert_eq!(report.disabled_block_rules, 1);
        assert!(report.default_policy_reset_to_direct);
        assert!(report.wifi_scene_disabled);
        assert!(report.lan_guard_preserved);
        assert!(!report.summary.is_empty());
        assert!(!report.recovery_hint.is_empty());

        let shell_after: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&shell_path).unwrap()).unwrap();
        assert_eq!(shell_after["wifi_scene"]["enabled"], false);
        // LAN Exposure Guard MUST remain untouched!
        assert_eq!(shell_after["lan_guard"]["enabled"], true);
        assert_eq!(shell_after["lan_guard"]["policy"], "trusted_only");

        let prof_after: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&profiles_path).unwrap()).unwrap();
        assert_eq!(prof_after["settings"]["kill_switch"], false);
        assert_eq!(prof_after["settings"]["persistent_kill_switch"], false);
        assert_eq!(prof_after["settings"]["app_routing"]["default_policy"], "direct");
        assert_eq!(prof_after["settings"]["app_routing"]["rules"][0]["kill_switch"], false);
        assert_eq!(prof_after["settings"]["app_routing"]["rules"][1]["enabled"], false);
        assert_eq!(prof_after["settings"]["app_routing"]["rules"][2]["enabled"], true);
    }

    #[test]
    fn new_service_ipc_requests_for_persistent_ks_unlock_firewall_and_session_jobs_round_trip() {
        let reqs = vec![
            ServiceRequest::PersistentKillSwitchSync {
                config: PersistentKillSwitchConfig::default(),
            },
            ServiceRequest::PersistentKillSwitchStatus,
            ServiceRequest::UnlockAll {
                app_data_dirs: vec![PathBuf::from(r"C:\Users\me\AppData\Roaming\app.billow.client.rust")],
            },
            ServiceRequest::SyncFirewallRules {
                input: crate::win_firewall::FirewallSyncInput::for_edition(Engine::Rust, None, vec![]),
            },
            ServiceRequest::CleanupFirewallRules,
            ServiceRequest::CreateSessionJob {
                session_id: "cli-1".into(),
                pid: 1234,
                kill_on_close: true,
            },
            ServiceRequest::AssignSessionJobPid {
                session_id: "cli-1".into(),
                pid: 5678,
            },
            ServiceRequest::ReleaseSessionJob {
                session_id: "cli-1".into(),
                terminate: false,
            },
        ];
        for req in reqs {
            let line = serde_json::to_string(&req).unwrap();
            assert_eq!(decode_request_line(&line).unwrap(), req);
        }
        assert_eq!(FLAG_UNLOCK_ALL, "--billow-service-unlock-all");
        assert_eq!(SUBCMD_UNLOCK_ALL, "unlock-all");
    }
}
