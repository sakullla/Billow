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
pub const FLAG_POLICY_SOURCE: &str = "--policy-source";

pub const MAX_IPC_LINE_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EditionConfig {
    pub edition: Engine,
    pub service_name: &'static str,
    pub display_name: &'static str,
    pub description: &'static str,
    pub pipe_name: &'static str,
    pub program_data_subdir: &'static str,
    pub service_exe_name: &'static str,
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
            },
            Engine::Rust => Self {
                edition: Engine::Rust,
                service_name: "BillowRustKernelService",
                display_name: "Billow Rust Kernel Service",
                description: "Hosts the privileged Billow Rust TUN kernel for local Billow sessions.",
                pipe_name: r"\\.\pipe\billow-rust-kernel-service",
                program_data_subdir: "Billow-Rust",
                service_exe_name: "billow-service.exe",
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
    /// The policy-validated kernel image (`FWPM_CONDITION_ALE_APP_ID`).
    AppPath(PathBuf),
    /// `FWP_CONDITION_FLAG_IS_LOOPBACK`.
    Loopback,
    /// The Wintun adapter by LUID (`FWPM_CONDITION_IP_LOCAL_INTERFACE`).
    InterfaceLuid(u64),
    /// Fallback when the adapter alias is unknown: `IF_TYPE_PROP_VIRTUAL`.
    InterfaceTypeVirtual,
    /// UDP to a remote port (DHCP / DHCPv6 servers).
    UdpRemotePort(u16),
    RemoteV4 { addr: u32, mask: u32 },
    RemoteV6 { addr: [u8; 16], prefix: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpFilterPlan {
    pub name: &'static str,
    pub layer: WfpLayer,
    pub permit: bool,
    /// `FWP_UINT8` weight (0–15): permits outrank the catch-all block.
    pub weight: u8,
    pub conditions: Vec<WfpCondition>,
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
        EditionConfig, FLAG_INSTALL, FLAG_POLICY_SOURCE, FLAG_REPAIR, FLAG_RESTART, FLAG_RUN,
        FLAG_UNINSTALL, MAX_IPC_LINE_BYTES, ServiceInstallContext, ServiceRequest, ServiceResponse,
        ServiceState, TrustedServicePolicy, ValidatedLaunch, WinServiceStatus,
        KillSwitchPlanInput, KillSwitchWatchers, WfpCondition, WfpLayer, plan_kill_switch_filters,
        classify_service_state, decode_request_line, encode_response_line, expected_version,
        has_reparse_or_symlink, paths_equal, stage_runtime_checked,
        validate_launch_paths_with_policy, validate_pinned_rust_runtime, verify_client_image_path,
    };
    use crate::engine::Engine;

    type Handle = *mut c_void;
    type ScHandle = *mut c_void;
    type ServiceStatusHandle = *mut c_void;
    type PSecurityDescriptor = *mut c_void;

    const INVALID_HANDLE_VALUE: isize = -1;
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
        job: Option<OwnedHandle>,
        session_id: u64,
        pid: u32,
    }

    impl ManagedKernel {
        fn stop_and_wait(&mut self) {
            // Closing the kill-on-close Job Object terminates the kernel and any
            // child processes immediately; `wait()` guarantees ports are released
            // before Launch/Stop returns.
            self.job.take();
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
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
        /// Client process whose exit lifts the block; one watcher thread
        /// per client process, however often it re-arms.
        kill_switch_watchers: Mutex<KillSwitchWatchers>,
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
                kill_switch_watchers: Mutex::new(KillSwitchWatchers::default()),
            }
        }

        fn kill_switch_armed(&self) -> bool {
            self.kill_switch.lock().unwrap_or_else(|p| p.into_inner()).is_some()
        }

        fn disarm_kill_switch(&self) {
            let taken = self.kill_switch.lock().unwrap_or_else(|p| p.into_inner()).take();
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

        fn stop_active_kernel(&self) {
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

    fn spawn_validated_kernel(
        launch: &ValidatedLaunch,
        pipe: Arc<OverlappedPipe>,
        state: &'static ServiceRuntimeState,
        session_id: u64,
    ) -> io::Result<(ManagedKernel, u32)> {
        let job = create_kill_on_close_job()?;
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
                command.arg("-d").arg(&launch.home);
                command.arg("-f").arg(&launch.config);
            }
        }
        let mut child = command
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
        Ok(())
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

    fn kill_switch_request(request: &ServiceRequest) -> Result<bool, String> {
        let cfg = EditionConfig::current();
        let pipe = Arc::new(connect_pipe_overlapped(cfg.pipe_name, 800).map_err(|err| err.to_string())?);
        let line = serde_json::to_string(request).map_err(|e| e.to_string())? + "\n";
        pipe.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
        let mut reader = OverlappedLineReader::new(Arc::clone(&pipe));
        loop {
            let Some(line) = reader.read_line(None).map_err(|e| e.to_string())? else {
                return Err("后台服务连接意外关闭".to_string());
            };
            match serde_json::from_str::<ServiceResponse>(line.trim()).map_err(|e| format!("服务响应无效: {e}"))? {
                ServiceResponse::KillSwitch { armed } => return Ok(armed),
                ServiceResponse::Error { message } => return Err(message),
                _ => continue,
            }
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

    /// Windows Filtering Platform calls for the Kill Switch (R5). Filters are
    /// added to a `FWPM_SESSION_FLAG_DYNAMIC` session: closing the engine
    /// handle (disarm, service exit or crash) removes all of them.
    mod wfp {
        use std::ffi::c_void;
        use super::{WfpCondition, WfpLayer, wide};
        use crate::win_service::WfpFilterPlan;

        #[repr(C)]
        #[derive(Clone, Copy)]
        pub struct Guid {
            data1: u32,
            data2: u16,
            data3: u16,
            data4: [u8; 8],
        }

        const fn guid(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Guid {
            Guid { data1, data2, data3, data4 }
        }

        const LAYER_ALE_AUTH_CONNECT_V4: Guid = guid(0xc38d57d1, 0x05a7, 0x4c33, [0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82]);
        const LAYER_ALE_AUTH_CONNECT_V6: Guid = guid(0x4a72393b, 0x319f, 0x44bc, [0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4]);
        const LAYER_ALE_AUTH_RECV_ACCEPT_V4: Guid = guid(0xe1cd9fe7, 0xf4b5, 0x4273, [0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50]);
        const LAYER_ALE_AUTH_RECV_ACCEPT_V6: Guid = guid(0xa3b42c97, 0x9f04, 0x4672, [0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f]);
        const CONDITION_ALE_APP_ID: Guid = guid(0xd78e1e87, 0x8644, 0x4ea5, [0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71]);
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
        const FWP_V4_ADDR_MASK: u32 = 0x100;
        const FWP_V6_ADDR_MASK: u32 = 0x101;
        const FWP_MATCH_EQUAL: u32 = 0;
        const FWP_MATCH_FLAGS_ALL_SET: u32 = 6;
        const FWP_ACTION_BLOCK: u32 = 0x0000_1001;
        const FWP_ACTION_PERMIT: u32 = 0x0000_1002;
        const FWP_CONDITION_FLAG_IS_LOOPBACK: u32 = 0x0000_0001;
        const FWPM_SESSION_FLAG_DYNAMIC: u32 = 0x0000_0001;
        const RPC_C_AUTHN_WINNT: u32 = 10;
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
            fn FwpmFilterAdd0(
                engine_handle: *mut c_void,
                filter: *const Filter,
                sd: *mut c_void,
                id: *mut u64,
            ) -> u32;
            fn FwpmGetAppIdFromFileName0(file_name: *const u16, app_id: *mut *mut ByteBlob) -> u32;
            fn FwpmFreeMemory0(p: *mut *mut c_void);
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

        fn status(code: u32, what: &str) -> Result<(), String> {
            if code == 0 { Ok(()) } else { Err(format!("{what} 失败（0x{code:08x}）")) }
        }

        impl DynamicSession {
            pub fn install(plan: &[WfpFilterPlan]) -> Result<Self, String> {
                let mut name = wide("Billow Kill Switch");
                let session = Session {
                    session_key: guid(0, 0, 0, [0; 8]),
                    display_data: DisplayData { name: name.as_mut_ptr(), description: std::ptr::null_mut() },
                    flags: FWPM_SESSION_FLAG_DYNAMIC,
                    txn_wait_timeout_in_msec: 0,
                    process_id: 0,
                    sid: std::ptr::null_mut(),
                    username: std::ptr::null_mut(),
                    kernel_mode: 0,
                };
                let mut engine: *mut c_void = std::ptr::null_mut();
                status(
                    unsafe { FwpmEngineOpen0(std::ptr::null(), RPC_C_AUTHN_WINNT, std::ptr::null_mut(), &session, &mut engine) },
                    "FwpmEngineOpen0",
                )?;
                let owned = Self { engine };
                status(unsafe { FwpmTransactionBegin0(engine, 0) }, "FwpmTransactionBegin0")?;
                match owned.add_all(plan) {
                    Ok(()) => {
                        status(unsafe { FwpmTransactionCommit0(engine) }, "FwpmTransactionCommit0")?;
                        Ok(owned)
                    }
                    Err(error) => {
                        unsafe { FwpmTransactionAbort0(engine) };
                        Err(error)
                    }
                }
            }

            fn add_all(&self, plan: &[WfpFilterPlan]) -> Result<(), String> {
                let mut app_ids = AppIds(Vec::new());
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
                                status(unsafe { FwpmGetAppIdFromFileName0(file.as_ptr(), &mut blob) }, "FwpmGetAppIdFromFileName0")?;
                                app_ids.0.push(blob);
                                conditions.push(Condition {
                                    field_key: CONDITION_ALE_APP_ID,
                                    match_type: FWP_MATCH_EQUAL,
                                    value: Value { kind: FWP_BYTE_BLOB_TYPE, data: ValueData { pointer: blob.cast() } },
                                });
                            }
                            WfpCondition::Loopback => conditions.push(Condition {
                                field_key: CONDITION_FLAGS,
                                match_type: FWP_MATCH_FLAGS_ALL_SET,
                                value: Value { kind: FWP_UINT32, data: ValueData { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK } },
                            }),
                            WfpCondition::InterfaceLuid(luid) => {
                                let boxed = Box::new(*luid);
                                let pointer: *const u64 = &*boxed;
                                u64_values.push(boxed);
                                conditions.push(Condition {
                                    field_key: CONDITION_IP_LOCAL_INTERFACE,
                                    match_type: FWP_MATCH_EQUAL,
                                    value: Value { kind: FWP_UINT64, data: ValueData { pointer: pointer.cast() } },
                                });
                            }
                            WfpCondition::InterfaceTypeVirtual => conditions.push(Condition {
                                field_key: CONDITION_INTERFACE_TYPE,
                                match_type: FWP_MATCH_EQUAL,
                                value: Value { kind: FWP_UINT32, data: ValueData { uint32: IF_TYPE_PROP_VIRTUAL } },
                            }),
                            WfpCondition::UdpRemotePort(port) => {
                                conditions.push(Condition {
                                    field_key: CONDITION_IP_PROTOCOL,
                                    match_type: FWP_MATCH_EQUAL,
                                    value: Value { kind: FWP_UINT8, data: ValueData { uint8: IPPROTO_UDP } },
                                });
                                conditions.push(Condition {
                                    field_key: CONDITION_IP_REMOTE_PORT,
                                    match_type: FWP_MATCH_EQUAL,
                                    value: Value { kind: FWP_UINT16, data: ValueData { uint16: *port } },
                                });
                            }
                            WfpCondition::RemoteV4 { addr, mask } => {
                                let boxed = Box::new(V4AddrMask { addr: *addr, mask: *mask });
                                let pointer: *const V4AddrMask = &*boxed;
                                v4_values.push(boxed);
                                conditions.push(Condition {
                                    field_key: CONDITION_IP_REMOTE_ADDRESS,
                                    match_type: FWP_MATCH_EQUAL,
                                    value: Value { kind: FWP_V4_ADDR_MASK, data: ValueData { pointer: pointer.cast() } },
                                });
                            }
                            WfpCondition::RemoteV6 { addr, prefix } => {
                                let boxed = Box::new(V6AddrMask { addr: *addr, prefix_length: *prefix });
                                let pointer: *const V6AddrMask = &*boxed;
                                v6_values.push(boxed);
                                conditions.push(Condition {
                                    field_key: CONDITION_IP_REMOTE_ADDRESS,
                                    match_type: FWP_MATCH_EQUAL,
                                    value: Value { kind: FWP_V6_ADDR_MASK, data: ValueData { pointer: pointer.cast() } },
                                });
                            }
                        }
                    }
                    let mut name = wide(item.name);
                    let filter = Filter {
                        filter_key: guid(0, 0, 0, [0; 8]),
                        display_data: DisplayData { name: name.as_mut_ptr(), description: std::ptr::null_mut() },
                        flags: 0,
                        provider_key: std::ptr::null_mut(),
                        provider_data: ByteBlob { size: 0, data: std::ptr::null_mut() },
                        layer_key: layer_key(item.layer),
                        sub_layer_key: guid(0, 0, 0, [0; 8]),
                        weight: Value { kind: FWP_UINT8, data: ValueData { uint8: item.weight.min(15) } },
                        num_filter_conditions: conditions.len() as u32,
                        filter_condition: if conditions.is_empty() { std::ptr::null_mut() } else { conditions.as_mut_ptr() },
                        action: Action {
                            kind: if item.permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK },
                            filter_type: guid(0, 0, 0, [0; 8]),
                        },
                        provider_context: ProviderContext { raw_context: 0 },
                        reserved: std::ptr::null_mut(),
                        filter_id: 0,
                        effective_weight: Value { kind: FWP_EMPTY, data: ValueData { uint32: 0 } },
                    };
                    let mut id = 0u64;
                    status(unsafe { FwpmFilterAdd0(self.engine, &filter, std::ptr::null_mut(), &mut id) }, "FwpmFilterAdd0")?;
                    drop((u64_values, v4_values, v6_values));
                }
                Ok(())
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
pub use platform::{
    WinServiceSession, install, install_with_context, kill_switch_arm, kill_switch_disarm, repair,
    repair_with_context, restart, run_service_if_requested, status, uninstall,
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
}
