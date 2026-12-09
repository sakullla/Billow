//! Optional Windows UAC-free background service mode (R4).
//!
//! Single-binary SCM service host:
//! - `--billow-service-run` runs the Windows Service Control Manager loop and
//!   serves a restricted local Named Pipe (`PIPE_REJECT_REMOTE_CLIENTS`, SDDL
//!   limited to SYSTEM, Administrators, and Interactive Users).
//! - `--billow-service-install` / `--billow-service-repair` /
//!   `--billow-service-uninstall` / `--billow-service-restart` are invoked once
//!   under UAC (`ShellExecuteExW("runas")`) when the user explicitly manages
//!   the service from Settings -> TUN Mode.
//! - Dual-edition isolation: Mihomo and Billow Rust use distinct SCM service
//!   names, pipe names, and `%ProgramData%` directories.
//! - Anti-update-lock copy: install copies the executable to an admin-ACL
//!   directory under `%ProgramData%\Billow[\-Rust]\service\billow-service.exe`
//!   so per-user NSIS app updates are never blocked by a running service.
//! - Strict whitelist validation: only verified Mihomo (`kernels/files/<64hex>/core.exe`)
//!   or Billow Rust (`runtime/billow-kernel.exe`) binaries and `.yaml` configs
//!   without reparse points may be launched.

#![allow(dead_code)]

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::engine::Engine;
use crate::i18n::{self, Key};

pub const FLAG_RUN: &str = "--billow-service-run";
pub const FLAG_INSTALL: &str = "--billow-service-install";
pub const FLAG_UNINSTALL: &str = "--billow-service-uninstall";
pub const FLAG_REPAIR: &str = "--billow-service-repair";
pub const FLAG_RESTART: &str = "--billow-service-restart";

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedLaunch {
    pub kernel: PathBuf,
    pub home: PathBuf,
    pub config: PathBuf,
    pub engine: Engine,
    pub tun: bool,
}

pub fn expected_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Pure status classifier shared by production status queries and unit tests.
pub fn classify_service_state(
    installed: bool,
    scm_running: bool,
    registered_bin_matches: bool,
    installed_version: Option<&str>,
    expected_version: &str,
) -> ServiceState {
    if !installed {
        return ServiceState::NotInstalled;
    }
    if !registered_bin_matches {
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

fn is_64_hex(segment: &str) -> bool {
    segment.len() == 64 && segment.bytes().all(|b| b.is_ascii_hexdigit())
}

fn has_reparse_or_symlink(path: &Path, depth: usize) -> Result<bool, String> {
    let mut current = Some(path);
    let mut remaining = depth;
    while let Some(candidate) = current {
        if remaining == 0 || candidate.as_os_str().is_empty() {
            break;
        }
        remaining -= 1;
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

fn check_kernel_whitelist(canonical_kernel: &Path, engine: Engine) -> Result<(), String> {
    let file_name = canonical_kernel
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    match engine {
        Engine::Mihomo => {
            if file_name != "core.exe" {
                return Err("拒绝启动非白名单 Mihomo 内核文件".to_string());
            }
            let hash_dir = canonical_kernel
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            let files_dir = canonical_kernel
                .parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            let kernels_dir = canonical_kernel
                .parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.parent())
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            if !is_64_hex(hash_dir) || files_dir != "files" || kernels_dir != "kernels" {
                return Err("拒绝启动非受控目录中的 Mihomo 内核".to_string());
            }
        }
        Engine::Rust => {
            if file_name != "billow-kernel.exe" {
                return Err("拒绝启动非白名单 Billow Rust 内核文件".to_string());
            }
            let runtime_dir = canonical_kernel
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            if runtime_dir != "runtime" {
                return Err("拒绝启动非受控目录中的 Billow Rust 内核".to_string());
            }
        }
    }
    Ok(())
}

/// Validates a kernel launch request against strict path, extension, edition,
/// regular-file, and symlink/reparse-point rules before the service spawns
/// anything.
pub fn validate_launch_paths(
    kernel: &Path,
    home: &Path,
    config: &Path,
    engine_raw: &str,
    tun: bool,
    edition_packaged: Option<Engine>,
) -> Result<ValidatedLaunch, String> {
    let engine = Engine::parse(engine_raw)?;
    if let Some(packaged) = edition_packaged {
        if engine != packaged {
            return Err("请求启动的内核发行版与当前后台服务不匹配".to_string());
        }
    }
    if !kernel.is_absolute() || !home.is_absolute() || !config.is_absolute() {
        return Err("内核启动路径必须为绝对路径".to_string());
    }
    if has_parent_traversal(kernel) || has_parent_traversal(home) || has_parent_traversal(config) {
        return Err("内核启动路径包含非法相对跳转".to_string());
    }
    let kernel_depth = match engine {
        Engine::Mihomo => 4, // kernels/files/<64hex>/core.exe
        Engine::Rust => 2,   // runtime/billow-kernel.exe
    };
    if has_reparse_or_symlink(kernel, kernel_depth)? || has_reparse_or_symlink(config, 1)? {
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
    check_kernel_whitelist(&canonical_kernel, engine)?;

    Ok(ValidatedLaunch {
        kernel: canonical_kernel,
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
pub fn repair() -> Result<WinServiceStatus, String> {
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
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use super::{
        EditionConfig, FLAG_INSTALL, FLAG_REPAIR, FLAG_RESTART, FLAG_RUN, FLAG_UNINSTALL,
        MAX_IPC_LINE_BYTES, ServiceRequest, ServiceResponse, ServiceState, ValidatedLaunch,
        WinServiceStatus, classify_service_state, decode_request_line, encode_response_line,
        expected_version, validate_launch_paths,
    };
    use crate::engine::Engine;
    use crate::i18n::{self, Key};

    type Handle = *mut c_void;
    type ScHandle = *mut c_void;
    type ServiceStatusHandle = *mut c_void;
    type PSecurityDescriptor = *mut c_void;

    const INVALID_HANDLE_VALUE: isize = -1;
    const ERROR_CANCELLED: i32 = 1223;
    const ERROR_PIPE_CONNECTED: i32 = 535;
    const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
    const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;
    const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;
    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;

    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SC_MANAGER_CREATE_SERVICE: u32 = 0x0002;
    const SC_MANAGER_ALL_ACCESS: u32 = 0xF003F;
    const SERVICE_QUERY_CONFIG: u32 = 0x0001;
    const SERVICE_CHANGE_CONFIG: u32 = 0x0002;
    const SERVICE_QUERY_STATUS: u32 = 0x0004;
    const SERVICE_START: u32 = 0x0010;
    const SERVICE_STOP: u32 = 0x0020;
    const SERVICE_DELETE: u32 = 0x0001_0000;
    const SERVICE_ALL_ACCESS: u32 = 0xF01FF;

    const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
    const SERVICE_AUTO_START: u32 = 0x0000_0002;
    const SERVICE_ERROR_NORMAL: u32 = 0x0000_0001;
    const SERVICE_NO_CHANGE: u32 = 0xFFFF_FFFF;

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
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const WAIT_OBJECT_0: u32 = 0;

    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;

    // Pipe DACL: SYSTEM full, Builtin Administrators full, Interactive Users read/write.
    const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
    // Service directory DACL: SYSTEM + Administrators full; Users read/execute only.
    const SERVICE_DIR_SDDL: &str = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GXGR;;;BU)";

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
        fn ConnectNamedPipe(pipe: Handle, overlapped: *mut c_void) -> i32;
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
        fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
        fn GetExitCodeProcess(process: Handle, exit_code: *mut u32) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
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
            std::ffi::OsString::from_wide(slice).to_string_lossy().into_owned()
        }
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

    // ─────────────── Global SCM Service Runtime State ───────────────

    struct ServiceRuntimeState {
        stop_requested: AtomicBool,
        active_pid: AtomicU32,
        status_handle: Mutex<usize>,
        active_job: Mutex<Option<OwnedHandle>>,
    }

    impl ServiceRuntimeState {
        fn new() -> Self {
            Self {
                stop_requested: AtomicBool::new(false),
                active_pid: AtomicU32::new(0),
                status_handle: Mutex::new(0),
                active_job: Mutex::new(None),
            }
        }

        fn kill_active_kernel(&self) {
            if let Ok(mut slot) = self.active_job.lock() {
                slot.take();
            }
            self.active_pid.store(0, Ordering::Release);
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
                state.kill_active_kernel();
                // Poke our own pipe once to unblock ConnectNamedPipe promptly.
                let cfg = EditionConfig::current();
                let pipe_w = wide(cfg.pipe_name);
                let h = unsafe {
                    CreateFileW(
                        pipe_w.as_ptr(),
                        GENERIC_READ | GENERIC_WRITE,
                        0,
                        std::ptr::null_mut(),
                        OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL,
                        std::ptr::null_mut(),
                    )
                };
                if !h.is_null() && h as isize != INVALID_HANDLE_VALUE {
                    unsafe { CloseHandle(h) };
                }
                0
            }
            SERVICE_CONTROL_INTERROGATE => 0,
            _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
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

        state.kill_active_kernel();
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
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                4,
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

    fn run_pipe_server(cfg: EditionConfig, state: &'static ServiceRuntimeState) {
        while !state.stop_requested.load(Ordering::Acquire) {
            let pipe = match create_restricted_pipe(cfg.pipe_name) {
                Ok(pipe) => pipe,
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(500));
                    continue;
                }
            };
            let connected = unsafe { ConnectNamedPipe(pipe.as_raw_handle(), std::ptr::null_mut()) };
            if connected == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(ERROR_PIPE_CONNECTED) {
                    continue;
                }
            }
            if state.stop_requested.load(Ordering::Acquire) {
                unsafe { DisconnectNamedPipe(pipe.as_raw_handle()) };
                break;
            }
            let mut client_pid: u32 = 0;
            let pid_ok = unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut client_pid) };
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
            std::thread::spawn(move || {
                handle_client_connection(cfg, state, pipe, client_proc);
            });
        }
    }

    struct ManagedKernel {
        child: Child,
        _job: OwnedHandle,
    }

    impl ManagedKernel {
        fn stop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn write_response(writer: &Arc<Mutex<File>>, response: &ServiceResponse) -> io::Result<()> {
        let line = encode_response_line(response).map_err(io::Error::other)?;
        let mut guard = writer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.write_all(line.as_bytes())?;
        guard.flush()
    }

    fn spawn_validated_kernel(
        launch: &ValidatedLaunch,
        writer: Arc<Mutex<File>>,
        state: &'static ServiceRuntimeState,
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
            let w = Arc::clone(&writer);
            std::thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    if write_response(
                        &w,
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
            let w = Arc::clone(&writer);
            std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    if write_response(
                        &w,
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
        Ok((ManagedKernel { child, _job: job }, pid))
    }

    fn handle_client_connection(
        cfg: EditionConfig,
        state: &'static ServiceRuntimeState,
        pipe: OwnedHandle,
        client_proc: OwnedHandle,
    ) {
        let pipe_file = File::from(pipe);
        let Ok(write_file) = pipe_file.try_clone() else {
            return;
        };
        let writer = Arc::new(Mutex::new(write_file));
        let mut reader = BufReader::new(pipe_file);
        let active_kernel: Arc<Mutex<Option<ManagedKernel>>> = Arc::new(Mutex::new(None));
        let session_done = Arc::new(AtomicBool::new(false));

        // Watch client process exit so a crashed UI never leaves an elevated kernel running.
        let watcher_kernel = Arc::clone(&active_kernel);
        let watcher_done = Arc::clone(&session_done);
        std::thread::spawn(move || {
            unsafe { WaitForSingleObject(client_proc.as_raw_handle(), u32::MAX) };
            if !watcher_done.load(Ordering::Acquire) {
                if let Ok(mut guard) = watcher_kernel.lock() {
                    if let Some(mut kernel) = guard.take() {
                        kernel.stop();
                    }
                }
                state.active_pid.store(0, Ordering::Release);
            }
        });

        let mut line = String::new();
        loop {
            line.clear();
            let read_res = (&mut reader)
                .take((MAX_IPC_LINE_BYTES + 1) as u64)
                .read_line(&mut line);
            let Ok(n) = read_res else {
                break;
            };
            if n == 0 || state.stop_requested.load(Ordering::Acquire) {
                break;
            }
            let req = match decode_request_line(&line) {
                Ok(req) => req,
                Err(message) => {
                    let _ = write_response(&writer, &ServiceResponse::Error { message });
                    continue;
                }
            };
            match req {
                ServiceRequest::Ping => {
                    let pid = state.active_pid.load(Ordering::Acquire);
                    let _ = write_response(
                        &writer,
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
                        &writer,
                        &ServiceResponse::Status {
                            running: pid != 0,
                            pid: (pid != 0).then_some(pid),
                            engine: Some(cfg.edition.as_str().to_string()),
                        },
                    );
                }
                ServiceRequest::Stop => {
                    if let Ok(mut guard) = active_kernel.lock() {
                        if let Some(mut kernel) = guard.take() {
                            kernel.stop();
                        }
                    }
                    state.active_pid.store(0, Ordering::Release);
                    let _ = write_response(&writer, &ServiceResponse::Stopped);
                }
                ServiceRequest::Launch {
                    kernel,
                    home,
                    config,
                    engine,
                    tun,
                } => {
                    if let Ok(mut guard) = active_kernel.lock() {
                        if let Some(mut prev) = guard.take() {
                            prev.stop();
                        }
                    }
                    state.active_pid.store(0, Ordering::Release);
                    let validated = match validate_launch_paths(
                        &kernel,
                        &home,
                        &config,
                        &engine,
                        tun,
                        Some(cfg.edition),
                    ) {
                        Ok(v) => v,
                        Err(message) => {
                            let _ = write_response(&writer, &ServiceResponse::Error { message });
                            continue;
                        }
                    };
                    match spawn_validated_kernel(&validated, Arc::clone(&writer), state) {
                        Ok((managed, pid)) => {
                            if let Ok(mut guard) = active_kernel.lock() {
                                *guard = Some(managed);
                            }
                            let _ = write_response(&writer, &ServiceResponse::Started { pid });
                            let exit_kernel = Arc::clone(&active_kernel);
                            let exit_writer = Arc::clone(&writer);
                            let exit_done = Arc::clone(&session_done);
                            std::thread::spawn(move || {
                                loop {
                                    if exit_done.load(Ordering::Acquire) {
                                        break;
                                    }
                                    let exited = if let Ok(mut guard) = exit_kernel.lock() {
                                        match guard.as_mut() {
                                            Some(k) if k.child.id() == pid => match k.child.try_wait() {
                                                Ok(Some(st)) => {
                                                    guard.take();
                                                    Some(st.code())
                                                }
                                                Ok(None) => None,
                                                Err(_) => {
                                                    guard.take();
                                                    Some(None)
                                                }
                                            },
                                            _ => break,
                                        }
                                    } else {
                                        break;
                                    };
                                    if let Some(code) = exited {
                                        if state.active_pid.load(Ordering::Acquire) == pid {
                                            state.active_pid.store(0, Ordering::Release);
                                        }
                                        let _ = write_response(
                                            &exit_writer,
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
                                &writer,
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
        if let Ok(mut guard) = active_kernel.lock() {
            if let Some(mut kernel) = guard.take() {
                kernel.stop();
            }
        }
        state.active_pid.store(0, Ordering::Release);
    }

    // ─────────────── SCM Management (Install / Repair / Uninstall / Restart) ───────────────

    fn wait_service_state(service: ScHandle, wanted: u32, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let mut st: ServiceStatusRaw = unsafe { std::mem::zeroed() };
            if unsafe { QueryServiceStatus(service, &mut st) } != 0 && st.current_state == wanted {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn stop_service_if_running(service: ScHandle) -> io::Result<()> {
        let mut st: ServiceStatusRaw = unsafe { std::mem::zeroed() };
        if unsafe { ControlService(service, SERVICE_CONTROL_STOP, &mut st) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_SERVICE_NOT_ACTIVE) {
                return Ok(());
            }
            return Err(err);
        }
        wait_service_state(service, SERVICE_STOPPED, Duration::from_secs(10));
        Ok(())
    }

    fn install_or_repair_elevated(cfg: EditionConfig) -> io::Result<()> {
        let program_data = program_data_root();
        let install_dir = cfg.install_dir(&program_data);
        let target_exe = cfg.service_exe_path(&program_data);
        let version_file = cfg.version_marker_path(&program_data);
        let current_exe = std::env::current_exe()?;

        let scm_raw = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
        if scm_raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let scm = ScGuard(scm_raw);
        let name_w = wide(cfg.service_name);
        let existing_raw = unsafe { OpenServiceW(scm.0, name_w.as_ptr(), SERVICE_ALL_ACCESS) };
        let existing = if existing_raw.is_null() {
            None
        } else {
            Some(ScGuard(existing_raw))
        };
        if let Some(svc) = existing.as_ref() {
            let _ = stop_service_if_running(svc.0);
        }

        std::fs::create_dir_all(&install_dir)?;
        let _ = apply_restricted_dir_acl(&install_dir);
        if current_exe.canonicalize().ok() != target_exe.canonicalize().ok() {
            std::fs::copy(&current_exe, &target_exe)?;
        }
        std::fs::write(&version_file, expected_version())?;
        let _ = apply_restricted_dir_acl(&install_dir);

        let bin_cmd_w = wide(&expected_bin_command(&cfg, &program_data));
        let display_w = wide(cfg.display_name);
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

        if unsafe { StartServiceW(service.0, 0, std::ptr::null()) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING) {
                return Err(err);
            }
        }
        wait_service_state(service.0, SERVICE_RUNNING, Duration::from_secs(10));
        Ok(())
    }

    fn uninstall_elevated(cfg: EditionConfig) -> io::Result<()> {
        let program_data = program_data_root();
        let install_dir = cfg.install_dir(&program_data);
        let scm_raw = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
        if scm_raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let scm = ScGuard(scm_raw);
        let name_w = wide(cfg.service_name);
        let svc_raw = unsafe { OpenServiceW(scm.0, name_w.as_ptr(), SERVICE_ALL_ACCESS) };
        if !svc_raw.is_null() {
            let svc = ScGuard(svc_raw);
            let _ = stop_service_if_running(svc.0);
            if unsafe { DeleteService(svc.0) } == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if install_dir.exists() {
            let _ = std::fs::remove_dir_all(&install_dir);
        }
        Ok(())
    }

    fn restart_elevated(cfg: EditionConfig) -> io::Result<()> {
        let scm_raw = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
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
        let _ = stop_service_if_running(svc.0);
        if unsafe { StartServiceW(svc.0, 0, std::ptr::null()) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING) {
                return Err(err);
            }
        }
        wait_service_state(svc.0, SERVICE_RUNNING, Duration::from_secs(10));
        Ok(())
    }

    fn run_uac_action(flag: &str) -> Result<(), String> {
        let cfg = EditionConfig::current();
        if crate::elevation::is_admin() {
            let res = match flag {
                FLAG_INSTALL | FLAG_REPAIR => install_or_repair_elevated(cfg),
                FLAG_UNINSTALL => uninstall_elevated(cfg),
                FLAG_RESTART => restart_elevated(cfg),
                _ => Err(io::Error::other("未知的服务操作")),
            };
            return res.map_err(|err| err.to_string());
        }
        let exe = std::env::current_exe().map_err(|err| err.to_string())?;
        let file = wide_path(&exe);
        let args = wide(flag);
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
            if error.raw_os_error() == Some(ERROR_CANCELLED) {
                return Err(i18n::tr(Key::WinServiceUacCancelled).to_string());
            }
            return Err(error.to_string());
        }
        if info.process.is_null() {
            return Err("系统未返回授权进程".to_string());
        }
        let process = unsafe { OwnedHandle::from_raw_handle(info.process) };
        let wait = unsafe { WaitForSingleObject(process.as_raw_handle(), 30_000) };
        if wait != WAIT_OBJECT_0 {
            return Err("服务操作超时".to_string());
        }
        let mut exit_code: u32 = 1;
        unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut exit_code) };
        if exit_code != 0 {
            return Err(format!("后台服务操作失败（退出码 {exit_code}）"));
        }
        Ok(())
    }

    fn connect_pipe(pipe_name: &str, timeout_ms: u32) -> io::Result<File> {
        let pipe_w = wide(pipe_name);
        let _ = unsafe { WaitNamedPipeW(pipe_w.as_ptr(), timeout_ms) };
        let raw = unsafe {
            CreateFileW(
                pipe_w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if raw.is_null() || raw as isize == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_handle(raw) })
    }

    fn ping_service(cfg: &EditionConfig) -> Result<(String, Option<u32>), String> {
        let mut pipe = connect_pipe(cfg.pipe_name, 500).map_err(|err| err.to_string())?;
        let req = serde_json::to_string(&ServiceRequest::Ping).map_err(|e| e.to_string())? + "\n";
        pipe.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        pipe.flush().map_err(|e| e.to_string())?;
        let mut reader = BufReader::new(pipe);
        let mut line = String::new();
        reader.read_line(&mut line).map_err(|e| e.to_string())?;
        match serde_json::from_str::<ServiceResponse>(line.trim())
            .map_err(|e| format!("服务响应无效: {e}"))?
        {
            ServiceResponse::Pong { version, pid, .. } => Ok((version, pid)),
            ServiceResponse::Error { message } => Err(message),
            _ => Err("服务握手响应异常".to_string()),
        }
    }

    fn query_scm_info(cfg: &EditionConfig) -> (bool, bool, Option<String>) {
        let scm_raw = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
        if scm_raw.is_null() {
            return (false, false, None);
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
            return (false, false, None);
        }
        let svc = ScGuard(svc_raw);
        let mut st: ServiceStatusRaw = unsafe { std::mem::zeroed() };
        let running = unsafe { QueryServiceStatus(svc.0, &mut st) } != 0
            && st.current_state == SERVICE_RUNNING;

        let mut needed: u32 = 0;
        unsafe { QueryServiceConfigW(svc.0, std::ptr::null_mut(), 0, &mut needed) };
        let bin_path = if needed > 0 && io::Error::last_os_error().raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER) {
            let mut buf = vec![0u8; needed as usize];
            if unsafe { QueryServiceConfigW(svc.0, buf.as_mut_ptr(), needed, &mut needed) } != 0 {
                let header = unsafe { &*(buf.as_ptr() as *const QueryServiceConfigWHeader) };
                Some(read_wide_z(header.binary_path_name))
            } else {
                None
            }
        } else {
            None
        };
        (true, running, bin_path)
    }

    pub fn status() -> WinServiceStatus {
        let cfg = EditionConfig::current();
        let program_data = program_data_root();
        let (installed, scm_running, bin_path) = query_scm_info(&cfg);
        let expected_cmd = expected_bin_command(&cfg, &program_data);
        let bin_matches = bin_path
            .as_deref()
            .is_some_and(|actual| actual.trim().eq_ignore_ascii_case(expected_cmd.trim()));
        let marker_version = std::fs::read_to_string(cfg.version_marker_path(&program_data))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let (ping_version, active_pid, ping_err) = if installed && scm_running {
            match ping_service(&cfg) {
                Ok((ver, pid)) => (Some(ver), pid, None),
                Err(err) => (None, None, Some(err)),
            }
        } else {
            (None, None, None)
        };

        let installed_version = ping_version.or(marker_version);
        let mut state = classify_service_state(
            installed,
            scm_running,
            bin_matches,
            installed_version.as_deref(),
            expected_version(),
        );
        if state == ServiceState::Running && ping_err.is_some() {
            state = ServiceState::NeedsRepair;
        }
        WinServiceStatus {
            supported: true,
            state,
            service_name: cfg.service_name.to_string(),
            installed_version,
            expected_version: expected_version().to_string(),
            active_kernel_pid: active_pid,
            detail: ping_err,
        }
    }

    pub fn install() -> Result<WinServiceStatus, String> {
        run_uac_action(FLAG_INSTALL)?;
        Ok(status())
    }

    pub fn repair() -> Result<WinServiceStatus, String> {
        run_uac_action(FLAG_REPAIR)?;
        Ok(status())
    }

    pub fn restart() -> Result<WinServiceStatus, String> {
        run_uac_action(FLAG_RESTART)?;
        Ok(status())
    }

    pub fn uninstall() -> Result<WinServiceStatus, String> {
        run_uac_action(FLAG_UNINSTALL)?;
        Ok(status())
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
            FLAG_INSTALL | FLAG_REPAIR => {
                crate::shutdown::configure_helper_process();
                let code = if install_or_repair_elevated(cfg).is_ok() { 0 } else { 1 };
                std::process::exit(code);
            }
            FLAG_UNINSTALL => {
                crate::shutdown::configure_helper_process();
                let code = if uninstall_elevated(cfg).is_ok() { 0 } else { 1 };
                std::process::exit(code);
            }
            FLAG_RESTART => {
                crate::shutdown::configure_helper_process();
                let code = if restart_elevated(cfg).is_ok() { 0 } else { 1 };
                std::process::exit(code);
            }
            _ => false,
        }
    }

    // ─────────────── Client Session for ProcessRuntime::launch ───────────────

    pub struct WinServiceSession {
        writer: Option<File>,
        log_read: Option<File>,
        running: Arc<AtomicBool>,
        reader_started: bool,
        raw_reader: Option<BufReader<File>>,
    }

    impl WinServiceSession {
        pub fn try_connect() -> Result<Self, String> {
            let cfg = EditionConfig::current();
            let mut pipe = connect_pipe(cfg.pipe_name, 800).map_err(|err| err.to_string())?;
            let req = serde_json::to_string(&ServiceRequest::Ping).map_err(|e| e.to_string())? + "\n";
            pipe.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
            pipe.flush().map_err(|e| e.to_string())?;
            let read_clone = pipe.try_clone().map_err(|e| e.to_string())?;
            let mut reader = BufReader::new(read_clone);
            let mut line = String::new();
            reader.read_line(&mut line).map_err(|e| e.to_string())?;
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
                    Ok(Self {
                        writer: Some(pipe),
                        log_read: None,
                        running: Arc::new(AtomicBool::new(false)),
                        reader_started: false,
                        raw_reader: Some(reader),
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
            let writer = self
                .writer
                .as_mut()
                .ok_or_else(|| io::Error::other("后台服务通道已关闭"))?;
            writer.write_all(encoded.as_bytes())?;
            writer.flush()?;

            // Wait for Started / Error synchronously before pumping logs.
            let mut reader = self
                .raw_reader
                .take()
                .ok_or_else(|| io::Error::other("后台服务读端不可用"))?;
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line)?;
                if n == 0 {
                    return Err(io::Error::other("后台服务连接意外中断"));
                }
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
            self.reader_started = true;

            let running_flag = Arc::clone(&self.running);
            std::thread::spawn(move || {
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => match serde_json::from_str::<ServiceResponse>(line.trim()) {
                            Ok(ServiceResponse::Log { line: text, .. }) => {
                                if writeln!(log_write, "{text}").is_err() {
                                    break;
                                }
                            }
                            Ok(ServiceResponse::Exited { .. }) | Ok(ServiceResponse::Stopped) => {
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
                        },
                    }
                }
                running_flag.store(false, Ordering::Release);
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
            if let Some(mut writer) = self.writer.take() {
                if let Ok(encoded) = serde_json::to_string(&ServiceRequest::Stop) {
                    let _ = writeln!(writer, "{encoded}");
                    let _ = writer.flush();
                }
            }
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
    WinServiceSession, install, repair, restart, run_service_if_requested, status, uninstall,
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
    }

    #[test]
    fn service_state_classification_detects_version_drift_and_misconfigured_binary() {
        assert_eq!(
            classify_service_state(false, false, false, None, "0.1.72"),
            ServiceState::NotInstalled
        );
        assert_eq!(
            classify_service_state(true, true, true, Some("0.1.72"), "0.1.72"),
            ServiceState::Running
        );
        assert_eq!(
            classify_service_state(true, false, true, Some("0.1.72"), "0.1.72"),
            ServiceState::Stopped
        );
        assert_eq!(
            classify_service_state(true, true, true, Some("0.1.71"), "0.1.72"),
            ServiceState::NeedsRepair
        );
        assert_eq!(
            classify_service_state(true, true, false, Some("0.1.72"), "0.1.72"),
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
    fn whitelist_accepts_only_verified_kernel_and_yaml_paths_without_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mihomo_dir = dir.path().join("kernels").join("files").join(hash);
        let rust_dir = dir.path().join("runtime");
        let home_dir = dir.path().join("home");
        std::fs::create_dir_all(&mihomo_dir).unwrap();
        std::fs::create_dir_all(&rust_dir).unwrap();
        std::fs::create_dir_all(&home_dir).unwrap();

        let mihomo_exe = mihomo_dir.join("core.exe");
        let rust_exe = rust_dir.join("billow-kernel.exe");
        let fake_exe = dir.path().join("cmd.exe");
        let cfg_yaml = home_dir.join("runtime-1.yaml");
        let cfg_bad = home_dir.join("runtime-1.txt");
        std::fs::write(&mihomo_exe, b"bin").unwrap();
        std::fs::write(&rust_exe, b"bin").unwrap();
        std::fs::write(&fake_exe, b"bin").unwrap();
        std::fs::write(&cfg_yaml, b"mixed-port: 7890\n").unwrap();
        std::fs::write(&cfg_bad, b"mixed-port: 7890\n").unwrap();

        let ok_mihomo = validate_launch_paths(
            &mihomo_exe,
            &home_dir,
            &cfg_yaml,
            "mihomo",
            true,
            Some(Engine::Mihomo),
        )
        .unwrap();
        assert_eq!(ok_mihomo.engine, Engine::Mihomo);

        let ok_rust = validate_launch_paths(
            &rust_exe,
            &home_dir,
            &cfg_yaml,
            "rust",
            true,
            Some(Engine::Rust),
        )
        .unwrap();
        assert_eq!(ok_rust.engine, Engine::Rust);

        // Edition mismatch is rejected.
        assert!(
            validate_launch_paths(
                &rust_exe,
                &home_dir,
                &cfg_yaml,
                "rust",
                true,
                Some(Engine::Mihomo)
            )
            .is_err()
        );

        // Arbitrary executables are rejected.
        assert!(
            validate_launch_paths(&fake_exe, &home_dir, &cfg_yaml, "mihomo", true, None).is_err()
        );
        assert!(
            validate_launch_paths(&fake_exe, &home_dir, &cfg_yaml, "rust", true, None).is_err()
        );

        // Non-yaml config is rejected.
        assert!(
            validate_launch_paths(&mihomo_exe, &home_dir, &cfg_bad, "mihomo", true, None).is_err()
        );

        // Parent traversal is rejected.
        let traversal = mihomo_dir.join("..").join(hash).join("core.exe");
        assert!(
            validate_launch_paths(&traversal, &home_dir, &cfg_yaml, "mihomo", true, None).is_err()
        );

        // Symlinked kernel is rejected on Unix.
        #[cfg(unix)]
        {
            let link_dir = dir.path().join("runtime_link");
            std::fs::create_dir_all(&link_dir).unwrap();
            let link = rust_dir.join("evil.yaml");
            std::os::unix::fs::symlink(&cfg_yaml, &link).unwrap();
            assert!(
                validate_launch_paths(&mihomo_exe, &home_dir, &link, "mihomo", true, None).is_err()
            );
        }
    }
}
