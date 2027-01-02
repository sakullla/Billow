//! Running desktop process enumeration for per-app / per-process split routing (R6).
//!
//! Enumerates running user processes on Windows (Toolhelp32), Linux (`/proc`),
//! and macOS (`libproc` via `libc`), deduplicating by executable name and marking
//! Billow itself and managed kernel binaries as protected so split-routing rules
//! never trap control traffic in a proxy loop.
//!
//! In macOS Packet Tunnel (App Sandbox) or on mobile platforms, process
//! enumeration is unavailable and returns `supported = false` with an explicit
//! reason (`"sandbox"` or `"platform"`).

#![allow(dead_code)]

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Known executable stems (lowercase, without `.exe`) belonging to Billow itself
/// or its managed proxy kernels, protected against split-routing loops.
const BUILTIN_PROTECTED_STEMS: &[&str] = &[
    "billow",
    "billow-cli",
    "billow-kernel",
    "billow-rust",
    "billow-service",
    "billow-helper",
    "mihomo",
    "clash",
    "clash-meta",
    "clash.meta",
];

/// Shared script/interpreter hosts eligible for fine-grained cmdline/CWD filtering (R3).
const SHARED_RUNTIME_STEMS: &[&str] = &[
    "node",
    "python",
    "pythonw",
    "bun",
    "deno",
    "uv",
    "pwsh",
    "powershell",
    "cmd",
    "java",
];

/// Maximum active instances captured per shared-runtime entry for UI preview.
const MAX_ACTIVE_RUNTIME_INSTANCES: usize = 16;

/// One active instance of a shared runtime (e.g. `node`, `python`, `pwsh`) with
/// sanitized command-line and working directory for one-click rule prefill (R3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveRuntimeInstance {
    pub pid: u32,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline_sanitized: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msix_package_family: Option<String>,
    #[serde(default)]
    pub protected: bool,
}

/// One deduplicated running process shown in the desktop split-routing picker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopProcessEntry {
    /// Executable/process basename (e.g. `firefox`, `Google Chrome`, `chrome.exe`).
    pub name: String,
    /// Full executable path when readable by the current user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// True when this process belongs to Billow or a managed kernel binary.
    #[serde(default)]
    pub protected: bool,
    /// True when this executable is a shared runtime (`node`, `python`, `pwsh`, etc.).
    #[serde(default)]
    pub is_shared_runtime: bool,
    /// Windows MSIX `PackageFamilyName` when the process runs from an MSIX package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msix_package_family: Option<String>,
    /// Active instances with sanitized cmdline/CWD for shared runtimes (R3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_instances: Vec<ActiveRuntimeInstance>,
}

/// Result of enumerating running desktop processes for split-routing UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopProcessList {
    /// Whether process-based split routing and enumeration are supported here.
    pub supported: bool,
    /// Machine-readable reason when `supported == false` (`"sandbox"` or `"platform"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Deduplicated, sorted list of running processes.
    pub processes: Vec<DesktopProcessEntry>,
}

/// One installed desktop application discovered for split-routing selection (R8 / R3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopInstalledApp {
    /// Human-readable application name (e.g. `Google Chrome`, `Firefox`).
    pub name: String,
    /// Primary executable/process basename for `PROCESS-NAME` matching.
    pub process_name: String,
    /// Full executable or bundle path when discoverable, for `PROCESS-PATH` matching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Optional platform identifier (macOS bundle ID, Linux desktop ID, or MSIX PackageFamilyName).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    /// Optional lightweight icon data URI when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// True when this app belongs to Billow itself or a managed kernel binary.
    #[serde(default)]
    pub protected: bool,
    /// Windows MSIX `PackageFamilyName` when discovered from an MSIX package (R3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_family: Option<String>,
    /// True when discovered from a Windows MSIX / Store package.
    #[serde(default)]
    pub is_msix: bool,
}

/// Kind of target resolved when the user browses a local file (R3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolvedAppTargetKind {
    Executable,
    Shortcut,
    MsixPackage,
    AppExecLink,
    Directory,
}

/// Resolved metadata from a local `.exe`, `.lnk`, `.msix`, `.msixbundle`, `AppExecLink`,
/// macOS `.app`, Linux `.desktop`, or directory selection (R3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedAppTarget {
    pub kind: ResolvedAppTargetKind,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default)]
    pub protected: bool,
}

/// Decoded Windows `IO_REPARSE_TAG_APPEXECLINK` reparse buffer fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppExecLinkInfo {
    pub package_family: String,
    pub app_user_model_id: String,
    pub target_exe: String,
}

/// Detailed raw process snapshot used to populate `DesktopProcessEntry` and
/// shared-runtime active instances.
#[derive(Debug, Clone, Default)]
pub struct RawProcessRecord {
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
    pub cmdline: Option<String>,
    pub cwd: Option<String>,
    pub msix_package_family: Option<String>,
}

/// Result of scanning installed desktop applications (cached asynchronously, R8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopInstalledAppList {
    pub supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub cached: bool,
    pub apps: Vec<DesktopInstalledApp>,
}

const INSTALLED_APPS_CACHE_TTL: Duration = Duration::from_secs(300);

fn installed_apps_cache() -> &'static Mutex<Option<(Instant, Vec<DesktopInstalledApp>)>> {
    static CACHE: OnceLock<Mutex<Option<(Instant, Vec<DesktopInstalledApp>)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

#[cfg(test)]
pub fn clear_installed_apps_cache() {
    if let Ok(mut guard) = installed_apps_cache().lock() {
        *guard = None;
    }
}

fn normalize_stem(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .trim();
    let lower = base.to_ascii_lowercase();
    lower
        .strip_suffix(".exe")
        .or_else(|| lower.strip_suffix(".com"))
        .unwrap_or(&lower)
        .to_string()
}

/// Returns `true` when `name_or_path` refers to a known shared runtime host
/// (`node`, `python`, `pythonw`, `bun`, `deno`, `uv`, `pwsh`, `powershell`, `cmd`, `java`).
pub fn is_shared_runtime(name_or_path: &str) -> bool {
    let stem = normalize_stem(name_or_path);
    if SHARED_RUNTIME_STEMS.contains(&stem.as_str()) {
        return true;
    }
    // Match versioned python binaries such as `python3`, `python3.12`.
    stem.starts_with("python3")
        && stem["python3".len()..]
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.')
}

/// Sanitizes a process command line for UI display by redacting credentials,
/// tokens, passwords, API keys, and embedded URL userinfo (R1 / R3).
pub fn sanitize_cmdline(raw: &str) -> String {
    let tokens = split_cmdline_tokens(raw);
    let mut out = Vec::with_capacity(tokens.len());
    let mut redact_next = false;

    for token in tokens {
        if redact_next {
            out.push("***".to_string());
            redact_next = false;
            continue;
        }
        let lower = token.to_ascii_lowercase();

        // Flag followed by separate value: `--token <val>`, `--password <val>`, `--api-key <val>`
        if is_sensitive_flag_name(&lower) {
            out.push(token);
            redact_next = true;
            continue;
        }

        // `Authorization: Bearer <val>` or `Bearer <val>`
        if lower == "bearer" {
            out.push(token);
            redact_next = true;
            continue;
        }

        // `--flag=value` or `ENV_VAR=value`
        if let Some((lhs, _rhs)) = token.split_once('=') {
            let lhs_lower = lhs.trim_start_matches('-').to_ascii_lowercase();
            if is_sensitive_key_name(&lhs_lower) {
                out.push(format!("{lhs}=***"));
                continue;
            }
        }

        // `scheme://user:pass@host/...`
        if let Some(redacted_url) = redact_url_credentials(&token) {
            out.push(redacted_url);
            continue;
        }

        out.push(token);
    }

    let joined = out.join(" ");
    let cleaned: String = joined
        .chars()
        .filter(|ch| !ch.is_control() || *ch == ' ')
        .take(512)
        .collect();
    cleaned.trim().to_string()
}

fn split_cmdline_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for ch in raw.chars() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                current.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch.is_whitespace() || ch == '\0' {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn is_sensitive_flag_name(lower: &str) -> bool {
    matches!(
        lower,
        "--token"
            | "-token"
            | "--password"
            | "--passwd"
            | "--pass"
            | "--secret"
            | "--api-key"
            | "--apikey"
            | "--auth"
            | "--auth-token"
            | "--access-token"
            | "--bearer"
            | "--proxy-user"
            | "-u"
            | "--user"
    )
}

fn is_sensitive_key_name(lower: &str) -> bool {
    const NEEDLES: &[&str] = &[
        "token",
        "secret",
        "password",
        "passwd",
        "api_key",
        "api-key",
        "apikey",
        "private_key",
        "private-key",
        "authorization",
        "credential",
        "cookie",
        "auth",
    ];
    NEEDLES.iter().any(|needle| lower.contains(needle))
}

fn redact_url_credentials(token: &str) -> Option<String> {
    let scheme_pos = token.find("://")?;
    let after_scheme = &token[scheme_pos + 3..];
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let at_pos = authority.rfind('@')?;
    let prefix = &token[..scheme_pos + 3];
    let host_and_rest = &after_scheme[at_pos + 1..];
    Some(format!("{prefix}***@{host_and_rest}"))
}

fn normalize_path_key(raw: &str) -> String {
    raw.trim()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase()
}

fn current_exe_path() -> Option<PathBuf> {
    std::env::current_exe().ok()
}

/// Returns deduplicated executable names (e.g. `Billow`, `billow-kernel`, `mihomo`,
/// plus current exe and any configured kernel binary filenames) that must always
/// be protected from split-routing deadlocks.
pub fn protected_process_names(extra_kernel_paths: &[&Path]) -> Vec<String> {
    let mut seen = HashSet::<String>::new();
    let mut names = Vec::<String>::new();

    let mut push_name = |raw: &str| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let key = trimmed.to_ascii_lowercase();
        if seen.insert(key) {
            names.push(trimmed.to_string());
        }
    };

    if let Some(exe) = current_exe_path() {
        if let Some(file_name) = exe.file_name().and_then(|n| n.to_str()) {
            push_name(file_name);
        }
    }

    for path in extra_kernel_paths {
        if let Some(file_name) = path.file_name().and_then(|n| n.to_str()) {
            push_name(file_name);
        }
    }

    for stem in BUILTIN_PROTECTED_STEMS {
        push_name(stem);
        #[cfg(target_os = "windows")]
        push_name(&format!("{stem}.exe"));
    }

    names
}

/// Returns `true` when `name` or `path` refers to Billow itself or a managed
/// kernel binary and therefore must not be blocked or looped by split routing.
pub fn is_protected_process(
    name: &str,
    path: Option<&str>,
    extra_kernel_paths: &[&Path],
) -> bool {
    let mut protected_stems: HashSet<String> = BUILTIN_PROTECTED_STEMS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let mut protected_paths = HashSet::<String>::new();

    if let Some(exe) = current_exe_path() {
        if let Some(s) = exe.to_str() {
            protected_paths.insert(normalize_path_key(s));
        }
        if let Some(file_name) = exe.file_name().and_then(|n| n.to_str()) {
            let stem = normalize_stem(file_name);
            if !stem.is_empty() {
                protected_stems.insert(stem);
            }
        }
    }

    for extra in extra_kernel_paths {
        if let Some(s) = extra.to_str() {
            if !s.trim().is_empty() {
                protected_paths.insert(normalize_path_key(s));
            }
        }
        if let Some(file_name) = extra.file_name().and_then(|n| n.to_str()) {
            let stem = normalize_stem(file_name);
            if !stem.is_empty() {
                protected_stems.insert(stem);
            }
        }
    }

    let name_stem = normalize_stem(name);
    if !name_stem.is_empty() && protected_stems.contains(&name_stem) {
        return true;
    }

    if let Some(raw_path) = path {
        let trimmed = raw_path.trim();
        if !trimmed.is_empty() {
            if protected_paths.contains(&normalize_path_key(trimmed)) {
                return true;
            }
            let path_stem = normalize_stem(trimmed);
            if !path_stem.is_empty() && protected_stems.contains(&path_stem) {
                return true;
            }
        }
    }

    false
}

/// Normalizes, filters, marks protected entries, deduplicates by case-insensitive
/// process name, and sorts raw `(name, optional_path)` records.
pub fn normalize_and_dedup_processes(
    raw: Vec<(String, Option<String>)>,
    extra_kernel_paths: &[&Path],
) -> Vec<DesktopProcessEntry> {
    let detailed = raw
        .into_iter()
        .map(|(name, path)| RawProcessRecord {
            pid: 0,
            name,
            path,
            cmdline: None,
            cwd: None,
            msix_package_family: None,
        })
        .collect();
    normalize_and_dedup_processes_detailed(detailed, extra_kernel_paths)
}

/// Normalizes and deduplicates detailed running process records, preserving
/// Windows MSIX `PackageFamilyName` and active shared-runtime instances with
/// sanitized command lines and working directories (R3).
pub fn normalize_and_dedup_processes_detailed(
    raw: Vec<RawProcessRecord>,
    extra_kernel_paths: &[&Path],
) -> Vec<DesktopProcessEntry> {
    let mut by_key: BTreeMap<String, DesktopProcessEntry> = BTreeMap::new();

    for rec in raw {
        let cleaned_path = rec
            .path
            .map(|p| {
                let trimmed = p.trim();
                trimmed
                    .strip_suffix(" (deleted)")
                    .unwrap_or(trimmed)
                    .trim()
                    .to_string()
            })
            .filter(|p| !p.is_empty());

        let name = {
            let trimmed = rec.name.trim();
            if !trimmed.is_empty() {
                trimmed.to_string()
            } else if let Some(ref path) = cleaned_path {
                Path::new(path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::trim)
                    .unwrap_or("")
                    .to_string()
            } else {
                String::new()
            }
        };

        if name.is_empty() {
            continue;
        }
        // Skip kernel threads (Linux `[kworker/...]`) and Windows pseudo-processes.
        if (name.starts_with('[') && name.ends_with(']'))
            || name.eq_ignore_ascii_case("system")
            || name.eq_ignore_ascii_case("system idle process")
        {
            continue;
        }

        let key = name.to_ascii_lowercase();
        let protected = is_protected_process(&name, cleaned_path.as_deref(), extra_kernel_paths);
        let shared = is_shared_runtime(&name);
        let msix = rec
            .msix_package_family
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let cmdline_sanitized = rec
            .cmdline
            .as_deref()
            .map(sanitize_cmdline)
            .filter(|s| !s.is_empty());
        let cwd = rec
            .cwd
            .map(|c| c.trim().trim_end_matches(['\\', '/']).to_string())
            .filter(|c| !c.is_empty());

        let instance = if shared && rec.pid > 0 && (cmdline_sanitized.is_some() || cwd.is_some() || cleaned_path.is_some()) {
            Some(ActiveRuntimeInstance {
                pid: rec.pid,
                name: name.clone(),
                path: cleaned_path.clone(),
                cmdline_sanitized,
                cwd,
                msix_package_family: msix.clone(),
                protected,
            })
        } else {
            None
        };

        match by_key.get_mut(&key) {
            Some(existing) => {
                existing.protected |= protected;
                existing.is_shared_runtime |= shared;
                if existing.msix_package_family.is_none() && msix.is_some() {
                    existing.msix_package_family = msix;
                }
                match (&existing.path, cleaned_path) {
                    (None, Some(path)) => existing.path = Some(path),
                    (Some(current), Some(candidate)) if candidate.len() < current.len() => {
                        existing.path = Some(candidate);
                    }
                    _ => {}
                }
                if let Some(inst) = instance {
                    if !existing.active_instances.iter().any(|e| e.pid == inst.pid)
                        && existing.active_instances.len() < MAX_ACTIVE_RUNTIME_INSTANCES
                    {
                        existing.active_instances.push(inst);
                    }
                }
            }
            None => {
                let mut active_instances = Vec::new();
                if let Some(inst) = instance {
                    active_instances.push(inst);
                }
                by_key.insert(
                    key,
                    DesktopProcessEntry {
                        name,
                        path: cleaned_path,
                        protected,
                        is_shared_runtime: shared,
                        msix_package_family: msix,
                        active_instances,
                    },
                );
            }
        }
    }

    for entry in by_key.values_mut() {
        entry.active_instances.sort_by_key(|inst| inst.pid);
    }

    by_key.into_values().collect()
}

/// Normalizes, marks protected entries, deduplicates by case-insensitive
/// `(process_name, name)` key, and sorts installed desktop apps.
pub fn normalize_and_dedup_installed_apps(
    raw: Vec<DesktopInstalledApp>,
    extra_kernel_paths: &[&Path],
) -> Vec<DesktopInstalledApp> {
    let mut by_key: BTreeMap<String, DesktopInstalledApp> = BTreeMap::new();
    let mut path_to_key: BTreeMap<String, String> = BTreeMap::new();
    for mut app in raw {
        app.name = app.name.trim().to_string();
        app.process_name = app.process_name.trim().to_string();
        app.path = app
            .path
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty());
        app.app_id = app
            .app_id
            .map(|id| id.trim().to_string())
            .filter(|id| !id.is_empty());
        if app.process_name.is_empty() {
            if let Some(ref path) = app.path {
                app.process_name = Path::new(path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::trim)
                    .unwrap_or("")
                    .to_string();
            }
        }
        if app.name.is_empty() {
            app.name = app.process_name.clone();
        }
        if app.name.is_empty() || app.process_name.is_empty() {
            continue;
        }
        app.protected = is_protected_process(
            &app.process_name,
            app.path.as_deref(),
            extra_kernel_paths,
        ) || is_protected_process(&app.name, app.path.as_deref(), extra_kernel_paths);

        let norm_path = app
            .path
            .as_deref()
            .map(|p| p.replace('/', "\\").to_ascii_lowercase());
        let key = norm_path
            .as_ref()
            .and_then(|p| path_to_key.get(p).cloned())
            .unwrap_or_else(|| {
                format!(
                    "{}::{}",
                    app.name.to_ascii_lowercase(),
                    app.process_name.to_ascii_lowercase()
                )
            });
        if let Some(p) = norm_path {
            path_to_key.entry(p).or_insert_with(|| key.clone());
        }
        match by_key.get_mut(&key) {
            Some(existing) => {
                existing.protected |= app.protected;
                if existing.path.is_none() && app.path.is_some() {
                    existing.path = app.path;
                }
                if existing.app_id.is_none() && app.app_id.is_some() {
                    existing.app_id = app.app_id;
                }
                if existing.icon.is_none() && app.icon.is_some() {
                    existing.icon = app.icon;
                }
                if existing.package_family.is_none() && app.package_family.is_some() {
                    existing.package_family = app.package_family;
                }
                existing.is_msix |= app.is_msix;
            }
            None => {
                by_key.insert(key, app);
            }
        }
    }
    by_key.into_values().collect()
}

fn extract_plist_string(xml: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let start = xml.find(&needle)? + needle.len();
    let rest = &xml[start..];
    let s_open = rest.find("<string>")?;
    // Ensure we don't skip into another <key> if the value isn't a <string>.
    if let Some(next_key) = rest.find("<key>") {
        if next_key < s_open {
            return None;
        }
    }
    let after_open = &rest[s_open + "<string>".len()..];
    let s_close = after_open.find("</string>")?;
    let val = after_open[..s_close]
        .trim()
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'");
    (!val.is_empty()).then_some(val)
}

/// Scans macOS `.app` bundles in the given directories (depth <= 2).
/// Permission errors on unreadable directories/files are silently degraded.
pub fn parse_macos_app_bundles(
    dirs: &[PathBuf],
    extra_kernel_paths: &[&Path],
) -> Vec<DesktopInstalledApp> {
    let mut apps = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = dirs.iter().cloned().map(|d| (d, 0)).collect();

    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let is_app = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("app"));
            if is_app {
                let stem = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if stem.is_empty() {
                    continue;
                }
                let plist_path = path.join("Contents").join("Info.plist");
                let plist_xml = std::fs::read_to_string(&plist_path).ok();
                let display_name = plist_xml
                    .as_deref()
                    .and_then(|xml| {
                        extract_plist_string(xml, "CFBundleDisplayName")
                            .or_else(|| extract_plist_string(xml, "CFBundleName"))
                    })
                    .unwrap_or_else(|| stem.clone());
                let app_id = plist_xml
                    .as_deref()
                    .and_then(|xml| extract_plist_string(xml, "CFBundleIdentifier"));
                let mut executable = plist_xml
                    .as_deref()
                    .and_then(|xml| extract_plist_string(xml, "CFBundleExecutable"));

                let macos_dir = path.join("Contents").join("MacOS");
                if executable.is_none() {
                    if let Ok(bins) = std::fs::read_dir(&macos_dir) {
                        let names: Vec<String> = bins
                            .flatten()
                            .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
                            .filter_map(|e| e.file_name().to_str().map(str::to_string))
                            .filter(|n| !n.starts_with('.'))
                            .collect();
                        executable = names
                            .iter()
                            .find(|n| n.eq_ignore_ascii_case(&stem))
                            .cloned()
                            .or_else(|| names.into_iter().next());
                    }
                }

                let process_name = executable.unwrap_or_else(|| stem.clone());
                let candidate_bin = macos_dir.join(&process_name);
                let resolved_path = if candidate_bin.is_file() {
                    candidate_bin.to_string_lossy().into_owned()
                } else {
                    path.to_string_lossy().into_owned()
                };
                apps.push(DesktopInstalledApp {
                    name: display_name,
                    process_name,
                    path: Some(resolved_path),
                    app_id,
                    icon: None,
                    protected: false,
                    package_family: None,
                    is_msix: false,
                });
            } else if depth < 1 && entry.file_type().is_ok_and(|t| t.is_dir()) {
                stack.push((path, depth + 1));
            }
        }
    }

    normalize_and_dedup_installed_apps(apps, extra_kernel_paths)
}

fn parse_exec_command(raw: &str) -> Option<(String, Option<String>)> {
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escape = false;

    for ch in raw.trim().chars() {
        if escape {
            current.push(ch);
            escape = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escape = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                current.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }

    // Skip leading `env` and `KEY=VALUE` assignments.
    let mut iter = tokens.into_iter().peekable();
    if iter.peek().is_some_and(|t| t == "env" || t.ends_with("/env")) {
        iter.next();
    }
    while iter
        .peek()
        .is_some_and(|t| t.contains('=') && !t.starts_with('/') && !t.starts_with('.'))
    {
        iter.next();
    }
    let bin = iter.next()?;
    let bin = bin.trim();
    if bin.is_empty() || bin.starts_with('%') {
        return None;
    }
    let process_name = Path::new(bin)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(bin)
        .trim()
        .to_string();
    if process_name.is_empty() {
        return None;
    }
    let full_path = if bin.contains('/') || bin.contains('\\') {
        Some(bin.to_string())
    } else {
        None
    };
    Some((process_name, full_path))
}

/// Scans Linux `.desktop` files in the given directories.
/// Permission errors and malformed desktop entries are safely ignored.
pub fn parse_linux_desktop_dirs(
    dirs: &[PathBuf],
    extra_kernel_paths: &[&Path],
) -> Vec<DesktopInstalledApp> {
    let mut apps = Vec::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let mut in_entry = false;
            let mut entry_type = String::new();
            let mut name = String::new();
            let mut exec_raw = String::new();
            let mut no_display = false;
            let mut hidden = false;

            for raw_line in text.lines() {
                let line = raw_line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if line.starts_with('[') && line.ends_with(']') {
                    in_entry = line == "[Desktop Entry]";
                    continue;
                }
                if !in_entry {
                    continue;
                }
                let Some((k, v)) = line.split_once('=') else {
                    continue;
                };
                let k = k.trim();
                let v = v.trim();
                match k {
                    "Type" => entry_type = v.to_string(),
                    "Name" if name.is_empty() => name = v.to_string(),
                    "Exec" if exec_raw.is_empty() => exec_raw = v.to_string(),
                    "NoDisplay" => no_display = v.eq_ignore_ascii_case("true"),
                    "Hidden" => hidden = v.eq_ignore_ascii_case("true"),
                    _ => {}
                }
            }

            if no_display || hidden || (!entry_type.is_empty() && entry_type != "Application") {
                continue;
            }
            let Some((process_name, full_path)) = parse_exec_command(&exec_raw) else {
                continue;
            };
            let app_id = path
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string);
            apps.push(DesktopInstalledApp {
                name: if name.is_empty() { process_name.clone() } else { name },
                process_name,
                path: full_path,
                app_id,
                icon: None,
                protected: false,
                package_family: None,
                is_msix: false,
            });
        }
    }
    normalize_and_dedup_installed_apps(apps, extra_kernel_paths)
}

fn is_windows_helper_executable(stem: &str) -> bool {
    let lower = stem.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    matches!(
        lower.as_str(),
        "7z" | "7za"
            | "7zr"
            | "7zfm"
            | "7zg"
            | "conhost"
            | "createdump"
            | "cscript"
            | "wscript"
            | "msiexec"
            | "regsvr32"
            | "rundll32"
            | "elevate"
            | "squirrel"
            | "update"
    ) || lower.contains("unins")
        || lower.contains("uninstall")
        || lower.contains("crashpad")
        || lower.contains("crashhandler")
        || lower.contains("crashreporter")
        || lower.contains("updater")
        || lower.contains("vcredist")
        || lower.contains("vc_redist")
        || lower.contains("telemetry")
        || lower.contains("watchdog")
        || lower.starts_with("setup")
        || lower.starts_with("install")
        || lower.ends_with("helper")
        || lower.ends_with("_helper")
        || lower.ends_with("-helper")
        || lower.ends_with("updater")
        || lower.ends_with("migrator")
        || lower.ends_with("reporter")
}

fn is_windows_noise_shortcut(stem: &str) -> bool {
    let lower = stem.trim().to_ascii_lowercase();
    lower.is_empty()
        || lower.contains("uninstall")
        || lower.contains("卸载")
        || lower.contains("readme")
        || lower.contains("website")
        || lower.contains("homepage")
        || lower.contains("manual")
        || lower.contains("documentation")
        || lower.contains("release notes")
        || lower.contains("help")
        || lower.contains("帮助")
        || lower.contains("修复")
        || lower.contains("repair")
}

/// Scans Windows Start Menu directories (depth <= 3) for `.lnk` shortcuts that
/// resolve to real `.exe` applications, giving users familiar app display names
/// instead of raw subdirectory utility binaries.
pub fn parse_windows_start_menu_dirs(
    dirs: &[PathBuf],
    extra_kernel_paths: &[&Path],
) -> Vec<DesktopInstalledApp> {
    let mut apps = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = dirs.iter().cloned().map(|d| (d, 0)).collect();

    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                if depth < 3 {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            let is_lnk = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));
            if !is_lnk {
                continue;
            }
            let Some(shortcut_name) = path.file_stem().and_then(|s| s.to_str()).map(str::trim) else {
                continue;
            };
            if is_windows_noise_shortcut(shortcut_name) {
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let Some(target) = parse_lnk_bytes(&bytes) else {
                continue;
            };
            let target_path = Path::new(&target);
            let is_exe = target_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
            if !is_exe {
                continue;
            }
            let Some(file_name) = target_path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let target_stem = target_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(file_name);
            if is_windows_helper_executable(target_stem) {
                continue;
            }
            apps.push(DesktopInstalledApp {
                name: shortcut_name.to_string(),
                process_name: file_name.to_string(),
                path: Some(target),
                app_id: None,
                icon: None,
                protected: false,
                package_family: None,
                is_msix: false,
            });
        }
    }
    normalize_and_dedup_installed_apps(apps, extra_kernel_paths)
}

/// Scans Windows application installation directories (depth <= 2) for top-level
/// `.exe` binaries, skipping common uninstaller/updater/CLI helper binaries.
pub fn parse_windows_app_dirs(
    dirs: &[PathBuf],
    extra_kernel_paths: &[&Path],
) -> Vec<DesktopInstalledApp> {
    let mut apps = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = dirs.iter().cloned().map(|d| (d, 0)).collect();

    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                if depth < 2 {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            let is_exe = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
            if !is_exe {
                continue;
            }
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(file_name)
                .trim();
            if is_windows_helper_executable(stem) {
                continue;
            }
            apps.push(DesktopInstalledApp {
                name: stem.to_string(),
                process_name: file_name.to_string(),
                path: Some(path.to_string_lossy().into_owned()),
                app_id: None,
                icon: None,
                protected: false,
                package_family: None,
                is_msix: false,
            });
        }
    }
    normalize_and_dedup_installed_apps(apps, extra_kernel_paths)
}

/// Converts a Windows MSIX `PackageFullName` (e.g.
/// `Microsoft.WindowsTerminal_1.20.11781.0_x64__8wekyb3d8bbwe`) into its stable
/// `PackageFamilyName` (`Microsoft.WindowsTerminal_8wekyb3d8bbwe`).
pub fn msix_package_full_name_to_family(full_name: &str) -> Option<String> {
    let trimmed = full_name.trim();
    let first_sep = trimmed.find('_')?;
    let last_sep = trimmed.rfind('_')?;
    if first_sep >= last_sep {
        return None;
    }
    let name = trimmed[..first_sep].trim();
    let pub_id = trimmed[last_sep + 1..].trim();
    if name.is_empty() || pub_id.len() != 13 || !pub_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    Some(format!("{name}_{pub_id}"))
}

/// Computes the 13-character Windows Appx/MSIX `PublisherId` from an `Identity/@Publisher`
/// string using Microsoft's documented SHA-256 (UTF-16LE) + Crockford Base32 algorithm.
pub fn compute_msix_publisher_id(publisher: &str) -> String {
    use sha2::{Digest, Sha256};

    const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let mut utf16_le = Vec::with_capacity(publisher.len() * 2);
    for unit in publisher.encode_utf16() {
        utf16_le.extend_from_slice(&unit.to_le_bytes());
    }
    let hash = Sha256::digest(&utf16_le);
    let first8 = &hash[..8];
    let mut bits: u64 = 0;
    let mut bit_count = 0usize;
    let mut out = String::with_capacity(13);
    for &byte in first8 {
        bits = (bits << 8) | u64::from(byte);
        bit_count += 8;
        while bit_count >= 5 {
            bit_count -= 5;
            let idx = ((bits >> bit_count) & 0x1f) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bit_count > 0 {
        let idx = ((bits << (5 - bit_count)) & 0x1f) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

fn read_png_data_uri(path: &Path) -> Option<String> {
    use base64::Engine as _;

    const MAX_ICON_BYTES: u64 = 64 * 1024;
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_ICON_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return None;
    }
    Some(format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(&bytes)
    ))
}

fn resolve_msix_logo_icon(install_dir: &Path, logo_rel: &str) -> Option<String> {
    let normalized = logo_rel.trim().replace('\\', "/");
    if normalized.is_empty() || normalized.contains("..") {
        return None;
    }
    let direct = install_dir.join(&normalized);
    if let Some(uri) = read_png_data_uri(&direct) {
        return Some(uri);
    }
    // MSIX assets often live at `<stem>.scale-100.png` or `<stem>.scale-200.png`.
    let rel_path = Path::new(&normalized);
    let parent = rel_path.parent().unwrap_or_else(|| Path::new(""));
    let stem = rel_path.file_stem().and_then(|s| s.to_str())?;
    let ext = rel_path.extension().and_then(|e| e.to_str()).unwrap_or("png");
    for suffix in ["scale-100", "scale-125", "scale-150", "scale-200", "targetsize-48"] {
        let candidate = install_dir
            .join(parent)
            .join(format!("{stem}.{suffix}.{ext}"));
        if let Some(uri) = read_png_data_uri(&candidate) {
            return Some(uri);
        }
    }
    None
}

fn attr_str(attr: &quick_xml::events::attributes::Attribute<'_>) -> String {
    let raw: &str = attr.value.as_ref();
    quick_xml::escape::unescape(raw)
        .map(|c| c.into_owned())
        .unwrap_or_else(|_| raw.to_string())
}

fn is_unreadable_package_display_name(name: &str) -> bool {
    let s = name.trim();
    if s.is_empty() {
        return true;
    }
    // Raw GUID / UUID: 8-4-4-4-12 hex
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() == 5
        && parts[0].len() == 8
        && parts[1].len() == 4
        && parts[2].len() == 4
        && parts[3].len() == 4
        && parts[4].len() == 12
        && parts
            .iter()
            .all(|p| p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return true;
    }
    // Store hex publisher.product IDs like `60520B029E250.60128636A533`
    if let Some((left, right)) = s.split_once('.') {
        if left.len() >= 8
            && right.len() >= 6
            && left.bytes().all(|b| b.is_ascii_hexdigit())
            && right.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return true;
        }
    }
    false
}

fn is_windows_inbox_system_msix(identity_or_family: &str) -> bool {
    let lower = identity_or_family.trim().to_ascii_lowercase();
    const SYSTEM_PREFIXES: &[&str] = &[
        "windows.",
        "microsoft.windows.shell",
        "microsoft.windows.startmenu",
        "microsoft.windows.cloud",
        "microsoft.windows.search",
        "microsoft.windows.oobe",
        "microsoft.windows.sechealth",
        "microsoft.windows.capture",
        "microsoft.windows.assignedaccess",
        "microsoft.windows.contentdelivery",
        "microsoft.windows.parental",
        "microsoft.windows.people",
        "microsoft.windows.pinning",
        "microsoft.windows.xgpu",
        "microsoft.windows.apprep",
        "microsoft.aad.",
        "microsoft.accountscontrol",
        "microsoft.asynctextservice",
        "microsoft.bioenrollment",
        "microsoft.creddialoghost",
        "microsoft.ecapp",
        "microsoft.lockapp",
        "microsoft.win32webviewhost",
        "microsoft.ui.xaml",
        "microsoft.vclibs",
        "microsoft.net.",
        "microsoft.windowsappruntime",
        "microsoft.services.store",
        "microsoft.advertising",
        "ncsiuwpapp",
    ];
    SYSTEM_PREFIXES.iter().any(|p| lower.starts_with(p))
}

/// Parses a Windows `AppxManifest.xml` into installed MSIX app entries (R3).
/// Filters out framework/resource packages, hidden `AppListEntry="none"` system
/// shell hosts, inbox dialogs, and unreadable raw GUID/hex package identifiers.
pub fn parse_windows_msix_manifest(
    manifest_xml: &str,
    install_dir: Option<&Path>,
    package_family_override: Option<&str>,
    extra_kernel_paths: &[&Path],
) -> Vec<DesktopInstalledApp> {
    use quick_xml::Reader;
    use quick_xml::events::Event;

    let mut reader = Reader::from_str(manifest_xml);
    reader.config_mut().trim_text(true);

    let mut identity_name = String::new();
    let mut identity_publisher = String::new();
    let mut display_name = String::new();
    let mut logo_rel = String::new();
    let mut is_framework_or_resource = false;
    // (executable, optional display_name, hidden_from_app_list)
    let mut executables: Vec<(String, Option<String>, bool)> = Vec::new();
    let mut in_display_name = false;
    let mut in_logo = false;
    let mut in_framework = false;
    let mut in_resource_package = false;
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let local_name = e.local_name().as_ref().to_string();
                match local_name.as_str() {
                    "Identity" => {
                        for attr in e.attributes().flatten() {
                            let k = attr.key.local_name();
                            let v = attr_str(&attr);
                            if k.as_ref() == "Name" && identity_name.is_empty() {
                                identity_name = v;
                            } else if k.as_ref() == "Publisher" && identity_publisher.is_empty() {
                                identity_publisher = v;
                            }
                        }
                    }
                    "DisplayName" => in_display_name = true,
                    "Logo" => in_logo = true,
                    "Framework" => in_framework = true,
                    "ResourcePackage" => in_resource_package = true,
                    "Application" => {
                        let mut exe = String::new();
                        for attr in e.attributes().flatten() {
                            if attr.key.local_name().as_ref() == "Executable" {
                                exe = attr_str(&attr);
                            }
                        }
                        if !exe.is_empty() {
                            executables.push((exe, None, false));
                        }
                    }
                    "VisualElements" => {
                        let mut ve_display = None;
                        let mut ve_logo = None;
                        let mut hidden = false;
                        for attr in e.attributes().flatten() {
                            let k = attr.key.local_name();
                            let v = attr_str(&attr);
                            if k.as_ref() == "DisplayName" && !v.starts_with("ms-resource:") && !v.is_empty() {
                                ve_display = Some(v);
                            } else if k.as_ref() == "AppListEntry" && v.eq_ignore_ascii_case("none") {
                                hidden = true;
                            } else if (k.as_ref() == "Square44x44Logo" || k.as_ref() == "Square150x150Logo")
                                && ve_logo.is_none()
                                && !v.is_empty()
                            {
                                ve_logo = Some(v);
                            }
                        }
                        if let Some(last) = executables.last_mut() {
                            if last.1.is_none() {
                                last.1 = ve_display;
                            }
                            last.2 |= hidden;
                        }
                        if logo_rel.is_empty() {
                            if let Some(l) = ve_logo {
                                logo_rel = l;
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) => {
                let local_name = e.local_name().as_ref().to_string();
                match local_name.as_str() {
                    "Identity" => {
                        for attr in e.attributes().flatten() {
                            let k = attr.key.local_name();
                            let v = attr_str(&attr);
                            if k.as_ref() == "Name" && identity_name.is_empty() {
                                identity_name = v;
                            } else if k.as_ref() == "Publisher" && identity_publisher.is_empty() {
                                identity_publisher = v;
                            }
                        }
                    }
                    "Application" => {
                        let mut exe = String::new();
                        for attr in e.attributes().flatten() {
                            if attr.key.local_name().as_ref() == "Executable" {
                                exe = attr_str(&attr);
                            }
                        }
                        if !exe.is_empty() {
                            executables.push((exe, None, false));
                        }
                    }
                    "VisualElements" => {
                        let mut ve_display = None;
                        let mut ve_logo = None;
                        let mut hidden = false;
                        for attr in e.attributes().flatten() {
                            let k = attr.key.local_name();
                            let v = attr_str(&attr);
                            if k.as_ref() == "DisplayName" && !v.starts_with("ms-resource:") && !v.is_empty() {
                                ve_display = Some(v);
                            } else if k.as_ref() == "AppListEntry" && v.eq_ignore_ascii_case("none") {
                                hidden = true;
                            } else if (k.as_ref() == "Square44x44Logo" || k.as_ref() == "Square150x150Logo")
                                && ve_logo.is_none()
                                && !v.is_empty()
                            {
                                ve_logo = Some(v);
                            }
                        }
                        if let Some(last) = executables.last_mut() {
                            if last.1.is_none() {
                                last.1 = ve_display;
                            }
                            last.2 |= hidden;
                        }
                        if logo_rel.is_empty() {
                            if let Some(l) = ve_logo {
                                logo_rel = l;
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(e)) => {
                let raw_text: &str = e.as_ref();
                let text = quick_xml::escape::unescape(raw_text)
                    .map(|c| c.into_owned())
                    .unwrap_or_else(|_| raw_text.to_string());
                let s = text.trim();
                if in_display_name && display_name.is_empty() && !s.starts_with("ms-resource:") {
                    display_name = s.to_string();
                } else if in_logo && logo_rel.is_empty() && !s.is_empty() {
                    logo_rel = s.to_string();
                } else if (in_framework || in_resource_package) && s.eq_ignore_ascii_case("true") {
                    is_framework_or_resource = true;
                }
            }
            Ok(Event::End(ref e)) => {
                let local_name = e.local_name();
                if local_name.as_ref() == "DisplayName" {
                    in_display_name = false;
                } else if local_name.as_ref() == "Logo" {
                    in_logo = false;
                } else if local_name.as_ref() == "Framework" {
                    in_framework = false;
                } else if local_name.as_ref() == "ResourcePackage" {
                    in_resource_package = false;
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }

    if is_framework_or_resource {
        return Vec::new();
    }

    let family = package_family_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            if !identity_name.is_empty() && !identity_publisher.is_empty() {
                Some(format!(
                    "{identity_name}_{}",
                    compute_msix_publisher_id(&identity_publisher)
                ))
            } else {
                None
            }
        });

    let Some(package_family) = family else {
        return Vec::new();
    };

    if is_windows_inbox_system_msix(&package_family) || is_windows_inbox_system_msix(&identity_name) {
        return Vec::new();
    }

    let icon = install_dir.and_then(|dir| resolve_msix_logo_icon(dir, &logo_rel));
    let mut apps = Vec::new();
    for (exe_rel, app_display, hidden) in executables {
        if hidden {
            continue;
        }
        let cleaned_rel = exe_rel.trim().replace('/', "\\");
        let process_name = cleaned_rel
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(&cleaned_rel)
            .trim()
            .to_string();
        if process_name.is_empty() {
            continue;
        }
        let full_path = install_dir.map(|dir| {
            dir.join(cleaned_rel.replace('\\', "/"))
                .to_string_lossy()
                .into_owned()
        });
        let name = app_display
            .or_else(|| (!display_name.is_empty()).then(|| display_name.clone()))
            .or_else(|| (!identity_name.is_empty()).then(|| identity_name.clone()))
            .unwrap_or_else(|| process_name.clone());
        if is_unreadable_package_display_name(&name) {
            continue;
        }
        apps.push(DesktopInstalledApp {
            name,
            process_name,
            path: full_path,
            app_id: Some(package_family.clone()),
            icon: icon.clone(),
            protected: false,
            package_family: Some(package_family.clone()),
            is_msix: true,
        });
    }

    normalize_and_dedup_installed_apps(apps, extra_kernel_paths)
}

/// Parses a Windows `.lnk` (MS-SHLLINK binary format) byte slice and extracts
/// the resolved target path from `LinkInfo` or `StringData` (`RELATIVE_PATH`).
pub fn parse_lnk_bytes(data: &[u8]) -> Option<String> {
    if data.len() < 76 {
        return None;
    }
    let header_size = u32::from_le_bytes(data[0..4].try_into().ok()?);
    if header_size != 0x0000_004C {
        return None;
    }
    // Shell Link CLSID: 00021401-0000-0000-C000-000000000046
    const LNK_CLSID: [u8; 16] = [
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ];
    if data[4..20] != LNK_CLSID {
        return None;
    }
    let flags = u32::from_le_bytes(data[20..24].try_into().ok()?);
    let has_id_list = (flags & 0x01) != 0;
    let has_link_info = (flags & 0x02) != 0;
    let has_name = (flags & 0x04) != 0;
    let has_relative_path = (flags & 0x08) != 0;
    let is_unicode = (flags & 0x80) != 0;

    let mut pos = 76usize;
    if has_id_list {
        if pos + 2 > data.len() {
            return None;
        }
        let id_list_size = u16::from_le_bytes(data[pos..pos + 2].try_into().ok()?) as usize;
        pos = pos.checked_add(2)?.checked_add(id_list_size)?;
        if pos > data.len() {
            return None;
        }
    }

    if has_link_info {
        if pos + 4 > data.len() {
            return None;
        }
        let link_info_size = u32::from_le_bytes(data[pos..pos + 4].try_into().ok()?) as usize;
        if link_info_size >= 28 && pos.checked_add(link_info_size).is_some_and(|e| e <= data.len())
        {
            let info = &data[pos..pos + link_info_size];
            let li_header_size = u32::from_le_bytes(info[4..8].try_into().ok()?) as usize;
            let li_flags = u32::from_le_bytes(info[8..12].try_into().ok()?);
            if (li_flags & 0x01) != 0 {
                // Prefer Unicode offsets when LinkInfoHeaderSize >= 0x24.
                if li_header_size >= 0x24 && info.len() >= 0x24 {
                    let base_off = u32::from_le_bytes(info[28..32].try_into().ok()?) as usize;
                    let suffix_off = u32::from_le_bytes(info[32..36].try_into().ok()?) as usize;
                    if let Some(base) = read_utf16le_z(info, base_off) {
                        let suffix = read_utf16le_z(info, suffix_off).unwrap_or_default();
                        let combined = join_lnk_parts(&base, &suffix);
                        if !combined.is_empty() {
                            return Some(combined);
                        }
                    }
                }
                let base_off = u32::from_le_bytes(info[16..20].try_into().ok()?) as usize;
                let suffix_off = u32::from_le_bytes(info[24..28].try_into().ok()?) as usize;
                if let Some(base) = read_ascii_z(info, base_off) {
                    let suffix = read_ascii_z(info, suffix_off).unwrap_or_default();
                    let combined = join_lnk_parts(&base, &suffix);
                    if !combined.is_empty() {
                        return Some(combined);
                    }
                }
            }
        }
        pos = pos.checked_add(link_info_size)?;
    }

    // Fallback to StringData RELATIVE_PATH.
    if has_name {
        pos = skip_counted_string(data, pos, is_unicode)?;
    }
    if has_relative_path {
        let (rel, _) = read_counted_string(data, pos, is_unicode)?;
        let trimmed = rel.trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

fn read_ascii_z(buf: &[u8], offset: usize) -> Option<String> {
    if offset == 0 || offset >= buf.len() {
        return None;
    }
    let slice = &buf[offset..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    Some(String::from_utf8_lossy(&slice[..end]).trim().to_string())
}

fn read_utf16le_z(buf: &[u8], offset: usize) -> Option<String> {
    if offset == 0 || offset + 2 > buf.len() {
        return None;
    }
    let mut units = Vec::new();
    let mut idx = offset;
    while idx + 2 <= buf.len() {
        let u = u16::from_le_bytes([buf[idx], buf[idx + 1]]);
        if u == 0 {
            break;
        }
        units.push(u);
        idx += 2;
    }
    Some(String::from_utf16_lossy(&units).trim().to_string())
}

fn skip_counted_string(buf: &[u8], pos: usize, unicode: bool) -> Option<usize> {
    read_counted_string(buf, pos, unicode).map(|(_, next)| next)
}

fn read_counted_string(buf: &[u8], pos: usize, unicode: bool) -> Option<(String, usize)> {
    if pos + 2 > buf.len() {
        return None;
    }
    let count = u16::from_le_bytes([buf[pos], buf[pos + 1]]) as usize;
    let start = pos + 2;
    if unicode {
        let byte_len = count.checked_mul(2)?;
        let end = start.checked_add(byte_len)?;
        if end > buf.len() {
            return None;
        }
        let units: Vec<u16> = buf[start..end]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some((String::from_utf16_lossy(&units), end))
    } else {
        let end = start.checked_add(count)?;
        if end > buf.len() {
            return None;
        }
        Some((String::from_utf8_lossy(&buf[start..end]).into_owned(), end))
    }
}

fn join_lnk_parts(base: &str, suffix: &str) -> String {
    let base = base.trim();
    let suffix = suffix.trim();
    if suffix.is_empty() {
        base.to_string()
    } else if base.ends_with(['\\', '/']) {
        format!("{base}{suffix}")
    } else {
        format!("{base}\\{suffix}")
    }
}

/// Parses the data payload of a Windows `IO_REPARSE_TAG_APPEXECLINK` (0x8000001B)
/// reparse point: `u32 version` followed by NUL-terminated UTF-16LE strings
/// `(PackageFamilyName, AppUserModelId, TargetExePath, ...)`.
pub fn parse_app_exec_link_payload(payload: &[u8]) -> Option<AppExecLinkInfo> {
    if payload.len() < 8 {
        return None;
    }
    let _version = u32::from_le_bytes(payload[0..4].try_into().ok()?);
    let mut strings = Vec::new();
    let mut cur = Vec::new();
    for chunk in payload[4..].chunks_exact(2) {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            strings.push(String::from_utf16_lossy(&cur));
            cur.clear();
            if strings.len() >= 3 {
                break;
            }
        } else {
            cur.push(u);
        }
    }
    if strings.len() < 3 {
        return None;
    }
    let package_family = strings[0].trim().to_string();
    let app_user_model_id = strings[1].trim().to_string();
    let target_exe = strings[2].trim().to_string();
    if package_family.is_empty() || target_exe.is_empty() {
        return None;
    }
    Some(AppExecLinkInfo {
        package_family,
        app_user_model_id,
        target_exe,
    })
}

/// Inspects a `.msix` or `.msixbundle` archive to extract its `PackageFamilyName`,
/// display name, and primary executable (R3).
pub fn resolve_msix_archive(
    path: &Path,
    extra_kernel_paths: &[&Path],
) -> Result<ResolvedAppTarget, String> {
    use std::io::Read;

    let file = std::fs::File::open(path).map_err(|err| format!("无法打开 MSIX 文件: {err}"))?;
    let mut archive =
        zip::ZipArchive::new(file).map_err(|err| format!("无法解析 MSIX 压缩包: {err}"))?;

    // 1) Direct `.msix` containing `AppxManifest.xml`.
    if let Ok(manifest) = archive.by_name("AppxManifest.xml") {
        let mut xml = String::new();
        manifest
            .take(512 * 1024)
            .read_to_string(&mut xml)
            .map_err(|err| format!("读取 AppxManifest.xml 失败: {err}"))?;
        let apps = parse_windows_msix_manifest(&xml, None, None, extra_kernel_paths);
        if let Some(app) = apps.into_iter().next() {
            return Ok(ResolvedAppTarget {
                kind: ResolvedAppTargetKind::MsixPackage,
                display_name: app.name,
                process_name: Some(app.process_name),
                path: None,
                package_family: app.package_family,
                icon: app.icon,
                protected: app.protected,
            });
        }
    }

    // 2) `.msixbundle`: look for `AppxMetadata/AppxBundleManifest.xml` or nested `.msix`.
    let mut bundle_xml = None;
    for i in 0..archive.len() {
        if let Ok(entry) = archive.by_index(i) {
            let name = entry.name().to_ascii_lowercase();
            if name.ends_with("appxbundlemanifest.xml") {
                let mut xml = String::new();
                if entry.take(512 * 1024).read_to_string(&mut xml).is_ok() {
                    bundle_xml = Some(xml);
                    break;
                }
            }
        }
    }
    if let Some(xml) = bundle_xml {
        if let Some((name, publisher)) = extract_msix_identity(&xml) {
            let family = format!("{name}_{}", compute_msix_publisher_id(&publisher));
            let protected = is_protected_process(&name, None, extra_kernel_paths);
            return Ok(ResolvedAppTarget {
                kind: ResolvedAppTargetKind::MsixPackage,
                display_name: name,
                process_name: None,
                path: None,
                package_family: Some(family),
                icon: None,
                protected,
            });
        }
    }

    Err("该 MSIX 文件中未找到有效的 AppxManifest.xml 或 Identity 信息".to_string())
}

fn extract_msix_identity(xml: &str) -> Option<(String, String)> {
    use quick_xml::Reader;
    use quick_xml::events::Event;

    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) | Ok(Event::Empty(ref e)) => {
                if e.local_name().as_ref() == "Identity" {
                    let mut name = String::new();
                    let mut publisher = String::new();
                    for attr in e.attributes().flatten() {
                        let k = attr.key.local_name();
                        let v = attr_str(&attr);
                        if k.as_ref() == "Name" {
                            name = v;
                        } else if k.as_ref() == "Publisher" {
                            publisher = v;
                        }
                    }
                    if !name.is_empty() && !publisher.is_empty() {
                        return Some((name, publisher));
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    None
}

/// Resolves a user-browsed local file (`.lnk`, `.msix`, `.msixbundle`, Windows
/// `AppExecLink`, `.exe`, macOS `.app`, Linux `.desktop`, or directory) into
/// normalized matching fields while preserving anti-loop protection (R3).
pub fn resolve_app_file(
    path: &Path,
    extra_kernel_paths: &[&Path],
) -> Result<ResolvedAppTarget, String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    // Windows AppExecLink reparse point check (`%LOCALAPPDATA%\Microsoft\WindowsApps\*.exe`).
    #[cfg(target_os = "windows")]
    if let Some(info) = windows::read_app_exec_link(path) {
        let process_name = Path::new(&info.target_exe)
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string);
        let display_name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&info.package_family)
            .to_string();
        let protected = is_protected_process(
            process_name.as_deref().unwrap_or(&display_name),
            Some(&info.target_exe),
            extra_kernel_paths,
        );
        return Ok(ResolvedAppTarget {
            kind: ResolvedAppTargetKind::AppExecLink,
            display_name,
            process_name,
            path: Some(info.target_exe),
            package_family: Some(info.package_family),
            icon: None,
            protected,
        });
    }

    if matches!(ext.as_str(), "msix" | "msixbundle" | "appx" | "appxbundle") {
        return resolve_msix_archive(path, extra_kernel_paths);
    }

    if ext == "lnk" {
        let bytes =
            std::fs::read(path).map_err(|err| format!("读取 .lnk 快捷方式失败: {err}"))?;
        let raw_target = parse_lnk_bytes(&bytes)
            .ok_or_else(|| "无法从 .lnk 快捷方式解析目标可执行路径".to_string())?;
        let is_win_abs = {
            let b = raw_target.as_bytes();
            (b.len() >= 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && (b[2] == b'\\' || b[2] == b'/'))
                || raw_target.starts_with(r"\\")
        };
        let target_path = {
            let p = PathBuf::from(&raw_target);
            if p.is_absolute() || is_win_abs {
                p
            } else if let Some(parent) = path.parent() {
                parent.join(p)
            } else {
                p
            }
        };
        let target_str = target_path.to_string_lossy().into_owned();
        let process_name = target_str
            .rsplit(['\\', '/'])
            .next()
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let display_name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .or(process_name.as_deref())
            .unwrap_or("Shortcut")
            .to_string();
        let protected = is_protected_process(
            process_name.as_deref().unwrap_or(&display_name),
            Some(&target_str),
            extra_kernel_paths,
        );
        return Ok(ResolvedAppTarget {
            kind: ResolvedAppTargetKind::Shortcut,
            display_name,
            process_name,
            path: Some(target_str),
            package_family: None,
            icon: None,
            protected,
        });
    }

    if ext == "app" && path.is_dir() {
        if let Some(parent) = path.parent() {
            let bundles = parse_macos_app_bundles(&[parent.to_path_buf()], extra_kernel_paths);
            if let Some(found) = bundles.into_iter().find(|a| {
                a.path
                    .as_deref()
                    .is_some_and(|p| p.starts_with(&*path.to_string_lossy()))
            }) {
                return Ok(ResolvedAppTarget {
                    kind: ResolvedAppTargetKind::Executable,
                    display_name: found.name,
                    process_name: Some(found.process_name),
                    path: found.path,
                    package_family: None,
                    icon: found.icon,
                    protected: found.protected,
                });
            }
        }
    }

    if ext == "desktop" && path.is_file() {
        if let Some(parent) = path.parent() {
            let apps = parse_linux_desktop_dirs(&[parent.to_path_buf()], extra_kernel_paths);
            let file_name = path.file_name().and_then(|n| n.to_str());
            if let Some(found) = apps
                .into_iter()
                .find(|a| a.app_id.as_deref() == file_name)
            {
                return Ok(ResolvedAppTarget {
                    kind: ResolvedAppTargetKind::Executable,
                    display_name: found.name,
                    process_name: Some(found.process_name),
                    path: found.path,
                    package_family: None,
                    icon: found.icon,
                    protected: found.protected,
                });
            }
        }
    }

    if path.is_dir() {
        let dir_str = path.to_string_lossy().into_owned();
        let display_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&dir_str)
            .to_string();
        return Ok(ResolvedAppTarget {
            kind: ResolvedAppTargetKind::Directory,
            display_name,
            process_name: None,
            path: Some(dir_str),
            package_family: None,
            icon: None,
            protected: false,
        });
    }

    let path_str = path.to_string_lossy().into_owned();
    let process_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string);
    let display_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .or(process_name.as_deref())
        .unwrap_or(&path_str)
        .to_string();
    let protected = is_protected_process(
        process_name.as_deref().unwrap_or(&display_name),
        Some(&path_str),
        extra_kernel_paths,
    );
    Ok(ResolvedAppTarget {
        kind: ResolvedAppTargetKind::Executable,
        display_name,
        process_name,
        path: Some(path_str),
        package_family: None,
        icon: None,
        protected,
    })
}

fn scan_host_installed_apps(extra_kernel_paths: &[&Path]) -> Vec<DesktopInstalledApp> {
    #[cfg(target_os = "macos")]
    {
        let mut dirs = vec![
            PathBuf::from("/Applications"),
            PathBuf::from("/System/Applications"),
        ];
        if let Some(home) = std::env::var_os("HOME") {
            dirs.push(PathBuf::from(home).join("Applications"));
        }
        return parse_macos_app_bundles(&dirs, extra_kernel_paths);
    }

    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        let mut dirs = vec![
            PathBuf::from("/usr/share/applications"),
            PathBuf::from("/usr/local/share/applications"),
            PathBuf::from("/var/lib/flatpak/exports/share/applications"),
        ];
        if let Some(home) = std::env::var_os("HOME") {
            let h = PathBuf::from(home);
            dirs.push(h.join(".local/share/applications"));
            dirs.push(h.join(".local/share/flatpak/exports/share/applications"));
        }
        return parse_linux_desktop_dirs(&dirs, extra_kernel_paths);
    }

    #[cfg(target_os = "windows")]
    {
        // Prefer Start Menu shortcuts first for clean human-readable app names,
        // then filtered user MSIX packages, then top-level installed binaries.
        let mut start_menu_dirs = Vec::new();
        if let Some(pd) = std::env::var_os("ProgramData") {
            start_menu_dirs.push(
                PathBuf::from(pd)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs"),
            );
        }
        if let Some(roaming) = std::env::var_os("APPDATA") {
            start_menu_dirs.push(
                PathBuf::from(roaming)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs"),
            );
        }
        let mut combined = parse_windows_start_menu_dirs(&start_menu_dirs, extra_kernel_paths);
        combined.extend(windows::enumerate_installed_msix_apps(extra_kernel_paths));

        let mut dirs = Vec::new();
        for env_key in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(val) = std::env::var_os(env_key) {
                dirs.push(PathBuf::from(val));
            }
        }
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            dirs.push(PathBuf::from(local).join("Programs"));
        }
        combined.extend(parse_windows_app_dirs(&dirs, extra_kernel_paths));
        return normalize_and_dedup_installed_apps(combined, extra_kernel_paths);
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "windows",
        all(target_os = "linux", not(target_os = "android"))
    )))]
    {
        let _ = extra_kernel_paths;
        Vec::new()
    }
}

/// Scans installed desktop applications with in-memory TTL caching and
/// graceful permission degradation (R8). Never blocks or affects running
/// process enumeration.
pub fn list_desktop_installed_apps(
    packet_tunnel: bool,
    force_refresh: bool,
    extra_kernel_paths: &[&Path],
) -> DesktopInstalledAppList {
    if packet_tunnel {
        return DesktopInstalledAppList {
            supported: false,
            reason: Some("sandbox".to_string()),
            cached: false,
            apps: Vec::new(),
        };
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = (force_refresh, extra_kernel_paths);
        return DesktopInstalledAppList {
            supported: false,
            reason: Some("platform".to_string()),
            cached: false,
            apps: Vec::new(),
        };
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "windows",
        all(target_os = "linux", not(target_os = "android"))
    ))]
    {
        if !force_refresh {
            if let Ok(guard) = installed_apps_cache().lock() {
                if let Some((ts, ref apps)) = *guard {
                    if ts.elapsed() < INSTALLED_APPS_CACHE_TTL {
                        return DesktopInstalledAppList {
                            supported: true,
                            reason: None,
                            cached: true,
                            apps: apps.clone(),
                        };
                    }
                }
            }
        }
        let scanned = scan_host_installed_apps(extra_kernel_paths);
        if let Ok(mut guard) = installed_apps_cache().lock() {
            *guard = Some((Instant::now(), scanned.clone()));
        }
        DesktopInstalledAppList {
            supported: true,
            reason: None,
            cached: false,
            apps: scanned,
        }
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "windows",
        target_os = "linux",
        target_os = "android",
        target_os = "ios"
    )))]
    {
        let _ = (force_refresh, extra_kernel_paths);
        DesktopInstalledAppList {
            supported: false,
            reason: Some("platform".to_string()),
            cached: false,
            apps: Vec::new(),
        }
    }
}

/// Enumerates running desktop processes for split routing.
///
/// When `packet_tunnel` is `true` (macOS Packet Tunnel App Sandbox) or on mobile
/// platforms, returns `supported = false` with an explicit reason instead of
/// returning a misleading empty list.
pub fn list_desktop_processes(
    packet_tunnel: bool,
    extra_kernel_paths: &[&Path],
) -> DesktopProcessList {
    if packet_tunnel {
        return DesktopProcessList {
            supported: false,
            reason: Some("sandbox".to_string()),
            processes: Vec::new(),
        };
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = extra_kernel_paths;
        return DesktopProcessList {
            supported: false,
            reason: Some("platform".to_string()),
            processes: Vec::new(),
        };
    }

    #[cfg(target_os = "macos")]
    {
        match macos::enumerate_processes_detailed() {
            Some(raw) => DesktopProcessList {
                supported: true,
                reason: None,
                processes: normalize_and_dedup_processes_detailed(raw, extra_kernel_paths),
            },
            None => DesktopProcessList {
                supported: false,
                reason: Some("sandbox".to_string()),
                processes: Vec::new(),
            },
        }
    }

    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        let raw = read_linux_proc_dir_detailed(Path::new("/proc"));
        DesktopProcessList {
            supported: true,
            reason: None,
            processes: normalize_and_dedup_processes_detailed(raw, extra_kernel_paths),
        }
    }

    #[cfg(target_os = "windows")]
    {
        let raw = windows::enumerate_processes_detailed();
        DesktopProcessList {
            supported: true,
            reason: None,
            processes: normalize_and_dedup_processes_detailed(raw, extra_kernel_paths),
        }
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "windows",
        target_os = "linux",
        target_os = "android",
        target_os = "ios"
    )))]
    {
        let _ = extra_kernel_paths;
        DesktopProcessList {
            supported: false,
            reason: Some("platform".to_string()),
            processes: Vec::new(),
        }
    }
}

/// Parses a Linux-style `/proc` directory (`<root>/<pid>/{exe,comm,cmdline,cwd}`)
/// into detailed [`RawProcessRecord`] entries including cmdline & CWD for shared runtimes.
pub fn read_linux_proc_dir_detailed(proc_root: &Path) -> Vec<RawProcessRecord> {
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid_str) = file_name.to_str() else {
            continue;
        };
        if !pid_str.bytes().all(|b| b.is_ascii_digit()) || pid_str.is_empty() {
            continue;
        }
        let pid = pid_str.parse::<u32>().unwrap_or(0);
        let pid_dir = entry.path();
        let exe_path = std::fs::read_link(pid_dir.join("exe"))
            .ok()
            .and_then(|p| p.to_str().map(str::to_string))
            .map(|s| {
                s.strip_suffix(" (deleted)")
                    .unwrap_or(&s)
                    .trim()
                    .to_string()
            })
            .filter(|s| !s.is_empty());

        let comm = std::fs::read_to_string(pid_dir.join("comm"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let raw_cmdline_bytes = std::fs::read(pid_dir.join("cmdline")).ok();
        if exe_path.is_none() {
            let cmdline_empty = raw_cmdline_bytes
                .as_ref()
                .map(|bytes| bytes.iter().all(|&b| b == 0))
                .unwrap_or(false);
            if cmdline_empty {
                continue;
            }
        }

        let name = exe_path
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .or(comm);

        if let Some(name) = name {
            let (cmdline, cwd) = if is_shared_runtime(&name) {
                let cmd = raw_cmdline_bytes
                    .as_deref()
                    .map(|bytes| {
                        bytes
                            .split(|&b| b == 0)
                            .filter(|part| !part.is_empty())
                            .map(|part| String::from_utf8_lossy(part).into_owned())
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .filter(|s| !s.is_empty());
                let cwd = std::fs::read_link(pid_dir.join("cwd"))
                    .ok()
                    .and_then(|p| p.to_str().map(str::to_string))
                    .filter(|s| !s.is_empty());
                (cmd, cwd)
            } else {
                (None, None)
            };
            rows.push(RawProcessRecord {
                pid,
                name,
                path: exe_path,
                cmdline,
                cwd,
                msix_package_family: None,
            });
        }
    }
    rows
}

/// Parses a Linux-style `/proc` directory (`<root>/<pid>/{exe,comm,cmdline}`)
/// into raw `(process_name, optional_exe_path)` tuples.
///
/// Kept platform-independent so unit tests can verify Linux `/proc` parsing on
/// every host OS using temporary fixtures.
pub fn read_linux_proc_dir(proc_root: &Path) -> Vec<(String, Option<String>)> {
    read_linux_proc_dir_detailed(proc_root)
        .into_iter()
        .map(|r| (r.name, r.path))
        .collect()
}

/// Parses a macOS `sysctl(KERN_PROCARGS2)` raw buffer into a space-joined
/// command-line string, stopping strictly after `argc` arguments so environment
/// variables (`envp`) are never read.
pub(crate) fn parse_macos_procargs2(buf: &[u8]) -> Option<String> {
    if buf.len() < 4 {
        return None;
    }
    let argc = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if argc <= 0 {
        return None;
    }
    let argc = (argc as usize).min(1024);
    let mut pos = 4usize;

    // 1) Skip `exec_path` up to its terminating NUL.
    while pos < buf.len() && buf[pos] != 0 {
        pos += 1;
    }
    // 2) Skip NUL alignment padding between `exec_path` and `argv[0]`.
    while pos < buf.len() && buf[pos] == 0 {
        pos += 1;
    }

    // 3) Read exactly `argc` NUL-terminated argument strings (never read `envp`).
    let mut args = Vec::with_capacity(argc.min(32));
    for _ in 0..argc {
        if pos >= buf.len() {
            break;
        }
        let start = pos;
        while pos < buf.len() && buf[pos] != 0 {
            pos += 1;
        }
        if pos > start {
            args.push(String::from_utf8_lossy(&buf[start..pos]).into_owned());
        }
        if pos < buf.len() {
            pos += 1;
        }
    }
    if args.is_empty() {
        None
    } else {
        Some(args.join(" "))
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{CStr, OsStr};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use super::{RawProcessRecord, is_shared_runtime, parse_macos_procargs2};

    const MAX_PIDS: usize = 65_536;
    const MAX_PROCARGS_BYTES: usize = 256 * 1024;

    fn read_process_cmdline(pid: libc::pid_t) -> Option<String> {
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
        let mut size: libc::size_t = 0;
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                std::ptr::null_mut(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || size == 0 {
            return None;
        }
        let cap = size.saturating_add(1024).min(MAX_PROCARGS_BYTES);
        let mut buf = vec![0u8; cap];
        let mut out_len = cap;
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                buf.as_mut_ptr().cast(),
                &mut out_len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || out_len < std::mem::size_of::<libc::c_int>() {
            return None;
        }
        parse_macos_procargs2(&buf[..out_len.min(buf.len())])
    }

    fn read_process_cwd(pid: libc::pid_t) -> Option<String> {
        let mut vpi: libc::proc_vnodepathinfo = unsafe { std::mem::zeroed() };
        let expected = std::mem::size_of::<libc::proc_vnodepathinfo>() as libc::c_int;
        let written = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDVNODEPATHINFO,
                0,
                (&mut vpi as *mut libc::proc_vnodepathinfo).cast(),
                expected,
            )
        };
        if written != expected {
            return None;
        }
        let ptr = vpi.pvi_cdir.vip_path.as_ptr().cast::<u8>();
        let len = std::mem::size_of_val(&vpi.pvi_cdir.vip_path);
        let raw_bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
        let bytes = CStr::from_bytes_until_nul(raw_bytes).ok()?.to_bytes();
        if bytes.is_empty() {
            return None;
        }
        Some(OsStr::from_bytes(bytes).to_string_lossy().into_owned())
    }

    /// Returns `None` if `proc_listallpids` fails (for instance inside an App Sandbox).
    pub(super) fn enumerate_processes_detailed() -> Option<Vec<RawProcessRecord>> {
        let estimated = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
        if estimated <= 0 {
            return None;
        }
        let cap = ((estimated as usize).saturating_add(64)).min(MAX_PIDS);
        let mut pids = vec![0 as libc::pid_t; cap];
        let byte_len = (pids.len() * std::mem::size_of::<libc::pid_t>()) as libc::c_int;
        let count = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), byte_len) };
        if count <= 0 {
            return None;
        }
        let actual = (count as usize).min(pids.len());
        let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let mut rows = Vec::with_capacity(actual);

        for &pid in &pids[..actual] {
            if pid <= 0 {
                continue;
            }
            let len = unsafe {
                libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32)
            };
            if len <= 0 {
                continue;
            }
            let bytes = match CStr::from_bytes_until_nul(&buf) {
                Ok(cstr) => cstr.to_bytes(),
                Err(_) => &buf[..(len as usize).min(buf.len())],
            };
            if bytes.is_empty() {
                continue;
            }
            let path = Path::new(OsStr::from_bytes(bytes));
            let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                continue;
            };
            let full_path = path.to_string_lossy().into_owned();
            let (cmdline, cwd) = if is_shared_runtime(&name) {
                (read_process_cmdline(pid), read_process_cwd(pid))
            } else {
                (None, None)
            };
            rows.push(RawProcessRecord {
                pid: pid as u32,
                name,
                path: Some(full_path),
                cmdline,
                cwd,
                msix_package_family: None,
            });
        }

        Some(rows)
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use std::ffi::c_void;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};

    use super::{
        AppExecLinkInfo, DesktopInstalledApp, RawProcessRecord, is_shared_runtime,
        msix_package_full_name_to_family, parse_app_exec_link_payload, parse_windows_msix_manifest,
    };

    type Handle = *mut c_void;
    type HKey = *mut c_void;

    const TH32CS_SNAPPROCESS: u32 = 0x2;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    const PROCESS_VM_READ: u32 = 0x0010;
    const MAX_PATH_CHARS: usize = 32_768;
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const ERROR_NO_MORE_ITEMS: u32 = 259;

    const HKEY_CURRENT_USER: HKey = 0x8000_0001usize as HKey;
    const KEY_READ: u32 = 0x20019;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;

    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_SHARE_READ: u32 = 1;
    const FILE_SHARE_WRITE: u32 = 2;
    const FILE_SHARE_DELETE: u32 = 4;
    const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00A8;
    const IO_REPARSE_TAG_APPEXECLINK: u32 = 0x8000_001B;

    #[repr(C)]
    struct ProcessEntry {
        size: u32,
        usage: u32,
        process_id: u32,
        default_heap_id: usize,
        module_id: u32,
        threads: u32,
        parent_process_id: u32,
        priority_class_base: i32,
        flags: u32,
        exe_file: [u16; 260],
    }

    #[repr(C)]
    struct ProcessBasicInformation {
        reserved1: *mut c_void,
        peb_base_address: *mut c_void,
        reserved2: [*mut c_void; 2],
        unique_process_id: usize,
        reserved3: *mut c_void,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
        fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry) -> i32;
        fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry) -> i32;
        fn OpenProcess(access: u32, inherit: i32, process_id: u32) -> Handle;
        fn QueryFullProcessImageNameW(
            process: Handle,
            flags: u32,
            name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn GetPackageFamilyName(
            process: Handle,
            package_family_name_length: *mut u32,
            package_family_name: *mut u16,
        ) -> i32;
        fn ReadProcessMemory(
            process: Handle,
            base_address: *const c_void,
            buffer: *mut c_void,
            size: usize,
            number_of_bytes_read: *mut usize,
        ) -> i32;
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *mut c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: Handle,
        ) -> Handle;
        fn DeviceIoControl(
            device: Handle,
            io_control_code: u32,
            in_buffer: *mut c_void,
            in_buffer_size: u32,
            out_buffer: *mut c_void,
            out_buffer_size: u32,
            bytes_returned: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryInformationProcess(
            process_handle: Handle,
            process_information_class: u32,
            process_information: *mut c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            hkey: HKey,
            sub_key: *const u16,
            options: u32,
            sam_desired: u32,
            result: *mut HKey,
        ) -> u32;
        fn RegEnumKeyExW(
            hkey: HKey,
            index: u32,
            name: *mut u16,
            name_len: *mut u32,
            reserved: *mut u32,
            class: *mut u16,
            class_len: *mut u32,
            last_write_time: *mut c_void,
        ) -> u32;
        fn RegQueryValueExW(
            hkey: HKey,
            value_name: *const u16,
            reserved: *mut u32,
            reg_type: *mut u32,
            data: *mut u8,
            data_len: *mut u32,
        ) -> u32;
        fn RegCloseKey(hkey: HKey) -> u32;
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn query_image_and_msix(pid: u32) -> (Option<String>, Option<String>) {
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if process.is_null() {
                return (None, None);
            }
            let mut buffer = vec![0u16; MAX_PATH_CHARS];
            let mut size = buffer.len() as u32;
            let path = if QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut size) != 0
            {
                Some(
                    PathBuf::from(std::ffi::OsString::from_wide(&buffer[..size as usize]))
                        .to_string_lossy()
                        .into_owned(),
                )
            } else {
                None
            };

            let mut fam_len = 0u32;
            let msix = if GetPackageFamilyName(process, &mut fam_len, std::ptr::null_mut())
                == ERROR_INSUFFICIENT_BUFFER as i32
                && fam_len > 1
                && fam_len <= 256
            {
                let mut fam_buf = vec![0u16; fam_len as usize];
                if GetPackageFamilyName(process, &mut fam_len, fam_buf.as_mut_ptr())
                    == ERROR_SUCCESS as i32
                {
                    let len = fam_buf
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(fam_buf.len());
                    let s = String::from_utf16_lossy(&fam_buf[..len]).trim().to_string();
                    (!s.is_empty()).then_some(s)
                } else {
                    None
                }
            } else {
                None
            };

            CloseHandle(process);
            (path, msix)
        }
    }

    #[cfg(target_pointer_width = "64")]
    unsafe fn read_remote_unicode_string(
        process: Handle,
        us: UnicodeString,
        max_bytes: usize,
    ) -> Option<String> {
        let len = us.length as usize;
        if len == 0 || len > max_bytes || us.buffer.is_null() || (len % 2) != 0 {
            return None;
        }
        let mut raw = vec![0u16; len / 2];
        let mut read = 0usize;
        let ok = unsafe {
            ReadProcessMemory(
                process,
                us.buffer.cast(),
                raw.as_mut_ptr().cast(),
                len,
                &mut read,
            )
        };
        if ok == 0 || read < 2 {
            return None;
        }
        let count = (read / 2).min(raw.len());
        let text = String::from_utf16_lossy(&raw[..count]);
        let trimmed = text.trim_matches('\0').trim().to_string();
        (!trimmed.is_empty()).then_some(trimmed)
    }

    #[cfg(target_pointer_width = "64")]
    fn query_cmdline_and_cwd(pid: u32) -> (Option<String>, Option<String>) {
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
            if process.is_null() {
                return (None, None);
            }
            let mut pbi: ProcessBasicInformation = std::mem::zeroed();
            let mut ret_len = 0u32;
            let status = NtQueryInformationProcess(
                process,
                0, // ProcessBasicInformation
                (&mut pbi as *mut ProcessBasicInformation).cast(),
                std::mem::size_of::<ProcessBasicInformation>() as u32,
                &mut ret_len,
            );
            if status != 0 || pbi.peb_base_address.is_null() {
                CloseHandle(process);
                return (None, None);
            }
            // On x64 Windows, PEB.ProcessParameters is at offset 0x20.
            let mut params_ptr: usize = 0;
            let mut read = 0usize;
            if ReadProcessMemory(
                process,
                (pbi.peb_base_address as usize + 0x20) as *const c_void,
                (&mut params_ptr as *mut usize).cast(),
                std::mem::size_of::<usize>(),
                &mut read,
            ) == 0
                || params_ptr == 0
            {
                CloseHandle(process);
                return (None, None);
            }
            // In RTL_USER_PROCESS_PARAMETERS (x64):
            //   CurrentDirectory.DosPath (UNICODE_STRING) is at offset 0x38
            //   CommandLine (UNICODE_STRING) is at offset 0x70
            let mut cwd_us: UnicodeString = std::mem::zeroed();
            let mut cmd_us: UnicodeString = std::mem::zeroed();
            let cwd = if ReadProcessMemory(
                process,
                (params_ptr + 0x38) as *const c_void,
                (&mut cwd_us as *mut UnicodeString).cast(),
                std::mem::size_of::<UnicodeString>(),
                &mut read,
            ) != 0
            {
                read_remote_unicode_string(process, cwd_us, 8192)
            } else {
                None
            };
            let cmd = if ReadProcessMemory(
                process,
                (params_ptr + 0x70) as *const c_void,
                (&mut cmd_us as *mut UnicodeString).cast(),
                std::mem::size_of::<UnicodeString>(),
                &mut read,
            ) != 0
            {
                read_remote_unicode_string(process, cmd_us, 16_384)
            } else {
                None
            };
            CloseHandle(process);
            (cmd, cwd)
        }
    }

    #[cfg(not(target_pointer_width = "64"))]
    fn query_cmdline_and_cwd(_pid: u32) -> (Option<String>, Option<String>) {
        (None, None)
    }

    pub(super) fn enumerate_processes_detailed() -> Vec<RawProcessRecord> {
        let mut rows = Vec::new();
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snapshot.is_null() || snapshot as isize == -1 {
                return rows;
            }
            let mut entry: ProcessEntry = std::mem::zeroed();
            entry.size = std::mem::size_of::<ProcessEntry>() as u32;
            let mut more = Process32FirstW(snapshot, &mut entry) != 0;
            while more {
                if entry.process_id > 4 {
                    let len = entry
                        .exe_file
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.exe_file.len());
                    let name = String::from_utf16_lossy(&entry.exe_file[..len]);
                    let (path, msix_package_family) = query_image_and_msix(entry.process_id);
                    let (cmdline, cwd) = if is_shared_runtime(&name) {
                        query_cmdline_and_cwd(entry.process_id)
                    } else {
                        (None, None)
                    };
                    rows.push(RawProcessRecord {
                        pid: entry.process_id,
                        name,
                        path,
                        cmdline,
                        cwd,
                        msix_package_family,
                    });
                }
                more = Process32NextW(snapshot, &mut entry) != 0;
            }
            CloseHandle(snapshot);
        }
        rows
    }

    /// Reads an `IO_REPARSE_TAG_APPEXECLINK` reparse point (Windows Store execution
    /// aliases under `%LOCALAPPDATA%\Microsoft\WindowsApps\*.exe`).
    pub(super) fn read_app_exec_link(path: &Path) -> Option<AppExecLinkInfo> {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let handle = CreateFileW(
                wide.as_ptr(),
                0, // metadata-only access works even on 0-byte WindowsApps stubs
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            );
            if handle.is_null() || handle as isize == -1 {
                return None;
            }
            let mut out = vec![0u8; 16 * 1024];
            let mut returned = 0u32;
            let ok = DeviceIoControl(
                handle,
                FSCTL_GET_REPARSE_POINT,
                std::ptr::null_mut(),
                0,
                out.as_mut_ptr().cast(),
                out.len() as u32,
                &mut returned,
                std::ptr::null_mut(),
            );
            CloseHandle(handle);
            if ok == 0 || (returned as usize) < 12 {
                return None;
            }
            let tag = u32::from_le_bytes(out[0..4].try_into().ok()?);
            if tag != IO_REPARSE_TAG_APPEXECLINK {
                return None;
            }
            let data_len = u16::from_le_bytes(out[4..6].try_into().ok()?) as usize;
            let payload_end = (8 + data_len).min(returned as usize);
            parse_app_exec_link_payload(&out[8..payload_end])
        }
    }

    fn read_reg_sz(hkey: HKey, value_name: &str) -> Option<String> {
        let wide_name = to_wide_null(value_name);
        let mut reg_type = 0u32;
        let mut byte_len = 0u32;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                wide_name.as_ptr(),
                std::ptr::null_mut(),
                &mut reg_type,
                std::ptr::null_mut(),
                &mut byte_len,
            )
        };
        if rc != ERROR_SUCCESS || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) || byte_len < 2 || byte_len > 32_768 {
            return None;
        }
        let mut buf = vec![0u8; byte_len as usize];
        let rc2 = unsafe {
            RegQueryValueExW(
                hkey,
                wide_name.as_ptr(),
                std::ptr::null_mut(),
                &mut reg_type,
                buf.as_mut_ptr(),
                &mut byte_len,
            )
        };
        if rc2 != ERROR_SUCCESS {
            return None;
        }
        let units: Vec<u16> = buf[..(byte_len as usize).min(buf.len())]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        let text = String::from_utf16_lossy(&units).trim().to_string();
        (!text.is_empty()).then_some(text)
    }

    /// Enumerates installed Windows MSIX / Store applications for the current user
    /// from the AppModel Repository registry key (fast, zero-PowerShell).
    pub(super) fn enumerate_installed_msix_apps(
        extra_kernel_paths: &[&Path],
    ) -> Vec<DesktopInstalledApp> {
        let subkey = to_wide_null(
            r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages",
        );
        let mut root_key: HKey = std::ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_READ,
                &mut root_key,
            )
        };
        if rc != ERROR_SUCCESS || root_key.is_null() {
            return Vec::new();
        }

        let mut apps = Vec::new();
        let mut idx = 0u32;
        const MAX_PACKAGES: u32 = 512;
        while idx < MAX_PACKAGES {
            let mut name_buf = vec![0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let enum_rc = unsafe {
                RegEnumKeyExW(
                    root_key,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            idx += 1;
            if enum_rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if enum_rc != ERROR_SUCCESS {
                continue;
            }
            let full_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let Some(family) = msix_package_full_name_to_family(&full_name) else {
                continue;
            };
            let wide_sub = to_wide_null(&full_name);
            let mut pkg_key: HKey = std::ptr::null_mut();
            let open_rc = unsafe {
                RegOpenKeyExW(root_key, wide_sub.as_ptr(), 0, KEY_READ, &mut pkg_key)
            };
            if open_rc != ERROR_SUCCESS || pkg_key.is_null() {
                continue;
            }
            let root_folder = read_reg_sz(pkg_key, "PackageRootFolder");
            unsafe {
                RegCloseKey(pkg_key);
            }
            let Some(folder) = root_folder else {
                continue;
            };
            let install_dir = PathBuf::from(&folder);
            let manifest_path = install_dir.join("AppxManifest.xml");
            if let Ok(xml) = std::fs::read_to_string(&manifest_path) {
                apps.extend(parse_windows_msix_manifest(
                    &xml,
                    Some(&install_dir),
                    Some(&family),
                    extra_kernel_paths,
                ));
            }
        }
        unsafe {
            RegCloseKey(root_key);
        }
        apps
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_tunnel_sandbox_reports_unsupported_instead_of_empty_supported_list() {
        let result = list_desktop_processes(true, &[]);
        assert!(!result.supported);
        assert_eq!(result.reason.as_deref(), Some("sandbox"));
        assert!(result.processes.is_empty());
    }

    #[test]
    fn deduplicates_sorts_filters_kernel_threads_and_marks_protected_processes() {
        let custom_kernel = Path::new("/opt/billow/runtime/custom-core");
        let raw = vec![
            (
                "Chrome".to_string(),
                Some("/Applications/Google Chrome.app/Contents/MacOS/Chrome".to_string()),
            ),
            ("chrome".to_string(), None),
            ("firefox".to_string(), Some("/usr/bin/firefox (deleted)".to_string())),
            ("mihomo".to_string(), Some("/usr/local/bin/mihomo".to_string())),
            (
                "billow-kernel.exe".to_string(),
                Some(r"C:\Billow\billow-kernel.exe".to_string()),
            ),
            ("custom-core".to_string(), Some("/opt/billow/runtime/custom-core".to_string())),
            ("[kworker/0:1]".to_string(), None),
            ("System".to_string(), None),
            ("   ".to_string(), None),
        ];

        let list = normalize_and_dedup_processes(raw, &[custom_kernel]);
        let names: Vec<&str> = list.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["billow-kernel.exe", "Chrome", "custom-core", "firefox", "mihomo"]
        );

        let chrome = list.iter().find(|e| e.name == "Chrome").unwrap();
        assert!(!chrome.protected);
        assert!(chrome.path.as_deref().is_some_and(|p| p.contains("Google Chrome")));

        let firefox = list.iter().find(|e| e.name == "firefox").unwrap();
        assert_eq!(firefox.path.as_deref(), Some("/usr/bin/firefox"));
        assert!(!firefox.protected);

        for protected_name in ["billow-kernel.exe", "custom-core", "mihomo"] {
            let entry = list.iter().find(|e| e.name == protected_name).unwrap();
            assert!(entry.protected, "{protected_name} must be marked protected");
        }
    }

    #[test]
    fn protected_process_detection_covers_self_builtin_and_custom_kernel_paths() {
        let kernel = Path::new("/data/kernels/my-proxy-engine.exe");
        assert!(is_protected_process("Billow", None, &[kernel]));
        assert!(is_protected_process("billow.exe", None, &[kernel]));
        assert!(is_protected_process("mihomo", None, &[kernel]));
        assert!(is_protected_process("billow-kernel", None, &[kernel]));
        assert!(is_protected_process("my-proxy-engine", None, &[kernel]));
        assert!(is_protected_process(
            "unrelated",
            Some("/data/kernels/my-proxy-engine.exe"),
            &[kernel]
        ));
        assert!(!is_protected_process("curl", Some("/usr/bin/curl"), &[kernel]));

        let names = protected_process_names(&[kernel]);
        assert!(names.iter().any(|n| n.eq_ignore_ascii_case("billow")));
        assert!(names.iter().any(|n| n.eq_ignore_ascii_case("mihomo")));
        assert!(names.iter().any(|n| n.eq_ignore_ascii_case("my-proxy-engine.exe")));
    }

    #[test]
    fn linux_proc_dir_parser_reads_comm_cmdline_and_skips_kernel_threads() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // User process with comm + non-empty cmdline (simulating unreadable exe symlink).
        let p100 = root.join("100");
        std::fs::create_dir(&p100).unwrap();
        std::fs::write(p100.join("comm"), "firefox\n").unwrap();
        std::fs::write(p100.join("cmdline"), b"/usr/bin/firefox\0--new-window\0").unwrap();

        // Kernel thread: no exe and empty cmdline -> skipped.
        let p2 = root.join("2");
        std::fs::create_dir(&p2).unwrap();
        std::fs::write(p2.join("comm"), "kthreadd\n").unwrap();
        std::fs::write(p2.join("cmdline"), b"").unwrap();

        // Non-PID directory -> ignored.
        std::fs::create_dir(root.join("self")).unwrap();
        std::fs::write(root.join("cpuinfo"), "processor: 0\n").unwrap();

        // User process with exe symlink (Unix only).
        #[cfg(unix)]
        {
            let p200 = root.join("200");
            std::fs::create_dir(&p200).unwrap();
            let fake_bin = root.join("curl");
            std::fs::write(&fake_bin, b"bin").unwrap();
            std::os::unix::fs::symlink(&fake_bin, p200.join("exe")).unwrap();
            std::fs::write(p200.join("comm"), "curl-short\n").unwrap();
        }

        let rows = read_linux_proc_dir(root);
        let deduped = normalize_and_dedup_processes(rows, &[]);
        assert!(deduped.iter().any(|e| e.name == "firefox"));
        assert!(!deduped.iter().any(|e| e.name == "kthreadd"));
        #[cfg(unix)]
        {
            let curl = deduped.iter().find(|e| e.name == "curl").expect("exe symlink parsed");
            assert!(curl.path.as_deref().is_some_and(|p| p.ends_with("curl")));
        }
    }

    #[cfg(any(target_os = "macos", target_os = "windows", all(target_os = "linux", not(target_os = "android"))))]
    #[test]
    fn desktop_host_enumerates_live_processes_including_current_test_binary() {
        let list = list_desktop_processes(false, &[]);
        assert!(list.supported, "desktop host outside sandbox should support process listing");
        assert!(list.reason.is_none());
        assert!(!list.processes.is_empty());

        let current_name = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap();
        let own = list
            .processes
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(&current_name))
            .expect("current test executable must appear in running process list");
        assert!(own.protected, "current executable must be marked protected");
    }

    #[test]
    fn installed_apps_sandbox_reports_unsupported_and_missing_dirs_degrade_to_empty() {
        let sandbox = list_desktop_installed_apps(true, false, &[]);
        assert!(!sandbox.supported);
        assert_eq!(sandbox.reason.as_deref(), Some("sandbox"));
        assert!(sandbox.apps.is_empty());

        let missing = PathBuf::from("/nonexistent/billow/apps/dir");
        assert!(parse_macos_app_bundles(&[missing.clone()], &[]).is_empty());
        assert!(parse_linux_desktop_dirs(&[missing.clone()], &[]).is_empty());
        assert!(parse_windows_app_dirs(&[missing], &[]).is_empty());
    }

    #[test]
    fn parses_macos_app_bundles_linux_desktop_entries_and_windows_app_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // macOS .app bundle fixture
        let mac_dir = root.join("mac_apps");
        let chrome_app = mac_dir.join("Google Chrome.app").join("Contents");
        std::fs::create_dir_all(chrome_app.join("MacOS")).unwrap();
        std::fs::write(chrome_app.join("MacOS").join("Google Chrome"), b"bin").unwrap();
        std::fs::write(
            chrome_app.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleDisplayName</key><string>Google Chrome</string>
  <key>CFBundleExecutable</key><string>Google Chrome</string>
  <key>CFBundleIdentifier</key><string>com.google.Chrome</string>
</dict></plist>"#,
        )
        .unwrap();
        let billow_app = mac_dir.join("Billow.app").join("Contents");
        std::fs::create_dir_all(billow_app.join("MacOS")).unwrap();
        std::fs::write(billow_app.join("MacOS").join("Billow"), b"bin").unwrap();

        let mac_apps = parse_macos_app_bundles(&[mac_dir], &[]);
        assert_eq!(mac_apps.len(), 2);
        let chrome = mac_apps.iter().find(|a| a.name == "Google Chrome").unwrap();
        assert_eq!(chrome.process_name, "Google Chrome");
        assert_eq!(chrome.app_id.as_deref(), Some("com.google.Chrome"));
        assert!(!chrome.protected);
        let billow = mac_apps.iter().find(|a| a.name == "Billow").unwrap();
        assert!(billow.protected);

        // Linux .desktop fixture
        let linux_dir = root.join("linux_apps");
        std::fs::create_dir_all(&linux_dir).unwrap();
        std::fs::write(
            linux_dir.join("firefox.desktop"),
            "[Desktop Entry]\nType=Application\nName=Firefox\nExec=env MOZ_ENABLE_WAYLAND=1 /usr/bin/firefox %u\n",
        )
        .unwrap();
        std::fs::write(
            linux_dir.join("hidden.desktop"),
            "[Desktop Entry]\nType=Application\nName=Hidden\nExec=/usr/bin/hidden\nNoDisplay=true\n",
        )
        .unwrap();
        let linux_apps = parse_linux_desktop_dirs(&[linux_dir], &[]);
        assert_eq!(linux_apps.len(), 1);
        assert_eq!(linux_apps[0].name, "Firefox");
        assert_eq!(linux_apps[0].process_name, "firefox");
        assert_eq!(linux_apps[0].path.as_deref(), Some("/usr/bin/firefox"));
        assert_eq!(linux_apps[0].app_id.as_deref(), Some("firefox.desktop"));

        // Windows directory fixture
        let win_dir = root.join("win_apps");
        std::fs::create_dir_all(win_dir.join("Telegram")).unwrap();
        std::fs::write(win_dir.join("Telegram").join("Telegram.exe"), b"mz").unwrap();
        std::fs::write(win_dir.join("Telegram").join("unins000.exe"), b"mz").unwrap();
        let win_apps = parse_windows_app_dirs(&[win_dir], &[]);
        assert_eq!(win_apps.len(), 1);
        assert_eq!(win_apps[0].name, "Telegram");
        assert_eq!(win_apps[0].process_name, "Telegram.exe");
    }

    #[cfg(any(target_os = "macos", target_os = "windows", all(target_os = "linux", not(target_os = "android"))))]
    #[test]
    fn installed_apps_scan_populates_cache_and_supports_force_refresh() {
        clear_installed_apps_cache();
        let first = list_desktop_installed_apps(false, false, &[]);
        assert!(first.supported);
        assert!(!first.cached);

        let second = list_desktop_installed_apps(false, false, &[]);
        assert!(second.supported);
        assert!(second.cached);
        assert_eq!(first.apps, second.apps);

        let refreshed = list_desktop_installed_apps(false, true, &[]);
        assert!(refreshed.supported);
        assert!(!refreshed.cached);
    }

    #[test]
    fn sanitizes_shared_runtime_cmdlines_and_groups_active_instances() {
        assert!(is_shared_runtime("node.exe"));
        assert!(is_shared_runtime("/usr/bin/python3.12"));
        assert!(is_shared_runtime("pwsh"));
        assert!(!is_shared_runtime("chrome.exe"));

        let raw = r#"node server.js --token sk-secret-123 API_KEY=abcd1234 https://alice:p@ss@proxy.local:8080/x --port 3000"#;
        let sanitized = sanitize_cmdline(raw);
        assert!(!sanitized.contains("sk-secret-123"));
        assert!(!sanitized.contains("abcd1234"));
        assert!(!sanitized.contains("alice:p@ss"));
        assert!(sanitized.contains("--token ***"));
        assert!(sanitized.contains("API_KEY=***"));
        assert!(sanitized.contains("https://***@proxy.local:8080/x"));
        assert!(sanitized.contains("--port 3000"));

        let records = vec![
            RawProcessRecord {
                pid: 4200,
                name: "node.exe".into(),
                path: Some(r"C:\Program Files\nodejs\node.exe".into()),
                cmdline: Some("node.exe cli.js --api-key supersecret".into()),
                cwd: Some(r"C:\Work\agent-a\".into()),
                msix_package_family: None,
            },
            RawProcessRecord {
                pid: 4100,
                name: "node.exe".into(),
                path: Some(r"C:\Program Files\nodejs\node.exe".into()),
                cmdline: Some("node.exe worker.js".into()),
                cwd: Some(r"C:\Work\agent-b".into()),
                msix_package_family: None,
            },
        ];
        let list = normalize_and_dedup_processes_detailed(records, &[]);
        assert_eq!(list.len(), 1);
        assert!(list[0].is_shared_runtime);
        assert_eq!(list[0].active_instances.len(), 2);
        assert_eq!(list[0].active_instances[0].pid, 4100);
        assert_eq!(
            list[0].active_instances[1].cmdline_sanitized.as_deref(),
            Some("node.exe cli.js --api-key ***")
        );
        assert_eq!(
            list[0].active_instances[1].cwd.as_deref(),
            Some(r"C:\Work\agent-a")
        );
    }

    #[test]
    fn parses_msix_manifest_publisher_id_archive_lnk_and_app_exec_link() {
        // Known Microsoft Appx PublisherId test vector.
        assert_eq!(
            compute_msix_publisher_id(
                "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
            ),
            "8wekyb3d8bbwe"
        );
        assert_eq!(
            msix_package_full_name_to_family(
                "Microsoft.WindowsTerminal_1.20.11781.0_x64__8wekyb3d8bbwe"
            )
            .as_deref(),
            Some("Microsoft.WindowsTerminal_8wekyb3d8bbwe")
        );

        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = dir.path().join("pkg");
        std::fs::create_dir_all(pkg_dir.join("Assets")).unwrap();
        // Minimal valid PNG header for icon loading.
        std::fs::write(
            pkg_dir.join("Assets").join("Logo.scale-100.png"),
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
        )
        .unwrap();
        let manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
         xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10">
  <Identity Name="Microsoft.WindowsTerminal"
            Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
            Version="1.20.0.0" />
  <Properties>
    <DisplayName>Windows Terminal</DisplayName>
    <Logo>Assets\Logo.png</Logo>
  </Properties>
  <Applications>
    <Application Id="App" Executable="WindowsTerminal.exe">
      <uap:VisualElements DisplayName="Windows Terminal" Square44x44Logo="Assets\Logo.png" />
    </Application>
  </Applications>
</Package>"#;

        let msix_apps = parse_windows_msix_manifest(manifest, Some(&pkg_dir), None, &[]);
        assert_eq!(msix_apps.len(), 1);
        assert!(msix_apps[0].is_msix);
        assert_eq!(
            msix_apps[0].package_family.as_deref(),
            Some("Microsoft.WindowsTerminal_8wekyb3d8bbwe")
        );
        assert_eq!(msix_apps[0].process_name, "WindowsTerminal.exe");
        assert!(
            msix_apps[0]
                .icon
                .as_deref()
                .is_some_and(|s| s.starts_with("data:image/png;base64,"))
        );

        // Build a synthetic .msix ZIP archive and resolve it via resolve_app_file.
        let msix_path = dir.path().join("terminal.msix");
        {
            let f = std::fs::File::create(&msix_path).unwrap();
            let mut zipw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zipw.start_file("AppxManifest.xml", opts).unwrap();
            std::io::Write::write_all(&mut zipw, manifest.as_bytes()).unwrap();
            zipw.finish().unwrap();
        }
        let resolved_msix = resolve_app_file(&msix_path, &[]).unwrap();
        assert_eq!(resolved_msix.kind, ResolvedAppTargetKind::MsixPackage);
        assert_eq!(
            resolved_msix.package_family.as_deref(),
            Some("Microsoft.WindowsTerminal_8wekyb3d8bbwe")
        );
        assert_eq!(
            resolved_msix.process_name.as_deref(),
            Some("WindowsTerminal.exe")
        );

        // Build a synthetic MS-SHLLINK (.lnk) with LinkInfo pointing to a protected binary.
        let target_str = r"C:\Billow\billow-kernel.exe";
        let mut lnk = vec![0u8; 76];
        lnk[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        lnk[4..20].copy_from_slice(&[
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x46,
        ]);
        lnk[20..24].copy_from_slice(&0x02u32.to_le_bytes()); // HasLinkInfo
        let base_bytes = [target_str.as_bytes(), &[0]].concat();
        let suffix_bytes = [0u8];
        let li_header_size = 28u32;
        let base_off = li_header_size;
        let suffix_off = base_off + base_bytes.len() as u32;
        let li_size = suffix_off + suffix_bytes.len() as u32;
        lnk.extend_from_slice(&li_size.to_le_bytes());
        lnk.extend_from_slice(&li_header_size.to_le_bytes());
        lnk.extend_from_slice(&0x01u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        lnk.extend_from_slice(&0u32.to_le_bytes()); // VolumeIDOffset
        lnk.extend_from_slice(&base_off.to_le_bytes());
        lnk.extend_from_slice(&0u32.to_le_bytes()); // CommonNetworkRelativeLinkOffset
        lnk.extend_from_slice(&suffix_off.to_le_bytes());
        lnk.extend_from_slice(&base_bytes);
        lnk.extend_from_slice(&suffix_bytes);

        assert_eq!(parse_lnk_bytes(&lnk).as_deref(), Some(target_str));
        let lnk_path = dir.path().join("kernel.lnk");
        std::fs::write(&lnk_path, &lnk).unwrap();
        let resolved_lnk = resolve_app_file(&lnk_path, &[]).unwrap();
        assert_eq!(resolved_lnk.kind, ResolvedAppTargetKind::Shortcut);
        assert_eq!(resolved_lnk.path.as_deref(), Some(target_str));
        assert!(resolved_lnk.protected, "protected kernel shortcut must stay marked protected");

        // Parse an AppExecLink reparse buffer payload.
        let mut payload = Vec::new();
        payload.extend_from_slice(&3u32.to_le_bytes()); // version = 3
        for s in [
            "Microsoft.WindowsTerminal_8wekyb3d8bbwe",
            "Microsoft.WindowsTerminal_8wekyb3d8bbwe!App",
            r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal\wt.exe",
        ] {
            for u in s.encode_utf16() {
                payload.extend_from_slice(&u.to_le_bytes());
            }
            payload.extend_from_slice(&0u16.to_le_bytes());
        }
        let exec_link = parse_app_exec_link_payload(&payload).expect("AppExecLink parsed");
        assert_eq!(
            exec_link.package_family,
            "Microsoft.WindowsTerminal_8wekyb3d8bbwe"
        );
        assert!(exec_link.target_exe.ends_with("wt.exe"));
    }

    #[test]
    fn parses_macos_procargs2_stopping_before_envp_and_redacts_secrets() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&3i32.to_ne_bytes()); // argc = 3
        buf.extend_from_slice(b"/usr/local/bin/node\0\0\0"); // exec_path + NUL padding
        buf.extend_from_slice(b"node\0server.js\0--token=super-secret-xyz\0");
        buf.extend_from_slice(b"ENV_SECRET=must-never-appear\0HOME=/Users/dev\0");

        let cmd = parse_macos_procargs2(&buf).expect("procargs2 parsed");
        assert_eq!(cmd, "node server.js --token=super-secret-xyz");
        assert!(!cmd.contains("ENV_SECRET"));
        assert!(!cmd.contains("must-never-appear"));

        // Feeding into normalize_and_dedup_processes_detailed produces an ActiveRuntimeInstance
        // with redacted cmdline and preserved CWD.
        let entries = normalize_and_dedup_processes_detailed(
            vec![RawProcessRecord {
                pid: 4242,
                name: "node".into(),
                path: Some("/usr/local/bin/node".into()),
                cmdline: Some(cmd),
                cwd: Some("/Users/dev/ai-agent".into()),
                msix_package_family: None,
            }],
            &[],
        );
        assert_eq!(entries.len(), 1);
        assert!(entries[0].is_shared_runtime);
        assert_eq!(entries[0].active_instances.len(), 1);
        let inst = &entries[0].active_instances[0];
        assert_eq!(inst.pid, 4242);
        assert_eq!(inst.cwd.as_deref(), Some("/Users/dev/ai-agent"));
        assert!(
            !inst
                .cmdline_sanitized
                .as_deref()
                .unwrap_or("")
                .contains("super-secret-xyz"),
            "shared runtime cmdline must be sanitized"
        );
    }

    #[test]
    fn filters_windows_system_msix_guid_names_and_helper_binaries() {
        // Hidden AppListEntry="none" (e.g. Action Center / PrintDialog) is dropped.
        let hidden_xml = r#"<?xml version="1.0"?>
        <Package>
          <Identity Name="Microsoft.Windows.ShellExperienceHost" Publisher="CN=Microsoft Windows, O=Microsoft Corporation" Version="1.0.0.0"/>
          <Properties><DisplayName>Action Center</DisplayName></Properties>
          <Applications>
            <Application Id="App" Executable="ShellExperienceHost.exe">
              <uap:VisualElements DisplayName="Action Center" AppListEntry="none"/>
            </Application>
          </Applications>
        </Package>"#;
        assert!(parse_windows_msix_manifest(hidden_xml, None, None, &[]).is_empty());

        // Raw GUID & Store hex IDs without readable DisplayName are dropped.
        let guid_xml = r#"<?xml version="1.0"?>
        <Package>
          <Identity Name="1527c705-839a-4832-9118-54d4Bd6a0c89" Publisher="CN=Microsoft Windows" Version="1.0.0.0"/>
          <Applications>
            <Application Id="App" Executable="FilePicker.exe">
              <uap:VisualElements DisplayName="ms-resource:DisplayName"/>
            </Application>
          </Applications>
        </Package>"#;
        assert!(parse_windows_msix_manifest(guid_xml, None, None, &[]).is_empty());

        let hex_xml = r#"<?xml version="1.0"?>
        <Package>
          <Identity Name="60520B029E250.60128636A533" Publisher="CN=Vendor" Version="1.0.0.0"/>
          <Applications>
            <Application Id="App" Executable="App.exe">
              <uap:VisualElements DisplayName="ms-resource:Title"/>
            </Application>
          </Applications>
        </Package>"#;
        assert!(parse_windows_msix_manifest(hex_xml, None, None, &[]).is_empty());

        // Real user Store app (e.g. Windows Terminal) is kept cleanly.
        let real_xml = r#"<?xml version="1.0"?>
        <Package>
          <Identity Name="Microsoft.WindowsTerminal" Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US" Version="1.20.0.0"/>
          <Properties><DisplayName>Windows Terminal</DisplayName></Properties>
          <Applications>
            <Application Id="App" Executable="WindowsTerminal.exe">
              <uap:VisualElements DisplayName="Windows Terminal"/>
            </Application>
          </Applications>
        </Package>"#;
        let real_apps = parse_windows_msix_manifest(real_xml, None, None, &[]);
        assert_eq!(real_apps.len(), 1);
        assert_eq!(real_apps[0].name, "Windows Terminal");

        // Helper binaries like 7z/7zr/crashpad/helper are filtered out of Program Files scans.
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("Nvidia");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("7z.exe"), b"").unwrap();
        std::fs::write(sub.join("7zr.exe"), b"").unwrap();
        std::fs::write(sub.join("7zFM.exe"), b"").unwrap();
        std::fs::write(sub.join("CrashpadHandler.exe"), b"").unwrap();
        std::fs::write(sub.join("Cursor.exe"), b"").unwrap();
        let found = parse_windows_app_dirs(&[dir.path().to_path_buf()], &[]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "Cursor");
    }
}
