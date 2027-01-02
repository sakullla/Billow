use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::sync::broadcast;

use crate::backup::{self, BackupCategory, BackupFile, ProfileNameConflictPolicy, WebDavAccount};
use crate::custom_nodes::{DialerTarget, LandingRule};
use crate::diagnostics::{self, RuleMatchInput};
use crate::engine::{Engine, EngineInfo, EnginesState};
use crate::i18n::{self, Locale};
use crate::kernel::{GithubReleaseClient, KernelManager, PlatformTarget, parse_channel};
use crate::nodes;
use crate::override_library::SaveOverrideItemInput;
use crate::probe;
use crate::profile::{
    DesktopAppSplit, HttpSubscriptionClient, KernelLaunch, KernelSettings, NodeTestPrep, NodeTestScope,
    ProcessRuntime, ProfileBook, ProfileSnapshot, RuleToggle, SaveCompositeProfileInput, SaveCustomNodeInput,
};
use crate::resources;
use crate::secret_store::{
    SecretBackend, SecretStoreError, SecretStoreStatus, WEBDAV_SYNC_PASSPHRASE_KEY,
};
use crate::shell::{
    HomeLayoutConfig, MAX_WEBSITE_CHECK_TARGETS, ShellState, WebsiteCheckTarget,
    clean_favorite_nodes, clean_home_pinned_groups, clean_website_check_targets, read_shell_state,
    resolve_entry, resolve_language, resolve_palette, resolve_theme, write_shell_state,
};
use crate::sync::{self, SyncContext, SyncTransport, WebDavSyncTransport};
use crate::takeover::{self, HostTun, HostVpn, MemoryProxy};
use crate::traffic_history::TrafficHistory;
use crate::visual_providers::VisualProvidersState;
use crate::visual_rules::{RuleHit, VisualRule};

#[derive(Debug, Clone)]
pub struct ServerEvent {
    pub name: String,
    pub payload: Value,
}

pub struct ServerInit {
    pub data_dir: PathBuf,
    pub preferred_engine: Option<Engine>,
    pub mihomo_path: Option<PathBuf>,
    pub rust_kernel_path: Option<PathBuf>,
    pub geo_dir: Option<PathBuf>,
    pub auto_connect: bool,
    pub enable_tun: Option<bool>,
    pub allow_lan: Option<bool>,
}

struct Session {
    book: ProfileBook,
    runtime: ProcessRuntime,
    proxy: MemoryProxy,
    tun: HostTun,
    vpn: HostVpn,
}

struct FileSecretStore {
    dir: PathBuf,
}

impl FileSecretStore {
    fn key_path(&self, key: &str) -> PathBuf {
        let safe: String = key
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        self.dir.join(format!("secret-{safe}.txt"))
    }
}

impl SecretBackend for FileSecretStore {
    fn status(&self) -> SecretStoreStatus {
        SecretStoreStatus {
            available: true,
            backend: "server-file".to_string(),
            reason: None,
        }
    }

    fn get(&self, key: &str) -> Result<Option<String>, SecretStoreError> {
        let path = self.key_path(key);
        if !path.is_file() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| SecretStoreError::Backend(format!("读取密钥失败：{e}")))?;
        let trimmed = raw.trim().to_string();
        Ok((!trimmed.is_empty()).then_some(trimmed))
    }

    fn set(&self, key: &str, value: &str) -> Result<(), SecretStoreError> {
        let _ = fs::create_dir_all(&self.dir);
        let path = self.key_path(key);
        fs::write(&path, value)
            .map_err(|e| SecretStoreError::Backend(format!("写入密钥失败：{e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<bool, SecretStoreError> {
        let path = self.key_path(key);
        if path.exists() {
            fs::remove_file(path)
                .map_err(|e| SecretStoreError::Backend(format!("删除密钥失败：{e}")))?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

pub struct ServerState {
    data_dir: PathBuf,
    geo_dir: Option<PathBuf>,
    session: Mutex<Session>,
    kernel: Mutex<KernelManager>,
    shell: Mutex<ShellState>,
    traffic: Mutex<TrafficHistory>,
    webdav_ok: AtomicBool,
    probe_cancel: Mutex<Option<Arc<AtomicBool>>>,
    website_probe_cancel: Mutex<Option<Arc<AtomicBool>>>,
    node_test_cancel: Mutex<Option<Arc<AtomicBool>>>,
    exit_ip_cancel: Mutex<Option<Arc<AtomicBool>>>,
    run_seq: AtomicU64,
    events: broadcast::Sender<ServerEvent>,
    mcp: Mutex<Option<Arc<crate::mcp::ServerMcpHost>>>,
}

impl ServerState {
    pub fn open(init: ServerInit) -> Self {
        let _ = fs::create_dir_all(&init.data_dir);
        let shell_path = init.data_dir.join("shell.json");
        let shell = read_shell_state(&shell_path);
        apply_locale(&shell.language);

        let kernel_root = init.data_dir.join("kernel");
        let kernel_mgr = KernelManager::open(&kernel_root, PlatformTarget::current());

        let mihomo_bin = init
            .mihomo_path
            .clone()
            .or_else(|| kernel_mgr.installed_path())
            .or_else(|| find_binary(&init.data_dir, &["mihomo", "billow-mihomo"]));
        let rust_bin = init
            .rust_kernel_path
            .clone()
            .or_else(|| find_binary(&init.data_dir, &["billow-kernel", "billow-rust-kernel"]));

        let work_dir = init.data_dir.join("runtime");
        let geo_home = init.geo_dir.clone().unwrap_or_else(|| work_dir.clone());
        let mut runtime = ProcessRuntime::new(&work_dir);
        runtime.set_home_dir(geo_home);
        runtime.set_kernel_path(mihomo_bin.clone());
        runtime.set_rust_kernel_path(rust_bin.clone());
        if let Some(geo) = init.geo_dir.as_ref().filter(|dir| dir.join("geo").is_dir()) {
            runtime.set_bundled_resources(geo.clone());
        } else if let Some(bundled) = find_bundled_resources(&init.data_dir) {
            runtime.set_bundled_resources(bundled);
        }

        let mut book = ProfileBook::open(&init.data_dir);
        book.configure_server(init.allow_lan, init.enable_tun);
        book.set_insecure_marks(shell.insecure_node_marks);
        book.set_snapshots_dir(init.data_dir.join("snapshots"));

        let mut proxy = MemoryProxy::default();
        let mut tun = HostTun::default();
        let mut vpn = HostVpn::host();

        if let Some(target_engine) = init.preferred_engine {
            if book.engine() != target_engine {
                let _ = book.switch_engine(target_engine, &mut runtime, &mut proxy, &mut tun, &mut vpn);
            }
        } else if book.engine() == Engine::Mihomo && mihomo_bin.is_none() && rust_bin.is_some() {
            let _ = book.switch_engine(Engine::Rust, &mut runtime, &mut proxy, &mut tun, &mut vpn);
        } else if book.engine() == Engine::Rust && rust_bin.is_none() && mihomo_bin.is_some() {
            let _ = book.switch_engine(Engine::Mihomo, &mut runtime, &mut proxy, &mut tun, &mut vpn);
        }

        let traffic_path = init.data_dir.join("traffic-history.json");
        let mut traffic = TrafficHistory::new(traffic_path);
        traffic.set_enabled(shell.traffic_history);
        traffic.set_insights_enabled(shell.traffic_insights);

        runtime.set_engine(book.engine());
        if (init.auto_connect || init.enable_tun == Some(true)) && book.active_profile().is_some() {
            book.connect(&mut runtime, &mut proxy, &mut tun, &mut vpn);
        }

        let (events, _) = broadcast::channel(256);

        Self {
            data_dir: init.data_dir,
            geo_dir: init.geo_dir,
            session: Mutex::new(Session {
                book,
                runtime,
                proxy,
                tun,
                vpn,
            }),
            kernel: Mutex::new(kernel_mgr),
            shell: Mutex::new(shell),
            traffic: Mutex::new(traffic),
            webdav_ok: AtomicBool::new(false),
            probe_cancel: Mutex::new(None),
            website_probe_cancel: Mutex::new(None),
            node_test_cancel: Mutex::new(None),
            exit_ip_cancel: Mutex::new(None),
            // Browsers drop events of runs older than the last one they saw, so
            // ids must keep growing across server restarts.
            run_seq: AtomicU64::new(diagnostics::now_ms()),
            events,
            mcp: Mutex::new(None),
        }
    }

    pub fn attach_mcp(&self, host: Arc<crate::mcp::ServerMcpHost>) {
        let mut slot = self.mcp.lock().unwrap_or_else(|p| p.into_inner());
        *slot = Some(host);
    }

    pub fn active_engine_label(&self) -> String {
        let s = self.session.lock().unwrap_or_else(|p| p.into_inner());
        match s.book.engine() {
            Engine::Mihomo => "mihomo".to_string(),
            Engine::Rust => "rust".to_string(),
        }
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<ServerEvent> {
        self.events.subscribe()
    }

    fn emit(&self, name: &str, payload: Value) {
        let _ = self.events.send(ServerEvent {
            name: name.to_string(),
            payload,
        });
    }

    fn emit_snapshot(&self, snap: &ProfileSnapshot) {
        if self.events.receiver_count() == 0 {
            return;
        }
        if let Ok(val) = serde_json::to_value(snap) {
            self.emit("profile-changed", val);
        }
    }

    /// Tests node latency without holding the session during the probes, so the
    /// panel stays responsive and `cancel_node_test` takes effect at once. A
    /// newer run replaces the one in progress.
    fn run_node_test(&self, scope: NodeTestScope<'_>) -> ProfileSnapshot {
        let cancel = Arc::new(AtomicBool::new(false));
        let slot = || self.node_test_cancel.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(previous) = slot().replace(Arc::clone(&cancel)) {
            previous.store(true, Ordering::Release);
        }
        let run_id = self.run_seq.fetch_add(1, Ordering::Relaxed);
        let snapshot = self.probe_nodes(scope, run_id, &cancel);
        let mut active = slot();
        if active.as_ref().is_some_and(|flag| Arc::ptr_eq(flag, &cancel)) {
            *active = None;
        }
        drop(active);
        self.emit_snapshot(&snapshot);
        snapshot
    }

    fn probe_nodes(&self, scope: NodeTestScope<'_>, run_id: u64, cancel: &AtomicBool) -> ProfileSnapshot {
        let plan = {
            let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
            let Session { book, runtime, .. } = &mut *s;
            if cancel.load(Ordering::Acquire) {
                return book.snapshot();
            }
            let kernel = runtime.kernel_session();
            // Without a kernel, TCPing can still reach the servers directly.
            let offline = if runtime.running() {
                None
            } else {
                book.prepare_offline_tcping_test(scope, runtime.provider_home().as_deref(), true)
            };
            match offline.unwrap_or_else(|| book.prepare_node_test(scope, runtime, kernel)) {
                NodeTestPrep::Immediate(snapshot) => return snapshot,
                NodeTestPrep::Plan(plan) => plan,
            }
        };
        let total = plan.nodes.len();
        let mut tested = 0;
        let outcome = nodes::fetch_provider_delays_with_options(
            plan.endpoint.as_ref(),
            &plan.nodes,
            &plan.catalog,
            &plan.probe_options,
            Some(cancel),
            &mut |node, delay, failed, delay_kind| {
                if !plan.emit_progress {
                    return;
                }
                tested += 1;
                let event = nodes::NodeTestEvent {
                    node: node.to_string(),
                    delay,
                    failed,
                    tested,
                    total,
                    run_id: Some(run_id),
                    delay_kind,
                };
                if let Ok(payload) = serde_json::to_value(event) {
                    self.emit("node-test", payload);
                }
            },
        );
        let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
        let Session { book, runtime, .. } = &mut *s;
        if !cancel.load(Ordering::Acquire) {
            let kernel = runtime.kernel_session();
            if book.finish_node_test(&plan, outcome, runtime, kernel) {
                runtime.invalidate_node_catalog();
            }
        }
        book.snapshot()
    }

    fn monitor_kernel(&self, session: &mut Session) {
        let Session { book, runtime, proxy, tun, vpn } = session;
        let changed = if book.kill_switch_blocking() {
            book.retry_kill_switch_restart(runtime, tun, vpn)
        } else if book.is_connected() && !runtime.running() {
            book.recover_crashed_kernel(runtime, proxy, tun, vpn)
        } else {
            None
        };
        book.rearm_kill_switch_if_due(tun);
        if let Some(snapshot) = changed {
            self.emit_snapshot(&snapshot);
        }
    }

    pub fn background_tick(&self) {
        // Browsers already poll profile_state. Reserve full SSE snapshots for changes.
        let mut session = self.session.lock().unwrap_or_else(|p| p.into_inner());
        self.monitor_kernel(&mut session);
        let Session { book, runtime, .. } = &mut *session;
        let mut history = self.traffic.lock().unwrap_or_else(|p| p.into_inner());
        if !book.is_connected() {
            history.end_session();
            return;
        }
        if !history.enabled() {
            return;
        }
        let Some((id, name)) = book.active_profile() else { return };
        let Some(endpoint) = ProfileBook::controller_of(runtime) else { return };
        let Some(revision) = history.begin_sample(id, runtime.kernel_session()) else { return };
        let baseline = history.idle_baseline();
        if baseline.is_some() && baseline == runtime.streamed_idle_traffic() {
            history.checkpoint_if_due(&crate::traffic_history::today());
            return;
        }
        drop(history);
        drop(session);

        // Keep controller I/O out of the session lock. Clearing history invalidates
        // the reservation, and a failed read must leave the counters intact.
        let Ok(sample) = diagnostics::fetch_connection_traffic(&endpoint, baseline) else { return };
        let date = crate::traffic_history::today();
        let mut history = self.traffic.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(sample) = sample {
            history.record_reserved_sample(revision, &date, &name, &sample);
        } else if history.is_reserved_sample(revision) {
            history.checkpoint_if_due(&date);
        }
    }

    pub fn shutdown(&self) {
        let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
        let Session {
            book,
            runtime,
            proxy,
            tun,
            vpn,
        } = &mut *s;
        if book.is_connected() {
            book.disconnect(runtime, proxy, tun, vpn);
        }
        runtime.shutdown();
        self.traffic.lock().unwrap_or_else(|p| p.into_inner()).end_session();
    }

    fn secret_store(&self) -> FileSecretStore {
        FileSecretStore {
            dir: self.data_dir.clone(),
        }
    }

    fn shell_payload(&self) -> Value {
        let state = self.shell.lock().unwrap_or_else(|p| p.into_inner()).clone();
        json!({
            "theme": state.theme,
            "palette": state.palette,
            "last_entry": state.last_entry,
            "language": state.language,
            "locale": i18n::locale().tag(),
            "favorite_nodes": state.favorite_nodes,
            "home_pinned_groups": state.home_pinned_groups,
            "home_layout": state.effective_home_layout(),
            "website_check_targets": state.effective_website_check_targets(),
            "floating_window": false,
            "server_mode": true,
        })
    }

    fn app_info_payload(&self) -> Value {
        let state = self.shell.lock().unwrap_or_else(|p| p.into_inner()).clone();
        json!({
            "version": crate::SERVER_VERSION,
            "edition": Value::Null,
            "platform": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "server_mode": true,
            "autostart": Value::Null,
            "close_to_tray": false,
            "silent_start": false,
            "release_ui_on_close": false,
            "auto_exit_ip": state.auto_exit_ip,
            "traffic_history": state.traffic_history,
            "show_tray_speed": false,
            "floating_window": false,
            "floating_window_limited": false,
            "exit_ip_details": state.exit_ip_details,
            "insecure_node_marks": state.insecure_node_marks,
            "traffic_insights": state.traffic_insights,
            "home_today_usage": state.home_today_usage,
            "data_dir": self.data_dir.to_string_lossy(),
        })
    }

    fn persist_shell(&self, state: &ShellState) -> Result<(), String> {
        write_shell_state(&self.data_dir.join("shell.json"), state)
    }

    /// Adopt the settings a restore or sync brought in. The recorder follows the
    /// restored switches at once instead of after the next start.
    fn apply_restored_shell(&self, restored: ShellState) {
        let (history, insights) = (restored.traffic_history, restored.traffic_insights);
        {
            let mut state = self.shell.lock().unwrap_or_else(|p| p.into_inner());
            *state = restored;
            let _ = self.persist_shell(&state);
        }
        let mut traffic = self.traffic.lock().unwrap_or_else(|p| p.into_inner());
        traffic.set_enabled(history);
        traffic.set_insights_enabled(insights);
        drop(traffic);
        self.emit("shell-changed", self.shell_payload());
    }

    /// Restore non-sensitive MCP preferences from a backup or WebDAV sync payload
    /// while preserving the server's local Bearer token (R12).
    fn apply_restored_mcp_preferences(&self, mcp_prefs: Option<&Value>) -> Result<(), String> {
        let host = self
            .mcp
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(host) = host {
            let view = host.replace_config_from_backup(mcp_prefs)?;
            if let Ok(v) = serde_json::to_value(&view) {
                self.emit("mcp-status-changed", v);
            }
        }
        Ok(())
    }

    fn kernel_home_path(&self) -> PathBuf {
        self.data_dir.join("runtime")
    }

    fn engines_state(&self) -> EnginesState {
        let s = self.session.lock().unwrap_or_else(|p| p.into_inner());
        let active = s.book.engine();
        let running = s.book.is_connected();
        let mihomo_installed = s.runtime.binary_for(Engine::Mihomo).is_some_and(|p| p.is_file());
        let rust_installed = s.runtime.binary_for(Engine::Rust).is_some_and(|p| p.is_file());
        // Kernel downloads acquire the kernel manager before updating the session.
        drop(s);
        let mihomo_ver = self.kernel.lock().unwrap_or_else(|p| p.into_inner()).status().version;
        EnginesState {
            selected: active.as_str().to_string(),
            running: running.then(|| active.as_str().to_string()),
            failure: None,
            mihomo: EngineInfo {
                id: Engine::Mihomo.as_str().to_string(),
                label: "Mihomo".to_string(),
                available: mihomo_installed,
                version: mihomo_ver,
                running: running && active == Engine::Mihomo,
                instance: None,
            },
            rust: EngineInfo {
                id: Engine::Rust.as_str().to_string(),
                label: "Billow Rust".to_string(),
                available: rust_installed,
                version: None,
                running: running && active == Engine::Rust,
                instance: None,
            },
        }
    }

    fn current_backup_file(&self) -> BackupFile {
        let profiles = {
            let s = self.session.lock().unwrap_or_else(|p| p.into_inner());
            s.book.backup_state()
        };
        let shell = self.shell.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let mcp_prefs = self
            .mcp
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .and_then(|h| h.to_backup_value());
        backup::compose_with_extensions(
            profiles,
            &shell,
            crate::SERVER_VERSION,
            "linux",
            &backup::device_name(),
            diagnostics::now_ms(),
            None,
            None,
            mcp_prefs,
        )
    }

    fn webdav_account(&self) -> Result<WebDavAccount, String> {
        let shell = self.shell.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let url = shell.webdav_url.trim().to_string();
        if url.is_empty() {
            return Err("未配置 WebDAV 服务器地址".to_string());
        }
        Ok(WebDavAccount {
            url,
            username: shell.webdav_user,
            password: shell.webdav_password,
        })
    }

    pub fn dispatch(&self, cmd: &str, args: Value) -> Result<Value, String> {
        match cmd {
            // ── Shell & App info ─────────────────────────────────────────
            "shell_state" => Ok(self.shell_payload()),
            "app_info" => Ok(self.app_info_payload()),
            "open_data_dir" => Ok(json!(self.data_dir.to_string_lossy())),
            "set_theme" => {
                let theme = resolve_theme(req_str(&args, &["theme"])?).to_string();
                let payload = {
                    let mut st = self.shell.lock().unwrap_or_else(|p| p.into_inner());
                    st.theme = theme;
                    self.persist_shell(&st)?;
                    drop(st);
                    self.shell_payload()
                };
                self.emit("shell-changed", payload.clone());
                Ok(payload)
            }
            "set_palette" => {
                let palette = resolve_palette(req_str(&args, &["palette"])?).to_string();
                let payload = {
                    let mut st = self.shell.lock().unwrap_or_else(|p| p.into_inner());
                    st.palette = palette;
                    self.persist_shell(&st)?;
                    drop(st);
                    self.shell_payload()
                };
                self.emit("shell-changed", payload.clone());
                Ok(payload)
            }
            "set_language" => {
                let lang = resolve_language(req_str(&args, &["language"])?).to_string();
                apply_locale(&lang);
                let payload = {
                    let mut st = self.shell.lock().unwrap_or_else(|p| p.into_inner());
                    st.language = lang;
                    self.persist_shell(&st)?;
                    drop(st);
                    self.shell_payload()
                };
                self.emit("shell-changed", payload.clone());
                Ok(payload)
            }
            "set_last_entry" => {
                let entry = resolve_entry(req_str(&args, &["entry"])?).to_string();
                let mut st = self.shell.lock().unwrap_or_else(|p| p.into_inner());
                st.last_entry = entry;
                self.persist_shell(&st)?;
                Ok(json!(null))
            }
            "set_exit_ip_auto" => {
                let enabled = req_bool(&args, &["enabled"])?;
                let mut st = self.shell.lock().unwrap_or_else(|p| p.into_inner());
                st.auto_exit_ip = enabled;
                if let Some(layout) = st.home_layout.as_mut() {
                    layout.set_hidden("exit_ip", !enabled);
                }
                self.persist_shell(&st)?;
                drop(st);
                let payload = self.app_info_payload();
                self.emit("shell-changed", self.shell_payload());
                Ok(payload)
            }
            "set_exit_ip_details" => {
                let enabled = req_bool(&args, &["enabled"])?;
                let mut st = self.shell.lock().unwrap_or_else(|p| p.into_inner());
                st.exit_ip_details = enabled;
                self.persist_shell(&st)?;
                drop(st);
                let payload = self.app_info_payload();
                self.emit("shell-changed", self.shell_payload());
                Ok(payload)
            }
            "set_home_today_usage" => {
                let enabled = req_bool(&args, &["enabled"])?;
                let mut st = self.shell.lock().unwrap_or_else(|p| p.into_inner());
                st.home_today_usage = enabled;
                if let Some(layout) = st.home_layout.as_mut() {
                    layout.set_hidden("today_usage", !enabled);
                }
                self.persist_shell(&st)?;
                drop(st);
                let payload = self.app_info_payload();
                self.emit("shell-changed", self.shell_payload());
                Ok(payload)
            }
            "set_insecure_node_marks" => {
                let enabled = req_bool(&args, &["enabled"])?;
                {
                    let mut st = self.shell.lock().unwrap_or_else(|p| p.into_inner());
                    st.insecure_node_marks = enabled;
                    self.persist_shell(&st)?;
                }
                {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    s.book.set_insecure_marks(enabled);
                }
                let payload = self.app_info_payload();
                self.emit("shell-changed", self.shell_payload());
                Ok(payload)
            }
            "set_traffic_history" => {
                let enabled = req_bool(&args, &["enabled"])?;
                {
                    let mut st = self.shell.lock().unwrap_or_else(|p| p.into_inner());
                    st.traffic_history = enabled;
                    self.persist_shell(&st)?;
                }
                {
                    let mut t = self.traffic.lock().unwrap_or_else(|p| p.into_inner());
                    t.set_enabled(enabled);
                }
                let payload = self.app_info_payload();
                self.emit("shell-changed", self.shell_payload());
                Ok(payload)
            }
            "set_traffic_insights" => {
                let enabled = req_bool(&args, &["enabled"])?;
                {
                    let mut st = self.shell.lock().unwrap_or_else(|p| p.into_inner());
                    st.traffic_insights = enabled;
                    self.persist_shell(&st)?;
                }
                {
                    let mut t = self.traffic.lock().unwrap_or_else(|p| p.into_inner());
                    t.set_insights_enabled(enabled);
                }
                let payload = self.app_info_payload();
                self.emit("shell-changed", self.shell_payload());
                Ok(payload)
            }
            "set_favorite_nodes" => {
                let raw: std::collections::BTreeMap<String, Vec<String>> =
                    parse_field(&args, &["favoriteNodes", "favorite_nodes"])?;
                let cleaned = clean_favorite_nodes(&raw);
                {
                    let mut st = self.shell.lock().unwrap_or_else(|p| p.into_inner());
                    st.favorite_nodes = cleaned;
                    self.persist_shell(&st)?;
                }
                let payload = self.shell_payload();
                self.emit("shell-changed", payload.clone());
                Ok(payload)
            }
            "set_home_pinned_groups" => {
                let groups: Vec<String> = parse_field(&args, &["groups"])?;
                let cleaned = clean_home_pinned_groups(&groups);
                {
                    let mut st = self.shell.lock().unwrap_or_else(|p| p.into_inner());
                    st.home_pinned_groups = cleaned;
                    self.persist_shell(&st)?;
                }
                let payload = self.shell_payload();
                self.emit("shell-changed", payload.clone());
                Ok(payload)
            }
            "set_home_layout" => {
                let layout: Option<HomeLayoutConfig> = opt_parse_field(&args, &["layout"])?;
                {
                    let mut st = self.shell.lock().unwrap_or_else(|p| p.into_inner());
                    match layout {
                        Some(raw) => {
                            let normalized = raw.normalized();
                            st.auto_exit_ip = !normalized.is_hidden("exit_ip");
                            st.home_today_usage = !normalized.is_hidden("today_usage");
                            st.home_layout = Some(normalized);
                        }
                        None => {
                            st.home_layout = None;
                            st.auto_exit_ip = true;
                            st.home_today_usage = true;
                        }
                    }
                    self.persist_shell(&st)?;
                }
                let payload = self.shell_payload();
                self.emit("shell-changed", payload.clone());
                Ok(payload)
            }
            "set_website_check_targets" => {
                let targets: Option<Vec<WebsiteCheckTarget>> =
                    opt_parse_field(&args, &["targets"])?;
                let cleaned = targets.as_deref().map(clean_website_check_targets);
                {
                    let mut st = self.shell.lock().unwrap_or_else(|p| p.into_inner());
                    st.website_check_targets = cleaned;
                    self.persist_shell(&st)?;
                }
                let payload = self.shell_payload();
                self.emit("shell-changed", payload.clone());
                Ok(payload)
            }
            "set_autostart" | "set_app_behavior" | "set_floating_window" => {
                Ok(self.app_info_payload())
            }
            "show_main_window" => Ok(json!(null)),
            "sync_tray" => Ok(json!(null)),
            "hotkey_settings" => Ok(json!({ "supported": false, "bindings": {}, "failures": {} })),
            "set_hotkey" => Err("全局快捷键仅在桌面端原生应用中可用".to_string()),

            // ── Kernel & Engines ─────────────────────────────────────────
            "kernel_status" | "kernel_state" => {
                let mut st = self.kernel.lock().unwrap_or_else(|p| p.into_inner()).status();
                st.ready |= self.session.lock().unwrap_or_else(|p| p.into_inner())
                    .runtime.binary_for(Engine::Mihomo).is_some_and(|p| p.is_file());
                to_json(st)
            }
            "set_kernel_channel" | "refresh_kernel" | "sync_kernel" | "download_kernel" => {
                let running = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .runtime
                    .running_kernel_path();
                let mut k = self.kernel.lock().unwrap_or_else(|p| p.into_inner());
                k.protect_running_path(running);
                let channel = if cmd == "refresh_kernel" {
                    Ok(k.channel())
                } else {
                    parse_channel(opt_str(&args, &["channel"]).unwrap_or("stable"))
                };
                let mut st = match channel {
                    Ok(channel) => k.sync(channel, &GithubReleaseClient::new()),
                    Err(message) => k.fail_without_change(message),
                };
                let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(path) = k.installed_path() {
                    s.runtime.set_kernel_path(Some(path));
                }
                st.ready |= s.runtime.binary_for(Engine::Mihomo).is_some_and(|p| p.is_file());
                to_json(st)
            }
            "connect_kernel" => {
                let res = self.kernel.lock().unwrap_or_else(|p| p.into_inner()).connect();
                Ok(json!({
                    "failed": res.failed,
                    "failure": res.failure,
                    "system_proxy": res.system_proxy,
                    "tun": res.tun,
                    "vpn": res.vpn,
                }))
            }
            "kernel_engines" => to_json(self.engines_state()),
            "set_kernel_engine" => {
                let raw = req_str(&args, &["engine"])?;
                let target = match raw.to_ascii_lowercase().as_str() {
                    "mihomo" => Engine::Mihomo,
                    "rust" => Engine::Rust,
                    _ => return Err(format!("不支持的内核：{raw}")),
                };
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session {
                        book,
                        runtime,
                        proxy,
                        tun,
                        vpn,
                    } = &mut *s;
                    if !runtime.binary_for(target).is_some_and(|p| p.is_file()) {
                        return Err(format!("未找到 {} 内核", target.label()));
                    }
                    book.switch_engine(target, runtime, proxy, tun, vpn)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "kernel_gc" => {
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.flush_cache("gc", None, runtime)
                };
                to_json(snap)
            }

            // ── Profiles & Session Lifecycle ─────────────────────────────
            "profile_state" => {
                let known_rev = opt_str(&args, &["nodeCatalogRevision", "node_catalog_revision"]);
                let details = opt_bool(&args, &["connectionDetails", "connection_details"]).unwrap_or(true);
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    self.monitor_kernel(&mut s);
                    let Session { book, runtime, .. } = &mut *s;
                    if let Some(q) = opt_str(&args, &["connectionQuery", "connection_query"]) {
                        book.set_connection_query(q, runtime);
                    }
                    if let Some(f) = opt_str(&args, &["logFilter", "log_filter"]) {
                        book.set_log_filter(f, runtime);
                    }
                    book.sync_runtime_view(runtime, details);
                    book.snapshot().with_node_catalog_revision(known_rev)
                };
                to_json(snap)
            }
            "connect_session" => {
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session {
                        book,
                        runtime,
                        proxy,
                        tun,
                        vpn,
                    } = &mut *s;
                    book.connect(runtime, proxy, tun, vpn)
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "disconnect_session" => {
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session {
                        book,
                        runtime,
                        proxy,
                        tun,
                        vpn,
                    } = &mut *s;
                    book.disconnect(runtime, proxy, tun, vpn)
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "restart_kernel" => {
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session {
                        book,
                        runtime,
                        proxy,
                        tun,
                        vpn,
                    } = &mut *s;
                    book.restart_kernel(runtime, proxy, tun, vpn)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "set_outbound_mode" => {
                let mode = req_str(&args, &["mode"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.set_outbound_mode(mode, runtime)
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "set_system_proxy" => Err("Web 面板不控制主机系统代理，请使用局域网共享或 TUN".to_string()),
            "set_tun_enabled" => {
                let enabled = req_bool(&args, &["enabled"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session {
                        book,
                        runtime,
                        proxy,
                        tun,
                        vpn,
                    } = &mut *s;
                    book.set_tun(enabled, runtime, proxy, tun, vpn)
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "save_kernel_settings" => {
                let settings: KernelSettings = parse_field(&args, &["settings"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session {
                        book,
                        runtime,
                        proxy,
                        tun,
                        vpn,
                    } = &mut *s;
                    book.save_settings(settings, runtime, proxy, tun, vpn)
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "set_kill_switch" => {
                let enabled = req_bool(&args, &["enabled"])?;
                let allow_lan = opt_bool(&args, &["allowLan", "allow_lan"]).unwrap_or(true);
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session {
                        book,
                        runtime,
                        proxy,
                        tun,
                        vpn,
                    } = &mut *s;
                    book.set_kill_switch(enabled, allow_lan, runtime, proxy, tun, vpn)
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "kill_switch_status" => {
                let s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                let (enabled, allow_lan) = s.book.kill_switch_settings();
                Ok(json!({
                    "supported": cfg!(target_os = "linux"),
                    "enabled": enabled,
                    "allow_lan": allow_lan,
                    "blocking": s.book.kill_switch_blocking(),
                    "reason": s.book.kill_switch_block_reason(),
                }))
            }
            "restore_network" => {
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session {
                        book,
                        runtime,
                        proxy,
                        tun,
                        vpn,
                    } = &mut *s;
                    book.restore_network(runtime, proxy, tun, vpn)
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "linux_tun_status" => {
                let kernel_path = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    s.runtime.running_kernel_path().or_else(|| s.runtime.executable_path())
                };
                to_json(takeover::linux_tun_status(kernel_path.as_deref()))
            }
            "authorize_linux_tun" => {
                let kernel_path = self.session.lock().unwrap_or_else(|p| p.into_inner())
                    .runtime.executable_path()
                    .ok_or_else(|| "未找到内核二进制，无法授予 Linux TUN 权限".to_string())?;
                to_json(takeover::authorize_linux_tun(&kernel_path)?)
            }
            "lan_address" => Ok(json!(crate::lan_ipv4())),
            "clear_notice" => {
                let snap = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .clear_notice();
                self.emit_snapshot(&snap);
                to_json(snap)
            }

            // ── Profile CRUD, Refresh, Composite & Content ───────────────
            "add_subscription_profile" => {
                let url = req_str(&args, &["url"])?;
                let name = opt_str(&args, &["name"]);
                let snap = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .add_subscription_named(url, name);
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "add_local_profile" => {
                let name = req_str(&args, &["name"])?;
                let content = req_str(&args, &["content"])?;
                let snap = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .add_local(name, content);
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "stage_install_link" => {
                let raw = req_str(&args, &["url", "raw"])?;
                let snap = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .stage_install_link(raw);
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "confirm_install_link" => {
                let snap = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .confirm_pending();
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "cancel_install_link" => {
                let snap = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .cancel_pending();
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "enable_profile" => {
                let id = req_str(&args, &["id"])?;
                let client = HttpSubscriptionClient::new();
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.enable(id, &client, runtime)
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "update_profile" => {
                let id = req_str(&args, &["id"])?;
                let client = HttpSubscriptionClient::new();
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.update(id, &client, runtime)
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "refresh_profile" => {
                let id = req_str(&args, &["id"])?;
                let req = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    s.book.prepare_refresh(id)
                };
                let snap = if let Some(req) = req {
                    let client = HttpSubscriptionClient::new();
                    let fetched = req.fetch(&client);
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    let _ = book.finish_refresh(&req, fetched, runtime);
                    book.snapshot()
                } else {
                    self.session.lock().unwrap_or_else(|p| p.into_inner()).book.snapshot()
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "refresh_all_profiles" => {
                let ids = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .subscription_ids();
                let client = HttpSubscriptionClient::new();
                for id in ids {
                    let req = self
                        .session
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .book
                        .prepare_refresh(&id);
                    if let Some(req) = req {
                        let fetched = req.fetch(&client);
                        let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                        let Session { book, runtime, .. } = &mut *s;
                        book.finish_refresh(&req, fetched, runtime);
                    }
                }
                let snap = self.session.lock().unwrap_or_else(|p| p.into_inner()).book.snapshot();
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "delete_profile" => {
                let id = req_str(&args, &["id"])?;
                let snap = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .delete_profile(id);
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "duplicate_profile" => {
                let id = req_str(&args, &["id"])?;
                let snap = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .duplicate_profile(id)?;
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "export_profile_yaml" => {
                let id = req_str(&args, &["id"])?;
                let s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                let (name, content) = s
                    .book
                    .profile_name_and_content(id)
                    .ok_or_else(|| "配置不存在".to_string())?;
                let exports = self.data_dir.join("exports");
                let _ = fs::create_dir_all(&exports);
                let safe: String = name
                    .chars()
                    .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                    .collect();
                let out = exports.join(format!("{}-{}.yaml", safe.trim_matches('_'), diagnostics::now_ms()));
                fs::write(&out, &content).map_err(|e| format!("写入导出文件失败：{e}"))?;
                Ok(json!(out.to_string_lossy()))
            }
            "rename_profile" => {
                let id = req_str(&args, &["id"])?;
                let name = req_str(&args, &["name"])?;
                let snap = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .rename_profile(id, name);
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "reorder_profiles" => {
                let ids: Vec<String> = parse_field(&args, &["ids"])?;
                let snap = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .reorder_profiles(&ids)?;
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "set_profile_source" => {
                let id = req_str(&args, &["id"])?;
                let url = req_str(&args, &["url"])?;
                let snap = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .set_profile_source(id, url);
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "set_profile_user_agent" => {
                let id = req_str(&args, &["id"])?;
                let ua = opt_str(&args, &["userAgent", "user_agent"]).unwrap_or("");
                let snap = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .set_profile_user_agent(id, ua);
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "set_profile_age_key" => {
                let id = req_str(&args, &["id"])?;
                let key = opt_str(&args, &["ageKey", "age_key", "keys"]).unwrap_or("");
                let snap = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .set_profile_age_key(id, key);
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "set_profile_interval" => {
                let id = req_str(&args, &["id"])?;
                let hours = req_u64(&args, &["hours"])? as u32;
                let snap = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .set_profile_interval(id, hours);
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "set_profile_auto_options" => {
                let id = req_str(&args, &["id"])?;
                let auto_test = req_bool(&args, &["autoTestOnUpdate", "auto_test_on_update"])?;
                let auto_hide = req_bool(&args, &["autoHideFailures", "auto_hide_failures"])?;
                let threshold = opt_u64(&args, &["hideThreshold", "hide_threshold"])
                    .unwrap_or(3)
                    .min(u8::MAX as u64) as u8;
                let snap = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .set_profile_auto_options(id, auto_test, auto_hide, threshold);
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "restore_auto_hidden" => {
                let id = req_str(&args, &["id"])?;
                let snap = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .restore_auto_hidden(id);
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "profile_content" => {
                let id = req_str(&args, &["id"])?;
                let content = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .profile_content(id)
                    .ok_or_else(|| "配置不存在".to_string())?;
                Ok(json!(content))
            }
            "save_profile_content" => {
                let id = req_str(&args, &["id"])?;
                let content = req_str(&args, &["content"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.save_profile_content(id, content, runtime);
                    book.snapshot()
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "save_profile_override" => {
                let id = req_str(&args, &["id"])?;
                let text = opt_str(&args, &["text", "overrideText", "override_text"]).unwrap_or("");
                let snap = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .save_override(id, text);
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "preview_profile_override" => {
                let id = req_str(&args, &["id"])?;
                let text = opt_str(&args, &["text", "overrideText", "override_text"]).unwrap_or("");
                let prev = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .preview_override(id, text)?;
                to_json(prev)
            }
            "preview_full_override_pipeline" => {
                let id = req_str(&args, &["id"])?;
                let draft = opt_str(&args, &["inlineDraft", "inline_draft"]);
                let prev = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .preview_full_override_pipeline(id, draft)?;
                to_json(prev)
            }
            "effective_config" => {
                let yaml = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .effective_config()?;
                Ok(json!(yaml))
            }
            "config_overview" => {
                let ov = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .config_overview()?;
                to_json(ov)
            }
            "composite_profile_save" => {
                let input: SaveCompositeProfileInput = parse_field(&args, &["input"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.save_composite_profile(input, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "resync_composite_profile" => {
                let id = req_str(&args, &["id"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.resync_composite_profile(id, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }

            // ── Proxies, Node Selection, Latency Tests & Node Detail ─────
            "select_profile_node" => {
                let group = req_str(&args, &["group"])?;
                let node = req_str(&args, &["node"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.select_node(group, node, runtime)
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "unfix_profile_group" => {
                let group = req_str(&args, &["group"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.unfix_group(group, runtime)
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "test_profile_group" => {
                let group = req_str(&args, &["group"])?;
                to_json(self.run_node_test(NodeTestScope::Group(group)))
            }
            "test_all_nodes" => to_json(self.run_node_test(NodeTestScope::All)),
            "test_failed_nodes" => {
                let group = opt_str(&args, &["group"]);
                to_json(self.run_node_test(NodeTestScope::Failed(group)))
            }
            "test_node" => {
                let node = req_str(&args, &["node"])?;
                to_json(self.run_node_test(NodeTestScope::Single(node)))
            }
            "cancel_node_test" => {
                let active = self.node_test_cancel.lock().unwrap_or_else(|p| p.into_inner()).take();
                if let Some(flag) = &active {
                    flag.store(true, Ordering::Release);
                }
                Ok(json!(active.is_some()))
            }
            "node_detail" => {
                let name = req_str(&args, &["name"])?;
                let home = self.kernel_home_path();
                let detail = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .node_detail(name, Some(&home))?;
                to_json(detail)
            }

            // ── Custom Nodes & Landing Rules ─────────────────────────────
            "preview_custom_nodes_import" => {
                let raw = req_str(&args, &["raw"])?;
                let res = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .preview_custom_nodes_import(raw);
                to_json(res)
            }
            "import_custom_nodes" => {
                let raw = req_str(&args, &["raw"])?;
                let dialer: Option<DialerTarget> = opt_parse_field(&args, &["dialer"])?;
                let res = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.import_custom_nodes(raw, dialer, runtime)?
                };
                self.emit_snapshot(&res.snapshot);
                to_json(res)
            }
            "save_custom_node" => {
                let input: SaveCustomNodeInput = parse_field(&args, &["input", "node"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.save_custom_node(input, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "delete_custom_node" => {
                let id = req_str(&args, &["id"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.delete_custom_node(id, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "set_custom_node_enabled" => {
                let id = req_str(&args, &["id"])?;
                let enabled = req_bool(&args, &["enabled"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.set_custom_node_enabled(id, enabled, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "set_custom_nodes_overlay" => {
                let enabled = req_bool(&args, &["enabled"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.set_custom_nodes_overlay(enabled, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "reorder_custom_nodes" => {
                let ids: Vec<String> = parse_field(&args, &["ids"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.reorder_custom_nodes(&ids, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "save_landing_rules" => {
                let rules_enabled = opt_bool(&args, &["rulesEnabled", "rules_enabled"]).unwrap_or(true);
                let rules: Vec<LandingRule> = parse_field(&args, &["rules"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.save_landing_rules(rules_enabled, rules, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "use_custom_profile" => {
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.use_custom_profile(runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "export_node_share" => {
                let id = req_str(&args, &["id"])?;
                let res = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .export_custom_node_share(id)?;
                to_json(res)
            }
            "test_custom_node" => {
                let id = req_str(&args, &["id"])?;
                let res = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.test_custom_node(id, runtime)?
                };
                to_json(res)
            }
            "test_all_custom_nodes" => {
                let res = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.test_all_custom_nodes(runtime)?
                };
                to_json(res)
            }

            // ── Override Library, Visual Rules & Snapshots ───────────────
            "save_override_item" => {
                let input: SaveOverrideItemInput = parse_field(&args, &["input", "item"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.save_override_item(input, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "delete_override_item" => {
                let id = req_str(&args, &["id"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.delete_override_item(id, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "set_override_item_enabled" => {
                let id = req_str(&args, &["id"])?;
                let enabled = req_bool(&args, &["enabled"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.set_override_item_enabled(id, enabled, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "reorder_override_items" => {
                let ids: Vec<String> = parse_field(&args, &["ids"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.reorder_override_items(&ids, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "set_profile_overrides" => {
                let profile_id = req_str(&args, &["profileId", "profile_id", "id"])?;
                let ids: Vec<String> = parse_field(&args, &["overrideIds", "override_ids", "ids"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.set_profile_overrides(profile_id, ids, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "confirm_override_script" => {
                let id = req_str(&args, &["id"])?;
                let hash = req_str(&args, &["hash", "scriptHash", "script_hash"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.confirm_override_script(id, hash, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "preview_override_item" => {
                let profile_id = req_str(&args, &["profileId", "profile_id"])?;
                let item_id = req_str(&args, &["itemId", "item_id", "id"])?;
                let allow_unconfirmed =
                    opt_bool(&args, &["allowUnconfirmed", "allow_unconfirmed"]).unwrap_or(false);
                let prev = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .preview_override_item(profile_id, item_id, allow_unconfirmed)?;
                to_json(prev)
            }
            "refresh_override_item" => {
                let id = req_str(&args, &["id"])?;
                let client = HttpSubscriptionClient::new();
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.refresh_override_item(id, &client, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "save_visual_rules" => {
                let rules: Vec<VisualRule> = parse_field(&args, &["rules"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.save_visual_rules(rules, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "add_visual_rule" => {
                let rule: VisualRule = parse_field(&args, &["rule"])?;
                let prepend = opt_bool(&args, &["prepend"]).unwrap_or(true);
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.add_visual_rule(rule, prepend, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "preview_visual_rules" => {
                let rules: Vec<VisualRule> = parse_field(&args, &["rules"])?;
                let pid = opt_str(&args, &["profileId", "profile_id"]);
                let prev = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .preview_visual_rules(pid, &rules)?;
                to_json(prev)
            }
            "curated_rule_packs" => {
                let packs = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .curated_rule_packs();
                to_json(packs)
            }
            "save_visual_providers" => {
                let state: VisualProvidersState = parse_field(&args, &["state"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.save_visual_providers(state, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "apply_curated_rule_pack" => {
                let pack_id = req_str(&args, &["packId", "pack_id"])?;
                let policy = opt_str(&args, &["policy"]).unwrap_or("");
                let enabled = opt_bool(&args, &["enabled"]).unwrap_or(true);
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.apply_curated_rule_pack(pack_id, policy, enabled, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "list_snapshots" => {
                let pid = opt_str(&args, &["profileId", "profile_id"]);
                let list = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .list_snapshots(pid);
                to_json(list)
            }
            "create_manual_snapshot" => {
                let scope = opt_str(&args, &["scope"]).unwrap_or("global");
                let pid = opt_str(&args, &["profileId", "profile_id"]);
                let note = opt_str(&args, &["note"]);
                let meta = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .create_manual_snapshot(scope, pid, note)?;
                to_json(meta)
            }
            "snapshot_diff" => {
                let id = req_str(&args, &["id"])?;
                let diff = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .snapshot_diff(id)?;
                to_json(diff)
            }
            "rollback_snapshot" => {
                let id = req_str(&args, &["id"])?;
                let client = HttpSubscriptionClient::new();
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.rollback_snapshot(id, &client, runtime)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "delete_snapshot" => {
                let id = req_str(&args, &["id"])?;
                let ok = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .delete_snapshot(id)?;
                Ok(json!(ok))
            }
            "clear_snapshots" => {
                let scope = opt_str(&args, &["scope"]);
                let count = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .clear_snapshots(scope)?;
                Ok(json!(count))
            }

            // ── Connections, Rules, Logs, Providers & GEO ────────────────
            "close_connection" => {
                let id = req_str(&args, &["id"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.close_connections(Some(id), runtime)
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "close_connections" => {
                let ids: Option<Vec<String>> = opt_parse_field(&args, &["ids"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.close_connection_set(ids.as_deref(), runtime)
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "export_connections" => {
                let format = opt_str(&args, &["format"]).unwrap_or("csv");
                let content = req_str(&args, &["content"])?;
                let ext = if format.eq_ignore_ascii_case("json") { "json" } else { "csv" };
                let exports = self.data_dir.join("exports");
                let _ = fs::create_dir_all(&exports);
                let out = exports.join(format!("billow-connections-{}.{ext}", diagnostics::now_ms()));
                fs::write(&out, content).map_err(|e| format!("写入连接导出文件失败：{e}"))?;
                Ok(json!(out.to_string_lossy()))
            }
            "clear_logs" => {
                let snap = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .clear_logs();
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "export_logs" => {
                let content = req_str(&args, &["content"])?;
                let exports = self.data_dir.join("exports");
                let path = diagnostics::export_logs(&exports, content, diagnostics::now_ms())?;
                Ok(json!(path.to_string_lossy()))
            }
            "set_runtime_log_level" => {
                let level = req_str(&args, &["level"])?;
                let res = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.set_runtime_log_level(level, runtime)?
                };
                to_json(res)
            }
            "flush_cache" => {
                let which = opt_str(&args, &["which"]).unwrap_or("fakeip");
                let pid = opt_str(&args, &["profileId", "profile_id"]);
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.flush_cache(which, pid, runtime)
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "kernel_rules" | "rules_state" => {
                let rules = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.rules(runtime)
                };
                to_json(rules)
            }
            "set_rule_disabled" => {
                let toggle: RuleToggle = parse_field(&args, &["command", "toggle"])?;
                let rules = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.set_rule_disabled(toggle, runtime)?
                };
                to_json(rules)
            }
            "restore_all_disabled_rules" => {
                let rules = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.restore_all_disabled_rules(runtime)?
                };
                to_json(rules)
            }
            "match_rule" => {
                let input: RuleMatchInput = parse_field(&args, &["input"])?;
                let geo_dir = self.geo_dir.clone().unwrap_or_else(|| self.kernel_home_path());
                let (ctx, (engine, home)) = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    let ctx = book.rule_match_context(runtime)?;
                    let provider = runtime.rule_provider_home();
                    (ctx, provider)
                };
                diagnostics::parse_rule_target(&input)?;
                let kernel_rules = diagnostics::fetch_rules(&ctx.endpoint)?;
                let rows = diagnostics::rule_rows(
                    &ctx.config_rules,
                    &kernel_rules,
                    &ctx.disabled_rules,
                );
                let result = diagnostics::match_rules_with_options(
                    &rows,
                    &ctx.config_yaml,
                    Some(&home),
                    Some(&geo_dir),
                    Some(&ctx.endpoint),
                    &input,
                    engine,
                )?;
                to_json(result)
            }
            "group_usage" => {
                let group = req_str(&args, &["group"])?;
                let context = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.group_usage_context(runtime)
                };
                to_json(context.map_or(diagnostics::GroupUsage::Unknown, |context| context.evaluate(group)))
            }
            "match_custom_rule" => {
                let hit = RuleHit {
                    kind: req_str(&args, &["rule"])?.to_string(),
                    payload: req_str(&args, &["rulePayload", "rule_payload"])?.to_string(),
                    policy: opt_str(&args, &["policy"]).unwrap_or_default().to_string(),
                };
                let context = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .custom_rule_context();
                to_json(context.find(&hit))
            }
            "kernel_providers" => {
                let providers = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.providers(runtime)
                };
                to_json(providers)
            }
            "provider_action" => {
                let kind = req_str(&args, &["kind"])?;
                let name = req_str(&args, &["name"])?;
                let action = req_str(&args, &["action"])?;
                let endpoint = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    ProfileBook::controller_of(&mut s.runtime)
                        .ok_or_else(|| "请先连接内核".to_string())?
                };
                diagnostics::provider_action(&endpoint, kind, name, action)?;
                let providers = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.providers(runtime)
                };
                to_json(providers)
            }
            "provider_detail" => {
                let kind = req_str(&args, &["kind"])?;
                let name = req_str(&args, &["name"])?;
                let query = opt_str(&args, &["query"]).unwrap_or("");
                let home = self.kernel_home_path();
                if kind == "proxy" {
                    let endpoint = {
                        let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                        ProfileBook::controller_of(&mut s.runtime)
                            .ok_or_else(|| "请先连接内核".to_string())?
                    };
                    let detail = resources::proxy_detail(&endpoint, name)?;
                    to_json(detail)
                } else {
                    let (effective, engine) = {
                        let s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                        (s.book.effective_config().unwrap_or_default(), s.book.engine())
                    };
                    let detail = resources::rule_detail(&effective, name, Some(&home), query, engine);
                    to_json(detail)
                }
            }
            "geo_files" => {
                let home = self.geo_dir.clone().unwrap_or_else(|| self.kernel_home_path());
                to_json(resources::geo_files(Some(&home)))
            }
            "upgrade_geo" => {
                let keys: Vec<String> = opt_parse_field(&args, &["keys"])?.unwrap_or_default();
                let jsdelivr_once = opt_bool(&args, &["jsdelivrOnce", "jsdelivr_once"]).unwrap_or(false);
                let home = self.geo_dir.clone().unwrap_or_else(|| self.kernel_home_path());
                static GEO_UPDATE: std::sync::Mutex<()> = std::sync::Mutex::new(());
                let _guard = GEO_UPDATE.try_lock().map_err(|_| "GEO 更新正在进行")?;
                let (urls, local_proxy) = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.geo_download_context(runtime)
                };
                std::fs::create_dir_all(&home).map_err(|e| e.to_string())?;
                let staged = tempfile::tempdir_in(&home).map_err(|e| e.to_string())?;
                let effective_files = resources::geo_files(Some(&home));
                let mut batch = resources::download_geo_files(
                    staged.path(),
                    &urls,
                    &keys,
                    jsdelivr_once,
                    local_proxy.as_deref(),
                    |mut update| {
                        update.show_packet_file(&effective_files, resources::GeoSync::Pending);
                        if let Ok(val) = serde_json::to_value(&update) {
                            self.emit("geo-update", val);
                        }
                    },
                )?;
                if batch.results.iter().all(|item| item.error.is_some()) {
                    batch.files = effective_files;
                    for update in &mut batch.results {
                        update.show_packet_file(&batch.files, resources::GeoSync::Pending);
                    }
                } else {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session { book, runtime, .. } = &mut *s;
                    book.install_geo(runtime, &home, staged.path(), &mut batch)?;
                }
                to_json(batch)
            }

            // ── Diagnostics, DNS, Unlock, Bandwidth & Traffic ────────────
            "tailscale_login" => {
                let node = req_str(&args, &["node"])?;
                let check = opt_bool(&args, &["check"]).unwrap_or(false);
                let endpoint = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    if !s.book.is_rust_engine_active() { return Err("kernel_unavailable".into()); }
                    ProfileBook::controller_of(&mut s.runtime)
                };
                to_json(crate::nodes::tailscale_login(endpoint.as_ref(), node, check)?)
            }
            "tailscale_status" => {
                let node = req_str(&args, &["node"])?;
                let endpoint = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    if !s.book.is_rust_engine_active() { return Err("kernel_unavailable".into()); }
                    ProfileBook::controller_of(&mut s.runtime)
                };
                to_json(crate::nodes::tailscale_status(endpoint.as_ref(), node)?)
            }
            "tailscale_ping" => {
                let node = req_str(&args, &["node"])?;
                let target = req_str(&args, &["target"])?;
                let endpoint = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    if !s.book.is_rust_engine_active() { return Err("kernel_unavailable".into()); }
                    ProfileBook::controller_of(&mut s.runtime)
                };
                to_json(crate::nodes::tailscale_ping(endpoint.as_ref(), node, target)?)
            }
            "tailscale_logout" => {
                let node = req_str(&args, &["node"])?;
                let endpoint = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    if !s.book.is_rust_engine_active() { return Err("kernel_unavailable".into()); }
                    ProfileBook::controller_of(&mut s.runtime)
                };
                to_json(crate::nodes::tailscale_logout(endpoint.as_ref(), node)?)
            }
            "dns_query" => {
                let name = req_str(&args, &["name"])?;
                let qtype = opt_str(&args, &["qtype", "type"]).unwrap_or("A");
                let endpoint = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    ProfileBook::controller_of(&mut s.runtime)
                };
                let res = diagnostics::dns_query(endpoint.as_ref(), name, qtype, Duration::from_secs(5));
                to_json(res)
            }
            "dns_compare_query" => {
                let name = req_str(&args, &["name"])?;
                let qtype = opt_str(&args, &["qtype", "type"]).unwrap_or("A");
                let direct_server = opt_str(&args, &["directServer", "direct_server"]);
                let endpoint = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    ProfileBook::controller_of(&mut s.runtime)
                };
                let res = diagnostics::dns_compare_query(
                    endpoint.as_ref(),
                    name,
                    qtype,
                    direct_server,
                    Duration::from_secs(5),
                );
                to_json(res)
            }
            "exit_ip" => {
                let cancel = Arc::new(AtomicBool::new(false));
                {
                    let mut slot = self.exit_ip_cancel.lock().unwrap_or_else(|p| p.into_inner());
                    if let Some(prev) = slot.replace(Arc::clone(&cancel)) {
                        prev.store(true, Ordering::Release);
                    }
                }
                let proxy = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .connected_mixed_port()
                    .map(|p| format!("http://127.0.0.1:{p}"))
                    .ok_or_else(|| "请先连接内核再检测出口 IP".to_string())?;
                let include_details = self
                    .shell
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .exit_ip_details;
                let exit = diagnostics::cancellable_exit_ip(&proxy, include_details, &cancel)?;
                to_json(exit)
            }
            "service_probe" => {
                let node = opt_str(&args, &["node"]).map(str::to_string);
                let service_ids: Vec<String> =
                    opt_parse_field(&args, &["services"])?.unwrap_or_default();
                let services = probe::services_by_ids(&service_ids);
                let run_id = opt_u64(&args, &["runId", "run_id"])
                    .or_else(|| Some(self.run_seq.fetch_add(1, Ordering::Relaxed)));
                let cancel = Arc::new(AtomicBool::new(false));
                {
                    let mut slot = self.probe_cancel.lock().unwrap_or_else(|p| p.into_inner());
                    if let Some(prev) = slot.replace(Arc::clone(&cancel)) {
                        prev.store(true, Ordering::Release);
                    }
                }
                let (proxy_url, endpoint, probe_slots) = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let proxy = s
                        .book
                        .connected_mixed_port()
                        .map(|p| format!("http://127.0.0.1:{p}"))
                        .ok_or_else(|| "请先连接内核再进行服务探测".to_string())?;
                    let ep = ProfileBook::controller_of(&mut s.runtime);
                    let slots = s.book.node_probe_slots();
                    (proxy, ep, slots)
                };
                let on_item = |result: &probe::ServiceProbeResult| {
                    if let Ok(val) = serde_json::to_value(probe::ServiceProbeItemEvent {
                        run_id,
                        node: node.clone(),
                        result: result.clone(),
                    }) {
                        self.emit("service-probe-item", val);
                    }
                };
                let results = if let (Some(node_name), Some(ep)) = (node.as_deref(), endpoint.as_ref()) {
                    if !probe_slots.is_empty() {
                        probe::probe_node_with_pool(
                            probe::shared_probe_pool(),
                            ep,
                            &probe_slots,
                            node_name,
                            &services,
                            &cancel,
                            probe::ProbeTimeouts::default(),
                            &on_item,
                        )?
                    } else {
                        probe::run_service_probe_streaming(
                            &proxy_url,
                            &services,
                            &cancel,
                            probe::ProbeTimeouts::default(),
                            &on_item,
                        )?
                    }
                } else {
                    probe::run_service_probe_streaming(
                        &proxy_url,
                        &services,
                        &cancel,
                        probe::ProbeTimeouts::default(),
                        &on_item,
                    )?
                };
                to_json(results)
            }
            "service_probe_group" => {
                let nodes_list: Vec<String> = parse_field(&args, &["nodes"])?;
                let service_ids: Vec<String> =
                    opt_parse_field(&args, &["services"])?.unwrap_or_default();
                let services = probe::services_by_ids(&service_ids);
                let run_id = opt_u64(&args, &["runId", "run_id"])
                    .or_else(|| Some(self.run_seq.fetch_add(1, Ordering::Relaxed)));
                let cancel = Arc::new(AtomicBool::new(false));
                {
                    let mut slot = self.probe_cancel.lock().unwrap_or_else(|p| p.into_inner());
                    if let Some(prev) = slot.replace(Arc::clone(&cancel)) {
                        prev.store(true, Ordering::Release);
                    }
                }
                let (endpoint, slots) = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let ep = ProfileBook::controller_of(&mut s.runtime)
                        .ok_or_else(|| "请先连接内核再进行分组探测".to_string())?;
                    let slots = s.book.node_probe_slots();
                    (ep, slots)
                };
                let on_item = |node_name: &str, result: &probe::ServiceProbeResult| {
                    if let Ok(val) = serde_json::to_value(probe::ServiceProbeItemEvent {
                        run_id,
                        node: Some(node_name.to_string()),
                        result: result.clone(),
                    }) {
                        self.emit("service-probe-item", val);
                    }
                };
                let results = probe::run_group_service_probe_streaming(
                    probe::shared_probe_pool(),
                    &endpoint,
                    &slots,
                    &nodes_list,
                    &services,
                    &cancel,
                    probe::ProbeTimeouts::default(),
                    &on_item,
                )?;
                to_json(results)
            }
            "cancel_service_probe" => {
                if let Some(flag) = self
                    .probe_cancel
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .take()
                {
                    flag.store(true, Ordering::Release);
                }
                Ok(json!(true))
            }
            "website_probe" => {
                let custom_targets: Option<Vec<WebsiteCheckTarget>> =
                    opt_parse_field(&args, &["targets"])?;
                let run_id = opt_u64(&args, &["runId", "run_id"])
                    .or_else(|| Some(self.run_seq.fetch_add(1, Ordering::Relaxed)));
                let targets = match custom_targets {
                    Some(mut list) => {
                        list.truncate(MAX_WEBSITE_CHECK_TARGETS);
                        list
                    }
                    None => self
                        .shell
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .effective_website_check_targets(),
                };
                let proxy_url = {
                    let s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    if !s.book.is_connected() {
                        return Err(i18n::tr(i18n::Key::DiagnosticsNotConnected).to_string());
                    }
                    s.book
                        .connected_mixed_port()
                        .map(|p| format!("http://127.0.0.1:{p}"))
                        .ok_or_else(|| i18n::tr(i18n::Key::DiagnosticsNotConnected).to_string())?
                };
                let cancel = Arc::new(AtomicBool::new(false));
                {
                    let mut slot = self
                        .website_probe_cancel
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    if let Some(prev) = slot.replace(Arc::clone(&cancel)) {
                        prev.store(true, Ordering::Release);
                    }
                }
                let on_item = |result: &probe::WebsiteProbeResult| {
                    if let Ok(val) = serde_json::to_value(probe::WebsiteProbeItemEvent {
                        run_id,
                        result: result.clone(),
                    }) {
                        self.emit("website-probe-item", val);
                    }
                };
                let results = probe::probe_websites_streaming(
                    &targets,
                    &proxy_url,
                    probe::WEBSITE_PROBE_TIMEOUT_MS,
                    &cancel,
                    &on_item,
                );
                {
                    let mut slot = self
                        .website_probe_cancel
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    if slot.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &cancel)) {
                        *slot = None;
                    }
                }
                to_json(results?)
            }
            "cancel_website_probe" => {
                if let Some(flag) = self
                    .website_probe_cancel
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .take()
                {
                    flag.store(true, Ordering::Release);
                    Ok(json!(true))
                } else {
                    Ok(json!(false))
                }
            }
            "bandwidth_test" => {
                let source_id = opt_str(&args, &["sourceId", "source_id"]);
                let custom_url = opt_str(&args, &["customUrl", "custom_url"]);
                let download_only =
                    opt_bool(&args, &["downloadOnly", "download_only"]).unwrap_or(false);
                let source =
                    probe::BandwidthTestConfig::for_source(source_id, custom_url, download_only)?;
                let node = opt_str(&args, &["node"])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let run_id = opt_u64(&args, &["runId", "run_id"])
                    .or_else(|| Some(self.run_seq.fetch_add(1, Ordering::Relaxed)));
                let config = probe::BandwidthTestConfig {
                    max_duration: Duration::from_millis(
                        opt_u64(&args, &["maxDurationMs", "max_duration_ms"])
                            .unwrap_or(probe::DEFAULT_BANDWIDTH_MAX_DURATION_MS),
                    ),
                    max_bytes: opt_u64(&args, &["maxBytes", "max_bytes"])
                        .unwrap_or(probe::DEFAULT_BANDWIDTH_MAX_BYTES),
                    run_id,
                    test_id: opt_str(&args, &["testId", "test_id"]).map(str::to_string),
                    node: node.clone(),
                    ..source
                };
                let target = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let endpoint = ProfileBook::controller_of(&mut s.runtime);
                    probe::BandwidthTarget::choose(
                        node.as_deref(),
                        s.book.connected_mixed_port(),
                        endpoint,
                        s.book.node_probe_slots(),
                    )?
                };
                let cancel = probe::begin_bandwidth_test(config.test_id.as_deref());
                struct Guard(Arc<AtomicBool>);
                impl Drop for Guard {
                    fn drop(&mut self) {
                        probe::end_bandwidth_test(&self.0);
                    }
                }
                let _guard = Guard(Arc::clone(&cancel));
                let mut on_progress = |progress: &probe::BandwidthTestProgress| {
                    if let Ok(val) = serde_json::to_value(progress) {
                        self.emit("bandwidth-test-progress", val);
                    }
                };
                to_json(target.run(&config, &cancel, &mut on_progress)?)
            }
            "cancel_bandwidth_test" => {
                let test_id = opt_str(&args, &["testId", "test_id"]);
                Ok(json!(probe::cancel_bandwidth_test(test_id)))
            }
            "bandwidth_test_batch" => {
                let nodes: Vec<String> = parse_field(&args, &["nodes"])?;
                let source_id = opt_str(&args, &["sourceId", "source_id"]);
                let custom_url = opt_str(&args, &["customUrl", "custom_url"]);
                let download_only =
                    opt_bool(&args, &["downloadOnly", "download_only"]).unwrap_or(true);
                let source =
                    probe::BandwidthTestConfig::for_source(source_id, custom_url, download_only)?;
                let run_id = opt_u64(&args, &["runId", "run_id"])
                    .or_else(|| Some(self.run_seq.fetch_add(1, Ordering::Relaxed)));
                let batch_id = opt_str(&args, &["batchId", "batch_id"]).map(str::to_string);
                let config = probe::BandwidthTestConfig {
                    max_duration: Duration::from_millis(
                        opt_u64(&args, &["maxDurationMs", "max_duration_ms"])
                            .unwrap_or(probe::DEFAULT_BATCH_BANDWIDTH_MAX_DURATION_MS),
                    ),
                    max_bytes: opt_u64(&args, &["maxBytes", "max_bytes"])
                        .unwrap_or(probe::DEFAULT_BATCH_BANDWIDTH_MAX_BYTES),
                    run_id,
                    test_id: batch_id.clone(),
                    node: None,
                    ..source
                };
                let max_total_bytes = opt_u64(&args, &["maxTotalBytes", "max_total_bytes"])
                    .unwrap_or(probe::DEFAULT_BATCH_BANDWIDTH_TOTAL_MAX_BYTES);
                let (endpoint, slots) = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    if !s.book.is_connected() {
                        return Err(crate::i18n::tr(crate::i18n::Key::BandwidthTestNotConnected)
                            .to_string());
                    }
                    let endpoint = ProfileBook::controller_of(&mut s.runtime);
                    let slots = s.book.node_probe_slots();
                    match (endpoint, slots.is_empty()) {
                        (Some(endpoint), false) => (endpoint, slots),
                        _ => {
                            return Err(crate::i18n::tr(crate::i18n::Key::BandwidthTestNoProbe)
                                .to_string());
                        }
                    }
                };
                let cancel = probe::begin_bandwidth_batch(batch_id.as_deref());
                struct BatchGuard(Arc<AtomicBool>);
                impl Drop for BatchGuard {
                    fn drop(&mut self) {
                        probe::end_bandwidth_batch(&self.0);
                    }
                }
                let _guard = BatchGuard(Arc::clone(&cancel));
                let mut on_progress = |progress: &probe::BandwidthBatchProgress| {
                    if let Ok(val) = serde_json::to_value(progress) {
                        self.emit("bandwidth-batch-progress", val);
                    }
                };
                to_json(probe::run_bandwidth_test_batch(
                    probe::shared_probe_pool(),
                    &endpoint,
                    &slots,
                    &nodes,
                    &config,
                    max_total_bytes,
                    batch_id,
                    &cancel,
                    &mut on_progress,
                )?)
            }
            "cancel_bandwidth_test_batch" => {
                let batch_id = opt_str(&args, &["batchId", "batch_id"]);
                Ok(json!(probe::cancel_bandwidth_batch(batch_id)))
            }
            "leak_test" => {
                let webrtc: Option<Vec<String>> =
                    opt_parse_field(&args, &["webrtcCandidates", "webrtc_candidates"])?;
                let run_id = opt_u64(&args, &["runId", "run_id"])
                    .or_else(|| Some(self.run_seq.fetch_add(1, Ordering::Relaxed)));
                let (port, platform, dns_hijacked) = {
                    let s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    (
                        s.book.connected_mixed_port(),
                        s.book.leak_platform(),
                        s.book.dns_hijacked(),
                    )
                };
                let Some(port) = port else {
                    return Err("请先连接内核再执行泄露检测".to_string());
                };
                let proxy_url = format!("http://127.0.0.1:{port}");
                let cancel = Arc::new(AtomicBool::new(false));
                {
                    let mut slot = self.probe_cancel.lock().unwrap_or_else(|p| p.into_inner());
                    if let Some(prev) = slot.replace(Arc::clone(&cancel)) {
                        prev.store(true, Ordering::Release);
                    }
                }
                let report = probe::leak_test_with_runner(
                    proxy_url,
                    std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                    platform,
                    dns_hijacked,
                    webrtc,
                    run_id,
                    &cancel,
                    |proxy, _| probe::exit_ip_until_cancelled(proxy, &cancel),
                    probe::leak_test_streaming_default,
                    |event| {
                        if let Ok(val) = serde_json::to_value(event) {
                            self.emit("leak-test-item", val);
                        }
                    },
                );
                to_json(report)
            }
            "traffic_history" => {
                let range = opt_str(&args, &["range"]).unwrap_or("7d");
                let from = opt_str(&args, &["from"]);
                let to = opt_str(&args, &["to"]);
                let mut history = self.traffic.lock().unwrap_or_else(|p| p.into_inner());
                let view = history.view(range, from, to, &crate::traffic_history::today());
                to_json(view)
            }
            "clear_traffic_history" => {
                self.traffic
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clear_all();
                Ok(json!(null))
            }
            "traffic_insights" => {
                let range = opt_str(&args, &["range"]).unwrap_or("7d");
                let from = opt_str(&args, &["from"]);
                let to = opt_str(&args, &["to"]);
                let today = crate::traffic_history::today();
                let (start, end) = crate::traffic_history::range_bounds(range, from, to, &today);
                let view = self
                    .traffic
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insights(&start, &end);
                to_json(view)
            }
            "traffic_detail" => {
                let kind = parse_field(&args, &["kind"])?;
                let name = req_str(&args, &["name"])?;
                let from = opt_str(&args, &["from"]);
                let to = opt_str(&args, &["to"]);
                let mut history = self.traffic.lock().unwrap_or_else(|p| p.into_inner());
                to_json(history.detail(kind, name, from, to, &crate::traffic_history::today()))
            }
            "clear_traffic_insights" => {
                self.traffic
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clear_insights();
                Ok(json!(null))
            }
            "export_traffic_stats" => {
                let format = opt_str(&args, &["format"]).unwrap_or("csv");
                let content = req_str(&args, &["content"])?;
                let ext = if format.eq_ignore_ascii_case("json") { "json" } else { "csv" };
                let exports = self.data_dir.join("exports");
                let _ = fs::create_dir_all(&exports);
                let out = exports.join(format!("billow-traffic-{}.{ext}", diagnostics::now_ms()));
                fs::write(&out, content).map_err(|e| format!("写入流量导出文件失败：{e}"))?;
                Ok(json!(out.to_string_lossy()))
            }

            // ── Desktop Process Split ────────────────────────────────────
            "list_desktop_processes" => {
                let mut extras: Vec<PathBuf> = Vec::new();
                if let Some(p) = find_binary(&self.data_dir, &["mihomo", "billow-mihomo"]) {
                    extras.push(p);
                }
                if let Some(p) = find_binary(&self.data_dir, &["billow-kernel", "billow-rust-kernel"]) {
                    extras.push(p);
                }
                let refs: Vec<&Path> = extras.iter().map(PathBuf::as_path).collect();
                to_json(takeover::desktop_process::list_desktop_processes(false, &refs))
            }
            "list_desktop_installed_apps" => {
                let force_refresh =
                    opt_bool(&args, &["forceRefresh", "force_refresh"]).unwrap_or(false);
                let mut extras: Vec<PathBuf> = Vec::new();
                if let Some(p) = find_binary(&self.data_dir, &["mihomo", "billow-mihomo"]) {
                    extras.push(p);
                }
                if let Some(p) = find_binary(&self.data_dir, &["billow-kernel", "billow-rust-kernel"]) {
                    extras.push(p);
                }
                let refs: Vec<&Path> = extras.iter().map(PathBuf::as_path).collect();
                to_json(takeover::desktop_process::list_desktop_installed_apps(
                    false,
                    force_refresh,
                    &refs,
                ))
            }
            "read_system_clipboard" => Ok(json!("")),
            "set_desktop_app_split" => {
                let split: DesktopAppSplit = parse_field(&args, &["split"])?;
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let Session {
                        book,
                        runtime,
                        proxy,
                        tun,
                        vpn,
                    } = &mut *s;
                    book.set_desktop_app_split(split, runtime, proxy, tun, vpn)?
                };
                self.emit_snapshot(&snap);
                to_json(snap)
            }

            // ── Backup & WebDAV Sync ─────────────────────────────────────
            "export_backup" => {
                let passphrase = opt_str(&args, &["passphrase"]).filter(|s| !s.is_empty());
                let file = self.current_backup_file();
                let exports = self.data_dir.join("exports");
                let path = backup::export_with_passphrase(
                    &exports,
                    &file,
                    diagnostics::now_ms(),
                    passphrase,
                )?;
                Ok(json!(path.to_string_lossy()))
            }
            "inspect_backup_text" => {
                let name = opt_str(&args, &["name"]).unwrap_or("backup.json");
                let text = req_str(&args, &["text"])?;
                let passphrase = opt_str(&args, &["passphrase"]).filter(|s| !s.is_empty());
                to_json(backup::describe_with_passphrase(name, text, passphrase)?)
            }
            "diff_backup_text" => {
                let text = req_str(&args, &["text"])?;
                let passphrase = opt_str(&args, &["passphrase"]).filter(|s| !s.is_empty());
                let incoming = backup::parse_with_passphrase(text, passphrase)?;
                let local = self.current_backup_file();
                to_json(backup::diff_backups(&local, &incoming))
            }
            "restore_backup_text" => {
                let text = req_str(&args, &["text"])?;
                let passphrase = opt_str(&args, &["passphrase"]).filter(|s| !s.is_empty());
                let categories: Option<Vec<BackupCategory>> = opt_parse_field(&args, &["categories"])?;
                let conflict: Option<ProfileNameConflictPolicy> =
                    opt_parse_field(&args, &["profileConflict", "profile_conflict"])?;
                let incoming = backup::parse_with_passphrase(text, passphrase)?;
                let shell_before = self.shell.lock().unwrap_or_else(|p| p.into_inner()).clone();
                let profiles_before = self
                    .session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .book
                    .backup_state();
                let merged = if let Some(cats) = categories {
                    let local = self.current_backup_file();
                    backup::apply_selected_categories(
                        &local,
                        &incoming,
                        &cats,
                        conflict.unwrap_or_default(),
                    )
                } else {
                    let mut full = incoming;
                    backup::merge_platform(&mut full, "linux", &profiles_before, &shell_before);
                    full
                };
                let shell_after = merged.shell.apply(&shell_before);
                let mcp_prefs_after = merged.mcp_preferences.clone();
                let client = HttpSubscriptionClient::new();
                let snap = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    let _ = s.book.capture_pre_restore_snapshot();
                    let Session { book, runtime, .. } = &mut *s;
                    book.restore_backup(merged.profiles, &client, runtime)?
                };
                self.apply_restored_shell(shell_after);
                self.apply_restored_mcp_preferences(mcp_prefs_after.as_ref())?;
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "webdav_settings" => {
                let st = self.shell.lock().unwrap_or_else(|p| p.into_inner()).clone();
                Ok(json!({
                    "url": st.webdav_url,
                    "username": st.webdav_user,
                    "has_password": !st.webdav_password.is_empty(),
                    "available": self.webdav_ok.load(Ordering::Relaxed),
                }))
            }
            "set_webdav_settings" => {
                let url = opt_str(&args, &["url"]).unwrap_or("").trim().to_string();
                let username = opt_str(&args, &["username"]).unwrap_or("").trim().to_string();
                let password = opt_str(&args, &["password"]);
                let has_pw = {
                    let mut st = self.shell.lock().unwrap_or_else(|p| p.into_inner());
                    st.webdav_url = url.clone();
                    st.webdav_user = username.clone();
                    if let Some(pw) = password {
                        if !pw.is_empty() {
                            st.webdav_password = pw.to_string();
                        }
                    }
                    self.persist_shell(&st)?;
                    !st.webdav_password.is_empty()
                };
                self.webdav_ok.store(false, Ordering::Relaxed);
                Ok(json!({
                    "url": url,
                    "username": username,
                    "has_password": has_pw,
                    "available": false,
                }))
            }
            "clear_webdav_settings" => {
                {
                    let mut st = self.shell.lock().unwrap_or_else(|p| p.into_inner());
                    st.webdav_url.clear();
                    st.webdav_user.clear();
                    st.webdav_password.clear();
                    self.persist_shell(&st)?;
                }
                self.webdav_ok.store(false, Ordering::Relaxed);
                Ok(json!({ "url": "", "username": "", "has_password": false, "available": false }))
            }
            "test_webdav" => {
                let account = self.webdav_account()?;
                match backup::test_connection(&account) {
                    Ok(()) => {
                        self.webdav_ok.store(true, Ordering::Relaxed);
                        Ok(json!({ "available": true, "error": null }))
                    }
                    Err(err) => {
                        self.webdav_ok.store(false, Ordering::Relaxed);
                        Ok(json!({ "available": false, "error": err }))
                    }
                }
            }
            "upload_backup" => {
                let account = self.webdav_account()?;
                let passphrase = opt_str(&args, &["passphrase"]).filter(|s| !s.is_empty());
                let file = self.current_backup_file();
                let text = backup::to_text_with_passphrase(&file, passphrase)?;
                let name = backup::upload_with_encryption(
                    &account,
                    &text,
                    diagnostics::now_ms(),
                    passphrase.is_some(),
                )?;
                Ok(json!(name))
            }
            "list_remote_backups" => {
                let account = self.webdav_account()?;
                to_json(backup::list(&account)?)
            }
            "inspect_remote_backup" => {
                let account = self.webdav_account()?;
                let name = req_str(&args, &["name"])?;
                let passphrase = opt_str(&args, &["passphrase"]).filter(|s| !s.is_empty());
                to_json(backup::inspect_with_passphrase(&account, name, passphrase)?)
            }
            "diff_remote_backup" => {
                let account = self.webdav_account()?;
                let name = req_str(&args, &["name"])?;
                let passphrase = opt_str(&args, &["passphrase"]).filter(|s| !s.is_empty());
                let text = backup::download(&account, name)?;
                let incoming = backup::parse_with_passphrase(&text, passphrase)?;
                let local = self.current_backup_file();
                to_json(backup::diff_backups(&local, &incoming))
            }
            "restore_remote_backup" => {
                let account = self.webdav_account()?;
                let name = req_str(&args, &["name"])?;
                let text = backup::download(&account, name)?;
                let mut forwarded = args.clone();
                if let Some(obj) = forwarded.as_object_mut() {
                    obj.insert("text".to_string(), Value::String(text));
                }
                self.dispatch("restore_backup_text", forwarded)
            }
            "delete_remote_backup" => {
                let account = self.webdav_account()?;
                let name = req_str(&args, &["name"])?;
                backup::delete(&account, name)?;
                Ok(json!(null))
            }
            "delete_all_remote_backups" => {
                let account = self.webdav_account()?;
                let n = backup::delete_all(&account)?;
                Ok(json!(n))
            }
            "webdav_sync_status" => {
                let st = self.shell.lock().unwrap_or_else(|p| p.into_inner()).clone();
                let cursor = sync::read_cursor(&sync::cursor_path(&self.data_dir));
                let local = self.current_backup_file();
                let hash = backup::sync_content_hash(&local);
                let secrets = self.secret_store();
                to_json(sync::build_status(&st, &cursor, false, Some(&hash), &secrets))
            }
            "set_webdav_sync_settings" => {
                let enabled = req_bool(&args, &["enabled"])?;
                let interval = req_u64(&args, &["intervalMins", "interval_mins"])? as u32;
                let max_remote = req_u64(&args, &["maxRemote", "max_remote"])? as u32;
                let encrypted = req_bool(&args, &["encrypted"])?;
                {
                    let mut st = self.shell.lock().unwrap_or_else(|p| p.into_inner());
                    st.webdav_auto_sync = enabled;
                    st.webdav_sync_interval_mins = crate::shell::resolve_sync_interval_mins(interval);
                    st.webdav_sync_max_remote = crate::shell::resolve_sync_max_remote(max_remote);
                    st.webdav_sync_encrypted = encrypted;
                    self.persist_shell(&st)?;
                }
                self.dispatch("webdav_sync_status", json!({}))
            }
            "set_webdav_sync_passphrase" => {
                let pass = req_str(&args, &["passphrase"])?;
                self.secret_store()
                    .set(WEBDAV_SYNC_PASSPHRASE_KEY, pass)
                    .map_err(String::from)?;
                self.dispatch("webdav_sync_status", json!({}))
            }
            "clear_webdav_sync_passphrase" => {
                self.secret_store()
                    .delete(WEBDAV_SYNC_PASSPHRASE_KEY)
                    .map_err(String::from)?;
                self.dispatch("webdav_sync_status", json!({}))
            }
            "trigger_webdav_sync" => {
                let account = self.webdav_account()?;
                let secrets = self.secret_store();
                let passphrase = opt_str(&args, &["passphrase"])
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| secrets.get(WEBDAV_SYNC_PASSPHRASE_KEY).ok().flatten());
                let st = self.shell.lock().unwrap_or_else(|p| p.into_inner()).clone();
                let cursor_file = sync::cursor_path(&self.data_dir);
                let mut cursor = sync::read_cursor(&cursor_file);
                let local = self.current_backup_file();
                let local_is_empty = local.profiles.profiles.is_empty()
                    && local.profiles.custom_nodes.nodes.is_empty();
                let transport = WebDavSyncTransport::new(&account);
                let ctx = SyncContext {
                    local_file: local,
                    local_is_empty,
                    encrypted: st.webdav_sync_encrypted,
                    passphrase,
                    max_remote: st.webdav_sync_max_remote,
                    now_ms: diagnostics::now_ms(),
                    manual: true,
                    cursor_path: &cursor_file,
                };
                let mut apply_remote = |incoming: BackupFile| -> Result<String, String> {
                    let shell_before = self.shell.lock().unwrap_or_else(|p| p.into_inner()).clone();
                    let profiles_before = self
                        .session
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .book
                        .backup_state();
                    let merge = backup::merge_remote_sync(
                        &incoming,
                        &profiles_before,
                        &shell_before,
                        "linux",
                    );
                    let shell_after = merge.merged.shell.apply(&shell_before);
                    let client = HttpSubscriptionClient::new();
                    let snap = {
                        let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                        let _ = s.book.capture_auto_sync_snapshot();
                        let Session { book, runtime, .. } = &mut *s;
                        let snap = book.restore_backup(merge.merged.profiles, &client, runtime)?;
                        if let Some(name) = merge.preserved_active_profile {
                            book.record_info_log(&format!(
                                "WebDAV 自动同步保留了当前正在使用的订阅「{name}」，避免中断本机代理流量"
                            ));
                        }
                        snap
                    };
                    self.apply_restored_shell(shell_after);
                    self.emit_snapshot(&snap);
                    Ok(backup::sync_content_hash(&self.current_backup_file()))
                };
                let _ = sync::run_sync_cycle(&transport as &dyn SyncTransport, &mut cursor, &ctx, &mut apply_remote)?;
                let _ = sync::write_cursor(&cursor_file, &cursor);
                let local_hash = backup::sync_content_hash(&self.current_backup_file());
                let status = sync::build_status(&st, &cursor, false, Some(&local_hash), &secrets);
                if let Ok(v) = serde_json::to_value(&status) {
                    self.emit("sync-state-changed", v);
                }
                to_json(status)
            }
            "resolve_webdav_sync_conflict" => {
                let account = self.webdav_account()?;
                let resolution: sync::ConflictResolution = parse_field(&args, &["resolution"])?;
                let secrets = self.secret_store();
                let passphrase = opt_str(&args, &["passphrase"])
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| secrets.get(WEBDAV_SYNC_PASSPHRASE_KEY).ok().flatten());
                let st = self.shell.lock().unwrap_or_else(|p| p.into_inner()).clone();
                let cursor_file = sync::cursor_path(&self.data_dir);
                let mut cursor = sync::read_cursor(&cursor_file);
                let local = self.current_backup_file();
                let local_is_empty = local.profiles.profiles.is_empty()
                    && local.profiles.custom_nodes.nodes.is_empty();
                let transport = WebDavSyncTransport::new(&account);
                let ctx = SyncContext {
                    local_file: local,
                    local_is_empty,
                    encrypted: st.webdav_sync_encrypted,
                    passphrase,
                    max_remote: st.webdav_sync_max_remote,
                    now_ms: diagnostics::now_ms(),
                    manual: true,
                    cursor_path: &cursor_file,
                };
                let mut apply_remote = |incoming: BackupFile| -> Result<String, String> {
                    let shell_before = self.shell.lock().unwrap_or_else(|p| p.into_inner()).clone();
                    let profiles_before = self
                        .session
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .book
                        .backup_state();
                    let merge = backup::merge_remote_sync(
                        &incoming,
                        &profiles_before,
                        &shell_before,
                        "linux",
                    );
                    let shell_after = merge.merged.shell.apply(&shell_before);
                    let client = HttpSubscriptionClient::new();
                    let snap = {
                        let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                        let _ = s.book.capture_auto_sync_snapshot();
                        let Session { book, runtime, .. } = &mut *s;
                        let snap = book.restore_backup(merge.merged.profiles, &client, runtime)?;
                        if let Some(name) = merge.preserved_active_profile {
                            book.record_info_log(&format!(
                                "WebDAV 自动同步保留了当前正在使用的订阅「{name}」，避免中断本机代理流量"
                            ));
                        }
                        snap
                    };
                    self.apply_restored_shell(shell_after);
                    self.emit_snapshot(&snap);
                    Ok(backup::sync_content_hash(&self.current_backup_file()))
                };
                let _ = sync::resolve_conflict(
                    resolution,
                    &transport as &dyn SyncTransport,
                    &mut cursor,
                    &ctx,
                    &mut apply_remote,
                )?;
                let _ = sync::write_cursor(&cursor_file, &cursor);
                let local_hash = backup::sync_content_hash(&self.current_backup_file());
                let status = sync::build_status(&st, &cursor, false, Some(&local_hash), &secrets);
                if let Ok(v) = serde_json::to_value(&status) {
                    self.emit("sync-state-changed", v);
                }
                to_json(status)
            }

            // ── Platform-specific no-op / unsupported stubs ──────────────
            "win_service_status" => to_json(crate::win_service::WinServiceStatus::unsupported()),
            "install_win_service"
            | "repair_win_service"
            | "restart_win_service"
            | "uninstall_win_service" => Err("Windows 后台服务仅在 Windows 客户端可用".to_string()),
            "list_uwp_apps" => Ok(json!([])),
            "open_uwp_tool" | "save_uwp_exemptions" => Err("UWP 回环豁免仅在 Windows 可用".to_string()),
            "wifi_scene_status" => Ok(json!({
                "supported": false,
                "enabled": false,
                "permission": "unknown",
                "current_ssid": null,
                "current_network_kind": "unknown",
                "matched": false,
                "active": false,
                "active_ssid": null,
                "active_rule_id": null,
                "active_rule_name": null,
                "overridden": false,
                "trusted_ssids": [],
                "action": "direct",
                "rules": [],
                "platform_mode": "desktop",
                "capabilities": {
                    "conditions": ["wifi_ssid", "wired", "default_fallback"],
                    "background_full_actions": false,
                    "background_actions": [],
                    "limitation_note": "Wi-Fi 场景自动化仅在桌面/移动原生客户端可用"
                },
                "debounce_secs": 3,
            })),
            "request_wifi_scene_permission" | "set_wifi_scene_settings" => {
                Err("Wi-Fi 场景自动化仅在桌面/移动原生客户端可用".to_string())
            }
            "ios_vpn_engines" => Ok(json!([])),
            "ios_vpn_selected" | "ios_vpn_active_version" | "ios_vpn_status" => Ok(json!(null)),
            "ios_vpn_select"
            | "ios_vpn_prepare"
            | "ios_vpn_prepare_active"
            | "ios_vpn_connect_with_tuning"
            | "ios_vpn_reload_with_tuning"
            | "ios_vpn_disconnect"
            | "ios_vpn_prune" => Err("Apple Packet Tunnel 仅在 iOS / macOS 可用".to_string()),
            "exclude_package" | "include_package" | "set_app_rules" => {
                let snap = self.session.lock().unwrap_or_else(|p| p.into_inner()).book.snapshot();
                to_json(snap)
            }
            // ── R3/R4/R10/R11/R12 applicable headless server commands ────
            "get_app_routing" => {
                let s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                let snap = s.book.snapshot();
                Ok(json!({
                    "config": snap.settings.app_routing,
                    "presets": crate::app_rules::builtin_split_lane_presets(),
                    "degradations": snap.app_rule_degradations,
                    "engine": snap.engine,
                }))
            }
            "set_app_routing" => {
                let cfg: crate::app_rules::AppRoutingConfig = parse_field(&args, &["config"])?;
                let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                let Session { book, runtime, proxy, tun, vpn } = &mut *s;
                let snap = book.set_app_routing(cfg, runtime, proxy, tun, vpn)?;
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "app_rule_degradations" => {
                let s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                to_json(s.book.app_rule_degradations())
            }
            "get_custom_inbounds" => {
                let s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                to_json(s.book.snapshot().settings.custom_inbounds)
            }
            "set_custom_inbounds" => {
                let list: Vec<crate::inbounds::CustomInbound> = parse_field(&args, &["inbounds"])?;
                let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                let Session { book, runtime, proxy, tun, vpn } = &mut *s;
                let snap = book.set_custom_inbounds(list, runtime, proxy, tun, vpn)?;
                self.emit_snapshot(&snap);
                to_json(snap)
            }
            "connection_diagnostics" => {
                let endpoint = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    ProfileBook::controller_of(&mut s.runtime)
                };
                let Some(endpoint) = endpoint else {
                    return to_json(diagnostics::ConnectionDiagnosticsSnapshotView {
                        supported: false,
                        unsupported_reason: Some("kernel_not_running".to_string()),
                        ..Default::default()
                    });
                };
                let q = args.get("query").unwrap_or(&args);
                let query = diagnostics::ConnectionDiagnosticsQuery {
                    limit: opt_u64(q, &["limit"]).map(|n| n as usize),
                    code: opt_str(q, &["code"]).map(str::to_string),
                    process: opt_str(q, &["process"]).map(str::to_string),
                    inbound: opt_str(q, &["inbound"]).map(str::to_string),
                    read_only: opt_bool(q, &["readOnly", "read_only"]).unwrap_or(false),
                };
                to_json(diagnostics::fetch_connection_diagnostics(&endpoint, &query)?)
            }
            "clear_connection_diagnostics" => {
                let endpoint = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    ProfileBook::controller_of(&mut s.runtime)
                };
                let Some(endpoint) = endpoint else {
                    return Ok(json!(false));
                };
                to_json(diagnostics::clear_connection_diagnostics(&endpoint)?)
            }
            "process_tree" => {
                let endpoint = {
                    let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                    ProfileBook::controller_of(&mut s.runtime)
                };
                let Some(endpoint) = endpoint else {
                    return to_json(diagnostics::ProcessTreeSnapshotView {
                        supported: false,
                        unsupported_reason: Some("kernel_not_running".to_string()),
                        ..Default::default()
                    });
                };
                let filter = opt_str(&args, &["filter"]);
                let only = opt_bool(&args, &["onlyWithConnections", "only_with_connections"])
                    .unwrap_or(false);
                to_json(diagnostics::fetch_process_tree(&endpoint, filter, only)?)
            }
            "export_sanitized_plaintext" => {
                let file = self.current_backup_file();
                let text = backup::to_sanitized_plaintext(&file)?;
                Ok(json!(text))
            }
            "restore_journal_status" => {
                let s = self.session.lock().unwrap_or_else(|p| p.into_inner());
                to_json(s.book.snapshots_store().read_restore_journal())
            }
            "mcp_status" => {
                let host = self
                    .mcp
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone()
                    .ok_or_else(|| "MCP 服务未初始化".to_string())?;
                to_json(host.status_view())
            }
            "set_mcp_config" => {
                let host = self
                    .mcp
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone()
                    .ok_or_else(|| "MCP 服务未初始化".to_string())?;
                let update: crate::mcp_core::McpConfigUpdate = parse_field(&args, &["config"])?;
                to_json(host.update_config(update)?)
            }
            "mcp_reset_token" => {
                let host = self
                    .mcp
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone()
                    .ok_or_else(|| "MCP 服务未初始化".to_string())?;
                to_json(host.reset_token()?)
            }
            "mcp_audit_logs" => {
                let host = self
                    .mcp
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone()
                    .ok_or_else(|| "MCP 服务未初始化".to_string())?;
                let limit = opt_u64(&args, &["limit"]).unwrap_or(100) as usize;
                to_json(host.audit_logs(limit))
            }
            other => Err(format!("未知的 RPC 命令：{other}")),
        }
    }
}

fn apply_locale(lang: &str) {
    let locale = if lang.eq_ignore_ascii_case("en") || lang.to_ascii_lowercase().starts_with("en-") {
        Locale::En
    } else {
        Locale::ZhCn
    };
    i18n::set_locale(locale);
}

fn find_binary(data_dir: &Path, names: &[&str]) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.to_path_buf());
            dirs.push(parent.join("runtime"));
        }
    }
    dirs.push(data_dir.join("runtime"));
    dirs.push(data_dir.join("kernel"));
    if let Ok(path_env) = std::env::var("PATH") {
        for p in std::env::split_paths(&path_env) {
            dirs.push(p);
        }
    }
    for dir in dirs {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// The directory whose `geo` folder holds packaged GEO data seeded into the
/// kernel home on first launch (preserving user-updated files).
fn find_bundled_resources(data_dir: &Path) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = vec![data_dir.to_path_buf()];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.to_path_buf());
            dirs.push(parent.join("runtime"));
        }
    }
    #[cfg(unix)]
    {
        dirs.push(PathBuf::from("/usr/local/share/billow"));
        dirs.push(PathBuf::from("/usr/share/billow"));
    }
    dirs.into_iter().find(|dir| dir.join("geo").is_dir())
}

fn to_json<T: serde::Serialize>(val: T) -> Result<Value, String> {
    serde_json::to_value(val).map_err(|e| format!("序列化响应失败：{e}"))
}

fn opt_str<'a>(args: &'a Value, keys: &[&str]) -> Option<&'a str> {
    let obj = args.as_object()?;
    for k in keys {
        if let Some(v) = obj.get(*k).and_then(Value::as_str) {
            return Some(v);
        }
    }
    None
}

fn req_str<'a>(args: &'a Value, keys: &[&str]) -> Result<&'a str, String> {
    opt_str(args, keys).ok_or_else(|| format!("缺少字符串参数 {}", keys[0]))
}

fn opt_bool(args: &Value, keys: &[&str]) -> Option<bool> {
    let obj = args.as_object()?;
    for k in keys {
        if let Some(v) = obj.get(*k).and_then(Value::as_bool) {
            return Some(v);
        }
    }
    None
}

fn req_bool(args: &Value, keys: &[&str]) -> Result<bool, String> {
    opt_bool(args, keys).ok_or_else(|| format!("缺少布尔参数 {}", keys[0]))
}

fn opt_u64(args: &Value, keys: &[&str]) -> Option<u64> {
    let obj = args.as_object()?;
    for k in keys {
        if let Some(v) = obj.get(*k).and_then(Value::as_u64) {
            return Some(v);
        }
    }
    None
}

fn req_u64(args: &Value, keys: &[&str]) -> Result<u64, String> {
    opt_u64(args, keys).ok_or_else(|| format!("缺少数值参数 {}", keys[0]))
}

fn parse_field<T: DeserializeOwned>(args: &Value, keys: &[&str]) -> Result<T, String> {
    if let Some(obj) = args.as_object() {
        for k in keys {
            if let Some(v) = obj.get(*k) {
                return serde_json::from_value(v.clone())
                    .map_err(|e| format!("参数 {k} 格式无效：{e}"));
            }
        }
    }
    serde_json::from_value(args.clone()).map_err(|e| format!("参数 {} 格式无效：{e}", keys[0]))
}

fn opt_parse_field<T: DeserializeOwned>(args: &Value, keys: &[&str]) -> Result<Option<T>, String> {
    let Some(obj) = args.as_object() else {
        return Ok(None);
    };
    for k in keys {
        if let Some(v) = obj.get(*k) {
            if v.is_null() {
                return Ok(None);
            }
            return serde_json::from_value(v.clone())
                .map(Some)
                .map_err(|e| format!("参数 {k} 格式无效：{e}"));
        }
    }
    Ok(None)
}
