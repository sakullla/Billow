mod age_key;
mod app_update;
mod backup;
mod bundled_geo;
mod custom_nodes;
#[cfg(any(target_os = "android", test))]
mod android_network;
mod diagnostics;
mod engine;
#[cfg(target_os = "windows")]
mod elevation;
mod hotkeys;
mod i18n;
mod ios_vpn;
mod kernel;
mod mrs;
mod nodes;
mod override_engine;
mod override_library;
mod packed;
mod probe;
mod profile;
mod secret_store;
mod shell;
mod shutdown;
mod snapshots;
mod sync;
mod takeover;
mod tray;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix_probe;
mod traffic_history;
mod traffic_insights;
mod traffic_links;
mod resources;
mod visual_rules;
mod wifi_scene;
#[cfg(target_os = "windows")]
mod win_process;
mod win_service;

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use tauri::{AppHandle, Emitter, Manager};

pub(crate) struct BgTask(tauri::async_runtime::JoinHandle<()>);

impl BgTask {
    pub(crate) fn abort(&self) {
        self.0.abort();
    }
}

pub(crate) fn spawn_bg<F: std::future::Future<Output = ()> + Send + 'static>(fut: F) -> BgTask {
    BgTask(tauri::async_runtime::spawn(fut))
}

use kernel::{
    ConnectResult, GithubReleaseClient, KernelManager, KernelStatus, PlatformTarget, parse_channel,
};
use engine::Engine;
use profile::{
    HttpSubscriptionClient, KernelLaunch, KernelSettings, ProcessRuntime, ProfileBook,
    ProfileSnapshot, ProvidersSnapshot, RuleToggle, RulesSnapshot,
};
use shell::{
    ShellState, read_shell_state, resolve_entry, resolve_language, resolve_palette, resolve_theme,
    write_shell_state,
};

struct Store {
    state: Mutex<ShellState>,
    /// Ignore the initial default-size event until the restored size is seen.
    accept_resize: AtomicBool,
    /// Set only by a successful WebDAV connection test in this session (R38), so
    /// a restart never shows a stale "usable" state.
    webdav_ok: AtomicBool,
}

struct KernelStore {
    manager: Mutex<KernelManager>,
}

struct ProfileSession {
    book: ProfileBook,
    runtime: ProcessRuntime,
    proxy: takeover::HostSystemProxy,
    tun: takeover::HostTun,
    vpn: takeover::HostVpn,
}

struct ActiveNodeTest {
    run_id: u64,
    cancel: std::sync::Arc<AtomicBool>,
}

struct ProfileStore {
    session: Mutex<ProfileSession>,
    active_test: Mutex<Option<ActiveNodeTest>>,
    test_seq: std::sync::atomic::AtomicU64,
}

impl ProfileStore {
    fn new(session: ProfileSession) -> Self {
        Self {
            session: Mutex::new(session),
            active_test: Mutex::new(None),
            test_seq: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn begin_node_test(&self) -> (u64, std::sync::Arc<AtomicBool>) {
        let run_id = self.test_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let mut active = self
            .active_test
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(previous) = active.replace(ActiveNodeTest {
            run_id,
            cancel: std::sync::Arc::clone(&cancel),
        }) {
            previous.cancel.store(true, Ordering::Release);
        }
        (run_id, cancel)
    }

    /// Start a background test only while no other test runs: a user's
    /// manual test is never cancelled by an automatic one (R6).
    fn try_begin_background_node_test(&self) -> Option<(u64, std::sync::Arc<AtomicBool>)> {
        claim_idle_node_test(&self.active_test, &self.test_seq)
    }

    fn cancel_node_test(&self) -> bool {
        let mut active = self
            .active_test
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(previous) = active.take() {
            previous.cancel.store(true, Ordering::Release);
            true
        } else {
            false
        }
    }

    /// Called under the session lock. A newer run can register while waiting
    /// for that lock, so only signal the run captured before the mutation.
    fn change_node_test_target<T>(
        &self,
        book: &mut ProfileBook,
        change: impl FnOnce(&mut ProfileBook) -> T,
    ) -> T {
        let cancel = self
            .active_test
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .as_ref()
            .map(|test| std::sync::Arc::clone(&test.cancel));
        let Some(cancel) = cancel else {
            return change(book);
        };
        let before = book.current_node_test_inputs();
        let result = change(book);
        if before != book.current_node_test_inputs() {
            cancel.store(true, Ordering::Release);
        }
        result
    }

    fn finish_node_test(&self, run_id: u64) {
        let mut active = self
            .active_test
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if active.as_ref().is_some_and(|current| current.run_id == run_id) {
            *active = None;
        }
    }
}

fn claim_idle_node_test(
    active: &Mutex<Option<ActiveNodeTest>>,
    seq: &std::sync::atomic::AtomicU64,
) -> Option<(u64, std::sync::Arc<AtomicBool>)> {
    let mut active = active.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if active.is_some() {
        return None;
    }
    let run_id = seq.fetch_add(1, Ordering::SeqCst) + 1;
    let cancel = std::sync::Arc::new(AtomicBool::new(false));
    *active = Some(ActiveNodeTest { run_id, cancel: std::sync::Arc::clone(&cancel) });
    Some((run_id, cancel))
}

struct ActiveNodeTestGuard<'a> {
    store: &'a ProfileStore,
    run_id: u64,
}

impl Drop for ActiveNodeTestGuard<'_> {
    fn drop(&mut self) {
        self.store.finish_node_test(self.run_id);
    }
}

pub(crate) fn cancel_active_node_test(app: &AppHandle) -> bool {
    app.try_state::<ProfileStore>()
        .is_some_and(|store| store.cancel_node_test())
}

fn run_node_test_inner(
    store: &ProfileStore,
    scope: profile::NodeTestScope<'_>,
    prepare_phase1: impl FnOnce(&mut ProfileSession),
    start_probe: impl FnOnce(&mut ProcessRuntime, &str, &AtomicBool) -> Result<(), String>,
    on_event: impl FnMut(nodes::NodeTestEvent),
) -> ProfileSnapshot {
    let (run_id, cancel) = store.begin_node_test();
    let _guard = ActiveNodeTestGuard { store, run_id };

    // Phase 1: short lock on `session` to validate runtime state and plan targets.
    let (plan, probe) = {
        let mut session = lock_profiles(&store.session);
        if cancel.load(Ordering::Acquire) {
            return session.book.snapshot();
        }
        prepare_phase1(&mut session);
        let ProfileSession { book, runtime, .. } = &mut *session;
        let kernel_session = runtime.kernel_session();
        if runtime.running() || !book.supports_offline_node_test() {
            match book.prepare_node_test(scope, runtime, kernel_session) {
                profile::NodeTestPrep::Immediate(snapshot) => return snapshot,
                profile::NodeTestPrep::Plan(plan) => (plan, None),
            }
        } else {
            // Offline: bring up a throwaway kernel that only exposes the local
            // controller, probe through it, then stop it before returning.
            let yaml = match book.probe_kernel_yaml() {
                Ok(yaml) => yaml,
                Err(message) => {
                    book.set_nodes_error(Some(message));
                    return book.snapshot();
                }
            };
            let inputs = book.current_node_test_inputs();
            let mut probe = runtime.probe_runtime();
            drop(session);

            // The run owns its probe through Drop. Neither startup, provider
            // polling nor process teardown may hold up an interactive connect.
            let ready = start_probe(&mut probe, &yaml, &cancel).and_then(|()| {
                profile::wait_for_probe_providers(
                    &mut probe, &yaml, profile::PROBE_PROVIDER_WAIT, Some(&cancel),
                )?;
                // Populate the same short-lived catalog the planner reads.
                probe.try_node_catalog().map(|_| ())
            });
            let mut session = lock_profiles(&store.session);
            let ProfileSession { book, runtime, .. } = &mut *session;
            let current = lock_mutex(&store.active_test);
            if !current.as_ref().is_some_and(|test| test.run_id == run_id)
                || cancel.load(Ordering::Acquire)
                || book.is_connected()
                || runtime.running()
                || runtime.kernel_session() != kernel_session
                || book.current_node_test_inputs() != inputs
            {
                return book.snapshot();
            }
            if let Err(message) = ready {
                book.set_nodes_error(Some(message));
                return book.snapshot();
            }
            drop(current);
            match book.prepare_probe_node_test_cancellable(scope, &mut probe, &yaml, Some(&cancel)) {
                profile::NodeTestPrep::Plan(plan) => (plan, Some(probe)),
                profile::NodeTestPrep::Immediate(snapshot) => return snapshot,
            }
        }
    };

    run_node_test_plan(store, run_id, &cancel, plan, probe, on_event)
        .unwrap_or_else(|| lock_profiles(&store.session).book.snapshot())
}

/// Phases 2 and 3 of a node test. `None` when the run was cancelled before
/// its results could be committed.
fn run_node_test_plan(
    store: &ProfileStore,
    run_id: u64,
    cancel: &AtomicBool,
    plan: profile::NodeTestPlan,
    mut probe: Option<ProcessRuntime>,
    mut on_event: impl FnMut(nodes::NodeTestEvent),
) -> Option<ProfileSnapshot> {
    // Phase 2: lock-free concurrent probing with cancellation & streamed progress.
    let total = plan.nodes.len();
    let mut tested = 0usize;
    let emit_progress = plan.emit_progress;
    let outcome = nodes::fetch_provider_delays_cancellable(
        &plan.endpoint,
        &plan.nodes,
        &plan.catalog,
        Some(cancel),
        &mut |node, delay, failed| {
            if !emit_progress || cancel.load(Ordering::Acquire) {
                return;
            }
            tested += 1;
            on_event(nodes::NodeTestEvent {
                node: node.to_string(),
                delay,
                failed,
                tested,
                total,
                run_id: Some(run_id),
            });
        },
    );

    // Phase 3: short lock on `session` to commit only if uncancelled & unchanged.
    let mut session = lock_profiles(&store.session);
    if cancel.load(Ordering::Acquire) {
        return None;
    }
    let ProfileSession { book, runtime, .. } = &mut *session;
    let current_session = runtime.kernel_session();
    let committed = match probe.as_mut() {
        Some(kernel) => book.finish_node_test(&plan, outcome, kernel, current_session),
        None => book.finish_node_test(&plan, outcome, runtime, current_session),
    };
    if probe.is_some() {
        book.sync_runtime_view(runtime, false);
        if committed {
            book.retain_offline_probe_catalog(&plan);
        }
    }
    if committed {
        runtime.invalidate_node_catalog();
    }
    Some(book.snapshot())
}

/// The automatic test after a subscription refresh (R6): skipped without a
/// word when another test runs or the kernel is not ready, and dropped when a
/// manual test takes over.
fn run_background_node_test(
    store: &ProfileStore,
    prepare_phase1: impl FnOnce(&mut ProfileSession),
    on_event: impl FnMut(nodes::NodeTestEvent),
) -> Option<ProfileSnapshot> {
    let (run_id, cancel) = store.try_begin_background_node_test()?;
    let _guard = ActiveNodeTestGuard { store, run_id };
    let plan = {
        let mut session = lock_profiles(&store.session);
        prepare_phase1(&mut session);
        let ProfileSession { book, runtime, .. } = &mut *session;
        let kernel_session = runtime.kernel_session();
        book.prepare_background_node_test(profile::NodeTestScope::All, runtime, kernel_session)?
    };
    run_node_test_plan(store, run_id, &cancel, plan, None, on_event)
}

fn run_node_test(app: &AppHandle, scope: profile::NodeTestScope<'_>) -> ProfileSnapshot {
    let (mihomo, rust) = engine_paths(app);
    let store = app.state::<ProfileStore>();
    let events = app.clone();
    run_node_test_inner(
        &store,
        scope,
        |session| prepare_runtime_paths(session, mihomo, rust),
        ProcessRuntime::start_probe,
        |event| {
            let _ = events.emit("node-test", event);
        },
    )
}

/// The traffic aggregate and the file it lives in (R43). The recorder thread
/// and the stats dialog share it; nothing here depends on a window existing.
struct TrafficStore {
    state: Mutex<TrafficState>,
    changed: std::sync::Condvar,
}

struct TrafficState {
    history: traffic_history::TrafficHistory,
    connection: TrafficConnection,
    schedule_revision: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TrafficConnection {
    Poll,
    Disconnected,
    #[cfg(any(target_os = "android", test))]
    Connected(Option<profile::KernelSession>),
}

impl TrafficState {
    fn can_sample(&self) -> bool {
        self.history.enabled() && self.connection != TrafficConnection::Disconnected
    }
}

impl TrafficStore {
    fn new(history: traffic_history::TrafficHistory, connection: TrafficConnection) -> Self {
        Self {
            state: Mutex::new(TrafficState { history, connection, schedule_revision: 0 }),
            changed: std::sync::Condvar::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, TrafficState> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn set_enabled(&self, enabled: bool) {
        let mut state = self.lock();
        if state.history.enabled() != enabled {
            state.history.set_enabled(enabled);
            state.schedule_revision = state.schedule_revision.wrapping_add(1);
            self.changed.notify_one();
        }
    }

    #[cfg(any(target_os = "android", test))]
    fn observe_android_vpn(&self, connected: bool, kernel: Option<profile::KernelSession>) {
        let mut state = self.lock();
        let next = match (connected, kernel, state.connection) {
            (false, _, _) => TrafficConnection::Disconnected,
            (true, None, previous @ TrafficConnection::Connected(_)) => previous,
            (true, kernel, _) => TrafficConnection::Connected(kernel),
        };
        if state.connection != next {
            state.history.end_session();
            state.connection = next;
            state.schedule_revision = state.schedule_revision.wrapping_add(1);
            self.changed.notify_one();
        }
    }

    #[cfg(any(target_os = "android", test))]
    fn request_foreground_sample(&self) {
        let mut state = self.lock();
        if state.can_sample() && state.history.uses_cumulative_routes() {
            state.schedule_revision = state.schedule_revision.wrapping_add(1);
            self.changed.notify_one();
        }
    }

    fn wait_for_sample(&self, revision: u64, interval: std::time::Duration) -> u64 {
        let mut state = self.lock();
        loop {
            state = self.changed.wait_while(state, |state| !state.can_sample())
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.schedule_revision != revision {
                return state.schedule_revision;
            }
            let (next, elapsed) = self.changed.wait_timeout_while(state, interval, |state| {
                state.can_sample() && state.schedule_revision == revision
            }).unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
            if elapsed.timed_out() && state.can_sample() {
                return state.schedule_revision;
            }
        }
    }
}

fn lock(state: &Mutex<ShellState>) -> std::sync::MutexGuard<'_, ShellState> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn lock_kernel(state: &Mutex<KernelManager>) -> std::sync::MutexGuard<'_, KernelManager> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn lock_profiles(state: &Mutex<ProfileSession>) -> std::sync::MutexGuard<'_, ProfileSession> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn shell_path(app: &AppHandle) -> Result<std::path::PathBuf, String> {
    let directory = app.path().app_config_dir().map_err(|err| err.to_string())?;
    std::fs::create_dir_all(&directory).map_err(|err| err.to_string())?;
    Ok(directory.join("shell-state.json"))
}

fn persist(app: &AppHandle, state: &ShellState) {
    match shell_path(app) {
        Ok(path) => {
            if let Err(err) = write_shell_state(&path, state) {
                eprintln!("Billow shell state was not saved: {err}");
            }
        }
        Err(err) => eprintln!("Billow shell state path unavailable: {err}"),
    }
}

fn load_state(app: &AppHandle) -> ShellState {
    match shell_path(app) {
        Ok(path) => read_shell_state(&path),
        Err(err) => {
            eprintln!("Billow shell state path unavailable: {err}");
            ShellState::default()
        }
    }
}

/// 3-stop `--brand-tile` light/dark gradient colors mirrored from
/// `src/styles/tokens.css` and `src/styles/palettes.css` (`0%`, `54%`, `100%`).
fn palette_tile_stops(palette: &str, dark: bool) -> [[f32; 3]; 3] {
    match (palette, dark) {
        ("teal", false) => [[20.0, 184.0, 166.0], [15.0, 118.0, 110.0], [17.0, 94.0, 89.0]],
        ("teal", true) => [[94.0, 234.0, 212.0], [20.0, 184.0, 166.0], [15.0, 118.0, 110.0]],
        ("indigo", false) => [[99.0, 102.0, 241.0], [79.0, 70.0, 229.0], [55.0, 48.0, 163.0]],
        ("indigo", true) => [[129.0, 140.0, 248.0], [99.0, 102.0, 241.0], [67.0, 56.0, 202.0]],
        ("terracotta", false) => [[234.0, 88.0, 12.0], [194.0, 65.0, 12.0], [154.0, 52.0, 18.0]],
        ("terracotta", true) => [[251.0, 146.0, 60.0], [234.0, 88.0, 12.0], [154.0, 52.0, 18.0]],
        ("berry", false) => [[225.0, 29.0, 72.0], [190.0, 18.0, 60.0], [136.0, 19.0, 55.0]],
        ("berry", true) => [[251.0, 113.0, 133.0], [225.0, 29.0, 72.0], [159.0, 18.0, 57.0]],
        ("graphite", false) => [[71.0, 85.0, 105.0], [30.0, 41.0, 59.0], [15.0, 23.0, 42.0]],
        ("graphite", true) => [[100.0, 116.0, 139.0], [51.0, 65.0, 85.0], [30.0, 41.0, 59.0]],
        (_, false) => [[59.0, 130.0, 246.0], [37.0, 99.0, 235.0], [29.0, 78.0, 216.0]],
        (_, true) => [[96.0, 165.0, 250.0], [59.0, 130.0, 246.0], [29.0, 78.0, 216.0]],
    }
}

fn eval_tile_gradient(stops: [[f32; 3]; 3], t: f32) -> [f32; 3] {
    let t = t.clamp(0.0, 1.0);
    let (a, b, u) = if t <= 0.54 {
        (stops[0], stops[1], t / 0.54)
    } else {
        (stops[1], stops[2], (t - 0.54) / 0.46)
    };
    [
        a[0] + (b[0] - a[0]) * u,
        a[1] + (b[1] - a[1]) * u,
        a[2] + (b[2] - a[2]) * u,
    ]
}

/// Retint the bundled Billow RGBA icon to match the active palette's 145°
/// 3-stop `--brand-tile` gradient while preserving the white wave glyph, soft
/// drop shadow, and transparent rounded corners.
pub(crate) fn render_palette_icon_rgba(
    base_rgba: &[u8],
    width: u32,
    height: u32,
    palette: &str,
    dark: bool,
) -> Vec<u8> {
    let expected = (width as usize).saturating_mul(height as usize).saturating_mul(4);
    if width == 0 || height == 0 || base_rgba.len() < expected {
        return base_rgba.to_vec();
    }
    let stops = palette_tile_stops(palette, dark);
    let denom_x = width.saturating_sub(1).max(1) as f32;
    let denom_y = height.saturating_sub(1).max(1) as f32;
    let mut out = vec![0u8; expected];
    for y in 0..height {
        let ny = (y as f32 / denom_y) - 0.5;
        for x in 0..width {
            let offset = ((y as usize) * (width as usize) + (x as usize)) * 4;
            let r = base_rgba[offset];
            let g = base_rgba[offset + 1];
            let b = base_rgba[offset + 2];
            let a = base_rgba[offset + 3];
            if a == 0 {
                continue;
            }
            let nx = (x as f32 / denom_x) - 0.5;
            let t = (0.5 + nx * 0.5736 + ny * 0.8192).clamp(0.0, 1.0);
            let p_chroma = (f32::from(b) - f32::from(r.min(g))).max(0.0);
            if a < 180 && b < 180 && p_chroma < 70.0 {
                out[offset] = 15;
                out[offset + 1] = 23;
                out[offset + 2] = 42;
                out[offset + 3] = ((f32::from(a)) * 0.72).round().clamp(0.0, 255.0) as u8;
            } else {
                let s_chroma = 104.0 + (148.0 - 104.0) * t;
                let raw_cov = 1.0 - (p_chroma / s_chroma);
                let luma = 0.299 * f32::from(r) + 0.587 * f32::from(g) + 0.114 * f32::from(b);
                let w_cov = if raw_cov <= 0.06 || luma < 155.0 {
                    0.0
                } else {
                    ((raw_cov - 0.06) / 0.94).clamp(0.0, 1.0)
                };
                let grad = eval_tile_gradient(stops, t);
                out[offset] = (grad[0] + (255.0 - grad[0]) * w_cov).round().clamp(0.0, 255.0) as u8;
                out[offset + 1] = (grad[1] + (255.0 - grad[1]) * w_cov).round().clamp(0.0, 255.0) as u8;
                out[offset + 2] = (grad[2] + (255.0 - grad[2]) * w_cov).round().clamp(0.0, 255.0) as u8;
                out[offset + 3] = a;
            }
        }
    }
    out
}

#[cfg(desktop)]
fn decode_bundled_icon_256() -> Option<&'static (Vec<u8>, u32, u32)> {
    static ICON: std::sync::OnceLock<Option<(Vec<u8>, u32, u32)>> = std::sync::OnceLock::new();
    ICON.get_or_init(|| {
        let img = tauri::image::Image::from_bytes(include_bytes!("../icons/128x128@2x.png")).ok()?;
        Some((img.rgba().to_vec(), img.width(), img.height()))
    })
    .as_ref()
}

#[cfg(all(desktop, not(target_os = "macos")))]
fn decode_bundled_icon_32() -> Option<&'static (Vec<u8>, u32, u32)> {
    static ICON: std::sync::OnceLock<Option<(Vec<u8>, u32, u32)>> = std::sync::OnceLock::new();
    ICON.get_or_init(|| {
        let img = tauri::image::Image::from_bytes(include_bytes!("../icons/32x32.png")).ok()?;
        Some((img.rgba().to_vec(), img.width(), img.height()))
    })
    .as_ref()
}

#[cfg(desktop)]
fn is_dark_theme(app: &AppHandle, theme: &str) -> bool {
    match theme {
        "dark" => true,
        "light" => false,
        _ => app
            .get_webview_window("main")
            .and_then(|w| w.theme().ok())
            == Some(tauri::Theme::Dark),
    }
}

#[cfg(target_os = "macos")]
fn set_macos_dock_icon(app: &AppHandle, rgba: Vec<u8>, width: u32, height: u32) {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ObjCSize {
        width: f64,
        height: f64,
    }
    // SAFETY: `ObjCSize` has the exact layout and encoding of macOS 64-bit `CGSize`/`NSSize`.
    unsafe impl objc2::Encode for ObjCSize {
        const ENCODING: objc2::Encoding =
            objc2::Encoding::Struct("CGSize", &[f64::ENCODING, f64::ENCODING]);
    }

    let _ = app.run_on_main_thread(move || {
        use objc2::msg_send;
        use objc2::runtime::{AnyClass, AnyObject, Bool};
        use objc2_foundation::NSString;

        let expected = (width as usize).saturating_mul(height as usize).saturating_mul(4);
        if width == 0 || height == 0 || rgba.len() < expected {
            return;
        }
        let Some(rep_cls) = AnyClass::get(c"NSBitmapImageRep") else { return };
        let Some(img_cls) = AnyClass::get(c"NSImage") else { return };
        let Some(app_cls) = AnyClass::get(c"NSApplication") else { return };
        let color_space = NSString::from_str("NSCalibratedRGBColorSpace");

        // SAFETY: Runs on the main thread; every ObjC object is checked for null
        // and explicitly released after AppKit retains it.
        unsafe {
            let rep_alloc: *mut AnyObject = msg_send![rep_cls, alloc];
            if rep_alloc.is_null() {
                return;
            }
            let rep: *mut AnyObject = msg_send![
                rep_alloc,
                initWithBitmapDataPlanes: std::ptr::null_mut::<*mut u8>(),
                pixelsWide: width as isize,
                pixelsHigh: height as isize,
                bitsPerSample: 8isize,
                samplesPerPixel: 4isize,
                hasAlpha: Bool::YES,
                isPlanar: Bool::NO,
                colorSpaceName: &*color_space,
                bytesPerRow: (width as isize) * 4,
                bitsPerPixel: 32isize
            ];
            if rep.is_null() {
                return;
            }
            let bitmap_data: *mut u8 = msg_send![rep, bitmapData];
            if !bitmap_data.is_null() {
                let dst_slice = std::slice::from_raw_parts_mut(bitmap_data, expected);
                for (dst, src) in dst_slice.chunks_exact_mut(4).zip(rgba[..expected].chunks_exact(4)) {
                    let a = u16::from(src[3]);
                    dst[0] = ((u16::from(src[0]) * a + 127) / 255) as u8;
                    dst[1] = ((u16::from(src[1]) * a + 127) / 255) as u8;
                    dst[2] = ((u16::from(src[2]) * a + 127) / 255) as u8;
                    dst[3] = src[3];
                }
            }
            let img_alloc: *mut AnyObject = msg_send![img_cls, alloc];
            if img_alloc.is_null() {
                let _: () = msg_send![rep, release];
                return;
            }
            let size = ObjCSize { width: f64::from(width), height: f64::from(height) };
            let img: *mut AnyObject = msg_send![img_alloc, initWithSize: size];
            if img.is_null() {
                let _: () = msg_send![rep, release];
                return;
            }
            let _: () = msg_send![img, addRepresentation: rep];
            let ns_app: *mut AnyObject = msg_send![app_cls, sharedApplication];
            if !ns_app.is_null() {
                let _: () = msg_send![ns_app, setApplicationIconImage: img];
            }
            let _: () = msg_send![img, release];
            let _: () = msg_send![rep, release];
        }
    });
}

#[cfg(any(target_os = "windows", test))]
fn rgba_to_win_icon_buffers(rgba: &[u8], width: u32, height: u32) -> Option<(Vec<u8>, Vec<u8>)> {
    let w = usize::try_from(width).ok()?;
    let h = usize::try_from(height).ok()?;
    let pixel_count = w.checked_mul(h)?;
    let byte_len = pixel_count.checked_mul(4)?;
    if w == 0 || h == 0 || rgba.len() < byte_len {
        return None;
    }
    let mut bgra = Vec::with_capacity(byte_len);
    // Win32 CreateIcon AND mask is a 1-bpp monochrome bitmap with each scanline
    // padded to a 16-bit WORD boundary; bit = 1 marks transparent pixels.
    let mask_row_bytes = w.div_ceil(16) * 2;
    let mut and_mask = vec![0u8; mask_row_bytes.checked_mul(h)?];
    for y in 0..h {
        let row_offset = y * mask_row_bytes;
        for x in 0..w {
            let src_idx = (y * w + x) * 4;
            let r = rgba[src_idx];
            let g = rgba[src_idx + 1];
            let b = rgba[src_idx + 2];
            let a = rgba[src_idx + 3];
            bgra.push(b);
            bgra.push(g);
            bgra.push(r);
            bgra.push(a);
            if a == 0 {
                and_mask[row_offset + (x / 8)] |= 0x80u8 >> (x % 8);
            }
        }
    }
    Some((bgra, and_mask))
}

#[cfg(target_os = "windows")]
fn set_windows_taskbar_icon(
    app: &AppHandle,
    big_rgba: Vec<u8>,
    big_w: u32,
    big_h: u32,
    small_rgba: Option<(Vec<u8>, u32, u32)>,
) {
    use std::ffi::c_void;

    const WM_SETICON: u32 = 0x0080;
    const ICON_SMALL: usize = 0;
    const ICON_BIG: usize = 1;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn CreateIcon(
            instance: *mut c_void,
            width: i32,
            height: i32,
            planes: u8,
            bits_pixel: u8,
            and_bits: *const u8,
            xor_bits: *const u8,
        ) -> *mut c_void;
        fn SendMessageW(
            hwnd: *mut c_void,
            msg: u32,
            w_param: usize,
            l_param: isize,
        ) -> isize;
        fn DestroyIcon(icon: *mut c_void) -> i32;
    }

    static OWNED_ICONS: std::sync::Mutex<(usize, usize)> = std::sync::Mutex::new((0, 0));

    let Some((big_bgra, big_mask)) = rgba_to_win_icon_buffers(&big_rgba, big_w, big_h) else {
        return;
    };
    let small_bufs = small_rgba
        .and_then(|(rgba, w, h)| rgba_to_win_icon_buffers(&rgba, w, h).map(|b| (b, w, h)));

    let app_handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        let Some(window) = app_handle.get_webview_window("main") else {
            return;
        };
        let Ok(hwnd) = window.hwnd() else {
            return;
        };
        let hwnd_raw: *mut c_void = hwnd.0;
        if hwnd_raw.is_null() {
            return;
        }
        // SAFETY: Runs on the main UI thread with a live HWND. Pixel and 1-bpp
        // AND-mask buffers match the declared dimensions and outlive CreateIcon.
        // Previously owned HICONs are destroyed only after WM_SETICON switches
        // the window to the newly created handles.
        unsafe {
            let big_icon = CreateIcon(
                std::ptr::null_mut(),
                big_w as i32,
                big_h as i32,
                1,
                32,
                big_mask.as_ptr(),
                big_bgra.as_ptr(),
            );
            if big_icon.is_null() {
                return;
            }
            let small_icon = small_bufs
                .as_ref()
                .map(|((bgra, mask), w, h)| {
                    CreateIcon(
                        std::ptr::null_mut(),
                        *w as i32,
                        *h as i32,
                        1,
                        32,
                        mask.as_ptr(),
                        bgra.as_ptr(),
                    )
                })
                .filter(|icon| !icon.is_null());

            let _ = SendMessageW(hwnd_raw, WM_SETICON, ICON_BIG, big_icon as isize);
            let small_for_msg = small_icon.unwrap_or(big_icon);
            let _ = SendMessageW(hwnd_raw, WM_SETICON, ICON_SMALL, small_for_msg as isize);

            let mut slot = OWNED_ICONS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let (prev_big, prev_small) = *slot;
            *slot = (
                big_icon as usize,
                small_icon.map(|p| p as usize).unwrap_or(0),
            );
            drop(slot);
            if prev_big != 0 {
                let _ = DestroyIcon(prev_big as *mut c_void);
            }
            if prev_small != 0 {
                let _ = DestroyIcon(prev_small as *mut c_void);
            }
        }
    });
}

#[cfg(all(desktop, not(target_os = "macos")))]
fn palette_tray_icon(
    state: tray::TrayVisualState,
    palette: &str,
    dark: bool,
) -> Option<tauri::image::Image<'static>> {
    let (base, w, h) = decode_bundled_icon_32()?;
    let tinted = render_palette_icon_rgba(base, *w, *h, palette, dark);
    let rgba = tray::render_tray_rgba(&tinted, *w, *h, state, false);
    Some(tauri::image::Image::new_owned(rgba, *w, *h))
}

#[cfg(desktop)]
fn apply_native_palette(app: &AppHandle, palette: &str, theme: &str) {
    let dark = is_dark_theme(app, theme);
    if let Some((base, w, h)) = decode_bundled_icon_256() {
        let rgba = render_palette_icon_rgba(base, *w, *h, palette, dark);
        #[cfg(target_os = "macos")]
        set_macos_dock_icon(app, rgba, *w, *h);
        #[cfg(target_os = "windows")]
        {
            let small = decode_bundled_icon_32().map(|(b32, w32, h32)| {
                (
                    render_palette_icon_rgba(b32, *w32, *h32, palette, dark),
                    *w32,
                    *h32,
                )
            });
            set_windows_taskbar_icon(app, rgba, *w, *h, small);
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.set_icon(tauri::image::Image::new_owned(rgba, *w, *h));
        }
    }
    #[cfg(not(target_os = "macos"))]
    if let Some(tray) = app.tray_by_id("billow") {
        let mut last = LAST_TRAY_STATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let state = last
            .as_ref()
            .map(|(state, _, _)| *state)
            .unwrap_or(tray::TrayVisualState::Disconnected);
        let next_key = (state, palette.to_string(), dark);
        if last.as_ref() != Some(&next_key) {
            if let Some(icon) = palette_tray_icon(state, palette, dark) {
                let _ = tray.set_icon(Some(icon));
                *last = Some(next_key);
            }
        }
    }
}

#[cfg(not(desktop))]
fn apply_native_palette(_app: &AppHandle, _palette: &str, _theme: &str) {}

#[cfg(desktop)]
fn apply_native_theme(app: &AppHandle, theme: &str) {
    let Some(window) = app.get_webview_window("main") else {
        return;
    };
    let native = match theme {
        "light" => Some(tauri::Theme::Light),
        "dark" => Some(tauri::Theme::Dark),
        _ => None,
    };
    if let Err(err) = window.set_theme(native) {
        eprintln!("Billow window theme was not applied: {err}");
    }
}

#[cfg(not(desktop))]
fn apply_native_theme(_app: &AppHandle, _theme: &str) {}

#[cfg(desktop)]
fn restore_window(app: &AppHandle, state: &ShellState) {
    let Some(window) = app.get_webview_window("main") else {
        eprintln!("Billow main window is missing; the default window stays open");
        return;
    };
    #[cfg(target_os = "windows")]
    {
        // Guard against any native caption bar so custom TitleBar never duplicates close buttons (#3).
        let _ = window.set_decorations(false);
        let _ = window.set_shadow(true);
    }
    if let Some((width, height)) = shell::usable_window_size(state.width, state.height) {
        if let Err(err) = window.set_size(tauri::LogicalSize::new(width, height)) {
            eprintln!("Billow window size restore failed: {err}");
        }
    }
    apply_native_theme(app, &state.theme);
    apply_native_palette(app, &state.palette, &state.theme);
}

#[cfg(not(desktop))]
fn restore_window(app: &AppHandle, state: &ShellState) {
    apply_native_theme(app, &state.theme);
}

#[cfg(desktop)]
fn current_logical_size(window: &tauri::WebviewWindow) -> Option<(f64, f64)> {
    let scale = window.scale_factor().ok()?;
    let physical = window.inner_size().ok()?;
    // A minimized window reports 0×0 and must not replace the saved size.
    if physical.width == 0 || physical.height == 0 {
        return None;
    }
    let logical = physical.to_logical::<f64>(scale);
    shell::usable_window_size(logical.width, logical.height)
}

#[cfg(desktop)]
fn remember_window_size(app: &AppHandle) {
    let Some(window) = app.get_webview_window("main") else {
        return;
    };
    let Some((width, height)) = current_logical_size(&window) else {
        return;
    };
    let store = app.state::<Store>();
    let mut state = lock(&store.state);
    let matches_saved = (state.width - width).abs() < 1.0 && (state.height - height).abs() < 1.0;
    if matches_saved {
        store.accept_resize.store(true, Ordering::SeqCst);
        return;
    }
    let matches_default =
        (width - shell::DEFAULT_WIDTH).abs() < 1.0 && (height - shell::DEFAULT_HEIGHT).abs() < 1.0;
    if !store.accept_resize.load(Ordering::SeqCst) && matches_default {
        return;
    }
    store.accept_resize.store(true, Ordering::SeqCst);
    state.width = width;
    state.height = height;
    persist(app, &state);
}

#[cfg(not(desktop))]
fn remember_window_size(_app: &AppHandle) {}

fn prepare_shell(app: &tauri::App) {
    let state = load_state(app.handle());
    // The tray, the guardian and background actions read the process locale.
    i18n::apply_preference(&state.language);
    #[cfg(desktop)]
    {
        TRAFFIC_HISTORY_ENABLED.store(state.traffic_history, Ordering::Relaxed);
        SHOW_TRAY_SPEED.store(state.show_tray_speed, Ordering::Relaxed);
    }
    restore_window(app.handle(), &state);
    app.manage(Store {
        state: Mutex::new(state),
        accept_resize: AtomicBool::new(false),
        webdav_ok: AtomicBool::new(false),
    });
}

fn kernel_dir(app: &AppHandle) -> Result<std::path::PathBuf, String> {
    let directory = app
        .path()
        .app_data_dir()
        .map_err(|_| "内核目录不可用".to_string())?
        .join("kernels");
    std::fs::create_dir_all(&directory).map_err(|_| "内核目录不可用".to_string())?;
    Ok(directory)
}

/// Use the same home for resource initialization, readers and the kernel's `-d` argument.
fn kernel_home(app: &AppHandle) -> Option<std::path::PathBuf> {
    #[cfg(target_os = "android")]
    return profiles_dir(app).ok();
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        resources::kernel_home()
    }
}

fn profiles_dir(app: &AppHandle) -> Result<std::path::PathBuf, String> {
    let directory = app
        .path()
        .app_config_dir()
        .map_err(|_| "配置目录不可用".to_string())?
        .join("profiles");
    std::fs::create_dir_all(&directory).map_err(|_| "配置目录不可用".to_string())?;
    Ok(directory)
}

/// Path of the packaged native Rust kernel, if this installation ships one.
fn rust_kernel_path(app: &AppHandle) -> Option<std::path::PathBuf> {
    if ios_vpn::mac_packet_tunnel() { return None; }
    #[cfg(target_os = "android")]
    {
        let _ = app;
        return kernel::android_app_dir("nativeLibraryDir")
            .map(|dir| dir.join("libbillow_kernel.so"))
            .filter(|path| path.is_file());
    }
    #[cfg(not(target_os = "android"))]
    {
        let name = if cfg!(target_os = "windows") { "billow-kernel.exe" } else { "billow-kernel" };
        let packaged = app.path().resource_dir().ok().map(|dir| dir.join("runtime").join(name));
        if let Some(path) = packaged.filter(|path| path.is_file()) {
            return Some(path);
        }
        // `tauri dev` may resolve resources differently; the prepared tree is authoritative.
        #[cfg(debug_assertions)]
        {
            let dev = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("resources/runtime")
                .join(name);
            if dev.is_file() {
                return Some(dev);
            }
        }
        None
    }
}

fn rust_kernel_version(app: &AppHandle) -> Option<String> {
    let packaged = app.path().resource_dir().ok().map(|dir| dir.join("runtime/rust-kernel.json"));
    if let Some(version) = packaged.as_deref().and_then(engine::rust_kernel_version) {
        return Some(version);
    }
    #[cfg(all(debug_assertions, not(target_os = "android")))]
    {
        let dev = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources/runtime/rust-kernel.json");
        return engine::rust_kernel_version(&dev);
    }
    #[cfg(any(not(debug_assertions), target_os = "android"))]
    None
}

/// Binary paths are read before the profile lock so the two stores are never
/// locked in opposite orders by concurrent commands.
fn engine_paths(app: &AppHandle) -> (Option<std::path::PathBuf>, Option<std::path::PathBuf>) {
    let mihomo = if Engine::packaged() == Some(Engine::Rust) {
        None
    } else {
        let store = app.state::<KernelStore>();
        lock_kernel(&store.manager).installed_path()
    };
    let rust = if Engine::packaged() == Some(Engine::Mihomo) { None } else { rust_kernel_path(app) };
    (mihomo, rust)
}

fn prepare_runtime_paths(
    session: &mut ProfileSession,
    mihomo: Option<std::path::PathBuf>,
    rust: Option<std::path::PathBuf>,
) {
    #[cfg(target_os = "macos")]
    if ios_vpn::mac_packet_tunnel() {
        session.runtime.mac_packet_recovery = session.book.auto_connect_enabled();
        sync_packet_session(session, true);
        return;
    }
    let active_tun_kernel = match session.book.engine() {
        Engine::Rust => rust.clone().or_else(|| mihomo.clone()),
        Engine::Mihomo => mihomo.clone().or_else(|| rust.clone()),
    };
    session.runtime.set_kernel_path(mihomo);
    session.runtime.set_rust_kernel_path(rust);
    session.tun.set_kernel_path(active_tun_kernel);
    session.runtime.set_engine(session.book.engine());
    // A kernel start must not race the launch-time Linux Kill Switch cleanup,
    // which would delete the rules that start installs (R5).
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    LINUX_KILL_SWITCH_CLEANUP.wait();
}

/// Lets kernel operations wait for a background startup task (R5, R9): the
/// launch thread never blocks on it, only a kernel start that follows does.
struct StartupGate {
    pending: Mutex<bool>,
    done: std::sync::Condvar,
}

#[cfg_attr(not(any(test, all(target_os = "linux", not(target_os = "android")))), allow(dead_code))]
impl StartupGate {
    const fn new() -> Self {
        Self { pending: Mutex::new(false), done: std::sync::Condvar::new() }
    }

    fn begin(&self) {
        *self.pending.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = true;
    }

    fn finish(&self) {
        *self.pending.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = false;
        self.done.notify_all();
    }

    fn wait(&self) {
        let pending = self.pending.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let _done = self
            .done
            .wait_while(pending, |pending| *pending)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
static LINUX_KILL_SWITCH_CLEANUP: StartupGate = StartupGate::new();

/// Only an install that has the Kill Switch on can have rules left behind by
/// a crashed kernel; default installs start exactly as before (R9).
#[cfg_attr(not(any(test, all(target_os = "linux", not(target_os = "android")))), allow(dead_code))]
fn linux_startup_cleanup_needed(kill_switch_enabled: bool, rust_kernel: Option<&std::path::Path>) -> bool {
    kill_switch_enabled && rust_kernel.is_some()
}

fn prepare_profiles(app: &tauri::App) {
    let directory = match profiles_dir(app.handle()) {
        Ok(directory) => directory,
        Err(_) => std::env::temp_dir().join(format!(
            "billow-profiles-unavailable-{}",
            std::process::id()
        )),
    };
    let mut book = ProfileBook::open(&directory);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if directory.is_dir() && let Err(err) = unix_probe::reap(&directory) {
        eprintln!("Billow probe recovery: {err}");
    }
    if let Ok(data_dir) = app.path().app_data_dir() {
        book.set_snapshots_dir(data_dir.join("snapshots"));
    }
    let mut runtime = ProcessRuntime::new(&directory);
    #[cfg(not(target_os = "android"))]
    if let Ok(resources) = app.path().resource_dir() {
        runtime.set_bundled_resources(resources.join("runtime"));
    }
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    if cfg!(target_os = "ios") || ios_vpn::mac_packet_tunnel() {
        runtime.packet_staging = Some(PacketStaging::new(app.handle()));
    }
    #[cfg(target_os = "macos")]
    if ios_vpn::mac_packet_tunnel() {
        runtime.mac_packet_recovery = book.auto_connect_enabled();
    }
    runtime.set_rust_kernel_path(rust_kernel_path(app.handle()));
    runtime.set_engine(book.engine());
    let mut proxy = takeover::host_proxy();
    book.release_lingering_proxy(&mut proxy);
    if let Some(store) = app.try_state::<Store>() {
        book.set_insecure_marks(lock(&store.state).insecure_node_marks);
    }
    // No kernel runs yet: lift Kill Switch rules a crashed Linux kernel left
    // behind (R5), off the launch thread and only with the switch on. Windows
    // blocks vanish with the dynamic WFP session and Apple's with the tunnel.
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        let kernel = rust_kernel_path(app.handle());
        if linux_startup_cleanup_needed(book.kill_switch_settings().0, kernel.as_deref()) {
            if let Some(kernel) = kernel {
                LINUX_KILL_SWITCH_CLEANUP.begin();
                std::thread::spawn(move || {
                    let _ = takeover::cleanup_linux_kill_switch(&kernel);
                    LINUX_KILL_SWITCH_CLEANUP.finish();
                });
            }
        }
    }
    let mut installed = takeover::HostInstalledApps;
    book.refresh_installed(&mut installed);
    let vpn = takeover::host_vpn();
    let mut session = ProfileSession {
        book,
        runtime,
        proxy,
        tun: takeover::host_tun(),
        vpn,
    };
    sync_platform_kill_switch(&mut session);
    app.manage(ProfileStore::new(session));
    bind_install_links(app.handle());
}

/// `<app_data_dir>/traffic-history.json`, next to the kernels, never in a backup.
fn traffic_history_path(app: &AppHandle) -> Result<std::path::PathBuf, String> {
    let directory = app
        .path()
        .app_data_dir()
        .map_err(|err| err.to_string())?;
    std::fs::create_dir_all(&directory).map_err(|err| err.to_string())?;
    Ok(directory.join("traffic-history.json"))
}

/// Load the aggregate and mirror the stored switch before any sample arrives.
///
/// The recorder samples from a Rust thread (see [`spawn_traffic_recorder`]), so
/// it keeps running while the window is hidden, closed or released (R43, R44).
fn prepare_traffic_history(app: &tauri::App) {
    let enabled = {
        let store = app.state::<Store>();
        lock(&store.state).traffic_history
    };
    let path = match traffic_history_path(app.handle()) {
        Ok(path) => path,
        Err(err) => {
            eprintln!("Billow traffic history path unavailable: {err}");
            std::env::temp_dir()
                .join(format!("billow-traffic-{}", std::process::id()))
                .join("traffic-history.json")
        }
    };
    let insights = {
        let store = app.state::<Store>();
        lock(&store.state).traffic_insights
    };
    let mut history = traffic_history::TrafficHistory::new(path);
    history.set_enabled(enabled);
    history.set_insights_enabled(insights);
    if enabled {
        history.prune(&traffic_history::today());
        history.save_if_dirty();
    }
    let connection = if cfg!(target_os = "android") { TrafficConnection::Disconnected } else { TrafficConnection::Poll };
    app.manage(TrafficStore::new(history, connection));
}

fn flush_traffic_history(app: &AppHandle) {
    let Some(store) = app.try_state::<TrafficStore>() else {
        return;
    };
    store.lock().history.save_if_dirty();
}

fn sample_traffic_history(
    store: &TrafficStore,
    endpoint: &nodes::ControllerEndpoint,
    name: &str,
    idle_totals: Option<diagnostics::TrafficTotals>,
    revision: u64,
) {
    let baseline = {
        let mut state = store.lock();
        let history = &mut state.history;
        if !history.is_reserved_sample(revision) {
            return;
        }
        let baseline = history.idle_baseline();
        if idle_totals.is_some() && idle_totals == baseline {
            history.checkpoint_if_due(&traffic_history::today());
            return;
        }
        baseline
    };
    let Ok(sample) = diagnostics::fetch_connection_traffic(endpoint, baseline) else {
        // A failed read is not "no connections": keeping the baselines
        // avoids counting the same bytes twice when it recovers.
        return;
    };
    let date = traffic_history::today();
    let mut state = store.lock();
    let history = &mut state.history;
    match sample {
        Some(sample) => history.record_reserved_sample(revision, &date, name, &sample),
        None if history.is_reserved_sample(revision) => history.checkpoint_if_due(&date),
        None => {}
    }
}

struct TrafficRead {
    endpoint: nodes::ControllerEndpoint,
    name: String,
    revision: u64,
}

fn prepare_traffic_read(store: &TrafficStore, session: &mut ProfileSession) -> Option<TrafficRead> {
    let mut state = store.lock();
    let history = &mut state.history;
    if !history.enabled() {
        return None;
    }
    if !session.book.is_connected() {
        history.end_session();
        return None;
    }
    let (id, name) = session.book.active_profile()?;
    let endpoint = ProfileBook::controller_of(&mut session.runtime)?;
    let revision = history.begin_sample(id, session.runtime.kernel_session())?;
    Some(TrafficRead { endpoint, name, revision })
}

/// Read the current counters before an explicit action removes the controller
/// or changes the active profile. The profile lock orders this with the recorder.
fn checkpoint_traffic_history(app: &AppHandle, session: &mut ProfileSession) {
    let Some(store) = app.try_state::<TrafficStore>() else { return };
    let Some(read) = prepare_traffic_read(&store, session) else { return };
    sample_traffic_history(&store, &read.endpoint, &read.name, None, read.revision);
    store.lock().history.save_if_dirty();
}

/// Sample while recording is on and a profile is running. A change of kernel
/// session clears the baselines even when the active profile stays the same.
fn spawn_traffic_recorder(app: &AppHandle) {
    let handle = app.clone();
    std::thread::spawn(move || {
        let store = handle.state::<TrafficStore>();
        let mut next_sleep = std::time::Duration::from_secs(1);
        let mut revision = 0;
        loop {
            revision = store.wait_for_sample(revision, next_sleep);
            if shutdown::is_system_shutting_down() {
                break;
            }
            if shutdown::suppress_background_work() {
                continue;
            }
            if !store.lock().can_sample() {
                continue;
            }
            let (connected, read) = with_profile(&handle, |session| {
                let connected = session.book.is_connected();
                #[cfg(target_os = "android")]
                store.observe_android_vpn(connected, session.runtime.kernel_session());
                let read = prepare_traffic_read(&store, session);
                let read = read.map(|read| (read, session.runtime.streamed_idle_traffic()));
                (connected, read)
            });
            if let Some((read, idle_totals)) = read {
                sample_traffic_history(&store, &read.endpoint, &read.name, idle_totals, read.revision);
            }
            next_sleep = if connected {
                traffic_sample_interval(&store)
            } else {
                std::time::Duration::from_secs(5)
            };
        }
    });
}

#[cfg(target_os = "ios")]
fn read_opened_yaml_file(url: &tauri::Url) -> Result<String, String> {
    use std::ffi::{CStr, CString};
    use std::os::raw::c_char;

    unsafe extern "C" {
        fn billow_read_scoped_file(url: *const c_char) -> *mut c_char;
        fn billow_mobile_free(ptr: *mut c_char);
    }

    let c_url = CString::new(url.as_str()).map_err(|_| "无效的文件路径".to_string())?;
    let raw = unsafe { billow_read_scoped_file(c_url.as_ptr()) };
    if raw.is_null() {
        return Err("无法读取所选配置文件（仅支持不超过 16 MB 的 UTF-8 YAML 文件）".to_string());
    }
    let text = unsafe { CStr::from_ptr(raw) }.to_string_lossy().into_owned();
    unsafe { billow_mobile_free(raw) };
    Ok(text)
}

#[cfg(not(target_os = "ios"))]
fn read_opened_yaml_file(url: &tauri::Url) -> Result<String, String> {
    const MAX_OPEN_YAML_BYTES: usize = 16 * 1024 * 1024;
    let path = url.to_file_path().map_err(|_| "无效的文件路径".to_string())?;
    let meta = std::fs::metadata(&path).map_err(|error| format!("无法读取文件：{error}"))?;
    if meta.len() as usize > MAX_OPEN_YAML_BYTES {
        return Err("配置文件过大（超过 16 MB 上限）".to_string());
    }
    let bytes = std::fs::read(&path).map_err(|error| format!("无法读取文件：{error}"))?;
    if bytes.len() > MAX_OPEN_YAML_BYTES {
        return Err("配置文件过大（超过 16 MB 上限）".to_string());
    }
    String::from_utf8(bytes).map_err(|_| "配置文件不是有效的 UTF-8 文本".to_string())
}

fn parse_yaml_file_stem(url: &tauri::Url) -> Option<String> {
    if !url.scheme().eq_ignore_ascii_case("file") {
        return None;
    }
    let path = url.to_file_path().ok()?;
    let ext = path.extension()?.to_str()?;
    if !(ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml")) {
        return None;
    }
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("本地配置");
    Some(stem.to_string())
}

fn accept_install_link(app: &AppHandle, link: &str) {
    let store = app.state::<ProfileStore>();
    if let Ok(parsed) = tauri::Url::parse(link) {
        if let Some(stem) = parse_yaml_file_stem(&parsed) {
            if let Ok(content) = read_opened_yaml_file(&parsed) {
                let snapshot = {
                    let mut session = lock_profiles(&store.session);
                    session.book.add_local(&stem, &content)
                };
                let _ = app.emit("profile-changed", snapshot);
                return;
            }
        }
    }
    let snapshot = {
        let mut session = lock_profiles(&store.session);
        session.book.stage_install_link(link)
    };
    let _ = app.emit("profile-changed", snapshot);
}

fn bind_install_links(app: &AppHandle) {
    use tauri_plugin_deep_link::DeepLinkExt;
    let handle = app.clone();
    app.deep_link().on_open_url(move |event| {
        for url in event.urls() {
            accept_install_link(&handle, url.as_str());
        }
    });
    if let Ok(Some(urls)) = app.deep_link().get_current() {
        for url in urls {
            accept_install_link(app, url.as_str());
        }
    }
    #[cfg(any(target_os = "linux", windows))]
    {
        let _ = app.deep_link().register("billow");
        let _ = app.deep_link().register("clash");
    }
}

fn prepare_kernel(app: &tauri::App) {
    let mut manager = match kernel_dir(app.handle()) {
        Ok(dir) => KernelManager::open(dir, PlatformTarget::current()),
        Err(message) => {
            let mut manager = KernelManager::open(
                std::env::temp_dir()
                    .join(format!("billow-kernel-unavailable-{}", std::process::id())),
                PlatformTarget::current(),
            );
            manager.fail_without_change(message);
            app.manage(KernelStore {
                manager: Mutex::new(manager),
            });
            return;
        }
    };
    // Packet Tunnel prepares resources when a VPN configuration is staged.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if !ios_vpn::mac_packet_tunnel() {
        let initialized = (|| -> Result<(), String> {
            let resources = app.path().resource_dir().map_err(|error| error.to_string())?.join("runtime");
            if Engine::packaged() != Some(Engine::Rust) {
                manager.seed_desktop(&resources)?;
            }
            let home = kernel_home(app.handle()).ok_or("GEO 数据目录不可用")?;
            bundled_geo::seed_directory(&resources.join("geo"), &home)
        })();
        if let Err(message) = initialized { manager.fail_without_change(message); }
    }
    // First launch is ready before the UI can connect, with no network dependency.
    app.manage(KernelStore {
        manager: Mutex::new(manager),
    });
}

/// Window chrome state plus the language the UI should render in.
#[derive(Clone, serde::Serialize)]
struct ShellInfo {
    theme: String,
    palette: String,
    last_entry: String,
    language: String,
    /// Effective locale after resolving "follow system" (R42).
    locale: &'static str,
    favorite_nodes: std::collections::BTreeMap<String, Vec<String>>,
    home_pinned_groups: Vec<String>,
}

impl ShellInfo {
    fn of(state: &ShellState) -> Self {
        Self {
            theme: state.theme.clone(),
            palette: state.palette.clone(),
            last_entry: state.last_entry.clone(),
            language: state.language.clone(),
            locale: i18n::locale().tag(),
            favorite_nodes: state.favorite_nodes.clone(),
            home_pinned_groups: state.home_pinned_groups.clone(),
        }
    }
}

#[tauri::command]
fn shell_state(app: AppHandle) -> ShellInfo {
    let store = app.state::<Store>();
    let state = lock(&store.state).clone();
    ShellInfo::of(&state)
}

#[tauri::command]
fn set_theme(app: AppHandle, theme: String) -> ShellInfo {
    let resolved = resolve_theme(&theme).to_string();
    let store = app.state::<Store>();
    let (state, changed) = {
        let mut state = lock(&store.state);
        let changed = state.theme != resolved;
        state.theme = resolved.clone();
        persist(&app, &state);
        (state.clone(), changed)
    };
    apply_native_theme(&app, &resolved);
    apply_native_palette(&app, &state.palette, &state.theme);
    if changed {
        notify_sync_local_change(&app);
    }
    ShellInfo::of(&state)
}

#[tauri::command]
fn set_palette(app: AppHandle, palette: String) -> ShellInfo {
    let resolved = resolve_palette(&palette).to_string();
    let store = app.state::<Store>();
    let (state, changed) = {
        let mut state = lock(&store.state);
        let changed = state.palette != resolved;
        state.palette = resolved;
        persist(&app, &state);
        (state.clone(), changed)
    };
    apply_native_palette(&app, &state.palette, &state.theme);
    if changed {
        notify_sync_local_change(&app);
    }
    ShellInfo::of(&state)
}

/// Switch the UI language now: the webview, the tray and later background text
/// all read the locale, so no restart is needed (R42).
#[tauri::command(async)]
fn set_language(app: AppHandle, language: String) -> ShellInfo {
    let resolved = resolve_language(&language).to_string();
    let (state, changed) = {
        let store = app.state::<Store>();
        let mut state = lock(&store.state);
        let changed = state.language != resolved;
        state.language = resolved.clone();
        persist(&app, &state);
        (state.clone(), changed)
    };
    i18n::apply_preference(&resolved);
    let snapshot = with_profile(&app, |session| session.book.snapshot());
    refresh_tray(&app, &snapshot);
    // The notification, the tile and the widget render their own text in this
    // language, so they are republished with the new one (R41, R42).
    publish_android(&app);
    if changed {
        notify_sync_local_change(&app);
    }
    ShellInfo::of(&state)
}

#[tauri::command(async)]
fn set_last_entry(app: AppHandle, entry: String) -> ShellInfo {
    let store = app.state::<Store>();
    let mut state = lock(&store.state);
    let entry = resolve_entry(&entry);
    if state.last_entry != entry {
        state.last_entry = entry.to_string();
        persist(&app, &state);
    }
    ShellInfo::of(&state)
}

/// Persists per-group favorited node names and refreshes the desktop tray (R7).
#[tauri::command(async)]
fn set_favorite_nodes(
    app: AppHandle,
    favorite_nodes: std::collections::BTreeMap<String, Vec<String>>,
) -> ShellInfo {
    let cleaned = shell::clean_favorite_nodes(&favorite_nodes);
    let (state, changed) = {
        let store = app.state::<Store>();
        let mut state = lock(&store.state);
        let changed = state.favorite_nodes != cleaned;
        if changed {
            state.favorite_nodes = cleaned;
            persist(&app, &state);
        }
        (state.clone(), changed)
    };
    if changed {
        let snapshot = with_profile(&app, |session| session.book.snapshot());
        refresh_tray(&app, &snapshot);
        notify_sync_local_change(&app);
    }
    ShellInfo::of(&state)
}

/// Persists Home pinned proxy group names (R7).
#[tauri::command(async)]
fn set_home_pinned_groups(app: AppHandle, groups: Vec<String>) -> ShellInfo {
    let cleaned = shell::clean_home_pinned_groups(&groups);
    let (state, changed) = {
        let store = app.state::<Store>();
        let mut state = lock(&store.state);
        let changed = state.home_pinned_groups != cleaned;
        if changed {
            state.home_pinned_groups = cleaned;
            persist(&app, &state);
        }
        (state.clone(), changed)
    };
    if changed {
        notify_sync_local_change(&app);
    }
    ShellInfo::of(&state)
}

#[tauri::command(async)]
fn kernel_state(app: AppHandle) -> KernelStatus {
    let store = app.state::<KernelStore>();
    lock_kernel(&store.manager).status()
}

/// Reports both engines: which is selected, which actually runs, and whether
/// each packaged binary is available. Mihomo's release channel is not involved.
#[tauri::command(async)]
fn kernel_engines(app: AppHandle) -> engine::EnginesState {
    let (mihomo_path, rust_path) = engine_paths(&app);
    let mihomo = {
        let store = app.state::<KernelStore>();
        lock_kernel(&store.manager).status()
    };
    let snapshot = profile_snapshot(&app, true);
    let extension = snapshot.ios_engines.as_deref()
        .and_then(|rows| rows.iter().find(|row| row.engine == "rust"));
    let running = snapshot.running_engine.clone();
    let instance = |engine: &str| {
        (running.as_deref() == Some(engine)).then(|| snapshot.engine_identity.clone()).flatten()
    };
    engine::EnginesState {
        selected: snapshot.engine.clone(),
        running: running.clone(),
        failure: snapshot.failure.clone(),
        mihomo: engine::EngineInfo {
            id: Engine::Mihomo.as_str().to_string(),
            label: Engine::Mihomo.label().to_string(),
            available: mihomo.ready && mihomo_path.is_some(),
            version: mihomo.version.clone(),
            running: running.as_deref() == Some(Engine::Mihomo.as_str()),
            instance: instance(Engine::Mihomo.as_str()),
        },
        rust: engine::EngineInfo {
            id: Engine::Rust.as_str().to_string(),
            label: Engine::Rust.label().to_string(),
            available: extension.is_some_and(|row| row.installed) || rust_path.is_some(),
            version: extension.and_then(|row| row.engine_version.clone()).or_else(|| rust_kernel_version(&app)),
            running: running.as_deref() == Some(Engine::Rust.as_str()),
            instance: instance(Engine::Rust.as_str()),
        },
    }
}

/// Serialized engine switch shared by settings and the tray. It runs under the
/// profile-session lock, so connect/disconnect/restart/profile changes cannot
/// interleave with it. A rejected target leaves the live session untouched.
fn switch_engine_now(app: &AppHandle, target: Engine) -> Result<ProfileSnapshot, String> {
    if Engine::packaged().is_some_and(|engine| engine != target) {
        return Err("此版本未包含所选内核".into());
    }
    let (mihomo, rust) = engine_paths(app);
    let store = app.state::<ProfileStore>();
    let mut session = lock_profiles(&store.session);
    prepare_runtime_paths(&mut session, mihomo, rust);
    let ProfileSession {
        book,
        runtime,
        proxy,
        tun,
        vpn,
    } = &mut *session;
    store.change_node_test_target(book, |book| {
        book.switch_engine(target, runtime, proxy, tun, vpn)
    })
}

#[tauri::command]
async fn set_kernel_engine(app: AppHandle, engine: String) -> Result<ProfileSnapshot, String> {
    let target = Engine::parse(&engine)?;
    tauri::async_runtime::spawn_blocking(move || {
        let result = switch_engine_now(&app, target);
        // A failed switch can roll back or release takeover; publish the final state either way.
        let snapshot = result.as_ref().cloned().unwrap_or_else(|_| profile_snapshot(&app, true));
        publish_android(&app);
        refresh_tray(&app, &snapshot);
        let _ = app.emit("profile-changed", &snapshot);
        result
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command(async)]
fn set_kernel_channel(app: AppHandle, channel: String) -> KernelStatus {
    let running = with_profile(&app, |session| session.runtime.running_kernel_path());
    let store = app.state::<KernelStore>();
    let mut manager = lock_kernel(&store.manager);
    manager.protect_running_path(running);
    match parse_channel(&channel) {
        Ok(channel) => manager.sync(channel, &GithubReleaseClient::new()),
        Err(message) => manager.fail_without_change(message),
    }
}

#[derive(serde::Serialize)]
struct ConnectStatus {
    failed: bool,
    failure: Option<String>,
    system_proxy: bool,
    tun: bool,
    vpn: bool,
}

impl From<ConnectResult> for ConnectStatus {
    fn from(result: ConnectResult) -> Self {
        Self {
            failed: result.failed,
            failure: result.failure,
            system_proxy: result.system_proxy,
            tun: result.tun,
            vpn: result.vpn,
        }
    }
}

#[tauri::command(async)]
fn connect_kernel(app: AppHandle) -> ConnectStatus {
    let store = app.state::<KernelStore>();
    let mut manager = lock_kernel(&store.manager);
    manager.connect().into()
}

#[cfg(any(target_os = "ios", target_os = "macos", test))]
fn observe_packet_session(
    book: &mut ProfileBook,
    runtime: &mut ProcessRuntime,
    reading: Result<Vec<ios_vpn::IosEngineState>, ios_vpn::IosVpnError>,
    connection_details: bool,
) -> Option<Vec<ios_vpn::IosEngineState>> {
    match reading {
        Ok(rows) => {
            let live = rows.iter().find(|row| row.connected);
            let installed = live.or_else(|| rows.iter().find(|row| row.installed && row.engine == book.engine().as_str()));
            runtime.ios_resource_dir = installed.and_then(|row| row.resource_dir.clone());
            book.sync_packet_tunnel_view(runtime, live, connection_details);
            // The extension's own error marks an unexpected stop, which the
            // system blocks while includeAllNetworks is set (R5).
            let extension_error = installed.and_then(|row| row.last_error.clone());
            book.observe_packet_kill_switch(extension_error.as_deref());
            Some(rows)
        }
        Err(error) => {
            // A failed preference read conveys no transition. Preserve the last
            // observed session and controller until the next successful read.
            book.packet_status_unavailable(error.to_string());
            None
        }
    }
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
fn sync_packet_session(session: &mut ProfileSession, connection_details: bool) -> Option<Vec<ios_vpn::IosEngineState>> {
    observe_packet_session(&mut session.book, &mut session.runtime, ios_vpn::engine_states(), connection_details)
}

fn profile_snapshot(app: &AppHandle, connection_details: bool) -> ProfileSnapshot {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    if cfg!(target_os = "ios") || ios_vpn::mac_packet_tunnel() {
        let (snapshot, change) = with_profile(app, |session| {
            let snapshot = ProfileSnapshot {
                ios_engines: sync_packet_session(session, connection_details),
                ..session.book.snapshot()
            };
            (snapshot, take_kill_switch_change(&session.book))
        });
        emit_kill_switch_change(app, change);
        return snapshot;
    }
    let (mihomo, rust) = engine_paths(app);
    let store = app.state::<ProfileStore>();
    let mut session = lock_profiles(&store.session);
    prepare_runtime_paths(&mut session, mihomo, rust);
    let mut installed = takeover::HostInstalledApps;
    session.book.refresh_installed(&mut installed);
    let ProfileSession {
        book,
        runtime,
        proxy,
        tun,
        vpn,
    } = &mut *session;
    if !runtime.running() {
        if let Some(recovered) = book.recover_crashed_kernel(runtime, proxy, tun, vpn) {
            let change = take_kill_switch_change(book);
            drop(session);
            emit_kill_switch_change(app, change);
            publish_android(app);
            return recovered;
        }
    }
    book.sync_runtime_view(runtime, connection_details);
    let snapshot = book.snapshot();
    let change = take_kill_switch_change(book);
    drop(session);
    // The polled read also heals a missed transition (R5).
    emit_kill_switch_change(app, change);
    snapshot
}

fn with_profile<T>(app: &AppHandle, change: impl FnOnce(&mut ProfileSession) -> T) -> T {
    let store = app.state::<ProfileStore>();
    let mut session = lock_profiles(&store.session);
    change(&mut session)
}

fn subscription_client(app: &AppHandle) -> HttpSubscriptionClient {
    let client = if Engine::packaged() == Some(Engine::Rust) {
        HttpSubscriptionClient::new()
    } else {
        let store = app.state::<KernelStore>();
        let version = lock_kernel(&store.manager).status().version;
        HttpSubscriptionClient::with_kernel_version(version.as_deref())
    };
    let endpoint = with_profile(app, |session| {
        if session.book.is_connected() { ProfileBook::controller_of(&mut session.runtime) } else { None }
    });
    client.with_dns_fallback(endpoint)
}

fn activate_profile(app: &AppHandle, id: &str, update: bool) -> ProfileSnapshot {
    cancel_active_node_test(app);
    let (mihomo, rust) = engine_paths(app);
    let client = subscription_client(&app);
    let store = app.state::<ProfileStore>();
    let (snapshot, change) = {
        let mut session = lock_profiles(&store.session);
        prepare_runtime_paths(&mut session, mihomo, rust);
        checkpoint_traffic_history(app, &mut session);
        let ProfileSession {
            book,
            runtime,
            proxy,
            tun,
            vpn,
        } = &mut *session;
        if update {
            book.update(id, &client, runtime);
        } else {
            book.enable(id, &client, runtime);
        }
        book.apply_release(proxy, tun, vpn);
        book.rearm_kill_switch_if_due(tun);
        book.reconcile_system_proxy(proxy);
        (book.snapshot(), take_kill_switch_change(book))
    };
    emit_kill_switch_change(app, change);
    // Switching profiles can release or re-establish the VPN (R41).
    sync_ios_shortcuts_index(&snapshot);
    publish_android(app);
    notify_sync_local_change(app);
    snapshot
}

fn with_session(
    app: &AppHandle,
    change: impl FnOnce(&mut ProfileSession) -> ProfileSnapshot,
) -> ProfileSnapshot {
    let (mihomo, rust) = engine_paths(app);
    let store = app.state::<ProfileStore>();
    let mut session = lock_profiles(&store.session);
    prepare_runtime_paths(&mut session, mihomo, rust);
    let snapshot = change(&mut session);
    let kill_switch = {
        let ProfileSession { book, tun, .. } = &mut *session;
        book.rearm_kill_switch_if_due(tun);
        take_kill_switch_change(book)
    };
    drop(session);
    // Every snapshot-producing session change (connect, disconnect, TUN, tray,
    // Android toggles) keeps the Kill Switch event in step (R5).
    emit_kill_switch_change(app, kill_switch);
    snapshot
}

#[tauri::command(async)]
fn profile_state(app: AppHandle, connection_details: Option<bool>, node_catalog_revision: Option<String>) -> ProfileSnapshot {
    profile_snapshot(&app, connection_details.unwrap_or(true))
        .with_node_catalog_revision(node_catalog_revision.as_deref())
}

#[tauri::command(async)]
fn add_subscription_profile(app: AppHandle, url: String) -> ProfileSnapshot {
    let snapshot = with_profile(&app, |session| session.book.add_subscription(&url));
    if snapshot.input_error.is_none() {
        notify_sync_local_change(&app);
    }
    snapshot
}

#[tauri::command(async)]
fn add_local_profile(app: AppHandle, name: String, content: String) -> ProfileSnapshot {
    let snapshot = with_profile(&app, |session| session.book.add_local(&name, &content));
    if snapshot.input_error.is_none() {
        notify_sync_local_change(&app);
    }
    snapshot
}

#[tauri::command(async)]
fn stage_install_link(app: AppHandle, link: String) -> ProfileSnapshot {
    with_profile(&app, |session| session.book.stage_install_link(&link))
}

#[tauri::command(async)]
fn confirm_install_link(app: AppHandle) -> ProfileSnapshot {
    let snapshot = with_profile(&app, |session| session.book.confirm_pending());
    if snapshot.input_error.is_none() {
        notify_sync_local_change(&app);
    }
    snapshot
}

#[tauri::command(async)]
fn cancel_install_link(app: AppHandle) -> ProfileSnapshot {
    with_profile(&app, |session| session.book.cancel_pending())
}

#[tauri::command(async)]
fn enable_profile(app: AppHandle, id: String) -> ProfileSnapshot {
    activate_profile(&app, &id, false)
}

#[tauri::command(async)]
fn update_profile(app: AppHandle, id: String) -> ProfileSnapshot {
    activate_profile(&app, &id, true)
}

#[tauri::command(async)]
fn preview_profile_override(app: AppHandle, id: String, text: String) -> Result<profile::OverridePreview, String> {
    with_profile(&app, |session| session.book.preview_override(&id, &text))
}

#[tauri::command(async)]
fn save_profile_override(app: AppHandle, id: String, text: String) -> ProfileSnapshot {
    let snapshot = with_profile(&app, |session| session.book.save_override(&id, &text));
    notify_sync_local_change(&app);
    snapshot
}

#[tauri::command(async)]
fn reorder_profiles(app: AppHandle, ids: Vec<String>) -> Result<ProfileSnapshot, String> {
    let snapshot = with_profile(&app, |session| session.book.reorder_profiles(&ids))?;
    refresh_tray(&app, &snapshot);
    sync_ios_shortcuts_index(&snapshot);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

#[tauri::command(async)]
fn reorder_custom_nodes(app: AppHandle, ids: Vec<String>) -> Result<ProfileSnapshot, String> {
    let snapshot = with_session_result(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.reorder_custom_nodes(&ids, runtime)
    })?;
    refresh_tray(&app, &snapshot);
    publish_android(&app);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

// ─────────────────────── 覆写库 (R1) ───────────────────────

#[tauri::command(async)]
fn save_override_item(
    app: AppHandle,
    input: override_library::SaveOverrideItemInput,
) -> Result<ProfileSnapshot, String> {
    let snapshot = with_session_result(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.save_override_item(input, runtime)
    })?;
    refresh_tray(&app, &snapshot);
    publish_android(&app);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

#[tauri::command(async)]
fn delete_override_item(app: AppHandle, id: String) -> Result<ProfileSnapshot, String> {
    let snapshot = with_session_result(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.delete_override_item(&id, runtime)
    })?;
    refresh_tray(&app, &snapshot);
    publish_android(&app);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

#[tauri::command(async)]
fn set_override_item_enabled(
    app: AppHandle,
    id: String,
    enabled: bool,
) -> Result<ProfileSnapshot, String> {
    let snapshot = with_session_result(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.set_override_item_enabled(&id, enabled, runtime)
    })?;
    refresh_tray(&app, &snapshot);
    publish_android(&app);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

#[tauri::command(async)]
fn reorder_override_items(app: AppHandle, ids: Vec<String>) -> Result<ProfileSnapshot, String> {
    let snapshot = with_session_result(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.reorder_override_items(&ids, runtime)
    })?;
    refresh_tray(&app, &snapshot);
    publish_android(&app);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

#[tauri::command(async)]
fn set_profile_overrides(
    app: AppHandle,
    profile_id: String,
    override_ids: Vec<String>,
) -> Result<ProfileSnapshot, String> {
    let snapshot = with_session_result(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.set_profile_overrides(&profile_id, override_ids, runtime)
    })?;
    refresh_tray(&app, &snapshot);
    publish_android(&app);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

#[tauri::command(async)]
fn confirm_override_script(
    app: AppHandle,
    id: String,
    sha256: String,
) -> Result<ProfileSnapshot, String> {
    let snapshot = with_session_result(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.confirm_override_script(&id, &sha256, runtime)
    })?;
    refresh_tray(&app, &snapshot);
    publish_android(&app);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

#[tauri::command(async)]
fn preview_override_item(
    app: AppHandle,
    profile_id: String,
    item_id: String,
    allow_unconfirmed: Option<bool>,
) -> Result<profile::OverridePreview, String> {
    with_profile(&app, |session| {
        session
            .book
            .preview_override_item(&profile_id, &item_id, allow_unconfirmed.unwrap_or(false))
    })
}

fn refresh_one_override(
    app: &AppHandle,
    client: &HttpSubscriptionClient,
    id: &str,
) -> Result<ProfileSnapshot, (String, Option<ProfileSnapshot>)> {
    let Some(request) = with_profile(app, |session| session.book.prepare_override_refresh(id)) else {
        return Err(("找不到对应的远程覆写条目".to_string(), None));
    };
    let fetched = override_library::RemoteTextSource::fetch_text(
        client,
        &request.url,
        &request.user_agent,
    );
    let fetch_err = fetched.as_ref().err().cloned();
    let (snapshot, item_err) = with_session_raw(app, |session| {
        let ProfileSession {
            book,
            runtime,
            proxy,
            ..
        } = session;
        let reloaded = book.finish_override_refresh(&request, fetched, runtime);
        if reloaded {
            book.reconcile_system_proxy(proxy);
        }
        let snapshot = book.snapshot();
        let item_err = snapshot
            .override_library
            .iter()
            .find(|item| item.id == request.id)
            .and_then(|item| item.failure.clone());
        (snapshot, item_err)
    });
    if let Some(err) = fetch_err.or(item_err) {
        return Err((err, Some(snapshot)));
    }
    Ok(snapshot)
}

fn refresh_override_ids(app: &AppHandle, ids: &[String]) -> (ProfileSnapshot, bool) {
    if ids.is_empty() {
        return (profile_snapshot(app, true), false);
    }
    let client = subscription_client(app);
    let mut any_ok = false;
    for id in ids {
        if refresh_one_override(app, &client, id).is_ok() {
            any_ok = true;
        }
    }
    (profile_snapshot(app, true), any_ok)
}

#[tauri::command]
async fn refresh_override_item(app: AppHandle, id: String) -> Result<ProfileSnapshot, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let client = subscription_client(&app);
        match refresh_one_override(&app, &client, &id) {
            Ok(snapshot) => {
                refresh_tray(&app, &snapshot);
                publish_android(&app);
                notify_sync_local_change(&app);
                Ok(snapshot)
            }
            Err((err, updated_snapshot)) => {
                if let Some(snapshot) = updated_snapshot {
                    let _ = app.emit("profile-changed", &snapshot);
                }
                Err(err)
            }
        }
    })
    .await
    .map_err(|error| error.to_string())?
}

// ─────────────────────── 可视化分流规则 (R2) ───────────────────────

#[tauri::command(async)]
fn save_visual_rules(
    app: AppHandle,
    rules: Vec<visual_rules::VisualRule>,
) -> Result<ProfileSnapshot, String> {
    let snapshot = with_session_result(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.save_visual_rules(rules, runtime)
    })?;
    refresh_tray(&app, &snapshot);
    publish_android(&app);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

#[tauri::command(async)]
fn add_visual_rule(
    app: AppHandle,
    rule: visual_rules::VisualRule,
    prepend: Option<bool>,
) -> Result<ProfileSnapshot, String> {
    let snapshot = with_session_result(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.add_visual_rule(rule, prepend.unwrap_or(true), runtime)
    })?;
    refresh_tray(&app, &snapshot);
    publish_android(&app);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

#[tauri::command(async)]
fn preview_visual_rules(
    app: AppHandle,
    profile_id: Option<String>,
    rules: Vec<visual_rules::VisualRule>,
) -> Result<visual_rules::VisualRulesPreview, String> {
    with_profile(&app, |session| {
        session
            .book
            .preview_visual_rules(profile_id.as_deref(), &rules)
    })
}

// ─────────────────────── 本地自动快照与回滚 (R3) ───────────────────────

#[tauri::command(async)]
fn list_snapshots(app: AppHandle, profile_id: Option<String>) -> Vec<snapshots::SnapshotMeta> {
    with_profile(&app, |session| session.book.list_snapshots(profile_id.as_deref()))
}

#[tauri::command(async)]
fn create_manual_snapshot(
    app: AppHandle,
    scope: String,
    profile_id: Option<String>,
    note: Option<String>,
) -> Result<snapshots::SnapshotMeta, String> {
    with_profile(&app, |session| {
        session
            .book
            .create_manual_snapshot(&scope, profile_id.as_deref(), note.as_deref())
    })
}

#[tauri::command(async)]
fn snapshot_diff(app: AppHandle, id: String) -> Result<snapshots::SnapshotDiffView, String> {
    with_profile(&app, |session| session.book.snapshot_diff(&id))
}

#[tauri::command]
async fn rollback_snapshot(app: AppHandle, id: String) -> Result<ProfileSnapshot, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let client = subscription_client(&app);
        let snapshot = with_session_result(&app, |session| {
            let ProfileSession {
                book,
                runtime,
                proxy,
                tun,
                vpn,
            } = session;
            let snapshot = app
                .state::<ProfileStore>()
                .change_node_test_target(book, |book| {
                    book.rollback_snapshot(&id, &client, runtime)
                })?;
            book.apply_release(proxy, tun, vpn);
            book.reconcile_system_proxy(proxy);
            Ok(snapshot)
        })?;
        refresh_tray(&app, &snapshot);
        sync_ios_shortcuts_index(&snapshot);
        publish_android(&app);
        notify_sync_local_change(&app);
        Ok(snapshot)
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command(async)]
fn delete_snapshot(app: AppHandle, id: String) -> Result<bool, String> {
    with_profile(&app, |session| session.book.delete_snapshot(&id))
}

#[tauri::command(async)]
fn clear_snapshots(app: AppHandle, scope: Option<String>) -> Result<usize, String> {
    with_profile(&app, |session| session.book.clear_snapshots(scope.as_deref()))
}

fn with_session_result<T>(
    app: &AppHandle,
    change: impl FnOnce(&mut ProfileSession) -> Result<T, String>,
) -> Result<T, String> {
    let (mihomo, rust) = engine_paths(app);
    let store = app.state::<ProfileStore>();
    let mut session = lock_profiles(&store.session);
    prepare_runtime_paths(&mut session, mihomo, rust);
    let outcome = change(&mut session);
    if outcome.is_ok() {
        let ProfileSession { book, proxy, .. } = &mut *session;
        book.reconcile_system_proxy(proxy);
    }
    let change = {
        let ProfileSession { book, tun, .. } = &mut *session;
        book.rearm_kill_switch_if_due(tun);
        take_kill_switch_change(book)
    };
    drop(session);
    emit_kill_switch_change(app, change);
    outcome
}

#[tauri::command(async)]
fn preview_custom_nodes_import(app: AppHandle, raw: String) -> custom_nodes::ParseNodesResult {
    with_profile(&app, |session| session.book.preview_custom_nodes_import(&raw))
}

#[tauri::command(async)]
fn import_custom_nodes(
    app: AppHandle,
    raw: String,
    dialer: Option<custom_nodes::DialerTarget>,
) -> Result<profile::CustomNodesImportResult, String> {
    let result = with_session_result(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.import_custom_nodes(&raw, dialer, runtime)
    })?;
    publish_android(&app);
    notify_sync_local_change(&app);
    Ok(result)
}

#[tauri::command(async)]
fn save_custom_node(
    app: AppHandle,
    input: profile::SaveCustomNodeInput,
) -> Result<ProfileSnapshot, String> {
    let snapshot = with_session_result(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.save_custom_node(input, runtime)
    })?;
    publish_android(&app);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

#[tauri::command(async)]
fn delete_custom_node(app: AppHandle, id: String) -> Result<ProfileSnapshot, String> {
    let snapshot = with_session_result(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.delete_custom_node(&id, runtime)
    })?;
    publish_android(&app);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

#[tauri::command(async)]
fn set_custom_node_enabled(
    app: AppHandle,
    id: String,
    enabled: bool,
) -> Result<ProfileSnapshot, String> {
    let snapshot = with_session_result(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.set_custom_node_enabled(&id, enabled, runtime)
    })?;
    publish_android(&app);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

#[tauri::command(async)]
fn set_custom_nodes_overlay(app: AppHandle, enabled: bool) -> Result<ProfileSnapshot, String> {
    let snapshot = with_session_result(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.set_custom_nodes_overlay(enabled, runtime)
    })?;
    publish_android(&app);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

#[tauri::command(async)]
fn save_landing_rules(
    app: AppHandle,
    rules_enabled: bool,
    rules: Vec<custom_nodes::LandingRule>,
) -> Result<ProfileSnapshot, String> {
    let snapshot = with_session_result(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.save_landing_rules(rules_enabled, rules, runtime)
    })?;
    publish_android(&app);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

#[tauri::command(async)]
fn use_custom_profile(app: AppHandle) -> Result<ProfileSnapshot, String> {
    let snapshot = with_session_result(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        app.state::<ProfileStore>()
            .change_node_test_target(book, |book| book.use_custom_profile(runtime))
    })?;
    refresh_tray(&app, &snapshot);
    publish_android(&app);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

#[tauri::command(async)]
fn test_custom_node(app: AppHandle, id: String) -> Result<profile::CustomNodeDelayResult, String> {
    with_session_raw(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.test_custom_node(&id, runtime)
    })
}

#[tauri::command(async)]
fn test_all_custom_nodes(app: AppHandle) -> Result<Vec<profile::CustomNodeDelayResult>, String> {
    with_session_raw(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.test_all_custom_nodes(runtime)
    })
}

#[tauri::command(async)]
fn export_node_share(app: AppHandle, id: String) -> Result<custom_nodes::CustomNodeShare, String> {
    with_profile(&app, |session| session.book.export_custom_node_share(&id))
}

#[tauri::command(async)]
fn connect_session(app: AppHandle) -> Result<ProfileSnapshot, String> {
    note_wifi_scene_manual_override(&app);
    let snapshot = with_session(&app, |session| {
        let ProfileSession {
            book,
            runtime,
            proxy,
            tun,
            vpn,
        } = session;
        book.connect(runtime, proxy, tun, vpn)
    });
    #[cfg(target_os = "ios")]
    sync_ios_on_demand_from_store(&app);
    sync_ios_shortcuts_index(&snapshot);
    publish_android(&app);
    Ok(snapshot)
}

#[tauri::command(async)]
fn disconnect_session(app: AppHandle) -> ProfileSnapshot {
    note_wifi_scene_manual_override(&app);
    cancel_active_node_test(&app);
    let snapshot = with_session(&app, |session| disconnect_profile_session(&app, session));
    sync_ios_shortcuts_index(&snapshot);
    publish_android(&app);
    snapshot
}

fn disconnect_profile_session(app: &AppHandle, session: &mut ProfileSession) -> ProfileSnapshot {
    cancel_active_node_test(app);
    checkpoint_traffic_history(app, session);
    let ProfileSession { book, runtime, proxy, tun, vpn } = session;
    book.disconnect(runtime, proxy, tun, vpn)
}

/// The tray, a global shortcut and the Android tile all toggle the same way
/// (R39, R41): connect when disconnected, disconnect when connected.
fn toggle_connection(app: &AppHandle) -> Result<ProfileSnapshot, String> {
    #[cfg(target_os = "macos")]
    if ios_vpn::mac_packet_tunnel() {
        return Ok(with_session(app, |session| {
            if session.book.is_connected() {
                cancel_active_node_test(app);
                checkpoint_traffic_history(app, session);
            }
            let ProfileSession { book, runtime, proxy, tun, vpn } = session;
            if book.is_connected() { book.disconnect(runtime, proxy, tun, vpn) }
            else { book.connect(runtime, proxy, tun, vpn) }
        }));
    }
    let connected = with_profile(app, |session| session.book.is_connected());
    if connected {
        Ok(disconnect_session(app.clone()))
    } else {
        connect_session(app.clone())
    }
}

static APP_UPDATING: AtomicBool = AtomicBool::new(false);

#[tauri::command]
async fn prepare_app_update(app: AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let next = disconnect_session(app.clone());
        let _ = app.emit("profile-changed", &next);
        refresh_tray(&app, &next);
        if next.system_proxy || next.tun || next.vpn || next.connected {
            return Err("代理连接未能安全关闭，请手动断开后重试更新".to_string());
        }
        // Stop the kernel and wait for any elevated helper (`billow.exe --billow-kernel-helper`)
        // to exit before the Windows NSIS installer launches, otherwise the per-user installer
        // cannot terminate an elevated Billow process and aborts with "Failed to kill Billow".
        APP_UPDATING.store(true, Ordering::SeqCst);
        release_proxy_on_exit(&app);
        #[cfg(target_os = "windows")]
        if let Some(tray) = app.remove_tray_by_id("billow") {
            drop(tray);
        }
        Ok(())
    }).await.map_err(|error| error.to_string())?
}

#[tauri::command(async)]
fn set_system_proxy(app: AppHandle, enabled: bool) -> ProfileSnapshot {
    with_session(&app, |session| {
        let ProfileSession {
            book,
            runtime,
            proxy,
            tun,
            vpn,
        } = session;
        book.set_system_proxy(enabled, runtime, proxy, tun, vpn)
    })
}

#[tauri::command(async)]
fn set_tun_enabled(app: AppHandle, enabled: bool) -> Result<ProfileSnapshot, String> {
    Ok(with_session(&app, |session| {
        let ProfileSession {
            book,
            runtime,
            proxy,
            tun,
            vpn,
        } = session;
        book.set_tun(enabled, runtime, proxy, tun, vpn)
    }))
}

#[tauri::command(async)]
fn exclude_package(app: AppHandle, package_name: String) -> ProfileSnapshot {
    let snapshot = with_session(&app, |session| {
        let ProfileSession {
            book, runtime, vpn, ..
        } = session;
        book.exclude_package(&package_name, runtime, vpn)
    });
    publish_android(&app);
    notify_sync_local_change(&app);
    snapshot
}

#[tauri::command(async)]
fn include_package(app: AppHandle, package_name: String) -> ProfileSnapshot {
    let snapshot = with_session(&app, |session| {
        let ProfileSession {
            book, runtime, vpn, ..
        } = session;
        book.include_package(&package_name, runtime, vpn)
    });
    publish_android(&app);
    notify_sync_local_change(&app);
    snapshot
}

/// Android app access control: `mode` is `exclude` or `include`, `packages` replaces that mode's list.
#[tauri::command(async)]
fn set_app_rules(app: AppHandle, mode: String, packages: Vec<String>) -> ProfileSnapshot {
    let snapshot = with_session(&app, |session| {
        let ProfileSession {
            book, runtime, vpn, ..
        } = session;
        book.set_app_rules(&mode, &packages, runtime, vpn)
    });
    publish_android(&app);
    notify_sync_local_change(&app);
    snapshot
}

#[tauri::command(async)]
fn select_profile_node(app: AppHandle, group: String, node: String) -> ProfileSnapshot {
    let snapshot = with_session(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.select_node(&group, &node, runtime)
    });
    sync_ios_shortcuts_index(&snapshot);
    notify_sync_local_change(&app);
    snapshot
}

#[tauri::command(async)]
fn unfix_profile_group(app: AppHandle, group: String) -> ProfileSnapshot {
    let snapshot = with_session(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.unfix_group(&group, runtime)
    });
    notify_sync_local_change(&app);
    snapshot
}

#[tauri::command(async)]
fn test_profile_group(app: AppHandle, group: String) -> ProfileSnapshot {
    run_node_test(&app, profile::NodeTestScope::Group(&group))
}

#[tauri::command(async)]
fn test_failed_nodes(app: AppHandle, group: Option<String>) -> ProfileSnapshot {
    run_node_test(&app, profile::NodeTestScope::Failed(group.as_deref()))
}

#[tauri::command(async)]
fn cancel_node_test(app: AppHandle) -> bool {
    cancel_active_node_test(&app)
}

#[tauri::command(async)]
fn set_node_query(app: AppHandle, query: String) -> ProfileSnapshot {
    with_profile(&app, |session| session.book.set_node_query(&query))
}

#[tauri::command(async)]
fn set_node_sort(app: AppHandle, group: String, sort: String) -> ProfileSnapshot {
    with_profile(&app, |session| session.book.set_node_sort(&group, &sort))
}

#[tauri::command(async)]
fn set_connection_query(app: AppHandle, query: String) -> ProfileSnapshot {
    with_session(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.set_connection_query(&query, runtime)
    })
}

#[tauri::command(async)]
fn set_outbound_mode(app: AppHandle, mode: String) -> ProfileSnapshot {
    apply_outbound_mode(&app, &mode)
}

/// The mode switch shared by the command and the Android widget (R8).
fn apply_outbound_mode(app: &AppHandle, mode: &str) -> ProfileSnapshot {
    note_wifi_scene_manual_override(app);
    let snapshot = with_session(app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.set_outbound_mode(mode, runtime)
    });
    sync_ios_shortcuts_index(&snapshot);
    notify_sync_local_change(app);
    snapshot
}

/// Widget mode buttons (R8): 0 = switched, 2 = not ready. A disconnected
/// Billow answers 2 and never starts the kernel for this.
fn android_mode_ready(mode: &str, connected: bool) -> i32 {
    if !matches!(mode, "rule" | "global" | "direct") || !connected {
        2
    } else {
        0
    }
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn android_set_mode(app: &AppHandle, mode: &str) -> i32 {
    let ready = with_profile(app, |session| session.book.is_connected() && session.runtime.running());
    if android_mode_ready(mode, ready) != 0 {
        return 2;
    }
    let snapshot = apply_outbound_mode(app, mode);
    publish_android(app);
    refresh_tray(app, &snapshot);
    let _ = app.emit("profile-changed", snapshot);
    0
}

#[tauri::command(async)]
fn set_log_filter(app: AppHandle, level: String) -> ProfileSnapshot {
    with_profile(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.set_log_filter(&level, runtime)
    })
}

#[tauri::command(async)]
fn set_runtime_log_level(
    app: AppHandle,
    level: String,
) -> Result<profile::RuntimeLogLevelResult, String> {
    let result = with_session_raw(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.set_runtime_log_level(&level, runtime)
    })?;
    refresh_tray(&app, &result.snapshot);
    Ok(result)
}

#[tauri::command(async)]
fn delete_profile(app: AppHandle, id: String) -> ProfileSnapshot {
    let snapshot = with_profile(&app, |session| {
        app.state::<ProfileStore>()
            .change_node_test_target(&mut session.book, |book| book.delete_profile(&id))
    });
    notify_sync_local_change(&app);
    snapshot
}

#[tauri::command(async)]
fn duplicate_profile(app: AppHandle, id: String) -> Result<ProfileSnapshot, String> {
    let snapshot = with_profile(&app, |session| session.book.duplicate_profile(&id))?;
    refresh_tray(&app, &snapshot);
    sync_ios_shortcuts_index(&snapshot);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

fn sanitize_export_stem(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
                ch
            } else {
                '-'
            }
        })
        .take(48)
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "profile".to_string()
    } else {
        trimmed.to_string()
    }
}

fn write_profile_yaml_export(
    directory: &std::path::Path,
    name: &str,
    content: &str,
    now_ms: u64,
) -> Result<std::path::PathBuf, String> {
    if content.trim().is_empty() {
        return Err(i18n::tr(i18n::Key::ExportProfileFailed).to_string());
    }
    let stem = sanitize_export_stem(name);
    let stamp = backup::utc_stamp(now_ms);
    let file_name = format!("billow-profile-{stem}-{stamp}.yaml");
    std::fs::create_dir_all(directory)
        .map_err(|_| i18n::tr(i18n::Key::ExportProfileFailed).to_string())?;
    let path = directory.join(file_name);
    std::fs::write(&path, content)
        .map_err(|_| i18n::tr(i18n::Key::ExportProfileFailed).to_string())?;
    Ok(path)
}

#[tauri::command(async)]
fn export_profile_yaml(app: AppHandle, id: String) -> Result<String, String> {
    let (name, content) = with_profile(&app, |session| session.book.profile_name_and_content(&id))
        .ok_or_else(|| i18n::tr(i18n::Key::MissingProfile).to_string())?;
    let directory = export_directory(&app)
        .map_err(|_| i18n::tr(i18n::Key::ExportProfileFailed).to_string())?;
    write_profile_yaml_export(&directory, &name, &content, diagnostics::now_ms())
        .map(|path| path.display().to_string())
}

#[tauri::command(async)]
fn preview_full_override_pipeline(
    app: AppHandle,
    id: String,
    inline_draft: Option<String>,
) -> Result<profile::FullOverridePreview, String> {
    with_profile(&app, |session| {
        session
            .book
            .preview_full_override_pipeline(&id, inline_draft.as_deref())
    })
}

#[tauri::command(async)]
fn node_detail(app: AppHandle, name: String) -> Result<nodes::NodeDetailView, String> {
    with_session_raw(&app, |session| {
        let (_, provider_home) = session.runtime.rule_provider_home();
        session.book.node_detail(&name, Some(&provider_home))
    })
}

#[tauri::command(async)]
fn list_desktop_processes(app: AppHandle) -> takeover::desktop_process::DesktopProcessList {
    let (mihomo, rust) = engine_paths(&app);
    let mut extras: Vec<&std::path::Path> = Vec::new();
    if let Some(ref path) = mihomo {
        extras.push(path.as_path());
    }
    if let Some(ref path) = rust {
        extras.push(path.as_path());
    }
    takeover::desktop_process::list_desktop_processes(ios_vpn::mac_packet_tunnel(), &extras)
}

#[tauri::command(async)]
fn set_desktop_app_split(
    app: AppHandle,
    split: profile::DesktopAppSplit,
) -> Result<ProfileSnapshot, String> {
    let snapshot = with_session_result(&app, |session| {
        let ProfileSession {
            book,
            runtime,
            proxy,
            tun,
            vpn,
        } = session;
        book.set_desktop_app_split(split, runtime, proxy, tun, vpn)
    })?;
    refresh_tray(&app, &snapshot);
    sync_ios_shortcuts_index(&snapshot);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

#[tauri::command(async)]
fn composite_profile_save(
    app: AppHandle,
    input: profile::SaveCompositeProfileInput,
) -> Result<ProfileSnapshot, String> {
    let snapshot = with_session_result(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.save_composite_profile(input, runtime)
    })?;
    refresh_tray(&app, &snapshot);
    sync_ios_shortcuts_index(&snapshot);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

#[tauri::command(async)]
fn resync_composite_profile(app: AppHandle, id: String) -> Result<ProfileSnapshot, String> {
    let snapshot = with_session_result(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.resync_composite_profile(&id, runtime)
    })?;
    refresh_tray(&app, &snapshot);
    sync_ios_shortcuts_index(&snapshot);
    notify_sync_local_change(&app);
    Ok(snapshot)
}

#[tauri::command(async)]
fn rename_profile(app: AppHandle, id: String, name: String) -> ProfileSnapshot {
    let snapshot = with_profile(&app, |session| session.book.rename_profile(&id, &name));
    notify_sync_local_change(&app);
    snapshot
}

#[tauri::command(async)]
fn set_profile_source(app: AppHandle, id: String, url: String) -> ProfileSnapshot {
    let snapshot = with_profile(&app, |session| session.book.set_profile_source(&id, &url));
    notify_sync_local_change(&app);
    snapshot
}

#[tauri::command(async)]
fn set_profile_user_agent(app: AppHandle, id: String, user_agent: String) -> ProfileSnapshot {
    let snapshot = with_profile(&app, |session| session.book.set_profile_user_agent(&id, &user_agent));
    notify_sync_local_change(&app);
    snapshot
}

#[tauri::command(async)]
fn set_profile_interval(app: AppHandle, id: String, hours: u32) -> ProfileSnapshot {
    let snapshot = with_profile(&app, |session| session.book.set_profile_interval(&id, hours));
    notify_sync_local_change(&app);
    snapshot
}

#[tauri::command(async)]
fn set_profile_age_key(app: AppHandle, id: String, key: String) -> ProfileSnapshot {
    let snapshot = with_profile(&app, |session| session.book.set_profile_age_key(&id, &key));
    notify_sync_local_change(&app);
    snapshot
}

#[tauri::command(async)]
fn profile_content(app: AppHandle, id: String) -> Option<String> {
    with_profile(&app, |session| session.book.profile_content(&id))
}

#[tauri::command(async)]
fn effective_config(app: AppHandle) -> Result<String, String> {
    with_profile(&app, |session| session.book.effective_config())
}

#[tauri::command]
async fn ios_vpn_connect_with_tuning(
    app: AppHandle,
    engine: String,
    version: String,
) -> Result<(), ios_vpn::IosVpnError> {
    let tuning = with_profile(&app, |session| session.book.ios_tunnel_tuning());
    tauri::async_runtime::spawn_blocking(move || {
        ios_vpn::connect_with_tuning(
            &ios_vpn::PlatformTransport,
            &engine,
            &version,
            Some(&tuning),
        )
    })
    .await
    .map_err(|error| ios_vpn::IosVpnError::host(format!("iOS VPN task failed: {error}")))?
}

#[tauri::command]
async fn ios_vpn_reload_with_tuning(app: AppHandle, engine: String) -> Result<(), ios_vpn::IosVpnError> {
    let tuning = with_profile(&app, |session| session.book.ios_tunnel_tuning());
    tauri::async_runtime::spawn_blocking(move || {
        ios_vpn::reload_with_tuning(&ios_vpn::PlatformTransport, &engine, Some(&tuning))
    })
    .await
    .map_err(|error| ios_vpn::IosVpnError::host(format!("iOS VPN task failed: {error}")))?
}

/// Stages the active profile's effective configuration for the iOS host and
/// asks the NetworkExtension bridge to prepare it for both extensions.
///
/// The extension cannot read the app's private sandbox, so referenced
/// rule-provider/proxy-provider files and the standard geo assets are copied
/// into the staging directory and the YAML paths are rewritten to their
/// corresponding bundle-relative paths. `ios_vpn_prepare` then moves the staging tree into the App Group
/// and validates the manifest for both engines.
#[tauri::command]
async fn ios_vpn_prepare_active(
    app: AppHandle,
    version: Option<String>,
    engine: Option<String>,
) -> Result<ios_vpn::IosPrepareResult, ios_vpn::IosVpnError> {
    if !cfg!(target_os = "ios") {
        return Err(ios_vpn::IosVpnError::not_ios_error());
    }
    let rust_tunnel = engine.as_deref() == Some("rust") || Engine::packaged() == Some(Engine::Rust);
    tauri::async_runtime::spawn_blocking(move || {
        // A settings save can publish a newer config. Hold the profile lock
        // from the YAML read through the App Group's current.json commit.
        with_profile(&app, |session| {
            let yaml = session.book.effective_config().map_err(ios_vpn::IosVpnError::host)?;
            PacketStaging::new(&app)?.prepare_ios(&yaml, version.as_deref(), engine.as_deref(), rust_tunnel)
        })
    })
    .await
    .map_err(|error| ios_vpn::IosVpnError::host(format!("staging task failed: {error}")))?
}

struct PacketStaging {
    home: std::path::PathBuf,
    geo: std::path::PathBuf,
    cache: std::path::PathBuf,
    geo_sources: Vec<(&'static str, std::path::PathBuf)>,
}

impl PacketStaging {
    #[cfg(any(target_os = "ios", target_os = "macos", test))]
    fn set_geo_updates(
        &mut self,
        current: Option<&std::path::Path>,
        updates: &[resources::GeoUpdate],
    ) {
        // Preserve the extension's own updates for failed and unrequested files.
        // Never write into an active, signed App Group resource directory.
        self.geo_sources.clear();
        let live = resources::geo_files(current);
        for (key, _, canonical, _) in resources::GEO_SPECS {
            let downloaded = updates.iter().find(|item| item.file.key == key && item.error.is_none());
            let source = if let Some(item) = downloaded {
                self.home.join(&item.file.file)
            } else if let Some(path) = current {
                let Some(file) = live.iter().find(|file| file.key == key && file.exists) else { continue; };
                let path = path.join(&file.file);
                if !bundled_geo::usable_cache(&path) { continue; }
                path
            } else {
                continue;
            };
            self.geo_sources.push((canonical, source));
        }
    }

    fn prepare_ios(&self, yaml: &str, version: Option<&str>, engine: Option<&str>, rust_tunnel: bool)
        -> Result<ios_vpn::IosPrepareResult, ios_vpn::IosVpnError> {
        self.prepare_ios_with(yaml, version, engine, rust_tunnel, ios_vpn::prepare_staged)
    }

    fn prepare_ios_with(
        &self,
        yaml: &str,
        version: Option<&str>,
        engine: Option<&str>,
        rust_tunnel: bool,
        publish: impl FnOnce(&str, &str, Option<&str>, bool) -> Result<ios_vpn::IosPrepareResult, ios_vpn::IosVpnError>,
    ) -> Result<ios_vpn::IosPrepareResult, ios_vpn::IosVpnError> {
        let identify_by_contents = rust_tunnel && !version.is_some_and(|value| !value.trim().is_empty());
        let (version, directory) = self.stage(yaml, version, rust_tunnel)?;
        publish(&version, &directory.path().to_string_lossy(), engine, identify_by_contents)
    }

    fn new(app: &AppHandle) -> Result<Self, ios_vpn::IosVpnError> {
        Ok(Self {
            home: kernel_home(app).ok_or_else(|| ios_vpn::IosVpnError::host("Packet Tunnel 资源目录不可用"))?,
            geo: app.path().resource_dir().map_err(|error| ios_vpn::IosVpnError::host(error.to_string()))?.join("runtime/geo"),
            cache: app.path().app_cache_dir().map_err(|error| ios_vpn::IosVpnError::host(error.to_string()))?,
            geo_sources: Vec::new(),
        })
    }

    #[cfg(any(target_os = "macos", test))]
    fn with_staged_rust_resources(&self, yaml: &str, perform: impl FnOnce(&str, &str) -> Result<(), ios_vpn::IosVpnError>)
        -> Result<(), ios_vpn::IosVpnError> {
        let (version, directory) = self.stage(yaml, None, true)?;
        perform(&version, &directory.path().to_string_lossy())
    }

    fn stage(&self, yaml: &str, version: Option<&str>, rust_tunnel: bool)
        -> Result<(String, tempfile::TempDir), ios_vpn::IosVpnError> {
        use sha2::{Digest, Sha256};
        let mut value: serde_yaml::Value = serde_yaml::from_str(yaml).map_err(|error| {
            ios_vpn::IosVpnError::host(format!("Packet Tunnel staging: effective config is not YAML: {error}"))
        })?;
        // The Rust extension binds the port and reports it over the VPN session.
        // A host-process port must not change the resource version on every launch.
        if rust_tunnel {
            value["external-controller"] = serde_yaml::Value::String("127.0.0.1:0".into());
        }
        let resource_yaml = serde_yaml::to_string(&value).map_err(|error| ios_vpn::IosVpnError::host(error.to_string()))?;
        let version = match version.map(str::trim).filter(|value| !value.is_empty()) {
            Some(value) => value.to_string(),
            None => Sha256::digest(resource_yaml.as_bytes())
                .iter()
                .take(6)
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        };
        if std::path::Path::new(&version).file_name().and_then(|name| name.to_str()) != Some(&version)
            || version.contains("..") {
            return Err(ios_vpn::IosVpnError::host("Invalid Packet Tunnel resource version"));
        }
        let root = self.cache.join("ios-staging");
        std::fs::create_dir_all(&root)
            .map_err(|error| ios_vpn::IosVpnError::host(format!("create staging root: {error}")))?;
        let directory = tempfile::Builder::new().prefix("resources-").tempdir_in(&root)
            .map_err(|error| ios_vpn::IosVpnError::host(format!("create resource staging directory: {error}")))?;
        let staging = directory.path();
        stage_provider_files(&mut value, &self.home, staging)?;
        bundled_geo::stage_ios(&self.geo, &self.home, &self.cache.join("bundled-geo"), staging, &self.geo_sources)
            .map_err(ios_vpn::IosVpnError::host)?;
        let staged_yaml = serialize_packet_config(&value, rust_tunnel)?;
        std::fs::write(staging.join("config.yaml"), staged_yaml).map_err(|error| {
            ios_vpn::IosVpnError::host(format!("Packet Tunnel staging: write config.yaml: {error}"))
        })?;
        Ok((version, directory))
    }
}

fn serialize_packet_config(value: &serde_yaml::Value, rust_tunnel: bool) -> Result<String, ios_vpn::IosVpnError> {
    if rust_tunnel && packet_config_is_json_compatible(value) {
        // The comment preserves a valid YAML document for older extensions.
        // Keep it in sync with the kernel's `PACKET_CONFIG_JSON` marker.
        let json = serde_json::to_string(value).map_err(|error| {
            ios_vpn::IosVpnError::host(format!("Packet Tunnel staging: serialize config: {error}"))
        })?;
        return Ok(format!("# Billow packet configuration JSON v1\n{json}\n"));
    }
    serde_yaml::to_string(value).map_err(|error| {
        ios_vpn::IosVpnError::host(format!("Packet Tunnel staging: serialize config: {error}"))
    })
}

fn packet_config_is_json_compatible(value: &serde_yaml::Value) -> bool {
    use serde_yaml::Value;
    match value {
        Value::Tagged(_) => false,
        Value::Mapping(mapping) => mapping.iter().all(|(key, value)| {
            key.is_string() && packet_config_is_json_compatible(key) && packet_config_is_json_compatible(value)
        }),
        Value::Sequence(sequence) => sequence.iter().all(packet_config_is_json_compatible),
        Value::Number(number) => !number.is_nan() && !number.is_infinite(),
        // JSON writes these characters literally. YAML readers can reject
        // the control characters or normalize the line breaks.
        Value::String(text) => !text.contains(|character| matches!(character,
            '\u{7f}'..='\u{9f}' | '\u{2028}' | '\u{2029}' | '\u{fffe}' | '\u{ffff}'
        )),
        _ => true,
    }
}

fn stage_provider_files(
    value: &mut serde_yaml::Value,
    home: &std::path::Path,
    staging: &std::path::Path,
) -> Result<(), ios_vpn::IosVpnError> {
    use std::path::PathBuf;

    // Use the same provider roots as the kernel, including explicit SAFE_PATHS.
    let mut roots = vec![home.to_path_buf()];
    if let Some(extra) = std::env::var_os("SAFE_PATHS") {
        roots.extend(std::env::split_paths(&extra).filter(|path| !path.as_os_str().is_empty()));
    }
    let roots = roots.iter().map(|root| provider_absolute_path(root)).collect::<Result<Vec<_>, _>>()?;
    let resolved_roots: Vec<_> = roots.iter().filter_map(|root| root.canonicalize().ok()).collect();

    let uses_bundle = value.get("rule-providers").and_then(serde_yaml::Value::as_mapping)
        .is_some_and(|providers| providers.values().any(|provider| {
            matches!(provider.get("type").and_then(serde_yaml::Value::as_str), Some("file" | "http"))
                && provider.get("path-in-bundle").and_then(serde_yaml::Value::as_str).is_some_and(|path| !path.is_empty())
        }));
    if uses_bundle {
        const BUNDLE: &str = "BundleMRS.7z";
        let canonical = home.join(BUNDLE);
        let source = if canonical.is_file() {
            Some(canonical)
        } else {
            std::fs::read_dir(home).into_iter().flatten().filter_map(Result::ok)
                .find(|entry| entry.file_name().to_str().is_some_and(|name| name.eq_ignore_ascii_case(BUNDLE))
                    && entry.path().is_file())
                .map(|entry| entry.path())
        };
        if let Some(source) = source {
            let source = source.canonicalize().map_err(|error| ios_vpn::IosVpnError::host(error.to_string()))?;
            if !resolved_roots.iter().any(|root| source.starts_with(root)) {
                return Err(ios_vpn::IosVpnError::host("BundleMRS.7z outside allowed roots"));
            }
            std::fs::create_dir_all(staging)
                .map_err(|error| ios_vpn::IosVpnError::host(format!("Create bundle staging directory: {error}")))?;
            std::fs::copy(source, staging.join(BUNDLE))
                .map_err(|error| ios_vpn::IosVpnError::host(format!("Copy BundleMRS.7z: {error}")))?;
        }
    }

    for group in ["rule-providers", "proxy-providers"] {
        let Some(providers) = value.get_mut(group).and_then(|value| value.as_mapping_mut()) else {
            continue;
        };
        for (index, provider) in providers.values_mut().enumerate() {
            let Some(slot) = provider.get_mut("path") else { continue };
            let Some(path) = slot.as_str().filter(|path| !path.is_empty()) else { continue };
            let source = provider_absolute_path(&home.join(path))?;
            if !roots.iter().any(|root| source.starts_with(root)) {
                return Err(ios_vpn::IosVpnError::host(format!("Provider path outside allowed roots: {path}")));
            }
            let Some(name) = source.file_name() else {
                return Err(ios_vpn::IosVpnError::host(format!("Invalid provider file path: {path}")));
            };
            // Provider names and source directory components never become output
            // paths. A private subdirectory preserves the basename and its format
            // extension without aliasing another provider or a bundle resource.
            let directory = PathBuf::from("providers").join(group).join(index.to_string());
            let relative = directory.join(name);
            std::fs::create_dir_all(staging.join(directory))
                .map_err(|e| ios_vpn::IosVpnError::host(format!("Create provider staging directory: {e}")))?;
            match source.canonicalize() {
                Ok(file) if resolved_roots.iter().any(|root| file.starts_with(root)) => {
                    std::fs::copy(&file, staging.join(&relative))
                        .map_err(|e| ios_vpn::IosVpnError::host(format!("Copy provider {}: {e}", file.display())))?;
                }
                Ok(_) => return Err(ios_vpn::IosVpnError::host(format!("Provider link outside allowed roots: {path}"))),
                // HTTP caches need the safe relative path even before the first download.
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(ios_vpn::IosVpnError::host(format!("Read provider {}: {error}", source.display()))),
            }
            *slot = serde_yaml::Value::String(format!("providers/{group}/{index}/{}", name.to_string_lossy()));
        }
    }
    Ok(())
}

fn provider_absolute_path(path: &std::path::Path) -> Result<std::path::PathBuf, ios_vpn::IosVpnError> {
    use std::path::{Component, PathBuf};
    let absolute = std::path::absolute(path).map_err(|e| ios_vpn::IosVpnError::host(e.to_string()))?;
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::ParentDir => { normalized.pop(); }
            Component::CurDir => {}
            _ => normalized.push(component.as_os_str()),
        }
    }
    Ok(normalized)
}

#[tauri::command(async)]
fn config_overview(app: AppHandle) -> Result<profile::ConfigOverview, String> {
    with_profile(&app, |session| session.book.config_overview())
}

fn is_billow_tun_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    a == 172 && b == 19 && c == 0 && d <= 3
}

#[cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]
fn is_ignored_lan_iface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "lo"
        || lower.starts_with("tun")
        || lower.starts_with("utun")
        || lower.starts_with("tap")
        || lower.starts_with("wg")
        || lower.starts_with("ppp")
        || lower.starts_with("tailscale")
        || lower.starts_with("zt")
        || lower.starts_with("mihomo")
        || lower.starts_with("meta")
        || lower.starts_with("rmnet")
        || lower.starts_with("v4-rmnet")
        || lower.starts_with("ccmni")
        || lower.starts_with("pdp")
        || lower.starts_with("wwan")
        || lower.starts_with("clat")
        || lower.starts_with("dummy")
        || lower.starts_with("docker")
        || lower.starts_with("br-")
        || lower.starts_with("veth")
        || lower.starts_with("virbr")
}

#[cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]
fn lan_iface_priority(name: &str) -> u8 {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("ap")
        || lower.starts_with("swlan")
        || lower.starts_with("softap")
        || lower.starts_with("rndis")
        || lower.starts_with("p2p-")
        || lower == "wlan1"
        || lower == "wlan2"
    {
        return 0;
    }
    if lower.starts_with("wlan")
        || lower.starts_with("wl")
        || lower.starts_with("en")
        || lower.starts_with("eth")
        || lower.starts_with("usb")
    {
        return 1;
    }
    2
}

#[cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]
fn lan_ip_priority(ip: std::net::Ipv4Addr) -> u8 {
    match ip.octets()[0] {
        192 => 0,
        10 => 1,
        _ => 2,
    }
}

#[cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]
fn pick_lan_address(candidates: &[(String, std::net::Ipv4Addr)]) -> Option<String> {
    candidates
        .iter()
        .filter(|(name, ip)| ip.is_private() && !is_billow_tun_ipv4(*ip) && !is_ignored_lan_iface(name))
        .min_by_key(|(name, ip)| (lan_iface_priority(name), lan_ip_priority(*ip)))
        .map(|(_, ip)| ip.to_string())
}

#[cfg(target_os = "android")]
fn android_interface_lan_address() -> Option<String> {
    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut addrs) } != 0 || addrs.is_null() {
        return None;
    }
    let mut candidates = Vec::new();
    let mut current = addrs;
    while !current.is_null() {
        unsafe {
            let ifa = &*current;
            let up = (ifa.ifa_flags & (libc::IFF_UP as u32)) != 0;
            let loopback = (ifa.ifa_flags & (libc::IFF_LOOPBACK as u32)) != 0;
            if up && !loopback && !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
                let sa = &*ifa.ifa_addr;
                if i32::from(sa.sa_family) == libc::AF_INET {
                    let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    let ip = std::net::Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                    if let Ok(name) = std::ffi::CStr::from_ptr(ifa.ifa_name).to_str() {
                        candidates.push((name.to_string(), ip));
                    }
                }
            }
            current = ifa.ifa_next;
        }
    }
    unsafe { libc::freeifaddrs(addrs) };
    pick_lan_address(&candidates)
}

fn udp_probe_lan_address() -> Option<String> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    // connect() on UDP only picks a route; nothing is sent.
    socket.connect("192.168.255.255:9").or_else(|_| socket.connect("10.255.255.255:9")).ok()?;
    match socket.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(ip) if ip.is_private() && !is_billow_tun_ipv4(ip) => Some(ip.to_string()),
        _ => None,
    }
}

/// This machine's address on the local network, for LAN clients to point at.
/// On Android, enumerates active Wi-Fi and hotspot interfaces first so mobile
/// hotspot sharing does not pick a cellular carrier IP.
#[tauri::command(async)]
fn lan_address() -> Option<String> {
    #[cfg(target_os = "android")]
    if let Some(ip) = android_interface_lan_address() {
        return Some(ip);
    }
    udp_probe_lan_address()
}

#[tauri::command(async)]
fn save_profile_content(app: AppHandle, id: String, content: String) -> ProfileSnapshot {
    let snapshot = with_session(&app, |session| {
        let ProfileSession { book, runtime, proxy, .. } = session;
        book.save_profile_content(&id, &content, runtime);
        book.reconcile_system_proxy(proxy);
        book.snapshot()
    });
    notify_sync_local_change(&app);
    snapshot
}

fn refresh_one(app: &AppHandle, client: &HttpSubscriptionClient, id: &str) {
    let Some(request) = with_profile(app, |session| session.book.prepare_refresh(id)) else { return };
    let fetched = request.fetch(client);
    with_session_raw(app, |session| {
        let ProfileSession { book, runtime, proxy, tun, vpn } = session;
        let reloaded = book.finish_refresh(&request, fetched, runtime);
        book.apply_release(proxy, tun, vpn);
        if reloaded {
            book.reconcile_system_proxy(proxy);
        }
    });
    auto_test_after_refresh(app, id);
}

#[tauri::command]
async fn refresh_profile(app: AppHandle, id: String) -> Result<ProfileSnapshot, String> {
    tauri::async_runtime::spawn_blocking(move || {
        refresh_one(&app, &subscription_client(&app), &id);
        notify_sync_local_change(&app);
        with_profile(&app, |session| session.book.snapshot())
    }).await.map_err(|error| error.to_string())
}

#[tauri::command]
async fn refresh_all_profiles(app: AppHandle) -> Result<ProfileSnapshot, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let ids = with_profile(&app, |session| session.book.subscription_ids());
        let snapshot = refresh_ids(&app, &ids);
        if !ids.is_empty() {
            notify_sync_local_change(&app);
        }
        snapshot
    }).await.map_err(|error| error.to_string())
}

const SUBSCRIPTION_REFRESH_CONCURRENCY: usize = 4;

fn refresh_ids(app: &AppHandle, ids: &[String]) -> ProfileSnapshot {
    if ids.is_empty() {
        return profile_snapshot(app, true);
    }
    let client = subscription_client(app);
    let cursor = std::sync::atomic::AtomicUsize::new(0);
    let workers = ids.len().min(SUBSCRIPTION_REFRESH_CONCURRENCY);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let client = &client;
            let cursor = &cursor;
            scope.spawn(move || loop {
                let index = cursor.fetch_add(1, Ordering::Relaxed);
                let Some(id) = ids.get(index) else { break };
                refresh_one(app, client, id);
            });
        }
    });
    profile_snapshot(app, true)
}

#[tauri::command(async)]
fn save_kernel_settings(app: AppHandle, settings: KernelSettings) -> ProfileSnapshot {
    let snapshot = with_session(&app, |session| {
        let ProfileSession {
            book,
            runtime,
            proxy,
            tun,
            vpn,
        } = session;
        // Reject values the normalizer would silently strip or truncate.
        let urls = &settings.geo_urls;
        if urls.clone().normalized() != *urls || resources::GEO_SPECS.iter().any(|(key, ..)| {
            let raw = urls.get(key);
            !raw.is_empty() && !tauri::Url::parse(raw).is_ok_and(|url| url.has_host())
        }) {
            let mut snapshot = book.snapshot();
            if snapshot.settings.geo_urls != *urls {
                snapshot.input_error = Some("GEO 下载地址保存失败，请检查后重试。".into());
                return snapshot;
            }
        }
        book.save_settings(settings, runtime, proxy, tun, vpn)
    });
    publish_android(&app);
    notify_sync_local_change(&app);
    snapshot
}

#[tauri::command(async)]
fn test_all_nodes(app: AppHandle) -> ProfileSnapshot {
    run_node_test(&app, profile::NodeTestScope::All)
}

#[tauri::command(async)]
fn test_node(app: AppHandle, node: String) -> ProfileSnapshot {
    run_node_test(&app, profile::NodeTestScope::Single(&node))
}

#[tauri::command(async)]
fn close_connection(app: AppHandle, id: Option<String>) -> ProfileSnapshot {
    with_session(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.close_connections(id.as_deref(), runtime)
    })
}

/// Closes every connection (`ids` absent) or only the listed ones (R30).
#[tauri::command(async)]
fn close_connections(app: AppHandle, ids: Option<Vec<String>>) -> ProfileSnapshot {
    with_session(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.close_connection_set(ids.as_deref(), runtime)
    })
}

fn rust_tailscale_controller(app: &AppHandle) -> Option<nodes::ControllerEndpoint> {
    with_session_raw(app, |session| {
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        if (cfg!(target_os = "ios") || ios_vpn::mac_packet_tunnel())
            && ProfileBook::controller_of(&mut session.runtime).is_none()
        {
            sync_packet_session(session, false);
        }
        if !session.book.is_rust_engine_active() {
            return None;
        }
        ProfileBook::controller_of(&mut session.runtime)
    })
}

// Keep the full link out of the webview. Opening it requires a separate user
// action and the origin must still match the one displayed in the guide.
#[tauri::command(async)]
fn tailscale_login(app: AppHandle, node: String, check: bool, open_origin: Option<String>) -> Result<nodes::TailscaleLogin, String> {
    let endpoint = rust_tailscale_controller(&app);
    let mut result = nodes::tailscale_login(endpoint.as_ref(), &node, check)?;
    if let nodes::TailscaleLogin::Pending { origin, auth_url } = &mut result {
        let link = auth_url.take().ok_or("login_failed")?;
        if let Some(expected) = open_origin {
            if check || expected != *origin { return Err("login_failed".into()) }
            use tauri_plugin_opener::OpenerExt;
            app.opener().open_url(link, None::<&str>).map_err(|_| "open_failed")?;
        }
    }
    Ok(result)
}

#[tauri::command(async)]
fn tailscale_status(app: AppHandle, node: String) -> Result<nodes::TailscaleStatus, String> {
    let endpoint = rust_tailscale_controller(&app);
    nodes::tailscale_status(endpoint.as_ref(), &node)
}

#[tauri::command(async)]
fn tailscale_ping(
    app: AppHandle,
    node: String,
    target: String,
) -> Result<nodes::TailscalePingResult, String> {
    let endpoint = rust_tailscale_controller(&app);
    nodes::tailscale_ping(endpoint.as_ref(), &node, &target)
}

#[tauri::command(async)]
fn tailscale_logout(app: AppHandle, node: String) -> Result<nodes::TailscaleLogoutResult, String> {
    let endpoint = rust_tailscale_controller(&app);
    nodes::tailscale_logout(endpoint.as_ref(), &node)
}

/// Resolves a name through the kernel's live DNS config (R31). The query runs
/// without holding the session lock; failures come back in `error`.
#[tauri::command(async)]
fn dns_query(app: AppHandle, name: String, qtype: String) -> diagnostics::DnsQueryResult {
    let endpoint = with_session_raw(&app, |session| ProfileBook::controller_of(&mut session.runtime));
    diagnostics::dns_query(endpoint.as_ref(), &name, &qtype, std::time::Duration::from_secs(8))
}

/// Side-by-side direct (proxy-bypassing) vs proxy/kernel DNS comparison query (R7).
#[tauri::command]
async fn dns_compare_query(
    app: AppHandle,
    name: String,
    qtype: String,
    direct_server: Option<String>,
) -> Result<diagnostics::DnsCompareResult, String> {
    let endpoint = with_session_raw(&app, |session| ProfileBook::controller_of(&mut session.runtime));
    tauri::async_runtime::spawn_blocking(move || {
        diagnostics::dns_compare_query(
            endpoint.as_ref(),
            &name,
            &qtype,
            direct_server.as_deref(),
            std::time::Duration::from_secs(5),
        )
    })
    .await
    .map_err(|err| err.to_string())
}

const MAX_CONNECTIONS_EXPORT_BYTES: usize = 16 * 1024 * 1024;

fn validate_connections_export_filename(filename: &str) -> Result<String, String> {
    let name = filename.trim();
    let valid_ext = name.ends_with(".csv") || name.ends_with(".json");
    let valid_chars = !name.is_empty()
        && name.len() <= 128
        && name.starts_with("billow-connections-")
        && !name.contains("..")
        && !name.contains('/')
        && !name.contains('\\')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if valid_ext && valid_chars {
        Ok(name.to_string())
    } else {
        Err(i18n::tr(i18n::Key::ExportConnectionsFailed).to_string())
    }
}

fn write_connections_export(
    directory: &std::path::Path,
    filename: &str,
    content: &str,
) -> Result<std::path::PathBuf, String> {
    let safe_name = validate_connections_export_filename(filename)?;
    if content.len() > MAX_CONNECTIONS_EXPORT_BYTES {
        return Err(i18n::tr(i18n::Key::ExportConnectionsTooLarge).to_string());
    }
    std::fs::create_dir_all(directory)
        .map_err(|_| i18n::tr(i18n::Key::ExportConnectionsFailed).to_string())?;
    let path = directory.join(safe_name);
    std::fs::write(&path, content)
        .map_err(|_| i18n::tr(i18n::Key::ExportConnectionsFailed).to_string())?;
    Ok(path)
}

/// Writes filtered active/closed connections CSV or JSON to Downloads/Documents (R1).
#[tauri::command(async)]
fn export_connections(
    app: AppHandle,
    filename: String,
    content: String,
) -> Result<String, String> {
    let directory = export_directory(&app)
        .map_err(|_| i18n::tr(i18n::Key::ExportConnectionsFailed).to_string())?;
    write_connections_export(&directory, &filename, &content)
        .map(|path| path.display().to_string())
}

/// Only explicit troubleshooting requests register a cancellation token. Automatic
/// lookups and leak tests have separate lifetimes.
#[derive(Default)]
struct ExitIpRuns {
    running: std::collections::BTreeMap<u64, std::sync::Arc<AtomicBool>>,
    cancelled: std::collections::VecDeque<u64>,
}

impl ExitIpRuns {
    fn cancel(&mut self, id: u64) {
        if let Some(flag) = self.running.get(&id) {
            flag.store(true, Ordering::SeqCst);
        } else {
            // Async IPC can deliver cancellation before registration, or after completion.
            // Retain a bounded list of unmatched cancellations, never a network request.
            if self.cancelled.len() == 128 {
                self.cancelled.pop_front();
            }
            self.cancelled.push_back(id);
        }
    }

    fn begin(&mut self, id: u64) -> Option<std::sync::Arc<AtomicBool>> {
        if self.cancelled.contains(&id) || self.running.contains_key(&id) {
            return None;
        }
        let flag = std::sync::Arc::new(AtomicBool::new(false));
        self.running.insert(id, flag.clone());
        Some(flag)
    }
}

static EXIT_IP_RUNS: std::sync::LazyLock<Mutex<ExitIpRuns>> =
    std::sync::LazyLock::new(Mutex::default);

#[tauri::command]
async fn exit_ip(
    app: AppHandle,
    run_id: Option<u64>,
    cancel_run_id: Option<u64>,
) -> Result<Option<diagnostics::ExitIp>, String> {
    let runs = || EXIT_IP_RUNS.lock().unwrap_or_else(|err| err.into_inner());
    if let Some(id) = cancel_run_id {
        runs().cancel(id);
        return Ok(None);
    }
    let token = run_id.and_then(|id| runs().begin(id));
    if run_id.is_some() && token.is_none() {
        return Ok(None);
    }
    let result = tauri::async_runtime::spawn_blocking(move || exit_ip_inner(app, token.as_deref())).await;
    if let Some(id) = run_id {
        runs().running.remove(&id);
    }
    result.map_err(|err| err.to_string())?
}

/// Queries the local mixed port without holding the session lock during network I/O.
fn exit_ip_inner(app: AppHandle, cancel: Option<&AtomicBool>) -> Result<Option<diagnostics::ExitIp>, String> {
    let Some(port) = with_profile(&app, |session| session.book.connected_mixed_port()) else {
        return Err(i18n::tr(i18n::Key::ExitIpNotConnected).to_string());
    };
    let proxy = format!("http://127.0.0.1:{port}");
    let details = {
        let store = app.state::<Store>();
        let enabled = lock(&store.state).exit_ip_details;
        enabled
    };
    match cancel {
        Some(flag) => diagnostics::cancellable_exit_ip(&proxy, details, flag),
        None => query_exit_ip_with_details(&proxy, details).map(Some),
    }
}

/// The basic lookup, plus the purity details for that exact address through the same proxy
/// only while the details preference is on (R3). A failed details request
/// leaves the extra fields empty and never turns the lookup into an error.
fn query_exit_ip_with_details(proxy: &str, details: bool) -> Result<diagnostics::ExitIp, String> {
    let mut exit = diagnostics::query_exit_ip(proxy, std::time::Duration::from_secs(8))?;
    if details {
        let extra = diagnostics::query_exit_ip_details(proxy, std::time::Duration::from_millis(2500), &exit.ip);
        diagnostics::apply_exit_ip_details(&mut exit, extra);
    }
    Ok(exit)
}

// ---------------------------------------------------------------------------
// Network checks (R1, R2): service availability and leak tests. Every check
// runs on a worker thread without the profile lock, never starts the kernel
// and never changes a setting or a group selection.
// ---------------------------------------------------------------------------

/// Cancel flag of the running service / leak check.
static PROBE_CANCEL: Mutex<Option<std::sync::Arc<AtomicBool>>> = Mutex::new(None);
/// One per-node check at a time: it drives the shared `BILLOW-PROBE` group.
static NODE_PROBE_LOCK: Mutex<()> = Mutex::new(());

fn begin_probe() -> std::sync::Arc<AtomicBool> {
    let flag = std::sync::Arc::new(AtomicBool::new(false));
    let mut slot = PROBE_CANCEL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(previous) = slot.replace(std::sync::Arc::clone(&flag)) {
        previous.store(true, Ordering::SeqCst);
    }
    flag
}

fn end_probe(flag: &std::sync::Arc<AtomicBool>) {
    let mut slot = PROBE_CANCEL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if slot.as_ref().is_some_and(|current| std::sync::Arc::ptr_eq(current, flag)) {
        *slot = None;
    }
}

/// Check one node through the hidden probe listener: point `BILLOW-PROBE` at
/// `node`, then run the catalogue through the probe port. Only the hidden
/// group is ever written, so the user's selections stay untouched (R1).
fn node_service_probe(
    endpoint: &nodes::ControllerEndpoint,
    probe_port: u16,
    node: &str,
    services: &[probe::ServiceProbe],
    cancel: &AtomicBool,
) -> Result<Vec<probe::ServiceProbeResult>, String> {
    node_service_probe_with(&NODE_PROBE_LOCK, endpoint, probe_port, node, services, cancel)
}

fn node_service_probe_with(
    lock: &Mutex<()>,
    endpoint: &nodes::ControllerEndpoint,
    probe_port: u16,
    node: &str,
    services: &[probe::ServiceProbe],
    cancel: &AtomicBool,
) -> Result<Vec<probe::ServiceProbeResult>, String> {
    node_service_probe_streaming(lock, endpoint, probe_port, node, services, cancel, &|_| {})
}

fn node_service_probe_streaming(
    lock: &Mutex<()>,
    endpoint: &nodes::ControllerEndpoint,
    probe_port: u16,
    node: &str,
    services: &[probe::ServiceProbe],
    cancel: &AtomicBool,
    on_item: &(dyn Fn(&probe::ServiceProbeResult) + Sync),
) -> Result<Vec<probe::ServiceProbeResult>, String> {
    let _guard = match lock.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return Err(i18n::tr(i18n::Key::NodeProbeBusy).to_string()),
    };
    nodes::put_selection(endpoint, nodes::PROBE_GROUP, node)?;
    probe::run_service_probe_streaming(
        &format!("http://127.0.0.1:{probe_port}"),
        services,
        cancel,
        probe::ProbeTimeouts::default(),
        on_item,
    )
}

fn service_probe_inner(
    app: &AppHandle,
    node: Option<String>,
    services: Option<Vec<String>>,
    run_id: Option<u64>,
) -> Result<Vec<probe::ServiceProbeResult>, String> {
    let services = probe::services_by_ids(&services.unwrap_or_default());
    enum ProbeTarget {
        Exit(u16),
        Node {
            endpoint: nodes::ControllerEndpoint,
            slots: Vec<probe::ProbeSlot>,
        },
    }
    let target = with_profile(app, |session| {
        if !session.book.is_connected() {
            return Err(i18n::tr(i18n::Key::DiagnosticsNotConnected).to_string());
        }
        match &node {
            None => session
                .book
                .connected_mixed_port()
                .map(ProbeTarget::Exit)
                .ok_or_else(|| i18n::tr(i18n::Key::DiagnosticsNotConnected).to_string()),
            Some(_) => {
                let endpoint = ProfileBook::controller_of(&mut session.runtime);
                let slots = session.book.node_probe_slots();
                match (endpoint, slots.is_empty()) {
                    (Some(endpoint), false) => Ok(ProbeTarget::Node { endpoint, slots }),
                    _ => Err(i18n::tr(i18n::Key::NodeProbeUnavailable).to_string()),
                }
            }
        }
    })?;
    let cancel = begin_probe();
    let emit_node = node.clone();
    let on_item = |result: &probe::ServiceProbeResult| {
        let _ = app.emit(
            "service-probe-item",
            probe::ServiceProbeItemEvent {
                run_id,
                node: emit_node.clone(),
                result: result.clone(),
            },
        );
    };
    let result = match (target, node.as_deref()) {
        (ProbeTarget::Node { endpoint, slots }, Some(node)) => probe::probe_node_with_pool(
            probe::shared_probe_pool(),
            &endpoint,
            &slots,
            node,
            &services,
            &cancel,
            probe::ProbeTimeouts::default(),
            &on_item,
        ),
        (ProbeTarget::Exit(port), _) => probe::run_service_probe_streaming(
            &format!("http://127.0.0.1:{port}"),
            &services,
            &cancel,
            probe::ProbeTimeouts::default(),
            &on_item,
        ),
        _ => Err(i18n::tr(i18n::Key::NodeProbeUnavailable).to_string()),
    };
    end_probe(&cancel);
    result
}

/// Service availability (R1, R8): through the current exit, or through one node
/// using the multi-slot `BILLOW-PROBE*` pool when `node` is given.
#[tauri::command]
async fn service_probe(
    app: AppHandle,
    node: Option<String>,
    services: Option<Vec<String>>,
    run_id: Option<u64>,
) -> Result<Vec<probe::ServiceProbeResult>, String> {
    tauri::async_runtime::spawn_blocking(move || service_probe_inner(&app, node, services, run_id))
        .await
        .map_err(|error| error.to_string())?
}

/// Concurrent multi-node service availability check using up to 3 `BILLOW-PROBE*`
/// slots (gracefully degrading to 1 slot when needed) without touching user
/// selections (R8, ADR-3).
#[tauri::command]
async fn service_probe_group(
    app: AppHandle,
    nodes: Vec<String>,
    services: Option<Vec<String>>,
    run_id: Option<u64>,
) -> Result<Vec<probe::NodeServiceProbeResult>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let services = probe::services_by_ids(&services.unwrap_or_default());
        let (endpoint, slots) = with_profile(&app, |session| {
            if !session.book.is_connected() {
                return Err(i18n::tr(i18n::Key::DiagnosticsNotConnected).to_string());
            }
            let endpoint = ProfileBook::controller_of(&mut session.runtime);
            let slots = session.book.node_probe_slots();
            match (endpoint, slots.is_empty()) {
                (Some(endpoint), false) => Ok((endpoint, slots)),
                _ => Err(i18n::tr(i18n::Key::NodeProbeUnavailable).to_string()),
            }
        })?;
        let cancel = begin_probe();
        let on_item = |node_name: &str, result: &probe::ServiceProbeResult| {
            let _ = app.emit(
                "service-probe-item",
                probe::ServiceProbeItemEvent {
                    run_id,
                    node: Some(node_name.to_string()),
                    result: result.clone(),
                },
            );
        };
        let outcome = probe::run_group_service_probe_streaming(
            probe::shared_probe_pool(),
            &endpoint,
            &slots,
            &nodes,
            &services,
            &cancel,
            probe::ProbeTimeouts::default(),
            &on_item,
        );
        end_probe(&cancel);
        outcome
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
fn cancel_service_probe() -> bool {
    let slot = PROBE_CANCEL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    match slot.as_ref() {
        Some(flag) => {
            flag.store(true, Ordering::SeqCst);
            true
        }
        None => false,
    }
}

/// On-demand bounded speed test (idle latency, download, upload): runs strictly
/// on explicit user action, enforces duration/byte caps, streams
/// `bandwidth-test-progress` events, and never alters user selections.
#[tauri::command]
async fn bandwidth_test(
    app: AppHandle,
    node: Option<String>,
    source_id: Option<String>,
    custom_url: Option<String>,
    download_only: Option<bool>,
    max_duration_ms: Option<u64>,
    max_bytes: Option<u64>,
    run_id: Option<u64>,
    test_id: Option<String>,
) -> Result<probe::BandwidthTestResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let source = probe::BandwidthTestConfig::for_source(
            source_id.as_deref(),
            custom_url.as_deref(),
            download_only.unwrap_or(false),
        )?;
        let node = node.map(|n| n.trim().to_string()).filter(|n| !n.is_empty());
        let target = with_profile(&app, |session| {
            let port = if session.book.is_connected() {
                session.book.connected_mixed_port()
            } else {
                None
            };
            let endpoint = ProfileBook::controller_of(&mut session.runtime);
            let slots = session.book.node_probe_slots();
            probe::BandwidthTarget::choose(node.as_deref(), port, endpoint, slots)
        })?;
        let config = probe::BandwidthTestConfig {
            max_duration: std::time::Duration::from_millis(
                max_duration_ms.unwrap_or(probe::DEFAULT_BANDWIDTH_MAX_DURATION_MS),
            ),
            max_bytes: max_bytes.unwrap_or(probe::DEFAULT_BANDWIDTH_MAX_BYTES),
            run_id,
            test_id,
            node,
            ..source
        };
        let cancel = probe::begin_bandwidth_test(config.test_id.as_deref());
        struct CancelGuard(std::sync::Arc<AtomicBool>);
        impl Drop for CancelGuard {
            fn drop(&mut self) {
                probe::end_bandwidth_test(&self.0);
            }
        }
        let _guard = CancelGuard(std::sync::Arc::clone(&cancel));
        let mut on_progress = |progress: &probe::BandwidthTestProgress| {
            let _ = app.emit("bandwidth-test-progress", progress);
        };
        target.run(&config, &cancel, &mut on_progress)
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
fn cancel_bandwidth_test(test_id: Option<String>) -> bool {
    probe::cancel_bandwidth_test(test_id.as_deref())
}

/// DNS / IPv6 / WebRTC leak test (R2, R7.5), measured on every platform
/// through the mixed port. `webrtc_candidates` are the STUN addresses the
/// WebView gathered (`None` without `RTCPeerConnection`); only the desktop
/// system proxy uses them.
#[tauri::command]
async fn leak_test(
    app: AppHandle,
    webrtc_candidates: Option<Vec<String>>,
    run_id: Option<u64>,
) -> Result<probe::LeakReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let (port, platform, dns_hijacked) = with_profile(&app, |session| {
            let book = &session.book;
            (book.connected_mixed_port(), book.leak_platform(), book.dns_hijacked())
        });
        let Some(port) = port else {
            return Err(i18n::tr(i18n::Key::DiagnosticsNotConnected).to_string());
        };
        let proxy_url = format!("http://127.0.0.1:{port}");
        let socks_addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let cancel = begin_probe();
        let report = probe::leak_test_with_runner(
            proxy_url,
            socks_addr,
            platform,
            dns_hijacked,
            webrtc_candidates,
            run_id,
            &cancel,
            |proxy, _| probe::exit_ip_until_cancelled(proxy, &cancel),
            probe::leak_test_streaming_default,
            |event| {
                let _ = app.emit("leak-test-item", event);
            },
        );
        end_probe(&cancel);
        Ok(report)
    })
    .await
    .map_err(|error| error.to_string())?
}

// ---------------------------------------------------------------------------
// Kill Switch (R5)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, serde::Serialize)]
struct KillSwitchStatus {
    enabled: bool,
    allow_lan: bool,
    supported: bool,
    /// Why it is unavailable: `service_required`, `mihomo_linux`, `macos_setuid`, `platform`.
    reason: Option<&'static str>,
    /// Desktop: only blocks while TUN carries the traffic.
    needs_tun: bool,
    blocking: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
struct KillSwitchEvent {
    blocking: bool,
    reason: Option<String>,
}

/// Last `kill-switch-blocking` value sent to the window.
static KILL_SWITCH_BLOCKING: AtomicBool = AtomicBool::new(false);

/// The event to send when the book's block state differs from the last one
/// sent; `None` when nothing changed.
fn kill_switch_event_change(last: &AtomicBool, blocking: bool, reason: Option<String>) -> Option<KillSwitchEvent> {
    (last.swap(blocking, Ordering::SeqCst) != blocking)
        .then(|| KillSwitchEvent { blocking, reason: if blocking { reason } else { None } })
}

/// A block transition seen under the session lock, numbered in that order.
struct KillSwitchChange {
    seq: u64,
    event: KillSwitchEvent,
}

static KILL_SWITCH_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Highest `KillSwitchChange::seq` already sent to the window.
static KILL_SWITCH_EMITTED: Mutex<u64> = Mutex::new(0);

/// `kill-switch-blocking` fires when the block starts or ends; the home banner
/// with 恢复网络 only exists while it is on. Every path that changes the
/// session reports here, so a block lifted by connect / disconnect / TUN off
/// is announced as well. Call it while holding the profile session lock: the
/// swap and its sequence number then follow the order of the state changes
/// even across threads (R5).
fn take_kill_switch_change(book: &ProfileBook) -> Option<KillSwitchChange> {
    kill_switch_event_change(&KILL_SWITCH_BLOCKING, book.kill_switch_blocking(), book.kill_switch_block_reason())
        .map(|event| KillSwitchChange { seq: KILL_SWITCH_SEQ.fetch_add(1, Ordering::SeqCst) + 1, event })
}

/// Whether a change numbered `seq` is still the newest one to send; a later
/// transition that went out first makes it stale.
fn kill_switch_emit_due(emitted: &mut u64, seq: u64) -> bool {
    if seq <= *emitted {
        return false;
    }
    *emitted = seq;
    true
}

/// Send a change taken under the session lock, after that lock is released.
fn emit_kill_switch_change(app: &AppHandle, change: Option<KillSwitchChange>) {
    let Some(change) = change else { return };
    let mut emitted = KILL_SWITCH_EMITTED.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if kill_switch_emit_due(&mut emitted, change.seq) {
        let _ = app.emit("kill-switch-blocking", change.event);
    }
}

fn kill_switch_host(engine: Engine) -> takeover::KillSwitchHost {
    if cfg!(target_os = "android") {
        return takeover::KillSwitchHost::Android;
    }
    if cfg!(target_os = "ios") {
        return takeover::KillSwitchHost::Ios;
    }
    if cfg!(target_os = "macos") {
        return if ios_vpn::mac_packet_tunnel() {
            takeover::KillSwitchHost::MacPacketTunnel
        } else {
            takeover::KillSwitchHost::MacSetuid
        };
    }
    #[cfg(target_os = "windows")]
    {
        let _ = engine;
        takeover::KillSwitchHost::Windows {
            service_ready: win_service::status().state == win_service::ServiceState::Running,
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if cfg!(target_os = "linux") {
            takeover::KillSwitchHost::Linux { rust_engine: engine == Engine::Rust }
        } else {
            takeover::KillSwitchHost::Other
        }
    }
}

fn kill_switch_status_of(book: &ProfileBook, host: takeover::KillSwitchHost) -> KillSwitchStatus {
    let support = takeover::kill_switch_support(host);
    KillSwitchStatus {
        enabled: book.kill_switch_settings().0,
        allow_lan: book.kill_switch_settings().1,
        supported: support.is_ok(),
        reason: support.err(),
        needs_tun: takeover::kill_switch_needs_tun(host),
        blocking: book.kill_switch_blocking(),
    }
}

#[tauri::command(async)]
fn kill_switch_status(app: AppHandle) -> KillSwitchStatus {
    let engine = with_profile(&app, |session| session.book.engine());
    let host = kill_switch_host(engine);
    with_profile(&app, |session| kill_switch_status_of(&session.book, host))
}

/// Mirror the device Kill Switch into the platform layers (R5). Android keeps
/// the flag in memory, so this also runs once after every process start.
fn sync_platform_kill_switch(session: &mut ProfileSession) {
    let (enabled, allow_lan) = session.book.kill_switch_settings();
    let device = session.book.tun_device();
    session.tun.set_kill_switch(enabled, allow_lan, device);
    if cfg!(target_os = "android") {
        session.vpn.set_kill_switch(enabled);
    }
}

#[tauri::command(async)]
fn set_kill_switch(app: AppHandle, enabled: bool, allow_lan: Option<bool>) -> Result<ProfileSnapshot, String> {
    let engine = with_profile(&app, |session| session.book.engine());
    let host = kill_switch_host(engine);
    if enabled {
        if let Err(reason) = takeover::kill_switch_support(host) {
            return Err(i18n::tr_args(i18n::Key::KillSwitchUnsupported, &[("reason", reason)]));
        }
    }
    let allow_lan = allow_lan.unwrap_or_else(|| with_profile(&app, |session| session.book.kill_switch_settings().1));
    let snapshot = with_session(&app, |session| {
        let snapshot = {
            let ProfileSession { book, runtime, proxy, tun, vpn } = session;
            book.set_kill_switch(enabled, allow_lan, runtime, proxy, tun, vpn)
        };
        sync_platform_kill_switch(session);
        snapshot
    });
    if matches!(host, takeover::KillSwitchHost::Ios | takeover::KillSwitchHost::MacPacketTunnel) {
        // Applies on the next tunnel start. Turning it off while the tunnel is
        // down (the system may be blocking) also stops that tunnel (R5).
        let _ = ios_vpn::set_kill_switch(enabled, allow_lan);
        if !enabled && !snapshot.connected {
            let _ = ios_vpn::stop_tunnel();
        }
    }
    publish_android(&app);
    Ok(snapshot)
}

/// 恢复网络 (R5): lift the block and disconnect.
#[tauri::command(async)]
fn restore_network(app: AppHandle) -> ProfileSnapshot {
    cancel_active_node_test(&app);
    let snapshot = with_session(&app, |session| {
        checkpoint_traffic_history(&app, session);
        let ProfileSession { book, runtime, proxy, tun, vpn } = session;
        book.restore_network(runtime, proxy, tun, vpn)
    });
    if cfg!(any(target_os = "ios", target_os = "macos"))
        && matches!(kill_switch_host(Engine::Rust), takeover::KillSwitchHost::Ios | takeover::KillSwitchHost::MacPacketTunnel)
    {
        let _ = ios_vpn::stop_tunnel();
    }
    sync_ios_shortcuts_index(&snapshot);
    publish_android(&app);
    snapshot
}

// ---------------------------------------------------------------------------
// Subscription auto test and hidden nodes (R6)
// ---------------------------------------------------------------------------

/// After a successful refresh of the running profile with auto test on, run
/// the regular delay test in the background and fold timeouts into the
/// streaks. A refresh of anything else, or a disconnected kernel, skips it.
fn auto_test_after_refresh(app: &AppHandle, id: &str) {
    if !with_profile(app, |session| session.book.take_auto_test(id)) {
        return;
    }
    let app = app.clone();
    let id = id.to_string();
    std::thread::spawn(move || {
        let mut results: Vec<nodes::NodeDelay> = Vec::new();
        let store = app.state::<ProfileStore>();
        let (mihomo, rust) = engine_paths(&app);
        let events = app.clone();
        let Some(snapshot) = run_background_node_test(
            &store,
            |session| prepare_runtime_paths(session, mihomo, rust),
            |event| {
                results.push(nodes::NodeDelay {
                    name: event.node.clone(),
                    delay_ms: if event.failed { None } else { event.delay },
                });
                let _ = events.emit("node-test", event);
            },
        ) else {
            return;
        };
        if results.is_empty() {
            return;
        }
        drop(snapshot);
        let snapshot = with_profile(&app, |session| {
            session.book.record_auto_test(&id, &results);
            session.book.snapshot()
        });
        let _ = app.emit("profile-changed", snapshot);
    });
}

#[tauri::command(async)]
fn set_profile_auto_options(
    app: AppHandle,
    id: String,
    auto_test: bool,
    auto_hide_timeouts: bool,
    hide_threshold: u8,
) -> ProfileSnapshot {
    let snapshot = with_profile(&app, |session| {
        session.book.set_profile_auto_options(&id, auto_test, auto_hide_timeouts, hide_threshold)
    });
    notify_sync_local_change(&app);
    snapshot
}

#[tauri::command(async)]
fn restore_auto_hidden(app: AppHandle, id: String) -> ProfileSnapshot {
    let snapshot = with_profile(&app, |session| session.book.restore_auto_hidden(&id));
    notify_sync_local_change(&app);
    snapshot
}

#[tauri::command(async)]
fn kernel_rules(app: AppHandle) -> RulesSnapshot {
    with_session_raw(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.rules(runtime)
    })
}

/// Toggles one runtime rule. A failed hot reload restores the previous key set.
#[tauri::command(async)]
fn set_rule_disabled(app: AppHandle, command: RuleToggle) -> Result<RulesSnapshot, String> {
    with_session_raw(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.set_rule_disabled(command, runtime)
    })
}

/// Read-only rule match evaluation (explicit rules + cached local RULE-SET +
/// local GEO databases + optional direct DNS assist, R4).
/// Captures runtime state under a short lock, then fetches live rules and evaluates off-lock.
#[tauri::command]
async fn match_rule(
    app: AppHandle,
    input: diagnostics::RuleMatchInput,
) -> Result<diagnostics::RuleMatchResult, String> {
    let default_geo_dir = kernel_home(&app);
    let (mut ctx, (engine, home), geo_dir) = with_session_raw(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        let ctx = book.rule_match_context(runtime)?;
        let provider = runtime.rule_provider_home();
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        let geo = runtime.packet_geodata_dir().or(default_geo_dir);
        #[cfg(not(any(target_os = "ios", target_os = "macos")))]
        let geo = default_geo_dir;
        Ok::<_, String>((ctx, provider, geo))
    })?;
    if let Some(active) = ios_provider_yaml(&home, engine) {
        ctx.config_yaml = active;
    }
    // Validate input early before making a controller HTTP round-trip.
    diagnostics::parse_rule_target(&input)?;
    tauri::async_runtime::spawn_blocking(move || {
        let kernel_rules = diagnostics::fetch_rules(&ctx.endpoint)?;
        let rows = diagnostics::rule_rows(&ctx.config_rules, &kernel_rules, &ctx.disabled_rules);
        diagnostics::match_rules_with_options(
            &rows,
            &ctx.config_yaml,
            Some(&home),
            geo_dir.as_deref(),
            Some(&ctx.endpoint),
            &input,
            engine,
        )
    })
    .await
    .map_err(|err| err.to_string())?
}

#[tauri::command(async)]
fn kernel_providers(app: AppHandle) -> ProvidersSnapshot {
    with_session_raw(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.providers(runtime)
    })
}

fn controller(app: &AppHandle) -> Result<nodes::ControllerEndpoint, String> {
    with_session_raw(app, |session| ProfileBook::controller_of(&mut session.runtime))
        .ok_or_else(|| "内核没有运行".to_string())
}

const MAX_CONCURRENT_PROVIDER_ACTIONS: usize = 6;
static PROVIDER_ACTION_SLOTS: (Mutex<usize>, std::sync::Condvar) =
    (Mutex::new(0), std::sync::Condvar::new());

struct ProviderActionGuard;

impl ProviderActionGuard {
    fn acquire() -> Self {
        let (lock, cvar) = &PROVIDER_ACTION_SLOTS;
        let mut active = lock.lock().unwrap_or_else(|p| p.into_inner());
        while *active >= MAX_CONCURRENT_PROVIDER_ACTIONS {
            active = cvar.wait(active).unwrap_or_else(|p| p.into_inner());
        }
        *active += 1;
        Self
    }
}

impl Drop for ProviderActionGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &PROVIDER_ACTION_SLOTS;
        let mut active = lock.lock().unwrap_or_else(|p| p.into_inner());
        *active = active.saturating_sub(1);
        cvar.notify_one();
    }
}

/// Provider downloads can take a while, so they run without the profile lock held
/// while bounded by `MAX_CONCURRENT_PROVIDER_ACTIONS` to protect kernel load.
#[tauri::command]
async fn provider_action(app: AppHandle, kind: String, name: String, action: String) -> Result<(), String> {
    let endpoint = controller(&app)?;
    let updates_nodes = kind != "rule";
    tauri::async_runtime::spawn_blocking(move || {
        let _permit = ProviderActionGuard::acquire();
        diagnostics::provider_action(&endpoint, &kind, &name, &action)
    })
    .await
    .map_err(|err| err.to_string())??;
    if updates_nodes {
        with_profile(&app, |session| session.runtime.invalidate_node_catalog());
    }
    Ok(())
}

fn ios_provider_yaml(home: &std::path::Path, engine: Engine) -> Option<String> {
    if !cfg!(target_os = "ios") && !ios_vpn::mac_packet_tunnel() { return None; }
    let name = if engine == Engine::Rust { "config.rust.yaml" } else { "config.yaml" };
    std::fs::read_to_string(home.join(name)).ok()
}

/// Nodes of a proxy provider (live from the kernel) or rules of a rule provider (from its file).
#[tauri::command]
async fn provider_detail(
    app: AppHandle,
    kind: String,
    name: String,
    query: Option<String>,
) -> Result<resources::ProviderDetail, String> {
    if kind == "rule" {
        let (config, (engine, home)) = with_profile(&app, |session| {
            (session.book.effective_config(), session.runtime.rule_provider_home())
        });
        let config = ios_provider_yaml(&home, engine).map(Ok).unwrap_or(config)?;
        return tauri::async_runtime::spawn_blocking(move || {
            resources::rule_detail(&config, &name, Some(&home), query.as_deref().unwrap_or(""), engine)
        })
        .await
        .map_err(|err| err.to_string());
    }
    let endpoint = controller(&app)?;
    tauri::async_runtime::spawn_blocking(move || resources::proxy_detail(&endpoint, &name))
        .await
        .map_err(|err| err.to_string())?
}

/// GEO database files in the kernel home, readable without a running kernel.
#[tauri::command(async)]
fn geo_files(app: AppHandle) -> Vec<resources::GeoFile> {
    let home = kernel_home(&app);
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    let home = with_profile(&app, |session| session.runtime.packet_geodata_dir()).or(home);
    #[cfg(target_os = "android")]
    if let (Some(apk), Some(dir)) = (kernel::android_app_dir("sourceDir"), home.as_deref()) {
        let _ = bundled_geo::seed(&apk, dir);
    }
    resources::geo_files(home.as_deref())
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
fn activate_packet_geo(
    app: &AppHandle,
    updates: &[resources::GeoUpdate],
) -> Result<resources::GeoSync, String> {
    use resources::GeoSync;
    with_profile(app, |session| {
        // Downloads run outside the lock. Stage the current profile once per batch.
        let rows = sync_packet_session(session, false).ok_or("Packet Tunnel 状态不可用")?;
        let yaml = session.book.effective_config()?;
        let mut staging = PacketStaging::new(app).map_err(|error| error.to_string())?;
        staging.set_geo_updates(session.runtime.packet_geodata_dir().as_deref(), updates);
        #[cfg(target_os = "ios")]
        {
            let engine = rows.iter().find(|row| row.connected)
                .map(|row| Engine::parse(&row.engine)).transpose()?.unwrap_or(session.book.engine());
            let prepared = staging.prepare_ios(&yaml, None, Some(engine.as_str()), engine == Engine::Rust)
                .map_err(|error| error.to_string())?;
            let rows = sync_packet_session(session, false).ok_or("Packet Tunnel 状态不可用")?;
            let installed = rows.iter().find(|row| row.installed && row.engine == engine.as_str())
                .ok_or("Packet Tunnel 不可用")?;
            if installed.version.as_deref() != Some(&prepared.version) {
                // A live Rust extension retains its original version until the
                // user reconnects. Do not disconnect it or claim it was reloaded.
                return if installed.connected { Ok(GeoSync::Reconnect) } else { Err("GEO 同步失败".into()) };
            }
            if installed.connected {
                let endpoint = ProfileBook::controller_of(&mut session.runtime).ok_or("内核没有运行")?;
                let rewritten = nodes::rewrite_controller_endpoint(&yaml, &endpoint);
                nodes::put_config(&endpoint, &rewritten)?;
            }
        }
        #[cfg(target_os = "macos")]
        {
            // Keep the existing macOS reconnect/rollback path. Only this locked
            // activation uses the sources selected for this download batch.
            let previous = session.runtime.packet_staging.replace(Ok(staging));
            let applied = if rows.iter().any(|row| row.connected && row.engine == "rust") {
                session.runtime.reload_config(&yaml)
            } else {
                session.runtime.select_packet_profile(&yaml)
            };
            session.runtime.packet_staging = previous;
            applied?;
            session.runtime.refresh_mac_tunnel()?;
        }
        session.runtime.packet_geodata_dir().ok_or("Packet Tunnel 资源目录不可用")?;
        Ok(GeoSync::Synced)
    })
}

#[tauri::command]
async fn upgrade_geo(
    app: AppHandle,
    keys: Vec<String>,
    jsdelivr_once: bool,
    progress: tauri::ipc::Channel<resources::GeoUpdate>,
) -> Result<resources::GeoBatch, String> {
    static GEO_UPDATE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    tauri::async_runtime::spawn_blocking(move || {
        // Also prevent overlapping requests across view remounts.
        let _guard = GEO_UPDATE.try_lock().map_err(|_| "GEO 更新正在进行")?;
        let home = kernel_home(&app).ok_or("GEO 数据目录不可用")?;
        let (urls, local_proxy, _, _) = with_profile(&app, |session| {
            session.book.geo_download_context(&mut session.runtime)
        });
        let mut batch = resources::download_geo_files(
            &home,
            &urls,
            &keys,
            jsdelivr_once,
            local_proxy.as_deref(),
            |mut update| {
                if cfg!(target_os = "ios") || ios_vpn::mac_packet_tunnel() {
                    update.show_packet_file(&geo_files(app.clone()), resources::GeoSync::Pending);
                }
                let _ = progress.send(update);
            },
        )?;
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        if cfg!(target_os = "ios") || ios_vpn::mac_packet_tunnel() {
            batch.finish_packet(|updates| activate_packet_geo(&app, updates), || geo_files(app.clone()));
            return Ok(batch);
        }
        if batch.results.iter().all(|item| item.error.is_some()) {
            return Ok(batch);
        }
        let (_, _, controller, effective_yaml) = with_profile(&app, |session| {
            session.book.geo_download_context(&mut session.runtime)
        });
        if let (Some(endpoint), Some(yaml)) = (controller, effective_yaml) {
            let rewritten = nodes::rewrite_controller_endpoint(&yaml, &endpoint);
            batch.activation_failed = nodes::put_config(&endpoint, &rewritten).is_err();
        }
        Ok(batch)
    })
    .await
    .map_err(|_| "GEO 下载线程异常终止".to_string())?
}

#[tauri::command(async)]
fn open_uwp_tool() -> Result<(), String> {
    takeover::open_uwp_loopback_tool()
}

#[tauri::command(async)]
fn list_uwp_apps() -> Result<Vec<takeover::UwpApp>, String> {
    takeover::list_uwp_apps()
}

#[tauri::command(async)]
fn save_uwp_exemptions(family_names: Vec<String>) -> Result<Vec<takeover::UwpApp>, String> {
    takeover::save_uwp_exemptions(family_names)
}

fn active_kernel_path(app: &AppHandle) -> Option<std::path::PathBuf> {
    let (mihomo, rust) = engine_paths(app);
    let selected = with_profile(app, |session| session.book.engine());
    match selected {
        Engine::Rust => rust.or(mihomo),
        Engine::Mihomo => mihomo.or(rust),
    }
}

#[tauri::command(async)]
fn linux_tun_status(app: AppHandle) -> takeover::LinuxTunStatus {
    let path = active_kernel_path(&app);
    takeover::linux_tun_status(path.as_deref())
}

#[tauri::command(async)]
fn authorize_linux_tun(app: AppHandle) -> Result<takeover::LinuxTunStatus, String> {
    let Some(path) = active_kernel_path(&app) else {
        return Err("还没有可用内核，请先等待内核准备完成".to_string());
    };
    takeover::authorize_linux_tun(&path)
}

/// 重启内核 (R35): Billow stops and respawns the process; mihomo's `/restart` is not used.
#[tauri::command(async)]
fn restart_kernel(app: AppHandle) -> Result<ProfileSnapshot, String> {
    cancel_active_node_test(&app);
    let result = with_session_raw(&app, |session| {
        checkpoint_traffic_history(&app, session);
        let ProfileSession {
            book,
            runtime,
            proxy,
            tun,
            vpn,
        } = session;
        book.restart_kernel(runtime, proxy, tun, vpn)
    });
    publish_android(&app);
    result
}

/// 回收内存 (R35): `PUT /debug/gc`, sent without holding the session lock.
#[tauri::command(async)]
fn kernel_gc(app: AppHandle) -> Result<(), String> {
    let endpoint = with_session_raw(&app, |session| ProfileBook::controller_of(&mut session.runtime));
    diagnostics::kernel_gc(endpoint.as_ref())
}

#[tauri::command(async)]
fn flush_cache(app: AppHandle, which: String, profile_id: Option<String>) -> ProfileSnapshot {
    with_session(&app, |session| {
        let ProfileSession { book, runtime, .. } = session;
        book.flush_cache(&which, profile_id.as_deref(), runtime)
    })
}

#[tauri::command(async)]
fn clear_logs(app: AppHandle) -> ProfileSnapshot {
    with_profile(&app, |session| session.book.clear_logs())
}

/// Writes the visible log text to Downloads (desktop) or the app's external
/// documents directory (Android). A write failure leaves the log buffer alone.
#[tauri::command(async)]
fn export_logs(app: AppHandle, content: String) -> Result<String, String> {
    let directory = export_directory(&app)?;
    diagnostics::export_logs(&directory, &content, diagnostics::now_ms())
        .map(|path| path.display().to_string())
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn export_directory(app: &AppHandle) -> Result<std::path::PathBuf, String> {
    app.path()
        .document_dir()
        .map_err(|_| "日志没有导出".to_string())
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn export_directory(app: &AppHandle) -> Result<std::path::PathBuf, String> {
    app.path()
        .download_dir()
        .or_else(|_| app.path().app_data_dir())
        .map_err(|_| "日志没有导出".to_string())
}

#[tauri::command(async)]
fn clear_notice(app: AppHandle) -> ProfileSnapshot {
    with_profile(&app, |session| session.book.clear_notice())
}

#[tauri::command(async)]
fn refresh_kernel(app: AppHandle) -> KernelStatus {
    let running = with_profile(&app, |session| session.runtime.running_kernel_path());
    let store = app.state::<KernelStore>();
    let mut manager = lock_kernel(&store.manager);
    manager.protect_running_path(running);
    let channel = manager.channel();
    manager.sync(channel, &GithubReleaseClient::new())
}

// ─────────────────────── 备份与恢复 (R38) ───────────────────────

fn backup_platform() -> String {
    takeover::ClientPlatform::current().as_str().to_string()
}

/// Build the live state as a backup document.
fn current_backup(app: &AppHandle) -> Result<backup::BackupFile, String> {
    let profiles = with_profile(app, |session| session.book.backup_state());
    let shell = {
        let store = app.state::<Store>();
        lock(&store.state).clone()
    };
    Ok(backup::compose(
        profiles,
        &shell,
        &app.package_info().version.to_string(),
        &backup_platform(),
        &backup::device_name(),
        diagnostics::now_ms(),
    ))
}

fn backup_directory(app: &AppHandle) -> Result<std::path::PathBuf, String> {
    export_directory(app).map_err(|_| i18n::tr(i18n::Key::BackupExportFailed).to_string())
}

/// Write a backup with profiles, 覆写, age keys, kernel settings and app
/// settings. WebDAV credentials, window size, traffic history and kernel/GEO
/// files are deliberately left out.
#[tauri::command(async)]
fn export_backup(app: AppHandle, passphrase: Option<String>) -> Result<String, String> {
    let directory = backup_directory(&app)?;
    let file = current_backup(&app)?;
    backup::export_with_passphrase(
        &directory,
        &file,
        diagnostics::now_ms(),
        passphrase.as_deref(),
    )
    .map(|path| path.display().to_string())
}

/// Inspect a local backup text without restoring anything; returns outer
/// metadata for encrypted v2 backups when no passphrase is supplied (R9).
#[tauri::command(async)]
fn inspect_backup_text(
    text: String,
    passphrase: Option<String>,
) -> Result<backup::BackupDetail, String> {
    backup::describe_with_passphrase("local", &text, passphrase.as_deref())
}

/// Computes a sanitized category-level diff between the current local state and
/// a local backup file without modifying any state (R7).
#[tauri::command(async)]
fn diff_backup_text(
    app: AppHandle,
    text: String,
    passphrase: Option<String>,
) -> Result<backup::BackupDiffSummary, String> {
    let incoming = backup::parse_with_passphrase(&text, passphrase.as_deref())?;
    let local = current_backup(&app)?;
    Ok(backup::diff_backups(&local, &incoming))
}

/// Downloads a remote WebDAV backup and computes a sanitized category-level
/// diff against the current local state without modifying any state (R7).
#[tauri::command(async)]
fn diff_remote_backup(
    app: AppHandle,
    name: String,
    passphrase: Option<String>,
) -> Result<backup::BackupDiffSummary, String> {
    let text = backup::download(&webdav_account(&app), &name)?;
    diff_backup_text(app, text, passphrase)
}

/// Restore a whole backup or selected categories (R38, R39, R43, R7, R9).
/// Always captures a local protection snapshot before applying changes.
#[tauri::command(async)]
fn restore_backup_text(
    app: AppHandle,
    text: String,
    passphrase: Option<String>,
    categories: Option<Vec<backup::BackupCategory>>,
    profile_conflict: Option<backup::ProfileNameConflictPolicy>,
) -> Result<ProfileSnapshot, String> {
    let incoming = backup::parse_with_passphrase(&text, passphrase.as_deref())?;
    let shell_before = {
        let store = app.state::<Store>();
        lock(&store.state).clone()
    };
    let profiles_before = with_profile(&app, |session| session.book.backup_state());
    let file = match categories {
        Some(cats) => {
            if cats.is_empty() {
                return Err(i18n::tr_args(
                    i18n::Key::BackupRestoreFailed,
                    &[("reason", i18n::tr(i18n::Key::BackupRestoreNoCategory))],
                ));
            }
            let local_backup = current_backup(&app)?;
            backup::apply_selected_categories(
                &local_backup,
                &incoming,
                &cats,
                profile_conflict.unwrap_or_default(),
            )
        }
        None => {
            let mut full = incoming;
            backup::merge_platform(&mut full, &backup_platform(), &profiles_before, &shell_before);
            full
        }
    };
    let shell_after = file.shell.apply(&shell_before);

    // R7: always capture a local protection snapshot before applying any backup restore.
    with_profile(&app, |session| {
        let _ = session.book.capture_pre_restore_snapshot();
    });

    let (mihomo, rust) = engine_paths(&app);
    let client = subscription_client(&app);
    cancel_active_node_test(&app);
    let outcome = {
        let store = app.state::<ProfileStore>();
        let mut session = lock_profiles(&store.session);
        prepare_runtime_paths(&mut session, mihomo, rust);
        let ProfileSession {
            book,
            runtime,
            proxy,
            tun,
            vpn,
        } = &mut *session;
        match book.restore_backup(file.profiles, &client, runtime) {
            Ok(snapshot) => {
                // Restored settings can defer a takeover release or move the
                // listener port; follow the new state instead of the old one.
                book.apply_release(proxy, tun, vpn);
                book.reconcile_system_proxy(proxy);
                Ok(snapshot)
            }
            Err(reason) => Err(reason),
        }
    };
    let restored = match outcome {
        Ok(snapshot) => snapshot,
        Err(reason) => {
            return Err(i18n::tr_args(i18n::Key::BackupRestoreFailed, &[("reason", &reason)]))
        }
    };

    let path = shell_path(&app)?;
    if let Err(error) = write_shell_state(&path, &shell_after) {
        // The profile half is already written, so undo it too.
        let _ = with_profile(&app, |session| {
            let ProfileSession { book, runtime, proxy, .. } = session;
            let undone = book.restore_backup(profiles_before, &client, runtime);
            book.reconcile_system_proxy(proxy);
            undone
        });
        return Err(i18n::tr_args(i18n::Key::BackupRestoreFailed, &[("reason", &error)]));
    }
    {
        let store = app.state::<Store>();
        let mut state = lock(&store.state);
        *state = shell_after.clone();
        if let Some(traffic) = app.try_state::<TrafficStore>() {
            traffic.set_enabled(state.traffic_history);
        }
        #[cfg(desktop)]
        {
            TRAFFIC_HISTORY_ENABLED.store(state.traffic_history, Ordering::Relaxed);
            SHOW_TRAY_SPEED.store(state.show_tray_speed, Ordering::Relaxed);
        }
    }
    apply_feature_flags(&app);
    #[cfg(desktop)]
    sync_desktop_controller_metrics(&app);
    // Restored bindings have to work at once instead of waiting for the next
    // launch, and the recorder mirrors the restored switch immediately. The file
    // carries the switch only, never traffic history rows (R39, R43).
    //
    // Bindings this session still holds that the file no longer contains are
    // dropped first, so a restore never leaves an invisible old shortcut or
    // blocks the restored combination with its own previous one.
    #[cfg(desktop)]
    {
        use tauri_plugin_global_shortcut::GlobalShortcutExt;
        for (action, combo) in &shell_before.hotkeys {
            if shell_after.hotkeys.get(action) != Some(combo) {
                let _ = app.global_shortcut().unregister(combo.as_str());
            }
        }
    }
    hotkeys::prepare(&app);
    i18n::apply_preference(&shell_after.language);
    apply_native_theme(&app, &shell_after.theme);
    apply_native_palette(&app, &shell_after.palette, &shell_after.theme);
    #[cfg(target_os = "android")]
    if shell_after.wifi_scene.enabled != shell_before.wifi_scene.enabled {
        if shell_after.wifi_scene.enabled {
            wifi_scene::start_android_monitor();
        } else {
            wifi_scene::stop_android_monitor();
        }
    }
    if let Some(wifi_store) = app.try_state::<WifiSceneStore>() {
        let (connected, mode) = current_connection_and_mode(&app);
        let (effect, status) = {
            let mut rt = lock_mutex(&wifi_store.runtime);
            let effect = rt
                .machine
                .update_settings(shell_after.wifi_scene.clone(), connected, &mode);
            (effect, rt.machine.status())
        };
        apply_wifi_scene_effect(&app, effect);
        let _ = app.emit("wifi-scene-changed", status);
    }
    #[cfg(target_os = "ios")]
    if !shell_after.wifi_scene.enabled
        || shell_after.wifi_scene.trusted_ssids.is_empty()
        || ios_vpn::engine_states()
            .ok()
            .is_some_and(|rows| rows.iter().any(|row| row.connected))
    {
        let _ = wifi_scene::sync_ios_on_demand(&shell_after.wifi_scene, None);
    }
    refresh_tray(&app, &restored);
    sync_ios_shortcuts_index(&restored);
    notify_sync_local_change(&app);
    Ok(restored)
}

#[derive(serde::Serialize)]
struct WebdavInfo {
    url: String,
    username: String,
    password: String,
    /// The `<server>/billow/` folder backups go to; `None` while the address
    /// is empty or unusable.
    folder: Option<String>,
    /// A connection test succeeded in this session; any change resets it.
    available: bool,
}

fn webdav_info(app: &AppHandle) -> WebdavInfo {
    let store = app.state::<Store>();
    let state = lock(&store.state);
    WebdavInfo {
        folder: backup::WebDavAccount::from_state(&state).directory().ok(),
        url: state.webdav_url.clone(),
        username: state.webdav_user.clone(),
        password: state.webdav_password.clone(),
        available: store.webdav_ok.load(Ordering::SeqCst),
    }
}

fn webdav_account(app: &AppHandle) -> backup::WebDavAccount {
    let store = app.state::<Store>();
    backup::WebDavAccount::from_state(&lock(&store.state))
}

#[tauri::command]
fn webdav_settings(app: AppHandle) -> WebdavInfo {
    webdav_info(&app)
}

/// Save the WebDAV account. Changing it makes a previous test result stale;
/// saving the same values again (as the button flows do) keeps it.
#[tauri::command(async)]
fn set_webdav_settings(
    app: AppHandle,
    url: String,
    username: String,
    password: String,
) -> WebdavInfo {
    let changed = {
        let store = app.state::<Store>();
        let mut state = lock(&store.state);
        let changed = state.webdav_url != url
            || state.webdav_user != username
            || state.webdav_password != password;
        state.webdav_url = url;
        state.webdav_user = username;
        state.webdav_password = password;
        persist(&app, &state);
        changed
    };
    if changed {
        app.state::<Store>().webdav_ok.store(false, Ordering::SeqCst);
        if let Some(sync_store) = app.try_state::<SyncStore>() {
            sync_store.reset_backoff();
            if webdav_auto_sync_is_enabled(&app) {
                sync_store.request_check();
            } else {
                sync_store.wake_worker();
            }
        }
    }
    webdav_info(&app)
}

/// Forget the WebDAV account on this device. Cloud files are left untouched.
#[tauri::command(async)]
fn clear_webdav_settings(app: AppHandle) -> WebdavInfo {
    {
        let store = app.state::<Store>();
        let mut state = lock(&store.state);
        state.webdav_url.clear();
        state.webdav_user.clear();
        state.webdav_password.clear();
        state.webdav_auto_sync = false;
        persist(&app, &state);
    }
    app.state::<Store>().webdav_ok.store(false, Ordering::SeqCst);
    if let Some(sync_store) = app.try_state::<SyncStore>() {
        sync_store.wake_worker();
    }
    let _ = app.emit("sync-state-changed", sync_status_snapshot(&app));
    webdav_info(&app)
}

#[derive(serde::Serialize)]
struct WebdavTest {
    available: bool,
    error: Option<String>,
}

/// "Test connection": create the folder when needed, then read it. Only a
/// success marks WebDAV as usable.
#[tauri::command(async)]
fn test_webdav(app: AppHandle) -> WebdavTest {
    let result = backup::test_connection(&webdav_account(&app));
    let available = result.is_ok();
    app.state::<Store>().webdav_ok.store(available, Ordering::SeqCst);
    if available {
        if let Some(sync_store) = app.try_state::<SyncStore>() {
            sync_store.reset_backoff();
            if webdav_auto_sync_is_enabled(&app) {
                sync_store.request_check();
            } else {
                sync_store.wake_worker();
            }
        }
    }
    WebdavTest {
        available,
        error: result.err(),
    }
}

/// Upload the current state. Only a user action starts an upload; nothing is
/// uploaded automatically (R45, R9).
#[tauri::command(async)]
fn upload_backup(app: AppHandle, passphrase: Option<String>) -> Result<String, String> {
    if !app.state::<Store>().webdav_ok.load(Ordering::SeqCst) {
        return Err(i18n::tr(i18n::Key::WebdavNotTested).to_string());
    }
    let file = current_backup(&app)?;
    let encrypted = passphrase.as_deref().is_some_and(|secret| !secret.is_empty());
    let text = backup::to_text_with_passphrase(&file, passphrase.as_deref())?;
    backup::upload_with_encryption(&webdav_account(&app), &text, diagnostics::now_ms(), encrypted)
}

#[tauri::command(async)]
fn list_remote_backups(app: AppHandle) -> Result<Vec<backup::RemoteBackup>, String> {
    backup::list(&webdav_account(&app))
}

/// Read what a cloud backup holds without restoring it.
#[tauri::command(async)]
fn inspect_remote_backup(
    app: AppHandle,
    name: String,
    passphrase: Option<String>,
) -> Result<backup::BackupDetail, String> {
    backup::inspect_with_passphrase(&webdav_account(&app), &name, passphrase.as_deref())
}

/// Delete one cloud backup; only ever started by the user (R45).
#[tauri::command(async)]
fn delete_remote_backup(app: AppHandle, name: String) -> Result<(), String> {
    backup::delete(&webdav_account(&app), &name)
}

/// Delete every Billow backup in the cloud folder; returns how many went.
#[tauri::command(async)]
fn delete_all_remote_backups(app: AppHandle) -> Result<usize, String> {
    backup::delete_all(&webdav_account(&app))
}

#[tauri::command(async)]
fn restore_remote_backup(
    app: AppHandle,
    name: String,
    passphrase: Option<String>,
    categories: Option<Vec<backup::BackupCategory>>,
    profile_conflict: Option<backup::ProfileNameConflictPolicy>,
) -> Result<ProfileSnapshot, String> {
    let text = backup::download(&webdav_account(&app), &name)?;
    restore_backup_text(app, text, passphrase, categories, profile_conflict)
}

#[tauri::command(async)]
fn open_data_dir(app: AppHandle) -> Result<String, String> {
    let dir = app
        .path()
        .app_config_dir()
        .map_err(|err| err.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|err| err.to_string())?;
    #[cfg(desktop)]
    {
        use tauri_plugin_opener::OpenerExt;
        app.opener()
            .open_path(dir.to_string_lossy().as_ref(), None::<&str>)
            .map_err(|err| err.to_string())?;
    }
    Ok(dir.display().to_string())
}

// ─────────────────────── Windows 后台服务模式 (R4) ───────────────────────

#[tauri::command(async)]
fn win_service_status() -> win_service::WinServiceStatus {
    win_service::status()
}

#[tauri::command]
async fn install_win_service(app: AppHandle) -> Result<win_service::WinServiceStatus, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let ctx = win_service_install_context(&app)?;
        win_service::install_with_context(&ctx)
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn repair_win_service(app: AppHandle) -> Result<win_service::WinServiceStatus, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let ctx = win_service_install_context(&app)?;
        win_service::repair_with_context(&ctx)
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn restart_win_service() -> Result<win_service::WinServiceStatus, String> {
    tauri::async_runtime::spawn_blocking(win_service::restart)
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn uninstall_win_service() -> Result<win_service::WinServiceStatus, String> {
    tauri::async_runtime::spawn_blocking(win_service::uninstall)
        .await
        .map_err(|error| error.to_string())?
}

// ─────────────────────── Wi-Fi / SSID 场景自动化 (R5) ───────────────────────

#[tauri::command(async)]
fn wifi_scene_status(app: AppHandle) -> wifi_scene::WifiSceneStatus {
    wifi_scene_status_snapshot(&app)
}

#[tauri::command(async)]
fn set_wifi_scene_settings(
    app: AppHandle,
    settings: shell::WifiSceneSettings,
) -> Result<wifi_scene::WifiSceneStatus, String> {
    update_wifi_scene_settings(&app, settings)
}

#[tauri::command(async)]
fn request_wifi_scene_permission(
    app: AppHandle,
    open_settings: Option<bool>,
) -> Result<wifi_scene::WifiSceneStatus, String> {
    let force_settings = open_settings.unwrap_or(false);
    #[cfg(target_os = "android")]
    {
        if force_settings || !wifi_scene::android_request_permission() {
            let _ = wifi_scene::android_open_settings();
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = force_settings;
        use tauri_plugin_opener::OpenerExt;
        let _ = app.opener().open_url(
            "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices",
            None::<&str>,
        );
    }
    #[cfg(not(any(target_os = "android", target_os = "macos")))]
    let _ = force_settings;
    Ok(wifi_scene_status_snapshot(&app))
}

// ─────────────────────── WebDAV 双向自动云同步 (R6) ───────────────────────

#[tauri::command(async)]
fn webdav_sync_status(app: AppHandle) -> sync::SyncStatus {
    sync_status_snapshot(&app)
}

#[tauri::command(async)]
fn set_webdav_sync_settings(
    app: AppHandle,
    enabled: bool,
    interval_mins: u32,
    max_remote: u32,
    encrypted: bool,
) -> Result<sync::SyncStatus, String> {
    if enabled && encrypted {
        let store_status = secret_store::status();
        if !store_status.available {
            return Err(store_status
                .reason
                .unwrap_or_else(|| i18n::tr(i18n::Key::SecretStoreUnavailable).to_string()));
        }
    }
    let resolved_interval = shell::resolve_sync_interval_mins(interval_mins);
    let resolved_max = shell::resolve_sync_max_remote(max_remote);
    let (became_enabled, settings_changed) = {
        let store = app.state::<Store>();
        let mut state = lock(&store.state);
        let was_enabled = state.webdav_auto_sync;
        let changed = state.webdav_auto_sync != enabled
            || state.webdav_sync_interval_mins != resolved_interval
            || state.webdav_sync_max_remote != resolved_max
            || state.webdav_sync_encrypted != encrypted;
        state.webdav_auto_sync = enabled;
        state.webdav_sync_interval_mins = resolved_interval;
        state.webdav_sync_max_remote = resolved_max;
        state.webdav_sync_encrypted = encrypted;
        persist(&app, &state);
        (enabled && !was_enabled, changed)
    };
    if let Some(sync_store) = app.try_state::<SyncStore>() {
        if enabled {
            sync_store.reset_backoff();
        }
        if became_enabled || (enabled && settings_changed) {
            sync_store.request_check();
        } else {
            sync_store.wake_worker();
        }
    }
    let status = sync_status_snapshot(&app);
    let _ = app.emit("sync-state-changed", &status);
    Ok(status)
}

#[tauri::command(async)]
fn set_webdav_sync_passphrase(
    app: AppHandle,
    passphrase: String,
) -> Result<sync::SyncStatus, String> {
    if passphrase.is_empty() {
        secret_store::delete(secret_store::WEBDAV_SYNC_PASSPHRASE_KEY)
            .map_err(|err| err.to_string())?;
    } else {
        secret_store::set(secret_store::WEBDAV_SYNC_PASSPHRASE_KEY, &passphrase)
            .map_err(|err| err.to_string())?;
    }
    if let Some(sync_store) = app.try_state::<SyncStore>() {
        sync_store.reset_backoff();
        if webdav_auto_sync_is_enabled(&app) {
            sync_store.request_check();
        } else {
            sync_store.wake_worker();
        }
    }
    let status = sync_status_snapshot(&app);
    let _ = app.emit("sync-state-changed", &status);
    Ok(status)
}

#[tauri::command(async)]
fn clear_webdav_sync_passphrase(app: AppHandle) -> Result<sync::SyncStatus, String> {
    secret_store::delete(secret_store::WEBDAV_SYNC_PASSPHRASE_KEY)
        .map_err(|err| err.to_string())?;
    let status = sync_status_snapshot(&app);
    let _ = app.emit("sync-state-changed", &status);
    Ok(status)
}

#[tauri::command]
async fn trigger_webdav_sync(
    app: AppHandle,
    passphrase: Option<String>,
) -> Result<sync::SyncStatus, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let (status, _) = run_webdav_sync_once(&app, true, passphrase)?;
        Ok(status)
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn resolve_webdav_sync_conflict(
    app: AppHandle,
    resolution: sync::ConflictResolution,
    passphrase: Option<String>,
) -> Result<sync::SyncStatus, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let status = resolve_webdav_sync_conflict_inner(&app, resolution, passphrase)?;
        if let Some(sync_store) = app.try_state::<SyncStore>() {
            sync_store.wake_worker();
        }
        Ok(status)
    })
    .await
    .map_err(|error| error.to_string())?
}

#[derive(serde::Serialize)]
struct AppInfo {
    version: String,
    edition: Option<engine::Engine>,
    platform: String,
    autostart: Option<bool>,
    close_to_tray: bool,
    silent_start: bool,
    /// Desktop only; hidden while "stay in tray" is off (R44).
    release_ui_on_close: bool,
    /// Query the exit IP automatically; off by default (R40).
    auto_exit_ip: bool,
    /// Keep a traffic history; off by default (R43).
    traffic_history: bool,
    /// macOS menu bar live speed display; off by default (R3).
    show_tray_speed: bool,
    /// ipapi.is purity details on the exit IP card; off by default (R3).
    exit_ip_details: bool,
    /// Static insecure node marks; off by default (R4).
    insecure_node_marks: bool,
    /// Per-app / per-domain traffic insights; off by default (R7).
    traffic_insights: bool,
    /// Home "today" usage card; off by default (R7).
    home_today_usage: bool,
    data_dir: Option<String>,
}

#[tauri::command]
fn app_info(app: AppHandle) -> AppInfo {
    let (
        close_to_tray,
        silent_start,
        release_ui_on_close,
        auto_exit_ip,
        traffic_history,
        show_tray_speed,
        (exit_ip_details, insecure_node_marks, traffic_insights, home_today_usage),
    ) = {
        let store = app.state::<Store>();
        let state = lock(&store.state);
        (
            state.close_to_tray,
            state.silent_start,
            state.release_ui_on_close,
            state.auto_exit_ip,
            state.traffic_history,
            state.show_tray_speed,
            (state.exit_ip_details, state.insecure_node_marks, state.traffic_insights, state.home_today_usage),
        )
    };
    AppInfo {
        version: app.package_info().version.to_string(),
        edition: engine::Engine::packaged(),
        platform: std::env::consts::OS.to_string(),
        autostart: autostart_enabled(&app),
        close_to_tray,
        silent_start,
        release_ui_on_close,
        auto_exit_ip,
        traffic_history,
        show_tray_speed,
        exit_ip_details,
        insecure_node_marks,
        traffic_insights,
        home_today_usage,
        data_dir: app
            .path()
            .app_config_dir()
            .ok()
            .map(|path| path.display().to_string()),
    }
}

#[cfg(desktop)]
fn autostart_enabled(app: &AppHandle) -> Option<bool> {
    use tauri_plugin_autostart::ManagerExt;
    #[cfg(target_os = "macos")]
    if ios_vpn::mac_packet_tunnel() {
        return ios_vpn::mac_login_item("loginItemStatus").ok();
    }
    app.autolaunch().is_enabled().ok()
}

#[cfg(not(desktop))]
fn autostart_enabled(_app: &AppHandle) -> Option<bool> {
    None
}

#[tauri::command]
fn set_autostart(app: AppHandle, enabled: bool) -> Result<AppInfo, String> {
    #[cfg(desktop)]
    {
        use tauri_plugin_autostart::ManagerExt;
        let manager = app.autolaunch();
        #[cfg(target_os = "macos")]
        if ios_vpn::mac_packet_tunnel() {
            // Retire the container-local LaunchAgent once its intent is migrated.
            if !enabled && manager.is_enabled().unwrap_or(false) {
                manager.disable().map_err(|error| error.to_string())?;
            }
            let command = if enabled { "enableLoginItem" } else { "disableLoginItem" };
            ios_vpn::mac_login_item(command).map_err(|error| error.to_string())?;
            if enabled && manager.is_enabled().unwrap_or(false) {
                manager.disable().map_err(|error| error.to_string())?;
            }
            return Ok(app_info(app));
        }
        let result = if enabled {
            manager.enable()
        } else {
            manager.disable()
        };
        result.map_err(|error| error.to_string())?;
    }
    #[cfg(not(desktop))]
    let _ = enabled;
    let info = app_info(app);
    #[cfg(desktop)]
    if info.autostart != Some(enabled) {
        return Err("系统没有应用开机自启设置".to_string());
    }
    Ok(info)
}

#[tauri::command]
fn set_app_behavior(
    app: AppHandle,
    close_to_tray: bool,
    silent_start: bool,
    release_ui_on_close: bool,
    show_tray_speed: Option<bool>,
) -> AppInfo {
    let speed_changed = {
        let store = app.state::<Store>();
        let mut state = lock(&store.state);
        state.close_to_tray = close_to_tray;
        state.silent_start = silent_start;
        state.release_ui_on_close = release_ui_on_close;
        let speed_changed = if let Some(enabled) = show_tray_speed {
            let changed = state.show_tray_speed != enabled;
            state.show_tray_speed = enabled;
            #[cfg(desktop)]
            SHOW_TRAY_SPEED.store(enabled, Ordering::Relaxed);
            changed
        } else {
            false
        };
        persist(&app, &state);
        speed_changed
    };
    #[cfg(desktop)]
    if speed_changed {
        sync_desktop_controller_metrics(&app);
        #[cfg(target_os = "macos")]
        if !SHOW_TRAY_SPEED.load(Ordering::Relaxed) {
            clear_macos_tray_title(&app);
        }
    }
    #[cfg(not(desktop))]
    let _ = speed_changed;
    notify_sync_local_change(&app);
    app_info(app)
}

/// Turns the optional automatic exit IP query on or off (R40). Off by default;
/// the frontend is the only caller, and nothing runs in the background.
#[tauri::command]
fn set_exit_ip_auto(app: AppHandle, enabled: bool) -> AppInfo {
    let changed = {
        let store = app.state::<Store>();
        let mut state = lock(&store.state);
        if state.auto_exit_ip != enabled {
            state.auto_exit_ip = enabled;
            persist(&app, &state);
            true
        } else {
            false
        }
    };
    if changed {
        notify_sync_local_change(&app);
    }
    app_info(app)
}

/// Store one optional-feature switch (R3, R4, R7); returns whether it changed.
fn set_shell_flag(app: &AppHandle, pick: fn(&mut ShellState) -> &mut bool, enabled: bool) -> bool {
    let store = app.state::<Store>();
    let mut state = lock(&store.state);
    let flag = pick(&mut state);
    if *flag == enabled {
        return false;
    }
    *flag = enabled;
    persist(app, &state);
    true
}

/// Push the stored optional-feature switches into the stores that act on them
/// (insecure marks in the node view, insights in the recorder). Called at
/// launch and after a restore or sync replaced the shell state.
fn apply_feature_flags(app: &AppHandle) {
    let (insecure, insights) = {
        let store = app.state::<Store>();
        let state = lock(&store.state);
        (state.insecure_node_marks, state.traffic_insights)
    };
    if let Some(store) = app.try_state::<ProfileStore>() {
        lock_profiles(&store.session).book.set_insecure_marks(insecure);
    }
    if let Some(traffic) = app.try_state::<TrafficStore>() {
        traffic.lock().history.set_insights_enabled(insights);
    }
}

#[tauri::command(async)]
fn set_exit_ip_details(app: AppHandle, enabled: bool) -> AppInfo {
    if set_shell_flag(&app, |state| &mut state.exit_ip_details, enabled) {
        notify_sync_local_change(&app);
    }
    app_info(app)
}

#[tauri::command(async)]
fn set_insecure_node_marks(app: AppHandle, enabled: bool) -> AppInfo {
    if set_shell_flag(&app, |state| &mut state.insecure_node_marks, enabled) {
        apply_feature_flags(&app);
        notify_sync_local_change(&app);
    }
    app_info(app)
}

#[tauri::command(async)]
fn set_traffic_insights(app: AppHandle, enabled: bool) -> AppInfo {
    if set_shell_flag(&app, |state| &mut state.traffic_insights, enabled) {
        apply_feature_flags(&app);
        notify_sync_local_change(&app);
    }
    app_info(app)
}

#[tauri::command(async)]
fn set_home_today_usage(app: AppHandle, enabled: bool) -> AppInfo {
    if set_shell_flag(&app, |state| &mut state.home_today_usage, enabled) {
        notify_sync_local_change(&app);
    }
    app_info(app)
}

/// Per-app / per-domain rows for the selected range (R7).
#[tauri::command(async)]
fn traffic_insights(
    app: AppHandle,
    range: String,
    from: Option<String>,
    to: Option<String>,
) -> traffic_insights::InsightsView {
    let today = traffic_history::today();
    let (start, end) = traffic_history::range_bounds(&range, from.as_deref(), to.as_deref(), &today);
    let store = app.state::<TrafficStore>();
    let mut state = store.lock();
    state.history.insights(&start, &end)
}

/// "清除洞察数据": the links go too, the history rows stay (R7).
#[tauri::command(async)]
fn clear_traffic_insights(app: AppHandle) {
    let store = app.state::<TrafficStore>();
    store.lock().history.clear_insights();
}

/// Rows for the selected range. The dialog groups them by profile, group or node;
/// the daily bars use the same rows so the totals always agree.
#[tauri::command(async)]
fn traffic_history(
    app: AppHandle,
    range: String,
    from: Option<String>,
    to: Option<String>,
) -> traffic_history::TrafficHistoryView {
    let today = traffic_history::today();
    let store = app.state::<TrafficStore>();
    let mut state = store.lock();
    state.history.view(&range, from.as_deref(), to.as_deref(), &today)
}

/// One app, domain or node with its daily trend and related rows.
#[tauri::command(async)]
fn traffic_detail(
    app: AppHandle,
    kind: traffic_links::LinkKind,
    name: String,
    from: Option<String>,
    to: Option<String>,
) -> traffic_links::TrafficDetailView {
    let today = traffic_history::today();
    let store = app.state::<TrafficStore>();
    let mut state = store.lock();
    state.history.detail(kind, &name, from.as_deref(), to.as_deref(), &today)
}

/// Turn recording on or off (R43). Off keeps the recorded rows on disk.
#[tauri::command(async)]
fn set_traffic_history(app: AppHandle, enabled: bool) -> AppInfo {
    let changed = {
        let store = app.state::<Store>();
        let mut state = lock(&store.state);
        if state.traffic_history != enabled {
            state.traffic_history = enabled;
            persist(&app, &state);
            app.state::<TrafficStore>().set_enabled(enabled);
            #[cfg(desktop)]
            TRAFFIC_HISTORY_ENABLED.store(enabled, Ordering::Relaxed);
            true
        } else {
            false
        }
    };
    #[cfg(desktop)]
    if changed {
        sync_desktop_controller_metrics(&app);
    }
    if changed {
        notify_sync_local_change(&app);
    }
    app_info(app)
}

/// Clearing the history also clears the insights and links folded from it (R7).
#[tauri::command(async)]
fn clear_traffic_history(app: AppHandle) {
    let store = app.state::<TrafficStore>();
    store.lock().history.clear_all();
}

const MAX_TRAFFIC_EXPORT_BYTES: usize = 16 * 1024 * 1024;
const MAX_TRAFFIC_EXPORT_NAME_LEN: usize = 128;

fn validate_traffic_export_filename(filename: &str) -> Result<&str, String> {
    let name = filename.trim();
    if name.len() > MAX_TRAFFIC_EXPORT_NAME_LEN
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains('\0')
    {
        return Err("导出文件名无效".to_string());
    }
    let Some(rest) = name.strip_prefix("billow-traffic-") else {
        return Err("导出文件名无效".to_string());
    };
    let stem = rest
        .strip_suffix(".csv")
        .or_else(|| rest.strip_suffix(".json"))
        .ok_or_else(|| "导出文件名无效".to_string())?;
    if stem.is_empty()
        || !stem
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err("导出文件名无效".to_string());
    }
    Ok(name)
}

fn write_traffic_stats_export(
    directory: &std::path::Path,
    filename: &str,
    content: &str,
) -> Result<std::path::PathBuf, String> {
    let safe_name = validate_traffic_export_filename(filename)?;
    if content.len() > MAX_TRAFFIC_EXPORT_BYTES {
        return Err("导出内容过大".to_string());
    }
    std::fs::create_dir_all(directory).map_err(|_| "流量统计没有导出".to_string())?;
    let path = directory.join(safe_name);
    std::fs::write(&path, content).map_err(|_| "流量统计没有导出".to_string())?;
    Ok(path)
}

/// Writes exported CSV/JSON traffic stats to Downloads (desktop) or Documents (mobile).
#[tauri::command(async)]
fn export_traffic_stats(
    app: AppHandle,
    filename: String,
    content: String,
) -> Result<String, String> {
    let directory = export_directory(&app).map_err(|_| "流量统计没有导出".to_string())?;
    write_traffic_stats_export(&directory, &filename, &content)
        .map(|path| path.display().to_string())
}

fn with_session_raw<T>(app: &AppHandle, change: impl FnOnce(&mut ProfileSession) -> T) -> T {
    let (mihomo, rust) = engine_paths(app);
    let store = app.state::<ProfileStore>();
    let mut session = lock_profiles(&store.session);
    prepare_runtime_paths(&mut session, mihomo, rust);
    let outcome = change(&mut session);
    let kill_switch = {
        let ProfileSession { book, tun, .. } = &mut *session;
        book.rearm_kill_switch_if_due(tun);
        take_kill_switch_change(book)
    };
    drop(session);
    emit_kill_switch_change(app, kill_switch);
    outcome
}

/// Checks subscription and remote-override update intervals once a minute (R1).
fn spawn_auto_update(app: &AppHandle) {
    let handle = app.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
            if shutdown::is_system_shutting_down() {
                break;
            }
            if shutdown::suppress_background_work() {
                continue;
            }
            let now = diagnostics::now_ms();
            let (due_profiles, due_overrides) = with_profile(&handle, |session| {
                (
                    session.book.due_profiles(now),
                    session.book.due_remote_override_ids(now),
                )
            });
            if due_profiles.is_empty() && due_overrides.is_empty() {
                continue;
            }
            let mut snapshot = if !due_profiles.is_empty() {
                refresh_ids(&handle, &due_profiles)
            } else {
                profile_snapshot(&handle, true)
            };
            let mut any_override_ok = false;
            if !due_overrides.is_empty() && !shutdown::suppress_background_work() {
                let (next_snapshot, ok) = refresh_override_ids(&handle, &due_overrides);
                snapshot = next_snapshot;
                any_override_ok = ok;
            }
            if shutdown::suppress_background_work() {
                continue;
            }
            if !due_profiles.is_empty() || any_override_ok {
                notify_sync_local_change(&handle);
            }
            // A background subscription or override update can change node names and the
            // active profile while no window exists (R44), so the tray is told.
            refresh_tray(&handle, &snapshot);
            let _ = handle.emit("profile-changed", snapshot);
        }
    });
}

#[cfg(any(target_os = "ios", test))]
fn ios_startup_snapshot(
    book: &mut ProfileBook,
    runtime: &mut ProcessRuntime,
    mut read: impl FnMut() -> Result<Vec<ios_vpn::IosEngineState>, ios_vpn::IosVpnError>,
    connect: impl FnOnce(&ProfileBook) -> Result<(), String>,
) -> ProfileSnapshot {
    let mut rows = observe_packet_session(book, runtime, read(), true);
    if book.ios_launch_auto_connect(connect) {
        rows = observe_packet_session(book, runtime, read(), true);
    }
    ProfileSnapshot { ios_engines: rows, ..book.snapshot() }
}

/// Detects desktop sleep/wake cycles by comparing wall-clock (`SystemTime`)
/// progress against monotonic (`Instant`) elapsed time (R4).
#[cfg(any(all(desktop, not(target_os = "android"), not(target_os = "ios")), test))]
struct DesktopWakeDetector {
    last_wall: std::time::SystemTime,
    last_mono: std::time::Instant,
}

#[cfg(any(all(desktop, not(target_os = "android"), not(target_os = "ios")), test))]
impl DesktopWakeDetector {
    const WAKE_GAP: std::time::Duration = std::time::Duration::from_secs(15);

    fn new(now_wall: std::time::SystemTime, now_mono: std::time::Instant) -> Self {
        Self {
            last_wall: now_wall,
            last_mono: now_mono,
        }
    }

    fn reset(&mut self, now_wall: std::time::SystemTime, now_mono: std::time::Instant) {
        self.last_wall = now_wall;
        self.last_mono = now_mono;
    }

    fn check(&mut self, now_wall: std::time::SystemTime, now_mono: std::time::Instant) -> bool {
        let wall_delta = now_wall
            .duration_since(self.last_wall)
            .unwrap_or(std::time::Duration::ZERO);
        let mono_delta = now_mono.saturating_duration_since(self.last_mono);
        self.last_wall = now_wall;
        self.last_mono = now_mono;
        wall_delta.saturating_sub(mono_delta) > Self::WAKE_GAP
    }
}

/// Debounces desktop active network signature changes so brief interface flaps
/// do not trigger repeated kernel recoveries (R4).
#[cfg(any(all(desktop, not(target_os = "android"), not(target_os = "ios")), test))]
struct NetworkChangeDebouncer {
    baseline: Option<String>,
    pending: Option<(String, std::time::Instant)>,
    was_offline: bool,
    debounce: std::time::Duration,
}

#[cfg(any(all(desktop, not(target_os = "android"), not(target_os = "ios")), test))]
impl NetworkChangeDebouncer {
    fn new(debounce: std::time::Duration) -> Self {
        Self {
            baseline: None,
            pending: None,
            was_offline: false,
            debounce,
        }
    }

    fn reset(&mut self, signature: Option<String>) {
        self.baseline = signature;
        self.pending = None;
        self.was_offline = false;
    }

    /// Returns `true` when a changed network signature (or offline-to-online
    /// recovery back onto the same or different interface) has stayed stable
    /// for at least `debounce`, and advances the baseline.
    fn poll(&mut self, current: Option<String>, now: std::time::Instant) -> bool {
        let Some(sig) = current else {
            if self.baseline.is_some() {
                self.was_offline = true;
            }
            self.pending = None;
            return false;
        };
        let Some(ref base) = self.baseline else {
            self.baseline = Some(sig);
            self.pending = None;
            self.was_offline = false;
            return false;
        };
        if !self.was_offline && base == &sig {
            self.pending = None;
            return false;
        }
        match &mut self.pending {
            Some((pending_sig, since)) if pending_sig == &sig => {
                if now.saturating_duration_since(*since) >= self.debounce {
                    self.baseline = Some(sig);
                    self.pending = None;
                    self.was_offline = false;
                    return true;
                }
                false
            }
            _ => {
                self.pending = Some((sig, now));
                false
            }
        }
    }
}

/// Captures a lightweight signature of the desktop host's active outbound route /
/// non-loopback local IP using kernel routing-table lookups (no packets sent)
/// plus `/proc/net/route` on Linux (R4).
#[cfg(all(desktop, not(target_os = "android"), not(target_os = "ios")))]
fn desktop_network_signature() -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for target in ["1.1.1.1:80", "223.5.5.5:80"] {
        if let Ok(socket) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if socket.connect(target).is_ok() {
                if let Ok(addr) = socket.local_addr() {
                    let ip = addr.ip();
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        parts.push(format!("v4:{ip}"));
                    }
                }
            }
        }
    }
    if let Ok(socket) = std::net::UdpSocket::bind("[::]:0") {
        if socket.connect("[2606:4700:4700::1111]:80").is_ok() {
            if let Ok(addr) = socket.local_addr() {
                let ip = addr.ip();
                if !ip.is_loopback() && !ip.is_unspecified() {
                    parts.push(format!("v6:{ip}"));
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    if let Ok(route) = std::fs::read_to_string("/proc/net/route") {
        for line in route.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 3 && cols[1] == "00000000" {
                parts.push(format!("rt:{}:{}", cols[0], cols[2]));
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("|"))
    }
}

/// Runs optional launch auto-connect off the UI setup thread, clears the startup
/// crash guard once the kernel has stayed up, watches for unexpected exits,
/// and on desktop Sidecar also runs the optional system proxy guard and
/// sleep-wake / network-change recovery (R4, R10).
fn spawn_kernel_guardian(app: &AppHandle) {
    let handle = app.clone();
    #[cfg(target_os = "ios")]
    std::thread::spawn(move || {
        let snapshot = with_profile(&handle, |session| {
            ios_startup_snapshot(&mut session.book, &mut session.runtime, ios_vpn::engine_states, |book| {
                let yaml = book.effective_config()?;
                ios_vpn::launch_ios_tunnel(&ios_vpn::PlatformTransport, |engine| {
                    PacketStaging::new(&handle)?.stage(&yaml, None, engine == "rust")
                }).map_err(|error| error.to_string())
            })
        });
        let _ = handle.emit("profile-changed", snapshot);
    });
    #[cfg(not(target_os = "ios"))]
    std::thread::spawn(move || {
        let auto = with_session_raw(&handle, |session| {
            let ProfileSession {
                book,
                runtime,
                proxy,
                tun,
                vpn,
            } = session;
            let snapshot = book.auto_connect_on_launch(runtime, proxy, tun, vpn);
            #[cfg(target_os = "macos")]
            if ios_vpn::mac_packet_tunnel() && snapshot.is_none() {
                // A system-initiated connection may predate this host launch.
                if let Err(error) = runtime.set_packet_recovery(book.auto_connect_enabled()) {
                    eprintln!("Packet Tunnel recovery preferences: {error}");
                }
            }
            snapshot
        });
        if let Some(snapshot) = auto {
            if !shutdown::suppress_background_work() {
                publish_android(&handle);
                refresh_tray(&handle, &snapshot);
                let _ = handle.emit("profile-changed", snapshot);
            }
        }
        #[cfg(target_os = "macos")]
        if ios_vpn::mac_packet_tunnel() {
            // A user can stop or start the VPN in System Settings while the
            // webview is closed. Never run the sidecar crash recovery here.
            let mut last = None;
            let mut wake_detector =
                DesktopWakeDetector::new(std::time::SystemTime::now(), std::time::Instant::now());
            let mut net_debouncer =
                NetworkChangeDebouncer::new(std::time::Duration::from_secs(3));
            while !shutdown::is_system_shutting_down() && !PACKET_TUNNEL_EXIT_READY.load(Ordering::Acquire) {
                if !PACKET_TUNNEL_EXITING.load(Ordering::Acquire) {
                    let snapshot = profile_snapshot(&handle, false);
                    let state = (snapshot.connected, snapshot.active_id.clone(), snapshot.failure.clone());
                    if last.as_ref() != Some(&state) {
                        last = Some(state);
                        refresh_tray(&handle, &snapshot);
                        let _ = handle.emit("profile-changed", snapshot);
                    }
                    poll_desktop_wifi_scene(&handle);
                    let now_wall = std::time::SystemTime::now();
                    let now_mono = std::time::Instant::now();
                    if webdav_auto_sync_is_enabled(&handle) && !shutdown::suppress_background_work() {
                        let recovered = if wake_detector.check(now_wall, now_mono) {
                            net_debouncer.reset(desktop_network_signature());
                            true
                        } else {
                            net_debouncer.poll(desktop_network_signature(), now_mono)
                        };
                        if recovered {
                            request_webdav_sync_check(&handle);
                        }
                    } else {
                        wake_detector.reset(now_wall, now_mono);
                        net_debouncer.reset(None);
                    }
                }
                let sleep_secs = if wifi_scene_needs_fast_poll(&handle) {
                    1
                } else if wifi_scene_is_enabled(&handle) || webdav_auto_sync_is_enabled(&handle) {
                    5
                } else {
                    10
                };
                std::thread::sleep(std::time::Duration::from_secs(sleep_secs));
            }
            return;
        }
        let mut next_sleep = std::time::Duration::from_secs(3);
        #[cfg(all(desktop, not(target_os = "android"), not(target_os = "ios")))]
        let mut wake_detector =
            DesktopWakeDetector::new(std::time::SystemTime::now(), std::time::Instant::now());
        #[cfg(all(desktop, not(target_os = "android"), not(target_os = "ios")))]
        let mut net_debouncer =
            NetworkChangeDebouncer::new(std::time::Duration::from_secs(3));
        loop {
            std::thread::sleep(next_sleep);
            if shutdown::is_system_shutting_down() {
                break;
            }
            if shutdown::suppress_background_work() {
                continue;
            }
            #[cfg(all(desktop, not(target_os = "android"), not(target_os = "ios")))]
            let mut proxy_restored_snapshot: Option<ProfileSnapshot> = None;
            #[cfg(all(desktop, not(target_os = "android"), not(target_os = "ios")))]
            let mut desktop_recovery_target: Option<(
                nodes::ControllerEndpoint,
                bool,
                Option<String>,
            )> = None;

            // Kill Switch fail-closed restarts ride on this loop (R5): no extra
            // timer exists while nothing blocks.
            let (blocking, retried, change) = with_profile(&handle, |session| {
                let ProfileSession { book, runtime, tun, vpn, .. } = session;
                if !book.kill_switch_blocking() {
                    return (false, None, None);
                }
                let retried = if runtime.running() { None } else { book.retry_kill_switch_restart(runtime, tun, vpn) };
                let change = retried.is_some().then(|| take_kill_switch_change(book)).flatten();
                (book.kill_switch_blocking(), retried, change)
            });
            if let Some(snapshot) = retried {
                if !shutdown::suppress_background_work() {
                    emit_kill_switch_change(&handle, change);
                    publish_android(&handle);
                    refresh_tray(&handle, &snapshot);
                    let _ = handle.emit("profile-changed", snapshot);
                }
            }
            let (exited, connected, guard_pending) = with_profile(&handle, |session| {
                let ProfileSession {
                    book,
                    runtime,
                    proxy,
                    ..
                } = session;
                let connected = book.is_connected();
                let guard_pending = book.startup_guard_pending();
                if !(connected || guard_pending) {
                    return (false, false, false);
                }
                if !runtime.running() {
                    return (true, connected, guard_pending);
                }
                if guard_pending {
                    book.check_startup_uptime(runtime.kernel_uptime_secs());
                }
                #[cfg(all(desktop, not(target_os = "android"), not(target_os = "ios")))]
                if connected {
                    if book.check_system_proxy_guard(proxy) {
                        proxy_restored_snapshot = Some(book.snapshot());
                    }
                    if let Some(endpoint) = ProfileBook::controller_of(runtime) {
                        let instance = runtime.identity().and_then(|identity| identity.instance);
                        desktop_recovery_target =
                            Some((endpoint, book.is_rust_engine_active(), instance));
                    }
                }
                #[cfg(not(all(desktop, not(target_os = "android"), not(target_os = "ios"))))]
                let _ = proxy;
                (false, connected, guard_pending)
            });
            next_sleep = kernel_guardian_interval(connected || blocking, guard_pending);
            #[cfg(all(desktop, not(target_os = "android"), not(target_os = "ios")))]
            if wifi_scene_is_enabled(&handle) {
                poll_desktop_wifi_scene(&handle);
                let cap = if wifi_scene_needs_fast_poll(&handle) {
                    std::time::Duration::from_secs(1)
                } else {
                    std::time::Duration::from_secs(5)
                };
                if next_sleep > cap {
                    next_sleep = cap;
                }
            }

            #[cfg(all(desktop, not(target_os = "android"), not(target_os = "ios")))]
            let sync_watching_network = webdav_auto_sync_is_enabled(&handle);
            #[cfg(all(desktop, not(target_os = "android"), not(target_os = "ios")))]
            if sync_watching_network && next_sleep > std::time::Duration::from_secs(5) {
                next_sleep = std::time::Duration::from_secs(5);
            }

            #[cfg(all(desktop, not(target_os = "android"), not(target_os = "ios")))]
            {
                if let Some(snapshot) = proxy_restored_snapshot {
                    if !shutdown::suppress_background_work() {
                        refresh_tray(&handle, &snapshot);
                        let _ = handle.emit("profile-changed", snapshot);
                    }
                }
                let now_wall = std::time::SystemTime::now();
                let now_mono = std::time::Instant::now();
                if ((connected && !exited) || sync_watching_network)
                    && !shutdown::suppress_background_work()
                {
                    let event = if wake_detector.check(now_wall, now_mono) {
                        net_debouncer.reset(desktop_network_signature());
                        Some(diagnostics::NetworkRecoveryEvent::Resume)
                    } else if net_debouncer.poll(desktop_network_signature(), now_mono) {
                        Some(diagnostics::NetworkRecoveryEvent::Changed)
                    } else {
                        None
                    };
                    if let Some(event) = event {
                        if sync_watching_network {
                            request_webdav_sync_check(&handle);
                        }
                        if connected && !exited {
                            if let Some((endpoint, is_rust, instance)) = desktop_recovery_target {
                                if diagnostics::dispatch_network_recovery(
                                    &endpoint,
                                    event,
                                    is_rust,
                                    None,
                                    instance.as_deref(),
                                ) {
                                    let message = i18n::tr_args(
                                        i18n::Key::DesktopNetworkRecovery,
                                        &[("event", event.as_str())],
                                    );
                                    with_profile(&handle, |session| {
                                        session.book.record_info_log(&message);
                                    });
                                }
                            }
                        }
                    }
                } else {
                    wake_detector.reset(now_wall, now_mono);
                    net_debouncer.reset(None);
                }
            }

            if !exited || shutdown::suppress_background_work() {
                continue;
            }
            let recovered = with_session_raw(&handle, |session| {
                let ProfileSession {
                    book,
                    runtime,
                    proxy,
                    tun,
                    vpn,
                } = session;
                book.recover_crashed_kernel(runtime, proxy, tun, vpn)
            });
            if let Some(snapshot) = recovered {
                if !shutdown::suppress_background_work() {
                    publish_android(&handle);
                    refresh_tray(&handle, &snapshot);
                    let _ = handle.emit("profile-changed", snapshot);
                }
            }
        }
    });
}

/// Set just before the main window is destroyed to give its memory back (R44).
/// The "last window gone" exit request that follows must not quit Billow, while
/// a later Quit or Cmd+Q still does.
static RELEASING_UI: AtomicBool = AtomicBool::new(false);

#[cfg(any(desktop, test))]
fn build_main_window_config(
    configs: &[tauri::utils::config::WindowConfig],
    width: f64,
    height: f64,
    target_os: &str,
) -> tauri::utils::config::WindowConfig {
    let mut cfg = configs
        .iter()
        .find(|item| item.label == "main")
        .cloned()
        .unwrap_or_else(|| tauri::utils::config::WindowConfig {
            label: "main".to_string(),
            title: "Billow".to_string(),
            min_width: Some(shell::MIN_WIDTH),
            min_height: Some(shell::MIN_HEIGHT),
            resizable: true,
            fullscreen: false,
            ..Default::default()
        });
    cfg.width = width;
    cfg.height = height;
    match target_os {
        "windows" => {
            cfg.decorations = false;
            cfg.shadow = true;
        }
        "macos" => {
            cfg.title_bar_style = tauri::utils::TitleBarStyle::Overlay;
            cfg.hidden_title = true;
        }
        _ => {}
    }
    cfg
}

/// Build the main window again after lightweight mode released it (R44).
///
/// Reuses the packaged platform window config (`tauri.windows.conf.json` /
/// `tauri.macos.conf.json`) so Windows stays undecorated and macOS keeps its
/// overlay traffic lights instead of duplicating native titlebar controls (#3).
#[cfg(desktop)]
fn create_main_window(app: &AppHandle) -> Option<tauri::WebviewWindow> {
    let (width, height, theme, palette) = {
        let store = app.state::<Store>();
        let state = lock(&store.state);
        let (width, height) = shell::usable_window_size(state.width, state.height)
            .unwrap_or((shell::DEFAULT_WIDTH, shell::DEFAULT_HEIGHT));
        (width, height, state.theme.clone(), state.palette.clone())
    };
    let cfg = build_main_window_config(&app.config().app.windows, width, height, std::env::consts::OS);
    let builder = match tauri::WebviewWindowBuilder::from_config(app, &cfg) {
        Ok(builder) => builder,
        Err(_) => {
            let b = tauri::WebviewWindowBuilder::new(
                app,
                "main",
                tauri::WebviewUrl::App("index.html".into()),
            )
            .title("Billow")
            .inner_size(width, height)
            .min_inner_size(shell::MIN_WIDTH, shell::MIN_HEIGHT)
            .resizable(true);
            #[cfg(target_os = "windows")]
            let b = b.decorations(false).shadow(true);
            #[cfg(target_os = "macos")]
            let b = b
                .title_bar_style(tauri::TitleBarStyle::Overlay)
                .hidden_title(true);
            b
        }
    };
    match builder.build() {
        Ok(window) => {
            #[cfg(target_os = "windows")]
            {
                let _ = window.set_decorations(false);
                let _ = window.set_shadow(true);
            }
            if let Some(icon) = app.default_window_icon() {
                let _ = window.set_icon(icon.clone());
            }
            apply_native_theme(app, &theme);
            apply_native_palette(app, &palette, &theme);
            Some(window)
        }
        Err(err) => {
            eprintln!("Billow window was not recreated: {err}");
            None
        }
    }
}

/// The main window, recreated on demand when lightweight mode released it.
#[cfg(desktop)]
fn main_window(app: &AppHandle) -> Option<tauri::WebviewWindow> {
    app.get_webview_window("main").or_else(|| create_main_window(app))
}

#[cfg(desktop)]
fn show_main(app: &AppHandle) {
    // A hidden app on macOS must be activated before its window can take focus.
    #[cfg(target_os = "macos")]
    let _ = app.show();
    let Some(window) = main_window(app) else {
        return;
    };
    let _ = window.unminimize();
    let _ = window.show();
    let _ = window.set_focus();
    set_desktop_window_visible(app, true);
}

/// Show the window and ask the page to open a view ("settings", "profiles", "add-profile", …).
#[cfg(desktop)]
fn navigate_main(app: &AppHandle, target: &str) {
    if app.get_webview_window("main").is_none() {
        // A released window restores the stored page while it boots, so the page
        // the tray asked for is written first; a fresh page cannot hear the
        // navigation event yet (R44).
        let page = match target {
            "add-profile" => "profiles",
            "troubleshooting" => "logs",
            other => other,
        };
        let entry = resolve_entry(page);
        let store = app.state::<Store>();
        let mut state = lock(&store.state);
        if state.last_entry != entry {
            state.last_entry = entry.to_string();
            persist(app, &state);
        }
    }
    show_main(app);
    let _ = app.emit("tray-navigate", target.to_string());
}

/// One action the tray menu or a global shortcut asks the backend to run (R39).
#[cfg(desktop)]
enum BackendAction {
    Show,
    /// Show the window and open a page (or the add-profile dialog).
    Navigate(String),
    /// Show the window, or hide it when it is already in front.
    ToggleWindow,
    Quit,
    ToggleConnection,
    SystemProxy,
    Tun,
    Mode(String),
    ModeCycle,
    Profile(String),
    Node { group: String, node: String },
    UnfixGroup(String),
    TestGroup(String),
    SelectFastest(String),
    TestAll,
    RefreshAllProfiles,
    CopyProxyEnv,
}

#[cfg(desktop)]
impl BackendAction {
    fn from_tray(command: tray::TrayCommand) -> Self {
        use tray::TrayCommand;
        match command {
            TrayCommand::Show => Self::Show,
            TrayCommand::Navigate(target) => Self::Navigate(target),
            TrayCommand::ToggleConnection => Self::ToggleConnection,
            TrayCommand::SystemProxy => Self::SystemProxy,
            TrayCommand::Tun => Self::Tun,
            TrayCommand::Mode(mode) => Self::Mode(mode),
            TrayCommand::Profile(id) => Self::Profile(id),
            TrayCommand::Node { group, node } => Self::Node { group, node },
            TrayCommand::UnfixGroup(group) => Self::UnfixGroup(group),
            TrayCommand::TestGroup(group) => Self::TestGroup(group),
            TrayCommand::SelectFastest(group) => Self::SelectFastest(group),
            TrayCommand::TestAll => Self::TestAll,
            TrayCommand::RefreshAllProfiles => Self::RefreshAllProfiles,
            TrayCommand::CopyProxyEnv => Self::CopyProxyEnv,
            TrayCommand::Quit => Self::Quit,
        }
    }

    fn from_hotkey(action: hotkeys::Action) -> Self {
        match action {
            hotkeys::Action::ToggleConnection => Self::ToggleConnection,
            hotkeys::Action::SystemProxy => Self::SystemProxy,
            hotkeys::Action::Tun => Self::Tun,
            hotkeys::Action::ToggleWindow => Self::ToggleWindow,
            hotkeys::Action::ModeRule | hotkeys::Action::ModeGlobal | hotkeys::Action::ModeDirect => {
                Self::Mode(action.mode().unwrap_or("rule").to_string())
            }
            hotkeys::Action::ModeCycle => Self::ModeCycle,
            hotkeys::Action::TestAll => Self::TestAll,
            hotkeys::Action::RefreshAll => Self::RefreshAllProfiles,
            hotkeys::Action::CopyProxyEnv => Self::CopyProxyEnv,
        }
    }
}

#[cfg(desktop)]
fn toggle_main_window(app: &AppHandle) {
    // Lightweight mode leaves no window; the first press brings it back (R44).
    let Some(window) = app.get_webview_window("main") else {
        show_main(app);
        return;
    };
    let visible = window.is_visible().unwrap_or(false);
    let minimized = window.is_minimized().unwrap_or(false);
    if visible && !minimized {
        let _ = window.hide();
        set_desktop_window_visible(app, false);
    } else {
        show_main(app);
    }
}

/// The reason a shortcut-triggered action should announce (R39).
///
/// Most takeover failures are not an `Err`: a denied TUN authorization, a
/// refused system proxy or a kernel that will not start all come back as
/// `Ok(snapshot)` with `snapshot.failure` set, so a shortcut compares the
/// reason before and after its action. Only a reason this action raised or
/// changed is announced; an unchanged banner left over from an earlier attempt
/// is not repeated, and the tray path never notifies.
#[cfg_attr(not(desktop), allow(dead_code))]
fn shortcut_failure(
    notify_failure: bool,
    previous: Option<&str>,
    snapshot: &ProfileSnapshot,
) -> Option<String> {
    if !notify_failure {
        return None;
    }
    let current = snapshot.failure.as_deref()?;
    if previous == Some(current) {
        return None;
    }
    Some(current.to_string())
}

#[cfg(desktop)]
fn notify_tray(app: &AppHandle, message: &str) {
    use tauri_plugin_notification::NotificationExt;
    let _ = app
        .notification()
        .builder()
        .title(i18n::tr(i18n::Key::TrayNotifyTitle))
        .body(message)
        .show();
}

#[cfg(desktop)]
fn write_system_clipboard(text: &str) -> Result<(), String> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let try_cmd = |program: &str, args: &[&str]| -> Result<(), String> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = cmd.spawn().map_err(|err| err.to_string())?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|err| err.to_string())?;
        }
        let status = child.wait().map_err(|err| err.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("{program} exited with {status}"))
        }
    };

    #[cfg(target_os = "macos")]
    {
        return try_cmd("pbcopy", &[]);
    }
    #[cfg(target_os = "windows")]
    {
        return try_cmd("clip", &[]);
    }
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        let mut candidates: Vec<(&str, &[&str])> = Vec::new();
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            candidates.push(("wl-copy", &[]));
        }
        candidates.push(("xclip", &["-selection", "clipboard"]));
        candidates.push(("xsel", &["--clipboard", "--input"]));
        if std::env::var_os("WAYLAND_DISPLAY").is_none() {
            candidates.push(("wl-copy", &[]));
        }
        let mut last_err = "未找到可用的剪贴板工具（wl-copy / xclip / xsel）".to_string();
        for (prog, args) in candidates {
            match try_cmd(prog, args) {
                Ok(()) => return Ok(()),
                Err(err) => last_err = err,
            }
        }
        Err(last_err)
    }
}

#[cfg(any(desktop, test))]
fn fastest_reachable_node_in_group(snapshot: &ProfileSnapshot, group: &str) -> Option<(String, u64)> {
    let target_group = snapshot.node_catalog.iter().find(|g| g.name == group)?;
    target_group
        .nodes
        .iter()
        .filter(|node| !node.failed)
        .filter_map(|node| node.delay_ms.map(|delay| (node.name.clone(), delay)))
        .min_by_key(|(_, delay)| *delay)
}

#[cfg(desktop)]
fn run_tray_quick_action(app: &AppHandle, action: BackendAction) {
    match action {
        BackendAction::TestGroup(group) => {
            if !with_profile(app, |session| session.book.is_connected()) {
                notify_tray(app, i18n::tr(i18n::Key::TrayNeedConnect));
                return;
            }
            let snapshot = test_profile_group(app.clone(), group.clone());
            let (ok, total) = snapshot
                .node_catalog
                .iter()
                .find(|g| g.name == group)
                .map(|g| {
                    let ok = g
                        .nodes
                        .iter()
                        .filter(|n| n.delay_ms.is_some() && !n.failed)
                        .count();
                    (ok, g.nodes.len())
                })
                .unwrap_or((0, 0));
            refresh_tray(app, &snapshot);
            let _ = app.emit("profile-changed", snapshot);
            notify_tray(
                app,
                &i18n::tr_args(
                    i18n::Key::TrayTestGroupDone,
                    &[
                        ("group", &group),
                        ("ok", &ok.to_string()),
                        ("total", &total.to_string()),
                    ],
                ),
            );
        }
        BackendAction::SelectFastest(group) => {
            if !with_profile(app, |session| session.book.is_connected()) {
                notify_tray(app, i18n::tr(i18n::Key::TrayNeedConnect));
                return;
            }
            let tested = test_profile_group(app.clone(), group.clone());
            let fastest = fastest_reachable_node_in_group(&tested, &group);
            match fastest {
                Some((node, delay)) => {
                    let snapshot = select_profile_node(app.clone(), group.clone(), node.clone());
                    refresh_tray(app, &snapshot);
                    let _ = app.emit("profile-changed", snapshot);
                    notify_tray(
                        app,
                        &i18n::tr_args(
                            i18n::Key::TraySelectFastestDone,
                            &[
                                ("group", &group),
                                ("node", &node),
                                ("delay", &delay.to_string()),
                            ],
                        ),
                    );
                }
                None => {
                    refresh_tray(app, &tested);
                    let _ = app.emit("profile-changed", tested);
                    notify_tray(
                        app,
                        &i18n::tr_args(i18n::Key::TraySelectFastestNone, &[("group", &group)]),
                    );
                }
            }
        }
        BackendAction::TestAll => {
            if !with_profile(app, |session| session.book.is_connected()) {
                notify_tray(app, i18n::tr(i18n::Key::TrayNeedConnect));
                return;
            }
            let snapshot = test_all_nodes(app.clone());
            let mut seen = std::collections::HashSet::new();
            let mut ok = 0usize;
            for group in &snapshot.node_catalog {
                for node in &group.nodes {
                    if seen.insert(node.name.as_str()) && node.delay_ms.is_some() && !node.failed {
                        ok += 1;
                    }
                }
            }
            let total = seen.len();
            refresh_tray(app, &snapshot);
            let _ = app.emit("profile-changed", snapshot);
            notify_tray(
                app,
                &i18n::tr_args(
                    i18n::Key::TrayTestAllDone,
                    &[("ok", &ok.to_string()), ("total", &total.to_string())],
                ),
            );
        }
        BackendAction::RefreshAllProfiles => {
            let ids = with_profile(app, |session| session.book.subscription_ids());
            if ids.is_empty() {
                notify_tray(app, i18n::tr(i18n::Key::TrayNoSubscriptions));
                return;
            }
            let snapshot = refresh_ids(app, &ids);
            let mut ok = 0usize;
            let mut failed = 0usize;
            for id in &ids {
                if let Some(profile) = snapshot.profiles.iter().find(|p| &p.id == id) {
                    if profile.failure.is_none() {
                        ok += 1;
                    } else {
                        failed += 1;
                    }
                }
            }
            let total = ids.len();
            if ok > 0 {
                notify_sync_local_change(app);
            }
            refresh_tray(app, &snapshot);
            let _ = app.emit("profile-changed", snapshot);
            let message = if failed == 0 {
                i18n::tr_args(
                    i18n::Key::TrayRefreshDone,
                    &[("ok", &ok.to_string()), ("total", &total.to_string())],
                )
            } else {
                i18n::tr_args(
                    i18n::Key::TrayRefreshPartial,
                    &[
                        ("ok", &ok.to_string()),
                        ("total", &total.to_string()),
                        ("failed", &failed.to_string()),
                    ],
                )
            };
            notify_tray(app, &message);
        }
        BackendAction::CopyProxyEnv => {
            let endpoint = with_profile(app, |session| session.book.active_proxy_endpoint());
            let Some((host, port)) = endpoint else {
                notify_tray(app, i18n::tr(i18n::Key::TrayNeedConnect));
                return;
            };
            let snippet = tray::proxy_env_command(&host, port, cfg!(windows));
            match write_system_clipboard(&snippet) {
                Ok(()) => notify_tray(app, i18n::tr(i18n::Key::TrayCopyProxyEnvOk)),
                Err(reason) => notify_tray(
                    app,
                    &i18n::tr_args(i18n::Key::TrayCopyProxyEnvFailed, &[("reason", &reason)]),
                ),
            }
        }
        _ => unreachable!(),
    }
}

/// The one place a tray click and a global shortcut meet (R39): run the action,
/// refresh the tray, then tell the window what changed.
#[cfg(desktop)]
fn dispatch(app: &AppHandle, action: BackendAction, notify_failure: bool) {
    match action {
        BackendAction::Show => show_main(app),
        BackendAction::Navigate(target) => navigate_main(app, &target),
        BackendAction::ToggleWindow => toggle_main_window(app),
        BackendAction::Quit => {
            release_proxy_on_exit(app);
            app.exit(0);
        }
        action @ (BackendAction::TestAll
        | BackendAction::TestGroup(_)
        | BackendAction::SelectFastest(_)
        | BackendAction::RefreshAllProfiles
        | BackendAction::CopyProxyEnv) => {
            let app = app.clone();
            tauri::async_runtime::spawn_blocking(move || {
                run_tray_quick_action(&app, action);
            });
        }
        action => {
            // Connecting, switching profiles (which may download) and node
            // selection talk to the kernel; keep them off the menu thread so the
            // tray never freezes.
            let app = app.clone();
            tauri::async_runtime::spawn_blocking(move || {
                // Only a shortcut pays for the "before" reading; the tray never
                // notifies, so it skips it and keeps its previous behaviour.
                let previous = if notify_failure {
                    with_profile(&app, |session| session.book.snapshot().failure)
                } else {
                    None
                };
                let snapshot = match apply_action(&app, action) {
                    Ok(snapshot) => {
                        // A shortcut can fire while the window is hidden, so a
                        // failure the action raised also goes to a system
                        // notification (R39).
                        if let Some(message) =
                            shortcut_failure(notify_failure, previous.as_deref(), &snapshot)
                        {
                            hotkeys::notify_failure(&app, &message);
                        }
                        snapshot
                    }
                    Err(message) => {
                        // A shortcut can fire while the window is hidden, so the
                        // reason also goes to a system notification (R39).
                        if notify_failure {
                            hotkeys::notify_failure(&app, &message);
                        }
                        with_profile(&app, |session| session.book.report_failure(message))
                    }
                };
                refresh_tray(&app, &snapshot);
                let _ = app.emit("profile-changed", snapshot);
            });
        }
    }
}

#[cfg(desktop)]
fn apply_action(app: &AppHandle, action: BackendAction) -> Result<ProfileSnapshot, String> {
    match action {
        BackendAction::ToggleConnection => toggle_connection(app),
        BackendAction::SystemProxy => {
            let on = with_profile(app, |session| session.book.snapshot().system_proxy);
            Ok(set_system_proxy(app.clone(), !on))
        }
        BackendAction::Tun => {
            let on = with_profile(app, |session| session.book.snapshot().tun);
            set_tun_enabled(app.clone(), !on)
        }
        BackendAction::Mode(mode) => Ok(set_outbound_mode(app.clone(), mode)),
        BackendAction::ModeCycle => {
            let current = with_profile(app, |session| session.book.snapshot().mode);
            let next = hotkeys::next_cycle_mode(current.as_deref());
            Ok(set_outbound_mode(app.clone(), next.to_string()))
        }
        BackendAction::Profile(id) => Ok(enable_profile(app.clone(), id)),
        BackendAction::Node { group, node } => Ok(select_profile_node(app.clone(), group, node)),
        BackendAction::UnfixGroup(group) => Ok(unfix_profile_group(app.clone(), group)),
        BackendAction::Show
        | BackendAction::Navigate(_)
        | BackendAction::ToggleWindow
        | BackendAction::TestAll
        | BackendAction::TestGroup(_)
        | BackendAction::SelectFastest(_)
        | BackendAction::RefreshAllProfiles
        | BackendAction::CopyProxyEnv
        | BackendAction::Quit => unreachable!("handled synchronously"),
    }
}

#[cfg(desktop)]
fn tray_action(app: &AppHandle, id: &str) {
    let Some(command) = tray::parse(id) else {
        return;
    };
    dispatch(app, BackendAction::from_tray(command), false);
}

/// A global shortcut runs through the same dispatcher as the tray (R39).
#[cfg(desktop)]
fn run_hotkey(app: &AppHandle, action: hotkeys::Action) {
    dispatch(app, BackendAction::from_hotkey(action), true);
}

#[cfg(desktop)]
fn build_menu_items(
    app: &AppHandle,
    entries: &[tray::TrayEntry],
) -> tauri::Result<Vec<Box<dyn tauri::menu::IsMenuItem<tauri::Wry>>>> {
    use tauri::menu::{CheckMenuItem, MenuItem, PredefinedMenuItem, Submenu};
    use tray::TrayEntry;
    let mut items: Vec<Box<dyn tauri::menu::IsMenuItem<tauri::Wry>>> = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        match entry {
            TrayEntry::Label(text) => {
                items.push(Box::new(MenuItem::with_id(app, format!("label-{index}"), text, false, None::<&str>)?));
            }
            TrayEntry::Action { id, text, enabled } => {
                items.push(Box::new(MenuItem::with_id(app, id.as_str(), text, *enabled, None::<&str>)?));
            }
            TrayEntry::Check { id, text, checked, enabled } => {
                items.push(Box::new(CheckMenuItem::with_id(app, id.as_str(), text, *enabled, *checked, None::<&str>)?));
            }
            TrayEntry::Submenu { text, enabled, items: children } => {
                let built = build_menu_items(app, children)?;
                let refs: Vec<&dyn tauri::menu::IsMenuItem<tauri::Wry>> = built.iter().map(|item| item.as_ref()).collect();
                items.push(Box::new(Submenu::with_items(app, text, *enabled, &refs)?));
            }
            TrayEntry::Separator => items.push(Box::new(PredefinedMenuItem::separator(app)?)),
        }
    }
    Ok(items)
}

#[cfg(desktop)]
fn tray_menu(app: &AppHandle, snapshot: &ProfileSnapshot) -> tauri::Result<tauri::menu::Menu<tauri::Wry>> {
    let favorites = app
        .try_state::<Store>()
        .map(|store| lock(&store.state).favorite_nodes.clone())
        .unwrap_or_default();
    let items = build_menu_items(
        app,
        &tray::model_with_favorites(snapshot, &favorites, i18n::locale()),
    )?;
    let refs: Vec<&dyn tauri::menu::IsMenuItem<tauri::Wry>> = items.iter().map(|item| item.as_ref()).collect();
    tauri::menu::Menu::with_items(app, &refs)
}

#[cfg(target_os = "macos")]
static LAST_TRAY_STATE: Mutex<Option<tray::TrayVisualState>> = Mutex::new(None);

#[cfg(all(desktop, not(target_os = "macos")))]
static LAST_TRAY_STATE: Mutex<Option<(tray::TrayVisualState, String, bool)>> = Mutex::new(None);

#[cfg(desktop)]
static TRAY_CONNECTED: AtomicBool = AtomicBool::new(false);

/// macOS menu bar live speed text is only shown while the setting is enabled AND
/// Billow is actively connected (R3, R10).
#[cfg(any(desktop, test))]
fn macos_tray_speed_active(show_tray_speed: bool, connected: bool) -> bool {
    show_tray_speed && connected
}

/// Icon plus two stacked rate lines; the longest line is "999 KB/s ↑".
#[cfg(target_os = "macos")]
const MACOS_TRAY_SPEED_WIDTH: f64 = 70.0;

/// Two 8.5 pt lines with a 9.0 pt line height (18 pt total) match the 18 pt
/// menu bar icon height; a -3.0 pt baseline offset aligns the pair vertically
/// with the status bar icon and neighbouring menu bar items in AppKit.
#[cfg(target_os = "macos")]
const MACOS_TRAY_SPEED_FONT_SIZE: f64 = 8.5;
#[cfg(target_os = "macos")]
const MACOS_TRAY_SPEED_LINE_HEIGHT: f64 = 9.0;
#[cfg(target_os = "macos")]
const MACOS_TRAY_SPEED_BASELINE: f64 = -3.0;

/// The stacked speed title: tabular system digits, right-aligned, fixed lines.
#[cfg(target_os = "macos")]
fn macos_tray_speed_title(text: &str) -> objc2::rc::Retained<objc2_foundation::NSAttributedString> {
    use objc2::runtime::AnyObject;
    use objc2::AllocAnyThread;
    use objc2_app_kit::{
        NSBaselineOffsetAttributeName, NSColor, NSFont, NSFontAttributeName, NSFontWeightMedium,
        NSForegroundColorAttributeName, NSMutableParagraphStyle, NSParagraphStyleAttributeName,
        NSTextAlignment,
    };
    use objc2_foundation::{NSAttributedString, NSDictionary, NSNumber, NSString};

    // SAFETY: `NSFontWeightMedium` is an AppKit extern constant initialized by the framework.
    let weight = unsafe { NSFontWeightMedium };
    let font = NSFont::monospacedDigitSystemFontOfSize_weight(MACOS_TRAY_SPEED_FONT_SIZE, weight);
    let style = NSMutableParagraphStyle::new();
    style.setAlignment(NSTextAlignment::Right);
    style.setMinimumLineHeight(MACOS_TRAY_SPEED_LINE_HEIGHT);
    style.setMaximumLineHeight(MACOS_TRAY_SPEED_LINE_HEIGHT);
    let baseline = NSNumber::new_f64(MACOS_TRAY_SPEED_BASELINE);
    // Dynamic label color follows the menu bar's light/dark appearance.
    let color = NSColor::labelColor();
    // SAFETY: the attribute names are AppKit extern constants.
    let keys = unsafe {
        [
            NSFontAttributeName,
            NSParagraphStyleAttributeName,
            NSBaselineOffsetAttributeName,
            NSForegroundColorAttributeName,
        ]
    };
    let values: [&AnyObject; 4] = [font.as_ref(), style.as_ref(), baseline.as_ref(), color.as_ref()];
    let attributes = NSDictionary::from_slices(&keys, &values);
    // SAFETY: a fresh allocation initialized with a valid string and attribute dictionary.
    unsafe {
        NSAttributedString::initWithString_attributes(
            NSAttributedString::alloc(),
            &NSString::from_str(text),
            Some(&attributes),
        )
    }
}

#[cfg(target_os = "macos")]
struct MacosTrayTitleState {
    title: Option<String>,
    fixed_layout: bool,
}

#[cfg(target_os = "macos")]
static MACOS_TRAY_APP: Mutex<Option<AppHandle>> = Mutex::new(None);

#[cfg(target_os = "macos")]
static LAST_TRAY_TITLE: Mutex<MacosTrayTitleState> = Mutex::new(MacosTrayTitleState {
    title: None,
    fixed_layout: false,
});

#[cfg(target_os = "macos")]
static LAST_TRAY_SPEED_AT: Mutex<Option<std::time::Instant>> = Mutex::new(None);

#[cfg(target_os = "macos")]
fn configure_macos_tray_speed_layout(tray: &tauri::tray::TrayIcon, fixed: bool) {
    let _ = tray.with_inner_tray_icon(move |inner| {
        if fixed
            && !macos_tray_speed_active(
                SHOW_TRAY_SPEED.load(Ordering::Relaxed),
                TRAY_CONNECTED.load(Ordering::Relaxed),
            )
        {
            return;
        }
        let Some(status_item) = inner.ns_status_item() else {
            return;
        };
        let Some(mtm) = objc2::MainThreadMarker::new() else {
            return;
        };
        use objc2_app_kit::{NSFont, NSLineBreakMode, NSVariableStatusItemLength};
        if fixed {
            status_item.setLength(MACOS_TRAY_SPEED_WIDTH);
            if let Some(button) = status_item.button(mtm) {
                button.setUsesSingleLineMode(false);
                button.setLineBreakMode(NSLineBreakMode::ByClipping);
            }
        } else {
            if let Some(button) = status_item.button(mtm) {
                let default_font = NSFont::menuBarFontOfSize(0.0);
                button.setFont(Some(&default_font));
                button.setUsesSingleLineMode(false);
            }
            status_item.setLength(NSVariableStatusItemLength);
        }
    });
}

#[cfg(target_os = "macos")]
fn set_macos_tray_title_fast(tray: &tauri::tray::TrayIcon, title: &str) {
    let text = title.to_string();
    let _ = tray.with_inner_tray_icon(move |inner| {
        if !macos_tray_speed_active(
            SHOW_TRAY_SPEED.load(Ordering::Relaxed),
            TRAY_CONNECTED.load(Ordering::Relaxed),
        ) {
            return;
        }
        let Some(status_item) = inner.ns_status_item() else {
            return;
        };
        let Some(mtm) = objc2::MainThreadMarker::new() else {
            return;
        };
        if let Some(button) = status_item.button(mtm) {
            button.setAttributedTitle(&macos_tray_speed_title(&text));
        }
    });
}

#[cfg(target_os = "macos")]
fn reset_macos_tray_ui(app: &AppHandle) {
    if let Some(tray) = app.tray_by_id("billow") {
        configure_macos_tray_speed_layout(&tray, false);
        let _ = tray.set_title(None::<&str>);
    }
}

#[cfg(target_os = "macos")]
fn clear_macos_tray_title(app: &AppHandle) {
    let need_clear = {
        let mut guard = LAST_TRAY_TITLE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let had_title = guard.title.take().is_some();
        let had_layout = guard.fixed_layout;
        guard.fixed_layout = false;
        had_title || had_layout
    };
    if let Ok(mut ts) = LAST_TRAY_SPEED_AT.lock() {
        *ts = None;
    }
    if need_clear {
        reset_macos_tray_ui(app);
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn macos_tray_speed_sample(up: u64, down: u64) {
    let app = MACOS_TRAY_APP
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let Some(app) = app else {
        return;
    };
    if !macos_tray_speed_active(
        SHOW_TRAY_SPEED.load(Ordering::Relaxed),
        TRAY_CONNECTED.load(Ordering::Relaxed),
    ) {
        clear_macos_tray_title(&app);
        return;
    }
    let now = std::time::Instant::now();
    {
        let mut ts = LAST_TRAY_SPEED_AT
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if ts.is_some_and(|prev| now.saturating_duration_since(prev) < std::time::Duration::from_millis(900)) {
            return;
        }
        *ts = Some(now);
    }
    let formatted = tray::format_tray_speed(up, down);
    let first_activation = {
        let mut guard = LAST_TRAY_TITLE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Re-check under the title lock so a concurrent disconnect/clear cannot be overwritten.
        if !macos_tray_speed_active(
            SHOW_TRAY_SPEED.load(Ordering::Relaxed),
            TRAY_CONNECTED.load(Ordering::Relaxed),
        ) {
            let need_clear = guard.title.take().is_some() || guard.fixed_layout;
            guard.fixed_layout = false;
            drop(guard);
            if need_clear {
                reset_macos_tray_ui(&app);
            }
            return;
        }
        if guard.fixed_layout && guard.title.as_deref() == Some(formatted.as_str()) {
            return;
        }
        let first_activation = !guard.fixed_layout;
        guard.fixed_layout = true;
        guard.title = Some(formatted.clone());
        first_activation
    };
    if let Some(tray) = app.tray_by_id("billow") {
        if first_activation {
            // Lock fixed width & monospaced font once, then call `tray.set_title` once so
            // `TaoTrayTarget` syncs its clickable hit area to the fixed width.
            configure_macos_tray_speed_layout(&tray, true);
            if macos_tray_speed_active(
                SHOW_TRAY_SPEED.load(Ordering::Relaxed),
                TRAY_CONNECTED.load(Ordering::Relaxed),
            ) {
                let _ = tray.set_title(Some(&formatted));
                // Tauri sets a plain title; restyle it as the stacked readout.
                set_macos_tray_title_fast(&tray, &formatted);
            }
            if !macos_tray_speed_active(
                SHOW_TRAY_SPEED.load(Ordering::Relaxed),
                TRAY_CONNECTED.load(Ordering::Relaxed),
            ) {
                clear_macos_tray_title(&app);
                reset_macos_tray_ui(&app);
            }
        } else {
            // Steady-state updates only mutate `NSStatusBarButton.title`, skipping
            // `tray_target.update_dimensions()` and width recalculations to eliminate drift/flicker.
            set_macos_tray_title_fast(&tray, &formatted);
        }
    }
}

#[cfg(desktop)]
fn refresh_tray(app: &AppHandle, snapshot: &ProfileSnapshot) {
    let prev_connected = TRAY_CONNECTED.swap(snapshot.connected, Ordering::Relaxed);
    if prev_connected != snapshot.connected {
        sync_desktop_controller_metrics(app);
    }
    let Some(tray) = app.tray_by_id("billow") else {
        return;
    };
    if let Ok(menu) = tray_menu(app, snapshot) {
        let _ = tray.set_menu(Some(menu));
    }
    let _ = tray.set_tooltip(Some(tray::tooltip(snapshot, i18n::locale())));
    let next_state = tray::TrayVisualState::from_snapshot(snapshot);
    #[cfg(target_os = "macos")]
    {
        let mut last = LAST_TRAY_STATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *last != Some(next_state) {
            if let Some(icon) = tray::tray_icon_for_state(next_state) {
                let _ = tray.set_icon(Some(icon));
            }
            if let Some(cached) = tray::cached_tray_icon(next_state) {
                let _ = tray.set_icon_as_template(cached.as_template);
            }
            *last = Some(next_state);
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let (palette, theme) = {
            let store = app.state::<Store>();
            let state = lock(&store.state);
            (state.palette.clone(), state.theme.clone())
        };
        let dark = is_dark_theme(app, &theme);
        let next_key = (next_state, palette.clone(), dark);
        let mut last = LAST_TRAY_STATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if last.as_ref() != Some(&next_key) {
            if let Some(icon) = palette_tray_icon(next_state, &palette, dark)
                .or_else(|| tray::tray_icon_for_state(next_state))
            {
                let _ = tray.set_icon(Some(icon));
            }
            *last = Some(next_key);
        }
    }
    #[cfg(target_os = "macos")]
    if !macos_tray_speed_active(
        SHOW_TRAY_SPEED.load(Ordering::Relaxed),
        snapshot.connected,
    ) {
        clear_macos_tray_title(app);
    }
}

#[cfg(not(desktop))]
fn refresh_tray(_app: &AppHandle, _snapshot: &ProfileSnapshot) {}

#[cfg(desktop)]
fn has_tray(app: &AppHandle) -> bool {
    app.tray_by_id("billow").is_some()
}

#[cfg(not(desktop))]
fn has_tray(_app: &AppHandle) -> bool {
    false
}

/// macOS menu bar icons are monochrome templates the system tints for light,
/// dark and highlighted bars; Windows and Linux keep the colour app icon.
#[cfg(target_os = "macos")]
fn tray_icon(_app: &tauri::App) -> Option<tauri::image::Image<'static>> {
    tauri::image::Image::from_bytes(include_bytes!("../icons/tray-template.png")).ok()
}

#[cfg(all(desktop, not(target_os = "macos")))]
fn tray_icon(app: &tauri::App) -> Option<tauri::image::Image<'static>> {
    app.default_window_icon().map(|icon| icon.clone().to_owned())
}

#[cfg(desktop)]
fn prepare_tray(app: &tauri::App) {
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
    let handle = app.handle().clone();
    let snapshot = with_profile(&handle, |session| session.book.snapshot());
    TRAY_CONNECTED.store(snapshot.connected, Ordering::Relaxed);
    let Ok(menu) = tray_menu(&handle, &snapshot) else {
        return;
    };
    let mut builder = TrayIconBuilder::with_id("billow")
        .tooltip(tray::tooltip(&snapshot, i18n::locale()))
        .menu(&menu)
        // Left click opens the window on Windows/Linux; macOS menu bar items
        // conventionally open their menu on any click.
        .show_menu_on_left_click(cfg!(target_os = "macos"))
        .on_menu_event(|app, event| tray_action(app, event.id().as_ref()))
        .on_tray_icon_event(|tray, event| {
            if cfg!(target_os = "macos") {
                return;
            }
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main(tray.app_handle());
            }
        });
    let initial_state = tray::TrayVisualState::from_snapshot(&snapshot);
    #[cfg(not(target_os = "macos"))]
    let (initial_palette, initial_dark) = {
        let store = app.state::<Store>();
        let state = lock(&store.state);
        (state.palette.clone(), is_dark_theme(&handle, &state.theme))
    };
    #[cfg(target_os = "macos")]
    let initial_icon = tray::tray_icon_for_state(initial_state).or_else(|| tray_icon(app));
    #[cfg(not(target_os = "macos"))]
    let initial_icon = palette_tray_icon(initial_state, &initial_palette, initial_dark)
        .or_else(|| tray::tray_icon_for_state(initial_state))
        .or_else(|| tray_icon(app));
    if let Some(icon) = initial_icon {
        builder = builder.icon(icon);
    }
    #[cfg(target_os = "macos")]
    {
        builder = builder.icon_as_template(initial_state.as_template_on_macos());
    }
    if let Err(err) = builder.build(app) {
        eprintln!("Billow tray was not created: {err}");
    } else {
        #[cfg(target_os = "macos")]
        {
            *LAST_TRAY_STATE
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(initial_state);
            *MACOS_TRAY_APP
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(handle);
        }
        #[cfg(not(target_os = "macos"))]
        {
            *LAST_TRAY_STATE
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                Some((initial_state, initial_palette, initial_dark));
        }
    }
}

#[tauri::command(async)]
fn sync_tray(app: AppHandle) {
    let snapshot = with_profile(&app, |session| session.book.snapshot());
    refresh_tray(&app, &snapshot);
}

/// The global shortcut bindings, whether this platform can use them and why not (R39).
#[tauri::command(async)]
fn hotkey_settings(app: AppHandle) -> hotkeys::Settings {
    hotkeys::settings(&app)
}

/// Bind one action to a combination, or clear it with an empty string. A
/// rejected edit leaves the stored binding untouched and returns its reason.
#[tauri::command(async)]
fn set_hotkey(app: AppHandle, action: String, combo: String) -> Result<hotkeys::Settings, String> {
    hotkeys::set(&app, &action, &combo)
}

#[cfg(target_os = "macos")]
static PACKET_TUNNEL_EXITING: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "macos")]
static PACKET_TUNNEL_EXIT_READY: AtomicBool = AtomicBool::new(false);

fn release_proxy_on_exit(app: &AppHandle) {
    cancel_active_node_test(app);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    unix_probe::shutdown();
    // The macOS bridge waits for NetworkExtension callbacks on the main run
    // loop. ExitRequested performs this package's cleanup on a worker.
    if ios_vpn::mac_packet_tunnel() { return; }
    let store = app.state::<ProfileStore>();
    let mut session = lock_profiles(&store.session);
    if !shutdown::is_system_shutting_down() {
        checkpoint_traffic_history(app, &mut session);
    }
    let ProfileSession { book, runtime, proxy, tun, .. } = &mut *session;
    book.prepare_exit();
    runtime.shutdown();
    book.release_lingering_proxy(proxy);
    // Quitting lifts any Kill Switch block before the process goes (R5).
    if book.kill_switch_settings().0 {
        takeover::TunGrant::release_kill_switch(tun);
    }
}

pub(crate) fn cleanup_for_exit(app: &AppHandle) {
    shutdown::run_exit_cleanup_once(|| {
        if let Some(sync_store) = app.try_state::<SyncStore>() {
            sync_store.wake_worker();
        }
        release_proxy_on_exit(app);
        flush_traffic_history(app);
    });
}

fn on_window_event(app: &AppHandle, label: &str, event: tauri::WindowEvent) {
    if label != "main" {
        return;
    }
    match event {
        tauri::WindowEvent::Resized(size) if size.width > 0 && size.height > 0 => {
            remember_window_size(app);
            #[cfg(target_os = "windows")]
            if DESKTOP_WINDOW_VISIBLE.load(Ordering::SeqCst) {
                set_webview_memory_low(app, false);
            }
        }
        // Windows reports a minimized window as a zero-size resize.
        #[cfg(target_os = "windows")]
        tauri::WindowEvent::Resized(_) => set_webview_memory_low(app, true),
        tauri::WindowEvent::ScaleFactorChanged { .. } => remember_window_size(app),
        #[cfg(desktop)]
        tauri::WindowEvent::ThemeChanged(_) => {
            let (palette, theme) = {
                let store = app.state::<Store>();
                let state = lock(&store.state);
                (state.palette.clone(), state.theme.clone())
            };
            if theme == "system" {
                apply_native_palette(app, &palette, &theme);
            }
        }
        tauri::WindowEvent::Focused(true) => {
            #[cfg(desktop)]
            set_desktop_window_visible(app, true);
        }
        tauri::WindowEvent::Destroyed => {
            #[cfg(desktop)]
            set_desktop_window_visible(app, false);
        }
        tauri::WindowEvent::CloseRequested { api, .. } => {
            remember_window_size(app);
            let (to_tray, release_ui) = {
                let store = app.state::<Store>();
                let state = lock(&store.state);
                (state.close_to_tray, shell::releases_ui_on_close(&state))
            };
            if !APP_UPDATING.load(Ordering::SeqCst) && to_tray && has_tray(app) {
                api.prevent_close();
                let Some(window) = app.get_webview_window("main") else {
                    return;
                };
                if release_ui {
                    // Lightweight mode: destroy the webview so its memory goes
                    // back, and leave the tray, shortcuts, the kernel and
                    // background tasks running (R44).
                    RELEASING_UI.store(true, Ordering::SeqCst);
                    #[cfg(desktop)]
                    set_desktop_window_visible(app, false);
                    if let Err(err) = window.destroy() {
                        RELEASING_UI.store(false, Ordering::SeqCst);
                        eprintln!("Billow window was not released: {err}");
                    }
                    return;
                }
                let _ = window.hide();
                #[cfg(desktop)]
                set_desktop_window_visible(app, false);
                return;
            }
            release_proxy_on_exit(app);
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Android tile, widget and notification (R41)
//
// Kotlin owns the three surfaces; Rust owns the connection. A tap is handed to
// the same toggle the tray uses, and every state the surfaces render is pushed
// from here after it changed.
// ---------------------------------------------------------------------------

/// Set once the Tauri runtime exists. A tile tap before that opens the app,
/// which is also the only place the VPN permission dialog can appear (R41).
#[cfg(target_os = "android")]
static ANDROID_APP: Mutex<Option<AppHandle>> = Mutex::new(None);

/// True while a tap connects, so the tile can show 连接中 instead of the
/// disconnected state the cancelled kernel would otherwise report (R41).
#[cfg(target_os = "android")]
static ANDROID_CONNECTING: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "android")]
fn android_app() -> Option<AppHandle> {
    ANDROID_APP
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

/// Push what the tile, the widget and the notification show (R41).
#[cfg(target_os = "android")]
fn publish_android(app: &AppHandle) {
    static OBSERVED: Mutex<(bool, Option<profile::KernelSession>)> = Mutex::new((false, None));
    // Serialize snapshot and publication so a delayed JNI call cannot replace
    // a newer disconnected status while the ticker is parked.
    let mut observed = OBSERVED.lock().unwrap_or_else(|error| error.into_inner());
    let (link, launch, kill_switch) = with_profile(app, |session| {
        let kill_switch = take_kill_switch_change(&session.book);
        let mut link = session.book.link_status();
        let sample = (link.connected && current_android_metric_demand().widget_rates)
            .then(|| session.runtime.android_traffic_sample()).flatten();
        let rate = sample.and_then(|sample| sample.android_rate(std::time::Instant::now()));
        link.upload = rate.map(|(upload, _)| upload);
        link.download = rate.map(|(_, download)| download);
        let launch = link.connected.then(|| session.runtime.kernel_session()).flatten();
        if let Some(traffic) = app.try_state::<TrafficStore>() {
            // The profile lock orders the event with sample reservations and
            // the disconnect checkpoint, even with an in-flight HTTP read.
            traffic.observe_android_vpn(link.connected, launch);
        }
        (link, launch, kill_switch)
    });
    emit_kill_switch_change(app, kill_switch);
    ANDROID_LINK_CONNECTED.store(link.connected, Ordering::SeqCst);
    let (was_connected, previous_launch) =
        std::mem::replace(&mut *observed, (link.connected, launch));
    if link.connected != was_connected {
        wake_android_status();
    }
    if launch.is_some() && launch != previous_launch {
        pump_android_network(app, android_network::Queue::rearm);
    }
    // A tap that is connecting shows 连接中 instead of the state of the kernel
    // it is about to replace.
    let connecting = ANDROID_CONNECTING.load(Ordering::SeqCst);
    takeover::publish_status(takeover::AndroidStatus::of(
        &link,
        connecting,
        i18n::locale(),
    ));
}

#[cfg(not(target_os = "android"))]
fn publish_android(_app: &AppHandle) {}

fn android_screen_interactive() -> bool {
    #[cfg(target_os = "android")]
    {
        ANDROID_SCREEN_INTERACTIVE.load(Ordering::Relaxed)
    }
    #[cfg(not(target_os = "android"))]
    {
        true
    }
}

#[cfg(any(target_os = "android", test))]
struct AndroidMetricDemand {
    traffic: Option<diagnostics::TrafficCadence>,
    memory: bool,
    widget_rates: bool,
}

#[cfg(any(target_os = "android", test))]
impl AndroidMetricDemand {
    fn widget_refresh_interval(
        &self,
        connected: bool,
        native_widget_stream: bool,
    ) -> Option<std::time::Duration> {
        let seconds = if native_widget_stream { 3 } else { 2 };
        (connected && self.widget_rates).then_some(std::time::Duration::from_secs(seconds))
    }
}

#[cfg(any(target_os = "android", test))]
fn android_metric_demand(
    interactive: bool,
    activity_visible: bool,
    widget_present: bool,
) -> AndroidMetricDemand {
    use diagnostics::TrafficCadence;
    let memory = interactive && activity_visible;
    let widget_rates = interactive && widget_present;
    let traffic = if memory {
        Some(TrafficCadence::Live)
    } else if widget_rates {
        Some(TrafficCadence::Widget)
    } else {
        None
    };
    AndroidMetricDemand { traffic, memory, widget_rates }
}

#[cfg(target_os = "android")]
fn current_android_metric_demand() -> AndroidMetricDemand {
    android_metric_demand(
        android_screen_interactive(),
        ANDROID_ACTIVITY_VISIBLE.load(Ordering::Relaxed),
        ANDROID_WIDGET_PRESENT.load(Ordering::Relaxed),
    )
}

#[cfg(desktop)]
static DESKTOP_WINDOW_VISIBLE: AtomicBool = AtomicBool::new(true);
#[cfg(desktop)]
static TRAFFIC_HISTORY_ENABLED: AtomicBool = AtomicBool::new(false);
#[cfg(desktop)]
static SHOW_TRAY_SPEED: AtomicBool = AtomicBool::new(false);

/// On-demand desktop controller stream policy (R10):
/// - Visible main window: live traffic + memory watch.
/// - Hidden or released (`release_ui_on_close`) window: stop memory watch and
///   keep traffic watch only when traffic history is enabled, or on macOS when
///   menu bar live speed is enabled and Billow is actively connected.
#[cfg(any(desktop, test))]
fn desktop_metric_demand(
    window_visible: bool,
    traffic_history: bool,
    show_tray_speed: bool,
    connected: bool,
    is_macos: bool,
) -> (Option<diagnostics::TrafficCadence>, bool) {
    if window_visible {
        (Some(diagnostics::TrafficCadence::Live), true)
    } else {
        let traffic = (traffic_history
            || (is_macos && macos_tray_speed_active(show_tray_speed, connected)))
            .then_some(diagnostics::TrafficCadence::Live);
        (traffic, false)
    }
}

#[cfg(desktop)]
fn sync_desktop_controller_metrics(app: &AppHandle) {
    let app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (traffic, memory) = controller_metrics_requested();
        with_profile(&app, |session| {
            session.runtime.set_controller_metrics(traffic, memory);
        });
    });
}

#[cfg(desktop)]
fn set_desktop_window_visible(app: &AppHandle, visible: bool) {
    if DESKTOP_WINDOW_VISIBLE.swap(visible, Ordering::SeqCst) != visible {
        sync_desktop_controller_metrics(app);
    }
    #[cfg(target_os = "windows")]
    set_webview_memory_low(app, !visible);
}

#[cfg(target_os = "windows")]
static WEBVIEW_MEMORY_LOW: AtomicBool = AtomicBool::new(false);

/// A hidden or minimized window asks WebView2 to trim its renderer and GPU
/// memory; showing it restores the normal target. A recreated webview starts
/// at the normal target, so a released window resets the flag.
#[cfg(target_os = "windows")]
fn set_webview_memory_low(app: &AppHandle, low: bool) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2_19, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
        COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
    };
    use windows_core::Interface;

    let Some(window) = app.get_webview_window("main") else {
        WEBVIEW_MEMORY_LOW.store(false, Ordering::SeqCst);
        return;
    };
    if WEBVIEW_MEMORY_LOW.swap(low, Ordering::SeqCst) == low {
        return;
    }
    let level = if low {
        COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW
    } else {
        COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL
    };
    let _ = window.with_webview(move |webview| {
        // SAFETY: Tauri runs this on the UI thread that owns the controller.
        // Runtimes older than ICoreWebView2_19 keep their default target.
        unsafe {
            if let Ok(core) = webview.controller().CoreWebView2() {
                if let Ok(core) = core.cast::<ICoreWebView2_19>() {
                    let _ = core.SetMemoryUsageTargetLevel(level);
                }
            }
        }
    });
}

fn controller_metrics_requested() -> (Option<diagnostics::TrafficCadence>, bool) {
    #[cfg(target_os = "android")]
    {
        let demand = current_android_metric_demand();
        (demand.traffic, demand.memory)
    }
    #[cfg(desktop)]
    {
        desktop_metric_demand(
            DESKTOP_WINDOW_VISIBLE.load(Ordering::Relaxed),
            TRAFFIC_HISTORY_ENABLED.load(Ordering::Relaxed),
            SHOW_TRAY_SPEED.load(Ordering::Relaxed),
            TRAY_CONNECTED.load(Ordering::Relaxed),
            cfg!(target_os = "macos"),
        )
    }
    #[cfg(target_os = "ios")]
    {
        (Some(diagnostics::TrafficCadence::Live), true)
    }
}

#[cfg(any(target_os = "android", test))]
fn android_history_interval(interactive: bool, visible: bool, cumulative: bool) -> std::time::Duration {
    // Legacy controllers only give a node breakdown for open connections.
    // Keep their interactive cadence until the current kernel confirms
    // cumulative counters that include closed sessions.
    let seconds = if interactive && (visible || !cumulative) { 3 } else { 15 };
    std::time::Duration::from_secs(seconds)
}

#[cfg(target_os = "android")]
fn traffic_sample_interval(store: &TrafficStore) -> std::time::Duration {
    android_history_interval(
        android_screen_interactive(),
        ANDROID_ACTIVITY_VISIBLE.load(Ordering::Relaxed),
        store.lock().history.uses_cumulative_routes(),
    )
}

#[cfg(not(target_os = "android"))]
fn traffic_sample_interval(_: &TrafficStore) -> std::time::Duration {
    std::time::Duration::from_secs(1)
}

fn kernel_guardian_interval(connected: bool, guard_pending: bool) -> std::time::Duration {
    if guard_pending {
        return std::time::Duration::from_secs(3);
    }
    if !connected {
        return std::time::Duration::from_secs(15);
    }
    if cfg!(target_os = "android") && !android_screen_interactive() {
        std::time::Duration::from_secs(20)
    } else {
        std::time::Duration::from_secs(5)
    }
}

/// The widget displays rates even when no window exists (R41), so Rust owns
/// the status refresh.
/// Lifecycle and connection updates wake the worker. Only an interactive
/// widget needs periodic status pushes. The activity reads its own metrics.
#[cfg(target_os = "android")]
fn spawn_android_status(app: &AppHandle) {
    let handle = app.clone();
    let mut was_foreground = false;
    std::thread::spawn(move || loop {
        let demand = current_android_metric_demand();
        let wait = with_profile(&handle, |session| {
            let connected = session.book.is_connected();
            let traffic = demand.traffic.filter(|_| connected || demand.memory);
            session.runtime.set_controller_metrics(traffic, demand.memory);
            let native_widget_stream = demand.traffic == Some(diagnostics::TrafficCadence::Widget)
                && session.runtime.android_traffic_sample().is_some_and(diagnostics::TrafficRate::has_kernel_interval);
            demand.widget_refresh_interval(connected, native_widget_stream)
        });
        publish_android(&handle);
        // A visible, interactive activity requests live metrics. Resume the
        // independent recorder promptly when it enters that state as well.
        if demand.memory && !was_foreground {
            handle.state::<TrafficStore>().request_foreground_sample();
        }
        was_foreground = demand.memory;
        let (pending, wake) = &ANDROID_STATUS_WAKE;
        let pending = pending.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut pending = if let Some(wait) = wait {
            // Native widget frames wake this worker. The deadline also expires
            // stale readings when the stream goes quiet.
            wake.wait_timeout_while(pending, wait, |pending| !*pending)
                .unwrap_or_else(|poisoned| poisoned.into_inner()).0
        } else {
            wake.wait_while(pending, |pending| !*pending)
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        };
        *pending = false;
    });
}

/// Ask the running page to open `target`, or store it so a window that is not
/// loaded yet restores it — the same path the tray uses (R41).
#[cfg(target_os = "android")]
fn open_page(app: &AppHandle, target: &str) {
    let entry = resolve_entry(target);
    {
        let store = app.state::<Store>();
        let mut state = lock(&store.state);
        if state.last_entry != entry {
            state.last_entry = entry.to_string();
            persist(app, &state);
        }
    }
    let _ = app.emit("tray-navigate", target.to_string());
}

/// One tap on the Quick Settings tile or the widget switch (R41).
///
/// 0 = handled in the background, 1 = the app has to show a page (or ask for the
/// VPN permission), 2 = the runtime is not ready yet, try again after it starts.
#[cfg(target_os = "android")]
fn android_tap(in_app: bool) -> i32 {
    let Some(app) = android_app() else {
        return 2;
    };
    let (connected, has_profile) = with_profile(&app, |session| {
        (
            session.book.is_connected(),
            session.book.active_profile().is_some(),
        )
    });
    match takeover::plan_tap(
        connected,
        has_profile,
        takeover::android_has_consent(),
        in_app,
    ) {
        takeover::TapPlan::Toggle => {
            let handle = app.clone();
            tauri::async_runtime::spawn_blocking(move || {
                if !connected {
                    ANDROID_CONNECTING.store(true, Ordering::SeqCst);
                    publish_android(&handle);
                }
                let result = toggle_connection(&handle);
                ANDROID_CONNECTING.store(false, Ordering::SeqCst);
                let snapshot = match result {
                    Ok(snapshot) => snapshot,
                    Err(message) => with_profile(&handle, |session| {
                        session.book.report_failure(message)
                    }),
                };
                // A failed connect leaves the tile on 未连接 and hands the
                // reason to the notification (R41).
                publish_android(&handle);
                refresh_tray(&handle, &snapshot);
                let _ = handle.emit("profile-changed", snapshot);
            });
            0
        }
        takeover::TapPlan::OpenProfiles => {
            open_page(&app, "profiles");
            1
        }
        takeover::TapPlan::OpenForConsent => 1,
    }
}

/// `BillowVpnBridge.tap` from the tile and the widget switch (R41).
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_billow_client_BillowVpnBridge_nativeTap(
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
    in_app: i32,
) -> i32 {
    android_tap(in_app != 0)
}

/// The system revoked our VPN permission: disconnect and keep the app, the tile,
/// the widget and the notification in step (R41).
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_billow_client_BillowVpnBridge_nativeRevoked(
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
    request: i64,
) {
    let Some(app) = android_app() else {
        return;
    };
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = ANDROID_RECOVERY.lock().unwrap_or_else(|err| err.into_inner());
        let snapshot = with_session_raw(&app, |session| {
            if !takeover::android_vpn_was_closed(request) {
                return None;
            }
            ANDROID_CONNECTING.store(false, Ordering::SeqCst);
            let text = i18n::tr(i18n::Key::AndroidVpnRevoked).to_string();
            session.book.record_failure_log(&text);
            Some(disconnect_profile_session(&app, session))
        });
        if let Some(snapshot) = snapshot {
            publish_android(&app);
            refresh_tray(&app, &snapshot);
            let _ = app.emit("profile-changed", snapshot);
        }
    });
}

/// Connection state of the last Android publish, read by the widget's mode
/// buttons without waiting for the profile lock (R8).
#[cfg(target_os = "android")]
static ANDROID_LINK_CONNECTED: AtomicBool = AtomicBool::new(false);

/// `BillowVpnBridge.nativeSetMode(mode: String): Int` (R8): 0 = accepted,
/// 2 = not ready. The switch itself runs off the caller's thread.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_billow_client_BillowVpnBridge_nativeSetMode(
    mut env: jni::JNIEnv,
    _class: jni::objects::JClass,
    mode: jni::objects::JString,
) -> jni::sys::jint {
    let mode: String = if mode.is_null() {
        String::new()
    } else {
        env.get_string(&mode).ok().map(Into::into).unwrap_or_default()
    };
    let Some(app) = android_app() else { return 2 };
    if android_mode_ready(&mode, ANDROID_LINK_CONNECTED.load(Ordering::SeqCst)) != 0 {
        return 2;
    }
    tauri::async_runtime::spawn_blocking(move || {
        android_set_mode(&app, &mode);
    });
    0
}

/// The system destroyed BillowVpnService while its tunnel was still active.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_billow_client_BillowVpnBridge_nativeServiceDestroyed(
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
    request: i64,
) {
    let Some(app) = android_app() else {
        return;
    };
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = ANDROID_RECOVERY.lock().unwrap_or_else(|err| err.into_inner());
        let snapshot = with_session_raw(&app, |session| {
            let ProfileSession { book, runtime, proxy, tun, vpn } = session;
            if !book.is_connected() || !takeover::android_vpn_was_closed(request) {
                return None;
            }
            let text = i18n::tr(i18n::Key::AndroidVpnServiceDestroyed).to_string();
            book.record_failure_log(&text);
            if runtime.running() {
                book.restart_kernel(runtime, proxy, tun, vpn).ok()
            } else {
                book.recover_crashed_kernel(runtime, proxy, tun, vpn)
            }
        });
        if let Some(snapshot) = snapshot {
            publish_android(&app);
            refresh_tray(&app, &snapshot);
            let _ = app.emit("profile-changed", snapshot);
        }
    });
}

#[cfg(target_os = "android")]
static ANDROID_RECOVERY: Mutex<()> = Mutex::new(());

#[cfg(target_os = "android")]
static ANDROID_SCREEN_INTERACTIVE: AtomicBool = AtomicBool::new(true);

#[cfg(target_os = "android")]
static ANDROID_ACTIVITY_VISIBLE: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "android")]
static ANDROID_WIDGET_PRESENT: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "android")]
static ANDROID_STATUS_WAKE: (Mutex<bool>, std::sync::Condvar) =
    (Mutex::new(false), std::sync::Condvar::new());

#[cfg(target_os = "android")]
fn wake_android_status() {
    let (pending, wake) = &ANDROID_STATUS_WAKE;
    *pending.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = true;
    wake.notify_one();
}

/// A fresh metrics sample can resume parked network delivery even with no widget.
#[cfg(target_os = "android")]
fn android_traffic_available() {
    if let Some(app) = android_app() {
        pump_android_network(&app, android_network::Queue::rearm);
    }
}

/// Serialize wake checks and handovers so a concurrent read-only probe cannot drop a roam.
#[cfg(target_os = "android")]
fn recover_android_connection(app: AppHandle, change: diagnostics::AndroidRecovery, id: Option<u64>) -> bool {
    let _guard = ANDROID_RECOVERY.lock().unwrap_or_else(|err| err.into_inner());
    let connection = with_profile(&app, |session| {
        session.book.is_connected().then(|| {
            let endpoint = ProfileBook::controller_of(&mut session.runtime);
            let instance = session.runtime.identity().and_then(|identity| identity.instance);
            (endpoint, session.book.engine(), session.runtime.kernel_session(), instance)
        })
    });
    let Some((endpoint, engine, launch, instance)) = connection else { return false };
    if endpoint.as_ref().is_some_and(|ep| {
        diagnostics::android_event_acknowledged(ep, change, engine == Engine::Rust, id, instance.as_deref())
    }) {
        return with_profile(&app, |session| {
            session.book.is_connected() && session.runtime.kernel_session() == launch
        });
    }

    if matches!(change, diagnostics::AndroidRecovery::Offline | diagnostics::AndroidRecovery::Sleep) { return false; }

    // Give a waking or GC-paused kernel a brief breather before tearing down a live VPN.
    if let Some(ep) = endpoint.as_ref() {
        std::thread::sleep(std::time::Duration::from_millis(400));
        if diagnostics::controller_responds(ep) {
            return matches!(change, diagnostics::AndroidRecovery::Check);
        }
    }

    let snapshot = with_session_raw(&app, |session| {
        let ProfileSession { book, runtime, proxy, tun, vpn } = session;
        if !book.is_connected() || runtime.kernel_session() != launch || ProfileBook::controller_of(runtime) != endpoint {
            return None;
        }
        if !runtime.running() {
            return book.recover_crashed_kernel(runtime, proxy, tun, vpn);
        }
        // Recheck before replacing a live tunnel after a slow or interrupted request.
        if endpoint.as_ref().is_some_and(diagnostics::controller_responds) {
            return None;
        }
        let text = i18n::tr(i18n::Key::AndroidControllerUnresponsive).to_string();
        book.record_failure_log(&text);
        book.restart_kernel(runtime, proxy, tun, vpn).ok()
    });
    if let Some(snapshot) = snapshot {
        publish_android(&app);
        refresh_tray(&app, &snapshot);
        let _ = app.emit("profile-changed", snapshot);
    }
    false
}

#[cfg(target_os = "android")]
static ANDROID_NETWORK_QUEUE: std::sync::LazyLock<(Mutex<android_network::Queue>, std::sync::Condvar)> =
    std::sync::LazyLock::new(Default::default);

#[cfg(target_os = "android")]
pub(crate) fn android_kernel_network_state() -> android_network::KernelNetworkState {
    ANDROID_NETWORK_QUEUE.0.lock().unwrap_or_else(|error| error.into_inner()).kernel_state()
}

/// The Kotlin looper captures the monotonic boot clock before calling the host.
/// Each retry uses the original sequence across ambiguous HTTP failures.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_billow_client_BillowVpnBridge_nativeNetworkChanged(
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
    kind: i32,
    elapsed_nanos: i64,
) {
    use diagnostics::AndroidRecovery::{Dns, Route, Offline, Resume, Sleep};
    let change = match kind {
        0 => Dns,
        1 => Route,
        2 => Offline,
        3 => Resume,
        5 => Sleep,
        4 => Route,
        _ => return,
    };
    let Some(app) = android_app() else { return; };
    if kind == 1 || kind == 3 || kind == 4 {
        request_webdav_sync_check(&app);
    }
    pump_android_network(&app, |queue, now| {
        let id = elapsed_nanos.max(1) as u64;
        if kind == 4 {
            queue.online_baseline(id, now);
        } else {
            queue.submit(change, id, now);
        }
    });
}

#[cfg(target_os = "android")]
fn pump_android_network(app: &AppHandle, update: impl FnOnce(&mut android_network::Queue, std::time::Instant)) {
    use android_network::Work;
    use std::time::Instant;
    let (lock, signal) = &*ANDROID_NETWORK_QUEUE;
    let mut queue = lock.lock().unwrap_or_else(|e| e.into_inner());
    update(&mut queue, Instant::now());
    if queue.running { signal.notify_one(); return; }
    if matches!(queue.next(Instant::now()), Work::Idle) { return; }
    queue.running = true;
    drop(queue);
    let app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut queue = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            match queue.next(Instant::now()) {
                Work::Send(event) => {
                    drop(queue);
                    let ack = recover_android_connection(app.clone(), event.change, Some(event.id));
                    queue = lock.lock().unwrap_or_else(|e| e.into_inner());
                    queue.finish(event, ack, Instant::now());
                }
                Work::Wait(delay) => {
                    queue = signal.wait_timeout(queue, delay).unwrap_or_else(|e| e.into_inner()).0;
                }
                Work::Idle => { queue.running = false; return; }
            }
        }
    });
}

/// App resumed to foreground: verify the kernel is still alive if marked connected.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_billow_client_BillowVpnBridge_nativeResumeCheck(
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
) {
    let Some(app) = android_app() else {
        return;
    };
    tauri::async_runtime::spawn_blocking(move || {
        if recover_android_connection(app.clone(), diagnostics::AndroidRecovery::Check, None) {
            pump_android_network(&app, android_network::Queue::rearm);
        }
    });
}

/// Screen interactive state changed: refresh widget immediately on wake, back off when off.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_billow_client_BillowVpnBridge_nativeScreenInteractive(
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
    interactive: i32,
) {
    let is_on = interactive != 0;
    if ANDROID_SCREEN_INTERACTIVE.swap(is_on, Ordering::SeqCst) != is_on {
        wake_android_status();
        if is_on && let Some(app) = android_app() {
            pump_android_network(&app, android_network::Queue::rearm);
        }
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_billow_client_BillowVpnBridge_nativeActivityVisible(
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
    visible: i32,
) {
    let visible = visible != 0;
    if ANDROID_ACTIVITY_VISIBLE.swap(visible, Ordering::SeqCst) != visible {
        wake_android_status();
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_billow_client_BillowVpnBridge_nativeWidgetPresent(
    _env: *mut std::ffi::c_void,
    _class: *mut std::ffi::c_void,
    present: i32,
) {
    let present = present != 0;
    if ANDROID_WIDGET_PRESENT.swap(present, Ordering::SeqCst) != present {
        wake_android_status();
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_app_billow_client_WifiSceneMonitor_nativeWifiSsidChanged(
    mut env: jni::JNIEnv,
    _class: jni::objects::JClass,
    ssid: jni::objects::JString,
    permission: jni::objects::JString,
) {
    let ssid_text: Option<String> = if ssid.is_null() {
        None
    } else {
        env.get_string(&ssid).ok().map(Into::into)
    };
    let perm_text: String = if permission.is_null() {
        String::new()
    } else {
        env.get_string(&permission).ok().map(Into::into).unwrap_or_default()
    };
    let perm = wifi_scene::PermissionState::from_str_lossy(&perm_text);
    let handle = ANDROID_APP.lock().ok().and_then(|slot| slot.clone());
    if let Some(app) = handle {
        // Offload off Android's mainHandler thread so locking ProfileStore or
        // toggling VPN never blocks the UI thread or causes ANRs.
        tauri::async_runtime::spawn_blocking(move || {
            handle_observed_wifi_scene(&app, ssid_text.as_deref(), perm);
        });
    }
}

// ─────────────── Wi-Fi Scene, Auto-Sync & iOS Intents Runtime (R5/R6/R7) ───────────────

struct WifiSceneRuntime {
    machine: wifi_scene::WifiSceneMachine,
    #[allow(dead_code)]
    debounce_running: bool,
}

struct WifiSceneStore {
    runtime: Mutex<WifiSceneRuntime>,
}

struct SyncStore {
    cursor_path: std::path::PathBuf,
    cursor: Mutex<sync::SyncCursor>,
    debouncer: Mutex<sync::SyncDebouncer>,
    syncing: AtomicBool,
    check_requested: AtomicBool,
    wake: (Mutex<u64>, std::sync::Condvar),
}

impl SyncStore {
    fn wake_worker(&self) {
        let (lock, cvar) = &self.wake;
        let mut seq = lock_mutex(lock);
        *seq = seq.wrapping_add(1);
        cvar.notify_one();
    }

    fn reset_backoff(&self) {
        let mut cursor = lock_mutex(&self.cursor);
        if cursor.next_retry_after_ms.is_some() || cursor.consecutive_failures > 0 {
            cursor.next_retry_after_ms = None;
            cursor.consecutive_failures = 0;
            let _ = sync::write_cursor(&self.cursor_path, &cursor);
        }
    }

    fn request_check(&self) {
        self.check_requested.store(true, Ordering::Release);
        self.wake_worker();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyncWaitPlan {
    Park,
    RunNow,
    Wait(std::time::Duration),
}

#[allow(clippy::too_many_arguments)]
fn plan_sync_wait(
    enabled: bool,
    has_url: bool,
    has_conflict: bool,
    check_requested: bool,
    backoff_remaining: Option<std::time::Duration>,
    debounce_remaining: Option<std::time::Duration>,
    last_check: Option<std::time::Instant>,
    interval: std::time::Duration,
    now: std::time::Instant,
) -> SyncWaitPlan {
    if !enabled || !has_url || has_conflict {
        return SyncWaitPlan::Park;
    }
    if let Some(backoff) = backoff_remaining.filter(|delay| !delay.is_zero()) {
        return SyncWaitPlan::Wait(backoff);
    }
    if check_requested || last_check.is_none() {
        return SyncWaitPlan::RunNow;
    }
    if let Some(rem) = debounce_remaining {
        if rem.is_zero() {
            return SyncWaitPlan::RunNow;
        }
        let periodic_rem = last_check
            .map(|prev| interval.saturating_sub(now.saturating_duration_since(prev)))
            .unwrap_or(std::time::Duration::ZERO);
        return SyncWaitPlan::Wait(rem.min(periodic_rem));
    }
    let periodic_rem = last_check
        .map(|prev| interval.saturating_sub(now.saturating_duration_since(prev)))
        .unwrap_or(std::time::Duration::ZERO);
    if periodic_rem.is_zero() {
        SyncWaitPlan::RunNow
    } else {
        SyncWaitPlan::Wait(periodic_rem)
    }
}

#[cfg(target_os = "ios")]
static IOS_APP: Mutex<Option<AppHandle>> = Mutex::new(None);

#[allow(dead_code)]
pub(crate) fn win_service_install_context(
    app: &AppHandle,
) -> Result<win_service::ServiceInstallContext, String> {
    let client_exe = std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .map_err(|e| format!("无法定位当前程序路径: {e}"))?;
    let mut config_roots = Vec::new();
    let mut home_roots = Vec::new();
    if let Ok(dir) = profiles_dir(app) {
        let canonical = dir.canonicalize().unwrap_or(dir);
        config_roots.push(canonical.clone());
        home_roots.push(canonical);
    }
    if let Some(home) = kernel_home(app) {
        home_roots.push(home.canonicalize().unwrap_or(home));
    }
    let mihomo_kernels_root = if Engine::packaged() == Some(Engine::Rust) {
        None
    } else {
        kernel_dir(app).ok().map(|d| d.canonicalize().unwrap_or(d))
    };
    let rust_kernel_source = if Engine::packaged() == Some(Engine::Mihomo) {
        None
    } else {
        rust_kernel_path(app).map(|p| p.canonicalize().unwrap_or(p))
    };
    Ok(win_service::ServiceInstallContext {
        client_exe,
        mihomo_kernels_root,
        rust_kernel_source,
        allowed_config_roots: config_roots,
        allowed_home_roots: home_roots,
    })
}

fn prepare_wifi_scene(app: &tauri::App) {
    let settings = {
        let store = app.state::<Store>();
        lock(&store.state).wifi_scene.clone()
    };
    let enabled = settings.enabled;
    app.manage(WifiSceneStore {
        runtime: Mutex::new(WifiSceneRuntime {
            machine: wifi_scene::WifiSceneMachine::new(settings.clone()),
            debounce_running: false,
        }),
    });
    #[cfg(target_os = "android")]
    if enabled {
        wifi_scene::start_android_monitor();
    }
    #[cfg(target_os = "ios")]
    {
        if let Ok(mut slot) = IOS_APP.lock() {
            *slot = Some(app.handle().clone());
        }
        let handle = app.handle().clone();
        std::thread::spawn(move || {
            // Respect a prior manual disconnect on iOS: only clear stale rules
            // when disabled/empty, or sync when the tunnel is already connected.
            if !settings.enabled || settings.trusted_ssids.is_empty() {
                let _ = wifi_scene::sync_ios_on_demand(&settings, None);
            } else if ios_vpn::engine_states()
                .ok()
                .is_some_and(|rows| rows.iter().any(|row| row.connected))
            {
                let _ = wifi_scene::sync_ios_on_demand(&settings, None);
            }
            let snapshot = with_profile(&handle, |session| session.book.snapshot());
            sync_ios_shortcuts_index(&snapshot);
        });
    }
    let _ = enabled;
}

fn prepare_sync(app: &tauri::App) {
    let data_dir = app
        .path()
        .app_data_dir()
        .unwrap_or_else(|_| std::env::temp_dir().join(format!("billow-sync-{}", std::process::id())));
    let path = sync::cursor_path(&data_dir);
    let cursor = sync::read_cursor(&path);
    app.manage(SyncStore {
        cursor_path: path,
        cursor: Mutex::new(cursor),
        debouncer: Mutex::new(sync::SyncDebouncer::new(sync::LOCAL_DEBOUNCE)),
        syncing: AtomicBool::new(false),
        check_requested: AtomicBool::new(false),
        wake: (Mutex::new(0), std::sync::Condvar::new()),
    });
}

fn webdav_auto_sync_is_enabled(app: &AppHandle) -> bool {
    app.try_state::<Store>().is_some_and(|store| {
        let state = lock(&store.state);
        state.webdav_auto_sync && !state.webdav_url.trim().is_empty()
    })
}

fn request_webdav_sync_check(app: &AppHandle) {
    if !webdav_auto_sync_is_enabled(app) {
        return;
    }
    if let Some(sync_store) = app.try_state::<SyncStore>() {
        sync_store.reset_backoff();
        sync_store.request_check();
    }
}

/// Lightweight background WebDAV bidirectional auto-sync worker (R6).
/// Parks on a Condvar with zero CPU/network overhead whenever auto-sync is off,
/// unconfigured, or paused on conflict; wakes immediately on debounced local
/// edits, network recovery, setting updates, or periodic check intervals.
fn spawn_webdav_sync_worker(app: &AppHandle) {
    let handle = app.clone();
    std::thread::spawn(move || {
        // Brief startup grace period so initial profile/window setup settles.
        std::thread::sleep(std::time::Duration::from_secs(2));
        let mut last_check: Option<std::time::Instant> = None;
        loop {
            let Some(sync_store) = handle.try_state::<SyncStore>() else {
                break;
            };
            // Capture the wake sequence BEFORE checking shutdown or reading any
            // Store/cursor/debouncer state so a concurrent wake_worker() cannot
            // be lost between state inspection and entering wait_while (TOCTOU fix).
            let observed = *lock_mutex(&sync_store.wake.0);
            if shutdown::is_system_shutting_down() {
                break;
            }
            let (enabled, has_url, interval_mins) = {
                let store = handle.state::<Store>();
                let state = lock(&store.state);
                (
                    state.webdav_auto_sync,
                    !state.webdav_url.trim().is_empty(),
                    shell::resolve_sync_interval_mins(state.webdav_sync_interval_mins),
                )
            };
            let now_ms = diagnostics::now_ms();
            let (has_conflict, backoff_remaining) = {
                let cursor = lock_mutex(&sync_store.cursor);
                let backoff = cursor
                    .next_retry_after_ms
                    .and_then(|retry_at| retry_at.checked_sub(now_ms))
                    .filter(|&ms| ms > 0)
                    .map(std::time::Duration::from_millis);
                (cursor.conflict.is_some(), backoff)
            };
            let check_requested = sync_store.check_requested.load(Ordering::Acquire);
            let now = std::time::Instant::now();
            let debounce_remaining = lock_mutex(&sync_store.debouncer).remaining(now);
            let interval = std::time::Duration::from_secs(u64::from(interval_mins) * 60);

            match plan_sync_wait(
                enabled,
                has_url,
                has_conflict,
                check_requested,
                backoff_remaining,
                debounce_remaining,
                last_check,
                interval,
                now,
            ) {
                SyncWaitPlan::Park => {
                    let (lock, cvar) = &sync_store.wake;
                    let seq_guard = lock_mutex(lock);
                    drop(
                        cvar.wait_while(seq_guard, |s| {
                            *s == observed && !shutdown::is_system_shutting_down()
                        })
                        .unwrap_or_else(|poisoned| poisoned.into_inner()),
                    );
                }
                SyncWaitPlan::Wait(delay) => {
                    let (lock, cvar) = &sync_store.wake;
                    let seq_guard = lock_mutex(lock);
                    drop(
                        cvar.wait_timeout_while(seq_guard, delay, |s| {
                            *s == observed && !shutdown::is_system_shutting_down()
                        })
                        .unwrap_or_else(|poisoned| poisoned.into_inner()),
                    );
                }
                SyncWaitPlan::RunNow => {
                    if shutdown::suppress_background_work() {
                        std::thread::sleep(std::time::Duration::from_secs(2));
                        continue;
                    }
                    sync_store.check_requested.store(false, Ordering::Release);
                    match run_webdav_sync_once(&handle, false, None) {
                        Ok((_, sync::SyncOutcome::BackoffSkipped)) => {
                            // Keep debouncer & last_check intact; if skipped due to an
                            // in-flight manual sync rather than cursor backoff, yield briefly.
                            let has_backoff =
                                lock_mutex(&sync_store.cursor).next_retry_after_ms.is_some();
                            if !has_backoff {
                                std::thread::sleep(std::time::Duration::from_millis(500));
                            }
                        }
                        Ok(_) => {
                            let _ = lock_mutex(&sync_store.debouncer)
                                .take_if_ready(std::time::Instant::now());
                            last_check = Some(std::time::Instant::now());
                        }
                        Err(_) => {
                            let has_backoff =
                                lock_mutex(&sync_store.cursor).next_retry_after_ms.is_some();
                            if has_backoff {
                                // Retry immediately when exponential backoff expires or recovery resets it.
                                last_check = None;
                            } else {
                                let _ = lock_mutex(&sync_store.debouncer)
                                    .take_if_ready(std::time::Instant::now());
                                last_check = Some(std::time::Instant::now());
                            }
                        }
                    }
                }
            }
        }
    });
}

fn lock_mutex<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn wifi_scene_is_enabled(app: &AppHandle) -> bool {
    app.try_state::<WifiSceneStore>()
        .is_some_and(|store| lock_mutex(&store.runtime).machine.enabled())
}

fn wifi_scene_needs_fast_poll(app: &AppHandle) -> bool {
    app.try_state::<WifiSceneStore>()
        .is_some_and(|store| lock_mutex(&store.runtime).machine.has_pending_transition())
}

fn current_connection_and_mode(app: &AppHandle) -> (bool, String) {
    with_profile(app, |session| {
        let connected = session.book.is_connected();
        let mode = session
            .book
            .snapshot()
            .mode
            .unwrap_or_else(|| "rule".to_string());
        (connected, mode)
    })
}

fn note_wifi_scene_manual_override(app: &AppHandle) {
    let Some(store) = app.try_state::<WifiSceneStore>() else {
        return;
    };
    let status = {
        let mut rt = lock_mutex(&store.runtime);
        rt.machine.note_manual_override();
        rt.machine.status()
    };
    let _ = app.emit("wifi-scene-changed", status);
}

#[allow(dead_code)]
pub(crate) fn wifi_scene_status_snapshot(app: &AppHandle) -> wifi_scene::WifiSceneStatus {
    let Some(store) = app.try_state::<WifiSceneStore>() else {
        return wifi_scene::WifiSceneMachine::new(shell::WifiSceneSettings::default()).status();
    };
    let (probe_needed, current_enabled) = {
        let rt = lock_mutex(&store.runtime);
        (rt.machine.status().current_ssid.is_none(), rt.machine.enabled())
    };
    if !cfg!(target_os = "ios") && (current_enabled || probe_needed) {
        let probe = wifi_scene::probe_wifi();
        // Side-effect-free display refresh: never advances state transitions or
        // discards WifiSceneEffect during a read-only status query.
        let mut rt = lock_mutex(&store.runtime);
        rt.machine
            .record_probe_for_display(probe.ssid.as_deref(), probe.permission);
        return rt.machine.status();
    }
    lock_mutex(&store.runtime).machine.status()
}

#[allow(dead_code)]
pub(crate) fn update_wifi_scene_settings(
    app: &AppHandle,
    settings: shell::WifiSceneSettings,
) -> Result<wifi_scene::WifiSceneStatus, String> {
    let normalized = settings.normalized();
    {
        let store = app.state::<Store>();
        let mut state = lock(&store.state);
        state.wifi_scene = normalized.clone();
        persist(app, &state);
    }
    notify_sync_local_change(app);

    #[cfg(target_os = "ios")]
    wifi_scene::sync_ios_on_demand(&normalized, None)?;

    #[cfg(target_os = "android")]
    if normalized.enabled {
        wifi_scene::start_android_monitor();
    } else {
        wifi_scene::stop_android_monitor();
    }

    let (connected, mode) = current_connection_and_mode(app);
    let (effect, status) = {
        let store = app.state::<WifiSceneStore>();
        let mut rt = lock_mutex(&store.runtime);
        let effect = rt.machine.update_settings(normalized, connected, &mode);
        (effect, rt.machine.status())
    };
    apply_wifi_scene_effect(app, effect);
    let _ = app.emit("wifi-scene-changed", &status);
    Ok(status)
}

#[cfg(target_os = "ios")]
fn sync_ios_on_demand_from_store(app: &AppHandle) {
    let settings = {
        let store = app.state::<Store>();
        lock(&store.state).wifi_scene.clone()
    };
    if settings.enabled {
        let _ = wifi_scene::sync_ios_on_demand(&settings, None);
    }
}

#[allow(dead_code)]
fn handle_observed_wifi_scene(
    app: &AppHandle,
    ssid: Option<&str>,
    permission: wifi_scene::PermissionState,
) {
    let Some(store) = app.try_state::<WifiSceneStore>() else {
        return;
    };
    let (connected, mode) = current_connection_and_mode(app);
    let (effect, status, should_spawn_debouncer) = {
        let mut rt = lock_mutex(&store.runtime);
        let effect = rt.machine.observe(
            ssid,
            permission,
            std::time::Instant::now(),
            connected,
            &mode,
        );
        let spawn = if rt.machine.has_pending_transition() && !rt.debounce_running {
            rt.debounce_running = true;
            true
        } else {
            false
        };
        (effect, rt.machine.status(), spawn)
    };
    apply_wifi_scene_effect(app, effect);
    let _ = app.emit("wifi-scene-changed", &status);

    // On event-driven platforms (Android), loop until every back-to-back SSID
    // transition finishes its 3s debounce window; clear `debounce_running`
    // under the machine lock only when no pending transition remains.
    if should_spawn_debouncer {
        let handle = app.clone();
        std::thread::spawn(move || loop {
            let Some(store) = handle.try_state::<WifiSceneStore>() else {
                break;
            };
            if shutdown::suppress_background_work() {
                lock_mutex(&store.runtime).debounce_running = false;
                break;
            }
            let remaining = {
                let mut rt = lock_mutex(&store.runtime);
                match rt.machine.pending_debounce_remaining(std::time::Instant::now()) {
                    None => {
                        rt.debounce_running = false;
                        break;
                    }
                    Some(rem) => rem,
                }
            };
            if !remaining.is_zero() {
                std::thread::sleep(remaining + std::time::Duration::from_millis(50));
                continue;
            }
            let (connected, mode) = current_connection_and_mode(&handle);
            let (effect, status, keep_looping) = {
                let mut rt = lock_mutex(&store.runtime);
                let effect = rt
                    .machine
                    .poll_debounce(std::time::Instant::now(), connected, &mode);
                let more = rt.machine.has_pending_transition();
                if !more {
                    rt.debounce_running = false;
                }
                (effect, rt.machine.status(), more)
            };
            apply_wifi_scene_effect(&handle, effect);
            let _ = handle.emit("wifi-scene-changed", &status);
            if !keep_looping {
                break;
            }
        });
    }
}

#[cfg(all(desktop, not(target_os = "android"), not(target_os = "ios")))]
fn poll_desktop_wifi_scene(app: &AppHandle) {
    if !wifi_scene_is_enabled(app) || shutdown::suppress_background_work() {
        return;
    }
    let probe = wifi_scene::probe_wifi();
    let Some(store) = app.try_state::<WifiSceneStore>() else {
        return;
    };
    let (connected, mode) = current_connection_and_mode(app);
    let (effect, status) = {
        let mut rt = lock_mutex(&store.runtime);
        let mut effect = rt.machine.observe(
            probe.ssid.as_deref(),
            probe.permission,
            std::time::Instant::now(),
            connected,
            &mode,
        );
        if effect == wifi_scene::WifiSceneEffect::None {
            effect = rt
                .machine
                .poll_debounce(std::time::Instant::now(), connected, &mode);
        }
        (effect, rt.machine.status())
    };
    apply_wifi_scene_effect(app, effect);
    let _ = app.emit("wifi-scene-changed", &status);
}

fn apply_wifi_scene_effect(app: &AppHandle, effect: wifi_scene::WifiSceneEffect) {
    match effect {
        wifi_scene::WifiSceneEffect::None => {}
        wifi_scene::WifiSceneEffect::SwitchMode { mode, reason } => {
            let snapshot = with_session(app, |session| {
                let ProfileSession { book, runtime, .. } = session;
                book.record_info_log(&reason);
                book.set_outbound_mode(&mode, runtime)
            });
            refresh_tray(app, &snapshot);
            publish_android(app);
            let _ = app.emit("profile-changed", snapshot);
        }
        wifi_scene::WifiSceneEffect::Disconnect { reason } => {
            cancel_active_node_test(app);
            let snapshot = with_session(app, |session| {
                session.book.record_info_log(&reason);
                disconnect_profile_session(app, session)
            });
            refresh_tray(app, &snapshot);
            publish_android(app);
            let _ = app.emit("profile-changed", snapshot);
        }
        wifi_scene::WifiSceneEffect::Reconnect { mode, reason } => {
            let snapshot = with_session(app, |session| {
                let ProfileSession {
                    book,
                    runtime,
                    proxy,
                    tun,
                    vpn,
                } = session;
                book.record_info_log(&reason);
                let mut snap = book.connect(runtime, proxy, tun, vpn);
                if let Some(ref target_mode) = mode {
                    snap = book.set_outbound_mode(target_mode, runtime);
                }
                snap
            });
            refresh_tray(app, &snapshot);
            publish_android(app);
            let _ = app.emit("profile-changed", snapshot);
        }
    }
}

pub(crate) fn notify_sync_local_change(app: &AppHandle) {
    let enabled = app
        .try_state::<Store>()
        .is_some_and(|store| {
            let state = lock(&store.state);
            state.webdav_auto_sync && !state.webdav_url.trim().is_empty()
        });
    if !enabled {
        return;
    }
    if let Some(store) = app.try_state::<SyncStore>() {
        if lock_mutex(&store.debouncer).mark_dirty(std::time::Instant::now()) {
            store.wake_worker();
        }
    }
}

struct SyncSuppressGuard<'a> {
    store: &'a SyncStore,
}

impl Drop for SyncSuppressGuard<'_> {
    fn drop(&mut self) {
        lock_mutex(&self.store.debouncer).set_suppressed(false);
    }
}

#[allow(dead_code)]
pub(crate) fn sync_status_snapshot(app: &AppHandle) -> sync::SyncStatus {
    let shell = {
        let store = app.state::<Store>();
        lock(&store.state).clone()
    };
    let local_hash = current_backup(app)
        .ok()
        .map(|file| backup::canonical_content_hash(&file));
    let Some(sync_store) = app.try_state::<SyncStore>() else {
        return sync::build_status(
            &shell,
            &sync::SyncCursor::default(),
            false,
            local_hash.as_deref(),
            &secret_store::PlatformSecretStore,
        );
    };
    let cursor = lock_mutex(&sync_store.cursor).clone();
    let syncing = sync_store.syncing.load(Ordering::Acquire);
    sync::build_status(
        &shell,
        &cursor,
        syncing,
        local_hash.as_deref(),
        &secret_store::PlatformSecretStore,
    )
}

#[allow(dead_code)]
fn apply_remote_sync_backup(
    app: &AppHandle,
    mut file: backup::BackupFile,
) -> Result<String, String> {
    let sync_store = app.try_state::<SyncStore>();
    let _suppress = sync_store.as_deref().map(|s| {
        lock_mutex(&s.debouncer).set_suppressed(true);
        SyncSuppressGuard { store: s }
    });

    // R3/R6: always capture an automatic local protection snapshot before applying remote state.
    with_profile(app, |session| {
        let _ = session.book.capture_auto_sync_snapshot();
    });

    let shell_before = {
        let store = app.state::<Store>();
        lock(&store.state).clone()
    };
    let profiles_before = with_profile(app, |session| session.book.backup_state());
    backup::merge_platform(&mut file, &backup_platform(), &profiles_before, &shell_before);
    let shell_after = file.shell.apply(&shell_before);

    let (mihomo, rust) = engine_paths(app);
    let client = subscription_client(app);
    cancel_active_node_test(app);
    let outcome = {
        let store = app.state::<ProfileStore>();
        let mut session = lock_profiles(&store.session);
        prepare_runtime_paths(&mut session, mihomo, rust);
        let ProfileSession {
            book,
            runtime,
            proxy,
            tun,
            vpn,
        } = &mut *session;
        match book.restore_backup(file.profiles, &client, runtime) {
            Ok(snapshot) => {
                book.apply_release(proxy, tun, vpn);
                book.reconcile_system_proxy(proxy);
                Ok(snapshot)
            }
            Err(reason) => Err(reason),
        }
    };
    let restored = match outcome {
        Ok(snapshot) => snapshot,
        Err(reason) => {
            return Err(i18n::tr_args(
                i18n::Key::BackupRestoreFailed,
                &[("reason", &reason)],
            ));
        }
    };

    let path = shell_path(app)?;
    if let Err(error) = write_shell_state(&path, &shell_after) {
        let _ = with_profile(app, |session| {
            let ProfileSession {
                book,
                runtime,
                proxy,
                ..
            } = session;
            let undone = book.restore_backup(profiles_before, &client, runtime);
            book.reconcile_system_proxy(proxy);
            undone
        });
        return Err(i18n::tr_args(
            i18n::Key::BackupRestoreFailed,
            &[("reason", &error)],
        ));
    }
    {
        let store = app.state::<Store>();
        let mut state = lock(&store.state);
        *state = shell_after.clone();
        if let Some(traffic) = app.try_state::<TrafficStore>() {
            traffic.set_enabled(state.traffic_history);
        }
        #[cfg(desktop)]
        {
            TRAFFIC_HISTORY_ENABLED.store(state.traffic_history, Ordering::Relaxed);
            SHOW_TRAY_SPEED.store(state.show_tray_speed, Ordering::Relaxed);
        }
    }
    apply_feature_flags(app);
    #[cfg(target_os = "android")]
    if shell_after.wifi_scene.enabled != shell_before.wifi_scene.enabled {
        if shell_after.wifi_scene.enabled {
            wifi_scene::start_android_monitor();
        } else {
            wifi_scene::stop_android_monitor();
        }
    }
    if let Some(wifi_store) = app.try_state::<WifiSceneStore>() {
        let (connected, mode) = current_connection_and_mode(app);
        let (effect, status) = {
            let mut rt = lock_mutex(&wifi_store.runtime);
            let effect = rt
                .machine
                .update_settings(shell_after.wifi_scene.clone(), connected, &mode);
            (effect, rt.machine.status())
        };
        apply_wifi_scene_effect(app, effect);
        let _ = app.emit("wifi-scene-changed", status);
    }
    #[cfg(target_os = "ios")]
    if !shell_after.wifi_scene.enabled
        || shell_after.wifi_scene.trusted_ssids.is_empty()
        || ios_vpn::engine_states()
            .ok()
            .is_some_and(|rows| rows.iter().any(|row| row.connected))
    {
        let _ = wifi_scene::sync_ios_on_demand(&shell_after.wifi_scene, None);
    }
    #[cfg(desktop)]
    sync_desktop_controller_metrics(app);
    #[cfg(desktop)]
    {
        use tauri_plugin_global_shortcut::GlobalShortcutExt;
        for (action, combo) in &shell_before.hotkeys {
            if shell_after.hotkeys.get(action) != Some(combo) {
                let _ = app.global_shortcut().unregister(combo.as_str());
            }
        }
    }
    hotkeys::prepare(app);
    i18n::apply_preference(&shell_after.language);
    apply_native_theme(app, &shell_after.theme);
    apply_native_palette(app, &shell_after.palette, &shell_after.theme);
    refresh_tray(app, &restored);
    sync_ios_shortcuts_index(&restored);
    let _ = app.emit("profile-changed", &restored);
    let _ = app.emit("shell-changed", ShellInfo::of(&shell_after));

    let post_backup = current_backup(app)?;
    Ok(backup::canonical_content_hash(&post_backup))
}

#[allow(dead_code)]
pub(crate) fn run_webdav_sync_once(
    app: &AppHandle,
    manual: bool,
    explicit_passphrase: Option<String>,
) -> Result<(sync::SyncStatus, sync::SyncOutcome), String> {
    let sync_store = app
        .try_state::<SyncStore>()
        .ok_or_else(|| "自动同步状态尚未初始化".to_string())?;
    if sync_store.syncing.swap(true, Ordering::AcqRel) {
        return Ok((sync_status_snapshot(app), sync::SyncOutcome::BackoffSkipped));
    }
    let _ = app.emit("sync-state-changed", sync_status_snapshot(app));

    let result = (|| {
        let account = webdav_account(app);
        let (encrypted, max_remote) = {
            let store = app.state::<Store>();
            let state = lock(&store.state);
            (state.webdav_sync_encrypted, state.webdav_sync_max_remote)
        };
        let passphrase = match explicit_passphrase.filter(|s| !s.is_empty()) {
            Some(p) => Some(p),
            None if encrypted => {
                secret_store::get(secret_store::WEBDAV_SYNC_PASSPHRASE_KEY)
                    .map_err(|err| err.to_string())?
            }
            None => None,
        };
        let local_file = current_backup(app)?;
        let local_is_empty = local_file.profiles.profiles.is_empty()
            && local_file.profiles.custom_nodes.nodes.is_empty();
        let ctx = sync::SyncContext {
            local_file,
            local_is_empty,
            encrypted,
            passphrase,
            max_remote,
            now_ms: diagnostics::now_ms(),
            manual,
            cursor_path: &sync_store.cursor_path,
        };
        let transport = sync::WebDavSyncTransport::new(&account);
        let mut cursor = lock_mutex(&sync_store.cursor).clone();
        let outcome = sync::run_sync_cycle(&transport, &mut cursor, &ctx, &mut |remote_file| {
            apply_remote_sync_backup(app, remote_file)
        });
        *lock_mutex(&sync_store.cursor) = cursor;
        outcome
    })();

    sync_store.syncing.store(false, Ordering::Release);
    let status = sync_status_snapshot(app);
    let _ = app.emit("sync-state-changed", &status);
    result.map(|outcome| (status, outcome))
}

pub(crate) fn resolve_webdav_sync_conflict_inner(
    app: &AppHandle,
    resolution: sync::ConflictResolution,
    explicit_passphrase: Option<String>,
) -> Result<sync::SyncStatus, String> {
    let sync_store = app
        .try_state::<SyncStore>()
        .ok_or_else(|| "自动同步状态尚未初始化".to_string())?;
    if sync_store.syncing.swap(true, Ordering::AcqRel) {
        return Err("正在同步中，请稍候重试".to_string());
    }
    let _ = app.emit("sync-state-changed", sync_status_snapshot(app));

    let result = (|| {
        let account = webdav_account(app);
        let (encrypted, max_remote) = {
            let store = app.state::<Store>();
            let state = lock(&store.state);
            (state.webdav_sync_encrypted, state.webdav_sync_max_remote)
        };
        let passphrase = match explicit_passphrase.filter(|s| !s.is_empty()) {
            Some(p) => Some(p),
            None if encrypted => {
                secret_store::get(secret_store::WEBDAV_SYNC_PASSPHRASE_KEY)
                    .map_err(|err| err.to_string())?
            }
            None => None,
        };
        let local_file = current_backup(app)?;
        let local_is_empty = local_file.profiles.profiles.is_empty();
        let ctx = sync::SyncContext {
            local_file,
            local_is_empty,
            encrypted,
            passphrase,
            max_remote,
            now_ms: diagnostics::now_ms(),
            manual: true,
            cursor_path: &sync_store.cursor_path,
        };
        let transport = sync::WebDavSyncTransport::new(&account);
        let mut cursor = lock_mutex(&sync_store.cursor).clone();
        let res = sync::resolve_conflict(
            resolution,
            &transport,
            &mut cursor,
            &ctx,
            &mut |remote_file| apply_remote_sync_backup(app, remote_file),
        );
        *lock_mutex(&sync_store.cursor) = cursor;
        res
    })();

    sync_store.syncing.store(false, Ordering::Release);
    let status = sync_status_snapshot(app);
    let _ = app.emit("sync-state-changed", &status);
    result.map(|_| status)
}

fn sync_ios_shortcuts_index(snapshot: &ProfileSnapshot) {
    #[cfg(target_os = "ios")]
    {
        let index = ios_vpn::build_shortcuts_index(snapshot, diagnostics::now_ms());
        let _ = ios_vpn::update_shortcuts_index(index);
    }
    #[cfg(not(target_os = "ios"))]
    {
        let _ = snapshot;
    }
}

#[allow(dead_code)]
struct HeadlessIosKernel {
    engine: Engine,
}

impl KernelLaunch for HeadlessIosKernel {
    fn start_or_reload(&mut self, _config_yaml: &str) -> Result<(), String> {
        Ok(())
    }

    fn stop_kernel(&mut self) {}

    fn running(&mut self) -> bool {
        false
    }

    fn engine(&self) -> Engine {
        self.engine
    }

    fn set_engine(&mut self, engine: Engine) {
        self.engine = engine;
    }

    fn select_proxy(&mut self, _group: &str, _node: &str) -> Result<(), String> {
        Err("VPN is not running".to_string())
    }
}

#[allow(dead_code)]
fn execute_ios_intent_with_book(
    request: ios_vpn::IosIntentRequest,
    book: &mut ProfileBook,
    runtime: &mut ProcessRuntime,
    connected_engine: Option<&str>,
    live_version: Option<&str>,
    stage_ios: impl FnOnce(&str, Option<&str>, bool) -> Result<ios_vpn::IosPrepareResult, ios_vpn::IosVpnError>,
) -> ios_vpn::IosIntentResponse {
    match request {
        ios_vpn::IosIntentRequest::SetMode { mode } => {
            let trimmed = mode.trim().to_ascii_lowercase();
            if !matches!(trimmed.as_str(), "rule" | "global" | "direct") {
                return ios_vpn::IosIntentResponse::err(
                    8,
                    format!("Unsupported outbound mode '{mode}'"),
                );
            }
            let snap = book.set_outbound_mode(&trimmed, runtime);
            let rust = connected_engine == Some("rust")
                || Engine::packaged() == Some(Engine::Rust)
                || book.engine() == Engine::Rust;
            if let Some(failure) = snap.failure {
                // If the loopback controller wasn't reachable while VPN is connected,
                // persist was skipped; stage the updated config and ask Swift to reload.
                if connected_engine.is_some() {
                    let mut offline = ProcessRuntime::new(std::env::temp_dir());
                    let _ = book.set_outbound_mode(&trimmed, &mut offline);
                    if let Ok(yaml) = book.effective_config() {
                        if let Ok(prepared) = stage_ios(&yaml, None, rust) {
                            let reconnect = rust && live_version != Some(prepared.version.as_str());
                            return ios_vpn::IosIntentResponse::ok(ios_vpn::IosIntentPayload {
                                message: Some(format!("Billow mode set to {trimmed}.")),
                                needs_reload: Some(!reconnect),
                                needs_reconnect: Some(reconnect),
                                version: Some(prepared.version),
                            });
                        }
                    }
                }
                return ios_vpn::IosIntentResponse::err(0, failure);
            }
            // Best-effort restage App Group config.yaml so subsequent background
            // ConnectBillowVPNIntent or On-Demand starts use the updated outbound mode.
            if let Ok(yaml) = book.effective_config() {
                let _ = stage_ios(&yaml, None, rust);
            }
            ios_vpn::IosIntentResponse::ok(ios_vpn::IosIntentPayload {
                message: Some(format!("Billow mode set to {trimmed}.")),
                needs_reload: Some(false),
                needs_reconnect: Some(false),
                version: None,
            })
        }
        ios_vpn::IosIntentRequest::SwitchProfile {
            profile_id,
            profile_name,
        } => {
            let mut proxy = takeover::host_proxy();
            let mut tun = takeover::host_tun();
            let mut vpn = takeover::host_vpn();
            let client = HttpSubscriptionClient::new();

            let target_id = if profile_id == "__custom__" {
                "__custom__".to_string()
            } else {
                let current_snap = book.snapshot();
                if current_snap.profiles.iter().any(|p| p.id == profile_id) {
                    profile_id.clone()
                } else if let Some(ref name) = profile_name {
                    match current_snap
                        .profiles
                        .iter()
                        .find(|p| p.name.eq_ignore_ascii_case(name.trim()))
                    {
                        Some(found) => found.id.clone(),
                        None => {
                            return ios_vpn::IosIntentResponse::err(
                                2,
                                format!("Profile '{profile_id}' not found"),
                            );
                        }
                    }
                } else {
                    return ios_vpn::IosIntentResponse::err(
                        2,
                        format!("Profile '{profile_id}' not found"),
                    );
                }
            };

            let mut headless = HeadlessIosKernel {
                engine: book.engine(),
            };
            let snap = if target_id == "__custom__" {
                match book.use_custom_profile(&mut headless) {
                    Ok(s) => s,
                    Err(err) => return ios_vpn::IosIntentResponse::err(0, err),
                }
            } else {
                let s = book.enable(&target_id, &client, &mut headless);
                book.apply_release(&mut proxy, &mut tun, &mut vpn);
                book.reconcile_system_proxy(&mut proxy);
                s
            };
            if let Some(failure) = snap.failure {
                return ios_vpn::IosIntentResponse::err(0, failure);
            }
            let display = profile_name
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    snap.profiles
                        .iter()
                        .find(|p| p.id == target_id)
                        .map(|p| p.name.clone())
                })
                .unwrap_or_else(|| target_id.clone());

            let rust = connected_engine == Some("rust")
                || Engine::packaged() == Some(Engine::Rust)
                || book.engine() == Engine::Rust;
            let yaml = match book.effective_config() {
                Ok(yaml) => yaml,
                Err(err) => return ios_vpn::IosIntentResponse::err(0, err),
            };
            match stage_ios(&yaml, None, rust) {
                Ok(prepared) => {
                    let is_connected = connected_engine.is_some();
                    let reconnect =
                        is_connected && rust && live_version != Some(prepared.version.as_str());
                    let reload = is_connected && !reconnect;
                    ios_vpn::IosIntentResponse::ok(ios_vpn::IosIntentPayload {
                        message: Some(format!("Switched Billow profile to {display}.")),
                        needs_reload: Some(reload),
                        needs_reconnect: Some(reconnect),
                        version: Some(prepared.version),
                    })
                }
                Err(err) => ios_vpn::IosIntentResponse::err(err.code, err.message),
            }
        }
        ios_vpn::IosIntentRequest::SelectNode { group, node } => {
            let snap = book.select_node(&group, &node, runtime);
            if let Some(err) = snap.nodes_error.or(snap.failure) {
                return ios_vpn::IosIntentResponse::err(0, err);
            }
            ios_vpn::IosIntentResponse::ok(ios_vpn::IosIntentPayload {
                message: Some(format!("Selected {node} in {group}.")),
                needs_reload: Some(false),
                needs_reconnect: Some(false),
                version: None,
            })
        }
    }
}

#[cfg(target_os = "ios")]
fn resolve_ios_headless_dirs() -> Result<(std::path::PathBuf, PacketStaging), String> {
    let home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .ok_or_else(|| "iOS HOME directory unavailable".to_string())?;
    let primary_id = if Engine::packaged() == Some(Engine::Rust) {
        "app.billow.client.rust"
    } else {
        "app.billow.client"
    };
    let app_support = home.join("Library").join("Application Support");
    let primary_profiles = app_support.join(primary_id).join("profiles");
    let fallback_profiles = app_support.join("app.billow.client").join("profiles");
    let profiles_dir = if primary_profiles.join("profiles.json").is_file() {
        primary_profiles
    } else if fallback_profiles.join("profiles.json").is_file() {
        fallback_profiles
    } else {
        std::fs::create_dir_all(&primary_profiles).map_err(|e| e.to_string())?;
        primary_profiles
    };
    let cache = home.join("Library").join("Caches").join(primary_id);
    let _ = std::fs::create_dir_all(&cache);
    let geo = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|p| p.join("runtime/geo")))
        .unwrap_or_else(|| home.join("runtime/geo"));
    let kernel_home = resources::kernel_home().unwrap_or_else(|| profiles_dir.clone());
    Ok((
        profiles_dir,
        PacketStaging {
            home: kernel_home,
            geo,
            cache,
            geo_sources: Vec::new(),
        },
    ))
}

#[cfg(target_os = "ios")]
fn execute_ios_intent_json(raw_json: &str) -> String {
    let request: ios_vpn::IosIntentRequest = match serde_json::from_str(raw_json) {
        Ok(req) => req,
        Err(err) => {
            return ios_vpn::IosIntentResponse::err(8, format!("Invalid intent request: {err}"))
                .to_json();
        }
    };

    let live_engines = ios_vpn::engine_states().ok().unwrap_or_default();
    let live_connected = live_engines.iter().find(|row| row.connected);
    let connected_engine = live_connected.map(|row| row.engine.as_str());
    let live_version = live_connected.and_then(|row| row.version.as_deref());

    let live_app = IOS_APP.lock().ok().and_then(|slot| slot.clone());
    if let Some(app) = live_app {
        let (response, snapshot) = with_profile(&app, |session| {
            let ProfileSession { book, runtime, .. } = session;
            book.sync_packet_tunnel_view(runtime, live_connected, false);
            let resp = execute_ios_intent_with_book(
                request,
                book,
                runtime,
                connected_engine,
                live_version,
                |yaml, version, rust| {
                    PacketStaging::new(&app)?.prepare_ios(yaml, version, connected_engine, rust)
                },
            );
            (resp, book.snapshot())
        });
        sync_ios_shortcuts_index(&snapshot);
        let _ = app.emit("profile-changed", snapshot);
        return response.to_json();
    }

    let (profiles_dir, staging) = match resolve_ios_headless_dirs() {
        Ok(dirs) => dirs,
        Err(err) => return ios_vpn::IosIntentResponse::err(0, err).to_json(),
    };
    let mut book = ProfileBook::open(&profiles_dir);
    let mut runtime = ProcessRuntime::new(&profiles_dir);
    book.sync_packet_tunnel_view(&mut runtime, live_connected, false);
    let response = execute_ios_intent_with_book(
        request,
        &mut book,
        &mut runtime,
        connected_engine,
        live_version,
        |yaml, version, rust| staging.prepare_ios(yaml, version, connected_engine, rust),
    );
    sync_ios_shortcuts_index(&book.snapshot());
    response.to_json()
}

/// Headless C-ABI entry point invoked by `BillowVPNIntents.swift` for
/// background Apple Shortcuts / Siri execution (`openAppWhenRun = false`).
#[cfg(target_os = "ios")]
#[unsafe(no_mangle)]
pub extern "C" fn billow_ios_intent_execute(
    request: *const std::ffi::c_char,
) -> *mut std::ffi::c_char {
    let reply = if request.is_null() {
        ios_vpn::IosIntentResponse::err(8, "Empty intent request").to_json()
    } else {
        let raw = unsafe { std::ffi::CStr::from_ptr(request) }.to_string_lossy();
        execute_ios_intent_json(&raw)
    };
    let sanitized = reply.replace('\0', "");
    std::ffi::CString::new(sanitized)
        .map(std::ffi::CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

#[cfg(target_os = "ios")]
#[unsafe(no_mangle)]
pub extern "C" fn billow_ios_intent_free(pointer: *mut std::ffi::c_char) {
    if !pointer.is_null() {
        unsafe {
            drop(std::ffi::CString::from_raw(pointer));
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(target_os = "windows")]
    if win_service::run_service_if_requested() { return; }
    #[cfg(target_os = "windows")]
    if elevation::run_helper_if_requested() { return; }
    #[cfg(target_os = "windows")]
    shutdown::configure_main_process();
    let builder = tauri::Builder::default().plugin(tauri_plugin_opener::init());
    // The single-instance plugin must come before deep links (R44): a second
    // launch hands its arguments over and exits, and the deep-link feature lets
    // the running instance stage a `billow://` link it was started with.
    #[cfg(desktop)]
    let autostart = {
        let builder = tauri_plugin_autostart::Builder::new().arg("--autostart");
        if engine::Engine::packaged() == Some(engine::Engine::Rust) {
            builder.app_name("Billow-Rust")
        } else {
            builder
        }
    };
    #[cfg(desktop)]
    let builder = builder
        .plugin(
            tauri_plugin_single_instance::Builder::new()
                .callback(|app, _argv, _cwd| {
                    // Bring the running window back, recreating it when
                    // lightweight mode released it (R44).
                    let handle = app.clone();
                    let _ = app.run_on_main_thread(move || show_main(&handle));
                })
                .build(),
        )
        .plugin(tauri_plugin_deep_link::init());
    #[cfg(not(desktop))]
    let builder = builder.plugin(tauri_plugin_deep_link::init());
    #[cfg(desktop)]
    let builder = builder
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        // Global shortcuts (R39) and the notification a failed action sends.
        .plugin(tauri_plugin_global_shortcut::Builder::new().build())
        .plugin(tauri_plugin_notification::init())
        .plugin(autostart.build());
    builder
        .invoke_handler(tauri::generate_handler![
            app_update::check_mobile_app_update,
            prepare_app_update,
            ios_vpn::ios_vpn_engines,
            ios_vpn::ios_vpn_active_version,
            ios_vpn::ios_vpn_selected,
            ios_vpn::ios_vpn_prepare,
            ios_vpn::ios_vpn_select,
            ios_vpn::ios_vpn_connect,
            ios_vpn_connect_with_tuning,
            ios_vpn::ios_vpn_disconnect,
            ios_vpn::ios_vpn_status,
            ios_vpn::ios_vpn_reload,
            ios_vpn_reload_with_tuning,
            ios_vpn::ios_vpn_prune,
            ios_vpn_prepare_active,
            shell_state,
            set_theme,
            set_palette,
            set_language,
            set_last_entry,
            set_favorite_nodes,
            set_home_pinned_groups,
            kernel_state,
            kernel_engines,
            set_kernel_engine,
            set_kernel_channel,
            connect_kernel,
            profile_state,
            add_subscription_profile,
            add_local_profile,
            stage_install_link,
            confirm_install_link,
            cancel_install_link,
            enable_profile,
            update_profile,
            save_profile_override,
            preview_profile_override,
            preview_full_override_pipeline,
            reorder_profiles,
            reorder_custom_nodes,
            save_override_item,
            delete_override_item,
            set_override_item_enabled,
            reorder_override_items,
            set_profile_overrides,
            confirm_override_script,
            preview_override_item,
            refresh_override_item,
            save_visual_rules,
            add_visual_rule,
            preview_visual_rules,
            list_snapshots,
            create_manual_snapshot,
            snapshot_diff,
            rollback_snapshot,
            delete_snapshot,
            clear_snapshots,
            preview_custom_nodes_import,
            import_custom_nodes,
            save_custom_node,
            delete_custom_node,
            set_custom_node_enabled,
            set_custom_nodes_overlay,
            save_landing_rules,
            use_custom_profile,
            test_custom_node,
            test_all_custom_nodes,
            export_node_share,
            connect_session,
            disconnect_session,
            set_system_proxy,
            set_tun_enabled,
            exclude_package,
            include_package,
            set_app_rules,
            select_profile_node,
            unfix_profile_group,
            test_profile_group,
            test_failed_nodes,
            cancel_node_test,
            set_node_query,
            set_node_sort,
            set_connection_query,
            set_log_filter,
            set_runtime_log_level,
            set_outbound_mode,
            delete_profile,
            duplicate_profile,
            export_profile_yaml,
            composite_profile_save,
            resync_composite_profile,
            node_detail,
            list_desktop_processes,
            set_desktop_app_split,
            rename_profile,
            set_profile_source,
            set_profile_user_agent,
            set_profile_interval,
            set_profile_age_key,
            profile_content,
            effective_config,
            config_overview,
            lan_address,
            save_profile_content,
            refresh_profile,
            refresh_all_profiles,
            save_kernel_settings,
            test_all_nodes,
            test_node,
            close_connection,
            close_connections,
            export_connections,
            tailscale_login,
            tailscale_status,
            tailscale_ping,
            tailscale_logout,
            dns_query,
            dns_compare_query,
            exit_ip,
            kernel_rules,
            match_rule,
            set_rule_disabled,
            clear_logs,
            export_logs,
            export_backup,
            inspect_backup_text,
            diff_backup_text,
            diff_remote_backup,
            restore_backup_text,
            webdav_settings,
            set_webdav_settings,
            clear_webdav_settings,
            test_webdav,
            upload_backup,
            list_remote_backups,
            restore_remote_backup,
            inspect_remote_backup,
            delete_remote_backup,
            delete_all_remote_backups,
            webdav_sync_status,
            set_webdav_sync_settings,
            set_webdav_sync_passphrase,
            clear_webdav_sync_passphrase,
            trigger_webdav_sync,
            resolve_webdav_sync_conflict,
            clear_notice,
            refresh_kernel,
            app_info,
            open_data_dir,
            win_service_status,
            install_win_service,
            repair_win_service,
            restart_win_service,
            uninstall_win_service,
            wifi_scene_status,
            set_wifi_scene_settings,
            request_wifi_scene_permission,
            set_autostart,
            set_app_behavior,
            set_exit_ip_auto,
            traffic_history,
            set_traffic_history,
            clear_traffic_history,
            traffic_insights,
            traffic_detail,
            clear_traffic_insights,
            set_exit_ip_details,
            set_insecure_node_marks,
            set_traffic_insights,
            set_home_today_usage,
            service_probe,
            service_probe_group,
            cancel_service_probe,
            bandwidth_test,
            cancel_bandwidth_test,
            leak_test,
            kill_switch_status,
            set_kill_switch,
            restore_network,
            set_profile_auto_options,
            restore_auto_hidden,
            export_traffic_stats,
            sync_tray,
            hotkey_settings,
            set_hotkey,
            flush_cache,
            restart_kernel,
            kernel_gc,
            kernel_providers,
            provider_action,
            upgrade_geo,
            open_uwp_tool,
            list_uwp_apps,
            save_uwp_exemptions,
            linux_tun_status,
            authorize_linux_tun,
            provider_detail,
            geo_files
        ])
        .setup(move |app| {
            #[cfg(target_os = "ios")]
            if let Some(window) = app.get_webview_window("main") {
                window.with_webview(|webview| {
                    unsafe extern "C" { fn billow_configure_ios_gestures(view: *mut std::ffi::c_void); }
                    // Tauri supplies the live WKWebView on its UI thread.
                    unsafe { billow_configure_ios_gestures(webview.inner()) };
                })?;
            }
            prepare_shell(app);
            prepare_kernel(app);
            prepare_profiles(app);
            // Populate ANDROID_APP before starting WifiSceneMonitor so its
            // immediate initial SSID/permission JNI callback is never dropped.
            #[cfg(target_os = "android")]
            if let Ok(mut slot) = ANDROID_APP.lock() {
                *slot = Some(app.handle().clone());
            }
            prepare_wifi_scene(app);
            prepare_sync(app);
            prepare_traffic_history(app);
            #[cfg(target_os = "windows")]
            shutdown::spawn_windows_shutdown_listener(app.handle().clone());
            spawn_auto_update(app.handle());
            spawn_webdav_sync_worker(app.handle());
            #[cfg(desktop)]
            {
                prepare_tray(app);
                let (init_palette, init_theme) = {
                    let store = app.state::<Store>();
                    let state = lock(&store.state);
                    (state.palette.clone(), state.theme.clone())
                };
                apply_native_palette(app.handle(), &init_palette, &init_theme);
                // Bindings from the previous run come back before the window loads (R39).
                hotkeys::prepare(app.handle());
                let (silent, release_ui) = {
                    let store = app.state::<Store>();
                    let state = lock(&store.state);
                    (state.silent_start, shell::releases_ui_on_close(&state))
                };
                let autostarted = std::env::args().any(|arg| arg == "--autostart");
                #[cfg(target_os = "macos")]
                let autostarted = autostarted || (ios_vpn::mac_packet_tunnel()
                    && ios_vpn::mac_login_item("launchedAtLogin").unwrap_or(false));
                #[cfg(target_os = "macos")]
                if ios_vpn::mac_packet_tunnel() {
                    use tauri_plugin_autostart::ManagerExt;
                    let legacy = app.autolaunch();
                    if legacy.is_enabled().unwrap_or(false)
                        && ios_vpn::mac_login_item("enableLoginItem").unwrap_or(false)
                    {
                        let _ = legacy.disable();
                    }
                }
                if silent && autostarted {
                    if let Some(window) = app.get_webview_window("main") {
                        set_desktop_window_visible(app.handle(), false);
                        // Lightweight mode keeps no webview in the background,
                        // so a silent start releases it like a close does (R44).
                        if release_ui && has_tray(app.handle()) {
                            RELEASING_UI.store(true, Ordering::SeqCst);
                            if window.destroy().is_err() {
                                RELEASING_UI.store(false, Ordering::SeqCst);
                                let _ = window.hide();
                            }
                        } else {
                            let _ = window.hide();
                        }
                    }
                }
            }
            spawn_kernel_guardian(app.handle());
            spawn_traffic_recorder(app.handle());
            // The tile and widget exist without a window, so they get their
            // first status as soon as the runtime is up (R41).
            #[cfg(target_os = "android")]
            {
                publish_android(app.handle());
                spawn_android_status(app.handle());
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building Billow")
        .run(|app, event| match event {
            tauri::RunEvent::WindowEvent { label, event, .. } => on_window_event(app, &label, event),
            // Lightweight mode leaves no window, which normally means "quit".
            // Only the request raised by our own destroy is ignored; Quit and
            // Cmd+Q still exit (R44).
            tauri::RunEvent::ExitRequested { api, code, .. } => {
                if code.is_none() && RELEASING_UI.swap(false, Ordering::SeqCst) {
                    api.prevent_exit();
                    return;
                }
                #[cfg(target_os = "macos")]
                if ios_vpn::mac_packet_tunnel() && !PACKET_TUNNEL_EXIT_READY.load(Ordering::Acquire) {
                    api.prevent_exit();
                    if !PACKET_TUNNEL_EXITING.swap(true, Ordering::AcqRel) {
                        let app = app.clone();
                        tauri::async_runtime::spawn_blocking(move || {
                            let failure = with_profile(&app, |session| {
                                match session.runtime.disconnect_packet_tunnel() {
                                    Ok(()) => session.book.prepare_exit(),
                                    Err(error) if code.unwrap_or(0) == 0 => {
                                        return Some(session.book.report_failure(error));
                                    }
                                    Err(error) => {
                                        session.book.prepare_exit();
                                        eprintln!("Packet Tunnel disconnect on quit: {error}");
                                    }
                                }
                                None
                            });
                            if let Some(snapshot) = failure {
                                PACKET_TUNNEL_EXITING.store(false, Ordering::Release);
                                refresh_tray(&app, &snapshot);
                                show_main(&app);
                                let _ = app.emit("profile-changed", snapshot);
                                return;
                            }
                            PACKET_TUNNEL_EXIT_READY.store(true, Ordering::Release);
                            app.exit(code.unwrap_or(0));
                        });
                    }
                }
            }
            // Clicking the Dock icon (or relaunching from Finder/Launchpad) while the
            // window sits hidden or released brings it back.
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen { has_visible_windows, .. } => {
                if !has_visible_windows {
                    show_main(app);
                }
            }
            // Dock "Quit", Cmd+Q and system logout skip the window close path;
            // never leave the OS proxy pointing at a kernel that is gone.
            tauri::RunEvent::Exit => {
                cleanup_for_exit(app);
                #[cfg(target_os = "windows")]
                shutdown::terminate_current_process_if_shutting_down();
            }
            _ => {}
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_ip_cancellation_handles_early_and_in_flight_requests_independently() {
        let mut runs = ExitIpRuns::default();
        let first = runs.begin(12).unwrap();
        runs.cancel(13);
        assert!(runs.begin(13).is_none());
        assert!(!first.load(Ordering::SeqCst));
        let next = runs.begin(14).unwrap();
        runs.cancel(12);
        assert!(first.load(Ordering::SeqCst));
        assert!(!next.load(Ordering::SeqCst));
    }

    #[test]
    fn profile_poll_skips_unchanged_node_rows_and_sends_live_changes() {
        let mut snapshot = ProfileSnapshot {
            node_catalog: vec![nodes::NodeGroupView {
                name: "Daily".into(),
                now: "Node 0".into(),
                nodes: (0..1000).map(|index| nodes::NodeItemView {
                    name: format!("Node {index}"),
                    selected: index == 0,
                    ..Default::default()
                }).collect(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let full = snapshot.clone().with_node_catalog_revision(None);
        let revision = full.node_catalog_revision.as_deref().unwrap();

        snapshot.download = Some(4224);
        let update = snapshot.clone().with_node_catalog_revision(Some(revision));
        assert!(update.node_catalog.is_empty());
        assert_eq!(update.node_catalog_revision.as_deref(), Some(revision));
        assert_eq!(update.download, Some(4224));
        let full_bytes = serde_json::to_vec(&full).unwrap().len();
        let update_bytes = serde_json::to_vec(&update).unwrap().len();
        assert!(update_bytes < full_bytes / 10, "full={full_bytes}, update={update_bytes}");

        snapshot.node_catalog[0].nodes[0].delay_ms = Some(46);
        let changed = snapshot.with_node_catalog_revision(Some(revision));
        assert_ne!(changed.node_catalog_revision.as_deref(), Some(revision));
        assert_eq!(changed.node_catalog[0].nodes[0].delay_ms, Some(46));

        let removed = ProfileSnapshot::default().with_node_catalog_revision(Some(revision));
        assert!(removed.node_catalog.is_empty());
        assert_ne!(removed.node_catalog_revision.as_deref(), Some(revision));
    }

    #[test]
    fn apple_geo_stages_downloads_and_preserves_the_extensions_other_databases() {
        let root = tempfile::tempdir().unwrap();
        let mut staging = PacketStaging {
            home: root.path().join("home"),
            geo: root.path().join("bundle"),
            cache: root.path().join("cache"),
            geo_sources: Vec::new(),
        };
        let live = root.path().join("app-group/.billow-geodata");
        for dir in [&staging.home, &staging.geo, &live] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let downloaded = b"\x0a\x0e\x0a\x02ZZ\x12\x08\x0a\x04\x0a\0\0\0\x10\x08";
        let previous = b"previous\xab\xcd\xefMaxMind.commetadata";
        std::fs::write(staging.home.join("geoip.dat"), downloaded).unwrap();
        std::fs::write(live.join("GeoIP.dat"), b"old geoip").unwrap();
        std::fs::write(staging.geo.join("GeoSite.dat"), b"bundled").unwrap();
        std::fs::write(live.join("GeoSite.dat"), b"live site").unwrap();
        let stale = b"stale\xab\xcd\xefMaxMind.commetadata";
        for name in ["Country.mmdb", "ASN.mmdb"] {
            std::fs::write(staging.geo.join(name), b"bundle\xab\xcd\xefMaxMind.commetadata").unwrap();
            std::fs::write(staging.home.join(name), stale).unwrap();
            std::fs::write(live.join(name), previous).unwrap();
        }
        let files = resources::geo_files(Some(&staging.home));
        let updates = [0, 3].map(|index| resources::GeoUpdate {
            file: files[index].clone(),
            mirror: None,
            error: (index == 3).then(|| "network".into()),
            sync: None,
        });
        staging.set_geo_updates(Some(&live), &updates);
        let check = |path: &str| {
            let path = std::path::Path::new(path);
            assert_eq!(std::fs::read(path.join("GeoIP.dat")).unwrap(), downloaded);
            assert_eq!(std::fs::read(path.join("GeoSite.dat")).unwrap(), b"live site");
            assert_eq!(std::fs::read(path.join("Country.mmdb")).unwrap(), previous);
            assert_eq!(std::fs::read(path.join("ASN.mmdb")).unwrap(), previous);
            assert!(path.join("config.yaml").is_file());
        };
        // The macOS reload and disconnected prepare both use this callback.
        staging.with_staged_rust_resources("mode: rule", |_, path| {
            check(path);
            Ok(())
        }).unwrap();
        for engine in [Engine::Rust, Engine::Mihomo] {
            let result = staging.prepare_ios_with("mode: rule", None, Some(engine.as_str()), engine == Engine::Rust,
                |version, path, target, identify| {
                    assert_eq!(target, Some(engine.as_str()));
                    assert_eq!(identify, engine == Engine::Rust);
                    check(path);
                    Ok(ios_vpn::IosPrepareResult { version: version.to_owned(), engines: vec![engine.as_str().into()], files: 5 })
                });
            assert!(result.is_ok(), "{result:?}");
        }
        assert_eq!(std::fs::read(live.join("GeoIP.dat")).unwrap(), b"old geoip");
        assert_eq!(std::fs::read(staging.home.join("ASN.mmdb")).unwrap(), stale);
    }

    #[test]
    fn packet_staging_uses_compact_json_when_it_preserves_yaml_values() {
        let marker = "# Billow packet configuration JSON v1\n";
        let value: serde_yaml::Value = serde_yaml::from_str(
            "first: &original [1, true, '000001', 'é 🌊', 1.2345678901234567]\nsecond: *original\n",
        ).unwrap();
        let compact = serialize_packet_config(&value, true).unwrap();
        assert!(compact.starts_with(marker));
        let old_reader: serde_yaml::Value = serde_yaml::from_str(&compact).unwrap();
        assert_eq!(old_reader, value);
        assert!(!serialize_packet_config(&value, false).unwrap().starts_with(marker));

        for yaml in [
            "value: !tag example",
            "value: {1: first, '1': second}",
            "value: .inf",
            "value: \"\\u2028\\u0080\"",
        ] {
            let value: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
            let staged = serialize_packet_config(&value, true).unwrap();
            assert!(!staged.starts_with(marker), "{yaml}");
            assert_eq!(serde_yaml::from_str::<serde_yaml::Value>(&staged).unwrap(), value, "{yaml}");
        }
    }

    #[test]
    fn packet_staging_keeps_same_named_providers_distinct_and_confines_paths() {
        let root = std::env::temp_dir().join(format!("billow-stage-providers-{}", std::process::id()));
        let home = root.join("home");
        let staging = root.join("stage");
        for directory in ["a", "b"] {
            let dir = home.join(directory);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("list.yaml"), directory).unwrap();
        }
        let mut config = serde_yaml::Value::Null;
        config["rule-providers"]["a"]["path"] = "b/../a/list.yaml".into();
        config["rule-providers"]["b"]["path"] = home.join("b/list.yaml").to_str().unwrap().into();
        config["rule-providers"]["b"]["type"] = "file".into();
        config["rule-providers"]["b"]["path-in-bundle"] = "geo/geosite/b.mrs".into();
        std::fs::write(home.join("bundlemrs.7z"), b"resource archive").unwrap();
        config["proxy-providers"]["../name"]["path"] = "a/list.yaml".into();
        config["proxy-providers"]["pending"]["path"] = "downloads/config.yaml".into();
        stage_provider_files(&mut config, &home, &staging).unwrap();
        assert_eq!(std::fs::read(staging.join("BundleMRS.7z")).unwrap(), b"resource archive");
        let first = config["rule-providers"]["a"]["path"].as_str().unwrap();
        let second = config["rule-providers"]["b"]["path"].as_str().unwrap();
        let proxy = config["proxy-providers"]["../name"]["path"].as_str().unwrap();
        assert_ne!(first, second);
        assert_ne!(first, proxy);
        for (path, content) in [(first, "a"), (second, "b"), (proxy, "a")] {
            assert!(path.starts_with("providers/") && path.ends_with("/list.yaml"));
            assert_eq!(std::fs::read_to_string(staging.join(path)).unwrap(), content);
        }
        let pending = staging.join(config["proxy-providers"]["pending"]["path"].as_str().unwrap());
        assert_ne!(pending, staging.join("config.yaml"));
        assert!(pending.parent().unwrap().is_dir() && !pending.exists());
        let generated = config.clone();
        stage_provider_files(&mut config, &staging, &root.join("restaged")).unwrap();
        assert_eq!(config, generated);

        let outside = root.join("outside.yaml");
        std::fs::write(&outside, "private").unwrap();
        for path in ["../outside.yaml", outside.to_str().unwrap()] {
            config["rule-providers"]["a"]["path"] = path.into();
            assert!(stage_provider_files(&mut config, &home, &staging).is_err());
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, home.join("linked.yaml")).unwrap();
            config["rule-providers"]["a"]["path"] = "linked.yaml".into();
            assert!(stage_provider_files(&mut config, &home, &staging).is_err());
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    fn failed(reason: &str) -> ProfileSnapshot {
        ProfileSnapshot {
            failure: Some(reason.to_string()),
            ..ProfileSnapshot::default()
        }
    }

    #[test]
    fn a_shortcut_announces_only_a_reason_its_own_action_raised() {
        let clean = ProfileSnapshot::default();
        // Nothing failed: nothing to announce.
        assert_eq!(shortcut_failure(true, None, &clean), None);
        // A failure that was not there before is announced.
        assert_eq!(shortcut_failure(true, None, &failed("授权被拒绝")), Some("授权被拒绝".to_string()));
        // A different reason replaces the old one, so it is announced again.
        assert_eq!(
            shortcut_failure(true, Some("授权被拒绝"), &failed("内核没有启动")),
            Some("内核没有启动".to_string())
        );
        // The same stale banner is not repeated on the next press.
        assert_eq!(shortcut_failure(true, Some("授权被拒绝"), &failed("授权被拒绝")), None);
        // The tray path never sends a notification, even when the action failed.
        assert_eq!(shortcut_failure(false, None, &failed("授权被拒绝")), None);
        assert_eq!(shortcut_failure(false, Some("授权被拒绝"), &failed("内核没有启动")), None);
    }

    #[test]
    fn recreated_main_window_preserves_undecorated_windows_and_overlay_macos_chrome() {
        let win_cfg = build_main_window_config(&[], 1080.0, 720.0, "windows");
        assert_eq!(win_cfg.label, "main");
        assert_eq!(win_cfg.width, 1080.0);
        assert_eq!(win_cfg.height, 720.0);
        assert!(!win_cfg.decorations, "Windows main window must remain undecorated (#3)");
        assert!(win_cfg.shadow);

        let mut base = tauri::utils::config::WindowConfig::default();
        base.label = "main".to_string();
        base.decorations = true;
        let win_from_base = build_main_window_config(&[base.clone()], 960.0, 680.0, "windows");
        assert!(!win_from_base.decorations);

        let mac_cfg = build_main_window_config(&[base], 960.0, 680.0, "macos");
        assert_eq!(mac_cfg.title_bar_style, tauri::utils::TitleBarStyle::Overlay);
        assert!(mac_cfg.hidden_title);
    }

    #[test]
    fn android_traffic_recorder_parks_and_invalidates_samples_at_vpn_transitions() {
        use std::sync::{Arc, mpsc};
        use std::time::{Duration, Instant};

        let directory = tempfile::tempdir().unwrap();
        let store = Arc::new(TrafficStore::new(
            traffic_history::TrafficHistory::new(directory.path().join("traffic.json")),
            TrafficConnection::Disconnected,
        ));
        store.set_enabled(true);
        let (samples, observed) = mpsc::channel();
        let worker = {
            let store = store.clone();
            std::thread::spawn(move || {
                let mut revision = 0;
                for _ in 0..4 {
                    revision = store.wait_for_sample(revision, Duration::from_secs(60));
                    if samples.send(revision).is_err() { break; }
                }
            })
        };
        let expect_parked = || assert!(matches!(
            observed.recv_timeout(Duration::from_millis(40)), Err(mpsc::RecvTimeoutError::Timeout)
        ));
        let expect_sample = || observed.recv_timeout(Duration::from_secs(2)).unwrap();

        expect_parked();
        let first = Instant::now();
        let kernel = |seconds| Some(profile::KernelSession::Process(first + Duration::from_secs(seconds)));
        store.observe_android_vpn(true, kernel(0));
        let first_revision = expect_sample();
        store.request_foreground_sample();
        expect_parked();
        {
            let mut state = store.lock();
            let sample = state.history.begin_sample("p1".into(), kernel(0)).unwrap();
            assert!(state.history.idle_baseline().is_none());
            state.history.record_reserved_sample(sample, "2026-11-20", "A", &diagnostics::TrafficHistorySample {
                connections: Vec::new(),
                totals: Some(diagnostics::TrafficTotals::default()),
                by_chain: true,
                unattributed: Some(diagnostics::TrafficTotals::default()),
            });
            assert_eq!(state.history.idle_baseline(), Some(diagnostics::TrafficTotals::default()));
        }
        store.request_foreground_sample();
        assert_ne!(expect_sample(), first_revision);
        let stale = store.lock().history.begin_sample("p1".into(), kernel(0)).unwrap();
        store.observe_android_vpn(false, None);
        assert!(!store.lock().history.is_reserved_sample(stale));
        assert!(!store.lock().history.uses_cumulative_routes());
        expect_parked();

        store.set_enabled(false);
        store.observe_android_vpn(true, kernel(1));
        expect_parked();
        store.set_enabled(true);
        let resumed_revision = expect_sample();
        assert_ne!(resumed_revision, first_revision);

        let stale = store.lock().history.begin_sample("p1".into(), kernel(1)).unwrap();
        store.observe_android_vpn(true, None);
        assert!(store.lock().history.is_reserved_sample(stale));
        expect_parked();
        store.observe_android_vpn(true, kernel(2));
        assert_ne!(expect_sample(), resumed_revision);
        assert!(!store.lock().history.is_reserved_sample(stale));
        worker.join().unwrap();

        assert_eq!(android_history_interval(true, true, true), Duration::from_secs(3));
        assert_eq!(android_history_interval(true, false, true), Duration::from_secs(15));
        assert_eq!(android_history_interval(true, false, false), Duration::from_secs(3));
        assert_eq!(android_history_interval(false, true, true), Duration::from_secs(15));
        assert_eq!(android_history_interval(false, false, false), Duration::from_secs(15));
    }

    #[test]
    fn pick_lan_address_prefers_hotspot_and_wifi_over_cellular_and_vpn() {
        let ipv4 = |a, b, c, d| std::net::Ipv4Addr::new(a, b, c, d);
        // Cellular + Billow VPN + mobile hotspot AP: must pick hotspot gateway, never rmnet or tun.
        let hotspot = vec![
            ("lo".to_string(), ipv4(127, 0, 0, 1)),
            ("rmnet_data0".to_string(), ipv4(10, 88, 12, 34)),
            ("tun0".to_string(), ipv4(172, 19, 0, 1)),
            ("ap0".to_string(), ipv4(192, 168, 43, 1)),
        ];
        assert_eq!(pick_lan_address(&hotspot).as_deref(), Some("192.168.43.1"));

        // Wi-Fi + hotspot both active: hotspot AP wins for tethering clients.
        let wifi_and_hotspot = vec![
            ("wlan0".to_string(), ipv4(192, 168, 1, 20)),
            ("swlan0".to_string(), ipv4(192, 168, 137, 1)),
        ];
        assert_eq!(pick_lan_address(&wifi_and_hotspot).as_deref(), Some("192.168.137.1"));

        // Plain Wi-Fi + VPN: picks Wi-Fi IP and ignores VPN tunnel IP.
        let wifi_only = vec![
            ("tun0".to_string(), ipv4(172, 19, 0, 1)),
            ("wlan0".to_string(), ipv4(192, 168, 50, 8)),
        ];
        assert_eq!(pick_lan_address(&wifi_only).as_deref(), Some("192.168.50.8"));

        // Only cellular / VPN / public IPs: returns None rather than a misleading IP.
        let no_lan = vec![
            ("rmnet_data1".to_string(), ipv4(10, 1, 2, 3)),
            ("tun0".to_string(), ipv4(172, 19, 0, 1)),
            ("wlan0".to_string(), ipv4(100, 64, 1, 2)),
        ];
        assert_eq!(pick_lan_address(&no_lan), None);
    }

    #[test]
    fn yaml_open_url_parser_and_reader_accept_local_yaml_and_reject_others() {
        let dir = tempfile::tempdir().unwrap();
        let yaml_path = dir.path().join("my-airport.yaml");
        std::fs::write(&yaml_path, "mixed-port: 7890\nmode: rule\n").unwrap();
        let yaml_url = tauri::Url::from_file_path(&yaml_path).unwrap();
        assert_eq!(parse_yaml_file_stem(&yaml_url).as_deref(), Some("my-airport"));
        assert_eq!(
            read_opened_yaml_file(&yaml_url).unwrap(),
            "mixed-port: 7890\nmode: rule\n"
        );

        let yml_path = dir.path().join("backup.YML");
        std::fs::write(&yml_path, "port: 7890\n").unwrap();
        let yml_url = tauri::Url::from_file_path(&yml_path).unwrap();
        assert_eq!(parse_yaml_file_stem(&yml_url).as_deref(), Some("backup"));

        let txt_path = dir.path().join("notes.txt");
        let txt_url = tauri::Url::from_file_path(&txt_path).unwrap();
        assert_eq!(parse_yaml_file_stem(&txt_url), None);

        let billow_url = tauri::Url::parse("billow://install-config?url=https://example.com/sub").unwrap();
        assert_eq!(parse_yaml_file_stem(&billow_url), None);
    }

    #[test]
    fn ios_bundle_metadata_registers_billow_scheme_yaml_types_and_launch_assets() {
        let info_plist = include_str!("../gen/apple/billow_iOS/Info.plist");
        let project_yml = include_str!("../gen/apple/project.yml");
        let launch_storyboard = include_str!("../gen/apple/LaunchScreen.storyboard");
        let launch_bg = include_str!("../gen/apple/Assets.xcassets/LaunchBackground.colorset/Contents.json");
        let launch_mark = include_str!("../gen/apple/Assets.xcassets/LaunchMark.imageset/Contents.json");

        assert!(info_plist.contains("<string>billow</string>"));
        assert!(info_plist.contains("<string>clash</string>"));
        assert!(info_plist.contains("<string>public.yaml</string>"));
        assert!(project_yml.contains("CFBundleURLSchemes:"));
        assert!(project_yml.contains("CFBundleDocumentTypes:"));
        assert!(project_yml.contains("UTImportedTypeDeclarations:"));
        assert!(launch_storyboard.contains("LaunchBackground"));
        assert!(launch_storyboard.contains("LaunchMark"));
        assert!(serde_json::from_str::<serde_json::Value>(launch_bg).is_ok());
        assert!(serde_json::from_str::<serde_json::Value>(launch_mark).is_ok());
    }

    #[test]
    fn desktop_metric_demand_stops_streams_when_window_released_without_background_need() {
        use diagnostics::TrafficCadence;
        // Guard helper: macOS tray speed requires BOTH setting enabled AND active connection.
        assert!(!macos_tray_speed_active(false, false));
        assert!(!macos_tray_speed_active(false, true));
        assert!(!macos_tray_speed_active(true, false));
        assert!(macos_tray_speed_active(true, true));

        // Visible window always requests live traffic + memory.
        assert_eq!(
            desktop_metric_demand(true, false, false, false, false),
            (Some(TrafficCadence::Live), true)
        );
        // Hidden or destroyed (release_ui_on_close) with no history and no tray speed -> stops both.
        assert_eq!(desktop_metric_demand(false, false, false, true, true), (None, false));
        assert_eq!(desktop_metric_demand(false, false, false, true, false), (None, false));
        // Traffic history enabled -> keeps traffic stream, pauses memory watch.
        assert_eq!(
            desktop_metric_demand(false, true, false, true, false),
            (Some(TrafficCadence::Live), false)
        );
        // macOS show_tray_speed enabled -> keeps traffic stream ONLY while connected on macOS.
        assert_eq!(
            desktop_metric_demand(false, false, true, true, true),
            (Some(TrafficCadence::Live), false)
        );
        assert_eq!(
            desktop_metric_demand(false, false, true, false, true),
            (None, false)
        );
        assert_eq!(
            desktop_metric_demand(false, false, true, true, false),
            (None, false)
        );
    }

    #[test]
    fn desktop_wake_detector_and_network_debouncer_filter_jitter() {
        use std::time::{Duration, Instant, SystemTime};

        let wall0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let mono0 = Instant::now();
        let mut wake = DesktopWakeDetector::new(wall0, mono0);
        // Normal 5s tick: not a wake event.
        assert!(!wake.check(wall0 + Duration::from_secs(5), mono0 + Duration::from_secs(5)));
        // Wall clock jumped +60s while monotonic advanced only +5s -> system slept & woke.
        assert!(wake.check(wall0 + Duration::from_secs(65), mono0 + Duration::from_secs(10)));
        // Immediately following normal tick does not re-trigger.
        assert!(!wake.check(wall0 + Duration::from_secs(70), mono0 + Duration::from_secs(15)));

        let mut debouncer = NetworkChangeDebouncer::new(Duration::from_secs(3));
        let t0 = Instant::now();
        // First observation establishes baseline without triggering.
        assert!(!debouncer.poll(Some("v4:192.168.1.10".into()), t0));
        // Unchanged signature never triggers.
        assert!(!debouncer.poll(Some("v4:192.168.1.10".into()), t0 + Duration::from_secs(5)));
        // Changed signature starts debounce window.
        assert!(!debouncer.poll(Some("v4:10.0.0.5".into()), t0 + Duration::from_secs(10)));
        // Still within 3s debounce -> does not fire yet.
        assert!(!debouncer.poll(Some("v4:10.0.0.5".into()), t0 + Duration::from_secs(12)));
        // After >= 3s stable -> fires once and updates baseline.
        assert!(debouncer.poll(Some("v4:10.0.0.5".into()), t0 + Duration::from_secs(13)));
        assert!(!debouncer.poll(Some("v4:10.0.0.5".into()), t0 + Duration::from_secs(20)));
        // Offline -> back online on the same IP still triggers recovery after 3s debounce.
        assert!(!debouncer.poll(None, t0 + Duration::from_secs(25)));
        assert!(!debouncer.poll(Some("v4:10.0.0.5".into()), t0 + Duration::from_secs(30)));
        assert!(!debouncer.poll(Some("v4:10.0.0.5".into()), t0 + Duration::from_secs(32)));
        assert!(debouncer.poll(Some("v4:10.0.0.5".into()), t0 + Duration::from_secs(33)));
        assert!(!debouncer.poll(Some("v4:10.0.0.5".into()), t0 + Duration::from_secs(40)));
    }

    #[test]
    fn export_traffic_stats_validates_filename_size_and_writes_file() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Valid CSV and JSON filenames succeed and write exact content.
        let csv_path = write_traffic_stats_export(
            dir.path(),
            "billow-traffic-2026-11-20.csv",
            "date,total\r\n2026-11-20,100\r\n",
        )
        .expect("csv export");
        assert_eq!(csv_path, dir.path().join("billow-traffic-2026-11-20.csv"));
        assert_eq!(
            std::fs::read_to_string(&csv_path).expect("read csv"),
            "date,total\r\n2026-11-20,100\r\n"
        );

        let json_path = write_traffic_stats_export(
            dir.path(),
            "billow-traffic-2026-11-14_2026-11-20.json",
            "{\"ok\":true}",
        )
        .expect("json export");
        assert_eq!(
            json_path,
            dir.path().join("billow-traffic-2026-11-14_2026-11-20.json")
        );
        assert_eq!(
            std::fs::read_to_string(&json_path).expect("read json"),
            "{\"ok\":true}"
        );

        // Unsafe / invalid filenames are rejected.
        for bad in [
            "../billow-traffic-2026.csv",
            "billow-traffic-../evil.csv",
            "billow-traffic-a/b.csv",
            "billow-traffic-a\\b.json",
            "other-2026.csv",
            "billow-traffic-2026.txt",
            "billow-traffic-.csv",
            "billow-traffic-2026;rm.csv",
            "billow-traffic-2026\0.csv",
        ] {
            assert!(
                write_traffic_stats_export(dir.path(), bad, "data").is_err(),
                "expected invalid filename to be rejected: {bad}"
            );
        }

        // Oversize payloads (> 16 MiB) are rejected without creating a file.
        let oversize = "a".repeat(MAX_TRAFFIC_EXPORT_BYTES + 1);
        assert!(write_traffic_stats_export(
            dir.path(),
            "billow-traffic-oversize.csv",
            &oversize
        )
        .is_err());
        assert!(!dir.path().join("billow-traffic-oversize.csv").exists());
    }

    #[test]
    fn node_test_releases_session_lock_during_probes_and_honors_cancellation() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Condvar, Mutex};
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().unwrap();
        let mut book = ProfileBook::open(dir.path());
        let yaml = r#"
mode: rule
mixed-port: 7890
proxies:
  - { name: HK-1, type: ss, server: 1.1.1.1, port: 443 }
  - { name: JP-1, type: ss, server: 1.1.1.2, port: 443 }
  - { name: US-1, type: ss, server: 1.1.1.3, port: 443 }
proxy-groups:
  - name: Proxy
    type: select
    proxies: [HK-1, JP-1, US-1]
rules:
  - MATCH,Proxy
"#;
        let added = book.add_local("Test", yaml);
        let profile_id = added.profiles[0].id.clone();

        // Loopback mock controller that blocks on a gate until the test verifies
        // the profile session lock is NOT held during Phase 2 probing.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let arrived = Arc::new(AtomicUsize::new(0));
        let arrived_srv = Arc::clone(&arrived);
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let gate_srv = Arc::clone(&gate);
        let fail_jp = Arc::new(AtomicBool::new(true));
        let fail_jp_srv = Arc::clone(&fail_jp);

        let server = std::thread::spawn(move || {
            std::thread::scope(|scope| {
                while !stop_srv.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let arrived = Arc::clone(&arrived_srv);
                            let gate = Arc::clone(&gate_srv);
                            let fail_jp = Arc::clone(&fail_jp_srv);
                            scope.spawn(move || {
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                                let mut buf = [0u8; 2048];
                                let n = stream.read(&mut buf).unwrap_or(0);
                                let req = String::from_utf8_lossy(&buf[..n]);
                                arrived.fetch_add(1, Ordering::SeqCst);
                                let (lock, cvar) = &*gate;
                                let mut open = lock.lock().unwrap();
                                while !*open {
                                    let (next, _) =
                                        cvar.wait_timeout(open, Duration::from_secs(3)).unwrap();
                                    open = next;
                                    if !*open {
                                        break;
                                    }
                                }
                                drop(open);
                                let resp = if req.contains("/proxies/JP-1/")
                                    && fail_jp.load(Ordering::Acquire)
                                {
                                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                } else {
                                    "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"delay\":42}"
                                };
                                let _ = stream.write_all(resp.as_bytes());
                            });
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
        });

        let endpoint = nodes::ControllerEndpoint {
            host: "127.0.0.1".into(),
            port,
            secret: String::new(),
        };
        let mut catalog = nodes::RuntimeCatalog::default();
        catalog
            .members
            .insert("Proxy".into(), vec!["HK-1".into(), "JP-1".into(), "US-1".into()]);
        let mut runtime = ProcessRuntime::new(dir.path());
        runtime.attach_test_controller(endpoint.clone(), catalog, 100);
        // Mark the profile active and kernel running via ProfileBook state.
        let mut fake_kernel = {
            let mut tmp = ProcessRuntime::new(dir.path());
            tmp.attach_test_controller(endpoint.clone(), nodes::RuntimeCatalog::default(), 100);
            tmp
        };
        book.enable(&profile_id, &profile::HttpSubscriptionClient::new(), &mut fake_kernel);
        let store = Arc::new(ProfileStore::new(ProfileSession {
            book,
            runtime,
            proxy: takeover::host_proxy(),
            tun: takeover::host_tun(),
            vpn: takeover::host_vpn(),
        }));

        // 1. Run test_all_nodes concurrently; verify session lock is immediately available during probes.
        let store_bg = Arc::clone(&store);
        let events = Arc::new(Mutex::new(Vec::<nodes::NodeTestEvent>::new()));
        let events_bg = Arc::clone(&events);
        let handle = std::thread::spawn(move || {
            run_node_test_inner(
                &store_bg,
                profile::NodeTestScope::All,
                |_| {},
                |_, _, _| unreachable!(),
                |event| events_bg.lock().unwrap().push(event),
            )
        });

        let deadline = Instant::now() + Duration::from_secs(3);
        while arrived.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(arrived.load(Ordering::SeqCst) > 0, "probe should have reached mock controller");

        // While probes are blocked in Phase 2, acquiring `store.session` must succeed immediately!
        let lock_start = Instant::now();
        {
            let guard = store.session.try_lock().expect(
                "ProfileStore.session mutex must NOT be held during Phase 2 network probes",
            );
            assert!(guard.book.snapshot().kernel_running);
        }
        assert!(lock_start.elapsed() < Duration::from_millis(100));

        // Release probes and verify delays + run_id commit cleanly.
        {
            let (lock, cvar) = &*gate;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        let snapshot = handle.join().unwrap();
        let proxy_group = snapshot
            .node_catalog
            .iter()
            .find(|g| g.name == "Proxy")
            .unwrap();
        assert_eq!(
            proxy_group.nodes.iter().find(|n| n.name == "HK-1").unwrap().delay_ms,
            Some(42)
        );
        assert!(proxy_group.nodes.iter().find(|n| n.name == "JP-1").unwrap().failed);
        let emitted = events.lock().unwrap().clone();
        assert_eq!(emitted.len(), 3);
        assert!(emitted.iter().all(|e| e.run_id == Some(1)));

        // 2. Retest only failed nodes (JP-1), cancel while in-flight, and confirm stale delay is NOT written.
        arrived.store(0, Ordering::SeqCst);
        fail_jp.store(false, Ordering::Release);
        *gate.0.lock().unwrap() = false;
        let store_bg = Arc::clone(&store);
        let cancel_events = Arc::new(Mutex::new(Vec::<nodes::NodeTestEvent>::new()));
        let cancel_events_bg = Arc::clone(&cancel_events);
        let handle = std::thread::spawn(move || {
            run_node_test_inner(
                &store_bg,
                profile::NodeTestScope::Failed(Some("Proxy")),
                |_| {},
                |_, _, _| unreachable!(),
                |event| cancel_events_bg.lock().unwrap().push(event),
            )
        });

        let deadline = Instant::now() + Duration::from_secs(3);
        while arrived.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(arrived.load(Ordering::SeqCst), 1, "only the single failed node JP-1 should be probed");
        assert!(store.cancel_node_test(), "cancel_node_test should report active test cancelled");
        assert!(!store.cancel_node_test(), "second cancel should report no active test");

        // Unblock the in-flight HTTP response after cancellation.
        {
            let (lock, cvar) = &*gate;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        let after_cancel = handle.join().unwrap();
        let proxy_group = after_cancel
            .node_catalog
            .iter()
            .find(|g| g.name == "Proxy")
            .unwrap();
        let jp = proxy_group.nodes.iter().find(|n| n.name == "JP-1").unwrap();
        assert!(
            jp.failed && jp.delay_ms.is_none(),
            "cancelled test must not write stale delay back to ProfileBook"
        );
        assert!(
            cancel_events.lock().unwrap().is_empty(),
            "cancelled test must not emit progress events"
        );

        // 3. Re-running test_failed_nodes without cancellation succeeds and updates JP-1.
        let recovered = run_node_test_inner(
            &store,
            profile::NodeTestScope::Failed(None),
            |_| {},
            |_, _, _| unreachable!(),
            |_| {},
        );
        let proxy_group = recovered
            .node_catalog
            .iter()
            .find(|g| g.name == "Proxy")
            .unwrap();
        let jp = proxy_group.nodes.iter().find(|n| n.name == "JP-1").unwrap();
        assert_eq!(jp.delay_ms, Some(42));
        assert!(!jp.failed);

        stop.store(true, Ordering::Release);
        server.join().unwrap();
    }

    #[test]
    fn offline_start_releases_session_and_rejects_stale_errors() {
        for change in ["supersede", "cancel", "target", "live"] {
            let dir = tempfile::tempdir().unwrap();
            let mut book = ProfileBook::open(dir.path());
            book.set_platform(takeover::ClientPlatform::Android);
            let id = book.add_local("Test", "mixed-port: 7890\nproxies: []").profiles[0].id.clone();
            let store = ProfileStore::new(ProfileSession {
                book,
                runtime: ProcessRuntime::new(dir.path()),
                proxy: takeover::host_proxy(),
                tun: takeover::host_tun(),
                vpn: takeover::host_vpn(),
            });
            let result = run_node_test_inner(&store, profile::NodeTestScope::All, |_| {}, |_, _, cancel| {
                let mut session = store.session.try_lock().expect("session held during launch");
                match change {
                    "supersede" => { store.begin_node_test(); }
                    "cancel" => assert!(store.cancel_node_test()),
                    "target" => { session.book.delete_profile(&id); }
                    "live" => session.runtime.attach_test_controller(
                        nodes::ControllerEndpoint { host: "127.0.0.1".into(), port: 9, secret: String::new() },
                        nodes::RuntimeCatalog::default(), 2,
                    ),
                    _ => unreachable!(),
                }
                session.book.set_nodes_error(Some("newer state".into()));
                assert_eq!(cancel.load(Ordering::Acquire), matches!(change, "supersede" | "cancel"));
                Err("stale launch error".into())
            }, |_| unreachable!());
            assert_eq!(result.nodes_error.as_deref(), Some("newer state"), "{change}");
            assert_eq!(store.cancel_node_test(), change == "supersede");
        }
    }

    #[test]
    fn slow_offline_provider_allows_concurrent_session_access_and_cancellation() {
        use std::io::Read;
        use std::time::{Duration, Instant};
        let dir = tempfile::tempdir().unwrap();
        let mut book = ProfileBook::open(dir.path());
        book.set_platform(takeover::ClientPlatform::Android);
        book.add_local("Slow", r#"mixed-port: 7890
proxy-providers:
  remote: {type: http, url: 'https://example.com/remote.yaml'}
proxy-groups:
  - {name: Airport, type: select, use: [remote]}
rules: ['MATCH,Airport']
"#);
        let store = ProfileStore::new(ProfileSession {
            book, runtime: ProcessRuntime::new(dir.path()), proxy: takeover::host_proxy(),
            tun: takeover::host_tun(), vpn: takeover::host_vpn(),
        });
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::scope(|threads| {
            let worker = threads.spawn(|| run_node_test_inner(
                &store, profile::NodeTestScope::All, |_| {},
                |probe, _, _| {
                    probe.attach_test_controller(
                        nodes::ControllerEndpoint { host: "127.0.0.1".into(), port, secret: "probe".into() },
                        nodes::RuntimeCatalog::default(), 1,
                    );
                    Ok(())
                }, |_| unreachable!(),
            ));
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "provider request never arrived");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(err) => panic!("{err}"),
                }
            };
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut bytes = [0; 1024];
            let count = stream.read(&mut bytes).unwrap();
            assert!(String::from_utf8_lossy(&bytes[..count]).contains("/providers/proxies"));
            // No HTTP response yet. Both UI reads and tile mutations need this lock.
            {
                let mut session = store.session.try_lock().expect("provider wait held session");
                assert!(!session.book.snapshot().connected);
                session.book.set_nodes_error(Some("newer state".into()));
            }
            assert!(store.cancel_node_test());
            drop(stream);
            assert_eq!(worker.join().unwrap().nodes_error.as_deref(), Some("newer state"));
        });
    }

    #[test]
    fn offline_probe_keeps_provider_only_members_and_results_after_probe_stops() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let mut book = ProfileBook::open(dir.path());
        book.set_platform(takeover::ClientPlatform::Android);
        let yaml = r#"mixed-port: 7890
mode: rule
proxy-providers:
  remote:
    type: http
    url: https://example.com/remote.yaml
proxy-groups:
  - {name: Airport, type: select, use: [remote]}
rules:
  - MATCH,Airport
"#;
        let added = book.add_local("Provider only", yaml);
        let profile_id = added.profiles[0].id.clone();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_server = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            while !stop_server.load(Ordering::Acquire) {
                let (mut stream, _) = match listener.accept() {
                    Ok(stream) => stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                stream.set_nonblocking(false).ok();
                stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]);
                let body = if request.contains("/proxies/HK/delay") {
                    r#"{"delay":31}"#
                } else if request.contains("/proxies/JP/delay") {
                    r#"{"delay":47}"#
                } else {
                    r#"{"delay":1}"#
                };
                let _ = stream.write_all(format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                ).as_bytes());
            }
        });

        let endpoint = nodes::ControllerEndpoint {
            host: "127.0.0.1".into(),
            port,
            secret: "offline-probe".into(),
        };
        let catalog = nodes::runtime_catalog(&serde_json::json!({"proxies": {
            "Airport": {"all": ["HK", "JP"], "now": "HK", "type": "Selector"},
            "HK": {"type": "Shadowsocks"},
            "JP": {"type": "VLESS"}
        }})).unwrap();
        let mut probe = ProcessRuntime::new(dir.path());
        probe.attach_test_controller(endpoint.clone(), catalog, 77);
        let yaml = book.probe_kernel_yaml().unwrap();
        let plan =
            match book.prepare_probe_node_test(profile::NodeTestScope::All, &mut probe, &yaml) {
                profile::NodeTestPrep::Plan(plan) => plan,
                profile::NodeTestPrep::Immediate(snapshot) => {
                    panic!("expected a plan: {:?}", snapshot.nodes_error)
                }
            };
        assert!(plan.ephemeral());
        assert_eq!(plan.profile_id, profile_id);
        assert_eq!(plan.nodes.iter().cloned().collect::<std::collections::BTreeSet<_>>(),
            ["HK".to_string(), "JP".to_string()].into_iter().collect());

        let runtime = ProcessRuntime::new(dir.path());
        let store = Arc::new(ProfileStore::new(ProfileSession {
            book,
            runtime,
            proxy: takeover::host_proxy(),
            tun: takeover::host_tun(),
            vpn: takeover::host_vpn(),
        }));
        let cancel = AtomicBool::new(false);
        let snapshot = run_node_test_plan(&store, 7, &cancel, plan, Some(probe), |_| {})
            .expect("offline probe result should commit");
        assert!(!snapshot.kernel_running);
        assert!(!snapshot.connected);
        let group = snapshot.node_catalog.iter().find(|group| group.name == "Airport")
            .expect("provider-only group must stay in the final snapshot");
        let names: Vec<&str> = group.nodes.iter().map(|node| node.name.as_str()).collect();
        assert_eq!(names, vec!["HK", "JP"]);
        assert_eq!(group.nodes.iter().find(|node| node.name == "HK").unwrap().delay_ms, Some(31));
        assert_eq!(group.nodes.iter().find(|node| node.name == "JP").unwrap().delay_ms, Some(47));
        assert!(group.nodes.iter().all(|node| !node.failed));

        // A later stopped session tick syncs the disconnected runtime again and
        // must keep the committed offline catalog visible.
        let later = {
            let mut session = store.session.lock().unwrap();
            let ProfileSession { book, runtime, .. } = &mut *session;
            book.sync_runtime(runtime);
            book.snapshot()
        };
        let group = later.node_catalog.iter().find(|group| group.name == "Airport")
            .expect("offline catalog must survive stopped session ticks");
        assert_eq!(group.nodes.iter().map(|node| node.name.as_str()).collect::<Vec<_>>(), vec!["HK", "JP"]);
        assert_eq!(group.nodes.iter().find(|node| node.name == "HK").unwrap().delay_ms, Some(31));

        stop.store(true, Ordering::Release);
        server.join().unwrap();
    }

    #[test]
    fn node_test_mutations_cancel_only_the_affected_run() {
        let dir = tempfile::tempdir().unwrap();
        let mut book = ProfileBook::open(dir.path());
        let other = book
            .add_local("Other", "mixed-port: 7890\nproxies: []")
            .profiles[0]
            .id
            .clone();
        let target = book
            .add_local("Preview", "mixed-port: 7891\nproxies: []")
            .profiles[1]
            .id
            .clone();
        let store = ProfileStore::new(ProfileSession {
            book,
            runtime: ProcessRuntime::new(dir.path()),
            proxy: takeover::host_proxy(),
            tun: takeover::host_tun(),
            vpn: takeover::host_vpn(),
        });
        let (_, cancel) = store.begin_node_test();
        let mut session = lock_profiles(&store.session);
        store.change_node_test_target(&mut session.book, |book| book.delete_profile(&other));
        assert!(!cancel.load(Ordering::Acquire));
        store.change_node_test_target(&mut session.book, |book| book.delete_profile(&target));
        assert!(cancel.load(Ordering::Acquire));
    }

    #[test]
    fn offline_probe_results_are_rejected_when_same_profile_content_changes_during_test() {
        let dir = tempfile::tempdir().unwrap();
        let mut book = ProfileBook::open(dir.path());
        book.set_platform(takeover::ClientPlatform::Desktop);
        let old_yaml = |a: &str, b: &str| {
            format!(
                "mixed-port: 7890\nmode: rule\nproxies:\n  - {{name: {a}, type: ss, server: 1.1.1.1, port: 443}}\n  - {{name: {b}, type: ss, server: 1.1.1.2, port: 443}}\nproxy-groups:\n  - {{name: Airport, type: select, proxies: [{a}, {b}]}}\nrules:\n  - MATCH,Airport\n"
            )
        };
        let added = book.add_local("Same", &old_yaml("HK", "JP"));
        let profile_id = added.profiles[0].id.clone();

        let catalog = nodes::runtime_catalog(&serde_json::json!({"proxies": {
            "Airport": {"all": ["HK", "JP"], "now": "HK", "type": "Selector"},
            "HK": {"type": "Shadowsocks"},
            "JP": {"type": "Shadowsocks"}
        }})).unwrap();
        let endpoint = nodes::ControllerEndpoint {
            host: "127.0.0.1".into(),
            port: 9,
            secret: "offline-probe".into(),
        };
        let mut probe = ProcessRuntime::new(dir.path());
        probe.attach_test_controller(endpoint.clone(), catalog, 77);
        let yaml = book.probe_kernel_yaml().unwrap();
        let plan =
            match book.prepare_probe_node_test(profile::NodeTestScope::All, &mut probe, &yaml) {
                profile::NodeTestPrep::Plan(plan) => plan,
                profile::NodeTestPrep::Immediate(snapshot) => {
                    panic!("expected a plan: {:?}", snapshot.nodes_error)
                }
            };
        assert!(plan.ephemeral());

        // Same profile ID and group name, but contents are replaced while the
        // old HK/JP plan is still in flight (manual save or subscription refresh).
        let mut save_kernel = ProcessRuntime::new(dir.path());
        book.save_profile_content(&profile_id, &old_yaml("SG", "US"), &mut save_kernel);

        let mut finish_kernel = ProcessRuntime::new(dir.path());
        finish_kernel.attach_test_controller(plan.endpoint.clone(), nodes::RuntimeCatalog::default(), 88);
        let stale = vec![
            nodes::NodeDelay { name: "HK".into(), delay_ms: Some(31) },
            nodes::NodeDelay { name: "JP".into(), delay_ms: Some(47) },
        ];
        assert!(
            !book.finish_node_test(&plan, Ok(stale), &mut finish_kernel, None),
            "a stale plan must not commit delays for replaced contents"
        );
        book.retain_offline_probe_catalog(&plan);
        assert!(!book.has_offline_probe_catalog(), "a stale plan must not reinstate its old catalog");
        let snapshot = book.snapshot();
        let group = snapshot.node_catalog.iter().find(|group| group.name == "Airport").unwrap();
        let names: Vec<&str> = group.nodes.iter().map(|node| node.name.as_str()).collect();
        assert_eq!(names, ["SG", "US"]);
        assert!(group.nodes.iter().all(|node| node.delay_ms.is_none() && !node.failed));
    }

    #[test]
    fn headless_ios_intents_execute_mode_profile_node_and_build_shortcuts_index() {
        let dir = tempfile::tempdir().unwrap();
        let mut book = ProfileBook::open(dir.path());
        let mut runtime = ProcessRuntime::new(dir.path());

        let yaml_a = r#"mixed-port: 7890
mode: rule
proxies:
  - name: HK-01
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: JP-01
    type: socks5
    server: 127.0.0.1
    port: 1081
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - HK-01
      - JP-01
rules:
  - MATCH,Proxy
"#;
        let yaml_b = yaml_a.replace("HK-01", "SG-01");
        let s1 = book.add_local("Alpha", yaml_a);
        let id_a = s1.profiles[0].id.clone();
        let s2 = book.add_local("Beta", &yaml_b);
        let id_b = s2.profiles.iter().find(|p| p.name == "Beta").unwrap().id.clone();

        // Activate Alpha first.
        let switch_a = execute_ios_intent_with_book(
            ios_vpn::IosIntentRequest::SwitchProfile {
                profile_id: id_a.clone(),
                profile_name: Some("Alpha".into()),
            },
            &mut book,
            &mut runtime,
            Some("rust"),
            Some("v-old"),
            |_yaml, _ver, _rust| {
                Ok(ios_vpn::IosPrepareResult {
                    version: "v-alpha".into(),
                    engines: vec!["rust".into()],
                    files: 1,
                })
            },
        );
        assert!(switch_a.ok, "{switch_a:?}");
        let data_a = switch_a.data.unwrap();
        assert_eq!(data_a.needs_reconnect, Some(true));
        assert_eq!(data_a.version.as_deref(), Some("v-alpha"));

        // Build shortcuts index from snapshot.
        let index = ios_vpn::build_shortcuts_index(&book.snapshot(), 1_700_000_000_000);
        assert_eq!(index.active_profile_id.as_deref(), Some(id_a.as_str()));
        assert_eq!(index.profiles.len(), 2);
        assert_eq!(index.groups.len(), 1);
        assert_eq!(index.groups[0].name, "Proxy");
        assert_eq!(index.groups[0].nodes, vec!["HK-01", "JP-01"]);

        // Set outbound mode to direct while disconnected -> restages config.yaml with mode: direct.
        let mut staged_mode_yaml = String::new();
        let mode_res = execute_ios_intent_with_book(
            ios_vpn::IosIntentRequest::SetMode {
                mode: "direct".into(),
            },
            &mut book,
            &mut runtime,
            None,
            None,
            |yaml, _ver, _rust| {
                staged_mode_yaml = yaml.to_string();
                Ok(ios_vpn::IosPrepareResult {
                    version: "v-direct".into(),
                    engines: vec!["rust".into()],
                    files: 1,
                })
            },
        );
        assert!(mode_res.ok, "{mode_res:?}");
        assert_eq!(book.snapshot().mode.as_deref(), Some("direct"));
        assert!(
            staged_mode_yaml.contains("mode: direct"),
            "SetMode must restage App Group config.yaml with updated mode: {staged_mode_yaml}"
        );

        // Invalid mode returns structured error.
        let bad_mode = execute_ios_intent_with_book(
            ios_vpn::IosIntentRequest::SetMode {
                mode: "invalid".into(),
            },
            &mut book,
            &mut runtime,
            None,
            None,
            |_, _, _| unreachable!(),
        );
        assert!(!bad_mode.ok);

        // Select node JP-01 in Proxy group.
        let node_res = execute_ios_intent_with_book(
            ios_vpn::IosIntentRequest::SelectNode {
                group: "Proxy".into(),
                node: "JP-01".into(),
            },
            &mut book,
            &mut runtime,
            None,
            None,
            |_, _, _| unreachable!(),
        );
        assert!(node_res.ok, "{node_res:?}");

        // Switch to Beta profile while disconnected -> stages without reconnect/reload.
        let switch_b = execute_ios_intent_with_book(
            ios_vpn::IosIntentRequest::SwitchProfile {
                profile_id: id_b.clone(),
                profile_name: Some("Beta".into()),
            },
            &mut book,
            &mut runtime,
            None,
            None,
            |_yaml, _ver, _rust| {
                Ok(ios_vpn::IosPrepareResult {
                    version: "v-beta".into(),
                    engines: vec!["rust".into()],
                    files: 1,
                })
            },
        );
        assert!(switch_b.ok, "{switch_b:?}");
        assert_eq!(book.snapshot().active_id.as_deref(), Some(id_b.as_str()));
        assert_eq!(switch_b.data.unwrap().needs_reconnect, Some(false));
    }

    #[test]
    fn sync_worker_wait_plan_parks_when_disabled_unconfigured_or_conflicted() {
        use std::time::{Duration, Instant};
        let now = Instant::now();
        let interval = Duration::from_secs(900);

        // Disabled, unconfigured, or conflicted -> parks with zero polling.
        assert_eq!(
            plan_sync_wait(false, true, false, false, None, None, None, interval, now),
            SyncWaitPlan::Park
        );
        assert_eq!(
            plan_sync_wait(true, false, false, false, None, None, None, interval, now),
            SyncWaitPlan::Park
        );
        assert_eq!(
            plan_sync_wait(true, true, true, true, None, Some(Duration::ZERO), None, interval, now),
            SyncWaitPlan::Park
        );

        // Active backoff sleeps for the remaining backoff duration instead of spinning
        // or falling through to the full periodic interval.
        assert_eq!(
            plan_sync_wait(
                true,
                true,
                false,
                true,
                Some(Duration::from_secs(30)),
                Some(Duration::ZERO),
                None,
                interval,
                now
            ),
            SyncWaitPlan::Wait(Duration::from_secs(30))
        );
        // Once backoff expires (or is reset to None), pending check runs immediately.
        assert_eq!(
            plan_sync_wait(
                true,
                true,
                false,
                true,
                Some(Duration::ZERO),
                None,
                Some(now),
                interval,
                now
            ),
            SyncWaitPlan::RunNow
        );

        // Initial check or explicit check request runs immediately.
        assert_eq!(
            plan_sync_wait(true, true, false, false, None, None, None, interval, now),
            SyncWaitPlan::RunNow
        );
        assert_eq!(
            plan_sync_wait(true, true, false, true, None, None, Some(now), interval, now),
            SyncWaitPlan::RunNow
        );

        // Pending debounce sleeps only for remaining debounce window (shorter than periodic interval).
        assert_eq!(
            plan_sync_wait(
                true,
                true,
                false,
                false,
                None,
                Some(Duration::from_secs(4)),
                Some(now),
                interval,
                now
            ),
            SyncWaitPlan::Wait(Duration::from_secs(4))
        );
        // Zero debounce remaining runs immediately.
        assert_eq!(
            plan_sync_wait(
                true,
                true,
                false,
                false,
                None,
                Some(Duration::ZERO),
                Some(now),
                interval,
                now
            ),
            SyncWaitPlan::RunNow
        );
        // No local changes waits for remaining periodic interval.
        assert_eq!(
            plan_sync_wait(
                true,
                true,
                false,
                false,
                None,
                None,
                Some(now),
                interval,
                now + Duration::from_secs(300)
            ),
            SyncWaitPlan::Wait(Duration::from_secs(600))
        );
        // Periodic interval elapsed runs immediately.
        assert_eq!(
            plan_sync_wait(
                true,
                true,
                false,
                false,
                None,
                None,
                Some(now),
                interval,
                now + Duration::from_secs(900)
            ),
            SyncWaitPlan::RunNow
        );
    }

    #[test]
    fn sync_store_reset_backoff_and_pre_sampled_wake_sequence_prevent_lost_wakeups() {
        use std::time::Duration;
        let dir = tempfile::tempdir().unwrap();
        let cursor_path = sync::cursor_path(dir.path());
        let store = SyncStore {
            cursor_path: cursor_path.clone(),
            cursor: Mutex::new(sync::SyncCursor {
                consecutive_failures: 3,
                next_retry_after_ms: Some(9_999_999_999_999),
                ..Default::default()
            }),
            debouncer: Mutex::new(sync::SyncDebouncer::new(sync::LOCAL_DEBOUNCE)),
            syncing: AtomicBool::new(false),
            check_requested: AtomicBool::new(false),
            wake: (Mutex::new(0), std::sync::Condvar::new()),
        };

        // Pre-sample wake sequence BEFORE simulating a concurrent wake between inspection and wait.
        let observed = *lock_mutex(&store.wake.0);
        store.reset_backoff();
        store.request_check();

        // Cursor backoff cleared & persisted.
        {
            let cursor = lock_mutex(&store.cursor);
            assert_eq!(cursor.next_retry_after_ms, None);
            assert_eq!(cursor.consecutive_failures, 0);
        }
        let persisted = sync::read_cursor(&cursor_path);
        assert_eq!(persisted.next_retry_after_ms, None);
        assert_eq!(persisted.consecutive_failures, 0);
        assert!(store.check_requested.load(Ordering::Acquire));

        // Entering wait_timeout_while with pre-sampled `observed` returns immediately (not timed out).
        let (lock, cvar) = &store.wake;
        let guard = lock_mutex(lock);
        let (_guard, wait_res) = cvar
            .wait_timeout_while(guard, Duration::from_secs(5), |s| *s == observed)
            .unwrap();
        assert!(
            !wait_res.timed_out(),
            "concurrent wake_worker() between state check and wait must not be lost"
        );
    }

    #[test]
    fn all_registered_commands_have_matching_permissions_and_least_privilege_capabilities() {
        use std::collections::{HashMap, HashSet};
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let lib_src = std::fs::read_to_string(manifest_dir.join("src/lib.rs")).unwrap();
        let start = lib_src
            .find("tauri::generate_handler![")
            .expect("generate_handler! macro");
        let rest = &lib_src[start + "tauri::generate_handler![".len()..];
        let end = rest.find(']').expect("closing bracket of generate_handler!");
        let commands: Vec<String> = rest[..end]
            .split(',')
            .map(|entry| entry.split("//").next().unwrap_or("").trim())
            .filter(|entry| !entry.is_empty())
            .map(|entry| entry.rsplit("::").next().unwrap().to_string())
            .collect();
        assert!(!commands.is_empty());

        // Ensure representative R1-R7 commands are registered.
        for required in [
            "set_favorite_nodes",
            "set_home_pinned_groups",
            "open_data_dir",
            "reorder_profiles",
            "reorder_custom_nodes",
            "save_override_item",
            "refresh_override_item",
            "confirm_override_script",
            "save_visual_rules",
            "add_visual_rule",
            "preview_visual_rules",
            "list_snapshots",
            "snapshot_diff",
            "rollback_snapshot",
            "win_service_status",
            "install_win_service",
            "wifi_scene_status",
            "set_wifi_scene_settings",
            "request_wifi_scene_permission",
            "webdav_sync_status",
            "set_webdav_sync_settings",
            "set_webdav_sync_passphrase",
            "trigger_webdav_sync",
            "resolve_webdav_sync_conflict",
        ] {
            assert!(
                commands.iter().any(|cmd| cmd == required),
                "missing registered command: {required}"
            );
        }

        // Parse permissions/*.toml -> map command name to permission identifier.
        let mut perm_by_command: HashMap<String, String> = HashMap::new();
        for entry in std::fs::read_dir(manifest_dir.join("permissions")).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|s| s.to_str()) != Some("toml") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for block in text.split("[[permission]]").skip(1) {
                let id = block
                    .lines()
                    .find_map(|line| {
                        let line = line.trim();
                        line.strip_prefix("identifier")
                            .and_then(|r| r.split_once('='))
                            .map(|(_, v)| v.trim().trim_matches('"').to_string())
                    });
                let allow_line = block
                    .lines()
                    .find(|line| line.trim().starts_with("commands.allow"));
                if let (Some(id), Some(allow_line)) = (id, allow_line) {
                    if let (Some(l), Some(r)) = (allow_line.find('['), allow_line.find(']')) {
                        for raw in allow_line[l + 1..r].split(',') {
                            let cmd = raw.trim().trim_matches('"').trim_matches('\'');
                            if !cmd.is_empty() {
                                perm_by_command.insert(cmd.to_string(), id.clone());
                            }
                        }
                    }
                }
            }
        }

        // Collect all permissions granted to the `main` window across capabilities/*.json.
        let mut granted: HashSet<String> = HashSet::new();
        for entry in std::fs::read_dir(manifest_dir.join("capabilities")).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let cap: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            let for_main = cap["windows"]
                .as_array()
                .is_some_and(|w| w.iter().any(|item| item.as_str() == Some("main")));
            if !for_main {
                continue;
            }
            if let Some(perms) = cap["permissions"].as_array() {
                for perm in perms {
                    if let Some(s) = perm.as_str() {
                        granted.insert(s.to_string());
                    } else if let Some(s) = perm["identifier"].as_str() {
                        granted.insert(s.to_string());
                    }
                }
            }
        }

        for cmd in &commands {
            let perm_id = perm_by_command
                .get(cmd)
                .unwrap_or_else(|| panic!("command `{cmd}` is missing from src-tauri/permissions/*.toml"));
            assert!(
                granted.contains(perm_id),
                "permission `{perm_id}` for command `{cmd}` is missing from src-tauri/capabilities/*.json"
            );
        }

        // Least-privilege security guard: never grant wildcard opener/fs/shell permissions.
        let default_cap =
            std::fs::read_to_string(manifest_dir.join("capabilities/default.json")).unwrap();
        for forbidden in [
            "opener:allow-open-path",
            "opener:default",
            "fs:allow-",
            "shell:allow-",
        ] {
            assert!(
                !default_cap.contains(forbidden),
                "capabilities/default.json must not grant high-risk permission `{forbidden}`"
            );
        }
    }


    /// A loopback stand-in for both the controller and the probe listener:
    /// answers every request and records its request line.
    fn recording_server() -> (u16, std::sync::Arc<Mutex<Vec<String>>>) {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(Mutex::new(Vec::new()));
        let log = std::sync::Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() {
                    continue;
                }
                let mut length = 0usize;
                loop {
                    let mut header = String::new();
                    if reader.read_line(&mut header).unwrap_or(0) == 0 || header.trim().is_empty() {
                        break;
                    }
                    if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0; length];
                let _ = reader.read_exact(&mut body);
                log.lock().unwrap().push(line.trim().to_string());
                let reply = if line.starts_with("PUT ") {
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = stream.write_all(reply.as_bytes());
            }
        });
        (port, seen)
    }

    #[test]
    fn a_node_check_only_ever_selects_the_hidden_probe_group() {
        let (port, seen) = recording_server();
        let endpoint = nodes::ControllerEndpoint { host: "127.0.0.1".into(), port, secret: String::new() };
        let services = probe::services_by_ids(&["chatgpt".to_string()]);
        let cancel = AtomicBool::new(false);
        let results = node_service_probe(&endpoint, port, "HK 01", &services, &cancel).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].id, "chatgpt");
        let seen = seen.lock().unwrap().clone();
        let puts: Vec<&String> = seen.iter().filter(|line| line.starts_with("PUT ")).collect();
        assert_eq!(puts.len(), 1, "{seen:?}");
        assert!(puts[0].starts_with(&format!("PUT /proxies/{} ", nodes::PROBE_GROUP)), "{seen:?}");
        // The check itself went through the probe listener, not the controller API.
        assert!(seen.iter().filter(|line| !line.starts_with("PUT ")).all(|line| !line.contains("/proxies/")), "{seen:?}");
    }

    #[test]
    fn a_second_node_check_waits_for_none_and_reports_busy() {
        let lock = Mutex::new(());
        let guard = lock.lock().unwrap();
        let endpoint = nodes::ControllerEndpoint { host: "127.0.0.1".into(), port: 1, secret: String::new() };
        let cancel = AtomicBool::new(false);
        let busy = node_service_probe_with(&lock, &endpoint, 1, "HK", &[], &cancel).unwrap_err();
        assert_eq!(busy, i18n::tr(i18n::Key::NodeProbeBusy));
        drop(guard);
    }

    #[test]
    fn cancelling_flags_the_running_check_only() {
        let first = begin_probe();
        let second = begin_probe();
        assert!(first.load(Ordering::SeqCst), "a new check cancels the previous one");
        assert!(!second.load(Ordering::SeqCst));
        assert!(cancel_service_probe());
        assert!(second.load(Ordering::SeqCst));
        end_probe(&second);
        assert!(!cancel_service_probe(), "nothing left to cancel");
        end_probe(&first);
    }

    #[test]
    fn node_service_probe_streams_items_with_hidden_probe_group() {
        let (port, _seen) = recording_server();
        let endpoint = nodes::ControllerEndpoint { host: "127.0.0.1".into(), port, secret: String::new() };
        let services = probe::services_by_ids(&["chatgpt".to_string(), "steam".to_string()]);
        let cancel = AtomicBool::new(false);
        let lock = Mutex::new(());
        let streamed: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let results = node_service_probe_streaming(&lock, &endpoint, port, "JP 01", &services, &cancel, &|item| {
            streamed.lock().unwrap().push(item.id.clone());
        })
        .unwrap();
        assert_eq!(results.len(), 2);
        let mut ids = streamed.into_inner().unwrap();
        ids.sort();
        assert_eq!(ids, vec!["chatgpt".to_string(), "steam".to_string()]);
    }

    #[test]
    fn leak_test_observes_cancel_before_and_after_exit_ip_lookup() {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 7890));
        // Pre-cancelled: neither exit IP lookup nor leak checks run.
        let pre_cancel = AtomicBool::new(true);
        let events: Mutex<Vec<probe::LeakTestItemEvent>> = Mutex::new(Vec::new());
        let report = probe::leak_test_with_runner(
            "http://127.0.0.1:7890".into(),
            addr,
            probe::LeakPlatform::Tunnel,
            false,
            None,
            Some(11),
            &pre_cancel,
            |_, _| panic!("exit IP lookup must not run when already cancelled"),
            |_, _, _| panic!("leak checks must not run when already cancelled"),
            |ev| events.lock().unwrap().push(ev),
        );
        assert_eq!(report.dns.reason, probe::REASON_CANCELLED);
        assert_eq!(report.ipv6.reason, probe::REASON_CANCELLED);
        assert_eq!(report.webrtc.reason, probe::REASON_CANCELLED);
        let seen = events.into_inner().unwrap();
        assert_eq!(seen.len(), 3);
        assert!(seen.iter().all(|ev| ev.run_id == Some(11)));

        // Cancelled during exit-IP lookup: skips DNS/IPv6/WebRTC and emits cancelled checks.
        let mid_cancel = AtomicBool::new(false);
        let events2: Mutex<Vec<probe::LeakTestItemEvent>> = Mutex::new(Vec::new());
        let report2 = probe::leak_test_with_runner(
            "http://127.0.0.1:7890".into(),
            addr,
            probe::LeakPlatform::Tunnel,
            false,
            None,
            Some(12),
            &mid_cancel,
            |_, flag| {
                flag.store(true, Ordering::SeqCst);
                None
            },
            |_, _, _| panic!("leak checks must not run if cancelled during exit-IP lookup"),
            |ev| events2.lock().unwrap().push(ev),
        );
        assert_eq!(report2.dns.reason, probe::REASON_CANCELLED);
        assert_eq!(report2.ipv6.reason, probe::REASON_CANCELLED);
        assert_eq!(report2.webrtc.reason, probe::REASON_CANCELLED);
        assert!(events2.into_inner().unwrap().iter().all(|ev| ev.phase != probe::LeakTestPhase::ExitIp));

        // Normal flow: emits exit_ip phase first with run_id, then streams each check phase.
        let ok_cancel = AtomicBool::new(false);
        let events3: Mutex<Vec<probe::LeakTestItemEvent>> = Mutex::new(Vec::new());
        let sample_exit = diagnostics::ExitIp {
            ip: "203.0.113.42".into(),
            region: "JP".into(),
            isp: "KDDI".into(),
            service: "ip.sb".into(),
            time_ms: 1000,
            country_code: Some("JP".into()),
            ..Default::default()
        };
        let _report3 = probe::leak_test_with_runner(
            "http://127.0.0.1:7890".into(),
            addr,
            probe::LeakPlatform::Tunnel,
            true,
            None,
            Some(13),
            &ok_cancel,
            |_, _| Some(sample_exit.clone()),
            |input, _, on_phase| {
                assert_eq!(input.exit.ips, vec!["203.0.113.42".to_string()]);
                let dns = probe::LeakCheck::incomplete("dns", "request_failed");
                on_phase(probe::LeakTestPhase::Dns, &dns);
                let ipv6 = probe::LeakCheck::incomplete("ipv6", "request_failed");
                on_phase(probe::LeakTestPhase::Ipv6, &ipv6);
                let webrtc = probe::LeakCheck::incomplete("webrtc", "request_failed");
                on_phase(probe::LeakTestPhase::Webrtc, &webrtc);
                probe::LeakReport { dns, ipv6, webrtc }
            },
            |ev| events3.lock().unwrap().push(ev),
        );
        let seen3 = events3.into_inner().unwrap();
        assert_eq!(
            seen3.iter().map(|ev| ev.phase).collect::<Vec<_>>(),
            vec![
                probe::LeakTestPhase::ExitIp,
                probe::LeakTestPhase::Dns,
                probe::LeakTestPhase::Ipv6,
                probe::LeakTestPhase::Webrtc,
            ]
        );
        assert_eq!(seen3[0].run_id, Some(13));
        assert_eq!(seen3[0].exit_ip, Some(sample_exit));
    }

    #[test]
    fn widget_mode_buttons_need_a_connection_and_a_known_mode() {
        assert_eq!(android_mode_ready("rule", true), 0);
        assert_eq!(android_mode_ready("global", true), 0);
        assert_eq!(android_mode_ready("direct", true), 0);
        assert_eq!(android_mode_ready("rule", false), 2, "never starts the kernel");
        assert_eq!(android_mode_ready("script", true), 2);
        assert_eq!(android_mode_ready("", true), 2);
    }

    #[test]
    fn the_kill_switch_event_follows_every_block_change_not_only_restore() {
        let last = AtomicBool::new(false);
        assert!(kill_switch_event_change(&last, false, None).is_none(), "idle: nothing sent");
        let on = kill_switch_event_change(&last, true, Some("blocked".into())).unwrap();
        assert_eq!(on, KillSwitchEvent { blocking: true, reason: Some("blocked".into()) });
        assert!(kill_switch_event_change(&last, true, Some("blocked".into())).is_none(), "no repeat");
        // A connect / disconnect / TUN-off snapshot without the block clears it…
        let off = kill_switch_event_change(&last, false, Some("stale".into())).unwrap();
        assert_eq!(off, KillSwitchEvent { blocking: false, reason: None });
        // …so the next crash block is announced again.
        assert!(kill_switch_event_change(&last, true, None).is_some_and(|event| event.blocking));
    }

    #[test]
    fn a_stale_kill_switch_change_never_overtakes_a_newer_one() {
        // Thread A saw the block (seq 1), thread B then lifted it (seq 2) and
        // sent first: A's late `blocking=true` must not reopen the banner.
        let mut emitted = 0;
        assert!(kill_switch_emit_due(&mut emitted, 2));
        assert!(!kill_switch_emit_due(&mut emitted, 1), "stale");
        assert!(!kill_switch_emit_due(&mut emitted, 2), "no repeat");
        assert!(kill_switch_emit_due(&mut emitted, 3));
        assert_eq!(emitted, 3);
    }

    #[test]
    fn an_automatic_test_never_takes_over_a_running_manual_test() {
        let active = Mutex::new(None);
        let seq = std::sync::atomic::AtomicU64::new(0);
        let manual = std::sync::Arc::new(AtomicBool::new(false));
        *active.lock().unwrap() = Some(ActiveNodeTest { run_id: 7, cancel: std::sync::Arc::clone(&manual) });
        assert!(claim_idle_node_test(&active, &seq).is_none(), "busy: skip");
        assert!(!manual.load(Ordering::SeqCst), "the manual test keeps running");
        assert_eq!(active.lock().unwrap().as_ref().map(|test| test.run_id), Some(7));
        *active.lock().unwrap() = None;
        let (run_id, cancel) = claim_idle_node_test(&active, &seq).expect("idle: runs");
        assert_eq!(run_id, 1);
        assert!(!cancel.load(Ordering::SeqCst));
        assert!(claim_idle_node_test(&active, &seq).is_none(), "one at a time");
    }

    #[test]
    fn the_linux_startup_cleanup_is_gated_and_waited_for_only_by_kernel_starts() {
        let kernel = std::path::Path::new("/opt/billow/billow-kernel");
        assert!(!linux_startup_cleanup_needed(false, Some(kernel)), "default installs: no process at launch");
        assert!(!linux_startup_cleanup_needed(true, None));
        assert!(linux_startup_cleanup_needed(true, Some(kernel)));

        static GATE: StartupGate = StartupGate::new();
        GATE.wait(); // nothing pending: returns at once
        GATE.begin();
        let waited = std::sync::Arc::new(AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&waited);
        let waiter = std::thread::spawn(move || {
            GATE.wait();
            flag.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(!waited.load(Ordering::SeqCst), "a kernel start waits for the cleanup");
        GATE.finish();
        waiter.join().unwrap();
        assert!(waited.load(Ordering::SeqCst));
    }

    #[test]
    fn render_palette_icon_rgba_tints_all_six_palettes_and_preserves_wave_shadow_and_corners() {
        // 4×4 synthetic icon containing:
        // (0,0) transparent corner, (1,1) saturated teal-blue tile pixel,
        // (2,1) crisp white wave pixel, (3,3) soft dark drop shadow pixel.
        let (w, h) = (4u32, 4u32);
        let mut base = vec![0u8; (w * h * 4) as usize];
        let set_px = |buf: &mut [u8], x: u32, y: u32, px: [u8; 4]| {
            let idx = ((y * w + x) * 4) as usize;
            buf[idx..idx + 4].copy_from_slice(&px);
        };
        set_px(&mut base, 0, 0, [0, 0, 0, 0]);
        set_px(&mut base, 1, 1, [20, 120, 180, 255]);
        set_px(&mut base, 2, 1, [255, 255, 255, 255]);
        set_px(&mut base, 3, 3, [20, 30, 40, 100]);

        let palettes = ["teal", "sapphire", "indigo", "terracotta", "berry", "graphite"];
        let mut light_tiles = Vec::new();
        for palette in palettes {
            let out = render_palette_icon_rgba(&base, w, h, palette, false);
            let px = |x: u32, y: u32| -> [u8; 4] {
                let idx = ((y * w + x) * 4) as usize;
                [out[idx], out[idx + 1], out[idx + 2], out[idx + 3]]
            };
            // Transparent corner stays fully transparent.
            assert_eq!(px(0, 0), [0, 0, 0, 0], "{palette} corner");
            // White wave stays bright white.
            assert_eq!(px(2, 1), [255, 255, 255, 255], "{palette} white wave");
            // Drop shadow becomes neutral dark slate with scaled alpha.
            assert_eq!(px(3, 3), [15, 23, 42, 72], "{palette} shadow");
            // Tile pixel is opaque and matches palette hue.
            let tile = px(1, 1);
            assert_eq!(tile[3], 255, "{palette} tile alpha");
            light_tiles.push((palette, tile));

            // Dark mode produces distinct tile shade from light mode.
            let dark = render_palette_icon_rgba(&base, w, h, palette, true);
            let dark_tile = [dark[20], dark[21], dark[22], dark[23]];
            assert_ne!(tile, dark_tile, "{palette} light vs dark tile");
        }

        // All 6 palettes produce mutually distinct tile colors.
        for i in 0..light_tiles.len() {
            for j in (i + 1)..light_tiles.len() {
                assert_ne!(
                    light_tiles[i].1, light_tiles[j].1,
                    "{} vs {} must differ",
                    light_tiles[i].0, light_tiles[j].0
                );
            }
        }
        // Terracotta tile has R > B; Sapphire tile has B > R.
        let terracotta = light_tiles.iter().find(|(p, _)| *p == "terracotta").unwrap().1;
        let sapphire = light_tiles.iter().find(|(p, _)| *p == "sapphire").unwrap().1;
        assert!(terracotta[0] > terracotta[2], "terracotta warm: {terracotta:?}");
        assert!(sapphire[2] > sapphire[0], "sapphire cool: {sapphire:?}");
    }

    #[test]
    fn rgba_to_win_icon_buffers_swaps_bgra_and_builds_word_aligned_and_mask() {
        // 4×2 synthetic icon: row 0 = [transparent, opaque(R=10,G=20,B=30), semi(A=128), transparent]
        //                     row 1 = [opaque, opaque, opaque, transparent]
        let rgba: Vec<u8> = vec![
            0, 0, 0, 0,
            10, 20, 30, 255,
            40, 50, 60, 128,
            0, 0, 0, 0,
            1, 2, 3, 255,
            4, 5, 6, 255,
            7, 8, 9, 255,
            0, 0, 0, 0,
        ];
        let (bgra, mask) = rgba_to_win_icon_buffers(&rgba, 4, 2).expect("valid buffers");
        assert_eq!(bgra.len(), 32);
        // Pixel (1,0): RGBA [10,20,30,255] -> BGRA [30,20,10,255]
        assert_eq!(&bgra[4..8], &[30, 20, 10, 255]);
        // Pixel (2,0): RGBA [40,50,60,128] -> BGRA [60,50,40,128]
        assert_eq!(&bgra[8..12], &[60, 50, 40, 128]);
        // 4px wide -> 2 bytes per scanline (16-bit WORD aligned) -> 4 bytes total
        assert_eq!(mask.len(), 4);
        // Row 0: bits 0 (0x80) and 3 (0x10) are transparent -> 0x90, padding byte 0x00
        assert_eq!(&mask[0..2], &[0x90, 0x00]);
        // Row 1: bit 3 (0x10) is transparent -> 0x10, padding byte 0x00
        assert_eq!(&mask[2..4], &[0x10, 0x00]);

        // Reject zero dimensions or truncated buffers.
        assert!(rgba_to_win_icon_buffers(&rgba, 0, 2).is_none());
        assert!(rgba_to_win_icon_buffers(&rgba[..8], 4, 2).is_none());
    }

    #[test]
    fn export_connections_and_profile_yaml_validate_and_write_safely() {
        let dir = std::env::temp_dir().join(format!(
            "billow-t6-export-{}",
            diagnostics::now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let csv_path = write_connections_export(
            &dir,
            "billow-connections-20261220.csv",
            "host,rule\nexample.com,DIRECT\n",
        )
        .expect("valid csv export");
        assert!(csv_path.is_file());
        assert!(validate_connections_export_filename("../evil.csv").is_err());
        assert!(validate_connections_export_filename("other-2026.csv").is_err());
        assert!(validate_connections_export_filename("billow-connections-1.txt").is_err());
        let oversized = "x".repeat(MAX_CONNECTIONS_EXPORT_BYTES + 1);
        assert!(write_connections_export(&dir, "billow-connections-big.json", &oversized).is_err());

        let yaml_path = write_profile_yaml_export(
            &dir,
            "My Profile / #1",
            "mixed-port: 7890\nrules:\n  - MATCH,DIRECT\n",
            1_700_000_000_000,
        )
        .expect("valid profile yaml export");
        assert!(yaml_path.is_file());
        assert!(yaml_path.file_name().unwrap().to_str().unwrap().starts_with("billow-profile-My-Profile"));
        assert!(write_profile_yaml_export(&dir, "Empty", "   ", 1_700_000_000_000).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tray_group_actions_map_distinctly_and_fastest_node_picks_lowest_reachable_delay() {
        #[cfg(desktop)]
        {
            assert!(matches!(
                BackendAction::from_tray(tray::TrayCommand::TestGroup("PROXY".into())),
                BackendAction::TestGroup(ref g) if g == "PROXY"
            ));
            assert!(matches!(
                BackendAction::from_tray(tray::TrayCommand::SelectFastest("PROXY".into())),
                BackendAction::SelectFastest(ref g) if g == "PROXY"
            ));
        }

        let snapshot = ProfileSnapshot {
            node_catalog: vec![nodes::NodeGroupView {
                name: "PROXY".into(),
                nodes: vec![
                    nodes::NodeItemView {
                        name: "Failed".into(),
                        delay_ms: Some(10),
                        failed: true,
                        ..Default::default()
                    },
                    nodes::NodeItemView {
                        name: "Slow".into(),
                        delay_ms: Some(180),
                        failed: false,
                        ..Default::default()
                    },
                    nodes::NodeItemView {
                        name: "Fast".into(),
                        delay_ms: Some(42),
                        failed: false,
                        ..Default::default()
                    },
                    nodes::NodeItemView {
                        name: "Untested".into(),
                        delay_ms: None,
                        failed: false,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(
            fastest_reachable_node_in_group(&snapshot, "PROXY"),
            Some(("Fast".to_string(), 42))
        );
        assert_eq!(fastest_reachable_node_in_group(&snapshot, "MISSING"), None);
    }
}
