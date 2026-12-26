//! A tile can run before Tao has created an Activity or a Tauri AppHandle.
//! The process owns the runtime. Tauri attaches to its locks, never moves it.
use super::*;
use jni::objects::{GlobalRef, JClass, JObject};
use std::sync::{Once, OnceLock};

static APPLICATION: OnceLock<(jni::JavaVM, GlobalRef)> = OnceLock::new();
static RUNTIME: OnceLock<Runtime> = OnceLock::new();
static WORKERS: Once = Once::new();

thread_local! {
    pub(super) static TILE_TAP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[derive(Clone)]
pub(super) struct Runtime {
    session: Arc<Mutex<ProfileSession>>,
    pub(super) traffic: TrafficStore,
    kernel_version: Option<String>,
    from_tile: bool,
}

impl SessionHost for Runtime {
    fn profile<T>(&self, f: impl FnOnce(&mut ProfileSession) -> T) -> T {
        f(&mut lock_profiles(&self.session))
    }

    fn change<T>(&self, f: impl FnOnce(&mut ProfileSession) -> T) -> T {
        if let Some(app) = android_app() {
            return with_session_raw(&app, f);
        }
        // Before UI attach the packaged engine paths are fixed.
        self.profile(|session| {
            let result = f(session);
            session.book.rearm_kill_switch_if_due(&mut session.tun);
            result
        })
    }

    fn ui(&self) -> Option<AppHandle> {
        android_app()
    }
}

pub(super) fn runtime() -> Option<&'static Runtime> {
    RUNTIME.get()
}

fn start_workers(host: &'static Runtime) {
    WORKERS.call_once(|| {
        spawn_kernel_guardian(host, !host.from_tile);
        spawn_traffic_recorder(host.clone(), host.traffic.clone());
        spawn_auto_update(host.clone());
        spawn_android_status(host);
    });
}

pub(super) fn attach(app: &tauri::App) -> tauri::Result<()> {
    let root = app.path().app_data_dir()?;
    let host = RUNTIME.get_or_init(|| open(&root, false));
    app.manage(ProfileStore::shared(host.session.clone()));
    app.manage(host.traffic.clone());
    bind_install_links(app.handle());
    prepare_sync(app);
    *ANDROID_APP.lock().unwrap() = Some(app.handle().clone());
    start_workers(host);
    wake_android_status();
    Ok(())
}

pub(super) fn refresh(profiles: &[String], overrides: &[String]) {
    let host = RUNTIME.get().unwrap();
    let endpoint = host.profile(|session| {
        session
            .book
            .is_connected()
            .then(|| ProfileBook::controller_of(&mut session.runtime))
            .flatten()
    });
    let client = HttpSubscriptionClient::with_kernel_version(host.kernel_version.as_deref())
        .with_dns_fallback(endpoint);
    for id in profiles {
        refresh_one(host, &client, id);
    }
    for id in overrides {
        if let Err((error, _)) = refresh_one_override(host, &client, id) {
            eprintln!("Billow override refresh: {error}");
        }
    }
    host.changed(host.profile(|session| session.book.snapshot()));
}

// Do not initialize ndk-context ourselves: Tao initializes it exactly once.
pub(crate) struct Context(*mut std::ffi::c_void, *mut std::ffi::c_void);

impl Context {
    pub(crate) fn vm(&self) -> *mut std::ffi::c_void {
        self.0
    }
    pub(crate) fn context(&self) -> *mut std::ffi::c_void {
        self.1
    }
}

pub(crate) fn context() -> Context {
    if let Some((vm, application)) = APPLICATION.get() {
        Context(
            vm.get_java_vm_pointer().cast(),
            application.as_obj().as_raw().cast(),
        )
    } else {
        let ctx = ndk_context::android_context();
        Context(ctx.vm(), ctx.context())
    }
}

pub(super) fn rust_kernel() -> Option<std::path::PathBuf> {
    kernel::android_app_dir("nativeLibraryDir")
        .map(|dir| dir.join("libbillow_kernel.so"))
        .filter(|path| path.is_file())
}

fn open(root: &std::path::Path, from_tile: bool) -> Runtime {
    let state = read_shell_state(&root.join("shell-state.json"));
    i18n::apply_preference(&state.language);
    let directory = root.join("profiles");
    let mut book = ProfileBook::open(&directory);
    book.set_snapshots_dir(root.join("snapshots"));
    book.set_insecure_marks(state.insecure_node_marks);
    book.refresh_installed(&mut takeover::HostInstalledApps);
    let mut proxy = takeover::host_proxy();
    book.release_lingering_proxy(&mut proxy);
    let mut session = ProfileSession {
        book,
        runtime: ProcessRuntime::new(&directory),
        proxy,
        tun: takeover::host_tun(),
        vpn: takeover::host_vpn(),
    };
    let (mihomo, kernel_version) = if Engine::packaged() == Some(Engine::Rust) {
        (None, None)
    } else {
        let manager = KernelManager::open(root.join("kernels"), PlatformTarget::current());
        (manager.installed_path(), manager.status().version)
    };
    let rust = if Engine::packaged() == Some(Engine::Mihomo) {
        None
    } else {
        rust_kernel()
    };
    prepare_runtime_paths(&mut session, mihomo, rust);
    sync_platform_kill_switch(&mut session);
    Runtime {
        session: Arc::new(Mutex::new(session)),
        traffic: open_traffic_history(
            root.join("traffic-history.json"),
            state.traffic_history,
            state.traffic_insights,
        ),
        kernel_version,
        from_tile,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_billow_client_BillowVpnBridge_nativeTileTap(
    env: jni::JNIEnv,
    _class: JClass,
    application: JObject,
) -> i32 {
    if APPLICATION.get().is_none() {
        let Ok(vm) = env.get_java_vm() else { return 2 };
        let Ok(reference) = env.new_global_ref(application) else {
            return 2;
        };
        APPLICATION.get_or_init(|| (vm, reference));
    }
    let Some(root) = kernel::android_app_dir("dataDir") else {
        return 2;
    };
    let host = RUNTIME.get_or_init(|| open(&root, true));
    start_workers(host);
    // Consent can be revoked after plan_tap. Never prompt from this worker,
    // even if a previous activity is still reachable in the background.
    TILE_TAP.set(true);
    let result = android_tap(false, false);
    TILE_TAP.set(false);
    result
}
