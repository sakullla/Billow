//! The UI owns WinINet settings, even when an elevated process owns TUN.
//! The pipe closes on process death. A new session supersedes the old lease,
//! so its cleanup cannot disable a later owner of the same port.
use crate::takeover::{
    ProxyEndpoint, SystemProxySettings, ensure_pac_server, windows_proxy_matches,
};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use winreg::{
    RegKey,
    enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE},
    transaction::Transaction,
};

const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const OWNER: &str = "BillowProxyOwner";
const WATCH: &str = "--billow-proxy-guard";
static GUARD: Mutex<Option<(u64, Child)>> = Mutex::new(None);

#[derive(Serialize, Deserialize)]
struct Lease {
    id: u64,
    pid: u32,
    server: String,
    pac: Option<String>,
}

// A crash in the middle of a port change must leave either the old endpoint
// and its guard or the new pair. Never commit only half the settings.
fn update(path: &str, change: impl FnOnce(&RegKey) -> io::Result<bool>) -> io::Result<()> {
    let transaction = Transaction::new()?;
    let key = RegKey::predef(HKEY_CURRENT_USER).open_subkey_transacted_with_flags(
        path,
        &transaction,
        KEY_READ | KEY_WRITE,
    )?;
    let changed = change(&key)?;
    transaction.commit()?;
    if changed && path == KEY {
        notify_wininet();
    }
    Ok(())
}

fn optional<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        other => other.map(Some),
    }
}

fn lease(key: &RegKey) -> io::Result<Option<Lease>> {
    optional(key.get_value::<String, _>(OWNER))?
        .map(|s| serde_json::from_str(&s).map_err(io::Error::other))
        .transpose()
}

fn clear(key: &RegKey, owner: &Lease) -> io::Result<bool> {
    let mut changed = false;
    if let Some(pac) = owner.pac.as_ref() {
        if optional(key.get_value::<String, _>("AutoConfigURL"))?.as_ref() == Some(pac) {
            key.delete_value("AutoConfigURL")?;
            changed = true;
        }
    } else if optional(key.get_value::<String, _>("ProxyServer"))?.as_ref() == Some(&owner.server) {
        key.set_value("ProxyEnable", &0u32)?;
        changed = true;
    }
    Ok(changed)
}

fn release(key: &RegKey, id: u64) -> io::Result<bool> {
    if let Some(owner) = lease(key)?
        && owner.id == id
    {
        let changed = clear(key, &owner)?;
        key.delete_value(OWNER)?;
        return Ok(changed);
    }
    Ok(false)
}

pub fn recover_orphan() -> io::Result<()> {
    let key = RegKey::predef(HKEY_CURRENT_USER).open_subkey(KEY)?;
    if let Some(owner) = lease(&key)?
        && !crate::win_process::process_alive(owner.pid)?
    {
        update(KEY, |key| release(key, owner.id))?;
    }
    Ok(())
}

pub fn check_guard() -> io::Result<()> {
    let mut guard = GUARD.lock().unwrap();
    if let Some((id, child)) = guard.as_mut()
        && child.try_wait()?.is_some()
    {
        let key = RegKey::predef(HKEY_CURRENT_USER).open_subkey(KEY)?;
        if lease(&key)?.is_some_and(|owner| owner.id == *id) {
            *child = arm(*id)?;
        } else {
            *guard = None;
        }
    }
    Ok(())
}

fn watch(path: &str) -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut bytes = [0u8; 8];
    input.read_exact(&mut bytes)?;
    io::stdout().write_all(b"\n")?;
    if input.read(&mut [0])? == 0 {
        update(path, |key| release(key, u64::from_le_bytes(bytes)))?;
    }
    Ok(())
}

pub fn run_guard_if_requested() -> bool {
    if std::env::args_os().nth(1).as_deref() != Some(WATCH.as_ref()) {
        return false;
    }
    crate::shutdown::configure_helper_process();
    if let Err(err) = watch(KEY) {
        eprintln!("Billow proxy guard: {err}");
        std::process::exit(1);
    }
    true
}

fn arm(id: u64) -> io::Result<Child> {
    let mut child = Command::new(std::env::current_exe()?)
        .arg(WATCH)
        .creation_flags(0x08000000)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    child.stdin.as_mut().unwrap().write_all(&id.to_le_bytes())?;
    child.stdout.take().unwrap().read_exact(&mut [0])?;
    Ok(child)
}

pub fn set(endpoint: &ProxyEndpoint, settings: &SystemProxySettings) -> Result<(), String> {
    let pac = (settings.mode == "pac")
        .then(|| ensure_pac_server(&endpoint.host, endpoint.port, &settings.pac_script))
        .transpose()?;
    let owner = Lease {
        id: rand::random(),
        pid: std::process::id(),
        server: format!("{}:{}", endpoint.host, endpoint.port),
        pac,
    };
    let apply = || -> io::Result<()> {
        let mut guard = GUARD.lock().unwrap();
        let child = arm(owner.id)?;
        update(KEY, |key| {
            key.set_value(OWNER, &serde_json::to_string(&owner)?)?;
            if let Some(pac) = &owner.pac {
                key.set_value("ProxyEnable", &0u32)?;
                key.set_value("AutoConfigURL", pac)?;
            } else {
                optional(key.delete_value("AutoConfigURL"))?;
                key.set_value("ProxyOverride", &settings.bypass.join(";"))?;
                key.set_value("ProxyServer", &owner.server)?;
                key.set_value("ProxyEnable", &1u32)?;
            }
            Ok(true)
        })?;
        *guard = Some((owner.id, child));
        Ok(())
    };
    apply().map_err(|err| format!("系统代理没有打开：{err}"))
}

fn stale_legacy_pac(url: &str) -> bool {
    let Some(port) = url
        .strip_prefix("http://127.0.0.1:")
        .and_then(|s| s.strip_suffix("/billow.pac"))
        .and_then(|s| s.parse::<u16>().ok())
    else {
        return false;
    };
    // A live PAC listener may belong to another instance of a pre-lease build.
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
}

pub fn clear_if_matches(endpoint: &ProxyEndpoint) -> Result<(), String> {
    let cleanup = || -> io::Result<()> {
        let mut guard = GUARD.lock().unwrap();
        let mut released = None;
        update(KEY, |key| {
            let server = format!("{}:{}", endpoint.host, endpoint.port);
            if let Some(owner) = lease(key)? {
                if owner.server != server
                    || (owner.pid != std::process::id()
                        && crate::win_process::process_alive(owner.pid)?)
                {
                    return Ok(false);
                }
                released = Some(owner.id);
                release(key, owner.id)
            } else {
                // Pre-lease profiles persisted only the mixed endpoint, not the PAC port.
                let mut changed = clear(
                    key,
                    &Lease {
                        id: 0,
                        pid: 0,
                        server,
                        pac: None,
                    },
                )?;
                if optional(key.get_value::<String, _>("AutoConfigURL"))?
                    .is_some_and(|url| stale_legacy_pac(&url))
                {
                    key.delete_value("AutoConfigURL")?;
                    changed = true;
                }
                Ok(changed)
            }
        })?;
        if guard.as_ref().is_some_and(|(id, _)| Some(*id) == released)
            && let Some((_, mut child)) = guard.take()
        {
            child.wait()?;
        }
        Ok(())
    };
    cleanup().map_err(|err| format!("系统代理未能关闭：{err}"))
}

pub fn matches(endpoint: &ProxyEndpoint, settings: &SystemProxySettings) -> Result<bool, String> {
    let check = || -> io::Result<bool> {
        let key = RegKey::predef(HKEY_CURRENT_USER).open_subkey(KEY)?;
        let enable = optional(key.get_value::<u32, _>("ProxyEnable"))?.map(|n| n.to_string());
        let server = optional(key.get_value::<String, _>("ProxyServer"))?;
        let pac = optional(key.get_value::<String, _>("AutoConfigURL"))?;
        Ok(windows_proxy_matches(
            enable.as_deref(),
            server.as_deref(),
            pac.as_deref(),
            endpoint,
            settings,
        ))
    };
    check().map_err(|err| format!("无法读取系统代理：{err}"))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forced_owner_exit_releases_proxy_and_kernel_job() {
        use crate::win_process::{process_alive, try_bind_to_app_lifetime};
        use std::time::{Duration, Instant};
        const NAME: &str = "win_proxy::tests::forced_owner_exit_releases_proxy_and_kernel_job";
        const SESSION: &str = "BILLOW_GUARD_TEST_SESSION";
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let session = std::env::var(SESSION)
            .ok()
            .map(|s| s.parse::<u64>().unwrap());
        let id = session.unwrap_or_else(rand::random);
        let path = format!(r"Software\Billow-guard-test-{id}");
        if std::env::var_os("BILLOW_GUARD_TEST_WATCH").is_some() && session.is_some() {
            watch(&path).unwrap();
            return;
        }
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", NAME])
            .env(SESSION, id.to_string())
            .stdout(Stdio::null());
        if session.is_some() {
            // Only this sacrificial test process and its descendants are involved.
            let mut guard = command
                .env("BILLOW_GUARD_TEST_WATCH", "1")
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            guard
                .stdin
                .as_mut()
                .unwrap()
                .write_all(&id.to_le_bytes())
                .unwrap();
            let system = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap());
            let kernel = Command::new(system.join("System32").join("ping.exe"))
                .args(["-n", "30", "127.0.0.1"])
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            try_bind_to_app_lifetime(&kernel).unwrap();
            let key = hkcu.open_subkey_with_flags(&path, KEY_WRITE).unwrap();
            let owner = Lease {
                id,
                pid: std::process::id(),
                server: "127.0.0.1:41000".into(),
                pac: None,
            };
            key.set_value(OWNER, &serde_json::to_string(&owner).unwrap())
                .unwrap();
            key.set_value("ProxyServer", &owner.server).unwrap();
            key.set_value("ProxyEnable", &1u32).unwrap();
            key.set_value("KernelPid", &kernel.id()).unwrap();
            std::thread::park_timeout(Duration::from_secs(15));
            panic!("test owner was not terminated");
        }
        let (key, _) = hkcu.create_subkey(&path).unwrap();
        let mut parent = command.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let pid = loop {
            if let Some(pid) = optional(key.get_value::<u32, _>("KernelPid")).unwrap() {
                break pid;
            }
            assert!(parent.try_wait().unwrap().is_none() && Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(process_alive(pid).unwrap());
        assert_eq!(key.get_value::<u32, _>("ProxyEnable").unwrap(), 1);
        parent.kill().unwrap();
        parent.wait().unwrap();
        while lease(&key).unwrap().is_some() || process_alive(pid).unwrap() {
            assert!(Instant::now() < deadline, "orphaned proxy or kernel");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(key.get_value::<u32, _>("ProxyEnable").unwrap(), 0);
        drop(key);
        hkcu.delete_subkey(&path).unwrap();
    }

    #[test]
    fn cleanup_respects_replaced_sessions_manual_endpoints_and_pac_urls() {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let path = format!(r"Software\Billow-guard-test-{}", rand::random::<u64>());
        let (key, _) = hkcu.create_subkey(&path).unwrap();
        let mut owner = Lease {
            id: 2,
            pid: std::process::id(),
            server: "127.0.0.1:41000".into(),
            pac: None,
        };
        key.set_value(OWNER, &serde_json::to_string(&owner).unwrap())
            .unwrap();
        key.set_value("ProxyServer", &owner.server).unwrap();
        key.set_value("ProxyEnable", &1u32).unwrap();
        update(&path, |key| release(key, 1)).unwrap();
        assert_eq!(key.get_value::<u32, _>("ProxyEnable").unwrap(), 1);
        assert_eq!(lease(&key).unwrap().unwrap().id, 2);
        key.set_value("ProxyServer", &"127.0.0.1:42000").unwrap();
        update(&path, |key| release(key, 2)).unwrap();
        assert_eq!(key.get_value::<u32, _>("ProxyEnable").unwrap(), 1);
        key.set_value(OWNER, &serde_json::to_string(&owner).unwrap())
            .unwrap();
        key.set_value("ProxyServer", &owner.server).unwrap();
        update(&path, |key| release(key, 2)).unwrap();
        assert_eq!(key.get_value::<u32, _>("ProxyEnable").unwrap(), 0);
        assert!(lease(&key).unwrap().is_none());

        let url = "http://127.0.0.1:41001/billow.pac";
        owner.pac = Some(url.into());
        for current in ["http://127.0.0.1:42001/billow.pac", url] {
            key.set_value(OWNER, &serde_json::to_string(&owner).unwrap())
                .unwrap();
            key.set_value("AutoConfigURL", &current).unwrap();
            update(&path, |key| release(key, 2)).unwrap();
            let remaining = optional(key.get_value::<String, _>("AutoConfigURL")).unwrap();
            assert_eq!(remaining.as_deref(), (current != url).then_some(current));
        }
        // A failed handoff must leave the old lease and port together.
        assert!(
            update(&path, |key| {
                key.set_value("ProxyEnable", &1u32)?;
                key.set_value(OWNER, &serde_json::to_string(&owner)?)?;
                Err(io::Error::other("interrupted"))
            })
            .is_err()
        );
        assert_eq!(key.get_value::<u32, _>("ProxyEnable").unwrap(), 0);
        assert!(lease(&key).unwrap().is_none());
        drop(key);
        hkcu.delete_subkey(&path).unwrap();
    }
}
