//! Cross-platform Wi-Fi / SSID scene automation (R5).
//!
//! Pure state machine handling:
//! - 3-second debounce to prevent flapping on weak/switching Wi-Fi signals;
//! - Permission-state gating so missing location/Wi-Fi permissions never cause
//!   a false switch to Direct or an unintended disconnect;
//! - Pre-trust state capture (`was_connected`, `mode`) and automatic restore
//!   when leaving a trusted SSID;
//! - Respecting manual mode/connection overrides for the duration of the
//!   current trusted Wi-Fi session;
//! - Platform SSID probing on Windows (`wlanapi.dll`), macOS (`CoreWLAN` via
//!   `libloading` + `objc2`), Linux (`nmcli` / `iwgetid`), Android JNI bridge
//!   (`WifiSceneMonitor.kt`), and iOS native `NEOnDemandRule` sync (`ios_vpn`).

#![allow(dead_code)]

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::i18n::{self, Key};
use crate::shell::{WifiSceneAction, WifiSceneSettings};

pub const DEFAULT_DEBOUNCE: Duration = Duration::from_secs(3);

#[cfg(target_os = "android")]
pub(crate) fn trace(message: std::fmt::Arguments<'_>) {
    use std::ffi::{CString, c_char};
    #[link(name = "log")]
    unsafe extern "C" {
        fn __android_log_write(priority: i32, tag: *const c_char, text: *const c_char) -> i32;
    }
    // __android_log_is_loggable is not available on all supported Android APIs.
    let mut value = [0; libc::PROP_VALUE_MAX as usize];
    unsafe { libc::__system_property_get(c"log.tag.BillowWifi".as_ptr(), value.as_mut_ptr()) };
    if value[0] == b'D' as c_char {
        let text = CString::new(message.to_string()).unwrap();
        unsafe { __android_log_write(3, c"BillowWifi".as_ptr(), text.as_ptr()) };
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PermissionState {
    Granted,
    Denied,
    Restricted,
    #[default]
    Unknown,
}

impl PermissionState {
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "granted" => Self::Granted,
            "denied" => Self::Denied,
            "restricted" => Self::Restricted,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiProbe {
    pub ssid: Option<String>,
    pub permission: PermissionState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreTrustState {
    pub was_connected: bool,
    pub mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WifiSceneEffect {
    None,
    SwitchMode { mode: String, reason: String },
    Disconnect { reason: String },
    Reconnect { mode: Option<String>, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiSceneStatus {
    pub enabled: bool,
    pub trusted_ssids: Vec<String>,
    pub action: WifiSceneAction,
    #[serde(default)]
    pub current_ssid: Option<String>,
    pub permission: PermissionState,
    pub active: bool,
    #[serde(default)]
    pub active_ssid: Option<String>,
    pub overridden: bool,
    pub platform_mode: String,
}

pub fn platform_mode_str() -> &'static str {
    if cfg!(target_os = "ios") {
        "ios_on_demand"
    } else if cfg!(target_os = "android") {
        "android"
    } else {
        "desktop"
    }
}

/// Normalizes an OS-reported SSID string, stripping surrounding quotes and
/// rejecting blank or placeholder values (`<unknown ssid>`, `0x`).
pub fn sanitize_ssid(raw: Option<&str>) -> Option<String> {
    let text = raw?.trim();
    if text.is_empty() {
        return None;
    }
    let unquoted = if text.len() >= 2 && text.starts_with('"') && text.ends_with('"') {
        &text[1..text.len() - 1]
    } else {
        text
    };
    let clean: String = unquoted
        .chars()
        .filter(|ch| !ch.is_control())
        .take(64)
        .collect();
    let clean = clean.trim();
    if clean.is_empty()
        || clean.eq_ignore_ascii_case("<unknown ssid>")
        || clean.eq_ignore_ascii_case("0x")
    {
        return None;
    }
    Some(clean.to_string())
}

pub struct WifiSceneMachine {
    settings: WifiSceneSettings,
    debounce: Duration,
    permission: PermissionState,
    raw_ssid: Option<String>,
    pending_ssid: Option<Option<String>>,
    pending_since: Option<Instant>,
    stable_ssid: Option<String>,
    engaged_ssid: Option<String>,
    pre_trust: Option<PreTrustState>,
    manually_overridden_for_ssid: Option<String>,
    pending_tile_override: Option<i64>,
    #[cfg(any(target_os = "android", test))]
    event_order: i64,
    #[cfg(any(target_os = "android", test))]
    wifi_handle: i64,
}

impl WifiSceneMachine {
    #[cfg(target_os = "android")]
    pub fn trace_transition(&self, stage: &str, effect: &WifiSceneEffect) {
        let action = match effect {
            WifiSceneEffect::None => "None",
            WifiSceneEffect::Disconnect { .. } => "Disconnect",
            WifiSceneEffect::Reconnect { .. } => "Reconnect",
            WifiSceneEffect::SwitchMode { .. } => "SwitchMode",
        };
        wifi_trace!("{stage} order={} handle={} override={:?} manual={} debounce={} effect={action}",
            self.event_order, self.wifi_handle, self.pending_tile_override,
            self.manually_overridden_for_ssid.is_some(), self.has_pending_transition());
    }

    pub fn new(settings: WifiSceneSettings) -> Self {
        Self::with_debounce(settings, DEFAULT_DEBOUNCE)
    }

    pub fn with_debounce(settings: WifiSceneSettings, debounce: Duration) -> Self {
        Self {
            settings: settings.normalized(),
            debounce,
            permission: if cfg!(target_os = "ios") {
                PermissionState::Granted
            } else {
                PermissionState::Unknown
            },
            raw_ssid: None,
            pending_ssid: None,
            pending_since: None,
            stable_ssid: None,
            engaged_ssid: None,
            pre_trust: None,
            manually_overridden_for_ssid: None,
            pending_tile_override: None,
            #[cfg(any(target_os = "android", test))]
            event_order: 0,
            #[cfg(any(target_os = "android", test))]
            wifi_handle: -1,
        }
    }

    pub fn settings(&self) -> &WifiSceneSettings {
        &self.settings
    }

    pub fn enabled(&self) -> bool {
        self.settings.enabled
    }

    pub fn has_pending_transition(&self) -> bool {
        self.pending_ssid.is_some()
    }

    /// Returns how much time remains before the currently pending SSID transition
    /// commits (`Some(Duration::ZERO)` when ready to commit now, `None` when idle).
    pub fn pending_debounce_remaining(&self, now: Instant) -> Option<Duration> {
        let since = self.pending_since?;
        Some(self.debounce.saturating_sub(now.saturating_duration_since(since)))
    }

    /// Updates displayed `current_ssid` and `permission` for read-only status
    /// queries without advancing debounce timers or mutating automation state.
    pub fn record_probe_for_display(&mut self, ssid: Option<&str>, permission: PermissionState) {
        let clean = sanitize_ssid(ssid);
        self.permission = permission;
        if permission != PermissionState::Granted && clean.is_none() {
            self.raw_ssid = None;
        } else {
            self.raw_ssid = clean;
        }
    }

    pub fn status(&self) -> WifiSceneStatus {
        let current_ssid = self.stable_ssid.clone().or_else(|| self.raw_ssid.clone());
        let active = self.settings.enabled
            && self.engaged_ssid.is_some()
            && self.manually_overridden_for_ssid.as_deref() != self.engaged_ssid.as_deref();
        let overridden = self.settings.enabled
            && self.engaged_ssid.is_some()
            && self.manually_overridden_for_ssid.as_deref() == self.engaged_ssid.as_deref();
        WifiSceneStatus {
            enabled: self.settings.enabled,
            trusted_ssids: self.settings.trusted_ssids.clone(),
            action: self.settings.action,
            current_ssid,
            permission: self.permission,
            active,
            active_ssid: if active { self.engaged_ssid.clone() } else { None },
            overridden,
            platform_mode: platform_mode_str().to_string(),
        }
    }

    /// Updates automation settings and reconciles immediately against the
    /// already-stable SSID (without waiting another debounce window).
    pub fn update_settings(
        &mut self,
        settings: WifiSceneSettings,
        is_connected: bool,
        current_mode: &str,
    ) -> WifiSceneEffect {
        let prev_action = self.settings.action;
        self.settings = settings.normalized();
        if !self.settings.enabled {
            self.pending_tile_override = None;
            self.engaged_ssid = None;
            self.pre_trust = None;
            self.manually_overridden_for_ssid = None;
            self.pending_ssid = None;
            self.pending_since = None;
            return WifiSceneEffect::None;
        }
        #[cfg(any(target_os = "android", test))]
        if self.wifi_handle != 0 && self.raw_ssid.is_none() {
            return WifiSceneEffect::None;
        }
        if prev_action != self.settings.action && self.engaged_ssid.is_some() {
            // Re-evaluate under the newly chosen action on the current SSID.
            self.engaged_ssid = None;
            self.manually_overridden_for_ssid = None;
        }
        if self.permission != PermissionState::Granted && self.stable_ssid.is_none() {
            return WifiSceneEffect::None;
        }
        self.reconcile(is_connected, current_mode)
    }

    /// Feeds a freshly observed `(ssid, permission)` sample into the debouncer
    /// and state machine.
    pub fn observe(
        &mut self,
        ssid: Option<&str>,
        permission: PermissionState,
        now: Instant,
        is_connected: bool,
        current_mode: &str,
    ) -> WifiSceneEffect {
        let clean = sanitize_ssid(ssid);
        self.permission = permission;

        // If the OS denied or restricted SSID reading and returned no SSID,
        // keep the current proxy state completely untouched (R5 safety rule).
        if permission != PermissionState::Granted && clean.is_none() {
            self.raw_ssid = None;
            self.pending_ssid = None;
            self.pending_since = None;
            return WifiSceneEffect::None;
        }

        self.raw_ssid = clean.clone();

        if clean == self.stable_ssid {
            self.pending_tile_override = None;
            self.pending_ssid = None;
            self.pending_since = None;
            return WifiSceneEffect::None;
        }

        if self.pending_ssid.as_ref() != Some(&clean) {
            self.pending_ssid = Some(clean);
            self.pending_since = Some(now);
            if self.debounce.is_zero() {
                return self.commit_pending(is_connected, current_mode);
            }
            return WifiSceneEffect::None;
        }

        if let Some(since) = self.pending_since {
            if now.saturating_duration_since(since) >= self.debounce {
                return self.commit_pending(is_connected, current_mode);
            }
        }
        WifiSceneEffect::None
    }

    /// Advances an in-flight debounce timer without requiring a new OS sample.
    pub fn poll_debounce(
        &mut self,
        now: Instant,
        is_connected: bool,
        current_mode: &str,
    ) -> WifiSceneEffect {
        let Some(since) = self.pending_since else {
            return WifiSceneEffect::None;
        };
        if now.saturating_duration_since(since) < self.debounce {
            return WifiSceneEffect::None;
        }
        self.commit_pending(is_connected, current_mode)
    }

    /// Records that the user manually changed mode or connection state while
    /// automation was engaged on the current trusted SSID. Automation will not
    /// fight the user until leaving this SSID.
    pub fn note_manual_override(&mut self) {
        if let Some(ssid) = self.engaged_ssid.clone() {
            self.manually_overridden_for_ssid = Some(ssid);
            self.pre_trust = None;
        }
    }

    #[cfg(any(target_os = "android", test))]
    pub fn note_tile_override(&mut self, order: i64, network: i64) {
        if order <= self.event_order {
            return;
        }
        self.event_order = order;
        if network == -1 {
            return;
        }
        self.pending_tile_override = None;
        if self.wifi_handle != network {
            self.pending_ssid = None;
            self.pending_since = None;
        }
        if !self.settings.enabled || network == 0 {
            return;
        }
        if self.wifi_handle != network || self.raw_ssid.is_none() || self.has_pending_transition() {
            self.pending_tile_override = Some(network);
        } else {
            self.note_manual_override();
        }
    }

    #[cfg(any(target_os = "android", test))]
    pub fn observe_android(
        &mut self, order: i64, network: i64, ssid: Option<&str>, permission: PermissionState,
        now: Instant, is_connected: bool, current_mode: &str,
    ) -> WifiSceneEffect {
        // Blocking JNI workers can arrive out of order after waiting for the session.
        if order <= self.event_order {
            return WifiSceneEffect::None;
        }
        self.event_order = order;
        // -1 is inconclusive. Only a positive handle (even without an SSID)
        // contradicts the confirmed loss of the last Wi-Fi (0).
        if network == -1 {
            self.permission = permission;
            self.raw_ssid = None;
            if self.wifi_handle != 0 {
                self.pending_ssid = None;
                self.pending_since = None;
            }
            return WifiSceneEffect::None;
        }
        if self.pending_tile_override != Some(network) {
            self.pending_tile_override = None;
        }
        if self.wifi_handle != network {
            self.wifi_handle = network;
            self.pending_ssid = None;
            self.pending_since = None;
            if self.manually_overridden_for_ssid.take().is_some() {
                self.engaged_ssid = None;
                self.stable_ssid = None;
            }
        }
        if network != 0 && sanitize_ssid(ssid).is_none() {
            // A redacted sample is not a departure, even with location permission.
            self.permission = permission;
            self.raw_ssid = None;
            self.pending_ssid = None;
            self.pending_since = None;
            return WifiSceneEffect::None;
        }
        if self.pending_tile_override.is_some() && sanitize_ssid(ssid) == self.engaged_ssid {
            self.note_manual_override();
        }
        self.observe(ssid, permission, now, is_connected, current_mode)
    }

    fn commit_pending(&mut self, is_connected: bool, current_mode: &str) -> WifiSceneEffect {
        if let Some(next_ssid) = self.pending_ssid.take() {
            self.pending_since = None;
            self.stable_ssid = next_ssid;
            if self.manually_overridden_for_ssid != self.stable_ssid {
                self.manually_overridden_for_ssid = None;
            }
            if self.pending_tile_override.take().is_some()
                && self.stable_ssid.as_deref().is_some_and(|ssid| self.is_trusted(ssid))
            {
                self.engaged_ssid = self.stable_ssid.clone();
                self.note_manual_override();
                return WifiSceneEffect::None;
            }
            return self.reconcile(is_connected, current_mode);
        }
        WifiSceneEffect::None
    }

    fn is_trusted(&self, ssid: &str) -> bool {
        self.settings
            .trusted_ssids
            .iter()
            .any(|candidate| candidate == ssid)
    }

    fn reconcile(&mut self, is_connected: bool, current_mode: &str) -> WifiSceneEffect {
        if !self.settings.enabled {
            return WifiSceneEffect::None;
        }

        match self.stable_ssid.clone() {
            Some(ssid) if self.is_trusted(&ssid) => {
                if self.manually_overridden_for_ssid.as_deref() == Some(ssid.as_str()) {
                    return WifiSceneEffect::None;
                }
                if self.engaged_ssid.as_deref() == Some(ssid.as_str()) {
                    return WifiSceneEffect::None;
                }
                if self.pre_trust.is_none() {
                    self.pre_trust = Some(PreTrustState {
                        was_connected: is_connected,
                        mode: current_mode.to_string(),
                    });
                }
                self.engaged_ssid = Some(ssid.clone());
                match self.settings.action {
                    WifiSceneAction::Direct => {
                        if is_connected && !current_mode.eq_ignore_ascii_case("direct") {
                            WifiSceneEffect::SwitchMode {
                                mode: "direct".to_string(),
                                reason: i18n::tr_args(
                                    Key::WifiSceneEnteredDirect,
                                    &[("ssid", &ssid)],
                                ),
                            }
                        } else {
                            WifiSceneEffect::None
                        }
                    }
                    WifiSceneAction::Disconnect => {
                        if is_connected {
                            WifiSceneEffect::Disconnect {
                                reason: i18n::tr_args(
                                    Key::WifiSceneEnteredDisconnect,
                                    &[("ssid", &ssid)],
                                ),
                            }
                        } else {
                            WifiSceneEffect::None
                        }
                    }
                }
            }
            _ => {
                self.manually_overridden_for_ssid = None;
                let Some(_previous_ssid) = self.engaged_ssid.take() else {
                    return WifiSceneEffect::None;
                };
                let Some(pre) = self.pre_trust.take() else {
                    return WifiSceneEffect::None;
                };
                match self.settings.action {
                    WifiSceneAction::Direct => {
                        if is_connected
                            && !pre.mode.is_empty()
                            && !pre.mode.eq_ignore_ascii_case(current_mode)
                        {
                            WifiSceneEffect::SwitchMode {
                                mode: pre.mode,
                                reason: i18n::tr(Key::WifiSceneRestored).to_string(),
                            }
                        } else {
                            WifiSceneEffect::None
                        }
                    }
                    WifiSceneAction::Disconnect => {
                        if pre.was_connected && !is_connected {
                            WifiSceneEffect::Reconnect {
                                mode: (!pre.mode.is_empty()).then_some(pre.mode),
                                reason: i18n::tr(Key::WifiSceneRestored).to_string(),
                            }
                        } else {
                            WifiSceneEffect::None
                        }
                    }
                }
            }
        }
    }
}

// ─────────────────────────── Linux Output Parsers ───────────────────────────

/// Parses `nmcli -t -f active,ssid dev wifi` output (each line is `yes:<ssid>`
/// or `no:<ssid>`, with literal colons escaped as `\:`).
pub fn parse_nmcli_active_ssid(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let Some(rest) = line.strip_prefix("yes:") else {
            continue;
        };
        let unescaped = rest.replace("\\:", ":").replace("\\\\", "\\");
        if let Some(ssid) = sanitize_ssid(Some(&unescaped)) {
            return Some(ssid);
        }
    }
    None
}

/// Parses `iwgetid -r` output.
pub fn parse_iwgetid_output(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .find_map(|line| sanitize_ssid(Some(line)))
}

// ─────────────────────────── Platform Probing ───────────────────────────

pub fn probe_wifi() -> WifiProbe {
    platform::probe_wifi()
}

pub fn sync_ios_on_demand(
    settings: &WifiSceneSettings,
    engine: Option<&str>,
) -> Result<(), String> {
    #[cfg(target_os = "ios")]
    {
        let normalized = settings.clone().normalized();
        let enabled = normalized.enabled && !normalized.trusted_ssids.is_empty();
        crate::ios_vpn::set_on_demand(enabled, normalized.trusted_ssids, engine)
            .map(|_| ())
            .map_err(|err| err.to_string())
    }
    #[cfg(not(target_os = "ios"))]
    {
        let _ = (settings, engine);
        Ok(())
    }
}

#[cfg(target_os = "android")]
pub use platform::{
    android_open_settings, android_request_permission, android_wifi_event, start_android_monitor, stop_android_monitor,
};

#[cfg(target_os = "macos")]
mod platform {
    use std::sync::OnceLock;

    use objc2::msg_send;
    use objc2::runtime::{AnyClass, AnyObject};
    use objc2_foundation::NSString;

    use super::{PermissionState, WifiProbe, sanitize_ssid};

    fn ensure_core_wlan_loaded() -> bool {
        static LIB: OnceLock<Option<libloading::Library>> = OnceLock::new();
        LIB.get_or_init(|| unsafe {
            libloading::Library::new(
                "/System/Library/Frameworks/CoreWLAN.framework/CoreWLAN",
            )
            .ok()
        })
        .is_some()
    }

    pub fn probe_wifi() -> WifiProbe {
        if !ensure_core_wlan_loaded() {
            return WifiProbe {
                ssid: None,
                permission: PermissionState::Restricted,
            };
        }
        unsafe {
            let Some(client_cls) = AnyClass::get(c"CWWiFiClient") else {
                return WifiProbe {
                    ssid: None,
                    permission: PermissionState::Restricted,
                };
            };
            let client: *mut AnyObject = msg_send![client_cls, sharedWiFiClient];
            if client.is_null() {
                return WifiProbe {
                    ssid: None,
                    permission: PermissionState::Unknown,
                };
            }
            let iface: *mut AnyObject = msg_send![client, interface];
            if iface.is_null() {
                return WifiProbe {
                    ssid: None,
                    permission: PermissionState::Restricted,
                };
            }
            let ssid_ptr: *mut NSString = msg_send![iface, ssid];
            if !ssid_ptr.is_null() {
                let text = (&*ssid_ptr).to_string();
                if let Some(clean) = sanitize_ssid(Some(&text)) {
                    return WifiProbe {
                        ssid: Some(clean),
                        permission: PermissionState::Granted,
                    };
                }
            }
            // On macOS 14+, CoreWLAN redacts `ssid` (returning nil) when Location
            // Services is denied even while the interface is associated to a Wi-Fi AP.
            // Check `wlanChannel` / `rssiValue` / `powerOn` to detect redaction vs
            // genuinely not connected to Wi-Fi.
            let power_on: bool = msg_send![iface, powerOn];
            let channel: *mut AnyObject = msg_send![iface, wlanChannel];
            let rssi: isize = msg_send![iface, rssiValue];
            let associated = power_on && (!channel.is_null() || rssi != 0);
            if associated {
                WifiProbe {
                    ssid: None,
                    permission: PermissionState::Denied,
                }
            } else {
                WifiProbe {
                    ssid: None,
                    permission: PermissionState::Granted,
                }
            }
        }
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use std::ffi::c_void;
    use std::sync::OnceLock;

    use super::{PermissionState, WifiProbe, sanitize_ssid};

    type Handle = *mut c_void;
    type HModule = *mut c_void;

    const WLAN_INTERFACE_STATE_CONNECTED: u32 = 1;
    const WLAN_INTF_OPCODE_CURRENT_CONNECTION: u32 = 7;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct WlanInterfaceInfo {
        guid: Guid,
        description: [u16; 256],
        state: u32,
    }

    #[repr(C)]
    struct WlanInterfaceInfoList {
        number_of_items: u32,
        index: u32,
        items: [WlanInterfaceInfo; 1],
    }

    #[repr(C)]
    struct Dot11Ssid {
        ssid_length: u32,
        ssid: [u8; 32],
    }

    #[repr(C)]
    struct WlanAssociationAttributes {
        dot11_ssid: Dot11Ssid,
        dot11_bss_type: u32,
        dot11_bssid: [u8; 6],
        _pad: [u8; 2],
        dot11_phy_type: u32,
        phy_index: u32,
        signal_quality: u32,
        rx_rate: u32,
        tx_rate: u32,
    }

    #[repr(C)]
    struct WlanConnectionAttributes {
        state: u32,
        connection_mode: u32,
        profile_name: [u16; 256],
        association: WlanAssociationAttributes,
    }

    type WlanOpenHandleFn = unsafe extern "system" fn(u32, *mut c_void, *mut u32, *mut Handle) -> u32;
    type WlanCloseHandleFn = unsafe extern "system" fn(Handle, *mut c_void) -> u32;
    type WlanEnumInterfacesFn =
        unsafe extern "system" fn(Handle, *mut c_void, *mut *mut WlanInterfaceInfoList) -> u32;
    type WlanQueryInterfaceFn = unsafe extern "system" fn(
        Handle,
        *const Guid,
        u32,
        *mut c_void,
        *mut u32,
        *mut *mut c_void,
        *mut u32,
    ) -> u32;
    type WlanFreeMemoryFn = unsafe extern "system" fn(*mut c_void);

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(name: *const u16) -> HModule;
        fn GetProcAddress(module: HModule, name: *const u8) -> *const c_void;
    }

    struct WlanApi {
        open_handle: WlanOpenHandleFn,
        close_handle: WlanCloseHandleFn,
        enum_interfaces: WlanEnumInterfacesFn,
        query_interface: WlanQueryInterfaceFn,
        free_memory: WlanFreeMemoryFn,
    }

    unsafe impl Send for WlanApi {}
    unsafe impl Sync for WlanApi {}

    fn wlan_api() -> Option<&'static WlanApi> {
        static API: OnceLock<Option<WlanApi>> = OnceLock::new();
        API.get_or_init(|| unsafe {
            let name: Vec<u16> = "wlanapi.dll\0".encode_utf16().collect();
            let module = LoadLibraryW(name.as_ptr());
            if module.is_null() {
                return None;
            }
            let open = GetProcAddress(module, b"WlanOpenHandle\0".as_ptr());
            let close = GetProcAddress(module, b"WlanCloseHandle\0".as_ptr());
            let enum_if = GetProcAddress(module, b"WlanEnumInterfaces\0".as_ptr());
            let query = GetProcAddress(module, b"WlanQueryInterface\0".as_ptr());
            let free = GetProcAddress(module, b"WlanFreeMemory\0".as_ptr());
            if open.is_null() || close.is_null() || enum_if.is_null() || query.is_null() || free.is_null() {
                return None;
            }
            Some(WlanApi {
                open_handle: std::mem::transmute(open),
                close_handle: std::mem::transmute(close),
                enum_interfaces: std::mem::transmute(enum_if),
                query_interface: std::mem::transmute(query),
                free_memory: std::mem::transmute(free),
            })
        })
        .as_ref()
    }

    pub fn probe_wifi() -> WifiProbe {
        let Some(api) = wlan_api() else {
            return WifiProbe {
                ssid: None,
                permission: PermissionState::Restricted,
            };
        };
        unsafe {
            let mut negotiated: u32 = 0;
            let mut handle: Handle = std::ptr::null_mut();
            let err = (api.open_handle)(2, std::ptr::null_mut(), &mut negotiated, &mut handle);
            if err != 0 || handle.is_null() {
                return WifiProbe {
                    ssid: None,
                    permission: PermissionState::Restricted,
                };
            }
            let mut list: *mut WlanInterfaceInfoList = std::ptr::null_mut();
            let enum_err = (api.enum_interfaces)(handle, std::ptr::null_mut(), &mut list);
            let mut found_ssid = None;
            if enum_err == 0 && !list.is_null() {
                let count = (*list).number_of_items as usize;
                let items = std::slice::from_raw_parts((*list).items.as_ptr(), count);
                for iface in items {
                    if iface.state != WLAN_INTERFACE_STATE_CONNECTED {
                        continue;
                    }
                    let mut size: u32 = 0;
                    let mut data: *mut c_void = std::ptr::null_mut();
                    let q_err = (api.query_interface)(
                        handle,
                        &iface.guid,
                        WLAN_INTF_OPCODE_CURRENT_CONNECTION,
                        std::ptr::null_mut(),
                        &mut size,
                        &mut data,
                        std::ptr::null_mut(),
                    );
                    if q_err == 0 && !data.is_null() {
                        if size as usize >= std::mem::size_of::<WlanConnectionAttributes>() {
                            let attrs = &*(data as *const WlanConnectionAttributes);
                            let len = (attrs.association.dot11_ssid.ssid_length as usize).min(32);
                            let raw = String::from_utf8_lossy(
                                &attrs.association.dot11_ssid.ssid[..len],
                            );
                            if let Some(clean) = sanitize_ssid(Some(&raw)) {
                                found_ssid = Some(clean);
                            }
                        }
                        (api.free_memory)(data);
                        if found_ssid.is_some() {
                            break;
                        }
                    }
                }
                (api.free_memory)(list.cast());
            }
            (api.close_handle)(handle, std::ptr::null_mut());
            WifiProbe {
                ssid: found_ssid,
                permission: PermissionState::Granted,
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::{PermissionState, WifiProbe, parse_iwgetid_output, parse_nmcli_active_ssid};

    fn run_command_bounded(program: &str, args: &[&str], timeout: Duration) -> Option<String> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if !status.success() {
                        return None;
                    }
                    let mut out = String::new();
                    if let Some(mut stdout) = child.stdout.take() {
                        let _ = stdout.take(64 * 1024).read_to_string(&mut out);
                    }
                    return Some(out);
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => return None,
            }
        }
    }

    pub fn probe_wifi() -> WifiProbe {
        let timeout = Duration::from_secs(2);
        if let Some(out) = run_command_bounded("nmcli", &["-t", "-f", "active,ssid", "dev", "wifi"], timeout) {
            return WifiProbe {
                ssid: parse_nmcli_active_ssid(&out),
                permission: PermissionState::Granted,
            };
        }
        if let Some(out) = run_command_bounded("iwgetid", &["-r"], timeout) {
            return WifiProbe {
                ssid: parse_iwgetid_output(&out),
                permission: PermissionState::Granted,
            };
        }
        WifiProbe {
            ssid: None,
            permission: PermissionState::Restricted,
        }
    }
}

#[cfg(target_os = "android")]
mod platform {
    use jni::objects::{JClass, JObject, JString, JValue};

    use super::{PermissionState, WifiProbe, sanitize_ssid};

    const CLASS_NAME: &str = "app.billow.client.WifiSceneMonitor";

    fn with_monitor<T>(
        call: impl FnOnce(&mut jni::JNIEnv<'_>, &JClass<'_>, &JObject<'_>) -> Result<T, String>,
    ) -> Result<T, String> {
        let ctx = ndk_context::android_context();
        let vm = unsafe { jni::JavaVM::from_raw(ctx.vm().cast()) }
            .map_err(|_| "Android JVM 不可用".to_string())?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|err| format!("JNI attach 失败: {err}"))?;
        let activity = unsafe { JObject::from_raw(ctx.context().cast()) };
        env.with_local_frame(16, |env| -> jni::errors::Result<Result<T, String>> {
            let loader = env
                .call_method(&activity, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
                .l()?;
            let name = env.new_string(CLASS_NAME)?;
            let loaded = env
                .call_method(
                    &loader,
                    "loadClass",
                    "(Ljava/lang/String;)Ljava/lang/Class;",
                    &[JValue::Object(&name)],
                )?
                .l()?;
            let class = JClass::from(loaded);
            Ok(call(env, &class, &activity))
        })
        .map_err(|err| format!("WifiSceneMonitor JNI 调用失败: {err}"))?
    }

    pub fn android_wifi_event() -> Result<(i64, i64), String> {
        with_monitor(|env, class, ctx| {
            let event = env.call_static_method(class, "tileWifiEvent", "(Landroid/content/Context;)[J", &[JValue::Object(ctx)])
                .and_then(|v| v.l()).map_err(|e| e.to_string())?;
            let mut values = [0; 2];
            env.get_long_array_region(jni::objects::JLongArray::from(event), 0, &mut values)
                .map_err(|e| e.to_string())?;
            Ok((values[0], values[1]))
        })
    }

    pub fn start_android_monitor() -> bool {
        with_monitor(|env, class, ctx| {
            env.call_static_method(
                class,
                "start",
                "(Landroid/content/Context;)Z",
                &[JValue::Object(ctx)],
            )
            .and_then(|v| v.z())
            .map_err(|e| e.to_string())
        })
        .unwrap_or(false)
    }

    pub fn stop_android_monitor() {
        let _ = with_monitor(|env, class, ctx| {
            env.call_static_method(
                class,
                "stop",
                "(Landroid/content/Context;)V",
                &[JValue::Object(ctx)],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
        });
    }

    pub fn android_request_permission() -> bool {
        with_monitor(|env, class, ctx| {
            env.call_static_method(
                class,
                "requestPermission",
                "(Landroid/content/Context;)Z",
                &[JValue::Object(ctx)],
            )
            .and_then(|v| v.z())
            .map_err(|e| e.to_string())
        })
        .unwrap_or(false)
    }

    pub fn android_open_settings() -> bool {
        with_monitor(|env, class, ctx| {
            env.call_static_method(
                class,
                "openSettings",
                "(Landroid/content/Context;)Z",
                &[JValue::Object(ctx)],
            )
            .and_then(|v| v.z())
            .map_err(|e| e.to_string())
        })
        .unwrap_or(false)
    }

    pub fn probe_wifi() -> WifiProbe {
        with_monitor(|env, class, ctx| {
            let perm_obj = env
                .call_static_method(
                    class,
                    "permissionState",
                    "(Landroid/content/Context;)Ljava/lang/String;",
                    &[JValue::Object(ctx)],
                )
                .and_then(|v| v.l())
                .map_err(|e| e.to_string())?;
            let permission = if perm_obj.is_null() {
                PermissionState::Unknown
            } else {
                let raw: String = env
                    .get_string(&JString::from(perm_obj))
                    .map_err(|e| e.to_string())?
                    .into();
                PermissionState::from_str_lossy(&raw)
            };
            let ssid = if permission == PermissionState::Granted {
                let ssid_obj = env
                    .call_static_method(
                        class,
                        "currentSsid",
                        "(Landroid/content/Context;)Ljava/lang/String;",
                        &[JValue::Object(ctx)],
                    )
                    .and_then(|v| v.l())
                    .map_err(|e| e.to_string())?;
                if ssid_obj.is_null() {
                    None
                } else {
                    let raw: String = env
                        .get_string(&JString::from(ssid_obj))
                        .map_err(|e| e.to_string())?
                        .into();
                    sanitize_ssid(Some(&raw))
                }
            } else {
                None
            };
            Ok(WifiProbe { ssid, permission })
        })
        .unwrap_or(WifiProbe {
            ssid: None,
            permission: PermissionState::Unknown,
        })
    }
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux",
    target_os = "android"
)))]
mod platform {
    use super::{PermissionState, WifiProbe};

    pub fn probe_wifi() -> WifiProbe {
        WifiProbe {
            ssid: None,
            permission: if cfg!(target_os = "ios") {
                PermissionState::Granted
            } else {
                PermissionState::Unknown
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(enabled: bool, ssids: &[&str], action: WifiSceneAction) -> WifiSceneSettings {
        WifiSceneSettings {
            enabled,
            trusted_ssids: ssids.iter().map(|s| s.to_string()).collect(),
            action,
        }
    }

    #[test]
    fn ssid_sanitization_strips_quotes_and_rejects_unknown_placeholders() {
        assert_eq!(sanitize_ssid(Some("\"HomeWiFi\"")).as_deref(), Some("HomeWiFi"));
        assert_eq!(sanitize_ssid(Some("  Office 5G  ")).as_deref(), Some("Office 5G"));
        assert_eq!(sanitize_ssid(Some("<unknown ssid>")), None);
        assert_eq!(sanitize_ssid(Some("\"<unknown ssid>\"")), None);
        assert_eq!(sanitize_ssid(Some("0x")), None);
        assert_eq!(sanitize_ssid(Some("   ")), None);
        assert_eq!(sanitize_ssid(None), None);
    }

    #[test]
    fn debounces_3s_enters_direct_and_restores_mode_on_leave() {
        let t0 = Instant::now();
        let mut machine = WifiSceneMachine::new(settings(
            true,
            &["HomeWiFi"],
            WifiSceneAction::Direct,
        ));

        // First observation starts 3s debounce.
        assert_eq!(
            machine.observe(Some("HomeWiFi"), PermissionState::Granted, t0, true, "rule"),
            WifiSceneEffect::None
        );
        // Still within 3s window -> no switch yet.
        assert_eq!(
            machine.observe(
                Some("HomeWiFi"),
                PermissionState::Granted,
                t0 + Duration::from_secs(2),
                true,
                "rule"
            ),
            WifiSceneEffect::None
        );
        // At 3s -> commits and switches to direct.
        let entered = machine.observe(
            Some("HomeWiFi"),
            PermissionState::Granted,
            t0 + Duration::from_secs(3),
            true,
            "rule",
        );
        assert!(matches!(entered, WifiSceneEffect::SwitchMode { ref mode, .. } if mode == "direct"));
        assert!(machine.status().active);
        assert_eq!(machine.status().active_ssid.as_deref(), Some("HomeWiFi"));

        // Brief signal blip (< 3s) does not trigger leave.
        let t1 = t0 + Duration::from_secs(10);
        assert_eq!(
            machine.observe(None, PermissionState::Granted, t1, true, "direct"),
            WifiSceneEffect::None
        );
        assert_eq!(
            machine.observe(
                Some("HomeWiFi"),
                PermissionState::Granted,
                t1 + Duration::from_secs(1),
                true,
                "direct"
            ),
            WifiSceneEffect::None
        );
        assert!(machine.status().active);

        // Sustained leave (>= 3s) restores previous "rule" mode.
        let t2 = t0 + Duration::from_secs(20);
        assert_eq!(
            machine.observe(Some("CafeWiFi"), PermissionState::Granted, t2, true, "direct"),
            WifiSceneEffect::None
        );
        let left = machine.poll_debounce(t2 + Duration::from_secs(3), true, "direct");
        assert!(matches!(left, WifiSceneEffect::SwitchMode { ref mode, .. } if mode == "rule"));
        assert!(!machine.status().active);
    }

    #[test]
    fn disconnect_action_disconnects_on_trust_and_reconnects_on_leave() {
        let t0 = Instant::now();
        let mut machine = WifiSceneMachine::new(settings(
            true,
            &["Office"],
            WifiSceneAction::Disconnect,
        ));
        assert_eq!(
            machine.observe(Some("Office"), PermissionState::Granted, t0, true, "global"),
            WifiSceneEffect::None
        );
        let eff = machine.poll_debounce(t0 + Duration::from_secs(3), true, "global");
        assert!(matches!(eff, WifiSceneEffect::Disconnect { .. }));
        assert!(machine.status().active);

        let t1 = t0 + Duration::from_secs(10);
        assert_eq!(
            machine.observe(None, PermissionState::Granted, t1, false, "global"),
            WifiSceneEffect::None
        );
        let restored = machine.poll_debounce(t1 + Duration::from_secs(3), false, "global");
        assert!(matches!(
            restored,
            WifiSceneEffect::Reconnect { mode: Some(ref m), .. } if m == "global"
        ));
        assert!(!machine.status().active);
    }

    #[test]
    fn inconclusive_sample_after_loss_does_not_cancel_reconnect() {
        let mut machine = WifiSceneMachine::new(settings(true, &["Office"], WifiSceneAction::Disconnect));
        let t = Instant::now();
        machine.observe_android(1, 7, Some("Office"), PermissionState::Granted, t, true, "global");
        assert!(matches!(machine.poll_debounce(t + Duration::from_secs(3), true, "global"),
            WifiSceneEffect::Disconnect { .. }));
        let lost = t + Duration::from_secs(4);
        machine.observe_android(2, 0, None, PermissionState::Granted, lost, false, "global");
        machine.observe_android(3, -1, None, PermissionState::Granted, lost + Duration::from_secs(2), false, "global");
        assert!(matches!(machine.poll_debounce(lost + Duration::from_secs(3), false, "global"),
            WifiSceneEffect::Reconnect { mode: Some(mode), .. } if mode == "global"));
        assert!(!machine.has_pending_transition());
    }

    #[test]
    fn inconclusive_sample_after_loss_preserves_mode_restore_until_wifi_returns() {
        for returned in [false, true] {
            let mut machine = WifiSceneMachine::new(settings(true, &["Office"], WifiSceneAction::Direct));
            let t = Instant::now();
            machine.observe_android(1, 7, Some("Office"), PermissionState::Granted, t, true, "rule");
            assert!(matches!(machine.poll_debounce(t + Duration::from_secs(3), true, "rule"),
                WifiSceneEffect::SwitchMode { mode, .. } if mode == "direct"));
            let lost = t + Duration::from_secs(4);
            machine.observe_android(2, 0, None, PermissionState::Granted, lost, true, "direct");
            machine.observe_android(3, -1, None, PermissionState::Granted, lost + Duration::from_secs(1), true, "direct");
            if returned {
                machine.observe_android(4, 8, None, PermissionState::Granted, lost + Duration::from_secs(2), true, "direct");
            }
            let effect = machine.poll_debounce(lost + Duration::from_secs(3), true, "direct");
            if returned {
                assert_eq!(effect, WifiSceneEffect::None);
            } else {
                assert!(matches!(effect, WifiSceneEffect::SwitchMode { mode, .. } if mode == "rule"));
            }
        }
    }

    #[test]
    fn tile_override_survives_first_trusted_sample_and_expires_on_exit() {
        let now = Instant::now();
        for action in [WifiSceneAction::Disconnect, WifiSceneAction::Direct] {
            for before_monitor in [true, false] {
                let mut machine = WifiSceneMachine::new(settings(true, &["Home"], action));
                if before_monitor {
                    machine.note_tile_override(1, 7);
                }
                machine.observe_android(2, 7, Some("Home"), PermissionState::Granted, now, true, "rule");
                if !before_monitor {
                    machine.note_tile_override(3, 7);
                }
                assert_eq!(machine.poll_debounce(now + Duration::from_secs(4), true, "rule"), WifiSceneEffect::None);
                assert!(machine.status().overridden);
                machine.observe_android(4, 0, None, PermissionState::Granted, now, true, "rule");
                assert_eq!(machine.poll_debounce(now + Duration::from_secs(4), true, "rule"), WifiSceneEffect::None);
                assert!(!machine.status().overridden);
                machine.observe_android(5, 8, Some("Home"), PermissionState::Granted, now, true, "rule");
                assert_ne!(machine.poll_debounce(now + Duration::from_secs(4), true, "rule"), WifiSceneEffect::None);
            }
        }
    }

    #[test]
    fn initial_untrusted_network_consumes_tile_override() {
        for initial in [None, Some("Other")] {
            let mut machine = WifiSceneMachine::with_debounce(
                settings(true, &["Home"], WifiSceneAction::Disconnect), Duration::ZERO,
            );
            let now = Instant::now();
            machine.note_tile_override(1, 7);
            machine.observe_android(2, if initial.is_some() { 7 } else { 0 }, initial, PermissionState::Granted, now, true, "rule");
            assert!(matches!(machine.observe(Some("Home"), PermissionState::Granted, now, true, "rule"),
                WifiSceneEffect::Disconnect { .. }));
        }
    }

    #[test]
    fn mobile_tap_does_not_suppress_trusted_wifi_at_first_ui() {
        let mut machine = WifiSceneMachine::with_debounce(
            settings(true, &["Home"], WifiSceneAction::Disconnect), Duration::ZERO,
        );
        machine.note_tile_override(1, -1);
        assert!(matches!(machine.observe_android(2, 7, Some("Home"), PermissionState::Granted,
            Instant::now(), true, "rule"), WifiSceneEffect::Disconnect { .. }));
    }

    #[test]
    fn background_wifi_change_before_ui_invalidates_tile_override() {
        let mut machine = WifiSceneMachine::with_debounce(
            settings(true, &["Home"], WifiSceneAction::Direct), Duration::ZERO,
        );
        machine.note_tile_override(1, 7);
        assert!(matches!(machine.observe_android(2, 8, Some("Home"), PermissionState::Granted,
            Instant::now(), true, "rule"), WifiSceneEffect::SwitchMode { .. }));
    }

    #[test]
    fn unresolved_wifi_stops_debounce_and_preserves_same_network_override() {
        let mut machine = WifiSceneMachine::new(settings(true, &["Home"], WifiSceneAction::Disconnect));
        let now = Instant::now();
        machine.note_tile_override(1, 7);
        for (order, ssid) in [(2, None), (3, Some("Home")), (5, None), (4, Some("Home"))] {
            assert_eq!(machine.observe_android(order, 7, ssid, PermissionState::Granted, now, true, "rule"),
                WifiSceneEffect::None);
        }
        assert!(!machine.has_pending_transition());
        assert_eq!(machine.pending_tile_override, Some(7));
        machine.observe_android(6, 7, Some("Home"), PermissionState::Granted, now, true, "rule");
        assert_eq!(machine.poll_debounce(now + Duration::from_secs(4), true, "rule"), WifiSceneEffect::None);
        assert!(machine.status().overridden);
        machine.observe_android(7, 8, Some("Home"), PermissionState::Granted, now, true, "rule");
        assert!(matches!(machine.poll_debounce(now + Duration::from_secs(4), true, "rule"),
            WifiSceneEffect::Disconnect { .. }));
    }

    #[test]
    fn unconfirmed_wifi_is_not_a_departure_between_two_samples_of_seven() {
        let now = Instant::now();
        let mut machine = WifiSceneMachine::new(settings(true, &["Home"], WifiSceneAction::Disconnect));
        machine.note_tile_override(1, 7);
        machine.observe_android(2, 7, Some("Home"), PermissionState::Granted, now, true, "rule");
        machine.observe_android(3, -1, None, PermissionState::Granted, now, true, "rule");
        assert!(!machine.has_pending_transition());
        assert_eq!(machine.pending_tile_override, Some(7));
        machine.observe_android(4, 7, Some("Home"), PermissionState::Granted, now, true, "rule");
        assert_eq!(machine.poll_debounce(now + Duration::from_secs(4), true, "rule"), WifiSceneEffect::None);
        assert!(machine.status().overridden);
    }

    #[test]
    fn delayed_old_network_report_cannot_consume_a_newer_tap() {
        let now = Instant::now();
        for old_network in [0, 6] {
            let mut machine = WifiSceneMachine::with_debounce(
                settings(true, &["Home"], WifiSceneAction::Disconnect), Duration::ZERO,
            );
            machine.note_tile_override(2, 7);
            let old_ssid = (old_network == 6).then_some("Old");
            machine.observe_android(1, old_network, old_ssid, PermissionState::Granted, now, true, "rule");
            assert_eq!(machine.pending_tile_override, Some(7));
            assert_eq!(machine.observe_android(3, 7, Some("Home"), PermissionState::Granted, now, true, "rule"),
                WifiSceneEffect::None);
            assert!(machine.status().overridden);
            machine.observe_android(4, 0, None, PermissionState::Granted, now, true, "rule");
            assert!(!machine.status().overridden);
        }
    }

    #[test]
    fn manual_override_is_respected_until_leaving_trusted_ssid() {
        let t0 = Instant::now();
        let mut machine = WifiSceneMachine::new(settings(
            true,
            &["HomeWiFi"],
            WifiSceneAction::Direct,
        ));
        machine.observe(Some("HomeWiFi"), PermissionState::Granted, t0, true, "rule");
        let entered = machine.poll_debounce(t0 + Duration::from_secs(3), true, "rule");
        assert!(matches!(entered, WifiSceneEffect::SwitchMode { ref mode, .. } if mode == "direct"));

        // User manually switches back to rule mode while still on HomeWiFi.
        machine.note_manual_override();
        assert!(machine.status().overridden);
        assert!(!machine.status().active);

        // Subsequent observations on HomeWiFi must NOT pull the user back to direct.
        let t1 = t0 + Duration::from_secs(10);
        assert_eq!(
            machine.observe(Some("HomeWiFi"), PermissionState::Granted, t1, true, "rule"),
            WifiSceneEffect::None
        );

        // Leaving HomeWiFi clears the override so returning later automates again.
        assert_eq!(
            machine.observe(Some("OtherNet"), PermissionState::Granted, t1, true, "rule"),
            WifiSceneEffect::None
        );
        assert_eq!(
            machine.poll_debounce(t1 + Duration::from_secs(3), true, "rule"),
            WifiSceneEffect::None
        );
        assert!(!machine.status().overridden);

        let t2 = t1 + Duration::from_secs(10);
        machine.observe(Some("HomeWiFi"), PermissionState::Granted, t2, true, "rule");
        let re_entered = machine.poll_debounce(t2 + Duration::from_secs(3), true, "rule");
        assert!(matches!(re_entered, WifiSceneEffect::SwitchMode { ref mode, .. } if mode == "direct"));
    }

    #[test]
    fn denied_or_restricted_permission_never_triggers_false_switch() {
        let t0 = Instant::now();
        let mut machine = WifiSceneMachine::new(settings(
            true,
            &["HomeWiFi"],
            WifiSceneAction::Disconnect,
        ));
        assert_eq!(
            machine.observe(None, PermissionState::Denied, t0, true, "rule"),
            WifiSceneEffect::None
        );
        assert_eq!(
            machine.poll_debounce(t0 + Duration::from_secs(10), true, "rule"),
            WifiSceneEffect::None
        );
        assert_eq!(machine.status().permission, PermissionState::Denied);
        assert!(!machine.status().active);
    }

    #[test]
    fn linux_nmcli_and_iwgetid_parsers_handle_escaped_colons_and_empty_output() {
        let nmcli = "no:Guest\nyes:Home\\:5G\nno:Cafe\n";
        assert_eq!(parse_nmcli_active_ssid(nmcli).as_deref(), Some("Home:5G"));
        assert_eq!(parse_nmcli_active_ssid("no:Guest\n"), None);
        assert_eq!(parse_iwgetid_output("Office-WiFi\n").as_deref(), Some("Office-WiFi"));
        assert_eq!(parse_iwgetid_output("\n"), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_core_wlan_probe_does_not_crash() {
        let result = probe_wifi();
        // Either returns a valid SSID with Granted, or Denied/Granted/Restricted with None.
        if result.ssid.is_some() {
            assert_eq!(result.permission, PermissionState::Granted);
        }
    }

    #[test]
    fn back_to_back_transitions_reset_remaining_debounce_and_display_probe_is_side_effect_free() {
        let t0 = Instant::now();
        let mut machine = WifiSceneMachine::new(settings(
            true,
            &["HomeWiFi"],
            WifiSceneAction::Direct,
        ));

        // Transition 1: None at t0 -> remaining 3s.
        assert_eq!(
            machine.observe(None, PermissionState::Granted, t0, true, "rule"),
            WifiSceneEffect::None
        );
        // Back-to-back Transition 2: HomeWiFi at t0 + 1s resets pending_since.
        assert_eq!(
            machine.observe(
                Some("HomeWiFi"),
                PermissionState::Granted,
                t0 + Duration::from_secs(1),
                true,
                "rule"
            ),
            WifiSceneEffect::None
        );
        // At t0 + 3.1s (only 2.1s since HomeWiFi), remaining is still > 0 and poll does not commit.
        let rem = machine
            .pending_debounce_remaining(t0 + Duration::from_millis(3100))
            .unwrap();
        assert_eq!(rem, Duration::from_millis(900));
        assert_eq!(
            machine.poll_debounce(t0 + Duration::from_millis(3100), true, "rule"),
            WifiSceneEffect::None
        );
        // Display probe never advances the state machine.
        machine.record_probe_for_display(Some("HomeWiFi"), PermissionState::Granted);
        assert!(!machine.status().active);
        assert!(machine.has_pending_transition());

        // At t0 + 4.0s (3.0s since HomeWiFi), remaining is zero and poll commits SwitchMode.
        assert_eq!(
            machine.pending_debounce_remaining(t0 + Duration::from_secs(4)),
            Some(Duration::ZERO)
        );
        let eff = machine.poll_debounce(t0 + Duration::from_secs(4), true, "rule");
        assert!(matches!(eff, WifiSceneEffect::SwitchMode { ref mode, .. } if mode == "direct"));
        assert_eq!(machine.pending_debounce_remaining(t0 + Duration::from_secs(4)), None);
        assert!(machine.status().active);
    }
}
