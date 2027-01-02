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

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::i18n::{self, Key};
use crate::shell::{
    InterfaceMatchMode, SceneConditionKind, SceneMatchCondition, SceneNetworkKind,
    SceneNodeSelection, SceneRule, SceneRuleActions, WifiSceneAction, WifiSceneSettings,
    WindowsNetworkCategory,
};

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

/// Live network environment context probed from the host OS for R7 multi-condition
/// scene matching, LAN Exposure Guard, and one-click UI prefill.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(default)]
    pub network_kind: SceneNetworkKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv4_gateways: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interface_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_suffixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_network_category: Option<WindowsNetworkCategory>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows_network_categories: Vec<WindowsNetworkCategory>,
}

impl NetworkContext {
    pub fn from_basic(ssid: Option<String>, network_kind: SceneNetworkKind) -> Self {
        let effective_kind = if ssid.is_some() {
            SceneNetworkKind::Wifi
        } else {
            network_kind
        };
        Self {
            ssid,
            network_kind: effective_kind,
            ..Default::default()
        }
    }

    pub fn normalized(mut self) -> Self {
        self.ssid = sanitize_ssid(self.ssid.as_deref());
        if self.ssid.is_some() {
            self.network_kind = SceneNetworkKind::Wifi;
        }
        self.ipv4_gateways = crate::shell::clean_ipv4_gateway_list(self.ipv4_gateways);
        self.local_cidrs = crate::shell::clean_cidr_list(self.local_cidrs);
        self.local_ips = {
            let mut seen = BTreeSet::new();
            self.local_ips
                .into_iter()
                .filter_map(|raw| raw.trim().parse::<std::net::IpAddr>().ok().map(|ip| ip.to_string()))
                .filter(|ip| seen.insert(ip.clone()))
                .collect()
        };
        self.interface_names = crate::shell::clean_interface_name_list(self.interface_names);
        self.dns_suffixes = crate::shell::clean_dns_suffix_list(self.dns_suffixes);
        let mut cats = BTreeSet::new();
        for cat in self.windows_network_categories {
            cats.insert(cat);
        }
        if let Some(cat) = self.windows_network_category {
            cats.insert(cat);
        }
        self.windows_network_categories = cats.into_iter().collect();
        if self.windows_network_category.is_none() {
            self.windows_network_category = primary_windows_category(&self.windows_network_categories);
        }
        self
    }

    pub fn has_any_signal(&self) -> bool {
        self.ssid.is_some()
            || self.network_kind != SceneNetworkKind::Unknown
            || !self.ipv4_gateways.is_empty()
            || !self.local_cidrs.is_empty()
            || !self.local_ips.is_empty()
            || !self.interface_names.is_empty()
            || !self.dns_suffixes.is_empty()
            || self.windows_network_category.is_some()
    }
}

/// Security-first primary Windows category selection: if ANY connected network is
/// Public, report Public so LAN Exposure Guard defaults safe; else Private; else Domain.
pub fn primary_windows_category(
    categories: &[WindowsNetworkCategory],
) -> Option<WindowsNetworkCategory> {
    if categories.contains(&WindowsNetworkCategory::Public) {
        Some(WindowsNetworkCategory::Public)
    } else if categories.contains(&WindowsNetworkCategory::Private) {
        Some(WindowsNetworkCategory::Private)
    } else if categories.contains(&WindowsNetworkCategory::Domain) {
        Some(WindowsNetworkCategory::Domain)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiProbe {
    pub ssid: Option<String>,
    pub network_kind: SceneNetworkKind,
    pub permission: PermissionState,
    pub context: NetworkContext,
}

/// Live profile/proxy state passed into the scene engine so rules can switch
/// profiles, modes and group node selections and restore them on leave (R11).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SceneCurrentState {
    pub is_connected: bool,
    pub mode: String,
    pub active_profile_id: Option<String>,
    pub selected_nodes: BTreeMap<String, String>,
}

impl SceneCurrentState {
    pub fn simple(is_connected: bool, mode: &str) -> Self {
        Self {
            is_connected,
            mode: mode.to_string(),
            active_profile_id: None,
            selected_nodes: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreTrustState {
    pub was_connected: bool,
    pub mode: String,
    pub active_profile_id: Option<String>,
    pub selected_nodes: BTreeMap<String, String>,
    /// All proxy groups mutated by any rule during the current engaged scene
    /// session, so intermediate rules (including `disconnect`) never lose track
    /// of groups that must be restored on rule switch or scene exit.
    pub touched_groups: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WifiSceneEffect {
    None,
    SwitchMode { mode: String, reason: String },
    Disconnect { reason: String },
    Reconnect { mode: Option<String>, reason: String },
    /// Composite scene application or restoration (profile / reconnect / mode / group nodes) (R11).
    ApplyScene {
        reconnect: bool,
        profile_id: Option<String>,
        mode: Option<String>,
        node_selections: Vec<SceneNodeSelection>,
        reason: String,
    },
}

/// Platform capability boundary exposed to the UI so iOS background limits are
/// surfaced transparently alongside desktop/Android full rule support (R11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WifiSceneCapabilities {
    pub conditions: Vec<SceneConditionKind>,
    pub background_full_actions: bool,
    pub background_actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limitation_note: Option<String>,
}

impl Default for WifiSceneCapabilities {
    fn default() -> Self {
        Self::for_platform(platform_mode_str())
    }
}

impl WifiSceneCapabilities {
    pub fn for_platform(platform_mode: &str) -> Self {
        Self::for_platform_os(platform_mode, cfg!(target_os = "windows"))
    }

    pub fn for_platform_os(platform_mode: &str, is_windows: bool) -> Self {
        match platform_mode {
            "ios_on_demand" => Self {
                conditions: vec![SceneConditionKind::WifiSsid],
                background_full_actions: false,
                background_actions: vec!["disconnect".to_string()],
                limitation_note: Some(crate::ios_vpn::IOS_SCENE_CAPABILITY_NOTE.to_string()),
            },
            "android" => Self {
                conditions: vec![
                    SceneConditionKind::WifiSsid,
                    SceneConditionKind::Cellular,
                    SceneConditionKind::DefaultFallback,
                ],
                background_full_actions: true,
                background_actions: vec![
                    "profile".to_string(),
                    "mode".to_string(),
                    "node".to_string(),
                    "disconnect".to_string(),
                ],
                limitation_note: None,
            },
            _ => {
                let mut conditions = vec![
                    SceneConditionKind::WifiSsid,
                    SceneConditionKind::Wired,
                    SceneConditionKind::Ipv4Gateway,
                    SceneConditionKind::LocalCidr,
                    SceneConditionKind::InterfaceName,
                    SceneConditionKind::DnsSuffix,
                ];
                if is_windows {
                    conditions.push(SceneConditionKind::WindowsNetworkCategory);
                }
                conditions.push(SceneConditionKind::Composite);
                conditions.push(SceneConditionKind::DefaultFallback);
                Self {
                    conditions,
                    background_full_actions: true,
                    background_actions: vec![
                        "profile".to_string(),
                        "mode".to_string(),
                        "node".to_string(),
                        "disconnect".to_string(),
                    ],
                    limitation_note: None,
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiSceneStatus {
    pub enabled: bool,
    pub trusted_ssids: Vec<String>,
    pub action: WifiSceneAction,
    #[serde(default)]
    pub rules: Vec<SceneRule>,
    #[serde(default)]
    pub current_ssid: Option<String>,
    #[serde(default)]
    pub current_network_kind: SceneNetworkKind,
    pub permission: PermissionState,
    pub active: bool,
    #[serde(default)]
    pub active_ssid: Option<String>,
    #[serde(default)]
    pub active_rule_id: Option<String>,
    #[serde(default)]
    pub active_rule_name: Option<String>,
    pub overridden: bool,
    pub platform_mode: String,
    #[serde(default)]
    pub capabilities: WifiSceneCapabilities,
    /// Real-time host network context for one-click prefill in the scene editor (R7).
    #[serde(default)]
    pub network_context: NetworkContext,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NetworkSample {
    context: NetworkContext,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EngagedScene {
    rule_id: String,
    rule_name: String,
    network_key: String,
    ssid: Option<String>,
    actions: SceneRuleActions,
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
    raw_network_kind: SceneNetworkKind,
    raw_context: NetworkContext,
    pending_sample: Option<NetworkSample>,
    pending_since: Option<Instant>,
    stable_ssid: Option<String>,
    stable_network_kind: SceneNetworkKind,
    stable_context: NetworkContext,
    engaged: Option<EngagedScene>,
    pre_trust: Option<PreTrustState>,
    manually_overridden_key: Option<String>,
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
            WifiSceneEffect::ApplyScene { .. } => "ApplyScene",
        };
        wifi_trace!("{stage} order={} handle={} override={:?} manual={} debounce={} effect={action}",
            self.event_order, self.wifi_handle, self.pending_tile_override,
            self.manually_overridden_key.is_some(), self.has_pending_transition());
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
            raw_network_kind: SceneNetworkKind::Unknown,
            raw_context: NetworkContext::default(),
            pending_sample: None,
            pending_since: None,
            stable_ssid: None,
            stable_network_kind: SceneNetworkKind::Unknown,
            stable_context: NetworkContext::default(),
            engaged: None,
            pre_trust: None,
            manually_overridden_key: None,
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
        self.pending_sample.is_some()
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
        let kind = if clean.is_some() {
            SceneNetworkKind::Wifi
        } else {
            SceneNetworkKind::Unknown
        };
        self.record_probe_network_for_display(clean.as_deref(), kind, permission);
    }

    pub fn record_probe_network_for_display(
        &mut self,
        ssid: Option<&str>,
        network_kind: SceneNetworkKind,
        permission: PermissionState,
    ) {
        let clean = sanitize_ssid(ssid);
        let ctx = NetworkContext::from_basic(clean, network_kind);
        self.record_context_for_display(ctx, permission);
    }

    /// Updates displayed `network_context`, `current_ssid`, and `permission` for
    /// read-only status queries without advancing debounce timers.
    pub fn record_context_for_display(
        &mut self,
        context: NetworkContext,
        permission: PermissionState,
    ) {
        let normalized = context.normalized();
        self.permission = permission;
        if permission != PermissionState::Granted && !normalized.has_any_signal() {
            self.raw_ssid = None;
            self.raw_network_kind = SceneNetworkKind::Unknown;
            self.raw_context = NetworkContext::default();
        } else {
            self.raw_ssid = normalized.ssid.clone();
            self.raw_network_kind = normalized.network_kind;
            self.raw_context = normalized;
        }
    }

    pub fn status(&self) -> WifiSceneStatus {
        let current_ssid = self.stable_ssid.clone().or_else(|| self.raw_ssid.clone());
        let current_network_kind = if current_ssid.is_some() {
            SceneNetworkKind::Wifi
        } else if self.stable_network_kind != SceneNetworkKind::Unknown {
            self.stable_network_kind
        } else {
            self.raw_network_kind
        };
        let network_context = if self.raw_context.has_any_signal() {
            self.raw_context.clone()
        } else if self.stable_context.has_any_signal() {
            self.stable_context.clone()
        } else {
            NetworkContext::from_basic(current_ssid.clone(), current_network_kind)
        };
        let engaged = self.engaged.as_ref();
        let overridden = self.settings.enabled
            && engaged.is_some_and(|e| self.manually_overridden_key.as_deref() == Some(e.network_key.as_str()));
        let active = self.settings.enabled && engaged.is_some() && !overridden;
        let platform_mode = platform_mode_str().to_string();
        WifiSceneStatus {
            enabled: self.settings.enabled,
            trusted_ssids: self.settings.trusted_ssids.clone(),
            action: self.settings.action,
            rules: self.settings.rules.clone(),
            current_ssid,
            current_network_kind,
            permission: self.permission,
            active,
            active_ssid: if active { engaged.and_then(|e| e.ssid.clone()) } else { None },
            active_rule_id: if active { engaged.map(|e| e.rule_id.clone()) } else { None },
            active_rule_name: if active {
                engaged.map(|e| e.rule_name.clone()).filter(|n| !n.is_empty())
            } else {
                None
            },
            overridden,
            capabilities: WifiSceneCapabilities::for_platform(&platform_mode),
            platform_mode,
            network_context,
        }
    }

    /// Updates automation settings and reconciles immediately against the
    /// already-stable network context (without waiting another debounce window).
    pub fn update_settings(
        &mut self,
        settings: WifiSceneSettings,
        is_connected: bool,
        current_mode: &str,
    ) -> WifiSceneEffect {
        self.update_settings_state(settings, &SceneCurrentState::simple(is_connected, current_mode))
    }

    pub fn update_settings_state(
        &mut self,
        settings: WifiSceneSettings,
        state: &SceneCurrentState,
    ) -> WifiSceneEffect {
        let prev_rules = self.settings.rules.clone();
        self.settings = settings.normalized();
        if !self.settings.enabled {
            self.pending_tile_override = None;
            self.engaged = None;
            self.pre_trust = None;
            self.manually_overridden_key = None;
            self.pending_sample = None;
            self.pending_since = None;
            return WifiSceneEffect::None;
        }
        #[cfg(any(target_os = "android", test))]
        if self.wifi_handle != 0
            && self.raw_ssid.is_none()
            && !self.stable_context.has_any_signal()
        {
            return WifiSceneEffect::None;
        }
        if prev_rules != self.settings.rules && self.engaged.is_some() {
            // Re-evaluate under the newly saved rules on the current network.
            self.manually_overridden_key = None;
        }
        if self.permission != PermissionState::Granted && !self.stable_context.has_any_signal() {
            return WifiSceneEffect::None;
        }
        self.reconcile(state)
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
        let network_kind = if clean.is_some() {
            SceneNetworkKind::Wifi
        } else {
            SceneNetworkKind::Unknown
        };
        self.observe_state(
            clean.as_deref(),
            network_kind,
            permission,
            now,
            &SceneCurrentState::simple(is_connected, current_mode),
        )
    }

    pub fn observe_state(
        &mut self,
        ssid: Option<&str>,
        network_kind: SceneNetworkKind,
        permission: PermissionState,
        now: Instant,
        state: &SceneCurrentState,
    ) -> WifiSceneEffect {
        let clean = sanitize_ssid(ssid);
        let ctx = NetworkContext::from_basic(clean, network_kind);
        self.observe_context(ctx, permission, now, state)
    }

    /// Feeds a full R7 [`NetworkContext`] sample into the debouncer and state machine.
    pub fn observe_context(
        &mut self,
        context: NetworkContext,
        permission: PermissionState,
        now: Instant,
        state: &SceneCurrentState,
    ) -> WifiSceneEffect {
        let normalized = context.normalized();
        self.permission = permission;

        // If the OS denied or restricted SSID reading and returned no network signals,
        // keep the current proxy state completely untouched (R5/R11 safety rule).
        let has_non_ssid_signal = !normalized.ipv4_gateways.is_empty()
            || !normalized.local_cidrs.is_empty()
            || !normalized.local_ips.is_empty()
            || !normalized.interface_names.is_empty()
            || !normalized.dns_suffixes.is_empty()
            || normalized.windows_network_category.is_some();
        if permission != PermissionState::Granted
            && normalized.ssid.is_none()
            && !has_non_ssid_signal
        {
            self.raw_ssid = None;
            self.raw_network_kind = SceneNetworkKind::Unknown;
            self.raw_context = NetworkContext::default();
            self.pending_sample = None;
            self.pending_since = None;
            return WifiSceneEffect::None;
        }

        self.raw_ssid = normalized.ssid.clone();
        self.raw_network_kind = normalized.network_kind;
        self.raw_context = normalized.clone();

        let sample = NetworkSample {
            context: normalized,
        };
        let stable = NetworkSample {
            context: self.stable_context.clone(),
        };

        if sample == stable {
            self.pending_tile_override = None;
            self.pending_sample = None;
            self.pending_since = None;
            return WifiSceneEffect::None;
        }

        if self.pending_sample.as_ref() != Some(&sample) {
            self.pending_sample = Some(sample);
            self.pending_since = Some(now);
            if self.debounce.is_zero() {
                return self.commit_pending(state);
            }
            return WifiSceneEffect::None;
        }

        if let Some(since) = self.pending_since {
            if now.saturating_duration_since(since) >= self.debounce {
                return self.commit_pending(state);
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
        self.poll_debounce_state(now, &SceneCurrentState::simple(is_connected, current_mode))
    }

    pub fn poll_debounce_state(
        &mut self,
        now: Instant,
        state: &SceneCurrentState,
    ) -> WifiSceneEffect {
        let Some(since) = self.pending_since else {
            return WifiSceneEffect::None;
        };
        if now.saturating_duration_since(since) < self.debounce {
            return WifiSceneEffect::None;
        }
        self.commit_pending(state)
    }

    /// Records that the user manually changed mode, profile, node, or connection
    /// state while automation was engaged. Automation will not fight the user
    /// until leaving this network session.
    pub fn note_manual_override(&mut self) {
        if let Some(engaged) = self.engaged.as_ref() {
            self.manually_overridden_key = Some(engaged.network_key.clone());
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
            self.pending_sample = None;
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
        self.observe_android_state(
            order,
            network,
            ssid,
            permission,
            now,
            &SceneCurrentState::simple(is_connected, current_mode),
        )
    }

    #[cfg(any(target_os = "android", test))]
    pub fn observe_android_state(
        &mut self, order: i64, network: i64, ssid: Option<&str>, permission: PermissionState,
        now: Instant, state: &SceneCurrentState,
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
            self.raw_network_kind = SceneNetworkKind::Unknown;
            if self.wifi_handle != 0 {
                self.pending_sample = None;
                self.pending_since = None;
            }
            return WifiSceneEffect::None;
        }
        if self.pending_tile_override != Some(network) {
            self.pending_tile_override = None;
        }
        if self.wifi_handle != network {
            self.wifi_handle = network;
            self.pending_sample = None;
            self.pending_since = None;
            if self.manually_overridden_key.take().is_some() {
                self.engaged = None;
                self.stable_ssid = None;
                self.stable_network_kind = SceneNetworkKind::Unknown;
                self.stable_context = NetworkContext::default();
            }
        }
        let clean = sanitize_ssid(ssid);
        if network != 0 && clean.is_none() {
            // A redacted sample is not a departure, even with location permission.
            self.permission = permission;
            self.raw_ssid = None;
            self.raw_network_kind = SceneNetworkKind::Unknown;
            self.pending_sample = None;
            self.pending_since = None;
            return WifiSceneEffect::None;
        }
        if self.pending_tile_override.is_some()
            && self.engaged.as_ref().and_then(|e| e.ssid.as_deref()) == clean.as_deref()
            && clean.is_some()
        {
            self.note_manual_override();
        }
        let network_kind = if clean.is_some() {
            SceneNetworkKind::Wifi
        } else if network == 0 && self.has_cellular_rule() && has_default_route() {
            SceneNetworkKind::Cellular
        } else {
            SceneNetworkKind::Unknown
        };
        self.observe_state(clean.as_deref(), network_kind, permission, now, state)
    }

    #[cfg(any(target_os = "android", test))]
    fn has_cellular_rule(&self) -> bool {
        self.settings
            .rules
            .iter()
            .any(|rule| rule.enabled && rule.condition == SceneConditionKind::Cellular)
    }

    fn has_enabled_wifi_ssid_rule(&self) -> bool {
        self.settings
            .rules
            .iter()
            .any(|rule| rule.enabled && !rule.actions.is_empty() && rule_uses_wifi_ssid(rule))
    }

    fn ssid_is_obscured(&self) -> bool {
        self.permission != PermissionState::Granted && self.stable_context.ssid.is_none()
    }

    fn engaged_rule_uses_wifi_ssid(&self) -> bool {
        let Some(engaged) = self.engaged.as_ref() else {
            return false;
        };
        engaged.ssid.is_some()
            || self
                .settings
                .rules
                .iter()
                .find(|r| r.id == engaged.rule_id)
                .is_some_and(rule_uses_wifi_ssid)
    }

    fn engaged_rule_index(&self) -> Option<usize> {
        let engaged = self.engaged.as_ref()?;
        self.settings
            .rules
            .iter()
            .position(|r| r.id == engaged.rule_id)
    }

    fn commit_pending(&mut self, state: &SceneCurrentState) -> WifiSceneEffect {
        if let Some(next_sample) = self.pending_sample.take() {
            self.pending_since = None;
            self.stable_ssid = next_sample.context.ssid.clone();
            self.stable_network_kind = next_sample.context.network_kind;
            self.stable_context = next_sample.context;

            let matched = self.match_rule_indexed();
            let current_key = matched.as_ref().map(|(_, _, key)| key.as_str());
            let preserve_engaged_wifi =
                self.ssid_is_obscured() && self.engaged_rule_uses_wifi_ssid();
            if !preserve_engaged_wifi && self.manually_overridden_key.as_deref() != current_key {
                self.manually_overridden_key = None;
            }
            if self.pending_tile_override.take().is_some() {
                if let Some((_, rule, key)) = matched {
                    self.engaged = Some(EngagedScene {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        network_key: key,
                        ssid: self.stable_ssid.clone(),
                        actions: rule.actions.clone(),
                    });
                    self.note_manual_override();
                    return WifiSceneEffect::None;
                }
            }
            return self.reconcile(state);
        }
        WifiSceneEffect::None
    }

    /// Evaluates enabled scene rules in list order and returns the first match
    /// together with its priority index and session identity key.
    fn match_rule_indexed(&self) -> Option<(usize, SceneRule, String)> {
        let ssid_obscured = self.ssid_is_obscured();
        let wifi_ssid_uncertain = ssid_obscured
            && (self.has_enabled_wifi_ssid_rule()
                || matches!(
                    self.stable_context.network_kind,
                    SceneNetworkKind::Wifi | SceneNetworkKind::Unknown
                ));
        for (idx, rule) in self.settings.rules.iter().enumerate() {
            if !rule.enabled || rule.actions.is_empty() {
                continue;
            }
            // When SSID reading is denied/restricted and SSID could be redacted,
            // never fall through to DefaultFallback over potentially obscured WifiSsid rules.
            if wifi_ssid_uncertain && rule_uses_default_fallback(rule) {
                continue;
            }
            if let Some(key) = rule_matches_context(rule, &self.stable_context, self.permission) {
                return Some((idx, rule.clone(), key));
            }
        }
        None
    }

    fn rule_reason(rule: &SceneRule, ssid: Option<&str>) -> String {
        let target = (!rule.name.is_empty())
            .then_some(rule.name.as_str())
            .or_else(|| ssid.filter(|s| !s.is_empty()))
            .unwrap_or_else(|| match rule.condition {
                SceneConditionKind::WifiSsid => "Wi-Fi",
                SceneConditionKind::Cellular => "蜂窝网络",
                SceneConditionKind::Wired => "有线网络",
                SceneConditionKind::Ipv4Gateway => "IPv4 网关",
                SceneConditionKind::LocalCidr => "本地网段",
                SceneConditionKind::InterfaceName => "网卡 / VPN",
                SceneConditionKind::DnsSuffix => "DNS 后缀",
                SceneConditionKind::WindowsNetworkCategory => "Windows 网络类别",
                SceneConditionKind::Composite => "组合网络条件",
                SceneConditionKind::DefaultFallback => "默认场景",
            });
        // Preserve legacy SSID display when rule is a WifiSsid rule with live SSID.
        let display_target = if rule.condition == SceneConditionKind::WifiSsid {
            ssid.filter(|s| !s.is_empty()).unwrap_or(target)
        } else {
            target
        };
        if rule.actions.disconnect {
            return i18n::tr_args(Key::WifiSceneEnteredDisconnect, &[("ssid", display_target)]);
        }
        if rule.actions.profile_id.is_none()
            && rule.actions.node_selections.is_empty()
            && rule.actions.mode.as_deref() == Some("direct")
        {
            return i18n::tr_args(Key::WifiSceneEnteredDirect, &[("ssid", display_target)]);
        }
        format!("已应用网络场景「{display_target}」")
    }

    fn reconcile(&mut self, state: &SceneCurrentState) -> WifiSceneEffect {
        if !self.settings.enabled {
            return WifiSceneEffect::None;
        }

        let preserve_engaged_wifi =
            self.ssid_is_obscured() && self.engaged_rule_uses_wifi_ssid();

        match self.match_rule_indexed() {
            Some((idx, rule, network_key)) => {
                if preserve_engaged_wifi
                    && self
                        .engaged_rule_index()
                        .is_some_and(|engaged_idx| idx > engaged_idx)
                {
                    return WifiSceneEffect::None;
                }
                if self.manually_overridden_key.as_deref() == Some(network_key.as_str()) {
                    return WifiSceneEffect::None;
                }
                if let Some(current) = self.engaged.as_ref() {
                    if current.rule_id == rule.id
                        && current.network_key == network_key
                        && current.actions == rule.actions
                    {
                        return WifiSceneEffect::None;
                    }
                }
                if self.pre_trust.is_none() {
                    self.pre_trust = Some(PreTrustState {
                        was_connected: state.is_connected,
                        mode: state.mode.clone(),
                        active_profile_id: state.active_profile_id.clone(),
                        selected_nodes: state.selected_nodes.clone(),
                        touched_groups: BTreeSet::new(),
                    });
                }
                self.engaged = Some(EngagedScene {
                    rule_id: rule.id.clone(),
                    rule_name: rule.name.clone(),
                    network_key,
                    ssid: self.stable_ssid.clone(),
                    actions: rule.actions.clone(),
                });
                let reason = Self::rule_reason(&rule, self.stable_ssid.as_deref());

                if rule.actions.disconnect {
                    return if state.is_connected {
                        WifiSceneEffect::Disconnect { reason }
                    } else {
                        WifiSceneEffect::None
                    };
                }

                let pre = self.pre_trust.as_ref();
                let reconnect = !state.is_connected && pre.is_some_and(|p| p.was_connected);

                let desired_profile = rule
                    .actions
                    .profile_id
                    .clone()
                    .or_else(|| pre.and_then(|p| p.active_profile_id.clone()));
                let profile_id = desired_profile
                    .filter(|target| state.active_profile_id.as_deref() != Some(target.as_str()));

                let desired_mode = rule
                    .actions
                    .mode
                    .clone()
                    .or_else(|| pre.map(|p| p.mode.clone()).filter(|m| !m.is_empty()));
                let mode = desired_mode.filter(|target| {
                    reconnect || !target.eq_ignore_ascii_case(&state.mode)
                });

                let mut node_selections: Vec<SceneNodeSelection> = Vec::new();
                for sel in &rule.actions.node_selections {
                    let unchanged = !reconnect
                        && profile_id.is_none()
                        && state
                            .selected_nodes
                            .get(&sel.group)
                            .is_some_and(|cur| cur == &sel.node);
                    if !unchanged {
                        node_selections.push(sel.clone());
                    }
                }
                if let Some(pre) = pre {
                    for group in &pre.touched_groups {
                        if rule
                            .actions
                            .node_selections
                            .iter()
                            .any(|s| &s.group == group)
                        {
                            continue;
                        }
                        if let Some(orig) = pre.selected_nodes.get(group) {
                            let unchanged = !reconnect
                                && profile_id.is_none()
                                && state
                                    .selected_nodes
                                    .get(group)
                                    .is_some_and(|cur| cur == orig);
                            if !unchanged {
                                node_selections.push(SceneNodeSelection {
                                    group: group.clone(),
                                    node: orig.clone(),
                                });
                            }
                        }
                    }
                }
                if let Some(pre) = self.pre_trust.as_mut() {
                    for sel in &rule.actions.node_selections {
                        pre.touched_groups.insert(sel.group.clone());
                    }
                }

                if !state.is_connected && !reconnect && profile_id.is_none() && node_selections.is_empty() {
                    return WifiSceneEffect::None;
                }

                if profile_id.is_none() && node_selections.is_empty() {
                    if reconnect {
                        return WifiSceneEffect::Reconnect { mode, reason };
                    }
                    if let Some(mode) = mode {
                        return WifiSceneEffect::SwitchMode { mode, reason };
                    }
                    return WifiSceneEffect::None;
                }

                WifiSceneEffect::ApplyScene {
                    reconnect,
                    profile_id,
                    mode,
                    node_selections,
                    reason,
                }
            }
            None => {
                if preserve_engaged_wifi {
                    return WifiSceneEffect::None;
                }
                self.manually_overridden_key = None;
                let Some(_prev) = self.engaged.take() else {
                    return WifiSceneEffect::None;
                };
                let Some(pre) = self.pre_trust.take() else {
                    return WifiSceneEffect::None;
                };
                let reason = i18n::tr(Key::WifiSceneRestored).to_string();
                let reconnect = pre.was_connected && !state.is_connected;
                let profile_id = if pre.active_profile_id != state.active_profile_id {
                    pre.active_profile_id.clone()
                } else {
                    None
                };
                let mode = if !pre.mode.is_empty()
                    && (reconnect || !pre.mode.eq_ignore_ascii_case(&state.mode))
                {
                    Some(pre.mode.clone())
                } else {
                    None
                };
                let mut node_selections: Vec<SceneNodeSelection> = Vec::new();
                for group in &pre.touched_groups {
                    if let Some(orig) = pre.selected_nodes.get(group) {
                        if reconnect
                            || profile_id.is_some()
                            || state.selected_nodes.get(group) != Some(orig)
                        {
                            node_selections.push(SceneNodeSelection {
                                group: group.clone(),
                                node: orig.clone(),
                            });
                        }
                    }
                }
                if !state.is_connected && !reconnect && profile_id.is_none() && node_selections.is_empty() {
                    return WifiSceneEffect::None;
                }
                if profile_id.is_none() && node_selections.is_empty() {
                    if reconnect {
                        return WifiSceneEffect::Reconnect { mode, reason };
                    }
                    if let Some(mode) = mode {
                        return WifiSceneEffect::SwitchMode { mode, reason };
                    }
                    return WifiSceneEffect::None;
                }
                WifiSceneEffect::ApplyScene {
                    reconnect,
                    profile_id,
                    mode,
                    node_selections,
                    reason,
                }
            }
        }
    }
}

/// Checks whether the host OS currently has a default route without sending any packets.
pub(crate) fn has_default_route() -> bool {
    let v4 = std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|sock| sock.connect("1.1.1.1:80"))
        .is_ok();
    if v4 {
        return true;
    }
    std::net::UdpSocket::bind("[::]:0")
        .and_then(|sock| sock.connect("[2606:4700:4700::1111]:80"))
        .is_ok()
}

pub(crate) fn non_wifi_network_kind() -> SceneNetworkKind {
    if !has_default_route() {
        return SceneNetworkKind::None;
    }
    if cfg!(any(target_os = "android", target_os = "ios")) {
        SceneNetworkKind::Cellular
    } else {
        SceneNetworkKind::Wired
    }
}

// ─────────────────────────── R7 Multi-Condition Matching ───────────────────────────

pub fn ip_in_cidr(ip: std::net::IpAddr, cidr: &str) -> bool {
    let Some((net_str, prefix_str)) = cidr.trim().split_once('/') else {
        return false;
    };
    let Ok(net_ip) = net_str.trim().parse::<std::net::IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.trim().parse::<u8>() else {
        return false;
    };
    match (ip, net_ip) {
        (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0u32
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

/// Returns `true` if `candidate_cidr` is identical to or a subnet of `rule_cidr`.
pub fn cidr_contained_in(candidate_cidr: &str, rule_cidr: &str) -> bool {
    let Some((cand_ip_s, cand_p_s)) = candidate_cidr.trim().split_once('/') else {
        return false;
    };
    let Some((_, rule_p_s)) = rule_cidr.trim().split_once('/') else {
        return false;
    };
    let (Ok(cand_ip), Ok(cand_p), Ok(rule_p)) = (
        cand_ip_s.trim().parse::<std::net::IpAddr>(),
        cand_p_s.trim().parse::<u8>(),
        rule_p_s.trim().parse::<u8>(),
    ) else {
        return false;
    };
    cand_p >= rule_p && ip_in_cidr(cand_ip, rule_cidr)
}

pub fn interface_name_matches(
    actual: &str,
    pattern: &str,
    mode: InterfaceMatchMode,
) -> bool {
    let actual_l = actual.trim().to_ascii_lowercase();
    let pat_l = pattern.trim().to_ascii_lowercase();
    if actual_l.is_empty() || pat_l.is_empty() {
        return false;
    }
    match mode {
        InterfaceMatchMode::Exact => actual_l == pat_l,
        InterfaceMatchMode::Contains => actual_l.contains(&pat_l),
    }
}

pub fn dns_suffix_matches(actual: &str, rule_suffix: &str) -> bool {
    let a = actual.trim().trim_matches('.').to_ascii_lowercase();
    let r = rule_suffix.trim().trim_matches('.').to_ascii_lowercase();
    if a.is_empty() || r.is_empty() {
        return false;
    }
    if a == r {
        return true;
    }
    a.len() > r.len()
        && a.ends_with(&r)
        && a.as_bytes().get(a.len() - r.len() - 1) == Some(&b'.')
}

fn match_atomic_condition(
    kind: SceneConditionKind,
    values: &[String],
    interface_match_mode: InterfaceMatchMode,
    ctx: &NetworkContext,
    permission: PermissionState,
) -> Option<String> {
    let ssid = ctx.ssid.as_deref();
    let net_kind = ctx.network_kind;
    match kind {
        SceneConditionKind::WifiSsid => {
            let current = ssid?;
            values
                .iter()
                .any(|candidate| candidate == current)
                .then(|| format!("wifi:{current}"))
        }
        SceneConditionKind::Cellular => {
            (ssid.is_none() && net_kind == SceneNetworkKind::Cellular)
                .then(|| "cellular".to_string())
        }
        SceneConditionKind::Wired => {
            (ssid.is_none() && net_kind == SceneNetworkKind::Wired).then(|| "wired".to_string())
        }
        SceneConditionKind::Ipv4Gateway => {
            for gw in &ctx.ipv4_gateways {
                if values.iter().any(|v| v == gw) {
                    return Some(format!("gw:{gw}"));
                }
            }
            None
        }
        SceneConditionKind::LocalCidr => {
            for rule_cidr in values {
                for local_ip in &ctx.local_ips {
                    if let Ok(ip) = local_ip.parse::<std::net::IpAddr>() {
                        if ip_in_cidr(ip, rule_cidr) {
                            return Some(format!("cidr:{rule_cidr}"));
                        }
                    }
                }
                for local_cidr in &ctx.local_cidrs {
                    if cidr_contained_in(local_cidr, rule_cidr) {
                        return Some(format!("cidr:{rule_cidr}"));
                    }
                }
            }
            None
        }
        SceneConditionKind::InterfaceName => {
            for actual in &ctx.interface_names {
                if values
                    .iter()
                    .any(|pat| interface_name_matches(actual, pat, interface_match_mode))
                {
                    return Some(format!("iface:{}", actual.to_ascii_lowercase()));
                }
            }
            None
        }
        SceneConditionKind::DnsSuffix => {
            for actual in &ctx.dns_suffixes {
                if values.iter().any(|pat| dns_suffix_matches(actual, pat)) {
                    return Some(format!("dns:{}", actual.to_ascii_lowercase()));
                }
            }
            None
        }
        SceneConditionKind::WindowsNetworkCategory => {
            for cat in &ctx.windows_network_categories {
                let s = cat.as_str();
                if values.iter().any(|v| v.eq_ignore_ascii_case(s)) {
                    return Some(format!("wincat:{s}"));
                }
            }
            if let Some(cat) = ctx.windows_network_category {
                let s = cat.as_str();
                if values.iter().any(|v| v.eq_ignore_ascii_case(s)) {
                    return Some(format!("wincat:{s}"));
                }
            }
            None
        }
        SceneConditionKind::DefaultFallback => {
            if permission == PermissionState::Granted
                || (ctx.network_kind != SceneNetworkKind::Wifi
                    && ctx.network_kind != SceneNetworkKind::Unknown
                    && ctx.has_any_signal())
            {
                let key = match ssid {
                    Some(s) => format!("fallback:wifi:{s}"),
                    None => format!("fallback:{net_kind:?}"),
                };
                Some(key)
            } else {
                None
            }
        }
        SceneConditionKind::Composite => None,
    }
}

fn rule_uses_wifi_ssid(rule: &SceneRule) -> bool {
    rule.condition == SceneConditionKind::WifiSsid
        || rule
            .conditions
            .iter()
            .any(|c| c.kind == SceneConditionKind::WifiSsid)
}

fn rule_uses_default_fallback(rule: &SceneRule) -> bool {
    rule.condition == SceneConditionKind::DefaultFallback
        || rule
            .conditions
            .iter()
            .any(|c| c.kind == SceneConditionKind::DefaultFallback)
}

/// Evaluates whether `rule` matches `ctx`, returning a stable session identity key
/// (used to scope manual overrides to the matched network context).
pub fn rule_matches_context(
    rule: &SceneRule,
    ctx: &NetworkContext,
    permission: PermissionState,
) -> Option<String> {
    if rule.condition == SceneConditionKind::Composite {
        if rule.conditions.is_empty() {
            return None;
        }
        let mut keys = Vec::new();
        for cond in &rule.conditions {
            let matched = match_atomic_condition(
                cond.kind,
                &cond.values,
                cond.interface_match_mode,
                ctx,
                permission,
            );
            match (rule.match_all, matched) {
                (true, Some(k)) => keys.push(k),
                (true, None) => return None,
                (false, Some(k)) => return Some(format!("composite:{}:{k}", rule.id)),
                (false, None) => {}
            }
        }
        if rule.match_all && !keys.is_empty() {
            return Some(format!("composite:{}:{}", rule.id, keys.join("+")));
        }
        return None;
    }

    let primary_values = if rule.condition == SceneConditionKind::WifiSsid {
        &rule.ssids
    } else {
        &rule.values
    };
    let primary_match = match_atomic_condition(
        rule.condition,
        primary_values,
        rule.interface_match_mode,
        ctx,
        permission,
    );
    if rule.conditions.is_empty() {
        return primary_match;
    }

    if rule.match_all {
        let mut keys = vec![primary_match?];
        for extra in &rule.conditions {
            let k = match_atomic_condition(
                extra.kind,
                &extra.values,
                extra.interface_match_mode,
                ctx,
                permission,
            )?;
            keys.push(k);
        }
        Some(keys.join("+"))
    } else {
        if let Some(k) = primary_match {
            return Some(k);
        }
        for extra in &rule.conditions {
            if let Some(k) = match_atomic_condition(
                extra.kind,
                &extra.values,
                extra.interface_match_mode,
                ctx,
                permission,
            ) {
                return Some(k);
            }
        }
        None
    }
}

// ─────────────────────────── Unix / Linux Output Parsers ───────────────────────────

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

/// Parses `ip -4 route show default` output (Linux) for IPv4 gateways and device names.
pub fn parse_ip_route_default_output(stdout: &str) -> (Vec<String>, Vec<String>) {
    let mut gateways = Vec::new();
    let mut devs = Vec::new();
    for line in stdout.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for pair in tokens.windows(2) {
            if pair[0] == "via" && pair[1].parse::<std::net::Ipv4Addr>().is_ok() {
                gateways.push(pair[1].to_string());
            } else if pair[0] == "dev" && !pair[1].is_empty() && pair[1] != "lo" {
                devs.push(pair[1].to_string());
            }
        }
    }
    (
        crate::shell::clean_ipv4_gateway_list(gateways),
        crate::shell::clean_interface_name_list(devs),
    )
}

/// Parses `ip -o -4 addr show up scope global` output (Linux) for interface names,
/// local IPv4 addresses, and canonical CIDRs.
pub fn parse_ip_addr_output(stdout: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut ifaces = Vec::new();
    let mut ips = Vec::new();
    let mut cidrs = Vec::new();
    for line in stdout.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 4 {
            continue;
        }
        let dev = tokens[1].trim_end_matches(':');
        if !dev.is_empty() && dev != "lo" {
            ifaces.push(dev.to_string());
        }
        for pair in tokens.windows(2) {
            if pair[0] == "inet" {
                if let Some((ip_str, _)) = pair[1].split_once('/') {
                    if let Ok(ip) = ip_str.parse::<std::net::Ipv4Addr>() {
                        if !ip.is_loopback() {
                            ips.push(ip.to_string());
                            if let Some(canon) = crate::shell::parse_cidr_canonical(pair[1]) {
                                cidrs.push(canon);
                            }
                        }
                    }
                }
            }
        }
    }
    (
        crate::shell::clean_interface_name_list(ifaces),
        ips,
        crate::shell::clean_cidr_list(cidrs),
    )
}

/// Parses `/etc/resolv.conf` `search` / `domain` directives for DNS suffixes.
pub fn parse_resolv_conf_suffixes(content: &str) -> Vec<String> {
    let mut raw = Vec::new();
    for line in content.lines() {
        let trimmed = line.split('#').next().unwrap_or_default().trim();
        let mut parts = trimmed.split_whitespace();
        let Some(first) = parts.next() else {
            continue;
        };
        if matches!(first, "search" | "domain") {
            for suffix in parts {
                raw.push(suffix.to_string());
            }
        }
    }
    crate::shell::clean_dns_suffix_list(raw)
}

/// Parses macOS `/sbin/route -n get default` output for IPv4 gateway and interface name.
pub fn parse_macos_route_default_output(stdout: &str) -> (Vec<String>, Vec<String>) {
    let mut gateways = Vec::new();
    let mut ifaces = Vec::new();
    for line in stdout.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let val = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "gateway" => {
                if val.parse::<std::net::Ipv4Addr>().is_ok() {
                    gateways.push(val.to_string());
                }
            }
            "interface" => {
                if !val.is_empty() && !val.starts_with("lo") {
                    ifaces.push(val.to_string());
                }
            }
            _ => {}
        }
    }
    (
        crate::shell::clean_ipv4_gateway_list(gateways),
        crate::shell::clean_interface_name_list(ifaces),
    )
}

/// Parses macOS `/usr/sbin/netstat -rn -f inet` output for IPv4 default gateway and interface.
pub fn parse_macos_netstat_default_output(stdout: &str) -> (Vec<String>, Vec<String>) {
    let mut gateways = Vec::new();
    let mut ifaces = Vec::new();
    for line in stdout.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 4 || tokens[0] != "default" {
            continue;
        }
        if tokens[1].parse::<std::net::Ipv4Addr>().is_ok() {
            gateways.push(tokens[1].to_string());
        }
        let dev = tokens[3];
        if !dev.is_empty() && !dev.starts_with("lo") {
            ifaces.push(dev.to_string());
        }
    }
    (
        crate::shell::clean_ipv4_gateway_list(gateways),
        crate::shell::clean_interface_name_list(ifaces),
    )
}

fn parse_bsd_netmask_prefix(raw: &str) -> Option<u8> {
    let trimmed = raw.trim();
    let mask_u32 = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()?
    } else if let Ok(v4) = trimmed.parse::<std::net::Ipv4Addr>() {
        u32::from(v4)
    } else {
        return None;
    };
    let ones = mask_u32.leading_ones();
    if ones + mask_u32.trailing_zeros() == 32 {
        Some(ones as u8)
    } else {
        None
    }
}

/// Parses macOS BSD `/sbin/ifconfig -a` output for active non-loopback interface names,
/// local IPv4 addresses, and canonical IPv4 CIDRs.
pub fn parse_macos_ifconfig_output(stdout: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut ifaces = Vec::new();
    let mut ips = Vec::new();
    let mut cidrs = Vec::new();

    struct PendingIface {
        name: String,
        up: bool,
        running: bool,
        loopback: bool,
        status_inactive: bool,
        ips: Vec<String>,
        cidrs: Vec<String>,
    }

    let flush = |cur: &mut Option<PendingIface>,
                 ifaces: &mut Vec<String>,
                 ips: &mut Vec<String>,
                 cidrs: &mut Vec<String>| {
        if let Some(iface) = cur.take() {
            if !iface.up || iface.loopback || iface.status_inactive {
                return;
            }
            if !iface.ips.is_empty() || iface.running {
                if !iface.ips.is_empty() {
                    ifaces.push(iface.name);
                    ips.extend(iface.ips);
                    cidrs.extend(iface.cidrs);
                } else if iface.name.starts_with("utun")
                    || iface.name.starts_with("wg")
                    || iface.name.starts_with("ppp")
                    || iface.name.starts_with("ipsec")
                {
                    ifaces.push(iface.name);
                }
            }
        }
    };

    let mut current: Option<PendingIface> = None;
    for line in stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let is_indented = line.starts_with(' ') || line.starts_with('\t');
        if !is_indented {
            flush(&mut current, &mut ifaces, &mut ips, &mut cidrs);
            if let Some((name_part, rest)) = line.split_once(':') {
                let name = name_part.trim().to_string();
                let flags_body = rest
                    .split_once('<')
                    .and_then(|(_, after)| after.split_once('>'))
                    .map(|(inside, _)| inside)
                    .unwrap_or_default();
                let mut up = false;
                let mut running = false;
                let mut loopback = name.starts_with("lo");
                for flag in flags_body.split(',') {
                    match flag.trim() {
                        "UP" => up = true,
                        "RUNNING" => running = true,
                        "LOOPBACK" => loopback = true,
                        _ => {}
                    }
                }
                current = Some(PendingIface {
                    name,
                    up,
                    running,
                    loopback,
                    status_inactive: false,
                    ips: Vec::new(),
                    cidrs: Vec::new(),
                });
            }
            continue;
        }

        let Some(iface) = current.as_mut() else {
            continue;
        };
        let trimmed = line.trim();
        if let Some(status) = trimmed.strip_prefix("status:") {
            let s = status.trim().to_ascii_lowercase();
            if s.contains("inactive") || s.contains("no carrier") {
                iface.status_inactive = true;
            }
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.first().copied() == Some("inet") && tokens.len() >= 2 {
            if let Ok(ip) = tokens[1].parse::<std::net::Ipv4Addr>() {
                if !ip.is_loopback() {
                    iface.ips.push(ip.to_string());
                    if let Some(pos) = tokens.iter().position(|&t| t == "netmask") {
                        if let Some(mask_str) = tokens.get(pos + 1) {
                            if let Some(prefix) = parse_bsd_netmask_prefix(mask_str) {
                                let cidr_raw = format!("{ip}/{prefix}");
                                if let Some(canon) = crate::shell::parse_cidr_canonical(&cidr_raw) {
                                    iface.cidrs.push(canon);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    flush(&mut current, &mut ifaces, &mut ips, &mut cidrs);

    (
        crate::shell::clean_interface_name_list(ifaces),
        ips,
        crate::shell::clean_cidr_list(cidrs),
    )
}

/// Parses macOS `scutil --dns` output for configured DNS search domains.
pub fn parse_macos_scutil_dns_suffixes(stdout: &str) -> Vec<String> {
    let mut raw = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some((key, val)) = trimmed.split_once(':') {
            let key_lower = key.trim().to_ascii_lowercase();
            if key_lower.starts_with("search domain[") || key_lower == "domain" {
                let suffix = val.trim();
                if !suffix.is_empty() {
                    raw.push(suffix.to_string());
                }
            }
        }
    }
    crate::shell::clean_dns_suffix_list(raw)
}

// ─────────────────────────── Platform Probing ───────────────────────────

pub fn probe_wifi() -> WifiProbe {
    platform::probe_wifi()
}

pub fn probe_network_context() -> NetworkContext {
    platform::probe_wifi().context
}

pub fn sync_ios_on_demand(
    settings: &WifiSceneSettings,
    engine: Option<&str>,
) -> Result<(), String> {
    #[cfg(target_os = "ios")]
    {
        let ssids = crate::ios_vpn::ios_on_demand_ssids(settings);
        let enabled = settings.enabled && !ssids.is_empty();
        crate::ios_vpn::set_on_demand(enabled, ssids, engine)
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

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacosLocationPermissionAction {
    Prompted,
    OpenSettings,
    AlreadyAuthorized,
}

/// Maps CoreLocation's `CLAuthorizationStatus` raw integer to the action
/// `request_wifi_scene_permission` should take on macOS.
///
/// Raw values from `CoreLocation/CLLocationManager.h`:
/// - `0`: `kCLAuthorizationStatusNotDetermined`
/// - `1`: `kCLAuthorizationStatusRestricted`
/// - `2`: `kCLAuthorizationStatusDenied`
/// - `3`: `kCLAuthorizationStatusAuthorizedAlways`
/// - `4`: `kCLAuthorizationStatusAuthorizedWhenInUse`
#[allow(dead_code)]
pub fn macos_location_action_for_status(
    status: i32,
    already_prompted: bool,
) -> MacosLocationPermissionAction {
    match status {
        3 | 4 => MacosLocationPermissionAction::AlreadyAuthorized,
        0 if !already_prompted => MacosLocationPermissionAction::Prompted,
        _ => MacosLocationPermissionAction::OpenSettings,
    }
}

#[cfg(target_os = "macos")]
pub fn macos_request_location_permission_on_main_thread() -> MacosLocationPermissionAction {
    platform::request_location_permission_on_main_thread()
}

#[cfg(target_os = "macos")]
pub fn macos_stop_location_updates_on_main_thread() {
    platform::stop_location_updates_on_main_thread();
}

#[cfg(target_os = "macos")]
pub fn macos_location_updates_active() -> bool {
    platform::location_updates_active()
}

#[cfg(target_os = "macos")]
mod platform {
    use std::cell::Cell;
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use objc2::runtime::{AnyClass, AnyObject, Bool};
    use objc2::{msg_send, sel};
    use objc2_foundation::NSString;

    use super::{
        MacosLocationPermissionAction, NetworkContext, PermissionState, SceneNetworkKind,
        WifiProbe, macos_location_action_for_status, non_wifi_network_kind,
        parse_macos_ifconfig_output, parse_macos_netstat_default_output,
        parse_macos_route_default_output, parse_macos_scutil_dns_suffixes,
        parse_resolv_conf_suffixes, sanitize_ssid,
    };

    static LOCATION_PROMPTED_ONCE: AtomicBool = AtomicBool::new(false);
    static LOCATION_UPDATES_ACTIVE: AtomicBool = AtomicBool::new(false);

    thread_local! {
        static MAIN_LOCATION_MANAGER: Cell<*mut AnyObject> = const { Cell::new(std::ptr::null_mut()) };
    }

    fn ensure_core_location_loaded() -> bool {
        static LIB: OnceLock<Option<libloading::Library>> = OnceLock::new();
        LIB.get_or_init(|| unsafe {
            libloading::Library::new(
                "/System/Library/Frameworks/CoreLocation.framework/CoreLocation",
            )
            .ok()
        })
        .is_some()
    }

    unsafe fn main_location_manager() -> Option<*mut AnyObject> {
        if !ensure_core_location_loaded() {
            return None;
        }
        let existing = MAIN_LOCATION_MANAGER.with(|slot| slot.get());
        if !existing.is_null() {
            return Some(existing);
        }
        let cls = AnyClass::get(c"CLLocationManager")?;
        let alloc: *mut AnyObject = msg_send![cls, alloc];
        if alloc.is_null() {
            return None;
        }
        let mgr: *mut AnyObject = msg_send![alloc, init];
        if mgr.is_null() {
            return None;
        }
        MAIN_LOCATION_MANAGER.with(|slot| slot.set(mgr));
        Some(mgr)
    }

    unsafe fn location_authorization_status(mgr: *mut AnyObject) -> i32 {
        let responds: Bool = msg_send![mgr, respondsToSelector: sel!(authorizationStatus)];
        if responds.as_bool() {
            return msg_send![mgr, authorizationStatus];
        }
        if let Some(cls) = AnyClass::get(c"CLLocationManager") {
            return msg_send![cls, authorizationStatus];
        }
        2
    }

    pub fn location_updates_active() -> bool {
        LOCATION_UPDATES_ACTIVE.load(Ordering::Acquire)
    }

    pub fn stop_location_updates_on_main_thread() {
        if !LOCATION_UPDATES_ACTIVE.swap(false, Ordering::AcqRel) {
            return;
        }
        let mgr = MAIN_LOCATION_MANAGER.with(|slot| slot.get());
        if !mgr.is_null() {
            unsafe {
                let _: () = msg_send![mgr, stopUpdatingLocation];
            }
        }
    }

    /// Must be invoked on the macOS main thread (NSRunLoop).
    /// Instantiating a retained `CLLocationManager` and requesting authorization
    /// registers Billow in macOS System Settings -> Privacy & Security -> Location
    /// Services and triggers the native authorization dialog on first request.
    pub fn request_location_permission_on_main_thread() -> MacosLocationPermissionAction {
        unsafe {
            let Some(mgr) = main_location_manager() else {
                return MacosLocationPermissionAction::OpenSettings;
            };
            let status = location_authorization_status(mgr);
            if matches!(status, 3 | 4) {
                stop_location_updates_on_main_thread();
                return MacosLocationPermissionAction::AlreadyAuthorized;
            }
            let can_always: Bool =
                msg_send![mgr, respondsToSelector: sel!(requestAlwaysAuthorization)];
            if can_always.as_bool() {
                let _: () = msg_send![mgr, requestAlwaysAuthorization];
            } else {
                let can_when_in_use: Bool =
                    msg_send![mgr, respondsToSelector: sel!(requestWhenInUseAuthorization)];
                if can_when_in_use.as_bool() {
                    let _: () = msg_send![mgr, requestWhenInUseAuthorization];
                }
            }
            if status == 0 {
                // On macOS 14+, starting updates once while NotDetermined ensures
                // `locationd` registers the app bundle in Location Services and
                // presents the permission dialog. Stopped automatically once
                // `probe_wifi` observes Granted.
                let _: () = msg_send![mgr, startUpdatingLocation];
                LOCATION_UPDATES_ACTIVE.store(true, Ordering::Release);
                let already_prompted = LOCATION_PROMPTED_ONCE.swap(true, Ordering::AcqRel);
                return macos_location_action_for_status(status, already_prompted);
            }
            stop_location_updates_on_main_thread();
            macos_location_action_for_status(status, true)
        }
    }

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

    fn enrich_macos_context(ssid: Option<String>, network_kind: SceneNetworkKind) -> NetworkContext {
        let timeout = Duration::from_millis(1500);
        let mut ctx = NetworkContext::from_basic(ssid, network_kind);

        if let Some(out) = run_command_bounded("/sbin/route", &["-n", "get", "default"], timeout) {
            let (gws, devs) = parse_macos_route_default_output(&out);
            ctx.ipv4_gateways.extend(gws);
            ctx.interface_names.extend(devs);
        }
        if ctx.ipv4_gateways.is_empty() {
            if let Some(out) =
                run_command_bounded("/usr/sbin/netstat", &["-rn", "-f", "inet"], timeout)
            {
                let (gws, devs) = parse_macos_netstat_default_output(&out);
                ctx.ipv4_gateways.extend(gws);
                ctx.interface_names.extend(devs);
            }
        }
        if let Some(out) = run_command_bounded("/sbin/ifconfig", &["-a"], timeout) {
            let (ifaces, ips, cidrs) = parse_macos_ifconfig_output(&out);
            ctx.interface_names.extend(ifaces);
            ctx.local_ips.extend(ips);
            ctx.local_cidrs.extend(cidrs);
        }
        if let Ok(resolv) = std::fs::read_to_string("/etc/resolv.conf") {
            ctx.dns_suffixes.extend(parse_resolv_conf_suffixes(&resolv));
        }
        if let Some(out) = run_command_bounded("/usr/sbin/scutil", &["--dns"], timeout) {
            ctx.dns_suffixes
                .extend(parse_macos_scutil_dns_suffixes(&out));
        }
        ctx.normalized()
    }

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
            let context = enrich_macos_context(None, SceneNetworkKind::Unknown);
            return WifiProbe {
                ssid: None,
                network_kind: SceneNetworkKind::Unknown,
                permission: PermissionState::Restricted,
                context,
            };
        }
        unsafe {
            let Some(client_cls) = AnyClass::get(c"CWWiFiClient") else {
                let context = enrich_macos_context(None, SceneNetworkKind::Unknown);
                return WifiProbe {
                    ssid: None,
                    network_kind: SceneNetworkKind::Unknown,
                    permission: PermissionState::Restricted,
                    context,
                };
            };
            let client: *mut AnyObject = msg_send![client_cls, sharedWiFiClient];
            if client.is_null() {
                let context = enrich_macos_context(None, SceneNetworkKind::Unknown);
                return WifiProbe {
                    ssid: None,
                    network_kind: SceneNetworkKind::Unknown,
                    permission: PermissionState::Unknown,
                    context,
                };
            }
            let iface: *mut AnyObject = msg_send![client, interface];
            if iface.is_null() {
                let kind = non_wifi_network_kind();
                let context = enrich_macos_context(None, kind);
                return WifiProbe {
                    ssid: None,
                    network_kind: kind,
                    permission: PermissionState::Restricted,
                    context,
                };
            }
            let ssid_ptr: *mut NSString = msg_send![iface, ssid];
            if !ssid_ptr.is_null() {
                let text = (&*ssid_ptr).to_string();
                if let Some(clean) = sanitize_ssid(Some(&text)) {
                    let context = enrich_macos_context(Some(clean.clone()), SceneNetworkKind::Wifi);
                    return WifiProbe {
                        ssid: Some(clean),
                        network_kind: SceneNetworkKind::Wifi,
                        permission: PermissionState::Granted,
                        context,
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
                let context = enrich_macos_context(None, SceneNetworkKind::Wifi);
                WifiProbe {
                    ssid: None,
                    network_kind: SceneNetworkKind::Wifi,
                    permission: PermissionState::Denied,
                    context,
                }
            } else {
                let kind = non_wifi_network_kind();
                let context = enrich_macos_context(None, kind);
                WifiProbe {
                    ssid: None,
                    network_kind: kind,
                    permission: PermissionState::Granted,
                    context,
                }
            }
        }
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use std::ffi::c_void;
    use std::sync::OnceLock;

    use super::{
        NetworkContext, PermissionState, SceneNetworkKind, WifiProbe, WindowsNetworkCategory,
        non_wifi_network_kind, primary_windows_category, sanitize_ssid,
    };

    const AF_INET: u32 = 2;
    const GAA_FLAG_INCLUDE_PREFIX: u32 = 0x0010;
    const GAA_FLAG_INCLUDE_GATEWAYS: u32 = 0x0080;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const IF_OPER_STATUS_UP: u32 = 1;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

    const COINIT_MULTITHREADED: u32 = 0x0;
    const CLSCTX_ALL: u32 = 0x17;
    const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
    const NLM_ENUM_NETWORK_CONNECTED: u32 = 1;

    const CLSID_NETWORK_LIST_MANAGER: Guid = Guid {
        data1: 0xDCB0_0C01,
        data2: 0x570F,
        data3: 0x4A9B,
        data4: [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B],
    };
    const IID_INETWORK_LIST_MANAGER: Guid = Guid {
        data1: 0xDCB0_0000,
        data2: 0x570F,
        data3: 0x4A9B,
        data4: [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B],
    };

    #[repr(C)]
    struct SocketAddress {
        sockaddr: *const c_void,
        sockaddr_len: i32,
    }

    #[repr(C)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }

    #[repr(C)]
    struct IpAdapterUnicastAddressLh {
        length: u32,
        flags: u32,
        next: *const IpAdapterUnicastAddressLh,
        address: SocketAddress,
        prefix_origin: i32,
        suffix_origin: i32,
        dad_state: i32,
        valid_lifetime: u32,
        preferred_lifetime: u32,
        lease_lifetime: u32,
        on_link_prefix_length: u8,
    }

    #[repr(C)]
    struct IpAdapterGatewayAddressLh {
        length: u32,
        reserved: u32,
        next: *const IpAdapterGatewayAddressLh,
        address: SocketAddress,
    }

    #[repr(C)]
    struct IpAdapterDnsSuffix {
        next: *const IpAdapterDnsSuffix,
        string: [u16; 256],
    }

    #[repr(C)]
    struct IpAdapterAddressesLh {
        length: u32,
        if_index: u32,
        next: *const IpAdapterAddressesLh,
        adapter_name: *const u8,
        first_unicast_address: *const IpAdapterUnicastAddressLh,
        first_anycast_address: *const c_void,
        first_multicast_address: *const c_void,
        first_dns_server_address: *const c_void,
        dns_suffix: *const u16,
        description: *const u16,
        friendly_name: *const u16,
        physical_address: [u8; 8],
        physical_address_length: u32,
        flags: u32,
        mtu: u32,
        if_type: u32,
        oper_status: u32,
        ipv6_if_index: u32,
        zone_indices: [u32; 16],
        first_prefix: *const c_void,
        transmit_link_speed: u64,
        receive_link_speed: u64,
        first_wins_server_address: *const c_void,
        first_gateway_address: *const IpAdapterGatewayAddressLh,
        ipv4_metric: u32,
        ipv6_metric: u32,
        luid: u64,
        dhcpv4_server: SocketAddress,
        compartment_id: u32,
        network_guid: Guid,
        connection_type: u32,
        tunnel_type: u32,
        dhcpv6_server: SocketAddress,
        dhcpv6_client_duid: [u8; 130],
        dhcpv6_client_duid_length: u32,
        dhcpv6_iaid: u32,
        first_dns_suffix: *const IpAdapterDnsSuffix,
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetAdaptersAddresses(
            family: u32,
            flags: u32,
            reserved: *mut c_void,
            adapter_addresses: *mut c_void,
            size_pointer: *mut u32,
        ) -> u32;
    }

    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoInitializeEx(reserved: *mut c_void, co_init: u32) -> i32;
        fn CoUninitialize();
        fn CoCreateInstance(
            rclsid: *const Guid,
            outer: *mut c_void,
            cls_context: u32,
            riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> i32;
    }

    struct ComPtr(*mut c_void);
    impl ComPtr {
        fn as_ptr(&self) -> *mut c_void {
            self.0
        }
        unsafe fn vtable_slot(&self, index: usize) -> *const c_void {
            unsafe {
                let vtbl = *(self.0 as *const *const *const c_void);
                *vtbl.add(index)
            }
        }
    }
    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                        std::mem::transmute(self.vtable_slot(2));
                    release(self.0);
                }
            }
        }
    }

    struct ComUninit(bool);
    impl Drop for ComUninit {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    unsafe fn read_wide_z(ptr: *const u16, limit: usize) -> String {
        if ptr.is_null() {
            return String::new();
        }
        unsafe {
            let mut len = 0usize;
            while len < limit && *ptr.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
        }
    }

    fn probe_windows_network_categories() -> Vec<WindowsNetworkCategory> {
        let mut out = Vec::new();
        let hr = unsafe { CoInitializeEx(std::ptr::null_mut(), COINIT_MULTITHREADED) };
        let should_uninit = hr >= 0;
        if hr < 0 && hr != RPC_E_CHANGED_MODE {
            return out;
        }
        let _guard = ComUninit(should_uninit);

        let mut mgr_raw: *mut c_void = std::ptr::null_mut();
        let hr = unsafe {
            CoCreateInstance(
                &CLSID_NETWORK_LIST_MANAGER,
                std::ptr::null_mut(),
                CLSCTX_ALL,
                &IID_INETWORK_LIST_MANAGER,
                &mut mgr_raw,
            )
        };
        if hr < 0 || mgr_raw.is_null() {
            return out;
        }
        let mgr = ComPtr(mgr_raw);

        // INetworkListManager::GetNetworks is vtable slot 7.
        let mut enum_raw: *mut c_void = std::ptr::null_mut();
        let hr = unsafe {
            let get_nets: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
                std::mem::transmute(mgr.vtable_slot(7));
            get_nets(mgr.as_ptr(), NLM_ENUM_NETWORK_CONNECTED, &mut enum_raw)
        };
        if hr < 0 || enum_raw.is_null() {
            return out;
        }
        let enum_nets = ComPtr(enum_raw);

        // IEnumNetworks::Next is vtable slot 8.
        loop {
            let mut net_raw: *mut c_void = std::ptr::null_mut();
            let mut fetched: u32 = 0;
            let hr = unsafe {
                let next: unsafe extern "system" fn(
                    *mut c_void,
                    u32,
                    *mut *mut c_void,
                    *mut u32,
                ) -> i32 = std::mem::transmute(enum_nets.vtable_slot(8));
                next(enum_nets.as_ptr(), 1, &mut net_raw, &mut fetched)
            };
            if hr != 0 || fetched == 0 || net_raw.is_null() {
                break;
            }
            let net = ComPtr(net_raw);
            // INetwork::GetCategory is vtable slot 18.
            let mut category: u32 = u32::MAX;
            let cat_hr = unsafe {
                let get_cat: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
                    std::mem::transmute(net.vtable_slot(18));
                get_cat(net.as_ptr(), &mut category)
            };
            if cat_hr >= 0 {
                match category {
                    0 => out.push(WindowsNetworkCategory::Public),
                    1 => out.push(WindowsNetworkCategory::Private),
                    2 => out.push(WindowsNetworkCategory::Domain),
                    _ => {}
                }
            }
        }
        out
    }

    fn enrich_windows_context(ssid: Option<String>, network_kind: SceneNetworkKind) -> NetworkContext {
        let mut ctx = NetworkContext::from_basic(ssid, network_kind);

        let mut size: u32 = 64 * 1024;
        let mut buf = vec![0u8; size as usize];
        for _ in 0..3 {
            let ret = unsafe {
                GetAdaptersAddresses(
                    AF_INET,
                    GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS,
                    std::ptr::null_mut(),
                    buf.as_mut_ptr().cast(),
                    &mut size,
                )
            };
            if ret == ERROR_BUFFER_OVERFLOW {
                buf.resize(size as usize, 0);
                continue;
            }
            if ret == 0 {
                let mut cur = buf.as_ptr() as *const IpAdapterAddressesLh;
                while !cur.is_null() {
                    let adapter = unsafe { &*cur };
                    if adapter.oper_status == IF_OPER_STATUS_UP
                        && adapter.if_type != IF_TYPE_SOFTWARE_LOOPBACK
                    {
                        let friendly = unsafe { read_wide_z(adapter.friendly_name, 256) };
                        let desc = unsafe { read_wide_z(adapter.description, 256) };
                        if !friendly.is_empty() {
                            ctx.interface_names.push(friendly);
                        }
                        if !desc.is_empty() {
                            ctx.interface_names.push(desc);
                        }
                        let suffix = unsafe { read_wide_z(adapter.dns_suffix, 256) };
                        if !suffix.is_empty() {
                            ctx.dns_suffixes.push(suffix);
                        }

                        // Collect local IPv4 + canonical CIDR.
                        let mut u = adapter.first_unicast_address;
                        while !u.is_null() {
                            let unicast = unsafe { &*u };
                            if !unicast.address.sockaddr.is_null()
                                && unicast.address.sockaddr_len as usize
                                    >= std::mem::size_of::<SockAddrIn>()
                            {
                                let sin =
                                    unsafe { &*(unicast.address.sockaddr as *const SockAddrIn) };
                                if sin.sin_family as u32 == AF_INET {
                                    let ip = std::net::Ipv4Addr::from(sin.sin_addr);
                                    if !ip.is_loopback() && !ip.is_unspecified() {
                                        ctx.local_ips.push(ip.to_string());
                                        if unicast.on_link_prefix_length > 0
                                            && unicast.on_link_prefix_length <= 32
                                        {
                                            let raw_cidr = format!(
                                                "{}/{}",
                                                ip, unicast.on_link_prefix_length
                                            );
                                            if let Some(canon) =
                                                crate::shell::parse_cidr_canonical(&raw_cidr)
                                            {
                                                ctx.local_cidrs.push(canon);
                                            }
                                        }
                                    }
                                }
                            }
                            u = unicast.next;
                        }

                        // Collect IPv4 gateways if struct length covers FirstGatewayAddress.
                        let gw_end = std::mem::offset_of!(IpAdapterAddressesLh, first_gateway_address)
                            + std::mem::size_of::<*const IpAdapterGatewayAddressLh>();
                        if (adapter.length as usize) >= gw_end {
                            let mut gw = adapter.first_gateway_address;
                            while !gw.is_null() {
                                let g = unsafe { &*gw };
                                if !g.address.sockaddr.is_null()
                                    && g.address.sockaddr_len as usize
                                        >= std::mem::size_of::<SockAddrIn>()
                                {
                                    let sin =
                                        unsafe { &*(g.address.sockaddr as *const SockAddrIn) };
                                    if sin.sin_family as u32 == AF_INET {
                                        let ip = std::net::Ipv4Addr::from(sin.sin_addr);
                                        if !ip.is_unspecified() {
                                            ctx.ipv4_gateways.push(ip.to_string());
                                        }
                                    }
                                }
                                gw = g.next;
                            }
                        }

                        // Collect extra DNS suffixes if struct length covers FirstDnsSuffix.
                        let dns_end = std::mem::offset_of!(IpAdapterAddressesLh, first_dns_suffix)
                            + std::mem::size_of::<*const IpAdapterDnsSuffix>();
                        if (adapter.length as usize) >= dns_end {
                            let mut ds = adapter.first_dns_suffix;
                            while !ds.is_null() {
                                let entry = unsafe { &*ds };
                                let s = unsafe { read_wide_z(entry.string.as_ptr(), 256) };
                                if !s.is_empty() {
                                    ctx.dns_suffixes.push(s);
                                }
                                ds = entry.next;
                            }
                        }
                    }
                    cur = adapter.next;
                }
            }
            break;
        }

        let cats = probe_windows_network_categories();
        ctx.windows_network_category = primary_windows_category(&cats);
        ctx.windows_network_categories = cats;
        ctx.normalized()
    }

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
            let kind = non_wifi_network_kind();
            let context = enrich_windows_context(None, kind);
            return WifiProbe {
                ssid: None,
                network_kind: kind,
                permission: PermissionState::Restricted,
                context,
            };
        };
        unsafe {
            let mut negotiated: u32 = 0;
            let mut handle: Handle = std::ptr::null_mut();
            let err = (api.open_handle)(2, std::ptr::null_mut(), &mut negotiated, &mut handle);
            if err != 0 || handle.is_null() {
                let kind = non_wifi_network_kind();
                let context = enrich_windows_context(None, kind);
                return WifiProbe {
                    ssid: None,
                    network_kind: kind,
                    permission: PermissionState::Restricted,
                    context,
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
            let network_kind = if found_ssid.is_some() {
                SceneNetworkKind::Wifi
            } else {
                non_wifi_network_kind()
            };
            let context = enrich_windows_context(found_ssid.clone(), network_kind);
            WifiProbe {
                ssid: found_ssid,
                network_kind,
                permission: PermissionState::Granted,
                context,
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::{
        NetworkContext, PermissionState, SceneNetworkKind, WifiProbe, non_wifi_network_kind,
        parse_ip_addr_output, parse_ip_route_default_output, parse_iwgetid_output,
        parse_nmcli_active_ssid, parse_resolv_conf_suffixes,
    };

    fn enrich_linux_context(
        ssid: Option<String>,
        network_kind: SceneNetworkKind,
        timeout: Duration,
    ) -> NetworkContext {
        let mut ctx = NetworkContext::from_basic(ssid, network_kind);
        if let Some(out) = run_command_bounded("ip", &["-4", "route", "show", "default"], timeout) {
            let (gws, devs) = parse_ip_route_default_output(&out);
            ctx.ipv4_gateways.extend(gws);
            ctx.interface_names.extend(devs);
        }
        if let Some(out) =
            run_command_bounded("ip", &["-o", "-4", "addr", "show", "up", "scope", "global"], timeout)
        {
            let (ifaces, ips, cidrs) = parse_ip_addr_output(&out);
            ctx.interface_names.extend(ifaces);
            ctx.local_ips.extend(ips);
            ctx.local_cidrs.extend(cidrs);
        }
        if let Ok(resolv) = std::fs::read_to_string("/etc/resolv.conf") {
            ctx.dns_suffixes = parse_resolv_conf_suffixes(&resolv);
        }
        ctx.normalized()
    }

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
            let ssid = parse_nmcli_active_ssid(&out);
            let network_kind = if ssid.is_some() {
                SceneNetworkKind::Wifi
            } else {
                non_wifi_network_kind()
            };
            let context = enrich_linux_context(ssid.clone(), network_kind, timeout);
            return WifiProbe {
                ssid,
                network_kind,
                permission: PermissionState::Granted,
                context,
            };
        }
        if let Some(out) = run_command_bounded("iwgetid", &["-r"], timeout) {
            let ssid = parse_iwgetid_output(&out);
            let network_kind = if ssid.is_some() {
                SceneNetworkKind::Wifi
            } else {
                non_wifi_network_kind()
            };
            let context = enrich_linux_context(ssid.clone(), network_kind, timeout);
            return WifiProbe {
                ssid,
                network_kind,
                permission: PermissionState::Granted,
                context,
            };
        }
        let kind = non_wifi_network_kind();
        let context = enrich_linux_context(None, kind, timeout);
        WifiProbe {
            ssid: None,
            network_kind: kind,
            permission: PermissionState::Restricted,
            context,
        }
    }
}

#[cfg(target_os = "android")]
mod platform {
    use jni::objects::{JClass, JObject, JString, JValue};

    use super::{PermissionState, SceneNetworkKind, WifiProbe, non_wifi_network_kind, sanitize_ssid};

    const CLASS_NAME: &str = "app.billow.client.WifiSceneMonitor";

    fn with_monitor<T>(
        call: impl FnOnce(&mut jni::JNIEnv<'_>, &JClass<'_>, &JObject<'_>) -> Result<T, String>,
    ) -> Result<T, String> {
        let (vm, context) = crate::android_tile::context();
        let mut env = vm
            .attach_current_thread()
            .map_err(|err| format!("JNI attach 失败: {err}"))?;
        env.with_local_frame(16, |env| -> jni::errors::Result<Result<T, String>> {
            let loader = env
                .call_method(context, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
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
            Ok(call(env, &class, context))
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
            let network_kind = if ssid.is_some() {
                SceneNetworkKind::Wifi
            } else if permission == PermissionState::Granted {
                non_wifi_network_kind()
            } else {
                SceneNetworkKind::Unknown
            };
            let context = super::NetworkContext::from_basic(ssid.clone(), network_kind);
            Ok(WifiProbe { ssid, network_kind, permission, context })
        })
        .unwrap_or(WifiProbe {
            ssid: None,
            network_kind: SceneNetworkKind::Unknown,
            permission: PermissionState::Unknown,
            context: super::NetworkContext::default(),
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
    use super::{NetworkContext, PermissionState, SceneNetworkKind, WifiProbe, non_wifi_network_kind};

    pub fn probe_wifi() -> WifiProbe {
        let network_kind = non_wifi_network_kind();
        let context = NetworkContext::from_basic(None, network_kind);
        WifiProbe {
            ssid: None,
            network_kind,
            permission: if cfg!(target_os = "ios") {
                PermissionState::Granted
            } else {
                PermissionState::Unknown
            },
            context,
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
            ..Default::default()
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

    #[test]
    fn ordered_multi_rule_scene_switches_profile_mode_node_restores_full_pre_state_and_respects_override() {
        let rules = vec![
            SceneRule {
                id: "home".into(),
                name: "家庭".into(),
                enabled: true,
                condition: SceneConditionKind::WifiSsid,
                ssids: vec!["HomeWiFi".into()],
                actions: SceneRuleActions {
                    mode: Some("direct".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            SceneRule {
                id: "office".into(),
                name: "公司".into(),
                enabled: true,
                condition: SceneConditionKind::WifiSsid,
                ssids: vec!["OfficeWiFi".into()],
                actions: SceneRuleActions {
                    profile_id: Some("p-work".into()),
                    mode: Some("rule".into()),
                    node_selections: vec![SceneNodeSelection {
                        group: "Proxy".into(),
                        node: "SG-01".into(),
                    }],
                    disconnect: false,
                },
                ..Default::default()
            },
            SceneRule {
                id: "wired".into(),
                name: "有线".into(),
                enabled: true,
                condition: SceneConditionKind::Wired,
                ssids: vec![],
                actions: SceneRuleActions {
                    mode: Some("global".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            SceneRule {
                id: "cellular".into(),
                name: "蜂窝".into(),
                enabled: true,
                condition: SceneConditionKind::Cellular,
                ssids: vec![],
                actions: SceneRuleActions {
                    node_selections: vec![SceneNodeSelection {
                        group: "Proxy".into(),
                        node: "4G-HK".into(),
                    }],
                    ..Default::default()
                },
                ..Default::default()
            },
        ];
        let mut machine = WifiSceneMachine::with_debounce(
            WifiSceneSettings {
                enabled: true,
                rules,
                ..Default::default()
            },
            Duration::ZERO,
        );
        let t0 = Instant::now();
        let initial = SceneCurrentState {
            is_connected: true,
            mode: "rule".into(),
            active_profile_id: Some("p-main".into()),
            selected_nodes: [("Proxy".into(), "JP-01".into())].into_iter().collect(),
        };

        // 1) Enter HomeWiFi -> SwitchMode direct, pre_trust captured.
        let eff_home = machine.observe_state(
            Some("HomeWiFi"),
            SceneNetworkKind::Wifi,
            PermissionState::Granted,
            t0,
            &initial,
        );
        assert!(matches!(eff_home, WifiSceneEffect::SwitchMode { ref mode, .. } if mode == "direct"));
        assert_eq!(machine.status().active_rule_id.as_deref(), Some("home"));

        // 2) Move directly to OfficeWiFi -> ApplyScene switches profile + mode + Proxy node.
        let after_home = SceneCurrentState {
            mode: "direct".into(),
            ..initial.clone()
        };
        let eff_office = machine.observe_state(
            Some("OfficeWiFi"),
            SceneNetworkKind::Wifi,
            PermissionState::Granted,
            t0 + Duration::from_secs(5),
            &after_home,
        );
        assert!(matches!(
            eff_office,
            WifiSceneEffect::ApplyScene {
                reconnect: false,
                profile_id: Some(ref pid),
                mode: Some(ref m),
                ref node_selections,
                ..
            } if pid == "p-work"
                && m == "rule"
                && node_selections == &vec![SceneNodeSelection { group: "Proxy".into(), node: "SG-01".into() }]
        ));
        assert_eq!(machine.status().active_rule_id.as_deref(), Some("office"));

        // 3) Leave OfficeWiFi to unmatched CafeWiFi -> restores full original state (p-main, rule, JP-01).
        let after_office = SceneCurrentState {
            is_connected: true,
            mode: "rule".into(),
            active_profile_id: Some("p-work".into()),
            selected_nodes: [("Proxy".into(), "SG-01".into())].into_iter().collect(),
        };
        let eff_leave = machine.observe_state(
            Some("CafeWiFi"),
            SceneNetworkKind::Wifi,
            PermissionState::Granted,
            t0 + Duration::from_secs(10),
            &after_office,
        );
        assert!(matches!(
            eff_leave,
            WifiSceneEffect::ApplyScene {
                reconnect: false,
                profile_id: Some(ref pid),
                ref node_selections,
                ..
            } if pid == "p-main"
                && node_selections == &vec![SceneNodeSelection { group: "Proxy".into(), node: "JP-01".into() }]
        ));
        assert!(!machine.status().active);

        // 4) Wired network matches Wired rule; Cellular matches Cellular rule.
        let eff_wired = machine.observe_state(
            None,
            SceneNetworkKind::Wired,
            PermissionState::Granted,
            t0 + Duration::from_secs(15),
            &initial,
        );
        assert!(matches!(eff_wired, WifiSceneEffect::SwitchMode { ref mode, .. } if mode == "global"));
        assert_eq!(machine.status().active_rule_id.as_deref(), Some("wired"));

        let after_wired = SceneCurrentState {
            mode: "global".into(),
            ..initial.clone()
        };
        let eff_cell = machine.observe_state(
            None,
            SceneNetworkKind::Cellular,
            PermissionState::Granted,
            t0 + Duration::from_secs(20),
            &after_wired,
        );
        assert!(matches!(
            eff_cell,
            WifiSceneEffect::ApplyScene {
                mode: Some(ref m),
                ref node_selections,
                ..
            } if m == "rule"
                && node_selections == &vec![SceneNodeSelection { group: "Proxy".into(), node: "4G-HK".into() }]
        ));
        assert_eq!(machine.status().active_rule_id.as_deref(), Some("cellular"));

        // 5) Manual override while on Cellular prevents re-applying until leaving Cellular.
        machine.note_manual_override();
        assert!(machine.status().overridden);
        assert_eq!(
            machine.observe_state(
                None,
                SceneNetworkKind::Cellular,
                PermissionState::Granted,
                t0 + Duration::from_secs(25),
                &initial,
            ),
            WifiSceneEffect::None
        );

        // 6) iOS capabilities clearly document native NEOnDemandRule-only boundary.
        let ios_caps = WifiSceneCapabilities::for_platform("ios_on_demand");
        assert_eq!(ios_caps.conditions, vec![SceneConditionKind::WifiSsid]);
        assert!(!ios_caps.background_full_actions);
        assert_eq!(ios_caps.background_actions, vec!["disconnect"]);
        assert!(ios_caps.limitation_note.as_deref().is_some_and(|n| {
            n.contains("NEOnDemandRule") && !n.contains("前台支持全部")
        }));
    }

    #[test]
    fn transitioning_through_disconnect_rule_restores_all_touched_groups_and_original_profile() {
        let rules = vec![
            SceneRule {
                id: "rule-a".into(),
                name: "公司".into(),
                enabled: true,
                condition: SceneConditionKind::WifiSsid,
                ssids: vec!["OfficeWiFi".into()],
                actions: SceneRuleActions {
                    profile_id: Some("p-work".into()),
                    node_selections: vec![
                        SceneNodeSelection {
                            group: "Proxy".into(),
                            node: "SG-01".into(),
                        },
                        SceneNodeSelection {
                            group: "AI".into(),
                            node: "UK-01".into(),
                        },
                    ],
                    ..Default::default()
                },
                ..Default::default()
            },
            SceneRule {
                id: "rule-b".into(),
                name: "断开".into(),
                enabled: true,
                condition: SceneConditionKind::WifiSsid,
                ssids: vec!["TrustedHome".into()],
                actions: SceneRuleActions {
                    disconnect: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            SceneRule {
                id: "rule-c".into(),
                name: "仅切模式".into(),
                enabled: true,
                condition: SceneConditionKind::WifiSsid,
                ssids: vec!["HotelWiFi".into()],
                actions: SceneRuleActions {
                    mode: Some("global".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        ];

        let initial = SceneCurrentState {
            is_connected: true,
            mode: "rule".into(),
            active_profile_id: Some("p-main".into()),
            selected_nodes: [
                ("Proxy".into(), "JP-01".into()),
                ("AI".into(), "US-01".into()),
            ]
            .into_iter()
            .collect(),
        };
        let after_a = SceneCurrentState {
            is_connected: true,
            mode: "rule".into(),
            active_profile_id: Some("p-work".into()),
            selected_nodes: [
                ("Proxy".into(), "SG-01".into()),
                ("AI".into(), "UK-01".into()),
            ]
            .into_iter()
            .collect(),
        };
        let after_b_disconnected = SceneCurrentState {
            is_connected: false,
            ..after_a.clone()
        };
        let t0 = Instant::now();

        // Case 1: Rule A -> Rule B (disconnect) -> leave to unmatched Wi-Fi restores p-main,
        // reconnects in "rule" mode, and restores ALL touched groups (AI + Proxy).
        let mut m1 = WifiSceneMachine::with_debounce(
            WifiSceneSettings {
                enabled: true,
                rules: rules.clone(),
                ..Default::default()
            },
            Duration::ZERO,
        );
        let eff_a = m1.observe_state(
            Some("OfficeWiFi"),
            SceneNetworkKind::Wifi,
            PermissionState::Granted,
            t0,
            &initial,
        );
        assert!(matches!(eff_a, WifiSceneEffect::ApplyScene { profile_id: Some(ref p), .. } if p == "p-work"));

        let eff_b = m1.observe_state(
            Some("TrustedHome"),
            SceneNetworkKind::Wifi,
            PermissionState::Granted,
            t0 + Duration::from_secs(5),
            &after_a,
        );
        assert!(matches!(eff_b, WifiSceneEffect::Disconnect { .. }));

        let eff_leave = m1.observe_state(
            Some("CafeWiFi"),
            SceneNetworkKind::Wifi,
            PermissionState::Granted,
            t0 + Duration::from_secs(10),
            &after_b_disconnected,
        );
        assert!(matches!(
            eff_leave,
            WifiSceneEffect::ApplyScene {
                reconnect: true,
                profile_id: Some(ref pid),
                mode: Some(ref m),
                ref node_selections,
                ..
            } if pid == "p-main"
                && m == "rule"
                && node_selections == &vec![
                    SceneNodeSelection { group: "AI".into(), node: "US-01".into() },
                    SceneNodeSelection { group: "Proxy".into(), node: "JP-01".into() },
                ]
        ));

        // Case 2: Rule A -> Rule B (disconnect) -> Rule C (mode-only) restores p-main
        // and original touched groups while reconnecting in Rule C's "global" mode.
        let mut m2 = WifiSceneMachine::with_debounce(
            WifiSceneSettings {
                enabled: true,
                rules,
                ..Default::default()
            },
            Duration::ZERO,
        );
        let _ = m2.observe_state(
            Some("OfficeWiFi"),
            SceneNetworkKind::Wifi,
            PermissionState::Granted,
            t0,
            &initial,
        );
        let _ = m2.observe_state(
            Some("TrustedHome"),
            SceneNetworkKind::Wifi,
            PermissionState::Granted,
            t0 + Duration::from_secs(5),
            &after_a,
        );
        let eff_c = m2.observe_state(
            Some("HotelWiFi"),
            SceneNetworkKind::Wifi,
            PermissionState::Granted,
            t0 + Duration::from_secs(10),
            &after_b_disconnected,
        );
        assert!(matches!(
            eff_c,
            WifiSceneEffect::ApplyScene {
                reconnect: true,
                profile_id: Some(ref pid),
                mode: Some(ref m),
                ref node_selections,
                ..
            } if pid == "p-main"
                && m == "global"
                && node_selections == &vec![
                    SceneNodeSelection { group: "AI".into(), node: "US-01".into() },
                    SceneNodeSelection { group: "Proxy".into(), node: "JP-01".into() },
                ]
        ));
    }

    #[test]
    fn r7_multi_condition_rules_match_debounce_restore_and_expose_live_context() {
        let rules = vec![
            SceneRule {
                id: "corp-combo".into(),
                name: "公司内网组合".into(),
                enabled: true,
                condition: SceneConditionKind::Composite,
                conditions: vec![
                    SceneMatchCondition {
                        kind: SceneConditionKind::Ipv4Gateway,
                        values: vec!["10.20.0.1".into()],
                        ..Default::default()
                    },
                    SceneMatchCondition {
                        kind: SceneConditionKind::DnsSuffix,
                        values: vec!["corp.example.com".into()],
                        ..Default::default()
                    },
                ],
                match_all: true,
                actions: SceneRuleActions {
                    profile_id: Some("p-corp".into()),
                    mode: Some("direct".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            SceneRule {
                id: "vpn-exact".into(),
                name: "公司 VPN".into(),
                enabled: true,
                condition: SceneConditionKind::InterfaceName,
                values: vec!["Tailscale".into()],
                interface_match_mode: InterfaceMatchMode::Exact,
                actions: SceneRuleActions {
                    mode: Some("rule".into()),
                    node_selections: vec![SceneNodeSelection {
                        group: "Proxy".into(),
                        node: "JP-01".into(),
                    }],
                    ..Default::default()
                },
                ..Default::default()
            },
            SceneRule {
                id: "cidr-lab".into(),
                name: "实验室网段".into(),
                enabled: true,
                condition: SceneConditionKind::LocalCidr,
                values: vec!["172.16.40.0/24".into()],
                actions: SceneRuleActions {
                    mode: Some("direct".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            SceneRule {
                id: "win-public".into(),
                name: "公用网络安全".into(),
                enabled: true,
                condition: SceneConditionKind::WindowsNetworkCategory,
                values: vec!["public".into()],
                actions: SceneRuleActions {
                    mode: Some("global".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        ];

        let mut machine = WifiSceneMachine::with_debounce(
            WifiSceneSettings {
                enabled: true,
                rules,
                ..Default::default()
            },
            Duration::from_secs(3),
        );
        let t0 = Instant::now();
        let state = SceneCurrentState {
            is_connected: true,
            mode: "rule".into(),
            active_profile_id: Some("p-main".into()),
            selected_nodes: [("Proxy".into(), "HK-01".into())].into_iter().collect(),
        };

        // 1) Composite AND requires both gateway + DNS suffix; gateway alone does not match.
        let partial_corp = NetworkContext {
            ipv4_gateways: vec!["10.20.0.1".into()],
            dns_suffixes: vec!["home.lan".into()],
            network_kind: SceneNetworkKind::Wired,
            ..Default::default()
        };
        assert_eq!(
            machine.observe_context(partial_corp.clone(), PermissionState::Granted, t0, &state),
            WifiSceneEffect::None
        );
        assert_eq!(
            machine.observe_context(
                partial_corp,
                PermissionState::Granted,
                t0 + Duration::from_secs(4),
                &state
            ),
            WifiSceneEffect::None
        );

        // 2) Both gateway + subdomain DNS suffix match after 3s debounce.
        let full_corp = NetworkContext {
            ipv4_gateways: vec!["10.20.0.1".into()],
            dns_suffixes: vec!["ad.corp.example.com".into()],
            network_kind: SceneNetworkKind::Wired,
            ..Default::default()
        };
        assert_eq!(
            machine.observe_context(
                full_corp.clone(),
                PermissionState::Granted,
                t0 + Duration::from_secs(5),
                &state
            ),
            WifiSceneEffect::None
        );
        let eff = machine.observe_context(
            full_corp,
            PermissionState::Granted,
            t0 + Duration::from_secs(8),
            &state,
        );
        assert!(matches!(
            eff,
            WifiSceneEffect::ApplyScene {
                profile_id: Some(ref p),
                mode: Some(ref m),
                ..
            } if p == "p-corp" && m == "direct"
        ));
        assert_eq!(machine.status().active_rule_id.as_deref(), Some("corp-combo"));
        assert_eq!(
            machine.status().network_context.ipv4_gateways,
            vec!["10.20.0.1"]
        );

        // 3) InterfaceName Exact rejects substring "Tailscale0" but matches "tailscale".
        let mut instant_machine = WifiSceneMachine::with_debounce(
            machine.settings().clone(),
            Duration::ZERO,
        );
        let near_vpn = NetworkContext {
            interface_names: vec!["Tailscale0".into()],
            ..Default::default()
        };
        assert_eq!(
            instant_machine.observe_context(near_vpn, PermissionState::Granted, t0, &state),
            WifiSceneEffect::None
        );
        let exact_vpn = NetworkContext {
            interface_names: vec!["tailscale".into()],
            ..Default::default()
        };
        let eff_vpn = instant_machine.observe_context(
            exact_vpn,
            PermissionState::Granted,
            t0 + Duration::from_secs(1),
            &state,
        );
        assert!(matches!(eff_vpn, WifiSceneEffect::ApplyScene { .. }));
        assert_eq!(instant_machine.status().active_rule_id.as_deref(), Some("vpn-exact"));

        // 4) LocalCidr matches local IP inside 172.16.40.0/24.
        let lab_ctx = NetworkContext {
            local_ips: vec!["172.16.40.88".into()],
            ..Default::default()
        };
        let after_vpn = SceneCurrentState {
            selected_nodes: [("Proxy".into(), "JP-01".into())].into_iter().collect(),
            ..state.clone()
        };
        let eff_lab = instant_machine.observe_context(
            lab_ctx,
            PermissionState::Granted,
            t0 + Duration::from_secs(2),
            &after_vpn,
        );
        assert!(matches!(eff_lab, WifiSceneEffect::ApplyScene { mode: Some(ref m), .. } if m == "direct"));
        assert_eq!(instant_machine.status().active_rule_id.as_deref(), Some("cidr-lab"));

        // 5) WindowsNetworkCategory matches Public and restores when leaving.
        let pub_ctx = NetworkContext {
            windows_network_category: Some(WindowsNetworkCategory::Public),
            windows_network_categories: vec![WindowsNetworkCategory::Public],
            ..Default::default()
        };
        let eff_pub = instant_machine.observe_context(
            pub_ctx,
            PermissionState::Granted,
            t0 + Duration::from_secs(3),
            &state,
        );
        assert!(matches!(eff_pub, WifiSceneEffect::SwitchMode { ref mode, .. } if mode == "global"));
        assert_eq!(instant_machine.status().active_rule_id.as_deref(), Some("win-public"));

        let priv_ctx = NetworkContext {
            windows_network_category: Some(WindowsNetworkCategory::Private),
            windows_network_categories: vec![WindowsNetworkCategory::Private],
            ..Default::default()
        };
        let after_pub = SceneCurrentState { mode: "global".into(), ..state.clone() };
        let eff_restore = instant_machine.observe_context(
            priv_ctx,
            PermissionState::Granted,
            t0 + Duration::from_secs(4),
            &after_pub,
        );
        assert!(matches!(eff_restore, WifiSceneEffect::SwitchMode { ref mode, .. } if mode == "rule"));
        assert!(!instant_machine.status().active);

        // 6) Platform capability gating hides WindowsNetworkCategory on non-Windows desktop.
        let win_caps = WifiSceneCapabilities::for_platform_os("desktop", true);
        let unix_caps = WifiSceneCapabilities::for_platform_os("desktop", false);
        assert!(win_caps.conditions.contains(&SceneConditionKind::WindowsNetworkCategory));
        assert!(!unix_caps.conditions.contains(&SceneConditionKind::WindowsNetworkCategory));
        assert!(unix_caps.conditions.contains(&SceneConditionKind::Ipv4Gateway));
        assert!(unix_caps.conditions.contains(&SceneConditionKind::LocalCidr));
        assert!(unix_caps.conditions.contains(&SceneConditionKind::InterfaceName));
        assert!(unix_caps.conditions.contains(&SceneConditionKind::DnsSuffix));
    }

    #[test]
    fn unix_network_context_parsers_extract_gateways_cidrs_interfaces_and_dns_suffixes() {
        let (gws, devs) = parse_ip_route_default_output(
            "default via 192.168.50.1 dev wlan0 proto dhcp metric 600\n",
        );
        assert_eq!(gws, vec!["192.168.50.1"]);
        assert_eq!(devs, vec!["wlan0"]);

        let (ifaces, ips, cidrs) = parse_ip_addr_output(
            "2: eth0    inet 10.0.1.42/24 brd 10.0.1.255 scope global eth0\n3: tailscale0    inet 100.64.1.2/32 scope global tailscale0\n",
        );
        assert_eq!(ifaces, vec!["eth0", "tailscale0"]);
        assert_eq!(ips, vec!["10.0.1.42", "100.64.1.2"]);
        assert_eq!(cidrs, vec!["10.0.1.0/24", "100.64.1.2/32"]);

        let suffixes = parse_resolv_conf_suffixes(
            "# Generated by NetworkManager\nsearch corp.example.com home.lan\ndomain lab.local\n",
        );
        assert_eq!(suffixes, vec!["corp.example.com", "home.lan", "lab.local"]);
    }

    #[test]
    fn macos_network_context_parsers_extract_gateways_cidrs_interfaces_and_dns_suffixes() {
        let route_out = "\
   route to: default
destination: default
       mask: default
    gateway: 192.168.10.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
";
        let (gws, devs) = parse_macos_route_default_output(route_out);
        assert_eq!(gws, vec!["192.168.10.1"]);
        assert_eq!(devs, vec!["en0"]);

        let netstat_out = "\
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            10.20.0.1          UGScg                 en0
127                127.0.0.1          UCS                   lo0
";
        let (ns_gws, ns_devs) = parse_macos_netstat_default_output(netstat_out);
        assert_eq!(ns_gws, vec!["10.20.0.1"]);
        assert_eq!(ns_devs, vec!["en0"]);

        let ifconfig_out = "\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.10.42 netmask 0xffffff00 broadcast 192.168.10.255
\tstatus: active
en1: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 172.16.0.5 netmask 0xffff0000
\tstatus: inactive
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
\tinet 100.64.0.12 --> 100.64.0.12 netmask 0xffc00000
";
        let (ifaces, ips, cidrs) = parse_macos_ifconfig_output(ifconfig_out);
        assert_eq!(ifaces, vec!["en0", "utun4"]);
        assert_eq!(ips, vec!["192.168.10.42", "100.64.0.12"]);
        assert_eq!(cidrs, vec!["192.168.10.0/24", "100.64.0.0/10"]);

        let scutil_out = "\
resolver #1
  search domain[0] : corp.example.com
  search domain[1] : tailnet.ts.net
  nameserver[0] : 192.168.10.1
";
        let sc_suffixes = parse_macos_scutil_dns_suffixes(scutil_out);
        assert_eq!(sc_suffixes, vec!["corp.example.com", "tailnet.ts.net"]);
    }

    #[test]
    fn ssid_permission_denied_with_non_ssid_signals_blocks_false_departure_and_default_fallback() {
        let t0 = Instant::now();
        let state = SceneCurrentState::simple(true, "rule");
        let settings = WifiSceneSettings {
            enabled: true,
            trusted_ssids: vec![],
            action: WifiSceneAction::Direct,
            rules_explicit: true,
            rules: vec![
                SceneRule {
                    id: "home-wifi".into(),
                    name: "Home Wi-Fi".into(),
                    enabled: true,
                    condition: SceneConditionKind::WifiSsid,
                    ssids: vec!["HomeWiFi".into()],
                    actions: SceneRuleActions {
                        mode: Some("direct".into()),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                SceneRule {
                    id: "fallback-disconnect".into(),
                    name: "Untrusted Fallback".into(),
                    enabled: true,
                    condition: SceneConditionKind::DefaultFallback,
                    actions: SceneRuleActions {
                        disconnect: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ],
        };

        // Case 1: Fresh start on macOS 14+ with Location Services Denied while associated to Wi-Fi,
        // carrying non-SSID signals (dns_suffixes + ipv4_gateways). Must NOT fire DefaultFallback!
        let mut fresh = WifiSceneMachine::with_debounce(settings.clone(), Duration::ZERO);
        let denied_wifi_ctx = NetworkContext {
            network_kind: SceneNetworkKind::Wifi,
            ssid: None,
            ipv4_gateways: vec!["192.168.1.1".into()],
            dns_suffixes: vec!["home.lan".into()],
            interface_names: vec!["en0".into()],
            ..Default::default()
        };
        let eff_fresh = fresh.observe_context(
            denied_wifi_ctx.clone(),
            PermissionState::Denied,
            t0,
            &state,
        );
        assert_eq!(eff_fresh, WifiSceneEffect::None);
        assert!(!fresh.status().active);

        // Case 2: Windows Restricted WLAN (network_kind reports Wired) with enabled WifiSsid rule
        // and non-SSID signals must also NOT fire DefaultFallback.
        let restricted_win_ctx = NetworkContext {
            network_kind: SceneNetworkKind::Wired,
            ssid: None,
            ipv4_gateways: vec!["192.168.1.1".into()],
            interface_names: vec!["Wi-Fi".into()],
            ..Default::default()
        };
        let eff_restricted = fresh.observe_context(
            restricted_win_ctx,
            PermissionState::Restricted,
            t0 + Duration::from_secs(1),
            &state,
        );
        assert_eq!(eff_restricted, WifiSceneEffect::None);

        // Case 3: Already engaged on HomeWiFi (permission Granted), then permission is revoked to
        // Denied while dns_suffixes/ipv4_gateways remain present -> must NOT depart or trigger fallback!
        let mut active = WifiSceneMachine::with_debounce(settings, Duration::ZERO);
        let granted_home = NetworkContext {
            network_kind: SceneNetworkKind::Wifi,
            ssid: Some("HomeWiFi".into()),
            ipv4_gateways: vec!["192.168.1.1".into()],
            dns_suffixes: vec!["home.lan".into()],
            ..Default::default()
        };
        let eff_enter = active.observe_context(granted_home, PermissionState::Granted, t0, &state);
        assert!(matches!(eff_enter, WifiSceneEffect::SwitchMode { ref mode, .. } if mode == "direct"));
        assert_eq!(active.status().active_rule_id.as_deref(), Some("home-wifi"));

        let after_direct = SceneCurrentState::simple(true, "direct");
        let eff_denied = active.observe_context(
            denied_wifi_ctx,
            PermissionState::Denied,
            t0 + Duration::from_secs(2),
            &after_direct,
        );
        assert_eq!(eff_denied, WifiSceneEffect::None);
        assert_eq!(active.status().active_rule_id.as_deref(), Some("home-wifi"));

        // Case 4: Explicit pure non-SSID rule CAN still engage when no higher-priority WifiSsid rule is engaged.
        let mut with_explicit_gw = WifiSceneMachine::with_debounce(
            WifiSceneSettings {
                enabled: true,
                trusted_ssids: vec![],
                action: WifiSceneAction::Direct,
                rules_explicit: true,
                rules: vec![
                    SceneRule {
                        id: "home-wifi".into(),
                        name: "Home Wi-Fi".into(),
                        enabled: true,
                        condition: SceneConditionKind::WifiSsid,
                        ssids: vec!["HomeWiFi".into()],
                        actions: SceneRuleActions {
                            mode: Some("direct".into()),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    SceneRule {
                        id: "office-gw".into(),
                        name: "Office Gateway".into(),
                        enabled: true,
                        condition: SceneConditionKind::Ipv4Gateway,
                        values: vec!["10.88.0.1".into()],
                        actions: SceneRuleActions {
                            mode: Some("global".into()),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                ],
            },
            Duration::ZERO,
        );
        let eff_gw = with_explicit_gw.observe_context(
            NetworkContext {
                network_kind: SceneNetworkKind::Wifi,
                ssid: None,
                ipv4_gateways: vec!["10.88.0.1".into()],
                ..Default::default()
            },
            PermissionState::Denied,
            t0,
            &state,
        );
        assert!(matches!(eff_gw, WifiSceneEffect::SwitchMode { ref mode, .. } if mode == "global"));
        assert_eq!(with_explicit_gw.status().active_rule_id.as_deref(), Some("office-gw"));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_live_network_context_probe_runs_safely_via_iphlpapi_and_nlm() {
        let ctx = probe_network_context();
        // Read-only live FFI/COM smoke check: must not crash and must return normalized data.
        assert_eq!(ctx, ctx.clone().normalized());
    }
}
