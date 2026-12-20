//! Tray (Windows notification area / macOS menu bar) menu model.
//!
//! The menu is described as plain data from a profile snapshot so its shape can
//! be tested without a running Tauri app; `lib.rs` turns the entries into native
//! menu items and routes clicks back through [`parse`].

use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

use crate::i18n::{self, Key, Locale};
use crate::profile::ProfileSnapshot;

/// Separates the parts of a structured menu id. Group, node and profile names
/// come from user configs and may contain `:` or spaces, never this control char.
const SEP: char = '\u{1f}';

/// Manual groups and nodes listed in the tray before the rest is left to the window.
pub const MAX_GROUPS: usize = 12;
pub const MAX_NODES: usize = 40;

/// Four-state desktop tray visual state (R3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrayVisualState {
    Disconnected,
    ConnectedBare,
    SystemProxy,
    Tun,
}

impl TrayVisualState {
    pub fn from_snapshot(snapshot: &ProfileSnapshot) -> Self {
        if !snapshot.connected {
            Self::Disconnected
        } else if snapshot.tun || snapshot.vpn || snapshot.packet_tunnel {
            Self::Tun
        } else if snapshot.system_proxy {
            Self::SystemProxy
        } else {
            Self::ConnectedBare
        }
    }

    /// macOS menu bar icons are monochrome templates in every state, so they
    /// follow the light/dark menu bar and the highlighted (menu open) state like
    /// system items. The state is carried by the glyph's shape, not by color.
    pub fn as_template_on_macos(self) -> bool {
        true
    }

    /// RGBA badge color drawn in the bottom-right corner for connected states.
    pub fn badge_rgba(self) -> Option<[u8; 4]> {
        match self {
            Self::Disconnected => None,
            // Kernel running without system takeover: clear blue dot.
            Self::ConnectedBare => Some([59, 130, 246, 255]),
            // System proxy active: emerald green dot.
            Self::SystemProxy => Some([16, 185, 129, 255]),
            // TUN / Packet Tunnel active: violet dot.
            Self::Tun => Some([139, 92, 246, 255]),
        }
    }
}

/// Pre-rendered RGBA tray icon cached once per visual state to avoid per-refresh
/// PNG decoding or pixel allocations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedTrayIcon {
    pub rgba: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub as_template: bool,
}

struct TrayIconSet {
    disconnected: CachedTrayIcon,
    connected_bare: CachedTrayIcon,
    system_proxy: CachedTrayIcon,
    tun: CachedTrayIcon,
}

impl TrayIconSet {
    fn get(&self, state: TrayVisualState) -> &CachedTrayIcon {
        match state {
            TrayVisualState::Disconnected => &self.disconnected,
            TrayVisualState::ConnectedBare => &self.connected_bare,
            TrayVisualState::SystemProxy => &self.system_proxy,
            TrayVisualState::Tun => &self.tun,
        }
    }
}

/// Renders one visual state variant from a decoded RGBA base icon without extra
/// image-processing crates.
pub fn render_tray_rgba(
    base_rgba: &[u8],
    width: u32,
    height: u32,
    state: TrayVisualState,
    is_template_base: bool,
) -> Vec<u8> {
    let expected = (width as usize).saturating_mul(height as usize).saturating_mul(4);
    let mut out = base_rgba.to_vec();
    if width == 0 || height == 0 || out.len() < expected {
        return out;
    }

    if is_template_base {
        render_template_state(&mut out[..expected], width, height, state);
        return out;
    }

    if state == TrayVisualState::Disconnected {
        // Softly desaturate and dim the colored desktop icon so disconnected
        // stands out immediately from active states.
        for px in out[..expected].chunks_exact_mut(4) {
            let a = px[3];
            if a == 0 {
                continue;
            }
            let luma = (0.299 * f32::from(px[0])
                + 0.587 * f32::from(px[1])
                + 0.114 * f32::from(px[2]))
            .round()
            .clamp(0.0, 255.0) as u8;
            px[0] = ((u16::from(px[0]) + u16::from(luma) * 3) / 4) as u8;
            px[1] = ((u16::from(px[1]) + u16::from(luma) * 3) / 4) as u8;
            px[2] = ((u16::from(px[2]) + u16::from(luma) * 3) / 4) as u8;
            px[3] = ((u16::from(a) * 190) / 255) as u8;
        }
        return out;
    }

    let Some(badge) = state.badge_rgba() else {
        return out;
    };

    let min_dim = width.min(height) as f32;
    let radius = (min_dim * 0.22).max(3.0);
    let ring_radius = radius + (min_dim * 0.055).max(1.25);
    let cx = (width as f32) - ring_radius - 0.5;
    let cy = (height as f32) - ring_radius - 0.5;
    let ring_color = [255u8, 255u8, 255u8, 235u8];

    let blend = |dst: &mut [u8], src: [u8; 4], coverage: f32| {
        let sa = (f32::from(src[3]) / 255.0) * coverage.clamp(0.0, 1.0);
        if sa <= 0.0 {
            return;
        }
        let da = f32::from(dst[3]) / 255.0;
        let out_a = sa + da * (1.0 - sa);
        if out_a <= 0.0 {
            return;
        }
        for c in 0..3 {
            let sc = f32::from(src[c]) / 255.0;
            let dc = f32::from(dst[c]) / 255.0;
            let oc = (sc * sa + dc * da * (1.0 - sa)) / out_a;
            dst[c] = (oc * 255.0).round().clamp(0.0, 255.0) as u8;
        }
        dst[3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
    };

    for y in 0..height {
        for x in 0..width {
            let dx = (x as f32 + 0.5) - cx;
            let dy = (y as f32 + 0.5) - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            if dist > ring_radius + 1.0 {
                continue;
            }
            let idx = ((y as usize) * (width as usize) + (x as usize)) * 4;
            let px = &mut out[idx..idx + 4];
            if dist <= ring_radius + 0.75 {
                let ring_cov = (ring_radius + 0.75 - dist).clamp(0.0, 1.0);
                blend(px, ring_color, ring_cov);
            }
            if dist <= radius + 0.75 {
                let dot_cov = (radius + 0.75 - dist).clamp(0.0, 1.0);
                blend(px, badge, dot_cov);
            }
        }
    }

    out
}

/// macOS template variants: disconnected dims the glyph; connected states cut a
/// clear gap into the bottom-right corner and draw a badge in it. A hollow ring
/// means the kernel runs without taking over traffic, a solid dot means the
/// system proxy is on, and a dot inside a ring means TUN / Packet Tunnel.
fn render_template_state(out: &mut [u8], width: u32, height: u32, state: TrayVisualState) {
    if state == TrayVisualState::Disconnected {
        for px in out.chunks_exact_mut(4) {
            px[3] = ((u16::from(px[3]) * 115) / 255) as u8;
        }
        return;
    }
    let min_dim = width.min(height) as f32;
    let radius = (min_dim * 0.13).max(2.5);
    let gap = radius + (min_dim * 0.055).max(1.5);
    let cx = width as f32 - radius - (min_dim * 0.045).max(1.0);
    let cy = height as f32 - radius - (min_dim * 0.065).max(1.5);
    let coverage = |distance: f32, edge: f32| (edge + 0.5 - distance).clamp(0.0, 1.0);
    for y in 0..height {
        for x in 0..width {
            let dx = x as f32 + 0.5 - cx;
            let dy = y as f32 + 0.5 - cy;
            let distance = (dx * dx + dy * dy).sqrt();
            if distance > gap + 1.0 {
                continue;
            }
            let index = ((y * width + x) * 4) as usize;
            let px = &mut out[index..index + 4];
            // Clear the glyph around the badge so the two never touch.
            let keep = 1.0 - coverage(distance, gap);
            let mut alpha = f32::from(px[3]) / 255.0 * keep;
            let stroke = (min_dim * 0.052).max(1.3);
            let badge = match state {
                TrayVisualState::ConnectedBare => {
                    coverage(distance, radius) * (1.0 - coverage(distance, radius - stroke))
                }
                TrayVisualState::SystemProxy => coverage(distance, radius),
                _ => {
                    let tun_stroke = (min_dim * 0.042).max(1.1);
                    let ring = coverage(distance, radius) * (1.0 - coverage(distance, radius - tun_stroke));
                    ring.max(coverage(distance, (radius - tun_stroke * 1.9).max(0.9)))
                }
            };
            alpha = alpha.max(badge);
            px[0] = 0;
            px[1] = 0;
            px[2] = 0;
            px[3] = (alpha * 255.0).round().clamp(0.0, 255.0) as u8;
        }
    }
}

fn build_tray_icon_set() -> Option<TrayIconSet> {
    let is_macos = cfg!(target_os = "macos");
    let png_bytes: &[u8] = if is_macos {
        include_bytes!("../icons/tray-template.png")
    } else {
        include_bytes!("../icons/32x32.png")
    };
    let decoded = tauri::image::Image::from_bytes(png_bytes).ok()?;
    let width = decoded.width();
    let height = decoded.height();
    let base = decoded.rgba();
    let make = |state: TrayVisualState| CachedTrayIcon {
        rgba: render_tray_rgba(base, width, height, state, is_macos),
        width,
        height,
        as_template: is_macos && state.as_template_on_macos(),
    };
    Some(TrayIconSet {
        disconnected: make(TrayVisualState::Disconnected),
        connected_bare: make(TrayVisualState::ConnectedBare),
        system_proxy: make(TrayVisualState::SystemProxy),
        tun: make(TrayVisualState::Tun),
    })
}

/// Returns the cached RGBA icon metadata for `state`, generating all 4 states at
/// most once per process.
pub fn cached_tray_icon(state: TrayVisualState) -> Option<&'static CachedTrayIcon> {
    static CACHE: OnceLock<Option<TrayIconSet>> = OnceLock::new();
    CACHE.get_or_init(build_tray_icon_set).as_ref().map(|set| set.get(state))
}

/// Returns a borrowed `tauri::image::Image<'static>` for `state` backed by the
/// once-generated RGBA cache (zero per-call allocation).
pub fn tray_icon_for_state(state: TrayVisualState) -> Option<tauri::image::Image<'static>> {
    let cached = cached_tray_icon(state)?;
    Some(tauri::image::Image::new(
        &cached.rgba,
        cached.width,
        cached.height,
    ))
}

/// Formats a byte-per-second rate into a fixed-cap <=4-char menu bar token
/// (`0B`..`999B`, `1.0K`..`999K`, `1.0M`..`999M`, `1.0G`..`999G`, `1.0T`..`999T`).
pub fn format_speed_compact(bytes_per_sec: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;

    if bytes_per_sec < 1000 {
        return format!("{bytes_per_sec}B");
    }

    let format_unit = |val: f64, unit: char| -> Option<String> {
        if val >= 999.5 {
            None
        } else if val >= 9.95 {
            Some(format!("{}{unit}", val.round() as u64))
        } else {
            Some(format!("{val:.1}{unit}"))
        }
    };

    let bytes = bytes_per_sec as f64;
    if let Some(s) = format_unit(bytes / KB, 'K') {
        return s;
    }
    if let Some(s) = format_unit(bytes / MB, 'M') {
        return s;
    }
    if let Some(s) = format_unit(bytes / GB, 'G') {
        return s;
    }
    let tb = bytes / TB;
    if tb >= 9.95 {
        format!("{}T", (tb.round() as u64).min(999))
    } else {
        format!("{tb:.1}T")
    }
}

/// One menu bar rate with its unit: `0 B/s`, `86 KB/s`, `1.2 MB/s`.
pub fn format_tray_rate(bytes_per_sec: u64) -> String {
    let compact = format_speed_compact(bytes_per_sec);
    let unit = compact.chars().last().unwrap_or('B');
    let number = &compact[..compact.len() - unit.len_utf8()];
    match unit {
        'B' => format!("{number} B/s"),
        prefix => format!("{number} {prefix}B/s"),
    }
}

/// Two stacked menu bar lines, upload over download, each a right-aligned rate
/// followed by its arrow so units and arrows stay in fixed columns.
pub fn format_tray_speed(upload_bps: u64, download_bps: u64) -> String {
    format!(
        "{} ↑\n{} ↓",
        format_tray_rate(upload_bps),
        format_tray_rate(download_bps)
    )
}

/// Builds a shell snippet exporting the active local proxy endpoint for terminal sessions.
pub fn proxy_env_command(host: &str, port: u16, windows: bool) -> String {
    let raw_host = if host.trim().is_empty() { "127.0.0.1" } else { host.trim() };
    let host = if raw_host.contains(':') && !raw_host.starts_with('[') {
        format!("[{raw_host}]")
    } else {
        raw_host.to_string()
    };
    if windows {
        format!(
            "$env:HTTP_PROXY=\"http://{host}:{port}\"; $env:HTTPS_PROXY=\"http://{host}:{port}\"; $env:ALL_PROXY=\"socks5://{host}:{port}\""
        )
    } else {
        format!(
            "export http_proxy=http://{host}:{port} https_proxy=http://{host}:{port} all_proxy=socks5://{host}:{port}"
        )
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum TrayEntry {
    /// Disabled informational line.
    Label(String),
    Action { id: String, text: String, enabled: bool },
    Check { id: String, text: String, checked: bool, enabled: bool },
    Submenu { text: String, enabled: bool, items: Vec<TrayEntry> },
    Separator,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TrayCommand {
    Show,
    /// Show the window and open a page (or the add-profile dialog).
    Navigate(String),
    ToggleConnection,
    SystemProxy,
    Tun,
    Mode(String),
    Profile(String),
    Node { group: String, node: String },
    UnfixGroup(String),
    TestGroup(String),
    SelectFastest(String),
    TestAll,
    RefreshAllProfiles,
    CopyProxyEnv,
    Quit,
}

fn action(id: impl Into<String>, text: impl Into<String>, enabled: bool) -> TrayEntry {
    TrayEntry::Action { id: id.into(), text: text.into(), enabled }
}

fn check(id: impl Into<String>, text: impl Into<String>, checked: bool, enabled: bool) -> TrayEntry {
    TrayEntry::Check { id: id.into(), text: text.into(), checked, enabled }
}

pub fn mode_label(mode: &str, locale: Locale) -> Option<&'static str> {
    match mode {
        "rule" => Some(i18n::tr_at(locale, Key::TrayModeRule)),
        "global" => Some(i18n::tr_at(locale, Key::TrayModeGlobal)),
        "direct" => Some(i18n::tr_at(locale, Key::TrayModeDirect)),
        _ => None,
    }
}

fn current_profile(snapshot: &ProfileSnapshot) -> Option<&str> {
    if snapshot.custom_profile_active { return Some(crate::custom_nodes::CUSTOM_PROFILE_NAME); }
    snapshot.profiles.iter().find(|profile| profile.current).map(|profile| profile.name.as_str())
}

fn message(locale: Locale, key: Key, args: &[(&str, &str)]) -> String {
    i18n::tr_args_at(locale, key, args)
}

/// One line that answers "is Billow on, with what?".
pub fn status_line(snapshot: &ProfileSnapshot, locale: Locale) -> String {
    if snapshot.profiles.is_empty() && snapshot.active_id.is_none() && !snapshot.connected {
        return i18n::tr_at(locale, Key::TrayEmpty).to_string();
    }
    let profile = current_profile(snapshot).unwrap_or(i18n::tr_at(locale, Key::TrayNoProfile));
    let key = if snapshot.connected { Key::TrayConnected } else { Key::TrayDisconnected };
    message(locale, key, &[("profile", profile)])
}

fn takeover_label(snapshot: &ProfileSnapshot, locale: Locale) -> &'static str {
    let has_tun = snapshot.tun || snapshot.vpn || snapshot.packet_tunnel;
    match (snapshot.system_proxy, has_tun, locale) {
        (true, true, Locale::ZhCn) => "系统代理 + TUN",
        (true, true, Locale::En) => "System proxy + TUN",
        (false, true, Locale::ZhCn) => "TUN",
        (false, true, Locale::En) => "TUN",
        (true, false, Locale::ZhCn) => "系统代理",
        (true, false, Locale::En) => "System proxy",
        (false, false, Locale::ZhCn) => "未接管",
        (false, false, Locale::En) => "No takeover",
    }
}

/// Hover text: state, profile, takeover mode and outbound mode, kept short for the Windows 127-char limit.
pub fn tooltip(snapshot: &ProfileSnapshot, locale: Locale) -> String {
    let mut parts = vec!["Billow".to_string()];
    parts.push(
        if snapshot.connected {
            i18n::tr_at(locale, Key::TrayStateConnected)
        } else {
            i18n::tr_at(locale, Key::TrayStateDisconnected)
        }
        .to_string(),
    );
    if let Some(profile) = current_profile(snapshot) {
        parts.push(profile.to_string());
    }
    if snapshot.connected {
        parts.push(takeover_label(snapshot, locale).to_string());
        if let Some(mode) = snapshot.mode.as_deref().and_then(|mode| mode_label(mode, locale)) {
            parts.push(message(locale, Key::TrayModeSuffix, &[("mode", mode)]));
        }
        // Which engine actually carries traffic, not just the selected one.
        if let Some(engine) = snapshot.running_engine.as_deref().and_then(engine_label) {
            parts.push(engine.to_string());
        }
    }
    let text = parts.join(" · ");
    text.chars().take(120).collect()
}

fn engine_label(id: &str) -> Option<&'static str> {
    match id {
        "mihomo" => Some("Mihomo"),
        "rust" => Some("Rust"),
        _ => None,
    }
}

fn delay_suffix(delay: Option<u64>, failed: bool, locale: Locale) -> String {
    if failed {
        i18n::tr_at(locale, Key::TrayTimeout).to_string()
    } else if let Some(ms) = delay {
        format!("  ·  {ms} ms")
    } else {
        String::new()
    }
}

fn has_usable_profile(snapshot: &ProfileSnapshot) -> bool {
    !snapshot.profiles.is_empty()
        || snapshot.custom_profile_active
        || snapshot.custom_nodes.nodes.iter().any(|node| node.enabled)
}

fn groups_menu(
    snapshot: &ProfileSnapshot,
    favorites: &BTreeMap<String, Vec<String>>,
    locale: Locale,
) -> Option<TrayEntry> {
    let selectable: Vec<_> = snapshot
        .node_catalog
        .iter()
        .filter(|group| {
            !group.hidden && (group.kind == "manual" || group.pinnable) && !group.nodes.is_empty()
        })
        .filter(|group| snapshot.mode.as_deref() == Some("global") || group.name != "GLOBAL")
        .collect();
    if selectable.is_empty() {
        return None;
    }
    let mut items: Vec<TrayEntry> = selectable
        .iter()
        .take(MAX_GROUPS)
        .map(|group| {
            let fav_set: HashSet<&str> = favorites
                .get(&group.name)
                .map(|list| list.iter().map(String::as_str).collect())
                .unwrap_or_default();
            let mut ordered: Vec<(&crate::nodes::NodeItemView, bool)> = group
                .nodes
                .iter()
                .map(|node| (node, fav_set.contains(node.name.as_str())))
                .collect();
            ordered.sort_by_key(|&(_, fav)| !fav);

            let mut nodes: Vec<TrayEntry> = Vec::with_capacity(ordered.len().min(MAX_NODES) + 6);
            nodes.push(action(
                format!("test-group{SEP}{}", group.name),
                quick_action_label("test-group", locale),
                snapshot.connected,
            ));
            nodes.push(action(
                format!("select-fastest{SEP}{}", group.name),
                quick_action_label("select-fastest", locale),
                snapshot.connected && !group.nodes.is_empty(),
            ));
            if group.pinnable && group.fixed.is_some() {
                nodes.push(action(
                    format!("unfix{SEP}{}", group.name),
                    i18n::tr_at(locale, Key::TrayUnfixGroup),
                    true,
                ));
            }
            nodes.push(TrayEntry::Separator);
            for (node, fav) in ordered.into_iter().take(MAX_NODES) {
                let prefix = if fav { "★ " } else { "" };
                nodes.push(check(
                    format!("node{SEP}{}{SEP}{}", group.name, node.name),
                    format!(
                        "{prefix}{}{}",
                        node.name,
                        delay_suffix(node.delay_ms, node.failed, locale)
                    ),
                    node.name == group.now,
                    true,
                ));
            }
            if group.nodes.len() > MAX_NODES {
                nodes.push(TrayEntry::Separator);
                nodes.push(action(
                    format!("nav{SEP}proxies"),
                    message(locale, Key::TrayMoreNodes, &[("count", &(group.nodes.len() - MAX_NODES).to_string())]),
                    true,
                ));
            }
            let now = if group.now.is_empty() { "—" } else { group.now.as_str() };
            TrayEntry::Submenu { text: format!("{}  ·  {now}", group.name), enabled: true, items: nodes }
        })
        .collect();
    if selectable.len() > MAX_GROUPS {
        items.push(TrayEntry::Separator);
        items.push(action(format!("nav{SEP}proxies"), i18n::tr_at(locale, Key::TrayAllGroups), true));
    }
    Some(TrayEntry::Submenu { text: i18n::tr_at(locale, Key::TrayGroups).to_string(), enabled: true, items })
}

fn profiles_menu(snapshot: &ProfileSnapshot, locale: Locale) -> Option<TrayEntry> {
    if snapshot.profiles.is_empty() && snapshot.active_id.is_none() && !snapshot.connected {
        return None;
    }
    let mut items: Vec<TrayEntry> = snapshot
        .profiles
        .iter()
        .map(|profile| check(format!("profile{SEP}{}", profile.id), profile.name.clone(), profile.current, true))
        .collect();
    items.push(TrayEntry::Separator);
    items.push(action(format!("nav{SEP}profiles"), i18n::tr_at(locale, Key::TrayManageProfiles), true));
    let text = match current_profile(snapshot) {
        Some(name) => format!("{}  ·  {name}", i18n::tr_at(locale, Key::TrayProfile)),
        None => i18n::tr_at(locale, Key::TrayProfile).to_string(),
    };
    Some(TrayEntry::Submenu { text, enabled: true, items })
}

fn quick_action_label(id: &str, locale: Locale) -> &'static str {
    match (id, locale) {
        ("test-all", Locale::ZhCn) => "全部测速",
        ("test-all", Locale::En) => "Test all delays",
        ("test-group", Locale::ZhCn) => "测速本组",
        ("test-group", Locale::En) => "Test group",
        ("select-fastest", Locale::ZhCn) => "选最快节点",
        ("select-fastest", Locale::En) => "Select fastest",
        ("refresh-profiles", Locale::ZhCn) => "更新全部订阅",
        ("refresh-profiles", Locale::En) => "Update all subscriptions",
        ("copy-proxy-env", Locale::ZhCn) => "复制终端代理命令",
        ("copy-proxy-env", Locale::En) => "Copy proxy env command",
        ("quick-pages", Locale::ZhCn) => "快捷页面",
        ("quick-pages", Locale::En) => "Quick pages",
        ("nav-connections", Locale::ZhCn) => "连接",
        ("nav-connections", Locale::En) => "Connections",
        ("nav-logs", Locale::ZhCn) => "日志",
        ("nav-logs", Locale::En) => "Logs",
        ("nav-rules", Locale::ZhCn) => "规则",
        ("nav-rules", Locale::En) => "Rules",
        ("nav-troubleshooting", Locale::ZhCn) => "排障",
        ("nav-troubleshooting", Locale::En) => "Troubleshooting",
        _ => "",
    }
}

fn quick_pages_menu(locale: Locale) -> TrayEntry {
    TrayEntry::Submenu {
        text: quick_action_label("quick-pages", locale).to_string(),
        enabled: true,
        items: vec![
            action(
                format!("nav{SEP}connections"),
                quick_action_label("nav-connections", locale),
                true,
            ),
            action(
                format!("nav{SEP}logs"),
                quick_action_label("nav-logs", locale),
                true,
            ),
            action(
                format!("nav{SEP}rules"),
                quick_action_label("nav-rules", locale),
                true,
            ),
            action(
                format!("nav{SEP}troubleshooting"),
                quick_action_label("nav-troubleshooting", locale),
                true,
            ),
        ],
    }
}

fn has_remote_subscription(snapshot: &ProfileSnapshot) -> bool {
    snapshot
        .profiles
        .iter()
        .any(|profile| profile.kind == "subscription")
}

/// The whole tray menu, top to bottom: state, the one primary action, quick
/// switches (mode, nodes, profile), quick utilities, traffic takeover, then window and quit.
#[allow(dead_code)]
pub fn model(snapshot: &ProfileSnapshot, locale: Locale) -> Vec<TrayEntry> {
    model_with_favorites(snapshot, &BTreeMap::new(), locale)
}

/// Same as [`model`], pinning persisted favorite nodes to the top of each proxy group submenu (R7).
pub fn model_with_favorites(
    snapshot: &ProfileSnapshot,
    favorites: &BTreeMap<String, Vec<String>>,
    locale: Locale,
) -> Vec<TrayEntry> {
    let mut entries = vec![
        TrayEntry::Label(status_line(snapshot, locale)),
        action("show", i18n::tr_at(locale, Key::TrayShow), true),
        TrayEntry::Separator,
    ];

    let empty_install =
        snapshot.profiles.is_empty() && snapshot.active_id.is_none() && !snapshot.connected;
    if empty_install {
        entries.push(action(format!("nav{SEP}add-profile"), i18n::tr_at(locale, Key::TrayAddProfile), true));
    } else {
        let label = if snapshot.connected { Key::TrayDisconnect } else { Key::TrayConnect };
        entries.push(action("connect", i18n::tr_at(locale, label), snapshot.connected || snapshot.active_id.is_some()));
    }
    entries.push(TrayEntry::Separator);

    if snapshot.active_id.is_some() {
        let mode = snapshot.mode.as_deref().unwrap_or("");
        let text = match mode_label(mode, locale) {
            Some(label) => format!("{}  ·  {label}", i18n::tr_at(locale, Key::TrayMode)),
            None => i18n::tr_at(locale, Key::TrayMode).to_string(),
        };
        entries.push(TrayEntry::Submenu {
            text,
            enabled: true,
            items: ["rule", "global", "direct"]
                .iter()
                .map(|id| check(format!("mode{SEP}{id}"), mode_label(id, locale).unwrap_or(id), mode == *id, true))
                .collect(),
        });
        if let Some(groups) = groups_menu(snapshot, favorites, locale) {
            entries.push(groups);
        }
    }
    if let Some(profiles) = profiles_menu(snapshot, locale) {
        entries.push(profiles);
    }
    if !empty_install {
        entries.push(TrayEntry::Separator);
        entries.push(action(
            "test-all",
            quick_action_label("test-all", locale),
            snapshot.connected,
        ));
        entries.push(action(
            "refresh-profiles",
            quick_action_label("refresh-profiles", locale),
            has_remote_subscription(snapshot),
        ));
        entries.push(action(
            "copy-proxy-env",
            quick_action_label("copy-proxy-env", locale),
            snapshot.connected,
        ));
    }
    if !snapshot.packet_tunnel && has_usable_profile(snapshot) {
        entries.push(TrayEntry::Separator);
        entries.push(check("proxy", i18n::tr_at(locale, Key::TraySystemProxy), snapshot.system_proxy, true));
        entries.push(check("tun", i18n::tr_at(locale, Key::TrayTun), snapshot.tun, true));
    }

    entries.push(TrayEntry::Separator);
    entries.push(quick_pages_menu(locale));
    entries.push(action(format!("nav{SEP}settings"), i18n::tr_at(locale, Key::TraySettings), true));
    entries.push(action("quit", i18n::tr_at(locale, Key::TrayQuit), true));
    entries
}

pub fn parse(id: &str) -> Option<TrayCommand> {
    match id {
        "show" => return Some(TrayCommand::Show),
        "quit" => return Some(TrayCommand::Quit),
        "connect" => return Some(TrayCommand::ToggleConnection),
        "proxy" => return Some(TrayCommand::SystemProxy),
        "tun" => return Some(TrayCommand::Tun),
        "test-all" => return Some(TrayCommand::TestAll),
        "refresh-profiles" => return Some(TrayCommand::RefreshAllProfiles),
        "copy-proxy-env" => return Some(TrayCommand::CopyProxyEnv),
        _ => {}
    }
    let mut parts = id.split(SEP);
    let kind = parts.next()?;
    let first = parts.next()?.to_string();
    match kind {
        "mode" if matches!(first.as_str(), "rule" | "global" | "direct") => Some(TrayCommand::Mode(first)),
        "profile" => Some(TrayCommand::Profile(first)),
        "nav" => Some(TrayCommand::Navigate(first)),
        "node" => Some(TrayCommand::Node { group: first, node: parts.next()?.to_string() }),
        "unfix" => Some(TrayCommand::UnfixGroup(first)),
        "test-group" if !first.is_empty() => Some(TrayCommand::TestGroup(first)),
        "select-fastest" if !first.is_empty() => Some(TrayCommand::SelectFastest(first)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nodes::{NodeGroupView, NodeItemView};
    use crate::profile::ProfileView;

    fn profile(id: &str, name: &str, current: bool) -> ProfileView {
        ProfileView { id: id.to_string(), name: name.to_string(), current, ..ProfileView::default() }
    }

    fn group(name: &str, kind: &str, now: &str, nodes: &[&str]) -> NodeGroupView {
        NodeGroupView {
            name: name.to_string(),
            kind: kind.to_string(),
            now: now.to_string(),
            nodes: nodes
                .iter()
                .map(|node| NodeItemView { name: node.to_string(), delay_ms: Some(120), ..NodeItemView::default() })
                .collect(),
            ..NodeGroupView::default()
        }
    }

    fn connected() -> ProfileSnapshot {
        ProfileSnapshot {
            profiles: vec![profile("a", "星河云", true), profile("b", "备用", false)],
            active_id: Some("a".to_string()),
            mode: Some("rule".to_string()),
            connected: true,
            system_proxy: true,
            node_catalog: vec![
                group("节点选择", "manual", "香港 01", &["香港 01", "日本 01"]),
                group("自动选择", "auto", "日本 01", &["香港 01", "日本 01"]),
                group("GLOBAL", "manual", "DIRECT", &["DIRECT"]),
            ],
            ..ProfileSnapshot::default()
        }
    }

    fn find<'a>(entries: &'a [TrayEntry], prefix: &str) -> Option<&'a TrayEntry> {
        entries.iter().find(|entry| match entry {
            TrayEntry::Submenu { text, .. } | TrayEntry::Label(text) => text.starts_with(prefix),
            TrayEntry::Action { text, .. } | TrayEntry::Check { text, .. } => text.starts_with(prefix),
            TrayEntry::Separator => false,
        })
    }

    #[test]
    fn empty_install_offers_add_profile_instead_of_a_dead_connect() {
        let entries = model(&ProfileSnapshot::default(), Locale::ZhCn);
        assert_eq!(entries[0], TrayEntry::Label("Billow · 还没有配置".to_string()));
        assert!(matches!(find(&entries, "添加配置"), Some(TrayEntry::Action { enabled: true, .. })));
        assert!(find(&entries, "连接").is_none());
        assert!(find(&entries, "系统代理").is_none());
        assert!(find(&entries, "出站模式").is_none());
        assert!(matches!(entries.last(), Some(TrayEntry::Action { id, .. }) if id == "quit"));
    }

    #[test]
    fn custom_only_tray_keeps_the_connection_action() {
        let mut snapshot = ProfileSnapshot { active_id: Some(crate::custom_nodes::CUSTOM_PROFILE_ID.into()),
            custom_profile_active: true, packet_tunnel: true, ..ProfileSnapshot::default() };
        for (connected, label) in [(false, "连接"), (true, "断开连接")] {
            snapshot.connected = connected;
            let entries = model(&snapshot, Locale::ZhCn);
            assert!(matches!(find(&entries, label), Some(TrayEntry::Action { id, enabled: true, .. }) if id == "connect"));
            assert!(status_line(&snapshot, Locale::ZhCn).contains(crate::custom_nodes::CUSTOM_PROFILE_NAME));
        }
    }

    #[test]
    fn mac_packet_tunnel_tray_keeps_disconnect_and_hides_sidecar_controls() {
        let entries = model(&ProfileSnapshot { packet_tunnel: true, ..connected() }, Locale::ZhCn);
        assert!(find(&entries, "断开连接").is_some());
        assert!(find(&entries, "系统代理").is_none());
        assert!(find(&entries, "TUN").is_none());
    }

    #[test]
    fn connected_menu_shows_state_mode_groups_and_profiles() {
        let snapshot = connected();
        let entries = model(&snapshot, Locale::ZhCn);
        assert_eq!(entries[0], TrayEntry::Label("● 已连接 · 星河云".to_string()));
        assert!(matches!(find(&entries, "断开连接"), Some(TrayEntry::Action { enabled: true, .. })));
        let Some(TrayEntry::Submenu { text, items, .. }) = find(&entries, "出站模式") else { panic!("mode menu") };
        assert_eq!(text, "出站模式  ·  规则");
        assert!(matches!(&items[0], TrayEntry::Check { checked: true, text, .. } if text == "规则"));

        // Only manual groups; GLOBAL hides outside global mode.
        let Some(TrayEntry::Submenu { items: groups, .. }) = find(&entries, "代理组") else { panic!("groups") };
        assert_eq!(groups.len(), 1);
        let TrayEntry::Submenu { text, items: nodes, .. } = &groups[0] else { panic!("group") };
        assert_eq!(text, "节点选择  ·  香港 01");
        assert!(matches!(&nodes[0], TrayEntry::Action { text, enabled: true, .. } if text == "测速本组"));
        assert!(matches!(&nodes[1], TrayEntry::Action { text, enabled: true, .. } if text == "选最快节点"));
        assert_eq!(nodes[2], TrayEntry::Separator);
        assert!(matches!(&nodes[3], TrayEntry::Check { checked: true, text, .. } if text == "香港 01  ·  120 ms"));

        let Some(TrayEntry::Submenu { text, items, .. }) = find(&entries, "配置") else { panic!("profiles") };
        assert_eq!(text, "配置  ·  星河云");
        assert!(matches!(&items[1], TrayEntry::Check { checked: false, text, .. } if text == "备用"));
        assert!(matches!(find(&entries, "系统代理"), Some(TrayEntry::Check { checked: true, .. })));
        assert_eq!(tooltip(&snapshot, Locale::ZhCn), "Billow · 已连接 · 星河云 · 系统代理 · 规则模式");
    }

    #[test]
    fn english_menu_translates_billow_text_but_not_user_names() {
        let snapshot = connected();
        let entries = model(&snapshot, Locale::En);
        // Profile and node names are user data: they stay exactly as configured.
        assert_eq!(entries[0], TrayEntry::Label("● Connected · 星河云".to_string()));
        assert!(matches!(find(&entries, "Disconnect"), Some(TrayEntry::Action { enabled: true, .. })));
        let Some(TrayEntry::Submenu { text, items, .. }) = find(&entries, "Mode") else { panic!("mode menu") };
        assert_eq!(text, "Mode  ·  Rule");
        assert!(matches!(&items[1], TrayEntry::Check { checked: false, text, .. } if text == "Global"));

        let Some(TrayEntry::Submenu { text, items: groups, .. }) = find(&entries, "Proxy groups") else { panic!("groups") };
        assert_eq!(text, "Proxy groups");
        let TrayEntry::Submenu { text: group_text, items: nodes, .. } = &groups[0] else { panic!("group") };
        assert_eq!(group_text, "节点选择  ·  香港 01");
        assert!(matches!(&nodes[0], TrayEntry::Action { text, enabled: true, .. } if text == "Test group"));
        assert!(matches!(&nodes[1], TrayEntry::Action { text, enabled: true, .. } if text == "Select fastest"));
        assert!(matches!(&nodes[3], TrayEntry::Check { text, .. } if text == "香港 01  ·  120 ms"));

        let Some(TrayEntry::Submenu { text, .. }) = find(&entries, "Profile") else { panic!("profiles") };
        assert_eq!(text, "Profile  ·  星河云");
        assert!(matches!(find(&entries, "System proxy"), Some(TrayEntry::Check { .. })));
        assert!(matches!(find(&entries, "TUN mode"), Some(TrayEntry::Check { .. })));
        assert!(matches!(find(&entries, "Settings"), Some(TrayEntry::Action { .. })));
        assert!(matches!(find(&entries, "Quit Billow"), Some(TrayEntry::Action { .. })));
        assert_eq!(tooltip(&snapshot, Locale::En), "Billow · Connected · 星河云 · System proxy · Rule mode");

        // No Chinese-only interface string is left in the English menu.
        let english = format!("{entries:?}");
        for word in ["已连接", "未连接", "代理组", "系统代理", "设置", "退出", "断开连接", "出站模式"] {
            assert!(!english.contains(word), "{word} should be translated");
        }
    }

    #[test]
    fn english_empty_install_offers_add_profile() {
        let entries = model(&ProfileSnapshot::default(), Locale::En);
        assert_eq!(entries[0], TrayEntry::Label("Billow · No profiles yet".to_string()));
        assert!(matches!(find(&entries, "Add profile"), Some(TrayEntry::Action { enabled: true, .. })));
        assert!(find(&entries, "Connect").is_none());
    }

    #[test]
    fn long_groups_point_to_the_window_instead_of_a_huge_menu() {
        let names: Vec<String> = (0..MAX_NODES + 5).map(|index| format!("节点 {index}")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut snapshot = connected();
        snapshot.node_catalog = vec![group("节点选择", "manual", "节点 0", &refs)];
        let entries = model(&snapshot, Locale::ZhCn);
        let Some(TrayEntry::Submenu { items: groups, .. }) = find(&entries, "代理组") else { panic!("groups") };
        let TrayEntry::Submenu { items: nodes, .. } = &groups[0] else { panic!("group") };
        // 2 group actions + separator + MAX_NODES nodes + separator + more-nodes action.
        assert_eq!(nodes.len(), MAX_NODES + 5);
        assert!(matches!(nodes.last(), Some(TrayEntry::Action { text, .. }) if text == "其余 5 个节点…"));
    }

    #[test]
    fn tray_omits_engine_submenu_but_keeps_running_engine_in_tooltip() {
        let mut snapshot = connected();
        snapshot.engine = "rust".to_string();
        snapshot.running_engine = Some("rust".to_string());
        let zh_entries = model(&snapshot, Locale::ZhCn);
        assert!(find(&zh_entries, "内核引擎").is_none());
        let en_entries = model(&snapshot, Locale::En);
        assert!(find(&en_entries, "Kernel engine").is_none());

        assert_eq!(parse(&format!("engine{SEP}mihomo")), None);
        assert_eq!(parse(&format!("engine{SEP}rust")), None);
        assert_eq!(parse(&format!("engine{SEP}bogus")), None);

        assert!(tooltip(&snapshot, Locale::ZhCn).contains("Rust"));
        assert!(tooltip(&snapshot, Locale::En).contains("Rust"));
        snapshot.running_engine = Some("mihomo".to_string());
        assert!(tooltip(&snapshot, Locale::ZhCn).contains("Mihomo"));
    }

    #[test]
    fn menu_ids_round_trip_names_with_separators_and_spaces() {
        let entries = model(&connected(), Locale::ZhCn);
        let Some(TrayEntry::Submenu { items: groups, .. }) = find(&entries, "代理组") else { panic!("groups") };
        let TrayEntry::Submenu { items: nodes, .. } = &groups[0] else { panic!("group") };
        let TrayEntry::Check { id, .. } = &nodes[4] else { panic!("node") };
        assert_eq!(
            parse(id),
            Some(TrayCommand::Node { group: "节点选择".to_string(), node: "日本 01".to_string() })
        );
        let TrayEntry::Action { id: test_id, .. } = &nodes[0] else { panic!("test-group") };
        let TrayEntry::Action { id: fastest_id, .. } = &nodes[1] else { panic!("select-fastest") };
        assert_eq!(parse(test_id), Some(TrayCommand::TestGroup("节点选择".to_string())));
        assert_eq!(parse(fastest_id), Some(TrayCommand::SelectFastest("节点选择".to_string())));
        assert_eq!(parse(&format!("test-group{SEP}")), None);
        assert_eq!(parse(&format!("select-fastest{SEP}")), None);
        assert_eq!(parse(&format!("mode{SEP}global")), Some(TrayCommand::Mode("global".to_string())));
        assert_eq!(parse(&format!("mode{SEP}bogus")), None);
        assert_eq!(parse(&format!("profile{SEP}a:b c")), Some(TrayCommand::Profile("a:b c".to_string())));
        assert_eq!(parse(&format!("nav{SEP}settings")), Some(TrayCommand::Navigate("settings".to_string())));
        assert_eq!(parse("connect"), Some(TrayCommand::ToggleConnection));
        assert_eq!(parse("status"), None);
    }

    #[test]
    fn visual_state_and_tooltip_reflect_all_four_takeover_states() {
        let disconnected = ProfileSnapshot::default();
        assert_eq!(TrayVisualState::from_snapshot(&disconnected), TrayVisualState::Disconnected);
        assert!(TrayVisualState::Disconnected.as_template_on_macos());
        assert_eq!(TrayVisualState::Disconnected.badge_rgba(), None);

        let bare = ProfileSnapshot {
            connected: true,
            system_proxy: false,
            tun: false,
            ..connected()
        };
        assert_eq!(TrayVisualState::from_snapshot(&bare), TrayVisualState::ConnectedBare);
        assert!(TrayVisualState::ConnectedBare.as_template_on_macos());
        assert!(tooltip(&bare, Locale::ZhCn).contains("未接管"));
        assert!(tooltip(&bare, Locale::En).contains("No takeover"));

        let sys_proxy = connected();
        assert_eq!(TrayVisualState::from_snapshot(&sys_proxy), TrayVisualState::SystemProxy);
        assert!(tooltip(&sys_proxy, Locale::ZhCn).contains("系统代理"));
        assert!(tooltip(&sys_proxy, Locale::En).contains("System proxy"));

        let tun_only = ProfileSnapshot {
            system_proxy: false,
            tun: true,
            ..connected()
        };
        assert_eq!(TrayVisualState::from_snapshot(&tun_only), TrayVisualState::Tun);
        assert!(tooltip(&tun_only, Locale::ZhCn).contains(" · TUN · "));
        assert!(tooltip(&tun_only, Locale::En).contains(" · TUN · "));

        let both = ProfileSnapshot {
            system_proxy: true,
            tun: true,
            ..connected()
        };
        assert_eq!(TrayVisualState::from_snapshot(&both), TrayVisualState::Tun);
        assert!(tooltip(&both, Locale::ZhCn).contains("系统代理 + TUN"));
        assert!(tooltip(&both, Locale::En).contains("System proxy + TUN"));
    }

    #[test]
    fn cached_tray_icons_render_distinct_rgba_buffers_and_reuse_cache() {
        let d1 = cached_tray_icon(TrayVisualState::Disconnected).expect("disconnected icon");
        let d2 = cached_tray_icon(TrayVisualState::Disconnected).expect("cached icon");
        assert!(std::ptr::eq(d1, d2), "tray icon set must be generated once and cached");

        let bare = cached_tray_icon(TrayVisualState::ConnectedBare).expect("bare icon");
        let proxy = cached_tray_icon(TrayVisualState::SystemProxy).expect("proxy icon");
        let tun = cached_tray_icon(TrayVisualState::Tun).expect("tun icon");
        for icon in [d1, bare, proxy, tun] {
            assert!(icon.width > 0 && icon.height > 0);
            assert_eq!(icon.rgba.len(), (icon.width * icon.height * 4) as usize);
        }
        assert_ne!(d1.rgba, bare.rgba);
        assert_ne!(bare.rgba, proxy.rgba);
        assert_ne!(proxy.rgba, tun.rgba);
        assert!(tray_icon_for_state(TrayVisualState::SystemProxy).is_some());

        // macOS templates stay monochrome: disconnected dims the glyph and each
        // connected state draws its own badge shape in black.
        let sample = vec![0u8, 0, 0, 255].repeat(32 * 32);
        let mac_disconnected = render_tray_rgba(&sample, 32, 32, TrayVisualState::Disconnected, true);
        assert!(mac_disconnected.chunks_exact(4).all(|px| px[3] < 255 && px[3] > 0));
        let shapes: Vec<Vec<u8>> = [TrayVisualState::ConnectedBare, TrayVisualState::SystemProxy, TrayVisualState::Tun]
            .into_iter()
            .map(|state| render_tray_rgba(&vec![0u8; 32 * 32 * 4], 32, 32, state, true))
            .collect();
        for shape in &shapes {
            assert!(shape.chunks_exact(4).all(|px| px[..3] == [0, 0, 0]), "template pixels stay black");
            assert!(shape.chunks_exact(4).any(|px| px[3] > 200), "badge is drawn");
        }
        assert_ne!(shapes[0], shapes[1]);
        assert_ne!(shapes[1], shapes[2]);
        let glyph = render_tray_rgba(&sample, 32, 32, TrayVisualState::SystemProxy, true);
        // Pixel sitting directly inside the cutout halo just left of the badge.
        let gap_pixel = ((32 - 6) * 32 + (32 - 11)) * 4 + 3;
        assert!(glyph[gap_pixel] < 255, "the glyph is cleared around the badge");
    }

    #[test]
    fn compact_tray_speed_and_proxy_env_commands_format_cleanly() {
        assert_eq!(format_speed_compact(0), "0B");
        assert_eq!(format_speed_compact(512), "512B");
        assert_eq!(format_speed_compact(999), "999B");
        assert_eq!(format_speed_compact(1000), "1.0K");
        assert_eq!(format_speed_compact(1024), "1.0K");
        assert_eq!(format_speed_compact(1536), "1.5K");
        assert_eq!(format_speed_compact(10_188), "9.9K");
        assert_eq!(format_speed_compact(10_189), "10K");
        assert_eq!(format_speed_compact(86 * 1024), "86K");
        assert_eq!(format_speed_compact(999 * 1024), "999K");
        assert_eq!(format_speed_compact(1023 * 1024), "1.0M");
        assert_eq!(format_speed_compact(1_258_291), "1.2M");
        assert_eq!(format_speed_compact(10 * 1024 * 1024), "10M");
        assert_eq!(format_speed_compact(120 * 1024 * 1024), "120M");
        assert_eq!(format_speed_compact(1000 * 1024 * 1024), "1.0G");
        assert_eq!(format_speed_compact(1_610_612_736), "1.5G");
        assert_eq!(format_speed_compact(12 * 1024 * 1024 * 1024), "12G");
        assert_eq!(format_speed_compact(u64::MAX), "999T");

        assert_eq!(format_tray_speed(0, 0), "0 B/s ↑\n0 B/s ↓");
        assert_eq!(format_tray_speed(86 * 1024, 1_258_291), "86 KB/s ↑\n1.2 MB/s ↓");
        assert_eq!(format_tray_speed(1023 * 1024, 999), "1.0 MB/s ↑\n999 B/s ↓");

        // Every rate fits the fixed two-line slot: at most "999 KB/s" per line.
        let samples = [
            0u64,
            1,
            999,
            1000,
            1024,
            10_188,
            10_189,
            86 * 1024,
            999 * 1024,
            1_023_488,
            1_258_291,
            10 * 1024 * 1024,
            999 * 1024 * 1024,
            1000 * 1024 * 1024,
            12 * 1024 * 1024 * 1024,
            u64::MAX,
        ];
        for &down in &samples {
            assert!(
                format_speed_compact(down).chars().count() <= 4,
                "token for {down} exceeded 4 chars: {}",
                format_speed_compact(down)
            );
            assert!(format_tray_rate(down).chars().count() <= 8, "{}", format_tray_rate(down));
            for &up in &samples {
                let text = format_tray_speed(up, down);
                assert_eq!(text.lines().count(), 2, "{text:?}");
            }
        }

        assert_eq!(
            proxy_env_command("127.0.0.1", 7890, false),
            "export http_proxy=http://127.0.0.1:7890 https_proxy=http://127.0.0.1:7890 all_proxy=socks5://127.0.0.1:7890"
        );
        assert_eq!(
            proxy_env_command("", 7890, true),
            "$env:HTTP_PROXY=\"http://127.0.0.1:7890\"; $env:HTTPS_PROXY=\"http://127.0.0.1:7890\"; $env:ALL_PROXY=\"socks5://127.0.0.1:7890\""
        );
        // Raw IPv6 literals are bracketed; already-bracketed literals are preserved.
        assert_eq!(
            proxy_env_command("::1", 7890, false),
            "export http_proxy=http://[::1]:7890 https_proxy=http://[::1]:7890 all_proxy=socks5://[::1]:7890"
        );
        assert_eq!(
            proxy_env_command("[::1]", 7890, true),
            "$env:HTTP_PROXY=\"http://[::1]:7890\"; $env:HTTPS_PROXY=\"http://[::1]:7890\"; $env:ALL_PROXY=\"socks5://[::1]:7890\""
        );
    }

    #[test]
    fn quick_actions_parse_and_follow_connection_and_subscription_state() {
        assert_eq!(parse("test-all"), Some(TrayCommand::TestAll));
        assert_eq!(parse("refresh-profiles"), Some(TrayCommand::RefreshAllProfiles));
        assert_eq!(parse("copy-proxy-env"), Some(TrayCommand::CopyProxyEnv));

        // Connected with local-only profiles: TestAll and CopyProxyEnv enabled, RefreshAllProfiles disabled.
        let mut local_connected = connected();
        local_connected.profiles[0].kind = "local".to_string();
        local_connected.profiles[1].kind = "local".to_string();
        let zh_entries = model(&local_connected, Locale::ZhCn);
        assert!(matches!(
            find(&zh_entries, "全部测速"),
            Some(TrayEntry::Action { id, enabled: true, .. }) if id == "test-all"
        ));
        assert!(matches!(
            find(&zh_entries, "更新全部订阅"),
            Some(TrayEntry::Action { id, enabled: false, .. }) if id == "refresh-profiles"
        ));
        assert!(matches!(
            find(&zh_entries, "复制终端代理命令"),
            Some(TrayEntry::Action { id, enabled: true, .. }) if id == "copy-proxy-env"
        ));

        // Disconnected with a remote subscription: RefreshAllProfiles enabled, TestAll & CopyProxyEnv disabled.
        let mut sub_disconnected = connected();
        sub_disconnected.connected = false;
        sub_disconnected.profiles[0].kind = "subscription".to_string();
        let en_entries = model(&sub_disconnected, Locale::En);
        assert!(matches!(
            find(&en_entries, "Test all delays"),
            Some(TrayEntry::Action { id, enabled: false, .. }) if id == "test-all"
        ));
        assert!(matches!(
            find(&en_entries, "Update all subscriptions"),
            Some(TrayEntry::Action { id, enabled: true, .. }) if id == "refresh-profiles"
        ));
        assert!(matches!(
            find(&en_entries, "Copy proxy env command"),
            Some(TrayEntry::Action { id, enabled: false, .. }) if id == "copy-proxy-env"
        ));
    }

    #[test]
    fn custom_only_mode_shows_system_proxy_and_tun_toggles_unless_packet_tunnel() {
        let active_custom = ProfileSnapshot {
            active_id: Some(crate::custom_nodes::CUSTOM_PROFILE_ID.into()),
            custom_profile_active: true,
            system_proxy: true,
            tun: false,
            packet_tunnel: false,
            ..ProfileSnapshot::default()
        };
        let entries = model(&active_custom, Locale::ZhCn);
        assert!(matches!(
            find(&entries, "系统代理"),
            Some(TrayEntry::Check { id, checked: true, enabled: true, .. }) if id == "proxy"
        ));
        assert!(matches!(
            find(&entries, "TUN 模式"),
            Some(TrayEntry::Check { id, checked: false, enabled: true, .. }) if id == "tun"
        ));

        // Even before activating, having an enabled custom node counts as usable.
        let mut with_enabled_custom = ProfileSnapshot::default();
        with_enabled_custom.custom_nodes.nodes.push(crate::custom_nodes::CustomNode {
            id: "cn1".into(),
            name: "MyNode".into(),
            enabled: true,
            ..Default::default()
        });
        assert!(find(&model(&with_enabled_custom, Locale::ZhCn), "系统代理").is_some());
        assert!(find(&model(&with_enabled_custom, Locale::ZhCn), "TUN 模式").is_some());

        // Disabled custom node alone does not unlock takeover switches.
        with_enabled_custom.custom_nodes.nodes[0].enabled = false;
        assert!(find(&model(&with_enabled_custom, Locale::ZhCn), "系统代理").is_none());
        assert!(find(&model(&with_enabled_custom, Locale::ZhCn), "TUN 模式").is_none());
    }

    #[test]
    fn tray_groups_include_pinnable_auto_groups_unfix_and_pin_favorites() {
        let mut snapshot = connected();
        let mut auto_group = group("自动测速", "auto", "节点 42", &[]);
        auto_group.pinnable = true;
        auto_group.fixed = Some("节点 42".into());
        auto_group.nodes = (0..MAX_NODES + 5)
            .map(|i| NodeItemView {
                name: format!("节点 {i}"),
                delay_ms: Some(50 + i as u64),
                ..NodeItemView::default()
            })
            .collect();

        let mut unfixed_auto = group("故障转移", "auto", "香港 01", &["香港 01", "日本 01"]);
        unfixed_auto.pinnable = true;

        let mut hidden_manual = group("隐藏组", "manual", "香港 01", &["香港 01"]);
        hidden_manual.hidden = true;

        snapshot.node_catalog = vec![
            group("节点选择", "manual", "香港 01", &["香港 01", "日本 01", "新加坡 01"]),
            auto_group,
            unfixed_auto,
            hidden_manual,
        ];

        let mut favorites = BTreeMap::new();
        favorites.insert("节点选择".to_string(), vec!["新加坡 01".to_string()]);
        favorites.insert("自动测速".to_string(), vec!["节点 42".to_string()]);

        let entries = model_with_favorites(&snapshot, &favorites, Locale::ZhCn);
        let Some(TrayEntry::Submenu { items: groups, .. }) = find(&entries, "代理组") else {
            panic!("groups submenu missing");
        };
        // Manual + 2 pinnable auto groups; hidden group excluded.
        assert_eq!(groups.len(), 3);

        // Manual group pins favorited "新加坡 01" first after header actions with ★ prefix while keeping raw node id.
        let TrayEntry::Submenu { items: manual_items, .. } = &groups[0] else {
            panic!("manual group");
        };
        assert!(matches!(
            &manual_items[3],
            TrayEntry::Check { id, text, checked: false, .. }
                if text.starts_with("★ 新加坡 01")
                && parse(id) == Some(TrayCommand::Node { group: "节点选择".into(), node: "新加坡 01".into() })
        ));

        // Fixed pinnable auto group starts with TestGroup, SelectFastest, UnfixGroup + separator, then pinned favorite "节点 42" even beyond MAX_NODES.
        let TrayEntry::Submenu { items: auto_items, .. } = &groups[1] else {
            panic!("pinnable fixed auto group");
        };
        assert!(matches!(
            &auto_items[2],
            TrayEntry::Action { id, text, enabled: true }
                if text == "恢复自动选择"
                && parse(id) == Some(TrayCommand::UnfixGroup("自动测速".into()))
        ));
        assert_eq!(auto_items[3], TrayEntry::Separator);
        assert!(matches!(
            &auto_items[4],
            TrayEntry::Check { id, text, checked: true, .. }
                if text.starts_with("★ 节点 42")
                && parse(id) == Some(TrayCommand::Node { group: "自动测速".into(), node: "节点 42".into() })
        ));

        // Unfixed pinnable auto group has TestGroup + SelectFastest + Separator + Check (no unfix item).
        let TrayEntry::Submenu { items: fallback_items, .. } = &groups[2] else {
            panic!("pinnable unfixed auto group");
        };
        assert_eq!(fallback_items[2], TrayEntry::Separator);
        assert!(matches!(&fallback_items[3], TrayEntry::Check { .. }));

        // English label for unfix item.
        let en_entries = model_with_favorites(&snapshot, &favorites, Locale::En);
        let Some(TrayEntry::Submenu { items: en_groups, .. }) = find(&en_entries, "Proxy groups") else {
            panic!("en groups");
        };
        let TrayEntry::Submenu { items: en_auto_items, .. } = &en_groups[1] else {
            panic!("en auto group");
        };
        assert!(matches!(
            &en_auto_items[2],
            TrayEntry::Action { text, .. } if text == "Restore automatic"
        ));
    }

    #[test]
    fn quick_pages_and_group_actions_respect_connection_state_and_group_limits() {
        let mut disconnected = connected();
        disconnected.connected = false;
        let zh = model(&disconnected, Locale::ZhCn);
        let Some(TrayEntry::Submenu { items: groups, .. }) = find(&zh, "代理组") else {
            panic!("groups");
        };
        let TrayEntry::Submenu { items: g0, .. } = &groups[0] else {
            panic!("group 0");
        };
        assert!(matches!(
            &g0[0],
            TrayEntry::Action { id, text, enabled: false }
                if text == "测速本组" && parse(id) == Some(TrayCommand::TestGroup("节点选择".into()))
        ));
        assert!(matches!(
            &g0[1],
            TrayEntry::Action { id, text, enabled: false }
                if text == "选最快节点" && parse(id) == Some(TrayCommand::SelectFastest("节点选择".into()))
        ));

        // Quick pages submenu exposes connections, logs, rules, and troubleshooting.
        let Some(TrayEntry::Submenu { items: pages_zh, .. }) = find(&zh, "快捷页面") else {
            panic!("quick pages zh");
        };
        let targets: Vec<Option<TrayCommand>> = pages_zh
            .iter()
            .map(|entry| match entry {
                TrayEntry::Action { id, enabled: true, .. } => parse(id),
                _ => None,
            })
            .collect();
        assert_eq!(
            targets,
            vec![
                Some(TrayCommand::Navigate("connections".into())),
                Some(TrayCommand::Navigate("logs".into())),
                Some(TrayCommand::Navigate("rules".into())),
                Some(TrayCommand::Navigate("troubleshooting".into())),
            ]
        );

        let en = model(&connected(), Locale::En);
        let Some(TrayEntry::Submenu { items: pages_en, .. }) = find(&en, "Quick pages") else {
            panic!("quick pages en");
        };
        let labels_en: Vec<&str> = pages_en
            .iter()
            .filter_map(|e| match e {
                TrayEntry::Action { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(labels_en, vec!["Connections", "Logs", "Rules", "Troubleshooting"]);

        // MAX_GROUPS cap stays enforced even with new group actions.
        let mut many = connected();
        many.node_catalog = (0..MAX_GROUPS + 3)
            .map(|i| group(&format!("Group {i}"), "manual", "HK", &["HK"]))
            .collect();
        let many_entries = model(&many, Locale::ZhCn);
        let Some(TrayEntry::Submenu { items: capped, .. }) = find(&many_entries, "代理组") else {
            panic!("capped groups");
        };
        assert_eq!(capped.len(), MAX_GROUPS + 2);
    }
}
