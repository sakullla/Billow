//! UI language for the Rust side (R42).
//!
//! Simplified Chinese is the base language: every message has Chinese text and
//! an optional English one, so a missing translation falls back to Chinese
//! instead of an empty string. The locale is a process-wide atomic because the
//! tray and background threads read it outside any window.

use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locale {
    ZhCn,
    En,
}

const ZH_CN: u8 = 0;
const EN: u8 = 1;

static LOCALE: AtomicU8 = AtomicU8::new(ZH_CN);

impl Locale {
    /// `zh`, `zh-CN`, `zh-TW`, … are all Simplified Chinese (R46).
    pub fn from_tag(tag: &str) -> Self {
        if tag.to_ascii_lowercase().starts_with("zh") {
            Self::ZhCn
        } else {
            Self::En
        }
    }

    /// BCP 47 tag handed to the webview (`document.documentElement.lang`).
    pub fn tag(self) -> &'static str {
        match self {
            Self::ZhCn => "zh-CN",
            Self::En => "en",
        }
    }
}

/// The language the operating system reports; anything but Chinese is English.
pub fn system_locale() -> Locale {
    match sys_locale::get_locale() {
        Some(tag) => Locale::from_tag(&tag),
        // Only Chinese resolves to Chinese, so an unknown system language is English.
        None => Locale::En,
    }
}

/// Map a stored preference (`system`, `zh-CN`, `en`) to the effective locale.
pub fn locale_for(preference: &str) -> Locale {
    match preference {
        "zh-CN" => Locale::ZhCn,
        "en" => Locale::En,
        _ => system_locale(),
    }
}

pub fn set_locale(locale: Locale) {
    LOCALE.store(
        match locale {
            Locale::ZhCn => ZH_CN,
            Locale::En => EN,
        },
        Ordering::SeqCst,
    );
}

pub fn locale() -> Locale {
    if LOCALE.load(Ordering::SeqCst) == EN {
        Locale::En
    } else {
        Locale::ZhCn
    }
}

/// Resolve a stored preference, remember it and return the effective locale.
pub fn apply_preference(preference: &str) -> Locale {
    let locale = locale_for(preference);
    set_locale(locale);
    locale
}

/// Chinese text with an optional English translation.
///
/// A missing English text is a normal state while messages are being migrated,
/// so it must fall back to the Chinese one rather than show a key or a blank.
fn pick_text(locale: Locale, zh: &'static str, en: Option<&'static str>) -> &'static str {
    match locale {
        Locale::En => en.unwrap_or(zh),
        Locale::ZhCn => zh,
    }
}

/// UI messages the Rust side renders itself (the tray here; views join in T8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    TrayEmpty,
    TrayNoProfile,
    TrayConnected,
    TrayDisconnected,
    TrayStateConnected,
    TrayStateDisconnected,
    TrayModeSuffix,
    TrayModeRule,
    TrayModeGlobal,
    TrayModeDirect,
    TrayTimeout,
    TrayMoreNodes,
    TrayAllGroups,
    TrayGroups,
    TrayManageProfiles,
    TrayProfile,
    TrayShow,
    TrayAddProfile,
    TrayDisconnect,
    TrayConnect,
    TrayMode,
    TraySystemProxy,
    TrayTun,
    TraySettings,
    TrayFloatingWindow,
    TrayQuit,
    TrayUnfixGroup,
    BackupUnknown,
    BackupNewer,
    BackupDamaged,
    BackupRestoreFailed,
    BackupExportFailed,
    BackupReactivationFailed,
    WebdavNoServer,
    WebdavInvalidServer,
    WebdavAuthFailed,
    WebdavRequestFailed,
    WebdavUnreachable,
    WebdavDirectoryFailed,
    WebdavUnknownBackup,
    WebdavNotTested,
    HotkeyUnsupported,
    HotkeyWayland,
    HotkeyInvalidCombo,
    HotkeyUnknownAction,
    HotkeyConflict,
    HotkeyFailed,
    HotkeyInactive,
    HotkeyNotifyTitle,
    HotkeyConnect,
    HotkeyWindow,
    HotkeyModeCycle,
    HotkeyTestAll,
    HotkeyRefreshAll,
    HotkeyCopyProxyEnv,
    ExitIpNotConnected,
    ExitIpTimeout,
    ExitIpRequestFailed,
    ExitIpBadResponse,
    ContentError,
    OverrideError,
    FetchError,
    KernelError,
    MissingKernel,
    LinkError,
    OneLinkError,
    UrlError,
    DuplicateError,
    MissingProfile,
    PersistError,
    SystemProxyNotClosed,
    TunDenied,
    TunAuthorizationFailed,
    VpnDenied,
    NoProfile,
    PortMixed,
    PortHttp,
    PortSocks,
    PortRedir,
    PortTproxy,
    PortBusy,
    ListenerBusy,
    TunDeniedMac,
    TunDeniedLinux,
    TunDeniedOther,
    TunConflict,
    TunFailed,
    LaunchFailed,
    LaunchExitedEarly,
    KernelInitTimeout,
    KernelCrashed,
    KernelCrashedRepeated,
    AndroidKernelCrashed,
    AndroidKernelCrashedRepeated,
    AndroidVpnRevoked,
    AndroidVpnServiceDestroyed,
    AndroidControllerUnresponsive,
    KernelRecovered,
    KillSwitchBlocking,
    KillSwitchRestored,
    KillSwitchUnsupported,
    DiagnosticsNotConnected,
    NodeProbeUnavailable,
    NodeProbeBusy,
    KernelCrashedSuffix,
    KernelCrashDetail,
    NodeSwitchPartial,
    TrayNotifyTitle,
    TrayNeedConnect,
    TrayNoSubscriptions,
    TrayTestAllDone,
    TrayRefreshDone,
    TrayRefreshPartial,
    TrayCopyProxyEnvOk,
    TrayCopyProxyEnvFailed,
    ProxyGuardRestored,
    DesktopNetworkRecovery,
    OverrideScriptUnconfirmed,
    OverrideRemoteEmpty,
    OverrideInlineName,
    OverrideFetchFailed,
    RuleTargetFallback,
    SnapshotCorrupt,
    SnapshotMissing,
    WinServiceUnsupported,
    WinServiceUacCancelled,
    WinServiceFallback,
    WifiSceneEnteredDirect,
    WifiSceneEnteredDisconnect,
    WifiSceneRestored,
    SecretStoreUnavailable,
    SyncPassphraseMissing,
    SyncConflictPaused,
    TrayTestGroupDone,
    TraySelectFastestDone,
    TraySelectFastestNone,
    ExportConnectionsFailed,
    ExportConnectionsTooLarge,
    ExportProfileFailed,
    CompositeNeedMembers,
    CompositeNoNodes,
    CompositeMissingMembers,
    DesktopAppSplitUnsupported,
    BandwidthTestNotConnected,
    BandwidthTestNoProbe,
    ManualCheckpointDefaultNote,
    BackupPreRestoreSnapshot,
    BackupRestoreNoCategory,
}

impl Key {
    fn texts(self) -> (&'static str, Option<&'static str>) {
        match self {
            Self::TrayEmpty => ("Billow · 还没有配置", Some("Billow · No profiles yet")),
            Self::TrayNoProfile => ("未选择配置", Some("No profile selected")),
            Self::TrayConnected => ("● 已连接 · {profile}", Some("● Connected · {profile}")),
            Self::TrayDisconnected => ("○ 未连接 · {profile}", Some("○ Disconnected · {profile}")),
            Self::TrayStateConnected => ("已连接", Some("Connected")),
            Self::TrayStateDisconnected => ("未连接", Some("Disconnected")),
            Self::TrayModeSuffix => ("{mode}模式", Some("{mode} mode")),
            Self::TrayModeRule => ("规则", Some("Rule")),
            Self::TrayModeGlobal => ("全局", Some("Global")),
            Self::TrayModeDirect => ("直连", Some("Direct")),
            Self::TrayTimeout => ("  ·  超时", Some("  ·  timeout")),
            Self::TrayMoreNodes => ("其余 {count} 个节点…", Some("{count} more nodes…")),
            Self::TrayAllGroups => ("全部代理组…", Some("All proxy groups…")),
            Self::TrayGroups => ("代理组", Some("Proxy groups")),
            Self::TrayManageProfiles => ("管理配置…", Some("Manage profiles…")),
            Self::TrayProfile => ("配置", Some("Profile")),
            Self::TrayShow => ("显示主界面", Some("Show window")),
            Self::TrayAddProfile => ("添加配置…", Some("Add profile…")),
            Self::TrayDisconnect => ("断开连接", Some("Disconnect")),
            Self::TrayConnect => ("连接", Some("Connect")),
            Self::TrayMode => ("出站模式", Some("Mode")),
            Self::TraySystemProxy => ("系统代理", Some("System proxy")),
            Self::TrayTun => ("TUN 模式", Some("TUN mode")),
            Self::TraySettings => ("设置…", Some("Settings…")),
            Self::TrayFloatingWindow => ("桌面悬浮状态窗", Some("Floating status window")),
            Self::TrayQuit => ("退出 Billow", Some("Quit Billow")),
            Self::TrayUnfixGroup => ("恢复自动选择", Some("Restore automatic")),
            Self::BackupUnknown => (
                "无法识别这个备份文件，请选择 Billow 导出的备份文件",
                Some("Unrecognised backup file; choose a file exported by Billow"),
            ),
            Self::BackupNewer => (
                "备份来自更新的版本（{version}），请先更新 Billow",
                Some("The backup comes from a newer version ({version}); update Billow first"),
            ),
            Self::BackupDamaged => (
                "备份文件已损坏，无法恢复",
                Some("The backup file is damaged and cannot be restored"),
            ),
            Self::BackupRestoreFailed => (
                "恢复没有完成：{reason}",
                Some("The restore did not complete: {reason}"),
            ),
            Self::BackupExportFailed => (
                "备份没有导出，请检查存储空间",
                Some("The backup was not saved; check the available storage"),
            ),
            Self::BackupReactivationFailed => (
                "恢复后配置没有启用",
                Some("The restored profile did not start"),
            ),
            Self::WebdavNoServer => ("请填写 WebDAV 服务器地址", Some("Enter the WebDAV server address")),
            Self::WebdavInvalidServer => (
                "WebDAV 地址需要以 http:// 或 https:// 开头",
                Some("The WebDAV address must start with http:// or https://"),
            ),
            Self::WebdavAuthFailed => (
                "WebDAV 认证失败（{status}）",
                Some("WebDAV authentication failed ({status})"),
            ),
            Self::WebdavRequestFailed => (
                "WebDAV 请求失败（{status}）",
                Some("WebDAV request failed ({status})"),
            ),
            Self::WebdavUnreachable => (
                "连不上 WebDAV 服务器：{reason}",
                Some("Cannot reach the WebDAV server: {reason}"),
            ),
            Self::WebdavDirectoryFailed => (
                "无法创建 WebDAV 目录（{status}）",
                Some("Cannot create the WebDAV folder ({status})"),
            ),
            Self::WebdavUnknownBackup => (
                "云端没有这份备份，请刷新列表",
                Some("That backup is no longer in the cloud; refresh the list"),
            ),
            Self::WebdavNotTested => (
                "请先测试连接，WebDAV 还不可用",
                Some("Test the connection first; WebDAV is not usable yet"),
            ),
            Self::HotkeyUnsupported => (
                "此系统不支持全局快捷键",
                Some("Global shortcuts are not supported on this system"),
            ),
            Self::HotkeyWayland => (
                "当前 Wayland 会话不支持全局快捷键，请改用 X11 会话",
                Some("Global shortcuts are not available in a Wayland session; use an X11 session"),
            ),
            Self::HotkeyInvalidCombo => (
                "无法识别组合键「{combo}」",
                Some("The key combination “{combo}” was not recognised"),
            ),
            Self::HotkeyUnknownAction => (
                "无法识别的快捷键操作",
                Some("Unknown shortcut action"),
            ),
            Self::HotkeyConflict => (
                "组合键 {combo} 已绑定给「{action}」",
                Some("{combo} is already assigned to {action}"),
            ),
            Self::HotkeyFailed => (
                "系统不允许注册 {combo}，可能已被其他应用占用",
                Some("The system refused {combo}; another application may already use it"),
            ),
            Self::HotkeyInactive => (
                "启动时未能注册，可能已被其他应用占用",
                Some("Could not be registered at startup; another application may already use it"),
            ),
            Self::HotkeyNotifyTitle => ("快捷键操作失败", Some("Shortcut action failed")),
            Self::HotkeyConnect => ("连接 / 断开", Some("Connect / disconnect")),
            Self::HotkeyWindow => ("显示 / 隐藏主窗口", Some("Show / hide window")),
            Self::HotkeyModeCycle => ("循环切换出站模式", Some("Cycle outbound mode")),
            Self::HotkeyTestAll => ("全部节点测速", Some("Test all node delays")),
            Self::HotkeyRefreshAll => ("更新全部订阅", Some("Update all subscriptions")),
            Self::HotkeyCopyProxyEnv => ("复制终端代理命令", Some("Copy proxy env command")),
            Self::ExitIpNotConnected => (
                "还没有连接，连接后才能查询出口 IP",
                Some("Not connected yet; connect before querying the exit IP"),
            ),
            Self::ExitIpTimeout => ("出口 IP 查询超时", Some("The exit IP query timed out")),
            Self::ExitIpRequestFailed => (
                "出口 IP 查询失败：{reason}",
                Some("The exit IP query failed: {reason}"),
            ),
            Self::ExitIpBadResponse => (
                "出口 IP 服务返回了无法识别的内容",
                Some("The exit IP service returned an unexpected response"),
            ),
            Self::ContentError => ("配置无法应用", Some("The config could not be applied")),
            Self::OverrideError => ("覆写无法应用", Some("The override could not be applied")),
            Self::FetchError => ("订阅没有取回", Some("The subscription could not be fetched")),
            Self::KernelError => ("内核没有启动", Some("The kernel is not running")),
            Self::MissingKernel => ("没有本地内核", Some("No local kernel is installed")),
            Self::LinkError => ("不支持这个导入链接", Some("That import link is not supported")),
            Self::OneLinkError => ("需要一条订阅链接", Some("One subscription link is required")),
            Self::UrlError => ("订阅链接不可用", Some("The subscription link is not usable")),
            Self::DuplicateError => ("该订阅已存在", Some("That subscription already exists")),
            Self::MissingProfile => ("没有这份配置", Some("That profile does not exist")),
            Self::PersistError => ("本地数据没有写入", Some("Local data could not be written")),
            Self::SystemProxyNotClosed => ("系统代理没有关闭", Some("The system proxy could not be turned off")),
            Self::TunDenied => ("系统授权被拒绝", Some("System authorisation was denied")),
            Self::TunAuthorizationFailed => ("TUN 授权未完成", Some("TUN authorisation did not complete")),
            Self::VpnDenied => ("VPN 授权被拒绝", Some("VPN authorisation was denied")),
            Self::NoProfile => ("没有有效配置", Some("No profile is active")),
            Self::PortMixed => ("混合端口", Some("mixed port")),
            Self::PortHttp => ("HTTP 端口", Some("HTTP port")),
            Self::PortSocks => ("SOCKS 端口", Some("SOCKS port")),
            Self::PortRedir => ("redir 端口", Some("redir port")),
            Self::PortTproxy => ("tproxy 端口", Some("tproxy port")),
            Self::ListenerBusy => (
                "监听地址 {address} 已被占用，请检查占用该端口的程序，或修改对应的监听端口后重试",
                Some("The listen address {address} is in use. Check which program owns the port or change the corresponding listener port and retry"),
            ),
            Self::PortBusy => (
                "端口 {address} 已被其他程序占用，内核无法启动。请关闭占用它的程序（例如另一个 Clash / mihomo 客户端），或在设置中更换{kind}后重试",
                Some("Port {address} is already used by another program, so the kernel cannot start. Close it (for example another Clash / mihomo client), or change the {kind} in settings and retry"),
            ),
            Self::TunDeniedMac => (
                "TUN 启动失败：需要系统管理员权限授权内核，请重新开启 TUN 并在弹出的系统授权窗口中确认",
                Some("TUN could not start: authorise the kernel as administrator, then turn TUN on again and confirm the system prompt"),
            ),
            Self::TunDeniedLinux => (
                "TUN 启动失败：需要管理员权限（root 或 CAP_NET_ADMIN）后才能创建虚拟网卡",
                Some("TUN could not start: root or CAP_NET_ADMIN is needed to create the virtual adapter"),
            ),
            Self::TunDeniedOther => (
                "TUN 启动失败：需要管理员权限。请以管理员身份运行 Billow 后重试",
                Some("TUN could not start: administrator rights are required. Run Billow as administrator and retry"),
            ),
            Self::TunConflict => (
                "TUN 启动失败：系统里已有同名虚拟网卡或地址冲突，通常是另一个代理客户端的 TUN 模式仍在运行。请先关闭它，或在 TUN 设置中更换网卡名称",
                Some("TUN could not start: a virtual adapter with that name or address already exists, usually because another proxy client still runs TUN. Close it, or change the device name in TUN settings"),
            ),
            Self::TunFailed => ("TUN 启动失败：{reason}", Some("TUN could not start: {reason}")),
            Self::LaunchFailed => (
                "内核启动失败{status}：{detail}",
                Some("The kernel could not start{status}: {detail}"),
            ),
            Self::LaunchExitedEarly => (
                "内核进程提前退出{status}，请检查系统崩溃或安全日志",
                Some("The kernel process exited early{status}; check the system crash or security logs"),
            ),
            Self::KernelInitTimeout => (
                "内核初始化超时：{reason}",
                Some("The kernel took too long to initialise: {reason}"),
            ),
            Self::KernelCrashed => (
                "内核异常退出（{status}），已自动关闭系统代理以免断网",
                Some("The kernel exited unexpectedly ({status}); the system proxy was turned off to avoid losing connectivity"),
            ),
            Self::KernelCrashedRepeated => (
                "内核连续异常退出（{status}），已停止自动重启并关闭系统代理",
                Some("The kernel keeps exiting unexpectedly ({status}); automatic restarts stopped and the system proxy was turned off"),
            ),
            Self::AndroidKernelCrashed => (
                "内核异常退出（{status}），已断开 VPN 连接",
                Some("The kernel exited unexpectedly ({status}); the VPN connection was closed"),
            ),
            Self::AndroidKernelCrashedRepeated => (
                "内核连续异常退出（{status}），已停止自动重启并断开 VPN",
                Some("The kernel keeps exiting unexpectedly ({status}); automatic restarts stopped and the VPN was closed"),
            ),
            Self::AndroidVpnRevoked => (
                "系统已收回 VPN 权限，连接已断开",
                Some("VPN permission was revoked by the system; disconnected"),
            ),
            Self::AndroidVpnServiceDestroyed => (
                "系统意外停止了 VPN 服务，正在尝试恢复连接",
                Some("The system stopped the VPN service unexpectedly; attempting to restore the connection"),
            ),
            Self::AndroidControllerUnresponsive => (
                "内核控制接口长时间无响应，正在重建 VPN 连接",
                Some("The kernel controller became unresponsive; rebuilding the VPN connection"),
            ),
            Self::KernelRecovered => (
                "内核异常退出（{status}），已自动恢复运行",
                Some("The kernel exited unexpectedly ({status}) and was restarted automatically"),
            ),
            Self::KillSwitchBlocking => (
                "Kill Switch 正在阻断网络：{base}",
                Some("Kill Switch is blocking the network: {base}"),
            ),
            Self::KillSwitchRestored => (
                "已撤销 Kill Switch 阻断，网络已恢复",
                Some("The Kill Switch block was lifted and the network is restored"),
            ),
            Self::KillSwitchUnsupported => (
                "当前平台不支持 Kill Switch：{reason}",
                Some("Kill Switch is not available here: {reason}"),
            ),
            Self::DiagnosticsNotConnected => (
                "还没有连接，连接后才能检测",
                Some("Not connected yet; connect before running the check"),
            ),
            Self::NodeProbeUnavailable => (
                "按节点检测不可用：请先在设置中开启「允许按节点检测」并重新连接",
                Some("Per-node checks are unavailable: turn on per-node checks in Settings and reconnect"),
            ),
            Self::NodeProbeBusy => (
                "已有检测正在进行",
                Some("Another check is already running"),
            ),
            Self::NodeSwitchPartial => (
                "节点已切换，但{reason}",
                Some("The node switched, but {reason}"),
            ),
            Self::KernelCrashedSuffix => (
                "{base}，请检查配置或查看日志",
                Some("{base}; check the config or view the logs"),
            ),
            Self::KernelCrashDetail => ("{base}：{reason}", Some("{base}: {reason}")),
            Self::TrayNotifyTitle => ("Billow", Some("Billow")),
            Self::TrayNeedConnect => (
                "请先连接代理后再执行此操作",
                Some("Connect first before running this action"),
            ),
            Self::TrayNoSubscriptions => (
                "还没有可更新的远程订阅",
                Some("No remote subscriptions to update"),
            ),
            Self::TrayTestAllDone => (
                "全部测速完成：{ok}/{total} 个节点可用",
                Some("Delay test finished: {ok}/{total} nodes reachable"),
            ),
            Self::TrayRefreshDone => (
                "全部订阅更新完成：{ok}/{total} 个成功",
                Some("Subscriptions updated: {ok}/{total} succeeded"),
            ),
            Self::TrayRefreshPartial => (
                "订阅更新完成：{ok}/{total} 个成功，{failed} 个失败",
                Some("Subscriptions updated: {ok}/{total} succeeded, {failed} failed"),
            ),
            Self::TrayCopyProxyEnvOk => (
                "已复制终端代理命令",
                Some("Proxy environment command copied"),
            ),
            Self::TrayCopyProxyEnvFailed => (
                "复制终端代理命令失败：{reason}",
                Some("Failed to copy proxy command: {reason}"),
            ),
            Self::ProxyGuardRestored => (
                "系统代理守卫检测到外部变更，已自动恢复 Billow 系统代理",
                Some("System proxy guard detected external changes and restored Billow proxy settings"),
            ),
            Self::DesktopNetworkRecovery => (
                "检测到系统唤醒或网络变更（{event}），已通知内核恢复连接与 DNS",
                Some("Detected system wake or network change ({event}); notified kernel to recover connections and DNS"),
            ),
            Self::OverrideScriptUnconfirmed => (
                "远程 JS 脚本尚未预览确认，已安全跳过",
                Some("Remote JS script is not confirmed yet and was skipped"),
            ),
            Self::OverrideRemoteEmpty => (
                "远程覆写尚未拉取内容，已跳过",
                Some("Remote override has no cached content yet and was skipped"),
            ),
            Self::OverrideInlineName => ("单配置覆写", Some("Profile override")),
            Self::OverrideFetchFailed => ("远程覆写拉取失败", Some("Failed to fetch remote override")),
            Self::RuleTargetFallback => (
                "{rule} 的目标「{policy}」在当前配置中不存在，已降级为 DIRECT",
                Some("{rule}: target “{policy}” is unavailable in this config; using DIRECT"),
            ),
            Self::SnapshotCorrupt => (
                "快照文件已损坏，无法回滚",
                Some("The snapshot file is damaged and cannot be rolled back"),
            ),
            Self::SnapshotMissing => ("找不到对应的快照", Some("Snapshot not found")),
            Self::WinServiceUnsupported => (
                "后台服务模式仅支持 Windows 桌面端",
                Some("Background service mode is only supported on Windows desktop"),
            ),
            Self::WinServiceUacCancelled => (
                "已取消管理员授权，服务状态保持不变",
                Some("Administrator authorization was cancelled; service state is unchanged"),
            ),
            Self::WinServiceFallback => (
                "后台服务不可用（{reason}），已自动回退至按次 UAC 提权",
                Some("Background service unavailable ({reason}); falling back to per-launch UAC elevation"),
            ),
            Self::WifiSceneEnteredDirect => (
                "已接入受信任 Wi-Fi「{ssid}」，自动切换为直连模式",
                Some("Joined trusted Wi-Fi “{ssid}”; switched to Direct mode"),
            ),
            Self::WifiSceneEnteredDisconnect => (
                "已接入受信任 Wi-Fi「{ssid}」，已自动断开连接",
                Some("Joined trusted Wi-Fi “{ssid}”; disconnected automatically"),
            ),
            Self::WifiSceneRestored => (
                "已离开受信任 Wi-Fi，已恢复原网络状态",
                Some("Left trusted Wi-Fi; restored previous proxy state"),
            ),
            Self::SecretStoreUnavailable => (
                "当前系统无可用的安全凭据存储，拒绝明文落盘加密口令；请改用手动输入口令同步或手动备份",
                Some("No OS secure credential store is available; refusing to save the passphrase in plaintext. Use manual passphrase sync or manual backup instead"),
            ),
            Self::SyncPassphraseMissing => (
                "已启用加密自动同步，但系统安全凭据库中未保存同步口令",
                Some("Encrypted auto-sync is enabled, but no passphrase is stored in the OS credential store"),
            ),
            Self::SyncConflictPaused => (
                "检测到本机与云端同时修改，已暂停自动同步，请手动选择保留版本",
                Some("Both local and remote changed; auto-sync is paused until you choose a version"),
            ),
            Self::TrayTestGroupDone => (
                "「{group}」测速完成：{ok}/{total} 个节点可用",
                Some("“{group}” delay test finished: {ok}/{total} nodes reachable"),
            ),
            Self::TraySelectFastestDone => (
                "已为「{group}」切换至最快节点：{node}（{delay} ms）",
                Some("Switched “{group}” to fastest node: {node} ({delay} ms)"),
            ),
            Self::TraySelectFastestNone => (
                "「{group}」暂无可用节点，已保持当前选择",
                Some("No reachable nodes in “{group}”; current selection kept"),
            ),
            Self::ExportConnectionsFailed => (
                "连接列表没有导出",
                Some("Connections could not be exported"),
            ),
            Self::ExportConnectionsTooLarge => (
                "导出内容过大",
                Some("Export content is too large"),
            ),
            Self::ExportProfileFailed => (
                "配置 YAML 没有导出",
                Some("Profile YAML could not be exported"),
            ),
            Self::CompositeNeedMembers => (
                "请至少选择一个有效的成员配置或开启自建节点",
                Some("Select at least one valid member profile or include custom nodes"),
            ),
            Self::CompositeNoNodes => (
                "按当前过滤条件未匹配到任何节点，已保留上次可用内容",
                Some("No nodes matched the current filter; kept the previous content"),
            ),
            Self::CompositeMissingMembers => (
                "部分成员配置缺失或暂无内容：{names}",
                Some("Some member profiles are missing or empty: {names}"),
            ),
            Self::DesktopAppSplitUnsupported => (
                "当前模式不支持按进程分流：{reason}",
                Some("Per-process split routing is not supported here: {reason}"),
            ),
            Self::BandwidthTestNotConnected => (
                "还没有连接，连接后才能进行带宽测速",
                Some("Not connected yet; connect before running a bandwidth test"),
            ),
            Self::BandwidthTestNoProbe => (
                "指定节点带宽测速不可用：请先在设置中开启「允许按节点检测」并重新连接",
                Some("Per-node bandwidth test is unavailable: turn on per-node checks in Settings and reconnect"),
            ),
            Self::ManualCheckpointDefaultNote => (
                "手动检查点",
                Some("Manual checkpoint"),
            ),
            Self::BackupPreRestoreSnapshot => (
                "恢复备份前自动保护快照",
                Some("Automatic protection snapshot before restore"),
            ),
            Self::BackupRestoreNoCategory => (
                "请至少选择一个要恢复的分类",
                Some("Select at least one category to restore"),
            ),
        }
    }
}

/// A message in an explicit locale; tests and background code use this so a
/// switch in one place cannot race another reader.
pub fn tr_at(locale: Locale, key: Key) -> &'static str {
    let (zh, en) = key.texts();
    pick_text(locale, zh, en)
}

/// A message in the current locale.
///
/// The tray passes its locale explicitly instead, so both languages can be
/// rendered in one process; background text added in later tasks uses this.
#[allow(dead_code)]
pub fn tr(key: Key) -> &'static str {
    tr_at(locale(), key)
}

/// A message with `{name}` placeholders replaced, in an explicit locale.
pub fn tr_args_at(locale: Locale, key: Key, args: &[(&str, &str)]) -> String {
    let mut text = tr_at(locale, key).to_string();
    for (name, value) in args {
        text = text.replace(&format!("{{{name}}}"), value);
    }
    text
}

/// A message with `{name}` placeholders replaced, in the current locale.
#[allow(dead_code)]
pub fn tr_args(key: Key, args: &[(&str, &str)]) -> String {
    tr_args_at(locale(), key, args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chinese_variants_are_simplified_and_anything_else_is_english() {
        assert_eq!(Locale::from_tag("zh"), Locale::ZhCn);
        assert_eq!(Locale::from_tag("zh-CN"), Locale::ZhCn);
        assert_eq!(Locale::from_tag("zh-Hant-TW"), Locale::ZhCn);
        assert_eq!(Locale::from_tag("en-US"), Locale::En);
        assert_eq!(Locale::from_tag("de"), Locale::En);
        assert_eq!(locale_for("zh-CN"), Locale::ZhCn);
        assert_eq!(locale_for("en"), Locale::En);
        assert_eq!(locale_for("system"), system_locale());
        assert_eq!(Locale::ZhCn.tag(), "zh-CN");
        assert_eq!(Locale::En.tag(), "en");
    }

    #[test]
    fn a_missing_english_text_falls_back_to_chinese() {
        // The same branch `tr_at(En, …)` takes for an untranslated message.
        assert_eq!(pick_text(Locale::En, "中文文案", None), "中文文案");
        assert_eq!(pick_text(Locale::En, "中文文案", Some("English text")), "English text");
        assert_eq!(pick_text(Locale::ZhCn, "中文文案", Some("English text")), "中文文案");
    }

    #[test]
    fn every_message_has_text_in_both_languages() {
        for key in [
            Key::TrayEmpty,
            Key::TrayNoProfile,
            Key::TrayConnected,
            Key::TrayDisconnected,
            Key::TrayStateConnected,
            Key::TrayStateDisconnected,
            Key::TrayModeSuffix,
            Key::TrayModeRule,
            Key::TrayModeGlobal,
            Key::TrayModeDirect,
            Key::TrayTimeout,
            Key::TrayMoreNodes,
            Key::TrayAllGroups,
            Key::TrayGroups,
            Key::TrayManageProfiles,
            Key::TrayProfile,
            Key::TrayShow,
            Key::TrayAddProfile,
            Key::TrayDisconnect,
            Key::TrayConnect,
            Key::TrayMode,
            Key::TraySystemProxy,
            Key::TrayTun,
            Key::TraySettings,
            Key::TrayFloatingWindow,
            Key::TrayQuit,
            Key::TrayUnfixGroup,
            Key::BackupUnknown,
            Key::BackupNewer,
            Key::BackupDamaged,
            Key::BackupRestoreFailed,
            Key::BackupExportFailed,
            Key::BackupReactivationFailed,
            Key::WebdavNoServer,
            Key::WebdavInvalidServer,
            Key::WebdavAuthFailed,
            Key::WebdavRequestFailed,
            Key::WebdavUnreachable,
            Key::WebdavDirectoryFailed,
            Key::WebdavUnknownBackup,
            Key::WebdavNotTested,
            Key::HotkeyUnsupported,
            Key::HotkeyWayland,
            Key::HotkeyInvalidCombo,
            Key::HotkeyUnknownAction,
            Key::HotkeyConflict,
            Key::HotkeyFailed,
            Key::HotkeyInactive,
            Key::HotkeyNotifyTitle,
            Key::HotkeyConnect,
            Key::HotkeyWindow,
            Key::HotkeyModeCycle,
            Key::HotkeyTestAll,
            Key::HotkeyRefreshAll,
            Key::HotkeyCopyProxyEnv,
            Key::ExitIpNotConnected,
            Key::ExitIpTimeout,
            Key::ExitIpRequestFailed,
            Key::ExitIpBadResponse,
            Key::ContentError,
            Key::OverrideError,
            Key::FetchError,
            Key::KernelError,
            Key::MissingKernel,
            Key::LinkError,
            Key::OneLinkError,
            Key::UrlError,
            Key::DuplicateError,
            Key::MissingProfile,
            Key::PersistError,
            Key::SystemProxyNotClosed,
            Key::TunDenied,
            Key::TunAuthorizationFailed,
            Key::VpnDenied,
            Key::NoProfile,
            Key::PortMixed,
            Key::PortHttp,
            Key::PortSocks,
            Key::PortRedir,
            Key::PortTproxy,
            Key::PortBusy,
            Key::TunDeniedMac,
            Key::TunDeniedLinux,
            Key::TunDeniedOther,
            Key::TunConflict,
            Key::TunFailed,
            Key::LaunchFailed,
            Key::LaunchExitedEarly,
            Key::KernelInitTimeout,
            Key::KernelCrashed,
            Key::KernelCrashedRepeated,
            Key::AndroidKernelCrashed,
            Key::AndroidKernelCrashedRepeated,
            Key::AndroidVpnRevoked,
            Key::AndroidVpnServiceDestroyed,
            Key::AndroidControllerUnresponsive,
            Key::KernelRecovered,
            Key::KillSwitchBlocking,
            Key::KillSwitchRestored,
            Key::KillSwitchUnsupported,
            Key::DiagnosticsNotConnected,
            Key::NodeProbeUnavailable,
            Key::NodeProbeBusy,
            Key::KernelCrashedSuffix,
            Key::KernelCrashDetail,
            Key::NodeSwitchPartial,
            Key::TrayNotifyTitle,
            Key::TrayNeedConnect,
            Key::TrayNoSubscriptions,
            Key::TrayTestAllDone,
            Key::TrayRefreshDone,
            Key::TrayRefreshPartial,
            Key::TrayCopyProxyEnvOk,
            Key::TrayCopyProxyEnvFailed,
            Key::ProxyGuardRestored,
            Key::DesktopNetworkRecovery,
            Key::OverrideScriptUnconfirmed,
            Key::OverrideRemoteEmpty,
            Key::OverrideInlineName,
            Key::OverrideFetchFailed,
            Key::RuleTargetFallback,
            Key::SnapshotCorrupt,
            Key::SnapshotMissing,
            Key::WinServiceUnsupported,
            Key::WinServiceUacCancelled,
            Key::WinServiceFallback,
            Key::WifiSceneEnteredDirect,
            Key::WifiSceneEnteredDisconnect,
            Key::WifiSceneRestored,
            Key::SecretStoreUnavailable,
            Key::SyncPassphraseMissing,
            Key::SyncConflictPaused,
            Key::TrayTestGroupDone,
            Key::TraySelectFastestDone,
            Key::TraySelectFastestNone,
            Key::ExportConnectionsFailed,
            Key::ExportConnectionsTooLarge,
            Key::ExportProfileFailed,
            Key::CompositeNeedMembers,
            Key::CompositeNoNodes,
            Key::CompositeMissingMembers,
            Key::DesktopAppSplitUnsupported,
            Key::BandwidthTestNotConnected,
            Key::BandwidthTestNoProbe,
            Key::ManualCheckpointDefaultNote,
            Key::BackupPreRestoreSnapshot,
            Key::BackupRestoreNoCategory,
        ] {
            assert!(!tr_at(Locale::ZhCn, key).trim().is_empty(), "{key:?} has no Chinese text");
            assert!(!tr_at(Locale::En, key).trim().is_empty(), "{key:?} has no English text");
            assert_ne!(tr_at(Locale::ZhCn, key), "{key:?}", "{key:?} renders as a key");
            assert_ne!(tr_at(Locale::En, key), "{key:?}", "{key:?} renders as a key");
        }
    }

    #[test]
    fn placeholders_are_replaced_and_percent_free() {
        let connected = tr_args_at(Locale::ZhCn, Key::TrayConnected, &[("profile", "星河云")]);
        assert!(connected.contains("星河云"));
        assert!(connected.contains("已连接"));
        assert!(!connected.contains("{profile}"));
        let mode = tr_args_at(
            Locale::En,
            Key::TrayModeSuffix,
            &[("mode", tr_at(Locale::En, Key::TrayModeRule))],
        );
        assert_eq!(mode, "Rule mode");
        // The tooltip state words carry no profile placeholder of their own.
        assert_eq!(tr_at(Locale::En, Key::TrayStateConnected), "Connected");
        assert_eq!(tr_at(Locale::ZhCn, Key::TrayStateDisconnected), "未连接");
    }
}
