import { t, tr } from '../i18n'
import type { NetworkCheckTab, SettingsTab } from '../store'
import type { KernelEngine } from '../types'

/**
 * Settings information architecture (v9): one category per subject, shared by the
 * desktop category list and the phone root, so every page is one step away. They
 * own all twelve panes (`SETTINGS_PANES`) and every searchable row
 * (`SETTINGS_INDEX`). Each row carries a stable id that the page renders as
 * `data-setting`, so search results, error banners and the effective-config
 * viewer can jump to the exact row. Pane ids and legacy tab names (`behavior`)
 * stay accepted and resolve to their owning category.
 */

export type CategoryId = Exclude<SettingsTab, 'home'>
/** Groups of the phone root and the desktop category list. */
export type CategoryGroup = 'connection' | 'app' | 'system'

export interface PlatformContext {
  server?: boolean
  android: boolean
  ios?: boolean
  packetTunnel?: boolean
  windows: boolean
  linux: boolean
  mac: boolean
  /** Compact/mobile viewport (< 760px); hides desktop-only sections such as keyboard shortcuts. */
  compact?: boolean
  /** Single-engine distribution (`mihomo` | `rust`) or `null`/undefined for dual-engine builds. */
  edition?: KernelEngine | null
  /** Whether OS login-item autostart is supported (`app.autostart != null`); undefined assumes true on desktop. */
  autostartAvailable?: boolean
  /** Whether debug log level is currently active (gates `/debug/gc`); undefined keeps it searchable with prerequisite hint. */
  debugLogging?: boolean
  /** Whether the opt-in Tailscale feature toggle is enabled (hides the Tailscale category when off). */
  tailscaleEnabled?: boolean
}

/** A settings page the user picks in the menu. It shows one or more panes. */
export interface SettingsCategory {
  id: CategoryId
  label: () => string
  description: (ctx?: PlatformContext) => string
  icon: string
  /** Panes shown on this page, one below the other. */
  panes: readonly CategoryId[]
  /** Optional platform visibility guard (e.g., System Proxy & TUN is desktop-only). */
  when?: (ctx: PlatformContext) => boolean
  /** Grouping on the phone root list and the desktop source list. */
  group: CategoryGroup
}

/** A block of related rows. Its id is what search results and deep links target. */
export interface SettingsPane {
  id: CategoryId
  label: () => string
  description: () => string
  when?: (ctx: PlatformContext) => boolean
}

const localApp = (ctx: PlatformContext) => !ctx.server
const desktop = (ctx: PlatformContext) => !ctx.android && !ctx.ios
const desktopTakeover = (ctx: PlatformContext) => desktop(ctx) && !ctx.packetTunnel
const applePacketTunnel = (ctx: PlatformContext) => Boolean(ctx.ios || ctx.packetTunnel)
const tunEditable = (ctx: PlatformContext) => desktopTakeover(ctx) || applePacketTunnel(ctx)
const systemProxyEditable = (ctx: PlatformContext) => !ctx.server && desktopTakeover(ctx)
const developerVisible = (ctx: PlatformContext) => desktop(ctx) || Boolean(ctx.server)

export const SETTINGS_PANES: readonly SettingsPane[] = [
  { id: 'general', label: () => tr('常规'), description: () => tr('启动、窗口、语言与功能开关') },
  { id: 'appearance', label: () => tr('外观'), description: () => tr('主题、配色与界面密度') },
  { id: 'stats', label: () => tr('首页与统计'), description: () => tr('出口 IP、流量历史与洞察') },
  { id: 'proxy', label: () => tr('系统代理'), description: () => tr('代理主机、PAC 与绕过列表'), when: systemProxyEditable },
  { id: 'tun', label: () => tr('TUN 模式'), description: () => tr('用虚拟网卡接管全部流量'), when: tunEditable },
  { id: 'network', label: () => tr('网络'), description: () => tr('代理端口、局域网、Wi-Fi 场景与 IPv6') },
  { id: 'nodes', label: () => tr('节点与订阅'), description: () => tr('节点切换、延迟测试与订阅') },
  { id: 'dns', label: () => tr('DNS 与嗅探'), description: () => tr('上游服务器、解析策略、Hosts 与域名嗅探') },
  { id: 'tailscale', label: () => 'Tailscale', description: () => tr('内置节点、授权、托管分流、Peer 拓扑与官方共存') },
  { id: 'developer', label: () => tr('开发者'), description: () => tr('MCP、CLI 命令托管、自定义本地入口与 WSL 2'), when: developerVisible },
  { id: 'kernel', label: () => tr('内核'), description: () => tr('内核版本、日志与运行维护') },
  { id: 'backup', label: () => tr('备份与同步'), description: () => tr('本地备份与 WebDAV 云端同步') },
  { id: 'about', label: () => tr('关于'), description: () => tr('版本、应用更新与数据目录') },
]

export const SETTINGS_CATEGORIES: readonly SettingsCategory[] = [
  {
    id: 'general',
    label: () => tr('通用'),
    description: (ctx) => (ctx?.android || ctx?.ios ? tr('启动、语言与功能开关') : tr('启动、窗口、语言与功能开关')),
    icon: 'sliders',
    panes: ['general'],
    group: 'app',
  },
  {
    id: 'appearance',
    label: () => tr('外观与首页'),
    description: () => tr('主题、配色、首页信息与流量统计'),
    icon: 'sun',
    panes: ['appearance', 'stats'],
    group: 'app',
  },
  {
    id: 'proxy',
    label: () => tr('系统代理'),
    description: () => tr('代理主机、PAC 与绕过列表'),
    icon: 'monitor',
    panes: ['proxy'],
    when: systemProxyEditable,
    group: 'connection',
  },
  {
    id: 'tun',
    label: () => tr('TUN 模式'),
    description: (ctx) => (ctx && applePacketTunnel(ctx) ? tr('隧道路由排除、MTU 与 DNS 劫持') : tr('用虚拟网卡接管全部流量')),
    icon: 'shield',
    panes: ['tun'],
    when: tunEditable,
    group: 'connection',
  },
  {
    id: 'network',
    label: () => tr('网络'),
    description: () => tr('代理端口、局域网、Wi-Fi 场景与 IPv6'),
    icon: 'network',
    panes: ['network'],
    group: 'connection',
  },
  {
    id: 'dns',
    label: () => tr('DNS 与嗅探'),
    description: () => tr('上游服务器、解析策略、Hosts 与域名嗅探'),
    icon: 'server',
    panes: ['dns'],
    group: 'connection',
  },
  {
    id: 'nodes',
    label: () => tr('节点与订阅'),
    description: () => tr('节点切换、延迟测试与订阅'),
    icon: 'zap',
    panes: ['nodes'],
    group: 'connection',
  },
  {
    id: 'tailscale',
    label: () => 'Tailscale',
    description: () => tr('内置节点、授权、托管分流、Peer 拓扑与官方共存'),
    icon: 'link',
    panes: ['tailscale'],
    when: (ctx) => Boolean(ctx.tailscaleEnabled),
    group: 'connection',
  },
  {
    id: 'developer',
    label: () => tr('开发者'),
    description: (ctx) =>
      ctx?.server
        ? tr('MCP 运维服务与自定义本地入口')
        : ctx?.windows
          ? tr('MCP、CLI 命令托管、自定义本地入口与 WSL 2')
          : tr('MCP、CLI 命令托管与自定义本地入口'),
    icon: 'terminal',
    panes: ['developer'],
    when: developerVisible,
    group: 'system',
  },
  {
    id: 'kernel',
    label: () => tr('内核'),
    description: () => tr('内核版本、日志与运行维护'),
    icon: 'cpu',
    panes: ['kernel'],
    group: 'system',
  },
  {
    id: 'backup',
    label: () => tr('备份与同步'),
    description: () => tr('本地备份与 WebDAV 云端同步'),
    icon: 'database',
    panes: ['backup'],
    group: 'system',
  },
  {
    id: 'about',
    label: () => tr('关于'),
    description: () => tr('版本、应用更新与数据目录'),
    icon: 'info',
    panes: ['about'],
    group: 'system',
  },
]

/** Category groups in display order. */
export const CATEGORY_GROUPS: readonly { id: CategoryGroup; label: () => string }[] = [
  { id: 'connection', label: () => tr('连接') },
  { id: 'app', label: () => tr('应用') },
  { id: 'system', label: () => tr('系统') },
]

/** Legacy tab names that no longer exist as panes, and the pane that owns their rows now. */
export const SETTINGS_TAB_ALIASES: Readonly<Partial<Record<SettingsTab, CategoryId>>> = { behavior: 'nodes' }

export function visibleCategories(ctx: PlatformContext): SettingsCategory[] {
  return SETTINGS_CATEGORIES.filter((category) => !category.when || category.when(ctx))
}

/** Visible categories bucketed by group, in display order; empty groups are dropped. */
export function groupedCategories(ctx: PlatformContext): { id: CategoryGroup; label: string; items: SettingsCategory[] }[] {
  const visible = visibleCategories(ctx)
  return CATEGORY_GROUPS.map((group) => ({
    id: group.id,
    label: group.label(),
    items: visible.filter((category) => category.group === group.id),
  })).filter((group) => group.items.length > 0)
}

export function paneOf(id: CategoryId): SettingsPane {
  const resolved = SETTINGS_TAB_ALIASES[id] ?? id
  return SETTINGS_PANES.find((pane) => pane.id === resolved) ?? SETTINGS_PANES[0]!
}

/** Panes of a category that exist on this platform. */
export function visiblePanes(category: SettingsCategory, ctx: PlatformContext): SettingsPane[] {
  return category.panes.map(paneOf).filter((pane) => !pane.when || pane.when(ctx))
}

/** The page that shows a tab. Pane ids (`tun`) and legacy names (`behavior`) resolve to their page. */
export function categoryOf(tab: SettingsTab): SettingsCategory {
  if (tab === 'home') return SETTINGS_CATEGORIES[0]!
  const resolved = SETTINGS_TAB_ALIASES[tab] ?? tab
  return (
    SETTINGS_CATEGORIES.find((category) => category.id === resolved || category.panes.includes(resolved)) ?? SETTINGS_CATEGORIES[0]!
  )
}
export interface SettingsEntryDependency {
  /** Prerequisite `data-setting` id to highlight when the target row is conditionally hidden. */
  setting: string
  /** User-facing guidance explaining how to reveal the target row. */
  hint: () => string
}

export interface SettingsEntry {
  /** Rendered as `data-setting` on the row. */
  id: string
  tab: CategoryId
  title: () => string
  /** Shown in search results. Rows whose title says enough keep their explanation only here (R7). */
  description?: () => string
  /** Extra search terms (including those of explanations the page no longer prints, R7): mihomo keys and English words, so both audiences find it. */
  keywords?: string
  when?: (ctx: PlatformContext) => boolean
  /** Prerequisite toggle or mode when this row is conditionally hidden inside its pane (R7). */
  requires?: SettingsEntryDependency
  /** Opens the network check dialog on this tab instead of jumping to a row (no settings row exists). */
  opensNetworkCheck?: NetworkCheckTab
}

const windowsTakeover = (ctx: PlatformContext) => desktopTakeover(ctx) && ctx.windows
const mac = (ctx: PlatformContext) => desktop(ctx) && ctx.mac
const linuxTakeover = (ctx: PlatformContext) => desktopTakeover(ctx) && ctx.linux
const notCompact = (ctx: PlatformContext) => !ctx.compact
const autostartSupported = (ctx: PlatformContext) => !ctx.server && desktop(ctx) && ctx.autostartAvailable !== false
const mihomoKernelManageable = (ctx: PlatformContext) => !ctx.ios && ctx.edition !== 'rust'
const debugLogEnabled = (ctx: PlatformContext) => ctx.debugLogging !== false
const KILL_SWITCH_KEYWORDS =
  'kill switch killswitch leak block fail-closed 断网保护 防泄漏 阻断 局域网 打印机 NAS 设备 allow lan printer devices'

export const SETTINGS_INDEX: readonly SettingsEntry[] = [
  // 外观
  { id: 'theme', tab: 'appearance', title: () => tr('主题'), description: () => tr('浅色、深色或跟随系统'), keywords: 'theme dark light 深色 浅色 外观' },
  { id: 'palette', tab: 'appearance', title: () => tr('配色方案'), description: () => tr('碧潮、晴空蓝、星夜靛、暖砂陶、绯莓、墨韵、新年'), keywords: 'palette color scheme accent 配色 颜色 外观 碧潮 晴空蓝 星夜靛 暖砂陶 绯莓 墨韵 新年 红金 节庆 newyear new year 明暗模式 自由组合 适配 系统 原生界面 light dark native' },
  {
    id: 'density',
    tab: 'appearance',
    title: () => tr('界面密度'),
    description: () => tr('自动、紧凑、标准或宽松'),
    keywords: 'density compact standard comfortable spacing size 密度 紧凑 标准 宽松 间距 行高 屏幕分辨率 缩放倍率 窗口大小 resolution scaling window size 固定 本机 fixed',
    when: (ctx) => desktop(ctx) && !ctx.compact,
  },
  // 通用
  { id: 'language', tab: 'general', title: () => tr('界面语言'), description: () => t('settings.language.detail'), keywords: 'language english 中文 语言' },
  { id: 'shortcuts', tab: 'general', title: () => tr('键盘快捷键'), description: () => tr('应用内快捷键与全局快捷键'), keywords: 'shortcut hotkey keyboard 快捷键 热键 全局 命令面板 搜索聚焦 快速清除 command palette 后台 隐藏 默认 不绑定 background hidden unbound', when: notCompact },
  { id: 'auto-connect', tab: 'general', title: () => tr('打开时自动启动内核'), keywords: 'auto connect start launch retry 自动连接 连续失败 停止重试', when: localApp },
  { id: 'autostart', tab: 'general', title: () => tr('开机自启'), description: () => tr('登录系统后自动运行 Billow'), keywords: 'autostart login boot 开机', when: autostartSupported },
  {
    id: 'silent-start',
    tab: 'general',
    title: () => tr('静默启动'),
    keywords: 'silent tray 托盘',
    when: autostartSupported,
    requires: { setting: 'autostart', hint: () => tr('请先开启「开机自启」') },
  },
  { id: 'close-to-tray', tab: 'general', title: () => tr('关闭时最小化到托盘'), keywords: 'tray close minimize quit background 托盘 退出 后台运行 托盘菜单 exit', when: (ctx) => !ctx.server && desktop(ctx) },
  {
    id: 'release-ui',
    tab: 'general',
    title: () => tr('关闭窗口时释放界面'),
    keywords: 'lightweight memory 轻量 内存',
    when: (ctx) => !ctx.server && desktop(ctx),
    requires: { setting: 'close-to-tray', hint: () => tr('请先开启「关闭时最小化到托盘」') },
  },
  { id: 'tray-speed', tab: 'general', title: () => tr('状态栏显示实时速率'), description: () => t('settings.behavior.traySpeedDetail'), keywords: 'tray menu bar speed traffic macos 状态栏 菜单栏 速率 网速', when: mac },
  {
    id: 'floating-window',
    tab: 'general',
    title: () => tr('桌面悬浮状态窗'),
    description: () => tr('在桌面显示紧凑置顶网速小窗，主窗口最小化或释放界面内存后仍可独立运行'),
    keywords: 'floating window status speed overlay widget always on top windows linux wayland 悬浮 悬浮窗 网速 小窗 置顶 状态窗 桌面',
    when: (ctx) => !ctx.server && desktop(ctx) && (ctx.windows || ctx.linux),
  },
  { id: 'custom-nodes', tab: 'general', title: () => tr('自建节点与落地'), description: () => tr('在配置页管理独立自建节点、链式代理与落地分流规则；关闭后隐藏入口并停止注入'), keywords: 'custom node chain landing 自建 节点 链式 落地 分流 停用 隐藏 disable hide' },
  {
    id: 'tailscale-feature',
    tab: 'general',
    title: () => 'Tailscale',
    description: () => tr('开启后显示 Tailscale 设置分类与首页状态入口，支持内置节点、托管分流与官方共存'),
    keywords: '授权 拓扑 peer topology authorization tailscale tailnet magicdns ts.net feature toggle switch 共存 组网 开关 功能 首页 官方客户端 home entry official client',
  },
  {
    id: 'cli-shims',
    tab: 'developer',
    title: () => tr('CLI 命令托管（Shim）'),
    description: () => tr('为 claude、codex、git、curl 等常用 CLI 创建透明代理托管入口'),
    keywords: 'cli shim billow run path doctor sync claude codex cursor gemini git curl 终端 命令 托管 直通 严格模式 环境体检 同步托管入口',
    when: (ctx) => !ctx.server && desktop(ctx),
  },
  {
    id: 'mcp-server',
    tab: 'developer',
    title: () => tr('MCP 运维服务'),
    description: () => tr('三层权限档位、脱敏响应与高危确认门禁，支持 stdio 与本地 HTTP 传输'),
    keywords: 'mcp server json-rpc readonly controlled_write full_ops audit token bearer claude cursor codex 运维 权限 审计',
    when: developerVisible,
  },
  {
    id: 'mcp-stdio',
    tab: 'developer',
    title: () => tr('CLI stdio 传输（billow mcp）'),
    description: () => tr('供本地 AI 客户端直接拉起，经当前用户本机受鉴权 IPC 通信，不开放网络端口'),
    keywords: 'mcp stdio ipc billow mcp pipe socket 命令行 传输',
    when: (ctx) => !ctx.server && desktop(ctx),
  },
  {
    id: 'mcp-http',
    tab: 'developer',
    title: () => tr('本地 HTTP 服务'),
    description: () => tr('默认关闭；强制仅监听 127.0.0.1 并要求 Bearer Token 鉴权'),
    keywords: 'mcp http streamable 127.0.0.1 bearer token port 端点 令牌 本地服务',
    when: developerVisible,
  },
  // 系统代理
  { id: 'system-proxy', tab: 'proxy', title: () => tr('启用系统代理'), keywords: 'system proxy 系统代理 浏览器 应用 系统设置 browser apps', when: desktopTakeover },
  { id: 'proxy-guard', tab: 'proxy', title: () => tr('系统代理守卫'), description: () => tr('定期核查系统代理是否被外部修改并自动恢复'), keywords: 'system proxy guard protect restore 守卫 守护 保护 恢复 其他程序 改动 other program change', when: desktopTakeover },
  { id: 'proxy-mode', tab: 'proxy', title: () => tr('代理模式'), description: () => tr('手动或 PAC'), keywords: 'pac manual mode url http https socks mixed port 混合端口 脚本 网址', when: desktopTakeover },
  {
    id: 'pac-script',
    tab: 'proxy',
    title: () => tr('PAC 脚本'),
    description: () => tr('决定哪些网址走代理的 JavaScript 脚本'),
    keywords: 'pac script',
    when: desktopTakeover,
    requires: { setting: 'proxy-mode', hint: () => tr('请先将代理模式切换为 PAC') },
  },
  { id: 'proxy-host', tab: 'proxy', title: () => tr('代理主机'), keywords: 'host 127.0.0.1', when: desktopTakeover },
  { id: 'proxy-bypass', tab: 'proxy', title: () => tr('代理绕过列表'), description: () => tr('访问这些地址时不经过代理，例如局域网与本机'), keywords: 'bypass exclude 绕过 直连 局域网', when: desktopTakeover },
  {
    id: 'copy-proxy-env',
    tab: 'proxy',
    title: () => tr('终端代理命令'),
    description: () => tr('复制可在终端执行的代理环境变量'),
    keywords: 'terminal shell command line env environment variable export http_proxy https_proxy all_proxy copy 终端 命令行 环境变量 复制 端口',
    when: desktopTakeover,
  },
  { id: 'uwp', tab: 'proxy', title: () => tr('UWP 工具'), keywords: 'uwp loopback windows store 回环', when: windowsTakeover },
  // TUN
  { id: 'tun', tab: 'tun', title: () => tr('启用 TUN'), keywords: 'tun vpn 虚拟网卡 接管 命令行 忽略系统代理 所有应用 流量 授权 command line all traffic permission', when: desktopTakeover },
  {
    id: 'win-service',
    tab: 'tun',
    title: () => tr('后台服务模式'),
    description: () => tr('安装 Windows 系统服务托管内核，开启 TUN 免反复 UAC 弹窗'),
    keywords: 'windows service mode uac scm tun 后台 服务 免提权 弹窗 托管 授权 authorization',
    when: windowsTakeover,
  },
  { id: 'tun-linux-auth', tab: 'tun', title: () => tr('Linux TUN 权限授权'), description: () => tr('检查 /dev/net/tun 与内核网络能力，支持图形授权或复制终端命令'), keywords: 'linux tun pkexec setcap getcap cap_net_admin 权限 授权 提权', when: linuxTakeover },
  { id: 'tun-stack', tab: 'tun', title: () => tr('协议栈'), keywords: 'stack gvisor system mixed mips 内置 用户态 防火墙 Mips userspace firewall', when: desktopTakeover },
  { id: 'tun-auto-route', tab: 'tun', title: () => tr('自动设置路由'), keywords: 'auto-route route 路由 接管 流量 手动配置 manual traffic', when: desktopTakeover },
  { id: 'tun-strict-route', tab: 'tun', title: () => tr('严格路由'), keywords: 'strict-route dns leak 泄漏', when: desktopTakeover },
  { id: 'tun-auto-detect', tab: 'tun', title: () => tr('自动选择出口网卡'), keywords: 'auto-detect-interface 绕回 回环 loop', when: desktopTakeover },
  { id: 'tun-dns-hijack', tab: 'tun', title: () => tr('DNS 劫持'), description: () => tr('把发往这些地址的 DNS 查询交给内核'), keywords: 'dns-hijack', when: tunEditable },
  { id: 'tun-mtu', tab: 'tun', title: () => 'MTU', keywords: 'mtu 大包 调小 1400 packet', when: tunEditable },
  { id: 'tun-device', tab: 'tun', title: () => tr('网卡名称'), keywords: 'device utun 内核决定 自动 macOS name', when: desktopTakeover },
  { id: 'tun-route-exclude', tab: 'tun', title: () => tr('不走 TUN 的地址'), description: () => tr('这些 IP 或网段绕过 TUN，例如局域网 192.168.0.0/16'), keywords: 'route-exclude-address 排除', when: tunEditable },
  { id: 'tun-route-include', tab: 'tun', title: () => tr('只让这些地址走 TUN'), keywords: 'route-address IP 网段 其余不接管 cidr range', when: desktopTakeover },
  {
    id: 'tun-auto-exclude-vpn',
    tab: 'tun',
    title: () => tr('自动排除活跃 VPN 虚拟网卡'),
    description: () => tr('自动识别并绕过活跃 VPN 虚拟网卡路由，降低共存冲突'),
    keywords: 'vpn coexistence exclude virtual adapter wireguard tailscale corporate 共存 排除 虚拟网卡',
    when: desktopTakeover,
  },
  {
    id: 'tun-vpn-exclude-cidrs',
    tab: 'tun',
    title: () => tr('VPN / 私网排除网段'),
    description: () => tr('自定义不走 TUN 的企业 VPN 或私有网段'),
    keywords: 'vpn exclude cidr private subnet corporate 网段 排除 企业',
    when: desktopTakeover,
  },
  {
    id: 'app-routing-entry',
    tab: 'tun',
    title: () => tr('应用分流'),
    description: () => tr('在「规则 › 应用」管理逐应用规则、MSIX、共享运行时过滤与大流量副通道'),
    keywords: 'app routing app split process exclude include bypass direct installed apps split lane msix shared runtime cmdline cwd 分应用 分进程 进程名 进程分流 应用分流 排除直连 仅代理指定应用 绕过 仅代理 已安装应用 管理 自动排除 内核进程 manual path 副通道 共享运行时 规则 静态节点',
    when: desktopTakeover,
  },
  // Kill Switch (R5): desktop TUN takeover keeps it with TUN; VPN platforms show it on the network page.
  {
    id: 'kill-switch',
    tab: 'tun',
    title: () => 'Kill Switch',
    description: () => tr('内核意外退出时阻断全部流量，防止真实 IP 泄漏'),
    keywords: KILL_SWITCH_KEYWORDS,
    when: desktopTakeover,
  },
  {
    id: 'persistent-kill-switch',
    tab: 'tun',
    title: () => tr('Windows 持久化 WFP 网络锁'),
    description: () => tr('基于微软原生用户态 WFP，服务停止、崩溃或系统重启后仍持续阻断直连泄漏'),
    keywords: 'wfp persistent kill switch fwpuclnt fail-closed 持久化 网络锁 断网保护 防泄漏',
    when: (ctx) => !ctx.server && windowsTakeover(ctx),
  },
  {
    id: 'kill-switch-offline-lan',
    tab: 'tun',
    title: () => tr('防泄漏离线时放行内网白名单直连'),
    description: () => tr('默认关闭；仅按权重放行全局内网白名单交集，53/853/IPv6 阻断仍优先'),
    keywords: 'wfp persistent kill switch offline lan nas whitelist 离线 内网 白名单',
    when: (ctx) => !ctx.server && windowsTakeover(ctx),
    requires: { setting: 'persistent-kill-switch', hint: () => tr('请先开启「Windows 持久化 WFP 网络锁」') },
  },
  {
    id: 'emergency-unlock-all',
    tab: 'tun',
    title: () => tr('紧急解除网络锁'),
    description: () => tr('清除全部持久化 WFP 规则并重置网络锁与 Block 规则（billow-service unlock-all）'),
    keywords: 'unlock-all emergency wfp reset 紧急 解锁 网络锁 恢复联网',
    when: (ctx) => !ctx.server && windowsTakeover(ctx),
  },
  {
    id: 'kill-switch-vpn',
    tab: 'network',
    title: () => tr('VPN 断开时阻断网络'),
    description: () => tr('内核意外退出时阻断全部流量，防止真实 IP 泄漏'),
    keywords: KILL_SWITCH_KEYWORDS,
    when: (ctx) => !desktopTakeover(ctx),
  },
  // Tailscale 专属工作区
  {
    id: 'tailscale',
    tab: 'tailscale',
    title: () => 'Tailscale',
    description: () => tr('内置节点、授权、托管分流、Peer 拓扑与官方共存'),
    keywords: 'tailnet magicdns ts.net 100.64.0.0/10 vpn 共存 组网 旁路 软路由 headscale auth-key auth key 入网密钥 yaml 模板 浏览器登录',
    requires: { setting: 'tailscale-feature', hint: () => tr('请先开启「Tailscale」') },
  },
  {
    id: 'tailscale-routing',
    tab: 'tailscale',
    title: () => tr('Tailnet 托管分流与 MagicDNS'),
    description: () => tr('一键托管 Tailnet 网段分流、子网路由与 MagicDNS 解析'),
    keywords: 'tailscale tailnet routing magicdns ts.net subnet nameserver-policy 托管 分流 子网 路由 ipv6 cidr headscale 规则预览 流量 域名解析 绑定节点 不改动 订阅 自定义规则 bound node custom rules',
    requires: { setting: 'tailscale-feature', hint: () => tr('请先开启「Tailscale」') },
  },
  {
    id: 'tailscale-peers',
    tab: 'tailscale',
    title: () => tr('Tailscale 设备与 Peer 拓扑'),
    description: () => tr('查看本机 Tailnet 状态、Peer 路径、连通验证与退出重置'),
    keywords: 'tailscale peer topology ping derp p2p lan exit-node logout 拓扑 探活 连通 出口 退出 magicdns 测通 ip 主机名 中继',
    requires: { setting: 'tailscale-feature', hint: () => tr('请先开启「Tailscale」') },
  },
  {
    id: 'tailscale-coexistence',
    tab: 'tailscale',
    title: () => tr('Tailscale 官方客户端共存'),
    description: () => tr('为本机或软路由配置绕过 Billow 的 Tailscale 地址范围'),
    keywords: 'tailscale coexistence official app 共存 官方客户端 旁路 单 VPN single vpn',
    requires: { setting: 'tailscale-feature', hint: () => tr('请先开启「Tailscale」') },
  },
  // 网络
  { id: 'mixed-port', tab: 'network', title: () => tr('混合代理端口'), keywords: 'mixed-port port http socks5 系统代理 端口 7890 共用 shared' },
  { id: 'extra-ports', tab: 'network', title: () => tr('更多端口与出口'), description: () => tr('SOCKS / HTTP 端口、出口网卡与路由标记'), keywords: 'socks-port port redir tproxy interface-name routing-mark 网卡 端口 单独 入站 socks5 指定网卡 代理流量 separate inbound proxy traffic', when: desktop },
  { id: 'allow-lan', tab: 'network', title: () => tr('局域网连接'), keywords: 'allow-lan lan share 共享 局域网 允许 同一网络 同网设备 其他设备 本机代理 same network devices' },
  {
    id: 'lan-access',
    tab: 'network',
    title: () => tr('访问控制'),
    description: () => tr('访问认证与允许的设备'),
    keywords: 'authentication lan-allowed-ips password 密码 认证',
    requires: { setting: 'allow-lan', hint: () => tr('请先开启「局域网连接」') },
  },
  {
    id: 'lan-guard',
    tab: 'network',
    title: () => tr('局域网暴露防护'),
    description: () => tr('公用或未受信任网络下自动临时收窄局域网端口至 127.0.0.1，不改写原配置'),
    keywords: 'lan exposure guard public trusted narrow 127.0.0.1 firewall 局域网 暴露 防护 公用网络 信任网络 收窄',
    when: (ctx) => !ctx.server && desktop(ctx),
  },
  {
    id: 'custom-inbounds',
    tab: 'developer',
    title: () => tr('自定义本地入口'),
    description: () => tr('管理最多 16 个独立 Mixed / SOCKS5 / HTTP 本地入口并绑定出站目标'),
    keywords: 'custom inbound listeners mixed socks5 http port auth fail-closed firewall 自定义 本地入口 多入口 端口 认证',
    when: developerVisible,
  },
  {
    id: 'wsl-proxy',
    tab: 'developer',
    title: () => tr('WSL 2 代理通道'),
    description: () => tr('自动探测 WSL 2 NAT/Mirrored 模式与虚拟网卡，一键复制 Shell 代理变量'),
    keywords: 'wsl wsl2 nat mirrored vethernet socks5h http_proxy firewall 虚拟网卡 通道 环境变量',
    when: (ctx) => !ctx.server && windowsTakeover(ctx),
  },
  { id: 'ipv6', tab: 'network', title: () => 'IPv6', description: () => tr('解析并连接 IPv6 地址'), keywords: 'ipv6' },
  { id: 'tcp-concurrent', tab: 'network', title: () => tr('TCP 并发'), description: () => tr('同时连接多个解析结果，取最快的一个'), keywords: 'tcp-concurrent' },
  { id: 'keep-alive', tab: 'network', title: () => tr('TCP 保活'), keywords: 'keep-alive-interval 保活 省电 空闲连接 心跳 间隔 idle heartbeat', when: desktop },
  {
    id: 'wifi-scene',
    when: localApp,
    tab: 'network',
    title: () => tr('网络场景自动化'),
    description: () => tr('按 Wi-Fi、网关、CIDR、网卡、DNS 后缀或网络类别按顺序自动切换配置、模式、节点或断开'),
    keywords: 'wifi ssid cellular wired gateway cidr interface vpn dns suffix windows category trusted scene rule automation on-demand NEOnDemandRule 场景 自动化 所在网络 规则 受信任 旁路由 软路由 按需 蜂窝 有线 网关 子网 网卡 后缀 类别',
  },
  { id: 'process-mode', tab: 'network', title: () => tr('进程匹配'), keywords: 'find-process-mode process 进程 识别 应用 连接页 进程规则 identify app rules', when: desktopTakeover },
  // 节点与订阅；域名嗅探在 DNS 子页
  { id: 'node-switch', tab: 'nodes', title: () => tr('切换节点后重连'), keywords: 'reconnect close connections interrupt downloads calls 断开 中断 下载 通话 已有连接' },
  { id: 'test-url', tab: 'nodes', title: () => tr('测速地址'), description: () => tr('测试节点延迟时请求的网址'), keywords: 'url test delay latency 延迟 测速' },
  { id: 'test-timeout', tab: 'nodes', title: () => tr('测速超时（毫秒）'), keywords: 'timeout ms 超时' },
  {
    id: 'test-mode',
    tab: 'nodes',
    title: () => tr('延迟测速模式'),
    description: () => tr('选择 HTTP 测速、TCPing 握手或 HTTP 失败自动回退 TCPing'),
    keywords: 'tcping tcp ping http fallback delay mode 延迟 测速 模式 回退 握手 测速地址 请求 端到端 受限 request end-to-end latency',
  },
  {
    id: 'test-concurrency',
    tab: 'nodes',
    title: () => tr('测速并发数'),
    description: () => tr('同时测速的节点数量（1–32）'),
    keywords: 'concurrency parallel batch delay test 并发 测速 默认 default',
  },
  {
    id: 'group-test-urls',
    tab: 'nodes',
    title: () => tr('单代理组测速地址'),
    description: () => tr('为指定代理组覆盖全局测速 URL'),
    keywords: 'group test url per-group override 单组 分组 测速 地址 流媒体 AI streaming',
  },
  { id: 'unified-delay', tab: 'nodes', title: () => tr('统一延迟'), keywords: 'unified-delay latency handshake 延迟 握手耗时' },
  { id: 'sniffer', tab: 'dns', title: () => tr('域名嗅探'), description: () => tr('从 HTTP / TLS / QUIC 流量中识别域名，让按域名分流在 IP 直连时也生效'), keywords: 'sniffer sniff 嗅探' },
  {
    id: 'sniffer-options',
    tab: 'dns',
    title: () => tr('嗅探选项'),
    description: () => tr('嗅探端口、强制与跳过的域名'),
    keywords: 'sniff ports force-domain skip-domain override-destination',
    requires: { setting: 'sniffer', hint: () => tr('请先开启「域名嗅探」') },
  },
  { id: 'subscription-ua', tab: 'nodes', title: () => tr('订阅 User-Agent'), keywords: 'user-agent ua subscription edit info 订阅 编辑信息 更新订阅 默认值 单独设置 default' },
  {
    id: 'insecure-node-marks',
    tab: 'nodes',
    title: () => tr('标记不安全节点'),
    description: () => tr('在代理页标出跳过证书验证、明文传输或弱加密的节点'),
    keywords: 'insecure skip-cert-verify allowinsecure tls plaintext cipher security 不安全 证书 明文 加密 安全 代理页',
  },
  {
    id: 'node-probe',
    tab: 'nodes',
    title: () => tr('允许按节点检测'),
    description: () => tr('在节点和分组菜单中检测服务可用性，不改变当前选择'),
    keywords: 'probe per node service check unlock hidden port reconnect 按节点 检测 探测 解锁 隐藏探测端口 重新连接 无需切换 本机',
  },
  {
    id: 'exit-guard',
    tab: 'nodes',
    title: () => tr('AI 与出口风控守护'),
    description: () => tr('默认关闭；巡检出口国家、ChatGPT/Claude/Gemini 可用性与风险漂移，支持告警、熔断、切备与桌面通知'),
    keywords: 'exit guard ai chatgpt claude gemini drift failover circuit break notification 风控 守护 出口 漂移 熔断 切备 桌面通知',
    when: (ctx) => !ctx.server && desktop(ctx),
  },
  // DNS
  { id: 'dns-override', tab: 'dns', title: () => tr('DNS 覆写'), keywords: 'dns override 覆写 全局 DNS 配置文件 TUN 兜底 global profile fallback Hosts 映射 预存 mapping' },
  { id: 'dns-mode', tab: 'dns', title: () => tr('域名映射模式'), keywords: 'enhanced-mode fake-ip redir-host normal 解析方式 虚拟地址 真实 IP 兼容性 resolution' },
  { id: 'dns-nameserver', tab: 'dns', title: () => tr('主 DNS 服务器'), description: () => tr('默认用于解析所有域名，支持 DoH / DoT / DoQ'), keywords: 'nameserver 上游服务器 upstream' },
  { id: 'dns-default-nameserver', tab: 'dns', title: () => tr('引导 DNS'), description: () => tr('只用 IP 形式，用于解析 DoH 等服务器自身的域名'), keywords: 'default-nameserver bootstrap 上游服务器 upstream IP' },
  { id: 'dns-proxy-nameserver', tab: 'dns', title: () => tr('节点域名解析'), description: () => tr('解析代理节点服务器地址'), keywords: 'proxy-server-nameserver' },
  {
    id: 'dns-proxy-nameserver-policy',
    tab: 'dns',
    title: () => tr('节点域名解析策略'),
    description: () => tr('为特定节点域名指定解析服务器'),
    keywords: 'proxy-server-nameserver-policy proxy nameserver policy 节点 域名 策略',
  },
  { id: 'dns-direct-nameserver', tab: 'dns', title: () => tr('直连域名解析'), description: () => tr('直连出站使用；留空则用主 DNS'), keywords: 'direct-nameserver' },
  { id: 'dns-fallback', tab: 'dns', title: () => tr('备用 DNS'), description: () => tr('可选，海外服务器；留空则不启用'), keywords: 'fallback' },
  {
    id: 'dns-fallback-filter',
    tab: 'dns',
    title: () => tr('备用 DNS 过滤'),
    description: () => tr('配置 fallback-filter（GeoIP、IP CIDR、域名与 GeoSite）'),
    keywords: 'fallback-filter fallback filter geoip geoip-code ipcidr geosite domain 备用 过滤 污染',
  },
  { id: 'dns-policy', tab: 'dns', title: () => tr('域名解析策略'), description: () => tr('按域名或规则集指定上游 DNS，避免国内外分流污染'), keywords: 'nameserver-policy geosite 分流' },
  { id: 'dns-respect-rules', tab: 'dns', title: () => tr('遵循分流规则'), description: () => tr('DNS 查询也按分流规则走代理或直连（respect-rules）'), keywords: 'respect-rules' },
  { id: 'dns-direct-follow', tab: 'dns', title: () => tr('直连遵循解析策略'), description: () => tr('直连出站解析域名时优先匹配解析策略'), keywords: 'direct-nameserver-follow-policy' },
  { id: 'dns-use-hosts', tab: 'dns', title: () => tr('使用 hosts'), description: () => tr('启用配置与自定义的静态域名映射（use-hosts）'), keywords: 'use-hosts hosts' },
  { id: 'dns-system-hosts', tab: 'dns', title: () => tr('读取系统 Hosts'), description: () => tr('同时读取系统的 hosts 文件（use-system-hosts）'), keywords: 'use-system-hosts hosts' },
  { id: 'dns-hosts', tab: 'dns', title: () => tr('自定义 Hosts'), description: () => tr('把域名固定解析到指定的 IP 或域名'), keywords: 'hosts 映射' },
  {
    id: 'dns-fake-ip-range',
    tab: 'dns',
    title: () => tr('Fake-IP 地址段'),
    keywords: 'fake-ip-range 虚拟地址池 本地网络 冲突 pool conflict',
    requires: { setting: 'dns-mode', hint: () => tr('请先将域名映射模式切换为 Fake-IP') },
  },
  {
    id: 'dns-fake-ip-range6',
    tab: 'dns',
    title: () => tr('Fake-IP IPv6 地址段'),
    keywords: 'fake-ip-range6 ipv6 fake-ip range6 虚拟地址池 可选 optional pool',
    requires: { setting: 'dns-mode', hint: () => tr('请先将域名映射模式切换为 Fake-IP') },
  },
  {
    id: 'dns-filter-mode',
    tab: 'dns',
    title: () => tr('过滤列表模式'),
    keywords: 'fake-ip-filter-mode blacklist whitelist',
    requires: { setting: 'dns-mode', hint: () => tr('请先将域名映射模式切换为 Fake-IP') },
  },
  {
    id: 'dns-fake-ip-filter',
    tab: 'dns',
    title: () => tr('Fake-IP 过滤'),
    description: () => tr('不返回虚拟地址的域名，如 *.lan'),
    keywords: 'fake-ip-filter',
    requires: { setting: 'dns-mode', hint: () => tr('请先将域名映射模式切换为 Fake-IP') },
  },
  { id: 'dns-listen', tab: 'dns', title: () => tr('DNS 监听地址'), keywords: 'listen 53 1053 内核内部 端口 internal port' },
  { id: 'dns-ipv6', tab: 'dns', title: () => tr('IPv6 解析'), description: () => tr('允许返回 AAAA 记录'), keywords: 'ipv6 aaaa' },
  { id: 'dns-prefer-h3', tab: 'dns', title: () => tr('DoH 优先 HTTP/3'), keywords: 'prefer-h3 quic 加密 encrypted' },
  { id: 'dns-cache-algorithm', tab: 'dns', title: () => tr('缓存算法'), keywords: 'cache-algorithm lru arc 命中率 内存开销 hit rate memory' },
  {
    id: 'dns-sync-nrpt',
    tab: 'dns',
    title: () => tr('同步 Windows NRPT 分流 DNS'),
    description: () => tr('同步系统 NRPT 规则，优先级：自定义 > NRPT > 内置'),
    keywords: 'nrpt windows dns split magicdns enterprise 企业 分流 同步',
    when: windowsTakeover,
  },
  {
    id: 'dns-intercept-853',
    tab: 'dns',
    title: () => tr('拦截 853 端口加密 DNS 旁路'),
    description: () => tr('拦截 UDP/TCP 853（DoT/DoQ）加密旁路并刷新系统 DNS 缓存'),
    keywords: '853 dot doq dns bypass intercept 加密 旁路 拦截',
    when: desktopTakeover,
  },
  {
    id: 'dns-fail-closed',
    tab: 'dns',
    title: () => tr('严格 DNS Fail-Closed'),
    description: () => tr('上游 DNS 解析异常时严格阻断，不回退直连'),
    keywords: 'dns fail-closed leak block 严格 阻断 防泄漏',
    when: desktopTakeover,
  },
  {
    id: 'dns-block-ipv6',
    tab: 'dns',
    title: () => tr('IPv6 防泄漏阻断'),
    description: () => tr('数据面阻断 + AAAA 抑制（Windows 含 WFP 三层联动），优先于 IPv6 白名单'),
    keywords: 'ipv6 block aaaa leak wfp three layer 三层 防泄漏 阻断',
    when: desktopTakeover,
  },
  { id: 'dns-flush-fakeip', tab: 'dns', title: () => tr('清除 FakeIP 缓存'), keywords: 'flush fakeip cache 缓存 虚拟地址 映射错乱 换节点 网站 打不开 mapping website' },
  { id: 'dns-flush', tab: 'dns', title: () => tr('清除 DNS 缓存'), description: () => tr('让内核重新解析所有域名'), keywords: 'flush dns cache 缓存' },
  { id: 'dns-query', tab: 'dns', title: () => tr('DNS 查询'), description: () => tr('用内核当前的 DNS 配置解析域名，查看记录与耗时'), keywords: 'lookup resolve nslookup dig compare direct proxy 查询 对照 直连' },
  // 内核
  { id: 'kernel-engine', tab: 'kernel', title: () => tr('内核引擎'), description: () => tr('查看当前发行版内核与运行状态'), keywords: 'engine kernel mihomo rust extension 引擎 内核 状态 扩展' },
  { id: 'kernel-channel', tab: 'kernel', title: () => tr('更新渠道'), description: () => tr('预览版更新更快，可能不稳定；切换后下次连接生效'), keywords: 'channel stable preview alpha 预览', when: mihomoKernelManageable },
  { id: 'kernel-update', tab: 'kernel', title: () => tr('检查更新'), keywords: 'kernel update mihomo 内核版本 更新 手动检查新版本 installed version', when: mihomoKernelManageable },
  { id: 'log-level', tab: 'kernel', title: () => tr('日志级别'), description: () => tr('指定级别运行时热切换生效'), keywords: 'log-level debug info warning error silent 日志 静默 配置中 profile' },
  { id: 'effective-config', tab: 'kernel', title: () => tr('生效配置'), description: () => tr('订阅、覆写与 Billow 设置合并后的全部选项，并标出每项来源'), keywords: 'config yaml effective 配置' },
  {
    id: 'external-controller',
    tab: 'kernel',
    title: () => tr('外置控制接口'),
    description: () => tr('按需开放 Clash / Mihomo 控制 API，供 Zashboard、MetaCubeXD 等第三方面板连接'),
    keywords: 'external-controller external controller api zashboard metacubexd yacd secret cors lan 外置 控制 接口 面板 密钥 内部回环 监听 loopback listen',
    when: (ctx) => desktop(ctx) || Boolean(ctx.server),
  },
  { id: 'kernel-restart', tab: 'kernel', title: () => tr('重启内核'), keywords: 'restart 重启 当前配置 VPN 代理 TUN 出站模式保持不变 outbound mode' },
  {
    id: 'kernel-gc',
    tab: 'kernel',
    title: () => tr('回收内存'),
    keywords: 'gc memory 内存 释放 空闲 过期 DNS 缓存 release idle expired cache',
    when: debugLogEnabled,
    requires: { setting: 'log-level', hint: () => tr('请先将日志级别切换为调试（debug）') },
  },
  { id: 'kernel-reset', tab: 'kernel', title: () => tr('全部跟随配置'), description: () => tr('将已覆盖的内核选项恢复为跟随配置'), keywords: 'reset follow 恢复 覆盖 覆盖项 override 高级与维护 内核选项 配置文件 kernel options profile' },
  // 首页与统计
  { id: 'exit-ip', tab: 'stats', title: () => tr('自动查询出口 IP'), description: () => tr('开启后在首页显示出口 IP 卡片并自动查询，关闭时隐藏'), keywords: 'exit ip 出口 ip.sb ipinfo 连接 切换节点 备用 fallback switch' },
  {
    id: 'exit-ip-details',
    tab: 'stats',
    title: () => tr('出口 IP 详情'),
    description: () => tr('查询出口 IP 时额外显示机构、IP 类型、风险与国旗（多一次第三方查询）'),
    keywords: 'exit ip asn risk type flag ipapi proxycheck purity datacenter residential 纯净度 风险 机房 住宅 国旗',
  },
  { id: 'traffic-history', tab: 'stats', title: () => tr('流量历史'), keywords: 'traffic history stats usage export csv json 流量 统计 导出 按天 配置 代理组 节点 用量 本机 保留 daily profile group node retention' },
  {
    id: 'traffic-insights',
    tab: 'stats',
    title: () => tr('流量洞察'),
    description: () => tr('按应用、域名和节点统计用量，并记录三者的关联；仅存于本机，保留 30 天'),
    keywords: 'insights app domain node link top ranking proxy ratio 洞察 应用 域名 节点 关联 排行 占比',
    requires: { setting: 'traffic-history', hint: () => tr('请先开启「流量历史」') },
  },
  {
    id: 'home-today-usage',
    tab: 'stats',
    title: () => tr('首页今日用量'),
    description: () => tr('在首页显示今天的上传与下载用量'),
    keywords: 'today usage home card 今日 用量 首页',
    requires: { setting: 'traffic-history', hint: () => tr('请先开启「流量历史」') },
  },
  // 网络诊断 (R1, R2): search results open the network check dialog directly; no settings row is rendered.
  {
    id: 'service-check',
    tab: 'general',
    title: () => tr('服务可用性检测'),
    description: () => tr('检测 ChatGPT、Netflix 等服务在当前出口能否使用'),
    keywords: 'service unlock streaming netflix chatgpt claude gemini disney spotify tiktok steam youtube 解锁 流媒体 可用性 检测',
    opensNetworkCheck: 'services',
  },
  {
    id: 'leak-test',
    tab: 'general',
    title: () => tr('泄漏检测'),
    description: () => tr('检查 DNS、IPv6 与 WebRTC 是否绕过代理'),
    keywords: 'leak dns ipv6 webrtc privacy 泄漏 隐私 检测',
    opensNetworkCheck: 'leak',
  },
  // 备份与同步
  { id: 'backup-file', tab: 'backup', title: () => tr('备份文件'), keywords: 'backup export import restore encrypt passphrase password .json age scrypt 备份 导出 导入 恢复 加密 口令 私钥 覆写' },
  { id: 'webdav', tab: 'backup', title: () => 'WebDAV', keywords: 'webdav cloud sync encrypt passphrase upload test connection 云端 同步 加密 口令 上传 恢复 测试连接' },
  {
    id: 'webdav-auto-sync',
    tab: 'backup',
    title: () => tr('WebDAV 自动云同步'),
    description: () => tr('定时双向同步配置、覆写库、规则与收藏，双端冲突自动暂停保护'),
    keywords: 'webdav auto sync cloud conflict keystore keychain 自动 同步 双向 冲突 凭据 检查周期 间隔 后台 定期检查 更新 check interval background',
  },
  // 关于
  { id: 'app-update', tab: 'about', title: () => tr('应用更新'), description: () => tr('启动时检查更新'), keywords: 'update version 更新 版本 自动检查 自动更新 automatic startup', when: localApp },
  {
    id: 'data-dir',
    tab: 'about',
    title: () => tr('数据目录'),
    description: () => tr('打开或复制 Billow 本地配置与数据存储目录'),
    keywords: 'data dir folder path config directory 数据 目录 文件夹 路径 配置 订阅 覆写库 规则 快照 subscription override rules snapshot',
  },
  { id: 'about', tab: 'about', title: () => tr('关于 Billow'), description: () => tr('跨平台代理客户端 · GPL-3.0'), keywords: 'about github license 版本' },
]

/** Plain lower-case substring search over title, description, keywords and category name. */
export function searchSettings(query: string, ctx: PlatformContext): SettingsEntry[] {
  const needle = query.trim().toLowerCase()
  if (!needle) return []
  const tokens = needle.split(/\s+/).filter(Boolean)

  const scored: { entry: SettingsEntry; score: number }[] = []
  for (const entry of SETTINGS_INDEX) {
    const pane = paneOf(entry.tab)
    if ((pane.when && !pane.when(ctx)) || (entry.when && !entry.when(ctx))) continue
    const category = categoryOf(entry.tab)
    const title = entry.title().toLowerCase()
    const haystack = [title, entry.description?.() ?? '', entry.keywords ?? '', category.label(), pane.label()].join(' ').toLowerCase()
    if (!tokens.every((token) => haystack.includes(token))) continue
    // Title hits first, prefix hits before infix ones.
    const score = title.startsWith(needle) ? 0 : title.includes(needle) ? 1 : 2
    scored.push({ entry, score })
  }
  return scored.sort((a, b) => a.score - b.score).map((item) => item.entry)
}

/** Look up a single catalog entry by `data-setting` id. */
export function entryById(id: string): SettingsEntry | undefined {
  return SETTINGS_INDEX.find((item) => item.id === id)
}

/** Where the effective-config viewer and error banners send a mihomo key. */
export function settingFor(id: string): { tab: CategoryId; id: string } | null {
  const entry = entryById(id)
  return entry ? { tab: entry.tab, id: entry.id } : null
}
