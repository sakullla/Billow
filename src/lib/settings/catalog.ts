import { tr } from '../i18n'
import type { NetworkCheckTab, SettingsTab } from '../store'
import type { KernelEngine } from '../types'

/**
 * Settings information architecture (v8): seven categories by purpose, plus
 * opt-in Tailscale, shared by the desktop category bar and the phone list. They
 * own all twelve panes (`SETTINGS_PANES`) and every searchable row
 * (`SETTINGS_INDEX`). Each row carries a stable id that the page renders as
 * `data-setting`, so search results, error banners and the effective-config
 * viewer can jump to the exact row. Pane ids and legacy tab names (`behavior`)
 * stay accepted and resolve to their owning category.
 */

export type CategoryId = Exclude<SettingsTab, 'home' | 'tools'>
/** Groups on the phone root list and the desktop source list. */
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
  /** Panes shown on this page, in order. */
  panes: readonly CategoryId[]
  /** How multi-pane categories present their panes: segmented sub-tabs or flat stacked sections. */
  layout?: 'tabs' | 'stack'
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

export const SETTINGS_PANES: readonly SettingsPane[] = [
  { id: 'general', label: () => tr('常规'), description: () => tr('启动、窗口、语言与功能开关') },
  { id: 'appearance', label: () => tr('外观'), description: () => tr('主题、配色与界面密度') },
  { id: 'stats', label: () => tr('首页与统计'), description: () => tr('出口 IP、流量历史与洞察') },
  { id: 'proxy', label: () => tr('系统代理'), description: () => tr('代理主机、PAC 与绕过列表'), when: (ctx) => !ctx.server && desktopTakeover(ctx) },
  { id: 'tun', label: () => tr('TUN 模式'), description: () => tr('用虚拟网卡接管全部流量'), when: tunEditable },
  { id: 'network', label: () => tr('网络'), description: () => tr('代理端口、局域网、Wi-Fi 场景与 IPv6') },
  { id: 'nodes', label: () => tr('节点与订阅'), description: () => tr('节点切换、延迟测试与订阅') },
  { id: 'dns', label: () => tr('DNS 与嗅探'), description: () => tr('上游服务器、解析策略、Hosts 与域名嗅探') },
  { id: 'tailscale', label: () => 'Tailscale', description: () => tr('内置节点、授权、托管分流、Peer 拓扑与官方共存') },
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
    layout: 'tabs',
    group: 'app',
  },
  {
    id: 'proxy',
    label: () => tr('代理与接管'),
    description: (ctx) => (ctx && applePacketTunnel(ctx) ? tr('隧道路由排除、MTU 与 DNS 劫持') : tr('系统代理与 TUN 虚拟网卡')),
    icon: 'shield',
    panes: ['proxy', 'tun'],
    layout: 'tabs',
    when: tunEditable,
    group: 'connection',
  },
  {
    id: 'network',
    label: () => tr('网络与 DNS'),
    description: () => tr('端口、局域网、Wi-Fi 场景、DNS 与嗅探'),
    icon: 'network',
    panes: ['network', 'dns'],
    layout: 'tabs',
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
    id: 'kernel',
    label: () => tr('内核'),
    description: () => tr('内核版本、日志与运行维护'),
    icon: 'cpu',
    panes: ['kernel'],
    group: 'system',
  },
  {
    id: 'backup',
    label: () => tr('备份与关于'),
    description: () => tr('备份同步、应用更新与数据目录'),
    icon: 'database',
    panes: ['backup', 'about'],
    layout: 'tabs',
    group: 'system',
  },
]

/** Category groups in display order (phone root list and desktop source list). */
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
  if (tab === 'home' || tab === 'tools') return SETTINGS_CATEGORIES[0]!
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
  description?: () => string
  /** Extra search terms: mihomo keys and English words, so both audiences find it. */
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
const KILL_SWITCH_KEYWORDS = 'kill switch killswitch leak block fail-closed 断网保护 防泄漏 阻断'

export const SETTINGS_INDEX: readonly SettingsEntry[] = [
  // 外观
  { id: 'theme', tab: 'appearance', title: () => tr('主题'), description: () => tr('浅色、深色或跟随系统'), keywords: 'theme dark light 深色 浅色 外观' },
  { id: 'palette', tab: 'appearance', title: () => tr('配色方案'), description: () => tr('碧潮、晴空蓝、星夜靛、暖砂陶、绯莓、墨韵'), keywords: 'palette color scheme accent 配色 颜色 外观 碧潮 晴空蓝 星夜靛 暖砂陶 绯莓 墨韵' },
  {
    id: 'density',
    tab: 'appearance',
    title: () => tr('界面密度'),
    description: () => tr('自动、紧凑、标准或宽松'),
    keywords: 'density compact standard comfortable spacing size 密度 紧凑 标准 宽松 间距 行高',
    when: (ctx) => desktop(ctx) && !ctx.compact,
  },
  // 通用
  { id: 'language', tab: 'general', title: () => tr('界面语言'), keywords: 'language english 中文 语言' },
  { id: 'shortcuts', tab: 'general', title: () => tr('键盘快捷键'), keywords: 'shortcut hotkey keyboard 快捷键 热键 全局', when: notCompact },
  { id: 'auto-connect', tab: 'general', title: () => tr('打开时自动启动内核'), keywords: 'auto connect start 自动连接', when: localApp },
  { id: 'autostart', tab: 'general', title: () => tr('开机自启'), keywords: 'autostart login boot 开机', when: autostartSupported },
  {
    id: 'silent-start',
    tab: 'general',
    title: () => tr('静默启动'),
    keywords: 'silent tray 托盘',
    when: autostartSupported,
    requires: { setting: 'autostart', hint: () => tr('请先开启「开机自启」') },
  },
  { id: 'close-to-tray', tab: 'general', title: () => tr('关闭时最小化到托盘'), keywords: 'tray close minimize 托盘', when: (ctx) => !ctx.server && desktop(ctx) },
  {
    id: 'release-ui',
    tab: 'general',
    title: () => tr('关闭窗口时释放界面'),
    keywords: 'lightweight memory 轻量 内存',
    when: (ctx) => !ctx.server && desktop(ctx),
    requires: { setting: 'close-to-tray', hint: () => tr('请先开启「关闭时最小化到托盘」') },
  },
  { id: 'tray-speed', tab: 'general', title: () => tr('状态栏显示实时速率'), description: () => tr('连接后在 macOS 菜单栏显示简洁的实时下行与上行速率'), keywords: 'tray menu bar speed traffic macos 状态栏 菜单栏 速率 网速', when: mac },
  { id: 'custom-nodes', tab: 'general', title: () => tr('自建节点与落地'), description: () => tr('在配置页管理独立自建节点、链式代理与落地分流规则；关闭后隐藏入口并停止注入'), keywords: 'custom node chain landing 自建 节点 链式 落地 分流' },
  {
    id: 'tailscale-feature',
    tab: 'general',
    title: () => 'Tailscale',
    description: () => tr('开启后显示 Tailscale 设置分类与首页状态入口，支持内置节点、托管分流与官方共存'),
    keywords: 'tailscale tailnet magicdns ts.net feature toggle switch 共存 组网 开关 功能',
  },
  // 系统代理
  { id: 'system-proxy', tab: 'proxy', title: () => tr('启用系统代理'), keywords: 'system proxy 系统代理', when: desktopTakeover },
  { id: 'proxy-guard', tab: 'proxy', title: () => tr('系统代理守卫'), description: () => tr('定期核查系统代理是否被外部修改并自动恢复'), keywords: 'system proxy guard protect restore 守卫 守护 保护 恢复', when: desktopTakeover },
  { id: 'proxy-mode', tab: 'proxy', title: () => tr('代理模式'), description: () => tr('手动或 PAC'), keywords: 'pac manual mode', when: desktopTakeover },
  {
    id: 'pac-script',
    tab: 'proxy',
    title: () => tr('PAC 脚本'),
    keywords: 'pac script',
    when: desktopTakeover,
    requires: { setting: 'proxy-mode', hint: () => tr('请先将代理模式切换为 PAC') },
  },
  { id: 'proxy-host', tab: 'proxy', title: () => tr('代理主机'), keywords: 'host 127.0.0.1', when: desktopTakeover },
  { id: 'proxy-bypass', tab: 'proxy', title: () => tr('代理绕过列表'), keywords: 'bypass exclude 绕过 直连 局域网', when: desktopTakeover },
  { id: 'uwp', tab: 'proxy', title: () => tr('UWP 工具'), keywords: 'uwp loopback windows store 回环', when: windowsTakeover },
  // TUN
  { id: 'tun', tab: 'tun', title: () => tr('启用 TUN'), keywords: 'tun vpn 虚拟网卡', when: desktopTakeover },
  {
    id: 'win-service',
    tab: 'tun',
    title: () => tr('后台服务模式'),
    description: () => tr('安装 Windows 系统服务托管内核，开启 TUN 免反复 UAC 弹窗'),
    keywords: 'windows service mode uac scm tun 后台 服务 免提权 弹窗',
    when: windowsTakeover,
  },
  { id: 'tun-linux-auth', tab: 'tun', title: () => tr('Linux TUN 权限授权'), description: () => tr('检查 /dev/net/tun 与内核网络能力，支持图形授权或复制终端命令'), keywords: 'linux tun pkexec setcap getcap cap_net_admin 权限 授权 提权', when: linuxTakeover },
  { id: 'tun-stack', tab: 'tun', title: () => tr('协议栈'), keywords: 'stack gvisor system mixed mips', when: desktopTakeover },
  { id: 'tun-auto-route', tab: 'tun', title: () => tr('自动设置路由'), keywords: 'auto-route route 路由', when: desktopTakeover },
  { id: 'tun-strict-route', tab: 'tun', title: () => tr('严格路由'), keywords: 'strict-route dns leak 泄漏', when: desktopTakeover },
  { id: 'tun-auto-detect', tab: 'tun', title: () => tr('自动选择出口网卡'), keywords: 'auto-detect-interface', when: desktopTakeover },
  { id: 'tun-dns-hijack', tab: 'tun', title: () => tr('DNS 劫持'), keywords: 'dns-hijack', when: tunEditable },
  { id: 'tun-mtu', tab: 'tun', title: () => 'MTU', keywords: 'mtu', when: tunEditable },
  { id: 'tun-device', tab: 'tun', title: () => tr('网卡名称'), keywords: 'device utun', when: desktopTakeover },
  { id: 'tun-route-exclude', tab: 'tun', title: () => tr('不走 TUN 的地址'), keywords: 'route-exclude-address 排除', when: tunEditable },
  { id: 'tun-route-include', tab: 'tun', title: () => tr('只让这些地址走 TUN'), keywords: 'route-address', when: desktopTakeover },
  {
    id: 'desktop-app-split',
    tab: 'tun',
    title: () => tr('分应用 / 分进程分流'),
    description: () => tr('按进程名或路径排除直连，或仅代理指定应用'),
    keywords: 'app split process exclude include bypass direct 分应用 分进程 进程分流 绕过 仅代理',
    when: desktop,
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
    keywords: 'tailnet magicdns ts.net 100.64.0.0/10 vpn 共存 组网 旁路 软路由 headscale',
    requires: { setting: 'tailscale-feature', hint: () => tr('请先开启「Tailscale」') },
  },
  {
    id: 'tailscale-routing',
    tab: 'tailscale',
    title: () => tr('Tailnet 托管分流与 MagicDNS'),
    description: () => tr('一键托管 Tailnet 网段分流、子网路由与 MagicDNS 解析'),
    keywords: 'tailscale tailnet routing magicdns ts.net subnet nameserver-policy 托管 分流 子网 路由',
    requires: { setting: 'tailscale-feature', hint: () => tr('请先开启「Tailscale」') },
  },
  {
    id: 'tailscale-peers',
    tab: 'tailscale',
    title: () => tr('Tailscale 设备与 Peer 拓扑'),
    description: () => tr('查看本机 Tailnet 状态、Peer 路径、连通验证与退出重置'),
    keywords: 'tailscale peer topology ping derp p2p lan exit-node logout 拓扑 探活 连通 出口 退出',
    requires: { setting: 'tailscale-feature', hint: () => tr('请先开启「Tailscale」') },
  },
  {
    id: 'tailscale-coexistence',
    tab: 'tailscale',
    title: () => tr('Tailscale 官方客户端共存'),
    description: () => tr('为本机或软路由配置绕过 Billow 的 Tailscale 地址范围'),
    keywords: 'tailscale coexistence official app 共存 官方客户端 旁路',
    requires: { setting: 'tailscale-feature', hint: () => tr('请先开启「Tailscale」') },
  },
  // 网络
  { id: 'mixed-port', tab: 'network', title: () => tr('混合代理端口'), keywords: 'mixed-port port 端口 7890' },
  { id: 'extra-ports', tab: 'network', title: () => tr('更多端口与出口'), description: () => tr('SOCKS / HTTP 端口、出口网卡与路由标记'), keywords: 'socks-port port redir tproxy interface-name routing-mark 网卡 端口', when: desktop },
  { id: 'allow-lan', tab: 'network', title: () => tr('局域网连接'), keywords: 'allow-lan lan share 共享 局域网' },
  {
    id: 'lan-access',
    tab: 'network',
    title: () => tr('访问控制'),
    description: () => tr('访问认证与允许的设备'),
    keywords: 'authentication lan-allowed-ips password 密码 认证',
    requires: { setting: 'allow-lan', hint: () => tr('请先开启「局域网连接」') },
  },
  { id: 'ipv6', tab: 'network', title: () => 'IPv6', keywords: 'ipv6' },
  { id: 'tcp-concurrent', tab: 'network', title: () => tr('TCP 并发'), keywords: 'tcp-concurrent' },
  { id: 'keep-alive', tab: 'network', title: () => tr('TCP 保活'), keywords: 'keep-alive-interval 保活 省电', when: desktop },
  {
    id: 'wifi-scene',
    when: localApp,
    tab: 'network',
    title: () => tr('Wi-Fi 场景自动化'),
    description: () => tr('接入受信任 Wi-Fi（SSID）时自动切直连或断开代理，离开自动恢复'),
    keywords: 'wifi ssid trusted scene automation on-demand 场景 自动化 受信任 旁路由 软路由 按需',
  },
  { id: 'process-mode', tab: 'network', title: () => tr('进程匹配'), keywords: 'find-process-mode process 进程', when: desktopTakeover },
  // 节点与订阅；域名嗅探在 DNS 子页
  { id: 'node-switch', tab: 'nodes', title: () => tr('切换节点后重连'), keywords: 'reconnect close connections 断开' },
  { id: 'test-url', tab: 'nodes', title: () => tr('测速地址'), keywords: 'url test delay latency 延迟 测速' },
  { id: 'test-timeout', tab: 'nodes', title: () => tr('测速超时'), keywords: 'timeout 超时' },
  { id: 'unified-delay', tab: 'nodes', title: () => tr('统一延迟'), keywords: 'unified-delay 延迟' },
  { id: 'sniffer', tab: 'dns', title: () => tr('域名嗅探'), keywords: 'sniffer sniff 嗅探' },
  {
    id: 'sniffer-options',
    tab: 'dns',
    title: () => tr('嗅探选项'),
    keywords: 'sniff ports force-domain skip-domain override-destination',
    requires: { setting: 'sniffer', hint: () => tr('请先开启「域名嗅探」') },
  },
  { id: 'subscription-ua', tab: 'nodes', title: () => tr('订阅 User-Agent'), keywords: 'user-agent ua subscription 订阅' },
  {
    id: 'insecure-node-marks',
    tab: 'nodes',
    title: () => tr('标记不安全节点'),
    description: () => tr('在代理页标出跳过证书验证、明文传输或弱加密的节点'),
    keywords: 'insecure skip-cert-verify allowinsecure tls plaintext cipher security 不安全 证书 明文 加密 安全',
  },
  {
    id: 'node-probe',
    tab: 'nodes',
    title: () => tr('允许按节点检测'),
    description: () => tr('在节点和分组菜单中检测服务可用性，不改变当前选择'),
    keywords: 'probe per node service check unlock 按节点 检测 探测 解锁',
  },
  // DNS
  { id: 'dns-override', tab: 'dns', title: () => tr('DNS 覆写'), keywords: 'dns override 覆写' },
  { id: 'dns-mode', tab: 'dns', title: () => tr('域名映射模式'), keywords: 'enhanced-mode fake-ip redir-host normal' },
  { id: 'dns-nameserver', tab: 'dns', title: () => tr('主 DNS 服务器'), keywords: 'nameserver doh dot 上游' },
  { id: 'dns-default-nameserver', tab: 'dns', title: () => tr('引导 DNS'), keywords: 'default-nameserver bootstrap' },
  { id: 'dns-proxy-nameserver', tab: 'dns', title: () => tr('节点域名解析'), keywords: 'proxy-server-nameserver' },
  {
    id: 'dns-proxy-nameserver-policy',
    tab: 'dns',
    title: () => tr('节点域名解析策略'),
    description: () => tr('为特定节点域名指定解析服务器'),
    keywords: 'proxy-server-nameserver-policy proxy nameserver policy 节点 域名 策略',
  },
  { id: 'dns-direct-nameserver', tab: 'dns', title: () => tr('直连域名解析'), keywords: 'direct-nameserver' },
  { id: 'dns-fallback', tab: 'dns', title: () => tr('备用 DNS'), keywords: 'fallback' },
  {
    id: 'dns-fallback-filter',
    tab: 'dns',
    title: () => tr('备用 DNS 过滤'),
    description: () => tr('配置 fallback-filter（GeoIP、IP CIDR、域名与 GeoSite）'),
    keywords: 'fallback-filter fallback filter geoip geoip-code ipcidr geosite domain 备用 过滤 污染',
  },
  { id: 'dns-policy', tab: 'dns', title: () => tr('域名解析策略'), keywords: 'nameserver-policy geosite 分流' },
  { id: 'dns-respect-rules', tab: 'dns', title: () => tr('遵循分流规则'), keywords: 'respect-rules' },
  { id: 'dns-direct-follow', tab: 'dns', title: () => tr('直连遵循解析策略'), keywords: 'direct-nameserver-follow-policy' },
  { id: 'dns-use-hosts', tab: 'dns', title: () => tr('使用 hosts'), keywords: 'use-hosts hosts' },
  { id: 'dns-system-hosts', tab: 'dns', title: () => tr('读取系统 Hosts'), keywords: 'use-system-hosts hosts' },
  { id: 'dns-hosts', tab: 'dns', title: () => tr('自定义 Hosts'), keywords: 'hosts 映射' },
  {
    id: 'dns-fake-ip-range',
    tab: 'dns',
    title: () => tr('Fake-IP 地址段'),
    keywords: 'fake-ip-range',
    requires: { setting: 'dns-mode', hint: () => tr('请先将域名映射模式切换为 Fake-IP') },
  },
  {
    id: 'dns-fake-ip-range6',
    tab: 'dns',
    title: () => tr('Fake-IP IPv6 地址段'),
    keywords: 'fake-ip-range6 ipv6 fake-ip range6',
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
    keywords: 'fake-ip-filter',
    requires: { setting: 'dns-mode', hint: () => tr('请先将域名映射模式切换为 Fake-IP') },
  },
  { id: 'dns-listen', tab: 'dns', title: () => tr('DNS 监听地址'), keywords: 'listen 53 1053' },
  { id: 'dns-ipv6', tab: 'dns', title: () => tr('IPv6 解析'), keywords: 'ipv6 aaaa' },
  { id: 'dns-prefer-h3', tab: 'dns', title: () => tr('DoH 优先 HTTP/3'), keywords: 'prefer-h3 quic' },
  { id: 'dns-cache-algorithm', tab: 'dns', title: () => tr('缓存算法'), keywords: 'cache-algorithm lru arc' },
  { id: 'dns-flush-fakeip', tab: 'dns', title: () => tr('清除 FakeIP 缓存'), keywords: 'flush fakeip cache 缓存' },
  { id: 'dns-flush', tab: 'dns', title: () => tr('清除 DNS 缓存'), keywords: 'flush dns cache 缓存' },
  { id: 'dns-query', tab: 'dns', title: () => tr('DNS 查询'), keywords: 'lookup resolve nslookup dig compare direct proxy 查询 对照 直连' },
  // 内核
  { id: 'kernel-engine', tab: 'kernel', title: () => tr('内核引擎'), description: () => tr('查看当前发行版内核与运行状态'), keywords: 'engine kernel mihomo rust extension 引擎 内核 状态 扩展' },
  { id: 'kernel-channel', tab: 'kernel', title: () => tr('更新渠道'), keywords: 'channel stable preview alpha 预览', when: mihomoKernelManageable },
  { id: 'kernel-update', tab: 'kernel', title: () => tr('检查更新'), keywords: 'kernel update mihomo 内核 更新', when: mihomoKernelManageable },
  { id: 'log-level', tab: 'kernel', title: () => tr('日志级别'), keywords: 'log-level debug info warning error silent 日志 静默' },
  { id: 'effective-config', tab: 'kernel', title: () => tr('生效配置'), keywords: 'config yaml effective 配置' },
  { id: 'kernel-restart', tab: 'kernel', title: () => tr('重启内核'), keywords: 'restart 重启' },
  {
    id: 'kernel-gc',
    tab: 'kernel',
    title: () => tr('回收内存'),
    keywords: 'gc memory 内存',
    when: debugLogEnabled,
    requires: { setting: 'log-level', hint: () => tr('请先将日志级别切换为调试（debug）') },
  },
  { id: 'kernel-reset', tab: 'kernel', title: () => tr('全部跟随配置'), keywords: 'reset follow 恢复 覆盖' },
  // 首页与统计
  { id: 'exit-ip', tab: 'stats', title: () => tr('自动查询出口 IP'), description: () => tr('开启后在首页显示出口 IP 卡片并自动查询，关闭时隐藏'), keywords: 'exit ip 出口 ip.sb ipinfo' },
  {
    id: 'exit-ip-details',
    tab: 'stats',
    title: () => tr('出口 IP 详情'),
    description: () => tr('查询出口 IP 时额外显示机构、IP 类型、风险与国旗（多一次第三方查询）'),
    keywords: 'exit ip asn risk type flag ipapi proxycheck purity datacenter residential 纯净度 风险 机房 住宅 国旗',
  },
  { id: 'traffic-history', tab: 'stats', title: () => tr('流量历史'), keywords: 'traffic history stats usage export csv json 流量 统计 导出' },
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
  { id: 'backup-file', tab: 'backup', title: () => tr('备份文件'), keywords: 'backup export import restore encrypt passphrase password 备份 导出 导入 恢复 加密 口令' },
  { id: 'webdav', tab: 'backup', title: () => 'WebDAV', keywords: 'webdav cloud sync encrypt passphrase 云端 同步 加密 口令' },
  {
    id: 'webdav-auto-sync',
    tab: 'backup',
    title: () => tr('WebDAV 自动云同步'),
    description: () => tr('定时双向同步配置、覆写库、规则与收藏，双端冲突自动暂停保护'),
    keywords: 'webdav auto sync cloud conflict keystore keychain 自动 同步 双向 冲突 凭据',
  },
  // 关于
  { id: 'app-update', tab: 'about', title: () => tr('应用更新'), keywords: 'update version 更新 版本', when: localApp },
  {
    id: 'data-dir',
    tab: 'about',
    title: () => tr('数据目录'),
    description: () => tr('打开或复制 Billow 本地配置与数据存储目录'),
    keywords: 'data dir folder path config directory 数据 目录 文件夹 路径 配置',
  },
  { id: 'about', tab: 'about', title: () => tr('关于 Billow'), keywords: 'about github license 版本' },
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
