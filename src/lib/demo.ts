import { parseHttpUrl } from './httpUrl'
import type { Backend, NodeTestEvent } from './backend'
import { customUrlError } from './bandwidthSummary'
import { geoOrigin, type GeoUpdate } from './geo'
import { locale, resolveLanguage, translate } from './i18n'
import {
  normalizeFavoriteNodes,
  normalizeHomePinnedGroups,
  toPlainFavoriteNodes,
} from './proxyFilters'
import { ruleKeys } from './rule-keys'
import { overrideLanguage } from './yaml/script'
import {
  BACKUP_CATEGORIES,
  BANDWIDTH_TEST_SOURCES,
  bandwidthCapability,
  CUSTOM_PROFILE_ID,
  DEFAULT_BANDWIDTH_MAX_BYTES,
  DEFAULT_BANDWIDTH_MAX_DURATION_MS,
  DEFAULT_BATCH_BANDWIDTH_MAX_BYTES,
  DEFAULT_BATCH_BANDWIDTH_MAX_DURATION_MS,
  DEFAULT_BATCH_BANDWIDTH_TOTAL_MAX_BYTES,
  DEFAULT_LANDING_PRESETS,
  DNS_QUERY_TYPES,
  INSIGHT_OTHER,
  INSIGHT_UNKNOWN_APP,
  LANDING_GROUP_NAME,
  MAX_WEBSITE_CHECK_TARGETS,
  RUNTIME_LOG_LEVELS,
  TRAFFIC_DIRECT,
  VISUAL_RULE_TYPES,
  DEFAULT_SPLIT_LANE_PRESETS,
  defaultAppRoutingConfig,
  defaultCliShimsConfig,
  defaultExitGuardView,
  defaultLanGuardSettings,
  defaultLandingPresets,
  defaultMcpStatusView,
  defaultNetworkContext,
  defaultTailscaleRoutingState,
  defaultWslInboundConfig,
  defaultWebsiteCheckTargets,
  defaultWifiSceneCapabilities,
  defaultWifiSceneSettings,
  emptyConfigValues,
  emptyCustomNodesState,
  emptyKernelSettings,
  emptyVisualProvidersState,
  emptyVisualRulesState,
  formatVisualRuleLine,
  isCidrEntry,
  isPortEntry,
  isValidDnsName,
  emptySnapshot,
  localDateKey,
  normalizeAppRoutingConfig,
  normalizeCliShimsConfig,
  normalizeCompositeConfig,
  normalizeCustomInbound,
  normalizeCustomNodesState,
  normalizeDesktopAppSplit,
  normalizeExternalController,
  normalizeHomeLayout,
  normalizeNodeTestMode,
  normalizeOverrideItemView,
  normalizePalette,
  normalizeRuntimeLogLevel,
  normalizeSceneRule,
  normalizeTailscaleRouting,
  normalizeVisualProvidersState,
  normalizeVisualRulesState,
  normalizeWebsiteCheckTargets,
  normalizeWslInboundConfig,
  shiftDateKey,
  visualRuleSupportsNoResolve,
  type AppInfo,
  type AppRoutingConfig,
  type AppRoutingView,
  type AppRuleDegradation,
  type BackupCategory,
  type BackupDiffSummary,
  type BandwidthBatchItemResult,
  type BandwidthBatchOptions,
  type BandwidthBatchProgress,
  type BandwidthBatchResult,
  type BandwidthPhase,
  type BandwidthStopReason,
  type BandwidthTestOptions,
  type BandwidthTestProgress,
  type BandwidthTestResult,
  type BandwidthUpload,
  type CategoryDiff,
  type CliShimDoctorReport,
  type CliShimsConfig,
  type CliShimSyncResult,
  type CompositeConfig,
  type ConnectionDiagnosticsQuery,
  type ConnectionDiagnosticsSnapshotView,
  type CuratedRulePack,
  type CustomInbound,
  type CustomInboundTraySummary,
  type CustomNode,
  type CustomNodeDelayResult,
  type CustomNodeShare,
  type CustomNodeWarning,
  type DelayKind,
  type DesktopAppSplit,
  type DesktopInstalledApp,
  type DesktopInstalledAppList,
  type DesktopProcessList,
  type DialerTarget,
  type DnsCompareResult,
  type ExitGuardConfig,
  type ExitGuardView,
  type FirewallDriftReport,
  type FirewallSyncResult,
  type KernelSettings,
  type LanGuardSettings,
  type LanGuardView,
  type McpAuditEntry,
  type McpConfigUpdate,
  type McpConfirmRequest,
  type ProcessTreeNodeView,
  type McpStatusView,
  type McpTokenResetView,
  type NetworkContext,
  type PersistentKillSwitchStatus,
  type ProcessTreeSnapshotView,
  type ResolvedAppTarget,
  type RestoreJournal,
  type UnlockAllReport,
  type WslInboundConfig,
  type WslStatus,
  type ConfigOverview,
  type ConnectionRow,
  type DnsQueryResult,
  type EnginesState,
  type ExitIpInfo,
  type FullOverridePreview,
  type HomeLayoutConfig,
  type HourlyTrafficPoint,
  type InsightRow,
  type WebsiteCheckTarget,
  type WebsiteProbeItemEvent,
  type WebsiteProbeResult,
  type InsightsView,
  type KillSwitchEvent,
  type LeakCheck,
  type LeakReport,
  type LeakTestItemEvent,
  type LinuxSystemProxyStatus,
  type NodeDetailView,
  type NodeServiceProbeResult,
  type PipelineStageSummary,
  type ProfileKind,
  type ProfileNameConflictPolicy,
  type SaveCompositeProfileInput,
  type SceneRule,
  type ServiceProbeItemEvent,
  type ServiceProbeResult,
  PROBE_SERVICES,
  type HotkeyAction,
  type HotkeySettings,
  type KernelStatus,
  type LandingRule,
  type LanguagePreference,
  type LinuxTunStatus,
  type Locale,
  type LogLine,
  type NodeGroup,
  type OverrideItemView,
  type OverridePreview,
  type OverrideSourceKind,
  type OverrideStepTrace,
  type PalettePreference,
  type ParseItemError,
  type ParseNodesResult,
  type ParsedCustomNode,
  type ProviderRow,
  type ProfileItem,
  type RemoteBackupDetail,
  type RuleMatchCandidate,
  type RuleMatchHit,
  type RuleMatchInput,
  type RuleMatchResult,
  type RuleMatchUncertain,
  type RuleRow,
  type RuntimeLogLevel,
  type SaveCustomNodeInput,
  type SaveOverrideItemInput,
  type ShellState,
  type SimpleProxyForm,
  type Snapshot,
  type SnapshotDiffView,
  type SnapshotMeta,
  type SnapshotScope,
  type SnapshotTrigger,
  type SyncConflictInfo,
  type SyncConflictResolution,
  type SyncPhase,
  type SyncStatus,
  type TailscaleLogoutResult,
  type TailscalePeerStatus,
  type TailscalePingResult,
  type TailscaleRoutingState,
  type TailscaleStatus,
  type ThemePreference,
  type TrafficHistoryEntry,
  type TrafficDetailKind,
  type TrafficDetailView,
  type TrafficHistoryView,
  type TrafficRange,
  type UwpApp,
  type VisualProvidersState,
  type VisualProviderWarning,
  type VisualRule,
  type VisualRuleWarning,
  type VisualRulesPreview,
  type WifiPermissionState,
  type WifiSceneSettings,
  type WifiSceneStatus,
  type WinServiceState,
  type WinServiceStatus,
} from './types'

/**
 * In-memory backend used when the page runs outside Tauri (browser preview, tests).
 * It behaves like the real one closely enough to exercise every screen.
 */

const REGIONS = ['香港', '日本', '新加坡', '美国', '台湾', '韩国', '德国', '英国']
const TYPES = ['vless', 'trojan', 'ss', 'hysteria2', 'vmess', 'tuic']
/** Demo capability tags per protocol, matching what the backend derives from a config. */
const DEMO_TAGS: Record<string, string[]> = {
  vless: ['UDP', 'Reality', 'Vision'],
  trojan: ['UDP', 'WS'],
  ss: ['UDP'],
  hysteria2: ['UDP'],
  vmess: ['TLS', 'gRPC'],
  tuic: ['UDP'],
}
/** Rule types as kernels spell them in `/connections`. */
const DEMO_RULE_KINDS: Partial<Record<VisualRule['rule_type'], string>> = {
  DOMAIN: 'Domain',
  'DOMAIN-SUFFIX': 'DomainSuffix',
  'DOMAIN-KEYWORD': 'DomainKeyword',
}

const HOSTS = [
  'www.google.com',
  'api.github.com',
  'i.ytimg.com',
  'www.youtube.com',
  'gateway.icloud.com',
  'cdn.jsdelivr.net',
  'api.openai.com',
  'claude.ai',
  'www.bilibili.com',
  'registry.npmjs.org',
  'discord.com',
  'pbs.twimg.com',
]
const PROCESSES = ['chrome', 'Telegram', 'node', 'Code', 'curl', 'Safari', 'Discord']

function nodeNames(regions: readonly string[] = REGIONS): string[] {
  const names: string[] = []
  regions.forEach((region, index) => {
    const count = index < 3 ? 3 : 2
    for (let i = 1; i <= count; i += 1) names.push(`${region} ${String(i).padStart(2, '0')}`)
  })
  return names
}

interface DemoOptions {
  /** False: an installation that keeps everything under Home & statistics off. */
  statistics?: boolean
  profiles?: boolean
  platform?: 'desktop' | 'android'
  /** Desktop OS reported as `AppInfo.platform` (`windows` / `macos` / `linux`); defaults to `demo`. */
  os?: string
  /** Group icons by group name; include an unreachable URL to exercise the fallback. */
  groupIcons?: Record<string, string>
  /** Simulate a `/connections` read failure while connected. */
  connectionsFailure?: boolean
  /** When false, `/rules` reports no hit statistics. */
  rulesExtra?: boolean
  /** Fail every refresh of this profile, so partial update-all and retry can be exercised. */
  failRefreshId?: string
  /** Add a dozen more rule sets, the shape of a typical rule-heavy subscription. */
  manyProviders?: boolean
  /** Airport-style long node names and a nested group chain (`?demo=long`). */
  longNames?: boolean
  /** Similar names with independent controller-provided sources (`?demo=same-prefix`). */
  samePrefix?: boolean
  /** A heavy subscription: ~60 nodes and ~30 policy groups (`?demo=big`), for performance checks. */
  big?: boolean
  /** Groups the config marks `hidden: true` (R29). */
  hiddenGroups?: readonly string[]
  /** Add a `load-balance` group, which stays automatic (R28). */
  loadBalance?: boolean
  /** Route the demo profile through the Rust Smart group on first connect. */
  smart?: boolean
  /** OS language the demo reports: `system` resolves to this locale (R42). */
  systemLocale?: Locale
  /** Latin-only demo data (`?demo=latin`) for the English whole-UI check (T8). */
  latin?: boolean
  /**
   * A fixed set of this many connections, one per demo host in order, that
   * never churn or refill, so close-by-filter can be checked row for row (R30).
   */
  stableConnections?: number
  /** Kill Switch unsupported reason (`service_required`, `mihomo_linux`, `macos_setuid`, `platform`) (R5). */
  killSwitchUnsupported?: string | null
  /** Start with the Kill Switch holding the network closed (R5). */
  killSwitchBlocking?: boolean
  /** Initial Linux TUN capability state when `os === 'linux'` (R4). */
  linuxTunReady?: boolean
  /** Whether `pkexec` is reported available on Linux demo (R4). */
  linuxPkexecAvailable?: boolean
  /** Initial Windows background service state when `os === 'windows'` (R4). */
  winServiceState?: WinServiceState
  /** Initial current Wi-Fi SSID reported by the OS in demo mode (R5). */
  wifiCurrentSsid?: string | null
  /** Initial Wi-Fi location/SSID permission state in demo mode (R5). */
  wifiPermission?: WifiPermissionState
  /** Whether the OS secure credential store is available for encrypted auto-sync (R6). */
  secretStoreAvailable?: boolean
  /** Pre-seed a WebDAV bidirectional auto-sync conflict state for UI/tests (R6). */
  syncConflict?: boolean
  /** Run macOS/iOS demo in Packet Tunnel mode (R6). */
  packetTunnel?: boolean
  /** Override Linux system proxy environment capability & WM guidance (R6). */
  linuxSystemProxy?: LinuxSystemProxyStatus | null
  /**
   * Traffic stats with recorded data (`?demo=traffic`), at the size limits
   * (`traffic-busy`), or with every read failing (`traffic-fail`).
   */
  traffic?: 'history' | 'busy' | 'fail'
  /**
   * Speed test: slow phases (`?demo=bandwidth-slow`), a failing upload
   * (`bandwidth-upload-fail`), or every phase failing (`bandwidth-fail`).
   */
  bandwidth?: 'slow' | 'upload-fail' | 'fail'
  /** The proxy answers nothing: DNS, exit IP, service and leak checks all fail (`?demo=diagnostics-fail`). */
  diagnostics?: 'fail'
  /**
   * Node tests: every third node only answers its retest (`?demo=test-flaky`),
   * or nothing answers at all (`?demo=test-timeout`) (R8).
   */
  nodeTest?: 'flaky' | 'timeout'
  /** Start with a custom rule for github.com that a connection matches (`?demo=custom-rule`) (R10). */
  customRule?: boolean
}

const DEMO_HOURLY_DAYS = 7
const DEMO_INSIGHT_DAYS = 30
/** Links started later than the insights, as after an update, so older dates have none. */
const DEMO_LINK_DAYS = 21
/** Busy domains sorting after this one are folded into 其他 in the links. */
const DEMO_FOLDED_AFTER = 'site-280.example'
const DEMO_TRAFFIC_ERROR = '流量统计没有读取'

/** One app × domain × route bucket of a demo day. */
interface DemoTrafficRow {
  profile: string
  app: string
  domain: string
  group: string
  node: string
  direct: boolean
  upload: number
  download: number
}

/** app, domain, group (empty: direct), daily download in MB */
const DEMO_USAGE: [string, string, string, number][] = [
  ['Google Chrome', 'youtube.com', '流媒体', 1450],
  ['Google Chrome', 'google.com', '节点选择', 210],
  ['Google Chrome', 'github.com', '节点选择', 160],
  ['Google Chrome', 'bilibili.com', '', 620],
  ['Google Chrome', '*other*', '节点选择', 90],
  ['Safari', 'netflix.com', '流媒体', 880],
  ['Safari', 'wikipedia.org', '节点选择', 45],
  ['Safari', 'apple.com', '', 130],
  ['Telegram', 'telegram.org', '节点选择', 240],
  ['Telegram', '*unknown*', '节点选择', 75],
  ['Code', 'github.com', '节点选择', 95],
  ['Code', 'openai.com', 'OpenAI', 38],
  ['Discord', 'discord.com', '节点选择', 150],
  ['微信', 'qq.com', '', 180],
  ['node', 'npmjs.org', '节点选择', 60],
  ['curl', 'example.com', '', 4],
  ['*unknown*', 'icloud.com', '', 110],
  ['*unknown*', '*unknown*', '节点选择', 22],
]

/** Share of a day's traffic per local hour: quiet nights, a busy evening. */
const DEMO_HOUR_WEIGHTS = [2, 1, 0, 0, 0, 0, 1, 3, 6, 9, 8, 7, 9, 7, 6, 7, 8, 9, 11, 15, 19, 21, 16, 8]

/** A repeatable 0..1 value, so screenshots of the same day look the same. */
function demoNoise(...seed: number[]): number {
  let hash = 2166136261
  for (const value of seed) hash = Math.imul(hash ^ (value + 0x9e37), 16777619)
  hash = Math.imul(hash ^ (hash >>> 15), 2246822519)
  return ((hash ^ (hash >>> 13)) >>> 0) / 4294967296
}

/** The rows of the day `age` days ago; `share` is how much of the day has passed. */
function demoTrafficRows(age: number, share: number, nodes: readonly string[], busy: boolean): DemoTrafficRow[] {
  const profile = age > 45 ? '备用机场' : '星河云'
  const usage: [string, string, string, number][] = busy
    ? Array.from({ length: 900 }, (_, index) => [
        index % 101 === 100 ? '*other*' : `App ${String((index % 101) + 1).padStart(3, '0')}`,
        index % 301 === 300 ? '*other*' : `site-${String((index % 301) + 1).padStart(3, '0')}.example`,
        ['节点选择', '流媒体', 'OpenAI', ''][index % 4]!,
        900 / (1 + (index % 101)) + 300 / (1 + (index % 301)),
      ])
    : DEMO_USAGE
  // Weekday swings and quiet days keep the bars from looking flat.
  const level = 0.45 + demoNoise(age, 7) * 0.9
  return usage.flatMap(([app, domain, group, megabytes], index) => {
    const direct = group === ''
    const node = direct ? '' : nodes[Math.floor(demoNoise(age, index, 3) * (busy ? nodes.length : 4))]!
    const download = Math.round(megabytes * 1e6 * level * (0.4 + demoNoise(age, index) * 1.2) * share)
    const upload = Math.round(download * (0.03 + demoNoise(index, 11) * 0.12))
    return download > 0 ? [{ profile, app, domain, group, node, direct, upload, download }] : []
  })
}

/** Fixed `/dns/query` answers the demo returns per record type (R31). */
const DEMO_DNS_ANSWERS: Record<string, { type: string; value: string; ttl: number }[]> = {
  A: [
    { type: 'A', value: '93.184.215.14', ttl: 300 },
    { type: 'A', value: '23.192.228.80', ttl: 300 },
  ],
  AAAA: [{ type: 'AAAA', value: '2606:2800:21f:cb07:6820:80da:af6b:8b2c', ttl: 300 }],
  CNAME: [{ type: 'CNAME', value: 'edge.example.net.', ttl: 3600 }],
  MX: [{ type: 'MX', value: '10 mail.example.com.', ttl: 3600 }],
  TXT: [{ type: 'TXT', value: '"v=spf1 -all"', ttl: 3600 }],
  NS: [
    { type: 'NS', value: 'a.iana-servers.net.', ttl: 86400 },
    { type: 'NS', value: 'b.iana-servers.net.', ttl: 86400 },
  ],
  SRV: [],
  HTTPS: [{ type: 'HTTPS', value: '1 . alpn="h2,h3"', ttl: 300 }],
}

/** Quota and expiry entries in the heavy demo (`?demo=big`). */
export const DEMO_QUOTA_INFO = ['【AAA】Traffic Reset：14 Days Left', '【AAA】Expire Date：2030/01/01', '【AAA】32.25 GB | 200 GB']

export const DEMO_LONG_NAMES = [
  '🇭🇰 香港实验性 IPLC 专线 1 丨 低延迟 丨 流媒体与游戏加速 丨 双栈网络',
  '🇸🇬 新加坡实验性 IEPL 专线 1',
  '【AAA】🇯🇵 日本实验性 IEPL 专线 2 → 新加坡中转 → 美国落地（链式）',
]

// Names and provider-name are independent fields in Mihomo's controller response.
const DEMO_SAME_PREFIX: { name: string; provider_name?: string }[] = [
  ...Array.from({ length: 15 }, (_, index) => {
    const n = index * 2 + 1
    return [
      { name: `🇸🇬 新加坡实验性 IEPL 专线 ${n}` },
      { name: `🇸🇬 新加坡实验性 IEPL 专线 ${n + 1}`, provider_name: 'AAA' },
      { name: `🇯🇵 日本实验性 IEPL 专线 ${n} | x1.5 | Netflix`, provider_name: 'AAA' },
      { name: `🇯🇵 日本实验性 IEPL 专线 ${n + 1} | x1.5 | Netflix`, provider_name: 'AAA' },
      { name: `🇺🇸 美国实验性 IEPL 专线 · Los Angeles · Premium Streaming · Line ${n}` },
      { name: `🇺🇸 美国实验性 IEPL 专线 · Los Angeles · Premium Streaming · Line ${n + 1}` },
    ]
  }).flat(),
  ...[1, 2].map((number) => ({
    name: `【AAA】🇭🇰 香港实验性 IEPL 专线 | Singapore | Tokyo | Sydney | Los Angeles | San Francisco | New York | London | Netflix | Disney+ | Dedicated Line ${number}`,
    provider_name: number === 2 ? 'SAMPLE' : undefined,
  })),
]

const DUPLICATE_ERROR = '该订阅已存在'
const AGE_KEY_ERROR = 'age 私钥格式不正确：每行一个以 AGE-SECRET-KEY-1 开头的私钥，# 开头的行视为注释'

const DEMO_GROUP_ICONS: Record<string, string> = {
  流媒体: 'https://icons.example.com/media.png',
  OpenAI: 'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=',
  国内网站: 'https://unreachable.invalid/cn.png',
}

/** Latin-only demo data for `?demo=latin` (T8): names, regions and group labels. */
const LATIN_EXACT: Record<string, string> = {
  设置: 'Settings',
  系统界面: 'System UI',
  微信: 'WeChat',
  支付宝: 'Alipay',
  哔哩哔哩: 'Bilibili',
  招商银行: 'China Merchants Bank',
  星河云: 'Galaxy Cloud',
  备用机场: 'Backup Provider',
  新配置: 'New Profile',
  'Google Play 服务': 'Google Play Services',
  本地配置: 'Local Profile',
  远程配置: 'Remote Profile',
  自建节点: 'Self-hosted',
  纯自建节点: 'Custom Nodes Only',
  自建落地: 'Custom Landing',
  测试订阅: 'Test Subscription',
}
const LATIN_PARTS: Record<string, string> = {
  节点选择: 'Node Select',
  自动选择: 'Auto Select',
  故障转移: 'Fallback',
  负载均衡: 'Load Balance',
  流媒体: 'Streaming',
  国内网站: 'China Sites',
  漏网之鱼: 'Final',
  策略组: 'Policy Group',
  香港: 'Hong Kong',
  日本: 'Japan',
  新加坡: 'Singapore',
  美国: 'US',
  台湾: 'Taiwan',
  韩国: 'South Korea',
  德国: 'Germany',
  英国: 'UK',
}

function latinText(value: string): string {
  if (LATIN_EXACT[value]) return LATIN_EXACT[value]
  let out = value
  for (const [zh, en] of Object.entries(LATIN_PARTS)) out = out.split(zh).join(en)
  return out
}

/** Rewrite every string in a demo result so the Latin demo contains no Chinese names. */
function latinize<T>(value: T): T {
  if (typeof value === 'string') return latinText(value) as T
  if (Array.isArray(value)) return value.map((item) => latinize(item)) as T
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) out[key] = latinize(item)
    return out as T
  }
  return value
}

/** Turn a name the UI received from the Latin demo back into the internal Chinese one. */
function delatinName(value: string): string {
  const exact = Object.entries(LATIN_EXACT).find(([, en]) => en === value)
  if (exact) return exact[0]
  for (const [zh, en] of Object.entries(LATIN_PARTS)) {
    if (value === en) return zh
    if (value.startsWith(`${en} `)) return zh + value.slice(en.length)
  }
  return value
}

export function createDemoBackend(options: DemoOptions = {}): Backend {
  const demoUwpApps: UwpApp[] = [
    {
      name: 'Microsoft.WindowsStore',
      display_name: 'Microsoft Store',
      family_name: 'Microsoft.WindowsStore_8wekyb3d8bbwe',
      sid: 'S-1-15-2-1609473798-1231923017-684268153-4268514328',
      exempted: true,
    },
    {
      name: 'Microsoft.WindowsTerminal',
      display_name: 'Windows Terminal',
      family_name: 'Microsoft.WindowsTerminal_8wekyb3d8bbwe',
      sid: 'S-1-15-2-2381923017-684268153-4268514328',
      exempted: false,
    },
    {
      name: 'Microsoft.XboxApp',
      display_name: 'Xbox',
      family_name: 'Microsoft.XboxApp_8wekyb3d8bbwe',
      sid: 'S-1-15-2-3381923017-684268153-4268514328',
      exempted: false,
    },
    {
      name: 'Microsoft.Todos',
      display_name: 'Microsoft To Do',
      family_name: 'Microsoft.Todos_8wekyb3d8bbwe',
      sid: 'S-1-15-2-4381923017-684268153-4268514328',
      exempted: false,
    },
  ]
  const latinRegions = REGIONS.map((region) => LATIN_PARTS[region]!)
  const baseNames = options.latin
    ? nodeNames(latinRegions)
    : options.longNames
      ? [...DEMO_LONG_NAMES, ...nodeNames()]
      : options.samePrefix
        ? [...DEMO_SAME_PREFIX.map((node) => node.name), ...nodeNames()]
        : nodeNames()
  const names = options.big
    ? [...baseNames, ...Array.from({ length: 48 }, (_, index) => `【AAA】🇸🇬 新加坡备用 IEPL 专线 ${index + 1}`)]
    : baseNames
  const nodeProviders = options.samePrefix ? new Map(DEMO_SAME_PREFIX.map((node) => [node.name, node.provider_name])) : null
  const groupIcons = options.groupIcons ?? DEMO_GROUP_ICONS
  const rulesExtra = options.rulesExtra !== false
  const failRefreshId = options.failRefreshId ?? null
  const types = new Map(names.map((name, index) => [name, TYPES[index % TYPES.length]]))
  const state: Snapshot = emptySnapshot()
  state.platform = options.platform ?? 'desktop'
  state.packet_tunnel = Boolean(options.packetTunnel)
  state.mode = 'rule'
  if (options.smart) state.engine = 'rust'
  let theme: ThemePreference = 'system'
  let palette: PalettePreference = 'sapphire'
  let entry = 'home'
  let language: LanguagePreference = 'system'
  let favoriteNodes: Record<string, string[]> = {}
  let homePinnedGroups: string[] = []
  let homeLayout: HomeLayoutConfig | null = null
  let websiteCheckTargets: WebsiteCheckTarget[] | null = null
  /** WebDAV account, the last connection test and the backups in the cloud (R38). */
  let webdav = { url: '', username: '', password: '' }
  let webdavVerified = false
  let remoteBackups: { name: string; device: string; modified: string | null; size: number | null; encrypted: boolean; text: string }[] = []
  /** Pretend the OS reports this language; tests pin the default to Chinese. */
  const systemLocale: Locale = options.systemLocale ?? 'zh-CN'
  let kernel: KernelStatus = { channel: 'stable', failure: null, ready: true, version: 'v1.19.17' }
  const demoPlatform = options.platform === 'android' ? 'android' : (options.os ?? 'demo')
  const demoDataDir =
    demoPlatform === 'android'
      ? '/data/user/0/app.billow.client/files'
      : demoPlatform === 'windows'
        ? 'C:\\Users\\demo\\AppData\\Roaming\\app.billow.client'
        : demoPlatform === 'macos'
          ? '/Users/demo/Library/Application Support/app.billow.client'
          : demoPlatform === 'ios'
            ? '/var/mobile/Containers/Data/Application/Billow/Library/Application Support'
            : '/home/demo/.config/app.billow.client'
  state.offline_node_test = demoPlatform !== 'ios' && !state.packet_tunnel
  let app: AppInfo = {
    version: '0.2.0',
    platform: demoPlatform,
    // Android has no autostart or tray; the real shell reports null there.
    autostart: options.platform === 'android' ? null : false,
    close_to_tray: true,
    silent_start: false,
    release_ui_on_close: false,
    auto_exit_ip: options.statistics !== false,
    traffic_history: options.statistics !== false,
    show_tray_speed: false,
    floating_window: false,
    floating_window_limited: false,
    data_dir: demoDataDir,
    exit_ip_details: options.statistics !== false,
    insecure_node_marks: false,
    traffic_insights: options.statistics !== false,
    home_today_usage: options.statistics !== false,
  }
  /** Kill Switch (R5): device preference, platform support and the current block. */
  const killSwitchReason = options.killSwitchUnsupported ?? null
  let killSwitchBlocking = Boolean(options.killSwitchBlocking)
  const killSwitchListeners = new Set<(event: KillSwitchEvent) => void>()
  /** Diagnostics in flight (R1, R2); `cancel_service_probe` flips the flag. */
  let probeCancel: { cancelled: boolean; wake?: () => void } | null = null
  const serviceProbeListeners = new Set<(event: ServiceProbeItemEvent) => void>()
  /** Home website connectivity check cancel flag & listeners (R6). */
  let websiteProbeCancel: { cancelled: boolean; wake?: () => void } | null = null
  const websiteProbeListeners = new Set<(event: WebsiteProbeItemEvent) => void>()
  const leakTestListeners = new Set<(event: LeakTestItemEvent) => void>()
  /** On-demand bandwidth test cancel flag & listeners (R8). */
  const bandwidthScenario = options.bandwidth
  const diagnosticsFail = options.diagnostics === 'fail'
  let bandwidthCancel: { id: string | null; cancelled: boolean; wake?: () => void } | null = null
  /** Cancels that came before their test, as in the real backend. */
  const earlyBandwidthCancels = new Set<string>()
  const bandwidthProgressListeners = new Set<(event: BandwidthTestProgress) => void>()
  let bandwidthBatchCancel: { id: string | null; cancelled: boolean; wake?: () => void } | null = null
  const earlyBandwidthBatchCancels = new Set<string>()
  const bandwidthBatchProgressListeners = new Set<(event: BandwidthBatchProgress) => void>()
  const delayKinds = new Map<string, DelayKind>()
  /** Insight rows exist until cleared; enabling recording again brings demo rows back (R7). */
  let insightsCleared = false
  let linuxTunReady = Boolean(options.linuxTunReady)
  const linuxPkexecAvailable = options.linuxPkexecAvailable !== false
  /** Windows optional background service state (R4). */
  let winServiceState: WinServiceState =
    app.platform === 'windows' ? (options.winServiceState ?? 'not_installed') : 'unsupported'
  /** Cross-platform Wi-Fi scene state (R5). */
  let wifiSettings: WifiSceneSettings = defaultWifiSceneSettings()
  const wifiCurrentSsid: string | null = options.wifiCurrentSsid ?? null
  let wifiPermission: WifiPermissionState =
    options.wifiPermission ?? (app.platform === 'ios' ? 'granted' : 'granted')
  let wifiOverridden = false
  let wifiPreTrust: {
    wasConnected: boolean
    mode: Snapshot['mode']
    activeId: string | null
    selections: Record<string, string>
  } | null = null
  const wifiListeners = new Set<(status: WifiSceneStatus) => void>()
  /** WebDAV bidirectional auto-sync state (R6). */
  let syncEnabled = false
  let syncIntervalMins = 15
  let syncMaxRemote = 10
  let syncEncrypted = false
  let syncPassphrase: string | null = null
  const secretStoreAvailable = options.secretStoreAvailable !== false
  let syncPhase: SyncPhase = options.syncConflict ? 'conflict' : 'idle'
  let syncLastSyncedMs: number | null = options.syncConflict ? Date.now() - 120_000 : null
  let syncLastSyncedRev = options.syncConflict ? 3 : 0
  let syncConflict: SyncConflictInfo | null = options.syncConflict
    ? {
        detected_ms: Date.now(),
        local_hash: 'demo-local-hash',
        remote_rev: 4,
        remote_file: 'billow-sync-r000004-other-20261209-120000.json',
        remote_device: 'other-device',
        remote_updated_ms: Date.now() - 30_000,
        remote_encrypted: false,
        remote_hash: 'demo-remote-hash',
        diff: {
          has_changes: true,
          categories: [
            {
              category: 'profiles',
              changed: true,
              local_count: 3,
              remote_count: 3,
              added: ['云端新增配置'],
              modified: ['星河云'],
              removed: [],
              name_conflicts: ['星河云'],
            },
            {
              category: 'override_library',
              changed: true,
              local_count: 0,
              remote_count: 1,
              added: ['云端 DNS 覆写'],
              modified: [],
              removed: [],
              name_conflicts: [],
            },
            {
              category: 'visual_rules',
              changed: false,
              local_count: 0,
              remote_count: 0,
              added: [],
              modified: [],
              removed: [],
              name_conflicts: [],
            },
            {
              category: 'custom_nodes',
              changed: false,
              local_count: 0,
              remote_count: 0,
              added: [],
              modified: [],
              removed: [],
              name_conflicts: [],
            },
            {
              category: 'app_settings',
              changed: true,
              local_count: 1,
              remote_count: 1,
              added: [],
              modified: ['dns'],
              removed: [],
              name_conflicts: [],
            },
          ],
        },
      }
    : null
  let syncLastError: string | null = null
  let syncLocalDirty = Boolean(options.syncConflict)
  const syncListeners = new Set<(status: SyncStatus) => void>()
  const shellListeners = new Set<(shell: ShellState) => void>()
  const lanGuardListeners = new Set<(view: LanGuardView) => void>()
  const exitGuardListeners = new Set<(view: ExitGuardView) => void>()
  let demoDiagnosticsCleared = false
  const cliShimsListeners = new Set<(config: CliShimsConfig) => void>()
  const mcpStatusListeners = new Set<(status: McpStatusView) => void>()
  const mcpConfirmListeners = new Set<(req: McpConfirmRequest) => void>()

  let demoLanGuardSettings: LanGuardSettings = defaultLanGuardSettings()
  let demoExitGuard: ExitGuardView = defaultExitGuardView()
  let demoCliShims: CliShimsConfig = defaultCliShimsConfig()
  let demoMcpStatus: McpStatusView = { ...defaultMcpStatusView(), toolCount: 22 }
  let demoMcpToken = 'blw_demo000000000000000000000000000000000000000000000000000000demo'
  const demoMcpAudit: McpAuditEntry[] = []
  const demoPendingConfirms = new Map<string, McpConfirmRequest>()
  let demoFirewallInSync = true
  const demoRestoreJournal: RestoreJournal | null = null

  function buildDemoLanGuardView(): LanGuardView {
    const narrowed = demoLanGuardSettings.enabled && demoLanGuardSettings.policy === 'trusted_only'
    return {
      settings: JSON.parse(JSON.stringify(demoLanGuardSettings)),
      status: {
        enabled: demoLanGuardSettings.enabled,
        policy: demoLanGuardSettings.policy,
        narrowed,
        trust_state: demoLanGuardSettings.enabled ? (narrowed ? 'untrusted_other' : 'trusted') : 'trusted',
        reason: !demoLanGuardSettings.enabled ? 'disabled' : narrowed ? 'untrusted_network' : 'trusted_network',
        detail: !demoLanGuardSettings.enabled
          ? '局域网暴露防护未开启'
          : narrowed
            ? '当前网络未匹配信任列表，已临时收窄监听至 127.0.0.1'
            : '当前网络受信任，保持用户局域网监听配置',
      },
    }
  }

  function buildDemoAppRuleDegradations(cfg: AppRoutingConfig): AppRuleDegradation[] {
    if (state.engine === 'rust' || !cfg.enabled) return []
    const out: AppRuleDegradation[] = []
    for (const rule of cfg.rules) {
      if (!rule.enabled) continue
      if (rule.msix_package_families.length) {
        out.push({
          rule_id: rule.id,
          feature: 'msix_package_family',
          message: `规则「${rule.name}」的 MSIX 包匹配仅 Billow Rust 版支持`,
        })
      }
      if (rule.cmdline_patterns.length || rule.cwd_prefixes.length) {
        out.push({
          rule_id: rule.id,
          feature: 'shared_runtime_filter',
          message: `规则「${rule.name}」的命令行/CWD 过滤仅 Billow Rust 版支持`,
        })
      }
      if (rule.split_lanes.some((lane) => lane.enabled && lane.child_processes.length)) {
        out.push({
          rule_id: rule.id,
          feature: 'split_lane_child_process',
          message: `规则「${rule.name}」的子进程副通道仅 Billow Rust 版支持`,
        })
      }
    }
    return out
  }

  function syncDemoInboundSummaries() {
    const inbounds = state.settings.custom_inbounds ?? []
    const narrowed = buildDemoLanGuardView().status.narrowed
    const list: CustomInboundTraySummary[] = inbounds.map((ib) => {
      const effectiveListen = narrowed || !ib.allow_lan ? '127.0.0.1' : (ib.listen?.trim() || '0.0.0.0')
      const scheme = ib.protocol === 'socks5' ? 'socks5' : 'http'
      const host = effectiveListen === '0.0.0.0' ? '127.0.0.1' : effectiveListen
      return {
        id: ib.id,
        name: ib.name,
        protocol: ib.protocol === 'socks5' ? 'SOCKS5' : ib.protocol === 'http' ? 'HTTP' : 'Mixed',
        effective_listen: effectiveListen,
        port: ib.port,
        enabled: ib.enabled,
        allow_lan: ib.allow_lan,
        lan_narrowed: narrowed && ib.allow_lan,
        is_wsl: false,
        has_auth: Boolean(ib.username && ib.password),
        target_label: ib.target_type === 'direct' ? 'DIRECT' : ib.target || '默认分流',
        proxy_url: `${scheme}://${host}:${ib.port}`,
      }
    })
    const wsl = state.settings.wsl_proxy
    if (wsl?.enabled) {
      list.push({
        id: 'wsl-proxy',
        name: 'WSL 代理',
        protocol: 'Mixed',
        effective_listen: '172.24.16.1',
        port: wsl.port || 7898,
        enabled: true,
        allow_lan: false,
        lan_narrowed: false,
        is_wsl: true,
        has_auth: false,
        target_label: wsl.target_type === 'direct' ? 'DIRECT' : wsl.target || '默认分流',
        proxy_url: `http://172.24.16.1:${wsl.port || 7898}`,
      })
    }
    state.lan_guard_narrowed = narrowed
    state.custom_inbound_summaries = list
    state.app_rule_degradations = buildDemoAppRuleDegradations(
      state.settings.app_routing ?? defaultAppRoutingConfig(),
    )
  }
  /** Reusable override library items (R1). */
  interface DemoOverrideRecord {
    id: string
    name: string
    source_kind: OverrideSourceKind
    global: boolean
    enabled: boolean
    content: string
    url: string
    user_agent: string
    interval_hours: number
    updated_ms: number | null
    last_success_ms: number | null
    failure: string | null
    confirmed_script_sha256: string | null
  }
  let nextOverrideId = 1
  let overrideItems: DemoOverrideRecord[] = []
  /** Bounded local snapshots (R3), excluded from backups/sync. */
  interface DemoSnapshotRecord {
    meta: SnapshotMeta
    text: string
    profilePayload?: {
      profile_id: string
      content: string
      override_text: string
      override_ids: string[]
      profile_visual_rules: VisualRule[]
    }
    workspacePayload?: {
      override_items: DemoOverrideRecord[]
      visual_rules: Snapshot['visual_rules']
      visual_providers: Snapshot['visual_providers']
      profile_override_ids: Record<string, string[]>
    }
  }
  let installedAppsCached = false
  const DEMO_CURATED_PACKS: CuratedRulePack[] = [
    {
      id: 'adblock',
      name: '广告拦截',
      description: '拦截常见广告、追踪器与恶意弹窗域名',
      category: 'adblock',
      default_policy: 'REJECT',
      upstream_repo: 'https://github.com/MetaCubeX/meta-rules-dat',
      update_strategy: '每 24 小时自动更新（MRS 二进制规则集）',
      providers: [
        {
          name: 'billow-pack-ads',
          url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ads-all.mrs',
          behavior: 'domain',
          format: 'mrs',
          interval: 86400,
          no_resolve: false,
        },
      ],
    },
    {
      id: 'ai',
      name: 'AI 服务',
      description: 'OpenAI、Claude、Gemini、Perplexity 等海外 AI 服务域名',
      category: 'ai',
      default_policy: 'PROXY',
      upstream_repo: 'https://github.com/MetaCubeX/meta-rules-dat',
      update_strategy: '每 24 小时自动更新（MRS 二进制规则集）',
      providers: [
        {
          name: 'billow-pack-ai',
          url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ai-!cn.mrs',
          behavior: 'domain',
          format: 'mrs',
          interval: 86400,
          no_resolve: false,
        },
      ],
    },
    {
      id: 'streaming',
      name: '常见流媒体',
      description: 'Netflix、YouTube、Disney+ 等主流海外流媒体平台',
      category: 'streaming',
      default_policy: 'PROXY',
      upstream_repo: 'https://github.com/MetaCubeX/meta-rules-dat',
      update_strategy: '每 24 小时自动更新（MRS 二进制规则集）',
      providers: [
        {
          name: 'billow-pack-netflix',
          url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/netflix.mrs',
          behavior: 'domain',
          format: 'mrs',
          interval: 86400,
          no_resolve: false,
        },
        {
          name: 'billow-pack-youtube',
          url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/youtube.mrs',
          behavior: 'domain',
          format: 'mrs',
          interval: 86400,
          no_resolve: false,
        },
        {
          name: 'billow-pack-disney',
          url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/disney.mrs',
          behavior: 'domain',
          format: 'mrs',
          interval: 86400,
          no_resolve: false,
        },
      ],
    },
    {
      id: 'apple_microsoft',
      name: 'Apple / Microsoft',
      description: 'Apple iCloud/App Store 与 Microsoft 常见服务域名',
      category: 'apple',
      default_policy: 'DIRECT',
      upstream_repo: 'https://github.com/MetaCubeX/meta-rules-dat',
      update_strategy: '每 24 小时自动更新（MRS 二进制规则集）',
      providers: [
        {
          name: 'billow-pack-apple',
          url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/apple.mrs',
          behavior: 'domain',
          format: 'mrs',
          interval: 86400,
          no_resolve: false,
        },
        {
          name: 'billow-pack-microsoft',
          url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/microsoft.mrs',
          behavior: 'domain',
          format: 'mrs',
          interval: 86400,
          no_resolve: false,
        },
      ],
    },
    {
      id: 'cn_direct',
      name: '国内直连',
      description: '中国大陆常用域名与 IP 段直连分流',
      category: 'direct',
      default_policy: 'DIRECT',
      upstream_repo: 'https://github.com/MetaCubeX/meta-rules-dat',
      update_strategy: '每 24 小时自动更新（MRS 二进制规则集）',
      providers: [
        {
          name: 'billow-pack-cn-domain',
          url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs',
          behavior: 'domain',
          format: 'mrs',
          interval: 86400,
          no_resolve: false,
        },
        {
          name: 'billow-pack-cn-ip',
          url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs',
          behavior: 'ipcidr',
          format: 'mrs',
          interval: 86400,
          no_resolve: true,
        },
      ],
    },
  ]

  function validateDemoVisualProviders(incoming: VisualProvidersState): VisualProvidersState {
    const normalized = normalizeVisualProvidersState(incoming)
    let nextRuleId = Math.max(state.visual_providers.next_rule_id, normalized.next_rule_id, 1)
    let nextProxyId = Math.max(state.visual_providers.next_proxy_id, normalized.next_proxy_id, 1)
    const seenRuleNames = new Set<string>()
    const rule_providers = normalized.rule_providers.map((item) => {
      const name = item.name.trim()
      if (!name || /[\r\n,]/.test(name)) throw new Error(`规则集名称「${name}」无效`)
      const key = name.toLowerCase()
      if (seenRuleNames.has(key)) throw new Error(`规则集名称「${name}」重复，请使用唯一名称`)
      seenRuleNames.add(key)
      if (!parseHttpUrl(item.url.trim())) {
        throw new Error(`规则集「${name}」的 URL「${item.url}」无效，请填写合法的 http(s) 链接`)
      }
      if (item.behavior === 'classical' && item.format === 'mrs') {
        throw new Error(`规则集「${name}」配置无效：MRS 格式仅支持 domain 或 ipcidr 行为，不支持 classical`)
      }
      const id = item.id.trim() || `vrp${nextRuleId++}`
      return { ...item, id, name, url: item.url.trim() }
    })
    const seenProxyNames = new Set<string>()
    const proxy_providers = normalized.proxy_providers.map((item) => {
      const name = item.name.trim()
      if (!name || /[\r\n,]/.test(name)) throw new Error(`代理集名称「${name}」无效`)
      if (name.toLowerCase() === 'default') throw new Error('代理集名称不能使用保留名 default')
      const key = name.toLowerCase()
      if (seenProxyNames.has(key)) throw new Error(`代理集名称「${name}」重复，请使用唯一名称`)
      seenProxyNames.add(key)
      if (!parseHttpUrl(item.url.trim())) {
        throw new Error(`代理集「${name}」的 URL「${item.url}」无效，请填写合法的 http(s) 链接`)
      }
      if (item.health_check_enable && item.health_check_url.trim() && !parseHttpUrl(item.health_check_url.trim())) {
        throw new Error(`代理集「${name}」的健康检查 URL 无效`)
      }
      const id = item.id.trim() || `vpp${nextProxyId++}`
      return { ...item, id, name, url: item.url.trim() }
    })
    return { next_rule_id: nextRuleId, next_proxy_id: nextProxyId, rule_providers, proxy_providers }
  }
  let nextSnapshotId = 1
  let demoSnapshots: DemoSnapshotRecord[] = []
  const MAX_PROFILE_SNAPSHOTS = 15
  const MAX_WORKSPACE_SNAPSHOTS = 10
  /** Desktop global shortcuts (R39, R7): nothing is bound until the user records one. */
  const hotkeys = new Map<HotkeyAction, string>()
  const HOTKEY_LABELS: Record<HotkeyAction, string> = {
    connect: '连接 / 断开',
    proxy: '系统代理',
    tun: 'TUN 模式',
    'mode-rule': '规则',
    'mode-global': '全局',
    'mode-direct': '直连',
    'mode-cycle': '循环切换出站模式',
    'test-all': '全部节点测速',
    'refresh-all': '更新全部订阅',
    'copy-proxy-env': '复制终端代理环境变量',
    window: '显示 / 隐藏主窗口',
  }
  function hotkeySettings(): HotkeySettings {
    const available = options.platform !== 'android'
    return {
      available,
      reason: available ? null : '此系统不支持全局快捷键',
      platform: app.platform,
      bindings: [...hotkeys].map(([action, combo]) => ({ action, combo, active: available, error: null })),
    }
  }
  const delays = new Map<string, number | null>()
  interface DemoTailscaleNodeState {
    phase: 'unregistered' | 'pending_auth' | 'online'
    loggedOut: boolean
    origin: string
  }
  const tailscaleStates = new Map<string, DemoTailscaleNodeState>()
  const selections = new Map<string, string>([['节点选择', '香港 01']])
  if (options.longNames) {
    selections.set('节点选择', '自动选择')
    selections.set('漏网之鱼', '节点选择')
  }
  if (options.smart) selections.set('节点选择', 'Smart')
  interface SmartHistory {
    sites: Map<string, string>
    uses: Map<string, number>
    common: string
  }
  const smartHistory = new Map<string, SmartHistory>()
  const autoNow = new Map<string, string>()
  /** Nodes fixed on url-test / fallback groups; replayed whenever the demo kernel starts (R28). */
  const fixed = new Map<string, string>()
  const hiddenGroups = new Set(options.hiddenGroups ?? [])
  const pinnable = (type: string) => type === 'url-test' || type === 'fallback'
  let connections: ConnectionRow[] = []
  /** `stableConnections` seeds once per connected session. */
  let stableSeeded = false
  let totals = { up: 0, down: 0 }
  let startedAt: number | null = null
  let nextId = 1
  const listeners = new Set<(snapshot: Snapshot) => void>()
  const contents = new Map<string, string>()
  /**
   * Traffic history (R43) in the demo: the same date × profile × group × node
   * buckets as Rust, fed from the simulated connections on every poll while the
   * switch is on. Off until the user turns it on.
   */
  let trafficRecording = false
  // Set when recording is switched on or the view is cleared: the next poll only
  // adopts the open connections so bytes from before add nothing.
  let trafficSeed = false
  const trafficDays = new Map<string, Map<string, TrafficHistoryEntry>>()
  const trafficHourly = new Map<string, { upload: number; download: number }>()
  const trafficBaselines = new Map<string, { upload: number; download: number }>()
  /** App × domain × route rows by date: the drill-down, and the insights of a traffic scenario. */
  const trafficLinks = new Map<string, DemoTrafficRow[]>()
  const linksFrom = shiftDateKey(localDateKey(), -(DEMO_LINK_DAYS - 1))
  if (options.traffic) seedTraffic(options.traffic === 'busy')
  const DIRECT_POLICIES = new Set(['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'PASS-RULE', 'COMPATIBLE'])

  const groupsDef = (): { name: string; type: string; proxies: string[] }[] => [
    { name: '节点选择', type: 'select', proxies: ['自动选择', '故障转移', ...(state.engine === 'rust' ? ['Smart'] : []), ...(options.big ? DEMO_QUOTA_INFO : []), ...names, 'DIRECT'] },
    { name: '自动选择', type: 'url-test', proxies: names },
    { name: '故障转移', type: 'fallback', proxies: names.slice(0, 6) },
    { name: '流媒体', type: 'select', proxies: ['节点选择', ...names.filter((n) => !n.startsWith('德国'))] },
    { name: 'OpenAI', type: 'select', proxies: ['美国 01', '美国 02', '日本 01', '新加坡 01'] },
    { name: '国内网站', type: 'select', proxies: ['DIRECT', '节点选择'] },
    { name: '漏网之鱼', type: 'select', proxies: ['节点选择', 'DIRECT'] },
    ...(state.engine === 'rust' ? [{ name: 'Smart', type: 'smart', proxies: names }] : []),
    ...(options.loadBalance ? [{ name: '负载均衡', type: 'load-balance', proxies: names.slice(0, 4) }] : []),
    ...(options.big
      ? Array.from({ length: 24 }, (_, index) => ({ name: `策略组 ${index + 1}`, type: 'select', proxies: ['节点选择', '自动选择', ...names] }))
      : []),
  ]

  /** Top-level options of the demo profile file, as the backend would summarize them. */
  function demoProfileOptions(): Record<string, unknown> {
    return {
      'mixed-port': 7890,
      mode: 'rule',
      'allow-lan': false,
      ipv6: false,
      'log-level': 'info',
      'unified-delay': true,
      'tcp-concurrent': true,
      'find-process-mode': 'strict',
      'global-client-fingerprint': 'chrome',
      'external-controller': '127.0.0.1:9090',
      profile: { 'store-selected': true, 'store-fake-ip': true },
      dns: {
        enable: true,
        ipv6: false,
        'enhanced-mode': 'fake-ip',
        'fake-ip-range': '198.18.0.1/16',
        'default-nameserver': ['223.5.5.5', '119.29.29.29'],
        nameserver: ['https://doh.pub/dns-query', 'https://dns.alidns.com/dns-query'],
        'nameserver-policy': { 'geosite:geolocation-!cn': ['https://1.1.1.1/dns-query'] },
      },
      sniffer: { enable: true, sniff: { HTTP: { ports: [80] }, TLS: { ports: [443] }, QUIC: { ports: [443] } } },
      'geodata-mode': true,
      'geo-auto-update': false,
    }
  }

  /** Simple `key: scalar` lines of a 覆写; enough for the demo to show the layer. */
  function demoOverrideOptions(text: string): Record<string, unknown> {
    const out: Record<string, unknown> = {}
    for (const line of text.split(/\r?\n/)) {
      const match = /^([A-Za-z][\w-]*):\s*(\S.*)$/.exec(line)
      if (!match) continue
      const raw = match[2]!.replace(/\s+#.*$/, '').trim()
      out[match[1]!] = raw === 'true' ? true : raw === 'false' ? false : /^\d+$/.test(raw) ? Number(raw) : raw.replace(/^['"]|['"]$/g, '')
    }
    return out
  }

  /** Mirror of the backend's apply_settings for the options the overview shows. */
  function demoEffectiveOptions(prepared: Record<string, unknown>): Record<string, unknown> {
    const s = state.settings
    const out: Record<string, unknown> = JSON.parse(JSON.stringify(prepared))
    if (state.mode) out.mode = state.mode
    if (s.mixed_port) out['mixed-port'] = s.mixed_port
    const flags: [keyof typeof s, string][] = [
      ['allow_lan', 'allow-lan'],
      ['ipv6', 'ipv6'],
      ['unified_delay', 'unified-delay'],
      ['tcp_concurrent', 'tcp-concurrent'],
    ]
    for (const [key, name] of flags) if (s[key] != null) out[name] = s[key]
    if (s.allow_lan === false) {
      out['bind-address'] = '127.0.0.1'
    } else if (s.allow_lan === true) {
      const bind = out['bind-address']
      const host = typeof bind === 'string' ? bind.replace(/^\[(.*)\]$/, '$1') : ''
      if (typeof bind !== 'string' || host.toLowerCase() === 'localhost' || matchIpCidr(host, false, '127.0.0.0/8')
        || matchIpCidr(host, true, '::1/128') || matchIpCidr(host, true, '::ffff:7f00:0/104')) {
        out['bind-address'] = '*'
      }
    }
    if (s.log_level) out['log-level'] = s.log_level
    if (s.find_process_mode) out['find-process-mode'] = s.find_process_mode
    if (s.geodata_mode != null) out['geodata-mode'] = s.geodata_mode
    if (s.geodata_loader) out['geodata-loader'] = s.geodata_loader
    if (s.geo_auto_update != null) out['geo-auto-update'] = s.geo_auto_update
    if (s.geo_auto_update && s.geo_update_interval) out['geo-update-interval'] = s.geo_update_interval
    if (s.keep_alive_interval === 0) out['disable-keep-alive'] = true
    else if (s.keep_alive_interval != null) {
      out['disable-keep-alive'] = false
      out['keep-alive-interval'] = s.keep_alive_interval
    }
    const loopback = ['127.0.0.1/8', '::1/128']
    if (s.lan_auth.length) {
      out.authentication = s.lan_auth.map((entry) => `${entry.split(':')[0]}:••••`)
      out['skip-auth-prefixes'] = loopback
    }
    if (s.lan_allowed_ips.length) out['lan-allowed-ips'] = [...s.lan_allowed_ips, ...loopback]
    if (s.sniffer != null) out.sniffer = s.sniffer ? demoProfileOptions().sniffer : { enable: false }
    const sniffer = out.sniffer as Record<string, unknown> | undefined
    if (sniffer?.enable === true) {
      const sniff = { ...(sniffer.sniff as Record<string, Record<string, unknown>> | undefined) }
      const ports: [string, string[] | null][] = [
        ['HTTP', s.sniff_ports.http],
        ['TLS', s.sniff_ports.tls],
        ['QUIC', s.sniff_ports.quic],
      ]
      for (const [protocol, items] of ports) {
        if (items) sniff[protocol] = { ...sniff[protocol], ports: items.map((item) => (/^\d+$/.test(item) ? Number(item) : item)) }
      }
      sniffer.sniff = sniff
      if (s.sniff_force_domain) sniffer['force-domain'] = s.sniff_force_domain
      if (s.sniff_skip_domain) sniffer['skip-domain'] = s.sniff_skip_domain
      if (s.sniff_override_destination != null) sniffer['override-destination'] = s.sniff_override_destination
    }
    if (state.platform !== 'android') {
      const explicit: [string, number | null][] = [
        ['socks-port', s.socks_port],
        ['port', s.http_port],
        ['redir-port', s.redir_port],
        ['tproxy-port', s.tproxy_port],
      ]
      for (const [name, port] of explicit) if (port != null) out[name] = port
      if (s.interface_name === '') delete out['interface-name']
      else if (s.interface_name) out['interface-name'] = s.interface_name
      if (s.routing_mark === 0) delete out['routing-mark']
      else if (s.routing_mark != null) out['routing-mark'] = s.routing_mark
    }
    if (s.dns_override) {
      out.dns = {
        enable: true,
        ipv6: s.dns.ipv6,
        'enhanced-mode': s.dns.enhanced_mode,
        'fake-ip-range': s.dns.fake_ip_range,
        nameserver: s.dns.nameserver,
        'default-nameserver': s.dns.default_nameserver,
      }
    }
    if (state.platform !== 'android') {
      out.tun = {
        enable: state.tun,
        ...(s.tun.stack ? { stack: s.tun.stack } : {}),
        'auto-route': s.tun.auto_route,
        'auto-detect-interface': s.tun.auto_detect_interface,
        'strict-route': s.tun.strict_route,
        'dns-hijack': s.tun.dns_hijack,
        ...(s.tun.mtu ? { mtu: s.tun.mtu } : {}),
        ...(s.tun.route_address ? { 'route-address': s.tun.route_address } : {}),
        ...(s.tun.route_exclude_address ? { 'route-exclude-address': s.tun.route_exclude_address } : {}),
      }
    }
    return out
  }

  function addProfile(partial: Partial<ProfileItem>): ProfileItem {
    const id = `p${nextId++}`
    const profile: ProfileItem = {
      id,
      name: '新配置',
      kind: 'subscription',
      source: '',
      current: false,
      failure: null,
      override_text: '',
      override_ids: [],
      override_error: null,
      used: null,
      total: null,
      expire: null,
      last_success_ms: null,
      interval_hours: 0,
      updated_ms: null,
      proxy_count: names.length,
      age_recipients: [],
      user_agent: '',
      ...partial,
    }
    state.profiles.push(profile)
    contents.set(id, `mixed-port: 7890\nmode: rule\nproxies:\n${names.map((n) => `  - { name: "${n}", type: ${types.get(n)}, server: example.com, port: 443 }`).join('\n')}\n`)
    return profile
  }

  if (options.profiles !== false) {
    const now = Date.now()
    addProfile({
      name: '星河云',
      source: 'https://sub.example.com/api/v1/client/subscribe?token=demo',
      used: 86.4 * 1024 ** 3,
      total: 200 * 1024 ** 3,
      expire: Math.floor(now / 1000) + 41 * 86400,
      last_success_ms: now - 2 * 3600_000,
      updated_ms: now - 2 * 3600_000,
      interval_hours: 12,
    })
    addProfile({
      name: '备用机场',
      source: 'https://backup.example.net/link/abcdef?clash=1',
      used: 12.1 * 1024 ** 3,
      total: 50 * 1024 ** 3,
      expire: Math.floor(now / 1000) + 5 * 86400,
      last_success_ms: now - 3 * 86400_000,
      updated_ms: now - 3 * 86400_000,
    })
    addProfile({ name: 'home-lab.yaml', kind: 'local', proxy_count: 4, updated_ms: now - 9 * 86400_000 })
    state.active_id = 'p1'
    state.mixed_port = 7890
  }

  if (options.customRule) {
    state.visual_rules = {
      next_id: 2,
      rules: [
        {
          id: 'vr1',
          enabled: true,
          scope: { kind: 'global' },
          rule_type: 'DOMAIN-SUFFIX',
          value: 'github.com',
          policy: '节点选择',
          no_resolve: false,
          note: '开发网站',
          position: 'prepend',
        },
      ],
    }
  }

  if (state.platform === 'android') {
    state.installed = [
      { name: 'Chrome', package_name: 'com.android.chrome', system: false },
      { name: 'Telegram', package_name: 'org.telegram.messenger', system: false },
      { name: '微信', package_name: 'com.tencent.mm', system: false },
      { name: '支付宝', package_name: 'com.eg.android.AlipayGphone', system: false },
      { name: 'YouTube', package_name: 'com.google.android.youtube', system: false },
      { name: '哔哩哔哩', package_name: 'tv.danmaku.bili', system: false },
      { name: 'GitHub', package_name: 'com.github.android', system: false },
      { name: '招商银行', package_name: 'cmb.pb', system: false },
      { name: 'Google Play 服务', package_name: 'com.google.android.gms', system: true },
      { name: '设置', package_name: 'com.android.settings', system: true },
      { name: '系统界面', package_name: 'com.android.systemui', system: true },
    ]
    state.excluded = ['com.tencent.mm']
  }

  const ruleSeeds: { kind: string; payload: string; proxy: string }[] = [
    { kind: 'DomainSuffix', payload: 'openai.com', proxy: 'OpenAI' },
    { kind: 'DomainSuffix', payload: 'claude.ai', proxy: 'OpenAI' },
    { kind: 'DomainKeyword', payload: 'youtube', proxy: '流媒体' },
    { kind: 'DomainSuffix', payload: 'netflix.com', proxy: '流媒体' },
    { kind: 'DomainSuffix', payload: 'github.com', proxy: '节点选择' },
    { kind: 'DomainSuffix', payload: 'google.com', proxy: '节点选择' },
    { kind: 'RuleSet', payload: 'telegram', proxy: '节点选择' },
    { kind: 'DomainSuffix', payload: 'bilibili.com', proxy: '国内网站' },
    { kind: 'RuleSet', payload: 'cn-domains', proxy: '国内网站' },
    { kind: 'GeoIP', payload: 'LAN', proxy: 'DIRECT' },
    { kind: 'GeoIP', payload: 'CN', proxy: '国内网站' },
    { kind: 'Match', payload: '', proxy: '漏网之鱼' },
  ]
  const ruleCounts = [18, 6, 130, 24, 91, 512, 77, 0, 1204, 880, 320, 46]
  const ruleKeyList = ruleKeys(ruleSeeds)
  const rules: RuleRow[] = ruleSeeds.map((rule, index) => ({
    ...rule,
    hit_count: rulesExtra ? ruleCounts[index] ?? 0 : null,
    last_hit: rulesExtra ? new Date(Date.now() - (index + 1) * 7 * 60_000).toISOString() : null,
    key: ruleKeyList[index],
    disabled: false,
  }))
  const disabledRules = new Set<string>()
  const nodeTestListeners = new Set<(event: NodeTestEvent) => void>()
  let nodeTestSeq = 0
  let activeNodeTest: {
    runId: number
    cancelled: boolean
    timer: ReturnType<typeof setTimeout> | null
    finish: () => void
  } | null = null

  function cancelActiveNodeTest(): boolean {
    if (!activeNodeTest || activeNodeTest.cancelled) return false
    const current = activeNodeTest
    current.cancelled = true
    if (current.timer !== null) {
      clearTimeout(current.timer)
      current.timer = null
    }
    activeNodeTest = null
    current.finish()
    return true
  }

  const hoursAgo = (h: number) => new Date(Date.now() - h * 3600_000).toISOString()
  const providerRows: ProviderRow[] = [
    { name: options.latin ? 'Airport' : '机场订阅', kind: 'proxy', vehicle: 'HTTP', behavior: '', format: '', count: 19, updated_at: hoursAgo(5), used: 86 * 1024 ** 3, total: 200 * 1024 ** 3, expire: null },
    { name: options.latin ? 'Own nodes' : '自建节点', kind: 'proxy', vehicle: 'File', behavior: '', format: '', count: 3, updated_at: hoursAgo(80), used: null, total: null, expire: null },
    { name: 'cn-domains', kind: 'rule', vehicle: 'HTTP', behavior: 'Domain', format: 'MrsRule', count: 112480, updated_at: hoursAgo(20), used: null, total: null, expire: null },
    { name: 'telegram', kind: 'rule', vehicle: 'HTTP', behavior: 'IPCIDR', format: 'YamlRule', count: 18, updated_at: hoursAgo(20), used: null, total: null, expire: null },
    { name: 'private', kind: 'rule', vehicle: 'Inline', behavior: 'Classical', format: '', count: 6, updated_at: hoursAgo(20), used: null, total: null, expire: null },
  ]
  if (options.manyProviders) {
    const extra: [string, number][] = [
      ['Apple', 1592], ['BiliBili', 129], ['ChinaMax', 123062], ['Claude', 3], ['Disney', 174], ['GlobalMedia', 2265],
      ['Google', 701], ['Lan', 18], ['Microsoft', 380], ['Netflix', 47], ['OpenAI', 26], ['Steam', 64], ['YouTube', 59],
    ]
    for (const [name, count] of extra) {
      providerRows.push({ name, kind: 'rule', vehicle: 'HTTP', behavior: 'Classical', format: 'YamlRule', count, updated_at: hoursAgo(1), used: null, total: null, expire: null })
    }
  }

  const initialGeoAt = Date.now() - 3 * 86_400_000
  const geoStore: Record<string, { exists: boolean; size: number | null; modified_ms: number | null }> = {
    geoip: { exists: true, size: 11_534_336, modified_ms: initialGeoAt },
    geosite: { exists: true, size: 5_976_883, modified_ms: initialGeoAt },
    mmdb: { exists: true, size: 9_123_456, modified_ms: initialGeoAt },
    asn: { exists: false, size: null, modified_ms: null },
  }

  function demoGeoFiles() {
    return [
      { key: 'geoip', label: 'GeoIP', file: 'GeoIP.dat', ...geoStore.geoip },
      { key: 'geosite', label: 'GeoSite', file: 'GeoSite.dat', ...geoStore.geosite },
      { key: 'mmdb', label: 'MMDB', file: 'Country.mmdb', ...geoStore.mmdb },
      { key: 'asn', label: 'ASN', file: 'ASN.mmdb', ...geoStore.asn },
    ]
  }

  function log(level: LogLine['level'], message: string) {
    state.logs.push({ level, message, time_ms: Date.now(), hint: null, hint_kind: null })
    if (state.logs.length > 1000) state.logs.splice(0, state.logs.length - 1000)
  }

  function kernelLog(level: LogLine['level'], message: string) {
    const threshold = normalizeRuntimeLogLevel(state.settings.log_level || state.config_values.log_level)
    if (RUNTIME_LOG_LEVELS.indexOf(level) >= RUNTIME_LOG_LEVELS.indexOf(threshold)) log(level, message)
  }

  function enabledCustomNodes(): CustomNode[] {
    return state.custom_nodes.nodes.filter((item) => item.enabled)
  }

  function maybeAutoActivateCustomProfile() {
    if (state.profiles.length === 0 && !state.active_id && enabledCustomNodes().length > 0) {
      state.active_id = CUSTOM_PROFILE_ID
    }
  }

  function resolveCustomDialer(node: CustomNode, primaryGroup: string | null): string | null {
    const dialer = node.dialer
    if (dialer.kind === 'direct') return null
    if (dialer.kind === 'profile_group') return dialer.group || primaryGroup || null
    if (dialer.kind === 'fixed_proxy') return dialer.name || null
    if (dialer.kind === 'custom_node') {
      return state.custom_nodes.nodes.find((item) => item.id === dialer.id && item.enabled)?.name ?? null
    }
    return null
  }

  function computeCustomNodeWarnings(): CustomNodeWarning[] {
    const warnings: CustomNodeWarning[] = []
    const enabled = enabledCustomNodes()
    const standalone = state.active_id === CUSTOM_PROFILE_ID
    if (standalone) {
      if (state.custom_nodes.nodes.length > 0 && enabled.length === 0) {
        warnings.push({
          code: 'empty_custom_profile',
          node_id: null,
          rule_id: null,
          message: '当前处于纯自建模式，但没有启用的自建节点',
        })
      }
    } else if (!state.custom_nodes.overlay_enabled || enabled.length === 0) {
      return warnings
    }

    const baseDefs = standalone ? [] : groupsDef()
    const availableTargets = new Set<string>([
      ...baseDefs.map((group) => group.name),
      ...(standalone ? [] : names),
    ])
    for (const node of enabled) {
      const dialer = node.dialer
      if (dialer.kind === 'custom_node') {
        const target = state.custom_nodes.nodes.find((item) => item.id === dialer.id)
        if (!target || !target.enabled) {
          warnings.push({
            code: 'missing_dialer',
            node_id: node.id,
            rule_id: null,
            message: `节点「${node.name}」指向的前置自建节点不可用`,
          })
        }
      } else if (dialer.kind === 'fixed_proxy') {
        if (standalone || !availableTargets.has(dialer.name)) {
          warnings.push({
            code: 'missing_dialer',
            node_id: node.id,
            rule_id: null,
            message: `节点「${node.name}」指定的前置代理「${dialer.name}」不存在`,
          })
        }
      } else if (dialer.kind === 'profile_group') {
        if (standalone) {
          warnings.push({
            code: 'missing_dialer',
            node_id: node.id,
            rule_id: null,
            message: `节点「${node.name}」设置了通过订阅代理组中转，但当前为纯自建模式`,
          })
        } else if (dialer.group && !availableTargets.has(dialer.group)) {
          warnings.push({
            code: 'missing_dialer',
            node_id: node.id,
            rule_id: null,
            message: `节点「${node.name}」指定的订阅代理组「${dialer.group}」不存在`,
          })
        }
      }
    }
    if (state.custom_nodes.rules_enabled) {
      for (const rule of state.custom_nodes.rules) {
        if (!rule.enabled) continue
        if (rule.target.kind === 'custom_node') {
          const targetId = rule.target.id
          const target = state.custom_nodes.nodes.find((item) => item.id === targetId)
          if (!target || !target.enabled) {
            warnings.push({
              code: 'missing_rule_target',
              node_id: targetId,
              rule_id: rule.id,
              message: '部分落地分流规则指向的自建节点已停用或删除',
            })
          }
        }
      }
    }
    return warnings
  }

  function catalogGroupsDef(): { name: string; type: string; proxies: string[] }[] {
    if (state.active_id === CUSTOM_PROFILE_ID) {
      const enabled = enabledCustomNodes()
      const customNames = enabled.map((item) => item.name)
      const standaloneBase = [
        { name: '节点选择', type: 'select', proxies: ['自动选择', ...customNames, 'DIRECT'] },
        { name: '自动选择', type: 'url-test', proxies: [...customNames] },
      ]
      if (state.mode !== 'global') return standaloneBase
      return [
        { name: 'GLOBAL', type: 'select', proxies: ['节点选择', '自动选择', ...customNames, 'DIRECT', 'REJECT'] },
        ...standaloneBase,
      ]
    }
    const base = groupsDef().map((group) => ({ ...group, proxies: [...group.proxies] }))
    const enabled = state.custom_nodes.overlay_enabled ? enabledCustomNodes() : []
    if (enabled.length > 0) {
      const customNames = enabled.map((item) => item.name)
      const primary = base.find((group) => group.type === 'select')
      if (primary && !primary.proxies.includes(LANDING_GROUP_NAME)) {
        primary.proxies.unshift(LANDING_GROUP_NAME)
      }
      if (!base.some((group) => group.name === LANDING_GROUP_NAME)) {
        base.push({ name: LANDING_GROUP_NAME, type: 'select', proxies: customNames })
      }
    }
    if (state.mode !== 'global' || base.some((group) => group.name === 'GLOBAL')) return base
    const proxies = [
      ...base.map((group) => group.name),
      ...names.filter((name) => !base.some((group) => group.name === name)),
      ...enabled.map((item) => item.name),
      'DIRECT',
      'REJECT',
    ]
    return [{ name: 'GLOBAL', type: 'select', proxies }, ...base]
  }

  function catalog(): NodeGroup[] {
    if (!state.active_id) return []
    const defs = catalogGroupsDef()
    const customByName = new Map(enabledCustomNodes().map((item) => [item.name, item]))
    const primaryGroup =
      state.active_id === CUSTOM_PROFILE_ID
        ? null
        : defs.find((group) => group.type === 'select' && group.name !== LANDING_GROUP_NAME && group.name !== 'GLOBAL')
            ?.name ?? null
    return defs.map((group) => {
      const manual = group.type === 'select'
      const canPin = pinnable(group.type)
      const pinned = canPin ? fixed.get(group.name) ?? null : null
      const now = manual
        ? selections.get(group.name) ?? group.proxies[0] ?? ''
        : group.type === 'smart' ? (state.kernel_running && state.active_id ? smartHistory.get(state.active_id)?.common ?? '' : '')
        : autoNow.get(group.name) ?? pinned ?? (state.kernel_running ? group.proxies[0] ?? '' : '')
      return {
        name: group.name,
        kind: manual ? 'manual' : 'auto',
        now,
        sort: 'default',
        group_type: group.type,
        icon: groupIcons[group.name] ?? null,
        pinnable: canPin,
        fixed: pinned,
        hidden: hiddenGroups.has(group.name),
        nodes: group.proxies.map((name) => {
          const delay = delays.get(name)
          const delayKind = typeof delay === 'number' ? (delayKinds.get(name) ?? 'http') : null
          const custom = customByName.get(name)
          if (custom) {
            const dialerProxy = resolveCustomDialer(custom, primaryGroup)
            const baseTags = DEMO_TAGS[custom.protocol] ?? []
            return {
              name,
              delay_ms: delay ?? null,
              ...(delayKind ? { delay_kind: delayKind } : {}),
              failed: delay === null,
              selected: name === now,
              node_type: custom.protocol,
              tags: dialerProxy ? [...baseTags, '链式'] : baseTags,
              ...(dialerProxy ? { dialer_proxy: dialerProxy } : {}),
            }
          }
          const baseTags = DEMO_TAGS[types.get(name) ?? ''] ?? []
          const isChained = name === DEMO_LONG_NAMES[2]
          return {
            name,
            provider_name: nodeProviders?.get(name),
            delay_ms: delay ?? null,
            ...(delayKind ? { delay_kind: delayKind } : {}),
            failed: delay === null,
            selected: name === now,
            node_type:
              types.get(name) ??
              defs.find((g) => g.name === name)?.type ??
              (name === 'DIRECT' ? 'direct' : name === 'REJECT' ? 'reject' : ''),
            tags: isChained ? [...baseTags, 'chained'] : baseTags,
            ...(isChained ? { dialer_proxy: '香港 01' } : {}),
            // Static marks only exist while the preference is on (R4).
            ...(app.insecure_node_marks && types.get(name) === 'vmess' ? { insecure: ['plaintext'] } : {}),
          }
        }),
      }
    })
  }

  function makeConnection(pick?: string): ConnectionRow {
    const host = pick ?? HOSTS[Math.floor(Math.random() * HOSTS.length)]
    const custom = customRuleForHost(host)
    const target = custom?.policy ?? (host.includes('bilibili') ? 'DIRECT' : options.longNames ? '漏网之鱼' : '节点选择')
    const hops: string[] = []
    let smartDecision: ConnectionRow['smartDecision']
    for (let at: string | undefined = target; at && !hops.includes(at); ) {
      hops.unshift(at)
      const group = catalog().find((item) => item.name === at)
      if (group?.group_type === 'smart' && state.active_id) {
        let history = smartHistory.get(state.active_id)
        if (!history) {
          history = { sites: new Map(), uses: new Map(), common: '' }
          smartHistory.set(state.active_id, history)
        }
        const prior = history.sites.get(host)
        const member = prior ?? names[host.length % names.length]!
        smartDecision = { group: group.name, member, reason: prior ? 'affinity' : 'cold-start', phase: 'transfer' }
        history.sites.set(host, member)
        const used = (history.uses.get(member) ?? 0) + 1
        history.uses.set(member, used)
        if (used > (history.uses.get(history.common) ?? 0)) history.common = member
        at = member
      } else {
        at = group ? group.now || undefined : undefined
      }
    }
    if (!smartDecision && !options.longNames && hops.length > 2) hops.splice(1, hops.length - 2)
    const chain = hops[0] ?? 'DIRECT'
    return {
      id: Math.random().toString(16).slice(2, 10) + '-' + Date.now().toString(16),
      host,
      outbound: chain,
      network: Math.random() > 0.85 ? 'udp' : 'tcp',
      conn_type: 'HTTP Connect',
      destination: `${Math.floor(Math.random() * 223) + 1}.${Math.floor(Math.random() * 255)}.0.${Math.floor(Math.random() * 255)}:443`,
      source: `127.0.0.1:${50000 + Math.floor(Math.random() * 9000)}`,
      process: PROCESSES[Math.floor(Math.random() * PROCESSES.length)],
      rule: custom ? DEMO_RULE_KINDS[custom.rule_type] ?? custom.rule_type : host.includes('bilibili') ? 'DomainSuffix' : 'Match',
      rule_payload: custom?.value ?? (host.includes('bilibili') ? 'bilibili.com' : ''),
      chains: hops,
      ...(smartDecision ? { smartDecision } : {}),
      upload: Math.floor(Math.random() * 40_000),
      download: Math.floor(Math.random() * 4_000_000),
      start: new Date(Date.now() - Math.floor(Math.random() * 600_000)).toISOString(),
    }
  }

  function tick() {
    if (!state.connected) {
      state.upload = null
      state.download = null
      state.upload_total = null
      state.download_total = null
      connections = []
      stableSeeded = false
      trafficBaselines.clear()
      return
    }
    const wave = Math.sin(Date.now() / 4000)
    const up = Math.max(0, Math.round(18_000 + wave * 12_000 + Math.random() * 15_000))
    const down = Math.max(0, Math.round(420_000 + wave * 380_000 + Math.random() * 600_000))
    state.upload = up
    state.download = down
    totals = { up: totals.up + up, down: totals.down + down }
    state.upload_total = totals.up
    state.download_total = totals.down
    if (options.stableConnections !== undefined) {
      if (!stableSeeded) {
        stableSeeded = true
        connections = Array.from({ length: options.stableConnections }, (_, index) => ({
          ...makeConnection(HOSTS[index % HOSTS.length]),
          id: `stable-${index + 1}`,
        }))
      }
      return
    }
    connections = connections
      .filter(() => Math.random() > 0.06)
      .map((row) => ({ ...row, upload: row.upload + Math.floor(Math.random() * 3000), download: row.download + Math.floor(Math.random() * 90_000) }))
    while (connections.length < 14) connections.push(makeConnection())
    // Keep one DIRECT row alive so the route filter always has both sides to show.
    if (!connections.some((row) => row.chains[0] === 'DIRECT')) {
      connections[connections.length - 1] = makeConnection(HOSTS.find((host) => host.includes('bilibili')))
    }
    if (options.customRule && !connections.some((row) => row.host === 'api.github.com')) {
      // Not the DIRECT row kept above.
      connections[Math.max(0, connections.findIndex((row) => row.chains[0] !== 'DIRECT'))] = makeConnection('api.github.com')
    }
    if (Math.random() > 0.6) {
      const row = connections[Math.floor(Math.random() * connections.length)]
      kernelLog('info', `[TCP] ${row.source} --> ${row.host}:443 match ${row.rule}(${row.rule_payload}) using ${row.chains.join('[')}${row.chains.length > 1 ? ']' : ''}`)
    }
    if (Math.random() > 0.97) kernelLog('warning', `[UDP] dial ${selections.get('节点选择')} error: i/o timeout`)
  }

  function findDemoTailscaleRuntimeNode(nodeName: string): {
    runtimeName: string
    customNode: CustomNode | null
  } | null {
    const clean = nodeName.trim()
    if (!clean) return null
    const included = state.active_id === CUSTOM_PROFILE_ID || state.custom_nodes.overlay_enabled
    if (included) {
      const custom = state.custom_nodes.nodes.find(
        (n) => n.enabled && n.protocol.toLowerCase() === 'tailscale' && n.name === clean,
      )
      if (custom) return { runtimeName: custom.name, customNode: custom }
    }
    for (const group of state.node_catalog) {
      for (const item of group.nodes) {
        if (item.node_type.toLowerCase() === 'tailscale' && item.name === clean) {
          return { runtimeName: item.name, customNode: null }
        }
      }
    }
    return null
  }

  function demoTailscaleOrigin(customNode: CustomNode | null): string {
    const fields = customNode ? parseSimpleYamlMap(customNode.raw_yaml) ?? {} : {}
    const controlUrl = (fields['control-url'] ?? '').trim()
    if (controlUrl) {
      try {
        return new URL(controlUrl).origin
      } catch {
        // fall back to default Tailscale login origin
      }
    }
    return 'https://login.tailscale.com'
  }

  function buildDemoTailscaleStatus(nodeName: string): TailscaleStatus {
    const found = findDemoTailscaleRuntimeNode(nodeName)
    if (!found) throw new Error('node_unavailable')
    const fields = found.customNode ? parseSimpleYamlMap(found.customNode.raw_yaml) ?? {} : {}
    const hostname = (fields.hostname ?? '').trim() || 'billow'
    const authKey = (fields['auth-key'] ?? fields.auth_key ?? '').trim()
    const exitNodeCfg = (fields['exit-node'] ?? '').trim() || null
    const allowLan = fields['exit-node-allow-lan-access'] === 'true'
    const viaDialer = Boolean(found.customNode && found.customNode.dialer.kind !== 'direct')

    let entry = tailscaleStates.get(found.runtimeName)
    if (!entry) {
      entry = {
        phase: authKey ? 'online' : 'unregistered',
        loggedOut: false,
        origin: demoTailscaleOrigin(found.customNode),
      }
      tailscaleStates.set(found.runtimeName, entry)
    } else if (!entry.loggedOut && entry.phase === 'unregistered' && authKey) {
      entry.phase = 'online'
    }

    if (entry.phase !== 'online') {
      return {
        phase: entry.phase,
        self_node: {
          hostname,
          dns_name: null,
          tailnet: null,
          ips: [],
          home_derp_id: null,
          home_derp_code: null,
          home_derp_name: null,
          key_expiry: null,
          via_dialer_proxy: viaDialer,
        },
        exit_node: {
          configured: exitNodeCfg,
          active_peer_name: null,
          active_peer_ip: null,
          allow_lan_access: allowLan,
        },
        peers: [],
        last_error: null,
      }
    }

    const basePeers: Omit<TailscalePeerStatus, 'is_active_exit'>[] = [
      {
        name: 'office-nas',
        dns_name: 'office-nas.taildemo.ts.net.',
        ips: ['100.64.0.21', 'fd7a:115c:a1e0::21'],
        online: true,
        path: viaDialer ? 'derp' : 'lan',
        active_endpoint: viaDialer ? null : '192.168.1.20:41641',
        rtt_ms: viaDialer ? 42 : 4,
        derp_region: 20,
        advertised_routes: ['10.10.0.0/24', '192.168.50.0/24'],
        is_exit_node: false,
      },
      {
        name: 'tokyo-exit',
        dns_name: 'tokyo-exit.taildemo.ts.net.',
        ips: ['100.64.0.32', 'fd7a:115c:a1e0::32'],
        online: true,
        path: viaDialer ? 'derp' : 'p2p',
        active_endpoint: viaDialer ? null : '203.0.113.32:41641',
        rtt_ms: viaDialer ? 58 : 34,
        derp_region: 8,
        advertised_routes: [],
        is_exit_node: true,
      },
      {
        name: 'home-mac',
        dns_name: 'home-mac.taildemo.ts.net.',
        ips: ['100.64.0.45'],
        online: true,
        path: 'derp',
        active_endpoint: null,
        rtt_ms: 68,
        derp_region: 20,
        advertised_routes: [],
        is_exit_node: false,
      },
      {
        name: 'backup-box',
        dns_name: 'backup-box.taildemo.ts.net.',
        ips: ['100.64.0.99'],
        online: false,
        path: 'idle',
        active_endpoint: null,
        rtt_ms: null,
        derp_region: 20,
        advertised_routes: [],
        is_exit_node: false,
      },
    ]

    const activeExitPeer = exitNodeCfg
      ? basePeers.find((peer) => {
          if (!peer.is_exit_node || !peer.online) return false
          if (exitNodeCfg === 'auto:any') return true
          return (
            peer.name.toLowerCase() === exitNodeCfg.toLowerCase() ||
            peer.dns_name.replace(/\.$/, '').toLowerCase() === exitNodeCfg.replace(/\.$/, '').toLowerCase() ||
            peer.ips.includes(exitNodeCfg)
          )
        }) ?? null
      : null

    const peers: TailscalePeerStatus[] = basePeers.map((peer) => ({
      ...peer,
      is_active_exit: Boolean(activeExitPeer && activeExitPeer.name === peer.name),
    }))

    return {
      phase: 'online',
      self_node: {
        hostname,
        dns_name: `${hostname}.taildemo.ts.net.`,
        tailnet: 'taildemo.ts.net',
        ips: ['100.64.0.10', 'fd7a:115c:a1e0::10'],
        home_derp_id: 20,
        home_derp_code: 'hkg',
        home_derp_name: 'Hong Kong',
        key_expiry: null,
        via_dialer_proxy: viaDialer,
      },
      exit_node: {
        configured: exitNodeCfg,
        active_peer_name: activeExitPeer?.name ?? null,
        active_peer_ip: activeExitPeer?.ips[0] ?? null,
        allow_lan_access: allowLan,
      },
      peers,
      last_error: null,
    }
  }

  function hasAnyDemoTailscaleProxy(): boolean {
    if (!state.active_id) return false
    const included = state.active_id === CUSTOM_PROFILE_ID || state.custom_nodes.overlay_enabled
    if (
      included &&
      state.custom_nodes.nodes.some((n) => n.enabled && n.protocol.toLowerCase() === 'tailscale')
    ) {
      return true
    }
    return state.node_catalog.some((group) =>
      group.nodes.some((item) => item.node_type.toLowerCase() === 'tailscale'),
    )
  }

  function computeDemoTailscaleRoutingState(): TailscaleRoutingState {
    const routing = normalizeTailscaleRouting(state.settings.tailscale_routing)
    const hasBypass = Boolean((state.settings.system_proxy.tailscale_bypass || '').trim())
    const bypassConflict = hasBypass && hasAnyDemoTailscaleProxy()
    if (!routing.enabled) {
      return {
        ...defaultTailscaleRoutingState(),
        conflict_with_bypass: bypassConflict,
      }
    }
    if (!state.active_id) {
      return {
        ...defaultTailscaleRoutingState(),
        status: 'inactive_node_missing',
        missing_reason: 'no_profile',
        conflict_with_bypass: bypassConflict,
      }
    }
    if (!routing.node_name) {
      return {
        ...defaultTailscaleRoutingState(),
        status: 'inactive_node_missing',
        missing_reason: 'no_node_selected',
        conflict_with_bypass: bypassConflict,
      }
    }
    const matchingCustom = state.custom_nodes.nodes.find(
      (n) => n.protocol.toLowerCase() === 'tailscale' && n.name === routing.node_name,
    )
    const runtimeFound = findDemoTailscaleRuntimeNode(routing.node_name)
    if (!runtimeFound) {
      let reason: string = 'node_not_found'
      if (matchingCustom && !matchingCustom.enabled) {
        reason = 'node_disabled'
      } else if (matchingCustom && state.active_id !== CUSTOM_PROFILE_ID && !state.custom_nodes.overlay_enabled) {
        reason = 'overlay_disabled'
      }
      return {
        ...defaultTailscaleRoutingState(),
        status: 'inactive_node_missing',
        missing_reason: reason,
        conflict_with_bypass: bypassConflict,
      }
    }
    const runtimeName = runtimeFound.runtimeName
    if (/[,(\r\n]/.test(runtimeName)) {
      return {
        ...defaultTailscaleRoutingState(),
        status: 'inactive_node_incompatible',
        runtime_node_name: runtimeName,
        missing_reason: 'node_name_incompatible',
        conflict_with_bypass: bypassConflict,
      }
    }
    const rules: string[] = []
    if (routing.magic_dns) {
      rules.push(`DOMAIN-SUFFIX,ts.net,${runtimeName}`)
      if (routing.tailnet_domain && routing.tailnet_domain.toLowerCase() !== 'ts.net') {
        rules.push(`DOMAIN-SUFFIX,${routing.tailnet_domain},${runtimeName}`)
      }
    }
    if (routing.scope === 'network') {
      rules.push(`IP-CIDR,100.64.0.0/10,${runtimeName},no-resolve`)
      rules.push(`IP-CIDR6,fd7a:115c:a1e0::/48,${runtimeName},no-resolve`)
    }
    for (const route of routing.routes) {
      const kind = route.includes(':') ? 'IP-CIDR6' : 'IP-CIDR'
      const cidr = route.includes('/') ? route : `${route}${route.includes(':') ? '/128' : '/32'}`
      const line = `${kind},${cidr},${runtimeName},no-resolve`
      if (!rules.includes(line)) rules.push(line)
    }

    const magicDnsIncompatible = routing.magic_dns && /[/?#@]/.test(runtimeName)
    const encodedNode = runtimeName.replace(/%/g, '%25')
    const dnsPolicies: string[] = []
    if (routing.magic_dns && !magicDnsIncompatible) {
      dnsPolicies.push(`+.ts.net -> tailscale://${encodedNode}`)
      if (routing.tailnet_domain && routing.tailnet_domain.toLowerCase() !== 'ts.net') {
        dnsPolicies.push(`+.${routing.tailnet_domain} -> tailscale://${encodedNode}`)
      }
    }

    const conflict = hasBypass
    const status = conflict
      ? 'conflict_with_bypass'
      : magicDnsIncompatible
        ? 'inactive_magic_dns_incompatible'
        : 'active'

    return {
      status,
      runtime_node_name: runtimeName,
      missing_reason: magicDnsIncompatible ? 'magic_dns_node_name_incompatible' : null,
      dns_disabled: false,
      conflict_with_bypass: conflict,
      injected_rules: rules,
      injected_dns_policies: dnsPolicies,
    }
  }

  function snapshot(): Snapshot {
    state.connected = state.kernel_running && (state.system_proxy || state.tun || state.vpn)
    tick()
    recordTrafficHistory()
    state.profiles.forEach((profile) => (profile.current = profile.id === state.active_id))
    const failure = Boolean(options.connectionsFailure) && state.connected
    state.connections = failure ? [] : [...connections]
    state.connection_total = state.connected && !failure ? connections.length : 0
    state.connections_error = failure ? '连接没有读取' : null
    state.kernel_memory = state.connected ? 128 * 1024 * 1024 : null
    state.kernel_uptime_secs =
      state.connected && startedAt !== null ? Math.max(0, Math.floor((Date.now() - startedAt) / 1000)) : null
    state.node_catalog = catalog()
    state.nodes_notice = state.active_id ? null : '需要先添加或更新配置'
    state.config_values = {
      ...emptyConfigValues(),
      mixed_port: 7890,
      allow_lan: false,
      ipv6: false,
      log_level: 'info',
      unified_delay: true,
      tcp_concurrent: true,
      find_process_mode: 'strict',
      sniffer: true,
      sniff_http_ports: ['80'],
      sniff_tls_ports: ['443'],
      sniff_quic_ports: ['443'],
    }
    state.mixed_port = state.settings.mixed_port ?? (state.active_id ? 7890 : null)
    state.custom_profile_active = state.active_id === CUSTOM_PROFILE_ID
    state.custom_nodes_warnings = computeCustomNodeWarnings()
    state.landing_presets = defaultLandingPresets()
    state.override_library = overrideItems.map(toOverrideView)
    state.visual_rule_warnings = computeVisualRuleWarnings(state.active_id, state.visual_rules.rules)
    state.visual_provider_warnings = compileProviderRules(state.active_id).warnings
    state.tailscale_routing_state = computeDemoTailscaleRoutingState()
    if (killSwitchBlocking) state.kill_switch_blocking = true
    else delete state.kill_switch_blocking
    if (options.linuxSystemProxy !== undefined) {
      state.linux_system_proxy = options.linuxSystemProxy
    } else if (app.platform === 'linux') {
      const host = state.settings.system_proxy.host.trim() || '127.0.0.1'
      const port = state.mixed_port || state.settings.mixed_port || 7890
      state.linux_system_proxy = {
        desktop: 'gnome',
        wm_name: null,
        supported: true,
        backend: 'gnome',
        reason: null,
        env_command: `export https_proxy=http://${host}:${port} http_proxy=http://${host}:${port} all_proxy=socks5://${host}:${port}`,
      }
    } else {
      delete state.linux_system_proxy
    }
    const result = structuredClone(state)
    const declared = Boolean(state.active_id) && state.active_id !== CUSTOM_PROFILE_ID
    result.has_proxy_sets = declared && providerRows.some((row) => row.kind === 'proxy')
    result.has_rule_sets = declared && providerRows.some((row) => row.kind === 'rule')
    return options.latin ? latinize(result) : result
  }

  function effectiveHomeLayout(): HomeLayoutConfig {
    return normalizeHomeLayout(homeLayout, {
      autoExitIp: app.auto_exit_ip,
      homeTodayUsage: app.home_today_usage !== false,
    })
  }

  function effectiveWebsiteCheckTargets(): WebsiteCheckTarget[] {
    return websiteCheckTargets ? websiteCheckTargets.map((item) => ({ ...item })) : defaultWebsiteCheckTargets()
  }

  function currentShellState(): ShellState {
    return {
      theme,
      palette,
      last_entry: entry,
      language,
      locale: resolveLanguage(language, systemLocale),
      favorite_nodes: structuredClone(favoriteNodes),
      home_pinned_groups: [...homePinnedGroups],
      home_layout: effectiveHomeLayout(),
      website_check_targets: effectiveWebsiteCheckTargets(),
      floating_window: Boolean(app.floating_window),
    }
  }

  function emitShellChanged() {
    const next = currentShellState()
    shellListeners.forEach((handler) => handler(next))
  }

  function detectOverrideKind(text: string): 'yaml' | 'script' {
    return overrideLanguage(text) === 'javascript' ? 'script' : 'yaml'
  }

  function demoSha256Hex(text: string): string {
    const bytes = new TextEncoder().encode(text)
    const h1 = fnv1a32(bytes)
    const h2 = fnv1a32(new TextEncoder().encode(`b:${text}`))
    const h3 = fnv1a32(new TextEncoder().encode(`c:${text.length}:${text}`))
    const h4 = fnv1a32(new TextEncoder().encode(`d:${text}:billow`))
    const part = (v: number) => (v >>> 0).toString(16).padStart(8, '0')
    return `${part(h1)}${part(h2)}${part(h3)}${part(h4)}${part(h1 ^ h3)}${part(h2 ^ h4)}${part(h1 ^ h2)}${part(h3 ^ h4)}`
  }

  function toOverrideView(item: DemoOverrideRecord): OverrideItemView {
    const kind = detectOverrideKind(item.content)
    const sha = demoSha256Hex(item.content)
    const needsConfirm =
      item.source_kind === 'remote' &&
      item.content.trim().length > 0 &&
      kind === 'script' &&
      item.confirmed_script_sha256 !== sha
    return {
      id: item.id,
      name: item.name,
      source_kind: item.source_kind,
      global: item.global,
      enabled: item.enabled,
      content: item.content,
      url: item.url,
      user_agent: item.user_agent,
      interval_hours: item.interval_hours,
      updated_ms: item.updated_ms,
      last_success_ms: item.last_success_ms,
      failure: item.failure,
      kind,
      content_sha256: sha,
      confirmed_script_sha256: item.confirmed_script_sha256,
      needs_script_confirmation: needsConfirm,
    }
  }

  function validVisualRuleTargets(profileId: string | null): Set<string> {
    const targets = new Set<string>([
      'DIRECT',
      'REJECT',
      'REJECT-DROP',
      'PASS',
      'PASS-RULE',
      'COMPATIBLE',
      'GLOBAL',
    ])
    const defs =
      profileId === CUSTOM_PROFILE_ID || (!profileId && state.active_id === CUSTOM_PROFILE_ID)
        ? catalogGroupsDef()
        : groupsDef()
    for (const group of defs) targets.add(group.name)
    for (const node of names) targets.add(node)
    if (state.custom_nodes.overlay_enabled && enabledCustomNodes().length > 0) {
      targets.add(LANDING_GROUP_NAME)
      for (const node of enabledCustomNodes()) targets.add(node.name)
    }
    return targets
  }

  function validateDemoVisualRules(rulesList: VisualRule[]): VisualRule[] {
    const seen = new Set<string>()
    const cleaned: VisualRule[] = []
    for (const raw of rulesList) {
      const ruleType = raw.rule_type
      if (!(VISUAL_RULE_TYPES as readonly string[]).includes(ruleType)) {
        throw new Error(`不支持的规则类型：${ruleType}`)
      }
      let value = raw.value.trim()
      const policy = raw.policy.trim()
      if (!value) throw new Error('规则匹配值不能为空')
      if (!policy) throw new Error('规则目标策略不能为空')
      if (
        (ruleType === 'IP-CIDR' || ruleType === 'IP-CIDR6' || ruleType === 'SRC-IP-CIDR') &&
        !isCidrEntry(value)
      ) {
        throw new Error(`无效的 CIDR：${value}`)
      }
      if (ruleType === 'DST-PORT') {
        const segments = value.split('/').map((s) => s.trim()).filter(Boolean)
        if (!segments.length || !segments.every((seg) => isPortEntry(seg))) {
          throw new Error(`无效的端口表达式：${value}`)
        }
        value = segments.join('/')
      }
      if (ruleType === 'NETWORK') {
        if (!/^(tcp|udp)$/i.test(value)) {
          throw new Error(`无效的网络协议：${value}（仅支持 tcp 或 udp）`)
        }
        value = value.toLowerCase()
      }
      if (ruleType === 'IP-ASN') {
        const digits = value.replace(/^as/i, '').trim()
        if (!/^\d+$/.test(digits) || Number(digits) <= 0 || Number(digits) > 0xffffffff) {
          throw new Error(`无效的 ASN 编号：${value}`)
        }
        value = String(Number(digits))
      }
      if (ruleType === 'DOMAIN-REGEX') {
        try {
          new RegExp(value)
        } catch {
          throw new Error(`无效的正则表达式：${value}`)
        }
      }
      const scopeKey =
        raw.scope.kind === 'profile' ? `profile:${raw.scope.profile_id}` : 'global'
      const dedupVal =
        ruleType === 'PROCESS-PATH'
          ? value.replace(/\\/g, '/').toLowerCase()
          : ruleType === 'DOMAIN-REGEX' ||
              ruleType === 'IP-CIDR' ||
              ruleType === 'IP-CIDR6' ||
              ruleType === 'SRC-IP-CIDR' ||
              ruleType === 'IP-ASN' ||
              ruleType === 'DST-PORT'
            ? value
            : value.toLowerCase()
      const dupKey = `${scopeKey}|${ruleType}|${dedupVal}`
      if (raw.enabled && seen.has(dupKey)) {
        throw new Error(`存在重复的启用规则：${ruleType},${value}`)
      }
      if (raw.enabled) seen.add(dupKey)
      const cleanNote = Array.from(raw.note.trim().replace(/[\u0000-\u001f\u007f]/g, ''))
        .slice(0, 120)
        .join('')
      cleaned.push({
        id: raw.id.trim() || `vr${state.visual_rules.next_id++}`,
        enabled: raw.enabled !== false,
        scope:
          raw.scope.kind === 'profile'
            ? { kind: 'profile', profile_id: raw.scope.profile_id }
            : { kind: 'global' },
        rule_type: ruleType,
        value,
        policy,
        no_resolve: visualRuleSupportsNoResolve(ruleType) ? Boolean(raw.no_resolve) : false,
        note: cleanNote,
        position: raw.position === 'before_match' ? 'before_match' : 'prepend',
      })
    }
    return cleaned
  }

  function compileVisualRulesForProfile(
    profileId: string | null,
    rulesList: readonly VisualRule[],
  ): VisualRulesPreview {
    const { applied, warnings } = applicableVisualRules(profileId, rulesList)
    return {
      lines: applied.map(formatVisualRuleLine),
      before_match_lines: applied.filter((rule) => rule.position === 'before_match').map(formatVisualRuleLine),
      warnings,
    }
  }

  function compileProviderRules(profileId: string | null) {
    const targets = validVisualRuleTargets(profileId)
    const lines: string[] = []
    const warnings: VisualProviderWarning[] = []
    for (const provider of state.visual_providers.rule_providers) {
      const policy = provider.policy.trim()
      if (!provider.enabled || !policy) continue
      const found = targets.has(policy)
      if (!found) {
        warnings.push({
          provider_id: provider.id,
          provider_name: provider.name,
          kind: 'rule',
          reason: `RULE-SET,${provider.name} 的目标「${policy}」在当前配置中不存在，已降级为 DIRECT`,
        })
      }
      lines.push(`RULE-SET,${provider.name},${found ? policy : 'DIRECT'}${provider.no_resolve ? ',no-resolve' : ''}`)
    }
    return { lines, warnings }
  }

  /** Enabled rules in injection order, deduplicated after policy fallback. */
  function applicableVisualRules(profileId: string | null, rulesList: readonly VisualRule[]) {
    const targets = validVisualRuleTargets(profileId)
    const profileScoped: VisualRule[] = []
    const globalScoped: VisualRule[] = []
    for (const rule of rulesList) {
      if (!rule.enabled) continue
      if (rule.scope.kind === 'global') {
        globalScoped.push(rule)
      } else if (profileId !== null && rule.scope.profile_id === profileId) {
        profileScoped.push(rule)
      }
    }
    const applied: VisualRule[] = []
    const warnings: VisualRuleWarning[] = []
    const emitted = new Set<string>()
    for (const rule of [...profileScoped, ...globalScoped]) {
      const policyOk = targets.has(rule.policy)
      if (!policyOk) {
        warnings.push({
          rule_id: rule.id,
          policy: rule.policy,
          reason: `目标策略「${rule.policy}」在当前配置中不存在，已降级为 DIRECT`,
        })
      }
      const resolved = policyOk ? rule : { ...rule, policy: 'DIRECT' }
      const line = formatVisualRuleLine(resolved)
      if (emitted.has(line)) continue
      emitted.add(line)
      applied.push(resolved)
    }
    return { applied, warnings }
  }

  /** Running rules in evaluation order; `id` marks custom rules. */
  function runningRules(): { kind: string; payload: string; proxy: string; id: string | null }[] {
    const { applied } = applicableVisualRules(state.active_id, state.visual_rules.rules)
    const custom = (late: boolean) =>
      applied
        .filter((rule) => (rule.position === 'before_match') === late)
        .map((rule) => ({ kind: rule.rule_type, payload: rule.value, proxy: rule.policy, id: rule.id }))
    const own = rules.filter((row) => row.key === null || !disabledRules.has(row.key)).map((row) => ({ ...row, id: null }))
    const match = own.findIndex((row) => row.kind === 'Match')
    const end = match < 0 ? own.length : match
    return [...custom(false), ...own.slice(0, end), ...custom(true), ...own.slice(end)]
  }

  /** The custom domain rule that decides this host, if one does. */
  function customRuleForHost(host: string): VisualRule | undefined {
    return applicableVisualRules(state.active_id, state.visual_rules.rules).applied.find((rule) => {
      const value = rule.value.toLowerCase()
      if (rule.rule_type === 'DOMAIN') return host === value
      if (rule.rule_type === 'DOMAIN-SUFFIX') return host === value || host.endsWith(`.${value}`)
      return rule.rule_type === 'DOMAIN-KEYWORD' && host.includes(value)
    })
  }

  function computeVisualRuleWarnings(
    profileId: string | null,
    rulesList: readonly VisualRule[],
  ): VisualRuleWarning[] {
    return compileVisualRulesForProfile(profileId, rulesList).warnings
  }

  function snapshotScopeKey(scope: SnapshotScope): string {
    return scope.kind === 'profile' ? `profile:${scope.profile_id}` : 'workspace'
  }

  function snapshotTextForProfile(p: ProfileItem): string {
    const content = contents.get(p.id) ?? ''
    const parts = [content.trim()]
    if (p.override_text.trim()) parts.push(`# override\n${p.override_text.trim()}`)
    if (p.override_ids?.length) parts.push(`# override_ids: ${p.override_ids.join(', ')}`)
    const pRules = state.visual_rules.rules.filter(
      (r) => r.scope.kind === 'profile' && r.scope.profile_id === p.id,
    )
    if (pRules.length) {
      parts.push(`# visual_rules\n${pRules.map((r) => `${r.enabled ? '' : '# '}${formatVisualRuleLine(r)}`).join('\n')}`)
    }
    return parts.filter(Boolean).join('\n\n')
  }

  function snapshotTextForWorkspace(): string {
    const ovLines = overrideItems.map(
      (item) => `${item.enabled ? '+' : '-'} [${item.global ? 'global' : 'local'}] ${item.name} (${item.source_kind})`,
    )
    const vrLines = state.visual_rules.rules.map(
      (rule) => `${rule.enabled ? '+' : '-'} ${formatVisualRuleLine(rule)}`,
    )
    const vpLines = [
      ...state.visual_providers.rule_providers.map(
        (rp) => `${rp.enabled ? '+' : '-'} [rule] ${rp.name} ${rp.url} -> ${rp.policy || '-'}`,
      ),
      ...state.visual_providers.proxy_providers.map(
        (pp) => `${pp.enabled ? '+' : '-'} [proxy] ${pp.name} ${pp.url}`,
      ),
    ]
    return [
      '# overrides',
      ...ovLines,
      '',
      '# visual-rules',
      ...vrLines,
      ...(vpLines.length ? ['', '# visual-providers', ...vpLines] : []),
    ].join('\n')
  }

  function enforceDemoSnapshotCap(key: string, maxCount: number) {
    const matchingIndices: number[] = []
    demoSnapshots.forEach((entry, index) => {
      if (snapshotScopeKey(entry.meta.scope) === key) matchingIndices.push(index)
    })
    if (matchingIndices.length <= maxCount) return
    let overflow = matchingIndices.length - maxCount
    const toRemove = new Set<number>()
    for (let i = matchingIndices.length - 1; i >= 0 && overflow > 0; i -= 1) {
      const idx = matchingIndices[i]!
      if (demoSnapshots[idx]!.meta.trigger !== 'manual_checkpoint') {
        toRemove.add(idx)
        overflow -= 1
      }
    }
    for (let i = matchingIndices.length - 1; i >= 0 && overflow > 0; i -= 1) {
      const idx = matchingIndices[i]!
      if (!toRemove.has(idx)) {
        toRemove.add(idx)
        overflow -= 1
      }
    }
    demoSnapshots = demoSnapshots.filter((_, idx) => !toRemove.has(idx))
  }

  function captureProfileSnapshot(profileId: string, trigger: SnapshotTrigger, note?: string | null): SnapshotMeta | null {
    const p = profile(profileId)
    if (!p) return null
    const text = snapshotTextForProfile(p)
    const sha = demoSha256Hex(text)
    const scope: SnapshotScope = { kind: 'profile', profile_id: p.id, profile_name: p.name }
    const key = snapshotScopeKey(scope)
    const latest = demoSnapshots.find((entry) => snapshotScopeKey(entry.meta.scope) === key)
    if (trigger !== 'manual_checkpoint' && latest && latest.meta.content_sha256 === sha) return null
    const id = `snap-${Date.now()}-${nextSnapshotId++}`
    const trimmedNote = note?.trim()
    const meta: SnapshotMeta = {
      id,
      created_ms: Date.now(),
      trigger,
      scope,
      content_sha256: sha,
      byte_size: new TextEncoder().encode(text).length,
      proxy_count: p.proxy_count,
      rule_count: rules.length + state.visual_rules.rules.length,
      summary: trimmedNote || p.name,
    }
    demoSnapshots.unshift({
      meta,
      text,
      profilePayload: {
        profile_id: p.id,
        content: contents.get(p.id) ?? '',
        override_text: p.override_text,
        override_ids: [...(p.override_ids ?? [])],
        profile_visual_rules: structuredClone(
          state.visual_rules.rules.filter(
            (r) => r.scope.kind === 'profile' && r.scope.profile_id === p.id,
          ),
        ),
      },
    })
    enforceDemoSnapshotCap(key, MAX_PROFILE_SNAPSHOTS)
    return structuredClone(meta)
  }

  function captureWorkspaceSnapshot(trigger: SnapshotTrigger, note?: string | null): SnapshotMeta | null {
    const text = snapshotTextForWorkspace()
    const sha = demoSha256Hex(text)
    const scope: SnapshotScope = { kind: 'workspace' }
    const latest = demoSnapshots.find((entry) => entry.meta.scope.kind === 'workspace')
    if (trigger !== 'manual_checkpoint' && latest && latest.meta.content_sha256 === sha) return null
    const id = `snap-${Date.now()}-${nextSnapshotId++}`
    const trimmedNote = note?.trim()
    const meta: SnapshotMeta = {
      id,
      created_ms: Date.now(),
      trigger,
      scope,
      content_sha256: sha,
      byte_size: new TextEncoder().encode(text).length,
      proxy_count: names.length,
      rule_count: state.visual_rules.rules.length,
      summary: trimmedNote || `${overrideItems.length} 条覆写 · ${state.visual_rules.rules.length} 条规则`,
    }
    demoSnapshots.unshift({
      meta,
      text,
      workspacePayload: {
        override_items: structuredClone(overrideItems),
        visual_rules: structuredClone(state.visual_rules),
        visual_providers: structuredClone(state.visual_providers),
        profile_override_ids: Object.fromEntries(
          state.profiles.map((p) => [p.id, [...(p.override_ids ?? [])]]),
        ),
      },
    })
    enforceDemoSnapshotCap('workspace', MAX_WORKSPACE_SNAPSHOTS)
    return structuredClone(meta)
  }

  function currentWinServiceStatus(): WinServiceStatus {
    const supported = app.platform === 'windows'
    const serviceName =
      state.engine === 'rust' ? 'BillowRustKernelService' : 'BillowKernelService'
    return {
      supported,
      state: supported ? winServiceState : 'unsupported',
      service_name: serviceName,
      installed_version:
        supported && winServiceState !== 'not_installed' && winServiceState !== 'unsupported'
          ? winServiceState === 'needs_repair'
            ? '0.1.0'
            : app.version
          : null,
      expected_version: app.version,
      active_kernel_pid: supported && winServiceState === 'running' && state.kernel_running ? 4242 : null,
      detail:
        !supported
          ? '仅 Windows 平台支持后台服务模式'
          : winServiceState === 'needs_repair'
            ? '服务版本与当前主程序不一致，请点击修复服务'
            : null,
    }
  }

  function normalizeDemoWifiSettings(next: WifiSceneSettings): WifiSceneSettings {
    const seen = new Set<string>()
    const trusted_ssids = (next.trusted_ssids ?? [])
      .map((s) => s.trim())
      .filter((s) => s.length > 0 && !seen.has(s) && (seen.add(s), true))
    const action = next.action === 'disconnect' ? 'disconnect' : 'direct'
    const hasExplicitRules = Array.isArray(next.rules)
    let rules: SceneRule[] = hasExplicitRules
      ? next.rules!
          .map((item, idx) => normalizeSceneRule(item, idx))
          .filter((item): item is SceneRule => item !== null)
      : []
    if (!hasExplicitRules && trusted_ssids.length > 0) {
      rules = [
        {
          id: 'legacy-trusted-wifi',
          name: '信任 Wi-Fi',
          enabled: true,
          condition: 'wifi_ssid',
          ssids: [...trusted_ssids],
          actions: action === 'disconnect' ? { disconnect: true } : { mode: 'direct', disconnect: false },
        },
      ]
    }
    const mirrored = Array.from(
      new Set(
        rules
          .filter((r) => r.enabled && r.condition === 'wifi_ssid')
          .flatMap((r) => r.ssids),
      ),
    )
    return {
      enabled: Boolean(next.enabled),
      trusted_ssids: mirrored,
      action,
      rules,
    }
  }

  function matchDemoSceneRule(settings: WifiSceneSettings): SceneRule | null {
    if (!settings.enabled || wifiPermission !== 'granted') return null
    const rules = settings.rules ?? []
    for (const rule of rules) {
      if (!rule.enabled) continue
      const act = rule.actions
      const hasAction = Boolean(
        act.disconnect || act.profile_id || act.mode || (act.node_selections && act.node_selections.length > 0),
      )
      if (!hasAction) continue
      if (rule.condition === 'wifi_ssid' && wifiCurrentSsid !== null && rule.ssids.includes(wifiCurrentSsid)) {
        return rule
      }
      if (rule.condition === 'default_fallback') {
        return rule
      }
    }
    return null
  }

  function currentWifiSceneStatus(): WifiSceneStatus {
    const platformMode =
      app.platform === 'ios'
        ? 'ios_on_demand'
        : state.platform === 'android'
          ? 'android'
          : 'desktop'
    const matchedRule = matchDemoSceneRule(wifiSettings)
    const matched = matchedRule !== null
    const active = matched && !wifiOverridden
    return {
      enabled: wifiSettings.enabled,
      trusted_ssids: [...wifiSettings.trusted_ssids],
      action: wifiSettings.action,
      rules: (wifiSettings.rules ?? []).map((rule) => ({
        ...rule,
        ssids: [...rule.ssids],
        actions: {
          ...rule.actions,
          ...(rule.actions.node_selections
            ? { node_selections: rule.actions.node_selections.map((s) => ({ ...s })) }
            : {}),
        },
      })),
      current_ssid: wifiPermission === 'granted' ? wifiCurrentSsid : null,
      current_network_kind:
        wifiPermission === 'granted' && wifiCurrentSsid !== null ? 'wifi' : 'unknown',
      permission: wifiPermission,
      active,
      active_ssid: active ? wifiCurrentSsid : null,
      active_rule_id: active ? matchedRule.id : null,
      active_rule_name: active ? matchedRule.name || null : null,
      overridden: matched && wifiOverridden,
      platform_mode: platformMode,
      capabilities: defaultWifiSceneCapabilities(platformMode),
    }
  }

  function emitWifiSceneChanged() {
    const status = currentWifiSceneStatus()
    wifiListeners.forEach((handler) => handler(status))
  }

  function currentSyncStatus(): SyncStatus {
    return {
      enabled: syncEnabled,
      interval_mins: syncIntervalMins,
      max_remote: syncMaxRemote,
      encrypted: syncEncrypted,
      passphrase_stored: Boolean(syncPassphrase),
      secret_store_available: secretStoreAvailable,
      secret_store_backend: secretStoreAvailable
        ? app.platform === 'windows'
          ? 'windows_credential_manager'
          : app.platform === 'android'
            ? 'android_keystore'
            : app.platform === 'linux'
              ? 'secret_service'
              : 'keychain'
        : 'none',
      secret_store_reason: secretStoreAvailable
        ? null
        : '当前系统没有可用的安全凭据库，无法保存加密同步口令',
      phase: syncPhase,
      last_synced_ms: syncLastSyncedMs,
      last_synced_rev: syncLastSyncedRev,
      conflict: syncConflict ? { ...syncConflict } : null,
      last_error: syncLastError,
      local_dirty: syncLocalDirty,
    }
  }

  function emitSyncStateChanged() {
    const status = currentSyncStatus()
    syncListeners.forEach((handler) => handler(status))
  }

  function markSyncDirty() {
    if (syncEnabled) {
      syncLocalDirty = true
    }
  }

  /** Fold one simulated sample into today's buckets, with the same deltas as Rust. */
  function recordTrafficHistory() {
    if (!trafficRecording || !state.connected) return
    // The first poll after the switch went on only adopts the open connections,
    // so bytes from before recording (or from while it was off) add nothing.
    const seeding = trafficSeed
    trafficSeed = false
    const profile = state.profiles.find((item) => item.id === state.active_id)?.name ?? ''
    const date = localDateKey()
    const seen = new Set<string>()
    for (const row of connections) {
      const node = (row.chains[0] ?? '').trim()
      const group = (row.chains[row.chains.length - 1] ?? '').trim()
      if (!node && !group) continue
      seen.add(row.id)
      const last = seeding ? undefined : trafficBaselines.get(row.id)
      trafficBaselines.set(row.id, { upload: row.upload, download: row.download })
      if (seeding) continue
      let upload = 0
      let download = 0
      if (!last) {
        // A connection opened after the switch counts from its own zero.
        upload = row.upload
        download = row.download
      } else {
        upload = Math.max(0, row.upload - last.upload)
        download = Math.max(0, row.download - last.download)
      }
      if (!upload && !download) continue
      const direct = DIRECT_POLICIES.has(node.toUpperCase()) || DIRECT_POLICIES.has(group.toUpperCase())
      const sample = {
        profile,
        app: row.process || '*unknown*',
        domain: row.host.split('.').slice(-2).join('.') || '*unknown*',
        group: direct ? '' : group || node,
        node: direct ? '' : node,
        direct,
        upload,
        download,
      }
      addTraffic(date, sample)
      addTrafficHour(date, new Date().getHours(), upload, download)
      if (app.traffic_insights) addTrafficLink(date, sample)
    }
    for (const id of [...trafficBaselines.keys()]) {
      if (!seen.has(id)) trafficBaselines.delete(id)
    }
  }

  function addTraffic(date: string, row: DemoTrafficRow) {
    const { profile, group, node, direct } = row
    const key = `${profile}\u001f${group}\u001f${node}\u001f${direct ? 1 : 0}`
    let day = trafficDays.get(date)
    if (!day) {
      day = new Map()
      trafficDays.set(date, day)
    }
    const entry = day.get(key) ?? { date, profile, group, node, direct, upload: 0, download: 0 }
    entry.upload += row.upload
    entry.download += row.download
    day.set(key, entry)
  }

  function addTrafficHour(date: string, hour: number, upload: number, download: number) {
    const key = `${date} ${String(hour).padStart(2, '0')}`
    const bucket = trafficHourly.get(key) ?? { upload: 0, download: 0 }
    bucket.upload += upload
    bucket.download += download
    trafficHourly.set(key, bucket)
  }

  function addTrafficLink(date: string, row: DemoTrafficRow) {
    const rows = trafficLinks.get(date) ?? []
    const known = rows.find(
      (item) => item.app === row.app && item.domain === row.domain && item.node === row.node && item.direct === row.direct,
    )
    if (known) {
      known.upload += row.upload
      known.download += row.download
    } else {
      rows.push({ ...row })
    }
    trafficLinks.set(date, rows)
  }

  /** Fill the history, hours and links of a traffic scenario; every view adds up to the same bytes. */
  function seedTraffic(busy: boolean) {
    trafficRecording = true
    trafficSeed = true
    app = { ...app, traffic_history: true, traffic_insights: true }
    const today = localDateKey()
    const hour = new Date().getHours()
    const all = DEMO_HOUR_WEIGHTS.reduce((sum, weight) => sum + weight, 0)
    for (let age = 0; age < (busy ? 90 : 75); age += 1) {
      const date = shiftDateKey(today, -age)
      const weights = age === 0 ? DEMO_HOUR_WEIGHTS.slice(0, hour + 1) : DEMO_HOUR_WEIGHTS
      const passed = weights.reduce((sum, weight) => sum + weight, 0)
      const rows = demoTrafficRows(age, passed / all, names, busy)
      let upload = 0
      let download = 0
      for (const row of rows) {
        addTraffic(date, row)
        upload += row.upload
        download += row.download
      }
      if (age < DEMO_INSIGHT_DAYS) trafficLinks.set(date, rows)
      if (age >= DEMO_HOURLY_DAYS) continue
      // Differences of running totals keep the hours equal to the day.
      let weight = 0
      let done = { upload: 0, download: 0 }
      weights.forEach((value, index) => {
        weight += value
        const next = {
          upload: Math.round((upload * weight) / passed),
          download: Math.round((download * weight) / passed),
        }
        addTrafficHour(date, index, next.upload - done.upload, next.download - done.download)
        done = next
      })
    }
  }

  /** Sum rows by name, largest first with 其他 last, like the backend. */
  function rankTraffic(rows: DemoTrafficRow[], name: (row: DemoTrafficRow) => string): InsightRow[] {
    const totals = new Map<string, InsightRow>()
    for (const row of rows) {
      const key = name(row)
      const total = totals.get(key) ?? { name: key, upload: 0, download: 0, proxy: 0, direct: 0 }
      total.upload += row.upload
      total.download += row.download
      total[row.direct ? 'direct' : 'proxy'] += row.upload + row.download
      totals.set(key, total)
    }
    return [...totals.values()].sort(
      (left, right) =>
        Number(left.name === INSIGHT_OTHER) - Number(right.name === INSIGHT_OTHER) ||
        right.upload + right.download - (left.upload + left.download),
    )
  }

  function trafficInsightsView(range: TrafficRange, from?: string | null, to?: string | null): InsightsView {
    const bounds = trafficBounds(range, from, to)
    const rows = [...trafficLinks].flatMap(([date, day]) => (date >= bounds.from && date <= bounds.to ? day : []))
    const apps = rankTraffic(rows, (row) => row.app)
    return {
      apps,
      // Connections without a host only skip the domain side.
      domains: rankTraffic(rows.filter((row) => row.domain !== INSIGHT_UNKNOWN_APP), (row) => row.domain),
      proxy: apps.reduce((sum, row) => sum + row.proxy, 0),
      direct: apps.reduce((sum, row) => sum + row.direct, 0),
    }
  }

  /**
   * The rows the links kept. The busy scenario folds its smallest domains, one whole node
   * and the tail of the apps like the daily limit does, while the insights still list them.
   */
  function keptLink(row: DemoTrafficRow): DemoTrafficRow {
    if (options.traffic !== 'busy') return row
    const app = row.app === INSIGHT_OTHER
    const node = !row.direct && row.node === names[names.length - 1]
    if (!app && !node && !(row.domain > DEMO_FOLDED_AFTER)) return row
    return { ...row, domain: INSIGHT_OTHER, node: node ? INSIGHT_OTHER : row.node }
  }

  function trafficDetailView(
    kind: TrafficDetailKind,
    name: string,
    from?: string | null,
    to?: string | null,
  ): TrafficDetailView {
    const bounds = trafficBounds('custom', from, to)
    const hasLinks = (date: string) => (options.traffic === 'busy' || date >= linksFrom) && trafficLinks.has(date)
    const names: Record<TrafficDetailKind, (row: DemoTrafficRow) => string> = {
      app: (row) => row.app,
      domain: (row) => row.domain,
      node: (row) => (row.direct ? TRAFFIC_DIRECT : row.node),
    }
    const wanted = options.latin ? [name, delatinName(name)] : [name]
    const matched: DemoTrafficRow[] = []
    const daily: TrafficDetailView['daily'] = []
    const folded = new Set<TrafficDetailKind>()
    for (let date = bounds.from; date <= bounds.to; date = shiftDateKey(date, 1)) {
      const recorded = hasLinks(date)
      const kept = recorded ? trafficLinks.get(date)!.map(keptLink) : []
      for (const row of options.traffic === 'busy' ? kept : []) {
        if (row.domain !== INSIGHT_OTHER) continue
        folded.add('domain')
        if (row.app === INSIGHT_OTHER) folded.add('app')
        if (row.node === INSIGHT_OTHER) folded.add('node')
      }
      const rows = kept.filter((row) => wanted.includes(names[kind](row)))
      matched.push(...rows)
      daily.push({
        date,
        upload: rows.reduce((sum, row) => sum + row.upload, 0),
        download: rows.reduce((sum, row) => sum + row.download, 0),
        recorded,
      })
    }
    const sum = (key: 'upload' | 'download', direct?: boolean) =>
      matched.reduce((total, row) => total + (direct === undefined || row.direct === direct ? row[key] : 0), 0)
    const related = (other: TrafficDetailKind) => (other === kind ? [] : rankTraffic(matched, names[other]))
    return {
      enabled: trafficRecording && Boolean(app.traffic_insights),
      kind,
      name,
      from: bounds.from,
      to: bounds.to,
      retention_days: DEMO_INSIGHT_DAYS,
      links_since: [...trafficLinks.keys()].filter(hasLinks).sort()[0] ?? null,
      folded_kinds: (['app', 'domain', 'node'] as const).filter((item) => folded.has(item)),
      upload: sum('upload'),
      download: sum('download'),
      proxy: sum('upload', false) + sum('download', false),
      direct: sum('upload', true) + sum('download', true),
      daily,
      apps: related('app'),
      domains: related('domain'),
      nodes: related('node'),
    }
  }

  const TRAFFIC_RETENTION_DAYS = 90

  function trafficBounds(range: TrafficRange, from?: string | null, to?: string | null) {
    const today = localDateKey()
    const oldest = shiftDateKey(today, -(TRAFFIC_RETENTION_DAYS - 1))
    const isDate = (value: string | null | undefined): value is string =>
      Boolean(value && /^\d{4}-\d{2}-\d{2}$/.test(value))
    const clamp = (value: string) => (value < oldest ? oldest : value > today ? today : value)
    if (range === '7d') return { today, from: shiftDateKey(today, -6), to: today }
    if (range === '30d') return { today, from: shiftDateKey(today, -29), to: today }
    if (range === 'custom') {
      let start = isDate(from) ? clamp(from) : today
      let end = isDate(to) ? clamp(to) : today
      if (start > end) [start, end] = [end, start]
      return { today, from: start, to: end }
    }
    return { today, from: today, to: today }
  }

  function trafficHistoryView(
    range: TrafficRange,
    from?: string | null,
    to?: string | null,
  ): TrafficHistoryView {
    const bounds = trafficBounds(range, from, to)
    const entries: TrafficHistoryEntry[] = []
    for (const [date, day] of trafficDays) {
      if (date < bounds.from || date > bounds.to) continue
      for (const entry of day.values()) entries.push({ ...entry })
    }
    entries.sort(
      (left, right) =>
        right.date.localeCompare(left.date) ||
        right.upload + right.download - (left.upload + left.download),
    )
    const hoursOf = (date: string): HourlyTrafficPoint[] => Array.from({ length: 24 }, (_, hour) => {
      const bucket = trafficHourly.get(`${date} ${String(hour).padStart(2, '0')}`)
      return { hour, upload: bucket?.upload ?? 0, download: bucket?.download ?? 0 }
    })
    const hourlyAvailable =
      bounds.from === bounds.to && bounds.from > shiftDateKey(bounds.today, -DEMO_HOURLY_DAYS)
    return {
      enabled: trafficRecording,
      retention_days: TRAFFIC_RETENTION_DAYS,
      today: bounds.today,
      from: bounds.from,
      to: bounds.to,
      entries,
      hourly_today: hoursOf(bounds.today),
      hourly: hourlyAvailable ? hoursOf(bounds.from) : [],
      hourly_available: hourlyAvailable,
      recorded_since: [...trafficDays.keys()].sort()[0] ?? null,
    }
  }

  const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

  function waitCancelable(ms: number, flag: { cancelled: boolean; wake?: () => void }): Promise<void> {
    if (flag.cancelled || ms <= 0) return Promise.resolve()
    return new Promise((resolve) => {
      const finish = () => {
        if (flag.wake === wake) flag.wake = undefined
        resolve()
      }
      const timer = setTimeout(finish, ms)
      const wake = () => {
        clearTimeout(timer)
        finish()
      }
      flag.wake = wake
    })
  }

  /**
   * Mirrors `probe_node_with_pool`: a node first waits for a hidden slot. Cancelled before it has
   * one, it fails with `cancelled` as a whole and reports no service.
   */
  const DEMO_SLOT_MS = 15
  async function leaseProbeSlot(flag: { cancelled: boolean; wake?: () => void }): Promise<void> {
    await waitCancelable(DEMO_SLOT_MS, flag)
    if (flag.cancelled) throw new Error('cancelled')
  }

  function demoLeakExitIp(): ExitIpInfo {
    return {
      ip: '203.0.113.42',
      region: latinText('日本'),
      isp: 'AS2516 KDDI',
      service: 'ip.sb',
      time_ms: Date.now(),
      asn_org: 'AS2516 KDDI',
      ip_type: 'datacenter',
      risk: 'low',
      country_code: 'JP',
    }
  }

  /** Country code the demo exit reports for a node name (R1, R3). */
  function demoRegionCode(node: string): string {
    const name = delatinName(node)
    const codes: [string, string][] = [['日本', 'JP'], ['新加坡', 'SG'], ['美国', 'US'], ['台湾', 'TW'], ['韩国', 'KR'], ['德国', 'DE'], ['英国', 'GB']]
    return codes.find(([key]) => name.includes(key))?.[1] ?? 'HK'
  }

  /** A plausible, deterministic verdict per service and exit region (R1). */
  function demoServiceVerdict(
    service: { id: string; name: string },
    region: string,
    cancelled: boolean,
    elapsed: number,
  ): ServiceProbeResult {
    const base = { id: service.id, name: service.name, elapsed_ms: elapsed }
    if (cancelled) return { ...base, status: 'failed', region: null, reason: 'cancelled' }
    if (diagnosticsFail) return { ...base, status: 'failed', region: null, reason: 'timeout' }
    const ai = ['chatgpt', 'claude', 'gemini'].includes(service.id)
    if (ai && region === 'HK') return { ...base, status: 'unavailable', region, reason: 'unsupported_region' }
    if (service.id === 'netflix' && region !== 'US') return { ...base, status: 'restricted', region, reason: 'originals_only' }
    if (service.id === 'disney_plus' && region === 'HK') return { ...base, status: 'unavailable', region, reason: 'unsupported_region' }
    if (service.id === 'tiktok') return { ...base, status: 'failed', region: null, reason: 'timeout' }
    return { ...base, status: 'available', region, reason: null }
  }

  /** DNS / IPv6 / WebRTC judgement from the demo takeover state (R2). */
  /**
   * Mirrors `probe.rs` (R7.5): every platform measures. The desktop system
   * proxy uses the WebView candidates (or a direct STUN without WebRTC); TUN,
   * VPN and the Packet Tunnel run STUN through the kernel's SOCKS5 UDP.
   */
  function demoLeakReport(candidates: string[] | null, cancelled: boolean): LeakReport {
    const check = (id: LeakCheck['id'], status: LeakCheck['status'], reason: string, extra: Partial<LeakCheck> = {}): LeakCheck =>
      ({ id, status, reason, evidence: [], suggestions: [], ...extra })
    if (cancelled) {
      return { dns: check('dns', 'incomplete', 'cancelled'), ipv6: check('ipv6', 'incomplete', 'cancelled'), webrtc: check('webrtc', 'incomplete', 'cancelled') }
    }
    if (diagnosticsFail) {
      return {
        dns: check('dns', 'incomplete', 'timeout'),
        ipv6: check('ipv6', 'incomplete', 'request_failed'),
        webrtc: check('webrtc', 'incomplete', 'webrtc_no_response'),
      }
    }
    const exit = '203.0.113.42'
    const exitRow = { kind: 'exit', value: exit, label: 'JP · AS2516 KDDI' }
    const android = state.platform === 'android'
    const tunnel = android || state.platform === 'ios' || demoPlatform === 'ios' || state.packet_tunnel || state.tun
    const systemProxy = !tunnel
    const dns = tunnel
      ? check('dns', 'safe', 'dns_exit_side', {
        evidence: [{ kind: 'resolver', value: '203.0.113.53', label: 'JP · AS2516 KDDI' }, exitRow],
        elapsed_ms: 164,
      })
      : check('dns', 'risk', 'dns_resolver_outside_exit', {
        evidence: [
          { kind: 'resolver', value: '223.5.5.5', label: 'CN · AS4134 Chinanet' },
          exitRow,
          { kind: 'fact', value: 'system_resolver_checked' },
        ],
        suggestions: ['tun', 'tun-dns-hijack', 'dns-override', 'dns-mode'],
        elapsed_ms: 164,
      })
    let ipv6: LeakCheck
    if (android) {
      const device = { kind: 'ipv6_device', value: '2408:8207:18a1::42' }
      ipv6 = state.engine === 'rust'
        ? check('ipv6', 'safe', 'ipv6_captured', {
          evidence: [device, { kind: 'fact', value: 'vpn_routes_ipv6' }],
          elapsed_ms: 118,
        })
        : check('ipv6', 'risk', 'ipv6_not_captured', {
          evidence: [device, { kind: 'fact', value: 'vpn_skips_ipv6' }],
          suggestions: ['ipv6', 'dns-ipv6', 'tun'],
          elapsed_ms: 118,
        })
    } else {
      ipv6 = check('ipv6', 'safe', 'ipv6_no_egress', { elapsed_ms: 118 })
    }
    let webrtc: LeakCheck
    if (!systemProxy) {
      webrtc = check('webrtc', 'safe', 'webrtc_matches_exit', {
        evidence: [{ kind: 'stun_mapped', value: exit }],
        elapsed_ms: 142,
      })
    } else if (candidates === null) {
      // No WebView WebRTC: a direct STUN shows what a browser would expose.
      webrtc = check('webrtc', 'risk', 'webrtc_exposes_address', {
        evidence: [{ kind: 'stun_mapped', value: '58.217.10.3' }, exitRow],
        suggestions: ['tun', 'tun-strict-route'],
        elapsed_ms: 142,
      })
    } else if (!candidates.length) webrtc = check('webrtc', 'safe', 'webrtc_no_public_candidate', { elapsed_ms: 142 })
    else if (candidates.every((ip) => ip === exit)) {
      webrtc = check('webrtc', 'safe', 'webrtc_matches_exit', {
        evidence: candidates.map((value) => ({ kind: 'webrtc_candidate', value })),
        elapsed_ms: 142,
      })
    } else {
      webrtc = check('webrtc', 'risk', 'webrtc_exposes_address', {
        evidence: [...candidates.filter((ip) => ip !== exit).map((value) => ({ kind: 'webrtc_candidate', value })), exitRow],
        suggestions: ['tun', 'tun-strict-route'],
        elapsed_ms: 142,
      })
    }
    return { dns, ipv6, webrtc }
  }

  /** Change the block and send `kill-switch-blocking` like the host does (R5). */
  function setKillSwitchBlocking(blocking: boolean, reason: string | null = null) {
    if (killSwitchBlocking === blocking) return
    killSwitchBlocking = blocking
    const event: KillSwitchEvent = { blocking, reason: blocking ? reason : null }
    killSwitchListeners.forEach((handler) => handler(event))
  }
  const done = async (ms = 120) => {
    await wait(ms)
    const snap = snapshot()
    listeners.forEach((handler) => handler(snap))
    return snap
  }
  const profile = (id: string) => state.profiles.find((item) => item.id === id)

  // ── 备份与恢复 (R38, R9): plaintext v1 + passphrase-encrypted v2 envelope ──
  const UNKNOWN_BACKUP = '无法识别这个备份文件，请选择 Billow 导出的备份文件'
  const DAMAGED_BACKUP = '备份文件已损坏，无法恢复'
  const EMPTY_PASSPHRASE = '请输入备份口令后再加密'
  const PASSPHRASE_REQUIRED = '这份备份已加密，请输入备份口令'
  const WRONG_PASSPHRASE = '备份口令不正确，无法解密，请重新输入'

  /** `<server>/billow/`, as `WebDavAccount::directory` builds it. */
  function webdavFolder(url: string): string | null {
    const raw = url.trim()
    if (!/^https?:\/\//i.test(raw)) return null
    let base = raw.replace(/\/+$/, '')
    if (!base.toLowerCase().endsWith('/billow')) base += '/billow'
    return `${base}/`
  }

  function backupText(passphrase?: string | null): string {
    const plain = JSON.stringify(
      {
        format: 'billow-backup',
        version: 1,
        app_version: app.version,
        platform: state.platform,
        device: 'demo',
        created_ms: Date.now(),
        profiles: {
          next_id: state.profiles.length + 1,
          active_id: state.active_id,
          profiles: state.profiles.map((item) => ({
            id: item.id,
            name: item.name,
            kind: item.kind,
            source: item.source,
            user_agent: item.user_agent,
            content: '',
            override_text: item.override_text,
            override_ids: item.override_ids ?? [],
            applied_override: '',
            selected: Object.fromEntries(selections),
            fixed: Object.fromEntries(fixed),
            interval_hours: item.interval_hours,
            age_key: '',
            updated_ms: item.updated_ms,
          })),
          settings: state.settings,
          tun_wanted: state.tun_wanted,
          excluded_packages: state.excluded,
          included_packages: state.included,
          app_mode: state.app_mode,
          chosen_mode: state.mode,
          custom_nodes: state.custom_nodes,
          override_library: { next_id: nextOverrideId, items: overrideItems },
          visual_rules: state.visual_rules,
          visual_providers: state.visual_providers,
        },
        shell: {
          theme,
          palette,
          close_to_tray: app.close_to_tray,
          silent_start: app.silent_start,
          release_ui_on_close: app.release_ui_on_close,
          show_tray_speed: app.show_tray_speed,
          floating_window: Boolean(app.floating_window),
          language,
          auto_exit_ip: app.auto_exit_ip,
          traffic_history: app.traffic_history,
          exit_ip_details: Boolean(app.exit_ip_details),
          insecure_node_marks: Boolean(app.insecure_node_marks),
          traffic_insights: Boolean(app.traffic_insights),
          home_today_usage: Boolean(app.home_today_usage),
          favorite_nodes: favoriteNodes,
          home_pinned_groups: homePinnedGroups,
          ...(homeLayout ? { home_layout: effectiveHomeLayout() } : {}),
          ...(websiteCheckTargets ? { website_check_targets: effectiveWebsiteCheckTargets() } : {}),
          wifi_scene: wifiSettings,
        },
      },
      null,
      2,
    )
    if (passphrase === undefined || passphrase === null || passphrase === '') {
      return plain
    }
    return encryptDemoBackupText(plain, passphrase)
  }

  function parsePlainBackupFile(file: Record<string, unknown>) {
    const part = file.profiles
    if (!part || typeof part !== 'object' || Array.isArray(part)) throw new Error(DAMAGED_BACKUP)
    const profiles = part as Record<string, unknown>
    if (!Array.isArray(profiles.profiles) || !profiles.settings || typeof profiles.settings !== 'object') {
      throw new Error(DAMAGED_BACKUP)
    }
    const shell = file.shell && typeof file.shell === 'object' ? (file.shell as Record<string, unknown>) : {}
    return { profiles, shell, file }
  }

  function readBackupEnvelope(text: string) {
    let raw: unknown
    try {
      raw = JSON.parse(text)
    } catch {
      throw new Error(UNKNOWN_BACKUP)
    }
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error(UNKNOWN_BACKUP)
    const file = raw as Record<string, unknown>
    if (file.format !== 'billow-backup') throw new Error(UNKNOWN_BACKUP)
    const version = typeof file.version === 'number' ? file.version : 0
    const versionText = typeof file.app_version === 'string' && file.app_version ? file.app_version : String(version)
    if (version > 2) {
      throw new Error(`备份来自更新的版本（${versionText}），请先更新 Billow`)
    }
    if (version === 1) {
      return { kind: 'plain' as const, ...parsePlainBackupFile(file) }
    }
    if (version === 2) {
      if (file.encrypted === undefined && 'profiles' in file) {
        throw new Error(`备份来自更新的版本（${versionText}），请先更新 Billow`)
      }
      if (file.encrypted !== true || file.cipher !== DEMO_ENCRYPTED_CIPHER || typeof file.payload !== 'string') {
        throw new Error(DAMAGED_BACKUP)
      }
      validateDemoArmoredPayload(file.payload)
      return { kind: 'encrypted' as const, file }
    }
    throw new Error(DAMAGED_BACKUP)
  }

  function readBackup(text: string, passphrase?: string | null) {
    const parsed = readBackupEnvelope(text)
    if (parsed.kind === 'plain') {
      return { profiles: parsed.profiles, shell: parsed.shell, file: parsed.file, encrypted: false }
    }
    if (!passphrase) throw new Error(PASSPHRASE_REQUIRED)
    const plainJson = decryptDemoPayload(parsed.file.payload as string, passphrase, WRONG_PASSPHRASE, DAMAGED_BACKUP)
    let inner: unknown
    try {
      inner = JSON.parse(plainJson)
    } catch {
      throw new Error(DAMAGED_BACKUP)
    }
    if (!inner || typeof inner !== 'object' || Array.isArray(inner)) throw new Error(DAMAGED_BACKUP)
    const innerFile = inner as Record<string, unknown>
    if (innerFile.format !== 'billow-backup' || innerFile.version !== 1) throw new Error(DAMAGED_BACKUP)
    return { ...parsePlainBackupFile(innerFile), encrypted: true }
  }

  function describeBackup(name: string, text: string, passphrase?: string | null): RemoteBackupDetail {
    const envelope = readBackupEnvelope(text)
    const strField = (field: unknown) => (typeof field === 'string' ? field : '')
    const numField = (field: unknown) => (typeof field === 'number' && Number.isFinite(field) ? field : 0)
    if (envelope.kind === 'encrypted' && !passphrase) {
      return {
        name,
        encrypted: true,
        app_version: strField(envelope.file.app_version),
        platform: strField(envelope.file.platform),
        device: strField(envelope.file.device),
        created_ms: numField(envelope.file.created_ms),
        size: text.length,
        profiles: [],
      }
    }
    const { profiles, file, encrypted } = readBackup(text, passphrase)
    const entries = profiles.profiles as Record<string, unknown>[]
    const ovLib = profiles.override_library as { items?: unknown[] } | undefined
    const vrState = profiles.visual_rules as { rules?: unknown[] } | undefined
    const vpState = profiles.visual_providers as
      | { rule_providers?: unknown[]; proxy_providers?: unknown[] }
      | undefined
    const cnState = profiles.custom_nodes as { nodes?: unknown[] } | undefined
    return {
      name,
      encrypted,
      app_version: strField(file.app_version),
      platform: strField(file.platform),
      device: strField(file.device),
      created_ms: numField(file.created_ms),
      size: text.length,
      profiles: entries.map((entry) => ({
        name: strField(entry.name),
        kind:
          entry.kind === 'subscription'
            ? ('subscription' as const)
            : entry.kind === 'composite'
              ? ('composite' as const)
              : ('local' as const),
        active: entry.id === profiles.active_id,
      })),
      override_count: Array.isArray(ovLib?.items) ? ovLib.items.length : 0,
      visual_rule_count: Array.isArray(vrState?.rules) ? vrState.rules.length : 0,
      visual_provider_count:
        (Array.isArray(vpState?.rule_providers) ? vpState.rule_providers.length : 0) +
        (Array.isArray(vpState?.proxy_providers) ? vpState.proxy_providers.length : 0),
      custom_node_count: Array.isArray(cnState?.nodes) ? cnState.nodes.length : 0,
    }
  }

  function computeDemoBackupDiff(incomingProfiles: Record<string, unknown>): BackupDiffSummary {
    const categories: CategoryDiff[] = []
    const incomingList = Array.isArray(incomingProfiles.profiles)
      ? (incomingProfiles.profiles as Record<string, unknown>[])
      : []
    const localProfileNames = new Map(state.profiles.map((p) => [p.name, p]))
    const remoteProfileNames = new Map(
      incomingList
        .map((p) => [typeof p.name === 'string' ? p.name : '', p] as const)
        .filter(([name]) => Boolean(name)),
    )
    const profAdded: string[] = []
    const profModified: string[] = []
    const profRemoved: string[] = []
    const profConflicts: string[] = []
    for (const [name, remote] of remoteProfileNames) {
      const local = localProfileNames.get(name)
      if (!local) profAdded.push(name)
      else if (
        (typeof remote.source === 'string' ? remote.source : '') !== local.source ||
        (typeof remote.override_text === 'string' ? remote.override_text : '') !== local.override_text
      ) {
        profModified.push(name)
        profConflicts.push(name)
      }
    }
    for (const name of localProfileNames.keys()) {
      if (!remoteProfileNames.has(name)) profRemoved.push(name)
    }
    categories.push({
      category: 'profiles',
      changed: profAdded.length > 0 || profModified.length > 0 || profRemoved.length > 0,
      local_count: state.profiles.length,
      remote_count: incomingList.length,
      added: profAdded,
      modified: profModified,
      removed: profRemoved,
      name_conflicts: profConflicts,
    })

    const remoteOverrides = Array.isArray((incomingProfiles.override_library as { items?: unknown[] } | undefined)?.items)
      ? ((incomingProfiles.override_library as { items: Record<string, unknown>[] }).items)
      : []
    const localOvNames = new Set(overrideItems.map((o) => o.name))
    const remoteOvNames = new Set(remoteOverrides.map((o) => String(o.name ?? '')).filter(Boolean))
    const ovAdded = [...remoteOvNames].filter((n) => !localOvNames.has(n))
    const ovRemoved = [...localOvNames].filter((n) => !remoteOvNames.has(n))
    categories.push({
      category: 'override_library',
      changed: ovAdded.length > 0 || ovRemoved.length > 0 || overrideItems.length !== remoteOverrides.length,
      local_count: overrideItems.length,
      remote_count: remoteOverrides.length,
      added: ovAdded,
      modified: [],
      removed: ovRemoved,
      name_conflicts: [],
    })

    const remoteRules = Array.isArray((incomingProfiles.visual_rules as { rules?: unknown[] } | undefined)?.rules)
      ? ((incomingProfiles.visual_rules as { rules: VisualRule[] }).rules)
      : []
    const localRuleSet = new Set(state.visual_rules.rules.map((r) => formatVisualRuleLine(r)))
    const remoteRuleSet = new Set(
      remoteRules.map((r) =>
        `${String(r.rule_type ?? '')},${String(r.value ?? '')},${String(r.policy ?? '')}`,
      ),
    )
    const vrAdded = [...remoteRuleSet].filter((r) => !localRuleSet.has(r))
    const vrRemoved = [...localRuleSet].filter((r) => !remoteRuleSet.has(r))
    const remoteProviders = normalizeVisualProvidersState(incomingProfiles.visual_providers)
    const localProviderCount =
      state.visual_providers.rule_providers.length + state.visual_providers.proxy_providers.length
    const remoteProviderCount =
      remoteProviders.rule_providers.length + remoteProviders.proxy_providers.length
    const providersChanged =
      JSON.stringify(state.visual_providers.rule_providers) !==
        JSON.stringify(remoteProviders.rule_providers) ||
      JSON.stringify(state.visual_providers.proxy_providers) !==
        JSON.stringify(remoteProviders.proxy_providers)
    categories.push({
      category: 'visual_rules',
      changed: vrAdded.length > 0 || vrRemoved.length > 0 || providersChanged,
      local_count: state.visual_rules.rules.length + localProviderCount,
      remote_count: remoteRules.length + remoteProviderCount,
      added: vrAdded,
      modified: [],
      removed: vrRemoved,
      name_conflicts: [],
    })

    const remoteCustom = Array.isArray((incomingProfiles.custom_nodes as { nodes?: unknown[] } | undefined)?.nodes)
      ? ((incomingProfiles.custom_nodes as { nodes: Record<string, unknown>[] }).nodes)
      : []
    const localCnNames = new Set(state.custom_nodes.nodes.map((n) => n.name))
    const remoteCnNames = new Set(remoteCustom.map((n) => String(n.name ?? '')).filter(Boolean))
    const cnAdded = [...remoteCnNames].filter((n) => !localCnNames.has(n))
    const cnRemoved = [...localCnNames].filter((n) => !remoteCnNames.has(n))
    categories.push({
      category: 'custom_nodes',
      changed: cnAdded.length > 0 || cnRemoved.length > 0,
      local_count: state.custom_nodes.nodes.length,
      remote_count: remoteCustom.length,
      added: cnAdded,
      modified: [],
      removed: cnRemoved,
      name_conflicts: [],
    })

    const settingsChanged =
      incomingProfiles.settings != null &&
      JSON.stringify(incomingProfiles.settings) !== JSON.stringify(state.settings)
    categories.push({
      category: 'app_settings',
      changed: settingsChanged,
      local_count: 1,
      remote_count: 1,
      added: [],
      modified: settingsChanged ? ['settings'] : [],
      removed: [],
      name_conflicts: [],
    })

    return {
      has_changes: categories.some((c) => c.changed),
      categories,
    }
  }

  function currentLinuxTunStatus(): LinuxTunStatus {
    if (app.platform !== 'linux') {
      return {
        supported: false,
        tun_device_accessible: false,
        kernel_path: null,
        has_capabilities: false,
        ready: false,
        pkexec_available: false,
        sudo_command: null,
        message: null,
      }
    }
    const kernelPath = state.engine === 'rust' ? '/usr/local/bin/billow-rust' : '/usr/local/bin/billow-mihomo'
    const sudoCommand = `sudo setcap cap_net_admin,cap_net_bind_service=+ep '${kernelPath}'`
    return {
      supported: true,
      tun_device_accessible: true,
      kernel_path: kernelPath,
      has_capabilities: linuxTunReady,
      ready: linuxTunReady,
      pkexec_available: linuxPkexecAvailable,
      sudo_command: sudoCommand,
      message: linuxTunReady ? null : '当前内核缺少网络权限，请授权后再启用 TUN',
    }
  }

  function applyBackup(
    profiles: Record<string, unknown>,
    shell: Record<string, unknown>,
    categories?: BackupCategory[] | null,
    profileConflict: ProfileNameConflictPolicy = 'overwrite',
  ) {
    const selected = categories ? new Set<BackupCategory>(categories) : new Set<BackupCategory>(BACKUP_CATEGORIES)
    if (selected.size === 0) {
      throw new Error('请至少选择一个要恢复的分类')
    }
    captureWorkspaceSnapshot('auto_sync_pull')
    if (selected.has('custom_nodes')) {
      state.custom_nodes = profiles.custom_nodes
        ? normalizeCustomNodesState(profiles.custom_nodes)
        : emptyCustomNodesState()
    }
    if (selected.has('profiles')) {
      const incoming = (profiles.profiles as unknown[]).map((raw, index): ProfileItem => {
        const entry = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {}
        const kind: ProfileKind =
          entry.kind === 'subscription'
            ? 'subscription'
            : entry.kind === 'composite'
              ? 'composite'
              : 'local'
        return {
          id: typeof entry.id === 'string' && entry.id ? entry.id : `p${index + 1}`,
          name: typeof entry.name === 'string' && entry.name ? entry.name : '配置',
          kind,
          source: typeof entry.source === 'string' ? entry.source : '',
          user_agent: typeof entry.user_agent === 'string' ? entry.user_agent : '',
          current: false,
          failure: null,
          override_text: typeof entry.override_text === 'string' ? entry.override_text : '',
          override_ids: Array.isArray(entry.override_ids)
            ? entry.override_ids.filter((id): id is string => typeof id === 'string')
            : [],
          override_error: null,
          used: null,
          total: null,
          expire: null,
          last_success_ms: null,
          interval_hours: typeof entry.interval_hours === 'number' ? entry.interval_hours : 0,
          updated_ms: typeof entry.updated_ms === 'number' ? entry.updated_ms : null,
          proxy_count: 0,
          age_recipients: [],
          ...(entry.composite && typeof entry.composite === 'object'
            ? { composite: normalizeCompositeConfig(entry.composite) }
            : {}),
        }
      })
      if (profileConflict === 'keep_copy' && categories != null) {
        const usedNames = new Set(state.profiles.map((p) => p.name))
        const usedIds = new Set(state.profiles.map((p) => p.id))
        for (const item of incoming) {
          let name = item.name
          if (usedNames.has(name)) {
            let n = 2
            while (usedNames.has(`${item.name} (${n})`)) n += 1
            name = `${item.name} (${n})`
          }
          usedNames.add(name)
          const id = usedIds.has(item.id) ? `p${nextId++}` : item.id
          usedIds.add(id)
          state.profiles.push({ ...item, id, name })
        }
      } else {
        const active = typeof profiles.active_id === 'string' ? profiles.active_id : null
        state.profiles = incoming
        state.active_id =
          active === CUSTOM_PROFILE_ID && state.custom_nodes.nodes.some((node) => node.enabled)
            ? CUSTOM_PROFILE_ID
            : incoming.some((item) => item.id === active)
              ? active
              : null
      }
    }
    if (selected.has('override_library')) {
      if (profiles.override_library && typeof profiles.override_library === 'object') {
        const lib = profiles.override_library as Record<string, unknown>
        const items = Array.isArray(lib.items)
          ? lib.items
              .map(normalizeOverrideItemView)
              .filter((item): item is OverrideItemView => item !== null)
              .map((view): DemoOverrideRecord => ({
                id: view.id,
                name: view.name,
                source_kind: view.source_kind,
                global: view.global,
                enabled: view.enabled,
                content: view.content,
                url: view.url,
                user_agent: view.user_agent,
                interval_hours: view.interval_hours,
                updated_ms: view.updated_ms,
                last_success_ms: view.last_success_ms,
                failure: view.failure,
                confirmed_script_sha256: view.confirmed_script_sha256,
              }))
          : []
        overrideItems = items
        nextOverrideId = Math.max(nextOverrideId, items.length + 1)
      } else {
        overrideItems = []
      }
    }
    if (selected.has('visual_rules')) {
      state.visual_rules = profiles.visual_rules
        ? normalizeVisualRulesState(profiles.visual_rules)
        : emptyVisualRulesState()
      state.visual_providers = profiles.visual_providers
        ? normalizeVisualProvidersState(profiles.visual_providers)
        : emptyVisualProvidersState()
    }
    if (selected.has('app_settings')) {
      state.settings = { ...emptyKernelSettings(), ...(profiles.settings as KernelSettings) }
      state.tun_wanted = Boolean(profiles.tun_wanted)
      state.excluded = Array.isArray(profiles.excluded_packages)
        ? profiles.excluded_packages.filter((item): item is string => typeof item === 'string')
        : []
      state.included = Array.isArray(profiles.included_packages)
        ? profiles.included_packages.filter((item): item is string => typeof item === 'string')
        : []
    }
    if (!selected.has('app_settings')) return
    state.app_mode = profiles.app_mode === 'include' ? 'include' : 'exclude'
    const mode = profiles.chosen_mode
    if (mode === 'rule' || mode === 'global' || mode === 'direct') state.mode = mode
    // App settings travel too; platform-only ones (WebDAV credentials, window
    // size, the current page) are not in the file at all.
    if (shell.theme === 'light' || shell.theme === 'dark' || shell.theme === 'system') theme = shell.theme
    if (shell.palette !== undefined) palette = normalizePalette(shell.palette)
    if (shell.language === 'en' || shell.language === 'zh-CN') language = shell.language
    if (shell.favorite_nodes !== undefined) {
      favoriteNodes = toPlainFavoriteNodes(normalizeFavoriteNodes(shell.favorite_nodes))
    }
    if (shell.home_pinned_groups !== undefined) {
      homePinnedGroups = normalizeHomePinnedGroups(shell.home_pinned_groups)
    }
    app = {
      ...app,
      close_to_tray: typeof shell.close_to_tray === 'boolean' ? shell.close_to_tray : app.close_to_tray,
      silent_start: typeof shell.silent_start === 'boolean' ? shell.silent_start : app.silent_start,
      release_ui_on_close:
        typeof shell.release_ui_on_close === 'boolean' ? shell.release_ui_on_close : app.release_ui_on_close,
      show_tray_speed:
        typeof shell.show_tray_speed === 'boolean' ? shell.show_tray_speed : app.show_tray_speed,
      floating_window:
        (app.platform === 'windows' || app.platform === 'linux') &&
        (typeof shell.floating_window === 'boolean'
          ? shell.floating_window
          : Boolean(app.floating_window)),
      auto_exit_ip: typeof shell.auto_exit_ip === 'boolean' ? shell.auto_exit_ip : app.auto_exit_ip,
      traffic_history: typeof shell.traffic_history === 'boolean' ? shell.traffic_history : app.traffic_history,
      exit_ip_details: typeof shell.exit_ip_details === 'boolean' ? shell.exit_ip_details : app.exit_ip_details,
      insecure_node_marks:
        typeof shell.insecure_node_marks === 'boolean' ? shell.insecure_node_marks : app.insecure_node_marks,
      traffic_insights: typeof shell.traffic_insights === 'boolean' ? shell.traffic_insights : app.traffic_insights,
      home_today_usage:
        typeof shell.home_today_usage === 'boolean' ? shell.home_today_usage : app.home_today_usage,
    }
    homeLayout =
      shell.home_layout !== undefined && shell.home_layout !== null
        ? normalizeHomeLayout(shell.home_layout, {
            autoExitIp: app.auto_exit_ip,
            homeTodayUsage: app.home_today_usage !== false,
          })
        : null
    websiteCheckTargets =
      shell.website_check_targets !== undefined && shell.website_check_targets !== null
        ? normalizeWebsiteCheckTargets(shell.website_check_targets)
        : null
    if (shell.wifi_scene && typeof shell.wifi_scene === 'object') {
      const ws = shell.wifi_scene as Record<string, unknown>
      wifiSettings = normalizeDemoWifiSettings({
        enabled: Boolean(ws.enabled),
        trusted_ssids: Array.isArray(ws.trusted_ssids)
          ? ws.trusted_ssids.filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
          : [],
        action: ws.action === 'disconnect' ? 'disconnect' : 'direct',
        rules: Array.isArray(ws.rules) ? (ws.rules as SceneRule[]) : undefined,
      })
      emitWifiSceneChanged()
    }
    emitShellChanged()
  }

  function backupStamp(): string {
    return new Date().toISOString().replace(/[-:]/g, '').replace('T', '-').slice(0, 15)
  }

  function startKernel(): boolean {
    if (!state.active_id) {
      state.failure = '没有可用配置'
      log('error', state.failure)
      return false
    }
    if (state.active_id === CUSTOM_PROFILE_ID && enabledCustomNodes().length === 0) {
      state.failure = '还没有启用的自建节点，请先导入或启用至少一个节点'
      log('error', state.failure)
      return false
    }
    state.kernel_running = true
    state.connected = true
    state.failure = null
    state.running_engine = state.engine
    state.engine_version = state.engine === 'rust' ? '0.1.0' : kernel.version
    state.engine_identity = state.engine === 'rust' ? `instance=demo-rust pid=1 version=0.1.0 listen=127.0.0.1:${state.mixed_port ?? 7890}` : null
    startedAt = Date.now()
    if (state.active_id === CUSTOM_PROFILE_ID) {
      const firstCustom = enabledCustomNodes()[0]?.name ?? ''
      autoNow.set('自动选择', firstCustom)
    } else {
      autoNow.set('自动选择', names[1])
      autoNow.set('故障转移', names[0])
      if (options.loadBalance) autoNow.set('负载均衡', names[0])
    }
    fixed.forEach((node, group) => autoNow.set(group, node))
    const label = state.engine === 'rust' ? 'Rust' : `Mihomo ${kernel.version}`
    kernelLog('info', `${label} started, mixed proxy listening at 127.0.0.1:${state.mixed_port ?? 7890}`)
    return true
  }

  async function probe(list: string[]) {
    cancelActiveNodeTest()
    const runId = ++nodeTestSeq
    const session = {
      runId,
      cancelled: false,
      timer: null as ReturnType<typeof setTimeout> | null,
      finish: () => {},
    }
    activeNodeTest = session
    // A scenario that fails the first answer also waits for the retest.
    await new Promise<void>((resolve) => {
      session.finish = resolve
      session.timer = setTimeout(() => {
        session.timer = null
        if (activeNodeTest === session) activeNodeTest = null
        resolve()
      }, options.nodeTest ? 1400 : 700)
    })
    if (session.cancelled) return
    for (const name of list) {
      const mode = state.settings.test_mode ?? 'http'
      if (name === 'DIRECT') {
        delays.set(name, 2 + Math.floor(Math.random() * 6))
        delayKinds.set(name, mode === 'tcping' ? 'tcping' : 'http')
      } else if (options.nodeTest ? options.nodeTest === 'timeout' : Math.random() < 0.08) {
        if (mode === 'http_fallback_tcping') {
          delays.set(name, 35 + Math.floor(Math.random() * 140))
          delayKinds.set(name, 'tcping')
        } else {
          delays.set(name, null)
          delayKinds.delete(name)
        }
      } else {
        delays.set(name, 40 + Math.floor(Math.random() * 900 * Math.random()))
        delayKinds.set(name, mode === 'tcping' ? 'tcping' : 'http')
      }
    }
  }

  function rulesSnapshot() {
    const disabled = [...disabledRules]
    if (!state.kernel_running) return { rules: [], error: '内核没有运行', disabled }
    const visualCompiled = compileVisualRulesForProfile(state.active_id, state.visual_rules.rules)
    const visualRows: RuleRow[] = [...visualCompiled.lines, ...compileProviderRules(state.active_id).lines].map((line) => {
      const parts = line.split(',')
      return {
        kind: parts[0] ?? 'DOMAIN',
        payload: parts[1] ?? '',
        proxy: parts[2] ?? 'DIRECT',
        hit_count: rulesExtra ? 0 : null,
        last_hit: null,
        key: null,
        disabled: false,
      }
    })
    return {
      rules: [
        ...visualRows,
        ...rules.map((row) => ({ ...row, disabled: row.key !== null && disabledRules.has(row.key) })),
      ],
      error: null,
      disabled,
    }
  }

  /**
   * Emits one `node-test` event per node on a timer so progress is visible and
   * cancellable. Like the kernel test, nodes that fail stay pending until every
   * node had its first try, then get one more (R8).
   */
  function simulateTestAll(members = groupsDef().flatMap((group) => group.proxies), interval = 70): Promise<void> {
    cancelActiveNodeTest()
    const list = [...new Set(members)]
    const total = list.length
    if (total === 0) return Promise.resolve()
    const runId = ++nodeTestSeq
    const mode = state.settings.test_mode ?? 'http'
    return new Promise((resolve) => {
      let queue = list.map((_, index) => index)
      let held: number[] = []
      let retesting = false
      let tested = 0
      const session = {
        runId,
        cancelled: false,
        timer: null as ReturnType<typeof setTimeout> | null,
        finish: resolve,
      }
      activeNodeTest = session
      const complete = () => {
        if (activeNodeTest === session) activeNodeTest = null
        resolve()
      }
      const answers = (index: number) => {
        if (options.nodeTest === 'timeout') return false
        if (list[index] === 'DIRECT') return mode !== 'tcping'
        if (mode === 'tcping') return true
        if (options.nodeTest === 'flaky' && index % 3 === 1) return retesting
        return index % 9 !== 8
      }
      const settle = (index: number, answered: boolean) => {
        const name = list[index]!
        let delay: number | null = null
        let delayKind: DelayKind | null = null
        if (answered && mode === 'tcping') {
          delay = 24 + ((index * 23) % 210)
          delayKind = 'tcping'
        } else if (answered) {
          delay = name === 'DIRECT' ? 2 + (index % 6) : 40 + ((index * 37) % 520)
          delayKind = 'http'
        } else if (mode === 'http_fallback_tcping' && options.nodeTest !== 'timeout') {
          delay = 30 + ((index * 29) % 180)
          delayKind = 'tcping'
        }
        delays.set(name, delay)
        if (delayKind) delayKinds.set(name, delayKind)
        else delayKinds.delete(name)
        tested += 1
        const event: NodeTestEvent = {
          node: name,
          delay,
          failed: delay === null,
          tested,
          total,
          run_id: runId,
          ...(delayKind ? { delay_kind: delayKind } : {}),
        }
        nodeTestListeners.forEach((handler) => handler(event))
      }
      const step = () => {
        session.timer = null
        if (session.cancelled) return
        const index = queue.shift()!
        const answered = answers(index)
        if (answered || retesting) settle(index, answered)
        else held.push(index)
        if (!queue.length && !retesting && held.length) {
          // Without a single answer the network is at fault: report right away.
          if (tested === 0 && total > 1) held.forEach((item) => !session.cancelled && settle(item, false))
          else queue = held
          held = []
          retesting = true
        }
        if (session.cancelled) return
        if (queue.length) session.timer = setTimeout(step, interval)
        else complete()
      }
      step()
    })
  }

  return {
    live: false,
    async shell() {
      return currentShellState()
    },
    async setTheme(next) {
      theme = next
      markSyncDirty()
    },
    async setPalette(next) {
      palette = normalizePalette(next)
      markSyncDirty()
    },
    async setLanguage(next) {
      language = next
      markSyncDirty()
      return currentShellState()
    },
    async setEntry(next) {
      entry = next
    },
    async setFavoriteNodes(next) {
      favoriteNodes = toPlainFavoriteNodes(normalizeFavoriteNodes(next))
      markSyncDirty()
      emitShellChanged()
      return currentShellState()
    },
    async setHomePinnedGroups(groups) {
      homePinnedGroups = normalizeHomePinnedGroups(groups)
      markSyncDirty()
      emitShellChanged()
      return currentShellState()
    },
    async setHomeLayout(layout) {
      if (layout === null) {
        homeLayout = null
        app = { ...app, auto_exit_ip: true, home_today_usage: true }
      } else {
        const normalized = normalizeHomeLayout(layout)
        homeLayout = normalized
        app = {
          ...app,
          auto_exit_ip: !normalized.hidden.includes('exit_ip'),
          home_today_usage: !normalized.hidden.includes('today_usage'),
        }
      }
      markSyncDirty()
      emitShellChanged()
      return currentShellState()
    },
    async setWebsiteCheckTargets(targets) {
      websiteCheckTargets = targets === null ? null : normalizeWebsiteCheckTargets(targets)
      markSyncDirty()
      emitShellChanged()
      return currentShellState()
    },
    async appInfo() {
      return app
    },
    async openDataDir() {
      return app.data_dir ?? '/demo/billow-data'
    },
    async setAutostart(enabled) {
      app = { ...app, autostart: enabled }
      return app
    },
    async setAppBehavior(closeToTray, silentStart, releaseUiOnClose, showTraySpeed, floatingWindow) {
      const supported = app.platform === 'windows' || app.platform === 'linux'
      const nextFloating =
        typeof floatingWindow === 'boolean' ? supported && floatingWindow : app.floating_window
      const floatingChanged = nextFloating !== app.floating_window
      app = {
        ...app,
        close_to_tray: closeToTray,
        silent_start: silentStart,
        release_ui_on_close: releaseUiOnClose,
        show_tray_speed: typeof showTraySpeed === 'boolean' ? showTraySpeed : app.show_tray_speed,
        floating_window: nextFloating,
      }
      if (floatingChanged) emitShellChanged()
      return app
    },
    async setFloatingWindow(enabled) {
      const supported = app.platform === 'windows' || app.platform === 'linux'
      app = { ...app, floating_window: supported && enabled }
      emitShellChanged()
      return app
    },
    async showMainWindow() {},
    /** Pretends the lookup went through the mixed port and ip.sb (R40). */
    async exitIp() {
      if (!state.connected) throw new Error(translate(locale.value, 'exitIp.offline'))
      await wait(320)
      if (diagnosticsFail) throw new Error('请求超时')
      const node = catalog().find((group) => group.name === '节点选择')?.now ?? ''
      const region = node.split(' ')[0] ?? ''
      const result: ExitIpInfo = {
        ip: '203.0.113.42',
        region: latinText(region || '香港'),
        isp: 'AS15169 Google LLC',
        service: 'ip.sb',
        time_ms: Date.now(),
      }
      // The ipapi.is details are a second request that only runs when asked for (R3).
      if (app.exit_ip_details) {
        Object.assign(result, {
          asn_org: 'Google LLC',
          ip_type: 'datacenter',
          risk: 'low',
          country_code: demoRegionCode(node),
        })
      }
      return result
    },
    async setExitIpAuto(enabled) {
      app = { ...app, auto_exit_ip: enabled }
      if (homeLayout) {
        homeLayout = normalizeHomeLayout(homeLayout, {
          autoExitIp: enabled,
          homeTodayUsage: app.home_today_usage !== false,
        })
      }
      emitShellChanged()
      return app
    },
    async trafficHistory(range, from, to) {
      if (options.traffic === 'fail') throw new Error(DEMO_TRAFFIC_ERROR)
      const view = trafficHistoryView(range, from, to)
      return options.latin ? latinize(view) : view
    },
    async setTrafficRecording(enabled) {
      if (trafficRecording !== enabled) {
        trafficRecording = enabled
        trafficBaselines.clear()
        // Enabling adopts the open counters on the next poll, so pre-enable
        // traffic is not added and re-enabling never re-counts recorded bytes.
        trafficSeed = enabled
      }
      app = { ...app, traffic_history: enabled }
      return app
    },
    async clearTrafficHistory() {
      // Clearing the history removes the insight rows too.
      insightsCleared = true
      trafficLinks.clear()
      trafficDays.clear()
      trafficHourly.clear()
      trafficBaselines.clear()
      // A running poll would otherwise count every open connection's totals
      // again; the next poll only seeds the id table.
      trafficSeed = trafficRecording
    },
    async exportTrafficStats() {
      return null
    },

    async serviceProbe(node, services, runId) {
      if (!state.connected) throw new Error('还没有连接，连接后才能检测')
      if (node && !state.settings.node_probe) {
        throw new Error('按节点检测不可用：请先在设置中开启「允许按节点检测」并重新连接')
      }
      if (probeCancel) throw new Error('已有检测正在进行')
      const flag: { cancelled: boolean; wake?: () => void } = { cancelled: false }
      probeCancel = flag
      try {
        const exitNode = node ? delatinName(node) : catalog().find((group) => group.name === '节点选择')?.now ?? ''
        const region = demoRegionCode(exitNode)
        const wanted = services?.length ? PROBE_SERVICES.filter((item) => services.includes(item.id)) : PROBE_SERVICES
        const results: ServiceProbeResult[] = []
        if (node) await leaseProbeSlot(flag)
        for (const [index, service] of wanted.entries()) {
          if (!flag.cancelled) {
            await waitCancelable(index === 0 ? 80 - (node ? DEMO_SLOT_MS : 0) : 35, flag)
          }
          const result = demoServiceVerdict(service, region, flag.cancelled, flag.cancelled ? 0 : 120 + index * 37)
          results.push(result)
          const event: ServiceProbeItemEvent = {
            run_id: runId ?? null,
            node: node ?? null,
            result,
          }
          serviceProbeListeners.forEach((handler) => handler(event))
        }
        return results
      } finally {
        if (probeCancel === flag) probeCancel = null
      }
    },
    async serviceProbeGroup(nodesList, services, runId) {
      if (!state.connected) throw new Error('还没有连接，连接后才能检测')
      if (!state.settings.node_probe) {
        throw new Error('按节点检测不可用：请先在设置中开启「允许按节点检测」并重新连接')
      }
      if (probeCancel) throw new Error('已有检测正在进行')
      const flag: { cancelled: boolean; wake?: () => void } = { cancelled: false }
      probeCancel = flag
      const wanted = services?.length ? PROBE_SERVICES.filter((item) => services.includes(item.id)) : PROBE_SERVICES
      const out: NodeServiceProbeResult[] = new Array(nodesList.length)
      let cursor = 0
      const runWorker = async () => {
        while (cursor < nodesList.length) {
          const idx = cursor
          cursor += 1
          const nodeName = nodesList[idx]!
          const region = demoRegionCode(delatinName(nodeName))
          const results: ServiceProbeResult[] = []
          // Like `run_group_service_probe_streaming`: a queued node is an error without results.
          try {
            await leaseProbeSlot(flag)
          } catch (error) {
            out[idx] = { node: nodeName, results, error: (error as Error).message }
            continue
          }
          for (const [sIdx, service] of wanted.entries()) {
            if (!flag.cancelled) {
              await waitCancelable(sIdx === 0 ? 45 - DEMO_SLOT_MS : 25, flag)
            }
            const result = demoServiceVerdict(service, region, flag.cancelled, flag.cancelled ? 0 : 110 + sIdx * 29)
            results.push(result)
            const event: ServiceProbeItemEvent = {
              run_id: runId ?? null,
              node: nodeName,
              result,
            }
            serviceProbeListeners.forEach((handler) => handler(event))
          }
          out[idx] = { node: nodeName, results, error: null }
        }
      }
      try {
        const workers = Math.min(3, Math.max(1, nodesList.length))
        await Promise.all(Array.from({ length: workers }, () => runWorker()))
        return out
      } finally {
        if (probeCancel === flag) probeCancel = null
      }
    },
    async cancelServiceProbe() {
      if (!probeCancel) return false
      probeCancel.cancelled = true
      probeCancel.wake?.()
      return true
    },
    async onServiceProbeItem(handler) {
      serviceProbeListeners.add(handler)
      return () => serviceProbeListeners.delete(handler)
    },
    async websiteProbe(targets, runId) {
      if (!state.connected) throw new Error('还没有连接，连接后才能检测')
      if (websiteProbeCancel) {
        websiteProbeCancel.cancelled = true
        websiteProbeCancel.wake?.()
      }
      const flag: { cancelled: boolean; wake?: () => void } = { cancelled: false }
      websiteProbeCancel = flag
      const list = targets
        ? targets.slice(0, MAX_WEBSITE_CHECK_TARGETS).map((item) => ({ ...item }))
        : effectiveWebsiteCheckTargets()
      const results: WebsiteProbeResult[] = []
      try {
        for (const [index, target] of list.entries()) {
          if (!flag.cancelled) {
            await waitCancelable(index === 0 ? 45 : 25, flag)
          }
          let result: WebsiteProbeResult
          if (flag.cancelled) {
            result = {
              id: target.id,
              name: target.name,
              url: target.url,
              ok: false,
              status_code: null,
              latency_ms: null,
              error: 'cancelled',
            }
          } else if (!parseHttpUrl(target.url)) {
            result = {
              id: target.id,
              name: target.name,
              url: target.url,
              ok: false,
              status_code: null,
              latency_ms: null,
              error: 'invalid_url',
            }
          } else if (diagnosticsFail) {
            result = {
              id: target.id,
              name: target.name,
              url: target.url,
              ok: false,
              status_code: null,
              latency_ms: null,
              error: 'timeout',
            }
          } else {
            const baseLatency = 68 + ((index * 47 + target.name.length * 13) % 210)
            result = {
              id: target.id,
              name: target.name,
              url: target.url,
              ok: true,
              status_code: target.url.includes('generate_204') ? 204 : 200,
              latency_ms: baseLatency,
              error: null,
            }
          }
          results.push(result)
          const event: WebsiteProbeItemEvent = { run_id: runId ?? null, result }
          websiteProbeListeners.forEach((handler) => handler(event))
        }
        return results
      } finally {
        if (websiteProbeCancel === flag) websiteProbeCancel = null
      }
    },
    async cancelWebsiteProbe() {
      if (!websiteProbeCancel) return false
      websiteProbeCancel.cancelled = true
      websiteProbeCancel.wake?.()
      return true
    },
    async onWebsiteProbeItem(handler) {
      websiteProbeListeners.add(handler)
      return () => websiteProbeListeners.delete(handler)
    },
    async bandwidthTest(options?: BandwidthTestOptions): Promise<BandwidthTestResult> {
      if (!state.connected) throw new Error('请先连接代理后再进行带宽测速')
      const node = options?.node?.trim() || null
      if (node && !state.settings.node_probe) {
        throw new Error('按节点测速不可用：请先在设置中开启「允许按节点检测」并重新连接')
      }
      let url = BANDWIDTH_TEST_SOURCES[0]!.url
      const capability = bandwidthCapability(
        options?.customUrl?.trim() ? null : options?.sourceId?.trim().toLowerCase() || BANDWIDTH_TEST_SOURCES[0]!.id,
      )
      if (options?.customUrl?.trim()) {
        const custom = options.customUrl.trim()
        const error = customUrlError(custom)
        if (error) throw new Error(error)
        url = new URL(custom).href
      } else if (options?.sourceId?.trim()) {
        const found = BANDWIDTH_TEST_SOURCES.find((s) => s.id === options.sourceId?.trim().toLowerCase())
        if (!found) throw new Error('未知的内置测速源')
        url = found.url
      }
      const testId = options?.testId?.trim() || null
      const flag: NonNullable<typeof bandwidthCancel> = { id: testId, cancelled: testId !== null && earlyBandwidthCancels.delete(testId) }
      // A test that was cancelled before it got here supersedes nothing.
      if (!flag.cancelled) {
        if (bandwidthCancel) {
          bandwidthCancel.cancelled = true
          bandwidthCancel.wake?.()
        }
        bandwidthCancel = flag
      }
      const maxDurationMs = Math.min(30_000, Math.max(1_000, options?.maxDurationMs ?? DEFAULT_BANDWIDTH_MAX_DURATION_MS))
      const maxBytes = Math.min(100 * 1024 * 1024, Math.max(16 * 1024, options?.maxBytes ?? DEFAULT_BANDWIDTH_MAX_BYTES))
      const withUpload = capability.upload && !options?.downloadOnly
      const latencyBytes = capability.latency ? Math.min(48 * 1024, Math.floor(maxBytes / 16)) : 0
      const uploadBudget = withUpload ? Math.floor((maxBytes - latencyBytes) * 0.3) : 0
      const downloadBudget = maxBytes - latencyBytes - uploadBudget
      if (capability.upload) url = `${url}?bytes=${downloadBudget}`
      const stepMs = bandwidthScenario === 'slow' ? 700 : 60
      const progress: BandwidthTestProgress = {
        run_id: options?.runId ?? null,
        test_id: testId,
        node,
        url,
        phase: capability.latency ? 'latency' : 'download',
        phase_elapsed_ms: 0,
        phase_max_bytes: 0,
        upload_current_bps: 0,
        bytes_received: 0,
        max_bytes: maxBytes,
        elapsed_ms: 0,
        max_duration_ms: maxDurationMs,
        current_bps: 0,
        avg_bps: 0,
        peak_bps: 0,
        download_stop_reason: null,
        download_error: null,
        upload: null,
        upload_error: null,
        idle_latency_ms: null,
        jitter_ms: null,
        download_latency_ms: null,
        upload_latency_ms: null,
        latency_error: null,
        total_bytes: 0,
        done: false,
        stop_reason: null,
      }
      const emit = () => {
        const event = { ...progress, upload: progress.upload && { ...progress.upload } }
        bandwidthProgressListeners.forEach((handler) => handler(event))
      }
      const enter = (phase: BandwidthPhase, budget: number) => {
        Object.assign(progress, { phase, phase_max_bytes: budget, phase_elapsed_ms: 0 })
        emit()
      }
      const finish = (stopReason: BandwidthStopReason): BandwidthTestResult => {
        Object.assign(progress, { done: true, stop_reason: stopReason, current_bps: 0, upload_current_bps: 0 })
        emit()
        const {
          run_id: _run, test_id: _test, phase: _phase, phase_elapsed_ms: _elapsed, phase_max_bytes: _budget, upload_current_bps: _upload,
          max_bytes: _bytes, max_duration_ms: _duration, current_bps: _current, done: _done, ...result
        } = progress
        return { ...result, stop_reason: stopReason }
      }
      /** The steps of a transfer, uneven so that the curve has a shape. */
      const transfer = async (budget: number, steps: number, onStep: (bytes: number, elapsed: number, bps: number) => void) => {
        let bytes = 0
        for (let step = 1; step <= steps; step += 1) {
          await waitCancelable(stepMs, flag)
          if (flag.cancelled) return false
          const delta = step === steps ? budget - bytes : Math.round(budget / steps)
          bytes += delta
          progress.phase_elapsed_ms = step * 250
          progress.total_bytes += delta
          onStep(bytes, step * 250, Math.round(delta * 4 * (0.85 + step * 0.1)))
          emit()
        }
        return true
      }
      try {
        if (flag.cancelled) return finish('cancelled')
        if (capability.latency) {
          enter('latency', latencyBytes)
          await waitCancelable(stepMs, flag)
          if (flag.cancelled) return finish('cancelled')
          progress.phase_elapsed_ms = 420
          progress.total_bytes = latencyBytes
          if (bandwidthScenario === 'fail') progress.latency_error = 'timeout'
          else Object.assign(progress, { idle_latency_ms: 46.2, jitter_ms: 3.4 })
        }

        enter('download', downloadBudget)
        if (bandwidthScenario === 'fail') {
          await waitCancelable(stepMs, flag)
          if (flag.cancelled) return finish('cancelled')
          progress.download_error = 'timeout'
          if (withUpload) {
            enter('upload', uploadBudget)
            await waitCancelable(stepMs, flag)
            if (flag.cancelled) return finish('cancelled')
          }
          throw new Error('timeout')
        }
        const downloaded = await transfer(downloadBudget, 4, (bytes, elapsed, bps) => {
          progress.bytes_received = bytes
          progress.elapsed_ms = elapsed
          progress.current_bps = bps
          progress.avg_bps = Math.round((bytes * 1000) / elapsed)
          progress.peak_bps = Math.max(progress.peak_bps, bps, progress.avg_bps)
        })
        progress.current_bps = 0
        progress.download_stop_reason = downloaded ? 'max_bytes' : 'cancelled'
        if (!downloaded) return finish('cancelled')
        if (capability.latency) progress.download_latency_ms = 88.5
        if (!withUpload) return finish('max_bytes')

        const upload: BandwidthUpload = { bytes_sent: 0, elapsed_ms: 0, avg_bps: 0, peak_bps: 0, stop_reason: null }
        progress.upload = upload
        enter('upload', uploadBudget)
        if (bandwidthScenario === 'upload-fail') {
          await waitCancelable(stepMs, flag)
          progress.upload = null
          if (flag.cancelled) return finish('cancelled')
          progress.upload_error = 'http_503'
          return finish('max_bytes')
        }
        const uploaded = await transfer(uploadBudget, 3, (bytes, elapsed, bps) => {
          upload.bytes_sent = bytes
          upload.elapsed_ms = elapsed
          upload.avg_bps = Math.round((bytes * 1000) / elapsed)
          upload.peak_bps = Math.max(upload.peak_bps, bps, upload.avg_bps)
          progress.upload_current_bps = bps
        })
        upload.stop_reason = uploaded ? 'max_bytes' : 'cancelled'
        if (!uploaded) {
          if (!upload.bytes_sent) progress.upload = null
          return finish('cancelled')
        }
        progress.upload_latency_ms = 132.7
        return finish('max_bytes')
      } finally {
        if (bandwidthCancel === flag) bandwidthCancel = null
      }
    },
    async cancelBandwidthTest(testId) {
      const id = testId?.trim() || null
      if (!bandwidthCancel || (id && bandwidthCancel.id !== id)) {
        if (id) earlyBandwidthCancels.add(id)
        return false
      }
      bandwidthCancel.cancelled = true
      bandwidthCancel.wake?.()
      return true
    },
    async onBandwidthTestProgress(handler) {
      bandwidthProgressListeners.add(handler)
      return () => bandwidthProgressListeners.delete(handler)
    },
    async bandwidthTestBatch(options: BandwidthBatchOptions): Promise<BandwidthBatchResult> {
      if (!state.connected) throw new Error('还没有连接，连接后才能测速')
      if (!state.settings.node_probe) {
        throw new Error('需要在节点设置中开启单节点检测并重新连接后才能对单个节点测速')
      }
      const uniqueNodes = Array.from(
        new Set(options.nodes.map((n) => n.trim()).filter(Boolean)),
      ).slice(0, 64)
      if (!uniqueNodes.length) throw new Error('请至少选择一个节点进行批量测速')
      const custom = options.customUrl?.trim()
      let url: string
      if (custom) {
        const bad = customUrlError(custom)
        if (bad) throw new Error(bad)
        url = custom
      } else {
        const sourceId = options.sourceId?.trim() || BANDWIDTH_TEST_SOURCES[0]!.id
        const source = BANDWIDTH_TEST_SOURCES.find((s) => s.id === sourceId)
        if (!source) throw new Error(`未知测速源：${sourceId}`)
        url = source.url
      }
      const batchId = options.batchId?.trim() || null
      const runId = options.runId ?? null
      const maxDurationMs = Math.min(
        60_000,
        Math.max(1_000, Math.round(options.maxDurationMs ?? DEFAULT_BATCH_BANDWIDTH_MAX_DURATION_MS)),
      )
      const perNodeMaxBytes = Math.min(
        500 * 1024 * 1024,
        Math.max(256 * 1024, Math.round(options.maxBytes ?? DEFAULT_BATCH_BANDWIDTH_MAX_BYTES)),
      )
      const maxTotalBytes = Math.min(
        2 * 1024 * 1024 * 1024,
        Math.max(256 * 1024, Math.round(options.maxTotalBytes ?? DEFAULT_BATCH_BANDWIDTH_TOTAL_MAX_BYTES)),
      )
      const flag: { id: string | null; cancelled: boolean; wake?: () => void } = {
        id: batchId,
        cancelled: false,
      }
      if (batchId && earlyBandwidthBatchCancels.delete(batchId)) {
        flag.cancelled = true
      } else {
        if (bandwidthBatchCancel) {
          bandwidthBatchCancel.cancelled = true
          bandwidthBatchCancel.wake?.()
        }
        bandwidthBatchCancel = flag
      }
      const pause = (ms: number) =>
        new Promise<void>((resolve) => {
          if (flag.cancelled) return resolve()
          const timer = setTimeout(() => {
            flag.wake = undefined
            resolve()
          }, ms)
          flag.wake = () => {
            clearTimeout(timer)
            flag.wake = undefined
            resolve()
          }
        })
      const emitBatch = (progress: BandwidthBatchProgress) => {
        bandwidthBatchProgressListeners.forEach((handler) =>
          handler({
            ...progress,
            latest_item: progress.latest_item ? { ...progress.latest_item } : null,
          }),
        )
      }
      const items: BandwidthBatchItemResult[] = []
      let completed = 0
      let totalBytes = 0
      let cancelled = false
      let budgetExhausted = false
      try {
        for (let i = 0; i < uniqueNodes.length; i += 1) {
          const node = uniqueNodes[i]!
          if (flag.cancelled) {
            cancelled = true
            for (const rest of uniqueNodes.slice(i)) {
              items.push({
                node: rest,
                status: 'cancelled',
                avg_bps: 0,
                peak_bps: 0,
                bytes_received: 0,
                elapsed_ms: 0,
                idle_latency_ms: null,
                stop_reason: 'cancelled',
                error: null,
              })
            }
            break
          }
          const remainingBudget = Math.max(0, maxTotalBytes - totalBytes)
          if (remainingBudget < 256 * 1024) {
            budgetExhausted = true
            for (const rest of uniqueNodes.slice(i)) {
              items.push({
                node: rest,
                status: 'skipped',
                avg_bps: 0,
                peak_bps: 0,
                bytes_received: 0,
                elapsed_ms: 0,
                idle_latency_ms: null,
                stop_reason: null,
                error: '已达到批量测速总流量上限',
              })
            }
            break
          }
          emitBatch({
            run_id: runId,
            batch_id: batchId,
            completed,
            total: uniqueNodes.length,
            current_node: node,
            current_bps: 0,
            total_bytes: totalBytes,
            max_total_bytes: maxTotalBytes,
            latest_item: null,
            done: false,
            cancelled: false,
          })
          const seed = Array.from(node).reduce((acc, ch) => acc + ch.charCodeAt(0), 0)
          const avgBps = (4 + (seed % 18)) * 1024 * 1024
          const peakBps = Math.round(avgBps * 1.18)
          const elapsedMs = Math.min(maxDurationMs, 900 + (seed % 600))
          const bytesReceived = Math.min(perNodeMaxBytes, remainingBudget, Math.round((avgBps * elapsedMs) / 1000))
          await pause(bandwidthScenario === 'slow' ? 200 : 12)
          if (flag.cancelled) {
            cancelled = true
            for (const rest of uniqueNodes.slice(i)) {
              items.push({
                node: rest,
                status: 'cancelled',
                avg_bps: 0,
                peak_bps: 0,
                bytes_received: 0,
                elapsed_ms: 0,
                idle_latency_ms: null,
                stop_reason: 'cancelled',
                error: null,
              })
            }
            break
          }
          totalBytes += bytesReceived
          completed += 1
          const item: BandwidthBatchItemResult = {
            node,
            status: 'done',
            avg_bps: avgBps,
            peak_bps: peakBps,
            bytes_received: bytesReceived,
            elapsed_ms: elapsedMs,
            idle_latency_ms: 28 + (seed % 90),
            stop_reason: bytesReceived >= perNodeMaxBytes ? 'max_bytes' : 'completed',
            error: null,
          }
          items.push(item)
          emitBatch({
            run_id: runId,
            batch_id: batchId,
            completed,
            total: uniqueNodes.length,
            current_node: node,
            current_bps: avgBps,
            total_bytes: totalBytes,
            max_total_bytes: maxTotalBytes,
            latest_item: item,
            done: false,
            cancelled: false,
          })
        }
        const rank: Record<BandwidthBatchItemResult['status'], number> = {
          done: 0,
          failed: 1,
          skipped: 2,
          cancelled: 3,
          running: 4,
          pending: 5,
        }
        items.sort((a, b) => rank[a.status] - rank[b.status] || b.avg_bps - a.avg_bps || b.peak_bps - a.peak_bps)
        emitBatch({
          run_id: runId,
          batch_id: batchId,
          completed,
          total: uniqueNodes.length,
          current_node: null,
          current_bps: 0,
          total_bytes: totalBytes,
          max_total_bytes: maxTotalBytes,
          latest_item: null,
          done: true,
          cancelled,
        })
        return {
          batch_id: batchId,
          url,
          total: uniqueNodes.length,
          completed,
          total_bytes: totalBytes,
          cancelled,
          budget_exhausted: budgetExhausted,
          items,
        }
      } finally {
        if (bandwidthBatchCancel === flag) bandwidthBatchCancel = null
      }
    },
    async cancelBandwidthTestBatch(batchId) {
      const id = batchId?.trim() || null
      if (!bandwidthBatchCancel || (id && bandwidthBatchCancel.id !== id)) {
        if (id) earlyBandwidthBatchCancels.add(id)
        return false
      }
      bandwidthBatchCancel.cancelled = true
      bandwidthBatchCancel.wake?.()
      return true
    },
    async onBandwidthBatchProgress(handler) {
      bandwidthBatchProgressListeners.add(handler)
      return () => bandwidthBatchProgressListeners.delete(handler)
    },
    async leakTest(webrtcCandidates, runId) {
      if (!state.connected) throw new Error('还没有连接，连接后才能检测')
      if (probeCancel) {
        probeCancel.cancelled = true
        probeCancel.wake?.()
      }
      const flag: { cancelled: boolean; wake?: () => void } = { cancelled: false }
      probeCancel = flag
      const emitLeak = (event: LeakTestItemEvent) => {
        leakTestListeners.forEach((handler) => handler(event))
      }
      const cancelledCheck = (id: LeakCheck['id']): LeakCheck => ({
        id,
        status: 'incomplete',
        reason: 'cancelled',
        evidence: [],
        suggestions: [],
      })
      try {
        const expected = demoLeakReport(webrtcCandidates, false)
        const resolvedRunId = runId ?? null

        await waitCancelable(80, flag)
        if (flag.cancelled) {
          const dns = cancelledCheck('dns')
          const ipv6 = cancelledCheck('ipv6')
          const webrtc = cancelledCheck('webrtc')
          emitLeak({ run_id: resolvedRunId, phase: 'dns', check: dns })
          emitLeak({ run_id: resolvedRunId, phase: 'ipv6', check: ipv6 })
          emitLeak({ run_id: resolvedRunId, phase: 'webrtc', check: webrtc })
          return { dns, ipv6, webrtc }
        }
        emitLeak({ run_id: resolvedRunId, phase: 'exit_ip', exit_ip: diagnosticsFail ? null : demoLeakExitIp() })

        await waitCancelable(120, flag)
        if (flag.cancelled) {
          const dns = cancelledCheck('dns')
          const ipv6 = cancelledCheck('ipv6')
          const webrtc = cancelledCheck('webrtc')
          emitLeak({ run_id: resolvedRunId, phase: 'dns', check: dns })
          emitLeak({ run_id: resolvedRunId, phase: 'ipv6', check: ipv6 })
          emitLeak({ run_id: resolvedRunId, phase: 'webrtc', check: webrtc })
          return { dns, ipv6, webrtc }
        }
        const dns = expected.dns
        emitLeak({ run_id: resolvedRunId, phase: 'dns', check: dns })

        await waitCancelable(120, flag)
        if (flag.cancelled) {
          const ipv6 = cancelledCheck('ipv6')
          const webrtc = cancelledCheck('webrtc')
          emitLeak({ run_id: resolvedRunId, phase: 'ipv6', check: ipv6 })
          emitLeak({ run_id: resolvedRunId, phase: 'webrtc', check: webrtc })
          return { dns, ipv6, webrtc }
        }
        const ipv6 = expected.ipv6
        emitLeak({ run_id: resolvedRunId, phase: 'ipv6', check: ipv6 })

        await waitCancelable(120, flag)
        const webrtc = flag.cancelled ? cancelledCheck('webrtc') : expected.webrtc
        emitLeak({ run_id: resolvedRunId, phase: 'webrtc', check: webrtc })
        return { dns, ipv6, webrtc }
      } finally {
        if (probeCancel === flag) probeCancel = null
      }
    },
    async onLeakTestItem(handler) {
      leakTestListeners.add(handler)
      return () => leakTestListeners.delete(handler)
    },
    async setExitIpDetails(enabled) {
      app = { ...app, exit_ip_details: enabled }
      return app
    },
    async setInsecureNodeMarks(enabled) {
      app = { ...app, insecure_node_marks: enabled }
      void done(0)
      return app
    },
    async setTrafficInsights(enabled) {
      if (enabled && !app.traffic_insights) insightsCleared = false
      app = { ...app, traffic_insights: enabled }
      return app
    },
    async setHomeTodayUsage(enabled) {
      app = { ...app, home_today_usage: enabled }
      if (homeLayout) {
        homeLayout = normalizeHomeLayout(homeLayout, {
          autoExitIp: app.auto_exit_ip,
          homeTodayUsage: enabled,
        })
      }
      emitShellChanged()
      return app
    },
    async trafficInsights(range, from, to) {
      if (options.traffic === 'fail') throw new Error(DEMO_TRAFFIC_ERROR)
      if (options.traffic) {
        const recorded = trafficInsightsView(range, from, to)
        return options.latin ? latinize(recorded) : recorded
      }
      const view: InsightsView = { apps: [], domains: [], proxy: 0, direct: 0 }
      if (insightsCleared || !app.traffic_insights) return view
      const row = (name: string, download: number, direct = 0) => ({
        name,
        upload: Math.round(download / 12),
        download,
        proxy: Math.round((download + download / 12) * (1 - direct)),
        direct: Math.round((download + download / 12) * direct),
      })
      view.apps = [row('Google Chrome', 820_000_000), row('Telegram', 96_000_000), row('*unknown*', 12_000_000, 0.5)]
      view.domains = [row('youtube.com', 610_000_000), row('bilibili.com', 140_000_000, 1), row('*other*', 40_000_000, 0.3)]
      for (const item of view.apps) {
        view.proxy += item.proxy
        view.direct += item.direct
      }
      return view
    },
    async trafficDetail(kind, name, from, to) {
      if (options.traffic === 'fail') throw new Error(DEMO_TRAFFIC_ERROR)
      const view = trafficDetailView(kind, name, from, to)
      return options.latin ? latinize(view) : view
    },
    async clearTrafficInsights() {
      insightsCleared = true
      trafficLinks.clear()
    },
    async killSwitchStatus() {
      return {
        enabled: Boolean(state.settings.kill_switch),
        allow_lan: Boolean(state.settings.kill_switch_allow_lan),
        supported: !killSwitchReason,
        reason: killSwitchReason,
        needs_tun: state.platform === 'desktop' && !state.packet_tunnel,
        blocking: killSwitchBlocking,
      }
    },
    async setKillSwitch(enabled, allowLan) {
      if (enabled && killSwitchReason) throw new Error(`当前平台不支持 Kill Switch：${killSwitchReason}`)
      state.settings = {
        ...state.settings,
        kill_switch: enabled,
        kill_switch_allow_lan: typeof allowLan === 'boolean' ? allowLan : Boolean(state.settings.kill_switch_allow_lan),
      }
      if (!enabled && killSwitchBlocking) setKillSwitchBlocking(false)
      return done(120)
    },
    async restoreNetwork() {
      if (killSwitchBlocking) {
        setKillSwitchBlocking(false)
        log('info', '已撤销 Kill Switch 阻断，网络已恢复')
      }
      cancelActiveNodeTest()
      state.connected = false
      state.kernel_running = false
      state.system_proxy = false
      state.tun = false
      state.vpn = false
      state.running_engine = null
      state.engine_version = null
      state.engine_identity = null
      startedAt = null
      return done(200)
    },
    async setProfileAutoOptions(id, autoTest, autoHideTimeouts, hideThreshold) {
      const item = profile(id)
      if (item) {
        item.auto_test = autoTest
        item.auto_hide_timeouts = autoHideTimeouts
        item.hide_threshold = Math.min(10, Math.max(1, Math.round(hideThreshold) || 3))
        markSyncDirty()
      }
      return done()
    },
    async restoreAutoHidden() {
      return done()
    },
    async onKillSwitchBlocking(handler) {
      killSwitchListeners.add(handler)
      return () => killSwitchListeners.delete(handler)
    },
    async hotkeySettings() {
      return hotkeySettings()
    },
    async setHotkey(action, combo) {
      if (!hotkeySettings().available) throw new Error('此系统不支持全局快捷键')
      if (!combo) {
        hotkeys.delete(action)
        return hotkeySettings()
      }
      const clash = [...hotkeys].find(([other, bound]) => other !== action && bound === combo)
      if (clash) {
        throw new Error(`组合键 ${combo} 已绑定给「${HOTKEY_LABELS[clash[0]]}」`)
      }
      hotkeys.set(action, combo)
      return hotkeySettings()
    },
    async kernel() {
      return kernel
    },
    async setChannel(channel) {
      await wait(800)
      kernel = { ...kernel, channel, version: channel === 'preview' ? 'alpha-3f2c1a9' : 'v1.19.17', failure: null }
      return kernel
    },
    async refreshKernel() {
      await wait(900)
      return kernel
    },
    async engines() {
      const running = state.kernel_running ? state.running_engine : null
      return {
        selected: state.engine,
        running,
        failure: state.failure,
        mihomo: {
          id: 'mihomo',
          label: 'Mihomo',
          available: true,
          version: kernel.version,
          running: running === 'mihomo',
          instance: running === 'mihomo' ? state.engine_identity : null,
        },
        rust: {
          id: 'rust',
          label: 'Rust',
          available: true,
          version: '0.1.0',
          running: running === 'rust',
          instance: running === 'rust' ? state.engine_identity : null,
        },
      } satisfies EnginesState
    },
    async setEngine(engine) {
      cancelActiveNodeTest()
      await wait(400)
      if (engine === state.engine) return snapshot()
      const reconnect = state.kernel_running
      if (reconnect) {
        state.kernel_running = false
        state.connected = false
        state.running_engine = null
      }
      state.engine = engine
      state.failure = null
      if (reconnect) startKernel()
      log('info', `已切换到 ${engine === 'rust' ? 'Rust' : 'Mihomo'} 内核`)
      return done(0)
    },

    async iosEngines() {
      const running = state.kernel_running ? state.running_engine : null
      return (['mihomo', 'rust'] as const).map((engine) => ({
        engine,
        installed: true,
        connected: running === engine,
        version: 'demo',
        engineVersion: engine === 'rust' ? 'billow-rust 0.1.0' : kernel.version,
        lastError: null,
      }))
    },
    async iosActiveVersion() {
      return state.kernel_running ? 'demo' : null
    },
    async iosSelected() {
      return state.engine
    },
    async iosPrepareActive() {
      return { version: 'demo', engines: ['mihomo', 'rust'], files: 2 }
    },
    async iosPrepare(version) {
      return { version, engines: ['mihomo', 'rust'], files: 2 }
    },
    async iosSelect(engine) {
      state.engine = engine
      return engine
    },
    // The demo tunnel comes up like the desktop kernel so `?demo=ios` previews
    // (ui-shots) can show the connected iOS UI.
    async iosConnect() {
      await wait(200)
      if (startKernel()) state.vpn = true
    },
    async iosDisconnect() {
      await wait(100)
      state.connected = false
      state.kernel_running = false
      state.vpn = false
      state.running_engine = null
      state.engine_version = null
      state.engine_identity = null
      startedAt = null
      autoNow.clear()
    },
    async iosStatus(engine) {
      return {
        extensionId: `app.billow.client.${engine}`,
        engine,
        embeddedVersion: engine === 'rust' ? 'billow-rust 0.1.0' : kernel.version,
        running: state.kernel_running && state.running_engine === engine,
        version: 'demo',
        loopbackPort: null,
        loopbackListen: null,
        lastError: null,
        errorCode: null,
        startedAt: new Date().toISOString(),
        stats: engine === 'rust' ? {
          running: state.kernel_running && state.running_engine === engine,
          version: 'billow-rust 0.1.0',
          generation: 3,
          reloads: 2,
          peakRssBytes: 28_491_776,
          inPackets: 0,
          inBytes: 0,
          outPackets: 0,
          outBytes: 0,
          tcpOpened: 0,
          tcpClosed: 0,
          tcpRejected: 0,
          tcpFlows: 0,
          tcpFlowHigh: 0,
          udpDatagrams: 0,
          udpReplies: 0,
          udpFlows: 0,
          udpFlowHigh: 0,
          dnsQueries: 0,
          dnsFailures: 0,
          invalidPackets: 0,
          fragments: 0,
          unsupportedProtocols: 0,
          icmpDropped: 0,
          droppedInbound: 0,
          droppedEgress: 0,
          queueHigh: 0,
          queuedPackets: 0,
        } : null,
      }
    },
    async iosReload() {
      await wait(100)
    },
    async iosPrune() {},

    state: async () => snapshot(),
    async addSubscription(url) {
      try {
        const source = url.trim()
        const parsed = parseHttpUrl(source)
        if (!parsed) throw new Error('url')
        if (state.profiles.some((item) => item.source.trim() === source)) {
          state.input_error = DUPLICATE_ERROR
        } else {
          addProfile({ name: parsed.host, source })
          state.input_error = null
        }
      } catch {
        state.input_error = '订阅链接不可用'
      }
      return done()
    },
    async addLocal(name, content) {
      if (!content.trim()) state.input_error = '配置无法应用'
      else {
        const created = addProfile({ name: name || '本地配置', kind: 'local', updated_ms: Date.now() })
        contents.set(created.id, content)
        state.input_error = null
      }
      return done()
    },
    async stageInstallLink(link) {
      const parsed = parseDemoInstallLink(link)
      if (!parsed.ok) {
        state.input_error = parsed.error
        return done(40)
      }
      state.pending_url = parsed.url
      state.pending_name = parsed.name
      state.input_error = null
      return done(40)
    },
    async confirmInstall() {
      const pending = state.pending_url
      if (!pending) return done()
      if (state.profiles.some((item) => item.source.trim() === pending.trim())) {
        state.input_error = DUPLICATE_ERROR
        return done()
      }
      const pendingName = state.pending_name?.trim() || new URL(pending).host
      state.pending_url = null
      state.pending_name = null
      state.input_error = null
      addProfile({ name: pendingName, source: pending })
      return done()
    },
    async cancelInstall() {
      state.pending_url = null
      state.pending_name = null
      state.input_error = null
      return done()
    },
    async enable(id) {
      const item = profile(id)
      if (item) {
        cancelActiveNodeTest()
        await wait(500)
        if (/^\s*-/.test(item.override_text)) {
          item.override_error = '覆写无法应用'
          return done()
        }
        state.active_id = id
        item.last_success_ms = Date.now()
        item.failure = null
        item.override_error = null
        delays.clear()
        if (state.kernel_running) log('info', `配置已切换为 ${item.name}`)
      }
      return done()
    },
    async update(id) {
      const item = profile(id)
      if (item) {
        captureProfileSnapshot(id, 'subscription_update')
        await wait(900)
        item.updated_ms = Date.now()
        if (failRefreshId === id) item.failure = '订阅没有取回'
        else {
          item.last_success_ms = Date.now()
          item.failure = null
          for (const comp of state.profiles) {
            if (comp.kind === 'composite' && comp.composite?.auto_resync && comp.composite.member_ids.includes(id)) {
              comp.updated_ms = item.updated_ms
              comp.last_success_ms = item.last_success_ms
            }
          }
        }
      }
      return done()
    },
    async refresh(id) {
      return this.update(id)
    },
    async refreshAll() {
      await wait(1000)
      state.profiles.filter((p) => p.kind === 'subscription').forEach((p) => {
        p.updated_ms = Date.now()
        p.last_success_ms = Date.now()
      })
      return done()
    },
    async remove(id) {
      if (id === state.active_id && state.connected) state.notice = '请先断开连接再删除当前配置'
      else {
        state.profiles = state.profiles.filter((item) => item.id !== id)
        if (state.active_id === id) state.active_id = null
        for (const p of state.profiles) {
          if (p.kind === 'composite' && p.composite?.member_ids.includes(id)) {
            const missing = new Set(p.composite.missing_members ?? [])
            missing.add(id)
            p.composite = { ...p.composite, missing_members: [...missing] }
          }
        }
      }
      return done()
    },
    async duplicateProfile(id) {
      const source = profile(id)
      if (!source) throw new Error('没有这份配置')
      const usedNames = new Set(state.profiles.map((p) => p.name))
      let copyName = `${source.name} (副本)`
      let n = 2
      while (usedNames.has(copyName)) {
        copyName = `${source.name} (副本 ${n})`
        n += 1
      }
      const copy = addProfile({
        name: copyName,
        kind: 'local',
        source: '',
        override_text: source.override_text,
        override_ids: [...(source.override_ids ?? [])],
        proxy_count: source.proxy_count,
        updated_ms: Date.now(),
      })
      contents.set(copy.id, contents.get(source.id) ?? '')
      const sourceRules = state.visual_rules.rules.filter(
        (r) => r.scope.kind === 'profile' && r.scope.profile_id === source.id,
      )
      for (const r of sourceRules) {
        state.visual_rules.rules.push({
          ...structuredClone(r),
          id: `vr${state.visual_rules.next_id++}`,
          scope: { kind: 'profile', profile_id: copy.id },
        })
      }
      markSyncDirty()
      return done(60)
    },
    async exportProfileYaml(id) {
      const source = profile(id)
      if (!source) throw new Error('没有这份配置')
      const content = contents.get(source.id) ?? ''
      if (!content.trim()) throw new Error('导出配置 YAML 失败')
      const stem = source.name.replace(/[^A-Za-z0-9_-]/g, '-').replace(/^-+|-+$/g, '') || 'profile'
      return `C:\\Users\\demo\\Downloads/billow-profile-${stem}-${backupStamp()}.yaml`
    },
    async compositeProfileSave(input: SaveCompositeProfileInput) {
      const cleanName = input.name.trim()
      if (!cleanName) throw new Error('请填写组合配置名称')
      const cfg = normalizeCompositeConfig(input.config)
      if (cfg.member_ids.length === 0 && !cfg.include_custom_nodes) {
        throw new Error('请至少选择一个成员配置或启用自建节点')
      }
      const existing = input.id ? profile(input.id) : null
      const members = cfg.member_ids
        .map((mid) => profile(mid))
        .filter((p): p is ProfileItem => Boolean(p && p.id !== existing?.id))
      const missing = cfg.member_ids.filter((mid) => !members.some((m) => m.id === mid))
      const incKw = cfg.include_keywords.map((k) => k.toLowerCase())
      const excKw = cfg.exclude_keywords.map((k) => k.toLowerCase())
      const synthesizedNodes: string[] = []
      const seenNames = new Set<string>()
      const addProxyName = (rawName: string, sourceLabel: string) => {
        const lower = rawName.toLowerCase()
        if (incKw.length > 0 && !incKw.some((k) => lower.includes(k))) return
        if (excKw.some((k) => lower.includes(k))) return
        let finalName = rawName
        if (seenNames.has(finalName)) {
          if (cfg.dedup === 'keep_first') return
          if (cfg.dedup === 'prefix_source') {
            finalName = `[${sourceLabel}] ${rawName}`
          }
          let idx = 2
          while (seenNames.has(finalName)) {
            finalName = `${rawName} #${idx}`
            idx += 1
          }
        }
        seenNames.add(finalName)
        synthesizedNodes.push(finalName)
      }
      for (const m of members) {
        for (const n of names.slice(0, Math.max(2, Math.min(names.length, m.proxy_count || 4)))) {
          addProxyName(n, m.name)
        }
      }
      if (cfg.include_custom_nodes) {
        for (const cn of enabledCustomNodes()) addProxyName(cn.name, '自建')
      }
      if (synthesizedNodes.length === 0) {
        throw new Error('过滤后没有剩余可用节点，请放宽包含/排除关键词')
      }
      const finalConfig: CompositeConfig = {
        ...cfg,
        missing_members: missing,
      }
      const yaml = `mixed-port: 7890\nmode: rule\nproxies:\n${synthesizedNodes.map((n) => `  - { name: ${JSON.stringify(n)}, type: vless, server: composite.example.com, port: 443 }`).join('\n')}\n`
      if (existing) {
        existing.name = cleanName
        existing.kind = 'composite'
        existing.composite = finalConfig
        existing.proxy_count = synthesizedNodes.length
        existing.updated_ms = Date.now()
        existing.last_success_ms = Date.now()
        contents.set(existing.id, yaml)
      } else {
        const created = addProfile({
          name: cleanName,
          kind: 'composite',
          proxy_count: synthesizedNodes.length,
          updated_ms: Date.now(),
          last_success_ms: Date.now(),
          composite: finalConfig,
        })
        contents.set(created.id, yaml)
      }
      markSyncDirty()
      return done(60)
    },
    async resyncCompositeProfile(id) {
      const target = profile(id)
      if (!target || target.kind !== 'composite' || !target.composite) {
        throw new Error('该配置不是组合配置')
      }
      return this.compositeProfileSave({
        id: target.id,
        name: target.name,
        config: target.composite,
      })
    },
    async rename(id, name) {
      const item = profile(id)
      const cleaned = name.trim().replace(/[/\\\r\n]/g, '').slice(0, 80)
      if (item && cleaned) {
        item.name = cleaned
        state.input_error = null
      }
      return done()
    },
    async setSource(id, url) {
      const item = profile(id)
      if (!item || item.kind !== 'subscription') return done()
      const trimmed = url.trim()
      if (parseHttpUrl(trimmed)) {
        item.source = trimmed
        state.input_error = null
      } else {
        state.input_error = '订阅链接不可用'
      }
      return done()
    },
    async setUserAgent(id, userAgent) {
      const item = profile(id)
      if (!item || item.kind !== 'subscription') return done()
      if (userAgent.length > 256 || /[^\x20-\x7e]/.test(userAgent)) {
        state.input_error = 'User-Agent 只能包含可打印的 ASCII 字符，长度不能超过 256，不能含换行'
      } else {
        item.user_agent = userAgent.trim()
        state.input_error = null
      }
      return done()
    },
    async setInterval(id, hours) {
      const item = profile(id)
      if (item) item.interval_hours = hours
      return done()
    },
    async setAgeKey(id, key) {
      const item = profile(id)
      if (!item || item.kind !== 'subscription') return done()
      const lines = key
        .split('\n')
        .map((line) => line.trim())
        .filter((line) => line && !line.startsWith('#'))
      // The demo mirrors the backend contract: X25519 identities only, public keys shown.
      if (lines.some((line) => !/^AGE-SECRET-KEY-1[0-9A-Z]{58}$/.test(line))) {
        state.input_error = AGE_KEY_ERROR
        return done()
      }
      state.input_error = null
      item.age_recipients = lines.map((line) => `age1${line.slice(16, 74).toLowerCase()}`)
      return done()
    },
    async content(id) {
      return contents.get(id) ?? ''
    },
    async saveContent(id, content) {
      captureProfileSnapshot(id, 'yaml_edit')
      contents.set(id, content)
      markSyncDirty()
      return done()
    },
    async effectiveConfig() {
      if (state.active_id === CUSTOM_PROFILE_ID) {
        const enabled = enabledCustomNodes()
        if (enabled.length === 0) throw new Error('还没有启用的自建节点，请先导入或启用至少一个节点')
        const head = `mixed-port: ${state.mixed_port ?? 7890}\nmode: ${state.mode ?? 'rule'}\nexternal-controller: 127.0.0.1:9090\n`
        const proxies = enabled
          .map((node) => {
            const dialer = resolveCustomDialer(node, null)
            const body = node.raw_yaml
              .trim()
              .split('\n')
              .map((line, idx) => (idx === 0 ? `  - ${line.replace(/^\s*-\s*/, '')}` : `    ${line.trim()}`))
              .join('\n')
            return dialer ? `${body}\n    dialer-proxy: ${dialer}` : body
          })
          .join('\n')
        const namesList = enabled.map((node) => `      - ${node.name}`).join('\n')
        const landingLines = buildDemoLandingRulesYaml(state.custom_nodes)
        const text = `${head}proxies:\n${proxies}\nproxy-groups:\n  - name: 节点选择\n    type: select\n    proxies:\n      - 自动选择\n${namesList}\n      - DIRECT\n  - name: 自动选择\n    type: url-test\n    proxies:\n${namesList}\nrules:\n  - GEOIP,private,DIRECT,no-resolve\n${landingLines}  - GEOSITE,cn,DIRECT\n  - GEOIP,cn,DIRECT,no-resolve\n  - MATCH,节点选择\n`
        return options.latin ? latinText(text) : text
      }
      const active = state.active_id ? profile(state.active_id) : null
      if (!active) throw new Error('还没有启用配置')
      const override = active.override_text.trim()
      const base = contents.get(active.id) ?? ''
      const head = `mixed-port: ${state.mixed_port ?? 7890}\nmode: ${state.mode ?? 'rule'}\nexternal-controller: 127.0.0.1:9090\n`
      const overlayNote =
        state.custom_nodes.overlay_enabled && enabledCustomNodes().length > 0
          ? `# ── 自建节点叠加 (${enabledCustomNodes().length}) ──\n`
          : ''
      const text = `${head}${overlayNote}${override ? `# ── 覆写 ──\n${override}\n` : ''}${base.replace(/^(mixed-port|mode):.*\n/gm, '')}`
      return options.latin ? latinText(text) : text
    },
    async configOverview(): Promise<ConfigOverview> {
      await wait(120)
      const active = state.active_id ? profile(state.active_id) : null
      if (!active) throw new Error('还没有启用配置')
      const base = demoProfileOptions()
      const prepared = { ...base, ...demoOverrideOptions(active.override_text) }
      const groups = groupsDef()
      const groupTypes: Record<string, number> = {}
      for (const group of groups) groupTypes[group.type] = (groupTypes[group.type] ?? 0) + 1
      return {
        profile: base,
        prepared,
        effective: demoEffectiveOptions(prepared),
        counts: {
          proxies: names.length,
          'proxy-groups': groups.length,
          'proxy-providers': providerRows.filter((row) => row.kind === 'proxy').length,
          'rule-providers': providerRows.filter((row) => row.kind === 'rule').length,
          rules: rules.length,
        },
        group_types: groupTypes,
        running: state.kernel_running,
      }
    },
    async lanAddress() {
      return state.platform === 'android' ? '192.168.1.42' : '192.168.1.23'
    },
    async previewOverride(id, text) {
      await wait(250)
      const item = profile(id)
      if (!item) throw new Error('配置不存在')
      if (/^\s*-/.test(text)) throw new Error('YAML 覆写需要是键值对，例如 mixed-port: 7890')
      const logs = [...text.matchAll(/console\.log\((['"])(.*?)\1\)/g)].map((match) => match[2]!)
      const steps: OverrideStepTrace[] = []
      const chunks: string[] = []
      const seenIds = new Set<string>()
      const chain: DemoOverrideRecord[] = []
      for (const ov of overrideItems) {
        if (ov.enabled && ov.global) {
          seenIds.add(ov.id)
          chain.push(ov)
        }
      }
      for (const oid of item.override_ids ?? []) {
        if (seenIds.has(oid)) continue
        const found = overrideItems.find((ov) => ov.id === oid && ov.enabled)
        if (found) {
          seenIds.add(oid)
          chain.push(found)
        }
      }
      for (const ov of chain) {
        const view = toOverrideView(ov)
        if (view.needs_script_confirmation) {
          steps.push({
            source_id: ov.id,
            name: ov.name,
            kind: view.kind,
            logs: [],
            error: null,
            skipped_reason: '远程 JS 脚本尚未预览确认，已跳过执行',
          })
          continue
        }
        const ovLogs = [...ov.content.matchAll(/console\.log\((['"])(.*?)\1\)/g)].map((m) => m[2]!)
        logs.push(...ovLogs)
        steps.push({
          source_id: ov.id,
          name: ov.name,
          kind: view.kind,
          logs: ovLogs,
          error: null,
          skipped_reason: null,
        })
        if (ov.content.trim()) chunks.push(`# [${ov.name}]\n${ov.content.trim()}`)
      }
      if (text.trim()) {
        steps.push({
          source_id: 'inline',
          name: '单配置覆写',
          kind: detectOverrideKind(text),
          logs: [...text.matchAll(/console\.log\((['"])(.*?)\1\)/g)].map((m) => m[2]!),
          error: null,
          skipped_reason: null,
        })
        chunks.push(text.trim())
      }
      return {
        yaml: `# 预览环境：仅示意合并结果\n${chunks.join('\n')}\n`,
        logs,
        steps,
      }
    },
    async previewFullOverridePipeline(id, inlineDraft): Promise<FullOverridePreview> {
      await wait(120)
      const target = profile(id)
      if (!target) throw new Error('没有这份配置')
      const rawYaml = contents.get(target.id) ?? 'mixed-port: 7890\nrules:\n  - MATCH,DIRECT\n'
      const inlineText = inlineDraft !== undefined && inlineDraft !== null ? inlineDraft : target.override_text
      const globalItems = overrideItems.filter((item) => item.global && item.enabled)
      const boundItems = (target.override_ids ?? [])
        .map((oid) => overrideItems.find((item) => item.id === oid && item.enabled))
        .filter((item): item is DemoOverrideRecord => Boolean(item))
      const vrPreview = compileVisualRulesForProfile(target.id, state.visual_rules.rules)
      const providerRules = compileProviderRules(target.id)
      const generated = [...vrPreview.lines, ...providerRules.lines]
      const allLogs: string[] = []
      const makeStage = (
        stage: string,
        label: string,
        yaml: string,
        changedKeys: string[],
        added: number,
        removed: number,
        stageSteps: OverrideStepTrace[] = [],
      ): PipelineStageSummary => {
        const lines = yaml.split('\n')
        return {
          stage,
          label,
          steps: stageSteps,
          counts: {
            proxies: target.proxy_count,
            proxy_groups: groupsDef().length,
            rules: rules.length + (stage === 'visual_rules' ? generated.length : 0),
            lines: lines.length,
          },
          changed_keys: changedKeys,
          added_lines: added,
          removed_lines: removed,
          yaml_preview: yaml,
          truncated: false,
          total_lines: lines.length,
          error: null,
        }
      }
      let currentYaml = rawYaml
      const stages: PipelineStageSummary[] = [makeStage('raw', '原始订阅', currentYaml, [], 0, 0)]
      const globalSteps: OverrideStepTrace[] = globalItems.map((item) => {
        const itemLogs = [...item.content.matchAll(/console\.log\((['"])(.*?)\1\)/g)].map((m) => m[2]!)
        allLogs.push(...itemLogs)
        return { source_id: item.id, name: item.name, kind: detectOverrideKind(item.content), logs: itemLogs, error: null, skipped_reason: null }
      })
      if (globalItems.length) {
        currentYaml = `${currentYaml}\n# global overrides (${globalItems.length})\n`
      }
      stages.push(makeStage('global_overrides', '全局覆写', currentYaml, globalItems.length ? ['rules'] : [], globalItems.length, 0, globalSteps))
      const boundSteps: OverrideStepTrace[] = boundItems.map((item) => {
        const itemLogs = [...item.content.matchAll(/console\.log\((['"])(.*?)\1\)/g)].map((m) => m[2]!)
        allLogs.push(...itemLogs)
        return { source_id: item.id, name: item.name, kind: detectOverrideKind(item.content), logs: itemLogs, error: null, skipped_reason: null }
      })
      if (boundItems.length) {
        currentYaml = `${currentYaml}\n# profile overrides (${boundItems.length})\n`
      }
      stages.push(makeStage('profile_overrides', '配置覆写', currentYaml, boundItems.length ? ['proxy-groups'] : [], boundItems.length, 0, boundSteps))
      const inlineLogs = [...inlineText.matchAll(/console\.log\((['"])(.*?)\1\)/g)].map((m) => m[2]!)
      allLogs.push(...inlineLogs)
      const inlineSteps: OverrideStepTrace[] = inlineText.trim()
        ? [{ source_id: 'inline', name: '内联覆写', kind: detectOverrideKind(inlineText), logs: inlineLogs, error: null, skipped_reason: null }]
        : []
      if (inlineText.trim()) {
        currentYaml = `${currentYaml}\n# inline override\n${inlineText.trim()}\n`
      }
      stages.push(makeStage('inline_override', '内联覆写', currentYaml, inlineText.trim() ? ['rules'] : [], inlineText.trim() ? inlineText.trim().split('\n').length : 0, 0, inlineSteps))
      if (generated.length) {
        currentYaml = `${currentYaml}\n# visual rules\n${generated.map((l) => `  - ${l}`).join('\n')}\n`
      }
      stages.push(makeStage('visual_rules', '可视化分流规则', currentYaml, generated.length ? ['rules'] : [], generated.length, 0))
      const finalLines = currentYaml.split('\n')
      return {
        profile_id: target.id,
        profile_name: target.name,
        stages,
        final_yaml: currentYaml,
        final_truncated: false,
        final_total_lines: finalLines.length,
        logs: allLogs,
        visual_rule_warnings: vrPreview.warnings,
        rule_warnings: providerRules.warnings.map((warning) => warning.reason),
        error_stage: null,
        error: null,
      }
    },
    async saveOverride(id, text) {
      const item = profile(id)
      if (item) {
        captureProfileSnapshot(id, 'override_save')
        item.override_text = text
        item.override_error = /^\s*-/.test(text) ? '覆写无法应用' : null
        markSyncDirty()
      }
      return done()
    },
    async reorderProfiles(ids) {
      const seen = new Set<string>()
      for (const id of ids) {
        if (seen.has(id)) throw new Error('配置排序列表包含重复条目')
        if (!state.profiles.some((p) => p.id === id)) throw new Error(`未知的配置：${id}`)
        seen.add(id)
      }
      const byId = new Map(state.profiles.map((p) => [p.id, p]))
      const reordered: ProfileItem[] = []
      for (const id of ids) {
        const found = byId.get(id)
        if (found) {
          reordered.push(found)
          byId.delete(id)
        }
      }
      for (const remaining of byId.values()) reordered.push(remaining)
      state.profiles = reordered
      markSyncDirty()
      return done(60)
    },
    async reorderCustomNodes(ids) {
      const seen = new Set<string>()
      for (const id of ids) {
        if (seen.has(id)) throw new Error('自建节点排序列表包含重复条目')
        if (!state.custom_nodes.nodes.some((n) => n.id === id)) throw new Error(`未知的自建节点：${id}`)
        seen.add(id)
      }
      const byId = new Map(state.custom_nodes.nodes.map((n) => [n.id, n]))
      const reordered: CustomNode[] = []
      for (const id of ids) {
        const found = byId.get(id)
        if (found) {
          reordered.push(found)
          byId.delete(id)
        }
      }
      for (const remaining of byId.values()) reordered.push(remaining)
      state.custom_nodes.nodes = reordered
      markSyncDirty()
      return done(60)
    },
    async saveOverrideItem(input: SaveOverrideItemInput) {
      const name = input.name.trim()
      if (!name) throw new Error('请填写覆写名称')
      const sourceKind: OverrideSourceKind = input.source_kind === 'remote' ? 'remote' : 'local'
      const url = (input.url ?? '').trim()
      if (sourceKind === 'remote' && !parseHttpUrl(url)) {
        throw new Error('远程覆写地址需要以 http:// 或 https:// 开头')
      }
      captureWorkspaceSnapshot('override_save')
      const content = input.content ?? ''
      const editingId = input.id?.trim() || null
      if (editingId) {
        const existing = overrideItems.find((item) => item.id === editingId)
        if (!existing) throw new Error('找不到对应的覆写条目')
        existing.name = name
        existing.source_kind = sourceKind
        existing.global = Boolean(input.global)
        existing.enabled = input.enabled !== false
        existing.content = content
        existing.url = url
        existing.user_agent = (input.user_agent ?? '').trim()
        existing.interval_hours = Math.max(0, Math.floor(input.interval_hours ?? 0))
        existing.updated_ms = Date.now()
        if (input.confirm_script_sha256 !== undefined) {
          existing.confirmed_script_sha256 = input.confirm_script_sha256
        }
      } else {
        overrideItems.push({
          id: `ov${nextOverrideId++}`,
          name,
          source_kind: sourceKind,
          global: Boolean(input.global),
          enabled: input.enabled !== false,
          content,
          url,
          user_agent: (input.user_agent ?? '').trim(),
          interval_hours: Math.max(0, Math.floor(input.interval_hours ?? 0)),
          updated_ms: Date.now(),
          last_success_ms: sourceKind === 'local' ? Date.now() : null,
          failure: null,
          confirmed_script_sha256: input.confirm_script_sha256 ?? null,
        })
      }
      markSyncDirty()
      return done(60)
    },
    async deleteOverrideItem(id) {
      const idx = overrideItems.findIndex((item) => item.id === id)
      if (idx === -1) throw new Error('找不到对应的覆写条目')
      captureWorkspaceSnapshot('override_save')
      overrideItems.splice(idx, 1)
      for (const p of state.profiles) {
        if (p.override_ids) {
          p.override_ids = p.override_ids.filter((oid) => oid !== id)
        }
      }
      markSyncDirty()
      return done(60)
    },
    async setOverrideItemEnabled(id, enabled) {
      const item = overrideItems.find((entry) => entry.id === id)
      if (!item) throw new Error('找不到对应的覆写条目')
      item.enabled = enabled
      markSyncDirty()
      return done(60)
    },
    async reorderOverrideItems(ids) {
      const seen = new Set<string>()
      for (const id of ids) {
        if (seen.has(id)) throw new Error('覆写排序列表包含重复条目')
        if (!overrideItems.some((item) => item.id === id)) throw new Error(`覆写排序列表包含未知条目：${id}`)
        seen.add(id)
      }
      const byId = new Map(overrideItems.map((item) => [item.id, item]))
      const reordered: DemoOverrideRecord[] = []
      for (const id of ids) {
        const found = byId.get(id)
        if (found) {
          reordered.push(found)
          byId.delete(id)
        }
      }
      for (const remaining of byId.values()) reordered.push(remaining)
      overrideItems = reordered
      markSyncDirty()
      return done(60)
    },
    async setProfileOverrides(profileId, overrideIds) {
      const item = profile(profileId)
      if (!item) throw new Error('配置不存在')
      captureProfileSnapshot(profileId, 'override_save')
      const valid = new Set(overrideItems.map((ov) => ov.id))
      const seen = new Set<string>()
      item.override_ids = overrideIds.filter((oid) => valid.has(oid) && !seen.has(oid) && (seen.add(oid), true))
      markSyncDirty()
      return done(60)
    },
    async confirmOverrideScript(id, sha256) {
      const item = overrideItems.find((entry) => entry.id === id)
      if (!item) throw new Error('找不到对应的覆写条目')
      const actual = demoSha256Hex(item.content)
      if (sha256.trim() !== actual) throw new Error('远程脚本摘要已变更，请重新预览后再确认')
      item.confirmed_script_sha256 = actual
      markSyncDirty()
      return done(60)
    },
    async previewOverrideItem(profileId, itemId, allowUnconfirmed = false): Promise<OverridePreview> {
      await wait(120)
      const item = overrideItems.find((entry) => entry.id === itemId)
      if (!item) throw new Error('找不到对应的覆写条目')
      const target = profile(profileId)
      if (!target) throw new Error('配置不存在')
      const view = toOverrideView(item)
      const logs = [...item.content.matchAll(/console\.log\((['"])(.*?)\1\)/g)].map((m) => m[2]!)
      if (view.needs_script_confirmation && !allowUnconfirmed) {
        return {
          yaml: contents.get(target.id) ?? '',
          logs: [],
          steps: [
            {
              source_id: item.id,
              name: item.name,
              kind: view.kind,
              logs: [],
              error: null,
              skipped_reason: '远程 JS 脚本尚未预览确认，已跳过执行',
            },
          ],
        }
      }
      return {
        yaml: `# 预览覆写条目：${item.name}\n${item.content.trim()}\n`,
        logs,
        steps: [
          {
            source_id: item.id,
            name: item.name,
            kind: view.kind,
            logs,
            error: null,
            skipped_reason: null,
          },
        ],
      }
    },
    async refreshOverrideItem(id) {
      await wait(150)
      const item = overrideItems.find((entry) => entry.id === id)
      if (!item || item.source_kind !== 'remote') throw new Error('找不到对应的远程覆写条目')
      if (/fail|error/i.test(item.url)) {
        item.failure = '远程覆写拉取失败'
        item.updated_ms = Date.now()
        const snap = snapshot()
        listeners.forEach((handler) => handler(snap))
        throw new Error(item.failure)
      }
      if (/\.js\b|script/i.test(item.url)) {
        item.content = `function main(config, profileName) {\n  console.log("remote:" + profileName);\n  return config;\n}`
      } else if (!item.content.trim()) {
        item.content = `dns:\n  enable: true`
      }
      item.failure = null
      item.updated_ms = Date.now()
      item.last_success_ms = item.updated_ms
      markSyncDirty()
      return done(0)
    },
    async saveVisualRules(rulesList) {
      const cleaned = validateDemoVisualRules(rulesList)
      captureWorkspaceSnapshot('visual_rules_save')
      state.visual_rules = {
        next_id: state.visual_rules.next_id,
        rules: cleaned,
      }
      markSyncDirty()
      return done(60)
    },
    async addVisualRule(rule, prepend = true) {
      const next = prepend
        ? [rule, ...state.visual_rules.rules]
        : [...state.visual_rules.rules, rule]
      const cleaned = validateDemoVisualRules(next)
      captureWorkspaceSnapshot('visual_rules_save')
      state.visual_rules = {
        next_id: state.visual_rules.next_id,
        rules: cleaned,
      }
      markSyncDirty()
      return done(60)
    },
    async previewVisualRules(profileId, rulesList) {
      const cleaned = validateDemoVisualRules(rulesList)
      return compileVisualRulesForProfile(profileId ?? state.active_id, cleaned)
    },
    async curatedRulePacks(): Promise<CuratedRulePack[]> {
      return structuredClone(DEMO_CURATED_PACKS)
    },
    async saveVisualProviders(nextState: VisualProvidersState) {
      const cleaned = validateDemoVisualProviders(nextState)
      captureWorkspaceSnapshot('visual_providers_save')
      state.visual_providers = cleaned
      markSyncDirty()
      return done(60)
    },
    async applyCuratedRulePack(packId: string, policy: string, enabled: boolean) {
      const pack = DEMO_CURATED_PACKS.find((p) => p.id === packId.trim())
      if (!pack) throw new Error(`未找到精选规则包「${packId}」`)
      const next = structuredClone(state.visual_providers)
      if (!enabled) {
        const namesSet = new Set(pack.providers.map((p) => p.name.toLowerCase()))
        next.rule_providers = next.rule_providers.filter(
          (item) => item.pack_id !== pack.id && !namesSet.has(item.name.toLowerCase()),
        )
      } else {
        const chosenPolicy = policy.trim() || pack.default_policy
        for (const spec of pack.providers) {
          const existing = next.rule_providers.find(
            (item) => item.name.toLowerCase() === spec.name.toLowerCase(),
          )
          if (existing) {
            existing.enabled = true
            existing.url = spec.url
            existing.behavior = spec.behavior
            existing.format = spec.format
            existing.interval = spec.interval
            existing.policy = chosenPolicy
            existing.no_resolve = spec.no_resolve
            existing.pack_id = pack.id
            existing.note = pack.name
          } else {
            next.rule_providers.push({
              id: `vrp${next.next_rule_id++}`,
              enabled: true,
              name: spec.name,
              url: spec.url,
              behavior: spec.behavior,
              format: spec.format,
              interval: spec.interval,
              policy: chosenPolicy,
              no_resolve: spec.no_resolve,
              pack_id: pack.id,
              note: pack.name,
            })
          }
        }
      }
      const cleaned = validateDemoVisualProviders(next)
      captureWorkspaceSnapshot('visual_providers_save')
      state.visual_providers = cleaned
      markSyncDirty()
      return done(60)
    },
    async listSnapshots(profileId) {
      const filter = profileId?.trim() || null
      return demoSnapshots
        .filter((entry) => {
          if (!filter) return true
          if (entry.meta.scope.kind === 'workspace') return filter === 'workspace'
          return (
            entry.meta.scope.profile_id === filter ||
            `profile:${entry.meta.scope.profile_id}` === filter
          )
        })
        .map((entry) => structuredClone(entry.meta))
    },
    async createManualSnapshot(scope, profileId, note) {
      const cleanScope = scope.trim().toLowerCase()
      if (cleanScope === 'workspace') {
        const meta = captureWorkspaceSnapshot('manual_checkpoint', note)
        if (!meta) throw new Error('创建检查点失败')
        return meta
      }
      const targetId = profileId?.trim() || state.active_id
      if (!targetId) throw new Error('请先选择目标配置')
      const meta = captureProfileSnapshot(targetId, 'manual_checkpoint', note)
      if (!meta) throw new Error('找不到目标配置')
      return meta
    },
    async snapshotDiff(id): Promise<SnapshotDiffView> {
      const entry = demoSnapshots.find((item) => item.meta.id === id)
      if (!entry) throw new Error('找不到对应的快照')
      let currentText = ''
      if (entry.meta.scope.kind === 'profile') {
        const p = profile(entry.meta.scope.profile_id)
        currentText = p ? snapshotTextForProfile(p) : ''
      } else {
        currentText = snapshotTextForWorkspace()
      }
      return {
        meta: structuredClone(entry.meta),
        snapshot_text: entry.text,
        current_text: currentText,
      }
    },
    async rollbackSnapshot(id) {
      const entry = demoSnapshots.find((item) => item.meta.id === id)
      if (!entry) throw new Error('找不到对应的快照')
      if (entry.profilePayload) {
        const payload = entry.profilePayload
        captureProfileSnapshot(payload.profile_id, 'manual_rollback')
        const p = profile(payload.profile_id)
        if (!p) throw new Error('快照对应的配置已不存在')
        contents.set(p.id, payload.content)
        p.override_text = payload.override_text
        p.override_ids = [...payload.override_ids]
        state.visual_rules.rules = [
          ...state.visual_rules.rules.filter(
            (r) => !(r.scope.kind === 'profile' && r.scope.profile_id === p.id),
          ),
          ...structuredClone(payload.profile_visual_rules),
        ]
      } else if (entry.workspacePayload) {
        const payload = entry.workspacePayload
        captureWorkspaceSnapshot('manual_rollback')
        overrideItems = structuredClone(payload.override_items)
        state.visual_rules = structuredClone(payload.visual_rules)
        state.visual_providers = structuredClone(payload.visual_providers)
        for (const p of state.profiles) {
          if (payload.profile_override_ids[p.id]) {
            p.override_ids = [...payload.profile_override_ids[p.id]!]
          }
        }
      }
      markSyncDirty()
      return done(80)
    },
    async deleteSnapshot(id) {
      const before = demoSnapshots.length
      demoSnapshots = demoSnapshots.filter((entry) => entry.meta.id !== id)
      return demoSnapshots.length < before
    },
    async clearSnapshots(scope) {
      const filter = scope?.trim() || null
      const before = demoSnapshots.length
      if (!filter) {
        demoSnapshots = []
      } else {
        demoSnapshots = demoSnapshots.filter((entry) => {
          if (entry.meta.scope.kind === 'workspace') return filter !== 'workspace'
          return (
            entry.meta.scope.profile_id !== filter &&
            `profile:${entry.meta.scope.profile_id}` !== filter
          )
        })
      }
      return before - demoSnapshots.length
    },
    async winServiceStatus() {
      return currentWinServiceStatus()
    },
    async installWinService() {
      if (app.platform !== 'windows') throw new Error('仅 Windows 平台支持后台服务模式')
      await wait(120)
      winServiceState = 'running'
      return currentWinServiceStatus()
    },
    async repairWinService() {
      if (app.platform !== 'windows') throw new Error('仅 Windows 平台支持后台服务模式')
      await wait(120)
      winServiceState = 'running'
      return currentWinServiceStatus()
    },
    async restartWinService() {
      if (app.platform !== 'windows') throw new Error('仅 Windows 平台支持后台服务模式')
      if (winServiceState === 'not_installed') throw new Error('后台服务尚未安装')
      await wait(120)
      winServiceState = 'running'
      return currentWinServiceStatus()
    },
    async uninstallWinService() {
      if (app.platform !== 'windows') throw new Error('仅 Windows 平台支持后台服务模式')
      await wait(120)
      winServiceState = 'not_installed'
      return currentWinServiceStatus()
    },
    async wifiSceneStatus() {
      return currentWifiSceneStatus()
    },
    async setWifiSceneSettings(next) {
      wifiSettings = normalizeDemoWifiSettings(next)
      wifiOverridden = false
      const matchedRule = matchDemoSceneRule(wifiSettings)
      if (matchedRule) {
        if (!wifiPreTrust) {
          wifiPreTrust = {
            wasConnected: state.connected,
            mode: state.mode,
            activeId: state.active_id,
            selections: Object.fromEntries(selections.entries()),
          }
        }
        if (matchedRule.actions.disconnect) {
          if (state.connected) {
            state.connected = false
            state.kernel_running = false
            state.system_proxy = false
            state.tun = false
            state.vpn = false
          }
        } else {
          if (matchedRule.actions.profile_id && state.profiles.some((p) => p.id === matchedRule.actions.profile_id)) {
            state.active_id = matchedRule.actions.profile_id
          }
          if (matchedRule.actions.mode) {
            state.mode = matchedRule.actions.mode
          }
          for (const sel of matchedRule.actions.node_selections ?? []) {
            selections.set(sel.group, sel.node)
          }
        }
        const snap = snapshot()
        listeners.forEach((handler) => handler(snap))
      } else if (wifiPreTrust) {
        state.mode = wifiPreTrust.mode
        if (wifiPreTrust.activeId) state.active_id = wifiPreTrust.activeId
        for (const [group, node] of Object.entries(wifiPreTrust.selections)) {
          selections.set(group, node)
        }
        wifiPreTrust = null
        const snap = snapshot()
        listeners.forEach((handler) => handler(snap))
      }
      markSyncDirty()
      const status = currentWifiSceneStatus()
      emitWifiSceneChanged()
      return status
    },
    async requestWifiScenePermission() {
      wifiPermission = 'granted'
      const status = currentWifiSceneStatus()
      emitWifiSceneChanged()
      return status
    },

    async previewCustomNodesImport(raw) {
      const existing = state.custom_nodes.nodes.map((node) => node.name)
      return parseCustomNodesInput(raw, existing)
    },
    async importCustomNodes(raw, dialer) {
      const existing = state.custom_nodes.nodes.map((node) => node.name)
      const preview = parseCustomNodesInput(raw, existing)
      if (preview.parsed.length === 0) {
        throw new Error(preview.errors[0]?.reason ?? '没有识别到可导入的节点')
      }
      const targetDialer: DialerTarget = dialer ?? { kind: 'direct' }
      const imported: CustomNode[] = []
      const nextNodes = [...state.custom_nodes.nodes]
      let nextId = state.custom_nodes.next_node_id
      for (const item of preview.parsed) {
        const node: CustomNode = {
          id: `cn${nextId}`,
          name: item.name,
          enabled: true,
          note: item.note,
          protocol: item.protocol,
          raw_yaml: item.raw_yaml,
          dialer: structuredClone(targetDialer),
        }
        nextId += 1
        imported.push(node)
        nextNodes.push(node)
      }
      validateCustomDialerCycles(nextNodes)
      state.custom_nodes.next_node_id = nextId
      state.custom_nodes.nodes = nextNodes
      maybeAutoActivateCustomProfile()
      const snap = await done(60)
      return {
        snapshot: snap,
        imported: structuredClone(imported),
        errors: preview.errors,
      }
    },
    async saveCustomNode(input: SaveCustomNodeInput) {
      const editingId = input.id?.trim() || null
      const nameOverride = input.name?.trim() || null
      let parsed: ParsedCustomNode
      if (input.simple) {
        const form: SimpleProxyForm = {
          ...input.simple,
          name: input.simple.name.trim() || nameOverride || '',
        }
        parsed = buildSimpleProxyYaml(form)
      } else if (typeof input.raw_yaml === 'string') {
        parsed = validateRawNodeYaml(input.raw_yaml, nameOverride ?? undefined)
      } else if (editingId) {
        const existing = state.custom_nodes.nodes.find((node) => node.id === editingId)
        if (!existing) throw new Error('找不到对应的自建节点')
        parsed = validateRawNodeYaml(existing.raw_yaml, nameOverride ?? undefined)
      } else {
        throw new Error('请提供节点配置或表单信息')
      }
      const duplicate = state.custom_nodes.nodes.some(
        (node) => node.name === parsed.name && node.id !== editingId,
      )
      if (duplicate) throw new Error(`已存在同名自建节点：${parsed.name}`)

      const nextNodes = structuredClone(state.custom_nodes.nodes)
      let nextId = state.custom_nodes.next_node_id
      const enabled = input.enabled !== false
      const note = (input.note ?? '').trim()
      const dialer: DialerTarget = input.dialer ? structuredClone(input.dialer) : { kind: 'direct' }

      if (editingId) {
        const target = nextNodes.find((node) => node.id === editingId)
        if (!target) throw new Error('找不到对应的自建节点')
        const oldName = target.name
        const wasTailscale = target.protocol.toLowerCase() === 'tailscale'
        target.name = parsed.name
        target.enabled = enabled
        target.note = note
        target.protocol = parsed.protocol
        target.raw_yaml = parsed.raw_yaml
        target.dialer = dialer
        if (
          wasTailscale &&
          parsed.protocol.toLowerCase() === 'tailscale' &&
          state.settings.tailscale_routing.node_name.trim() === oldName.trim()
        ) {
          state.settings.tailscale_routing.node_name = parsed.name
        }
        if (wasTailscale && oldName !== parsed.name) {
          const prevState = tailscaleStates.get(oldName)
          if (prevState) {
            tailscaleStates.delete(oldName)
            tailscaleStates.set(parsed.name, prevState)
          }
        }
        if (parsed.protocol.toLowerCase() === 'tailscale') {
          const updatedFields = parseSimpleYamlMap(parsed.raw_yaml) ?? {}
          if ((updatedFields['auth-key'] ?? updatedFields.auth_key ?? '').trim()) {
            const cur = tailscaleStates.get(parsed.name)
            if (cur) cur.loggedOut = false
          }
        }
      } else {
        nextNodes.push({
          id: `cn${nextId}`,
          name: parsed.name,
          enabled,
          note,
          protocol: parsed.protocol,
          raw_yaml: parsed.raw_yaml,
          dialer,
        })
        nextId += 1
      }
      validateCustomDialerCycles(nextNodes)
      state.custom_nodes.next_node_id = nextId
      state.custom_nodes.nodes = nextNodes
      maybeAutoActivateCustomProfile()
      return done(60)
    },
    async deleteCustomNode(id) {
      const cleanId = id.trim()
      const idx = state.custom_nodes.nodes.findIndex((node) => node.id === cleanId)
      if (idx < 0) throw new Error('找不到对应的自建节点')
      state.custom_nodes.nodes.splice(idx, 1)
      if (state.active_id === CUSTOM_PROFILE_ID && state.custom_nodes.nodes.length === 0) {
        state.active_id = null
      }
      return done(60)
    },
    async setCustomNodeEnabled(id, enabled) {
      const cleanId = id.trim()
      const node = state.custom_nodes.nodes.find((item) => item.id === cleanId)
      if (!node) throw new Error('找不到对应的自建节点')
      node.enabled = enabled
      if (enabled) maybeAutoActivateCustomProfile()
      return done(60)
    },
    async setCustomNodesOverlay(enabled) {
      state.custom_nodes.overlay_enabled = enabled
      return done(60)
    },
    async saveLandingRules(rulesEnabled, rulesInput) {
      const normalized: LandingRule[] = []
      let nextRuleId = state.custom_nodes.next_rule_id
      for (const item of rulesInput) {
        if (item.rule.kind === 'preset') {
          const presetId = item.rule.id
          if (!DEFAULT_LANDING_PRESETS.some((preset) => preset.id === presetId)) {
            throw new Error(`不支持的预设规则：${presetId}`)
          }
          normalized.push({
            id: item.id?.trim() || `lr${nextRuleId++}`,
            enabled: item.enabled !== false,
            rule: { kind: 'preset', id: presetId },
            target: structuredClone(item.target),
          })
        } else {
          const cleanPattern = validateLandingDomain(item.rule.pattern)
          normalized.push({
            id: item.id?.trim() || `lr${nextRuleId++}`,
            enabled: item.enabled !== false,
            rule: { kind: 'domain', pattern: cleanPattern },
            target: structuredClone(item.target),
          })
        }
      }
      state.custom_nodes.next_rule_id = nextRuleId
      state.custom_nodes.rules_enabled = rulesEnabled
      state.custom_nodes.rules = normalized
      return done(60)
    },
    async useCustomProfile() {
      if (enabledCustomNodes().length === 0) {
        throw new Error('还没有启用的自建节点，请先导入或启用至少一个节点')
      }
      cancelActiveNodeTest()
      if (state.active_id !== CUSTOM_PROFILE_ID) disabledRules.clear()
      state.active_id = CUSTOM_PROFILE_ID
      return done(60)
    },
    async testCustomNode(id) {
      const cleanId = id.trim()
      const idx = state.custom_nodes.nodes.findIndex((item) => item.id === cleanId)
      if (idx < 0) throw new Error('未找到该自建节点')
      const node = state.custom_nodes.nodes[idx]!
      if (!state.kernel_running || !state.connected) {
        throw new Error('请先连接代理后再测速')
      }
      if (!node.enabled) {
        return {
          id: node.id,
          name: node.name,
          runtime_name: null,
          delay_ms: null,
          failed: true,
          error: '节点已停用，启用后才能测速',
        } satisfies CustomNodeDelayResult
      }
      const injected = state.active_id === CUSTOM_PROFILE_ID || state.custom_nodes.overlay_enabled
      if (!injected) {
        return {
          id: node.id,
          name: node.name,
          runtime_name: null,
          delay_ms: null,
          failed: true,
          error: '节点未注入当前运行配置，请检查叠加开关或前置节点配置',
        } satisfies CustomNodeDelayResult
      }
      await wait(120)
      const delayMs = 58 + ((idx * 37) % 190)
      delays.set(node.name, delayMs)
      return {
        id: node.id,
        name: node.name,
        runtime_name: node.name,
        delay_ms: delayMs,
        failed: false,
        error: null,
      } satisfies CustomNodeDelayResult
    },
    async testAllCustomNodes() {
      if (!state.kernel_running || !state.connected) {
        throw new Error('请先连接代理后再测速')
      }
      const enabled = enabledCustomNodes()
      if (enabled.length === 0) return []
      const injected = state.active_id === CUSTOM_PROFILE_ID || state.custom_nodes.overlay_enabled
      await wait(160)
      return enabled.map((node, index): CustomNodeDelayResult => {
        if (!injected) {
          return {
            id: node.id,
            name: node.name,
            runtime_name: null,
            delay_ms: null,
            failed: true,
            error: '节点未注入当前运行配置，请检查叠加开关或前置节点配置',
          }
        }
        const delayMs = 58 + ((index * 37) % 190)
        delays.set(node.name, delayMs)
        return {
          id: node.id,
          name: node.name,
          runtime_name: node.name,
          delay_ms: delayMs,
          failed: false,
          error: null,
        }
      })
    },
    async exportNodeShare(id) {
      const cleanId = id.trim()
      const node = state.custom_nodes.nodes.find((item) => item.id === cleanId)
      if (!node) throw new Error('未找到该自建节点')
      return serializeDemoCustomNodeShare(node)
    },

    async connect() {
      await wait(600)
      if (startKernel()) {
        setKillSwitchBlocking(false)
        if (state.platform === 'android') state.vpn = true
        else {
          state.system_proxy = true
          state.tun = state.tun_wanted
        }
      }
      return done(0)
    },
    async disconnect() {
      cancelActiveNodeTest()
      await wait(300)
      setKillSwitchBlocking(false)
      state.connected = false
      state.kernel_running = false
      state.system_proxy = false
      state.tun = false
      state.vpn = false
      state.running_engine = null
      state.engine_version = null
      state.engine_identity = null
      startedAt = null
      autoNow.clear()
      log('info', '内核已停止')
      return done(0)
    },
    async setSystemProxy(enabled) {
      if (enabled && !state.kernel_running && !startKernel()) return done()
      state.system_proxy = enabled
      return done()
    },
    async setTun(enabled) {
      state.tun_wanted = enabled
      if (enabled && !state.kernel_running && !startKernel()) return done()
      state.tun = enabled
      return done(400)
    },
    async setMode(mode) {
      if (wifiSettings.enabled && wifiCurrentSsid && wifiSettings.trusted_ssids.includes(wifiCurrentSsid)) {
        wifiOverridden = true
        emitWifiSceneChanged()
      }
      state.mode = mode
      log('info', `出站模式切换为 ${mode}`)
      return done()
    },
    async exclude(pkg) {
      if (!state.excluded.includes(pkg)) state.excluded.push(pkg)
      return done()
    },
    async setAppRules(mode, packages) {
      const clean = [...new Set(packages.map((item) => item.trim()).filter(Boolean))]
      state.app_mode = mode
      if (mode === 'include') state.included = clean
      else state.excluded = clean
      return done(200)
    },
    async listDesktopProcesses(): Promise<DesktopProcessList> {
      if (state.platform === 'android' || app.platform === 'ios') {
        return { supported: false, reason: 'platform', processes: [] }
      }
      if (state.packet_tunnel) {
        return { supported: false, reason: 'sandbox', processes: [] }
      }
      return {
        supported: true,
        reason: null,
        processes: [
          { name: 'Billow', path: '/Applications/Billow.app/Contents/MacOS/Billow', protected: true },
          { name: 'Code', path: '/Applications/Visual Studio Code.app/Contents/MacOS/Electron', protected: false },
          { name: 'Cursor', path: '/Applications/Cursor.app/Contents/MacOS/Cursor', protected: false },
          { name: 'Firefox', path: '/Applications/Firefox.app/Contents/MacOS/firefox', protected: false },
          { name: 'Google Chrome', path: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', protected: false },
          { name: 'Telegram', path: '/Applications/Telegram.app/Contents/MacOS/Telegram', protected: false },
          {
            name: 'node',
            path: '/usr/local/bin/node',
            protected: false,
            is_shared_runtime: true,
            active_instances: [
              {
                pid: 4821,
                name: 'node',
                path: '/usr/local/bin/node',
                cmdline_sanitized: 'node /Users/dev/mcp/server.js --api-key ***',
                cwd: '/Users/dev/projects/claude-workspace',
                msix_package_family: null,
                protected: false,
              },
            ],
          },
          { name: 'curl', path: '/usr/bin/curl', protected: false },
          { name: 'mihomo', path: '/usr/local/bin/mihomo', protected: true },
        ],
      }
    },
    async listDesktopInstalledApps(forceRefresh = false): Promise<DesktopInstalledAppList> {
      if (state.platform === 'android' || app.platform === 'ios') {
        return { supported: false, reason: 'platform', cached: false, apps: [] }
      }
      if (state.packet_tunnel) {
        return { supported: false, reason: 'sandbox', cached: false, apps: [] }
      }
      const wasCached = installedAppsCached && !forceRefresh
      installedAppsCached = true
      const apps: DesktopInstalledApp[] = [
        {
          name: 'Billow',
          process_name: 'Billow',
          path: '/Applications/Billow.app/Contents/MacOS/Billow',
          app_id: 'com.billow.app',
          icon: null,
          protected: true,
        },
        {
          name: 'Firefox',
          process_name: 'firefox',
          path: '/Applications/Firefox.app/Contents/MacOS/firefox',
          app_id: 'org.mozilla.firefox',
          icon: null,
          protected: false,
        },
        {
          name: 'Google Chrome',
          process_name: 'Google Chrome',
          path: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
          app_id: 'com.google.Chrome',
          icon: null,
          protected: false,
        },
        {
          name: 'Telegram',
          process_name: 'Telegram',
          path: '/Applications/Telegram.app/Contents/MacOS/Telegram',
          app_id: 'ru.keepcoder.Telegram',
          icon: null,
          protected: false,
        },
        {
          name: 'Visual Studio Code',
          process_name: 'Electron',
          path: '/Applications/Visual Studio Code.app/Contents/MacOS/Electron',
          app_id: 'com.microsoft.VSCode',
          icon: null,
          protected: false,
        },
      ]
      return { supported: true, reason: null, cached: wasCached, apps }
    },
    async readSystemClipboard(): Promise<string> {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.readText) {
        try {
          return await navigator.clipboard.readText()
        } catch {
          return ''
        }
      }
      return ''
    },
    async setDesktopAppSplit(split: DesktopAppSplit) {
      if (state.platform === 'android' || app.platform === 'ios' || state.packet_tunnel) {
        throw new Error('当前运行模式不支持桌面分应用 / 分进程分流')
      }
      for (const raw of split.processes) {
        if (/[,()\r\n]/.test(raw)) {
          throw new Error(`进程名称或路径「${raw}」不能包含逗号或括号`)
        }
      }
      const protectedSet = new Set(['billow', 'billow-kernel', 'billow-rust', 'mihomo', 'clash'])
      const cleaned = normalizeDesktopAppSplit(split)
      cleaned.processes = cleaned.processes.filter((p) => !protectedSet.has(p.toLowerCase().replace(/\.exe$/, '')))
      state.settings = { ...state.settings, desktop_app_split: cleaned }
      markSyncDirty()
      return done(120)
    },
    async nodeDetail(rawName: string): Promise<NodeDetailView> {
      const lookup = options.latin ? delatinName(rawName) : rawName
      const custom = state.custom_nodes.nodes.find((n) => n.name === lookup || n.name === rawName)
      if (custom) {
        const share = serializeDemoCustomNodeShare(custom)
        const parsed = parseSimpleYamlMap(custom.raw_yaml) ?? {}
        const fields = Object.entries(parsed).map(([key, value]) => {
          const isAuthKey = /^auth[-_]key$/i.test(key)
          return {
            key,
            value: isAuthKey && value ? '••••' : value,
            sensitive: /^(password|uuid|token|auth|auth[-_]key|auth-str|private-key)$/i.test(key),
          }
        })
        return {
          name: custom.name,
          protocol: custom.protocol,
          source: 'profile',
          provider: null,
          server: parsed.server ?? null,
          port: parsed.port ? Number(parsed.port) : null,
          transport: parsed.network ?? (custom.protocol.toLowerCase() === 'tailscale' ? null : 'tcp'),
          tls: parsed.tls ? parsed.tls === 'true' : null,
          sni: parsed.servername ?? parsed.sni ?? null,
          udp: parsed.udp ? parsed.udp === 'true' : null,
          dialer_proxy: resolveCustomDialer(custom, null),
          tags: DEMO_TAGS[custom.protocol] ?? [],
          insecure: parsed['skip-cert-verify'] === 'true' ? ['cert_unverified'] : [],
          fields,
          share_uri: share.uri,
          share_unsupported_reason: share.reason,
          has_sensitive_fields: fields.some((f) => f.sensitive),
          stripped_keys: [],
          raw_yaml: share.yaml,
        }
      }
      const proto = types.get(lookup) ?? types.get(rawName)
      if (!proto) throw new Error(`未找到节点「${rawName}」`)
      const host = `${proto}.edge.example.com`
      const port = 443
      const tags = DEMO_TAGS[proto] ?? []
      const secretKey = proto === 'vless' || proto === 'vmess' || proto === 'tuic' ? 'uuid' : 'password'
      const secretVal = secretKey === 'uuid' ? '11111111-2222-3333-4444-555555555555' : 'demo-secret-pass'
      const rawYaml = [
        `name: ${yamlScalar(rawName)}`,
        `type: ${proto}`,
        `server: ${host}`,
        `port: ${port}`,
        `${secretKey}: ${secretVal}`,
        'tls: true',
        `servername: ${host}`,
        'udp: true',
      ].join('\n')
      const share = serializeDemoCustomNodeShare({
        id: 'demo',
        name: rawName,
        enabled: true,
        note: '',
        protocol: proto,
        raw_yaml: rawYaml,
        dialer: { kind: 'direct' },
      })
      return {
        name: rawName,
        protocol: proto,
        source: 'profile',
        provider: null,
        server: host,
        port,
        transport: tags.includes('WS') ? 'ws' : tags.includes('gRPC') ? 'grpc' : 'tcp',
        tls: proto !== 'ss',
        sni: proto !== 'ss' ? host : null,
        udp: true,
        dialer_proxy: lookup === DEMO_LONG_NAMES[2] ? '香港 01' : null,
        tags,
        insecure: proto === 'vmess' ? ['plaintext'] : [],
        fields: [
          { key: 'type', value: proto, sensitive: false },
          { key: 'server', value: host, sensitive: false },
          { key: 'port', value: String(port), sensitive: false },
          { key: secretKey, value: secretVal, sensitive: true },
          { key: 'tls', value: proto !== 'ss' ? 'true' : 'false', sensitive: false },
          { key: 'udp', value: 'true', sensitive: false },
        ],
        share_uri: share.uri,
        share_unsupported_reason: share.reason,
        has_sensitive_fields: true,
        stripped_keys: [],
        raw_yaml: rawYaml,
      }
    },
    async include(pkg) {
      state.excluded = state.excluded.filter((item) => item !== pkg)
      return done()
    },

    async selectNode(group, node) {
      if (options.latin) {
        group = delatinName(group)
        node = delatinName(node)
      }
      const def = groupsDef().find((item) => item.name === group)
      if (def && def.type !== 'select') {
        if (!pinnable(def.type)) state.nodes_error = '不能改选'
        else if (!state.kernel_running) state.nodes_error = '内核没有运行'
        else {
          state.nodes_error = null
          const changed = autoNow.get(group) !== node
          fixed.set(group, node)
          autoNow.set(group, node)
          if (changed && state.settings.close_connections_on_switch) {
            connections = connections.filter((row) => !row.chains.includes(group) || row.chains.includes(node))
          }
        }
        return done(60)
      }
      const changed = selections.get(group) !== node
      state.nodes_error = null
      selections.set(group, node)
      if (changed && state.settings.close_connections_on_switch) {
        connections = connections.filter((row) => !row.chains.includes(group) || row.chains.includes(node))
      }
      return done(60)
    },
    async unfixGroup(group) {
      if (options.latin) group = delatinName(group)
      const def = groupsDef().find((item) => item.name === group)
      if (!def || !pinnable(def.type)) state.nodes_error = '不能改选'
      else if (!state.kernel_running) state.nodes_error = '内核没有运行'
      else {
        state.nodes_error = null
        fixed.delete(group)
        // The group picks again: the fastest tested member, else its default choice.
        const tested = def.proxies.filter((name) => typeof delays.get(name) === 'number')
        const fastest = tested.sort((a, b) => (delays.get(a) as number) - (delays.get(b) as number))[0]
        autoNow.set(group, (def.type === 'url-test' ? fastest ?? def.proxies[1] : undefined) ?? def.proxies[0] ?? '')
      }
      return done(60)
    },
    async testGroup(group) {
      if (options.latin) group = delatinName(group)
      const def = catalogGroupsDef().find((item) => item.name === group)
      if (!state.kernel_running) state.nodes_error = '内核没有运行'
      else {
        state.nodes_error = null
        await simulateTestAll(def?.proxies ?? [], 25)
      }
      return done(0)
    },
    async testAll() {
      if (!state.kernel_running) {
        state.nodes_error = '内核没有运行'
        return done(0)
      }
      state.nodes_error = null
      await simulateTestAll()
      return done(0)
    },
    async tailscaleLogin(node, check) {
      const clean = node.trim()
      const found = findDemoTailscaleRuntimeNode(clean)
      const origin = demoTailscaleOrigin(found?.customNode ?? null)
      if (check) {
        if (clean) {
          tailscaleStates.set(clean, { phase: 'online', loggedOut: false, origin })
        }
        return { status: 'authorized' }
      }
      if (clean) {
        tailscaleStates.set(clean, { phase: 'pending_auth', loggedOut: false, origin })
      }
      return { status: 'pending', origin }
    },
    async tailscaleStatus(node) {
      if (!state.kernel_running || (state.running_engine ?? state.engine) !== 'rust') {
        throw new Error('kernel_unavailable')
      }
      return structuredClone(buildDemoTailscaleStatus(node))
    },
    async tailscalePing(node, target): Promise<TailscalePingResult> {
      if (!state.kernel_running || (state.running_engine ?? state.engine) !== 'rust') {
        throw new Error('kernel_unavailable')
      }
      const cleanTarget = target.trim()
      if (!cleanTarget || cleanTarget.length > 255 || /[\x00-\x1f\x7f]/.test(cleanTarget)) {
        throw new Error('invalid_target')
      }
      const status = buildDemoTailscaleStatus(node)
      if (status.phase !== 'online') {
        return {
          ok: false,
          target: cleanTarget,
          resolved_ip: null,
          path: 'idle',
          latency_ms: null,
          error: 'not_connected',
        }
      }
      const lower = cleanTarget.replace(/\.$/, '').toLowerCase()
      const peer = status.peers.find(
        (item) =>
          item.name.toLowerCase() === lower ||
          item.dns_name.replace(/\.$/, '').toLowerCase() === lower ||
          item.ips.some((ip) => ip.toLowerCase() === lower),
      )
      if (!peer) {
        return {
          ok: false,
          target: cleanTarget,
          resolved_ip: null,
          path: 'idle',
          latency_ms: null,
          error: 'peer_not_found',
        }
      }
      if (!peer.online) {
        return {
          ok: false,
          target: cleanTarget,
          resolved_ip: peer.ips[0] ?? null,
          path: 'idle',
          latency_ms: null,
          error: 'peer_offline',
        }
      }
      return {
        ok: true,
        target: cleanTarget,
        resolved_ip: peer.ips[0] ?? null,
        path: peer.path === 'idle' ? 'derp' : peer.path,
        latency_ms: peer.rtt_ms ?? 36,
        error: null,
      }
    },
    async tailscaleLogout(node): Promise<TailscaleLogoutResult> {
      if (!state.kernel_running || (state.running_engine ?? state.engine) !== 'rust') {
        throw new Error('kernel_unavailable')
      }
      const found = findDemoTailscaleRuntimeNode(node)
      if (!found) throw new Error('node_unavailable')
      tailscaleStates.set(found.runtimeName, {
        phase: 'unregistered',
        loggedOut: true,
        origin: demoTailscaleOrigin(found.customNode),
      })
      return { status: 'logged_out' }
    },
    async testNode(node) {
      if (options.latin) node = delatinName(node)
      if (!state.kernel_running) state.nodes_error = '内核没有运行'
      else await probe([node])
      return done(0)
    },
    async testFailedNodes(group) {
      if (!state.kernel_running) {
        state.nodes_error = '内核没有运行'
        return done(0)
      }
      const groupName = group ? (options.latin ? delatinName(group) : group) : null
      const defs = catalogGroupsDef()
      const groupNames = new Set(defs.map((item) => item.name))
      const candidates = groupName
        ? (defs.find((item) => item.name === groupName)?.proxies ?? [])
        : defs.flatMap((item) => item.proxies)
      const failedMembers = [...new Set(candidates)].filter(
        (name) => !groupNames.has(name) && delays.get(name) === null,
      )
      state.nodes_error = null
      if (failedMembers.length > 0) {
        await simulateTestAll(failedMembers, 25)
      }
      return done(0)
    },
    async cancelNodeTest() {
      return cancelActiveNodeTest()
    },
    async onNodeTest(handler) {
      nodeTestListeners.add(handler)
      return () => nodeTestListeners.delete(handler)
    },

    async closeConnection(id) {
      connections = id ? connections.filter((row) => row.id !== id) : []
      return done(60)
    },
    async closeConnections(ids) {
      if (!state.kernel_running) {
        state.notice = '内核没有运行'
        return done(0)
      }
      const targets = ids ? new Set(ids) : null
      connections = targets ? connections.filter((row) => !targets.has(row.id)) : []
      state.notice = null
      return done(60)
    },
    async exportConnections(filename) {
      const clean = filename.trim()
      if (
        !clean.startsWith('billow-connections-') ||
        (!clean.endsWith('.csv') && !clean.endsWith('.json')) ||
        clean.includes('..') ||
        clean.includes('/') ||
        clean.includes('\\')
      ) {
        throw new Error('导出连接失败')
      }
      return null
    },
    async dnsQuery(name, qtype) {
      const result: DnsQueryResult = { name: name.trim(), qtype, status: null, answers: [], elapsed_ms: 0, error: null }
      if (!isValidDnsName(name)) return { ...result, error: '域名格式无效' }
      if (!DNS_QUERY_TYPES.includes(qtype)) return { ...result, error: '不支持的记录类型' }
      await wait(80)
      if (!state.kernel_running) return { ...result, error: '内核没有运行' }
      if (diagnosticsFail) return { ...result, elapsed_ms: 5000, error: 'DNS 查询失败（请求超时）' }
      const host = name.trim().replace(/\.$/, '').toLowerCase()
      if (host.endsWith('.invalid')) return { ...result, name: host, status: 3, elapsed_ms: 31, error: '没有找到记录（NXDOMAIN）' }
      const answers = DEMO_DNS_ANSWERS[qtype] ?? []
      return {
        ...result,
        name: host,
        status: 0,
        answers: answers.map((answer) => ({ ...answer })),
        elapsed_ms: 24,
        error: answers.length ? null : `没有找到 ${qtype} 记录`,
      }
    },
    async dnsCompareQuery(name, qtype, directServer): Promise<DnsCompareResult> {
      const cleanName = name.trim().replace(/\.$/, '').toLowerCase()
      if (!isValidDnsName(cleanName)) {
        const err: DnsQueryResult = { name: cleanName, qtype, status: null, answers: [], elapsed_ms: 0, error: '域名格式无效' }
        return { name: cleanName, qtype, direct: err, proxy: err, direct_server: directServer?.trim() || '223.5.5.5:53', differs: false, fake_ip_detected: false }
      }
      await wait(90)
      const serverLabel = directServer?.trim() || '223.5.5.5:53'
      if (diagnosticsFail) {
        const failed: DnsQueryResult = { name: cleanName, qtype, status: null, answers: [], elapsed_ms: 5000, error: 'DNS 查询失败（请求超时）' }
        return { name: cleanName, qtype, direct: failed, proxy: failed, direct_server: serverLabel, differs: false, fake_ip_detected: false }
      }
      const baseAnswers = (DEMO_DNS_ANSWERS[qtype] ?? []).map((a) => ({ ...a }))
      const direct: DnsQueryResult = cleanName.endsWith('.invalid')
        ? { name: cleanName, qtype, status: 3, answers: [], elapsed_ms: 19, error: '没有找到记录（NXDOMAIN）' }
        : { name: cleanName, qtype, status: 0, answers: baseAnswers, elapsed_ms: 18, error: baseAnswers.length ? null : `没有找到 ${qtype} 记录` }
      const fakeIp = state.kernel_running && qtype === 'A' && (cleanName.endsWith('.fakeip.test') || (state.settings.dns_override && state.settings.dns.enhanced_mode === 'fake-ip'))
      const proxy: DnsQueryResult = !state.kernel_running
        ? { name: cleanName, qtype, status: null, answers: [], elapsed_ms: 0, error: '内核没有运行' }
        : cleanName.endsWith('.invalid')
          ? { name: cleanName, qtype, status: 3, answers: [], elapsed_ms: 29, error: '没有找到记录（NXDOMAIN）' }
          : {
              name: cleanName,
              qtype,
              status: 0,
              answers: fakeIp ? [{ type: 'A', value: '198.18.0.10', ttl: 1 }] : baseAnswers.map((a) => ({ ...a })),
              elapsed_ms: 26,
              error: baseAnswers.length || fakeIp ? null : `没有找到 ${qtype} 记录`,
            }
      const directVals = direct.answers.map((a) => a.value).sort().join(',')
      const proxyVals = proxy.answers.map((a) => a.value).sort().join(',')
      return {
        name: cleanName,
        qtype,
        direct,
        proxy,
        direct_server: serverLabel,
        differs: directVals !== proxyVals || Boolean(direct.error) !== Boolean(proxy.error),
        fake_ip_detected: fakeIp,
      }
    },
    async rules() {
      await wait(200)
      const result = rulesSnapshot()
      return options.latin ? latinize(result) : result
    },
    async setRuleDisabled(key, disabled) {
      await wait(120)
      if (!state.kernel_running) throw new Error('内核没有运行')
      if (!ruleKeyList.includes(key)) throw new Error('没有这条规则')
      if (disabled) disabledRules.add(key)
      else disabledRules.delete(key)
      const result = rulesSnapshot()
      return options.latin ? latinize(result) : result
    },
    async restoreAllDisabledRules() {
      await wait(120)
      if (!state.kernel_running) throw new Error('内核没有运行')
      disabledRules.clear()
      const result = rulesSnapshot()
      return options.latin ? latinize(result) : result
    },
    async matchRule(input) {
      await wait(80)
      if (!state.kernel_running) throw new Error('内核没有运行')
      const result = evaluateDemoRuleMatch(rules, disabledRules, providerRows, input)
      return options.latin ? latinize(result) : result
    },
    async groupUsage(group) {
      if (options.latin) group = delatinName(group)
      if (!state.kernel_running || state.mode !== 'rule') return 'unknown'
      const groups = new Map(catalog().map((item) => [item.name, item]))
      if (!groups.has(group)) return 'unknown'
      const pending = runningRules().map((rule) => rule.proxy)
      const seen = new Set<string>()
      for (let name = pending.pop(); name !== undefined; name = pending.pop()) {
        if (name === group) return 'used'
        const item = groups.get(name)
        if (!item || seen.has(name)) continue
        seen.add(name)
        pending.push(...(item.group_type === 'select' ? [item.now] : item.nodes.map((node) => node.name)))
      }
      return 'unused'
    },
    async matchCustomRule(hit) {
      const policy = options.latin && hit.policy ? delatinName(hit.policy) : hit.policy
      const kind = (text: string) => text.replace(/[^a-z0-9]/gi, '').toLowerCase().replace(/^ipcidr6$/, 'ipcidr')
      const found = runningRules().find(
        (rule) => kind(rule.kind) === kind(hit.rule) && rule.payload.toLowerCase() === hit.rule_payload.toLowerCase(),
      )
      return found && (!policy || found.proxy === policy) ? found.id : null
    },
    async providers() {
      await wait(200)
      if (!state.kernel_running) return { providers: [], error: '内核没有运行' }
      const result = { providers: providerRows.map((row) => ({ ...row })), error: null }
      return options.latin ? latinize(result) : result
    },
    async providerAction(kind, name, action) {
      await wait(900)
      if (options.latin) name = delatinName(name)
      const row = providerRows.find((item) => item.kind === kind && item.name === name)
      if (row && action === 'update') row.updated_at = new Date().toISOString()
      log('info', `${action === 'update' ? '更新' : '健康检查'} ${name} 完成`)
    },
    async upgradeGeo(keys, jsdelivrOnce, progress) {
      const sizes = { geoip: 11_534_336, geosite: 5_976_883, mmdb: 9_123_456, asn: 8_421_376 }
      const settings = state.settings
      const results: GeoUpdate[] = []
      const targets = [...new Set(keys)]
      for (const key of targets) {
        await wait(400 / targets.length)
        const origin = jsdelivrOnce ? 'jsdelivr' : geoOrigin(settings, key)
        geoStore[key] = { exists: true, size: sizes[key], modified_ms: Date.now() }
        const update: GeoUpdate = {
          file: demoGeoFiles().find((row) => row.key === key)!,
          mirror: origin && origin !== 'custom' ? origin : null,
          error: null,
        }
        results.push(update)
        progress(update)
      }
      log('info', 'GEO 数据库已更新')
      return { files: demoGeoFiles(), results, activation_failed: false }
    },
    async openUwpTool() {
      await wait(60)
      log('info', '已打开 UWP 回环豁免工具')
    },
    async listUwpApps() {
      await wait(80)
      return demoUwpApps.map((item) => ({ ...item }))
    },
    async saveUwpExemptions(familyNames) {
      await wait(120)
      const desired = new Set(familyNames.map((n) => n.toLowerCase()))
      for (const app of demoUwpApps) {
        app.exempted = desired.has(app.family_name.toLowerCase())
      }
      demoUwpApps.sort((a, b) => Number(b.exempted) - Number(a.exempted) || a.display_name.localeCompare(b.display_name))
      log('info', `已保存 UWP 回环豁免：${demoUwpApps.filter((a) => a.exempted).length} 个应用`)
      return demoUwpApps.map((item) => ({ ...item }))
    },
    async linuxTunStatus() {
      return currentLinuxTunStatus()
    },
    async authorizeLinuxTun() {
      if (app.platform !== 'linux') {
        throw new Error('当前平台不需要 Linux TUN 权限授权')
      }
      if (!linuxPkexecAvailable) {
        throw new Error('未找到 pkexec，请复制下方命令在终端中执行授权')
      }
      await wait(120)
      linuxTunReady = true
      log('info', 'TUN 权限授权成功')
      return currentLinuxTunStatus()
    },
    async providerDetail(kind, name, query) {
      await wait(200)
      if (options.latin) name = delatinName(name)
      const row = providerRows.find((item) => item.kind === kind && item.name === name)
      if (!row) throw new Error('没有这个资源')
      if (kind === 'proxy') {
        const proxies = names.slice(0, row.count).map((node, index) => ({
          name: node,
          node_type: types.get(node) ?? 'ss',
          tags: DEMO_TAGS[types.get(node) ?? ''] ?? [],
          delay_ms: state.kernel_running && index % 7 !== 3 ? 60 + index * 23 : null,
          alive: state.kernel_running ? index % 7 !== 3 : null,
        }))
        const result = { kind, name, proxies, rules: [], total: proxies.length, notice: null, source: null }
        return options.latin ? latinize(result) : result
      }
      // Mirrors the backend: MRS decodes to domains, previews stop at 5000 rows, a query searches all.
      const all = row.vehicle === 'Inline'
        ? ['DOMAIN-SUFFIX,local', 'DOMAIN-SUFFIX,lan', 'IP-CIDR,10.0.0.0/8', 'IP-CIDR,172.16.0.0/12', 'IP-CIDR,192.168.0.0/16', 'IP-CIDR,127.0.0.0/8']
        : row.format === 'MrsRule'
          ? Array.from({ length: row.count }, (_, index) => `${index % 3 ? '+.' : ''}site${String(index).padStart(6, '0')}.cn`)
          : Array.from({ length: row.count }, (_, index) => `91.108.${4 + index}.0/22`)
      const needle = (query ?? '').trim().toLowerCase()
      const matched = needle ? all.filter((rule) => rule.toLowerCase().includes(needle)) : all
      const limit = 5000
      const notice = matched.length <= limit ? null
        : needle ? `匹配 ${matched.length} 条，只列出前 ${limit} 条`
        : `共 ${matched.length} 条，只列出前 ${limit} 条；搜索会查找全部规则`
      const source = row.vehicle === 'Inline' ? 'inline' : row.format === 'MrsRule' ? 'https://example.com/cn.mrs' : 'https://example.com/telegram.yaml'
      const result = { kind, name, proxies: [], rules: matched.slice(0, limit), total: matched.length, notice, source }
      return options.latin ? latinize(result) : result
    },
    async geoFiles() {
      return demoGeoFiles()
    },
    async flushCache(which, profileId) {
      if (which === 'smart') {
        if (!state.kernel_running) throw new Error('内核没有运行')
        if (state.running_engine !== 'rust') throw new Error('当前内核不支持清除 Smart 历史')
        if (!profileId || profileId !== state.active_id) throw new Error('当前配置已变更，请重新打开代理组')
        smartHistory.delete(profileId)
        state.notice = null
        return done(100)
      }
      log('info', which === 'fakeip' ? 'FakeIP 缓存已清除' : 'DNS 缓存已清除')
      return done(100)
    },
    async restartKernel() {
      if (!state.kernel_running || !(state.system_proxy || state.tun || state.vpn)) throw new Error('请先连接，再重启内核')
      cancelActiveNodeTest()
      await wait(600)
      // Billow respawns the process: uptime restarts, takeover and mode stay as they were.
      startedAt = Date.now()
      log('info', '内核已重启')
      return done(0)
    },
    async gcKernel() {
      const level = state.settings.log_level ?? 'info'
      if (!state.kernel_running) throw new Error('内核没有运行')
      if (level !== 'debug') throw new Error('内存没有回收：日志级别为 debug 时才可用，请稍后重试')
      await wait(80)
      kernelLog('debug', '已手动触发内存回收')
    },
    async clearLogs() {
      state.logs = []
      return done(0)
    },
    async setRuntimeLogLevel(level) {
      const normalized = level.trim().toLowerCase() as RuntimeLogLevel
      if (!(RUNTIME_LOG_LEVELS as readonly string[]).includes(normalized)) {
        throw new Error('不支持的日志级别')
      }
      state.settings.log_level = normalized
      const applied_live = Boolean(state.kernel_running)
      if (applied_live) kernelLog('info', `内核日志级别已切换为 ${normalized}`)
      const snap = await done(60)
      return { level: normalized, applied_live, snapshot: snap }
    },
    async exportLogs() {
      await wait(80)
      const stamp = new Date().toISOString().replace(/[-:]/g, '').replace('T', '-').slice(0, 15)
      const directory =
        state.platform === 'android'
          ? '/storage/emulated/0/Android/data/app.billow/files/Documents'
          : 'C:\\Users\\demo\\Downloads'
      return `${directory}/billow-logs-${stamp}.log`
    },
    async clearNotice() {
      state.notice = null
      return done(0)
    },
    async exportBackup(passphrase) {
      if (passphrase !== undefined && passphrase !== null && passphrase === '') {
        throw new Error(EMPTY_PASSPHRASE)
      }
      await wait(120)
      // Exercise encryption validation so demo catches empty/invalid states identically.
      backupText(passphrase)
      const directory =
        state.platform === 'android'
          ? '/storage/emulated/0/Android/data/app.billow/files/Documents'
          : 'C:\\Users\\demo\\Downloads'
      return `${directory}/billow-backup-${backupStamp()}.json`
    },
    async inspectBackupText(text, passphrase) {
      await wait(60)
      return describeBackup('local', text, passphrase)
    },
    async diffBackupText(text, passphrase) {
      await wait(60)
      const { profiles } = readBackup(text, passphrase)
      return computeDemoBackupDiff(profiles)
    },
    async restoreBackup(text, passphrase, categories, profileConflict) {
      await wait(150)
      const { profiles, shell } = readBackup(text, passphrase)
      applyBackup(profiles, shell, categories ?? null, profileConflict ?? 'overwrite')
      log('info', `已从备份恢复 ${state.profiles.length} 份配置`)
      return done(0)
    },
    async webdavSettings() {
      return { ...webdav, folder: webdavFolder(webdav.url), available: webdavVerified }
    },
    async clearWebdav() {
      webdav = { url: '', username: '', password: '' }
      webdavVerified = false
      return { ...webdav, folder: null, available: false }
    },
    async setWebdav(url, username, password) {
      const changed = webdav.url !== url || webdav.username !== username || webdav.password !== password
      webdav = { url, username, password }
      // Saving the same account again keeps a successful test; a change drops it.
      if (changed) webdavVerified = false
      return { ...webdav, folder: webdavFolder(url), available: webdavVerified }
    },
    async testWebdav() {
      await wait(150)
      if (!webdav.url.trim()) return { available: false, error: '请填写 WebDAV 服务器地址' }
      if (!/^https?:\/\//i.test(webdav.url.trim())) {
        return { available: false, error: 'WebDAV 地址需要以 http:// 或 https:// 开头' }
      }
      if (webdav.password === 'bad') {
        webdavVerified = false
        return { available: false, error: 'WebDAV 认证失败（401）' }
      }
      webdavVerified = true
      return { available: true, error: null }
    },
    async uploadBackup(passphrase) {
      if (!webdavVerified) throw new Error('请先测试连接，WebDAV 还不可用')
      if (passphrase !== undefined && passphrase !== null && passphrase === '') {
        throw new Error(EMPTY_PASSPHRASE)
      }
      await wait(200)
      const encrypted = typeof passphrase === 'string' && passphrase.length > 0
      const text = backupText(passphrase)
      const name = encrypted
        ? `billow-backup-enc-demo-${backupStamp()}.json`
        : `billow-backup-demo-${backupStamp()}.json`
      remoteBackups = [
        { name, device: 'demo', modified: new Date().toUTCString(), size: text.length, encrypted, text },
        ...remoteBackups,
      ]
      return name
    },
    async listRemoteBackups() {
      await wait(120)
      return remoteBackups.map((item) => ({
        name: item.name,
        device: item.device,
        modified: item.modified,
        size: item.size,
        encrypted: item.encrypted,
      }))
    },
    async restoreRemoteBackup(name, passphrase, categories, profileConflict) {
      await wait(150)
      const item = remoteBackups.find((entry) => entry.name === name)
      if (!item) throw new Error('云端没有这份备份，请刷新列表')
      const { profiles, shell } = readBackup(item.text, passphrase)
      applyBackup(profiles, shell, categories ?? null, profileConflict ?? 'overwrite')
      log('info', `已从云端备份恢复 ${state.profiles.length} 份配置`)
      return done(0)
    },
    async inspectRemoteBackup(name, passphrase) {
      await wait(120)
      const item = remoteBackups.find((entry) => entry.name === name)
      if (!item) throw new Error('云端没有这份备份，请刷新列表')
      return describeBackup(name, item.text, passphrase)
    },
    async diffRemoteBackup(name, passphrase) {
      await wait(120)
      const item = remoteBackups.find((entry) => entry.name === name)
      if (!item) throw new Error('云端没有这份备份，请刷新列表')
      const { profiles } = readBackup(item.text, passphrase)
      return computeDemoBackupDiff(profiles)
    },
    async deleteRemoteBackup(name) {
      await wait(120)
      remoteBackups = remoteBackups.filter((entry) => entry.name !== name)
    },
    async deleteAllRemoteBackups() {
      await wait(150)
      if (!/^https?:\/\//i.test(webdav.url.trim())) throw new Error('请填写 WebDAV 服务器地址')
      const count = remoteBackups.length
      remoteBackups = []
      return count
    },
    async webdavSyncStatus() {
      return currentSyncStatus()
    },
    async setWebdavSyncSettings(enabled, intervalMins, maxRemote, encrypted) {
      if (enabled && encrypted && !secretStoreAvailable) {
        throw new Error('当前系统没有可用的安全凭据库，无法保存加密同步口令')
      }
      syncEnabled = Boolean(enabled)
      syncIntervalMins = [5, 15, 30, 60].includes(intervalMins) ? intervalMins : 15
      syncMaxRemote = Math.min(30, Math.max(3, Math.floor(maxRemote || 10)))
      syncEncrypted = Boolean(encrypted)
      const status = currentSyncStatus()
      emitSyncStateChanged()
      return status
    },
    async setWebdavSyncPassphrase(passphrase) {
      if (!secretStoreAvailable) {
        throw new Error('当前系统没有可用的安全凭据库，无法保存加密同步口令')
      }
      syncPassphrase = passphrase.length > 0 ? passphrase : null
      const status = currentSyncStatus()
      emitSyncStateChanged()
      return status
    },
    async clearWebdavSyncPassphrase() {
      syncPassphrase = null
      const status = currentSyncStatus()
      emitSyncStateChanged()
      return status
    },
    async triggerWebdavSync(passphrase) {
      await wait(120)
      if (!/^https?:\/\//i.test(webdav.url.trim())) {
        syncPhase = 'error'
        syncLastError = '请先配置并测试 WebDAV 连接'
        emitSyncStateChanged()
        throw new Error(syncLastError)
      }
      if (syncConflict) {
        syncPhase = 'conflict'
        const status = currentSyncStatus()
        emitSyncStateChanged()
        return status
      }
      const effectivePass = passphrase || syncPassphrase
      if (syncEncrypted && !effectivePass) {
        syncPhase = 'error'
        syncLastError = '已开启加密自动同步，请先设置加密同步口令'
        emitSyncStateChanged()
        throw new Error(syncLastError)
      }
      syncLastSyncedRev += 1
      syncLastSyncedMs = Date.now()
      syncPhase = 'synced'
      syncLastError = null
      syncLocalDirty = false
      const status = currentSyncStatus()
      emitSyncStateChanged()
      return status
    },
    async resolveWebdavSyncConflict(resolution: SyncConflictResolution, passphrase) {
      await wait(120)
      if (!syncConflict) {
        return currentSyncStatus()
      }
      const takesRemote =
        resolution === 'use_remote' ||
        (typeof resolution === 'object' &&
          'merge_by_category' in resolution &&
          Object.values(resolution.merge_by_category.categories ?? {}).includes('remote'))
      if (takesRemote) {
        if (syncConflict.remote_encrypted && !(passphrase || syncPassphrase)) {
          throw new Error(PASSPHRASE_REQUIRED)
        }
        captureWorkspaceSnapshot('auto_sync_pull')
      }
      syncLastSyncedRev = Math.max(
        syncLastSyncedRev + 1,
        syncConflict.remote_rev + (resolution === 'use_remote' ? 0 : 1),
      )
      syncLastSyncedMs = Date.now()
      syncConflict = null
      syncPhase = 'synced'
      syncLastError = null
      syncLocalDirty = false
      const status = currentSyncStatus()
      emitSyncStateChanged()
      return status
    },
    async saveSettings(settings) {
      const refused = demoSettingsError(settings, settings.mixed_port || state.config_values.mixed_port || 7890)
      if (refused) {
        state.input_error = refused
        return done(120)
      }
      state.input_error = null
      // The Kill Switch only changes through `set_kill_switch`, as on the host (R5).
      const cleanConcurrency =
        typeof settings.test_concurrency === 'number' && settings.test_concurrency > 0
          ? Math.min(32, Math.max(1, Math.trunc(settings.test_concurrency)))
          : 0
      const cleanGroupUrls: Record<string, string> = {}
      if (settings.group_test_urls && typeof settings.group_test_urls === 'object') {
        for (const [group, rawUrl] of Object.entries(settings.group_test_urls)) {
          const trimmed = typeof rawUrl === 'string' ? rawUrl.trim() : ''
          if (group.trim() && trimmed && parseHttpUrl(trimmed)) {
            cleanGroupUrls[group] = trimmed
          }
        }
      }
      state.settings = JSON.parse(JSON.stringify({
        ...emptyKernelSettings(),
        ...settings,
        test_mode: normalizeNodeTestMode(settings.test_mode),
        test_concurrency: cleanConcurrency,
        group_test_urls: cleanGroupUrls,
        tailscale_routing: normalizeTailscaleRouting(settings.tailscale_routing),
        kill_switch: Boolean(state.settings.kill_switch),
        kill_switch_allow_lan: Boolean(state.settings.kill_switch_allow_lan),
      }))
      markSyncDirty()
      return done(300)
    },
    async syncTray() {},

    async onChange(handler) {
      listeners.add(handler)
      return () => listeners.delete(handler)
    },
    async onWifiSceneChanged(handler) {
      wifiListeners.add(handler)
      return () => wifiListeners.delete(handler)
    },
    async onSyncStateChanged(handler) {
      syncListeners.add(handler)
      return () => syncListeners.delete(handler)
    },
    async onShellChanged(handler) {
      shellListeners.add(handler)
      return () => shellListeners.delete(handler)
    },

    // --- R3: Per-Application Fine-Grained Routing & Split-Lanes ---
    async getAppRouting(): Promise<AppRoutingView> {
      const cfg = normalizeAppRoutingConfig(state.settings.app_routing ?? defaultAppRoutingConfig())
      return {
        config: JSON.parse(JSON.stringify(cfg)),
        presets: DEFAULT_SPLIT_LANE_PRESETS,
        degradations: buildDemoAppRuleDegradations(cfg),
        engine: state.engine,
      }
    },
    async setAppRouting(config: AppRoutingConfig) {
      const normalized = normalizeAppRoutingConfig(config)
      state.settings = {
        ...state.settings,
        app_routing: JSON.parse(JSON.stringify(normalized)),
      }
      syncDemoInboundSummaries()
      markSyncDirty()
      return done(180)
    },
    async resolveAppFile(path: string): Promise<ResolvedAppTarget> {
      const clean = path.trim()
      if (!clean) throw new Error('文件路径不能为空')
      const lower = clean.toLowerCase()
      const base = clean.split(/[\\/]/).pop() || clean
      const stem = base.replace(/\.(exe|lnk|msix|msixbundle|app|desktop)$/i, '')
      if (lower.endsWith('.msix') || lower.endsWith('.msixbundle')) {
        return {
          kind: 'msix_package',
          display_name: stem,
          process_name: `${stem}.exe`,
          path: clean,
          package_family: `Contoso.${stem}_8wekyb3d8bbwe`,
          icon: null,
          protected: false,
        }
      }
      if (lower.endsWith('.lnk')) {
        return {
          kind: 'shortcut',
          display_name: stem,
          process_name: `${stem}.exe`,
          path: `C:\\Program Files\\${stem}\\${stem}.exe`,
          package_family: null,
          icon: null,
          protected: false,
        }
      }
      return {
        kind: 'executable',
        display_name: stem,
        process_name: base,
        path: clean,
        package_family: null,
        icon: null,
        protected: stem.toLowerCase() === 'billow' || stem.toLowerCase() === 'mihomo',
      }
    },
    async appRuleDegradations(): Promise<AppRuleDegradation[]> {
      return buildDemoAppRuleDegradations(state.settings.app_routing ?? defaultAppRoutingConfig())
    },
    async snapshotStaticAppProxy(
      nodeName: string,
      alias?: string | null,
      sourceProfile?: string | null,
    ) {
      const targetName = nodeName.trim()
      if (!targetName) throw new Error('节点名称不能为空')
      const cfg = normalizeAppRoutingConfig(state.settings.app_routing ?? defaultAppRoutingConfig())
      const staticProxies = cfg.static_proxies ?? (cfg.static_proxies = [])
      if (staticProxies.length >= 64) {
        throw new Error('跨订阅静态节点数量不能超过 64 个')
      }
      const finalName = alias?.trim() || targetName
      if (staticProxies.some((sp) => sp.name.trim().toLowerCase() === finalName.toLowerCase())) {
        throw new Error(`跨订阅静态节点名称「${finalName}」已存在，请更换别名`)
      }
      const activeProfile = state.profiles.find((p) => p.current)
      const matchedNode = state.node_catalog
        .flatMap((group) => group.nodes)
        .find((node) => node.name === targetName)
      const matchedCustom = state.custom_nodes.nodes.find((node) => node.name === targetName)
      if (!matchedNode && !matchedCustom) {
        throw new Error(`未在当前配置或节点缓存中找到节点「${targetName}」的完整定义`)
      }
      const protocol = matchedCustom?.protocol || matchedNode?.node_type || 'vless'
      const slug = finalName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 28) || 'node'
      let id = `static-proxy-${slug}`
      let suffix = 2
      while (staticProxies.some((sp) => sp.id === id)) {
        id = `static-proxy-${slug}-${suffix++}`
      }
      const rawYaml = matchedCustom?.raw_yaml?.trim()
        ? matchedCustom.raw_yaml.replace(/^name\s*:.*$/m, `name: ${finalName}`)
        : [
            `name: ${finalName}`,
            `type: ${protocol}`,
            `server: ${slug}.demo.invalid`,
            `port: 443`,
          ].join('\n')
      staticProxies.push({
        id,
        name: finalName,
        source_profile: sourceProfile?.trim() || activeProfile?.name || '',
        raw_yaml: rawYaml,
      })
      state.settings = {
        ...state.settings,
        app_routing: JSON.parse(JSON.stringify(cfg)),
      }
      syncDemoInboundSummaries()
      markSyncDirty()
      return done(180)
    },

    // --- R4 & R5: Custom Local Inbounds, WSL 2 Proxy & Windows Firewall ---
    async getCustomInbounds(): Promise<CustomInbound[]> {
      return JSON.parse(JSON.stringify(state.settings.custom_inbounds ?? []))
    },
    async setCustomInbounds(inbounds: CustomInbound[]) {
      const normalized = inbounds
        .map(normalizeCustomInbound)
        .filter((item): item is CustomInbound => item !== null)
        .slice(0, 16)
      state.settings = {
        ...state.settings,
        custom_inbounds: JSON.parse(JSON.stringify(normalized)),
      }
      syncDemoInboundSummaries()
      markSyncDirty()
      return done(180)
    },
    async getWslProxy(): Promise<WslInboundConfig> {
      return JSON.parse(JSON.stringify(state.settings.wsl_proxy ?? defaultWslInboundConfig()))
    },
    async setWslProxy(config: WslInboundConfig) {
      const normalized = normalizeWslInboundConfig(config)
      if (normalized.enabled) {
        if (!Number.isInteger(normalized.port) || normalized.port < 1 || normalized.port > 65535) {
          throw new Error('WSL 2 代理通道端口必须在 1–65535 之间')
        }
        if (
          (normalized.target_type === 'group' || normalized.target_type === 'node') &&
          !(normalized.target ?? '').trim()
        ) {
          throw new Error('WSL 2 代理通道绑定策略组或节点时必须指定目标名称')
        }
        const mainPort = state.mixed_port ?? state.settings.mixed_port ?? state.config_values.mixed_port ?? 7890
        if (normalized.port === mainPort) {
          throw new Error(`WSL 2 代理通道端口 ${normalized.port} 与「混合端口」冲突，请更换端口`)
        }
        const conflict = (state.settings.custom_inbounds ?? []).find(
          (item) => item.enabled && item.port === normalized.port,
        )
        if (conflict) {
          throw new Error(`WSL 2 代理通道端口 ${normalized.port} 与「入口 ${conflict.name}」冲突，请更换端口`)
        }
      }
      state.settings = {
        ...state.settings,
        wsl_proxy: normalized,
      }
      syncDemoInboundSummaries()
      markSyncDirty()
      return done(180)
    },
    async wslProxyStatus(): Promise<WslStatus> {
      const cfg = normalizeWslInboundConfig(state.settings.wsl_proxy)
      const isWin = app.platform === 'windows'
      const proxyHost = isWin ? '172.24.16.1' : '127.0.0.1'
      const port = cfg.port || 7898
      return {
        config: cfg,
        detection: {
          supported: isWin,
          wsl_installed: isWin,
          network_mode: isWin ? 'nat' : 'unknown',
          wslconfig_path: isWin ? 'C:\\Users\\demo\\.wslconfig' : null,
          adapter: isWin
            ? {
                name: 'vEthernet (WSL)',
                ipv4: '172.24.16.1',
                prefix_len: 20,
                subnet_cidr: '172.24.16.0/20',
              }
            : null,
          listen_addresses: isWin ? ['127.0.0.1', '172.24.16.1'] : ['127.0.0.1'],
          firewall_subnets: isWin ? ['172.24.16.0/20'] : [],
          proxy_host: proxyHost,
          detail: isWin ? null : 'WSL 2 仅支持 Windows 桌面端',
        },
        inbound_name: 'WSL 代理',
        shell_export_command: `export http_proxy="http://${proxyHost}:${port}" https_proxy="http://${proxyHost}:${port}" all_proxy="socks5h://${proxyHost}:${port}" HTTP_PROXY="http://${proxyHost}:${port}" HTTPS_PROXY="http://${proxyHost}:${port}" ALL_PROXY="socks5h://${proxyHost}:${port}"`,
        active: isWin && cfg.enabled && state.connected && state.kernel_running,
        firewall_synced: demoFirewallInSync,
      }
    },
    async syncInboundFirewall(): Promise<FirewallSyncResult> {
      const isWin = app.platform === 'windows'
      demoFirewallInSync = true
      return {
        supported: isWin,
        added: [],
        updated: [],
        removed: [],
        backend: isWin ? 'netfw' : 'unsupported',
      }
    },
    async detectInboundFirewallDrift(): Promise<FirewallDriftReport> {
      const isWin = app.platform === 'windows'
      return {
        supported: isWin,
        in_sync: demoFirewallInSync,
        desired_count: 0,
        observed_count: 0,
        missing: [],
        stale: [],
        mismatched: [],
      }
    },

    // --- R7: LAN Exposure Guard & Live Network Context ---
    async getLanGuard(): Promise<LanGuardView> {
      return buildDemoLanGuardView()
    },
    async setLanGuard(settings: LanGuardSettings): Promise<LanGuardView> {
      demoLanGuardSettings = JSON.parse(JSON.stringify(settings))
      syncDemoInboundSummaries()
      const view = buildDemoLanGuardView()
      lanGuardListeners.forEach((handler) => handler(view))
      markSyncDirty()
      return view
    },
    async networkContext(): Promise<NetworkContext> {
      return {
        ...defaultNetworkContext(),
        ssid: 'Office-5G',
        network_kind: 'wifi',
        ipv4_gateways: ['192.168.10.1'],
        local_cidrs: ['192.168.10.0/24'],
        local_ips: ['192.168.10.42'],
        interface_names: [app.platform === 'windows' ? 'WLAN' : 'en0'],
        dns_suffixes: ['corp.local'],
        windows_network_category: app.platform === 'windows' ? 'private' : null,
        windows_network_categories: app.platform === 'windows' ? ['private'] : [],
      }
    },
    async onLanGuardChanged(handler) {
      lanGuardListeners.add(handler)
      return () => lanGuardListeners.delete(handler)
    },

    // --- R8: Windows Persistent WFP Kill Switch & Emergency Unlock All ---
    async persistentKillSwitchStatus(): Promise<PersistentKillSwitchStatus> {
      const isWin = app.platform === 'windows'
      const active = isWin && Boolean(state.settings.persistent_kill_switch)
      return {
        supported: isWin,
        active,
        persistent_filter_count: active ? 6 : 0,
        dynamic_permit_active: active && state.connected,
        skipped_rules: [],
      }
    },
    async syncPersistentKillSwitch(): Promise<PersistentKillSwitchStatus> {
      return this.persistentKillSwitchStatus!()
    },
    async emergencyUnlockAll(): Promise<UnlockAllReport> {
      const prevGlobal = Boolean(state.settings.persistent_kill_switch || state.settings.kill_switch)
      let disabledAppKs = 0
      let disabledBlocks = 0
      const routing = normalizeAppRoutingConfig(state.settings.app_routing)
      for (const rule of routing.rules) {
        if (rule.kill_switch) {
          rule.kill_switch = false
          disabledAppKs += 1
        }
        if (rule.action === 'block' && rule.enabled) {
          rule.enabled = false
          disabledBlocks += 1
        }
      }
      const resetDefault = routing.default_policy === 'block'
      if (resetDefault) routing.default_policy = 'direct'
      state.settings = {
        ...state.settings,
        kill_switch: false,
        persistent_kill_switch: false,
        app_routing: routing,
      }
      state.kill_switch_blocking = false
      const wifiWasEnabled = wifiSettings.enabled
      wifiSettings.enabled = false
      emitWifiSceneChanged()
      await done(120)
      return {
        wfp_filters_removed: prevGlobal ? 6 : 0,
        dynamic_session_disarmed: prevGlobal,
        global_kill_switch_disabled: prevGlobal,
        disabled_app_kill_switches: disabledAppKs,
        disabled_block_rules: disabledBlocks,
        default_policy_reset_to_direct: resetDefault,
        wifi_scene_disabled: wifiWasEnabled,
        lan_guard_preserved: true,
        changed_files: [],
        summary: '已清除所有持久化 WFP 网络锁规则并重置受影响策略',
        recovery_hint: '局域网暴露防护已保留；如需恢复网络锁，请在设置中重新开启。',
      }
    },

    // --- R9: AI & Exit Risk Guard + Desktop Native Notifications ---
    async exitGuardStatus(): Promise<ExitGuardView> {
      return JSON.parse(JSON.stringify(demoExitGuard))
    },
    async setExitGuardConfig(config: ExitGuardConfig): Promise<ExitGuardView> {
      demoExitGuard = {
        config: JSON.parse(JSON.stringify(config)),
        status: {
          ...demoExitGuard.status,
          enabled: config.enabled,
          desktopNotifications: config.desktopNotifications,
          rules: config.rules.map((r) => {
            const existing = demoExitGuard.status.rules.find((s) => s.ruleId === r.id)
            return existing ?? {
              ruleId: r.id,
              phase: config.enabled && r.enabled ? 'idle' : 'disabled',
              circuitBroken: false,
              circuitBreakDegraded: false,
              lastViolations: [],
              nextDueAtMs: Date.now() + (r.intervalSecs ?? config.defaultIntervalSecs) * 1000,
              consecutiveFailures: 0,
            }
          }),
          bannerAlerts: config.enabled
            ? demoExitGuard.status.bannerAlerts.filter((a) => config.rules.some((r) => r.id === a.ruleId && r.enabled))
            : [],
        },
      }
      const next = JSON.parse(JSON.stringify(demoExitGuard)) as ExitGuardView
      exitGuardListeners.forEach((handler) => handler(next))
      markSyncDirty()
      return next
    },
    async exitGuardCheckNow(ruleId?: string | null): Promise<ExitGuardView> {
      if (!demoExitGuard.config.enabled) throw new Error('exit_guard_disabled')
      const now = Date.now()
      const targets = ruleId
        ? demoExitGuard.config.rules.filter((r) => r.id === ruleId)
        : demoExitGuard.config.rules.filter((r) => r.enabled)
      for (const rule of targets) {
        const idx = demoExitGuard.status.rules.findIndex((s) => s.ruleId === rule.id)
        const nextRuntime = {
          ruleId: rule.id,
          phase: 'healthy' as const,
          circuitBroken: false,
          circuitBreakDegraded: false,
          activeNode: 'Tokyo 01',
          lastObservation: {
            node: 'Tokyo 01',
            ip: '203.0.113.10',
            region: 'Tokyo, JP',
            isp: 'Example ISP',
            countryCode: 'JP',
            ipType: 'residential',
            risk: 'low' as const,
            observedAtMs: now,
            fromCache: false,
          },
          lastViolations: [],
          lastCheckedAtMs: now,
          nextDueAtMs: now + (rule.intervalSecs ?? demoExitGuard.config.defaultIntervalSecs) * 1000,
          consecutiveFailures: 0,
        }
        if (idx >= 0) demoExitGuard.status.rules[idx] = nextRuntime
        else demoExitGuard.status.rules.push(nextRuntime)
        demoExitGuard.status.bannerAlerts = demoExitGuard.status.bannerAlerts.filter((a) => a.ruleId !== rule.id)
      }
      const next = JSON.parse(JSON.stringify(demoExitGuard)) as ExitGuardView
      exitGuardListeners.forEach((handler) => handler(next))
      return next
    },
    async exitGuardAdoptBaseline(ruleId: string): Promise<ExitGuardView> {
      const rule = demoExitGuard.config.rules.find((r) => r.id === ruleId)
      const rt = demoExitGuard.status.rules.find((s) => s.ruleId === ruleId)
      if (rule) {
        rule.baseline = {
          ip: rt?.lastObservation?.ip || '203.0.113.10',
          countryCode: rt?.lastObservation?.countryCode || 'JP',
          node: rt?.activeNode || 'Tokyo 01',
          adoptedAtMs: Date.now(),
        }
      }
      if (rt) {
        rt.phase = 'healthy'
        rt.circuitBroken = false
        rt.lastViolations = []
      }
      demoExitGuard.status.bannerAlerts = demoExitGuard.status.bannerAlerts.filter((a) => a.ruleId !== ruleId)
      const next = JSON.parse(JSON.stringify(demoExitGuard)) as ExitGuardView
      exitGuardListeners.forEach((handler) => handler(next))
      return next
    },
    async exitGuardPause(ruleId?: string | null, durationSecs?: number | null): Promise<ExitGuardView> {
      const until = Date.now() + (durationSecs ?? 1800) * 1000
      if (ruleId) {
        const rt = demoExitGuard.status.rules.find((s) => s.ruleId === ruleId)
        if (rt) {
          rt.phase = 'paused'
          rt.pausedUntilMs = until
          rt.circuitBroken = false
        }
        demoExitGuard.status.bannerAlerts = demoExitGuard.status.bannerAlerts.filter((a) => a.ruleId !== ruleId)
      } else {
        demoExitGuard.status.globalPausedUntilMs = until
        demoExitGuard.status.rules.forEach((rt) => {
          rt.phase = 'paused'
          rt.pausedUntilMs = until
          rt.circuitBroken = false
        })
        demoExitGuard.status.bannerAlerts = []
      }
      const next = JSON.parse(JSON.stringify(demoExitGuard)) as ExitGuardView
      exitGuardListeners.forEach((handler) => handler(next))
      return next
    },
    async exitGuardResume(ruleId?: string | null): Promise<ExitGuardView> {
      if (ruleId) {
        const rt = demoExitGuard.status.rules.find((s) => s.ruleId === ruleId)
        if (rt) {
          rt.phase = 'idle'
          rt.pausedUntilMs = null
        }
      } else {
        demoExitGuard.status.globalPausedUntilMs = null
        demoExitGuard.status.rules.forEach((rt) => {
          if (rt.phase === 'paused') {
            rt.phase = 'idle'
            rt.pausedUntilMs = null
          }
        })
      }
      const next = JSON.parse(JSON.stringify(demoExitGuard)) as ExitGuardView
      exitGuardListeners.forEach((handler) => handler(next))
      return next
    },
    async testDesktopNotification() {},
    async onExitGuardChanged(handler) {
      exitGuardListeners.add(handler)
      return () => exitGuardListeners.delete(handler)
    },

    // --- R10: Connection Diagnostics & Process Tree ---
    async connectionDiagnostics(query?: ConnectionDiagnosticsQuery | null): Promise<ConnectionDiagnosticsSnapshotView> {
      if (!state.kernel_running) {
        return {
          supported: false,
          unsupportedReason: 'kernel_not_running',
          events: [],
          total: 0,
          capacity: 512,
          circuitBreakers: [],
        }
      }
      if (state.engine !== 'rust') {
        return {
          supported: false,
          unsupportedReason: 'kernel_unsupported',
          events: [],
          total: 0,
          capacity: 512,
          circuitBreakers: [],
        }
      }
      if (demoDiagnosticsCleared) {
        return {
          supported: true,
          unsupportedReason: null,
          events: [],
          total: 0,
          capacity: 512,
          circuitBreakers: [],
        }
      }
      const readOnly = Boolean(query?.readOnly)
      return {
        supported: true,
        unsupportedReason: null,
        events: [
          {
            id: 2,
            timestampMs: Date.now() - 4000,
            diagnosticCode: 'udp_unsupported',
            network: 'udp',
            host: 'turn.example.com',
            destinationPort: 3478,
            sourcePort: 54322,
            inboundName: 'tun',
            processName: 'Cursor',
            processPath: '/Applications/Cursor.app/Contents/MacOS/Cursor',
            pid: 4120,
            rule: 'APP-RULE',
            target: 'Proxy',
            matchOrigin: 'direct',
            lineageChain: [
              {
                pid: 4120,
                creation_time: Date.now() - 3600_000,
                ppid: 1,
                name: 'Cursor',
                image_path: '/Applications/Cursor.app/Contents/MacOS/Cursor',
                redacted_cmdline: null,
                cwd: '/Users/dev/project',
                msix_package_family: null,
                tombstone: false,
              },
            ],
            detail: 'selected proxy does not support UDP relay',
            attribution: {
              code: 'udp_unsupported',
              severity: 'warning',
              titleKey: 'connections.diag.udp_unsupported.title',
              descriptionKey: 'connections.diag.udp_unsupported.desc',
              readOnly,
              fixActions: readOnly
                ? []
                : [
                    {
                      action: 'create_app_rule',
                      labelKey: 'connections.fix.create_app_rule',
                      primary: true,
                      params: { processName: 'Cursor' },
                    },
                  ],
            },
          },
          {
            id: 1,
            timestampMs: Date.now() - 8000,
            diagnosticCode: 'quic_fallback',
            network: 'udp',
            host: 'api.anthropic.com',
            destinationPort: 443,
            sourcePort: 54321,
            inboundName: 'tun',
            processName: 'Cursor',
            processPath: '/Applications/Cursor.app/Contents/MacOS/Cursor',
            pid: 4120,
            rule: 'APP-RULE',
            target: 'Proxy',
            matchOrigin: 'direct',
            lineageChain: [
              {
                pid: 4120,
                creation_time: Date.now() - 3600_000,
                ppid: 1,
                name: 'Cursor',
                image_path: '/Applications/Cursor.app/Contents/MacOS/Cursor',
                redacted_cmdline: null,
                cwd: '/Users/dev/project',
                msix_package_family: null,
                tombstone: false,
              },
            ],
            detail: 'UDP/443 QUIC dropped to force TCP proxy fallback',
            attribution: {
              code: 'quic_fallback',
              severity: 'info',
              titleKey: 'connections.diag.quic_fallback.title',
              descriptionKey: 'connections.diag.quic_fallback.desc',
              readOnly,
              fixActions: readOnly
                ? []
                : [
                    {
                      action: 'create_app_rule',
                      labelKey: 'connections.fix.create_app_rule',
                      primary: true,
                      params: { processName: 'Cursor', allowQuic: 'true' },
                    },
                  ],
            },
          },
        ],
        total: 2,
        capacity: 512,
        circuitBreakers: [],
      }
    },
    async clearConnectionDiagnostics(): Promise<boolean> {
      if (!state.kernel_running || state.engine !== 'rust') return false
      demoDiagnosticsCleared = true
      return true
    },
    async processTree(filter?: string | null, onlyWithConnections = false): Promise<ProcessTreeSnapshotView> {
      if (!state.kernel_running) {
        return {
          supported: false,
          unsupportedReason: 'kernel_not_running',
          trees: [],
          totalTrees: 0,
          totalNodes: 0,
          truncated: false,
        }
      }
      if (state.engine !== 'rust') {
        return {
          supported: false,
          unsupportedReason: 'kernel_unsupported',
          trees: [],
          totalTrees: 0,
          totalNodes: 0,
          truncated: false,
        }
      }
      const allTrees: ProcessTreeNodeView[] = [
        {
          pid: 4120,
          creation_time: Date.now() - 3600_000,
          ppid: 1,
          name: 'Cursor',
          image_path: '/Applications/Cursor.app/Contents/MacOS/Cursor',
          redacted_cmdline: null,
          cwd: '/Users/dev/workspace',
          msix_package_family: null,
          tombstone: false,
          origin: 'direct',
          rule_id: 'cursor-ide',
          target: 'Proxy',
          session_id: null,
          active_connections: 3,
          top_domains: [
            ['api.anthropic.com', 18],
            ['api2.cursor.sh', 12],
          ] as [string, number][],
          children: [
            {
              pid: 4821,
              creation_time: Date.now() - 1200_000,
              ppid: 4120,
              name: 'node',
              image_path: '/usr/local/bin/node',
              redacted_cmdline: 'node mcp-server.js --token ***',
              cwd: '/Users/dev/workspace',
              msix_package_family: null,
              tombstone: false,
              origin: 'parent',
              rule_id: 'cursor-ide',
              target: 'Proxy',
              session_id: null,
              active_connections: 2,
              top_domains: [
                ['registry.npmjs.org', 9],
                ['api.github.com', 4],
              ] as [string, number][],
              children: [],
            },
          ],
        },
        {
          pid: 5102,
          creation_time: Date.now() - 900_000,
          ppid: 1,
          name: 'claude',
          image_path: '/usr/local/bin/claude',
          redacted_cmdline: 'claude --model sonnet',
          cwd: '/Users/dev/workspace',
          msix_package_family: null,
          tombstone: false,
          origin: 'shim',
          rule_id: null,
          target: 'Proxy',
          session_id: 'shim-claude-1',
          active_connections: 1,
          top_domains: [['api.anthropic.com', 7]] as [string, number][],
          children: [],
        },
      ]
      const filterNorm = (filter ?? 'all').trim().toLowerCase()
      const filterNode = (
        node: ProcessTreeNodeView,
      ): ProcessTreeNodeView | null => {
        const children = node.children
          .map(filterNode)
          .filter((child): child is ProcessTreeNodeView => child !== null)
        const selfFilterOk =
          filterNorm === 'controlled'
            ? Boolean(node.rule_id || node.session_id)
            : filterNorm === 'cli'
              ? Boolean(node.session_id) ||
                node.origin === 'cli' ||
                node.origin === 'shim' ||
                node.origin === 'job'
              : true
        const selfConnOk = !onlyWithConnections || node.active_connections > 0
        if ((selfFilterOk && selfConnOk) || children.length > 0) {
          return { ...node, children }
        }
        return null
      }
      const countNodes = (nodes: ProcessTreeNodeView[]): number =>
        nodes.reduce((sum, node) => sum + 1 + countNodes(node.children), 0)
      const filtered = allTrees
        .map(filterNode)
        .filter((tree): tree is ProcessTreeNodeView => tree !== null)
      return {
        supported: true,
        unsupportedReason: null,
        trees: filtered,
        totalTrees: filtered.length,
        totalNodes: countNodes(filtered),
        truncated: false,
      }
    },

    // --- R12: Sanitized Plaintext Export & Restore Journal ---
    async exportSanitizedPlaintext(): Promise<string | null> {
      return null
    },
    async restoreJournalStatus(): Promise<RestoreJournal | null> {
      return demoRestoreJournal
    },

    // --- R6: CLI Shims ---
    async getCliShims(): Promise<CliShimsConfig> {
      return JSON.parse(JSON.stringify(demoCliShims))
    },
    async setCliShims(config: CliShimsConfig): Promise<CliShimsConfig> {
      demoCliShims = normalizeCliShimsConfig(config)
      const next = JSON.parse(JSON.stringify(demoCliShims)) as CliShimsConfig
      cliShimsListeners.forEach((handler) => handler(next))
      markSyncDirty()
      return next
    },
    async runCliShimSync(): Promise<CliShimSyncResult> {
      const shims = demoCliShims.shims.map((item) => item.name)
      return {
        available: true,
        ok: true,
        ipcSynced: true,
        cliBinary: 'billow',
        report: {
          shimsDir: '~/.billow/shims',
          billowSha256: 'demo-sha256-0123456789abcdef',
          created: [],
          updated: [],
          unchanged: shims,
          removed: [],
        },
        error: null,
      }
    },
    async runCliShimDoctor(): Promise<CliShimDoctorReport> {
      const shimsDir = '~/.billow/shims'
      const issues: CliShimDoctorReport['issues'] = []
      if (demoCliShims.shims.length > 0 && !demoCliShims.pathEnabled) {
        issues.push({
          severity: 'error',
          code: 'path_not_enabled',
          shim: null,
          shadowedBy: null,
          message: `shims 目录 ${shimsDir} 未加入用户 PATH，请运行 \`billow shim path enable\``,
        })
      }
      return {
        available: true,
        ok: issues.every((item) => item.severity !== 'error'),
        cliBinary: 'billow',
        shimsDir,
        billowBinary: 'billow',
        billowSha256: 'demo-sha256-0123456789abcdef',
        ipcReachable: true,
        pathStatus: {
          shimsDir,
          pathEnabled: demoCliShims.pathEnabled,
          inUserPath: demoCliShims.pathEnabled,
          firstInUserPath: demoCliShims.pathEnabled,
          inProcessPath: demoCliShims.pathEnabled,
          firstInProcessPath: demoCliShims.pathEnabled,
        },
        shims: demoCliShims.shims.map((entry) => ({
          name: entry.name,
          enabled: entry.enabled,
          shimPath: `${shimsDir}/${entry.name}`,
          fileExists: true,
          checksumOk: true,
          sha256: 'demo-sha256-0123456789abcdef',
          targetResolved: true,
          resolvedTarget: `/usr/local/bin/${entry.name}`,
          systemPathShadow: null,
          processPathShadow: null,
        })),
        issues,
        error: null,
      }
    },
    async onCliShimsChanged(handler) {
      cliShimsListeners.add(handler)
      return () => cliShimsListeners.delete(handler)
    },

    // --- R11: MCP Server & Interactive Confirmation ---
    async mcpStatus(): Promise<McpStatusView> {
      return JSON.parse(JSON.stringify(demoMcpStatus))
    },
    async setMcpConfig(config: McpConfigUpdate): Promise<McpStatusView> {
      const port = config.httpPort && config.httpPort >= 1024 && config.httpPort <= 65535
        ? Math.trunc(config.httpPort)
        : demoMcpStatus.httpPort
      const httpEnabled = config.httpEnabled ?? demoMcpStatus.httpEnabled
      demoMcpStatus = {
        ...demoMcpStatus,
        stdioEnabled: config.stdioEnabled ?? demoMcpStatus.stdioEnabled,
        httpEnabled,
        httpRunning: httpEnabled,
        httpPort: port,
        httpListenAddr: `127.0.0.1:${port}`,
        httpEndpointUrl: `http://127.0.0.1:${port}/mcp`,
        permissionTier: config.permissionTier ?? demoMcpStatus.permissionTier,
        confirmTimeoutSecs: config.confirmTimeoutSecs ?? demoMcpStatus.confirmTimeoutSecs,
        hasToken: true,
        tokenMasked: 'blw_****demo',
        httpClientConfigMasked: {
          mcpServers: {
            billow: {
              url: `http://127.0.0.1:${port}/mcp`,
              headers: { Authorization: 'Bearer blw_****demo' },
            },
          },
        },
      }
      const next = JSON.parse(JSON.stringify(demoMcpStatus)) as McpStatusView
      mcpStatusListeners.forEach((handler) => handler(next))
      markSyncDirty()
      return next
    },
    async mcpResetToken(): Promise<McpTokenResetView> {
      demoMcpToken = `blw_${Math.random().toString(16).slice(2).padEnd(64, '0').slice(0, 64)}`
      const masked = `blw_****${demoMcpToken.slice(-4)}`
      demoMcpStatus = {
        ...demoMcpStatus,
        hasToken: true,
        tokenMasked: masked,
        httpClientConfigMasked: {
          mcpServers: {
            billow: {
              url: demoMcpStatus.httpEndpointUrl,
              headers: { Authorization: `Bearer ${masked}` },
            },
          },
        },
      }
      const next = JSON.parse(JSON.stringify(demoMcpStatus)) as McpStatusView
      mcpStatusListeners.forEach((handler) => handler(next))
      return {
        token: demoMcpToken,
        tokenMasked: masked,
        httpEndpointUrl: demoMcpStatus.httpEndpointUrl,
        httpClientConfig: {
          mcpServers: {
            billow: {
              url: demoMcpStatus.httpEndpointUrl,
              headers: { Authorization: `Bearer ${demoMcpToken}` },
            },
          },
        },
        status: next,
      }
    },
    async mcpAuditLogs(limit?: number | null): Promise<McpAuditEntry[]> {
      return demoMcpAudit.slice(0, limit ?? 100)
    },
    async mcpRespondConfirmation(requestId: string, approved: boolean): Promise<boolean> {
      const req = demoPendingConfirms.get(requestId)
      if (!req) return false
      demoPendingConfirms.delete(requestId)
      demoMcpAudit.unshift({
        timestampMs: Date.now(),
        transport: req.transport,
        clientName: req.clientName,
        tool: req.tool,
        tier: 'full_ops',
        decision: approved ? 'approved' : 'denied_by_user',
        redactedArgs: req.redactedArgs,
        durationMs: 12,
        error: approved ? null : 'denied_by_user',
      })
      return true
    },
    async mcpPendingConfirmations(): Promise<McpConfirmRequest[]> {
      return Array.from(demoPendingConfirms.values())
    },
    async onMcpStatusChanged(handler) {
      mcpStatusListeners.add(handler)
      return () => mcpStatusListeners.delete(handler)
    },
    async onMcpConfirmRequest(handler) {
      mcpConfirmListeners.add(handler)
      return () => mcpConfirmListeners.delete(handler)
    },
  }
}

/** Mirror of the backend's KernelSettings::validate: refuse and name the first bad entry. */
function demoSettingsError(s: KernelSettings, mixed: number): string | null {
  const routes: [string, string[] | null | undefined][] = [
    ['只让这些地址走 TUN', s.tun?.route_address],
    ['不走 TUN 的地址', s.tun?.route_exclude_address],
  ]
  for (const [label, items] of routes) {
    const bad = items?.find((item) => !isCidrEntry(item))
    if (bad) return `${label}中的「${bad}」不是有效的 IP 或网段，例如 192.168.0.0/16`
  }
  const sniff: [string, string[] | null | undefined][] = [
    ['HTTP 嗅探端口', s.sniff_ports?.http],
    ['TLS 嗅探端口', s.sniff_ports?.tls],
    ['QUIC 嗅探端口', s.sniff_ports?.quic],
  ]
  for (const [label, items] of sniff) {
    const bad = items?.find((item) => !isPortEntry(item))
    if (bad) return `${label}中的「${bad.trim()}」无效，请填 1–65535 的端口或“起-止”范围`
  }
  if (s.interface_name && /\s/.test(s.interface_name.trim())) return '出口网卡名称不能包含空格'
  const ec = s.external_controller ? normalizeExternalController(s.external_controller) : null
  if (ec?.enabled) {
    const rawBind = (s.external_controller?.bind ?? '').trim() || '127.0.0.1'
    const bind = rawBind === '*' ? '0.0.0.0' : rawBind.replace(/^\[|\]$/g, '')
    const isLoopback = bind === '127.0.0.1' || bind.toLowerCase() === 'localhost'
    const isWildcard = bind === '0.0.0.0' || bind === '::' || bind === '::0'
    const validIpLike = isLoopback || isWildcard || /^\d{1,3}(\.\d{1,3}){3}$/.test(bind) || bind.includes(':')
    if (!validIpLike) {
      return `外置控制接口监听地址「${rawBind}」无效`
    }
    if (!s.external_controller?.port || s.external_controller.port < 1 || s.external_controller.port > 65535) {
      return '外置控制接口端口必须在 1–65535 之间'
    }
    if (!isLoopback && !isWildcard) {
      return '外置控制接口监听地址仅支持 127.0.0.1、0.0.0.0 或 ::'
    }
    if (!isLoopback && !(s.external_controller?.secret ?? '').trim()) {
      return '外置控制接口绑定非回环地址时必须设置非空 Secret 密钥'
    }
  }
  const taken: [string, number][] = mixed > 0 ? [['混合端口', mixed]] : []
  const ports: [string, number | null | undefined][] = [
    ['SOCKS 端口', s.socks_port],
    ['HTTP 端口', s.http_port],
    ['redir 端口', s.redir_port],
    ['tproxy 端口', s.tproxy_port],
    ['外置控制端口', ec?.enabled ? s.external_controller?.port : null],
  ]
  for (const [label, port] of ports) {
    if (!port) continue
    const other = taken.find(([, used]) => used === port)
    if (other) return `${label} ${port} 与${other[0]}重复，请换一个端口`
    taken.push([label, port])
  }
  return null
}

function yamlScalar(value: string): string {
  if (/^[A-Za-z0-9._-]+$/.test(value)) return value
  return JSON.stringify(value)
}

function decodeBase64Utf8(raw: string): string | null {
  const compact = raw.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/')
  if (!compact || compact.length % 4 === 1) return null
  const padded = compact + '='.repeat((4 - (compact.length % 4)) % 4)
  if (!/^[A-Za-z0-9+/=]+$/.test(padded)) return null
  try {
    const binary = atob(padded)
    const bytes = new Uint8Array(binary.length)
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i)
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes)
  } catch {
    return null
  }
}

function dedupeCustomName(baseName: string, used: Set<string>): string {
  const clean = baseName.trim() || '未命名节点'
  if (!used.has(clean)) {
    used.add(clean)
    return clean
  }
  let suffix = 2
  while (used.has(`${clean} (${suffix})`)) suffix += 1
  const next = `${clean} (${suffix})`
  used.add(next)
  return next
}

function parseSimpleYamlMap(raw: string): Record<string, string> | null {
  const trimmed = raw.trim()
  if (!trimmed) return null
  const out: Record<string, string> = {}
  const lines = trimmed.split(/\r?\n/)
  let matched = 0
  for (const rawLine of lines) {
    const line = rawLine.trim()
    if (!line || line.startsWith('#')) continue
    const cleaned = line.replace(/^-\s+/, '')
    const colon = cleaned.indexOf(':')
    if (colon <= 0) continue
    const key = cleaned.slice(0, colon).trim()
    let val = cleaned.slice(colon + 1).trim()
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1)
    }
    if (key) {
      out[key] = val
      matched += 1
    }
  }
  return matched > 0 ? out : null
}

function stripDialerFromYaml(raw: string, nameOverride?: string): string {
  const lines = raw
    .trim()
    .split(/\r?\n/)
    .map((line) => line.replace(/^\s*-\s+/, '').trim())
    .filter((line) => line && !/^dialer-proxy\s*:/i.test(line))
  if (nameOverride) {
    let replaced = false
    for (let i = 0; i < lines.length; i += 1) {
      if (/^name\s*:/i.test(lines[i]!)) {
        lines[i] = `name: ${yamlScalar(nameOverride)}`
        replaced = true
        break
      }
    }
    if (!replaced) lines.unshift(`name: ${yamlScalar(nameOverride)}`)
  }
  return lines.join('\n')
}

function validateRawNodeYaml(rawYaml: string, nameOverride?: string): ParsedCustomNode {
  const fields = parseSimpleYamlMap(rawYaml)
  if (!fields) throw new Error('YAML 节点格式不正确，需要包含 name、type、server、port')
  const name = (nameOverride ?? fields.name ?? '').trim()
  const protocol = (fields.type ?? '').trim().toLowerCase()
  const server = (fields.server ?? '').trim()
  const port = Number.parseInt(fields.port ?? '', 10)
  if (protocol === 'tailscale') {
    const label = name || 'Tailscale'
    return { name: label, protocol, server: '', port: 0, raw_yaml: stripDialerFromYaml(rawYaml, label), note: '' }
  }
  if (!name) throw new Error('节点名称不能为空')
  if (!protocol) throw new Error('节点缺少 type 协议字段')
  if (!server) throw new Error('节点缺少 server 服务器地址')
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('节点端口无效，请填写 1–65535 之间的数字')
  }
  return {
    name,
    protocol,
    server,
    port,
    raw_yaml: stripDialerFromYaml(rawYaml, name),
    note: '',
  }
}

function buildSimpleProxyYaml(form: SimpleProxyForm): ParsedCustomNode {
  const protocol = form.protocol.trim().toLowerCase()
  if (protocol !== 'socks5' && protocol !== 'http') {
    throw new Error('快速表单仅支持 SOCKS5 和 HTTP 协议')
  }
  const server = form.server.trim()
  if (!server) throw new Error('服务器地址不能为空')
  const port = Number(form.port)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('端口无效，请填写 1–65535 之间的数字')
  }
  const name = form.name.trim() || `${protocol}-${server}:${port}`
  const lines = [
    `name: ${yamlScalar(name)}`,
    `type: ${protocol}`,
    `server: ${yamlScalar(server)}`,
    `port: ${port}`,
  ]
  if (form.username.trim()) lines.push(`username: ${yamlScalar(form.username.trim())}`)
  if (form.password) lines.push(`password: ${yamlScalar(form.password)}`)
  if (form.tls) lines.push('tls: true')
  if (form.skip_cert_verify) lines.push('skip-cert-verify: true')
  if (protocol === 'socks5' && form.udp) lines.push('udp: true')
  return {
    name,
    protocol,
    server,
    port,
    raw_yaml: lines.join('\n'),
    note: '',
  }
}

function parseSingleUri(rawLine: string): ParsedCustomNode {
  const line = rawLine.trim()
  const schemeMatch = line.match(/^([a-zA-Z0-9+.-]+):\/\//)
  if (!schemeMatch) throw new Error('不是有效的节点链接')
  const scheme = schemeMatch[1]!.toLowerCase()

  if (scheme === 'vmess') {
    const payload = decodeBase64Utf8(line.slice('vmess://'.length))
    if (!payload) throw new Error('VMess 链接 Base64 解码失败')
    let obj: Record<string, unknown>
    try {
      obj = JSON.parse(payload) as Record<string, unknown>
    } catch {
      throw new Error('VMess 链接 JSON 格式不正确')
    }
    const server = String(obj.add ?? '').trim()
    const port = Number.parseInt(String(obj.port ?? ''), 10)
    const uuid = String(obj.id ?? '').trim()
    if (!server || !Number.isInteger(port) || port < 1 || port > 65535 || !uuid) {
      throw new Error('VMess 链接缺少服务器、端口或 UUID')
    }
    const name = String(obj.ps ?? '').trim() || `vmess-${server}:${port}`
    const lines = [
      `name: ${yamlScalar(name)}`,
      'type: vmess',
      `server: ${yamlScalar(server)}`,
      `port: ${port}`,
      `uuid: ${yamlScalar(uuid)}`,
      `alterId: ${Number.parseInt(String(obj.aid ?? '0'), 10) || 0}`,
      'cipher: auto',
    ]
    if (String(obj.tls ?? '').toLowerCase() === 'tls') lines.push('tls: true')
    if (obj.sni) lines.push(`servername: ${yamlScalar(String(obj.sni))}`)
    return { name, protocol: 'vmess', server, port, raw_yaml: lines.join('\n'), note: '' }
  }

  if (scheme === 'ss') {
    const hashIdx = line.indexOf('#')
    const fragment = hashIdx >= 0 ? decodeURIComponent(line.slice(hashIdx + 1)) : ''
    let body = (hashIdx >= 0 ? line.slice(5, hashIdx) : line.slice(5)).split('?')[0] ?? ''
    let method = ''
    let password = ''
    let hostPort = ''
    if (body.includes('@')) {
      const atIdx = body.lastIndexOf('@')
      const userInfo = body.slice(0, atIdx)
      hostPort = body.slice(atIdx + 1)
      const decoded = userInfo.includes(':') ? userInfo : (decodeBase64Utf8(userInfo) ?? userInfo)
      const sep = decoded.indexOf(':')
      if (sep <= 0) throw new Error('Shadowsocks 链接缺少加密方式或密码')
      method = decoded.slice(0, sep)
      password = decoded.slice(sep + 1)
    } else {
      const decoded = decodeBase64Utf8(body)
      if (!decoded || !decoded.includes('@')) throw new Error('Shadowsocks 链接解码失败')
      const atIdx = decoded.lastIndexOf('@')
      const creds = decoded.slice(0, atIdx)
      hostPort = decoded.slice(atIdx + 1)
      const sep = creds.indexOf(':')
      if (sep <= 0) throw new Error('Shadowsocks 链接缺少加密方式或密码')
      method = creds.slice(0, sep)
      password = creds.slice(sep + 1)
    }
    const parsedHost = new URL(`http://${hostPort}`)
    const server = parsedHost.hostname.replace(/^\[|\]$/g, '')
    const port = Number.parseInt(parsedHost.port, 10)
    if (!server || !Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('Shadowsocks 链接缺少有效的服务器或端口')
    }
    const name = fragment.trim() || `ss-${server}:${port}`
    const lines = [
      `name: ${yamlScalar(name)}`,
      'type: ss',
      `server: ${yamlScalar(server)}`,
      `port: ${port}`,
      `cipher: ${yamlScalar(method)}`,
      `password: ${yamlScalar(password)}`,
    ]
    return { name, protocol: 'ss', server, port, raw_yaml: lines.join('\n'), note: '' }
  }

  const supported: Record<string, string> = {
    vless: 'vless',
    trojan: 'trojan',
    hysteria2: 'hysteria2',
    hy2: 'hysteria2',
    tuic: 'tuic',
    anytls: 'anytls',
    socks5: 'socks5',
    socks: 'socks5',
    http: 'http',
    https: 'http',
  }
  const protocol = supported[scheme]
  if (!protocol) throw new Error(`暂不支持 ${scheme}:// 协议`)

  let url: URL
  try {
    url = new URL(line.replace(/^[a-zA-Z0-9+.-]+:\/\//, 'http://'))
  } catch {
    throw new Error(`${scheme}:// 链接格式不正确`)
  }
  const server = url.hostname.replace(/^\[|\]$/g, '')
  const defaultPort = scheme === 'http' ? 80 : scheme === 'https' ? 443 : 0
  const port = url.port ? Number.parseInt(url.port, 10) : defaultPort
  if (!server) throw new Error('链接缺少服务器地址')
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('链接缺少有效端口')
  }
  const fragment = url.hash ? decodeURIComponent(url.hash.slice(1)).trim() : ''
  const name = fragment || `${protocol}-${server}:${port}`
  const user = decodeURIComponent(url.username || '')
  const pass = decodeURIComponent(url.password || '')
  const params = url.searchParams

  const lines = [
    `name: ${yamlScalar(name)}`,
    `type: ${protocol}`,
    `server: ${yamlScalar(server)}`,
    `port: ${port}`,
  ]
  if (protocol === 'vless') {
    if (!user) throw new Error('VLESS 链接缺少 UUID')
    lines.push(`uuid: ${yamlScalar(user)}`)
    const sni = params.get('sni')
    if (sni) lines.push(`servername: ${yamlScalar(sni)}`)
    if (params.get('security') === 'tls' || params.get('security') === 'reality') lines.push('tls: true')
  } else if (protocol === 'trojan' || protocol === 'hysteria2' || protocol === 'anytls') {
    const secret = user || pass
    if (!secret) throw new Error(`${protocol} 链接缺少密码`)
    lines.push(`password: ${yamlScalar(secret)}`)
    const sni = params.get('sni')
    if (sni) lines.push(`sni: ${yamlScalar(sni)}`)
    if (params.get('insecure') === '1' || params.get('allowInsecure') === '1') {
      lines.push('skip-cert-verify: true')
    }
  } else if (protocol === 'tuic') {
    if (!user || !pass) throw new Error('TUIC 链接缺少 UUID 或密码')
    lines.push(`uuid: ${yamlScalar(user)}`)
    lines.push(`password: ${yamlScalar(pass)}`)
    const sni = params.get('sni')
    if (sni) lines.push(`sni: ${yamlScalar(sni)}`)
  } else if (protocol === 'socks5' || protocol === 'http') {
    if (user) lines.push(`username: ${yamlScalar(user)}`)
    if (pass) lines.push(`password: ${yamlScalar(pass)}`)
    if (scheme === 'https' || params.get('tls') === '1') lines.push('tls: true')
  }

  return {
    name,
    protocol,
    server,
    port,
    raw_yaml: lines.join('\n'),
    note: '',
  }
}

function parseCustomNodesInput(raw: string, existingNames: string[]): ParseNodesResult {
  const trimmed = raw.trim()
  if (!trimmed) return { parsed: [], errors: [] }
  const used = new Set(existingNames)
  const parsed: ParsedCustomNode[] = []
  const errors: ParseItemError[] = []

  // Detect YAML snippet (either `proxies:` list or a single YAML mapping)
  const looksYaml =
    /\btype\s*:\s*['"]?tailscale\b/i.test(trimmed) ||
    /(^|\n)\s*proxies\s*:/i.test(trimmed) ||
    (/(^|\n)\s*-?\s*type\s*:/i.test(trimmed) && /(^|\n)\s*server\s*:/i.test(trimmed))
  if (looksYaml) {
    const body = trimmed.replace(/^proxies\s*:\s*\r?\n/i, '')
    const blocks = body
      .split(/\r?\n(?=\s*-\s+\w+\s*:)/)
      .map((block) => block.trim())
      .filter(Boolean)
    blocks.forEach((block, index) => {
      try {
        const item = validateRawNodeYaml(block)
        const name = dedupeCustomName(item.name, used)
        parsed.push({
          ...item,
          name,
          raw_yaml: stripDialerFromYaml(item.raw_yaml, name),
        })
      } catch (err) {
        errors.push({
          index,
          source: redactDemoAuthKeyText(block.split('\n')[0] ?? block).text,
          reason: redactDemoAuthKeyText(err instanceof Error ? err.message : String(err)).text,
        })
      }
    })
    return { parsed, errors }
  }

  // Detect Base64-encoded node list
  let textToParse = trimmed
  if (!trimmed.includes('://')) {
    const decoded = decodeBase64Utf8(trimmed)
    if (decoded && decoded.includes('://')) textToParse = decoded
  }

  const lines = textToParse
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#'))

  lines.forEach((line, index) => {
    try {
      const item = parseSingleUri(line)
      const name = dedupeCustomName(item.name, used)
      parsed.push({
        ...item,
        name,
        raw_yaml: stripDialerFromYaml(item.raw_yaml, name),
      })
    } catch (err) {
      errors.push({
        index,
        source: redactDemoAuthKeyText(line).text.slice(0, 80),
        reason: redactDemoAuthKeyText(err instanceof Error ? err.message : String(err)).text,
      })
    }
  })
  return { parsed, errors }
}

function validateCustomDialerCycles(nodes: CustomNode[]): void {
  const byId = new Map(nodes.map((node) => [node.id, node]))
  const visiting = new Set<string>()
  const visited = new Set<string>()
  const stack: string[] = []

  const dfs = (id: string) => {
    if (visited.has(id)) return
    const node = byId.get(id)
    if (!node) return
    if (visiting.has(id)) {
      const start = stack.indexOf(id)
      const cycleIds = [...stack.slice(start), id]
      const cycleNames = cycleIds.map((cid) => byId.get(cid)?.name ?? cid).join(' → ')
      throw new Error(`检测到链式代理循环引用：${cycleNames}`)
    }
    visiting.add(id)
    stack.push(id)
    if (node.dialer.kind === 'custom_node') {
      if (node.dialer.id === node.id) {
        throw new Error(`节点「${node.name}」不能将自己设为前置代理`)
      }
      if (byId.has(node.dialer.id)) dfs(node.dialer.id)
    }
    stack.pop()
    visiting.delete(id)
    visited.add(id)
  }

  for (const node of nodes) dfs(node.id)
}

function validateLandingDomain(pattern: string): string {
  let clean = pattern.trim()
  if (!clean) throw new Error('域名不能为空')
  const exact = clean.startsWith('=')
  if (exact) clean = clean.slice(1).trim()
  clean = clean.replace(/^https?:\/\//i, '').split('/')[0]?.trim() ?? ''
  if (clean.startsWith('.')) clean = clean.slice(1)
  if (!clean || /\s/.test(clean) || !isValidDnsName(clean)) {
    throw new Error(`域名格式不正确：${pattern.trim()}`)
  }
  return exact ? `=${clean.toLowerCase()}` : clean.toLowerCase()
}

function buildDemoLandingRulesYaml(customState: Snapshot['custom_nodes']): string {
  if (!customState.rules_enabled) return ''
  const lines: string[] = []
  for (const item of customState.rules) {
    if (!item.enabled) continue
    let target: string | null = LANDING_GROUP_NAME
    if (item.target.kind === 'custom_node') {
      const targetId = item.target.id
      target = customState.nodes.find((n) => n.id === targetId && n.enabled)?.name ?? null
    }
    if (!target) continue
    if (item.rule.kind === 'preset') {
      const presetId = item.rule.id
      const preset = DEFAULT_LANDING_PRESETS.find((p) => p.id === presetId)
      if (!preset) continue
      for (const domain of preset.domains) lines.push(`  - DOMAIN-SUFFIX,${domain},${target}\n`)
    } else {
      const pattern = item.rule.pattern
      if (pattern.startsWith('=')) {
        lines.push(`  - DOMAIN,${pattern.slice(1)},${target}\n`)
      } else {
        lines.push(`  - DOMAIN-SUFFIX,${pattern},${target}\n`)
      }
    }
  }
  return lines.join('')
}

interface ParsedDemoRuleTarget {
  host: string | null
  ip: string | null
  isV6: boolean
  port: number | null
  process: string | null
  srcIp: string | null
  srcIsV6: boolean
  network: string | null
}

type DemoRuleEval =
  | { state: 'matched'; subRule: string | null }
  | { state: 'not_matched' }
  | { state: 'uncertain'; reason: string; providerName: string | null; needsDns: boolean }

function parseDemoPortStr(text: string): number {
  const trimmed = text.trim()
  if (!/^\d{1,5}$/.test(trimmed)) throw new Error('目标端口无效（应为 1-65535）')
  const port = Number(trimmed)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('目标端口无效（应为 1-65535）')
  }
  return port
}

function parseIpv4Number(ip: string): number | null {
  const parts = ip.split('.')
  if (parts.length !== 4) return null
  let out = 0
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null
    const octet = Number(part)
    if (octet < 0 || octet > 255) return null
    out = (out << 8) | octet
  }
  return out >>> 0
}

function parseIpv6Bytes(raw: string): Uint8Array | null {
  if (!raw || !raw.includes(':') || !/^[0-9a-f:.]+$/i.test(raw)) return null
  let text = raw.toLowerCase()
  const hasDot = text.includes('.')
  let v4Tail: [number, number] | null = null
  if (hasDot) {
    const lastColon = text.lastIndexOf(':')
    const v4 = parseIpv4Number(text.slice(lastColon + 1))
    if (v4 === null) return null
    v4Tail = [(v4 >>> 16) & 0xffff, v4 & 0xffff]
    text = text.slice(0, lastColon)
  }
  const halves = text.split('::')
  if (halves.length > 2) return null
  const left = halves[0] ? halves[0].split(':') : []
  const right = halves[1] ? halves[1].split(':') : []
  const words: number[] = []
  const parsePart = (list: string[]) => {
    const out: number[] = []
    for (const part of list) {
      if (!/^[0-9a-f]{1,4}$/i.test(part)) return null
      out.push(Number.parseInt(part, 16))
    }
    return out
  }
  const leftWords = parsePart(left)
  const rightWords = parsePart(right)
  if (!leftWords || !rightWords) return null
  const tailLen = v4Tail ? 2 : 0
  if (halves.length === 2) {
    const missing = 8 - (leftWords.length + rightWords.length + tailLen)
    if (missing < 1) return null
    words.push(...leftWords, ...Array<number>(missing).fill(0), ...rightWords)
  } else {
    if (leftWords.length + tailLen !== 8) return null
    words.push(...leftWords)
  }
  if (v4Tail) words.push(v4Tail[0], v4Tail[1])
  if (words.length !== 8) return null
  const bytes = new Uint8Array(16)
  for (let i = 0; i < 8; i++) {
    bytes[i * 2] = (words[i]! >>> 8) & 0xff
    bytes[i * 2 + 1] = words[i]! & 0xff
  }
  return bytes
}

function formatCanonicalIpv6(bytes: Uint8Array): string {
  const words: string[] = []
  for (let i = 0; i < 16; i += 2) {
    words.push(((bytes[i]! << 8) | bytes[i + 1]!).toString(16))
  }
  let bestStart = -1
  let bestLen = 0
  let curStart = -1
  let curLen = 0
  for (let i = 0; i < 8; i++) {
    if (words[i] === '0') {
      if (curStart === -1) curStart = i
      curLen++
      if (curLen > bestLen) {
        bestStart = curStart
        bestLen = curLen
      }
    } else {
      curStart = -1
      curLen = 0
    }
  }
  if (bestLen >= 2) {
    const before = words.slice(0, bestStart).join(':')
    const after = words.slice(bestStart + bestLen).join(':')
    return `${before}::${after}`
  }
  return words.join(':')
}

function matchIpCidr(ip: string, isV6: boolean, cidr: string): boolean {
  const [addrRaw, prefixRaw, ...rest] = cidr.trim().split('/')
  if (!addrRaw || rest.length > 0) return false
  if (!isV6) {
    const ipNum = parseIpv4Number(ip)
    const netNum = parseIpv4Number(addrRaw)
    if (ipNum === null || netNum === null) return false
    const prefix = prefixRaw === undefined ? 32 : Number(prefixRaw)
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false
    if (prefix === 0) return true
    const mask = prefix === 32 ? 0xffffffff : (~0 << (32 - prefix)) >>> 0
    return (ipNum & mask) === (netNum & mask)
  }
  const ipBytes = parseIpv6Bytes(ip)
  const netBytes = parseIpv6Bytes(addrRaw)
  if (!ipBytes || !netBytes) return false
  const prefix = prefixRaw === undefined ? 128 : Number(prefixRaw)
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return false
  const fullBytes = Math.floor(prefix / 8)
  const remBits = prefix % 8
  for (let i = 0; i < fullBytes; i++) {
    if (ipBytes[i] !== netBytes[i]) return false
  }
  if (remBits > 0) {
    const mask = (0xff << (8 - remBits)) & 0xff
    if ((ipBytes[fullBytes]! & mask) !== (netBytes[fullBytes]! & mask)) return false
  }
  return true
}

function validateDemoDomain(raw: string): string | null {
  const trimmed = raw.trim().replace(/\.+$/, '')
  if (!trimmed || trimmed.length > 253) return null
  const lower = trimmed.toLowerCase()
  const labels = lower.split('.')
  if (labels.length === 0) return null
  for (const label of labels) {
    if (!label || label.length > 63) return null
    if (label.startsWith('-') || label.endsWith('-')) return null
    if (!/^[a-z0-9_-]+$/i.test(label)) return null
  }
  if (/^\d+$/.test(labels[labels.length - 1]!)) return null
  return lower
}

function parseDemoRuleTarget(input: RuleMatchInput): ParsedDemoRuleTarget {
  if (input.dst_port != null) {
    if (!Number.isInteger(input.dst_port) || input.dst_port < 1 || input.dst_port > 65535) {
      throw new Error('目标端口无效（应为 1-65535）')
    }
  }
  const raw = input.target.trim()
  if (!raw) throw new Error('请输入要测试的域名或 IP')
  if (/\s/.test(raw)) throw new Error('目标地址格式无效')

  const schemeIdx = raw.indexOf('://')
  const withoutScheme = schemeIdx >= 0 ? raw.slice(schemeIdx + 3) : raw
  let authority = withoutScheme.split(/[/?#]/)[0]?.trim() ?? ''
  const atIdx = authority.lastIndexOf('@')
  if (atIdx >= 0) authority = authority.slice(atIdx + 1)
  if (!authority) throw new Error('目标地址格式无效')

  let extractedPort: number | null = null
  let host: string | null = null
  let ip: string | null = null
  let isV6 = false

  if (authority.startsWith('[')) {
    const close = authority.indexOf(']')
    if (close < 0) throw new Error('目标地址格式无效')
    const ipPart = authority.slice(1, close)
    const after = authority.slice(close + 1)
    const bytes = parseIpv6Bytes(ipPart)
    if (!bytes) throw new Error('目标地址格式无效')
    if (after.startsWith(':')) extractedPort = parseDemoPortStr(after.slice(1))
    else if (after) throw new Error('目标地址格式无效')
    ip = formatCanonicalIpv6(bytes)
    isV6 = true
  } else {
    const v6Bytes = parseIpv6Bytes(authority)
    if (v6Bytes) {
      ip = formatCanonicalIpv6(v6Bytes)
      isV6 = true
    } else {
      const colons = authority.split(':').length - 1
      if (colons > 1) throw new Error('目标地址格式无效')
      let hostPart = authority
      if (colons === 1) {
        const idx = authority.indexOf(':')
        hostPart = authority.slice(0, idx)
        extractedPort = parseDemoPortStr(authority.slice(idx + 1))
      }
      const v4 = parseIpv4Number(hostPart)
      if (v4 !== null) {
        ip = `${(v4 >>> 24) & 255}.${(v4 >>> 16) & 255}.${(v4 >>> 8) & 255}.${v4 & 255}`
      } else {
        const domain = validateDemoDomain(hostPart)
        if (!domain) throw new Error('目标地址格式无效')
        host = domain
      }
    }
  }

  let srcIp: string | null = null
  let srcIsV6 = false
  if (input.src_ip?.trim()) {
    const srcRaw = input.src_ip.trim()
    const v4 = parseIpv4Number(srcRaw)
    if (v4 !== null) {
      srcIp = `${(v4 >>> 24) & 255}.${(v4 >>> 16) & 255}.${(v4 >>> 8) & 255}.${v4 & 255}`
    } else {
      const v6Bytes = parseIpv6Bytes(srcRaw)
      if (!v6Bytes) throw new Error('来源 IP 格式无效')
      srcIp = formatCanonicalIpv6(v6Bytes)
      srcIsV6 = true
    }
  }
  const network = input.network?.trim() ? input.network.trim().toLowerCase() : null
  if (network && network !== 'tcp' && network !== 'udp') {
    throw new Error('网络协议无效（仅支持 tcp 或 udp）')
  }

  return {
    host,
    ip,
    isV6,
    port: input.dst_port ?? extractedPort,
    process: input.process?.trim() || null,
    srcIp,
    srcIsV6,
    network,
  }
}

function matchDemoPortExpr(port: number, expr: string): boolean {
  for (const rawPart of expr.split('/')) {
    const part = rawPart.trim()
    if (!part) continue
    const dash = part.indexOf('-')
    if (dash > 0) {
      const start = Number(part.slice(0, dash).trim())
      const end = Number(part.slice(dash + 1).trim())
      if (Number.isInteger(start) && Number.isInteger(end) && port >= start && port <= end) return true
    } else if (Number(part) === port) {
      return true
    }
  }
  return false
}

function matchDemoDomainWildcard(host: string, pattern: string): boolean {
  const pat = pattern.trim().replace(/\.+$/, '').toLowerCase()
  if (!pat || !host) return false
  if (pat.startsWith('+.')) {
    const suffix = pat.slice(2)
    return host === suffix || host.endsWith(`.${suffix}`)
  }
  if (pat.startsWith('.')) {
    return host.endsWith(pat)
  }
  const escaped = pat
    .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '[^.]+')
  return new RegExp(`^${escaped}$`, 'i').test(host)
}

function demoProcessBasename(value: string): string {
  const normalized = value.replace(/\\/g, '/')
  const idx = normalized.lastIndexOf('/')
  return idx >= 0 ? normalized.slice(idx + 1) : normalized
}

function evaluateDemoExplicitRule(
  kind: string,
  payload: string,
  target: ParsedDemoRuleTarget,
  modifiers: { noResolve?: boolean; src?: boolean } = {},
): DemoRuleEval {
  const norm = kind.replace(/[^a-z0-9]/gi, '').toLowerCase()
  const trimmed = payload.trim()
  switch (norm) {
    case 'match':
    case 'final':
      return { state: 'matched', subRule: null }
    case 'domain':
      return target.host && target.host === trimmed.replace(/\.+$/, '').toLowerCase()
        ? { state: 'matched', subRule: null }
        : { state: 'not_matched' }
    case 'domainsuffix': {
      if (!target.host) return { state: 'not_matched' }
      const suffix = trimmed.replace(/^\.+/, '').replace(/\.+$/, '').toLowerCase()
      return suffix && (target.host === suffix || target.host.endsWith(`.${suffix}`))
        ? { state: 'matched', subRule: null }
        : { state: 'not_matched' }
    }
    case 'domainkeyword':
      return target.host && trimmed && target.host.includes(trimmed.toLowerCase())
        ? { state: 'matched', subRule: null }
        : { state: 'not_matched' }
    case 'domainwildcard':
      return target.host && matchDemoDomainWildcard(target.host, trimmed)
        ? { state: 'matched', subRule: null }
        : { state: 'not_matched' }
    case 'domainregex':
      if (!target.host) return { state: 'not_matched' }
      try {
        return new RegExp(trimmed, 'i').test(target.host)
          ? { state: 'matched', subRule: null }
          : { state: 'not_matched' }
      } catch {
        return { state: 'not_matched' }
      }
    case 'ipcidr':
    case 'ipcidr6':
      if (modifiers.src) {
        return { state: 'uncertain', reason: '源地址 IP 规则需结合实际来源 IP 判断', providerName: null, needsDns: false }
      }
      if (target.ip) {
        return matchIpCidr(target.ip, target.isV6, trimmed)
          ? { state: 'matched', subRule: null }
          : { state: 'not_matched' }
      }
      if (modifiers.noResolve) return { state: 'not_matched' }
      return {
        state: 'uncertain',
        reason: 'IP-CIDR 规则未设置 no-resolve，域名需先解析 DNS 才能判定',
        providerName: null,
        needsDns: true,
      }
    case 'dstport':
      if (target.port == null) {
        return { state: 'uncertain', reason: '未提供目标端口，无法排除前置端口规则', providerName: null, needsDns: false }
      }
      return matchDemoPortExpr(target.port, trimmed) ? { state: 'matched', subRule: null } : { state: 'not_matched' }
    case 'processname':
      if (!target.process) {
        return { state: 'uncertain', reason: '未提供进程信息，无法排除前置进程规则', providerName: null, needsDns: false }
      }
      return demoProcessBasename(target.process).toLowerCase() === trimmed.toLowerCase() ||
        target.process.toLowerCase() === trimmed.toLowerCase()
        ? { state: 'matched', subRule: null }
        : { state: 'not_matched' }
    case 'processpath': {
      if (!target.process) {
        return { state: 'uncertain', reason: '未提供进程信息，无法排除前置进程规则', providerName: null, needsDns: false }
      }
      const normInput = target.process.replace(/\\/g, '/')
      const normRule = trimmed.replace(/\\/g, '/')
      if (normInput.toLowerCase() === normRule.toLowerCase()) return { state: 'matched', subRule: null }
      if (!normInput.includes('/') && demoProcessBasename(normRule).toLowerCase() === normInput.toLowerCase()) {
        return { state: 'uncertain', reason: '仅提供了进程名，无法完全验证进程路径规则', providerName: null, needsDns: false }
      }
      return { state: 'not_matched' }
    }
    case 'srcipcidr':
      if (!target.srcIp) {
        return { state: 'uncertain', reason: '源地址 IP 规则需结合实际来源 IP 判断', providerName: null, needsDns: false }
      }
      return matchIpCidr(target.srcIp, target.srcIsV6, trimmed)
        ? { state: 'matched', subRule: null }
        : { state: 'not_matched' }
    case 'network':
      if (!target.network) {
        return { state: 'uncertain', reason: '未提供网络协议（TCP/UDP），无法排除前置网络规则', providerName: null, needsDns: false }
      }
      return target.network === trimmed.toLowerCase()
        ? { state: 'matched', subRule: null }
        : { state: 'not_matched' }
    case 'geosite':
      if (!target.host) return { state: 'not_matched' }
      return { state: 'uncertain', reason: `GEOSITE,${trimmed} 需内核查询 GeoSite 数据库判定`, providerName: null, needsDns: false }
    case 'geoip': {
      if (modifiers.src) {
        return { state: 'uncertain', reason: '源地址 GEOIP 规则需结合实际来源 IP 判断', providerName: null, needsDns: false }
      }
      if (target.ip) {
        const code = trimmed.toUpperCase()
        if (code === 'LAN' || code === 'PRIVATE') {
          const isLan =
            matchIpCidr(target.ip, target.isV6, '10.0.0.0/8') ||
            matchIpCidr(target.ip, target.isV6, '172.16.0.0/12') ||
            matchIpCidr(target.ip, target.isV6, '192.168.0.0/16') ||
            matchIpCidr(target.ip, target.isV6, '127.0.0.0/8')
          return isLan ? { state: 'matched', subRule: null } : { state: 'not_matched' }
        }
        if (code === 'CN' && (target.ip === '114.114.114.114' || target.ip === '223.5.5.5')) {
          return { state: 'matched', subRule: null }
        }
        return { state: 'uncertain', reason: `GEOIP,${trimmed} 需内核查询 GeoIP 数据库判定`, providerName: null, needsDns: false }
      }
      if (modifiers.noResolve) return { state: 'not_matched' }
      return {
        state: 'uncertain',
        reason: `GEOIP,${trimmed} 未设置 no-resolve，域名需先解析 DNS 并查询 GeoIP 数据库`,
        providerName: null,
        needsDns: true,
      }
    }
    default:
      return { state: 'uncertain', reason: `规则 ${kind} 依赖运行时连接上下文，无法静态排除`, providerName: null, needsDns: false }
  }
}

function evaluateDemoRuleProvider(
  name: string,
  providerRows: ProviderRow[],
  target: ParsedDemoRuleTarget,
): DemoRuleEval {
  const provider = providerRows.find((item) => item.kind === 'rule' && item.name === name)
  if (!provider) {
    return {
      state: 'uncertain',
      reason: `当前配置里没有找到规则集 ${name} 的定义`,
      providerName: name,
      needsDns: false,
    }
  }
  const behavior = provider.behavior.toLowerCase()
  if (provider.vehicle === 'Inline' || name === 'private') {
    const inlineRules = [
      'DOMAIN-SUFFIX,local',
      'DOMAIN-SUFFIX,lan',
      'IP-CIDR,10.0.0.0/8',
      'IP-CIDR,172.16.0.0/12',
      'IP-CIDR,192.168.0.0/16',
      'IP-CIDR,127.0.0.0/8',
    ]
    let uncertain: DemoRuleEval | null = null
    for (const line of inlineRules) {
      const [subKind, subPayload] = line.split(',')
      if (!subKind || !subPayload) continue
      const res = evaluateDemoExplicitRule(subKind, subPayload, target)
      if (res.state === 'matched') return { state: 'matched', subRule: line }
      if (res.state === 'uncertain' && !uncertain) {
        uncertain = { ...res, providerName: name }
      }
    }
    return uncertain ?? { state: 'not_matched' }
  }
  if (behavior === 'domain' && provider.format === 'MrsRule') {
    if (!target.host) return { state: 'not_matched' }
    const match = /^(?:.+\.)?site(\d{6})\.cn$/i.exec(target.host)
    if (match) {
      const idx = Number(match[1])
      if (Number.isInteger(idx) && idx >= 0 && idx < provider.count) {
        const subRule = `${idx % 3 ? '+.' : ''}site${match[1]}.cn`
        if (idx % 3 !== 0 || target.host === `site${match[1]}.cn`) {
          return { state: 'matched', subRule }
        }
      }
    }
    return { state: 'not_matched' }
  }
  if (behavior === 'ipcidr') {
    if (!target.ip) {
      return {
        state: 'uncertain',
        reason: `规则集 ${name} 为 IP 规则集且未设置 no-resolve，域名需先解析 DNS 才能判定`,
        providerName: name,
        needsDns: true,
      }
    }
    for (let i = 0; i < provider.count; i++) {
      const cidr = `91.108.${4 + i}.0/22`
      if (matchIpCidr(target.ip, target.isV6, cidr)) {
        return { state: 'matched', subRule: cidr }
      }
    }
    return { state: 'not_matched' }
  }
  return {
    state: 'uncertain',
    reason: `规则集 ${name} 尚未下载或无法读取本地缓存，请先在外部资源页更新`,
    providerName: name,
    needsDns: false,
  }
}

function evaluateDemoRuleMatch(
  rows: RuleRow[],
  disabledRules: Set<string>,
  providerRows: ProviderRow[],
  input: RuleMatchInput,
): RuleMatchResult {
  const target = parseDemoRuleTarget(input)
  let dnsUsed = false
  let fakeIpDetected = false
  const resolvedIps: string[] = []
  if (input.resolve_dns && target.host && !target.ip) {
    dnsUsed = true
    if (target.host.endsWith('.fakeip.test')) {
      fakeIpDetected = true
      resolvedIps.push('198.18.0.10')
    } else if (target.host.endsWith('.cn') || target.host.includes('bilibili')) {
      target.ip = '114.114.114.114'
      resolvedIps.push('114.114.114.114')
    } else {
      target.ip = '93.184.215.14'
      resolvedIps.push('93.184.215.14')
    }
  }
  let matched: RuleMatchHit | null = null
  const skipped_disabled: RuleMatchCandidate[] = []
  const preceding_uncertain: RuleMatchUncertain[] = []

  for (let rowIndex = 0; rowIndex < rows.length; rowIndex++) {
    const row = rows[rowIndex]!
    const disabled = row.key !== null && disabledRules.has(row.key)
    const normKind = row.kind.replace(/[^a-z0-9]/gi, '').toLowerCase()
    const evalResult =
      normKind === 'ruleset'
        ? evaluateDemoRuleProvider(row.payload, providerRows, target)
        : evaluateDemoExplicitRule(row.kind, row.payload, target)

    if (disabled) {
      if (evalResult.state === 'matched') {
        skipped_disabled.push({
          row_index: rowIndex,
          rule_key: row.key,
          kind: row.kind,
          payload: row.payload,
          proxy: row.proxy,
          sub_rule: evalResult.subRule,
        })
      }
      continue
    }

    if (evalResult.state === 'matched') {
      matched = {
        row_index: rowIndex,
        rule_key: row.key,
        kind: row.kind,
        payload: row.payload,
        proxy: row.proxy,
        sub_rule: evalResult.subRule,
      }
      break
    }

    if (evalResult.state === 'uncertain') {
      preceding_uncertain.push({
        row_index: rowIndex,
        rule_key: row.key,
        kind: row.kind,
        payload: row.payload,
        proxy: row.proxy,
        reason: evalResult.reason,
        provider_name: evalResult.providerName,
        needs_dns: evalResult.needsDns,
      })
    }
  }

  return {
    normalized_host: target.host,
    normalized_ip: target.ip,
    effective_port: target.port,
    effective_process: target.process,
    effective_src_ip: target.srcIp,
    effective_network: target.network,
    matched,
    skipped_disabled,
    preceding_uncertain,
    dns_used: dnsUsed,
    resolved_ips: resolvedIps,
    fake_ip_detected: fakeIpDetected,
  }
}

const DEMO_ENCRYPTED_CIPHER = 'age-scrypt-v1'
const DEMO_AGE_HEADER = '-----BEGIN AGE ENCRYPTED FILE-----'
const DEMO_AGE_FOOTER = '-----END AGE ENCRYPTED FILE-----'
const DEMO_ENVELOPE_MAGIC = new Uint8Array([0x42, 0x4c, 0x57, 0x32]) // "BLW2"

function fnv1a32(bytes: Uint8Array, seed = 0x811c9dc5): number {
  let hash = seed >>> 0
  for (let i = 0; i < bytes.length; i += 1) {
    hash ^= bytes[i]!
    hash = Math.imul(hash, 0x01000193) >>> 0
  }
  return hash >>> 0
}

function writeU32(target: Uint8Array, offset: number, value: number) {
  target[offset] = (value >>> 24) & 0xff
  target[offset + 1] = (value >>> 16) & 0xff
  target[offset + 2] = (value >>> 8) & 0xff
  target[offset + 3] = value & 0xff
}

function readU32(source: Uint8Array, offset: number): number {
  return (
    ((source[offset]! << 24) |
      (source[offset + 1]! << 16) |
      (source[offset + 2]! << 8) |
      source[offset + 3]!) >>>
    0
  )
}

function demoXorBytes(bytes: Uint8Array, passphrase: string): Uint8Array {
  const keyBytes = new TextEncoder().encode(passphrase)
  let state = fnv1a32(keyBytes, 0x9e3779b9) || 0x13579bdf
  const out = new Uint8Array(bytes.length)
  for (let i = 0; i < bytes.length; i += 1) {
    state ^= state << 13
    state ^= state >>> 17
    state ^= state << 5
    state >>>= 0
    out[i] = bytes[i]! ^ ((state + keyBytes[i % keyBytes.length]!) & 0xff)
  }
  return out
}

function demoAuthTag(masked: Uint8Array, passphrase: string): number {
  const passBytes = new TextEncoder().encode(passphrase)
  const seed = fnv1a32(passBytes, 0x243f6a88)
  return fnv1a32(masked, seed ^ 0x85a308d3)
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = ''
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!)
  }
  return btoa(binary)
}

function base64ToBytes(encoded: string): Uint8Array | null {
  const compact = encoded.replace(/\s+/g, '')
  if (!compact || !/^[A-Za-z0-9+/=]+$/.test(compact)) return null
  try {
    const binary = atob(compact)
    const bytes = new Uint8Array(binary.length)
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i)
    }
    return bytes
  } catch {
    return null
  }
}

function parseDemoArmoredBytes(payload: string): Uint8Array | null {
  const trimmed = payload.trim()
  if (!trimmed.startsWith(DEMO_AGE_HEADER) || !trimmed.endsWith(DEMO_AGE_FOOTER)) return null
  const body = trimmed.slice(DEMO_AGE_HEADER.length, trimmed.length - DEMO_AGE_FOOTER.length).trim()
  const bytes = base64ToBytes(body)
  if (!bytes || bytes.length < 12) return null
  for (let i = 0; i < 4; i += 1) {
    if (bytes[i] !== DEMO_ENVELOPE_MAGIC[i]) return null
  }
  const storedBodyHash = readU32(bytes, 4)
  const masked = bytes.subarray(12)
  if (fnv1a32(masked) !== storedBodyHash) return null
  return bytes
}

function validateDemoArmoredPayload(payload: string): void {
  if (!parseDemoArmoredBytes(payload)) {
    throw new Error('备份文件已损坏，无法恢复')
  }
}

function decryptDemoPayload(
  payload: string,
  passphrase: string,
  wrongPassError: string,
  damagedError: string,
): string {
  const bytes = parseDemoArmoredBytes(payload)
  if (!bytes) throw new Error(damagedError)
  const storedAuthTag = readU32(bytes, 8)
  const masked = bytes.subarray(12)
  if (demoAuthTag(masked, passphrase) !== storedAuthTag) {
    throw new Error(wrongPassError)
  }
  const plainBytes = demoXorBytes(masked, passphrase)
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(plainBytes)
  } catch {
    throw new Error(damagedError)
  }
}

/**
 * Wrap a v1 plaintext backup JSON string into a v2 encrypted demo envelope
 * mirroring `src-tauri/src/backup.rs` (zero plaintext leakage, outer metadata
 * intact, distinct wrong-passphrase vs tampered-payload rejection).
 */
export function encryptDemoBackupText(plainJson: string, passphrase: string): string {
  if (!passphrase) throw new Error('请输入备份口令后再加密')
  let meta: Record<string, unknown> = {}
  try {
    const parsed = JSON.parse(plainJson)
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      meta = parsed as Record<string, unknown>
    }
  } catch {
    throw new Error('备份文件已损坏，无法恢复')
  }
  const plainBytes = new TextEncoder().encode(plainJson)
  const masked = demoXorBytes(plainBytes, passphrase)
  const packed = new Uint8Array(12 + masked.length)
  packed.set(DEMO_ENVELOPE_MAGIC, 0)
  writeU32(packed, 4, fnv1a32(masked))
  writeU32(packed, 8, demoAuthTag(masked, passphrase))
  packed.set(masked, 12)
  const b64 = bytesToBase64(packed)
  const wrapped = b64.match(/.{1,64}/g)?.join('\n') ?? b64
  const payload = `${DEMO_AGE_HEADER}\n${wrapped}\n${DEMO_AGE_FOOTER}\n`
  return JSON.stringify(
    {
      format: 'billow-backup',
      version: 2,
      encrypted: true,
      cipher: DEMO_ENCRYPTED_CIPHER,
      app_version: typeof meta.app_version === 'string' ? meta.app_version : '0.2.0',
      platform: typeof meta.platform === 'string' ? meta.platform : 'desktop',
      device: typeof meta.device === 'string' ? meta.device : 'demo',
      created_ms: typeof meta.created_ms === 'number' ? meta.created_ms : Date.now(),
      payload,
    },
    null,
    2,
  )
}

function parseDemoInstallLink(
  raw: string,
): { ok: true; url: string; name: string | null } | { ok: false; error: string } {
  const trimmed = raw.trim()
  const match = trimmed.match(/^(billow|clash):\/\//i)
  if (!match) return { ok: false, error: '导入链接格式无效' }
  const rest = trimmed.slice(match[0].length)
  const qIndex = rest.indexOf('?')
  if (qIndex < 0) return { ok: false, error: '导入链接缺少订阅地址' }
  const host = rest.slice(0, qIndex).replace(/\/+$/, '').toLowerCase()
  if (host !== 'install-config') return { ok: false, error: '不支持的导入链接类型' }
  const query = rest.slice(qIndex + 1).split('#', 1)[0] ?? ''
  const urls: string[] = []
  let name: string | null = null
  const decode = (value: string, plusAsSpace: boolean) => {
    const input = plusAsSpace ? value.replace(/\+/g, ' ') : value
    try {
      return decodeURIComponent(input)
    } catch {
      return input
    }
  }
  for (const pair of query.split('&')) {
    if (!pair) continue
    const eq = pair.indexOf('=')
    const key = (eq >= 0 ? pair.slice(0, eq) : pair).toLowerCase()
    const rawVal = eq >= 0 ? pair.slice(eq + 1) : ''
    if (key === 'url') {
      urls.push(decode(rawVal, false).trim())
    } else if (key === 'name' && name === null) {
      const cleaned = decode(rawVal, true).trim().replace(/[/\\\r\n]/g, '').slice(0, 80)
      if (cleaned) name = cleaned
    }
  }
  if (urls.length !== 1) return { ok: false, error: '导入链接必须包含唯一的订阅地址' }
  const targetUrl = urls[0]!
  if (!/^https?:\/\//i.test(targetUrl)) {
    return { ok: false, error: '订阅地址必须以 http:// 或 https:// 开头' }
  }
  if (!parseHttpUrl(targetUrl)) return { ok: false, error: '订阅链接不可用' }
  return { ok: true, url: targetUrl, name }
}

function formatDemoHost(host: string): string {
  return host.includes(':') && !host.startsWith('[') ? `[${host}]` : host
}

function redactDemoAuthKeyText(input: string): { text: string; redacted: boolean } {
  let out = input.replace(/tskey-[A-Za-z0-9_-]+/gi, '••••')
  out = out.replace(
    /(\b['"]?auth[-_]key['"]?\s*[:=]\s*)(?:"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s,}\];#]+)/gi,
    (full, prefix: string) => {
      const val = full.slice(prefix.length).trim()
      if (!val || val === '""' || val === "''" || val === '••••' || val === '"••••"' || val === "'••••'") {
        return full
      }
      return `${prefix}••••`
    },
  )
  return { text: out, redacted: out !== input }
}

function serializeDemoCustomNodeShare(node: CustomNode): CustomNodeShare {
  const fields = parseSimpleYamlMap(node.raw_yaml) ?? {}
  const protocol = (node.protocol || fields.type || '').trim().toLowerCase()
  const server = (fields.server ?? '').trim()
  const port = Number.parseInt(fields.port ?? '', 10)
  const { text: redactedYaml, redacted: hasSecret } = redactDemoAuthKeyText(node.raw_yaml)
  const fallback = (reason: string): CustomNodeShare => ({
    id: node.id,
    name: node.name,
    protocol,
    uri: null,
    reason,
    yaml: redactedYaml,
    has_secret: hasSecret,
  })
  if (protocol === 'tailscale') {
    return fallback('Tailscale 协议暂不支持导出为标准 URI，请改为复制已脱敏 YAML')
  }
  if (!server || !Number.isInteger(port) || port < 1 || port > 65535) {
    return fallback('节点缺少有效的服务器或端口，请改为复制节点 YAML')
  }
  const host = formatDemoHost(server)
  const tag = encodeURIComponent(node.name)
  const params = new URLSearchParams()
  const addSniAndInsecure = () => {
    const sni = fields.sni || fields.servername
    if (sni) params.set('sni', sni)
    if (fields['skip-cert-verify'] === 'true') params.set('insecure', '1')
  }
  const suffix = () => {
    const qs = params.toString()
    return `${qs ? `?${qs}` : ''}#${tag}`
  }

  switch (protocol) {
    case 'ss': {
      const cipher = fields.cipher || 'aes-256-gcm'
      const password = fields.password || ''
      const userInfo = bytesToBase64(new TextEncoder().encode(`${cipher}:${password}`))
      return {
        id: node.id,
        name: node.name,
        protocol,
        uri: `ss://${userInfo}@${host}:${port}#${tag}`,
        reason: null,
        yaml: node.raw_yaml,
      }
    }
    case 'vmess': {
      const payload = {
        v: '2',
        ps: node.name,
        add: server,
        port: String(port),
        id: fields.uuid || '',
        aid: fields.alterId || '0',
        scy: fields.cipher || 'auto',
        net: fields.network || 'tcp',
        tls: fields.tls === 'true' ? 'tls' : '',
        sni: fields.servername || fields.sni || '',
      }
      const b64 = bytesToBase64(new TextEncoder().encode(JSON.stringify(payload)))
      return {
        id: node.id,
        name: node.name,
        protocol,
        uri: `vmess://${b64}`,
        reason: null,
        yaml: node.raw_yaml,
      }
    }
    case 'vless': {
      const uuid = encodeURIComponent(fields.uuid || '')
      if (fields.flow) params.set('flow', fields.flow)
      if (fields.network) params.set('type', fields.network)
      if (fields.tls === 'true') params.set('security', 'tls')
      addSniAndInsecure()
      return {
        id: node.id,
        name: node.name,
        protocol,
        uri: `vless://${uuid}@${host}:${port}${suffix()}`,
        reason: null,
        yaml: node.raw_yaml,
      }
    }
    case 'trojan': {
      const password = encodeURIComponent(fields.password || '')
      addSniAndInsecure()
      return {
        id: node.id,
        name: node.name,
        protocol,
        uri: `trojan://${password}@${host}:${port}${suffix()}`,
        reason: null,
        yaml: node.raw_yaml,
      }
    }
    case 'hysteria':
    case 'hysteria2':
    case 'hy2': {
      const scheme = protocol === 'hysteria' ? 'hysteria' : 'hysteria2'
      const auth = encodeURIComponent(fields.password || fields['auth-str'] || '')
      addSniAndInsecure()
      const userPart = auth ? `${auth}@` : ''
      return {
        id: node.id,
        name: node.name,
        protocol,
        uri: `${scheme}://${userPart}${host}:${port}${suffix()}`,
        reason: null,
        yaml: node.raw_yaml,
      }
    }
    case 'tuic': {
      const uuid = encodeURIComponent(fields.uuid || '')
      const password = encodeURIComponent(fields.password || '')
      addSniAndInsecure()
      return {
        id: node.id,
        name: node.name,
        protocol,
        uri: `tuic://${uuid}:${password}@${host}:${port}${suffix()}`,
        reason: null,
        yaml: node.raw_yaml,
      }
    }
    case 'anytls': {
      const password = encodeURIComponent(fields.password || '')
      addSniAndInsecure()
      return {
        id: node.id,
        name: node.name,
        protocol,
        uri: `anytls://${password}@${host}:${port}${suffix()}`,
        reason: null,
        yaml: node.raw_yaml,
      }
    }
    case 'socks5':
    case 'http':
    case 'https': {
      const scheme = protocol === 'http' && fields.tls === 'true' ? 'https' : protocol
      const user = fields.username ? encodeURIComponent(fields.username) : ''
      const pass = fields.password ? encodeURIComponent(fields.password) : ''
      const auth = user || pass ? `${user}:${pass}@` : ''
      return {
        id: node.id,
        name: node.name,
        protocol,
        uri: `${scheme}://${auth}${host}:${port}#${tag}`,
        reason: null,
        yaml: node.raw_yaml,
      }
    }
    default:
      return fallback(`当前协议（${protocol || 'unknown'}）暂不支持导出为标准 URI，请改为复制节点 YAML`)
  }
}
