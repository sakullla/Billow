import { computed, inject, reactive, ref, shallowRef, watch, type InjectionKey } from 'vue'
import { inTauri, type Backend, type NodeTestEvent, type RulesSnapshot } from './backend'
import { createAppUpdater, nativeUpdateDriver } from './appUpdate'
import { createNodeIndex, formatKernelVersion, hostOf } from './format'
import { applyLocale, normalizeLanguage, normalizeLocale, t, tr } from './i18n'
import {
  entryOf,
  inReturnTarget,
  isTabbedPage,
  PAGE_TABS,
  PAGES,
  readPlaces,
  rememberPlaces,
  resolveTarget,
  samePlace,
  startPlace,
  type NavTarget,
  type PageId,
  type PageTabId,
  type PageTabs,
  type Place,
  type ProfilesTab,
  type ReturnTarget,
  type RulesTab,
  type TabbedPage,
} from './navigation'
import { runPool } from './pool'
import {
  serviceFailure,
  serviceFailureText,
  serviceProgress,
  serviceReady,
  type ServiceAction,
  type ServiceFailure,
  type ServiceStage,
} from './serviceRepair'
import {
  FAVORITE_NODES_MIGRATED_KEY,
  HOME_PINNED_GROUPS_MIGRATED_KEY,
  collectFailedNodeNames,
  getGroupFavorites,
  hasAnyFavoriteNodes,
  isFavoriteNode as isFavoriteNodeInMap,
  loadFavoriteNodes,
  loadHomePinnedGroups,
  normalizeFavoriteNodes,
  normalizeHomePinnedGroups,
  saveFavoriteNodes,
  saveHomePinnedGroups,
  toPlainFavoriteNodes,
  toggleFavoriteNode as toggleFavoriteNodeInMap,
  toggleHomePinnedGroup as toggleHomePinnedGroupInList,
  type FavoriteNodesMap,
} from './proxyFilters'
import { entryById, SETTINGS_CATEGORIES, SETTINGS_TAB_ALIASES } from './settings/catalog'
import { isCancellation } from './toolResults'
import { haptic } from './ui/haptics'
import { findDuplicateVisualRule } from './visualRules'
import {
  DEFAULT_SPLIT_LANE_PRESETS,
  defaultAppRoutingConfig,
  defaultCliShimsConfig,
  defaultExitGuardView,
  defaultHomeLayout,
  defaultLanGuardView,
  defaultMcpStatusView,
  defaultSyncStatus,
  defaultWebsiteCheckTargets,
  defaultWifiSceneStatus,
  dnsHostOf,
  emptySnapshot,
  formatVisualRuleLine,
  normalizeHomeLayout,
  normalizePalette,
  normalizeWebsiteCheckTargets,
  PALETTES,
  visualRuleSupportsNoResolve,
  type AppInfo,
  type AppRoutingConfig,
  type AppRoutingView,
  type BackupCategory,
  type BackupDiffSummary,
  type BandwidthBatchOptions,
  type BandwidthBatchProgress,
  type BandwidthBatchResult,
  type BandwidthTestOptions,
  type BandwidthTestProgress,
  type BandwidthTestResult,
  type CliShimDoctorReport,
  type CliShimsConfig,
  type CliShimSyncResult,
  type ClosedConnectionRow,
  type ConnectionDiagnosticsQuery,
  type ConnectionDiagnosticsSnapshotView,
  type ConnectionRow,
  type CuratedRulePack,
  type CustomInbound,
  type CustomNodeDelayResult,
  type CustomNodeShare,
  type CustomNodesImportResult,
  type DelayKind,
  type DesktopAppSplit,
  type DesktopInstalledApp,
  type DesktopInstalledAppList,
  type DesktopProcessList,
  type DialerTarget,
  type DnsCompareResult,
  type DnsQueryChoice,
  type DnsQueryType,
  type EnginesState,
  type ExitGuardConfig,
  type ExitGuardView,
  type FirewallDriftReport,
  type FirewallSyncResult,
  type FullOverridePreview,
  type HomeLayoutConfig,
  type LanGuardSettings,
  type LanGuardView,
  type McpAuditEntry,
  type McpConfigUpdate,
  type McpConfirmRequest,
  type McpStatusView,
  type McpTokenResetView,
  type NetworkContext,
  type NodeDelaySample,
  type PersistentKillSwitchStatus,
  type ProcessTreeSnapshotView,
  type ResolvedAppTarget,
  type RestoreJournal,
  type SplitLanePresetInfo,
  type UnlockAllReport,
  type WebsiteCheckTarget,
  type WebsiteProbeItemEvent,
  type WslInboundConfig,
  type WslStatus,
  type WebsiteProbeResult,
  type IosEngineState,
  type IosVpnStatus,
  type ExitIpInfo,
  type KernelChannel,
  type KernelEngine,
  type KernelSettings,
  type KernelStatus,
  type LandingRule,
  type LinuxTunStatus,
  type Mode,
  type NodeDetailView,
  type NodeGroup,
  type NodeServiceProbeResult,
  type PalettePreference,
  type ProfileNameConflictPolicy,
  type RuleMatchInput,
  type RuleMatchResult,
  type RuntimeLogLevel,
  type RuntimeLogLevelResult,
  type SaveCompositeProfileInput,
  type SaveCustomNodeInput,
  type SaveOverrideItemInput,
  type ShellState,
  type Snapshot,
  type SnapshotDiffView,
  type SnapshotMeta,
  type SyncConflictResolution,
  type SyncStatus,
  type TailscaleLogoutResult,
  type TailscalePingResult,
  type TailscaleStatus,
  type ThemePreference,
  type LanguagePreference,
  type AppMode,
  type TrafficDetailKind,
  type TrafficDetailView,
  type TrafficHistoryView,
  type TrafficRange,
  type InsightsView,
  type KillSwitchStatus,
  type LeakReport,
  type LeakTestItemEvent,
  type ServiceProbeItemEvent,
  type ServiceProbeResult,
  type VisualProvidersState,
  type VisualRule,
  type VisualRulesPreview,
  type WifiSceneSettings,
  type WifiSceneStatus,
  type WinServiceStatus,
} from './types'

export { formatVisualRuleLine, visualRuleSupportsNoResolve }

export { PAGES, type PageId }

/**
 * Settings panes. `home` is the phone's category list; desktop Settings shows the
 * general page for it. `behavior` is the legacy name of `nodes` (节点与订阅) and stays accepted.
 */
export type SettingsTab =
  | 'home'
  | 'general'
  | 'appearance'
  | 'stats'
  | 'proxy'
  | 'tun'
  | 'network'
  | 'nodes'
  | 'behavior'
  | 'dns'
  | 'tailscale'
  | 'developer'
  | 'kernel'
  | 'backup'
  | 'about'

export interface DesktopAppIconLookup {
  processNames?: readonly string[]
  processPaths?: readonly string[]
  msixPackageFamilies?: readonly string[]
  processName?: string | null
  processPath?: string | null
  packageFamily?: string | null
}

export { SETTINGS_TAB_ALIASES }

/** Tabs the settings catalog can show: category ids plus the panes they contain. */
function catalogKnowsTab(tab: SettingsTab): boolean {
  if (tab === 'home') return true
  return SETTINGS_CATEGORIES.some((category) => category.id === tab || (category.panes as readonly string[]).includes(tab))
}

/**
 * The tab `openSettings(tab, focus)` lands on. A focus id wins: the catalog
 * entry that owns the row decides the page, so callers holding an outdated tab
 * still reach the row. Otherwise legacy aliases map to their new tab whenever
 * the catalog shows it, and anything else is kept as given.
 */
export function resolveSettingsTab(tab: SettingsTab, focus?: string | null): SettingsTab {
  const owner = focus ? entryById(focus)?.tab : undefined
  if (owner && catalogKnowsTab(owner)) return owner
  const alias = SETTINGS_TAB_ALIASES[tab]
  if (alias && catalogKnowsTab(alias)) return alias
  return tab
}
export type ConfigViewTab = 'overview' | 'yaml'

/** Network check dialog tabs (R1, R2). */
export type NetworkCheckTab = 'services' | 'leak'

export interface NetworkCheckRequest {
  /** Changes on every open, so a repeated request restarts the dialog. */
  id: number
  tab: NetworkCheckTab
  /** Nodes to probe one by one; empty checks the current exit. */
  nodes: string[]
  /** Group or node name shown in the dialog title. */
  label: string | null
}

/** Cross-page launch signal for ProfilesView modals and sub-panels (R3, R8). */
export type ProfilesActionKind =
  | 'visual-rules'
  | 'override-library'
  | 'snapshots'
  | 'custom-nodes'
  | 'composite'

export interface ProfilesActionRequest {
  id: number
  action: ProfilesActionKind
  profileId?: string | null
}

/** Cross-page launch signal for RulesView rule tester (R3, R4). */
export interface RulesMatcherRequest {
  id: number
  target?: string | null
  dstPort?: number | null
  process?: string | null
  srcIp?: string | null
  network?: string | null
  resolveDns?: boolean
}

/** Optional prefill forwarded when jumping to RulesView's Custom Rules tab (R4). */
export interface RulesVisualPrefill {
  rule_type?: import('./types').VisualRuleType
  value?: string
  policy?: string
  no_resolve?: boolean
  note?: string
}

/** Cross-page launch signal for RulesView tab switching (R4). */
export interface RulesActionRequest {
  id: number
  tab: RulesTab
  profileId?: string | null
  prefill?: RulesVisualPrefill | null
  /** Open this existing custom rule for editing instead of a new one (R10). */
  editRuleId?: string | null
}

/** Asked before the current page or tab is left; return false to hold navigation until `proceed()` runs. */
export type LeaveGuard = (proceed: () => void) => boolean

/** Cross-page launch signal for the lazily loaded BandwidthTestDialog (R8, R10). */
export interface BandwidthTestRequest {
  id: number
  node: string | null
  /** Optional multi-node batch list for sequential bandwidth testing (R10). */
  nodes?: string[] | null
  label: string | null
  /** Start right away: the user chose "start", not just "open". */
  start: boolean
}

/** Cross-page launch signal for the Troubleshooting panel (R3). */
export interface TroubleshootingRequest {
  id: number
  /** Run the whole check right away. */
  start: boolean
}

const BANDWIDTH_CANCEL_RETRY_MS = 500

/** Also works on plain HTTP, where browsers leave out `randomUUID`. */
function randomId(): string {
  if (typeof crypto.randomUUID === 'function') return crypto.randomUUID()
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, '0')).join('')
}

const CONFIG_TAB_KEY = 'billow.configTab'
const CUSTOM_NODES_ENABLED_KEY = 'billow.customNodesEnabled'
const TAILSCALE_ENABLED_KEY = 'billow.tailscale.enabled'
const TAILSCALE_FOCUS_IDS = new Set(['tailscale', 'tailscale-routing', 'tailscale-peers', 'tailscale-coexistence'])

export function readConfigTab(): ConfigViewTab {
  try {
    return localStorage.getItem(CONFIG_TAB_KEY) === 'yaml' ? 'yaml' : 'overview'
  } catch {
    return 'overview'
  }
}
export function rememberConfigTab(tab: ConfigViewTab) {
  try {
    localStorage.setItem(CONFIG_TAB_KEY, tab)
  } catch {
    /* storage unavailable */
  }
}
export function readCustomNodesEnabled(): boolean {
  try {
    return localStorage.getItem(CUSTOM_NODES_ENABLED_KEY) !== 'false'
  } catch {
    return true
  }
}
export function rememberCustomNodesEnabled(enabled: boolean) {
  try {
    localStorage.setItem(CUSTOM_NODES_ENABLED_KEY, enabled ? 'true' : 'false')
  } catch {
    /* storage unavailable */
  }
}
export function readTailscaleEnabledPreference(): boolean | null {
  try {
    const raw = localStorage.getItem(TAILSCALE_ENABLED_KEY)
    if (raw === 'true') return true
    if (raw === 'false') return false
    return null
  } catch {
    return null
  }
}
export function readTailscaleEnabled(): boolean {
  return readTailscaleEnabledPreference() === true
}
export function rememberTailscaleEnabled(enabled: boolean) {
  try {
    localStorage.setItem(TAILSCALE_ENABLED_KEY, enabled ? 'true' : 'false')
  } catch {
    /* storage unavailable */
  }
}
export function hasConfiguredTailscale(snap: Snapshot): boolean {
  return (
    snap.custom_nodes.nodes.some((node) => node.protocol.toLowerCase() === 'tailscale') ||
    Boolean(snap.settings.tailscale_routing?.enabled) ||
    Boolean((snap.settings.system_proxy?.tailscale_bypass || '').trim())
  )
}
export function hasActiveTailscaleConfig(snap: Snapshot): boolean {
  return (
    snap.custom_nodes.nodes.some((node) => node.protocol.toLowerCase() === 'tailscale' && node.enabled) ||
    Boolean(snap.settings.tailscale_routing?.enabled) ||
    Boolean((snap.settings.system_proxy?.tailscale_bypass || '').trim())
  )
}
export interface ToastAction {
  label: string
  onClick: () => void
}

export interface ToastOptions {
  action?: ToastAction
  dedupe?: boolean
}

export interface Toast {
  id: number
  tone: 'info' | 'success' | 'error'
  text: string
  action?: ToastAction
}

/** The home-level action behind the last failure banner, so "重试" repeats it (R24). */
export type HomeAction =
  | { kind: 'connect' }
  | { kind: 'disconnect' }
  | { kind: 'takeover'; target: 'system_proxy' | 'tun'; on: boolean }
  | { kind: 'mode'; mode: Mode }

/** One node result kept locally while a test runs, so rows update before the next snapshot. */
export interface NodeTestResult {
  delay: number | null
  failed: boolean
  delay_kind?: DelayKind | null
}

/** Per-card subscription update state; lives in the store so it survives page switches (R27). */
export interface ProfileUpdateState {
  state: 'updating' | 'success' | 'failure'
  reason: string | null
  attemptedMs?: number
}

/** Completed/total/failed counts for the sequential update-all run (R27, R29). */
export interface ProfileRefreshProgress {
  done: number
  total: number
  failed: number
}

export type ConnectionRouteFilter = 'all' | 'proxy' | 'direct' | 'reject'
export type ConnectionProtocolFilter = 'all' | 'tcp' | 'udp'

/** Saved ConnectionsView state when drilling into a proxy group, rule-set or rule matcher (R4, R5). */
export interface ConnectionReturnState {
  sessionId: number
  targetPage: ReturnTarget
  tab: 'active' | 'closed'
  query: string
  routeFilter: ConnectionRouteFilter
  protocolFilter?: ConnectionProtocolFilter
  activeOnly?: boolean
  quickProcess?: string | null
  quickHost?: string | null
  sortKey: 'time' | 'speed' | 'download' | 'upload' | 'host'
  sortDir: 'asc' | 'desc'
  listScrollTop: number
  paused: boolean
  pausedAt: number | null
  frozenRows: ConnectionRow[]
  frozenIds: string[]
  frozenTotal: number
  frozenUp: number | null
  frozenDown: number | null
  connectionKey: string | null
  detailFromClosed: boolean
  rulePolicy: string
}

/** Saved RulesView state when drilling into a rule-set, proxy group, or hit connections (R5, R9). */
export interface RuleReturnState {
  sessionId: number
  profileId: string | null
  targetPage: 'resources' | 'proxies' | 'connections'
  query: string
  kindFilter: string
  proxyFilter: string
  disabledOnly: boolean
  listScrollTop: number
  limit: number
  matcherOpen: boolean
  matchTarget: string
  matchPort: string
  matchProcess: string
  sort: 'order' | 'hits'
  matchSrcIp: string
  matchNetwork: '' | 'tcp' | 'udp'
  matchResolveDns: boolean
  matchExtraOpen: boolean
  matchResult: RuleMatchResult | null
}

/** One-shot cross-page diagnostic handoff payload (R5, R9). */
export type DiagnosticTarget =
  | {
      kind: 'rule-match'
      target: string
      dstPort: number | null
      process: string | null
    }
  | {
      kind: 'connection-search'
      query: string
      rule?: string | null
    }
  | {
      kind: 'log-search'
      query: string
    }

/** One bounded in-memory DNS query history record for the current session (R8, R10). */
export interface DnsHistoryItem {
  name: string
  qtype: DnsQueryChoice
  time_ms: number
}

/** Options for triggering an exit IP query (R5). */
export interface ExitIpQueryOptions {
  manual?: boolean
  again?: boolean
}

const HISTORY = 60
const MAX_CLOSED_CONNECTIONS = 200
const MAX_DNS_HISTORY = 20

// OS night mode reported by a native shell whose WebView cannot track it through
// `prefers-color-scheme` (Android keeps the scheme it started with). Null = trust CSS.
let nativeSystemDark: boolean | null = null
let appliedTheme: ThemePreference = 'system'

export function applyTheme(preference: ThemePreference) {
  appliedTheme = preference
  const root = document.documentElement
  const effective = preference === 'system' && nativeSystemDark !== null ? (nativeSystemDark ? 'dark' : 'light') : preference
  if (effective === 'system') root.removeAttribute('data-theme')
  else root.setAttribute('data-theme', effective)
}

/** Pin the 'system' theme to the OS mode reported natively; null returns to the media query. */
export function setNativeSystemDark(dark: boolean | null) {
  nativeSystemDark = dark
  applyTheme(appliedTheme)
}

export function applyPalette(preference: PalettePreference) {
  const root = document.documentElement
  const next = normalizePalette(preference)
  if (next === 'sapphire') root.removeAttribute('data-palette')
  else root.setAttribute('data-palette', next)
}

function reuseEqual<T>(previous: T, incoming: T): T {
  return previous === incoming || JSON.stringify(previous) === JSON.stringify(incoming) ? previous : incoming
}

function normalizeDnsPrefill(raw?: string): string | null {
  return typeof raw === 'string' ? dnsHostOf(raw) || null : null
}

/**
 * Resolve the primary exit group's active forwarding chain (following nested
 * policy groups and `dialer_proxy` hops with cycle protection) so `exitIpSignature`
 * ignores unrelated secondary proxy groups (R4).
 */
function resolvePrimaryExitChain(groups: readonly NodeGroup[], mode: Mode | null): string {
  if (groups.length === 0) return ''
  if (mode === 'direct') return 'DIRECT'
  const byName = new Map(groups.map((group) => [group.name, group]))
  let root: NodeGroup | undefined
  if (mode === 'global') {
    root = byName.get('GLOBAL')
  }
  if (!root) {
    const visible = groups.filter((group) => !group.hidden && (mode === 'global' || group.name !== 'GLOBAL'))
    const manual = visible.filter((group) => group.kind === 'manual')
    root =
      manual.find((group) => Boolean(group.now)) ??
      manual[0] ??
      visible.find((group) => Boolean(group.now)) ??
      visible[0] ??
      groups[0]
  }
  if (!root) return ''

  const visitedGroups = new Set<string>()
  const visitedNodes = new Set<string>()
  const steps: string[] = []
  let currentGroup: NodeGroup | undefined = root
  while (currentGroup && !visitedGroups.has(currentGroup.name)) {
    visitedGroups.add(currentGroup.name)
    const target = currentGroup.now
    steps.push(`${currentGroup.name}=${target}|${currentGroup.fixed ?? ''}`)
    if (!target) break
    const nextGroup = byName.get(target)
    if (nextGroup) {
      currentGroup = nextGroup
      continue
    }
    if (!visitedNodes.has(target)) {
      visitedNodes.add(target)
      const leaf = currentGroup.nodes.find((node) => node.name === target)
      const dialer = leaf?.dialer_proxy?.trim()
      if (dialer) {
        steps.push(`via:${dialer}`)
        const dialerGroup = byName.get(dialer)
        if (dialerGroup) {
          currentGroup = dialerGroup
          continue
        }
      }
    }
    break
  }
  return steps.join('>')
}

export function createStore(backend: Backend) {
  // Backend snapshots are replaced as a whole; large lists need no deep proxies.
  const nativeSnapshot = shallowRef<Snapshot>(emptySnapshot())
  const kernel = ref<KernelStatus>({ channel: 'stable', failure: null, ready: false, version: null })
  const engines = ref<EnginesState | null>(null)
  /** iOS packet-tunnel rows and the last per-engine status (null on other platforms). */
  const iosEngines = ref<IosEngineState[]>([])
  const iosSelected = ref<KernelEngine>('mihomo')
  const iosStatus = ref<Partial<Record<KernelEngine, IosVpnStatus | null>>>({})
  const app = ref<AppInfo | null>(null)
  const snapshot = computed<Snapshot>({
    get() {
      const state = nativeSnapshot.value
      if (state.packet_session_state != null) return state
      if ((state.platform !== 'ios' && app.value?.platform !== 'ios') || !iosEngines.value.length) return state
      const engine = iosEngines.value.find((row) => row.connected)
      return {
        ...state, connected: Boolean(engine), kernel_running: Boolean(engine), vpn: Boolean(engine),
        running_engine: engine?.engine ?? null, engine_version: engine?.engineVersion ?? null,
      }
    },
    set(state) { nativeSnapshot.value = state },
  })
  // Traffic updates replace the snapshot but share the unchanged node catalog.
  const nodeCatalog = computed(() => snapshot.value.node_catalog)
  const nodeIndex = computed(() => createNodeIndex(nodeCatalog.value))
  const catalogNames = computed(() => {
    const proxies = new Set<string>()
    for (const group of nodeCatalog.value) {
      for (const node of group.nodes) proxies.add(node.name)
    }
    return { groups: nodeCatalog.value.map((group) => group.name), proxies: [...proxies] }
  })
  const theme = ref<ThemePreference>('system')
  const palette = ref<PalettePreference>('sapphire')
  /** Stored language preference; the dictionary locale comes from the backend (R42). */
  const language = ref<LanguagePreference>('system')
  const page = ref<PageId>('home')
  /** Open tab of every page that has tabs; change it through `go`, `openPage` or `setTab`. */
  const tabs = reactive<PageTabs>({
    profiles: 'subscriptions',
    rules: 'running',
    activity: 'connections',
    diagnostics: 'troubleshooting',
  })
  /** The current page and tab. */
  const place = computed<Place>(() => (isTabbedPage(page.value) ? { page: page.value, tab: tabs[page.value] } : { page: page.value }))
  const isAt = (target: NavTarget) => samePlace(place.value, resolveTarget(target))
  /** Counts jumps between tabs of one page, which the back button undoes; choosing a tab does not count. */
  const tabJumps = ref(0)
  const focusGroup = ref<string | null>(null)
  const focusProvider = ref<{ kind: 'proxy' | 'rule'; name: string } | null>(null)
  const connectionReturn = ref<ConnectionReturnState | null>(null)
  const ruleReturn = ref<RuleReturnState | null>(null)
  const diagnosticTarget = ref<DiagnosticTarget | null>(null)
  const connectionSessionId = ref(0)
  const settingsTab = ref<SettingsTab>('home')
  /** A row (`data-setting` id) the settings page should scroll to and highlight once shown. */
  const settingsFocus = ref<string | null>(null)
  /** Text another page asks the profiles page to append to a profile's 覆写 editor (unsaved). */
  const overrideRequest = ref<{ id: string; append: string } | null>(null)
  /** Custom node input handed off from the global add-profile dialog to ProfilesView (R4). */
  const customNodeImportRequest = ref<string | null>(null)
  /** Cross-page launch signal for ProfilesView sub-modals (visual rules, override library, snapshots, custom nodes, composite) (R3, R8). */
  const profilesActionRequest = ref<ProfilesActionRequest | null>(null)
  /** Cross-page launch signal for RulesView rule matcher (R3, R4). */
  const rulesMatcherRequest = ref<RulesMatcherRequest | null>(null)
  /** Cross-page launch signal for RulesView tabs (R4). */
  const rulesActionRequest = ref<RulesActionRequest | null>(null)
  let rulesActionSeq = 0
  const leaveGuards = new Set<LeaveGuard>()
  /** Cross-page launch signal for the on-demand BandwidthTestDialog (R8); `null` keeps it unmounted. */
  const bandwidthTestRequest = ref<BandwidthTestRequest | null>(null)
  /** Cross-page launch signal for opening TroubleshootingPanel from tray or palette (R3). */
  const troubleshootingRequest = ref<TroubleshootingRequest | null>(null)
  /** The DNS query dialog, opened from settings, palette, connections, or logs (R31, R7). */
  const dnsQueryOpen = ref(false)
  /** Optional prefilled domain handed to DnsQueryDialog when opened via `openDnsQuery(domain)` (R7). */
  const dnsQueryPrefill = ref<string | null>(null)
  /** Bounded session-only DNS query history (R8, R10); never persisted to disk. */
  const dnsQueryHistory = ref<DnsHistoryItem[]>([])
  /** Per-group favorited node names synchronized across ProxiesView, NodePickerModal, and backend shell state (R6, R7). */
  const favoriteNodes = ref<FavoriteNodesMap>(loadFavoriteNodes())
  /** Pinned proxy group names on HomeView persisted in backend shell state (R7). */
  const homePinnedGroups = ref<string[]>(loadHomePinnedGroups())
  const homeLayout = ref<HomeLayoutConfig>(defaultHomeLayout())
  const websiteCheckTargets = ref<WebsiteCheckTarget[]>(defaultWebsiteCheckTargets())
  const websiteProbeResults = ref<Record<string, WebsiteProbeResult>>({})
  const websiteProbeBusy = ref(false)
  const websiteProbeBusyIds = ref<Set<string>>(new Set())
  const websiteProbeStale = ref(false)
  const websiteProbeError = ref<string | null>(null)
  let websiteProbeRunId = 0
  const MAX_NODE_DELAY_HISTORY = 10
  const nodeDelayHistory = ref<Record<string, NodeDelaySample[]>>({})
  let recordedDelayHistoryInRun = new Set<string>()
  /** Latest direct latency test result per custom node id (R7). */
  const customNodeDelays = ref<Record<string, CustomNodeDelayResult>>({})
  /** Latest on-demand Tailscale node status snapshots keyed by runtime node name (R4, R7). */
  const tailscaleStatuses = ref<Record<string, TailscaleStatus>>({})
  const tailscaleReads = new Map<string, symbol>()
  function clearTailscaleStatuses() {
    tailscaleReads.clear()
    tailscaleStatuses.value = {}
  }
  /** Windows optional background service status (R4). */
  const winService = ref<WinServiceStatus | null>(null)
  const winServiceStage = ref<ServiceStage | null>(null)
  const winServiceFailure = ref<(ServiceFailure & { action: ServiceAction }) | null>(null)
  const winServiceHistory = ref<string[]>([])
  let serviceToast: number | undefined
  let serviceRequest = 0
  let servicePoll: ReturnType<typeof setTimeout> | undefined
  /** Cross-platform Wi-Fi / SSID scene automation status (R5). */
  const wifiScene = ref<WifiSceneStatus>(defaultWifiSceneStatus())
  /** WebDAV bidirectional automatic cloud sync & conflict status (R6). */
  const syncStatus = ref<SyncStatus>(defaultSyncStatus())
  /** Standalone LAN Exposure Guard state (R7). */
  const lanGuard = ref<LanGuardView>(defaultLanGuardView())
  /** Default-OFF AI & Exit Risk Guard state (R9). */
  const exitGuard = ref<ExitGuardView>(defaultExitGuardView())
  /** CLI command shim persistence (R6). */
  const cliShims = ref<CliShimsConfig>(defaultCliShimsConfig())
  /** MCP Server status & pending high-risk interactive confirmations (R11). */
  const mcpStatus = ref<McpStatusView>(defaultMcpStatusView())
  const mcpPendingConfirms = ref<McpConfirmRequest[]>([])
  /** Split-lane presets metadata (R3). */
  const splitLanePresets = ref<SplitLanePresetInfo[]>(DEFAULT_SPLIT_LANE_PRESETS)
  /** Shared icon index populated from installed desktop apps (by process name / path / MSIX PackageFamily). */
  const desktopAppIcons = ref<Record<string, string>>({})
  let desktopAppIconsLoaded = false
  let desktopAppIconsInflight: Promise<Record<string, string>> | null = null

  function normalizeIconPathKey(raw: string): string {
    return raw.trim().replace(/\\/g, '/').toLowerCase()
  }

  function normalizeIconProcKey(raw: string): string {
    return raw.trim().toLowerCase()
  }

  function stripExeSuffix(raw: string): string {
    return raw.replace(/\.exe$/i, '')
  }

  function indexDesktopInstalledApps(apps: readonly DesktopInstalledApp[]) {
    if (!apps.length) return
    const next = { ...desktopAppIcons.value }
    let changed = false
    const put = (key: string, icon: string) => {
      if (!key || next[key] === icon) return
      next[key] = icon
      changed = true
    }
    for (const appItem of apps) {
      const icon = appItem.icon?.trim()
      if (!icon) continue
      if (appItem.process_name?.trim()) {
        const procKey = normalizeIconProcKey(appItem.process_name)
        put(procKey, icon)
        const stem = stripExeSuffix(procKey)
        if (stem && stem !== procKey) put(stem, icon)
      }
      if (appItem.path?.trim()) {
        const pathKey = normalizeIconPathKey(appItem.path)
        put(pathKey, icon)
        const base = pathKey.split('/').pop()
        if (base) {
          put(base, icon)
          const stem = stripExeSuffix(base)
          if (stem && stem !== base) put(stem, icon)
        }
      }
      if (appItem.package_family?.trim()) {
        put(appItem.package_family.trim().toLowerCase(), icon)
      }
    }
    if (changed) desktopAppIcons.value = next
  }

  async function ensureDesktopAppIcons(forceRefresh = false): Promise<Record<string, string>> {
    if (isAndroid.value || isIos.value) return desktopAppIcons.value
    if (desktopAppIconsLoaded && !forceRefresh) return desktopAppIcons.value
    if (desktopAppIconsInflight && !forceRefresh) return desktopAppIconsInflight
    const req = backend
      .listDesktopInstalledApps(forceRefresh)
      .then((res) => {
        if (res.supported) {
          indexDesktopInstalledApps(res.apps)
          desktopAppIconsLoaded = true
        }
        return desktopAppIcons.value
      })
      .catch(() => desktopAppIcons.value)
      .finally(() => {
        if (desktopAppIconsInflight === req) desktopAppIconsInflight = null
      })
    desktopAppIconsInflight = req
    return req
  }

  function resolveDesktopAppIcon(query: DesktopAppIconLookup): string | null {
    const map = desktopAppIcons.value
    const checkPath = (raw?: string | null): string | null => {
      if (!raw?.trim()) return null
      const norm = normalizeIconPathKey(raw)
      if (map[norm]) return map[norm]!
      const base = norm.split('/').pop()
      if (base) {
        if (map[base]) return map[base]!
        const stem = stripExeSuffix(base)
        if (stem && map[stem]) return map[stem]!
      }
      return null
    }
    const checkMsix = (raw?: string | null): string | null => {
      if (!raw?.trim()) return null
      return map[raw.trim().toLowerCase()] ?? null
    }
    const checkProc = (raw?: string | null): string | null => {
      if (!raw?.trim()) return null
      const proc = normalizeIconProcKey(raw)
      if (map[proc]) return map[proc]!
      const stem = stripExeSuffix(proc)
      if (stem && map[stem]) return map[stem]!
      if (!proc.endsWith('.exe') && map[`${proc}.exe`]) return map[`${proc}.exe`]!
      return null
    }
    if (query.processPath) {
      const hit = checkPath(query.processPath)
      if (hit) return hit
    }
    for (const p of query.processPaths ?? []) {
      const hit = checkPath(p)
      if (hit) return hit
    }
    if (query.packageFamily) {
      const hit = checkMsix(query.packageFamily)
      if (hit) return hit
    }
    for (const pf of query.msixPackageFamilies ?? []) {
      const hit = checkMsix(pf)
      if (hit) return hit
    }
    if (query.processName) {
      const hit = checkProc(query.processName)
      if (hit) return hit
    }
    for (const n of query.processNames ?? []) {
      const hit = checkProc(n)
      if (hit) return hit
    }
    return null
  }
  /** Cross-page prefill request to open Rules › 应用 for create/edit/split-lane (R3, R10). */
  const appRuleActionRequest = ref<{
    id: number
    mode: 'create' | 'edit' | 'split_lane'
    ruleId?: string | null
    processName?: string | null
    processPath?: string | null
    host?: string | null
    allowQuic?: boolean | null
  } | null>(null)
  let appRuleActionSeq = 0
  /** Exit IP lookup result, stale mark, manual flag, in-flight flag and last failure (R40, R5, R7). */
  const exitIp = shallowRef<ExitIpInfo | null>(null)
  const exitIpStale = ref(false)
  const exitIpBusy = ref(false)
  const exitIpError = ref<string | null>(null)
  const exitIpManual = ref(false)
  /** How long the last successful lookup took, in milliseconds. */
  const exitIpElapsed = ref<number | null>(null)
  /** Traffic stats are on screen, so switching the recording has to read them again (R43). */
  const trafficStatsOpen = computed(() => isAt('traffic'))
  /** Changes with every request for a period, so the same period can be asked for twice. */
  const trafficStatsRequest = ref(0)
  /** The period it was asked to open with, instead of the last used one. */
  const trafficStatsPeriod = ref<'day' | 'week' | 'month' | null>(null)
  /** In-place exit IP sheet; opening it never changes the current page (R7). */
  const exitIpSheetOpen = ref(false)
  const trafficStats = shallowRef<TrafficHistoryView | null>(null)
  const trafficStatsBusy = ref(false)
  const trafficStatsError = ref<string | null>(null)
  /** The range the dialog is showing, so enabling or clearing keeps it. */
  const trafficStatsRange = ref<{ range: TrafficRange; from: string | null; to: string | null }>({
    range: 'today',
    from: null,
    to: null,
  })
  /**
   * Network check dialog (R1, R2): which tab it opens on and, for a node or
   * group check, the nodes to probe one by one. `null` keeps it unmounted.
   */
  const networkCheck = ref<NetworkCheckRequest | null>(null)
  /** Kill Switch support and preference, read on demand by the settings row (R5). */
  const killSwitch = ref<KillSwitchStatus | null>(null)
  /** The current block: set by snapshots and the `kill-switch-blocking` event (R5). */
  const killSwitchBlock = ref<{ blocking: boolean; reason: string | null }>({ blocking: false, reason: null })
  /** App / domain rows of the stats dialog (R7); read only while insights are on. */
  const trafficInsights = shallowRef<InsightsView | null>(null)
  const trafficInsightsBusy = ref(false)
  const trafficInsightsError = ref<string | null>(null)
  /** The drill-down on screen; a failed read keeps the previous one next to the reason. */
  const trafficDetail = shallowRef<TrafficDetailView | null>(null)
  const trafficDetailBusy = ref(false)
  const trafficDetailError = ref<string | null>(null)
  /** Only the newest request may write its result; clearing and closing count as newer. */
  let trafficInsightsSeq = 0
  let trafficDetailSeq = 0
  let pendingTrafficStats: typeof trafficStatsRange.value | null = null
  let trafficStatsLoad: Promise<TrafficHistoryView | undefined> | null = null
  const loaded = ref(false)
  const busy = reactive<Record<string, boolean>>({})
  const toasts = ref<Toast[]>([])
  const traffic = shallowRef<{ up: number[]; down: number[] }>({
    up: Array(HISTORY).fill(0),
    down: Array(HISTORY).fill(0),
  })
  /** Samples collected in the current connected session; the chart waits for a few before drawing (R2). */
  const trafficSamples = ref(0)
  /** Recently closed connections observed during the current connected session, newest first. */
  const closedConnections = shallowRef<ClosedConnectionRow[]>([])
  let prevActiveConnections = new Map<string, ConnectionRow>()
  const connectionKey = (row: ConnectionRow) => row.id || `${row.host}|${row.source}|${row.start}`
  function clearClosedConnections() {
    closedConnections.value = []
  }
  const adding = ref(false)
  /** The effective-config viewer is app-wide so profiles, settings and the palette share one. */
  const configView = ref<ConfigViewTab | null>(null)
  /** Reason shown in the home failure banner; owned here so a retry can clear it (R24, R29). */
  const lastActionError = ref<string | null>(null)
  const lastFailedAction = ref<HomeAction | null>(null)
  /** Overlay results from the `node-test` stream; dropped once the final snapshot lands (R26). */
  const testResults = ref<Record<string, NodeTestResult>>({})
  /** Local completion time per node, so "测速 …" only appears after a real test (R26). */
  const testTimes = ref<Record<string, number>>({})
  /** `已测/总数` for the running or just-finished test; zeroed when the target changes. */
  const testProgress = ref<{ tested: number; total: number }>({ tested: 0, total: 0 })
  const activeTest = ref<{ kind: 'all' | 'group' | 'node' | 'failed'; group?: string } | null>(null)
  const testing = computed(() => activeTest.value !== null)
  const pendingTests = ref<Set<string>>(new Set())
  let testProfileId: string | null = null
  let testEpoch = 0
  let activeTestRunId: number | null = null
  let retiredRunId = 0
  let activeTestKey: string | null = null

  /** Card-level update feedback and the batch counters, kept here so a page switch keeps them. */
  const profileUpdates = reactive<Record<string, ProfileUpdateState>>({})
  const refreshProgress = ref<ProfileRefreshProgress>({ done: 0, total: 0, failed: 0 })
  let toastId = 0
  let pollTimer: ReturnType<typeof setTimeout> | null = null
  let pollingSession: number | null = null
  /** Counts snapshots delivered by actions; a poll asked before one of them would bring the old state back. */
  let actionSnapshots = 0
  let stopped = false
  let generation = 0
  let starting: Promise<void> | null = null
  const toastTimers = new Map<number, ReturnType<typeof setTimeout>>()
  const toastMeta = new Map<number, { remaining: number; startedAt: number }>()
  let queue: Promise<unknown> = Promise.resolve()
  let unlisten: (() => void) | null = null
  let unlistenNodeTest: (() => void) | null = null
  let unlistenWifiScene: (() => void) | null = null
  let unlistenSyncState: (() => void) | null = null
  let unlistenShell: (() => void) | null = null
  let unlistenKillSwitch: (() => void) | null = null
  let unlistenServiceProbeItem: (() => void) | null = null
  let unlistenWebsiteProbeItem: (() => void) | null = null
  let unlistenLeakTestItem: (() => void) | null = null
  let unlistenBandwidthProgress: (() => void) | null = null
  let unlistenBandwidthBatchProgress: (() => void) | null = null
  let unlistenLanGuard: (() => void) | null = null
  let unlistenExitGuard: (() => void) | null = null
  let unlistenCliShims: (() => void) | null = null
  let unlistenMcpStatus: (() => void) | null = null
  let unlistenMcpConfirm: (() => void) | null = null
  let pendingEntry: string | null = null
  let savingEntry = false
  const lastRunError = ref<string | null>(null)
  /**
   * Why the last settings save did not apply; Settings shows it next to the pane (R9).
   * Only set while Settings can show it inline (`settingsSaveErrorInline`); cleared by the
   * next successful save and when Settings closes, so saves elsewhere never leave a stale alert.
   */
  const settingsSaveError = ref<string | null>(null)
  /** Set by SettingsView while its inline save-error alert is on screen; such failures skip the error toast. */
  const settingsSaveErrorInline = ref(false)

  const current = computed(() => snapshot.value.profiles.find((item) => item.current) ?? null)
  const hasProfiles = computed(
    () =>
      snapshot.value.profiles.length > 0 ||
      snapshot.value.custom_profile_active ||
      snapshot.value.custom_nodes.nodes.length > 0,
  )
  const customNodes = computed(() => snapshot.value.custom_nodes)
  const hasCustomNodes = computed(() => snapshot.value.custom_nodes.nodes.length > 0)
  const enabledCustomNodes = computed(() => snapshot.value.custom_nodes.nodes.filter((item) => item.enabled))
  const customNodesWarnings = computed(() => snapshot.value.custom_nodes_warnings)
  const customProfileActive = computed(() => snapshot.value.custom_profile_active)
  const customNodesFeatureEnabled = ref<boolean>(readCustomNodesEnabled())
  const customNodesVisible = computed(() => customNodesFeatureEnabled.value || customProfileActive.value)
  /** 代理集 and 规则集 are tabs only while the profile, or the user, has any. */
  const proxySetsVisible = computed(() => snapshot.value.has_proxy_sets || snapshot.value.visual_providers.proxy_providers.length > 0)
  const ruleSetsVisible = computed(() => snapshot.value.has_rule_sets || snapshot.value.visual_providers.rule_providers.length > 0)
  // A tab that went away is left for good, or the page would jump to it when it comes back.
  watch([loaded, proxySetsVisible, ruleSetsVisible], ([known, proxySets, ruleSets]) => {
    if (!known) return
    if (!proxySets && tabs.profiles === 'providers') tabs.profiles = PAGE_TABS.profiles[0]
    if (!ruleSets && tabs.rules === 'sets') tabs.rules = PAGE_TABS.rules[0]
  })
  let tailscalePreferenceExplicit = readTailscaleEnabledPreference() !== null
  const tailscaleFeatureEnabled = ref<boolean>(readTailscaleEnabled())
  const hasActiveTailscale = computed(() => hasActiveTailscaleConfig(snapshot.value))
  const landingPresets = computed(() => snapshot.value.landing_presets)
  const overrideLibrary = computed(() => snapshot.value.override_library)
  const visualRules = computed(() => snapshot.value.visual_rules)
  const visualRuleWarnings = computed(() => snapshot.value.visual_rule_warnings)
  const isAndroid = computed(() => snapshot.value.platform === 'android')
  /** Desktop OS from `AppInfo.platform` (Rust `std::env::consts::OS`); gates Windows / Linux / macOS-only options. */
  const isWindows = computed(() => !isAndroid.value && !isIos.value && app.value?.platform === 'windows')
  const isLinux = computed(() => !isAndroid.value && app.value?.platform === 'linux')
  const isMac = computed(() => !isAndroid.value && app.value?.platform === 'macos')
  const isIos = computed(() => snapshot.value.platform === 'ios' || app.value?.platform === 'ios')
  const connected = computed(() => snapshot.value.connected)
  const displayedKernel = computed(() => {
    const current = snapshot.value
    const id = app.value?.edition ?? current.running_engine ?? current.engine
    const info = engines.value?.[id]
    const ios = iosEngines.value.find((row) => row.engine === id)
    const running = current.running_engine === id && current.kernel_running
    const installed = isIos.value ? ios?.installed : info?.available ?? (id === 'mihomo' ? kernel.value.ready : null)
    const version = (running ? current.engine_version : null) ?? (isIos.value ? ios?.engineVersion : info?.version)
      ?? (id === 'mihomo' && !isIos.value ? kernel.value.version : null)
    return { id, label: id === 'rust' ? 'Rust' : 'Mihomo', ready: running || (installed ?? null), version: formatKernelVersion(version) }
  })
  const connecting = computed(() => Boolean(busy.connect))
  const connectStage = ref('')
  /** True while 重启内核 runs; the home status reads 重启中 instead of 断开中. */
  const restarting = ref(false)
  const appUpdate = createAppUpdater(nativeUpdateDriver(() => isAndroid.value ? 'android' : isIos.value ? 'ios' : null))
  /** Automatic exit IP queries, off by default (R40, R5); manual queries always work while connected. */
  const autoExitIp = computed(() => app.value?.auto_exit_ip ?? false)
  /** macOS menu bar live speed switch, off by default (R3). */
  const showTraySpeed = computed(() => app.value?.show_tray_speed ?? false)
  /** Which exit the proxy currently uses: profile, outbound mode and primary exit resolution chain (R40, R5, R4). */
  const exitIpSignature = computed(() => {
    if (!snapshot.value.connected) return ''
    const groups = snapshot.value.node_catalog
    if (groups.length === 0) return ''
    const mode = snapshot.value.mode ?? null
    const chain = resolvePrimaryExitChain(groups, mode)
    return `${snapshot.value.active_id ?? ''}|${mode ?? ''}|${chain}`
  })

  function readMigratedFlag(key: string): boolean {
    try {
      return typeof localStorage !== 'undefined' && localStorage.getItem(key) === '1'
    } catch {
      return false
    }
  }

  function writeMigratedFlag(key: string) {
    try {
      if (typeof localStorage !== 'undefined') localStorage.setItem(key, '1')
    } catch {
      /* storage unavailable */
    }
  }

  let pendingFavoriteNodes: Record<string, string[]> | null = null
  let savingFavoriteNodes = false
  let pendingHomePinnedGroups: string[] | null = null
  let savingHomePinnedGroups = false

  async function persistFavoriteNodes(next: Record<string, string[]>) {
    pendingFavoriteNodes = next
    if (savingFavoriteNodes) return
    savingFavoriteNodes = true
    try {
      while (pendingFavoriteNodes !== null) {
        const payload = pendingFavoriteNodes
        pendingFavoriteNodes = null
        try {
          await backend.setFavoriteNodes(payload)
          writeMigratedFlag(FAVORITE_NODES_MIGRATED_KEY)
        } catch (error) {
          console.error(error)
        }
      }
    } finally {
      savingFavoriteNodes = false
    }
  }

  async function persistHomePinnedGroups(next: string[]) {
    pendingHomePinnedGroups = next
    if (savingHomePinnedGroups) return
    savingHomePinnedGroups = true
    try {
      while (pendingHomePinnedGroups !== null) {
        const payload = pendingHomePinnedGroups
        pendingHomePinnedGroups = null
        try {
          await backend.setHomePinnedGroups(payload)
          writeMigratedFlag(HOME_PINNED_GROUPS_MIGRATED_KEY)
        } catch (error) {
          console.error(error)
        }
      }
    } finally {
      savingHomePinnedGroups = false
    }
  }

  function applyShellPreferences(shell: ShellState, allowMigration: boolean) {
    const backendFavs = normalizeFavoriteNodes(shell.favorite_nodes)
    const backendPinned = normalizeHomePinnedGroups(shell.home_pinned_groups)

    if (hasAnyFavoriteNodes(backendFavs)) {
      favoriteNodes.value = backendFavs
      saveFavoriteNodes(backendFavs)
      writeMigratedFlag(FAVORITE_NODES_MIGRATED_KEY)
    } else if (allowMigration && !readMigratedFlag(FAVORITE_NODES_MIGRATED_KEY)) {
      const localFavs = loadFavoriteNodes()
      if (hasAnyFavoriteNodes(localFavs)) {
        favoriteNodes.value = localFavs
        void persistFavoriteNodes(toPlainFavoriteNodes(localFavs))
      } else {
        favoriteNodes.value = backendFavs
        writeMigratedFlag(FAVORITE_NODES_MIGRATED_KEY)
      }
    } else {
      favoriteNodes.value = backendFavs
      saveFavoriteNodes(backendFavs)
    }

    if (backendPinned.length > 0) {
      homePinnedGroups.value = backendPinned
      saveHomePinnedGroups(backendPinned)
      writeMigratedFlag(HOME_PINNED_GROUPS_MIGRATED_KEY)
    } else if (allowMigration && !readMigratedFlag(HOME_PINNED_GROUPS_MIGRATED_KEY)) {
      const localPinned = loadHomePinnedGroups()
      if (localPinned.length > 0) {
        homePinnedGroups.value = localPinned
        void persistHomePinnedGroups(localPinned)
      } else {
        homePinnedGroups.value = []
        writeMigratedFlag(HOME_PINNED_GROUPS_MIGRATED_KEY)
      }
    } else {
      homePinnedGroups.value = backendPinned
      saveHomePinnedGroups(backendPinned)
    }

    if (shell.home_layout !== undefined) {
      const normalized = normalizeHomeLayout(shell.home_layout)
      homeLayout.value = normalized
      if (app.value) {
        const autoExitIpNext = !normalized.hidden.includes('exit_ip')
        const homeTodayUsageNext = !normalized.hidden.includes('today_usage')
        if (
          app.value.auto_exit_ip !== autoExitIpNext ||
          app.value.home_today_usage !== homeTodayUsageNext
        ) {
          app.value = {
            ...app.value,
            auto_exit_ip: autoExitIpNext,
            home_today_usage: homeTodayUsageNext,
          }
        }
      }
    }
    if (shell.website_check_targets !== undefined) {
      const normalized = normalizeWebsiteCheckTargets(shell.website_check_targets)
      websiteCheckTargets.value = normalized
      const keep = new Set(normalized.map((item) => item.id))
      const nextResults: Record<string, WebsiteProbeResult> = {}
      for (const [id, result] of Object.entries(websiteProbeResults.value)) {
        if (keep.has(id)) nextResults[id] = result
      }
      websiteProbeResults.value = nextResults
    }
    if (
      typeof shell.floating_window === 'boolean' &&
      app.value &&
      app.value.floating_window !== shell.floating_window
    ) {
      app.value = {
        ...app.value,
        floating_window: shell.floating_window,
      }
    }
  }

  async function setHomeLayout(layout: HomeLayoutConfig | null) {
    const optimistic = layout
      ? normalizeHomeLayout(layout)
      : defaultHomeLayout()
    homeLayout.value = optimistic
    if (app.value) {
      app.value = {
        ...app.value,
        auto_exit_ip: !optimistic.hidden.includes('exit_ip'),
        home_today_usage: !optimistic.hidden.includes('today_usage'),
      }
    }
    try {
      const updated = await backend.setHomeLayout(layout ? optimistic : null)
      applyShellPreferences(updated, false)
    } catch (error) {
      console.error(error)
      toast(error instanceof Error ? error.message : String(error), 'error')
    }
  }

  async function resetHomeLayout() {
    await setHomeLayout(null)
  }

  async function setWebsiteCheckTargets(targets: readonly WebsiteCheckTarget[] | null) {
    const payload = targets === null ? null : normalizeWebsiteCheckTargets(targets)
    const next = payload ?? defaultWebsiteCheckTargets()
    websiteCheckTargets.value = next
    const keep = new Set(next.map((item) => item.id))
    const pruned: Record<string, WebsiteProbeResult> = {}
    for (const [id, result] of Object.entries(websiteProbeResults.value)) {
      if (keep.has(id)) pruned[id] = result
    }
    websiteProbeResults.value = pruned
    try {
      const updated = await backend.setWebsiteCheckTargets(payload)
      applyShellPreferences(updated, false)
    } catch (error) {
      console.error(error)
      toast(error instanceof Error ? error.message : String(error), 'error')
    }
  }

  async function resetWebsiteCheckTargets() {
    await setWebsiteCheckTargets(null)
  }

  function handleWebsiteProbeItem(event: WebsiteProbeItemEvent) {
    if (event.run_id != null && event.run_id !== websiteProbeRunId) return
    websiteProbeResults.value = {
      ...websiteProbeResults.value,
      [event.result.id]: event.result,
    }
    if (websiteProbeBusyIds.value.has(event.result.id)) {
      const next = new Set(websiteProbeBusyIds.value)
      next.delete(event.result.id)
      websiteProbeBusyIds.value = next
    }
  }

  function invalidateWebsiteProbe(markStale: boolean) {
    if (websiteProbeBusy.value) {
      websiteProbeRunId += 1
      websiteProbeBusy.value = false
      websiteProbeBusyIds.value = new Set()
      void backend.cancelWebsiteProbe?.().catch(() => undefined)
    }
    if (markStale && Object.keys(websiteProbeResults.value).length > 0) {
      websiteProbeStale.value = true
    }
  }

  /** On-demand website connectivity probe (R6): strictly manual, zero background polling. */
  async function runWebsiteProbe(targetIds?: readonly string[]): Promise<WebsiteProbeResult[]> {
    if (stopped || !snapshot.value.connected || !backend.websiteProbe) return []
    const allTargets = websiteCheckTargets.value
    const targets = targetIds?.length
      ? allTargets.filter((item) => targetIds.includes(item.id))
      : allTargets
    if (!targets.length) return []
    const isFullRun = !targetIds?.length || targets.length === allTargets.length
    const session = generation
    const runId = ++websiteProbeRunId
    websiteProbeBusy.value = true
    websiteProbeError.value = null
    websiteProbeBusyIds.value = new Set(targets.map((item) => item.id))
    if (isFullRun) websiteProbeStale.value = false
    try {
      const results = await backend.websiteProbe(targets, runId)
      if (!isCurrent(session) || runId !== websiteProbeRunId) return results
      const merged = { ...websiteProbeResults.value }
      for (const item of results) merged[item.id] = item
      websiteProbeResults.value = merged
      if (isFullRun) websiteProbeStale.value = false
      return results
    } catch (error) {
      if (isCurrent(session) && runId === websiteProbeRunId) {
        const message = error instanceof Error ? error.message : String(error)
        if (!isCancellation(message)) websiteProbeError.value = message
      }
      return []
    } finally {
      if (runId === websiteProbeRunId) {
        websiteProbeBusy.value = false
        websiteProbeBusyIds.value = new Set()
      }
    }
  }

  async function cancelWebsiteProbe(): Promise<boolean> {
    if (!websiteProbeBusy.value) return false
    websiteProbeRunId += 1
    websiteProbeBusy.value = false
    websiteProbeBusyIds.value = new Set()
    return (await backend.cancelWebsiteProbe?.().catch(() => false)) ?? false
  }

  function appendNodeDelaySample(
    node: string,
    delay: number | null,
    failed: boolean,
    at = Date.now(),
  ) {
    if (!node) return
    const prev = nodeDelayHistory.value[node] ?? []
    const nextSample: NodeDelaySample = {
      delay: failed ? null : delay,
      failed,
      at,
    }
    const next = [...prev, nextSample].slice(-MAX_NODE_DELAY_HISTORY)
    nodeDelayHistory.value = {
      ...nodeDelayHistory.value,
      [node]: next,
    }
  }

  function nodeDelaySamples(node: string): readonly NodeDelaySample[] {
    return nodeDelayHistory.value[node] ?? []
  }

  function isFavoriteNode(groupName: string, nodeName: string): boolean {
    return isFavoriteNodeInMap(favoriteNodes.value, groupName, nodeName)
  }

  function groupFavorites(groupName: string): ReadonlySet<string> {
    return getGroupFavorites(favoriteNodes.value, groupName)
  }

  function toggleFavoriteNode(groupName: string, nodeName: string): boolean {
    const next = toggleFavoriteNodeInMap(favoriteNodes.value, groupName, nodeName)
    favoriteNodes.value = next
    saveFavoriteNodes(next)
    void persistFavoriteNodes(toPlainFavoriteNodes(next))
    return isFavoriteNodeInMap(next, groupName, nodeName)
  }

  function isHomeGroupPinned(groupName: string): boolean {
    return homePinnedGroups.value.includes(groupName)
  }

  function setHomePinnedGroups(groups: readonly string[]) {
    const next = normalizeHomePinnedGroups(groups)
    homePinnedGroups.value = next
    saveHomePinnedGroups(next)
    void persistHomePinnedGroups(next)
  }

  function toggleHomePinnedGroup(groupName: string): boolean {
    const next = toggleHomePinnedGroupInList(homePinnedGroups.value, groupName)
    setHomePinnedGroups(next)
    return next.includes(groupName.trim())
  }

  // Snapshots carry the block too, so a missed event still shows the banner (R5).
  watch(
    () => Boolean(snapshot.value.kill_switch_blocking),
    (blocking) => {
      if (blocking === killSwitchBlock.value.blocking) return
      killSwitchBlock.value = { blocking, reason: blocking ? killSwitchBlock.value.reason : null }
    },
  )

  function openDnsQuery(domain?: string) {
    dnsQueryPrefill.value = normalizeDnsPrefill(domain)
    dnsQueryOpen.value = true
  }

  watch(
    dnsQueryOpen,
    (open) => {
      if (!open) dnsQueryPrefill.value = null
    },
    { flush: 'sync' },
  )

  function recordDnsHistory(name: string, qtype: DnsQueryChoice) {
    const cleaned = name.trim().replace(/\.$/, '')
    if (!cleaned) return
    const key = `${cleaned.toLowerCase()}|${qtype}`
    const filtered = dnsQueryHistory.value.filter(
      (item) => `${item.name.toLowerCase()}|${item.qtype}` !== key,
    )
    dnsQueryHistory.value = [{ name: cleaned, qtype, time_ms: Date.now() }, ...filtered].slice(
      0,
      MAX_DNS_HISTORY,
    )
  }

  function clearDnsHistory() {
    dnsQueryHistory.value = []
  }

  function dismissToast(id: number) {
    const timer = toastTimers.get(id)
    if (timer) clearTimeout(timer)
    toastTimers.delete(id)
    toastMeta.delete(id)
    toasts.value = toasts.value.filter((item) => item.id !== id)
  }

  function scheduleToast(id: number, duration: number) {
    const prev = toastTimers.get(id)
    if (prev) clearTimeout(prev)
    toastMeta.set(id, { remaining: duration, startedAt: Date.now() })
    toastTimers.set(
      id,
      setTimeout(() => {
        toastTimers.delete(id)
        toastMeta.delete(id)
        toasts.value = toasts.value.filter((item) => item.id !== id)
      }, duration),
    )
  }

  function pauseToast(id: number) {
    const timer = toastTimers.get(id)
    const meta = toastMeta.get(id)
    if (!timer || !meta) return
    clearTimeout(timer)
    toastTimers.delete(id)
    const elapsed = Math.max(0, Date.now() - meta.startedAt)
    toastMeta.set(id, { remaining: Math.max(900, meta.remaining - elapsed), startedAt: 0 })
  }

  function resumeToast(id: number) {
    if (toastTimers.has(id)) return
    const meta = toastMeta.get(id)
    if (!meta) return
    scheduleToast(id, meta.remaining)
  }

  const MAX_TOASTS = 4
  let passiveSuccessId: number | undefined
  let connectionToastId: number | undefined
  // VPN status can also change outside the app (for example from a system tile).
  watch(connected, () => {
    if (connectionToastId == null) return
    dismissToast(connectionToastId)
    connectionToastId = undefined
  }, { flush: 'sync' })

  function toast(text: string, tone: Toast['tone'] = 'info', actionOrOptions?: ToastAction | ToastOptions) {
    if (stopped) return
    const action = actionOrOptions && 'onClick' in actionOrOptions ? actionOrOptions : actionOrOptions?.action
    const dedupe = actionOrOptions && 'onClick' in actionOrOptions ? true : (actionOrOptions?.dedupe ?? true)
    // Backend messages arrive in Chinese; the catalog translates a known reason
    // and leaves unknown text untouched (T8).
    const shown = tr(text)
    const duration = tone === 'error' || action ? 5200 : 2800
    if (dedupe) {
      // One transient confirmation is enough during a sequence of changes. Keep
      // paused messages, explicit repeats, warnings and buttons such as Undo.
      if (tone === 'success' && !action && passiveSuccessId != null && toastTimers.has(passiveSuccessId)) {
        const previous = toasts.value.find((item) => item.id === passiveSuccessId)
        if (previous && !previous.action && previous.text !== shown) dismissToast(previous.id)
      }
      const existingIndex = toasts.value.findIndex(
        (item) => item.tone === tone && item.text === shown && (!item.action || action),
      )
      if (existingIndex !== -1) {
        const existing = toasts.value[existingIndex]!
        const next = toasts.value.slice()
        next[existingIndex] = { ...existing, action }
        toasts.value = next
        const meta = toastMeta.get(existing.id)
        if (meta && meta.startedAt === 0) {
          toastMeta.set(existing.id, { remaining: duration, startedAt: 0 })
        } else {
          scheduleToast(existing.id, duration)
        }
        return existing.id
      }
    }
    const id = ++toastId
    if (dedupe && tone === 'success' && !action) passiveSuccessId = id
    const overflow =
      toasts.value.length >= MAX_TOASTS
        ? toasts.value.slice(0, toasts.value.length - (MAX_TOASTS - 1))
        : []
    for (const item of overflow) {
      clearTimeout(toastTimers.get(item.id))
      toastTimers.delete(item.id)
      toastMeta.delete(item.id)
    }
    toasts.value = [...toasts.value.slice(-(MAX_TOASTS - 1)), { id, tone, text: shown, action }]
    scheduleToast(id, duration)
    return id
  }

  function proxyEnvCommand(): { host: string; port: number; command: string } {
    const host = snapshot.value.settings.system_proxy.host.trim() || '127.0.0.1'
    const port = snapshot.value.mixed_port || snapshot.value.settings.mixed_port || 7890
    const isWin = typeof navigator !== 'undefined' && /Windows/i.test(navigator.userAgent)
    const command = isWin
      ? `$env:HTTP_PROXY="http://${host}:${port}"; $env:HTTPS_PROXY="http://${host}:${port}"; $env:ALL_PROXY="socks5://${host}:${port}"`
      : `export https_proxy=http://${host}:${port} http_proxy=http://${host}:${port} all_proxy=socks5://${host}:${port}`
    return { host, port, command }
  }

  async function copyProxyEnv() {
    const { host, port, command } = proxyEnvCommand()
    return copyText(command, tr('已复制终端代理环境变量 ({0}:{1})', { 0: host, 1: port }))
  }

  /**
   * Clipboard writes report their own failure; copying a connection summary or a
   * log line must never fail silently (R28, R29).
   */
  async function copyText(text: string, success: string) {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text)
      } else {
        // Plain HTTP LAN panels often have no async clipboard API.
        const previous = document.activeElement
        const field = document.createElement('textarea')
        field.value = text
        field.readOnly = true
        field.style.cssText = 'position:fixed;left:-9999px;top:0;opacity:0'
        document.body.appendChild(field)
        try {
          field.select()
          if (!document.execCommand('copy')) throw new Error('Copy failed')
        } finally {
          field.remove()
          if (previous instanceof HTMLElement) previous.focus({ preventScroll: true })
        }
      }
      toast(success, 'success')
      return true
    } catch (error) {
      console.error(error)
      toast(tr('无法写入剪贴板'), 'error')
      return false
    }
  }

  function pushTraffic(next: Snapshot) {
    if (!next.connected || (next.upload == null && next.download == null)) return
    traffic.value = {
      up: [...traffic.value.up.slice(1), next.upload ?? 0],
      down: [...traffic.value.down.slice(1), next.download ?? 0],
    }
    trafficSamples.value = Math.min(HISTORY, trafficSamples.value + 1)
  }

  function clearExitIp() {
    exitIp.value = null
    exitIpStale.value = false
    exitIpError.value = null
    exitIpManual.value = false
    exitIpElapsed.value = null
  }

  /**
   * Ask the backend for the exit IP through the local mixed port (R40, R5, R7).
   * Manual clicks (`{ manual: true }`) always work while connected even when
   * `auto_exit_ip` is off; automatic watchers stay gated on `autoExitIp`.
   * A failed lookup keeps the previous result and only reports the reason.
   */
  async function queryExitIp(options?: boolean | ExitIpQueryOptions) {
    const manual = typeof options === 'object' && options !== null ? Boolean(options.manual) : false
    const again = typeof options === 'boolean' ? options : Boolean(options?.again)
    if (stopped || exitIpBusy.value || !snapshot.value.connected) return undefined
    if (!manual && !autoExitIp.value) return undefined
    const session = generation
    const signature = exitIpSignature.value
    exitIpBusy.value = true
    exitIpError.value = null
    const startedAt = Date.now()
    try {
      const result = await backend.exitIp()
      if (!isCurrent(session) || !snapshot.value.connected) return result
      // Turning the automatic option off while an automatic request was in flight
      // drops the answer instead of keeping a result nobody asked for (R40).
      if (!manual && !autoExitIp.value) return result
      exitIp.value = result
      exitIpElapsed.value = Math.max(0, Date.now() - startedAt)
      exitIpManual.value = manual
      // A switch while the request was in flight already makes this answer old.
      exitIpStale.value = signature !== exitIpSignature.value
      return result
    } catch (error) {
      if (isCurrent(session) && snapshot.value.connected && (manual || autoExitIp.value)) {
        const message = error instanceof Error ? error.message : String(error)
        // A cancelled lookup says nothing about the exit: the previous answer stays.
        if (!isCancellation(message)) exitIpError.value = message
        if (manual) exitIpManual.value = true
      }
      return undefined
    } finally {
      exitIpBusy.value = false
      // One follow-up at most: a switch that arrived during the request needs a
      // fresh answer when automatic mode is on, without looping.
      if (!again && isCurrent(session) && autoExitIp.value && snapshot.value.connected && exitIp.value && signature !== exitIpSignature.value) {
        void queryExitIp({ again: true })
      }
    }
  }

  /**
   * Open the exit IP sheet over the current page. While connected it asks once
   * when there is no answer yet or the shown one may be outdated; an answer that
   * is still current is shown as is, so opening never adds background requests.
   */
  function openExitIpSheet() {
    exitIpSheetOpen.value = true
    if (!snapshot.value.connected || exitIpBusy.value) return
    if (exitIp.value && !exitIpStale.value) return
    void queryExitIp({ manual: true })
  }

  function closeExitIpSheet() {
    exitIpSheetOpen.value = false
  }

  /** Turn the automatic lookup on or off; stored with the app settings (R40). */
  async function setAutoExitIp(enabled: boolean) {
    try {
      app.value = await backend.setExitIpAuto(enabled)
      homeLayout.value = normalizeHomeLayout(homeLayout.value, { autoExitIp: enabled })
    } catch (error) {
      toast(error instanceof Error ? error.message : String(error), 'error')
    }
  }

  /**
   * Read the aggregated traffic history (R43). A failed read keeps the previous
   * rows on screen and only reports the reason.
   */
  function loadTrafficStats(
    range: TrafficRange = trafficStatsRange.value.range,
    from: string | null = trafficStatsRange.value.from,
    to: string | null = trafficStatsRange.value.to,
  ) {
    const request = { range, from, to }
    trafficStatsRange.value = request
    pendingTrafficStats = request
    trafficStatsBusy.value = true
    trafficStatsError.value = null

    if (trafficStatsLoad) return trafficStatsLoad
    trafficStatsLoad = readTrafficStats()
    return trafficStatsLoad
  }

  async function readTrafficStats() {
    // Only keep one native read in flight. Range changes replace the queued read.
    // Yield once so trafficStatsLoad is set even if no request ends up running.
    await Promise.resolve()
    let result: TrafficHistoryView | undefined
    while (pendingTrafficStats) {
      const request = pendingTrafficStats
      try {
        const view = await backend.trafficHistory(request.range, request.from, request.to)
        if (pendingTrafficStats !== request) continue
        trafficStats.value = view
        result = view
      } catch (error) {
        if (pendingTrafficStats !== request) continue
        trafficStatsError.value = error instanceof Error ? error.message : String(error)
      }
      pendingTrafficStats = null
    }
    trafficStatsLoad = null
    trafficStatsBusy.value = false
    return result
  }

  function releaseTrafficStats() {
    pendingTrafficStats = null
    trafficStats.value = null
    trafficStatsError.value = null
    trafficStatsBusy.value = false
    resetTrafficInsights(null)
    closeTrafficDetail()
  }

  function refreshOpenTrafficStats() {
    if (!stopped && trafficStatsOpen.value) {
      return loadTrafficStats()
    }
  }

  /** Open 活动 · 流量统计, optionally on a period. Also used as a plain click handler. */
  function openTrafficStats(period?: unknown) {
    const wanted = period === 'day' || period === 'week' || period === 'month' ? period : null
    go('traffic', undefined, {
      onCommit() {
        if (!wanted) return
        trafficStatsPeriod.value = wanted
        trafficStatsRequest.value += 1
      },
    })
  }

  /** The switch is stored with the other app settings; turning it off keeps rows (R43). */
  async function setTrafficRecording(enabled: boolean) {
    try {
      app.value = await backend.setTrafficRecording(enabled)
      await refreshOpenTrafficStats()
      toast(enabled ? t('traffic.recordStarted') : t('traffic.recordStopped'), 'success')
    } catch (error) {
      toast(error instanceof Error ? error.message : String(error), 'error')
    }
  }

  async function clearTrafficHistory() {
    try {
      await backend.clearTrafficHistory()
      // The backend drops the insights and links folded from the history too.
      if (trafficInsights.value) resetTrafficInsights(EMPTY_INSIGHTS())
      else resetTrafficInsights(null)
      closeTrafficDetail()
      await refreshOpenTrafficStats()
      toast(t('traffic.cleared'), 'success')
    } catch (error) {
      toast(error instanceof Error ? error.message : String(error), 'error')
    }
  }

  function exportTrafficStats(filename: string, content: string): Promise<string | null> {
    return backend.exportTrafficStats(filename, content)
  }

  // ── Network check & bandwidth test (R1, R2, R8) ──
  let networkCheckSeq = 0
  let profilesActionSeq = 0
  let rulesMatcherSeq = 0
  let bandwidthRequestSeq = 0
  let troubleshootingRequestSeq = 0
  let probeRunSeq = 0
  let bandwidthRunSeq = 0
  let activeServiceProbeRunId: number | null = null
  let retiredServiceProbeRunId = 0
  let activeLeakTestRunId: number | null = null
  let retiredLeakTestRunId = 0
  let activeBandwidthRunId: number | null = null
  let retiredBandwidthRunId = 0
  /** The latest speed test until the backend has answered it. */
  let bandwidthRun: {
    testId: string
    sent: boolean
    settled: boolean
    done: Promise<void>
    /** Set once cancelled; ends when the backend knows about it or the run is over. */
    cancelling: Promise<boolean> | null
  } | null = null
  const serviceProbeSubscribers = new Set<(event: ServiceProbeItemEvent) => void>()
  const leakTestSubscribers = new Set<(event: LeakTestItemEvent) => void>()
  const bandwidthProgressSubscribers = new Set<(event: BandwidthTestProgress) => void>()
  const bandwidthBatchProgressSubscribers = new Set<(event: BandwidthBatchProgress) => void>()
  let bandwidthBatchRun: {
    batchId: string
    sent: boolean
    settled: boolean
    done: Promise<void>
    cancelling: Promise<boolean> | null
  } | null = null

  const PROFILES_ACTION_TABS: Record<ProfilesActionKind, ProfilesTab> = {
    'visual-rules': 'subscriptions',
    'override-library': 'overrides',
    snapshots: 'subscriptions',
    'custom-nodes': 'nodes',
    composite: 'subscriptions',
  }

  /** Open ProfilesView and immediately open one of its sub-modals/panels (R3, R8). */
  function openProfilesAction(action: ProfilesActionKind, profileId?: string | null) {
    const commit = () => {
      profilesActionRequest.value = {
        id: ++profilesActionSeq,
        action,
        profileId: profileId ?? null,
      }
    }
    go({ page: 'profiles', tab: PROFILES_ACTION_TABS[action] }, undefined, { onCommit: commit })
  }

  function clearProfilesAction() {
    profilesActionRequest.value = null
  }

  /** Open RulesView and focus/open the rule matcher with optional prefill (R3, R4). */
  function openRulesMatcher(payload?: Omit<RulesMatcherRequest, 'id'>) {
    const commit = () => {
      rulesMatcherRequest.value = {
        id: ++rulesMatcherSeq,
        ...(payload ?? {}),
      }
    }
    go({ page: 'rules', tab: 'running' }, undefined, { onCommit: commit })
  }

  function clearRulesMatcher() {
    rulesMatcherRequest.value = null
  }

  /** Open RulesView directly on a specific tab (`running`, `custom` or `sets`) with optional prefill (R4). */
  function openRulesAction(
    tab: RulesTab,
    options?: { profileId?: string | null; prefill?: RulesVisualPrefill | null; editRuleId?: string | null },
  ) {
    const commit = () => {
      rulesActionRequest.value = {
        id: ++rulesActionSeq,
        tab,
        profileId: options?.profileId ?? null,
        prefill: options?.prefill ?? null,
        editRuleId: options?.editRuleId ?? null,
      }
    }
    go({ page: 'rules', tab }, undefined, { onCommit: commit })
  }

  function clearRulesAction() {
    rulesActionRequest.value = null
  }

  function openAppRuleAction(request: {
    mode: 'create' | 'edit' | 'split_lane'
    ruleId?: string | null
    processName?: string | null
    processPath?: string | null
    host?: string | null
    allowQuic?: boolean | null
  }) {
    const commit = () => {
      appRuleActionRequest.value = {
        id: ++appRuleActionSeq,
        ...request,
      }
    }
    go({ page: 'rules', tab: 'apps' }, undefined, { onCommit: commit })
  }

  function clearAppRuleAction() {
    appRuleActionRequest.value = null
  }

  /**
   * Register an editor that may hold unsaved work; returns an unregister callback.
   * Any number can be registered. They are asked one after the other before the
   * page or its tab changes, whatever caused the change.
   */
  function registerLeaveGuard(guard: LeaveGuard): () => void {
    leaveGuards.add(guard)
    return () => {
      leaveGuards.delete(guard)
    }
  }

  /** Run `commit` once every registered guard has let go. */
  function whenFree(commit: () => void) {
    const pending = [...leaveGuards]
    let done = false
    const next = () => {
      if (done) return
      for (let guard = pending.shift(); guard; guard = pending.shift()) {
        if (leaveGuards.has(guard) && !guard(next)) return
        if (done) return
      }
      done = true
      commit()
    }
    next()
  }

  /** Open the lazily loaded BandwidthTestDialog for the current exit, one node, or a batch of nodes (R8, R10). */
  function openBandwidthTest(target?: {
    node?: string | null
    nodes?: string[] | null
    label?: string | null
    start?: boolean
  }) {
    const node = target?.node?.trim() || null
    const nodes = Array.isArray(target?.nodes)
      ? Array.from(new Set(target.nodes.map((n) => n.trim()).filter(Boolean)))
      : null
    bandwidthTestRequest.value = {
      id: ++bandwidthRequestSeq,
      node,
      ...(nodes && nodes.length > 0 ? { nodes } : {}),
      label: target?.label?.trim() || node,
      start: target?.start === true,
    }
  }

  function closeBandwidthTest() {
    bandwidthTestRequest.value = null
  }

  /** Open 诊断 · 连接排障, optionally running the whole check right away (R3). */
  function openTroubleshooting(options?: { start?: boolean }) {
    go('troubleshooting', undefined, {
      onCommit() {
        troubleshootingRequest.value = { id: ++troubleshootingRequestSeq, start: options?.start === true }
      },
    })
  }

  function clearTroubleshooting() {
    troubleshootingRequest.value = null
  }

  function nextBandwidthRunId(): number {
    bandwidthRunSeq += 1
    return bandwidthRunSeq
  }

  function dispatchBandwidthTestProgress(event: BandwidthTestProgress) {
    if (event.test_id !== null) {
      // Every tab receives the events of all tabs, and their run ids repeat.
      if (event.test_id !== bandwidthRun?.testId || bandwidthRun.cancelling) return
    } else if (event.run_id !== null) {
      if (activeBandwidthRunId !== null) {
        if (event.run_id !== activeBandwidthRunId) return
      } else if (event.run_id <= retiredBandwidthRunId) {
        return
      }
    }
    bandwidthProgressSubscribers.forEach((handler) => handler(event))
  }

  function onBandwidthTestProgress(
    handler: (event: BandwidthTestProgress) => void,
    expectedRunId?: number | null,
  ): () => void {
    const wrapped =
      expectedRunId == null
        ? handler
        : (event: BandwidthTestProgress) => {
            if (event.run_id === expectedRunId) handler(event)
          }
    bandwidthProgressSubscribers.add(wrapped)
    return () => {
      bandwidthProgressSubscribers.delete(wrapped)
    }
  }

  async function bandwidthTest(options?: BandwidthTestOptions): Promise<BandwidthTestResult> {
    const runId = options?.runId ?? null
    if (runId != null) {
      if (activeBandwidthRunId !== null && activeBandwidthRunId !== runId) {
        retiredBandwidthRunId = Math.max(retiredBandwidthRunId, activeBandwidthRunId)
      }
      activeBandwidthRunId = runId
    }
    const previous = bandwidthRun
    let settle = () => {}
    const run: NonNullable<typeof bandwidthRun> = {
      testId: randomId(),
      sent: false,
      settled: false,
      done: new Promise<void>((resolve) => { settle = resolve }),
      cancelling: null,
    }
    bandwidthRun = run
    try {
      // Once the backend knows that the earlier run is cancelled, that run can no
      // longer supersede this one, even if its start request is still on the way.
      if (previous?.cancelling) await previous.cancelling
      if (run.cancelling) throw new Error('已取消')
      run.sent = true
      return await backend.bandwidthTest({ ...options, testId: run.testId })
    } finally {
      run.settled = true
      settle()
      if (bandwidthRun === run) bandwidthRun = null
      if (runId != null && activeBandwidthRunId === runId) {
        retiredBandwidthRunId = Math.max(retiredBandwidthRunId, runId)
        activeBandwidthRunId = null
      }
    }
  }

  /** Cancel the speed test of this window, if there is one. Others are left alone. */
  function cancelBandwidthTest(): Promise<boolean> {
    if (activeBandwidthRunId !== null) {
      retiredBandwidthRunId = Math.max(retiredBandwidthRunId, activeBandwidthRunId)
      activeBandwidthRunId = null
    }
    const run = bandwidthRun
    if (!run) return Promise.resolve(false)
    // One that was not sent yet still waits for the cancel of the run before it.
    run.cancelling ??= run.sent ? sendBandwidthCancel(run) : run.done.then(() => true)
    return run.cancelling
  }

  /** One request is enough, whenever it arrives. Only one that failed is sent again. */
  async function sendBandwidthCancel(run: NonNullable<typeof bandwidthRun>): Promise<boolean> {
    while (!run.settled) {
      try {
        return await Promise.race([backend.cancelBandwidthTest(run.testId), run.done.then(() => true)])
      } catch {
        await Promise.race([run.done, new Promise((resolve) => setTimeout(resolve, BANDWIDTH_CANCEL_RETRY_MS))])
      }
    }
    return true
  }

  function dispatchBandwidthBatchProgress(event: BandwidthBatchProgress) {
    if (event.batch_id !== null) {
      if (event.batch_id !== bandwidthBatchRun?.batchId || bandwidthBatchRun.cancelling) return
    }
    bandwidthBatchProgressSubscribers.forEach((handler) => handler(event))
  }

  function onBandwidthBatchProgress(
    handler: (event: BandwidthBatchProgress) => void,
    expectedRunId?: number | null,
  ): () => void {
    const wrapped =
      expectedRunId == null
        ? handler
        : (event: BandwidthBatchProgress) => {
            if (event.run_id === expectedRunId) handler(event)
          }
    bandwidthBatchProgressSubscribers.add(wrapped)
    return () => {
      bandwidthBatchProgressSubscribers.delete(wrapped)
    }
  }

  async function bandwidthTestBatch(options: BandwidthBatchOptions): Promise<BandwidthBatchResult> {
    if (!backend.bandwidthTestBatch) {
      throw new Error('当前环境不支持批量带宽测速')
    }
    const previous = bandwidthBatchRun
    let settle = () => {}
    const run: NonNullable<typeof bandwidthBatchRun> = {
      batchId: options.batchId?.trim() || randomId(),
      sent: false,
      settled: false,
      done: new Promise<void>((resolve) => {
        settle = resolve
      }),
      cancelling: null,
    }
    bandwidthBatchRun = run
    try {
      if (previous?.cancelling) await previous.cancelling
      if (run.cancelling) throw new Error('已取消')
      run.sent = true
      return await backend.bandwidthTestBatch({ ...options, batchId: run.batchId })
    } finally {
      run.settled = true
      settle()
      if (bandwidthBatchRun === run) bandwidthBatchRun = null
    }
  }

  function cancelBandwidthTestBatch(): Promise<boolean> {
    const run = bandwidthBatchRun
    if (!run) return Promise.resolve(false)
    run.cancelling ??= run.sent ? sendBandwidthBatchCancel(run) : run.done.then(() => true)
    return run.cancelling
  }

  async function sendBandwidthBatchCancel(
    run: NonNullable<typeof bandwidthBatchRun>,
  ): Promise<boolean> {
    if (!backend.cancelBandwidthTestBatch) return false
    while (!run.settled) {
      try {
        return await Promise.race([
          backend.cancelBandwidthTestBatch(run.batchId),
          run.done.then(() => true),
        ])
      } catch {
        await Promise.race([
          run.done,
          new Promise((resolve) => setTimeout(resolve, BANDWIDTH_CANCEL_RETRY_MS)),
        ])
      }
    }
    return true
  }

  /**
   * Open the lazily loaded network check dialog. A node or group check passes
   * the nodes to probe one at a time through the hidden probe listener.
   */
  function openNetworkCheck(tab: NetworkCheckTab = 'services', target?: { nodes: string[]; label?: string | null }) {
    const nodes = (target?.nodes ?? []).filter((node) => node.trim().length > 0)
    networkCheck.value = { id: ++networkCheckSeq, tab, nodes, label: target?.label ?? null }
  }

  function closeNetworkCheck() {
    networkCheck.value = null
  }

  /** Monotonic run identifier for correlating progressive network-check events. */
  function nextProbeRunId(): number {
    probeRunSeq += 1
    return probeRunSeq
  }

  function dispatchServiceProbeItem(event: ServiceProbeItemEvent) {
    if (event.run_id !== null) {
      if (activeServiceProbeRunId !== null) {
        if (event.run_id !== activeServiceProbeRunId) return
      } else if (event.run_id <= retiredServiceProbeRunId) {
        return
      }
    }
    serviceProbeSubscribers.forEach((handler) => handler(event))
  }

  function dispatchLeakTestItem(event: LeakTestItemEvent) {
    if (event.run_id !== null) {
      if (activeLeakTestRunId !== null) {
        if (event.run_id !== activeLeakTestRunId) return
      } else if (event.run_id <= retiredLeakTestRunId) {
        return
      }
    }
    leakTestSubscribers.forEach((handler) => handler(event))
  }

  function onServiceProbeItem(
    handler: (event: ServiceProbeItemEvent) => void,
    expectedRunId?: number | null,
  ): () => void {
    const wrapped =
      expectedRunId == null
        ? handler
        : (event: ServiceProbeItemEvent) => {
            if (event.run_id === expectedRunId) handler(event)
          }
    serviceProbeSubscribers.add(wrapped)
    return () => {
      serviceProbeSubscribers.delete(wrapped)
    }
  }

  function onLeakTestItem(
    handler: (event: LeakTestItemEvent) => void,
    expectedRunId?: number | null,
  ): () => void {
    const wrapped =
      expectedRunId == null
        ? handler
        : (event: LeakTestItemEvent) => {
            if (event.run_id === expectedRunId) handler(event)
          }
    leakTestSubscribers.add(wrapped)
    return () => {
      leakTestSubscribers.delete(wrapped)
    }
  }

  /** Diagnostics run outside the action queue so they never hold other controls. */
  async function serviceProbe(
    node?: string | null,
    services?: string[] | null,
    runId?: number | null,
  ): Promise<ServiceProbeResult[]> {
    if (runId != null) {
      if (activeServiceProbeRunId !== null && activeServiceProbeRunId !== runId) {
        retiredServiceProbeRunId = Math.max(retiredServiceProbeRunId, activeServiceProbeRunId)
      }
      activeServiceProbeRunId = runId
    }
    try {
      return await (runId == null
        ? backend.serviceProbe(node ?? null, services ?? null)
        : backend.serviceProbe(node ?? null, services ?? null, runId))
    } finally {
      if (runId != null && activeServiceProbeRunId === runId) {
        retiredServiceProbeRunId = Math.max(retiredServiceProbeRunId, runId)
        activeServiceProbeRunId = null
      }
    }
  }

  async function serviceProbeGroup(
    nodes: string[],
    services?: string[] | null,
    runId?: number | null,
  ): Promise<NodeServiceProbeResult[]> {
    if (runId != null) {
      if (activeServiceProbeRunId !== null && activeServiceProbeRunId !== runId) {
        retiredServiceProbeRunId = Math.max(retiredServiceProbeRunId, activeServiceProbeRunId)
      }
      activeServiceProbeRunId = runId
    }
    try {
      return await (runId == null
        ? backend.serviceProbeGroup(nodes, services ?? null)
        : backend.serviceProbeGroup(nodes, services ?? null, runId))
    } finally {
      if (runId != null && activeServiceProbeRunId === runId) {
        retiredServiceProbeRunId = Math.max(retiredServiceProbeRunId, runId)
        activeServiceProbeRunId = null
      }
    }
  }

  function cancelServiceProbe(): Promise<boolean> {
    if (activeServiceProbeRunId !== null) {
      retiredServiceProbeRunId = Math.max(retiredServiceProbeRunId, activeServiceProbeRunId)
      activeServiceProbeRunId = null
    }
    if (activeLeakTestRunId !== null) {
      retiredLeakTestRunId = Math.max(retiredLeakTestRunId, activeLeakTestRunId)
      activeLeakTestRunId = null
    }
    return backend.cancelServiceProbe().catch(() => false)
  }

  async function leakTest(webrtcCandidates: string[] | null, runId?: number | null): Promise<LeakReport> {
    if (runId != null) {
      if (activeLeakTestRunId !== null && activeLeakTestRunId !== runId) {
        retiredLeakTestRunId = Math.max(retiredLeakTestRunId, activeLeakTestRunId)
      }
      activeLeakTestRunId = runId
    }
    try {
      return await (runId == null
        ? backend.leakTest(webrtcCandidates)
        : backend.leakTest(webrtcCandidates, runId))
    } finally {
      if (runId != null && activeLeakTestRunId === runId) {
        retiredLeakTestRunId = Math.max(retiredLeakTestRunId, runId)
        activeLeakTestRunId = null
      }
    }
  }

  /** Store one of the default-off app preferences; a failure only reports the reason. */
  async function setAppPreference(key: string, call: () => Promise<AppInfo>): Promise<boolean> {
    if (busy[key]) return false
    busy[key] = true
    try {
      app.value = await call()
      return true
    } catch (error) {
      toast(error instanceof Error ? error.message : String(error), 'error')
      return false
    } finally {
      delete busy[key]
    }
  }

  /** ASN / type / risk / flag on the exit IP card (R3). */
  async function setExitIpDetails(enabled: boolean) {
    if (!(await setAppPreference('pref:exitIpDetails', () => backend.setExitIpDetails(enabled)))) return
    const current = exitIp.value
    if (!current) return
    if (!enabled) {
      // Drop the extra fields right away so the card returns to the basic lookup.
      exitIp.value = {
        ip: current.ip,
        region: current.region,
        isp: current.isp,
        service: current.service,
        time_ms: current.time_ms,
      }
    } else if (snapshot.value.connected) {
      void queryExitIp({ manual: exitIpManual.value || !autoExitIp.value })
    }
  }

  /** Static insecure node marks (R4); the next snapshot carries or drops them. */
  async function setInsecureNodeMarks(enabled: boolean) {
    if (await setAppPreference('pref:insecureMarks', () => backend.setInsecureNodeMarks(enabled))) requestVisiblePoll()
  }

  /** Per-app / per-domain recording (R7); it rides on the traffic history recorder. */
  async function setTrafficInsights(enabled: boolean) {
    if (!(await setAppPreference('pref:insights', () => backend.setTrafficInsights(enabled)))) return
    if (!enabled) {
      resetTrafficInsights(null)
      closeTrafficDetail()
    }
  }

  const EMPTY_INSIGHTS = (): InsightsView => ({ apps: [], domains: [], proxy: 0, direct: 0 })

  /** Replace the insight rows and drop any read still in flight. */
  function resetTrafficInsights(view: InsightsView | null) {
    trafficInsightsSeq += 1
    trafficInsights.value = view
    trafficInsightsBusy.value = false
    trafficInsightsError.value = null
  }

  /** Today's usage card on Home (R7). */
  async function setHomeTodayUsage(enabled: boolean) {
    await setAppPreference('pref:todayUsage', () => backend.setHomeTodayUsage(enabled))
    if (app.value) {
      homeLayout.value = normalizeHomeLayout(homeLayout.value, {
        homeTodayUsage: app.value.home_today_usage !== false,
      })
    }
  }

  /**
   * App and domain rows for a range (R7); nothing is read while insights are off.
   * Resolves to null when a newer read or a clear replaced this one.
   */
  async function loadTrafficInsights(
    range: TrafficRange = trafficStatsRange.value.range,
    from: string | null = trafficStatsRange.value.from,
    to: string | null = trafficStatsRange.value.to,
  ): Promise<InsightsView | null> {
    if (!app.value?.traffic_insights) {
      resetTrafficInsights(null)
      return null
    }
    const seq = ++trafficInsightsSeq
    trafficInsightsBusy.value = true
    try {
      const view = await backend.trafficInsights(range, from, to)
      if (stopped || seq !== trafficInsightsSeq) return null
      trafficInsights.value = view
      trafficInsightsError.value = null
      return view
    } catch (error) {
      if (stopped || seq !== trafficInsightsSeq) return null
      const reason = error instanceof Error ? error.message : String(error)
      // A periodic refresh that keeps failing for the same reason says so once.
      if (trafficInsightsError.value !== reason) toast(reason, 'error')
      trafficInsightsError.value = reason
      return null
    } finally {
      if (seq === trafficInsightsSeq) trafficInsightsBusy.value = false
    }
  }

  /**
   * Read one app, domain or node. The previous detail stays until the new one
   * arrives, and also when the read fails. Resolves to null when superseded.
   */
  async function loadTrafficDetail(
    kind: TrafficDetailKind,
    name: string,
    from: string | null = null,
    to: string | null = null,
  ): Promise<TrafficDetailView | null> {
    const seq = ++trafficDetailSeq
    trafficDetailBusy.value = true
    trafficDetailError.value = null
    try {
      const view = await backend.trafficDetail(kind, name, from, to)
      if (stopped || seq !== trafficDetailSeq) return null
      trafficDetail.value = view
      return view
    } catch (error) {
      if (stopped || seq !== trafficDetailSeq) return null
      trafficDetailError.value = error instanceof Error ? error.message : String(error)
      return null
    } finally {
      if (seq === trafficDetailSeq) trafficDetailBusy.value = false
    }
  }

  function closeTrafficDetail() {
    trafficDetailSeq += 1
    trafficDetail.value = null
    trafficDetailBusy.value = false
    trafficDetailError.value = null
  }

  /** 清除洞察数据: the insight rows and their links; the traffic history stays (R7). */
  async function clearTrafficInsights() {
    try {
      await backend.clearTrafficInsights()
      resetTrafficInsights(app.value?.traffic_insights ? EMPTY_INSIGHTS() : null)
      closeTrafficDetail()
      toast(tr('已清除洞察数据'), 'success')
    } catch (error) {
      toast(error instanceof Error ? error.message : String(error), 'error')
    }
  }

  // ── Kill Switch (R5) ──

  /** Read support and the stored preference; only the settings row asks for it. */
  async function loadKillSwitch(): Promise<KillSwitchStatus | null> {
    try {
      const status = await backend.killSwitchStatus()
      if (stopped) return status
      killSwitch.value = status
      if (status.blocking !== killSwitchBlock.value.blocking) {
        killSwitchBlock.value = { blocking: status.blocking, reason: status.blocking ? killSwitchBlock.value.reason : null }
      }
      return status
    } catch (error) {
      console.error(error)
      return null
    }
  }

  /** Rejections (unsupported platform) come back as a toast; the row reloads either way. */
  async function setKillSwitch(enabled: boolean, allowLan?: boolean) {
    const result = await run('killSwitch', () => backend.setKillSwitch(enabled, allowLan ?? null))
    await loadKillSwitch()
    if (result) toast(enabled ? tr('已开启 Kill Switch') : tr('已关闭 Kill Switch'), 'success')
    return result
  }

  /** 恢复网络: lift the block and disconnect (R5). */
  async function restoreNetwork() {
    const result = await run('restoreNetwork', () => backend.restoreNetwork())
    if (result) {
      killSwitchBlock.value = { blocking: false, reason: null }
      if (killSwitch.value) killSwitch.value = { ...killSwitch.value, blocking: false }
      toast(tr('已恢复网络'), 'success')
    }
    return result
  }

  /** Automatic test / timeout hiding options of one profile (R6). */
  function setProfileAutoOptions(id: string, autoTest: boolean, autoHideTimeouts: boolean, hideThreshold: number) {
    const threshold = Math.min(10, Math.max(1, Math.round(hideThreshold) || 3))
    return run(`autoOptions:${id}`, () => backend.setProfileAutoOptions(id, autoTest, autoHideTimeouts, threshold))
  }

  /** Show every node the timeout rule hid in this profile again (R6). */
  function restoreAutoHidden(id: string) {
    return run(`restoreHidden:${id}`, () => backend.restoreAutoHidden(id))
  }

  function shareCatalog(previous: NodeGroup[], incoming: NodeGroup[]) {
    // Polling changes traffic every second, but usually leaves the node catalog intact.
    // Preserve its identity so proxy cards do not sort/render again on every tick.
    if (previous === incoming) return previous
    const sameGroup = (a: NodeGroup, b: NodeGroup) =>
      a === b || a.name === b.name && a.kind === b.kind && a.now === b.now && a.sort === b.sort &&
      a.pinnable === b.pinnable && a.fixed === b.fixed && a.hidden === b.hidden &&
      a.group_type === b.group_type && a.icon === b.icon && a.nodes.length === b.nodes.length &&
      a.nodes.every((node, index) => {
        const other = b.nodes[index]!
        return node.name === other.name && node.node_type === other.node_type && node.provider_name === other.provider_name &&
          node.selected === other.selected && node.delay_ms === other.delay_ms && node.failed === other.failed &&
          (node.dialer_proxy ?? null) === (other.dialer_proxy ?? null) &&
          Boolean(node.auto_hidden) === Boolean(other.auto_hidden) &&
          (node.insecure ?? []).join('\n') === (other.insecure ?? []).join('\n') &&
          node.tags.length === other.tags.length && node.tags.every((tag, i) => tag === other.tags[i])
      })
    if (incoming.length === previous.length && incoming.every((group, i) => sameGroup(group, previous[i]!))) {
      return previous
    }
    if (!previous.length || !incoming.length) return incoming
    const byName = new Map(previous.map((group) => [group.name, group]))
    let reused = false
    const catalog = incoming.map((group) => {
      const old = byName.get(group.name)
      if (!old || !sameGroup(old, group)) return group
      reused = true
      return old
    })
    return reused ? catalog : incoming
  }

  function apply(incoming: Snapshot) {
    const next = { ...incoming, node_catalog: shareCatalog(snapshot.value.node_catalog, incoming.node_catalog) }
    // Older persisted snapshots may include a sidecar error even after this
    // host has confirmed the live system tunnel and reached its controller.
    if (next.platform === 'ios' && next.packet_session_state === 'connected'
      && next.packet_controller_ready && next.failure === '内核没有运行') next.failure = null
    const logs = snapshot.value.logs
    if (logs.length === next.logs.length && logs.every((line, index) => {
      const other = next.logs[index]!
      return line.time_ms === other.time_ms && line.level === other.level && line.message === other.message &&
        line.hint === other.hint && line.hint_kind === other.hint_kind
    })) {
      next.logs = logs
    }
    const installed = snapshot.value.installed
    if (installed.length === next.installed.length && installed.every((app, index) => {
      const other = next.installed[index]!
      return app.package_name === other.package_name && app.name === other.name && app.system === other.system
    })) next.installed = installed
    for (const key of ['excluded', 'included'] as const) {
      const previous = snapshot.value[key]
      if (previous.length === next[key].length && previous.every((pkg, i) => pkg === next[key][i])) {
        next[key] = previous
      }
    }
    const prevSettings = snapshot.value.settings
    if (prevSettings !== next.settings) {
      if (JSON.stringify(prevSettings) === JSON.stringify(next.settings)) {
        next.settings = prevSettings
      } else {
        const settings = next.settings
        next.settings = {
          ...settings,
          tun: reuseEqual(prevSettings.tun, settings.tun),
          dns: reuseEqual(prevSettings.dns, settings.dns),
          desktop_app_split: reuseEqual(prevSettings.desktop_app_split, settings.desktop_app_split),
          system_proxy: reuseEqual(prevSettings.system_proxy, settings.system_proxy),
          geo_urls: reuseEqual(prevSettings.geo_urls, settings.geo_urls),
        }
      }
    }
    next.config_values = reuseEqual(snapshot.value.config_values, next.config_values)
    const previousProfiles = snapshot.value.profiles
    for (const profile of next.profiles) {
      const attempt = profileUpdates[profile.id]
      if (attempt?.state === 'failure' && attempt.attemptedMs != null
        && !profile.failure && profile.last_success_ms != null && profile.last_success_ms > attempt.attemptedMs) {
        delete profileUpdates[profile.id]
      }
    }
    if (previousProfiles.length !== next.profiles.length ||
      previousProfiles.some((profile, index) => profile.id !== next.profiles[index]?.id)) {
      const ids = new Set(next.profiles.map((profile) => profile.id))
      for (const id in profileUpdates) {
        if (!ids.has(id)) delete profileUpdates[id]
      }
      for (const id of pendingUpdates.keys()) {
        if (!ids.has(id)) {
          pendingUpdates.delete(id)
          delete busy[`update:${id}`]
        }
      }
    }
    const wasConnected = Boolean(snapshot.value.connected)
    const previousEngine = snapshot.value.engine_identity
    const kernelReplaced = previousEngine != null && next.engine_identity != null && previousEngine !== next.engine_identity
    if (Boolean(next.connected) !== wasConnected || kernelReplaced) {
      traffic.value = { up: Array(HISTORY).fill(0), down: Array(HISTORY).fill(0) }
      trafficSamples.value = 0
    }
    const prevActiveId = snapshot.value.active_id
    const disconnected = wasConnected && !next.connected
    const kernelStopped = Boolean(snapshot.value.kernel_running) && !next.kernel_running
    const profileSwitched = prevActiveId !== null && next.active_id !== prevActiveId
    if (disconnected || profileSwitched || kernelStopped) {
      invalidateNodeTest(true)
    }
    if (Boolean(next.connected) !== wasConnected || profileSwitched || kernelReplaced) {
      connectionSessionId.value += 1
    }
    if (disconnected || profileSwitched) {
      if (diagnosticTarget.value) diagnosticTarget.value = null
      if (ruleReturn.value) {
        const onTarget = inReturnTarget(ruleReturn.value.targetPage, place.value)
        ruleReturn.value = null
        if (onTarget) {
          toast(
            disconnected ? tr('连接已断开，规则返回上下文已重置') : tr('配置已切换，规则返回上下文已重置'),
            'info',
          )
        }
      }
    }
    if (!next.connected) {
      prevActiveConnections.clear()
      if (closedConnections.value.length > 0) closedConnections.value = []
    } else if (!next.connections_error && (next.connections.length > 0 || next.connection_total === 0)) {
      // Pages other than Connections poll the count without the rows; that says nothing about which ones ended.
      const currentMap = new Map<string, ConnectionRow>()
      for (const row of next.connections) {
        currentMap.set(connectionKey(row), row)
      }
      if (snapshot.value.connected && prevActiveConnections.size > 0) {
        const closedAt = Date.now()
        const ended: ClosedConnectionRow[] = []
        for (const [key, oldRow] of prevActiveConnections) {
          if (!currentMap.has(key)) {
            ended.push({ ...oldRow, closed_at_ms: closedAt })
            if (ended.length === MAX_CLOSED_CONNECTIONS) break
          }
        }
        if (ended.length > 0) {
          closedConnections.value = ended.concat(closedConnections.value.slice(0, MAX_CLOSED_CONNECTIONS - ended.length))
        }
      }
      prevActiveConnections = currentMap
    }
    snapshot.value = next
    if (!tailscalePreferenceExplicit && !tailscaleFeatureEnabled.value && hasConfiguredTailscale(next)) {
      tailscaleFeatureEnabled.value = true
    }
    if (next.ios_engines) iosEngines.value = next.ios_engines
    if (next.platform === 'ios' && next.packet_session_state === 'connected'
      && !next.failure && lastActionError.value === '内核没有运行') {
      lastActionError.value = null
      lastFailedAction.value = null
    }
  }

  /** Applies what an action answered with; a poll asked earlier no longer counts. */
  function applyAction(next: Snapshot) {
    actionSnapshots += 1
    apply(next)
  }

  /** Runs mutating calls one at a time so snapshots arrive in order. */
  function run<T>(key: string | null, action: () => Promise<T>, options?: { silentError?: boolean }): Promise<T | undefined> {
    if (key) busy[key] = true
    const task = queue.then(async () => {
      try {
        const result = await action()
        if (result && typeof result === 'object' && 'profiles' in (result as object)) {
          applyAction(result as unknown as Snapshot)
        }
        return result
      } catch (error) {
        console.error(error)
        const message = error && typeof error === 'object' && 'message' in error ? error.message : null
        lastRunError.value = typeof message === 'string' ? message : String(error)
        if (!options?.silentError) toast(lastRunError.value, 'error')
        return undefined
      } finally {
        if (key) delete busy[key]
      }
    })
    queue = task.catch(() => undefined)
    return task
  }

  /**
   * Exports wait for pending changes but do not hold up the next ones: the save window stays
   * open for as long as the user likes, and disconnecting has to work meanwhile.
   */
  async function runExport(action: () => Promise<string>): Promise<string | undefined> {
    await queue
    try {
      return await action()
    } catch (error) {
      toast(error instanceof Error ? error.message : String(error), 'error')
      return undefined
    }
  }

  /** Failure text this call newly introduced, compared with the snapshot it started from. */
  function newFailure(before: Snapshot, result: Snapshot): string | null {
    if (result.failure && result.failure !== before.failure) return result.failure
    if (result.notice && result.notice !== before.notice) return result.notice
    if (result.input_error && result.input_error !== before.input_error) return result.input_error
    if (result.nodes_error && result.nodes_error !== before.nodes_error) return result.nodes_error
    return null
  }

  function isNodeTestBusyKey(key: string): boolean {
    return key === 'testAll' || key === 'testFailed' || key.startsWith('test:') || key.startsWith('node:')
  }

  /** Mutating operations other than lock-free node latency tests still pause full poll overwrites. */
  function hasBlockingBusy(): boolean {
    return Object.keys(busy).some((key) => busy[key] && !isNodeTestBusyKey(key))
  }

  function invalidateNodeTest(notifyBackend: boolean) {
    const wasActive = activeTest.value !== null
    testEpoch += 1
    if (activeTestRunId !== null) {
      retiredRunId = Math.max(retiredRunId, activeTestRunId)
      activeTestRunId = null
    }
    if (activeTestKey) {
      delete busy[activeTestKey]
      activeTestKey = null
    }
    activeTest.value = null
    pendingTests.value = new Set()
    testResults.value = {}
    testProgress.value = { tested: 0, total: 0 }
    if (wasActive && notifyBackend) {
      void backend.cancelNodeTest().catch(() => undefined)
    }
  }

  /** `node-test` progress: every finished node is kept so rows paint 超时/延迟 before the next snapshot. */
  function recordNodeTest(event: NodeTestEvent) {
    if (!activeTest.value || testProfileId !== snapshot.value.active_id) {
      if (typeof event.run_id === 'number') {
        retiredRunId = Math.max(retiredRunId, event.run_id)
      }
      return
    }
    if (typeof event.run_id === 'number') {
      if (event.run_id <= retiredRunId) return
      if (activeTestRunId === null) {
        activeTestRunId = event.run_id
      } else if (event.run_id < activeTestRunId) {
        return
      } else if (event.run_id > activeTestRunId) {
        retiredRunId = Math.max(retiredRunId, activeTestRunId)
        activeTestRunId = event.run_id
        testResults.value = {}
      }
    }
    if (event.node) {
      pendingTests.value.delete(event.node)
      testResults.value[event.node] = {
        delay: event.delay,
        failed: event.failed,
        ...(event.delay_kind ? { delay_kind: event.delay_kind } : {}),
      }
      const now = Date.now()
      testTimes.value[event.node] = now
      if (!nonTestNodeNames(snapshot.value.node_catalog).has(event.node)) {
        appendNodeDelaySample(event.node, event.delay, event.failed, now)
        recordedDelayHistoryInRun.add(event.node)
      }
    }
    testProgress.value = { tested: event.tested, total: event.total }
  }

  const NON_TEST_POLICY_NAMES = ['REJECT', 'REJECT-DROP', 'PASS'] as const

  function nonTestNodeNames(catalog: Snapshot['node_catalog']): Set<string> {
    return new Set<string>([...NON_TEST_POLICY_NAMES, ...catalog.map((group) => group.name)])
  }

  /**
   * Announces a finished batch: how many real nodes answered, nested groups and
   * blocking policies aside. A batch without a single answer points at the
   * network instead of at its nodes (R8). `quiet` keeps only that hint.
   */
  function announceNodeTest(result: Snapshot, targetNames?: readonly string[], quiet = false) {
    const targets = targetNames ? new Set(targetNames) : null
    const skipped = nonTestNodeNames(result.node_catalog)
    const seen = new Map<string, boolean>()
    result.node_catalog.forEach((group) =>
      group.nodes.forEach((node) => {
        if (skipped.has(node.name) || seen.has(node.name) || (targets && !targets.has(node.name))) return
        if (node.failed) seen.set(node.name, false)
        else if (node.delay_ms != null) seen.set(node.name, true)
      }),
    )
    const ok = [...seen.values()].filter(Boolean).length
    announceTestCounts(ok, seen.size - ok, quiet)
  }

  function announceTestCounts(ok: number, failed: number, quiet = false) {
    if (!ok && failed > 1) {
      toast(tr('全部 {0} 个节点都没有响应，请检查网络连接', { 0: failed }), 'error')
    } else if (!quiet && ok + failed) {
      toast(
        failed ? tr('测速完成：{0} 个可用，{1} 个超时', { 0: ok, 1: failed }) : tr('测速完成：{0} 个节点全部可用', { 0: ok }),
        'success',
      )
    }
  }

  function clearTestProgress() {
    pendingTests.value = new Set()
    testResults.value = {}
    testTimes.value = {}
    testProgress.value = { tested: 0, total: 0 }
  }

  /**
   * Runs latency probes outside the global mutation queue so switching nodes,
   * changing mode, disconnecting, and live traffic polling stay responsive (R3).
   */
  async function runNodeTest(
    scope: NonNullable<typeof activeTest.value>,
    key: string,
    names: string[],
    action: () => Promise<Snapshot>,
  ) {
    if (testing.value) return undefined
    const epoch = ++testEpoch
    activeTestRunId = null
    activeTestKey = key
    activeTest.value = scope
    testProfileId = snapshot.value.active_id
    testResults.value = {}
    recordedDelayHistoryInRun = new Set()
    pendingTests.value = new Set(names)
    testProgress.value = { tested: 0, total: pendingTests.value.size }
    busy[key] = true
    const before = snapshot.value
    lastRunError.value = null
    try {
      const result = await action()
      if (stopped || epoch !== testEpoch) return undefined
      if (testProfileId !== null && result.active_id !== testProfileId) return undefined
      applyAction(result)
      if (!result.nodes_error && names.length > 0) {
        const now = Date.now()
        const targets = new Set(names)
        const skipped = nonTestNodeNames(result.node_catalog)
        const seen = new Set<string>()
        for (const group of result.node_catalog) {
          for (const node of group.nodes) {
            if (
              skipped.has(node.name) ||
              seen.has(node.name) ||
              recordedDelayHistoryInRun.has(node.name) ||
              !targets.has(node.name)
            ) {
              continue
            }
            if (node.failed || node.delay_ms != null) {
              seen.add(node.name)
              appendNodeDelaySample(node.name, node.failed ? null : node.delay_ms, node.failed, now)
            }
          }
        }
      }
      const changed = newFailure(before, result)
      if (changed) {
        toast(
          changed,
          'error',
          !isAt('logs') ? { label: tr('查看日志'), onClick: () => go('logs') } : undefined,
        )
      }
      if (backend.live) void backend.syncTray()
      return result
    } catch (error) {
      if (stopped || epoch !== testEpoch) return undefined
      console.error(error)
      const message = error && typeof error === 'object' && 'message' in error ? error.message : null
      lastRunError.value = typeof message === 'string' ? message : String(error)
      toast(lastRunError.value, 'error')
      return undefined
    } finally {
      if (epoch === testEpoch) {
        pendingTests.value = new Set()
        testResults.value = {}
        activeTest.value = null
        activeTestKey = null
        if (activeTestRunId !== null) {
          retiredRunId = Math.max(retiredRunId, activeTestRunId)
          activeTestRunId = null
        }
        delete busy[key]
      }
    }
  }

  /** Cancel any active node latency test immediately and notify the backend (R3). */
  async function cancelNodeTest(): Promise<boolean> {
    if (!testing.value) return false
    invalidateNodeTest(false)
    try {
      return await backend.cancelNodeTest()
    } catch (error) {
      console.error(error)
      return false
    }
  }

  /** Completion stamps local test times after the final snapshot replaces streamed values. */
  function stampTestTimes(names: string[]) {
    if (!names.length) return
    const at = Date.now()
    names.forEach((name) => {
      testTimes.value[name] = at
    })
  }

  function selectedNode(from: Snapshot, group: string): string | undefined {
    return from.node_catalog.find((item) => item.name === group)?.now
  }

  /** Groups already hinted in this app run, by profile. */
  const hintedGroups = new Set<string>()

  /** After a switch in a group no rule leads to, says once that the exit stays the same (R9). */
  async function hintUnusedGroup(group: string) {
    const profile = snapshot.value.active_id
    const key = JSON.stringify([profile, group])
    const applies = () =>
      !stopped &&
      snapshot.value.connected &&
      snapshot.value.mode === 'rule' &&
      snapshot.value.active_id === profile &&
      !hintedGroups.has(key)
    if (!applies()) return
    try {
      if ((await backend.groupUsage(group)) !== 'unused' || !applies()) return
    } catch (error) {
      // The switch itself worked; the hint is optional.
      console.error(error)
      return
    }
    hintedGroups.add(key)
    toast(tr('当前规则没有用到这个代理组，网络出口不会改变'), 'info', {
      label: tr('查看规则'),
      onClick: () => go({ page: 'rules', tab: 'running' }),
    })
  }

  /** A home-level attempt the failure banner can retry; `done` reads the outcome from the new snapshot. */
  interface HomeAttempt {
    action: HomeAction
    done: (next: Snapshot) => boolean
  }

  async function act(
    key: string | null,
    action: () => Promise<Snapshot>,
    success?: string,
    attempt?: HomeAttempt,
    options?: { silentError?: boolean },
  ) {
    const before = snapshot.value
    lastRunError.value = null
    if (attempt) {
      // A new explicit attempt retires the previous banner before it runs (R24).
      lastActionError.value = null
      lastFailedAction.value = null
    }
    const result = await run(key, action, options)
    if (!result) {
      if (attempt) {
        lastActionError.value = lastRunError.value ?? tr('操作没有完成')
        lastFailedAction.value = attempt.action
      }
      return undefined
    }
    const rejectedSettings = key === 'settings' && result.input_error
    const changed = rejectedSettings || newFailure(before, result)
    const failed = attempt ? !attempt.done(result) : false
    if (changed) {
      // A rejected settings save already shows inline when the caller asked for a silent error.
      if (!(rejectedSettings && options?.silentError)) {
        toast(
          changed,
          'error',
          !isAt('logs') ? { label: tr('查看日志'), onClick: () => go('logs') } : undefined,
        )
      }
    } else if (!failed && success) {
      const id = toast(success, 'success')
      if (attempt?.action.kind === 'connect' || attempt?.action.kind === 'disconnect') connectionToastId = id
    }
    if (attempt) {
      if (failed) {
        lastActionError.value = result.failure ?? changed ?? tr('操作没有完成')
        lastFailedAction.value = attempt.action
      } else if (changed) {
        lastActionError.value = changed
      }
    }
    if (backend.live) void backend.syncTray()
    if (rejectedSettings) {
      lastRunError.value = rejectedSettings
      return undefined
    }
    return result
  }

  const pendingUpdates = new Map<string, { settings: string; result: Promise<boolean> }>()

  function trackUpdate(id: string, quiet = false): Promise<boolean> {
    const profile = snapshot.value.profiles.find((item) => item.id === id)
    const settings = JSON.stringify([profile?.source, profile?.user_agent || snapshot.value.settings.subscription_user_agent, profile?.age_recipients])
    const pending = pendingUpdates.get(id)
    if (pending?.settings === settings) return pending.result

    const current = () => pendingUpdates.get(id)?.result === result
    const result: Promise<boolean> = Promise.resolve().then(() => fetchUpdate(id, quiet, current)).finally(() => {
      if (current()) {
        pendingUpdates.delete(id)
        delete busy[`update:${id}`]
      }
    })
    pendingUpdates.set(id, { settings, result })
    busy[`update:${id}`] = true
    return result
  }

  async function fetchUpdate(id: string, quiet: boolean, current: () => boolean) {
    profileUpdates[id] = { state: 'updating', reason: null }
    lastRunError.value = null
    let result: Snapshot | undefined
    let thrownError: string | null = null
    const session = connectionSessionId.value
    try {
      result = await backend.refresh(id)
      if (!current()) return false
      // Downloads run outside the mutation queue. A reply produced before a
      // profile switch or disconnect must not restore the previous session.
      if (session !== connectionSessionId.value) {
        const asked = actionSnapshots
        const latest = await backend.state(isAt('connections'))
        if (current() && asked === actionSnapshots) applyAction(latest)
      } else {
        applyAction(result)
      }
      if (!current()) return false
    } catch (error) {
      if (!current()) return false
      console.error(error)
      thrownError = error instanceof Error ? error.message : String(error)
      lastRunError.value = thrownError
    }
    const profile = result?.profiles.find((item) => item.id === id)
    const reason = !result ? thrownError ?? tr('订阅没有更新') : profile ? profile.failure : tr('没有这份配置')
    const attemptedMs = profile?.updated_ms ?? Date.now()
    if (reason) {
      profileUpdates[id] = { state: 'failure', reason, attemptedMs }
      if (!quiet) {
        toast(reason, 'error', {
          label: tr('重试'),
          onClick: () => {
            void trackUpdate(id, false)
          },
        })
      }
      if (!quiet && backend.live) void backend.syncTray()
      return false
    }
    profileUpdates[id] = { state: 'success', reason: null, attemptedMs }
    if (!quiet) toast(tr('订阅已更新'), 'success')
    if (!quiet && backend.live) void backend.syncTray()
    return true
  }

  /** Subscriptions in card order, used by update-all and the palette action. */
  function subscribeIds() {
    return snapshot.value.profiles.filter((item) => item.kind === 'subscription').map((item) => item.id)
  }

  const SUBSCRIPTION_POOL_CONCURRENCY = 3
  const SUBSCRIPTION_MAX_PER_HOST = 2

  /**
   * Bounded concurrent subscription refresh (`concurrency = 3`, max 2 per upstream host):
   * each card paints 更新中/成功/失败 independently, failures stay isolated with per-card
   * and batch retry, and progress survives page switches (R27, R29).
   */
  async function updateAll(targetIds?: readonly string[]) {
    if (busy.refreshAll) return
    const ids = targetIds ? [...new Set(targetIds)] : subscribeIds()
    if (!ids.length) return
    busy.refreshAll = true
    refreshProgress.value = { done: 0, total: ids.length, failed: 0 }
    const urlById = new Map(snapshot.value.profiles.map((item) => [item.id, item.source]))
    try {
      const { done, failed } = await runPool(
        ids,
        {
          concurrency: SUBSCRIPTION_POOL_CONCURRENCY,
          maxPerGroup: SUBSCRIPTION_MAX_PER_HOST,
          groupKey: (id) => hostOf(urlById.get(id) ?? ''),
          shouldStop: () => stopped,
          onProgress: (completed, failedCount) => {
            refreshProgress.value = {
              done: completed,
              total: ids.length,
              failed: failedCount,
            }
          },
        },
        (id) => trackUpdate(id, true),
      )
      if (backend.live) void backend.syncTray()
      if (ids.length) {
        const failedIds = failed ? ids.filter((id) => profileUpdates[id]?.state === 'failure') : []
        toast(
          failed ? tr('更新完成：{0}/{1}，{2} 个订阅失败', { 0: done, 1: ids.length, 2: failed }) : tr('全部订阅已更新'),
          failed ? 'error' : 'success',
          failed && failedIds.length
            ? {
                label: tr('重试失败'),
                onClick: () => {
                  void updateAll(failedIds)
                },
              }
            : failed
              ? {
                  label: tr('查看配置'),
                  onClick: () => go('profiles'),
                }
              : undefined,
        )
      }
    } finally {
      delete busy.refreshAll
    }
  }

  // A failure that arrives through polling still reaches the banner, without a retry target.
  watch(
    () => snapshot.value.failure,
    (next, prev) => {
      if (next && next !== prev) lastActionError.value = next
      if (!next && prev && lastActionError.value === prev && !lastFailedAction.value
        && snapshot.value.connected && snapshot.value.kernel_running && snapshot.value.packet_controller_ready !== false) {
        lastActionError.value = null
      }
    },
  )

  // A different config or a stopped kernel invalidates the per-node test results (R26, R7, R3).
  watch(
    () => [snapshot.value.active_id, snapshot.value.kernel_running] as const,
    ([id, running], [prevId, prevRunning]) => {
      if (id !== prevId || (prevRunning && !running)) {
        invalidateNodeTest(false)
        clearTestProgress()
        customNodeDelays.value = {}
        clearTailscaleStatuses()
      }
    },
  )

  // Reconnecting gets a fresh automatic lookup when the option is on (R40, R5).
  // Connecting with the exit IP sheet open answers the question the user asked
  // by opening it: one manual lookup, even with the automatic option off (R7).
  watch(
    () => snapshot.value.connected,
    (connected, was) => {
      if (connected && !was && autoExitIp.value) void queryExitIp()
      else if (connected && !was && exitIpSheetOpen.value && !exitIp.value) void queryExitIp({ manual: true })
      if (!connected && was) {
        clearExitIp()
        invalidateWebsiteProbe(true)
      }
    },
  )

  // App settings can arrive after the first snapshot, e.g. a released window
  // reopening on a live connection or a launch auto-connect that finished first
  // (R44). Disabling automatic lookup stops background queries and clears only
  // auto-fetched results while preserving manually triggered results (R40, R7).
  watch(autoExitIp, (enabled) => {
    if (!enabled) {
      if (!exitIpManual.value) {
        clearExitIp()
      }
      return
    }
    if (snapshot.value.connected && exitIp.value === null) void queryExitIp()
  })

  // A node, outbound-mode or profile switch may change the exit (R40, R5).
  // Marks any displayed result as stale even when automatic lookup is off.
  watch(exitIpSignature, (next, prev) => {
    if (!prev || !next || next === prev) return
    if (!snapshot.value.connected || snapshot.value.node_catalog.length === 0) return
    if (exitIp.value) exitIpStale.value = true
    invalidateWebsiteProbe(true)
    if (autoExitIp.value) void queryExitIp()
  })

  const isCurrent = (session: number) => !stopped && session === generation
  const isVisible = () => typeof document === 'undefined' || document.visibilityState !== 'hidden'

  function cancelPoll() {
    if (pollTimer !== null) clearTimeout(pollTimer)
    pollTimer = null
  }

  function schedulePoll(session: number, delay: number) {
    if (!isCurrent(session) || !isVisible()) return
    cancelPoll()
    pollTimer = setTimeout(() => {
      pollTimer = null
      void poll(session)
    }, delay)
  }

  let pollAgain = false
  function requestVisiblePoll(recheck = false, source: 'event' | 'confirmation' = 'event') {
    cancelPoll()
    if (!isCurrent(generation) || !isVisible()) return
    if (pollingSession === generation) {
      pollAgain ||= recheck
      return
    }
    void poll(generation, source)
  }

  function onVisibilityChange() { requestVisiblePoll(true) }

  function onIosNativeSync(event: Event) {
    if (!isIos.value || connecting.value) return
    const statusEvent = event.type === 'billow-ios-vpn-status'
    const status = statusEvent ? (event as CustomEvent<{ status?: string }>).detail?.status : undefined
    if (status === snapshot.value.packet_session_state) return
    requestVisiblePoll(statusEvent)
  }

  async function poll(session: number, source: 'timer' | 'event' | 'confirmation' = 'timer') {
    if (!isCurrent(session) || !isVisible()) return
    const watchConnections = isAt('connections') && snapshot.value.connected
    const connectionSession = connectionSessionId.value
    if (pollingSession !== session && (watchConnections || !hasBlockingBusy())) {
      pollingSession = session
      const asked = actionSnapshots
      try {
        const current = nativeSnapshot.value
        const connectionDetails = isAt('connections')
        const next = current.node_catalog_revision
          ? await backend.state(connectionDetails, current)
          : await backend.state(connectionDetails)
        const previousEngine = iosEngines.value.find((row) => row.connected)
        const needsIosRows = isIos.value && next.packet_session_state == null && (source !== 'timer' || next.platform !== 'ios' || !iosEngines.value.length
          || (previousEngine?.engine ?? null) !== next.running_engine
          || (previousEngine?.engineVersion ?? null) !== next.engine_version)
        const iosRows = needsIosRows ? await backend.iosEngines().catch(() => null) : null
        if (!isCurrent(session) || !isVisible() || (pollAgain && source !== 'confirmation')) return
        if (asked !== actionSnapshots) {
          // An action answered first with a newer snapshot; the next poll picks up from there.
        } else if (!hasBlockingBusy()) {
          apply(next)
          if (iosRows) iosEngines.value = iosRows
        } else if (watchConnections && connectionSession === connectionSessionId.value) {
          const live = snapshot.value
          if (next.connected && live.active_id === next.active_id && live.engine_identity === next.engine_identity) {
            apply({
              ...live,
              connections: next.connections,
              connection_total: next.connection_total,
              connections_error: next.connections_error,
              upload_total: next.upload_total,
              download_total: next.download_total,
            })
          }
        }
        pushTraffic(snapshot.value)
      } catch (error) {
        console.error(error)
      } finally {
        if (pollingSession === session) pollingSession = null
        if (pollAgain && isCurrent(session)) {
          pollAgain = false
          // Reading NetworkExtension preferences can itself emit a status event.
          // Finish the confirmation and resume the normal polling interval.
          if (source !== 'confirmation' && isVisible()) queueMicrotask(() => {
            if (isCurrent(session)) requestVisiblePoll(false, 'confirmation')
          })
        }
      }
    } else {
      pushTraffic(snapshot.value)
    }
    const fast = snapshot.value.kernel_running || connected.value
    const liveView = page.value === 'home' || isAt('connections') || isAt('logs')
    const mobile = isIos.value || isAndroid.value
    schedulePoll(session, mobile && !liveView && fast ? 5000 : fast ? 1000 : 3000)
  }

  async function initialize(session: number) {
    try {
      const shell = await backend.shell()
      if (!isCurrent(session)) return
      theme.value = shell.theme
      palette.value = normalizePalette(shell.palette)
      language.value = normalizeLanguage(shell.language)
      applyLocale(normalizeLocale(shell.locale))
      const saved = readPlaces()
      Object.assign(tabs, saved.tabs)
      const first = startPlace(shell.last_entry, saved)
      if (isTabbedPage(first.page)) Object.assign(tabs, { [first.page]: first.tab })
      page.value = first.page
      applyShellPreferences(shell, true)
    } catch (error) {
      console.error(error)
    }
    if (!isCurrent(session)) return
    applyTheme(theme.value)
    applyPalette(palette.value)
    try {
      const next = await backend.state()
      if (!isCurrent(session)) return
      apply(next)
    } catch (error) {
      console.error(error)
    }
    if (!isCurrent(session)) return
    loaded.value = true
    void backend.kernel().then((value) => {
      if (isCurrent(session)) kernel.value = value
    }).catch(console.error)
    if (backend.exitGuardStatus) {
      void backend.exitGuardStatus().then((view) => {
        if (isCurrent(session)) exitGuard.value = view
      }).catch(() => undefined)
    }
    if (backend.getLanGuard) {
      void backend.getLanGuard().then((view) => {
        if (isCurrent(session)) lanGuard.value = view
      }).catch(() => undefined)
    }
    if (backend.mcpPendingConfirmations) {
      void backend.mcpPendingConfirmations().then((items) => {
        if (isCurrent(session)) mcpPendingConfirms.value = items
      }).catch(() => undefined)
    }
    void backend.engines().then((value) => {
      if (isCurrent(session)) engines.value = value
    }).catch(console.error)
    void backend.appInfo().then((value) => {
      if (isCurrent(session)) {
        app.value = value
        if (value.platform === 'windows') void refreshWinServiceStatus()
        if (value.platform === 'ios') {
          void backend.iosSelected().then((selected) => {
            if (isCurrent(session) && !connecting.value) iosSelected.value = selected
          }).catch(console.error)
          if (snapshot.value.packet_session_state == null && !iosEngines.value.length) requestVisiblePoll()
        }
        if (backend.live && inTauri()) void appUpdate.checkAutomatically()
      }
    }).catch(console.error)
    void backend.wifiSceneStatus().then((status) => {
      if (isCurrent(session)) wifiScene.value = status
    }).catch(console.error)
    void backend.webdavSyncStatus().then((status) => {
      if (isCurrent(session)) syncStatus.value = status
    }).catch(console.error)
    try {
      const release = await backend.onChange((next) => {
        if (!isCurrent(session)) return
        // A subscription/guardian event can have been produced before a new
        // VPN session. Consult the system again instead of replaying that state.
        if (isIos.value && snapshot.value.packet_session_state != null) requestVisiblePoll(true)
        else apply(next)
      })
      if (!isCurrent(session)) {
        release()
        return
      }
      unlisten = release
    } catch (error) {
      console.error(error)
    }
    if (!isCurrent(session)) return
    try {
      const release = await backend.onNodeTest((event) => {
        if (isCurrent(session)) recordNodeTest(event)
      })
      if (!isCurrent(session)) {
        release()
        return
      }
      unlistenNodeTest = release
    } catch (error) {
      console.error(error)
    }
    if (!isCurrent(session)) return
    if (backend.onWifiSceneChanged) {
      try {
        const release = await backend.onWifiSceneChanged((status) => {
          if (isCurrent(session)) wifiScene.value = status
        })
        if (!isCurrent(session)) {
          release()
          return
        }
        unlistenWifiScene = release
      } catch (error) {
        console.error(error)
      }
    }
    if (!isCurrent(session)) return
    if (backend.onSyncStateChanged) {
      try {
        const release = await backend.onSyncStateChanged((status) => {
          if (isCurrent(session)) syncStatus.value = status
        })
        if (!isCurrent(session)) {
          release()
          return
        }
        unlistenSyncState = release
      } catch (error) {
        console.error(error)
      }
    }
    if (!isCurrent(session)) return
    if (backend.onShellChanged) {
      try {
        const release = await backend.onShellChanged((shell) => {
          if (!isCurrent(session)) return
          theme.value = shell.theme
          palette.value = normalizePalette(shell.palette)
          language.value = normalizeLanguage(shell.language)
          applyLocale(normalizeLocale(shell.locale))
          applyTheme(theme.value)
          applyPalette(palette.value)
          applyShellPreferences(shell, false)
        })
        if (!isCurrent(session)) {
          release()
          return
        }
        unlistenShell = release
      } catch (error) {
        console.error(error)
      }
    }
    if (!isCurrent(session)) return
    if (backend.onKillSwitchBlocking) {
      try {
        const release = await backend.onKillSwitchBlocking((event) => {
          if (!isCurrent(session)) return
          killSwitchBlock.value = { blocking: event.blocking, reason: event.reason }
          if (killSwitch.value) killSwitch.value = { ...killSwitch.value, blocking: event.blocking }
        })
        if (!isCurrent(session)) {
          release()
          return
        }
        unlistenKillSwitch = release
      } catch (error) {
        console.error(error)
      }
    }
    if (!isCurrent(session)) return
    if (backend.onServiceProbeItem) {
      try {
        const release = await backend.onServiceProbeItem((event) => {
          if (isCurrent(session)) dispatchServiceProbeItem(event)
        })
        if (!isCurrent(session)) {
          release()
          return
        }
        unlistenServiceProbeItem = release
      } catch (error) {
        console.error(error)
      }
    }
    if (!isCurrent(session)) return
    if (backend.onWebsiteProbeItem) {
      try {
        const release = await backend.onWebsiteProbeItem((event) => {
          if (isCurrent(session)) handleWebsiteProbeItem(event)
        })
        if (!isCurrent(session)) {
          release()
          return
        }
        unlistenWebsiteProbeItem = release
      } catch (error) {
        console.error(error)
      }
    }
    if (!isCurrent(session)) return
    if (backend.onLeakTestItem) {
      try {
        const release = await backend.onLeakTestItem((event) => {
          if (isCurrent(session)) dispatchLeakTestItem(event)
        })
        if (!isCurrent(session)) {
          release()
          return
        }
        unlistenLeakTestItem = release
      } catch (error) {
        console.error(error)
      }
    }
    if (!isCurrent(session)) return
    if (backend.onBandwidthTestProgress) {
      try {
        const release = await backend.onBandwidthTestProgress((event) => {
          if (isCurrent(session)) dispatchBandwidthTestProgress(event)
        })
        if (!isCurrent(session)) {
          release()
          return
        }
        unlistenBandwidthProgress = release
      } catch (error) {
        console.error(error)
      }
    }
    if (!isCurrent(session)) return
    if (backend.onBandwidthBatchProgress) {
      try {
        const release = await backend.onBandwidthBatchProgress((event) => {
          if (isCurrent(session)) dispatchBandwidthBatchProgress(event)
        })
        if (!isCurrent(session)) {
          release()
          return
        }
        unlistenBandwidthBatchProgress = release
      } catch (error) {
        console.error(error)
      }
    }
    if (!isCurrent(session)) return
    if (backend.onLanGuardChanged) {
      try {
        const release = await backend.onLanGuardChanged((view) => {
          if (isCurrent(session)) lanGuard.value = view
        })
        if (!isCurrent(session)) {
          release()
          return
        }
        unlistenLanGuard = release
      } catch (error) {
        console.error(error)
      }
    }
    if (!isCurrent(session)) return
    if (backend.onExitGuardChanged) {
      try {
        const release = await backend.onExitGuardChanged((view) => {
          if (isCurrent(session)) exitGuard.value = view
        })
        if (!isCurrent(session)) {
          release()
          return
        }
        unlistenExitGuard = release
      } catch (error) {
        console.error(error)
      }
    }
    if (!isCurrent(session)) return
    if (backend.onCliShimsChanged) {
      try {
        const release = await backend.onCliShimsChanged((cfg) => {
          if (isCurrent(session)) cliShims.value = cfg
        })
        if (!isCurrent(session)) {
          release()
          return
        }
        unlistenCliShims = release
      } catch (error) {
        console.error(error)
      }
    }
    if (!isCurrent(session)) return
    if (backend.onMcpStatusChanged) {
      try {
        const release = await backend.onMcpStatusChanged((status) => {
          if (isCurrent(session)) mcpStatus.value = status
        })
        if (!isCurrent(session)) {
          release()
          return
        }
        unlistenMcpStatus = release
      } catch (error) {
        console.error(error)
      }
    }
    if (!isCurrent(session)) return
    if (backend.onMcpConfirmRequest) {
      try {
        const release = await backend.onMcpConfirmRequest((req) => {
          if (!isCurrent(session)) return
          if (!mcpPendingConfirms.value.some((item) => item.requestId === req.requestId)) {
            mcpPendingConfirms.value = [...mcpPendingConfirms.value, req]
          }
        })
        if (!isCurrent(session)) {
          release()
          return
        }
        unlistenMcpConfirm = release
      } catch (error) {
        console.error(error)
      }
    }
    if (!isCurrent(session)) return
    document.addEventListener('visibilitychange', onVisibilityChange)
    if (typeof window !== 'undefined') {
      window.addEventListener('billow-ios-vpn-status', onIosNativeSync)
      window.addEventListener('billow-ios-foreground', onIosNativeSync)
    }
    schedulePoll(session, 1000)
  }

  function start() {
    if (starting) return starting
    stopped = false
    starting = initialize(++generation)
    return starting
  }

  function stop() {
    invalidateNodeTest(false)
    retiredRunId = 0
    customNodeDelays.value = {}
    clearTailscaleStatuses()
    dnsQueryOpen.value = false
    dnsQueryPrefill.value = null
    dnsQueryHistory.value = []
    appUpdate.stop()
    releaseTrafficStats()
    stopped = true
    clearTimeout(servicePoll)
    pollAgain = false
    generation += 1
    starting = null
    cancelPoll()
    document.removeEventListener('visibilitychange', onVisibilityChange)
    if (typeof window !== 'undefined') {
      window.removeEventListener('billow-ios-vpn-status', onIosNativeSync)
      window.removeEventListener('billow-ios-foreground', onIosNativeSync)
    }
    unlisten?.()
    unlisten = null
    unlistenNodeTest?.()
    unlistenNodeTest = null
    unlistenWifiScene?.()
    unlistenWifiScene = null
    unlistenSyncState?.()
    unlistenSyncState = null
    unlistenShell?.()
    unlistenShell = null
    unlistenKillSwitch?.()
    unlistenKillSwitch = null
    unlistenServiceProbeItem?.()
    unlistenServiceProbeItem = null
    unlistenWebsiteProbeItem?.()
    unlistenWebsiteProbeItem = null
    websiteProbeRunId += 1
    websiteProbeBusy.value = false
    websiteProbeBusyIds.value = new Set()
    nodeDelayHistory.value = {}
    unlistenLeakTestItem?.()
    unlistenLeakTestItem = null
    unlistenBandwidthProgress?.()
    unlistenBandwidthProgress = null
    unlistenBandwidthBatchProgress?.()
    unlistenBandwidthBatchProgress = null
    unlistenLanGuard?.()
    unlistenLanGuard = null
    unlistenExitGuard?.()
    unlistenExitGuard = null
    unlistenCliShims?.()
    unlistenCliShims = null
    unlistenMcpStatus?.()
    unlistenMcpStatus = null
    unlistenMcpConfirm?.()
    unlistenMcpConfirm = null
    mcpPendingConfirms.value = []
    serviceProbeSubscribers.clear()
    leakTestSubscribers.clear()
    bandwidthProgressSubscribers.clear()
    bandwidthBatchProgressSubscribers.clear()
    activeServiceProbeRunId = null
    retiredServiceProbeRunId = 0
    activeLeakTestRunId = null
    retiredLeakTestRunId = 0
    activeBandwidthRunId = null
    retiredBandwidthRunId = 0
    networkCheck.value = null
    profilesActionRequest.value = null
    rulesMatcherRequest.value = null
    rulesActionRequest.value = null
    leaveGuards.clear()
    bandwidthTestRequest.value = null
    resetTrafficInsights(null)
    closeTrafficDetail()
    toastTimers.forEach((timer) => clearTimeout(timer))
    toastTimers.clear()
    toastMeta.clear()
    toasts.value = []
  }

  function openSettings(tab: SettingsTab, focus?: string) {
    const resolved = resolveSettingsTab(tab, focus)
    const commit = () => {
      if (!tailscaleFeatureEnabled.value && (resolved === 'tailscale' || (focus != null && TAILSCALE_FOCUS_IDS.has(focus)))) {
        settingsTab.value = 'general'
        settingsFocus.value = 'tailscale-feature'
        toast(tr('请先在「通用 → 功能」开启 Tailscale'), 'info')
        return
      }
      settingsTab.value = resolved
      settingsFocus.value = focus ?? null
    }
    go('settings', undefined, { onCommit: commit })
  }

  /** Open the viewer on a tab, or on the one the user last read. */
  function openConfig(tab?: ConfigViewTab) {
    configView.value = tab ?? readConfigTab()
  }

  /** Open 配置 · 代理集 or 规则 · 规则集 with the details of one set. */
  function openProvider(kind: 'proxy' | 'rule', name: string) {
    const trimmed = name.trim()
    if (!trimmed) return
    go(kind === 'proxy' ? 'proxy-providers' : 'rule-providers', undefined, {
      onCommit() {
        focusProvider.value = { kind, name: trimmed }
      },
    })
  }

  /** Jump to Rules and run a one-shot static rule match evaluation (R5). */
  function openRuleMatch(payload: {
    target: string
    dstPort?: number | null
    process?: string | null
    fromConnections?: boolean
  }) {
    const target = payload.target.trim()
    if (!target) return
    openDiagnosticTarget('rules', {
      kind: 'rule-match',
      target,
      dstPort: payload.dstPort ?? null,
      process: payload.process?.trim() || null,
    })
  }

  /** Jump to Connections and prefill the search box with a domain/IP from Logs (R5). */
  function openConnectionSearch(query: string) {
    const trimmed = query.trim()
    if (trimmed) openDiagnosticTarget('connections', { kind: 'connection-search', query: trimmed })
  }

  /** Jump to Logs and search for a domain/IP, e.g. from a connection (R7). */
  function openLogSearch(query: string) {
    const trimmed = query.trim()
    if (trimmed) openDiagnosticTarget('logs', { kind: 'log-search', query: trimmed })
  }

  function openDiagnosticTarget(target: NavTarget, payload: DiagnosticTarget) {
    go(target, undefined, {
      onCommit() {
        diagnosticTarget.value = payload
      },
    })
  }

  async function saveEntry(next: string) {
    pendingEntry = next
    if (savingEntry) return
    savingEntry = true
    try {
      while (pendingEntry !== null) {
        const entry: string = pendingEntry
        pendingEntry = null
        await backend.setEntry(entry).catch(console.error)
      }
    } finally {
      savingEntry = false
    }
  }

  /** Tabs that are switched off or have nothing to show fall back to the first tab of their page. */
  function availablePlace(target: NavTarget): Place {
    const next = resolveTarget(target)
    if (next.page === 'profiles' && next.tab === 'nodes' && !customNodesVisible.value) return { page: 'profiles', tab: PAGE_TABS.profiles[0] }
    // Until the first snapshot nobody knows; the pages show their first tab meanwhile.
    if (loaded.value && next.tab === 'providers' && !proxySetsVisible.value) return { page: 'profiles', tab: PAGE_TABS.profiles[0] }
    if (loaded.value && next.tab === 'sets' && !ruleSetsVisible.value) return { page: 'rules', tab: PAGE_TABS.rules[0] }
    return next
  }

  /**
   * Go to a page and tab, or to one of the former page names (`connections`,
   * `logs`, `resources`, …). A page without a tab opens its first tab. `onCommit`
   * runs once unsaved work has let go, right before the change; it also runs when
   * the app is already there.
   */
  function go(target: NavTarget, group?: string, options?: { onCommit?: () => void }) {
    move(availablePlace(target), group, options?.onCommit, true)
  }

  /** What a navigation bar does: open a page on the tab it was left on. */
  function openPage(next: PageId) {
    if (page.value === next) return
    go(isTabbedPage(next) && next !== 'diagnostics' ? { page: next, tab: tabs[next] } : next)
  }

  /** What an in-page tab bar does. Unlike `go`, it adds no step for the back button. */
  function setTab<P extends TabbedPage>(target: P, tab: PageTabId<P>, onCommit?: () => void) {
    const next = availablePlace({ page: target, tab })
    if (page.value === target) {
      move(next, focusGroup.value ?? undefined, onCommit, false)
      return
    }
    const commit = () => {
      onCommit?.()
      Object.assign(tabs, { [target]: next.tab })
    }
    if (tabs[target] === next.tab) commit()
    else whenFree(commit)
  }

  function move(next: Place, group: string | undefined, onCommit: (() => void) | undefined, jump: boolean) {
    const changed = !samePlace(place.value, next)
    const commit = () => {
      onCommit?.()
      dropStaleReturns(next)
      if (jump && page.value === next.page && !samePlace(place.value, next)) tabJumps.value += 1
      if (isTabbedPage(next.page)) Object.assign(tabs, { [next.page]: next.tab })
      page.value = next.page
      focusGroup.value = group ?? null
      if (!changed) return
      rememberPlaces({ last: next, tabs: { profiles: tabs.profiles, rules: tabs.rules, activity: tabs.activity } })
      // Native writes run off the UI thread. Serialize/coalesce them so rapid
      // navigation cannot save an older page after the latest one.
      void saveEntry(entryOf(next))
      if (!loaded.value) return
      if (isAt('connections')) requestVisiblePoll(true)
      else if ((isIos.value || isAndroid.value) && (next.page === 'home' || isAt('logs'))) requestVisiblePoll()
    }
    if (changed) whenFree(commit)
    else commit()
  }

  /** Forget the ways back and the handoffs that the next place no longer belongs to. */
  function dropStaleReturns(next: Place) {
    const toConnections = samePlace(next, resolveTarget('connections'))
    const toRules = inReturnTarget('rules', next)
    // Preserve connectionReturn across nested connections -> rules -> sets/proxies hops (R5).
    const nestedFromRules =
      connectionReturn.value?.targetPage === 'rules' &&
      ruleReturn.value != null &&
      inReturnTarget(ruleReturn.value.targetPage, next)
    if (connectionReturn.value && !toConnections && !inReturnTarget(connectionReturn.value.targetPage, next) && !nestedFromRules) {
      connectionReturn.value = null
    }
    if (ruleReturn.value && !toRules && !inReturnTarget(ruleReturn.value.targetPage, next)) {
      ruleReturn.value = null
    }
    const handoff = diagnosticTarget.value?.kind
    const expected = handoff === 'rule-match' ? toRules : handoff === 'log-search' ? samePlace(next, resolveTarget('logs')) : toConnections
    if (handoff && !expected) diagnosticTarget.value = null
    if (!samePlace(next, resolveTarget('traffic'))) trafficStatsPeriod.value = null
  }

  function setTheme(next: ThemePreference) {
    theme.value = next
    applyTheme(next)
    void backend.setTheme(next).catch(console.error)
  }

  function setPalette(next: PalettePreference) {
    const resolved = normalizePalette(next)
    palette.value = resolved
    applyPalette(resolved)
    void backend.setPalette(resolved).catch(console.error)
  }

  /** Switching takes effect at once; the backend answers with the effective locale (R42). */
  async function setLanguage(next: LanguagePreference) {
    const preference = normalizeLanguage(next)
    language.value = preference
    if (preference !== 'system') applyLocale(preference)
    try {
      const shell = await backend.setLanguage(preference)
      language.value = normalizeLanguage(shell.language)
      applyLocale(normalizeLocale(shell.locale))
    } catch (error) {
      console.error(error)
    }
  }

  /** Re-read the app-level settings a restore may have replaced (R38, R5, R6, R7). */
  async function refreshShell() {
    try {
      const shell = await backend.shell()
      theme.value = shell.theme
      palette.value = normalizePalette(shell.palette)
      language.value = normalizeLanguage(shell.language)
      applyLocale(normalizeLocale(shell.locale))
      applyTheme(theme.value)
      applyPalette(palette.value)
      applyShellPreferences(shell, false)
    } catch (error) {
      console.error(error)
    }
    try {
      app.value = await backend.appInfo()
    } catch (error) {
      console.error(error)
    }
    try {
      wifiScene.value = await backend.wifiSceneStatus()
    } catch (error) {
      console.error(error)
    }
    try {
      syncStatus.value = await backend.webdavSyncStatus()
    } catch (error) {
      console.error(error)
    }
  }

  /** Write a backup file (optionally encrypted); the returned path is shown to the user (R38, R9). */
  function exportBackup(passphrase?: string | null) {
    return runExport(() => backend.exportBackup(passphrase))
  }

  /** Inspect a local backup text without mutating state (R9). */
  function inspectBackupText(text: string, passphrase?: string | null) {
    return backend.inspectBackupText(text, passphrase)
  }

  /** Compute a sanitized category-level diff for a local backup file without mutating state (R7). */
  function diffBackupText(text: string, passphrase?: string | null): Promise<BackupDiffSummary> {
    return backend.diffBackupText(text, passphrase)
  }

  /** Restore whole state or selected categories from a file. Always snapshots first on backend (R38, R7, R9). */
  async function restoreBackup(
    text: string,
    passphrase?: string | null,
    categories?: BackupCategory[] | null,
    profileConflict?: ProfileNameConflictPolicy | null,
  ) {
    const result = await run('backup', () =>
      backend.restoreBackup(text, passphrase, categories ?? null, profileConflict ?? null),
    )
    if (!result) return undefined
    await refreshShell()
    toast(t('backup.restored'), 'success')
    return result
  }

  /** Upload a backup to WebDAV (optionally encrypted); always user-initiated (R45, R9). */
  function uploadBackup(passphrase?: string | null) {
    return run('backup', () => backend.uploadBackup(passphrase))
  }

  /** Inspect a cloud backup without restoring; reads outer metadata without passphrase (R9). */
  function inspectRemoteBackup(name: string, passphrase?: string | null) {
    return backend.inspectRemoteBackup(name, passphrase)
  }

  /** Compute a sanitized category-level diff for a remote WebDAV backup (R7). */
  function diffRemoteBackup(name: string, passphrase?: string | null): Promise<BackupDiffSummary> {
    return backend.diffRemoteBackup(name, passphrase)
  }

  /** Restore a cloud backup (full or selected categories); always snapshots first on backend (R45, R7, R9). */
  async function restoreRemoteBackup(
    name: string,
    passphrase?: string | null,
    categories?: BackupCategory[] | null,
    profileConflict?: ProfileNameConflictPolicy | null,
  ) {
    const result = await run('backup', () =>
      backend.restoreRemoteBackup(name, passphrase, categories ?? null, profileConflict ?? null),
    )
    if (!result) return undefined
    await refreshShell()
    toast(t('backup.restored'), 'success')
    return result
  }

  async function readIosAfterAction() {
    const next = await backend.state()
    if (!next.ios_engines && next.packet_session_state == null) iosEngines.value = await backend.iosEngines()
    return next
  }

  /**
   * Whether the shell already shows the connection state (desktop sidebar status card, phone Home
   * connect card). The App layer provides it; without it the success toast keeps announcing.
   */
  let connectStatusVisible: () => boolean = () => false
  function setConnectStatusVisible(visible: () => boolean) {
    connectStatusVisible = visible
  }

  /** Explicit connect used by the command palette; no implicit add-profile dialog. */
  function connect() {
    if (connecting.value || connected.value) return Promise.resolve(undefined)
    if (isIos.value && snapshot.value.packet_session_state === 'unknown') {
      requestVisiblePoll()
      return Promise.resolve(undefined)
    }
    if (!hasProfiles.value) {
      adding.value = true
      return Promise.resolve(undefined)
    }
    if (!snapshot.value.active_id && snapshot.value.profiles.length > 1) {
      go('profiles')
      toast(tr('请先选择要使用的配置'), 'info')
      return Promise.resolve(undefined)
    }
    return act('connect', async () => {
      try {
        if (!snapshot.value.active_id) {
          connectStage.value = tr('正在初始化内核和配置资源…')
          if (snapshot.value.profiles.length === 0) {
            const activated = await backend.useCustomProfile()
            if (!activated.custom_profile_active || activated.failure) return activated
          } else {
            const id = snapshot.value.profiles[0]!.id
            const enabled = await backend.enable(id)
            if (enabled.active_id !== id || enabled.failure) return enabled
          }
        }
        if (isIos.value) {
          haptic('medium')
          const engine = await backend.iosSelected()
          iosSelected.value = engine
          connectStage.value = tr('正在初始化内核和配置资源…')
          const prepared = await backend.iosPrepareActive(undefined, engine)
          connectStage.value = tr('正在建立 VPN，请留意系统授权提示…')
          await backend.iosConnect(engine, prepared.version)
          const next = await readIosAfterAction()
          haptic('success')
          return next
        }
        connectStage.value = isAndroid.value || snapshot.value.packet_tunnel ? tr('正在建立 VPN，请留意系统授权提示…') : tr('正在建立代理连接…')
        return await backend.connect()
      } catch (error) {
        if (isIos.value) haptic('error')
        throw error
      } finally {
        connectStage.value = ''
      }
    }, connectStatusVisible() ? undefined : tr('已连接'), {
      action: { kind: 'connect' },
      done: (next) => isIos.value ? connected.value : next.connected,
    })
  }

  function disconnect() {
    if (connecting.value || (!connected.value && !snapshot.value.kernel_running && !lastActionError.value && !snapshot.value.failure)) return Promise.resolve(undefined)
    if (testing.value) invalidateNodeTest(true)
    const previousFailure = snapshot.value.failure
    return act('connect', async () => {
      if (!isIos.value) return backend.disconnect()
      haptic('light')
      await backend.iosDisconnect()
      iosStatus.value = {}
      const next = await readIosAfterAction()
      haptic('success')
      return next
    }, connectStatusVisible() ? undefined : tr('已断开'), {
      action: { kind: 'disconnect' },
      done: (next) => (!next.failure || next.failure === previousFailure) && (isIos.value ? !connected.value : !next.connected && !next.kernel_running),
    })
  }

  /** Billow stops and respawns the kernel; it shares the connect slot so other takeover changes wait (R35). */
  async function restartKernel() {
    if (connecting.value || !snapshot.value.connected) return undefined
    if (testing.value) invalidateNodeTest(true)
    restarting.value = true
    const previousSession = connectionSessionId.value
    try {
      const result = await act('connect', async () => {
        connectStage.value = tr('正在重启内核…')
        try {
          return await backend.restartKernel()
        } finally {
          connectStage.value = ''
        }
      }, tr('内核已重启'))
      // Mihomo need not provide an instance ID, and a successful restart can
      // complete between polls without an intermediate disconnected snapshot.
      if (result?.connected && result.kernel_running && !result.failure && previousSession === connectionSessionId.value) {
        connectionSessionId.value += 1
      }
      return result
    } finally {
      restarting.value = false
    }
  }

  /** 回收内存: success only toasts; the memory reading refreshes on its own stream. */
  async function gcKernel() {
    lastRunError.value = null
    const ok = await run('gc', async () => {
      await backend.gcKernel()
      return true
    })
    if (ok) toast(tr('已回收'), 'success')
    return ok
  }

  async function refreshWinServiceStatus() {
    if (busy.winService) return
    const session = generation
    const request = ++serviceRequest
    try {
      const status = await backend.winServiceStatus()
      if (isCurrent(session) && request === serviceRequest) winService.value = status
      return status
    } catch {
      return undefined
    }
  }

  async function changeWinService(action: ServiceAction) {
    if (busy.winService || stopped) return
    busy.winService = true
    const session = generation
    const request = ++serviceRequest
    const previous = winService.value
    if (serviceToast != null) dismissToast(serviceToast)
    winServiceFailure.value = null
    winServiceStage.value = 'Authorize'
    lastRunError.value = null
    const operations = {
      install: () => backend.installWinService(),
      repair: () => backend.repairWinService(),
      restart: () => backend.restartWinService(),
      uninstall: () => backend.uninstallWinService(),
    }
    const success = {
      install: tr('后台服务已安装并启动'),
      repair: tr('后台服务已修复'),
      restart: tr('后台服务已重启'),
      uninstall: tr('后台服务已卸载'),
    }
    const active = () => isCurrent(session) && request === serviceRequest && !!busy.winService
    const poll = async () => {
      const status = await backend.winServiceStatus().catch(() => null)
      if (!active()) return
      const stage = serviceProgress(status?.detail ?? null)
      if (stage) winServiceStage.value = stage
      servicePoll = setTimeout(poll, 150)
    }
    servicePoll = setTimeout(poll, 150)
    try {
      const status = await operations[action]()
      if (!active()) return
      if (action === 'uninstall' ? status.state !== 'not_installed' : !serviceReady(status, previous)) {
        throw new Error(status.detail ?? '')
      }
      winService.value = status
      toast(success[action], 'success', { dedupe: false })
      serviceToast = toastId
      return status
    } catch (error) {
      if (!active()) return
      const failure = serviceFailure(error)
      const actual = await backend.winServiceStatus().catch(() => null)
      if (!active()) return
      winService.value = actual
      winServiceFailure.value = { ...failure, action }
      const message = serviceFailureText(failure)
      lastRunError.value = message
      toast(message, failure.stage === 'Authorize' && failure.code === 1223 ? 'info' : 'error', { dedupe: false })
      serviceToast = toastId
      const edition = actual?.service_name === 'BillowRustKernelService' ? 'Rust'
        : actual?.service_name === 'BillowKernelService' ? 'Mihomo' : 'Windows'
      const record = [new Date().toISOString(), edition, action, actual?.state ?? 'unknown', message].join(' · ')
      winServiceHistory.value = [record, ...winServiceHistory.value.slice(0, 4)]
      return undefined
    } finally {
      clearTimeout(servicePoll)
      winServiceStage.value = null
      delete busy.winService
    }
  }

  function setMode(mode: Mode) {
    if (isIos.value) haptic('selection')
    return act('mode', () => backend.setMode(mode), undefined, {
      action: { kind: 'mode', mode },
      done: (next) => next.mode === mode,
    })
  }

  function setSystemProxy(on: boolean) {
    return act('proxy', () => backend.setSystemProxy(on), undefined, {
      action: { kind: 'takeover', target: 'system_proxy', on },
      done: (next) => next.system_proxy === on,
    })
  }

  function setTun(on: boolean) {
    return act('tun', () => backend.setTun(on), undefined, {
      action: { kind: 'takeover', target: 'tun', on },
      done: (next) => next.tun === on,
    })
  }

  /** Repeats the action behind the failure banner; success clears both the reason and the target. */
  function retryLastAction() {
    const action = lastFailedAction.value
    if (!action) return Promise.resolve(undefined)
    if (action.kind === 'mode') return setMode(action.mode)
    if (action.kind === 'disconnect') return disconnect()
    if (action.kind === 'takeover') return action.target === 'tun' ? setTun(action.on) : setSystemProxy(action.on)
    return connect()
  }

  return {
    get backend() {
      return backend
    },
    setBackend(next: Backend) {
      backend = next
    },
    appUpdate,
    snapshot,
    nodeCatalog,
    nodeIndex,
    catalogNames,
    kernel,
    engines,
    displayedKernel,
    app,
    theme,
    palette,
    language,
    page,
    tabs,
    place,
    tabJumps,
    isAt,
    openPage,
    setTab,
    focusGroup,
    focusProvider,
    openProvider,
    connectionReturn,
    ruleReturn,
    diagnosticTarget,
    openRuleMatch,
    openConnectionSearch,
    openLogSearch,
    connectionSessionId,
    settingsTab,
    settingsFocus,
    overrideRequest,
    customNodeImportRequest,
    profilesActionRequest,
    openProfilesAction,
    clearProfilesAction,
    rulesMatcherRequest,
    openRulesMatcher,
    clearRulesMatcher,
    rulesActionRequest,
    openRulesAction,
    clearRulesAction,
    appRuleActionRequest,
    openAppRuleAction,
    clearAppRuleAction,
    appRouting: computed(() => snapshot.value.settings.app_routing ?? defaultAppRoutingConfig()),
    appRuleDegradations: computed(() => snapshot.value.app_rule_degradations ?? []),
    splitLanePresets,
    lanGuard,
    exitGuard,
    cliShims,
    desktopAppIcons,
    ensureDesktopAppIcons,
    resolveDesktopAppIcon,
    mcpStatus,
    mcpPendingConfirms,
    registerLeaveGuard,
    bandwidthTestRequest,
    openBandwidthTest,
    closeBandwidthTest,
    troubleshootingRequest,
    openTroubleshooting,
    clearTroubleshooting,
    dnsQueryOpen,
    dnsQueryPrefill,
    openDnsQuery,
    dnsQueryHistory,
    recordDnsHistory,
    clearDnsHistory,
    favoriteNodes,
    isFavoriteNode,
    groupFavorites,
    toggleFavoriteNode,
    homePinnedGroups,
    isHomeGroupPinned,
    setHomePinnedGroups,
    toggleHomePinnedGroup,
    homeLayout,
    setHomeLayout,
    resetHomeLayout,
    websiteCheckTargets,
    setWebsiteCheckTargets,
    resetWebsiteCheckTargets,
    websiteProbeResults,
    websiteProbeBusy,
    websiteProbeBusyIds,
    websiteProbeStale,
    websiteProbeError,
    runWebsiteProbe,
    cancelWebsiteProbe,
    nodeDelayHistory,
    nodeDelaySamples,
    customNodeDelays,
    tailscaleStatuses,
    overrideLibrary,
    visualRules,
    visualRuleWarnings,
    winService,
    winServiceStage,
    winServiceFailure,
    winServiceHistory,
    wifiScene,
    syncStatus,
    openSettings,
    loaded,
    busy,
    toasts,
    traffic,
    trafficSamples,
    closedConnections,
    clearClosedConnections,
    adding,
    configView,
    openConfig,
    /** Home failure banner state (R24, R29). */
    lastActionError,
    lastFailedAction,
    /** Per-node test results and `已测/总数` for the proxy page (R26). */
    testResults,
    testTimes,
    testProgress,
    activeTest,
    testing,
    pendingTests,
    /** Per-card subscription update state and update-all counters (R27). */
    profileUpdates,
    refreshProgress,
    /** Last thrown backend message, so inline errors can show the real reason (R29). */
    lastRunError,
    current,
    hasProfiles,
    customNodes,
    hasCustomNodes,
    enabledCustomNodes,
    customNodesWarnings,
    customProfileActive,
    customNodesFeatureEnabled,
    customNodesVisible,
    proxySetsVisible,
    ruleSetsVisible,
    tailscaleFeatureEnabled,
    hasActiveTailscale,
    landingPresets,
    isAndroid,
    isWindows,
    isLinux,
    isMac,
    isIos,
    iosEngines,
    iosSelected,
    iosStatus,
    connected,
    connecting,
    connectStage,
    restarting,
    toast,
    dismissToast,
    pauseToast,
    resumeToast,
    /** Shared clipboard helper so a failure surfaces as a toast instead of silence (R28). */
    copyText,
    copyProxyEnv,
    start,
    stop,
    go,
    setTheme,
    setPalette,
    setLanguage,
    refreshShell,
    exportBackup,
    inspectBackupText,
    diffBackupText,
    restoreBackup,
    uploadBackup,
    inspectRemoteBackup,
    diffRemoteBackup,
    restoreRemoteBackup,
    connect,
    setConnectStatusVisible,
    disconnect,
    retryLastAction,
    /** Cycle system → light → dark so the palette command never needs a submenu. */
    cycleTheme() {
      const order: ThemePreference[] = ['system', 'light', 'dark']
      const next = order[(order.indexOf(theme.value) + 1) % order.length] ?? 'system'
      setTheme(next)
      return next
    },
    cyclePalette() {
      const next = PALETTES[(PALETTES.indexOf(palette.value) + 1) % PALETTES.length] ?? 'sapphire'
      setPalette(next)
      return next
    },
    refresh: () => run(null, () => backend.state()),

    toggleConnection() {
      if (connecting.value) return Promise.resolve(undefined)
      if (connected.value) return disconnect()
      return connect()
    },
    setMode,
    setSystemProxy,
    setTun,
    exclude: (pkg: string) => act(null, () => backend.exclude(pkg)),
    include: (pkg: string) => act(null, () => backend.include(pkg)),
    setAppRules: (mode: AppMode, packages: string[]) => act('apps', () => backend.setAppRules(mode, packages)),
    listDesktopProcesses: (): Promise<DesktopProcessList> => backend.listDesktopProcesses(),
    listDesktopInstalledApps: async (forceRefresh = false): Promise<DesktopInstalledAppList> => {
      const res = await backend.listDesktopInstalledApps(forceRefresh)
      if (res.supported) {
        indexDesktopInstalledApps(res.apps)
        desktopAppIconsLoaded = true
      }
      return res
    },
    setDesktopAppSplit: (split: DesktopAppSplit) =>
      act('desktopAppSplit', () => backend.setDesktopAppSplit(split), tr('分应用分流设置已保存')),
    readSystemClipboard: (): Promise<string> => backend.readSystemClipboard(),
    restoreAllDisabledRules: (): Promise<RulesSnapshot> => backend.restoreAllDisabledRules(),
    nodeDetail: (name: string): Promise<NodeDetailView> => backend.nodeDetail(name),

    addSubscription: (url: string) => act('add', () => backend.addSubscription(url)),
    addLocal: (name: string, content: string) => act('add', () => backend.addLocal(name, content)),
    stageInstallLink: (link: string) => act('add', () => backend.stageInstallLink(link)),
    confirmInstall: () => act(null, () => backend.confirmInstall(), tr('已添加订阅')),
    cancelInstall: () => act(null, () => backend.cancelInstall()),
    async enable(id: string) {
      if (testing.value) invalidateNodeTest(true)
      const before = snapshot.value
      lastRunError.value = null
      const result = await run(`enable:${id}`, () => backend.enable(id))
      if (!result) return undefined
      const target = result.profiles.find((item) => item.id === id)
      const switched = result.active_id === id && Boolean(target?.current) && !target?.failure && !target?.override_error
      const changed = newFailure(before, result)
      const targetError = !switched
        ? (target?.failure || target?.override_error || changed || result.failure || tr('配置未能启用'))
        : null
      if (changed || targetError) toast(changed ?? targetError!, 'error')
      else toast(tr('已切换配置'), 'success')
      if (backend.live) void backend.syncTray()
      return result
    },
    update: (id: string) => trackUpdate(id),
    updateAll,
    refreshAll: (ids?: readonly string[]) => updateAll(ids),
    remove: (id: string) => act(`remove:${id}`, () => backend.remove(id)),
    duplicateProfile: (id: string) =>
      act(`duplicate:${id}`, () => backend.duplicateProfile(id), tr('已创建配置副本')),
    exportProfileYaml: (id: string) => runExport(() => backend.exportProfileYaml(id)),
    saveCompositeProfile: (input: SaveCompositeProfileInput) =>
      act('composite:save', () => backend.compositeProfileSave(input), tr('已保存组合配置')),
    resyncCompositeProfile: (id: string) =>
      act(`composite:resync:${id}`, () => backend.resyncCompositeProfile(id), tr('已重新合成组合配置')),
    rename: (id: string, name: string) => act(null, () => backend.rename(id, name)),
    setSource: (id: string, url: string) => act(null, () => backend.setSource(id, url)),
    setUserAgent: (id: string, userAgent: string) => act(null, () => backend.setUserAgent(id, userAgent)),
    setInterval: (id: string, hours: number) => act(null, () => backend.setInterval(id, hours)),
    setAgeKey: (id: string, key: string) => act(null, () => backend.setAgeKey(id, key)),
    saveContent: (id: string, content: string) => act('content', () => backend.saveContent(id, content), tr('配置已保存')),
    saveOverride: (id: string, text: string) => act('override', () => backend.saveOverride(id, text)),
    previewFullOverridePipeline: (id: string, inlineDraft?: string | null): Promise<FullOverridePreview> =>
      backend.previewFullOverridePipeline(id, inlineDraft ?? null),
    /** Re-apply the active profile so a saved 覆写 takes effect without a manual re-enable. */
    applyOverride: (id: string) => act('override', () => backend.enable(id)),
    reorderProfiles: (ids: string[]) => act('reorder:profiles', () => backend.reorderProfiles(ids)),
    reorderCustomNodes: (ids: string[]) => act('reorder:customNodes', () => backend.reorderCustomNodes(ids)),

    /** Reusable override library actions (R1). */
    saveOverrideItem: (input: SaveOverrideItemInput) =>
      act('overrideLibrary:save', () => backend.saveOverrideItem(input), tr('已保存覆写')),
    deleteOverrideItem: (id: string) =>
      act(`overrideLibrary:delete:${id}`, () => backend.deleteOverrideItem(id), tr('已删除覆写')),
    setOverrideItemEnabled: (id: string, enabled: boolean) =>
      act(`overrideLibrary:toggle:${id}`, () => backend.setOverrideItemEnabled(id, enabled)),
    reorderOverrideItems: (ids: string[]) =>
      act('overrideLibrary:reorder', () => backend.reorderOverrideItems(ids)),
    setProfileOverrides: (profileId: string, overrideIds: string[]) =>
      act(`overrideLibrary:bind:${profileId}`, () => backend.setProfileOverrides(profileId, overrideIds)),
    confirmOverrideScript: (id: string, sha256: string) =>
      act(`overrideLibrary:confirm:${id}`, () => backend.confirmOverrideScript(id, sha256), tr('已确认远程脚本')),
    previewOverrideItem: (profileId: string, itemId: string, allowUnconfirmed = false) =>
      backend.previewOverrideItem(profileId, itemId, allowUnconfirmed),
    refreshOverrideItem: (id: string) =>
      act(`overrideLibrary:refresh:${id}`, () => backend.refreshOverrideItem(id), tr('远程覆写已更新')),

    /** Visual routing rules actions (R2). */
    saveVisualRules: (rules: VisualRule[]) =>
      act('visualRules:save', () => backend.saveVisualRules(rules), tr('已保存分流规则')),
    addVisualRule: (rule: VisualRule, prepend = true) =>
      act('visualRules:add', () => backend.addVisualRule(rule, prepend), tr('已添加分流规则')),
    previewVisualRules: (profileId: string | null, rules: VisualRule[]): Promise<VisualRulesPreview> =>
      backend.previewVisualRules(profileId, rules),

    /** Visual rule-providers / proxy-providers & curated packs (R9). */
    curatedRulePacks: (): Promise<CuratedRulePack[]> => backend.curatedRulePacks(),
    saveVisualProviders: (state: VisualProvidersState) =>
      act('visualProviders:save', () => backend.saveVisualProviders(state), tr('已保存规则集与代理集')),
    applyCuratedRulePack: (packId: string, policy: string, enabled: boolean) =>
      act(
        `visualProviders:pack:${packId}`,
        () => backend.applyCuratedRulePack(packId, policy, enabled),
        enabled ? tr('已启用精选规则包') : tr('已移除精选规则包'),
      ),

    /** Bounded local snapshots & reversible rollback (R3). */
    listSnapshots: (profileId?: string | null): Promise<SnapshotMeta[]> =>
      backend.listSnapshots(profileId ?? null),
    createManualSnapshot: (scope: string, profileId?: string | null, note?: string | null): Promise<SnapshotMeta> =>
      backend.createManualSnapshot(scope, profileId ?? null, note ?? null),
    snapshotDiff: (id: string): Promise<SnapshotDiffView> => backend.snapshotDiff(id),
    async rollbackSnapshot(id: string) {
      if (testing.value) invalidateNodeTest(true)
      const result = await act(
        `snapshots:rollback:${id}`,
        () => backend.rollbackSnapshot(id),
        tr('已回滚到选定快照'),
      )
      return result
    },
    deleteSnapshot: (id: string) => backend.deleteSnapshot(id),
    clearSnapshots: (scope?: string | null) => backend.clearSnapshots(scope ?? null),

    /** Windows optional background service mode (R4). */
    refreshWinServiceStatus,
    installWinService: () => changeWinService('install'),
    repairWinService: () => changeWinService('repair'),
    restartWinService: () => changeWinService('restart'),
    uninstallWinService: () => changeWinService('uninstall'),

    /** Cross-platform Wi-Fi / SSID scene automation (R5). */
    async refreshWifiSceneStatus(): Promise<WifiSceneStatus | undefined> {
      try {
        const status = await backend.wifiSceneStatus()
        wifiScene.value = status
        return status
      } catch (error) {
        console.error(error)
        return undefined
      }
    },
    async saveWifiSceneSettings(settings: WifiSceneSettings): Promise<WifiSceneStatus | undefined> {
      if (busy.wifiScene) return undefined
      busy.wifiScene = true
      lastRunError.value = null
      try {
        const status = await backend.setWifiSceneSettings(settings)
        wifiScene.value = status
        return status
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        lastRunError.value = message
        toast(message, 'error')
        return undefined
      } finally {
        delete busy.wifiScene
      }
    },
    async requestWifiScenePermission(openSettings = false): Promise<WifiSceneStatus | undefined> {
      if (busy.wifiScenePermission) return undefined
      busy.wifiScenePermission = true
      lastRunError.value = null
      try {
        const status = await backend.requestWifiScenePermission(openSettings)
        wifiScene.value = status
        return status
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        lastRunError.value = message
        toast(message, 'error')
        return undefined
      } finally {
        delete busy.wifiScenePermission
      }
    },

    /** WebDAV bidirectional automatic cloud sync & conflict resolution (R6). */
    async refreshSyncStatus(): Promise<SyncStatus | undefined> {
      try {
        const status = await backend.webdavSyncStatus()
        syncStatus.value = status
        return status
      } catch (error) {
        console.error(error)
        return undefined
      }
    },
    async setWebdavSyncSettings(
      enabled: boolean,
      intervalMins: number,
      maxRemote: number,
      encrypted: boolean,
    ): Promise<SyncStatus | undefined> {
      if (busy.webdavSync) return undefined
      busy.webdavSync = true
      lastRunError.value = null
      try {
        const status = await backend.setWebdavSyncSettings(enabled, intervalMins, maxRemote, encrypted)
        syncStatus.value = status
        return status
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        lastRunError.value = message
        toast(message, 'error')
        return undefined
      } finally {
        delete busy.webdavSync
      }
    },
    async setWebdavSyncPassphrase(passphrase: string): Promise<SyncStatus | undefined> {
      if (busy.webdavSync) return undefined
      busy.webdavSync = true
      lastRunError.value = null
      try {
        const status = await backend.setWebdavSyncPassphrase(passphrase)
        syncStatus.value = status
        toast(tr('已保存加密同步口令到系统凭据库'), 'success')
        return status
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        lastRunError.value = message
        toast(message, 'error')
        return undefined
      } finally {
        delete busy.webdavSync
      }
    },
    async clearWebdavSyncPassphrase(): Promise<SyncStatus | undefined> {
      if (busy.webdavSync) return undefined
      busy.webdavSync = true
      lastRunError.value = null
      try {
        const status = await backend.clearWebdavSyncPassphrase()
        syncStatus.value = status
        toast(tr('已清除加密同步口令'), 'success')
        return status
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        lastRunError.value = message
        toast(message, 'error')
        return undefined
      } finally {
        delete busy.webdavSync
      }
    },
    async triggerWebdavSync(passphrase?: string | null): Promise<SyncStatus | undefined> {
      if (busy.webdavSync) return undefined
      busy.webdavSync = true
      lastRunError.value = null
      try {
        const status = await backend.triggerWebdavSync(passphrase ?? null)
        syncStatus.value = status
        if (status.phase === 'synced') {
          await refreshShell()
          const next = await backend.state()
          applyAction(next)
          toast(tr('云端同步完成'), 'success')
        } else if (status.phase === 'conflict') {
          toast(tr('检测到云端与本机同步冲突，请手动选择保留版本'), 'info')
        }
        return status
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        lastRunError.value = message
        toast(message, 'error')
        return undefined
      } finally {
        delete busy.webdavSync
      }
    },
    async resolveWebdavSyncConflict(
      resolution: SyncConflictResolution,
      passphrase?: string | null,
    ): Promise<SyncStatus | undefined> {
      if (busy.webdavSync) return undefined
      busy.webdavSync = true
      lastRunError.value = null
      try {
        const status = await backend.resolveWebdavSyncConflict(resolution, passphrase ?? null)
        syncStatus.value = status
        await refreshShell()
        const next = await backend.state()
        applyAction(next)
        toast(
          resolution === 'keep_local'
            ? tr('已保留本机版本并同步至云端')
            : resolution === 'use_remote'
              ? tr('已采用云端版本（本机快照已保留）')
              : tr('已按分类合并并同步至云端'),
          'success',
        )
        return status
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        lastRunError.value = message
        toast(message, 'error')
        return undefined
      } finally {
        delete busy.webdavSync
      }
    },

    /** Open local data directory on desktop and return its path (R7). */
    async openDataDir(): Promise<string | undefined> {
      lastRunError.value = null
      try {
        return await backend.openDataDir()
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        lastRunError.value = message
        toast(message, 'error')
        return undefined
      }
    },

    /** Preview custom-node input outside the action queue so typing never blocks mutations. */
    previewCustomNodesImport: (raw: string) => backend.previewCustomNodesImport(raw),
    async importCustomNodes(
      raw: string,
      dialer?: DialerTarget | null,
    ): Promise<CustomNodesImportResult | undefined> {
      lastRunError.value = null
      const result = await run('customNodes:import', async () => {
        const res = await backend.importCustomNodes(raw, dialer)
        applyAction(res.snapshot)
        return res
      })
      if (!result) return undefined
      if (result.imported.length > 0) {
        customNodesFeatureEnabled.value = true
        rememberCustomNodesEnabled(true)
        if (result.imported.some((node) => node.protocol.toLowerCase() === 'tailscale' && node.enabled)) {
          tailscalePreferenceExplicit = true
          tailscaleFeatureEnabled.value = true
          rememberTailscaleEnabled(true)
        }
      }
      if (result.errors.length > 0) {
        toast(
          tr('已导入 {0} 个自建节点，{1} 条未识别', {
            0: result.imported.length,
            1: result.errors.length,
          }),
          'info',
        )
      } else {
        toast(tr('已导入 {0} 个自建节点', { 0: result.imported.length }), 'success')
      }
      if (backend.live) void backend.syncTray()
      return result
    },
    async saveCustomNode(input: SaveCustomNodeInput) {
      const beforeEnabledTailscaleIds = new Set(
        snapshot.value.custom_nodes.nodes
          .filter((node) => node.protocol.toLowerCase() === 'tailscale' && node.enabled)
          .map((node) => node.id),
      )
      const result = await act('customNodes:save', () => backend.saveCustomNode(input), tr('已保存自建节点'))
      if (result) {
        const addedOrEnabledTailscale = result.custom_nodes.nodes.some(
          (node) => node.protocol.toLowerCase() === 'tailscale' && node.enabled && !beforeEnabledTailscaleIds.has(node.id),
        )
        if (addedOrEnabledTailscale && !tailscaleFeatureEnabled.value) {
          tailscalePreferenceExplicit = true
          tailscaleFeatureEnabled.value = true
          rememberTailscaleEnabled(true)
        }
      }
      return result
    },
    deleteCustomNode: (id: string) =>
      act(`customNodes:delete:${id}`, () => backend.deleteCustomNode(id), tr('已删除自建节点')),
    async setCustomNodeEnabled(id: string, enabled: boolean) {
      const result = await act(`customNodes:toggle:${id}`, () => backend.setCustomNodeEnabled(id, enabled))
      if (result && enabled) {
        const target = result.custom_nodes.nodes.find((node) => node.id === id)
        if (target && target.protocol.toLowerCase() === 'tailscale' && !tailscaleFeatureEnabled.value) {
          tailscalePreferenceExplicit = true
          tailscaleFeatureEnabled.value = true
          rememberTailscaleEnabled(true)
        }
      }
      return result
    },
    setCustomNodesOverlay: (enabled: boolean) =>
      act(
        'customNodes:overlay',
        () => backend.setCustomNodesOverlay(enabled),
        enabled ? tr('已开启叠加到当前订阅') : tr('已关闭叠加到当前订阅'),
      ),
    saveLandingRules: (rulesEnabled: boolean, rules: LandingRule[]) =>
      act('customNodes:rules', () => backend.saveLandingRules(rulesEnabled, rules), tr('已保存落地分流规则')),
    useCustomProfile: () => {
      if (testing.value) invalidateNodeTest(true)
      return act('customNodes:useProfile', () => backend.useCustomProfile(), tr('已切换到纯自建节点'))
    },
    async testCustomNode(id: string): Promise<CustomNodeDelayResult | undefined> {
      const key = `customNodes:test:${id}`
      if (busy[key]) return undefined
      busy[key] = true
      lastRunError.value = null
      try {
        const result = await backend.testCustomNode(id)
        customNodeDelays.value = { ...customNodeDelays.value, [result.id]: result }
        if (result.error) toast(result.error, 'info')
        return result
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        lastRunError.value = message
        toast(message, 'error')
        return undefined
      } finally {
        delete busy[key]
      }
    },
    async testAllCustomNodes(): Promise<CustomNodeDelayResult[] | undefined> {
      const key = 'customNodes:testAll'
      if (busy[key]) return undefined
      busy[key] = true
      lastRunError.value = null
      try {
        const results = await backend.testAllCustomNodes()
        const next = { ...customNodeDelays.value }
        for (const item of results) next[item.id] = item
        customNodeDelays.value = next
        if (results.length > 0) {
          const ok = results.filter((item) => !item.failed && item.delay_ms != null).length
          const failed = results.length - ok
          const explicitError =
            ok === 0 && results.every((item) => Boolean(item.error))
              ? results.find((item) => item.error)?.error ?? null
              : null
          if (explicitError) {
            toast(explicitError, 'info')
          } else {
            announceTestCounts(ok, failed)
          }
        }
        return results
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        lastRunError.value = message
        toast(message, 'error')
        return undefined
      } finally {
        delete busy[key]
      }
    },
    async exportNodeShare(id: string): Promise<CustomNodeShare | undefined> {
      lastRunError.value = null
      try {
        return await backend.exportNodeShare(id)
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        lastRunError.value = message
        toast(message, 'error')
        return undefined
      }
    },
    async setCustomNodesFeatureEnabled(enabled: boolean, options?: { silent?: boolean }) {
      customNodesFeatureEnabled.value = enabled
      rememberCustomNodesEnabled(enabled)
      if (!enabled) {
        if (snapshot.value.custom_profile_active && snapshot.value.profiles.length > 0) {
          const fallback = snapshot.value.profiles[0]!
          await act(`enable:${fallback.id}`, () => backend.enable(fallback.id))
        }
        if (snapshot.value.custom_nodes.overlay_enabled) {
          await act('customNodes:overlay', () => backend.setCustomNodesOverlay(false))
        }
        if (!options?.silent) {
          toast(tr('已关闭自建节点，可在「设置 → 通用」重新开启'), 'info')
        }
      } else if (!options?.silent) {
        toast(tr('已开启自建节点与落地'), 'success')
      }
    },
    async setTailscaleFeatureEnabled(enabled: boolean, options?: { silent?: boolean }): Promise<boolean> {
      if (enabled) {
        tailscalePreferenceExplicit = true
        tailscaleFeatureEnabled.value = true
        rememberTailscaleEnabled(true)
        if (!options?.silent) {
          toast(tr('已开启 Tailscale'), 'success')
        }
        return true
      }

      if (busy['tailscale:feature']) return false
      busy['tailscale:feature'] = true
      try {
        const snap = snapshot.value
        const needsRoutingReset = Boolean(snap.settings.tailscale_routing?.enabled)
        const needsBypassReset = Boolean((snap.settings.system_proxy?.tailscale_bypass || '').trim())
        if (needsRoutingReset || needsBypassReset) {
          const nextSettings: KernelSettings = {
            ...snap.settings,
            ...(needsRoutingReset ? { tailscale_routing: { ...snap.settings.tailscale_routing, enabled: false } } : {}),
            ...(needsBypassReset ? { system_proxy: { ...snap.settings.system_proxy, tailscale_bypass: '' } } : {}),
          }
          const saved = await act('settings', () => backend.saveSettings(nextSettings))
          if (!saved || saved.input_error) {
            return false
          }
        }
        const enabledTailscaleNodes = snapshot.value.custom_nodes.nodes.filter(
          (node) => node.protocol.toLowerCase() === 'tailscale' && node.enabled,
        )
        for (const node of enabledTailscaleNodes) {
          const toggled = await act(`customNodes:toggle:${node.id}`, () => backend.setCustomNodeEnabled(node.id, false))
          if (!toggled || toggled.input_error) {
            if (toggled?.input_error) {
              lastRunError.value = toggled.input_error
              toast(toggled.input_error, 'error')
            }
            return false
          }
        }
        if (hasActiveTailscaleConfig(snapshot.value)) {
          if (!lastRunError.value && !options?.silent) {
            toast(tr('停用 Tailscale 配置未生效，请重试'), 'error')
          }
          return false
        }
        tailscalePreferenceExplicit = true
        tailscaleFeatureEnabled.value = false
        rememberTailscaleEnabled(false)
        clearTailscaleStatuses()
        if (settingsTab.value === 'tailscale') {
          settingsTab.value = 'general'
        }
      } finally {
        delete busy['tailscale:feature']
      }
      if (!options?.silent) {
        toast(tr('已关闭 Tailscale，可在「设置 → 通用」重新开启'), 'info')
      }
      return true
    },

    async selectNode(group: string, node: string) {
      if (isIos.value) haptic('selection')
      const before = selectedNode(snapshot.value, group)
      const result = await act(`select:${group}`, () => backend.selectNode(group, node))
      if (result && !result.nodes_error && before !== node && selectedNode(result, group) === node) {
        void hintUnusedGroup(group)
      }
      return result
    },
    /** 恢复自动: a fixed url-test / fallback group picks by its own strategy again (R28). */
    unfixGroup: (group: string) => act(`select:${group}`, () => backend.unfixGroup(group), tr('已恢复自动选择')),

    /** Per-group test stamps the local result time so headers can show "测速 …" (R26). */
    async testGroup(group: string) {
      if (testing.value) return undefined
      const names = snapshot.value.node_catalog.find((item) => item.name === group)?.nodes.map((item) => item.name) ?? []
      const result = await runNodeTest({ kind: 'group', group }, `test:${group}`, names, () => backend.testGroup(group))
      // A snapshot that only reports "kernel not running" is not a test result.
      if (result && !result.nodes_error) {
        const names = snapshot.value.node_catalog.find((item) => item.name === group)?.nodes.map((item) => item.name) ?? []
        stampTestTimes(names)
        announceNodeTest(result, names, true)
      }
      return result
    },
    /**
     * Test-all progress arrives through `node-test`; the stream supplies both the
     * per-node result and its time. Once the final snapshot lands the overlay is
     * dropped so newer polled delays win instead of being shadowed forever (R26).
     */
    async testAll() {
      if (testing.value) return undefined
      const names = [...new Set(snapshot.value.node_catalog.flatMap((group) => group.nodes.map((node) => node.name)))]
      const result = await runNodeTest({ kind: 'all' }, 'testAll', names, () => backend.testAll())
      if (result && !result.nodes_error) {
        announceNodeTest(result)
      } else if (result?.nodes_error) {
        clearTestProgress()
      }
      return result
    },
    async testNode(node: string) {
      if (testing.value) return undefined
      const result = await runNodeTest({ kind: 'node' }, `node:${node}`, [node], () => backend.testNode(node))
      if (result && !result.nodes_error) stampTestTimes([node])
      return result
    },
    /** Retest only currently failed/timed-out nodes globally or inside one group (R3). */
    async retestFailedNodes(group?: string) {
      if (testing.value) return undefined
      const failedNames = collectFailedNodeNames(snapshot.value.node_catalog, { group })
      if (!failedNames.length) return undefined
      const scope = group ? ({ kind: 'failed', group } as const) : ({ kind: 'failed' } as const)
      const key = group ? `test:${group}` : 'testFailed'
      const result = await runNodeTest(scope, key, failedNames, () => backend.testFailedNodes(group ?? null))
      if (result && !result.nodes_error) {
        stampTestTimes(failedNames)
        announceNodeTest(result, failedNames)
      } else if (result?.nodes_error) {
        clearTestProgress()
      }
      return result
    },
    cancelNodeTest,

    closeConnection: (id: string | null) => act(null, () => backend.closeConnection(id)),
    /** `null` closes every connection; a list closes exactly those rows (R30). */
    async closeConnections(ids: string[] | null) {
      lastRunError.value = null
      const result = await run('close-connections', () => backend.closeConnections(ids))
      if (!result) return undefined
      // The backend sets `notice` for this call alone, so a repeated failure count still toasts.
      if (result.notice) toast(result.notice, 'error', { dedupe: false })
      else toast(ids ? tr('已关闭 {0} 条连接', { 0: ids.length }) : tr('已关闭全部连接'), 'success')
      return result
    },
    /** Export filtered connections as CSV/JSON (R1). */
    exportConnections: (filename: string, content: string): Promise<string | null> =>
      backend.exportConnections(filename, content),
    /** Runs outside the action queue: a slow resolver must not hold up other controls. */
    tailscaleLogin: (node: string, check: boolean, openOrigin?: string) => backend.tailscaleLogin(node, check, openOrigin),
    async tailscaleStatus(node: string): Promise<TailscaleStatus> {
      // A previous profile can contain a different device with the same name.
      const read = Symbol()
      tailscaleReads.set(node, read)
      try {
        const status = await backend.tailscaleStatus(node)
        if (tailscaleReads.get(node) === read) {
          tailscaleStatuses.value = { ...tailscaleStatuses.value, [node]: status }
        }
        return status
      } finally {
        if (tailscaleReads.get(node) === read) tailscaleReads.delete(node)
      }
    },
    tailscalePing: (node: string, target: string): Promise<TailscalePingResult> =>
      backend.tailscalePing(node, target),
    async tailscaleLogout(node: string): Promise<TailscaleLogoutResult> {
      const result = await backend.tailscaleLogout(node)
      tailscaleReads.delete(node)
      if (node in tailscaleStatuses.value) {
        const next = { ...tailscaleStatuses.value }
        delete next[node]
        tailscaleStatuses.value = next
      }
      return result
    },
    dnsQuery: (name: string, qtype: DnsQueryType) => backend.dnsQuery(name, qtype),
    /** Side-by-side direct vs proxy DNS comparison query outside the action queue (R7). */
    dnsCompareQuery: (name: string, qtype: DnsQueryType, directServer?: string | null): Promise<DnsCompareResult> =>
      backend.dnsCompareQuery(name, qtype, directServer ?? null),
    /** Read-only static rule match evaluation outside the mutating action queue (R2, R4). */
    matchRule: (input: RuleMatchInput) => backend.matchRule(input),
    /**
     * The custom rule a connection matched, ready to edit (R10). Null when the
     * hit belongs to the subscription, cannot be attributed, or the rule is gone.
     */
    async customRuleOf(row: Pick<ConnectionRow, 'rule' | 'rule_payload' | 'chains'>): Promise<VisualRule | null> {
      try {
        const id = await backend.matchCustomRule({
          rule: row.rule,
          rule_payload: row.rule_payload,
          policy: row.chains.at(-1) ?? null,
        })
        return snapshot.value.visual_rules.rules.find((rule) => rule.id === id) ?? null
      } catch (error) {
        console.error(error)
        return null
      }
    },
    /** The enabled custom rule a new one would repeat, in the global or current profile's rules (R10). */
    duplicateRuleOf: (candidate: Pick<VisualRule, 'scope' | 'rule_type' | 'value'>, ignoreId: string | null = null) =>
      findDuplicateVisualRule(snapshot.value.visual_rules.rules, candidate, snapshot.value.active_id, ignoreId),
    /** Exit IP lookup, its stale mark, manual flag, signature and last failure (R40, R4, R7). */
    exitIp,
    exitIpStale,
    exitIpBusy,
    exitIpError,
    exitIpManual,
    exitIpElapsed,
    exitIpSignature,
    autoExitIp,
    showTraySpeed,
    queryExitIp,
    clearExitIp,
    setAutoExitIp,
    /** In-place exit IP sheet (tools, command palette, home row). */
    exitIpSheetOpen,
    openExitIpSheet,
    closeExitIpSheet,
    /** Traffic stats dialog, recording switch and clear-all (R43). */
    trafficStatsOpen,
    trafficStatsRequest,
    trafficStatsPeriod,
    trafficStats,
    trafficStatsBusy,
    trafficStatsError,
    trafficStatsRange,
    loadTrafficStats,
    releaseTrafficStats,
    openTrafficStats,
    setTrafficRecording,
    clearTrafficHistory,
    exportTrafficStats,
    /** Network check dialog and its commands (R1, R2, R8). */
    networkCheck,
    openNetworkCheck,
    closeNetworkCheck,
    nextProbeRunId,
    serviceProbe,
    serviceProbeGroup,
    cancelServiceProbe,
    onServiceProbeItem,
    leakTest,
    onLeakTestItem,
    /** On-demand bounded bandwidth test (R8, R10). */
    nextBandwidthRunId,
    bandwidthTest,
    cancelBandwidthTest,
    onBandwidthTestProgress,
    bandwidthTestBatch,
    cancelBandwidthTestBatch,
    onBandwidthBatchProgress,
    /** Default-off preferences (R3, R4, R7). */
    setExitIpDetails,
    setInsecureNodeMarks,
    setTrafficInsights,
    setHomeTodayUsage,
    trafficInsights,
    trafficInsightsBusy,
    trafficInsightsError,
    loadTrafficInsights,
    /** App / domain / node drill-down of the traffic stats. */
    trafficDetail,
    trafficDetailBusy,
    trafficDetailError,
    loadTrafficDetail,
    closeTrafficDetail,
    clearTrafficInsights,
    /** Kill Switch (R5). */
    killSwitch,
    killSwitchBlock,
    loadKillSwitch,
    setKillSwitch,
    restoreNetwork,
    /** Subscription auto test and hidden nodes (R6). */
    setProfileAutoOptions,
    restoreAutoHidden,
    clearLogs: () => act(null, () => backend.clearLogs()),
    async setRuntimeLogLevel(level: RuntimeLogLevel): Promise<RuntimeLogLevelResult | undefined> {
      lastRunError.value = null
      const result = await run('logLevel', async () => {
        const res = await backend.setRuntimeLogLevel(level)
        applyAction(res.snapshot)
        return res
      })
      if (!result) return undefined
      if (result.applied_live) {
        toast(tr('内核日志级别已切换为 {0}', { 0: result.level }), 'success')
      } else if (snapshot.value.connected || snapshot.value.kernel_running) {
        toast(tr('已保存日志级别为 {0}，当前内核不支持热切换，将在下次重载或重启生效', { 0: result.level }), 'info')
      } else {
        toast(tr('已保存日志级别为 {0}，连接后生效', { 0: result.level }), 'success')
      }
      if (backend.live) void backend.syncTray()
      return result
    },
    linuxTunStatus: (): Promise<LinuxTunStatus> => backend.linuxTunStatus(),
    async authorizeLinuxTun(): Promise<LinuxTunStatus | undefined> {
      if (busy.linuxTun) return undefined
      busy.linuxTun = true
      lastRunError.value = null
      try {
        const status = await backend.authorizeLinuxTun()
        if (status.ready) toast(tr('TUN 权限授权成功'), 'success')
        return status
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        lastRunError.value = message
        toast(message, 'error')
        return undefined
      } finally {
        delete busy.linuxTun
      }
    },
    async clearSmartHistory() {
      const profileId = snapshot.value.active_id
      if (!profileId || busy['flush:smart']) return
      const result = await run('flush:smart', () => backend.flushCache('smart', profileId))
      if (result?.notice) toast(tr(result.notice), 'error', { dedupe: false })
      else if (result) toast(tr('当前配置的 Smart 历史已清除'), 'success')
    },
    flushCache: (which: 'fakeip' | 'dns') =>
      act(`flush:${which}`, () => backend.flushCache(which), which === 'fakeip' ? tr('FakeIP 缓存已清除') : tr('DNS 缓存已清除')),
    restartKernel,
    gcKernel,
    /**
     * `quiet` skips the success toast for rows that apply in place and show their
     * own state; `message` replaces it, e.g. for a reset.
     */
    async saveSettings(patch: Partial<KernelSettings>, options?: { quiet?: boolean; message?: string }) {
      // Failures surface either next to the Settings pane (when it is on screen) or as a toast, never both (R9).
      // Read at completion time, so leaving Settings mid-save still falls back to the toast.
      const inline = { get silentError() { return settingsSaveErrorInline.value } }
      const result = await act('settings', async () => {
        const settings = { ...snapshot.value.settings, ...patch }
        if (!('geo_urls' in patch)) return backend.saveSettings(settings)
        const message = tr('GEO 下载地址保存失败，请检查后重试。')
        try {
          const result = await backend.saveSettings(settings)
          return result.input_error ? { ...result, input_error: message } : result
        } catch {
          throw new Error(message)
        }
      },
        options?.message ?? (options?.quiet ? undefined : tr('内核设置已保存')), undefined, inline)
      settingsSaveError.value = !inline.silentError || result
        ? null
        : lastRunError.value ?? tr('设置没有保存，请重试')
      return result
    },
    /** Enables device-local `node_probe` in place and reloads the kernel when not yet enabled (R8). */
    async ensureNodeProbe(): Promise<boolean> {
      if (snapshot.value.settings.node_probe) return true
      const result = await act(
        'settings',
        () => backend.saveSettings({ ...snapshot.value.settings, node_probe: true }),
        tr('已开启节点探针'),
      )
      return Boolean(result && result.settings.node_probe && !result.input_error)
    },
    settingsSaveError,
    settingsSaveErrorInline,
    async openUwpTool() {
      const ok = await run('uwp', async () => {
        await backend.openUwpTool()
        return true
      })
      if (ok) toast(tr('已打开 UWP 回环豁免工具'), 'success')
    },

    async setChannel(channel: KernelChannel) {
      busy.kernel = true
      try {
        kernel.value = await backend.setChannel(channel)
        if (kernel.value.failure) toast(kernel.value.failure, 'error')
        else toast(tr('已切换到{0}内核', { 0: channel === 'stable' ? tr('稳定版') : tr('预览版') }), 'success')
      } catch (error) {
        toast(String(error), 'error')
      } finally {
        delete busy.kernel
      }
    },
    async refreshKernel() {
      busy.kernel = true
      try {
        kernel.value = await backend.refreshKernel()
        if (kernel.value.failure) toast(kernel.value.failure, 'error')
        else toast(tr('内核已是最新'), 'success')
      } catch (error) {
        toast(String(error), 'error')
      } finally {
        delete busy.kernel
      }
    },
    /** Serialized engine switch; a rejected target keeps the live session. */
    async setEngine(engine: KernelEngine) {
      if (engine === snapshot.value.engine) return
      if (testing.value) invalidateNodeTest(true)
      busy.engine = true
      try {
        applyAction(await backend.setEngine(engine))
        engines.value = await backend.engines()
        toast(tr('已切换到 {0} 内核', { 0: engine === 'rust' ? 'Rust' : 'Mihomo' }), 'success')
      } catch (error) {
        toast(String(error), 'error')
        engines.value = await backend.engines().catch(() => engines.value)
      } finally {
        delete busy.engine
      }
    },
    /** Re-reads both engines (availability, version, running identity). */
    async refreshEngines() {
      try {
        engines.value = await backend.engines()
      } catch (error) {
        console.error(error)
      }
    },
    /** iOS: two embedded packet-tunnel extensions plus their last status. */
    async refreshIosVpn() {
      if (!isIos.value) return
      try {
        iosEngines.value = await backend.iosEngines()
        iosSelected.value = await backend.iosSelected()
      } catch (error) {
        toast(`读取 iOS 扩展失败：${error}`, 'error')
      }
    },
    async selectIosEngine(engine: KernelEngine) {
      if (busy.engine) return
      busy.engine = true
      try {
        iosSelected.value = await backend.iosSelect(engine)
        await this.refreshIosVpn()
        toast(tr('已选择 {0} 扩展', { 0: engine === 'rust' ? 'Rust' : 'Mihomo' }), 'success')
      } catch (error) {
        toast(String(error), 'error')
      } finally {
        delete busy.engine
      }
    },
    async prepareIosResources() {
      if (busy.connect) return
      busy.connect = true
      try {
        const result = await backend.iosPrepareActive()
        await this.refreshIosVpn()
        // Reclaim superseded versions/<hash> directories, but keep the version
        // a connected extension still reports: AppGroupStore.prune() preserves
        // current.json on its own, and an extension that is already running
        // must not lose the files it validated.
        const keeping = Array.from(new Set([
          result.version,
          ...this.iosEngines.value.map((row) => row.version).filter((value): value is string => Boolean(value)),
        ]))
        try {
          await backend.iosPrune(keeping)
        } catch (error) {
          console.error(error)
        }
        toast(`已准备资源 ${result.version}（${result.engines.join(' / ')}）`, 'success')
        return result
      } catch (error) {
        toast(`准备资源失败：${error}`, 'error')
        throw error
      } finally {
        delete busy.connect
      }
    },
    async reloadIos() {
      const engine = iosSelected.value
      try {
        await backend.iosReload(engine)
        iosStatus.value = { ...iosStatus.value, [engine]: await backend.iosStatus(engine) }
        toast('iOS 扩展已重载配置', 'success')
      } catch (error) {
        toast(String(error), 'error')
      }
    },
    async setAutostart(enabled: boolean) {
      if (busy.autostart) return
      busy.autostart = true
      try {
        app.value = await backend.setAutostart(enabled)
      } catch (error) {
        toast(tr('无法更改开机自启：{0}', { 0: String(error) }), 'error')
      } finally {
        busy.autostart = false
      }
    },
    async setBehavior(
      closeToTray: boolean,
      silentStart: boolean,
      releaseUiOnClose: boolean,
      showTraySpeed?: boolean,
      floatingWindow?: boolean,
    ) {
      app.value = await backend.setAppBehavior(
        closeToTray,
        silentStart,
        releaseUiOnClose,
        showTraySpeed,
        floatingWindow,
      )
    },
    async setFloatingWindow(enabled: boolean) {
      if (!backend.setFloatingWindow) return
      try {
        app.value = await backend.setFloatingWindow(enabled)
      } catch (error) {
        toast(error instanceof Error ? error.message : String(error), 'error')
      }
    },
    async showMainWindow() {
      await backend.showMainWindow?.().catch(() => undefined)
    },

    // --- R3: Per-Application Routing & Split-Lanes ---
    async refreshAppRouting(): Promise<AppRoutingView | null> {
      if (!backend.getAppRouting) return null
      try {
        const view = await backend.getAppRouting()
        if (view.presets.length) splitLanePresets.value = view.presets
        return view
      } catch (error) {
        console.error(error)
        return null
      }
    },
    async setAppRouting(config: AppRoutingConfig) {
      if (!backend.setAppRouting) return undefined
      return act('appRouting', () => backend.setAppRouting!(config), tr('分应用规则已保存'))
    },
    async snapshotStaticAppProxy(
      nodeName: string,
      alias?: string | null,
      sourceProfile?: string | null,
    ) {
      if (!backend.snapshotStaticAppProxy) return undefined
      return act(
        'appRouting',
        () => backend.snapshotStaticAppProxy!(nodeName, alias, sourceProfile),
        tr('已固定为跨订阅静态节点'),
      )
    },
    async resolveAppFile(path: string): Promise<ResolvedAppTarget | null> {
      if (!backend.resolveAppFile) return null
      lastRunError.value = null
      try {
        return await backend.resolveAppFile(path)
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        lastRunError.value = message
        toast(message, 'error')
        return null
      }
    },

    // --- R4 & R5: Custom Local Inbounds, WSL 2 Proxy & Windows Firewall ---
    async setCustomInbounds(inbounds: CustomInbound[]) {
      if (!backend.setCustomInbounds) return undefined
      return act('customInbounds', () => backend.setCustomInbounds!(inbounds), tr('本地入口已保存'))
    },
    async setWslProxy(config: WslInboundConfig) {
      if (!backend.setWslProxy) return undefined
      return act('wslProxy', () => backend.setWslProxy!(config), tr('WSL 2 代理配置已保存'))
    },
    async wslProxyStatus(): Promise<WslStatus | null> {
      if (!backend.wslProxyStatus) return null
      return backend.wslProxyStatus()
    },
    async syncInboundFirewall(): Promise<FirewallSyncResult | null> {
      if (!backend.syncInboundFirewall) return null
      try {
        const res = await backend.syncInboundFirewall()
        toast(tr('Windows 防火墙规则已同步'), 'success')
        return res
      } catch (error) {
        toast(error instanceof Error ? error.message : String(error), 'error')
        return null
      }
    },
    async detectInboundFirewallDrift(): Promise<FirewallDriftReport | null> {
      if (!backend.detectInboundFirewallDrift) return null
      return backend.detectInboundFirewallDrift()
    },

    // --- R7: LAN Exposure Guard & Live Network Context ---
    async refreshLanGuard(): Promise<LanGuardView | null> {
      if (!backend.getLanGuard) return null
      try {
        const view = await backend.getLanGuard()
        lanGuard.value = view
        return view
      } catch (error) {
        console.error(error)
        return null
      }
    },
    async setLanGuard(settings: LanGuardSettings): Promise<LanGuardView | null> {
      if (!backend.setLanGuard) return null
      busy.lanGuard = true
      try {
        const view = await backend.setLanGuard(settings)
        lanGuard.value = view
        toast(tr('局域网暴露防护已更新'), 'success')
        return view
      } catch (error) {
        toast(error instanceof Error ? error.message : String(error), 'error')
        return null
      } finally {
        delete busy.lanGuard
      }
    },
    async fetchNetworkContext(): Promise<NetworkContext | null> {
      if (!backend.networkContext) return null
      return backend.networkContext()
    },

    // --- R8: Windows Persistent WFP Kill Switch & Emergency Unlock All ---
    async persistentKillSwitchStatus(): Promise<PersistentKillSwitchStatus | null> {
      if (!backend.persistentKillSwitchStatus) return null
      return backend.persistentKillSwitchStatus()
    },
    async syncPersistentKillSwitch(): Promise<PersistentKillSwitchStatus | null> {
      if (!backend.syncPersistentKillSwitch) return null
      return backend.syncPersistentKillSwitch()
    },
    async emergencyUnlockAll(): Promise<UnlockAllReport | null> {
      if (!backend.emergencyUnlockAll) return null
      busy.unlockAll = true
      try {
        const report = await backend.emergencyUnlockAll()
        await run(null, () => backend.state())
        toast(tr('已完成紧急解除网络锁'), 'success')
        return report
      } catch (error) {
        toast(error instanceof Error ? error.message : String(error), 'error')
        return null
      } finally {
        delete busy.unlockAll
      }
    },

    // --- R9: AI & Exit Risk Guard ---
    async refreshExitGuard(): Promise<ExitGuardView | null> {
      if (!backend.exitGuardStatus) return null
      try {
        const view = await backend.exitGuardStatus()
        exitGuard.value = view
        return view
      } catch (error) {
        console.error(error)
        return null
      }
    },
    async setExitGuardConfig(config: ExitGuardConfig): Promise<ExitGuardView | null> {
      if (!backend.setExitGuardConfig) return null
      busy.exitGuard = true
      lastRunError.value = null
      try {
        const view = await backend.setExitGuardConfig(config)
        exitGuard.value = view
        toast(tr('出口风控守护配置已保存'), 'success')
        return view
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        lastRunError.value = message
        toast(message, 'error')
        return null
      } finally {
        delete busy.exitGuard
      }
    },
    async exitGuardCheckNow(ruleId?: string | null): Promise<ExitGuardView | null> {
      if (!backend.exitGuardCheckNow) return null
      busy.exitGuardCheck = true
      try {
        const view = await backend.exitGuardCheckNow(ruleId ?? null)
        exitGuard.value = view
        return view
      } catch (error) {
        toast(error instanceof Error ? error.message : String(error), 'error')
        return null
      } finally {
        delete busy.exitGuardCheck
      }
    },
    async exitGuardAdoptBaseline(ruleId: string): Promise<ExitGuardView | null> {
      if (!backend.exitGuardAdoptBaseline) return null
      busy.exitGuard = true
      try {
        const view = await backend.exitGuardAdoptBaseline(ruleId)
        exitGuard.value = view
        toast(tr('已采纳当前出口为新基线'), 'success')
        return view
      } catch (error) {
        toast(error instanceof Error ? error.message : String(error), 'error')
        return null
      } finally {
        delete busy.exitGuard
      }
    },
    async exitGuardPause(ruleId?: string | null, durationSecs = 1800): Promise<ExitGuardView | null> {
      if (!backend.exitGuardPause) return null
      busy.exitGuard = true
      try {
        const view = await backend.exitGuardPause(ruleId ?? null, durationSecs)
        exitGuard.value = view
        toast(tr('已暂停出口风控守护 30 分钟'), 'info')
        return view
      } catch (error) {
        toast(error instanceof Error ? error.message : String(error), 'error')
        return null
      } finally {
        delete busy.exitGuard
      }
    },
    async exitGuardResume(ruleId?: string | null): Promise<ExitGuardView | null> {
      if (!backend.exitGuardResume) return null
      busy.exitGuard = true
      try {
        const view = await backend.exitGuardResume(ruleId ?? null)
        exitGuard.value = view
        toast(tr('已恢复出口风控守护'), 'success')
        return view
      } catch (error) {
        toast(error instanceof Error ? error.message : String(error), 'error')
        return null
      } finally {
        delete busy.exitGuard
      }
    },
    async testDesktopNotification(): Promise<boolean> {
      if (!backend.testDesktopNotification) return false
      try {
        await backend.testDesktopNotification()
        toast(tr('已发送测试桌面通知'), 'success')
        return true
      } catch (error) {
        toast(error instanceof Error ? error.message : String(error), 'error')
        return false
      }
    },

    // --- R10: Connection Diagnostics & Process Tree ---
    async fetchConnectionDiagnostics(
      query?: ConnectionDiagnosticsQuery | null,
    ): Promise<ConnectionDiagnosticsSnapshotView | null> {
      if (!backend.connectionDiagnostics) return null
      try {
        return await backend.connectionDiagnostics(query ?? null)
      } catch (error) {
        console.error(error)
        return null
      }
    },
    async clearConnectionDiagnostics(): Promise<boolean> {
      if (!backend.clearConnectionDiagnostics) return false
      try {
        return await backend.clearConnectionDiagnostics()
      } catch (error) {
        console.error(error)
        return false
      }
    },
    async fetchProcessTree(
      filter?: string | null,
      onlyWithConnections = false,
    ): Promise<ProcessTreeSnapshotView | null> {
      if (!backend.processTree) return null
      try {
        return await backend.processTree(filter ?? null, onlyWithConnections)
      } catch (error) {
        console.error(error)
        return null
      }
    },

    // --- R12: Sanitized Plaintext Export & Restore Journal ---
    async exportSanitizedPlaintext(): Promise<string | null> {
      if (!backend.exportSanitizedPlaintext) return null
      return backend.exportSanitizedPlaintext()
    },
    async restoreJournalStatus(): Promise<RestoreJournal | null> {
      if (!backend.restoreJournalStatus) return null
      return backend.restoreJournalStatus()
    },

    // --- R6: CLI Shims ---
    async refreshCliShims(): Promise<CliShimsConfig | null> {
      if (!backend.getCliShims) return null
      try {
        const cfg = await backend.getCliShims()
        cliShims.value = cfg
        return cfg
      } catch (error) {
        console.error(error)
        return null
      }
    },
    async setCliShims(config: CliShimsConfig): Promise<CliShimsConfig | null> {
      if (!backend.setCliShims) return null
      busy.cliShims = true
      try {
        const next = await backend.setCliShims(config)
        cliShims.value = next
        toast(tr('CLI 命令托管配置已保存'), 'success')
        return next
      } catch (error) {
        toast(error instanceof Error ? error.message : String(error), 'error')
        return null
      } finally {
        delete busy.cliShims
      }
    },
    async runCliShimSync(): Promise<CliShimSyncResult | null> {
      if (!backend.runCliShimSync) return null
      busy.cliShimSync = true
      try {
        return await backend.runCliShimSync()
      } catch (error) {
        toast(error instanceof Error ? error.message : String(error), 'error')
        return null
      } finally {
        delete busy.cliShimSync
      }
    },
    async runCliShimDoctor(): Promise<CliShimDoctorReport | null> {
      if (!backend.runCliShimDoctor) return null
      busy.cliShimDoctor = true
      try {
        return await backend.runCliShimDoctor()
      } catch (error) {
        toast(error instanceof Error ? error.message : String(error), 'error')
        return null
      } finally {
        delete busy.cliShimDoctor
      }
    },

    // --- R11: MCP Server & Interactive Confirmation ---
    async refreshMcpStatus(): Promise<McpStatusView | null> {
      if (!backend.mcpStatus) return null
      try {
        const status = await backend.mcpStatus()
        mcpStatus.value = status
        return status
      } catch (error) {
        console.error(error)
        return null
      }
    },
    async setMcpConfig(config: McpConfigUpdate): Promise<McpStatusView | null> {
      if (!backend.setMcpConfig) return null
      busy.mcp = true
      try {
        const status = await backend.setMcpConfig(config)
        mcpStatus.value = status
        toast(tr('MCP 服务设置已更新'), 'success')
        return status
      } catch (error) {
        toast(error instanceof Error ? error.message : String(error), 'error')
        return null
      } finally {
        delete busy.mcp
      }
    },
    async mcpResetToken(): Promise<McpTokenResetView | null> {
      if (!backend.mcpResetToken) return null
      busy.mcp = true
      try {
        const res = await backend.mcpResetToken()
        mcpStatus.value = res.status
        toast(tr('已重置 MCP 访问令牌'), 'success')
        return res
      } catch (error) {
        toast(error instanceof Error ? error.message : String(error), 'error')
        return null
      } finally {
        delete busy.mcp
      }
    },
    async mcpAuditLogs(limit = 100): Promise<McpAuditEntry[]> {
      if (!backend.mcpAuditLogs) return []
      try {
        return await backend.mcpAuditLogs(limit)
      } catch {
        return []
      }
    },
    async respondMcpConfirmation(requestId: string, approved: boolean): Promise<boolean> {
      mcpPendingConfirms.value = mcpPendingConfirms.value.filter(
        (item) => item.requestId !== requestId,
      )
      if (!backend.mcpRespondConfirmation) return false
      try {
        const ok = await backend.mcpRespondConfirmation(requestId, approved)
        if (!ok) {
          toast(tr('确认请求已超时或已处理'), 'info')
        } else {
          toast(approved ? tr('已批准 MCP 高危操作') : tr('已拒绝 MCP 高危操作'), approved ? 'success' : 'info')
        }
        return ok
      } catch (error) {
        toast(error instanceof Error ? error.message : String(error), 'error')
        return false
      }
    },
  }
}

export type Store = ReturnType<typeof createStore>
export const STORE: InjectionKey<Store> = Symbol('billow-store')

export function useStore(): Store {
  const store = inject(STORE)
  if (!store) throw new Error('Billow store is missing')
  return store
}
